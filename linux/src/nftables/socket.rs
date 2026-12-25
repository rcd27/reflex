//! Сокет-владелец nf_tables. Всё IO — здесь; словарь, пачка и разбор ответов — чистые.
//!
//! Один сокет на всё время жизни владельца: таблица с `NFT_TABLE_F_OWNER` принадлежит portid
//! сокета, через который её создали, и ядро удаляет её, когда этот сокет закрыт (в том числе при
//! `kill -9`). Любая правка таблицы с другого сокета — `EPERM`. Потому [`Owner`] не отдаёт
//! дескриптор и не открывается заново на каждую пачку: у google/nftables без `AsLasting()` каждая
//! пачка открывала новый сокет, и owned-таблица умирала сразу после первой.
//!
//! После отправки сокет вычитывается ДО ОПУСТЕНИЯ: ядро обрабатывает пачку синхронно внутри
//! `send`, все ответы уже в очереди. Читать «по ответу на сообщение» — грабли google/nftables
//! (#235, #329: рассинхронизация номеров и переполнение буфера приёма).

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use libc::{c_int, c_void, recv, send, socket, AF_NETLINK, MSG_DONTWAIT, SOCK_CLOEXEC, SOCK_RAW};

use super::batch::{framed, judged, Framed, Message, Refusal, Removal};
use super::support::{kernel, supports, Need, Unsupported};
use crate::netlink::errno;

const NETLINK_NETFILTER: c_int = 12;
const BUFFER: usize = 64 * 1024;

/// Чем владелец может отказать.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NftError {
    /// Машина не умеет того, что нужно, — с причиной (failfast до касания).
    Unsupported(Unsupported),
    Socket(i32),
    /// Буфер сокета не поднялся под пачку (`setsockopt`): ядро бы её не приняло.
    Buffer(i32),
    Send(i32),
    Recv(i32),
    /// Ядро не применило пачку — почему.
    Refused(Vec<Refusal>),
}

/// Владелец таблиц: сокет и номер следующего сообщения.
pub struct Owner {
    fd: OwnedFd,
    next: u32,
    room: Room,
    removal: Removal,
}

impl Owner {
    /// Открыть сокет-владелец. Ядро старше 5.12 owned-таблицу не умеет — отказ сразу, с версией.
    pub fn open() -> Result<Owner, NftError> {
        let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .map_err(|e| NftError::Unsupported(Unsupported::Unreadable(e.to_string())))?;
        let has = kernel(&release).map_err(NftError::Unsupported)?;
        supports(has, Need::OwnedTable).map_err(NftError::Unsupported)?;
        let raw = unsafe { socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER) };
        match raw < 0 {
            true => Err(NftError::Socket(errno())),
            false => {
                // Свежий дескриптор от `socket`, ничей больше.
                let fd = unsafe { OwnedFd::from_raw_fd(raw) };
                capped(&fd).map(|()| Owner {
                    fd,
                    next: 1,
                    room: Room::default(),
                    removal: Removal::on(has),
                })
            }
        }
    }

    /// Как этот владелец снимает элементы: на ядре старше 6.3 снятие отсутствующего откатывает всю
    /// пачку, и потребителю это знать нужно.
    pub fn removal(&self) -> Removal {
        self.removal
    }

    /// Применить пачку: ядро применяет её целиком или не применяет вовсе.
    ///
    /// До отправки — два условия, без которых исход пачки неизвестен (nevod#393). Сокет вычитан:
    /// остатки прошлой пачки (её прервал `ENOBUFS`) судили бы новую чужими номерами. Буферы
    /// подняты под пачку: ядро отвергает датаграмму длиннее `sk_sndbuf` (`EMSGSIZE`), а все
    /// подтверждения встают в очередь приёма до первого `recv` и переполняют её (`ENOBUFS`).
    pub fn commit(&mut self, messages: &[Message]) -> Result<(), NftError> {
        let batch = framed(messages, self.next, self.removal);
        self.next = batch
            .sent
            .last()
            .map_or(batch.begin, |s| s.seq)
            .wrapping_add(2);
        self.cleared()?;
        self.room = self.room.fitted(&self.fd, &batch)?;
        let sent = unsafe {
            send(
                self.fd.as_raw_fd(),
                batch.bytes.as_ptr() as *const c_void,
                batch.bytes.len(),
                0,
            )
        };
        match sent < 0 {
            true => Err(NftError::Send(errno())),
            false => {
                let replies = self.drained()?;
                judged(&replies, &batch).map_err(NftError::Refused)
            }
        }
    }

    /// Вычитать и выбросить остатки прошлой пачки. `ENOBUFS` сообщается один раз и очищается
    /// чтением — потому вторая попытка; дальше отказ сокета — отказ.
    fn cleared(&self) -> Result<(), NftError> {
        self.drained()
            .or_else(|_overrun| self.drained())
            .map(|_stale| ())
    }

    /// Всё, что лежит в сокете, до опустения (`EAGAIN`). Прерывание сигналом — повтор.
    fn drained(&self) -> Result<Vec<u8>, NftError> {
        std::iter::repeat_with(|| self.portion())
            .take_while(|portion| !matches!(portion, Ok(Portion::Empty)))
            .collect::<Result<Vec<Portion>, NftError>>()
            .map(|portions| {
                portions
                    .into_iter()
                    .flat_map(|p| match p {
                        Portion::Bytes(bytes) => bytes,
                        Portion::Again | Portion::Empty => Vec::new(),
                    })
                    .collect()
            })
    }

    fn portion(&self) -> Result<Portion, NftError> {
        // Мутация живёт ровно здесь: ядру нужен буфер, в который оно пишет.
        let mut buffer = vec![0u8; BUFFER];
        let got = unsafe {
            recv(
                self.fd.as_raw_fd(),
                buffer.as_mut_ptr() as *mut c_void,
                BUFFER,
                MSG_DONTWAIT,
            )
        };
        match got {
            n if n > 0 => Ok(Portion::Bytes(buffer[..n as usize].to_vec())),
            0 => Ok(Portion::Empty),
            _negative => match errno() {
                libc::EAGAIN => Ok(Portion::Empty),
                libc::EINTR => Ok(Portion::Again),
                other => Err(NftError::Recv(other)),
            },
        }
    }
}

/// Сокет-владелец — ресурс области: отдать — закрыть сокет, и ядро снимает owned-таблицы вместе с
/// ним. Закрытие не отказывает, потому ошибка невыразима. В области таблица уходит в своём месте
/// стека, а не там, где умерло хранившее владельца состояние (у `watch` — раньше `join` нити:
/// nevod#392, витнес 1). Путь смерти тот же — ядро по закрытию дескриптора, и при `kill -9`.
impl reflex_os::scope::Resource for Owner {
    const NAME: &'static str = "таблица nf_tables";
    type Error = std::convert::Infallible;

    fn release(self, _: &reflex_os::scope::Exit) -> Result<(), std::convert::Infallible> {
        drop(self.fd);
        Ok(())
    }
}

/// Сколько байт сверх длины пачки держать в буфере отправки: ядро сверяет `len > sk_sndbuf - 32`,
/// и заголовки skb тоже в его счёте.
const SEND_SLACK: usize = 4096;
/// Сколько очередь приёма берёт на одно подтверждение: считается не длина `NLMSG_ERROR` (36 байт),
/// а truesize skb, около килобайта; вдвое — с запасом.
const REPLY_TRUESIZE: usize = 2048;

/// Сколько буферов сокета уже поднято — повторно не поднимаются.
#[derive(Debug, Clone, Copy, Default)]
struct Room {
    send: usize,
    receive: usize,
}

impl Room {
    /// Буферы под пачку: отправка — её длина, приём — подтверждение на каждое сообщение.
    fn fitted(self, fd: &OwnedFd, batch: &Framed) -> Result<Room, NftError> {
        let send = batch.bytes.len() + SEND_SLACK;
        let receive = (batch.sent.len() + 2) * REPLY_TRUESIZE;
        let send = match send > self.send {
            true => raised(fd, (libc::SO_SNDBUFFORCE, libc::SO_SNDBUF), send).map(|()| send)?,
            false => self.send,
        };
        let receive = match receive > self.receive {
            true => {
                raised(fd, (libc::SO_RCVBUFFORCE, libc::SO_RCVBUF), receive).map(|()| receive)?
            }
            false => self.receive,
        };
        Ok(Room { send, receive })
    }
}

/// Отказ без эха: без `NETLINK_CAP_ACK` `NLMSG_ERROR` несёт отвергнутое сообщение целиком, и два
/// отвергнутых куска элементов по 64 КБ переполняли приём — причина отказа терялась (nevod#393).
/// Флаг есть с 4.3, а владелец и так требует 5.12: не встал — отказ, а не тихая деградация.
fn capped(fd: &OwnedFd) -> Result<(), NftError> {
    let on: c_int = 1;
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_NETLINK,
            libc::NETLINK_CAP_ACK,
            &on as *const c_int as *const c_void,
            std::mem::size_of::<c_int>() as libc::socklen_t,
        )
    };
    match rc == 0 {
        true => Ok(()),
        false => Err(NftError::Socket(errno())),
    }
}

/// Поднять буфер сокета: сперва в обход системного потолка (`*BUFFORCE`, нужен `CAP_NET_ADMIN` —
/// как у `nft`), без прав — обычным, в пределах `wmem_max`/`rmem_max`. Не вышло ни так, ни так —
/// отказ с причиной, а не пачка, которую ядро не примет.
fn raised(fd: &OwnedFd, (force, plain): (c_int, c_int), bytes: usize) -> Result<(), NftError> {
    let value = c_int::try_from(bytes).unwrap_or(c_int::MAX);
    let set = |option: c_int| unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            option,
            &value as *const c_int as *const c_void,
            std::mem::size_of::<c_int>() as libc::socklen_t,
        )
    };
    match set(force) == 0 || set(plain) == 0 {
        true => Ok(()),
        false => Err(NftError::Buffer(errno())),
    }
}

/// Одно чтение сокета.
enum Portion {
    Bytes(Vec<u8>),
    /// Прервано сигналом — читать ещё.
    Again,
    /// Сокет пуст.
    Empty,
}
