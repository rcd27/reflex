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
use super::support::{kernel, supports, Kernel, Need, Unsupported};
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
    /// Буфер поднялся меньше нужного — ядро урезало до системного потолка (нет `CAP_NET_ADMIN`).
    Cramped {
        needed: usize,
        got: usize,
    },
    /// В сообщении множества — элементы чужого ключа; пачка не отправлена.
    Mismatched {
        set: String,
    },
    Send(i32),
    Recv(i32),
    /// Ядро отказало в просьбе — его кодом (`EPERM` без `CAP_NET_ADMIN`): не поломка приёма, а
    /// ответ.
    Denied(i32),
    /// Ядро не применило пачку — почему: отвергнуто своё сообщение или фиксация, а пачка
    /// атомарна.
    Refused(Vec<Refusal>),
    /// Пачка отправлена, а применило ли её ядро — не известно. Повторять вслепую нельзя: `NEWRULE`
    /// с `APPEND` не идемпотентен, правило задвоится (nevod#393, google/nftables
    /// `nftables_test.go`: `ENOBUFS` при 2048 применённых правилах).
    Unsettled(Unknown),
}

/// Почему исход пачки не известен.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unknown {
    /// Ответы не уместились в очередь приёма (`ENOBUFS` после отправки).
    Overrun,
    /// Своих отказов нет, но есть чужой номер или сообщение без ответа.
    Unclear(Vec<Refusal>),
}

/// Отказы ядра — в исход: отвергнуто своё сообщение или фиксация — «не применено» (пачка атомарна);
/// остались только чужие номера и молчание — «не известно».
pub(super) fn settled(refusals: Vec<Refusal>) -> NftError {
    let own = refusals
        .iter()
        .any(|r| matches!(r, Refusal::Message { .. } | Refusal::Commit { .. }));
    match own {
        true => NftError::Refused(refusals),
        false => NftError::Unsettled(Unknown::Unclear(refusals)),
    }
}

/// Владелец таблиц: сокет и номер следующего сообщения.
pub struct Owner {
    fd: OwnedFd,
    next: u32,
    room: Room,
    removal: Removal,
    has: Kernel,
}

impl Owner {
    /// Открыть сокет-владелец и запомнить ядро. Что ядро обязано уметь, выводится из пачки
    /// ([`Owner::commit`]): обычной таблице 5.12 не нужен (nevod#393).
    pub fn open() -> Result<Owner, NftError> {
        let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .map_err(|e| NftError::Unsupported(Unsupported::Unreadable(e.to_string())))?;
        let has = kernel(&release).map_err(NftError::Unsupported)?;
        let raw = unsafe { socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER) };
        match raw < 0 {
            true => Err(NftError::Socket(errno())),
            false => {
                // Свежий дескриптор от `socket`, ничей больше.
                let fd = unsafe { OwnedFd::from_raw_fd(raw) };
                capped(&fd).and_then(|()| Room::of(&fd)).map(|room| Owner {
                    fd,
                    next: 1,
                    room,
                    removal: Removal::on(has),
                    has,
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
        needed(messages)
            .into_iter()
            .try_for_each(|need| supports(self.has, need))
            .map_err(NftError::Unsupported)?;
        mismatched(messages).map_or(Ok(()), |set| Err(NftError::Mismatched { set }))?;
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
                let replies = self.drained().map_err(|e| match e {
                    NftError::Recv(libc::ENOBUFS) => NftError::Unsettled(Unknown::Overrun),
                    other => other,
                })?;
                judged(&replies, &batch).map_err(settled)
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

/// Что ядро обязано уметь ради этой пачки: owned-таблица — 5.12, правило по cgroup — 5.13. Отказ —
/// до отправки и с причиной, а не `EOPNOTSUPP` посреди пачки (nevod#393).
pub(super) fn needed(messages: &[Message]) -> Vec<Need> {
    let owned = messages
        .iter()
        .any(|m| matches!(m, Message::Table(t) if t.owned));
    let cgroup = messages.iter().any(|m| match m {
        Message::Rule(rule) => rule
            .program
            .iter()
            .any(|e| matches!(e, super::expr::Expr::Cgroup { .. })),
        Message::Table(_)
        | Message::Chain(_)
        | Message::Set(_)
        | Message::Add { .. }
        | Message::Remove { .. } => false,
    });
    [
        owned.then_some(Need::OwnedTable),
        cgroup.then_some(Need::SocketCgroup),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// Первое множество, в чьё сообщение попали элементы чужого ключа.
pub(super) fn mismatched(messages: &[Message]) -> Option<String> {
    messages.iter().find_map(|m| match m {
        Message::Add { set, elements } | Message::Remove { set, elements } => elements
            .iter()
            .any(|e| *e.key() != set.key)
            .then(|| set.name.clone()),
        Message::Table(_) | Message::Chain(_) | Message::Set(_) | Message::Rule(_) => None,
    })
}

/// Сколько байт сверх длины пачки держать в буфере отправки: ядро сверяет `len > sk_sndbuf - 32`,
/// и заголовки skb тоже в его счёте.
const SEND_SLACK: usize = 4096;
/// Сколько очередь приёма берёт на одно подтверждение: считается не длина `NLMSG_ERROR` (36 байт),
/// а truesize skb, около килобайта; вдвое — с запасом.
const REPLY_TRUESIZE: usize = 2048;

/// Буферы сокета, как их видит ядро (`getsockopt`). Только растут: начинаются с системного
/// умолчания, а не с нуля — маленькая пачка опускала бы приём ниже `rmem_default`, и от `ENOBUFS`
/// защищала бы одна оценка truesize (сверка с google/nftables, nevod#393).
#[derive(Debug, Clone, Copy)]
struct Room {
    send: usize,
    receive: usize,
}

impl Room {
    fn of(fd: &OwnedFd) -> Result<Room, NftError> {
        Ok(Room {
            send: size(fd, libc::SO_SNDBUF)?,
            receive: size(fd, libc::SO_RCVBUF)?,
        })
    }

    /// Буферы под пачку: отправка — её длина, приём — подтверждение на каждое сообщение.
    fn fitted(self, fd: &OwnedFd, batch: &Framed) -> Result<Room, NftError> {
        let send = batch.bytes.len() + SEND_SLACK;
        let receive = (batch.sent.len() + 2) * REPLY_TRUESIZE;
        Ok(Room {
            send: grown(fd, (libc::SO_SNDBUFFORCE, libc::SO_SNDBUF), self.send, send)?,
            receive: grown(
                fd,
                (libc::SO_RCVBUFFORCE, libc::SO_RCVBUF),
                self.receive,
                receive,
            )?,
        })
    }
}

/// Все правила машины — всех таблиц и семейств, своих и чужих, — со следом в метках. Сокет свой,
/// на один дамп: владельца не нужно, читать правила ядро даёт и без `CAP_NET_ADMIN` в своём
/// пространстве имён. Ответ узнаётся по номеру просьбы; конец объявляет ядро (`NLMSG_DONE`).
pub fn ruleset() -> Result<Vec<super::ruleset::Seen>, NftError> {
    const SEQ: u32 = 1;
    let raw = unsafe { socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER) };
    let fd = match raw < 0 {
        true => Err(NftError::Socket(errno())),
        // Свежий дескриптор от `socket`, ничей больше.
        false => Ok(unsafe { OwnedFd::from_raw_fd(raw) }),
    }?;
    let asked = super::ruleset::request(SEQ);
    match unsafe {
        send(
            fd.as_raw_fd(),
            asked.as_ptr() as *const c_void,
            asked.len(),
            0,
        )
    } {
        below if below < 0 => Err(NftError::Send(errno())),
        _sent => Ok(()),
    }?;
    let read = std::iter::repeat_with(|| {
        // Мутация живёт ровно здесь: ядру нужен буфер, в который оно пишет.
        let mut buffer = vec![0u8; BUFFER];
        match unsafe {
            recv(
                fd.as_raw_fd(),
                buffer.as_mut_ptr() as *mut c_void,
                BUFFER,
                0,
            )
        } {
            below if below < 0 => Err(NftError::Recv(errno())),
            got => Ok(super::ruleset::portion(&crate::netlink::answering(
                &buffer[..got as usize],
                SEQ,
            ))),
        }
    })
    .try_fold(Vec::new(), |mut so_far, portion| match portion {
        Err(e) => std::ops::ControlFlow::Break(Err(e)),
        Ok(crate::netlink::Portion::Failed(code)) => {
            std::ops::ControlFlow::Break(Err(NftError::Denied(code.saturating_neg())))
        }
        Ok(crate::netlink::Portion::Done(last)) => {
            so_far.extend(last);
            std::ops::ControlFlow::Break(Ok(so_far))
        }
        Ok(crate::netlink::Portion::More(more)) => {
            so_far.extend(more);
            std::ops::ControlFlow::Continue(so_far)
        }
    });
    match read {
        std::ops::ControlFlow::Break(done) => done,
        std::ops::ControlFlow::Continue(endless) => Ok(endless),
    }
}

/// Буфер не меньше `needed`: хватает — как есть; нет — поднять и ПРОЧЕСТЬ, что встало. Без прав
/// обычный `SO_*BUF` ядро молча урезает до `wmem_max`/`rmem_max` (контейнер с userns), и верить
/// установке значило бы слать пачку, которую ядро не примет; `nft` тоже читает обратно.
fn grown(
    fd: &OwnedFd,
    options: (c_int, c_int),
    has: usize,
    needed: usize,
) -> Result<usize, NftError> {
    match has >= needed {
        true => Ok(has),
        false => raised(fd, options, needed)
            .and_then(|()| size(fd, options.1))
            .and_then(|got| match got >= needed {
                true => Ok(got),
                false => Err(NftError::Cramped { needed, got }),
            }),
    }
}

/// Буфер, как его считает ядро (с его удвоением на служебное).
fn size(fd: &OwnedFd, option: c_int) -> Result<usize, NftError> {
    let blank: c_int = 0;
    // Край FFI: getsockopt(2) пишет значение и длину В буферы, потому они изменяемы.
    let mut value = blank;
    let mut len = std::mem::size_of::<c_int>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            option,
            &mut value as *mut c_int as *mut c_void,
            &mut len,
        )
    };
    match rc == 0 {
        true => Ok(usize::try_from(value).unwrap_or(0)),
        false => Err(NftError::Buffer(errno())),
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
