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

use super::batch::{framed, judged, Message, Refusal};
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
    Send(i32),
    Recv(i32),
    /// Ядро не применило пачку — почему.
    Refused(Vec<Refusal>),
}

/// Владелец таблиц: сокет и номер следующего сообщения.
pub struct Owner {
    fd: OwnedFd,
    next: u32,
}

impl Owner {
    /// Открыть сокет-владелец. Ядро старше 5.12 owned-таблицу не умеет — отказ сразу, с версией.
    pub fn open() -> Result<Owner, NftError> {
        let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .map_err(|e| NftError::Unsupported(Unsupported::Unreadable(e.to_string())))?;
        kernel(&release)
            .and_then(|has| supports(has, Need::OwnedTable))
            .map_err(NftError::Unsupported)?;
        let raw = unsafe { socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER) };
        match raw < 0 {
            true => Err(NftError::Socket(errno())),
            false => Ok(Owner {
                // Свежий дескриптор от `socket`, ничей больше.
                fd: unsafe { OwnedFd::from_raw_fd(raw) },
                next: 1,
            }),
        }
    }

    /// Применить пачку: ядро применяет её целиком или не применяет вовсе.
    pub fn commit(&mut self, messages: &[Message]) -> Result<(), NftError> {
        let batch = framed(messages, self.next);
        self.next = batch
            .sent
            .last()
            .map_or(batch.begin, |s| s.seq)
            .wrapping_add(2);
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

/// Одно чтение сокета.
enum Portion {
    Bytes(Vec<u8>),
    /// Прервано сигналом — читать ещё.
    Again,
    /// Сокет пуст.
    Empty,
}
