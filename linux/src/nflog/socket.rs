//! Свой сокет к NFNL_SUBSYS_ULOG. Всё IO — здесь; сборка и разбор — в `wire`, мутации не знают.
//! Автобинд, как у очереди и дампа. `NETLINK_NO_ENOBUFS` НЕ трогаем: переполнение обязано стать
//! величиной, иначе потерянные копии прочтутся как тишина сети (b4 его глушит и считает потери
//! только по номерам — номер же не видит копий, потерянных пачкой в конце окна).

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use libc::{c_int, c_void, poll, pollfd, recv, send, socket, AF_NETLINK, POLLIN, SOCK_RAW};

use super::wire::{
    bind_request, flags_request, logged_of, missed, mode_request, Attach, Framed, Logged,
};
use crate::netlink::errno;

const NETLINK_NETFILTER: c_int = 12;
const BUFFER: usize = 256 * 1024;
/// Сколько ждать подтверждения конфигурации: ядро отвечает сразу, двух секунд хватает с запасом
/// на занятую машину (тот же срок у b4, `handshakeTimeout`).
const ACK_WAIT_MS: c_int = 2000;

/// Чем сокет журнала может отказать. `Overrun` (`ENOBUFS`) — не ошибка приёма, а буква: копии
/// потеряны, и наблюдатель обязан это знать. `Kernel` — отказ, объявленный `NLMSG_ERROR`.
/// `Unanswered` — ядро не подтвердило конфигурацию за срок.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogError {
    Socket(i32),
    Send(i32),
    Recv(i32),
    Overrun,
    Kernel(i32),
    Unanswered,
}

impl LogError {
    fn from_errno(errno: i32) -> LogError {
        match errno {
            libc::ENOBUFS => LogError::Overrun,
            other => LogError::Recv(other),
        }
    }
}

/// Что принято из группы: копия либо объявленная номерами потеря перед следующей.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Taken {
    Copy(Framed),
    /// Номера копий перескочили: столько копий ядро сняло и до нас не донесло.
    Lost {
        missed: u32,
    },
}

/// Сокет к группе `group`. `last` — номер последней принятой копии: потеря видна только как дыра
/// между двумя номерами, и помнить предыдущий обязан тот, кто принимает. `early` — копии, пришедшие
/// раньше подтверждения конфигурации: группа привязана первым сообщением, и ядро с этого мига
/// уже копирует.
///
/// Дескриптор — `OwnedFd`, а не число: сокет пересобирается по ходу настройки (`..self`), и число
/// копировалось бы в новую сборку, пока старая закрывала его в своём `Drop`, — первая же отправка
/// после этого получала `EBADF` (живой прогон 24.12.2026). Владение копировать нельзя, только
/// переместить.
pub struct LogSocket {
    fd: OwnedFd,
    attach: Attach,
    last: Option<u32>,
    early: Vec<Framed>,
}

impl LogSocket {
    /// Открыть и настроить группу: привязка, копия пакета до `copy_range` байт, флаги. Каждое
    /// сообщение ждёт подтверждения. Флаги просят номер и запись conntrack; ядро без склейки
    /// conntrack с nfnetlink отказывает — тогда группа живёт с одним номером, и это видно
    /// ([`LogSocket::attach`]), а не молча.
    pub fn open(group: u16, copy_range: u32) -> Result<LogSocket, LogError> {
        match LogSocket::opened(group, copy_range, Attach::SeqAndConntrack) {
            // Ровно этим кодом ядро отказывает в `CONNTRACK` без склейки (`nfulnl_recv_config`).
            // Прочие отказы (`EPERM` без прав, занятая группа) — не про conntrack, и второй заход
            // соврал бы о причине. Сокет, получивший отказ, уже закрыт (`OwnedFd`).
            Err(LogError::Kernel(code)) if code == -libc::EOPNOTSUPP => {
                LogSocket::opened(group, copy_range, Attach::Seq)
            }
            other => other,
        }
    }

    fn opened(group: u16, copy_range: u32, attach: Attach) -> Result<LogSocket, LogError> {
        let raw = unsafe { socket(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER) };
        match raw < 0 {
            true => Err(LogError::Socket(errno())),
            false => LogSocket {
                // Свежий дескриптор от `socket`, ничей больше.
                fd: unsafe { OwnedFd::from_raw_fd(raw) },
                attach,
                last: None,
                early: Vec::new(),
            }
            .configured(&bind_request(group, 1))?
            .configured(&mode_request(group, 2, copy_range))?
            .configured(&flags_request(group, 3, attach)),
        }
    }

    /// Что ядро прикладывает к копиям.
    pub fn attach(&self) -> Attach {
        self.attach
    }

    /// Послать конфигурацию и дождаться подтверждения. Копии, пришедшие раньше него, не теряются —
    /// откладываются до первого приёма.
    fn configured(self, message: &[u8]) -> Result<LogSocket, LogError> {
        match unsafe {
            send(
                self.fd.as_raw_fd(),
                message.as_ptr() as *const c_void,
                message.len(),
                0,
            )
        } {
            below if below < 0 => Err(LogError::Send(errno())),
            _sent => self.acknowledged(),
        }
    }

    fn acknowledged(self) -> Result<LogSocket, LogError> {
        match self.ready(ACK_WAIT_MS) {
            false => Err(LogError::Unanswered),
            true => match self.read()? {
                Logged::Done(copies) => Ok(self.keeping(copies)),
                Logged::Failed(code) => Err(LogError::Kernel(code)),
                Logged::Copies(copies) => self.keeping(copies).acknowledged(),
            },
        }
    }

    fn keeping(self, copies: Vec<Framed>) -> LogSocket {
        LogSocket {
            early: self.early.iter().cloned().chain(copies).collect(),
            ..self
        }
    }

    fn ready(&self, millis: c_int) -> bool {
        let mut watched = pollfd {
            fd: self.fd.as_raw_fd(),
            events: POLLIN,
            revents: 0,
        };
        unsafe { poll(&mut watched, 1, millis) > 0 }
    }

    fn read(&self) -> Result<Logged, LogError> {
        // Мутация живёт ровно здесь: ядру нужен буфер, в который оно пишет.
        let mut buffer = vec![0u8; BUFFER];
        match unsafe {
            recv(
                self.fd.as_raw_fd(),
                buffer.as_mut_ptr() as *mut c_void,
                BUFFER,
                0,
            )
        } {
            below if below < 0 => Err(LogError::from_errno(errno())),
            got => Ok(logged_of(&buffer[..got as usize])),
        }
    }

    /// Дескриптор — для ожидания снаружи (`reflex_os::scope::Cancel::readable`): нить журнала
    /// ждёт на паре «сокет + отмена» и затем принимает `recv(0)`, а не висит в `recv(500)`, не
    /// видя отмены (nevod#392, витнес 1).
    pub fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        std::os::fd::AsFd::as_fd(&self.fd)
    }

    /// Принять порцию, подождав не дольше `millis`. Пустой ответ — копий не было за срок. Дыра в
    /// номерах отдаётся буквой [`Taken::Lost`] перед копией, на которой обнаружена; `ENOBUFS` —
    /// отказом [`LogError::Overrun`].
    pub fn recv(&mut self, millis: c_int) -> Result<Vec<Taken>, LogError> {
        let fresh = match self.ready(millis) {
            false => Ok(Vec::new()),
            true => match self.read()? {
                Logged::Copies(copies) | Logged::Done(copies) => Ok(copies),
                Logged::Failed(code) => Err(LogError::Kernel(code)),
            },
        }?;
        let copies: Vec<Framed> = std::mem::take(&mut self.early)
            .into_iter()
            .chain(fresh)
            .collect();
        let (last, taken) = numbered(self.last, copies);
        self.last = last;
        Ok(taken)
    }
}

/// Копии с объявленными потерями между ними — чисто, по номерам. Копия без номера (группа без
/// `SEQ`) потерь не объявляет и номер не сдвигает.
fn numbered(last: Option<u32>, copies: Vec<Framed>) -> (Option<u32>, Vec<Taken>) {
    copies
        .into_iter()
        .fold((last, Vec::new()), |(last, taken), copy| {
            match copy.copy().seq {
                None => (last, taken.into_iter().chain([Taken::Copy(copy)]).collect()),
                Some(seq) => {
                    let lost = match missed(last, seq) {
                        0 => None,
                        missed => Some(Taken::Lost { missed }),
                    };
                    (
                        Some(seq),
                        taken
                            .into_iter()
                            .chain(lost)
                            .chain([Taken::Copy(copy)])
                            .collect(),
                    )
                }
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn numbered_copy(seq: Option<u32>) -> Framed {
        Framed::of(&crate::nflog::wire::numbered_frame(seq)).expect("кадр копии")
    }

    /// Потеря объявляется ПЕРЕД копией, на которой обнаружена, — между теми двумя, где её не было.
    #[test]
    fn a_loss_stands_between_the_copies_it_separates() {
        let (last, taken) = numbered(
            Some(4),
            vec![numbered_copy(Some(5)), numbered_copy(Some(8))],
        );
        assert_eq!(last, Some(8));
        assert_eq!(
            taken,
            vec![
                Taken::Copy(numbered_copy(Some(5))),
                Taken::Lost { missed: 2 },
                Taken::Copy(numbered_copy(Some(8))),
            ]
        );
    }

    /// Номера с дырами разной ширины и переходом через круг.
    fn sequence() -> Vec<Framed> {
        [
            u32::MAX - 5,
            u32::MAX - 4,
            u32::MAX - 1,
            u32::MAX,
            1,
            2,
            6,
            7,
        ]
        .into_iter()
        .map(|seq| numbered_copy(Some(seq)))
        .collect()
    }

    /// ЗАКОН: склейка по номерам — гомоморфизм свёртки. Ядро режет поток на порции как хочет, и
    /// итог не зависит от того, где прошёл разрез: помнить номер между порциями обязан приём.
    #[test]
    fn numbering_does_not_depend_on_how_the_kernel_batched() {
        let copies = sequence();
        let whole = numbered(None, copies.clone());
        (0..=copies.len()).for_each(|cut| {
            let (head, tail) = copies.split_at(cut);
            let (last, first) = numbered(None, head.to_vec());
            let (last, second) = numbered(last, tail.to_vec());
            assert_eq!(
                (last, first.into_iter().chain(second).collect::<Vec<_>>()),
                whole,
                "разрез после {cut}"
            );
        });
    }

    /// ЗАКОН: копии и объявленные потери в сумме — ровно пролёт номеров. Ничего не выдумано и
    /// ничего не потеряно молча.
    #[test]
    fn copies_and_losses_add_up_to_the_span() {
        let copies = sequence();
        let (_, taken) = numbered(None, copies.clone());
        let counted: u64 = taken
            .iter()
            .map(|t| match t {
                Taken::Copy(_) => 1,
                Taken::Lost { missed } => u64::from(*missed),
            })
            .sum();
        let span = u64::from(7u32.wrapping_sub(u32::MAX - 5)) + 1;
        assert_eq!(counted, span);
    }

    /// Без номеров потерь не видно — и не объявляется ничего ложного.
    #[test]
    fn copies_without_numbers_declare_nothing() {
        let (last, taken) = numbered(Some(4), vec![numbered_copy(None)]);
        assert_eq!(last, Some(4));
        assert_eq!(taken, vec![Taken::Copy(numbered_copy(None))]);
    }
}
