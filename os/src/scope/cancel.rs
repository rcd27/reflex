//! Отмена области: ПО УРОВНЮ, с причиной, с дескриптором для `poll`.
//!
//! По уровню, а не по фронту (канон Trio, `reference-core.rst:409-437`): взведённая отмена не
//! опускается никогда, и каждое следующее ожидание возвращается сразу. По фронту уборка, начавшая
//! ждать ПОСЛЕ события, ждала бы вечно — того события, что уже прошло.
//!
//! Блокирующий вызов отменой не прерывается (`_threads.py:301` у Trio, `JoinHandle::abort` у tokio —
//! то же признание). Потому у отмены есть eventfd, и ожидания нитей идут через [`Cancel::readable`]:
//! `poll` на паре «свой дескриптор + дескриптор отмены». eventfd пишется один раз и не читается
//! никем — он остаётся читаемым, и это и есть уровень, выраженный ядром. Голый `close(fd)` из
//! соседней нити вместо этого не годится: зависший `recv` на Linux от него не просыпается, а номер
//! дескриптора тем временем может достаться другому.

use std::fmt;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use super::{locked, Signal};

/// Почему область отменена. Первая причина остаётся: следующие взводы её не перетирают.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// Тело кончилось — нити отпускаются.
    Closing,
    /// Нить с этим именем кончилась ошибкой или паникой — соседи не работают на мёртвое дело.
    Sibling(&'static str),
    /// Человек попросил уйти.
    Signal(Signal),
}

/// Исход ожидания дескриптора.
#[derive(Debug)]
pub enum Wait {
    /// Дескриптор читаем, отмены нет.
    Ready,
    /// Отменено. Дескриптор не тронут: что в нём лежало, лежит и дальше.
    Cancelled(Reason),
    /// Срок вышел.
    Elapsed,
    Failed(io::Error),
}

/// Исход сна.
#[derive(Debug)]
pub enum Slept {
    Elapsed,
    Cancelled(Reason),
    Failed(io::Error),
}

/// Отмена, разделяемая областью и её нитями.
#[derive(Clone)]
pub struct Cancel {
    inner: Arc<Inner>,
}

struct Inner {
    reason: Mutex<Option<Reason>>,
    raised: OwnedFd,
}

impl Cancel {
    pub(super) fn new() -> io::Result<Cancel> {
        let raw = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        match raw < 0 {
            true => Err(io::Error::last_os_error()),
            false => Ok(Cancel {
                inner: Arc::new(Inner {
                    reason: Mutex::new(None),
                    // Свежий дескриптор от `eventfd`, ничей больше.
                    raised: unsafe { OwnedFd::from_raw_fd(raw) },
                }),
            }),
        }
    }

    /// Взвести. `true` — эта причина первая и стала причиной области.
    pub fn raise(&self, reason: Reason) -> bool {
        claimed(locked(&self.inner.reason), reason)
            .then(|| self.signalled())
            .is_some()
    }

    /// Причина, если отменено.
    pub fn reason(&self) -> Option<Reason> {
        *locked(&self.inner.reason)
    }

    /// Дескриптор отмены — для своего `poll` или `AsyncFd`. Читаем с момента взвода и навсегда.
    pub fn fd(&self) -> BorrowedFd<'_> {
        self.inner.raised.as_fd()
    }

    /// Ждать, пока `fd` станет читаем, но не дольше `within`. Отмена — первой: если готовы оба,
    /// исход — отмена, и дескриптор не тронут.
    pub fn readable(&self, fd: BorrowedFd<'_>, within: Duration) -> Wait {
        match self.polled(Some(fd), within) {
            Polled::Cancelled(reason) => Wait::Cancelled(reason),
            Polled::Ready => Wait::Ready,
            Polled::Elapsed => Wait::Elapsed,
            Polled::Failed(e) => Wait::Failed(e),
        }
    }

    /// Спать `within`, просыпаясь на отмену.
    pub fn sleep(&self, within: Duration) -> Slept {
        match self.polled(None, within) {
            Polled::Cancelled(reason) => Slept::Cancelled(reason),
            Polled::Ready | Polled::Elapsed => Slept::Elapsed,
            Polled::Failed(e) => Slept::Failed(e),
        }
    }

    /// Записать в eventfd. Счётчик ненулевой — дескриптор читаем; читать его не будет никто.
    fn signalled(&self) {
        let one = 1u64.to_ne_bytes();
        let _written = unsafe {
            libc::write(
                self.inner.raised.as_raw_fd(),
                one.as_ptr() as *const libc::c_void,
                one.len(),
            )
        };
    }

    /// `poll` до срока; прерванный сигналом — повторяется с остатком срока, а не считается сроком.
    fn polled(&self, fd: Option<BorrowedFd<'_>>, within: Duration) -> Polled {
        let until = Instant::now() + within;
        std::iter::repeat(())
            .find_map(|()| {
                self.reason().map(Polled::Cancelled).or_else(|| {
                    let left = until.saturating_duration_since(Instant::now());
                    match self.once(fd, left) {
                        Ok(Some(polled)) => Some(polled),
                        Ok(None) => None,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => None,
                        Err(e) => Some(Polled::Failed(e)),
                    }
                })
            })
            .unwrap_or(Polled::Elapsed)
    }

    /// Один `poll`. `Ok(None)` — проснулись на отмену: исход скажет перечитка причины.
    fn once(&self, fd: Option<BorrowedFd<'_>>, left: Duration) -> io::Result<Option<Polled>> {
        // Округление вверх: остаток меньше миллисекунды дал бы таймаут 0 и пустой виток.
        let ms = i32::try_from(left.as_micros().div_ceil(1000)).unwrap_or(i32::MAX);
        let watched: Vec<libc::pollfd> = std::iter::once(self.fd())
            .chain(fd)
            .map(|fd| libc::pollfd {
                fd: fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        // Край FFI: poll(2) пишет revents В буфер, потому он изменяем.
        let mut slots = watched;
        let rc = unsafe { libc::poll(slots.as_mut_ptr(), slots.len() as libc::nfds_t, ms) };
        let ready = |slot: &libc::pollfd| slot.revents != 0;
        match rc {
            rc if rc < 0 => Err(io::Error::last_os_error()),
            0 => Ok(Some(Polled::Elapsed)),
            _ready if slots.first().is_some_and(ready) => Ok(None),
            _ready => Ok(Some(Polled::Ready)),
        }
    }
}

impl fmt::Debug for Cancel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Cancel").field(&self.reason()).finish()
    }
}

/// Занять пустую причину под одним захватом замка: проверка и запись врозь пропустили бы между
/// собой соседний взвод, и первой осталась бы вторая причина.
fn claimed(mut slot: MutexGuard<'_, Option<Reason>>, reason: Reason) -> bool {
    slot.is_none().then(|| *slot = Some(reason)).is_some()
}

enum Polled {
    Cancelled(Reason),
    Ready,
    Elapsed,
    Failed(io::Error),
}
