//! Сигналы — ресурс корневой области. Первый сигнал взводит отмену ([`Reason::Signal`]); второй
//! завершает процесс сразу, назвав, на чём висим.
//!
//! Второй сигнал исполняет САМ обработчик (`write` + `_exit` — оба async-signal-safe), а не нить:
//! выход не зависит ни от одной нити процесса, в том числе от нити сигналов и от кода отмены, в
//! котором может сидеть ошибка. Это безопасно по построению ресурсов, а не по удаче: у каждого
//! экземпляра есть путь смерти (журнал на диске, ядро, снимающее таблицу и замок) — выход без
//! уборки оставляет то же, что `kill -9`, и это уже покрыто.
//!
//! Первый доставляется через self-pipe, а не `signalfd`: тот требует заблокировать сигнал во ВСЕХ
//! нитях до их рождения (`_ki.py:35-67` у Trio — почему маска нити не годится), а нити рантайма и
//! библиотек рождаются, не спросив нас.
//!
//! Обработчики — состояние процесса, потому ловушка одна на процесс: вторая отказывает
//! ([`TrapError::Busy`]). Освобождение возвращает прежние обработчики — после области сигнал снова
//! делает то, что делал до неё.

use std::fmt;
use std::io;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, AtomicUsize, Ordering};
use std::time::Duration;

use libc::c_int;

use super::{Cancel, Exit, Reason, Resource, Scope, Wait};

/// Сигнал, который ловушка умеет ловить.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signal {
    Interrupt,
    Terminate,
    Hangup,
}

impl Signal {
    pub fn number(self) -> c_int {
        match self {
            Signal::Interrupt => libc::SIGINT,
            Signal::Terminate => libc::SIGTERM,
            Signal::Hangup => libc::SIGHUP,
        }
    }

    fn of(number: c_int) -> Option<Signal> {
        [Signal::Interrupt, Signal::Terminate, Signal::Hangup]
            .into_iter()
            .find(|signal| signal.number() == number)
    }
}

#[derive(Debug)]
pub enum TrapError {
    /// Ловушка в процессе уже стоит.
    Busy,
    Pipe(io::Error),
    Install(Signal, io::Error),
    Spawn(io::Error),
}

impl fmt::Display for TrapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TrapError::Busy => write!(f, "ловушка сигналов в процессе уже стоит"),
            TrapError::Pipe(e) => write!(f, "канал сигналов не открылся: {e}"),
            TrapError::Install(signal, e) => write!(f, "обработчик {signal:?} не встал: {e}"),
            TrapError::Spawn(e) => write!(f, "нить сигналов не запустилась: {e}"),
        }
    }
}

impl std::error::Error for TrapError {}

/// Поставить ловушку в область: сигналы ловятся, пока область жива, включая всю её уборку.
/// Звать первым — тогда ловушка отдаётся последней, и второй сигнал выводит и из зависшей уборки.
pub fn trap<'scope, 'env>(
    scope: &'scope Scope<'scope, 'env>,
    signals: &[Signal],
) -> Result<(), TrapError> {
    INSTALLED
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .map_err(|_| TrapError::Busy)?;
    let (read, write) = piped().map_err(|e| {
        INSTALLED.store(false, Ordering::SeqCst);
        TrapError::Pipe(e)
    })?;
    COUNT.store(0, Ordering::SeqCst);
    WRITE.store(write.as_raw_fd(), Ordering::SeqCst);
    let installed = installed(signals);
    let trapped = Trapped {
        previous: installed
            .iter()
            .filter_map(|i| i.as_ref().ok())
            .copied()
            .collect(),
        _write: write,
    };
    // Ресурс в области ДО разбора ошибок: вставшие обработчики вернёт его освобождение.
    let _held = scope.hold(trapped);
    installed
        .into_iter()
        .find_map(Result::err)
        .map_or(Ok(()), Err)?;
    scope
        .spawn("сигналы", move |cancel| watched(&cancel, read))
        .map_err(TrapError::Spawn)
}

/// Нить сигналов: дождаться первого и взвести отмену. Отмена взведена — работа нити кончена:
/// второй сигнал исполняет обработчик, не она.
fn watched(cancel: &Cancel, read: OwnedFd) -> Result<(), io::Error> {
    std::iter::repeat(())
        .find_map(|()| match cancel.readable(read.as_fd(), WATCH) {
            Wait::Ready => {
                drained(&read)
                    .into_iter()
                    .filter_map(Signal::of)
                    .for_each(|signal| {
                        let _first = cancel.raise(Reason::Signal(signal));
                    });
                None
            }
            Wait::Elapsed => None,
            Wait::Cancelled(_) => Some(Ok(())),
            Wait::Failed(e) => Some(Err(e)),
        })
        .unwrap_or(Ok(()))
}

const WATCH: Duration = Duration::from_secs(3600);

/// Номера сигналов из канала — до опустения (канал неблокирующий).
fn drained(read: &OwnedFd) -> Vec<c_int> {
    std::iter::from_fn(|| {
        let byte = [0u8; 1];
        // Край FFI: read(2) пишет В буфер, потому он изменяем.
        let mut got = byte;
        let rc = unsafe { libc::read(read.as_raw_fd(), got.as_mut_ptr() as *mut libc::c_void, 1) };
        (rc == 1).then(|| c_int::from(got[0]))
    })
    .collect()
}

/// Обработчик, вставший на сигнал, и прежний — его вернёт освобождение.
#[derive(Clone, Copy)]
struct Previous {
    signal: Signal,
    action: libc::sigaction,
}

/// Поставить обработчик на каждый сигнал. Вставшие — с прежними, не вставший — с причиной.
fn installed(signals: &[Signal]) -> Vec<Result<Previous, TrapError>> {
    signals
        .iter()
        .map(|&signal| {
            let action = libc::sigaction {
                sa_sigaction: caught as extern "C" fn(c_int) as libc::sighandler_t,
                sa_mask: empty_set(),
                sa_flags: libc::SA_RESTART,
                sa_restorer: None,
            };
            let before = unsafe { std::mem::zeroed::<libc::sigaction>() };
            // Край FFI: sigaction(2) пишет прежний обработчик В буфер, потому он изменяем.
            let mut previous = before;
            let rc = unsafe { libc::sigaction(signal.number(), &action, &mut previous) };
            match rc == 0 {
                true => Ok(Previous {
                    signal,
                    action: previous,
                }),
                false => Err(TrapError::Install(signal, io::Error::last_os_error())),
            }
        })
        .collect()
}

fn empty_set() -> libc::sigset_t {
    let blank = unsafe { std::mem::zeroed::<libc::sigset_t>() };
    // Край FFI: sigemptyset(3) пишет В набор, потому он изменяем.
    let mut set = blank;
    let _emptied = unsafe { libc::sigemptyset(&mut set) };
    set
}

/// Канал сигналов: оба конца неблокирующие — обработчик не должен ждать никогда.
fn piped() -> io::Result<(OwnedFd, OwnedFd)> {
    let ends = [0 as c_int; 2];
    // Край FFI: pipe2(2) пишет пару дескрипторов В буфер, потому он изменяем.
    let mut fds = ends;
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) };
    match rc == 0 {
        // Свежие дескрипторы от `pipe2`, ничьи больше.
        true => Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }),
        false => Err(io::Error::last_os_error()),
    }
}

/// Ловушка как ресурс области: отдать — вернуть прежние обработчики и закрыть канал.
struct Trapped {
    previous: Vec<Previous>,
    _write: OwnedFd,
}

#[derive(Debug)]
pub struct Untrapped(Vec<(Signal, io::Error)>);

impl fmt::Display for Untrapped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "прежние обработчики не вернулись: {:?}", self.0)
    }
}

impl std::error::Error for Untrapped {}

impl Resource for Trapped {
    const NAME: &'static str = "сигналы";
    type Error = Untrapped;

    /// Обработчики — первыми: пока они наши, обработчик может писать в канал, и закрыть его раньше
    /// значило бы отдать номер дескриптора чужому под запись.
    fn release(self, _: &Exit) -> Result<(), Untrapped> {
        let failed: Vec<(Signal, io::Error)> = self
            .previous
            .iter()
            .rev()
            .filter_map(|p| {
                let rc =
                    unsafe { libc::sigaction(p.signal.number(), &p.action, std::ptr::null_mut()) };
                (rc != 0).then(|| (p.signal, io::Error::last_os_error()))
            })
            .collect();
        WRITE.store(-1, Ordering::SeqCst);
        COUNT.store(0, Ordering::SeqCst);
        INSTALLED.store(false, Ordering::SeqCst);
        match failed.is_empty() {
            true => Ok(()),
            false => Err(Untrapped(failed)),
        }
    }
}

/// Ловушка стоит.
static INSTALLED: AtomicBool = AtomicBool::new(false);
/// Пишущий конец канала; `-1` — ловушки нет.
static WRITE: AtomicI32 = AtomicI32::new(-1);
/// Сколько сигналов поймано.
static COUNT: AtomicUsize = AtomicUsize::new(0);

/// Что область отдаёт прямо сейчас — для слов второго сигнала. Атомики, а не строка под замком:
/// читает их обработчик, а замок в обработчике — взаимная блокировка с прерванной им нитью.
/// Разорванное чтение (имя меняется в момент сигнала) даёт перемешанные байты, не неопределённое
/// поведение.
static NOW: [AtomicU8; NOW_MAX] = [const { AtomicU8::new(0) }; NOW_MAX];
static NOW_LEN: AtomicUsize = AtomicUsize::new(0);
const NOW_MAX: usize = 64;

/// Область начала отдавать `name`; пустое — не отдаёт ничего.
pub(super) fn releasing(name: &str) {
    NOW_LEN.store(0, Ordering::SeqCst);
    let bytes = name.as_bytes();
    let kept = bytes.len().min(NOW_MAX);
    bytes
        .iter()
        .take(kept)
        .zip(NOW.iter())
        .for_each(|(byte, slot)| slot.store(*byte, Ordering::SeqCst));
    NOW_LEN.store(kept, Ordering::SeqCst);
}

const SECOND: &[u8] =
    "\nвторой сигнал: выход без уборки, приберёт путь смерти ресурсов; висело: ".as_bytes();
const BODY: &[u8] = "тело области".as_bytes();

/// Обработчик. Только async-signal-safe: атомики, `write`, `_exit`. errno прерванной нити
/// сохраняется — `write` его портит, а нить могла как раз его читать.
extern "C" fn caught(number: c_int) {
    let saved = unsafe { *libc::__errno_location() };
    let nth = COUNT.fetch_add(1, Ordering::SeqCst) + 1;
    match nth {
        1 => {
            let byte = [u8::try_from(number).unwrap_or(0)];
            let _sent =
                unsafe { libc::write(WRITE.load(Ordering::SeqCst), byte.as_ptr().cast(), 1) };
        }
        _second => {
            let len = NOW_LEN.load(Ordering::SeqCst).min(NOW_MAX);
            let now: [u8; NOW_MAX] = std::array::from_fn(|i| NOW[i].load(Ordering::SeqCst));
            let named: &[u8] = match len {
                0 => BODY,
                len => &now[..len],
            };
            [SECOND, named, b"\n"].iter().for_each(|part| {
                let _said = unsafe { libc::write(2, part.as_ptr().cast(), part.len()) };
            });
            unsafe { libc::_exit(128 + number) }
        }
    }
    unsafe { *libc::__errno_location() = saved };
}
