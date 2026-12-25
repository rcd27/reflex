//! Законы ловушки сигналов (nevod#392, срез 3): первый сигнал отменяет область, и ресурсы узнают
//! причину; второй завершает процесс с кодом 128+номер, назвав, на чём висело, — даже если тело
//! или уборка не смотрят на отмену вовсе; после области прежние обработчики на месте.
//!
//! Обработчик сигнала — состояние ПРОЦЕССА, а тесты в процессе бегут параллельно; потому каждый
//! случай — дочерний процесс (этот же бинарь, случай [`child`]), а сигнал — настоящий `kill(2)`.

use std::fmt;
use std::io::{BufRead, BufReader};
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use reflex_os::scope::{scope, trap, Exit, Resource, Signal, TrapError};

const CASE: &str = "REFLEX_SCOPE_SIGNAL_CASE";
const FOREVER: Duration = Duration::from_secs(3600);
const LIMIT: Duration = Duration::from_secs(5);

#[derive(Debug)]
struct Never;

impl fmt::Display for Never {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "не бывает")
    }
}

impl std::error::Error for Never {}

/// Ресурс, называющий исход области в stdout.
struct Told;

impl Resource for Told {
    const NAME: &'static str = "told";
    type Error = Never;
    fn release(self, exit: &Exit) -> Result<(), Never> {
        println!("исход {exit:?}");
        Ok(())
    }
}

/// Ресурс, чья уборка зависает и на отмену не смотрит.
struct Stuck;

impl Resource for Stuck {
    const NAME: &'static str = "застрявший";
    type Error = Never;
    fn release(self, _: &Exit) -> Result<(), Never> {
        println!("отдаю");
        std::thread::sleep(FOREVER);
        Ok(())
    }
}

/// Случаи дочернего процесса. В родительском прогоне переменной нет — тест пуст.
#[test]
fn child() {
    match std::env::var(CASE).as_deref() {
        Err(_) => (),
        Ok("тело-висит") => {
            let _outcome = scope(|s| {
                trap(s, &[Signal::Interrupt, Signal::Terminate]).map_err(|e| e.to_string())?;
                println!("готов");
                std::thread::sleep(FOREVER);
                Ok::<(), String>(())
            });
        }
        Ok("отмена") => {
            let outcome = scope(|s| {
                trap(s, &[Signal::Interrupt]).map_err(|e| e.to_string())?;
                let _told = s.hold(Told);
                println!("готов");
                let slept = s.cancel().sleep(FOREVER);
                println!("тело {slept:?}");
                Ok::<(), String>(())
            });
            println!("область {}", outcome.is_ok());
        }
        Ok("уборка-висит") => {
            let _outcome = scope(|s| {
                trap(s, &[Signal::Interrupt]).map_err(|e| e.to_string())?;
                let _stuck = s.hold(Stuck);
                println!("готов");
                let _slept = s.cancel().sleep(FOREVER);
                Ok::<(), String>(())
            });
        }
        Ok("после-области") => {
            let outcome = scope(|s| trap(s, &[Signal::Interrupt]).map_err(|e| e.to_string()));
            println!("область {}", outcome.is_ok());
            let _raised = unsafe { libc::raise(libc::SIGINT) };
            println!("пережил сигнал после области");
        }
        Ok("вторая-ловушка") => {
            let outcome = scope(|s| {
                trap(s, &[Signal::Interrupt]).map_err(|e| format!("{e:?}"))?;
                let second = trap(s, &[Signal::Interrupt]);
                Ok::<bool, String>(matches!(second, Err(TrapError::Busy)))
            });
            println!("вторая отвергнута {}", matches!(outcome, Ok(true)));
            let again = scope(|s| trap(s, &[Signal::Interrupt]).map(|()| true));
            println!("после области ставится {}", matches!(again, Ok(true)));
        }
        Ok(other) => panic!("неизвестный случай {other}"),
    }
}

/// Запущенный случай: процесс и его stdout построчно.
struct Case {
    process: Child,
    lines: mpsc::Receiver<String>,
}

/// Запустить случай. Провал запуска не глушится: молчаливый пропуск сделал бы витнес украшением.
fn started(case: &str) -> Case {
    let exe = std::env::current_exe().expect("путь бинаря теста");
    let spawned = Command::new(exe)
        .args(["child", "--exact", "--nocapture", "--test-threads=1"])
        .env(CASE, case)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    read(spawned.expect("дочерний процесс не запустился — витнес не предъявлен"))
}

/// stdout — читающей нити, до первого ожидания строки: иначе полный канал повесил бы ребёнка.
fn read(mut process: Child) -> Case {
    let stdout = process.stdout.take().expect("stdout перехвачен");
    let (send, lines) = mpsc::sync_channel(64);
    let _reader = std::thread::spawn(move || {
        BufReader::new(stdout)
            .lines()
            .map_while(Result::ok)
            .try_for_each(|line| send.send(line))
    });
    Case { process, lines }
}

impl Case {
    /// Ждать строку, не дольше границы.
    fn awaits(&self, wanted: &str) -> bool {
        let until = Instant::now() + LIMIT;
        std::iter::from_fn(|| {
            let left = until.saturating_duration_since(Instant::now());
            self.lines.recv_timeout(left).ok()
        })
        .any(|line| line.ends_with(wanted))
    }

    fn signal(&self, number: libc::c_int) {
        let pid = libc::pid_t::try_from(self.process.id()).expect("pid влезает");
        let rc = unsafe { libc::kill(pid, number) };
        assert_eq!(rc, 0, "kill не доставлен");
    }

    /// Жив ли процесс спустя `after`.
    fn alive_after(&mut self, after: Duration) -> bool {
        std::thread::sleep(after);
        matches!(self.process.try_wait(), Ok(None))
    }

    /// Дождаться выхода не дольше границы; не вышел — убить и сказать, что закон нарушен.
    fn exited(&mut self) -> ExitStatus {
        let until = Instant::now() + LIMIT;
        let status = std::iter::from_fn(|| {
            std::thread::sleep(Duration::from_millis(10));
            Some(self.process.try_wait())
        })
        .find_map(|polled| match polled {
            Ok(Some(status)) => Some(Some(status)),
            Ok(None) if Instant::now() < until => None,
            Ok(None) | Err(_) => Some(None),
        })
        .flatten();
        status.unwrap_or_else(|| {
            let _killed = self.process.kill();
            panic!("процесс не вышел за {LIMIT:?}")
        })
    }

    fn stderr(&mut self) -> String {
        self.process
            .stderr
            .take()
            .and_then(|err| std::io::read_to_string(err).ok())
            .unwrap_or_default()
    }

    /// Остаток stdout после выхода: читающая нить допишет его, увидев конец потока.
    fn rest(&self) -> Vec<String> {
        std::iter::from_fn(|| self.lines.recv_timeout(Duration::from_millis(500)).ok()).collect()
    }
}

// L10: тело на отмену не смотрит. Первый сигнал процесс не убивает (только отменяет), второй —
// выход с кодом 128+SIGINT и словами, что висело тело.
#[test]
fn the_second_signal_exits_even_when_the_body_ignores_cancellation() {
    let mut case = started("тело-висит");
    assert!(case.awaits("готов"), "случай не дошёл до тела");
    case.signal(libc::SIGINT);
    assert!(
        case.alive_after(Duration::from_millis(300)),
        "первый сигнал убил процесс"
    );
    case.signal(libc::SIGINT);
    let status = case.exited();
    assert_eq!(status.code(), Some(128 + libc::SIGINT));
    let said = case.stderr();
    assert!(said.contains("висело: тело области"), "stderr: {said}");
}

// L10: номер в коде выхода — того сигнала, что пришёл вторым.
#[test]
fn the_exit_code_names_the_second_signal() {
    let mut case = started("тело-висит");
    assert!(case.awaits("готов"));
    case.signal(libc::SIGINT);
    assert!(case.alive_after(Duration::from_millis(300)));
    case.signal(libc::SIGTERM);
    assert_eq!(case.exited().code(), Some(128 + libc::SIGTERM));
}

// L10: уборка зависла и на отмену не смотрит — второй сигнал выводит и из неё, назвав ресурс.
#[test]
fn the_second_signal_exits_a_stuck_release_and_names_it() {
    let mut case = started("уборка-висит");
    assert!(case.awaits("готов"));
    case.signal(libc::SIGINT);
    assert!(case.awaits("отдаю"), "первый сигнал не довёл до уборки");
    case.signal(libc::SIGINT);
    assert_eq!(case.exited().code(), Some(128 + libc::SIGINT));
    let said = case.stderr();
    assert!(said.contains("висело: застрявший"), "stderr: {said}");
}

// Первый сигнал отменяет область: тело просыпается, ресурс получает причину, процесс выходит сам.
#[test]
fn the_first_signal_cancels_the_scope_with_its_reason() {
    let mut case = started("отмена");
    assert!(case.awaits("готов"));
    case.signal(libc::SIGINT);
    assert!(
        case.exited().success(),
        "процесс не вышел сам после первого сигнала"
    );
    let rest = case.rest();
    assert!(said(&rest, "тело Cancelled(Signal(Interrupt))"), "{rest:?}");
    assert!(
        said(&rest, "исход Cancelled(Signal(Interrupt))"),
        "{rest:?}"
    );
    assert!(said(&rest, "область true"), "{rest:?}");
}

// После области прежний обработчик на месте: SIGINT снова убивает процесс по умолчанию.
#[test]
fn after_the_scope_the_previous_handlers_are_back() {
    let mut case = started("после-области");
    assert!(case.awaits("область true"));
    let status = case.exited();
    assert_eq!(status.signal(), Some(libc::SIGINT), "статус {status:?}");
}

// Ловушка одна на процесс: вторая отвергнута, после области ставится снова.
#[test]
fn one_trap_per_process_and_it_is_given_back() {
    let mut case = started("вторая-ловушка");
    assert!(case.exited().success());
    let rest = case.rest();
    assert!(said(&rest, "вторая отвергнута true"), "{rest:?}");
    assert!(said(&rest, "после области ставится true"), "{rest:?}");
}

/// Строка случая сказана. По окончанию, а не равенством: харнесс печатает `test child ... ` без
/// перевода строки, и первая строка случая приклеивается к нему.
fn said(lines: &[String], wanted: &str) -> bool {
    lines.iter().any(|line| line.ends_with(wanted))
}
