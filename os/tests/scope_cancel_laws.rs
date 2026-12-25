//! Законы отмены и нитей области (nevod#392, срез 2): ни одна нить не переживает область, отмена
//! взводится ДО `join` и будит нить, ждущую на живом сокете; нить, кончившаяся ошибкой или
//! паникой, отменяет соседей и попадает в отчёт; отмена по уровню — взведённая не опускается.
//!
//! Повисание здесь — не «долгий тест», а провал закона: каждая область гоняется под границей
//! времени [`bounded`], и мутант «`join` до взвода» краснеет, а не вешает прогон.

use std::fmt;
use std::net::UdpSocket;
use std::os::fd::AsFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use reflex_os::scope::{scope, Exit, Fault, Reason, Resource, Slept, Unreleased, Why};

const FOREVER: Duration = Duration::from_secs(3600);
const LIMIT: Duration = Duration::from_secs(5);

type Diary = Arc<Mutex<Vec<String>>>;

fn wrote(diary: &Diary, line: String) {
    diary.lock().map(|mut seen| seen.push(line)).unwrap_or(());
}

fn seen(diary: &Diary) -> Vec<String> {
    diary.lock().map(|seen| seen.clone()).unwrap_or_default()
}

/// Выполнить под границей времени: не уложилось — закон нарушен. Повисшую нить не дождаться по
/// определению, её дескриптор брошен намеренно.
fn bounded<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    let (done, result) = mpsc::sync_channel(1);
    let _runner = std::thread::spawn(move || done.send(work()));
    result
        .recv_timeout(LIMIT)
        .unwrap_or_else(|_| panic!("область повисла дольше {LIMIT:?}"))
}

#[derive(Debug)]
struct Broke(&'static str);

impl fmt::Display for Broke {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} сломался", self.0)
    }
}

impl std::error::Error for Broke {}

/// Ресурс, записывающий в дневник своё освобождение и исход области.
struct Noted {
    name: &'static str,
    diary: Diary,
}

impl Resource for Noted {
    const NAME: &'static str = "noted";
    type Error = Broke;
    fn release(self, exit: &Exit) -> Result<(), Broke> {
        wrote(&self.diary, format!("{} {exit:?}", self.name));
        Ok(())
    }
}

fn spoken(unreleased: &[Unreleased]) -> Vec<String> {
    unreleased
        .iter()
        .map(|u| match &u.why {
            Why::Refused(e) => format!("{}: отказ: {e}", u.name),
            Why::Failed(e) => format!("{}: сбой: {e}", u.name),
            Why::Panicked(text) => format!("{}: паника: {text}", u.name),
            Why::Lost => format!("{}: потерян", u.name),
        })
        .collect()
}

// L6: нить, ждущая отмены, просыпается к концу тела, и область возвращается только после неё.
#[test]
fn closing_wakes_a_waiting_thread_and_scope_returns_after_it() {
    let finished = Arc::new(AtomicBool::new(false));
    let diary = Diary::default();
    let (flag, notes) = (Arc::clone(&finished), Arc::clone(&diary));
    let outcome = bounded(move || {
        scope(|s| {
            s.spawn("ждущая", move |cancel| {
                let woke = cancel.sleep(FOREVER);
                wrote(&notes, format!("{woke:?}"));
                flag.store(true, Ordering::SeqCst);
                Ok::<(), Broke>(())
            })
            .map_err(|e| e.to_string())
        })
        .map_err(|f| format!("{f:?}"))
    });
    assert_eq!(outcome, Ok(()));
    assert!(
        finished.load(Ordering::SeqCst),
        "область вернулась раньше нити"
    );
    assert_eq!(seen(&diary), vec!["Cancelled(Closing)"]);
}

// L2 для нитей: нить — слот в том же стеке; взятое после неё отдаётся до её `join`, взятое до —
// после.
#[test]
fn a_thread_is_joined_at_its_place_in_reverse_order() {
    let diary = Diary::default();
    let notes = Arc::clone(&diary);
    let outcome = bounded(move || {
        scope(|s| {
            let _a = s.hold(Noted {
                name: "a",
                diary: Arc::clone(&notes),
            });
            let mine = Arc::clone(&notes);
            s.spawn("нить", move |cancel| {
                let _woke = cancel.sleep(FOREVER);
                wrote(&mine, "нить".to_owned());
                Ok::<(), Broke>(())
            })
            .map_err(|e| e.to_string())?;
            let _b = s.hold(Noted {
                name: "b",
                diary: Arc::clone(&notes),
            });
            Ok::<(), String>(())
        })
        .is_ok()
    });
    assert!(outcome);
    assert_eq!(seen(&diary), vec!["b Completed", "нить", "a Completed"]);
}

// L6: нить кончилась ошибкой — соседняя нить и тело видят отмену с её именем, ресурсы получают
// исход «отменено», а ошибка нити — в отчёте, не потеряна.
#[test]
fn a_failed_thread_cancels_siblings_and_body_and_is_reported() {
    let diary = Diary::default();
    let notes = Arc::clone(&diary);
    let outcome = bounded(move || {
        scope(|s| {
            let _r = s.hold(Noted {
                name: "ресурс",
                diary: Arc::clone(&notes),
            });
            let neighbour = Arc::clone(&notes);
            s.spawn("соседка", move |cancel| {
                let woke = cancel.sleep(FOREVER);
                wrote(&neighbour, format!("соседка {woke:?}"));
                Ok::<(), Broke>(())
            })
            .map_err(|e| e.to_string())?;
            s.spawn("журнал", |_cancel| Err(Broke("журнал")))
                .map_err(|e| e.to_string())?;
            let body = s.cancel().sleep(LIMIT);
            wrote(&notes, format!("тело {body:?}"));
            Ok::<(), String>(())
        })
        .map_err(|f| spoken(f.unreleased()))
    });
    let lines = seen(&diary);
    assert!(
        lines.contains(&"тело Cancelled(Sibling(\"журнал\"))".to_owned()),
        "{lines:?}"
    );
    assert!(
        lines.contains(&"соседка Cancelled(Sibling(\"журнал\"))".to_owned()),
        "{lines:?}"
    );
    assert!(
        lines.contains(&"ресурс Cancelled(Sibling(\"журнал\"))".to_owned()),
        "{lines:?}"
    );
    assert_eq!(
        outcome,
        Err(vec!["журнал: сбой: журнал сломался".to_owned()])
    );
}

// L6: паника нити — то же, что ошибка: соседям отмена, в отчёт — текст паники; область не падает.
#[test]
fn a_panicking_thread_cancels_and_is_reported() {
    let outcome = bounded(|| {
        scope(|s| {
            s.spawn("паникёр", |_cancel| -> Result<(), Broke> {
                panic!("нить упала")
            })
            .map_err(|e| e.to_string())?;
            let body = s.cancel().sleep(LIMIT);
            Ok::<String, String>(format!("{body:?}"))
        })
    });
    match outcome {
        Err(Fault::Dirty { value, unreleased }) => {
            assert_eq!(value, "Cancelled(Sibling(\"паникёр\"))");
            assert_eq!(spoken(&unreleased), vec!["паникёр: паника: нить упала"]);
        }
        other => panic!("ждали Dirty: {other:?}"),
    }
}

// L7: отмена по уровню — каждое следующее ожидание возвращается сразу, дескриптор отмены читаем
// снова и снова, первая причина не перетирается.
#[test]
fn cancellation_is_level_triggered_and_keeps_its_first_reason() {
    let outcome = bounded(|| {
        scope(|s| {
            s.spawn("первая", |_cancel| Err(Broke("первая")))
                .map_err(|e| e.to_string())?;
            let _first = s.cancel().sleep(LIMIT);
            let started = Instant::now();
            let again: Vec<String> = (0..3)
                .map(|_| format!("{:?}", s.cancel().sleep(FOREVER)))
                .collect();
            let fast = started.elapsed() < Duration::from_secs(1);
            let polls: Vec<bool> = (0..3).map(|_| readable_now(s.cancel().fd())).collect();
            let overwritten = s.cancel().raise(Reason::Closing);
            Ok::<_, String>((again, fast, polls, overwritten, s.cancel().reason()))
        })
    });
    match outcome {
        Err(Fault::Dirty { value, .. }) => {
            let (again, fast, polls, overwritten, reason) = value;
            assert_eq!(again, vec!["Cancelled(Sibling(\"первая\"))"; 3]);
            assert!(fast, "повторное ожидание не вернулось сразу");
            assert_eq!(polls, vec![true; 3], "дескриптор отмены опустился");
            assert!(!overwritten, "второй взвод назвался первым");
            assert_eq!(reason, Some(Reason::Sibling("первая")));
        }
        other => panic!("ждали Dirty: {other:?}"),
    }
}

fn readable_now(fd: std::os::fd::BorrowedFd<'_>) -> bool {
    let watched = [libc::pollfd {
        fd: std::os::fd::AsRawFd::as_raw_fd(&fd),
        events: libc::POLLIN,
        revents: 0,
    }];
    // Край FFI: poll(2) пишет revents В буфер, потому он изменяем.
    let mut slots = watched;
    let rc = unsafe { libc::poll(slots.as_mut_ptr(), 1, 0) };
    rc == 1
}

fn pair() -> (UdpSocket, UdpSocket) {
    let to = UdpSocket::bind("127.0.0.1:0").expect("сокет приёма");
    let from = UdpSocket::bind("127.0.0.1:0").expect("сокет отправки");
    let address = to.local_addr().expect("адрес приёма");
    from.connect(address).expect("connect");
    (to, from)
}

// L8: нить, ждущая на живом сокете без данных, просыпается к концу тела не дольше границы.
#[test]
fn a_thread_waiting_on_a_live_socket_wakes_on_closing() {
    let (to, _from) = pair();
    let diary = Diary::default();
    let notes = Arc::clone(&diary);
    let took = bounded(move || {
        let started = Instant::now();
        let outcome = scope(|s| {
            s.spawn("приём", move |cancel| {
                let waited = cancel.readable(to.as_fd(), FOREVER);
                wrote(&notes, format!("{waited:?}"));
                Ok::<(), Broke>(())
            })
            .map_err(|e| e.to_string())?;
            std::thread::sleep(Duration::from_millis(50));
            Ok::<(), String>(())
        });
        (outcome.is_ok(), started.elapsed())
    });
    assert!(took.0);
    assert!(
        took.1 < Duration::from_secs(1),
        "нить будилась {:?}",
        took.1
    );
    assert_eq!(seen(&diary), vec!["Cancelled(Closing)"]);
}

// L8: отмена — первой. Данные в сокете есть, отмена взведена: исход — отмена, и данные не тронуты.
// Без отмены те же данные — «готов», без данных — «срок вышел».
#[test]
fn cancellation_wins_and_leaves_the_socket_untouched() {
    let (to, from) = pair();
    let outcome = bounded(move || {
        scope(|s| {
            let quiet = s.cancel().readable(to.as_fd(), Duration::from_millis(30));
            from.send(b"datagram").map_err(|e| e.to_string())?;
            let ready = s.cancel().readable(to.as_fd(), LIMIT);
            s.spawn("взвод", |_cancel| Err(Broke("взвод")))
                .map_err(|e| e.to_string())?;
            let _raised = s.cancel().sleep(LIMIT);
            let cancelled = s.cancel().readable(to.as_fd(), LIMIT);
            let buffer = [0u8; 16];
            // Край сокета: recv пишет В буфер, потому он изменяем.
            let mut received = buffer;
            to.set_nonblocking(true).map_err(|e| e.to_string())?;
            let got = to.recv(&mut received).map_err(|e| e.to_string())?;
            Ok::<_, String>((
                format!("{quiet:?}"),
                format!("{ready:?}"),
                format!("{cancelled:?}"),
                received[..got].to_vec(),
            ))
        })
    });
    match outcome {
        Err(Fault::Dirty { value, .. }) => {
            let (quiet, ready, cancelled, data) = value;
            assert_eq!(quiet, "Elapsed");
            assert_eq!(ready, "Ready");
            assert_eq!(cancelled, "Cancelled(Sibling(\"взвод\"))");
            assert_eq!(data, b"datagram", "отменённое ожидание тронуло сокет");
        }
        other => panic!("ждали Dirty: {other:?}"),
    }
}

// Исход тела, кончившегося без отмены, — «завершено», а не «отменено закрытием»: взвод
// `Closing` делается ПОСЛЕ снятия исхода.
#[test]
fn closing_is_not_the_exit_of_a_clean_body() {
    let diary = Diary::default();
    let notes = Arc::clone(&diary);
    let outcome = bounded(move || {
        scope(|s| {
            let _r = s.hold(Noted {
                name: "ресурс",
                diary: Arc::clone(&notes),
            });
            Ok::<(), ()>(())
        })
        .is_ok()
    });
    assert!(outcome);
    assert_eq!(seen(&diary), vec!["ресурс Completed"]);
}

// Сон без отмены доспит срок.
#[test]
fn sleep_without_cancellation_elapses() {
    let slept = bounded(|| {
        scope(|s| {
            let started = Instant::now();
            let slept = s.cancel().sleep(Duration::from_millis(40));
            Ok::<_, ()>((matches!(slept, Slept::Elapsed), started.elapsed()))
        })
        .map_err(|f| format!("{f:?}"))
    });
    let (elapsed, took) = slept.unwrap_or((false, Duration::ZERO));
    assert!(elapsed);
    assert!(
        took >= Duration::from_millis(40),
        "проснулся раньше срока: {took:?}"
    );
}
