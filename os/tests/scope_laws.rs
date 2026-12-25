//! Законы области ресурсов (nevod#392): каждый взятый отдан ровно один раз на каждом пути выхода,
//! в порядке, обратном захвату, с исходом тела на руках; неудача одного освобождения не
//! останавливает остальных и не теряется; чистый выход с невозвращённым — не успех.
//!
//! Стенд — ресурс, пишущий в общий дневник, кто и с каким исходом отдан. Оракул — дневник, а не
//! итог области: итог область сочиняет сама, дневник пишет ресурс.

use std::fmt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex};

use reflex_os::scope::{scope, Exit, Fault, Resource, Unreleased, Why};

type Diary = Arc<Mutex<Vec<(u8, Exit)>>>;

/// Как ресурс стенда ведёт себя при освобождении.
#[derive(Clone, Copy)]
enum Temper {
    Calm,
    Refuses,
    Panics,
}

struct Probe {
    id: u8,
    temper: Temper,
    diary: Diary,
}

#[derive(Debug)]
struct Refusal(u8);

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ресурс {} не отдался", self.0)
    }
}

impl std::error::Error for Refusal {}

impl Resource for Probe {
    const NAME: &'static str = "probe";
    type Error = Refusal;

    fn release(self, exit: &Exit) -> Result<(), Refusal> {
        self.diary
            .lock()
            .map(|mut seen| seen.push((self.id, *exit)))
            .unwrap_or(());
        match self.temper {
            Temper::Calm => Ok(()),
            Temper::Refuses => Err(Refusal(self.id)),
            Temper::Panics => panic!("ресурс {} запаниковал", self.id),
        }
    }
}

fn probe(diary: &Diary, id: u8, temper: Temper) -> Probe {
    Probe {
        id,
        temper,
        diary: Arc::clone(diary),
    }
}

fn seen(diary: &Diary) -> Vec<(u8, Exit)> {
    diary.lock().map(|seen| seen.clone()).unwrap_or_default()
}

/// Как кончается тело.
#[derive(Clone, Copy, Debug)]
enum Path {
    Ok,
    Err,
    Panic,
}

const PATHS: [Path; 3] = [Path::Ok, Path::Err, Path::Panic];

fn exit_of(path: Path) -> Exit {
    match path {
        Path::Ok => Exit::Completed,
        Path::Err => Exit::Failed,
        Path::Panic => Exit::Panicked,
    }
}

/// Взять три спокойных ресурса и кончить тело путём `path`.
fn three(diary: &Diary, path: Path) -> Result<&'static str, Fault<&'static str, &'static str>> {
    scope(|s| {
        let _a = s.hold(probe(diary, 1, Temper::Calm));
        let _b = s.hold(probe(diary, 2, Temper::Calm));
        let _c = s.hold(probe(diary, 3, Temper::Calm));
        match path {
            Path::Ok => Ok("готово"),
            Path::Err => Err("тело отказало"),
            Path::Panic => panic!("тело запаниковало"),
        }
    })
}

fn refusals(unreleased: &[Unreleased]) -> Vec<String> {
    unreleased
        .iter()
        .map(|u| match &u.why {
            Why::Refused(e) => format!("отказ: {e}"),
            Why::Failed(e) => format!("сбой: {e}"),
            Why::Panicked(text) => format!("паника: {text}"),
            Why::Lost => format!("потерян: {}", u.name),
        })
        .collect()
}

// L1 + L2 + L3: на каждом пути выхода каждый отдан ровно один раз, в обратном порядке, и знает,
// чем кончилось тело.
#[test]
fn every_path_releases_each_once_in_reverse_with_its_exit() {
    PATHS.iter().for_each(|&path| {
        let diary = Diary::default();
        let _outcome = three(&diary, path);
        let exit = exit_of(path);
        assert_eq!(
            seen(&diary),
            vec![(3, exit), (2, exit), (1, exit)],
            "путь {path:?}"
        );
    });
}

// Итог несёт исход тела: значение, причину, груз паники — область их не подменяет.
#[test]
fn outcome_carries_what_the_body_ended_with() {
    let diary = Diary::default();
    assert!(matches!(three(&diary, Path::Ok), Ok("готово")));
    assert!(matches!(
        three(&diary, Path::Err),
        Err(Fault::Failed { cause: "тело отказало", ref unreleased }) if unreleased.is_empty()
    ));
    match three(&diary, Path::Panic) {
        Err(Fault::Panicked {
            payload,
            unreleased,
        }) => {
            assert!(unreleased.is_empty());
            assert_eq!(payload.downcast_ref::<&str>(), Some(&"тело запаниковало"));
        }
        other => panic!("паника тела не дошла до итога: {other:?}"),
    }
}

// L1: досрочно отданный отдан один раз — область его второй раз не трогает, и в отчёт он не
// попадает. Досрочное освобождение — решение тела, исход у него «завершено».
#[test]
fn early_release_is_the_only_release() {
    PATHS.iter().for_each(|&path| {
        let diary = Diary::default();
        let outcome: Result<(), Fault<(), ()>> = scope(|s| {
            let a = s.hold(probe(&diary, 1, Temper::Calm));
            let _b = s.hold(probe(&diary, 2, Temper::Calm));
            assert!(a.release().is_ok());
            match path {
                Path::Ok => Ok(()),
                Path::Err => Err(()),
                Path::Panic => panic!("после досрочного"),
            }
        });
        assert_eq!(
            seen(&diary),
            vec![(1, Exit::Completed), (2, exit_of(path))],
            "путь {path:?}"
        );
        assert!(outcome.err().is_none_or(|f| f.unreleased().is_empty()));
    });
}

// L2: заём, умерший раньше конца тела, не отдаёт ресурс в момент смерти — порядок держит область,
// а не то, где оказалось хранящее заём состояние.
#[test]
fn a_loan_dying_early_does_not_reorder_release() {
    let diary = Diary::default();
    let outcome: Result<(), Fault<(), ()>> = scope(|s| {
        let a = s.hold(probe(&diary, 1, Temper::Calm));
        let _b = s.hold(probe(&diary, 2, Temper::Calm));
        drop(a);
        assert!(seen(&diary).is_empty(), "отдан в момент смерти заёма");
        Ok(())
    });
    assert!(outcome.is_ok());
    assert_eq!(
        seen(&diary),
        vec![(2, Exit::Completed), (1, Exit::Completed)]
    );
}

// L4: отказ и паника освобождения не останавливают остальных; невозвращённое — все, в порядке
// освобождения; причина тела не теряется.
#[test]
fn failed_releases_do_not_stop_the_rest_and_are_all_reported() {
    let diary = Diary::default();
    let outcome: Result<(), Fault<(), &str>> = scope(|s| {
        let _a = s.hold(probe(&diary, 1, Temper::Refuses));
        let _b = s.hold(probe(&diary, 2, Temper::Calm));
        let _c = s.hold(probe(&diary, 3, Temper::Panics));
        let _d = s.hold(probe(&diary, 4, Temper::Refuses));
        Err("тело отказало")
    });
    let exit = Exit::Failed;
    assert_eq!(
        seen(&diary),
        vec![(4, exit), (3, exit), (2, exit), (1, exit)]
    );
    match outcome {
        Err(Fault::Failed { cause, unreleased }) => {
            assert_eq!(cause, "тело отказало");
            assert_eq!(
                refusals(&unreleased),
                vec![
                    "отказ: ресурс 4 не отдался",
                    "паника: ресурс 3 запаниковал",
                    "отказ: ресурс 1 не отдался",
                ]
            );
        }
        other => panic!("ждали Failed: {other:?}"),
    }
}

// L4 на пути паники: освобождения под паникой тела тоже идут до конца, без двойной паники.
#[test]
fn releases_under_a_panicking_body_run_to_the_end() {
    let diary = Diary::default();
    let outcome: Result<(), Fault<(), ()>> = scope(|s| {
        let _a = s.hold(probe(&diary, 1, Temper::Calm));
        let _b = s.hold(probe(&diary, 2, Temper::Panics));
        panic!("тело запаниковало")
    });
    assert_eq!(seen(&diary), vec![(2, Exit::Panicked), (1, Exit::Panicked)]);
    assert_eq!(
        outcome.err().map(|f| refusals(f.unreleased())),
        Some(vec!["паника: ресурс 2 запаниковал".to_owned()])
    );
}

// L5: неудавшийся захват ресурса не даёт — отдавать нечего; взятое до него отдано с исходом сбоя.
#[test]
fn failed_acquire_releases_what_was_taken_before_it() {
    let diary = Diary::default();
    let refused =
        |id: u8| -> Result<Probe, String> { Err(format!("захват {id} отвергнут")) };
    let outcome: Result<(), Fault<(), String>> = scope(|s| {
        let _a = s.hold(probe(&diary, 1, Temper::Calm));
        let _b = s.hold(refused(2)?);
        Ok(())
    });
    assert_eq!(seen(&diary), vec![(1, Exit::Failed)]);
    assert!(matches!(
        outcome,
        Err(Fault::Failed { ref cause, .. }) if cause == "захват 2 отвергнут"
    ));
}

// L11: тело кончилось успешно, но не всё отдано — это не `Ok`: значение и невозвращённое вместе.
#[test]
fn clean_body_with_unreleased_is_dirty_not_ok() {
    let diary = Diary::default();
    let outcome: Result<u8, Fault<u8, ()>> = scope(|s| {
        let _a = s.hold(probe(&diary, 1, Temper::Refuses));
        Ok(7)
    });
    match outcome {
        Err(Fault::Dirty { value, unreleased }) => {
            assert_eq!(value, 7);
            assert_eq!(refusals(&unreleased), vec!["отказ: ресурс 1 не отдался"]);
        }
        other => panic!("ждали Dirty: {other:?}"),
    }
}

// Утёкший заём не отдаётся молча-никак: область называет ресурс потерянным. Утечь заём можно
// только намеренно — здесь это и есть предмет закона.
#[test]
fn a_leaked_loan_is_named_lost() {
    let diary = Diary::default();
    let outcome: Result<(), Fault<(), ()>> = scope(|s| {
        let a = s.hold(probe(&diary, 1, Temper::Calm));
        let _b = s.hold(probe(&diary, 2, Temper::Calm));
        std::mem::forget(a);
        Ok(())
    });
    assert_eq!(seen(&diary), vec![(2, Exit::Completed)]);
    assert_eq!(
        outcome.err().map(|f| refusals(f.unreleased())),
        Some(vec!["потерян: probe".to_owned()])
    );
}

// Ресурс может занимать то, что живёт дольше области (`'env`): касание ОС занимает способность,
// объявленную снаружи.
#[test]
fn a_resource_may_borrow_what_outlives_the_scope() {
    struct Borrowing<'a>(&'a Diary);
    impl Resource for Borrowing<'_> {
        const NAME: &'static str = "borrowing";
        type Error = Refusal;
        fn release(self, exit: &Exit) -> Result<(), Refusal> {
            self.0
                .lock()
                .map(|mut seen| seen.push((9, *exit)))
                .unwrap_or(());
            Ok(())
        }
    }
    let diary = Diary::default();
    let outcome: Result<(), Fault<(), ()>> = scope(|s| {
        let held = s.hold(Borrowing(&diary));
        assert!(held.0.lock().is_ok());
        Ok(())
    });
    assert!(outcome.is_ok());
    assert_eq!(seen(&diary), vec![(9, Exit::Completed)]);
}

// Заём даёт ресурс телу и на запись: сокет-владелец правит таблицу по `&mut`.
#[test]
fn a_loan_lends_the_resource_mutably() {
    let diary = Diary::default();
    let outcome: Result<u8, Fault<u8, ()>> = scope(|s| {
        let mut held = s.hold(probe(&diary, 1, Temper::Calm));
        held.id = 5;
        Ok(held.id)
    });
    assert!(matches!(outcome, Ok(5)));
    assert_eq!(seen(&diary), vec![(5, Exit::Completed)]);
}

// Паника тела не выходит из области: вызывающий получает её грузом и решает сам.
#[test]
fn a_body_panic_does_not_escape_the_scope() {
    let diary = Diary::default();
    let escaped = catch_unwind(AssertUnwindSafe(|| three(&diary, Path::Panic))).is_err();
    assert!(!escaped);
}
