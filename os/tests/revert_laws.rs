//! Законы возврата: что бы ни случилось с процессом, тронутое возвращается к состоянию до
//! первого касания — штатно, на панике, после смерти без деструкторов.
//!
//! Стенд — способность, чьё «состояние ОС» есть файл: он переживает смерть процесса так же, как
//! таблица ядра, и потому смерть здесь настоящая — дочерний процесс выходит, не запустив `Drop`.

use std::fs;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};

use reflex_os::scope::{scope, Fault, Why};

use reflex_os::revert::{
    Journal, Record, Recorded, RecoverError, Recovered, Restore, RevertError, Revertible,
    TouchError,
};

/// «Состояние ОС» стенда — строка в файле.
struct Desk {
    state: PathBuf,
    refuse_restore: AtomicBool,
}

#[derive(Debug, PartialEq)]
struct Was(String);

impl Record for Was {
    fn encode(&self) -> Vec<u8> {
        format!("was:{}", self.0).into_bytes()
    }
    fn decode(bytes: &[u8]) -> Option<Self> {
        std::str::from_utf8(bytes)
            .ok()?
            .strip_prefix("was:")
            .map(|s| Was(s.to_owned()))
    }
}

impl Restore for Desk {
    const NAME: &'static str = "desk";
    type Snapshot = Was;
    type Error = String;

    fn restore(&self, to: &Was) -> Result<(), String> {
        match self.refuse_restore.load(Ordering::SeqCst) {
            true => Err("возврат отвергнут".to_owned()),
            false => fs::write(&self.state, &to.0).map_err(|e| e.to_string()),
        }
    }
}

impl Revertible for Desk {
    type Change = String;

    fn snapshot(&self) -> Result<Was, String> {
        fs::read_to_string(&self.state)
            .map(Was)
            .map_err(|e| e.to_string())
    }

    fn apply(&self, change: &String, _: &Recorded<Was>) -> Result<(), String> {
        match change.as_str() {
            "отказ" => Err("изменение отвергнуто".to_owned()),
            set => fs::write(&self.state, set).map_err(|e| e.to_string()),
        }
    }
}

fn bench(name: &str) -> (PathBuf, Desk, Journal) {
    let root = std::env::temp_dir().join(format!("reflex-revert-{name}-{}", std::process::id()));
    let _fresh = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("каталог стенда");
    let state = root.join("state");
    fs::write(&state, "чужое").expect("состояние стенда");
    let journal = Journal::open(root.join("journal")).expect("журнал");
    let desk = Desk {
        state,
        refuse_restore: AtomicBool::new(false),
    };
    (root, desk, journal)
}

fn state(desk: &Desk) -> String {
    fs::read_to_string(&desk.state).expect("состояние читается")
}

fn journaled(root: &Path) -> bool {
    root.join("journal").join(Desk::NAME).exists()
}

#[test]
fn revert_returns_to_the_state_before_the_first_touch() {
    let (root, desk, journal) = bench("revert");
    let touched = journal.touch(&desk, &"наше".to_owned()).expect("касание");
    touched
        .apply(&"наше ещё".to_owned())
        .expect("второе изменение");
    assert_eq!(state(&desk), "наше ещё");
    touched.revert().expect("возврат");
    assert_eq!(
        state(&desk),
        "чужое",
        "возврат — к состоянию до ПЕРВОГО касания"
    );
    assert!(!journaled(&root), "вернули — слепок снят");
}

#[test]
fn a_panic_returns_what_was_touched() {
    let (root, desk, journal) = bench("panic");
    let unwound = catch_unwind(AssertUnwindSafe(|| {
        let _touched = journal.touch(&desk, &"наше".to_owned()).expect("касание");
        panic!("невод упал посреди работы");
    }));
    assert!(unwound.is_err());
    assert_eq!(state(&desk), "чужое");
    assert!(!journaled(&root));
}

/// Дочерняя половина [`death_without_destructors_is_recovered_at_next_start`]: трогает и умирает,
/// не запустив `Drop`. Без переменной окружения — пустой тест.
#[test]
fn dies_holding_a_touch() {
    let _child = std::env::var_os("REFLEX_REVERT_DIES").map(|root| {
        let root = PathBuf::from(root);
        let desk = Desk {
            state: root.join("state"),
            refuse_restore: AtomicBool::new(false),
        };
        let journal = Journal::open(root.join("journal")).expect("журнал");
        let _touched = journal.touch(&desk, &"наше".to_owned()).expect("касание");
        std::process::exit(0)
    });
}

#[test]
fn death_without_destructors_is_recovered_at_next_start() {
    let (root, desk, journal) = bench("death");
    let died = Command::new(std::env::current_exe().expect("путь теста"))
        .args(["--exact", "dies_holding_a_touch", "--test-threads=1"])
        .env("REFLEX_REVERT_DIES", &root)
        .status()
        .expect("дочерний процесс");
    assert!(died.success());
    assert_eq!(state(&desk), "наше", "умер, не вернув");
    assert!(journaled(&root), "слепок пережил смерть");

    assert!(
        matches!(
            journal.touch(&desk, &"другое".to_owned()),
            Err(TouchError::Leftover)
        ),
        "новый слепок запомнил бы тронутое как исходное"
    );
    assert_eq!(journal.recover(&desk).ok(), Some(Recovered::Restored));
    assert_eq!(state(&desk), "чужое");
    assert_eq!(
        journal.recover(&desk).ok(),
        Some(Recovered::Clean),
        "уборка повторяема"
    );
}

#[test]
fn a_refused_change_is_returned_at_once() {
    let (root, desk, journal) = bench("refused");
    let refused = journal.touch(&desk, &"отказ".to_owned());
    assert!(matches!(
        refused,
        Err(TouchError::Apply {
            restored: Ok(()),
            ..
        })
    ));
    assert_eq!(state(&desk), "чужое");
    assert!(!journaled(&root));
}

#[test]
fn a_failed_restore_leaves_the_snapshot_for_the_next_start() {
    let (root, desk, journal) = bench("stuck");
    let touched = journal.touch(&desk, &"наше".to_owned()).expect("касание");
    desk.refuse_restore.store(true, Ordering::SeqCst);
    assert!(matches!(touched.revert(), Err(RevertError::Restore(_))));
    assert!(journaled(&root), "слепок не потерян");

    desk.refuse_restore.store(false, Ordering::SeqCst);
    assert_eq!(journal.recover(&desk).ok(), Some(Recovered::Restored));
    assert_eq!(state(&desk), "чужое");
}

#[test]
fn an_unreadable_snapshot_is_kept_as_evidence() {
    let (root, desk, journal) = bench("unreadable");
    fs::write(root.join("journal").join(Desk::NAME), "не слепок").expect("подложить файл");
    assert!(matches!(
        journal.recover(&desk),
        Err(RecoverError::Unreadable)
    ));
    assert!(journaled(&root), "улику не стёрли");
    assert_eq!(state(&desk), "чужое");
}

/// Как кончается тело области с касанием.
#[derive(Clone, Copy, Debug)]
enum Ending {
    Ok,
    Err,
    Panic,
}

/// Касание внутри области (nevod#392): способность и журнал — снаружи (`'env`), касание — ресурс.
fn touched_in_scope(desk: &Desk, journal: &Journal, ending: Ending) -> Result<(), Fault<(), ()>> {
    scope(|s| {
        let touched = s.hold(journal.touch(desk, &"наше".to_owned()).map_err(|_| ())?);
        assert_eq!(state(desk), "наше");
        touched.apply(&"наше ещё".to_owned()).map_err(|_| ())?;
        match ending {
            Ending::Ok => Ok(()),
            Ending::Err => Err(()),
            Ending::Panic => panic!("невод упал посреди работы"),
        }
    })
}

// Касание в области возвращается на каждом пути выхода — областью, с ошибкой на руках, — и слепок
// снят.
#[test]
fn a_touch_held_by_a_scope_is_returned_on_every_path() {
    [Ending::Ok, Ending::Err, Ending::Panic]
        .into_iter()
        .for_each(|ending| {
            let (root, desk, journal) = bench(&format!("scope-{ending:?}"));
            let outcome = touched_in_scope(&desk, &journal, ending);
            assert!(
                outcome.err().is_none_or(|f| f.unreleased().is_empty()),
                "путь {ending:?}"
            );
            assert_eq!(state(&desk), "чужое", "путь {ending:?}");
            assert!(!journaled(&root), "путь {ending:?}");
        });
}

// Отказ возврата в области не теряется: назван именем способности, а слепок остаётся следующему
// старту.
#[test]
fn a_refused_return_in_a_scope_is_named_and_left_for_the_next_start() {
    let (root, desk, journal) = bench("scope-refused");
    let outcome: Result<(), Fault<(), ()>> = scope(|s| {
        let _touched = s.hold(journal.touch(&desk, &"наше".to_owned()).map_err(|_| ())?);
        desk.refuse_restore.store(true, Ordering::SeqCst);
        Ok(())
    });
    match outcome {
        Err(Fault::Dirty { unreleased, .. }) => {
            assert_eq!(unreleased.len(), 1);
            assert_eq!(unreleased[0].name, Desk::NAME);
            assert!(
                matches!(&unreleased[0].why, Why::Refused(e) if e.to_string().starts_with("возврат не удался")),
                "{:?}",
                unreleased[0].why
            );
        }
        other => panic!("ждали Dirty: {other:?}"),
    }
    assert!(journaled(&root), "слепок не потерян");
    desk.refuse_restore.store(false, Ordering::SeqCst);
    assert_eq!(journal.recover(&desk).ok(), Some(Recovered::Restored));
    assert_eq!(state(&desk), "чужое");
}
