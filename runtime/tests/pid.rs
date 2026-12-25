use reflex_runtime::pid::{Owner, PidError, PidGuard};
use std::path::PathBuf;

use std::sync::atomic::{AtomicU32, Ordering};

static COUNTER: AtomicU32 = AtomicU32::new(0);

fn temp_pid_path() -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("geneva-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(format!("test-{n}.pid"))
}

#[test]
fn acquire_clean_start() {
    let path = temp_pid_path();
    let _ = std::fs::remove_file(&path);

    let guard = PidGuard::acquire(path.clone()).unwrap();
    let contents = std::fs::read_to_string(&path).unwrap();
    assert_eq!(contents.trim(), std::process::id().to_string());

    drop(guard);
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "",
        "уходя, guard обнуляет файл, а не удаляет"
    );
}

#[test]
fn acquire_stale_pid() {
    let path = temp_pid_path();
    // PID that definitely doesn't exist
    std::fs::write(&path, "4294967295").unwrap();

    let guard = PidGuard::acquire(path.clone()).unwrap();
    let contents = std::fs::read_to_string(&path).unwrap();
    assert_eq!(contents.trim(), std::process::id().to_string());

    drop(guard);
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "",
        "уходя, guard обнуляет файл, а не удаляет"
    );
}

#[test]
fn acquire_already_running() {
    let path = temp_pid_path();

    // «Уже запущен» = живой держатель замка, а не просто PID в файле.
    let _held = PidGuard::acquire(path.clone()).unwrap();

    let err = PidGuard::acquire(path.clone()).unwrap_err();
    match err {
        PidError::AlreadyRunning(pid) => assert_eq!(pid, Some(std::process::id())),
        other => panic!("expected AlreadyRunning, got: {other}"),
    }
}

#[test]
fn live_owner_none_when_only_stale_file() {
    let path = temp_pid_path();
    std::fs::write(&path, std::process::id().to_string()).unwrap();

    // Файл есть, но замок никто не держит → демон не запущен.
    assert!(matches!(PidGuard::live_owner(&path), Owner::Absent));

    let _ = std::fs::remove_file(&path);
}

#[test]
fn live_owner_reports_pid_while_guard_held() {
    let path = temp_pid_path();
    let _held = PidGuard::acquire(path.clone()).unwrap();

    assert!(matches!(
        PidGuard::live_owner(&path),
        Owner::Live(Some(pid)) if pid == std::process::id()
    ));
}

#[test]
fn live_owner_none_when_no_file() {
    let path = temp_pid_path();
    let _ = std::fs::remove_file(&path);

    assert!(matches!(PidGuard::live_owner(&path), Owner::Absent));
}

/// Регрессия гонки: путь открыт до ухода владельца, замок взят через старый дескриптор уже после.
/// Удали guard файл при уходе — новый `acquire` создал бы по пути другой inode и тоже стал бы
/// «единственным».
#[test]
fn a_late_opener_and_a_new_acquirer_never_both_own() {
    use std::os::unix::io::AsRawFd;
    let path = temp_pid_path();
    let first = PidGuard::acquire(path.clone()).unwrap();
    let late = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    drop(first);
    // SAFETY: flock на открытом дескрипторе, живущем до конца теста.
    let locked = unsafe { libc::flock(late.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    assert_eq!(locked, 0, "опоздавший не взял освободившийся замок");
    assert!(
        matches!(
            PidGuard::acquire(path.clone()),
            Err(PidError::AlreadyRunning(_))
        ),
        "два держателя одного пути"
    );
}

#[test]
fn an_unreadable_lock_is_unknown_not_absent() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let root = std::fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0);
    if root {
        return; // root открывает файл и без прав — проверять нечего.
    }
    let path = temp_pid_path();
    std::fs::write(&path, "").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
    assert!(matches!(PidGuard::live_owner(&path), Owner::Unknown(_)));
    let _ = std::fs::remove_file(&path);
}

// Регрессия контейнерного бага: после рестарта контейнера PID-namespace
// сбрасывается в 1, а pidfile из прошлого прогона остаётся в writable-слое.
// Из-за `exec` демон детерминированно занимает тот же низкий PID, что записан
// в файле — старая проверка `kill(pid, 0)` принимала это за «уже запущен».
// Корректная семантика: нет живого держателя замка → старт разрешён, чей бы
// PID ни лежал в файле.
#[test]
fn acquire_stale_pidfile_with_own_pid_but_no_holder() {
    let path = temp_pid_path();
    std::fs::write(&path, std::process::id().to_string()).unwrap();

    let guard = PidGuard::acquire(path.clone()).expect("stale pidfile must not block startup");

    drop(guard);
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "",
        "уходя, guard обнуляет файл, а не удаляет"
    );
}

#[test]
fn acquire_creates_parent_dirs() {
    let dir = std::env::temp_dir()
        .join(format!("geneva-test-{}", std::process::id()))
        .join("nested")
        .join("deep");
    let path = dir.join("daemon.pid");

    let guard = PidGuard::acquire(path.clone()).unwrap();
    assert!(path.exists());

    drop(guard);
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "",
        "уходя, guard обнуляет файл, а не удаляет"
    );

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn acquire_corrupted_pid_file() {
    let path = temp_pid_path();
    std::fs::write(&path, "not-a-number").unwrap();

    let guard = PidGuard::acquire(path.clone()).unwrap();
    let contents = std::fs::read_to_string(&path).unwrap();
    assert_eq!(contents.trim(), std::process::id().to_string());

    drop(guard);
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "",
        "уходя, guard обнуляет файл, а не удаляет"
    );
}

/// НОМЕР, КОТОРЫЙ НЕ ПРОЧЁЛСЯ, НЕ ВЫДАЁТСЯ ЗА НУЛЕВОЙ.
///
/// Замок занят живым процессом, а номера в файле нет (демон взял замок и упал до записи; файл
/// обрезан). Прежде отказ нёс `AlreadyRunning(0)` — выдуманный номер, неотличимый от настоящего:
/// читатель шёл искать процесс 0. Клетка (§7) говорит ровно то, что есть: держатель живой, номер
/// неизвестен.
#[test]
fn acquire_unreadable_holder_pid_stays_unknown() {
    let path = temp_pid_path();

    let _held = PidGuard::acquire(path.clone()).unwrap();
    // Держатель жив, но номер в файле стёрт — ровно то состояние, что бывает при падении между
    // взятием замка и записью номера.
    std::fs::write(&path, b"").unwrap();

    match PidGuard::acquire(path.clone()).unwrap_err() {
        PidError::AlreadyRunning(None) => {}
        PidError::AlreadyRunning(Some(pid)) => {
            panic!("номер выдуман там, где его нет: {pid}")
        }
        other => panic!("ожидался занятый замок, вышло: {other}"),
    }
}

// Замок — ресурс области (nevod#392): держится, пока область жива, и отдан, когда она кончилась, —
// на любом пути выхода. Кем обнулён файл — областью или деструктором — закон НЕ различает (мутант
// «release пуст» выживает): путь ошибки обнуления не вызвать на живой ФС.
#[test]
fn a_lock_held_by_a_scope_is_given_back_on_every_path() {
    use reflex_os::scope::{scope, Fault};
    [false, true].into_iter().for_each(|fails| {
        let path = temp_pid_path();
        let outcome: Result<(), Fault<(), ()>> = scope(|s| {
            let _lock = s.hold(PidGuard::acquire(path.clone()).map_err(|_| ())?);
            assert!(matches!(PidGuard::live_owner(&path), Owner::Live(_)));
            match fails {
                false => Ok(()),
                true => Err(()),
            }
        });
        assert_eq!(outcome.is_ok(), !fails);
        assert!(outcome.err().is_none_or(|f| f.unreleased().is_empty()));
        assert!(matches!(PidGuard::live_owner(&path), Owner::Absent));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "");
    });
}
