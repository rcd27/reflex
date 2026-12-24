//! Просьба завершиться, пришедшая между установкой обработчиков и ожиданием, не теряется и не
//! убивает процесс: ради этого установка отделена от ожидания.

#![cfg(unix)]

use std::time::Duration;

use reflex_runtime::Shutdown;

#[tokio::test]
async fn a_request_before_waiting_is_kept() {
    let shutdown = Shutdown::install().expect("обработчики");
    // SAFETY: kill своему же процессу — штатный системный вызов без разделяемого состояния.
    let sent = unsafe { libc::kill(libc::getpid(), libc::SIGTERM) };
    assert_eq!(sent, 0);
    tokio::time::timeout(Duration::from_secs(2), shutdown.requested())
        .await
        .expect("просьба, пришедшая до ожидания, потеряна");
}
