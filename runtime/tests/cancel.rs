//! Законы моста отмены (nevod#392): нить области со своим рантаймом, ждущая `select` своей вечной
//! работы и `cancelled`, просыпается к концу области — так стоит приёмник `nevod catch`.

use std::sync::mpsc;
use std::time::{Duration, Instant};

use futures::future::{select, Either};
use reflex_os::scope::{scope, Reason};
use reflex_runtime::cancel::cancelled;

const LIMIT: Duration = Duration::from_secs(5);

/// Под границей времени: повисание — провал закона.
fn bounded<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    let (done, result) = mpsc::sync_channel(1);
    let _runner = std::thread::spawn(move || done.send(work()));
    result
        .recv_timeout(LIMIT)
        .unwrap_or_else(|_| panic!("повисло дольше {LIMIT:?}"))
}

fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}

#[derive(Debug)]
struct Never;

impl std::fmt::Display for Never {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "не бывает")
    }
}

impl std::error::Error for Never {}

// Нить с рантаймом, где вечная работа в `select` с отменой, просыпается к концу тела и называет
// причину; область возвращается быстро.
#[test]
fn a_runtime_thread_wakes_when_the_scope_closes() {
    let (said, heard) = mpsc::sync_channel(1);
    let took = bounded(move || {
        let started = Instant::now();
        let outcome = scope(|s| {
            s.spawn("приёмник", move |cancel| {
                let reason = runtime().map_err(|e| e.to_string()).map(|rt| {
                    rt.block_on(async {
                        let forever = std::future::pending::<()>();
                        match select(std::pin::pin!(forever), std::pin::pin!(cancelled(&cancel)))
                            .await
                        {
                            Either::Left(((), _)) => None,
                            Either::Right((reason, _)) => Some(reason),
                        }
                    })
                });
                let _sent = said.send(reason);
                Ok::<(), Never>(())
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
    assert_eq!(heard.try_recv().ok(), Some(Ok(Some(Reason::Closing))));
}

// Уже отменённая область отвечает сразу первой причиной; ждущих может быть несколько в одном
// рантайме — дескриптор регистрируется копией, и `EEXIST` не роняет никого.
#[test]
fn many_waiters_in_one_runtime_all_hear_the_first_reason() {
    let outcome = bounded(|| {
        scope(|s| {
            // Падает с задержкой: ждущие успевают встать в реактор, и проверяется пробуждение, а не
            // ответ уже отменённой области.
            s.spawn("первая", |cancel| {
                let _waited = cancel.sleep(Duration::from_millis(80));
                Err(std::io::Error::other("первая упала"))
            })
            .map_err(|e| e.to_string())?;
            let cancel = s.cancel().clone();
            let reasons = runtime().map_err(|e| e.to_string())?.block_on(async {
                futures::future::join3(cancelled(&cancel), cancelled(&cancel), cancelled(&cancel))
                    .await
            });
            Ok::<_, String>(reasons)
        })
    });
    let first = Reason::Sibling("первая");
    match outcome {
        Err(reflex_os::scope::Fault::Dirty { value, .. }) => {
            assert_eq!(value, (first, first, first))
        }
        other => panic!("ждали Dirty: {other:?}"),
    }
}
