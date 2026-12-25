//! Мост отмены области в рантайм (nevod#392): будущее, которое кончается, когда область отменена.
//!
//! Асинхронная работа живёт в нити области со своим рантаймом, а не наоборот: граница области
//! синхронная, потому что у будущего, брошенного на `await`, уборка не выполнилась бы вовсе. Нить
//! ждёт `select` своей работы и этого будущего — и отмена будит её так же, как будит
//! `Cancel::readable` нить без рантайма.
//!
//! Ждёт по дескриптору отмены через `AsyncFd`, а не перечиткой по таймеру: отмена приходит сразу,
//! а не на следующем тике. Регистрируется КОПИЯ дескриптора: один и тот же номер в одном реакторе
//! дважды не встаёт (`EEXIST`), а ждать отмену могут несколько задач рантайма сразу.

use std::time::Duration;

use futures::stream::{self, StreamExt};
use reflex_os::scope::{Cancel, Reason};
use tokio::io::unix::AsyncFd;
use tokio::io::Interest;

/// Как часто перечитывать причину, если дескриптор отмены не встал в реактор.
const FALLBACK: Duration = Duration::from_millis(50);

/// Дождаться отмены области; её причина.
pub async fn cancelled(cancel: &Cancel) -> Reason {
    match cancel.reason() {
        Some(reason) => reason,
        None => match registered(cancel) {
            Ok(fd) => {
                // Читаем не байты, а причину: eventfd никто не вычитывает — он и есть уровень.
                let _ready = fd.readable().await;
                match cancel.reason() {
                    Some(reason) => reason,
                    None => polled(cancel).await,
                }
            }
            Err(_) => polled(cancel).await,
        },
    }
}

fn registered(cancel: &Cancel) -> std::io::Result<AsyncFd<std::os::fd::OwnedFd>> {
    cancel.fd().try_clone_to_owned().and_then(|copy| {
        // Контракт `register_with_interest`: дескриптор открыт и тот же всё время жизни `AsyncFd`.
        // Держит его `OwnedFd`-копия, которой владеет сам `AsyncFd`: закрыть или подменить её
        // некому.
        unsafe { AsyncFd::register_with_interest(copy, Interest::READABLE) }
            .map_err(|refused| std::io::Error::other(refused.to_string()))
    })
}

/// Перечитка причины по таймеру — когда реактор дескриптор не принял (или проснулись без причины,
/// чего `Cancel::raise` не допускает: причина ставится ДО записи в eventfd).
async fn polled(cancel: &Cancel) -> Reason {
    let found = stream::repeat(())
        .then(|()| tokio::time::sleep(FALLBACK))
        .filter_map(|()| futures::future::ready(cancel.reason()))
        .boxed()
        .next()
        .await;
    // Бесконечный поток не кончается; `Closing` здесь недостижим и стоит лишь за тотальность.
    found.unwrap_or(Reason::Closing)
}
