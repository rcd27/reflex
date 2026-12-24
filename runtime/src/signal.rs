/// ПРОСЬБА ЗАВЕРШИТЬСЯ — ОДНА ДВЕРЬ НА ВСЕ ШТАТНЫЕ СИГНАЛЫ, а не на один. Unix: первый пришедший
/// из SIGINT, SIGTERM, SIGHUP. Прочие платформы: Ctrl+C либо закрытие консоли.
///
/// `tokio::signal::ctrl_c()` на эту роль не годится: systemd и docker просят демона уйти SIGTERM,
/// и слушающий один SIGINT по просьбе НЕ выходит — его добивают по истечении срока, то есть
/// SIGKILL, на котором корректного завершения уже нет. Отдельная дверь на сигнал завела бы вторую
/// точку решения о выходе, и две разошлись бы молча; дверь здесь одна.
///
/// Обработчики ставятся при ПЕРВОМ ОПРОСЕ, и сбой установки роняет процесс. Тому, кто трогает
/// систему до того, как начнёт ждать, нужна [`Shutdown::install`]: просьба, пришедшая между
/// касанием и ожиданием, иначе убила бы процесс штатным действием сигнала, не дав вернуть тронутое.
pub async fn shutdown_signal() {
    Shutdown::install()
        .expect("обработчики просьбы завершиться не встали")
        .requested()
        .await
}

/// ПРОСЬБА ЗАВЕРШИТЬСЯ, УСЛЫШАННАЯ С МОМЕНТА УСТАНОВКИ. Обработчики стоят, пока жива дверь:
/// сигнал, пришедший до [`requested`](Shutdown::requested), не теряется и не убивает процесс —
/// ядро копит его до опроса.
#[derive(Debug)]
pub struct Shutdown {
    #[cfg(unix)]
    heard: [tokio::signal::unix::Signal; 3],
}

impl Shutdown {
    /// Поставить обработчики SIGINT, SIGTERM, SIGHUP сейчас. Не встали — ошибка вызывающему, а не
    /// падение: решать, можно ли работать без них, ему.
    #[cfg(unix)]
    pub fn install() -> std::io::Result<Shutdown> {
        use tokio::signal::unix::{signal, SignalKind};
        Ok(Shutdown {
            heard: [
                signal(SignalKind::interrupt())?,
                signal(SignalKind::terminate())?,
                signal(SignalKind::hangup())?,
            ],
        })
    }

    /// Не на unix ставить заранее нечего: Ctrl+C ловится на первом опросе.
    #[cfg(not(unix))]
    pub fn install() -> std::io::Result<Shutdown> {
        Ok(Shutdown {})
    }

    /// Первая пришедшая просьба. Закрытый поток сигнала (рантайм уходит) — тоже конец ожидания.
    #[cfg(unix)]
    pub async fn requested(self) {
        let [mut int, mut term, mut hup] = self.heard;
        tokio::select! {
            _ = int.recv() => {},
            _ = term.recv() => {},
            _ = hup.recv() => {},
        }
    }

    #[cfg(not(unix))]
    pub async fn requested(self) {
        tokio::signal::ctrl_c().await.map(drop).unwrap_or(())
    }
}
