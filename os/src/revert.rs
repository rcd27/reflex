//! Тронуть состояние ОС так, чтобы его можно было вернуть. Предмет способности — пара
//! «слепок / возврат», а не «применить»: применить умеет кто угодно, вернуть — только тот, кто
//! запомнил, что было.
//!
//! Слепок пишется на диск ДО первого изменения, и применить без этого нельзя по построению:
//! [`Revertible::apply`] требует [`Recorded`], а его конструктор приватен — построить его может
//! только [`Journal`], и только записав слепок. Поэтому смерть процесса в любой точке оставляет
//! либо нетронутую систему, либо слепок на диске, по которому [`Journal::recover`] её вернёт.
//!
//! Пути смерти и чем каждый закрыт:
//!
//! | смерть | возврат |
//! |---|---|
//! | штатный выход | [`Touched::revert`] — явно, с ошибкой на руках |
//! | паника (раскрутка) | `Drop` у [`Touched`] — по журналу, без ошибки на руках |
//! | `SIGKILL`, OOM, питание | слепок остался на диске — [`Journal::recover`] при следующем старте |
//!
//! Истина — журнал на диске, а не флаг в памяти: `Drop` возвращает, только если слепок ещё лежит,
//! и снимает его, только если возврат удался. Неудавшийся возврат оставляет слепок следующему
//! старту, а не теряет его.
//!
//! Слепок снимается с того, что способность ТРОГАЕТ, а не со всей системы: пока мы работаем,
//! систему меняют и другие, и возврат целого слепка стёр бы их изменения.
//!
//! Единственность писателя журнала держит не он: два процесса над одним каталогом — забота
//! потребителя (замок ядра, `reflex_runtime::pid::PidGuard`).

use std::fmt;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Как слепок ложится на диск. Свой трейт, а не serde: формат слепка — дело способности, журналу
/// нужны только байты.
pub trait Record: Sized {
    fn encode(&self) -> Vec<u8>;
    /// `None` — байты не слепок этой способности. Журнал такой файл не стирает: улика остаётся.
    fn decode(bytes: &[u8]) -> Option<Self>;
}

/// Сырые байты — слепок, который способность разбирает сама (текст ruleset, файл конфигурации).
impl Record for Vec<u8> {
    fn encode(&self) -> Vec<u8> {
        self.clone()
    }
    fn decode(bytes: &[u8]) -> Option<Self> {
        Some(bytes.to_vec())
    }
}

/// Способность вернуть состояние ОС к слепку — всё, что нужно уборке после смерти
/// ([`Journal::recover`]). Отдельно от касания: уборке незачем ни снимать слепок, ни трогать систему,
/// и тип не даёт ей сделать ни того, ни другого. Заявить её, не назвав возврат, нельзя:
///
/// ```compile_fail,E0046
/// use reflex_os::revert::Restore;
/// struct Careless;
/// impl Restore for Careless {
///     const NAME: &'static str = "careless";
///     type Snapshot = Vec<u8>;
///     type Error = ();
/// }
/// ```
pub trait Restore {
    /// Имя слепка в журнале. Одно на способность: два касания одного предмета — одно касание.
    const NAME: &'static str;
    type Snapshot: Record;
    type Error;

    /// Вернуть к слепку. Повторный возврат к тому же слепку обязан быть безвреден.
    fn restore(&self, to: &Self::Snapshot) -> Result<(), Self::Error>;
}

/// Способность тронуть состояние ОС и вернуть его. Заявить её, не назвав, как снимается слепок,
/// нельзя:
///
/// ```compile_fail,E0046
/// use reflex_os::revert::{Recorded, Restore, Revertible};
/// struct Careless;
/// impl Restore for Careless {
///     const NAME: &'static str = "careless";
///     type Snapshot = Vec<u8>;
///     type Error = ();
///     fn restore(&self, _: &Vec<u8>) -> Result<(), ()> { Ok(()) }
/// }
/// impl Revertible for Careless {
///     type Change = ();
///     fn apply(&self, _: &(), _: &Recorded<Vec<u8>>) -> Result<(), ()> { Ok(()) }
/// }
/// ```
pub trait Revertible: Restore {
    type Change;

    /// Состояние того, что способность трогает, — ровно то, к чему вернётся
    /// [`restore`](Restore::restore).
    fn snapshot(&self) -> Result<Self::Snapshot, Self::Error>;
    /// Изменить. Свидетельство — что слепок до изменения уже на диске.
    fn apply(
        &self,
        change: &Self::Change,
        recorded: &Recorded<Self::Snapshot>,
    ) -> Result<(), Self::Error>;
}

/// Свидетельство: слепок записан в журнал. Построить его снаружи нельзя:
///
/// ```compile_fail,E0451
/// use reflex_os::revert::Recorded;
/// let forged = Recorded { snapshot: 0u8 };
/// ```
#[derive(Debug)]
pub struct Recorded<S> {
    snapshot: S,
}

impl<S> Recorded<S> {
    pub fn snapshot(&self) -> &S {
        &self.snapshot
    }
}

/// Каталог слепков. Один файл — одна способность, имя файла — [`Revertible::NAME`].
#[derive(Debug, Clone)]
pub struct Journal {
    dir: PathBuf,
}

#[derive(Debug)]
pub enum TouchError<E> {
    /// В журнале слепок прошлого запуска: систему сперва вернуть ([`Journal::recover`]), иначе
    /// новый слепок запомнил бы уже тронутое как исходное.
    Leftover,
    Journal(io::Error),
    Snapshot(E),
    /// Изменение не удалось и сразу возвращено; `restored` — чем кончился возврат.
    Apply {
        cause: E,
        restored: Result<(), RevertError<E>>,
    },
}

/// Возврат не дошёл до конца. В обоих случаях слепок остаётся в журнале, и следующий
/// [`Journal::recover`] вернёт ещё раз — потому [`Revertible::restore`] обязан быть безвреден
/// при повторе.
#[derive(Debug)]
pub enum RevertError<E> {
    Restore(E),
    /// Система возвращена, а слепок с диска не снят.
    Journal(io::Error),
}

impl<E: fmt::Debug> fmt::Display for RevertError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RevertError::Restore(e) => write!(f, "возврат не удался: {e:?}"),
            RevertError::Journal(e) => write!(f, "возвращено, но слепок не снят с диска: {e}"),
        }
    }
}

impl<E: fmt::Debug> std::error::Error for RevertError<E> {}

#[derive(Debug)]
pub enum RecoverError<E> {
    Journal(io::Error),
    /// Файл слепка есть, но это не слепок этой способности. Не стирается.
    Unreadable,
    Restore(E),
}

/// Чем кончилась уборка при старте.
#[derive(Debug, PartialEq, Eq)]
pub enum Recovered {
    /// Слепка не было: прошлый запуск ушёл чисто.
    Clean,
    /// Прошлый запуск умер, не вернув; вернули сейчас.
    Restored,
}

impl Journal {
    /// Каталог создаётся, если его нет.
    pub fn open(dir: impl Into<PathBuf>) -> io::Result<Journal> {
        let dir = dir.into();
        fs::create_dir_all(&dir).map(|()| Journal { dir })
    }

    /// Снять слепок, записать его и применить изменение. Не удалось применить — вернуть сразу.
    pub fn touch<'c, C: Revertible>(
        &self,
        capability: &'c C,
        change: &C::Change,
    ) -> Result<Touched<'c, C>, TouchError<C::Error>> {
        let path = self.path::<C>();
        match path.try_exists() {
            Err(e) => Err(TouchError::Journal(e)),
            Ok(true) => Err(TouchError::Leftover),
            Ok(false) => {
                let snapshot = capability.snapshot().map_err(TouchError::Snapshot)?;
                let recorded = self.record(&path, snapshot).map_err(TouchError::Journal)?;
                let touched = Touched {
                    capability,
                    recorded,
                    journal: self.clone(),
                };
                match capability.apply(change, &touched.recorded) {
                    Ok(()) => Ok(touched),
                    Err(cause) => Err(TouchError::Apply {
                        cause,
                        restored: touched.revert(),
                    }),
                }
            }
        }
    }

    /// Вернуть то, что не вернул прошлый запуск. Звать до первого [`touch`](Self::touch).
    pub fn recover<C: Restore>(
        &self,
        capability: &C,
    ) -> Result<Recovered, RecoverError<C::Error>> {
        let path = self.path::<C>();
        match fs::read(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Recovered::Clean),
            Err(e) => Err(RecoverError::Journal(e)),
            Ok(bytes) => {
                let snapshot = C::Snapshot::decode(&bytes).ok_or(RecoverError::Unreadable)?;
                capability
                    .restore(&snapshot)
                    .map_err(RecoverError::Restore)?;
                settle(&path).map_err(RecoverError::Journal)?;
                Ok(Recovered::Restored)
            }
        }
    }

    fn path<C: Restore>(&self) -> PathBuf {
        self.dir.join(C::NAME)
    }

    /// Атомарно: рядом, `fsync`, переименование, `fsync` каталога. Смерть посреди записи
    /// оставляет либо прежнее, либо целый слепок — половины не бывает.
    fn record<S: Record>(&self, path: &Path, snapshot: S) -> io::Result<Recorded<S>> {
        let staged = path.with_extension("staged");
        File::create(&staged)
            .and_then(|mut file| {
                file.write_all(&snapshot.encode())
                    .and_then(|()| file.sync_all())
            })
            .and_then(|()| fs::rename(&staged, path))
            .and_then(|()| File::open(&self.dir).and_then(|dir| dir.sync_all()))
            .map(|()| Recorded { snapshot })
    }
}

/// Слепок сделал своё — снять его с диска.
fn settle(path: &Path) -> io::Result<()> {
    fs::remove_file(path).and_then(|()| {
        path.parent()
            .map_or(Ok(()), |dir| File::open(dir).and_then(|d| d.sync_all()))
    })
}

/// Тронутое: способность, слепок до касания и журнал, где он лежит.
pub struct Touched<'c, C: Revertible> {
    capability: &'c C,
    recorded: Recorded<C::Snapshot>,
    journal: Journal,
}

impl<C: Revertible> Touched<'_, C> {
    /// Ещё одно изменение поверх. Слепок прежний: возврат — к состоянию до ПЕРВОГО касания.
    pub fn apply(&self, change: &C::Change) -> Result<(), C::Error> {
        self.capability.apply(change, &self.recorded)
    }

    /// Вернуть и снять слепок. Неудача оставляет слепок в журнале — вернёт следующий старт
    /// (а до того ещё раз попробует `Drop`).
    pub fn revert(self) -> Result<(), RevertError<C::Error>> {
        self.capability
            .restore(self.recorded.snapshot())
            .map_err(RevertError::Restore)
            .and_then(|()| settle(&self.journal.path::<C>()).map_err(RevertError::Journal))
    }
}

/// Тронутое — ресурс области: отдать — вернуть. В области возврат идёт в своём месте стека, с
/// ошибкой на руках, а не в деструкторе, которому её отдать некому; `Drop` остаётся страховкой для
/// касания вне области, и путь смерти — журнал на диске — тот же.
impl<C> crate::scope::Resource for Touched<'_, C>
where
    C: Revertible + Sync,
    C::Snapshot: Send,
    C::Error: fmt::Debug + Send + Sync + 'static,
{
    const NAME: &'static str = C::NAME;
    type Error = RevertError<C::Error>;

    fn release(self, _: &crate::scope::Exit) -> Result<(), RevertError<C::Error>> {
        self.revert()
    }
}

impl<C: Revertible> Drop for Touched<'_, C> {
    /// Подстраховка на раскрутке: если слепок ещё на диске, [`revert`](Self::revert) не дошёл.
    /// Ошибку здесь отдать некому: она остаётся слепком на диске.
    fn drop(&mut self) {
        let path = self.journal.path::<C>();
        let _unsettled = path
            .try_exists()
            .unwrap_or(true)
            .then(|| self.capability.restore(self.recorded.snapshot()).ok())
            .flatten()
            .map(|()| settle(&path));
    }
}

impl<C: Revertible> fmt::Debug for Touched<'_, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Touched")
            .field("capability", &C::NAME)
            .finish_non_exhaustive()
    }
}
