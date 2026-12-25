use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::io::AsRawFd;
use std::path::PathBuf;

#[derive(Debug)]
pub enum PidError {
    /// Замок держит живой процесс. Номер — `Option`, а не число: PID из файла мог не прочитаться
    /// (файл пуст, обрезан, занят на запись), и ноль вместо него был бы выдуманным номером —
    /// читатель принял бы его за настоящий и пошёл искать несуществующий процесс. «Чей замок,
    /// неизвестно» — своя клетка (§7), и отказ от этого не перестаёт быть отказом.
    AlreadyRunning(Option<u32>),
    Io(io::Error),
}

impl fmt::Display for PidError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyRunning(Some(pid)) => write!(f, "демон уже работает (pid {pid})"),
            Self::AlreadyRunning(None) => {
                write!(f, "демон уже работает, номер процесса не прочитан")
            }
            Self::Io(e) => write!(f, "pid file error: {e}"),
        }
    }
}

impl std::error::Error for PidError {}

impl From<io::Error> for PidError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// ЕДИНСТВЕННОСТЬ ЭКЗЕМПЛЯРА ДЕРЖИТ ЗАМОК ЯДРА (`flock`), А НЕ СОДЕРЖИМОЕ ФАЙЛА. Замок привязан к
/// открытому дескриптору и снимается ядром при завершении процесса — в том числе по SIGKILL и при
/// крахе, когда убрать за собой некому. Оттого guard невосприимчив к переиспользованию PID и к
/// сбросу pid-namespace при рестарте контейнера.
///
/// `kill(pid, 0)` отвергнут как свидетель: он свидетельствует о СУЩЕСТВОВАНИИ номера, а спрошено о
/// ВЛАДЕНИИ, и чужой процесс, занявший освободившийся номер, читался бы как «демон уже запущен».
///
/// PID в файле — ИНФОРМАЦИОННЫЙ (подсказка для `kill -TERM <pid>`): на корректность не влияет и
/// источником истины не служит, истину держит замок.
///
/// ФАЙЛ НЕ УДАЛЯЕТСЯ НИКОГДА — ни при уходе, ни при чужом мусоре. Удаление пути, пока замок ещё
/// держится, разрывает связь «путь ↔ замок»: процесс, успевший открыть путь до удаления, возьмёт
/// замок на уже удалённом inode, а третий создаст по пути новый файл и возьмёт замок на нём — два
/// «единственных» держателя. Уходя, guard лишь обнуляет файл: номер мёртвого процесса в нём
/// подсказал бы `kill` не тому.
#[derive(Debug)]
pub struct PidGuard {
    path: PathBuf,
    // Держим файл открытым на всё время жизни guard'а: закрытие дескриптора
    // (при drop) снимает flock.
    file: File,
}

/// Кто держит замок на пути прямо сейчас.
#[derive(Debug)]
pub enum Owner {
    /// Замок держит живой процесс; номер — если файл его назвал.
    Live(Option<u32>),
    /// Замок свободен (или файла нет): демон не запущен.
    Absent,
    /// Проверить не удалось — и это не «владельца нет»: без прав на файл замок не возьмёшь, а
    /// уборка поверх живого демона хуже отказа.
    Unknown(io::Error),
}

impl PidGuard {
    pub fn acquire(path: PathBuf) -> Result<Self, PidError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }

        // Открываем без truncate: если замок держит живой демон, мы не должны
        // затирать его pidfile до того, как убедимся, что замок свободен.
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)?;

        if !try_lock_exclusive(&file)? {
            // Замок занят живым процессом — читаем PID для понятного сообщения. Не прочли —
            // так и скажем: номер неизвестен.
            return Err(PidError::AlreadyRunning(read_pid(&mut &file)));
        }

        // Замок наш — записываем свой PID (информационно).
        let mut f = &file;
        f.set_len(0)?;
        f.seek(SeekFrom::Start(0))?;
        write!(f, "{}", std::process::id())?;
        f.flush()?;

        Ok(Self { path, file })
    }

    pub fn path(&self) -> &PathBuf {
        &self.path
    }

    /// КТО ВЛАДЕЕТ ЗАМКОМ НА `path` ПРЯМО СЕЙЧАС. Спрашивается замок, не число в файле (докблок
    /// [`PidGuard`]).
    ///
    /// Дверь для админских подкоманд, которым запрещено трогать состояние живого демона (уборка
    /// nft). Осиротевший файл мёртвого демона даёт [`Owner::Absent`] честно: замок ядро сняло при
    /// смерти процесса — отсутствие владельца ЗАМЕРЕНО попыткой взять замок. Взятый для проверки
    /// замок отпускается закрытием дескриптора.
    pub fn live_owner(path: &PathBuf) -> Owner {
        match OpenOptions::new().read(true).write(true).open(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Owner::Absent,
            Err(e) => Owner::Unknown(e),
            Ok(mut file) => match try_lock_exclusive(&file) {
                Ok(true) => Owner::Absent,
                Ok(false) => Owner::Live(read_pid(&mut file)),
                Err(e) => Owner::Unknown(e),
            },
        }
    }
}

/// Замок — ресурс области: отдать — обнулить файл, с ошибкой на руках; замок снимет закрытие
/// дескриптора. Звать его в область ПЕРВЫМ после ловушки сигналов: отдаётся последним, когда
/// всё, что он охранял, уже возвращено. Путь смерти — ядро снимает `flock` само.
impl reflex_os::scope::Resource for PidGuard {
    const NAME: &'static str = "замок экземпляра";
    type Error = io::Error;

    fn release(self, _: &reflex_os::scope::Exit) -> Result<(), io::Error> {
        self.file.set_len(0)
    }
}

impl Drop for PidGuard {
    /// Обнулить, не удалять (докблок [`PidGuard`]); flock снимется закрытием дескриптора. Не
    /// обнулился — номер останется подсказкой, истину по-прежнему держит замок.
    fn drop(&mut self) {
        self.file.set_len(0).unwrap_or(())
    }
}

/// Пытается взять эксклюзивный неблокирующий flock. `Ok(true)` — замок наш,
/// `Ok(false)` — занят другим живым процессом, `Err` — системная ошибка.
fn try_lock_exclusive(file: &File) -> Result<bool, io::Error> {
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    match err.raw_os_error() {
        Some(code) if code == libc::EWOULDBLOCK || code == libc::EAGAIN => Ok(false),
        _ => Err(err),
    }
}

fn read_pid(mut reader: impl Read + Seek) -> Option<u32> {
    reader.seek(SeekFrom::Start(0)).ok()?;
    let mut buf = String::new();
    reader.read_to_string(&mut buf).ok()?;
    buf.trim().parse::<u32>().ok()
}
