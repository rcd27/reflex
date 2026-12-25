//! Область ресурсов: захватить, пользоваться, освободить — на любом выходе, в порядке, обратном
//! захвату, и с отчётом о каждом освобождении, которое не удалось. Образец — `resourceScope` из
//! Arrow-kt (nevod#392).
//!
//! Гарантию держит ЗАМЫКАНИЕ, а не деструктор: [`scope`] не возвращается, пока не освобождено всё,
//! что взято внутри. Деструктор в Rust не обязан выполниться (`mem::forget` безопасен — урок, на
//! котором `thread::scoped` сменили на `thread::scope`), а обычный вызов функции нельзя бросить
//! посередине: он либо доработает, либо процесс умрёт. Граница потому синхронная; асинхронный код
//! живёт ВНУТРИ тела — у будущего, брошенного на `await`, уборка не выполнилась бы вовсе.
//!
//! Чем кончилась область и что из этого видно:
//!
//! | выход тела | release получает | итог |
//! |---|---|---|
//! | `Ok` | [`Exit::Completed`] | `Ok(value)`, а при невозвращённом — [`Fault::Dirty`] |
//! | `Err` | [`Exit::Failed`] | [`Fault::Failed`] с причиной и невозвращённым |
//! | паника | [`Exit::Panicked`] | [`Fault::Panicked`] с грузом паники и невозвращённым |
//!
//! Освобождение не останавливается на первой неудаче: каждое выполняется под своим
//! `catch_unwind`, и паника в одном — строка отчёта, а не двойная паника. Чистый выход с
//! невозвращённым — НЕ успех: человек обязан узнать, что за ним не прибрано.
//!
//! Под `panic = "abort"` паника есть смерть процесса, и прибирает ПУТЬ СМЕРТИ ресурса (журнал на
//! диске, ядро, закрывающее дескриптор). Его у ресурса обязан обеспечить сам ресурс — область его
//! не заменяет, она покрывает всё, что до смерти не доходит.

use std::any::Any;
use std::error::Error;
use std::fmt;
use std::marker::PhantomData;
use std::ops::{Deref, DerefMut};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// Ресурс: то, что взято и обязано быть отдано. Заявить его, не назвав освобождение, нельзя:
///
/// ```compile_fail,E0046
/// use reflex_os::scope::Resource;
/// struct Careless;
/// impl Resource for Careless {
///     const NAME: &'static str = "careless";
///     type Error = std::io::Error;
/// }
/// ```
pub trait Resource: Send {
    /// Имя в отчёте о невозвращённом.
    const NAME: &'static str;
    type Error: Error + Send + Sync + 'static;

    /// Отдать. `exit` — чем кончилась область: запись случая при успехе пишет итог, при сбое
    /// помечает случай неполным.
    fn release(self, exit: &Exit) -> Result<(), Self::Error>;
}

/// Чем кончилось тело области.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    Completed,
    Failed,
    Panicked,
}

/// Почему ресурс не отдан.
#[derive(Debug)]
pub enum Why {
    /// Освобождение вернуло ошибку.
    Refused(Box<dyn Error + Send + Sync>),
    /// Освобождение запаниковало; текст паники.
    Panicked(String),
    /// Заём утёк (`mem::forget`, цикл ссылок): ресурс так и не вернулся в область. Отдать его
    /// некому — прибирает путь смерти ресурса.
    Lost,
}

/// Ресурс, который область не смогла отдать.
#[derive(Debug)]
pub struct Unreleased {
    pub name: &'static str,
    pub why: Why,
}

/// Область кончилась не чисто. Невозвращённое — в порядке освобождения.
pub enum Fault<T, E> {
    /// Тело вернуло ошибку.
    Failed {
        cause: E,
        unreleased: Vec<Unreleased>,
    },
    /// Тело запаниковало. Груз — для `resume_unwind`, если вызывающему нужна паника дальше.
    Panicked {
        payload: Box<dyn Any + Send>,
        unreleased: Vec<Unreleased>,
    },
    /// Тело кончилось успешно, но не всё отдано. Строится только при непустом невозвращённом.
    Dirty {
        value: T,
        unreleased: Vec<Unreleased>,
    },
}

impl<T, E> Fault<T, E> {
    pub fn unreleased(&self) -> &[Unreleased] {
        match self {
            Fault::Failed { unreleased, .. }
            | Fault::Panicked { unreleased, .. }
            | Fault::Dirty { unreleased, .. } => unreleased,
        }
    }
}

impl<T: fmt::Debug, E: fmt::Debug> fmt::Debug for Fault<T, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Fault::Failed { cause, unreleased } => f
                .debug_struct("Failed")
                .field("cause", cause)
                .field("unreleased", unreleased)
                .finish(),
            Fault::Panicked {
                payload,
                unreleased,
            } => f
                .debug_struct("Panicked")
                .field("payload", &spoken(payload.as_ref()))
                .field("unreleased", unreleased)
                .finish(),
            Fault::Dirty { value, unreleased } => f
                .debug_struct("Dirty")
                .field("value", value)
                .field("unreleased", unreleased)
                .finish(),
        }
    }
}

/// Область: стек слотов, по слоту на взятый ресурс. Два времени жизни — как у `thread::scope`:
/// `'scope` — сама область, из которой заём не выходит; `'env` — то, что живёт дольше неё.
///
/// Ресурс занимает только `'env`, и это закон, а не удобство: отдаётся он в конце области, когда
/// локальные тела уже мертвы, и ресурс, занявший локальное, отдавался бы с висячей ссылкой.
/// Компилятор это и сказал первой редакции, где границей стояло `'scope`.
pub struct Scope<'scope, 'env: 'scope> {
    slots: Mutex<Vec<Arc<Slot<'env>>>>,
    scope: PhantomData<&'scope mut &'scope ()>,
    env: PhantomData<&'env mut &'env ()>,
}

/// Выполнить тело и отдать всё, что оно взяло. Заём не выходит из тела:
///
/// ```compile_fail
/// use reflex_os::scope::{scope, Exit, Resource};
/// struct Fd;
/// impl Resource for Fd {
///     const NAME: &'static str = "fd";
///     type Error = std::io::Error;
///     fn release(self, _: &Exit) -> Result<(), std::io::Error> { Ok(()) }
/// }
/// let leaked = scope(|s| Ok::<_, ()>(s.hold(Fd)));
/// ```
pub fn scope<'env, T, E, F>(body: F) -> Result<T, Fault<T, E>>
where
    F: for<'scope> FnOnce(&'scope Scope<'scope, 'env>) -> Result<T, E>,
{
    let area = Scope {
        slots: Mutex::new(Vec::new()),
        scope: PhantomData,
        env: PhantomData,
    };
    let outcome = catch_unwind(AssertUnwindSafe(|| body(&area)));
    let exit = match &outcome {
        Ok(Ok(_)) => Exit::Completed,
        Ok(Err(_)) => Exit::Failed,
        Err(_) => Exit::Panicked,
    };
    let unreleased = area.unwound(exit);
    match outcome {
        Ok(Ok(value)) if unreleased.is_empty() => Ok(value),
        Ok(Ok(value)) => Err(Fault::Dirty { value, unreleased }),
        Ok(Err(cause)) => Err(Fault::Failed { cause, unreleased }),
        Err(payload) => Err(Fault::Panicked {
            payload,
            unreleased,
        }),
    }
}

impl<'scope, 'env> Scope<'scope, 'env> {
    /// Взять ресурс в область. Захват — снаружи (`s.hold(Owner::open()?)`): неудавшийся захват
    /// ресурса не даёт, и отдавать нечего; между захватом и этим вызовом нет точки, где ресурс уже
    /// есть, а области о нём не сказано.
    pub fn hold<R: Resource + 'env>(&'scope self, resource: R) -> Held<'scope, 'env, R> {
        let slot = Arc::new(Slot {
            name: R::NAME,
            state: Mutex::new(State::Lent),
        });
        locked(&self.slots).push(Arc::clone(&slot));
        Held {
            resource: Some(resource),
            slot,
            scope: PhantomData,
        }
    }

    /// Отдать всё в порядке, обратном захвату. Слоты вынимаются целиком: повторно отдать нечего.
    fn unwound(&self, exit: Exit) -> Vec<Unreleased> {
        let slots = std::mem::take(&mut *locked(&self.slots));
        slots
            .iter()
            .rev()
            .filter_map(|slot| slot.settled(exit))
            .collect()
    }
}

/// Заём ресурса у области. Пока он жив, ресурс у тела; когда умирает — ресурс возвращается в свой
/// слот, и отдаёт его область, в своём порядке. Построить заём в обход области нельзя:
///
/// ```compile_fail,E0451
/// use reflex_os::scope::Held;
/// let forged: Held<'static, 'static, ()> = Held { resource: Some(()), slot: todo!(), scope: todo!() };
/// ```
pub struct Held<'scope, 'env, R: Resource + 'env> {
    /// `None` — только после [`Held::release`] или в деструкторе: оба поглощают заём, и снаружи
    /// пустого заёма не видно.
    resource: Option<R>,
    slot: Arc<Slot<'env>>,
    scope: PhantomData<&'scope ()>,
}

/// Текст инварианта для `expect`: пустым заём бывает лишь внутри поглощающих его вызовов.
const LENT: &str = "заём пуст лишь внутри release и Drop — оба его поглощают";

impl<'scope, 'env, R: Resource + 'env> Held<'scope, 'env, R> {
    /// Отдать раньше конца области. Слот помечается отданным ДО освобождения: упади оно паникой,
    /// область второй раз отдавать не станет.
    pub fn release(mut self) -> Result<(), R::Error> {
        *locked(&self.slot.state) = State::Released;
        self.resource
            .take()
            .map_or(Ok(()), |resource| resource.release(&Exit::Completed))
    }
}

impl<'scope, 'env, R: Resource + 'env> Deref for Held<'scope, 'env, R> {
    type Target = R;
    fn deref(&self) -> &R {
        self.resource.as_ref().expect(LENT)
    }
}

impl<'scope, 'env, R: Resource + 'env> DerefMut for Held<'scope, 'env, R> {
    fn deref_mut(&mut self) -> &mut R {
        self.resource.as_mut().expect(LENT)
    }
}

impl<'scope, 'env, R: Resource + 'env> Drop for Held<'scope, 'env, R> {
    /// Вернуть ресурс в слот. Не отдавать здесь: порядок освобождения — забота области, а заём
    /// умирает тогда, когда умирает хранящее его состояние.
    fn drop(&mut self) {
        if let Some(resource) = self.resource.take() {
            *locked(&self.slot.state) = State::Returned(Box::new(resource));
        }
    }
}

impl<'scope, 'env, R: Resource + fmt::Debug + 'env> fmt::Debug for Held<'scope, 'env, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Held").field(&self.resource).finish()
    }
}

struct Slot<'env> {
    name: &'static str,
    state: Mutex<State<'env>>,
}

enum State<'env> {
    /// Ресурс у тела.
    Lent,
    /// Заём умер, ресурс ждёт освобождения.
    Returned(Box<dyn Releasing + 'env>),
    /// Отдан — телом досрочно или областью.
    Released,
}

impl Slot<'_> {
    /// Отдать то, что лежит в слоте, и пометить слот отданным. Освобождение идёт вне замка: паника
    /// в нём не отравит слот.
    fn settled(&self, exit: Exit) -> Option<Unreleased> {
        let state = std::mem::replace(&mut *locked(&self.state), State::Released);
        let why = match state {
            State::Released => None,
            State::Lent => Some(Why::Lost),
            State::Returned(resource) => catch_unwind(AssertUnwindSafe(|| resource.settle(&exit)))
                .map_err(|payload| Why::Panicked(spoken(payload.as_ref())))
                .and_then(|released| released.map_err(Why::Refused))
                .err(),
        };
        why.map(|why| Unreleased {
            name: self.name,
            why,
        })
    }
}

/// Ресурс со стёртым типом: слоту нужно только «отдай с таким исходом».
trait Releasing: Send {
    fn settle(self: Box<Self>, exit: &Exit) -> Result<(), Box<dyn Error + Send + Sync>>;
}

impl<R: Resource> Releasing for R {
    fn settle(self: Box<Self>, exit: &Exit) -> Result<(), Box<dyn Error + Send + Sync>> {
        Resource::release(*self, exit).map_err(|e| Box::new(e) as Box<dyn Error + Send + Sync>)
    }
}

/// Замок, переживший панику держателя: под ним только перекладка состояния, полупереложенным оно
/// не бывает.
fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Текст груза паники: `panic!` кладёт `&str` или `String`, прочее текста не несёт.
fn spoken(payload: &(dyn Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|s| (*s).to_owned())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "паника без текста".to_owned())
}
