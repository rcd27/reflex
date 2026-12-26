//! Разбор дампа ctnetlink — чистый, без сокета и без ядра. Отделён от IO намеренно: разбор вложенных
//! TLV — единственное место, где эта дверь может соврать молча, а проверять его только на живом ядре
//! значило бы проверять только там, где есть root.

use std::time::Duration;

use crate::netlink::{
    aligned, attrs, be16_at, be32_at, be64_at, portion_of, u16_at, u32_at, Portion, HDR,
};

/// Сколько прошло в одну сторону по счёту ЯДРА.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Counts {
    pub packets: u64,
    pub bytes: u64,
}

/// Четвёрка разговора в том виде, в каком его завели. Для исходящего соединения `src` — клиент.
///
/// РЕЭКСПОРТ, НЕ ОПРЕДЕЛЕНИЕ: форма живёт в `reflex-engine::parse` — сам тип netlink не зовёт, а
/// тому, кто его строит здесь (приватная `tuple_of` рядом, не ссылка — имя не экспортировано), и
/// тому, кто его читает выше по стеку (`reflex-engine::parse::keyed_of_orig`), ОДНО определение
/// честнее второй копии одной формы: копии расходятся молча, и сборка при этом зелёная.
pub use reflex_engine::parse::Tuple;

/// Одна запись conntrack. `orig`/`reply` — не украшение: счёт по НАПРАВЛЕНИЯМ, сложить их значило бы
/// потерять различение, ради которого запись и читается (цель ответила на SYN и замолчала — пакеты
/// вниз есть, байт нет).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Entry {
    pub orig: Tuple,
    /// Четвёрка ОТВЕТА — каким ядро ждёт обратный путь. После `dnat` её источник — тот, кому
    /// разговор на деле отдан (слушатель на коробке), тогда как `orig` хранит, куда звал человек.
    /// `None` — кортежа ответа в записи не было (IPv6, обрыв).
    pub reply: Option<Tuple>,
    /// Счёт исходного направления — как в [`CtView::down`]: `None` — ядро его не ведёт.
    pub orig_counts: Option<Counts>,
    pub reply_counts: Option<Counts>,
    pub mark: u32,
    /// Состояние по мнению ядра. Нужно тому, кто решает, какую запись можно забыть без вреда:
    /// `SynSent` — рукопожатия не было, рвать нечего.
    pub tcp: Option<CtTcp>,
    /// Переписан ли адрес назначения. Решение «увести» действует на НОВЫЙ разговор (NAT решается на
    /// первом пакете), и только этот бит отличает разговор, уже уведённый, от висящего на прежнем пути.
    pub dst: CtDst,
    /// Метки записи (`CTA_LABELS`) — как в [`CtView::labels`].
    pub labels: Option<reflex_core::edge::Labels>,
}

/// Судьба адреса назначения по мнению ЯДРА (`IPS_DST_NAT` в `CTA_STATUS`). `Unknown` — статуса в записи
/// не было: «не переписан» было бы ложью, неотличимой от правды.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CtDst {
    #[default]
    Unknown,
    Kept,
    Rewritten,
}

impl CtDst {
    fn of_status(status: u32) -> CtDst {
        match status & IPS_DST_NAT {
            0 => CtDst::Kept,
            _rewritten => CtDst::Rewritten,
        }
    }
}

/// TCP-состояние разговора по мнению ЯДРА (из `CTA_PROTOINFO`). Свой автомат TCP не нужен — ядро
/// уже держит этот счёт. `Other` заселяет неназванные коды (NONE, SYN_SENT2, …), а не роняет их.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CtTcp {
    SynSent,
    SynRecv,
    Established,
    FinWait,
    CloseWait,
    LastAck,
    TimeWait,
    Close,
    Other(u8),
}

impl CtTcp {
    fn of_state(state: u8) -> CtTcp {
        match state {
            1 => CtTcp::SynSent,
            2 => CtTcp::SynRecv,
            3 => CtTcp::Established,
            4 => CtTcp::FinWait,
            5 => CtTcp::CloseWait,
            6 => CtTcp::LastAck,
            7 => CtTcp::TimeWait,
            8 => CtTcp::Close,
            other => CtTcp::Other(other),
        }
    }
}

/// Концы разговора из кортежа ядра. V4 ключуется; V6 РАЗБИРАЕТСЯ и НЕ ключуется (иначе все IPv6-
/// потоки схлопнулись бы в один ключ по умолчанию — §7: незнание обитаемо, порча молчаливая нет);
/// `Unknown` — семейства в кортеже нет вовсе. Будущей работе по IPv6 остаётся одно место — ковка ключа.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CtEnds {
    V4 {
        src: u32,
        dst: u32,
        src_port: u16,
        dst_port: u16,
        proto: u8,
    },
    V6 {
        src: [u8; 16],
        dst: [u8; 16],
        src_port: u16,
        dst_port: u16,
        proto: u8,
    },
    #[default]
    Unknown,
}

/// Вид края разговора из тела `NFQA_CT` — то, что ядро считает за нас даром (§ спеки ct-края).
/// Отсутствие атрибута — `None`/`Unknown`, не ноль: ядро без `acct` счётчиков не шлёт, и ноль был
/// бы ложью, неотличимой от правды. Начало (`started_at`) кладётся АБСОЛЮТНЫМ, как прислало ядро:
/// возраст считает прибор из `at` своей буквы, разбор часов не дёргает (§8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CtView {
    pub id: u32,
    pub ends: CtEnds,
    pub tuple: Option<Tuple>,
    /// Четвёрка ответа (`CTA_TUPLE_REPLY`), только V4 — как у [`CtView::tuple`].
    pub reply: Option<Tuple>,
    /// Счёт исходного направления (`CTA_COUNTERS_ORIG`). `None` — ядро его не ведёт: расширение
    /// счёта прикладывается к записи при рождении и только при включённом `acct`, и у записи,
    /// рождённой раньше, счёта нет никогда (nevod#395).
    pub down: Option<Counts>,
    /// Счёт ответного направления (`CTA_COUNTERS_REPLY`), так же.
    pub up: Option<Counts>,
    pub started_at: Option<u64>,
    pub expires_in: Option<Duration>,
    pub tcp: Option<CtTcp>,
    pub mark: u32,
    pub dst: CtDst,
    /// Метки записи. `None` — ядро их не прислало: пустую карту ctnetlink не шлёт вовсе.
    pub labels: Option<reflex_core::edge::Labels>,
    /// Цель ответила хотя бы одним пакетом (`IPS_SEEN_REPLY` в `CTA_STATUS`). Ушедший и ни разу не
    /// отвеченный разговор — улика блэкхола, различимая без счётчиков (`acct` ядро может не вести).
    pub replied: bool,
    /// Зона записи в исходном направлении — в ней ядро ищет запись по исходному кортежу. Ноль —
    /// зона по умолчанию, а не «неизвестно»: её ядро не шлёт вовсе. Кортеж без зоны называет запись
    /// только в нулевой, и просьба о записи другой зоны задела бы чужую либо ушла бы в `ENOENT`, а
    /// бит пережил бы невод (nevod#395).
    pub zone: u16,
}

const NFGEN: usize = 4;
const CTA_TUPLE_ORIG: u16 = 1;
const CTA_TUPLE_REPLY: u16 = 2;
const CTA_STATUS: u16 = 3;
/// `IPS_DST_NAT_BIT = 5` в `enum ip_conntrack_status` (`nf_conntrack_common.h`).
const IPS_DST_NAT: u32 = 1 << 5;
const CTA_MARK: u16 = 8;
const CTA_COUNTERS_ORIG: u16 = 9;
const CTA_COUNTERS_REPLY: u16 = 10;

const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;

const CTA_IP_V4_SRC: u16 = 1;
const CTA_IP_V4_DST: u16 = 2;

const CTA_PROTO_NUM: u16 = 1;
const CTA_PROTO_SRC_PORT: u16 = 2;
const CTA_PROTO_DST_PORT: u16 = 3;

const CTA_COUNTERS_PACKETS: u16 = 1;
const CTA_COUNTERS_BYTES: u16 = 2;

// Сверены с `nfnetlink_conntrack.h` (не по памяти: `NFQA_*` и `CTA_*` путаются, номера рядом).
const CTA_ID: u16 = 12;
const CTA_TIMEOUT: u16 = 7;
const CTA_TIMESTAMP: u16 = 20;
const CTA_TIMESTAMP_START: u16 = 1;
const CTA_PROTOINFO: u16 = 4;
const CTA_LABELS: u16 = 22;
const CTA_ZONE: u16 = 18;
/// Зона, объявленная внутри кортежа: так ядро шлёт зону, действующую лишь в одном направлении.
const CTA_TUPLE_ZONE: u16 = 3;
const CTA_PROTOINFO_TCP: u16 = 1;
const CTA_PROTOINFO_TCP_STATE: u16 = 1;
const CTA_IP_V6_SRC: u16 = 3;
const CTA_IP_V6_DST: u16 = 4;

/// Чем кончился разбор одной порции дампа. `Done` — не «пусто», а «ядро сказало, что записей больше
/// нет»: дамп приходит несколькими порциями, остановка по пустой порции читала бы обрыв как конец.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Chunk<T = Entry> {
    More(Vec<T>),
    Done(Vec<T>),
    Failed(i32),
}

fn counted(body: &[u8]) -> Counts {
    attrs(body).fold(Counts::default(), |so_far, (kind, value)| match kind {
        CTA_COUNTERS_PACKETS => Counts {
            packets: be64_at(value, 0).unwrap_or(so_far.packets),
            ..so_far
        },
        CTA_COUNTERS_BYTES => Counts {
            bytes: be64_at(value, 0).unwrap_or(so_far.bytes),
            ..so_far
        },
        _unknown_to_us => so_far,
    })
}

/// Части кортежа до решения о семействе: адреса обоих семейств копятся раздельно, выбор — в конце.
/// Ронять V6 на лету значило бы терять разбор ради ключа, который его всё равно не примет.
#[derive(Default)]
struct EndsParts {
    v4_src: Option<u32>,
    v4_dst: Option<u32>,
    v6_src: Option<[u8; 16]>,
    v6_dst: Option<[u8; 16]>,
    src_port: u16,
    dst_port: u16,
    proto: u8,
}

fn v16_at(bytes: &[u8], at: usize) -> Option<[u8; 16]> {
    bytes.get(at..at + 16).map(|slice| {
        let mut out = [0u8; 16];
        out.copy_from_slice(slice);
        out
    })
}

fn addressed(body: &[u8], parts: EndsParts) -> EndsParts {
    attrs(body).fold(parts, |built, (kind, value)| match kind {
        CTA_IP_V4_SRC => EndsParts {
            v4_src: be32_at(value, 0).or(built.v4_src),
            ..built
        },
        CTA_IP_V4_DST => EndsParts {
            v4_dst: be32_at(value, 0).or(built.v4_dst),
            ..built
        },
        CTA_IP_V6_SRC => EndsParts {
            v6_src: v16_at(value, 0).or(built.v6_src),
            ..built
        },
        CTA_IP_V6_DST => EndsParts {
            v6_dst: v16_at(value, 0).or(built.v6_dst),
            ..built
        },
        _unknown_to_us => built,
    })
}

fn ported(body: &[u8], parts: EndsParts) -> EndsParts {
    attrs(body).fold(parts, |built, (kind, value)| match kind {
        CTA_PROTO_NUM => EndsParts {
            proto: value.first().copied().unwrap_or(built.proto),
            ..built
        },
        CTA_PROTO_SRC_PORT => EndsParts {
            src_port: be16_at(value, 0).unwrap_or(built.src_port),
            ..built
        },
        CTA_PROTO_DST_PORT => EndsParts {
            dst_port: be16_at(value, 0).unwrap_or(built.dst_port),
            ..built
        },
        _unknown_to_us => built,
    })
}

/// Концы из тела `CTA_TUPLE_ORIG`. V4 предпочтён (его умеет ковка ключа); иначе V6 (разобран, не
/// ключуется); иначе `Unknown`.
fn ends_of(body: &[u8]) -> CtEnds {
    let parts = attrs(body).fold(EndsParts::default(), |built, (kind, value)| match kind {
        CTA_TUPLE_IP => addressed(value, built),
        CTA_TUPLE_PROTO => ported(value, built),
        _unknown_to_us => built,
    });
    match (parts.v4_src, parts.v4_dst, parts.v6_src, parts.v6_dst) {
        (Some(src), Some(dst), _, _) => CtEnds::V4 {
            src,
            dst,
            src_port: parts.src_port,
            dst_port: parts.dst_port,
            proto: parts.proto,
        },
        (_, _, Some(src), Some(dst)) => CtEnds::V6 {
            src,
            dst,
            src_port: parts.src_port,
            dst_port: parts.dst_port,
            proto: parts.proto,
        },
        _no_family => CtEnds::Unknown,
    }
}

/// Четвёрка для ковки ключа — только из V4: то, что `keyed` умеет (§7).
fn tuple_of(ends: &CtEnds) -> Option<Tuple> {
    match *ends {
        CtEnds::V4 {
            src,
            dst,
            src_port,
            dst_port,
            proto,
        } => Some(Tuple {
            src,
            dst,
            src_port,
            dst_port,
            proto,
        }),
        CtEnds::V6 { .. } | CtEnds::Unknown => None,
    }
}

/// Зона, объявленная внутри кортежа, — если объявлена.
fn zone_in(tuple: &[u8]) -> Option<u16> {
    attrs(tuple)
        .find(|(kind, _)| *kind == CTA_TUPLE_ZONE)
        .and_then(|(_, value)| be16_at(value, 0))
}

fn started_at_of(body: &[u8]) -> Option<u64> {
    attrs(body)
        .find(|(kind, _)| *kind == CTA_TIMESTAMP_START)
        .and_then(|(_, value)| be64_at(value, 0))
}

fn tcp_of(body: &[u8]) -> Option<CtTcp> {
    attrs(body)
        .find(|(kind, _)| *kind == CTA_PROTOINFO_TCP)
        .and_then(|(_, tcp)| attrs(tcp).find(|(kind, _)| *kind == CTA_PROTOINFO_TCP_STATE))
        .and_then(|(_, state)| state.first().copied())
        .map(CtTcp::of_state)
}

/// Вид края из тела `NFQA_CT` (только атрибуты `CTA_*`, без `nfgenmsg`). Один чеканщик: тот же
/// `attrs`-обход, что и у записи дампа. Отсутствие атрибута — `None`/`Unknown`, не ноль.
pub fn view_of(body: &[u8]) -> CtView {
    attrs(body).fold(CtView::default(), |built, (kind, value)| match kind {
        CTA_TUPLE_ORIG => {
            let ends = ends_of(value);
            CtView {
                tuple: tuple_of(&ends),
                ends,
                zone: zone_in(value).unwrap_or(built.zone),
                ..built
            }
        }
        CTA_TUPLE_REPLY => CtView {
            reply: tuple_of(&ends_of(value)),
            ..built
        },
        CTA_COUNTERS_ORIG => CtView {
            down: Some(counted(value)),
            ..built
        },
        CTA_COUNTERS_REPLY => CtView {
            up: Some(counted(value)),
            ..built
        },
        CTA_MARK => CtView {
            mark: be32_at(value, 0).unwrap_or(built.mark),
            ..built
        },
        CTA_TIMEOUT => CtView {
            expires_in: be32_at(value, 0).map(|secs| Duration::from_secs(secs as u64)),
            ..built
        },
        CTA_TIMESTAMP => CtView {
            started_at: started_at_of(value),
            ..built
        },
        CTA_PROTOINFO => CtView {
            tcp: tcp_of(value),
            ..built
        },
        CTA_STATUS => CtView {
            dst: be32_at(value, 0).map(CtDst::of_status).unwrap_or(built.dst),
            replied: be32_at(value, 0).map_or(built.replied, |status| status & IPS_SEEN_REPLY != 0),
            ..built
        },
        CTA_ID => CtView {
            id: be32_at(value, 0).unwrap_or(built.id),
            ..built
        },
        CTA_LABELS => CtView {
            labels: labels_of(value),
            ..built
        },
        CTA_ZONE => CtView {
            zone: be16_at(value, 0).unwrap_or(built.zone),
            ..built
        },
        _unknown_to_us => built,
    })
}

/// Карта меток: ядро кладёт массив `unsigned long` в порядке хозяина, метка N — бит N. Слово
/// читается шириной `usize` (это и есть `unsigned long` на Linux), так разбор верен на любой
/// разрядности и порядке байт хозяина, который и прислал карту. Оборванное слово — карты нет.
fn labels_of(value: &[u8]) -> Option<reflex_core::edge::Labels> {
    const WORD: usize = std::mem::size_of::<usize>();
    let bits = value
        .chunks(WORD)
        .take(128 / (WORD * 8))
        .enumerate()
        .try_fold(0u128, |bits, (nth, word)| {
            let word = usize::from_ne_bytes(word.try_into().ok()?) as u128;
            Some(bits | word << (nth * WORD * 8))
        })?;
    Some(reflex_core::edge::Labels::of(bits))
}

/// Тело одного сообщения `IPCTNL_MSG_CT_NEW` в запись. Через [`view_of`]: `Entry` — узкий срез вида
/// (четвёрка V4, счёт, марка), а сам разбор один.
///
/// ЗАПИСЬ БЕЗ ЧЕТВЁРКИ НЕ СТРОИТСЯ ВОВСЕ, а не строится нулевой. Прежде здесь стояло
/// `unwrap_or_default()`, и запись без `CTA_TUPLE_ORIG` (IPv6, обрезанное сообщение) выходила
/// четвёркой `0.0.0.0:0 → 0.0.0.0:0`, НЕОТЛИЧИМОЙ от настоящей: ищущий свой поток сравнивал бы
/// кортежи с выдуманным и не знал, что сравнивает с пустотой. Клетка «четвёрки нет» уже есть —
/// это `None` самой `CtView::tuple` (§7), и здесь она лишь доносится наружу.
pub fn entry_of(payload: &[u8]) -> Option<Entry> {
    payload.get(NFGEN..).map(view_of).and_then(|view| {
        Some(Entry {
            orig: view.tuple?,
            reply: view.reply,
            orig_counts: view.down,
            reply_counts: view.up,
            mark: view.mark,
            tcp: view.tcp,
            dst: view.dst,
            labels: view.labels,
        })
    })
}

/// Что случилось с разговором по словам ЯДРА — подписчику групп NEW/UPDATE/DESTROY.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CtKind {
    /// Запись заведена: `IPCTNL_MSG_CT_NEW` с `NLM_F_CREATE`.
    Born,
    /// Запись сменила статус или состояние: `IPCTNL_MSG_CT_NEW` без `NLM_F_CREATE`.
    Changed,
    /// Запись снята: `IPCTNL_MSG_CT_DELETE`, со счётом за всю жизнь разговора.
    Died,
}

/// Событие conntrack. Момента в нём нет: ядро его не шлёт, и ставит его тот, кто прочёл сокет.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtEvent {
    pub kind: CtKind,
    pub entry: Entry,
    /// Цель ответила хотя бы одним пакетом (`IPS_SEEN_REPLY`).
    pub replied: bool,
}

const IPCTNL_MSG_CT_NEW: u16 = 0;
const IPCTNL_MSG_CT_DELETE: u16 = 2;
const NLM_F_CREATE: u16 = 0x400;
/// `IPS_SEEN_REPLY_BIT = 1` в `enum ip_conntrack_status`.
const IPS_SEEN_REPLY: u32 = 1 << 1;

fn event_of(kind: u16, flags: u16, payload: &[u8]) -> Option<CtEvent> {
    let happened = match (kind & 0xff, flags & NLM_F_CREATE) {
        (IPCTNL_MSG_CT_NEW, 0) => Some(CtKind::Changed),
        (IPCTNL_MSG_CT_NEW, _created) => Some(CtKind::Born),
        (IPCTNL_MSG_CT_DELETE, _) => Some(CtKind::Died),
        (_other, _) => None,
    };
    let replied = payload
        .get(NFGEN..)
        .map(view_of)
        .is_some_and(|view| view.replied);
    happened
        .zip(entry_of(payload))
        .map(|(kind, entry)| CtEvent {
            kind,
            entry,
            replied,
        })
}

/// События из одного чтения сокета подписки. Своим обходом, а не [`portion_of`]: у подписки нет
/// `NLMSG_DONE`, а род события различает флаг заголовка, которого тот разбору не отдаёт. Обрыв на
/// хвосте — остановка, а не чтение наугад.
pub fn events_of(buffer: &[u8]) -> Vec<CtEvent> {
    std::iter::successors(Some(buffer), |rest| {
        u32_at(rest, 0)
            .map(|len| aligned(len as usize))
            .filter(|len| *len >= HDR)
            .and_then(|len| rest.get(len..))
    })
    .map_while(|rest| {
        match (
            u32_at(rest, 0).map(|len| len as usize),
            u16_at(rest, 4),
            u16_at(rest, 6),
        ) {
            (Some(len), Some(kind), Some(flags)) if len >= HDR && len <= rest.len() => Some(
                rest.get(HDR..len)
                    .and_then(|payload| event_of(kind, flags, payload)),
            ),
            (_, _, _) => None,
        }
    })
    .flatten()
    .collect()
}

/// Разбор порции дампа. Обход сообщений — общий с вопросами маршрутизатору
/// (`netlink::portion_of`), здесь лишь чем узнаётся запись.
pub fn chunk_of(buffer: &[u8]) -> Chunk {
    match portion_of(buffer, |_kind, record| entry_of(record)) {
        Portion::More(found) => Chunk::More(found),
        Portion::Done(found) => Chunk::Done(found),
        Portion::Failed(code) => Chunk::Failed(code),
    }
}

/// Порция дампа — видами целиком: концы любого семейства, счёт, признак ответа. Вид без исходной
/// четвёрки не отдаётся — как и запись ([`entry_of`]).
pub fn views_chunk_of(buffer: &[u8]) -> Chunk<CtView> {
    let viewed = |record: &[u8]| {
        record
            .get(NFGEN..)
            .map(view_of)
            .filter(|view| view.ends != CtEnds::Unknown)
    };
    match portion_of(buffer, |_kind, record| viewed(record)) {
        Portion::More(found) => Chunk::More(found),
        Portion::Done(found) => Chunk::Done(found),
        Portion::Failed(code) => Chunk::Failed(code),
    }
}
