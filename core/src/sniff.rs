//! СНИФ РАЗГОВОРА — чем разговор назвался сам: вид провода и имя цели из первых байт клиента.
//!
//! Устройство снято с соседей, а не придумано. У sing-box сниф — две оси, `Protocol` и `Domain`
//! (`adapter/inbound.go`): протокол узнаётся и без имени (STUN), а исходов у сниффа три — узнал,
//! `ErrNeedMoreData`, не тот протокол (`common/sniff/sniff.go`). Это ровно полурешётка
//! [`Disclosed`]: `Spoken` · `Awaited` · `Silent`. Имя АДРЕСА (обратная карта DNS —
//! `LookupReverseMapping` у sing-box, `DNSMapping` у mihomo) берётся, только когда разговор не
//! назвался сам, — [`named`], как `RuleHost()` у mihomo. Список IP источником имени не служит ни у
//! кого: это правило над адресом, и живёт оно у потребителя.
//!
//! Пассивно: пакет не удерживается, куски копятся рядом и клеятся одним законом
//! [`crate::splice::by_offset`] — сегменты TCP по `seq`, фреймы `CRYPTO` QUIC по сдвигу.

use crate::detector::{DetectorEvent, Ended};
use crate::disclosure::{joined_with, Disclosed};
use crate::mealy::Mealy;
use crate::splice::Spliced;
pub use crate::target::Target;
use crate::tls::{self, Ech, HelloNeed};
use crate::types::{TcpFlags, TcpSegment};
use crate::word::{Conversation, Word};
use crate::{http_proxy, quic, socks5, stun};

/// Голова разговора от КЛИЕНТА. Байты владеются: у `Mealy::In` своего лайфтайма нет.
///
/// Начало потока называет только `SYN`. Соседям (sing-box, mihomo) оно не нужно — они читают сокет,
/// и поток им уже упорядочил стек; пассивный сниф видит сегменты в порядке провода, и первый
/// пришедший не обязан быть первым в потоке. Принять его за начало значило сделать вердикт
/// зависящим от порядка прихода (закон `core/tests/sniff_laws.rs`): середина потока объявлялась
/// «не TLS» навсегда.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Head {
    /// `SYN` клиента: поток начнётся с `seq + 1`. Данные в самом `SYN` (TCP Fast Open, RFC 7413) —
    /// первые байты потока; выбросить их значило бы не назвать разговор никогда (ревью nevod#389).
    Opened {
        seq: u32,
        bytes: Vec<u8>,
    },
    /// Сегмент потока; `seq` — номер его первого байта, по нему куски встают на место.
    Stream {
        seq: u32,
        bytes: Vec<u8>,
    },
    Datagram(Vec<u8>),
}

impl Head {
    /// `SYN` без данных — так открывается почти всякий поток.
    pub fn opened(seq: u32) -> Head {
        Head::Opened {
            seq,
            bytes: Vec::new(),
        }
    }

    /// Сегмент клиента — в голову: `SYN` без `ACK` открывает поток, сегмент с данными его несёт,
    /// прочее (чистые подтверждения) головы не несёт. Одна проекция на всех краёв: правило «что
    /// считать открытием», выведенное каждым у себя, разошлось бы молча.
    pub fn of_segment(segment: TcpSegment) -> Option<Head> {
        let opens = segment.flags.contains(TcpFlags::SYN) && !segment.flags.contains(TcpFlags::ACK);
        match (opens, segment.payload.is_empty()) {
            (true, _) => Some(Head::Opened {
                seq: segment.seq,
                bytes: segment.payload,
            }),
            (false, false) => Some(Head::Stream {
                seq: segment.seq,
                bytes: segment.payload,
            }),
            (false, true) => None,
        }
    }

    /// Открывает ли голова поток. Без `_`: новый вид головы не соберётся, пока не сказано, открывает
    /// ли он, — потребитель, судящий «начало разговора застали», иначе ошибся бы молча.
    pub fn opens(&self) -> bool {
        match self {
            Head::Opened { .. } => true,
            Head::Stream { .. } | Head::Datagram(_) => false,
        }
    }
}

/// Вид провода — `Protocol` у sing-box. Только то, что ядро узнаёт своими разборщиками. Порядок —
/// ради ключа строки у потребителя (таблица «имя × провенанс × путь» невода).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Wire {
    Tls,
    Quic,
    Stun,
    /// Разговор отдан SOCKS5-прокси: имя — адресат `CONNECT` (как `Destination` входящего SOCKS у
    /// sing-box), а если там адрес — SNI приветствия, идущего следом по тому же потоку.
    Socks,
    /// HTTP-запрос (RFC 9112 §3): цель названа строкой запроса — `CONNECT` к прокси (имя —
    /// адресат туннеля, а если там адрес — SNI приветствия следом, как у SOCKS), absolute-form к
    /// прокси — или заголовком `Host` у запроса к серверу, как `http`-сниф sing-box.
    Http,
}

impl Wire {
    /// Все виды провода. Полноту сторожит исчерпывающий матч в законах (`core/tests/sniff_laws.rs`).
    pub const ALL: [Wire; 5] = [Wire::Tls, Wire::Quic, Wire::Stun, Wire::Socks, Wire::Http];
}

/// Голова грамматики: сколько байт клиента ей нужно, чтобы назвать разговор, — дольше копилка не
/// ждёт. Две ступени, как у Suricata и Zeek: вид узнаётся по первым байтам, а точную нужду говорит
/// поле длины (`tls::hello_need`); здесь — верхняя граница для того, кто копирует (#389 nevod).
/// Матч исчерпывающий: новый вид без объявленной головы не соберётся.
pub const fn head(wire: Wire) -> usize {
    match wire {
        Wire::Tls => tls::HELLO_STREAM_MAX,
        Wire::Socks => SOCKS_ASKED_MAX + tls::HELLO_STREAM_MAX,
        Wire::Http => http_proxy::HEAD_MAX + tls::HELLO_STREAM_MAX,
        Wire::Quic => DEPTH as usize * DATAGRAM_MAX,
        Wire::Stun => DATAGRAM_MAX,
    }
}

/// Бюджет копий — объединение голов, одно место правды для того, кто копирует (правило ядра).
pub const HEAD: usize = largest(&Wire::ALL);

const fn largest(wires: &[Wire]) -> usize {
    match wires {
        [] => 0,
        [first, rest @ ..] => {
            let (here, there) = (head(*first), largest(rest));
            match here > there {
                true => here,
                false => there,
            }
        }
    }
}

/// Датаграмма на пути Ethernet. Копия, снятая до нарезки GSO, — склейка нескольких, но в байтах та
/// же сумма.
const DATAGRAM_MAX: usize = 1500;

/// Голова SOCKS5 до данных (RFC 1928 §3–4, RFC 1929): приветствие с методами, подпереговоры
/// «имя/пароль» и запрос с доменом — каждое поле длины в байт на пределе.
const SOCKS_ASKED_MAX: usize = (2 + 255) + (1 + 1 + 255 + 1 + 255) + (4 + 1 + 255 + 2);

/// Сколько разговора сниф дослушал — знание о НАБЛЮДАТЕЛЕ, а не о разговоре: у `Heard` «голова не
/// кончилась» и «ничего не пришло» — одно `Awaited`. Различие снято с соседей: Zeek ведёт историю
/// соединения (`S1` без данных, `g` — дыра), Suricata — `STREAM_GAP`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hearing {
    /// Начала не видели: ни `SYN`, ни датаграммы.
    Unopened,
    /// Поток открыт, байтов клиента нет.
    Opened,
    /// Датаграммы шли, но ни одной головы в них не узнано; копилка открыта до глубины перестановки.
    Unrecognised { datagrams: u32 },
    /// Голова началась и не кончилась: `heard` байт подряд от начала, `held` скоплено всего (больше —
    /// значит, за дырой).
    Midway { heard: usize, held: usize },
    /// Копилка закрыта, голова так и не сложилась: дыра, которую ничто не закроет, или глубина вышла.
    Holed { heard: usize, held: usize },
    /// Сниф сказал всё, что мог.
    Settled,
}

/// Имя из приветствия и признак ECH рядом. При `Ech::Offered` имя МОЖЕТ быть внешним
/// (`public_name` провайдера), а GREASE снаружи от настоящего ECH не отличить ([`tls::Ech`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Host {
    pub name: Box<str>,
    pub ech: Ech,
}

/// Что разговор сказал о себе — две оси, как у sing-box, и адресат прокси. `target` — `Silent` у
/// разговора, который прокси ничего не называл: его цель — адресат ядра.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heard {
    pub wire: Disclosed<Wire>,
    pub host: Disclosed<Host>,
    pub target: Disclosed<Target>,
}

impl Word for Heard {
    type Of = Conversation;
}

/// Не сказано ничего — ⊥ всех осей.
pub fn unheard() -> Heard {
    Heard {
        wire: Disclosed::Awaited,
        host: Disclosed::Awaited,
        target: Disclosed::Awaited,
    }
}

/// Голова прошла и не назвала ничего: не тот протокол.
fn silent() -> Heard {
    Heard {
        wire: Disclosed::Silent,
        host: Disclosed::Silent,
        target: Disclosed::Silent,
    }
}

/// Соединение знаний (§5) — по каждой оси. Двух разных значений одной оси у разговора не бывает
/// (приветствие одно), правило вырождено: остаётся сказанное первым.
fn joined(known: Heard, said: Heard) -> Heard {
    Heard {
        wire: joined_with(known.wire, said.wire, |mine, _theirs| mine),
        host: joined_with(known.host, said.host, |mine, _theirs| mine),
        target: joined_with(known.target, said.target, |mine, _theirs| mine),
    }
}

/// Сколько клиентских датаграмм сниф смотрит, прежде чем закрыть копилку. У UDP нет открытия: провод
/// вправе переставить датаграммы, и `Initial` может прийти после пакета, который QUIC не узнаёт;
/// закрыть копилку на первом же чужом пакете значило сделать итог зависящим от порядка прихода.
/// Глубина перестановки UDP на пути — единицы позиций; шестнадцать берутся с запасом.
const DEPTH: u32 = 16;

/// Что копится, пока разговор не назвался. Режимы с разными данными, не `Option`.
///
/// Узнанное живёт состоянием и не выводится заново (nevod#389): склеенный поток — [`Spliced`],
/// разобранный запрос прокси — [`Phase::Tunnel`], порог, раньше которого разбор не изменит
/// вердикта, — `ready_at`. Выводить их на каждом сегменте из сырых кусков значило платить квадратом
/// и терять узнанное за первой дырой.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Gathered {
    /// Начала не видели. Сегменты, пришедшие раньше `SYN`, ждут его по своим `seq` — не больше
    /// головы: порядок провода не обещан, и середина, пришедшая первой, не теряется.
    Fresh {
        early: Vec<(u32, Vec<u8>)>,
    },
    /// Начало потока известно — первый байт за `SYN`.
    Stream(Stream),
    Datagrams {
        crypto: Spliced,
        seen: u32,
    },
    /// Копилка закрыта без головы — за пределом, где недостающего уже не будет. Начало потока
    /// помнится: `SYN` с другим началом — уже другой разговор.
    Holed {
        start: Option<u32>,
        heard: usize,
        held: usize,
    },
    /// Сниф сказал всё, что мог: дальше идут данные, а не голова.
    Settled {
        start: Option<u32>,
    },
}

/// Поток, чьё начало известно.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Stream {
    start: u32,
    spliced: Spliced,
    phase: Phase,
    /// Длина склеенного, раньше которой новый разбор вердикта не изменит.
    ready_at: usize,
}

/// Что из головы уже узнано.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Phase {
    /// Вид провода ещё не решён; у HTTP — до какого байта конец заголовков уже искали.
    Head { scanned: usize },
    /// Запрос прокси разобран: вид провода, адресат и где начинается внутренний поток. Дальше
    /// слушается только внутреннее приветствие — запрос не перечитывается.
    Tunnel {
        wire: Wire,
        target: Option<Target>,
        inner: usize,
    },
}

/// Сниф одного разговора. Ведёт его [`crate::flow_table::FlowTable`] по ключу разговора.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sniff {
    heard: Heard,
    gathered: Gathered,
}

impl Sniff {
    pub fn new() -> Self {
        Sniff {
            heard: unheard(),
            gathered: Gathered::Fresh { early: Vec::new() },
        }
    }

    pub fn heard(&self) -> &Heard {
        &self.heard
    }

    /// Начнёт ли эта голова другой разговор, — тем же правилом, каким сниф сам обнуляет знание.
    /// Потребителю, который держит рядом со сниффом своё (счёт копий, путь), второе правило
    /// «новый ли разговор» разошлось бы с этим молча.
    pub fn renews(&self, head: &Head) -> bool {
        renews(&self.gathered, head)
    }

    /// Сколько разговора дослушано — «не дослушали» отдельно от «молчит».
    pub fn hearing(&self) -> Hearing {
        match &self.gathered {
            Gathered::Fresh { .. } => Hearing::Unopened,
            Gathered::Stream(stream) => match stream.spliced.held() {
                0 => Hearing::Opened,
                held => Hearing::Midway {
                    heard: stream.spliced.glued().len(),
                    held,
                },
            },
            Gathered::Datagrams { crypto, seen } => match crypto.held() {
                0 => Hearing::Unrecognised { datagrams: *seen },
                held => Hearing::Midway {
                    heard: crypto.glued().len(),
                    held,
                },
            },
            Gathered::Holed { heard, held, .. } => Hearing::Holed {
                heard: *heard,
                held: *held,
            },
            Gathered::Settled { .. } => Hearing::Settled,
        }
    }
}

impl Default for Sniff {
    fn default() -> Self {
        Sniff::new()
    }
}

/// Сниф не объявляет конца, даже сказав всё: таблица, убрав его, создала бы на следующем пакете
/// свежий, и тот принял бы середину потока за голову. Уходит по простою вместе с разговором.
impl Ended for Sniff {}

impl Mealy for Sniff {
    type In = DetectorEvent<Head>;
    /// Новое знание — только когда оно выросло.
    type Out = Option<Heard>;
    type Log = ();

    fn step(self, input: DetectorEvent<Head>) -> (Self, Option<Heard>, ()) {
        match input {
            DetectorEvent::Packet { input, .. } => {
                let (gathered, said, renewed) = gather(self.gathered, input);
                // Другой разговор под тем же ключом знания прежнего не наследует.
                let heard = match renewed {
                    true => said,
                    false => joined(self.heard.clone(), said),
                };
                let grew = (heard != self.heard).then(|| heard.clone());
                (Sniff { heard, gathered }, grew, ())
            }
            DetectorEvent::Tick { .. }
            | DetectorEvent::Opaque { .. }
            | DetectorEvent::Torn { .. } => (self, None, ()),
        }
    }
}

/// Начало потока, которое помнит копилка.
fn started(gathered: &Gathered) -> Option<u32> {
    match gathered {
        Gathered::Stream(stream) => Some(stream.start),
        Gathered::Holed { start, .. } | Gathered::Settled { start } => *start,
        Gathered::Fresh { .. } | Gathered::Datagrams { .. } => None,
    }
}

/// Начинает ли голова другой разговор под тем же ключом: `SYN` с другим началом (новый ISN). Повтор
/// `SYN` с тем же началом — тот же разговор.
fn renews(gathered: &Gathered, head: &Head) -> bool {
    match head {
        Head::Opened { seq, .. } => started(gathered).is_some_and(|s| s != seq.wrapping_add(1)),
        Head::Stream { .. } | Head::Datagram(_) => false,
    }
}

/// Голова в копилку и что из копилки уже читается; третье — начался ли другой разговор.
fn gather(gathered: Gathered, head: Head) -> (Gathered, Heard, bool) {
    let other = renews(&gathered, &head);
    let (gathered, heard) = match (gathered, head) {
        // `SYN` с другим началом — другой разговор под тем же ключом (новый ISN): копилка заново.
        (_, Head::Opened { seq, bytes }) if other => opened(seq, bytes, Vec::new()),
        (Gathered::Fresh { early }, Head::Opened { seq, bytes }) => opened(seq, bytes, early),
        // Сегмент без виденного начала ждёт `SYN`; знание остаётся ⊥ — это слепота, а не молчание.
        (Gathered::Fresh { early }, Head::Stream { seq, bytes }) => (
            Gathered::Fresh {
                early: waits(early, seq, bytes),
            },
            unheard(),
        ),
        (closed @ (Gathered::Settled { .. } | Gathered::Holed { .. }), _) => (closed, unheard()),
        (Gathered::Stream(stream), Head::Stream { seq, bytes }) => {
            judged(stream.placed(seq, &bytes))
        }
        // Повтор `SYN` того же начала: его данные (TFO) — на своё место.
        (Gathered::Stream(stream), Head::Opened { seq, bytes }) => {
            judged(stream.placed(seq.wrapping_add(1), &bytes))
        }
        (Gathered::Fresh { .. }, Head::Datagram(datagram)) => {
            datagrams(Spliced::default(), 0, &datagram)
        }
        (Gathered::Datagrams { crypto, seen }, Head::Datagram(datagram)) => {
            datagrams(crypto, seen, &datagram)
        }
        // Поток и датаграмма под одним ключом — ключ спутан у вызывающего; копилку не трогаем.
        (kept @ Gathered::Stream(_), Head::Datagram(_))
        | (kept @ Gathered::Datagrams { .. }, Head::Stream { .. })
        | (kept @ Gathered::Datagrams { .. }, Head::Opened { .. }) => (kept, unheard()),
    };
    (gathered, heard, other)
}

/// Сегмент до `SYN` — в ожидание, пока ждущих меньше головы: дальше середина не голова.
fn waits(early: Vec<(u32, Vec<u8>)>, seq: u32, bytes: Vec<u8>) -> Vec<(u32, Vec<u8>)> {
    let held: usize = early.iter().map(|(_, b)| b.len()).sum();
    match held + bytes.len() <= HEAD {
        true => early.into_iter().chain([(seq, bytes)]).collect(),
        false => early,
    }
}

/// Поток открыт `SYN` с началом `seq + 1`: его данные (TFO) — с нуля, ждавшие — на свои места.
fn opened(seq: u32, bytes: Vec<u8>, early: Vec<(u32, Vec<u8>)>) -> (Gathered, Heard) {
    let start = seq.wrapping_add(1);
    let fresh = Stream {
        start,
        spliced: Spliced::default(),
        phase: Phase::Head { scanned: 0 },
        ready_at: 0,
    };
    judged(
        std::iter::once((start, bytes))
            .chain(early)
            .fold(fresh, |stream, (seq, bytes)| stream.placed(seq, &bytes)),
    )
}

impl Stream {
    /// Сегмент на свой сдвиг от начала. До начала байтов потока не бывает — такой сегмент чужой
    /// (`seq` из другого разговора под тем же ключом) и не кладётся.
    fn placed(self, seq: u32, bytes: &[u8]) -> Stream {
        let offset = seq.wrapping_sub(self.start);
        match offset < u32::MAX / 2 {
            true => Stream {
                spliced: self.spliced.taken(u64::from(offset), bytes),
                ..self
            },
            false => self,
        }
    }

    fn settled(&self, heard: Heard) -> (Gathered, Heard) {
        (
            Gathered::Settled {
                start: Some(self.start),
            },
            heard,
        )
    }
}

/// Разбор — только когда склеенное доросло до порога, раньше которого вердикт не изменится; иначе
/// ждать (или закрыть копилку за головой).
fn judged(stream: Stream) -> (Gathered, Heard) {
    let len = stream.spliced.glued().len();
    match (len > 0 && len >= stream.ready_at, stream.phase.clone()) {
        (false, _) => waited(stream),
        (true, Phase::Head { scanned }) => {
            let first = stream.spliced.glued()[0];
            match first {
                socks5::VERSION => socks(stream),
                // Метод HTTP — заглавные латинские; первый байт TLS (0x16) и SOCKS (0x05) — не они.
                upper if upper.is_ascii_uppercase() => http(stream, scanned),
                _tls_or_foreign => tls_stream(stream),
            }
        }
        (
            true,
            Phase::Tunnel {
                wire,
                target,
                inner,
            },
        ) => tunneled(stream, wire, target, inner),
    }
}

fn tls_stream(stream: Stream) -> (Gathered, Heard) {
    match tls::hello_need(stream.spliced.glued()) {
        HelloNeed::Complete(record) => stream.settled(hello(&record, Disclosed::Spoken(Wire::Tls))),
        HelloNeed::NotHello | HelloNeed::Oversized { .. } => stream.settled(silent()),
        HelloNeed::More { at_least } => waited(Stream {
            ready_at: stream.spliced.glued().len() + at_least,
            ..stream
        }),
    }
}

/// Вид провода, который уже ясен копилке: туннель — свой; голова — по первому байту.
fn guessed(stream: &Stream) -> Option<Wire> {
    match &stream.phase {
        Phase::Tunnel { wire, .. } => Some(*wire),
        Phase::Head { .. } => stream.spliced.glued().first().map(|first| match *first {
            socks5::VERSION => Wire::Socks,
            upper if upper.is_ascii_uppercase() => Wire::Http,
            _tls_or_foreign => Wire::Tls,
        }),
    }
}

/// Ждать продолжения либо, за головой грамматики, закрыть копилку: скоплено больше головы, а голова
/// не сложилась — значит, дыра, которую не закроет ничто. Узнанное до дыры остаётся сказанным: у
/// туннеля — вид провода и адресат, имя из запроса (ревью #389: домен `CONNECT` терялся за дырой в
/// приветствии, потому что выводился заново).
fn waited(stream: Stream) -> (Gathered, Heard) {
    let limit = guessed(&stream).map_or(HEAD, head);
    match stream.spliced.held() > limit {
        true => {
            let heard = match &stream.phase {
                Phase::Tunnel { wire, target, .. } => {
                    proxied(*wire, target.clone(), None, Ech::Absent)
                }
                Phase::Head { .. } => silent(),
            };
            (
                Gathered::Holed {
                    start: Some(stream.start),
                    heard: stream.spliced.glued().len(),
                    held: stream.spliced.held(),
                },
                heard,
            )
        }
        false => (Gathered::Stream(stream), unheard()),
    }
}

/// Знание о разговоре, отданном прокси: вид провода, адресат; имя — из запроса, а если там
/// адрес — SNI приветствия следом.
fn proxied(wire: Wire, target: Option<Target>, sni: Option<String>, ech: Ech) -> Heard {
    let host = target
        .as_ref()
        .and_then(Target::name)
        .map(str::to_owned)
        .or(sni)
        .map(|name| {
            Disclosed::Spoken(Host {
                name: name.into_boxed_str(),
                ech,
            })
        })
        .unwrap_or(Disclosed::Silent);
    Heard {
        wire: Disclosed::Spoken(wire),
        host,
        target: target.map_or(Disclosed::Silent, Disclosed::Spoken),
    }
}

/// Что клиент SOCKS5 сказал до данных (RFC 1928 §3–4): приветствие с методами, при методе
/// «имя/пароль» — его подпереговоры (RFC 1929), затем запрос. Сторона клиента — без ответов
/// сервера: выбранный метод узнаётся по тому, что клиент шлёт следом.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Asked {
    More,
    Broken,
    /// `CONNECT` к адресату; `end` — где кончился запрос и начинаются данные.
    Connect {
        target: Option<Target>,
        end: usize,
    },
    /// Не `CONNECT` (`UDP ASSOCIATE`, `BIND`) — данных по потоку не будет.
    Other,
}

fn asked(glued: &[u8]) -> Asked {
    match glued.get(1) {
        None => Asked::More,
        Some(&methods) => {
            let after_greeting = 2 + usize::from(methods);
            match glued.get(after_greeting) {
                None => Asked::More,
                // Подпереговоры «имя/пароль»: версия 1, имя, пароль.
                Some(&0x01) => match glued.get(after_greeting + 1) {
                    None => Asked::More,
                    Some(&user) => {
                        let password_at = after_greeting + 2 + usize::from(user);
                        match glued.get(password_at) {
                            None => Asked::More,
                            Some(&password) => {
                                request(glued, password_at + 1 + usize::from(password))
                            }
                        }
                    }
                },
                Some(&socks5::VERSION) => request(glued, after_greeting),
                Some(_) => Asked::Broken,
            }
        }
    }
}

/// Запрос: версия, команда, резерв, вид адреса, адрес, порт.
fn request(glued: &[u8], at: usize) -> Asked {
    let head = glued.get(at..at + 4);
    let (command, atyp) = match head {
        None => return Asked::More,
        Some(head) => (head[1], head[3]),
    };
    let address = at + 4;
    let addressed =
        |(ip, port): (std::net::IpAddr, u16)| Target::Address(std::net::SocketAddr::new(ip, port));
    let port_at = |end: usize| {
        glued
            .get(end - 2..end)
            .map(|two| u16::from_be_bytes([two[0], two[1]]))
    };
    let (target, end) = match atyp {
        socks5::ATYP_V4 => {
            let end = address + 4 + 2;
            let ip = glued
                .get(address..address + 4)
                .and_then(|four| <[u8; 4]>::try_from(four).ok())
                .map(std::net::IpAddr::from);
            (ip.zip(port_at(end)).map(addressed), end)
        }
        socks5::ATYP_V6 => {
            let end = address + 16 + 2;
            let ip = glued
                .get(address..address + 16)
                .and_then(|sixteen| <[u8; 16]>::try_from(sixteen).ok())
                .map(std::net::IpAddr::from);
            (ip.zip(port_at(end)).map(addressed), end)
        }
        socks5::ATYP_DOMAIN => match glued.get(address) {
            None => return Asked::More,
            Some(&length) => {
                let end = address + 1 + usize::from(length) + 2;
                // Пустой домен — не адресат; IP-литерал в поле домена — адрес, а не имя (ревью
                // #389: иначе он перебивал SNI приветствия).
                let name = glued
                    .get(address + 1..address + 1 + usize::from(length))
                    .and_then(|bytes| std::str::from_utf8(bytes).ok())
                    .filter(|name| !name.is_empty());
                (
                    name.zip(port_at(end))
                        .map(|(name, port)| Target::of(name, port)),
                    end,
                )
            }
        },
        _unknown => return Asked::Broken,
    };
    match (glued.len() >= end, command == socks5::CONNECT) {
        (false, _) => Asked::More,
        (true, false) => Asked::Other,
        (true, true) => Asked::Connect { target, end },
    }
}

/// Разговор, отданный SOCKS5-прокси: имя — адресат `CONNECT` либо SNI приветствия следом; ECH —
/// из приветствия. Знание выдаётся, когда судимо приветствие: имя и признак рядом с ним — одно
/// слово, и выдать имя раньше значило бы потом спорить с собой о признаке.
fn socks(stream: Stream) -> (Gathered, Heard) {
    match asked(stream.spliced.glued()) {
        // Запрос SOCKS короток (`SOCKS_ASKED_MAX`): перечитать его на росте дёшево.
        Asked::More => waited(Stream {
            ready_at: stream.spliced.glued().len() + 1,
            ..stream
        }),
        Asked::Broken => stream.settled(silent()),
        Asked::Other => stream.settled(Heard {
            wire: Disclosed::Spoken(Wire::Socks),
            host: Disclosed::Silent,
            target: Disclosed::Silent,
        }),
        Asked::Connect { target, end } => {
            let tunnel = Phase::Tunnel {
                wire: Wire::Socks,
                target: target.clone(),
                inner: end,
            };
            tunneled(
                Stream {
                    phase: tunnel,
                    ready_at: 0,
                    ..stream
                },
                Wire::Socks,
                target,
                end,
            )
        }
    }
}

/// Метод HTTP — заглавное слово до пробела не длиннее шестнадцати байт (длиннейший, `OPTIONS`, —
/// семь): судится по началу, за постоянное время.
fn method_ok(glued: &[u8]) -> bool {
    let token: Vec<u8> = glued.iter().take(16).copied().collect();
    let word = token.iter().take_while(|b| **b != b' ');
    let spaced = token.contains(&b' ') || token.len() < 16;
    spaced && word.clone().all(u8::is_ascii_uppercase)
}

/// Разговор, отданный HTTP-клиентом: `CONNECT` — туннель, как у SOCKS; запрос к ресурсу назван
/// сразу (приветствия за ним нет). Адрес вместо имени — не имя: назовёт приветствие либо никто,
/// а адресатом он остаётся.
///
/// Конец заголовков ищется только в первых `HEAD_MAX` байтах и только среди новых: вердикт не
/// зависит от того, как поток нарезан (ревью #389: одним куском 8,3 КБ — имя, кусками — молчание),
/// и каждый байт просматривается один раз.
fn http(stream: Stream, scanned: usize) -> (Gathered, Heard) {
    let glued = stream.spliced.glued();
    let window = &glued[..glued.len().min(http_proxy::HEAD_MAX + 4)];
    let from = scanned.saturating_sub(3).min(window.len());
    let end = window[from..]
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|at| from + at + 4);
    match (end, method_ok(glued), glued.len() > http_proxy::HEAD_MAX) {
        (_, false, _) | (None, true, true) => tls_stream(stream),
        (None, true, false) => {
            let scanned = window.len();
            waited(Stream {
                phase: Phase::Head { scanned },
                ready_at: glued.len() + 1,
                ..stream
            })
        }
        (Some(end), true, _) => match http_proxy::asked(&window[..end]) {
            http_proxy::Asked::Connect { target, end } => {
                let tunnel = Phase::Tunnel {
                    wire: Wire::Http,
                    target: target.clone(),
                    inner: end,
                };
                tunneled(
                    Stream {
                        phase: tunnel,
                        ready_at: 0,
                        ..stream
                    },
                    Wire::Http,
                    target,
                    end,
                )
            }
            http_proxy::Asked::Resource { host, target } => stream.settled(Heard {
                wire: Disclosed::Spoken(Wire::Http),
                host: host
                    .filter(|host| host.parse::<std::net::IpAddr>().is_err())
                    .map(|name| {
                        Disclosed::Spoken(Host {
                            name: name.into_boxed_str(),
                            ech: Ech::Absent,
                        })
                    })
                    .unwrap_or(Disclosed::Silent),
                target: target.map_or(Disclosed::Silent, Disclosed::Spoken),
            }),
            // Заголовки кончились, а запрос не тот — не HTTP: судит приветствие.
            http_proxy::Asked::NotHttp | http_proxy::Asked::More => tls_stream(stream),
        },
    }
}

/// Туннель прокси (`CONNECT` SOCKS5 или HTTP): имя — адресат, а если адресат — адрес, SNI
/// приветствия следом; ECH — из приветствия. Знание выдаётся, когда судимо приветствие: имя и
/// признак рядом с ним — одно слово, и выдать имя раньше значило бы потом спорить с собой о
/// признаке. Адресат — каким его написал клиент; неразборчивый (нет порта) — `Silent`.
fn tunneled(stream: Stream, wire: Wire, target: Option<Target>, inner: usize) -> (Gathered, Heard) {
    let glued = stream.spliced.glued();
    match tls::hello_need(glued.get(inner..).unwrap_or(&[])) {
        HelloNeed::Complete(record) => stream.settled(proxied(
            wire,
            target,
            tls::sni(&record).map(|sni| sni.name),
            tls::ech(&record),
        )),
        // Данные пошли и это не приветствие: его не будет, ECH не предложен.
        HelloNeed::NotHello | HelloNeed::Oversized { .. } => {
            stream.settled(proxied(wire, target, None, Ech::Absent))
        }
        HelloNeed::More { at_least } => waited(Stream {
            ready_at: glued.len().max(inner) + at_least,
            ..stream
        }),
    }
}

/// Имя и ECH из приветствия, вид провода — от зовущего (у QUIC он известен до приветствия).
/// Приветствие напрямую прокси ничего не называет: адресат — тот, кому оно ушло.
fn hello(record: &[u8], wire: Disclosed<Wire>) -> Heard {
    Heard {
        wire,
        host: tls::sni(record)
            .map(|sni| {
                Disclosed::Spoken(Host {
                    name: sni.name.into_boxed_str(),
                    ech: tls::ech(record),
                })
            })
            .unwrap_or(Disclosed::Silent),
        target: Disclosed::Silent,
    }
}

fn datagrams(crypto: Spliced, seen: u32, datagram: &[u8]) -> (Gathered, Heard) {
    let crypto = quic::crypto_of(datagram)
        .into_iter()
        .fold(crypto, |crypto, (at, bytes)| crypto.taken(at, &bytes));
    let seen = seen + 1;
    match (stun::carries(datagram), crypto.held() == 0) {
        (true, _) => (
            Gathered::Settled { start: None },
            Heard {
                wire: Disclosed::Spoken(Wire::Stun),
                host: Disclosed::Silent,
                target: Disclosed::Silent,
            },
        ),
        // Ни STUN, ни `Initial` пока не было: вид — не наш, пока не доказано обратное, а имя не
        // сказано, пока копилка открыта, — `Initial` вправе прийти позже.
        (false, true) => match closed(&crypto, seen) {
            true => (Gathered::Settled { start: None }, silent()),
            false => (
                Gathered::Datagrams { crypto, seen },
                Heard {
                    wire: Disclosed::Silent,
                    host: Disclosed::Awaited,
                    target: Disclosed::Silent,
                },
            ),
        },
        (false, false) => initials(crypto, seen),
    }
}

/// Копилка датаграмм закрыта: глубина перестановки вышла либо скоплено больше приветствия.
fn closed(crypto: &Spliced, seen: u32) -> bool {
    seen >= DEPTH || crypto.held() > tls::HELLO_MAX
}

/// QUIC узнан по расшифрованному `Initial`; имя ждёт, пока склейка `CRYPTO` не наберёт длины
/// приветствия, объявленной его заголовком, — не числа датаграмм: Chrome с ML-KEM кладёт
/// приветствие в несколько `Initial`, Chaos Protection тасует фреймы.
fn initials(crypto: Spliced, seen: u32) -> (Gathered, Heard) {
    let quic = Disclosed::Spoken(Wire::Quic);
    let unnamed = |host| Heard {
        wire: quic,
        host,
        target: Disclosed::Silent,
    };
    match tls::message_need(crypto.glued()) {
        HelloNeed::Complete(record) => (Gathered::Settled { start: None }, hello(&record, quic)),
        HelloNeed::NotHello | HelloNeed::Oversized { .. } => (
            Gathered::Settled { start: None },
            unnamed(Disclosed::Silent),
        ),
        HelloNeed::More { .. } => match closed(&crypto, seen) {
            true => (
                Gathered::Holed {
                    start: None,
                    heard: crypto.glued().len(),
                    held: crypto.held(),
                },
                unnamed(Disclosed::Silent),
            ),
            false => (
                Gathered::Datagrams { crypto, seen },
                unnamed(Disclosed::Awaited),
            ),
        },
    }
}

/// Итоговое имя разговора.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Name<'a> {
    /// Разговор назвался сам.
    Sniffed(&'a Host),
    /// Сам не назвался; имя знает адрес (обратная карта DNS). На общем адресе CDN оно одно из
    /// многих — потому отдельным словом, а не как сказанное разговором.
    Mapped(&'a str),
    Unknown,
}

/// `RuleHost()` mihomo: сниф, иначе имя адреса. Тотально: строка «не опознано» законна.
pub fn named<'a>(heard: &'a Heard, mapped: Option<&'a str>) -> Name<'a> {
    match (&heard.host, mapped) {
        (Disclosed::Spoken(host), _) => Name::Sniffed(host),
        (Disclosed::Silent | Disclosed::Awaited, Some(name)) => Name::Mapped(name),
        (Disclosed::Silent | Disclosed::Awaited, None) => Name::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn fed(heads: Vec<Head>) -> Heard {
        let at = Instant::now();
        heads
            .into_iter()
            .fold(Sniff::new(), |sniff, input| {
                sniff.step(DetectorEvent::Packet { input, at }).0
            })
            .heard
    }

    /// Приветствие, разрезанное на три сегмента и пришедшее вразнобой, называется — как у браузера,
    /// которому `ClientHello` давно не влезает в один сегмент.
    #[test]
    fn a_split_hello_is_named_whatever_the_order() {
        let hello = tls::build_client_hello("example.org");
        let (a, rest) = hello.split_at(7);
        let (b, c) = rest.split_at(20);
        let heard = fed(vec![
            Head::opened(999),
            Head::Stream {
                seq: 1000,
                bytes: a.to_vec(),
            },
            Head::Stream {
                seq: 1027,
                bytes: c.to_vec(),
            },
            Head::Stream {
                seq: 1007,
                bytes: b.to_vec(),
            },
        ]);
        assert_eq!(heard.wire, Disclosed::Spoken(Wire::Tls));
        assert_eq!(
            heard.host,
            Disclosed::Spoken(Host {
                name: "example.org".into(),
                ech: Ech::Absent
            })
        );
    }

    fn after(heads: Vec<Head>) -> Sniff {
        let at = Instant::now();
        heads.into_iter().fold(Sniff::new(), |sniff, input| {
            sniff.step(DetectorEvent::Packet { input, at }).0
        })
    }

    /// Датаграммы без грамматики (не QUIC, не STUN) копятся до глубины `DEPTH`, не дальше: иначе
    /// игра или DNS копировались бы до бюджета.
    #[test]
    fn datagrams_without_grammar_settle_at_depth() {
        let noise = |n: u32| after((0..n).map(|_| Head::Datagram(vec![0; 20])).collect());
        assert_eq!(
            noise(DEPTH - 1).hearing(),
            Hearing::Unrecognised {
                datagrams: DEPTH - 1
            }
        );
        assert_eq!(noise(DEPTH).hearing(), Hearing::Settled);
    }

    /// Склейка `CRYPTO`, переросшая приветствие, закрывает копилку датаграмм.
    #[test]
    fn a_crypto_pile_beyond_a_hello_closes() {
        assert!(closed(
            &Spliced::default().taken(0, &vec![0; tls::HELLO_MAX + 1]),
            0
        ));
        assert!(!closed(&Spliced::default().taken(0, &[0; 10]), 0));
    }

    /// Сегменты до `SYN` (запись с середины) ждут не больше головы.
    #[test]
    fn segments_before_the_syn_never_hold_more_than_a_head() {
        let early = after(
            (0..(HEAD / 1000 + 4) as u32)
                .map(|i| Head::Stream {
                    seq: 1000 + i * 1000,
                    bytes: vec![0; 1000],
                })
                .collect(),
        );
        let held: usize = match &early.gathered {
            Gathered::Fresh { early } => early.iter().map(|(_, bytes)| bytes.len()).sum(),
            Gathered::Stream(_)
            | Gathered::Datagrams { .. }
            | Gathered::Holed { .. }
            | Gathered::Settled { .. } => usize::MAX,
        };
        assert!(held <= HEAD, "{held} > {HEAD}");
    }

    /// Сегмент с `seq` до начала потока — из другого разговора под тем же ключом: не кладётся.
    #[test]
    fn a_segment_before_the_start_is_not_placed() {
        let sniff = after(vec![
            Head::opened(999),
            Head::Stream {
                seq: 900,
                bytes: vec![0x16; 50],
            },
        ]);
        assert_eq!(sniff.hearing(), Hearing::Opened);
    }

    /// Недочитанное приветствие — «ждать», не «молчит».
    #[test]
    fn half_a_hello_is_awaited() {
        let hello = tls::build_client_hello("example.org");
        let heard = fed(vec![
            Head::opened(0),
            Head::Stream {
                seq: 1,
                bytes: hello[..10].to_vec(),
            },
        ]);
        assert_eq!(heard, unheard());
    }

    /// Обфусцированный провод (MTProto, голые байты) — обе оси молчат, имени не выдумываем.
    #[test]
    fn an_obfuscated_stream_is_silent() {
        let heard = fed(vec![
            Head::opened(0),
            Head::Stream {
                seq: 1,
                bytes: vec![0xef, 0x3a, 0x91, 0x02, 0x7c, 0x00],
            },
        ]);
        assert_eq!(heard, silent());
    }

    /// Данные после приветствия знания не меняют: голова одна.
    #[test]
    fn data_after_the_hello_changes_nothing() {
        let hello = tls::build_client_hello("example.org");
        let after = fed(vec![
            Head::opened(0),
            Head::Stream {
                seq: 1,
                bytes: hello.clone(),
            },
            Head::Stream {
                seq: 1 + hello.len() as u32,
                bytes: vec![0x17, 0x03, 0x03, 0, 1, 0],
            },
        ]);
        assert_eq!(
            after,
            fed(vec![
                Head::opened(0),
                Head::Stream {
                    seq: 1,
                    bytes: hello
                }
            ])
        );
    }

    /// Сегмент без виденного `SYN` не говорит ни «TLS», ни «не TLS»: начала мы не видели, и
    /// середина потока за голову не принимается.
    #[test]
    fn a_stream_without_its_opening_is_awaited() {
        let hello = tls::build_client_hello("example.org");
        let heard = fed(vec![Head::Stream {
            seq: 1,
            bytes: hello,
        }]);
        assert_eq!(heard, unheard());
    }

    /// Поток клиента SOCKS5: приветствие, (подпереговоры), запрос, данные.
    fn socks_stream(auth: bool, command: u8, target: &[u8], data: &[u8]) -> Vec<u8> {
        let greeting: Vec<u8> = match auth {
            false => vec![5, 1, 0],
            true => vec![5, 2, 0, 2],
        };
        let login: Vec<u8> = match auth {
            false => Vec::new(),
            true => vec![1, 3, b'b', b'o', b'b', 2, b'p', b'w'],
        };
        let request: Vec<u8> = [5, command, 0]
            .into_iter()
            .chain(target.iter().copied())
            .chain([1, 187])
            .collect();
        [greeting, login, request, data.to_vec()].concat()
    }

    fn domain(name: &str) -> Vec<u8> {
        [socks5::ATYP_DOMAIN, name.len() as u8]
            .into_iter()
            .chain(name.bytes())
            .collect()
    }

    fn opened(bytes: Vec<u8>) -> Heard {
        fed(vec![Head::opened(0), Head::Stream { seq: 1, bytes }])
    }

    /// Машина после голов.
    fn machine(heads: Vec<Head>) -> Sniff {
        let at = Instant::now();
        heads.into_iter().fold(Sniff::new(), |sniff, input| {
            sniff.step(DetectorEvent::Packet { input, at }).0
        })
    }

    fn name_of(heard: &Heard) -> Option<String> {
        match &heard.host {
            Disclosed::Spoken(host) => Some(host.name.to_string()),
            Disclosed::Silent | Disclosed::Awaited => None,
        }
    }

    /// Данные в самом `SYN` (TCP Fast Open) — первые байты потока: разговор назван ими (ревью
    /// #389: прежде они выбрасывались, и имя не называлось никогда).
    #[test]
    fn data_in_the_syn_is_the_start_of_the_stream() {
        let heard = fed(vec![Head::Opened {
            seq: 0,
            bytes: tls::build_client_hello("fast.example"),
        }]);
        assert_eq!(name_of(&heard).as_deref(), Some("fast.example"));
    }

    /// `SYN` с другим началом под тем же ключом — другой разговор: его имя своё, знание прежнего
    /// не наследуется и не перебивает (ревью #389: новое соединение не было слышно вовсе).
    #[test]
    fn another_syn_is_another_conversation() {
        let heard = fed(vec![
            Head::opened(0),
            Head::Stream {
                seq: 1,
                bytes: tls::build_client_hello("first.example"),
            },
            Head::opened(5000),
            Head::Stream {
                seq: 5001,
                bytes: tls::build_client_hello("second.example"),
            },
        ]);
        assert_eq!(name_of(&heard).as_deref(), Some("second.example"));
        let repeated = fed(vec![
            Head::opened(0),
            Head::Stream {
                seq: 1,
                bytes: tls::build_client_hello("first.example"),
            },
            Head::opened(0),
        ]);
        assert_eq!(
            name_of(&repeated).as_deref(),
            Some("first.example"),
            "повтор того же SYN — тот же разговор"
        );
    }

    /// Домен `CONNECT` узнан до дыры — и остаётся сказанным, когда копилка закрывается дырой в
    /// приветствии: вид провода и адресат тоже (ревью #389: прежде домен выводился заново из
    /// склеенного и терялся за дырой, а знание обнулялось по обеим осям).
    #[test]
    fn a_connect_learnt_before_a_hole_survives_it() {
        let request = socks_stream(false, socks5::CONNECT, &domain("asked.example"), &[]);
        let after_hole: Vec<Head> = (0..240)
            .map(|n| Head::Stream {
                seq: 1 + request.len() as u32 + 100 + n * 500,
                bytes: vec![0x16; 500],
            })
            .collect();
        let sniff = machine(
            [
                Head::opened(0),
                Head::Stream {
                    seq: 1,
                    bytes: request.clone(),
                },
            ]
            .into_iter()
            .chain(after_hole)
            .collect(),
        );
        assert!(
            matches!(sniff.hearing(), Hearing::Holed { .. }),
            "{:?}",
            sniff.hearing()
        );
        assert_eq!(sniff.heard().wire, Disclosed::Spoken(Wire::Socks));
        assert_eq!(name_of(sniff.heard()).as_deref(), Some("asked.example"));
        assert_eq!(
            sniff.heard().target,
            Disclosed::Spoken(Target::Name {
                name: "asked.example".into(),
                port: 443
            })
        );
    }

    /// Вердикт HTTP не зависит от нарезки: заголовки, кончающиеся у предела, — одним куском и по
    /// байту одно и то же; за пределом — одно и то же «не HTTP» (ревью #389: одним куском 8,3 КБ —
    /// имя, кусками — молчание).
    #[test]
    fn an_http_verdict_does_not_depend_on_the_chopping() {
        let request = |filler: usize| -> Vec<u8> {
            [
                &b"GET http://far.example/ HTTP/1.1\r\nX: "[..],
                &vec![b'x'; filler][..],
                &b"\r\n\r\n"[..],
            ]
            .concat()
        };
        let by_byte = |bytes: &[u8]| {
            fed(std::iter::once(Head::opened(0))
                .chain(bytes.iter().enumerate().map(|(n, b)| Head::Stream {
                    seq: 1 + n as u32,
                    bytes: vec![*b],
                }))
                .collect())
        };
        [8000usize, 8300].iter().for_each(|filler| {
            let whole = opened(request(*filler));
            let chopped = by_byte(&request(*filler));
            assert_eq!(name_of(&whole), name_of(&chopped), "заполнение {filler}");
        });
        assert_eq!(
            name_of(&opened(request(8000))).as_deref(),
            Some("far.example")
        );
    }

    /// Пустой домен SOCKS — не адресат, и имя даёт приветствие; IP-литерал в поле домена — адрес,
    /// а не имя, и тоже не перебивает SNI (ревью #389).
    #[test]
    fn an_empty_or_numeric_socks_domain_is_not_a_name() {
        let hello = tls::build_client_hello("sni.example");
        let empty = opened(socks_stream(false, socks5::CONNECT, &domain(""), &hello));
        assert_eq!(name_of(&empty).as_deref(), Some("sni.example"));
        assert_eq!(empty.target, Disclosed::Silent);
        let numeric = opened(socks_stream(
            false,
            socks5::CONNECT,
            &domain("149.154.167.51"),
            &hello,
        ));
        assert_eq!(name_of(&numeric).as_deref(), Some("sni.example"));
        assert_eq!(
            numeric.target,
            Disclosed::Spoken(Target::Address(([149, 154, 167, 51], 443).into()))
        );
    }

    /// `CONNECT` к домену: имя — адресат, ECH — из приветствия следом (Chrome кладёт GREASE).
    #[test]
    fn a_socks_connect_names_its_target() {
        let hello = with_ech(&tls::build_client_hello("rr1.googlevideo.com"));
        let heard = opened(socks_stream(
            false,
            socks5::CONNECT,
            &domain("youtube.com"),
            &hello,
        ));
        assert_eq!(heard.wire, Disclosed::Spoken(Wire::Socks));
        assert_eq!(
            heard.host,
            Disclosed::Spoken(Host {
                name: "youtube.com".into(),
                ech: Ech::Offered { draft: 0xfe0d },
            })
        );
    }

    /// `CONNECT` к адресу: имя — SNI приветствия; подпереговоры «имя/пароль» не мешают.
    #[test]
    fn a_socks_connect_to_an_address_is_named_by_the_hello() {
        let target = [socks5::ATYP_V4, 142, 250, 1, 1];
        let hello = tls::build_client_hello("www.youtube.com");
        let heard = opened(socks_stream(true, socks5::CONNECT, &target, &hello));
        assert_eq!(heard.wire, Disclosed::Spoken(Wire::Socks));
        assert!(matches!(&heard.host, Disclosed::Spoken(h) if &*h.name == "www.youtube.com"));
    }

    /// Запрос пришёл, приветствия ещё нет — ждать, а не молчать.
    #[test]
    fn a_socks_request_without_data_is_awaited() {
        let heard = opened(socks_stream(
            false,
            socks5::CONNECT,
            &domain("a.example"),
            &[],
        ));
        assert_eq!(heard, unheard());
    }

    /// `UDP ASSOCIATE` — прокси, но данных по потоку не будет: имени нет.
    #[test]
    fn a_socks_udp_associate_is_a_proxy_without_a_name() {
        let target = [socks5::ATYP_V4, 0, 0, 0, 0];
        let heard = opened(socks_stream(false, socks5::UDP_ASSOCIATE, &target, &[]));
        assert_eq!(heard.wire, Disclosed::Spoken(Wire::Socks));
        assert_eq!(heard.host, Disclosed::Silent);
    }

    /// Адресат туннеля — каким его написал клиент, с портом, и любого вида: имя, адрес IPv4, адрес
    /// IPv6. Адрес не становится именем, но и не теряется: Telegram через прокси зовёт адрес, за
    /// которым MTProto без имени, и судить его можно только по адресу (nevod#395).
    #[test]
    fn a_tunnel_carries_its_target_with_the_port() {
        let mtproto = [0xefu8; 64];
        let v6 = [
            0x20u8, 0x01, 0x06, 0x7c, 0x04, 0xe8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0a,
        ];
        let targets = [
            (
                domain("t.me"),
                Target::Name {
                    name: "t.me".into(),
                    port: 443,
                },
            ),
            (
                vec![socks5::ATYP_V4, 149, 154, 167, 51],
                Target::Address(([149, 154, 167, 51], 443).into()),
            ),
            (
                [&[socks5::ATYP_V6][..], &v6].concat(),
                Target::Address((v6, 443).into()),
            ),
        ];
        targets.iter().for_each(|(asked, expected)| {
            let heard = opened(socks_stream(false, socks5::CONNECT, asked, &mtproto));
            assert_eq!(heard.target, Disclosed::Spoken(expected.clone()));
        });
        let http = opened(
            [
                &b"CONNECT 149.154.167.51:5222 HTTP/1.1\r\n\r\n"[..],
                &mtproto,
            ]
            .concat(),
        );
        assert_eq!(http.wire, Disclosed::Spoken(Wire::Http));
        assert_eq!(http.host, Disclosed::Silent, "адрес — не имя");
        assert_eq!(
            http.target,
            Disclosed::Spoken(Target::Address(([149, 154, 167, 51], 5222).into()))
        );
        let portless = opened([&b"CONNECT a.example HTTP/1.1\r\n\r\n"[..], &mtproto].concat());
        assert_eq!(portless.target, Disclosed::Silent, "порт не выдумывается");
        let direct = opened(tls::build_client_hello("www.youtube.com"));
        assert_eq!(
            direct.target,
            Disclosed::Silent,
            "напрямую прокси не названо ничего"
        );
    }

    /// `CONNECT` HTTP-прокси к домену: имя — адресат, ECH — из приветствия следом.
    #[test]
    fn an_http_connect_names_its_target() {
        let hello = with_ech(&tls::build_client_hello("scontent-fra5-1.xx.fbcdn.net"));
        let request =
            b"CONNECT static.xx.fbcdn.net:443 HTTP/1.1\r\nHost: static.xx.fbcdn.net:443\r\n\r\n";
        let heard = opened([request.as_slice(), &hello].concat());
        assert_eq!(heard.wire, Disclosed::Spoken(Wire::Http));
        assert_eq!(
            heard.host,
            Disclosed::Spoken(Host {
                name: "static.xx.fbcdn.net".into(),
                ech: Ech::Offered { draft: 0xfe0d },
            })
        );
    }

    /// `CONNECT` к адресу — имя у приветствия; запрос пришёл, приветствия ещё нет — ждать.
    #[test]
    fn an_http_connect_to_an_address_is_named_by_the_hello() {
        let request = b"CONNECT 142.250.1.1:443 HTTP/1.1\r\n\r\n";
        assert_eq!(opened(request.to_vec()), unheard());
        let hello = tls::build_client_hello("www.youtube.com");
        let heard = opened([request.as_slice(), &hello].concat());
        assert_eq!(heard.wire, Disclosed::Spoken(Wire::Http));
        assert!(matches!(&heard.host, Disclosed::Spoken(h) if &*h.name == "www.youtube.com"));
    }

    /// Запрос к ресурсу назван сразу: absolute-form к прокси, `Host` к серверу; адрес — не имя.
    #[test]
    fn an_http_request_is_named_at_once() {
        let name = |request: &[u8]| opened(request.to_vec()).host;
        assert!(matches!(
            name(b"GET http://firefox-portal-detection.com/success.txt HTTP/1.1\r\n\r\n"),
            Disclosed::Spoken(h) if &*h.name == "firefox-portal-detection.com"
        ));
        assert!(matches!(
            name(b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n"),
            Disclosed::Spoken(h) if &*h.name == "example.org" && h.ech == Ech::Absent
        ));
        assert_eq!(
            name(b"GET / HTTP/1.1\r\nHost: 10.0.0.1\r\n\r\n"),
            Disclosed::Silent
        );
    }

    /// Привязка STUN узнаётся видом провода, имени у неё нет — как у sing-box.
    #[test]
    fn stun_is_a_wire_without_a_name() {
        let heard = fed(vec![Head::Datagram(stun::binding([7; 12]))]);
        assert_eq!(heard.wire, Disclosed::Spoken(Wire::Stun));
        assert_eq!(heard.host, Disclosed::Silent);
    }

    /// Признак ECH едет с именем: оно может оказаться внешним.
    #[test]
    fn an_offered_ech_rides_with_the_name() {
        let heard = fed(vec![
            Head::opened(0),
            Head::Stream {
                seq: 1,
                bytes: with_ech(&tls::build_client_hello("cloudflare-ech.com")),
            },
        ]);
        assert_eq!(
            heard.host,
            Disclosed::Spoken(Host {
                name: "cloudflare-ech.com".into(),
                ech: Ech::Offered { draft: 0xfe0d }
            })
        );
    }

    /// Сниф главнее карты адреса; карта — только там, где разговор не назвался.
    #[test]
    fn the_sniff_overrules_the_address_map() {
        let spoken = fed(vec![
            Head::opened(0),
            Head::Stream {
                seq: 1,
                bytes: tls::build_client_hello("a.example"),
            },
        ]);
        assert!(
            matches!(named(&spoken, Some("b.example")), Name::Sniffed(host) if &*host.name == "a.example")
        );
        assert_eq!(
            named(&silent(), Some("b.example")),
            Name::Mapped("b.example")
        );
        assert_eq!(named(&unheard(), None), Name::Unknown);
    }

    /// Пустое расширение ECH (`0xfe0d`) в конец блока расширений; четыре длины растут на четыре байта.
    fn with_ech(hello: &[u8]) -> Vec<u8> {
        let session = 43;
        let suites = session + 1 + hello[session] as usize;
        let compression =
            suites + 2 + u16::from_be_bytes([hello[suites], hello[suites + 1]]) as usize;
        let extensions = compression + 1 + hello[compression] as usize;
        let grown = |at: usize, width: usize| -> Vec<u8> {
            let old = hello[at..at + width]
                .iter()
                .fold(0u32, |acc, b| acc << 8 | *b as u32);
            (old + 4).to_be_bytes()[4 - width..].to_vec()
        };
        [
            &hello[..3],
            &grown(3, 2)[..],
            &hello[5..6],
            &grown(6, 3)[..],
            &hello[9..extensions],
            &grown(extensions, 2)[..],
            &hello[extensions + 2..],
            &[0xfe, 0x0d, 0, 0][..],
        ]
        .concat()
    }
}
