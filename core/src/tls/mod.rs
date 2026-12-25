//! Опознание цели с провода — здесь и в `crate::quic`:
//!
//! ```text
//! TLS    crate::tls    sni · extract_sni · rewrite_sni · RecordAssembler
//! QUIC   crate::quic   Initial (ключ из DCID) · склейка CRYPTO · sni_of   [фича `quic`]
//! ```
//!
//! Один предмет, оттого обе стороны здесь: QUIC-половина, собрав `CRYPTO`-куски, заворачивает их в
//! TLS-запись и отдаёт `extract_sni` — разрежь их по крейтам, и разрез пройдёт по месту написания,
//! а не по смыслу. В субстрате, а не в продукте: всё это чистые
//! функции «байты → `Option<имя>`», «узнать цель по проводу» есть general-purpose умение, как разбор
//! TCP (активный обход остаётся у `desync`). Чего нет, названо: версии TLS 1.2/1.3 не различаются;
//! ECH не поддержан — а он и есть то, ради чего SNI перестанет читаться.

mod assembly;
mod hello;

pub use assembly::{Assembly, RecordAssembler, RecordChunk};
pub use hello::{build_client_hello, rewrite_sni};

/// True if the TCP payload starts with a TLS 1.x ClientHello record.
/// Cheap signature check: TLS record type 0x16 (Handshake) + handshake type 0x01 (ClientHello).
pub fn is_client_hello(payload: &[u8]) -> bool {
    payload.len() >= 6 && payload[0] == 0x16 && payload[5] == 0x01
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsContentType {
    ChangeCipherSpec,
    Alert,
    Handshake,
    ApplicationData,
    Other(u8),
}

impl TlsContentType {
    fn from_u8(v: u8) -> Self {
        match v {
            20 => TlsContentType::ChangeCipherSpec,
            21 => TlsContentType::Alert,
            22 => TlsContentType::Handshake,
            23 => TlsContentType::ApplicationData,
            other => TlsContentType::Other(other),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsVersion {
    pub major: u8,
    pub minor: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsFragment {
    ClientHello {
        sni: Option<String>,
    },
    ServerHello,
    /// Тревога с её кодом. Код обязателен: `unknown_ca` (48) и `handshake_failure` (40) — разные
    /// беды с разным лечением («не доверяю сертификату» против «не договорились о параметрах»); без
    /// кода прибор сообщал бы «клиент чем-то недоволен», не сужая круг.
    Alert {
        level: u8,
        description: u8,
    },
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsRecord {
    pub content_type: TlsContentType,
    pub version: TlsVersion,
    pub fragment: TlsFragment,
}

/// Server Name Indication из TLS ClientHello: имя хоста И его байтовый диапазон в payload,
/// неразделимо. `span` — `(offset, len)`, offset абсолютный. Связка убирает нелегальное состояние
/// «имя есть, позиции нет»: SNI либо целиком, либо нет.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sni {
    pub name: String,
    pub span: (usize, usize),
}

/// SNI из ClientHello структурным проходом: `None` если это не ClientHello ИЛИ SNI нет
/// (SNI — опциональное TLS-расширение). Диапазон указывает на РЕАЛЬНЫЙ hostname, не на
/// первое байтовое совпадение (копия-decoy в session_id/другом расширении не обманет).
pub fn sni(hello: &[u8]) -> Option<Sni> {
    // Record: type(0x16) + version(2) + length(2) = 5; handshake type 0x01.
    if hello.len() < 6 || hello[0] != 0x16 || hello[5] != 0x01 {
        return None;
    }
    // Handshake body от offset 5: type(1)+length(3)+version(2)+random(32) = 38 → session_id.
    let mut pos = 5 + 38;
    if pos >= hello.len() {
        return None;
    }
    pos += 1 + hello[pos] as usize; // session_id

    if pos + 2 > hello.len() {
        return None;
    }
    pos += 2 + u16::from_be_bytes([hello[pos], hello[pos + 1]]) as usize; // cipher_suites

    if pos >= hello.len() {
        return None;
    }
    pos += 1 + hello[pos] as usize; // compression_methods

    if pos + 2 > hello.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([hello[pos], hello[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(hello.len());

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([hello[pos], hello[pos + 1]]);
        let ext_len = u16::from_be_bytes([hello[pos + 2], hello[pos + 3]]) as usize;
        pos += 4;
        // SNI extension body: list_len(2) + name_type(1) + name_len(2) + hostname.
        if ext_type == 0x0000 && ext_len >= 5 && pos + ext_len <= hello.len() {
            let name_type = hello[pos + 2];
            let name_len = u16::from_be_bytes([hello[pos + 3], hello[pos + 4]]) as usize;
            if name_type == 0 && 5 + name_len <= ext_len {
                let start = pos + 5;
                let name = String::from_utf8(hello[start..start + name_len].to_vec()).ok()?;
                return Some(Sni {
                    name,
                    span: (start, name_len),
                });
            }
        }
        pos += ext_len;
    }
    None
}

/// Предложен ли клиентом ECH — и, значит, может ли читаемое имя быть НЕ ТЕМ. Тип, не `bool`:
/// номер расширения меняется от черновика к черновику (`0xfe0d` — draft-13 и позже, `0xfe0e`/`0xfe0f`
/// — раньше), доля черновиков в поле есть прибор зрелости ECH; `bool` это выбросил бы, а ряд копится
/// с сегодняшнего дня.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ech {
    /// Расширения нет: имя в открытом hello есть имя цели.
    Absent,
    /// Расширение предложено. **Имя, прочитанное рядом, МОЖЕТ БЫТЬ внешним** (`public_name`
    /// провайдера), а настоящее — в зашифрованном `ClientHelloInner`.
    ///
    /// Отличить это от `GREASE ECH` (фиктивное расширение при настоящем имени) снаружи НЕЛЬЗЯ —
    /// в этом смысл GREASE. Потому вариант говорит «может быть внешним», а не «ложно».
    Offered { draft: u16 },
}

/// Черновики ECH, встречающиеся в поле. Список закрытый: расширение с другим номером — не ECH,
/// и записывать его сюда «на всякий случай» значило бы завысить долю, ничего об этом не сказав.
const ECH_DRAFTS: [u16; 3] = [0xfe0d, 0xfe0e, 0xfe0f];

/// Признак ECH тем же структурным проходом, что и `sni`. Заведён до того, как понадобился: ECH — то,
/// ради чего SNI перестанет читаться, а иначе узнаем постфактум (продукт перестал лечить цели).
/// Стоит одного прохода по уже разбираемым расширениям и даёт РЯД: доля соединений с ECH во времени.
pub fn ech(hello: &[u8]) -> Ech {
    if hello.len() < 6 || hello[0] != 0x16 || hello[5] != 0x01 {
        return Ech::Absent;
    }
    let mut pos = 5 + 38;
    if pos >= hello.len() {
        return Ech::Absent;
    }
    pos += 1 + hello[pos] as usize; // session_id

    if pos + 2 > hello.len() {
        return Ech::Absent;
    }
    pos += 2 + u16::from_be_bytes([hello[pos], hello[pos + 1]]) as usize; // cipher_suites

    if pos >= hello.len() {
        return Ech::Absent;
    }
    pos += 1 + hello[pos] as usize; // compression_methods

    if pos + 2 > hello.len() {
        return Ech::Absent;
    }
    let ext_total = u16::from_be_bytes([hello[pos], hello[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(hello.len());

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([hello[pos], hello[pos + 1]]);
        let ext_len = u16::from_be_bytes([hello[pos + 2], hello[pos + 3]]) as usize;
        pos += 4;
        if ECH_DRAFTS.contains(&ext_type) {
            return Ech::Offered { draft: ext_type };
        }
        pos += ext_len;
    }
    Ech::Absent
}

/// SNI hostname как строка (без диапазона). Тонкая обёртка над `sni` — единый источник парса.
pub fn extract_sni(data: &[u8]) -> Option<String> {
    sni(data).map(|s| s.name)
}

impl TlsRecord {
    pub fn parse(data: &[u8]) -> Option<Self> {
        if data.len() < 5 {
            return None;
        }

        let content_type = TlsContentType::from_u8(data[0]);
        let version = TlsVersion {
            major: data[1],
            minor: data[2],
        };
        let length = u16::from_be_bytes([data[3], data[4]]) as usize;

        if data.len() < 5 + length {
            return None;
        }

        let body = &data[5..5 + length];

        let fragment = match content_type {
            TlsContentType::Handshake => Self::parse_handshake(body),
            // Тело тревоги — ровно два байта: уровень и описание (RFC 8446 §6). Короче — запись
            // битая, и притворяться, что мы её поняли, вреднее молчания.
            TlsContentType::Alert if body.len() >= 2 => TlsFragment::Alert {
                level: body[0],
                description: body[1],
            },
            TlsContentType::Alert
            | TlsContentType::ChangeCipherSpec
            | TlsContentType::ApplicationData
            | TlsContentType::Other(_) => TlsFragment::Other,
        };

        Some(TlsRecord {
            content_type,
            version,
            fragment,
        })
    }

    fn parse_handshake(data: &[u8]) -> TlsFragment {
        if data.is_empty() {
            return TlsFragment::Other;
        }

        match data[0] {
            1 => Self::parse_client_hello(data),
            2 => TlsFragment::ServerHello,
            _ => TlsFragment::Other,
        }
    }

    pub(crate) fn parse_client_hello(data: &[u8]) -> TlsFragment {
        // handshake_type(1) + length(3) + client_version(2) + random(32) = 38 min
        if data.len() < 38 {
            return TlsFragment::ClientHello { sni: None };
        }

        let mut pos = 38;

        // session_id
        if pos >= data.len() {
            return TlsFragment::ClientHello { sni: None };
        }
        let session_id_len = data[pos] as usize;
        pos += 1 + session_id_len;

        // cipher_suites
        if pos + 2 > data.len() {
            return TlsFragment::ClientHello { sni: None };
        }
        let cipher_suites_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2 + cipher_suites_len;

        // compression_methods
        if pos >= data.len() {
            return TlsFragment::ClientHello { sni: None };
        }
        let comp_methods_len = data[pos] as usize;
        pos += 1 + comp_methods_len;

        // extensions
        if pos + 2 > data.len() {
            return TlsFragment::ClientHello { sni: None };
        }
        let extensions_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2;

        let extensions_end = (pos + extensions_len).min(data.len());
        let sni = Self::find_sni(&data[pos..extensions_end]);

        TlsFragment::ClientHello { sni }
    }

    fn find_sni(extensions: &[u8]) -> Option<String> {
        let mut pos = 0;
        while pos + 4 <= extensions.len() {
            let ext_type = u16::from_be_bytes([extensions[pos], extensions[pos + 1]]);
            let ext_len = u16::from_be_bytes([extensions[pos + 2], extensions[pos + 3]]) as usize;
            pos += 4;

            if ext_type == 0x0000 && ext_len >= 5 && pos + ext_len <= extensions.len() {
                let sni_data = &extensions[pos..pos + ext_len];
                if sni_data.len() >= 5 {
                    let name_type = sni_data[2];
                    let name_len = u16::from_be_bytes([sni_data[3], sni_data[4]]) as usize;
                    if name_type == 0 && 5 + name_len <= sni_data.len() {
                        return String::from_utf8(sni_data[5..5 + name_len].to_vec()).ok();
                    }
                }
            }

            pos += ext_len;
        }
        None
    }
}

/// Чего не хватает читателю, чтобы увидеть ПЕРВУЮ TLS-запись целиком. `extract_sni` отвечает `None`
/// и на «это не TLS», и на «TLS не дочитан», а читателю нужно решить противоположное — ЖДАТЬ или
/// ИДТИ (слитый ответ стоил полю 815 флоу из 1500: в плечи уезжал обрезок, сервер ждал остаток).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordNeed {
    /// Первая запись видна целиком — ждать нечего.
    Complete,
    /// Записи не хватает; сколько именно — известно ТОЧНО, когда прочитан заголовок (5 байт), и
    /// СНИЗУ, пока он не прочитан.
    More { at_least: usize },
    /// Это не TLS-рукопожатие. Ждать продолжения НЕЛЬЗЯ: его не будет, а ожидание стало бы
    /// задержкой на каждом не-TLS соединении.
    NotTls,
}

/// Сколько ещё нужно байт, чтобы первая TLS-запись стала полной. Судит ТОЛЬКО по объявленной длине.
/// Отдельная функция, не флаг у парсера: вопросы разные — парсер отвечает «что это»,
/// эта — «доколе читать».
pub fn record_need(data: &[u8]) -> RecordNeed {
    match data.first() {
        // Пусто — заголовок целиком впереди; больше сказать нечего.
        None => RecordNeed::More { at_least: 5 },
        // Handshake. Только он может нести ClientHello, и только его стоит дочитывать.
        Some(0x16) => match data.len() < 5 {
            true => RecordNeed::More {
                at_least: 5 - data.len(),
            },
            false => {
                let declared = u16::from_be_bytes([data[3], data[4]]) as usize;
                let whole = 5 + declared;
                match data.len() < whole {
                    true => RecordNeed::More {
                        at_least: whole - data.len(),
                    },
                    false => RecordNeed::Complete,
                }
            }
        },
        Some(_) => RecordNeed::NotTls,
    }
}

/// Потолок сообщения `ClientHello` (тип, длина, тело). Заголовок рукопожатия разрешает 2^24, но
/// приветствие длиннее одной записи в поле не встречается: Chrome с ML-KEM и добивкой — 2 КБ.
/// Длиннее — отдельный исход, а не ожидание.
pub const HELLO_MAX: usize = 1 << 14;

/// Худший поток под приветствием длины не больше [`HELLO_MAX`]: по байту сообщения в записи, и у
/// каждой записи заголовок в 5 байт. Конечен, потому что пустые фрагменты запрещены (§5.1).
pub const HELLO_STREAM_MAX: usize = (5 + 1) * HELLO_MAX;

const HANDSHAKE: u8 = 0x16;
const CLIENT_HELLO: u8 = 0x01;

/// Чего не хватает, чтобы увидеть `ClientHello` целиком. Сообщение рукопожатия MAY быть разбито
/// на несколько записей подряд (RFC 8446 §5.1), и это штатный приём обхода — `--tlsrec` у zapret,
/// нарезка по записям против GFW. [`RecordNeed`] судит первую запись и на такой нарезке кончается
/// раньше имени; здесь судится сообщение, как у Suricata (`hs_buffer` до `message_length`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelloNeed {
    /// Приветствие собрано и завёрнуто в одну запись — ту, что едят [`sni`] и [`ech`].
    Complete(Vec<u8>),
    /// Не хватает не меньше `at_least` байт потока.
    More { at_least: usize },
    /// Не приветствие, и ждать нечего: поток начат не рукопожатием, сообщение другого типа, посреди
    /// сообщения запись другого типа либо пустой фрагмент (оба запрещены §5.1).
    NotHello,
    /// Заголовок рукопожатия объявил тело длиннее [`HELLO_MAX`].
    Oversized { declared: usize },
}

/// Очередная запись потока — с точки зрения сборщика сообщения.
enum Fragment<'a> {
    /// Поток кончился на границе записи.
    End,
    /// Заголовок записи дочитан не весь.
    Header { missing: usize },
    /// Тело записи рукопожатия; у недочитанной — `missing` байт впереди.
    Body { bytes: &'a [u8], missing: usize },
    /// Запись не рукопожатия либо пустой фрагмент.
    Foreign,
}

/// Запись в начале `rest` и остаток потока за ней, если запись дочитана.
fn fragment(rest: &[u8]) -> (Fragment<'_>, Option<&[u8]>) {
    match (rest.first(), rest.get(3..5)) {
        (None, _) => (Fragment::End, None),
        (Some(&HANDSHAKE), None) => (
            Fragment::Header {
                missing: 5 - rest.len(),
            },
            None,
        ),
        (Some(&HANDSHAKE), Some(length)) => {
            let end = 5 + usize::from(u16::from_be_bytes([length[0], length[1]]));
            match (end == 5, rest.get(5..end)) {
                (true, _) => (Fragment::Foreign, None),
                (false, Some(bytes)) => (Fragment::Body { bytes, missing: 0 }, rest.get(end..)),
                (false, None) => (
                    Fragment::Body {
                        bytes: &rest[5..],
                        missing: end - rest.len(),
                    },
                    None,
                ),
            }
        }
        (Some(_), _) => (Fragment::Foreign, None),
    }
}

/// Пройденная часть сообщения: сколько байт и первые четыре из них — тип и длина рукопожатия.
/// Байты целиком не копятся: на записях по байту копия на каждом фрагменте была бы квадратом.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Seen {
    length: usize,
    head: Vec<u8>,
}

impl Seen {
    fn grown(self, bytes: &[u8]) -> Seen {
        let head = self
            .head
            .iter()
            .chain(bytes.iter().take(4 - self.head.len()))
            .copied()
            .collect();
        Seen {
            length: self.length + bytes.len(),
            head,
        }
    }

    /// Длина тела, объявленная заголовком рукопожатия, когда он пройден.
    fn declared(&self) -> Option<usize> {
        self.head
            .get(1..4)
            .map(|length| u32::from_be_bytes([0, length[0], length[1], length[2]]) as usize)
    }

    /// Сколько байт сообщения ещё не пришло: до заголовка — до него, после — до конца тела.
    fn deficit(&self) -> usize {
        match self.declared() {
            None => 4 - self.head.len(),
            Some(body) => (4 + body).saturating_sub(self.length),
        }
    }
}

/// Тела записей рукопожатия подряд, с начала потока.
fn bodies(stream: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::successors(Some(fragment(stream)), |(_, rest)| rest.map(fragment)).map_while(
        |(piece, _)| match piece {
            Fragment::Body { bytes, .. } => Some(bytes),
            Fragment::End | Fragment::Header { .. } | Fragment::Foreign => None,
        },
    )
}

/// Голое рукопожатие в заголовке записи. Разбор здесь ([`sni`], [`ech`]) ждёт запись, а голым
/// рукопожатие бывает дважды: в QUIC записей нет вовсе, а в TCP сообщение, собранное из нескольких
/// записей, своей записи не имеет. Оборачиваем, а не пишем второй разбор: он был бы ВТОРОЙ правдой
/// о том, что такое `ClientHello`.
pub(crate) fn recorded(handshake: &[u8]) -> Option<Vec<u8>> {
    let length = u16::try_from(handshake.len()).ok()?;
    Some(
        [HANDSHAKE, 0x03, 0x01]
            .iter()
            .copied()
            .chain(length.to_be_bytes())
            .chain(handshake.iter().copied())
            .collect(),
    )
}

/// Пройденное до этого места: приговор, если он уже читается. Сообщение собирает `taken` — первые
/// `n` его байт, и только при `Complete`.
fn judged(seen: &Seen, taken: impl FnOnce(usize) -> Vec<u8>) -> Option<HelloNeed> {
    match (seen.head.first(), seen.declared()) {
        (Some(&kind), _) if kind != CLIENT_HELLO => Some(HelloNeed::NotHello),
        (_, Some(body)) if 4 + body > HELLO_MAX => Some(HelloNeed::Oversized { declared: body }),
        (_, Some(body)) if seen.length >= 4 + body => Some(
            recorded(&taken(4 + body))
                .map(HelloNeed::Complete)
                .unwrap_or(HelloNeed::Oversized { declared: body }),
        ),
        (_, _) => None,
    }
}

/// Тот же суд над голым сообщением рукопожатия — у QUIC записей нет, `CRYPTO` склеен по сдвигам.
/// Не обёрткой в запись: пустая склейка стала бы пустым фрагментом, а он — «не приветствие».
pub fn message_need(message: &[u8]) -> HelloNeed {
    let seen = Seen::default().grown(message);
    judged(&seen, |n| message[..n].to_vec()).unwrap_or(HelloNeed::More {
        at_least: seen.deficit().max(1),
    })
}

/// Собрать `ClientHello` из начала потока клиента — по записям, пока сообщение не наберёт
/// объявленной длины.
pub fn hello_need(stream: &[u8]) -> HelloNeed {
    use std::ops::ControlFlow::{Break, Continue};
    let gathered = std::iter::successors(Some(fragment(stream)), |(_, rest)| rest.map(fragment))
        .map(|(piece, _)| piece)
        .try_fold(Seen::default(), |seen, piece| match piece {
            Fragment::Foreign => Break(HelloNeed::NotHello),
            Fragment::End => Break(HelloNeed::More {
                at_least: 5 + seen.deficit().max(1),
            }),
            Fragment::Header { missing } => Break(HelloNeed::More {
                at_least: missing + seen.deficit().max(1),
            }),
            Fragment::Body { bytes, missing } => {
                let seen = seen.grown(bytes);
                let taken = |n| bodies(stream).flatten().copied().take(n).collect();
                match (judged(&seen, taken), missing) {
                    (Some(verdict), _) => Break(verdict),
                    (None, 0) => Continue(seen),
                    (None, _) => Break(HelloNeed::More {
                        at_least: seen.deficit().max(1),
                    }),
                }
            }
        });
    match gathered {
        Break(need) => need,
        // Поток без конца не бывает: последний кусок всегда `End`, `Header`, `Foreign` либо
        // недочитанное тело. Ветвь нужна тотальности и отвечает тем же, что `End`.
        Continue(seen) => HelloNeed::More {
            at_least: 5 + seen.deficit().max(1),
        },
    }
}
