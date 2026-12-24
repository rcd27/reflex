//! QUIC-голова — имя цели из зашифрованного `Initial`. Возможно потому, что ключ выводится из
//! идентификатора соединения (DCID), лежащего в том же пакете открытым текстом (RFC 9001 §5.2):
//! шифрование `Initial` защищает от порчи в пути, не прячет содержимое от наблюдателя (так и DPI
//! различает цели по SNI). Зачем нам: без имени QUIC-цель ключуется сетью `/24` и знание не
//! переносится между узлами CDN; с именем она попадает в тот же ключ, что и её TCP-двойник.
//! Опознание цели с провода живёт в одном месте (до 30.08 QUIC-сторона жила в краю и звала
//! TLS-сторону) — чистые функции «байты → `Option<имя>`», место им в субстрате. `ring` подключён
//! фичей `quic`. Чего нет, названо: только клиентский `Initial` (ни 0-RTT, ни `Retry`); версии TLS
//! 1.2/1.3 не различаются; ECH не поддержан — а он и есть то, ради чего SNI перестанет читаться.

use ring::aead::{quic as hp, Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM};
use ring::hkdf::{Salt, HKDF_SHA256};

/// Соль первоначальных ключей, QUIC v1 (RFC 9001 §5.2). Константа протокола, не наша.
const INITIAL_SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// Наибольшая длина идентификатора соединения (RFC 9000, §17.2).
const MAX_CID: usize = 20;

/// Имя цели из `Initial`, если оно там названо.
///
/// `None` — не `Initial`, не та версия, не расшифровался, либо SNI в `ClientHello` отсутствует.
/// Все четыре случая законны и неразличимы для вызывающего намеренно: делать с ними ему нечего.
pub fn sni(datagram: &[u8]) -> Option<String> {
    let header = parse_header(datagram)?;
    let keys = initial_keys(header.dcid)?;
    let opened = open(datagram, &header, &keys)?;
    extract_from_handshake(&crypto_frames(&opened))
}

/// ИДЕНТИФИКАТОР СОЕДИНЕНИЯ из клиентского `Initial` — открытым текстом, до всякой расшифровки.
///
/// `None` — не `Initial`, не та версия, не разобрался. Зачем наружу: по нему различается ПОВТОР
/// рукопожатия. Клиент, не получивший ответа, шлёт `Initial` заново с ТЕМ ЖЕ `DCID`, но новым
/// номером пакета — байты датаграммы при этом другие, и сравнение «тот же кадр» повтора не видит.
/// У TCP ту же работу делает граница по `seq`; у QUIC единственное, что видно наблюдателю и не
/// меняется между попытками, — это `DCID`.
///
/// Отдаётся СРЕЗ исходной датаграммы, а не копия: сравнивать его вызывающему, хранить — его дело.
pub fn initial_dcid(datagram: &[u8]) -> Option<&[u8]> {
    parse_header(datagram).map(|header| header.dcid)
}

/// Разобранный длинный заголовок — ровно то, что нужно для расшифровки.
pub struct Header<'a> {
    dcid: &'a [u8],
    /// Где начинается защищённый номер пакета.
    pn_offset: usize,
    /// Длина остатка (номер пакета плюс полезная нагрузка), как её объявил отправитель.
    length: usize,
}

/// Разбор длинного заголовка. Тотальный: нехватка байтов даёт `None`, не панику — датаграмма с
/// провода бывает любой.
fn parse_header(data: &[u8]) -> Option<Header<'_>> {
    let first = *data.first()?;
    // Длинная форма, фиксированный бит, тип `Initial` (00).
    match first & 0xf0 == 0xc0 {
        false => return None,
        true => (),
    }

    let version = u32::from_be_bytes([*data.get(1)?, *data.get(2)?, *data.get(3)?, *data.get(4)?]);
    // Только v1: у черновых версий другая соль, и подставлять её наугад значило бы получать мусор
    // и толковать его как «имени нет».
    match version {
        0x0000_0001 => (),
        _ => return None,
    }

    let dcid_len = *data.get(5)? as usize;
    match dcid_len <= MAX_CID {
        false => return None,
        true => (),
    }
    let dcid = data.get(6..6 + dcid_len)?;

    let scid_at = 6 + dcid_len;
    let scid_len = *data.get(scid_at)? as usize;
    match scid_len <= MAX_CID {
        false => return None,
        true => (),
    }

    let token_at = scid_at + 1 + scid_len;
    let (token_len, token_size) = varint(data, token_at)?;
    let length_at = token_at + token_size + token_len as usize;
    let (length, length_size) = varint(data, length_at)?;

    Some(Header {
        dcid,
        pn_offset: length_at + length_size,
        length: length as usize,
    })
}

/// Переменное целое QUIC (RFC 9000, §16): длина закодирована в двух старших битах.
fn varint(data: &[u8], at: usize) -> Option<(u64, usize)> {
    let first = *data.get(at)?;
    let size = 1usize << (first >> 6);
    let bytes = data.get(at..at + size)?;

    let value = bytes
        .iter()
        .enumerate()
        .fold(0u64, |acc, (n, byte)| match n {
            // У первого байта два старших бита — длина, а не значение.
            0 => u64::from(byte & 0x3f),
            _ => (acc << 8) | u64::from(*byte),
        });

    Some((value, size))
}

/// Ключи первоначального пакета, выведенные из DCID.
struct Keys {
    key: LessSafeKey,
    iv: [u8; 12],
    hp: hp::HeaderProtectionKey,
}

fn initial_keys(dcid: &[u8]) -> Option<Keys> {
    let initial = Salt::new(HKDF_SHA256, &INITIAL_SALT_V1).extract(dcid);
    // Клиентская половина: нас интересует то, что прислал клиент, — в ней `ClientHello`.
    let client = expand_label(&initial, b"client in", 32)?;

    // Секрет уже есть PRK, повторно извлекать нельзя: `extract(&client)` с пустой солью прогнал бы
    // готовый секрет через HKDF ещё раз и дал другие ключи — расшифровка молча не удавалась и
    // читалась как «имени нет» (ошибка крипты неотличима от законного исхода без живого пакета).
    let client_secret = ring::hkdf::Prk::new_less_safe(HKDF_SHA256, &client);
    let key = expand_label(&client_secret, b"quic key", 16)?;
    let iv = expand_label(&client_secret, b"quic iv", 12)?;
    let hp_key = expand_label(&client_secret, b"quic hp", 16)?;

    Some(Keys {
        key: LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key).ok()?),
        iv: iv.try_into().ok()?,
        hp: hp::HeaderProtectionKey::new(&hp::AES_128, &hp_key).ok()?,
    })
}

/// `HKDF-Expand-Label` из TLS 1.3 (RFC 8446, §7.1) — QUIC пользуется ею как есть.
fn expand_label(secret: &ring::hkdf::Prk, label: &[u8], out: usize) -> Option<Vec<u8>> {
    // Структура: длина вывода (u16), длина метки (u8), «tls13 » + метка, длина контекста (u8).
    let info: Vec<u8> = (out as u16)
        .to_be_bytes()
        .iter()
        .copied()
        .chain(std::iter::once((6 + label.len()) as u8))
        .chain(b"tls13 ".iter().copied())
        .chain(label.iter().copied())
        .chain(std::iter::once(0u8))
        .collect();

    let mut buffer = vec![0u8; out];
    secret
        .expand(&[&info], Len(out))
        .ok()?
        .fill(&mut buffer)
        .ok()?;
    Some(buffer)
}

/// Обёртка длины для `ring::hkdf`: своей у него нет, а тип требуется.
#[derive(Debug, Clone, Copy)]
struct Len(usize);

impl ring::hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// Снять защиту заголовка и расшифровать. Возвращает открытый текст полезной нагрузки.
fn open(data: &[u8], header: &Header<'_>, keys: &Keys) -> Option<Vec<u8>> {
    // Образец для маски берётся ЗА четыре байта от начала номера пакета — длина номера ещё
    // неизвестна, и протокол назначает фиксированное смещение именно поэтому (RFC 9001, §5.4.2).
    let sample = data.get(header.pn_offset + 4..header.pn_offset + 20)?;
    let mask = keys.hp.new_mask(sample.try_into().ok()?).ok()?;

    let first = data.first()? ^ (mask[0] & 0x0f);
    let pn_len = (first & 0x03) as usize + 1;

    let pn_bytes: Vec<u8> = data
        .get(header.pn_offset..header.pn_offset + pn_len)?
        .iter()
        .zip(mask.iter().skip(1))
        .map(|(byte, m)| byte ^ m)
        .collect();
    let number = pn_bytes
        .iter()
        .fold(0u64, |acc, b| (acc << 8) | u64::from(*b));

    // Связанные данные — весь заголовок с УЖЕ снятой защитой; шифр проверяет их целиком.
    let aad: Vec<u8> = std::iter::once(first)
        .chain(data.get(1..header.pn_offset)?.iter().copied())
        .chain(pn_bytes.iter().copied())
        .collect();

    let body_at = header.pn_offset + pn_len;
    let body_len = header.length.checked_sub(pn_len)?;
    let mut body = data.get(body_at..body_at + body_len)?.to_vec();

    let nonce: Vec<u8> = keys
        .iv
        .iter()
        .enumerate()
        .map(|(n, byte)| match n + 8 >= keys.iv.len() {
            true => byte ^ (number >> (8 * (keys.iv.len() - 1 - n))) as u8,
            false => *byte,
        })
        .collect();

    keys.key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce.try_into().ok()?),
            Aad::from(&aad),
            &mut body,
        )
        .ok()?;

    let plain = body.len().checked_sub(AES_128_GCM.tag_len())?;
    Some(body[..plain].to_vec())
}

/// Собрать `CRYPTO`-фреймы в один поток. `ClientHello` разложен по фреймам и НЕ обязан идти по
/// порядку — клеим по сдвигам (склейка «как пришло» дала бы перемешанный hello, имя не достать).
fn crypto_frames(payload: &[u8]) -> Vec<u8> {
    assemble(pieces(payload, 0, Vec::new()))
}

/// Куски `CRYPTO` из одного расшифрованного пакета, со сдвигами.
fn pieces(payload: &[u8], at: usize, acc: Vec<(u64, Vec<u8>)>) -> Vec<(u64, Vec<u8>)> {
    match payload.get(at) {
        None => acc,
        // PADDING (0x00) и PING (0x01) — по одному байту, пропускаем.
        Some(0x00) | Some(0x01) => pieces(payload, at + 1, acc),
        Some(0x06) => match crypto_at(payload, at) {
            None => acc,
            Some((offset, data, next)) => pieces(
                payload,
                next,
                acc.into_iter()
                    .chain(std::iter::once((offset, data.to_vec())))
                    .collect(),
            ),
        },
        // Любой другой фрейм в `Initial` клиента означает, что дальше читать нечего полезного.
        Some(_) => acc,
    }
}

/// Разбор одного `CRYPTO`-фрейма: тип, сдвиг, длина, данные.
fn crypto_at(payload: &[u8], at: usize) -> Option<(u64, &[u8], usize)> {
    let (offset, offset_size) = varint(payload, at + 1)?;
    let (length, length_size) = varint(payload, at + 1 + offset_size)?;
    let data_at = at + 1 + offset_size + length_size;
    let data = payload.get(data_at..data_at + length as usize)?;
    Some((offset, data, data_at + length as usize))
}

/// Склеить куски по сдвигам — ЗАКОН ОБЩИЙ, [`crate::splice::by_offset`]. Здесь остался только
/// зов: у TLS поверх TCP предмет тот же (браузерное приветствие не влезает в сегмент), и две копии
/// одного закона разошлись бы молча.
fn assemble(pieces: Vec<(u64, Vec<u8>)>) -> Vec<u8> {
    crate::splice::by_offset(&pieces)
}

/// Куски `ClientHello` из одной датаграммы — со сдвигами, как лежат на проводе. Кусками, не
/// склеенным потоком: `ClientHello` не обязан помещаться в пакет (Chrome разбивает на два
/// `Initial`), склеивать надо по всему потоку — иначе половина имени теряется.
pub fn crypto_of(datagram: &[u8]) -> Vec<(u64, Vec<u8>)> {
    coalesced(datagram)
        .into_iter()
        .flat_map(|packet| {
            match parse_header(packet).and_then(|header| {
                initial_keys(header.dcid).and_then(|keys| open(packet, &header, &keys))
            }) {
                None => Vec::new(),
                Some(opened) => pieces(&opened, 0, Vec::new()),
            }
        })
        .collect()
}

/// `Initial`-пакеты датаграммы по объявленным границам (RFC 9000 §12.2): отправитель вправе
/// уложить несколько пакетов в одну датаграмму, и браузер так делает — запись `quic_drop`
/// корпуса несёт по два `Initial` в датаграмме, и второй держит хвост `ClientHello`. Обход снят с
/// mihomo (`component/sniffer/quic_sniffer.go`, `readQUICData`). Обход кончается на первом
/// не-`Initial`: после него `ClientHello` клиента не лежит.
///
/// Нули между пакетами пропускаются: это добивка датаграммы (Chrome добивает датаграмму с
/// `Initial` до 1252 байт нулями ПОСЛЕ пакета), а пакет с нуля начаться не может — фиксированный
/// бит заголовка всегда единица (RFC 9000 §17). Без пропуска обход вставал на добивке, и копия,
/// снятая до нарезки GSO (несколько датаграмм одним буфером), отдавала только первую — хвост
/// приветствия во второй терялся, и живой QUIC не назывался ни разу.
fn coalesced(datagram: &[u8]) -> Vec<&[u8]> {
    match parse_header(datagram).map(|header| header.pn_offset + header.length) {
        Some(end) if end < datagram.len() => std::iter::once(&datagram[..end])
            .chain(coalesced(unpadded(&datagram[end..])))
            .collect(),
        Some(_) => vec![datagram],
        None => Vec::new(),
    }
}

/// Остаток после добивки нулями.
fn unpadded(rest: &[u8]) -> &[u8] {
    rest.iter()
        .position(|byte| *byte != 0)
        .map_or(&[], |at| &rest[at..])
}

/// Склеить куски, собранные с нескольких датаграмм, и попробовать достать имя.
pub fn sni_of(pieces: &[(u64, Vec<u8>)]) -> Option<String> {
    extract_from_handshake(&assemble(pieces.to_vec()))
}

/// Склеенное рукопожатие как TLS-запись — то, что ест разбор `reflex_core::tls`. Открыто, потому что
/// имя не единственное, что читается из приветствия: признак ECH лежит там же, и второй вход в
/// склейку был бы второй правдой о ней.
pub fn hello_of(pieces: &[(u64, Vec<u8>)]) -> Option<Vec<u8>> {
    recorded(&assemble(pieces.to_vec()))
}

/// Достать имя из голого рукопожатия.
fn extract_from_handshake(handshake: &[u8]) -> Option<String> {
    recorded(handshake).and_then(|record| crate::tls::extract_sni(&record))
}

/// Голое рукопожатие в заголовке записи. В TLS поверх TCP `ClientHello` завёрнут в ЗАПИСЬ, в QUIC
/// записи нет — рукопожатие лежит голым, а готовый разбор (`reflex_core::tls`) ждёт запись.
/// Оборачиваем в заголовок записи, а не пишем второй разбор: своя реализация была бы ВТОРОЙ правдой
/// о том, что такое `ClientHello`.
fn recorded(handshake: &[u8]) -> Option<Vec<u8>> {
    let length = u16::try_from(handshake.len()).ok()?;
    Some(
        [0x16, 0x03, 0x01]
            .iter()
            .copied()
            .chain(length.to_be_bytes())
            .chain(handshake.iter().copied())
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Переменное целое: длина закодирована двумя старшими битами (RFC 9000 §16).
    #[test]
    fn varints_of_every_length() {
        assert_eq!(varint(&[0x25], 0), Some((37, 1)));
        assert_eq!(varint(&[0x7b, 0xbd], 0), Some((15293, 2)));
        // Два старших бита — длина, а не значение: `0x44 0xd0` есть 1232, а не 17616.
        assert_eq!(varint(&[0x44, 0xd0], 0), Some((1232, 2)));
    }

    /// Нехватка байтов — `None`, не паника: датаграмма с провода бывает любой.
    #[test]
    fn a_truncated_varint_is_refused() {
        assert_eq!(varint(&[0x44], 0), None);
        assert_eq!(varint(&[], 0), None);
    }

    /// Заголовок разбирается до номера пакета. Байты с провода: длинный заголовок, версия 1, DCID
    /// восемь байт, пустой SCID, пустой токен, длина 1232.
    #[test]
    fn a_real_initial_header_is_parsed() {
        let head = [
            0xcd, 0x00, 0x00, 0x00, 0x01, 0x08, 0x48, 0xc7, 0x75, 0xcc, 0x74, 0xd1, 0xf8, 0xab,
            0x00, 0x00, 0x44, 0xd0, 0x17,
        ];
        match parse_header(&head) {
            None => panic!("заголовок настоящего Initial не разобран"),
            Some(header) => {
                assert_eq!(header.dcid.len(), 8);
                assert_eq!(header.length, 1232);
                assert_eq!(header.pn_offset, 18);
            }
        }
    }

    /// Чужая версия не разбирается: у черновых другая соль, подставить свою наугад — получать мусор
    /// и толковать как «имени нет». Байтов даём вдоволь: обрыв массива падал на нехватке ДО проверки
    /// версии, и тест зеленел со снятой проверкой (найдено обезоруживанием).
    #[test]
    fn a_foreign_version_is_refused() {
        let draft29 = [
            0xc0, 0xff, 0x00, 0x00, 0x1d, 0x08, 0x48, 0xc7, 0x75, 0xcc, 0x74, 0xd1, 0xf8, 0xab,
            0x00, 0x00, 0x44, 0xd0, 0x17,
        ];
        // Тот же пакет с версией 1 разбирается — значит дело именно в версии.
        let v1 = [
            0xcd, 0x00, 0x00, 0x00, 0x01, 0x08, 0x48, 0xc7, 0x75, 0xcc, 0x74, 0xd1, 0xf8, 0xab,
            0x00, 0x00, 0x44, 0xd0, 0x17,
        ];
        assert!(parse_header(&draft29).is_none(), "чужая версия принята");
        assert!(
            parse_header(&v1).is_some(),
            "контроль: своя версия не разобралась"
        );
    }

    /// Короткий заголовок — не `Initial`: защищённые данные, ключей к ним нет.
    #[test]
    fn a_short_header_is_not_an_initial() {
        assert!(parse_header(&[0x40, 0x00, 0x00, 0x00, 0x01]).is_none());
    }

    /// Куски клеятся по сдвигам, не в порядке прихода: `ClientHello` разложен по фреймам, они не
    /// обязаны идти подряд.
    #[test]
    fn pieces_are_glued_by_offset_not_by_arrival() {
        // Куски встык, но в обратном порядке: куски С ДЫРАМИ дали бы один результат при любой
        // сортировке, и тест зеленел со снятой (найдено обезоруживанием).
        let backwards = vec![(6u64, b"second".to_vec()), (0u64, b"first-".to_vec())];
        assert_eq!(assemble(backwards), b"first-second".to_vec());
    }

    /// Дыра останавливает склейку: неполный `ClientHello` лучше склеенного неверно (из первого имя
    /// не достанется, из второго достанется ЧУЖОЕ — цель опознана как другая).
    #[test]
    fn a_gap_stops_the_assembly() {
        let with_hole = vec![(0u64, b"aaa".to_vec()), (10u64, b"bbb".to_vec())];
        assert_eq!(assemble(with_hole), b"aaa".to_vec());
    }

    /// Голое рукопожатие оборачивается в запись: в TLS поверх TCP `ClientHello` в записи, в QUIC —
    /// нет; готовый разбор ждёт запись, пишем обёртку, а не второй разбор.
    #[test]
    fn a_bare_handshake_gets_a_record_wrapper() {
        // Пустое рукопожатие имени не даёт, но и не паникует — проверяется тотальность.
        assert_eq!(extract_from_handshake(&[]), None);
    }
}
