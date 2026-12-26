//! ТОТАЛЬНОСТЬ РАЗБОРА CTNETLINK — то, чего живое ядро не покажет.
//!
//! Правильность НОМЕРОВ атрибутов этими тестами не устанавливается и устанавливаться не может:
//! сборщик ниже разделил бы со мной любую ошибку в константе. Номера предъявляет ЖИВОЕ ЯДРО —
//! закон памяти на стенде (`linux/tests/certify/run.sh`, шаг `remember`): он пишет марку дверью
//! очереди, а читает дампом ctnetlink, разыскивая запись по кортежу. Ошибись здесь `CTA_MARK` или
//! номера кортежа — запись не найдётся либо марка прочтётся не та, и закон покраснеет
//! (`StateLost`). Здесь проверяется другое: что обрыв на любой границе прекращает обход, а не
//! уводит указатель в мусор.

#![cfg(feature = "conntrack")]

use reflex_linux::conntrack::{chunk_of, Chunk};

const CT_NEW: u16 = (1 << 8) | 0;
const DONE: u16 = 3;
const ERROR: u16 = 2;

fn attr(kind: u16, body: &[u8]) -> Vec<u8> {
    let len = (4 + body.len()) as u16;
    let pad = (4 - (body.len() % 4)) % 4;
    len.to_ne_bytes()
        .into_iter()
        .chain(kind.to_ne_bytes())
        .chain(body.iter().copied())
        .chain(core::iter::repeat(0).take(pad))
        .collect()
}

fn nested(kind: u16, inner: Vec<u8>) -> Vec<u8> {
    attr(kind | 0x8000, &inner)
}

fn message(kind: u16, payload: Vec<u8>) -> Vec<u8> {
    let len = (16 + payload.len()) as u32;
    len.to_ne_bytes()
        .into_iter()
        .chain(kind.to_ne_bytes())
        .chain(0u16.to_ne_bytes())
        .chain(1u32.to_ne_bytes())
        .chain(0u32.to_ne_bytes())
        .chain(payload)
        .collect()
}

fn nfgen() -> Vec<u8> {
    vec![2, 0, 0, 0]
}

fn tuple_orig(src: u32, dst: u32, sport: u16, dport: u16) -> Vec<u8> {
    tuple(1, src, dst, sport, dport)
}

fn tuple_reply(src: u32, dst: u32, sport: u16, dport: u16) -> Vec<u8> {
    tuple(2, src, dst, sport, dport)
}

fn tuple(kind: u16, src: u32, dst: u32, sport: u16, dport: u16) -> Vec<u8> {
    let ip = nested(
        1,
        attr(1, &src.to_be_bytes())
            .into_iter()
            .chain(attr(2, &dst.to_be_bytes()))
            .collect::<Vec<u8>>(),
    );
    let proto = nested(
        2,
        attr(1, &[6u8])
            .into_iter()
            .chain(attr(2, &sport.to_be_bytes()))
            .chain(attr(3, &dport.to_be_bytes()))
            .collect::<Vec<u8>>(),
    );
    nested(kind, ip.into_iter().chain(proto).collect())
}

fn counters(kind: u16, packets: u64, bytes: u64) -> Vec<u8> {
    nested(
        kind,
        attr(1, &packets.to_be_bytes())
            .into_iter()
            .chain(attr(2, &bytes.to_be_bytes()))
            .collect::<Vec<u8>>(),
    )
}

fn one_record() -> Vec<u8> {
    message(
        CT_NEW,
        nfgen()
            .into_iter()
            .chain(tuple_orig(0x7F000001, 0x7F000001, 37894, 9443))
            .chain(counters(9, 34, 1_001_776))
            .chain(counters(10, 32, 1688))
            .chain(attr(8, &7u32.to_be_bytes()))
            .collect(),
    )
}

#[test]
fn a_record_is_parsed_whole() {
    let done: Vec<u8> = one_record()
        .into_iter()
        .chain(message(DONE, Vec::new()))
        .collect();
    match chunk_of(&done) {
        Chunk::Done(found) => {
            assert_eq!(found.len(), 1);
            assert_eq!(found[0].orig.src_port, 37894);
            assert_eq!(found[0].orig.dst_port, 9443);
            assert_eq!(found[0].orig.proto, 6);
            assert_eq!(found[0].orig_counts.map(|c| c.packets), Some(34));
            assert_eq!(found[0].orig_counts.map(|c| c.bytes), Some(1_001_776));
            assert_eq!(found[0].reply_counts.map(|c| c.packets), Some(32));
            assert_eq!(found[0].mark, 7);
        }
        other => panic!("ждали Done с одной записью, вышло {:?}", other),
    }
}

/// РАЗГОВОР, УВЕДЁННЫЙ `dnat`: `orig` помнит, куда звал человек, ответ — кому отдан на деле.
/// Кортеж ответа вложен тем же видом, что исходный, — путать их значило бы назвать ногу целью.
#[test]
fn a_rewritten_talk_names_whom_it_was_given_to() {
    let rewritten = message(
        CT_NEW,
        nfgen()
            .into_iter()
            .chain(tuple_orig(0xC0A80264, 0xACA600E3, 51000, 443))
            .chain(tuple_reply(0xA9FE220D, 0xC0A80264, 13445, 51000))
            .collect(),
    );
    let entry = the_one(rewritten);
    assert_eq!((entry.orig.dst, entry.orig.dst_port), (0xACA600E3, 443));
    assert_eq!(
        entry.reply.map(|reply| (reply.src, reply.src_port)),
        Some((0xA9FE220D, 13445))
    );
}

/// Записи без кортежа ответа «ответа нет» не сочиняется нулями.
#[test]
fn a_record_without_a_reply_tuple_does_not_invent_one() {
    assert_eq!(the_one(one_record()).reply, None);
}

/// ПОРЦИЯ БЕЗ `NLMSG_DONE` — НЕ КОНЕЦ. Дамп приходит несколькими порциями, и остановка по пустоте
/// читала бы обрыв как конец: записи, не поместившиеся в буфер, пропали бы молча.
#[test]
fn a_chunk_without_done_asks_for_a_continuation() {
    assert!(matches!(chunk_of(&one_record()), Chunk::More(found) if found.len() == 1));
}

#[test]
fn an_empty_buffer_is_not_the_end_but_a_continuation() {
    assert_eq!(chunk_of(&[]), Chunk::More(Vec::new()));
}

#[test]
fn a_kernel_refusal_is_not_passed_off_as_an_empty_dump() {
    let refused: Vec<u8> = message(ERROR, (-1i32).to_ne_bytes().to_vec());
    assert_eq!(chunk_of(&refused), Chunk::Failed(-1));
}

/// Подтверждение (`NLMSG_ERROR` с нулём) — это конец дампа, а не отказ.
#[test]
fn an_acknowledgement_is_the_end() {
    let ack: Vec<u8> = message(ERROR, 0i32.to_ne_bytes().to_vec());
    assert_eq!(chunk_of(&ack), Chunk::Done(Vec::new()));
}

#[test]
fn a_torn_header_does_not_crash_the_parse() {
    let torn: Vec<u8> = one_record().into_iter().take(9).collect();
    assert_eq!(chunk_of(&torn), Chunk::More(Vec::new()));
}

/// ДЛИНА, ОБЕЩАЮЩАЯ БОЛЬШЕ, ЧЕМ ЕСТЬ, — самый опасный вход, и опасен он ИМЕННО НА `NLMSG_DONE`.
///
/// Первая редакция теста брала обрезанный `CT_NEW`, и обезоруживание её не покраснило: у записи оба
/// пути дают `More`, то есть вход НЕ РАЗЛИЧАЛ проверяемое. На `DONE` различает: без сверки длины
/// обрыв порции читается как «дамп кончился» — записи следующих порций пропадают, а прибор при этом
/// рапортует успехом.
#[test]
fn a_torn_done_does_not_read_as_the_end_of_the_dump() {
    let done = message(DONE, Vec::new());
    let lying: Vec<u8> = 9999u32
        .to_ne_bytes()
        .into_iter()
        .chain(done.iter().skip(4).copied())
        .collect();
    assert_eq!(chunk_of(&lying), Chunk::More(Vec::new()));
}

/// Та же ложь на записи: за буфер разбор не уходит.
#[test]
fn a_length_beyond_the_buffer_stops_the_walk() {
    let record = one_record();
    let lying: Vec<u8> = 9999u32
        .to_ne_bytes()
        .into_iter()
        .chain(record.iter().skip(4).copied())
        .collect();
    assert_eq!(chunk_of(&lying), Chunk::More(Vec::new()));
}

#[test]
fn a_torn_nested_attribute_does_not_ruin_its_neighbours() {
    let torn_inside = message(
        CT_NEW,
        nfgen()
            .into_iter()
            .chain(tuple_orig(0x7F000001, 0x7F000001, 100, 443))
            .chain(vec![0xFF, 0xFF, 9, 0x80, 1, 2, 3, 0])
            .collect(),
    );
    let whole: Vec<u8> = torn_inside
        .into_iter()
        .chain(message(DONE, Vec::new()))
        .collect();
    match chunk_of(&whole) {
        Chunk::Done(found) => {
            assert_eq!(found.len(), 1);
            assert_eq!(found[0].orig.dst_port, 443);
            assert_eq!(found[0].orig_counts, None, "счёта нет, а не ноль");
        }
        other => panic!("ждали одну запись без счётчиков, вышло {:?}", other),
    }
}

#[test]
fn an_unknown_attribute_does_not_disturb_its_neighbours() {
    let with_stranger = message(
        CT_NEW,
        nfgen()
            .into_iter()
            .chain(attr(250, &[1, 2, 3, 4]))
            .chain(tuple_orig(0x0A000001, 0x0A000002, 5555, 443))
            .chain(counters(9, 3, 120))
            .collect(),
    );
    let whole: Vec<u8> = with_stranger
        .into_iter()
        .chain(message(DONE, Vec::new()))
        .collect();
    match chunk_of(&whole) {
        Chunk::Done(found) => {
            assert_eq!(found[0].orig.src_port, 5555);
            assert_eq!(found[0].orig_counts.map(|c| c.bytes), Some(120));
        }
        other => panic!("ждали разобранную запись, вышло {:?}", other),
    }
}

#[test]
fn two_records_in_a_row_do_not_merge() {
    let two: Vec<u8> = one_record()
        .into_iter()
        .chain(message(
            CT_NEW,
            nfgen()
                .into_iter()
                .chain(tuple_orig(0x0A000001, 0x0A000002, 1234, 443))
                .chain(counters(9, 1, 60))
                .collect(),
        ))
        .chain(message(DONE, Vec::new()))
        .collect();
    match chunk_of(&two) {
        Chunk::Done(found) => {
            assert_eq!(found.len(), 2);
            assert_eq!(found[1].orig.src_port, 1234);
        }
        other => panic!("ждали две записи, вышло {:?}", other),
    }
}

/// ЗАПИСЬ БЕЗ ЧЕТВЁРКИ НЕ СТРОИТСЯ ВОВСЕ — ни нулевой, никакой.
///
/// Ядро шлёт сообщения и без `CTA_TUPLE_ORIG` в ожидаемом виде: разговор IPv6 (семейство мы
/// разбираем, но в четвёрку V4 не кладём), обрезанное сообщение. Прежде такая запись выходила
/// четвёркой `0.0.0.0:0 → 0.0.0.0:0`, НЕОТЛИЧИМОЙ от настоящей: свидетель, ищущий свой поток,
/// сравнивал бы кортежи с выдуманным и не знал, что сравнивает с пустотой (§7 — незнание обитаемо,
/// молчаливая порча нет).
#[test]
fn a_record_without_a_tuple_is_not_built_as_zeros() {
    let without_tuple = message(
        CT_NEW,
        nfgen()
            .into_iter()
            .chain(counters(9, 34, 1_001_776))
            .chain(counters(10, 32, 1688))
            .chain(attr(8, &7u32.to_be_bytes()))
            .collect(),
    );

    let done: Vec<u8> = without_tuple
        .clone()
        .into_iter()
        .chain(message(DONE, Vec::new()))
        .collect();

    match chunk_of(&done) {
        Chunk::Done(found) => assert!(
            found.is_empty(),
            "записи без четвёрки в дампе нет: {found:?}"
        ),
        other => panic!("ожидался конец дампа, пришло {other:?}"),
    }

    // И та же запись РЯДОМ С ЦЕЛОЙ не мешает целой доехать: пропускается одна, не порция.
    let both_of_them: Vec<u8> = without_tuple
        .into_iter()
        .chain(one_record())
        .chain(message(DONE, Vec::new()))
        .collect();
    match chunk_of(&both_of_them) {
        Chunk::Done(found) => assert_eq!(found.len(), 1, "целая запись дошла, пустая — нет"),
        other => panic!("ожидался конец дампа, пришло {other:?}"),
    }
}

/// `CTA_LABELS` (22 по `nfnetlink_conntrack.h`) — битовая карта меток записи: слова `unsigned long`
/// в порядке хозяина. Метка N — бит N карты.
fn labels(set: &[u32]) -> Vec<u8> {
    let word = |of: u32| -> u64 {
        set.iter()
            .filter(|label| **label / 64 == of)
            .fold(0, |word, label| word | 1 << (label % 64))
    };
    attr(
        22,
        &[word(0), word(1)]
            .iter()
            .flat_map(|word| word.to_ne_bytes())
            .collect::<Vec<u8>>(),
    )
}

fn labelled_record(set: &[u32]) -> Vec<u8> {
    message(
        CT_NEW,
        nfgen()
            .into_iter()
            .chain(tuple_orig(0x7F000001, 0x7F000001, 37894, 9443))
            .chain(attr(8, &7u32.to_be_bytes()))
            .chain(labels(set))
            .collect(),
    )
}

fn the_one(bytes: Vec<u8>) -> reflex_linux::conntrack::Entry {
    let done: Vec<u8> = bytes.into_iter().chain(message(DONE, Vec::new())).collect();
    match chunk_of(&done) {
        Chunk::Done(found) if found.len() == 1 => found[0],
        other => panic!("ждали Done с одной записью, вышло {:?}", other),
    }
}

/// Метки записи разбираются бит в бит, включая старшее слово карты.
#[test]
fn the_labels_of_a_record_are_read_bit_for_bit() {
    assert_eq!(
        the_one(labelled_record(&[1, 100])).labels,
        Some(reflex_core::edge::Labels::of(1 << 1 | 1 << 100))
    );
}

/// Записи без меток — `None`, а не ноль: край, не ведущий меток, и разговор без меток различимы.
#[test]
fn a_record_without_labels_does_not_claim_none_were_set() {
    assert_eq!(the_one(one_record()).labels, None);
    assert_eq!(
        the_one(labelled_record(&[])).labels,
        Some(reflex_core::edge::Labels::of(0))
    );
}

/// Зона исходного направления — откуда бы ядро её ни прислало: общая (`CTA_ZONE`) или объявленная
/// внутри исходного кортежа (`CTA_TUPLE_ZONE`). Зона одного лишь ответного направления ищущему по
/// исходному кортежу не нужна — для него запись в зоне по умолчанию. Без атрибута — ноль, как у
/// ядра (nevod#395).
#[test]
fn the_zone_of_the_original_direction_is_read_wherever_it_comes() {
    use reflex_linux::conntrack::view_of;
    let orig = tuple_orig(0x0A000001, 0x0A000002, 40000, 443);
    let zoned = |kind: u16, inner: Vec<u8>, zone: u16| {
        nested(
            kind,
            inner
                .into_iter()
                .chain(attr(3, &zone.to_be_bytes()))
                .collect(),
        )
    };
    let unwrapped = |tuple: Vec<u8>| tuple[4..].to_vec();
    assert_eq!(view_of(&orig).zone, 0);
    assert_eq!(
        view_of(&[orig.clone(), attr(18, &7u16.to_be_bytes())].concat()).zone,
        7
    );
    assert_eq!(
        view_of(&[attr(18, &7u16.to_be_bytes()), orig.clone()].concat()).zone,
        7,
        "кортеж без зоны не стирает общую"
    );
    let in_orig = zoned(1, unwrapped(orig.clone()), 9);
    assert_eq!(view_of(&in_orig).zone, 9);
    assert_eq!(view_of(&in_orig).tuple, view_of(&orig).tuple);
    let in_reply = zoned(
        2,
        unwrapped(tuple_reply(0x0A000002, 0x0A000001, 443, 40000)),
        9,
    );
    assert_eq!(view_of(&[orig, in_reply].concat()).zone, 0);
}

/// Снимок края несёт метки тем же законом, что марку: один способ снять на все края.
#[test]
fn a_snapshot_of_the_edge_carries_its_labels() {
    let counted = reflex_core::edge::Counted::of(&the_one(labelled_record(&[1, 100])));
    assert_eq!(counted.labels.map(|labels| labels.has(1)), Some(true));
    assert_eq!(counted.labels.map(|labels| labels.has(2)), Some(false));
    assert_eq!(counted.labels.map(|labels| labels.has(100)), Some(true));
    assert_eq!(counted.labels.map(|labels| labels.has(200)), Some(false));
}
