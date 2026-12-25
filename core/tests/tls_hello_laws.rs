//! ПРИВЕТСТВИЕ ПОВЕРХ ЗАПИСЕЙ (RFC 8446 §5.1, #389 nevod). Рукопожатие MAY быть разбито на
//! несколько записей подряд, и это штатный приём обхода (`--tlsrec` у zapret, нарезка по записям
//! против GFW). Имя — функция СООБЩЕНИЯ, а не его нарезки: так собирает Suricata (`hs_buffer` до
//! `message_length`, `app-layer-ssl.c`). Законы ниже — о разборщике `tls::hello_need`: нарезка не
//! меняет ответа, начало потока никогда не приговор, худший поток под приветствием ограничен.
#![cfg(all(feature = "sniff", feature = "pcap"))]

use std::net::Ipv4Addr;
use std::time::Instant;

mod common;

use common::{framed, message, padded, record, APPLICATION_DATA, HANDSHAKE};
use reflex_core::pcap;
use reflex_core::splice::by_offset;
use reflex_core::tls::{self, HelloNeed, HELLO_MAX, HELLO_STREAM_MAX};
use reflex_core::types::{IpProtocol, Ipv4Packet, TcpFlags, TcpSegment};

/// `ClientHello` Chrome со станции (`wikipedia.org`), склеенный из сегментов записи по `seq`.
fn chrome() -> Vec<u8> {
    let (frames, _) = pcap::read(
        include_bytes!("fixtures/sniff/chrome_hello.pcap"),
        Instant::now(),
    );
    let segments: Vec<TcpSegment> = frames
        .iter()
        .filter_map(|frame| Ipv4Packet::parse(frame.network()))
        .filter(|ip| ip.dst == Ipv4Addr::new(185, 15, 59, 224))
        .filter(|ip| ip.protocol == IpProtocol::Tcp)
        .filter_map(|ip| TcpSegment::parse(&ip.payload, ip.src, ip.dst, ip.ttl))
        .collect();
    let start = segments
        .iter()
        .find(|s| s.flags.contains(TcpFlags::SYN))
        .map(|s| s.seq.wrapping_add(1))
        .unwrap_or_default();
    let pieces: Vec<(u64, Vec<u8>)> = segments
        .iter()
        .filter(|s| !s.payload.is_empty())
        .map(|s| (u64::from(s.seq.wrapping_sub(start)), s.payload.clone()))
        .collect();
    // За приветствием поток идёт дальше; свидетель — ровно первая запись.
    let stream = by_offset(&pieces);
    let end = 5 + usize::from(u16::from_be_bytes([stream[3], stream[4]]));
    stream[..end].to_vec()
}

/// Приветствие ровно предельной длины: сообщение рукопожатия (тип, длина, тело) — `HELLO_MAX`.
fn longest() -> Vec<u8> {
    let small = tls::build_client_hello("example.org");
    padded(&small, HELLO_MAX - message(&small).len() - 4)
}

/// Приветствия, на которых стоят законы, и их имена: живое Chrome, минимальное, раздутое
/// добивкой до 5 КБ (как Chrome с ML-KEM и `padding`) и предельное.
fn hellos() -> Vec<(&'static str, Vec<u8>, &'static str)> {
    let example = tls::build_client_hello("example.org");
    vec![
        ("chrome", chrome(), "wikipedia.org"),
        ("built", example.clone(), "example.org"),
        ("padded", padded(&example, 5000), "example.org"),
        ("longest", longest(), "example.org"),
    ]
}

/// Ширины фрагментов: байт (худший случай), мелкая, `tlsrec`-подобная и целиком одной записью.
const WIDTHS: [usize; 5] = [1, 7, 64, 517, usize::MAX];

fn complete(need: HelloNeed) -> Vec<u8> {
    match need {
        HelloNeed::Complete(hello) => hello,
        other => panic!("приветствие не собрано: {other:?}"),
    }
}

/// Свидетели вменяемы: каждое приветствие одной записью называется своим именем, а предельное
/// действительно предельно.
#[test]
fn the_witnesses_are_named_hellos() {
    hellos().into_iter().for_each(|(name, hello, host)| {
        assert_eq!(tls::extract_sni(&hello).as_deref(), Some(host), "{name}");
    });
    assert_eq!(message(&longest()).len(), HELLO_MAX);
}

/// ЗАКОН 1: нарезка по записям не меняет приветствия — собранное сообщение то же байт в байт,
/// имя и признак ECH те же.
#[test]
fn every_framing_yields_the_same_hello() {
    hellos().into_iter().for_each(|(name, hello, host)| {
        let original = message(&hello);
        WIDTHS.iter().for_each(|&width| {
            let gathered = complete(tls::hello_need(&framed(&original, width)));
            assert_eq!(
                gathered[5..],
                original[..],
                "{name}/{width}: сообщение другое"
            );
            assert_eq!(
                tls::extract_sni(&gathered).as_deref(),
                Some(host),
                "{name}/{width}"
            );
            assert_eq!(tls::ech(&gathered), tls::ech(&hello), "{name}/{width}: ECH");
        })
    });
}

/// ЗАКОН 2: никакое собственное начало потока не приговор — только «нужно ещё». Здесь живёт
/// различие «не дослушали ≠ молчит»: разборщик, сказавший «не приветствие» на середине, превратил
/// бы слепоту наблюдателя в молчание разговора. Нижняя оценка недостачи честная: столько байт
/// действительно не хватает.
#[test]
fn no_proper_prefix_is_a_verdict() {
    hellos().into_iter().for_each(|(name, hello, _)| {
        WIDTHS.iter().for_each(|&width| {
            let stream = framed(&message(&hello), width);
            let stride = (stream.len() / 400).max(1);
            (0..stream.len())
                .step_by(stride)
                .chain([stream.len() - 1])
                .for_each(|cut| match tls::hello_need(&stream[..cut]) {
                    HelloNeed::More { at_least } => assert!(
                        at_least >= 1 && cut + at_least <= stream.len(),
                        "{name}/{width}/{cut}: недостача {at_least} при {} до конца",
                        stream.len() - cut
                    ),
                    other => panic!("{name}/{width}/{cut}: приговор на начале — {other:?}"),
                })
        })
    });
}

/// ЗАКОН 3: худший поток под приветствием не длиннее `HELLO_STREAM_MAX` — предельное сообщение по
/// байту в записи. На этой границе стоит голова грамматики: копилка дольше не ждёт.
#[test]
fn the_worst_framing_fits_the_bound() {
    let stream = framed(&message(&longest()), 1);
    assert_eq!(stream.len(), HELLO_STREAM_MAX);
    assert!(matches!(tls::hello_need(&stream), HelloNeed::Complete(_)));
}

/// Длиннее потолка — отдельный исход сразу по заголовку, не ожидание.
#[test]
fn a_hello_longer_than_the_bound_is_oversized_at_once() {
    let small = tls::build_client_hello("example.org");
    let over = padded(&small, HELLO_MAX + 1 - message(&small).len() - 4);
    let header = &framed(&message(&over), usize::MAX)[..9];
    assert_eq!(
        tls::hello_need(header),
        HelloNeed::Oversized {
            declared: HELLO_MAX + 1 - 4
        }
    );
}

/// Запись другого типа посреди сообщения и пустой фрагмент запрещены протоколом (§5.1): это не
/// приветствие, и ждать продолжения нельзя. Пустой фрагмент к тому же держит закон 3 — без запрета
/// поток под приветствием не был бы ограничен ничем.
#[test]
fn a_foreign_record_or_an_empty_fragment_is_not_a_hello() {
    let original = message(&tls::build_client_hello("example.org"));
    let (a, b) = original.split_at(20);
    let interleaved: Vec<u8> = [
        record(HANDSHAKE, a),
        record(APPLICATION_DATA, b"x"),
        record(HANDSHAKE, b),
    ]
    .concat();
    let emptied: Vec<u8> = [
        record(HANDSHAKE, a),
        record(HANDSHAKE, &[]),
        record(HANDSHAKE, b),
    ]
    .concat();
    assert_eq!(tls::hello_need(&interleaved), HelloNeed::NotHello);
    assert_eq!(tls::hello_need(&emptied), HelloNeed::NotHello);
}

/// Рукопожатие, но не `ClientHello` (здесь `ServerHello`, тип 2), и не рукопожатие вовсе.
#[test]
fn other_handshakes_and_other_bytes_are_not_hellos() {
    let server = [
        vec![2u8],
        message(&tls::build_client_hello("x.org"))[1..].to_vec(),
    ]
    .concat();
    assert_eq!(tls::hello_need(&framed(&server, 7)), HelloNeed::NotHello);
    assert_eq!(tls::hello_need(b"GET / HTTP/1.1\r\n"), HelloNeed::NotHello);
}
