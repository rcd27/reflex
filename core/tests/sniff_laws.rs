//! СНИФ ПОД ЗАКОНАМИ РЕШЁТКИ. `Heard` — две оси `Disclosed`, и машина, их растящая, обязана держать
//! те же три закона, что сама решётка (`core/tests/disclosure.rs`): знание не убывает, повтор не
//! событие, порядок прихода не влияет. Проверяется МАШИНА на живом проводе, а не соединение на
//! таблице: соединение законно по построению, вопрос — не ломает ли его копилка перед ним.
#![cfg(all(feature = "sniff", feature = "pcap"))]

use std::net::Ipv4Addr;
use std::time::Instant;

mod common;

use common::{framed, message, padded};
use reflex_core::detector::DetectorEvent;
use reflex_core::disclosure::Disclosed;
use reflex_core::mealy::Mealy;
use reflex_core::pcap;
use reflex_core::sniff::{head, Head, Heard, Hearing, Sniff, Wire, HEAD};
use reflex_core::splice::by_offset;
use reflex_core::tls;
use reflex_core::types::{IpProtocol, Ipv4Packet, TcpSegment, UdpDatagram};

/// Головы одного разговора к цели, в порядке записи.
fn heads(wire: &[u8], target: Ipv4Addr) -> Vec<Head> {
    let (frames, _) = pcap::read(wire, Instant::now());
    frames
        .iter()
        .filter_map(|frame| Ipv4Packet::parse(frame.network()))
        .filter(|ip| ip.dst == target)
        .filter_map(|ip| match ip.protocol {
            IpProtocol::Tcp => {
                TcpSegment::parse(&ip.payload, ip.src, ip.dst, ip.ttl).and_then(Head::of_segment)
            }
            IpProtocol::Udp => UdpDatagram::parse(&ip.payload, ip.src, ip.dst, ip.ttl)
                .map(|datagram| Head::Datagram(datagram.payload)),
            IpProtocol::Icmp | IpProtocol::Other(_) => None,
        })
        .collect()
}

/// Знание после каждого шага.
fn trace(heads: &[Head]) -> Vec<Heard> {
    let at = Instant::now();
    heads
        .iter()
        .scan(Sniff::new(), |sniff, head| {
            let (next, _, ()) = sniff.clone().step(DetectorEvent::Packet {
                input: head.clone(),
                at,
            });
            *sniff = next;
            Some(sniff.heard().clone())
        })
        .collect()
}

fn last(heads: &[Head]) -> Heard {
    trace(heads)
        .pop()
        .unwrap_or_else(reflex_core::sniff::unheard)
}

fn rung<T>(disclosed: &Disclosed<T>) -> u8 {
    match disclosed {
        Disclosed::Awaited => 0,
        Disclosed::Silent => 1,
        Disclosed::Spoken(_) => 2,
    }
}

/// `a ⊑ b` по оси: ступень не ниже, а сказанное значение не меняется.
fn below<T: PartialEq>(a: &Disclosed<T>, b: &Disclosed<T>) -> bool {
    match (a, b) {
        (Disclosed::Spoken(x), Disclosed::Spoken(y)) => x == y,
        (a, b) => rung(a) <= rung(b),
    }
}

/// Детерминированные перестановки: разворот и перемешивания линейным конгруэнтным датчиком.
/// `SYN` остаётся впереди — не уступка, а причинность: данных TCP раньше своего открытия на проводе
/// не бывает (сервер не подтвердит их до рукопожатия). Переставляется всё, что провод переставить
/// вправе.
fn shuffles(heads: &[Head]) -> Vec<Vec<Head>> {
    // `SYN` переставляется вместе со всеми: сегмент, обогнавший его на проводе, ждёт начала, а не
    // теряется (ревью #389: прежний закон всегда ставил `SYN` первым и этого не видел).
    let (opening, rest): (Vec<Head>, Vec<Head>) = (Vec::new(), heads.to_vec());
    let reversed: Vec<Head> = rest.iter().rev().cloned().collect();
    let mixed = (1u64..=16).map(|seed| {
        let keyed: std::collections::BTreeMap<(u64, usize), Head> = rest
            .iter()
            .enumerate()
            .map(|(n, head)| {
                let key = (seed.wrapping_mul(6364136223846793005))
                    .wrapping_add((n as u64).wrapping_mul(1442695040888963407))
                    .rotate_left(17);
                ((key, n), head.clone())
            })
            .collect();
        keyed.into_values().collect::<Vec<Head>>()
    });
    std::iter::once(reversed)
        .chain(mixed)
        .map(|order| opening.iter().cloned().chain(order).collect())
        .collect()
}

fn chrome() -> Vec<Head> {
    heads(
        include_bytes!("fixtures/sniff/chrome_hello.pcap"),
        Ipv4Addr::new(185, 15, 59, 224),
    )
}

fn quic() -> Vec<Head> {
    heads(
        include_bytes!("fixtures/sniff/quic_drop.pcap"),
        Ipv4Addr::new(142, 251, 155, 119),
    )
}

/// QUIC с хвостом разговора: за `Initial` идут Handshake и короткие пакеты, которых сниф не узнаёт.
/// Перестановка ставит их первыми — QUIC обязан остаться узнанным.
fn quic_with_its_tail() -> Vec<Head> {
    heads(
        include_bytes!("fixtures/sniff/quic_own.pcap"),
        Ipv4Addr::new(10, 77, 0, 20),
    )
}

/// Граница первого пакета датаграммы QUIC (длинный заголовок, RFC 9000 §17.2).
fn first_packet_end(datagram: &[u8]) -> usize {
    let varint = |at: usize| -> (usize, usize) {
        let size = 1usize << (datagram[at] >> 6);
        let value = datagram[at + 1..at + size]
            .iter()
            .fold(usize::from(datagram[at] & 0x3f), |acc, b| {
                acc << 8 | usize::from(*b)
            });
        (value, size)
    };
    let scid_at = 6 + usize::from(datagram[5]);
    let token_at = scid_at + 1 + usize::from(datagram[scid_at]);
    let (token, token_size) = varint(token_at);
    let length_at = token_at + token_size + token;
    let (length, length_size) = varint(length_at);
    length_at + length_size + length
}

/// Приветствие в двух датаграммах, как у Chrome: настоящая датаграмма `quic_drop` разрезана по
/// границе двух слитых `Initial`, а между половинами три пакета, которых сниф не узнаёт. Терпение
/// истекает раньше второй половины в части перестановок — имя всё равно обязано сложиться.
fn initials_apart() -> Vec<Head> {
    let whole = match quic().into_iter().next() {
        Some(Head::Datagram(bytes)) => bytes,
        Some(Head::Stream { .. }) | Some(Head::Opened { .. }) | None => Vec::new(),
    };
    let (first, second) = whole.split_at(first_packet_end(&whole));
    let stranger = |n: u8| Head::Datagram(vec![0x40, n, 0x11, 0x22, 0x33, 0x44, 0x55]);
    vec![
        Head::Datagram(first.to_vec()),
        stranger(1),
        stranger(2),
        stranger(3),
        Head::Datagram(second.to_vec()),
    ]
}

/// Приветствие, разрезанное на куски по 16 байт, — разговор, где голова не одна.
fn split_hello() -> Vec<Head> {
    let hello = tls::build_client_hello("example.org");
    std::iter::once(Head::opened(4999))
        .chain(hello.chunks(16).enumerate().map(|(n, chunk)| Head::Stream {
            seq: 5000 + (n * 16) as u32,
            bytes: chunk.to_vec(),
        }))
        .collect()
}

/// Разговор, отданный SOCKS5-прокси, нарезанный по 7 байт: приветствие, запрос с доменом и
/// приветствие TLS легли поперёк сегментов.
fn socks_split() -> Vec<Head> {
    let hello = tls::build_client_hello("rr1.googlevideo.com");
    let stream: Vec<u8> = [5u8, 1, 0, 5, 1, 0, 3, 11]
        .into_iter()
        .chain(*b"youtube.com")
        .chain([1, 187])
        .chain(hello)
        .collect();
    std::iter::once(Head::opened(699))
        .chain(stream.chunks(7).enumerate().map(|(n, chunk)| Head::Stream {
            seq: 700 + (n * 7) as u32,
            bytes: chunk.to_vec(),
        }))
        .collect()
}

/// Разговор через HTTP-прокси, нарезанный по 5 байт: `CONNECT` с заголовками и приветствие TLS
/// легли поперёк сегментов.
fn http_split() -> Vec<Head> {
    let stream: Vec<u8> =
        b"CONNECT static.xx.fbcdn.net:443 HTTP/1.1\r\nHost: static.xx.fbcdn.net:443\r\n\r\n"
            .iter()
            .copied()
            .chain(tls::build_client_hello("scontent.xx.fbcdn.net"))
            .collect();
    std::iter::once(Head::opened(899))
        .chain(stream.chunks(5).enumerate().map(|(n, chunk)| Head::Stream {
            seq: 900 + (n * 5) as u32,
            bytes: chunk.to_vec(),
        }))
        .collect()
}

/// Поток после `SYN` с номером `syn`, нарезанный на сегменты по `width` байт.
fn segmented(syn: u32, stream: &[u8], width: usize) -> Vec<Head> {
    std::iter::once(Head::opened(syn))
        .chain(
            stream
                .chunks(width)
                .enumerate()
                .map(|(n, chunk)| Head::Stream {
                    seq: syn + 1 + (n * width) as u32,
                    bytes: chunk.to_vec(),
                }),
        )
        .collect()
}

/// Приветствие по байту в записи (`tlsrec` до предела), раздутое добивкой до 3 КБ, сегментами по
/// 500 байт, как у сервера MTProto с узким окном (#389 nevod). Поток под ним — 18 КБ: длиннее
/// одной записи, и копилка, ждущая «одну запись», замолчала бы на середине.
fn records_by_the_byte() -> Vec<Head> {
    let hello = padded(&tls::build_client_hello("edge.tidalcache.uk"), 3000);
    segmented(1299, &framed(&message(&hello), 1), 500)
}

/// SOCKS5 к адресу и раздутое приветствие по байту в записи, сегментами по 300: поток туннеля
/// длиннее одной записи, и потолок копилки у туннеля обязан быть головой, а не записью.
fn socks_records() -> Vec<Head> {
    let hello = padded(&tls::build_client_hello("rr1.googlevideo.com"), 3000);
    let stream: Vec<u8> = [5u8, 1, 0, 5, 1, 0, 1, 10, 0, 0, 1, 1, 187]
        .into_iter()
        .chain(framed(&message(&hello), 1))
        .collect();
    segmented(1499, &stream, 300)
}

/// `CONNECT` к адресу и приветствие в записях по 64 байта, сегментами по 100.
fn http_records() -> Vec<Head> {
    let stream: Vec<u8> = b"CONNECT 157.240.0.35:443 HTTP/1.1\r\nHost: 157.240.0.35:443\r\n\r\n"
        .iter()
        .copied()
        .chain(framed(
            &message(&tls::build_client_hello("scontent.xx.fbcdn.net")),
            64,
        ))
        .collect();
    segmented(1699, &stream, 100)
}

fn wires() -> Vec<(&'static str, Vec<Head>)> {
    vec![
        ("chrome_hello", chrome()),
        ("quic_drop", quic()),
        ("split_hello", split_hello()),
        ("quic_with_its_tail", quic_with_its_tail()),
        ("initials_apart", initials_apart()),
        ("socks_split", socks_split()),
        ("chrome_quic_padded", chrome_quic_padded()),
        ("http_split", http_split()),
        ("records_by_the_byte", records_by_the_byte()),
        ("socks_records", socks_records()),
        ("http_records", http_records()),
    ]
}

/// Записи, на которых стоят законы, называются: закон, верный на пустом знании, вакуумен.
#[test]
fn every_wire_is_named() {
    let expected = [
        ("chrome_hello", "wikipedia.org"),
        ("quic_drop", "www.google.com"),
        ("split_hello", "example.org"),
        ("quic_with_its_tail", "target.lab"),
        ("initials_apart", "www.google.com"),
        ("socks_split", "youtube.com"),
        ("chrome_quic_padded", "youtube.com"),
        ("http_split", "static.xx.fbcdn.net"),
        ("records_by_the_byte", "edge.tidalcache.uk"),
        // Адресат SOCKS и CONNECT — адрес: имя назовёт приветствие, собранное по записям.
        ("socks_records", "rr1.googlevideo.com"),
        ("http_records", "scontent.xx.fbcdn.net"),
    ];
    wires()
        .into_iter()
        .zip(expected)
        .for_each(|((name, heads), (_, host))| match last(&heads).host {
            Disclosed::Spoken(spoken) => assert_eq!(&*spoken.name, host, "{name}"),
            other => panic!("{name}: имени нет — {other:?}"),
        });
}

/// Chrome 24.12.2026 (станция, браузер без прокси): три первые датаграммы разговора с
/// `youtube.com`. Датаграмма с `Initial` добита до 1252 байт нулями ПОСЛЕ QUIC-пакета.
fn chrome_quic_padded() -> Vec<Head> {
    heads(
        include_bytes!("fixtures/sniff/chrome_quic_padded.pcap"),
        Ipv4Addr::new(142, 251, 157, 4),
    )
}

/// ЗАКОН: знание не зависит от того, нарезаны датаграммы по копиям или склеены в одну. Копия на
/// крюке `output` снимается до нарезки GSO: браузер отдаёт ядру несколько датаграмм одним
/// буфером, и копия журнала — их склейка. Живой прогон назвал QUIC ноль раз из сотен, пока обход
/// пакетов спотыкался о добивку нулями между датаграммами.
#[test]
fn gluing_datagrams_into_one_copy_changes_nothing() {
    let apart = chrome_quic_padded();
    let glued: Vec<u8> = apart
        .iter()
        .flat_map(|head| match head {
            Head::Datagram(bytes) => bytes.clone(),
            Head::Stream { .. } | Head::Opened { .. } => Vec::new(),
        })
        .collect();
    let named = last(&apart);
    assert!(
        matches!(&named.host, Disclosed::Spoken(h) if &*h.name == "youtube.com"),
        "по отдельности: {named:?}"
    );
    assert_eq!(last(&[Head::Datagram(glued)]), named);
}

/// ЗАКОН 1: знание не убывает ни на одном шаге.
#[test]
fn knowledge_never_decreases_along_the_wire() {
    wires().into_iter().for_each(|(name, heads)| {
        let steps = trace(&heads);
        steps.windows(2).for_each(|pair| {
            assert!(
                below(&pair[0].wire, &pair[1].wire) && below(&pair[0].host, &pair[1].host),
                "{name}: {:?} → {:?} — знание убыло",
                pair[0],
                pair[1]
            )
        })
    });
}

/// ЗАКОН 2: повтор не событие — каждый пакет дважды даёт то же знание и ту же слышимость: повтор
/// не скопляется (ревью #389: 80 ретрансмитов закрывали копилку как дыру).
#[test]
fn every_packet_twice_is_the_same_wire() {
    wires().into_iter().for_each(|(name, heads)| {
        let twice: Vec<Head> = heads.iter().flat_map(|h| [h.clone(), h.clone()]).collect();
        assert_eq!(last(&twice), last(&heads), "{name}: повтор изменил знание");
        let hearing = |heads: &[Head]| machines(heads).last().map(Sniff::hearing);
        assert_eq!(
            hearing(&twice),
            hearing(&heads),
            "{name}: повтор изменил слышимость"
        );
    });
    let hello = tls::build_client_hello("example.org");
    let first = &hello[..40];
    let retransmitted: Vec<Head> = std::iter::once(Head::opened(99))
        .chain(std::iter::repeat_n(
            Head::Stream {
                seq: 100,
                bytes: first.to_vec(),
            },
            80,
        ))
        .collect();
    assert_eq!(
        machines(&retransmitted).last().map(Sniff::hearing),
        Some(Hearing::Midway {
            heard: first.len(),
            held: first.len()
        }),
        "восемьдесят повторов — те же 40 байт"
    );
}

/// ЗАКОН 3: порядок прихода не влияет.
#[test]
fn the_order_of_arrival_does_not_matter() {
    wires().into_iter().for_each(|(name, heads)| {
        let straight = last(&heads);
        shuffles(&heads)
            .iter()
            .enumerate()
            .for_each(|(n, shuffled)| {
                assert_eq!(
                    last(shuffled),
                    straight,
                    "{name}: перестановка {n} дала другое знание"
                )
            });
    });
}

/// Склейка: результат не зависит от порядка кусков, нарезанных из одного потока внахлёст.
#[test]
fn the_splice_does_not_depend_on_arrival() {
    let stream: Vec<u8> = (0u16..600).map(|n| (n * 7 % 251) as u8).collect();
    let cut = |step: usize, width: usize| -> Vec<(u64, Vec<u8>)> {
        (0..stream.len())
            .step_by(step)
            .map(|at| {
                (
                    at as u64,
                    stream[at..(at + width).min(stream.len())].to_vec(),
                )
            })
            .collect()
    };
    let pieces: Vec<(u64, Vec<u8>)> = cut(50, 50).into_iter().chain(cut(37, 80)).collect();
    let as_heads: Vec<Head> = pieces
        .iter()
        .map(|(at, bytes)| Head::Stream {
            seq: *at as u32,
            bytes: bytes.clone(),
        })
        .collect();
    shuffles(&as_heads).into_iter().for_each(|shuffled| {
        let reordered: Vec<(u64, Vec<u8>)> = shuffled
            .into_iter()
            .map(|head| match head {
                Head::Stream { seq, bytes } => (seq as u64, bytes),
                Head::Datagram(bytes) => (0, bytes),
                Head::Opened { seq, .. } => (seq as u64, Vec::new()),
            })
            .collect();
        assert_eq!(by_offset(&reordered), stream);
    });
}

/// Машина после каждого шага — для законов слышимости, которых по одному `Heard` не видно.
fn machines(heads: &[Head]) -> Vec<Sniff> {
    let at = Instant::now();
    heads
        .iter()
        .scan(Sniff::new(), |sniff, head| {
            let (next, _, ()) = sniff.clone().step(DetectorEvent::Packet {
                input: head.clone(),
                at,
            });
            *sniff = next;
            Some(sniff.clone())
        })
        .collect()
}

fn carried(head: &Head) -> usize {
    match head {
        Head::Opened { .. } => 0,
        Head::Stream { bytes, .. } | Head::Datagram(bytes) => bytes.len(),
    }
}

/// Ступень слышимости: открытие ниже середины, середина ниже исхода. «Не узнано» у UDP стоит рядом
/// с открытием: датаграммы шли, головы в них пока нет.
fn level(hearing: &Hearing) -> u8 {
    match hearing {
        Hearing::Unopened => 0,
        Hearing::Opened | Hearing::Unrecognised { .. } => 1,
        Hearing::Midway { .. } => 2,
        Hearing::Holed { .. } | Hearing::Settled => 3,
    }
}

/// Перечень видов провода полон: матч исчерпывающий, и новый вид без места в `Wire::ALL` не
/// соберётся — голова у него не объявится молча.
#[test]
fn every_wire_is_listed() {
    let place = |wire: Wire| match wire {
        Wire::Tls => 0,
        Wire::Quic => 1,
        Wire::Stun => 2,
        Wire::Socks => 3,
        Wire::Http => 4,
    };
    Wire::ALL
        .iter()
        .enumerate()
        .for_each(|(at, wire)| assert_eq!(place(*wire), at, "{wire:?}"));
    assert_eq!(Wire::ALL.len(), 5);
}

/// Бюджет — объединение голов: не меньше каждой и равен наибольшей.
#[test]
fn the_budget_is_the_union_of_heads() {
    assert!(Wire::ALL.iter().all(|wire| head(*wire) <= HEAD));
    assert!(Wire::ALL.iter().any(|wire| head(*wire) == HEAD));
}

/// ЗАКОН 4: голова — конечный префикс. Каждый провод досказан, и байт клиента до исхода пришло не
/// больше головы его вида — при любом порядке прихода. Это условие жизни #389 nevod: будь у
/// грамматики голова длиннее объявленной, бюджет копий её бы не вместил.
#[test]
fn every_head_fits_its_grammar() {
    wires().into_iter().for_each(|(name, heads)| {
        std::iter::once(heads.clone())
            .chain(shuffles(&heads))
            .enumerate()
            .for_each(|(n, order)| {
                let steps = machines(&order);
                let settled = steps
                    .iter()
                    .position(|sniff| sniff.hearing() == Hearing::Settled);
                let wire = match steps.last().map(|sniff| sniff.heard().wire) {
                    Some(Disclosed::Spoken(wire)) => wire,
                    other => panic!("{name}/{n}: вид провода не назван — {other:?}"),
                };
                match settled {
                    Some(at) => {
                        let taken: usize = order[..=at].iter().map(carried).sum();
                        assert!(
                            taken <= head(wire),
                            "{name}/{n}: до исхода {taken} байт, голова {wire:?} — {}",
                            head(wire)
                        );
                    }
                    None => panic!(
                        "{name}/{n}: не досказан — {:?}",
                        steps.last().map(Sniff::hearing)
                    ),
                }
            })
    });
}

/// Худший поток TLS: приветствие на полный `HELLO_MAX`, разложенное по записям в один байт, —
/// ровно предел `HELLO_STREAM_MAX`.
fn worst_hello() -> Vec<u8> {
    let base = tls::build_client_hello("worst.example");
    framed(&message(&padded(&base, tls::HELLO_MAX - base.len())), 1)
}

/// Голова грамматики, прогнанная по байту через машину: досказана в пределах объявленного.
fn told_within(stream: &[u8], wire: Wire) -> (Heard, usize) {
    let heads: Vec<Head> = std::iter::once(Head::opened(99))
        .chain(stream.iter().enumerate().map(|(n, byte)| Head::Stream {
            seq: 100 + n as u32,
            bytes: vec![*byte],
        }))
        .collect();
    let sniff = folded(heads);
    assert_eq!(sniff.hearing(), Hearing::Settled, "{wire:?}: не досказан");
    (sniff.heard().clone(), stream.len())
}

/// ЗАКОН 4′ (ревью #389: закон головы был вакуумен — корпус до 18 КБ, худший поток через машину
/// не гонялся, и мутант `head = 40_000` проходил). Худший поток каждой потоковой грамматики —
/// SOCKS5 с предельными полями, HTTP `CONNECT` с заголовками у предела, TLS в записях по байту —
/// досказывается машиной и умещается в объявленную голову. Голова меньше худшего потока закрыла бы
/// копилку дырой — и закон краснеет.
#[test]
fn the_worst_stream_of_each_grammar_fits_its_head() {
    let hello = worst_hello();
    let (tls_heard, tls_len) = told_within(&hello, Wire::Tls);
    assert!(tls_len <= head(Wire::Tls), "{tls_len}");
    assert!(matches!(&tls_heard.host, Disclosed::Spoken(h) if &*h.name == "worst.example"));
    let long = |byte: u8| std::iter::repeat_n(byte, 255).collect::<Vec<u8>>();
    let socks: Vec<u8> = [5u8, 255]
        .into_iter()
        .chain((0..=254u8).map(|m| if m == 254 { 2 } else { m.max(3) }))
        .chain([1u8, 255])
        .chain(long(b'u'))
        .chain([255])
        .chain(long(b'p'))
        .chain([5, 1, 0, 3, 255])
        .chain(long(b'd'))
        .chain([1, 187])
        .chain(hello.iter().copied())
        .collect();
    let (socks_heard, socks_len) = told_within(&socks, Wire::Socks);
    assert!(socks_len <= head(Wire::Socks), "{socks_len}");
    assert_eq!(socks_heard.wire, Disclosed::Spoken(Wire::Socks));
    let line = b"CONNECT worst.example:443 HTTP/1.1\r\n".to_vec();
    let filler = reflex_core::http_proxy::HEAD_MAX - line.len() - 4 - 2;
    let http: Vec<u8> = line
        .into_iter()
        .chain(b"X: ".iter().copied())
        .chain(std::iter::repeat_n(b'x', filler - 3))
        .chain(b"\r\n\r\n".iter().copied())
        .chain(hello.iter().copied())
        .collect();
    let (http_heard, http_len) = told_within(&http, Wire::Http);
    assert!(http_len <= head(Wire::Http), "{http_len}");
    assert_eq!(http_heard.wire, Disclosed::Spoken(Wire::Http));
}

/// ЗАКОН 5: середина — не молчание. Пока голова не кончилась, имя не сказано (`Awaited`), а не
/// «молчит» (`Silent`): иначе слепота наблюдателя читалась бы как молчание разговора. При любом
/// порядке прихода.
#[test]
fn midway_is_not_silence() {
    wires().into_iter().for_each(|(name, heads)| {
        std::iter::once(heads.clone())
            .chain(shuffles(&heads))
            .enumerate()
            .for_each(|(n, order)| {
                machines(&order)
                    .iter()
                    .for_each(|sniff| match sniff.hearing() {
                        Hearing::Opened | Hearing::Midway { .. } => assert_eq!(
                            sniff.heard().host,
                            Disclosed::Awaited,
                            "{name}/{n}: {:?} при имени {:?}",
                            sniff.hearing(),
                            sniff.heard().host
                        ),
                        Hearing::Unopened
                        | Hearing::Unrecognised { .. }
                        | Hearing::Holed { .. }
                        | Hearing::Settled => (),
                    })
            })
    });
}

/// ЗАКОН 6: слышимость не убывает — ни ступень, ни услышанное подряд, ни скопленное.
#[test]
fn hearing_never_decreases() {
    let amounts = |hearing: &Hearing| match hearing {
        Hearing::Midway { heard, held } | Hearing::Holed { heard, held } => (*heard, *held),
        Hearing::Unopened | Hearing::Opened | Hearing::Unrecognised { .. } | Hearing::Settled => {
            (0, 0)
        }
    };
    wires().into_iter().for_each(|(name, heads)| {
        std::iter::once(heads.clone())
            .chain(shuffles(&heads))
            .enumerate()
            .for_each(|(n, order)| {
                let steps: Vec<Hearing> = machines(&order).iter().map(Sniff::hearing).collect();
                steps.windows(2).for_each(|pair| {
                    let (before, after) = (&pair[0], &pair[1]);
                    let grew = match level(before).cmp(&level(after)) {
                        std::cmp::Ordering::Less => true,
                        std::cmp::Ordering::Greater => false,
                        std::cmp::Ordering::Equal => {
                            let (a, b) = (amounts(before), amounts(after));
                            a.0 <= b.0 && a.1 <= b.1
                        }
                    };
                    assert!(grew, "{name}/{n}: {before:?} → {after:?}");
                })
            })
    });
}

/// Рукопожатие без данных — «открыт», а не середина: так выглядят упреждающие соединения Firefox
/// (#389 nevod, 168 штук к Fastly tcp/80). Датаграмма, в которой головы нет (запрос DNS), — «не
/// узнано», и имя у неё не сказано, пока копилка открыта.
#[test]
fn an_opening_without_bytes_and_a_strange_datagram_are_named_as_such() {
    let opened = machines(&[Head::opened(7), Head::opened(7)]);
    assert_eq!(opened.last().map(Sniff::hearing), Some(Hearing::Opened));
    let dns = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    let strange = machines(&[Head::Datagram(dns)]);
    let last = strange
        .last()
        .map(|s| (s.hearing(), s.heard().host.clone()));
    assert_eq!(
        last,
        Some((Hearing::Unrecognised { datagrams: 1 }, Disclosed::Awaited))
    );
}

/// Дыра в голове, которую не закроет ничто, — отдельный исход: копилка закрыта, услышанное подряд
/// меньше скопленного. Здесь недостаёт первого сегмента, а остальное пришло с запасом. Без первого
/// байта вид провода не виден, и копилка ждёт самую длинную голову (`HEAD`), а не голову TLS:
/// пропавший сегмент мог быть запросом `CONNECT`, за которым голова длиннее.
#[test]
fn a_hole_that_never_fills_is_holed_not_silent_knowledge() {
    let hello = padded(&tls::build_client_hello("example.org"), 3000);
    let stream = framed(&message(&hello), 1);
    let heads: Vec<Head> = std::iter::once(Head::opened(99))
        .chain((1..=230).map(|n| {
            Head::Stream {
                seq: 100 + (n * 500) as u32,
                bytes: stream
                    .iter()
                    .cycle()
                    .skip(n * 500)
                    .take(500)
                    .copied()
                    .collect(),
            }
        }))
        .collect();
    match machines(&heads).last().map(Sniff::hearing) {
        Some(Hearing::Holed { heard, held }) => {
            assert_eq!(heard, 0);
            assert!(held > HEAD, "{held}");
        }
        other => panic!("ждали дыру: {other:?}"),
    }
}

/// Поток через машину свёрткой — без клона на каждом шаге: закон сложности не должен мерить
/// квадрат самого теста.
fn folded(heads: Vec<Head>) -> Sniff {
    let at = Instant::now();
    heads.into_iter().fold(Sniff::new(), |sniff, input| {
        sniff.step(DetectorEvent::Packet { input, at }).0
    })
}

/// ЗАКОН СЛОЖНОСТИ (ревью #389, HIGH: DoS из LAN). Худший поток TLS — приветствие на полный
/// `HELLO_MAX`, разложенное по записям в один байт и присланное сегментами по байту: почти
/// `HELLO_STREAM_MAX` шагов. Каждый шаг обязан стоить своего сегмента, а не всего скопленного —
/// иначе клиент LAN занимает невод на часы. Порог с запасом в десятки раз над линейным временем и
/// на порядки под квадратичным.
#[test]
fn the_worst_stream_costs_its_length_not_its_square() {
    let hello = padded(
        &tls::build_client_hello("example.org"),
        tls::HELLO_MAX - tls::build_client_hello("example.org").len(),
    );
    let stream = framed(&message(&hello), 1);
    let heads: Vec<Head> = std::iter::once(Head::opened(99))
        .chain(stream.iter().enumerate().map(|(n, byte)| Head::Stream {
            seq: 100 + n as u32,
            bytes: vec![*byte],
        }))
        .collect();
    let steps = heads.len();
    let started = std::time::Instant::now();
    let sniff = folded(heads);
    let spent = started.elapsed();
    assert!(
        spent < std::time::Duration::from_secs(2),
        "{steps} шагов за {spent:?}: шаг стоит скопленного, а не сегмента"
    );
    assert!(
        matches!(sniff.hearing(), Hearing::Settled | Hearing::Holed { .. }),
        "{:?}",
        sniff.hearing()
    );
}
