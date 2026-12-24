//! СНИФ НА ЗАПИСАННОМ ПРОВОДЕ: каждая запись получает свой провенанс имени — разговор назвался сам
//! (TLS, QUIC) либо имя знает только адрес (DNS). Записи взяты из корпуса `lab/instrument/fixtures`
//! (`ground` там же называет цель): `chrome_hello` — Chrome 152, приветствие не влезло в сегмент;
//! `quic_drop` — QUIC к `www.google.com`; `udp_dns` — вопрос и ответ о том же имени.
#![cfg(all(feature = "sniff", feature = "pcap", feature = "dns"))]

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use reflex_core::disclosure::Disclosed;
use reflex_core::dns::{DnsCache, DnsMessage};
use reflex_core::flow_table::FlowTable;
use reflex_core::pcap;
use reflex_core::sniff::{named, Head, Heard, Name, Sniff, Wire};
use reflex_core::tls::Ech;
use reflex_core::types::{Flow, IpProtocol, Ipv4Packet, TcpSegment, UdpDatagram};

/// Пакет записи: ключ разговора и голова, если пакет от клиента к цели.
fn heads(wire: &[u8], target: Ipv4Addr) -> Vec<(Flow, Head, Instant)> {
    let (frames, broken) = pcap::read(wire, Instant::now());
    assert_eq!(broken, None);
    frames
        .iter()
        .filter_map(|frame| Ipv4Packet::parse(frame.network()).map(|ip| (frame.at, ip)))
        .filter(|(_, ip)| ip.dst == target)
        .filter_map(|(at, ip)| match ip.protocol {
            IpProtocol::Tcp => TcpSegment::parse(&ip.payload, ip.src, ip.dst, ip.ttl)
                .filter(|segment| !segment.payload.is_empty())
                .map(|segment| {
                    let head = Head::Stream {
                        seq: segment.seq,
                        bytes: segment.payload,
                    };
                    (segment.flow, head, at)
                }),
            IpProtocol::Udp => UdpDatagram::parse(&ip.payload, ip.src, ip.dst, ip.ttl)
                .map(|datagram| (datagram.flow, Head::Datagram(datagram.payload), at)),
            IpProtocol::Icmp | IpProtocol::Other(_) => None,
        })
        .collect()
}

/// Прогнать запись через таблицу разговоров и вернуть, что услышал каждый.
fn heard(wire: &[u8], target: Ipv4Addr) -> Vec<Heard> {
    let table = heads(wire, target).into_iter().fold(
        FlowTable::new(Duration::from_secs(60), 64, |_: &Flow| Sniff::new()),
        |mut table, (flow, head, at)| {
            table.process(flow, &head, at);
            table
        },
    );
    table
        .machines()
        .map(|(_, sniff)| sniff.heard().clone())
        .collect()
}

fn host(heard: &Heard) -> Option<(&str, Ech)> {
    match &heard.host {
        Disclosed::Spoken(host) => Some((&host.name, host.ech)),
        Disclosed::Silent | Disclosed::Awaited => None,
    }
}

/// Chrome: приветствие разрезано по сегментам — без склейки имени не было бы вовсе. ECH предложен
/// (`0xfe0d`) при настоящем имени: это GREASE, который Chrome кладёт в каждое приветствие, и
/// снаружи он от настоящего ECH неотличим.
#[test]
fn chrome_over_tcp_names_itself_by_tls() {
    let wire = include_bytes!("fixtures/sniff/chrome_hello.pcap");
    let heard = heard(wire, Ipv4Addr::new(185, 15, 59, 224));
    assert!(!heard.is_empty());
    assert!(heard.iter().all(|h| h.wire == Disclosed::Spoken(Wire::Tls)));
    assert!(heard
        .iter()
        .all(|h| host(h) == Some(("wikipedia.org", Ech::Offered { draft: 0xfe0d }))));
}

/// QUIC: имя из `Initial`, вид провода — QUIC, не TLS. Все четыре `Initial` записи — повторы с
/// разной нарезкой `CRYPTO`: имя складывается только склейкой внахлёст.
#[test]
fn quic_names_itself_by_its_initials() {
    let wire = include_bytes!("fixtures/sniff/quic_drop.pcap");
    let heard = heard(wire, Ipv4Addr::new(142, 251, 155, 119));
    assert!(!heard.is_empty());
    assert!(heard
        .iter()
        .all(|h| h.wire == Disclosed::Spoken(Wire::Quic)));
    assert!(heard
        .iter()
        .all(|h| host(h) == Some(("www.google.com", Ech::Absent))));
}

/// Ответ DNS называет адрес, а не разговор: разговор к этому адресу, не назвавшийся сам, получает
/// имя словом `Mapped`, а назвавшийся — своё.
#[test]
fn a_dns_answer_names_the_address_not_the_conversation() {
    let wire = include_bytes!("fixtures/sniff/udp_dns.pcap");
    let now = Instant::now();
    let (frames, _) = pcap::read(wire, now);
    let cache = frames
        .iter()
        .filter_map(|frame| Ipv4Packet::parse(frame.network()))
        .filter_map(|ip| UdpDatagram::parse(&ip.payload, ip.src, ip.dst, ip.ttl))
        .filter_map(|datagram| DnsMessage::parse(&datagram.payload))
        .fold(DnsCache::new(16), |mut cache, message| {
            let ips: Vec<Ipv4Addr> = message.addresses().iter().map(|r| r.address).collect();
            match message.queries.first() {
                Some(query) => cache.insert(&query.name, &ips, Duration::from_secs(60), now),
                None => (),
            }
            cache
        });
    let mapped = cache.lookup(Ipv4Addr::new(142, 251, 155, 119), now);
    assert_eq!(mapped, Some("www.google.com"));

    let unnamed = Heard {
        wire: Disclosed::Silent,
        host: Disclosed::Silent,
    };
    assert_eq!(named(&unnamed, mapped), Name::Mapped("www.google.com"));

    let quic = heard(
        include_bytes!("fixtures/sniff/quic_drop.pcap"),
        Ipv4Addr::new(142, 251, 155, 119),
    );
    assert!(quic
        .iter()
        .all(|h| matches!(named(h, mapped), Name::Sniffed(_))));
}
