use reflex_core::types::{EtherType, EthernetFrame, Mac};
use reflex_core::types::{Flow, HasFlow, Protocol, TcpFlags, TcpSegment, UdpDatagram};
use reflex_core::types::{IpProtocol, Ipv4Packet};
use std::net::{Ipv4Addr, SocketAddr};

#[test]
fn parse_ethernet_frame_ipv4() {
    let raw: Vec<u8> = vec![
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00, 0xDE,
        0xAD, 0xBE, 0xEF,
    ];
    let frame = EthernetFrame::parse(&raw).unwrap();
    assert_eq!(frame.dst_mac, Mac([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]));
    assert_eq!(frame.src_mac, Mac([0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]));
    assert_eq!(frame.ethertype, EtherType::Ipv4);
    assert_eq!(frame.payload, vec![0xDE, 0xAD, 0xBE, 0xEF]);
}

#[test]
fn parse_ethernet_frame_too_short() {
    let raw: Vec<u8> = vec![0x00; 13];
    assert!(EthernetFrame::parse(&raw).is_none());
}

#[test]
fn parse_ethernet_frame_arp() {
    let mut raw = vec![0u8; 14];
    raw[12] = 0x08;
    raw[13] = 0x06;
    let frame = EthernetFrame::parse(&raw).unwrap();
    assert_eq!(frame.ethertype, EtherType::Arp);
}

#[test]
fn mac_display() {
    let mac = Mac([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    assert_eq!(format!("{}", mac), "00:11:22:33:44:55");
}

#[test]
fn parse_ipv4_tcp_packet() {
    let raw: Vec<u8> = vec![
        0x45, 0x00, 0x00, 0x18, 0xDE, 0xAD, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00, 0x0A, 0x00, 0x00,
        0x01, 0x0A, 0x00, 0x00, 0x02, 0xCA, 0xFE, 0xBA, 0xBE,
    ];
    let pkt = Ipv4Packet::parse(&raw).unwrap();
    assert_eq!(pkt.src, Ipv4Addr::new(10, 0, 0, 1));
    assert_eq!(pkt.dst, Ipv4Addr::new(10, 0, 0, 2));
    assert_eq!(pkt.ttl, 64);
    assert_eq!(pkt.protocol, IpProtocol::Tcp);
    assert_eq!(pkt.id, 0xDEAD);
    assert!(pkt.dont_fragment);
    assert_eq!(pkt.payload, vec![0xCA, 0xFE, 0xBA, 0xBE]);
}

#[test]
fn parse_ipv4_too_short() {
    let raw: Vec<u8> = vec![0x45; 19];
    assert!(Ipv4Packet::parse(&raw).is_none());
}

#[test]
fn parse_ipv4_udp_protocol() {
    let mut raw = vec![0u8; 24];
    raw[0] = 0x45;
    raw[2] = 0x00;
    raw[3] = 0x18;
    raw[8] = 0x80;
    raw[9] = 0x11;
    raw[12..16].copy_from_slice(&[192, 168, 1, 1]);
    raw[16..20].copy_from_slice(&[8, 8, 8, 8]);
    let pkt = Ipv4Packet::parse(&raw).unwrap();
    assert_eq!(pkt.protocol, IpProtocol::Udp);
    assert_eq!(pkt.ttl, 128);
    assert_eq!(pkt.src, Ipv4Addr::new(192, 168, 1, 1));
    assert_eq!(pkt.dst, Ipv4Addr::new(8, 8, 8, 8));
}

#[test]
fn tcp_flags_methods() {
    let syn_ack = TcpFlags::SYN | TcpFlags::ACK;
    assert!(syn_ack.is_syn_ack());
    assert!(!syn_ack.is_rst());
    assert!(!syn_ack.is_fin());

    let rst = TcpFlags::RST;
    assert!(rst.is_rst());
    assert!(!rst.is_syn_ack());
}

#[test]
fn parse_tcp_segment() {
    let raw: Vec<u8> = vec![
        0x1F, 0x90, 0x01, 0xBB, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x50, 0x12, 0x72,
        0x10, 0x00, 0x00, 0x00, 0x00, 0xAA, 0xBB, 0xCC,
    ];

    let src_ip = Ipv4Addr::new(10, 0, 0, 1);
    let dst_ip = Ipv4Addr::new(10, 0, 0, 2);

    let seg = TcpSegment::parse(&raw, src_ip, dst_ip, 64).unwrap();

    assert_eq!(seg.flow.src, SocketAddr::new(src_ip.into(), 8080));
    assert_eq!(seg.flow.dst, SocketAddr::new(dst_ip.into(), 443));
    assert_eq!(seg.flow.protocol, Protocol::Tcp);
    assert_eq!(seg.seq, 1);
    assert_eq!(seg.ack, 2);
    assert!(seg.flags.is_syn_ack());
    assert_eq!(seg.window, 29200);
    assert_eq!(seg.ttl, 64);
    assert_eq!(seg.payload, vec![0xAA, 0xBB, 0xCC]);
}

#[test]
fn parse_tcp_too_short() {
    let raw: Vec<u8> = vec![0u8; 19];
    assert!(TcpSegment::parse(&raw, Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED, 0).is_none());
}

#[test]
fn tcp_segment_has_flow() {
    let raw = vec![
        0x1F, 0x90, 0x01, 0xBB, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x50, 0x02, 0x72,
        0x10, 0x00, 0x00, 0x00, 0x00,
    ];
    let seg = TcpSegment::parse(
        &raw,
        Ipv4Addr::new(1, 2, 3, 4),
        Ipv4Addr::new(5, 6, 7, 8),
        64,
    )
    .unwrap();

    let flow = seg.flow();
    assert_eq!(flow.src.port(), 8080);
    assert_eq!(flow.dst.port(), 443);
}

#[test]
fn flow_reversed() {
    let flow = Flow {
        src: SocketAddr::new(Ipv4Addr::new(10, 0, 0, 1).into(), 8080),
        dst: SocketAddr::new(Ipv4Addr::new(10, 0, 0, 2).into(), 443),
        protocol: Protocol::Tcp,
    };
    let rev = flow.reversed();
    assert_eq!(rev.src, flow.dst);
    assert_eq!(rev.dst, flow.src);
    assert_eq!(rev.protocol, flow.protocol);
}

#[test]
fn parse_udp_datagram() {
    let raw: Vec<u8> = vec![
        0x00, 0x35, 0xC0, 0x01, 0x00, 0x0C, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04,
    ];

    let dgram = UdpDatagram::parse(
        &raw,
        Ipv4Addr::new(8, 8, 8, 8),
        Ipv4Addr::new(10, 0, 0, 1),
        64,
    )
    .unwrap();

    assert_eq!(dgram.flow.src.port(), 53);
    assert_eq!(dgram.flow.dst.port(), 49153);
    assert_eq!(dgram.flow.protocol, Protocol::Udp);
    assert_eq!(dgram.ttl, 64);
    assert_eq!(dgram.payload, vec![0x01, 0x02, 0x03, 0x04]);
}

#[test]
fn parse_udp_too_short() {
    let raw: Vec<u8> = vec![0u8; 7];
    assert!(UdpDatagram::parse(&raw, Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED, 0).is_none());
}

/// Заголовок IPv4 с полем длины `declared`, за ним `body` байт полезной нагрузки.
fn ipv4_with(ihl: u8, declared: u16, body: usize) -> Vec<u8> {
    let mut raw = vec![0u8; 20 + body];
    raw[0] = 0x40 | ihl;
    raw[2..4].copy_from_slice(&declared.to_be_bytes());
    raw[9] = 0x06;
    raw
}

/// Суперпакет до нарезки GSO (IPv4 BIG TCP): длины в заголовке нет, пакет — весь буфер. Копия
/// журнала на `output` снимается именно до нарезки.
#[test]
fn ipv4_without_declared_length_is_the_whole_buffer() {
    let pkt = Ipv4Packet::parse(&ipv4_with(5, 0, 1000)).expect("суперпакет разбирается");
    assert_eq!(pkt.payload.len(), 1000);
}

#[test]
fn ipv4_whose_length_is_shorter_than_its_header_is_no_packet() {
    assert!(Ipv4Packet::parse(&ipv4_with(5, 19, 10)).is_none());
    assert!(
        Ipv4Packet::parse(&ipv4_with(4, 40, 20)).is_none(),
        "IHL меньше 5"
    );
}

/// Тотальность: на любом поле длины и IHL разбор отвечает значением, а не паникой, и нагрузка
/// не выходит за буфер.
#[test]
fn ipv4_parse_is_total_over_its_length_fields() {
    (0u8..16).for_each(|ihl| {
        (0u16..=80).for_each(|declared| {
            (0usize..=40).for_each(|body| {
                let raw = ipv4_with(ihl, declared, body);
                let parsed = Ipv4Packet::parse(&raw);
                assert!(parsed.map_or(true, |p| p.payload.len() <= raw.len()));
            })
        })
    })
}

fn udp_with(declared: u16, body: usize) -> Vec<u8> {
    let mut raw = vec![0u8; 8 + body];
    raw[4..6].copy_from_slice(&declared.to_be_bytes());
    raw
}

#[test]
fn udp_without_declared_length_is_the_whole_buffer() {
    let any = Ipv4Addr::UNSPECIFIED;
    let dgram = UdpDatagram::parse(&udp_with(0, 300), any, any, 0).expect("датаграмма GSO");
    assert_eq!(dgram.payload.len(), 300);
}

#[test]
fn udp_parse_is_total_over_its_length_field() {
    let any = Ipv4Addr::UNSPECIFIED;
    (0u16..=40).for_each(|declared| {
        (0usize..=24).for_each(|body| {
            let raw = udp_with(declared, body);
            let parsed = UdpDatagram::parse(&raw, any, any, 0);
            assert_eq!(
                parsed.is_none(),
                (1..8).contains(&declared),
                "длина {declared}"
            );
        })
    })
}
