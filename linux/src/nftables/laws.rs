//! Законы примитива nf_tables (nevod#391). Байты сверяются с ДВУМЯ независимыми оракулами:
//! эталонами google/nftables, снятыми `strace` с живого `nft` (`references/google-nftables/
//! nftables_test.go`), и раскладкой, выведенной из исходников `nft`/libnftnl для нашего правила.
//! Сравнение каноническое: внутри вложения порядок атрибутов ядру безразличен (и `nft`, и google
//! пишут его по-своему), порядок элементов списка — значим.

use std::net::Ipv4Addr;
use std::time::Duration;

use super::batch::body;
use super::expr::{Base, CmpOp, Expr, MetaKey, Reg};
use super::*;
use crate::netlink::{nested, tlv};

const NESTED: u16 = 0x8000;

/// Дерево атрибутов: лист — байты, вложение — дети.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Node {
    Leaf(u16, Vec<u8>),
    Nest(u16, Vec<Node>),
}

fn tree(bytes: &[u8]) -> Vec<Node> {
    let whole = |rest: &&[u8]| {
        rest.len() >= 4 && {
            let len = u16::from_ne_bytes([rest[0], rest[1]]) as usize;
            (4..=rest.len()).contains(&len)
        }
    };
    std::iter::successors(Some(bytes).filter(whole), |rest| {
        let len = u16::from_ne_bytes([rest[0], rest[1]]) as usize;
        rest.get(((len + 3) & !3).min(rest.len())..).filter(whole)
    })
    .map(|rest| {
        let len = u16::from_ne_bytes([rest[0], rest[1]]) as usize;
        let kind = u16::from_ne_bytes([rest[2], rest[3]]);
        let body = rest[4..len].to_vec();
        match kind & NESTED {
            0 => Node::Leaf(kind, body),
            _ => Node::Nest(kind & !NESTED, tree(&body)),
        }
    })
    .collect()
}

/// Канон: дети вложения упорядочены, кроме списков (все дети — `NFTA_LIST_ELEM`, тип 1).
fn canonical(nodes: Vec<Node>) -> Vec<Node> {
    let list = nodes.len() > 1 && nodes.iter().all(|n| matches!(n, Node::Nest(1, _)));
    let inner: Vec<Node> = nodes
        .into_iter()
        .map(|n| match n {
            Node::Nest(kind, children) => Node::Nest(kind, canonical(children)),
            leaf @ Node::Leaf(..) => leaf,
        })
        .collect();
    match list {
        true => inner,
        false => {
            let sorted: std::collections::BTreeSet<Node> = inner.into_iter().collect();
            sorted.into_iter().collect()
        }
    }
}

/// Пустое дерево с пустым совпало бы всегда — такое сравнение ничего не свидетельствует.
fn same(ours: &[u8], theirs: &[u8]) -> bool {
    let (a, b) = (canonical(tree(ours)), canonical(tree(theirs)));
    !a.is_empty() && a == b
}

/// Тела сообщений: `nfgenmsg` (4 байта) — байт в байт, атрибуты — канонически.
fn same_body(ours: &[u8], theirs: &[u8]) -> bool {
    ours[..4] == theirs[..4] && same(&ours[4..], &theirs[4..])
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap_or_default())
        .collect()
}

/// Атрибут `kind` верхнего уровня тела сообщения (после `nfgenmsg`).
fn attribute(body: &[u8], kind: u16) -> Vec<u8> {
    tree(&body[4..])
        .into_iter()
        .find_map(|n| match n {
            Node::Nest(k, children) if k == kind => {
                Some(children.iter().flat_map(reencoded).collect::<Vec<u8>>())
            }
            Node::Nest(..) | Node::Leaf(..) => None,
        })
        .unwrap_or_default()
}

fn reencoded(node: &Node) -> Vec<u8> {
    let (kind, body) = match node {
        Node::Leaf(k, b) => (*k, b.clone()),
        Node::Nest(k, children) => (*k | NESTED, children.iter().flat_map(reencoded).collect()),
    };
    let len = (4 + body.len()) as u16;
    len.to_ne_bytes()
        .into_iter()
        .chain(kind.to_ne_bytes())
        .chain(body.iter().copied())
        .chain(std::iter::repeat_n(0, ((body.len() + 3) & !3) - body.len()))
        .collect()
}

/// ЗАКОН на сам оракул: перестановка атрибутов внутри вложения — то же; другое значение и другой
/// порядок элементов списка — не то же. Без этого «совпало» не свидетельствовало бы ничего.
#[test]
fn the_comparator_tells_apart_what_the_kernel_tells_apart() {
    let a = [tlv(1, &[1]), tlv(2, &[2])].concat();
    let swapped = [tlv(2, &[2]), tlv(1, &[1])].concat();
    let changed = [tlv(1, &[1]), tlv(2, &[3])].concat();
    assert!(same(&a, &swapped));
    assert!(!same(&a, &changed));
    let list = |x: u8, y: u8| [nested(1, &tlv(1, &[x])), nested(1, &tlv(1, &[y]))].concat();
    assert!(!same(&list(1, 2), &list(2, 1)), "порядок выражений значим");
}

fn filter_table() -> Table {
    Table {
        family: Family::Ipv4,
        name: "filter".into(),
        owned: false,
    }
}

/// Оракул 1 (google, `TestConfigureRangePort`, строка 5480): таблица и базовая цепочка — байт в
/// байт после канона.
#[test]
fn the_table_and_the_base_chain_match_live_nft() {
    let table = body(&Message::Table(filter_table()));
    assert!(same_body(
        &table[0],
        b"\x02\x00\x00\x00\x0b\x00\x01\x00\x66\x69\x6c\x74\x65\x72\x00\x00\x08\x00\x02\x00\x00\x00\x00\x00"
    ));
    let chain = body(&Message::Chain(Chain {
        family: Family::Ipv4,
        table: "filter".into(),
        name: "forward".into(),
        hook: Hook::Forward,
        priority: 0,
    }));
    assert!(same_body(
        &chain[0],
        b"\x02\x00\x00\x00\x0b\x00\x01\x00\x66\x69\x6c\x74\x65\x72\x00\x00\x0c\x00\x03\x00\x66\x6f\x72\x77\x61\x72\x64\x00\x14\x00\x04\x80\x08\x00\x01\x00\x00\x00\x00\x02\x08\x00\x02\x00\x00\x00\x00\x00\x0b\x00\x07\x00\x66\x69\x6c\x74\x65\x72\x00\x00"
    ));
}

/// Оракул 1: выражения `meta l4proto tcp th sport != 2024-2030 return` — список выражений правила
/// живого `nft`. Регистр 1 — слот 0.
#[test]
fn kernel_expressions_match_live_nft() {
    let r = Reg::Slot(0);
    let ours: Vec<u8> = [
        Expr::Meta {
            key: MetaKey::L4proto,
            dreg: r,
        },
        Expr::Cmp {
            sreg: r,
            op: CmpOp::Eq,
            data: vec![6],
        },
        Expr::Payload {
            dreg: r,
            base: Base::Transport,
            offset: 0,
            len: 2,
        },
        Expr::Range {
            sreg: r,
            op: CmpOp::Neq,
            from: vec![0x07, 0xe8],
            to: vec![0x07, 0xee],
        },
        Expr::Immediate(Verdict::Return),
    ]
    .iter()
    .flat_map(Expr::encoded)
    .collect();
    let live = b"\x02\x00\x00\x00\x0b\x00\x01\x00\x66\x69\x6c\x74\x65\x72\x00\x00\x0c\x00\x02\x00\x66\x6f\x72\x77\x61\x72\x64\x00\x08\x00\x09\x00\x00\x00\x00\x01\xf4\x00\x04\x80\x24\x00\x01\x80\x09\x00\x01\x00\x6d\x65\x74\x61\x00\x00\x00\x00\x14\x00\x02\x80\x08\x00\x02\x00\x00\x00\x00\x10\x08\x00\x01\x00\x00\x00\x00\x01\x2c\x00\x01\x80\x08\x00\x01\x00\x63\x6d\x70\x00\x20\x00\x02\x80\x08\x00\x01\x00\x00\x00\x00\x01\x08\x00\x02\x00\x00\x00\x00\x00\x0c\x00\x03\x80\x05\x00\x01\x00\x06\x00\x00\x00\x34\x00\x01\x80\x0c\x00\x01\x00\x70\x61\x79\x6c\x6f\x61\x64\x00\x24\x00\x02\x80\x08\x00\x01\x00\x00\x00\x00\x01\x08\x00\x02\x00\x00\x00\x00\x02\x08\x00\x03\x00\x00\x00\x00\x00\x08\x00\x04\x00\x00\x00\x00\x02\x3c\x00\x01\x80\x0a\x00\x01\x00\x72\x61\x6e\x67\x65\x00\x00\x00\x2c\x00\x02\x80\x08\x00\x01\x00\x00\x00\x00\x01\x08\x00\x02\x00\x00\x00\x00\x01\x0c\x00\x03\x80\x06\x00\x01\x00\x07\xe8\x00\x00\x0c\x00\x04\x80\x06\x00\x01\x00\x07\xee\x00\x00\x30\x00\x01\x80\x0e\x00\x01\x00\x69\x6d\x6d\x65\x64\x69\x61\x74\x65\x00\x00\x00\x1c\x00\x02\x80\x08\x00\x01\x00\x00\x00\x00\x00\x10\x00\x02\x80\x0c\x00\x02\x80\x08\x00\x01\x00\xff\xff\xff\xfb";
    assert!(same(&ours, &attribute(live, 4)));
}

/// Оракул 1 (`TestLog`, строка 1312): `log prefix nftables` без группы.
#[test]
fn the_log_expression_matches_live_nft() {
    let ours = Expr::Log {
        group: None,
        prefix: Some("nftables".into()),
    }
    .encoded();
    let live = b"\x02\x00\x00\x00\x0e\x00\x01\x00\x69\x70\x76\x34\x74\x61\x62\x6c\x65\x00\x00\x00\x10\x00\x02\x00\x69\x70\x76\x34\x63\x68\x61\x69\x6e\x2d\x31\x00\x08\x00\x09\x00\x00\x00\x00\x01\x24\x00\x04\x80\x20\x00\x01\x80\x08\x00\x01\x00\x6c\x6f\x67\x00\x14\x00\x02\x80\x0d\x00\x02\x00\x6e\x66\x74\x61\x62\x6c\x65\x73\x00\x00\x00\x00";
    assert!(same(&ours, &attribute(live, 4)));
}

fn heard() -> Set {
    Set {
        family: Family::Inet,
        table: "nevod".into(),
        name: "heard".into(),
        id: 0,
        key: Key::new(vec![
            Field::InetProto,
            Field::Ipv4Addr,
            Field::InetService,
            Field::Ipv4Addr,
            Field::InetService,
        ])
        .unwrap_or_else(|| unreachable!("пять полей — в пределе")),
        timeout: Some(Duration::from_secs(600)),
        size: Some(65_536),
    }
}

fn look_out() -> Chain {
    Chain {
        family: Family::Inet,
        table: "nevod".into(),
        name: "look-out".into(),
        hook: Hook::Output,
        priority: -150,
    }
}

/// Оракул 2 (раскладка, выведенная из `nft`/libnftnl, nevod#391): правило наблюдения невода целиком
/// — `meta nfproto ipv4 ct direction original ct original bytes 1-214272 meta l4proto . ip saddr .
/// th sport . ip daddr . th dport != @heard log group 110`. Здесь проверяется и СЛОВАРЬ: регистры
/// раскладывает он (конкатенация — в 1, 9, 10, 11, 2), перевод порядка байт ставит он.
#[test]
fn the_look_rule_compiles_as_nft_would() {
    let tuple = vec![
        Packet::L4proto,
        Packet::Saddr,
        Packet::Sport,
        Packet::Daddr,
        Packet::Dport,
    ];
    let rule = Rule::new(
        &look_out(),
        vec![
            Condition::Nfproto(Nfproto::Ipv4),
            Condition::Direction(CtDir::Original),
            Condition::Counted {
                counter: Counter::Bytes,
                dir: CtDir::Original,
                range: 1..=214_272,
            },
            Condition::Absent(Absent::of(&heard(), tuple).unwrap_or_else(|| unreachable!())),
        ],
        Some(Log {
            group: 110,
            prefix: None,
        }),
        None,
    )
    .unwrap_or_else(|e| panic!("{e:?}"));
    let ours = attribute(&body(&Message::Rule(rule))[0], 4);
    let derived: Vec<u8> = [
        "24000180090001006d6574610000000014000280080002000000000f0800010000000001",
        "2c00018008000100636d700020000280080001000000000108000200000000000c0003800500010002000000",
        "2000018007000100637400001400028008000200000000010800010000000001",
        "2c00018008000100636d700020000280080001000000000108000200000000000c0003800500010000000000",
        "2800018007000100637400001c000280080002000000000f08000100000000010500030000000000",
        "400001800e000100627974656f726465720000002c00028008000100000000010800020000000001080003000000000108000400000000080800050000000008",
        "440001800a00010072616e67650000003400028008000100000000010800020000000000100003800c0001000000000000000001100004800c0001000000000000034500",
        "24000180090001006d657461000000001400028008000200000000100800010000000001",
        "340001800c0001007061796c6f6164002400028008000100000000090800020000000001080003000000000c0800040000000004",
        "340001800c0001007061796c6f61640024000280080001000000000a080002000000000208000300000000000800040000000002",
        "340001800c0001007061796c6f61640024000280080001000000000b080002000000000108000300000000100800040000000004",
        "340001800c0001007061796c6f616400240002800800010000000002080002000000000208000300000000020800040000000002",
        "380001800b0001006c6f6f6b757000002800028008000200000000010a000100686561726400000008000400000000000800050000000001",
        "18000180080001006c6f67000c00028006000100006e0000",
    ]
    .iter()
    .flat_map(|h| hex(h))
    .collect();
    assert!(same(&ours, &derived));
}

/// Оракул 2: ключ элемента — `tcp . 192.168.2.244 . 48782 . 82.40.49.230 . 443`, поля в сетевом
/// порядке, каждое дополнено до 4 байт.
#[test]
fn an_element_key_is_cells_of_four() {
    let element = Element::of(
        &heard().key,
        &[
            Value::Proto(6),
            Value::Addr(Ipv4Addr::new(192, 168, 2, 244)),
            Value::Port(48782),
            Value::Addr(Ipv4Addr::new(82, 40, 49, 230)),
            Value::Port(443),
        ],
    )
    .unwrap_or_else(|| unreachable!());
    assert_eq!(
        element.bytes(),
        hex("06000000c0a802f4be8e0000522831e601bb0000")
    );
    assert_eq!(element.bytes().len() as u32, heard().key.width());
}

/// ЗАКОН: ключ — от одного до пяти полей; длина — Σ round_up(len, 4); магия — по 6 бит, первое поле
/// в старших. Элемент не строится против чужого ключа.
#[test]
fn a_key_is_bounded_and_an_element_fits_its_key() {
    assert_eq!(Key::new(Vec::new()), None);
    assert_eq!(Key::new(vec![Field::InetService; 6]), None);
    assert_eq!(heard().key.width(), 20);
    assert_eq!(heard().key.magic(), 0x0c1c_d1cd);
    assert_eq!(Element::of(&heard().key, &[Value::Proto(6)]), None);
    let swapped = [
        Value::Addr(Ipv4Addr::LOCALHOST),
        Value::Proto(6),
        Value::Port(1),
        Value::Addr(Ipv4Addr::LOCALHOST),
        Value::Port(2),
    ];
    assert_eq!(Element::of(&heard().key, &swapped), None);
    assert_eq!(
        Absent::of(&heard(), vec![Packet::Saddr, Packet::L4proto]),
        None
    );
}

/// ЗАКОН: `socket` — только на хуке, где ядро видит сокет.
#[test]
fn a_socket_condition_is_refused_where_the_kernel_sees_no_socket() {
    let cgroup = || vec![Condition::Cgroup { level: 5, id: 42 }];
    let forward = Chain {
        hook: Hook::Forward,
        ..look_out()
    };
    assert_eq!(
        Rule::new(&forward, cgroup(), None, None),
        Err(Unbuilt::SocketOnHook(Hook::Forward))
    );
    assert!(Rule::new(&look_out(), cgroup(), None, Some(Verdict::Return)).is_ok());
}

/// ЗАКОН: флаг таймаута и атрибут таймаута (мс, big-endian u64) — вместе или никак.
#[test]
fn the_timeout_flag_follows_the_timeout() {
    let with = tree(&body(&Message::Set(heard()))[0][4..]);
    let flags = |nodes: &[Node]| {
        nodes.iter().find_map(|n| match n {
            Node::Leaf(3, b) => Some(b.clone()),
            Node::Leaf(..) | Node::Nest(..) => None,
        })
    };
    let timeout = |nodes: &[Node]| nodes.iter().any(|n| matches!(n, Node::Leaf(11, _)));
    assert_eq!(flags(&with), Some(0x10u32.to_be_bytes().to_vec()));
    assert!(with.contains(&Node::Leaf(11, 600_000u64.to_be_bytes().to_vec())));
    let without = tree(
        &body(&Message::Set(Set {
            timeout: None,
            ..heard()
        }))[0][4..],
    );
    assert_eq!(flags(&without), Some(0u32.to_be_bytes().to_vec()));
    assert!(!timeout(&without));
}

/// Ответ ядра на сообщение `seq`: `NLMSG_ERROR` с кодом (ноль — подтверждение) и заголовком
/// исходного сообщения.
fn answer(seq: u32, code: i32) -> Vec<u8> {
    let len = 16 + 4 + 16u32;
    len.to_ne_bytes()
        .into_iter()
        .chain(2u16.to_ne_bytes())
        .chain(0u16.to_ne_bytes())
        .chain(seq.to_ne_bytes())
        .chain(0u32.to_ne_bytes())
        .chain(code.to_ne_bytes())
        .chain([0u8; 16])
        .collect()
}

fn small_batch() -> Framed {
    framed(
        &[
            Message::Table(Table {
                family: Family::Inet,
                name: "nevod".into(),
                owned: true,
            }),
            Message::Chain(look_out()),
            Message::Set(heard()),
        ],
        7,
        Removal::Delete,
    )
}

/// ЗАКОН ответа: каждый отказ ядра сопоставлен ровно своему сообщению по номеру; ответ на номер,
/// которого пачка не посылала, — отказ, а не тишина; отказ фиксации приходит на номер BEGIN;
/// сообщение без подтверждения — тоже отказ; оборванный хвост ответа не роняет разбор.
#[test]
fn every_kernel_answer_finds_its_message() {
    let batch = small_batch();
    let seqs: Vec<u32> = batch.sent.iter().map(|s| s.seq).collect();
    let acks: Vec<u8> = seqs.iter().flat_map(|s| answer(*s, 0)).collect();
    assert_eq!(judged(&acks, &batch), Ok(()));
    let chain_refused: Vec<u8> = [
        answer(seqs[0], 0),
        answer(seqs[1], -libc::ENOENT),
        answer(seqs[2], 0),
    ]
    .concat();
    assert_eq!(
        judged(&chain_refused, &batch),
        Err(vec![Refusal::Message {
            doing: Doing::Chain("look-out".into()),
            errno: libc::ENOENT
        }])
    );
    let commit: Vec<u8> = [acks.clone(), answer(batch.begin, -libc::EPERM)].concat();
    assert_eq!(
        judged(&commit, &batch),
        Err(vec![Refusal::Commit { errno: libc::EPERM }])
    );
    let foreign: Vec<u8> = [acks.clone(), answer(999, -libc::EINVAL)].concat();
    assert_eq!(
        judged(&foreign, &batch),
        Err(vec![Refusal::Foreign {
            seq: 999,
            errno: libc::EINVAL
        }])
    );
    let silent: Vec<u8> = [answer(seqs[0], 0), answer(seqs[1], 0)].concat();
    assert_eq!(
        judged(&silent, &batch),
        Err(vec![Refusal::Unanswered {
            doing: Doing::Set("heard".into())
        }])
    );
    let torn: Vec<u8> = [acks.clone(), answer(seqs[0], -1)[..10].to_vec()].concat();
    assert_eq!(judged(&torn, &batch), Ok(()));
}

/// ЗАКОН порядка: правила ложатся в цепочку в том порядке, в каком даны, — каждое `NEWRULE`
/// просит дописать в конец (`NLM_F_APPEND`). Без флага ядро вставляет в начало, и пачка
/// переворачивалась (станция 25.12: правило выхода встало за общим).
#[test]
fn rules_land_in_the_order_given() {
    let rule = |verdict| Rule::new(&look_out(), Vec::new(), None, Some(verdict));
    let messages: Vec<Message> = [Verdict::Return, Verdict::Accept]
        .into_iter()
        .filter_map(|v| rule(v).ok())
        .map(Message::Rule)
        .collect();
    let batch = framed(&messages, 1, Removal::Delete);
    let flags: Vec<u16> = std::iter::successors(Some(&batch.bytes[..]), |rest| {
        let len = u32::from_ne_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        rest.get(len..).filter(|r| !r.is_empty())
    })
    .filter(|m| u16::from_ne_bytes([m[4], m[5]]) == (10 << 8) | 6)
    .map(|m| u16::from_ne_bytes([m[6], m[7]]))
    .collect();
    assert_eq!(flags.len(), 2);
    assert!(flags.iter().all(|f| f & 0x800 != 0), "{flags:x?}");
}

/// ЗАКОН пачки: BEGIN первым, END последним, номера строго растут, опись совпадает с заголовками.
/// Элементы режутся так, что ни одно тело не длиннее u16, и опись считает каждый элемент ровно раз.
#[test]
fn a_batch_is_framed_numbered_and_bounded() {
    let elements: Vec<Element> = (0..10_000u32)
        .map(|n| {
            Element::of(
                &heard().key,
                &[
                    Value::Proto(6),
                    Value::Addr(Ipv4Addr::from(n)),
                    Value::Port(1),
                    Value::Addr(Ipv4Addr::LOCALHOST),
                    Value::Port(443),
                ],
            )
            .unwrap_or_else(|| unreachable!())
        })
        .collect();
    let messages = vec![
        Message::Table(Table {
            family: Family::Inet,
            name: "nevod".into(),
            owned: true,
        }),
        Message::Set(heard()),
        Message::Add {
            set: heard(),
            elements,
        },
    ];
    let framed = framed(&messages, 100, Removal::Delete);
    let headers: Vec<(u32, u16, u32)> = std::iter::successors(Some(&framed.bytes[..]), |rest| {
        let len = u32::from_ne_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        rest.get(len..).filter(|r| !r.is_empty())
    })
    .map(|m| {
        (
            u32::from_ne_bytes([m[0], m[1], m[2], m[3]]),
            u16::from_ne_bytes([m[4], m[5]]),
            u32::from_ne_bytes([m[8], m[9], m[10], m[11]]),
        )
    })
    .collect();
    assert_eq!(headers.first().map(|h| h.1), Some(0x10));
    assert_eq!(headers.last().map(|h| h.1), Some(0x11));
    assert!(headers.windows(2).all(|w| w[0].2 < w[1].2), "номера растут");
    assert_eq!(headers.first().map(|h| h.2), Some(100));
    let inner: Vec<u32> = headers[1..headers.len() - 1].iter().map(|h| h.2).collect();
    assert_eq!(inner, framed.sent.iter().map(|s| s.seq).collect::<Vec<_>>());
    assert!(headers.iter().all(|h| h.0 as usize <= u16::MAX as usize));
    let added: usize = framed
        .sent
        .iter()
        .map(|s| match &s.doing {
            Doing::Add { elements, .. } => *elements,
            Doing::Table(_)
            | Doing::Chain(_)
            | Doing::Set(_)
            | Doing::Rule { .. }
            | Doing::Remove { .. } => 0,
        })
        .sum();
    assert_eq!(added, 10_000);
    assert!(
        framed.sent.len() > 3,
        "элементы разрезаны на несколько сообщений"
    );
}

/// Снятие элементов — тем сообщением, какое умеет ядро: с 6.3 `DESTROYSETELEM` (отсутствующий — не
/// ошибка), раньше `DELSETELEM` (nevod#393 п. 3). Флаги у обоих — запрос с подтверждением.
#[test]
fn removal_is_the_message_the_kernel_knows() {
    // Один элемент: пустой список сообщений не даёт вовсе — пачка из BEGIN и END.
    let gone = Message::Remove {
        set: heard(),
        elements: Element::of(
            &heard().key,
            &[
                Value::Proto(6),
                Value::Addr(Ipv4Addr::LOCALHOST),
                Value::Port(1),
                Value::Addr(Ipv4Addr::LOCALHOST),
                Value::Port(443),
            ],
        )
        .into_iter()
        .collect(),
    };
    let kind = |removal| {
        let batch = framed(std::slice::from_ref(&gone), 1, removal);
        // Второе сообщение пачки — после BATCH_BEGIN: тип и флаги из его заголовка.
        let first = u32::from_ne_bytes([
            batch.bytes[0],
            batch.bytes[1],
            batch.bytes[2],
            batch.bytes[3],
        ]) as usize;
        let m = &batch.bytes[first..];
        (
            u16::from_ne_bytes([m[4], m[5]]),
            u16::from_ne_bytes([m[6], m[7]]),
        )
    };
    assert_eq!(kind(Removal::Destroy), ((10 << 8) | 30, 0x1 | 0x4));
    assert_eq!(kind(Removal::Delete), ((10 << 8) | 14, 0x1 | 0x4));
    let at = |major, minor| Kernel { major, minor };
    assert_eq!(Removal::on(at(6, 3)), Removal::Destroy);
    assert_eq!(Removal::on(at(6, 2)), Removal::Delete);
    assert_eq!(Removal::on(at(5, 15)), Removal::Delete);
}

/// Срок ядру: ноль у ядра — «вечно», потому меньше миллисекунды — одна, а не ноль; огромный —
/// насыщается, а не усекается по модулю (nevod#393 п. 9).
#[test]
fn a_timeout_never_becomes_forever() {
    assert_eq!(super::batch::millis(Duration::from_micros(300)), 1);
    assert_eq!(super::batch::millis(Duration::ZERO), 1);
    assert_eq!(super::batch::millis(Duration::from_secs(600)), 600_000);
    assert_eq!(super::batch::millis(Duration::MAX), u64::MAX);
}

/// Невозможное у ядра непостроимо в словаре (сверка с google/nftables, nevod#393): префикс журнала
/// длиннее 127 байт, уровень cgroup сверх 255, адреса IPv4 в inet-цепочке без `meta nfproto ipv4`
/// перед ними. Каждое ядро отвергло бы посреди пачки — словарь отказывает до неё.
#[test]
fn what_the_kernel_refuses_is_unbuilt() {
    let tuple = || {
        Absent::of(
            &heard(),
            vec![
                Packet::L4proto,
                Packet::Saddr,
                Packet::Sport,
                Packet::Daddr,
                Packet::Dport,
            ],
        )
        .unwrap_or_else(|| unreachable!())
    };
    let logged = |prefix: &str| {
        Some(Log {
            group: 110,
            prefix: Some(prefix.to_owned()),
        })
    };
    let built = |conditions: Vec<Condition>, log: Option<Log>| {
        Rule::new(&look_out(), conditions, log, None).err()
    };
    assert_eq!(built(Vec::new(), logged(&"x".repeat(127))), None);
    assert_eq!(
        built(Vec::new(), logged(&"x".repeat(128))),
        Some(Unbuilt::LongPrefix(128))
    );
    let cgroup = |level| Condition::Cgroup { level, id: 1 };
    assert_eq!(built(vec![cgroup(255)], None), None);
    assert_eq!(
        built(vec![cgroup(256)], None),
        Some(Unbuilt::DeepCgroup(256))
    );
    let v4 = Condition::Nfproto(Nfproto::Ipv4);
    assert_eq!(
        built(vec![Condition::Absent(tuple())], None),
        Some(Unbuilt::Unfamilied)
    );
    assert_eq!(
        built(vec![Condition::Absent(tuple()), v4.clone()], None),
        Some(Unbuilt::Unfamilied),
        "проверка семейства ПОСЛЕ чтения адресов — не защита"
    );
    assert_eq!(built(vec![v4, Condition::Absent(tuple())], None), None);
}

/// Элементы чужого ключа отвергаются у двери: нарезка по длине первого и молчаливое усечение длины
/// атрибута не случаются (nevod#393).
#[test]
fn elements_of_a_foreign_key_are_refused_at_the_door() {
    let narrow = Key::new(vec![Field::InetProto]).unwrap_or_else(|| unreachable!());
    let foreign = Element::of(&narrow, &[Value::Proto(6)]).unwrap_or_else(|| unreachable!());
    let own = Element::of(
        &heard().key,
        &[
            Value::Proto(6),
            Value::Addr(Ipv4Addr::LOCALHOST),
            Value::Port(1),
            Value::Addr(Ipv4Addr::LOCALHOST),
            Value::Port(443),
        ],
    )
    .unwrap_or_else(|| unreachable!());
    let add = |elements| {
        [Message::Add {
            set: heard(),
            elements,
        }]
    };
    assert_eq!(super::socket::mismatched(&add(vec![own.clone()])), None);
    assert_eq!(
        super::socket::mismatched(&add(vec![own, foreign])),
        Some("heard".to_owned())
    );
}

/// Что ядро обязано уметь, выводится из пачки: обычной таблице 5.12 не нужен, owned — нужен,
/// правило по cgroup — 5.13 (nevod#393 п. 8).
#[test]
fn the_kernel_needed_is_read_from_the_batch() {
    let table = |owned| {
        Message::Table(Table {
            family: Family::Inet,
            name: "nevod".into(),
            owned,
        })
    };
    let cgroup = Rule::new(
        &look_out(),
        vec![Condition::Cgroup { level: 3, id: 1 }],
        None,
        None,
    )
    .unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(super::socket::needed(&[table(false)]), Vec::new());
    assert_eq!(
        super::socket::needed(&[table(true)]),
        vec![Need::OwnedTable]
    );
    assert_eq!(
        super::socket::needed(&[table(false), Message::Rule(cgroup)]),
        vec![Need::SocketCgroup]
    );
}

/// Исход пачки: отвергнуто своё сообщение или фиксация — «не применено» (пачка атомарна); только
/// чужой номер и молчание — «не известно», и повторять вслепую нельзя (nevod#393).
#[test]
fn only_own_refusals_mean_not_applied() {
    let own = Refusal::Message {
        doing: Doing::Table("nevod".into()),
        errno: libc::EPERM,
    };
    let commit = Refusal::Commit {
        errno: libc::ENOMEM,
    };
    let foreign = Refusal::Foreign {
        seq: 77,
        errno: libc::EINVAL,
    };
    let silent = Refusal::Unanswered {
        doing: Doing::Set("heard".into()),
    };
    let refused = |rs: Vec<Refusal>| matches!(super::socket::settled(rs), NftError::Refused(_));
    assert!(refused(vec![own.clone()]));
    assert!(refused(vec![commit]));
    assert!(refused(vec![foreign.clone(), own]), "свой отказ решает");
    assert_eq!(
        super::socket::settled(vec![foreign.clone(), silent.clone()]),
        NftError::Unsettled(Unknown::Unclear(vec![foreign, silent]))
    );
}

/// Ключ выражения `ct` (`NFTA_CT_KEY`) заменён в дереве: живых эталонов `ct label` у google нет,
/// и сверяется всё, КРОМЕ ключа, — остальные байты выражения тем самым живые.
fn ct_rekeyed(nodes: Vec<Node>, from: u32, to: u32) -> Vec<Node> {
    let is_ct = |children: &[Node]| {
        children
            .iter()
            .any(|n| *n == Node::Leaf(1, b"ct\0".to_vec()))
    };
    nodes
        .into_iter()
        .map(|n| match n {
            Node::Nest(1, children) if is_ct(&children) => Node::Nest(
                1,
                children
                    .into_iter()
                    .map(|c| match c {
                        Node::Nest(2, data) => Node::Nest(
                            2,
                            data.into_iter()
                                .map(|d| match d {
                                    Node::Leaf(2, key) if key == from.to_be_bytes() => {
                                        Node::Leaf(2, to.to_be_bytes().to_vec())
                                    }
                                    other => other,
                                })
                                .collect(),
                        ),
                        other => other,
                    })
                    .collect(),
            ),
            other => other,
        })
        .collect()
}

fn same_rekeyed(ours: &[u8], live: &[u8], from: u32) -> bool {
    let theirs = canonical(ct_rekeyed(tree(live), from, 13));
    let ours = canonical(tree(ours));
    !ours.is_empty() && ours == theirs
}

/// Оракул 1 (`TestCtSet`, `ct mark set 1`): загрузка в регистр и запись в поле записи — те же
/// байты, что у `Rule::waking`, кроме ключа (`mark` 3 → `label` 13).
#[test]
fn a_ct_write_matches_live_nft_but_for_the_key() {
    let r = Reg::Slot(0);
    let ours: Vec<u8> = [
        Expr::Load {
            dreg: r,
            data: 1u32.to_ne_bytes().to_vec(),
        },
        Expr::CtSet {
            key: super::expr::CtKey::Labels,
            sreg: r,
        },
    ]
    .iter()
    .flat_map(Expr::encoded)
    .collect();
    let live = b"\x02\x00\x00\x00\x0b\x00\x01\x00\x66\x69\x6c\x74\x65\x72\x00\x00\x0c\x00\x02\x00\x66\x6f\x72\x77\x61\x72\x64\x00\x08\x00\x09\x00\x00\x00\x00\x01\x50\x00\x04\x80\x2c\x00\x01\x80\x0e\x00\x01\x00\x69\x6d\x6d\x65\x64\x69\x61\x74\x65\x00\x00\x00\x18\x00\x02\x80\x08\x00\x01\x00\x00\x00\x00\x01\x0c\x00\x02\x80\x08\x00\x01\x00\x01\x00\x00\x00\x20\x00\x01\x80\x07\x00\x01\x00\x63\x74\x00\x00\x14\x00\x02\x80\x08\x00\x02\x00\x00\x00\x00\x03\x08\x00\x04\x00\x00\x00\x00\x01";
    assert!(same_rekeyed(&ours, &attribute(live, 4), 3));
    assert!(!same(&ours, &attribute(live, 4)), "ключ различается");
}

/// Оракул 1 (`TestCtStat`, `ct state established,related accept`): проверка бита — загрузка поля,
/// маска, сравнение с нулём — те же байты, что у `Condition::Unlabeled`, кроме ключа (`state` 0).
#[test]
fn a_ct_bit_test_matches_live_nft_but_for_the_key() {
    let r = Reg::Slot(0);
    let ours: Vec<u8> = [
        Expr::Ct {
            key: super::expr::CtKey::Labels,
            dir: None,
            dreg: r,
        },
        Expr::Bitwise {
            sreg: r,
            dreg: r,
            mask: 6u32.to_ne_bytes().to_vec(),
            xor: vec![0; 4],
        },
        Expr::Cmp {
            sreg: r,
            op: CmpOp::Neq,
            data: vec![0; 4],
        },
        Expr::Immediate(Verdict::Accept),
    ]
    .iter()
    .flat_map(Expr::encoded)
    .collect();
    let live = b"\x02\x00\x00\x00\x0b\x00\x01\x00\x66\x69\x6c\x74\x65\x72\x00\x00\x0b\x00\x02\x00\x6f\x75\x74\x70\x75\x74\x00\x00\x08\x00\x09\x00\x00\x00\x00\x01\xc4\x00\x04\x80\x20\x00\x01\x80\x07\x00\x01\x00\x63\x74\x00\x00\x14\x00\x02\x80\x08\x00\x02\x00\x00\x00\x00\x00\x08\x00\x01\x00\x00\x00\x00\x01\x44\x00\x01\x80\x0c\x00\x01\x00\x62\x69\x74\x77\x69\x73\x65\x00\x34\x00\x02\x80\x08\x00\x01\x00\x00\x00\x00\x01\x08\x00\x02\x00\x00\x00\x00\x01\x08\x00\x03\x00\x00\x00\x00\x04\x0c\x00\x04\x80\x08\x00\x01\x00\x06\x00\x00\x00\x0c\x00\x05\x80\x08\x00\x01\x00\x00\x00\x00\x00\x2c\x00\x01\x80\x08\x00\x01\x00\x63\x6d\x70\x00\x20\x00\x02\x80\x08\x00\x01\x00\x00\x00\x00\x01\x08\x00\x02\x00\x00\x00\x00\x01\x0c\x00\x03\x80\x08\x00\x01\x00\x00\x00\x00\x00\x30\x00\x01\x80\x0e\x00\x01\x00\x69\x6d\x6d\x65\x64\x69\x61\x74\x65\x00\x00\x00\x1c\x00\x02\x80\x08\x00\x01\x00\x00\x00\x00\x00\x10\x00\x02\x80\x0c\x00\x02\x80\x08\x00\x01\x00\x00\x00\x00\x01";
    assert!(same_rekeyed(&ours, &attribute(live, 4), 0));
}

fn label_chain() -> Chain {
    Chain {
        family: Family::Inet,
        table: "nevod".into(),
        name: "look-out".into(),
        hook: Hook::Output,
        priority: -150,
    }
}

/// Оракул 2 (раскладка `nft`, `netlink_gen_flagcmp`): `ct label != L` — маска бита и РАВЕНСТВО
/// нулю; без отрицания было бы «не равно». Метка запрошена той же картой, что ставит ctnetlink.
#[test]
fn unlabeled_is_the_negated_bit_test() {
    let label = Label::new(100).unwrap_or_else(|| unreachable!("100 < 128"));
    let rule = Rule::new(
        &label_chain(),
        vec![Condition::Unlabeled(label)],
        None,
        None,
    )
    .unwrap_or_else(|e| panic!("{e:?}"));
    let r = Reg::Slot(0);
    assert_eq!(
        rule.program,
        vec![
            Expr::Ct {
                key: super::expr::CtKey::Labels,
                dir: None,
                dreg: r,
            },
            Expr::Bitwise {
                sreg: r,
                dreg: r,
                mask: label.bitmap(),
                xor: vec![0; 16],
            },
            Expr::Cmp {
                sreg: r,
                op: CmpOp::Eq,
                data: vec![0; 16],
            },
        ]
    );
}

/// Будильник меток пишет `ct label` и НЕ СРАБАТЫВАЕТ НИКОГДА: запись предварена двумя
/// взаимоисключающими проверками семейства пакета. Сработай он — метил бы всякий разговор, и
/// правило «бита нет» замолчало бы для всех (nevod#394).
#[test]
fn waking_writes_the_label_and_never_fires() {
    let label = Label::new(100).unwrap_or_else(|| unreachable!("100 < 128"));
    let r = Reg::Slot(0);
    let family = |value: u8| {
        [
            Expr::Meta {
                key: MetaKey::Nfproto,
                dreg: r,
            },
            Expr::Cmp {
                sreg: r,
                op: CmpOp::Eq,
                data: vec![value],
            },
        ]
    };
    let expected: Vec<Expr> = family(Nfproto::Ipv4 as u8)
        .into_iter()
        .chain(family(Nfproto::Ipv6 as u8))
        .chain([
            Expr::Load {
                dreg: r,
                data: label.bitmap(),
            },
            Expr::CtSet {
                key: super::expr::CtKey::Labels,
                sreg: r,
            },
        ])
        .collect();
    assert_ne!(Nfproto::Ipv4 as u8, Nfproto::Ipv6 as u8);
    assert_eq!(Rule::waking(&label_chain(), label).program, expected);
}

/// Метящее правило: условия, затем ровно запись метки и вердикт — без копии. Проверки ядра те же,
/// что у копирующего: `socket cgroupv2` на forward не строится.
#[test]
fn a_labelling_rule_writes_the_label_after_its_conditions() {
    let label = Label::new(101).unwrap_or_else(|| unreachable!("101 < 128"));
    let cgroup = Condition::Cgroup { level: 2, id: 77 };
    let rule = Rule::labelling(
        &label_chain(),
        vec![cgroup.clone()],
        label,
        Some(Verdict::Return),
    )
    .unwrap_or_else(|e| panic!("{e:?}"));
    let r = Reg::Slot(0);
    let conditions = Rule::new(&label_chain(), vec![cgroup.clone()], None, None)
        .unwrap_or_else(|e| panic!("{e:?}"))
        .program;
    let expected: Vec<Expr> = conditions
        .into_iter()
        .chain([
            Expr::Load {
                dreg: r,
                data: label.bitmap(),
            },
            Expr::CtSet {
                key: super::expr::CtKey::Labels,
                sreg: r,
            },
            Expr::Immediate(Verdict::Return),
        ])
        .collect();
    assert_eq!(rule.program, expected);
    let forward = Chain {
        hook: Hook::Forward,
        ..label_chain()
    };
    assert_eq!(
        Rule::labelling(&forward, vec![cgroup], label, None),
        Err(Unbuilt::SocketOnHook(Hook::Forward))
    );
    assert_eq!(
        super::socket::needed(&[Message::Rule(rule)]),
        vec![Need::SocketCgroup],
        "метящее правило по cgroup требует того же ядра"
    );
}
