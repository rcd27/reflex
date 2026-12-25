//! Словарь объектов nf_tables — дверь примитива. Невозможное непостроимо: ключ множества — от
//! одного до пяти полей (столько типов вмещает `NFTA_SET_KEY_TYPE`, по 6 бит на тип); элемент
//! строится только против ключа своего множества; `socket` — только в цепочке на prerouting,
//! input или output (`nft_socket_validate` ядра); флаг таймаута множества выводится из таймаута;
//! перевод порядка байт перед диапазоном счётчика ставится сам.

use std::net::Ipv4Addr;
use std::ops::RangeInclusive;
use std::time::Duration;

use super::expr::{Base, CmpOp, CtDir, CtKey, Expr, MetaKey, Reg, Verdict};

/// Семейство таблицы (`NFPROTO_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Inet = 1,
    Ipv4 = 2,
}

/// Таблица. `Owned` — таблица принадлежит сокету, который её создал, и умирает вместе с ним
/// (`NFT_TABLE_F_OWNER`, ядро 5.12): закон отката от самого ядра.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Table {
    pub family: Family,
    pub name: String,
    pub owned: bool,
}

/// Хук базовой цепочки (`NF_INET_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hook {
    Prerouting = 0,
    Input = 1,
    Forward = 2,
    Output = 3,
    Postrouting = 4,
}

impl Hook {
    /// Видит ли хук сокет пакета: `socket` ядро разрешает только здесь.
    fn sees_socket(self) -> bool {
        match self {
            Hook::Prerouting | Hook::Input | Hook::Output => true,
            Hook::Forward | Hook::Postrouting => false,
        }
    }
}

/// Базовая цепочка типа `filter`. Обычных цепочек словарь не знает: цепочка без хука у
/// google/nftables получалась молча, если хук или приоритет не заданы (`chain.go`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain {
    pub family: Family,
    pub table: String,
    pub name: String,
    pub hook: Hook,
    pub priority: i32,
}

/// Поле ключа множества: длина в регистре и магия типа `nft` (`datatype.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    InetProto,
    Ipv4Addr,
    InetService,
}

impl Field {
    pub(crate) fn len(self) -> u32 {
        match self {
            Field::InetProto => 1,
            Field::Ipv4Addr => 4,
            Field::InetService => 2,
        }
    }

    fn magic(self) -> u32 {
        match self {
            Field::Ipv4Addr => 7,
            Field::InetProto => 12,
            Field::InetService => 13,
        }
    }
}

/// Ключ множества: от одного до пяти полей. Каждое поле занимает в регистрах свою 32-битную ячейку
/// (выравнивание до 4 байт) — из этого выводятся длина ключа и длина элемента.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key(Vec<Field>);

impl Key {
    pub fn new(fields: Vec<Field>) -> Option<Key> {
        (1..=5).contains(&fields.len()).then_some(Key(fields))
    }

    pub fn fields(&self) -> &[Field] {
        &self.0
    }

    /// `NFTA_SET_KEY_LEN`: Σ round_up(len, 4).
    pub fn width(&self) -> u32 {
        self.0.iter().map(|f| (f.len() + 3) & !3).sum()
    }

    /// `NFTA_SET_KEY_TYPE`: магии по 6 бит, первое поле — в старших.
    pub(crate) fn magic(&self) -> u32 {
        self.0.iter().fold(0, |acc, f| (acc << 6) | f.magic())
    }
}

/// Множество. Флаг таймаута выводится из `timeout`: таймаут без флага ядро отвергает (`EINVAL`),
/// а флаг без таймаута — пустое обещание.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Set {
    pub family: Family,
    pub table: String,
    pub name: String,
    /// Транзакционный номер: по нему правило и элементы находят множество, созданное в той же
    /// пачке (`NFTA_SET_ID`).
    pub id: u32,
    pub key: Key,
    pub timeout: Option<Duration>,
    pub size: Option<u32>,
}

/// Значение одного поля ключа.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Value {
    Proto(u8),
    Addr(Ipv4Addr),
    Port(u16),
}

impl Value {
    fn field(self) -> Field {
        match self {
            Value::Proto(_) => Field::InetProto,
            Value::Addr(_) => Field::Ipv4Addr,
            Value::Port(_) => Field::InetService,
        }
    }

    /// Ячейка значения: в сетевом порядке, дополнена нулями до 4 байт.
    fn cell(self) -> [u8; 4] {
        match self {
            Value::Proto(p) => [p, 0, 0, 0],
            Value::Addr(a) => a.octets(),
            Value::Port(p) => {
                let [hi, lo] = p.to_be_bytes();
                [hi, lo, 0, 0]
            }
        }
    }
}

/// Элемент множества — ключ, сверенный с ключом множества при постройке.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Element(Vec<u8>);

impl Element {
    pub fn of(key: &Key, values: &[Value]) -> Option<Element> {
        let matches =
            values.len() == key.0.len() && values.iter().zip(&key.0).all(|(v, f)| v.field() == *f);
        matches.then(|| Element(values.iter().flat_map(|v| v.cell()).collect()))
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Поле кортежа пакета — откуда оно читается и какого оно типа в ключе.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Packet {
    L4proto,
    Saddr,
    Sport,
    Daddr,
    Dport,
}

impl Packet {
    fn field(self) -> Field {
        match self {
            Packet::L4proto => Field::InetProto,
            Packet::Saddr | Packet::Daddr => Field::Ipv4Addr,
            Packet::Sport | Packet::Dport => Field::InetService,
        }
    }

    fn load(self, dreg: Reg) -> Expr {
        let payload = |base, offset, len| Expr::Payload {
            dreg,
            base,
            offset,
            len,
        };
        match self {
            Packet::L4proto => Expr::Meta {
                key: MetaKey::L4proto,
                dreg,
            },
            Packet::Saddr => payload(Base::Network, 12, 4),
            Packet::Daddr => payload(Base::Network, 16, 4),
            Packet::Sport => payload(Base::Transport, 0, 2),
            Packet::Dport => payload(Base::Transport, 2, 2),
        }
    }
}

/// Проверка «кортежа нет в множестве» — сверена с ключом множества при постройке.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Absent {
    set: String,
    set_id: u32,
    tuple: Vec<Packet>,
}

impl Absent {
    pub fn of(set: &Set, tuple: Vec<Packet>) -> Option<Absent> {
        let matches = tuple.len() == set.key.0.len()
            && tuple.iter().zip(&set.key.0).all(|(p, f)| p.field() == *f);
        matches.then(|| Absent {
            set: set.name.clone(),
            set_id: set.id,
            tuple,
        })
    }
}

/// Семейство пакета (`meta nfproto`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Nfproto {
    Ipv4 = 2,
    Ipv6 = 10,
}

/// Счётчик записи conntrack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Counter {
    Packets,
    Bytes,
}

/// Условие правила.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Condition {
    Nfproto(Nfproto),
    Direction(CtDir),
    /// Счётчик записи в направлении `dir` — в диапазоне.
    Counted {
        counter: Counter,
        dir: CtDir,
        range: RangeInclusive<u64>,
    },
    Absent(Absent),
    /// Сокет пакета — в cgroup v2 с этим id на этом уровне. Id — 64-битный номер узла cgroup у
    /// ядра (`kernfs` id), не путь.
    Cgroup {
        level: u32,
        id: u64,
    },
}

/// Журнал ядра.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Log {
    pub group: u16,
    pub prefix: Option<String>,
}

/// Правило — условия, затем журнал и вердикт.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub(crate) family: Family,
    pub(crate) table: String,
    pub(crate) chain: String,
    pub(crate) program: Vec<Expr>,
}

/// Почему правило не строится.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unbuilt {
    /// `socket` на хуке, где ядро его не видит (`nft_socket_validate`).
    SocketOnHook(Hook),
}

impl Rule {
    pub fn new(
        chain: &Chain,
        conditions: Vec<Condition>,
        log: Option<Log>,
        verdict: Option<Verdict>,
    ) -> Result<Rule, Unbuilt> {
        let socketed = conditions
            .iter()
            .any(|c| matches!(c, Condition::Cgroup { .. }));
        match socketed && !chain.hook.sees_socket() {
            true => Err(Unbuilt::SocketOnHook(chain.hook)),
            false => Ok(Rule {
                family: chain.family,
                table: chain.table.clone(),
                chain: chain.name.clone(),
                program: conditions
                    .iter()
                    .flat_map(compiled)
                    .chain(log.map(|l| Expr::Log {
                        group: Some(l.group),
                        prefix: l.prefix,
                    }))
                    .chain(verdict.map(Expr::Immediate))
                    .collect(),
            }),
        }
    }
}

/// Условие — в выражения ядра. Каждое условие пользуется регистрами с нуля: между условиями
/// ничего не переносится, и раскладка одного не может испортить другое.
fn compiled(condition: &Condition) -> Vec<Expr> {
    let r = Reg::Slot(0);
    let eq = |data: Vec<u8>| Expr::Cmp {
        sreg: r,
        op: CmpOp::Eq,
        data,
    };
    match condition {
        Condition::Nfproto(family) => vec![
            Expr::Meta {
                key: MetaKey::Nfproto,
                dreg: r,
            },
            eq(vec![*family as u8]),
        ],
        Condition::Direction(dir) => vec![
            Expr::Ct {
                key: CtKey::Direction,
                dir: None,
                dreg: r,
            },
            eq(vec![*dir as u8]),
        ],
        Condition::Counted {
            counter,
            dir,
            range,
        } => {
            let key = match counter {
                Counter::Packets => CtKey::Packets,
                Counter::Bytes => CtKey::Bytes,
            };
            let load = Expr::Ct {
                key,
                dir: Some(*dir),
                dreg: r,
            };
            match range.start() == range.end() {
                // Равенство — константой в порядке хоста, как счётчик лежит в регистре.
                true => vec![load, eq(range.start().to_ne_bytes().to_vec())],
                // Диапазон сравнивает байты как big-endian: сначала счётчик в сетевой порядок.
                false => vec![
                    load,
                    Expr::Hton { reg: r, len: 8 },
                    Expr::Range {
                        sreg: r,
                        op: CmpOp::Eq,
                        from: range.start().to_be_bytes().to_vec(),
                        to: range.end().to_be_bytes().to_vec(),
                    },
                ],
            }
        }
        Condition::Absent(absent) => absent
            .tuple
            .iter()
            .enumerate()
            .map(|(slot, p)| p.load(Reg::Slot(slot as u8)))
            .chain([Expr::Lookup {
                sreg: r,
                set: absent.set.clone(),
                set_id: absent.set_id,
                inverted: true,
            }])
            .collect(),
        Condition::Cgroup { level, id } => vec![
            Expr::Cgroup {
                dreg: r,
                level: *level,
            },
            eq(id.to_ne_bytes().to_vec()),
        ],
    }
}
