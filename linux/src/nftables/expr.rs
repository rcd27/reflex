//! Язык ядра nf_tables: выражения правила с регистрами — ровно то, что ядро исполняет
//! (`include/uapi/linux/netfilter/nf_tables.h`). Наружу не выставлен: регистры раскладывает
//! словарь условий ([`super::rule`]), как это делает `nft` (`netlink_linearize.c`), а пользователь
//! их не называет — сырой номер регистра у google/nftables был представимым невозможным
//! состоянием (`expr/payload.go`).
//!
//! Все значения атрибутов `NFTA_*` — big-endian (ядро читает `nla_get_be32`/`be64`); данные внутри
//! `cmp`/`range` — в том порядке, в каком их кладёт источник в регистр (адреса и порты — сетевой,
//! счётчики conntrack и id cgroup — порядок хоста).

use crate::netlink::{nested, tlv};

const NFTA_LIST_ELEM: u16 = 1;
const NFTA_EXPR_NAME: u16 = 1;
const NFTA_EXPR_DATA: u16 = 2;
const NFTA_DATA_VALUE: u16 = 1;
const NFTA_DATA_VERDICT: u16 = 2;
const NFTA_VERDICT_CODE: u16 = 1;

/// Регистр ядра. Слот — 32-битная ячейка от нуля; номер NFTA выводится, как у `nft`
/// (`netlink_put_register`): слот, кратный четырём, — старый 128-битный регистр `NFT_REG_1 + k/4`,
/// иначе `NFT_REG32_00 + k`. Так конкатенация в слотах 0..4 ложится в регистры 1, 9, 10, 11, 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reg {
    Verdict,
    Slot(u8),
}

impl Reg {
    fn code(self) -> u32 {
        const NFT_REG_1: u32 = 1;
        const NFT_REG32_00: u32 = 8;
        match self {
            Reg::Verdict => 0,
            Reg::Slot(k) => match k % 4 {
                0 => NFT_REG_1 + u32::from(k) / 4,
                _ => NFT_REG32_00 + u32::from(k),
            },
        }
    }

    /// Регистр по номеру ядра — обратно [`Reg::code`]: старый 128-битный `NFT_REG_1..4` есть
    /// слоты 0, 4, 8, 12; `NFT_REG32_00..15` — слоты 0..15.
    fn of(code: u32) -> Option<Reg> {
        match code {
            0 => Some(Reg::Verdict),
            1..=4 => Some(Reg::Slot(((code - 1) * 4) as u8)),
            8..=23 => Some(Reg::Slot((code - 8) as u8)),
            _unknown => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MetaKey {
    /// Метка пакета (`skb->mark`), 4 байта в порядке хоста.
    Mark = 3,
    Nfproto = 15,
    L4proto = 16,
}

impl MetaKey {
    fn of(code: u32) -> Option<MetaKey> {
        match code {
            3 => Some(MetaKey::Mark),
            15 => Some(MetaKey::Nfproto),
            16 => Some(MetaKey::L4proto),
            _unmodelled => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CtKey {
    Direction = 1,
    /// Марка записи (`ct mark`), 4 байта в порядке хоста.
    Mark = 3,
    /// Битовая карта меток записи (`ct label`), 16 байт — порядок по ядру и google/nftables
    /// `expr/ct.go`.
    Labels = 13,
    Packets = 14,
    Bytes = 15,
}

impl CtKey {
    fn of(code: u32) -> Option<CtKey> {
        match code {
            1 => Some(CtKey::Direction),
            3 => Some(CtKey::Mark),
            13 => Some(CtKey::Labels),
            14 => Some(CtKey::Packets),
            15 => Some(CtKey::Bytes),
            _unmodelled => None,
        }
    }
}

/// Направление записи conntrack: исходное — от открывшего, ответное — к нему.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CtDir {
    Original = 0,
    Reply = 1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CmpOp {
    Eq = 0,
    /// Словарь сам не строит; нужен эталону живого `nft` (`range !=`) и чтению чужих правил.
    Neq = 1,
    Lt = 2,
    Lte = 3,
    Gt = 4,
    Gte = 5,
}

impl CmpOp {
    fn of(code: u32) -> Option<CmpOp> {
        match code {
            0 => Some(CmpOp::Eq),
            1 => Some(CmpOp::Neq),
            2 => Some(CmpOp::Lt),
            3 => Some(CmpOp::Lte),
            4 => Some(CmpOp::Gt),
            5 => Some(CmpOp::Gte),
            _unknown => None,
        }
    }
}

/// Откуда отсчитывается смещение `payload`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Base {
    Network = 1,
    Transport = 2,
}

/// Вердикт `immediate`. Коды — `NF_ACCEPT`, `NF_DROP` и отрицательные `NFT_*` ядра.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Accept,
    Drop,
    /// Вернуться из цепочки: у базовой — дальше по политике.
    Return,
}

impl Verdict {
    fn code(self) -> i32 {
        match self {
            Verdict::Drop => 0,
            Verdict::Accept => 1,
            Verdict::Return => -5,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Expr {
    Meta {
        key: MetaKey,
        dreg: Reg,
    },
    Cmp {
        sreg: Reg,
        op: CmpOp,
        data: Vec<u8>,
    },
    Ct {
        key: CtKey,
        dir: Option<CtDir>,
        dreg: Reg,
    },
    /// Перевод счётчика conntrack (порядок хоста) в сетевой порядок перед `range`, который
    /// сравнивает байты как число big-endian. `nft` вставляет его сам (`evaluate.c`).
    Hton {
        reg: Reg,
        len: u32,
    },
    Range {
        sreg: Reg,
        op: CmpOp,
        from: Vec<u8>,
        to: Vec<u8>,
    },
    Payload {
        dreg: Reg,
        base: Base,
        offset: u32,
        len: u32,
    },
    Lookup {
        sreg: Reg,
        set: String,
        set_id: u32,
        inverted: bool,
    },
    /// `socket cgroupv2 level N` — id cgroup сокета на уровне `level` в регистр (8 байт, порядок
    /// хоста).
    Cgroup {
        dreg: Reg,
        level: u32,
    },
    Log {
        group: Option<u16>,
        prefix: Option<String>,
    },
    Immediate(Verdict),
    /// `(регистр & mask) ^ xor` — так `nft` проверяет бит: маска оставляет его, сравнение с нулём
    /// судит (google/nftables `expr/bitwise.go`).
    Bitwise {
        sreg: Reg,
        dreg: Reg,
        mask: Vec<u8>,
        xor: Vec<u8>,
    },
    /// Данные в регистр (`immediate` с `NFTA_IMMEDIATE_DATA`, не вердикт).
    Load {
        dreg: Reg,
        data: Vec<u8>,
    },
    /// Регистр — в поле записи conntrack (`ct … set`, `NFTA_CT_SREG`).
    CtSet {
        key: CtKey,
        sreg: Reg,
    },
    /// Регистр — в поле пакета (`meta … set`, `NFTA_META_SREG`).
    MetaSet {
        key: MetaKey,
        sreg: Reg,
    },
}

fn be32(kind: u16, value: u32) -> Vec<u8> {
    tlv(kind, &value.to_be_bytes())
}

/// Строка атрибута — с завершающим нулём, как у `nft`.
pub(crate) fn string(kind: u16, value: &str) -> Vec<u8> {
    let bytes: Vec<u8> = value.bytes().chain([0]).collect();
    tlv(kind, &bytes)
}

fn value(kind: u16, bytes: &[u8]) -> Vec<u8> {
    nested(kind, &tlv(NFTA_DATA_VALUE, bytes))
}

impl Expr {
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Expr::Meta { .. } => "meta",
            Expr::Cmp { .. } => "cmp",
            Expr::Ct { .. } => "ct",
            Expr::Hton { .. } => "byteorder",
            Expr::Range { .. } => "range",
            Expr::Payload { .. } => "payload",
            Expr::Lookup { .. } => "lookup",
            Expr::Cgroup { .. } => "socket",
            Expr::Log { .. } => "log",
            Expr::Immediate(_) => "immediate",
            Expr::Bitwise { .. } => "bitwise",
            Expr::Load { .. } => "immediate",
            Expr::CtSet { .. } => "ct",
            Expr::MetaSet { .. } => "meta",
        }
    }

    /// Атрибуты `NFTA_EXPR_DATA`.
    fn data(&self) -> Vec<u8> {
        match self {
            Expr::Meta { key, dreg } => [be32(2, *key as u32), be32(1, dreg.code())].concat(),
            Expr::Cmp { sreg, op, data } => {
                [be32(1, sreg.code()), be32(2, *op as u32), value(3, data)].concat()
            }
            Expr::Ct { key, dir, dreg } => [
                be32(2, *key as u32),
                be32(1, dreg.code()),
                dir.map(|d| tlv(3, &[d as u8])).unwrap_or_default(),
            ]
            .concat(),
            Expr::Hton { reg, len } => [
                be32(1, reg.code()),
                be32(2, reg.code()),
                be32(3, 1),
                be32(4, *len),
                be32(5, *len),
            ]
            .concat(),
            Expr::Range { sreg, op, from, to } => [
                be32(1, sreg.code()),
                be32(2, *op as u32),
                value(3, from),
                value(4, to),
            ]
            .concat(),
            Expr::Payload {
                dreg,
                base,
                offset,
                len,
            } => [
                be32(1, dreg.code()),
                be32(2, *base as u32),
                be32(3, *offset),
                be32(4, *len),
            ]
            .concat(),
            Expr::Lookup {
                sreg,
                set,
                set_id,
                inverted,
            } => [
                string(1, set),
                be32(2, sreg.code()),
                be32(4, *set_id),
                match inverted {
                    true => be32(5, 1),
                    false => Vec::new(),
                },
            ]
            .concat(),
            Expr::Cgroup { dreg, level } => {
                const NFT_SOCKET_CGROUPV2: u32 = 3;
                [
                    be32(1, NFT_SOCKET_CGROUPV2),
                    be32(2, dreg.code()),
                    be32(3, *level),
                ]
                .concat()
            }
            Expr::Log { group, prefix } => [
                group.map(|g| tlv(1, &g.to_be_bytes())).unwrap_or_default(),
                prefix.as_deref().map(|p| string(2, p)).unwrap_or_default(),
            ]
            .concat(),
            Expr::Bitwise {
                sreg,
                dreg,
                mask,
                xor,
            } => [
                be32(1, sreg.code()),
                be32(2, dreg.code()),
                be32(3, mask.len() as u32),
                value(4, mask),
                value(5, xor),
            ]
            .concat(),
            Expr::Load { dreg, data } => [be32(1, dreg.code()), value(2, data)].concat(),
            Expr::CtSet { key, sreg } => [be32(2, *key as u32), be32(4, sreg.code())].concat(),
            Expr::MetaSet { key, sreg } => [be32(2, *key as u32), be32(3, sreg.code())].concat(),
            Expr::Immediate(verdict) => [
                be32(1, Reg::Verdict.code()),
                nested(
                    2,
                    &nested(
                        NFTA_DATA_VERDICT,
                        &tlv(NFTA_VERDICT_CODE, &verdict.code().to_be_bytes()),
                    ),
                ),
            ]
            .concat(),
        }
    }

    /// Элемент списка выражений правила: имя и данные.
    pub(crate) fn encoded(&self) -> Vec<u8> {
        nested(
            NFTA_LIST_ELEM,
            &[
                string(NFTA_EXPR_NAME, self.name()),
                nested(NFTA_EXPR_DATA, &self.data()),
            ]
            .concat(),
        )
    }
}

/// Выражение правила, как его отдало ядро: понятое словарём — значением языка, прочее — своим
/// именем. Незнакомое не теряется и не угадывается: судящий чужое правило обязан знать, что в нём
/// есть то, чего он не понимает.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Read {
    Known(Expr),
    /// Модуль iptables внутри правила nf_tables — слой совместимости `match`/`target`, которым
    /// ставят правила iptables-nft (docker, tailscale). Модуль действует на пакет сам, мимо
    /// регистров: его след выводится из имени и данных, а не из потока по регистрам.
    Xt(Xt),
    Unknown(String),
}

/// Сторона модуля iptables: условие или действие.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Side {
    Match,
    Target,
}

/// Модуль iptables: имя, ревизия и данные (`struct xt_*_info` в порядке хоста).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Xt {
    pub(crate) side: Side,
    pub(crate) name: String,
    pub(crate) rev: u32,
    pub(crate) info: Vec<u8>,
}

/// Модуль iptables из данных `match`/`target` (`NFTA_MATCH_*` и `NFTA_TARGET_*` нумерованы
/// одинаково: имя 1, ревизия 2, данные 3).
fn xt(side: Side, attrs: &[(u16, &[u8])]) -> Option<Xt> {
    let find = |kind: u16| attrs.iter().find(|(k, _)| *k == kind).map(|(_, v)| *v);
    Some(Xt {
        side,
        name: String::from_utf8_lossy(find(1)?.split(|b| *b == 0).next().unwrap_or(&[]))
            .into_owned(),
        rev: be32_of(attrs, 2).unwrap_or(0),
        info: find(3).map(<[u8]>::to_vec).unwrap_or_default(),
    })
}

fn be32_of(attrs: &[(u16, &[u8])], kind: u16) -> Option<u32> {
    attrs
        .iter()
        .find(|(k, _)| *k == kind)
        .and_then(|(_, v)| crate::netlink::be32_at(v, 0))
}

fn reg_of(attrs: &[(u16, &[u8])], kind: u16) -> Option<Reg> {
    be32_of(attrs, kind).and_then(Reg::of)
}

/// Байты `NFTA_DATA_VALUE` внутри атрибута `kind`.
fn value_of(attrs: &[(u16, &[u8])], kind: u16) -> Option<Vec<u8>> {
    attrs.iter().find(|(k, _)| *k == kind).and_then(|(_, v)| {
        crate::netlink::attrs(v)
            .find(|(k, _)| *k == NFTA_DATA_VALUE)
            .map(|(_, value)| value.to_vec())
    })
}

/// Вердикт `NFTA_DATA_VERDICT` внутри атрибута `kind`, если он из словаря.
fn verdict_of(attrs: &[(u16, &[u8])], kind: u16) -> Option<Verdict> {
    attrs
        .iter()
        .find(|(k, _)| *k == kind)
        .and_then(|(_, v)| crate::netlink::attrs(v).find(|(k, _)| *k == NFTA_DATA_VERDICT))
        .and_then(|(_, v)| crate::netlink::attrs(v).find(|(k, _)| *k == NFTA_VERDICT_CODE))
        .and_then(|(_, code)| crate::netlink::be32_at(code, 0))
        .and_then(|code| match code as i32 {
            0 => Some(Verdict::Drop),
            1 => Some(Verdict::Accept),
            -5 => Some(Verdict::Return),
            _jump_or_queue => None,
        })
}

/// Понятое из данных выражения с именем `name`. Разбирается то, что пишет или читает поля, о
/// которых судит след правила, и то, чем они переносятся: `meta`, `ct`, `bitwise` (только
/// маска-и-xor — сдвиги и операции со вторым регистром не понимаются), `cmp`, `immediate`.
fn known(name: &str, attrs: &[(u16, &[u8])]) -> Option<Expr> {
    match name {
        "meta" => {
            let key = be32_of(attrs, 2).and_then(MetaKey::of)?;
            match (reg_of(attrs, 1), reg_of(attrs, 3)) {
                (Some(dreg), None) => Some(Expr::Meta { key, dreg }),
                (None, Some(sreg)) => Some(Expr::MetaSet { key, sreg }),
                (Some(_), Some(_)) | (None, None) => None,
            }
        }
        "ct" => {
            let key = be32_of(attrs, 2).and_then(CtKey::of)?;
            let dir = attrs
                .iter()
                .find(|(k, _)| *k == 3)
                .and_then(|(_, v)| v.first())
                .map(|d| match d {
                    0 => CtDir::Original,
                    _reply => CtDir::Reply,
                });
            match (reg_of(attrs, 1), reg_of(attrs, 4)) {
                (Some(dreg), None) => Some(Expr::Ct { key, dir, dreg }),
                (None, Some(sreg)) => Some(Expr::CtSet { key, sreg }),
                (Some(_), Some(_)) | (None, None) => None,
            }
        }
        "bitwise" => match be32_of(attrs, 6).unwrap_or(0) {
            0 => Some(Expr::Bitwise {
                sreg: reg_of(attrs, 1)?,
                dreg: reg_of(attrs, 2)?,
                mask: value_of(attrs, 4)?,
                xor: value_of(attrs, 5)?,
            }),
            _shift_or_second_register => None,
        },
        "cmp" => Some(Expr::Cmp {
            sreg: reg_of(attrs, 1)?,
            op: be32_of(attrs, 2).and_then(CmpOp::of)?,
            data: value_of(attrs, 3)?,
        }),
        // Группа журнала — общее пространство машины: её делят все читатели nflog (ulogd и
        // подобные) и правила iptables-nft (`NFLOG`).
        "log" => Some(Expr::Log {
            group: attrs
                .iter()
                .find(|(k, _)| *k == 1)
                .and_then(|(_, v)| crate::netlink::be16_at(v, 0)),
            prefix: attrs.iter().find(|(k, _)| *k == 2).map(|(_, v)| {
                String::from_utf8_lossy(v.split(|b| *b == 0).next().unwrap_or(&[])).into_owned()
            }),
        }),
        "immediate" => match reg_of(attrs, 1)? {
            Reg::Verdict => verdict_of(attrs, 2).map(Expr::Immediate),
            dreg => value_of(attrs, 2).map(|data| Expr::Load { dreg, data }),
        },
        _unmodelled => None,
    }
}

/// Элемент списка выражений — в прочитанное. Элемент без имени — незнакомое без имени: такого
/// ядро не шлёт, но обрыв не должен становиться понятым.
pub(crate) fn decoded(element: &[u8]) -> Read {
    let parts: Vec<(u16, &[u8])> = crate::netlink::attrs(element).collect();
    let name = parts
        .iter()
        .find(|(k, _)| *k == NFTA_EXPR_NAME)
        .map(|(_, v)| {
            String::from_utf8_lossy(v.split(|b| *b == 0).next().unwrap_or(&[])).into_owned()
        })
        .unwrap_or_default();
    let data: Vec<(u16, &[u8])> = parts
        .iter()
        .find(|(k, _)| *k == NFTA_EXPR_DATA)
        .map(|(_, v)| crate::netlink::attrs(v).collect())
        .unwrap_or_default();
    let module = match name.as_str() {
        "match" => xt(Side::Match, &data),
        "target" => xt(Side::Target, &data),
        _not_iptables => None,
    };
    match (module, known(&name, &data)) {
        (Some(module), _known) => Read::Xt(module),
        (None, Some(expr)) => Read::Known(expr),
        // Вердикт очереди в `immediate` (`-j QUEUE` у iptables-nft) отдаёт пакет программе, как
        // выражение `queue`: судить его тихим `immediate` значило бы недосчитать след.
        (None, None) => match name.as_str() == "immediate" && queued(&data) {
            true => Read::Unknown("queue".to_owned()),
            false => Read::Unknown(name),
        },
    }
}

/// Вердикт `immediate` — очередь: `NF_QUEUE` в младшем байте кода (старшие — номер и флаги).
fn queued(attrs: &[(u16, &[u8])]) -> bool {
    attrs
        .iter()
        .find(|(k, _)| *k == 2)
        .and_then(|(_, v)| crate::netlink::attrs(v).find(|(k, _)| *k == NFTA_DATA_VERDICT))
        .and_then(|(_, v)| crate::netlink::attrs(v).find(|(k, _)| *k == NFTA_VERDICT_CODE))
        .and_then(|(_, code)| crate::netlink::be32_at(code, 0))
        .is_some_and(|code| code & NF_VERDICT_MASK == NF_QUEUE)
}

/// `netfilter.h`: вердикт очереди и маска вердикта в коде.
const NF_QUEUE: u32 = 3;
const NF_VERDICT_MASK: u32 = 0xff;
