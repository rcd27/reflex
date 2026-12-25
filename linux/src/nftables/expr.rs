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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MetaKey {
    Nfproto = 15,
    L4proto = 16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CtKey {
    Direction = 1,
    /// Битовая карта меток записи (`ct label`), 16 байт — порядок по ядру и google/nftables
    /// `expr/ct.go`.
    Labels = 13,
    Packets = 14,
    Bytes = 15,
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
    /// Словарю пока не нужен; эталон живого `nft` (`range !=`) — нужен.
    #[cfg(test)]
    Neq = 1,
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
    fn name(&self) -> &'static str {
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
