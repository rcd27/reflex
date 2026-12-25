//! Пачка — транзакция nf_tables: `BATCH_BEGIN`, сообщения, `BATCH_END`. Ядро применяет её целиком
//! или не применяет вовсе (`nfnetlink_rcv_batch`: любая ошибка — откат всей пачки), а каждую ошибку
//! возвращает с `seq` сообщения, которое её вызвало. Потому у каждого сообщения свой номер, и
//! пачка отдаёт вместе с байтами опись: какой номер что значил.

use super::expr::string;
use super::model::{Chain, Element, Rule, Set, Table};
use crate::netlink::{aligned, i32_at, nested, tlv, u16_at, u32_at, HDR, NLMSG_ERROR};

const NFNL_SUBSYS_NFTABLES: u16 = 10;
const NFNL_MSG_BATCH_BEGIN: u16 = 0x10;
const NFNL_MSG_BATCH_END: u16 = 0x11;

const NFT_MSG_NEWTABLE: u16 = 0;
const NFT_MSG_NEWCHAIN: u16 = 3;
const NFT_MSG_NEWRULE: u16 = 6;
const NFT_MSG_NEWSET: u16 = 9;
const NFT_MSG_NEWSETELEM: u16 = 12;
const NFT_MSG_DELSETELEM: u16 = 14;
/// Номер — по ядру (`enum nf_tables_msg_types`) и google/nftables `types.go`.
const NFT_MSG_DESTROYSETELEM: u16 = 30;

/// Как ядро снимает элементы. `Destroy` (6.3+) отсутствующий элемент ошибкой не считает. `Delete`
/// на отсутствующем отвечает `ENOENT` и откатывает ВСЮ пачку — у множества с таймаутом это гонка по
/// построению, и на старом ядре потребитель обязан не снимать то, что ядро могло убрать само
/// (nevod#393 п. 3; у невода это делает запас `look::swept`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Removal {
    Destroy,
    Delete,
}

impl Removal {
    /// Как снимать на этом ядре.
    pub fn on(has: super::support::Kernel) -> Removal {
        match super::support::supports(has, super::support::Need::DestroySetElem) {
            Ok(()) => Removal::Destroy,
            Err(_older) => Removal::Delete,
        }
    }
}

const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_CREATE: u16 = 0x400;
/// Правило — в конец цепочки, как `nft add rule`. Без флага ядро ставит правило В НАЧАЛО, и
/// правила пачки ложились в обратном порядке (станция 25.12: правило выхода оказалось за общим, и
/// первый пакет выхода копировался без префикса).
const NLM_F_APPEND: u16 = 0x800;

const NFT_TABLE_F_OWNER: u32 = 0x2;
const NFT_SET_TIMEOUT: u32 = 0x10;

/// Предел длины атрибута netlink — u16. Элементы режутся на сообщения так, чтобы список с запасом
/// под заголовки уложился (google/nftables режет так же, `set.go`).
const ELEMENTS_MAX: usize = u16::MAX as usize - 1024;

/// Что сообщение делает — по этому ошибка ядра называется человеку.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Doing {
    Table(String),
    Chain(String),
    Set(String),
    Rule { chain: String },
    Add { set: String, elements: usize },
    Remove { set: String, elements: usize },
}

/// Сообщение пачки.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Table(Table),
    Chain(Chain),
    Set(Set),
    Rule(Rule),
    Add { set: Set, elements: Vec<Element> },
    Remove { set: Set, elements: Vec<Element> },
}

/// Сообщение с номером: по номеру ядро называет ошибку.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sent {
    pub seq: u32,
    pub doing: Doing,
}

/// Пачка в байтах и опись её сообщений. `begin` — номер `BATCH_BEGIN`: отказ фиксации ядро
/// возвращает на его заголовок.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Framed {
    pub bytes: Vec<u8>,
    pub begin: u32,
    pub sent: Vec<Sent>,
}

/// Почему пачка не применена. Ядро откатывает пачку целиком, так что любой отказ значит «не
/// применено ничего»; отказы перечислены, чтобы назвать причину человеку.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Сообщение отвергнуто — его errno (положительный, как в `errno.h`).
    Message { doing: Doing, errno: i32 },
    /// Фиксация отвергнута (ответ на `BATCH_BEGIN`).
    Commit { errno: i32 },
    /// Ответ на номер, которого пачка не посылала: чужое в сокете — тоже отказ, а не тишина.
    Foreign { seq: u32, errno: i32 },
    /// Сообщение просило подтверждения и не получило ни его, ни отказа.
    Unanswered { doing: Doing },
}

/// Ответы ядра — номер и код каждого `NLMSG_ERROR` (ноль — подтверждение). Обрыв на любой границе
/// прекращает обход. Чтение полей — общими помощниками netlink: два чтения одних байтов разошлись
/// бы молча.
fn answers(replies: &[u8]) -> Vec<(u32, i32)> {
    let whole = |rest: &&[u8]| {
        u32_at(rest, 0).is_some_and(|len| len as usize >= HDR && len as usize <= rest.len())
    };
    std::iter::successors(Some(replies).filter(whole), |rest| {
        u32_at(rest, 0)
            .and_then(|len| rest.get(aligned(len as usize)..))
            .filter(whole)
    })
    .filter(|m| u16_at(m, 4) == Some(NLMSG_ERROR))
    .filter_map(|m| Some((u32_at(m, 8)?, i32_at(m, HDR)?)))
    .collect()
}

/// Исход пачки по ответам ядра: применена — только если на каждое сообщение пришло подтверждение и
/// нет ни одного отказа.
pub fn judged(replies: &[u8], framed: &Framed) -> Result<(), Vec<Refusal>> {
    let answers = answers(replies);
    let errno = |code: i32| -code;
    let refused: Vec<Refusal> = answers
        .iter()
        .filter(|(_, code)| *code != 0)
        .map(|(seq, code)| {
            match (
                *seq == framed.begin,
                framed.sent.iter().find(|s| s.seq == *seq),
            ) {
                (true, _) => Refusal::Commit {
                    errno: errno(*code),
                },
                (false, Some(sent)) => Refusal::Message {
                    doing: sent.doing.clone(),
                    errno: errno(*code),
                },
                (false, None) => Refusal::Foreign {
                    seq: *seq,
                    errno: errno(*code),
                },
            }
        })
        .collect();
    let unanswered: Vec<Refusal> = framed
        .sent
        .iter()
        .filter(|s| !answers.iter().any(|(seq, _)| *seq == s.seq))
        .map(|s| Refusal::Unanswered {
            doing: s.doing.clone(),
        })
        .collect();
    match (refused.is_empty(), unanswered.is_empty()) {
        (true, true) => Ok(()),
        (false, _) => Err(refused),
        (true, false) => Err(unanswered),
    }
}

fn header(len: usize, kind: u16, flags: u16, seq: u32) -> Vec<u8> {
    (len as u32)
        .to_ne_bytes()
        .into_iter()
        .chain(kind.to_ne_bytes())
        .chain(flags.to_ne_bytes())
        .chain(seq.to_ne_bytes())
        .chain(0u32.to_ne_bytes())
        .collect()
}

/// `nfgenmsg`: семейство, версия, `res_id` (big-endian).
fn genmsg(family: u8, res_id: u16) -> Vec<u8> {
    [family, 0]
        .into_iter()
        .chain(res_id.to_be_bytes())
        .collect()
}

fn message(kind: u16, flags: u16, seq: u32, body: &[u8]) -> Vec<u8> {
    [header(16 + body.len(), kind, flags, seq), body.to_vec()].concat()
}

/// Срок в миллисекундах ядра. Ноль у ядра — «вечно», потому меньше миллисекунды округляется ВВЕРХ
/// до одной, а не в ноль; сверх `u64` — насыщается, а не усекается по модулю (nevod#393).
pub(crate) fn millis(timeout: std::time::Duration) -> u64 {
    u64::try_from(timeout.as_millis())
        .unwrap_or(u64::MAX)
        .max(1)
}

fn be32(kind: u16, value: u32) -> Vec<u8> {
    tlv(kind, &value.to_be_bytes())
}

/// Тело сообщения без заголовка netlink: `nfgenmsg` и атрибуты — то, что сверяется с эталонами.
/// Элементы дают несколько тел (по куску на сообщение), остальное — одно. Нужно только сверке.
#[cfg(test)]
pub(crate) fn body(message: &Message) -> Vec<Vec<u8>> {
    parts(message).into_iter().map(|(part, _)| part).collect()
}

/// Тела сообщения и сколько элементов несёт каждое.
fn parts(message: &Message) -> Vec<(Vec<u8>, usize)> {
    let one = |bytes: Vec<u8>| vec![(bytes, 0)];
    match message {
        Message::Table(t) => one([
            genmsg(t.family as u8, 0),
            string(1, &t.name),
            be32(
                2,
                match t.owned {
                    true => NFT_TABLE_F_OWNER,
                    false => 0,
                },
            ),
        ]
        .concat()),
        Message::Chain(c) => one([
            genmsg(c.family as u8, 0),
            string(1, &c.table),
            string(3, &c.name),
            nested(
                4,
                &[be32(1, c.hook as u32), be32(2, c.priority as u32)].concat(),
            ),
            string(7, "filter"),
        ]
        .concat()),
        Message::Set(s) => one([
            genmsg(s.family as u8, 0),
            string(1, &s.table),
            string(2, &s.name),
            match s.timeout {
                Some(_) => be32(3, NFT_SET_TIMEOUT),
                None => be32(3, 0),
            },
            be32(4, s.key.magic()),
            be32(5, s.key.width()),
            s.size
                .map(|size| nested(9, &be32(1, size)))
                .unwrap_or_default(),
            be32(10, s.id),
            s.timeout
                .map(|t| tlv(11, &millis(t).to_be_bytes()))
                .unwrap_or_default(),
        ]
        .concat()),
        Message::Rule(r) => one([
            genmsg(r.family as u8, 0),
            string(1, &r.table),
            string(2, &r.chain),
            nested(
                4,
                &r.program
                    .iter()
                    .flat_map(|e| e.encoded())
                    .collect::<Vec<u8>>(),
            ),
        ]
        .concat()),
        Message::Add { set, elements } | Message::Remove { set, elements } => chunks(elements)
            .into_iter()
            .map(|(chunk, count)| {
                let part = [
                    genmsg(set.family as u8, 0),
                    string(1, &set.table),
                    string(2, &set.name),
                    be32(4, set.id),
                    nested(3, &chunk),
                ]
                .concat();
                (part, count)
            })
            .collect(),
    }
}

/// Элементы — списками, каждый не длиннее предела атрибута, и сколько элементов в каждом. Элементы
/// одного множества одной длины (её задаёт ключ), так что вместимость списка известна заранее.
fn chunks(elements: &[Element]) -> Vec<(Vec<u8>, usize)> {
    let encoded: Vec<Vec<u8>> = elements
        .iter()
        .map(|e| nested(1, &nested(1, &tlv(1, e.bytes()))))
        .collect();
    let per = (ELEMENTS_MAX / encoded.first().map_or(1, Vec::len)).max(1);
    encoded
        .chunks(per)
        .map(|chunk| (chunk.concat(), chunk.len()))
        .collect()
}

fn kind_of(message: &Message, removal: Removal) -> (u16, u16) {
    let create = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE;
    let remove = match removal {
        Removal::Destroy => NFT_MSG_DESTROYSETELEM,
        Removal::Delete => NFT_MSG_DELSETELEM,
    };
    match message {
        Message::Table(_) => (NFT_MSG_NEWTABLE, create),
        Message::Chain(_) => (NFT_MSG_NEWCHAIN, create),
        Message::Set(_) => (NFT_MSG_NEWSET, create),
        Message::Rule(_) => (NFT_MSG_NEWRULE, create | NLM_F_APPEND),
        Message::Add { .. } => (NFT_MSG_NEWSETELEM, create),
        Message::Remove { .. } => (remove, NLM_F_REQUEST | NLM_F_ACK),
    }
}

fn doing(message: &Message, elements: usize) -> Doing {
    match message {
        Message::Table(t) => Doing::Table(t.name.clone()),
        Message::Chain(c) => Doing::Chain(c.name.clone()),
        Message::Set(s) => Doing::Set(s.name.clone()),
        Message::Rule(r) => Doing::Rule {
            chain: r.chain.clone(),
        },
        Message::Add { set, .. } => Doing::Add {
            set: set.name.clone(),
            elements,
        },
        Message::Remove { set, .. } => Doing::Remove {
            set: set.name.clone(),
            elements,
        },
    }
}

/// Пачка с номерами от `first`: BEGIN, сообщения, END. Номера строго растут. Снятие элементов —
/// тем способом, какой умеет ядро (`removal`).
pub fn framed(messages: &[Message], first: u32, removal: Removal) -> Framed {
    let bodies: Vec<(u16, u16, Doing, Vec<u8>)> = messages
        .iter()
        .flat_map(|m| {
            let (kind, flags) = kind_of(m, removal);
            parts(m)
                .into_iter()
                .map(move |(part, count)| (kind, flags, doing(m, count), part))
        })
        .collect();
    let subsys = |msg: u16| (NFNL_SUBSYS_NFTABLES << 8) | msg;
    let batch = |msg: u16, seq: u32| {
        message(
            msg,
            NLM_F_REQUEST,
            seq,
            &genmsg(AF_UNSPEC, NFNL_SUBSYS_NFTABLES),
        )
    };
    let end_seq = first + 1 + bodies.len() as u32;
    let sent: Vec<Sent> = bodies
        .iter()
        .enumerate()
        .map(|(n, (_, _, doing, _))| Sent {
            seq: first + 1 + n as u32,
            doing: doing.clone(),
        })
        .collect();
    let bytes = std::iter::once(batch(NFNL_MSG_BATCH_BEGIN, first))
        .chain(
            bodies
                .iter()
                .zip(&sent)
                .map(|((kind, flags, _, part), s)| message(subsys(*kind), *flags, s.seq, part)),
        )
        .chain([batch(NFNL_MSG_BATCH_END, end_seq)])
        .flatten()
        .collect();
    Framed {
        bytes,
        begin: first,
        sent,
    }
}

/// Семейство служебных сообщений пачки.
const AF_UNSPEC: u8 = 0;
