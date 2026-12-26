//! КОНФОРМАНС nft-модели против NetKAT (канон — `docs/vision/2026-12-26-packets-sets-policies.md`).
//! Два слоя одного правила:
//!
//! - ЗАМЫСЕЛ — условия и действия, переведённые в терм эталона ([`super::netkat`]): условие —
//!   тест, журнал — `dup` (копия nflog и есть пакет, записанный в историю), `ct label set` —
//!   запись в бит, вердикт — запись в псевдополе.
//! - ЯДРО — программа `Rule::program`, исполненная моделью регистровой машины nf_tables: то, что
//!   получит ядро, а не то, что мы о нём думаем.
//!
//! Закон — слои совпадают на каждом пакете домена; затем аксиомы статьи — на исполнении ядра.
//! Канон закона, итоговая таблица и правило «новое условие — с переводом, иначе вне оракула» —
//! `docs/vision/2026-12-26-packets-sets-policies.md`, §8.
//! Модель машины снята с ядра, а не придумана: ячейку `payload` ядро обнуляет перед записью
//! (`nft_payload_eval`), `ct label set` только ставит биты (`nf_connlabels_replace` с маской,
//! равной данным), `range` сравнивает байты как big-endian (`nft_range_eval`, `memcmp`).

use std::collections::{BTreeMap, BTreeSet};

use super::expr::{Base, CmpOp, CtDir, CtKey, Expr, MetaKey, Reg, Verdict};
use super::model::{Condition, Counter, Label, Nfproto, Packet as Tuple};
use super::netkat::{
    not, run, seq, union, value, Field, History, Packet, Policy, ACCEPT, CONTINUE, DROP, RETURN,
};

/// Сколько байт регистров у ядра: шестнадцать 32-битных ячеек.
const REGS: usize = 64;

/// Множества правила: имя — элементы байтами ключа (ячейки по 4 байта).
pub(crate) type Sets = BTreeMap<String, BTreeSet<Vec<u8>>>;

fn verdict_value(verdict: Verdict) -> u64 {
    match verdict {
        Verdict::Accept => ACCEPT,
        Verdict::Drop => DROP,
        Verdict::Return => RETURN,
    }
}

fn counter_field(counter: Counter, dir: CtDir) -> Field {
    Field::Counter {
        bytes: match counter {
            Counter::Bytes => true,
            Counter::Packets => false,
        },
        reply: match dir {
            CtDir::Reply => true,
            CtDir::Original => false,
        },
    }
}

fn tuple_field(part: Tuple) -> Field {
    match part {
        Tuple::L4proto => Field::L4proto,
        Tuple::Saddr => Field::Saddr,
        Tuple::Daddr => Field::Daddr,
        Tuple::Sport => Field::Sport,
        Tuple::Dport => Field::Dport,
    }
}

/// Ячейка поля кортежа — как её кладёт `payload`/`meta` в регистр (сетевой порядок, дополнение
/// нулями до 4 байт) и как её держит элемент множества.
fn cell(part: Tuple, v: u64) -> [u8; 4] {
    match part {
        Tuple::L4proto => [v as u8, 0, 0, 0],
        Tuple::Saddr | Tuple::Daddr => (v as u32).to_be_bytes(),
        Tuple::Sport | Tuple::Dport => {
            let [hi, lo] = (v as u16).to_be_bytes();
            [hi, lo, 0, 0]
        }
    }
}

/// Тест эталона, который есть условие. `values` — значения домена: диапазон счётчика бесконечен,
/// а судится он на конечном домене.
fn tested(condition: &Condition, values: &BTreeMap<Field, Vec<u64>>, sets: &Sets) -> Policy {
    let any = |tests: Vec<Policy>| tests.into_iter().reduce(union).unwrap_or(Policy::Drop);
    match condition {
        Condition::Nfproto(family) => Policy::Test(Field::Nfproto, *family as u64),
        Condition::Direction(dir) => Policy::Test(Field::Direction, *dir as u64),
        Condition::Counted {
            counter,
            dir,
            range,
        } => {
            let field = counter_field(*counter, *dir);
            any(values
                .get(&field)
                .into_iter()
                .flatten()
                .filter(|v| range.contains(v))
                .map(|v| Policy::Test(field, *v))
                .collect())
        }
        Condition::Absent(absent) => {
            let elements = sets.get(absent.set()).cloned().unwrap_or_default();
            let member = |element: &Vec<u8>| {
                absent
                    .tuple()
                    .iter()
                    .enumerate()
                    .map(|(slot, part)| {
                        let wanted = element.get(slot * 4..slot * 4 + 4).unwrap_or(&[]);
                        let field = tuple_field(*part);
                        any(values
                            .get(&field)
                            .into_iter()
                            .flatten()
                            .filter(|v| cell(*part, **v).as_slice() == wanted)
                            .map(|v| Policy::Test(field, *v))
                            .collect())
                    })
                    .reduce(seq)
                    .unwrap_or(Policy::Skip)
            };
            not(any(elements.iter().map(member).collect()))
        }
        Condition::Cgroup { level, id } => Policy::Test(Field::Cgroup(*level), *id),
        Condition::Unlabeled(label) => Policy::Test(Field::Label(label.bit()), 0),
    }
}

/// Действие правила в замысле.
pub(crate) enum Act {
    Log,
    Label(Label),
}

/// Замысел правила: «если условия — то действия и вердикт, иначе дальше». Пакет с уже вынесенным
/// вердиктом правило не судит — так цепочка правил есть «если — то — иначе», а не `+`.
pub(crate) fn intended(
    conditions: &[Condition],
    acts: &[Act],
    verdict: Option<Verdict>,
    values: &BTreeMap<Field, Vec<u64>>,
    sets: &Sets,
) -> Policy {
    let guard = conditions
        .iter()
        .map(|c| tested(c, values, sets))
        .reduce(seq)
        .unwrap_or(Policy::Skip);
    let done = acts
        .iter()
        .map(|act| match act {
            Act::Log => Policy::Dup,
            Act::Label(label) => Policy::Mod(Field::Label(label.bit()), 1),
        })
        .chain(verdict.map(|v| Policy::Mod(Field::Verdict, verdict_value(v))))
        .reduce(seq)
        .unwrap_or(Policy::Skip);
    let live = Policy::Test(Field::Verdict, CONTINUE);
    union(
        seq(live.clone(), union(seq(guard.clone(), done), not(guard))),
        not(live),
    )
}

/// Карта меток пакета — по определению ядра (`struct nf_conn_labels`: массив `unsigned long` в
/// порядке хоста, бит N — в слове N/64), а НЕ через `Label::bitmap`: оракул, разделяющий с
/// продуктом функцию раскладки, разделил бы с ним и ошибку в ней. Слово — 64 бита: модель для
/// 64-битного хоста, на котором идут тесты.
fn labels(packet: &Packet) -> Vec<u8> {
    let words = (0..128u8)
        .filter(|bit| value(packet, Field::Label(*bit)) == 1)
        .fold([0u64; 2], |words, bit| {
            let (word, at) = (usize::from(bit / 64), bit % 64);
            [
                words[0] | u64::from(word == 0) << at,
                words[1] | u64::from(word == 1) << at,
            ]
        });
    words.iter().flat_map(|word| word.to_ne_bytes()).collect()
}

/// Биты, поднятые в карте меток, — тем же определением ядра.
fn raised(map: &[u8]) -> Vec<u8> {
    (0..128u8)
        .filter(|bit| {
            map.get(usize::from(bit / 64) * 8..usize::from(bit / 64) * 8 + 8)
                .and_then(|eight| <[u8; 8]>::try_from(eight).ok())
                .is_some_and(|eight| u64::from_ne_bytes(eight) >> (bit % 64) & 1 == 1)
        })
        .collect()
}

fn offset(reg: Reg) -> usize {
    match reg {
        Reg::Verdict => 0,
        Reg::Slot(k) => usize::from(k) * 4,
    }
}

/// Запись в регистр: ячейки, которые покрывают данные, сперва обнуляются (`nft_payload_eval`
/// чистит последнюю ячейку до копии) — иначе хвост прежнего значения пережил бы запись.
fn written(regs: &[u8], reg: Reg, data: &[u8]) -> Vec<u8> {
    let at = offset(reg);
    let cells = data.len().div_ceil(4) * 4;
    regs.iter()
        .enumerate()
        .map(
            |(i, old)| match (i >= at && i < at + cells, data.get(i.wrapping_sub(at))) {
                (true, Some(byte)) => *byte,
                (true, None) => 0,
                (false, _) => *old,
            },
        )
        .collect()
}

fn read(regs: &[u8], reg: Reg, len: usize) -> Vec<u8> {
    regs.iter().skip(offset(reg)).take(len).copied().collect()
}

/// Слово из разрядов `bit(0..32)` пакета — 4 байта в порядке хоста, как метку кладёт ядро.
fn word(packet: &Packet, bit: fn(u8) -> Field) -> Vec<u8> {
    (0..32u8)
        .filter(|b| value(packet, bit(*b)) == 1)
        .fold(0u32, |w, b| w | 1 << b)
        .to_ne_bytes()
        .to_vec()
}

/// Запись слова из регистра в разряды `bit(0..32)` — все 32: ядро пишет `skb->mark` и `ct mark`
/// целиком (`nft_meta_set_eval`, `nft_ct_set_eval`), маска — забота правила.
fn stored(history: History, data: &[u8], bit: fn(u8) -> Field) -> History {
    let w = <[u8; 4]>::try_from(data.get(..4).unwrap_or(&[0; 4]))
        .map(u32::from_ne_bytes)
        .unwrap_or(0);
    (0..32u8).fold(history, |h, b| with(&h, bit(b), u64::from(w >> b & 1)))
}

/// Что даёт загрузка поля ядра в регистр.
fn loaded(expr: &Expr, packet: &Packet) -> Option<(Reg, Vec<u8>)> {
    match expr {
        Expr::Meta { key, dreg } => Some((
            *dreg,
            match key {
                MetaKey::Mark => word(packet, Field::Mark),
                MetaKey::Nfproto => vec![value(packet, Field::Nfproto) as u8],
                MetaKey::L4proto => vec![value(packet, Field::L4proto) as u8],
            },
        )),
        Expr::Ct {
            key: CtKey::Direction,
            dreg,
            ..
        } => Some((*dreg, vec![value(packet, Field::Direction) as u8])),
        Expr::Ct {
            key: CtKey::Mark,
            dreg,
            ..
        } => Some((*dreg, word(packet, Field::CtMark))),
        Expr::Ct {
            key: CtKey::Labels,
            dreg,
            ..
        } => Some((*dreg, labels(packet))),
        Expr::Ct {
            key: key @ (CtKey::Packets | CtKey::Bytes),
            dir,
            dreg,
        } => {
            let counter = match key {
                CtKey::Bytes => Counter::Bytes,
                CtKey::Packets | CtKey::Direction | CtKey::Labels | CtKey::Mark => Counter::Packets,
            };
            let field = counter_field(counter, dir.unwrap_or(CtDir::Original));
            Some((*dreg, value(packet, field).to_ne_bytes().to_vec()))
        }
        Expr::Cgroup { dreg, level } => Some((
            *dreg,
            value(packet, Field::Cgroup(*level)).to_ne_bytes().to_vec(),
        )),
        Expr::Payload {
            dreg,
            base,
            offset,
            len,
        } => {
            let part = match (base, offset) {
                (Base::Network, 12) => Some(Tuple::Saddr),
                (Base::Network, 16) => Some(Tuple::Daddr),
                (Base::Transport, 0) => Some(Tuple::Sport),
                (Base::Transport, 2) => Some(Tuple::Dport),
                (Base::Network | Base::Transport, _unmodelled) => None,
            };
            part.map(|part| {
                let cell = cell(part, value(packet, tuple_field(part)));
                (*dreg, cell.iter().take(*len as usize).copied().collect())
            })
        }
        Expr::Load { dreg, data } => Some((*dreg, data.clone())),
        Expr::Cmp { .. }
        | Expr::Hton { .. }
        | Expr::Range { .. }
        | Expr::Lookup { .. }
        | Expr::Log { .. }
        | Expr::Immediate(_)
        | Expr::Bitwise { .. }
        | Expr::CtSet { .. }
        | Expr::MetaSet { .. } => None,
    }
}

/// Шаг машины: регистры и история, либо остановка (условие не сошлось — пакет идёт дальше
/// по цепочке; вердикт — правило кончилось).
enum Step {
    Going(Vec<u8>, History),
    Stopped(History),
}

fn current(history: &History) -> Packet {
    history.last().cloned().unwrap_or_default()
}

fn with(history: &History, field: Field, v: u64) -> History {
    run(&Policy::Mod(field, v), history)
        .into_iter()
        .next()
        .unwrap_or_else(|| history.clone())
}

fn stepped(regs: Vec<u8>, history: History, expr: &Expr, sets: &Sets) -> Step {
    let packet = current(&history);
    let pass = |ok: bool, regs: Vec<u8>, history: History| match ok {
        true => Step::Going(regs, history),
        false => Step::Stopped(history),
    };
    match expr {
        // Порядок — побайтный, как `memcmp` в `nft_cmp_eval`: данные правила уже в порядке
        // сравнения (big-endian), его наводит `byteorder` перед `cmp`.
        Expr::Cmp { sreg, op, data } => {
            let order = read(&regs, *sreg, data.len()).cmp(data);
            let ok = match op {
                CmpOp::Eq => order.is_eq(),
                CmpOp::Neq => order.is_ne(),
                CmpOp::Lt => order.is_lt(),
                CmpOp::Lte => order.is_le(),
                CmpOp::Gt => order.is_gt(),
                CmpOp::Gte => order.is_ge(),
            };
            pass(ok, regs, history)
        }
        Expr::Hton { reg, len } => {
            let bytes = read(&regs, *reg, *len as usize);
            let swapped: Vec<u8> = <[u8; 8]>::try_from(bytes.as_slice())
                .map(|eight| u64::from_ne_bytes(eight).to_be_bytes().to_vec())
                .unwrap_or(bytes);
            Step::Going(written(&regs, *reg, &swapped), history)
        }
        Expr::Range { sreg, op, from, to } => {
            let x = read(&regs, *sreg, from.len());
            let inside = *from <= x && x <= *to;
            // У `range` ядро знает только «внутри» и «снаружи» (`nft_range_eval`).
            let ok = match op {
                CmpOp::Eq => inside,
                CmpOp::Neq | CmpOp::Lt | CmpOp::Lte | CmpOp::Gt | CmpOp::Gte => !inside,
            };
            pass(ok, regs, history)
        }
        Expr::Lookup {
            sreg,
            set,
            inverted,
            ..
        } => {
            let elements = sets.get(set).cloned().unwrap_or_default();
            let width = elements.iter().map(Vec::len).max().unwrap_or(0);
            let member = elements.contains(&read(&regs, *sreg, width));
            pass(member != *inverted, regs, history)
        }
        Expr::Bitwise {
            sreg,
            dreg,
            mask,
            xor,
        } => {
            let source = read(&regs, *sreg, mask.len());
            let result: Vec<u8> = source
                .iter()
                .zip(mask)
                .zip(xor)
                .map(|((s, m), x)| (s & m) ^ x)
                .collect();
            Step::Going(written(&regs, *dreg, &result), history)
        }
        Expr::CtSet {
            key: CtKey::Labels,
            sreg,
        } => {
            let history = raised(&read(&regs, *sreg, 16))
                .into_iter()
                .fold(history, |h, bit| with(&h, Field::Label(bit), 1));
            Step::Going(regs, history)
        }
        Expr::CtSet {
            key: CtKey::Mark,
            sreg,
        } => Step::Going(
            regs.clone(),
            stored(history, &read(&regs, *sreg, 4), Field::CtMark),
        ),
        Expr::MetaSet {
            key: MetaKey::Mark,
            sreg,
        } => Step::Going(
            regs.clone(),
            stored(history, &read(&regs, *sreg, 4), Field::Mark),
        ),
        // Направление, счётчики, семейство и протокол ядро писать не даёт: правило с такой записью
        // не загрузится, и судить его исполнение не о чем.
        Expr::CtSet {
            key: CtKey::Direction | CtKey::Packets | CtKey::Bytes,
            ..
        }
        | Expr::MetaSet {
            key: MetaKey::Nfproto | MetaKey::L4proto,
            ..
        } => Step::Stopped(history),
        Expr::Log { .. } => Step::Going(
            regs,
            run(&Policy::Dup, &history)
                .into_iter()
                .next()
                .unwrap_or_else(|| history.clone()),
        ),
        Expr::Immediate(verdict) => {
            Step::Stopped(with(&history, Field::Verdict, verdict_value(*verdict)))
        }
        Expr::Meta { .. }
        | Expr::Ct { .. }
        | Expr::Cgroup { .. }
        | Expr::Payload { .. }
        | Expr::Load { .. } => match loaded(expr, &packet) {
            Some((reg, data)) => Step::Going(written(&regs, reg, &data), history),
            None => Step::Stopped(history),
        },
    }
}

/// Исполнение программы правила ядром. Пакет с вынесенным вердиктом правило не видит — ядро до
/// него не доходит.
pub(crate) fn executed(program: &[Expr], sets: &Sets, history: &History) -> BTreeSet<History> {
    let decided = value(&current(history), Field::Verdict) != CONTINUE;
    let last = match decided {
        true => history.clone(),
        false => {
            let end = program.iter().fold(
                Step::Going(vec![0u8; REGS], history.clone()),
                |step, expr| match step {
                    Step::Going(regs, h) => stepped(regs, h, expr, sets),
                    stopped @ Step::Stopped(_) => stopped,
                },
            );
            match end {
                Step::Going(_, h) | Step::Stopped(h) => h,
            }
        }
    };
    BTreeSet::from([last])
}

/// Два слоя на домене: на каждом пакете — одно и то же.
pub(crate) fn agree(
    program: &[Expr],
    intent: &Policy,
    domain: &[Packet],
    sets: &Sets,
) -> Option<Packet> {
    domain
        .iter()
        .find(|packet| {
            let start = vec![(*packet).clone()];
            executed(program, sets, &start) != run(intent, &start)
        })
        .cloned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nftables::model::{
        Absent, Chain, Element, Family, Hook, Key, Log, Rule, Set, Value,
    };
    use crate::nftables::netkat::{domain, equivalent};

    /// Бюджет копий головы и cgroup отделяемого процесса — значения живой установки, не круглые:
    /// край диапазона судится на настоящем числе.
    const BUDGET: u64 = 214_272;
    const CGROUP: u64 = 9286;
    const LEVEL: u32 = 5;

    fn label(bit: u8) -> Label {
        Label::new(bit).unwrap_or_else(|| unreachable!("{bit} < 128"))
    }

    fn heard() -> Label {
        label(100)
    }

    fn sent() -> Label {
        label(101)
    }

    fn chain(hook: Hook) -> Chain {
        Chain {
            family: Family::Inet,
            table: "observe".into(),
            name: "heads".into(),
            hook,
            priority: -150,
        }
    }

    fn bytes_out() -> Field {
        counter_field(Counter::Bytes, CtDir::Original)
    }

    /// Домен: у каждого поля — значения, на которых правила ниже различают пакеты, и по одному
    /// за краем (счётчик на бюджете и сразу за ним, чужая cgroup, чужой порт).
    fn values() -> BTreeMap<Field, Vec<u64>> {
        BTreeMap::from([
            (
                Field::Nfproto,
                vec![family(Nfproto::Ipv4), family(Nfproto::Ipv6)],
            ),
            (Field::Direction, vec![0, 1]),
            (bytes_out(), vec![0, 1, BUDGET, BUDGET + 1]),
            (Field::Label(100), vec![0, 1]),
            (Field::Label(101), vec![0, 1]),
            (Field::Cgroup(LEVEL), vec![CGROUP, 7]),
            (Field::Dport, vec![443, 80]),
            (Field::Verdict, vec![CONTINUE, ACCEPT]),
        ])
    }

    fn packets() -> Vec<Packet> {
        domain(&values().into_iter().collect::<Vec<_>>())
    }

    fn family(family: Nfproto) -> u64 {
        family as u64
    }

    /// Правило головы разговора: до бюджета, исходное направление, без метки «дослушан» — копией в
    /// журнал.
    fn heads(family: Nfproto) -> Vec<Condition> {
        vec![
            Condition::Nfproto(family),
            Condition::Direction(CtDir::Original),
            Condition::Counted {
                counter: Counter::Bytes,
                dir: CtDir::Original,
                range: 1..=BUDGET,
            },
            Condition::Unlabeled(heard()),
        ]
    }

    fn exit() -> Vec<Condition> {
        vec![
            Condition::Cgroup {
                level: LEVEL,
                id: CGROUP,
            },
            Condition::Direction(CtDir::Original),
        ]
    }

    fn built(rule: Result<Rule, super::super::model::Unbuilt>) -> Rule {
        rule.unwrap_or_else(|why| unreachable!("правило строится: {why:?}"))
    }

    fn log() -> Option<Log> {
        Some(Log {
            group: 110,
            prefix: None,
        })
    }

    /// ЗАКОН ПЕРЕВОДА: правила наблюдения — голова обоих семейств, выход с меткой и `return` —
    /// исполненные ядром, совпадают со своим замыслом на каждом пакете домена.
    #[test]
    fn the_kernel_runs_what_the_rules_mean() {
        let (all, sets) = (packets(), Sets::new());
        [Nfproto::Ipv4, Nfproto::Ipv6].iter().for_each(|f| {
            let rule = built(Rule::new(&chain(Hook::Output), heads(*f), log(), None));
            let intent = intended(&heads(*f), &[Act::Log], None, &values(), &sets);
            assert_eq!(
                agree(&rule.program, &intent, &all, &sets),
                None,
                "голова {f:?}"
            );
        });
        let rule = built(Rule::labelling(
            &chain(Hook::Output),
            exit(),
            sent(),
            Some(Verdict::Return),
        ));
        let intent = intended(
            &exit(),
            &[Act::Label(sent())],
            Some(Verdict::Return),
            &values(),
            &sets,
        );
        assert_eq!(agree(&rule.program, &intent, &all, &sets), None, "выход");
    }

    /// Поиск в множестве: «кортежа нет в множестве» исполняется ядром так же, как читается.
    #[test]
    fn an_absent_tuple_runs_as_it_reads() {
        let key = Key::new(vec![super::super::model::Field::InetService])
            .unwrap_or_else(|| unreachable!("одно поле"));
        let set = Set {
            family: Family::Inet,
            table: "t".into(),
            name: "ports".into(),
            id: 1,
            key: key.clone(),
            timeout: None,
            size: None,
        };
        let element =
            Element::of(&key, &[Value::Port(443)]).unwrap_or_else(|| unreachable!("порт"));
        let sets = Sets::from([(set.name.clone(), BTreeSet::from([element.bytes().to_vec()]))]);
        let absent = Absent::of(&set, vec![Tuple::Dport]).unwrap_or_else(|| unreachable!("ключ"));
        let conditions = vec![Condition::Absent(absent)];
        let rule = built(Rule::new(
            &chain(Hook::Output),
            conditions.clone(),
            None,
            Some(Verdict::Accept),
        ));
        let intent = intended(&conditions, &[], Some(Verdict::Accept), &values(), &sets);
        assert_eq!(agree(&rule.program, &intent, &packets(), &sets), None);
    }

    /// Исполнение цепочки правил ядром — по порядку.
    fn chained(rules: &[&Rule], history: &History) -> BTreeSet<History> {
        rules
            .iter()
            .fold(BTreeSet::from([history.clone()]), |reached, rule| {
                reached
                    .iter()
                    .flat_map(|h| executed(&rule.program, &Sets::new(), h))
                    .collect()
            })
    }

    /// АКСИОМЫ НА ИСПОЛНЕНИИ ЯДРА, на битах меток — то есть на раскладке карты `unsigned long` в
    /// порядке хоста: запись бита и тест того же бита (PA-MOD-FILTER), запись бита и тест соседнего
    /// (PA-MOD-FILTER-COMM), две записи в соседние биты (PA-MOD-MOD-COMM).
    #[test]
    fn the_label_axioms_hold_in_the_kernel() {
        let chain = chain(Hook::Output);
        let mark = |l: Label| built(Rule::labelling(&chain, vec![], l, None));
        let head = built(Rule::new(&chain, heads(Nfproto::Ipv4), log(), None));
        let copied = |reached: &BTreeSet<History>| reached.iter().any(|h| h.len() > 1);
        packets().iter().for_each(|packet| {
            let start = vec![packet.clone()];
            assert!(
                !copied(&chained(&[&mark(heard()), &head], &start)),
                "PA-MOD-FILTER: после HEARD голова молчит"
            );
            assert_eq!(
                copied(&chained(&[&mark(sent()), &head], &start)),
                copied(&chained(&[&head], &start)),
                "PA-MOD-FILTER-COMM: SENT не трогает тест HEARD"
            );
            assert_eq!(
                chained(&[&mark(heard()), &mark(sent())], &start),
                chained(&[&mark(sent()), &mark(heard())], &start),
                "PA-MOD-MOD-COMM"
            );
        });
    }

    /// КЛЕТКА «ВНЕ МОДЕЛИ»: будильник меток (`Rule::waking`) в NetKAT тождественно ничего не делает
    /// — `nfproto=4 ; nfproto=6 ≡ 0` (PA-CONTRA), и ядро исполняет его так же. А в ядре он меняет
    /// скрытое состояние — место под метки у будущих записей: семантически ноль,
    /// операционно не ноль. Этот закон держит первую половину; вторую держит опыт `ctlabel-rnd`.
    #[test]
    fn the_waking_rule_is_nothing_to_the_model() {
        let (all, sets) = (packets(), Sets::new());
        let rule = Rule::waking(&chain(Hook::Output), heard());
        let both = [
            Condition::Nfproto(Nfproto::Ipv4),
            Condition::Nfproto(Nfproto::Ipv6),
        ];
        let intent = intended(&both, &[Act::Label(heard())], None, &values(), &sets);
        assert_eq!(agree(&rule.program, &intent, &all, &sets), None);
        assert!(equivalent(&intent, &Policy::Skip, &all));
    }

    /// СЛЕД ПРОТИВ МОДЕЛИ МАШИНЫ (`footprint`): след — не мнение о правиле, а следствие его
    /// исполнения. По обоим словам-меткам (`mark`, `ct mark`): разряд вне `W` исполнение не меняет;
    /// разряд вне `R` не меняет ничего, кроме себя самого. На правилах, какими метки пишут и читают
    /// чужие инструменты: чтение разряда 30 (zapret), запись младшего байта поверх прочих, запись
    /// словом, переворот разряда xor поверх маски, перенос марки записи в метку пакета.
    #[test]
    fn the_footprint_is_what_the_kernel_does() {
        use super::super::footprint::{own, Word};
        let bits = [0u8, 1, 8, 30];
        let words: [(Word, fn(u8) -> Field); 2] =
            [(Word::Mark, Field::Mark), (Word::CtMark, Field::CtMark)];
        let packets = domain(
            &words
                .iter()
                .flat_map(|(_, field)| bits.iter().map(move |b| (field(*b), vec![0, 1])))
                .chain([(Field::Verdict, vec![CONTINUE])])
                .collect::<Vec<_>>(),
        );
        let mark = Expr::Meta {
            key: MetaKey::Mark,
            dreg: Reg::Slot(0),
        };
        let ct_mark = Expr::Ct {
            key: CtKey::Mark,
            dir: None,
            dreg: Reg::Slot(0),
        };
        let masked = |mask: u32, xor: u32| Expr::Bitwise {
            sreg: Reg::Slot(0),
            dreg: Reg::Slot(0),
            mask: mask.to_ne_bytes().to_vec(),
            xor: xor.to_ne_bytes().to_vec(),
        };
        let set = Expr::MetaSet {
            key: MetaKey::Mark,
            sreg: Reg::Slot(0),
        };
        let ct_set = Expr::CtSet {
            key: CtKey::Mark,
            sreg: Reg::Slot(0),
        };
        let constant = |value: u32| Expr::Load {
            dreg: Reg::Slot(0),
            data: value.to_ne_bytes().to_vec(),
        };
        let programs = [
            vec![
                mark.clone(),
                masked(0x4000_0000, 0),
                Expr::Cmp {
                    sreg: Reg::Slot(0),
                    op: CmpOp::Eq,
                    data: 0u32.to_ne_bytes().to_vec(),
                },
                Expr::Immediate(Verdict::Accept),
            ],
            vec![mark.clone(), masked(0xffff_ff00, 0x6e), set.clone()],
            vec![constant(0x6e), set.clone()],
            // `meta mark set mark xor 1`, `meta mark set mark and 0xff xor 1`.
            vec![mark.clone(), masked(u32::MAX, 1), set.clone()],
            // `meta mark xor 1 == 0 accept`: условие по перевёрнутому разряду его читает.
            vec![
                mark.clone(),
                masked(u32::MAX, 1),
                Expr::Cmp {
                    sreg: Reg::Slot(0),
                    op: CmpOp::Eq,
                    data: 0u32.to_ne_bytes().to_vec(),
                },
                Expr::Immediate(Verdict::Accept),
            ],
            vec![mark, masked(0xff, 1), set.clone()],
            // `ct mark set ct mark xor 1`, `ct mark set 5`.
            vec![ct_mark.clone(), masked(u32::MAX, 1), ct_set.clone()],
            vec![constant(5), ct_set],
            // `meta mark set ct mark`: марка записи читается, метка пакета пишется словом.
            vec![ct_mark, set],
        ];
        let flipped = |packet: &Packet, field: Field| -> Packet {
            packet
                .iter()
                .map(|(f, v)| match *f == field {
                    true => (*f, 1 - v),
                    false => (*f, *v),
                })
                .collect()
        };
        let without = |histories: &BTreeSet<History>, field: Field| -> BTreeSet<Packet> {
            histories
                .iter()
                .map(|h| {
                    current(h)
                        .into_iter()
                        .filter(|(f, _)| *f != field)
                        .collect()
                })
                .collect()
        };
        programs.iter().for_each(|program| {
            let footprint = own(program);
            packets.iter().for_each(|packet| {
                let after = executed(program, &Sets::new(), &vec![packet.clone()]);
                words.iter().for_each(|(word, field)| {
                    let touch = footprint.of(*word);
                    bits.iter()
                        .filter(|b| touch.write >> **b & 1 == 0)
                        .for_each(|b| {
                            assert!(
                                after
                                    .iter()
                                    .all(|h| value(&current(h), field(*b))
                                        == value(packet, field(*b))),
                                "{word:?}: разряд {b} вне W изменён: {program:?}"
                            );
                        });
                    bits.iter()
                        .filter(|b| touch.read >> **b & 1 == 0)
                        .for_each(|b| {
                            let other =
                                executed(program, &Sets::new(), &vec![flipped(packet, field(*b))]);
                            assert_eq!(
                                without(&after, field(*b)),
                                without(&other, field(*b)),
                                "{word:?}: разряд {b} вне R изменил исход: {program:?}"
                            );
                        });
                });
            });
        });
    }
}
