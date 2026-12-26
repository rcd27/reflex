//! ЭТАЛОН NetKAT (Anderson, Foster, Guha, Jeannin, Kozen, Schlesinger, Walker — POPL 2014) — для
//! законов конформанса nft-модели (nevod#396). Не верификатор: семантика на конечном домене, по
//! определению статьи — политика есть функция из истории пакета в множество историй.
//!
//! Откуда аксиомы, что из них следует для reflex и где модель кончается —
//! `docs/vision/2026-12-26-packets-sets-policies.md` (§1–§4; литература там же).
//!
//! Пакет — запись полей; поле, не названное пакетом, равно нулю (запись тотальна, как у статьи).
//! Политики — тест `f=v`, отрицание теста, запись `f←v`, `;`, `+`, `*`, `dup`. Эталон годен, только
//! если на нём самом держатся аксиомы статьи: их законы — ниже, и каждый убивает свой мутант.

use std::collections::{BTreeMap, BTreeSet};

/// Поле пакета — то, что читает или пишет правило nf_tables. Бит метки — отдельное поле: запись в
/// бит обязана коммутировать с записью в соседний (аксиома PA-MOD-MOD-COMM), а запись словом —
/// нет; потому слово метки здесь не поле, а его срезы.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Field {
    Nfproto,
    L4proto,
    Saddr,
    Daddr,
    Sport,
    Dport,
    /// Направление пакета в записи conntrack.
    Direction,
    /// Счётчик записи: `bytes` — байты, иначе пакеты; `reply` — ответное направление.
    Counter {
        bytes: bool,
        reply: bool,
    },
    /// Id cgroup сокета на уровне.
    Cgroup(u32),
    /// Бит метки записи conntrack.
    Label(u8),
    /// Бит метки пакета.
    Mark(u8),
    /// Бит марки записи conntrack (`ct mark`).
    CtMark(u8),
    /// Вердикт правила — псевдополе, как у перевода цепочек в NetKAT: правило с вердиктом есть
    /// «если — то — иначе», а не `+`, и следующее правило судит пакет, только пока вердикта нет.
    Verdict,
}

/// Значения псевдополя [`Field::Verdict`]: ноль — вердикта нет, пакет идёт дальше по цепочке.
pub(crate) const CONTINUE: u64 = 0;
pub(crate) const ACCEPT: u64 = 1;
pub(crate) const DROP: u64 = 2;
pub(crate) const RETURN: u64 = 3;

pub(crate) type Packet = BTreeMap<Field, u64>;

/// История: последний — текущий пакет, прежние — оставленные `dup`.
pub(crate) type History = Vec<Packet>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Policy {
    Drop,
    Skip,
    Test(Field, u64),
    /// Отрицание — только теста (у статьи `¬` определено на булевой подалгебре).
    Not(Box<Policy>),
    Mod(Field, u64),
    Seq(Box<Policy>, Box<Policy>),
    Union(Box<Policy>, Box<Policy>),
    Star(Box<Policy>),
    Dup,
}

pub(crate) fn seq(p: Policy, q: Policy) -> Policy {
    Policy::Seq(Box::new(p), Box::new(q))
}

pub(crate) fn union(p: Policy, q: Policy) -> Policy {
    Policy::Union(Box::new(p), Box::new(q))
}

pub(crate) fn star(p: Policy) -> Policy {
    Policy::Star(Box::new(p))
}

pub(crate) fn not(p: Policy) -> Policy {
    Policy::Not(Box::new(p))
}

pub(crate) fn value(packet: &Packet, field: Field) -> u64 {
    packet.get(&field).copied().unwrap_or(0)
}

fn current(history: &History) -> Packet {
    history.last().cloned().unwrap_or_default()
}

fn replaced(history: &History, packet: Packet) -> History {
    history
        .iter()
        .take(history.len().saturating_sub(1))
        .cloned()
        .chain(std::iter::once(packet))
        .collect()
}

/// Семантика `[[p]] h`. `*` — наименьшая неподвижная точка: на конечном домене объединение степеней
/// перестаёт расти, и это объединение — ответ (`dup` под звездой рос бы без конца — такие политики
/// эталон не судит, и законы их не строят).
pub(crate) fn run(policy: &Policy, history: &History) -> BTreeSet<History> {
    let one = || BTreeSet::from([history.clone()]);
    match policy {
        Policy::Drop => BTreeSet::new(),
        Policy::Skip => one(),
        Policy::Test(field, v) => match value(&current(history), *field) == *v {
            true => one(),
            false => BTreeSet::new(),
        },
        Policy::Not(test) => match run(test, history).is_empty() {
            true => one(),
            false => BTreeSet::new(),
        },
        Policy::Mod(field, v) => {
            let packet = current(history)
                .into_iter()
                .filter(|(f, _)| f != field)
                .chain(std::iter::once((*field, *v)))
                .collect();
            BTreeSet::from([replaced(history, packet)])
        }
        Policy::Seq(p, q) => run(p, history).iter().flat_map(|h| run(q, h)).collect(),
        Policy::Union(p, q) => run(p, history).into_iter().chain(run(q, history)).collect(),
        Policy::Star(p) => std::iter::successors(Some(one()), |reached: &BTreeSet<History>| {
            let grown: BTreeSet<History> = reached
                .iter()
                .flat_map(|h| run(p, h))
                .chain(reached.iter().cloned())
                .collect();
            (grown.len() > reached.len()).then_some(grown)
        })
        .last()
        .unwrap_or_default(),
        Policy::Dup => {
            let packet = current(history);
            BTreeSet::from([history
                .iter()
                .cloned()
                .chain(std::iter::once(packet))
                .collect()])
        }
    }
}

/// Эквивалентность на конечном домене: одинаковы на каждом пакете домена, начатом историей из
/// него одного.
pub(crate) fn equivalent(p: &Policy, q: &Policy, domain: &[Packet]) -> bool {
    domain.iter().all(|packet| {
        let start = vec![packet.clone()];
        run(p, &start) == run(q, &start)
    })
}

/// Все пакеты над полями — у каждого поля свои значения.
pub(crate) fn domain(fields: &[(Field, Vec<u64>)]) -> Vec<Packet> {
    fields
        .iter()
        .fold(vec![Packet::new()], |packets, (field, values)| {
            packets
                .iter()
                .flat_map(|packet| {
                    values.iter().map(move |v| {
                        packet
                            .iter()
                            .map(|(f, x)| (*f, *x))
                            .chain(std::iter::once((*field, *v)))
                            .collect()
                    })
                })
                .collect()
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const F: Field = Field::Mark(0);
    const G: Field = Field::Mark(1);
    const VALUES: [u64; 3] = [0, 1, 2];

    fn packets() -> Vec<Packet> {
        domain(&[(F, VALUES.to_vec()), (G, VALUES.to_vec())])
    }

    fn test(field: Field, v: u64) -> Policy {
        Policy::Test(field, v)
    }

    fn set(field: Field, v: u64) -> Policy {
        Policy::Mod(field, v)
    }

    /// Пары значений домена.
    fn pairs() -> impl Iterator<Item = (u64, u64)> {
        VALUES
            .iter()
            .flat_map(|n| VALUES.iter().map(move |m| (*n, *m)))
    }

    /// АКСИОМЫ ПАКЕТОВ (рис. 2 статьи), на всех значениях домена.
    #[test]
    fn the_packet_axioms_hold() {
        let all = packets();
        pairs().for_each(|(n, m)| {
            assert!(
                equivalent(&seq(set(F, n), test(F, n)), &set(F, n), &all),
                "PA-MOD-FILTER {n}"
            );
            assert!(
                equivalent(&seq(test(F, n), set(F, n)), &test(F, n), &all),
                "PA-FILTER-MOD {n}"
            );
            assert!(
                equivalent(&seq(set(F, n), set(F, m)), &set(F, m), &all),
                "PA-MOD-MOD {n} {m}"
            );
            assert!(
                equivalent(&seq(set(F, n), set(G, m)), &seq(set(G, m), set(F, n)), &all),
                "PA-MOD-MOD-COMM {n} {m}"
            );
            assert!(
                equivalent(
                    &seq(set(F, n), test(G, m)),
                    &seq(test(G, m), set(F, n)),
                    &all
                ),
                "PA-MOD-FILTER-COMM {n} {m}"
            );
            assert!(
                n == m || equivalent(&seq(test(F, n), test(F, m)), &Policy::Drop, &all),
                "PA-CONTRA {n} {m}"
            );
        });
        let every = VALUES
            .iter()
            .map(|v| test(F, *v))
            .reduce(union)
            .unwrap_or(Policy::Drop);
        assert!(equivalent(&every, &Policy::Skip, &all), "PA-MATCH-ALL");
        assert!(
            !equivalent(
                &seq(set(F, 1), Policy::Dup),
                &seq(Policy::Dup, set(F, 1)),
                &all
            ),
            "`dup` не коммутирует с записью: история видит порядок"
        );
        assert!(
            equivalent(
                &seq(test(F, 1), Policy::Dup),
                &seq(Policy::Dup, test(F, 1)),
                &all
            ),
            "PA-DUP-FILTER-COMM"
        );
    }

    /// АКСИОМЫ KA и булевой алгебры — на наборе политик из тестов, записей и их сумм.
    #[test]
    fn the_kleene_and_boolean_axioms_hold() {
        let all = packets();
        let samples = [
            Policy::Drop,
            Policy::Skip,
            test(F, 1),
            set(G, 2),
            union(test(F, 0), set(F, 1)),
            seq(test(G, 1), set(F, 2)),
        ];
        let samples = &samples;
        let triples = samples.iter().flat_map(|p| {
            samples
                .iter()
                .flat_map(move |q| samples.iter().map(move |r| (p, q, r)))
        });
        triples.for_each(|(p, q, r)| {
            let (p, q, r) = (p.clone(), q.clone(), r.clone());
            assert!(equivalent(
                &union(p.clone(), union(q.clone(), r.clone())),
                &union(union(p.clone(), q.clone()), r.clone()),
                &all
            ));
            assert!(equivalent(
                &seq(p.clone(), seq(q.clone(), r.clone())),
                &seq(seq(p.clone(), q.clone()), r.clone()),
                &all
            ));
            assert!(equivalent(
                &seq(p.clone(), union(q.clone(), r.clone())),
                &union(seq(p.clone(), q.clone()), seq(p.clone(), r.clone())),
                &all
            ));
            assert!(equivalent(
                &seq(union(p.clone(), q.clone()), r.clone()),
                &union(seq(p.clone(), r.clone()), seq(q.clone(), r.clone())),
                &all
            ));
        });
        samples.iter().for_each(|p| {
            let p = p.clone();
            assert!(
                equivalent(&union(p.clone(), p.clone()), &p, &all),
                "идемпотентность +"
            );
            assert!(
                equivalent(&union(p.clone(), Policy::Drop), &p, &all),
                "0 — нейтраль +"
            );
            assert!(
                equivalent(&seq(Policy::Skip, p.clone()), &p, &all),
                "1 — нейтраль ;"
            );
            assert!(
                equivalent(&seq(Policy::Drop, p.clone()), &Policy::Drop, &all),
                "0 — ноль ;"
            );
            assert!(
                equivalent(
                    &union(Policy::Skip, seq(p.clone(), star(p.clone()))),
                    &star(p.clone()),
                    &all
                ),
                "развёртка звезды"
            );
        });
        [test(F, 1), test(G, 0)].iter().for_each(|a| {
            assert!(
                equivalent(&union(a.clone(), not(a.clone())), &Policy::Skip, &all),
                "a + ¬a"
            );
            assert!(
                equivalent(&seq(a.clone(), not(a.clone())), &Policy::Drop, &all),
                "a ; ¬a"
            );
            assert!(equivalent(&seq(a.clone(), a.clone()), a, &all), "a ; a");
        });
    }

    /// Звезда достигает всего, что достижимо, и не больше: счётчик в одном бите 0 → 1 → 2.
    #[test]
    fn the_star_is_the_least_fixpoint() {
        let step = union(seq(test(F, 0), set(F, 1)), seq(test(F, 1), set(F, 2)));
        let reached = run(&star(step), &vec![Packet::from([(F, 0)])]);
        let values: BTreeSet<u64> = reached.iter().map(|h| value(&current(h), F)).collect();
        assert_eq!(values, BTreeSet::from([0, 1, 2]));
    }
}
