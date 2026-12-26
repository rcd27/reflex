//! СЛЕД ПРАВИЛА — какие разряды метки пакета, марки записи и карты меток правило читает и пишет.
//! Множества `R` и `W` невмешательства (`docs/vision/2026-12-26-packets-sets-policies.md`,
//! Утв. 5.2): правила с непересекающимися следами переставимы, и одно не меняет исхода другого.
//!
//! След считается потоком данных по регистрам и **консервативно**: где разбор не знает, что
//! выражение делает с регистром, считается, что оно читает всё, что в регистрах лежит от слов, и
//! затирает регистры. Отсюда ошибка возможна только в сторону лишнего («касается всего слова»),
//! никогда — в сторону недосчёта: недосчёт означал бы встать поверх чужого и не знать об этом.

use std::collections::BTreeMap;

use super::expr::{CtKey, Expr, MetaKey, Read, Reg};

/// Слово, разряды которого делят между собой программы машины.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Word {
    /// Метка пакета `skb->mark`, 32 разряда.
    Mark,
    /// Марка записи conntrack `ct mark`, 32 разряда.
    CtMark,
    /// Карта меток записи `ct label`, 128 разрядов.
    Labels,
}

impl Word {
    /// Все разряды слова.
    pub fn all(self) -> u128 {
        match self {
            Word::Mark | Word::CtMark => u128::from(u32::MAX),
            Word::Labels => u128::MAX,
        }
    }

    /// Разряды из байтов регистра — как слово лежит в ядре: метки — `u32` в порядке хоста, карта
    /// меток — два `unsigned long` (64 бита) в порядке хоста, разряд `N` в слове `N/64`.
    fn bits(self, bytes: &[u8]) -> u128 {
        let word = |at: usize| {
            bytes
                .get(at..at + 8)
                .and_then(|eight| <[u8; 8]>::try_from(eight).ok())
                .map_or(0, u64::from_ne_bytes)
        };
        match self {
            Word::Mark | Word::CtMark => bytes
                .get(..4)
                .and_then(|four| <[u8; 4]>::try_from(four).ok())
                .map_or(0, |four| u128::from(u32::from_ne_bytes(four))),
            Word::Labels => u128::from(word(0)) | u128::from(word(8)) << 64,
        }
    }
}

/// Чтение и запись одного слова — разрядами.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Touch {
    pub read: u128,
    pub write: u128,
}

/// След правила или набора правил: по слову — какие разряды читаются и пишутся.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Footprint(BTreeMap<Word, Touch>);

impl Footprint {
    pub fn of(&self, word: Word) -> Touch {
        self.0.get(&word).copied().unwrap_or_default()
    }

    fn touched(self, word: Word, touch: Touch) -> Footprint {
        let was = self.of(word);
        let merged = Touch {
            read: was.read | touch.read,
            write: was.write | touch.write,
        };
        Footprint(
            self.0
                .into_iter()
                .filter(|(w, _)| *w != word)
                .chain(std::iter::once((word, merged)))
                .collect(),
        )
    }

    fn read(self, word: Word, bits: u128) -> Footprint {
        self.touched(
            word,
            Touch {
                read: bits,
                write: 0,
            },
        )
    }

    fn wrote(self, word: Word, bits: u128) -> Footprint {
        self.touched(
            word,
            Touch {
                read: 0,
                write: bits,
            },
        )
    }

    /// След двух — объединение.
    pub fn and(self, other: &Footprint) -> Footprint {
        other.0.iter().fold(self, |footprint, (word, touch)| {
            footprint.touched(*word, *touch)
        })
    }

    /// Утв. 5.2: записи одного не задевают ни чтений, ни записей другого, и наоборот, — по каждому
    /// слову.
    pub fn commutes_with(&self, other: &Footprint) -> bool {
        [Word::Mark, Word::CtMark, Word::Labels].iter().all(|word| {
            let (a, b) = (self.of(*word), other.of(*word));
            a.write & (b.read | b.write) == 0 && b.write & a.read == 0
        })
    }
}

/// Что лежит в регистре.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Held {
    /// Данные правила.
    Const(Vec<u8>),
    /// Значение слова, в котором уцелели разряды `kept` (прочие маска обнулила либо xor заменил).
    Derived { word: Word, kept: u128 },
    /// Неизвестно что: не из слова — либо разбор не знает.
    Unknown,
}

/// Регистры: начало ячейки в байтах — длина и содержимое.
type Regs = BTreeMap<usize, (usize, Held)>;

fn at(reg: Reg) -> usize {
    match reg {
        Reg::Verdict => usize::MAX,
        Reg::Slot(k) => usize::from(k) * 4,
    }
}

/// Записать в регистр: всё, что перекрывало эти байты, прежним больше не лежит.
fn put(regs: Regs, reg: Reg, len: usize, held: Held) -> Regs {
    let start = at(reg);
    regs.into_iter()
        .filter(|(s, (l, _))| *s + *l <= start || start + len <= *s)
        .chain(std::iter::once((start, (len, held))))
        .collect()
}

/// Что лежит там, откуда читают `len` байт: ячейка, перекрывающая их; несколько — первая.
fn got(regs: &Regs, reg: Reg, len: usize) -> Held {
    let start = at(reg);
    regs.iter()
        .find(|(s, (l, _))| **s < start + len.max(1) && start < **s + *l)
        .map_or(Held::Unknown, |(_, (_, held))| held.clone())
}

/// Всё, что лежит в регистрах от слов, — прочитано: так судится выражение, которого разбор не знает.
fn read_all(footprint: Footprint, regs: &Regs) -> Footprint {
    regs.values().fold(footprint, |f, (_, held)| match held {
        Held::Derived { word, kept } => f.read(*word, *kept),
        Held::Const(_) | Held::Unknown => f,
    })
}

/// Записано значение `held` в слово `word`: из того же слова — переписаны разряды, которые не
/// уцелели; константа — для карты меток только её поднятые разряды (ядро меток не снимает), для
/// меток — всё слово; неизвестное — всё слово.
fn written(word: Word, held: &Held) -> u128 {
    match (word, held) {
        (_any, Held::Derived { word: from, kept }) if *from == word => word.all() & !kept,
        (Word::Labels, Held::Const(data)) => Word::Labels.bits(data),
        (_any, Held::Derived { .. } | Held::Const(_) | Held::Unknown) => word.all(),
    }
}

fn word_of_meta(key: MetaKey) -> Option<Word> {
    match key {
        MetaKey::Mark => Some(Word::Mark),
        MetaKey::Nfproto | MetaKey::L4proto => None,
    }
}

fn word_of_ct(key: CtKey) -> Option<Word> {
    match key {
        CtKey::Mark => Some(Word::CtMark),
        CtKey::Labels => Some(Word::Labels),
        CtKey::Direction | CtKey::Packets | CtKey::Bytes => None,
    }
}

fn loaded(word: Option<Word>) -> (usize, Held) {
    match word {
        Some(word) => (
            match word {
                Word::Labels => 16,
                Word::Mark | Word::CtMark => 4,
            },
            Held::Derived {
                word,
                kept: word.all(),
            },
        ),
        None => (8, Held::Unknown),
    }
}

/// Один шаг потока данных.
fn stepped((footprint, regs): (Footprint, Regs), read: &Read) -> (Footprint, Regs) {
    match read {
        Read::Unknown(_) => (read_all(footprint, &regs), Regs::new()),
        Read::Known(expr) => match expr {
            Expr::Meta { key, dreg } => {
                let (len, held) = loaded(word_of_meta(*key));
                (footprint, put(regs, *dreg, len, held))
            }
            Expr::Ct { key, dreg, .. } => {
                let (len, held) = loaded(word_of_ct(*key));
                (footprint, put(regs, *dreg, len, held))
            }
            Expr::Load { dreg, data } => {
                let len = data.len();
                (footprint, put(regs, *dreg, len, Held::Const(data.clone())))
            }
            Expr::Bitwise {
                sreg,
                dreg,
                mask,
                xor,
            } => {
                let result = match got(&regs, *sreg, mask.len()) {
                    Held::Derived { word, kept } => Held::Derived {
                        word,
                        kept: kept & word.bits(mask),
                    },
                    Held::Const(c) => Held::Const(
                        c.iter()
                            .zip(mask)
                            .zip(xor)
                            .map(|((c, m), x)| (c & m) ^ x)
                            .collect(),
                    ),
                    Held::Unknown => Held::Unknown,
                };
                (footprint, put(regs, *dreg, mask.len(), result))
            }
            Expr::Cmp { sreg, data, .. }
            | Expr::Range {
                sreg, from: data, ..
            } => {
                let footprint = match got(&regs, *sreg, data.len()) {
                    Held::Derived { word, kept } => footprint.read(word, kept),
                    Held::Const(_) | Held::Unknown => footprint,
                };
                (footprint, regs)
            }
            // Перестановка байтов уводит разряды на чужие места: прочитанным считается всё слово.
            Expr::Hton { reg, len } => {
                let held = match got(&regs, *reg, *len as usize) {
                    Held::Derived { word, .. } => Held::Derived {
                        word,
                        kept: word.all(),
                    },
                    Held::Const(_) | Held::Unknown => Held::Unknown,
                };
                (footprint, put(regs, *reg, *len as usize, held))
            }
            // Ключ поиска собирается из нескольких регистров подряд: читаются все.
            Expr::Lookup { .. } => (read_all(footprint, &regs), regs),
            Expr::Payload { dreg, len, .. } => {
                (footprint, put(regs, *dreg, *len as usize, Held::Unknown))
            }
            Expr::Cgroup { dreg, .. } => (footprint, put(regs, *dreg, 8, Held::Unknown)),
            Expr::MetaSet { key, sreg } => match word_of_meta(*key) {
                Some(word) => {
                    let bits = written(word, &got(&regs, *sreg, 4));
                    (footprint.wrote(word, bits), regs)
                }
                None => (footprint, regs),
            },
            Expr::CtSet { key, sreg } => match word_of_ct(*key) {
                Some(word) => {
                    let len = match word {
                        Word::Labels => 16,
                        Word::Mark | Word::CtMark => 4,
                    };
                    let bits = written(word, &got(&regs, *sreg, len));
                    (footprint.wrote(word, bits), regs)
                }
                None => (footprint, regs),
            },
            Expr::Log { .. } | Expr::Immediate(_) => (footprint, regs),
        },
    }
}

/// След одного правила. Регистры у каждого правила свои: ядро их не переносит между правилами.
pub(crate) fn footprint(program: &[Read]) -> Footprint {
    program
        .iter()
        .fold((Footprint::default(), Regs::new()), stepped)
        .0
}

/// След своего правила — той же мерой, что чужого.
pub(crate) fn own(program: &[Expr]) -> Footprint {
    footprint(&program.iter().cloned().map(Read::Known).collect::<Vec<_>>())
}
