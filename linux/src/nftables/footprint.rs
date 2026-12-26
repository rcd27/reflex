//! СЛЕД ПРАВИЛА — какие разряды метки пакета, марки записи и карты меток правило читает и пишет.
//! Множества `R` и `W` невмешательства (`docs/vision/2026-12-26-packets-sets-policies.md`,
//! Утв. 5.2): правила с непересекающимися следами переставимы, и одно не меняет исхода другого.
//!
//! След считается потоком данных по регистрам и **консервативно**: где разбор не знает, что
//! выражение делает с регистром, считается, что оно читает всё, что в регистрах лежит от слов, и
//! затирает регистры. Отсюда ошибка возможна только в сторону лишнего («касается всего слова»),
//! никогда — в сторону недосчёта: недосчёт означал бы встать поверх чужого и не знать об этом.

use std::collections::BTreeMap;

use super::expr::{CtKey, Expr, MetaKey, Read, Reg, Side, Xt};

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
    /// След одного слова — так потребитель описывает занятость, которую он знает не из правил
    /// nf_tables (маска `fwmark` правила политики, разряды, отданные ему средой).
    pub fn touching(word: Word, touch: Touch) -> Footprint {
        Footprint::default().touched(word, touch)
    }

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
    /// Значение слова: разряды `kept` уцелели как были; разряды `mixed` от слова зависят, но собой
    /// уже не являются (xor перевернул, перестановка байтов увела); прочие маска обнулила.
    Derived { word: Word, kept: u128, mixed: u128 },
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
    regs.values()
        .fold(footprint, |f, (_, held)| consulted(f, held))
}

/// Значение пошло в условие или в чужое слово: прочитано всё, от чего оно зависит.
fn consulted(footprint: Footprint, held: &Held) -> Footprint {
    match held {
        Held::Derived { word, kept, mixed } => footprint.read(*word, kept | mixed),
        Held::Const(_) | Held::Unknown => footprint,
    }
}

/// Значение `held` записано в слово `word`. Из того же слова: переписаны разряды, которые не
/// уцелели собой (перевёрнутый xor — тоже: `x ^= 1` пишет разряд 0, а чтением его не считает и
/// закон — переворот входа меняет только его же). Из другого слова: переписано всё слово, источник
/// прочитан. Константа — для карты меток только её поднятые разряды (ядро меток не снимает), для
/// меток — всё слово; неизвестное — всё слово.
fn set(footprint: Footprint, word: Word, held: &Held) -> Footprint {
    match (word, held) {
        (
            _any,
            Held::Derived {
                word: from, kept, ..
            },
        ) if *from == word => footprint.wrote(word, word.all() & !kept),
        (Word::Labels, Held::Const(data)) => footprint.wrote(word, Word::Labels.bits(data)),
        (_any, Held::Derived { .. }) => consulted(footprint, held).wrote(word, word.all()),
        (_any, Held::Const(_) | Held::Unknown) => footprint.wrote(word, word.all()),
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
                mixed: 0,
            },
        ),
        None => (8, Held::Unknown),
    }
}

/// Выражения nf_tables, которых словарь не разбирает, но которые меток заведомо не касаются: ни
/// ключа метки, ни передачи пакета программе. Их след — только регистры. Прочие незнакомые могут
/// тронуть метку сами, мимо регистров (`queue` отдаёт пакет программе, а та ставит метки
/// вердиктом) — их след взят всеми словами. `immediate` с вердиктом очереди (`-j QUEUE` у
/// iptables-nft) разбор отдаёт как `queue`, а не как тихое `immediate`.
const QUIET: &[&str] = &[
    "payload",
    "lookup",
    "counter",
    "log",
    "byteorder",
    "range",
    "socket",
    "fib",
    "limit",
    "quota",
    "nat",
    "masq",
    "redir",
    "reject",
    "exthdr",
    "rt",
    "numgen",
    "hash",
    "notrack",
    "flow_offload",
    "synproxy",
    "osf",
    "xfrm",
    "last",
    "connlimit",
    "dup",
    "fwd",
    "tproxy",
    "dynset",
    "objref",
    // Ключ `meta`/`ct`, которого нет в словаре, — не метка: метки словарь знает. Незнакомые формы
    // `cmp`/`bitwise`/`immediate` действуют на регистры, а их судит поток данных.
    "meta",
    "ct",
    "cmp",
    "bitwise",
    "immediate",
];

/// Модули iptables, которые меток не касаются: условия по адресам, портам, состоянию, сокету;
/// действия NAT, отказа, журнала, правки заголовков.
const QUIET_XT: &[&str] = &[
    "addrtype",
    "comment",
    "conntrack",
    "state",
    "tcp",
    "udp",
    "icmp",
    "icmp6",
    "multiport",
    "iprange",
    "physdev",
    "policy",
    "set",
    "limit",
    "hashlimit",
    "length",
    "pkttype",
    "owner",
    "mac",
    "devgroup",
    "cgroup",
    "socket",
    "recent",
    "string",
    "ttl",
    "hl",
    "dscp",
    "tos",
    "ecn",
    "MASQUERADE",
    "SNAT",
    "DNAT",
    "REDIRECT",
    "NETMAP",
    "REJECT",
    "LOG",
    "NFLOG",
    "TCPMSS",
    "TCPOPTSTRIP",
    "CHECKSUM",
    "NOTRACK",
    "CT",
    "TRACE",
    "AUDIT",
    "CLASSIFY",
    "DSCP",
    "TOS",
    "TTL",
    "HL",
    "SET",
];

const WORDS: [Word; 3] = [Word::Mark, Word::CtMark, Word::Labels];

/// `xt_socket.h`: флаг ревизии 3 — восстановить метку пакета из метки сокета.
const XT_SOCKET_RESTORESKMARK: u8 = 1 << 2;

/// Касание слов целиком — чтением и записью.
fn everything(words: &[Word]) -> Footprint {
    words.iter().fold(Footprint::default(), |f, word| {
        f.read(*word, word.all()).wrote(*word, word.all())
    })
}

/// Маска из данных модуля `mark`/`MARK` новых ревизий: `{ __u32 mark, mask; … }` в порядке хоста.
fn xt_mask(info: &[u8]) -> Option<u128> {
    info.get(4..8)
        .and_then(|four| <[u8; 4]>::try_from(four).ok())
        .map(|four| u128::from(u32::from_ne_bytes(four)))
}

/// Слово `u32` данных модуля со сдвига `at`, в порядке хоста.
fn u32_at(info: &[u8], at: usize) -> Option<u32> {
    info.get(at..at + 4)
        .and_then(|four| <[u8; 4]>::try_from(four).ok())
        .map(u32::from_ne_bytes)
}

/// След `CONNMARK` ревизий 1 и 2 (`xt_connmark_tginfo1/2`: `ctmark, ctmask, nfmask`, затем у
/// ревизии 2 `shift_dir, shift_bits, mode`, у ревизии 1 — `mode`). Семантика —
/// `connmark_tg_shift` ядра:
/// - SET — `ct = (ct & ~ctmask) ^ ctmark`: пишет `ctmask | ctmark` марки записи; со сдвигом
///   сдвигается всё новое значение — прочитано и переписано всё слово;
/// - SAVE — `ct = (ct & ~ctmask) ^ ((mark & nfmask) ≪≫ shift)`: читает `nfmask` метки, пишет
///   `ctmask | сдвиг(nfmask)` марки;
/// - RESTORE — `mark = (mark & ~nfmask) ^ ((ct & ctmask) ≪≫ shift)`: читает `ctmask` марки, пишет
///   `nfmask | сдвиг(ctmask)` метки.
fn connmark(info: &[u8], rev: u32) -> Option<Footprint> {
    let (ctmark, ctmask, nfmask) = (u32_at(info, 0)?, u32_at(info, 4)?, u32_at(info, 8)?);
    let (dir, bits, mode) = match rev {
        1 => (0, 0, *info.get(12)?),
        2 => (*info.get(12)?, *info.get(13)?, *info.get(14)?),
        _other_revision => return None,
    };
    let shifted = |m: u32| match dir {
        0 => m.checked_shl(u32::from(bits)).unwrap_or(0),
        _right => m.checked_shr(u32::from(bits)).unwrap_or(0),
    };
    let none = Footprint::default();
    match (mode, bits) {
        (0, 0) => Some(none.wrote(Word::CtMark, u128::from(ctmask | ctmark))),
        // SET со сдвигом: сдвигается всё новое значение марки, уцелевшие разряды уезжают — всё
        // слово прочитано и переписано.
        (0, _shifted) => Some(everything(&[Word::CtMark])),
        (mode, _bits) => connmark_moved(none, mode, ctmask, nfmask, shifted),
    }
}

/// SAVE и RESTORE `CONNMARK` — перенос между меткой пакета и маркой записи.
fn connmark_moved(
    none: Footprint,
    mode: u8,
    ctmask: u32,
    nfmask: u32,
    shifted: impl Fn(u32) -> u32,
) -> Option<Footprint> {
    match mode {
        1 => Some(
            none.read(Word::Mark, u128::from(nfmask))
                .wrote(Word::CtMark, u128::from(ctmask | shifted(nfmask))),
        ),
        2 => Some(
            none.read(Word::CtMark, u128::from(ctmask))
                .wrote(Word::Mark, u128::from(nfmask | shifted(ctmask))),
        ),
        _unknown_mode => None,
    }
}

/// След модуля iptables — по имени и данным (`xt_mark.h`, `xt_connmark.h`, `xt_connlabel.h`).
/// Срез разбирается у `mark` ревизии 1 (`xt_mark_mtinfo1`) и `MARK` ревизии 2 (`xt_mark_tginfo2`):
/// ими пишут свои разряды tailscale и подобные. У прочих ревизий и прочих меточных модулей — всё
/// слово; у незнакомых имён — все слова.
fn implicit_xt(module: &Xt) -> Footprint {
    let whole = |word: Word| word.all();
    match (module.side, module.name.as_str(), module.rev) {
        (Side::Match, "mark", 1) => Footprint::default().read(
            Word::Mark,
            xt_mask(&module.info).unwrap_or(whole(Word::Mark)),
        ),
        (Side::Match, "mark", _older) => Footprint::default().read(Word::Mark, whole(Word::Mark)),
        // `mark = (mark & ~mask) ^ value` (`mark_tg`): переписаны разряды маски и разряды значения
        // вне неё — `--set-xmark 0x100/0x1` меняет и разряд 8.
        (Side::Target, "MARK", 2) => Footprint::default().wrote(
            Word::Mark,
            u32_at(&module.info, 0)
                .zip(xt_mask(&module.info))
                .map_or(whole(Word::Mark), |(value, mask)| u128::from(value) | mask),
        ),
        (Side::Target, "MARK", _older) => Footprint::default().wrote(Word::Mark, whole(Word::Mark)),
        (Side::Match, "connmark", 1) => Footprint::default().read(
            Word::CtMark,
            xt_mask(&module.info).unwrap_or(whole(Word::CtMark)),
        ),
        (Side::Match, "connmark", _older) => {
            Footprint::default().read(Word::CtMark, whole(Word::CtMark))
        }
        (Side::Match, "connlabel", _rev) => everything(&[Word::Labels]),
        (Side::Target, "CONNMARK", rev) => {
            connmark(&module.info, rev).unwrap_or_else(|| everything(&[Word::Mark, Word::CtMark]))
        }
        // Вердикт очереди несёт и метки записи (`CTA_LABELS` в `NFQA_CT`).
        (Side::Target, "NFQUEUE", _rev) => everything(&WORDS),
        // `socket --restore-skmark` (ревизия 3, флаг `XT_SOCKET_RESTORESKMARK`) — условие, которое
        // пишет метку пакета меткой сокета: так схемы TPROXY возвращают метку ответам.
        (Side::Match, "socket", rev) if rev >= 3 => {
            match module
                .info
                .first()
                .is_some_and(|flags| flags & XT_SOCKET_RESTORESKMARK == 0)
            {
                true => Footprint::default(),
                false => Footprint::default().wrote(Word::Mark, whole(Word::Mark)),
            }
        }
        // `SET` ревизии 3 умеет `--map-mark` — метку пакета из ipset; разбирать флаги не берёмся.
        (Side::Target, "SET", rev) if rev >= 3 => {
            Footprint::default().wrote(Word::Mark, whole(Word::Mark))
        }
        (Side::Target, "TPROXY", _rev) => Footprint::default().wrote(Word::Mark, whole(Word::Mark)),
        (_side, name, _rev) if QUIET_XT.contains(&name) => Footprint::default(),
        (_side, _unknown, _rev) => everything(&WORDS),
    }
}

/// Один шаг потока данных.
fn stepped((footprint, regs): (Footprint, Regs), read: &Read) -> (Footprint, Regs) {
    match read {
        Read::Xt(module) => (footprint.and(&implicit_xt(module)), regs),
        Read::Unknown(name) => {
            let implicit = match (name.as_str(), QUIET.contains(&name.as_str())) {
                ("queue", _quiet) => everything(&WORDS),
                (_name, true) => Footprint::default(),
                (_name, false) => everything(&WORDS),
            };
            (read_all(footprint, &regs).and(&implicit), Regs::new())
        }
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
                    // `(x & mask) ^ xor`: разряд под маской и xor перевернулся — от слова он
                    // зависит, но собой больше не является.
                    Held::Derived { word, kept, mixed } => {
                        let (masked, flipped) = (word.bits(mask), word.bits(xor));
                        Held::Derived {
                            word,
                            kept: kept & masked & !flipped,
                            mixed: (mixed & masked) | (kept & masked & flipped),
                        }
                    }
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
            } => (consulted(footprint, &got(&regs, *sreg, data.len())), regs),
            // Перестановка байтов уводит разряды на чужие места: ни один собой не остаётся, все
            // от слова зависят.
            Expr::Hton { reg, len } => {
                let held = match got(&regs, *reg, *len as usize) {
                    Held::Derived { word, kept, mixed } => Held::Derived {
                        word,
                        kept: 0,
                        mixed: kept | mixed,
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
                Some(word) => (set(footprint, word, &got(&regs, *sreg, 4)), regs),
                None => (footprint, regs),
            },
            Expr::CtSet { key, sreg } => match word_of_ct(*key) {
                Some(word) => {
                    let len = match word {
                        Word::Labels => 16,
                        Word::Mark | Word::CtMark => 4,
                    };
                    (set(footprint, word, &got(&regs, *sreg, len)), regs)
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
