//! Чтение правил nf_tables — всех таблиц машины, своих и чужих, — дампом `NFT_MSG_GETRULE` по
//! netlink, без процесса `nft`. Разбор чистый: порция ответа → правила со следом
//! ([`super::footprint`]). Сокет — в [`super::socket::ruleset`].
//!
//! Чужое правило нужно не целиком, а следом: что оно читает и пишет в метках. Выражения, которых
//! словарь не знает, не теряются — их имена правило несёт, чтобы отказ «занято» мог их назвать.

use super::expr::{decoded, Read, Side};
use super::footprint::{footprint, Footprint};
use crate::netlink::{attrs, be32_at, portion_of, Portion, HDR};

const NFNL_SUBSYS_NFTABLES: u16 = 10;
const NFT_MSG_NEWRULE: u16 = 6;
const NFT_MSG_GETRULE: u16 = 7;
const NFTA_RULE_TABLE: u16 = 1;
const NFTA_RULE_CHAIN: u16 = 2;
const NFTA_RULE_HANDLE: u16 = 3;
const NFTA_RULE_EXPRESSIONS: u16 = 4;
const NFTA_LIST_ELEM: u16 = 1;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_DUMP: u16 = 0x300;
/// `NFPROTO_UNSPEC`: правила всех семейств.
const ALL_FAMILIES: u8 = 0;
const NFGEN: usize = 4;

/// Правило машины, как его держит ядро: где оно и что оно делает с метками.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    /// Семейство таблицы (`NFPROTO_*`: inet 1, ip 2, ip6 10, …).
    pub family: u8,
    pub table: String,
    pub chain: String,
    pub handle: u64,
    pub footprint: Footprint,
    /// Группы журнала ядра, в которые правило копирует пакеты (`log group` и `NFLOG`).
    pub groups: Vec<u16>,
    /// Выражения, которых словарь не понимает, — именами: их след взят с запасом («всё слово»).
    pub unknown: Vec<String>,
}

/// Группы журнала правила: `log group N` и модуль `NFLOG` (`xt_nflog_info`: `len` u32, затем
/// `group` u16 в порядке хоста).
fn groups(program: &[Read]) -> Vec<u16> {
    program
        .iter()
        .filter_map(|read| match read {
            Read::Known(super::expr::Expr::Log { group, .. }) => *group,
            Read::Xt(module) if module.side == Side::Target && module.name == "NFLOG" => module
                .info
                .get(4..6)
                .and_then(|two| <[u8; 2]>::try_from(two).ok())
                .map(u16::from_ne_bytes),
            Read::Known(_) | Read::Xt(_) | Read::Unknown(_) => None,
        })
        .collect()
}

/// Просьба о дампе правил всех таблиц и семейств.
pub(crate) fn request(seq: u32) -> Vec<u8> {
    let kind = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_GETRULE;
    let len = (HDR + NFGEN) as u32;
    len.to_ne_bytes()
        .into_iter()
        .chain(kind.to_ne_bytes())
        .chain((NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes())
        .chain(seq.to_ne_bytes())
        .chain(0u32.to_ne_bytes())
        .chain([ALL_FAMILIES, 0, 0, 0])
        .collect()
}

fn text(value: &[u8]) -> String {
    String::from_utf8_lossy(value.split(|b| *b == 0).next().unwrap_or(&[])).into_owned()
}

/// Тело одного `NFT_MSG_NEWRULE` дампа (после заголовка netlink) — в правило. Без таблицы или
/// цепочки правило не строится: назвать занявшего было бы нечем.
pub(crate) fn rule_of(body: &[u8]) -> Option<Seen> {
    let family = *body.first()?;
    let parts: Vec<(u16, &[u8])> = attrs(body.get(NFGEN..)?).collect();
    let find = |kind: u16| parts.iter().find(|(k, _)| *k == kind).map(|(_, v)| *v);
    let program: Vec<Read> = find(NFTA_RULE_EXPRESSIONS)
        .map(|list| {
            attrs(list)
                .filter(|(k, _)| *k == NFTA_LIST_ELEM)
                .map(|(_, element)| decoded(element))
                .collect()
        })
        .unwrap_or_default();
    let handle = find(NFTA_RULE_HANDLE)
        .and_then(|v| {
            be32_at(v, 0)
                .zip(be32_at(v, 4))
                .map(|(hi, lo)| u64::from(hi) << 32 | u64::from(lo))
        })
        .unwrap_or(0);
    Some(Seen {
        family,
        table: find(NFTA_RULE_TABLE).map(text)?,
        chain: find(NFTA_RULE_CHAIN).map(text)?,
        handle,
        footprint: footprint(&program),
        groups: groups(&program),
        unknown: program
            .iter()
            .filter_map(|read| match read {
                Read::Unknown(name) => Some(name.clone()),
                Read::Xt(module) => Some(format!(
                    "{}:{}",
                    match module.side {
                        Side::Match => "match",
                        Side::Target => "target",
                    },
                    module.name
                )),
                Read::Known(_) => None,
            })
            .collect(),
    })
}

/// Порция ответа на дамп — правилами.
pub(crate) fn portion(buffer: &[u8]) -> Portion<Seen> {
    portion_of(buffer, |kind, body| match kind & 0xff {
        NFT_MSG_NEWRULE => rule_of(body),
        _other_message => None,
    })
}

#[cfg(test)]
mod tests {
    use super::super::expr::{CmpOp, CtKey, Expr, MetaKey, Reg};
    use super::super::footprint::{own, Word};
    use super::super::model::{Chain, Condition, Family, Hook, Label, Log, Nfproto, Rule};
    use super::*;
    use crate::netlink::{nested, tlv};

    fn chain() -> Chain {
        Chain {
            family: Family::Inet,
            table: "observe".into(),
            name: "heads".into(),
            hook: Hook::Output,
            priority: -150,
        }
    }

    fn label(bit: u8) -> Label {
        Label::new(bit).unwrap_or_else(|| unreachable!("{bit} < 128"))
    }

    fn built(rule: Result<Rule, super::super::model::Unbuilt>) -> Rule {
        rule.unwrap_or_else(|why| unreachable!("правило строится: {why:?}"))
    }

    /// Сообщение дампа с правилом `program` — каким его шлёт ядро.
    fn dumped(program: &[Expr]) -> Vec<u8> {
        let body: Vec<u8> = [1u8, 0, 0, 0]
            .into_iter()
            .chain(tlv(NFTA_RULE_TABLE, b"t\0"))
            .chain(tlv(NFTA_RULE_CHAIN, b"c\0"))
            .chain(tlv(NFTA_RULE_HANDLE, &7u64.to_be_bytes()))
            .chain(nested(
                NFTA_RULE_EXPRESSIONS,
                &program.iter().flat_map(Expr::encoded).collect::<Vec<u8>>(),
            ))
            .collect();
        let len = (HDR + body.len()) as u32;
        len.to_ne_bytes()
            .into_iter()
            .chain(((NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWRULE).to_ne_bytes())
            .chain(0u16.to_ne_bytes())
            .chain(1u32.to_ne_bytes())
            .chain(0u32.to_ne_bytes())
            .chain(body)
            .collect()
    }

    fn seen(program: &[Expr]) -> Seen {
        match portion(&dumped(program)) {
            Portion::More(rules) | Portion::Done(rules) => rules
                .into_iter()
                .next()
                .unwrap_or_else(|| unreachable!("правило в дампе")),
            Portion::Failed(code) => unreachable!("отказ {code}"),
        }
    }

    /// ЗАКОН ОБРАТИМОСТИ: всякое выражение словаря, закодированное, читается обратно — тем же
    /// выражением, если разбор его понимает, и своим именем, если нет; правило — со своей таблицей,
    /// цепочкой и номером.
    #[test]
    fn what_we_build_reads_back() {
        let heads = built(Rule::new(
            &chain(),
            vec![
                Condition::Nfproto(Nfproto::Ipv4),
                Condition::Counted {
                    counter: super::super::model::Counter::Bytes,
                    dir: super::super::expr::CtDir::Original,
                    range: 1..=214_272,
                },
                Condition::Unlabeled(label(100)),
            ],
            Some(Log {
                group: 110,
                prefix: None,
            }),
            None,
        ));
        let marking = built(Rule::labelling(
            &chain(),
            vec![],
            label(101),
            Some(super::super::expr::Verdict::Return),
        ));
        [heads, marking, Rule::waking(&chain(), label(100))]
            .iter()
            .for_each(|rule| {
                rule.program.iter().for_each(|expr| {
                    let element: Vec<u8> = attrs(&expr.encoded())
                        .next()
                        .map(|(_, body)| body.to_vec())
                        .unwrap_or_default();
                    let read = decoded(&element);
                    let understood = matches!(&read, Read::Known(e) if e == expr);
                    let named = matches!(&read, Read::Unknown(n) if n == expr.name());
                    assert!(understood || named, "{expr:?} → {read:?}");
                });
                let seen = seen(&rule.program);
                assert_eq!(
                    (seen.family, seen.table.as_str(), seen.chain.as_str()),
                    (1, "t", "c")
                );
                assert_eq!(seen.handle, 7);
                assert_eq!(
                    seen.footprint,
                    own(&rule.program),
                    "след чужой мерой — тот же"
                );
            });
    }

    /// След своих правил: голова читает ровно разряд 100 карты меток, метка выхода пишет ровно 101,
    /// будильник пишет 100; меток пакета никто не трогает.
    #[test]
    fn our_rules_touch_exactly_their_bits() {
        let heads = built(Rule::new(
            &chain(),
            vec![Condition::Unlabeled(label(100))],
            None,
            None,
        ));
        let marking = built(Rule::labelling(&chain(), vec![], label(101), None));
        let waking = Rule::waking(&chain(), label(100));
        let labels = |rule: &Rule| own(&rule.program).of(Word::Labels);
        assert_eq!((labels(&heads).read, labels(&heads).write), (1 << 100, 0));
        assert_eq!(
            (labels(&marking).read, labels(&marking).write),
            (0, 1 << 101)
        );
        assert_eq!(labels(&waking).write, 1 << 100);
        assert!([heads, marking, waking]
            .iter()
            .all(|rule| own(&rule.program).of(Word::Mark) == Default::default()));
    }

    fn mark(dreg: Reg) -> Expr {
        Expr::Meta {
            key: MetaKey::Mark,
            dreg,
        }
    }

    fn masked(mask: u32, xor: u32) -> Expr {
        Expr::Bitwise {
            sreg: Reg::Slot(0),
            dreg: Reg::Slot(0),
            mask: mask.to_ne_bytes().to_vec(),
            xor: xor.to_ne_bytes().to_vec(),
        }
    }

    fn set_mark() -> Expr {
        Expr::MetaSet {
            key: MetaKey::Mark,
            sreg: Reg::Slot(0),
        }
    }

    /// Чужие правила — какими их пишет `nft`. zapret: `meta mark and 0x40000000 == 0` — чтение
    /// разряда 30. Метка в младшем байте: `meta mark set meta mark and 0xffffff00 or 0x6e` — запись
    /// разрядов 0..7, чтение прочих. Метка словом: `meta mark set 0x6e` — запись всех 32.
    #[test]
    fn foreign_marks_are_read_by_their_slices() {
        let zapret = seen(&[
            mark(Reg::Slot(0)),
            masked(0x4000_0000, 0),
            Expr::Cmp {
                sreg: Reg::Slot(0),
                op: CmpOp::Eq,
                data: 0u32.to_ne_bytes().to_vec(),
            },
        ]);
        assert_eq!(zapret.footprint.of(Word::Mark).read, 1 << 30);
        assert_eq!(zapret.footprint.of(Word::Mark).write, 0);
        let slice = seen(&[mark(Reg::Slot(0)), masked(0xffff_ff00, 0x6e), set_mark()]);
        assert_eq!(slice.footprint.of(Word::Mark).write, 0xff);
        let whole = seen(&[
            Expr::Load {
                dreg: Reg::Slot(0),
                data: 0x6eu32.to_ne_bytes().to_vec(),
            },
            set_mark(),
        ]);
        assert_eq!(whole.footprint.of(Word::Mark).write, u128::from(u32::MAX));
        assert!(!slice.footprint.commutes_with(&whole.footprint));
        assert!(
            slice.footprint.commutes_with(&zapret.footprint),
            "0..7 против 30"
        );
        assert!(
            !whole.footprint.commutes_with(&zapret.footprint),
            "слово против 30"
        );
        let ct = seen(&[
            Expr::Ct {
                key: CtKey::Mark,
                dir: None,
                dreg: Reg::Slot(0),
            },
            masked(0xff00_0000, 0),
            Expr::Cmp {
                sreg: Reg::Slot(0),
                op: CmpOp::Neq,
                data: 0u32.to_ne_bytes().to_vec(),
            },
        ]);
        assert_eq!(ct.footprint.of(Word::CtMark).read, 0xff00_0000);
    }

    /// Элемент модуля iptables, каким его кладёт iptables-nft: `match`/`target` с именем,
    /// ревизией и данными.
    fn module(side: &str, name: &str, rev: u32, info: &[u8]) -> Vec<u8> {
        nested(
            NFTA_LIST_ELEM,
            &[
                tlv(1, format!("{side}\0").as_bytes()),
                nested(
                    2,
                    &[
                        tlv(1, format!("{name}\0").as_bytes()),
                        tlv(2, &rev.to_be_bytes()),
                        tlv(3, info),
                    ]
                    .concat(),
                ),
            ]
            .concat(),
        )
    }

    fn footprint_of(elements: &[Vec<u8>]) -> Footprint {
        let program: Vec<Read> = elements
            .iter()
            .flat_map(|element| {
                attrs(element)
                    .map(|(_, body)| decoded(body))
                    .collect::<Vec<_>>()
            })
            .collect();
        footprint(&program)
    }

    /// Записи модулей, которые недосчитывались. Семантика — по исходникам ядра:
    /// - `MARK` ревизии 2 — `mark = (mark & ~mask) ^ value` (`mark_tg`): пишет и разряды значения
    ///   вне маски;
    /// - `socket` ревизии 3 с `XT_SOCKET_RESTORESKMARK` — `skb->mark = sk->sk_mark`
    ///   (`socket_mt4_v1_v2_v3`); без флага — условие;
    /// - `SET` ревизии 3 — `--map-mark` пишет метку из ipset (`set_target_v3`);
    /// - `NFQUEUE` и голый `queue` — вердикт несёт и метки записи (`CTA_LABELS`);
    /// - `immediate` с вердиктом очереди (`-j QUEUE` iptables-nft) — как `queue`.
    #[test]
    fn marks_written_beside_the_mask_and_by_side_effect_are_counted() {
        let word = u128::from(u32::MAX);
        let info = |mark: u32, mask: u32| -> Vec<u8> {
            mark.to_ne_bytes()
                .into_iter()
                .chain(mask.to_ne_bytes())
                .collect()
        };
        let xmark = footprint_of(&[module("target", "MARK", 2, &info(0x100, 0x1))]);
        assert_eq!(xmark.of(Word::Mark).write, 0x101, "--set-xmark 0x100/0x1");
        let restores = footprint_of(&[module("match", "socket", 3, &[1 << 2])]);
        assert_eq!(restores.of(Word::Mark).write, word, "--restore-skmark");
        let transparent = footprint_of(&[module("match", "socket", 3, &[1])]);
        assert_eq!(transparent, Footprint::default(), "--transparent — условие");
        let mapped = footprint_of(&[module("target", "SET", 3, &[0; 20])]);
        assert_eq!(mapped.of(Word::Mark).write, word, "SET --map-mark");
        // `xt_connmark_tginfo2` SET (mode 0) со сдвигом влево на 8: ctmark 1, ctmask 1.
        let shifted_set: Vec<u8> = [1u32, 1, 0]
            .iter()
            .flat_map(|w| w.to_ne_bytes())
            .chain([0, 8, 0, 0])
            .collect();
        let set = footprint_of(&[module("target", "CONNMARK", 2, &shifted_set)]);
        assert_eq!(
            (set.of(Word::CtMark).read, set.of(Word::CtMark).write),
            (word, word),
            "SET со сдвигом — всё слово"
        );
        let nfqueue = footprint_of(&[module("target", "NFQUEUE", 3, &[0; 8])]);
        assert_eq!(
            nfqueue.of(Word::Labels).write,
            u128::MAX,
            "вердикт с метками"
        );
        // `immediate`: регистр вердикта (0), вердикт `NF_QUEUE` в очередь 7 с обходом.
        let verdict = nested(
            2,
            &nested(2, &tlv(1, &((7u32 << 16) | 0x8000 | 3).to_be_bytes())),
        );
        let queued = footprint_of(&[nested(
            NFTA_LIST_ELEM,
            &[
                tlv(1, b"immediate\0"),
                nested(2, &[tlv(1, &0u32.to_be_bytes()), verdict].concat()),
            ]
            .concat(),
        )]);
        assert_eq!(queued.of(Word::Mark).write, word, "-j QUEUE");
    }

    /// Модули iptables трогают метку сами, мимо регистров: на машине с tailscale (правила
    /// маршрутизации смотрят на `0xff0000`) след без них говорил «занято — ничего». `MARK`
    /// ревизии 2 и `mark` ревизии 1 — своим срезом из `xt_mark_*info*`;
    /// `CONNMARK` и `NFQUEUE` — метками целиком; незнакомое имя — всеми словами; безмолвные
    /// (`comment`, `conntrack`, `MASQUERADE`) — ничем. Голый `queue` nf_tables — как `NFQUEUE`.
    #[test]
    fn iptables_modules_touch_marks_by_themselves() {
        let info = |mark: u32, mask: u32| -> Vec<u8> {
            mark.to_ne_bytes()
                .into_iter()
                .chain(mask.to_ne_bytes())
                .collect()
        };
        let tailscale = footprint_of(&[module("target", "MARK", 2, &info(0x4_0000, 0xff_0000))]);
        assert_eq!(tailscale.of(Word::Mark).write, 0xff_0000);
        let matched = footprint_of(&[module(
            "match",
            "mark",
            1,
            &[info(0x8_0000, 0xff_0000), vec![0, 0, 0, 0]].concat(),
        )]);
        assert_eq!(matched.of(Word::Mark).read, 0xff_0000);
        let old = footprint_of(&[module("target", "MARK", 0, &info(1, 1))]);
        assert_eq!(
            old.of(Word::Mark).write,
            u128::from(u32::MAX),
            "старая ревизия — слово"
        );
        let connmark = footprint_of(&[module("target", "CONNMARK", 1, &[])]);
        assert_eq!(
            connmark.of(Word::CtMark).write,
            u128::from(u32::MAX),
            "данных нет — слово"
        );
        assert_eq!(connmark.of(Word::Mark).write, u128::from(u32::MAX));
        // `xt_connmark_tginfo2`: ctmark, ctmask, nfmask, shift_dir, shift_bits, mode.
        let tginfo2 = |ctmask: u32, nfmask: u32, dir: u8, bits: u8, mode: u8| -> Vec<u8> {
            [0u32, ctmask, nfmask]
                .iter()
                .flat_map(|w| w.to_ne_bytes())
                .chain([dir, bits, mode, 0])
                .collect()
        };
        let restore = footprint_of(&[module(
            "target",
            "CONNMARK",
            2,
            &tginfo2(0xff00, 0xff00, 0, 0, 2),
        )]);
        assert_eq!(
            (restore.of(Word::CtMark).read, restore.of(Word::Mark).write),
            (0xff00, 0xff00),
            "RESTORE: марка → метка своим срезом"
        );
        let save = footprint_of(&[module(
            "target",
            "CONNMARK",
            2,
            &tginfo2(0xff00, 0xff, 0, 8, 1),
        )]);
        assert_eq!(
            (save.of(Word::Mark).read, save.of(Word::CtMark).write),
            (0xff, 0xff00),
            "SAVE со сдвигом влево на 8: метка 0..7 → марка 8..15"
        );
        let matched_ct = footprint_of(&[module(
            "match",
            "connmark",
            1,
            &[info(1, 0xf0), vec![0, 0, 0, 0]].concat(),
        )]);
        assert_eq!(matched_ct.of(Word::CtMark).read, 0xf0);
        let queue = footprint_of(&[nested(NFTA_LIST_ELEM, &tlv(1, b"queue\0"))]);
        assert_eq!(
            queue.of(Word::Mark).write,
            u128::from(u32::MAX),
            "программа ставит метку"
        );
        let strange = footprint_of(&[module("target", "WHATEVER", 0, &[])]);
        assert_eq!(
            strange.of(Word::Labels).write,
            u128::MAX,
            "незнакомое — все слова"
        );
        let quiet = footprint_of(&[
            module("match", "comment", 0, b"docker\0"),
            module("match", "conntrack", 3, &[0; 16]),
            module("target", "MASQUERADE", 0, &[]),
        ]);
        assert_eq!(quiet, Footprint::default());
        assert!(tailscale.commutes_with(&footprint_of(&[module(
            "target",
            "MARK",
            2,
            &info(0x6e, 0xff)
        )])));
    }

    /// Группа журнала — общее пространство машины: правило головы называет свою (`log group`),
    /// модуль `NFLOG` iptables-nft — свою из `xt_nflog_info`; журнал без группы (syslog) — никакой.
    #[test]
    fn log_groups_are_read_from_both_dialects() {
        let heads = seen(&[Expr::Log {
            group: Some(110),
            prefix: None,
        }]);
        assert_eq!(heads.groups, vec![110]);
        let syslog = seen(&[Expr::Log {
            group: None,
            prefix: Some("drop: ".into()),
        }]);
        assert_eq!(syslog.groups, Vec::<u16>::new());
        let nflog: Vec<u8> = 0u32
            .to_ne_bytes()
            .into_iter()
            .chain(5u16.to_ne_bytes())
            .chain([0; 6])
            .chain([0; 64])
            .collect();
        let program: Vec<Read> = attrs(&module("target", "NFLOG", 0, &nflog))
            .map(|(_, body)| decoded(body))
            .collect();
        assert_eq!(groups(&program), vec![5]);
    }

    /// Незнакомое выражение — запас, а не недосчёт: оно читает всё, что в регистрах от слов, и
    /// затирает регистры, так что запись метки после него — всем словом.
    #[test]
    fn an_unknown_expression_is_taken_with_reserve() {
        let unknown = |name: &str| -> Vec<u8> {
            nested(NFTA_LIST_ELEM, &tlv(1, format!("{name}\0").as_bytes()))
        };
        let program: Vec<u8> = [mark(Reg::Slot(0)), masked(0xffff_ff00, 0x6e)]
            .iter()
            .flat_map(Expr::encoded)
            .chain(unknown("numgen"))
            .chain(set_mark().encoded())
            .collect();
        let elements: Vec<Read> = attrs(&program)
            .map(|(_, element)| decoded(element))
            .collect();
        let touch = footprint(&elements).of(Word::Mark);
        assert_eq!(touch.read, 0xffff_ff00, "прочитано то, что лежало от слова");
        assert_eq!(
            touch.write,
            u128::from(u32::MAX),
            "после незнакомого — всё слово"
        );
    }
}
