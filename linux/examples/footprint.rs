//! След правил машины: какие разряды метки пакета, марки записи и карты меток читает и пишет
//! каждое правило nf_tables — своё и чужое. Только чтение, ничего не ставит.
//!
//! Запуск: `sudo ./footprint` (сборка — `--features nftables`). Строка на правило, где след не
//! пуст; в конце — объединение по машине: что занято.

use reflex_linux::nftables::{ruleset, Footprint, Word};

fn bits(word: Word, set: u128) -> String {
    match set {
        0 => "—".to_owned(),
        all if all == word.all() => "всё слово".to_owned(),
        some => format!("{some:#x}"),
    }
}

fn line(footprint: &Footprint) -> String {
    [
        (Word::Mark, "mark"),
        (Word::CtMark, "ct mark"),
        (Word::Labels, "ct label"),
    ]
    .iter()
    .filter_map(|(word, name)| {
        let touch = footprint.of(*word);
        (touch.read | touch.write != 0).then(|| {
            format!(
                "{name}: читает {} пишет {}",
                bits(*word, touch.read),
                bits(*word, touch.write)
            )
        })
    })
    .collect::<Vec<_>>()
    .join(" · ")
}

fn main() {
    match ruleset() {
        Err(e) => eprintln!("правила не прочитаны: {e:?}"),
        Ok(rules) => {
            rules
                .iter()
                .filter(|rule| !line(&rule.footprint).is_empty())
                .for_each(|rule| {
                    let unknown = match rule.unknown.is_empty() {
                        true => String::new(),
                        false => format!("  [незнакомо: {}]", rule.unknown.join(", ")),
                    };
                    println!(
                        "{}/{} #{} (семейство {}): {}{unknown}",
                        rule.table,
                        rule.chain,
                        rule.handle,
                        rule.family,
                        line(&rule.footprint)
                    );
                });
            let machine = rules
                .iter()
                .fold(Footprint::default(), |all, rule| all.and(&rule.footprint));
            println!(
                "ВСЕГО правил: {}; занято по машине: {}",
                rules.len(),
                line(&machine)
            );
            let unknown: std::collections::BTreeMap<&str, usize> = rules
                .iter()
                .flat_map(|rule| rule.unknown.iter())
                .fold(Default::default(), |mut seen, name| {
                    *seen.entry(name.as_str()).or_default() += 1;
                    seen
                });
            println!(
                "незнакомо по машине: {}",
                unknown
                    .iter()
                    .map(|(name, n)| format!("{name}×{n}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
    }
}
