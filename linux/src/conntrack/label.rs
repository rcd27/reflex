//! Бит метки записи conntrack (`ct label`). Свойство САМОЙ ЗАПИСИ, а не правила: его ставит и
//! снимает ctnetlink ([`super::Dump::label`]), читает правило (`nftables::Condition::Unlabeled`) и
//! разбор дампа (`CtView::labels`). Одна карта на все три двери — иначе бит лёг бы в разные байты.

use super::wire::{CtView, Tuple};

/// Бит метки. Меток у ядра 128 (`NF_CT_LABELS_MAX_SIZE` — 16 байт); бит за пределом не строится.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Label(u8);

/// Сколько битов меток держит запись.
const LABELS: u8 = 128;

impl Label {
    /// `const`: потребитель объявляет свой бит константой, и бит за пределом не собирается.
    pub const fn new(bit: u8) -> Option<Label> {
        match bit < LABELS {
            true => Some(Label(bit)),
            false => None,
        }
    }

    pub fn bit(self) -> u8 {
        self.0
    }

    /// Карта меток с одним этим битом — как её держит ядро: массив `unsigned long` в порядке
    /// хоста (`nf_conn_labels`). Потому словами `usize`, а не побайтно: на big-endian роутере
    /// (MIPS) бит лёг бы не в тот байт. Та же карта уходит и в правило, и в `CTA_LABELS`.
    pub fn bitmap(self) -> Vec<u8> {
        let width = usize::BITS as usize;
        let words = usize::from(LABELS) / width;
        let at = usize::from(self.0);
        (0..words)
            .map(|word| match word == at / width {
                true => 1usize << (at % width),
                false => 0,
            })
            .flat_map(usize::to_ne_bytes)
            .collect()
    }
}

/// Записи снимка, несущие бит `label`, — их исходными кортежами: ими же бит и снимается. Только
/// IPv4 — ставит бит тоже только IPv4 ([`super::Dump::label`]).
pub fn bearing(views: &[CtView], label: Label) -> Vec<Tuple> {
    views
        .iter()
        .filter(|view| view.labels.is_some_and(|labels| labels.has(label.bit())))
        .filter_map(|view| view.tuple)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use reflex_core::edge::Labels;

    fn view(port: u16, labels: Option<u128>) -> CtView {
        CtView {
            tuple: Some(Tuple {
                src: 0x0a00_0001,
                dst: 0x0a00_0002,
                src_port: port,
                dst_port: 443,
                proto: 6,
            }),
            labels: labels.map(Labels::of),
            ..CtView::default()
        }
    }

    /// Снимается ровно то, что несёт бит: запись с соседним битом, без меток и без кортежа V4 —
    /// чужое или не наше, и остаётся как была.
    #[test]
    fn only_the_bearers_of_the_bit_are_swept() {
        let label = Label::new(100).unwrap_or_else(|| unreachable!("100 < 128"));
        let views = [
            view(1, Some(1 << 100)),
            view(2, Some((1 << 100) | 1)),
            view(3, Some(1 << 99)),
            view(4, None),
            CtView {
                tuple: None,
                ..view(5, Some(1 << 100))
            },
        ];
        let ports: Vec<u16> = bearing(&views, label)
            .iter()
            .map(|tuple| tuple.src_port)
            .collect();
        assert_eq!(ports, vec![1, 2]);
    }
}
