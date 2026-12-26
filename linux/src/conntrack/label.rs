//! Бит метки записи conntrack (`ct label`). Свойство САМОЙ ЗАПИСИ, а не правила: его ставит и
//! снимает ctnetlink ([`super::Dump::label`]), читает правило (`nftables::Condition::Unlabeled`) и
//! разбор дампа (`CtView::labels`). Одна карта на все три двери — иначе бит лёг бы в разные байты.

use super::dump::Addressed;
use super::wire::CtView;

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

/// Записи снимка, несущие бит `label`, — их исходными концами любого семейства: ими же бит и
/// снимается. Бит ставит не только невод по IPv4, но и ядро правилом `inet` — и на записи IPv6
/// (nevod#395); пропусти их уборка, бит пережил бы невод.
pub fn bearing(views: &[CtView], label: Label) -> Vec<Addressed> {
    views
        .iter()
        .filter(|view| view.labels.is_some_and(|labels| labels.has(label.bit())))
        .filter_map(Addressed::of)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::super::dump::Orig;
    use super::*;
    use reflex_core::edge::Labels;

    fn view(port: u16, labels: Option<u128>) -> CtView {
        CtView {
            ends: super::super::wire::CtEnds::V4 {
                src: 0x0a00_0001,
                dst: 0x0a00_0002,
                src_port: port,
                dst_port: 443,
                proto: 6,
            },
            labels: labels.map(Labels::of),
            ..CtView::default()
        }
    }

    fn port(record: &Addressed) -> u16 {
        match record.orig {
            Orig::V4(tuple) => tuple.src_port,
            Orig::V6 { src_port, .. } => src_port,
        }
    }

    /// Снимается ровно то, что несёт бит, любого семейства: бит на записи IPv6 ставит ядро правилом
    /// `inet` (nevod#395). Запись с соседним битом, без меток и с неизвестными концами остаётся.
    #[test]
    fn only_the_bearers_of_the_bit_are_swept() {
        let label = Label::new(100).unwrap_or_else(|| unreachable!("100 < 128"));
        let views = [
            view(1, Some(1 << 100)),
            view(2, Some((1 << 100) | 1)),
            view(3, Some(1 << 99)),
            view(4, None),
            CtView {
                ends: super::super::wire::CtEnds::Unknown,
                ..view(5, Some(1 << 100))
            },
            CtView {
                ends: super::super::wire::CtEnds::V6 {
                    src: [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                    dst: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
                    src_port: 6,
                    dst_port: 443,
                    proto: 6,
                },
                ..view(6, Some(1 << 100))
            },
        ];
        let ports: Vec<u16> = bearing(&views, label).iter().map(port).collect();
        assert_eq!(ports, vec![1, 2, 6]);
    }
}
