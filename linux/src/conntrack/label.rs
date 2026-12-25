//! Бит метки записи conntrack (`ct label`). Свойство САМОЙ ЗАПИСИ, а не правила: его ставит и
//! снимает ctnetlink ([`super::Dump::label`]), читает правило (`nftables::Condition::Unlabeled`) и
//! разбор дампа (`CtView::labels`). Одна карта на все три двери — иначе бит лёг бы в разные байты.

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
