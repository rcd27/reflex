//! Чтение conntrack ядра — счёт пакетов и байт по каждому разговору, в обе стороны. Величину,
//! дорогую на горячем пути, берут там, где её уже считают даром: ядро ведёт этот счёт независимо от
//! пути разговора (через очередь, мимо по метке, через ногу) и переживает всякое действие, которым
//! мы себя ослепляем. Читается ДАМПОМ, в темпе показа: `pull` третьего канала, не `push`.
//!
//! И СОБЫТИЯМИ: рождение, первый ответ и смерть разговора приходят подписчику сами — дамп
//! раз в N секунд короткий разговор пропускает целиком и моментов не знает.

mod dump;
mod edge;
mod events;
mod wire;

pub use dump::{Dump, DumpError};
pub use edge::{CtEdge, TimeoutBase};
pub use events::Events;
pub use wire::{
    chunk_of, entry_of, events_of, view_of, views_chunk_of, Chunk, Counts, CtDst, CtEnds, CtEvent,
    CtKind, CtTcp, CtView, Entry, Tuple,
};
