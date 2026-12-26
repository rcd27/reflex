//! nf_tables по netlink — таблица, цепочки, множества, элементы и правила без процесса `nft` и без
//! libnftnl (nevod#391). Один интерпретатор одной стрелки «правила → ядро»: JSON у `nft` разных
//! версий выражает разное (у `nft` станции 25.12 нет ключа `cgroupv2` у `socket`), а текст рядом с
//! JSON — второй интерпретатор той же стрелки.
//!
//! Устроено как `nflog`: [`model`] и [`batch`] — чистые (словарь и байты пачки, законы в песочнице),
//! край с сокетом — отдельно. Образцы — `references/google-nftables` (чистый netlink, Tailscale,
//! Cilium) и сам `nft` (как он раскладывает регистры, `netlink_linearize.c`).

mod batch;
mod expr;
mod footprint;
mod model;
mod ruleset;
mod socket;
mod support;

pub use batch::{framed, judged, Doing, Framed, Message, Refusal, Removal, Sent};
pub use expr::{CtDir, Verdict};
pub use footprint::{Footprint, Touch, Word};
pub use model::{
    Absent, Chain, Condition, Counter, Element, Family, Field, Hook, Key, Label, Log, Nfproto,
    Packet, Rule, Set, Table, Unbuilt, Value,
};
pub use ruleset::Seen;
pub use socket::{ruleset, NftError, Owner, Unknown};
pub use support::{cgroup_ids, kernel, supports, Kernel, Need, Unsupported};

#[cfg(test)]
mod conformance;
#[cfg(test)]
mod laws;
#[cfg(test)]
mod netkat;
