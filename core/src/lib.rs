// Обещание имени в докблоке ([`Name`]) держит компилятор, не читатель: битая ссылка — ошибка сборки
// документации, а не молчаливое предупреждение, которое ловят люди постфактум.
#![deny(rustdoc::broken_intra_doc_links)]

pub mod builder;
// ФУНКТОР В КАТЕГОРИЮ БЭКЕНДОВ (срез 4): способность стала ОГРАНИЧЕНИЕМ, а не пометкой.
pub mod backend;
pub mod capability;
pub mod certify;
pub mod checksum;
pub mod chronology;
pub mod clock;
pub mod colimit;
pub mod command;
pub mod debounce;
pub mod detector;
pub mod disclosure;
pub mod edge;
pub mod effect;
pub mod expiring_set;
pub mod fibre;
pub mod flow_table;
pub mod grid;
pub mod held;
pub mod interleave;
#[cfg(feature = "tls")]
pub mod l7;
pub mod local;
// ОБЛАСТЬ МАРКИ — объявленное владение битами вместо подразумеваемого. Не под фичей: закон о
// параметре, зависимостей нет, и нужен он всякому, кто делит марку с соседом по машине.
pub mod mark;
pub mod mealy;
pub mod meter;
pub mod notice;
pub mod parse;
pub mod remedy;
pub mod serves;
// Плоскость прокси: HTTP(S)-прокси и SOCKS5 — грамматики рукопожатий, без зависимостей.
pub mod http_proxy;
// SOCKS5 UDP (RFC 1928 §7) — грамматика заголовка `UDP ASSOCIATE` для впрыска звонков Telegram
// через xray. Не под фичей: зависимостей нет, только `std::net`.
pub mod socks5;
pub mod socks_udp;
pub mod stun;
// Адресат, названный прокси, — общий для грамматик плоскости прокси и сниффа; без зависимостей.
pub mod target;
// СКЛЕЙКА ПО СДВИГАМ — один закон на QUIC и на TLS поверх TCP. Не под фичей: зависимостей нет, а
// нужен он обоим.
pub mod splice;
pub mod stack;
pub mod tape;
// ЗАПИСАННЫЙ ПРОВОД — симуляционный источник (срез 0). Под фичей, потому что читать файлы
// нужно не всякому потребителю: на машине провод живой. Зависимостей нет — только `std`.
#[cfg(feature = "pcap")]
pub mod pcap;
pub mod role;
pub mod sight;
pub mod tap;
pub mod tempo;
pub mod timeout;
pub mod types;
pub mod watch;
pub mod word;

pub use tap::{Lost, Offered, Tap};
pub use tempo::Tempo;

#[cfg(feature = "dns")]
pub mod dns;
#[cfg(feature = "quic")]
pub mod quic;
#[cfg(feature = "sniff")]
pub mod sniff;
#[cfg(feature = "tls")]
pub mod tls;

pub use capability::{
    CanDrop, CanHold, CanInject, CanMark, CanModify, CanObserve, CanRefuse, CanRewrite, CanSever,
    Toward,
};
pub use command::{Command, InjectablePacket, ModifyPacket};
pub use detector::{
    Both, By, Changes, Contextual, DetectorEvent, LMap, RMap, Sensed, Signed, Stamped, Timed,
};
#[cfg(feature = "tls")]
pub use l7::L7;
pub use serves::Serves;
pub use stack::{AnyProtocol, Dns, Http, Protocol, Quic, Reads, Tcp, Tls, Udp};
