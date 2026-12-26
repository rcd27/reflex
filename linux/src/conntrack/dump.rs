//! Сокет к ctnetlink. Всё IO — здесь, и только здесь. Мутация буфера неизбежна на границе
//! системного вызова и заперта в ней: разбор того, что легло, живёт в `wire` и мутации не знает.

use std::cell::Cell;
use std::num::NonZeroUsize;
use std::ops::ControlFlow;

use super::label::{bearing, Label};
use super::wire::{chunk_of, views_chunk_of, Chunk, CtEnds, CtView, Entry, Tuple};
use crate::netlink::{answering, errno, nested, tlv};
use libc::{c_int, c_void, close, recv, send, socket, AF_NETLINK, SOCK_RAW};

const NETLINK_NETFILTER: c_int = 12;
const NFNL_SUBSYS_CTNETLINK: u16 = 1;
const IPCTNL_MSG_CT_NEW: u16 = 0;
const IPCTNL_MSG_CT_GET: u16 = 1;
const IPCTNL_MSG_CT_DELETE: u16 = 2;
const CTA_LABELS: u16 = 22;
const CTA_LABELS_MASK: u16 = 23;
const CTA_ZONE: u16 = 18;
const NLM_F_REQUEST: u16 = 0x001;
const NLM_F_ACK: u16 = 0x004;
const CTA_TUPLE_ORIG: u16 = 1;
const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;
const CTA_IP_V4_SRC: u16 = 1;
const CTA_IP_V4_DST: u16 = 2;
const CTA_IP_V6_SRC: u16 = 3;
const CTA_IP_V6_DST: u16 = 4;
const AF_INET6_FAMILY: u8 = 10;
const CTA_PROTO_NUM: u16 = 1;
const CTA_PROTO_SRC_PORT: u16 = 2;
const CTA_PROTO_DST_PORT: u16 = 3;
const NLM_F_DUMP: u16 = 0x300;
const AF_INET_FAMILY: u8 = 2;
/// `AF_UNSPEC` в заголовке дампа — записи всех семейств, IPv4 и IPv6.
const AF_UNSPEC_FAMILY: u8 = 0;
const REQUEST_LEN: u32 = 20;
const BUFFER: usize = 64 * 1024;

/// Чем дамп может кончиться, кроме записей. `Kernel(-2)` — обычный исход: модуль `nf_conntrack` не
/// загружен, факт о машине, не поломка прибора; звать его ошибкой сокета значило бы смешать два
/// разговора с человеком.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DumpError {
    Socket(i32),
    Send(i32),
    Recv(i32),
    Kernel(i32),
}

/// Сокет ctnetlink: просьба и её ответ — пара на одном сокете, и ответ узнаётся по номеру просьбы.
/// Номер — `Cell`, и потому дверь не `Sync` по построению: две нити, чередующие `send`/`recv` на
/// одном сокете, читали бы ответы друг друга (nevod#395).
///
/// ```compile_fail
/// fn shared<T: Sync>() {}
/// shared::<reflex_linux::conntrack::Dump>();
/// ```
///
/// ```compile_fail
/// fn shared<T: Sync>() {}
/// shared::<reflex_linux::conntrack::Labeller>();
/// ```
///
/// ```
/// fn moved<T: Send>() {}
/// moved::<reflex_linux::conntrack::Labeller>();
/// ```
pub struct Dump {
    fd: c_int,
    seq: Cell<u32>,
}

/// Метки записей — ресурс области (nevod#394): бит уходит вместе с тем, кто его ставил. Учёта
/// меченых нет — своё узнаётся по биту в снимке ([`bearing`]), и потому уборке нечего терять.
///
/// Путь смерти: при `kill -9` бит остаётся на живых записях, пока они не кончатся сами, — его
/// снимает следующий [`Labeller::open`], до первой метки.
pub struct Labeller {
    dump: Dump,
    label: Label,
}

/// Уборка меток не удалась: снимок не снялся, или часть записей бит не отдала.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unswept {
    Dump(DumpError),
    Kept(Kept),
}

/// Записи, не отдавшие бит: сколько и первый отказ ядра. Строится только из непустого списка
/// отказов — «не отдали ноль записей» и счёт, разошедшийся с отказами, непостроимы (nevod#395).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kept {
    count: NonZeroUsize,
    first: DumpError,
}

impl Kept {
    fn of(refused: &[DumpError]) -> Option<Kept> {
        NonZeroUsize::new(refused.len())
            .zip(refused.first())
            .map(|(count, first)| Kept {
                count,
                first: *first,
            })
    }

    pub fn count(&self) -> NonZeroUsize {
        self.count
    }

    pub fn first(&self) -> DumpError {
        self.first
    }
}

impl std::fmt::Display for Unswept {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Unswept::Dump(e) => write!(f, "снимок conntrack не снялся: {e:?}"),
            Unswept::Kept(kept) => write!(
                f,
                "метку не отдали записей: {}; первый отказ: {:?}",
                kept.count, kept.first
            ),
        }
    }
}

impl std::error::Error for Unswept {}

impl Labeller {
    /// Открыть дверь меток бита `label` и снять его с записей, где он остался от прошлой жизни.
    pub fn open(label: Label) -> Result<Labeller, Unswept> {
        let labeller = Dump::open()
            .map(|dump| Labeller { dump, label })
            .map_err(Unswept::Dump)?;
        labeller.swept().map(|()| labeller)
    }

    /// Снять бит со всех записей, не оставляя двери: уборка по слепку прошлой жизни, чей бит
    /// известен, а метить им больше некому.
    pub fn sweep(label: Label) -> Result<(), Unswept> {
        Labeller::open(label).map(drop)
    }

    /// Поставить бит записи.
    pub fn label(&self, record: &Addressed) -> Result<Relabelled, DumpError> {
        self.dump.label(record, self.label)
    }

    /// Снять бит со всех записей, что его несут. Запись, кончившаяся между снимком и снятием
    /// (`Gone`), — не отказ: бита на ней больше нет. Ищется она в своей зоне — иначе `Gone` пришёл
    /// бы и от живой записи чужой зоны, и бит пережил бы невод молча.
    fn swept(&self) -> Result<(), Unswept> {
        let views = self.dump.views().map_err(Unswept::Dump)?;
        let refused: Vec<DumpError> = bearing(&views, self.label)
            .iter()
            .filter_map(|record| self.dump.unlabel(record, self.label).err())
            .collect();
        Kept::of(&refused).map_or(Ok(()), |kept| Err(Unswept::Kept(kept)))
    }
}

impl reflex_os::scope::Resource for Labeller {
    const NAME: &'static str = "метки conntrack";
    type Error = Unswept;

    fn release(self, _: &reflex_os::scope::Exit) -> Result<(), Unswept> {
        self.swept()
    }
}

fn request(seq: u32, family: u8) -> [u8; REQUEST_LEN as usize] {
    let kind = (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_GET;
    let flags = NLM_F_REQUEST | NLM_F_DUMP;
    let (len, kind, flags, seq) = (
        REQUEST_LEN.to_ne_bytes(),
        kind.to_ne_bytes(),
        flags.to_ne_bytes(),
        seq.to_ne_bytes(),
    );
    [
        len[0], len[1], len[2], len[3], kind[0], kind[1], flags[0], flags[1], seq[0], seq[1],
        seq[2], seq[3], 0, 0, 0, 0, family, 0, 0, 0,
    ]
}

/// Запись, которую можно найти: исходные концы любого семейства и зона, в которой ядро их ищет.
/// «Концы неизвестны» сюда не входят — о такой записи просьбу не построить.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Addressed {
    pub orig: Orig,
    /// Зона исходного направления, как в [`CtView::zone`]; ноль — по умолчанию.
    pub zone: u16,
}

/// Исходные концы записи — известные.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Orig {
    V4(Tuple),
    V6 {
        src: [u8; 16],
        dst: [u8; 16],
        src_port: u16,
        dst_port: u16,
        proto: u8,
    },
}

impl Addressed {
    /// Запись вида — если концы известны. Только из вида целиком: концы без зоны назвали бы запись
    /// лишь в нулевой.
    pub fn of(view: &CtView) -> Option<Addressed> {
        let orig = match view.ends {
            CtEnds::V4 {
                src,
                dst,
                src_port,
                dst_port,
                proto,
            } => Some(Orig::V4(Tuple {
                src,
                dst,
                src_port,
                dst_port,
                proto,
            })),
            CtEnds::V6 {
                src,
                dst,
                src_port,
                dst_port,
                proto,
            } => Some(Orig::V6 {
                src,
                dst,
                src_port,
                dst_port,
                proto,
            }),
            CtEnds::Unknown => None,
        };
        orig.map(|orig| Addressed {
            orig,
            zone: view.zone,
        })
    }
}

/// Исходная четвёрка записи (`CTA_TUPLE_ORIG`), её зона и семейство `nfgenmsg` — по ним ядро ищет
/// запись, так что просьба о ней не может задеть соседний разговор того же адреса. Оба семейства:
/// бит, который ставит ядро правилом `inet`, ложится и на записи IPv6 (nevod#395). Зона уходит,
/// только если она не нулевая: ядро без `CONFIG_NF_CONNTRACK_ZONES` на `CTA_ZONE` отвечает
/// `EOPNOTSUPP`, а без атрибута ищет как раз в нулевой.
fn orig_of(record: &Addressed) -> (u8, Vec<u8>) {
    let (family, addresses, src_port, dst_port, proto) = match record.orig {
        Orig::V4(tuple) => (
            AF_INET_FAMILY,
            [
                tlv(CTA_IP_V4_SRC, &tuple.src.to_be_bytes()),
                tlv(CTA_IP_V4_DST, &tuple.dst.to_be_bytes()),
            ]
            .concat(),
            tuple.src_port,
            tuple.dst_port,
            tuple.proto,
        ),
        Orig::V6 {
            src,
            dst,
            src_port,
            dst_port,
            proto,
        } => (
            AF_INET6_FAMILY,
            [tlv(CTA_IP_V6_SRC, &src), tlv(CTA_IP_V6_DST, &dst)].concat(),
            src_port,
            dst_port,
            proto,
        ),
    };
    let ports: Vec<u8> = tlv(CTA_PROTO_NUM, &[proto])
        .into_iter()
        .chain(tlv(CTA_PROTO_SRC_PORT, &src_port.to_be_bytes()))
        .chain(tlv(CTA_PROTO_DST_PORT, &dst_port.to_be_bytes()))
        .collect();
    let zone = match record.zone {
        0 => Vec::new(),
        zone => tlv(CTA_ZONE, &zone.to_be_bytes()),
    };
    (
        family,
        nested(
            CTA_TUPLE_ORIG,
            &nested(CTA_TUPLE_IP, &addresses)
                .into_iter()
                .chain(nested(CTA_TUPLE_PROTO, &ports))
                .collect::<Vec<u8>>(),
        )
        .into_iter()
        .chain(zone)
        .collect(),
    )
}

/// Просьба о записи с подтверждением: заголовок, `nfgenmsg` семейства, атрибуты.
fn asking(seq: u32, message: u16, family: u8, attrs: Vec<u8>) -> Vec<u8> {
    let len = (crate::netlink::HDR + 4 + attrs.len()) as u32;
    let kind = (NFNL_SUBSYS_CTNETLINK << 8) | message;
    len.to_ne_bytes()
        .into_iter()
        .chain(kind.to_ne_bytes())
        .chain((NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes())
        .chain(seq.to_ne_bytes())
        .chain(0u32.to_ne_bytes())
        .chain([family, 0, 0, 0])
        .chain(attrs)
        .collect()
}

/// Просьба забыть запись IPv4 по её исходной четвёрке.
fn forgetting(seq: u32, tuple: &Tuple) -> Vec<u8> {
    let (family, orig) = orig_of(&Addressed {
        orig: Orig::V4(*tuple),
        zone: 0,
    });
    asking(seq, IPCTNL_MSG_CT_DELETE, family, orig)
}

/// Просьба переписать в записи биты `mask` значением `bits` (ядро: `(old & !mask) | bits`). Без
/// `NLM_F_CREATE` — только существующая запись: с ним ядро завело бы новую по одной четвёрке, без
/// ответа и счёта, и метка легла бы на пустышку.
fn relabelling(seq: u32, record: &Addressed, bits: &[u8], mask: &[u8]) -> Vec<u8> {
    let (family, orig) = orig_of(record);
    asking(
        seq,
        IPCTNL_MSG_CT_NEW,
        family,
        orig.into_iter()
            .chain(tlv(CTA_LABELS, bits))
            .chain(tlv(CTA_LABELS_MASK, mask))
            .collect(),
    )
}

/// Поставить бит: маска — ровно он, прочие биты записи не трогаются.
fn labelling(seq: u32, record: &Addressed, label: Label) -> Vec<u8> {
    let bit = label.bitmap();
    relabelling(seq, record, &bit, &bit)
}

/// Снять бит: нули под маской из него одного.
fn unlabelling(seq: u32, record: &Addressed, label: Label) -> Vec<u8> {
    let bit = label.bitmap();
    relabelling(seq, record, &vec![0u8; bit.len()], &bit)
}

/// Чем кончилась смена метки, кроме поломки.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relabelled {
    Done,
    /// У записи нет места под метки (`ENOSPC`): ядро прикрепляет его при РОЖДЕНИИ записи и только
    /// если в пространстве уже есть правило, пишущее `ct label` (`nftables::Rule::waking`). Запись,
    /// рождённая раньше, метку не примет никогда — опыт `ctlabel-rnd`, nevod#394.
    Roomless,
    /// Записи нет (`ENOENT`): разговор истёк или его не было.
    Gone,
}

const ENOSPC: i32 = 28;
const ENOENT: i32 = 2;

/// Ответ ядра на смену метки — исходом. Два отказа — свойства записи, а не поломки, и зовущий
/// решает о них по имени.
fn relabelled(answer: Result<(), DumpError>) -> Result<Relabelled, DumpError> {
    match answer {
        Ok(()) => Ok(Relabelled::Done),
        Err(DumpError::Kernel(code)) if code == -ENOSPC => Ok(Relabelled::Roomless),
        Err(DumpError::Kernel(code)) if code == -ENOENT => Ok(Relabelled::Gone),
        Err(other) => Err(other),
    }
}

impl Dump {
    /// Забыть одну запись IPv4 зоны по умолчанию. Ответ ядра — подтверждение (`NLMSG_ERROR` с
    /// нулём) или отказ с кодом; `Kernel(-2)` значит «записи уже нет», и зовущему решать, беда ли
    /// это (обычно нет: запись успела истечь сама).
    pub fn forget(&self, tuple: &Tuple) -> Result<(), DumpError> {
        self.asked(|seq| forgetting(seq, tuple), chunk_of)
            .map(|_nothing| ())
    }

    /// Поставить записи бит `label`; прочие биты записи не трогаются.
    pub fn label(&self, record: &Addressed, label: Label) -> Result<Relabelled, DumpError> {
        relabelled(
            self.asked(|seq| labelling(seq, record, label), chunk_of)
                .map(|_nothing| ()),
        )
    }

    /// Снять с записи бит `label`; прочие биты записи не трогаются.
    pub fn unlabel(&self, record: &Addressed, label: Label) -> Result<Relabelled, DumpError> {
        relabelled(
            self.asked(|seq| unlabelling(seq, record, label), chunk_of)
                .map(|_nothing| ()),
        )
    }

    /// Номер следующей просьбы. Ноль пропускается: им ядро помечает сообщения, о которых его не
    /// просили.
    fn next_seq(&self) -> u32 {
        let seq = self.seq.get().wrapping_add(1).max(1);
        self.seq.set(seq);
        seq
    }

    /// Отправить просьбу под новым номером и дочитать ответ на неё — только на неё.
    fn asked<T>(
        &self,
        request: impl FnOnce(u32) -> Vec<u8>,
        chunk: fn(&[u8]) -> Chunk<T>,
    ) -> Result<Vec<T>, DumpError> {
        let seq = self.next_seq();
        let asked = request(seq);
        match unsafe { send(self.fd, asked.as_ptr() as *const c_void, asked.len(), 0) } {
            below if below < 0 => Err(DumpError::Send(errno())),
            _sent => self.drain(seq, chunk),
        }
    }

    /// Без явного `bind`: netlink привязывает сокет сам при первой отправке (`netlink_autobind`),
    /// назначая pid. Явная привязка потребовала бы `sockaddr_nl` с приватным полем выравнивания —
    /// кода ради обхода чужой видимости.
    pub fn open() -> Result<Dump, DumpError> {
        match unsafe { socket(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER) } {
            below if below < 0 => Err(DumpError::Socket(errno())),
            fd => Ok(Dump {
                fd,
                seq: Cell::new(0),
            }),
        }
    }

    /// Все записи conntrack на этот момент. Дамп приходит несколькими порциями, конец объявляет ЯДРО
    /// (`NLMSG_DONE`), не пустая порция: остановка по пустоте читала бы обрыв как конец.
    pub fn entries(&self) -> Result<Vec<Entry>, DumpError> {
        self.dumped(AF_INET_FAMILY, chunk_of)
    }

    /// Все разговоры обоих семейств — видами целиком (концы V4 или V6, счёт, ответ видели).
    pub fn views(&self) -> Result<Vec<CtView>, DumpError> {
        self.dumped(AF_UNSPEC_FAMILY, views_chunk_of)
    }

    fn dumped<T>(&self, family: u8, chunk: fn(&[u8]) -> Chunk<T>) -> Result<Vec<T>, DumpError> {
        self.asked(|seq| request(seq, family).to_vec(), chunk)
    }

    /// Порции ответа на просьбу `seq` — до конца, который объявит ядро. Циклом, а не рекурсией:
    /// таблица в сотни тысяч записей — тысячи порций, и каждая была бы кадром стека и пересборкой
    /// всего собранного (nevod#395).
    fn drain<T>(&self, seq: u32, chunk: fn(&[u8]) -> Chunk<T>) -> Result<Vec<T>, DumpError> {
        let read = std::iter::repeat_with(|| self.portion(seq, chunk)).try_fold(
            Vec::new(),
            |mut so_far, portion| match portion {
                Err(e) => ControlFlow::Break(Err(e)),
                Ok(Chunk::Failed(code)) => ControlFlow::Break(Err(DumpError::Kernel(code))),
                Ok(Chunk::Done(last)) => {
                    so_far.extend(last);
                    ControlFlow::Break(Ok(so_far))
                }
                Ok(Chunk::More(more)) => {
                    so_far.extend(more);
                    ControlFlow::Continue(so_far)
                }
            },
        );
        match read {
            ControlFlow::Break(done) => done,
            ControlFlow::Continue(endless) => Ok(endless),
        }
    }

    /// Одно чтение сокета — разобранное, без чужих ответов. Пустое чтение — конец: сокет закрыт.
    fn portion<T>(&self, seq: u32, chunk: fn(&[u8]) -> Chunk<T>) -> Result<Chunk<T>, DumpError> {
        // Мутация живёт ровно здесь: ядру нужен буфер, в который оно пишет.
        let mut buffer = vec![0u8; BUFFER];
        match unsafe { recv(self.fd, buffer.as_mut_ptr() as *mut c_void, BUFFER, 0) } {
            below if below < 0 => Err(DumpError::Recv(errno())),
            0 => Ok(Chunk::Done(Vec::new())),
            got => Ok(chunk(&answering(&buffer[..got as usize], seq))),
        }
    }
}

impl Drop for Dump {
    fn drop(&mut self) {
        unsafe { close(self.fd) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conntrack::view_of;

    /// Просьба забыть читается нашим же разбором в ту же четвёрку: сборка и чеканщик одни байты
    /// понимают одинаково, иначе ядро искало бы чужую запись и отвечало «нет такой».
    #[test]
    fn a_forget_request_names_the_same_tuple_the_dump_reads() {
        let tuple = Tuple {
            src: u32::from(std::net::Ipv4Addr::new(10, 77, 0, 15)),
            dst: u32::from(std::net::Ipv4Addr::new(87, 245, 220, 78)),
            src_port: 32838,
            dst_port: 443,
            proto: 6,
        };
        let asked = forgetting(7, &tuple);
        assert_eq!(
            crate::netlink::u32_at(&asked, 0).map(|len| len as usize),
            Some(asked.len()),
            "длина в заголовке — всё сообщение"
        );
        assert_eq!(
            crate::netlink::u16_at(&asked, 4),
            Some((NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_DELETE)
        );
        assert_eq!(
            view_of(&asked[crate::netlink::HDR + 4..]).tuple,
            Some(tuple)
        );
    }

    fn b4_tuple() -> Tuple {
        Tuple {
            src: u32::from(std::net::Ipv4Addr::new(10, 0, 1, 2)),
            dst: u32::from(std::net::Ipv4Addr::new(203, 0, 113, 10)),
            src_port: 40000,
            dst_port: 443,
            proto: 17,
        }
    }

    fn b4_record() -> Addressed {
        Addressed {
            orig: Orig::V4(b4_tuple()),
            zone: 0,
        }
    }

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .filter_map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
            .collect()
    }

    /// Атрибут верхнего уровня `kind` тела просьбы (после заголовка и `nfgenmsg`).
    fn attribute(asked: &[u8], kind: u16) -> Option<Vec<u8>> {
        crate::netlink::attrs(&asked[crate::netlink::HDR + 4..])
            .find(|(found, _)| *found == kind)
            .map(|(_, value)| value.to_vec())
    }

    /// ВТОРОЙ ОРАКУЛ, чужой реализацией: золотые байты `references/b4/src/ctnl/message_test.go`
    /// (`TestDeleteMessageGoldenBytes`, IPv4 original) — `nfgenmsg` и `CTA_TUPLE_ORIG` байт в байт.
    /// Заголовки атрибутов у b4 записаны для little-endian хоста.
    #[cfg(target_endian = "little")]
    #[test]
    fn the_tuple_matches_b4_byte_for_byte() {
        let b4 = hex(concat!(
            "02000000",
            "34000180",
            "14000180",
            "080001000a000102",
            "08000200cb00710a",
            "1c000280",
            "0500010011000000",
            "060002009c400000",
            "0600030001bb0000",
        ));
        let asked = forgetting(1, &b4_tuple());
        assert_eq!(asked[crate::netlink::HDR..], b4[..]);
        let relabel = relabelling(1, &b4_record(), &[0; 16], &[0; 16]);
        assert_eq!(
            relabel[crate::netlink::HDR..crate::netlink::HDR + b4.len()],
            b4[..],
            "смена метки ищет запись тем же кортежем"
        );
    }

    /// Запись IPv6 адресуется своими концами и семейством `AF_INET6`: просьба читается нашим же
    /// разбором в те же концы (nevod#395 — бит выхода на IPv6 иначе пережил бы невод).
    #[test]
    fn a_relabel_of_an_ipv6_record_names_its_ends() {
        let ends = CtEnds::V6 {
            src: [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            dst: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            src_port: 50_000,
            dst_port: 443,
            proto: 6,
        };
        let view = CtView {
            ends,
            ..CtView::default()
        };
        let record = Addressed::of(&view).unwrap_or_else(|| unreachable!("концы известны"));
        let label = Label::new(101).unwrap_or_else(|| unreachable!("101 < 128"));
        let asked = unlabelling(1, &record, label);
        assert_eq!(asked.get(crate::netlink::HDR), Some(&AF_INET6_FAMILY));
        assert_eq!(view_of(&asked[crate::netlink::HDR + 4..]).ends, ends);
        let unknown = CtView {
            ends: CtEnds::Unknown,
            ..view
        };
        assert_eq!(Addressed::of(&unknown), None);
    }

    /// Запись чужой зоны ищется в своей: просьба несёт зону вида, и наш же разбор читает её
    /// обратно. Зона по умолчанию атрибута не несёт вовсе — ядро без зон его отвергло бы, а
    /// золотые байты b4 (зона по умолчанию) остаются байт в байт (nevod#395).
    #[test]
    fn a_record_of_a_zone_is_asked_for_in_its_zone() {
        let label = Label::new(101).unwrap_or_else(|| unreachable!("101 < 128"));
        [0u16, 1, 7, u16::MAX].iter().for_each(|zone| {
            let view = CtView {
                ends: CtEnds::V4 {
                    src: b4_tuple().src,
                    dst: b4_tuple().dst,
                    src_port: b4_tuple().src_port,
                    dst_port: b4_tuple().dst_port,
                    proto: b4_tuple().proto,
                },
                zone: *zone,
                ..CtView::default()
            };
            let record = Addressed::of(&view).unwrap_or_else(|| unreachable!("концы известны"));
            assert_eq!(record.zone, *zone);
            [labelling(1, &record, label), unlabelling(1, &record, label)]
                .iter()
                .for_each(|asked| {
                    let read = view_of(&asked[crate::netlink::HDR + 4..]);
                    assert_eq!(read.zone, *zone, "зона {zone}");
                    assert_eq!(read.tuple, Some(b4_tuple()));
                    assert_eq!(attribute(asked, CTA_ZONE).is_some(), *zone != 0);
                });
        });
    }

    /// Каждая просьба — под своим номером, и номер в заголовке тот, под которым ждут ответ. Ноль
    /// не выдаётся и после переполнения.
    #[test]
    fn every_request_goes_under_its_own_number() {
        let dump = Dump {
            fd: -1,
            seq: Cell::new(u32::MAX - 1),
        };
        let numbers: Vec<u32> = (0..3).map(|_| dump.next_seq()).collect();
        assert_eq!(numbers, vec![u32::MAX, 1, 2]);
        let asked = labelling(
            numbers[1],
            &b4_record(),
            Label::new(1).unwrap_or_else(|| unreachable!()),
        );
        assert_eq!(crate::netlink::u32_at(&asked, 8), Some(1));
        assert_eq!(
            crate::netlink::u32_at(&request(9, AF_UNSPEC_FAMILY), 8),
            Some(9)
        );
    }

    /// Отказы уборки — счётом и первым из них; пустой список отказа не строит.
    #[test]
    fn kept_is_built_only_from_refusals() {
        assert_eq!(Kept::of(&[]), None);
        let kept = Kept::of(&[DumpError::Kernel(-1), DumpError::Recv(4)])
            .unwrap_or_else(|| unreachable!("два отказа"));
        assert_eq!(kept.count().get(), 2);
        assert_eq!(kept.first(), DumpError::Kernel(-1));
        assert_eq!(
            Unswept::Kept(kept).to_string(),
            "метку не отдали записей: 2; первый отказ: Kernel(-1)"
        );
    }

    /// Смена метки — `IPCTNL_MSG_CT_NEW` БЕЗ `NLM_F_CREATE`: обновление существующей записи, не
    /// заведение новой.
    #[test]
    fn a_relabel_updates_and_never_creates() {
        let label = Label::new(100).unwrap_or_else(|| unreachable!("100 < 128"));
        let asked = unlabelling(5, &b4_record(), label);
        let flags = crate::netlink::u16_at(&asked, 6).unwrap_or_default();
        assert_eq!(
            crate::netlink::u16_at(&asked, 4),
            Some((NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_NEW)
        );
        assert_eq!(flags & 0x400, 0, "NLM_F_CREATE");
        assert_eq!(flags, NLM_F_REQUEST | NLM_F_ACK);
        assert_eq!(
            crate::netlink::u32_at(&asked, 0).map(|len| len as usize),
            Some(asked.len())
        );
        assert_eq!(
            view_of(&asked[crate::netlink::HDR + 4..]).tuple,
            Some(b4_tuple())
        );
    }

    /// Карта как слова `usize` хоста — так её держит ядро.
    fn words(map: &[u8]) -> Vec<usize> {
        map.chunks(std::mem::size_of::<usize>())
            .filter_map(|word| word.try_into().ok().map(usize::from_ne_bytes))
            .collect()
    }

    /// Ядро (`nf_connlabels_replace`): `(old & !mask) | bits` пословно.
    fn applied(old: &[usize], asked: &[u8]) -> Vec<usize> {
        let bits = words(&attribute(asked, CTA_LABELS).unwrap_or_default());
        let mask = words(&attribute(asked, CTA_LABELS_MASK).unwrap_or_default());
        old.iter()
            .zip(bits.iter().zip(&mask))
            .map(|(old, (bits, mask))| (old & !mask) | bits)
            .collect()
    }

    /// ЗАКОН СТРУКТУРЫ НА ПРОВОДЕ: поставить бит — бит стоит, снять — не стоит, и ни в одном
    /// случае соседние биты записи не меняются (их держат чужие правила и сам невод — другим
    /// битом). Проверяется на каждом бите и на заполненной и пустой карте.
    #[test]
    fn a_relabel_touches_exactly_its_bit() {
        let width = usize::BITS as usize;
        let full = vec![usize::MAX; 128 / width];
        let empty = vec![0usize; 128 / width];
        (0..128u8).filter_map(Label::new).for_each(|label| {
            let set = labelling(1, &b4_record(), label);
            let cleared = unlabelling(1, &b4_record(), label);
            let at = usize::from(label.bit());
            let only = |word: usize| match word == at / width {
                true => 1usize << (at % width),
                false => 0,
            };
            let expected_set: Vec<usize> = (0..empty.len()).map(only).collect();
            let expected_cleared: Vec<usize> = (0..full.len()).map(|w| !only(w)).collect();
            assert_eq!(applied(&empty, &set), expected_set, "поставить {at}");
            assert_eq!(applied(&full, &set), full, "поставить {at} на полной");
            assert_eq!(applied(&full, &cleared), expected_cleared, "снять {at}");
            assert_eq!(applied(&empty, &cleared), empty, "снять {at} на пустой");
        });
    }

    /// Карта, которую уносит просьба, читается нашим же разбором дампа ровно в этот бит: ставящий
    /// и читающий понимают одни байты одинаково.
    #[test]
    fn the_labelled_bit_reads_back_as_itself() {
        (0..128u8).filter_map(Label::new).for_each(|label| {
            let asked = labelling(1, &b4_record(), label);
            let labels = view_of(&asked[crate::netlink::HDR + 4..]).labels;
            assert!(
                labels.is_some_and(|l| l.has(label.bit())),
                "{}",
                label.bit()
            );
            assert!(
                (0..128u8)
                    .filter(|other| *other != label.bit())
                    .all(|other| labels.is_some_and(|l| !l.has(other))),
                "только {}",
                label.bit()
            );
        });
        assert_eq!(Label::new(128), None);
    }

    /// Два отказа ядра — свойства записи и приходят исходом; прочие остаются поломкой.
    #[test]
    fn a_refusal_of_the_entry_is_an_outcome() {
        assert_eq!(relabelled(Ok(())), Ok(Relabelled::Done));
        assert_eq!(
            relabelled(Err(DumpError::Kernel(-28))),
            Ok(Relabelled::Roomless)
        );
        assert_eq!(relabelled(Err(DumpError::Kernel(-2))), Ok(Relabelled::Gone));
        assert_eq!(
            relabelled(Err(DumpError::Kernel(-1))),
            Err(DumpError::Kernel(-1))
        );
        assert_eq!(
            relabelled(Err(DumpError::Send(28))),
            Err(DumpError::Send(28))
        );
    }
}
