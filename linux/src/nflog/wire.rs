//! Сборка и разбор сообщений NFNL_SUBSYS_ULOG — БЕЗ СОКЕТА: чистые байты, IO живёт у
//! [`super::LogSocket`]. Числа и раскладка — `include/uapi/linux/netfilter/nfnetlink_log.h`.
//!
//! Один чеканщик: `NFULA_CT` разбирается `conntrack::view_of`, как `NFQA_CT` у очереди, — своего
//! обхода `CTA_*` журнал не отращивает. Обход сообщений и атрибутов — общий (`crate::netlink`).

use crate::conntrack::{view_of, CtView};
use crate::netlink::{attrs, be32_at, portion_of, tlv, Portion};

const NFNL_SUBSYS_ULOG: u16 = 4;
const NFULNL_MSG_PACKET: u16 = 0;
const NFULNL_MSG_CONFIG: u16 = 1;

const NFULA_PACKET_HDR: u16 = 1;
const NFULA_MARK: u16 = 2;
const NFULA_IFINDEX_INDEV: u16 = 4;
const NFULA_IFINDEX_OUTDEV: u16 = 5;
const NFULA_PAYLOAD: u16 = 9;
const NFULA_PREFIX: u16 = 10;
const NFULA_UID: u16 = 11;
const NFULA_SEQ: u16 = 12;
const NFULA_GID: u16 = 14;
const NFULA_CT: u16 = 18;

const NFULA_CFG_CMD: u16 = 1;
const NFULA_CFG_MODE: u16 = 2;
const NFULA_CFG_QTHRESH: u16 = 5;
const NFULA_CFG_FLAGS: u16 = 6;

const NFULNL_CFG_CMD_BIND: u8 = 1;
const NFULNL_COPY_PACKET: u8 = 2;
const NFULNL_CFG_F_SEQ: u16 = 0x0001;
const NFULNL_CFG_F_CONNTRACK: u16 = 0x0004;

const NLM_F_REQUEST: u16 = 0x001;
const NLM_F_ACK: u16 = 0x004;
const NLMSG_HDR: usize = 16;
const NFGEN: usize = 4;

/// Крюк netfilter, на котором снята копия (`NF_INET_*`). По нему читается, откуда пакет: местный
/// сокет (`Output`) или пришёл снаружи (`Prerouting`, `Forward`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hook {
    Prerouting,
    Input,
    Forward,
    Output,
    Postrouting,
    /// Крюк вне `NF_INET_*` (мост, `ingress`) — число как есть.
    Other(u8),
}

impl Hook {
    fn of(number: u8) -> Hook {
        match number {
            0 => Hook::Prerouting,
            1 => Hook::Input,
            2 => Hook::Forward,
            3 => Hook::Output,
            4 => Hook::Postrouting,
            other => Hook::Other(other),
        }
    }
}

/// Копия пакета и факты ядра о нём в момент копии. Поля необязательны потому, что необязательны
/// атрибуты: `uid`/`gid` ядро кладёт, только когда у пакета есть местный сокет, `indev` — когда
/// пакет пришёл с интерфейса, `ct` — когда группа просила `CONNTRACK` и ядро умеет его приложить.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Copy {
    /// Номер копии в группе (`NFULA_SEQ`). Дыра в номерах — потерянные копии (так считает их b4,
    /// `nflog.go`, `noteSeq`).
    pub seq: Option<u32>,
    pub hook: Option<Hook>,
    pub indev: Option<u32>,
    pub outdev: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub mark: Option<u32>,
    /// Начало пакета от IP-заголовка, не длиннее заказанного `copy_range`.
    pub payload: Vec<u8>,
    pub ct: Option<CtView>,
    /// Префикс правила, снявшего копию (`log prefix "…"`, `NFULA_PREFIX`): так правило говорит, ЧТО
    /// оно узнало в пакете — например, что пакет отправил процесс выхода (`socket cgroupv2`), чего
    /// сама копия не несёт.
    pub prefix: Option<String>,
}

/// Копия вместе с сообщением ядра, из которого разобрана: `nfgenmsg` и атрибуты — ровно кадр
/// `LINKTYPE_NFLOG`. Собирается только разбором, оттого копия из кадра есть та же копия ПО
/// ПОСТРОЕНИЮ: писатель записи кладёт в файл то, что ядро сказало, а не пересказ разобранного
/// (вид conntrack, например, берёт из `NFULA_CT` не всё).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Framed {
    copy: Copy,
    frame: Vec<u8>,
}

impl Framed {
    /// Кадр — в копию с кадром. Короче `nfgenmsg` — не копия.
    pub fn of(frame: &[u8]) -> Option<Framed> {
        frame.get(NFGEN..).map(|attributes| Framed {
            copy: copy_of(attributes),
            frame: frame.to_vec(),
        })
    }

    pub fn copy(&self) -> &Copy {
        &self.copy
    }

    /// Сообщение ядра как оно пришло — для записи.
    pub fn frame(&self) -> &[u8] {
        &self.frame
    }

    pub fn into_copy(self) -> Copy {
        self.copy
    }
}

/// Что пришло из группы. Исходы ядра (`Done`/`Failed`) отдельно от копий — по образцу очереди.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Logged {
    Copies(Vec<Framed>),
    Done(Vec<Framed>),
    Failed(i32),
}

/// Сообщение конфигурации группы `group`: заголовок netlink с просьбой подтвердить, `nfgenmsg`
/// (группа — в `res_id`, сетевой порядок) и атрибуты.
fn config(group: u16, seq: u32, body: &[u8]) -> Vec<u8> {
    let total = NLMSG_HDR + NFGEN + body.len();
    let kind = (NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_CONFIG;
    (total as u32)
        .to_ne_bytes()
        .into_iter()
        .chain(kind.to_ne_bytes())
        .chain((NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes())
        .chain(seq.to_ne_bytes())
        // pid: автопривязка ядром.
        .chain(0u32.to_ne_bytes())
        // family = AF_UNSPEC, version = NFNETLINK_V0.
        .chain([0, 0])
        .chain(group.to_be_bytes())
        .chain(body.iter().copied())
        .collect()
}

/// Привязать группу (`NFULNL_CFG_CMD_BIND`).
pub fn bind_request(group: u16, seq: u32) -> Vec<u8> {
    config(group, seq, &tlv(NFULA_CFG_CMD, &[NFULNL_CFG_CMD_BIND]))
}

/// Копировать пакет до `copy_range` байт и отдавать каждую копию сразу (`QTHRESH = 1`): ядро иначе
/// копит пачку до сотни копий или секунды. Канон b4 (`nflog.go`, `modeMessage`).
pub fn mode_request(group: u16, seq: u32, copy_range: u32) -> Vec<u8> {
    let mode: Vec<u8> = copy_range
        .to_be_bytes()
        .into_iter()
        .chain([NFULNL_COPY_PACKET, 0])
        .collect();
    let body: Vec<u8> = tlv(NFULA_CFG_MODE, &mode)
        .into_iter()
        .chain(tlv(NFULA_CFG_QTHRESH, &1u32.to_be_bytes()))
        .collect();
    config(group, seq, &body)
}

/// Что приложить к копии сверх пакета. Сумма, не флаг: ядро без склейки `nf_conntrack` с nfnetlink
/// отказывает в `CONNTRACK`, и группа живёт без него — это другой режим с другим ключом склейки.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attach {
    /// Номер копии и запись conntrack.
    SeqAndConntrack,
    /// Только номер копии: склейка с conntrack — по кортежу из самого пакета.
    Seq,
}

/// Флаги группы.
pub fn flags_request(group: u16, seq: u32, attach: Attach) -> Vec<u8> {
    let flags = match attach {
        Attach::SeqAndConntrack => NFULNL_CFG_F_SEQ | NFULNL_CFG_F_CONNTRACK,
        Attach::Seq => NFULNL_CFG_F_SEQ,
    };
    config(group, seq, &tlv(NFULA_CFG_FLAGS, &flags.to_be_bytes()))
}

/// Разбор буфера ядра: копии, подтверждения и отказы. Сообщения не журнала (чужой подсистемы) не
/// копии и пропускаются.
pub fn logged_of(buffer: &[u8]) -> Logged {
    let packet = (NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_PACKET;
    match portion_of(buffer, |kind, body| match kind == packet {
        true => Framed::of(body),
        false => None,
    }) {
        Portion::More(copies) => Logged::Copies(copies),
        Portion::Done(copies) => Logged::Done(copies),
        Portion::Failed(code) => Logged::Failed(code),
    }
}

/// Копия из кадра записи `LINKTYPE_NFLOG` (`tcpdump -i nflog:N`): это сообщение ядра без
/// заголовка netlink — `nfgenmsg` и те же атрибуты. Разбор тот же, что у сокета: второй читатель
/// одних байтов разошёлся бы с первым молча. Короче `nfgenmsg` — не копия.
pub fn recorded(frame: &[u8]) -> Option<Copy> {
    Framed::of(frame).map(Framed::into_copy)
}

/// Атрибуты одной копии. Свёртка: незнакомые атрибуты пропускаются — ядро новее нас вправе
/// приложить больше.
fn copy_of(body: &[u8]) -> Copy {
    let empty = Copy {
        seq: None,
        hook: None,
        indev: None,
        outdev: None,
        uid: None,
        gid: None,
        mark: None,
        payload: Vec::new(),
        ct: None,
        prefix: None,
    };
    attrs(body).fold(empty, |copy, (kind, value)| match kind {
        // Строка ядра с завершающим нулём; не UTF-8 — не наш префикс.
        NFULA_PREFIX => Copy {
            prefix: value
                .split(|byte| *byte == 0)
                .next()
                .and_then(|bytes| std::str::from_utf8(bytes).ok())
                .filter(|text| !text.is_empty())
                .map(str::to_owned),
            ..copy
        },
        NFULA_PACKET_HDR => Copy {
            hook: value.get(2).copied().map(Hook::of),
            ..copy
        },
        NFULA_MARK => Copy {
            mark: be32_at(value, 0),
            ..copy
        },
        NFULA_IFINDEX_INDEV => Copy {
            indev: be32_at(value, 0),
            ..copy
        },
        NFULA_IFINDEX_OUTDEV => Copy {
            outdev: be32_at(value, 0),
            ..copy
        },
        NFULA_PAYLOAD => Copy {
            payload: value.to_vec(),
            ..copy
        },
        NFULA_UID => Copy {
            uid: be32_at(value, 0),
            ..copy
        },
        NFULA_GID => Copy {
            gid: be32_at(value, 0),
            ..copy
        },
        NFULA_SEQ => Copy {
            seq: be32_at(value, 0),
            ..copy
        },
        NFULA_CT => Copy {
            ct: Some(view_of(value)),
            ..copy
        },
        _unknown => copy,
    })
}

/// Сколько копий потеряно между предыдущим номером и пришедшим. Номер 32-битный и идёт по кругу:
/// разница считается с обёрткой, а «назад» (переставленная или повторная копия) — не потеря.
pub fn missed(previous: Option<u32>, seq: u32) -> u32 {
    match previous {
        None => 0,
        Some(before) => {
            let gap = seq.wrapping_sub(before).wrapping_sub(1);
            match gap < u32::MAX / 2 {
                true => gap,
                false => 0,
            }
        }
    }
}

/// `nfulnl_msg_packet_hdr` с крюком `hook` — для сборки копий в тестах.
#[cfg(test)]
pub(crate) fn packet_hdr(hook: u8) -> Vec<u8> {
    // hw_protocol be16 (IPv4), hook u8, _pad u8.
    0x0800u16
        .to_be_bytes()
        .into_iter()
        .chain([hook, 0])
        .collect()
}

/// Кадр копии с номером `seq` (или без номера) — для тестов приёма.
#[cfg(test)]
pub(crate) fn numbered_frame(seq: Option<u32>) -> Vec<u8> {
    [2, 0, 0, 7]
        .into_iter()
        .chain(
            seq.into_iter()
                .flat_map(|seq| tlv(NFULA_SEQ, &seq.to_be_bytes())),
        )
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::{be16_at, u16_at, u32_at};

    /// Копия в том виде, в каком её отдаёт ядро: заголовок netlink, `nfgenmsg`, атрибуты.
    fn kernel_copy(attributes: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let body: Vec<u8> = attributes
            .iter()
            .flat_map(|(kind, value)| tlv(*kind, value))
            .collect();
        let total = NLMSG_HDR + NFGEN + body.len();
        let kind = (NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_PACKET;
        (total as u32)
            .to_ne_bytes()
            .into_iter()
            .chain(kind.to_ne_bytes())
            .chain(0u16.to_ne_bytes())
            .chain(0u32.to_ne_bytes())
            .chain(0u32.to_ne_bytes())
            .chain([2, 0])
            .chain(7u16.to_be_bytes())
            .chain(body)
            .collect()
    }

    /// Копии буфера без кадров.
    fn copies_of(logged: Logged) -> Vec<Copy> {
        match logged {
            Logged::Copies(framed) => framed.into_iter().map(Framed::into_copy).collect(),
            other => panic!("ждали копии, пришло {other:?}"),
        }
    }

    /// Местный пакет на крюке `output`: владелец сокета, выходной интерфейс, номер, голова.
    #[test]
    fn a_local_copy_carries_its_owner_and_way_out() {
        let buffer = kernel_copy(&[
            (NFULA_PACKET_HDR, packet_hdr(3)),
            (NFULA_IFINDEX_OUTDEV, 2u32.to_be_bytes().to_vec()),
            (NFULA_UID, 1000u32.to_be_bytes().to_vec()),
            (NFULA_GID, 1000u32.to_be_bytes().to_vec()),
            (NFULA_SEQ, 41u32.to_be_bytes().to_vec()),
            (NFULA_PAYLOAD, vec![0x45, 0, 0, 40]),
        ]);
        assert_eq!(
            copies_of(logged_of(&buffer)),
            vec![Copy {
                seq: Some(41),
                hook: Some(Hook::Output),
                indev: None,
                outdev: Some(2),
                uid: Some(1000),
                gid: Some(1000),
                mark: None,
                payload: vec![0x45, 0, 0, 40],
                ct: None,
                prefix: None,
            }]
        );
    }

    /// Префикс правила едет с копией: ядро кладёт строку с завершающим нулём (`log prefix`).
    #[test]
    fn a_copy_carries_the_prefix_of_its_rule() {
        let buffer = kernel_copy(&[
            (NFULA_PACKET_HDR, packet_hdr(3)),
            (NFULA_PREFIX, b"exit:privoxy\0".to_vec()),
            (NFULA_PAYLOAD, vec![0x45, 0, 0, 40]),
        ]);
        let copies = copies_of(logged_of(&buffer));
        assert_eq!(copies[0].prefix.as_deref(), Some("exit:privoxy"));
        let bare = kernel_copy(&[(NFULA_PACKET_HDR, packet_hdr(3))]);
        assert_eq!(copies_of(logged_of(&bare))[0].prefix, None);
    }

    /// Пересланный пакет: сокета нет, есть входной интерфейс — так виден сервис из другого
    /// сетевого пространства (контейнер, user+net ns роутера) и клиент LAN.
    #[test]
    fn a_forwarded_copy_carries_where_it_came_from() {
        let buffer = kernel_copy(&[
            (NFULA_PACKET_HDR, packet_hdr(2)),
            (NFULA_IFINDEX_INDEV, 9u32.to_be_bytes().to_vec()),
            (NFULA_IFINDEX_OUTDEV, 2u32.to_be_bytes().to_vec()),
        ]);
        let copies = copies_of(logged_of(&buffer));
        assert_eq!(copies.len(), 1);
        assert_eq!(copies[0].hook, Some(Hook::Forward));
        assert_eq!((copies[0].indev, copies[0].uid), (Some(9), None));
    }

    /// Несколько копий в одном буфере — обычное дело; незнакомый атрибут не рвёт разбор.
    #[test]
    fn several_copies_and_an_unknown_attribute() {
        let one = kernel_copy(&[(NFULA_SEQ, 1u32.to_be_bytes().to_vec()), (99, vec![1, 2])]);
        let two = kernel_copy(&[(NFULA_SEQ, 2u32.to_be_bytes().to_vec())]);
        let buffer: Vec<u8> = one.into_iter().chain(two).collect();
        assert_eq!(
            copies_of(logged_of(&buffer))
                .iter()
                .map(|c| c.seq)
                .collect::<Vec<_>>(),
            vec![Some(1), Some(2)]
        );
    }

    /// ЗАКОН: разбор не зависит от границ буфера — разбор склейки двух буферов есть склейка
    /// разборов. Ядро вправе отдать любое число сообщений за один приём.
    #[test]
    fn parsing_does_not_depend_on_buffer_boundaries() {
        let messages: Vec<Vec<u8>> = (1u32..=4)
            .map(|seq| {
                kernel_copy(&[
                    (NFULA_SEQ, seq.to_be_bytes().to_vec()),
                    (NFULA_PAYLOAD, vec![0x45; seq as usize]),
                ])
            })
            .collect();
        let copies = |buffer: &[u8]| match logged_of(buffer) {
            Logged::Copies(framed) | Logged::Done(framed) => framed,
            Logged::Failed(code) => panic!("отказ {code}"),
        };
        let whole = copies(&messages.concat());
        (0..=messages.len()).for_each(|cut| {
            let (head, tail) = messages.split_at(cut);
            let parts: Vec<Framed> = copies(&head.concat())
                .into_iter()
                .chain(copies(&tail.concat()))
                .collect();
            assert_eq!(parts, whole, "граница после {cut}");
        });
    }

    /// ЗАКОН: копия из записи равна копии из сокета — `tcpdump -i nflog:N` и журнал невода читают
    /// одни и те же копии разными руками, и расхождение было бы ошибкой разбора, а не сети.
    #[test]
    fn a_recorded_copy_is_the_socket_copy() {
        let message = kernel_copy(&[
            (NFULA_PACKET_HDR, packet_hdr(3)),
            (NFULA_IFINDEX_OUTDEV, 2u32.to_be_bytes().to_vec()),
            (NFULA_UID, 1000u32.to_be_bytes().to_vec()),
            (NFULA_PAYLOAD, vec![0x45, 0, 0, 21, 7]),
        ]);
        let from_socket = copies_of(logged_of(&message));
        assert_eq!(
            recorded(&message[NLMSG_HDR..])
                .into_iter()
                .collect::<Vec<_>>(),
            from_socket
        );
    }

    /// ЗАКОН: кадр, отданный для записи, — сообщение ядра байт в байт, без заголовка netlink. Обратно
    /// он читается той же копией — запись невода и `tcpdump -i nflog:N` суть одно. Обезоружено:
    /// кадр без `nfgenmsg` или собранный заново из разобранного краснеет здесь.
    #[test]
    fn the_frame_is_what_the_kernel_said() {
        let message = kernel_copy(&[
            (NFULA_PACKET_HDR, packet_hdr(3)),
            (NFULA_UID, 1000u32.to_be_bytes().to_vec()),
            (NFULA_CT, tlv(12, &77u32.to_be_bytes())),
            (99, vec![1, 2, 3]),
            (NFULA_PAYLOAD, vec![0x45, 0, 0, 21, 7]),
        ]);
        let framed = match logged_of(&message) {
            Logged::Copies(framed) => framed,
            other => panic!("ждали копию, пришло {other:?}"),
        };
        assert_eq!(framed.len(), 1);
        assert_eq!(framed[0].frame(), &message[NLMSG_HDR..]);
        assert_eq!(recorded(framed[0].frame()).as_ref(), Some(framed[0].copy()));
    }

    /// Запись conntrack разбирается тем же чеканщиком, что у очереди и дампа.
    #[test]
    fn the_conntrack_record_is_read_by_the_one_reader() {
        // CTA_ID = 12, сетевой порядок.
        let ct = tlv(12, &77u32.to_be_bytes());
        let buffer = kernel_copy(&[(NFULA_CT, ct)]);
        match logged_of(&buffer) {
            Logged::Copies(copies) => {
                assert_eq!(copies[0].copy().ct.as_ref().map(|v| v.id), Some(77))
            }
            other => panic!("ждали копию, пришло {other:?}"),
        }
    }

    /// Конфигурация: тип ULOG/CONFIG, просьба подтвердить, группа в `res_id` сетевым порядком.
    #[test]
    fn a_config_message_names_the_group_and_asks_for_an_ack() {
        let built = bind_request(7, 3);
        assert_eq!(u32_at(&built, 0), Some(built.len() as u32));
        assert_eq!(u16_at(&built, 4), Some((4 << 8) | 1));
        assert_eq!(u16_at(&built, 6), Some(NLM_F_REQUEST | NLM_F_ACK));
        assert_eq!(be16_at(&built, NLMSG_HDR + 2), Some(7));
        assert_eq!(&built[NLMSG_HDR + NFGEN..], &tlv(NFULA_CFG_CMD, &[1])[..]);
    }

    /// Режим копии: `copy_range` сетевым порядком, режим «пакет», `QTHRESH = 1`.
    #[test]
    fn the_mode_asks_for_the_packet_at_once() {
        let built = mode_request(7, 4, 256);
        let read: Vec<(u16, Vec<u8>)> = attrs(&built[NLMSG_HDR + NFGEN..])
            .map(|(k, v)| (k, v.to_vec()))
            .collect();
        assert_eq!(
            read,
            vec![
                (NFULA_CFG_MODE, vec![0, 0, 1, 0, NFULNL_COPY_PACKET, 0]),
                (NFULA_CFG_QTHRESH, vec![0, 0, 0, 1]),
            ]
        );
    }

    /// Флаги — `u16` сетевым порядком; без conntrack остаётся только номер.
    #[test]
    fn flags_with_and_without_conntrack() {
        let read = |attach| -> Vec<u8> {
            attrs(&flags_request(7, 5, attach)[NLMSG_HDR + NFGEN..])
                .map(|(_, v)| v.to_vec())
                .collect::<Vec<_>>()
                .concat()
        };
        assert_eq!(read(Attach::SeqAndConntrack), vec![0, 5]);
        assert_eq!(read(Attach::Seq), vec![0, 1]);
    }

    /// Дыра в номерах — потерянные копии; первый номер, повтор и шаг назад потерь не объявляют,
    /// переход через круг — объявляет верно.
    #[test]
    fn a_gap_in_numbers_is_lost_copies() {
        assert_eq!(missed(None, 10), 0);
        assert_eq!(missed(Some(10), 11), 0);
        assert_eq!(missed(Some(10), 14), 3);
        assert_eq!(missed(Some(10), 10), 0);
        assert_eq!(missed(Some(10), 9), 0);
        assert_eq!(missed(Some(u32::MAX), 1), 1);
    }
}
