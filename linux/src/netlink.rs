//! Обход и сборка TLV netlink — общие для ctnetlink и очереди. Одно место: два обхода одних байтов
//! разошлись бы молча при зелёной сборке (тот же шов, что и один чеканщик `CTA_*`).

const ATTR_HDR: usize = 4;
const NESTED: u16 = 0x8000;

// Универсальные типы netlink-сообщений — общие для ctnetlink и очереди (дважды объявленные,
// разошлись бы молча, потому здесь, к остальному netlink-словарю).
pub(crate) const NLMSG_ERROR: u16 = 2;
#[cfg(any(feature = "conntrack", feature = "nfqueue"))]
pub(crate) const NLMSG_DONE: u16 = 3;

/// Errno последнего системного вызова — общий для всех netlink-дверей (дамп, очередь). Один дом,
/// как у `NLMSG_*`: тот же однострочник в двух сокетах — повод для второй копии исчез.
pub(crate) fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

pub(crate) const fn aligned(len: usize) -> usize {
    (len + 3) & !3
}

pub(crate) fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    bytes
        .get(at..at + 2)
        .map(|two| u16::from_ne_bytes([two[0], two[1]]))
}

#[cfg(any(feature = "conntrack", feature = "nfqueue"))]
pub(crate) fn be16_at(bytes: &[u8], at: usize) -> Option<u16> {
    bytes
        .get(at..at + 2)
        .map(|two| u16::from_be_bytes([two[0], two[1]]))
}

#[cfg(any(feature = "conntrack", feature = "nfqueue"))]
pub(crate) fn be32_at(bytes: &[u8], at: usize) -> Option<u32> {
    bytes
        .get(at..at + 4)
        .map(|four| u32::from_be_bytes([four[0], four[1], four[2], four[3]]))
}

#[cfg(any(feature = "conntrack", feature = "nfqueue"))]
pub(crate) fn be64_at(bytes: &[u8], at: usize) -> Option<u64> {
    bytes.get(at..at + 8).map(|eight| {
        u64::from_be_bytes([
            eight[0], eight[1], eight[2], eight[3], eight[4], eight[5], eight[6], eight[7],
        ])
    })
}

pub(crate) fn i32_at(bytes: &[u8], at: usize) -> Option<i32> {
    bytes
        .get(at..at + 4)
        .map(|four| i32::from_ne_bytes([four[0], four[1], four[2], four[3]]))
}

pub(crate) fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    bytes
        .get(at..at + 4)
        .map(|four| u32::from_ne_bytes([four[0], four[1], four[2], four[3]]))
}

/// Заголовок сообщения netlink (`nlmsghdr`).
pub(crate) const HDR: usize = 16;

/// Порция ответа netlink: что в ней узнано и чем она кончилась.
#[cfg(any(feature = "conntrack", feature = "nfqueue"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Portion<T> {
    More(Vec<T>),
    Done(Vec<T>),
    Failed(i32),
}

/// Обход сообщений порции — ОДИН на все двери: дамп conntrack и вопросы маршрутизатору читают одни
/// и те же границы, и две копии обхода разошлись бы на обрыве молча. Тотален по построению: обрыв
/// на любой границе прекращает обход, не уводит указатель в мусор. `NLMSG_ERROR` с нулём —
/// подтверждение, а не отказ. `pick` видит тип сообщения и тело без заголовка; чего не узнал —
/// пропускается.
#[cfg(any(feature = "conntrack", feature = "nfqueue"))]
pub(crate) fn portion_of<T>(buffer: &[u8], pick: impl Fn(u16, &[u8]) -> Option<T>) -> Portion<T> {
    fn walk<T>(rest: &[u8], so_far: Vec<T>, pick: &dyn Fn(u16, &[u8]) -> Option<T>) -> Portion<T> {
        match (u32_at(rest, 0).map(|len| len as usize), u16_at(rest, 4)) {
            (Some(len), Some(kind)) if len >= HDR && len <= rest.len() => match kind {
                NLMSG_DONE => Portion::Done(so_far),
                NLMSG_ERROR => match i32_at(rest, HDR) {
                    Some(0) => Portion::Done(so_far),
                    Some(code) => Portion::Failed(code),
                    None => Portion::Failed(0),
                },
                _record => walk(
                    rest.get(aligned(len)..).unwrap_or(&[]),
                    so_far
                        .into_iter()
                        .chain(rest.get(HDR..len).and_then(|body| pick(kind, body)))
                        .collect(),
                    pick,
                ),
            },
            (Some(_), _) | (None, _) => Portion::More(so_far),
        }
    }
    walk(buffer, Vec::new(), &pick)
}

/// Из прочитанного — только ответ на просьбу `seq`: ядро повторяет в ответе её номер. Сообщение с
/// чужим номером — хвост прерванного дампа или подтверждение прежней просьбы; прочитанное как своё,
/// оно кончило бы дамп раньше времени или отдало бы чужой отказ (nevod#395). Обрыв на хвосте
/// остаётся как есть: что он значит, решает обход порции.
#[cfg(feature = "conntrack")]
pub(crate) fn answering(buffer: &[u8], seq: u32) -> Vec<u8> {
    std::iter::successors(Some(buffer), |rest| {
        u32_at(rest, 0)
            .map(|len| len as usize)
            .filter(|len| *len >= HDR && *len <= rest.len())
            .and_then(|len| rest.get(aligned(len).min(rest.len())..))
            .filter(|next| !next.is_empty())
    })
    .flat_map(|rest| {
        match (u32_at(rest, 0).map(|len| len as usize), u32_at(rest, 8)) {
            (Some(len), Some(theirs)) if len >= HDR && len <= rest.len() => match theirs == seq {
                true => rest.get(..aligned(len).min(rest.len())).unwrap_or(&[]),
                false => &[],
            },
            (_, _) => rest,
        }
        .iter()
        .copied()
    })
    .collect()
}

/// Обход TLV одного уровня. Длина в заголовке включает его самого; короче заголовка — обрыв, обход
/// прекращается, а не пропускает байты наугад.
#[cfg(any(test, feature = "conntrack", feature = "nfqueue"))]
pub(crate) struct Attrs<'a> {
    rest: &'a [u8],
}

#[cfg(any(test, feature = "conntrack", feature = "nfqueue"))]
impl<'a> Iterator for Attrs<'a> {
    type Item = (u16, &'a [u8]);

    /// Выход один, и он гасит остаток: фьюзность держится тем, что отказ проходит ЕДИНСТВЕННОЙ
    /// веткой. Уйди обрыв через `?`, не тронув `self.rest`, — итератор вернул бы `None`, а на
    /// следующем шаге снова `Some` с теми же байтами.
    fn next(&mut self) -> Option<(u16, &'a [u8])> {
        match (u16_at(self.rest, 0), u16_at(self.rest, 2)) {
            (Some(len), Some(kind)) => match self.rest.get(ATTR_HDR..len as usize) {
                Some(body) => {
                    self.rest = self.rest.get(aligned(len as usize)..).unwrap_or(&[]);
                    Some((kind & !NESTED, body))
                }
                None => {
                    self.rest = &[];
                    None
                }
            },
            (Some(_), _) | (None, _) => {
                self.rest = &[];
                None
            }
        }
    }
}

#[cfg(any(test, feature = "conntrack", feature = "nfqueue"))]
pub(crate) fn attrs(body: &[u8]) -> Attrs<'_> {
    Attrs { rest: body }
}

/// Один атрибут: заголовок и тело, выровненные до четырёх. Длина в заголовке паддинг НЕ считает —
/// эта разница стоила апстриму `nfq` отдельного исправления, и обход выше её ждёт.
///
/// Сборка — путь ЗАПИСИ: вердикт и конфигурация очереди, а с 14.09.2026 и забвение записи conntrack
/// (`Dump::forget`), потому под обеими фичами.
/// `test` — чтобы законы обратимости жили в этом же модуле.
#[cfg(any(test, feature = "nfqueue", feature = "conntrack", feature = "nftables"))]
pub(crate) fn tlv(kind: u16, body: &[u8]) -> Vec<u8> {
    let len = (ATTR_HDR + body.len()) as u16;
    len.to_ne_bytes()
        .into_iter()
        .chain(kind.to_ne_bytes())
        .chain(body.iter().copied())
        .chain(std::iter::repeat_n(0u8, aligned(body.len()) - body.len()))
        .collect()
}

/// Вложенный атрибут — тот же TLV с объявленной вложенностью (бит снимается на чтении в [`Attrs`]).
#[cfg(any(test, feature = "nfqueue", feature = "conntrack", feature = "nftables"))]
pub(crate) fn nested(kind: u16, body: &[u8]) -> Vec<u8> {
    tlv(kind | NESTED, body)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Длина в заголовке атрибута считает заголовок и тело, но НЕ паддинг: у ядра эта разница
    /// стоила апстриму крейта `nfq` отдельного исправления (июнь 2026).
    #[test]
    fn attribute_length_excludes_padding() {
        let built = tlv(7, &[0xAA, 0xBB, 0xCC]);
        assert_eq!(built.len(), 8, "тело выровнено до четырёх");
        assert_eq!(u16_at(&built, 0), Some(7), "длина = 4 заголовка + 3 тела");
        assert_eq!(u16_at(&built, 2), Some(7), "тип на месте");
        assert_eq!(&built[4..7], &[0xAA, 0xBB, 0xCC]);
    }

    /// Сборка и обход — обратны друг другу.
    #[test]
    fn built_attributes_read_back() {
        let body: Vec<u8> = tlv(1, &[1, 2, 3]).into_iter().chain(tlv(2, &[4])).collect();
        let read: Vec<(u16, Vec<u8>)> = attrs(&body).map(|(k, v)| (k, v.to_vec())).collect();
        assert_eq!(read, vec![(1, vec![1, 2, 3]), (2, vec![4])]);
    }

    /// Бит вложенности снимается на чтении: тип атрибута называет предмет, не форму.
    #[test]
    fn nested_bit_is_stripped_on_read() {
        let inner = tlv(3, &[9]);
        let body = nested(5, &inner);
        let read: Vec<u16> = attrs(&body).map(|(k, _)| k).collect();
        assert_eq!(read, vec![5], "тип без бита 0x8000");
    }

    /// Сообщение netlink с номером `seq` и типом `kind`, тело — `body`.
    #[cfg(feature = "conntrack")]
    fn message(kind: u16, seq: u32, body: &[u8]) -> Vec<u8> {
        let len = (HDR + body.len()) as u32;
        len.to_ne_bytes()
            .into_iter()
            .chain(kind.to_ne_bytes())
            .chain(0u16.to_ne_bytes())
            .chain(seq.to_ne_bytes())
            .chain(0u32.to_ne_bytes())
            .chain(body.iter().copied())
            .chain(std::iter::repeat_n(0u8, aligned(body.len()) - body.len()))
            .collect()
    }

    /// Чужой ответ вырезается, свой остаётся целиком и в порядке: подтверждение прежней просьбы
    /// перед дампом не кончает дамп, хвост прерванного дампа не дописывается в новый.
    #[cfg(feature = "conntrack")]
    #[test]
    fn only_the_answer_to_this_request_remains() {
        let stale_ack = message(NLMSG_ERROR, 3, &0i32.to_ne_bytes());
        let stale_done = message(NLMSG_DONE, 1, &[0; 4]);
        let mine = message(0x100, 9, &[1, 2, 3]);
        let mine_done = message(NLMSG_DONE, 9, &[0; 4]);
        let read = [
            stale_ack.clone(),
            mine.clone(),
            stale_done,
            mine_done.clone(),
        ]
        .concat();
        assert_eq!(answering(&read, 9), [mine, mine_done].concat());
        assert_eq!(answering(&stale_ack, 9), Vec::<u8>::new());
    }

    /// Обрыв на хвосте не теряется и не выдумывается: обход порции видит его и ждёт продолжения.
    #[cfg(feature = "conntrack")]
    #[test]
    fn a_torn_tail_survives_the_filter() {
        let mine = message(0x100, 9, &[1, 2, 3]);
        let torn = &message(0x100, 9, &[4; 8])[..10];
        let read = [mine.as_slice(), torn].concat();
        assert_eq!(answering(&read, 9), read);
        assert_eq!(answering(&[], 9), Vec::<u8>::new());
    }

    /// Обрыв гасит обход целиком: фьюзность держит единственная ветка отказа.
    #[test]
    fn truncated_attribute_stops_the_walk() {
        let mut body = tlv(1, &[1, 2, 3, 4, 5, 6]);
        body.truncate(6);
        assert_eq!(attrs(&body).count(), 0);
    }
}
