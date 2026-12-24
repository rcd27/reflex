//! ЧИСТАЯ ГРАММАТИКА SOCKS5 UDP (RFC 1928, §7) — заголовок датаграммы `UDP ASSOCIATE`.
//!
//! # Зачем отдельно от сокета
//!
//! Датаграмма `UDP ASSOCIATE` идёт не голой, а С ЗАГОЛОВКОМ, называющим настоящего адресата
//! (`DST.ADDR`/`DST.PORT`). Разбор заголовка — байты в байты, без сети и без сокета: держать его
//! вместе с сокетом значило бы проверять смещения только живым прокси, а ошибиться в них легче
//! всего именно там.
//!
//! # Грамматика полная, решения — у потребителя
//!
//! Все три вида адреса (§5) разбираются: IPv4 и IPv6 — в [`Datagram`](Decapsulated::Datagram),
//! домен — в [`Named`](Decapsulated::Named). Что делать с доменом, решает тот, кто читает: клиент,
//! назвавший цель адресом, вправе считать ответ доменом чужим протоколом, а сервер, к которому
//! клиент пришёл с именем, — нет. Грамматика, решившая за обоих, решила бы за одного неверно.
//!
//! # Отказ разбора — двумя исходами, а не одним `Option`
//!
//! [`Fragmented`](Decapsulated::Fragmented) и [`Malformed`](Decapsulated::Malformed) — РАЗНЫЕ
//! вещи, хотя обе «не датаграмма». Фрагмент (`FRAG ≠ 0`) — законный на проводе случай, которого
//! грамматика не склеивает: склейка догадкой отдала бы кусок под видом целого пакета. `Malformed`
//! — заголовок, который нельзя прочесть (обрезан, неизвестный вид адреса, имя не UTF-8). Смешать
//! их значило бы вернуть причину потери в догадку вызывающего.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use crate::socks5::{ATYP_DOMAIN, ATYP_V4, ATYP_V6};

/// ЗАВЕРНУТЬ ДАТАГРАММУ для `UDP ASSOCIATE`: `RSV(2)=0 FRAG(1)=0 ATYP DST.ADDR DST.PORT DATA`.
///
/// `FRAG` всегда ноль — фрагментацию посредники почти поголовно не поддерживают, а датаграмма и так
/// помещается в один UDP-пакет.
pub fn encapsulated(target: impl Into<SocketAddr>, payload: &[u8]) -> Vec<u8> {
    let target = target.into();
    let address: Vec<u8> = match target {
        SocketAddr::V4(v4) => [&[ATYP_V4][..], &v4.ip().octets()].concat(),
        SocketAddr::V6(v6) => [&[ATYP_V6][..], &v6.ip().octets()].concat(),
    };
    [0x00, 0x00, 0x00]
        .into_iter()
        .chain(address)
        .chain(target.port().to_be_bytes())
        .chain(payload.iter().copied())
        .collect()
}

/// РЕЗУЛЬТАТ РАЗБОРА ответа `UDP ASSOCIATE`: кто прислал и что, либо названная причина отказа.
///
/// Три формы вместо `Option<(SocketAddr, &[u8])>` — см. докблок модуля: `Fragmented` и
/// `Malformed` требуют РАЗНОГО лечения у вызывающего, и не различать их значило бы решить это
/// молча за него.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decapsulated<'a> {
    /// Заголовок цел, адрес — IPv4 или IPv6. `payload` — срез хвоста ВХОДНОЙ датаграммы, без
    /// копии: копия на каждый пакет — аллокация в горячем пути.
    Datagram { from: SocketAddr, payload: &'a [u8] },
    /// Заголовок цел, адресат назван доменом (ATYP 3).
    Named {
        host: &'a str,
        port: u16,
        payload: &'a [u8],
    },
    /// `FRAG ≠ 0`: датаграмма — часть более крупной, которую мы не склеиваем.
    Fragmented,
    /// Заголовок нельзя прочесть: обрезан, неизвестный вид адреса, имя не UTF-8.
    Malformed,
}

/// РАЗВЕРНУТЬ ОТВЕТ `UDP ASSOCIATE`.
///
/// `RSV` не проверяется отдельно: RFC требует нулей, но эти два байта ни на что не влияют дальше
/// — заголовок с мусорным `RSV`, но осмысленными `FRAG`/`ATYP`/адресом, разбирается так же, как
/// с нулевым. Судить о содержимом по резерву,
/// который никто не читает, — ложная строгость. Это СОЗНАТЕЛЬНОЕ отступление от буквы RFC 1928
/// (там `RSV = 0x0000` предписан), названное здесь явно, а не молчаливое послабление.
///
/// Ветки — по `Option<[u8; 2]>` (`FRAG`, `ATYP`), а не по `Option<&[u8]>`: exhaustiveness-чекер
/// доказывает покрытие ПО ТИПУ по каждому из 256×256 значений байтовой пары, `None` — ровно
/// случай «в датаграмме нет этих двух байт». Катч-всё именем вместо этого стоял бы за `None`, но
/// синтаксически ловил бы и `Some` любой длины — сила проверки держалась бы на тесте, не на типе.
pub fn decapsulated(datagram: &[u8]) -> Decapsulated<'_> {
    match datagram
        .get(2..4)
        .and_then(|frag_atyp| <[u8; 2]>::try_from(frag_atyp).ok())
    {
        Some([0, ATYP_V4]) => v4_datagram(datagram).unwrap_or(Decapsulated::Malformed),
        Some([0, ATYP_V6]) => v6_datagram(datagram).unwrap_or(Decapsulated::Malformed),
        Some([0, ATYP_DOMAIN]) => named_datagram(datagram).unwrap_or(Decapsulated::Malformed),
        Some([0, _unknown_atyp]) => Decapsulated::Malformed,
        Some([_nonzero_frag, _any_atyp]) => Decapsulated::Fragmented,
        None => Decapsulated::Malformed,
    }
}

/// `DST.ADDR`/`DST.PORT` вида IPv4 (ATYP 1): четыре байта адреса и два байта порта сразу за ними.
fn v4_datagram(datagram: &[u8]) -> Option<Decapsulated<'_>> {
    let octets: [u8; 4] = datagram.get(4..8)?.try_into().ok()?;
    let port = u16::from_be_bytes(datagram.get(8..10)?.try_into().ok()?);
    let payload = datagram.get(10..)?;
    Some(Decapsulated::Datagram {
        from: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(octets), port)),
        payload,
    })
}

/// `DST.ADDR`/`DST.PORT` вида домен (ATYP 3): байт длины, имя этой длины, два байта порта.
fn named_datagram(datagram: &[u8]) -> Option<Decapsulated<'_>> {
    let len = usize::from(*datagram.get(4)?);
    let host = std::str::from_utf8(datagram.get(5..5 + len)?).ok()?;
    let port = u16::from_be_bytes(datagram.get(5 + len..7 + len)?.try_into().ok()?);
    let payload = datagram.get(7 + len..)?;
    Some(Decapsulated::Named {
        host,
        port,
        payload,
    })
}

/// `DST.ADDR`/`DST.PORT` вида IPv6 (ATYP 4): шестнадцать байт адреса и два байта порта.
fn v6_datagram(datagram: &[u8]) -> Option<Decapsulated<'_>> {
    let octets: [u8; 16] = datagram.get(4..20)?.try_into().ok()?;
    let port = u16::from_be_bytes(datagram.get(20..22)?.try_into().ok()?);
    let payload = datagram.get(22..)?;
    Some(Decapsulated::Datagram {
        from: SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(octets), port, 0, 0)),
        payload,
    })
}
