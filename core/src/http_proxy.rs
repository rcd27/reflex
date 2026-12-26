//! ГРАММАТИКА HTTP-ПРОКСИ (RFC 9110 §9.3.6, RFC 9112 §3.2) — сосед `socks5` по плоскости прокси:
//! байты и их разбор, сокеты — у края. Над TLS (HTTPS-прокси) грамматика та же: шифр меняет
//! провод, а не язык.
//!
//! Прокси от сервера происхождения отличает не порт и не заголовок, а СЕМАНТИКА ответа на
//! `CONNECT` ([`Verdict`]): метод понят — и туннель открыт, или просит аутентификацию, или не
//! дозвонился дальше; метод не понят — это не прокси.

use crate::target::Target;

/// Просьба о туннеле к `authority` (`хост:порт`, authority-form — только у `CONNECT`, §3.2.3).
pub fn connect_request(authority: &str) -> Vec<u8> {
    format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").into_bytes()
}

/// Что сказала строка статуса ответа.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Строка ещё не дошла до конца.
    More,
    /// Не HTTP: ответ начался не с `HTTP/1.x ` и трёх цифр.
    NotHttp,
    Code(u16),
}

/// Длиннее строка статуса не бывает у того, кто отвечает по-человечески: дальше ждать бессмысленно.
const LINE_MAX: usize = 256;

/// Строка статуса из начала ответа (§4 RFC 9112): `HTTP/1.x NNN …\r\n`.
pub fn status(reply: &[u8]) -> Status {
    const VERSION: &[u8] = b"HTTP/1.";
    let line_end = reply.windows(2).position(|pair| pair == b"\r\n");
    let seen = line_end.map_or(reply, |end| &reply[..end]);
    let prefix_ok = seen.iter().zip(VERSION).all(|(got, want)| got == want);
    match (prefix_ok, line_end, seen.len() > LINE_MAX) {
        (false, _, _) | (true, None, true) => Status::NotHttp,
        (true, None, false) => Status::More,
        (true, Some(_), _) => code_of(seen),
    }
}

fn code_of(line: &[u8]) -> Status {
    match line {
        [b'H', b'T', b'T', b'P', b'/', b'1', b'.', minor, b' ', d1, d2, d3, rest @ ..]
            if minor.is_ascii_digit()
                && [d1, d2, d3].iter().all(|d| d.is_ascii_digit())
                && rest.first().is_none_or(|&b| b == b' ') =>
        {
            Status::Code(
                [d1, d2, d3]
                    .iter()
                    .fold(0u16, |n, d| n * 10 + u16::from(**d - b'0')),
            )
        }
        _not_a_status => Status::NotHttp,
    }
}

/// Что код ответа на `CONNECT` говорит о том, кто ответил.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// 2xx — туннель открыт: сервер, туннеля не открывший, 2xx на `CONNECT` не отвечает (§9.3.6).
    Tunnel,
    /// 407 — аутентификация у прокси: этот код по определению говорит только прокси (§15.5.8).
    ProxyAuth,
    /// 502, 503, 504 — `CONNECT` понят, дальше не дозвонился. 502 и 504 по определению отвечает
    /// тот, кто «действует как шлюз или прокси» (§15.6.3, §15.6.5); 503 определением не связан, но
    /// им отвечают на несостоявшийся туннель Squid и privoxy, а сервер происхождения на `CONNECT`
    /// к чужому адресу отвечает отказом метода. Прокси с лежащим туннелем — всё ещё прокси.
    Unopened,
    /// Прочее (400, 403, 404, 405, 501…) — так отвечает и сервер происхождения, не понявший метода.
    NotProven,
}

pub fn verdict(code: u16) -> Verdict {
    match code {
        200..=299 => Verdict::Tunnel,
        407 => Verdict::ProxyAuth,
        502..=504 => Verdict::Unopened,
        _other => Verdict::NotProven,
    }
}

/// Что сказал запрос клиента (RFC 9112 §3): цель — в строке запроса или в `Host`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    /// Заголовки ещё не кончились.
    More,
    /// Не HTTP-запрос.
    NotHttp,
    /// `CONNECT` (authority-form, только у прокси): туннель к `target`; данные туннеля идут с
    /// `end`. Authority без порта — `None`: порт у `CONNECT` обязателен (RFC 9110 §9.3.6), и
    /// подставить его значило бы выдумать.
    Connect { target: Option<Target>, end: usize },
    /// Запрос к ресурсу: absolute-form (запрос к прокси) или origin-form с `Host` (§3.2). Адресат
    /// прокси — только у absolute-form: порт из URI, без него — порт схемы (RFC 9110 §4.2); у
    /// origin-form адресат — сервер, к которому соединились, и прокси он не назван.
    Resource {
        host: Option<String>,
        target: Option<Target>,
    },
}

/// Длиннее заголовков запроса не ждём: дальше это не голова, а тело.
pub const HEAD_MAX: usize = 8 * 1024;

/// Запрос клиента из начала потока: строка запроса и заголовки до пустой строки.
pub fn asked(glued: &[u8]) -> Asked {
    let method_ok = glued
        .iter()
        .take_while(|b| **b != b' ')
        .all(|b| b.is_ascii_uppercase());
    let head_end = glued.windows(4).position(|w| w == b"\r\n\r\n");
    match (method_ok, head_end, glued.len() > HEAD_MAX) {
        (false, _, _) | (true, None, true) => Asked::NotHttp,
        (true, None, false) => Asked::More,
        (true, Some(end), _) => std::str::from_utf8(&glued[..end])
            .ok()
            .map_or(Asked::NotHttp, |head| resolved(head, end + 4)),
    }
}

fn resolved(head: &str, end: usize) -> Asked {
    let lines: Vec<&str> = head.split("\r\n").collect();
    let line: Vec<&str> = lines
        .first()
        .map(|l| l.split(' ').collect())
        .unwrap_or_default();
    let header = |name: &str| {
        lines.iter().skip(1).find_map(|l| {
            l.split_once(':')
                .filter(|(key, _)| key.trim().eq_ignore_ascii_case(name))
                .map(|(_, value)| value.trim())
        })
    };
    match line.as_slice() {
        ["CONNECT", authority, version] if version.starts_with("HTTP/1.") => Asked::Connect {
            target: target_of(authority, None),
            end,
        },
        [_method, target, version] if version.starts_with("HTTP/1.") => {
            let absolute =
                [("http://", 80), ("https://", 443)]
                    .iter()
                    .find_map(|(scheme, port)| {
                        target
                            .strip_prefix(scheme)
                            .map(|rest| (rest.split('/').next().unwrap_or_default(), *port))
                    });
            Asked::Resource {
                host: absolute
                    .map(|(authority, _)| authority)
                    .or_else(|| header("host"))
                    .map(|authority| host_of(authority).to_owned())
                    .filter(|host| !host.is_empty()),
                target: absolute.and_then(|(authority, scheme)| target_of(authority, Some(scheme))),
            }
        }
        _other => Asked::NotHttp,
    }
}

/// Хост из authority: без `userinfo@` и без порта; IPv6 — без скобок.
fn host_of(authority: &str) -> &str {
    split(authority).0
}

/// Authority — хост (без `userinfo@`, IPv6 без скобок) и порт, если он написан.
fn split(authority: &str) -> (&str, Option<&str>) {
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    match hostport.strip_prefix('[') {
        Some(v6) => match v6.split_once(']') {
            Some((host, rest)) => (host, rest.strip_prefix(':')),
            None => (v6, None),
        },
        None => match hostport.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (hostport, None),
        },
    }
}

/// Адресат из authority: хост и написанный порт, иначе порт схемы `scheme`. Порт, который не
/// читается числом, — адресата нет, а не порт схемы: подставить его значило бы выдумать.
fn target_of(authority: &str, scheme: Option<u16>) -> Option<Target> {
    let (host, port) = split(authority);
    let port = match port {
        Some(written) => written.parse::<u16>().ok(),
        None => scheme,
    };
    port.filter(|_| !host.is_empty())
        .map(|port| Target::of(host, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `CONNECT` — адресат с его портом, данные туннеля — после пустой строки.
    #[test]
    fn a_connect_names_its_target_and_where_the_tunnel_starts() {
        let request =
            b"CONNECT static.xx.fbcdn.net:8443 HTTP/1.1\r\nHost: static.xx.fbcdn.net:8443\r\n\r\n";
        let glued: Vec<u8> = request.iter().copied().chain(*b"\x16\x03\x01").collect();
        assert_eq!(
            asked(&glued),
            Asked::Connect {
                target: Some(Target::Name {
                    name: "static.xx.fbcdn.net".into(),
                    port: 8443
                }),
                end: request.len()
            }
        );
    }

    /// Адресат `CONNECT` — каким его написал клиент: адрес остаётся адресом (Telegram зовёт
    /// `CONNECT 149.154.167.51:443`, имени нет нигде), IPv6 — без скобок; без порта и с порта
    /// не числом — адресата нет, а не 443 (nevod#395).
    #[test]
    fn a_connect_target_is_what_the_client_wrote() {
        let target = |authority: &str| match asked(
            format!("CONNECT {authority} HTTP/1.1\r\n\r\n").as_bytes(),
        ) {
            Asked::Connect { target, .. } => target,
            other => panic!("ждали CONNECT, пришло {other:?}"),
        };
        assert_eq!(
            target("149.154.167.51:443"),
            Some(Target::Address(([149, 154, 167, 51], 443).into()))
        );
        assert_eq!(
            target("[2001:db8::1]:5222"),
            Some(Target::Address(
                "[2001:db8::1]:5222".parse().expect("адрес")
            ))
        );
        assert_eq!(target("user:pw@a.example:80").map(|t| t.port()), Some(80));
        assert_eq!(target("a.example"), None);
        assert_eq!(target("a.example:https"), None);
        assert_eq!(target("[2001:db8::1]"), None);
        assert_eq!(target(":443"), None);
    }

    /// Запрос к прокси — хост из absolute-form; к серверу — из `Host`; IPv6 без скобок.
    #[test]
    fn a_resource_is_named_by_its_uri_or_host() {
        let named = |bytes: &[u8]| match asked(bytes) {
            Asked::Resource { host, .. } => host,
            other => panic!("ждали запрос к ресурсу, пришло {other:?}"),
        };
        assert_eq!(
            named(b"GET http://firefox-portal-detection.com/success.txt?ipv4 HTTP/1.1\r\nHost: x\r\n\r\n"),
            Some("firefox-portal-detection.com".into())
        );
        assert_eq!(
            named(b"GET /index.html HTTP/1.1\r\nUser-Agent: a\r\nhost: example.org:8080\r\n\r\n"),
            Some("example.org".into())
        );
        assert_eq!(
            named(b"GET / HTTP/1.0\r\nHost: [2001:db8::1]:80\r\n\r\n"),
            Some("2001:db8::1".into())
        );
        assert_eq!(named(b"GET / HTTP/1.0\r\n\r\n"), None);
    }

    /// Адресат прокси у запроса к ресурсу — только из absolute-form: порт из URI, без него — порт
    /// схемы; origin-form прокси ничего не называет.
    #[test]
    fn a_resource_names_a_target_only_in_absolute_form() {
        let target = |bytes: &[u8]| match asked(bytes) {
            Asked::Resource { target, .. } => target,
            other => panic!("ждали запрос к ресурсу, пришло {other:?}"),
        };
        assert_eq!(
            target(b"GET http://a.example/x HTTP/1.1\r\n\r\n").map(|t| t.port()),
            Some(80)
        );
        assert_eq!(
            target(b"GET https://a.example/x HTTP/1.1\r\n\r\n").map(|t| t.port()),
            Some(443)
        );
        assert_eq!(
            target(b"GET http://10.0.0.1:8080/ HTTP/1.1\r\n\r\n"),
            Some(Target::Address(([10, 0, 0, 1], 8080).into()))
        );
        assert_eq!(target(b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n"), None);
    }

    /// ЗАКОН: всякий префикс заголовков — «ещё»; чужой провод — не HTTP сразу.
    #[test]
    fn every_prefix_waits_and_a_foreign_wire_is_refused_at_once() {
        let request = b"CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443\r\n\r\n";
        (0..request.len()).for_each(|cut| {
            assert_eq!(asked(&request[..cut]), Asked::More, "срез {cut}");
        });
        [
            &[0x16u8, 3, 1][..],
            &[5, 1, 0],
            b"get / HTTP/1.1\r\n\r\n",
            b"GET / SPDY/3\r\n\r\n",
        ]
        .iter()
        .for_each(|wire| assert_eq!(asked(wire), Asked::NotHttp, "{wire:?}"));
        assert_eq!(asked(&vec![b'G'; HEAD_MAX + 1]), Asked::NotHttp);
    }

    #[test]
    fn the_request_is_authority_form() {
        assert_eq!(
            connect_request("ya.ru:443"),
            b"CONNECT ya.ru:443 HTTP/1.1\r\nHost: ya.ru:443\r\n\r\n".to_vec()
        );
    }

    /// ЗАКОН: всякий префикс строки статуса до её конца — «ещё», полная строка — код, и хвост после
    /// строки код не меняет. Ответ приходит кусками как угодно.
    #[test]
    fn every_prefix_waits_and_the_whole_line_is_the_code() {
        let reply = b"HTTP/1.1 200 Connection established\r\nProxy-Agent: x\r\n\r\n";
        let line = reply.windows(2).position(|p| p == b"\r\n").expect("строка");
        (0..line + 1).for_each(|cut| {
            assert_eq!(status(&reply[..cut]), Status::More, "срез {cut}");
        });
        (line + 2..=reply.len()).for_each(|cut| {
            assert_eq!(status(&reply[..cut]), Status::Code(200), "срез {cut}");
        });
    }

    /// Чужой провод — не HTTP с первого же расхождения, не дожидаясь конца строки: SSH, SOCKS5,
    /// TLS-алерт.
    #[test]
    fn a_foreign_wire_is_not_http_at_once() {
        [
            b"SSH-2.0-OpenSSH_9.6\r\n".as_slice(),
            &[0x05, 0xff],
            &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46],
            b"HTTP/2 200\r\n",
            b"HTTP/1.1 2x0 OK\r\n",
            b"HTTP/1.1 2000 OK\r\n",
        ]
        .iter()
        .for_each(|reply| assert_eq!(status(reply), Status::NotHttp, "{reply:?}"));
        let endless: Vec<u8> = b"HTTP/1.1 200 "
            .iter()
            .copied()
            .chain(std::iter::repeat_n(b'x', LINE_MAX))
            .collect();
        assert_eq!(status(&endless), Status::NotHttp);
    }

    /// Строка без поясняющей фразы — тоже статус (фраза необязательна, §4).
    #[test]
    fn the_reason_phrase_is_optional() {
        assert_eq!(status(b"HTTP/1.0 407\r\n"), Status::Code(407));
    }

    /// Туннель, аутентификация у прокси, недозвон дальше — у каждого свои коды; отказ метода и
    /// прочее прокси не доказывают.
    #[test]
    fn every_code_has_one_verdict() {
        let of = |codes: &[u16]| codes.iter().map(|c| verdict(*c)).collect::<Vec<_>>();
        assert!(of(&[200, 204, 299]).iter().all(|v| *v == Verdict::Tunnel));
        assert_eq!(verdict(407), Verdict::ProxyAuth);
        assert!(of(&[502, 503, 504]).iter().all(|v| *v == Verdict::Unopened));
        assert!(of(&[100, 199, 300, 400, 401, 403, 404, 405, 500, 501, 505])
            .iter()
            .all(|v| *v == Verdict::NotProven));
    }
}
