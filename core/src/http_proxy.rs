//! ГРАММАТИКА HTTP-ПРОКСИ (RFC 9110 §9.3.6, RFC 9112 §3.2) — сосед `socks5` по плоскости прокси:
//! байты и их разбор, сокеты — у края. Над TLS (HTTPS-прокси) грамматика та же: шифр меняет
//! провод, а не язык.
//!
//! Прокси от сервера происхождения отличает не порт и не заголовок, а СЕМАНТИКА ответа на
//! `CONNECT` ([`Verdict`]): метод понят — и туннель открыт, или просит аутентификацию, или не
//! дозвонился дальше; метод не понят — это не прокси.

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

#[cfg(test)]
mod tests {
    use super::*;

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
