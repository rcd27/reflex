//! STUN Binding (RFC 5389 §6, §7) — запрос и узнавание ответа. Чисто, без сокета.
//!
//! Ответ на Binding приходит с внешней стороны пути и несёт наш transaction id: это свидетель того,
//! что UDP прошёл туда и обратно, — независимый от того, по чему путь выбирали. Сервер STUN отвечает
//! всякому, поэтому свидетелем годится любой; какой — знание потребителя, не грамматики.

/// `MAGIC COOKIE` — постоянная часть заголовка (§6).
pub const MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];

/// Тип сообщения Binding Request.
const BINDING_REQUEST: [u8; 2] = [0x00, 0x01];
/// Binding Success Response и Binding Error Response: оба — ответ сервера, путь жив.
const BINDING_SUCCESS: [u8; 2] = [0x01, 0x01];
const BINDING_ERROR: [u8; 2] = [0x01, 0x11];

/// Длина заголовка и transaction id.
pub const HEADER: usize = 20;
pub type TransactionId = [u8; 12];

/// Binding Request без атрибутов: тип, длина тела ноль, cookie, transaction id.
pub fn binding(id: TransactionId) -> Vec<u8> {
    BINDING_REQUEST
        .into_iter()
        .chain([0, 0])
        .chain(MAGIC_COOKIE)
        .chain(id)
        .collect()
}

/// Сообщение ли STUN — по заголовку, без id (§6): два старших бита нулевые, cookie на месте,
/// объявленное тело помещается в датаграмму. Так узнаёт его сниф sing-box (`common/sniff/stun.go`);
/// чей это запрос, здесь не спрашивается.
pub fn carries(datagram: &[u8]) -> bool {
    match datagram.get(..HEADER) {
        Some(header) => {
            let body = u16::from_be_bytes([header[2], header[3]]) as usize;
            header[0] & 0xC0 == 0 && header[4..8] == MAGIC_COOKIE && datagram.len() >= HEADER + body
        }
        None => false,
    }
}

/// Что пришло на запрос с этим id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    /// Ответ Binding (успех или ошибка) с нашим id — сервер ответил нам.
    Ours,
    /// STUN-заголовок, но не ответ на наш запрос — чужой id или не ответ Binding.
    Foreign,
    /// Не STUN: короче заголовка или без cookie.
    NotStun,
}

pub fn reply(id: &TransactionId, datagram: &[u8]) -> Reply {
    let header = datagram.get(..HEADER);
    match header {
        Some(h) if h[4..8] == MAGIC_COOKIE => {
            let answered = h[..2] == BINDING_SUCCESS || h[..2] == BINDING_ERROR;
            match answered && h[8..] == id[..] {
                true => Reply::Ours,
                false => Reply::Foreign,
            }
        }
        Some(_) | None => Reply::NotStun,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: TransactionId = [7; 12];

    fn answer(kind: [u8; 2], id: TransactionId) -> Vec<u8> {
        [&kind[..], &[0, 0], &MAGIC_COOKIE, &id].concat()
    }

    #[test]
    fn a_binding_request_is_a_bare_header() {
        let request = binding(ID);
        assert_eq!(&request[..4], &[0x00, 0x01, 0x00, 0x00]);
        assert_eq!(&request[4..8], &MAGIC_COOKIE);
        assert_eq!(&request[8..], &ID);
    }

    #[test]
    fn success_and_error_with_our_id_are_ours() {
        assert_eq!(reply(&ID, &answer(BINDING_SUCCESS, ID)), Reply::Ours);
        assert_eq!(reply(&ID, &answer(BINDING_ERROR, ID)), Reply::Ours);
    }

    #[test]
    fn another_id_or_our_own_request_is_foreign() {
        assert_eq!(
            reply(&ID, &answer(BINDING_SUCCESS, [9; 12])),
            Reply::Foreign
        );
        assert_eq!(reply(&ID, &binding(ID)), Reply::Foreign);
    }

    #[test]
    fn short_or_cookieless_is_not_stun() {
        assert_eq!(reply(&ID, &[0x01, 0x01, 0, 0]), Reply::NotStun);
        assert_eq!(reply(&ID, &[0u8; HEADER]), Reply::NotStun);
    }
}
