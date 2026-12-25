//! Нарезка приветствия по записям TLS (RFC 8446 §5.1) — общая для законов разборщика
//! (`tls_hello_laws.rs`) и машины сниффа (`sniff_laws.rs`).
#![allow(dead_code)]

pub const HANDSHAKE: u8 = 0x16;
pub const APPLICATION_DATA: u8 = 0x17;

/// Запись над телом: тип, версия 0x0301, длина.
pub fn record(kind: u8, body: &[u8]) -> Vec<u8> {
    [kind, 0x03, 0x01]
        .into_iter()
        .chain((body.len() as u16).to_be_bytes())
        .chain(body.iter().copied())
        .collect()
}

/// Сообщение рукопожатия, нарезанное фрагментами по `width` байт, каждый в своей записи.
pub fn framed(message: &[u8], width: usize) -> Vec<u8> {
    message
        .chunks(width)
        .flat_map(|fragment| record(HANDSHAKE, fragment))
        .collect()
}

/// Сообщение рукопожатия из записи с одним `ClientHello`.
pub fn message(hello: &[u8]) -> Vec<u8> {
    hello[5..].to_vec()
}

/// Приветствие с расширением `padding` (тип 0x0015, RFC 7685) из `extra` нулей: длины записи,
/// рукопожатия и блока расширений растут вместе. Только для `build_client_hello` — его раскладка
/// известна: блок расширений начинается с 50-го байта.
pub fn padded(hello: &[u8], extra: usize) -> Vec<u8> {
    let grow = (4 + extra) as u32;
    let at = |offset: usize| u16::from_be_bytes([hello[offset], hello[offset + 1]]) as u32;
    let handshake = u32::from_be_bytes([0, hello[6], hello[7], hello[8]]);
    let record_len = (at(3) + grow) as u16;
    let handshake_len = (handshake + grow).to_be_bytes();
    let extensions_len = (at(50) + grow) as u16;
    hello[..3]
        .iter()
        .copied()
        .chain(record_len.to_be_bytes())
        .chain([hello[5]])
        .chain(handshake_len[1..].iter().copied())
        .chain(hello[9..50].iter().copied())
        .chain(extensions_len.to_be_bytes())
        .chain(hello[52..].iter().copied())
        .chain([0x00, 0x15])
        .chain((extra as u16).to_be_bytes())
        .chain(std::iter::repeat_n(0u8, extra))
        .collect()
}
