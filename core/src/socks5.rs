//! ГРАММАТИКА SOCKS5 (RFC 1928) — коды по именам, одни для клиента и сервера.
//!
//! Коды повторялись голыми байтами у клиента UDP ASSOCIATE, клиента CONNECT и у сервера входа
//! невода; значение `5` в трёх местах — одна версия протокола, и разойтись ей негде, кроме опечатки,
//! которую сборка не заметит. Здесь только байты: сокеты и разбор ответа — у края.

/// `VER` — версия протокола.
pub const VERSION: u8 = 0x05;

/// `METHOD` «без аутентификации» (§3).
pub const NO_AUTH: u8 = 0x00;
/// `METHOD` «ни один из предложенных не подходит» (§3): сервер отказывает, клиент закрывает.
pub const NO_ACCEPTABLE: u8 = 0xFF;

/// `CMD` (§4).
pub const CONNECT: u8 = 0x01;
pub const BIND: u8 = 0x02;
pub const UDP_ASSOCIATE: u8 = 0x03;

/// `RSV` — зарезервировано, нуль.
pub const RESERVED: u8 = 0x00;

/// `ATYP` (§5).
pub const ATYP_V4: u8 = 0x01;
pub const ATYP_DOMAIN: u8 = 0x03;
pub const ATYP_V6: u8 = 0x04;

/// `REP` «успешно» (§6); прочие коды отказа — у того, кто отказывает.
pub const SUCCEEDED: u8 = 0x00;

/// Приветствие клиента без аутентификации: `VER NMETHODS=1 METHODS=[NO_AUTH]`.
pub const fn greeting() -> [u8; 3] {
    [VERSION, 1, NO_AUTH]
}

/// Ответ сервера, принявшего «без аутентификации».
pub const fn no_auth_accepted() -> [u8; 2] {
    [VERSION, NO_AUTH]
}
