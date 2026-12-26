//! АДРЕСАТ, НАЗВАННЫЙ ПРОКСИ (`CONNECT` HTTP и SOCKS5, запрос к ресурсу в абсолютной форме): ровно
//! то, что клиент написал, — имя либо адрес, и всегда с портом. У разговора, отданного прокси,
//! адресат ядра — слушатель прокси, и настоящая цель живёт только здесь: в байтах клиента, а не в
//! координатах ядра (nevod#395, #396). Адрес — не имя: имя назовёт приветствие следом либо никто, а
//! адрес остаётся адресом, по которому судят списки.

use std::net::{IpAddr, SocketAddr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Name { name: Box<str>, port: u16 },
    Address(SocketAddr),
}

impl Target {
    /// Имя или адрес — как написал клиент; адрес IPv6 — без скобок.
    pub fn of(host: &str, port: u16) -> Target {
        match host.parse::<IpAddr>() {
            Ok(ip) => Target::Address(SocketAddr::new(ip, port)),
            Err(_) => Target::Name {
                name: host.into(),
                port,
            },
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            Target::Name { port, .. } => *port,
            Target::Address(address) => address.port(),
        }
    }

    /// Имя, если клиент назвал имя, а не адрес.
    pub fn name(&self) -> Option<&str> {
        match self {
            Target::Name { name, .. } => Some(name),
            Target::Address(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Адрес любого семейства остаётся адресом, прочее — имя; порт при обоих.
    #[test]
    fn an_address_stays_an_address() {
        assert_eq!(
            Target::of("149.154.167.51", 443),
            Target::Address(([149, 154, 167, 51], 443).into())
        );
        assert_eq!(Target::of("2001:db8::1", 5222).name(), None);
        assert_eq!(Target::of("2001:db8::1", 5222).port(), 5222);
        assert_eq!(Target::of("t.me", 443).name(), Some("t.me"));
    }
}
