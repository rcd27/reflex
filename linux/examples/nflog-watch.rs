//! Печать копий журнала ядра — прибор, не продукт: разбор NFLOG сверяется с живым ядром ЧУЖИМ
//! оракулом (`tcpdump` на том же трафике, `id -u` владельца, `ip link` для номеров интерфейсов).
//!
//! Группу кормит правило, поставленное снаружи (под root), — первые пакеты каждого разговора:
//!
//! ```text
//! nft add table inet look
//! nft add chain inet look out '{ type filter hook output priority 0; }'
//! nft add rule inet look out ct original packets 1-4 log group 7 snaplen 256
//! cargo run -p reflex-linux --features nflog --example nflog-watch -- 7
//! nft delete table inet look
//! ```

use reflex_linux::nflog::{LogSocket, Taken};

fn main() {
    let group = std::env::args()
        .nth(1)
        .and_then(|arg| arg.parse::<u16>().ok())
        .unwrap_or(7);
    match LogSocket::open(group, 256) {
        Err(why) => println!("ОТКАЗ {why:?}"),
        Ok(socket) => {
            println!("группа {group}, к копиям приложено: {:?}", socket.attach());
            watch(socket);
        }
    }
}

/// Драйвер на краю: цикл приёма законен здесь, своего цикла у шага нет (§9.2 канона).
fn watch(mut socket: LogSocket) {
    loop {
        match socket.recv(1000) {
            Err(why) => println!("ОТКАЗ {why:?}"),
            Ok(taken) => taken.iter().for_each(print),
        }
    }
}

fn print(taken: &Taken) {
    match taken {
        Taken::Lost { missed } => println!("ПОТЕРЯНО копий: {missed}"),
        Taken::Copy(framed) => println!(
            "#{:?} {:?} in {:?} out {:?} uid {:?} gid {:?} ct {:?} байт {} голова {:02x?}",
            framed.copy().seq,
            framed.copy().hook,
            framed.copy().indev,
            framed.copy().outdev,
            framed.copy().uid,
            framed.copy().gid,
            framed.copy().ct.as_ref().map(|view| view.id),
            framed.copy().payload.len(),
            &framed.copy().payload[..framed.copy().payload.len().min(24)],
        ),
    }
}
