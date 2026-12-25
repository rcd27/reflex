//! Опыт nevod#394: можно ли из userspace пометить СУЩЕСТВУЮЩУЮ запись conntrack битом `ct label`
//! (ctnetlink, `IPCTNL_MSG_CT_NEW` без `NLM_F_CREATE`), и перестаёт ли правило «бита нет»
//! копировать её пакеты. Главный риск — запись, рождённая ДО правила с `ct label`: по памяти ядра,
//! расширение меток прикрепляется к записи при рождении и только если метки уже кому-то нужны.
//!
//! Под root, в СВОЁМ сетевом пространстве: `sudo ./ctlabel-rnd`. Сборка — `--features
//! nftables,nflog`. Это опыт, а не витнес: печатает, что видит, и говорит вывод.

use std::net::{Ipv4Addr, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::Command;

use reflex_linux::nflog::{LogSocket, Taken};
use reflex_linux::nftables::{
    Chain, Condition, CtDir, Family, Hook, Label, Log, Message, Nfproto, Owner, Rule, Table,
};

const TARGET: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
const EARLY: u16 = 41001;
const LATE: u16 = 41002;

fn run(program: &str, args: &[&str]) -> Result<(), String> {
    Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("{program}: {e}"))
        .and_then(|o| match o.status.success() {
            true => Ok(()),
            false => Err(format!(
                "{program} {args:?}: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            )),
        })
}

fn sent(socket: &UdpSocket, count: usize) -> Result<(), String> {
    (0..count).try_for_each(|_| {
        socket
            .send_to(&[0u8; 64], (TARGET, 9))
            .map(|_| ())
            .map_err(|e| e.to_string())
    })
}

/// Копии из группы — по порту источника.
fn copies(log: &mut LogSocket) -> Vec<u16> {
    std::iter::from_fn(|| log.recv(300).ok().filter(|t| !t.is_empty()))
        .flatten()
        .filter_map(|taken| match taken {
            Taken::Copy(framed) => {
                let copy = framed.into_copy();
                let header = usize::from(copy.payload.first()? & 0x0F) * 4;
                let port = copy.payload.get(header..header + 2)?;
                Some(u16::from_be_bytes([port[0], port[1]]))
            }
            Taken::Lost { .. } => None,
        })
        .collect()
}

fn count(of: &[u16], port: u16) -> usize {
    of.iter().filter(|p| **p == port).count()
}

fn attr(kind: u16, payload: &[u8]) -> Vec<u8> {
    let len = 4 + payload.len();
    let pad = (4 - len % 4) % 4;
    (len as u16)
        .to_ne_bytes()
        .into_iter()
        .chain(kind.to_ne_bytes())
        .chain(payload.iter().copied())
        .chain(std::iter::repeat_n(0, pad))
        .collect()
}

fn nested(kind: u16, inner: &[u8]) -> Vec<u8> {
    attr(kind | 0x8000, inner)
}

/// Пометить запись udp 127.0.0.1:`port` → 127.0.0.2:9 битом `label`. Ответ ядра — errno (0 — да).
fn labelled(port: u16, label: Label) -> Result<i32, String> {
    // Номера атрибутов — ядро (`enum ctattr_*`) и b4 `src/ctnl/message.go`.
    let tuple = nested(
        1, // CTA_TUPLE_ORIG
        &[
            nested(
                1, // CTA_TUPLE_IP
                &[
                    attr(1, &Ipv4Addr::LOCALHOST.octets()), // CTA_IP_V4_SRC
                    attr(2, &TARGET.octets()),              // CTA_IP_V4_DST
                ]
                .concat(),
            ),
            nested(
                2, // CTA_TUPLE_PROTO
                &[
                    attr(1, &[17]),               // CTA_PROTO_NUM
                    attr(2, &port.to_be_bytes()), // CTA_PROTO_SRC_PORT
                    attr(3, &9u16.to_be_bytes()), // CTA_PROTO_DST_PORT
                ]
                .concat(),
            ),
        ]
        .concat(),
    );
    let bitmap = label.bitmap();
    let body: Vec<u8> = [2u8, 0, 0, 0] // nfgenmsg: AF_INET
        .into_iter()
        .chain(tuple)
        .chain(attr(22, &bitmap)) // CTA_LABELS
        .chain(attr(23, &bitmap)) // CTA_LABELS_MASK
        .collect();
    let kind: u16 = 1 << 8; // NFNL_SUBSYS_CTNETLINK << 8 | IPCTNL_MSG_CT_NEW
    let flags: u16 = 0x1 | 0x4; // NLM_F_REQUEST | NLM_F_ACK, без NLM_F_CREATE — обновить
    let message: Vec<u8> = ((16 + body.len()) as u32)
        .to_ne_bytes()
        .into_iter()
        .chain(kind.to_ne_bytes())
        .chain(flags.to_ne_bytes())
        .chain(1u32.to_ne_bytes())
        .chain(0u32.to_ne_bytes())
        .chain(body)
        .collect();
    let raw = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 12) };
    match raw < 0 {
        true => return Err(format!("socket: {}", std::io::Error::last_os_error())),
        false => (),
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let sent = unsafe { libc::send(fd.as_raw_fd(), message.as_ptr().cast(), message.len(), 0) };
    match sent < 0 {
        true => return Err(format!("send: {}", std::io::Error::last_os_error())),
        false => (),
    }
    let buffer = [0u8; 4096];
    let mut reply = buffer;
    let got = unsafe { libc::recv(fd.as_raw_fd(), reply.as_mut_ptr().cast(), reply.len(), 0) };
    match got >= 20 {
        true => Ok(-i32::from_ne_bytes([
            reply[16], reply[17], reply[18], reply[19],
        ])),
        false => Err(format!("recv: {got}")),
    }
}

fn experiment() -> Result<(), String> {
    match unsafe { libc::unshare(libc::CLONE_NEWNET) } {
        0 => (),
        _ => return Err(format!("unshare: {}", std::io::Error::last_os_error())),
    }
    run("ip", &["link", "set", "lo", "up"])?;
    // conntrack работает ДО невода — как на машине с firewall: чужая таблица с `ct state`.
    run("nft", &["add", "table", "inet", "pre"])?;
    run(
        "nft",
        &["add chain inet pre out { type filter hook output priority 0; }"],
    )?;
    run(
        "nft",
        &[
            "add", "rule", "inet", "pre", "out", "ct", "state", "new", "counter",
        ],
    )?;
    let early = UdpSocket::bind((Ipv4Addr::LOCALHOST, EARLY)).map_err(|e| e.to_string())?;
    sent(&early, 1)?;
    println!("ранний разговор родился (conntrack уже работает, правила с ct label ещё нет)");

    let label = Label::new(100).ok_or("бит")?;
    let chain = Chain {
        family: Family::Inet,
        table: "rnd".into(),
        name: "out".into(),
        hook: Hook::Output,
        priority: -150,
    };
    let rule = Rule::new(
        &chain,
        vec![
            Condition::Nfproto(Nfproto::Ipv4),
            Condition::Direction(CtDir::Original),
            Condition::Unlabeled(label),
        ],
        Some(Log {
            group: 110,
            prefix: None,
        }),
        None,
    )
    .map_err(|e| format!("{e:?}"))?;
    let mut owner = Owner::open().map_err(|e| format!("{e:?}"))?;
    owner
        .commit(&[
            Message::Table(Table {
                family: Family::Inet,
                name: "rnd".into(),
                owned: true,
            }),
            Message::Chain(chain.clone()),
            // Раунд 2: чтение `ct label` места под метки не дало (ENOSPC обоим). Будильник —
            // несрабатывающий `ct label set`: после него новые записи несут место под метки?
            Message::Rule(Rule::waking(&chain, label)),
            Message::Rule(rule),
        ])
        .map_err(|e| format!("пачка: {e:?}"))?;
    let mut log = LogSocket::open(110, 64).map_err(|e| format!("nflog: {e:?}"))?;
    let late = UdpSocket::bind((Ipv4Addr::LOCALHOST, LATE)).map_err(|e| e.to_string())?;
    sent(&early, 1)?;
    sent(&late, 1)?;
    let before = copies(&mut log);
    println!(
        "до метки: копий раннего {}, позднего {} (ждём по 1)",
        count(&before, EARLY),
        count(&before, LATE)
    );

    let errno = |code: i32| match code {
        0 => "принято".to_owned(),
        code => format!("отказ: {}", std::io::Error::from_raw_os_error(code)),
    };
    let late_said = labelled(LATE, label)?;
    let early_said = labelled(EARLY, label)?;
    println!("метка позднему: {}", errno(late_said));
    println!("метка раннему: {}", errno(early_said));

    sent(&early, 3)?;
    sent(&late, 3)?;
    let after = copies(&mut log);
    let (early_after, late_after) = (count(&after, EARLY), count(&after, LATE));
    println!("после метки: копий раннего {early_after}, позднего {late_after} (ждём 0, если метка встала)");
    println!(
        "ВЫВОД: поздний — {}; ранний — {}",
        match (late_said, late_after) {
            (0, 0) => "метка встала, копии прекратились",
            (0, _) => "ядро приняло метку, а копии идут — правило не видит бит",
            (_, _) => "ядро метку не приняло",
        },
        match (early_said, early_after) {
            (0, 0) => "метка встала, копии прекратились (риск не подтвердился)",
            (0, _) => "ядро приняло метку, а копии идут",
            (_, _) => "ядро метку не приняло — риск подтвердился, копии до бюджета",
        }
    );
    Ok(())
}

fn main() {
    match experiment() {
        Ok(()) => (),
        Err(why) => {
            println!("опыт не состоялся: {why}");
            std::process::exit(1)
        }
    }
}
