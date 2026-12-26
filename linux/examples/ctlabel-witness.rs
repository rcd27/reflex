//! Витнес метки записи conntrack (nevod#394) на живом ядре: метка `ct label` останавливает копии
//! разговора и после DNAT, уборка её снимает. Под root, в СВОЁМ сетевом пространстве (`unshare`):
//! таблицы хоста не видны и не трогаются.
//!
//! Что свидетельствует, каждое — строкой PASS/FAIL, на настоящих датаграммах:
//! 1. без NAT: метка по исходному кортежу из копии — копии разговора прекращаются;
//! 2. DNAT до нашей цепочки (как на forward): заголовок копии — уже не исходный кортеж; метка по
//!    кортежу ПАКЕТА записи не находит (`Gone`), по кортежу ЗАПИСИ из копии — ложится, и копии
//!    прекращаются;
//! 3. уборка области (`Resource::release`) снимает бит — копии снова идут;
//! 4. путь смерти: держатель умер без уборки — бит пережил его; следующий `Labeller::open` снимает;
//! 5. метящее правило по cgroup (`Rule::labelling`, правило выхода невода) ставит записи своего
//!    разговора второй бит, и уборка первого бита его не трогает.
//!
//! Запуск: `sudo ./ctlabel-witness` (сборка — `--features nftables,nflog`).

use std::net::{Ipv4Addr, UdpSocket};
use std::process::Command;

use reflex_linux::conntrack::{Addressed, Dump, Label, Labeller, Orig, Relabelled, Tuple};
use reflex_linux::nflog::{Attach, LogSocket, Taken};
use reflex_linux::nftables::{
    Chain, Condition, CtDir, Family, Hook, Log, Message, Nfproto, Owner, Rule, Table,
};
use reflex_os::scope::{Exit, Resource};

const TABLE: &str = "witness";
const GROUP: u16 = 110;
/// Адресат без NAT.
const PLAIN: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 4);
/// Адресат, которого nat-правило переписывает в [`REWRITTEN`].
const NATTED: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
const REWRITTEN: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 3);
const PLAIN_PORT: u16 = 40011;
const NATTED_PORT: u16 = 40012;
/// Бит «отправил выход» (у невода — `look::SENT`).
const SENT: u8 = 101;

/// cgroup v2 этого процесса: уровень пути и id (номер узла каталога).
fn own_cgroup() -> Result<(u32, u64), String> {
    let text = std::fs::read_to_string("/proc/self/cgroup").map_err(|e| e.to_string())?;
    let path = text
        .lines()
        .find_map(|l| l.strip_prefix("0::/"))
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .ok_or("cgroup v2 не найдена")?
        .to_owned();
    let level = path.split('/').filter(|p| !p.is_empty()).count() as u32;
    let id = std::fs::metadata(format!("/sys/fs/cgroup/{path}"))
        .map(|meta| std::os::unix::fs::MetadataExt::ino(&meta))
        .map_err(|e| e.to_string())?;
    Ok((level, id))
}

/// Что копия сказала: порт источника, адресат в заголовке, исходный кортеж записи.
#[derive(Debug, Clone, Copy)]
struct Seen {
    port: u16,
    header_dst: Ipv4Addr,
    header: Tuple,
    orig: Option<Tuple>,
}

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

fn seen(payload: &[u8], orig: Option<Tuple>) -> Option<Seen> {
    let header = usize::from(payload.first()? & 0x0F) * 4;
    let addr = |at: usize| -> Option<Ipv4Addr> {
        let four: [u8; 4] = payload.get(at..at + 4)?.try_into().ok()?;
        Some(Ipv4Addr::from(four))
    };
    let port = |at: usize| -> Option<u16> {
        let two: [u8; 2] = payload.get(at..at + 2)?.try_into().ok()?;
        Some(u16::from_be_bytes(two))
    };
    let (src, dst) = (addr(12)?, addr(16)?);
    let (src_port, dst_port) = (port(header)?, port(header + 2)?);
    Some(Seen {
        port: src_port,
        header_dst: dst,
        header: Tuple {
            src: u32::from(src),
            dst: u32::from(dst),
            src_port,
            dst_port,
            proto: 17,
        },
        orig,
    })
}

/// Копии, накопившиеся в группе.
fn caught(mut log: LogSocket) -> (LogSocket, Vec<Seen>) {
    let copies = std::iter::from_fn(|| log.recv(300).ok().filter(|t| !t.is_empty()))
        .flatten()
        .filter_map(|taken| match taken {
            Taken::Copy(framed) => {
                let copy = framed.into_copy();
                seen(&copy.payload, copy.ct.and_then(|ct| ct.tuple))
            }
            Taken::Lost { .. } => None,
        })
        .collect();
    (log, copies)
}

fn of(copies: &[Seen], port: u16) -> Vec<Seen> {
    copies.iter().filter(|c| c.port == port).copied().collect()
}

fn verdict(what: &str, ok: bool) -> bool {
    println!("{} {what}", if ok { "PASS" } else { "FAIL" });
    ok
}

struct Talks {
    plain: UdpSocket,
    natted: UdpSocket,
}

impl Talks {
    fn sent(&self, count: usize) -> Result<(), String> {
        (0..count).try_for_each(|_| {
            self.plain
                .send_to(&[0u8; 32], (PLAIN, 9))
                .and_then(|_| self.natted.send_to(&[0u8; 32], (NATTED, 9)))
                .map(|_| ())
                .map_err(|e| e.to_string())
        })
    }
}

/// Пустить `count` датаграмм в оба разговора и прочесть копии.
fn round(talks: &Talks, log: LogSocket, count: usize) -> Result<(LogSocket, Vec<Seen>), String> {
    talks.sent(count).map(|()| caught(log))
}

/// Запись по кортежу в зоне по умолчанию — опыт идёт в свежем пространстве, где других зон нет.
fn in_default_zone(tuple: &Tuple) -> Addressed {
    Addressed {
        orig: Orig::V4(*tuple),
        zone: 0,
    }
}

/// Метка обоим разговорам по исходному кортежу записи из их копий.
fn labelled(labeller: &Labeller, copies: &[Seen]) -> Vec<Result<Relabelled, String>> {
    [PLAIN_PORT, NATTED_PORT]
        .iter()
        .map(|port| {
            of(copies, *port)
                .first()
                .and_then(|copy| copy.orig)
                .ok_or_else(|| format!("у копии {port} нет записи conntrack"))
                .and_then(|orig| {
                    labeller
                        .label(&in_default_zone(&orig))
                        .map_err(|e| format!("{e:?}"))
                })
        })
        .collect()
}

fn counts(copies: &[Seen]) -> (usize, usize) {
    (of(copies, PLAIN_PORT).len(), of(copies, NATTED_PORT).len())
}

fn witness() -> Result<bool, String> {
    match unsafe { libc::unshare(libc::CLONE_NEWNET) } {
        0 => (),
        _ => return Err(format!("unshare: {}", std::io::Error::last_os_error())),
    }
    run("ip", &["link", "set", "lo", "up"])?;
    run("nft", &["add", "table", "ip", "natw"])?;
    run(
        "nft",
        &["add chain ip natw out { type nat hook output priority -100; }"],
    )?;
    run(
        "nft",
        &[&format!(
            "add rule ip natw out ip daddr {NATTED} udp dport 9 dnat to {REWRITTEN}"
        )],
    )?;
    let label = Label::new(100).ok_or("бит")?;
    // Цепочка ПОСЛЕ dstnat: заголовок местного пакета здесь уже переписан — как у пересланного
    // на forward.
    let chain = Chain {
        family: Family::Inet,
        table: TABLE.into(),
        name: "late".into(),
        hook: Hook::Output,
        priority: 0,
    };
    let copying = Rule::new(
        &chain,
        vec![
            Condition::Nfproto(Nfproto::Ipv4),
            Condition::Direction(CtDir::Original),
            Condition::Unlabeled(label),
        ],
        Some(Log {
            group: GROUP,
            prefix: None,
        }),
        None,
    )
    .map_err(|e| format!("{e:?}"))?;
    // Правило выхода невода: пакеты процесса этой cgroup — битом SENT на записи. Без `return` и
    // после копирующего: копии свидетельств 1–4 идут как шли, бит ставится рядом.
    let sent = Label::new(SENT).ok_or("бит")?;
    let (level, id) = own_cgroup()?;
    let exit = Rule::labelling(
        &chain,
        vec![
            Condition::Cgroup { level, id },
            Condition::Direction(CtDir::Original),
        ],
        sent,
        None,
    )
    .map_err(|e| format!("{e:?}"))?;
    let owner = Owner::open()
        .and_then(|mut owner| {
            owner
                .commit(&[
                    Message::Table(Table {
                        family: Family::Inet,
                        name: TABLE.into(),
                        owned: true,
                    }),
                    Message::Chain(chain.clone()),
                    Message::Rule(Rule::waking(&chain, label)),
                    Message::Rule(copying),
                    Message::Rule(exit),
                ])
                .map(|()| owner)
        })
        .map_err(|e| format!("пачка: {e:?}"))?;
    let log = LogSocket::open(GROUP, 64).map_err(|e| format!("nflog: {e:?}"))?;
    let attached = verdict(
        "копия несёт запись conntrack (без неё кортежа записи не узнать)",
        log.attach() == Attach::SeqAndConntrack,
    );
    let labeller = Labeller::open(label).map_err(|e| e.to_string())?;
    let talks = Talks {
        plain: UdpSocket::bind((Ipv4Addr::LOCALHOST, PLAIN_PORT)).map_err(|e| e.to_string())?,
        natted: UdpSocket::bind((Ipv4Addr::LOCALHOST, NATTED_PORT)).map_err(|e| e.to_string())?,
    };

    let (log, first) = round(&talks, log, 1)?;
    let natted = of(&first, NATTED_PORT).first().copied();
    println!("---- первая копия после DNAT: {natted:?}");
    let rewritten = verdict(
        "после DNAT заголовок копии — переписанный адресат, а кортеж записи — исходный",
        natted.is_some_and(|c| {
            c.header_dst == REWRITTEN && c.orig.is_some_and(|o| o.dst == u32::from(NATTED))
        }),
    );
    let by_packet = natted.map(|c| labeller.label(&in_default_zone(&c.header)));
    let control = verdict(
        "контроль: по кортежу ПАКЕТА после DNAT запись не находится (Gone)",
        by_packet == Some(Ok(Relabelled::Gone)),
    );
    let said = labelled(&labeller, &first);
    println!("---- метка по кортежу записи: {said:?}");
    let (log, after) = round(&talks, log, 3)?;
    println!(
        "---- после метки копий (без NAT, DNAT): {:?}",
        counts(&after)
    );
    let stopped = verdict(
        "метка по кортежу записи легла обоим и копии прекратились — и после DNAT",
        said.iter().all(|s| *s == Ok(Relabelled::Done)) && counts(&after) == (0, 0),
    );

    let released = labeller.release(&Exit::Completed);
    let (log, resumed) = round(&talks, log, 3)?;
    println!(
        "---- уборка: {released:?}, копий после неё: {:?}",
        counts(&resumed)
    );
    let swept = verdict(
        "уборка области снимает бит — копии обоих разговоров снова идут",
        released.is_ok() && counts(&resumed) == (3, 3),
    );

    let dying = Labeller::open(label).map_err(|e| e.to_string())?;
    let relabelled = labelled(&dying, &resumed);
    drop(dying);
    let (log, orphaned) = round(&talks, log, 3)?;
    let reopened = Labeller::open(label).map_err(|e| e.to_string())?;
    let (_log, recovered) = round(&talks, log, 3)?;
    println!(
        "---- смерть без уборки: метка {relabelled:?}, копий после смерти {:?}, после open {:?}",
        counts(&orphaned),
        counts(&recovered)
    );
    let death = verdict(
        "путь смерти: бит пережил держателя, следующий open его снял — копии снова идут",
        relabelled.iter().all(|s| *s == Ok(Relabelled::Done))
            && counts(&orphaned) == (0, 0)
            && counts(&recovered) == (3, 3),
    );
    let closed = reopened.release(&Exit::Completed).is_ok();
    let plain = Dump::open()
        .and_then(|dump| dump.views())
        .map_err(|e| format!("снимок: {e:?}"))?
        .into_iter()
        .find(|view| view.tuple.is_some_and(|t| t.src_port == PLAIN_PORT))
        .and_then(|view| view.labels);
    println!(
        "---- метки записи без NAT после уборки бита {}: {plain:?}",
        label.bit()
    );
    let exited = verdict(
        "правило по cgroup пометило запись своего разговора битом выхода; уборка чужого бита его не тронула",
        plain.is_some_and(|l| l.has(sent.bit()) && !l.has(label.bit())),
    );
    drop(owner);
    Ok(attached && rewritten && control && stopped && swept && death && closed && exited)
}

fn main() {
    match witness() {
        Ok(true) => println!("ИТОГ: все свидетельства PASS"),
        Ok(false) => {
            println!("ИТОГ: есть FAIL");
            std::process::exit(1)
        }
        Err(why) => {
            println!("витнес не состоялся: {why}");
            std::process::exit(2)
        }
    }
}
