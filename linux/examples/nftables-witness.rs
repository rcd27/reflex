//! Витнес примитива `reflex_linux::nftables` на живом ядре (nevod#391). Под root, в СВОЁМ сетевом
//! пространстве (`unshare`): таблицы хоста не видны и не трогаются.
//!
//! Что свидетельствует, каждое — строкой PASS/FAIL:
//! 1. пачка ставит owned-таблицу, две базовые цепочки, множество с конкатенированным ключом и
//!    таймаутом, правило наблюдения невода, правило выхода по cgroup и элементы;
//! 2. `nft list` — декомпилятор самого `nft` — читает из ядра ровно эти правила: наши байты он
//!    понимает так же, как свои;
//! 3. чужой сокет (`nft add element`) таблицу не меняет — `EPERM`;
//! 4. после `kill -9` держателя сокета таблицы нет — закон отката от ядра;
//! 5. трафик через правила (nevod#393): что ядро скопировало, когда пошли настоящие датаграммы, —
//!    cgroup совпал, `lookup` по конкатенированному ключу отсекает разговор из множества, бюджет
//!    `ct original bytes` кончает копии; плюс пачки на тысячи элементов и сотни сообщений.
//!
//! Запуск: `sudo target/debug/examples/nftables-witness` (сборка — `--features nftables`).

use std::io::{BufRead, BufReader};
use std::net::Ipv4Addr;
use std::os::unix::fs::MetadataExt;
use std::process::{Command, Stdio};
use std::time::Duration;

use reflex_linux::nftables::{
    cgroup_ids, kernel, supports, Absent, Chain, Condition, Counter, CtDir, Element, Family, Field,
    Hook, Key, Log, Message, Need, Nfproto, Owner, Packet, Rule, Set, Table, Value, Verdict,
};

const TABLE: &str = "witness";

fn table() -> Table {
    Table {
        family: Family::Inet,
        name: TABLE.into(),
        owned: true,
    }
}

fn chain(name: &str, hook: Hook) -> Chain {
    Chain {
        family: Family::Inet,
        table: TABLE.into(),
        name: name.into(),
        hook,
        priority: -150,
    }
}

fn heard() -> Option<Set> {
    Some(Set {
        family: Family::Inet,
        table: TABLE.into(),
        name: "heard".into(),
        id: 1,
        key: Key::new(vec![
            Field::InetProto,
            Field::Ipv4Addr,
            Field::InetService,
            Field::Ipv4Addr,
            Field::InetService,
        ])?,
        timeout: Some(Duration::from_secs(600)),
        size: Some(65_536),
    })
}

fn element(key: &Key, a: [u8; 4], port: u16) -> Option<Element> {
    Element::of(
        key,
        &[
            Value::Proto(6),
            Value::Addr(Ipv4Addr::from(a)),
            Value::Port(port),
            Value::Addr(Ipv4Addr::new(82, 40, 49, 230)),
            Value::Port(443),
        ],
    )
}

/// Правило наблюдения невода — то, что встанет в его таблицу.
fn look(chain: &Chain, set: &Set) -> Result<Rule, String> {
    let tuple = vec![
        Packet::L4proto,
        Packet::Saddr,
        Packet::Sport,
        Packet::Daddr,
        Packet::Dport,
    ];
    let absent = Absent::of(set, tuple).ok_or("кортеж не по ключу")?;
    Rule::new(
        chain,
        vec![
            Condition::Nfproto(Nfproto::Ipv4),
            Condition::Direction(CtDir::Original),
            Condition::Counted {
                counter: Counter::Bytes,
                dir: CtDir::Original,
                range: 1..=214_272,
            },
            Condition::Absent(absent),
        ],
        Some(Log {
            group: 110,
            prefix: None,
        }),
        None,
    )
    .map_err(|e| format!("{e:?}"))
}

/// cgroup v2 этого процесса: путь и id (номер узла каталога).
fn own_cgroup() -> Result<(String, u32, u64), String> {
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
        .map_err(|e| e.to_string())?
        .ino();
    Ok((path, level, id))
}

/// Держатель: ставит всё одной пачкой, говорит «ready» и ждёт смерти.
fn hold() -> Result<(), String> {
    let set = heard().ok_or("ключ")?;
    let out = chain("look-out", Hook::Output);
    let fwd = chain("look-fwd", Hook::Forward);
    let (path, level, id) = own_cgroup()?;
    let release =
        std::fs::read_to_string("/proc/sys/kernel/osrelease").map_err(|e| e.to_string())?;
    kernel(&release)
        .and_then(|k| supports(k, Need::SocketCgroup))
        .and_then(|()| cgroup_ids(usize::BITS))
        .map_err(|e| format!("cgroup: {e:?}"))?;
    let exit = Rule::new(
        &out,
        vec![
            Condition::Cgroup { level, id },
            Condition::Direction(CtDir::Original),
            Condition::Counted {
                counter: Counter::Packets,
                dir: CtDir::Original,
                range: 1..=1,
            },
        ],
        Some(Log {
            group: 110,
            prefix: Some("exit:witness".into()),
        }),
        Some(Verdict::Return),
    )
    .map_err(|e| format!("{e:?}"))?;
    // Разговор витнеса трафика «в множестве» (`traffic`): udp 127.0.0.1:40001 → 127.0.0.2:9.
    let heard_talk = Element::of(
        &set.key,
        &[
            Value::Proto(17),
            Value::Addr(Ipv4Addr::LOCALHOST),
            Value::Port(HEARD_PORT),
            Value::Addr(TARGET),
            Value::Port(TARGET_PORT),
        ],
    );
    let elements: Vec<Element> = [([192, 168, 2, 244], 48782), ([10, 0, 0, 1], 5000)]
        .into_iter()
        .filter_map(|(a, p)| element(&set.key, a, p))
        .chain(heard_talk)
        .collect();
    let gone: Vec<Element> = element(&set.key, [10, 0, 0, 1], 5000).into_iter().collect();
    let mut owner = Owner::open().map_err(|e| format!("open: {e:?}"))?;
    owner
        .commit(&[
            Message::Table(table()),
            Message::Chain(out.clone()),
            Message::Chain(fwd.clone()),
            Message::Set(set.clone()),
            Message::Rule(exit),
            Message::Rule(look(&out, &set)?),
            Message::Rule(look(&fwd, &set)?),
            Message::Add {
                set: set.clone(),
                elements,
            },
        ])
        .map_err(|e| format!("пачка: {e:?}"))?;
    owner
        .commit(&[Message::Remove {
            set: set.clone(),
            elements: gone,
        }])
        .map_err(|e| format!("снятие: {e:?}"))?;
    // nevod#393 п. 1: одна пачка длиннее буфера отправки по умолчанию (~208 КБ) — ядро отвергало
    // её `EMSGSIZE`, пока буфер не поднимался под пачку.
    let crowd: Vec<Element> = (0u32..8000)
        .filter_map(|i| element(&set.key, [10, 1, (i / 256) as u8, (i % 256) as u8], 1000))
        .collect();
    owner
        .commit(&[Message::Add {
            set: set.clone(),
            elements: crowd,
        }])
        .map_err(|e| format!("большая пачка: {e:?}"))?;
    // п. 2: 400 подтверждений встают в очередь приёма до первого `recv` и переполняли её
    // (`ENOBUFS`), исход пачки становился неизвестным.
    let many: Vec<Message> = (0u32..400)
        .filter_map(|i| element(&set.key, [10, 2, (i / 256) as u8, (i % 256) as u8], 2000))
        .map(|e| Message::Add {
            set: set.clone(),
            elements: vec![e],
        })
        .collect();
    owner
        .commit(&many)
        .map_err(|e| format!("много сообщений: {e:?}"))?;
    println!("ready {path}");
    std::thread::sleep(Duration::from_secs(3600));
    Ok(())
}

fn nft(args: &[&str]) -> (bool, String) {
    command("nft", args)
}

fn command(program: &str, args: &[&str]) -> (bool, String) {
    Command::new(program)
        .args(args)
        .output()
        .map(|o| {
            (
                o.status.success(),
                format!(
                    "{}{}",
                    String::from_utf8_lossy(&o.stdout),
                    String::from_utf8_lossy(&o.stderr)
                ),
            )
        })
        .unwrap_or_else(|e| (false, format!("{program}: {e}")))
}

/// Куда шлёт витнес трафика: адрес `lo`, где никто не слушает, — пакету хватит хука `output`.
const TARGET: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
const TARGET_PORT: u16 = 9;
/// Разговор, чей кортеж держатель положил в `heard`.
const HEARD_PORT: u16 = 40001;
/// Разговор не из множества.
const FRESH_PORT: u16 = 40002;
/// Разговор, исчерпывающий бюджет копий.
const BULK_PORT: u16 = 40003;
const BULK: usize = 300;
const BULK_SIZE: usize = 1000;

/// Копия из группы витнеса: порт источника и префикс правила.
fn caught(socket: &mut reflex_linux::nflog::LogSocket) -> Vec<(u16, Option<String>)> {
    std::iter::from_fn(|| socket.recv(300).ok().filter(|taken| !taken.is_empty()))
        .flatten()
        .filter_map(|taken| match taken {
            reflex_linux::nflog::Taken::Copy(framed) => {
                let copy = framed.into_copy();
                let header = usize::from(copy.payload.first()? & 0x0F) * 4;
                let port = copy.payload.get(header..header + 2)?;
                Some((u16::from_be_bytes([port[0], port[1]]), copy.prefix))
            }
            reflex_linux::nflog::Taken::Lost { .. } => None,
        })
        .collect()
}

/// Трафик через правила — терминальный эффект, а не «правило встало» (nevod#393 п. 10–11): что
/// ядро скопировало, когда через правила пошли настоящие датаграммы.
fn traffic() -> Result<bool, String> {
    let mut log =
        // 64 байта копии — заголовки IP и UDP: копии читаются после отправки, и целые пакеты
        // переполнили бы очередь приёма — потери сделали бы счёт бюджета случайным.
        reflex_linux::nflog::LogSocket::open(110, 64).map_err(|e| format!("nflog: {e:?}"))?;
    let send = |port: u16, count: usize, size: usize| -> Result<(), String> {
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, port))
            .map_err(|e| format!("bind {port}: {e}"))?;
        let payload = vec![0u8; size];
        (0..count).try_for_each(|_| {
            socket
                .send_to(&payload, (TARGET, TARGET_PORT))
                .map(|_| ())
                .map_err(|e| format!("send {port}: {e}"))
        })
    };
    send(HEARD_PORT, 3, 100)?;
    send(FRESH_PORT, 3, 100)?;
    send(BULK_PORT, BULK, BULK_SIZE)?;
    let copies = caught(&mut log);
    let of = |port: u16| -> Vec<Option<String>> {
        copies
            .iter()
            .filter(|(p, _)| *p == port)
            .map(|(_, prefix)| prefix.clone())
            .collect()
    };
    let (heard, fresh, bulk) = (of(HEARD_PORT), of(FRESH_PORT), of(BULK_PORT));
    println!(
        "---- копий: из множества {}, не из множества {}, крупный {} из {BULK}",
        heard.len(),
        fresh.len(),
        bulk.len()
    );
    let exit = Some("exit:witness".to_owned());
    let cgroup = verdict(
        "cgroup совпал: первый пакет разговора — копия с префиксом exit:witness",
        fresh.first() == Some(&exit),
    );
    let looked = verdict(
        "lookup: разговор из множества после первого пакета не копируется (ключ, порядок байт портов)",
        heard == vec![exit.clone()],
    );
    let copied = verdict(
        "разговор не из множества копируется целиком: 3 копии, общее правило — без префикса",
        fresh.len() == 3 && fresh.iter().skip(1).all(Option::is_none),
    );
    let budget = verdict(
        "бюджет ct original bytes: копии кончились у 214272 байт, а не на 300 датаграммах",
        (190..=230).contains(&bulk.len()),
    );
    Ok(cgroup && looked && copied && budget)
}

fn verdict(what: &str, ok: bool) -> bool {
    println!("{} {what}", if ok { "PASS" } else { "FAIL" });
    ok
}

fn witness() -> Result<bool, String> {
    match unsafe { libc::unshare(libc::CLONE_NEWNET) } {
        0 => (),
        _ => return Err(format!("unshare: {}", std::io::Error::last_os_error())),
    }
    // В новом пространстве `lo` опущен — трафику витнеса негде идти.
    let (up, said) = command("ip", &["link", "set", "lo", "up"]);
    match up {
        true => (),
        false => return Err(format!("ip link set lo up: {said}")),
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut child = Command::new(exe)
        .arg("hold")
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| e.to_string())?;
    let first = child
        .stdout
        .take()
        .and_then(|out| BufReader::new(out).lines().next())
        .and_then(Result::ok)
        .unwrap_or_default();
    let cgroup = first.strip_prefix("ready ").unwrap_or_default().to_owned();
    let installed = verdict(
        "пачка применена ядром (держатель сказал ready)",
        !cgroup.is_empty(),
    );
    let (listed, text) = nft(&["list", "table", "inet", TABLE]);
    // Таблица с тысячами элементов — печатаем без них: строки правил и множества, не элементы.
    let shown: String = text
        .lines()
        .filter(|line| !line.trim_start().starts_with("tcp . 10."))
        .map(|line| format!("{line}\n"))
        .collect();
    println!("---- nft list table inet {TABLE} (без элементов 10.x)\n{shown}----");
    let expected = [
        "type inet_proto . ipv4_addr . inet_service . ipv4_addr . inet_service",
        // Флаг таймаута `nft` не печатает, когда у множества есть таймаут: видно сам таймаут.
        "timeout 10m",
        "flags owner",
        "tcp . 192.168.2.244 . 48782 . 82.40.49.230 . 443",
        "hook output",
        "hook forward",
        "ct original bytes 1-214272",
        "meta l4proto . ip saddr . th sport . ip daddr . th dport != @heard log group 110",
        "socket cgroupv2 level",
        "ct original packets 1",
        "log prefix \"exit:witness\" group 110 return",
    ];
    let read = expected.iter().fold(listed, |ok, fragment| {
        let seen = text.contains(fragment);
        verdict(&format!("nft читает: {fragment}"), seen) && ok
    });
    let removed = verdict(
        "снятый элемент снят (10.0.0.1 . 5000 нет)",
        listed && !text.contains("10.0.0.1"),
    );
    let crowded = verdict(
        "пачка на 8000 элементов применена (последний 10.1.31.63 есть) — буфер отправки",
        text.contains("10.1.31.63 . 1000"),
    );
    let answered = verdict(
        "пачка из 400 сообщений применена (последний 10.2.1.143 есть) — буфер приёма",
        text.contains("10.2.1.143 . 2000"),
    );
    // Порядок — тот, в каком правила даны: правило выхода в `look-out` первым, до общего.
    let exit_at = text.find("socket cgroupv2");
    let general_at = text.find("!= @heard");
    let ordered = verdict(
        "правила в порядке пачки: правило выхода раньше общего",
        matches!((exit_at, general_at), (Some(e), Some(g)) if e < g),
    );
    let (foreign, said) = nft(&[
        "add",
        "element",
        "inet",
        TABLE,
        "heard",
        "{ tcp . 1.2.3.4 . 1 . 5.6.7.8 . 2 }",
    ]);
    let refused = verdict(
        // Первая строка ответа `nft` — причина; дальше он повторяет команду и подчёркивает её `^^^`,
        // что читается как ошибка витнеса, хотя отказ и есть свидетельство.
        &format!(
            "чужой сокет таблицу не меняет ({})",
            said.lines().next().unwrap_or_default().trim()
        ),
        !foreign,
    );
    let carried = traffic()?;
    let killed = child.kill().is_ok() && child.wait().is_ok();
    std::thread::sleep(Duration::from_millis(200));
    let (still, _) = nft(&["list", "table", "inet", TABLE]);
    let gone = verdict("после kill -9 держателя таблицы нет", killed && !still);
    Ok(
        installed
            && read
            && removed
            && crowded
            && answered
            && ordered
            && refused
            && carried
            && gone,
    )
}

fn main() {
    let result = match std::env::args().nth(1).as_deref() {
        Some("hold") => hold().map(|()| true),
        Some(_) | None => witness(),
    };
    match result {
        Ok(true) => println!("ИТОГ: все свидетельства PASS"),
        Ok(false) => {
            println!("ИТОГ: есть FAIL");
            std::process::exit(1)
        }
        Err(why) => {
            println!("ready-fail {why}");
            eprintln!("отказ: {why}");
            std::process::exit(2)
        }
    }
}
