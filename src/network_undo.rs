//! Changes of the host network that undo themselves.
//!
//! A change that works can still cut the host off, and a server that is only
//! reached over the network is lost then. So the configuration from before is
//! put aside first, and comes back unless somebody confirms over the network in
//! time. A process of its own waits for that (`timely network watch`), because
//! the daemon may stop meanwhile. After a restart of the host the configuration
//! from before is put back before the network starts.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::guest_ports;
use crate::state::{keep_removed, save_json, save_text};

pub const ACTIVE: &str = "/etc/network/interfaces";
pub const STAGED: &str = "/etc/network/interfaces.new";
const DIR: &str = "/var/lib/timely/network-undo";
const UNIT: &str = "timely-network-undo.service";
/// Seconds that somebody has for the confirmation.
pub const USUAL: u32 = 90;
pub const SHORTEST: u32 = 30;
pub const LONGEST: u32 = 600;

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    /// The change is being made.
    Changing,
    Waiting,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Waiting {
    pub id: String,
    pub phase: Phase,
    pub user: String,
    pub seconds: u32,
    /// In seconds since the start of the host: its clock may be set meanwhile.
    pub until: u64,
    boot: String,
    /// There was no such file before.
    #[serde(default)]
    empty_before: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Confirmed,
    Undone,
}

/// What became of the last change.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ended {
    pub id: String,
    pub user: String,
    pub outcome: Outcome,
    /// Why it was undone, or who confirmed it.
    pub detail: String,
    /// What went wrong on the way back.
    #[serde(default)]
    pub problem: String,
    pub at: u64,
    /// It is in the audit log and was sent as a notification.
    #[serde(default)]
    pub told: bool,
}

fn file(name: &str) -> PathBuf {
    Path::new(DIR).join(name)
}

fn uptime() -> u64 {
    fs::read_to_string("/proc/uptime").ok().and_then(|t| t.split('.').next()?.parse().ok()).unwrap_or(0)
}

fn boot() -> String {
    fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default().trim().to_string()
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Held while the network is changed, by whichever process does it. It is free
/// again when that process ends, however it ends.
pub struct Changing(#[allow(dead_code)] fs::File);

impl Changing {
    pub fn begin() -> Result<Self, String> {
        let _ = fs::create_dir_all("/run/timely");
        let f = fs::OpenOptions::new().create(true).append(true).open("/run/timely/network.lock").map_err(|e| format!("/run/timely/network.lock: {e}"))?;
        match f.try_lock() {
            Ok(()) => Ok(Self(f)),
            Err(_) => Err("The network of this host is being changed right now. Try again in a moment.".into()),
        }
    }
}

pub fn waiting() -> Option<Waiting> {
    serde_json::from_slice(&fs::read(file("waiting.json")).ok()?).ok()
}

/// How long there is still time. `None` when the host was started since.
pub fn left(w: &Waiting) -> Option<u64> {
    (w.boot == boot()).then(|| w.until.saturating_sub(uptime()))
}

pub fn ended() -> Option<Ended> {
    serde_json::from_slice(&fs::read(file("ended.json")).ok()?).ok()
}

pub fn refuse_while_waiting() -> Result<(), String> {
    match waiting() {
        Some(w) => Err(format!("A change of the network by {} still waits for its confirmation. Confirm it or let it go back first.", w.user)),
        None => Ok(()),
    }
}

pub fn check_time(seconds: u32) -> Result<(), String> {
    if (SHORTEST..=LONGEST).contains(&seconds) { Ok(()) } else { Err(format!("The time for the confirmation is from {SHORTEST} to {LONGEST} seconds")) }
}

/// Put aside what there is now. The change may be made only after this.
pub fn begin(user: &str, seconds: u32) -> Result<Waiting, String> {
    check_time(seconds)?;
    let before = match fs::read_to_string(ACTIVE) {
        Ok(t) => Some(t),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("{ACTIVE} cannot be read ({e}). Nothing was changed.")),
    };
    let w = Waiting {
        id: fs::read_to_string("/proc/sys/kernel/random/uuid").map_err(|e| format!("No random number: {e}"))?.trim().into(),
        phase: Phase::Changing,
        user: user.into(),
        seconds,
        // Only for a change that never ends; the time begins when it is made.
        until: uptime() + 300 + u64::from(seconds),
        boot: boot(),
        empty_before: before.is_none(),
    };
    save_text(file("interfaces.before"), before.as_deref().unwrap_or_default())?;
    save_json(file("guests.json"), &guest_ports::attached())?;
    save(&w)?;
    if let Err(e) = start_watch() {
        forget();
        return Err(format!("The network was not changed, because nothing could undo it: {e}"));
    }
    Ok(w)
}

fn save(w: &Waiting) -> Result<(), String> {
    save_json(file("waiting.json"), w)
}

/// The change is made: from now on the time runs.
pub fn begin_to_wait(mut w: Waiting) -> Result<Waiting, String> {
    w.phase = Phase::Waiting;
    w.until = uptime() + u64::from(w.seconds);
    save(&w)?;
    Ok(w)
}

/// The change failed and was taken back already.
pub fn forget() {
    let _ = fs::remove_file(file("waiting.json"));
    keep_removed(DIR);
}

fn start_watch() -> Result<(), String> {
    let run = |args: &[&str]| Command::new("systemctl").args(args).output();
    let out = run(&["start", UNIT]).map_err(|e| format!("systemctl: {e}"))?;
    if out.status.success() && run(&["is-active", "-q", UNIT]).is_ok_and(|o| o.status.success()) {
        return Ok(());
    }
    Err(format!("{UNIT} did not start. {}", String::from_utf8_lossy(&out.stderr).trim()))
}

/// When the daemon starts: the process that waits has to be there.
pub fn go_on() {
    if waiting().is_some() {
        if let Err(e) = start_watch() {
            eprintln!("{e}");
        }
    }
}

fn end(w: &Waiting, outcome: Outcome, detail: &str, problem: String) -> Result<(), String> {
    let e = Ended { id: w.id.clone(), user: w.user.clone(), outcome, detail: detail.into(), problem, at: now(), told: false };
    let saved = save_json(file("ended.json"), &e);
    forget();
    saved
}

pub fn confirm(id: &str, by: &str) -> Result<(), String> {
    let _changing = Changing::begin()?;
    let w = waiting().ok_or("No change of the network waits for a confirmation. It was confirmed already, or it has gone back.")?;
    if w.id != id {
        return Err("This is the confirmation of another change".into());
    }
    if w.phase != Phase::Waiting || left(&w).is_none_or(|s| s == 0) {
        return Err("It is too late for a confirmation: the configuration from before comes back".into());
    }
    end(&w, Outcome::Confirmed, by, String::new())
}

/// Do not wait any longer. The process that waits takes it back.
pub fn undo_now() -> Result<(), String> {
    let _changing = Changing::begin()?;
    let mut w = waiting().ok_or("No change of the network waits for a confirmation")?;
    w.until = 0;
    save(&w)?;
    start_watch()
}

/// What the unit runs until the change is confirmed or taken back.
pub fn watch() -> Result<(), String> {
    loop {
        let Some(w) = waiting() else { return Ok(()) };
        let why = match (w.phase, left(&w)) {
            (_, None) => Some("the host was started again before somebody confirmed it"),
            (Phase::Waiting, Some(0)) => Some("nobody confirmed it in time"),
            (Phase::Changing, Some(0)) => Some("it took too long"),
            // Whoever changes it holds the lock.
            (Phase::Changing, _) if uptime() > w.until - 300 - u64::from(w.seconds) + 2 && Changing::begin().is_ok() => Some("it was interrupted"),
            _ => None,
        };
        if let Some(why) = why {
            // One that hangs would hold the lock for ever.
            let held = Changing::begin();
            if held.is_err() && w.phase == Phase::Waiting {
                std::thread::sleep(Duration::from_millis(300));
                continue;
            }
            // It may have been confirmed or finished just now.
            match waiting() {
                Some(again) if again.id == w.id && again.phase == w.phase => go_back(&again, why, true)?,
                _ => continue,
            }
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Before the network starts: a change that nobody confirmed does not count.
pub fn before_boot() -> Result<(), String> {
    match waiting() {
        Some(w) if w.boot != boot() => go_back(&w, "the host was started again before somebody confirmed it", false),
        _ => Ok(()),
    }
}

fn go_back(w: &Waiting, why: &str, load: bool) -> Result<(), String> {
    println!("The change of the network by {} is taken back: {why}", w.user);
    let changed = fs::read_to_string(ACTIVE).unwrap_or_default();
    let before = fs::read_to_string(file("interfaces.before")).map_err(|e| format!("{}: {e}", file("interfaces.before").display()))?;
    if w.empty_before {
        let _ = fs::remove_file(ACTIVE);
    } else {
        save_text(ACTIVE, &before)?;
    }
    // To be corrected there instead of being typed again.
    if changed != before && !changed.is_empty() && !Path::new(STAGED).exists() {
        let _ = save_text(STAGED, &changed);
    }
    let mut problem = String::new();
    if load {
        guest_ports::remember(fs::read(file("guests.json")).ok().and_then(|raw| serde_json::from_slice(&raw).ok()).unwrap_or_default());
        let (loaded, lost) = guest_ports::across(|| load_config().or_else(|_| load_config()));
        if let Err(e) = loaded {
            problem = e;
        } else if !lost.is_empty() {
            problem = format!("these guests have no network: {}", lost.join(", "));
        }
        let _ = Command::new("/usr/sbin/timely-banner").status();
    }
    if !problem.is_empty() {
        eprintln!("{problem}");
    }
    end(w, Outcome::Undone, why, problem)
}

/// Have the host use what is in the file.
pub fn load_config() -> Result<(), String> {
    // ifupdown2 keeps a file in there and fails without the directory, which
    // Debian 13 does not have.
    let _ = fs::create_dir_all("/etc/iproute2/rt_tables.d");
    let out = Command::new("ifreload").arg("-a").output().map_err(|e| format!("ifreload failed: {e}"))?;
    if out.status.success() { Ok(()) } else { Err(String::from_utf8_lossy(&out.stderr).trim().to_string()) }
}

/// Once for each change that ended, until it is told.
pub fn news() -> Option<Ended> {
    ended().filter(|e| !e.told)
}

pub fn told(mut e: Ended) {
    if ended().is_some_and(|now| now.id == e.id) {
        e.told = true;
        crate::state::save_json_or_log(file("ended.json"), &e);
    }
}

/// An interface of the host that gets another address with the staged change.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Move {
    pub name: String,
    pub from: Vec<String>,
    pub to: Vec<String>,
    /// It asks for its address, so nobody knows it yet.
    pub asks: bool,
}

/// Addresses by interface, and whether it asks for one.
fn addresses(config: &str) -> std::collections::BTreeMap<String, (Vec<String>, bool)> {
    let mut out = std::collections::BTreeMap::<String, (Vec<String>, bool)>::new();
    let mut at = None;
    for words in config.lines().map(|l| l.split_whitespace().collect::<Vec<_>>()) {
        match words[..] {
            ["iface", name, ..] => {
                out.entry(name.into()).or_default().1 |= words.contains(&"dhcp");
                at = Some(name.to_string());
            }
            ["auto" | "allow-hotplug" | "source" | "source-directory" | "mapping", ..] => at = None,
            ["address", address, ..] => {
                if let Some(entry) = at.as_ref().and_then(|n| out.get_mut(n)) {
                    entry.0.push(address.split('/').next().unwrap_or(address).into());
                }
            }
            _ => {}
        }
    }
    out
}

fn moves_between(now: &str, staged: &str) -> Vec<Move> {
    let (now, staged) = (addresses(now), addresses(staged));
    now.iter()
        .filter(|(_, (from, asked))| !from.is_empty() || *asked)
        .filter_map(|(name, (from, asked))| {
            let (to, asks) = staged.get(name).cloned().unwrap_or_default();
            (*from != to || *asked != asks).then(|| Move { name: name.clone(), from: from.clone(), to, asks })
        })
        .collect()
}

pub fn moves() -> Vec<Move> {
    match fs::read_to_string(STAGED) {
        Ok(staged) => moves_between(&fs::read_to_string(ACTIVE).unwrap_or_default(), &staged),
        Err(_) => Vec::new(),
    }
}

/// What sets up the network of this host instead of /etc/network/interfaces.
/// What is changed there does not come back by itself.
pub fn managed_elsewhere() -> Option<&'static str> {
    let config = guest_ports::host_config();
    let named = |iface: &String| addresses(&config).contains_key(iface);
    let has_files = |dir: &str, end: &str| fs::read_dir(dir).into_iter().flatten().flatten().any(|f| f.file_name().to_string_lossy().ends_with(end));
    let runs = |unit: &str| Command::new("systemctl").args(["is-active", "-q", unit]).status().is_ok_and(|s| s.success());
    let outside = crate::network::uplinks();
    if Path::new("/usr/sbin/ifreload").exists() && (outside.is_empty() || outside.iter().any(named)) {
        return None;
    }
    Some(if has_files("/etc/netplan", ".yaml") {
        "netplan"
    } else if runs("NetworkManager.service") {
        "NetworkManager"
    } else if runs("systemd-networkd.service") {
        "systemd-networkd"
    } else {
        "something else"
    })
}

/// An address that this host has itself.
pub fn of_this_host(ip: std::net::IpAddr) -> bool {
    let out = std::process::Command::new("ip").args(["-o", "addr"]).output().map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
    is_among(ip, &out)
}

fn is_among(ip: std::net::IpAddr, listed: &str) -> bool {
    let ip = ip.to_canonical();
    ip.is_loopback() || listed.lines().filter_map(|l| l.split_whitespace().nth(3)).filter_map(|a| a.split('/').next()?.parse::<std::net::IpAddr>().ok()).any(|a| a == ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: &str = "auto lo\niface lo inet loopback\n\nauto vmbr0\niface vmbr0 inet static\n    address 192.0.2.10/24\n    gateway 192.0.2.1\n    bridge-ports eth0\n\niface eth1 inet dhcp\n";

    #[test]
    fn the_host_knows_its_addresses() {
        let listed = "1: lo    inet 127.0.0.1/8 scope host lo\n2: eth0    inet 192.0.2.5/24 brd 192.0.2.255 scope global eth0\n2: eth0    inet6 2001:db8::5/64 scope global\n3: ppp0    inet 198.51.100.2 peer 198.51.100.1/32 scope global ppp0\n";
        for own in ["127.0.0.9", "::1", "192.0.2.5", "::ffff:192.0.2.5", "2001:db8::5", "198.51.100.2"] {
            assert!(is_among(own.parse().unwrap(), listed), "{own}");
        }
        for other in ["192.0.2.6", "192.0.2.255", "198.51.100.1", "2001:db8::6"] {
            assert!(!is_among(other.parse().unwrap(), listed), "{other}");
        }
    }

    #[test]
    fn says_which_address_changes() {
        assert!(moves_between(NOW, NOW).is_empty());
        let other = NOW.replace("192.0.2.10/24", "192.0.2.20/24");
        assert_eq!(moves_between(NOW, &other), [Move { name: "vmbr0".into(), from: vec!["192.0.2.10".into()], to: vec!["192.0.2.20".into()], asks: false }]);
        let asks = NOW.replace("vmbr0 inet static\n    address 192.0.2.10/24", "vmbr0 inet dhcp");
        assert!(moves_between(NOW, &asks)[0].asks);
        // An address of IPv6 in a part of its own belongs to the same interface.
        let more = format!("{NOW}\niface vmbr0 inet6 static\n    address 2001:db8::1/64\n");
        assert_eq!(moves_between(NOW, &more)[0].to, ["192.0.2.10", "2001:db8::1"]);
        // A new bridge takes nothing away.
        assert!(moves_between(NOW, &format!("{NOW}\nauto vmbr5\niface vmbr5 inet static\n    address 10.0.0.1/24\n")).is_empty());
        assert_eq!(moves_between(NOW, "auto lo\niface lo inet loopback\n").len(), 2);
    }

    #[test]
    fn a_change_of_another_start_has_no_time_left() {
        let w = Waiting { id: "1".into(), phase: Phase::Waiting, user: "root".into(), seconds: 90, until: uptime() + 50, boot: boot(), empty_before: false };
        assert!(left(&w).is_some_and(|s| (48..=50).contains(&s)));
        assert_eq!(left(&Waiting { boot: "other".into(), ..w.clone() }), None);
        assert_eq!(left(&Waiting { until: 0, ..w }), Some(0));
    }

    #[test]
    fn the_time_has_limits() {
        assert!(check_time(29).is_err() && check_time(601).is_err() && check_time(30).is_ok() && check_time(600).is_ok());
    }
}
