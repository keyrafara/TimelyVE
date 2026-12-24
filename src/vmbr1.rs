//! Whose bridge vmbr1 is.
//!
//! On a new server TimelyVE makes the bridge vmbr1 for guests, with DHCP and
//! NAT. A vmbr1 that the administrator made is theirs: nothing is added to it.
//! Versions up to 1.0.0 only looked into /etc/network/interfaces and could add
//! their own settings to such a bridge, which [`take_back`] undoes.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const ADDRESS: &str = "10.10.10.1/24";
const NAME: &str = "vmbr1";
const MARKER: &str = "# Timely guest NAT (vmbr1)";
const MAIN: &str = "/etc/network/interfaces";

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

fn at(root: &Path, path: &str) -> PathBuf {
    root.join(path.trim_start_matches('/'))
}

/// Files in a directory, by name.
fn files_in(dir: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.is_file()).collect();
    out.sort();
    out
}

/// `*` and `?`, as `source` lines have them, in the last part of the path.
fn expand(root: &Path, pattern: &str) -> Vec<PathBuf> {
    let path = at(root, pattern);
    let (Some(dir), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str())) else { return Vec::new() };
    if path.is_dir() {
        return files_in(&path);
    }
    fn fits(p: &[u8], t: &[u8]) -> bool {
        match (p.first(), t.first()) {
            (None, None) => true,
            (Some(b'*'), _) => fits(&p[1..], t) || (!t.is_empty() && fits(p, &t[1..])),
            (Some(b'?'), Some(_)) => fits(&p[1..], &t[1..]),
            (Some(a), Some(b)) if a == b => fits(&p[1..], &t[1..]),
            _ => false,
        }
    }
    files_in(dir).into_iter().filter(|f| f.file_name().and_then(|n| n.to_str()).is_some_and(|t| fits(name.as_bytes(), t.as_bytes()))).collect()
}

/// Whether a line begins a new part of an interfaces file.
fn begins_part(line: &str) -> bool {
    let first = line.split_whitespace().next().unwrap_or("");
    matches!(first, "auto" | "iface" | "mapping" | "no-auto-down" | "no-scripts" | "rename" | "template") || first.starts_with("allow-") || first.starts_with("source")
}

/// Line numbers of each `iface vmbr1 inet …` with its options.
fn stanzas(text: &str) -> Vec<(usize, usize)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let words: Vec<&str> = line.split_whitespace().collect();
        if words.len() >= 3 && words[0] == "iface" && words[1] == NAME && words[2] == "inet" {
            let end = lines[i + 1..].iter().position(|l| begins_part(l) || l.trim_start().starts_with('#') || l.trim().is_empty()).map_or(lines.len(), |n| i + 1 + n);
            out.push((i, end));
        }
    }
    out
}

fn has_our_address(text: &str, (from, to): (usize, usize)) -> bool {
    let option = |name: &str| text.lines().take(to).skip(from).find_map(|l| l.trim().strip_prefix(name).filter(|r| r.starts_with(char::is_whitespace)).map(str::trim));
    match option("address") {
        Some(a) if a == ADDRESS => true,
        Some(a) => Some(a) == ADDRESS.split('/').next() && matches!(option("netmask"), Some("255.255.255.0" | "24")),
        None => false,
    }
}

/// Files with settings for vmbr1 besides the ones TimelyVE wrote.
fn other_definitions(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut queue = vec![at(root, MAIN)];
    queue.extend(files_in(&at(root, "/etc/network/interfaces.d")));
    let mut done: Vec<PathBuf> = Vec::new();
    while let Some(file) = queue.pop() {
        if done.contains(&file) {
            continue;
        }
        let text = read(&file);
        for line in text.lines() {
            let mut words = line.split_whitespace();
            if matches!(words.next(), Some("source" | "source-directory")) {
                queue.extend(words.flat_map(|p| {
                    let p = if p.starts_with('/') { p.to_string() } else { format!("/etc/network/{p}") };
                    expand(root, &p)
                }));
            }
        }
        // Ours is one of those in the main file, if the marker is there.
        let own = usize::from(file == at(root, MAIN) && text.contains(MARKER));
        if stanzas(&text).len() > own {
            out.push(file.clone());
        }
        done.push(file);
    }
    for dir in ["/etc/netplan", "/run/netplan", "/lib/netplan", "/etc/systemd/network", "/run/systemd/network", "/etc/NetworkManager/system-connections"] {
        for file in files_in(&at(root, dir)) {
            let defines = read(&file).lines().map(str::trim).any(|l| {
                l.replace(['"', '\''], "") == "vmbr1:" || l == "Name=vmbr1" || l == "interface-name=vmbr1"
            });
            if defines {
                out.push(file);
            }
        }
    }
    out.sort();
    out
}

/// A script that makes the bridge.
fn script_that_makes_it(root: &Path) -> Option<PathBuf> {
    let mut files = vec![at(root, "/etc/rc.local")];
    for dir in ["/usr/local/bin", "/usr/local/sbin", "/etc/network/if-pre-up.d", "/etc/network/if-up.d", "/etc/cron.d", "/etc/systemd/system"] {
        files.extend(files_in(&at(root, dir)));
    }
    let started: Vec<PathBuf> = files
        .iter()
        .filter(|f| f.extension().is_some_and(|e| e == "service"))
        .flat_map(|f| read(f).lines().filter(|l| l.trim().starts_with("Exec")).flat_map(|l| l.split(['=', ' ']).filter(|w| w.starts_with('/')).map(|w| at(root, w)).collect::<Vec<_>>()).collect::<Vec<_>>())
        .filter(|f| f.metadata().is_ok_and(|m| m.is_file() && m.len() < 256 * 1024))
        .collect();
    files.into_iter().chain(started).find(|f| {
        read(f).lines().map(str::trim).filter(|l| !l.starts_with('#')).any(|l| l.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-')).any(|w| w == NAME) && (l.contains("type bridge") || l.contains("addbr")))
    })
}

/// IPv4 addresses on the bridge now, besides ours.
fn other_addresses() -> Vec<String> {
    let out = Command::new("ip").args(["-4", "-o", "addr", "show", "dev", NAME]).output().map(|o| o.stdout).unwrap_or_default();
    String::from_utf8_lossy(&out).lines().filter_map(|l| l.split_whitespace().nth(3).map(String::from)).filter(|a| a != ADDRESS).collect()
}

/// Whether a guest has an address from our network.
fn guests_use_it() -> bool {
    let ours = "10.10.10.";
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let leased = read(Path::new("/run/timely-guest-dnsmasq.leases")).lines().any(|l| {
        let mut cols = l.split_whitespace();
        let until: u64 = cols.next().and_then(|t| t.parse().ok()).unwrap_or(0);
        (until == 0 || until > now) && cols.nth(1).is_some_and(|ip| ip.starts_with(ours))
    });
    let mut settings = files_in(Path::new("/var/lib/timely/vms"));
    settings.extend(fs::read_dir("/var/lib/lxc").into_iter().flatten().flatten().map(|e| e.path().join("config")));
    leased || settings.iter().any(|f| read(f).contains(ours))
}

/// Why the bridge is not ours although our settings are there.
#[derive(Debug, PartialEq)]
enum Theirs {
    /// Settings of the administrator.
    Defined(PathBuf),
    /// Our settings were edited to another address.
    Edited,
    /// Made outside of the settings of the host.
    Address(String),
}

fn theirs(root: &Path, main: &str, addresses: &[String], used: impl Fn() -> bool) -> Option<Theirs> {
    if let Some(file) = other_definitions(root).into_iter().next() {
        return Some(Theirs::Defined(file));
    }
    let own = stanzas(main);
    if own.first().is_some_and(|s| !has_our_address(main, *s)) {
        return Some(Theirs::Edited);
    }
    // An address may also have been added to our bridge on purpose. Guests in
    // our network would be cut off then.
    addresses.first().filter(|_| !used()).map(|a| Theirs::Address(a.clone()))
}

/// Whether TimelyVE made the bridge and nobody else has settings for it.
pub fn is_ours() -> bool {
    let main = read(Path::new(MAIN));
    main.contains(MARKER) && theirs(Path::new("/"), &main, &other_addresses(), guests_use_it).is_none()
}

/// The text without our part. `keep` leaves a bridge without an address, for a
/// setup that may count on the bridge being there.
fn without_ours(main: &str, keep: bool) -> String {
    let lines: Vec<&str> = main.lines().collect();
    let Some(marker) = lines.iter().position(|l| l.trim() == MARKER) else { return main.to_string() };
    let own = stanzas(main).into_iter().find(|(from, _)| *from > marker).or_else(|| stanzas(main).into_iter().next());
    let mut out: Vec<String> = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let words: Vec<&str> = line.split_whitespace().collect();
        // `auto` lines between the marker and the interface.
        let ours = i == marker || own.is_some_and(|(from, to)| (from..to).contains(&i) || (i > marker && i < from && words.len() == 2 && matches!(words[0], "auto" | "allow-hotplug") && words[1] == NAME));
        if !ours {
            out.push(line.to_string());
        } else if i == marker && keep {
            out.extend(["auto vmbr1", "iface vmbr1 inet manual", "    bridge-ports none", "    bridge-stp off", "    bridge-fd 0"].map(String::from));
        }
    }
    while out.last().is_some_and(|l| l.trim().is_empty()) {
        out.pop();
    }
    format!("{}\n", out.join("\n"))
}

/// Undo what an earlier version did to a vmbr1 that is not ours: only what is
/// ours itself, i.e. the DHCP server, the nftables table, the address and the
/// lines in /etc/network/interfaces.
pub fn take_back() {
    let main = read(Path::new(MAIN));
    if !main.contains(MARKER) {
        return;
    }
    let root = Path::new("/");
    let Some(why) = theirs(root, &main, &other_addresses(), guests_use_it) else { return };
    let _lock = crate::state::lock();
    crate::network::leave_vmbr1();
    let change = |text: &str| match &why {
        Theirs::Defined(_) => without_ours(text, false),
        Theirs::Edited => text.lines().filter(|l| l.trim() != MARKER).map(|l| format!("{l}\n")).collect(),
        Theirs::Address(_) => without_ours(text, script_that_makes_it(root).is_none()),
    };
    // The administrator may have chosen the same address.
    let same_address = match &why {
        Theirs::Defined(_) => other_definitions(root).iter().any(|f| {
            let text = read(f);
            let text = if f == Path::new(MAIN) { without_ours(&text, false) } else { text };
            text.contains("10.10.10.1/") || text.split_whitespace().any(|w| w == "10.10.10.1")
        }),
        _ => false,
    };
    if !same_address {
        let _ = Command::new("ip").args(["addr", "del", ADDRESS, "dev", NAME]).output();
    }
    let _ = crate::state::save_text("/var/lib/timely/interfaces.before-vmbr1", &main);
    for file in [MAIN, "/etc/network/interfaces.new"] {
        let text = read(Path::new(file));
        if text.contains(MARKER) {
            if let Err(e) = crate::state::save_text(file, &change(&text)) {
                eprintln!("{e}");
            }
        }
    }
    let reason = match &why {
        Theirs::Defined(file) => format!("it has settings in {}", file.display()),
        Theirs::Edited => "its address was changed".into(),
        Theirs::Address(a) => format!("it has the address {a}, which TimelyVE did not set"),
    };
    println!("vmbr1 was not made by TimelyVE ({reason}). DHCP, NAT, address and settings of TimelyVE were taken off it; {MAIN} as it was is in /var/lib/timely/interfaces.before-vmbr1");
}

/// Whether the installation may make vmbr1, or why not.
pub fn may_be_made() -> Result<(), String> {
    let root = Path::new("/");
    if let Some(file) = other_definitions(root).into_iter().next() {
        return Err(format!("vmbr1 has settings in {} already", file.display()));
    }
    if read(Path::new(MAIN)).contains(MARKER) {
        return Err("vmbr1 is set up already".into());
    }
    if Path::new("/sys/class/net").join(NAME).exists() {
        return Err("there is a vmbr1 already".into());
    }
    script_that_makes_it(root).map_or(Ok(()), |f| Err(format!("{} makes a vmbr1", f.display())))
}

/// For the Network page: a vmbr1 that TimelyVE leaves alone.
pub fn note(bridge: &str) -> Option<(&'static str, String)> {
    if bridge != NAME || is_ours() {
        return None;
    }
    let root = Path::new("/");
    let file = other_definitions(root).into_iter().next().or_else(|| script_that_makes_it(root));
    Some(("not-ours", file.map(|f| f.display().to_string()).unwrap_or_default()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const OURS: &str = "auto lo\niface lo inet loopback\n\n# Timely guest NAT (vmbr1)\nauto vmbr1\nallow-hotplug vmbr1\niface vmbr1 inet static\n    address 10.10.10.1/24\n    bridge-ports none\n    bridge-stp off\n    bridge-fd 0\n";

    fn host(files: &[(&str, &str)]) -> PathBuf {
        let root = std::env::temp_dir().join(format!("timely-vmbr1-{}", crate::auth::random_hex(6)));
        for (path, text) in files {
            let file = at(&root, path);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, text).unwrap();
        }
        root
    }

    fn verdict(files: &[(&str, &str)], addresses: &[&str], used: bool) -> Option<Theirs> {
        let root = host(files);
        let main = read(&at(&root, MAIN));
        let addresses: Vec<String> = addresses.iter().map(|a| a.to_string()).collect();
        let out = theirs(&root, &main, &addresses, || used);
        let _ = fs::remove_dir_all(&root);
        match out {
            Some(Theirs::Defined(f)) => Some(Theirs::Defined(Path::new("/").join(f.strip_prefix(&root).unwrap()))),
            other => other,
        }
    }

    #[test]
    fn ours_is_told_from_one_of_the_administrator() {
        assert_eq!(verdict(&[(MAIN, OURS)], &[], false), None);
        let own = "auto vmbr1\niface vmbr1 inet static\n\taddress 192.168.50.1/24\n\tbridge-ports none\n";
        let defined = |f: &str| Some(Theirs::Defined(f.into()));
        assert_eq!(verdict(&[(MAIN, OURS), ("/etc/network/interfaces.d/guests", own)], &[], true), defined("/etc/network/interfaces.d/guests"));
        let sourced = format!("source /etc/net/*.cfg\n{OURS}");
        assert_eq!(verdict(&[(MAIN, &sourced), ("/etc/net/a.cfg", own), ("/etc/net/a.old", own)], &[], false), defined("/etc/net/a.cfg"));
        assert_eq!(verdict(&[(MAIN, &format!("{own}\n{OURS}"))], &[], false), defined(MAIN));
        assert_eq!(verdict(&[(MAIN, OURS), ("/etc/netplan/1.yaml", "network:\n  bridges:\n    vmbr1:\n      dhcp4: no\n")], &[], false), defined("/etc/netplan/1.yaml"));
        assert_eq!(verdict(&[(MAIN, OURS), ("/etc/systemd/network/v.netdev", "[NetDev]\nName=vmbr1\nKind=bridge\n")], &[], false), defined("/etc/systemd/network/v.netdev"));
        // vmbr10 is another bridge.
        assert_eq!(verdict(&[(MAIN, OURS), ("/etc/network/interfaces.d/x", "auto vmbr10\niface vmbr10 inet manual\n")], &[], false), None);
    }

    #[test]
    fn another_address_counts_unless_guests_are_in_our_network() {
        assert_eq!(verdict(&[(MAIN, OURS)], &["192.168.50.1/24"], false), Some(Theirs::Address("192.168.50.1/24".into())));
        assert_eq!(verdict(&[(MAIN, OURS)], &["192.168.50.1/24"], true), None);
        assert_eq!(verdict(&[(MAIN, &OURS.replace("10.10.10.1/24", "192.168.50.1/24"))], &[], true), Some(Theirs::Edited));
        // Written like this by hand, it is the same address.
        assert_eq!(verdict(&[(MAIN, &OURS.replace("10.10.10.1/24", "10.10.10.1\n    netmask 255.255.255.0"))], &[], false), None);
    }

    #[test]
    fn only_our_lines_are_taken_out() {
        assert_eq!(without_ours(OURS, false), "auto lo\niface lo inet loopback\n");
        let more = format!("{OURS}\nauto vmbr2\niface vmbr2 inet manual\n    bridge-ports none\n");
        assert_eq!(without_ours(&more, false), "auto lo\niface lo inet loopback\n\n\nauto vmbr2\niface vmbr2 inet manual\n    bridge-ports none\n");
        let kept = without_ours(&more, true);
        assert!(kept.contains("iface vmbr1 inet manual\n    bridge-ports none\n") && !kept.contains("10.10.10.1") && !kept.contains(MARKER));
        assert!(kept.ends_with("iface vmbr2 inet manual\n    bridge-ports none\n"));
        // One of the administrator before ours stays.
        let theirs = "auto vmbr1\niface vmbr1 inet static\n    address 192.168.50.1/24\n";
        assert_eq!(without_ours(&format!("{theirs}\n{}", OURS.split_once("\n\n").unwrap().1), false), theirs);
        assert_eq!(without_ours(theirs, false), theirs);
    }

    #[test]
    fn scripts_that_make_the_bridge_are_found() {
        let root = host(&[("/etc/systemd/system/net.service", "[Service]\nExecStart=/opt/net.sh up\n"), ("/opt/net.sh", "#!/bin/sh\n# ip link add vmbr1 type bridge\nip link add name vmbr1 type bridge\n"), ("/usr/local/bin/x", "ip link add vmbr10 type bridge\n")]);
        assert_eq!(script_that_makes_it(&root), Some(at(&root, "/opt/net.sh")));
        fs::remove_file(at(&root, "/opt/net.sh")).unwrap();
        assert_eq!(script_that_makes_it(&root), None);
        let _ = fs::remove_dir_all(root);
    }
}
