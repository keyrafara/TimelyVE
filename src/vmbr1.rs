//! Whose bridge vmbr1 is.
//!
//! On a new server TimelyVE makes the bridge vmbr1 for guests, with DHCP and
//! NAT. A vmbr1 that the administrator made is theirs: nothing is added to it.
//! Versions up to 1.0.0 only looked into /etc/network/interfaces and could add
//! their own settings to such a bridge. [`settle`] undoes that, but never while
//! a guest is on the bridge: guests may live from our DHCP and NAT, and what is
//! left of ours harms nobody.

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
    let hidden = |f: &Path| f.file_name().is_some_and(|n| n.to_string_lossy().starts_with('.'));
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
    files_in(dir).into_iter().filter(|f| hidden(&path) || !hidden(f)).filter(|f| f.file_name().and_then(|n| n.to_str()).is_some_and(|t| fits(name.as_bytes(), t.as_bytes()))).collect()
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

/// Files with settings for vmbr1 besides the ones TimelyVE wrote. With `in_use`
/// only those that a program of this host really reads; without it every file
/// that looks like one.
fn other_definitions(root: &Path, in_use: Option<&dyn Fn(&str) -> bool>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut queue = vec![at(root, MAIN)];
    if in_use.is_none() {
        queue.extend(files_in(&at(root, "/etc/network/interfaces.d")));
    }
    // It knows no `source-directory`. The other ifupdown skips names with a
    // dot there, e.g. backup copies.
    let ifupdown2 = at(root, "/usr/share/ifupdown2").is_dir();
    let plain_name = |f: &PathBuf| f.file_name().is_some_and(|n| n.to_string_lossy().chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'));
    let mut done: Vec<PathBuf> = Vec::new();
    while let Some(file) = queue.pop() {
        if done.contains(&file) {
            continue;
        }
        let text = read(&file);
        for line in text.lines() {
            let mut words = line.split_whitespace();
            let (Some(kind @ ("source" | "source-directory")), Some(path)) = (words.next(), words.next()) else { continue };
            if in_use.is_none() {
                let path = if path.starts_with('/') { path.to_string() } else { format!("/etc/network/{path}") };
                queue.extend(expand(root, &path));
            } else if path.starts_with('/') {
                let is_dir = at(root, path).is_dir();
                match kind {
                    "source" if !is_dir => queue.extend(expand(root, path)),
                    "source-directory" if is_dir && !ifupdown2 => queue.extend(expand(root, path).into_iter().filter(plain_name)),
                    _ => {}
                }
            }
        }
        // Ours is one of those in the main file, if the marker is there.
        let own = usize::from(file == at(root, MAIN) && text.contains(MARKER));
        if stanzas(&text).len() > own {
            out.push(file.clone());
        }
        done.push(file);
    }
    let networkd: &[&str] = &["systemd-networkd"];
    let manager: &[&str] = &["NetworkManager"];
    let either: &[&str] = &["systemd-networkd", "NetworkManager"];
    for (dir, endings, services) in [
        ("/etc/netplan", &["yaml"][..], either),
        ("/run/netplan", &["yaml"], either),
        ("/lib/netplan", &["yaml"], either),
        ("/etc/systemd/network", &["netdev", "network"], networkd),
        ("/run/systemd/network", &["netdev", "network"], networkd),
        ("/etc/NetworkManager/system-connections", &["nmconnection"], manager),
    ] {
        for file in files_in(&at(root, dir)) {
            let text = read(&file);
            let mut lines = text.lines().map(str::trim);
            let mut used = lines.clone().any(|l| l.replace(['"', '\''], "") == "vmbr1:" || l == "Name=vmbr1" || l == "interface-name=vmbr1");
            if let Some(runs) = in_use.filter(|_| used) {
                used = file.extension().is_some_and(|e| endings.iter().any(|x| e == *x))
                    && !file.file_name().is_some_and(|n| n.to_string_lossy().starts_with('.'))
                    && !lines.any(|l| l == "autoconnect=false")
                    && (!dir.ends_with("netplan") || at(root, "/usr/sbin/netplan").exists())
                    && services.iter().any(|s| runs(s));
            }
            if used {
                out.push(file);
            }
        }
    }
    out.sort();
    out
}

fn service_runs(name: &str) -> bool {
    Command::new("systemctl").args(["is-active", "--quiet", name]).status().is_ok_and(|s| s.success())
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
    files.into_iter().chain(started).filter(|f| f.metadata().is_ok_and(|m| m.len() < 256 * 1024)).find(|f| {
        read(f).lines().map(str::trim).filter(|l| !l.starts_with('#')).any(|l| l.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-')).any(|w| w == NAME) && (l.contains("type bridge") || l.contains("addbr")))
    })
}

/// IPv4 addresses on the bridge now, besides ours.
fn other_addresses() -> Vec<String> {
    let out = Command::new("ip").args(["-4", "-o", "addr", "show", "dev", NAME]).output().map(|o| o.stdout).unwrap_or_default();
    String::from_utf8_lossy(&out).lines().filter_map(|l| l.split_whitespace().nth(3).map(String::from)).filter(|a| a != ADDRESS).collect()
}

/// Whether a guest, running or not, may have a network card on the bridge. From
/// their settings, because leases and interfaces are gone after a restart. In
/// doubt the answer is yes.
pub fn has_guests() -> bool {
    guests_in(Path::new("/"))
}

fn guests_in(root: &Path) -> bool {
    let list = |dir: &str| -> std::io::Result<Vec<PathBuf>> { fs::read_dir(at(root, dir))?.map(|e| Ok(e?.path())).collect() };
    // The installation makes these two. If one is missing, its storage is not
    // there yet.
    let (Ok(vms), Ok(cts)) = (list("/var/lib/timely/vms"), list("/var/lib/lxc")) else { return true };
    let others = list("/etc/libvirt/qemu").unwrap_or_default();
    let on_bridge = |file: &Path| match fs::read(file) {
        Ok(raw) => String::from_utf8_lossy(&raw)
            .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_')))
            .any(|w| w == NAME),
        // A directory without settings is no guest, a link to nowhere may be.
        Err(_) => file.symlink_metadata().is_ok() || file.parent().is_none_or(|p| !p.exists()),
    };
    // Containers whose restore is not finished.
    let unfinished = cts.iter().any(|c| c.file_name().is_some_and(|n| n.to_string_lossy().starts_with(".timely-")));
    unfinished
        || cts.iter().filter(|c| !c.is_file()).any(|c| on_bridge(&c.join("config")))
        || vms.iter().chain(&others).filter(|f| !f.is_dir()).any(|f| on_bridge(f))
}

/// Why the bridge is not only ours although our settings are there.
#[derive(Debug, PartialEq)]
enum Theirs {
    /// Settings of the administrator.
    Defined(PathBuf),
    /// Our settings were edited to another address.
    Edited,
    /// A script makes the bridge, with an address of its own. An address alone
    /// says nothing: it can be added to our bridge on purpose.
    Script(PathBuf),
}

impl std::fmt::Display for Theirs {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Self::Defined(file) | Self::Script(file) => write!(f, "{}", file.display()),
            Self::Edited => write!(f, "{MAIN}"),
        }
    }
}

fn theirs(root: &Path, main: &str, addresses: &[String], runs: &dyn Fn(&str) -> bool) -> Option<Theirs> {
    if let Some(file) = other_definitions(root, Some(runs)).into_iter().next() {
        return Some(Theirs::Defined(file));
    }
    if stanzas(main).first().is_some_and(|s| !has_our_address(main, *s)) {
        return Some(Theirs::Edited);
    }
    if addresses.is_empty() {
        return None;
    }
    script_that_makes_it(root).map(Theirs::Script)
}

/// Whether the settings of TimelyVE for the bridge are in place. They stay
/// there while guests need them, see [`settle`].
pub fn is_served() -> bool {
    read(Path::new(MAIN)).contains(MARKER)
}

/// The file with settings of somebody else for a bridge that TimelyVE serves.
pub fn conflict(bridge: &str) -> Option<String> {
    let main = read(Path::new(MAIN));
    if bridge != NAME || !main.contains(MARKER) {
        return None;
    }
    theirs(Path::new("/"), &main, &other_addresses(), &service_runs).map(|t| t.to_string())
}

/// The text without our part.
fn without_ours(main: &str) -> String {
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
        }
    }
    while out.last().is_some_and(|l| l.trim().is_empty()) {
        out.pop();
    }
    format!("{}\n", out.join("\n"))
}

/// Undo what an earlier version did to a vmbr1 that is not ours: only what is
/// ours itself, i.e. the DHCP server, the nftables table, the address and the
/// lines in /etc/network/interfaces. Only without guests on the bridge, and only
/// when the daemon starts: later a guest can be missing for a moment because it
/// is being restored.
pub fn settle() {
    let main = read(Path::new(MAIN));
    if !main.contains(MARKER) {
        return;
    }
    let root = Path::new("/");
    let Some(why) = theirs(root, &main, &other_addresses(), &service_runs) else { return };
    let reason = match &why {
        Theirs::Defined(file) => format!("it has settings in {}", file.display()),
        Theirs::Edited => "its address was changed".into(),
        Theirs::Script(file) => format!("{} makes it", file.display()),
    };
    if has_guests() {
        println!("vmbr1 is not only managed by TimelyVE ({reason}), but guests use it. Nothing is changed, so that they keep their network");
        return;
    }
    let _lock = crate::state::lock();
    crate::network::leave_vmbr1();
    let change = |text: &str| match &why {
        Theirs::Edited => text.lines().filter(|l| l.trim() != MARKER).map(|l| format!("{l}\n")).collect(),
        _ => without_ours(text),
    };
    // The administrator may have chosen the same address.
    let same_address = other_definitions(root, None).into_iter().chain(script_that_makes_it(root)).any(|f| {
        let text = read(&f);
        let text = if f == Path::new(MAIN) { without_ours(&text) } else { text };
        text.contains("10.10.10.1/") || text.split_whitespace().any(|w| w == "10.10.10.1")
    });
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
    println!("vmbr1 was not made by TimelyVE ({reason}). DHCP, NAT, address and settings of TimelyVE were taken off it; {MAIN} as it was is in /var/lib/timely/interfaces.before-vmbr1");
}

/// Whether the installation may make vmbr1, or why not.
pub fn may_be_made() -> Result<(), String> {
    let root = Path::new("/");
    if let Some(file) = other_definitions(root, None).into_iter().next() {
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
    if bridge != NAME || crate::network::serves_vmbr1() {
        return None;
    }
    let root = Path::new("/");
    let file = other_definitions(root, Some(&service_runs)).into_iter().next().or_else(|| script_that_makes_it(root));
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

    /// `services`: the network programs that run.
    fn verdict(files: &[(&str, &str)], addresses: &[&str], services: &[&str]) -> Option<Theirs> {
        let root = host(files);
        let main = read(&at(&root, MAIN));
        let addresses: Vec<String> = addresses.iter().map(|a| a.to_string()).collect();
        let out = theirs(&root, &main, &addresses, &|s| services.contains(&s));
        let _ = fs::remove_dir_all(&root);
        let short = |f: PathBuf| Path::new("/").join(f.strip_prefix(&root).unwrap());
        match out {
            Some(Theirs::Defined(f)) => Some(Theirs::Defined(short(f))),
            Some(Theirs::Script(f)) => Some(Theirs::Script(short(f))),
            other => other,
        }
    }

    const OWN: &str = "auto vmbr1\niface vmbr1 inet static\n\taddress 192.168.50.1/24\n\tbridge-ports none\n";

    fn defined(file: &str) -> Option<Theirs> {
        Some(Theirs::Defined(file.into()))
    }

    #[test]
    fn ours_is_told_from_one_of_the_administrator() {
        assert_eq!(verdict(&[(MAIN, OURS)], &[], &[]), None);
        let sourced = |line: &str| format!("{line}\n{OURS}");
        let stock = sourced("source /etc/network/interfaces.d/*");
        assert_eq!(verdict(&[(MAIN, &stock), ("/etc/network/interfaces.d/guests", OWN)], &[], &[]), defined("/etc/network/interfaces.d/guests"));
        assert_eq!(verdict(&[(MAIN, &sourced("source /etc/net/*.cfg")), ("/etc/net/a.cfg", OWN), ("/etc/net/a.old", OWN)], &[], &[]), defined("/etc/net/a.cfg"));
        assert_eq!(verdict(&[(MAIN, &format!("{OWN}\n{OURS}"))], &[], &[]), defined(MAIN));
        // vmbr10 is another bridge.
        assert_eq!(verdict(&[(MAIN, &stock), ("/etc/network/interfaces.d/x", "auto vmbr10\niface vmbr10 inet manual\n")], &[], &[]), None);
    }

    #[test]
    fn files_that_nothing_reads_do_not_count() {
        let dir = "source-directory /etc/network/interfaces.d";
        let with = |line: &str, file: &str, more: &[(&str, &str)]| {
            let main = format!("{line}\n{OURS}");
            let file = format!("/etc/network/interfaces.d/{file}");
            verdict(&[&[(MAIN, main.as_str()), (file.as_str(), OWN)], more].concat(), &[], &[])
        };
        assert_eq!(with("", "guests", &[]), None, "no source line");
        assert_eq!(with("# source /etc/network/interfaces.d/*", "guests", &[]), None);
        assert_eq!(with("source /etc/network/interfaces.d/*", ".guests.swp", &[]), None);
        assert_eq!(with("source /etc/network/interfaces.d", "guests", &[]), None);
        assert_eq!(with(dir, "guests", &[]), defined("/etc/network/interfaces.d/guests"));
        assert_eq!(with(dir, "guests.bak", &[]), None);
        assert_eq!(with(dir, "guests", &[("/usr/share/ifupdown2/x", "")]), None);
        // A new installation is more careful.
        let root = host(&[(MAIN, "auto lo\n"), ("/etc/network/interfaces.d/guests.bak", OWN)]);
        assert_eq!(other_definitions(&root, None).len(), 1);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn other_network_programs_count_only_if_they_run() {
        let plan = ("/etc/netplan/1.yaml", "network:\n  bridges:\n    vmbr1:\n      dhcp4: no\n");
        let netdev = ("/etc/systemd/network/v.netdev", "[NetDev]\nName=vmbr1\nKind=bridge\n");
        let manager = ("/etc/NetworkManager/system-connections/v.nmconnection", "[connection]\ntype=bridge\ninterface-name=vmbr1\n");
        let tool = ("/usr/sbin/netplan", "");
        let of = |files: &[(&str, &str)], services: &[&str]| verdict(&[&[(MAIN, OURS)], files].concat(), &[], services);
        for (files, service) in [(&[plan, tool][..], "systemd-networkd"), (&[plan, tool], "NetworkManager"), (&[netdev], "systemd-networkd"), (&[manager], "NetworkManager")] {
            assert_eq!(of(files, &[service]), defined(files[0].0));
            assert_eq!(of(files, &[]), None);
        }
        assert_eq!(of(&[plan], &["systemd-networkd"]), None, "netplan is not installed");
        assert_eq!(of(&[netdev], &["NetworkManager"]), None);
        assert_eq!(of(&[("/etc/systemd/network/v.netdev.bak", netdev.1)], &["systemd-networkd"]), None);
        let off = manager.1.replace("interface-name", "autoconnect=false\ninterface-name");
        assert_eq!(of(&[(manager.0, &off)], &["NetworkManager"]), None);
    }

    #[test]
    fn another_address_alone_leaves_the_bridge_ours() {
        let more = ["192.168.50.1/24"];
        let hook = OURS.replace("    bridge-ports", "    post-up ip addr add 192.168.50.1/24 dev vmbr1\n    bridge-ports");
        assert_eq!(verdict(&[(MAIN, &hook)], &more, &[]), None);
        let script = ("/usr/local/sbin/net", "ip link add name vmbr1 type bridge\nip addr add 192.168.50.1/24 dev vmbr1\n");
        assert_eq!(verdict(&[(MAIN, OURS), script], &more, &[]), Some(Theirs::Script(script.0.into())));
        assert_eq!(verdict(&[(MAIN, OURS), script], &[], &[]), None);
        assert_eq!(verdict(&[(MAIN, &OURS.replace("10.10.10.1/24", "192.168.50.1/24"))], &[], &[]), Some(Theirs::Edited));
        // Written like this by hand, it is the same address.
        assert_eq!(verdict(&[(MAIN, &OURS.replace("10.10.10.1/24", "10.10.10.1\n    netmask 255.255.255.0"))], &[], &[]), None);
    }

    #[test]
    fn guests_on_the_bridge_are_found_in_their_settings() {
        let of = |files: &[(&str, &str)]| {
            let root = host(&[&[("/var/lib/timely/vms/1.json", "{}"), ("/var/lib/lxc/x/config", "")], files].concat());
            let out = guests_in(&root);
            (root, out)
        };
        let ct = "/var/lib/lxc/a/config";
        let vm = "/var/lib/timely/vms/100.json";
        for (there, files) in [
            (false, &[("/etc/hostname", "x")][..]),
            (false, &[(ct, "lxc.net.0.link = vmbr0\n"), (vm, r#"{"bridge":"vmbr10"}"#), ("/var/lib/lxc/b/rootfs/x", ""), ("/var/lib/lxc/note", "")]),
            (true, &[(ct, "lxc.net.0.type = veth\nlxc.net.1.link=vmbr1\n")]),
            (true, &[(vm, r#"{"bridge":"vmbr0","extra_nics":["virtio,bridge=vmbr1,tag=5"]}"#)]),
            (true, &[(ct, "lxc.net.0.link = vmbr1.20\n")]),
            (true, &[("/etc/libvirt/qemu/x.xml", "<source bridge='vmbr1'/>")]),
            // A restore is not finished.
            (true, &[("/var/lib/lxc/.timely-replaced-a/files", "")]),
        ] {
            let (root, found) = of(files);
            assert_eq!(found, there, "{files:?}");
            let _ = fs::remove_dir_all(root);
        }
        // The storage with the settings is not there yet, or that of one guest.
        for gone in ["/var/lib/timely", "/var/lib/lxc", "/var/lib/lxc/x"] {
            let (root, _) = of(&[]);
            let path = at(&root, gone);
            fs::remove_dir_all(&path).unwrap();
            assert!(gone == "/var/lib/lxc/x" || guests_in(&root), "{gone}");
            std::os::unix::fs::symlink("/nonexistent/timely", &path).unwrap();
            assert!(guests_in(&root), "{gone}");
            let _ = fs::remove_dir_all(root);
        }
    }

    #[test]
    fn only_our_lines_are_taken_out() {
        assert_eq!(without_ours(OURS), "auto lo\niface lo inet loopback\n");
        let more = format!("{OURS}\nauto vmbr2\niface vmbr2 inet manual\n    bridge-ports none\n");
        assert_eq!(without_ours(&more), "auto lo\niface lo inet loopback\n\n\nauto vmbr2\niface vmbr2 inet manual\n    bridge-ports none\n");
        // One of the administrator before ours stays.
        let theirs = "auto vmbr1\niface vmbr1 inet static\n    address 192.168.50.1/24\n";
        assert_eq!(without_ours(&format!("{theirs}\n{}", OURS.split_once("\n\n").unwrap().1)), theirs);
        assert_eq!(without_ours(theirs), theirs);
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
