//! What somebody needs who looks for a problem on this host, in one archive, and
//! nothing that opens anything.
//!
//! Settings are not copied: each line of them is written from fields that are named
//! here. Logs and the output of programs are free text, so they are cleaned twice:
//! of every secret that this host has saved, and of what looks like one.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{json, Value};

use crate::workdir::WorkDir;

pub struct Report {
    pub name: String,
    pub bytes: Vec<u8>,
}

/// For one file. Of a log the end counts.
const MOST: usize = 1_500_000;
const HIDDEN: &str = "***";

/// `hide`: names and addresses become numbers, the same one for the same thing.
pub fn build(hide: bool) -> Result<Report, String> {
    static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let Ok(_one) = ONE.try_lock() else { return Err("A report is being made already. Try again in a moment.".into()) };
    let sections: [(&str, fn() -> String); 12] = [
        ("summary.txt", summary),
        ("services.txt", services),
        ("log-timelyve.txt", || log(&["timely-daemon", "timely-proxy", "timely-statd", "timely-ha", "timely-guests", "timely-dhcp", "timely-banner", "timely-network-undo", "timely-network-before"])),
        ("log-system.txt", || log(&["lxc", "lxcfs", "networking", "systemd-networkd", "systemd-resolved", "dnsmasq", "corosync", "nfs-server", "smbd", "zfs-mount", "zfs-import-cache", "docker"])),
        ("log-kernel.txt", || run("journalctl", &["-k", "-p", "warning", "--since", "-3 days", "--no-pager", "-o", "short-iso"])),
        ("storage.txt", storage),
        ("network.txt", network),
        ("firewall.txt", || several(&[("nft", &["list", "ruleset"]), ("iptables-save", &[]), ("ip6tables-save", &[])])),
        ("guests.json", guests),
        ("cluster.txt", cluster),
        ("tasks.txt", tasks),
        ("audit.txt", audit),
    ];
    let texts: Vec<(&str, String)> = std::thread::scope(|s| {
        let all: Vec<_> = sections.iter().map(|(name, make)| (*name, s.spawn(make))).collect();
        all.into_iter().map(|(name, t)| (name, t.join().unwrap_or_else(|_| "This part could not be made".into()))).collect()
    });
    let cleaner = Cleaner::of_this_host(hide);
    let dir = WorkDir::new("timely-report")?;
    let stamp = run("date", &["-u", "+%Y%m%d-%H%M%S"]);
    let top = format!("timely-report-{}", stamp.trim());
    let inside = dir.path().join(&top);
    fs::create_dir(&inside).map_err(|e| e.to_string())?;
    for (name, text) in &texts {
        fs::write(inside.join(name), cleaner.clean(end_of(text, MOST))).map_err(|e| e.to_string())?;
    }
    let out = Command::new("tar").args(["-C"]).arg(dir.path()).args(["--owner=0", "--group=0", "-czf", "-", &top]).stderr(Stdio::null()).output().map_err(|e| format!("tar: {e}"))?;
    if !out.status.success() || out.stdout.is_empty() {
        return Err("The report could not be packed".into());
    }
    Ok(Report { name: format!("{top}.tar.gz"), bytes: out.stdout })
}

fn end_of(text: &str, most: usize) -> &str {
    if text.len() <= most {
        return text;
    }
    let from = (text.len() - most..text.len()).find(|i| text.as_bytes()[i - 1] == b'\n').unwrap_or(text.len());
    &text[from..]
}

/* ------------------------------------------------ what is in it */

fn run(program: &str, args: &[&str]) -> String {
    let out = Command::new("timeout").arg("15").arg(program).args(args).env("LC_ALL", "C").stdin(Stdio::null()).output();
    match out {
        Ok(o) if o.status.code() == Some(127) => String::new(),
        Ok(o) => String::from_utf8_lossy(&[o.stdout, o.stderr].concat()).into_owned(),
        Err(_) => String::new(),
    }
}

/// Programs that are not there are left out.
fn several(all: &[(&str, &[&str])]) -> String {
    let mut out = String::new();
    for (program, args) in all {
        let text = run(program, args);
        if !text.trim().is_empty() {
            let _ = writeln!(out, "# {program} {}\n{}\n", args.join(" "), end_of(&text, MOST / 4).trim_end());
        }
    }
    out
}

fn log(units: &[&str]) -> String {
    let mut args = vec!["--since", "-3 days", "--no-pager", "-o", "short-iso", "-n", "12000"];
    for u in units {
        args.extend(["-u", u]);
    }
    run("journalctl", &args)
}

fn summary() -> String {
    let t = crate::telemetry::collect_telemetry();
    let mut out = format!("TimelyVE {}\n", env!("CARGO_PKG_VERSION"));
    let os = fs::read_to_string("/etc/os-release").unwrap_or_default();
    let _ = writeln!(out, "{}", os.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=")).unwrap_or("unknown system").trim_matches('"'));
    let _ = writeln!(out, "host {}\nkernel {}\ncpu {} cores, {:.0} % in use\nmemory {} of {} MiB in use\nkvm {}\n", t.hostname, t.kernel, t.cpu_cores, t.cpu_usage_pct, t.mem_used_bytes >> 20, t.mem_total_bytes >> 20, t.kvm_available);
    out + &several(&[
        ("date", &["--iso-8601=seconds"]),
        ("uptime", &[]),
        ("systemd-detect-virt", &[]),
        ("lscpu", &[]),
        ("free", &["-m"]),
        ("dpkg-query", &["-W", "-f", "${Package} ${Version} ${db:Status-Abbrev}\n", "timelyve", "lxc", "lxcfs", "qemu-system-x86", "ifupdown2", "netplan.io", "dnsmasq", "nftables", "iptables", "corosync", "zfsutils-linux", "samba", "nfs-kernel-server"]),
        ("openssl", &["x509", "-in", "/etc/timely/tls/cert.pem", "-noout", "-subject", "-issuer", "-enddate"]),
    ])
}

fn services() -> String {
    several(&[
        ("systemctl", &["--failed", "--no-pager", "--no-legend"]),
        ("systemctl", &["list-units", "--all", "--no-pager", "--plain", "timely-*", "lxc*", "networking*", "systemd-networkd*", "dnsmasq*", "corosync*", "smbd*", "nfs-server*", "docker*", "run-timely*"]),
        ("systemctl", &["show", "timely-daemon", "timely-proxy", "timely-statd", "timely-ha", "-p", "Id,ActiveState,SubState,NRestarts,ExecMainStartTimestamp,MemoryCurrent,Result"]),
        ("ss", &["-tlnp"]),
    ])
}

fn storage() -> String {
    let pools: Vec<Value> = crate::storage_pools::list_pools()
        .into_iter()
        .map(|p| json!({ "id": p.id, "kind": p.kind, "target": p.target, "mountpoint": p.mountpoint, "content": p.content, "enabled": p.enabled, "used_bytes": p.used_bytes, "total_bytes": p.total_bytes, "problem": p.problem }))
        .collect();
    format!("# pools\n{}\n\n", lines(&pools)) + &several(&[
        ("df", &["-hT"]),
        ("df", &["-i"]),
        ("lsblk", &["-o", "NAME,SIZE,TYPE,FSTYPE,MOUNTPOINTS,MODEL,ROTA,STATE"]),
        ("losetup", &["-a"]),
        ("zpool", &["status", "-v"]),
        ("zfs", &["list"]),
        ("pvs", &[]),
        ("vgs", &[]),
        ("lvs", &[]),
        ("cat", &["/proc/mdstat"]),
        ("iscsiadm", &["-m", "session"]),
    ])
}

fn network() -> String {
    let undo = crate::network_undo::ended().map(|e| json!({ "outcome": e.outcome, "detail": e.detail, "problem": e.problem, "at": e.at }));
    format!("# last change: {}\n# waiting: {}\n# set up by: {}\n\n", undo.unwrap_or_default(), crate::network_undo::waiting().is_some(), crate::network_undo::managed_elsewhere().unwrap_or("/etc/network/interfaces")) + &several(&[
        ("ip", &["-br", "link"]),
        ("ip", &["-br", "address"]),
        ("ip", &["route"]),
        ("ip", &["-6", "route"]),
        ("ip", &["rule"]),
        ("bridge", &["link"]),
        ("bridge", &["vlan"]),
        ("cat", &["/etc/resolv.conf"]),
        ("sysctl", &["net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding", "net.bridge.bridge-nf-call-iptables"]),
    ]) + &interface_files().into_iter().map(|f| format!("# {}\n{}\n", f.display(), known_lines(&text_of(&f)))).collect::<String>()
}

fn interface_files() -> Vec<PathBuf> {
    let mut all: Vec<PathBuf> = ["/etc/network/interfaces", "/etc/network/interfaces.new"].iter().map(PathBuf::from).collect();
    all.extend(files_in("/etc/network/interfaces.d"));
    all.retain(|f| f.is_file());
    all
}

/// Of a line that is not known only its first word: others have the passwords of a
/// Wi-Fi, of a tunnel or of PPPoE, and commands can have anything.
fn known_lines(text: &str) -> String {
    let (mut out, mut goes_on) = (String::new(), false);
    for line in text.lines() {
        let inside = &line[..line.len() - line.trim_start().len()];
        let first: String = line.trim_start().chars().take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_')).collect();
        let known = ["auto", "iface", "inherits", "address", "netmask", "broadcast", "gateway", "pointopoint", "metric", "mtu", "hwaddress", "source", "source-directory", "vlan_raw_device"].contains(&first.as_str())
            || ["allow-", "no-auto-", "bridge-", "bridge_", "bond-", "vlan-", "dns-"].iter().any(|k| first.starts_with(k));
        if line.trim().is_empty() {
            out.push('\n');
        } else if goes_on {
            let _ = writeln!(out, "{inside}{HIDDEN}");
        } else if known {
            let _ = writeln!(out, "{}", line.trim_end());
        } else if line.trim_start().starts_with('#') {
            let _ = writeln!(out, "{inside}# {HIDDEN}");
        } else {
            let _ = writeln!(out, "{inside}{first} {HIDDEN}");
        }
        goes_on = line.trim_end().ends_with('\\');
    }
    out
}

fn lines(all: &[Value]) -> String {
    all.iter().map(Value::to_string).collect::<Vec<_>>().join("\n")
}

/// Every field is named here. What a guest was told at its start, its environment, its
/// notes and its keys are not among them.
fn guests() -> String {
    let vms = crate::kvm::list_vms().unwrap_or_default().into_iter().map(|v| {
        let c = v.config;
        json!({
            "vm": c.id, "name": c.name, "status": v.status, "sockets": c.sockets, "cores": c.cores, "cpu_type": c.cpu_type, "cpu_limit": c.cpu_limit, "memory_mb": c.memory_mb, "balloon_min_mb": c.balloon_min_mb, "numa": c.numa,
            "disk_gb": c.disk_gb, "storage": c.storage, "disk_bus": c.disk_bus, "disk_cache": c.disk_cache, "iothread": c.iothread, "discard": c.discard, "extra_disks_gb": c.extra_disks, "iso": c.iso,
            "bridge": c.bridge, "net_mode": c.net_mode, "vlan": c.vlan, "nic_model": c.nic_model, "nics": 1 + c.extra_nics.len(), "bios": c.bios, "machine": c.machine, "display": c.display, "boot_order": c.boot_order,
            "onboot": c.onboot, "template": c.is_template, "hibernated": c.hibernated, "tpm2": c.tpm2, "agent": c.agent, "cloudinit": c.cloudinit.is_some(), "pci_devices": c.pci_devices, "usb_devices": c.usb_devices.len(), "shared_folders": c.virtiofs_shares.len(),
        })
    });
    let cts = crate::lxc::list_containers().unwrap_or_default().into_iter().map(|c| {
        json!({
            "ct": c.ctid, "name": c.name, "status": c.state, "ipv4": c.ipv4, "ipv6": c.ipv6, "autostart": c.autostart, "cores": c.cores, "memory_mb": c.memory_max_mb, "swap_mb": c.swap_max_mb, "memory_used_bytes": c.memory_used_bytes,
            "bridge": c.bridge, "net_mode": c.net_mode, "vlan": c.vlan, "nics": 1 + c.extra_nics.len(), "disk_gb": c.disk_gb, "disk_used_bytes": c.disk_used_bytes, "rootfs": c.rootfs_path, "volumes": c.mp_volumes.len(), "mounts": c.mounts.len(), "devices": c.devices.len(),
            "unprivileged": c.unprivileged, "nesting": c.nesting, "keyctl": c.features_keyctl, "fuse": c.features_fuse, "template": c.is_template, "uptime_secs": c.uptime_secs,
        })
    });
    lines(&vms.chain(cts).collect::<Vec<_>>())
}

fn cluster() -> String {
    let mut out = String::new();
    match crate::cluster::load_cluster() {
        None => out.push_str("no cluster\n"),
        Some(c) => {
            let _ = writeln!(out, "{} with {} nodes", c.cluster_name, c.nodes.len());
            for n in c.nodes {
                let _ = writeln!(out, "{} {} {}", n.name, n.role, n.endpoint);
            }
        }
    }
    let ha: Vec<Value> = crate::cluster::list_ha_resources().into_iter().map(|r| json!({ "guest": r.vmid, "kind": r.resource_type, "owner": r.owner_node, "wanted": r.desired_state, "group": r.group, "enabled": r.enabled })).collect();
    let schedules: Vec<Value> = crate::backup::list_schedules().into_iter().map(|s| serde_json::to_value(s).unwrap_or_default()).map(|s| json!({ "id": s["id"], "enabled": s["enabled"], "kind": s["target_type"], "every_hours": s["interval_hours"], "keep": s["keep_last"], "storage": s["storage"], "last_run": s["last_run"], "last_status": s["last_status"] })).collect();
    let o = crate::system::get_datacenter_options().whole();
    let _ = writeln!(out, "\n# high availability\n{}\n\n# backup schedules\n{}\n\n# options\n{}\n", lines(&ha), lines(&schedules), json!({ "ct_from": o.first_ct_id, "vm_from": o.first_vm_id, "up_to": o.next_id_max, "max_workers": o.max_workers, "migration_type": o.migration_type, "speed_limit_mbps": o.speed_limit_mbps }));
    out + &several(&[("corosync-quorumtool", &["-s"]), ("ceph", &["-s"])])
}

fn tasks() -> String {
    let all = saved_tasks();
    let mut shown: Vec<&crate::tasks::TaskEntry> = all.iter().collect();
    shown.sort_by_key(|t| std::cmp::Reverse(t.started_at));
    let (mut out, mut fine) = (String::new(), 0);
    for t in shown {
        // Of those that went well only the newest: they say what was done last.
        if t.status == "ok" {
            fine += 1;
            if fine > 40 {
                continue;
            }
        }
        let _ = writeln!(out, "{} {:<9} {} {} by {}: {}", t.started_at, t.status, t.action, t.target, t.user, t.output.trim().replace('\n', "\n    "));
    }
    out
}

fn saved_tasks() -> Vec<crate::tasks::TaskEntry> {
    fs::read_to_string("/var/log/timely/tasks/index.json").ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

fn audit() -> String {
    crate::auth::list_audit_log(300).into_iter().map(|e| format!("{} {} {} {} {} {}\n", e.ts, if e.ok { "ok" } else { "no" }, e.user, e.action, e.target, e.detail)).collect()
}

/* ------------------------------------------------ what must not be in it */

/// Names of settings whose value is a secret.
fn secretish(key: &str) -> bool {
    // `allow-hotplug`, `passive-interface`, `pci-passthrough`: names of other things.
    let k = ["hotplug", "passive", "passthr", "passed", "passing", "bypass"].iter().fold(key.to_ascii_lowercase(), |k, other| k.replace(other, ""));
    ["pass", "pwd", "secret", "token", "psk", "credential", "cookie", "private", "apikey", "api_key", "api-key", "accesskey", "access_key", "authkey", "auth_key", "sharedkey", "key-string", "webhook", "salt", "hash", "recovery", "otp", "seed"].iter().any(|w| k.contains(w))
        || ["key", "auth", "authorization", "sig", "signature"].contains(&last_part(&k))
}

/// `wireless-key1`: key
fn last_part(key: &str) -> &str {
    key.trim_end_matches(|c: char| c.is_ascii_digit()).rsplit(['_', '-', '.']).next().unwrap_or("")
}

/// Words that have a password behind them also without a sign: `password x`,
/// `wpa-psk x`, `message-digest-key 1 md5 x`. Not `token` or `key` alone, which
/// other words follow as often.
fn a_password(key: &str) -> bool {
    let k = key.to_ascii_lowercase().replace('_', "-");
    let last = last_part(&k);
    ["password", "passwd", "passphrase", "passcode"].iter().any(|w| last.ends_with(w))
        || ["psk", "pwd", "secret"].contains(&last)
        || (last == "pass" && k.contains('-'))
        || k == "key-string"
        || (last == "key" && ["wireless", "wep", "authentication", "digest", "shared", "preshared", "secret", "auth", "access", "api", "encryption"].iter().any(|w| k.trim_end_matches(|c: char| c.is_ascii_digit()).trim_end_matches("-key").ends_with(w)))
}

/// What a log says about a password, without saying it. Anything else behind the
/// word is hidden: a sentence that lost a word can still be read.
const ABOUT: &[&str] = &[
    "a", "about", "accepted", "again", "age", "aging", "ago", "all", "already", "and", "are", "as", "at", "attempt", "attempts", "auth", "authentication", "be", "because", "been", "but", "by", "can", "cannot", "change", "changed", "changes", "check", "checked", "contains", "correct",
    "could", "days", "denied", "did", "disabled", "does", "empty", "enabled", "encryption", "entry", "error", "expired", "expires", "expiry", "failed", "failure", "failures", "field", "file", "for", "found", "from", "given", "has", "hash", "hashes", "hashing", "have", "helper", "if", "in",
    "incorrect", "invalid", "is", "it", "key", "keys", "length", "less", "login", "manager", "matches", "may", "minimum", "mismatch", "missing", "more", "must", "needed", "needs", "never", "no", "not", "of", "ok", "on", "only", "or", "policy", "prompt", "protected", "protection", "provided",
    "quality", "rejected", "removed", "request", "requests", "required", "reset", "saved", "set", "should", "store", "successfully", "supplied", "than", "that", "the", "times", "to", "too", "twice", "unchanged", "unlocked", "until", "update", "updated", "user", "verification", "was", "were", "when", "which", "will", "with", "without", "wrong",
];

fn about(word: &str) -> bool {
    let w = word.trim_matches(|c: char| c.is_ascii_punctuation());
    w.is_empty() || ABOUT.contains(&w.to_ascii_lowercase().as_str())
}

struct Cleaner {
    /// As they are saved here and as others write them, the longest first.
    secrets: Vec<String>,
    /// Names of people, guests and hosts, and what stands for them.
    names: Vec<(String, String)>,
    hide: bool,
    /// The same for all files.
    numbers: std::cell::RefCell<Numbers>,
}

/// `under`: the shortest that counts there, when a name above says that it is a
/// secret. A short `token_name` is an ordinary word more often than a password is.
fn secrets_in(value: &Value, under: Option<usize>, out: &mut BTreeSet<String>) {
    match value {
        Value::String(s) if under.is_some_and(|least| s.chars().count() >= least) => {
            out.insert(s.clone());
        }
        Value::Array(all) => all.iter().for_each(|v| secrets_in(v, under, out)),
        Value::Object(all) => all.iter().for_each(|(k, v)| secrets_in(v, if a_password(k) { Some(4) } else { under.or(secretish(k).then_some(6)) }, out)),
        _ => {}
    }
}

/// Also what is not UTF-8, as the output of programs is read.
fn text_of(file: &Path) -> String {
    fs::read(file).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default()
}

fn files_in(dir: impl AsRef<Path>) -> Vec<PathBuf> {
    let mut all: Vec<PathBuf> = fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.is_file()).collect();
    all.sort();
    all
}

/// Files where a secret of this host can be, of TimelyVE and of the system.
fn places() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = [
        "/etc/timely", "/etc/timely/tls", "/var/lib/timely", "/var/lib/timely/vms", "/var/lib/timely/moving", "/var/lib/timely/ha-configs", "/var/lib/timely/network-undo",
        "/etc/network", "/etc/network/interfaces.d", "/etc/netplan", "/etc/systemd/network", "/etc/NetworkManager/system-connections", "/etc/wpa_supplicant", "/etc/wireguard", "/etc/ppp", "/etc/frr", "/etc/corosync", "/etc/ceph", "/etc/iscsi", "/var/lib/ceph/bootstrap-osd",
    ].iter().map(PathBuf::from).collect();
    let below = |dir: &str| fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect::<Vec<_>>();
    for dir in ["/var/lib/lxc", "/var/lib/ceph/mon", "/var/lib/ceph/mgr", "/var/lib/ceph/mds", "/var/lib/ceph/osd"] {
        dirs.extend(below(dir));
    }
    dirs.iter().flat_map(files_in).collect()
}

fn saved_secrets(files: &[PathBuf]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for file in files {
        let (text, name) = (text_of(file), file.file_name().unwrap_or_default().to_string_lossy().into_owned());
        if let Ok(value) = serde_json::from_str::<Value>(&text) {
            secrets_in(&value, None, &mut out);
            continue;
        }
        // Nothing but a secret is in these.
        let all_of_it = name.ends_with(".pem") || name == "authkey" || name == "admin.secret";
        for l in text.lines().map(str::trim).filter(|l| !l.starts_with('#')) {
            if all_of_it && !l.starts_with('-') {
                out.insert(l.to_string());
            }
            // chap-secrets: client, server, secret, addresses
            if name.ends_with("-secrets") {
                out.extend(l.split_whitespace().nth(2).map(|w| w.trim_matches('"').to_string()));
            }
            match l.split_once(['=', ':']) {
                // An environment of a container: NAME=value, whatever it is called.
                Some((k, v)) if k.trim() == "lxc.environment" => out.extend(v.split_once('=').map(|(_, v)| v.trim().to_string())),
                Some((k, v)) if secretish(k.trim()) => {
                    out.insert(v.trim().trim_matches(['"', '\'']).to_string());
                    if !v.contains(['=', ':']) {
                        continue;
                    }
                }
                _ => {}
            }
            out.extend(behind_a_word(l));
            // And as in any other text: in a command, or several in one line.
            out.extend(secrets_of(l).into_iter().filter(|s| s.named).map(|s| l[s.from..s.to].to_string()));
        }
    }
    // `key 0:x`, `s:x`: a log can have it without that.
    let plain: Vec<String> = out.iter().filter(|s| s.as_bytes().get(1) == Some(&b':') && s.as_bytes()[0].is_ascii_alphanumeric()).map(|s| s[2..].to_string()).collect();
    out.extend(plain);
    // Shorter ones would take words out of every line.
    out.retain(|s| s.chars().count() >= 4 && !about(s) && !["true", "false", "none", "null", "auto", "shared", "default", "secure", "insecure", "optional", "sha1", "sha256", "sha384", "sha512", "aes256", HIDDEN].contains(&s.to_ascii_lowercase().as_str()));
    out
}

/// `wpa-psk my own phrase`, `neighbor 192.0.2.1 password x`: to the end of the line,
/// as these files mean it.
fn behind_a_word(line: &str) -> Option<String> {
    let first = line.split_whitespace().next()?;
    if ["pre-up", "up", "post-up", "pre-down", "down", "post-down"].contains(&first) {
        return None;
    }
    let mut at = 0;
    for word in line.split_inclusive(char::is_whitespace) {
        at += word.len();
        let word = word.trim();
        if a_password(word) || (word == first && secretish(word)) {
            let value = line[at + kinds(&line[at..])..].trim();
            let inner = value.trim_matches(['"', '\'']);
            return Some(inner.to_string()).filter(|v| !v.is_empty() && !v.starts_with(['=', ':']));
        }
    }
    None
}

/// `1 md5 x`, `8 x`: how far it is to x
fn kinds(text: &str) -> usize {
    let mut at = text.len() - text.trim_start().len();
    while let Some(end) = text[at..].find(char::is_whitespace) {
        let word = &text[at..at + end];
        let next = at + end + (text[at + end..].len() - text[at + end..].trim_start().len());
        if next == text.len() || !((word.len() <= 2 && word.bytes().all(|b| b.is_ascii_digit())) || ["md5", "sha1", "sha256", "hmac-sha-256", "hex", "ascii"].contains(&word)) {
            break;
        }
        at = next;
    }
    at
}

/// The same secret in JSON, in a link, in a log that shows bytes, and in base64.
fn forms(secret: &str) -> BTreeSet<String> {
    let json = serde_json::to_string(secret).unwrap_or_default();
    let json = json[1.min(json.len())..json.len().saturating_sub(1).max(1.min(json.len()))].to_string();
    let wide = |text: &str| text.encode_utf16().map(|u| if u < 128 { (u as u8 as char).to_string() } else { format!("\\u{u:04x}") }).collect::<String>();
    let link = |keep: &str, space: &str, small: bool| secret.bytes().map(|b| match b {
        b' ' => space.to_string(),
        b if b.is_ascii_alphanumeric() || keep.as_bytes().contains(&b) => (b as char).to_string(),
        b if small => format!("%{b:02x}"),
        b => format!("%{b:02X}"),
    }).collect::<String>();
    let shown = secret.bytes().map(|b| if b.is_ascii() { (b as char).to_string() } else { format!("\\x{b:02x}") }).collect::<String>();
    let mut out: BTreeSet<String> = [secret.to_string(), wide(&json), json.replace('\\', "\\\\").replace('"', "\\\""), json, shown, secret.replace('\'', "'\\''")].into();
    for (keep, space) in [("-_.~", "%20"), ("-_.~/", "%20"), ("-_.*", "+"), ("-_.!~*'()", "%20")] {
        out.extend([link(keep, space, false), link(keep, space, true)]);
    }
    let base = crate::auth::base64url_nopad(secret.as_bytes());
    out.extend([base.replace('-', "+").replace('_', "/"), base]);
    out
}

fn every_form(saved: BTreeSet<String>) -> Vec<String> {
    let mut out: Vec<String> = saved.iter().flat_map(|s| forms(s)).collect::<BTreeSet<_>>().into_iter().collect();
    out.sort_by_key(|s| std::cmp::Reverse(s.len()));
    out
}

impl Cleaner {
    fn of_this_host(hide: bool) -> Self {
        Self { secrets: every_form(saved_secrets(&places())), names: if hide { names_here() } else { Vec::new() }, hide, numbers: Default::default() }
    }

    fn clean(&self, text: &str) -> String {
        let mut text = text.to_string();
        for s in &self.secrets {
            if text.contains(s.as_str()) {
                // A short one only as a word, or it takes a piece out of others.
                text = if s.chars().count() < 6 { replace_word(&text, s, HIDDEN) } else { text.replace(s.as_str(), HIDDEN) };
            }
        }
        let mut numbers = self.numbers.borrow_mut();
        let (mut out, mut in_key) = (String::with_capacity(text.len()), false);
        for line in text.lines() {
            if line.contains("-----BEGIN ") {
                in_key = true;
                let _ = writeln!(out, "{}{HIDDEN}", line.split("-----BEGIN ").next().unwrap_or(""));
            }
            if in_key {
                in_key = !line.contains("-----END ");
                continue;
            }
            let mut line = without_secrets(line);
            if self.hide {
                for (name, instead) in &self.names {
                    line = replace_word(&line, name, instead);
                }
                line = numbers.hide(&line);
            }
            out.push_str(&line);
            out.push('\n');
        }
        out
    }
}

/// What looks like a secret, wherever it comes from.
fn without_secrets(line: &str) -> String {
    let line = &without_hashes(line);
    let (mut out, mut at) = (String::with_capacity(line.len()), 0);
    for s in secrets_of(line) {
        out.push_str(&without_long(&line[at..s.from]));
        out.push_str(HIDDEN);
        at = s.to;
    }
    out + &without_long(&line[at..])
}

/// A piece of a line. `named`: a word before it says what it is.
#[derive(Debug, PartialEq)]
struct Secret {
    from: usize,
    to: usize,
    named: bool,
}

const GAPS: [char; 4] = [' ', '\t', ',', ';'];

fn secrets_of(line: &str) -> Vec<Secret> {
    let mut out: Vec<Secret> = Vec::new();
    let mut at = 0;
    while at < line.len() {
        at += line[at..].len() - line[at..].trim_start_matches(GAPS).len();
        let end = line[at..].find(GAPS).map_or(line.len(), |e| at + e);
        if end == at {
            break;
        }
        let found = secret_at(line, at, end);
        at = found.last().map_or(end, |s| s.to.max(end));
        out.extend(found.into_iter().filter(|s| s.from < s.to));
    }
    out
}

/// What the word from `at` to `end` has, or announces.
fn secret_at(line: &str, at: usize, end: usize) -> Vec<Secret> {
    let word = &line[at..end];
    let named = |(from, to): (usize, usize)| vec![Secret { from, to, named: true }];
    // A link keeps its host. The rest can be all that somebody needs to use it.
    if let Some(begin) = word.find("://").map(|i| at + i + 3) {
        let stop = line[begin..end].find(['/', '?', '#', '"', '\'']).map_or(end, |i| begin + i);
        let host = line[begin..stop].rfind('@').map(|i| begin + i);
        let mut all: Vec<Secret> = host.map(|h| Secret { from: begin, to: h, named: false }).into_iter().collect();
        if stop + 1 < end {
            let from = if line[stop..].starts_with('/') { stop + 1 } else { stop };
            all.push(Secret { from, to: end, named: false });
        }
        return all;
    }
    // `key=x`, `"key":"x"`, `{"a":"key=x"}`
    for (i, _) in word.match_indices(['=', ':']) {
        let key = word[..i].trim_end_matches(['"', '\'', '\\']);
        let from = key.rfind(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))).map_or(0, |k| k + key[k..].chars().next().map_or(1, char::len_utf8));
        let key = &key[from..];
        let value = at + i + 1;
        if !secretish(key) || line[value..].starts_with("chauthtok") {
            continue;
        }
        if value < end {
            return named(value_from(line, value));
        }
        // `key: x` and `password: my own phrase`, but of `key= x` only the next word
        let next = value + (line[value..].len() - line[value..].trim_start().len());
        return named(if a_password(key) && word.ends_with(':') { to_the_end(line, next) } else { value_from(line, next) });
    }
    let bare = word.trim_matches(['"', '\'', '(', '[', '{', '\\', ')', ']']);
    let next = end + (line[end..].len() - line[end..].trim_start().len());
    let rest = &line[next..];
    if rest.is_empty() || line[end..].starts_with([',', ';']) || bare.contains('/') {
        return Vec::new();
    }
    // `key = x`
    if let Some(sign) = ["=>", "->", "=", ":"].into_iter().find(|s| rest.starts_with(s)).filter(|_| secretish(bare)) {
        let value = next + sign.len();
        let value = value + (line[value..].len() - line[value..].trim_start().len());
        return named(if a_password(bare) { to_the_end(line, value) } else { value_from(line, value) });
    }
    if bare.eq_ignore_ascii_case("bearer") || (bare.starts_with("--") && secretish(bare)) {
        return named(value_from(line, next));
    }
    // A command: its network and its phrase.
    if bare == "wpa_passphrase" {
        return named((next, line.len()));
    }
    // `key 0:x`, as iw and iwconfig have it
    let following = rest.split_whitespace().next().unwrap_or("");
    if ["key", "keys"].contains(&bare) {
        let mut pieces = following.splitn(3, ':');
        let kind = pieces.next().unwrap_or("");
        let numbered = pieces.next().is_some() && kind.len() == 1 && kind.starts_with(|c: char| c.is_ascii_digit() || c == 's' || c == 'd');
        let mixed = following.len() >= 5 && !following.contains('/') && following.bytes().any(|b| b.is_ascii_digit());
        return if numbered || mixed { named((next, next + following.len())) } else { Vec::new() };
    }
    if !a_password(bare) {
        return Vec::new();
    }
    let mut value = next + kinds(rest);
    // `password is x`, but not `password is wrong`
    for verb in ["is ", "was "] {
        if let Some(r) = line[value..].strip_prefix(verb) {
            value = line.len() - r.trim_start().len();
        }
    }
    if about(line[value..].split_whitespace().next().unwrap_or("")) {
        return Vec::new();
    }
    named(value_from(line, value))
}

/// To the quote that closes it, or to the next gap.
fn value_from(line: &str, from: usize) -> (usize, usize) {
    for scheme in ["Bearer ", "Basic ", "Digest "] {
        if let Some(rest) = line[from..].strip_prefix(scheme) {
            return value_from(line, line.len() - rest.trim_start().len());
        }
    }
    let text = &line[from..];
    for quote in ["\\\"", "\"", "'"] {
        let Some(inner) = text.strip_prefix(quote) else { continue };
        let begin = from + quote.len();
        let (mut at, bytes) = (0, inner.as_bytes());
        while at < bytes.len() {
            if inner[at..].starts_with(quote) {
                let after = begin + at + quote.len();
                // 'it'\''s my own': a shell goes on with it
                if let Some(rest) = line[after..].strip_prefix("\\''").filter(|_| quote == "'") {
                    return (begin, value_from(line, line.len() - rest.len() - 1).1);
                }
                return (begin, if line[after..].starts_with(|c: char| c.is_alphanumeric() || (c == '\\' && quote == "'")) { line[after..].find(GAPS).map_or(line.len(), |e| after + e) } else { begin + at });
            }
            at += if bytes[at] == b'\\' { 1 + inner[at + 1..].chars().next().map_or(0, char::len_utf8) } else { inner[at..].chars().next().map_or(1, char::len_utf8) };
        }
        return (begin, line.len());
    }
    let to = text.find(GAPS).map_or(line.len(), |e| from + e);
    (from, to)
}

fn to_the_end(line: &str, from: usize) -> (usize, usize) {
    if line[from..].starts_with(['"', '\'', '\\']) { value_from(line, from) } else { (from, line.len()) }
}

/// Passwords as Linux and this panel save them: `$6$…`, `$y$…`, `$argon2id$…`.
fn without_hashes(line: &str) -> String {
    let (mut out, mut rest) = (String::with_capacity(line.len()), line);
    while let Some(at) = ["$argon2", "$1$", "$2a$", "$2b$", "$2y$", "$5$", "$6$", "$7$", "$y$", "$gy$"].iter().filter_map(|k| rest.find(k)).min() {
        out.push_str(&rest[..at]);
        out.push_str(HIDDEN);
        let end = rest[at..].find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ':')).map_or(rest.len(), |e| at + e);
        rest = &rest[end..];
    }
    out + rest
}

/// Long mixed rows of letters and digits.
fn without_long(word: &str) -> String {
    let mut out = String::with_capacity(word.len());
    let part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '_' | '-');
    let mut rest = word;
    while !rest.is_empty() {
        let end = rest.find(|c| !part(c)).unwrap_or(rest.len());
        let (run, after) = rest.split_at(end);
        out.push_str(if looks_random(run) { HIDDEN } else { run });
        let next = after.chars().next().map_or(0, char::len_utf8);
        out.push_str(&after[..next]);
        rest = &after[next..];
    }
    out
}

fn looks_random(run: &str) -> bool {
    let uuid = run.len() == 36 && run.split('-').map(str::len).eq([8, 4, 4, 4, 12]);
    let (digits, upper, lower) = run.chars().fold((0, 0, 0), |(d, u, l), c| (d + c.is_ascii_digit() as u32, u + c.is_ascii_uppercase() as u32, l + c.is_ascii_lowercase() as u32));
    let hex = run.chars().all(|c| c.is_ascii_hexdigit());
    run.len() >= 24 && !uuid && digits >= 3 && lower + upper >= 3 && (hex || (upper >= 3 && lower >= 3) || (run.len() >= 32 && !run.contains('-')))
}

/* ------------------------------------------------ names and addresses */

fn people_of_the_system() -> Vec<String> {
    let all = fs::read_to_string("/etc/passwd").unwrap_or_default();
    all.lines().map(|l| l.split(':').collect::<Vec<_>>()).filter(|u| u.len() > 2 && u[2].parse::<u32>().is_ok_and(|id| (1000..60000).contains(&id))).map(|u| u[0].to_string()).collect()
}

/// Guests and people that are gone are still in the list of tasks.
fn names_in_tasks(all: &[crate::tasks::TaskEntry]) -> (Vec<String>, Vec<String>) {
    let (mut guests, mut people) = (Vec::new(), Vec::new());
    for t in all {
        let target = t.target.strip_prefix("ct/").unwrap_or(&t.target);
        if t.action.starts_with("ct-") {
            // `web`, `web->copy`, `web@monday`, `web (stop)`
            guests.extend(target.split(['@', ' ']).next().unwrap_or("").split("->").map(String::from));
        } else if t.action.starts_with("vm-") || t.action == "esxi-import" {
            guests.extend(target.split_once('(').map(|(_, n)| n.trim_end_matches(')').to_string()));
        } else if ["user-", "smb-user"].iter().any(|a| t.action.starts_with(a)) {
            people.push(target.to_string());
        }
        // A container is in the names of its backups.
        for text in [&t.target, &t.output] {
            guests.extend(text.split("vzdump-lxc-").skip(1).filter_map(|r| r.split(['/', '.', ' ', '\n']).next()?.rsplit_once('-').map(|(n, _)| n.to_string())));
        }
        people.push(t.user.clone());
    }
    (guests, people)
}

fn names_here() -> Vec<(String, String)> {
    let mut out = BTreeMap::new();
    let mut add = |kind: &str, all: Vec<String>| {
        let all: BTreeSet<String> = all.into_iter().map(|n| n.trim().to_string()).filter(|n| n.len() >= 2 && n != "root" && n != "localhost").collect();
        for (i, n) in all.into_iter().enumerate() {
            out.entry(n).or_insert(format!("{kind}-{}", i + 1));
        }
    };
    let strings = |file: &str, key: &str| -> Vec<String> {
        let v: Value = fs::read_to_string(file).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
        v.as_array().into_iter().flatten().filter_map(|u| u[key].as_str().map(String::from)).collect()
    };
    let cluster = crate::cluster::load_cluster();
    let mut hosts: Vec<String> = ["/etc/hostname", "/proc/sys/kernel/hostname"].iter().filter_map(|f| fs::read_to_string(f).ok()).collect();
    hosts.extend(cluster.iter().flat_map(|c| c.nodes.iter().map(|n| n.name.clone())));
    add("host", hosts);
    add("cluster", cluster.into_iter().map(|c| c.cluster_name).collect());
    let mut guests: Vec<String> = crate::kvm::list_vms().unwrap_or_default().into_iter().map(|v| v.config.name).collect();
    guests.extend(crate::lxc::list_containers().unwrap_or_default().into_iter().flat_map(|c| [c.name, c.hostname]));
    let (gone, people) = names_in_tasks(&saved_tasks());
    guests.extend(gone);
    add("guest", guests);
    add("user", strings("/etc/timely/users.json", "username").into_iter().chain(people).chain(people_of_the_system()).flat_map(|u| [u.split('@').next().unwrap_or("").to_string(), u]).collect());
    add("pool", strings("/etc/timely/resource-pools.json", "id"));
    let mut out: Vec<(String, String)> = out.into_iter().collect();
    out.sort_by_key(|(n, _)| std::cmp::Reverse(n.len()));
    out
}

/// Only where it is not a part of another word.
fn replace_word(text: &str, word: &str, instead: &str) -> String {
    let (mut out, mut rest, mut before) = (String::with_capacity(text.len()), text, None);
    while let Some(at) = rest.find(word) {
        let left = rest[..at].chars().next_back().or(before);
        let after = &rest[at + word.len()..];
        out.push_str(&rest[..at]);
        let alone = !left.is_some_and(char::is_alphanumeric) && !after.chars().next().is_some_and(char::is_alphanumeric);
        out.push_str(if alone { instead } else { word });
        before = word.chars().next_back();
        rest = after;
    }
    out.push_str(rest);
    out
}

/// The same number for the same address everywhere.
#[derive(Default)]
struct Numbers(BTreeMap<String, String>, BTreeMap<&'static str, u32>);

/// Ends of names that are files, units and programs, not hosts.
const NOT_HOSTS: [&str; 46] = [
    "service", "socket", "timer", "mount", "automount", "slice", "scope", "target", "path", "swap", "device", "conf", "json", "jsonl", "log", "rs", "so", "qcow2", "raw", "iso", "img", "gz", "zst", "xz", "tar", "lzo", "sh", "py", "txt", "pem", "key", "crt", "lock", "pid", "new", "bak", "tmp", "network", "link", "netdev", "deb", "x", "all", "default", "html", "js",
];

impl Numbers {
    fn of(&mut self, kind: &'static str, what: &str) -> String {
        if let Some(known) = self.0.get(what) {
            return known.clone();
        }
        let n = self.1.entry(kind).or_default();
        *n += 1;
        let name = format!("{kind}-{n}");
        self.0.insert(what.to_string(), name.clone());
        name
    }

    fn hide(&mut self, line: &str) -> String {
        let part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '-' | '_' | '@' | '+');
        let (mut out, mut rest) = (String::with_capacity(line.len()), line);
        while !rest.is_empty() {
            let end = rest.find(|c| !part(c)).unwrap_or(rest.len());
            let (run, after) = rest.split_at(end);
            out.push_str(&self.word(run));
            let next = after.chars().next().map_or(0, char::len_utf8);
            out.push_str(&after[..next]);
            rest = &after[next..];
        }
        out
    }

    fn word(&mut self, run: &str) -> String {
        let trimmed = run.trim_matches(['.', ':', '-']);
        let core = if run.contains("::") { run } else { trimmed };
        if core.len() < 4 {
            return run.to_string();
        }
        let put = |new: String| run.replacen(core, &new, 1);
        // An address with a port behind it.
        let (host, port) = match core.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') && p.bytes().all(|b| b.is_ascii_digit()) => (h, format!(":{p}")),
            _ => (core, String::new()),
        };
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            let plain = match ip {
                std::net::IpAddr::V4(v) => v.is_loopback() || v.is_unspecified() || v.octets()[0] == 255 || v.is_multicast(),
                std::net::IpAddr::V6(v) => v.is_loopback() || v.is_unspecified() || v.is_multicast(),
            };
            let inside = match ip {
                std::net::IpAddr::V4(v) => v.is_private() || v.is_link_local() || (v.octets()[0] == 100 && v.octets()[1] & 0xc0 == 64),
                std::net::IpAddr::V6(v) => v.segments()[0] & 0xfe00 == 0xfc00 || v.segments()[0] & 0xffc0 == 0xfe80,
            };
            return if plain { run.to_string() } else { put(format!("{}{port}", self.of(if inside { "inside" } else { "public" }, &ip.to_string()))) };
        }
        if core.len() == 17 && core.split([':', '-']).count() == 6 && core.split([':', '-']).all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit())) {
            return put(self.of("mac", &core.to_lowercase()));
        }
        if let Some((_, domain)) = core.split_once('@') {
            return if domain.contains('.') { put(self.of("mail", &core.to_lowercase())) } else { run.to_string() };
        }
        let last = host.rsplit('.').next().unwrap_or("");
        if host.contains('.') && last.len() >= 2 && last.bytes().all(|b| b.is_ascii_alphabetic()) && !NOT_HOSTS.contains(&last) && !host.starts_with(['_', '.']) && !host.contains('_') && !["net.", "kernel.", "vm.", "lxc.", "org.", "io."].iter().any(|k| host.starts_with(k)) {
            return put(format!("{}{port}", self.of("domain", &host.to_lowercase())));
        }
        run.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_that_looks_like_a_secret_stays() {
        for line in [
            "smtp_pass=MARK-er-1", "password: MARK", "\"password\":\"MARK\",\"x\":1", "db password = MARK", "curl --token MARK https://x", "Authorization: Bearer MARK", "authorization: Basic MARK=",
            "see https://hooks.example.com/services/MARK/x", "mount //nas/share -o username=a,password=MARK,vers=3", "smb://someone:MARK@nas.example/share", "https://x.example/?key=MARK", "TimelyAPIToken=root!x=MARK",
            "hash $6$salt12345$MARKMARKMARK", "$argon2id$v=19$m=19456,t=2,p=1$MARK$MARK", "a1b2c3MARKd4e5F6g7H8i9J0k1L2m3N4", "psk=MARK", "secret_key = \"MARK\"", "--password=MARK now", "cookie: session=MARK", "wpa-psk MARK1aB2cD3eF4gH5iJ6kL7mN8oP9",
            "wpa-psk MARK", "wireless-key1 s:MARK", "neighbor 192.0.2.1 password MARK", "neighbor 192.0.2.1 password 8 MARK", "ip ospf message-digest-key 1 md5 MARK", "key-string MARK", "iw dev wlan0 connect home key 0:MARK", "iwconfig wlan0 key s:MARK", "wpa_passphrase home MARK",
            "the password is MARK", "password \"my MARK\" was given", "password='my MARK'", "{\"a\":{\"password\":\"my, \\\"own\\\" MARK\"}}", "{\\\"password\\\":\\\"my MARK\\\"}", "{\"message\":\"password=MARK\"}", "password: my own MARK", "passphrase = my own MARK", "secret süßMARK",
            "smtp-pass MARK", "sent \"password\" : \"MARK\" to x", "password='it'\\''s MARK'", "credentials: user=a,password=MARK",
        ] {
            let out = without_secrets(line);
            assert!(!out.contains("MARK"), "{line} -> {out}");
        }
        // And what somebody needs is still there.
        for line in ["2027-01-01T10:45:30+0000 host timely-daemon[895]: DHCP and DNS for guests on vmbr1", "ct-debian-trixie-web.raw 8G", "UUID=3f2504e0-4f89-11d3-9a0c-0305e82c3301 /boot ext4", "link/ether 52:54:00:12:34:56", "/var/lib/timely/images/vm-100.qcow2", "timely-network-undo.service loaded active running", "keep_last 7",
            "sshd[1]: Failed password for root from 192.0.2.7 port 22 ssh2", "su: password incorrect", "wrong password", "password changed for anna", "password check failed for user (root)", "the password is wrong", "Server needs the password, not the key", "pam_unix(passwd:chauthtok): password changed for anna",
            "pam_unix(sshd:auth): authentication failure; logname= uid=0", "service password-encryption", "key 5 of 9", "Creating SSH2 RSA key; this may take some time ...", "COMMAND=/usr/bin/passwd anna"] {
            assert_eq!(without_secrets(line), line);
        }
    }

    #[test]
    fn saved_secrets_go_wherever_they_are() {
        let dir = std::env::temp_dir().join(format!("timely-report-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("a.json"), r#"{"smtp_host":"mail.example","smtp_pass":"correct horse","nested":[{"recovery_codes":["one-two-3"],"name":"anna"}]}"#).unwrap();
        fs::write(dir.join("b.ini"), "# x\ndns_token = plain word\nname = shop\n").unwrap();
        fs::write(dir.join("config"), "lxc.environment = DB=letters only\nlxc.uts.name = web\n").unwrap();
        fs::write(dir.join("key.pem"), "-----BEGIN PRIVATE KEY-----\nMIIEvQ\n-----END PRIVATE KEY-----\n").unwrap();
        fs::write(dir.join("interfaces"), "iface wlan0 inet dhcp\n    wpa-ssid home\n    wpa-psk my own phrase\n    wireless-key \"abcd\"\nallow-hotplug vmbr1\n    pre-up iw dev wlan0 connect x key 0:hunter && echo well\n").unwrap();
        fs::write(dir.join("frr.conf"), "router bgp 1\n passive-interface vmbr0\n neighbor 192.0.2.1 password 8 zebra\n key-string süß\"e\n").unwrap();
        fs::write(dir.join("chap-secrets"), "anna * dialin *\n").unwrap();
        fs::write(dir.join("authkey"), "text of a key\n").unwrap();
        let found = saved_secrets(&files_in(&dir));
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(found.iter().map(String::as_str).collect::<Vec<_>>(), ["0:hunter", "MIIEvQ", "abcd", "correct horse", "dialin", "hunter", "letters only", "my own phrase", "one-two-3", "plain word", "süß\"e", "text of a key", "zebra"]);
        let c = Cleaner { secrets: every_form(found), names: vec![], hide: false, numbers: Default::default() };
        let out = c.clean("said correct horse\nx -----BEGIN RSA PRIVATE KEY-----\nabc\ndef\n-----END RSA PRIVATE KEY-----\nafter\nanna at mail.example\n");
        assert_eq!(out, "said ***\nx ***\nafter\nanna at mail.example\n");
        let out = c.clean("connected with my own phrase\nzebras, zebra and abcd\n{\"a\":\"s\\u00fc\\u00df\\\"e\"} s%C3%BC%C3%9F%22e s%c3%bc%c3%9f%22e s\\xc3\\xbc\\xc3\\x9f\"e\n?p=correct+horse correct%20horse Y29ycmVjdCBob3JzZQ==\n");
        assert_eq!(out, "connected with ***\nzebras, *** and ***\n{\"a\":\"***\"} *** *** ***\n?p=*** *** ***==\n");
    }

    #[test]
    fn of_the_network_only_what_is_known() {
        let text = "# my psk is rahasia\nauto wlan0\niface wlan0 inet static\n    address 10.0.0.2/24\n    wpa-psk rahasia\n    wpa-psk=rahasia\n    pre-up iw dev wlan0 \\\n        connect x key 0:rahasia\n    bridge-ports none\n\nsource /etc/network/interfaces.d/*\n";
        assert_eq!(known_lines(text), "# ***\nauto wlan0\niface wlan0 inet static\n    address 10.0.0.2/24\n    wpa-psk ***\n    wpa-psk ***\n    pre-up ***\n        ***\n    bridge-ports none\n\nsource /etc/network/interfaces.d/*\n");
    }

    #[test]
    fn names_become_numbers() {
        let c = Cleaner { secrets: vec![], names: vec![("toko".into(), "guest-1".into()), ("server9".into(), "host-1".into())], hide: true, numbers: Default::default() };
        let out = c.clean("toko tokonya ct-toko.raw 203.0.113.7:443 10.1.2.3/24 203.0.113.7 127.0.0.1 2001:db8::5 fe80::1/64 52:54:00:AA:bb:01 anna@mail.example shop.example.org timely-daemon.service 1.5.1 10:45:30 server9.local");
        assert_eq!(out, "guest-1 tokonya ct-guest-1.raw public-1:443 inside-1/24 public-1 127.0.0.1 public-2 inside-2/64 mac-1 mail-1 domain-1 timely-daemon.service 1.5.1 10:45:30 domain-2\n");
    }

    #[test]
    fn names_of_what_is_gone() {
        let task = |action: &str, target: &str, output: &str| crate::tasks::TaskEntry { id: String::new(), action: action.into(), target: target.into(), status: "ok".into(), started_at: 0, finished_at: None, output: output.into(), node: String::new(), user: "bima".into(), pid: None };
        let (mut guests, mut people) = names_in_tasks(&[task("ct-clone", "web->web-2", ""), task("ct-snapshot", "ct/shop@monday", ""), task("ct-backup", "ct/mail (stop)", "made vzdump-lxc-mail-1798800802.tar.zst"), task("vm-create", "vm-200 (kasir)", ""), task("vm-delete", "vm-200", ""), task("smb-user-set", "anna", "")]);
        guests.sort();
        guests.dedup();
        people.sort();
        people.dedup();
        assert_eq!((guests, people), (["kasir", "mail", "shop", "web", "web-2"].map(String::from).to_vec(), ["anna", "bima"].map(String::from).to_vec()));
    }

    #[test]
    fn of_a_log_the_end_counts() {
        assert_eq!(end_of("one\ntwo\nthree\n", 8), "three\n");
        assert_eq!(end_of("one\n", 8), "one\n");
    }
}
