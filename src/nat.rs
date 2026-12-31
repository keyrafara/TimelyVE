//! NAT gateway mini control panel backend.
//!
//! Port-forwarding logic adapted from the Timely port-allocation design:
//! anti-collision public port allocation (check listening sockets, existing
//! NAT rules, and our own DB), Timely ranges (normal 1000-2500, Minecraft
//! Java 10000-10500, Bedrock UDP 10501-10600), DNAT +
//! MASQUERADE. SSH gets a 2201-style sequential allocation.
//!
//! Managed rules persist in /etc/timely/nat-gateway.json and are re-applied
//! by the daemon on startup, so they survive reboot. Pre-existing DNAT rules
//! not created here (e.g. Batam shaq-guest-fw 2201/80/443/8080/3000) are
//! shown as "external" and never modified.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::process::Command;

use crate::forget::GuestRef;

const CONFIG_FILE: &str = "/etc/timely/nat-gateway.json";
const COMMENT_PREFIX: &str = "timely-nat:";
/// Ports that must never be forwarded (panel itself).
const RESERVED_PORTS: [u16; 1] = [8006];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NatRule {
    pub id: String,
    #[serde(default)]
    pub guest_kind: String, // ct | vm | manual
    #[serde(default)]
    pub guest_name: String,
    /// Of the guest, if the rule belongs to one of this host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_id: Option<u32>,
    /// The resource pool in whose private network the guest is.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pool: String,
    pub guest_ip: String,
    pub public_port: u16,
    pub guest_port: u16,
    #[serde(default = "default_proto")]
    pub proto: String, // tcp | udp
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub label: String,
    /// managed (ours, in config) | external (pre-existing host DNAT)
    #[serde(default = "default_source")]
    pub source: String,
    /// live iptables state: active | inactive | external
    #[serde(default)]
    pub status: String,
    /// guest no longer exists (IP/name not among current guests)
    #[serde(default)]
    pub orphan: bool,
}

fn default_proto() -> String { "tcp".into() }
fn default_true() -> bool { true }
fn default_source() -> String { "managed".into() }

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AddNatRuleRequest {
    #[serde(default)]
    pub guest_kind: String,
    #[serde(default)]
    pub guest_name: String,
    /// Left out with `vmid` or `ct`.
    #[serde(default)]
    pub guest_ip: String,
    /// A VM in a private network of a resource pool; its address is found here.
    #[serde(default)]
    pub vmid: Option<u32>,
    /// A container in such a network.
    #[serde(default)]
    pub ct: Option<String>,
    /// Which of them, if the guest is in more than one.
    #[serde(default)]
    pub network: Option<String>,
    #[serde(skip)]
    pub guest_id: Option<u32>,
    #[serde(skip)]
    pub pool: String,
    /// 0 or absent = auto-allocate (Timely ranges / 2201-style for SSH)
    #[serde(default)]
    pub public_port: u16,
    pub guest_port: u16,
    #[serde(default = "default_proto")]
    pub proto: String,
    #[serde(default)]
    pub label: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct NatGuest {
    pub kind: String,
    pub name: String,
    pub id: u32,
    pub state: String,
    pub ipv4: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct NatOverview {
    pub wan_ipv4: String,
    pub public_ipv4: String,
    pub ipv4_cgnat: bool,
    pub iface: String,
    pub ip_forward: bool,
    pub rules: Vec<NatRule>,
    pub guests: Vec<NatGuest>,
}

fn load_rules() -> Vec<NatRule> {
    fs::read_to_string(CONFIG_FILE)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_rules(rules: &[NatRule]) -> Result<(), String> {
    crate::state::save_secret_json(CONFIG_FILE, &rules.to_vec())
}

fn run(cmd: &str, args: &[&str]) -> (bool, String) {
    match Command::new(cmd).args(args).output() {
        Ok(o) => (
            o.status.success(),
            format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)),
        ),
        Err(e) => (false, e.to_string()),
    }
}

fn iptables_bin() -> &'static str {
    if run("iptables", &["-t", "nat", "-S", "PREROUTING"]).0 {
        "iptables"
    } else {
        "iptables-legacy"
    }
}

pub fn is_private_ipv4(ip: &str) -> bool {
    let p: Vec<u8> = ip.split('.').filter_map(|x| x.parse().ok()).collect();
    if p.len() != 4 || ip.split('.').count() != 4 {
        return false;
    }
    p[0] == 10 || (p[0] == 172 && (16..=31).contains(&p[1])) || (p[0] == 192 && p[1] == 168)
}

/// Parse live DNAT rules from iptables: (proto, public_port, guest_ip, guest_port, comment)
fn live_dnat() -> Vec<(String, u16, String, u16, String)> {
    let mut out = Vec::new();
    for bin in ["iptables", "iptables-legacy"] {
        let (ok, text) = run(bin, &["-t", "nat", "-S", "PREROUTING"]);
        if !ok {
            continue;
        }
        for line in text.lines() {
            if !line.contains("DNAT") {
                continue;
            }
            let toks: Vec<&str> = line.split_whitespace().collect();
            let get = |flag: &str| toks.windows(2).find(|w| w[0] == flag).map(|w| w[1].to_string());
            let proto = get("-p").unwrap_or_else(|| "tcp".into());
            let dport: u16 = get("--dport").and_then(|v| v.parse().ok()).unwrap_or(0);
            let dest = get("--to-destination").unwrap_or_default();
            let comment = get("--comment").unwrap_or_default().trim_matches('"').to_string();
            if dport == 0 {
                continue;
            }
            let (gip, gport) = match dest.rsplit_once(':') {
                Some((ip, port)) => (ip.to_string(), port.parse().unwrap_or(dport)),
                None => (dest.clone(), dport),
            };
            let entry = (proto, dport, gip, gport, comment);
            if !out.contains(&entry) {
                out.push(entry);
            }
        }
        if !out.is_empty() {
            break;
        }
    }
    out
}

/// Listening host ports (tcp+udp) via ss, Timely anti-collision check.
fn listening_ports() -> HashSet<(String, u16)> {
    let mut set = HashSet::new();
    let (ok, text) = run("ss", &["-lntu"]);
    if !ok {
        return set;
    }
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 5 {
            continue;
        }
        let proto = if cols[0].starts_with("udp") { "udp" } else { "tcp" };
        if let Some(port) = cols[4].rsplit(':').next().and_then(|p| p.parse::<u16>().ok()) {
            set.insert((proto.into(), port));
        }
    }
    set
}

fn detect_iface() -> String {
    let (_, text) = run("ip", &["route", "show", "default"]);
    for line in text.lines() {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if let Some(i) = toks.iter().position(|t| *t == "dev") {
            if let Some(dev) = toks.get(i + 1) {
                return dev.to_string();
            }
        }
    }
    String::new()
}

fn ip_forward_enabled() -> bool {
    fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
        .map(|s| s.trim() == "1")
        .unwrap_or(false)
}

fn ensure_ip_forward() {
    if !ip_forward_enabled() {
        let _ = fs::write("/proc/sys/net/ipv4/ip_forward", "1");
        let _ = fs::write("/etc/sysctl.d/99-timely-nat.conf", "net.ipv4.ip_forward=1\n");
    }
}

const PORT_RANGES: [(u16, u16); 3] = [(1000, 2500), (10000, 10500), (10501, 10600)];

/// Timely allocation ranges; SSH is 2201-style sequential.
fn alloc_range(guest_port: u16, proto: &str) -> (u16, u16) {
    // Native Timely ranges: normal targets (incl. SSH) random free
    // 1000-2500, Minecraft Java 10000-10500, Bedrock UDP 10501-10600.
    match (guest_port, proto) {
        (25565, _) => PORT_RANGES[1],
        (19132, "udp") => PORT_RANGES[2],
        _ => PORT_RANGES[0],
    }
}

/// Full Timely target set (normal app ports + Minecraft Java + Bedrock).
pub const TIMELY_PORT_TARGETS: &[(u16, &str)] = &[
    (22, "tcp"), (3000, "tcp"), (3300, "tcp"), (4000, "tcp"), (5000, "tcp"),
    (5173, "tcp"), (5432, "tcp"), (6379, "tcp"), (8000, "tcp"), (8080, "tcp"),
    (8800, "tcp"), (8888, "tcp"), (3030, "tcp"), (25565, "tcp"), (19132, "udp"),
];

/// Legacy Timely allocation DB (/etc/portsetup.db):
/// public_ip,public_port,guest_ip,guest_port,iface per line.
fn legacy_allocations() -> Vec<(u16, String, u16)> {
    let mut out = Vec::new();
    if let Ok(text) = fs::read_to_string("/etc/portsetup.db") {
        for line in text.lines() {
            let f: Vec<&str> = line.trim().split(',').collect();
            if f.len() >= 4 {
                if let (Ok(pp), Ok(gp)) = (f[1].parse::<u16>(), f[3].parse::<u16>()) {
                    out.push((pp, f[2].to_string(), gp));
                }
            }
        }
    }
    out
}

fn port_taken(proto: &str, port: u16, rules: &[NatRule], live: &[(String, u16, String, u16, String)], listening: &HashSet<(String, u16)>) -> bool {
    RESERVED_PORTS.contains(&port)
        || listening.contains(&(proto.into(), port))
        || rules.iter().any(|r| r.proto == proto && r.public_port == port)
        || live.iter().any(|(p, d, ..)| p == proto && *d == port)
        || legacy_allocations().iter().any(|(pp, ..)| *pp == port)
}

fn allocate_port(req: &AddNatRuleRequest, rules: &[NatRule]) -> Result<u16, String> {
    let (start, end) = alloc_range(req.guest_port, &req.proto);
    let live = live_dnat();
    let listening = listening_ports();
    // Deterministic pseudo-random start (Timely used RANDOM) so repeated
    // guests spread across the range instead of clustering at the bottom.
    let seed = req.guest_ip.bytes().fold(0u32, |a, b| a.wrapping_mul(31).wrapping_add(b as u32))
        ^ (req.guest_port as u32).wrapping_mul(2654435761);
    let span = (end - start + 1) as u32;
    for i in 0..span {
        let port = start + ((seed.wrapping_add(i)) % span) as u16;
        if !port_taken(&req.proto, port, rules, &live, &listening) {
            return Ok(port);
        }
    }
    Err(format!("no free public port in range {start}-{end} for {}/{}", req.guest_port, req.proto))
}

fn validate(req: &AddNatRuleRequest, rules: &[NatRule]) -> Result<u16, String> {
    if !is_private_ipv4(&req.guest_ip) {
        return Err(format!("guest IP {} is not a private IPv4 address", req.guest_ip));
    }
    if req.guest_port == 0 {
        return Err("guest port required".into());
    }
    if req.proto != "tcp" && req.proto != "udp" {
        return Err("proto must be tcp or udp".into());
    }
    if req.public_port == 0 {
        return allocate_port(req, rules);
    }
    if RESERVED_PORTS.contains(&req.public_port) {
        return Err(format!("public port {} is reserved for the TimelyVE panel", req.public_port));
    }
    let live = live_dnat();
    let listening = listening_ports();
    if listening.contains(&(req.proto.clone(), req.public_port)) {
        return Err(format!("public port {}/{} is already used by a host service", req.public_port, req.proto));
    }
    if rules.iter().any(|r| r.proto == req.proto && r.public_port == req.public_port) {
        return Err(format!("public port {}/{} already forwarded by another NAT rule", req.public_port, req.proto));
    }
    if live.iter().any(|(p, d, ..)| p == &req.proto && *d == req.public_port) {
        return Err(format!("public port {}/{} already has a DNAT rule on this host", req.public_port, req.proto));
    }
    Ok(req.public_port)
}

fn dnat_args(rule: &NatRule, iface: &str) -> Vec<String> {
    let dest = format!("{}:{}", rule.guest_ip, rule.guest_port);
    let comment = format!("{COMMENT_PREFIX}{}", rule.id);
    let mut dnat = vec!["-t".into(), "nat".into(), "PREROUTING".into()];
    if !iface.is_empty() {
        dnat.push("-i".into());
        dnat.push(iface.into());
    }
    dnat.extend([
        "-p".into(), rule.proto.clone(),
        "--dport".into(), rule.public_port.to_string(),
        "-m".into(), "comment".into(), "--comment".into(), comment,
        "-j".into(), "DNAT".into(), "--to-destination".into(), dest,
    ]);
    dnat
}

/// Up to 1.5.0 these stood at the end of FORWARD, behind a refusal if there was
/// one. What has to pass is let through by `passing` and `docker` now.
fn old_forward_args(rule: &NatRule) -> [Vec<String>; 2] {
    let (port, accept) = (rule.guest_port.to_string(), ["-j".to_string(), "ACCEPT".to_string()]);
    [("-d", "--dport"), ("-s", "--sport")].map(|(side, of)| {
        let mut args: Vec<String> = ["FORWARD", "-p", &rule.proto, side, &rule.guest_ip, of, &port].map(String::from).into();
        args.extend(accept.clone());
        args
    })
}

/// `args` begin with the chain, or with `-t` and a table. `what` is -C, -A or -D.
fn iptables(bin: &str, what: &str, args: &[String]) -> (bool, String) {
    let mut args: Vec<&str> = args.iter().map(String::as_str).collect();
    args.insert(if args.first() == Some(&"-t") { 2 } else { 0 }, what);
    run(bin, &args)
}

fn apply_rule(rule: &NatRule) -> Result<(), String> {
    ensure_ip_forward();
    let bin = iptables_bin();
    let iface = detect_iface();
    let dnat = dnat_args(rule, &iface);
    if !iptables(bin, "-C", &dnat).0 {
        let (ok, out) = iptables(bin, "-A", &dnat);
        if !ok {
            return Err(format!("iptables apply failed: {}", out.trim()));
        }
    }
    remove_old_forward(bin, rule);
    // MASQUERADE for guest egress (Timely pattern), idempotent
    if !iface.is_empty() {
        let masq = ["-t", "nat", "-C", "POSTROUTING", "-s", &rule.guest_ip, "-o", &iface, "-j", "MASQUERADE"];
        if !run(bin, &masq).0 {
            let add = ["-t", "nat", "-A", "POSTROUTING", "-s", &rule.guest_ip, "-o", &iface, "-j", "MASQUERADE"];
            let _ = run(bin, &add);
        }
    }
    Ok(())
}

fn remove_old_forward(bin: &str, rule: &NatRule) {
    for args in old_forward_args(rule) {
        while iptables(bin, "-D", &args).0 {}
    }
}

fn remove_rule_iptables(rule: &NatRule) {
    let bin = iptables_bin();
    // Again, in case of duplicates.
    let dnat = dnat_args(rule, &detect_iface());
    while iptables(bin, "-D", &dnat).0 {}
    remove_old_forward(bin, rule);
}

/// Guests that a public port goes to: protocol, address and port.
pub(crate) fn forwarded() -> Vec<(&'static str, String, u16)> {
    let mut out: Vec<_> = load_rules().into_iter().filter(|r| r.enabled).map(|r| (if r.proto == "udp" { "udp" } else { "tcp" }, r.guest_ip, r.guest_port)).collect();
    out.sort();
    out.dedup();
    out
}

/// Called every few seconds: somebody may have loaded the rules of iptables again,
/// from a file that has none of these.
pub fn keep() {
    let rules: Vec<NatRule> = load_rules().into_iter().filter(|r| r.enabled).collect();
    if rules.is_empty() {
        return;
    }
    let (ok, there) = run(iptables_bin(), &["-t", "nat", "-S", "PREROUTING"]);
    let there: HashSet<String> = there.lines().flat_map(crate::passing::words).collect();
    let lost: Vec<&NatRule> = rules.iter().filter(|r| ok && !there.contains(&format!("{COMMENT_PREFIX}{}", r.id))).collect();
    if lost.is_empty() {
        return;
    }
    let _lock = crate::state::lock();
    // Not one that was removed meanwhile.
    let now = load_rules();
    println!("{} public ports were taken out of the firewall and are open again", lost.len());
    for rule in now.iter().filter(|r| r.enabled && lost.iter().any(|l| l.id == r.id)) {
        if let Err(e) = apply_rule(rule) {
            eprintln!("Port {}: {e}", rule.public_port);
        }
    }
}

/// Re-apply all enabled managed rules. Called on daemon startup (reboot
/// persistence) and after every change.
pub fn apply_all() {
    for rule in load_rules().iter().filter(|r| r.enabled) {
        let _ = apply_rule(rule);
    }
}

pub fn overview(guests: Vec<NatGuest>) -> NatOverview {
    let (wan, public, cgnat, _forwards) = crate::telemetry::detect_ipv4_access();
    let live = live_dnat();
    let mut rules = load_rules();
    for r in rules.iter_mut() {
        r.source = "managed".into();
        let active = live.iter().any(|(p, d, ip, gp, _)| {
            p == &r.proto && *d == r.public_port && ip == &r.guest_ip && *gp == r.guest_port
        });
        r.status = if !r.enabled {
            "disabled".into()
        } else if active {
            "active".into()
        } else {
            "inactive".into()
        };
    }
    // Import pre-existing DNAT (e.g. shaq-guest-fw) as external, read-only.
    for (proto, dport, gip, gport, comment) in &live {
        let managed = rules.iter().any(|r| &r.proto == proto && r.public_port == *dport);
        if managed || comment.starts_with(COMMENT_PREFIX) {
            continue;
        }
        let guest_name = guests
            .iter()
            .find(|g| &g.ipv4 == gip)
            .map(|g| g.name.clone())
            .unwrap_or_default();
        rules.push(NatRule {
            id: format!("ext-{proto}-{dport}"),
            guest_kind: String::new(),
            guest_name,
            guest_id: None,
            pool: String::new(),
            guest_ip: gip.clone(),
            public_port: *dport,
            guest_port: *gport,
            proto: proto.clone(),
            enabled: true,
            label: if legacy_allocations().iter().any(|(pp, ip, gp)| pp == dport && ip == gip && gp == gport) {
                "legacy allocation (portsetup.db)".into()
            } else {
                "existing host rule".into()
            },
            source: "external".into(),
            status: "external".into(),
            orphan: false,
        });
    }
    for r in rules.iter_mut() {
        r.orphan = !guests.iter().any(|g| (!g.ipv4.is_empty() && g.ipv4 == r.guest_ip)
            || (!r.guest_name.is_empty() && g.name == r.guest_name));
    }
    rules.sort_by_key(|r| (r.public_port, r.proto.clone()));
    NatOverview {
        wan_ipv4: wan,
        public_ipv4: public,
        ipv4_cgnat: cgnat,
        iface: detect_iface(),
        ip_forward: ip_forward_enabled(),
        rules,
        guests,
    }
}

impl NatRule {
    /// The guest that the rule belongs to.
    pub fn guest(&self) -> Option<GuestRef> {
        match (self.guest_kind.as_str(), self.guest_id) {
            ("vm", Some(id)) => Some(GuestRef::Vm(id)),
            ("ct", Some(id)) => Some(GuestRef::Ct(self.guest_name.clone(), Some(id))),
            _ => None,
        }
    }
}

impl AddNatRuleRequest {
    pub fn guest(&self) -> Result<Option<GuestRef>, String> {
        match (self.vmid, self.ct.as_deref().map(str::trim).filter(|c| !c.is_empty())) {
            (Some(_), Some(_)) => Err("Give `vmid` or `ct`, not both".into()),
            (Some(id), None) => Ok(Some(GuestRef::Vm(id))),
            (None, Some(name)) => Ok(Some(GuestRef::Ct(crate::kvm::sanitize_tag(name)?, None))),
            (None, None) => Ok(None),
        }
    }
}

/// Public ports that a pool can have.
const PORTS_OF_POOL: usize = 100;

/// A port for a guest in a private network. `any_port`: the public port may be
/// outside of the ranges that ports are given from.
pub fn add_for_guest(guest: &GuestRef, req: AddNatRuleRequest, any_port: bool) -> Result<NatRule, String> {
    let lock = crate::state::lock();
    let port = req.public_port;
    if !any_port && port != 0 && !PORT_RANGES.iter().any(|(from, to)| (*from..=*to).contains(&port)) {
        let ranges: Vec<String> = PORT_RANGES.iter().map(|(from, to)| format!("{from}-{to}")).collect();
        return Err(format!("Public port {port} cannot be chosen. Take one of {}, or 0 for any free one", ranges.join(", ")));
    }
    let (kind, name, id) = match guest {
        GuestRef::Vm(id) => ("vm", crate::kvm::get_vm_config(*id)?.name, *id),
        GuestRef::Ct(name, _) => ("ct", name.clone(), crate::lxc::ct_id(name).ok_or_else(|| format!("There is no container '{name}'"))?),
    };
    let place = crate::private_net::place_of(guest, req.network.as_deref().map(str::trim).filter(|n| !n.is_empty()))?;
    if load_rules().iter().filter(|r| r.pool == place.pool).count() >= PORTS_OF_POOL {
        return Err(format!("A resource pool can have {PORTS_OF_POOL} public ports"));
    }
    let rule = add_rule(&AddNatRuleRequest { guest_kind: kind.into(), guest_name: name, guest_id: Some(id), guest_ip: place.ip.clone(), pool: place.pool, ..req })?;
    drop(lock);
    crate::private_net::follow(&place.ip);
    Ok(rule)
}

/// Guests in private networks that have a port, and their address.
pub(crate) fn addresses() -> Vec<(GuestRef, String)> {
    load_rules().iter().filter(|r| !r.pool.is_empty()).filter_map(|r| Some((r.guest()?, r.guest_ip.clone()))).collect()
}

pub fn rule(id: &str) -> Option<NatRule> {
    load_rules().into_iter().find(|r| r.id == id)
}

/// The network is removed, and another gets its addresses.
pub(crate) fn delete_rules_in(cidr: &str) -> Result<(), String> {
    remove_where(|r| crate::sdn::ip_matches_cidr(&r.guest_ip, cidr)).map(|_| ())
}

fn remove_where(which: impl Fn(&NatRule) -> bool) -> Result<usize, String> {
    let _lock = crate::state::lock();
    let (gone, keep): (Vec<NatRule>, Vec<NatRule>) = load_rules().into_iter().partition(which);
    gone.iter().for_each(remove_rule_iptables);
    if !gone.is_empty() {
        save_rules(&keep)?;
    }
    Ok(gone.len())
}

pub fn add_rule(req: &AddNatRuleRequest) -> Result<NatRule, String> {
    let _lock = crate::state::lock();
    if req.proto == "all" {
        // TCP+UDP pair on the same public/guest port; collision-checked both.
        let rules = load_rules();
        let port = if req.public_port != 0 {
            for proto in ["tcp", "udp"] {
                let mut r = req.clone(); r.proto = proto.into();
                validate(&r, &rules)?;
            }
            req.public_port
        } else {
            let (start, end) = alloc_range(req.guest_port, "tcp");
            let live = live_dnat(); let listening = listening_ports();
            let seed = req.guest_ip.bytes().fold(0u32, |a, b| a.wrapping_mul(31).wrapping_add(b as u32))
                ^ (req.guest_port as u32).wrapping_mul(2654435761);
            let span = (end - start + 1) as u32;
            let mut found = None;
            for i in 0..span {
                let cand = start + ((seed + i) % span) as u16;
                if !port_taken("tcp", cand, &rules, &live, &listening)
                    && !port_taken("udp", cand, &rules, &live, &listening) { found = Some(cand); break; }
            }
            found.ok_or_else(|| format!("no free public port in range {start}-{end} for {}/all", req.guest_port))?
        };
        let mut first = None;
        for proto in ["tcp", "udp"] {
            let mut r = req.clone(); r.proto = proto.into(); r.public_port = port;
            match add_rule(&r) {
                Ok(rule) => { if first.is_none() { first = Some(rule); } }
                Err(e) => {
                    if let Some(f) = &first { let _ = delete_rule(&f.id); }
                    return Err(e);
                }
            }
        }
        let mut rule = first.unwrap();
        rule.proto = "all".into();
        return Ok(rule);
    }
    let mut rules = load_rules();
    let public_port = validate(req, &rules)?;
    let id = format!(
        "nat-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0)
    );
    let rule = NatRule {
        id,
        guest_kind: req.guest_kind.clone(),
        guest_name: req.guest_name.clone(),
        guest_id: req.guest_id,
        pool: req.pool.clone(),
        guest_ip: req.guest_ip.clone(),
        public_port,
        guest_port: req.guest_port,
        proto: req.proto.clone(),
        enabled: true,
        label: req.label.clone(),
        source: "managed".into(),
        status: "active".into(),
        orphan: false,
    };
    apply_rule(&rule)?;
    rules.push(rule.clone());
    if let Err(e) = save_rules(&rules) {
        remove_rule_iptables(&rule);
        return Err(e);
    }
    Ok(rule)
}

pub fn set_rule_enabled(id: &str, enabled: bool) -> Result<NatRule, String> {
    let _lock = crate::state::lock();
    let mut rules = load_rules();
    let idx = rules.iter().position(|r| r.id == id).ok_or("NAT rule not found (external rules are read-only)")?;
    rules[idx].enabled = enabled;
    let rule = rules[idx].clone();
    if enabled {
        apply_rule(&rule)?;
    } else {
        remove_rule_iptables(&rule);
    }
    save_rules(&rules)?;
    Ok(rule)
}

/// Allocate the full Timely port pack for one guest in one go. Existing
/// forwards for the same guest+port (managed, external, or legacy DB) are
/// kept as-is, exactly like Port.sh re-runs.
pub fn add_timely_port_bundle(kind: &str, name: &str, guest_ip: &str) -> Result<Vec<NatRule>, String> {
    if !is_private_ipv4(guest_ip) {
        return Err(format!("guest IP {guest_ip} is not a private IPv4 address"));
    }
    let live = live_dnat();
    let legacy = legacy_allocations();
    let mut created = Vec::new();
    for (guest_port, proto) in TIMELY_PORT_TARGETS {
        let managed = load_rules();
        let exists = managed.iter().any(|r| r.guest_ip == guest_ip && r.guest_port == *guest_port && r.proto == *proto)
            || live.iter().any(|(p, _, ip, gp, _)| p == proto && ip == guest_ip && gp == guest_port)
            || legacy.iter().any(|(_, ip, gp)| ip == guest_ip && gp == guest_port);
        if exists {
            continue;
        }
        let req = AddNatRuleRequest {
            guest_kind: kind.into(),
            guest_name: name.into(),
            guest_ip: guest_ip.into(),
            public_port: 0,
            guest_port: *guest_port,
            proto: proto.to_string(),
            label: "timely port pack".into(),
            ..Default::default()
        };
        created.push(add_rule(&req)?);
    }
    Ok(created)
}

#[derive(Debug, Clone, Serialize)]
pub struct DeleteGuestResult {
    pub guest_ip: String,
    pub deleted: usize,
    /// Live DNAT rules for this guest that are NOT managed here (pre-existing
    /// host / legacy rules). They are never touched; reported honestly.
    pub external_remaining: usize,
}

/// Delete every managed port forward for one guest at once. External /
/// legacy host rules for the same guest IP are left untouched and counted
/// in the result so the UI can report a partial delete honestly.
pub fn delete_guest_rules(guest_ip: &str) -> Result<DeleteGuestResult, String> {
    let _lock = crate::state::lock();
    if !is_private_ipv4(guest_ip) {
        return Err(format!("guest IP {guest_ip} is not a private IPv4 address"));
    }
    let mut rules = load_rules();
    let (mine, keep): (Vec<NatRule>, Vec<NatRule>) =
        rules.drain(..).partition(|r| r.guest_ip == guest_ip);
    let deleted = mine.len();
    for rule in &mine {
        remove_rule_iptables(rule);
    }
    save_rules(&keep)?;
    let external_remaining = live_dnat()
        .iter()
        .filter(|(_, dport, ip, _, comment)| {
            ip == guest_ip
                && !comment.starts_with(COMMENT_PREFIX)
                && !keep.iter().any(|r| r.public_port == *dport)
        })
        .count();
    Ok(DeleteGuestResult { guest_ip: guest_ip.into(), deleted, external_remaining })
}

/// Whether a rule goes with this guest. `alone`: no other guest of its kind has
/// this name. `pooled`: it is in a resource pool, and whoever has that may give
/// it any name and address.
fn goes_with(r: &NatRule, guest: &GuestRef, name: &str, ip: &str, alone: bool, pooled: bool) -> bool {
    if let Some(of) = r.guest() {
        return crate::quota::same(&of, guest);
    }
    let kind = if matches!(guest, GuestRef::Vm(_)) { "vm" } else { "ct" };
    let same_kind = r.guest_kind == kind || !pooled && !matches!(r.guest_kind.as_str(), "vm" | "ct");
    if !r.guest_name.is_empty() && r.guest_name == name {
        return same_kind && alone;
    }
    !pooled && !ip.is_empty() && r.guest_ip == ip
}

/// Guest-delete hook: remove managed forwards belonging to a deleted
/// guest. External/legacy rules stay untouched.
pub fn delete_rules_for_guest(guest: &GuestRef, name: &str, guest_ip: &str) -> usize {
    let alone = matches!(guest, GuestRef::Ct(..)) || !crate::kvm::local_vm_ids().into_iter().filter(|id| !matches!(guest, GuestRef::Vm(gone) if gone == id)).any(|id| crate::kvm::get_vm_config(id).is_ok_and(|c| c.name == name));
    let pooled = crate::auth::list_resource_pools().iter().any(|p| crate::pools::holds(p, guest));
    remove_where(|r| goes_with(r, guest, name, guest_ip, alone, pooled)).unwrap_or_else(|e| {
        eprintln!("{e}");
        0
    })
}

/// A public port of a guest that moves to another host.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Port {
    pub guest_port: u16,
    pub public_port: u16,
    pub proto: String,
    pub enabled: bool,
    pub label: String,
}

/// Take the ports of a guest away from this host. Returned are those that can
/// be made again without knowing its next address: in a private network it
/// gets one at once.
pub fn take_along(guest: &GuestRef, name: &str) -> Vec<Port> {
    let rules: Vec<NatRule> = load_rules().into_iter().filter(|r| !r.pool.is_empty() && r.guest().is_some_and(|g| crate::quota::same(&g, guest))).collect();
    delete_rules_for_guest(guest, name, "");
    rules.into_iter().map(|r| Port { guest_port: r.guest_port, public_port: r.public_port, proto: r.proto, enabled: r.enabled, label: r.label }).collect()
}

/// The other half of that, on the new host. Says which ports they are now.
pub fn bring(guest: &GuestRef, ports: &[Port]) -> Result<String, String> {
    let mut said = Vec::new();
    for port in ports {
        let req = |public_port| AddNatRuleRequest { guest_port: port.guest_port, public_port, proto: port.proto.clone(), label: port.label.clone(), ..Default::default() };
        // The same number may be in use here.
        let rule = add_for_guest(guest, req(port.public_port), true).or_else(|_| add_for_guest(guest, req(0), true))?;
        if !port.enabled {
            set_rule_enabled(&rule.id, false)?;
        }
        said.push(format!("{}/{} to {}", rule.public_port, rule.proto, rule.guest_port));
    }
    Ok(format!("Its public ports are on that host now: {}", said.join(", ")))
}

pub fn delete_rule(id: &str) -> Result<(), String> {
    let _lock = crate::state::lock();
    let mut rules = load_rules();
    let idx = rules.iter().position(|r| r.id == id).ok_or("NAT rule not found (external rules are read-only)")?;
    let rule = rules.remove(idx);
    remove_rule_iptables(&rule);
    save_rules(&rules)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_ip_validation() {
        assert!(is_private_ipv4("10.99.0.156"));
        assert!(is_private_ipv4("192.168.18.26"));
        assert!(is_private_ipv4("172.16.0.5"));
        assert!(!is_private_ipv4("168.110.211.45"));
        assert!(!is_private_ipv4("172.32.0.1"));
        assert!(!is_private_ipv4("10.1.2"));
        assert!(!is_private_ipv4("abc"));
    }

    #[test]
    fn timely_port_ranges() {
        assert_eq!(alloc_range(22, "tcp"), (1000, 2500));
        assert_eq!(alloc_range(25565, "tcp"), (10000, 10500));
        assert_eq!(alloc_range(19132, "udp"), (10501, 10600));
        assert_eq!(alloc_range(8080, "tcp"), (1000, 2500));
    }

    #[test]
    fn reserved_panel_port_rejected() {
        let req = AddNatRuleRequest {
            guest_kind: "ct".into(), guest_name: "x".into(), guest_ip: "10.0.0.5".into(),
            public_port: 8006, guest_port: 80, proto: "tcp".into(), ..Default::default()
        };
        assert!(validate(&req, &[]).is_err());
    }

    #[test]
    fn delete_guest_rejects_public_ip() {
        assert!(delete_guest_rules("8.8.8.8").is_err());
    }

    #[test]
    fn public_guest_ip_rejected() {
        let req = AddNatRuleRequest {
            guest_kind: "ct".into(), guest_name: "x".into(), guest_ip: "8.8.8.8".into(),
            public_port: 2201, guest_port: 22, proto: "tcp".into(), ..Default::default()
        };
        assert!(validate(&req, &[]).is_err());
    }

    #[test]
    fn a_rule_goes_with_its_own_guest_only() {
        let rule = |kind: &str, name: &str, id: Option<u32>| NatRule { guest_id: id, ..serde_json::from_str(&format!(r#"{{"id":"nat-1","guest_kind":"{kind}","guest_name":"{name}","guest_ip":"10.0.0.5","public_port":1000,"guest_port":80}}"#)).unwrap() };
        let vm = GuestRef::Vm(100);
        let goes = |r: &NatRule, name: &str, ip: &str, alone: bool, pooled: bool| goes_with(r, &vm, name, ip, alone, pooled);
        // With an ID nothing else counts.
        assert!(goes(&rule("vm", "web", Some(100)), "other", "", false, true));
        assert!(!goes(&rule("vm", "web", Some(101)), "web", "10.0.0.5", true, false));
        // Rules of earlier versions.
        for kind in ["vm", "manual", ""] {
            assert!(goes(&rule(kind, "web", None), "web", "", true, false), "{kind}");
            assert!(goes(&rule(kind, "", None), "web", "10.0.0.5", false, false), "{kind}");
        }
        assert!(!goes(&rule("ct", "web", None), "web", "", true, false));
        assert!(!goes(&rule("vm", "web", None), "web", "", false, false));
        // Somebody else chose the name and the address of this guest.
        assert!(goes(&rule("vm", "web", None), "web", "", true, true));
        for r in [rule("", "web", None), rule("manual", "web", None), rule("", "", None), rule("vm", "db", None)] {
            assert!(!goes(&r, "web", "10.0.0.5", true, true), "{r:?}");
        }
    }

    #[test]
    fn a_port_can_be_for_a_guest_or_for_an_address() {
        let of = |json: &str| serde_json::from_str::<AddNatRuleRequest>(json).unwrap().guest();
        assert_eq!(of(r#"{"guest_port":80,"vmid":100}"#), Ok(Some(GuestRef::Vm(100))));
        assert_eq!(of(r#"{"guest_port":80,"ct":" web "}"#), Ok(Some(GuestRef::Ct("web".into(), None))));
        assert_eq!(of(r#"{"guest_port":80,"guest_ip":"10.0.0.5","ct":""}"#), Ok(None));
        assert!(of(r#"{"guest_port":80,"vmid":100,"ct":"web"}"#).is_err() && of(r#"{"guest_port":80,"ct":"../a"}"#).is_err());
        assert!(PORT_RANGES.iter().all(|(from, to)| from < to && *from > 1023 - 24 && !(*from..=*to).contains(&8006)));
    }
}
