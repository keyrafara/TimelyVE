//! Private networks of resource pools.
//!
//! A pool can have networks of its own. The guests in one reach each other and
//! the internet, and nothing else: no other guest, nothing that listens on this
//! host, and no network the host is in. Each has a bridge and addresses that are
//! chosen here. The rules are in a table of their own, so that other settings of
//! the firewall or of NAT cannot take them away, and a bridge without rules is
//! closed.

use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::auth::{change_resource_pools, list_resource_pools};
use crate::forget::GuestRef;
use crate::sdn::{ip_matches_cidr, list_vnets, SdnVnet};

/// Names of the bridges begin with this.
pub(crate) const PREFIX: &str = "tpriv";
const TABLE: &str = "timely_private";
/// 10.201.0.0/24 and the following ones.
const FIRST: u32 = u32::from_be_bytes([10, 201, 0, 0]);
const NETS: u16 = 2000;
const NETS_OF_POOL: usize = 16;

/// Private, link-local, shared, reserved and multicast addresses. The networks
/// this host is in are added.
const CLOSED: &str = "0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3";

#[derive(Debug, Default, Deserialize)]
pub struct AddPrivateNetworkRequest {
    /// To tell it from others; the name of the bridge is chosen here.
    #[serde(default)]
    pub comment: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PrivateNetwork {
    /// Of the bridge, for the settings of a guest.
    pub name: String,
    pub pool: String,
    pub comment: String,
    pub cidr: String,
    pub gateway: String,
    pub guests: Vec<String>,
}

pub fn is_name(bridge: &str) -> bool {
    bridge.trim().starts_with(PREFIX)
}

fn base(n: u16) -> u32 {
    FIRST + u32::from(n) * 256
}

fn gateway(n: u16) -> Ipv4Addr {
    Ipv4Addr::from(base(n) + 1)
}

/// `10.1.2.0/24` or `10.1.2.3`, as first and last address.
fn range(text: &str) -> Option<(u32, u32)> {
    let (ip, len) = text.split_once('/').unwrap_or((text, "32"));
    let (ip, len) = (u32::from(ip.parse::<Ipv4Addr>().ok()?), len.parse::<u32>().ok().filter(|l| *l <= 32)?);
    let host = if len == 0 { u32::MAX } else { (1u64 << (32 - len)) as u32 - 1 };
    Some((ip & !host, ip | host))
}

/// The network of an address with its length, as nftables takes it.
fn subnet(cidr: &str) -> Option<String> {
    let (from, _) = range(cidr)?;
    Some(format!("{}/{}", Ipv4Addr::from(from), cidr.split_once('/')?.1))
}

/// Networks this host is in or has a route to, from `ip -4 route show`. The
/// default route is not one of them.
fn routed(routes: &str) -> Vec<String> {
    let mut out: Vec<String> = routes
        .lines()
        .filter(|l| !l.contains(&format!("dev {PREFIX}")))
        .filter_map(|l| {
            let mut words = l.split_whitespace();
            let first = words.next()?;
            let net = if matches!(first, "unreachable" | "blackhole" | "prohibit") { words.next()? } else { first };
            range(net).filter(|(from, to)| to - from < 1 << 24).map(|_| net.to_string())
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

fn host_routes() -> Vec<String> {
    let out = Command::new("ip").args(["-4", "route", "show"]).output().map(|o| o.stdout).unwrap_or_default();
    routed(&String::from_utf8_lossy(&out))
}

/// A number whose addresses nobody has yet.
fn choose(used: &[SdnVnet], routes: &[String], there: impl Fn(&str) -> bool) -> Result<u16, String> {
    let taken: Vec<(u32, u32)> = routes.iter().map(String::as_str).chain(used.iter().map(|v| v.cidr.as_str())).filter_map(range).collect();
    (1..=NETS)
        .filter(|n| !used.iter().any(|v| v.name == format!("{PREFIX}{n}")) && !there(&format!("{PREFIX}{n}")))
        .find(|n| !taken.iter().any(|(from, to)| *from <= base(*n) + 255 && *to >= base(*n)))
        .ok_or_else(|| "There is no free private network left on this host".into())
}

fn private(v: &SdnVnet) -> bool {
    !v.pool.is_empty()
}

fn networks() -> Vec<SdnVnet> {
    list_vnets().into_iter().filter(private).collect()
}

/// An interface of a guest.
#[derive(Debug, Clone, PartialEq)]
struct Card {
    bridge: String,
    mac: String,
    /// The address in the settings; `None` when the guest asks for one.
    ip: Option<Ipv4Addr>,
}

fn vm_cards(cfg: &crate::kvm::VmConfig) -> Vec<Card> {
    let mac = |set: &str, n: u8| if set.is_empty() { crate::kvm::default_mac_for_id(cfg.id, n) } else { set.to_string() };
    let mut out = Vec::new();
    if cfg.net_mode == "bridge" {
        let ip = cfg.cloudinit.as_ref().and_then(|c| c.ip_cidr.split('/').next()?.trim().parse().ok());
        out.push(Card { bridge: cfg.bridge.clone(), mac: mac(&cfg.mac_addr, 0), ip });
    }
    let more = cfg.extra_nics.iter().enumerate().filter_map(|(n, raw)| Some((n, crate::kvm::parse_nic_spec(raw, &cfg.nic_model)?)));
    out.extend(more.map(|(n, nic)| Card { mac: mac(nic.mac.as_deref().unwrap_or(""), n as u8 + 1), bridge: nic.bridge, ip: None }));
    out
}

fn ct_cards(config: &str) -> Vec<Card> {
    let mut out: std::collections::BTreeMap<u32, Card> = Default::default();
    for (key, value) in config.lines().filter_map(|l| l.trim().strip_prefix("lxc.net.")?.split_once('=')) {
        let Some((n, what)) = key.trim().split_once('.') else { continue };
        let Ok(n) = n.parse() else { continue };
        let card = out.entry(n).or_insert_with(|| Card { bridge: String::new(), mac: String::new(), ip: None });
        match what {
            "link" => card.bridge = value.trim().into(),
            "hwaddr" => card.mac = value.trim().into(),
            "ipv4.address" => card.ip = value.trim().split('/').next().and_then(|a| a.parse().ok()),
            _ => {}
        }
    }
    out.into_values().collect()
}

fn cards(guest: &GuestRef) -> Vec<Card> {
    match guest {
        GuestRef::Vm(id) => crate::kvm::get_vm_config(*id).map(|c| vm_cards(&c)).unwrap_or_default(),
        GuestRef::Ct(name, _) => ct_cards(&fs::read_to_string(format!("/var/lib/lxc/{name}/config")).unwrap_or_default()),
    }
}

/// All guests of this host.
fn guests() -> Vec<GuestRef> {
    let mut vms: Vec<u32> = crate::kvm::local_vm_ids().into_iter().collect();
    vms.sort_unstable();
    let dirs = fs::read_dir("/var/lib/lxc").into_iter().flatten().flatten().filter(|e| e.path().join("config").is_file());
    let mut cts: Vec<String> = dirs.filter_map(|e| e.file_name().into_string().ok()).filter(|n| !n.starts_with('.')).collect();
    cts.sort();
    vms.into_iter().map(GuestRef::Vm).chain(cts.into_iter().map(|n| GuestRef::Ct(n, None))).collect()
}

fn on(bridge: &str) -> Vec<GuestRef> {
    guests().into_iter().filter(|g| cards(g).iter().any(|c| c.bridge == bridge)).collect()
}

fn label(guest: &GuestRef) -> String {
    match guest {
        GuestRef::Vm(id) => format!("vm:{id}"),
        GuestRef::Ct(name, _) => format!("ct:{name}"),
    }
}

fn view(v: &SdnVnet) -> PrivateNetwork {
    PrivateNetwork {
        name: v.name.clone(),
        pool: v.pool.clone(),
        comment: v.comment.clone(),
        cidr: subnet(&v.cidr).unwrap_or_default(),
        gateway: v.cidr.split('/').next().unwrap_or("").into(),
        guests: on(&v.name).iter().map(label).collect(),
    }
}

pub fn list(pool: &str) -> Vec<PrivateNetwork> {
    networks().iter().filter(|v| v.pool == pool).map(view).collect()
}

pub fn owned_by(pool: &str) -> bool {
    networks().iter().any(|v| v.pool == pool)
}

/// Make a network for a pool. Its guests may use it at once.
pub fn add(pool: &str, req: AddPrivateNetworkRequest) -> Result<PrivateNetwork, String> {
    let lock = crate::state::lock();
    if !list_resource_pools().iter().any(|p| p.id == pool) {
        return Err(format!("There is no resource pool '{pool}'"));
    }
    let comment = req.comment.trim();
    if comment.chars().count() > 200 || comment.chars().any(char::is_control) {
        return Err("The comment of a network has at most 200 characters, on one line".into());
    }
    let all = list_vnets();
    if all.iter().filter(|v| v.pool == pool).count() >= NETS_OF_POOL {
        return Err(format!("A resource pool can have {NETS_OF_POOL} private networks"));
    }
    let n = choose(&all, &host_routes(), |name| Path::new("/sys/class/net").join(name).exists())?;
    let at = |host: u32| Ipv4Addr::from(base(n) + host);
    let net = SdnVnet {
        name: format!("{PREFIX}{n}"),
        zone: "private".into(),
        zone_kind: "simple".into(),
        cidr: format!("{}/24", gateway(n)),
        dhcp_range: format!("{},{}", at(10), at(250)),
        snat: true,
        pool: pool.into(),
        comment: comment.into(),
        ..Default::default()
    };
    crate::sdn::change_vnets(|list| list.push(net.clone()))?;
    let made = bring_up(&net).and_then(|()| {
        change_resource_pools(|pools| {
            pools.iter_mut().filter(|p| p.id == pool).for_each(|p| p.networks.push(net.name.clone()));
            Ok(())
        })
    });
    if let Err(e) = made {
        take_down(&net);
        crate::sdn::change_vnets(|list| list.retain(|v| v.name != net.name))?;
        return Err(e);
    }
    drop(lock);
    after(&net);
    Ok(view(&net))
}

pub fn remove(pool: &str, name: &str) -> Result<(), String> {
    let _lock = crate::state::lock();
    let net = networks().into_iter().find(|v| v.pool == pool && v.name == name).ok_or_else(|| format!("Resource pool '{pool}' has no private network '{name}'"))?;
    if let Some(guest) = on(name).first() {
        return Err(format!("The network '{name}' is used by {}. Connect it to another network, or remove it first", label(guest)));
    }
    // The next network gets these addresses.
    crate::nat::delete_rules_in(&net.cidr)?;
    change_resource_pools(|pools| {
        pools.iter_mut().for_each(|p| p.networks.retain(|n| n != name));
        Ok(())
    })?;
    crate::sdn::change_vnets(|list| list.retain(|v| v.name != name))?;
    take_down(&net);
    let _ = protect(&networks(), true);
    Ok(())
}

fn ruleset(nets: &[SdnVnet], routes: &[String]) -> String {
    let (mut own, mut same, mut sources, mut masquerade) = (String::new(), String::new(), String::new(), String::new());
    for (v, net) in nets.iter().filter_map(|v| Some((v, subnet(&v.cidr)?))) {
        let (b, gw) = (&v.name, v.cidr.split('/').next().unwrap_or(""));
        own += &format!(
            "    iifname \"{b}\" ip daddr {{ 255.255.255.255, {gw} }} udp dport 67 accept\n\
             \x20   iifname \"{b}\" ip saddr {net} ip daddr {gw} meta l4proto {{ tcp, udp }} th dport 53 accept\n\
             \x20   iifname \"{b}\" ip saddr {net} ip daddr {gw} icmp type echo-request accept\n"
        );
        // With br_netfilter also what stays on a bridge comes along here.
        same += &format!("    iifname \"{b}\" oifname \"{b}\" accept\n");
        sources += &format!("    iifname \"{b}\" ip saddr != {net} drop\n");
        masquerade += &format!("    ip saddr {net} oifname != \"{PREFIX}*\" masquerade\n");
    }
    let closed = std::iter::once(CLOSED.to_string()).chain(routes.iter().cloned()).collect::<Vec<_>>().join(", ");
    format!(
        "table inet {TABLE}\ndelete table inet {TABLE}\ntable inet {TABLE} {{\n\
         \x20 set closed {{ type ipv4_addr; flags interval; auto-merge; elements = {{ {closed} }} }}\n\
         \x20 chain input {{\n    type filter hook input priority filter - 10; policy accept;\n    iifname \"{PREFIX}*\" jump to_host\n  }}\n\
         \x20 chain to_host {{\n    ct state established,related accept\n{own}    drop\n  }}\n\
         \x20 chain forward {{\n    type filter hook forward priority filter - 10; policy accept;\n{same}    iifname \"{PREFIX}*\" jump going_out\n    oifname \"{PREFIX}*\" jump coming_in\n  }}\n\
         \x20 chain going_out {{\n    meta nfproto != ipv4 drop\n{sources}    ct state established,related accept\n    ip daddr @closed drop\n    oifname \"{PREFIX}*\" drop\n  }}\n\
         \x20 chain coming_in {{\n    ct state established,related accept\n    ct status dnat accept\n    drop\n  }}\n\
         \x20 chain postrouting {{\n    type nat hook postrouting priority srcnat; policy accept;\n{masquerade}  }}\n}}\n"
    )
}

/// Load the rules if they are not in place, or not for these networks. Returns
/// whether somebody had taken them away.
fn protect(nets: &[SdnVnet], always: bool) -> Result<bool, String> {
    static DONE: Mutex<String> = Mutex::new(String::new());
    let rules = ruleset(nets, &host_routes());
    let mut done = DONE.lock().unwrap_or_else(|e| e.into_inner());
    let there = Command::new("nft").args(["list", "table", "inet", TABLE]).output().is_ok_and(|o| o.status.success());
    let gone = !done.is_empty() && !there;
    if always || *done != rules || gone {
        crate::network::load_nft(&rules).map_err(|e| format!("The rules of the private networks could not be loaded: {e}"))?;
        *done = rules;
    }
    Ok(gone)
}

fn ip(args: &[&str]) -> Result<(), String> {
    let out = Command::new("ip").args(args).output().map_err(|e| format!("ip: {e}"))?;
    if out.status.success() { Ok(()) } else { Err(String::from_utf8_lossy(&out.stderr).trim().to_string()) }
}

/// The rules first, then the bridge. Without the rules there is no network.
pub(crate) fn bring_up(v: &SdnVnet) -> Result<(), String> {
    let name = v.name.as_str();
    let _lock = crate::state::lock();
    protect(&networks(), true)?;
    let failed = |e: String| format!("The private network '{name}' could not be made: {e}");
    if !Path::new("/sys/class/net").join(name).exists() {
        ip(&["link", "add", "name", name, "type", "bridge"]).map_err(failed)?;
    }
    // Nothing of the host answers over IPv6 there.
    let _ = fs::write(format!("/proc/sys/net/ipv6/conf/{name}/disable_ipv6"), "1");
    ip(&["addr", "replace", &v.cidr, "dev", name]).map_err(failed)?;
    ip(&["link", "set", name, "up"]).map_err(failed)?;
    let _ = fs::write("/proc/sys/net/ipv4/ip_forward", "1");
    Ok(())
}

/// DHCP and DNS, and what else has to know the bridge.
fn after(v: &SdnVnet) {
    // A firewall of the administrator that refuses what it does not know.
    if crate::firewall::get_fw_options().enabled {
        if let Err(e) = crate::firewall::apply_nftables() {
            eprintln!("Firewall: {e}");
        }
    }
    crate::network::keep_passing();
    if let Err(e) = crate::guest_dhcp::update(&crate::sdn::guest_service(v)) {
        eprintln!("{e}");
    }
}

fn take_down(v: &SdnVnet) {
    crate::guest_dhcp::forget(&crate::sdn::guest_service(v));
    let _ = ip(&["link", "del", &v.name]);
}

/// Before a guest starts. One that cannot have its network does not start, and
/// never gets another instead.
pub fn ensure_for(guest: &GuestRef) -> Result<(), String> {
    for card in cards(guest).into_iter().filter(|c| is_name(&c.bridge)) {
        let Some(net) = networks().into_iter().find(|v| v.name == card.bridge) else {
            return Err(format!("There is no private network '{}' on this host. Choose another network in the settings of the guest", card.bridge));
        };
        bring_up(&net)?;
        crate::guest_dhcp::update(&crate::sdn::guest_service(&net))?;
    }
    Ok(())
}

/// The address of the host in the private network with this bridge.
pub fn gateway_of(bridge: &str) -> Option<String> {
    let net = networks().into_iter().find(|v| is_name(bridge) && v.name == bridge)?;
    net.cidr.split('/').next().map(String::from)
}

/// The resolvers that a guest behind this gateway can ask, of those it should
/// have: public ones, one of its own, or the gateway. That is also the only one
/// when there is no other.
pub fn reachable(gateway: &str, wanted: &str) -> String {
    let closed: Vec<(u32, u32)> = CLOSED.split(", ").filter(|net| !net.starts_with("127.")).filter_map(range).collect();
    let there = |ip: &&str| {
        let Ok(addr) = ip.parse::<Ipv4Addr>().map(u32::from) else { return false };
        *ip == gateway || !closed.iter().any(|(from, to)| (*from..=*to).contains(&addr))
    };
    let good: Vec<&str> = resolvers_in(wanted).filter(there).collect();
    if good.is_empty() { gateway.to_string() } else { good.join(", ") }
}

fn resolvers_in(list: &str) -> impl Iterator<Item = &str> {
    list.split(|c: char| c == ',' || c.is_whitespace()).filter(|ip| !ip.is_empty())
}

/// In a resolv.conf that was written for a private network.
pub const RESOLV_MARK: &str = "# For the private network of TimelyVE";

/// The resolvers for a container before it starts, and whether resolv.conf gets
/// them too. `set` are those in its settings, `fixed` says that it has an address
/// of its own and does not ask for one, and `now` is its resolv.conf.
pub fn resolvers_inside(gateway: Option<&str>, set: Option<&str>, fixed: bool, now: &str) -> (Option<String>, bool) {
    if let Some(set) = set {
        return (Some(gateway.map_or_else(|| set.to_string(), |g| reachable(g, set))), true);
    }
    let listed = now.lines().filter_map(|l| l.trim().strip_prefix("nameserver")).map(str::trim);
    // A resolver inside the container gets its own from the network settings.
    let (inside, others): (Vec<&str>, Vec<&str>) = listed.partition(|ip| ip.starts_with("127.") || *ip == "::1");
    let others = others.join(", ");
    let Some(gateway) = gateway else {
        // It has moved to another network.
        return if now.lines().any(|l| l.trim() == RESOLV_MARK) { (Some(crate::network::host_dns_servers_csv()), true) } else { (None, false) };
    };
    let good = reachable(gateway, &others);
    let other = good != others;
    match (fixed, others.is_empty()) {
        (true, _) => (Some(good), other && inside.is_empty()),
        (false, false) if other => (Some(good), true),
        _ => (None, false),
    }
}

/// Called every few seconds: somebody may have emptied nftables, and the host
/// may be in another network now.
pub fn keep() {
    let nets = networks();
    let there: Vec<String> = fs::read_dir("/sys/class/net").into_iter().flatten().flatten().filter_map(|e| e.file_name().into_string().ok()).filter(|n| is_name(n)).collect();
    if nets.is_empty() && there.is_empty() {
        return;
    }
    let _lock = crate::state::lock();
    let nets = networks();
    match protect(&nets, false) {
        Ok(false) => {}
        Ok(true) => {
            println!("The rules of the private networks were gone and are loaded again");
            // The ports of the guests went with them.
            crate::nat::apply_all();
        }
        Err(e) => eprintln!("{e}"),
    }
    // Of pools that are gone. One that still has a guest on it stays.
    for name in there.into_iter().filter(|n| !nets.iter().any(|v| v.name == *n)) {
        if fs::read_dir(format!("/sys/class/net/{name}/brif")).is_ok_and(|mut d| d.next().is_none()) {
            take_down(&SdnVnet { name, ..Default::default() });
        }
    }
}

/// Where the ports of a guest go.
#[derive(Debug, Clone, PartialEq)]
pub struct Place {
    pub pool: String,
    pub ip: String,
}

/// The address of a guest in its private network. One without an address yet
/// gets a free one, which stays with it as long as it has a port.
pub fn place_of(guest: &GuestRef, wanted: Option<&str>) -> Result<Place, String> {
    let nets = networks();
    let found = cards(guest).into_iter().filter_map(|c| nets.iter().find(|v| v.name == c.bridge).map(|v| (c, v))).find(|(_, v)| wanted.is_none_or(|w| w == v.name));
    let Some((card, net)) = found else {
        return Err(match wanted {
            Some(w) => format!("The guest is not in the private network '{w}'"),
            None => "The guest is in no private network. Connect it to one of its resource pool first".into(),
        });
    };
    let pinned = crate::nat::addresses();
    let usable = |ip: &Ipv4Addr| {
        range(&net.cidr).is_some_and(|(from, to)| (from + 2..to).contains(&u32::from(*ip))) && !pinned.iter().any(|(g, a)| a == &ip.to_string() && !crate::quota::same(g, guest))
    };
    let known = crate::sdn::list_sdn_ipam();
    let here = |ip: &str| ip_matches_cidr(ip, &net.cidr);
    let ip = if let Some(set) = card.ip {
        Some(set).filter(usable).ok_or_else(|| format!("The guest has the address {set}, which is not a free one of '{}'", net.name))?
    } else {
        let pin = pinned.iter().find(|(g, a)| crate::quota::same(g, guest) && here(a)).map(|(_, a)| a.clone());
        let leased = || known.iter().find(|e| e.source == "dhcp-lease" && e.mac.eq_ignore_ascii_case(&card.mac) && here(&e.ip)).map(|e| e.ip.clone());
        let have = pin.or_else(leased).and_then(|a| a.parse().ok()).filter(usable);
        let used: Vec<&str> = known.iter().map(|e| e.ip.split('/').next().unwrap_or("")).collect();
        let free = || {
            let (from, _) = range(&net.cidr)?;
            (10..=250).map(|h| Ipv4Addr::from(from + h)).find(|ip| usable(ip) && !used.contains(&ip.to_string().as_str()))
        };
        have.or_else(free).ok_or_else(|| format!("There is no free address left in '{}'", net.name))?
    };
    Ok(Place { pool: net.pool.clone(), ip: ip.to_string() })
}

/// Guests that always get the same address, because they have a port.
pub(crate) fn fixed(v: &SdnVnet) -> Vec<(String, Ipv4Addr)> {
    let mut out: Vec<(String, Ipv4Addr)> = crate::nat::addresses()
        .into_iter()
        .filter(|(_, ip)| private(v) && ip_matches_cidr(ip, &v.cidr))
        .filter_map(|(guest, ip)| Some((cards(&guest).into_iter().find(|c| c.bridge == v.name && !c.mac.is_empty())?.mac, ip.parse().ok()?)))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// After a port was added: its guest keeps the address.
pub fn follow(ip: &str) {
    if let Some(net) = networks().iter().find(|v| ip_matches_cidr(ip, &v.cidr)) {
        if let Err(e) = crate::guest_dhcp::update(&crate::sdn::guest_service(net)) {
            eprintln!("{e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(n: u16, pool: &str) -> SdnVnet {
        SdnVnet { name: format!("{PREFIX}{n}"), cidr: format!("{}/24", gateway(n)), pool: pool.into(), ..Default::default() }
    }

    #[test]
    fn a_network_of_the_host_is_not_used_twice() {
        let routes = routed("default via 192.168.1.1 dev vmbr0\n10.201.0.0/22 dev wg0 scope link\n192.168.1.0/24 dev vmbr0 proto kernel\n10.201.9.0/24 dev tpriv9 proto kernel\nblackhole 10.9.0.0/16\n10.201.5.7 dev x\n128.0.0.0/1 dev tun0\n");
        assert_eq!(routes, ["10.201.0.0/22", "10.201.5.7", "10.9.0.0/16", "192.168.1.0/24"]);
        assert_eq!(choose(&[], &routes, |_| false).unwrap(), 4);
        assert_eq!(choose(&[net(4, "a")], &routes, |_| false).unwrap(), 6);
        assert_eq!(choose(&[], &routes, |name| name == "tpriv4").unwrap(), 6);
        // Another network with these addresses.
        assert_eq!(choose(&[SdnVnet { name: "lab".into(), cidr: "10.201.0.1/21".into(), ..Default::default() }], &[], |_| false).unwrap(), 8);
        assert!(gateway(NETS).is_private() && format!("{PREFIX}{NETS}").len() <= 15);
        assert_eq!(subnet("10.201.3.1/24").as_deref(), Some("10.201.3.0/24"));
    }

    #[test]
    fn a_guest_asks_only_resolvers_it_can_reach() {
        let gw = "10.201.3.1";
        for (wanted, got) in [("", gw), ("192.168.1.1", gw), ("192.168.1.1, 1.1.1.1", "1.1.1.1"), ("9.9.9.9 10.201.3.1", "9.9.9.9, 10.201.3.1"), ("10.201.4.1", gw), ("fd00::1", gw), ("100.64.0.9,127.0.0.1", "127.0.0.1")] {
            assert_eq!(reachable(gw, wanted), got, "{wanted}");
        }
        let private = |set, fixed, now: &str| resolvers_inside(Some(gw), set, fixed, now);
        let is = |ip: &str, file| (Some(ip.to_string()), file);
        // With an address of its own nobody else tells it.
        assert_eq!(private(None, true, ""), is(gw, true));
        assert_eq!(private(None, true, "search lan\nnameserver 192.168.1.1\n"), is(gw, true));
        assert_eq!(private(None, true, "nameserver 1.1.1.1\n"), is("1.1.1.1", false));
        assert_eq!(private(None, true, "nameserver 127.0.0.53\n"), is(gw, false));
        // DHCP does, unless a file that came with the disk says something else.
        assert_eq!(private(None, false, ""), (None, false));
        assert_eq!(private(None, false, "nameserver 10.201.3.1\n"), (None, false));
        assert_eq!(private(None, false, "nameserver 192.168.1.1\n"), is(gw, true));
        assert_eq!(private(Some("192.168.1.1, 8.8.8.8"), false, ""), is("8.8.8.8", true));
        // On all other networks it stays as it is.
        for now in ["", "nameserver 192.168.1.1\n", "nameserver 10.201.3.1\n"] {
            assert_eq!(resolvers_inside(None, None, true, now), (None, false));
            assert_eq!(resolvers_inside(None, Some("192.168.1.1"), true, now), is("192.168.1.1", true));
        }
        let moved = resolvers_inside(None, None, true, &format!("{RESOLV_MARK}\nnameserver 10.201.3.1\n"));
        assert!(moved.1 && !moved.0.unwrap().contains("10.201.3.1"));
    }

    #[test]
    fn a_bridge_without_rules_is_closed() {
        let rules = ruleset(&[net(1, "a"), net(2, "b")], &["203.0.113.0/24".into()]);
        let chain = |name: &str| rules.split(&format!("chain {name} {{")).nth(1).unwrap().split("  }\n").next().unwrap().to_string();
        assert!(chain("to_host").trim_end().ends_with("drop") && chain("coming_in").trim_end().ends_with("drop"));
        assert!(rules.contains("iifname \"tpriv*\" jump to_host") && rules.contains("203.0.113.0/24"));
        // The address of the sender is checked before anything is let through.
        let out = chain("going_out");
        assert!(out.find("iifname \"tpriv2\" ip saddr != 10.201.2.0/24 drop").unwrap() < out.find("established").unwrap());
        assert!(out.trim_end().ends_with("oifname \"tpriv*\" drop"));
        assert!(!chain("to_host").contains("8006"));
    }

    #[test]
    fn the_cards_of_a_guest_come_from_its_settings() {
        let ct = ct_cards("lxc.net.0.link = tpriv1\nlxc.net.0.hwaddr = 52:54:00:00:00:01\nlxc.net.0.ipv4.address = 10.201.1.9/24\nlxc.net.1.link = vmbr0\n");
        assert_eq!(ct[0], Card { bridge: "tpriv1".into(), mac: "52:54:00:00:00:01".into(), ip: Some(Ipv4Addr::new(10, 201, 1, 9)) });
        assert_eq!((ct.len(), ct[1].bridge.as_str(), ct[1].ip), (2, "vmbr0", None));
        let cfg: crate::kvm::VmConfig = serde_json::from_str(r#"{"id":300,"name":"a","cores":1,"memory_mb":64,"disk_gb":1,"bridge":"tpriv1","bios":"seabios","machine":"q35","vnc_port":5907,"extra_nics":["bridge=tpriv2;mac=52:54:00:00:00:07","tpriv3"]}"#).unwrap();
        let vm = vm_cards(&cfg);
        assert_eq!(vm.iter().map(|c| c.bridge.as_str()).collect::<Vec<_>>(), ["tpriv1", "tpriv2", "tpriv3"]);
        assert_eq!((vm[0].mac.clone(), vm[1].mac.as_str(), vm[2].mac.clone()), (crate::kvm::default_mac_for_id(300, 0), "52:54:00:00:00:07", crate::kvm::default_mac_for_id(300, 2)));
        // Slirp has no card on a bridge.
        assert!(vm_cards(&crate::kvm::VmConfig { net_mode: "nat".into(), extra_nics: Vec::new(), ..cfg }).is_empty());
    }
}
