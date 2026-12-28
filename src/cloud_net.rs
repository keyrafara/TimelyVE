//! The networks of Timely Cloud customers.
//!
//! Every customer has a bridge and addresses of their own. Their servers reach
//! each other and the internet, and nothing else: no server of another customer,
//! no other guest, nothing that listens on this host, and no network that the
//! host is in. The rules are in a table of their own, so that other settings of
//! the firewall or of NAT cannot take them away, and a bridge without rules is
//! closed.

use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;

use crate::cloud::Networks;
use crate::guest_dhcp::Service;

const PREFIX: &str = "tcloud";
/// All of these bridges, as iptables writes it.
pub(crate) const ANY_BRIDGE: &str = "tcloud+";
/// 10.201.0.0/24 and the following ones.
const FIRST: u32 = u32::from_be_bytes([10, 201, 0, 0]);
const NETS: u16 = 2000;
/// The first address for a server; the ones before are for the host.
const FIRST_HOST: u8 = 10;
const LAST_HOST: u8 = 250;

/// What no customer reaches: private, link-local, shared, reserved and multicast
/// addresses. The networks this host is in are added.
const CLOSED: &str = "0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3";

pub fn bridge(net: u16) -> String {
    format!("{PREFIX}{net}")
}

/// The number in the name of a bridge, if it is one of these.
pub fn number(bridge: &str) -> Option<u16> {
    bridge.trim().strip_prefix(PREFIX)?.parse().ok().filter(|n| (1..=NETS).contains(n))
}

fn base(net: u16) -> u32 {
    FIRST + u32::from(net) * 256
}

fn address(net: u16, host: u8) -> Ipv4Addr {
    Ipv4Addr::from(base(net) + u32::from(host))
}

fn gateway(net: u16) -> Ipv4Addr {
    address(net, 1)
}

/// Follows from the address, so that it stays when the server is made anew.
pub fn mac(ip: Ipv4Addr) -> String {
    let [_, b, c, d] = ip.octets();
    format!("52:54:C1:{b:02X}:{c:02X}:{d:02X}")
}

/// The address that a container gets in the network of a customer, by its own
/// settings: the network and the address.
fn configured(config: &str) -> Option<(u16, Ipv4Addr)> {
    let value = |key: &str| config.lines().filter_map(|l| l.split_once('=')).filter(|(k, _)| k.trim() == key).last().map(|(_, v)| v.trim()).filter(|v| !v.is_empty());
    let net = number(value("lxc.net.0.link")?)?;
    let ip = match value("lxc.net.0.ipv4.address") {
        Some(fixed) => fixed.split('/').next()?.parse().ok()?,
        // From the DHCP server of the host, by the number of the card.
        None => {
            let bytes: Vec<u8> = value("lxc.net.0.hwaddr")?.split(':').filter_map(|b| u8::from_str_radix(b, 16).ok()).collect();
            match bytes[..] {
                [0x52, 0x54, 0xC1, b, c, d] => Ipv4Addr::new(10, b, c, d),
                _ => return None,
            }
        }
    };
    (FIRST_HOST..=LAST_HOST).any(|h| address(net, h) == ip).then_some((net, ip))
}

/// The number of the card belongs to the address, and the next server gets both.
fn with_card_of(config: &str, before: Ipv4Addr, now: Ipv4Addr) -> Option<String> {
    let of_before = |l: &&str| l.split_once('=').is_some_and(|(k, v)| k.trim() == "lxc.net.0.hwaddr" && v.trim().eq_ignore_ascii_case(&mac(before)));
    let line = config.lines().find(of_before)?;
    Some(config.replacen(line, &format!("lxc.net.0.hwaddr = {}", mac(now)), 1))
}

/// Before a container starts: an administrator may have given it another
/// address, and its ports and limits follow.
pub fn follow_address(name: &str, config: &str) {
    let Some((net, ip)) = configured(config) else { return };
    match crate::cloud::follow_address(name, net, &ip.to_string()) {
        Ok(None) => {}
        Ok(Some(before)) => {
            println!("Server '{name}' has the address {ip} now, not {before}");
            if let Err(e) = crate::nat::follow_address(name, &before, &ip.to_string()) {
                eprintln!("The ports of server '{name}' did not follow to {ip}: {e}");
            }
            if let Some(config) = before.parse().ok().and_then(|before| with_card_of(config, before, ip)) {
                if let Err(e) = crate::state::save_text(Path::new(&format!("/var/lib/lxc/{name}/config")), &config) {
                    eprintln!("Server '{name}' keeps the number of its old card: {e}");
                }
            }
        }
        Err(e) => eprintln!("Server '{name}': {e}. Its ports and limits stay with its old address"),
    }
}

/// The next free address in a network.
pub fn free_address(net: u16, used: &[String]) -> Result<Ipv4Addr, String> {
    (FIRST_HOST..=LAST_HOST)
        .map(|host| address(net, host))
        .find(|ip| !used.iter().any(|u| *u == ip.to_string()))
        .ok_or_else(|| "There is no free address left for this customer".into())
}

/// `10.1.2.0/24` or `10.1.2.3`, as first and last address.
fn range(text: &str) -> Option<(u32, u32)> {
    let (ip, len) = text.split_once('/').unwrap_or((text, "32"));
    let (ip, len) = (u32::from(ip.parse::<Ipv4Addr>().ok()?), len.parse::<u32>().ok().filter(|l| *l <= 32)?);
    let host = if len == 0 { u32::MAX } else { (1u64 << (32 - len)) as u32 - 1 };
    Some((ip & !host, ip | host))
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

/// A number for a new customer. No network of the host may have its addresses.
pub fn free_number(used: &[u16]) -> Result<u16, String> {
    choose(used, &host_routes())
}

fn choose(used: &[u16], routes: &[String]) -> Result<u16, String> {
    let taken: Vec<(u32, u32)> = routes.iter().filter_map(|r| range(r)).collect();
    (1..=NETS)
        .filter(|n| !used.contains(n))
        .find(|n| !taken.iter().any(|(from, to)| *from <= base(*n) + 255 && *to >= base(*n)))
        .ok_or_else(|| "There is no free network left for a new customer".into())
}

fn ruleset(nets: &[u16], mail: &[String], routes: &[String]) -> String {
    let own: String = nets
        .iter()
        .map(|n| {
            let (b, net, gw) = (bridge(*n), format!("{}/24", address(*n, 0)), gateway(*n));
            format!(
                "    iifname \"{b}\" ip daddr {{ 255.255.255.255, {gw} }} udp dport 67 accept\n\
                 \x20   iifname \"{b}\" ip saddr {net} ip daddr {gw} meta l4proto {{ tcp, udp }} th dport 53 accept\n\
                 \x20   iifname \"{b}\" ip saddr {net} ip daddr {gw} icmp type echo-request accept\n"
            )
        })
        .collect();
    // With br_netfilter also what stays on a bridge comes along here.
    let same: String = nets.iter().map(|n| bridge(*n)).map(|b| format!("    iifname \"{b}\" oifname \"{b}\" accept\n")).collect();
    let sources: String = nets.iter().map(|n| format!("    iifname \"{}\" ip saddr != {}/24 drop\n", bridge(*n), address(*n, 0))).collect();
    // Before what is established, so that closing the port also ends these. An
    // answer to somebody who asks from port 25 is something else.
    let others = if mail.is_empty() { String::new() } else { format!("ip saddr != {{ {} }} ", mail.join(", ")) };
    let port_25 = format!("    {others}tcp dport 25 ct direction original reject with tcp reset\n");
    let masquerade: String = nets.iter().map(|n| format!("    ip saddr {}/24 oifname != \"{PREFIX}*\" masquerade\n", address(*n, 0))).collect();
    let closed = std::iter::once(CLOSED.to_string()).chain(routes.iter().cloned()).collect::<Vec<_>>().join(", ");
    format!(
        "table inet timely_cloud\ndelete table inet timely_cloud\ntable inet timely_cloud {{\n\
         \x20 set closed {{ type ipv4_addr; flags interval; auto-merge; elements = {{ {closed} }} }}\n\
         \x20 chain input {{\n    type filter hook input priority filter - 10; policy accept;\n    iifname \"{PREFIX}*\" jump to_host\n  }}\n\
         \x20 chain to_host {{\n    ct state established,related accept\n{own}    drop\n  }}\n\
         \x20 chain forward {{\n    type filter hook forward priority filter - 10; policy accept;\n{same}    iifname \"{PREFIX}*\" jump going_out\n    oifname \"{PREFIX}*\" jump coming_in\n  }}\n\
         \x20 chain going_out {{\n    meta nfproto != ipv4 drop\n{sources}{port_25}    ct state established,related accept\n    ip daddr @closed drop\n    oifname \"{PREFIX}*\" drop\n  }}\n\
         \x20 chain coming_in {{\n    ct state established,related accept\n    ct status dnat accept\n    drop\n  }}\n\
         \x20 chain postrouting {{\n    type nat hook postrouting priority srcnat; policy accept;\n{masquerade}  }}\n}}\n"
    )
}

const LIMITS: &str = "timely_cloud_limits";

/// Connections that the kernel of this host can remember, for all guests and
/// the host together. When there is no room, nobody gets a new one.
fn table_size() -> u32 {
    ["/proc/sys/net/netfilter/nf_conntrack_max", "/proc/sys/net/nf_conntrack_max"].iter().find_map(|p| fs::read_to_string(p).ok()?.trim().parse().ok()).unwrap_or(65536)
}

/// One server fills a quarter of the table at worst: one sixteenth is open, as
/// much again may start at once, and what is closed stays for two minutes,
/// while a sixtieth of the limit may start every second. That is 4096 open
/// connections with the smallest table of today and 16384 with the usual one.
fn usual(table: u32) -> u32 {
    (table / 16).max(256)
}

/// What an administrator can choose: with more, one server alone fills the table.
fn most(table: u32) -> u32 {
    (table / 5).max(256)
}

/// The limit that is used when none is chosen, and the highest one.
pub fn connection_limits() -> (u32, u32) {
    let table = table_size();
    (usual(table), most(table))
}

pub fn check_connections(n: u32) -> Result<(), String> {
    let (_, most) = connection_limits();
    if n != 0 && !(100..=most).contains(&n) {
        return Err(format!("Connections per server: choose 100 to {most}, or 0 for the usual limit of this host"));
    }
    Ok(())
}

/// The table is only made anew for another limit: with it goes the memory of
/// what is open already. It says its limit in the name of a chain.
fn limits_made_for(n: u32) -> String {
    format!("v1_{n}")
}

/// Limits for every server, by its address. What does not leave the network of
/// a customer, or comes from no address of a server, counts for that network:
/// there, nobody checks who the sender is.
fn limits(n: u32) -> String {
    let (rate, mark) = ((n / 60).max(5), limits_made_for(n));
    let sets: String = ["address", "bridge"]
        .iter()
        .map(|by| {
            let kind = if *by == "address" { "type ipv4_addr; size 65535" } else { "type ifname; size 4096" };
            format!("  set open_{by} {{ {kind}; flags dynamic; }}\n  set new_{by} {{ {kind}; flags dynamic; }}\n")
        })
        .collect();
    let chain = |name: &str, by: &str, key: &str| {
        format!("  chain {name} {{\n    add @open_{by} {{ {key} ct count over {n} }} drop\n    add @new_{by} {{ {key} limit rate over {rate}/second burst {n} packets }} drop\n  }}\n")
    };
    let (outgoing, incoming, network) = (chain("outgoing", "address", "ip saddr"), chain("incoming", "address", "ip daddr"), chain("network", "bridge", "iifname"));
    // Only the first packet of a connection. One without an answer stays "new".
    format!(
        "table inet {LIMITS}\ndelete table inet {LIMITS}\ntable inet {LIMITS} {{\n  set servers {{ type ipv4_addr; }}\n{sets}  chain {mark} {{ }}\n{outgoing}{incoming}{network}\
         \x20 chain forward {{\n    type filter hook forward priority filter - 9; policy accept;\n    ct state != new accept\n    ct status & confirmed != 0 accept\n\
         \x20   iifname \"{PREFIX}*\" oifname \"{PREFIX}*\" goto network\n    iifname \"{PREFIX}*\" ip saddr != @servers goto network\n    iifname \"{PREFIX}*\" goto outgoing\n\
         \x20   oifname \"{PREFIX}*\" ip daddr @servers goto incoming\n  }}\n\
         \x20 chain input {{\n    type filter hook input priority filter - 9; policy accept;\n    iifname \"{PREFIX}*\" ct state new ct status & confirmed == 0 goto network\n  }}\n}}\n"
    )
}

fn limited(servers: &[String]) -> String {
    let add = if servers.is_empty() { String::new() } else { format!("add element inet {LIMITS} servers {{ {} }}\n", servers.join(", ")) };
    format!("flush set inet {LIMITS} servers\n{add}")
}

/// Nobody is kept apart by these, so that a host whose kernel does not know them
/// goes on.
fn limit(of: &Networks, there: bool) {
    static DONE: Mutex<Option<(u32, String)>> = Mutex::new(None);
    static SAID: Mutex<String> = Mutex::new(String::new());
    let mut done = DONE.lock().unwrap_or_else(|e| e.into_inner());
    let n = if of.connections == 0 { usual(table_size()) } else { of.connections };
    let servers = limited(&of.servers);
    if there && done.as_ref().is_some_and(|d| *d == (n, servers.clone())) {
        return;
    }
    let made = there && Command::new("nft").args(["list", "chain", "inet", LIMITS, &limits_made_for(n)]).output().is_ok_and(|o| o.status.success());
    let rules = if made { servers.clone() } else { limits(n) + &servers };
    let failed = match crate::network::load_nft(&rules) {
        Ok(()) => {
            *done = Some((n, servers));
            String::new()
        }
        Err(e) => format!("The connections of servers of Timely Cloud could not be limited: {e}"),
    };
    let mut said = SAID.lock().unwrap_or_else(|e| e.into_inner());
    if !failed.is_empty() && *said != failed {
        eprintln!("{failed}");
    }
    *said = failed;
}

/// Load the rules if they are not in place, or not for these networks. Returns
/// whether somebody had taken them away.
fn protect(of: &Networks, always: bool) -> Result<bool, String> {
    static DONE: Mutex<String> = Mutex::new(String::new());
    let rules = ruleset(&of.nets, &of.mail, &host_routes());
    let mut done = DONE.lock().unwrap_or_else(|e| e.into_inner());
    let tables = Command::new("nft").args(["list", "tables", "inet"]).output().map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
    let there = |name: &str| tables.lines().any(|l| l.split_whitespace().last() == Some(name));
    let gone = !done.is_empty() && !there("timely_cloud");
    if always || *done != rules || gone {
        crate::network::load_nft(&rules).map_err(|e| format!("The rules that keep customers apart could not be loaded: {e}"))?;
        *done = rules;
    }
    limit(of, there(LIMITS));
    Ok(gone)
}

fn exists(net: u16) -> bool {
    Path::new("/sys/class/net").join(bridge(net)).exists()
}

fn ip(args: &[&str]) -> Result<(), String> {
    let out = Command::new("ip").args(args).output().map_err(|e| format!("ip: {e}"))?;
    if out.status.success() { Ok(()) } else { Err(String::from_utf8_lossy(&out.stderr).trim().to_string()) }
}

/// Before a server of the network starts: the rules first, then the bridge.
/// Without the rules there is no network, and the server does not start.
pub fn ensure(net: u16) -> Result<(), String> {
    let of = crate::cloud::for_rules();
    if !of.nets.contains(&net) {
        return Err(format!("The network {} belongs to no Timely Cloud customer of this host. Choose another network in the settings of the container", bridge(net)));
    }
    let name = bridge(net);
    let lock = crate::state::lock();
    protect(&of, true)?;
    let new = !exists(net);
    let failed = |e: String| format!("The network of this customer could not be made: {e}");
    if new {
        ip(&["link", "add", "name", &name, "type", "bridge"]).map_err(failed)?;
    }
    // Nothing of the host answers over IPv6 there.
    let _ = fs::write(format!("/proc/sys/net/ipv6/conf/{name}/disable_ipv6"), "1");
    ip(&["addr", "replace", &format!("{}/24", gateway(net)), "dev", &name]).map_err(failed)?;
    ip(&["link", "set", &name, "up"]).map_err(failed)?;
    let _ = fs::write("/proc/sys/net/ipv4/ip_forward", "1");
    drop(lock);
    // A firewall of the administrator that refuses what it does not know has to
    // know the bridge, or there is no DHCP.
    if new && crate::firewall::get_fw_options().enabled {
        if let Err(e) = crate::firewall::apply_nftables() {
            eprintln!("Firewall: {e}");
        }
    }
    if let Some(service) = service(net) {
        crate::guest_dhcp::update(&service)?;
    }
    Ok(())
}

/// DHCP hands out only the addresses that belong to the servers.
fn service(net: u16) -> Option<Service> {
    exists(net).then(|| Service {
        bridge: bridge(net),
        address: Some((gateway(net), 24)),
        range: format!("{},static,255.255.255.0", address(net, 0)),
        pid_file: format!("/run/timely-cloud{net}-dnsmasq.pid"),
        lease_file: format!("/run/timely-cloud{net}-dnsmasq.leases"),
        only: Some(crate::cloud::addresses(net).iter().filter_map(|a| a.parse().ok()).map(|a| (mac(a), a)).collect()),
    })
}

pub(crate) fn guest_services() -> Vec<Service> {
    crate::cloud::networks().into_iter().filter_map(service).collect()
}

pub(crate) fn bridges() -> Vec<String> {
    crate::cloud::networks().into_iter().filter(|n| exists(*n)).map(bridge).collect()
}

/// Called every few seconds: somebody may have emptied nftables, and the host
/// may be in another network now.
pub fn keep() {
    let of = crate::cloud::for_rules();
    let nets = &of.nets;
    let there: Vec<u16> = fs::read_dir("/sys/class/net").into_iter().flatten().flatten().filter_map(|e| number(&e.file_name().to_string_lossy())).collect();
    if nets.is_empty() && there.is_empty() {
        return;
    }
    let _lock = crate::state::lock();
    match protect(&of, false) {
        Ok(false) => {}
        Ok(true) => {
            println!("The rules that keep customers apart were gone and are loaded again");
            // The ports of the servers went with them.
            crate::nat::apply_all();
        }
        Err(e) => eprintln!("{e}"),
    }
    // Of customers that are gone. One that still has a server on it stays.
    for net in there.into_iter().filter(|n| !nets.contains(n)) {
        let name = bridge(net);
        let empty = fs::read_dir(format!("/sys/class/net/{name}/brif")).is_ok_and(|mut d| d.next().is_none());
        if empty {
            if let Some(service) = service(net) {
                crate::guest_dhcp::forget(&service);
            }
            let _ = ip(&["link", "del", &name]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_addresses() {
        assert_eq!((bridge(3), number("tcloud3"), number("vmbr1"), number("tcloud0"), number("tcloudx")), ("tcloud3".into(), Some(3), None, None, None));
        assert_eq!((gateway(1).to_string(), gateway(300).to_string()), ("10.201.1.1".into(), "10.202.44.1".into()));
        assert_eq!(free_address(1, &["10.201.1.10".into()]).unwrap().to_string(), "10.201.1.11");
        let all: Vec<String> = (0..=255).map(|h| address(1, h).to_string()).collect();
        assert!(free_address(1, &all).is_err());
        let m = mac("10.201.1.10".parse().unwrap());
        assert_eq!(m, "52:54:C1:C9:01:0A");
        assert!(crate::kvm::valid_mac(&m));
        // As many bridges as there are names for: 15 characters at most.
        assert!(bridge(NETS).len() <= 15 && gateway(NETS).is_private());
    }

    #[test]
    fn the_address_follows_from_the_settings_of_a_container() {
        let of = |more: &str| configured(&format!("lxc.net.0.link = tcloud1\nlxc.net.0.hwaddr = 52:54:C1:C9:01:0A\n{more}")).map(|(n, ip)| (n, ip.to_string()));
        assert_eq!(of(""), Some((1, "10.201.1.10".into())));
        assert_eq!(of("lxc.net.0.ipv4.address = 10.201.1.77/24\n"), Some((1, "10.201.1.77".into())));
        // The card follows, so that the next server can have the old address.
        let (before, now) = ("10.201.1.10".parse().unwrap(), "10.201.1.77".parse().unwrap());
        let moved = with_card_of("lxc.net.0.link = tcloud1\nlxc.net.0.hwaddr = 52:54:c1:c9:01:0a\n", before, now).unwrap();
        assert_eq!(configured(&moved), Some((1, now)));
        assert!(with_card_of("lxc.net.0.hwaddr = 52:54:00:00:00:64\n", before, now).is_none());
        // Another network, the host, or no card of ours.
        assert_eq!((of("lxc.net.0.ipv4.address = 10.201.2.10/24\n"), of("lxc.net.0.ipv4.address = 10.201.1.1/24\n")), (None, None));
        assert_eq!((of("lxc.net.0.link = vmbr1\n"), of("lxc.net.0.hwaddr = 52:54:00:00:00:64\n")), (None, None));
    }

    #[test]
    fn a_network_of_the_host_is_not_used_twice() {
        let routes = routed("default via 192.168.1.1 dev vmbr0\n10.201.0.0/22 dev wg0 scope link\n192.168.1.0/24 dev vmbr0 proto kernel\n10.201.9.0/24 dev tcloud9 proto kernel\nblackhole 10.9.0.0/16\n10.201.5.7 dev x\n128.0.0.0/1 dev tun0\n");
        assert_eq!(routes, ["10.201.0.0/22", "10.201.5.7", "10.9.0.0/16", "192.168.1.0/24"]);
        assert_eq!(choose(&[], &routes).unwrap(), 4);
        assert_eq!(choose(&[4], &routes).unwrap(), 6);
        assert_eq!(range("0.0.0.0/0"), Some((0, u32::MAX)));
        assert_eq!(range("10.0.0.5"), Some((0x0a000005, 0x0a000005)));
    }

    #[test]
    fn a_bridge_without_rules_is_closed() {
        let rules = ruleset(&[1, 2], &[], &["203.0.113.0/24".into()]);
        let chain = |name: &str| rules.split(&format!("chain {name} {{")).nth(1).unwrap().split("  }\n").next().unwrap().to_string();
        assert!(chain("to_host").trim_end().ends_with("drop") && chain("coming_in").trim_end().ends_with("drop"));
        assert!(rules.contains("iifname \"tcloud*\" jump to_host") && rules.contains("203.0.113.0/24"));
        // The address of the sender is checked before anything is let through.
        let out = chain("going_out");
        assert!(out.find("saddr != 10.201.2.0/24 drop").unwrap() < out.find("established").unwrap());
        assert!(!chain("to_host").contains("8006"));
        // Port 25 is closed before anything is let through, but for some.
        assert!(out.find("    tcp dport 25 ct direction original reject").unwrap() < out.find("established").unwrap());
        assert!(ruleset(&[1], &["10.201.1.10".into(), "10.201.1.12".into()], &[]).contains("ip saddr != { 10.201.1.10, 10.201.1.12 } tcp dport 25 ct"));
    }

    #[test]
    fn one_server_cannot_fill_the_table() {
        for table in [65536, 262_144, 1 << 20] {
            let worst = |n: u32| 2 * n + n / 60 * 120;
            assert!(worst(usual(table)) <= table / 4 && worst(most(table)) < table, "{table}");
        }
        assert_eq!((usual(65536), usual(262_144)), (4096, 16384));
        assert!(check_connections(0).is_ok() && check_connections(100).is_ok() && check_connections(99).is_err() && check_connections(u32::MAX).is_err());
        let rules = limits(4096);
        assert!(rules.contains("chain v1_4096") && rules.contains("ip saddr ct count over 4096") && rules.contains("limit rate over 68/second burst 4096 packets"));
        // Other servers do not make the counted connections forgotten.
        assert!(!limited(&["10.201.1.10".into()]).contains("table") && limited(&[]).lines().count() == 1);
    }
}
