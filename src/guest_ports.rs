//! Network interfaces of running guests and the bridges they are on.
//!
//! `ifreload` takes every port off a bridge that /etc/network/interfaces does
//! not name, and guests are never named there. They would have no network until
//! they are started again. What is attached is remembered here and put back.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;

/// One entry of `bridge vlan show`.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
struct Vlan {
    ids: String,
    pvid: bool,
    untagged: bool,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Port {
    bridge: String,
    vlans: Vec<Vlan>,
    disable_ipv6: String,
    /// How often it was seen on this bridge.
    seen: u32,
}

static KNOWN: Mutex<BTreeMap<String, Port>> = Mutex::new(BTreeMap::new());

fn sys(iface: &str) -> std::path::PathBuf {
    Path::new("/sys/class/net").join(iface)
}

fn bridge_of(iface: &str) -> Option<String> {
    let master = fs::read_link(sys(iface).join("master")).ok()?;
    let name = master.file_name()?.to_str()?.to_string();
    sys(&name).join("bridge").exists().then_some(name)
}

/// Interfaces of guests: taps of VMs and host ends of containers. One that the
/// host config names is a port the administrator manages.
fn guest_interfaces(host_config: &str) -> Vec<String> {
    let named: Vec<&str> = host_config.lines().filter(|l| !l.trim_start().starts_with('#')).flat_map(str::split_whitespace).collect();
    fs::read_dir("/sys/class/net")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| (n.starts_with("tap") || n.starts_with("veth")) && !named.contains(&n.as_str()))
        .collect()
}

pub(crate) fn host_config() -> String {
    let mut all = fs::read_to_string("/etc/network/interfaces").unwrap_or_default();
    for entry in fs::read_dir("/etc/network/interfaces.d").into_iter().flatten().flatten() {
        all.push('\n');
        all.push_str(&fs::read_to_string(entry.path()).unwrap_or_default());
    }
    all
}

fn parse_vlans(json: &str) -> Vec<Vlan> {
    let list: serde_json::Value = serde_json::from_str(json).unwrap_or_default();
    list.as_array()
        .into_iter()
        .flatten()
        .filter_map(|port| port.get("vlans")?.as_array())
        .flatten()
        .filter_map(|v| {
            let first = v.get("vlan")?.as_u64()?;
            let has = |flag: &str| v.get("flags").and_then(|f| f.as_array()).is_some_and(|f| f.iter().any(|x| x.as_str() == Some(flag)));
            Some(Vlan {
                ids: v.get("vlanEnd").and_then(|e| e.as_u64()).map_or(first.to_string(), |end| format!("{first}-{end}")),
                pvid: has("PVID"),
                untagged: has("Egress Untagged"),
            })
        })
        .collect()
}

fn ipv6_switch(iface: &str) -> String {
    format!("/proc/sys/net/ipv6/conf/{iface}/disable_ipv6")
}

fn read_port(iface: &str, bridge: String) -> Port {
    let vlans = Command::new("bridge").args(["-j", "vlan", "show", "dev", iface]).output();
    Port {
        bridge,
        vlans: vlans.map(|o| parse_vlans(&String::from_utf8_lossy(&o.stdout))).unwrap_or_default(),
        disable_ipv6: fs::read_to_string(ipv6_switch(iface)).unwrap_or_default().trim().to_string(),
        seen: 0,
    }
}

/// Every port gets VLAN 1 when it joins a bridge.
fn has_own_vlan(port: &Port) -> bool {
    port.vlans != [Vlan { ids: "1".into(), pvid: true, untagged: true }] && !port.vlans.is_empty()
}

fn attach(iface: &str, port: &Port) -> bool {
    let run = |bin: &str, args: &[&str]| Command::new(bin).args(args).output().is_ok_and(|o| o.status.success());
    if !run("ip", &["link", "set", "dev", iface, "master", &port.bridge, "up"]) {
        return false;
    }
    if has_own_vlan(port) {
        run("ip", &["link", "set", "dev", &port.bridge, "type", "bridge", "vlan_filtering", "1"]);
        run("bridge", &["vlan", "del", "dev", iface, "vid", "1"]);
        for v in &port.vlans {
            let mut args = vec!["vlan", "add", "dev", iface, "vid", &v.ids];
            args.extend(v.pvid.then_some("pvid"));
            args.extend(v.untagged.then_some("untagged"));
            run("bridge", &args);
        }
    }
    if !port.disable_ipv6.is_empty() {
        let _ = fs::write(ipv6_switch(iface), &port.disable_ipv6);
    }
    true
}

/// When to read the VLANs of a port that is known already.
#[derive(Clone, Copy, PartialEq)]
enum ReadVlans {
    Now,
    /// Reading takes a process, so not each time.
    Sometimes,
    /// The network is being changed: a port may be taken off at any moment,
    /// and what it has then is not what the guest is to get back.
    Never,
}

/// Look at what is attached now and put back what has fallen off its bridge.
/// Returns the interfaces whose bridge is gone.
fn refresh(known: &mut BTreeMap<String, Port>, host_config: &str, read: ReadVlans) -> Vec<String> {
    let now = guest_interfaces(host_config);
    known.retain(|iface, _| now.contains(iface));
    let mut lost = Vec::new();
    for iface in now {
        if let Some(bridge) = bridge_of(&iface) {
            // VLANs follow shortly after the start of a guest, and may be
            // changed later.
            let seen = known.get(&iface).filter(|p| p.bridge == bridge).map_or(0, |p| p.seen + 1);
            let due = match read {
                ReadVlans::Now => true,
                ReadVlans::Sometimes => seen < 5 || seen.is_multiple_of(30),
                ReadVlans::Never => !known.contains_key(&iface),
            };
            if due {
                let port = read_port(&iface, bridge.clone());
                // Taken off while it was read: that says nothing.
                if !port.vlans.is_empty() && bridge_of(&iface).as_ref() == Some(&bridge) {
                    known.insert(iface.clone(), port);
                }
            }
            if let Some(port) = known.get_mut(&iface) {
                port.seen = seen;
            }
        } else if let Some(port) = known.get(&iface) {
            if sys(&port.bridge).join("bridge").exists() && attach(&iface, port) {
                println!("{iface} put back on {}", port.bridge);
            } else {
                lost.push(iface);
            }
        }
    }
    lost
}

/// What is attached now, for a process that puts it back after this one.
pub fn attached() -> BTreeMap<String, Port> {
    let mut known = KNOWN.lock().unwrap_or_else(|e| e.into_inner());
    refresh(&mut known, &host_config(), ReadVlans::Now);
    known.clone()
}

/// What another process saw. What this one has seen itself counts more.
pub fn remember(seen: BTreeMap<String, Port>) {
    let mut known = KNOWN.lock().unwrap_or_else(|e| e.into_inner());
    for (iface, port) in seen {
        known.entry(iface).or_insert(port);
    }
}

/// Called every few seconds, for an `ifreload` or `ifdown` run by hand.
pub fn keep_attached() {
    let mut known = KNOWN.lock().unwrap_or_else(|e| e.into_inner());
    refresh(&mut known, &host_config(), ReadVlans::Sometimes);
}

/// Run a change of the host network and keep the guests on their bridges.
/// Returns what the change gave, and which guests have no bridge any more.
pub fn across<T>(change: impl FnOnce() -> T) -> (T, Vec<String>) {
    use std::sync::atomic::{AtomicBool, Ordering};
    let mut known = KNOWN.lock().unwrap_or_else(|e| e.into_inner());
    let before = host_config();
    refresh(&mut known, &before, ReadVlans::Now);
    // The change can take seconds after it took a port off, so ports are put
    // back while it still runs.
    let done = AtomicBool::new(false);
    let ports: &mut BTreeMap<String, Port> = &mut known;
    let result = std::thread::scope(|threads| {
        threads.spawn(|| {
            while !done.load(Ordering::Relaxed) {
                std::thread::sleep(std::time::Duration::from_millis(150));
                refresh(ports, &format!("{before}\n{}", host_config()), ReadVlans::Never);
            }
        });
        let _finished = SetOnDrop(&done);
        change()
    });
    let lost = refresh(&mut known, &format!("{before}\n{}", host_config()), ReadVlans::Never);
    let owners = if lost.is_empty() { BTreeMap::new() } else { owners() };
    let mut guests: Vec<String> = lost
        .iter()
        .map(|iface| {
            let bridge = known.get(iface).map(|p| p.bridge.clone()).unwrap_or_default();
            format!("{} ({bridge})", owners.get(iface).unwrap_or(iface))
        })
        .collect();
    guests.dedup();
    (result, guests)
}

/// Also when the change panics; the thread would run on otherwise.
struct SetOnDrop<'a>(&'a std::sync::atomic::AtomicBool);

impl Drop for SetOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Names of the guests that the interfaces belong to.
fn owners() -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for vm in crate::kvm::list_vms().unwrap_or_default() {
        for nic in 0..=vm.config.extra_nics.len() {
            out.insert(format!("tap{}i{nic}", vm.config.id), format!("VM {} {}", vm.config.id, vm.config.name));
        }
    }
    let index: BTreeMap<String, String> = fs::read_dir("/sys/class/net")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| Some((fs::read_to_string(e.path().join("ifindex")).ok()?.trim().to_string(), e.file_name().into_string().ok()?)))
        .collect();
    for ct in crate::lxc::list_containers().unwrap_or_default().into_iter().filter(|c| c.state == "running") {
        let Some(pid) = crate::lxc::find_ct_pid(&ct.name) else { continue };
        let Ok(links) = Command::new("nsenter").args(["-t", &pid.to_string(), "-n", "ip", "-o", "link"]).output() else { continue };
        for host_index in peer_indexes(&String::from_utf8_lossy(&links.stdout)) {
            if let Some(iface) = index.get(&host_index) {
                out.insert(iface.clone(), format!("CT {}", ct.name));
            }
        }
    }
    out
}

/// `2: eth0@if17: <…>` is the other end of host interface 17.
fn peer_indexes(links: &str) -> Vec<String> {
    links
        .lines()
        .filter_map(|l| l.split_whitespace().nth(1)?.trim_end_matches(':').split_once("@if").map(|(_, i)| i.to_string()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vlans_of_a_port() {
        let list = parse_vlans(
            r#"[{"ifname":"tap1i0","vlans":[{"vlan":20,"flags":["PVID","Egress Untagged"]},{"vlan":30,"vlanEnd":40}]}]"#,
        );
        assert_eq!(
            list,
            [Vlan { ids: "20".into(), pvid: true, untagged: true }, Vlan { ids: "30-40".into(), pvid: false, untagged: false }]
        );
        let port = |vlans| Port { bridge: "b".into(), vlans, disable_ipv6: "0".into(), seen: 0 };
        assert!(has_own_vlan(&port(list)));
        assert!(!has_own_vlan(&port(parse_vlans(r#"[{"ifname":"x","vlans":[{"vlan":1,"flags":["PVID","Egress Untagged"]}]}]"#))));
        assert!(!has_own_vlan(&port(parse_vlans(""))));
    }

    #[test]
    fn container_ends_name_the_host_interface() {
        assert_eq!(peer_indexes("1: lo: <LOOPBACK>\n2: eth0@if17: <UP>\n3: eth1@if19: <UP>\n"), ["17", "19"]);
    }
}
