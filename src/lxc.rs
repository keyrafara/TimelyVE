use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::forget::GuestRef;
use crate::inside::Inside;
use crate::kvm::{sanitize_tag, DATA_ROOT};
use crate::pools::Place;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LxcTemplateView {
    pub id: String,
    #[serde(default)]
    pub package: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub section: String,
    pub dist: String,
    pub release: String,
    pub arch: String,
    #[serde(default)]
    pub headline: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub download_url: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub cached: bool,
    #[serde(default)]
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct LocalTemplateView {
    pub name: String,
    pub volid: String,
    pub format: String,
    pub size_bytes: u64,
    pub modified: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ContainerView {
    pub ctid: u32,
    pub name: String,
    pub state: String,
    pub ipv4: String,
    pub ipv6: String,
    pub autostart: bool,
    pub cores: u32,
    pub memory_max_mb: u64,
    pub swap_max_mb: u64,
    pub memory_used_bytes: u64,
    pub swap_used_bytes: u64,
    pub cpu_usage_usec: u64,
    pub disk_io_bytes: u64,
    pub net_bytes: u64,
    pub uptime_secs: u64,
    pub bridge: String,
    pub net_mode: String,
    pub arch: String,
    pub unprivileged: bool,
    pub nesting: bool,
    pub is_template: bool,
    pub mounts: Vec<String>,
    pub devices: Vec<String>,
    pub tags: Vec<String>,
    pub startup_order: u32,
    pub dns: String,
    pub rootfs_path: String,
    pub disk_gb: u64,
    pub disk_used_bytes: u64,
    pub disk_total_bytes: u64,
    pub vlan: Option<u16>,
    pub rate_mbps: u32,
    pub mac_addr: String,
    pub protection: bool,
    pub features_keyctl: bool,
    pub features_fuse: bool,
    pub features_mknod: bool,
    pub features_mount: String,
    pub console_mode: String,
    pub extra_nics: Vec<String>,
    pub gw4: String,
    pub gw6: String,
    pub searchdomain: String,
    pub cpu_limit: f64,
    pub cpu_units: u32,
    pub mp_volumes: Vec<String>,
    pub tty: u32,
    pub entrypoint: String,
    pub env_vars: Vec<String>,
    pub hostname: String,
    pub io_mbps: u64,
    pub config_ipv4: String,
    pub config_ipv6: String,
    pub hookscript: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateContainerRequest {
    /// The resource pool it gets into.
    #[serde(default)]
    pub pool: Option<String>,
    pub ctid: Option<u32>,
    pub name: String,
    pub dist: String,
    pub release: String,
    pub arch: Option<String>,
    pub storage: Option<String>,
    #[serde(default)]
    pub local_template: Option<String>,
    #[serde(default)]
    pub tpl_storage: Option<String>,
    pub disk_gb: Option<u64>,
    pub cores: Option<u32>,
    pub memory_mb: Option<u64>,
    pub swap_mb: Option<u64>,
    pub bridge: Option<String>,
    #[serde(default)]
    pub net_mode: Option<String>,
    pub ip_cidr: Option<String>,
    pub gateway: Option<String>,
    pub ipv6_cidr: Option<String>,
    pub ipv6_gateway: Option<String>,
    pub vlan: Option<u16>,
    pub mac_addr: Option<String>,
    pub rate_mbps: Option<u32>,
    pub dns: Option<String>,
    pub password: Option<String>,
    pub onboot: Option<bool>,
    pub unprivileged: Option<bool>,
    pub nesting: Option<bool>,
    pub tags: Option<Vec<String>>,
    pub startup_order: Option<u32>,
    #[serde(default)]
    pub ssh_key: Option<String>,
    #[serde(default)]
    pub searchdomain: Option<String>,
    #[serde(default)]
    pub cpu_limit: Option<f64>,
    #[serde(default)]
    pub cpu_units: Option<u32>,
}

#[derive(Debug, Deserialize)]
pub struct AddCtVolumeMp {
    pub storage: String,
    pub size_gb: u64,
    pub mp_path: String,
}

#[derive(Debug, Deserialize)]
pub struct AddCtNicReq {
    pub bridge: String,
    pub ip_cidr: Option<String>,
    pub gateway: Option<String>,
    #[serde(default)]
    pub ipv6_cidr: Option<String>,
    #[serde(default)]
    pub ipv6_gateway: Option<String>,
    #[serde(default)]
    pub rate_mbps: Option<u32>,
    pub vlan: Option<u16>,
    pub mac_addr: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateContainerRequest {
    pub ctid: Option<u32>,
    #[serde(default)]
    pub hostname: Option<String>,
    pub cores: Option<u32>,
    #[serde(default)]
    pub cpu_limit: Option<f64>,
    #[serde(default)]
    pub cpu_units: Option<u32>,
    pub memory_mb: Option<u64>,
    pub swap_mb: Option<u64>,
    pub bridge: Option<String>,
    #[serde(default)]
    pub net_mode: Option<String>,
    pub ip_cidr: Option<String>,
    pub gateway: Option<String>,
    pub ipv6_cidr: Option<String>,
    pub ipv6_gateway: Option<String>,
    pub vlan: Option<u16>,
    pub mac_addr: Option<String>,
    pub rate_mbps: Option<u32>,
    pub dns: Option<String>,
    #[serde(default)]
    pub searchdomain: Option<String>,
    pub onboot: Option<bool>,
    pub nesting: Option<bool>,
    pub add_mount: Option<String>,
    #[serde(default)]
    pub add_volume_mp: Option<AddCtVolumeMp>,
    pub add_device: Option<String>,
    pub extra_nic: Option<String>,
    #[serde(default)]
    pub add_nic: Option<AddCtNicReq>,
    pub remove_nic_idx: Option<usize>,
    pub features_keyctl: Option<bool>,
    pub features_fuse: Option<bool>,
    #[serde(default)]
    pub features_mknod: Option<bool>,
    #[serde(default)]
    pub features_mount: Option<String>,
    pub console_mode: Option<String>,
    pub protection: Option<bool>,
    pub io_mbps: Option<u64>,
    pub tags: Option<Vec<String>>,
    pub startup_order: Option<u32>,
    pub remove_mount_idx: Option<usize>,
    #[serde(default)]
    pub remove_device_idx: Option<usize>,
    #[serde(default)]
    pub tty: Option<u32>,
    #[serde(default)]
    pub entrypoint: Option<String>,
    #[serde(default)]
    pub env_vars: Option<Vec<String>>,
    #[serde(default)]
    pub hookscript: Option<String>,
}

impl UpdateContainerRequest {
    /// The privileges on the container that the change needs.
    pub fn privileges(&self) -> Vec<&'static str> {
        let Self {
            ctid, hostname, cores, cpu_limit, cpu_units, memory_mb, swap_mb, bridge, net_mode, ip_cidr, gateway,
            ipv6_cidr, ipv6_gateway, vlan, mac_addr, rate_mbps, dns, searchdomain, onboot, nesting, add_mount,
            add_volume_mp, add_device, extra_nic, add_nic, remove_nic_idx, features_keyctl, features_fuse,
            features_mknod, features_mount, console_mode, protection, io_mbps, tags, startup_order, remove_mount_idx,
            remove_device_idx, tty, entrypoint, env_vars, hookscript,
        } = self;
        let network = bridge.is_some() || net_mode.is_some() || ip_cidr.is_some() || gateway.is_some() || ipv6_cidr.is_some()
            || ipv6_gateway.is_some() || vlan.is_some() || mac_addr.is_some() || rate_mbps.is_some() || dns.is_some()
            || searchdomain.is_some() || extra_nic.is_some() || add_nic.is_some() || remove_nic_idx.is_some();
        let options = hostname.is_some() || onboot.is_some() || console_mode.is_some() || protection.is_some() || tags.is_some()
            || startup_order.is_some() || tty.is_some() || entrypoint.is_some() || env_vars.is_some();
        let all = ctid.is_some() || nesting.is_some() || add_mount.is_some() || add_device.is_some() || features_keyctl.is_some()
            || features_fuse.is_some() || features_mknod.is_some() || features_mount.is_some() || remove_device_idx.is_some()
            || hookscript.is_some();
        crate::kvm::needed(&[
            (all, "VM.Config.*"),
            (cores.is_some() || cpu_limit.is_some() || cpu_units.is_some(), "VM.Config.CPU"),
            (memory_mb.is_some() || swap_mb.is_some(), "VM.Config.Memory"),
            (add_volume_mp.is_some() || remove_mount_idx.is_some() || io_mbps.is_some(), "VM.Config.Disk"),
            (network, "VM.Config.Network"),
            (options, "VM.Config.Options"),
        ])
    }
}

pub fn validate_ip_cidr(raw: &str, v6: bool) -> Result<String, String> {
    let s = raw.trim();
    let Some((ip_part, mask_part)) = s.split_once('/') else {
        return Err(if v6 {
            format!("Invalid IPv6 CIDR '{s}' (expected e.g. fd00::100/64)")
        } else {
            format!("Invalid IPv4 CIDR '{s}' (expected e.g. 192.168.100.100/24)")
        });
    };
    let mask = mask_part.parse::<u8>().map_err(|_| {
        format!(
            "Invalid {} prefix mask in '{s}'",
            if v6 { "IPv6" } else { "IPv4" }
        )
    })?;
    if v6 {
        ip_part
            .parse::<Ipv6Addr>()
            .map_err(|_| format!("Invalid IPv6 CIDR '{s}' (expected e.g. fd00::100/64)"))?;
        if mask > 128 {
            return Err(format!("Invalid IPv6 prefix /{mask} (must be 0-128)"));
        }
    } else {
        ip_part
            .parse::<Ipv4Addr>()
            .map_err(|_| format!("Invalid IPv4 CIDR '{s}' (expected e.g. 192.168.100.100/24)"))?;
        if mask > 32 {
            return Err(format!("Invalid IPv4 prefix /{mask} (must be 0-32)"));
        }
    }
    Ok(s.to_string())
}

pub fn validate_ip_addr(raw: &str, v6: bool) -> Result<String, String> {
    let s = raw.trim();
    if v6 {
        s.parse::<Ipv6Addr>()
            .map_err(|_| format!("Invalid IPv6 gateway '{s}'"))?;
    } else {
        s.parse::<Ipv4Addr>()
            .map_err(|_| format!("Invalid IPv4 gateway '{s}' (expected e.g. 192.168.100.1)"))?;
    }
    Ok(s.to_string())
}

fn read_ct_view_extras(name: &str) -> (String, u64, String, String, String) {
    let mut hostname = name.to_string();
    let mut io_mbps = 0u64;
    let mut config_ipv4 = String::new();
    let mut config_ipv6 = String::new();
    let mut hookscript = String::new();
    if let Ok(cfg) = fs::read_to_string(format!("/var/lib/lxc/{name}/config")) {
        for line in cfg.lines() {
            let trimmed = line.trim();
            if let Some(hs) = trimmed.strip_prefix("# timely-hookscript:") {
                hookscript = hs.trim().to_string();
                continue;
            }
            let Some((k, v)) = trimmed.split_once('=') else { continue };
            let k = k.trim();
            let v = v.trim();
            match k {
                "lxc.uts.name" if !v.is_empty() => hostname = v.to_string(),
                "lxc.cgroup2.io.max" => {
                    if let Some(bps) = v
                        .split_whitespace()
                        .find_map(|tok| tok.strip_prefix("rbps="))
                        .and_then(|n| n.parse::<u64>().ok())
                    {
                        io_mbps = bps / 1_048_576;
                    }
                }
                "lxc.net.0.ipv4.address" => config_ipv4 = v.to_string(),
                "lxc.net.0.ipv6.address" => config_ipv6 = v.to_string(),
                _ => {}
            }
        }
    }
    (hostname, io_mbps, config_ipv4, config_ipv6, hookscript)
}


/// Fallback guest IPv4 when lxc-ls reports "-": match the CT MAC in
/// dnsmasq lease files (vmbr1/timelynat0 DHCP) or the ARP neighbor table.
fn detect_ct_ipv4_fallback(mac: &str) -> Option<String> {
    if mac.is_empty() {
        return None;
    }
    let mac = mac.to_ascii_lowercase();
    for lease_file in [
        "/run/timely-guest-dnsmasq.leases",
        "/run/timely-nat-dnsmasq.leases",
        "/var/lib/misc/dnsmasq.leases",
        "/var/lib/dhcp/dhcpd.leases",
    ] {
        if let Ok(raw) = fs::read_to_string(lease_file) {
            if let Some(ip) = parse_dnsmasq_lease(&raw, &mac) {
                return Some(ip);
            }
        }
    }
    let out = Command::new("ip").args(["neigh", "show"]).output().ok()?;
    parse_neigh_for_mac(&String::from_utf8_lossy(&out.stdout), &mac)
}

fn parse_dnsmasq_lease(raw: &str, mac: &str) -> Option<String> {
    // dnsmasq lease line: <expiry> <mac> <ip> <hostname> <client-id>
    raw.lines().rev().find_map(|line| {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 3 && cols[1].eq_ignore_ascii_case(mac) {
            cols[2].parse::<std::net::Ipv4Addr>().ok().map(|ip| ip.to_string())
        } else {
            None
        }
    })
}

fn parse_neigh_for_mac(raw: &str, mac: &str) -> Option<String> {
    // ip neigh line: <ip> dev <dev> lladdr <mac> <state>
    raw.lines().find_map(|line| {
        let cols: Vec<&str> = line.split_whitespace().collect();
        let ll = cols.iter().position(|c| *c == "lladdr")?;
        if cols.get(ll + 1).is_some_and(|m| m.eq_ignore_ascii_case(mac))
            && !line.contains("FAILED")
        {
            cols.first()
                .and_then(|ip| ip.parse::<std::net::Ipv4Addr>().ok())
                .map(|ip| ip.to_string())
        } else {
            None
        }
    })
}

fn build_container_view(
    name: String,
    state: String,
    ipv4: String,
    ipv6: String,
    autostart: bool,
    pid_opt: Option<u32>,
    fallback_idx: u32,
    used_ids: &mut HashSet<u32>,
) -> ContainerView {
    let (
        ctid_opt,
        cores,
        memory_max_mb,
        swap_max_mb,
        bridge,
        arch,
        unprivileged,
        nesting,
        is_template,
        mounts,
        devices,
        tags,
        startup_order,
        rootfs_path,
    ) = read_ct_config_meta(&name);
    let ctid = match ctid_opt {
        Some(id) => {
            used_ids.insert(id);
            id
        }
        None => {
            let mut cand = 100u32.max(100 + fallback_idx);
            while used_ids.contains(&cand) {
                cand = cand.saturating_add(1);
            }
            used_ids.insert(cand);
            cand
        }
    };
    let pid = pid_opt.or_else(|| find_ct_pid(&name));
    let (disk_gb, disk_used_bytes, disk_total_bytes) = read_ct_disk_usage_for(&rootfs_path, pid);
    let memory_used_bytes = read_ct_cgroup_u64(&name, "memory.current");
    let swap_used_bytes = read_ct_cgroup_u64(&name, "memory.swap.current");
    let cpu_usage_usec = read_ct_cpu_usec(&name);
    let disk_io_bytes = read_ct_io_bytes(&name);
    let uptime_secs = pid.map(proc_uptime_secs).unwrap_or(0);
    let net_bytes = pid.map(read_proc_net_bytes).unwrap_or(0);
    let dns = read_ct_dns(&name, &rootfs_path);
    let (vlan, rate_mbps, mac_addr) = read_ct_net_extras(&name);
    let ipv4 = if (ipv4 == "-" || ipv4.is_empty()) && state == "running" {
        detect_ct_ipv4_fallback(&mac_addr).unwrap_or(ipv4)
    } else {
        ipv4
    };
    let (protection, features_keyctl, features_fuse, console_mode, extra_nics) =
        read_ct_extended_meta(&name);
    let (features_mknod, features_mount) = read_ct_features_ext(&name);
    let (gw4, gw6, searchdomain, cpu_limit, cpu_units, mp_volumes) =
        read_ct_pve_meta(&name, &mounts);
    let (tty, entrypoint, env_vars) = read_ct_pve9_opts(&name);
    let (hostname, io_mbps, config_ipv4, config_ipv6, hookscript) = read_ct_view_extras(&name);
    let net_mode = read_ct_net_mode(&name);
    ContainerView {
        ctid,
        name,
        state,
        ipv4,
        ipv6,
        autostart,
        cores,
        memory_max_mb,
        swap_max_mb,
        memory_used_bytes,
        swap_used_bytes,
        cpu_usage_usec,
        disk_io_bytes,
        net_bytes,
        uptime_secs,
        bridge,
        net_mode,
        arch,
        unprivileged,
        nesting,
        is_template,
        mounts,
        devices,
        tags,
        startup_order,
        dns,
        rootfs_path,
        disk_gb,
        disk_used_bytes,
        disk_total_bytes,
        vlan,
        rate_mbps,
        mac_addr,
        protection,
        features_keyctl,
        features_fuse,
        features_mknod,
        features_mount,
        console_mode,
        extra_nics,
        gw4,
        gw6,
        searchdomain,
        cpu_limit,
        cpu_units,
        mp_volumes,
        tty,
        entrypoint,
        env_vars,
        hostname,
        io_mbps,
        config_ipv4,
        config_ipv6,
        hookscript,
    }
}

pub fn parse_ct_net_mode_from_str(cfg: &str) -> String {
    let mut explicit_comment: Option<String> = None;
    let mut link_val = String::new();
    for line in cfg.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("# timely-net-mode:") {
            if let Ok(m) = crate::network::normalize_net_mode(Some(rest)) {
                explicit_comment = Some(m);
            }
            continue;
        }
        if let Some((k, v)) = t.split_once('=') {
            let k = k.trim();
            let v = v.trim();
            if k == "lxc.net.0.type" && (v.eq_ignore_ascii_case("empty") || v.eq_ignore_ascii_case("none")) {
                return "none".into();
            }
            if k == "lxc.net.0.link" && !v.is_empty() {
                link_val = v.to_string();
            }
        }
    }
    if crate::network::is_nat_bridge(&link_val) {
        return "nat".into();
    }
    explicit_comment.unwrap_or_else(|| "bridge".into())
}

pub fn read_ct_net_mode(name: &str) -> String {
    let Ok(cfg) = fs::read_to_string(format!("/var/lib/lxc/{name}/config")) else {
        return "bridge".into();
    };
    parse_ct_net_mode_from_str(&cfg)
}

fn starts_with_host(config: &Path) -> Option<bool> {
    let raw = fs::read_to_string(config).ok()?;
    // The last one counts.
    Some(raw.lines().filter_map(|l| l.split_once('=')).filter(|(k, _)| k.trim() == "lxc.start.auto").last().is_some_and(|(_, v)| v.trim() == "1"))
}

pub fn list_containers() -> Result<Vec<ContainerView>, String> {
    let mut used_ids = crate::kvm::local_vm_ids();
    let mut list = match Command::new("lxc-ls")
        .args(["-f", "-F", "NAME,STATE,IPV4,IPV6,AUTOSTART,PID"])
        .output()
    {
        Ok(out) if out.status.success() => {
            parse_lxc_ls_with_used(&String::from_utf8_lossy(&out.stdout), &mut used_ids)
        }
        _ => Vec::new(),
    };
    // Of a running one, LXC tells what was set when it was started.
    for c in &mut list {
        if let Some(on) = starts_with_host(&Path::new("/var/lib/lxc").join(&c.name).join("config")) {
            c.autostart = on;
        }
    }
    // Scan /var/lib/lxc/*/config so a single malformed config never hides a CT from the sidebar
    if let Ok(entries) = fs::read_dir("/var/lib/lxc") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let cfg_path = entry.path().join("config");
            if !cfg_path.is_file() || list.iter().any(|c| c.name == name) {
                continue;
            }
            let autostart = starts_with_host(&cfg_path).unwrap_or(false);
            let idx = list.len() as u32;
            list.push(build_container_view(
                name,
                "stopped".into(),
                "-".into(),
                "-".into(),
                autostart,
                None,
                idx,
                &mut used_ids,
            ));
        }
    }
    list.sort_by_key(|c| c.ctid);
    Ok(list)
}

pub fn parse_lxc_ls(output: &str) -> Vec<ContainerView> {
    let mut used_ids = HashSet::new();
    parse_lxc_ls_with_used(output, &mut used_ids)
}

fn parse_lxc_ls_with_used(output: &str, used_ids: &mut HashSet<u32>) -> Vec<ContainerView> {
    let is_autostart = |s: &str| {
        s == "0" || s == "1" || s.eq_ignore_ascii_case("yes") || s.eq_ignore_ascii_case("no")
    };
    let mut list = Vec::new();
    for line in output.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4 {
            let name = cols[0].to_string();
            let state = cols[1].to_lowercase();
            let last = cols[cols.len() - 1];
            let (mid_end, autostart_col, pid_opt) = if cols.len() >= 5
                && (last == "-" || last.parse::<u32>().is_ok())
                && is_autostart(cols[cols.len() - 2])
            {
                (cols.len() - 2, cols[cols.len() - 2], last.parse::<u32>().ok())
            } else if is_autostart(last) {
                (cols.len() - 1, last, None)
            } else if cols.len() >= 6 {
                (4, cols[4], cols[5].parse::<u32>().ok())
            } else {
                (3, cols[3], None)
            };
            let mut v4 = Vec::new();
            let mut v6 = Vec::new();
            for &raw_tok in &cols[2..mid_end] {
                let tok = raw_tok.trim_end_matches(',');
                if tok.is_empty() || tok == "-" {
                    continue;
                }
                if tok.contains(':') {
                    v6.push(tok.to_string());
                } else {
                    v4.push(tok.to_string());
                }
            }
            let ipv4 = if v4.is_empty() { "-".into() } else { v4.join(", ") };
            let ipv6 = if v6.is_empty() { "-".into() } else { v6.join(", ") };
            let autostart = autostart_col == "1" || autostart_col.eq_ignore_ascii_case("yes");
            let idx = list.len() as u32;
            list.push(build_container_view(name, state, ipv4, ipv6, autostart, pid_opt, idx, used_ids));
        }
    }
    list.sort_by_key(|c| c.ctid);
    list
}

fn read_ct_net_extras(name: &str) -> (Option<u16>, u32, String) {
    let mut vlan = None;
    let mut rate = 0u32;
    let mut mac = String::new();
    if let Ok(cfg) = fs::read_to_string(format!("/var/lib/lxc/{name}/config")) {
        for line in cfg.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("# timely-vlan:") {
                if let Ok(v) = rest.trim().parse::<u16>() {
                    if (1..=4094).contains(&v) {
                        vlan = Some(v);
                    }
                }
            } else if let Some(rest) = t.strip_prefix("# timely-rate:") {
                rate = rest.trim().parse::<u32>().unwrap_or(0);
            } else if let Some((k, v)) = t.split_once('=') {
                if k.trim() == "lxc.net.0.hwaddr" {
                    mac = v.trim().to_string();
                }
            }
        }
    }
    (vlan, rate, mac)
}

pub fn parse_ct_extended_meta_from_str(cfg: &str) -> (bool, bool, bool, String, Vec<String>) {
    let mut protection = false;
    let mut keyctl = false;
    let mut fuse = false;
    let mut console_mode = "tty".to_string();
    let mut net_map: std::collections::BTreeMap<usize, (String, String, String, String, String, String, String, String, String)> =
        std::collections::BTreeMap::new();
    for line in cfg.lines() {
        let t = line.trim();
        if t == "# timely-protection: 1" {
            protection = true;
            continue;
        }
        if let Some(rest) = t.strip_prefix("# timely-console:") {
            let m = rest.trim();
            if matches!(m, "tty" | "shell") {
                console_mode = m.to_string();
            }
            continue;
        }
        for idx in 1..=7usize {
            let vpfx = format!("# timely-net{idx}-vlan:");
            let rpfx = format!("# timely-net{idx}-rate:");
            if let Some(rest) = t.strip_prefix(&vpfx) {
                let ent = net_map.entry(idx).or_insert_with(|| {
                    (format!("eth{idx}"), "vmbr0".into(), String::new(), String::new(), String::new(), String::new(), String::new(), String::new(), String::new())
                });
                ent.4 = rest.trim().to_string();
            } else if let Some(rest) = t.strip_prefix(&rpfx) {
                let ent = net_map.entry(idx).or_insert_with(|| {
                    (format!("eth{idx}"), "vmbr0".into(), String::new(), String::new(), String::new(), String::new(), String::new(), String::new(), String::new())
                });
                ent.8 = rest.trim().to_string();
            }
        }
        if let Some((k, v)) = t.split_once('=') {
            let k = k.trim();
            let v = v.trim();
            if k == "lxc.seccomp.profile" && (v.is_empty() || v == "/etc/timely/seccomp-keyctl.conf") {
                keyctl = true;
            } else if k == "lxc.mount.entry" && v.starts_with("/dev/fuse") {
                fuse = true;
            } else if let Some(rest) = k.strip_prefix("lxc.net.") {
                if let Some((idx_s, field)) = rest.split_once('.') {
                    if let Ok(idx) = idx_s.parse::<usize>() {
                        if (1..=7).contains(&idx) {
                            let ent = net_map.entry(idx).or_insert_with(|| {
                                (format!("eth{idx}"), "vmbr0".into(), String::new(), String::new(), String::new(), String::new(), String::new(), String::new(), String::new())
                            });
                            match field {
                                "name" if !v.is_empty() => ent.0 = v.to_string(),
                                "link" if !v.is_empty() => ent.1 = v.to_string(),
                                "ipv4.address" => ent.2 = v.to_string(),
                                "ipv4.gateway" => ent.3 = v.to_string(),
                                "hwaddr" => ent.5 = v.to_string(),
                                "ipv6.address" => ent.6 = v.to_string(),
                                "ipv6.gateway" => ent.7 = v.to_string(),
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
    }
    let extra_nics = net_map
        .into_iter()
        .map(|(idx, (iface, br, ip4, gw4, vlan, mac, ip6, gw6, rate))| {
            format!("net{idx}|{iface}|{br}|{ip4}|{gw4}|{vlan}|{mac}|{ip6}|{gw6}|{rate}")
        })
        .collect();
    (protection, keyctl, fuse, console_mode, extra_nics)
}

fn read_ct_pve9_opts(name: &str) -> (u32, String, Vec<String>) {
    let mut tty = 2u32;
    let mut entrypoint = "/sbin/init".to_string();
    let mut env_vars = Vec::new();
    if let Ok(cfg) = fs::read_to_string(format!("/var/lib/lxc/{name}/config")) {
        for line in cfg.lines() {
            if let Some((k, v)) = line.trim().split_once('=') {
                match k.trim() {
                    "lxc.tty.max" => tty = v.trim().parse::<u32>().unwrap_or(2),
                    "lxc.init.cmd" if !v.trim().is_empty() => entrypoint = v.trim().to_string(),
                    "lxc.environment" | "lxc.environment.runtime" if v.contains('=') => env_vars.push(v.trim().to_string()),
                    _ => {}
                }
            }
        }
    }
    (tty, entrypoint, env_vars)
}

pub fn read_ct_extended_meta(name: &str) -> (bool, bool, bool, String, Vec<String>) {
    let Ok(cfg) = fs::read_to_string(format!("/var/lib/lxc/{name}/config")) else {
        return (false, false, false, "tty".into(), Vec::new());
    };
    parse_ct_extended_meta_from_str(&cfg)
}

pub fn read_ct_features_ext(name: &str) -> (bool, String) {
    let mut mknod = false;
    let mut mount_fstypes = String::new();
    if let Ok(cfg) = fs::read_to_string(format!("/var/lib/lxc/{name}/config")) {
        for line in cfg.lines() {
            let t = line.trim();
            if t == "# timely-features-mknod: 1" {
                mknod = true;
            } else if let Some(rest) = t.strip_prefix("# timely-features-mount:") {
                mount_fstypes = rest.trim().to_string();
            }
        }
    }
    (mknod, mount_fstypes)
}

fn read_ct_pve_meta(name: &str, mounts: &[String]) -> (String, String, String, f64, u32, Vec<String>) {
    let mut gw4 = String::new();
    let mut gw6 = String::new();
    let mut searchdomain = String::new();
    let mut cpu_limit = 0.0f64;
    let mut cpu_units = 1024u32;
    if let Ok(cfg) = fs::read_to_string(format!("/var/lib/lxc/{name}/config")) {
        for line in cfg.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("# timely-searchdomain:") {
                searchdomain = rest.trim().to_string();
            } else if let Some(rest) = t.strip_prefix("# timely-cpulimit:") {
                cpu_limit = rest.trim().parse::<f64>().unwrap_or(0.0);
            } else if let Some(rest) = t.strip_prefix("# timely-cpuunits:") {
                cpu_units = rest.trim().parse::<u32>().unwrap_or(1024);
            } else if let Some((k, v)) = t.split_once('=') {
                match k.trim() {
                    "lxc.net.0.ipv4.gateway" => gw4 = v.trim().to_string(),
                    "lxc.net.0.ipv6.gateway" => gw6 = v.trim().to_string(),
                    _ => {}
                }
            }
        }
    }
    let mut mp_volumes = Vec::new();
    let mut mp_idx = 0usize;
    for m in mounts {
        let cols: Vec<&str> = m.split_whitespace().collect();
        if cols.len() >= 2 {
            let src = cols[0];
            let target = cols[1];
            if src.starts_with('/') && src.ends_with(".raw") && src.contains("-mp") {
                let gb = fs::metadata(src)
                    .map(|md| (md.len() / (1024 * 1024 * 1024)).max(1))
                    .unwrap_or(1);
                mp_volumes.push(format!("mp{mp_idx}|{src}|{target}|{gb}"));
                mp_idx += 1;
            }
        }
    }
    (gw4, gw6, searchdomain, cpu_limit, cpu_units, mp_volumes)
}

/// Earlier versions wrote `10-<name>-eth0.network` into the container. The
/// first matching file wins in systemd-networkd, so ours sorts before it.
fn has_static_networkd_file(disk: &Inside) -> bool {
    disk.list("etc/systemd/network").iter().any(|name| name == "05-timely-eth0.network" || name.starts_with("10-") && name.ends_with("-eth0.network"))
}

const INTERFACES: &str = "etc/network/interfaces";

pub fn apply_ct_static_net_to_rootfs(
    rootfs_dir: &Path,
    ip_cidr: Option<&str>,
    gw: Option<&str>,
    ip6_cidr: Option<&str>,
    gw6: Option<&str>,
    dns: Option<&str>,
) {
    let Some(disk) = Inside::open(rootfs_dir) else { return };
    let has_v4 = ip_cidr.map(|s| s.contains('/')).unwrap_or(false);
    let has_v6 = ip6_cidr.map(|s| s.contains('/')).unwrap_or(false);
    if !has_v4 && !has_v6 {
        if has_static_networkd_file(&disk) {
            disk.write("etc/systemd/network/05-timely-eth0.network", "[Match]\nName=eth0\n\n[Network]\nDHCP=yes\n", None, None);
        }
        if disk.read("etc/netplan/10-lxc.yaml").is_some_and(|raw| raw.contains("dhcp4: false")) {
            disk.write("etc/netplan/10-lxc.yaml", "network:\n  version: 2\n  ethernets:\n    eth0:\n      dhcp4: true\n", Some(0o600), None);
        }
        if let Some(raw) = disk.read(INTERFACES).filter(|raw| raw.contains("iface eth0 inet manual")) {
            disk.write(INTERFACES, &raw.replace("iface eth0 inet manual", "iface eth0 inet dhcp"), None, None);
        }
        return;
    }
    // 1. systemd-networkd (Debian/Ubuntu/Rocky/Arch templates): disable template DHCP=yes and write static eth0.network
    if disk.is_dir("etc/systemd/network") {
        let mut net = String::from("[Match]\nName=eth0\n\n[Network]\nDHCP=no\n");
        if let Some(v4) = ip_cidr.filter(|s| s.contains('/')) {
            net.push_str(&format!("Address={v4}\n"));
        }
        if let Some(g4) = gw.filter(|s| !s.is_empty()) {
            net.push_str(&format!("Gateway={g4}\n"));
        }
        if let Some(v6) = ip6_cidr.filter(|s| s.contains('/')) {
            net.push_str(&format!("Address={v6}\n"));
        }
        if let Some(g6) = gw6.filter(|s| !s.is_empty()) {
            net.push_str(&format!("Gateway={g6}\n"));
        }
        if let Some(d) = dns.filter(|s| !s.is_empty()) {
            for s in d.split(|c: char| c == ',' || c.is_whitespace()).filter(|x| !x.is_empty()) {
                net.push_str(&format!("DNS={s}\n"));
            }
        }
        disk.remove("etc/systemd/network", "eth0.network");
        disk.write("etc/systemd/network/05-timely-eth0.network", &net, None, None);
    }
    // 2. ifupdown (/etc/network/interfaces on Debian/Alpine): prevent dhclient from clobbering static IP
    if let Some(raw) = disk.read(INTERFACES).filter(|raw| raw.contains("iface eth0 inet dhcp")) {
        disk.write(INTERFACES, &raw.replace("iface eth0 inet dhcp", "iface eth0 inet manual"), None, None);
    }
    // 3. Netplan (/etc/netplan on Ubuntu Noble/Jammy LXC templates): override template dhcp4 yaml
    if disk.is_dir("etc/netplan") {
        for name in disk.list("etc/netplan").iter().filter(|n| n.ends_with(".yaml")) {
            disk.remove("etc/netplan", name);
        }
        let mut yaml = String::from(
            "network:\n  version: 2\n  ethernets:\n    eth0:\n      dhcp4: false\n      dhcp6: false\n      addresses:\n",
        );
        if let Some(v4) = ip_cidr.filter(|s| s.contains('/')) {
            yaml.push_str(&format!("        - {v4}\n"));
        }
        if let Some(v6) = ip6_cidr.filter(|s| s.contains('/')) {
            yaml.push_str(&format!("        - {v6}\n"));
        }
        let has_gw4 = gw.map(|s| !s.is_empty()).unwrap_or(false);
        let has_gw6 = gw6.map(|s| !s.is_empty()).unwrap_or(false);
        if has_gw4 || has_gw6 {
            yaml.push_str("      routes:\n");
            if let Some(g4) = gw.filter(|s| !s.is_empty()) {
                yaml.push_str(&format!("        - to: default\n          via: {g4}\n"));
            }
            if let Some(g6) = gw6.filter(|s| !s.is_empty()) {
                yaml.push_str(&format!("        - to: \"::/0\"\n          via: {g6}\n"));
            }
        }
        if let Some(d) = dns.filter(|s| !s.is_empty()) {
            let servers: Vec<&str> = d
                .split(|c: char| c == ',' || c.is_whitespace())
                .filter(|x| !x.is_empty())
                .collect();
            if !servers.is_empty() {
                yaml.push_str(&format!(
                    "      nameservers:\n        addresses: [{}]\n",
                    servers.join(", ")
                ));
            }
        }
        disk.write("etc/netplan/10-lxc.yaml", &yaml, Some(0o600), None);
    }
}

fn read_ct_config_meta(name: &str) -> (Option<u32>, u32, u64, u64, String, String, bool, bool, bool, Vec<String>, Vec<String>, Vec<String>, u32, String) {
    let mut ctid = name.parse::<u32>().ok();
    let mut cores = 1u32;
    let mut mem = 512u64;
    let mut swap = 0u64;
    let mut bridge = "vmbr0".to_string();
    let mut arch = "amd64".to_string();
    let mut unpriv = false;
    let mut nesting = false;
    let mut is_template = false;
    let mut mounts = Vec::new();
    let mut devices = Vec::new();
    let mut tags = Vec::new();
    let mut startup_order = 0u32;
    let mut rootfs = format!("/var/lib/lxc/{name}/rootfs");
    if let Ok(cfg) = fs::read_to_string(format!("/var/lib/lxc/{name}/config")) {
        for line in cfg.lines() {
            let line = line.trim();
            if line == "# timely-template" {
                is_template = true;
                continue;
            }
            if let Some(rest) = line.strip_prefix("# timely-ctid:") {
                if let Ok(id) = rest.trim().parse::<u32>() {
                    ctid = Some(id);
                }
                continue;
            }
            if let Some(rest) = line.strip_prefix("# timely-tags:") {
                tags = rest.split(',').map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect();
                continue;
            }
            if let Some(rest) = line.strip_prefix("# timely-order:") {
                startup_order = rest.trim().parse::<u32>().unwrap_or(0);
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let k = k.trim();
                let v = v.trim();
                match k {
                    "lxc.cgroup2.memory.max" => {
                        if let Ok(n) = v.trim_end_matches('M').parse::<u64>() {
                            mem = n;
                        }
                    }
                    "lxc.cgroup2.memory.swap.max" => {
                        if let Ok(n) = v.trim_end_matches('M').parse::<u64>() {
                            swap = n;
                        }
                    }
                    "lxc.cgroup2.cpu.max" => {
                        if let Some(first) = v.split_whitespace().next() {
                            if let Ok(quota) = first.parse::<u32>() {
                                cores = (quota / 100_000).max(1);
                            }
                        }
                    }
                    "lxc.net.0.link" if !v.is_empty() => bridge = v.to_string(),
                    "lxc.arch" if !v.is_empty() => arch = v.to_string(),
                    "lxc.idmap" => unpriv = true,
                    "lxc.apparmor.allow_nesting" if v == "1" => nesting = true,
                    "lxc.include" if v.contains("nesting.conf") => nesting = true,
                    "lxc.mount.entry" => {
                        if v.starts_with("/dev/") && !v.starts_with("/dev/fuse") {
                            devices.push(v.to_string());
                        } else if !v.starts_with("/dev/fuse") {
                            mounts.push(v.to_string());
                        }
                    }
                    "lxc.rootfs.path" if !v.is_empty() => {
                        rootfs = v
                            .strip_prefix("dir:")
                            .or_else(|| v.strip_prefix("loop:"))
                            .unwrap_or(v)
                            .to_string();
                    }
                    _ => {}
                }
            }
        }
    }
    (ctid, cores, mem, swap, bridge, arch, unpriv, nesting, is_template, mounts, devices, tags, startup_order, rootfs)
}

fn cached_dir_usage_bytes(path: &str) -> Option<u64> {
    static CACHE: OnceLock<Mutex<HashMap<String, (Instant, u64)>>> = OnceLock::new();
    let map = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = map.lock() {
        if let Some((ts, bytes)) = guard.get(path) {
            if ts.elapsed() < Duration::from_secs(60) {
                return Some(*bytes);
            }
        }
    }
    let out = Command::new("du").args(["-skx", path]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let kb = String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .next()?
        .parse::<u64>()
        .ok()?;
    let bytes = kb.saturating_mul(1024);
    if let Ok(mut guard) = map.lock() {
        guard.insert(path.to_string(), (Instant::now(), bytes));
    }
    Some(bytes)
}

fn cached_proc_root_used_bytes(pid: u32) -> Option<u64> {
    static CACHE: OnceLock<Mutex<HashMap<u32, (Instant, u64)>>> = OnceLock::new();
    let map = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = map.lock() {
        if let Some((ts, used)) = guard.get(&pid) {
            if ts.elapsed() < Duration::from_secs(15) {
                return Some(*used);
            }
        }
    }
    let root_p = format!("/proc/{pid}/root");
    let out = Command::new("df")
        .args(["-B1", "--output=used", &root_p])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let used = String::from_utf8_lossy(&out.stdout)
        .lines()
        .nth(1)?
        .trim()
        .parse::<u64>()
        .ok()?;
    if let Ok(mut guard) = map.lock() {
        guard.insert(pid, (Instant::now(), used));
    }
    Some(used)
}

fn read_ct_disk_usage_for(rootfs_path: &str, pid: Option<u32>) -> (u64, u64, u64) {
    if rootfs_path.ends_with(".raw") {
        if let Ok(meta) = fs::metadata(rootfs_path) {
            let total_bytes = meta.len();
            let total_gb = (total_bytes / (1024 * 1024 * 1024)).max(1);
            if let Some(p) = pid {
                if let Some(live_used) = cached_proc_root_used_bytes(p) {
                    return (total_gb, live_used.min(total_bytes), total_bytes);
                }
            }
            #[cfg(unix)]
            let used = {
                use std::os::unix::fs::MetadataExt;
                meta.blocks().saturating_mul(512)
            };
            #[cfg(not(unix))]
            let used = total_bytes;
            return (total_gb, used, total_bytes);
        }
    }
    read_ct_disk_usage(rootfs_path)
}

fn read_ct_disk_usage(rootfs_path: &str) -> (u64, u64, u64) {
    if rootfs_path.ends_with(".raw") {
        if let Ok(meta) = fs::metadata(rootfs_path) {
            let total_bytes = meta.len();
            let total_gb = (total_bytes / (1024 * 1024 * 1024)).max(1);
            #[cfg(unix)]
            let used = {
                use std::os::unix::fs::MetadataExt;
                meta.blocks().saturating_mul(512)
            };
            #[cfg(not(unix))]
            let used = total_bytes;
            return (total_gb, used, total_bytes);
        }
    } else if Path::new(rootfs_path).exists() {
        let mut total = 0u64;
        let mut fallback_used = 0u64;
        if let Ok(out) = Command::new("df")
            .args(["-B1", "--output=used,size", rootfs_path])
            .output()
        {
            if out.status.success() {
                if let Some(line) = String::from_utf8_lossy(&out.stdout).lines().nth(1) {
                    let cols: Vec<&str> = line.split_whitespace().collect();
                    if cols.len() >= 2 {
                        fallback_used = cols[0].parse::<u64>().unwrap_or(0);
                        total = cols[1].parse::<u64>().unwrap_or(0);
                    }
                }
            }
        }
        let used = cached_dir_usage_bytes(rootfs_path).unwrap_or(fallback_used);
        let total_gb = total / (1024 * 1024 * 1024);
        return (total_gb, used, total);
    }
    (0, 0, 0)
}

fn read_ct_cgroup_u64(name: &str, file: &str) -> u64 {
    for p in [
        format!("/sys/fs/cgroup/lxc.payload.{name}/{file}"),
        format!("/sys/fs/cgroup/lxc/{name}/{file}"),
    ] {
        if let Ok(raw) = fs::read_to_string(p) {
            if let Ok(b) = raw.trim().parse::<u64>() {
                return b;
            }
        }
    }
    0
}

fn read_ct_cpu_usec(name: &str) -> u64 {
    for p in [
        format!("/sys/fs/cgroup/lxc.payload.{name}/cpu.stat"),
        format!("/sys/fs/cgroup/lxc/{name}/cpu.stat"),
    ] {
        if let Ok(raw) = fs::read_to_string(p) {
            for line in raw.lines() {
                if let Some(rest) = line.strip_prefix("usage_usec ") {
                    if let Ok(v) = rest.trim().parse::<u64>() {
                        return v;
                    }
                }
            }
        }
    }
    0
}

fn read_ct_io_bytes(name: &str) -> u64 {
    for p in [
        format!("/sys/fs/cgroup/lxc.payload.{name}/io.stat"),
        format!("/sys/fs/cgroup/lxc/{name}/io.stat"),
    ] {
        if let Ok(raw) = fs::read_to_string(p) {
            let mut total = 0u64;
            for tok in raw.split_whitespace() {
                if let Some(v) = tok.strip_prefix("rbytes=").or_else(|| tok.strip_prefix("wbytes=")) {
                    total = total.saturating_add(v.parse::<u64>().unwrap_or(0));
                }
            }
            return total;
        }
    }
    0
}

pub(crate) fn find_ct_pid(name: &str) -> Option<u32> {
    for p in [
        format!("/sys/fs/cgroup/lxc.payload.{name}/init.scope/cgroup.procs"),
        format!("/sys/fs/cgroup/lxc.payload.{name}/cgroup.procs"),
        format!("/sys/fs/cgroup/lxc/{name}/init.scope/cgroup.procs"),
        format!("/sys/fs/cgroup/lxc/{name}/cgroup.procs"),
    ] {
        if let Ok(raw) = fs::read_to_string(p) {
            if let Some(pid) = raw.lines().next().and_then(|l| l.trim().parse::<u32>().ok()) {
                return Some(pid);
            }
        }
    }
    None
}

pub fn proc_uptime_secs(pid: u32) -> u64 {
    let sys_up = fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next().and_then(|v| v.parse::<f64>().ok()))
        .unwrap_or(0.0);
    // Field 19 after ')' in /proc/<pid>/stat is starttime in 100Hz clock ticks since boot
    let start_ticks = fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|s| s.rsplit_once(')').map(|(_, r)| r.to_string()))
        .and_then(|r| {
            r.split_whitespace()
                .nth(19)
                .and_then(|v| v.parse::<u64>().ok())
        });
    if let Some(ticks) = start_ticks {
        let proc_start_secs = (ticks as f64) / 100.0;
        return (sys_up - proc_start_secs).max(0.0) as u64;
    }
    0
}

fn read_proc_net_bytes(pid: u32) -> u64 {
    let Ok(raw) = fs::read_to_string(format!("/proc/{pid}/net/dev")) else {
        return 0;
    };
    let mut total = 0u64;
    for line in raw.lines().skip(2) {
        if let Some((iface, rest)) = line.split_once(':') {
            if iface.trim() == "lo" {
                continue;
            }
            let cols: Vec<&str> = rest.split_whitespace().collect();
            if cols.len() >= 9 {
                let rx = cols[0].parse::<u64>().unwrap_or(0);
                let tx = cols[8].parse::<u64>().unwrap_or(0);
                total = total.saturating_add(rx).saturating_add(tx);
            }
        }
    }
    total
}

fn read_ct_dns(name: &str, rootfs_path: &str) -> String {
    if let Some(found) = Inside::open(Path::new(rootfs_path))
        .and_then(|disk| disk.read("etc/resolv.conf"))
        .map(|s| {
            s.lines()
                .filter_map(|l| l.trim().strip_prefix("nameserver "))
                .map(str::trim)
                .collect::<Vec<_>>()
                .join(", ")
        })
        .filter(|s| !s.is_empty())
    {
        return found;
    }
    if let Some(cfg_dns) = fs::read_to_string(format!("/var/lib/lxc/{name}/config"))
        .ok()
        .and_then(|c| {
            c.lines()
                .find_map(|l| l.trim().strip_prefix("# timely-dns:").map(|v| v.trim().to_string()))
        })
        .filter(|s| !s.is_empty())
    {
        return cfg_dns;
    }
    "use host settings".into()
}


/// Puts SSH into a new container at its first start, with a login for root. It
/// tries until that works, and never runs again then.
/// UsePAM no because pam_unix/unix_chkpwd password checks fail inside these
/// LXC guests (setgid helper blocked); sshd then verifies shadow directly.
/// Root password itself is set separately, as a hash in the shadow file;
/// nothing plaintext is stored here.
pub fn install_first_boot_ssh(rootfs: &Path) {
    let script = include_str!("first_ssh.sh");
    // Not `oneshot`: older systemd does not start such a one again, and the
    // system is up without waiting for a slow network.
    let unit = "[Unit]\nDescription=TimelyVE first-boot SSH setup\nAfter=network.target\nConditionPathExists=!/etc/timely-ssh-ready\nStartLimitInterval=0\n\n[Service]\nType=simple\nExecStart=/usr/local/sbin/timely-ssh-setup\nRestart=on-failure\nRestartSec=15\n\n[Install]\nWantedBy=multi-user.target\n";
    let Some(disk) = Inside::open(rootfs) else { return };
    let program = "usr/local/sbin/timely-ssh-setup";
    if !disk.make_dirs("usr/local/sbin", None) || !disk.write(program, script, Some(0o755), None) {
        return;
    }
    match first_init(&disk) {
        // In the background, because it starts SSH as a service while this one is
        // being started.
        Init::OpenRc => {
            let service = "#!/sbin/openrc-run\n\ndescription=\"TimelyVE first-boot SSH setup\"\n\ndepend() {\n\tneed net\n}\n\nstart() {\n\t[ -e /etc/timely-ssh-ready ] && return 0\n\tebegin \"Setting up SSH in the background\"\n\tstart-stop-daemon --start --background --make-pidfile --pidfile /run/timely-ssh-setup.pid --exec /usr/local/sbin/timely-ssh-setup\n\teend $?\n}\n";
            if disk.make_dirs("etc/init.d", None) {
                disk.write("etc/init.d/timely-ssh-setup", service, Some(0o755), None);
                disk.link("etc/runlevels/default", "timely-ssh-setup", "/etc/init.d/timely-ssh-setup");
            }
        }
        // Devuan. Not one more link in /etc/rc2.d: what starts at once there is in a
        // list that only its own programs write.
        Init::SysV => {
            let tab = disk.read("etc/inittab").unwrap_or_default();
            let line = "tssh:2345:once:/usr/local/sbin/timely-ssh-setup > /var/log/timely-ssh-setup.log 2>&1 < /dev/null";
            disk.write("etc/inittab", &format!("{}\n{line}\n", tab.trim_end()), None, None);
        }
        // Void. It is started again until its link is gone.
        Init::Runit => {
            if disk.make_dirs("etc/sv/timely-ssh-setup", None) {
                disk.write("etc/sv/timely-ssh-setup/run", "#!/bin/sh\n[ -e /etc/timely-ssh-ready ] && exec sleep infinity\nexec /usr/local/sbin/timely-ssh-setup > /var/log/timely-ssh-setup.log 2>&1\n", Some(0o755), None);
                disk.link("etc/runit/runsvdir/default", "timely-ssh-setup", "/etc/sv/timely-ssh-setup");
            }
        }
        Init::Systemd => {
            let (units, wants) = ("etc/systemd/system", "etc/systemd/system/multi-user.target.wants");
            if !disk.make_dirs(wants, None) {
                return;
            }
            disk.write(&format!("{units}/timely-ssh-setup.service"), unit, None, None);
            disk.link(wants, "timely-ssh-setup.service", "../timely-ssh-setup.service");
            // Red Hat and its relatives switch off at the first start what no such
            // file names.
            if disk.make_dirs("etc/systemd/system-preset", None) {
                disk.write("etc/systemd/system-preset/00-timelyve.preset", "enable timely-ssh-setup.service\n", None, None);
            }
        }
    }
}

/// What starts the services of a system.
#[derive(Debug, PartialEq)]
enum Init {
    Systemd,
    OpenRc,
    SysV,
    Runit,
}

fn first_init(disk: &Inside) -> Init {
    // The program itself: packages bring units along also where there is no systemd,
    // and SSH of Debian brings a folder of runit.
    if ["usr/lib/systemd", "lib/systemd"].iter().any(|d| disk.list(d).iter().any(|f| f == "systemd")) {
        Init::Systemd
    } else if disk.is_dir("etc/runlevels/default") {
        Init::OpenRc
    } else if disk.is_dir("etc/runit/runsvdir/default") {
        Init::Runit
    } else if disk.is_dir("etc/rc2.d") && disk.read("etc/inittab").is_some() {
        Init::SysV
    } else {
        Init::Systemd
    }
}

/// One after the other fetches the same image: two at the same moment break the
/// copy of it that stays on the host, for every container after them. A copy that
/// was broken like that before is thrown away.
fn image_turn(dist: &str, release: &str, arch: &str) -> Option<fs::File> {
    let _ = fs::create_dir_all("/run/timely");
    let turn = fs::OpenOptions::new().create(true).append(true).open(format!("/run/timely/image-{dist}-{release}-{arch}.lock")).ok();
    if turn.as_ref().is_none_or(|f| f.lock().is_err()) {
        eprintln!("The image of {dist} {release} cannot be kept for one at a time");
    }
    drop_broken_image(&Path::new("/var/cache/lxc/download").join(dist).join(release).join(arch));
    turn
}

fn drop_broken_image(kept: &Path) {
    let copy = kept.join("default");
    if copy.symlink_metadata().is_ok_and(|m| !m.is_dir()) {
        match fs::remove_file(&copy) {
            Ok(()) => println!("{} was broken and is fetched again", copy.display()),
            Err(e) => eprintln!("{}: {e}", copy.display()),
        }
    }
}

pub fn create_container(req: CreateContainerRequest) -> Result<(), String> {
    create_container_staged(req, &Place::default(), &|_| {})
}

/// Create with honest stage reporting for the wizard progress UI:
/// "creating" while the template rootfs is downloaded/extracted,
/// "provisioning" while network/password/SSH/identity/config are applied.
pub fn create_container_staged(mut req: CreateContainerRequest, place: &Place, stage: &dyn Fn(&str)) -> Result<(), String> {
    ensure_guest_dmi();
    stage("creating");
    let name = sanitize_tag(&req.name)?;
    let ct_dir = format!("/var/lib/lxc/{name}");
    if Path::new(&ct_dir).exists() {
        return Err(format!("Container '{name}' already exists"));
    }
    place.check_new_ct(&mut req)?;
    place.check_ct_has_limits(req.cores.is_some() || req.cpu_limit.is_some_and(|l| l > 0.0), req.memory_mb.is_some())?;
    if let Some(storage) = req.storage.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        crate::known::storage(storage)?;
    }
    crate::storage_pools::require_mounted(req.storage.as_deref())?;
    let bridged = crate::network::normalize_net_mode(req.net_mode.as_deref())? == "bridge";
    if let Some(bridge) = req.bridge.as_deref().map(str::trim).filter(|b| bridged && !b.is_empty()) {
        crate::known::bridge(bridge)?;
    }
    if let Some(mac) = req.mac_addr.as_deref().map(str::trim).filter(|m| !m.is_empty()) {
        if !crate::kvm::valid_mac(mac) {
            return Err(format!("'{mac}' is not a MAC address for a guest"));
        }
        crate::new_guest::require_free_mac(mac, None)?;
    }
    let new = crate::new_guest::claim_ct(&name, req.ctid)?;
    let assigned_id = new.id;
    if place.limits_memory() {
        // Left out, it could use all swap of the host.
        req.swap_mb.get_or_insert(0);
    }
    let limits = [
        req.swap_mb.map(|m| format!("lxc.cgroup2.memory.swap.max = {m}M")),
        req.memory_mb.map(|m| format!("lxc.cgroup2.memory.max = {}M", m.max(128))),
        req.cores.map(|c| format!("lxc.cgroup2.cpu.max = {}00000", c.clamp(1, 64))),
        req.cpu_limit.filter(|l| *l > 0.0).map(|l| format!("lxc.cgroup2.cpu.max = {}00000", l.clamp(1.0, 64.0).ceil())),
    ];
    let needs = crate::quota::of_ct_config(&limits.into_iter().flatten().collect::<Vec<_>>().join("\n"));
    let joined = place.join(GuestRef::Ct(name.clone(), Some(assigned_id)), needs.plus(crate::quota::Amount::disk(req.disk_gb.unwrap_or(8).clamp(1, 4096))))?;

    // Before a long download, not after it.
    let on_zfs = req.storage.as_deref().is_some_and(|sid| crate::storage_pools::list_pools().iter().any(|p| p.id == sid && p.kind == "zfs"));
    if !on_zfs {
        crate::ct_image::check_host()?;
        let image = crate::storage_pools::pool_root(req.storage.as_deref()).join("images").join(format!("ct-{name}.raw"));
        if image.exists() {
            return Err(format!("There is already a disk image {}. Move or remove it, or choose another name", image.display()));
        }
    }

    // Validate target storage pool compatibility before downloading/extracting template
    let target_pool = req
        .storage
        .as_deref()
        .and_then(|sid| crate::storage_pools::list_pools().into_iter().find(|p| p.id == sid));
    if let Some(ref pool_rec) = target_pool {
        if matches!(pool_rec.kind.as_str(), "lvmthin" | "rbd") {
            return Err(format!(
                "Storage pool '{}' (kind '{}') is block-only and does not support LXC containers yet; choose a dir, zfs, nfs, or cifs pool",
                pool_rec.id, pool_rec.kind
            ));
        }
    }

    // Validate static IP/gateway format before provisioning (Proxmox JSONSchema parity)
    if let Some(ip) = req.ip_cidr.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        validate_ip_cidr(ip, false)?;
    }
    if let Some(gw) = req.gateway.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        validate_ip_addr(gw, false)?;
    }
    if let Some(ip6) = req.ipv6_cidr.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        validate_ip_cidr(ip6, true)?;
    }
    if let Some(gw6) = req.ipv6_gateway.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        validate_ip_addr(gw6, true)?;
    }

    let orig_rootfs = format!("{ct_dir}/rootfs");
    if let Some(tpl_file) = req.local_template.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let clean_tpl = crate::storage::sanitize_filename(tpl_file)?;
        let tpl_path = templates_cache_dir_for(req.tpl_storage.as_deref()).join(&clean_tpl);
        if !tpl_path.is_file() {
            return Err(format!("Local CT template '{}' not found", tpl_path.display()));
        }
        fs::create_dir_all(&orig_rootfs).map_err(|e| format!("mkdir rootfs failed: {e}"))?;
        let tpl_str = tpl_path.to_string_lossy().to_string();
        let mut out = Command::new("tar")
            .args(["--numeric-owner", "--acls", "--xattrs", "--xattrs-include=*", "-xpaf", &tpl_str, "-C", &orig_rootfs])
            .output()
            .map_err(|e| format!("tar template extract failed: {e}"))?;
        if !out.status.success() {
            out = Command::new("tar")
                .args(["--numeric-owner", "-xaf", &tpl_str, "-C", &orig_rootfs])
                .output()
                .map_err(|e| format!("tar template extract failed: {e}"))?;
        }
        if !out.status.success() {
            let _ = fs::remove_dir_all(&ct_dir);
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        if let Some(disk) = Inside::open(Path::new(&orig_rootfs)) {
            disk.remove_dir("etc", "vzdump");
        }
        let arch = sanitize_tag(req.arch.as_deref().unwrap_or("amd64")).unwrap_or_else(|_| "amd64".into());
        let lxc_arch = if arch == "arm64" || arch == "aarch64" { "arm64" } else { "linux64" };
        let base_cfg = format!(
            "lxc.include = /usr/share/lxc/config/common.conf\nlxc.arch = {lxc_arch}\nlxc.uts.name = {name}\nlxc.rootfs.path = dir:{orig_rootfs}\n"
        );
        crate::state::save_text(format!("{ct_dir}/config"), &base_cfg)?;
    } else {
        let dist = sanitize_tag(&req.dist)?;
        let release = req.release.trim().to_string();
        if release.is_empty()
            || release.contains("..")
            || !release
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
        {
            return Err("Invalid release name".into());
        }
        let arch = sanitize_tag(req.arch.as_deref().unwrap_or("amd64"))?;

        let _turn = image_turn(&dist, &release, &arch);
        let out = Command::new("lxc-create")
            .args([
                "-n",
                &name,
                "-t",
                "download",
                "--",
                "-d",
                &dist,
                "-r",
                &release,
                "-a",
                &arch,
            ])
            .output()
            .map_err(|e| format!("lxc-create failed: {e}"))?;

        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let msg = if stderr.is_empty() { stdout } else { stderr };
            return Err(msg);
        }
    }

    // Proxmox-style hard-quota sparse ext4 .raw loop image (enforces disk_gb on any pool: local, RAID/NAS, NFS)
    let disk_gb = req.disk_gb.unwrap_or(8).clamp(1, 4096);
    let images_dir = crate::storage_pools::pool_root(req.storage.as_deref()).join("images");
    let _ = fs::create_dir_all(&images_dir);
    let raw_img = images_dir.join(format!("ct-{name}.raw"));
    let raw_str = raw_img.to_string_lossy().to_string();

    stage("provisioning");
    // Apply DNS, static network config (disabling template DHCP), & root password before packing into loop image
    let given = req.dns.as_deref().map(str::trim).filter(|s| !s.is_empty() && !s.contains('\n'));
    let gateway = req.bridge.as_deref().map(str::trim).filter(|_| bridged).and_then(crate::private_net::gateway_of);
    let fixed = [&req.ip_cidr, &req.ipv6_cidr].into_iter().flatten().any(|a| a.contains('/'));
    let dns = match &gateway {
        // The resolvers of the host may be out of reach there.
        Some(g) if given.is_some() || fixed => Some(crate::private_net::reachable(g, given.unwrap_or(""))),
        _ => given.map(String::from),
    };
    let effective_dns = dns
        .clone()
        .or_else(|| {
            fs::read_to_string("/etc/resolv.conf").ok().and_then(|raw| {
                let ns: Vec<&str> = raw
                    .lines()
                    .filter_map(|l| l.trim().strip_prefix("nameserver "))
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && !s.starts_with("127."))
                    .collect();
                if ns.is_empty() {
                    None
                } else {
                    Some(ns.join(", "))
                }
            })
        });
    if let Some(dns) = &dns {
        let content: String = dns
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|x| !x.is_empty())
            .map(|x| format!("nameserver {x}\n"))
            .collect();
        if !content.is_empty() {
            let mark = gateway.as_ref().map(|_| format!("{}\n", crate::private_net::RESOLV_MARK)).unwrap_or_default();
            let content = mark + &content;
            if let Some(disk) = Inside::open(Path::new(&orig_rootfs)) {
                disk.write("etc/resolv.conf", &content, None, None);
            }
        }
    }
    apply_ct_static_net_to_rootfs(
        Path::new(&orig_rootfs),
        req.ip_cidr.as_deref().map(str::trim),
        req.gateway.as_deref().map(str::trim),
        req.ipv6_cidr.as_deref().map(str::trim),
        req.ipv6_gateway.as_deref().map(str::trim),
        effective_dns.as_deref(),
    );
    if let Some(pw) = req.password.as_deref().filter(|p| !p.is_empty() && !p.contains('\n') && !p.contains('\r')) {
        if !set_new_password(Path::new(&orig_rootfs), pw) {
            let _ = fs::remove_dir_all(&ct_dir);
            return Err("Failed to set root password in container".into());
        }
    }
    if let Some(ssh_k) = req.ssh_key.as_deref().map(str::trim).filter(|k| !k.is_empty() && !k.contains('\n')) {
        let keys = "root/.ssh/authorized_keys";
        if let Some(disk) = Inside::open(Path::new(&orig_rootfs)).filter(|d| d.make_dirs("root/.ssh", Some(0o700))) {
            let mut existing = disk.read(keys).unwrap_or_default();
            if !existing.lines().any(|l| l.trim() == ssh_k) {
                if !existing.is_empty() && !existing.ends_with('\n') {
                    existing.push('\n');
                }
                existing.push_str(ssh_k);
                existing.push('\n');
            }
            disk.write(keys, &existing, Some(0o600), None);
        }
    }
    install_first_boot_ssh(Path::new(&orig_rootfs));
    // Shift rootfs UID/GIDs by +100000 when creating an unprivileged container
    if req.unprivileged.unwrap_or(false) {
        shift_dir_uids(Path::new(&orig_rootfs), 100_000);
    }

    let rootfs_spec;
    let zfs_pool_name = target_pool
        .as_ref()
        .filter(|p| p.kind == "zfs" && !p.target.trim_matches('/').is_empty())
        .map(|p| p.target.trim_matches('/').to_string());
    if let Some(zp) = zfs_pool_name {
        let zfs_ds = format!("{zp}/subvol-{assigned_id}-disk-0");
        let zc = Command::new("zfs")
            .args(["create", "-o", &format!("refquota={disk_gb}G"), &zfs_ds])
            .output()
            .map_err(|e| format!("zfs create subvol failed: {e}"))?;
        if !zc.status.success() {
            let _ = fs::remove_dir_all(&ct_dir);
            return Err(format!(
                "Failed creating ZFS subvol {zfs_ds}: {}",
                String::from_utf8_lossy(&zc.stderr).trim()
            ));
        }
        let zfs_mp = Command::new("zfs")
            .args(["get", "-H", "-o", "value", "mountpoint", &zfs_ds])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| s.starts_with('/'))
            .unwrap_or_else(|| format!("/{zfs_ds}"));
        if copy_rootfs_tree(&orig_rootfs, &zfs_mp).is_ok() {
            let _ = fs::remove_dir_all(&orig_rootfs);
            rootfs_spec = format!("dir:{zfs_mp}");
        } else {
            let _ = Command::new("zfs").args(["destroy", "-r", &zfs_ds]).status();
            let _ = fs::remove_dir_all(&ct_dir);
            return Err(format!("Failed populating ZFS subvol {zfs_ds}"));
        }
    } else {
        if let Err(e) = crate::ct_image::from_dir(Path::new(&orig_rootfs), &raw_img, disk_gb) {
            let _ = fs::remove_dir_all(&ct_dir);
            return Err(format!("The disk of the container could not be made. {e}"));
        }
        let _ = fs::remove_dir_all(&orig_rootfs);
        rootfs_spec = format!("loop:{raw_str}");
    }

    // Apply Proxmox-style CT resource, network, autostart, and DNS settings to LXC config
    let cfg_path = format!("/var/lib/lxc/{name}/config");
    if let Ok(raw_cfg) = fs::read_to_string(&cfg_path) {
        // Strip inherited lxc.net.0.* defaults (e.g. Debian 13 default `lxc.net.0.type = empty`) so veth bridge config is clean
        let strip_aa = !has_lxc_apparmor_profile();
        let mut lines: Vec<String> = raw_cfg
            .lines()
            .filter(|l| {
                let t = l.trim();
                !t.starts_with("lxc.net.0.") && !(strip_aa && t.starts_with("lxc.apparmor.profile"))
            })
            .map(|l| {
                if l.trim().starts_with("lxc.rootfs.path") {
                    format!("lxc.rootfs.path = {rootfs_spec}")
                } else {
                    l.to_string()
                }
            })
            .collect();
        if !lines.iter().any(|l| l.trim().starts_with("lxc.rootfs.path")) {
            lines.push(format!("lxc.rootfs.path = {rootfs_spec}"));
        }
        let mut cfg = format!("{}\n", lines.join("\n"));
        let net_mode = crate::network::normalize_net_mode(req.net_mode.as_deref())?;
        let bridge = req
            .bridge
            .as_deref()
            .and_then(|b| sanitize_tag(b).ok())
            .unwrap_or_else(|| "vmbr0".into());
        if net_mode == "none" {
            cfg.push_str("\n# timely-net-mode: none\nlxc.net.0.type = empty\n");
        } else if net_mode == "nat" {
            cfg.push_str(&format!(
                "\n# timely-net-mode: nat\nlxc.net.0.type = veth\nlxc.net.0.name = eth0\nlxc.net.0.flags = up\nlxc.net.0.link = {}\n",
                crate::network::nat_bridge()
            ));
        } else {
            cfg.push_str(&format!(
                "\n# timely-net-mode: bridge\nlxc.net.0.type = veth\nlxc.net.0.name = eth0\nlxc.net.0.flags = up\nlxc.net.0.link = {bridge}\n"
            ));
        }
        if let Some(mem) = req.memory_mb {
            cfg.push_str(&format!("lxc.cgroup2.memory.max = {}M\n", mem.max(128)));
        }
        if let Some(swap) = req.swap_mb {
            cfg.push_str(&format!("lxc.cgroup2.memory.swap.max = {}M\n", swap));
        }
        if let Some(cores) = req.cores {
            cfg.push_str(&format!("lxc.cgroup2.cpu.max = {}00000 100000\n", cores.clamp(1, 64)));
        }
        if let Some(lim) = req.cpu_limit.filter(|l| *l > 0.0) {
            let clamped = lim.clamp(0.05, 64.0);
            let quota = ((clamped * 100_000.0).round() as u64).max(5_000);
            cfg.push_str(&format!("# timely-cpulimit: {clamped}\nlxc.cgroup2.cpu.max = {quota} 100000\n"));
        }
        if let Some(units) = req.cpu_units {
            let u = units.clamp(8, 10000);
            cfg.push_str(&format!("# timely-cpuunits: {u}\nlxc.cgroup2.cpu.weight = {}\n", (u / 10).clamp(1, 10000)));
        }
        if net_mode != "none" {
            if let Some(ip) = req.ip_cidr.as_deref().map(str::trim).filter(|s| !s.is_empty() && !s.contains('\n')) {
                cfg.push_str(&format!("lxc.net.0.ipv4.address = {ip}\n"));
            }
            if let Some(gw) = req.gateway.as_deref().map(str::trim).filter(|s| !s.is_empty() && !s.contains('\n')) {
                cfg.push_str(&format!("lxc.net.0.ipv4.gateway = {gw}\n"));
            }
            if let Some(ip6) = req.ipv6_cidr.as_deref().map(str::trim).filter(|s| !s.is_empty() && !s.contains('\n')) {
                cfg.push_str(&format!("lxc.net.0.ipv6.address = {ip6}\n"));
            }
            if let Some(gw6) = req.ipv6_gateway.as_deref().map(str::trim).filter(|s| !s.is_empty() && !s.contains('\n')) {
                cfg.push_str(&format!("lxc.net.0.ipv6.gateway = {gw6}\n"));
            }
            // Always pin a MAC: without hwaddr LXC randomizes it on every
            // start, so DHCP/SLAAC addresses rotate. Default is derived
            // deterministically from the guest ID, same as VMs.
            let mac = req
                .mac_addr
                .as_deref()
                .map(str::trim)
                .filter(|m| crate::kvm::valid_mac(m))
                .map(|m| m.to_uppercase())
                .unwrap_or_else(|| crate::new_guest::free_mac(assigned_id, 0, None));
            cfg.push_str(&format!("lxc.net.0.hwaddr = {mac}\n"));
            if let Some(v) = req.vlan.filter(|v| (1..=4094).contains(v)) {
                cfg.push_str(&format!("# timely-vlan: {v}\n"));
            }
            if let Some(r) = req.rate_mbps.filter(|r| *r > 0) {
                cfg.push_str(&format!("# timely-rate: {}\n", r.min(100_000)));
            }
        }
        if req.onboot.unwrap_or(false) {
            cfg.push_str("lxc.start.auto = 1\n");
        }
        if req.unprivileged.unwrap_or(false) {
            ensure_root_subids();
            if Path::new("/usr/share/lxc/config/userns.conf").exists() && !cfg.contains("userns.conf") {
                cfg.push_str("lxc.include = /usr/share/lxc/config/userns.conf\n");
            }
            if !cfg.contains("lxc.idmap") {
                cfg.push_str("lxc.idmap = u 0 100000 65536\nlxc.idmap = g 0 100000 65536\n");
            }
        }
        if req.nesting.unwrap_or(false) {
            cfg.push_str("lxc.apparmor.allow_nesting = 1\nlxc.mount.auto = proc:mixed sys:mixed cgroup:mixed\n");
        }
        if let Some(with) = with_own_profile(&cfg, has_lxc_apparmor_profile()) {
            cfg = with;
        }
        if let Some(d) = req.dns.as_deref().map(str::trim).filter(|s| !s.is_empty() && !s.contains('\n')) {
            cfg.push_str(&format!("# timely-dns: {d}\n"));
        }
        if let Some(sd) = req.searchdomain.as_deref().map(str::trim).filter(|s| !s.is_empty() && !s.contains('\n')) {
            cfg.push_str(&format!("# timely-searchdomain: {sd}\n"));
        }
        cfg.push_str(&format!("# timely-ctid: {assigned_id}\n"));
        cfg.push_str(&format!("lxc.net.0.veth.pair = veth{assigned_id}i0\n"));
        if let Some(ord) = req.startup_order {
            cfg.push_str(&format!("# timely-order: {ord}\n"));
        }
        if let Some(tags) = &req.tags {
            let clean_tags: Vec<String> = tags.iter().filter_map(|t| sanitize_tag(t).ok()).collect();
            if !clean_tags.is_empty() {
                cfg.push_str(&format!("# timely-tags: {}\n", clean_tags.join(",")));
            }
        }
        crate::state::save_text(&cfg_path, &cfg)?;
    }
    joined.keep();
    Ok(())
}

/// `/etc/shadow` with another password for root, or `None` if root is not in it.
fn shadow_with_password(shadow: &str, hash: &str, today: u64) -> Option<String> {
    let mut found = false;
    let lines: Vec<String> = shadow
        .lines()
        .map(|line| match line.split(':').collect::<Vec<_>>()[..] {
            ["root", _, _, ref rest @ ..] if !found => {
                found = true;
                format!("root:{hash}:{today}:{}", rest.join(":"))
            }
            _ => line.to_string(),
        })
        .collect();
    found.then(|| format!("{}\n", lines.join("\n")))
}

/// Set the password of root in the files of a container. No program of it runs
/// for that.
fn set_new_password(rootfs: &Path, password: &str) -> bool {
    use std::io::Write;
    use std::process::Stdio;
    let Ok(mut child) = Command::new("openssl").args(["passwd", "-6", "-stdin"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn() else { return false };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = writeln!(stdin, "{password}");
    }
    let Ok(out) = child.wait_with_output() else { return false };
    let hash = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let days = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() / 86_400);
    let Some(disk) = Inside::open(rootfs).filter(|_| out.status.success() && hash.starts_with("$6$")) else { return false };
    disk.read("etc/shadow").and_then(|s| shadow_with_password(&s, &hash, days)).is_some_and(|s| disk.write("etc/shadow", &s, None, None))
}

#[derive(Debug, Default, Deserialize)]
pub struct CtLoginRequest {
    /// The new password of root. Left out, it stays.
    #[serde(default)]
    pub password: Option<String>,
    /// All SSH keys of root, in place of those there are. Left out, they stay.
    #[serde(default)]
    pub ssh_keys: Option<Vec<String>>,
}

impl CtLoginRequest {
    fn check(&self) -> Result<(), String> {
        if self.password.is_none() && self.ssh_keys.is_none() {
            return Err("Give a password, SSH keys, or both".into());
        }
        if self.password.as_deref().is_some_and(|p| p.is_empty() || p.len() > 512 || p.chars().any(char::is_control)) {
            return Err("The password has 1 to 512 characters, on one line".into());
        }
        let keys = self.ssh_keys.as_deref().unwrap_or(&[]);
        if keys.len() > 100 || keys.iter().any(|k| k.len() > 16_384 || k.chars().any(char::is_control) || k.split_whitespace().count() < 2) {
            return Err("An SSH key is one line, such as 'ssh-ed25519 AAAA... name', and there are at most 100".into());
        }
        Ok(())
    }
}

/// Another password or other SSH keys for root of a container, running or not.
pub fn set_ct_login(name: &str, req: &CtLoginRequest) -> Result<(), String> {
    req.check()?;
    let clean = sanitize_tag(name)?;
    let cfg = fs::read_to_string(format!("/var/lib/lxc/{clean}/config")).map_err(|_| format!("There is no container '{clean}'"))?;
    if is_ct_running_live(&clean) {
        let root = running_ct_root(&clean).ok_or_else(|| format!("The disk of '{clean}' cannot be reached now. Try again in a moment"))?;
        return set_login_at(&root, req);
    }
    let path = cfg.lines().find_map(|l| l.trim().strip_prefix("lxc.rootfs.path")?.trim_start().strip_prefix('=').map(str::trim)).unwrap_or("");
    let path = path.strip_prefix("dir:").or_else(|| path.strip_prefix("loop:")).unwrap_or(path);
    let path = if path.is_empty() { format!("/var/lib/lxc/{clean}/rootfs") } else { path.to_string() };
    if !path.ends_with(".raw") {
        return set_login_at(Path::new(&path), req);
    }
    wait_loop_detached(&path);
    if find_loop_for_file(&path).is_some() {
        return Err(format!("The disk of '{clean}' is in use. Try again in a moment"));
    }
    let _ = Command::new("modprobe").arg("loop").status();
    let mounted = crate::workdir::MountedVolume::mount(&path, "", "loop")?;
    set_login_at(mounted.base(), req)
}

/// Where a running container has its disk: what its first process sees. That
/// must be another place than the disk of this host.
fn running_ct_root(clean: &str) -> Option<std::path::PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let out = Command::new("lxc-info").args(["-n", clean, "-pH"]).output().ok()?;
    let pid: u32 = String::from_utf8_lossy(&out.stdout).trim().parse().ok()?;
    let mounts = |pid: &str| fs::read_link(format!("/proc/{pid}/ns/mnt")).ok();
    let root = std::path::PathBuf::from(format!("/proc/{pid}/root"));
    let place = |path: &Path| fs::metadata(path).ok().map(|m| (m.dev(), m.ino()));
    (mounts(&pid.to_string())? != mounts("self")? && place(&root)? != place(Path::new("/"))?).then_some(root)
}

fn set_login_at(root: &Path, req: &CtLoginRequest) -> Result<(), String> {
    let disk = Inside::open(root).ok_or("The disk of the container cannot be read")?;
    if let Some(keys) = &req.ssh_keys {
        // Root of an unprivileged container has another number here.
        let owner = disk.owner("root").ok_or("The container has no /root")?;
        let text: String = keys.iter().map(|k| format!("{}\n", k.trim())).collect();
        let written = disk.make_dirs("root/.ssh", Some(0o700)) && disk.give_dir("root/.ssh", owner) && disk.write("root/.ssh/authorized_keys", &text, Some(0o600), Some(owner));
        if !written {
            return Err("The SSH keys could not be written to /root/.ssh of the container".into());
        }
    }
    match &req.password {
        Some(password) if !set_new_password(root, password) => Err("The password of root could not be set in the container".into()),
        _ => Ok(()),
    }
}

pub fn shift_dir_uids(root: &Path, offset: u32) {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{lchown, MetadataExt, PermissionsExt};
        use std::process::Stdio;
        let saved_caps = Command::new("getfattr")
            .current_dir("/")
            .args(["-h", "-R", "-d", "-m", "^security\\.capability$"])
            .arg(root)
            .output()
            .ok()
            .filter(|o| o.status.success() && !o.stdout.is_empty())
            .map(|o| o.stdout);
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            if let Ok(meta) = fs::symlink_metadata(&dir) {
                let mode = meta.mode();
                let is_file = meta.is_file();
                let is_dir = meta.is_dir();
                let _ = lchown(
                    &dir,
                    Some(meta.uid().saturating_add(offset)),
                    Some(meta.gid().saturating_add(offset)),
                );
                if is_file && (mode & 0o6000) != 0 {
                    let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(mode));
                }
                if is_dir {
                    if let Ok(entries) = fs::read_dir(&dir) {
                        for e in entries.flatten() {
                            stack.push(e.path());
                        }
                    }
                }
            }
        }
        if let Some(caps_dump) = saved_caps {
            if let Ok(mut child) = Command::new("setfattr")
                .current_dir("/")
                .args(["-h", "--restore=-"])
                .stdin(Stdio::piped())
                .spawn()
            {
                if let Some(mut sin) = child.stdin.take() {
                    let _ = sin.write_all(&caps_dump);
                }
                let _ = child.wait();
            }
        }
    }
    #[cfg(not(unix))]
    let _ = (root, offset);
}

/// Files that containers see instead of the identity of the host, so that
/// tools show "Host: TimelyVE". They are on a small file system in memory: a
/// container lists the file system behind every mount, and with files from the
/// disk that was the whole disk of the host.
const DMI_DIR: &str = "/run/timely/dmi";
const DMI_FILES: [(&str, &str); 3] = [("product_name", "TimelyVE\n"), ("sys_vendor", "Timely\n"), ("product_version", "\n")];
const DMI_COMMENT: &str = "# TimelyVE guest Host identity (managed by TimelyVE)";

const COMMON_CONF: &str = "/usr/share/lxc/config/common.conf";
/// Copied into every container that `lxc-create` makes.
const DEFAULT_CONF: &str = "/etc/lxc/default.conf";
/// Where the files have been. Servers that were set up early have other paths
/// to the first one, see [`is_own_dmi_dir`].
const DMI_DIRS: [&str; 2] = ["/var/lib/timely/dmi", DMI_DIR];

fn dmi_line(file: &str) -> String {
    format!("lxc.mount.entry = {DMI_DIR}/{file} sys/devices/virtual/dmi/id/{file} none bind,ro,create=file,optional 0 0")
}

/// Whether a directory is one of `own`, also under another path. One that does
/// not exist, as in a backup from another server, counts if it has the same
/// name and the line is not `optional`: LXC could not start the container.
fn is_own_dmi_dir(dir: &Path, optional: bool, own: &[&Path]) -> bool {
    if own.contains(&dir) {
        return true;
    }
    match dir.canonicalize() {
        Ok(real) => own.iter().any(|o| o.canonicalize().is_ok_and(|o| o == real)),
        Err(e) => e.kind() == std::io::ErrorKind::NotFound && dir.is_absolute() && dir.ends_with("dmi") && !optional,
    }
}

/// The file that a line mounts, if it is one of ours. Stricter than for
/// [`COMMON_CONF`]: the files this is for belong to the administrator, who may
/// show a container another identity.
fn own_dmi_file(line: &str, own: &[&Path]) -> Option<&'static str> {
    let (key, value) = line.split_once('=')?;
    if key.trim() != "lxc.mount.entry" {
        return None;
    }
    let cols: Vec<&str> = value.split_whitespace().collect();
    let (dir, name) = cols.first()?.rsplit_once('/')?;
    let (file, _) = DMI_FILES.into_iter().find(|(f, _)| *f == name)?;
    if cols.get(1)?.strip_prefix("sys/devices/virtual/dmi/id/") != Some(file) {
        return None;
    }
    let optional = cols.get(3).is_some_and(|o| o.split(',').any(|o| o == "optional"));
    // The directory, not the file: an administrator may have linked that.
    is_own_dmi_dir(Path::new(dir), optional, own).then_some(file)
}

/// Without our lines, which [`COMMON_CONF`] has for all containers. Settings
/// that do not include it `keep` the identity: one present line for each file.
/// `None` if nothing changes. All other lines stay as they are.
fn without_own_dmi_lines(text: &str, keep: bool, own: &[&Path]) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let mut kept: Vec<&str> = Vec::new();
    for line in text.split_inclusive('\n') {
        let Some(file) = own_dmi_file(line, own) else {
            out.push_str(line);
            continue;
        };
        if keep && !kept.contains(&file) {
            kept.push(file);
            let present = dmi_line(file);
            if line.trim() == present {
                out.push_str(line);
            } else {
                out.push_str(&present);
                out.push_str(&line[line.trim_end_matches(['\r', '\n']).len()..]);
            }
        }
    }
    (out != text).then_some(out)
}

/// Whether settings include the file `common`, also through other files. LXC
/// takes a directory as all its `.conf` files.
fn includes(text: &str, common: &Path) -> bool {
    let Ok(common) = common.canonicalize() else { return false };
    let named = |text: &str| -> Vec<std::path::PathBuf> {
        text.lines().filter_map(|l| l.split_once('=')).filter(|(k, _)| k.trim() == "lxc.include").map(|(_, v)| v.trim().into()).collect()
    };
    let mut queue = named(text);
    let mut seen: Vec<std::path::PathBuf> = Vec::new();
    while let Some(path) = queue.pop() {
        let Ok(path) = path.canonicalize() else { continue };
        if path == common {
            return true;
        }
        if seen.contains(&path) {
            continue;
        }
        if path.is_dir() {
            queue.extend(fs::read_dir(&path).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "conf")));
        } else {
            queue.extend(named(&fs::read_to_string(&path).unwrap_or_default()));
        }
        seen.push(path);
    }
    false
}

/// New containers would get the old lines of an earlier version, and show the
/// disk of the host again.
fn tidy_default_conf(path: &Path, own: &[&Path]) {
    let _lock = crate::state::lock();
    let Some(next) = fs::read_to_string(path).ok().and_then(|cur| without_own_dmi_lines(&cur, false, own)) else { return };
    match crate::state::save_text(path, &next) {
        Ok(()) => eprintln!("{}: old lines for the host identity were removed; {COMMON_CONF} has them", path.display()),
        Err(e) => eprintln!("{e}"),
    }
}

/// The settings of all containers with one set of our lines. Lines of earlier
/// versions go, wherever the files were. `optional`, because a container has
/// to start also when a file is missing.
fn with_dmi_lines(text: &str) -> String {
    let is_old = |line: &str| {
        let Some((key, value)) = line.split_once('=') else { return false };
        let mut cols = value.split_whitespace();
        let (Some(from), Some(to)) = (cols.next(), cols.next()) else { return false };
        key.trim() == "lxc.mount.entry" && DMI_FILES.iter().any(|(f, _)| from.ends_with(&format!("/dmi/{f}")) && to == format!("sys/devices/virtual/dmi/id/{f}"))
    };
    let lines: Vec<&str> = text.lines().collect();
    let mut out: Vec<&str> = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let heading = line.starts_with('#') && line.contains("guest Host identity") && lines.get(i + 1).is_none_or(|next| is_old(next));
        if !is_old(line) && !heading {
            out.push(line);
        }
    }
    while out.last().is_some_and(|l| l.trim().is_empty()) {
        out.pop();
    }
    let mut new = format!("{}\n\n{DMI_COMMENT}\n", out.join("\n"));
    for (f, _) in DMI_FILES {
        new.push_str(&dmi_line(f));
        new.push('\n');
    }
    new
}

/// At every start of the daemon and of a container: an update of LXC brings
/// its own settings back.
pub fn ensure_guest_dmi() {
    if fs::create_dir_all(DMI_DIR).is_err() {
        return;
    }
    for (file, value) in DMI_FILES {
        let path = Path::new(DMI_DIR).join(file);
        if fs::read_to_string(&path).unwrap_or_default() != value {
            let _ = fs::write(&path, value);
        }
    }
    tidy_default_conf(Path::new(DEFAULT_CONF), &DMI_DIRS.map(Path::new));
    let common = Path::new(COMMON_CONF);
    if let Ok(cur) = fs::read_to_string(common) {
        let next = with_dmi_lines(&cur);
        if next != cur {
            if let Err(e) = crate::state::save_text(common, &next) { eprintln!("{e}"); }
        }
    }
}

fn ensure_root_subids() {
    for path in ["/etc/subuid", "/etc/subgid"] {
        let cur = match fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(_) => continue,
        };
        if !cur.lines().any(|l| l.starts_with("root:")) {
            let mut next = cur;
            if !next.is_empty() && !next.ends_with('\n') {
                next.push('\n');
            }
            next.push_str("root:100000:65536\n");
            if let Err(e) = crate::state::save_text(path, &next) { eprintln!("{e}"); }
        }
    }
}

/// Disk images of a container, which are not in its directory.
pub fn ct_disk_files(name: &str) -> Vec<std::path::PathBuf> {
    ct_disk_files_in(name, &fs::read_to_string(format!("/var/lib/lxc/{name}/config")).unwrap_or_default())
}

fn ct_disk_files_in(name: &str, config: &str) -> Vec<std::path::PathBuf> {
    let paths = config.lines().filter_map(|l| {
        let (key, value) = l.trim().split_once('=')?;
        match key.trim() {
            "lxc.rootfs.path" => Some(value.trim().trim_start_matches("loop:").to_string()),
            "lxc.mount.entry" => value.split_whitespace().next().map(String::from),
            _ => None,
        }
    });
    paths
        .filter(|f| f.starts_with('/') && f.ends_with(".raw"))
        .filter(|f| Path::new(f).file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with(&format!("ct-{name}.")) || n.starts_with(&format!("ct-{name}-mp"))))
        .map(std::path::PathBuf::from)
        .filter(|f| f.is_file())
        .collect()
}

/// The size of the disks of a container. A directory has no size: there it is
/// what is in it.
pub fn ct_disk_gb(name: &str, config: &str) -> u64 {
    const GIB: u64 = 1024 * 1024 * 1024;
    let images: u64 = ct_disk_files_in(name, config).iter().filter_map(|f| fs::metadata(f).ok()).map(|m| m.len().div_ceil(GIB)).sum();
    let rootfs = config.lines().filter_map(|l| l.trim().split_once('=')).find(|(k, _)| k.trim() == "lxc.rootfs.path").map_or("", |(_, v)| v.trim());
    let dir = rootfs.trim_start_matches("dir:").trim_start_matches("loop:");
    if dir.ends_with(".raw") || !Path::new(dir).is_dir() {
        return images;
    }
    let on_zfs = zfs_dataset_for_mountpoint(dir).is_some();
    images.saturating_add(if on_zfs { read_ct_disk_usage(dir).0 } else { cached_dir_usage_bytes(dir).unwrap_or(0).div_ceil(GIB) })
}

fn ct_net_values(name: &str, key: &str) -> Vec<String> {
    fs::read_to_string(format!("/var/lib/lxc/{name}/config"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.trim().split_once('='))
        .filter(|(k, _)| k.trim().starts_with("lxc.net.") && k.trim().ends_with(key))
        .map(|(_, v)| v.trim().to_string())
        .collect()
}

fn cfg_has_mac(name: &str, mac: &str) -> bool {
    ct_net_values(name, ".hwaddr").iter().any(|m| m.eq_ignore_ascii_case(mac))
}

/// Bridges it is connected to.
pub fn ct_bridges(name: &str) -> Vec<String> {
    ct_net_values(name, ".link")
}

fn ct_uses_bridge(name: &str, bridge: &str) -> bool {
    ct_net_values(name, ".link").iter().any(|b| b == bridge)
}

/// The ID in a config, and the names of the host interfaces that follow from it.
pub fn set_ct_id(lines: &mut Vec<String>, id: u32) {
    lines.retain(|l| {
        let key = l.trim().split('=').next().unwrap_or("").trim();
        !l.trim().starts_with("# timely-ctid:") && !(key.starts_with("lxc.net.") && key.ends_with(".veth.pair"))
    });
    lines.push(format!("# timely-ctid: {id}"));
    for idx in veth_interfaces(lines) {
        lines.push(format!("lxc.net.{idx}.veth.pair = veth{id}i{idx}"));
    }
}

fn veth_interfaces(lines: &[String]) -> Vec<u8> {
    (0..=7u8)
        .filter(|idx| {
            lines.iter().any(|l| l.trim().split_once('=').is_some_and(|(k, v)| k.trim() == format!("lxc.net.{idx}.type") && v.trim() == "veth"))
        })
        .collect()
}

/// Lines of a copied config that make it another container: its ID, and MAC
/// addresses of its own. Static IP addresses go as well while the original has
/// them; they are returned.
pub fn own_identity(lines: &mut Vec<String>, name: &str, id: u32, original_exists: bool) -> Vec<String> {
    let of_net = |l: &str, keys: &[&str]| {
        let key = l.trim().split('=').next().unwrap_or("").trim();
        key.strip_prefix("lxc.net.").and_then(|k| k.split_once('.')).is_some_and(|(_, k)| keys.contains(&k))
    };
    lines.retain(|l| !of_net(l, &["hwaddr"]));
    let mut dropped = Vec::new();
    if original_exists {
        dropped = lines
            .iter()
            .filter(|l| of_net(l, &["ipv4.address", "ipv6.address"]))
            .filter_map(|l| l.split_once('=').map(|(_, v)| v.trim().to_string()))
            .collect();
        lines.retain(|l| !of_net(l, &["ipv4.address", "ipv4.gateway", "ipv6.address", "ipv6.gateway"]));
    }
    set_ct_id(lines, id);
    let guest = crate::forget::GuestRef::Ct(name.to_string(), Some(id));
    for idx in veth_interfaces(lines) {
        lines.push(format!("lxc.net.{idx}.hwaddr = {}", crate::new_guest::free_mac(id, idx, Some(&guest))));
    }
    if !dropped.is_empty() {
        crate::new_guest::note(&guest, format!("The static IP address {} stays with the original; this copy uses DHCP", dropped.join(", ")));
    }
    dropped
}

pub fn update_container(name: &str, req: UpdateContainerRequest) -> Result<(), String> {
    let clean = sanitize_tag(name)?;
    let cfg_path = format!("/var/lib/lxc/{clean}/config");
    crate::foreign::ensure_ct(&clean)?;
    let raw = fs::read_to_string(&cfg_path).map_err(|_| format!("Container '{clean}' config not found"))?;
    let mut updates: Vec<(&str, String)> = Vec::new();
    let mut removals: Vec<&str> = Vec::new();
    if let Some(mem) = req.memory_mb {
        updates.push(("lxc.cgroup2.memory.max", format!("{}M", mem.max(128))));
    }
    if let Some(swap) = req.swap_mb {
        updates.push(("lxc.cgroup2.memory.swap.max", format!("{swap}M")));
    }
    if let Some(ref h) = req.hostname {
        let host_clean = sanitize_tag(h)?;
        updates.push(("lxc.uts.name", host_clean));
    }
    if req.cores.is_some() || req.cpu_limit.is_some() {
        let existing_cores = raw
            .lines()
            .find_map(|l| {
                let (k, v) = l.trim().split_once('=')?;
                if k.trim() == "lxc.cgroup2.cpu.max" {
                    v.split_whitespace().next()?.parse::<u64>().ok().map(|q| (q / 100_000).max(1) as u32)
                } else {
                    None
                }
            })
            .unwrap_or(1);
        let existing_lim = raw
            .lines()
            .find_map(|l| l.trim().strip_prefix("# timely-cpulimit:")?.trim().parse::<f64>().ok())
            .unwrap_or(0.0);
        let eff_cores = req.cores.unwrap_or(existing_cores).clamp(1, 64);
        let eff_lim = req.cpu_limit.unwrap_or(existing_lim);
        let cpu_max_val = if eff_lim > 0.0 {
            let quota = ((eff_lim.clamp(0.05, 64.0) * 100_000.0).round() as u64).max(5_000);
            format!("{quota} 100000")
        } else {
            format!("{}00000 100000", eff_cores)
        };
        updates.push(("lxc.cgroup2.cpu.max", cpu_max_val));
    }
    if let Some(units) = req.cpu_units {
        updates.push(("lxc.cgroup2.cpu.weight", format!("{}", (units.clamp(8, 10000) / 10).clamp(1, 10000))));
    }
    let cur_net_mode = parse_ct_net_mode_from_str(&raw);
    let eff_net_mode = if let Some(ref m) = req.net_mode {
        crate::network::normalize_net_mode(Some(m))?
    } else if req.bridge.as_deref().is_some_and(|b| crate::network::is_nat_bridge(b.trim())) {
        "nat".into()
    } else {
        cur_net_mode
    };
    if let Some(br) = req.bridge.as_deref().map(str::trim).filter(|b| !b.is_empty() && eff_net_mode == "bridge") {
        if !ct_uses_bridge(&clean, br) {
            crate::known::bridge(br)?;
        }
    }
    if let Some(ref m) = req.net_mode {
        let _ = m;
        if eff_net_mode == "none" {
            updates.push(("lxc.net.0.type", "empty".into()));
            removals.extend_from_slice(&[
                "lxc.net.0.name",
                "lxc.net.0.flags",
                "lxc.net.0.link",
                "lxc.net.0.ipv4.address",
                "lxc.net.0.ipv4.gateway",
                "lxc.net.0.ipv6.address",
                "lxc.net.0.ipv6.gateway",
                "lxc.net.0.hwaddr",
            ]);
        } else if eff_net_mode == "nat" {
            updates.push(("lxc.net.0.type", "veth".into()));
            updates.push(("lxc.net.0.name", "eth0".into()));
            updates.push(("lxc.net.0.flags", "up".into()));
            updates.push(("lxc.net.0.link", crate::network::nat_bridge()));
        } else {
            let br = req
                .bridge
                .as_deref()
                .filter(|b| !crate::network::is_nat_bridge(b.trim()))
                .and_then(|b| sanitize_tag(b).ok())
                .unwrap_or_else(|| "vmbr0".into());
            updates.push(("lxc.net.0.type", "veth".into()));
            updates.push(("lxc.net.0.name", "eth0".into()));
            updates.push(("lxc.net.0.flags", "up".into()));
            updates.push(("lxc.net.0.link", br));
        }
    } else if eff_net_mode != "none" {
        if let Some(br) = req.bridge.as_deref().and_then(|b| sanitize_tag(b).ok()) {
            updates.push(("lxc.net.0.link", br));
        }
    }
    if eff_net_mode != "none" {
        if let Some(ip_raw) = req.ip_cidr.as_deref() {
            let ip = ip_raw.trim();
            if ip.is_empty() {
                removals.push("lxc.net.0.ipv4.address");
                if req.gateway.as_deref().map(str::trim).unwrap_or("").is_empty() {
                    removals.push("lxc.net.0.ipv4.gateway");
                }
            } else {
                updates.push(("lxc.net.0.ipv4.address", validate_ip_cidr(ip, false)?));
            }
        }
        if let Some(gw_raw) = req.gateway.as_deref() {
            let gw = gw_raw.trim();
            if gw.is_empty() {
                removals.push("lxc.net.0.ipv4.gateway");
            } else {
                updates.push(("lxc.net.0.ipv4.gateway", validate_ip_addr(gw, false)?));
            }
        }
        if let Some(ip6_raw) = req.ipv6_cidr.as_deref() {
            let ip6 = ip6_raw.trim();
            if ip6.is_empty() {
                removals.push("lxc.net.0.ipv6.address");
                if req.ipv6_gateway.as_deref().map(str::trim).unwrap_or("").is_empty() {
                    removals.push("lxc.net.0.ipv6.gateway");
                }
            } else {
                updates.push(("lxc.net.0.ipv6.address", validate_ip_cidr(ip6, true)?));
            }
        }
        if let Some(gw6_raw) = req.ipv6_gateway.as_deref() {
            let gw6 = gw6_raw.trim();
            if gw6.is_empty() {
                removals.push("lxc.net.0.ipv6.gateway");
            } else {
                updates.push(("lxc.net.0.ipv6.gateway", validate_ip_addr(gw6, true)?));
            }
        }
        if let Some(mac) = req.mac_addr.as_deref().map(str::trim).filter(|m| crate::kvm::valid_mac(m)) {
            if !cfg_has_mac(&clean, mac) {
                crate::new_guest::require_free_mac(mac, Some(&crate::forget::GuestRef::Ct(clean.clone(), None)))?;
            }
            updates.push(("lxc.net.0.hwaddr", mac.to_string()));
        }
    }
    if let Some(onboot) = req.onboot {
        updates.push(("lxc.start.auto", if onboot { "1".into() } else { "0".into() }));
    }
    if let Some(nesting) = req.nesting {
        updates.push(("lxc.apparmor.allow_nesting", if nesting { "1".into() } else { "0".into() }));
        if nesting {
            updates.push(("lxc.mount.auto", "proc:mixed sys:mixed cgroup:mixed".into()));
        }
    }

    let mut lines: Vec<String> = raw
        .lines()
        .filter(|l| {
            let t = l.trim();
            !(req.net_mode.is_some() && t.starts_with("# timely-net-mode:"))
                && !(eff_net_mode == "none" && (t.starts_with("lxc.net.0.") || t.starts_with("# timely-vlan:") || t.starts_with("# timely-rate:")))
                && !updates.iter().any(|(k, _)| t.starts_with(k) && t[k.len()..].trim_start().starts_with('='))
                && !removals.iter().any(|k| t.starts_with(k) && t[k.len()..].trim_start().starts_with('='))
        })
        .map(String::from)
        .collect();
    if req.net_mode.is_some() {
        lines.push(format!("# timely-net-mode: {eff_net_mode}"));
    }
    for (k, v) in &updates {
        lines.push(format!("{k} = {v}"));
    }
    // Append bind mount (host_path:ct_rel_path, e.g. /mnt/timely-disks/naspool:mnt/nas)
    if let Some(mp) = req.add_mount.as_deref().map(str::trim).filter(|s| !s.is_empty() && !s.contains('\n')) {
        if let Some((host_p, ct_p)) = mp.split_once(':') {
            let hp = host_p.trim();
            let cp = ct_p.trim().trim_start_matches('/');
            if hp.starts_with('/') && !cp.is_empty() && !hp.contains("..") && !cp.contains("..") {
                lines.push(format!("lxc.mount.entry = {hp} {cp} none bind,create=dir 0 0"));
            }
        }
    }
    // Append device passthrough (e.g. /dev/dri for Intel/AMD iGPU Jellyfin/Plex)
    if let Some(dev) = req.add_device.as_deref().map(str::trim).filter(|s| s.starts_with("/dev/") && !s.contains('\n') && !s.contains("..")) {
        let rel = dev.trim_start_matches('/');
        if dev == "/dev/dri" {
            lines.push("lxc.cgroup2.devices.allow = c 226:* rwm".into());
            lines.push("lxc.mount.entry = /dev/dri dev/dri none bind,optional,create=dir".into());
        } else {
            lines.push(format!("lxc.mount.entry = {dev} {rel} none bind,optional,create=file"));
        }
    }
    if let Some(ref nic) = req.add_nic {
        let br_n = sanitize_tag(&nic.bridge)?;
        if let Some(ip4) = nic.ip_cidr.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            validate_ip_cidr(ip4, false)?;
        }
        if let Some(gw4) = nic.gateway.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            validate_ip_addr(gw4, false)?;
        }
        if let Some(ip6) = nic.ipv6_cidr.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            validate_ip_cidr(ip6, true)?;
        }
        if let Some(gw6) = nic.ipv6_gateway.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            validate_ip_addr(gw6, true)?;
        }
        let mut idx = 1usize;
        while idx <= 7 && lines.iter().any(|l| l.trim().starts_with(&format!("lxc.net.{idx}.type"))) {
            idx += 1;
        }
        if idx > 7 {
            return Err("Maximum 7 extra NICs (net1..net7) reached".into());
        }
        let cur_ctid = lines
            .iter()
            .find_map(|l| l.trim().strip_prefix("# timely-ctid:").and_then(|s| s.trim().parse::<u32>().ok()))
            .unwrap_or(100);
        lines.push(format!("lxc.net.{idx}.type = veth"));
        lines.push(format!("lxc.net.{idx}.name = eth{idx}"));
        lines.push(format!("lxc.net.{idx}.link = {br_n}"));
        lines.push(format!("lxc.net.{idx}.flags = up"));
        lines.push(format!("lxc.net.{idx}.veth.pair = veth{cur_ctid}i{idx}"));
        if let Some(ip4) = nic.ip_cidr.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            lines.push(format!("lxc.net.{idx}.ipv4.address = {ip4}"));
        }
        if let Some(gw4) = nic.gateway.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            lines.push(format!("lxc.net.{idx}.ipv4.gateway = {gw4}"));
        }
        if let Some(ip6) = nic.ipv6_cidr.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            lines.push(format!("lxc.net.{idx}.ipv6.address = {ip6}"));
        }
        if let Some(gw6) = nic.ipv6_gateway.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            lines.push(format!("lxc.net.{idx}.ipv6.gateway = {gw6}"));
        }
        crate::known::bridge(&br_n)?;
        if let Some(mac) = nic.mac_addr.as_deref().map(str::trim).filter(|m| crate::kvm::valid_mac(m)) {
            crate::new_guest::require_free_mac(mac, Some(&crate::forget::GuestRef::Ct(clean.clone(), None)))?;
            lines.push(format!("lxc.net.{idx}.hwaddr = {mac}"));
        }
        if let Some(v) = nic.vlan.filter(|v| (1..=4094).contains(v)) {
            lines.push(format!("# timely-net{idx}-vlan: {v}"));
        }
        if let Some(r) = nic.rate_mbps.filter(|r| *r > 0) {
            lines.push(format!("# timely-net{idx}-rate: {}", r.min(100_000)));
        }
    }
    if let Some(rm_nic) = req.remove_nic_idx.filter(|i| (1..=7).contains(i)) {
        let pfx = format!("lxc.net.{rm_nic}.");
        let vpfx = format!("# timely-net{rm_nic}-vlan:");
        let rpfx = format!("# timely-net{rm_nic}-rate:");
        lines.retain(|l| !l.trim().starts_with(&pfx) && !l.trim().starts_with(&vpfx) && !l.trim().starts_with(&rpfx));
    }
    if let Some(br2) = req.extra_nic.as_deref().and_then(|b| sanitize_tag(b).ok()) {
        let idx = lines.iter().filter(|l| l.trim().starts_with("lxc.net.") && l.contains(".type")).count().max(1);
        lines.push(format!("lxc.net.{idx}.type = veth"));
        lines.push(format!("lxc.net.{idx}.name = eth{idx}"));
        lines.push(format!("lxc.net.{idx}.link = {br2}"));
        lines.push(format!("lxc.net.{idx}.flags = up"));
    }
    if let Some(kctl) = req.features_keyctl {
        lines.retain(|l| !l.trim().starts_with("lxc.seccomp.profile"));
        if kctl {
            if let Some(prof) = ensure_seccomp_keyctl_profile() {
                lines.push(format!("lxc.seccomp.profile = {prof}"));
            } else {
                // Keep default seccomp intact rather than disabling syscall filtering entirely.
                lines.push("# timely-features-keyctl: requested".into());
            }
        }
    }
    if let Some(fuse_en) = req.features_fuse {
        lines.retain(|l| !l.contains("/dev/fuse") && !l.contains("c 10:229"));
        if fuse_en {
            lines.push("lxc.cgroup2.devices.allow = c 10:229 rwm".into());
            lines.push("lxc.mount.entry = /dev/fuse dev/fuse none bind,optional,create=file".into());
        }
    }
    if let Some(mknod_en) = req.features_mknod {
        lines.retain(|l| !l.trim().starts_with("# timely-features-mknod:") && !l.trim().starts_with("lxc.cap.keep = mknod"));
        if mknod_en {
            // Track intent only; never grant raw mknod capability via lxc.cap.keep.
            lines.push("# timely-features-mknod: 1".into());
        }
    }
    if let Some(ref fm) = req.features_mount {
        let allowed: Vec<&str> = fm
            .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
            .map(str::trim)
            .filter(|s| matches!(*s, "nfs" | "cifs"))
            .collect();
        lines.retain(|l| {
            let t = l.trim();
            !t.starts_with("# timely-features-mount:")
                && !(t.starts_with("lxc.apparmor.raw") && t.contains("mount fstype="))
                && t != "lxc.apparmor.profile = unconfined"
        });
        if !allowed.is_empty() {
            lines.push(format!("# timely-features-mount: {}", allowed.join(",")));
            for fstype in &allowed {
                lines.push(format!("lxc.apparmor.raw = mount fstype={fstype},"));
            }
        }
    }
    if let Some(ref cm) = req.console_mode {
        if matches!(cm.as_str(), "tty" | "shell") {
            lines.retain(|l| !l.trim().starts_with("# timely-console:"));
            lines.push(format!("# timely-console: {cm}"));
        }
    }
    if let Some(prot) = req.protection {
        lines.retain(|l| l.trim() != "# timely-protection: 1");
        if prot {
            lines.push("# timely-protection: 1".into());
        }
    }
    if let Some(mbps) = req.io_mbps {
        lines.retain(|l| !l.trim().starts_with("lxc.cgroup2.io.max"));
        if mbps > 0 {
            let bps = mbps.min(100_000) * 1_048_576;
            let rootfs = lines
                .iter()
                .find_map(|l| l.trim().strip_prefix("lxc.rootfs.path"))
                .and_then(|r| r.split_once('=').map(|(_, v)| v.trim().strip_prefix("loop:").or_else(|| v.trim().strip_prefix("dir:")).unwrap_or(v.trim())))
                .unwrap_or("/");
            let dev_mm = resolve_mount_maj_min(rootfs).unwrap_or_else(|| "8:0".into());
            lines.push(format!("lxc.cgroup2.io.max = {dev_mm} rbps={bps} wbps={bps}"));
        }
    }
    if let Some(cid) = req.ctid {
        if let Some(owner) = crate::kvm::guest_id_in_use(cid) {
            if !owner.starts_with(&format!("CT '{clean}'")) {
                return Err(format!("Guest ID {cid} is already used by {owner}"));
            }
        }
        lines.retain(|l| {
            let t = l.trim();
            !t.starts_with("# timely-ctid:") && !(t.starts_with("lxc.net.") && t.contains(".veth.pair"))
        });
        lines.push(format!("# timely-ctid: {cid}"));
        lines.push(format!("lxc.net.0.veth.pair = veth{cid}i0"));
        for idx in 1..=7usize {
            if lines.iter().any(|l| l.trim().starts_with(&format!("lxc.net.{idx}.type"))) {
                lines.push(format!("lxc.net.{idx}.veth.pair = veth{cid}i{idx}"));
            }
        }
    }
    if let Some(dns_raw) = req.dns.as_deref().map(str::trim).filter(|s| !s.contains('\n')) {
        lines.retain(|l| !l.trim().starts_with("# timely-dns:"));
        if !dns_raw.is_empty() {
            lines.push(format!("# timely-dns: {dns_raw}"));
        }
    }
    if let Some(sd_raw) = req.searchdomain.as_deref().map(str::trim).filter(|s| !s.contains('\n')) {
        lines.retain(|l| !l.trim().starts_with("# timely-searchdomain:"));
        if !sd_raw.is_empty() {
            lines.push(format!("# timely-searchdomain: {sd_raw}"));
        }
    }
    if let Some(lim) = req.cpu_limit {
        lines.retain(|l| !l.trim().starts_with("# timely-cpulimit:"));
        if lim > 0.0 {
            lines.push(format!("# timely-cpulimit: {}", lim.clamp(0.05, 64.0)));
        }
    }
    if let Some(units) = req.cpu_units {
        lines.retain(|l| !l.trim().starts_with("# timely-cpuunits:"));
        lines.push(format!("# timely-cpuunits: {}", units.clamp(8, 10000)));
    }
    let volume_gb = req.add_volume_mp.as_ref().map_or(0, |v| v.size_gb.clamp(1, 4096));
    let next = crate::quota::of_ct_config(&lines.join("\n")).plus(crate::quota::Amount::disk(ct_disk_gb(&clean, &raw).saturating_add(volume_gb)));
    let _room = crate::quota::change(&GuestRef::Ct(clean.clone(), None), next)?;
    if let Some(vmp) = &req.add_volume_mp {
        let mp_rel = vmp.mp_path.trim().trim_start_matches('/');
        if mp_rel.is_empty()
            || mp_rel.contains("..")
            || mp_rel.chars().any(|c| c.is_whitespace())
        {
            return Err("Invalid container mount path (e.g. mnt/data)".into());
        }
        crate::storage_pools::require_mounted(Some(vmp.storage.as_str()))?;
        let images_dir = crate::storage_pools::pool_root(Some(vmp.storage.as_str())).join("images");
        fs::create_dir_all(&images_dir).map_err(|e| format!("mkdir images failed: {e}"))?;
        let pools = crate::storage_pools::list_pools();
        let mut idx = 0usize;
        let mp_raw = loop {
            let fname = format!("ct-{clean}-mp{idx}.raw");
            let taken = pools
                .iter()
                .any(|p| crate::storage_pools::pool_root(Some(&p.id)).join("images").join(&fname).exists());
            if !taken && !images_dir.join(&fname).exists() {
                break images_dir.join(fname);
            }
            idx += 1;
        };
        let mp_str = mp_raw.to_string_lossy().to_string();
        let gb = vmp.size_gb.clamp(1, 4096);
        let trunc = Command::new("truncate")
            .args(["-s", &format!("{gb}G"), mp_str.as_str()])
            .output()
            .map_err(|e| format!("truncate mp volume failed: {e}"))?;
        if !trunc.status.success() {
            return Err(String::from_utf8_lossy(&trunc.stderr).trim().to_string());
        }
        let mkfs = Command::new("mkfs.ext4")
            .args(["-q", "-F", "-m", "1", mp_str.as_str()])
            .output()
            .map_err(|e| format!("mkfs.ext4 mp volume failed: {e}"))?;
        if !mkfs.status.success() {
            let _ = fs::remove_file(&mp_raw);
            return Err(String::from_utf8_lossy(&mkfs.stderr).trim().to_string());
        }
        if lines.iter().any(|l| l.trim().starts_with("lxc.idmap")) {
            if let Ok(mounted) = crate::workdir::MountedVolume::mount(&mp_str, "", "loop") {
                let _ = std::os::unix::fs::lchown(mounted.base(), Some(100_000), Some(100_000));
            }
        }
        lines.push(format!("lxc.mount.entry = {mp_str} {mp_rel} ext4 loop,create=dir 0 0"));
    }
    if let Some(ord) = req.startup_order {
        lines.retain(|l| !l.trim().starts_with("# timely-order:"));
        lines.push(format!("# timely-order: {ord}"));
    }
    if let Some(v) = req.vlan {
        lines.retain(|l| !l.trim().starts_with("# timely-vlan:"));
        if (1..=4094).contains(&v) {
            lines.push(format!("# timely-vlan: {v}"));
        }
    }
    if let Some(r) = req.rate_mbps {
        lines.retain(|l| !l.trim().starts_with("# timely-rate:"));
        if r > 0 {
            lines.push(format!("# timely-rate: {}", r.min(100_000)));
        }
    }
    if let Some(tags) = &req.tags {
        lines.retain(|l| !l.trim().starts_with("# timely-tags:"));
        let clean_tags: Vec<String> = tags.iter().filter_map(|t| sanitize_tag(t).ok()).collect();
        if !clean_tags.is_empty() {
            lines.push(format!("# timely-tags: {}", clean_tags.join(",")));
        }
    }
    if let Some(tty) = req.tty {
        lines.retain(|l| !l.trim().starts_with("lxc.tty.max"));
        lines.push(format!("lxc.tty.max = {}", tty.clamp(0, 6)));
    }
    if let Some(ref ep) = req.entrypoint {
        let ep_clean = ep.trim();
        if ep_clean.contains('\n') {
            return Err("Invalid entrypoint".into());
        }
        lines.retain(|l| !l.trim().starts_with("lxc.init.cmd"));
        if !ep_clean.is_empty() && ep_clean != "/sbin/init" {
            lines.push(format!("lxc.init.cmd = {ep_clean}"));
        }
    }
    if let Some(ref envs) = req.env_vars {
        lines.retain(|l| !matches!(l.split('=').next().map(str::trim), Some("lxc.environment" | "lxc.environment.runtime")));
        for kv in envs {
            let t = kv.trim();
            if t.contains('=') && !t.contains('\n') && !t.contains('\0') {
                lines.push(format!("lxc.environment = {t}"));
            }
        }
    }
    if let Some(rm_idx) = req.remove_mount_idx {
        let mut cur_mp = 0usize;
        let mut removed_vol: Option<String> = None;
        lines.retain(|l| {
            if l.trim().starts_with("lxc.mount.entry") {
                if let Some((_, val)) = l.split_once('=') {
                    let v = val.trim();
                    if v.starts_with("/dev/") {
                        return true;
                    }
                    let keep = cur_mp != rm_idx;
                    if !keep {
                        if let Some(src) = v.split_whitespace().next() {
                            if src.starts_with('/') && src.ends_with(".raw") && src.contains("-mp") {
                                removed_vol = Some(src.to_string());
                            }
                        }
                    }
                    cur_mp += 1;
                    return keep;
                }
            }
            true
        });
        if let Some(vol) = removed_vol {
            if find_ct_pid(&clean).is_some() && crate::quota::limits_disk(&GuestRef::Ct(clean.clone(), None)) {
                return Err(format!("Stop the container '{clean}' before removing its volume"));
            }
            if find_ct_pid(&clean).is_none() {
                let _ = fs::remove_file(vol);
            }
        }
    }
    if let Some(rm_dev) = req.remove_device_idx {
        let mut cur_dev = 0usize;
        let mut removed_dri = false;
        lines.retain(|l| {
            if l.trim().starts_with("lxc.mount.entry") {
                if let Some((_, val)) = l.split_once('=') {
                    let v = val.trim();
                    if v.starts_with("/dev/") && !v.starts_with("/dev/fuse") {
                        let keep = cur_dev != rm_dev;
                        if !keep && v.starts_with("/dev/dri") {
                            removed_dri = true;
                        }
                        cur_dev += 1;
                        return keep;
                    }
                }
            }
            true
        });
        if removed_dri && !lines.iter().any(|l| l.contains("/dev/dri")) {
            lines.retain(|l| l.trim() != "lxc.cgroup2.devices.allow = c 226:* rwm");
        }
    }
    if let Some(ref hs) = req.hookscript {
        let valid_hs = crate::kvm::validate_hookscript(hs)?;
        lines.retain(|l| !l.trim().starts_with("# timely-hookscript:"));
        if !valid_hs.is_empty() {
            lines.push(format!("# timely-hookscript: {valid_hs}"));
        }
    }
    put_net_types_first(&mut lines);
    use_known_environment_key(&mut lines);
    crate::state::save_text(&cfg_path, &format!("{}\n", lines.join("\n")))?;

    // Live cgroup2 hot-apply when container is running (1:1 Proxmox online memory/cpu resize)
    if find_ct_pid(&clean).is_some() {
        let cg_dir = [
            format!("/sys/fs/cgroup/lxc.payload.{clean}"),
            format!("/sys/fs/cgroup/lxc/{clean}"),
        ]
        .into_iter()
        .find(|p| Path::new(p).is_dir());
        if let Some(cg) = cg_dir {
            for (k, v) in &updates {
                match *k {
                    "lxc.cgroup2.memory.max" => {
                        let mb = v.trim_end_matches('M').parse::<u64>().unwrap_or(128);
                        let _ = fs::write(format!("{cg}/memory.max"), format!("{}", mb.saturating_mul(1024 * 1024)));
                    }
                    "lxc.cgroup2.memory.swap.max" => {
                        let mb = v.trim_end_matches('M').parse::<u64>().unwrap_or(0);
                        let _ = fs::write(format!("{cg}/memory.swap.max"), format!("{}", mb.saturating_mul(1024 * 1024)));
                    }
                    "lxc.cgroup2.cpu.max" => {
                        let _ = fs::write(format!("{cg}/cpu.max"), v);
                    }
                    "lxc.cgroup2.cpu.weight" => {
                        let _ = fs::write(format!("{cg}/cpu.weight"), v);
                    }
                    _ => {}
                }
            }
        }
    }

    if req.ip_cidr.is_some()
        || req.gateway.is_some()
        || req.ipv6_cidr.is_some()
        || req.ipv6_gateway.is_some()
        || req.dns.is_some()
        || req.searchdomain.is_some()
        || req.hostname.is_some()
        || req.add_nic.is_some()
    {
        sync_ct_network_to_rootfs(&clean);
    }
    Ok(())
}

fn apply_rootfs_sync_at(
    root: &Path,
    hostname: Option<&str>,
    ip4: Option<&str>,
    gw4: Option<&str>,
    ip6: Option<&str>,
    gw6: Option<&str>,
    dns: Option<&str>,
    searchdomain: Option<&str>,
    extra_nics_net: &[(usize, Option<String>, Option<String>, Option<String>, Option<String>)],
    unpriv: bool,
    has_eth0: bool,
    gateway: Option<&str>,
) {
    const NETPLAN: &str = "etc/netplan/10-lxc.yaml";
    let owner = unpriv.then_some(100_000);
    let Some(disk) = Inside::open(root) else { return };
    let set = dns.map(str::trim).filter(|s| !s.is_empty() && !s.contains('\n'));
    let now = disk.read("etc/resolv.conf").unwrap_or_default();
    let fixed = [ip4, ip6].into_iter().flatten().any(|a| a.contains('/'));
    let (dns, in_file) = crate::private_net::resolvers_inside(gateway, set, fixed, &now);
    let dns = dns.as_deref();
    if has_eth0 {
        apply_ct_static_net_to_rootfs(root, ip4, gw4, ip6, gw6, dns);
    } else {
        disk.remove("etc/systemd/network", "05-timely-eth0.network");
    }
    if let Some(mut yaml) = disk.read(NETPLAN) {
        if !extra_nics_net.is_empty() {
            for (idx, e_ip4, e_gw4, e_ip6, e_gw6) in extra_nics_net {
                if e_ip4.is_some() || e_ip6.is_some() {
                    yaml.push_str(&format!("    eth{idx}:\n      dhcp4: false\n      dhcp6: false\n      addresses:\n"));
                    if let Some(v4) = e_ip4.as_deref().filter(|s| s.contains('/')) {
                        yaml.push_str(&format!("        - {v4}\n"));
                    }
                    if let Some(v6) = e_ip6.as_deref().filter(|s| s.contains('/')) {
                        yaml.push_str(&format!("        - {v6}\n"));
                    }
                    let has_g4 = e_gw4.as_deref().is_some_and(|s| !s.is_empty());
                    let has_g6 = e_gw6.as_deref().is_some_and(|s| !s.is_empty());
                    if has_g4 || has_g6 {
                        yaml.push_str("      routes:\n");
                        if let Some(g4) = e_gw4.as_deref().filter(|s| !s.is_empty()) {
                            yaml.push_str(&format!("        - to: default\n          via: {g4}\n"));
                        }
                        if let Some(g6) = e_gw6.as_deref().filter(|s| !s.is_empty()) {
                            yaml.push_str(&format!("        - to: \"::/0\"\n          via: {g6}\n"));
                        }
                    }
                }
            }
        }
        disk.write(NETPLAN, &yaml, None, owner);
    }
    if disk.is_dir("etc/systemd/network") {
        for (idx, e_ip4, e_gw4, e_ip6, e_gw6) in extra_nics_net {
            if e_ip4.is_some() || e_ip6.is_some() {
                let mut net = format!("[Match]\nName=eth{idx}\n\n[Network]\nDHCP=no\n");
                if let Some(v4) = e_ip4.as_deref().filter(|s| s.contains('/')) {
                    net.push_str(&format!("Address={v4}\n"));
                }
                if let Some(g4) = e_gw4.as_deref().filter(|s| !s.is_empty()) {
                    net.push_str(&format!("Gateway={g4}\n"));
                }
                if let Some(v6) = e_ip6.as_deref().filter(|s| s.contains('/')) {
                    net.push_str(&format!("Address={v6}\n"));
                }
                if let Some(g6) = e_gw6.as_deref().filter(|s| !s.is_empty()) {
                    net.push_str(&format!("Gateway={g6}\n"));
                }
                disk.write(&format!("etc/systemd/network/05-timely-eth{idx}.network"), &net, None, owner);
            }
        }
        let own = "etc/systemd/network/05-timely-eth0.network";
        if let Some(text) = disk.read(own) {
            disk.write(own, &text, None, owner);
        }
    }
    if disk.is_dir("etc") {
        if let Some(h) = hostname.map(str::trim).filter(|s| !s.is_empty() && !s.contains('\n')) {
            disk.write("etc/hostname", &format!("{h}\n"), None, owner);
        }
        let mut rconf = Vec::new();
        if let Some(sd) = searchdomain.map(str::trim).filter(|s| !s.is_empty() && !s.contains('\n')) {
            rconf.push(format!("search {sd}"));
        }
        if let Some(d) = dns.filter(|_| in_file || !rconf.is_empty()) {
            for s in d.split(|c: char| c == ',' || c.is_whitespace()).filter(|x| !x.is_empty()) {
                rconf.push(format!("nameserver {s}"));
            }
        }
        if !rconf.is_empty() {
            if gateway.is_some() {
                rconf.insert(0, crate::private_net::RESOLV_MARK.into());
            }
            disk.write("etc/resolv.conf", &format!("{}\n", rconf.join("\n")), None, owner);
        }
    }
}

pub fn sync_ct_network_to_rootfs(name: &str) {
    let Ok(clean) = sanitize_tag(name) else { return };
    let Ok(cfg) = fs::read_to_string(format!("/var/lib/lxc/{clean}/config")) else { return };
    let unpriv = cfg.lines().any(|l| l.trim().starts_with("lxc.idmap"));
    let mut rootfs_path = format!("/var/lib/lxc/{clean}/rootfs");
    let mut hostname: Option<String> = None;
    let mut ip4: Option<String> = None;
    let mut gw4: Option<String> = None;
    let mut ip6: Option<String> = None;
    let mut gw6: Option<String> = None;
    let mut dns: Option<String> = None;
    let mut searchdomain: Option<String> = None;
    let mut gateway: Option<String> = None;
    let mut extra_map: std::collections::BTreeMap<usize, (Option<String>, Option<String>, Option<String>, Option<String>)> =
        std::collections::BTreeMap::new();
    for line in cfg.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("# timely-dns:") {
            let v = rest.trim();
            if !v.is_empty() {
                dns = Some(v.to_string());
            }
            continue;
        }
        if let Some(rest) = t.strip_prefix("# timely-searchdomain:") {
            let v = rest.trim();
            if !v.is_empty() {
                searchdomain = Some(v.to_string());
            }
            continue;
        }
        if let Some((k, v)) = t.split_once('=') {
            let val = v.trim().to_string();
            let key = k.trim();
            match key {
                "lxc.rootfs.path" if !val.is_empty() => {
                    rootfs_path = val
                        .strip_prefix("dir:")
                        .or_else(|| val.strip_prefix("loop:"))
                        .unwrap_or(&val)
                        .to_string();
                }
                "lxc.uts.name" if !val.is_empty() => hostname = Some(val),
                "lxc.net.0.link" => gateway = crate::private_net::gateway_of(&val),
                "lxc.net.0.ipv4.address" if !val.is_empty() => ip4 = Some(val),
                "lxc.net.0.ipv4.gateway" if !val.is_empty() => gw4 = Some(val),
                "lxc.net.0.ipv6.address" if !val.is_empty() => ip6 = Some(val),
                "lxc.net.0.ipv6.gateway" if !val.is_empty() => gw6 = Some(val),
                _ if key.starts_with("lxc.net.") && !val.is_empty() => {
                    if let Some((idx_s, fld)) = key.strip_prefix("lxc.net.").and_then(|r| r.split_once('.')) {
                        if let Ok(idx) = idx_s.parse::<usize>() {
                            if (1..=7).contains(&idx) {
                                let ent = extra_map.entry(idx).or_insert((None, None, None, None));
                                match fld {
                                    "ipv4.address" => ent.0 = Some(val),
                                    "ipv4.gateway" => ent.1 = Some(val),
                                    "ipv6.address" => ent.2 = Some(val),
                                    "ipv6.gateway" => ent.3 = Some(val),
                                    _ => {}
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    let extra_vec: Vec<(usize, Option<String>, Option<String>, Option<String>, Option<String>)> =
        extra_map.into_iter().map(|(i, (a, b, c, d))| (i, a, b, c, d)).collect();
    let has_eth0 = parse_ct_net_mode_from_str(&cfg) != "none";
    if rootfs_path.ends_with(".raw") {
        if !is_ct_running_live(&clean) {
            wait_loop_detached(&rootfs_path);
        }
        let attached = find_loop_for_file(&rootfs_path).is_some();
        if attached || !Path::new(&rootfs_path).exists() {
            return;
        }
        let _ = Command::new("modprobe").arg("loop").status();
        if let Ok(mounted) = crate::workdir::MountedVolume::mount(&rootfs_path, "", "loop") {
            apply_rootfs_sync_at(
                mounted.base(),
                hostname.as_deref(),
                ip4.as_deref(),
                gw4.as_deref(),
                ip6.as_deref(),
                gw6.as_deref(),
                dns.as_deref(),
                searchdomain.as_deref(),
                &extra_vec,
                unpriv,
                has_eth0,
                gateway.as_deref(),
            );
        }
    } else if Path::new(&rootfs_path).is_dir() {
        apply_rootfs_sync_at(
            Path::new(&rootfs_path),
            hostname.as_deref(),
            ip4.as_deref(),
            gw4.as_deref(),
            ip6.as_deref(),
            gw6.as_deref(),
            dns.as_deref(),
            searchdomain.as_deref(),
            &extra_vec,
            unpriv,
            has_eth0,
            gateway.as_deref(),
        );
    }
}

struct ResizeLockGuard(String);

impl Drop for ResizeLockGuard {
    fn drop(&mut self) {
        if let Some(m) = RESIZE_LOCKS.get() {
            if let Ok(mut set) = m.lock() {
                set.remove(&self.0);
            }
        }
    }
}

static RESIZE_LOCKS: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();

/// With owners, ACLs, hard links and extended attributes. tar only restores
/// `user.*` of the latter if it is not told otherwise, and programs like ping
/// lost their capabilities.
pub fn copy_rootfs_tree(src: &str, dst: &str) -> Result<(), String> {
    if src.contains('\'') || dst.contains('\'') {
        return Err("Invalid rootfs path".into());
    }
    let pipe = format!(
        "set -o pipefail; tar --numeric-owner --acls --xattrs --xattrs-include='*' --sparse -C '{src}' -cf - . | tar --numeric-owner --acls --xattrs --xattrs-include='*' -C '{dst}' -xpf -"
    );
    let tar_out = Command::new("bash").args(["-c", &pipe]).output();
    if let Ok(o) = tar_out {
        if o.status.success() {
            return Ok(());
        }
    }
    let cp = Command::new("cp")
        .args(["-a", &format!("{src}/."), dst])
        .output()
        .map_err(|e| format!("cp rootfs failed: {e}"))?;
    if !cp.status.success() {
        return Err(String::from_utf8_lossy(&cp.stderr).trim().to_string());
    }
    Ok(())
}

pub fn compute_ct_target_gb(
    cur_gb: u64,
    used_gb: u64,
    req_gb: u64,
    exact: bool,
    is_dir: bool,
) -> Result<u64, String> {
    let r = req_gb.clamp(1, 4096);
    if exact {
        let min_safe = used_gb.saturating_add(1).max(2);
        if r < min_safe {
            return Err(format!(
                "Target size ({r} GiB) must be at least {min_safe} GiB (used: {used_gb} GiB + 1 GiB safety headroom)"
            ));
        }
        Ok(r)
    } else {
        let base = if is_dir { used_gb.max(1) } else { cur_gb.max(1) };
        Ok(base.saturating_add(r).clamp(2, 4096))
    }
}

fn storage_root_of(path: &str) -> std::path::PathBuf {
    crate::storage_pools::list_pools()
        .into_iter()
        .filter(|p| !p.mountpoint.is_empty() && Path::new(&p.mountpoint).is_absolute() && Path::new(path).starts_with(&p.mountpoint))
        .max_by_key(|p| p.mountpoint.len())
        .map(|p| std::path::PathBuf::from(p.mountpoint))
        .filter(|root| root != Path::new("/"))
        .unwrap_or_else(|| Path::new(DATA_ROOT).to_path_buf())
}

/// Give a container whose rootfs is a directory an image. The settings change
/// after the copy was compared with the original, so an interruption at any
/// time leaves a container that starts. The directory is still there then.
fn move_rootfs_into_image(name: &str, rootfs: &str, image: &Path, size_gb: u64) -> Result<(), String> {
    let cfg_path = format!("/var/lib/lxc/{name}/config");
    let cfg = fs::read_to_string(&cfg_path).map_err(|e| format!("{cfg_path}: {e}"))?;
    let spec = cfg.lines().find_map(|l| l.trim().strip_prefix("lxc.rootfs.path")?.trim_start().strip_prefix('=').map(str::trim)).unwrap_or("");
    if spec.strip_prefix("dir:").unwrap_or(spec) != rootfs {
        return Err(format!("The rootfs of '{name}' is '{spec}'. Only a plain directory can be converted"));
    }
    crate::ct_image::from_dir_checked(Path::new(rootfs), image, size_gb)?;
    let lines: Vec<String> = cfg
        .lines()
        .map(|l| if l.trim().starts_with("lxc.rootfs.path") { format!("lxc.rootfs.path = loop:{}", image.display()) } else { l.to_string() })
        .collect();
    crate::state::save_text(&cfg_path, &format!("{}\n", lines.join("\n"))).inspect_err(|_| {
        let _ = fs::remove_file(image);
    })
}

pub fn resize_ct_disk(name: &str, add_gb: u64) -> Result<String, String> {
    resize_ct_disk_opts(name, add_gb, "add")
}

fn resize_ct_disk_opts(name: &str, size_gb: u64, mode: &str) -> Result<String, String> {
    resize_ct_volume_opts(name, None, size_gb, mode)
}

pub fn resize_ct_volume_opts(
    name: &str,
    volume: Option<&str>,
    size_gb: u64,
    mode: &str,
) -> Result<String, String> {
    let clean = sanitize_tag(name)?;
    {
        let locks = RESIZE_LOCKS.get_or_init(|| Mutex::new(HashSet::new()));
        let mut guard = locks.lock().map_err(|_| "Resize lock poisoned".to_string())?;
        if !guard.insert(clean.clone()) {
            return Err(format!("Disk resize already in progress for CT '{clean}': wait for current operation to finish"));
        }
    }
    let _resize_guard = ResizeLockGuard(clean.clone());
    let vol = volume.map(str::trim).filter(|s| !s.is_empty() && *s != "rootfs");
    if let Some(mp_tag) = vol {
        let (_, _, _, _, _, _, _, _, _, mounts, _, _, _, _) = read_ct_config_meta(&clean);
        let (_, _, _, _, _, mp_vols) = read_ct_pve_meta(&clean, &mounts);
        let matched = mp_vols
            .into_iter()
            .find(|row| row.split('|').next() == Some(mp_tag))
            .ok_or_else(|| format!("Volume '{mp_tag}' not found on CT '{clean}'"))?;
        let raw_path = matched.split('|').nth(1).unwrap_or("").to_string();
        return resize_raw_loop_image(&clean, mp_tag, &raw_path, size_gb, mode.eq_ignore_ascii_case("set"));
    }
    let exact = mode.eq_ignore_ascii_case("set");

    let (_, _, _, _, _, _, _, _, _, _, _, _, _, rootfs_path) = read_ct_config_meta(&clean);

    // Native ZFS subvol resize via zfs refquota when rootfs sits on a ZFS dataset.
    if !rootfs_path.ends_with(".raw") {
        if let Some(zfs_ds) = zfs_dataset_for_mountpoint(&rootfs_path) {
            let cur_gb = read_ct_disk_usage(&rootfs_path).0.max(1);
            let used_gb = cached_dir_usage_bytes(&rootfs_path)
                .unwrap_or(0)
                .div_ceil(1024 * 1024 * 1024)
                .max(1);
            let target_gb = compute_ct_target_gb(cur_gb, used_gb, size_gb, exact, false)?;
            let _room = crate::quota::more_disk(&GuestRef::Ct(clean.clone(), None), target_gb.saturating_sub(cur_gb))?;
            let out = Command::new("zfs")
                .args(["set", &format!("refquota={target_gb}G"), &zfs_ds])
                .output()
                .map_err(|e| format!("zfs set refquota failed: {e}"))?;
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
            }
            return Ok(format!(
                "Resized ZFS subvol '{zfs_ds}' for CT '{clean}' to {target_gb} GiB"
            ));
        }
    }

    // If CT currently uses directory rootfs (e.g. older restore), convert to a resizable .raw loop image when stopped
    if !rootfs_path.ends_with(".raw") {
        if !Path::new(&rootfs_path).exists() {
            return Err(format!("Container rootfs not found at {rootfs_path}"));
        }
        let running = Command::new("lxc-info")
            .args(["-n", &clean, "-sH"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().eq_ignore_ascii_case("RUNNING"))
            .unwrap_or(false);
        if running {
            return Err(format!(
                "CT '{clean}' uses directory rootfs. Stop CT first to convert & resize it into a .raw disk image."
            ));
        }
        let used_bytes = cached_dir_usage_bytes(&rootfs_path).unwrap_or(0);
        let used_gb = used_bytes.div_ceil(1024 * 1024 * 1024).max(1);
        let target_gb = compute_ct_target_gb(0, used_gb, size_gb, exact, true)?;
        let _room = crate::quota::more_disk(&GuestRef::Ct(clean.clone(), None), target_gb.saturating_sub(used_gb))?;
        // On the storage the container is on already.
        let raw_img = storage_root_of(&rootfs_path).join("images").join(format!("ct-{clean}.raw"));
        move_rootfs_into_image(&clean, &rootfs_path, &raw_img, target_gb)?;
        let _ = fs::remove_dir_all(&rootfs_path);
        return Ok(format!(
            "Converted CT '{clean}' to resizable {target_gb} GiB .raw disk ({used_gb} GiB used)"
        ));
    }

    if !Path::new(&rootfs_path).exists() {
        return Err(format!("CT loop disk image not found at {rootfs_path}"));
    }

    let (cur_gb, used_bytes, _) = read_ct_disk_usage(&rootfs_path);
    let cur_gb = cur_gb.max(1);
    let used_gb = used_bytes.div_ceil(1024 * 1024 * 1024).max(1);
    let target_gb = compute_ct_target_gb(cur_gb, used_gb, size_gb, exact, false)?;
    let _room = crate::quota::more_disk(&GuestRef::Ct(clean.clone(), None), target_gb.saturating_sub(cur_gb))?;
    if target_gb == cur_gb {
        return Ok(format!("CT '{clean}' disk is already {cur_gb} GiB"));
    }

    let active_loop = active_ct_loop_device(&clean, &rootfs_path);

    if target_gb < cur_gb {
        // Safe offline ext4 shrink: requires CT stopped & loop detached; shrink filesystem FIRST, then truncate file
        let running = is_ct_running_live(&clean);
        if running || active_loop.is_some() {
            return Err(format!(
                "Stop CT '{clean}' first before shrinking disk from {cur_gb} GiB to {target_gb} GiB"
            ));
        }
        let fsck = Command::new("e2fsck")
            .args(["-f", "-y", &rootfs_path])
            .output()
            .map_err(|e| format!("e2fsck failed: {e}"))?;
        let fsck_code = fsck.status.code().unwrap_or(8);
        if fsck_code >= 4 {
            return Err(format!(
                "e2fsck reported filesystem errors (exit {fsck_code}): {}",
                String::from_utf8_lossy(&fsck.stderr).trim()
            ));
        }
        let r = Command::new("resize2fs")
            .args([&rootfs_path, &format!("{target_gb}G")])
            .output()
            .map_err(|e| format!("resize2fs shrink failed: {e}"))?;
        if !r.status.success() {
            return Err(String::from_utf8_lossy(&r.stderr).trim().to_string());
        }
        let trunc = Command::new("truncate")
            .args(["-s", &format!("{target_gb}G"), &rootfs_path])
            .output()
            .map_err(|e| format!("truncate shrink failed: {e}"))?;
        if !trunc.status.success() {
            return Err(String::from_utf8_lossy(&trunc.stderr).trim().to_string());
        }
        return Ok(format!(
            "Shrunk CT '{clean}' disk safely from {cur_gb} GiB to {target_gb} GiB"
        ));
    }

    // Grow .raw sparse image; if attached to a live loop device, grow online with losetup -c + resize2fs
    let out = Command::new("truncate")
        .args(["-s", &format!("{target_gb}G"), &rootfs_path])
        .output()
        .map_err(|e| format!("truncate failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }

    if let Some(loop_dev) = active_loop {
        if let Err(e) = online_resize_loop_ext4(&loop_dev) {
            let _ = Command::new("truncate").args(["-s", &format!("{cur_gb}G"), &rootfs_path]).status();
            return Err(e);
        }
        return Ok(format!(
            "Resized running CT '{clean}' disk online from {cur_gb} GiB to {target_gb} GiB"
        ));
    }

    let _ = Command::new("e2fsck").args(["-f", "-p", &rootfs_path]).output();
    let r = Command::new("resize2fs")
        .arg(&rootfs_path)
        .output()
        .map_err(|e| format!("resize2fs failed: {e}"))?;
    if !r.status.success() {
        return Err(String::from_utf8_lossy(&r.stderr).trim().to_string());
    }
    Ok(format!(
        "Resized CT '{clean}' disk from {cur_gb} GiB to {target_gb} GiB"
    ))
}

pub(crate) fn find_loop_for_file(img_path: &str) -> Option<String> {
    Command::new("losetup")
        .args(["-j", img_path, "-O", "NAME", "--noheadings"])
        .output()
        .ok()
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .next()
                .map(|s| s.trim().to_string())
                .filter(|s| s.starts_with("/dev/loop"))
        })
}

pub fn is_ct_running_live(clean: &str) -> bool {
    find_ct_pid(clean).is_some()
        || Command::new("lxc-info")
            .args(["-n", clean, "-sH"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().eq_ignore_ascii_case("RUNNING"))
            .unwrap_or(false)
}

/// Wait briefly for kernel autoclear teardown of a stopped CT's `.raw` loop device.
fn wait_loop_detached(img_path: &str) {
    if !img_path.ends_with(".raw") {
        return;
    }
    for attempt in 0..20 {
        let Some(dev) = find_loop_for_file(img_path) else {
            return;
        };
        if attempt >= 5 {
            let _ = Command::new("losetup").args(["-d", &dev]).status();
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

fn active_ct_loop_device(clean: &str, img_path: &str) -> Option<String> {
    if !is_ct_running_live(clean) {
        wait_loop_detached(img_path);
        return find_loop_for_file(img_path);
    }
    let dev = find_loop_for_file(img_path)?;
    let size = Command::new("blockdev")
        .args(["--getsize64", &dev])
        .output()
        .ok()
        .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<u64>().ok())
        .unwrap_or(0);
    if size > 0 { Some(dev) } else { None }
}

fn online_resize_loop_ext4(loop_dev: &str) -> Result<(), String> {
    let _ = Command::new("losetup").args(["-c", loop_dev]).status();
    let direct = Command::new("resize2fs")
        .arg(loop_dev)
        .output()
        .map_err(|e| format!("online resize2fs failed: {e}"))?;
    if direct.status.success() {
        return Ok(());
    }
    // Container loop mounts often live only in the container's mount namespace, so expose a host vfsmount briefly.
    #[cfg(unix)]
    let tmp_base = {
        use std::os::unix::fs::PermissionsExt;
        let base = std::path::PathBuf::from("/run/timely/tmp");
        fs::create_dir_all(&base).map_err(|e| e.to_string())?;
        let _ = fs::set_permissions(&base, fs::Permissions::from_mode(0o700));
        base
    };
    #[cfg(not(unix))]
    let tmp_base = std::env::temp_dir();
    let mnt = tmp_base.join(format!("resize-{}", crate::auth::random_hex(6)));
    fs::create_dir_all(&mnt).map_err(|e| format!("create resize mountpoint failed: {e}"))?;
    let mnt_s = mnt.to_string_lossy().to_string();
    let mnt_out = Command::new("mount")
        .args([loop_dev, &mnt_s])
        .output()
        .map_err(|e| {
            let _ = fs::remove_dir(&mnt);
            format!("resize mount failed: {e}")
        })?;
    if !mnt_out.status.success() {
        let _ = fs::remove_dir(&mnt);
        let d_err = String::from_utf8_lossy(&direct.stderr).trim().to_string();
        let m_err = String::from_utf8_lossy(&mnt_out.stderr).trim().to_string();
        return Err(format!("{d_err}; host mount fallback failed: {m_err}"));
    }
    let res = Command::new("resize2fs")
        .arg(loop_dev)
        .output()
        .map_err(|e| format!("online resize2fs failed: {e}"));
    let _ = Command::new("umount").arg(&mnt_s).status();
    let _ = fs::remove_dir(&mnt);
    let out = res?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(())
}

fn resize_raw_loop_image(clean: &str, label: &str, img_path: &str, size_gb: u64, exact: bool) -> Result<String, String> {
    if !Path::new(img_path).exists() {
        return Err(format!("CT volume {label} not found at {img_path}"));
    }
    let (cur_gb, used_bytes, _) = read_ct_disk_usage(img_path);
    let cur_gb = cur_gb.max(1);
    let used_gb = used_bytes.div_ceil(1024 * 1024 * 1024).max(1);
    let target_gb = compute_ct_target_gb(cur_gb, used_gb, size_gb, exact, false)?;
    let _room = crate::quota::more_disk(&GuestRef::Ct(clean.to_string(), None), target_gb.saturating_sub(cur_gb))?;
    if target_gb == cur_gb {
        return Ok(format!("CT '{clean}' {label} is already {cur_gb} GiB"));
    }
    let active_loop = active_ct_loop_device(clean, img_path);
    if target_gb < cur_gb {
        if find_ct_pid(clean).is_some() || active_loop.is_some() {
            return Err(format!("Stop CT '{clean}' before shrinking {label} from {cur_gb} GiB to {target_gb} GiB"));
        }
        let fsck = Command::new("e2fsck").args(["-f", "-y", img_path]).output().map_err(|e| e.to_string())?;
        if !matches!(fsck.status.code(), Some(0) | Some(1)) {
            return Err(format!(
                "e2fsck failed before shrink ({}): {}",
                fsck.status,
                String::from_utf8_lossy(&fsck.stderr).trim()
            ));
        }
        let r = Command::new("resize2fs").args([img_path, &format!("{target_gb}G")]).output().map_err(|e| e.to_string())?;
        if !r.status.success() { return Err(String::from_utf8_lossy(&r.stderr).trim().to_string()); }
        let t = Command::new("truncate").args(["-s", &format!("{target_gb}G"), img_path]).output().map_err(|e| e.to_string())?;
        if !t.status.success() { return Err(String::from_utf8_lossy(&t.stderr).trim().to_string()); }
        return Ok(format!("Shrunk CT '{clean}' {label} from {cur_gb} GiB to {target_gb} GiB"));
    }
    let t = Command::new("truncate").args(["-s", &format!("{target_gb}G"), img_path]).output().map_err(|e| e.to_string())?;
    if !t.status.success() { return Err(String::from_utf8_lossy(&t.stderr).trim().to_string()); }
    if let Some(loop_dev) = active_loop {
        if let Err(e) = online_resize_loop_ext4(&loop_dev) {
            let _ = Command::new("truncate").args(["-s", &format!("{cur_gb}G"), img_path]).status();
            return Err(e);
        }
    } else {
        let fsck = Command::new("e2fsck").args(["-f", "-p", img_path]).output().map_err(|e| e.to_string())?;
        if !matches!(fsck.status.code(), Some(0) | Some(1)) {
            return Err(format!(
                "e2fsck failed before resize ({}): {}",
                fsck.status,
                String::from_utf8_lossy(&fsck.stderr).trim()
            ));
        }
        let r = Command::new("resize2fs").arg(img_path).output().map_err(|e| e.to_string())?;
        if !r.status.success() { return Err(String::from_utf8_lossy(&r.stderr).trim().to_string()); }
    }
    Ok(format!("Resized CT '{clean}' {label} from {cur_gb} GiB to {target_gb} GiB"))
}

/// A line that gives a container something of the host: a directory, a device,
/// a script, or a disk that is not only its own.
fn shares_with_host(line: &str, name: &str) -> bool {
    let line = line.trim();
    if line.strip_prefix("# timely-hookscript:").is_some_and(|h| !h.trim().is_empty()) {
        return true;
    }
    let Some((key, value)) = line.split_once('=').filter(|_| !line.starts_with('#')) else { return false };
    let (key, value) = (key.trim(), value.trim());
    let own_disk = |path: &str| {
        let file = Path::new(path).file_name().and_then(|f| f.to_str()).unwrap_or("");
        file == format!("ct-{name}.raw") || file.starts_with(&format!("ct-{name}-mp")) && file.ends_with(".raw")
    };
    match key {
        "lxc.rootfs.path" => !value.strip_prefix("loop:").is_some_and(own_disk),
        "lxc.mount.entry" => {
            let source = value.split_whitespace().next().unwrap_or("");
            let of_the_panel = Path::new(source).starts_with(DMI_DIR) && !source.contains("..");
            source.starts_with('/') && source != "/dev/fuse" && !own_disk(source) && !of_the_panel
        }
        _ => key == "lxc.mount.fstab" || key.starts_with("lxc.hook."),
    }
}

/// Its first interface goes to this bridge.
pub(crate) fn connect_to(lines: &mut Vec<String>, bridge: &str) {
    let mode = if crate::network::is_nat_bridge(bridge) { "nat" } else { "bridge" };
    lines.retain(|l| !["lxc.net.0.link", "lxc.net.0.type", "lxc.net.0.name", "lxc.net.0.flags", "# timely-net-mode:", "# timely-vlan:"].iter().any(|k| l.trim().starts_with(k)));
    lines.push(format!("# timely-net-mode: {mode}"));
    for (key, value) in [("type", "veth"), ("name", "eth0"), ("flags", "up"), ("link", bridge)] {
        lines.push(format!("lxc.net.0.{key} = {value}"));
    }
    put_net_types_first(lines);
}

pub fn clone_container(src: &str, dst: &str) -> Result<String, String> {
    clone_container_opts(src, dst, None, None, None, &Place::default())
}

pub fn clone_container_opts(
    src: &str,
    dst: &str,
    target_id: Option<u32>,
    target_storage: Option<&str>,
    bridge: Option<&str>,
    place: &Place,
) -> Result<String, String> {
    let s = sanitize_tag(src)?;
    let d = sanitize_tag(dst)?;
    let target_storage = place.storage(target_storage)?;
    let target_storage = target_storage.as_deref();
    let bridge = bridge.map(str::trim).filter(|b| !b.is_empty());
    if let Some(bridge) = bridge {
        crate::known::bridge(bridge)?;
    }
    if place.is_limited() {
        let mut lines: Vec<String> = fs::read_to_string(format!("/var/lib/lxc/{s}/config")).unwrap_or_default().lines().map(String::from).collect();
        if let Some(line) = lines.iter().find(|l| shares_with_host(l, &s)) {
            return Err(format!("Permission denied: only an Administrator or PVEAdmin can clone '{s}', which has '{}'", line.trim()));
        }
        if let Some(bridge) = bridge {
            connect_to(&mut lines, bridge);
        }
        place.check_ct_config(&lines.join("\n"))?;
    }
    crate::storage_pools::require_mounted(target_storage)?;
    crate::foreign::ensure_ct(&s)?;
    let dst_dir = format!("/var/lib/lxc/{d}");
    if Path::new(&dst_dir).exists() {
        return Err(format!("Container '{d}' already exists"));
    }
    if let Some(storage) = target_storage.map(str::trim).filter(|s| !s.is_empty()) {
        crate::known::storage(storage)?;
    }
    let new = crate::new_guest::claim_ct(&d, target_id)?;
    let new_id = new.id;
    let joined = place.join(GuestRef::Ct(d.clone(), Some(new_id)), crate::quota::of_copy(&s, place.limits_memory()))?;
    let settings = |lines: &[String]| {
        let text = format!("{}\n", lines.join("\n"));
        if place.limits_memory() { crate::quota::with_swap_limit(text) } else { text }
    };
    let (_, _, _, _, _, _, _, _, _, _, _, _, _, src_rootfs) = read_ct_config_meta(&s);
    if src_rootfs.ends_with(".raw") && Path::new(&src_rootfs).exists() {
        if find_ct_pid(&s).is_some() {
            return Err(format!("Stop CT '{s}' first before cloning its .raw disk"));
        }
        let images_dir = crate::storage_pools::pool_root(target_storage).join("images");
        fs::create_dir_all(&images_dir).map_err(|e| e.to_string())?;
        let dst_raw = images_dir.join(format!("ct-{d}.raw"));
        let dst_raw_str = dst_raw.to_string_lossy().to_string();
        let cp = Command::new("cp")
            .args(["--reflink=auto", "--sparse=always", &src_rootfs, &dst_raw_str])
            .output();
        if !matches!(cp, Ok(ref o) if o.status.success()) {
            fs::copy(&src_rootfs, &dst_raw).map_err(|e| format!("copy .raw disk failed: {e}"))?;
        }
        fs::create_dir_all(&dst_dir).map_err(|e| format!("mkdir dst ct failed: {e}"))?;
        let (_, _, _, _, _, _, _, _, _, src_mounts, _, _, _, _) = read_ct_config_meta(&s);
        let (_, _, _, _, _, src_mps) = read_ct_pve_meta(&s, &src_mounts);
        let raw_cfg = fs::read_to_string(format!("/var/lib/lxc/{s}/config")).unwrap_or_default();
        let mut lines: Vec<String> = raw_cfg
            .lines()
            .filter(|l| {
                let t = l.trim();
                t != "# timely-template"
                    && t != "# timely-protection: 1"
                    && !t.starts_with("lxc.uts.name")
                    && !t.starts_with("lxc.rootfs.path")
            })
            .map(String::from)
            .collect();
        for row in src_mps {
            let cols: Vec<&str> = row.split('|').collect();
            if cols.len() >= 2 {
                let mp_tag = cols[0];
                let src_mp_raw = cols[1];
                if Path::new(src_mp_raw).is_file() {
                    let dst_mp_raw = images_dir.join(format!("ct-{d}-{mp_tag}.raw"));
                    let dst_mp_str = dst_mp_raw.to_string_lossy().to_string();
                    let cp_mp = Command::new("cp")
                        .args(["--reflink=auto", "--sparse=always", src_mp_raw, &dst_mp_str])
                        .output();
                    if !matches!(cp_mp, Ok(ref o) if o.status.success()) {
                        let _ = fs::copy(src_mp_raw, &dst_mp_raw);
                    }
                    for l in &mut lines {
                        if l.contains(src_mp_raw) {
                            *l = l.replace(src_mp_raw, &dst_mp_str);
                        }
                    }
                }
            }
        }
        lines.push(format!("lxc.uts.name = {d}"));
        lines.push(format!("lxc.rootfs.path = loop:{dst_raw_str}"));
        if let Some(bridge) = bridge {
            connect_to(&mut lines, bridge);
        }
        own_identity(&mut lines, &d, new_id, true);
        crate::state::save_text(format!("{dst_dir}/config"), &settings(&lines))?;
        sync_ct_network_to_rootfs(&d);
        joined.keep();
        return Ok(format!("Cloned .raw CT '{s}' to '{d}' (ID {new_id})"));
    }

    let out = Command::new("lxc-copy")
        .args(["-n", &s, "-N", &d])
        .output()
        .map_err(|e| format!("lxc-copy failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    // Strip template marker & assign unique CTID on clone
    let cfg_path = format!("{dst_dir}/config");
    if let Ok(cfg) = fs::read_to_string(&cfg_path) {
        let mut cleaned: Vec<String> = cfg
            .lines()
            .filter(|l| !matches!(l.trim(), "# timely-template" | "# timely-protection: 1"))
            .map(String::from)
            .collect();
        if let Some(bridge) = bridge {
            connect_to(&mut cleaned, bridge);
        }
        own_identity(&mut cleaned, &d, new_id, true);
        crate::state::save_text(&cfg_path, &settings(&cleaned)).unwrap_or_else(|e| eprintln!("{e}"));
    }
    joined.keep();
    Ok(format!("Cloned CT '{s}' to '{d}' (ID {new_id})"))
}

pub fn move_ct_volume(name: &str, target_storage: &str) -> Result<String, String> {
    move_ct_volume_opts(name, None, target_storage, true)
}

pub fn move_ct_volume_opts(
    name: &str,
    volume: Option<&str>,
    target_storage: &str,
    delete_source: bool,
) -> Result<String, String> {
    let clean = sanitize_tag(name)?;
    crate::storage_pools::require_mounted(Some(target_storage))?;
    if find_ct_pid(&clean).is_some() {
        return Err(format!("Stop CT '{clean}' first before moving volume"));
    }
    let vol = volume.map(str::trim).filter(|s| !s.is_empty() && *s != "rootfs");
    if let Some(mp_tag) = vol {
        let (_, _, _, _, _, _, _, _, _, mounts, _, _, _, _) = read_ct_config_meta(&clean);
        let (_, _, _, _, _, mp_vols) = read_ct_pve_meta(&clean, &mounts);
        let matched = mp_vols
            .into_iter()
            .find(|row| row.split('|').next() == Some(mp_tag))
            .ok_or_else(|| format!("Volume '{mp_tag}' not found on CT '{clean}'"))?;
        let src_raw = matched.split('|').nth(1).unwrap_or("").to_string();
        let fname = Path::new(&src_raw).file_name().and_then(|s| s.to_str()).ok_or("Invalid mountpoint path")?;
        let target_images = crate::storage_pools::pool_root(Some(target_storage)).join("images");
        fs::create_dir_all(&target_images).map_err(|e| format!("mkdir target images failed: {e}"))?;
        let dst_raw = target_images.join(fname);
        let dst_str = dst_raw.to_string_lossy().to_string();
        if src_raw == dst_str {
            return Ok(format!("CT '{clean}' {mp_tag} is already on '{target_storage}'"));
        }
        let cp = Command::new("cp").args(["--reflink=auto", "--sparse=always", &src_raw, &dst_str]).output();
        if !matches!(cp, Ok(ref o) if o.status.success()) {
            fs::copy(&src_raw, &dst_raw).map_err(|e| format!("copy {mp_tag} failed: {e}"))?;
        }
        let cfg_path = format!("/var/lib/lxc/{clean}/config");
        let cfg = fs::read_to_string(&cfg_path).map_err(|e| e.to_string())?;
        let updated = cfg.replace(&src_raw, &dst_str);
        crate::state::save_text(&cfg_path, &updated)?;
        if delete_source {
            let _ = fs::remove_file(&src_raw);
        }
        return Ok(format!("Moved CT '{clean}' {mp_tag} to '{target_storage}' ({dst_str})"));
    }
    let (_, _, _, _, _, _, _, _, _, _, _, _, _, src_rootfs) = read_ct_config_meta(&clean);
    let target_images = crate::storage_pools::pool_root(Some(target_storage)).join("images");
    fs::create_dir_all(&target_images).map_err(|e| format!("mkdir target images failed: {e}"))?;
    let dst_raw = target_images.join(format!("ct-{clean}.raw"));
    let dst_str = dst_raw.to_string_lossy().to_string();

    if src_rootfs.ends_with(".raw") {
        if src_rootfs == dst_str {
            return Ok(format!("CT '{clean}' volume is already on '{target_storage}'"));
        }
        if !Path::new(&src_rootfs).exists() {
            return Err(format!("Source CT volume {src_rootfs} not found"));
        }
        let cp = Command::new("cp")
            .args(["--reflink=auto", "--sparse=always", &src_rootfs, &dst_str])
            .output();
        if !matches!(cp, Ok(ref o) if o.status.success()) {
            fs::copy(&src_rootfs, &dst_raw).map_err(|e| format!("copy volume failed: {e}"))?;
        }
    } else if Path::new(&src_rootfs).is_dir() {
        let used_bytes = cached_dir_usage_bytes(&src_rootfs).unwrap_or(1_073_741_824);
        let alloc_gb = (used_bytes.div_ceil(1024 * 1024 * 1024).saturating_add(4)).clamp(8, 4096);
        crate::ct_image::from_dir_checked(Path::new(&src_rootfs), &dst_raw, alloc_gb)?;
    } else {
        return Err(format!("CT rootfs {src_rootfs} not found"));
    }

    let cfg_path = format!("/var/lib/lxc/{clean}/config");
    let cfg = fs::read_to_string(&cfg_path).map_err(|e| e.to_string())?;
    let mut lines: Vec<String> = cfg
        .lines()
        .map(|l| {
            if l.trim().starts_with("lxc.rootfs.path") {
                format!("lxc.rootfs.path = loop:{dst_str}")
            } else {
                l.to_string()
            }
        })
        .collect();
    if !lines.iter().any(|l| l.trim().starts_with("lxc.rootfs.path")) {
        lines.push(format!("lxc.rootfs.path = loop:{dst_str}"));
    }
    crate::state::save_text(&cfg_path, &format!("{}\n", lines.join("\n")))?;

    if delete_source {
        if src_rootfs.ends_with(".raw") {
            let _ = fs::remove_file(&src_rootfs);
        } else {
            let _ = fs::remove_dir_all(&src_rootfs);
        }
    }
    Ok(format!("Moved CT '{clean}' volume to storage '{target_storage}' ({dst_str})"))
}

pub fn convert_ct_to_template(name: &str) -> Result<String, String> {
    let clean = sanitize_tag(name)?;
    if is_ct_running_live(&clean) {
        return Err(format!("Stop CT '{clean}' before converting it to a template"));
    }
    crate::foreign::ensure_ct(&clean)?;
    let cfg_path = format!("/var/lib/lxc/{clean}/config");
    let mut cfg = fs::read_to_string(&cfg_path).map_err(|_| format!("Container '{clean}' not found"))?;
    if !cfg.lines().any(|l| l.trim() == "# timely-template") {
        cfg.push_str("\n# timely-template\n");
        crate::state::save_text(&cfg_path, &cfg)?;
    }
    Ok(format!("Converted CT '{clean}' to template"))
}

/// The settings with the AppArmor profile that LXC makes for each container on
/// its own, or `None` if they have one already. The profiles that all
/// containers share stop systemd of today and Docker inside a container.
pub fn with_own_profile(cfg: &str, apparmor: bool) -> Option<String> {
    let value = |line: &str, key: &str| line.trim().strip_prefix(key).and_then(|r| r.trim_start().strip_prefix('=')).map(|v| v.trim().to_string());
    // This file chooses the shared profile for nesting.
    let shared_nesting = |l: &str| value(l, "lxc.include").is_some_and(|v| v.ends_with("/nesting.conf"));
    let nesting = cfg.lines().any(shared_nesting);
    // The last one counts.
    let mut profile = None;
    for line in cfg.lines() {
        profile = if shared_nesting(line) { None } else { value(line, "lxc.apparmor.profile").or(profile) };
    }
    if profile.is_some() && !nesting {
        return None;
    }
    let mut lines: Vec<String> =
        cfg.lines().filter(|l| !shared_nesting(l) && value(l, "lxc.apparmor.profile").is_none()).map(str::to_string).collect();
    let profile = profile.unwrap_or_else(|| if apparmor { "generated" } else { "unconfined" }.into());
    lines.push(format!("lxc.apparmor.profile = {profile}"));
    if nesting && !lines.iter().any(|l| value(l, "lxc.apparmor.allow_nesting").is_some()) {
        lines.push("lxc.apparmor.allow_nesting = 1".into());
    }
    Some(format!("{}\n", lines.join("\n")))
}

pub fn has_lxc_apparmor_profile() -> bool {
    fs::read_to_string("/sys/kernel/security/apparmor/profiles")
        .map(|s| s.contains("lxc-container-default"))
        .unwrap_or(false)
}

pub fn compute_cpuset_range(ctid: u32, cores: u32, host_cores: u32) -> Option<String> {
    if host_cores <= 1 || cores == 0 || cores >= host_cores {
        return None;
    }
    let start = ctid % host_cores;
    let mut cpus: Vec<u32> = (0..cores).map(|i| (start + i) % host_cores).collect();
    cpus.sort_unstable();
    cpus.dedup();
    Some(cpus.into_iter().map(|c| c.to_string()).collect::<Vec<_>>().join(","))
}

fn cgroup2_has_cpuset() -> bool {
    fs::read_to_string("/sys/fs/cgroup/cgroup.subtree_control")
        .map(|s| s.split_whitespace().any(|c| c == "cpuset"))
        .unwrap_or(false)
}

/// LXC reads a config from top to bottom and rejects settings of a network
/// interface that come before its type. A container with such a config can
/// neither start nor stop nor be removed.
fn put_net_types_first(lines: &mut Vec<String>) -> bool {
    let mut changed = false;
    for idx in 0..=16 {
        let prefix = format!("lxc.net.{idx}.");
        let is_type = |l: &String| {
            l.trim().strip_prefix(&prefix).and_then(|r| r.strip_prefix("type")).is_some_and(|r| r.trim_start().starts_with('='))
        };
        let Some(first) = lines.iter().position(|l| l.trim().starts_with(&prefix)) else { continue };
        let Some(at) = lines.iter().position(is_type) else { continue };
        if at > first {
            let line = lines.remove(at);
            lines.insert(first, line);
            changed = true;
        }
    }
    changed
}

/// Up to timely-cloud 1.0.9 the panel wrote variables under a key that LXC 5 and 6 do not
/// know, and refuse to read the config for.
fn use_known_environment_key(lines: &mut [String]) -> bool {
    let mut changed = false;
    for line in lines.iter_mut() {
        if let Some(rest) = line.trim().strip_prefix("lxc.environment.runtime") {
            if rest.trim_start().starts_with('=') {
                *line = format!("lxc.environment{rest}");
                changed = true;
            }
        }
    }
    changed
}

/// Repairs what LXC cannot read in an existing config, e.g. one that a version
/// up to timely-cloud 1.0.9 has saved or that comes from a backup or snapshot of that time.
/// Also moves the host identity off the disk of the host, see [`DMI_DIR`].
fn repair_ct_config(name: &str) {
    repair_ct_config_file(name, Path::new(&format!("/var/lib/lxc/{name}/config")), Path::new(COMMON_CONF), &DMI_DIRS.map(Path::new));
}

/// A container without a network has a card of the type `empty`. LXC reads no
/// settings of a `veth` for that one, and did not start the container.
fn drop_pairs_of_no_veth(lines: &mut Vec<String>) -> bool {
    let of = |l: &str| l.trim().strip_prefix("lxc.net.").and_then(|r| r.split_once('=')).map(|(k, v)| (k.trim().to_string(), v.trim().to_string()));
    let other: Vec<String> = lines.iter().filter_map(|l| of(l)).filter_map(|(k, v)| k.strip_suffix(".type").filter(|_| v != "veth").map(|n| format!("{n}.veth."))).collect();
    let before = lines.len();
    lines.retain(|l| !of(l).is_some_and(|(k, _)| other.iter().any(|o| k.starts_with(o))));
    lines.len() != before
}

fn repair_ct_config_file(name: &str, path: &Path, common: &Path, own: &[&Path]) {
    let _lock = crate::state::lock();
    let Ok(raw) = fs::read_to_string(path) else { return };
    let mut done = Vec::new();
    let mut text = raw;
    let included = includes(&text, common);
    if let Some(next) = without_own_dmi_lines(&text, !included, own) {
        text = next;
        done.push(if included { "old lines for the host identity were removed" } else { "old lines for the host identity were replaced" });
    }
    let mut lines: Vec<String> = text.lines().map(String::from).collect();
    let order = put_net_types_first(&mut lines);
    let pairs = drop_pairs_of_no_veth(&mut lines);
    if use_known_environment_key(&mut lines) || order || pairs {
        text = lines.join("\n") + "\n";
        done.push("settings that LXC could not read were repaired");
    }
    if done.is_empty() {
        return;
    }
    match crate::state::save_text(path, &text) {
        Ok(()) => eprintln!("CT '{name}': {}", done.join(", ")),
        Err(e) => eprintln!("CT '{name}': settings could not be repaired: {e}"),
    }
}

/// The ID in a container's config.
pub fn ct_id(name: &str) -> Option<u32> {
    let clean = sanitize_tag(name).ok()?;
    let cfg = fs::read_to_string(format!("/var/lib/lxc/{clean}/config")).ok()?;
    cfg.lines().find_map(|l| l.trim().strip_prefix("# timely-ctid:").and_then(|v| v.trim().parse().ok()))
}

pub fn repair_ct_configs() {
    let Ok(entries) = fs::read_dir("/var/lib/lxc") else { return };
    for entry in entries.flatten() {
        if let Some(name) = entry.file_name().to_str() {
            repair_ct_config(name);
        }
    }
}

/// Disks with the name of a container that does not use them: it was being made
/// when the panel or the host ended.
fn unfinished_disks(name: &str, storages: &[crate::storage_pools::FileRoot]) -> Vec<String> {
    let of = storages.iter().filter(|s| !s.network).map(|s| s.path.join("images").join(format!("ct-{name}.raw")));
    of.filter(|p| fs::symlink_metadata(p).is_ok_and(|m| m.is_file())).map(|p| p.to_string_lossy().into_owned()).collect()
}

pub fn container_action(name: &str, action: &str) -> Result<(), String> {
    let clean = sanitize_tag(name)?;
    repair_ct_config(&clean);
    if matches!(action, "start" | "reboot" | "destroy") {
        crate::foreign::ensure_ct(&clean)?;
    }
    let destroy_guest_ip = if action == "destroy" {
        list_containers().ok()
            .and_then(|cs| cs.into_iter().find(|c| c.name == clean))
            .map(|c| c.ipv4.split(',').next().unwrap_or("").trim().split('/').next().unwrap_or("").to_string())
            .unwrap_or_default()
    } else { String::new() };
    if action == "destroy" && read_ct_extended_meta(&clean).0 {
        return Err(format!("CT '{clean}' is protected: disable Protection in Options before removing"));
    }
    if action == "start" {
        let guest = GuestRef::Ct(clean.clone(), ct_id(&clean));
        crate::moving::may_start(&guest)?;
        crate::ha::may_run_here(&guest)?;
    }
    let mut applied_cpuset = false;
    let hook = read_ct_view_extras(&clean).4;
    if action == "start" {
        if let Ok(raw_cfg) = fs::read_to_string(format!("/var/lib/lxc/{clean}/config")) {
            if raw_cfg.lines().any(|l| l.trim() == "# timely-template") {
                return Err(format!("CT '{clean}' is a template; clone it before starting"));
            }
        }
        crate::private_net::ensure_for(&GuestRef::Ct(clean.clone(), None))?;
        crate::kvm::run_guest_hookscript(&hook, &clean, "pre-start")?;
        // Ensure lxcfs is active so /proc/meminfo, /proc/cpuinfo, /proc/stat & /sys cpu reflect CT quotas (1:1 Proxmox)
        if Path::new("/usr/bin/lxcfs").exists() && !Path::new("/var/lib/lxcfs/proc/meminfo").exists() {
            let _ = Command::new("systemctl").args(["start", "lxcfs.service"]).status();
        }
        let net_mode = read_ct_net_mode(&clean);
        if net_mode == "nat" {
            crate::network::ensure_nat_bridge()?;
        }
        // vmbr1 guests need host DHCP/NAT running before they boot.
        let _ = crate::network::ensure_guest_nat();
        // Proxmox pre-start hook: sync configured network/DNS/hostname to rootfs before boot
        sync_ct_network_to_rootfs(&clean);
        // Auto-remap missing bridge (e.g. br0 from migrated vzdump) to host vmbr0/lxcbr0 and sync cpuset.cpus
        let cfg_path = format!("/var/lib/lxc/{clean}/config");
        let (ctid_opt, cores, _, _, _, _, _, _, _, _, _, _, _, _) = read_ct_config_meta(&clean);
        let host_cores = std::thread::available_parallelism().map(|n| n.get() as u32).unwrap_or(1);
        let desired_cpuset = if cgroup2_has_cpuset() {
            compute_cpuset_range(ctid_opt.unwrap_or(100), cores, host_cores)
        } else {
            None
        };
        if let Ok(cfg) = fs::read_to_string(&cfg_path) {
            let mut changed = false;
            let mut out_lines = Vec::new();
            let mut had_cpuset = false;
            for line in cfg.lines() {
                if line.trim().starts_with("lxc.cgroup2.cpuset.cpus") {
                    had_cpuset = true;
                    changed = true;
                    continue;
                }
                if let Some(rest) = line.trim().strip_prefix("lxc.net.0.link") {
                    if let Some((_, br)) = rest.split_once('=') {
                        let br = br.trim();
                        if net_mode == "nat" {
                            let bridge = crate::network::nat_bridge();
                            changed |= br != bridge;
                            out_lines.push(format!("lxc.net.0.link = {bridge}"));
                            continue;
                        }
                        if !br.is_empty() && !Path::new(&format!("/sys/class/net/{br}")).exists() {
                            if let Some(fallback) = ["vmbr0", "lxcbr0"]
                                .into_iter()
                                .find(|c| Path::new(&format!("/sys/class/net/{c}")).exists())
                            {
                                out_lines.push(format!("lxc.net.0.link = {fallback}"));
                                changed = true;
                                continue;
                            }
                        }
                    }
                }
                out_lines.push(line.to_string());
            }
            if let Some(with) = with_own_profile(&out_lines.join("\n"), has_lxc_apparmor_profile()) {
                out_lines = with.lines().map(str::to_string).collect();
                changed = true;
            }
            if let Some(ref cpuset) = desired_cpuset {
                out_lines.push(format!("lxc.cgroup2.cpuset.cpus = {cpuset}"));
                applied_cpuset = true;
                changed = true;
            } else if had_cpuset {
                changed = true;
            }
            if changed {
                crate::state::save_text(&cfg_path, &format!("{}\n", out_lines.join("\n"))).unwrap_or_else(|e| eprintln!("{e}"));
            }
        }
    }
    if action == "start" || action == "reboot" {
        ensure_guest_dmi();
    }
    if action == "start" {
        ensure_root_subids();
    }
    // Containers with extra volumes start from a runtime copy of the config.
    let runtime_cfg = if action == "start" {
        crate::ct_volumes::prepare_start(&clean)?.map(|p| p.to_string_lossy().to_string())
    } else {
        None
    };
    let (bin, args): (&str, Vec<&str>) = match action {
        "start" => match runtime_cfg.as_deref() {
            Some(cfg) => ("lxc-start", vec!["-n", &clean, "-f", cfg, "-d"]),
            None => ("lxc-start", vec!["-n", &clean, "-d"]),
        },
        "stop" => ("lxc-stop", vec!["-n", &clean, "-t", "15"]),
        "reboot" => ("lxc-stop", vec!["-n", &clean, "-r"]),
        "kill" => ("lxc-stop", vec!["-n", &clean, "-k"]),
        "destroy" => ("lxc-destroy", vec!["-n", &clean, "-f"]),
        _ => return Err("Unsupported container action".into()),
    };

    let (destroy_ctid, destroy_files, destroy_zfs): (Option<u32>, Vec<String>, Vec<String>) = if action == "destroy" {
        let (cid_opt, _, _, _, _, _, _, _, _, mounts, _, _, _, rpath) = read_ct_config_meta(&clean);
        let mut files = Vec::new();
        let mut zfs_datasets = Vec::new();
        if rpath.ends_with(".raw") {
            files.push(rpath);
        } else if let Some(ds) = zfs_dataset_for_mountpoint(&rpath) {
            zfs_datasets.push(ds);
        } else if rpath == format!("/var/lib/lxc/{clean}/rootfs") {
            files.extend(unfinished_disks(&clean, &crate::storage_pools::file_roots()));
        }
        for m in mounts {
            if let Some(src) = m.split_whitespace().next() {
                if src.starts_with('/') && src.ends_with(".raw") && src.contains("-mp") {
                    files.push(src.to_string());
                } else if src.starts_with('/') {
                    if let Some(ds) = zfs_dataset_for_mountpoint(src) {
                        zfs_datasets.push(ds);
                    }
                }
            }
        }
        (cid_opt, files, zfs_datasets)
    } else {
        (None, Vec::new(), Vec::new())
    };

    if action == "stop" || action == "kill" {
        let _ = crate::kvm::run_guest_hookscript(&hook, &clean, "pre-stop");
    }

    let mut out = Command::new(bin)
        .args(&args)
        .output()
        .map_err(|e| format!("{bin} failed: {e}"))?;
    if !out.status.success() && applied_cpuset {
        // Fallback: if host cgroup slice rejects cpuset delegation, strip cpuset.cpus and retry start with lxcfs + cpu.max
        let cfg_path = format!("/var/lib/lxc/{clean}/config");
        if let Ok(cfg) = fs::read_to_string(&cfg_path) {
            let cleaned: Vec<&str> = cfg
                .lines()
                .filter(|l| !l.trim().starts_with("lxc.cgroup2.cpuset.cpus"))
                .collect();
            crate::state::save_text(&cfg_path, &format!("{}\n", cleaned.join("\n"))).unwrap_or_else(|e| eprintln!("{e}"));
            crate::ct_volumes::prepare_start(&clean)?;
        }
        out = Command::new(bin)
            .args(&args)
            .output()
            .map_err(|e| format!("{bin} failed: {e}"))?;
    }
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    if action == "stop" || action == "kill" {
        let (_, _, _, _, _, _, _, _, _, _, _, _, _, rpath) = read_ct_config_meta(&clean);
        wait_loop_detached(&rpath);
        let _ = crate::kvm::run_guest_hookscript(&hook, &clean, "post-stop");
    }
    if action == "start" || action == "reboot" {
        let _ = crate::kvm::run_guest_hookscript(&hook, &clean, "post-start");
        let (ctid_opt, _, _, _, bridge, _, _, _, _, _, _, _, _, _) = read_ct_config_meta(&clean);
        let (vlan, rate_mbps, _) = read_ct_net_extras(&clean);
        let veth = format!("veth{}i0", ctid_opt.unwrap_or(100));
        if Path::new(&format!("/sys/class/net/{veth}")).exists() {
            if let Some(vid) = vlan {
                let _ = Command::new("ip")
                    .args(["link", "set", "dev", &bridge, "type", "bridge", "vlan_filtering", "1"])
                    .status();
                let _ = Command::new("bridge").args(["vlan", "del", "dev", &veth, "vid", "1"]).status();
                let _ = Command::new("bridge")
                    .args(["vlan", "add", "dev", &veth, "vid", &vid.to_string(), "pvid", "untagged"])
                    .status();
            }
            if rate_mbps > 0 {
                let _ = Command::new("tc")
                    .args([
                        "qdisc", "replace", "dev", &veth, "root", "tbf",
                        "rate", &format!("{}mbit", rate_mbps.saturating_mul(8)),
                        "burst", "64kbit", "latency", "50ms",
                    ])
                    .status();
            }
        }
        let (_, _, _, _, extra_nics) = read_ct_extended_meta(&clean);
        let ctid = ctid_opt.unwrap_or(100);
        let cfg_raw = fs::read_to_string(format!("/var/lib/lxc/{clean}/config")).unwrap_or_default();
        for spec in extra_nics {
            let cols: Vec<&str> = spec.split('|').collect();
            if cols.len() >= 6 {
                let idx_s = cols[0].trim_start_matches("net");
                let br = cols[2];
                if let Ok(idx) = idx_s.parse::<usize>() {
                    let vn = format!("veth{ctid}i{idx}");
                    if Path::new(&format!("/sys/class/net/{vn}")).exists() {
                        if let Ok(vid) = cols[5].parse::<u16>() {
                            if (1..=4094).contains(&vid) {
                                let _ = Command::new("ip")
                                    .args(["link", "set", "dev", br, "type", "bridge", "vlan_filtering", "1"])
                                    .status();
                                let _ = Command::new("bridge").args(["vlan", "del", "dev", &vn, "vid", "1"]).status();
                                let _ = Command::new("bridge")
                                    .args(["vlan", "add", "dev", &vn, "vid", &vid.to_string(), "pvid", "untagged"])
                                    .status();
                            }
                        }
                        if let Some(rate_mbps) = cfg_raw
                            .lines()
                            .find_map(|l| l.trim().strip_prefix(&format!("# timely-net{idx}-rate:")).and_then(|s| s.trim().parse::<u32>().ok()))
                        {
                            if rate_mbps > 0 {
                                let _ = Command::new("tc")
                                    .args([
                                        "qdisc", "replace", "dev", &vn, "root", "tbf",
                                        "rate", &format!("{}mbit", rate_mbps.saturating_mul(8)),
                                        "burst", "64kbit", "latency", "50ms",
                                    ])
                                    .status();
                            }
                        }
                    }
                }
            }
        }
    }
    for img in destroy_files {
        let _ = fs::remove_file(img);
    }
    for ds in destroy_zfs {
        crate::storage_pools::destroy_dataset(&ds);
    }
    if action == "destroy" {
        crate::state::keep_removed("/var/lib/lxc");
        crate::ct_volumes::forget(&clean);
        crate::moving::forget(&GuestRef::Ct(clean.clone(), None));
        // Auto-delete the guest's managed port-forward package.
        crate::nat::delete_rules_for_guest(&GuestRef::Ct(clean.clone(), destroy_ctid), &clean, &destroy_guest_ip);
        let _ = fs::remove_dir_all(ct_snaps_dir(&clean));
        if let Some(cid) = destroy_ctid {
            crate::cluster::unregister_cluster_guest_id(cid);
        }
    }
    Ok(())
}

pub fn templates_cache_dir() -> std::path::PathBuf {
    Path::new(DATA_ROOT).join("template/cache")
}

pub fn templates_cache_dir_for(storage: Option<&str>) -> std::path::PathBuf {
    crate::storage_pools::pool_root(storage).join("template/cache")
}

const TEMPLATE_CATALOG_FILE: &str = "/var/lib/timely/template-catalog.json";

pub fn parse_aplinfo(raw: &str, base_url: &str, default_section: &str, source: &str) -> Vec<LxcTemplateView> {
    let mut out = Vec::new();
    let mut fields: HashMap<String, String> = HashMap::new();
    let mut last_key = String::new();
    let flush = |f: &mut HashMap<String, String>, dest: &mut Vec<LxcTemplateView>| {
        if f.is_empty() {
            return;
        }
        let pkg = f.get("package").cloned().unwrap_or_default().trim().to_string();
        let loc = f.get("location").cloned().unwrap_or_default().trim().to_string();
        let kind = f.get("type").cloned().unwrap_or_default().trim().to_lowercase();
        let arch = f.get("architecture").cloned().unwrap_or_else(|| "amd64".into()).trim().to_lowercase();
        let type_ok = kind.is_empty() || kind == "lxc";
        let arch_ok = arch.is_empty() || arch == "amd64" || arch == "all";
        if !pkg.is_empty() && !loc.is_empty() && type_ok && arch_ok {
            let ver = f.get("version").cloned().unwrap_or_default().trim().to_string();
            let sec = f
                .get("section")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| default_section.to_string());
            let os = f.get("os").cloned().unwrap_or_default().trim().to_string();
            let dist = if !os.is_empty() {
                os
            } else {
                pkg.split('-').next().unwrap_or(&pkg).to_string()
            };
            let id = loc.rsplit('/').next().unwrap_or(&loc).trim().to_string();
            let download_url = if loc.starts_with("http://") || loc.starts_with("https://") {
                loc.clone()
            } else {
                format!("{}/{}", base_url.trim_end_matches('/'), loc.trim_start_matches('/'))
            };
            let desc_raw = f.get("description").cloned().unwrap_or_default().trim().to_string();
            let hl = f
                .get("headline")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    desc_raw
                        .lines()
                        .next()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from)
                        .unwrap_or_else(|| pkg.clone())
                });
            let description = if desc_raw.is_empty() { hl.clone() } else { desc_raw };
            dest.push(LxcTemplateView {
                id,
                package: pkg,
                version: ver.clone(),
                section: sec,
                dist,
                release: ver,
                arch,
                headline: hl,
                description,
                download_url,
                source: source.to_string(),
                cached: false,
                size_bytes: 0,
            });
        }
        f.clear();
    };

    for line in raw.lines() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.trim().is_empty() {
            flush(&mut fields, &mut out);
            last_key.clear();
            continue;
        }
        if (trimmed.starts_with(' ') || trimmed.starts_with('\t')) && !last_key.is_empty() {
            let cont = trimmed.trim();
            let cur = fields.entry(last_key.clone()).or_default();
            if cont == "." {
                cur.push('\n');
            } else {
                if !cur.is_empty() && !cur.ends_with('\n') {
                    cur.push(' ');
                }
                cur.push_str(cont);
            }
            continue;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_lowercase();
            fields.insert(key.clone(), v.trim().to_string());
            last_key = key;
        }
    }
    flush(&mut fields, &mut out);
    out
}

pub fn parse_lxc_index_system(raw: &str) -> Vec<LxcTemplateView> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = t.split(';').collect();
        if cols.len() < 6 {
            continue;
        }
        let (dist, rel, arch, variant, build, path) = (
            cols[0].trim(),
            cols[1].trim(),
            cols[2].trim(),
            cols[3].trim(),
            cols[4].trim(),
            cols[5].trim(),
        );
        if arch != "amd64" || variant != "default" || dist.is_empty() || rel.is_empty() || path.is_empty() {
            continue;
        }
        out.push(LxcTemplateView {
            id: format!("{dist}-{rel}-amd64.tar.xz"),
            package: format!("{dist}-{rel}"),
            version: build.to_string(),
            section: "system".into(),
            dist: dist.to_string(),
            release: rel.to_string(),
            arch: arch.to_string(),
            headline: format!("{dist} {rel} ({arch} {variant})"),
            description: format!("Official Linux Containers rootfs image for {dist} {rel} ({arch})."),
            download_url: format!("https://images.linuxcontainers.org/{}/rootfs.tar.xz", path.trim_matches('/')),
            source: "linuxcontainers".into(),
            cached: false,
            size_bytes: 0,
        });
    }
    out
}

fn builtin_lxc_templates() -> Vec<LxcTemplateView> {
    let catalog = [
        ("debian", "trixie", "Debian 13 (Trixie) standard system"),
        ("debian", "bookworm", "Debian 12 (Bookworm) standard system"),
        ("debian", "bullseye", "Debian 11 (Bullseye) standard system"),
        ("ubuntu", "noble", "Ubuntu 24.04 LTS (Noble Numbat)"),
        ("ubuntu", "jammy", "Ubuntu 22.04 LTS (Jammy Jellyfish)"),
        ("ubuntu", "focal", "Ubuntu 20.04 LTS (Focal Fossa)"),
        ("ubuntu", "plucky", "Ubuntu 25.04 (Plucky Puffin)"),
        ("alpine", "3.21", "Alpine Linux 3.21 lightweight container"),
        ("alpine", "3.20", "Alpine Linux 3.20 lightweight container"),
        ("alpine", "3.19", "Alpine Linux 3.19 lightweight container"),
        ("alpine", "3.18", "Alpine Linux 3.18 lightweight container"),
        ("alpine", "edge", "Alpine Linux Edge rolling release"),
        ("rockylinux", "9", "Rocky Linux 9 Enterprise Linux"),
        ("rockylinux", "8", "Rocky Linux 8 Enterprise Linux"),
        ("almalinux", "9", "AlmaLinux OS 9 Enterprise Linux"),
        ("almalinux", "8", "AlmaLinux OS 8 Enterprise Linux"),
        ("centos", "9-Stream", "CentOS Stream 9 Linux"),
        ("fedora", "42", "Fedora Linux 42 Workstation/Server"),
        ("fedora", "41", "Fedora Linux 41"),
        ("fedora", "40", "Fedora Linux 40"),
        ("archlinux", "current", "Arch Linux rolling release"),
        ("opensuse", "15.6", "openSUSE Leap 15.6"),
        ("opensuse", "tumbleweed", "openSUSE Tumbleweed rolling release"),
        ("devuan", "daedalus", "Devuan 5 (Daedalus) init-free Debian"),
        ("kali", "current", "Kali Linux rolling security distro"),
        ("voidlinux", "current", "Void Linux rolling release"),
        ("gentoo", "current", "Gentoo Linux stage3 rootfs"),
        ("oracle", "9", "Oracle Linux 9"),
        ("nixos", "unstable", "NixOS Linux rootfs"),
    ];
    catalog
        .iter()
        .map(|(dist, rel, hl)| LxcTemplateView {
            id: format!("{dist}-{rel}-amd64.tar.xz"),
            package: format!("{dist}-{rel}"),
            version: (*rel).into(),
            section: "system".into(),
            dist: (*dist).into(),
            release: (*rel).into(),
            arch: "amd64".into(),
            headline: (*hl).into(),
            description: format!("{hl} - downloaded on demand from images.linuxcontainers.org."),
            download_url: String::new(),
            source: "builtin".into(),
            cached: false,
            size_bytes: 0,
        })
        .collect()
}

async fn fetch_text_maybe_gz(url: &str) -> Option<String> {
    let out = tokio::process::Command::new("curl")
        .args(["-fsSL", "--max-time", "15", url])
        .output()
        .await
        .ok()?;
    if !out.status.success() || out.stdout.is_empty() {
        return None;
    }
    if url.ends_with(".gz") || out.stdout.starts_with(&[0x1f, 0x8b]) {
        use tokio::io::AsyncWriteExt;
        let mut gz = tokio::process::Command::new("gzip")
            .arg("-dc")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .ok()?;
        if let Some(mut sin) = gz.stdin.take() {
            let _ = sin.write_all(&out.stdout).await;
        }
        let dec = gz.wait_with_output().await.ok()?;
        if dec.status.success() {
            return Some(String::from_utf8_lossy(&dec.stdout).to_string());
        }
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).to_string())
}

pub fn template_catalog_stale() -> bool {
    let Ok(meta) = fs::metadata(TEMPLATE_CATALOG_FILE) else {
        return true;
    };
    if meta.len() < 128 {
        return true;
    }
    meta.modified()
        .ok()
        .and_then(|t| t.elapsed().ok())
        .map(|d| d > Duration::from_secs(24 * 3600))
        .unwrap_or(true)
}

pub async fn refresh_template_catalog() -> Result<usize, String> {
    let (pve_raw, tkl_gz, tkl_plain, lxc_raw) = tokio::join!(
        fetch_text_maybe_gz("http://download.proxmox.com/images/aplinfo-pve-9.dat.gz"),
        fetch_text_maybe_gz("https://releases.turnkeylinux.org/pve/aplinfo.dat.gz"),
        fetch_text_maybe_gz("https://releases.turnkeylinux.org/pve/aplinfo.dat"),
        fetch_text_maybe_gz("https://images.linuxcontainers.org/meta/1.0/index-system"),
    );

    let mut merged = Vec::new();
    if let Some(raw) = pve_raw {
        merged.extend(parse_aplinfo(&raw, "http://download.proxmox.com/images", "system", "proxmox"));
    }
    if let Some(raw) = tkl_gz.or(tkl_plain) {
        merged.extend(parse_aplinfo(
            &raw,
            "http://mirror.turnkeylinux.org/turnkeylinux/images/proxmox",
            "turnkeylinux",
            "turnkey",
        ));
    }
    if let Some(raw) = lxc_raw {
        merged.extend(parse_lxc_index_system(&raw));
    }

    if merged.is_empty() {
        return Err("Failed to fetch remote template indexes".into());
    }

    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut deduped = Vec::new();
    for item in merged {
        let key = (item.package.to_lowercase(), item.version.to_lowercase());
        if seen.insert(key) {
            deduped.push(item);
        }
    }
    deduped.sort_by(|a, b| {
        let rank = |s: &str| match s {
            "system" => 0,
            "turnkeylinux" => 1,
            _ => 2,
        };
        rank(&a.section)
            .cmp(&rank(&b.section))
            .then_with(|| a.package.cmp(&b.package))
            .then_with(|| a.version.cmp(&b.version))
    });

    let cnt = deduped.len();
    let _ = fs::create_dir_all(DATA_ROOT);
    let json = serde_json::to_string(&deduped).map_err(|e| e.to_string())?;
    fs::write(TEMPLATE_CATALOG_FILE, json).map_err(|e| e.to_string())?;
    Ok(cnt)
}

pub fn list_lxc_templates() -> Vec<LxcTemplateView> {
    list_lxc_templates_in(None)
}

pub fn list_lxc_templates_in(storage: Option<&str>) -> Vec<LxcTemplateView> {
    let cache_dir = templates_cache_dir_for(storage);
    let mut list: Vec<LxcTemplateView> = fs::read_to_string(TEMPLATE_CATALOG_FILE)
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<LxcTemplateView>>(&s).ok())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(builtin_lxc_templates);
    for t in &mut list {
        let exact = cache_dir.join(&t.id);
        let alt = cache_dir.join(format!("{}-{}-amd64.tar.xz", t.dist, t.release));
        let hit = if exact.exists() {
            Some(exact)
        } else if alt.exists() {
            Some(alt)
        } else {
            None
        };
        if let Some(p) = hit {
            t.cached = true;
            t.size_bytes = fs::metadata(p).map(|m| m.len()).unwrap_or(0);
        } else {
            t.cached = false;
            t.size_bytes = 0;
        }
    }
    list
}

pub fn list_local_lxc_templates() -> Vec<LocalTemplateView> {
    list_local_lxc_templates_in(None)
}

pub fn list_local_lxc_templates_in(storage: Option<&str>) -> Vec<LocalTemplateView> {
    let st = storage.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("local");
    let dir = templates_cache_dir_for(storage);
    let _ = fs::create_dir_all(&dir);
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        if let Ok(meta) = entry.metadata() {
            if meta.is_file() {
                let name = entry.file_name().to_string_lossy().to_string();
                let format = if name.ends_with(".tar.zst") {
                    "tzst"
                } else if name.ends_with(".tar.xz") {
                    "txz"
                } else if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
                    "tgz"
                } else {
                    "tar"
                };
                let modified = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                out.push(LocalTemplateView {
                    volid: format!("{st}:vztmpl/{name}"),
                    name,
                    format: format.into(),
                    size_bytes: meta.len(),
                    modified,
                });
            }
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

pub fn delete_lxc_template(name: &str) -> Result<(), String> {
    delete_lxc_template_in(None, name)
}

pub fn delete_lxc_template_in(storage: Option<&str>, name: &str) -> Result<(), String> {
    let clean = crate::storage::sanitize_filename(name)?;
    fs::remove_file(templates_cache_dir_for(storage).join(clean)).map_err(|e| e.to_string())
}

pub async fn download_lxc_template_url(url: &str, filename: &str) -> Result<String, String> {
    download_lxc_template_url_in(None, url, filename).await
}

pub async fn download_lxc_template_url_in(storage: Option<&str>, url: &str, filename: &str) -> Result<String, String> {
    let clean = crate::storage::sanitize_filename(filename)?;
    crate::storage_pools::require_mounted(storage)?;
    crate::storage::validate_external_http_url(url)?;
    let dir = templates_cache_dir_for(storage);
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    fetch_template(&dir, &clean, url).await?;
    Ok(clean)
}

/// A template gets its name when it is complete, so that no container is made
/// from half of one. It replaces an older one of the same name.
async fn fetch_template(dir: &Path, name: &str, url: &str) -> Result<(), String> {
    let partial = crate::upload::PartialFile::new_in(dir).map_err(|e| e.to_string())?;
    let out = tokio::process::Command::new("curl")
        .args([
            "-fsSL",
            "--proto", "=http,https",
            "--proto-redir", "=http,https",
            "--max-redirs", "5",
            "-o", &partial.path().to_string_lossy(),
            "--",
            url,
        ])
        .output()
        .await
        .map_err(|e| format!("curl failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    fs::rename(partial.path(), dir.join(name)).map_err(|e| e.to_string())
}

pub fn validate_oci_ref(raw: &str) -> Result<String, String> {
    let t = raw.trim();
    if t.is_empty()
        || t.len() > 200
        || t.starts_with('-')
        || t.contains("..")
        || !t.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '/' | '@' | '-'))
    {
        return Err("Invalid OCI image reference (e.g. docker.io/library/alpine:latest)".into());
    }
    Ok(t.to_string())
}

pub async fn pull_oci_template_in(
    storage: Option<&str>,
    image_ref: &str,
    filename: Option<&str>,
) -> Result<String, String> {
    let clean_ref = validate_oci_ref(image_ref)?;
    crate::storage_pools::require_mounted(storage)?;
    let default_fname = {
        let stem = clean_ref
            .rsplit('/')
            .next()
            .unwrap_or("oci-image")
            .split('@')
            .next()
            .unwrap_or("oci-image")
            .replace(':', "-");
        let safe_stem: String = stem
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '-' })
            .collect();
        format!("oci-{safe_stem}.tar.gz")
    };
    let fname = filename
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(crate::storage::sanitize_filename)
        .transpose()?
        .unwrap_or(default_fname);
    let cache_dir = templates_cache_dir_for(storage);
    fs::create_dir_all(&cache_dir).map_err(|e| e.to_string())?;
    let dest = cache_dir.join(&fname);

    let has_crane = Command::new("crane").arg("version").output().map(|o| o.status.success()).unwrap_or(false);
    let has_skopeo = Command::new("skopeo").arg("--version").output().map(|o| o.status.success()).unwrap_or(false);
    let has_umoci = Command::new("umoci").arg("--version").output().map(|o| o.status.success()).unwrap_or(false);

    #[cfg(unix)]
    let tmp_base = {
        use std::os::unix::fs::PermissionsExt;
        let base = std::path::PathBuf::from("/run/timely/tmp");
        fs::create_dir_all(&base).map_err(|e| e.to_string())?;
        let _ = fs::set_permissions(&base, fs::Permissions::from_mode(0o700));
        base
    };
    #[cfg(not(unix))]
    let tmp_base = std::env::temp_dir();

    if has_crane {
        let tmp_tar = tmp_base.join(format!("timely-oci-{}.tar", crate::auth::random_hex(8)));
        let exp = tokio::process::Command::new("crane")
            .args(["export", &clean_ref, &tmp_tar.to_string_lossy()])
            .output()
            .await
            .map_err(|e| format!("crane export failed: {e}"))?;
        if !exp.status.success() {
            let _ = fs::remove_file(&tmp_tar);
            return Err(String::from_utf8_lossy(&exp.stderr).trim().to_string());
        }
        let gz = tokio::process::Command::new("gzip")
            .args(["-c", &tmp_tar.to_string_lossy()])
            .output()
            .await
            .map_err(|e| {
                let _ = fs::remove_file(&tmp_tar);
                format!("gzip failed: {e}")
            })?;
        let _ = fs::remove_file(&tmp_tar);
        if !gz.status.success() {
            return Err(String::from_utf8_lossy(&gz.stderr).trim().to_string());
        }
        fs::write(&dest, gz.stdout).map_err(|e| e.to_string())?;
        return Ok(fname);
    }

    if has_skopeo && has_umoci {
        let work = tmp_base.join(format!("timely-oci-{}", crate::auth::random_hex(8)));
        let _ = fs::remove_dir_all(&work);
        fs::create_dir_all(&work).map_err(|e| e.to_string())?;
        let oci_dir = work.join("img");
        let bundle_dir = work.join("bundle");
        let cp = tokio::process::Command::new("skopeo")
            .args([
                "copy",
                &format!("docker://{clean_ref}"),
                &format!("oci:{}:latest", oci_dir.display()),
            ])
            .output()
            .await
            .map_err(|e| {
                let _ = fs::remove_dir_all(&work);
                format!("skopeo copy failed: {e}")
            })?;
        if !cp.status.success() {
            let _ = fs::remove_dir_all(&work);
            return Err(String::from_utf8_lossy(&cp.stderr).trim().to_string());
        }
        let unpack = tokio::process::Command::new("umoci")
            .args([
                "unpack",
                "--rootless",
                "--image",
                &format!("{}:latest", oci_dir.display()),
                &bundle_dir.to_string_lossy(),
            ])
            .output()
            .await
            .map_err(|e| {
                let _ = fs::remove_dir_all(&work);
                format!("umoci unpack failed: {e}")
            })?;
        if !unpack.status.success() {
            let _ = fs::remove_dir_all(&work);
            return Err(String::from_utf8_lossy(&unpack.stderr).trim().to_string());
        }
        let zflag = if fname.ends_with(".zst") { "--zstd" } else { "-z" };
        let tar = tokio::process::Command::new("tar")
            .args([
                zflag,
                "-cf",
                &dest.to_string_lossy(),
                "-C",
                &bundle_dir.join("rootfs").to_string_lossy(),
                ".",
            ])
            .output()
            .await
            .map_err(|e| {
                let _ = fs::remove_dir_all(&work);
                format!("tar pack failed: {e}")
            })?;
        let _ = fs::remove_dir_all(&work);
        if !tar.status.success() {
            let _ = fs::remove_file(&dest);
            return Err(String::from_utf8_lossy(&tar.stderr).trim().to_string());
        }
        return Ok(fname);
    }

    Err("OCI pull requires 'crane' or 'skopeo' + 'umoci' installed on host (apt install skopeo umoci)".into())
}

pub async fn download_lxc_template(dist: &str, release: &str) -> Result<String, String> {
    download_lxc_template_in(None, dist, release).await
}

pub async fn download_lxc_template_in(storage: Option<&str>, dist: &str, release: &str) -> Result<String, String> {
    let d = sanitize_tag(dist)?;
    crate::storage_pools::require_mounted(storage)?;
    let r = release.trim();
    if r.is_empty() || !r.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_') {
        return Err("Invalid release name".into());
    }
    let cache_dir = templates_cache_dir_for(storage);
    fs::create_dir_all(&cache_dir).map_err(|e| e.to_string())?;
    let name = format!("{d}-{r}-amd64.tar.xz");
    // Fetch latest build path from images.linuxcontainers.org meta index
    let meta_url = format!("https://images.linuxcontainers.org/images/{d}/{r}/amd64/default/");
    let index_out = tokio::process::Command::new("curl")
        .args(["-fsSL", &meta_url])
        .output()
        .await
        .map_err(|e| format!("curl index failed: {e}"))?;
    if !index_out.status.success() {
        return Err(format!("Template {d}/{r} not found on images.linuxcontainers.org"));
    }
    let html = String::from_utf8_lossy(&index_out.stdout);
    let latest = html
        .split("href=\"")
        .skip(1)
        .filter_map(|s| s.split('"').next())
        .filter(|s| s.ends_with('/') && s.starts_with("20"))
        .last()
        .ok_or_else(|| "Could not resolve latest template build directory".to_string())?;
    let tar_url = format!("{meta_url}{latest}rootfs.tar.xz");
    fetch_template(&cache_dir, &name, &tar_url).await?;
    Ok(cache_dir.join(name).to_string_lossy().to_string())
}

fn ensure_seccomp_keyctl_profile() -> Option<String> {
    let dst = "/etc/timely/seccomp-keyctl.conf";
    let src = "/usr/share/lxc/config/common.seccomp";
    if let Ok(raw) = fs::read_to_string(src) {
        let filtered: Vec<&str> = raw
            .lines()
            .filter(|l| {
                let first = l.split_whitespace().next().unwrap_or("");
                first != "keyctl"
            })
            .collect();
        let _ = fs::create_dir_all("/etc/timely");
        if fs::write(dst, format!("{}\n", filtered.join("\n"))).is_ok() {
            return Some(dst.into());
        }
    }
    Path::new(dst).exists().then(|| dst.into())
}

fn resolve_mount_maj_min(target_path: &str) -> Option<String> {
    let mountinfo = fs::read_to_string("/proc/self/mountinfo").ok()?;
    let mut best_len = 0usize;
    let mut best_mm = None;
    for line in mountinfo.lines() {
        let mut cols = line.split_whitespace();
        let _id = cols.next()?;
        let _parent = cols.next()?;
        let maj_min = cols.next()?;
        let _root = cols.next()?;
        let mp = cols.next()?;
        let matches = mp == "/"
            || target_path == mp
            || target_path.starts_with(&format!("{}/", mp.trim_end_matches('/')));
        if matches && mp.len() >= best_len {
            best_len = mp.len();
            best_mm = Some(maj_min.to_string());
        }
    }
    best_mm
}

pub(crate) fn parse_zfs_dataset_mountpoint(tsv: &str, mp: &str) -> Option<String> {
    let target = mp.trim().trim_end_matches('/');
    if target.is_empty() {
        return None;
    }
    tsv.lines().find_map(|line| {
        let (ds, mnt) = line.split_once('\t')?;
        let ds = ds.trim();
        let mnt = mnt.trim().trim_end_matches('/');
        if !ds.is_empty() && !mnt.is_empty() && mnt != "none" && mnt != "-" && mnt == target {
            Some(ds.to_string())
        } else {
            None
        }
    })
}

fn zfs_dataset_for_mountpoint(mp: &str) -> Option<String> {
    let out = Command::new("zfs")
        .args(["list", "-H", "-o", "name,mountpoint"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_zfs_dataset_mountpoint(&String::from_utf8_lossy(&out.stdout), mp)
}

fn ct_snaps_dir(clean: &str) -> std::path::PathBuf {
    Path::new(DATA_ROOT).join("snapshots").join(format!("ct-{clean}"))
}

pub fn list_ct_snapshots(name: &str) -> Vec<String> {
    let Ok(clean) = sanitize_tag(name) else {
        return Vec::new();
    };
    let mut snaps = Vec::new();
    let (_, _, _, _, _, _, _, _, _, _, _, _, _, rootfs_path) = read_ct_config_meta(&clean);
    if !rootfs_path.ends_with(".raw") {
        if let Some(ds) = zfs_dataset_for_mountpoint(&rootfs_path) {
            if let Ok(out) = Command::new("zfs")
                .args(["list", "-H", "-t", "snapshot", "-o", "name,used", &ds])
                .output()
            {
                if out.status.success() {
                    for l in String::from_utf8_lossy(&out.stdout).lines() {
                        let mut parts = l.split('\t');
                        if let (Some(full), Some(used)) = (parts.next(), parts.next()) {
                            if let Some((_, sid)) = full.trim().split_once('@') {
                                snaps.push(format!("{sid} (ZFS {})", used.trim()));
                            }
                        }
                    }
                }
            }
        }
    }
    let sdir = ct_snaps_dir(&clean);
    if let Ok(entries) = fs::read_dir(&sdir) {
        let mut dirs: Vec<(u64, String, u64)> = Vec::new();
        for e in entries.flatten() {
            if e.path().join("rootfs.raw").is_file() {
                let sid = e.file_name().to_string_lossy().to_string();
                let meta = e.path().join("rootfs.raw").metadata().ok();
                let mtime = meta
                    .as_ref()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let sz_mb = meta.map(|m| m.len() / (1024 * 1024)).unwrap_or(0);
                dirs.push((mtime, sid, sz_mb));
            }
        }
        dirs.sort_by_key(|x| x.0);
        for (_, sid, sz_mb) in dirs {
            snaps.push(format!("{sid} (.raw {sz_mb} MiB)"));
        }
    }
    if let Ok(out) = Command::new("lxc-snapshot").args(["-n", &clean, "-L"]).output() {
        for l in String::from_utf8_lossy(&out.stdout).lines() {
            if !l.trim().is_empty() && !l.starts_with("No snapshots") {
                snaps.push(l.to_string());
            }
        }
    }
    snaps
}

pub fn create_ct_snapshot(name: &str) -> Result<(), String> {
    create_ct_snapshot_named(name, None)
}

pub fn create_ct_snapshot_named(name: &str, snap_name: Option<&str>) -> Result<(), String> {
    let clean = sanitize_tag(name)?;
    let (_, _, _, _, _, _, _, _, _, _, _, _, _, rootfs_path) = read_ct_config_meta(&clean);
    if !rootfs_path.ends_with(".raw") {
        if let Some(ds) = zfs_dataset_for_mountpoint(&rootfs_path) {
            let sid = match snap_name.map(str::trim).filter(|s| !s.is_empty()) {
                Some(raw) => sanitize_tag(raw)?,
                None => format!("snap{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)),
            };
            let out = Command::new("zfs")
                .args(["snapshot", &format!("{ds}@{sid}")])
                .output()
                .map_err(|e| format!("zfs snapshot failed: {e}"))?;
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
            }
            return Ok(());
        }
    }
    if rootfs_path.ends_with(".raw") && Path::new(&rootfs_path).exists() {
        let sroot = ct_snaps_dir(&clean);
        fs::create_dir_all(&sroot).map_err(|e| e.to_string())?;
        let sid = match snap_name.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => sanitize_tag(raw)?,
            None => {
                let mut n = 0usize;
                loop {
                    let cand = format!("snap{n}");
                    if !sroot.join(&cand).exists() {
                        break cand;
                    }
                    n += 1;
                }
            }
        };
        let sdir = sroot.join(&sid);
        if sdir.exists() {
            return Err(format!("Snapshot '{sid}' already exists for CT '{clean}'"));
        }
        fs::create_dir_all(&sdir).map_err(|e| e.to_string())?;
        let was_running = find_ct_pid(&clean).is_some();
        if was_running {
            let _ = Command::new("lxc-freeze").args(["-n", &clean]).status();
        }
        let _ = Command::new("sync").status();
        let dst_raw = sdir.join("rootfs.raw");
        let dst_raw_str = dst_raw.to_string_lossy().to_string();
        let cp = Command::new("cp")
            .args(["--reflink=auto", "--sparse=always", &rootfs_path, &dst_raw_str])
            .output();
        let copy_res = if matches!(cp, Ok(ref o) if o.status.success()) {
            Ok(())
        } else {
            fs::copy(&rootfs_path, &dst_raw).map(|_| ()).map_err(|e| {
                let _ = fs::remove_dir_all(&sdir);
                format!("Snapshot copy failed: {e}")
            })
        };
        if let Err(err) = copy_res {
            if was_running {
                let _ = Command::new("lxc-unfreeze").args(["-n", &clean]).status();
            }
            return Err(err);
        }
        let cfg_src = format!("/var/lib/lxc/{clean}/config");
        if Path::new(&cfg_src).exists() {
            let _ = fs::copy(&cfg_src, sdir.join("config"));
        }
        let (_, _, _, _, _, _, _, _, _, mounts, _, _, _, _) = read_ct_config_meta(&clean);
        let (_, _, _, _, _, mp_vols) = read_ct_pve_meta(&clean, &mounts);
        for row in mp_vols {
            let cols: Vec<&str> = row.split('|').collect();
            if cols.len() >= 2 && Path::new(cols[1]).is_file() {
                let dst_mp = sdir.join(format!("{}.raw", cols[0]));
                let dst_mp_str = dst_mp.to_string_lossy().to_string();
                let cp_mp = Command::new("cp")
                    .args(["--reflink=auto", "--sparse=always", cols[1], &dst_mp_str])
                    .output();
                if !matches!(cp_mp, Ok(ref o) if o.status.success()) {
                    let _ = fs::copy(cols[1], &dst_mp);
                }
            }
        }
        if was_running {
            let _ = Command::new("lxc-unfreeze").args(["-n", &clean]).status();
        }
        return Ok(());
    }
    let out = Command::new("lxc-snapshot")
        .args(["-n", &clean])
        .output()
        .map_err(|e| format!("lxc-snapshot failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(())
}

pub fn delete_ct_snapshot(name: &str, snap_id: &str) -> Result<(), String> {
    let clean = sanitize_tag(name)?;
    let sid = sanitize_tag(snap_id)?;
    let (_, _, _, _, _, _, _, _, _, _, _, _, _, rootfs_path) = read_ct_config_meta(&clean);
    if !rootfs_path.ends_with(".raw") {
        if let Some(ds) = zfs_dataset_for_mountpoint(&rootfs_path) {
            let out = Command::new("zfs")
                .args(["destroy", &format!("{ds}@{sid}")])
                .output()
                .map_err(|e| format!("zfs destroy snapshot failed: {e}"))?;
            if out.status.success() {
                return Ok(());
            }
        }
    }
    let sdir = ct_snaps_dir(&clean).join(&sid);
    if sdir.exists() {
        fs::remove_dir_all(&sdir).map_err(|e| format!("Failed removing CT snapshot '{sid}': {e}"))?;
        return Ok(());
    }
    let out = Command::new("lxc-snapshot")
        .args(["-n", &clean, "-d", &sid])
        .output()
        .map_err(|e| format!("lxc-snapshot -d failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(())
}

/// A container that ran before runs again afterwards.
pub fn rollback_ct_snapshot(name: &str, snap_id: &str) -> Result<String, String> {
    let ran = sanitize_tag(name).is_ok_and(|n| is_ct_running_live(&n));
    let done = roll_back_ct(name, snap_id);
    if !ran || is_ct_running_live(name.trim()) {
        return done;
    }
    match (done, container_action(name, "start")) {
        (Ok(msg), Ok(())) => Ok(format!("{msg}. It was started again")),
        (Ok(msg), Err(e)) => Err(format!("{msg}, but the container could not be started again: {e}")),
        (Err(e), Ok(())) => Err(e),
        (Err(e), Err(start)) => Err(format!("{e}. The container could not be started again either: {start}")),
    }
}

/// The size of the disk images in a snapshot.
fn images_gb(dir: &Path) -> u64 {
    let files = fs::read_dir(dir).into_iter().flatten().flatten().filter(|e| e.path().extension().is_some_and(|x| x == "raw"));
    files.filter_map(|e| e.metadata().ok()).map(|m| m.len().div_ceil(1024 * 1024 * 1024)).sum()
}

fn roll_back_ct(name: &str, snap_id: &str) -> Result<String, String> {
    let clean = sanitize_tag(name)?;
    let sid = sanitize_tag(snap_id)?;
    // A snapshot can be older than the current settings format. Check before
    // the container is stopped.
    crate::foreign::ensure_ct_file(
        &format!("Snapshot '{sid}' of container '{clean}'"),
        &ct_snaps_dir(&clean).join(&sid).join("config"),
    )?;
    let sdir = ct_snaps_dir(&clean).join(&sid);
    let _room = match fs::read_to_string(sdir.join("config")) {
        Ok(old) if sdir.join("rootfs.raw").is_file() => Some(crate::quota::change(&GuestRef::Ct(clean.clone(), None), crate::quota::of_ct_config(&old).plus(crate::quota::Amount::disk(images_gb(&sdir))))?),
        _ => None,
    };
    if find_ct_pid(&clean).is_some() {
        let _ = Command::new("lxc-stop").args(["-n", &clean, "-k"]).status();
    }
    let (_, _, _, _, _, _, _, _, _, _, _, _, _, cur_rootfs_path) = read_ct_config_meta(&clean);
    wait_loop_detached(&cur_rootfs_path);
    if !cur_rootfs_path.ends_with(".raw") {
        if let Some(ds) = zfs_dataset_for_mountpoint(&cur_rootfs_path) {
            let out = Command::new("zfs")
                .args(["rollback", "-r", &format!("{ds}@{sid}")])
                .output()
                .map_err(|e| format!("zfs rollback failed: {e}"))?;
            if out.status.success() {
                return Ok(format!("Rolled back CT '{clean}' to ZFS snapshot '{sid}'"));
            }
        }
    }
    let sdir = ct_snaps_dir(&clean).join(&sid);
    let snap_raw = sdir.join("rootfs.raw");
    if snap_raw.is_file() {
        let snap_cfg = sdir.join("config");
        let snap_rootfs_path = if snap_cfg.is_file() {
            fs::read_to_string(&snap_cfg).ok().and_then(|c| {
                c.lines().find_map(|l| {
                    let (k, v) = l.trim().split_once('=')?;
                    if k.trim() == "lxc.rootfs.path" {
                        Some(v.trim().strip_prefix("loop:").unwrap_or(v.trim()).to_string())
                    } else {
                        None
                    }
                })
            })
        } else {
            None
        };
        let rootfs_path = snap_rootfs_path.unwrap_or(cur_rootfs_path);
        if !rootfs_path.ends_with(".raw") {
            return Err(format!("CT '{clean}' rootfs is not a .raw image ({rootfs_path})"));
        }
        wait_loop_detached(&rootfs_path);
        if let Some(p) = Path::new(&rootfs_path).parent() {
            let _ = fs::create_dir_all(p);
        }
        let snap_raw_str = snap_raw.to_string_lossy().to_string();
        let cp = Command::new("cp")
            .args(["--reflink=auto", "--sparse=always", &snap_raw_str, &rootfs_path])
            .output();
        if !matches!(cp, Ok(ref o) if o.status.success()) {
            fs::copy(&snap_raw, &rootfs_path).map_err(|e| format!("Rollback copy failed: {e}"))?;
        }
        if snap_cfg.is_file() {
            let _ = fs::copy(&snap_cfg, format!("/var/lib/lxc/{clean}/config"));
        }
        let (_, _, _, _, _, _, _, _, _, mounts, _, _, _, _) = read_ct_config_meta(&clean);
        let (_, _, _, _, _, mp_vols) = read_ct_pve_meta(&clean, &mounts);
        for row in mp_vols {
            let cols: Vec<&str> = row.split('|').collect();
            if cols.len() >= 2 {
                let src_mp = sdir.join(format!("{}.raw", cols[0]));
                if src_mp.is_file() {
                    if let Some(p) = Path::new(cols[1]).parent() {
                        let _ = fs::create_dir_all(p);
                    }
                    let src_mp_str = src_mp.to_string_lossy().to_string();
                    let cp_mp = Command::new("cp")
                        .args(["--reflink=auto", "--sparse=always", &src_mp_str, cols[1]])
                        .output();
                    if !matches!(cp_mp, Ok(ref o) if o.status.success()) {
                        let _ = fs::copy(&src_mp, cols[1]);
                    }
                }
            }
        }
        return Ok(format!("Rolled back CT '{clean}' to snapshot '{sid}'"));
    }
    let out = Command::new("lxc-snapshot")
        .args(["-n", &clean, "-r", &sid])
        .output()
        .map_err(|e| format!("lxc-snapshot -r failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(format!("Rolled back CT '{clean}' to snapshot '{sid}'"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_broken_image_is_thrown_away() {
        let dir = std::env::temp_dir().join(format!("timely-image-{}", std::process::id()));
        fs::create_dir_all(dir.join("good/default")).unwrap();
        fs::create_dir_all(dir.join("bad")).unwrap();
        fs::write(dir.join("bad/default"), "an archive").unwrap();
        for kept in ["good", "bad", "none"] {
            drop_broken_image(&dir.join(kept));
        }
        assert!(dir.join("good/default").is_dir() && !dir.join("bad/default").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ssh_at_the_first_start_of_every_system() {
        let base = std::env::temp_dir().join(format!("timely-first-ssh-{}", std::process::id()));
        // What tells them apart, and what has to be there afterwards.
        for (name, dirs, files, want) in [
            ("debian", &["usr/lib/systemd/system", "etc/rc2.d", "etc/init.d", "etc/runit/runsvdir/default"][..], &["usr/lib/systemd/systemd"][..], "etc/systemd/system/multi-user.target.wants/timely-ssh-setup.service"),
            ("fedora", &["usr/lib/systemd/system", "etc/rc2.d"], &["usr/lib/systemd/systemd", "etc/inittab"], "etc/systemd/system-preset/00-timelyve.preset"),
            ("alpine", &["etc/runlevels/default", "etc/init.d"], &["etc/inittab"], "etc/runlevels/default/timely-ssh-setup"),
            ("devuan", &["etc/rc2.d", "etc/rc3.d", "etc/rc4.d", "etc/rc5.d", "etc/init.d", "usr/lib/systemd/system"], &["etc/inittab"], "etc/inittab"),
            ("void", &["etc/runit/runsvdir/default", "etc/sv", "usr/lib/systemd/system"], &[], "etc/runit/runsvdir/default/timely-ssh-setup"),
        ] {
            let root = base.join(name);
            for d in dirs {
                fs::create_dir_all(root.join(d)).unwrap();
            }
            for f in files {
                fs::write(root.join(f), "").unwrap();
            }
            install_first_boot_ssh(&root);
            assert!(root.join(want).symlink_metadata().is_ok(), "{name}: {want}");
            assert_eq!(name == "devuan", fs::read_to_string(root.join("etc/inittab")).unwrap_or_default().contains("timely-ssh-setup"), "{name}");
            assert!(root.join("usr/local/sbin/timely-ssh-setup").exists(), "{name}");
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn the_disk_of_an_unfinished_container_goes_with_it() {
        let dir = std::env::temp_dir().join(format!("timely-unfinished-{}", std::process::id()));
        fs::create_dir_all(dir.join("images")).unwrap();
        for f in ["ct-a.raw", "ct-a2.raw", "vm-1.qcow2"] {
            fs::write(dir.join("images").join(f), "x").unwrap();
        }
        let root = crate::storage_pools::FileRoot { path: dir.clone(), network: false };
        assert_eq!(unfinished_disks("a", &[root.clone()]), [dir.join("images/ct-a.raw").to_string_lossy()]);
        assert!(unfinished_disks("b", &[root]).is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_container_without_a_network_can_be_read() {
        let lines = |t: &str| t.lines().map(String::from).collect::<Vec<_>>();
        let mut none = lines("lxc.net.0.type = empty\nlxc.net.0.veth.pair = veth102i0\nlxc.net.1.type = veth\nlxc.net.1.veth.pair = veth102i1\n");
        assert!(drop_pairs_of_no_veth(&mut none) && !drop_pairs_of_no_veth(&mut none));
        assert_eq!(none, lines("lxc.net.0.type = empty\nlxc.net.1.type = veth\nlxc.net.1.veth.pair = veth102i1\n"));
        // The type that is missing here comes from the settings of the host.
        assert!(!drop_pairs_of_no_veth(&mut lines("lxc.net.0.link = vmbr0\nlxc.net.0.veth.pair = veth102i0\n")));
    }

    #[test]
    fn the_start_with_the_host_is_read_from_the_settings() {
        let file = std::env::temp_dir().join(format!("timely-auto-{}", std::process::id()));
        for (text, want) in [("lxc.start.auto = 1\n", true), ("lxc.start.auto=0\n", false), ("# lxc.start.auto = 1\n", false), ("lxc.start.auto = 1\nlxc.start.auto = 0\n", false), ("", false)] {
            fs::write(&file, text).unwrap();
            assert_eq!(starts_with_host(&file), Some(want), "{text}");
        }
        fs::remove_file(&file).unwrap();
        assert_eq!(starts_with_host(&file), None);
    }

    #[test]
    fn a_container_gets_a_profile_of_its_own() {
        assert_eq!(with_own_profile("lxc.uts.name = a\n", true).unwrap(), "lxc.uts.name = a\nlxc.apparmor.profile = generated\n");
        assert_eq!(with_own_profile("lxc.uts.name = a\n", false).unwrap(), "lxc.uts.name = a\nlxc.apparmor.profile = unconfined\n");
        for own in ["generated", "unconfined", "mine"] {
            assert_eq!(with_own_profile(&format!("lxc.apparmor.profile = {own}\n"), true), None);
        }
        let nested = "lxc.include = /usr/share/lxc/config/nesting.conf\nlxc.apparmor.allow_nesting = 1\n";
        assert_eq!(with_own_profile(nested, true).unwrap(), "lxc.apparmor.allow_nesting = 1\nlxc.apparmor.profile = generated\n");
        // What was there before the shared one hid it.
        let both = "lxc.apparmor.profile = generated\nlxc.include = /usr/share/lxc/config/nesting.conf\n";
        assert_eq!(with_own_profile(both, true).unwrap(), "lxc.apparmor.profile = generated\nlxc.apparmor.allow_nesting = 1\n");
        let chosen = "lxc.include = /usr/share/lxc/config/nesting.conf\nlxc.apparmor.profile = unconfined\n";
        assert_eq!(with_own_profile(chosen, true).unwrap(), "lxc.apparmor.profile = unconfined\nlxc.apparmor.allow_nesting = 1\n");
        let done = with_own_profile(both, true).unwrap();
        assert_eq!(with_own_profile(&done, true), None);
    }

    #[test]
    fn what_a_container_has_of_the_host_is_seen() {
        let shares = |line: &str| shares_with_host(line, "web");
        for own in [
            "lxc.rootfs.path = loop:/var/lib/timely/images/ct-web.raw",
            "lxc.mount.entry = /var/lib/timely/images/ct-web-mp1.raw srv none loop 0 0",
            "lxc.mount.entry = /dev/fuse dev/fuse none bind,optional,create=file",
            "lxc.mount.entry = /run/timely/dmi/sys_vendor sys/devices/virtual/dmi/id/sys_vendor none bind,ro,create=file,optional 0 0",
            "lxc.mount.entry = tmpfs tmp tmpfs defaults 0 0",
            "# timely-hookscript: ",
            "# lxc.mount.entry = /srv srv none bind 0 0",
            "lxc.net.0.link = vmbr0",
        ] {
            assert!(!shares(own), "{own}");
        }
        for host in [
            "lxc.rootfs.path = dir:/var/lib/lxc/web/rootfs",
            "lxc.rootfs.path = loop:/var/lib/timely/images/ct-db.raw",
            "lxc.mount.entry = /srv srv none bind 0 0",
            "lxc.mount.entry=/run/timely/dmi/../../../srv srv none bind 0 0",
            "lxc.mount.entry = /run/timely/dmi-other srv none bind 0 0",
            "lxc.mount.fstab = /etc/x",
            "lxc.hook.pre-start = /root/x",
            "# timely-hookscript: local:snippets/x.sh",
        ] {
            assert!(shares(host), "{host}");
        }
    }

    #[test]
    fn a_copy_is_connected_to_another_bridge() {
        let mut lines: Vec<String> = ["lxc.uts.name = web", "# timely-net-mode: none", "# timely-vlan: 7", "lxc.net.0.type = empty", "lxc.net.0.hwaddr = 52:54:00:00:00:01", "lxc.net.1.type = veth", "lxc.net.1.link = netb"].map(String::from).into();
        connect_to(&mut lines, "neta");
        let has = |l: &str| lines.iter().filter(|x| *x == l).count() == 1;
        for l in ["# timely-net-mode: bridge", "lxc.net.0.type = veth", "lxc.net.0.link = neta", "lxc.net.0.hwaddr = 52:54:00:00:00:01", "lxc.net.1.link = netb"] {
            assert!(has(l), "{l}: {lines:?}");
        }
        assert!(!lines.iter().any(|l| l.contains("vlan") || l.contains("empty")));
    }

    #[test]
    fn root_gets_another_password_and_other_keys() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("timely-login-{}", crate::auth::random_hex(4)));
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::create_dir_all(root.join("root")).unwrap();
        fs::write(root.join("etc/shadow"), "root:*:20000:0:99999:7:::\n").unwrap();
        let req = |json: &str| serde_json::from_str::<CtLoginRequest>(json).unwrap();
        set_login_at(&root, &req(r#"{"password":"abc def"}"#)).unwrap();
        assert!(fs::read_to_string(root.join("etc/shadow")).unwrap().starts_with("root:$6$") && !root.join("root/.ssh").exists());
        let keys = root.join("root/.ssh/authorized_keys");
        set_login_at(&root, &req(r#"{"ssh_keys":["ssh-ed25519 AAAA a"," ssh-rsa BBBB "]}"#)).unwrap();
        assert_eq!(fs::read_to_string(&keys).unwrap(), "ssh-ed25519 AAAA a\nssh-rsa BBBB\n");
        assert_eq!(fs::metadata(&keys).unwrap().permissions().mode() & 0o777, 0o600);
        set_login_at(&root, &req(r#"{"ssh_keys":[]}"#)).unwrap();
        assert_eq!(fs::read_to_string(&keys).unwrap(), "");
        for bad in ["{}", r#"{"password":""}"#, r#"{"password":"a\nroot:x"}"#, r#"{"ssh_keys":["x"]}"#, r#"{"ssh_keys":["ssh-rsa A\nssh-rsa B"]}"#] {
            assert!(req(bad).check().is_err(), "{bad}");
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_password_changes_only_the_line_of_root() {
        let shadow = "daemon:*:20000:0:99999:7:::\nroot:*:20000:0:99999:7:::\nrooty:x:1::::::\n";
        assert_eq!(shadow_with_password(shadow, "$6$a$b", 20800).unwrap(), "daemon:*:20000:0:99999:7:::\nroot:$6$a$b:20800:0:99999:7:::\nrooty:x:1::::::\n");
        assert_eq!(shadow_with_password("daemon:*:1::::::\n", "$6$a$b", 1), None);
        assert_eq!(shadow_with_password("", "$6$a$b", 1), None);
    }

    #[test]
    fn one_set_of_identity_lines_replaces_all_earlier_ones() {
        let line = |dir: &str, f: &str| format!("lxc.mount.entry = {dir}/dmi/{f} sys/devices/virtual/dmi/id/{f} none bind,ro,create=file 0 0\n");
        let set = |dir: &str| ["product_name", "sys_vendor", "product_version"].map(|f| line(dir, f)).concat();
        let own = "lxc.tty.max = 4\n# mine\nlxc.mount.entry = /srv/dmi/notes srv/notes none bind 0 0\n";
        let old = format!("{own}\n# Old guest Host identity (managed by it)\n{}\n{DMI_COMMENT}\n{}lxc.cap.drop = sys_rawio\n", set("/srv/data"), set("/var/lib/timely"));
        let new = with_dmi_lines(&old);
        assert_eq!(new.matches("dmi/id/").count(), 3);
        assert_eq!(new.matches("guest Host identity").count(), 1);
        assert_eq!(new.matches("bind,ro,create=file,optional").count(), 3);
        assert!(new.starts_with(own) && new.contains("lxc.cap.drop = sys_rawio\n") && !new.contains("/var/lib/timely"));
        assert_eq!(with_dmi_lines(&new), new);
        assert!(with_dmi_lines("a = b\n").starts_with("a = b\n\n"));
    }

    fn dmi_set(dir: &str, options: &str) -> String {
        DMI_FILES.map(|(f, _)| format!("lxc.mount.entry = {dir}/{f} sys/devices/virtual/dmi/id/{f} none {options} 0 0\n")).concat()
    }

    fn cleaned(text: &str, keep: bool) -> Option<String> {
        without_own_dmi_lines(text, keep, &DMI_DIRS.map(Path::new))
    }

    /// Lines about these files that are not ours.
    const OTHER_DMI: &str = "lxc.mount.entry = /etc/product_name sys/devices/virtual/dmi/id/product_name none bind,ro 0 0\n\
        lxc.mount.entry = /nonexistent/x/product_name sys/devices/virtual/dmi/id/product_name none bind,ro 0 0\n\
        lxc.mount.entry = /run/timely/dmi/product_name sys/devices/virtual/dmi/id/board_name none bind,ro 0 0\n\
        lxc.mount.entry = /var/lib/timely/dmi/notes sys/devices/virtual/dmi/id/notes none bind 0 0\n\
        lxc.mount.entry = /var/lib/timely/dmi/sub/sys_vendor sys/devices/virtual/dmi/id/sys_vendor none bind 0 0\n\
        #lxc.mount.entry = /var/lib/timely/dmi/sys_vendor sys/devices/virtual/dmi/id/sys_vendor none bind 0 0\n\
        lxc.mount.auto = proc:mixed\n";

    #[test]
    fn own_identity_lines_leave_the_files_of_the_administrator() {
        for dir in DMI_DIRS {
            // As versions wrote them, and as somebody moved them by hand.
            for options in ["bind,ro,create=file", "bind,ro,create=file,optional"] {
                let old = format!("# mine\n{}\n  lxc.tty.max = 4\n{OTHER_DMI}", dmi_set(dir, options));
                let new = cleaned(&old, false).unwrap();
                assert_eq!(new, format!("# mine\n\n  lxc.tty.max = 4\n{OTHER_DMI}"), "{dir} {options}");
                assert_eq!(cleaned(&new, false), None);
            }
        }
        assert_eq!(cleaned(OTHER_DMI, false), None);
        assert_eq!(cleaned(OTHER_DMI, true), None);
        assert_eq!(cleaned("", true), None);
        // Nothing else is touched, not even the end of the file.
        assert_eq!(cleaned(&format!("a = b\r\n{}c = d", dmi_set(DMI_DIRS[0], "bind")), false).unwrap(), "a = b\r\nc = d");
    }

    #[test]
    fn settings_without_the_common_ones_keep_the_identity() {
        let present = dmi_set(DMI_DIR, "bind,ro,create=file,optional");
        let old = format!("a = b\n{}{}c = d\n", dmi_set("/nonexistent/old/dmi", "bind,ro,create=file"), dmi_set(DMI_DIRS[0], "bind,ro,create=file"));
        let new = cleaned(&old, true).unwrap();
        assert_eq!(new, format!("a = b\n{present}c = d\n"));
        assert_eq!(cleaned(&new, true), None);
        assert_eq!(cleaned(&dmi_set(DMI_DIR, "bind,ro,create=file"), true).unwrap(), present);
        // Only what was there.
        let one = dmi_set(DMI_DIRS[0], "bind").lines().next().unwrap().to_string();
        assert_eq!(cleaned(&one, true).unwrap(), dmi_line("product_name"));
    }

    #[cfg(unix)]
    #[test]
    fn own_identity_files_are_known_under_every_path() {
        use std::os::unix::fs::symlink;
        let root = std::env::temp_dir().join(format!("timely-dmi-{}", crate::auth::random_hex(6)));
        // The data is in another place, and an earlier name links to it.
        fs::create_dir_all(root.join("srv/data/dmi")).unwrap();
        fs::create_dir_all(root.join("lib")).unwrap();
        symlink(root.join("srv/data"), root.join("lib/present")).unwrap();
        symlink("present", root.join("lib/earlier")).unwrap();
        // The administrator has a directory of their own, with a link to our file.
        fs::create_dir_all(root.join("mine/dmi")).unwrap();
        for (file, value) in DMI_FILES {
            fs::write(root.join("srv/data/dmi").join(file), value).unwrap();
            symlink(root.join("srv/data/dmi").join(file), root.join("mine/dmi").join(file)).unwrap();
        }
        let own = root.join("lib/present/dmi");
        let gone = |dir: &str, options: &str| {
            let text = dmi_set(&root.join(dir).to_string_lossy(), options);
            match without_own_dmi_lines(&text, false, &[&own]) {
                Some(rest) => rest.is_empty(),
                None => false,
            }
        };
        let (plain, optional) = ("bind,ro,create=file", "bind,ro,create=file,optional");
        for (dir, with_plain, with_optional) in [
            ("lib/present/dmi", true, true),
            ("lib/earlier/dmi", true, true),
            ("srv/data/dmi", true, true),
            ("mine/dmi", false, false),
            // Of another server.
            ("srv/other/dmi", true, false),
            ("srv/other/identity", false, false),
        ] {
            assert_eq!((gone(dir, plain), gone(dir, optional)), (with_plain, with_optional), "{dir}");
        }
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn identity_lines_go_from_files_only_when_there_are_some() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = std::env::temp_dir().join(format!("timely-dmi-{}", crate::auth::random_hex(6)));
        fs::create_dir_all(dir.join("more.d")).unwrap();
        let write = |name: &str, text: &str| {
            let path = dir.join(name);
            fs::write(&path, text).unwrap();
            path
        };
        let common = write("common.conf", "lxc.tty.max = 4\n");
        write("debian.conf", &format!("lxc.include = {}\n", common.display()));
        write("more.d/x.conf", &format!("lxc.include={}\n", dir.join("debian.conf").display()));
        write("loop.conf", &format!("lxc.include = {}\n", dir.join("loop.conf").display()));
        let own = DMI_DIRS.map(Path::new);
        let old = dmi_set(DMI_DIRS[0], "bind,ro,create=file");
        let present = dmi_set(DMI_DIR, "bind,ro,create=file,optional");
        for (include, there) in [("common.conf", true), ("debian.conf", true), ("more.d", true), ("loop.conf", false), ("missing.conf", false)] {
            let head = format!("lxc.include = {}\n", dir.join(include).display());
            let ct = write("config", &format!("{head}{old}"));
            fs::set_permissions(&ct, fs::Permissions::from_mode(0o640)).unwrap();
            repair_ct_config_file("a", &ct, &common, &own);
            assert_eq!(fs::read_to_string(&ct).unwrap(), if there { head } else { format!("{head}{present}") }, "{include}");
            let after = fs::metadata(&ct).unwrap();
            assert_eq!(after.mode() & 0o777, 0o640);
            repair_ct_config_file("a", &ct, &common, &own);
            assert_eq!(fs::metadata(&ct).unwrap().ino(), after.ino(), "written again");
        }
        let default = write("default.conf", &format!("lxc.net.0.type = empty\n{old}"));
        tidy_default_conf(&default, &own);
        assert_eq!(fs::read_to_string(&default).unwrap(), "lxc.net.0.type = empty\n");
        let before = fs::metadata(&default).unwrap().ino();
        tidy_default_conf(&default, &own);
        assert_eq!(fs::metadata(&default).unwrap().ino(), before, "written again");
        fs::remove_file(&default).unwrap();
        tidy_default_conf(&default, &own);
        assert!(!default.exists());
        let _ = fs::remove_dir_all(dir);
    }


    #[test]
    fn guest_ipv4_fallback_parses_lease_and_neigh() {
        let leases = "1798000000 aa:bb:cc:dd:ee:ff 10.10.10.100 wolep *\n";
        assert_eq!(
            parse_dnsmasq_lease(leases, "aa:bb:cc:dd:ee:ff").as_deref(),
            Some("10.10.10.100")
        );
        let neigh = "10.10.10.101 dev vmbr1 lladdr aa:bb:cc:dd:ee:ff REACHABLE\n";
        assert_eq!(
            parse_neigh_for_mac(neigh, "aa:bb:cc:dd:ee:ff").as_deref(),
            Some("10.10.10.101")
        );
    }

    #[test]
    fn parses_lxc_ls_output() {
        let sample = "NAME      STATE   IPV4          AUTOSTART\nweb-01    RUNNING 192.168.1.55  1\nredis-01  STOPPED -             0\n";
        let cts = parse_lxc_ls(sample);
        assert_eq!(cts.len(), 2);
        assert_eq!(cts[0].name, "web-01");
        assert_eq!(cts[0].state, "running");
        assert!(cts[0].autostart);
        assert_eq!(cts[1].state, "stopped");
    }

    #[test]
    fn computes_balanced_cpuset_ranges() {
        assert_eq!(compute_cpuset_range(100, 1, 4), Some("0".into()));
        assert_eq!(compute_cpuset_range(101, 1, 4), Some("1".into()));
        assert_eq!(compute_cpuset_range(101, 2, 4), Some("1,2".into()));
        assert_eq!(compute_cpuset_range(103, 2, 4), Some("0,3".into()));
        assert_eq!(compute_cpuset_range(100, 4, 4), None);
    }

    #[test]
    fn computes_ct_resize_and_shrink_targets_safely() {
        assert_eq!(compute_ct_target_gb(125, 5, 20, true, false).unwrap(), 20);
        assert!(compute_ct_target_gb(125, 5, 5, true, false).is_err());
        assert_eq!(compute_ct_target_gb(20, 5, 10, false, false).unwrap(), 30);
        assert_eq!(compute_ct_target_gb(0, 5, 20, true, true).unwrap(), 20);
        assert_eq!(compute_ct_target_gb(0, 5, 10, false, true).unwrap(), 15);
    }

    #[test]
    fn injects_netplan_static_ip_for_ubuntu_ct() {
        let dir = std::env::temp_dir().join("timely_ct_netplan_test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/netplan")).unwrap();
        fs::write(dir.join("etc/netplan/10-lxc.yaml"), "network:\n  version: 2\n  ethernets:\n    eth0:\n      dhcp4: true\n").unwrap();
        apply_ct_static_net_to_rootfs(
            &dir,
            Some("192.168.100.100/24"),
            Some("192.168.100.55"),
            None,
            None,
            Some("1.1.1.1, 8.8.8.8"),
        );
        let out = fs::read_to_string(dir.join("etc/netplan/10-lxc.yaml")).unwrap();
        assert!(out.contains("dhcp4: false"));
        assert!(out.contains("- 192.168.100.100/24"));
        assert!(out.contains("via: 192.168.100.55"));
        assert!(out.contains("addresses: [1.1.1.1, 8.8.8.8]"));
        apply_ct_static_net_to_rootfs(&dir, None, None, None, None, None);
        let dhcp = fs::read_to_string(dir.join("etc/netplan/10-lxc.yaml")).unwrap();
        assert!(dhcp.contains("dhcp4: true"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_container_keeps_its_resolver_through_a_change_of_networks() {
        let work = crate::workdir::WorkDir::new("dns-test").unwrap();
        let root = work.path().join("rootfs");
        fs::create_dir_all(root.join("etc/systemd/network")).unwrap();
        let file = root.join("etc/resolv.conf");
        let sync = |ip: Option<&str>, dns: Option<&str>, gateway: Option<&str>| {
            apply_rootfs_sync_at(&root, Some("web"), ip, None, None, None, dns, None, &[], false, true, gateway);
            (fs::read_to_string(&file).unwrap(), fs::read_to_string(root.join("etc/systemd/network/05-timely-eth0.network")).unwrap_or_default())
        };
        let lan = "nameserver 192.168.1.1\n";
        fs::write(&file, lan).unwrap();
        // Outside of a private network nothing is changed.
        assert_eq!(sync(Some("192.168.1.9/24"), None, None).0, lan);
        let (resolv, network) = sync(Some("10.201.3.9/24"), None, Some("10.201.3.1"));
        assert!(resolv.ends_with("\nnameserver 10.201.3.1\n") && network.contains("DNS=10.201.3.1\n"));
        assert_eq!(sync(Some("10.201.3.9/24"), None, Some("10.201.3.1")).0, resolv);
        assert!(sync(None, Some("192.168.1.1, 1.1.1.1"), Some("10.201.3.1")).0.ends_with("TimelyVE\nnameserver 1.1.1.1\n"));
        fs::write(&file, &resolv).unwrap();
        assert!(!sync(Some("192.168.1.9/24"), None, None).0.contains("10.201.3.1"));
    }

    #[test]
    fn validates_ct_ip_cidr_and_gateway() {
        assert_eq!(validate_ip_cidr("192.168.100.100/24", false).unwrap(), "192.168.100.100/24");
        assert!(validate_ip_cidr("192.168.100/24", false).is_err());
        assert!(validate_ip_cidr("192.168.100.100", false).is_err());
        assert!(validate_ip_cidr("192.168.100.100/33", false).is_err());
        assert_eq!(validate_ip_addr("192.168.100.55", false).unwrap(), "192.168.100.55");
        assert!(validate_ip_addr("192.168.100", false).is_err());
        assert_eq!(validate_ip_cidr("fd00::100/64", true).unwrap(), "fd00::100/64");
        assert!(validate_ip_cidr("fd00::100/129", true).is_err());
        assert_eq!(validate_ip_addr("fd00::1", true).unwrap(), "fd00::1");
    }

    #[test]
    fn parses_ct_extended_meta_features_and_extra_nics() {
        let cfg = "\
# timely-protection: 1
# timely-console: shell
lxc.seccomp.profile =
lxc.mount.entry = /dev/fuse dev/fuse none bind,optional,create=file
lxc.net.1.type = veth
lxc.net.1.name = eth1
lxc.net.1.link = vmbr1
lxc.net.1.ipv4.address = 10.10.0.5/24
# timely-net1-vlan: 30
";
        let (prot, keyctl, fuse, console_mode, nics) = parse_ct_extended_meta_from_str(cfg);
        assert!(prot);
        assert!(keyctl);
        assert!(fuse);
        assert_eq!(console_mode, "shell");
        assert_eq!(nics, vec!["net1|eth1|vmbr1|10.10.0.5/24||30||||"]);
    }

    #[test]
    fn parses_lxc_ls_with_multi_ips() {
        let sample = "NAME STATE IPV4 IPV6 AUTOSTART PID\nweb RUNNING 192.168.100.10, 10.0.0.2 fe80::1 1 2048\ndb STOPPED - - 0 -\n";
        let cts = parse_lxc_ls(sample);
        assert_eq!(cts.len(), 2);
        let web = cts.iter().find(|c| c.name == "web").unwrap();
        assert_eq!(web.ipv4, "192.168.100.10, 10.0.0.2");
        assert_eq!(web.ipv6, "fe80::1");
        assert!(web.autostart);
        let db = cts.iter().find(|c| c.name == "db").unwrap();
        assert_eq!(db.ipv4, "-");
        assert_eq!(db.ipv6, "-");
        assert!(!db.autostart);
    }

    #[test]
    fn parses_aplinfo_and_lxc_index_system() {
        let apl = "\
Package: debian-13-standard
Version: 13.0-1
Type: lxc
Section: system
Architecture: amd64
OS: debian-13
Headline: Debian 13 (standard)
Description: Debian 13 standard system
 Minimal Debian Trixie image.
 .
 Includes systemd.
Location: system/debian-13-standard_13.0-1_amd64.tar.zst

Package: turnkey-wordpress
Version: 18.1-1
Architecture: arm64
Location: turnkey-wordpress.tar.gz

Package: turnkey-lamp
Version: 18.1-1
Architecture: amd64
Description: TurnKey LAMP stack
Location: turnkey-lamp-18.1-bookworm-amd64.tar.gz
";
        let items = parse_aplinfo(apl, "http://download.proxmox.com/images", "turnkeylinux", "proxmox");
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].id, "debian-13-standard_13.0-1_amd64.tar.zst");
        assert_eq!(items[0].section, "system");
        assert_eq!(items[0].download_url, "http://download.proxmox.com/images/system/debian-13-standard_13.0-1_amd64.tar.zst");
        assert!(items[0].description.contains("Minimal Debian Trixie image.\nIncludes systemd."));
        assert_eq!(items[1].package, "turnkey-lamp");
        assert_eq!(items[1].section, "turnkeylinux");

        let idx = "\
# comment
alpine;3.21;amd64;default;20261201_13:00;/images/alpine/3.21/amd64/default/20261201_13:00/
alpine;3.21;arm64;default;20261201_13:00;/images/alpine/3.21/arm64/default/20261201_13:00/
ubuntu;noble;amd64;cloud;20261201_07:42;/images/ubuntu/noble/amd64/cloud/20261201_07:42/
";
        let sys = parse_lxc_index_system(idx);
        assert_eq!(sys.len(), 1);
        assert_eq!(sys[0].id, "alpine-3.21-amd64.tar.xz");
        assert_eq!(sys[0].download_url, "https://images.linuxcontainers.org/images/alpine/3.21/amd64/default/20261201_13:00/rootfs.tar.xz");
    }

    #[test]
    fn parses_ct_net_mode_bridge_nat_none() {
        assert_eq!(parse_ct_net_mode_from_str("lxc.net.0.type = veth\nlxc.net.0.link = vmbr0\n"), "bridge");
        assert_eq!(parse_ct_net_mode_from_str("lxc.net.0.type = veth\nlxc.net.0.link = timelynat0\n"), "nat");
        assert_eq!(parse_ct_net_mode_from_str("lxc.net.0.type = empty\n"), "none");
        assert_eq!(parse_ct_net_mode_from_str("# timely-net-mode: nat\nlxc.net.0.type = empty\n"), "none");
    }

    #[test]
    fn variables_get_the_key_that_lxc_knows() {
        let mut lines: Vec<String> =
            ["lxc.environment.runtime = A=b c", "lxc.environment = B=1", "# lxc.environment.runtime = x"].map(String::from).into();
        assert!(use_known_environment_key(&mut lines));
        assert_eq!(lines, ["lxc.environment = A=b c", "lxc.environment = B=1", "# lxc.environment.runtime = x"]);
        assert!(!use_known_environment_key(&mut lines));
    }

    #[test]
    fn a_copy_gets_addresses_of_its_own() {
        let original: Vec<String> = "lxc.uts.name = a\nlxc.net.0.type = veth\nlxc.net.0.hwaddr = 52:54:00:AA:00:01\nlxc.net.0.ipv4.address = 10.0.0.5/24\nlxc.net.0.ipv4.gateway = 10.0.0.1\nlxc.net.0.veth.pair = veth101i0\nlxc.net.1.type = veth\nlxc.net.2.type = empty\n# timely-ctid: 101"
            .lines().map(String::from).collect();
        let name = "zz-copy-test";
        let mut copy = original.clone();
        assert_eq!(own_identity(&mut copy, name, 4_000_102, true), ["10.0.0.5/24"]);
        let text = copy.join("\n");
        assert!(text.contains("# timely-ctid: 4000102") && !text.contains("101") && !text.contains("ipv4"));
        assert!(text.contains("lxc.net.0.veth.pair = veth4000102i0") && text.contains("lxc.net.1.hwaddr = ") && !text.contains("lxc.net.2.hwaddr"));
        assert!(!text.contains("52:54:00:AA:00:01"));
        assert!(crate::new_guest::take_notes(&crate::forget::GuestRef::Ct(name.into(), None)).contains("10.0.0.5/24"));
        // Without the original it takes over the address.
        let mut copy = original.clone();
        assert!(own_identity(&mut copy, name, 4_000_102, false).is_empty());
        assert!(copy.join("\n").contains("ipv4.address = 10.0.0.5/24"));
        // Only the ID: the MAC stays.
        let mut same = original;
        set_ct_id(&mut same, 103);
        assert!(same.contains(&"lxc.net.0.hwaddr = 52:54:00:AA:00:01".to_string()) && same.contains(&"lxc.net.1.veth.pair = veth103i1".to_string()));
    }

    #[test]
    fn type_of_an_interface_comes_before_its_settings() {
        let fix = |text: &str| {
            let mut lines: Vec<String> = text.lines().map(String::from).collect();
            let changed = put_net_types_first(&mut lines);
            (changed, lines.join("\n"))
        };
        // As saved by timely-cloud 1.0.9, with a second interface that is in order.
        let broken = "lxc.uts.name = a\nlxc.net.0.ipv4.address = 10.0.0.2/24\nlxc.net.0.veth.pair = veth100i0\n# x\nlxc.net.1.type = veth\nlxc.net.1.link = b\nlxc.net.0.type = veth\nlxc.net.0.link = vmbr1";
        let good = "lxc.uts.name = a\nlxc.net.0.type = veth\nlxc.net.0.ipv4.address = 10.0.0.2/24\nlxc.net.0.veth.pair = veth100i0\n# x\nlxc.net.1.type = veth\nlxc.net.1.link = b\nlxc.net.0.link = vmbr1";
        assert_eq!(fix(broken), (true, good.to_string()));
        assert_eq!(fix(good), (false, good.to_string()));
        let second = "lxc.net.0.type = empty\nlxc.net.2.hwaddr = x\nlxc.net.2.type = veth\nlxc.net.10.link = y";
        assert_eq!(fix(second).1, "lxc.net.0.type = empty\nlxc.net.2.type = veth\nlxc.net.2.hwaddr = x\nlxc.net.10.link = y");
    }

    #[test]
    fn a_template_appears_when_it_is_complete() {
        use std::io::{Read, Write};
        let dir = std::env::temp_dir().join(format!("timely-template-{}", crate::auth::random_hex(6)));
        fs::create_dir_all(&dir).unwrap();
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/a", server.local_addr().unwrap());
        // The second answer ends halfway.
        let answers = std::thread::spawn(move || {
            for (length, body) in [(5, "first"), (99, "half"), (6, "second")] {
                let (mut client, _) = server.accept().unwrap();
                let _ = client.read(&mut [0; 4096]);
                let _ = write!(client, "HTTP/1.1 200 OK\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{body}");
            }
        });
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let get = || rt.block_on(fetch_template(&dir, "a.tar.xz", &url));
        let now = || fs::read_to_string(dir.join("a.tar.xz")).unwrap();
        get().unwrap();
        assert_eq!(now(), "first");
        assert!(get().is_err());
        assert_eq!(now(), "first");
        get().unwrap();
        assert_eq!(now(), "second");
        assert_eq!(fs::read_dir(dir.join(".uploads")).unwrap().count(), 0);
        answers.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }
}
