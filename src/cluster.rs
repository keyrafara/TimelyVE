use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::kvm::{
    ensure_dirs, list_vms, sanitize_tag, start_vm, vm_config_path, DATA_ROOT,
};
use tokio::io::AsyncWriteExt;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterNode {
    pub name: String,
    pub endpoint: String,
    pub role: String,
    pub status: String,
    pub added_at: u64,
    /// `sha256//<base64>` of the node's TLS public key (curl
    /// `--pinnedpubkey`). Empty until it was read over SSH; cluster
    /// credentials are not sent to a node without a pin.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tls_pin: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterState {
    pub cluster_name: String,
    pub join_token: String,
    pub nodes: Vec<ClusterNode>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HaResource {
    pub vmid: u32,
    #[serde(default = "default_vm_kind")]
    pub resource_type: String, // "vm" | "ct"
    #[serde(default)]
    pub ct_name: String,
    #[serde(default)]
    pub group: String,
    #[serde(default)]
    pub owner_node: String,
    pub desired_state: String,
    pub max_restart: u32,
    #[serde(default = "default_one")]
    pub max_relocate: u32,
    pub enabled: bool,
}

fn default_vm_kind() -> String {
    "vm".into()
}

fn default_one() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HaGroup {
    pub name: String,
    pub nodes: Vec<String>,
    #[serde(default)]
    pub restricted: bool,
    #[serde(default)]
    pub nofailback: bool,
    #[serde(default)]
    pub priorities: std::collections::HashMap<String, i32>,
    #[serde(default)]
    pub comment: String,
}

#[derive(Debug, Deserialize)]
pub struct UpsertHaGroupRequest {
    pub name: String,
    pub nodes: Vec<String>,
    pub restricted: Option<bool>,
    pub nofailback: Option<bool>,
    pub priorities: Option<std::collections::HashMap<String, i32>>,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HaAffinityRule {
    pub name: String,
    #[serde(default = "default_affinity_kind")]
    pub kind: String, // "positive" | "negative"
    #[serde(default)]
    pub resources: Vec<String>, // e.g. ["vm:100", "ct:101"]
    #[serde(default)]
    pub comment: String,
}

fn default_affinity_kind() -> String {
    "negative".into()
}

#[derive(Debug, Deserialize)]
pub struct UpsertHaAffinityRequest {
    pub name: String,
    pub kind: String,
    pub resources: Vec<String>,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HaWatchdogConfig {
    #[serde(default)]
    pub softdog_enabled: bool,
}

#[derive(Debug, Deserialize)]
pub struct CreateClusterRequest {
    pub cluster_name: String,
    #[serde(default)]
    pub endpoint: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct JoinNodeRequest {
    pub name: String,
    pub endpoint: String,
    pub token: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpsertHaRequest {
    pub vmid: u32,
    pub resource_type: Option<String>,
    pub ct_name: Option<String>,
    pub group: Option<String>,
    pub owner_node: Option<String>,
    pub desired_state: String,
    pub max_restart: Option<u32>,
    pub max_relocate: Option<u32>,
    pub enabled: Option<bool>,
}

const HA_MAINTENANCE_FILE: &str = "/etc/timely/ha-maintenance.json";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HaMaintenanceState {
    #[serde(default)]
    pub maintenance_nodes: Vec<String>,
}

pub fn get_ha_maintenance() -> HaMaintenanceState {
    fs::read_to_string(HA_MAINTENANCE_FILE)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn set_ha_maintenance(node: &str, enabled: bool) -> Result<HaMaintenanceState, String> {
    let _lock = crate::state::lock();
    let clean = sanitize_tag(node)?;
    let mut st = get_ha_maintenance();
    st.maintenance_nodes.retain(|n| n != &clean);
    if enabled {
        st.maintenance_nodes.push(clean);
    }
    let _ = fs::create_dir_all("/etc/timely");
    crate::state::save_json(HA_MAINTENANCE_FILE, &st)?;
    Ok(st)
}

pub async fn evacuate_node_ha_guests(node: &str) -> Vec<String> {
    let mut log = Vec::new();
    let local_host = fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "timelyve".into());
    if node != local_host {
        return log;
    }
    let Some(cl) = load_cluster() else { return log };
    let maint = get_ha_maintenance();
    let mut target_peer: Option<String> = None;
    for peer in &cl.nodes {
        if peer.name == local_host || maint.maintenance_nodes.contains(&peer.name) {
            continue;
        }
        if peer_is_healthy(peer).await {
            target_peer = Some(peer.name.clone());
            break;
        }
    }
    let Some(dst) = target_peer else {
        return log;
    };
    let ha_list = list_ha_resources();
    let vms = list_vms().unwrap_or_default();
    let cts = crate::lxc::list_containers().unwrap_or_default();
    for ha in ha_list.into_iter().filter(|h| h.enabled && h.desired_state == "started") {
        if ha.resource_type == "vm" {
            if vms.iter().any(|v| v.config.id == ha.vmid && v.status == "running") {
                match migrate_vm_to_peer(ha.vmid, &dst, true).await {
                    Ok(m) => log.push(format!("Evacuated VM {}: {m}", ha.vmid)),
                    Err(e) => log.push(format!("VM {} evacuate failed: {e}", ha.vmid)),
                }
            }
        } else if ha.resource_type == "ct" && !ha.ct_name.is_empty() {
            if cts.iter().any(|c| c.name == ha.ct_name && c.state == "running") {
                match migrate_ct_to_peer(&ha.ct_name, &dst, true).await {
                    Ok(m) => log.push(format!("Evacuated CT {}: {m}", ha.ct_name)),
                    Err(e) => log.push(format!("CT {} evacuate failed: {e}", ha.ct_name)),
                }
            }
        }
    }
    log
}

/// Whether a node runs a version that uses this directory layout and command.
/// Guests and state must not go to a node that would not find them.
async fn require_current_node(host: &str, name: &str) -> Result<(), String> {
    let ok = tokio::process::Command::new("ssh")
        .args([
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=5",
            "-o", "StrictHostKeyChecking=accept-new",
            &format!("root@{host}"),
            "command -v timely >/dev/null && test -d /var/lib/timely",
        ])
        .stdin(std::process::Stdio::null())
        .status()
        .await
        .is_ok_and(|s| s.success());
    if ok {
        Ok(())
    } else {
        Err(format!("Node '{name}' ({host}) cannot be reached over SSH as root, or runs an older version of the panel. Upgrade it to the same version first"))
    }
}

fn cluster_path() -> PathBuf {
    Path::new(DATA_ROOT).join("cluster.json")
}

fn ha_path() -> PathBuf {
    Path::new(DATA_ROOT).join("ha.json")
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn load_cluster() -> Option<ClusterState> {
    let raw = fs::read_to_string(cluster_path()).ok()?;
    serde_json::from_str(&raw).ok()
}

fn save_cluster(state: &ClusterState) -> Result<(), String> {
    crate::state::save_secret_json(cluster_path(), state)
}

pub fn curl_cfg_header(name: &str, value: &str) -> Option<String> {
    if value.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
        return None;
    }
    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
    Some(format!("header = \"{name}: {escaped}\"\n"))
}

pub fn validate_peer_proxy_path(path: &str) -> Result<(), String> {
    if !path.starts_with("/api/v1/")
        || path.contains("..")
        || path.contains('\\')
        || !path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '.' | '?' | '=' | '&' | ':' | '%' | '@' | '+'))
    {
        return Err("Invalid peer proxy path".into());
    }
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return Err("Invalid percent encoding in peer proxy path".into());
            }
            let hex = &path[i + 1..i + 3];
            if matches!(hex.to_ascii_lowercase().as_str(), "2e" | "2f" | "5c" | "00") {
                return Err("Disallowed encoded sequence in peer proxy path".into());
            }
            i += 3;
            continue;
        }
        i += 1;
    }
    Ok(())
}

pub fn is_loopback_host(host: &str) -> bool {
    let h = host.trim();
    h.is_empty() || h.eq_ignore_ascii_case("localhost") || h == "::1" || h.starts_with("127.")
}

/// Same question for deciding where credentials may go: only a literal
/// loopback address counts, not a name that merely starts with "127.".
fn is_loopback_endpoint(endpoint: &str) -> bool {
    let host = extract_host(endpoint);
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<std::net::IpAddr>().map(|ip| ip.is_loopback()).unwrap_or(false)
}

/// Remote nodes are always contacted over HTTPS (the panel port answers
/// both), so an old `http://` endpoint never carries credentials.
fn https_for_remote(endpoint: &str) -> String {
    match endpoint.strip_prefix("http://") {
        Some(rest) if !is_loopback_endpoint(endpoint) => format!("https://{rest}"),
        _ => endpoint.to_string(),
    }
}

fn valid_tls_pin(pin: &str) -> bool {
    pin.strip_prefix("sha256//").is_some_and(|b64| {
        b64.len() == 44
            && b64.ends_with('=')
            && b64[..43].chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/'))
    })
}

/// Prints the pin of the certificate timely-proxy serves on that node.
const TLS_PIN_SCRIPT: &str = "[ -r /etc/default/timely ] && . /etc/default/timely; \
    printf 'sha256//'; openssl x509 -in \"${TIMELY_TLS_CERT:-/etc/timely/tls/cert.pem}\" -pubkey -noout \
    | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64 -A";

fn parse_pin_output(out: &std::process::Output) -> Option<String> {
    let pin = String::from_utf8_lossy(&out.stdout).trim().to_string();
    // SHA-256 of nothing: openssl could not read a certificate there.
    const EMPTY: &str = "sha256//47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";
    (out.status.success() && valid_tls_pin(&pin) && pin != EMPTY).then_some(pin)
}

fn local_tls_pin() -> Option<String> {
    let out = std::process::Command::new("sh").args(["-c", TLS_PIN_SCRIPT]).output().ok()?;
    parse_pin_output(&out)
}

fn fetch_tls_pin_over_ssh(endpoint: &str) -> Option<String> {
    let host = extract_host(endpoint);
    if host.is_empty() || is_loopback_host(&host) {
        return None;
    }
    let out = std::process::Command::new("ssh")
        .args([
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=5",
            "-o", "StrictHostKeyChecking=accept-new",
            &format!("root@{host}"),
            TLS_PIN_SCRIPT,
        ])
        .stdin(std::process::Stdio::null())
        .output()
        .ok()?;
    parse_pin_output(&out)
}

/// Read every node's current public key pin (own certificate locally, peers
/// over SSH) and store the ones that changed, so a renewed certificate heals
/// itself. A node that cannot be reached keeps its recorded pin.
fn refresh_tls_pins(local_host: &str, only_missing: bool) {
    let Some(state) = load_cluster() else { return };
    let mut found: Vec<(String, String, String)> = Vec::new();
    for node in &state.nodes {
        if only_missing && !node.tls_pin.is_empty() {
            continue;
        }
        let pin = if node.name == local_host { local_tls_pin() } else { fetch_tls_pin_over_ssh(&node.endpoint) };
        if let Some(pin) = pin.filter(|p| *p != node.tls_pin) {
            found.push((node.name.clone(), node.endpoint.clone(), pin));
        }
    }
    if found.is_empty() {
        return;
    }
    // Reload: the lookups above take a while and the file may have changed.
    let _lock = crate::state::lock();
    let Some(mut state) = load_cluster() else { return };
    for node in &mut state.nodes {
        if let Some((_, _, pin)) = found.iter().find(|(n, ep, _)| *n == node.name && *ep == node.endpoint) {
            println!("Cluster: recorded TLS public key pin for node {}", node.name);
            node.tls_pin = pin.clone();
        }
    }
    let _ = save_cluster(&state);
}

fn pick_preferred_cluster_ip(local_ips: &[String], peer_hosts: &[String]) -> Option<String> {
    let cands: Vec<&String> = local_ips.iter().filter(|ip| !is_loopback_host(ip)).collect();
    for ph in peer_hosts {
        let parts: Vec<&str> = ph.split('.').collect();
        if parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok()) {
            let prefix = format!("{}.{}.{}.", parts[0], parts[1], parts[2]);
            if let Some(m) = cands.iter().find(|ip| ip.starts_with(&prefix)) {
                return Some((*m).clone());
            }
        }
    }
    if let Some(lan) = cands.iter().find(|ip| !ip.starts_with("10.0.2.") && !ip.starts_with("10.0.3.") && !ip.starts_with("169.254.")) {
        return Some((*lan).clone());
    }
    cands.first().map(|ip| (*ip).clone())
}

fn list_local_global_ipv4s() -> Vec<String> {
    #[cfg(unix)]
    {
        if let Ok(out) = std::process::Command::new("ip").args(["-4", "-o", "addr", "show", "scope", "global"]).output() {
            let mut ips = Vec::new();
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if let Some(pos) = cols.iter().position(|c| *c == "inet") {
                    if let Some(cidr) = cols.get(pos + 1) {
                        if let Some(ip) = cidr.split('/').next() {
                            if !ip.is_empty() {
                                ips.push(ip.to_string());
                            }
                        }
                    }
                }
            }
            return ips;
        }
    }
    Vec::new()
}

fn detect_primary_endpoint(requested: Option<&str>, peer_hosts: &[String]) -> String {
    if let Some(raw) = requested {
        let clean = raw.trim().trim_end_matches('/');
        if (clean.starts_with("http://") || clean.starts_with("https://")) && !is_loopback_host(&extract_host(clean)) {
            return https_for_remote(clean);
        }
    }
    if let Some(ip) = pick_preferred_cluster_ip(&list_local_global_ipv4s(), peer_hosts) {
        return format!("https://{ip}:8006");
    }
    "https://127.0.0.1:8006".into()
}

fn evaluate_cluster_quorum(
    total_nodes: usize,
    reachable_peers: usize,
    corosync_installed: bool,
    corosync_quorate: bool,
) -> bool {
    if total_nodes <= 1 {
        return true;
    }
    if corosync_installed {
        return corosync_quorate;
    }
    // Majority peer-heartbeat fallback when Corosync package is not installed
    (reachable_peers + 1) * 2 > total_nodes
}

pub fn unregister_cluster_guest_id(id: u32) {
    let _lock = crate::state::lock();
    let reg = Path::new(DATA_ROOT).join("cluster-guests.json");
    if let Ok(raw) = fs::read_to_string(&reg) {
        if let Ok(mut ids) = serde_json::from_str::<Vec<u32>>(&raw) {
            let prev = ids.len();
            ids.retain(|x| *x != id);
            if ids.len() != prev {
                crate::state::save_json_or_log(&reg, &ids);
            }
        }
    }
    let by_node = Path::new(DATA_ROOT).join("cluster-guests-by-node.json");
    if let Ok(raw) = fs::read_to_string(&by_node) {
        if let Ok(mut map) = serde_json::from_str::<std::collections::HashMap<String, Vec<u32>>>(&raw) {
            let mut changed = false;
            for list in map.values_mut() {
                let prev = list.len();
                list.retain(|x| *x != id);
                if list.len() != prev {
                    changed = true;
                }
            }
            if changed {
                crate::state::save_json_or_log(&by_node, &map);
            }
        }
    }
}

pub fn create_cluster(req: CreateClusterRequest) -> Result<ClusterState, String> {
    let _lock = crate::state::lock();
    ensure_dirs()?;
    let name = sanitize_tag(&req.cluster_name)?;
    let now = now_secs();
    let token = format!("timely-join-{}", crate::auth::random_hex(24));
    let local_host = fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "timelyve".into());
    let primary_endpoint = detect_primary_endpoint(req.endpoint.as_deref(), &[]);

    let state = ClusterState {
        cluster_name: name,
        join_token: token,
        nodes: vec![ClusterNode {
            name: local_host,
            endpoint: primary_endpoint,
            role: "primary".into(),
            status: "online".into(),
            added_at: now,
            tls_pin: local_tls_pin().unwrap_or_default(),
        }],
    };
    save_cluster(&state)?;
    Ok(state)
}

pub fn add_cluster_node(req: JoinNodeRequest) -> Result<ClusterState, String> {
    ensure_dirs()?;
    let mut state = load_cluster().ok_or_else(|| "Create a cluster first".to_string())?;
    let provided_tok = req.token.as_deref().map(str::trim).unwrap_or("");
    if !state.join_token.is_empty() && !crate::auth::constant_time_eq(provided_tok, &state.join_token) {
        return Err("Invalid cluster join token".into());
    }
    let node_name = sanitize_tag(&req.name)?;
    let endpoint = req.endpoint.trim().trim_end_matches('/').to_string();
    if !endpoint.starts_with("http://") && !endpoint.starts_with("https://") {
        return Err("Node endpoint must start with http:// or https://".into());
    }
    if endpoint.contains('@') {
        return Err("Node endpoint must not contain a user name".into());
    }
    let endpoint = https_for_remote(&endpoint);
    if state.nodes.iter().any(|n| n.name == node_name) {
        return Err(format!("Node '{node_name}' is already in the cluster"));
    }
    // Without SSH access yet the pin stays empty; the next sync records it.
    let tls_pin = fetch_tls_pin_over_ssh(&endpoint).unwrap_or_default();
    let _lock = crate::state::lock();
    state = load_cluster().unwrap_or(state);
    if state.nodes.iter().any(|n| n.name == node_name) {
        return Err(format!("Node '{node_name}' is already in the cluster"));
    }
    state.nodes.push(ClusterNode {
        name: node_name,
        endpoint,
        role: "member".into(),
        status: "joined".into(),
        added_at: now_secs(),
        tls_pin,
    });
    save_cluster(&state)?;
    Ok(state)
}

/// Ask the primary of an existing cluster to add this node. The token is only
/// sent to a host whose key was read over SSH.
pub async fn join_existing_cluster(req: JoinNodeRequest) -> Result<ClusterState, String> {
    ensure_dirs()?;
    crate::state::check_json::<ClusterState>(&cluster_path())?;
    let token = req.token.as_deref().map(str::trim).unwrap_or("").to_string();
    if token.is_empty() || !token.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err("Enter the join token that the primary node shows under Datacenter -> Cluster".into());
    }
    let endpoint = req.endpoint.trim().trim_end_matches('/').to_string();
    if !endpoint.starts_with("https://") || endpoint.contains('@') {
        return Err("The endpoint must look like https://192.168.1.50:8006".into());
    }
    let host = extract_host(&endpoint);
    if host.is_empty() || is_loopback_host(&host) {
        return Err("Enter the address of the other node, not of this one".into());
    }
    let ep = endpoint.clone();
    let tls_pin = tokio::task::spawn_blocking(move || fetch_tls_pin_over_ssh(&ep))
        .await
        .ok()
        .flatten()
        .ok_or_else(|| format!("This node has no root SSH access to {host}. Set up SSH keys between the nodes first (ssh-copy-id root@{host}, and the same the other way round)"))?;
    let primary = ClusterNode {
        name: sanitize_tag(&req.name)?,
        endpoint,
        role: "primary".into(),
        status: "online".into(),
        added_at: now_secs(),
        tls_pin,
    };
    let me = fs::read_to_string("/etc/hostname").map(|s| s.trim().to_string()).unwrap_or_default();
    let body = serde_json::json!({
        "name": sanitize_tag(&me)?,
        "endpoint": detect_primary_endpoint(None, std::slice::from_ref(&host)),
        "token": token,
    });
    let mut call = peer_request(&primary, "/api/v1/cluster/join", &token, PeerCreds::default())?;
    // On stdin with the headers: arguments are visible to other users.
    call.headers.push_str("header = \"Content-Type: application/json\"\n");
    call.headers.push_str(&format!("data = {}\n", serde_json::to_string(&body.to_string()).map_err(|e| e.to_string())?));
    let out = run_peer_curl(&call, &["-s", "--max-time", "60"]).await?;
    if !out.status.success() {
        return Err(format!("{host} cannot be reached: {}", peer_curl_error(&out)));
    }
    let answer: serde_json::Value = serde_json::from_slice(&out.stdout).map_err(|_| format!("{host} gave no usable answer"))?;
    if let Some(e) = answer.get("error").and_then(|e| e.as_str()) {
        return Err(if e == "Authentication required" { format!("{host} does not accept this join token") } else { format!("{host}: {e}") });
    }
    let mut state: ClusterState = serde_json::from_value(answer["data"].clone()).map_err(|_| format!("{host} gave no usable answer"))?;
    if let Some(node) = state.nodes.iter_mut().find(|n| n.tls_pin.is_empty() && extract_host(&n.endpoint) == host) {
        node.tls_pin = primary.tls_pin;
    }
    save_cluster(&state)?;
    // The primary only sends its files to a node with an older version.
    let _ = fs::remove_file("/etc/timely/cluster.version");
    crate::shared_files::forget_agreement();
    Ok(state)
}

pub fn remove_cluster_node(name: &str) -> Result<ClusterState, String> {
    let _lock = crate::state::lock();
    let mut state = load_cluster().ok_or_else(|| "No cluster configured".to_string())?;
    state.nodes.retain(|n| n.name != name || n.role == "primary");
    save_cluster(&state)?;
    Ok(state)
}

pub fn list_ha_resources() -> Vec<HaResource> {
    fs::read_to_string(ha_path())
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn ha_groups_path() -> PathBuf {
    Path::new(DATA_ROOT).join("ha-groups.json")
}

pub fn list_ha_groups() -> Vec<HaGroup> {
    fs::read_to_string(ha_groups_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn upsert_ha_group(req: UpsertHaGroupRequest) -> Result<Vec<HaGroup>, String> {
    let _lock = crate::state::lock();
    ensure_dirs()?;
    let name = sanitize_tag(&req.name)?;
    let mut list = list_ha_groups();
    list.retain(|g| g.name != name);
    list.push(HaGroup {
        name,
        nodes: req.nodes.into_iter().filter_map(|n| sanitize_tag(&n).ok()).collect(),
        restricted: req.restricted.unwrap_or(false),
        nofailback: req.nofailback.unwrap_or(false),
        priorities: req.priorities.unwrap_or_default(),
        comment: req.comment.unwrap_or_default(),
    });
    crate::state::save_json(ha_groups_path(), &list)?;
    Ok(list)
}

pub fn delete_ha_group(name: &str) -> Result<Vec<HaGroup>, String> {
    let _lock = crate::state::lock();
    let mut list = list_ha_groups();
    list.retain(|g| g.name != name);
    crate::state::save_json(ha_groups_path(), &list)?;
    Ok(list)
}

fn ha_affinity_path() -> PathBuf {
    Path::new(DATA_ROOT).join("ha-affinity.json")
}

pub fn list_ha_affinity() -> Vec<HaAffinityRule> {
    fs::read_to_string(ha_affinity_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn upsert_ha_affinity(req: UpsertHaAffinityRequest) -> Result<Vec<HaAffinityRule>, String> {
    let _lock = crate::state::lock();
    ensure_dirs()?;
    let name = sanitize_tag(&req.name)?;
    let kind = match req.kind.trim().to_lowercase().as_str() {
        "positive" => "positive".into(),
        "negative" => "negative".into(),
        _ => return Err("Affinity rule kind must be 'positive' or 'negative'".into()),
    };
    let resources: Vec<String> = req
        .resources
        .into_iter()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '-' | '_'))
        })
        .collect();
    if resources.len() < 2 {
        return Err("Affinity rule needs at least 2 resources (e.g. vm:100, ct:101)".into());
    }
    let mut list = list_ha_affinity();
    list.retain(|r| r.name != name);
    list.push(HaAffinityRule {
        name,
        kind,
        resources,
        comment: req.comment.unwrap_or_default(),
    });
    crate::state::save_json(ha_affinity_path(), &list)?;
    Ok(list)
}

pub fn delete_ha_affinity(name: &str) -> Result<Vec<HaAffinityRule>, String> {
    let _lock = crate::state::lock();
    let mut list = list_ha_affinity();
    list.retain(|r| r.name != name);
    crate::state::save_json(ha_affinity_path(), &list)?;
    Ok(list)
}

fn load_watchdog_cfg() -> HaWatchdogConfig {
    fs::read_to_string("/etc/timely/ha-watchdog.json")
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn get_watchdog_cfg() -> HaWatchdogConfig {
    load_watchdog_cfg()
}

pub fn save_watchdog_cfg(cfg: HaWatchdogConfig) -> Result<HaWatchdogConfig, String> {
    let _lock = crate::state::lock();
    let _ = fs::create_dir_all("/etc/timely");
    crate::state::save_secret_json("/etc/timely/ha-watchdog.json", &cfg)?;
    load_softdog();
    Ok(cfg)
}

/// Every node needs the watchdog, not only the one where it was switched on: a
/// node that is cut off has to stop its guests before others start them.
pub fn load_softdog() {
    const AT_BOOT: &str = "/etc/modules-load.d/timely-softdog.conf";
    if !load_watchdog_cfg().softdog_enabled {
        let _ = fs::remove_file(AT_BOOT);
        return;
    }
    if !Path::new(AT_BOOT).exists() {
        let _ = fs::create_dir_all("/etc/modules-load.d");
        let _ = fs::write(AT_BOOT, "softdog\n");
    }
    const OPTIONS: &str = "/etc/modprobe.d/timely-softdog.conf";
    if !Path::new(OPTIONS).exists() {
        // 60 seconds, which is the default, is longer than the others wait.
        let _ = fs::create_dir_all("/etc/modprobe.d");
        let _ = fs::write(OPTIONS, "options softdog soft_margin=30\n");
    }
    if !Path::new("/sys/module/softdog").exists() {
        let _ = std::process::Command::new("modprobe").args(["softdog", "soft_margin=30"]).status();
    }
}

async fn push_ha_state_to_alive_peers(peers: &[ClusterNode], local_host: &str, fenced_peers: &[String]) {
    let hp = ha_path();
    if !hp.exists() {
        return;
    }
    for peer in peers {
        if peer.name == local_host || fenced_peers.contains(&peer.name) {
            continue;
        }
        let host = extract_host(&peer.endpoint);
        if host.is_empty() || is_loopback_host(&host) {
            continue;
        }
        let _ = tokio::process::Command::new("scp")
            .args([
                "-o", "BatchMode=yes",
                "-o", "ConnectTimeout=5",
                "-o", "StrictHostKeyChecking=accept-new",
                &hp.to_string_lossy(),
                &format!("root@{host}:/var/lib/timely/ha.json"),
            ])
            .status()
            .await;
    }
}

fn ha_config_cache_dir() -> PathBuf {
    Path::new(DATA_ROOT).join("ha-configs")
}

pub fn upsert_ha_resource(req: UpsertHaRequest) -> Result<Vec<HaResource>, String> {
    let _lock = crate::state::lock();
    ensure_dirs()?;
    let mut list = list_ha_resources();
    let local_host = fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "timelyve".into());
    let rtype = if req.resource_type.as_deref() == Some("ct") { "ct" } else { "vm" };
    let desired_state = match req.desired_state.trim().to_lowercase().as_str() {
        "stopped" => "stopped",
        "disabled" => "disabled",
        "ignored" => "ignored",
        _ => "started",
    }
    .to_string();
    let enabled = if desired_state == "disabled" || desired_state == "ignored" {
        false
    } else {
        req.enabled.unwrap_or(true)
    };
    let entry = HaResource {
        vmid: req.vmid,
        resource_type: rtype.into(),
        ct_name: req.ct_name.unwrap_or_default(),
        group: req.group.unwrap_or_default(),
        owner_node: req.owner_node.filter(|s| !s.trim().is_empty()).unwrap_or(local_host),
        desired_state,
        max_restart: req.max_restart.unwrap_or(3).min(10),
        max_relocate: req.max_relocate.unwrap_or(1).min(10),
        enabled,
    };
    if let Some(existing) = list.iter_mut().find(|r| r.vmid == req.vmid && r.resource_type == entry.resource_type) {
        *existing = entry;
    } else {
        list.push(entry);
    }
    crate::state::save_json(ha_path(), &list)?;
    Ok(list)
}

/// Record on which node a guest runs now. `false` if HA does not know it.
fn set_ha_owner(kind: &str, vmid: u32, owner: &str) -> bool {
    let _lock = crate::state::lock();
    let mut list = list_ha_resources();
    let Some(entry) = list.iter_mut().find(|r| r.vmid == vmid && r.resource_type == kind) else { return false };
    entry.owner_node = owner.to_string();
    crate::state::save_json_or_log(ha_path(), &list);
    true
}

/// What HA wants now, not what it wanted when a round began: a round can take
/// long, and somebody may have stopped the guest since.
fn ha_still_wants(old: &HaResource, state: &str) -> bool {
    list_ha_resources()
        .iter()
        .any(|r| r.vmid == old.vmid && r.resource_type == old.resource_type && r.enabled && r.desired_state == state)
}

/// Guests that HA starts, after it asked the other nodes. Nothing else may
/// start them when the node comes up.
pub fn started_by_ha(guest: &crate::forget::GuestRef) -> bool {
    load_cluster().is_some_and(|c| c.nodes.len() > 1) && list_ha_resources().iter().any(|r| r.enabled && is_ha_entry_of(r, guest))
}

fn is_ha_entry_of(entry: &HaResource, guest: &crate::forget::GuestRef) -> bool {
    use crate::forget::GuestRef;
    match guest {
        GuestRef::Vm(id) => entry.resource_type != "ct" && entry.vmid == *id,
        GuestRef::Ct(name, id) => entry.resource_type == "ct" && (entry.ct_name == *name || Some(entry.vmid) == *id),
    }
}

/// Starting or stopping an HA guest by hand is also what HA should want.
/// Otherwise it would undo it. Returns what to tell the user.
pub async fn follow_power_action(guest: &crate::forget::GuestRef, start: bool) -> Option<String> {
    let wanted = if start { "started" } else { "stopped" };
    if !change_ha_state(guest, wanted) {
        return None;
    }
    if let Some(cluster) = load_cluster() {
        push_ha_state_to_alive_peers(&cluster.nodes, &local_node_name(), &[]).await;
    }
    Some(format!("Its HA state is now '{wanted}'"))
}

fn change_ha_state(guest: &crate::forget::GuestRef, wanted: &str) -> bool {
    let _lock = crate::state::lock();
    let mut list = list_ha_resources();
    let mut changed = false;
    for entry in list.iter_mut().filter(|e| is_ha_entry_of(e, guest) && e.enabled) {
        if matches!(entry.desired_state.as_str(), "started" | "stopped") && entry.desired_state != wanted {
            entry.desired_state = wanted.into();
            changed = true;
        }
    }
    changed && crate::state::save_json(ha_path(), &list).map_err(|e| eprintln!("{e}")).is_ok()
}

fn local_node_name() -> String {
    fs::read_to_string("/etc/hostname").map(|s| s.trim().to_string()).unwrap_or_else(|_| "timelyve".into())
}

/// A guest that is being restored, moved or removed is not for HA to start.
fn lock_for_ha_start(ha: &HaResource, ct_name: &str) -> Option<crate::busy::GuestLock> {
    let guest = if ha.resource_type == "ct" {
        crate::forget::GuestRef::Ct(ct_name.to_string(), None)
    } else {
        crate::forget::GuestRef::Vm(ha.vmid)
    };
    ha_still_wants(ha, "started").then(|| crate::busy::begin(&guest, "a start").ok()).flatten()
}

pub fn delete_ha_resource(vmid: u32) -> Result<Vec<HaResource>, String> {
    let _lock = crate::state::lock();
    let mut list = list_ha_resources();
    list.retain(|r| r.vmid != vmid);
    crate::state::save_json(ha_path(), &list)?;
    Ok(list)
}

/// Remove a guest from HA and from the affinity rules.
pub fn forget_ha_guest(guest: &crate::forget::GuestRef) -> Result<(), String> {
    let _lock = crate::state::lock();
    use crate::forget::GuestRef;
    let mut list = list_ha_resources();
    let before = list.len();
    list.retain(|r| match guest {
        GuestRef::Vm(id) => r.resource_type == "ct" || r.vmid != *id,
        GuestRef::Ct(name, id) => r.resource_type != "ct" || (r.ct_name != *name && Some(r.vmid) != *id),
    });
    if list.len() != before {
        crate::state::save_json(ha_path(), &list)?;
    }
    let mut rules = list_ha_affinity();
    let before: usize = rules.iter().map(|r| r.resources.len()).sum();
    rules.iter_mut().for_each(|r| r.resources.retain(|s| !guest.has_scope(s)));
    if rules.iter().map(|r| r.resources.len()).sum::<usize>() != before {
        rules.retain(|r| !r.resources.is_empty());
        crate::state::save_json(ha_affinity_path(), &rules)?;
    }
    Ok(())
}

/// Whether no other live node runs the guest. This node may have been down and
/// not know yet that another one took it over.
async fn free_to_start(ha: &HaResource, nodes: &[ClusterNode], local_host: &str, fenced: &[String], token: &str) -> bool {
    let list = if ha.resource_type == "ct" { "/api/v1/containers" } else { "/api/v1/vms" };
    let mut unanswered = false;
    for peer in nodes {
        if peer.name == local_host || fenced.contains(&peer.name) || is_loopback_host(&extract_host(&peer.endpoint)) {
            continue;
        }
        let Some(answer) = peer_http_get(peer, list, token, PeerCreds::default()).await else {
            unanswered = true;
            continue;
        };
        if answer.get("data").and_then(|d| d.as_array()).is_some_and(|guests| guests.iter().any(|g| runs_guest_of(ha, g))) {
            set_ha_owner(&ha.resource_type, ha.vmid, &peer.name);
            return false;
        }
    }
    if unanswered {
        // A second copy could corrupt the disk. A node that is really gone gets
        // fenced and does not count in a later round.
        eprintln!("HA start of {}:{} postponed: a live node did not answer", ha.resource_type, ha.vmid);
    }
    !unanswered
}

/// `guest` is an entry of the list of a node.
fn runs_guest_of(ha: &HaResource, guest: &serde_json::Value) -> bool {
    let id = |v: Option<&serde_json::Value>| v.and_then(|x| x.as_u64()) == Some(ha.vmid as u64);
    let text = |key: &str| guest.get(key).and_then(|v| v.as_str()).unwrap_or("");
    if ha.resource_type == "ct" {
        return (id(guest.get("ctid")) || (!ha.ct_name.is_empty() && text("name") == ha.ct_name)) && text("state") == "running";
    }
    id(guest.get("id").or_else(|| guest.get("config")?.get("id"))) && text("status") == "running"
}

/// After a failover the node that was down still has the settings of the guest,
/// which would be listed twice and could be started twice. The disks are on
/// shared storage and belong to the other node now.
async fn drop_taken_over_guest(ha: &HaResource, nodes: &[ClusterNode], token: &str) {
    let ct_dir = Path::new("/var/lib/lxc").join(&ha.ct_name);
    let is_ct = ha.resource_type == "ct";
    let settings = if is_ct { ct_dir.join("config") } else { vm_config_path(ha.vmid) };
    // New ones belong to a guest that is just moving here.
    let is_old = fs::metadata(&settings).and_then(|m| m.modified()).is_ok_and(|t| t.elapsed().is_ok_and(|age| age.as_secs() > 600));
    if (is_ct && ha.ct_name.is_empty()) || !is_old {
        return;
    }
    let Some(owner) = nodes.iter().find(|n| n.name == ha.owner_node) else { return };
    let list = if is_ct { "/api/v1/containers" } else { "/api/v1/vms" };
    let there = peer_http_get(owner, list, token, PeerCreds::default()).await;
    if !there.as_ref().and_then(|v| v.get("data")?.as_array()).is_some_and(|guests| guests.iter().any(|g| runs_guest_of(ha, g))) {
        return;
    }
    let guest = if is_ct { crate::forget::GuestRef::Ct(ha.ct_name.clone(), None) } else { crate::forget::GuestRef::Vm(ha.vmid) };
    let Ok(_lock) = crate::busy::begin(&guest, "its removal after a failover") else { return };
    if is_ct {
        let Some(ct) = crate::lxc::list_containers().unwrap_or_default().into_iter().find(|c| c.name == ha.ct_name) else { return };
        let volumes_shared = ct.mp_volumes.iter().all(|row| row.split('|').nth(1).is_none_or(crate::storage_pools::is_shared_volume_path));
        if ct.state != "stopped" || !ct.rootfs_path.ends_with(".raw") || !crate::storage_pools::is_shared_volume_path(&ct.rootfs_path) || !volumes_shared {
            return;
        }
        // Only the settings: whatever else is in there is not ours to judge.
        let _ = fs::remove_file(&settings);
        let _ = fs::remove_dir(ct_dir.join("rootfs"));
        let _ = fs::remove_dir(&ct_dir);
    } else {
        let Some(vm) = list_vms().unwrap_or_default().into_iter().find(|v| v.config.id == ha.vmid) else { return };
        let on_shared = |storage: &str, volume: &str| volume.starts_with("rbd:") || crate::storage_pools::is_shared_volume_path(volume) || (volume.is_empty() && crate::storage_pools::is_shared_storage(storage));
        let extra_shared = (0..vm.config.extra_disks.len()).all(|i| {
            let (storage, _) = crate::kvm::extra_disk_storage_and_bus(&vm.config, i);
            on_shared(&storage, vm.config.extra_disk_meta.get(i).map(|m| m.volume_uri.trim()).unwrap_or(""))
        });
        if vm.status != "stopped" || !on_shared(&vm.config.storage, vm.config.volume_uri.trim()) || !extra_shared {
            return;
        }
        let _ = fs::remove_file(&settings);
    }
    println!("HA: {}:{} runs on {} now, its settings were removed here", ha.resource_type, ha.vmid, ha.owner_node);
}

/// Background HA watchdog: checks cluster quorum, optionally pets /dev/watchdog (softdog),
/// enforces HA Groups + PVE 9 Affinity Rules + CRS load-aware peer selection,
/// auto-restarts local HA VMs & LXC CTs, and performs cross-node failover for dead peers.
pub async fn run_ha_watchdog() {
    use std::io::Write;
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(15));
    let mut dead_streaks: std::collections::HashMap<String, u8> = std::collections::HashMap::new();
    let mut restart_counts: std::collections::HashMap<(String, u32), u32> = std::collections::HashMap::new();
    let mut relocate_counts: std::collections::HashMap<(String, u32), u32> = std::collections::HashMap::new();
    let mut wdt_fd: Option<fs::File> = None;
    loop {
        interval.tick().await;
        let _ = tokio::task::spawn_blocking(crate::storage_pools::ensure_remote_pools_mounted).await;
        let ha_list = list_ha_resources();
        let local_host = fs::read_to_string("/etc/hostname")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "timelyve".into());

        let mut fenced_peers: Vec<String> = Vec::new();
        let mut peer_loads: Vec<(String, f64)> = Vec::new();
        let mut cluster_nodes: Vec<ClusterNode> = Vec::new();
        let mut cluster_token = String::new();
        let mut has_quorum = true;
        let local_tel = crate::telemetry::collect_telemetry();
        let local_mem_pct = if local_tel.mem_total_bytes > 0 {
            (local_tel.mem_used_bytes as f64 / local_tel.mem_total_bytes as f64) * 100.0
        } else {
            0.0
        };
        let local_load_score = local_tel.cpu_usage_pct as f64 + local_mem_pct;

        if let Some(mut cl) = load_cluster() {
            cluster_nodes = cl.nodes.clone();
            cluster_token = cl.join_token.clone();
            if cl.nodes.len() > 1 {
                let qs = crate::enterprise::quorum_status();
                let ctok = cl.join_token.clone();
                let mut reachable_peers = 0usize;
                for peer in &cl.nodes {
                    if peer.name == local_host || is_loopback_host(&extract_host(&peer.endpoint)) {
                        continue;
                    }
                    let alive_tel = peer_http_get(peer, "/api/v1/node/telemetry", &ctok, PeerCreds::default()).await;
                    let alive = alive_tel.is_some()
                        || peer_is_healthy(peer).await;
                    if alive {
                        reachable_peers += 1;
                        dead_streaks.insert(peer.name.clone(), 0);
                        let p_cpu = alive_tel
                            .as_ref()
                            .and_then(|v| v.get("telemetry"))
                            .and_then(|d| d.get("cpu_usage_pct"))
                            .and_then(|x| x.as_f64())
                            .unwrap_or(50.0);
                        let p_mem_u = alive_tel
                            .as_ref()
                            .and_then(|v| v.get("telemetry"))
                            .and_then(|d| d.get("mem_used_bytes"))
                            .and_then(|x| x.as_f64())
                            .unwrap_or(0.0);
                        let p_mem_t = alive_tel
                            .as_ref()
                            .and_then(|v| v.get("telemetry"))
                            .and_then(|d| d.get("mem_total_bytes"))
                            .and_then(|x| x.as_f64())
                            .unwrap_or(1.0);
                        let score = p_cpu + (p_mem_u / p_mem_t.max(1.0)) * 100.0;
                        peer_loads.push((peer.name.clone(), score));
                    } else {
                        let cnt = dead_streaks.entry(peer.name.clone()).or_insert(0);
                        *cnt = cnt.saturating_add(1);
                        if *cnt == 3 {
                            println!("HA watchdog: fenced dead peer {}", peer.name);
                        }
                        if *cnt >= 3 {
                            fenced_peers.push(peer.name.clone());
                        }
                    }
                }
                has_quorum = evaluate_cluster_quorum(
                    cl.nodes.len(),
                    reachable_peers,
                    qs.corosync_installed,
                    qs.quorate,
                );
                if has_quorum {
                    // Automatic primary promotion if primary is fenced and this node is first surviving member
                    if let Some(prim) = cl.nodes.iter().find(|n| n.role == "primary").map(|n| n.name.clone()) {
                        if fenced_peers.contains(&prim) {
                            if let Some(first_alive) = cl.nodes.iter().find(|n| !fenced_peers.contains(&n.name)).map(|n| n.name.clone()) {
                                if first_alive == local_host {
                                    let _lock = crate::state::lock();
                                    cl = load_cluster().unwrap_or(cl);
                                    for n in &mut cl.nodes {
                                        n.role = if n.name == local_host { "primary".into() } else { "member".into() };
                                    }
                                    let _ = save_cluster(&cl);
                                }
                            }
                        }
                    }
                }
            }
        }
        let _ = tokio::task::spawn_blocking(load_softdog).await;
        if has_quorum && load_watchdog_cfg().softdog_enabled && Path::new("/dev/watchdog").exists() {
            if wdt_fd.is_none() {
                wdt_fd = fs::OpenOptions::new().write(true).open("/dev/watchdog").ok();
            }
            if let Some(ref mut f) = wdt_fd {
                let _ = f.write_all(b"1");
            }
        }
        if !has_quorum || ha_list.is_empty() {
            continue;
        }

        let ha_maint = get_ha_maintenance();
        if ha_maint.maintenance_nodes.contains(&local_host) {
            continue;
        }
        let groups = list_ha_groups();
        let affinity_rules = list_ha_affinity();
        let vms = list_vms().unwrap_or_default();
        let cts = crate::lxc::list_containers().unwrap_or_default();
        let running_keys: Vec<String> = vms
            .iter()
            .filter(|v| v.status == "running")
            .map(|v| format!("vm:{}", v.config.id))
            .chain(
                cts.iter()
                    .filter(|c| c.state == "running")
                    .map(|c| format!("ct:{}", c.ctid)),
            )
            .collect();

        for ha in ha_list.iter().filter(|h| !h.owner_node.is_empty() && h.owner_node != local_host) {
            drop_taken_over_guest(ha, &cluster_nodes, &cluster_token).await;
        }

        for ha in ha_list.iter().filter(|h| h.enabled && h.desired_state == "stopped") {
            let is_mine = ha.owner_node.is_empty() || ha.owner_node == local_host;
            if !is_mine {
                continue;
            }
            if ha.resource_type == "vm" {
                if vms.iter().any(|v| v.config.id == ha.vmid && v.status == "running") && ha_still_wants(ha, "stopped") {
                    let _ = crate::kvm::stop_vm(ha.vmid, false);
                }
            } else if ha.resource_type == "ct" {
                let target_ct = if !ha.ct_name.is_empty() {
                    cts.iter().find(|c| c.name == ha.ct_name)
                } else {
                    cts.iter().find(|c| c.ctid == ha.vmid)
                };
                if let Some(ct) = target_ct.filter(|c| c.state == "running" && ha_still_wants(ha, "stopped")) {
                    let _ = crate::lxc::container_action(&ct.name, "stop");
                }
            }
        }

        for ha in ha_list.iter().filter(|h| h.enabled && h.desired_state == "started") {
            let group_ref = groups.iter().find(|g| g.name == ha.group);
            let group_allows = group_ref
                .map(|g| !g.restricted || g.nodes.contains(&local_host))
                .unwrap_or(true);
            if !group_allows {
                continue;
            }
            let res_key = format!("{}:{}", ha.resource_type, ha.vmid);
            let owner_in_maint = !ha.owner_node.is_empty() && ha_maint.maintenance_nodes.contains(&ha.owner_node);
            let owner_alive = !ha.owner_node.is_empty() && peer_loads.iter().any(|(p, _)| p == &ha.owner_node);
            if group_ref.map(|g| g.nofailback).unwrap_or(false) && !ha.owner_node.is_empty() && ha.owner_node != local_host && owner_alive && !owner_in_maint {
                continue;
            }
            let is_failover = !ha.owner_node.is_empty()
                && ha.owner_node != local_host
                && (fenced_peers.contains(&ha.owner_node) || owner_in_maint);
            if is_failover && !owner_in_maint && !load_watchdog_cfg().softdog_enabled {
                eprintln!(
                    "HA failover skipped for {}:{} (enable softdog watchdog or maintenance mode to avoid split-brain)",
                    ha.resource_type, ha.vmid
                );
                continue;
            }
            let is_mine = ha.owner_node.is_empty() || ha.owner_node == local_host || is_failover;
            if !is_mine {
                continue;
            }
            if is_failover && !peer_loads.is_empty() {
                // Respect HA Group per-node priorities during failover (higher wins).
                let local_prio = group_ref.and_then(|g| g.priorities.get(&local_host).copied()).unwrap_or(0);
                let higher_prio_alive = peer_loads.iter().any(|(pname, _)| {
                    if ha_maint.maintenance_nodes.contains(pname) {
                        return false;
                    }
                    let allowed = group_ref.map(|g| !g.restricted || g.nodes.contains(pname)).unwrap_or(true);
                    allowed && group_ref.and_then(|g| g.priorities.get(pname).copied()).unwrap_or(0) > local_prio
                });
                if higher_prio_alive {
                    continue;
                }
                // Enforce negative/positive affinity & CRS load score during failover
                let neg_conflict = affinity_rules.iter().any(|r| {
                    r.kind == "negative"
                        && r.resources.contains(&res_key)
                        && r.resources.iter().any(|other| other != &res_key && running_keys.contains(other))
                });
                let pos_bonus = affinity_rules.iter().any(|r| {
                    r.kind == "positive"
                        && r.resources.contains(&res_key)
                        && r.resources.iter().any(|other| other != &res_key && running_keys.contains(other))
                });
                if neg_conflict {
                    continue;
                }
                if !pos_bonus {
                    let better_peer_exists = peer_loads.iter().any(|(pname, pscore)| {
                        if ha_maint.maintenance_nodes.contains(pname) {
                            return false;
                        }
                        let same_or_higher = group_ref.and_then(|g| g.priorities.get(pname).copied()).unwrap_or(0) >= local_prio;
                        same_or_higher && (*pscore + 1.0 < local_load_score
                            || ((*pscore - local_load_score).abs() <= 1.0 && pname < &local_host))
                    });
                    if better_peer_exists {
                        continue;
                    }
                }
            }
            let rk = (ha.resource_type.clone(), ha.vmid);
            if ha.resource_type == "ct" {
                let target_ct = if !ha.ct_name.is_empty() {
                    cts.iter().find(|c| c.name == ha.ct_name)
                } else {
                    cts.iter().find(|c| c.ctid == ha.vmid)
                };
                if let Some(ct) = target_ct {
                    if ct.state == "running" {
                        restart_counts.remove(&rk);
                    } else {
                        if !free_to_start(ha, &cluster_nodes, &local_host, &fenced_peers, &cluster_token).await {
                            continue;
                        }
                        let Some(_lock) = lock_for_ha_start(ha, &ct.name) else { continue };
                        let cnt = restart_counts.entry(rk.clone()).or_insert(0);
                        if *cnt < ha.max_restart.max(1) {
                            *cnt += 1;
                            if crate::lxc::container_action(&ct.name, "start").is_ok() {
                                if is_failover {
                                    set_ha_owner("ct", ha.vmid, &local_host);
                                }
                                if crate::system::get_notification_config().notify_on_ha {
                                    let _ = crate::system::dispatch_notification(
                                        "HA Auto-Recovery",
                                        &format!("Started CT {} ({}) on {}", ct.name, ct.ctid, local_host),
                                    )
                                    .await;
                                }
                            }
                        }
                    }
                }
            } else if let Some(vm) = vms.iter().find(|v| v.config.id == ha.vmid) {
                if vm.status == "running" {
                    restart_counts.remove(&rk);
                } else if vm.status == "stopped" {
                    if !free_to_start(ha, &cluster_nodes, &local_host, &fenced_peers, &cluster_token).await {
                        continue;
                    }
                    let Some(_lock) = lock_for_ha_start(ha, "") else { continue };
                    let cnt = restart_counts.entry(rk.clone()).or_insert(0);
                    if *cnt < ha.max_restart.max(1) {
                        *cnt += 1;
                        if start_vm(ha.vmid).is_ok() {
                            if is_failover {
                                println!(
                                    "HA failover: started VM {} ({}) on {} (from dead peer {})",
                                    vm.config.name, vm.config.id, local_host, ha.owner_node
                                );
                                set_ha_owner("vm", ha.vmid, &local_host);
                                push_ha_state_to_alive_peers(&cluster_nodes, &local_host, &fenced_peers).await;
                            }
                            if crate::system::get_notification_config().notify_on_ha {
                                let _ = crate::system::dispatch_notification(
                                    "HA Auto-Recovery",
                                    &format!("Started VM {} ({}) on {}", vm.config.name, vm.config.id, local_host),
                                )
                                .await;
                            }
                        }
                    }
                }
            } else if is_failover && ha.resource_type == "vm" {
                if !free_to_start(ha, &cluster_nodes, &local_host, &fenced_peers, &cluster_token).await {
                    continue;
                }
                let shadow_cfg_path = ha_config_cache_dir().join(format!("vm-{}.json", ha.vmid));
                let Ok(raw_cfg) = fs::read_to_string(&shadow_cfg_path) else { continue };
                let Ok(shadow_vm) = serde_json::from_str::<crate::kvm::VmConfig>(&raw_cfg) else { continue };
                let disk_ok = if !shadow_vm.volume_uri.is_empty() {
                    shadow_vm.volume_uri.starts_with("rbd:") || Path::new(&shadow_vm.volume_uri).exists()
                } else {
                    crate::kvm::vm_disk_path_for(ha.vmid, &shadow_vm.storage).exists()
                };
                if !disk_ok {
                    continue;
                }
                let Some(_lock) = lock_for_ha_start(ha, "") else { continue };
                let cnt = relocate_counts.entry(rk.clone()).or_insert(0);
                if *cnt < ha.max_relocate.max(1) {
                    *cnt += 1;
                    let _ = ensure_dirs();
                    let dst_cfg = vm_config_path(ha.vmid);
                    if fs::copy(&shadow_cfg_path, &dst_cfg).is_ok() {
                        let shadow_efi = ha_config_cache_dir().join(format!("vm-{}-efivars.qcow2", ha.vmid));
                        if shadow_efi.exists() {
                            let _ = fs::copy(&shadow_efi, crate::kvm::vm_efivars_path(ha.vmid));
                        }
                        match start_vm(ha.vmid) {
                            Ok(()) => {
                                println!(
                                    "HA failover: started VM {} ({}) on {} (from dead peer {})",
                                    shadow_vm.name, ha.vmid, local_host, ha.owner_node
                                );
                                set_ha_owner("vm", ha.vmid, &local_host);
                                push_ha_state_to_alive_peers(&cluster_nodes, &local_host, &fenced_peers).await;
                                if crate::system::get_notification_config().notify_on_ha {
                                    let _ = crate::system::dispatch_notification(
                                        "HA Auto-Recovery",
                                        &format!("Failover started VM {} ({}) on {}", shadow_vm.name, ha.vmid, local_host),
                                    )
                                    .await;
                                }
                            }
                            Err(e) => {
                                eprintln!("HA failover: failed starting VM {} on {}: {}", ha.vmid, local_host, e);
                                let _ = fs::remove_file(&dst_cfg);
                            }
                        }
                    }
                }
            } else if is_failover && ha.resource_type == "ct" && !ha.ct_name.is_empty() {
                if !free_to_start(ha, &cluster_nodes, &local_host, &fenced_peers, &cluster_token).await {
                    continue;
                }
                let shadow_ct_cfg = ha_config_cache_dir().join(format!("ct-{}.conf", ha.vmid));
                let Ok(raw_ct_cfg) = fs::read_to_string(&shadow_ct_cfg) else { continue };
                let rootfs_line = raw_ct_cfg
                    .lines()
                    .find_map(|l| l.trim().strip_prefix("lxc.rootfs.path = "))
                    .map(str::trim)
                    .unwrap_or("");
                let rootfs_clean = rootfs_line.strip_prefix("loop:").unwrap_or(rootfs_line);
                if rootfs_clean.is_empty() || !crate::storage_pools::is_shared_volume_path(rootfs_clean) || !Path::new(rootfs_clean).exists() {
                    continue;
                }
                let Some(_lock) = lock_for_ha_start(ha, &ha.ct_name) else { continue };
                let cnt = relocate_counts.entry(rk.clone()).or_insert(0);
                if *cnt < ha.max_relocate.max(1) {
                    *cnt += 1;
                    let ct_dir = Path::new("/var/lib/lxc").join(&ha.ct_name);
                    let _ = fs::create_dir_all(&ct_dir);
                    if fs::copy(&shadow_ct_cfg, ct_dir.join("config")).is_ok() {
                        match crate::lxc::container_action(&ha.ct_name, "start") {
                            Ok(()) => {
                                println!("HA failover: started CT {} ({}) on {} (from peer {})", ha.ct_name, ha.vmid, local_host, ha.owner_node);
                                set_ha_owner("ct", ha.vmid, &local_host);
                                push_ha_state_to_alive_peers(&cluster_nodes, &local_host, &fenced_peers).await;
                            }
                            Err(e) => {
                                eprintln!("HA failover: failed starting CT {} on {}: {}", ha.ct_name, local_host, e);
                                let _ = fs::remove_dir_all(&ct_dir);
                            }
                        }
                    }
                }
            }
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ClusterPeerOverview {
    pub name: String,
    pub endpoint: String,
    pub role: String,
    pub online: bool,
    pub telemetry: Option<serde_json::Value>,
    pub vms: Vec<serde_json::Value>,
    pub containers: Vec<serde_json::Value>,
    pub pools: Vec<serde_json::Value>,
}

/// Header telling the peer on whose behalf a proxied request is made.
pub const CLUSTER_ROLE_HEADER: &str = "X-Timely-Cluster-Role";

/// Credentials attached to one peer request.
#[derive(Clone, Copy, Default)]
pub struct PeerCreds<'a> {
    pub cookie: Option<&'a str>,
    pub auth: Option<&'a str>,
    /// Role of the user a request is proxied for; `None` for cluster-internal
    /// calls. The peer never grants more than PVEAdmin to a non-Administrator.
    pub on_behalf_role: Option<&'a str>,
}

struct PeerRequest {
    url: String,
    tls_args: Vec<String>,
    /// curl config with the credential headers, passed on stdin (`-K -`).
    headers: String,
}

/// Prepare a request that carries cluster credentials. Remote nodes need
/// HTTPS and a recorded public key pin, otherwise nothing is sent.
fn peer_request(peer: &ClusterNode, path: &str, token: &str, creds: PeerCreds<'_>) -> Result<PeerRequest, String> {
    let endpoint = https_for_remote(peer.endpoint.trim_end_matches('/'));
    let mut tls_args: Vec<String> = Vec::new();
    if valid_tls_pin(&peer.tls_pin) && endpoint.starts_with("https://") {
        // -k only skips the CA check (nodes use self-signed certificates);
        // the public key itself must match the pin.
        tls_args.extend(["-k".into(), "--pinnedpubkey".into(), peer.tls_pin.clone()]);
    } else if is_loopback_endpoint(&endpoint) {
        tls_args.push("-k".into());
    } else {
        return Err(format!(
            "No TLS public key pin recorded for node '{}' yet: it is read over SSH during cluster sync (check root SSH access)",
            peer.name
        ));
    }
    let mut headers = String::new();
    for (name, value) in [("Cookie", creds.cookie), ("Authorization", creds.auth), ("X-Timely-Cluster-Token", Some(token))] {
        if let Some(h) = value.filter(|v| !v.is_empty()).and_then(|v| curl_cfg_header(name, v)) {
            headers.push_str(&h);
        }
    }
    if let Some(role) = creds.on_behalf_role {
        headers.push_str(&curl_cfg_header(CLUSTER_ROLE_HEADER, role).ok_or("Invalid role")?);
    }
    Ok(PeerRequest { url: format!("{endpoint}{path}"), tls_args, headers })
}

async fn run_peer_curl(req: &PeerRequest, args: &[&str]) -> Result<std::process::Output, String> {
    let mut child = tokio::process::Command::new("curl")
        .args(&req.tls_args)
        .args(args)
        .args(["-K", "-", &req.url])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    if let Some(mut sin) = child.stdin.take() {
        let _ = sin.write_all(req.headers.as_bytes()).await;
    }
    child.wait_with_output().await.map_err(|e| e.to_string())
}

fn peer_curl_error(out: &std::process::Output) -> String {
    if out.status.code() == Some(90) {
        return "TLS public key of the node does not match the recorded pin (a changed certificate is picked up by the next cluster sync)".into();
    }
    String::from_utf8_lossy(&out.stderr).trim().to_string()
}

async fn peer_http_get(peer: &ClusterNode, path: &str, token: &str, creds: PeerCreds<'_>) -> Option<serde_json::Value> {
    let req = peer_request(peer, path, token, creds).ok()?;
    let out = run_peer_curl(&req, &["-sf", "--max-time", "3"]).await.ok()?;
    if !out.status.success() {
        return None;
    }
    serde_json::from_slice(&out.stdout).ok()
}

/// Liveness probe. Sends no credentials and ignores the pin on purpose: a
/// node with a new certificate is still alive and must not be failed over.
async fn peer_is_healthy(peer: &ClusterNode) -> bool {
    let url = format!("{}/api/v1/health", peer.endpoint.trim_end_matches('/'));
    tokio::process::Command::new("curl")
        .args(["-skf", "--max-time", "3", &url])
        .stdin(std::process::Stdio::null())
        .output()
        .await
        .is_ok_and(|o| o.status.success() && serde_json::from_slice::<serde_json::Value>(&o.stdout).is_ok())
}

/// Seed instant cluster peer placeholders from local config so UI renders multi-node tree before live polling completes.
pub fn seed_peers_from_nodes(nodes: &[ClusterNode], local_host: &str) -> Vec<ClusterPeerOverview> {
    nodes
        .iter()
        .filter(|node| node.name != local_host && !is_loopback_host(&extract_host(&node.endpoint)))
        .map(|node| ClusterPeerOverview {
            name: node.name.clone(),
            endpoint: node.endpoint.clone(),
            role: node.role.clone(),
            online: false,
            telemetry: None,
            vms: Vec::new(),
            containers: Vec::new(),
            pools: Vec::new(),
        })
        .collect()
}

pub fn seed_cluster_peers_from_config() -> Vec<ClusterPeerOverview> {
    let Some(cl) = load_cluster() else { return Vec::new() };
    let local_host = fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "timelyve".into());
    seed_peers_from_nodes(&cl.nodes, &local_host)
}

/// Aggregate live telemetry, VMs, and CTs from all remote cluster peers for Single-Pane-of-Glass tree.
pub async fn fetch_cluster_peers(cookie: Option<&str>, auth: Option<&str>) -> Vec<ClusterPeerOverview> {
    let Some(cl) = load_cluster() else { return Vec::new() };
    let ctok = std::sync::Arc::new(cl.join_token);
    let local_host = fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "timelyve".into());
    let ck = cookie.map(str::to_string);
    let au = auth.map(str::to_string);
    let mut set = tokio::task::JoinSet::new();
    for (idx, node) in cl.nodes.into_iter().enumerate() {
        if node.name == local_host || is_loopback_host(&extract_host(&node.endpoint)) {
            continue;
        }
        let ck_i = ck.clone();
        let au_i = au.clone();
        let tok_i = std::sync::Arc::clone(&ctok);
        set.spawn(async move {
            let creds = PeerCreds { cookie: ck_i.as_deref(), auth: au_i.as_deref(), on_behalf_role: None };
            let tel = peer_http_get(&node, "/api/v1/node/telemetry", &tok_i, creds).await;
            let online = tel.is_some() || peer_is_healthy(&node).await;
            let (vms, containers, pools) = if tel.is_some() {
                let (vms_res, cts_res, pools_res) = tokio::join!(
                    peer_http_get(&node, "/api/v1/vms", &tok_i, creds),
                    peer_http_get(&node, "/api/v1/containers", &tok_i, creds),
                    peer_http_get(&node, "/api/v1/storage/pools", &tok_i, creds),
                );
                (
                    vms_res.and_then(|v| v.get("data").and_then(|d| d.as_array()).cloned()).unwrap_or_default(),
                    cts_res.and_then(|v| v.get("data").and_then(|d| d.as_array()).cloned()).unwrap_or_default(),
                    pools_res.and_then(|v| v.get("data").and_then(|d| d.as_array()).cloned()).unwrap_or_default(),
                )
            } else {
                (Vec::new(), Vec::new(), Vec::new())
            };
            (
                idx,
                ClusterPeerOverview {
                    name: node.name,
                    endpoint: node.endpoint,
                    role: node.role,
                    online,
                    telemetry: tel.and_then(|v| v.get("telemetry").cloned()),
                    vms,
                    containers,
                    pools,
                },
            )
        });
    }
    let mut indexed = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(item) = res {
            indexed.push(item);
        }
    }
    indexed.sort_by_key(|(idx, _)| *idx);
    indexed.into_iter().map(|(_, v)| v).collect()
}

/// Forward an API call from the local coordinator to a remote cluster peer node.
pub async fn proxy_peer_api(
    node_name: &str,
    method: &str,
    api_path: &str,
    body: Option<serde_json::Value>,
    creds: PeerCreds<'_>,
) -> Result<serde_json::Value, String> {
    let cl = load_cluster().ok_or_else(|| "Cluster not configured".to_string())?;
    let peer = cl
        .nodes
        .iter()
        .find(|n| n.name == node_name)
        .ok_or_else(|| format!("Cluster node '{node_name}' not found"))?;
    validate_peer_proxy_path(api_path)?;
    let m = match method.to_uppercase().as_str() {
        "GET" => "GET",
        "POST" => "POST",
        "PUT" => "PUT",
        "DELETE" => "DELETE",
        _ => return Err("Unsupported HTTP method".into()),
    };
    let req = peer_request(peer, api_path, &cl.join_token, creds)?;
    let max_time = if api_path.contains("/download")
        || api_path.contains("/oci")
        || api_path.contains("/updates/upgrade")
        || api_path.contains("/migrate")
        || api_path.contains("/backup")
        || api_path.contains("/restore")
        || api_path.contains("/templates")
        || api_path.contains("/iso")
    {
        "300"
    } else {
        "30"
    };
    let body_s = body.map(|b| b.to_string());
    let mut args = vec!["-sS", "--max-time", max_time, "-X", m, "-H", "Content-Type: application/json"];
    if let Some(b) = body_s.as_deref() {
        args.extend(["-d", b]);
    }
    let out = run_peer_curl(&req, &args).await.map_err(|e| format!("peer proxy failed: {e}"))?;
    if !out.status.success() {
        return Err(peer_curl_error(&out));
    }
    serde_json::from_slice(&out.stdout)
        .map_err(|_| format!("Invalid JSON from peer '{node_name}'"))
}

/// Forward a multipart upload from coordinator to a peer node.
pub async fn proxy_peer_upload(
    node_name: &str,
    api_path: &str,
    bytes: &[u8],
    filename: &str,
    creds: PeerCreds<'_>,
) -> Result<serde_json::Value, String> {
    let cl = load_cluster().ok_or_else(|| "Cluster not configured".to_string())?;
    let peer = cl
        .nodes
        .iter()
        .find(|n| n.name == node_name)
        .ok_or_else(|| format!("Cluster node '{node_name}' not found"))?;
    validate_peer_proxy_path(api_path)?;
    let safe_name: String = filename
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect();
    let fname = if safe_name.is_empty() { "upload.bin".to_string() } else { safe_name };
    let req = peer_request(peer, api_path, &cl.join_token, creds)?;
    let tmp_path = format!("/run/timely/proxy-up-{}.tmp", crate::auth::random_hex(8));
    crate::auth::write_secret_file(Path::new(&tmp_path), "")?;
    if let Err(e) = fs::write(&tmp_path, bytes) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Failed writing proxy temp file: {e}"));
    }
    let form = format!("file=@{tmp_path};filename={fname}");
    let out = run_peer_curl(&req, &["-sS", "--max-time", "300", "-F", &form]).await;
    let _ = fs::remove_file(&tmp_path);
    let out = out.map_err(|e| format!("peer upload failed: {e}"))?;
    if !out.status.success() {
        return Err(peer_curl_error(&out));
    }
    serde_json::from_slice(&out.stdout).map_err(|_| format!("Invalid JSON from peer '{node_name}'"))
}

/// Forward a binary file download from a peer node (e.g. backups or exports).
pub async fn proxy_peer_download_bytes(
    node_name: &str,
    api_path: &str,
    creds: PeerCreds<'_>,
) -> Result<(Vec<u8>, Option<String>), String> {
    let cl = load_cluster().ok_or_else(|| "Cluster not configured".to_string())?;
    let peer = cl
        .nodes
        .iter()
        .find(|n| n.name == node_name)
        .ok_or_else(|| format!("Cluster node '{node_name}' not found"))?;
    validate_peer_proxy_path(api_path)?;
    let req = peer_request(peer, api_path, &cl.join_token, creds)?;
    let hdr_file = format!("/run/timely/proxy-dl-{}.hdr", crate::auth::random_hex(8));
    let _ = fs::create_dir_all("/run/timely");
    let out = run_peer_curl(&req, &["-sS", "--max-time", "300", "-D", &hdr_file])
        .await
        .map_err(|e| format!("peer download failed: {e}"))?;
    let ctype = fs::read_to_string(&hdr_file)
        .ok()
        .and_then(|raw| {
            raw.lines()
                .find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case("content-type")).map(|(_, v)| v.trim().to_string()))
        });
    let _ = fs::remove_file(&hdr_file);
    if !out.status.success() {
        return Err(peer_curl_error(&out));
    }
    Ok((out.stdout, ctype))
}

fn sh_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}

/// A guest that moves must not end up on top of another one: neither the ID nor
/// any of the files may be in use on the target.
async fn require_free_on_target(host: &str, node: &str, id: Option<u32>, paths: &[String]) -> Result<(), String> {
    let list = paths.iter().map(|p| sh_quote(p)).collect::<Vec<_>>().join(" ");
    let there = ssh_quiet(host, &format!("for p in {list}; do if [ -e \"$p\" ]; then echo \"$p\"; fi; done")).await?;
    if let Some(path) = there.lines().next() {
        return Err(format!("{path} already exists on {node}. Nothing was moved"));
    }
    let Some(id) = id.filter(|&id| id > 0) else { return Ok(()) };
    match ssh_quiet(host, &format!("timely vm id-free {id}")).await {
        Ok(_) => Ok(()),
        // A node with an earlier version does not know the question.
        Err(e) if e.starts_with("Usage") => Ok(()),
        Err(e) => Err(format!("{node}: {e}. Nothing was moved")),
    }
}

async fn copy_to_node(program: &str, args: &[&str], from: &str, host: &str, to: &str) -> Result<(), String> {
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args);
    if program == "rsync" {
        cmd.args(["-e", "ssh -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new"]);
    } else {
        cmd.args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "StrictHostKeyChecking=accept-new"]);
    }
    let out = cmd.args([from, &format!("root@{host}:{to}")]).output().await.map_err(|e| format!("{program} failed: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    Err(format!("{from} could not be copied: {}", String::from_utf8_lossy(&out.stderr).trim()))
}

/// Have the other node write what it got to the disk. A copy that is only in
/// its memory would be lost with a power failure, and the original is removed.
async fn write_to_disk_on(host: &str, paths: &[String]) -> Result<(), String> {
    let list = paths.iter().map(|p| sh_quote(p)).collect::<Vec<_>>().join(" ");
    ssh_quiet(host, &format!("sync -f {list}")).await.map(|_| ()).map_err(|e| format!("The files could not be written to the disk there: {e}"))
}

/// Stop the container here, copy it and start it there.
async fn move_ct_files(name: &str, host: &str, volumes: &[String], start_there: bool) -> Result<(), String> {
    let _ = tokio::process::Command::new("lxc-stop").args(["-n", name, "-t", "10"]).status().await;
    let dir = format!("/var/lib/lxc/{name}/");
    copy_to_node("rsync", &["-aHAX", "--numeric-ids"], &dir, host, &dir).await?;
    for volume in volumes {
        let parent = Path::new(volume).parent().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|| "/var/lib/timely/images".into());
        ssh_quiet(host, &format!("mkdir -p {}", sh_quote(&parent))).await?;
        copy_to_node("rsync", &["-a", "--sparse"], volume, host, volume).await?;
    }
    let snapshots = format!("/var/lib/timely/snapshots/ct-{name}/");
    if Path::new(&snapshots).exists() {
        ssh_quiet(host, &format!("mkdir -p {snapshots}")).await?;
        copy_to_node("rsync", &["-aHAX", "--numeric-ids"], &snapshots, host, &snapshots).await?;
    }
    let mut copied = vec![dir];
    copied.extend(volumes.iter().cloned());
    write_to_disk_on(host, &copied).await?;
    let _ = ssh_quiet(host, "grep -q '^root:' /etc/subuid 2>/dev/null || echo 'root:100000:65536' >> /etc/subuid; grep -q '^root:' /etc/subgid 2>/dev/null || echo 'root:100000:65536' >> /etc/subgid").await;
    if start_there {
        ssh_quiet(host, &format!("timely ct start {name}")).await.map_err(|e| format!("The container did not start there: {e}"))?;
    }
    Ok(())
}

/// Migrate an LXC container to a cluster peer node via rsync over SSH.
pub async fn migrate_ct_to_peer(name: &str, target_node: &str, restart_on_target: bool) -> Result<String, String> {
    let clean = sanitize_tag(name)?;
    let state = load_cluster().ok_or_else(|| "Cluster not configured".to_string())?;
    let peer = state
        .nodes
        .iter()
        .find(|n| n.name == target_node)
        .ok_or_else(|| format!("Peer node '{target_node}' not found"))?;
    let host = extract_host(&peer.endpoint);
    let local_host = fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "timelyve".into());
    if host.is_empty() || peer.name == local_host || is_loopback_host(&host) {
        return Err(format!("Refusing CT migration to local/loopback endpoint '{host}': sync cluster or fix node endpoint first"));
    }
    require_current_node(&host, target_node).await?;
    crate::foreign::ensure_ct(&clean)?;
    let ct_dir = format!("/var/lib/lxc/{clean}/");
    if !Path::new(&ct_dir).exists() {
        return Err(format!("Container '{clean}' not found"));
    }
    let ct_info = crate::lxc::list_containers()
        .unwrap_or_default()
        .into_iter()
        .find(|c| c.name == clean);
    let was_running = ct_info.as_ref().map(|c| c.state == "running").unwrap_or(false);
    let mut raw_vols: Vec<(String, bool)> = Vec::new();
    if let Some(ref c) = ct_info {
        if c.rootfs_path.ends_with(".raw") && Path::new(&c.rootfs_path).exists() {
            let shared = crate::storage_pools::is_shared_volume_path(&c.rootfs_path);
            raw_vols.push((c.rootfs_path.clone(), shared));
        }
        for row in &c.mp_volumes {
            if let Some(mp_p) = row.split('|').nth(1) {
                if mp_p.ends_with(".raw") && Path::new(mp_p).exists() {
                    let shared = crate::storage_pools::is_shared_volume_path(mp_p);
                    raw_vols.push((mp_p.to_string(), shared));
                }
            }
        }
    }
    let has_shared_vol = raw_vols.iter().any(|(_, sh)| *sh);
    if has_shared_vol {
        let _ = tokio::process::Command::new("ssh")
            .args([
                "-o", "BatchMode=yes",
                "-o", "ConnectTimeout=5",
                "-o", "StrictHostKeyChecking=accept-new",
                &format!("root@{host}"),
                "timely storage sync-mounts >/dev/null 2>&1 || true",
            ])
            .status()
            .await;
        for (rv, is_shared) in &raw_vols {
            if !*is_shared {
                continue;
            }
            let esc = rv.replace('\'', "'\\''");
            let ok = tokio::process::Command::new("ssh")
                .args([
                    "-o", "BatchMode=yes",
                    "-o", "ConnectTimeout=5",
                    "-o", "StrictHostKeyChecking=accept-new",
                    &format!("root@{host}"),
                    &format!("test -f '{esc}'"),
                ])
                .status()
                .await
                .map(|s| s.success())
                .unwrap_or(false);
            if !ok {
                return Err(format!("Shared CT volume {rv} is not mounted/accessible on {target_node}; sync storage pools first"));
            }
        }
    }
    let local_vols: Vec<String> = raw_vols.iter().filter(|(_, shared)| !shared).map(|(v, _)| v.clone()).collect();
    let mut theirs = vec![format!("/var/lib/lxc/{clean}")];
    theirs.extend(local_vols.iter().cloned());
    require_free_on_target(&host, target_node, ct_info.as_ref().map(|c| c.ctid), &theirs).await?;
    theirs.push(format!("/var/lib/timely/snapshots/ct-{clean}"));
    if let Err(e) = move_ct_files(&clean, &host, &local_vols, restart_on_target && was_running).await {
        // Nothing of it was there before, and a second copy must not stay.
        let list = theirs.iter().map(|p| sh_quote(p)).collect::<Vec<_>>().join(" ");
        let removed = ssh_quiet(&host, &format!("lxc-stop -k -n {clean} >/dev/null 2>&1; umount /var/lib/lxc/{clean}/rootfs >/dev/null 2>&1; rm -rf --one-file-system {list}")).await;
        if removed.is_err() && has_shared_vol {
            return Err(format!("{e}. The container stays stopped here, because it could not be checked that it does not run on {target_node}"));
        }
        if was_running {
            crate::lxc::container_action(&clean, "start").map_err(|s| format!("{e}. The container is still here, but did not start again: {s}"))?;
        }
        return Err(format!("{e}. The container is still here"));
    }
    if has_shared_vol {
        // Keep shared .raw volume intact; remove only source node container config and local volumes
        let _ = fs::remove_dir_all(format!("/var/lib/lxc/{clean}"));
        let _ = fs::remove_dir_all(format!("/var/lib/timely/snapshots/ct-{clean}"));
        for (rv, is_shared) in &raw_vols {
            if !*is_shared {
                let _ = fs::remove_file(rv);
            }
        }
    } else {
        let _ = crate::lxc::container_action(&clean, "destroy");
    }
    if let Some(ref c) = ct_info {
        if set_ha_owner("ct", c.ctid, target_node) {
            push_ha_state_to_alive_peers(&state.nodes, &local_host, &[]).await;
    }
    }
    Ok(format!("CT '{clean}' ({} volume(s)) migrated to {target_node} ({host})", raw_vols.len() + 1))
}

fn extract_host(endpoint: &str) -> String {
    let stripped = endpoint
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    let authority = stripped.split('/').next().unwrap_or("");
    if let Some(rest) = authority.strip_prefix('[') {
        return rest.split(']').next().unwrap_or("").to_string();
    }
    authority.split(':').next().unwrap_or("").to_string()
}

/// Migrate a VM (offline disk+config transfer via SSH/SCP, or QMP live TCP migration if online=true).
#[cfg(unix)]
async fn qmp_ask(reader: &mut tokio::io::BufReader<tokio::net::UnixStream>, command: serde_json::Value) -> Result<serde_json::Value, String> {
    use tokio::io::AsyncBufReadExt;
    static ASKED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    // A late answer to an earlier command is not taken for the one to this.
    let id = ASKED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut command = command;
    command["id"] = id.into();
    reader.get_mut().write_all(format!("{command}\n").as_bytes()).await.map_err(|e| e.to_string())?;
    let answer = async {
        let mut line = String::new();
        loop {
            line.clear();
            if reader.read_line(&mut line).await.map_err(|e| e.to_string())? == 0 {
                return Err("QMP connection closed unexpectedly".to_string());
            }
            let Ok(reply) = serde_json::from_str::<serde_json::Value>(&line) else { continue };
            if reply["id"] != id {
                continue;
            }
            return match reply.get("error") {
                Some(e) => Err(e["desc"].as_str().unwrap_or("QMP error").to_string()),
                None => Ok(reply["return"].clone()),
            };
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(10), answer).await.map_err(|_| "QMP reply timed out".to_string())?
}

/// Over the same connection: QEMU serves one at a time.
#[cfg(unix)]
async fn is_running(reader: &mut tokio::io::BufReader<tokio::net::UnixStream>) -> Option<bool> {
    qmp_ask(reader, serde_json::json!({ "execute": "query-status" })).await.ok()?.get("running")?.as_bool()
}

/// The guest is paused. End the copies of its disks; each is complete then.
#[cfg(unix)]
async fn finish_mirrors(reader: &mut tokio::io::BufReader<tokio::net::UnixStream>, drives: &[String]) -> Result<(), String> {
    for drive in drives {
        qmp_ask(reader, serde_json::json!({ "execute": "block-job-cancel", "arguments": { "device": drive } })).await?;
    }
    for _ in 0..240 {
        let jobs = qmp_ask(reader, serde_json::json!({ "execute": "query-block-jobs" })).await?;
        if jobs.as_array().is_some_and(|j| j.is_empty()) {
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    Err("The copy of the disks did not finish".into())
}

async fn ssh_quiet(host: &str, command: &str) -> Result<String, String> {
    let out = tokio::process::Command::new("ssh")
        .args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "StrictHostKeyChecking=accept-new", &format!("root@{host}"), command])
        .output()
        .await
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().trim_start_matches("error: ").to_string())
    }
}

/// Ask the other node whether the guest arrived and, unless it was paused, runs.
async fn guest_took_over(host: &str, vmid: u32, runs: bool) -> Result<(), String> {
    let state = if runs { "" } else { " paused" };
    match ssh_quiet(host, &format!("timely vm took-over {vmid}{state}")).await {
        Ok(_) => Ok(()),
        // A node with an earlier version cannot say. Give it time to read the rest.
        Err(e) if e.starts_with("Usage") => {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            Ok(())
        }
        Err(e) => Err(e),
    }
}

pub async fn migrate_vm_to_peer(vmid: u32, target_node: &str, online: bool) -> Result<String, String> {
    let state = load_cluster().ok_or_else(|| "Cluster not configured".to_string())?;
    let peer = state
        .nodes
        .iter()
        .find(|n| n.name == target_node)
        .ok_or_else(|| format!("Peer node '{target_node}' not found in cluster"))?;
    let host = extract_host(&peer.endpoint);
    let local_host = fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "timelyve".into());
    if host.is_empty() || peer.name == local_host || is_loopback_host(&host) {
        return Err(format!("Refusing VM migration to local/loopback endpoint '{host}': sync cluster or fix node endpoint first"));
    }
    require_current_node(&host, target_node).await?;
    crate::foreign::ensure_vm_file(&format!("The configuration of VM {vmid}"), &vm_config_path(vmid))?;

    let cfg = vm_config_path(vmid);
    let vm_cfg = crate::kvm::get_vm_config(vmid).ok();
    let vm_storage = vm_cfg
        .as_ref()
        .map(|c| c.storage.clone())
        .unwrap_or_else(|| "local".into());
    let disk = crate::kvm::vm_disk_path_for(vmid, &vm_storage);
    let primary_vol_uri = vm_cfg
        .as_ref()
        .map(|c| c.volume_uri.trim().to_string())
        .unwrap_or_default();
    let primary_is_rbd = primary_vol_uri.starts_with("rbd:");
    let primary_has_block = !primary_vol_uri.is_empty() && !primary_is_rbd;
    let primary_shared = primary_is_rbd
        || crate::storage_pools::is_shared_storage(&vm_storage)
        || crate::storage_pools::is_shared_volume_path(&disk.to_string_lossy());
    if !cfg.exists() || (!primary_is_rbd && !primary_has_block && !disk.exists())
        || (primary_has_block && !Path::new(&primary_vol_uri).exists())
    {
        return Err(format!("VM {vmid} files not found"));
    }

    // Build list of disks (primary + extra disks) with shared-storage flags & QEMU drive IDs
    let primary_drive_id = match vm_cfg.as_ref().map(|c| c.disk_bus.as_str()).unwrap_or("virtio") {
        "scsi" => "drive-scsi0",
        "sata" => "drive-sata0",
        _ => "drive-virtio0",
    }
    .to_string();
    let mut disk_transfers: Vec<(std::path::PathBuf, String, bool, String)> = Vec::new();
    if !primary_is_rbd {
        let src_p = if primary_has_block {
            std::path::PathBuf::from(&primary_vol_uri)
        } else {
            disk.clone()
        };
        let dst_p = src_p.to_string_lossy().to_string();
        disk_transfers.push((src_p, dst_p, primary_shared, primary_drive_id));
    }
    if let Some(ref c) = vm_cfg {
        for (idx, _) in c.extra_disks.iter().enumerate() {
            let (st, _) = crate::kvm::extra_disk_storage_and_bus(c, idx);
            let vol = c.extra_disk_meta.get(idx).map(|m| m.volume_uri.trim()).unwrap_or("");
            let p = if !vol.is_empty() && !vol.starts_with("rbd:") {
                std::path::PathBuf::from(vol)
            } else {
                crate::kvm::vm_extra_disk_path_for(vmid, idx + 1, &st)
            };
            if p.exists() {
                let ps = p.to_string_lossy().to_string();
                let is_sh = crate::storage_pools::is_shared_storage(&st)
                    || crate::storage_pools::is_shared_volume_path(&ps);
                disk_transfers.push((p, ps, is_sh, format!("drive-extra{}", idx + 1)));
            }
        }
    }

    if online {
        if let Some(ref c) = vm_cfg {
            if !c.pci_devices.is_empty() || !c.usb_devices.is_empty() || !c.virtiofs_shares.is_empty() {
                return Err(format!(
                    "Online migration of VM {vmid} blocked: detach host PCI/USB/virtiofs devices or use offline migration"
                ));
            }
        }
    }

    if !online && list_vms().unwrap_or_default().iter().any(|v| v.config.id == vmid && v.status == "running") {
        return Err(format!("Stop VM {vmid} before offline migration or enable Online migration"));
    }

    if disk_transfers.iter().any(|(_, _, sh, _)| *sh) {
        let _ = tokio::process::Command::new("ssh")
            .args([
                "-o", "BatchMode=yes",
                "-o", "ConnectTimeout=5",
                "-o", "StrictHostKeyChecking=accept-new",
                &format!("root@{host}"),
                "timely storage sync-mounts >/dev/null 2>&1 || true",
            ])
            .status()
            .await;
        for (_, dst_p, is_shared, _) in &disk_transfers {
            if !*is_shared {
                continue;
            }
            let esc = dst_p.replace('\'', "'\\''");
            let ok = tokio::process::Command::new("ssh")
                .args([
                    "-o", "BatchMode=yes",
                    "-o", "ConnectTimeout=5",
                    "-o", "StrictHostKeyChecking=accept-new",
                    &format!("root@{host}"),
                    &format!("test -f '{esc}'"),
                ])
                .status()
                .await
                .map(|s| s.success())
                .unwrap_or(false);
            if !ok {
                return Err(format!("Shared disk {dst_p} is not mounted/accessible on {target_node}; sync storage pools first"));
            }
        }
    }

    let mut theirs: Vec<String> = vec![format!("/var/lib/timely/vms/{vmid}.json")];
    // A volume of a block storage has to exist there; all others must not.
    theirs.extend(disk_transfers.iter().filter(|(_, dst, shared, _)| !shared && (!dst.starts_with("/dev/") || dst.starts_with("/dev/zvol/"))).map(|(_, dst, _, _)| dst.clone()));
    require_free_on_target(&host, target_node, Some(vmid), &theirs).await?;

    let scp_cfg = tokio::process::Command::new("scp")
        .args([
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=5",
            "-o", "StrictHostKeyChecking=accept-new",
            &cfg.to_string_lossy(),
            &format!("root@{host}:/var/lib/timely/vms/{vmid}.json"),
        ])
        .output()
        .await
        .map_err(|e| format!("scp config failed: {e}"))?;
    if !scp_cfg.status.success() {
        return Err(format!(
            "SSH key-based access to root@{host} required: {}",
            String::from_utf8_lossy(&scp_cfg.stderr).trim()
        ));
    }

    // Copy OVMF efivars, TPM2 state, and snapshot metadata if present
    let efivars_q = crate::kvm::vm_efivars_path(vmid);
    let efivars_raw = crate::kvm::vm_efivars_legacy_path(vmid);
    let efivars = if efivars_q.exists() { Some(efivars_q.clone()) } else if efivars_raw.exists() { Some(efivars_raw.clone()) } else { None };
    // The originals are removed in the end, so each of them has to arrive.
    let mut side_files: Vec<(&str, String, String)> = Vec::new();
    if let Some(ref efi_src) = efivars {
        let to = efi_src.to_string_lossy().to_string();
        side_files.push(("scp", to.clone(), to));
    }
    let snaps_meta = Path::new(DATA_ROOT).join("vms").join(format!("{vmid}.snaps.json"));
    if snaps_meta.exists() {
        let to = snaps_meta.to_string_lossy().to_string();
        side_files.push(("scp", to.clone(), to));
    }
    let tpm_dir = Path::new(DATA_ROOT).join("tpm").join(format!("vm-{vmid}"));
    if tpm_dir.exists() {
        let _ = ssh_quiet(&host, &format!("mkdir -p '{DATA_ROOT}/tpm'")).await;
        let to = format!("{}/", tpm_dir.to_string_lossy());
        side_files.push(("rsync", to.clone(), to));
    }
    for (program, from, to) in &side_files {
        let args: &[&str] = if *program == "rsync" { &["-a"] } else { &[] };
        if let Err(e) = copy_to_node(program, args, from, &host, to).await {
            cleanup_remote_vm_migration(&host, vmid, &[]).await;
            return Err(format!("{e}. The VM is still here"));
        }
    }
    let settings_dir = vec![format!("{DATA_ROOT}/vms")];
    if online {
        if let Err(e) = write_to_disk_on(&host, &settings_dir).await {
            cleanup_remote_vm_migration(&host, vmid, &[]).await;
            return Err(format!("{e}. The VM is still here"));
        }
    }

    let mig_port: u16 = 49152 + ((vmid % 1000) as u16);
    let nbd_port: u16 = 50152 + ((vmid % 1000) as u16);
    if online {
        // Prepare empty sparse qcow2 skeletons for non-shared disks, then live-mirror over QMP NBD + RAM migrate
        let mut created_remote_disks: Vec<String> = Vec::new();
        let mut local_drive_ids: Vec<String> = Vec::new();
        let fallback_gb = vm_cfg.as_ref().map(|c| c.disk_gb).unwrap_or(20).max(1);
        for (src_p, dst_p, is_shared, drv_id) in &disk_transfers {
            if *is_shared {
                continue;
            }
            local_drive_ids.push(drv_id.clone());
            let parent = Path::new(dst_p).parent().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|| "/var/lib/timely/images".into());
            let virt_size = std::process::Command::new("qemu-img")
                .args(["info", "--output=json", &src_p.to_string_lossy()])
                .output()
                .ok()
                .and_then(|o| serde_json::from_slice::<serde_json::Value>(&o.stdout).ok())
                .and_then(|v| v.get("virtual-size").and_then(|x| x.as_u64()))
                .unwrap_or_else(|| (fallback_gb as u64) * 1024 * 1024 * 1024);
            let esc_parent = parent.replace('\'', "'\\''");
            let esc_dst = dst_p.replace('\'', "'\\''");
            let prep = tokio::process::Command::new("ssh")
                .args([
                    "-o", "BatchMode=yes",
                    "-o", "ConnectTimeout=5",
                    "-o", "StrictHostKeyChecking=accept-new",
                    &format!("root@{host}"),
                    &format!("mkdir -p '{esc_parent}' && qemu-img create -f qcow2 '{esc_dst}' {virt_size}"),
                ])
                .output()
                .await
                .map_err(|e| format!("Remote disk skeleton create failed: {e}"))?;
            if !prep.status.success() {
                cleanup_remote_vm_migration(&host, vmid, &created_remote_disks).await;
                return Err(format!("Remote disk prepare failed: {}", String::from_utf8_lossy(&prep.stderr).trim()));
            }
            created_remote_disks.push(dst_p.clone());
        }
        let has_local_blk = !local_drive_ids.is_empty();
        let dc_opts = crate::system::get_datacenter_options();
        let secure_mig = dc_opts.migration_type != "insecure";
        let mut mig_host = host.clone();
        if !dc_opts.migration_network.trim().is_empty() {
            if let Ok(ip_out) = tokio::process::Command::new("ssh")
                .args([
                    "-o", "BatchMode=yes",
                    "-o", "ConnectTimeout=5",
                    "-o", "StrictHostKeyChecking=accept-new",
                    &format!("root@{host}"),
                    "ip -4 -o addr show scope global | awk '{print $4}'",
                ])
                .output()
                .await
            {
                for tok in String::from_utf8_lossy(&ip_out.stdout).lines() {
                    let candidate = tok.trim();
                    if crate::sdn::ip_matches_cidr(candidate, dc_opts.migration_network.trim()) {
                        if let Some(ip_only) = candidate.split('/').next() {
                            mig_host = ip_only.trim().to_string();
                            break;
                        }
                    }
                }
            }
        }
        let grab_free_port = |fallback: u16| {
            std::net::TcpListener::bind("127.0.0.1:0")
                .ok()
                .and_then(|l| l.local_addr().ok())
                .map(|a| a.port())
                .unwrap_or(fallback)
        };
        let local_mig_port = grab_free_port(49152 + (((vmid + 500) % 1000) as u16));
        let local_nbd_port = grab_free_port(50152 + (((vmid + 500) % 1000) as u16));
        #[cfg_attr(not(unix), allow(unused_variables))]
        let (tunnel_child, qmp_uri) = if secure_mig || has_local_blk {
            let mut ssh_args = vec![
                "-o".to_string(), "BatchMode=yes".into(),
                "-o".into(), "ExitOnForwardFailure=yes".into(),
                "-o".into(), "ConnectTimeout=5".into(),
                "-o".into(), "StrictHostKeyChecking=accept-new".into(),
                "-N".into(),
            ];
            if secure_mig {
                ssh_args.push("-L".into());
                ssh_args.push(format!("127.0.0.1:{local_mig_port}:127.0.0.1:{mig_port}"));
            }
            if has_local_blk {
                ssh_args.push("-L".into());
                ssh_args.push(format!("127.0.0.1:{local_nbd_port}:127.0.0.1:{nbd_port}"));
            }
            ssh_args.push(format!("root@{mig_host}"));
            let child = tokio::process::Command::new("ssh")
                .args(&ssh_args)
                .spawn()
                .map_err(|e| format!("Migration SSH tunnel failed: {e}"))?;
            tokio::time::sleep(std::time::Duration::from_millis(350)).await;
            let uri = if secure_mig {
                format!("tcp:127.0.0.1:{local_mig_port}")
            } else {
                format!("tcp:{mig_host}:{mig_port}")
            };
            (Some(child), uri)
        } else {
            (None, format!("tcp:{mig_host}:{mig_port}"))
        };
        let inc = tokio::process::Command::new("ssh")
            .args([
                "-o", "BatchMode=yes",
                "-o", "ConnectTimeout=5",
                "-o", "StrictHostKeyChecking=accept-new",
                &format!("root@{host}"),
                &format!("timely vm start-incoming {vmid} {mig_port}"),
            ])
            .output()
            .await
            .map_err(|e| format!("ssh start-incoming failed: {e}"))?;
        if !inc.status.success() {
            if let Some(mut tc) = tunnel_child {
                let _ = tc.kill().await;
            }
            cleanup_remote_vm_migration(&host, vmid, &created_remote_disks).await;
            return Err(format!("Remote incoming start failed: {}", String::from_utf8_lossy(&inc.stderr).trim()));
        }
        #[cfg(not(unix))]
        {
            if let Some(mut tc) = tunnel_child {
                let _ = tc.kill().await;
            }
            cleanup_remote_vm_migration(&host, vmid, &created_remote_disks).await;
            return Err(format!("Live migration of VM {vmid} requires Linux"));
        }
        #[cfg(unix)]
        {
        if has_local_blk {
            let nbd_out = tokio::process::Command::new("ssh")
                .args([
                    "-o", "BatchMode=yes",
                    "-o", "ConnectTimeout=5",
                    "-o", "StrictHostKeyChecking=accept-new",
                    &format!("root@{host}"),
                    &format!("timely vm nbd-export {vmid} {nbd_port} {}", local_drive_ids.join(" ")),
                ])
                .output()
                .await
                .map_err(|e| format!("ssh nbd-export failed: {e}"))?;
            if !nbd_out.status.success() {
                if let Some(mut tc) = tunnel_child {
                    let _ = tc.kill().await;
                }
                cleanup_remote_vm_migration(&host, vmid, &created_remote_disks).await;
                return Err(format!("Remote NBD export failed: {}", String::from_utf8_lossy(&nbd_out.stderr).trim()));
            }
        }
        let mut reader = match crate::kvm::qmp_connect_handshake(vmid).await {
            Ok(r) => r,
            Err(e) => {
                if let Some(mut tc) = tunnel_child {
                    let _ = tc.kill().await;
                }
                cleanup_remote_vm_migration(&host, vmid, &created_remote_disks).await;
                return Err(format!("VM {vmid} QMP unavailable for live migration: {e}"));
            }
        };
        if has_local_blk {
            for drv in &local_drive_ids {
                let mirror_cmd = format!(
                    "{{\"execute\":\"drive-mirror\",\"arguments\":{{\"device\":\"{drv}\",\"target\":\"nbd:127.0.0.1:{local_nbd_port}:exportname={drv}\",\"sync\":\"full\",\"format\":\"raw\",\"mode\":\"existing\"}}}}\n"
                );
                if reader.get_mut().write_all(mirror_cmd.as_bytes()).await.is_err()
                    || crate::kvm::qmp_read_reply(&mut reader, std::time::Duration::from_secs(5)).await.is_err()
                {
                    if let Some(mut tc) = tunnel_child {
                        let _ = tc.kill().await;
                    }
                    cleanup_remote_vm_migration(&host, vmid, &created_remote_disks).await;
                    return Err(format!("QMP drive-mirror failed for {drv}"));
                }
            }
            let mut mirror_ready = false;
            for _ in 0..600 {
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                if reader.get_mut().write_all(b"{\"execute\":\"query-block-jobs\"}\n").await.is_err() {
                    break;
                }
                if let Ok(jobs_val) = crate::kvm::qmp_read_reply(&mut reader, std::time::Duration::from_secs(3)).await {
                    let jobs = jobs_val.as_array().cloned().unwrap_or_default();
                    let all_ready = local_drive_ids.iter().all(|drv| {
                        jobs.iter().any(|j| {
                            j.get("device").and_then(|d| d.as_str()) == Some(drv.as_str())
                                && j.get("ready").and_then(|r| r.as_bool()) == Some(true)
                        })
                    });
                    if all_ready {
                        mirror_ready = true;
                        break;
                    }
                }
            }
            if !mirror_ready {
                for drv in &local_drive_ids {
                    let _ = reader.get_mut().write_all(format!("{{\"execute\":\"block-job-cancel\",\"arguments\":{{\"device\":\"{drv}\"}}}}\n").as_bytes()).await;
                }
                if let Some(mut tc) = tunnel_child {
                    let _ = tc.kill().await;
                }
                cleanup_remote_vm_migration(&host, vmid, &created_remote_disks).await;
                return Err("Storage drive-mirror timed out before reaching ready state".into());
            }
        }
        let was_running = is_running(&mut reader).await.unwrap_or(true);
        if has_local_blk {
            // The disks have to be complete on the other side before the guest
            // runs there, so QEMU waits in between.
            let _ = qmp_ask(&mut reader, serde_json::json!({ "execute": "migrate-set-capabilities", "arguments": {
                "capabilities": [{ "capability": "pause-before-switchover", "state": true }] } })).await;
        }
        let began = qmp_ask(&mut reader, serde_json::json!({ "execute": "migrate", "arguments": { "uri": qmp_uri } })).await;
        let mut done = false;
        let mut switched = false;
        // Without a new migration the state below is that of an earlier one.
        let mut failure = began.err().map(|e| format!("Live migration did not begin: {e}"));
        for _ in 0..1200 {
            if failure.is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            let Ok(rep) = qmp_ask(&mut reader, serde_json::json!({ "execute": "query-migrate" })).await else { continue };
            match rep.get("status").and_then(|s| s.as_str()).unwrap_or("") {
                "completed" => {
                    done = true;
                    break;
                }
                "failed" | "cancelled" => {
                    failure = Some(format!("Live migration failed on QMP: {rep}"));
                    break;
                }
                "pre-switchover" if !switched => {
                    switched = true;
                    if let Err(e) = finish_mirrors(&mut reader, &local_drive_ids).await {
                        failure = Some(e);
                        break;
                    }
                    let _ = ssh_quiet(&host, &format!("timely vm nbd-stop {vmid} >/dev/null 2>&1 || true")).await;
                    let _ = qmp_ask(&mut reader, serde_json::json!({ "execute": "migrate-continue", "arguments": { "state": "pre-switchover" } })).await;
                }
                _ => {}
            }
        }
        let sent = done || failure.is_none();
        if done {
            // The source only knows that it has sent everything. The last of it
            // may still be in the tunnel, so that stays until the VM is there.
            if let Err(e) = guest_took_over(&host, vmid, was_running).await {
                done = false;
                failure = Some(format!("The VM did not arrive on {target_node}: {e}"));
            }
        }
        if let Some(mut tc) = tunnel_child {
            let _ = tc.kill().await;
        }
        if !done {
            let why = failure.unwrap_or_else(|| "Live migration timed out before QMP completion".into());
            let _ = qmp_ask(&mut reader, serde_json::json!({ "execute": "migrate_cancel" })).await;
            for drv in &local_drive_ids {
                let _ = qmp_ask(&mut reader, serde_json::json!({ "execute": "block-job-cancel", "arguments": { "device": drv, "force": true } })).await;
            }
            // Never two of them: the other one goes before this one continues.
            cleanup_remote_vm_migration(&host, vmid, &created_remote_disks).await;
            if !was_running {
                return Err(format!("{why}. The VM is still here"));
            }
            let gone = ssh_quiet(&host, &format!("! kill -0 $(cat /run/timely/vm-{vmid}.pid 2>/dev/null) 2>/dev/null")).await;
            if sent && gone.is_err() {
                return Err(format!("{why}. The VM is paused here, because it could not be checked that it does not run on {target_node}. Look there before you resume it"));
            }
            let cont = qmp_ask(&mut reader, serde_json::json!({ "execute": "cont" })).await;
            if is_running(&mut reader).await.unwrap_or(false) {
                return Err(format!("{why}. The VM continues to run here"));
            }
            let reason = cont.err().unwrap_or_else(|| "it does not continue".into());
            return Err(format!("{why}. The VM is still here but paused ({reason}). If Resume does not help, stop and start it"));
        }
        let _ = crate::kvm::stop_vm(vmid, true);
        let _ = fs::remove_file(&cfg);
        let _ = fs::remove_file(&efivars_q);
        let _ = fs::remove_file(&efivars_raw);
        let _ = fs::remove_file(&snaps_meta);
        let _ = fs::remove_dir_all(&tpm_dir);
        for (src_p, _, is_shared, _) in &disk_transfers {
            if !*is_shared {
                let _ = fs::remove_file(src_p);
            }
        }
        if set_ha_owner("vm", vmid, target_node) {
            push_ha_state_to_alive_peers(&state.nodes, &local_host, &[]).await;
    }
        return Ok(format!("Live migration completed to {target_node} ({host}:{mig_port})"));
        }
    }

    if list_vms().unwrap_or_default().iter().any(|v| v.config.id == vmid && v.status == "running") {
        return Err(format!("Stop VM {vmid} before offline migration or enable Online migration"));
    }
    let mut offline_dst_disks: Vec<String> = Vec::new();
    for (src_p, dst_p, is_shared, _) in &disk_transfers {
        if *is_shared {
            continue;
        }
        if dst_p.starts_with("/dev/zvol/") {
            let ds = dst_p.trim_start_matches("/dev/zvol/");
            let snap = format!("{ds}@timelymig");
            let snap_out = tokio::process::Command::new("zfs")
                .args(["snapshot", &snap])
                .output()
                .await
                .map_err(|e| format!("zfs snapshot failed: {e}"))?;
            if !snap_out.status.success() {
                cleanup_remote_vm_migration(&host, vmid, &offline_dst_disks).await;
                return Err(format!("zfs snapshot failed ({snap}): {}", String::from_utf8_lossy(&snap_out.stderr).trim()));
            }
            let send_cmd = format!(
                "zfs send '{}' | ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new root@{host} zfs recv -F '{}'",
                snap.replace('\'', "'\\''"),
                ds.replace('\'', "'\\''")
            );
            let out = tokio::process::Command::new("bash")
                .args(["-o", "pipefail", "-c", &send_cmd])
                .output()
                .await;
            let _ = tokio::process::Command::new("zfs").args(["destroy", &snap]).status().await;
            let out = match out {
                Ok(o) => o,
                Err(e) => {
                    cleanup_remote_vm_migration(&host, vmid, &offline_dst_disks).await;
                    return Err(format!("zfs send failed: {e}"));
                }
            };
            if !out.status.success() {
                cleanup_remote_vm_migration(&host, vmid, &offline_dst_disks).await;
                return Err(format!("zfs send failed ({ds}): {}", String::from_utf8_lossy(&out.stderr).trim()));
            }
            continue;
        } else if !src_p.is_file() && dst_p.starts_with("/dev/") {
            let sz_out = match tokio::process::Command::new("blockdev")
                .args(["--getsize64", &src_p.to_string_lossy()])
                .output()
                .await
            {
                Ok(o) => o,
                Err(e) => {
                    cleanup_remote_vm_migration(&host, vmid, &offline_dst_disks).await;
                    return Err(format!("blockdev failed: {e}"));
                }
            };
            if !sz_out.status.success() {
                cleanup_remote_vm_migration(&host, vmid, &offline_dst_disks).await;
                return Err(format!("Source block device {} is invalid or unreadable", src_p.display()));
            }
            let esc_dst = dst_p.replace('\'', "'\\''");
            let target_blk = tokio::process::Command::new("ssh")
                .args([
                    "-o", "BatchMode=yes",
                    "-o", "ConnectTimeout=5",
                    "-o", "StrictHostKeyChecking=accept-new",
                    &format!("root@{host}"),
                    &format!("test -b '{esc_dst}'"),
                ])
                .status()
                .await
                .map(|s| s.success())
                .unwrap_or(false);
            if !target_blk {
                cleanup_remote_vm_migration(&host, vmid, &offline_dst_disks).await;
                return Err(format!("Target block device {dst_p} does not exist on {target_node}; create target LV/volume first"));
            }
            let sh_cmd = format!(
                "dd if='{}' bs=4M status=none | gzip -1 | ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new root@{host} \"gzip -dc | dd of='{}' bs=4M conv=sparse status=none\"",
                src_p.display(), esc_dst
            );
            let out = match tokio::process::Command::new("bash")
                .args(["-o", "pipefail", "-c", &sh_cmd])
                .output()
                .await
            {
                Ok(o) => o,
                Err(e) => {
                    cleanup_remote_vm_migration(&host, vmid, &offline_dst_disks).await;
                    return Err(format!("block transfer failed: {e}"));
                }
            };
            if !out.status.success() {
                cleanup_remote_vm_migration(&host, vmid, &offline_dst_disks).await;
                return Err(format!("block transfer failed ({dst_p}): {}", String::from_utf8_lossy(&out.stderr).trim()));
            }
            continue;
        }
        let parent = Path::new(dst_p).parent().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|| "/var/lib/timely/images".into());
        let _ = tokio::process::Command::new("ssh")
            .args([
                "-o", "BatchMode=yes",
                "-o", "StrictHostKeyChecking=accept-new",
                &format!("root@{host}"),
                &format!("mkdir -p '{}'", parent.replace('\'', "'\\''")),
            ])
            .status()
            .await;
        let scp_disk = match tokio::process::Command::new("scp")
            .args([
                "-o", "BatchMode=yes",
                "-o", "ConnectTimeout=5",
                "-o", "StrictHostKeyChecking=accept-new",
                &src_p.to_string_lossy(),
                &format!("root@{host}:{dst_p}"),
            ])
            .output()
            .await
        {
            Ok(o) => o,
            Err(e) => {
                cleanup_remote_vm_migration(&host, vmid, &offline_dst_disks).await;
                return Err(format!("scp disk failed: {e}"));
            }
        };
        if !scp_disk.status.success() {
            cleanup_remote_vm_migration(&host, vmid, &offline_dst_disks).await;
            return Err(format!("scp disk failed ({}): {}", src_p.display(), String::from_utf8_lossy(&scp_disk.stderr).trim()));
        }
        offline_dst_disks.push(dst_p.clone());
    }
    let written: Vec<String> = settings_dir.iter().chain(&offline_dst_disks).cloned().collect();
    if let Err(e) = write_to_disk_on(&host, &written).await {
        cleanup_remote_vm_migration(&host, vmid, &offline_dst_disks).await;
        return Err(format!("{e}. The VM is still here"));
    }
    let _ = fs::remove_file(&cfg);
    let _ = fs::remove_file(&efivars_q);
    let _ = fs::remove_file(&efivars_raw);
    let _ = fs::remove_file(&snaps_meta);
    let _ = fs::remove_dir_all(&tpm_dir);
    for (src_p, dst_p, is_shared, _) in &disk_transfers {
        if !*is_shared {
            if dst_p.starts_with("/dev/zvol/") {
                let ds = dst_p.trim_start_matches("/dev/zvol/");
                let _ = tokio::process::Command::new("zfs").args(["destroy", "-r", ds]).status().await;
            } else if src_p.is_file() {
                let _ = fs::remove_file(src_p);
            }
        }
    }
    if set_ha_owner("vm", vmid, target_node) {
        push_ha_state_to_alive_peers(&state.nodes, &local_host, &[]).await;
    }
    let disk_cnt = if primary_is_rbd { disk_transfers.len() + 1 } else { disk_transfers.len() };
    Ok(format!("VM {vmid} migrated ({disk_cnt} disk(s)) to {target_node} ({host})"))
}

async fn cleanup_remote_vm_migration(host: &str, vmid: u32, remote_disks: &[String]) {
    let mut rm_parts = vec![
        format!("'/var/lib/timely/vms/{vmid}.json'"),
        format!("'/var/lib/timely/vms/vm-{vmid}-efivars.qcow2'"),
        format!("'/var/lib/timely/vms/{vmid}.snaps.json'"),
    ];
    for p in remote_disks {
        rm_parts.push(format!("'{}'", p.replace('\'', "'\\''")));
    }
    let _ = tokio::process::Command::new("ssh")
        .args([
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=5",
            "-o", "StrictHostKeyChecking=accept-new",
            &format!("root@{host}"),
            &format!(
                "timely vm drop-incoming {vmid} >/dev/null 2>&1 || {{ [ -e /run/timely/vm-{vmid}.pid ] && kill $(cat /run/timely/vm-{vmid}.pid) 2>/dev/null; sleep 1; }}; rm -f {} && rm -rf '/var/lib/timely/tpm/vm-{vmid}'",
                rm_parts.join(" ")
            ),
        ])
        .status()
        .await;
}

struct SyncLockGuard(std::path::PathBuf);

impl SyncLockGuard {
    fn acquire(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(meta) = fs::metadata(path) {
            let stale = meta.modified()
                .ok()
                .and_then(|m| m.elapsed().ok())
                .map(|d| d.as_secs() > 120)
                .unwrap_or(false);
            if stale {
                let _ = fs::remove_file(path);
            }
        }
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(path)
            .map(|_| Self(path.to_path_buf()))
            .map_err(|_| "Cluster sync already in progress".to_string())
    }
}

impl Drop for SyncLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub fn should_push_cluster_version(local_ver: u64, peer_ver: u64) -> bool {
    local_ver >= peer_ver
}

pub async fn sync_cluster_configs() -> Result<usize, String> {
    let _lock = SyncLockGuard::acquire(Path::new("/run/timely/cluster-sync.lock"))?;
    let mut state = load_cluster().ok_or_else(|| "Cluster not configured".to_string())?;
    let local_host = fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "timelyve".into());
    let is_primary = state
        .nodes
        .iter()
        .find(|n| n.name == local_host)
        .map(|n| n.role == "primary")
        .unwrap_or(false);
    let pin_host = local_host.clone();
    let _ = tokio::task::spawn_blocking(move || refresh_tls_pins(&pin_host, !is_primary)).await;
    if !is_primary {
        return Ok(0);
    }
    state = load_cluster().ok_or_else(|| "Cluster not configured".to_string())?;
    let _ = tokio::task::spawn_blocking(crate::storage_pools::ensure_remote_pools_mounted).await;
    let reporting = take_over_changes(&state).await;
    let agreed = crate::shared_files::digests();
    let peer_hosts: Vec<String> = state
        .nodes
        .iter()
        .filter(|n| n.role != "primary")
        .map(|n| extract_host(&n.endpoint))
        .filter(|h| !is_loopback_host(h))
        .collect();
    if let Some(prim) = state.nodes.iter_mut().find(|n| n.role == "primary") {
        if is_loopback_host(&extract_host(&prim.endpoint)) {
            let fixed = detect_primary_endpoint(None, &peer_hosts);
            if !is_loopback_host(&extract_host(&fixed)) {
                prim.endpoint = fixed;
                let _ = save_cluster(&state);
            }
        }
    }

    // Reconcile per-node live guest IDs so deleted VMs/CTs are pruned automatically
    let active_nodes: std::collections::HashSet<String> = state.nodes.iter().map(|n| n.name.clone()).collect();
    let by_node_path = Path::new(DATA_ROOT).join("cluster-guests-by-node.json");
    let mut by_node: std::collections::HashMap<String, Vec<u32>> = fs::read_to_string(&by_node_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    by_node.retain(|node, _| active_nodes.contains(node));

    let mut local_ids: Vec<u32> = list_vms().unwrap_or_default().into_iter().map(|v| v.config.id).collect();
    if let Ok(cts) = crate::lxc::list_containers() {
        local_ids.extend(cts.into_iter().map(|c| c.ctid));
    }
    local_ids.sort_unstable();
    local_ids.dedup();
    by_node.insert(local_host.clone(), local_ids);

    let ctok = state.join_token.clone();
    for node in state.nodes.iter().filter(|n| n.role != "primary") {
        if let (Some(vm_val), Some(ct_val)) = (
            peer_http_get(node, "/api/v1/vms", &ctok, PeerCreds::default()).await,
            peer_http_get(node, "/api/v1/containers", &ctok, PeerCreds::default()).await,
        ) {
            let mut ids: Vec<u32> = vm_val
                .get("data")
                .and_then(|d| d.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.get("config").and_then(|c| c.get("id")).and_then(|x| x.as_u64()).map(|n| n as u32))
                        .collect()
                })
                .unwrap_or_default();
            if let Some(arr) = ct_val.get("data").and_then(|d| d.as_array()) {
                ids.extend(arr.iter().filter_map(|c| c.get("ctid").and_then(|x| x.as_u64()).map(|n| n as u32)));
            }
            ids.sort_unstable();
            ids.dedup();
            by_node.insert(node.name.clone(), ids);
        }
    }
    let _ = crate::state::save_text(&by_node_path, &serde_json::to_string(&by_node).map_err(|e| e.to_string())?);

    let mut guest_ids: Vec<u32> = by_node.values().flatten().copied().collect();
    guest_ids.sort_unstable();
    guest_ids.dedup();
    let _ = crate::state::save_text("/var/lib/timely/cluster-guests.json", &serde_json::to_string(&guest_ids).map_err(|e| e.to_string())?);

    let prev_ver: u64 = fs::read_to_string("/etc/timely/cluster.version")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    let local_ver = prev_ver + 1;
    let _ = crate::state::save_text("/etc/timely/cluster.version", &local_ver.to_string());

    let sync_files = [
        ("/var/lib/timely/cluster.json", "/var/lib/timely/cluster.json"),
        ("/var/lib/timely/cluster-guests.json", "/var/lib/timely/cluster-guests.json"),
        ("/var/lib/timely/cluster-guests-by-node.json", "/var/lib/timely/cluster-guests-by-node.json"),
        ("/var/lib/timely/ha.json", "/var/lib/timely/ha.json"),
        ("/var/lib/timely/ha-groups.json", "/var/lib/timely/ha-groups.json"),
        ("/var/lib/timely/ha-affinity.json", "/var/lib/timely/ha-affinity.json"),
        ("/var/lib/timely/firewall.json", "/var/lib/timely/firewall.json"),
        ("/var/lib/timely/fw-aliases.json", "/var/lib/timely/fw-aliases.json"),
        ("/var/lib/timely/fw-groups.json", "/var/lib/timely/fw-groups.json"),
        ("/var/lib/timely/fw-ipsets.json", "/var/lib/timely/fw-ipsets.json"),
        ("/var/lib/timely/fw-options.json", "/var/lib/timely/fw-options.json"),
        ("/var/lib/timely/fw-guest-options.json", "/var/lib/timely/fw-guest-options.json"),
        ("/etc/timely/roles.json", "/etc/timely/roles.json"),
        ("/etc/timely/acl.json", "/etc/timely/acl.json"),
        ("/etc/timely/groups.json", "/etc/timely/groups.json"),
        ("/etc/timely/users.json", "/etc/timely/users.json"),
        ("/etc/timely/realms.json", "/etc/timely/realms.json"),
        ("/etc/timely/sdn.json", "/etc/timely/sdn.json"),
        ("/etc/timely/backup-schedules.json", "/etc/timely/backup-schedules.json"),
        ("/etc/timely/pbs-jobs.json", "/etc/timely/pbs-jobs.json"),
        ("/etc/timely/esxi-sources.json", "/etc/timely/esxi-sources.json"),
        ("/etc/timely/webauthn.json", "/etc/timely/webauthn.json"),
        ("/etc/timely/mappings.json", "/etc/timely/mappings.json"),
        ("/etc/timely/cpu-models.json", "/etc/timely/cpu-models.json"),
        ("/etc/timely/resource-pools.json", "/etc/timely/resource-pools.json"),
        ("/etc/timely/ha-watchdog.json", "/etc/timely/ha-watchdog.json"),
        ("/etc/timely/ha-maintenance.json", "/etc/timely/ha-maintenance.json"),
        ("/etc/timely/security.json", "/etc/timely/security.json"),
        ("/etc/timely/tokens.json", "/etc/timely/tokens.json"),
        ("/etc/timely/notifications.json", "/etc/timely/notifications.json"),
        ("/etc/timely/metric-server.json", "/etc/timely/metric-server.json"),
        ("/etc/timely/replication.json", "/etc/timely/replication.json"),
        ("/var/lib/timely/datacenter.json", "/var/lib/timely/datacenter.json"),
        ("/etc/timely/cluster.version", "/etc/timely/cluster.version"),
        ("/etc/corosync/corosync.conf", "/etc/corosync/corosync.conf"),
        ("/etc/corosync/authkey", "/etc/corosync/authkey"),
    ];
    let ha_cfg_dir = ha_config_cache_dir();
    let _ = fs::create_dir_all(&ha_cfg_dir);
    for ha in list_ha_resources().into_iter().filter(|h| h.enabled && h.resource_type == "ct" && !h.ct_name.is_empty()) {
        let dst_ct = ha_cfg_dir.join(format!("ct-{}.conf", ha.vmid));
        if ha.owner_node.is_empty() || ha.owner_node == local_host {
            let src_ct = Path::new("/var/lib/lxc").join(&ha.ct_name).join("config");
            if src_ct.exists() {
                let _ = fs::copy(&src_ct, &dst_ct);
            }
        } else if let Some(owner_peer) = state.nodes.iter().find(|n| n.name == ha.owner_node) {
            let ohost = extract_host(&owner_peer.endpoint);
            if !ohost.is_empty() && !is_loopback_host(&ohost) {
                let _ = tokio::process::Command::new("scp")
                    .args([
                        "-o", "BatchMode=yes",
                        "-o", "ConnectTimeout=5",
                        "-o", "StrictHostKeyChecking=accept-new",
                        &format!("root@{ohost}:/var/lib/lxc/{}/config", ha.ct_name),
                        &dst_ct.to_string_lossy(),
                    ])
                    .status()
                    .await;
            }
        }
    }
    for ha in list_ha_resources().into_iter().filter(|h| h.enabled && h.resource_type == "vm") {
        let dst_cfg = ha_cfg_dir.join(format!("vm-{}.json", ha.vmid));
        let dst_efi = ha_cfg_dir.join(format!("vm-{}-efivars.qcow2", ha.vmid));
        if ha.owner_node.is_empty() || ha.owner_node == local_host {
            let src_cfg = vm_config_path(ha.vmid);
            if src_cfg.exists() {
                let _ = fs::copy(&src_cfg, &dst_cfg);
            }
            let src_efi = crate::kvm::vm_efivars_path(ha.vmid);
            if src_efi.exists() {
                let _ = fs::copy(&src_efi, &dst_efi);
            }
        } else if let Some(owner_peer) = state.nodes.iter().find(|n| n.name == ha.owner_node) {
            let ohost = extract_host(&owner_peer.endpoint);
            if !ohost.is_empty() && !is_loopback_host(&ohost) {
                let _ = tokio::process::Command::new("scp")
                    .args([
                        "-o", "BatchMode=yes",
                        "-o", "ConnectTimeout=5",
                        "-o", "StrictHostKeyChecking=accept-new",
                        &format!("root@{ohost}:/var/lib/timely/vms/{}.json", ha.vmid),
                        &dst_cfg.to_string_lossy(),
                    ])
                    .status()
                    .await;
                let _ = tokio::process::Command::new("scp")
                    .args([
                        "-o", "BatchMode=yes",
                        "-o", "ConnectTimeout=5",
                        "-o", "StrictHostKeyChecking=accept-new",
                        &format!("root@{ohost}:/var/lib/timely/vms/vm-{}-efivars.qcow2", ha.vmid),
                        &dst_efi.to_string_lossy(),
                    ])
                    .status()
                    .await;
            }
        }
    }
    let mut dynamic_sync: Vec<(String, String)> = Vec::new();
    if let Ok(entries) = fs::read_dir("/etc/timely") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with("cifs-") && name.ends_with(".cred") && entry.path().is_file() {
                let p = entry.path().to_string_lossy().to_string();
                dynamic_sync.push((p.clone(), p));
            }
        }
    }
    if let Ok(entries) = fs::read_dir(&ha_cfg_dir) {
        for entry in entries.flatten() {
            if entry.path().is_file() {
                let name = entry.file_name().to_string_lossy().to_string();
                let src = entry.path().to_string_lossy().to_string();
                dynamic_sync.push((src, format!("/var/lib/timely/ha-configs/{name}")));
            }
        }
    }
    let _has_corosync_sync = Path::new("/etc/corosync/corosync.conf").exists() || Path::new("/etc/corosync/authkey").exists();
    let mut synced = 0usize;
    for node in state.nodes.iter().filter(|n| n.role != "primary") {
        let host = extract_host(&node.endpoint);
        if is_loopback_host(&host) {
            continue;
        }
        if let Err(e) = require_current_node(&host, &node.name).await {
            eprintln!("Cluster sync skipped: {e}");
            continue;
        }
        let pre = tokio::process::Command::new("ssh")
            .args([
                "-o", "BatchMode=yes",
                "-o", "ConnectTimeout=5",
                "-o", "StrictHostKeyChecking=accept-new",
                &format!("root@{host}"),
                "mkdir -p /etc/corosync /etc/timely /var/lib/timely/ha-configs && (cat /etc/timely/cluster.version 2>/dev/null || echo 0)",
            ])
            .output()
            .await;
        if let Ok(po) = pre {
            let peer_ver: u64 = String::from_utf8_lossy(&po.stdout).trim().lines().last().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
            if !should_push_cluster_version(local_ver, peer_ver) {
                continue;
            }
        }
        // An earlier version just replaces its files.
        let reported = reporting.get(&node.name);
        let mut alike: Vec<String> = Vec::new();
        let mut mv_cmds: Vec<String> = Vec::new();
        let mut node_ok = false;
        for (src, dst) in sync_files.iter().map(|(a, b)| (*a, *b)).chain(dynamic_sync.iter().map(|(a, b)| (a.as_str(), b.as_str()))) {
            if !Path::new(src).exists() {
                continue;
            }
            if reported.is_some_and(|r| r.contains_key(src) && r.get(src) == agreed.get(src)) {
                alike.push(sh_quote(src));
                continue;
            }
            // The other nodes may still have a good copy.
            if src.ends_with(".json") {
                if let Err(e) = crate::state::check_json::<serde::de::IgnoredAny>(Path::new(src)) {
                    eprintln!("Not sent to {}: {e}", node.name);
                    continue;
                }
            }
            let tmp_dst = format!("{dst}.timely-tmp");
            let ok = tokio::process::Command::new("scp")
                .args([
                    "-p",
                    "-o", "BatchMode=yes",
                    "-o", "ConnectTimeout=5",
                    "-o", "StrictHostKeyChecking=accept-new",
                    src,
                    &format!("root@{host}:{tmp_dst}"),
                ])
                .status()
                .await
                .map(|s| s.success())
                .unwrap_or(false);
            if ok {
                if reported.is_none() || !crate::shared_files::FILES.contains(&dst) {
                    mv_cmds.push(format!("mv -f '{tmp_dst}' '{dst}'"));
                }
                node_ok = true;
            }
        }
        if node_ok {
            if reported.is_some() {
                mv_cmds.push(format!("timely cluster use-sent-files {} >/dev/null", alike.join(" ")));
            }
            let mv_line = mv_cmds.join(" && ");
            let reload_coro = if _has_corosync_sync {
                "systemctl enable corosync >/dev/null 2>&1 || true; systemctl reload-or-restart corosync >/dev/null 2>&1 || true;"
            } else {
                ""
            };
            let _ = tokio::process::Command::new("ssh")
                .args([
                    "-o", "BatchMode=yes",
                    "-o", "ConnectTimeout=5",
                    "-o", "StrictHostKeyChecking=accept-new",
                    &format!("root@{host}"),
                    &format!("{mv_line}; chmod 600 /etc/timely/*.json /etc/timely/admin.conf /etc/timely/cifs-*.cred /etc/corosync/authkey 2>/dev/null || true; {reload_coro} timely cluster apply-synced >/dev/null 2>&1 || timely storage sync-mounts >/dev/null 2>&1 || true"),
                ])
                .status()
                .await;
            synced += 1;
        }
    }
    crate::shared_files::agree(&agreed);
    Ok(synced)
}

/// On the primary: get the settings that were changed on other nodes. Returns
/// what the files of each node look like; one with an earlier version cannot say.
async fn take_over_changes(state: &ClusterState) -> std::collections::HashMap<String, crate::shared_files::Digests> {
    let mut reporting = std::collections::HashMap::new();
    let mut merged = false;
    for node in state.nodes.iter().filter(|n| n.role != "primary") {
        let host = extract_host(&node.endpoint);
        if host.is_empty() || is_loopback_host(&host) {
            continue;
        }
        let Ok(answer) = ssh_quiet(&host, "timely cluster changed-files").await else { continue };
        let Some(report) = crate::shared_files::parse_report(&answer) else { continue };
        for path in &report.changed {
            let Ok(content) = ssh_quiet(&host, &format!("cat {}", sh_quote(path))).await else { continue };
            match crate::shared_files::merge(path, content.as_bytes(), &node.name) {
                Ok(new) => merged |= new,
                Err(e) => eprintln!("Cluster sync: {e}"),
            }
        }
        reporting.insert(node.name.clone(), report.digests);
    }
    if merged {
        let _ = tokio::task::spawn_blocking(crate::shared_files::apply).await;
    }
    reporting
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guards_cluster_version_and_sync_lock() {
        assert!(should_push_cluster_version(5, 5));
        assert!(should_push_cluster_version(6, 5));
        assert!(!should_push_cluster_version(4, 5));
        let lp = std::env::temp_dir().join(format!("timely-lock-test-{}.lock", std::process::id()));
        let _ = fs::remove_file(&lp);
        {
            let _g1 = SyncLockGuard::acquire(&lp).expect("acquire 1");
            assert!(SyncLockGuard::acquire(&lp).is_err());
        }
        let _g2 = SyncLockGuard::acquire(&lp).expect("acquire after drop");
    }

    #[test]
    fn hardens_curl_headers_and_proxy_paths() {
        assert_eq!(
            curl_cfg_header("Cookie", "a=\"b\"\\c"),
            Some("header = \"Cookie: a=\\\"b\\\"\\\\c\"\n".to_string())
        );
        assert_eq!(curl_cfg_header("Cookie", "bad\nurl = http://evil"), None);
        assert!(validate_peer_proxy_path("/api/v1/vms/101/start").is_ok());
        assert!(validate_peer_proxy_path("/api/v1/tasks/node2%3A101%3Abackup").is_ok());
        assert!(validate_peer_proxy_path("/api/v1/node/services/systemd-journald@node1/restart").is_ok());
        assert!(validate_peer_proxy_path("/api/v1/vms/101/%2e%2e/%2e%2e/users").is_err());
        assert!(validate_peer_proxy_path("/api/v1/vms/101/%2fetc%2fpasswd").is_err());
        assert!(validate_peer_proxy_path("/api/v1/vms/101/%00bad").is_err());
        assert!(validate_peer_proxy_path("/api/v1/vms/101/../users").is_err());
        assert!(validate_peer_proxy_path("/api/v1/vms/101/start evil").is_err());
    }

    #[test]
    fn picks_cluster_ip_and_evaluates_quorum_cleanly() {
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("localhost"));
        assert!(!is_loopback_host("192.168.56.11"));
        let ips = vec!["10.0.2.16".into(), "192.168.56.11".into()];
        let peers = vec!["192.168.56.12".into()];
        assert_eq!(pick_preferred_cluster_ip(&ips, &peers).as_deref(), Some("192.168.56.11"));
        assert_eq!(pick_preferred_cluster_ip(&ips, &[]).as_deref(), Some("192.168.56.11"));
        assert!(evaluate_cluster_quorum(1, 0, false, false));
        assert!(evaluate_cluster_quorum(3, 2, false, false));
        assert!(evaluate_cluster_quorum(3, 1, false, false));
        assert!(!evaluate_cluster_quorum(3, 0, false, false));
        assert!(!evaluate_cluster_quorum(3, 2, true, false));
        assert!(evaluate_cluster_quorum(3, 0, true, true));
    }

    fn node(name: &str, endpoint: &str, pin: &str) -> ClusterNode {
        ClusterNode {
            name: name.into(),
            endpoint: endpoint.into(),
            role: "member".into(),
            status: "joined".into(),
            added_at: 0,
            tls_pin: pin.into(),
        }
    }

    const PIN: &str = "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    #[test]
    fn cluster_json_without_pins_still_loads() {
        let old = r#"{"cluster_name":"c","join_token":"t","nodes":[{"name":"n1","endpoint":"https://10.0.0.1:8006","role":"primary","status":"online","added_at":1}]}"#;
        let st: ClusterState = serde_json::from_str(old).unwrap();
        assert!(st.nodes[0].tls_pin.is_empty());
        assert!(!serde_json::to_string(&st).unwrap().contains("tls_pin"));
    }

    #[test]
    fn credentials_need_https_and_a_pin() {
        let creds = PeerCreds { cookie: Some("TimelySession=a"), ..Default::default() };
        // No pin: nothing is sent to a remote node.
        assert!(peer_request(&node("n", "https://10.0.0.2:8006", ""), "/x", "tok", creds).is_err());
        assert!(peer_request(&node("n", "https://10.0.0.2:8006", "sha256//junk"), "/x", "tok", creds).is_err());
        assert!(peer_request(&node("n", "http://127.evil.example:8006", ""), "/x", "tok", creds).is_err());
        // An old http:// endpoint is contacted over HTTPS with the pin.
        let r = peer_request(&node("n", "http://10.0.0.2:8006", PIN), "/x", "tok", creds).unwrap();
        assert_eq!(r.url, "https://10.0.0.2:8006/x");
        assert!(r.tls_args.contains(&PIN.to_string()));
        assert!(r.headers.contains("X-Timely-Cluster-Token: tok"));
        assert!(!r.headers.contains(CLUSTER_ROLE_HEADER));
        // Loopback (local tunnel) may stay plain.
        assert!(peer_request(&node("n", "http://127.0.0.1:9", ""), "/x", "tok", creds).is_ok());
    }

    #[test]
    fn proxied_requests_carry_the_callers_role() {
        let creds = PeerCreds { on_behalf_role: Some("PVEAdmin"), ..Default::default() };
        let r = peer_request(&node("n", "https://10.0.0.2:8006", PIN), "/x", "tok", creds).unwrap();
        assert!(r.headers.contains("X-Timely-Cluster-Role: PVEAdmin"));
        let bad = PeerCreds { on_behalf_role: Some("a\nb"), ..Default::default() };
        assert!(peer_request(&node("n", "https://10.0.0.2:8006", PIN), "/x", "tok", bad).is_err());
    }

    #[test]
    fn serializes_ha_watchdog_config() {
        let def: HaWatchdogConfig = serde_json::from_str("{}").unwrap();
        assert!(!def.softdog_enabled);
        let on = HaWatchdogConfig { softdog_enabled: true };
        let j = serde_json::to_string(&on).unwrap();
        let back: HaWatchdogConfig = serde_json::from_str(&j).unwrap();
        assert!(back.softdog_enabled);

        let maint: HaMaintenanceState = serde_json::from_str("{}").unwrap();
        assert!(maint.maintenance_nodes.is_empty());

        let grp: HaGroup = serde_json::from_str(r#"{"name":"g1","nodes":["n1","n2"]}"#).unwrap();
        assert!(!grp.nofailback);
        assert!(grp.priorities.is_empty());

        let ha: HaResource = serde_json::from_str(r#"{"vmid":100,"desired_state":"started","max_restart":3,"enabled":true}"#).unwrap();
        assert_eq!(ha.max_relocate, 1);
    }

    #[test]
    fn seeds_cluster_peers_skipping_local_and_loopback() {
        let nodes = vec![
            ClusterNode {
                name: "node1".into(),
                endpoint: "https://192.168.56.11:8006".into(),
                role: "primary".into(),
                status: "online".into(),
                added_at: 1,
                tls_pin: String::new(),
            },
            ClusterNode {
                name: "looppeer".into(),
                endpoint: "https://127.0.0.1:8006".into(),
                role: "node".into(),
                status: "online".into(),
                added_at: 2,
                tls_pin: String::new(),
            },
            ClusterNode {
                name: "node2".into(),
                endpoint: "https://192.168.56.12:8006".into(),
                role: "node".into(),
                status: "online".into(),
                added_at: 3,
                tls_pin: String::new(),
            },
            ClusterNode {
                name: "node3".into(),
                endpoint: "https://192.168.56.13:8006".into(),
                role: "node".into(),
                status: "online".into(),
                added_at: 4,
                tls_pin: String::new(),
            },
        ];
        let seeded = seed_peers_from_nodes(&nodes, "node1");
        assert_eq!(seeded.len(), 2);
        assert_eq!(seeded[0].name, "node2");
        assert_eq!(seeded[1].name, "node3");
        assert!(!seeded[0].online);
        assert!(seeded[0].vms.is_empty());
    }
}
