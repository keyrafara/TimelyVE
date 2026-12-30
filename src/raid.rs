use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use crate::kvm::sanitize_tag;
use crate::storage_pools::{add_pool, list_zfs_pools, AddPoolRequest, StoragePool};

const SPINDOWN_FILE: &str = "/etc/timely/spindown.json";

#[derive(Debug, Clone, Serialize)]
pub struct PhysicalDiskView {
    pub name: String,
    pub path: String,
    pub kind: String,
    pub size: String,
    pub fstype: String,
    pub mountpoint: String,
    pub model: String,
    pub serial: String,
    pub disk_type: String, // "HDD" | "SSD" | "NVMe"
}

#[derive(Debug, Clone, Serialize)]
pub struct DiskDetailView {
    pub device: String,
    pub model: String,
    pub serial: String,
    pub capacity: String,
    pub disk_type: String,
    pub used_by: String,
    pub health: String,         // "Healthy" | "Warning" | "Failed" | "Unknown"
    pub power_on_hours: Option<u64>,
    pub temperature_c: Option<i64>,
    pub standby_state: String,  // "ACTIVE / SPINNING" | "STANDBY / SLEEPING" | "N/A"
    pub idle_timeout_mins: u32, // 0 = disabled
}

#[derive(Debug, Clone, Serialize)]
pub struct RaidArrayView {
    pub name: String,
    pub engine: String, // "mdadm" | "zfs" | "btrfs"
    pub level: String,
    pub devices: String,
    pub capacity: String,
    pub status: String,
}

#[derive(Debug, Deserialize)]
pub struct MountDiskRequest {
    pub device: String,
    pub label: String,
    pub register_pool: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct FormatDiskRequest {
    pub device: String,
    pub fstype: String,
}

#[derive(Debug, Deserialize)]
pub struct SpindownRequest {
    pub device: String,
    pub timeout_mins: u32,
}

#[derive(Debug, Deserialize)]
pub struct DeviceRequest {
    pub device: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateRaidRequest {
    pub name: String,
    pub engine: String, // "mdadm" | "btrfs" | "zfs"
    pub level: String,  // "raid0" | "raid1" | "raid5" | "raid6" | "raid10" | "mirror" | "raidz" | "raidz2"
    pub devices: Vec<String>,
}

pub fn validate_dev_path(dev: &str) -> Result<String, String> {
    let d = dev.trim();
    if !d.starts_with("/dev/")
        || d.contains("..")
        || !d
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_'))
    {
        return Err("Invalid block device path (expected /dev/sdX or /dev/nvme...)".into());
    }
    Ok(d.to_string())
}

fn flatten_lsblk(nodes: &[serde_json::Value], out: &mut Vec<PhysicalDiskView>) {
    for n in nodes {
        let kind = n.get("type").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if matches!(kind.as_str(), "disk" | "part" | "raid0" | "raid1" | "raid5" | "raid6" | "raid10") {
            let name = n.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let rota = n
                .get("rota")
                .and_then(|v| v.as_bool().or_else(|| v.as_u64().map(|x| x != 0)))
                .unwrap_or(true);
            let tran = n.get("tran").and_then(|v| v.as_str()).unwrap_or("");
            let disk_type = if name.starts_with("nvme") || tran.eq_ignore_ascii_case("nvme") {
                "NVMe"
            } else if !rota {
                "SSD"
            } else {
                "HDD"
            };
            out.push(PhysicalDiskView {
                name,
                path: n.get("path").and_then(|v| v.as_str()).unwrap_or("").into(),
                kind: kind.clone(),
                size: n.get("size").and_then(|v| v.as_str()).unwrap_or("").into(),
                fstype: n.get("fstype").and_then(|v| v.as_str()).unwrap_or("-").into(),
                mountpoint: n.get("mountpoint").and_then(|v| v.as_str()).unwrap_or("-").into(),
                model: n.get("model").and_then(|v| v.as_str()).unwrap_or("-").trim().into(),
                serial: n.get("serial").and_then(|v| v.as_str()).unwrap_or("-").trim().into(),
                disk_type: disk_type.into(),
            });
        }
        if let Some(children) = n.get("children").and_then(|v| v.as_array()) {
            flatten_lsblk(children, out);
        }
    }
}

pub fn list_disks_detailed() -> Vec<PhysicalDiskView> {
    let Ok(out) = Command::new("lsblk")
        .args(["-J", "-o", "NAME,PATH,TYPE,SIZE,FSTYPE,MOUNTPOINT,MODEL,SERIAL,ROTA,TRAN"])
        .output()
    else {
        return Vec::new();
    };
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout) else {
        return Vec::new();
    };
    let mut list = Vec::new();
    if let Some(arr) = val.get("blockdevices").and_then(|v| v.as_array()) {
        flatten_lsblk(arr, &mut list);
    }
    list
}

fn load_spindown_map() -> HashMap<String, u32> {
    fs::read_to_string(SPINDOWN_FILE)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_spindown_map(map: &HashMap<String, u32>) {
    crate::state::save_json_or_log(SPINDOWN_FILE, map);
}

/// Convert idle timeout in minutes to hdparm -S encoding (1..240 = 5s units, 241..251 = 30m units).
pub fn minutes_to_hdparm_code(mins: u32) -> u8 {
    if mins == 0 {
        0
    } else if mins <= 20 {
        (mins * 12).min(240) as u8
    } else {
        let half_hours = (mins + 29) / 30;
        (240 + half_hours).min(251) as u8
    }
}

pub fn get_disk_detail(device: &str) -> Result<DiskDetailView, String> {
    let dev = validate_dev_path(device)?;
    let all = list_disks_detailed();
    let info = all.iter().find(|d| d.path == dev);

    let mut model = info.map(|d| d.model.clone()).unwrap_or_else(|| "-".into());
    let mut serial = info.map(|d| d.serial.clone()).unwrap_or_else(|| "-".into());
    let capacity = info.map(|d| d.size.clone()).unwrap_or_else(|| "-".into());
    let disk_type = info.map(|d| d.disk_type.clone()).unwrap_or_else(|| "HDD".into());
    let used_by = match info.map(|d| d.mountpoint.as_str()) {
        Some("/") => "OS System".into(),
        Some(m) if m != "-" && !m.is_empty() => format!("Storage ({m})"),
        _ => match info.map(|d| d.fstype.as_str()) {
            Some("linux_raid_member") => "RAID (mdadm)".into(),
            Some("zfs_member") => "ZFS Pool".into(),
            Some("btrfs") => "Btrfs Storage".into(),
            _ => "Storage / Unused".into(),
        },
    };

    // Check HDD standby state BEFORE querying SMART so sleeping drives are not spun up
    let standby_state = if disk_type == "NVMe" {
        "N/A (NVMe)".into()
    } else {
        Command::new("hdparm")
            .args(["-C", &dev])
            .output()
            .ok()
            .map(|o| {
                let s = String::from_utf8_lossy(&o.stdout).to_lowercase();
                if s.contains("standby") || s.contains("sleeping") {
                    "STANDBY / SLEEPING".into()
                } else if s.contains("active") || s.contains("idle") {
                    "ACTIVE / SPINNING".into()
                } else {
                    "N/A".into()
                }
            })
            .unwrap_or_else(|| "N/A".into())
    };

    // Parse S.M.A.R.T JSON if smartctl is installed (-n standby avoids waking sleeping HDDs)
    let mut health = "Unknown".to_string();
    let mut power_on_hours = None;
    let mut temperature_c = None;
    if let Ok(out) = Command::new("smartctl").args(["-n", "standby", "-j", "-a", &dev]).output() {
        if let Ok(j) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
            if let Some(passed) = j.pointer("/smart_status/passed").and_then(|v| v.as_bool()) {
                health = if passed { "Healthy".into() } else { "Failed".into() };
            }
            power_on_hours = j.pointer("/power_on_time/hours").and_then(|v| v.as_u64());
            temperature_c = j.pointer("/temperature/current").and_then(|v| v.as_i64());
            if model == "-" {
                if let Some(m) = j.get("model_name").and_then(|v| v.as_str()) {
                    model = m.to_string();
                }
            }
            if serial == "-" {
                if let Some(s) = j.get("serial_number").and_then(|v| v.as_str()) {
                    serial = s.to_string();
                }
            }
        }
    }

    let idle_timeout_mins = load_spindown_map().get(&dev).copied().unwrap_or(0);

    Ok(DiskDetailView {
        device: dev,
        model,
        serial,
        capacity,
        disk_type,
        used_by,
        health,
        power_on_hours,
        temperature_c,
        standby_state,
        idle_timeout_mins,
    })
}

pub fn set_disk_spindown(device: &str, timeout_mins: u32) -> Result<String, String> {
    let _lock = crate::state::lock();
    let dev = validate_dev_path(device)?;
    let code = minutes_to_hdparm_code(timeout_mins);
    let out = Command::new("hdparm")
        .args(["-S", &code.to_string(), &dev])
        .output()
        .map_err(|e| format!("hdparm failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    let mut map = load_spindown_map();
    if timeout_mins == 0 {
        map.remove(&dev);
    } else {
        map.insert(dev.clone(), timeout_mins);
    }
    save_spindown_map(&map);
    Ok(if timeout_mins == 0 {
        format!("Standby timeout disabled for {dev}")
    } else {
        format!("Standby timeout set to {timeout_mins} minutes for {dev}")
    })
}

pub fn apply_saved_spindown() -> usize {
    let mut applied = 0usize;
    for (dev, mins) in load_spindown_map() {
        if mins == 0 || validate_dev_path(&dev).is_err() {
            continue;
        }
        let code = minutes_to_hdparm_code(mins);
        if Command::new("hdparm")
            .args(["-S", &code.to_string(), &dev])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            applied += 1;
        }
    }
    applied
}

pub fn sleep_disk_now(device: &str) -> Result<String, String> {
    let dev = validate_dev_path(device)?;
    let out = Command::new("hdparm")
        .args(["-y", &dev])
        .output()
        .map_err(|e| format!("hdparm -y failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(format!("Drive {dev} put into standby/sleep"))
}

/// Mount point an fstab already gives to one of these sources.
fn fstab_mountpoint(fstab: &str, sources: &[&str]) -> Option<String> {
    fstab.lines().map(str::split_whitespace).find_map(|mut cols| {
        let source = cols.next().filter(|s| sources.contains(s))?;
        debug_assert!(!source.starts_with('#'));
        cols.next().filter(|mp| mp.starts_with("/mnt/")).map(str::to_string)
    })
}

pub fn mount_physical_disk(
    device: &str,
    label: &str,
    register_pool: bool,
) -> Result<Option<StoragePool>, String> {
    let dev = validate_dev_path(device)?;
    let id = sanitize_tag(label)?;
    let fstab = fs::read_to_string("/etc/fstab")
        .map_err(|e| format!("/etc/fstab cannot be read ({e}). Nothing was changed."))?;
    let uuid = Command::new("blkid")
        .args(["-s", "UUID", "-o", "value", &dev])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    let fstab_src = if !uuid.is_empty() {
        format!("UUID={uuid}")
    } else {
        dev.clone()
    };
    // A disk that was set up before keeps its mount point: shares, pools and
    // guests refer to it.
    let mp = fstab_mountpoint(&fstab, &[&fstab_src, &dev]).unwrap_or_else(|| format!("/mnt/timely-disks/{id}"));
    fs::create_dir_all(&mp).map_err(|e| e.to_string())?;
    let out = Command::new("mount")
        .args([&dev, &mp])
        .output()
        .map_err(|e| format!("mount failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    if !fstab.contains(&mp) {
        let line = format!("{fstab_src} {mp} auto defaults,nofail 0 2");
        crate::state::edit_fstab(|t| crate::state::edit_lines(t, |_| false, Some(&line))).map_err(|e| {
            let _ = Command::new("umount").arg(&mp).status();
            format!("{e} The disk was not mounted.")
        })?;
    }

    if register_pool {
        let pool = add_pool(AddPoolRequest {
            id,
            kind: "dir".into(),
            target: mp,
            content: Some("images, isos, backups, smb".into()),
            username: None,
            password: None,
        })?;
        return Ok(Some(pool));
    }
    Ok(None)
}

pub fn format_physical_disk(device: &str, fstype: &str) -> Result<String, String> {
    let dev = ensure_device_safe_to_wipe(device, true)?;
    let (bin, args): (&str, Vec<&str>) = match fstype.trim() {
        "ext4" => ("mkfs.ext4", vec!["-F", &dev]),
        "btrfs" => ("mkfs.btrfs", vec!["-f", &dev]),
        "xfs" => ("mkfs.xfs", vec!["-f", &dev]),
        _ => return Err("Filesystem must be ext4, btrfs, or xfs".into()),
    };
    let out = Command::new(bin)
        .args(&args)
        .output()
        .map_err(|e| format!("{bin} failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(format!("Formatted {dev} as {fstype}"))
}

pub fn list_raid_arrays() -> Vec<RaidArrayView> {
    let mut out = Vec::new();
    // 1. mdadm arrays from /proc/mdstat
    if let Ok(mdstat) = fs::read_to_string("/proc/mdstat") {
        for line in mdstat.lines() {
            if line.starts_with("md") && line.contains(':') {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 4 {
                    out.push(RaidArrayView {
                        name: format!("/dev/{}", parts[0]),
                        engine: "mdadm".into(),
                        level: parts[3].to_uppercase(),
                        devices: parts[4..].join(", "),
                        capacity: "-".into(),
                        status: parts[2].to_uppercase(),
                    });
                }
            }
        }
    }
    // 2. ZFS pools
    for z in list_zfs_pools() {
        out.push(RaidArrayView {
            name: z.name,
            engine: "zfs".into(),
            level: "ZFS Pool".into(),
            devices: "-".into(),
            capacity: format!("{} (free {})", z.size, z.free),
            status: z.health,
        });
    }
    // 3. Btrfs filesystems
    if let Ok(b) = Command::new("btrfs").args(["filesystem", "show"]).output() {
        if b.status.success() {
            let txt = String::from_utf8_lossy(&b.stdout);
            for line in txt.lines() {
                if let Some(rest) = line.strip_prefix("Label:") {
                    let label = rest.split("uuid:").next().unwrap_or("btrfs").trim().trim_matches('\'');
                    out.push(RaidArrayView {
                        name: if label == "none" { "btrfs-pool".into() } else { label.into() },
                        engine: "btrfs".into(),
                        level: "Btrfs".into(),
                        devices: "btrfs volume".into(),
                        capacity: "-".into(),
                        status: "ONLINE".into(),
                    });
                }
            }
        }
    }
    out
}

fn persist_mdadm_conf() {
    let Ok(out) = Command::new("mdadm").args(["--detail", "--scan"]).output() else {
        return;
    };
    if !out.status.success() {
        return;
    }
    let scan = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if scan.is_empty() {
        return;
    }
    let _ = fs::create_dir_all("/etc/mdadm");
    let existing = fs::read_to_string("/etc/mdadm/mdadm.conf").unwrap_or_default();
    let kept: Vec<&str> = existing
        .lines()
        .filter(|l| !l.trim().starts_with("ARRAY "))
        .collect();
    let mut body = kept.join("\n");
    if !body.is_empty() && !body.ends_with('\n') {
        body.push('\n');
    }
    body.push_str(&scan);
    body.push('\n');
    if let Err(e) = crate::state::save_text("/etc/mdadm/mdadm.conf", &body) { eprintln!("{e}"); }
}

pub fn scan_and_import_raid() -> Result<String, String> {
    let mut notes = Vec::new();
    if let Ok(o) = Command::new("mdadm").args(["--assemble", "--scan"]).output() {
        if o.status.success() {
            persist_mdadm_conf();
            notes.push("mdadm scan ok");
        }
    }
    if let Ok(o) = Command::new("zpool").args(["import", "-a", "-f"]).output() {
        if o.status.success() {
            notes.push("zpool import ok");
        }
    }
    if let Ok(o) = Command::new("btrfs").args(["device", "scan"]).output() {
        if o.status.success() {
            notes.push("btrfs scan ok");
        }
    }
    Ok(if notes.is_empty() {
        "Scan completed (no new arrays found)".into()
    } else {
        notes.join(", ")
    })
}

/// The level as the tool of the engine calls it. What it does not know is
/// refused: another level than the chosen one can cost all data later.
fn raid_level(engine: &str, level: &str) -> Result<&'static str, String> {
    Ok(match (engine, level) {
        ("mdadm", "raid0") => "0",
        ("mdadm", "raid1") => "1",
        ("mdadm", "raid5") => "5",
        ("mdadm", "raid6") => "6",
        ("mdadm", "raid10") => "10",
        ("mdadm", _) => return Err("mdadm level must be raid0, raid1, raid5, raid6, or raid10".into()),
        ("btrfs", "raid0") => "raid0",
        ("btrfs", "raid1") => "raid1",
        ("btrfs", "raid10") => "raid10",
        ("btrfs", _) => return Err("Btrfs level must be raid0, raid1, or raid10".into()),
        // The panel offers both names for the same thing.
        ("zfs", "mirror" | "raid1") => "mirror",
        ("zfs", "raidz" | "raid5") => "raidz",
        ("zfs", "raidz2" | "raid6") => "raidz2",
        ("zfs", _) => return Err("ZFS level must be mirror, raidz, or raidz2".into()),
        _ => return Err("RAID engine must be mdadm, btrfs, or zfs".into()),
    })
}

pub fn create_raid_array(req: CreateRaidRequest) -> Result<String, String> {
    let name = sanitize_tag(&req.name)?;
    let level = raid_level(req.engine.trim(), req.level.trim())?;
    if req.devices.len() < 2 {
        return Err("Select at least 2 disks to create a RAID array".into());
    }
    let mut devs = Vec::new();
    for raw in &req.devices {
        devs.push(ensure_disk_safe_to_wipe(raw)?);
    }

    match req.engine.trim() {
        "mdadm" => {
            let md_dev = format!("/dev/md/{name}");
            let mut args = vec![
                "--create".to_string(),
                md_dev.clone(),
                "--run".to_string(),
                format!("--level={level}"),
                format!("--raid-devices={}", devs.len()),
            ];
            args.extend(devs);
            let out = Command::new("mdadm")
                .args(&args)
                .output()
                .map_err(|e| format!("mdadm failed: {e}"))?;
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
            }
            // udev makes the name a moment after mdadm is done.
            let _ = Command::new("udevadm").args(["settle", "--timeout=30"]).status();
            if !appears(Path::new(&md_dev), Duration::from_secs(30)) {
                return Err(format!("The array was created, but {md_dev} is not there yet. See /proc/mdstat"));
            }
            persist_mdadm_conf();
            Ok(format!("Created mdadm {level} array {md_dev}"))
        }
        "btrfs" => {
            let mut args = vec![
                "-f".to_string(),
                "-L".to_string(),
                name.clone(),
                "-d".to_string(),
                level.to_string(),
                "-m".to_string(),
                level.to_string(),
            ];
            args.extend(devs);
            let out = Command::new("mkfs.btrfs")
                .args(&args)
                .output()
                .map_err(|e| format!("mkfs.btrfs failed: {e}"))?;
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
            }
            Ok(format!("Created Btrfs {level} volume '{name}'"))
        }
        "zfs" => {
            let mut args = vec!["create".to_string(), "-f".to_string(), name.clone(), level.to_string()];
            args.extend(devs);
            let out = Command::new("zpool")
                .args(&args)
                .output()
                .map_err(|e| format!("zpool create failed: {e}"))?;
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
            }
            Ok(format!("Created ZFS {level} pool '{name}'"))
        }
        _ => Err("RAID engine must be mdadm, btrfs, or zfs".into()),
    }
}

/// Wait until a file is there, at most this long.
fn appears(path: &Path, most: Duration) -> bool {
    let end = Instant::now() + most;
    while !path.exists() {
        if Instant::now() >= end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    true
}

pub fn is_lsblk_output_safe_to_wipe(raw: &str) -> Result<(), String> {
    is_lsblk_output_safe_for(raw, false)
}

pub fn is_lsblk_output_safe_for(raw: &str, allow_raid: bool) -> Result<(), String> {
    let lines: Vec<&str> = raw.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.is_empty() {
        return Err("Target block device not found".into());
    }
    let first_cols: Vec<&str> = lines[0].split_whitespace().collect();
    let kind = first_cols.get(1).copied().unwrap_or("");
    let kind_ok = kind == "disk" || (allow_raid && kind.starts_with("raid"));
    if !kind_ok {
        return Err(if allow_raid {
            "Only whole disks or /dev/md* RAID arrays can be formatted".into()
        } else {
            "Only whole physical disks (type=disk) can be wiped or initialized".into()
        });
    }
    for line in &lines {
        let cols: Vec<&str> = line.split_whitespace().collect();
        let name = cols.first().copied().unwrap_or("device");
        let rest = cols.get(2..).unwrap_or(&[]);
        for &tok in rest {
            if matches!(
                tok,
                "linux_raid_member" | "zfs_member" | "LVM2_member" | "crypto_LUKS"
            ) {
                return Err(format!("Refusing: {name} is an active {tok} member"));
            }
            if tok.starts_with('/') || tok == "[SWAP]" {
                return Err(format!("Refusing: {name} is currently mounted at {tok}"));
            }
        }
    }
    Ok(())
}

pub(crate) fn ensure_disk_safe_to_wipe(device: &str) -> Result<String, String> {
    ensure_device_safe_to_wipe(device, false)
}

/// What the kernel has built on a disk or on one of its partitions, e.g. LVM,
/// an encrypted volume or a RAID. `name` is the one in /sys/block.
fn holders_of(sys_block: &Path, name: &str) -> Vec<String> {
    let names = |dir: PathBuf| -> Vec<String> {
        fs::read_dir(dir)
            .map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect())
            .unwrap_or_default()
    };
    let disk = sys_block.join(name);
    let mut out = names(disk.join("holders"));
    for part in names(disk.clone()).iter().filter(|p| p.starts_with(name)) {
        out.extend(names(disk.join(part).join("holders")));
    }
    out.sort();
    out.dedup();
    out
}

fn ensure_device_safe_to_wipe(device: &str, allow_raid: bool) -> Result<String, String> {
    let dev = validate_dev_path(device)?;
    if dev.starts_with("/dev/loop") {
        return Err(format!("Refusing loop device {dev}"));
    }
    let out = Command::new("lsblk")
        .args(["-rnpo", "NAME,TYPE,MOUNTPOINT,FSTYPE", &dev])
        .output()
        .map_err(|e| format!("lsblk failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    is_lsblk_output_safe_for(&String::from_utf8_lossy(&out.stdout), allow_raid)?;
    // The path may be a link, e.g. /dev/md/name or /dev/disk/by-id/...
    let real = fs::canonicalize(&dev).unwrap_or_else(|_| PathBuf::from(&dev));
    let sys_name = real.to_string_lossy().trim_start_matches("/dev/").replace('/', "!");
    let holders = holders_of(Path::new("/sys/block"), &sys_name);
    if !holders.is_empty() {
        return Err(format!("Refusing: {dev} is in use by {}", holders.join(", ")));
    }
    let base = dev.trim_start_matches("/dev/");
    let is_dev_or_part = |cand: &str, root: &str| -> bool {
        cand == root
            || cand
                .strip_prefix(root)
                .map(|r| r.starts_with('p') || r.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false))
                .unwrap_or(false)
    };
    if let Ok(mounts) = fs::read_to_string("/proc/mounts") {
        if mounts.lines().any(|l| {
            l.split_whitespace()
                .next()
                .map(|src| is_dev_or_part(src, &dev))
                .unwrap_or(false)
        }) {
            return Err(format!("Refusing: {dev} or a partition is active in /proc/mounts"));
        }
    }
    if !allow_raid {
        if let Ok(mdstat) = fs::read_to_string("/proc/mdstat") {
            if mdstat.split_whitespace().any(|tok| {
                let member = tok.split('[').next().unwrap_or("");
                is_dev_or_part(member, base)
            }) {
                return Err(format!("Refusing: {dev} is active in /proc/mdstat"));
            }
        }
    }
    Ok(dev)
}

pub fn wipe_physical_disk(device: &str) -> Result<String, String> {
    let dev = ensure_disk_safe_to_wipe(device)?;
    let out = Command::new("wipefs")
        .args(["-a", &dev])
        .output()
        .map_err(|e| format!("wipefs failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    let _ = Command::new("partprobe").arg(&dev).status();
    Ok(format!("Wiped filesystem signatures on {dev}"))
}

pub fn init_gpt_disk(device: &str) -> Result<String, String> {
    let dev = ensure_disk_safe_to_wipe(device)?;
    let out = match Command::new("sgdisk").args(["-Z", "-o", &dev]).output() {
        Ok(o) if o.status.success() => o,
        _ => match Command::new("parted").args(["-s", &dev, "mklabel", "gpt"]).output() {
            Ok(o) if o.status.success() => o,
            _ => {
                use std::io::Write;
                let mut child = Command::new("sfdisk")
                    .args(["--wipe", "always", "--wipe-partitions", "always", &dev])
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .spawn()
                    .map_err(|e| format!("sgdisk/parted/sfdisk failed: {e}"))?;
                if let Some(mut sin) = child.stdin.take() {
                    let _ = sin.write_all(b"label: gpt\n");
                }
                child
                    .wait_with_output()
                    .map_err(|e| format!("sfdisk failed: {e}"))?
            }
        },
    };
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    let _ = Command::new("partprobe").arg(&dev).status();
    Ok(format!("Initialized GPT partition table on {dev}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_device_that_comes_late_is_waited_for() {
        let path = std::env::temp_dir().join(format!("timely-late-{}", crate::auth::random_hex(4)));
        assert!(!appears(&path, Duration::from_millis(150)));
        let late = path.clone();
        let udev = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(250));
            fs::write(late, "").unwrap();
        });
        assert!(appears(&path, Duration::from_secs(20)));
        udev.join().unwrap();
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn a_known_disk_keeps_its_mount_point() {
        let fstab = "UUID=1 / ext4 x 0 1\nUUID=ab /mnt/old-disks/media auto defaults 0 2\n";
        assert_eq!(fstab_mountpoint(fstab, &["UUID=ab", "/dev/sdb1"]).as_deref(), Some("/mnt/old-disks/media"));
        assert_eq!(fstab_mountpoint(fstab, &["UUID=1"]), None);
        assert_eq!(fstab_mountpoint(fstab, &["UUID=zz"]), None);
    }

    #[test]
    fn encodes_hdparm_spindown_timeouts() {
        assert_eq!(minutes_to_hdparm_code(0), 0);
        assert_eq!(minutes_to_hdparm_code(5), 60);
        assert_eq!(minutes_to_hdparm_code(30), 241);
        assert_eq!(minutes_to_hdparm_code(60), 242);
    }

    #[test]
    fn rejects_unsafe_device_paths() {
        assert!(validate_dev_path("/dev/sdb1").is_ok());
        assert!(validate_dev_path("/etc/passwd").is_err());
        assert!(validate_dev_path("/dev/sda;rm -rf /").is_err());
    }

    #[test]
    fn a_disk_with_something_built_on_it_is_in_use() {
        let sys = std::env::temp_dir().join(format!("timely-holders-{}", crate::auth::random_hex(6)));
        for dir in ["sda/holders", "sda/sda1/holders", "sda/sda2/holders/dm-0", "sdb/holders/md0", "sdc/holders", "sdc/queue", "md0/holders"] {
            fs::create_dir_all(sys.join(dir)).unwrap();
        }
        assert_eq!(holders_of(&sys, "sda"), vec!["dm-0"]);
        assert_eq!(holders_of(&sys, "sdb"), vec!["md0"]);
        assert!(holders_of(&sys, "sdc").is_empty());
        // The RAID itself can be formatted as long as nothing is on it.
        assert!(holders_of(&sys, "md0").is_empty());
        assert!(holders_of(&sys, "gone").is_empty());
        let _ = fs::remove_dir_all(&sys);
    }

    #[test]
    fn an_unknown_raid_level_is_refused_and_not_replaced() {
        assert_eq!(raid_level("mdadm", "raid5").unwrap(), "5");
        assert_eq!(raid_level("btrfs", "raid10").unwrap(), "raid10");
        assert_eq!(raid_level("zfs", "raidz2").unwrap(), "raidz2");
        // As the form names them: "RAID 5 / RAIDZ".
        assert_eq!(raid_level("zfs", "raid1").unwrap(), "mirror");
        assert_eq!(raid_level("zfs", "raid5").unwrap(), "raidz");
        assert_eq!(raid_level("zfs", "raid6").unwrap(), "raidz2");
        for (engine, level) in [("mdadm", "mirror"), ("btrfs", "raid5"), ("btrfs", ""), ("zfs", "raid0"), ("zfs", "raid10"), ("zfs", "raidz9"), ("lvm", "raid1")] {
            assert!(raid_level(engine, level).is_err(), "{engine} {level}");
        }
    }

    #[test]
    fn guards_mounted_and_raid_disks_before_wipe() {
        assert!(is_lsblk_output_safe_to_wipe("/dev/sdb disk\n").is_ok());
        assert!(is_lsblk_output_safe_to_wipe("/dev/sda disk\n/dev/sda1 part /boot/efi vfat\n").is_err());
        assert!(is_lsblk_output_safe_to_wipe("/dev/nvme0n1 disk\n/dev/nvme0n1p2 part  zfs_member\n").is_err());
        assert!(is_lsblk_output_safe_to_wipe("/dev/sdc disk  linux_raid_member\n").is_err());
        assert!(is_lsblk_output_safe_to_wipe("/dev/sdb1 part\n").is_err());
    }
}
