//! Tries whether backups can be used: restore one into a guest of its own,
//! without a network or anything else of this host, see whether it starts, and
//! remove it. Off until somebody switches it on.
//!
//! What was begun is noted first, so that a guest which is left behind by a
//! crash is found and removed. It is known by its name, which nobody else has.

use crate::backup::{backups_dir_for, list_backups_in, RestoreOptions};
use crate::forget::GuestRef;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

const SETTINGS: &str = "/etc/timely/restore-tests.json";
const RESULTS: &str = "/var/lib/timely/restore-tests.json";
const NOTE: &str = "/var/lib/timely/restore-test-running.json";
const LOCK: &str = "/run/timely/restore-test.lock";
pub const NAME: &str = "restore-test-";
/// Reads of a disk that only a system which boots does.
const BOOT_READS: u64 = 12 << 20;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub enabled: bool,
    pub interval_hours: u64,
    /// "02:00" as in backup jobs, or empty.
    pub start_time: String,
    /// Where the backups are.
    pub storage: String,
    /// Where the disks of the temporary guest go.
    pub target_storage: String,
    /// `vm:100` or `ct:web`; empty for all that have a backup there.
    pub guests: Vec<String>,
    /// How many of them each time. Those that were tried longest ago come first.
    pub guests_per_run: usize,
    /// How long a guest may take to start.
    pub wait_seconds: u64,
    pub speed_limit_mbps: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_hours: 24,
            start_time: String::new(),
            storage: "local".into(),
            target_storage: "local".into(),
            guests: Vec::new(),
            guests_per_run: 1,
            wait_seconds: 180,
            speed_limit_mbps: 0,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Outcome {
    pub archive: String,
    pub at: u64,
    pub ok: bool,
    pub text: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Results {
    pub last_run: u64,
    pub guests: BTreeMap<String, Outcome>,
}

/// The temporary guest.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Trial {
    vm: bool,
    id: u32,
    name: String,
    storage: String,
}

pub fn settings() -> Settings {
    fs::read_to_string(SETTINGS).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

pub fn results() -> Results {
    fs::read_to_string(RESULTS).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

pub fn save(mut new: Settings) -> Result<Settings, String> {
    new.start_time = new.start_time.trim().to_string();
    if !new.start_time.is_empty() {
        let right = new.start_time.split_once(':').is_some_and(|(h, m)| h.parse::<u8>().is_ok_and(|h| h < 24) && m.len() == 2 && m.parse::<u8>().is_ok_and(|m| m < 60));
        if !right {
            return Err("The start time has to be like 02:00".into());
        }
    }
    if !(1..=8760).contains(&new.interval_hours) || !(1..=1000).contains(&new.guests_per_run) || !(30..=3600).contains(&new.wait_seconds) {
        return Err("The interval can be 1 to 8760 hours, the guests of one time 1 to 1000, and the time to start 30 to 3600 seconds".into());
    }
    crate::speed::check(new.speed_limit_mbps)?;
    for guest in &mut new.guests {
        *guest = guest.trim().to_string();
        let right = match guest.split_once(':') {
            Some(("vm", id)) => id.parse::<u32>().is_ok(),
            Some(("ct", name)) => crate::kvm::sanitize_tag(name).is_ok_and(|n| n == name),
            _ => false,
        };
        if !right {
            return Err(format!("'{guest}' is not a guest; write vm:100 or ct:name"));
        }
    }
    for storage in [&mut new.storage, &mut new.target_storage] {
        if storage.trim().is_empty() {
            *storage = "local".into();
        }
        *storage = crate::kvm::sanitize_tag(storage)?;
        if storage != "local" && !crate::storage_pools::list_pools().iter().any(|p| p.id == *storage) {
            return Err(format!("There is no storage '{storage}'"));
        }
    }
    if crate::storage_pools::is_block_storage(&new.target_storage) {
        return Err(format!("The temporary guest needs a storage for files, which '{}' is not", new.target_storage));
    }
    let _lock = crate::state::lock();
    crate::state::save_json(SETTINGS, &new)?;
    Ok(new)
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Whose backup this is, by its name: `vm:100` or `ct:web`.
fn guest_of(archive: &str) -> Option<String> {
    let name = archive.strip_suffix(".enc").unwrap_or(archive);
    if !name.ends_with(".tar.zst") && !name.ends_with(".tar.gz") && !crate::incremental::is(name) {
        return None;
    }
    if let Some(rest) = name.strip_prefix("timely-backup-vm-") {
        return rest.split_once('-')?.0.parse::<u32>().ok().map(|id| format!("vm:{id}"));
    }
    name.starts_with("vzdump-lxc-").then(|| format!("ct:{}", crate::backup::derive_vzdump_ct_name(name)))
}

/// The newest backup of each guest that is to be tried this time.
fn choose(settings: &Settings, backups: &[(String, u64)], results: &Results) -> Vec<(String, String)> {
    let mut newest: BTreeMap<String, (u64, String)> = BTreeMap::new();
    for (archive, made) in backups {
        let Some(guest) = guest_of(archive).filter(|g| settings.guests.is_empty() || settings.guests.contains(g)) else { continue };
        let entry = (*made, archive.clone());
        newest.entry(guest).and_modify(|e| *e = entry.clone().max(e.clone())).or_insert(entry);
    }
    let mut list: Vec<(String, String)> = newest.into_iter().map(|(guest, (_, archive))| (guest, archive)).collect();
    list.sort_by_key(|(guest, _)| results.guests.get(guest).map_or(0, |o| o.at));
    list.truncate(settings.guests_per_run);
    list
}

/// Nobody else tries or removes one at the same time, in any program.
fn only_one() -> Option<fs::File> {
    let _ = fs::create_dir_all("/run/timely");
    let file = fs::OpenOptions::new().create(true).append(true).open(LOCK).ok()?;
    file.try_lock().is_ok().then_some(file)
}

/// Called every minute.
pub async fn run_due() {
    let Some(lock) = only_one() else { return };
    remove_left_behind().await;
    let settings = settings();
    if !settings.enabled || !crate::backup::schedule_is_due(now(), results().last_run, settings.interval_hours, &settings.start_time) {
        return;
    }
    // First of all, so that one which ends this program is not begun again and
    // again.
    let mut results = results();
    results.last_run = now();
    if let Err(e) = crate::state::save_json(RESULTS, &results) {
        eprintln!("{e}");
        return;
    }
    run(settings, lock).await;
}

/// Now, whether or not it is switched on. Returns what was found.
pub async fn run_now(guest: Option<String>) -> Result<String, String> {
    let lock = only_one().ok_or("A restore test is already running")?;
    remove_left_behind().await;
    let mut settings = settings();
    if let Some(guest) = guest {
        settings.guests = vec![guest];
    }
    let done = run(settings, lock).await;
    if done.is_empty() {
        return Err("There is no backup to try in this storage".into());
    }
    let text = done.iter().map(|(guest, o)| format!("{guest}: {}", o.text)).collect::<Vec<_>>().join("; ");
    if done.iter().all(|(_, o)| o.ok) { Ok(text) } else { Err(text) }
}

async fn run(settings: Settings, _lock: fs::File) -> Vec<(String, Outcome)> {
    let mut results = results();
    let keep = |results: &Results| crate::state::save_json(RESULTS, results).unwrap_or_else(|e| eprintln!("{e}"));
    let found = crate::storage_pools::require_mounted(Some(&settings.storage)).and_then(|()| list_backups_in(Some(&settings.storage)));
    let backups: Vec<(String, u64)> = match found {
        Ok(list) => list.into_iter().map(|b| (b.name, b.modified_at)).collect(),
        Err(e) => {
            tell("storage", &settings.storage, &e).await;
            return Vec::new();
        }
    };
    let mut done = Vec::new();
    for (guest, archive) in choose(&settings, &backups, &results) {
        let tried = crate::speed::job(settings.speed_limit_mbps, try_backup(&settings, &archive)).await;
        let (ok, text) = match tried {
            Ok(text) => (true, text),
            Err(e) => (false, e.split_whitespace().collect::<Vec<_>>().join(" ")),
        };
        if !ok {
            tell(&guest, &archive, &text).await;
        }
        let outcome = Outcome { archive, at: now(), ok, text };
        results.guests.insert(guest.clone(), outcome.clone());
        keep(&results);
        done.push((guest, outcome));
    }
    done
}

async fn tell(guest: &str, archive: &str, why: &str) {
    eprintln!("Restore test of {guest} ({archive}): {why}");
    let title = "A backup could not be restored and started";
    let _ = crate::system::dispatch_alert("restore-test-failed", "error", &format!("restore-test:{guest}:{archive}"), title, &format!("{guest}, {archive}: {why}")).await;
}

async fn try_backup(settings: &Settings, archive: &str) -> Result<String, String> {
    let path = backups_dir_for(Some(&settings.storage)).join(archive);
    let vm = archive.starts_with("timely-backup-vm-");
    crate::storage_pools::require_mounted(Some(&settings.target_storage))?;
    let size = unpacked_size(&path).await?;
    let encrypted = if archive.ends_with(".enc") { fs::metadata(&path).map_err(|e| e.to_string())?.len() } else { 0 };
    let images = crate::storage_pools::pool_root(Some(&settings.target_storage)).join("images");
    fs::create_dir_all(&images).map_err(|e| e.to_string())?;
    // The disks of a VM are unpacked in /var/tmp and go to the storage from there.
    let same = same_file_system(Path::new("/var/tmp"), &images);
    let there = if vm && same { 0 } else { size };
    let here = encrypted + if vm { size } else { 0 };
    if same {
        require_room(&images, here + there)?;
    } else {
        require_room(Path::new("/var/tmp"), here)?;
        require_room(&images, there)?;
    }

    let trial = Trial { vm, id: free_id()?, name: format!("{NAME}{}", crate::auth::random_hex(4)), storage: settings.target_storage.clone() };
    crate::state::save_json(NOTE, &trial)?;
    let tried = restore_and_start(settings, archive, &trial).await;
    let removed = remove(&trial).await;
    if removed.is_ok() {
        let _ = fs::remove_file(NOTE);
    }
    match (tried, removed) {
        (Ok(text), Ok(())) => Ok(text),
        (Err(e), Ok(())) => Err(e),
        (Ok(_), Err(e)) => Err(format!("it starts, but the temporary guest {} could not be removed: {e}", trial.name)),
        (Err(why), Err(e)) => Err(format!("{why}; the temporary guest {} could not be removed either: {e}", trial.name)),
    }
}

async fn restore_and_start(settings: &Settings, archive: &str, trial: &Trial) -> Result<String, String> {
    let options = RestoreOptions {
        target_storage: Some(trial.storage.clone()),
        target_id: Some(trial.id),
        target_name: Some(trial.name.clone()),
        speed_limit_mbps: settings.speed_limit_mbps,
        alone: true,
        ..Default::default()
    };
    crate::backup::restore_backup_opts(Some(&settings.storage), archive, options).await.map_err(|e| format!("it cannot be restored: {e}"))?;
    let wait = Duration::from_secs(settings.wait_seconds);
    if trial.vm { start_vm(trial, wait).await } else { start_ct(trial, wait).await }
}

async fn start_vm(trial: &Trial, wait: Duration) -> Result<String, String> {
    let config = crate::kvm::get_vm_config(trial.id)?;
    if config.name != trial.name || !is_alone_vm(&config) {
        return Err("it was not started, because it is still connected to something of this host".into());
    }
    require_memory(config.memory_mb)?;
    let id = trial.id;
    tokio::task::spawn_blocking(move || crate::kvm::start_vm(id)).await.map_err(|e| e.to_string())?.map_err(|e| format!("it does not start: {e}"))?;
    let began = tokio::time::Instant::now();
    let mut read = 0;
    while began.elapsed() < wait {
        tokio::time::sleep(Duration::from_secs(3)).await;
        if crate::kvm::read_running_pid(id).is_none() {
            return Err(format!("it stopped by itself after {} s", began.elapsed().as_secs()));
        }
        if config.agent && crate::kvm::qga_exec(id, "ping").await.is_ok() {
            return Ok(format!("starts, and its guest agent answers after {} s", began.elapsed().as_secs()));
        }
        read = crate::backup::bytes_read_by_vm(id).await.unwrap_or(read);
    }
    if read < BOOT_READS {
        return Err(format!("it does not boot: only {:.1} MB were read from its disks in {} s", read as f64 / 1e6, wait.as_secs()));
    }
    Ok(format!("starts, and still runs after {} s ({} MB read from its disks; it has no guest agent that answers)", wait.as_secs(), read / 1_000_000))
}

async fn start_ct(trial: &Trial, wait: Duration) -> Result<String, String> {
    let config = fs::read_to_string(Path::new("/var/lib/lxc").join(&trial.name).join("config")).map_err(|e| e.to_string())?;
    if !config.lines().any(|l| l == MARK) || alone_ct(&config, &trial.name) != config {
        return Err("it was not started, because it is still connected to something of this host".into());
    }
    let limit = config.lines().find_map(|l| l.strip_prefix("lxc.cgroup2.memory.max = ")?.trim_end_matches('M').parse::<u64>().ok());
    // A limit, not what it takes.
    require_memory(limit.unwrap_or(1024).min(1024))?;
    let name = trial.name.clone();
    tokio::task::spawn_blocking(move || crate::lxc::container_action(&name, "start")).await.map_err(|e| e.to_string())?.map_err(|e| format!("it does not start: {e}"))?;
    let inside = |args: &'static [&'static str]| {
        let mut command = tokio::process::Command::new("lxc-attach");
        command.args(["-n", &trial.name, "--"]).args(args).kill_on_drop(true);
        async move { tokio::time::timeout(Duration::from_secs(10), command.output()).await.ok()?.ok() }
    };
    let began = tokio::time::Instant::now();
    loop {
        tokio::time::sleep(Duration::from_secs(3)).await;
        let secs = began.elapsed().as_secs();
        if !crate::lxc::is_ct_running_live(&trial.name) {
            return Err(format!("it stopped by itself after {secs} s"));
        }
        let state = inside(&["systemctl", "is-system-running"]).await.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
        match state.as_str() {
            // Without a network some service always fails.
            "running" | "degraded" => return Ok(format!("starts, and its services are up after {secs} s")),
            "initializing" | "starting" if began.elapsed() < wait => continue,
            _ => {}
        }
        if secs < 15 {
            continue;
        }
        return match inside(&["/bin/sh", "-c", "exit 0"]).await {
            Some(out) if out.status.success() => Ok(format!("starts, and still runs after {secs} s")),
            _ => Err(format!("it runs, but no program can be started in it after {secs} s")),
        };
    }
}

/// The highest number that is free: guests that are made meanwhile get others.
fn free_id() -> Result<u32, String> {
    // Two nodes with a common storage begin at different ones.
    let own: u32 = fs::read_to_string("/etc/hostname").unwrap_or_default().bytes().map(u32::from).sum::<u32>() % 1000;
    let top = crate::system::get_datacenter_options().next_id_max.saturating_sub(own).max(101);
    (top.saturating_sub(2000).max(100)..=top).rev().find(|id| crate::kvm::vm_id_taken(*id).is_none()).ok_or_else(|| "there is no free guest ID".into())
}

fn same_file_system(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        matches!((fs::metadata(a), fs::metadata(b)), (Ok(a), Ok(b)) if a.dev() == b.dev())
    }
    #[cfg(not(unix))]
    {
        let _ = (a, b);
        false
    }
}

/// Room for this many bytes, and enough for everybody else afterwards.
fn require_room(dir: &Path, bytes: u64) -> Result<(), String> {
    if bytes == 0 {
        return Ok(());
    }
    let out = std::process::Command::new("df").args(["--output=size,avail", "-B1"]).arg(dir).output().map_err(|e| format!("df: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout);
    let mut numbers = text.lines().nth(1).unwrap_or("").split_whitespace().filter_map(|n| n.parse::<u64>().ok());
    let (Some(total), Some(free)) = (numbers.next(), numbers.next()) else { return Err(format!("the free space of {} cannot be read", dir.display())) };
    if is_enough(total, free, bytes) {
        return Ok(());
    }
    let size = |n: u64| if n < 1 << 30 { format!("{} MiB", n.div_ceil(1 << 20)) } else { format!("{:.1} GiB", n as f64 / (1u64 << 30) as f64) };
    Err(format!("not tried: it needs {} in {}, where {} are free, and some has to be left", size(bytes), dir.display(), size(free)))
}

fn is_enough(total: u64, free: u64, bytes: u64) -> bool {
    let left = (total / 10).min(20 << 30);
    free >= bytes.saturating_add(bytes / 20).saturating_add(left)
}

fn require_memory(mb: u64) -> Result<(), String> {
    let info = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let free = info.lines().find_map(|l| l.strip_prefix("MemAvailable:")?.trim().trim_end_matches("kB").trim().parse::<u64>().ok()).map(|kb| kb / 1024);
    match free {
        Some(free) if free < mb + 512 => Err(format!("not tried: it needs {mb} MB of memory, and only {free} MB are free")),
        _ => Ok(()),
    }
}

/// What is in the archive, without unpacking it to a disk.
async fn unpacked_size(archive: &Path) -> Result<u64, String> {
    let name = archive.to_string_lossy();
    if crate::incremental::is(&name) {
        let (dir, own) = (archive.parent().unwrap_or(Path::new(".")), archive.file_name().unwrap_or_default().to_string_lossy());
        // As raw disks first, and then as images.
        return crate::incremental::data_size(dir, &own).map(|bytes| bytes * 2);
    }
    let pack = if name.trim_end_matches(".enc").ends_with(".gz") { "-z" } else { "--zstd" };
    let open = if name.ends_with(".enc") { "openssl enc -d -aes-256-cbc -pbkdf2 -in \"$1\" -pass env:TIMELY_BAK_KEY" } else { "cat \"$1\"" };
    let out = tokio::process::Command::new("bash")
        .env("TIMELY_BAK_KEY", crate::backup::get_remote_backup_config().encryption_key.trim())
        .arg("-c")
        .arg(format!("set -o pipefail; {open} | {}tar {pack} -tvf - | awk '/^-/ {{ sum += $3 }} END {{ printf \"%.0f\\n\", sum }}'", crate::speed::now().pipe()))
        .arg("size")
        .arg(archive)
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|e| e.to_string())?;
    let size = String::from_utf8_lossy(&out.stdout).trim().parse().ok().filter(|_| out.status.success());
    size.ok_or_else(|| format!("the archive cannot be read: {}", String::from_utf8_lossy(&out.stderr).trim()))
}

/// Take everything from the settings that reaches out of the VM.
pub(crate) fn make_vm_alone(cfg: &mut crate::kvm::VmConfig) {
    cfg.net_mode = "none".into();
    // Before that, a VM without a network still had one of QEMU.
    cfg.hardware = crate::kvm::HARDWARE;
    cfg.extra_nics.clear();
    cfg.vlan = None;
    cfg.iso = None;
    cfg.cloudinit = None;
    cfg.pci_devices.clear();
    cfg.usb_devices.clear();
    cfg.virtiofs_shares.clear();
    cfg.hookscript.clear();
    cfg.share_tag = None;
    cfg.onboot = false;
    cfg.is_template = false;
    cfg.protection = false;
    cfg.tags.clear();
}

fn is_alone_vm(cfg: &crate::kvm::VmConfig) -> bool {
    let disks = std::iter::once(&cfg.volume_uri).chain(cfg.extra_disk_meta.iter().map(|m| &m.volume_uri));
    cfg.net_mode == "none"
        && cfg.hardware > 0
        && cfg.extra_nics.is_empty()
        && cfg.pci_devices.is_empty()
        && cfg.usb_devices.is_empty()
        && cfg.virtiofs_shares.is_empty()
        && cfg.hookscript.is_empty()
        && !cfg.onboot
        && !cfg.is_template
        && disks.into_iter().all(|uri| uri.is_empty())
}

const MARK: &str = "# timely-restore-test";

/// The settings of a container with only what it needs to run by itself: its
/// own disks and limits, but no network and nothing else of this host.
pub(crate) fn alone_ct(config: &str, name: &str) -> String {
    let own_disk = |source: &str| {
        let file = Path::new(source).file_name().and_then(|f| f.to_str()).unwrap_or("");
        source.ends_with(".raw") && file.starts_with(&format!("ct-{name}-mp"))
    };
    let stays = |line: &str| {
        if line.starts_with("# timely-ctid:") {
            return true;
        }
        let Some((key, value)) = line.split_once('=').map(|(k, v)| (k.trim(), v.trim())) else { return false };
        match key {
            "lxc.include" => value.starts_with("/usr/share/lxc/config/") && !value.contains(".."),
            "lxc.mount.entry" => value.split_whitespace().next().is_some_and(own_disk),
            "lxc.rootfs.path" => value.contains(&format!("ct-{name}.raw")),
            "lxc.arch" | "lxc.uts.name" | "lxc.idmap" | "lxc.mount.auto" | "lxc.tty.max" | "lxc.pty.max" | "lxc.init.cmd" => true,
            _ => ["lxc.apparmor.", "lxc.cap.", "lxc.signal.", "lxc.cgroup2.memory.", "lxc.cgroup2.cpu."].iter().any(|p| key.starts_with(p)),
        }
    };
    let mut lines: Vec<&str> = config.lines().filter(|l| stays(l.trim())).collect();
    lines.extend(["lxc.net.0.type = empty", MARK]);
    format!("{}\n", lines.join("\n"))
}

/// A guest from before a crash or an update of the package.
async fn remove_left_behind() {
    let Ok(text) = fs::read_to_string(NOTE) else { return };
    let gone = match serde_json::from_str::<Trial>(&text) {
        Ok(trial) => remove(&trial).await,
        Err(_) => Ok(()),
    };
    match gone {
        Ok(()) => drop(fs::remove_file(NOTE)),
        Err(e) => eprintln!("The guest of a restore test could not be removed: {e}"),
    }
}

async fn remove(trial: &Trial) -> Result<(), String> {
    let trial = trial.clone();
    if !trial.name.starts_with(NAME) || trial.name.len() <= NAME.len() || crate::kvm::sanitize_tag(&trial.name).as_deref() != Ok(&trial.name) {
        return Err(format!("'{}' is not the name of one", trial.name));
    }
    tokio::task::spawn_blocking(move || if trial.vm { remove_vm(&trial) } else { remove_ct(&trial) }).await.map_err(|e| e.to_string())?
}

fn remove_vm(trial: &Trial) -> Result<(), String> {
    let guest = GuestRef::Vm(trial.id);
    let images = crate::storage_pools::pool_root(Some(&trial.storage)).join("images");
    let left = || -> Vec<PathBuf> { crate::kvm::disks_without_vm(trial.id).into_iter().filter(|f| f.starts_with(&images)).collect() };
    match crate::kvm::get_vm_config(trial.id) {
        Ok(config) if config.name == trial.name => {
            crate::kvm::delete_vm(trial.id)?;
            crate::forget::guest(&guest);
        }
        // The number belongs to somebody else by now.
        Ok(_) => return Ok(()),
        Err(_) if crate::kvm::vm_config_path(trial.id).exists() => return Err(format!("the settings of VM {} cannot be read", trial.id)),
        Err(_) => {
            // It was never complete. As long as its disk is there nobody else
            // gets the number.
            let _id = crate::busy::claim_id(trial.id).ok_or("its number is in use at the moment")?;
            for file in left() {
                fs::remove_file(&file).map_err(|e| format!("{}: {e}", file.display()))?;
            }
        }
    }
    match left().first() {
        Some(file) => Err(format!("{} is still there", file.display())),
        None => Ok(()),
    }
}

fn remove_ct(trial: &Trial) -> Result<(), String> {
    let dir = Path::new("/var/lib/lxc").join(&trial.name);
    if dir.join("config").exists() {
        if crate::lxc::is_ct_running_live(&trial.name) {
            crate::lxc::container_action(&trial.name, "kill")?;
        }
        crate::lxc::container_action(&trial.name, "destroy")?;
        crate::forget::guest(&GuestRef::Ct(trial.name.clone(), Some(trial.id)));
    } else if dir.exists() {
        fs::remove_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    for file in ct_images(trial) {
        fs::remove_file(&file).map_err(|e| format!("{}: {e}", file.display()))?;
    }
    if dir.exists() { Err(format!("{} is still there", dir.display())) } else { Ok(()) }
}

fn ct_images(trial: &Trial) -> Vec<PathBuf> {
    let images = crate::storage_pools::pool_root(Some(&trial.storage)).join("images");
    let own = |file: &str| file == format!("ct-{}.raw", trial.name) || file.starts_with(&format!("ct-{}-mp", trial.name));
    let files = fs::read_dir(images).into_iter().flatten().flatten();
    files.filter(|f| f.file_name().to_str().is_some_and(own)).map(|f| f.path()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_is_off_until_somebody_switches_it_on() {
        assert!(!Settings::default().enabled);
        assert!(!serde_json::from_str::<Settings>("{}").unwrap().enabled);
    }

    #[test]
    fn the_newest_backup_of_the_guest_tried_longest_ago_comes_first() {
        let backups: Vec<(String, u64)> = [
            ("timely-backup-vm-100-10.tar.zst", 10),
            ("timely-backup-vm-100-30.tar.zst.enc", 30),
            ("timely-backup-vm-101-20.vminc", 20),
            ("vzdump-lxc-web-1-1798046986.tar.zst", 25),
            ("vzdump-qemu-7-2026.vma.zst", 99),
            ("something.txt", 99),
        ]
        .map(|(n, at)| (n.to_string(), at))
        .into();
        let mut results = Results::default();
        let mut settings = Settings { guests_per_run: 9, ..Default::default() };
        let names = |list: Vec<(String, String)>| list.into_iter().map(|(g, _)| g).collect::<Vec<_>>();
        let all = choose(&settings, &backups, &results);
        assert!(all.contains(&("vm:100".into(), "timely-backup-vm-100-30.tar.zst.enc".into())));
        assert_eq!(names(all), ["ct:web-1", "vm:100", "vm:101"]);
        results.guests.insert("ct:web-1".into(), Outcome { at: 500, ..Default::default() });
        results.guests.insert("vm:100".into(), Outcome { at: 400, ..Default::default() });
        settings.guests_per_run = 2;
        assert_eq!(names(choose(&settings, &backups, &results)), ["vm:101", "vm:100"]);
        settings.guests = vec!["ct:web-1".into()];
        assert_eq!(names(choose(&settings, &backups, &results)), ["ct:web-1"]);
    }

    #[test]
    fn a_container_keeps_its_disks_and_nothing_of_the_host() {
        let name = "restore-test-ab12";
        let config = "lxc.include = /usr/share/lxc/config/common.conf\nlxc.include = /etc/evil.conf\nlxc.arch = linux64\nlxc.rootfs.path = loop:/var/lib/timely/images/ct-restore-test-ab12.raw\n\
            lxc.net.0.type = veth\nlxc.net.0.link = vmbr0\nlxc.net.1.type = phys\nlxc.start.auto = 1\nlxc.hook.pre-start = /root/x\n\
            lxc.mount.entry = /srv/data srv none bind 0 0\nlxc.mount.entry = /var/lib/timely/images/ct-restore-test-ab12-mp0.raw data ext4 loop,create=dir 0 0\n\
            lxc.mount.entry = /var/lib/timely/images/ct-web-mp0.raw data ext4 loop 0 0\nlxc.cgroup2.devices.allow = c 226:* rwm\nlxc.cgroup2.memory.max = 128M\nlxc.idmap = u 0 100000 65536\n# timely-ctid: 999\n# timely-hookscript: /root/x\n";
        let alone = alone_ct(config, name);
        assert_eq!(
            alone,
            "lxc.include = /usr/share/lxc/config/common.conf\nlxc.arch = linux64\nlxc.rootfs.path = loop:/var/lib/timely/images/ct-restore-test-ab12.raw\n\
            lxc.mount.entry = /var/lib/timely/images/ct-restore-test-ab12-mp0.raw data ext4 loop,create=dir 0 0\nlxc.cgroup2.memory.max = 128M\nlxc.idmap = u 0 100000 65536\n# timely-ctid: 999\nlxc.net.0.type = empty\n# timely-restore-test\n"
        );
        // Asked again before it is started.
        assert_eq!(alone_ct(&alone, name), alone);
    }

    #[test]
    fn a_vm_keeps_its_disks_and_nothing_of_the_host() {
        let mut cfg: crate::kvm::VmConfig = serde_json::from_value(serde_json::json!({
            "id": 5, "name": "a", "cores": 1, "memory_mb": 512, "disk_gb": 1, "bridge": "vmbr0", "onboot": true, "vnc_port": 5900, "bios": "seabios", "machine": "q35",
            "extra_nics": ["vmbr1"], "pci_devices": ["01:00.0"], "usb_devices": ["1234:5678"], "virtiofs_shares": ["/srv"], "hookscript": "/root/x", "is_template": true
        }))
        .unwrap();
        assert!(!is_alone_vm(&cfg));
        make_vm_alone(&mut cfg);
        assert!(is_alone_vm(&cfg));
        cfg.volume_uri = "/dev/vg/vm-100-disk-0".into();
        assert!(!is_alone_vm(&cfg));
    }

    #[test]
    fn some_space_is_always_left() {
        let gib = 1u64 << 30;
        assert!(is_enough(100 * gib, 50 * gib, 10 * gib));
        assert!(!is_enough(100 * gib, 15 * gib, 10 * gib));
        assert!(is_enough(4000 * gib, 35 * gib, 10 * gib));
        assert!(!is_enough(4000 * gib, 29 * gib, 10 * gib));
    }
}
