//! What a permission on a resource pool gives beside the guests in it: where
//! new guests go, and which storages and networks they may use.
//!
//! The limits here are for accounts that have only what a permission gives, see
//! [`SessionInfo::is_limited`]. The older roles choose freely, as before.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::access::{has_privilege, Rules, SessionInfo};
use crate::auth::{change_resource_pools, list_resource_pools, ResourcePool};
use crate::forget::GuestRef;
use crate::quota::{Amount, Room};

fn path(pool: &ResourcePool) -> String {
    format!("/pool/{}", pool.id)
}

pub(crate) fn holds(pool: &ResourcePool, guest: &GuestRef) -> bool {
    match guest {
        GuestRef::Vm(id) => pool.vms.contains(id),
        GuestRef::Ct(name, _) => pool.cts.contains(name),
    }
}

/// An account and what it may do, as it was at the start of a request.
#[derive(Debug, Clone)]
struct Account {
    info: SessionInfo,
    rules: Rules,
}

impl Account {
    fn now(info: &SessionInfo) -> Self {
        Self { info: info.clone(), rules: Rules::load() }
    }

    fn has(&self, path: &str, privilege: &str) -> bool {
        self.rules.has_privilege(&self.info, path, privilege)
    }

    /// Whether there is this privilege on the storage, or on a pool that may
    /// use it.
    fn has_storage(&self, pools: &[ResourcePool], storage: &str, privilege: &str) -> bool {
        self.has(&format!("/storage/{storage}"), privilege) || pools.iter().any(|p| p.storage.iter().any(|s| s == storage) && self.has(&path(p), privilege))
    }

    fn may_use_backup(&self, storage: &str, owner: &BackupOwner, privilege: &str) -> bool {
        let store = format!("/storage/{storage}");
        let sees_all = || privilege.ends_with(".Audit") && self.has(&store, "Datastore.Audit") && ["/vms", "/cts"].iter().all(|p| self.has(p, privilege));
        self.rules.may_write(&self.info, &store) || sees_all() || self.owns_backup(storage, owner, privilege)
    }

    fn may_read_storage(&self, storage: &str) -> bool {
        self.has_storage(&self.rules.pools, storage, "Datastore.Audit")
    }

    /// Whether a permission on a pool gives this privilege on a backup of it.
    fn owns_backup(&self, storage: &str, owner: &BackupOwner, privilege: &str) -> bool {
        self.rules.pools.iter().any(|p| {
            !p.mark.is_empty() && owner.pools.contains(&p.mark) && self.has(&path(p), privilege) && self.has_storage(std::slice::from_ref(p), storage, "Datastore.Audit")
        })
    }
}

/// ISO images and templates on it, and that it is there at all. Not what others
/// have stored.
pub fn may_read_storage(info: &SessionInfo, storage: &str) -> bool {
    Account::now(info).may_read_storage(storage)
}

/// Whether an image that is found under this name is on a storage that may be
/// read.
fn may_use_iso(account: &Account, name: &str) -> bool {
    let Some(file) = crate::kvm::resolve_iso_path(name) else { return true };
    let ids = std::iter::once("local".to_string()).chain(crate::storage_pools::list_pools().into_iter().map(|p| p.id));
    ids.into_iter().any(|id| file.starts_with(crate::storage::isos_dir_for(Some(&id))) && account.may_read_storage(&id))
}

/// What an account may use for a guest: a new one, or one that there is.
#[derive(Debug, Clone, Default)]
pub struct Place {
    /// The pool a new guest gets into, or those the guest is in.
    pools: Vec<ResourcePool>,
    /// `None` when everything of this host may be used.
    limited: Option<Account>,
}

impl Place {
    /// For a new guest. Accounts that may create guests everywhere do not need
    /// a pool. Others get the only one they have if they name none.
    pub fn for_new(info: &SessionInfo, wanted: Option<&str>) -> Result<Self, String> {
        Self::for_new_by(Account::now(info), wanted)
    }

    fn for_new_by(account: Account, wanted: Option<&str>) -> Result<Self, String> {
        let wanted = wanted.map(str::trim).filter(|w| !w.is_empty());
        let mut pools = account.rules.pools.clone();
        if account.info.is_pve_admin() {
            let Some(id) = wanted else { return Ok(Self::default()) };
            pools.retain(|p| p.id == id);
            return if pools.is_empty() { Err(format!("There is no resource pool '{id}'")) } else { Ok(Self { pools, limited: None }) };
        }
        pools.retain(|p| wanted.is_none_or(|w| w == p.id) && account.has(&path(p), "VM.Allocate"));
        match (pools.len(), wanted) {
            (1, _) => Ok(Self { pools, limited: Some(account) }),
            (0, Some(w)) => Err(format!("Permission denied: missing VM.Allocate on /pool/{w}")),
            (0, None) => Err("Permission denied: a new guest needs VM.Allocate on a resource pool".into()),
            _ => {
                let ids: Vec<_> = pools.into_iter().map(|p| p.id).collect();
                Err(format!("Say in `pool` which resource pool the guest is for: {}", ids.join(", ")))
            }
        }
    }

    fn of_pools(account: Account, which: impl Fn(&ResourcePool) -> bool) -> Self {
        if !account.info.is_limited() {
            return Self::default();
        }
        Self { pools: account.rules.pools.iter().filter(|p| which(p)).cloned().collect(), limited: Some(account) }
    }

    /// For the backups of all guests in a pool.
    pub fn of_pool(info: &SessionInfo, id: &str) -> Self {
        Self::of_pools(Account::now(info), |p| p.id == id)
    }

    /// For a guest that is there already.
    pub fn of(info: &SessionInfo, guest: &GuestRef) -> Self {
        Self::of_pools(Account::now(info), |p| holds(p, guest))
    }

    /// A container without a limit of its own can use all of the host.
    pub fn check_ct_has_limits(&self, cores: bool, memory: bool) -> Result<(), String> {
        let limits = self.pools.first().map(|p| p.limits).unwrap_or_default();
        let missing = [(limits.cores.is_some() && !cores, "cores"), (limits.memory_mb.is_some() && !memory, "memory_mb")];
        match missing.iter().find(|(m, _)| *m) {
            Some((_, what)) => Err(format!("The resource pool has a limit: give `{what}` for the container")),
            None => Ok(()),
        }
    }

    /// Whether a new guest gets into a pool with a limit for RAM.
    pub fn limits_memory(&self) -> bool {
        self.pools.first().is_some_and(|p| p.limits.memory_mb.is_some())
    }

    /// Put a new guest into its pool. It is taken out again if it does not get
    /// complete. After its ID or name was claimed: that removes what an earlier
    /// guest had.
    pub fn join(&self, guest: GuestRef, needs: Amount) -> Result<Joined, String> {
        let Some(pool) = self.pools.first() else { return Ok(Joined { guest: None, room: None }) };
        let room = change_resource_pools(|list| {
            let now = list.iter_mut().find(|p| p.id == pool.id && p.mark == pool.mark).ok_or_else(|| format!("The resource pool '{}' was removed", pool.id))?;
            let room = crate::quota::take(&guest, needs, std::iter::once(&*now))?;
            match &guest {
                GuestRef::Vm(id) if !now.vms.contains(id) => now.vms.push(*id),
                GuestRef::Ct(name, _) if !now.cts.contains(name) => now.cts.push(name.clone()),
                _ => {}
            }
            Ok(room)
        })?;
        Ok(Joined { guest: Some(guest), room: Some(room) })
    }

    /// The storage for a disk or a backup. Without a wish it is the usual one,
    /// or the first of the pool.
    pub fn storage(&self, wanted: Option<&str>) -> Result<Option<String>, String> {
        let wanted = wanted.map(str::trim).filter(|s| !s.is_empty());
        let Some(account) = &self.limited else { return Ok(wanted.map(String::from)) };
        let first = || self.pools.iter().find_map(|p| p.storage.first().cloned());
        let id = wanted.map(String::from).or_else(first).ok_or("The resource pool has no storage. An Administrator has to give it one")?;
        if account.has_storage(&self.pools, &id, "Datastore.AllocateSpace") {
            return Ok(Some(id));
        }
        Err(format!("Permission denied: missing Datastore.AllocateSpace on /storage/{id}"))
    }

    /// For a copy of something that is on these storages. It stays there without
    /// a wish, if that is allowed.
    pub fn storage_for_copy(&self, wanted: Option<&str>, now: &[String]) -> Result<Option<String>, String> {
        let wanted = wanted.map(str::trim).filter(|s| !s.is_empty());
        if self.is_limited() && wanted.is_none() && now.iter().all(|s| self.storage(Some(s)).is_ok()) {
            return Ok(None);
        }
        self.storage(wanted)
    }

    /// The bridge for a new interface.
    pub fn bridge(&self, net_mode: Option<&str>, wanted: Option<&str>) -> Result<Option<String>, String> {
        let wanted = wanted.map(str::trim).filter(|s| !s.is_empty());
        if self.limited.is_none() {
            return Ok(wanted.map(String::from));
        }
        let first = || self.pools.iter().find_map(|p| p.networks.first().cloned());
        let bridge = match crate::network::normalize_net_mode(net_mode)?.as_str() {
            "none" => return Ok(None),
            "nat" => crate::network::nat_bridge(),
            _ => wanted.map(String::from).or_else(first).ok_or("The resource pool has no network. Create one, or choose the network mode none")?,
        };
        self.nic(&bridge, None)?;
        Ok(Some(bridge))
    }

    /// An interface as it is in the settings of a guest.
    pub fn nic(&self, bridge: &str, vlan: Option<u16>) -> Result<(), String> {
        let Some(account) = &self.limited else { return Ok(()) };
        if vlan.is_some_and(|v| v > 0) {
            return Err("Permission denied: only an Administrator or PVEAdmin can choose a VLAN".into());
        }
        let usable = |p: &ResourcePool| p.networks.iter().any(|n| n == bridge) && account.has(&path(p), "SDN.Use");
        if self.pools.iter().any(usable) || account.has(&format!("/network/{bridge}"), "SDN.Use") {
            return Ok(());
        }
        Err(format!("Permission denied: missing SDN.Use on /network/{bridge}"))
    }

    pub fn iso(&self, name: Option<&str>) -> Result<(), String> {
        let (Some(account), Some(name)) = (&self.limited, name.map(str::trim).filter(|n| !n.is_empty())) else { return Ok(()) };
        if may_use_iso(account, name) { Ok(()) } else { Err(format!("Permission denied: '{name}' is on a storage without Datastore.Audit")) }
    }

    pub fn template(&self, storage: Option<&str>) -> Result<(), String> {
        let Some(account) = &self.limited else { return Ok(()) };
        let id = storage.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("local");
        if account.may_read_storage(id) { Ok(()) } else { Err(format!("Permission denied: missing Datastore.Audit on /storage/{id}")) }
    }

    /// Before a guest is replaced by a backup. It stays in its pool.
    pub fn may_replace(&self, guest: &GuestRef) -> Result<(), String> {
        if let Some(pool) = self.pools.first().filter(|p| !holds(p, guest)) {
            return Err(format!("The guest to be replaced is not in the resource pool '{}'", pool.id));
        }
        let Some(account) = &self.limited else { return Ok(()) };
        let object = match guest {
            GuestRef::Vm(id) => format!("/vms/{id}"),
            GuestRef::Ct(name, _) => format!("/cts/{name}"),
        };
        if account.has(&object, "VM.Allocate") { Ok(()) } else { Err(format!("Permission denied: missing VM.Allocate on {object}")) }
    }

    pub fn is_limited(&self) -> bool {
        self.limited.is_some()
    }

    pub fn check_new_vm(&self, req: &mut crate::kvm::CreateVmRequest) -> Result<(), String> {
        req.storage = self.storage(req.storage.as_deref())?;
        req.bridge = self.bridge(req.net_mode.as_deref(), req.bridge.as_deref())?;
        self.no_vlan(req.vlan)?;
        self.iso(req.iso.as_deref())
    }

    /// Snippets belong to the whole storage.
    pub fn check_cloudinit(&self, settings: &crate::kvm::CloudInitConfig) -> Result<(), String> {
        if self.is_limited() && !settings.cicustom.trim().is_empty() {
            return Err("Permission denied: only an Administrator or PVEAdmin can use snippets for cloud-init".into());
        }
        Ok(())
    }

    pub fn check_new_ct(&self, req: &mut crate::lxc::CreateContainerRequest) -> Result<(), String> {
        req.storage = self.storage(req.storage.as_deref())?;
        req.bridge = self.bridge(req.net_mode.as_deref(), req.bridge.as_deref())?;
        self.no_vlan(req.vlan)?;
        if req.local_template.as_deref().is_some_and(|t| !t.trim().is_empty()) {
            self.template(req.tpl_storage.as_deref())?;
        }
        if self.is_limited() {
            if req.unprivileged == Some(false) {
                return Err("Permission denied: only an Administrator or PVEAdmin can create a privileged container".into());
            }
            req.unprivileged = Some(true);
        }
        Ok(())
    }

    fn no_vlan(&self, vlan: Option<u16>) -> Result<(), String> {
        if self.is_limited() && vlan.is_some_and(|v| v > 0) {
            return Err("Permission denied: only an Administrator or PVEAdmin can choose a VLAN".into());
        }
        Ok(())
    }

    /// All interfaces of a VM that is about to be made from another one.
    pub fn check_vm_nics(&self, cfg: &crate::kvm::VmConfig) -> Result<(), String> {
        self.check_nics(&vm_nics(cfg), &[])
    }

    /// Settings from a backup, which may replace those of the same guest.
    pub fn check_restored_vm(&self, cfg: &mut crate::kvm::VmConfig, before: Option<&crate::kvm::VmConfig>) -> Result<(), String> {
        cfg.iso = cfg.iso.take().filter(|i| self.iso(Some(i)).is_ok());
        self.check_nics(&vm_nics(cfg), &before.map(vm_nics).unwrap_or_default())
    }

    /// Interfaces that a guest did not have before.
    fn check_nics(&self, nics: &[Nic], before: &[Nic]) -> Result<(), String> {
        if !self.is_limited() {
            return Ok(());
        }
        nics.iter().filter(|n| !before.contains(n)).try_for_each(|(bridge, vlan)| self.nic(bridge, *vlan))
    }

    pub fn check_vm_change(&self, cfg: &crate::kvm::VmConfig, req: &crate::kvm::UpdateVmRequest) -> Result<(), String> {
        if !self.is_limited() {
            return Ok(());
        }
        let mut next = cfg.clone();
        if let Some(mode) = req.net_mode.as_deref() {
            next.net_mode = crate::network::normalize_net_mode(Some(mode))?;
        }
        if let Some(bridge) = req.bridge.as_deref().map(str::trim).filter(|b| !b.is_empty()) {
            next.bridge = bridge.to_string();
        }
        if req.vlan.is_some() {
            next.vlan = req.vlan.filter(|v| *v > 0);
        }
        if let Some(nics) = &req.extra_nics {
            next.extra_nics = nics.clone();
        }
        self.check_nics(&vm_nics(&next), &vm_nics(cfg))?;
        if req.iso.is_some() && req.iso != cfg.iso {
            self.iso(req.iso.as_deref())?;
        }
        Ok(())
    }

    pub fn check_ct_change(&self, name: &str, req: &crate::lxc::UpdateContainerRequest) -> Result<(), String> {
        if !self.is_limited() {
            return Ok(());
        }
        let before = ct_nics(name);
        let first = before.first().cloned().unwrap_or_default();
        let mode = req.net_mode.as_deref().map(|m| crate::network::normalize_net_mode(Some(m))).transpose()?;
        let bridge = req.bridge.as_deref().map(str::trim).filter(|b| !b.is_empty());
        let mut next: Vec<Nic> = Vec::new();
        match mode.as_deref() {
            Some("none") => {}
            Some("nat") => next.push((crate::network::nat_bridge(), first.1)),
            // `update_container` takes vmbr0 when the mode is given alone.
            Some(_) => next.push((bridge.unwrap_or("vmbr0").to_string(), first.1)),
            None => next.extend(bridge.map(|b| (b.to_string(), first.1))),
        }
        if let (Some(vlan), true) = (req.vlan, mode.as_deref() != Some("none")) {
            let bridge = next.pop().map_or(first.0, |n| n.0);
            next.push((bridge, Some(vlan).filter(|v| *v > 0)));
        }
        next.extend(req.add_nic.as_ref().map(|n| (n.bridge.trim().to_string(), n.vlan.filter(|v| *v > 0))));
        next.extend(req.extra_nic.as_ref().map(|b| (b.trim().to_string(), None)));
        self.check_nics(&next, &before)?;
        if let Some(volume) = &req.add_volume_mp {
            self.storage(Some(&volume.storage))?;
        }
        if req.features_mknod == Some(true) || req.features_mount.as_deref().is_some_and(|m| !m.trim().is_empty()) {
            return Err("Permission denied: only an Administrator or PVEAdmin can let a container mount file systems or make devices".into());
        }
        Ok(())
    }

    /// All interfaces in the settings of a container that is about to be made.
    pub fn check_ct_config(&self, config: &str) -> Result<(), String> {
        self.check_nics(&nics_in_ct_config(config), &[])
    }

    /// The same for one that replaces another.
    pub fn check_restored_ct(&self, config: &str, before: &str) -> Result<(), String> {
        self.check_nics(&nics_in_ct_config(config), &nics_in_ct_config(before))
    }
}

/// A new guest in its pool.
#[must_use]
pub struct Joined {
    guest: Option<GuestRef>,
    room: Option<Room>,
}

impl Joined {
    /// After its settings were saved: they are counted from now on.
    pub fn keep(mut self) {
        self.guest = None;
        self.room = None;
    }
}

impl Drop for Joined {
    fn drop(&mut self) {
        let Some(guest) = self.guest.take() else { return };
        let left = change_resource_pools(|list| {
            for pool in list.iter_mut() {
                match &guest {
                    GuestRef::Vm(id) => pool.vms.retain(|v| v != id),
                    GuestRef::Ct(name, _) => pool.cts.retain(|c| c != name),
                }
            }
            Ok(())
        });
        if let Err(e) = left {
            eprintln!("A guest that was not made is still in its resource pool: {e}");
        }
    }
}

/// A pool with what its guests have, and what is left of its limits.
pub fn with_usage(pool: &ResourcePool) -> serde_json::Value {
    let used = crate::quota::usage(pool);
    let mut value = serde_json::json!(pool);
    // Always there, also when they are empty.
    value["storage"] = serde_json::json!(pool.storage);
    value["networks"] = serde_json::json!(pool.networks);
    value["limits"] = serde_json::json!(pool.limits);
    value["usage"] = serde_json::json!(used);
    value["remaining"] = serde_json::json!(pool.limits.minus(used));
    value
}

/// The same with the free space of the storages that the pool gives.
pub fn details(id: &str) -> Result<serde_json::Value, String> {
    let pool = list_resource_pools().into_iter().find(|p| p.id == id).ok_or_else(|| format!("There is no resource pool '{id}'"))?;
    let mut value = with_usage(&pool);
    let storages = crate::storage_pools::list_pools();
    value["storage_space"] = storages
        .iter()
        .filter(|s| pool.storage.contains(&s.id))
        .map(|s| serde_json::json!({ "id": s.id, "total_bytes": s.total_bytes, "free_bytes": s.total_bytes.saturating_sub(s.used_bytes), "available": s.enabled && s.problem.is_empty() }))
        .collect();
    Ok(value)
}

/// Beside a backup: the pools its guest was in. IDs and names are used again,
/// so they do not say whose backup it is.
pub(crate) const OWNER_MARK: &str = ".owner";

#[derive(Debug, Default, Serialize, Deserialize)]
struct BackupOwner {
    guest: String,
    /// Marks of the pools.
    pools: Vec<String>,
}

fn owner_file(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{name}{OWNER_MARK}"))
}

pub(crate) fn note_backup_owner(dir: &Path, name: &str, guest: &GuestRef) -> Result<(), String> {
    if !list_resource_pools().iter().any(|p| holds(p, guest)) {
        return Ok(());
    }
    let pools = change_resource_pools(|list| {
        let its = list.iter_mut().filter(|p| holds(p, guest));
        Ok(its
            .map(|p| {
                if p.mark.is_empty() {
                    p.mark = crate::auth::random_hex(8);
                }
                p.mark.clone()
            })
            .collect::<Vec<_>>())
    })?;
    let guest = match guest {
        GuestRef::Vm(id) => format!("vm:{id}"),
        GuestRef::Ct(name, _) => format!("ct:{name}"),
    };
    crate::state::save_json(owner_file(dir, name), &BackupOwner { guest, pools })
}

/// An encrypted copy belongs to the same pools.
pub(crate) fn copy_backup_owner(dir: &Path, from: &str, to: &str) -> Result<(), String> {
    let source = owner_file(dir, from);
    if !source.exists() {
        return Ok(());
    }
    std::fs::copy(source, owner_file(dir, to)).map(|_| ()).map_err(|e| format!("Cannot note whose backup {to} is: {e}"))
}

fn backup_owner(dir: &Path, name: &str) -> BackupOwner {
    std::fs::read_to_string(owner_file(dir, name)).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

/// For limited accounts: `VM.Audit` to see that a backup is there, `VM.Backup`
/// for what is in it and to change it.
pub fn may_use_backup(info: &SessionInfo, storage: Option<&str>, name: &str, privilege: &str) -> bool {
    let Ok(name) = crate::storage::sanitize_filename(name) else { return false };
    let owner = backup_owner(&crate::backup::backups_dir_for(storage), &name);
    Account::now(info).may_use_backup(storage.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("local"), &owner, privilege)
}

/// Whether an account may connect guests to this bridge.
pub fn may_use_network(info: &SessionInfo, bridge: &str) -> bool {
    let account = Account::now(info);
    let given = |p: &ResourcePool| p.networks.iter().any(|n| n == bridge) && account.has(&path(p), "SDN.Use");
    !info.is_limited() || account.rules.pools.iter().any(given) || account.has(&format!("/network/{bridge}"), "SDN.Use")
}

/// Whether a limited account may add, run and remove this backup schedule.
/// Those for all guests are not for one pool.
pub fn may_change_schedule(info: &SessionInfo, selection: &str, target: &str, vmid: Option<u32>, ct: Option<&str>, pool: Option<&str>) -> Result<Place, String> {
    let (object, place) = match (selection, target) {
        ("pool", _) => {
            let id = pool.unwrap_or("");
            (format!("/pool/{id}"), Place::of_pool(info, id))
        }
        ("include", "ct") => {
            let name = ct.unwrap_or("");
            (format!("/cts/{name}"), Place::of(info, &GuestRef::Ct(name.to_string(), None)))
        }
        ("include", "vm") => {
            let id = vmid.unwrap_or(0);
            (format!("/vms/{id}"), Place::of(info, &GuestRef::Vm(id)))
        }
        _ => return Err("Permission denied: only an Administrator or PVEAdmin can back up all guests with one schedule".into()),
    };
    if has_privilege(info, &object, "VM.Backup") { Ok(place) } else { Err(format!("Permission denied: missing VM.Backup on {object}")) }
}

/// Bridge and VLAN of an interface.
type Nic = (String, Option<u16>);

fn vm_nics(cfg: &crate::kvm::VmConfig) -> Vec<Nic> {
    let mut out = Vec::new();
    match cfg.net_mode.as_str() {
        "none" => {}
        "nat" => out.push((crate::network::nat_bridge(), cfg.vlan)),
        _ => out.push((cfg.bridge.clone(), cfg.vlan)),
    }
    // One that cannot be read is not given to the VM either.
    out.extend(cfg.extra_nics.iter().filter_map(|n| crate::kvm::parse_nic_spec(n, &cfg.nic_model)).map(|n| (n.bridge, n.vlan)));
    out
}

fn ct_nics(name: &str) -> Vec<Nic> {
    nics_in_ct_config(&std::fs::read_to_string(format!("/var/lib/lxc/{name}/config")).unwrap_or_default())
}

fn nics_in_ct_config(config: &str) -> Vec<Nic> {
    let mut out: std::collections::BTreeMap<u32, Nic> = Default::default();
    for line in config.lines().map(str::trim) {
        let link = line.strip_prefix("lxc.net.").and_then(|r| r.split_once(".link")).and_then(|(n, r)| Some((n.parse().ok()?, r.trim().strip_prefix('=')?.trim())));
        if let Some((n, bridge)) = link {
            out.entry(n).or_default().0 = bridge.to_string();
        } else if let Some(vlan) = line.strip_prefix("# timely-vlan:") {
            out.entry(0).or_default().1 = vlan.trim().parse().ok();
        } else if let Some((n, vlan)) = line.strip_prefix("# timely-net").and_then(|r| r.split_once("-vlan:")) {
            if let Ok(n) = n.parse() {
                out.entry(n).or_default().1 = vlan.trim().parse().ok();
            }
        }
    }
    out.into_values().filter(|(bridge, _)| !bridge.is_empty()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AclEntry;

    const GUESTS_OF_A: [GuestRef; 1] = [GuestRef::Vm(100)];

    fn pools() -> Vec<ResourcePool> {
        let pool = |id: &str, vms: Vec<u32>, ct: &str| ResourcePool {
            id: id.into(),
            vms,
            cts: vec![ct.into()],
            storage: vec![format!("disks-{id}"), "backups".into()],
            networks: vec![format!("net{id}")],
            mark: format!("mark-{id}"),
            ..Default::default()
        };
        vec![pool("a", vec![100], "web-a"), pool("b", vec![200], "web-b")]
    }

    /// A token with permissions of its own, of an Administrator.
    fn account(acls: &[(&str, &str)]) -> Account {
        let acls = acls
            .iter()
            .enumerate()
            .map(|(i, (path, role))| serde_json::from_value::<AclEntry>(serde_json::json!({ "id": i, "user": "admin!app", "path": path, "role": role, "propagate": true })).unwrap())
            .collect();
        let owner = SessionInfo { username: "admin".into(), role: "Administrator".into(), ..Default::default() };
        let info = SessionInfo { token_id: Some("admin!app".into()), own_permissions: true, owner: Some(Box::new(owner.clone())), ..owner };
        Account { info, rules: Rules { acls, pools: pools(), ..Default::default() } }
    }

    fn one_pool() -> Account {
        account(&[("/pool/a", "PVEPoolAdmin")])
    }

    fn new_in(account: Account, pool: Option<&str>) -> Result<Place, String> {
        Place::for_new_by(account, pool)
    }

    fn vm(json: serde_json::Value) -> crate::kvm::CreateVmRequest {
        let mut all = serde_json::json!({ "name": "x", "cores": 1, "memory_mb": 512, "disk_gb": 1 });
        all.as_object_mut().unwrap().extend(json.as_object().unwrap().clone());
        serde_json::from_value(all).unwrap()
    }

    fn ct(json: serde_json::Value) -> crate::lxc::CreateContainerRequest {
        let mut all = serde_json::json!({ "name": "x", "dist": "debian", "release": "trixie" });
        all.as_object_mut().unwrap().extend(json.as_object().unwrap().clone());
        serde_json::from_value(all).unwrap()
    }

    #[test]
    fn a_new_guest_goes_only_where_it_is_allowed() {
        assert_eq!(new_in(one_pool(), Some("a")).unwrap().pools[0].id, "a");
        assert_eq!(new_in(one_pool(), None).unwrap().pools[0].id, "a");
        for other in ["b", "zz"] {
            assert_eq!(new_in(one_pool(), Some(other)).unwrap_err(), format!("Permission denied: missing VM.Allocate on /pool/{other}"));
        }
        assert!(new_in(account(&[]), None).is_err());
        // These see a guest or use it, and make none.
        for role in ["PVEAuditor", "PVEVMUser"] {
            assert!(new_in(account(&[("/pool/a", role)]), Some("a")).is_err(), "{role}");
        }
        let both = || account(&[("/pool/a", "PVEPoolAdmin"), ("/pool/b", "PVEPoolAdmin")]);
        assert!(new_in(both(), None).unwrap_err().contains("a, b"));
        assert_eq!(new_in(both(), Some("b")).unwrap().pools[0].id, "b");
    }

    #[test]
    fn older_roles_choose_freely() {
        let info = SessionInfo { username: "ops".into(), role: "PVEAdmin".into(), ..Default::default() };
        let ops = || Account { info: info.clone(), rules: Rules { pools: pools(), ..Default::default() } };
        let place = new_in(ops(), None).unwrap();
        assert!(place.pools.is_empty() && !place.is_limited());
        let mut req = vm(serde_json::json!({ "storage": "zz", "bridge": "vmbr0", "vlan": 5 }));
        place.check_new_vm(&mut req).unwrap();
        assert_eq!((req.storage.as_deref(), req.bridge.as_deref(), req.vlan), (Some("zz"), Some("vmbr0"), Some(5)));
        let mut req = ct(serde_json::json!({}));
        place.check_new_ct(&mut req).unwrap();
        assert_eq!((req.storage, req.bridge, req.unprivileged), (None, None, None));
        assert_eq!(new_in(ops(), Some("b")).unwrap().pools[0].id, "b");
        assert_eq!(new_in(ops(), Some("zz")).unwrap_err(), "There is no resource pool 'zz'");
        assert!(!Place::of_pools(ops(), |_| true).is_limited());
    }

    #[test]
    fn storage_and_network_are_those_of_the_pool() {
        let place = new_in(one_pool(), Some("a")).unwrap();
        let mut req = vm(serde_json::json!({}));
        place.check_new_vm(&mut req).unwrap();
        assert_eq!((req.storage.as_deref(), req.bridge.as_deref()), (Some("disks-a"), Some("neta")));
        place.check_new_vm(&mut vm(serde_json::json!({ "storage": "backups", "bridge": "neta" }))).unwrap();
        for wrong in [
            serde_json::json!({ "storage": "disks-b" }),
            serde_json::json!({ "storage": "local" }),
            serde_json::json!({ "bridge": "netb" }),
            serde_json::json!({ "bridge": "vmbr0" }),
            serde_json::json!({ "net_mode": "nat" }),
            serde_json::json!({ "net_mode": "nat", "bridge": "neta" }),
            serde_json::json!({ "vlan": 5 }),
        ] {
            assert!(place.check_new_vm(&mut vm(wrong.clone())).is_err(), "{wrong}");
            assert!(place.check_new_ct(&mut ct(wrong.clone())).is_err(), "{wrong}");
        }
        let mut req = ct(serde_json::json!({ "net_mode": "none", "bridge": "vmbr0" }));
        place.check_new_ct(&mut req).unwrap();
        assert_eq!((req.bridge, req.unprivileged), (None, Some(true)));
        assert!(place.check_new_ct(&mut ct(serde_json::json!({ "unprivileged": false }))).is_err());
        assert!(place.check_new_ct(&mut ct(serde_json::json!({ "local_template": "x.tar.zst", "tpl_storage": "disks-b" }))).is_err());
        place.check_new_ct(&mut ct(serde_json::json!({ "local_template": "x.tar.zst", "tpl_storage": "backups" }))).unwrap();
    }

    #[test]
    fn a_permission_on_a_storage_or_network_adds_it() {
        let more = account(&[("/pool/a", "PVEPoolAdmin"), ("/storage/fast", "PVEPoolAdmin"), ("/network/vmbr5", "PVEPoolAdmin"), ("/storage/seen", "PVEAuditor")]);
        let place = new_in(more, None).unwrap();
        place.check_new_vm(&mut vm(serde_json::json!({ "storage": "fast", "bridge": "vmbr5" }))).unwrap();
        assert!(place.check_new_vm(&mut vm(serde_json::json!({ "storage": "seen" }))).is_err());
        assert!(place.template(Some("seen")).is_ok() && place.template(Some("disks-b")).is_err());
    }

    #[test]
    fn a_guest_is_changed_within_its_pool() {
        let place = Place::of_pools(one_pool(), |p| holds(p, &GUESTS_OF_A[0]));
        let mut cfg: crate::kvm::VmConfig = serde_json::from_value(serde_json::json!({ "id": 100, "name": "x", "cores": 1, "memory_mb": 512, "disk_gb": 1, "bridge": "vmbr0", "vlan": 7, "vnc_port": 5900, "bios": "seabios", "machine": "q35", "onboot": false })).unwrap();
        let change = |cfg: &crate::kvm::VmConfig, json: serde_json::Value| place.check_vm_change(cfg, &serde_json::from_value(json).unwrap());
        // What an Administrator gave it stays usable.
        change(&cfg, serde_json::json!({ "cores": 2, "bridge": "vmbr0", "vlan": 7 })).unwrap();
        change(&cfg, serde_json::json!({ "bridge": "neta", "vlan": 0 })).unwrap();
        for wrong in [
            serde_json::json!({ "bridge": "netb", "vlan": 0 }),
            serde_json::json!({ "vlan": 8 }),
            serde_json::json!({ "vlan": 0 }),
            serde_json::json!({ "net_mode": "nat" }),
            serde_json::json!({ "extra_nics": ["netb"] }),
            serde_json::json!({ "extra_nics": ["bridge=vmbr0;model=virtio"] }),
            serde_json::json!({ "extra_nics": ["bridge=neta;tag=4"] }),
        ] {
            assert!(change(&cfg, wrong.clone()).is_err(), "{wrong}");
        }
        change(&cfg, serde_json::json!({ "extra_nics": ["neta", "bridge=neta;model=e1000"] })).unwrap();
        cfg.extra_nics = vec!["netb".into()];
        change(&cfg, serde_json::json!({ "extra_nics": ["netb", "neta"] })).unwrap();
        assert!(place.check_vm_nics(&cfg).is_err());
        assert!(place.check_restored_vm(&mut cfg.clone(), None).is_err() && place.check_restored_vm(&mut cfg.clone(), Some(&cfg)).is_ok());
    }

    #[test]
    fn interfaces_of_a_container() {
        let config = "lxc.net.0.type = veth\nlxc.net.0.link = neta\nlxc.net.1.link=netb\n# timely-net1-vlan: 30\nlxc.net.2.type = empty\n# timely-vlan: 4\n";
        assert_eq!(nics_in_ct_config(config), [("neta".to_string(), Some(4)), ("netb".to_string(), Some(30))]);
        let place = new_in(one_pool(), None).unwrap();
        assert!(place.check_ct_config(config).is_err());
        assert!(place.check_restored_ct(config, config).is_ok());
        assert!(place.check_ct_config("lxc.net.0.link = neta\n").is_ok() && place.check_ct_config("lxc.net.0.type = empty\n").is_ok());
        let change = |json: serde_json::Value| place.check_ct_change("zz-no-such-ct", &serde_json::from_value(json).unwrap());
        change(serde_json::json!({ "cores": 2, "bridge": "neta" })).unwrap();
        change(serde_json::json!({ "net_mode": "none" })).unwrap();
        change(serde_json::json!({ "add_nic": { "bridge": "neta" }, "add_volume_mp": { "storage": "disks-a", "size_gb": 1, "mp_path": "/srv" } })).unwrap();
        for wrong in [
            serde_json::json!({ "net_mode": "bridge" }),
            serde_json::json!({ "net_mode": "nat" }),
            serde_json::json!({ "bridge": "neta", "vlan": 3 }),
            serde_json::json!({ "add_nic": { "bridge": "netb" } }),
            serde_json::json!({ "extra_nic": "vmbr0" }),
            serde_json::json!({ "add_volume_mp": { "storage": "disks-b", "size_gb": 1, "mp_path": "/srv" } }),
            serde_json::json!({ "features_mknod": true }),
            serde_json::json!({ "features_mount": "nfs" }),
        ] {
            assert!(change(wrong.clone()).is_err(), "{wrong}");
        }
    }

    #[test]
    fn a_backup_belongs_to_the_pool_that_made_it() {
        let of = |mark: &str| BackupOwner { guest: "vm:100".into(), pools: vec![mark.into()] };
        let app = one_pool();
        for privilege in ["VM.Audit", "VM.Backup"] {
            assert!(app.may_use_backup("backups", &of("mark-a"), privilege));
            assert!(!app.may_use_backup("backups", &of("mark-b"), privilege));
            // An earlier pool with this name, and one that nobody noted.
            assert!(!app.may_use_backup("backups", &of("mark-a-before"), privilege));
            assert!(!app.may_use_backup("backups", &BackupOwner::default(), privilege));
            // The pool may not use this storage.
            assert!(!app.may_use_backup("local", &of("mark-a"), privilege));
        }
        let reads = account(&[("/pool/a", "PVEAuditor")]);
        assert!(reads.may_use_backup("backups", &of("mark-a"), "VM.Audit") && !reads.may_use_backup("backups", &of("mark-a"), "VM.Backup"));
        // Space on a storage is not what others have put there.
        let space = account(&[("/storage/backups", "PVEPoolAdmin")]);
        assert!(!space.may_use_backup("backups", &of("mark-b"), "VM.Audit"));
        let all = account(&[("/", "PVEAdmin")]);
        assert!(all.may_use_backup("backups", &BackupOwner::default(), "VM.Backup"));
        let sees = account(&[("/", "PVEAuditor")]);
        assert!(sees.may_use_backup("backups", &of("mark-b"), "VM.Audit") && !sees.may_use_backup("backups", &of("mark-b"), "VM.Backup"));
        let mut unmarked = one_pool();
        unmarked.rules.pools[0].mark.clear();
        assert!(!unmarked.may_use_backup("backups", &of(""), "VM.Backup"));
    }

    #[test]
    fn a_backup_replaces_only_guests_of_the_pool() {
        let place = new_in(one_pool(), None).unwrap();
        assert!(place.may_replace(&GuestRef::Vm(100)).is_ok() && place.may_replace(&GuestRef::Ct("web-a".into(), None)).is_ok());
        assert!(place.may_replace(&GuestRef::Vm(200)).is_err() && place.may_replace(&GuestRef::Ct("web-b".into(), None)).is_err());
        assert!(place.may_replace(&GuestRef::Vm(300)).is_err());
        assert!(Place::default().may_replace(&GuestRef::Vm(300)).is_ok());
    }

    #[test]
    fn a_copy_stays_on_its_storage_when_that_is_allowed() {
        let place = new_in(one_pool(), None).unwrap();
        let copy = |wanted: Option<&str>, now: &[&str]| place.storage_for_copy(wanted, &now.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(copy(None, &["disks-a", "backups"]), Ok(None));
        assert_eq!(copy(None, &["disks-a", "disks-b"]), Ok(Some("disks-a".into())));
        assert_eq!(copy(Some("backups"), &["disks-b"]), Ok(Some("backups".into())));
        assert!(copy(Some("disks-b"), &["disks-b"]).is_err());
        assert_eq!(Place::default().storage_for_copy(None, &["disks-b".into()]), Ok(None));
    }

    #[test]
    fn who_made_a_backup_is_read_from_its_file() {
        let dir = std::env::temp_dir().join(format!("timely-owner-{}", crate::auth::random_hex(6)));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(backup_owner(&dir, "x.tar.zst").pools.is_empty());
        crate::state::save_json(owner_file(&dir, "x.tar.zst"), &BackupOwner { guest: "ct:web".into(), pools: vec!["m".into()] }).unwrap();
        std::fs::write(dir.join("x.tar.zst"), "x").unwrap();
        assert_eq!(backup_owner(&dir, "x.tar.zst").pools, ["m"]);
        let list = crate::backup::list_backups_in_dir(&dir).unwrap();
        assert_eq!(list.iter().map(|b| b.name.as_str()).collect::<Vec<_>>(), ["x.tar.zst"]);
        copy_backup_owner(&dir, "x.tar.zst", "x.tar.zst.enc").unwrap();
        copy_backup_owner(&dir, "y.tar.zst", "y.tar.zst.enc").unwrap();
        assert_eq!(backup_owner(&dir, "x.tar.zst.enc").pools, ["m"]);
        std::fs::write(dir.join("x.tar.zst.enc"), "x").unwrap();
        crate::backup::delete_backup_in_dir(&dir, "x.tar.zst.enc").unwrap();
        crate::backup::delete_backup_in_dir(&dir, "x.tar.zst").unwrap();
        assert!(std::fs::read_dir(&dir).unwrap().next().is_none());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn pools_from_before_are_read() {
        let old: Vec<ResourcePool> = serde_json::from_str(r#"[{"id":"prod","comment":"x","vms":[100],"cts":["web"]},{"id":"bare"}]"#).unwrap();
        assert!(old[0].vms == [100] && old[0].storage.is_empty() && old[1].mark.is_empty());
        assert_eq!(serde_json::to_string(&old[0]).unwrap(), r#"{"id":"prod","comment":"x","vms":[100],"cts":["web"]}"#);
    }
}
