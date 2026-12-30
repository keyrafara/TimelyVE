//! How much CPU, RAM and disk the guests of a resource pool may have together.
//!
//! Counted from the settings of the guests on this host, running or not. A
//! template needs only its disks. Swap of a container counts as RAM. Backups
//! and snapshots are not counted.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

use serde::{Deserialize, Serialize};

use crate::auth::{list_resource_pools, ResourcePool};
use crate::forget::GuestRef;
use crate::kvm::VmConfig;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Amount {
    pub cores: u64,
    pub memory_mb: u64,
    pub disk_gb: u64,
}

impl Amount {
    fn each(self, other: Self, f: impl Fn(u64, u64) -> u64) -> Self {
        Self { cores: f(self.cores, other.cores), memory_mb: f(self.memory_mb, other.memory_mb), disk_gb: f(self.disk_gb, other.disk_gb) }
    }

    pub fn plus(self, other: Self) -> Self {
        self.each(other, u64::saturating_add)
    }

    pub fn disk(disk_gb: u64) -> Self {
        Self { disk_gb, ..Self::default() }
    }
}

/// What is left out has no limit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cores: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_gb: Option<u64>,
}

impl Limits {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    pub fn check(&self) -> Result<(), String> {
        if [self.cores, self.memory_mb, self.disk_gb].contains(&Some(0)) {
            return Err("A limit of a resource pool must be at least 1. Leave it out for no limit".into());
        }
        Ok(())
    }

    /// What is left when this is used. Without a limit there is no number.
    pub fn minus(&self, used: Amount) -> Self {
        let left = |limit: Option<u64>, used| limit.map(|l| l.saturating_sub(used));
        Self { cores: left(self.cores, used.cores), memory_mb: left(self.memory_mb, used.memory_mb), disk_gb: left(self.disk_gb, used.disk_gb) }
    }

    /// `others` is what the other guests have. Only what gets more is refused:
    /// a limit can be set below what is there already.
    fn allow(&self, pool: &str, others: Amount, before: Amount, next: Amount) -> Result<(), String> {
        let parts = [
            (self.cores, "CPU cores", others.cores, before.cores, next.cores),
            (self.memory_mb, "MiB of RAM and swap", others.memory_mb, before.memory_mb, next.memory_mb),
            (self.disk_gb, "GiB of disk", others.disk_gb, before.disk_gb, next.disk_gb),
        ];
        for (limit, what, others, before, next) in parts {
            let Some(limit) = limit else { continue };
            if next > before && others.saturating_add(next) > limit {
                return Err(format!(
                    "The limit of resource pool '{pool}' is {limit} {what}: {} are in use, and this needs {} more",
                    others.saturating_add(before),
                    next - before
                ));
            }
        }
        Ok(())
    }
}

/// What a VM with these settings needs, also when it is a template now.
pub fn of_vm(cfg: &VmConfig) -> Amount {
    Amount {
        cores: u64::from(cfg.sockets.max(1)) * u64::from(cfg.cores),
        memory_mb: cfg.memory_mb,
        disk_gb: cfg.extra_disks.iter().fold(cfg.disk_gb, |sum, gb| sum.saturating_add(*gb)),
    }
}

const SWAP_MAX: &str = "lxc.cgroup2.memory.swap.max";

/// The CPU, and the RAM with swap, that a container with these settings can use.
/// Without a limit of its own that is all of the host.
pub fn of_ct_config(config: &str) -> Amount {
    let last = |key: &str| {
        let values = config.lines().filter_map(|l| l.trim().split_once('=')).filter(|(k, _)| k.trim() == key);
        values.last().map(|(_, v)| v.trim().to_string())
    };
    let memory = last("lxc.cgroup2.memory.max").and_then(|v| mib_in(&v)).unwrap_or_else(|| host_mib("MemTotal:"));
    let swap = last(SWAP_MAX).and_then(|v| mib_in(&v)).unwrap_or_else(|| host_mib("SwapTotal:"));
    Amount {
        cores: last("lxc.cgroup2.cpu.max").and_then(|v| cores_in(&v)).unwrap_or_else(host_cores),
        memory_mb: memory.saturating_add(swap),
        disk_gb: 0,
    }
}

/// Settings of a new container in a pool with a limit for RAM: no swap, unless
/// they say how much.
pub fn with_swap_limit(config: String) -> String {
    if config.lines().any(|l| l.trim().split('=').next().is_some_and(|k| k.trim() == SWAP_MAX)) {
        return config;
    }
    format!("{}\n{SWAP_MAX} = 0M\n", config.trim_end())
}

fn cores_in(cpu_max: &str) -> Option<u64> {
    let mut parts = cpu_max.split_whitespace();
    let quota: u64 = parts.next()?.parse().ok()?;
    let period: u64 = parts.next().map_or(Some(100_000), |p| p.parse().ok()).filter(|p| *p > 0)?;
    Some(quota.div_ceil(period).max(1))
}

fn mib_in(value: &str) -> Option<u64> {
    let digits = value.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    let number: u64 = digits.parse().ok()?;
    let shift = match value[digits.len()..].to_ascii_uppercase().as_str() {
        "" => 0,
        "K" => 10,
        "M" => 20,
        "G" => 30,
        "T" => 40,
        _ => return None,
    };
    Some(number.checked_mul(1 << shift)?.div_ceil(1 << 20))
}

fn host_cores() -> u64 {
    std::thread::available_parallelism().map_or(1, |n| n.get() as u64)
}

fn host_mib(what: &str) -> u64 {
    let info = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    info.lines().find_map(|l| l.strip_prefix(what)?.split_whitespace().next()?.parse::<u64>().ok()).unwrap_or(0) / 1024
}

fn ct_config(name: &str) -> String {
    std::fs::read_to_string(format!("/var/lib/lxc/{name}/config")).unwrap_or_default()
}

fn of_ct(name: &str) -> Amount {
    of_copy(name, false)
}

/// What a copy of this container needs. `limited` is for a pool with a limit
/// for RAM.
pub fn of_copy(name: &str, limited: bool) -> Amount {
    let config = ct_config(name);
    if config.is_empty() {
        return Amount::default();
    }
    let config = if limited { with_swap_limit(config) } else { config };
    of_ct_config(&config).plus(Amount::disk(crate::lxc::ct_disk_gb(name, &config)))
}

/// What a guest needs as it is now. Nothing if it is not there yet.
pub fn of_guest(guest: &GuestRef) -> Amount {
    match guest {
        GuestRef::Vm(id) => {
            let Ok(cfg) = crate::kvm::get_vm_config(*id) else { return Amount::default() };
            let mut amount = of_vm(&cfg);
            if cfg.is_template {
                return Amount::disk(amount.disk_gb);
            }
            // It runs with what it had until it is started again.
            if !cfg.pending.is_empty() && crate::kvm::read_running_pid(*id).is_some() {
                if let Some(running) = cfg.pending_orig.and_then(|v| serde_json::from_value::<VmConfig>(v).ok()) {
                    let disk_gb = amount.disk_gb;
                    amount = Amount { disk_gb, ..amount.each(of_vm(&running), u64::max) };
                }
            }
            amount
        }
        GuestRef::Ct(name, _) => {
            let amount = of_ct(name);
            if ct_config(name).lines().any(|l| l.trim() == "# timely-template") { Amount::disk(amount.disk_gb) } else { amount }
        }
    }
}

/// Room that is taken by changes that are not in the settings of the guest yet.
static TAKEN: Mutex<Vec<(u64, GuestRef, Amount)>> = Mutex::new(Vec::new());
static NEXT: AtomicU64 = AtomicU64::new(1);

fn taken() -> MutexGuard<'static, Vec<(u64, GuestRef, Amount)>> {
    TAKEN.lock().unwrap_or_else(|e| e.into_inner())
}

pub(crate) fn same(a: &GuestRef, b: &GuestRef) -> bool {
    match (a, b) {
        (GuestRef::Vm(a), GuestRef::Vm(b)) => a == b,
        (GuestRef::Ct(a, _), GuestRef::Ct(b, _)) => a == b,
        _ => false,
    }
}

/// Keeps the room for a change. To be held until the settings are saved.
#[derive(Debug)]
#[must_use]
pub struct Room(u64);

impl Drop for Room {
    fn drop(&mut self) {
        taken().retain(|(id, ..)| *id != self.0);
    }
}

fn used(pool: &ResourcePool, except: Option<&GuestRef>) -> Amount {
    let vms = pool.vms.iter().map(|id| GuestRef::Vm(*id));
    let guests = vms.chain(pool.cts.iter().map(|name| GuestRef::Ct(name.clone(), None)));
    guests.filter(|g| !except.is_some_and(|e| same(e, g))).fold(Amount::default(), |sum, guest| {
        let coming: Vec<Amount> = taken().iter().filter(|(_, g, _)| same(g, &guest)).map(|(.., a)| *a).collect();
        sum.plus(coming.into_iter().fold(of_guest(&guest), |a, b| a.each(b, u64::max)))
    })
}

/// What the guests of a pool have together.
pub fn usage(pool: &ResourcePool) -> Amount {
    used(pool, None)
}

/// Take room for a guest in these pools. With the lock on the settings held, so
/// that two requests cannot take the same.
pub(crate) fn take<'a>(guest: &GuestRef, next: Amount, pools: impl Iterator<Item = &'a ResourcePool>) -> Result<Room, String> {
    let before = of_guest(guest);
    for pool in pools.filter(|p| !p.limits.is_empty()) {
        pool.limits.allow(&pool.id, used(pool, Some(guest)), before, next)?;
    }
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    taken().push((id, guest.clone(), before.each(next, u64::max)));
    Ok(Room(id))
}

/// Before a guest that is there gets other settings.
pub fn change(guest: &GuestRef, next: Amount) -> Result<Room, String> {
    let _lock = crate::state::lock();
    let pools = list_resource_pools();
    take(guest, next, pools.iter().filter(|p| crate::pools::holds(p, guest)))
}

/// Before a disk of it gets larger, or it gets another.
pub fn more_disk(guest: &GuestRef, add_gb: u64) -> Result<Room, String> {
    let _lock = crate::state::lock();
    change(guest, of_guest(guest).plus(Amount::disk(add_gb)))
}

/// Whether a guest is in a pool with a limit for disks.
pub fn limits_disk(guest: &GuestRef) -> bool {
    list_resource_pools().iter().any(|p| p.limits.disk_gb.is_some() && crate::pools::holds(p, guest))
}

/// The same for RAM.
pub fn limits_memory(guest: &GuestRef) -> bool {
    list_resource_pools().iter().any(|p| p.limits.memory_mb.is_some() && crate::pools::holds(p, guest))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn amount(cores: u64, memory_mb: u64, disk_gb: u64) -> Amount {
        Amount { cores, memory_mb, disk_gb }
    }

    #[test]
    fn only_what_gets_more_than_the_limit_is_refused() {
        let limits = Limits { cores: Some(4), memory_mb: Some(4096), disk_gb: None };
        let none = Amount::default();
        assert!(limits.allow("p", amount(2, 1024, 900), none, amount(2, 3072, 5000)).is_ok());
        let err = limits.allow("p", amount(3, 0, 0), none, amount(2, 0, 0)).unwrap_err();
        assert_eq!(err, "The limit of resource pool 'p' is 4 CPU cores: 3 are in use, and this needs 2 more");
        assert!(limits.allow("p", amount(0, 4000, 0), none, amount(1, 97, 0)).unwrap_err().contains("MiB of RAM and swap"));
        // Above the limit since before it was set.
        assert!(limits.allow("p", amount(6, 0, 0), amount(4, 512, 0), amount(4, 1024, 0)).is_ok());
        assert!(limits.allow("p", amount(6, 0, 0), amount(4, 512, 0), amount(2, 512, 0)).is_ok());
        assert!(limits.allow("p", amount(6, 0, 0), amount(4, 512, 0), amount(5, 512, 0)).is_err());
        assert!(limits.allow("p", amount(1, 0, 0), none, amount(u64::MAX, 0, 0)).is_err());
    }

    #[test]
    fn what_is_left_never_gets_below_nothing() {
        let limits = Limits { cores: Some(4), memory_mb: None, disk_gb: Some(10) };
        assert_eq!(limits.minus(amount(1, 5, 20)), Limits { cores: Some(3), memory_mb: None, disk_gb: Some(0) });
        assert!(limits.check().is_ok() && Limits { cores: Some(0), ..limits }.check().is_err());
    }

    #[test]
    fn the_settings_of_a_container_say_what_it_can_use() {
        let of = |c: &str| of_ct_config(&with_swap_limit(c.into()));
        assert_eq!(of("lxc.cgroup2.memory.max = 512M\nlxc.cgroup2.cpu.max = 200000 100000\n"), amount(2, 512, 0));
        assert_eq!(of("lxc.cgroup2.memory.max = 2G\nlxc.cgroup2.cpu.max = 250000 100000\n"), amount(3, 2048, 0));
        assert_eq!(of("lxc.cgroup2.memory.max = 1048577\nlxc.cgroup2.cpu.max = 5000 100000\n"), amount(1, 2, 0));
        // The last line counts, as for LXC.
        assert_eq!(of("lxc.cgroup2.memory.max = 1M\nlxc.cgroup2.memory.max = 8M\nlxc.cgroup2.cpu.max = 100000\n"), amount(1, 8, 0));
        for unlimited in ["", "lxc.cgroup2.memory.max = max\nlxc.cgroup2.cpu.max = max 100000\n"] {
            assert_eq!(of(unlimited), amount(host_cores(), host_mib("MemTotal:"), 0));
        }
    }

    #[test]
    fn swap_of_a_container_counts_as_ram() {
        let set = "lxc.cgroup2.cpu.max = 100000\nlxc.cgroup2.memory.max = 512M\n";
        for (swap, mib) in [("0M", 512), ("256M", 768), ("1G", 1536)] {
            let config = format!("{set}lxc.cgroup2.memory.swap.max={swap}\n");
            assert_eq!(of_ct_config(&config), amount(1, mib, 0));
            assert_eq!(with_swap_limit(config.clone()), config);
        }
        // Left out, it can use all of the host, as one from before does.
        for free in [set.to_string(), format!("{set}lxc.cgroup2.memory.swap.max = max\n")] {
            assert_eq!(of_ct_config(&free), amount(1, 512 + host_mib("SwapTotal:"), 0));
        }
        assert_eq!(with_swap_limit(set.into()), format!("{set}lxc.cgroup2.memory.swap.max = 0M\n"));
    }

    #[test]
    fn room_is_taken_until_the_change_is_saved() {
        let pool = ResourcePool { id: "p".into(), vms: vec![4_000_000_101, 4_000_000_102], limits: Limits { cores: Some(4), ..Limits::default() }, ..Default::default() };
        let (a, b) = (GuestRef::Vm(4_000_000_101), GuestRef::Vm(4_000_000_102));
        let first = take(&a, amount(3, 0, 0), std::iter::once(&pool)).unwrap();
        assert_eq!(usage(&pool), amount(3, 0, 0));
        assert!(take(&b, amount(2, 0, 0), std::iter::once(&pool)).is_err());
        let second = take(&b, amount(1, 0, 0), std::iter::once(&pool)).unwrap();
        assert_eq!(usage(&pool), amount(4, 0, 0));
        drop(first);
        assert_eq!(usage(&pool), amount(1, 0, 0));
        assert!(take(&a, amount(3, 0, 0), std::iter::once(&pool)).is_ok());
        drop(second);
        assert_eq!(usage(&pool), Amount::default());
    }

    #[test]
    fn two_requests_at_once_cannot_take_the_same_room() {
        let ids: Vec<u32> = (4_000_000_200..4_000_000_216).collect();
        let pool = ResourcePool { id: "p".into(), vms: ids.clone(), limits: Limits { disk_gb: Some(50), ..Limits::default() }, ..Default::default() };
        let rooms: Vec<_> = std::thread::scope(|s| {
            let tries: Vec<_> = ids
                .iter()
                .map(|id| {
                    let pool = &pool;
                    s.spawn(move || {
                        let _lock = crate::state::lock();
                        take(&GuestRef::Vm(*id), Amount::disk(10), std::iter::once(pool))
                    })
                })
                .collect();
            tries.into_iter().map(|t| t.join().unwrap()).collect()
        });
        assert_eq!(rooms.iter().filter(|r| r.is_ok()).count(), 5);
        assert_eq!(usage(&pool).disk_gb, 50);
    }
}
