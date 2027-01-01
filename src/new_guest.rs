//! What a new guest needs before anything is written: an ID nobody else gets,
//! nothing left over from an earlier guest of that name, and addresses that
//! are not in use.

use crate::busy::{self, GuestLock};
use crate::forget::GuestRef;
use crate::kvm::GuestKind;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::Mutex;

/// Keeps the ID and the guest until the guest is complete.
#[derive(Debug)]
pub struct NewGuest {
    pub id: u32,
    _id: GuestLock,
    _guest: GuestLock,
}

fn take_id(id: u32) -> Result<GuestLock, String> {
    let lock = busy::claim_id(id).ok_or_else(|| format!("Guest ID {id} is being used for another new guest"))?;
    // Another guest may have been completed just before.
    match crate::kvm::vm_id_taken(id) {
        Some(why) => Err(why),
        None => Ok(lock),
    }
}

/// The wanted ID, or the next one that is free for a guest of this kind.
fn claim_id(kind: GuestKind, wanted: Option<u32>) -> Result<(u32, GuestLock), String> {
    if let Some(id) = wanted {
        return take_id(id).map(|lock| (id, lock));
    }
    let mut tried = HashSet::new();
    for _ in 0..1000 {
        let id = crate::kvm::next_id(kind, &crate::kvm::list_vms().unwrap_or_default(), &tried);
        if let Ok(lock) = take_id(id) {
            return Ok((id, lock));
        }
        tried.insert(id);
    }
    Err("No free guest ID was found".into())
}

pub fn claim_vm(wanted: Option<u32>) -> Result<NewGuest, String> {
    let (id, lock) = claim_id(GuestKind::Vm, wanted)?;
    let guest = GuestRef::Vm(id);
    let new = NewGuest { id, _id: lock, _guest: busy::begin(&guest, "its creation")? };
    drop_leftovers(&guest);
    Ok(new)
}

pub fn claim_ct(name: &str, wanted: Option<u32>) -> Result<NewGuest, String> {
    let guest = busy::begin(&GuestRef::Ct(name.to_string(), None), "its creation")?;
    if Path::new("/var/lib/lxc").join(name).exists() {
        return Err(format!("Container '{name}' already exists"));
    }
    if let Some(node) = crate::cluster::ct_name_elsewhere(name) {
        return Err(format!("Container '{name}' already exists on node {node}. Permissions and pools know it by its name, so choose another one"));
    }
    let (id, lock) = claim_id(GuestKind::Ct, wanted)?;
    let new = NewGuest { id, _id: lock, _guest: guest };
    drop_leftovers(&GuestRef::Ct(name.to_string(), Some(id)));
    Ok(new)
}

/// Removing a guest did not always remove what names it. An earlier user could
/// open the new guest, or HA would start it.
fn drop_leftovers(guest: &GuestRef) {
    let left = crate::forget::leftovers(guest);
    if !left.is_empty() {
        crate::forget::guest(guest);
        note(guest, format!("Settings of an earlier guest with this ID or name were removed: {}", left.join(", ")));
    }
}

static NOTES: Mutex<BTreeMap<String, Vec<String>>> = Mutex::new(BTreeMap::new());

fn key(guest: &GuestRef) -> String {
    match guest {
        GuestRef::Vm(id) => format!("vm {id}"),
        GuestRef::Ct(name, _) => format!("ct {name}"),
    }
}

/// Something about the new guest that its task should say.
pub fn note(guest: &GuestRef, text: String) {
    NOTES.lock().unwrap_or_else(|e| e.into_inner()).entry(key(guest)).or_default().push(text);
}

/// The notes on a guest, once: ` (…; …)` or nothing.
pub fn take_notes(guest: &GuestRef) -> String {
    let list = NOTES.lock().unwrap_or_else(|e| e.into_inner()).remove(&key(guest)).unwrap_or_default();
    if list.is_empty() { String::new() } else { format!(". {}", list.join(". ")) }
}

/// MAC addresses of all guests on this host.
fn macs_in_use(except: Option<&GuestRef>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for vm in crate::kvm::list_vms().unwrap_or_default() {
        if except == Some(&GuestRef::Vm(vm.config.id)) {
            continue;
        }
        for mac in crate::kvm::macs_of(&vm.config) {
            out.insert(mac.to_uppercase(), format!("VM {}", vm.config.id));
        }
    }
    for entry in fs::read_dir("/var/lib/lxc").into_iter().flatten().flatten() {
        let Ok(name) = entry.file_name().into_string() else { continue };
        if name.starts_with('.') || matches!(except, Some(GuestRef::Ct(n, _)) if *n == name) {
            continue;
        }
        for mac in macs_in_ct_config(&fs::read_to_string(entry.path().join("config")).unwrap_or_default()) {
            out.insert(mac, format!("CT {name}"));
        }
    }
    out
}

fn macs_in_ct_config(config: &str) -> Vec<String> {
    config
        .lines()
        .filter_map(|l| {
            let (key, value) = l.trim().split_once('=')?;
            let key = key.trim();
            (key.starts_with("lxc.net.") && key.ends_with(".hwaddr")).then(|| value.trim().to_uppercase())
        })
        .collect()
}

/// Two guests with one MAC address take each other off the network.
pub fn require_free_mac(mac: &str, guest: Option<&GuestRef>) -> Result<(), String> {
    match macs_in_use(guest).get(&mac.trim().to_uppercase()) {
        Some(owner) => Err(format!("MAC address {mac} is already used by {owner}")),
        None => Ok(()),
    }
}

/// The usual address for this interface, or another one if that is taken: the
/// second interface of a guest has the address of the first one of the next ID.
pub fn free_mac(id: u32, nic: u8, guest: Option<&GuestRef>) -> String {
    let used = macs_in_use(guest);
    let usual = crate::kvm::default_mac_for_id(id, nic);
    if !used.contains_key(&usual.to_uppercase()) {
        return usual;
    }
    let prefix = usual.get(..8).unwrap_or("52:54:00").to_string();
    loop {
        let r = crate::auth::random_hex(3).to_uppercase();
        let mac = format!("{prefix}:{}:{}:{}", &r[0..2], &r[2..4], &r[4..6]);
        if !used.contains_key(&mac) {
            return mac;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_id_goes_to_one_guest() {
        let first = claim_vm(Some(4_000_000_011)).unwrap();
        assert!(claim_vm(Some(4_000_000_011)).unwrap_err().contains("4000000011"));
        let (a, b) = (claim_vm(None).unwrap(), claim_ct("zz-claim-test", None).unwrap());
        assert_ne!(a.id, b.id);
        drop(first);
        assert!(claim_vm(Some(4_000_000_011)).is_ok());
    }

    #[test]
    fn notes_are_told_once() {
        let guest = GuestRef::Ct("zz-note-test".into(), None);
        assert_eq!(take_notes(&guest), "");
        note(&guest, "a".into());
        note(&guest, "b".into());
        assert_eq!(take_notes(&guest), ". a. b");
        assert_eq!(take_notes(&guest), "");
    }

    #[test]
    fn addresses_in_a_container_config() {
        let config = "lxc.net.0.type = veth\nlxc.net.0.hwaddr = 52:54:00:aa:00:01\nlxc.net.12.hwaddr=52:54:00:AA:00:02\n# lxc.net.1.hwaddr = x\nlxc.uts.name = hwaddr";
        assert_eq!(macs_in_ct_config(config), ["52:54:00:AA:00:01", "52:54:00:AA:00:02"]);
    }
}
