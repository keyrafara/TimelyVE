//! Refuse a setting that names something which does not exist, when it is
//! made. Otherwise the guest fails at its next start, or the setting never has
//! an effect. Only new values are checked: a guest that has such a setting
//! already can still be edited.

use std::path::Path;

pub fn bridge(name: &str) -> Result<(), String> {
    let name = name.trim();
    if crate::network::is_nat_bridge(name)
        || Path::new("/sys/class/net").join(name).join("bridge").exists()
        || crate::sdn::list_vnets().iter().any(|v| v.name == name)
        // Open vSwitch bridges have no such directory.
        || Path::new("/sys/class/net").join(name).exists() && crate::network::list_interfaces().iter().any(|i| i.name == name && i.kind.contains("ridge"))
    {
        return Ok(());
    }
    Err(format!("There is no bridge '{name}' on this host"))
}

pub fn machine(name: &str) -> Result<(), String> {
    let known = crate::kvm::list_qemu_machine_types();
    if matches!(name, "q35" | "pc") || known.iter().any(|m| m == name) {
        return Ok(());
    }
    Err(format!("QEMU on this host has no machine type '{name}'"))
}

pub fn storage(id: &str) -> Result<(), String> {
    match crate::storage_pools::list_pools().iter().find(|p| p.id == id) {
        Some(p) if p.enabled => Ok(()),
        Some(_) => Err(format!("Storage '{id}' is disabled")),
        None => Err(format!("There is no storage '{id}'")),
    }
}

/// `datacenter`, `node`, `vm:100`, `ct:web`, `ct:101` or `vnet:net1`.
pub fn firewall_scope(scope: &str) -> Result<(), String> {
    let known = match scope.split_once(':') {
        None => matches!(scope, "datacenter" | "node"),
        Some(("vm", id)) => id.parse().is_ok_and(|id| crate::kvm::guest_id_in_use(id).is_some()),
        // The rules are for the whole cluster, and names of containers on
        // other nodes are not known here.
        Some(("ct", name)) => {
            Path::new("/var/lib/lxc").join(name).join("config").exists()
                || name.parse().is_ok_and(|id| crate::kvm::guest_id_in_use(id).is_some())
                || crate::kvm::sanitize_tag(name).is_ok() && crate::cluster::load_cluster().is_some()
        }
        Some(("vnet", name)) => crate::sdn::list_vnets().iter().any(|v| v.name == name),
        _ => false,
    };
    if known {
        return Ok(());
    }
    Err(format!("'{scope}' is not a scope of a firewall rule here. Use datacenter, node, vm:<ID>, ct:<name> or vnet:<name> of something that exists"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_does_not_exist_is_refused() {
        assert!(bridge(crate::network::NAT_BRIDGE).is_ok());
        assert!(bridge("zz-nobridge").is_err() && bridge("lo").is_err());
        assert!(machine("q35").is_ok() && machine("q36").is_err());
        assert!(storage("local").is_ok() && storage("zz-none").is_err());
        assert!(firewall_scope("datacenter").is_ok() && firewall_scope("node").is_ok());
        for bad in ["ct-102", "vm:", "vm:abc", "vm:4000000021", "vnet:zz-none", "", "host:1"] {
            assert!(firewall_scope(bad).is_err(), "{bad}");
        }
    }
}
