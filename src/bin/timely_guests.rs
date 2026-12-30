use std::env;
use std::time::Duration;

use timely_core::cluster::started_by_ha;
use timely_core::firewall::apply_nftables;
use timely_core::forget::GuestRef;
use timely_core::kvm::{list_vms, qmp_shutdown, start_vm};
use timely_core::lxc::{container_action, list_containers};
use timely_core::raid::apply_saved_spindown;
use timely_core::sdn::apply_sdn;
use timely_core::storage_pools::ensure_remote_pools_mounted;
use timely_core::system::apply_saved_ksm;

enum AutoGuest {
    Vm { id: u32, order: u32, delay: u32 },
    Ct { ctid: u32, name: String, order: u32 },
}

use timely_core::ha::GUESTS_STARTED as STARTED_MARKER;

#[tokio::main]
async fn main() {
    let mode = env::args().nth(1).unwrap_or_else(|| "start".into());
    match mode.as_str() {
        // Once per boot. An upgrade creates the marker before it starts this
        // service, so guests the user stopped stay stopped, and the service
        // is still active to shut guests down with the host.
        "start" if std::path::Path::new(STARTED_MARKER).exists() => {
            println!("timely-guests: guests were already started in this boot");
        }
        "start" => {
            let _ = std::fs::create_dir_all("/run/timely");
            let _ = std::fs::write(STARTED_MARKER, "");
            println!("timely-guests: mounting remote storage pools, spindown & KSM...");
            let _ = ensure_remote_pools_mounted();
            let _ = apply_saved_spindown();
            apply_saved_ksm();
            println!("timely-guests: restoring persistent SDN VNets and nftables firewall...");
            let _ = apply_sdn();
            let _ = apply_nftables();
            // One that was moving when the host stopped may be on the other node.
            let _ = tokio::time::timeout(Duration::from_secs(30), timely_core::moving::settle()).await;
            println!("timely-guests: starting onboot VMs and containers in startup_order...");
            let mut guests: Vec<AutoGuest> = Vec::new();
            if let Ok(vms) = list_vms() {
                for vm in vms.into_iter().filter(|v| v.config.onboot && v.status != "running" && !started_by_ha(&GuestRef::Vm(v.config.id))) {
                    let order = if vm.config.startup_order == 0 { u32::MAX } else { vm.config.startup_order };
                    guests.push(AutoGuest::Vm {
                        id: vm.config.id,
                        order,
                        delay: vm.config.startup_delay,
                    });
                }
            }
            if let Ok(cts) = list_containers() {
                for ct in cts.into_iter().filter(|c| c.autostart && c.state != "running" && !started_by_ha(&GuestRef::Ct(c.name.clone(), Some(c.ctid)))) {
                    let order = if ct.startup_order == 0 { u32::MAX } else { ct.startup_order };
                    guests.push(AutoGuest::Ct {
                        ctid: ct.ctid,
                        name: ct.name,
                        order,
                    });
                }
            }
            guests.sort_by_key(|g| match g {
                AutoGuest::Vm { id, order, .. } => (*order, *id),
                AutoGuest::Ct { ctid, order, .. } => (*order, *ctid),
            });
            for g in guests {
                match g {
                    AutoGuest::Vm { id, delay, .. } => {
                        if let Err(e) = start_vm(id) {
                            eprintln!("VM {id} was not started: {e}");
                        }
                        if delay > 0 {
                            tokio::time::sleep(Duration::from_secs(delay.min(120) as u64)).await;
                        }
                    }
                    AutoGuest::Ct { name, .. } => {
                        if let Err(e) = container_action(&name, "start") {
                            eprintln!("CT {name} was not started: {e}");
                        }
                    }
                }
            }
        }
        "stop" => {
            let _ = std::fs::remove_file(STARTED_MARKER);
            println!("timely-guests: gracefully shutting down running VMs and containers...");
            let mut guests: Vec<AutoGuest> = Vec::new();
            if let Ok(vms) = list_vms() {
                for vm in vms.into_iter().filter(|v| v.status == "running") {
                    let order = if vm.config.startup_order == 0 { u32::MAX } else { vm.config.startup_order };
                    guests.push(AutoGuest::Vm { id: vm.config.id, order, delay: 0 });
                }
            }
            if let Ok(cts) = list_containers() {
                for ct in cts.into_iter().filter(|c| c.state == "running") {
                    let order = if ct.startup_order == 0 { u32::MAX } else { ct.startup_order };
                    guests.push(AutoGuest::Ct { ctid: ct.ctid, name: ct.name, order });
                }
            }
            guests.sort_by(|a, b| {
                let ka = match a {
                    AutoGuest::Vm { id, order, .. } => (*order, *id),
                    AutoGuest::Ct { ctid, order, .. } => (*order, *ctid),
                };
                let kb = match b {
                    AutoGuest::Vm { id, order, .. } => (*order, *id),
                    AutoGuest::Ct { ctid, order, .. } => (*order, *ctid),
                };
                kb.cmp(&ka)
            });
            for g in guests {
                match g {
                    AutoGuest::Vm { id, .. } => {
                        let _ = qmp_shutdown(id).await;
                    }
                    AutoGuest::Ct { name, .. } => {
                        let _ = container_action(&name, "stop");
                    }
                }
            }
            for _ in 0..30 {
                let any_vm = list_vms().unwrap_or_default().iter().any(|v| v.status == "running");
                if !any_vm {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
        _ => eprintln!("Usage: timely-guests [start|stop]"),
    }
}
