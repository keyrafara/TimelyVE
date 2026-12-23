use std::time::Duration;

use timely_core::backup::{run_due_pbs_jobs, run_due_schedules};
use timely_core::cluster::{load_cluster, run_ha_watchdog, sync_cluster_configs};
use timely_core::sdn::run_due_replications;
use timely_core::system::run_alert_watchdog;

#[tokio::main]
async fn main() {
    // The backup and sync loop runs in its own task: if it panics, exit so
    // systemd restarts the whole service instead of running on without it.
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        default_hook(info);
        std::process::abort();
    }));
    println!(
        "timely-ha v{} started (HA Watchdog 15s + Backup, Replication & Cluster Auto-Sync 60s)",
        env!("CARGO_PKG_VERSION")
    );
    tokio::spawn(async {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        let mut minutes = 0u64;
        loop {
            interval.tick().await;
            let thorough = minutes % 60 == 0;
            minutes += 1;
            let _ = tokio::task::spawn_blocking(move || timely_core::foreign::adopt_arrivals(thorough)).await;
            run_due_schedules().await;
            run_alert_watchdog().await;
            run_due_pbs_jobs().await;
            run_due_replications().await;
            if let Some(cl) = load_cluster() {
                if cl.nodes.len() > 1 {
                    let _ = sync_cluster_configs().await;
                }
            }
        }
    });
    run_ha_watchdog().await;
}
