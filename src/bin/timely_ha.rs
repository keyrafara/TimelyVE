use std::time::Duration;

use timely_core::backup::{run_due_pbs_jobs, run_due_schedules};
use timely_core::cluster::{load_cluster, sync_cluster_configs};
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
        loop {
            interval.tick().await;
            timely_core::moving::settle().await;
            run_alert_watchdog().await;
            if let Some(cl) = load_cluster() {
                if cl.nodes.len() > 1 {
                    let _ = sync_cluster_configs().await;
                }
            }
        }
    });
    // These can take hours, which the others do not wait for.
    tokio::spawn(async {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            run_due_schedules().await;
            run_due_pbs_jobs().await;
            timely_core::restore_test::run_due().await;
        }
    });
    tokio::spawn(async {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            run_due_replications().await;
        }
    });
    timely_core::ha::run().await;
}
