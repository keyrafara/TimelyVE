//! Guests that move to another node. While a guest is copied there are two of
//! it, and either host can lose its power. Both keep a note, so that after a
//! restart only the right one starts.
//!
//! The node it leaves decides until the copy is complete. A live migration ends
//! on the other node, so that one is asked then.

use crate::cluster::ssh_quiet;
use crate::forget::GuestRef;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

const DIR: &str = "/var/lib/timely/moving";

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Stage {
    /// It is still here.
    Copying,
    /// A live migration hands it over at some moment.
    Switching,
    /// It is there now.
    Complete,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Note {
    vm: Option<u32>,
    ct: Option<String>,
    node: String,
    host: String,
    /// The same on both nodes.
    id: String,
    /// Of the other node, to see whether it was restarted since.
    boot: String,
    stage: Stage,
    /// What did not exist there before.
    theirs: Vec<String>,
    /// It ran, so it has to run there as well.
    #[serde(default)]
    start: bool,
}

impl Note {
    fn guest(&self) -> GuestRef {
        match (&self.vm, &self.ct) {
            (Some(id), _) => GuestRef::Vm(*id),
            (_, name) => GuestRef::Ct(name.clone().unwrap_or_default(), None),
        }
    }
}

fn name_of(guest: &GuestRef) -> String {
    match guest {
        GuestRef::Vm(id) => format!("vm-{id}"),
        GuestRef::Ct(name, _) => format!("ct-{name}"),
    }
}

fn say(guest: &GuestRef) -> String {
    match guest {
        GuestRef::Vm(id) => format!("VM {id}"),
        GuestRef::Ct(name, _) => format!("CT {name}"),
    }
}

fn leaving(guest: &GuestRef) -> PathBuf {
    Path::new(DIR).join(format!("{}.json", name_of(guest)))
}

fn arriving(guest: &GuestRef) -> PathBuf {
    Path::new(DIR).join(format!("{}.arriving", name_of(guest)))
}

/// A guest on its way.
pub struct Move(Note);

impl Move {
    /// `theirs` are the files that do not exist there yet.
    pub async fn begin(guest: &GuestRef, node: &str, host: &str, theirs: &[String]) -> Result<Self, String> {
        let id = crate::auth::random_hex(8);
        let mark = arriving(guest);
        let boot = ssh_quiet(host, &format!("mkdir -p {DIR} && echo {id} > '{0}' && sync -f '{0}' && cat /proc/sys/kernel/random/boot_id", mark.display())).await?;
        let (vm, ct) = match guest {
            GuestRef::Vm(id) => (Some(*id), None),
            GuestRef::Ct(name, _) => (None, Some(name.clone())),
        };
        let mut new = Self(Note { vm, ct, node: node.into(), host: host.into(), id, boot, stage: Stage::Copying, theirs: theirs.to_vec(), start: false });
        new.stage(Stage::Copying)?;
        Ok(new)
    }

    /// Say that it has to be started there.
    pub fn starts_there(&mut self) {
        self.0.start = true;
    }

    /// Saved before anything happens that depends on it.
    pub fn stage(&mut self, stage: Stage) -> Result<(), String> {
        self.0.stage = stage;
        fs::create_dir_all(DIR).map_err(|e| e.to_string())?;
        crate::state::save_secret_json(leaving(&self.0.guest()), &self.0)
    }

    /// The guest may start on the other node from now on.
    pub async fn arrived(&self) -> Result<(), String> {
        ssh_quiet(&self.0.host, &format!("rm -f '{}'", arriving(&self.0.guest()).display())).await.map(|_| ())
    }

    /// It is on one node only, whichever that is.
    pub async fn end(self) {
        let _ = self.arrived().await;
        let _ = fs::remove_file(leaving(&self.0.guest()));
    }
}

/// Whether the guest that is here is the right one to start.
pub fn may_start(guest: &GuestRef) -> Result<(), String> {
    if arriving(guest).exists() {
        return Err(format!("{} is just arriving from another node, or did not arrive completely. If it runs on the other node, remove it here", say(guest)));
    }
    match read(&leaving(guest)) {
        Some(note) if note.stage != Stage::Copying => Err(format!("{} has moved to node {}, or was just doing so when this host stopped. It is not started here before that node has answered", say(guest), note.node)),
        _ => Ok(()),
    }
}

/// The guest was removed here.
pub fn forget(guest: &GuestRef) {
    let _ = fs::remove_file(arriving(guest));
    let _ = fs::remove_file(leaving(guest));
}

fn read(path: &Path) -> Option<Note> {
    serde_json::from_str(&fs::read_to_string(path).ok()?).ok()
}

/// What to do with a guest that was moving when this host stopped.
#[derive(Debug, PartialEq)]
enum Outcome {
    /// It stays here, and what is there goes.
    Stays,
    /// It is there, and what is here goes.
    Left,
    /// Nobody can tell. An administrator has to look.
    Unclear,
}

/// `there` is what the other node said: whether it is still waiting for this
/// guest, whether it was restarted since, and whether the guest runs.
fn outcome(stage: Stage, waits: bool, restarted: bool, runs: bool) -> Outcome {
    match stage {
        Stage::Copying => Outcome::Stays,
        Stage::Complete => Outcome::Left,
        Stage::Switching if runs => Outcome::Left,
        // The migration ended without it: it never ran there.
        Stage::Switching if waits && !restarted => Outcome::Stays,
        Stage::Switching => Outcome::Unclear,
    }
}

/// After a start of this host, and every minute: end what was interrupted.
pub async fn settle() {
    for entry in fs::read_dir(DIR).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.extension().is_some_and(|e| e == "arriving") {
            // The node it came from could not say that it is here.
            let name = path.file_stem().and_then(|n| n.to_str()).unwrap_or("");
            let id = name.strip_prefix("vm-").and_then(|n| n.parse::<u32>().ok());
            let Some(id) = id.filter(|id| crate::kvm::read_running_pid(*id).is_some()) else { continue };
            // While it is still coming it waits, and has to be known for that.
            if crate::kvm::qmp_status(id).await.is_ok_and(|state| state != "inmigrate") {
                let _ = fs::remove_file(&path);
            }
            continue;
        }
        let Some(note) = read(&path) else { continue };
        let guest = note.guest();
        // A move that goes on has the lock.
        let Ok(_lock) = crate::busy::begin(&guest, "the end of a move") else { continue };
        if !path.exists() {
            continue;
        }
        if let Err(e) = settle_one(&note).await {
            eprintln!("{} was moving to {} when this host stopped: {e}", say(&guest), note.node);
        }
    }
}

async fn settle_one(note: &Note) -> Result<(), String> {
    let guest = note.guest();
    let runs = match &guest {
        // An earlier version cannot say more than that there is a process.
        GuestRef::Vm(id) => format!(
            "if kill -0 $(cat /run/timely/vm-{id}.pid 2>/dev/null) 2>/dev/null; then \
             case \"$(timely vm state {id} 2>&1)\" in inmigrate) echo waiting;; *QMP*|*timed*|'') echo unknown;; *) echo runs;; esac; fi"
        ),
        GuestRef::Ct(name, _) => format!("if lxc-info -n {name} -sH 2>/dev/null | grep -qv STOPPED; then echo runs; fi"),
    };
    let mark = arriving(&guest);
    let ask = format!("cat '{}' 2>/dev/null || echo; cat /proc/sys/kernel/random/boot_id; {runs}", mark.display());
    let answer = ssh_quiet(&note.host, &ask).await.map_err(|e| format!("that node does not answer ({e})"))?;
    let lines: Vec<&str> = answer.lines().map(str::trim).collect();
    let boot = lines.iter().find(|l| l.len() == 36).copied().unwrap_or("");
    let waits = lines.contains(&note.id.as_str());
    let here = match &guest {
        GuestRef::Vm(id) => crate::kvm::read_running_pid(*id).is_some(),
        GuestRef::Ct(name, _) => crate::lxc::is_ct_running_live(name),
    };
    let runs = lines.last() == Some(&"runs");
    if lines.last() == Some(&"unknown") {
        return Err("that node cannot say at the moment whether it runs there".into());
    }
    let done = Move(note.clone());
    match outcome(note.stage, waits, boot != note.boot, runs) {
        Outcome::Stays => {
            if waits {
                crate::cluster::remove_partial_copy(&note.host, &guest, &note.theirs).await?;
            }
            done.end().await;
            println!("{} stays here: its move to {} was interrupted", say(&guest), note.node);
            // It could not be started with the others when the host came up.
            if note.stage == Stage::Switching && !here && Path::new(crate::ha::GUESTS_STARTED).exists() && !crate::cluster::started_by_ha(&guest) {
                if let GuestRef::Vm(id) = guest {
                    if crate::kvm::get_vm_config(id)?.onboot {
                        crate::kvm::start_vm(id)?;
                    }
                }
            }
        }
        Outcome::Left if here => return Err("it runs here as well. Stop one of the two".into()),
        Outcome::Left => {
            crate::cluster::remove_moved_guest(&guest).await?;
            if let (GuestRef::Ct(name, _), true, false) = (&guest, note.start, runs) {
                done.arrived().await?;
                if let Err(e) = ssh_quiet(&note.host, &format!("timely ct start {name}")).await {
                    eprintln!("CT {name} did not start on {}: {e}", note.node);
                }
            }
            done.end().await;
            println!("{} is on {} now, and was removed here", say(&guest), note.node);
        }
        Outcome::Unclear => return Err(format!("both hosts stopped at that moment. Look on {} whether it is complete. Then remove it there, and {} here", note.node, leaving(&guest).display())),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn after_a_power_failure_one_of_the_two_counts() {
        use Outcome::*;
        for (waits, restarted, runs) in [(true, false, false), (true, true, false), (false, false, false)] {
            assert_eq!(outcome(Stage::Copying, waits, restarted, runs), Stays);
            assert_eq!(outcome(Stage::Complete, waits, restarted, runs), Left);
        }
        assert_eq!(outcome(Stage::Switching, true, false, true), Left);
        assert_eq!(outcome(Stage::Switching, false, true, true), Left);
        assert_eq!(outcome(Stage::Switching, true, false, false), Stays);
        assert_eq!(outcome(Stage::Switching, true, true, false), Unclear);
        assert_eq!(outcome(Stage::Switching, false, false, false), Unclear);
    }
}
