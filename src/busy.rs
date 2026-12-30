//! One operation per guest at a time.
//!
//! Two that change the same disks or settings at once can damage both. The
//! lock is a file that the daemon, the HA service and the command line all
//! use, and the kernel frees it when a process ends.

use crate::forget::GuestRef;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

const DIR: &str = "/run/timely/locks";

/// Held while the operation runs.
#[derive(Debug)]
pub struct GuestLock {
    file: File,
}

impl Drop for GuestLock {
    /// Closing is not enough: a program that is being started at this moment
    /// has a copy of the file, and the guest would look busy a bit longer.
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

fn path(guest: &GuestRef) -> PathBuf {
    let name = match guest {
        GuestRef::Vm(id) => format!("vm-{id}"),
        // Trimmed like the name of the container that is worked on.
        GuestRef::Ct(name, _) => format!("ct-{}", name.trim().replace('/', "_")),
    };
    PathBuf::from(DIR).join(name)
}

fn label(guest: &GuestRef) -> String {
    match guest {
        GuestRef::Vm(id) => format!("VM {id}"),
        GuestRef::Ct(name, _) => format!("CT {name}"),
    }
}

fn open(guest: &GuestRef) -> Option<File> {
    let _ = fs::create_dir_all(DIR);
    OpenOptions::new().create(true).append(true).read(true).open(path(guest)).ok()
}

/// Whether there is something to lock: the guest has settings, or an operation
/// that makes it or puts it back has a lock already. Creates nothing. Names in
/// requests are only locked if this is true, so they cannot fill up `DIR`.
pub fn is_known(guest: &GuestRef) -> bool {
    let settings = match guest {
        GuestRef::Vm(id) => crate::kvm::vm_config_path(*id),
        GuestRef::Ct(name, _) => {
            let name = name.trim();
            if name.is_empty() || name.contains('/') || name.starts_with('.') {
                return false;
            }
            Path::new("/var/lib/lxc").join(name).join("config")
        }
    };
    settings.exists() || path(guest).exists()
}

/// What runs on the guest right now.
pub fn running(guest: &GuestRef) -> Option<String> {
    let file = open(guest)?;
    if file.try_lock_shared().is_ok() {
        return None;
    }
    let what = fs::read_to_string(path(guest)).unwrap_or_default();
    Some(if what.is_empty() { "another operation".into() } else { what })
}

/// Reserve a guest ID while a new guest is made. `None` if somebody else has.
pub fn claim_id(id: u32) -> Option<GuestLock> {
    let _ = fs::create_dir_all(DIR);
    let file = OpenOptions::new().create(true).append(true).open(PathBuf::from(DIR).join(format!("id-{id}"))).ok()?;
    file.try_lock().is_ok().then_some(GuestLock { file })
}

fn refused(guest: &GuestRef, what: &str) -> String {
    format!("{} is busy: {what} is running. Try again when it has finished", label(guest))
}

/// Start an operation, or say which one is in the way.
pub fn begin(guest: &GuestRef, operation: &str) -> Result<GuestLock, String> {
    let mut file = open(guest).ok_or_else(|| format!("The lock of {} in {DIR} cannot be opened", label(guest)))?;
    if file.try_lock().is_err() {
        return Err(refused(guest, &running(guest).unwrap_or_else(|| "another operation".into())));
    }
    let _ = file.set_len(0);
    let _ = file.write_all(operation.as_bytes());
    Ok(GuestLock { file })
}

/// Operations that are over in a moment. Others wait for them.
const SHORT: [&str; 2] = ["a start", "a change of settings"];

/// `beside_backup` is for what a backup or snapshot of the running guest does
/// not mind; `None` is returned when one of them runs.
pub async fn begin_or_wait(guest: &GuestRef, operation: &str, beside_backup: bool) -> Result<Option<GuestLock>, String> {
    for _ in 0..100 {
        match begin(guest, operation) {
            Ok(lock) => return Ok(Some(lock)),
            Err(e) => match running(guest).as_deref() {
                Some("a backup" | "a snapshot") if beside_backup => return Ok(None),
                Some(what) if !SHORT.contains(&what) => return Err(e),
                _ => tokio::time::sleep(std::time::Duration::from_millis(100)).await,
            },
        }
    }
    begin(guest, operation).map(Some)
}

/// `%2D` is `-`, for the router as well.
fn decode(path: &str) -> String {
    let mut out = Vec::new();
    let mut rest = path.as_bytes();
    while let Some((&c, tail)) = rest.split_first() {
        let hex = (c == b'%').then(|| tail.get(..2)).flatten().and_then(|h| std::str::from_utf8(h).ok()).and_then(|h| u8::from_str_radix(h, 16).ok());
        out.push(hex.unwrap_or(c));
        rest = if hex.is_some() { &tail[2..] } else { tail };
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// What an API request does to a guest, and whether that may run beside a
/// backup. Backups and restores take the lock themselves, for as long as they
/// run. Stopping is always possible.
pub fn of_request(method: &str, path: &str) -> Option<(GuestRef, &'static str, bool)> {
    let path = decode(path);
    let parts: Vec<&str> = path.strip_prefix("/api/v1/")?.split('/').collect();
    let guest = match parts[..] {
        ["vms", id, ..] => GuestRef::Vm(id.parse().ok()?),
        ["containers", name, ..] if !name.is_empty() => GuestRef::Ct(name.to_string(), None),
        _ => return None,
    };
    let (what, beside_backup) = match (method, &parts[2..]) {
        ("DELETE", []) | ("POST", ["destroy"]) => ("a removal", false),
        ("PUT", []) | ("POST", ["cdrom" | "hotplug" | "cloudinit" | "login"]) | ("POST", ["pending", _]) => ("a change of settings", true),
        ("POST", ["start" | "reboot"]) => ("a start", true),
        ("POST", ["hibernate"]) => ("hibernation", false),
        ("POST", ["clone"]) => ("a clone", false),
        ("POST", ["template"]) => ("the change to a template", false),
        ("POST", ["disks"]) | ("DELETE", ["disks", _]) => ("a disk change", false),
        ("POST", ["resize"]) => ("a disk resize", false),
        ("POST", ["move-disk" | "move-volume"]) => ("a disk move", false),
        ("POST", ["import-disk"]) => ("a disk import", false),
        ("POST", ["migrate"]) => ("a migration", false),
        ("POST", ["snapshots"]) => ("a snapshot", false),
        ("DELETE", ["snapshots", _]) => ("the removal of a snapshot", false),
        ("POST", ["snapshots", _, "rollback"]) => ("a rollback", false),
        _ => return None,
    };
    Some((guest, what, beside_backup))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_operation_is_refused_until_the_first_ends() {
        let vm = GuestRef::Vm(4_000_000_001);
        let other = GuestRef::Ct("zz-busy-test".into(), None);
        assert_eq!(running(&vm), None);
        let first = begin(&vm, "a restore").unwrap();
        assert_eq!(running(&vm).as_deref(), Some("a restore"));
        let err = begin(&vm, "a backup").unwrap_err();
        assert!(err.contains("VM 4000000001") && err.contains("a restore"), "{err}");
        assert!(begin(&other, "a backup").is_ok());
        drop(first);
        let backup = begin(&vm, "a backup").unwrap();
        assert!(begin(&vm, "a removal").is_err());
        drop(backup);
        let _ = fs::remove_file(path(&vm));
        let _ = fs::remove_file(path(&other));
    }

    #[test]
    fn only_a_guest_that_exists_or_is_being_made_is_known() {
        let vm = GuestRef::Vm(4_000_000_004);
        let ct = |name: &str| GuestRef::Ct(name.into(), None);
        assert!(!is_known(&vm) && !path(&vm).exists());
        for name in ["zz-no-such-ct", "", " ", "..", "../..", "a/b", "zz-no\u{e9}"] {
            assert!(!is_known(&ct(name)), "{name}");
        }
        assert!(!path(&ct("zz-no-such-ct")).exists());
        let making = begin(&vm, "its creation").unwrap();
        assert!(is_known(&vm));
        drop(making);
        let _ = fs::remove_file(path(&vm));
        assert_eq!(path(&ct(" web ")), path(&ct("web")));
    }

    #[tokio::test]
    async fn a_start_runs_beside_a_backup_only() {
        let vm = GuestRef::Vm(4_000_000_003);
        let backup = begin(&vm, "a backup").unwrap();
        assert!(begin_or_wait(&vm, "a start", true).await.unwrap().is_none());
        assert!(begin_or_wait(&vm, "a removal", false).await.is_err());
        drop(backup);
        let restore = begin(&vm, "a restore").unwrap();
        assert!(begin_or_wait(&vm, "a start", true).await.is_err());
        drop(restore);
        // Two quick changes: the second waits.
        let first = begin(&vm, "a change of settings").unwrap();
        let end = async {
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
            drop(first);
        };
        let (second, ()) = tokio::join!(begin_or_wait(&vm, "a change of settings", true), end);
        assert!(second.unwrap().is_some());
        let _ = fs::remove_file(path(&vm));
    }

    #[test]
    fn requests_and_what_they_do() {
        let of = |m, p| of_request(m, p).map(|(g, w, b)| (label(&g), w, b));
        assert_eq!(of("DELETE", "/api/v1/vms/10"), Some(("VM 10".into(), "a removal", false)));
        assert_eq!(of("POST", "/api/v1/containers/web/start"), Some(("CT web".into(), "a start", true)));
        assert_eq!(of("POST", "/api/v1/containers/we%62/start").unwrap().0, "CT web");
        assert_eq!(of("POST", "/api/v1/vms/10/snapshots/a/rollback").unwrap().1, "a rollback");
        for (m, p) in [("POST", "/api/v1/vms/10/stop"), ("GET", "/api/v1/vms/10"), ("POST", "/api/v1/vms"), ("POST", "/api/v1/vms/10/backup"), ("PUT", "/api/v1/notes")] {
            assert_eq!(of(m, p), None, "{m} {p}");
        }
    }
}
