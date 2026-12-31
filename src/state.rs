//! Saving the panel's own files so that a full disk, a crash or a power loss
//! leaves either the old or the new content, never a part of it.

use serde::de::DeserializeOwned;
use serde::Serialize;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Save `value`. What is in the file now must be readable: the panel treats a
/// damaged list like an empty one, and saving that would lose the rest.
pub fn save_json<T: Serialize + DeserializeOwned>(path: impl AsRef<Path>, value: &T) -> Result<(), String> {
    save(path.as_ref(), value, false)
}

/// The same for a file with secrets, which only root may read.
pub fn save_secret_json<T: Serialize + DeserializeOwned>(path: impl AsRef<Path>, value: &T) -> Result<(), String> {
    save(path.as_ref(), value, true)
}

/// Held from reading a settings file to saving it, by requests, the HA service
/// and the command line alike. Without it, one of two changes at the same time
/// is lost. Not for anything that takes long.
pub struct Lock {
    /// Belongs to the thread that took it.
    _thread: std::marker::PhantomData<*const ()>,
}

thread_local! {
    static HELD: std::cell::RefCell<(u32, Option<fs::File>)> = const { std::cell::RefCell::new((0, None)) };
}

pub fn lock() -> Lock {
    HELD.with_borrow_mut(|(depth, file)| {
        // A function that holds it may call another that needs it.
        if *depth == 0 {
            let _ = fs::create_dir_all("/run/timely");
            *file = fs::OpenOptions::new().create(true).append(true).open("/run/timely/state.lock").ok();
            if file.as_ref().is_none_or(|f| f.lock().is_err()) {
                eprintln!("/run/timely/state.lock cannot be locked");
            }
        }
        *depth += 1;
    });
    Lock { _thread: std::marker::PhantomData }
}

impl Drop for Lock {
    fn drop(&mut self) {
        HELD.with_borrow_mut(|(depth, file)| {
            *depth -= 1;
            if *depth == 0 {
                *file = None;
            }
        });
    }
}

/// For places that cannot pass an error on.
pub fn save_json_or_log<T: Serialize + DeserializeOwned>(path: impl AsRef<Path>, value: &T) {
    if let Err(e) = save_json(path, value) {
        eprintln!("{e}");
    }
}

pub fn save_secret_json_or_log<T: Serialize + DeserializeOwned>(path: impl AsRef<Path>, value: &T) {
    if let Err(e) = save_secret_json(path, value) {
        eprintln!("{e}");
    }
}

fn save<T: Serialize + DeserializeOwned>(path: &Path, value: &T, secret: bool) -> Result<(), String> {
    check_json::<T>(path)?;
    let json = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    replace(path, json.as_bytes(), secret).map_err(|e| format!("Could not save {}: {e}", path.display()))
}

/// Fails when the file exists and is not what the panel writes there.
pub fn check_json<T: DeserializeOwned>(path: &Path) -> Result<(), String> {
    let problem = match fs::read(path) {
        Ok(raw) => match serde_json::from_slice::<T>(&raw) {
            Ok(_) => return Ok(()),
            Err(e) => e.to_string(),
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => e.to_string(),
    };
    Err(format!(
        "{} is damaged or cannot be read ({problem}). It was left as it is. Restore it from a backup, or remove it to start empty.",
        path.display()
    ))
}

/// Have what was removed from a directory written to the disk, or it is there
/// again after a power failure.
pub fn keep_removed(dir: impl AsRef<Path>) {
    let _ = fs::File::open(dir).and_then(|d| d.sync_all());
}

/// Save text, e.g. a container config.
pub fn save_text(path: impl AsRef<Path>, text: &str) -> Result<(), String> {
    let path = path.as_ref();
    replace(path, text.as_bytes(), false).map_err(|e| format!("Could not save {}: {e}", path.display()))
}

pub fn save_secret_text(path: impl AsRef<Path>, text: &str) -> Result<(), String> {
    let path = path.as_ref();
    replace(path, text.as_bytes(), true).map_err(|e| format!("Could not save {}: {e}", path.display()))
}

/// Replace a file in one step. Keeps its mode and owner, and a link to it.
fn replace(path: &Path, content: &[u8], secret: bool) -> io::Result<()> {
    let target = follow_links(path)?;
    let dir = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    fs::create_dir_all(&dir)?;
    let name = target.file_name().ok_or_else(|| io::Error::other("not a file name"))?;
    // The daemons may save at the same time; create_new refuses a clash.
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let unique = COUNT.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(format!(".{}-{unique}-{nanos}.tmp", std::process::id()));
    let tmp = dir.join(tmp_name);
    let res = write_new(&tmp, &target, content, secret).and_then(|_| fs::rename(&tmp, &target));
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
        return res;
    }
    // Makes the rename itself last. Some file systems cannot do it.
    if let Ok(d) = fs::File::open(&dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

fn write_new(tmp: &Path, target: &Path, content: &[u8], secret: bool) -> io::Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Opened up only when the content may be read by others.
        opts.mode(0o600);
    }
    let mut file = opts.open(tmp)?;
    file.write_all(content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{fchown, MetadataExt, PermissionsExt};
        let old = fs::metadata(target).ok();
        if let Some(m) = &old {
            let new = file.metadata()?;
            if (m.uid(), m.gid()) != (new.uid(), new.gid()) {
                fchown(&file, Some(m.uid()), Some(m.gid()))?;
            }
        }
        let mode = if secret { 0o600 } else { old.map_or(0o644, |m| m.mode() & 0o7777) };
        file.set_permissions(fs::Permissions::from_mode(mode))?;
    }
    file.sync_all()
}

/// Where a link points to, also when nothing is there yet.
fn follow_links(path: &Path) -> io::Result<PathBuf> {
    let mut at = path.to_path_buf();
    for _ in 0..16 {
        match fs::read_link(&at) {
            Ok(to) => at = at.parent().unwrap_or(Path::new("")).join(to),
            Err(_) => return Ok(at),
        }
    }
    Err(io::Error::other("too many links"))
}

/// Change /etc/fstab. A mistake there can keep the host from starting, so a
/// file that cannot be read is never written.
pub fn edit_fstab(change: impl FnOnce(&str) -> String) -> Result<(), String> {
    edit_text(Path::new("/etc/fstab"), change)
}

fn edit_text(path: &Path, change: impl FnOnce(&str) -> String) -> Result<(), String> {
    let old = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("{} cannot be read ({e}). Nothing was changed.", path.display())),
    };
    let new = change(&old);
    if new == old { Ok(()) } else { save_text(path, &new) }
}

/// Lines without the ones that `drop` matches, plus `add`.
pub fn edit_lines(text: &str, drop: impl Fn(&str) -> bool, add: Option<&str>) -> String {
    let mut out = String::new();
    for line in text.lines().filter(|l| !drop(l)).chain(add) {
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// The panel's JSON files that cannot be read. Their lists look empty.
pub fn damaged_files() -> Vec<String> {
    let mut out = Vec::new();
    for dir in ["/etc/timely", crate::kvm::DATA_ROOT, "/var/lib/timely/vms"] {
        let Ok(entries) = fs::read_dir(dir) else { continue };
        for path in entries.flatten().map(|e| e.path()) {
            if path.extension().is_some_and(|e| e == "json")
                && path.is_file()
                && check_json::<serde::de::IgnoredAny>(&path).is_err()
            {
                out.push(path.display().to_string());
            }
        }
    }
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("timely-state-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_damaged_file_is_not_overwritten() {
        let d = dir("damaged");
        let f = d.join("list.json");
        // Missing is an empty list.
        save_json(&f, &vec![1, 2, 3]).unwrap();
        for bad in ["[\n 1,\n 2", "", "{\"other\": true}"] {
            fs::write(&f, bad).unwrap();
            let e = save_json(&f, &vec![9]).unwrap_err();
            assert!(e.contains("list.json") && e.contains("damaged"), "{e}");
            assert_eq!(fs::read_to_string(&f).unwrap(), bad);
        }
        fs::remove_file(&f).unwrap();
        save_json(&f, &vec![9]).unwrap();
        assert_eq!(fs::read_to_string(&f).unwrap(), "[\n  9\n]");
        // Nothing is left beside it.
        assert_eq!(fs::read_dir(&d).unwrap().count(), 1);
        fs::remove_dir_all(&d).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn mode_and_links_stay_and_secrets_are_closed() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let d = dir("mode");
        let real = d.join("real.conf");
        fs::write(&real, "old").unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o640)).unwrap();
        std::os::unix::fs::symlink("real.conf", d.join("link.conf")).unwrap();
        save_text(d.join("link.conf"), "new").unwrap();
        assert_eq!(fs::read_to_string(&real).unwrap(), "new");
        assert_eq!(fs::metadata(&real).unwrap().mode() & 0o7777, 0o640);
        assert!(fs::symlink_metadata(d.join("link.conf")).unwrap().is_symlink());
        std::os::unix::fs::symlink("later.conf", d.join("dangling.conf")).unwrap();
        save_text(d.join("dangling.conf"), "x").unwrap();
        assert_eq!(fs::read_to_string(d.join("later.conf")).unwrap(), "x");
        let secret = d.join("s.json");
        fs::write(&secret, "[]").unwrap();
        save_secret_json(&secret, &vec!["k".to_string()]).unwrap();
        assert_eq!(fs::metadata(&secret).unwrap().mode() & 0o7777, 0o600);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn fstab_that_cannot_be_read_is_left_alone() {
        let d = dir("fstab");
        let f = d.join("fstab");
        fs::write(&f, [b'/', 0xff, b'\n']).unwrap();
        let e = edit_text(&f, |t| format!("{t}new\n")).unwrap_err();
        assert!(e.contains("Nothing was changed"), "{e}");
        assert_eq!(fs::read(&f).unwrap(), [b'/', 0xff, b'\n']);
        fs::write(&f, "UUID=1 / ext4 x 0 1\na /mnt/a nfs x # timely-pool:a\n").unwrap();
        edit_text(&f, |t| edit_lines(t, |l| l.contains("# timely-pool:a"), Some("b /mnt/b nfs x # timely-pool:b"))).unwrap();
        assert_eq!(fs::read_to_string(&f).unwrap(), "UUID=1 / ext4 x 0 1\nb /mnt/b nfs x # timely-pool:b\n");
        fs::remove_dir_all(&d).unwrap();
    }
}
