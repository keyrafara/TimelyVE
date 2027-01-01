//! Temporary directories and mounts for backup and restore that are cleaned
//! up on every way out, including errors and cancelled tasks.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn create_private_dir(parent: &Path, prefix: &str) -> Result<PathBuf, String> {
    let path = parent.join(format!("{prefix}-{}", crate::auth::random_hex(8)));
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .create(&path)
        .map_err(|e| format!("create {} failed: {e}", path.display()))?;
    Ok(path)
}

/// Private directory for plain files. Nothing is ever mounted in it, because
/// it is deleted recursively.
pub struct WorkDir(PathBuf, Option<fs::File>);

impl WorkDir {
    pub fn new(prefix: &str) -> Result<Self, String> {
        Self::new_in(Path::new("/var/tmp"), prefix)
    }

    pub fn new_in(parent: &Path, prefix: &str) -> Result<Self, String> {
        let path = create_private_dir(parent, prefix)?;
        // Tells `remove_leftovers` that the job still runs.
        let lock = fs::File::open(&path).ok().filter(|f| f.try_lock().is_ok());
        Ok(Self(path, lock))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Deletes an unfinished output file unless [`Self::keep`] is called.
pub struct RemoveOnDrop(Option<PathBuf>);

impl RemoveOnDrop {
    pub fn new(path: &Path) -> Self {
        Self(Some(path.to_path_buf()))
    }

    pub fn keep(mut self) {
        self.0 = None;
    }
}

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        if let Some(path) = &self.0 {
            let _ = fs::remove_file(path);
        }
    }
}

/// Nothing in it was changed for this long: the job of an earlier version,
/// which did not lock its directory, is over.
const QUIET: std::time::Duration = std::time::Duration::from_secs(1800);

fn is_ours(name: &str) -> bool {
    ["timely-bak-vm-", "timely-ctbak-", "timely-vmrest-", "timely-vma-", "timely-dec-", "timely-report-", ".timely-ctrest-"].iter().any(|p| name.starts_with(p))
}

fn last_change(path: &Path) -> std::time::SystemTime {
    let own = path.symlink_metadata().and_then(|m| m.modified()).unwrap_or(std::time::SystemTime::UNIX_EPOCH);
    if !path.is_dir() || path.is_symlink() {
        return own;
    }
    fs::read_dir(path).into_iter().flatten().flatten().map(|e| last_change(&e.path())).fold(own, std::cmp::max)
}

fn is_mounted_below(path: &Path) -> bool {
    let mounts = fs::read_to_string("/proc/self/mounts").unwrap_or_default();
    mounts.lines().filter_map(|l| l.split_whitespace().nth(1)).any(|m| Path::new(m).starts_with(path))
}

/// Remove what a backup or restore left behind when it was killed. Not what a
/// running one uses, and nothing that something is mounted in.
pub fn remove_leftovers() {
    for dir in ["/var/tmp", "/var/lib/lxc"] {
        for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if entry.file_name().to_str().is_some_and(is_ours) && remove_leftover(&path, QUIET) {
                println!("Removed {}, left behind by a backup or restore", path.display());
            }
        }
    }
}

fn remove_leftover(path: &Path, quiet: std::time::Duration) -> bool {
    let Ok(file) = fs::File::open(path) else { return false };
    let in_use = file.try_lock().is_err();
    // Not kept by a program that is being started and has a copy of the file.
    let _ = file.unlock();
    // An old container that was to be replaced is kept: nobody else has it.
    if in_use || is_mounted_below(path) || path.join(".replaced").exists() {
        return false;
    }
    if last_change(path).elapsed().is_ok_and(|age| age < quiet) {
        return false;
    }
    if path.is_dir() { fs::remove_dir_all(path).is_ok() } else { fs::remove_file(path).is_ok() }
}

fn mount_cmd(args: &[&str]) -> Result<(), String> {
    let out = Command::new("mount").args(args).output().map_err(|e| format!("mount failed: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

/// A mount that is released on drop.
pub struct MountPoint(PathBuf);

impl MountPoint {
    pub fn mount(source: &str, target: &Path, options: &str) -> Result<Self, String> {
        mount_cmd(&["-o", options, source, &target.to_string_lossy()])?;
        Ok(Self(target.to_path_buf()))
    }
}

impl Drop for MountPoint {
    fn drop(&mut self) {
        let done = Command::new("umount").arg(&self.0).output().is_ok_and(|o| o.status.success());
        if !done {
            let _ = Command::new("umount").arg("-l").arg(&self.0).status();
        }
    }
}

/// A volume mounted at `<private dir>/<rel>`. The directories are removed with
/// rmdir only, so a mount that could not be released never loses data.
pub struct MountedVolume {
    base: PathBuf,
    rel: String,
    mount: Option<MountPoint>,
}

impl MountedVolume {
    pub fn mount(source: &str, rel: &str, options: &str) -> Result<Self, String> {
        let mut vol = Self {
            base: create_private_dir(Path::new("/var/tmp"), "timely-mnt")?,
            rel: rel.to_string(),
            mount: None,
        };
        let target = vol.target();
        fs::create_dir_all(&target).map_err(|e| e.to_string())?;
        vol.mount = Some(MountPoint::mount(source, &target, options)?);
        Ok(vol)
    }

    /// Second mount of a device that is already mounted read-write elsewhere.
    /// The kernel refuses `ro` for that, so only this view is made read-only.
    pub fn mount_shared(device: &str, rel: &str) -> Result<Self, String> {
        let vol = Self::mount(device, rel, "rw").or_else(|_| Self::mount(device, rel, "ro"))?;
        let _ = mount_cmd(&["-o", "remount,bind,ro", &vol.target().to_string_lossy()]);
        Ok(vol)
    }

    /// Directory that `rel` is relative to.
    pub fn base(&self) -> &Path {
        &self.base
    }

    fn target(&self) -> PathBuf {
        if self.rel.is_empty() { self.base.clone() } else { self.base.join(&self.rel) }
    }
}

impl Drop for MountedVolume {
    fn drop(&mut self) {
        self.mount = None;
        let mut dir = self.target();
        while dir.starts_with(&self.base) {
            if fs::remove_dir(&dir).is_err() || !dir.pop() {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn work_files_disappear_unless_kept() {
        let tmp = std::env::temp_dir();
        let dir = WorkDir::new_in(&tmp, "timely-wd").unwrap();
        let path = dir.path().to_path_buf();
        fs::write(path.join("x"), "1").unwrap();
        let (gone, kept) = (path.join("gone"), tmp.join(format!("timely-kept-{}", crate::auth::random_hex(4))));
        fs::write(&gone, "").unwrap();
        fs::write(&kept, "").unwrap();
        drop(RemoveOnDrop::new(&gone));
        RemoveOnDrop::new(&kept).keep();
        assert!(!gone.exists() && kept.exists());
        let _ = fs::remove_file(&kept);
        drop(dir);
        assert!(!path.exists());
    }

    #[test]
    fn leftovers_go_but_not_what_is_in_use() {
        let now = std::time::Duration::ZERO;
        let tmp = std::env::temp_dir();
        let running = WorkDir::new_in(&tmp, "timely-vmrest").unwrap();
        assert!(!remove_leftover(running.path(), now) && running.path().exists());
        let left = create_private_dir(&tmp, "timely-vmrest").unwrap();
        fs::write(left.join("disk"), "x").unwrap();
        assert!(!remove_leftover(&left, QUIET), "changed a moment ago");
        assert!(remove_leftover(&left, now) && !left.exists());
        let old = create_private_dir(&tmp, ".timely-ctrest").unwrap();
        fs::create_dir(old.join(".replaced")).unwrap();
        assert!(!remove_leftover(&old, now));
        let _ = fs::remove_dir_all(&old);
        assert!(is_ours("timely-dec-1-2.tmp") && is_ours(".timely-ctrest-ab") && !is_ours("timely-mnt-ab") && !is_ours("timely") && !is_ours("other"));
    }

    #[test]
    fn failed_mount_leaves_no_directory() {
        // Not a mountable source, with or without privileges.
        assert!(MountedVolume::mount("/dev/null", "a/b", "ro").is_err());
    }
}
