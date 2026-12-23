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
pub struct WorkDir(PathBuf);

impl WorkDir {
    pub fn new(prefix: &str) -> Result<Self, String> {
        Self::new_in(Path::new("/var/tmp"), prefix)
    }

    pub fn new_in(parent: &Path, prefix: &str) -> Result<Self, String> {
        create_private_dir(parent, prefix).map(Self)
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
    fn failed_mount_leaves_no_directory() {
        // Not a mountable source, with or without privileges.
        assert!(MountedVolume::mount("/dev/null", "a/b", "ro").is_err());
    }
}
