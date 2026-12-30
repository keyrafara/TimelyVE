//! Small files on the disk of a container.
//!
//! Every path is relative to the disk and stays on it, the way the container
//! itself sees its files.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

/// Settings are small.
const MAX: u64 = 1 << 20;

pub struct Inside(File);

fn c_path(path: &str) -> Option<std::ffi::CString> {
    std::ffi::CString::new(if path.is_empty() { "." } else { path }).ok()
}

impl Inside {
    /// `root`: where the disk is mounted.
    pub fn open(root: &Path) -> Option<Self> {
        std::fs::OpenOptions::new().read(true).custom_flags(libc::O_PATH | libc::O_DIRECTORY).open(root).ok().map(Self)
    }

    fn open_at(&self, path: &str, flags: i32, mode: u32) -> Option<File> {
        let c = c_path(path)?;
        let extra = if flags & libc::O_PATH != 0 { 0 } else { libc::O_NONBLOCK | libc::O_NOCTTY };
        let mut how: libc::open_how = unsafe { std::mem::zeroed() };
        how.flags = (flags | extra | libc::O_CLOEXEC) as u64;
        how.mode = u64::from(mode);
        how.resolve = libc::RESOLVE_IN_ROOT | libc::RESOLVE_NO_MAGICLINKS | libc::RESOLVE_NO_XDEV;
        let fd = unsafe { libc::syscall(libc::SYS_openat2, self.0.as_raw_fd(), c.as_ptr(), &how, std::mem::size_of::<libc::open_how>()) };
        (fd >= 0).then(|| unsafe { File::from_raw_fd(fd as i32) })
    }

    fn dir(&self, path: &str) -> Option<File> {
        self.open_at(path, libc::O_RDONLY | libc::O_DIRECTORY, 0)
    }

    pub fn read(&self, path: &str) -> Option<String> {
        let file = self.open_at(path, libc::O_RDONLY, 0)?;
        if !file.metadata().ok()?.is_file() {
            return None;
        }
        let mut text = String::new();
        file.take(MAX).read_to_string(&mut text).ok()?;
        Some(text)
    }

    /// Replace the content, or make the file. `owner` is for both user and group.
    pub fn write(&self, path: &str, text: &str, mode: Option<u32>, owner: Option<u32>) -> bool {
        let Some(mut file) = self.open_at(path, libc::O_WRONLY | libc::O_CREAT, 0o644) else { return false };
        if !file.metadata().is_ok_and(|m| m.is_file() && m.nlink() == 1) || file.set_len(0).is_err() || file.write_all(text.as_bytes()).is_err() {
            return false;
        }
        if let Some(mode) = mode {
            unsafe { libc::fchmod(file.as_raw_fd(), mode) };
        }
        if let Some(id) = owner {
            unsafe { libc::fchown(file.as_raw_fd(), id, id) };
        }
        true
    }

    pub fn is_dir(&self, path: &str) -> bool {
        self.open_at(path, libc::O_PATH | libc::O_DIRECTORY, 0).is_some()
    }

    /// Make a directory and those above it. `mode` is for the last one.
    pub fn make_dirs(&self, path: &str, mode: Option<u32>) -> bool {
        let mut done = String::new();
        for name in path.split('/').filter(|n| !n.is_empty()) {
            let next = if done.is_empty() { name.to_string() } else { format!("{done}/{name}") };
            if !self.is_dir(&next) {
                let (Some(above), Some(name)) = (self.dir(&done), c_path(name)) else { return false };
                unsafe { libc::mkdirat(above.as_raw_fd(), name.as_ptr(), 0o755) };
            }
            done = next;
        }
        let Some(dir) = self.dir(&done) else { return false };
        if let Some(mode) = mode {
            unsafe { libc::fchmod(dir.as_raw_fd(), mode) };
        }
        true
    }

    /// The user who owns a file or directory.
    pub fn owner(&self, path: &str) -> Option<u32> {
        self.open_at(path, libc::O_PATH, 0)?.metadata().ok().map(|m| m.uid())
    }

    /// Give a directory to a user and the group of the same number.
    pub fn give_dir(&self, path: &str, id: u32) -> bool {
        self.dir(path).is_some_and(|d| unsafe { libc::fchown(d.as_raw_fd(), id, id) } == 0)
    }

    /// Names in a directory.
    pub fn list(&self, path: &str) -> Vec<String> {
        let Some(dir) = self.dir(path) else { return Vec::new() };
        std::fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd())).into_iter().flatten().flatten().take(4096).filter_map(|e| e.file_name().into_string().ok()).collect()
    }

    /// Remove a file or a link from a directory.
    pub fn remove(&self, dir: &str, name: &str) {
        if let (Some(dir), Some(name)) = (self.dir(dir), c_path(name).filter(|_| !name.contains('/'))) {
            unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) };
        }
    }

    /// Remove a directory with everything in it.
    pub fn remove_dir(&self, dir: &str, name: &str) {
        if let Some(dir) = self.dir(dir).filter(|_| !name.contains('/') && name != "..") {
            let _ = std::fs::remove_dir_all(format!("/proc/self/fd/{}/{name}", dir.as_raw_fd()));
        }
    }

    /// Put a link into a directory, in place of what has the name now.
    pub fn link(&self, dir: &str, name: &str, to: &str) {
        self.remove(dir, name);
        if let (Some(dir), Some(name), Some(to)) = (self.dir(dir), c_path(name).filter(|_| !name.contains('/')), c_path(to)) {
            unsafe { libc::symlinkat(to.as_ptr(), dir.as_raw_fd(), name.as_ptr()) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn paths_stay_on_the_disk() {
        let base = std::env::temp_dir().join(format!("timely-inside-{}", crate::auth::random_hex(4)));
        let root = base.join("root");
        fs::create_dir_all(root.join("etc/net")).unwrap();
        fs::create_dir_all(base.join("other")).unwrap();
        fs::write(base.join("other/file"), "same").unwrap();
        symlink(base.join("other/file"), root.join("etc/a")).unwrap();
        symlink("../../other/file", root.join("etc/b")).unwrap();
        symlink(base.join("other"), root.join("etc/c")).unwrap();
        symlink("/etc/real", root.join("etc/own")).unwrap();
        fs::write(root.join("etc/real"), "x").unwrap();
        let disk = Inside::open(&root).unwrap();
        for path in ["etc/a", "etc/b", "etc/c/file", "../other/file", "/../other/file"] {
            assert_ne!(disk.read(path).as_deref(), Some("same"), "{path}");
            disk.write(path, "changed", Some(0o600), None);
        }
        disk.remove("etc/c", "file");
        disk.remove("etc", "../../other/file");
        disk.remove_dir("etc/c", "x");
        disk.remove_dir("etc", "..");
        disk.remove_dir("etc", "c");
        disk.make_dirs("etc/c/new", Some(0o700));
        disk.link("etc/c", "link", "x");
        assert_eq!(fs::read_to_string(base.join("other/file")).unwrap(), "same");
        assert_eq!(fs::read_dir(base.join("other")).unwrap().count(), 1);
        assert_eq!(fs::metadata(base.join("other/file")).unwrap().permissions().mode() & 0o777, 0o644);
        // Links of the container itself work.
        assert!(disk.write("etc/own", "new", Some(0o600), None));
        assert_eq!(fs::read_to_string(root.join("etc/real")).unwrap(), "new");
        assert_eq!(disk.read("etc/own").as_deref(), Some("new"));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn files_directories_and_links() {
        let root = std::env::temp_dir().join(format!("timely-inside-{}", crate::auth::random_hex(4)));
        fs::create_dir_all(root.join("etc/net")).unwrap();
        fs::write(root.join("etc/real"), "x").unwrap();
        let disk = Inside::open(&root).unwrap();
        let fifo = std::ffi::CString::new(root.join("etc/fifo").to_str().unwrap()).unwrap();
        unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) };
        assert_eq!((disk.read("etc/fifo"), disk.write("etc/fifo", "x", None, None)), (None, false));
        assert!(disk.is_dir("etc/net") && !disk.is_dir("etc/real"));
        assert!(disk.make_dirs("root/.ssh", Some(0o700)) && disk.make_dirs("root/.ssh", None));
        assert_eq!(fs::metadata(root.join("root/.ssh")).unwrap().permissions().mode() & 0o777, 0o700);
        assert!(!disk.make_dirs("etc/real/x", None));
        disk.link("etc/net", "l", "../real");
        disk.link("etc/net", "l", "../real");
        assert_eq!(fs::read_to_string(root.join("etc/net/l")).unwrap(), "x");
        disk.remove("etc/net", "l");
        assert!(root.join("etc/real").exists() && disk.list("etc/net").is_empty());
        assert!(disk.write("etc/net/a", "1", None, None) && disk.list("etc/net") == ["a"]);
        disk.remove_dir("etc", "net");
        assert!(!root.join("etc/net").exists());
        let _ = fs::remove_dir_all(&root);
    }
}
