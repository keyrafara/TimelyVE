//! How much disk can still be given to guests.
//!
//! Disks of guests are sparse: a new one takes almost nothing, and grows while
//! it is filled. What counts is what is free now, without what the disks that
//! are there may still take. When the disk of the host is full, writing fails
//! in all guests on it.

use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::Duration;

use crate::storage_pools::{file_roots, in_time, root_of, FileRoot};

const GIB: u64 = 1 << 30;

/// What is being written or gets bigger at this moment: where, and how much.
static GROWING: Mutex<Vec<(u64, PathBuf, u64)>> = Mutex::new(Vec::new());

/// Held from looking at the space until what is taken of it is written down.
static TAKING: Mutex<()> = Mutex::new(());

pub fn one_at_a_time() -> std::sync::MutexGuard<'static, ()> {
    TAKING.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Space {
    free: u64,
    /// Stays free, also for the host itself.
    keep: u64,
    /// What the disks that are there may still take.
    promised: u64,
    /// Taken at this moment, by [`Growing`].
    taking: u64,
    /// Name and full size of the disks.
    disks: HashMap<String, u64>,
}

impl Space {
    /// Bytes that can still be given out. `more`: promised, but not to be seen
    /// on the disk yet.
    pub fn left(&self, more: u64) -> u64 {
        self.free.saturating_sub(self.keep).saturating_sub(self.promised).saturating_sub(self.taking).saturating_sub(more)
    }

    /// What a disk of this name may still take that is not counted: all of it
    /// while it is not there, nothing once it has its size.
    pub fn missing_of(&self, disk: &str, size_gb: u64) -> u64 {
        size_gb.saturating_mul(GIB).saturating_sub(self.disks.get(disk).copied().unwrap_or(0))
    }

    /// A file that stays. `freed`: bytes that go when it is there, but not
    /// before.
    fn holds_file(&self, bytes: u64, freed: u64, more: u64) -> bool {
        let real = self.free.saturating_sub(self.taking).saturating_sub(self.keep);
        // What is promised above what there is must not hide behind a zero.
        let taken = self.promised.saturating_add(more).saturating_add(bytes);
        real >= bytes && taken <= real.saturating_add(freed)
    }

    /// Something that takes the place of what is there: for a moment there are
    /// both, and that is what the space that is kept is for.
    fn holds_for_now(&self, bytes: u64) -> bool {
        self.free.saturating_sub(self.taking) >= bytes.saturating_add(GIB)
    }

    /// Whether `want_gb` fit besides `more` bytes.
    pub fn require(&self, want_gb: u64, more: u64) -> Result<(), String> {
        let left = self.left(more);
        if want_gb.saturating_mul(GIB) > left {
            return Err(format!("Not enough space on the storage of this host: {} GiB can still be given out, {want_gb} are needed", left / GIB));
        }
        Ok(())
    }
}

/// Full size of an image and what it takes now.
fn size_of(path: &Path) -> Option<(u64, u64)> {
    let m = fs::symlink_metadata(path).ok().filter(|m| m.is_file())?;
    let mut head = [0u8; 32];
    let is_qcow2 = fs::File::open(path).and_then(|mut f| f.read_exact(&mut head)).is_ok() && head.starts_with(b"QFI\xfb");
    let full = if is_qcow2 { u64::from_be_bytes(head[24..32].try_into().ok()?) } else { m.len() };
    Some((full, m.blocks().saturating_mul(512)))
}

/// `zfs list -Hp -o type,refquota,volsize,refreservation,referenced`
fn promised_by_zfs(list: &str) -> u64 {
    list.lines()
        .filter_map(|l| {
            let c: Vec<&str> = l.split_whitespace().collect();
            let n = |i: usize| c.get(i).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
            match *c.first()? {
                "filesystem" => Some(n(1).saturating_sub(n(4))),
                // Reserved ones are not free any more.
                "volume" if n(3) < n(2) => Some(n(2).saturating_sub(n(4))),
                _ => None,
            }
        })
        .fold(0, u64::saturating_add)
}

/// The folder of the disks, which may be a mount of its own.
fn disks_dir(root: &FileRoot) -> PathBuf {
    let images = root.path.join("images");
    if images.is_dir() { images } else { root.path.clone() }
}

fn read(at: &FileRoot, others: &[FileRoot]) -> Option<Space> {
    let c = std::ffi::CString::new(disks_dir(at).to_str()?).ok()?;
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
        return None;
    }
    let block = s.f_frsize as u64;
    let mut out = Space {
        free: (s.f_bavail as u64).saturating_mul(block),
        keep: ((s.f_blocks as u64).saturating_mul(block) / 20).max(2 * GIB),
        ..Default::default()
    };
    let disk = fs::metadata(disks_dir(at)).ok()?.dev();
    // Other storages may be folders on the same disk.
    let same = others.iter().filter(|o| o.path != at.path && !o.network && fs::metadata(disks_dir(o)).is_ok_and(|m| m.dev() == disk));
    for root in std::iter::once(at).chain(same) {
        for file in fs::read_dir(root.path.join("images")).into_iter().flatten().flatten() {
            let Some((full, now)) = size_of(&file.path()) else { continue };
            out.promised = out.promised.saturating_add(full.saturating_sub(now));
            if root.path == at.path {
                out.disks.insert(file.file_name().to_string_lossy().into_owned(), full);
            }
        }
    }
    if let Some(dataset) = &at.zfs {
        let list = Command::new("zfs").args(["list", "-Hp", "-r", "-t", "filesystem,volume", "-o", "type,refquota,volsize,refreservation,referenced", dataset]).output().ok()?;
        out.promised = out.promised.saturating_add(promised_by_zfs(&String::from_utf8_lossy(&list.stdout)));
    }
    Some(out)
}

fn look_at(root: FileRoot, limit: Duration) -> Option<Space> {
    let growing: u64 = GROWING.lock().unwrap_or_else(|e| e.into_inner()).iter().filter(|(_, path, _)| *path == root.path).map(|(_, _, bytes)| bytes).sum();
    let key = format!("space:{}", root.path.display());
    let mut found = in_time(&key, limit, move || read(&root, &file_roots()))?;
    found.taking = growing;
    Some(found)
}

/// Of a storage, or `None` when it does not answer in that time.
pub fn look(storage: &str, limit: Duration) -> Option<Space> {
    crate::storage_pools::require_mounted(Some(storage)).ok()?;
    look_at(file_roots().into_iter().find(|r| r.id == storage)?, limit)
}

/// For something that is to be written there.
pub fn look_before_writing(storage: &str) -> Result<Space, String> {
    look(storage, Duration::from_secs(10)).ok_or_else(|| SILENT.to_string())
}

/// Room for something that is being written. It counts until this goes.
#[derive(Debug)]
pub struct Growing(u64);

impl Drop for Growing {
    fn drop(&mut self) {
        GROWING.lock().unwrap_or_else(|e| e.into_inner()).retain(|(id, _, _)| *id != self.0);
    }
}

const SILENT: &str = "The storage of this host does not answer now. Try again later";

/// `fits` gets the name of the storage as well.
fn take(root: FileRoot, bytes: u64, fits: impl FnOnce(&str, &Space) -> Result<(), String>) -> Result<Growing, String> {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let (path, id) = (root.path.clone(), root.id.clone());
    let space = look_at(root, Duration::from_secs(10)).ok_or(SILENT)?;
    fits(&id, &space)?;
    let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    GROWING.lock().unwrap_or_else(|e| e.into_inner()).push((id, path, bytes));
    Ok(Growing(id))
}

/// `disk`: the path of a disk that is to get `by_gb` more. `more`: bytes that
/// are promised on this storage and not to be seen there yet.
pub fn grow(disk: &str, by_gb: u64, more: impl FnOnce(&str, &Space) -> u64) -> Result<Option<Growing>, String> {
    if by_gb == 0 {
        return Ok(None);
    }
    let root = root_of(disk).ok_or(SILENT)?;
    take(root, by_gb.saturating_mul(GIB), |id, space| space.require(by_gb, more(id, space))).map(Some)
}

/// For a file of about `bytes` that stays on a storage, like a backup.
/// `freed`: bytes that go as soon as it is there.
pub fn for_file(storage: &str, bytes: u64, freed: u64, more: impl FnOnce(&Space) -> u64) -> Result<Growing, String> {
    let _one = one_at_a_time();
    crate::storage_pools::require_mounted(Some(storage))?;
    let root = file_roots().into_iter().find(|r| r.id == storage).ok_or(SILENT)?;
    take(root, bytes, |_, space| if space.holds_file(bytes, freed, more(space)) { Ok(()) } else { Err(NO_ROOM.into()) })
}

pub const NO_ROOM: &str = "There is not enough space on the storage of this host now";

/// For a disk that is made anew beside the old one, which goes afterwards.
pub fn for_now(disk: &str, bytes: u64) -> Result<Growing, String> {
    let _one = one_at_a_time();
    take(root_of(disk).ok_or(SILENT)?, bytes, |_, space| if space.holds_for_now(bytes) { Ok(()) } else { Err(NO_ROOM.into()) })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn space(free: u64, promised: u64) -> Space {
        Space { free: free * GIB, keep: 2 * GIB, promised: promised * GIB, taking: 0, disks: HashMap::from([("ct-a.raw".into(), 5 * GIB)]) }
    }

    #[test]
    fn what_is_promised_is_not_free() {
        let s = space(30, 10);
        assert_eq!(s.left(0), 18 * GIB);
        assert!(s.require(18, 0).is_ok() && s.require(19, 0).is_err() && s.require(18, 1).is_err());
        assert_eq!(space(5, 40).left(0), 0, "more promised than there is");
        assert_eq!(s.require(20, 8 * GIB).unwrap_err(), "Not enough space on the storage of this host: 10 GiB can still be given out, 20 are needed");
        // One that is being made: all of it, then what its file lacks.
        assert_eq!((s.missing_of("ct-new.raw", 7), s.missing_of("ct-a.raw", 5), s.missing_of("ct-a.raw", 8)), (7 * GIB, 0, 3 * GIB));
    }

    #[test]
    fn backups_leave_what_is_promised_alone() {
        let s = space(30, 10);
        assert!(s.holds_file(18 * GIB, 0, 0) && !s.holds_file(19 * GIB, 0, 0) && !s.holds_file(18 * GIB, 0, 1));
        // Everything is given out: only one that takes the place of another.
        let full = space(30, 28);
        assert!(!full.holds_file(GIB, 0, 0) && full.holds_file(GIB, GIB, 0));
        // More is given out than there is: not even that.
        assert!(!space(30, 60).holds_file(GIB, GIB, 0));
        assert!(!space(3, 0).holds_file(2 * GIB, 9 * GIB, 0), "both have to fit for a moment");
        // A new system may use for a moment what is kept.
        assert!(space(5, 60).holds_for_now(4 * GIB) && !space(5, 60).holds_for_now(5 * GIB));
        let busy = Space { taking: 3 * GIB, ..space(30, 10) };
        assert!(busy.left(0) == 15 * GIB && !busy.holds_file(16 * GIB, 0, 0) && !busy.holds_for_now(27 * GIB));
    }

    #[test]
    fn sparse_images_count_with_what_they_lack() {
        let dir = std::env::temp_dir().join(format!("timely-space-{}", crate::auth::random_hex(4)));
        fs::create_dir_all(dir.join("images")).unwrap();
        fs::File::create(dir.join("images/ct-a.raw")).unwrap().set_len(3 * GIB).unwrap();
        // 5 GiB for the VM, in a small file.
        let mut head = b"QFI\xfb\0\0\0\x03".to_vec();
        head.resize(24, 0);
        head.extend((5 * GIB).to_be_bytes());
        head.resize(4096, 0);
        fs::write(dir.join("images/vm-1.qcow2"), head).unwrap();
        fs::write(dir.join("images/full.raw"), vec![1u8; 1 << 20]).unwrap();
        let root = FileRoot { id: "x".into(), path: dir.clone(), network: false, zfs: None };
        let s = read(&root, &[root.clone()]).unwrap();
        assert!(s.promised > 8 * GIB - (1 << 20) && s.promised <= 8 * GIB, "{}", s.promised);
        assert_eq!((s.disks["ct-a.raw"], s.disks["vm-1.qcow2"]), (3 * GIB, 5 * GIB));
        assert!(s.keep >= 2 * GIB);
        // Another storage in a folder on the same disk has its disks there too.
        let other = dir.join("other");
        fs::create_dir_all(&other).unwrap();
        let here = FileRoot { id: "y".into(), path: other, network: false, zfs: None };
        let both = read(&here, &[here.clone(), root.clone()]).unwrap();
        assert!(both.promised == s.promised && both.disks.is_empty());
        assert_eq!(read(&here, &[FileRoot { network: true, ..root }]).unwrap().promised, 0, "not asked, it may not answer");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn datasets_count_with_what_they_may_still_take() {
        let list = "filesystem\t0\t-\t0\t98304\nfilesystem\t10737418240\t-\t0\t1073741824\nvolume\t-\t5368709120\t0\t1073741824\nvolume\t-\t5368709120\t5541068800\t57344\n";
        assert_eq!(promised_by_zfs(list), 9 * GIB + 4 * GIB);
        assert_eq!(promised_by_zfs(""), 0);
    }

    #[test]
    fn room_for_growing_counts_until_it_is_done() {
        let at = PathBuf::from("/no/such/storage");
        let sum = || GROWING.lock().unwrap().iter().filter(|(_, p, _)| *p == at).map(|(_, _, b)| b).sum::<u64>();
        GROWING.lock().unwrap().push((u64::MAX, at.clone(), GIB));
        let guard = Growing(u64::MAX);
        assert_eq!(sum(), GIB);
        drop(guard);
        assert_eq!(sum(), 0);
        assert!(grow("/x", 0, |_, _| 0).unwrap().is_none());
    }
}
