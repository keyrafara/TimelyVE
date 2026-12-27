//! Files of the NAS, for the page of the panel.
//!
//! A path is relative to a root, a share or a volume, and the kernel keeps it
//! there while it opens it: nothing is checked first and opened afterwards.

use serde::{Deserialize, Serialize};
use std::ffi::CString;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::{Duration, Instant};

/// At the top of a root. Samba does not show it.
pub const TRASH: &str = ".timely-trash";
/// A file that is not complete yet, beside its place.
const PART: &str = ".timely-upload-";
const PART_LIFE: u64 = 7 * 86_400;
const GONE: &str = "This file or folder is not there any more";

pub struct Root(File);

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Entry {
    pub name: String,
    /// `dir`, `file`, or `other`: a link, a socket.
    pub kind: &'static str,
    pub size: u64,
    pub modified: i64,
    /// Where it is, for what a search finds.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Trashed {
    #[serde(default)]
    pub id: String,
    pub path: String,
    pub at: u64,
    #[serde(default)]
    pub dir: bool,
    #[serde(default)]
    pub size: u64,
}

/// What an upload is. The same file continues where it stopped.
#[derive(Debug, Clone, Deserialize)]
pub struct Upload {
    /// Of the folder.
    #[serde(default)]
    pub path: String,
    pub name: String,
    pub size: u64,
    #[serde(default)]
    pub modified: u64,
    /// Take the place of a file of this name, or get another name.
    #[serde(default)]
    pub replace: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Progress {
    pub offset: u64,
    pub done: bool,
    /// The name it got.
    pub name: String,
}

fn why() -> String {
    said(&std::io::Error::last_os_error())
}

fn said(e: &std::io::Error) -> String {
    match e.raw_os_error() {
        Some(libc::ENOENT | libc::ENOTDIR) => GONE.into(),
        Some(libc::EEXIST | libc::ENOTEMPTY) => "This name is taken already".into(),
        Some(libc::EXDEV) => "This is on another disk".into(),
        Some(libc::EINVAL) => "A folder cannot be moved into itself".into(),
        Some(libc::ENOSPC | libc::EDQUOT) => "The disk is full".into(),
        Some(libc::EROFS) => "This disk is for reading only".into(),
        _ => e.to_string(),
    }
}

/// A name for something new.
pub fn check_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name == "." || name == ".." || name.len() > 255 || name.contains('/') || name.chars().any(char::is_control) || name == TRASH || name.starts_with(PART) {
        return Err("This name cannot be used".into());
    }
    Ok(())
}

fn c(name: &str) -> Result<CString, String> {
    CString::new(name).map_err(|_| "This name cannot be used".to_string())
}

/// The folder and the name in it.
fn split(path: &str) -> Result<(&str, &str), String> {
    let path = path.trim_end_matches('/');
    let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
    check_name(name).map_err(|_| GONE.to_string())?;
    Ok((dir, name))
}

fn hidden(path: &str) -> bool {
    path.split('/').any(|p| p == TRASH || p.starts_with(PART))
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn by_number(dir: &File) -> std::path::PathBuf {
    format!("/proc/self/fd/{}", dir.as_raw_fd()).into()
}

/// `web.txt`, `web (1).txt`, …
fn other_name(name: &str, n: u32) -> String {
    let (stem, end) = name.rsplit_once('.').filter(|(s, e)| !s.is_empty() && e.len() < 12).map_or((name, String::new()), |(s, e)| (s, format!(".{e}")));
    let cut = stem.char_indices().map(|(i, _)| i).take_while(|i| *i <= 230usize.saturating_sub(end.len())).last().unwrap_or(0);
    let stem = if stem.len() + end.len() > 240 { &stem[..cut] } else { stem };
    format!("{stem} ({n}){end}")
}

fn move_to(from: &File, name: &str, to: &File, new: &str, replace: bool) -> std::io::Result<()> {
    let bad = |_| std::io::Error::from_raw_os_error(libc::EINVAL);
    let (name, new) = (c(name).map_err(bad)?, c(new).map_err(bad)?);
    let flags = if replace { 0 } else { libc::RENAME_NOREPLACE };
    match unsafe { libc::renameat2(from.as_raw_fd(), name.as_ptr(), to.as_raw_fd(), new.as_ptr(), flags) } {
        0 => Ok(()),
        _ => Err(std::io::Error::last_os_error()),
    }
}

/// Moves it, under another name when this one is taken. Says which.
fn move_free(from: &File, name: &str, to: &File, new: &str) -> Result<String, String> {
    for n in 0..1000 {
        let as_ = if n == 0 { new.to_string() } else { other_name(new, n) };
        match move_to(from, name, to, &as_, false) {
            Ok(()) => return Ok(as_),
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {}
            Err(e) => return Err(said(&e)),
        }
    }
    Err("This name is taken already".into())
}

/// New things belong to whom the folder belongs.
fn like_folder(file: &File, folder: &File, is_dir: bool) {
    let Ok(m) = folder.metadata() else { return };
    unsafe {
        libc::fchown(file.as_raw_fd(), m.uid(), m.gid());
        libc::fchmod(file.as_raw_fd(), if is_dir { m.mode() & 0o3777 } else { (m.mode() & 0o666) | 0o600 });
    }
}

impl Root {
    pub fn open(root: &Path) -> Result<Self, String> {
        std::fs::OpenOptions::new().read(true).custom_flags(libc::O_PATH | libc::O_DIRECTORY).open(root).map(Self).map_err(|e| said(&e))
    }

    fn open_at(&self, path: &str, flags: i32, mode: u32) -> Result<File, String> {
        let path = path.trim_matches('/');
        let path = c(if path.is_empty() { "." } else { path })?;
        let mut how: libc::open_how = unsafe { std::mem::zeroed() };
        how.flags = (flags | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOCTTY) as u64;
        how.mode = u64::from(mode);
        how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_MAGICLINKS;
        let fd = unsafe { libc::syscall(libc::SYS_openat2, self.0.as_raw_fd(), path.as_ptr(), &how, std::mem::size_of::<libc::open_how>()) };
        if fd >= 0 {
            return Ok(unsafe { File::from_raw_fd(fd as i32) });
        }
        // A link that leaves the root looks like another disk to the kernel.
        Err(match std::io::Error::last_os_error() {
            e if matches!(e.raw_os_error(), Some(libc::EXDEV | libc::ELOOP)) => GONE.into(),
            e => said(&e),
        })
    }

    fn dir(&self, path: &str) -> Result<File, String> {
        if hidden(path) {
            return Err(GONE.into());
        }
        self.open_at(path, libc::O_RDONLY | libc::O_DIRECTORY, 0)
    }

    pub fn list(&self, path: &str) -> Result<Vec<Entry>, String> {
        let dir = self.dir(path)?;
        let mut out: Vec<Entry> = std::fs::read_dir(by_number(&dir))
            .map_err(|e| said(&e))?
            .flatten()
            .filter_map(|e| {
                let (name, m) = (e.file_name().into_string().ok()?, e.metadata().ok()?);
                if name.starts_with(PART) && now().saturating_sub(m.mtime().max(0) as u64) > PART_LIFE {
                    let _ = std::fs::remove_file(e.path());
                }
                (!hidden(&name)).then(|| entry(name, &m, String::new()))
            })
            .take(20_000)
            .collect();
        out.sort_by_cached_key(|e| (e.kind != "dir", e.name.to_lowercase()));
        Ok(out)
    }

    /// Names that contain the text, in this folder and those in it.
    pub fn search(&self, path: &str, text: &str) -> Result<Vec<Entry>, String> {
        let (text, end) = (text.trim().to_lowercase(), Instant::now() + Duration::from_secs(8));
        let (mut out, mut next) = (Vec::new(), vec![path.trim_matches('/').to_string()]);
        while let Some(at) = next.pop() {
            let Ok(dir) = self.dir(&at) else { continue };
            for e in std::fs::read_dir(by_number(&dir)).into_iter().flatten().flatten() {
                let Ok(name) = e.file_name().into_string() else { continue };
                let Ok(m) = e.metadata() else { continue };
                if hidden(&name) {
                    continue;
                }
                let whole = if at.is_empty() { name.clone() } else { format!("{at}/{name}") };
                if m.is_dir() && next.len() < 100_000 {
                    next.push(whole.clone());
                }
                if name.to_lowercase().contains(&text) {
                    out.push(entry(name, &m, whole));
                }
            }
            if out.len() >= 300 || Instant::now() > end {
                break;
            }
        }
        out.sort_by_cached_key(|e| (e.kind != "dir", e.path.to_lowercase()));
        out.truncate(300);
        Ok(out)
    }

    pub fn make_dir(&self, path: &str, name: &str) -> Result<(), String> {
        check_name(name)?;
        let dir = self.dir(path)?;
        let c_name = c(name)?;
        if unsafe { libc::mkdirat(dir.as_raw_fd(), c_name.as_ptr(), 0o700) } != 0 {
            return Err(why());
        }
        let new = child(&dir, name, libc::O_RDONLY | libc::O_DIRECTORY)?;
        like_folder(&new, &dir, true);
        Ok(())
    }

    pub fn rename(&self, path: &str, new: &str) -> Result<(), String> {
        check_name(new)?;
        let (at, name) = split(path)?;
        let dir = self.dir(at)?;
        move_to(&dir, name, &dir, new, false).map_err(|e| said(&e))
    }

    /// Into another folder of this root.
    pub fn move_into(&self, path: &str, to: &str) -> Result<(), String> {
        let (at, name) = split(path)?;
        move_to(&self.dir(at)?, name, &self.dir(to)?, name, false).map_err(|e| said(&e))
    }

    /// Opens a file for reading, and says how big it is.
    pub fn read_file(&self, path: &str) -> Result<(File, u64), String> {
        if hidden(path) {
            return Err(GONE.into());
        }
        let file = self.open_at(path, libc::O_RDONLY, 0)?;
        let m = file.metadata().map_err(|e| said(&e))?;
        if !m.is_file() {
            return Err("This is not a file".into());
        }
        Ok((file, m.len()))
    }

    // --- Trash ---

    fn trash_dir(&self, make: bool) -> Result<File, String> {
        let name = c(TRASH)?;
        let top = self.open_at("", libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
        if make && unsafe { libc::mkdirat(top.as_raw_fd(), name.as_ptr(), 0o700) } != 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST) {
            return Err(why());
        }
        let dir = child(&top, TRASH, libc::O_RDONLY | libc::O_DIRECTORY)?;
        // Somebody else may have made it before.
        let m = dir.metadata().map_err(|e| said(&e))?;
        let me = unsafe { libc::geteuid() };
        if m.uid() != me || m.mode() & 0o077 != 0 {
            unsafe {
                libc::fchown(dir.as_raw_fd(), me, u32::MAX);
                libc::fchmod(dir.as_raw_fd(), 0o700);
            }
        }
        Ok(dir)
    }

    pub fn to_trash(&self, path: &str) -> Result<(), String> {
        let (at, name) = split(path)?;
        let (from, trash) = (self.dir(at)?, self.trash_dir(true)?);
        let m = std::fs::symlink_metadata(by_number(&from).join(name)).map_err(|e| said(&e))?;
        let id = format!("{}-{}", now(), crate::auth::random_hex(4));
        let note = Trashed { id: String::new(), path: path.trim_matches('/').into(), at: now(), dir: m.is_dir(), size: if m.is_file() { m.len() } else { 0 } };
        let file = format!("{id}.json");
        std::fs::write(by_number(&trash).join(&file), serde_json::to_vec(&note).map_err(|e| e.to_string())?).map_err(|e| said(&e))?;
        move_to(&from, name, &trash, &id, false).map_err(|e| {
            let _ = std::fs::remove_file(by_number(&trash).join(&file));
            said(&e)
        })
    }

    pub fn trash(&self) -> Vec<Trashed> {
        let Ok(dir) = self.trash_dir(false) else { return Vec::new() };
        let mut all: Vec<Trashed> = std::fs::read_dir(by_number(&dir))
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok()?.strip_suffix(".json").map(str::to_string))
            .filter_map(|id| note(&dir, &id).ok())
            .collect();
        all.sort_by(|a, b| b.at.cmp(&a.at).then(a.path.cmp(&b.path)));
        all
    }

    /// Back to where it was. Says the name it has there.
    pub fn restore(&self, id: &str) -> Result<String, String> {
        let trash = self.trash_dir(false)?;
        let old = note(&trash, id)?;
        let (at, name) = split(&old.path)?;
        let mut done = String::new();
        for part in at.split('/').filter(|p| !p.is_empty()) {
            let next = if done.is_empty() { part.to_string() } else { format!("{done}/{part}") };
            if self.dir(&next).is_err() {
                self.make_dir(&done, part)?;
            }
            done = next;
        }
        let new = move_free(&trash, id, &self.dir(&done)?, name)?;
        let _ = std::fs::remove_file(by_number(&trash).join(format!("{id}.json")));
        Ok(if done.is_empty() { new } else { format!("{done}/{new}") })
    }

    /// For good.
    pub fn delete_trashed(&self, id: &str) -> Result<(), String> {
        let trash = self.trash_dir(false)?;
        note(&trash, id)?;
        let what = by_number(&trash).join(id);
        let gone = if std::fs::symlink_metadata(&what).is_ok_and(|m| m.is_dir()) { std::fs::remove_dir_all(&what) } else { std::fs::remove_file(&what) };
        match gone {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(said(&e)),
            _ => {}
        }
        std::fs::remove_file(by_number(&trash).join(format!("{id}.json"))).map_err(|e| said(&e))
    }

    // --- Uploads ---

    /// How much of it is here already.
    pub fn upload_offset(&self, up: &Upload) -> Result<Progress, String> {
        check_name(&up.name)?;
        let dir = self.dir(&up.path)?;
        let offset = child(&dir, &up.part(), libc::O_RDONLY).and_then(|f| f.metadata().map_err(|e| said(&e))).map_or(0, |m| m.len());
        let mut fs: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatvfs(dir.as_raw_fd(), &mut fs) } == 0 && (fs.f_bavail as u64).saturating_mul(fs.f_frsize as u64) < up.size.saturating_sub(offset) {
            return Err("There is not enough space on the disk for this file".into());
        }
        if up.size == 0 {
            return self.upload_part(up, 0, &[]);
        }
        Ok(Progress { offset, done: false, name: up.name.clone() })
    }

    /// The next part. An answer with another `offset` says where to go on.
    pub fn upload_part(&self, up: &Upload, offset: u64, data: &[u8]) -> Result<Progress, String> {
        check_name(&up.name)?;
        let dir = self.dir(&up.path)?;
        let part = up.part();
        let c_part = c(&part)?;
        let fd = unsafe { libc::openat(dir.as_raw_fd(), c_part.as_ptr(), libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC, 0o600) };
        if fd < 0 {
            return Err(why());
        }
        let mut file = unsafe { File::from_raw_fd(fd) };
        // Two windows with the same file.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err("This file is being uploaded already".into());
        }
        let m = file.metadata().map_err(|e| said(&e))?;
        if !m.is_file() || m.nlink() != 1 {
            return Err("This file is being uploaded already".into());
        }
        let here = m.len();
        if here != offset {
            return Ok(Progress { offset: here, done: false, name: up.name.clone() });
        }
        if here + data.len() as u64 > up.size {
            let _ = std::fs::remove_file(by_number(&dir).join(&part));
            return Err("The file changed while it was uploaded. Start again".into());
        }
        file.seek(SeekFrom::Start(here)).and_then(|_| file.write_all(data)).map_err(|e| {
            // Half a part would be in the way of going on.
            let _ = file.set_len(here);
            said(&e)
        })?;
        let offset = here + data.len() as u64;
        if offset < up.size {
            return Ok(Progress { offset, done: false, name: up.name.clone() });
        }
        file.sync_all().map_err(|e| said(&e))?;
        like_folder(&file, &dir, false);
        if up.modified > 0 {
            let time = libc::timespec { tv_sec: (up.modified / 1000) as libc::time_t, tv_nsec: 0 };
            unsafe { libc::futimens(file.as_raw_fd(), [time, time].as_ptr()) };
        }
        let is_file = std::fs::symlink_metadata(by_number(&dir).join(&up.name)).is_ok_and(|m| m.is_file());
        let name = if up.replace && is_file {
            move_to(&dir, &part, &dir, &up.name, true).map_err(|e| said(&e))?;
            up.name.clone()
        } else {
            move_free(&dir, &part, &dir, &up.name)?
        };
        Ok(Progress { offset, done: true, name })
    }

    pub fn cancel_upload(&self, up: &Upload) -> Result<(), String> {
        let dir = self.dir(&up.path)?;
        let _ = std::fs::remove_file(by_number(&dir).join(up.part()));
        Ok(())
    }
}

impl Upload {
    fn part(&self) -> String {
        let hash = crate::auth::hash_secret_sha256(&format!("{}\n{}\n{}", self.name, self.size, self.modified));
        format!("{PART}{}", hash.trim_start_matches("$sha256$").chars().take(24).collect::<String>())
    }
}

fn entry(name: String, m: &std::fs::Metadata, path: String) -> Entry {
    let kind = if m.is_dir() { "dir" } else if m.is_file() { "file" } else { "other" };
    Entry { name, kind, size: if m.is_file() { m.len() } else { 0 }, modified: m.mtime(), path }
}

/// Something in a folder that is open, and never through a link.
fn child(dir: &File, name: &str, flags: i32) -> Result<File, String> {
    let name = c(name)?;
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC) };
    if fd < 0 { Err(why()) } else { Ok(unsafe { File::from_raw_fd(fd) }) }
}

fn note(trash: &File, id: &str) -> Result<Trashed, String> {
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
        return Err(GONE.into());
    }
    let mut text = String::new();
    child(trash, &format!("{id}.json"), libc::O_RDONLY)?.take(64 << 10).read_to_string(&mut text).map_err(|e| said(&e))?;
    let old: Trashed = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    Ok(Trashed { id: id.into(), ..old })
}

/// Lets a group write to everything in a folder. Owners stay, links are not
/// followed, and other disks in it are left alone.
pub fn give_to_group(folder: &Path, gid: u32) -> Result<(), String> {
    let top = File::open(folder).map_err(|e| said(&e))?;
    let disk = top.metadata().map_err(|e| said(&e))?.dev();
    let mut next = vec![top];
    let mut failed = None;
    while let Some(dir) = next.pop() {
        group_may(&dir, gid).unwrap_or_else(|e| failed = Some(e));
        for e in std::fs::read_dir(by_number(&dir)).into_iter().flatten().flatten() {
            let Ok(name) = e.file_name().into_string() else { continue };
            if hidden(&name) || !e.file_type().is_ok_and(|t| t.is_dir() || t.is_file()) {
                continue;
            }
            let Ok(file) = child(&dir, &name, libc::O_RDONLY) else { continue };
            let Ok(m) = file.metadata() else { continue };
            if m.dev() != disk {
                continue;
            }
            if m.is_dir() && next.len() < 512 {
                next.push(file);
            } else if m.is_dir() {
                // Too many open at once: this one on its own.
                give_to_group(&by_number(&file), gid).unwrap_or_else(|e| failed = Some(e));
            } else if m.is_file() {
                group_may(&file, gid).unwrap_or_else(|e| failed = Some(e));
            }
        }
    }
    failed.map_or(Ok(()), Err)
}

fn group_may(file: &File, gid: u32) -> Result<(), String> {
    let m = file.metadata().map_err(|e| said(&e))?;
    let more = if m.is_dir() { 0o2070 } else if m.mode() & 0o100 != 0 { 0o070 } else { 0o060 };
    let ok = unsafe { libc::fchown(file.as_raw_fd(), u32::MAX, gid) == 0 && libc::fchmod(file.as_raw_fd(), (m.mode() & 0o1777) | more) == 0 };
    if ok { Ok(()) } else { Err(why()) }
}

#[derive(Debug, Clone, Serialize)]
pub struct Place {
    /// `share:media`, `pool:data` or `disk:backup`.
    pub id: String,
    pub kind: &'static str,
    pub name: String,
    pub path: String,
    pub free: u64,
    pub total: u64,
}

/// Shares, and the volumes that are no part of the system.
pub fn places() -> Vec<Place> {
    let mut all: Vec<(&str, String, String)> = crate::smb::list_shares().into_iter().map(|s| ("share", s.name, s.path)).collect();
    let pools = crate::storage_pools::list_pools();
    all.extend(pools.iter().filter(|p| p.enabled && p.problem.is_empty() && p.mountpoint.starts_with('/')).map(|p| ("pool", p.id.clone(), p.mountpoint.clone())));
    let disks = std::fs::read_dir("/mnt/timely-disks").into_iter().flatten().flatten().filter_map(|e| Some((e.file_name().into_string().ok()?, e.path().to_string_lossy().into_owned())));
    all.extend(disks.filter(|(_, path)| !pools.iter().any(|p| p.mountpoint == *path)).map(|(name, path)| ("disk", name, path)));
    all.into_iter()
        .filter(|(_, _, path)| !crate::smb::is_forbidden_smb_path(path))
        .filter_map(|(kind, name, path)| {
            let dir = File::open(&path).ok().filter(|d| d.metadata().is_ok_and(|m| m.is_dir()))?;
            let mut fs: libc::statvfs = unsafe { std::mem::zeroed() };
            unsafe { libc::fstatvfs(dir.as_raw_fd(), &mut fs) };
            let block = fs.f_frsize as u64;
            Some(Place { id: format!("{kind}:{name}"), kind, name, path, free: fs.f_bavail as u64 * block, total: fs.f_blocks as u64 * block })
        })
        .collect()
}

pub fn place(id: &str) -> Result<Root, String> {
    let place = places().into_iter().find(|p| p.id == id).ok_or("This share or volume is not there any more")?;
    Root::open(Path::new(&place.path))
}

/// How the browser gets a file: its type, and whether it may show it. What can
/// carry a program, like HTML and SVG, is text or a download.
pub fn shown_as(name: &str) -> Option<&'static str> {
    let end = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase())?;
    Some(match end.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" | "jfif" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "bmp" => "image/bmp",
        "mp4" | "m4v" | "mov" => "video/mp4",
        "webm" => "video/webm",
        "ogv" => "video/ogg",
        "mkv" => "video/x-matroska",
        "mp3" => "audio/mpeg",
        "m4a" | "aac" => "audio/mp4",
        "ogg" | "oga" | "opus" => "audio/ogg",
        "wav" => "audio/wav",
        "flac" => "audio/flac",
        "pdf" => "application/pdf",
        "txt" | "md" | "log" | "csv" | "json" | "xml" | "yml" | "yaml" | "ini" | "conf" | "cfg" | "toml" | "sh" | "bash" | "py" | "js" | "ts" | "css" | "html" | "htm" | "svg" | "rs" | "go" | "c" | "h" | "cpp" | "java" | "php" | "sql" | "srt" | "vtt" | "env" | "service" | "diff" | "patch" => "text/plain; charset=utf-8",
        _ => return None,
    })
}

/// `bytes=0-99`, of a file of this size: first and last byte.
pub fn range_of(header: &str, size: u64) -> Option<(u64, u64)> {
    let (from, to) = header.trim().strip_prefix("bytes=")?.split_once('-')?;
    let (from, to) = (from.trim(), to.trim());
    if size == 0 || to.contains(',') {
        return None;
    }
    let (from, to) = match (from.is_empty(), to.is_empty()) {
        (true, true) => return None,
        (true, false) => (size.saturating_sub(to.parse().ok()?), size - 1),
        (false, true) => (from.parse().ok()?, size - 1),
        (false, false) => (from.parse().ok()?, to.parse::<u64>().ok()?.min(size - 1)),
    };
    (from <= to && from < size).then_some((from, to))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn place() -> (std::path::PathBuf, Root) {
        let base = std::env::temp_dir().join(format!("timely-nas-{}", crate::auth::random_hex(6)));
        fs::create_dir_all(base.join("root/a/b")).unwrap();
        fs::create_dir_all(base.join("out")).unwrap();
        fs::write(base.join("out/secret"), "same").unwrap();
        let root = Root::open(&base.join("root")).unwrap();
        (base, root)
    }

    fn up(name: &str, size: u64) -> Upload {
        Upload { path: "a".into(), name: name.into(), size, modified: 0, replace: false }
    }

    #[test]
    fn paths_never_leave_the_root() {
        let (base, root) = place();
        symlink(base.join("out"), base.join("root/abs")).unwrap();
        symlink("../out", base.join("root/rel")).unwrap();
        symlink("a", base.join("root/own")).unwrap();
        symlink(base.join("out/secret"), base.join("root/a/file")).unwrap();
        for path in ["abs", "rel", "../out", "a/../../out", "/../out"] {
            assert!(root.list(path).is_err(), "{path}");
            assert!(root.read_file(&format!("{path}/secret")).is_err(), "{path}");
            assert!(root.make_dir(path, "x").is_err() && root.move_into("a/b", path).is_err());
            assert!(root.upload_part(&Upload { path: path.into(), ..up("x", 1) }, 0, b"y").is_err());
            assert!(root.to_trash(&format!("{path}/secret")).is_err());
        }
        assert!(root.read_file("a/file").is_err());
        assert!(root.list("own").is_ok(), "a link that stays inside");
        // The link goes, not what it points to.
        root.to_trash("a/file").unwrap();
        root.to_trash("abs").unwrap();
        for t in root.trash() {
            root.delete_trashed(&t.id).unwrap();
        }
        for name in ["..", ".", "", "a/b", "x\ny", TRASH] {
            assert!(root.make_dir("", name).is_err() && root.rename("a/b", name).is_err(), "{name:?}");
        }
        assert_eq!(fs::read_to_string(base.join("out/secret")).unwrap(), "same");
        assert_eq!(fs::read_dir(base.join("out")).unwrap().count(), 1);
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn upload_goes_on_where_it_stopped() {
        let (base, root) = place();
        let u = up("film.mp4", 10);
        assert_eq!(root.upload_offset(&u).unwrap().offset, 0);
        assert_eq!(root.upload_part(&u, 0, b"01234").unwrap(), Progress { offset: 5, done: false, name: "film.mp4".into() });
        assert!(root.list("a").unwrap().iter().all(|e| e.name == "b"), "not shown before it is complete");
        // The answer got lost: the same part again, and one too far.
        assert_eq!(root.upload_part(&u, 0, b"01234").unwrap().offset, 5);
        assert_eq!(root.upload_part(&u, 8, b"89").unwrap().offset, 5);
        assert_eq!(root.upload_offset(&u).unwrap().offset, 5);
        assert!(root.upload_part(&u, 5, b"56789").unwrap().done);
        assert_eq!(fs::read_to_string(base.join("root/a/film.mp4")).unwrap(), "0123456789");
        // Another one of that name does not take its place, unless it is told to.
        assert_eq!(root.upload_part(&up("film.mp4", 1), 0, b"x").unwrap().name, "film (1).mp4");
        assert!(root.upload_part(&Upload { replace: true, ..up("film.mp4", 1) }, 0, b"y").unwrap().done);
        assert_eq!(fs::read_to_string(base.join("root/a/film.mp4")).unwrap(), "y");
        assert!(root.upload_part(&up("big", 2), 0, b"xyz").is_err());
        assert!(root.upload_offset(&up("empty", 0)).unwrap().done);
        assert!(root.upload_offset(&up("huge", u64::MAX / 2)).is_err());
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn trash_and_back() {
        let (base, root) = place();
        fs::write(base.join("root/a/b/note.txt"), "one").unwrap();
        root.to_trash("a/b/note.txt").unwrap();
        assert!(root.read_file("a/b/note.txt").is_err() && root.list(TRASH).is_err());
        assert_eq!(fs::metadata(base.join("root").join(TRASH)).unwrap().permissions().mode() & 0o777, 0o700);
        fs::write(base.join("root/a/b/note.txt"), "two").unwrap();
        let t = root.trash();
        assert_eq!((t.len(), t[0].path.as_str(), t[0].size), (1, "a/b/note.txt", 3));
        assert_eq!(root.restore(&t[0].id).unwrap(), "a/b/note (1).txt");
        root.to_trash("a").unwrap();
        let id = root.trash()[0].id.clone();
        assert!(root.restore("../a").is_err() && root.delete_trashed("").is_err());
        assert_eq!(root.restore(&id).unwrap(), "a");
        assert_eq!(root.list("a/b").unwrap().len(), 2);
        root.to_trash("a/b").unwrap();
        root.to_trash("a").unwrap();
        // The folder it was in is gone too.
        let id = root.trash().into_iter().find(|t| t.path == "a/b").unwrap().id;
        assert_eq!(root.restore(&id).unwrap(), "a/b");
        assert!(root.search("", "NOTE").unwrap().iter().all(|e| e.path.starts_with("a/b/")) && root.search("", "note").unwrap().len() == 2);
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn names_and_moving() {
        let (base, root) = place();
        assert_eq!(other_name("a.tar", 2), "a (2).tar");
        assert_eq!((other_name(".env", 1).as_str(), other_name("Makefile", 1).as_str()), (".env (1)", "Makefile (1)"));
        assert!(other_name(&"ä".repeat(127), 1).len() < 256);
        root.make_dir("a", "c").unwrap();
        assert!(root.make_dir("a", "c").is_err() && root.rename("a/b", "c").is_err());
        assert!(root.move_into("a", "a/b").is_err(), "into itself");
        root.move_into("a/b", "a/c").unwrap();
        assert_eq!(root.list("a/c").unwrap()[0].name, "b");
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn the_group_gets_in_and_owners_stay() {
        let (base, _) = place();
        let f = base.join("root/a/f");
        fs::write(&f, "x").unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o4640)).unwrap();
        fs::set_permissions(base.join("out/secret"), fs::Permissions::from_mode(0o600)).unwrap();
        symlink(base.join("out"), base.join("root/a/link")).unwrap();
        let owner = fs::metadata(&f).unwrap();
        give_to_group(&base.join("root"), owner.gid()).unwrap();
        let after = fs::metadata(&f).unwrap();
        assert_eq!((after.mode() & 0o7777, after.uid()), (0o660, owner.uid()));
        assert_eq!(fs::metadata(base.join("root/a/b")).unwrap().mode() & 0o2070, 0o2070);
        assert_eq!(fs::metadata(base.join("out/secret")).unwrap().mode() & 0o777, 0o600, "not through a link");
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn what_a_browser_may_show() {
        for program in ["a.html", "A.SVG", "x.htm", "x.js", "x.xml"] {
            assert_eq!(shown_as(program), Some("text/plain; charset=utf-8"), "{program}");
        }
        assert_eq!(shown_as("x.xhtml"), None);
        assert_eq!((shown_as("a.PNG"), shown_as("noend"), shown_as("a.exe")), (Some("image/png"), None, None));
        assert_eq!(range_of("bytes=0-", 10), Some((0, 9)));
        assert_eq!(range_of("bytes=5-100", 10), Some((5, 9)));
        assert_eq!(range_of("bytes=-3", 10), Some((7, 9)));
        for bad in ["bytes=10-", "bytes=5-4", "bytes=-", "bytes=0-1,3-4", "x", "bytes=a-b"] {
            assert_eq!(range_of(bad, 10), None, "{bad}");
        }
        assert_eq!(range_of("bytes=0-", 0), None);
    }
}
