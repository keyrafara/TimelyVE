//! Backups of VMs that store only what has changed.
//!
//! The whole disk is read each time and cut into blocks. A block that has the
//! same content as in the backup before is not stored again: what counts is its
//! SHA-256, never a list of changes that somebody else keeps. So it does not
//! matter what happened to the disk in between: a crash, a snapshot that was
//! rolled back or removed, another size.
//!
//! A backup is an index, `<name>.vminc`, which says for every block of every
//! file where it is, and at most one pack in `.incremental` with the blocks that
//! were new. An index needs no other index, so any backup can be removed. A pack
//! goes when no index refers to it any more. Everything is read back and
//! compared before a backup counts as made; if an older pack turns out to be
//! damaged then, all blocks are stored again.

use crate::speed::Limit;
use ring::digest::{digest, SHA256};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub const EXT: &str = ".vminc";
const PACKS: &str = ".incremental";
const MAGIC: &[u8] = b"TIMELY-INC-1\n";
const BLOCK: usize = 1 << 20;
const ENTRY: usize = 48;
/// After this many packs everything is stored again, so that no backup depends
/// on many files, and old packs can go.
const MOST_PACKS: usize = 30;

pub fn is(name: &str) -> bool {
    name.ends_with(EXT)
}

/// A file that goes into a backup, or comes out of one.
#[derive(Debug, Clone)]
pub struct Source {
    /// As in other backups: `vms/100.json`.
    pub name: String,
    /// Disks are raw here.
    pub path: PathBuf,
    pub disk: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Member {
    name: String,
    size: u64,
    disk: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Pack {
    file: String,
    size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Header {
    block: usize,
    members: Vec<Member>,
    packs: Vec<Pack>,
    /// Blocks that were stored for this backup, and all of them.
    new_blocks: u64,
    blocks: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Place {
    pack: u32,
    len: u32,
    at: u64,
}

/// Nothing is stored for a block of zeros.
const ZEROS: Place = Place { pack: u32::MAX, len: 0, at: 0 };

type Hash = [u8; 32];

struct Index {
    header: Header,
    /// The blocks of all members, one after the other.
    entries: Vec<(Hash, Place)>,
}

fn blocks_of(size: u64) -> usize {
    size.div_ceil(BLOCK as u64) as usize
}

fn hash_of(data: &[u8]) -> Hash {
    let mut hash = [0u8; 32];
    hash.copy_from_slice(digest(&SHA256, data).as_ref());
    hash
}

impl Index {
    fn to_bytes(&self) -> Result<Vec<u8>, String> {
        let header = serde_json::to_vec(&self.header).map_err(|e| e.to_string())?;
        let mut out = Vec::with_capacity(MAGIC.len() + 8 + header.len() + self.entries.len() * ENTRY + 32);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&(header.len() as u64).to_le_bytes());
        out.extend_from_slice(&header);
        for (hash, place) in &self.entries {
            out.extend_from_slice(hash);
            out.extend_from_slice(&place.pack.to_le_bytes());
            out.extend_from_slice(&place.len.to_le_bytes());
            out.extend_from_slice(&place.at.to_le_bytes());
        }
        let sum = hash_of(&out);
        out.extend_from_slice(&sum);
        Ok(out)
    }

    fn read(path: &Path) -> Result<Self, String> {
        let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::from_bytes(&bytes).ok_or_else(|| format!("the index {} is damaged", path.file_name().unwrap_or_default().to_string_lossy()))
    }

    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (body, sum) = bytes.split_at_checked(bytes.len().checked_sub(32)?)?;
        if hash_of(body) != sum {
            return None;
        }
        let rest = body.strip_prefix(MAGIC)?;
        let (len, rest) = rest.split_first_chunk::<8>()?;
        let (header, rest) = rest.split_at_checked(usize::try_from(u64::from_le_bytes(*len)).ok()?)?;
        let header: Header = serde_json::from_slice(header).ok()?;
        let entries: Vec<(Hash, Place)> = rest
            .chunks_exact(ENTRY)
            .map(|e| {
                let number = |at: usize| u32::from_le_bytes([e[at], e[at + 1], e[at + 2], e[at + 3]]);
                let mut hash = [0u8; 32];
                hash.copy_from_slice(&e[..32]);
                (hash, Place { pack: number(32), len: number(36), at: u64::from(number(40)) | u64::from(number(44)) << 32 })
            })
            .collect();
        let plain = |name: &str| !name.is_empty() && !name.contains('/') && !name.contains("..");
        let fits = header.block == BLOCK
            && rest.len() % ENTRY == 0
            && header.members.iter().map(|m| blocks_of(m.size)).sum::<usize>() == entries.len()
            && header.members.iter().all(|m| !m.name.starts_with('/') && !m.name.split('/').any(|part| part == ".." || part.is_empty()))
            && header.packs.iter().all(|p| plain(&p.file))
            && entries.iter().all(|(_, p)| *p == ZEROS || (p.pack as usize) < header.packs.len());
        fits.then_some(Self { header, entries })
    }

    /// The blocks of a member of this name.
    fn blocks(&self, name: &str) -> &[(Hash, Place)] {
        let mut at = 0;
        for member in &self.header.members {
            let count = blocks_of(member.size);
            if member.name == name {
                return &self.entries[at..at + count];
            }
            at += count;
        }
        &[]
    }
}

/// Held while blocks are looked up and stored, so that no pack is removed that
/// is about to be used. Several backups can be made at the same time.
fn in_use(dir: &Path, alone: bool) -> Option<fs::File> {
    let packs = dir.join(PACKS);
    fs::create_dir_all(&packs).ok()?;
    let file = fs::OpenOptions::new().create(true).append(true).open(packs.join("lock")).ok()?;
    if alone {
        return file.try_lock().is_ok().then_some(file);
    }
    file.lock_shared().ok().map(|()| file)
}

/// Writes the new blocks. What is not finished goes away again.
struct Writer {
    path: PathBuf,
    file: Option<std::io::BufWriter<fs::File>>,
    at: u64,
}

impl Writer {
    fn new(path: PathBuf) -> Self {
        Self { path, file: None, at: 0 }
    }

    fn part(&self) -> PathBuf {
        self.path.with_extension("part")
    }

    fn add(&mut self, data: &[u8]) -> Result<Place, String> {
        let failed = |e: std::io::Error| format!("the new blocks cannot be written: {e}");
        if self.file.is_none() {
            let mut options = fs::OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            self.file = Some(std::io::BufWriter::with_capacity(BLOCK, options.open(self.part()).map_err(failed)?));
        }
        let packed = zstd::bulk::compress(data, 3).map_err(failed)?;
        let place = Place { pack: 0, len: packed.len() as u32, at: self.at };
        if let Some(file) = &mut self.file {
            file.write_all(&packed).map_err(failed)?;
        }
        self.at += packed.len() as u64;
        Ok(place)
    }

    /// On the disk, before anything refers to it.
    fn finish(mut self) -> Result<u64, String> {
        let failed = |e: std::io::Error| format!("the new blocks cannot be written: {e}");
        if let Some(file) = self.file.take() {
            let written = file.into_inner().map_err(|e| failed(e.into_error())).and_then(|f| f.sync_all().map_err(failed));
            let moved = written.and_then(|()| fs::rename(self.part(), &self.path).map_err(failed));
            if let Err(e) = moved {
                let _ = fs::remove_file(self.part());
                return Err(e);
            }
            if let Some(dir) = self.path.parent() {
                let _ = fs::File::open(dir).and_then(|d| d.sync_all());
            }
        }
        Ok(self.at)
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        if self.file.take().is_some() {
            let _ = fs::remove_file(self.part());
        }
    }
}

/// The next block, less at the end of the file only.
fn read_block(file: &mut fs::File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

/// Whether nothing was ever written to this part of the file.
fn is_hole(file: &fs::File, at: u64, len: u64) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let next = unsafe { libc::lseek(file.as_raw_fd(), at as libc::off_t, libc::SEEK_DATA) };
        if next < 0 {
            return std::io::Error::last_os_error().raw_os_error() == Some(libc::ENXIO);
        }
        next as u64 >= at + len
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (file, at, len);
        false
    }
}

/// The newest index of the same guest that can be read. Any of them would do.
fn newest_before(dir: &Path, name: &str) -> Option<Index> {
    let (guest, _) = name.trim_end_matches(EXT).rsplit_once('-')?;
    let mut found: Vec<(u64, PathBuf)> = Vec::new();
    for entry in fs::read_dir(dir).ok()?.flatten() {
        let file = entry.file_name().to_string_lossy().to_string();
        let made = file.strip_suffix(EXT).and_then(|f| f.strip_prefix(guest)?.strip_prefix('-')?.parse::<u64>().ok());
        if let Some(made) = made.filter(|_| file != name) {
            found.push((made, entry.path()));
        }
    }
    found.sort_unstable();
    found.into_iter().rev().find_map(|(_, path)| Index::read(&path).ok())
}

/// Whether too much is kept only for a few blocks.
fn is_worn(base: &Index) -> bool {
    let live: u64 = base.entries.iter().map(|(_, p)| u64::from(p.len)).sum();
    let kept: u64 = base.header.packs.iter().map(|p| p.size).sum();
    base.header.packs.len() >= MOST_PACKS || kept > live.saturating_mul(2) + (1 << 30)
}

/// What a backup came to.
#[derive(Debug, Clone, Default)]
pub struct Made {
    pub stored_bytes: u64,
    pub new_blocks: u64,
    pub blocks: u64,
}

/// Make the backup `name` in `dir`. When this returns it is on the disk, and
/// was read back completely.
pub fn make(dir: &Path, name: &str, sources: &[Source], limit: Limit) -> Result<Made, String> {
    let base = newest_before(dir, name).filter(|b| !is_worn(b));
    let had_base = base.is_some();
    let lock = in_use(dir, false).ok_or("the directory of the backups cannot be locked")?;
    let first = write(dir, name, sources, base, limit).and_then(|made| verify(dir, name, limit).map(|()| made));
    let made = match first {
        Ok(made) => Ok(made),
        Err(e) => {
            discard(dir, name);
            if had_base {
                // Something it would have built on is damaged.
                eprintln!("Backup {name}: {e}. Everything is stored again");
                write(dir, name, sources, None, limit).and_then(|made| verify(dir, name, limit).map(|()| made)).inspect_err(|_| discard(dir, name))
            } else {
                Err(e)
            }
        }
    };
    drop(lock);
    remove_unused(dir);
    made
}

/// An index that was not accepted, and its pack.
fn discard(dir: &Path, name: &str) {
    let _ = fs::remove_file(dir.join(name));
    let _ = fs::remove_file(dir.join(PACKS).join(pack_name(name)));
}

fn pack_name(name: &str) -> String {
    format!("{}.pack", name.trim_end_matches(EXT))
}

fn write(dir: &Path, name: &str, sources: &[Source], base: Option<Index>, limit: Limit) -> Result<Made, String> {
    let store = dir.join(PACKS);
    // A pack that is gone is as if its blocks had never been stored.
    let there: Vec<bool> = base.iter().flat_map(|b| &b.header.packs).map(|p| fs::metadata(store.join(&p.file)).is_ok_and(|m| m.is_file() && m.len() == p.size)).collect();
    let mut writer = Writer::new(store.join(pack_name(name)));
    let mut packs: Vec<Pack> = vec![Pack { file: pack_name(name), size: 0 }];
    let mut numbers: BTreeMap<u32, u32> = BTreeMap::new();
    let mut entries = Vec::new();
    let mut members = Vec::new();
    let mut new_blocks = 0;
    let mut pace = limit.pace();
    let mut buf = vec![0u8; BLOCK];
    let zero_hash = hash_of(&buf);
    for source in sources {
        let failed = |e: std::io::Error| format!("{} cannot be read: {e}", source.name);
        let mut file = fs::File::open(&source.path).map_err(failed)?;
        let size = file.metadata().map_err(failed)?.len();
        let before = base.as_ref().map(|b| b.blocks(&source.name)).unwrap_or(&[]);
        for number in 0..blocks_of(size) {
            let at = number as u64 * BLOCK as u64;
            let len = (size - at).min(BLOCK as u64) as usize;
            if len == BLOCK && is_hole(&file, at, len as u64) {
                entries.push((zero_hash, ZEROS));
                continue;
            }
            file.seek(SeekFrom::Start(at)).map_err(failed)?;
            if read_block(&mut file, &mut buf[..len]).map_err(failed)? != len {
                return Err(format!("{} became shorter while it was read", source.name));
            }
            pace.did(len);
            let hash = hash_of(&buf[..len]);
            if buf[..len].iter().all(|b| *b == 0) {
                entries.push((hash, ZEROS));
                continue;
            }
            let known = before.get(number).filter(|(h, p)| *h == hash && *p != ZEROS && there[p.pack as usize]);
            let place = match (known, &base) {
                (Some((_, place)), Some(base)) => {
                    let pack = *numbers.entry(place.pack).or_insert_with(|| {
                        packs.push(base.header.packs[place.pack as usize].clone());
                        packs.len() as u32 - 1
                    });
                    Place { pack, ..*place }
                }
                _ => {
                    new_blocks += 1;
                    writer.add(&buf[..len])?
                }
            };
            entries.push((hash, place));
        }
        members.push(Member { name: source.name.clone(), size, disk: source.disk });
    }
    let stored = writer.finish()?;
    packs[0].size = stored;
    let blocks = entries.len() as u64;
    let index = Index { header: Header { block: BLOCK, members, packs, new_blocks, blocks }, entries };
    let path = dir.join(name);
    let part = store.join(format!("{name}.part"));
    let written: Result<(), String> = (|| {
        fs::write(&part, index.to_bytes()?).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&part, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
        }
        fs::File::open(&part).and_then(|f| f.sync_all()).map_err(|e| e.to_string())?;
        fs::rename(&part, &path).map_err(|e| e.to_string())?;
        let _ = fs::File::open(dir).and_then(|d| d.sync_all());
        Ok(())
    })();
    if let Err(e) = written {
        let _ = fs::remove_file(&part);
        let _ = fs::remove_file(store.join(pack_name(name)));
        return Err(format!("the index cannot be written: {e}"));
    }
    Ok(Made { stored_bytes: stored, new_blocks, blocks })
}

/// Reads blocks of an index and never returns one that is not what was stored.
struct Reader<'a> {
    index: &'a Index,
    store: PathBuf,
    open: BTreeMap<u32, fs::File>,
}

impl<'a> Reader<'a> {
    fn new(dir: &Path, index: &'a Index) -> Self {
        Self { index, store: dir.join(PACKS), open: BTreeMap::new() }
    }

    fn block(&mut self, hash: &Hash, place: Place, len: usize) -> Result<Vec<u8>, String> {
        let pack = &self.index.header.packs[place.pack as usize].file;
        let damaged = |why: String| format!("a block in {pack} {why}");
        if !self.open.contains_key(&place.pack) {
            let file = fs::File::open(self.store.join(pack)).map_err(|e| format!("{pack}, which this backup needs, cannot be read: {e}"))?;
            self.open.insert(place.pack, file);
        }
        let Some(file) = self.open.get_mut(&place.pack) else { return Err(damaged("cannot be read".into())) };
        let mut packed = vec![0u8; place.len as usize];
        file.seek(SeekFrom::Start(place.at)).and_then(|_| file.read_exact(&mut packed)).map_err(|e| damaged(format!("cannot be read: {e}")))?;
        let data = zstd::bulk::decompress(&packed, BLOCK).map_err(|_| damaged("is damaged".into()))?;
        if data.len() != len || hash_of(&data) != *hash {
            return Err(damaged("is damaged".into()));
        }
        Ok(data)
    }
}

/// Go through all blocks of a member, and give each to `use_it`: where it
/// begins and what is in it, or nothing for zeros.
fn each_block(reader: &mut Reader, member: &Member, pace: &mut crate::speed::Pace, mut use_it: impl FnMut(u64, usize, Option<&[u8]>) -> Result<(), String>) -> Result<(), String> {
    let index = reader.index;
    for (number, (hash, place)) in index.blocks(&member.name).iter().enumerate() {
        let at = number as u64 * BLOCK as u64;
        let len = (member.size - at).min(BLOCK as u64) as usize;
        if *place == ZEROS {
            use_it(at, len, None)?;
            continue;
        }
        let data = reader.block(hash, *place, len)?;
        pace.did(len);
        use_it(at, len, Some(&data))?;
    }
    Ok(())
}

/// Read everything that this backup needs, and compare it.
pub fn verify(dir: &Path, name: &str, limit: Limit) -> Result<(), String> {
    let index = Index::read(&dir.join(name))?;
    let mut reader = Reader::new(dir, &index);
    let mut pace = limit.pace();
    index.header.members.iter().try_for_each(|m| each_block(&mut reader, m, &mut pace, |_, _, _| Ok(())))
}

/// Write the files of a backup below `into`; disks are raw and sparse. Returns
/// those disks.
pub fn unpack(dir: &Path, name: &str, into: &Path, limit: Limit) -> Result<Vec<Source>, String> {
    let index = Index::read(&dir.join(name))?;
    let mut reader = Reader::new(dir, &index);
    let mut pace = limit.pace();
    let mut disks = Vec::new();
    for member in &index.header.members {
        let failed = |e: std::io::Error| format!("{} cannot be written: {e}", member.name);
        let path = into.join(&member.name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(failed)?;
        }
        let mut file = fs::File::create(&path).map_err(failed)?;
        file.set_len(member.size).map_err(failed)?;
        each_block(&mut reader, member, &mut pace, |at, len, data| {
            let Some(data) = data else { return Ok(()) };
            debug_assert_eq!(data.len(), len);
            file.seek(SeekFrom::Start(at)).and_then(|_| file.write_all(data)).map_err(failed)
        })?;
        if member.disk {
            disks.push(Source { name: member.name.clone(), path, disk: true });
        }
    }
    Ok(disks)
}

/// One of the small files, such as the settings of the VM.
pub fn read_file(dir: &Path, name: &str, member: &str) -> Result<Vec<u8>, String> {
    let index = Index::read(&dir.join(name))?;
    let member = index.header.members.iter().find(|m| m.name == member && !m.disk).ok_or_else(|| format!("{member} is not in this backup"))?;
    let mut out = vec![0u8; usize::try_from(member.size).map_err(|e| e.to_string())?];
    each_block(&mut Reader::new(dir, &index), member, &mut Limit(0).pace(), |at, len, data| {
        if let Some(data) = data {
            out[at as usize..at as usize + len].copy_from_slice(data);
        }
        Ok(())
    })?;
    Ok(out)
}

/// The files in a backup and their sizes.
pub fn files(dir: &Path, name: &str) -> Result<Vec<(String, u64)>, String> {
    Ok(Index::read(&dir.join(name))?.header.members.into_iter().map(|m| (m.name, m.size)).collect())
}

/// Bytes that are not zero when it is unpacked.
pub fn data_size(dir: &Path, name: &str) -> Result<u64, String> {
    let index = Index::read(&dir.join(name))?;
    Ok(index.entries.iter().filter(|(_, p)| *p != ZEROS).count() as u64 * BLOCK as u64)
}

/// What was stored for this backup alone, without its index.
pub fn stored_for(dir: &Path, name: &str) -> u64 {
    fs::metadata(dir.join(PACKS).join(pack_name(name))).map(|m| m.len()).unwrap_or(0)
}

/// Remove packs that no backup needs, and what an interrupted one left. If an
/// index cannot be read nothing is removed: nobody knows what it needs.
pub fn remove_unused(dir: &Path) {
    let store = dir.join(PACKS);
    if !store.is_dir() {
        return;
    }
    // Otherwise the backup that is being made does it at its end.
    let Some(_lock) = in_use(dir, true) else { return };
    let Ok(entries) = fs::read_dir(dir) else { return };
    let mut needed = std::collections::HashSet::new();
    for entry in entries {
        let Ok(entry) = entry else { return };
        if !is(&entry.file_name().to_string_lossy()) {
            continue;
        }
        match Index::read(&entry.path()) {
            Ok(index) => needed.extend(index.header.packs.into_iter().map(|p| p.file)),
            Err(e) => {
                eprintln!("{e}. Until it is removed, blocks of removed backups are kept");
                return;
            }
        }
    }
    for entry in fs::read_dir(&store).into_iter().flatten().flatten() {
        let file = entry.file_name().to_string_lossy().to_string();
        if file.ends_with(".part") || (file.ends_with(".pack") && !needed.contains(&file)) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Numbers that are the same in every run.
    struct Dice(u64);
    impl Dice {
        fn next(&mut self, below: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % below
        }
        fn bytes(&mut self, len: usize) -> Vec<u8> {
            (0..len.div_ceil(8)).flat_map(|_| self.next(u64::MAX).to_le_bytes()).take(len).collect()
        }
    }

    struct Dir(PathBuf);
    impl Dir {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!("timely-inc-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(path.join("b")).unwrap();
            Self(path)
        }
        fn backups(&self) -> PathBuf {
            self.0.join("b")
        }
        fn make(&self, number: u64, disk: &[u8]) -> Result<Made, String> {
            let (settings, image) = (self.0.join("s"), self.0.join("d"));
            fs::write(&settings, format!("settings {number}")).unwrap();
            fs::write(&image, disk).unwrap();
            let sources = [Source { name: "vms/7.json".into(), path: settings, disk: false }, Source { name: "images/vm-7.qcow2".into(), path: image, disk: true }];
            make(&self.backups(), &name(number), &sources, Limit(0))
        }
        fn restore(&self, number: u64) -> Result<Vec<u8>, String> {
            let into = self.0.join("out");
            let _ = fs::remove_dir_all(&into);
            let disks = unpack(&self.backups(), &name(number), &into, Limit(0))?;
            assert_eq!(fs::read_to_string(into.join("vms/7.json")).unwrap(), format!("settings {number}"));
            Ok(fs::read(&disks[0].path).unwrap())
        }
        fn packs(&self) -> Vec<PathBuf> {
            let mut list: Vec<PathBuf> = fs::read_dir(self.backups().join(PACKS)).unwrap().flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|e| e == "pack")).collect();
            list.sort();
            list
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn name(number: u64) -> String {
        format!("timely-backup-vm-7-{number}{EXT}")
    }

    #[test]
    fn only_what_changed_is_stored_and_each_one_is_complete() {
        let dir = Dir::new("changes");
        let mut dice = Dice(7);
        let mut disk = dice.bytes(5 * BLOCK + 123);
        disk[BLOCK..2 * BLOCK].fill(0);
        let first = disk.clone();
        assert_eq!(dir.make(1, &disk).unwrap().new_blocks, 6);
        // Nothing but the settings, which are another file.
        assert_eq!(dir.make(2, &disk).unwrap().new_blocks, 1);
        disk[3 * BLOCK + 5] ^= 1;
        assert_eq!(dir.make(3, &disk).unwrap().new_blocks, 2);
        // Larger, then smaller; the last block is another one each time.
        let third = disk.clone();
        disk.extend(dice.bytes(BLOCK));
        assert_eq!(dir.make(4, &disk).unwrap().new_blocks, 3);
        let fourth = disk.clone();
        disk.truncate(2 * BLOCK + 7);
        dir.make(5, &disk).unwrap();
        for (number, what) in [(1, &first), (2, &first), (3, &third), (4, &fourth), (5, &disk)] {
            assert!(dir.restore(number).unwrap() == *what, "{number}");
        }
        // The first can go, and what the others need of it stays.
        fs::remove_file(dir.backups().join(name(1))).unwrap();
        remove_unused(&dir.backups());
        assert!(dir.restore(3).unwrap() == third && dir.restore(5).unwrap() == disk);
        (2..=5).for_each(|n| fs::remove_file(dir.backups().join(name(n))).unwrap());
        remove_unused(&dir.backups());
        assert!(dir.packs().is_empty());
    }

    #[test]
    fn what_is_damaged_is_never_restored_and_the_next_one_is_whole() {
        let dir = Dir::new("damage");
        let mut dice = Dice(9);
        let disk = dice.bytes(4 * BLOCK);
        dir.make(1, &disk).unwrap();
        dir.make(2, &disk).unwrap();
        let first = dir.packs()[0].clone();
        let good = fs::read(&first).unwrap();
        // One bit somewhere in the middle: the size is right.
        let mut bad = good.clone();
        bad[good.len() / 2] ^= 4;
        fs::write(&first, &bad).unwrap();
        assert!(verify(&dir.backups(), &name(1), Limit(0)).is_err() && dir.restore(2).is_err());
        let made = dir.make(3, &disk).unwrap();
        assert_eq!(made.new_blocks, made.blocks);
        assert!(dir.restore(3).unwrap() == disk);
        // Gone altogether.
        fs::remove_file(&first).unwrap();
        assert!(dir.restore(1).unwrap_err().contains("which this backup needs"));
        fs::remove_file(dir.backups().join(name(3))).unwrap();
        dir.make(4, &disk).unwrap();
        assert!(dir.restore(4).unwrap() == disk);
        // A damaged index is not used, and nothing is thrown away because of it.
        let index = dir.backups().join(name(4));
        let mut bytes = fs::read(&index).unwrap();
        let middle = bytes.len() / 2;
        bytes[middle] ^= 1;
        fs::write(&index, bytes).unwrap();
        assert!(dir.restore(4).unwrap_err().contains("damaged"));
        let before = dir.packs().len();
        dir.make(5, &disk).unwrap();
        assert!(dir.packs().len() > before);
        assert!(dir.restore(5).unwrap() == disk);
    }

    #[test]
    fn an_interrupted_one_leaves_nothing_that_counts() {
        let dir = Dir::new("interrupted");
        let mut dice = Dice(11);
        let disk = dice.bytes(2 * BLOCK);
        dir.make(1, &disk).unwrap();
        let store = dir.backups().join(PACKS);
        // The host went down: while blocks were written, and before the index.
        fs::write(store.join("timely-backup-vm-7-2.part"), "half").unwrap();
        fs::write(store.join("timely-backup-vm-7-3.pack"), "without an index").unwrap();
        dir.make(4, &disk).unwrap();
        assert!(dir.restore(1).unwrap() == disk && dir.restore(4).unwrap() == disk);
        assert!(!store.join("timely-backup-vm-7-2.part").exists() && !store.join("timely-backup-vm-7-3.pack").exists());
        // While another one is made nothing is removed.
        fs::write(store.join("timely-backup-vm-7-5.pack"), "being used").unwrap();
        let making = in_use(&dir.backups(), false).unwrap();
        remove_unused(&dir.backups());
        assert!(store.join("timely-backup-vm-7-5.pack").exists());
        drop(making);
        remove_unused(&dir.backups());
        assert!(!store.join("timely-backup-vm-7-5.pack").exists());
    }

    #[test]
    fn after_many_packs_everything_is_stored_again() {
        let dir = Dir::new("many");
        let mut dice = Dice(13);
        let mut disk = dice.bytes(40 * 4096);
        disk.resize(BLOCK * 40, 0);
        let mut most = 0;
        let mut whole = 0;
        for number in 1..=70u64 {
            let at = (number as usize % 40) * BLOCK;
            disk[at..at + 8].copy_from_slice(&number.to_le_bytes());
            let made = dir.make(number, &disk).unwrap();
            whole += u64::from(made.new_blocks > 2);
            let index = Index::read(&dir.backups().join(name(number))).unwrap();
            most = most.max(index.header.packs.len());
            if number > 3 {
                fs::remove_file(dir.backups().join(name(number - 3))).unwrap();
                remove_unused(&dir.backups());
            }
        }
        assert!(most <= MOST_PACKS + 1 && whole >= 2, "{most} {whole}");
        assert!(dir.restore(70).unwrap() == disk && dir.packs().len() <= MOST_PACKS + 4);
    }

    /// Anything in any order: every backup is what the disk was, or an error.
    #[test]
    fn a_backup_is_exactly_the_disk_or_an_error_whatever_happens() {
        for seed in 1..=if cfg!(debug_assertions) { 12 } else { 200u64 } {
            let dir = Dir::new(&format!("any-{seed}"));
            let mut dice = Dice(seed * 7919);
            let mut disk = dice.bytes(3 * BLOCK);
            let mut kept: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
            let mut older: Vec<Vec<u8>> = vec![disk.clone()];
            let mut damaged = false;
            for number in 1..=14 {
                for _ in 0..=dice.next(3) {
                    match dice.next(7) {
                        0 => {
                            let more = dice.next(2 * BLOCK as u64) as usize;
                            disk.resize(disk.len() + more, 0);
                        }
                        1 => disk.truncate(1 + dice.next(disk.len() as u64) as usize),
                        // A snapshot is rolled back.
                        2 => disk = older[dice.next(older.len() as u64) as usize].clone(),
                        3 => {
                            let at = dice.next(disk.len() as u64) as usize;
                            let end = (at + BLOCK).min(disk.len());
                            disk[at..end].fill(0);
                        }
                        _ => {
                            let at = dice.next(disk.len() as u64) as usize;
                            let end = (at + dice.next(5000) as usize).min(disk.len());
                            let new = dice.bytes(end - at);
                            disk[at..end].copy_from_slice(&new);
                        }
                    }
                }
                older.push(disk.clone());
                dir.make(number, &disk).unwrap();
                assert!(dir.restore(number).unwrap() == disk, "seed {seed}, backup {number}");
                kept.insert(number, disk.clone());
                match dice.next(6) {
                    0 | 1 => {
                        let gone = *kept.keys().nth(dice.next(kept.len() as u64) as usize).unwrap();
                        fs::remove_file(dir.backups().join(name(gone))).unwrap();
                        kept.remove(&gone);
                        remove_unused(&dir.backups());
                    }
                    2 if !dir.packs().is_empty() => {
                        damaged = true;
                        let packs = dir.packs();
                        let pack = &packs[dice.next(packs.len() as u64) as usize];
                        match dice.next(3) {
                            0 => fs::remove_file(pack).unwrap(),
                            1 => {
                                let half = fs::metadata(pack).unwrap().len() / 2;
                                fs::OpenOptions::new().write(true).open(pack).unwrap().set_len(half).unwrap();
                            }
                            _ => {
                                let mut bytes = fs::read(pack).unwrap();
                                let at = dice.next(bytes.len() as u64) as usize;
                                bytes[at] ^= 1 << dice.next(8);
                                fs::write(pack, bytes).unwrap();
                            }
                        }
                    }
                    _ => {}
                }
                for (number, was) in &kept {
                    match dir.restore(*number) {
                        Ok(now) => assert!(now == *was, "seed {seed}: backup {number} is something else"),
                        Err(e) => assert!(damaged, "seed {seed}: backup {number}: {e}"),
                    }
                }
            }
        }
    }
}
