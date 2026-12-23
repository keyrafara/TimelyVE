//! The old container while a backup is restored over it. It comes back unless
//! the new one is complete.

use std::fs;
use std::path::{Path, PathBuf};

const LXC: &str = "/var/lib/lxc";
const PREFIX: &str = ".timely-replaced-";

pub struct SetAside {
    name: String,
    /// Holds the old directory and the list of its disks. It goes first when
    /// the restore is complete, so finding it means that it was not.
    holder: PathBuf,
    files: Vec<PathBuf>,
}

fn moved(file: &Path) -> PathBuf {
    let mut name = file.as_os_str().to_owned();
    name.push(".replaced");
    name.into()
}

impl SetAside {
    /// `files` are the disks of the container outside its directory.
    pub fn new(name: &str, files: Vec<PathBuf>) -> Result<Self, String> {
        let holder = Path::new(LXC).join(format!("{PREFIX}{name}"));
        fs::create_dir(&holder).map_err(|e| format!("The old container '{name}' cannot be set aside: {e}"))?;
        let list: String = files.iter().map(|f| format!("{}\n", f.display())).collect();
        let mut old = Self { name: name.to_string(), holder, files: Vec::new() };
        crate::state::save_text(old.holder.join("files"), &list)?;
        for file in files {
            fs::rename(&file, moved(&file)).map_err(|e| format!("{} cannot be set aside: {e}", file.display()))?;
            old.files.push(file);
        }
        fs::rename(Path::new(LXC).join(name), old.holder.join(name)).map_err(|e| format!("The old container '{name}' cannot be set aside: {e}"))?;
        Ok(old)
    }

    /// The new container is complete.
    pub fn discard(mut self) {
        let _ = fs::remove_file(self.holder.join("files"));
        let files = std::mem::take(&mut self.files);
        // The directory can hold the whole root file system.
        let gone = self.holder.with_file_name(format!("{PREFIX}{}.old", self.name));
        if fs::rename(&self.holder, &gone).is_ok() {
            let _ = fs::remove_dir_all(gone);
        }
        for file in files {
            let _ = fs::remove_file(moved(&file));
        }
    }

    fn put_back(&mut self) {
        let old = self.holder.join(&self.name);
        let place = Path::new(LXC).join(&self.name);
        for file in std::mem::take(&mut self.files) {
            if moved(&file).exists() {
                let _ = fs::rename(moved(&file), &file);
            }
        }
        if old.exists() {
            let _ = fs::remove_dir_all(&place);
            if let Err(e) = fs::rename(&old, &place) {
                eprintln!("Container '{}' is still in {}: {e}", self.name, old.display());
                return;
            }
        }
        let _ = fs::remove_file(self.holder.join("files"));
        let _ = fs::remove_dir(&self.holder);
    }
}

impl Drop for SetAside {
    fn drop(&mut self) {
        if self.holder.exists() {
            self.put_back();
        }
    }
}

/// Bring back what a restore left aside that ended with the host or daemon.
pub fn recover() {
    for entry in fs::read_dir(LXC).into_iter().flatten().flatten() {
        let Ok(dir) = entry.file_name().into_string() else { continue };
        let Some(name) = dir.strip_prefix(PREFIX) else { continue };
        if let Some(name) = name.strip_suffix(".old") {
            if crate::kvm::sanitize_tag(name).is_ok() {
                let _ = fs::remove_dir_all(entry.path());
            }
            continue;
        }
        // Held as long as a restore is running, by whichever program.
        let Ok(_lock) = crate::busy::begin(&crate::forget::GuestRef::Ct(name.to_string(), None), "a restore") else { continue };
        let files = fs::read_to_string(entry.path().join("files")).unwrap_or_default().lines().map(PathBuf::from).collect();
        println!("Container '{name}' is brought back: restoring a backup over it did not finish");
        drop(SetAside { name: name.to_string(), holder: entry.path(), files });
    }
}
