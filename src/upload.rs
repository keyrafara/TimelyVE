//! Streams an uploaded file to storage. The file only appears under its real
//! name once it arrived completely, and never replaces an existing one.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use futures_util::{Stream, StreamExt};
use tokio::io::AsyncWriteExt;

/// Partial uploads live in a subdirectory (same filesystem, so the final
/// rename is atomic) that the file listings skip.
const PARTIAL_DIR: &str = ".uploads";

#[derive(Debug, PartialEq, Eq)]
pub enum UploadError {
    Exists(String),
    Interrupted(String),
    Io(String),
    /// The content is not what belongs there.
    Refused(String),
}

impl std::fmt::Display for UploadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Exists(name) => write!(f, "'{name}' already exists; delete it first or upload under another name"),
            Self::Interrupted(e) => write!(f, "Upload interrupted, nothing was saved: {e}"),
            Self::Io(e) => write!(f, "Upload could not be stored: {e}"),
            Self::Refused(e) => write!(f, "Nothing was saved: {e}"),
        }
    }
}

/// Removes the partial file unless the upload completed, also when the
/// request is dropped halfway.
pub(crate) struct PartialFile(PathBuf);

impl PartialFile {
    /// A new name in the directory for partial files below `dir`.
    pub(crate) fn new_in(dir: &Path) -> std::io::Result<Self> {
        let partial_dir = dir.join(PARTIAL_DIR);
        fs::create_dir_all(&partial_dir)?;
        remove_stale_partials(&partial_dir);
        Ok(Self(partial_dir.join(crate::auth::random_hex(12))))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for PartialFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn remove_stale_partials(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let stale = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age > Duration::from_secs(24 * 3600));
        if stale {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// `name` must already be a sanitized file name.
pub async fn store_upload<S, B, E>(dir: &Path, name: &str, chunks: S) -> Result<(), UploadError>
where
    S: Stream<Item = Result<B, E>> + Unpin,
    B: AsRef<[u8]>,
    E: std::fmt::Display,
{
    store_checked_upload(dir, name, chunks, |_| Ok(())).await
}

/// `check` sees the complete file before it gets its name.
pub async fn store_checked_upload<S, B, E>(
    dir: &Path,
    name: &str,
    mut chunks: S,
    check: impl Fn(&Path) -> Result<(), String>,
) -> Result<(), UploadError>
where
    S: Stream<Item = Result<B, E>> + Unpin,
    B: AsRef<[u8]>,
    E: std::fmt::Display,
{
    let io = |e: std::io::Error| UploadError::Io(e.to_string());
    let dest = dir.join(name);
    if dest.symlink_metadata().is_ok() {
        return Err(UploadError::Exists(name.into()));
    }
    let partial = PartialFile::new_in(dir).map_err(io)?;
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&partial.0)
        .await
        .map_err(io)?;
    while let Some(chunk) = chunks.next().await {
        let chunk = chunk.map_err(|e| UploadError::Interrupted(e.to_string()))?;
        file.write_all(chunk.as_ref()).await.map_err(io)?;
    }
    // Disk-full and network-storage errors can surface only here.
    file.flush().await.map_err(io)?;
    file.sync_all().await.map_err(io)?;
    drop(file);
    check(&partial.0).map_err(UploadError::Refused)?;
    if dest.symlink_metadata().is_ok() {
        return Err(UploadError::Exists(name.into()));
    }
    fs::rename(&partial.0, &dest).map_err(io)
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::stream;

    fn block_on<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(f)
    }

    fn files(dir: &Path) -> Vec<String> {
        let mut out: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .flatten()
            .filter(|e| e.metadata().unwrap().is_file())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        out.sort();
        out
    }

    #[test]
    fn only_complete_uploads_appear_and_nothing_is_overwritten() {
        let dir = std::env::temp_dir().join(format!("timely-upload-{}", crate::auth::random_hex(6)));
        fs::create_dir_all(&dir).unwrap();
        let ok = |parts: &[&str]| stream::iter(parts.iter().map(|p| Ok::<_, String>(p.to_string())).collect::<Vec<_>>());

        block_on(store_upload(&dir, "a.iso", ok(&["he", "llo"]))).unwrap();
        assert_eq!(fs::read_to_string(dir.join("a.iso")).unwrap(), "hello");

        let cut = stream::iter(vec![Ok("half".to_string()), Err("connection lost".to_string())]);
        assert!(matches!(block_on(store_upload(&dir, "b.iso", cut)), Err(UploadError::Interrupted(_))));

        assert_eq!(block_on(store_upload(&dir, "a.iso", ok(&["x"]))), Err(UploadError::Exists("a.iso".into())));
        assert_eq!(fs::read_to_string(dir.join("a.iso")).unwrap(), "hello");

        assert_eq!(files(&dir), vec!["a.iso"]);
        assert!(files(&dir.join(PARTIAL_DIR)).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}
