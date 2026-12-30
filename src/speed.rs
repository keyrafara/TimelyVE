//! How fast backups, restores and moves may read and write.
//!
//! The host has a limit in its options, a job can have a lower one. Without
//! either of them every program is called as if this file did not exist. The
//! limit is for one job; two at the same time have it each.

use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{ExitStatus, Stdio};
use std::time::{Duration, Instant};

const MB: u64 = 1_048_576;
/// More than any disk; keeps the numbers for other programs in range.
pub const MOST: u64 = 100_000;

tokio::task_local! {
    static JOB: Limit;
}

/// Bytes in a second, 0 for as fast as it goes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Limit(pub u64);

impl Limit {
    fn of(host_mb: u64, job_mb: u64) -> Self {
        let lower = [host_mb, job_mb].into_iter().filter(|&mb| mb > 0).min();
        Self(lower.unwrap_or(0).min(MOST) * MB)
    }

    fn if_any(self) -> Option<u64> {
        (self.0 > 0).then_some(self.0)
    }

    /// For `tar`: how it packs with this limit. `plain` is the option for its
    /// compression without one.
    pub fn tar_pack(self, plain: &str) -> Vec<String> {
        let program = if plain == "-z" { "gzip" } else { "zstd" };
        match self.if_any() {
            Some(bytes) => vec!["-I".into(), format!("timely pace {bytes} {program}")],
            None => vec![plain.to_string()],
        }
    }

    /// For `tar`: how it reads this archive with the limit. Nothing without
    /// one, or for an archive that is not compressed in a way known here.
    pub fn tar_unpack(self, archive: &Path) -> Option<Vec<String>> {
        let bytes = self.if_any()?;
        let mut head = [0u8; 6];
        fs::File::open(archive).and_then(|mut f| f.read_exact(&mut head)).ok()?;
        let program = match head {
            [0x28, 0xb5, 0x2f, 0xfd, ..] => "zstd",
            [0x1f, 0x8b, ..] => "gzip",
            [0xfd, b'7', b'z', b'X', b'Z', 0] => "xz",
            _ => return None,
        };
        Some(vec!["-I".into(), format!("timely pace {bytes} {program}")])
    }

    pub fn qemu_img(self) -> Vec<String> {
        self.if_any().map(|bytes| vec!["-r".into(), bytes.to_string()]).unwrap_or_default()
    }

    pub fn rsync(self) -> Vec<String> {
        self.if_any().map(|bytes| vec![format!("--bwlimit={}", bytes / 1024)]).unwrap_or_default()
    }

    /// `scp` counts in kilobits.
    pub fn scp(self) -> Vec<String> {
        self.if_any().map(|bytes| vec!["-l".into(), (bytes * 8 / 1000).to_string()]).unwrap_or_default()
    }

    /// A step for a pipe in a shell, with the `|` behind it.
    pub fn pipe(self) -> String {
        self.if_any().map(|bytes| format!("timely pace {bytes} cat | ")).unwrap_or_default()
    }

    /// This program with what it reads from its input slowed down.
    pub fn command(self, program: &str) -> tokio::process::Command {
        match self.if_any() {
            Some(bytes) => {
                let mut command = tokio::process::Command::new("timely");
                command.args(["pace", &bytes.to_string(), program]);
                command
            }
            None => tokio::process::Command::new(program),
        }
    }

    /// How long something of this size takes at least.
    pub fn time_for(self, bytes: u64) -> Duration {
        Duration::from_secs(self.if_any().map_or(0, |limit| bytes / limit))
    }

    pub fn pace(self) -> Pace {
        Pace { limit: self.0, began: Instant::now(), done: 0 }
    }
}

/// Of this host, in MB/s.
pub fn of_host() -> u64 {
    crate::system::get_datacenter_options().speed_limit_mbps
}

/// The limit of the job this belongs to. Code on a thread of its own asks
/// before it goes there.
pub fn now() -> Limit {
    JOB.try_with(|limit| *limit).unwrap_or_else(|_| Limit::of(of_host(), 0))
}

/// Run a job with a limit of its own (MB/s, 0 for none). It cannot be higher
/// than that of the host.
pub async fn job<F: std::future::Future>(mbps: u64, work: F) -> F::Output {
    JOB.scope(Limit::of(of_host(), mbps), work).await
}

pub fn check(mbps: u64) -> Result<(), String> {
    if mbps > MOST {
        return Err(format!("A speed limit can be {MOST} MB/s at most (0 = no limit)"));
    }
    Ok(())
}

/// Sleeps whenever more was done than the limit allows by now.
pub struct Pace {
    limit: u64,
    began: Instant,
    done: u64,
}

impl Pace {
    fn ahead(&mut self, bytes: usize) -> Duration {
        if self.limit == 0 {
            return Duration::ZERO;
        }
        self.done += bytes as u64;
        let due = Duration::from_secs_f64(self.done as f64 / self.limit as f64);
        let passed = self.began.elapsed();
        if passed > due + Duration::from_secs(1) {
            // Time in which nothing came is not made up for.
            self.began = Instant::now();
            self.done = 0;
        }
        due.saturating_sub(passed)
    }

    pub fn did(&mut self, bytes: usize) {
        std::thread::sleep(self.ahead(bytes));
    }

    fn copy(&mut self, from: &mut impl Read, to: &mut impl Write) -> std::io::Result<()> {
        // Small steps, so that a slow copy still goes evenly.
        let mut chunk = vec![0u8; if self.limit == 0 { 1 << 20 } else { (self.limit / 20).clamp(4096, 1 << 20) as usize }];
        loop {
            match from.read(&mut chunk) {
                Ok(0) => return to.flush(),
                Ok(n) => {
                    to.write_all(&chunk[..n])?;
                    self.did(n);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }
}

/// `fs::copy` with the limit.
pub fn copy_file(limit: Limit, from: &Path, to: &Path) -> std::io::Result<()> {
    if limit.0 == 0 {
        return fs::copy(from, to).map(|_| ());
    }
    let mut out = fs::File::create(to)?;
    limit.pace().copy(&mut fs::File::open(from)?, &mut out)?;
    fs::set_permissions(to, fs::metadata(from)?.permissions())
}

/// `timely pace <bytes> <program> …`: run it and slow down what it reads, or
/// with `-d` at the end, as `tar` asks for reading an archive, what it writes.
pub fn run_paced(limit: Limit, program: &str, args: &[String]) -> Result<ExitStatus, String> {
    let failed = |e: std::io::Error| format!("{program}: {e}");
    let writes = args.last().is_some_and(|a| a == "-d");
    let mut command = std::process::Command::new(program);
    command.args(args);
    if writes { command.stdout(Stdio::piped()) } else { command.stdin(Stdio::piped()) };
    let mut child = command.spawn().map_err(failed)?;
    let copied = match (child.stdout.take(), child.stdin.take()) {
        (Some(mut out), _) => limit.pace().copy(&mut out, &mut std::io::stdout().lock()),
        (None, Some(mut input)) => limit.pace().copy(&mut std::io::stdin().lock(), &mut input),
        (None, None) => Ok(()),
    };
    let status = child.wait().map_err(failed)?;
    match copied {
        // It ended before it had read everything; its status says whether
        // that was right.
        Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe || (status.success() && !writes) => Err(failed(e)),
        _ => Ok(status),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lower_limit_counts_and_none_changes_nothing() {
        assert_eq!(Limit::of(0, 0), Limit(0));
        assert_eq!(Limit::of(50, 0), Limit(50 * MB));
        assert_eq!(Limit::of(0, 20), Limit(20 * MB));
        assert_eq!(Limit::of(50, 20), Limit(20 * MB));
        assert_eq!(Limit::of(50, 80), Limit(50 * MB));
        assert!(check(MOST).is_ok() && check(MOST + 1).is_err());

        let none = Limit(0);
        assert_eq!(none.tar_pack("--zstd"), ["--zstd"]);
        assert_eq!(none.tar_pack("-z"), ["-z"]);
        assert!(none.tar_unpack(Path::new("/etc/hostname")).is_none());
        assert!(none.qemu_img().is_empty() && none.rsync().is_empty() && none.scp().is_empty() && none.pipe().is_empty());

        let ten = Limit(10 * MB);
        assert_eq!(ten.tar_pack("-z"), ["-I", "timely pace 10485760 gzip"]);
        assert_eq!(ten.qemu_img(), ["-r", "10485760"]);
        assert_eq!(ten.rsync(), ["--bwlimit=10240"]);
        assert_eq!(ten.scp(), ["-l", "83886"]);
        assert_eq!(ten.time_for(100 * MB), Duration::from_secs(10));
    }

    #[tokio::test]
    async fn a_job_keeps_its_limit_through_everything_it_calls() {
        async fn deep() -> Limit {
            tokio::task::yield_now().await;
            now()
        }
        assert_eq!(job(7, deep()).await, Limit::of(of_host(), 7));
        assert_eq!(deep().await, Limit::of(of_host(), 0));
    }

    #[test]
    fn it_takes_as_long_as_the_limit_says_and_loses_nothing() {
        let data: Vec<u8> = (0..3_000_000u32).map(|i| (i * 7 % 251) as u8).collect();
        let began = Instant::now();
        let mut out = Vec::new();
        Limit(6_000_000).pace().copy(&mut &data[..], &mut out).unwrap();
        let took = began.elapsed().as_secs_f64();
        assert!(out == data);
        assert!((0.45..1.5).contains(&took), "{took}");
        // No credit for a break.
        let mut pace = Limit(1000).pace();
        pace.began -= Duration::from_secs(60);
        assert_eq!(pace.ahead(1000), Duration::ZERO);
        assert!(pace.ahead(1000) > Duration::from_millis(900));
    }
}
