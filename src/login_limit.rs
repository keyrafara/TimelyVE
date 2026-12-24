//! Failed-login limiter. Memory is bounded per client, and no client can use
//! up the budget of another one.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};

const WINDOW_SECS: u64 = 60;
/// Failures per client, user and factor.
const MAX_PER_USER: usize = 10;
/// Failures of one remote client over all user names.
const MAX_PER_CLIENT: usize = 60;
/// User names remembered for a shared (loopback) client.
const MAX_SHARED_USERS: usize = 1024;
const MAX_CLIENTS: usize = 4096;
/// Longest accepted user name (an e-mail style login fits).
pub const MAX_USERNAME_LEN: usize = 254;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum ClientKey {
    /// Loopback or unknown: possibly a tunnel (cloudflared, SSH) that all
    /// users share, so there is no limit over all of its user names.
    Shared,
    V4([u8; 4]),
    /// IPv6 clients usually own a whole /64.
    V6Net([u16; 4]),
}

impl ClientKey {
    pub fn parse(raw: &str) -> Self {
        let Ok(ip) = raw.trim().parse::<IpAddr>() else {
            return Self::Shared;
        };
        let ip = ip.to_canonical();
        if ip.is_loopback() {
            return Self::Shared;
        }
        match ip {
            IpAddr::V4(v4) => Self::V4(v4.octets()),
            IpAddr::V6(v6) => Self::V6Net(net64(v6)),
        }
    }
}

fn net64(ip: Ipv6Addr) -> [u16; 4] {
    let s = ip.segments();
    [s[0], s[1], s[2], s[3]]
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum Factor {
    Password,
    Second,
}

type Key = (String, Factor);

/// Failure timestamps, oldest first.
#[derive(Default)]
struct Failures(HashMap<Key, Vec<u64>>);

impl Failures {
    fn prune(&mut self, now: u64) {
        self.0.retain(|_, ts| {
            ts.retain(|t| now.saturating_sub(*t) < WINDOW_SECS);
            !ts.is_empty()
        });
    }

    fn total(&self) -> usize {
        self.0.values().map(Vec::len).sum()
    }

    /// Forget the entry that protects least: fewest failures, then oldest.
    fn evict_one(&mut self) {
        let victim = self
            .0
            .iter()
            .min_by_key(|(_, ts)| (ts.len(), ts.last().copied()))
            .map(|(k, _)| k.clone());
        if let Some(k) = victim {
            self.0.remove(&k);
        }
    }
}

#[derive(Default)]
pub struct LoginLimiter {
    clients: HashMap<ClientKey, Failures>,
    /// Where changes are written to.
    file: Option<std::path::PathBuf>,
    saved_at: Option<std::time::Instant>,
}

/// Survives a restart of the daemon, not one of the host.
const FILE: &str = "/run/timely/login-failures.json";

/// Anyone can cause failures. Of a flood only the users with the most are
/// written, which are those that are being guessed.
const MAX_SAVED: usize = 512;
/// With more users than this the file is written once a second at most.
const SAVED_AT_ONCE: usize = 32;

type Saved = Vec<(ClientKey, String, Factor, Vec<u64>)>;

impl LoginLimiter {
    pub fn load(now: u64) -> Self {
        let mut limiter = Self::load_from(std::path::Path::new(FILE), now);
        limiter.file = Some(FILE.into());
        limiter
    }

    fn load_from(path: &std::path::Path, now: u64) -> Self {
        let saved: Saved = std::fs::read_to_string(path).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
        let mut limiter = Self::default();
        for (client, user, factor, times) in saved {
            limiter.clients.entry(client).or_default().0.insert((user, factor), times);
        }
        limiter.clients.retain(|_, f| {
            f.prune(now);
            !f.0.is_empty()
        });
        limiter
    }

    /// After every change, so that ending the daemon does not give new attempts.
    fn save(&mut self) {
        let Some(file) = &self.file else { return };
        let many = self.clients.values().map(|f| f.0.len()).sum::<usize>() > SAVED_AT_ONCE;
        if many && self.saved_at.is_some_and(|t| t.elapsed().as_secs() < 1) {
            return;
        }
        self.save_to(file);
        self.saved_at = Some(std::time::Instant::now());
    }

    fn save_to(&self, path: &std::path::Path) {
        let mut all: Vec<_> = self.clients.iter().flat_map(|(client, f)| f.0.iter().map(move |(key, times)| (client, key, times))).collect();
        if all.len() > MAX_SAVED {
            all.sort_by_key(|(_, _, times)| std::cmp::Reverse((times.len(), times.last().copied())));
            all.truncate(MAX_SAVED);
        }
        let saved: Saved = all.into_iter().map(|(client, (user, factor), times)| (*client, user.clone(), *factor, times.clone())).collect();
        if let Err(e) = serde_json::to_string(&saved).map_err(|e| e.to_string()).and_then(|json| crate::state::save_secret_text(path, &json)) {
            eprintln!("{e}");
        }
    }

    /// Count an attempt as failed before it is verified, so a parallel burst
    /// cannot slip through. Returns the failures in the window, or `None`
    /// when the attempt must be refused. Undo with [`Self::release`] or
    /// [`Self::clear`] when the attempt turns out to be valid.
    pub fn reserve(&mut self, client: ClientKey, user: &str, factor: Factor, now: u64) -> Option<usize> {
        if !self.clients.contains_key(&client) && self.clients.len() >= MAX_CLIENTS {
            self.make_room(now);
        }
        let failures = self.clients.entry(client).or_default();
        failures.prune(now);
        if client != ClientKey::Shared && failures.total() >= MAX_PER_CLIENT {
            return None;
        }
        let key = (user.to_string(), factor);
        if !failures.0.contains_key(&key) && failures.0.len() >= MAX_SHARED_USERS {
            failures.evict_one();
        }
        let entry = failures.0.entry(key).or_default();
        if entry.len() >= MAX_PER_USER {
            return None;
        }
        entry.push(now);
        let count = entry.len();
        self.save();
        Some(count)
    }

    /// The reserved attempt was correct but the login is not complete yet:
    /// give back that one attempt and keep earlier failures of every factor.
    pub fn release(&mut self, client: ClientKey, user: &str, factor: Factor) {
        if let Some(failures) = self.clients.get_mut(&client) {
            let key = (user.to_string(), factor);
            if let Some(entry) = failures.0.get_mut(&key) {
                entry.pop();
                if entry.is_empty() {
                    failures.0.remove(&key);
                }
                self.save();
            }
        }
    }

    /// The login completed with every required factor.
    pub fn clear(&mut self, client: ClientKey, user: &str) {
        if let Some(failures) = self.clients.get_mut(&client) {
            failures.0.retain(|(u, _), _| u != user);
            if failures.0.is_empty() {
                self.clients.remove(&client);
            }
            self.save();
        }
    }

    fn make_room(&mut self, now: u64) {
        self.clients.retain(|_, f| {
            f.prune(now);
            !f.0.is_empty()
        });
        while self.clients.len() >= MAX_CLIENTS {
            let victim = self
                .clients
                .iter()
                .filter(|(k, _)| **k != ClientKey::Shared)
                .min_by_key(|(_, f)| (f.total(), f.0.values().filter_map(|ts| ts.last().copied()).max()))
                .map(|(k, _)| *k);
            let Some(k) = victim else { return };
            self.clients.remove(&k);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Factor::{Password, Second};

    #[test]
    fn failures_outlive_the_daemon() {
        let file = std::env::temp_dir().join(format!("timely-login-{}", crate::auth::random_hex(4)));
        let client = ClientKey::parse("10.0.0.1");
        let mut before = LoginLimiter::default();
        for _ in 0..MAX_PER_USER {
            assert!(before.reserve(client, "ann", Password, 1000).is_some());
        }
        before.save_to(&file);
        let mut after = LoginLimiter::load_from(&file, 1010);
        assert!(after.reserve(client, "ann", Password, 1010).is_none());
        assert!(after.reserve(client, "bob", Password, 1010).is_some());
        // The window is over.
        assert!(LoginLimiter::load_from(&file, 1000 + WINDOW_SECS).reserve(client, "ann", Password, 1000 + WINDOW_SECS).is_some());
        let _ = std::fs::remove_file(&file);
    }

    #[test]
    fn a_flood_of_failures_keeps_the_file_small() {
        let file = std::env::temp_dir().join(format!("timely-login-{}", crate::auth::random_hex(4)));
        let mut l = LoginLimiter::default();
        let target = ClientKey::parse("10.0.0.1");
        for _ in 0..MAX_PER_USER {
            l.reserve(target, "root", Password, 1000);
        }
        // The longest names, of characters that take the most space.
        let long = "\u{1}".repeat(MAX_USERNAME_LEN - 6);
        for i in 0..20_000u32 {
            let ip = std::net::Ipv4Addr::from(0x0b00_0000 + i / 50).to_string();
            l.reserve(ClientKey::parse(&ip), &format!("{long}{i}"), Password, 1001);
        }
        l.save_to(&file);
        assert!(std::fs::metadata(&file).unwrap().len() < 1_000_000);
        // The user that is being guessed stays limited.
        assert!(LoginLimiter::load_from(&file, 1002).reserve(target, "root", Password, 1002).is_none());
        // Many changes at once are one write.
        l.file = Some(file.clone());
        l.reserve(target, "ann", Password, 1002);
        let _ = std::fs::remove_file(&file);
        for i in 0..100 {
            l.reserve(ClientKey::Shared, &format!("u{i}"), Password, 1002);
        }
        assert!(!file.exists());
    }

    #[test]
    fn client_keys_group_ipv6_by_64_and_share_loopback() {
        assert_eq!(ClientKey::parse("2001:db8:1:2::1"), ClientKey::parse("2001:db8:1:2:ffff::9"));
        assert_ne!(ClientKey::parse("2001:db8:1:2::1"), ClientKey::parse("2001:db8:1:3::1"));
        assert_eq!(ClientKey::parse("::ffff:10.0.0.1"), ClientKey::parse("10.0.0.1"));
        for shared in ["127.0.0.1", "::1", "::ffff:127.0.0.1", "local", ""] {
            assert_eq!(ClientKey::parse(shared), ClientKey::Shared, "{shared}");
        }
    }

    #[test]
    fn limits_one_user_and_expires() {
        let mut l = LoginLimiter::default();
        let c = ClientKey::parse("10.0.0.1");
        for n in 1..=MAX_PER_USER {
            assert_eq!(l.reserve(c, "root", Password, 100), Some(n));
        }
        assert_eq!(l.reserve(c, "root", Password, 159), None);
        assert!(l.reserve(ClientKey::parse("10.0.0.2"), "root", Password, 159).is_some());
        assert_eq!(l.reserve(c, "root", Password, 160), Some(1));
    }

    #[test]
    fn many_user_names_block_only_that_client() {
        let mut l = LoginLimiter::default();
        let bad = ClientKey::parse("203.0.113.5");
        let accepted = (0..10_000).filter(|i| l.reserve(bad, &format!("u{i}"), Password, 5).is_some()).count();
        assert_eq!(accepted, MAX_PER_CLIENT);
        assert!(l.reserve(ClientKey::parse("203.0.113.6"), "root", Password, 5).is_some());
        assert!(l.reserve(ClientKey::Shared, "root", Password, 5).is_some());
    }

    #[test]
    fn many_clients_never_lock_out_a_new_one() {
        let mut l = LoginLimiter::default();
        for i in 0..(MAX_CLIENTS as u32 + 500) {
            let ip = std::net::Ipv4Addr::from(0x0b00_0000 + i).to_string();
            assert!(l.reserve(ClientKey::parse(&ip), "root", Password, 5).is_some());
        }
        assert!(l.clients.len() <= MAX_CLIENTS);
        assert!(l.reserve(ClientKey::parse("198.51.100.1"), "root", Password, 5).is_some());
    }

    #[test]
    fn shared_client_is_bounded_but_keeps_the_attacked_user_limited() {
        let mut l = LoginLimiter::default();
        for _ in 0..MAX_PER_USER {
            l.reserve(ClientKey::Shared, "root", Password, 5);
        }
        for i in 0..5_000 {
            assert!(l.reserve(ClientKey::Shared, &format!("u{i}"), Password, 5).is_some());
        }
        assert!(l.clients[&ClientKey::Shared].0.len() <= MAX_SHARED_USERS);
        assert_eq!(l.reserve(ClientKey::Shared, "root", Password, 5), None);
        assert!(l.reserve(ClientKey::Shared, "alice", Password, 5).is_some());
    }

    #[test]
    fn a_correct_password_keeps_the_second_factor_count() {
        let mut l = LoginLimiter::default();
        let c = ClientKey::parse("10.0.0.1");
        for n in 1..=MAX_PER_USER {
            assert!(l.reserve(c, "root", Password, 5).is_some());
            l.release(c, "root", Password);
            assert_eq!(l.reserve(c, "root", Second, 5), Some(n));
        }
        assert!(l.reserve(c, "root", Password, 5).is_some());
        l.release(c, "root", Password);
        assert_eq!(l.reserve(c, "root", Second, 5), None);
        l.clear(c, "root");
        assert_eq!(l.reserve(c, "root", Second, 5), Some(1));
    }
}
