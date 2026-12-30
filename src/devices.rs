//! The devices that are signed in to the panel. The token of a device is only
//! in its browser. Here and on disk is the SHA-256 of it, which signs nobody in.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::auth::hash_secret_sha256;

pub const FILE: &str = "/etc/timely/sessions.json";
/// Until 1.3.1, with the tokens themselves. Gone after a restart of the host.
pub const OLD_FILE: &str = "/run/timely/sessions.json";

const HOUR: u64 = 3600;
const DAY: u64 = 24 * HOUR;
/// A normal login, counted from its start.
const SHORT: u64 = 12 * HOUR;
/// With "Keep me signed in": from its last use, and from its start at most.
const KEPT: u64 = 7 * DAY;
const KEPT_AT_MOST: u64 = 90 * DAY;
/// Older than this, what is delicate asks for the password again.
const CONFIRM_AFTER: u64 = 12 * HOUR;
/// Uses are written down at most this often, to spare the disk.
const SAVE_EVERY: u64 = HOUR;
/// For scripts that sign in again and again.
const PER_USER: usize = 50;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Device {
    /// Names it in the list. Not a secret.
    pub id: String,
    token_hash: String,
    pub username: String,
    pub role: String,
    #[serde(default)]
    pub realm: String,
    #[serde(default)]
    pub external: bool,
    #[serde(default)]
    pub keep: bool,
    pub created_at: u64,
    pub last_used: u64,
    pub expires_at: u64,
    /// When the password was entered last.
    pub confirmed_at: u64,
    /// Of the token together with the password on the host as it was then.
    /// Changes with the password, whoever changes it and however.
    proof: String,
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub browser: String,
    #[serde(default)]
    pub system: String,
}

/// What a login brings along.
#[derive(Clone, Debug, Default)]
pub struct Login {
    pub username: String,
    pub role: String,
    pub realm: String,
    pub external: bool,
    pub keep: bool,
    pub ip: String,
    pub user_agent: String,
}

#[derive(Debug, Serialize)]
pub struct DeviceView {
    pub id: String,
    pub browser: String,
    pub system: String,
    pub ip: String,
    pub keep: bool,
    pub created_at: u64,
    pub last_used: u64,
    pub expires_at: u64,
    /// The one that asks.
    pub current: bool,
}

impl Device {
    pub fn key(&self) -> &str {
        &self.token_hash
    }

    fn is_over(&self, now: u64) -> bool {
        now >= self.expires_at
    }

    pub fn needs_password(&self, now: u64) -> bool {
        now.saturating_sub(self.confirmed_at) >= CONFIRM_AFTER
    }

    pub(crate) fn same_person(&self, other: &Device) -> bool {
        self.username == other.username && self.realm == other.realm && self.external == other.external
    }
}

fn proof(token: &str, credential: &str) -> String {
    hash_secret_sha256(&format!("{token}\n{credential}"))
}

/// Browser and system from the User-Agent, both out of fixed lists.
fn names_of(user_agent: &str) -> (&'static str, &'static str) {
    let first = |list: &[(&str, &'static str)]| list.iter().find(|(mark, _)| user_agent.contains(mark)).map_or("", |(_, name)| *name);
    // Most say to be Chrome and Safari as well, so these come last.
    let browser = first(&[
        ("Edg", "Edge"),
        ("OPR/", "Opera"),
        ("SamsungBrowser/", "Samsung Internet"),
        ("Firefox/", "Firefox"),
        ("FxiOS/", "Firefox"),
        ("CriOS/", "Chrome"),
        ("Chrome/", "Chrome"),
        ("Safari/", "Safari"),
        ("curl/", "curl"),
    ]);
    let system = first(&[
        ("iPhone", "iPhone"),
        ("iPad", "iPad"),
        ("Android", "Android"),
        ("Windows", "Windows"),
        ("CrOS", "ChromeOS"),
        ("Macintosh", "Mac"),
        ("Linux", "Linux"),
    ]);
    (browser, system)
}

/// What people call a device, as in the panel.
pub fn device_name(user_agent: &str) -> String {
    let (browser, system) = names_of(user_agent);
    let browser = if browser.is_empty() { "Unknown browser" } else { browser };
    if system.is_empty() { browser.into() } else { format!("{browser} on {system}") }
}

pub struct Devices {
    path: PathBuf,
    /// By the hash of the token.
    all: HashMap<String, Device>,
    saved_at: u64,
}

impl Devices {
    pub fn load(path: &Path, now: u64) -> Self {
        // A damaged file means that everybody signs in again, nothing more.
        let list: Vec<Device> = std::fs::read(path).ok().and_then(|raw| serde_json::from_slice(&raw).ok()).unwrap_or_default();
        let all = list.into_iter().filter(|d| !d.is_over(now)).map(|d| (d.token_hash.clone(), d)).collect();
        // The first use is written down at once: a host may never run for an hour.
        Self { path: path.to_path_buf(), all, saved_at: 0 }
    }

    fn save(&mut self, now: u64) {
        let mut list: Vec<&Device> = self.all.values().collect();
        list.sort_by(|a, b| (a.created_at, &a.id).cmp(&(b.created_at, &b.id)));
        let saved = serde_json::to_string_pretty(&list)
            .map_err(|e| e.to_string())
            .and_then(|json| crate::state::save_secret_text(&self.path, &json));
        if let Err(e) = saved {
            eprintln!("{e}");
        }
        self.saved_at = now;
    }

    /// The token for the browser. It is not kept.
    pub fn add(&mut self, login: Login, credential: &str, now: u64) -> String {
        self.all.retain(|_, d| !d.is_over(now));
        let token = format!("timely_{}", crate::auth::random_hex(32));
        let (browser, system) = names_of(&login.user_agent);
        let device = Device {
            id: crate::auth::random_hex(8),
            token_hash: hash_secret_sha256(&token),
            username: login.username,
            role: login.role,
            realm: login.realm,
            external: login.external,
            keep: login.keep,
            created_at: now,
            last_used: now,
            expires_at: now + if login.keep { KEPT } else { SHORT },
            confirmed_at: now,
            proof: proof(&token, credential),
            ip: login.ip,
            browser: browser.into(),
            system: system.into(),
        };
        let mut theirs: Vec<_> = self.all.values().filter(|d| d.same_person(&device)).map(|d| (d.keep, d.last_used, d.token_hash.clone())).collect();
        if theirs.len() >= PER_USER {
            theirs.sort();
            for (_, _, key) in &theirs[..=theirs.len() - PER_USER] {
                self.all.remove(key);
            }
        }
        self.all.insert(device.token_hash.clone(), device);
        self.save(now);
        token
    }

    /// The device with this token, if it is still signed in. `credential` says
    /// what the password of a user is on the host now, `None` without the user.
    pub fn find(&self, token: &str, now: u64, credential: impl FnOnce(&Device) -> Option<String>) -> Option<Device> {
        let device = self.all.get(&hash_secret_sha256(token))?;
        if device.is_over(now) || credential(device).is_none_or(|c| proof(token, &c) != device.proof) {
            return None;
        }
        Some(device.clone())
    }

    /// Whether [`Self::used`] has something to do. Once a minute is enough.
    pub fn is_due(device: &Device, now: u64) -> bool {
        now >= device.last_used + 60
    }

    pub fn used(&mut self, key: &str, now: u64) {
        let Some(d) = self.all.get_mut(key) else { return };
        d.last_used = now;
        if d.keep {
            d.expires_at = (now + KEPT).min(d.created_at + KEPT_AT_MOST);
        }
        if now >= self.saved_at + SAVE_EVERY {
            self.save(now);
        }
    }

    pub fn confirmed(&mut self, key: &str, now: u64) {
        if let Some(d) = self.all.get_mut(key) {
            d.confirmed_at = now;
            self.save(now);
        }
    }

    /// The devices of the person who asks, the own one first.
    pub fn list(&self, of: &Device, now: u64) -> Vec<DeviceView> {
        let mut list: Vec<&Device> = self.all.values().filter(|d| d.same_person(of) && !d.is_over(now)).collect();
        list.sort_by_key(|d| (d.token_hash != of.token_hash, std::cmp::Reverse(d.last_used), d.id.clone()));
        list.into_iter()
            .map(|d| DeviceView {
                id: d.id.clone(),
                browser: d.browser.clone(),
                system: d.system.clone(),
                ip: d.ip.clone(),
                keep: d.keep,
                created_at: d.created_at,
                last_used: d.last_used,
                expires_at: d.expires_at,
                current: d.token_hash == of.token_hash,
            })
            .collect()
    }

    /// Takes away the devices that `which` picks. Says how many.
    pub fn sign_out(&mut self, now: u64, which: impl Fn(&Device) -> bool) -> usize {
        let before = self.all.len();
        self.all.retain(|_, d| !which(d));
        let gone = before - self.all.len();
        if gone > 0 {
            self.save(now);
        }
        gone
    }

    /// After a new password of a user: all others are signed out, the device
    /// that changed it stays.
    pub fn password_changed(&mut self, username: &str, token: Option<&str>, credential: &str, now: u64) -> usize {
        if let Some(token) = token {
            if let Some(d) = self.all.get_mut(&hash_secret_sha256(token)).filter(|d| !d.external && d.username == username) {
                d.proof = proof(token, credential);
                self.save(now);
            }
        }
        self.sign_out(now, others_of(username, token))
    }
}

/// The devices of a user of this host, without the one with `token`.
pub fn others_of<'a>(username: &'a str, token: Option<&str>) -> impl Fn(&Device) -> bool + 'a {
    let own = token.map(hash_secret_sha256);
    move |d| !d.external && d.username == username && own.as_deref() != Some(d.key())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dir(PathBuf);
    impl Dir {
        fn new() -> Self {
            Self(std::env::temp_dir().join(format!("timely-devices-{}", crate::auth::random_hex(6))))
        }
        fn file(&self) -> PathBuf {
            self.0.join("sessions.json")
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const START: u64 = 1_800_000_000;

    fn login(user: &str, keep: bool) -> Login {
        Login { username: user.into(), role: "Administrator".into(), keep, ip: "192.0.2.7".into(), ..Default::default() }
    }

    fn pw(password: &str) -> impl FnOnce(&Device) -> Option<String> + '_ {
        move |_| Some(password.to_string())
    }

    #[test]
    fn a_normal_login_ends_after_twelve_hours_even_in_use() {
        let dir = Dir::new();
        let mut all = Devices::load(&dir.file(), START);
        let token = all.add(login("root", false), "a", START);
        let key = all.find(&token, START, pw("a")).unwrap().key().to_string();
        all.used(&key, START + 11 * HOUR);
        assert!(all.find(&token, START + SHORT - 1, pw("a")).is_some());
        assert!(all.find(&token, START + SHORT, pw("a")).is_none());
    }

    #[test]
    fn a_kept_login_lasts_seven_days_from_its_last_use_and_ninety_at_most() {
        let dir = Dir::new();
        let mut all = Devices::load(&dir.file(), START);
        let unused = all.add(login("root", true), "a", START);
        let token = all.add(login("root", true), "a", START);
        let key = all.find(&token, START, pw("a")).unwrap().key().to_string();
        let mut now = START;
        while now + 6 * DAY < START + KEPT_AT_MOST {
            now += 6 * DAY;
            assert!(all.find(&token, now, pw("a")).is_some(), "day {}", (now - START) / DAY);
            all.used(&key, now);
        }
        assert!(all.find(&unused, START + KEPT, pw("a")).is_none());
        assert!(all.find(&token, START + KEPT_AT_MOST - 1, pw("a")).is_some());
        assert!(all.find(&token, START + KEPT_AT_MOST, pw("a")).is_none());
    }

    #[test]
    fn logins_survive_a_restart_and_the_file_signs_nobody_in() {
        let dir = Dir::new();
        let mut all = Devices::load(&dir.file(), START);
        let token = all.add(login("root", true), "a", START);
        let short = all.add(login("root", false), "a", START);
        let text = std::fs::read_to_string(dir.file()).unwrap();
        for secret in [&token, &short] {
            assert!(!text.contains(secret.as_str()) && !text.contains(secret.trim_start_matches("timely_")));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(dir.file()).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let again = Devices::load(&dir.file(), START + HOUR);
        let device = again.find(&token, START + HOUR, pw("a")).unwrap();
        assert!(again.find(&short, START + HOUR, pw("a")).is_some());
        // What the file holds is not a token.
        for stored in [device.key(), device.proof.as_str(), device.id.as_str()] {
            assert!(again.find(stored, START + HOUR, pw("a")).is_none());
        }
        assert!(Devices::load(&dir.file(), START + KEPT).all.is_empty());

        std::fs::write(dir.file(), "[{").unwrap();
        let mut damaged = Devices::load(&dir.file(), START);
        assert!(damaged.find(&token, START, pw("a")).is_none());
        let new = damaged.add(login("root", false), "a", START);
        assert!(Devices::load(&dir.file(), START).find(&new, START, pw("a")).is_some());
    }

    #[test]
    fn a_host_that_runs_shortly_every_day_keeps_its_logins() {
        let dir = Dir::new();
        let token = Devices::load(&dir.file(), START).add(login("root", true), "a", START);
        for day in 1..=20 {
            let now = START + day * DAY;
            let mut all = Devices::load(&dir.file(), now);
            let key = all.find(&token, now, pw("a")).unwrap_or_else(|| panic!("day {day}")).key().to_string();
            all.used(&key, now);
        }
    }

    #[test]
    fn a_new_password_signs_out_all_others() {
        let dir = Dir::new();
        let mut all = Devices::load(&dir.file(), START);
        let here = all.add(login("alice", true), "old", START);
        let phone = all.add(login("alice", true), "old", START);
        let bob = all.add(login("bob", true), "old", START);
        let other_alice = all.add(Login { realm: "corp".into(), external: true, ..login("alice", true) }, "corp", START);
        // Changed behind the back of the panel: nobody is in any more.
        assert!(all.find(&here, START, pw("new")).is_none());

        assert_eq!(all.password_changed("alice", Some(&here), "new", START), 1);
        assert!(all.find(&here, START, pw("new")).is_some());
        assert!(all.find(&phone, START, pw("new")).is_none() && all.find(&phone, START, pw("old")).is_none());
        assert!(all.find(&bob, START, pw("old")).is_some() && all.find(&other_alice, START, pw("corp")).is_some());

        // An administrator changes it for somebody: all of them, not the own one.
        assert_eq!(all.password_changed("alice", Some(&bob), "newer", START), 1);
        assert!(all.find(&here, START, pw("newer")).is_none() && all.find(&bob, START, pw("old")).is_some());
        assert!(Devices::load(&dir.file(), START).find(&bob, START, |_| None).is_none());
    }

    #[test]
    fn everybody_sees_and_signs_out_only_the_own_devices() {
        let dir = Dir::new();
        let mut all = Devices::load(&dir.file(), START);
        let here = all.add(login("alice", true), "a", START);
        all.add(login("alice", false), "a", START + 5);
        all.add(login("bob", true), "a", START);
        let me = all.find(&here, START + 9, pw("a")).unwrap();
        let list = all.list(&me, START + 9);
        assert_eq!(list.iter().map(|d| d.current).collect::<Vec<_>>(), [true, false]);
        assert!(!serde_json::to_string(&list).unwrap().contains(me.key()));

        assert_eq!(all.sign_out(START, |d| d.same_person(&me) && d.id == list[1].id), 1);
        assert_eq!(all.list(&me, START + 9).len(), 1);
        assert_eq!(all.all.len(), 2);
    }

    #[test]
    fn the_password_is_asked_for_again_after_twelve_hours() {
        let dir = Dir::new();
        let mut all = Devices::load(&dir.file(), START);
        let token = all.add(login("root", true), "a", START);
        let at = |all: &Devices, now: u64| all.find(&token, now, pw("a")).unwrap().needs_password(now);
        assert!(!at(&all, START + CONFIRM_AFTER - 1));
        let later = START + 2 * DAY;
        let key = all.find(&token, later, pw("a")).unwrap().key().to_string();
        // Using the panel is not entering the password.
        all.used(&key, later);
        assert!(at(&all, later));
        all.confirmed(&key, later);
        assert!(!at(&all, later) && at(&all, later + CONFIRM_AFTER));
        assert!(!at(&Devices::load(&dir.file(), later), later));
    }

    #[test]
    fn a_script_does_not_push_out_a_kept_login() {
        let dir = Dir::new();
        let mut all = Devices::load(&dir.file(), START);
        let phone = all.add(login("root", true), "a", START);
        let last = (1..=PER_USER as u64 + 5).map(|i| all.add(login("root", false), "a", START + i)).last().unwrap();
        assert_eq!(all.all.len(), PER_USER);
        assert!(all.find(&phone, START + 99, pw("a")).is_some() && all.find(&last, START + 99, pw("a")).is_some());
    }

    #[test]
    fn devices_have_names() {
        let ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36";
        assert_eq!(names_of(ua), ("Chrome", "Windows"));
        assert_eq!(names_of(&format!("{ua} Edg/143.0.0.0")), ("Edge", "Windows"));
        assert_eq!(names_of("Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Mobile/15E148 Safari/604.1"), ("Safari", "iPhone"));
        assert_eq!(names_of("Mozilla/5.0 (Linux; Android 16; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Mobile Safari/537.36"), ("Chrome", "Android"));
        assert_eq!(names_of("Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0"), ("Firefox", "Linux"));
        assert_eq!(names_of("<script>"), ("", ""));
        assert_eq!(device_name(ua), "Chrome on Windows");
        assert_eq!(device_name("curl/8.14.1"), "curl");
        assert_eq!(device_name("<script>"), "Unknown browser");
    }
}
