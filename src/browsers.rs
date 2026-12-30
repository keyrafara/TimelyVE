//! The browsers that signed in to each account, to tell about a new one. A
//! browser is known by a cookie of its own, which signs nobody in. On disk is
//! only the SHA-256 of it.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

use crate::auth::hash_secret_sha256;
use crate::devices::Login;
use crate::login_limit::ClientKey;

pub const FILE: &str = "/etc/timely/browsers.json";
/// Browsers keep a cookie for 400 days at most, so nothing here lasts longer.
pub const KEPT: u64 = 400 * 24 * 3600;
const PER_ACCOUNT: usize = 50;

#[derive(Debug, Serialize, Deserialize)]
struct Browser {
    /// Of the cookie.
    hash: String,
    /// Of its address and what it says to be.
    from: String,
    /// It brought the cookie along to a later login.
    #[serde(default)]
    returned: bool,
    last_used: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct Account {
    username: String,
    #[serde(default)]
    realm: String,
    #[serde(default)]
    external: bool,
    browsers: Vec<Browser>,
}

/// The cookie of a browser, or a new one for a browser without.
pub struct Mark {
    pub value: String,
    brought: bool,
}

impl Mark {
    pub fn of(cookie: Option<String>) -> Self {
        match cookie.filter(|c| c.len() == 64 && c.bytes().all(|b| b.is_ascii_hexdigit())) {
            Some(value) => Self { value, brought: true },
            None => Self { value: crate::auth::random_hex(32), brought: false },
        }
    }
}

/// How the account is called here. A directory does not tell Alice from alice.
fn name_of(login: &Login) -> String {
    if login.external { login.username.trim().to_lowercase() } else { login.username.clone() }
}

/// How often one address is new with the same browser and no cookie. Programs
/// that sign in never bring one along. Two people may have the same browser.
fn told_at_most(user_agent: &str) -> usize {
    if user_agent.starts_with("Mozilla/") { 3 } else { 1 }
}

pub struct Browsers {
    path: PathBuf,
    accounts: Vec<Account>,
}

impl Browsers {
    pub fn load(path: &Path) -> Self {
        // A damaged file means that all begin anew, nothing more.
        let accounts = std::fs::read(path).ok().and_then(|raw| serde_json::from_slice(&raw).ok()).unwrap_or_default();
        Self { path: path.to_path_buf(), accounts }
    }

    fn save(&self) {
        let saved = serde_json::to_string_pretty(&self.accounts)
            .map_err(|e| e.to_string())
            .and_then(|json| crate::state::save_secret_text(&self.path, &json));
        if let Err(e) = saved {
            eprintln!("{e}");
        }
    }

    /// Notes who signed in with which browser. True when the browser is new to
    /// this account. The first one of an account only gets noted.
    pub fn signed_in(&mut self, login: &Login, mark: &Mark, now: u64) -> bool {
        for a in &mut self.accounts {
            a.browsers.retain(|b| now < b.last_used + KEPT);
        }
        // The users of this host are removed with their user, others by time.
        self.accounts.retain(|a| !a.external || !a.browsers.is_empty());
        let new = self.note(login, mark, now);
        self.save();
        new
    }

    fn note(&mut self, login: &Login, mark: &Mark, now: u64) -> bool {
        let client = match ClientKey::parse(&login.ip) {
            ClientKey::Shared => String::new(),
            key => format!("{key:?}"),
        };
        let browser = Browser {
            hash: hash_secret_sha256(&mark.value),
            from: hash_secret_sha256(&format!("{client}\n{}", login.user_agent)),
            returned: false,
            last_used: now,
        };
        let username = name_of(login);
        let Some(account) = self.accounts.iter_mut().find(|a| a.username == username && a.realm == login.realm && a.external == login.external) else {
            self.accounts.push(Account { username, realm: login.realm.clone(), external: login.external, browsers: vec![browser] });
            return false;
        };
        if let Some(known) = account.browsers.iter_mut().find(|b| b.hash == browser.hash) {
            known.returned = true;
            known.last_used = now;
            return false;
        }
        if !mark.brought {
            let mut same: Vec<&mut Browser> = account.browsers.iter_mut().filter(|b| !b.returned && b.from == browser.from).collect();
            if same.len() >= told_at_most(&login.user_agent) {
                same.iter_mut().for_each(|b| b.last_used = now);
                return false;
            }
        }
        if account.browsers.len() >= PER_ACCOUNT {
            if let Some(i) = (0..account.browsers.len()).min_by_key(|i| (account.browsers[*i].returned, account.browsers[*i].last_used)) {
                account.browsers.remove(i);
            }
        }
        account.browsers.push(browser);
        true
    }

    fn forget(&mut self, which: impl Fn(&Account) -> bool) {
        let before = self.accounts.len();
        self.accounts.retain(|a| !which(a));
        if self.accounts.len() != before {
            self.save();
        }
    }

    /// A user of this host who was removed.
    pub fn forget_user(&mut self, username: &str) {
        self.forget(|a| !a.external && a.username == username);
    }

    pub fn forget_realm(&mut self, realm: &str) {
        self.forget(|a| a.external && a.realm == realm);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;
    const CHROME: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36";

    struct Dir(PathBuf);
    impl Dir {
        fn new() -> Self {
            Self(std::env::temp_dir().join(format!("timely-browsers-{}", crate::auth::random_hex(6))))
        }
        fn load(&self) -> Browsers {
            Browsers::load(&self.0.join("browsers.json"))
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn login(user: &str, ip: &str, user_agent: &str) -> Login {
        Login { username: user.into(), ip: ip.into(), user_agent: user_agent.into(), ..Default::default() }
    }

    fn new() -> Mark {
        Mark::of(None)
    }

    #[test]
    fn a_browser_is_new_once_for_each_account() {
        let dir = Dir::new();
        let root = login("root", "192.0.2.7", CHROME);
        let (desk, phone) = (new(), new());
        assert!(!dir.load().signed_in(&root, &desk, NOW), "the first one is only noted");
        let desk = Mark::of(Some(desk.value));
        assert!(!dir.load().signed_in(&root, &desk, NOW + 1));
        assert!(dir.load().signed_in(&root, &phone, NOW + 2));
        let phone = Mark::of(Some(phone.value));
        assert!(!dir.load().signed_in(&login("root", "198.51.100.1", "another version"), &phone, NOW + 3));
        // The same browser, but another account, which has one already.
        let bob = login("bob", "192.0.2.7", CHROME);
        assert!(!dir.load().signed_in(&bob, &new(), NOW));
        assert!(dir.load().signed_in(&bob, &desk, NOW));
        // A cookie that nobody knows.
        assert!(dir.load().signed_in(&root, &Mark::of(Some("ab".repeat(32))), NOW));
    }

    #[test]
    fn a_program_without_cookies_is_told_of_once() {
        let dir = Dir::new();
        let mut all = dir.load();
        all.signed_in(&login("root", "192.0.2.7", CHROME), &new(), NOW);
        let days = |all: &mut Browsers, ip: &str, agent: &str| (0..900).filter(|d| all.signed_in(&login("root", ip, agent), &new(), NOW + d * 86400)).count();
        assert_eq!(days(&mut all, "192.0.2.9", "curl/8.14.1"), 1);
        assert_eq!(days(&mut all, "192.0.2.10", "curl/8.14.1"), 1);
        assert_eq!(days(&mut all, "", ""), 1);
        // One that says to be Chrome.
        assert_eq!(days(&mut all, "192.0.2.9", CHROME), 3);
        // Its address changes within its network every day.
        let told = (0..99).filter(|i| all.signed_in(&login("root", &format!("2001:db8::{i:x}"), "curl/8.14.1"), &new(), NOW)).count();
        assert_eq!(told, 1);
    }

    #[test]
    fn a_new_browser_beside_one_that_comes_back_is_new() {
        let dir = Dir::new();
        let mut all = dir.load();
        let root = login("root", "192.0.2.7", CHROME);
        for _ in 0..5 {
            let mark = new();
            let first = all.accounts.is_empty();
            assert_eq!(all.signed_in(&root, &mark, NOW), !first);
            assert!(!all.signed_in(&root, &Mark::of(Some(mark.value)), NOW));
        }
    }

    #[test]
    fn the_file_signs_nobody_in_and_does_not_grow_without_end() {
        let dir = Dir::new();
        let mut all = dir.load();
        let kept = new();
        all.signed_in(&login("root", "192.0.2.7", CHROME), &kept, NOW);
        let kept = Mark::of(Some(kept.value));
        all.signed_in(&login("root", "192.0.2.7", CHROME), &kept, NOW);
        for i in 0..200 {
            all.signed_in(&login("root", &format!("198.51.100.{i}"), "curl"), &new(), NOW + 1);
        }
        assert_eq!(all.accounts[0].browsers.len(), PER_ACCOUNT);
        assert!(!all.signed_in(&login("root", "", ""), &kept, NOW + 2), "the one that comes back stays");
        let path = dir.0.join("browsers.json");
        assert!(!std::fs::read_to_string(&path).unwrap().contains(&kept.value));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }

        // Long after: the user of the host is still known, so a browser is new.
        let alice = Login { realm: "corp".into(), external: true, ..login("Alice", "192.0.2.7", CHROME) };
        all.signed_in(&alice, &new(), NOW);
        assert!(all.signed_in(&login("root", "", ""), &new(), NOW + 2 * KEPT));
        assert_eq!(all.accounts.len(), 1);

        std::fs::write(&path, "[{").unwrap();
        assert!(!dir.load().signed_in(&login("root", "", ""), &new(), NOW));
    }

    #[test]
    fn users_who_are_removed_leave_nothing() {
        let dir = Dir::new();
        let mut all = dir.load();
        let corp = |name: &str| Login { realm: "corp".into(), external: true, ..login(name, "192.0.2.7", CHROME) };
        all.signed_in(&login("alice", "192.0.2.7", CHROME), &new(), NOW);
        all.signed_in(&corp("alice"), &new(), NOW);
        assert!(all.signed_in(&corp(" Alice"), &new(), NOW), "the same person in a directory");
        all.forget_user("alice");
        assert_eq!(dir.load().accounts.iter().map(|a| a.external).collect::<Vec<_>>(), [true]);
        all.forget_realm("corp");
        assert!(dir.load().accounts.is_empty());
    }

    #[test]
    fn only_a_mark_from_here_counts() {
        assert!(Mark::of(Some(new().value)).brought);
        for bad in ["", "x", &"zz".repeat(32), &"ab".repeat(33)] {
            let mark = Mark::of(Some(bad.to_string()));
            assert!(!mark.brought && mark.value.len() == 64);
        }
    }
}
