use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::kvm::sanitize_tag;

const SHARES_FILE: &str = "/etc/timely/smb-shares.json";
const SMB_USERS_FILE: &str = "/etc/timely/smb-users.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmbShare {
    pub name: String,
    pub path: String,
    #[serde(default = "default_true")]
    pub browseable: bool,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default = "default_true")]
    pub guest_ok: bool,
    #[serde(default)]
    pub valid_users: String,
    /// Switched off when its last user was removed: without a list, Samba lets
    /// all users in.
    #[serde(default = "default_true")]
    pub available: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
pub struct AddShareRequest {
    pub name: String,
    pub path: String,
    pub browseable: Option<bool>,
    pub read_only: Option<bool>,
    pub guest_ok: Option<bool>,
    pub valid_users: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SetSmbUserRequest {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SmbStatus {
    pub installed: bool,
    pub active: bool,
    pub shares: Vec<ShareView>,
    pub users: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ShareView {
    #[serde(flatten)]
    share: SmbShare,
    /// The folder lets its users write, or the share is for reading only.
    writable: bool,
}

pub fn list_shares() -> Vec<SmbShare> {
    fs::read_to_string(SHARES_FILE)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_shares(list: &[SmbShare]) -> Result<(), String> {
    let _ = fs::create_dir_all("/etc/timely");
    crate::state::save_json(SHARES_FILE, &list.to_vec())
}

pub fn list_smb_users() -> Vec<String> {
    fs::read_to_string(SMB_USERS_FILE)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_smb_users(list: &[String]) -> Result<(), String> {
    let _ = fs::create_dir_all("/etc/timely");
    crate::state::save_json(SMB_USERS_FILE, &list.to_vec())
}

pub fn smb_status() -> SmbStatus {
    let installed = Path::new("/usr/sbin/smbd").exists();
    let active = if installed {
        Command::new("systemctl")
            .args(["is-active", "smbd"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "active")
            .unwrap_or(false)
    } else {
        false
    };
    SmbStatus {
        installed,
        active,
        shares: list_shares().into_iter().map(|share| ShareView { writable: share.read_only || may_write(&share.path), share }).collect(),
        users: list_smb_users(),
    }
}

pub async fn install_samba() -> Result<(), String> {
    let _ = tokio::process::Command::new("dpkg")
        .env("DEBIAN_FRONTEND", "noninteractive")
        .args(["--configure", "-a"])
        .status()
        .await;
    let _ = tokio::process::Command::new("apt-get")
        .env("DEBIAN_FRONTEND", "noninteractive")
        .args(["update", "-q"])
        .status()
        .await;
    let out = tokio::process::Command::new("apt-get")
        .env("DEBIAN_FRONTEND", "noninteractive")
        .args(["install", "-y", "samba"])
        .output()
        .await
        .map_err(|e| format!("apt-get install samba failed: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    apply_smb_config()
}

/// Everybody who may write into a share does so with this group, and files keep
/// the user who made them.
pub const GROUP: &str = "timely-nas";
const CONF: &str = "/etc/samba/smb.conf";
const MARK: &str = "# Written by TimelyVE. Changes are lost, use the panel.";

pub fn render_smb_conf(shares: &[SmbShare]) -> String {
    let mut conf = format!(
        "{MARK}\n[global]\n   workgroup = WORKGROUP\n   server string = TimelyVE NAS\n   security = user\n   map to guest = Bad User\n   invalid users = root\n   dns proxy = no\n",
    );
    let yes = |on: bool| if on { "yes" } else { "no" };
    for s in shares {
        conf.push_str(&format!(
            "\n[{}]\n   path = {}\n   browseable = {}\n   read only = {}\n   guest ok = {}\n   force group = {GROUP}\n   create mask = 0664\n   directory mask = 2775\n   veto files = /{}/\n",
            s.name,
            s.path,
            yes(s.browseable),
            yes(s.read_only),
            yes(s.guest_ok),
            crate::nas_files::TRASH,
        ));
        if !s.available {
            conf.push_str("   available = no\n");
        }
        if !s.valid_users.trim().is_empty() {
            conf.push_str(&format!("   valid users = {}\n", s.valid_users.trim()));
        }
    }
    conf
}

fn installed() -> bool {
    Path::new("/usr/sbin/smbd").exists()
}

fn run(program: &str, args: &[&str]) -> Result<(), String> {
    let out = Command::new(program).args(args).output().map_err(|e| format!("{program}: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    let why = String::from_utf8_lossy(&out.stderr).lines().map(str::trim).filter(|l| !l.is_empty()).collect::<Vec<_>>().join(" ");
    Err(if why.is_empty() { format!("{program} failed") } else { why })
}

/// Connections that are open go on.
fn reload() -> Result<(), String> {
    if run("systemctl", &["is-active", "--quiet", "smbd"]).is_ok() {
        run("systemctl", &["reload", "smbd"])?;
    } else {
        run("systemctl", &["enable", "--now", "smbd"])?;
    }
    run("systemctl", &["is-active", "--quiet", "smbd"]).map_err(|_| "Samba does not run with the new settings".to_string())
}

/// Puts the settings of Samba in place for these shares. When Samba does not
/// take them, those of before come back.
fn use_shares(shares: &[SmbShare]) -> Result<(), String> {
    let _ = fs::create_dir_all("/etc/samba");
    if !group_exists() {
        run("groupadd", &["--system", GROUP])?;
    }
    let before = fs::read_to_string(CONF).ok();
    // One that the administrator wrote is kept beside it.
    if let Some(own) = before.as_deref().filter(|b| !b.starts_with(MARK) && !b.contains("server string = TimelyVE NAS")) {
        let kept = format!("{CONF}.before-timelyve");
        if !Path::new(&kept).exists() {
            crate::state::save_text(&kept, own)?;
        }
    }
    let new = render_smb_conf(shares);
    if installed() {
        let tried = format!("{CONF}.new");
        crate::state::save_text(&tried, &new)?;
        let res = run("testparm", &["-s", &tried]);
        let _ = fs::remove_file(&tried);
        res.map_err(|e| format!("Samba does not accept these settings: {e}"))?;
    }
    crate::state::save_text(CONF, &new).map_err(|e| format!("Failed writing {CONF}: {e}"))?;
    if installed() {
        if let Err(e) = reload() {
            if let Some(before) = before {
                let _ = crate::state::save_text(CONF, &before);
                let _ = run("systemctl", &["restart", "smbd"]);
            }
            return Err(format!("The shares are as they were before: {e}"));
        }
    }
    Ok(())
}

pub fn apply_smb_config() -> Result<(), String> {
    let _lock = crate::state::lock();
    use_shares(&list_shares())
}

fn change_shares<T>(change: impl FnOnce(&mut Vec<SmbShare>) -> Result<T, String>) -> Result<T, String> {
    let _lock = crate::state::lock();
    let mut list = list_shares();
    let out = change(&mut list)?;
    use_shares(&list)?;
    save_shares(&list)?;
    Ok(out)
}

fn gid() -> Option<u32> {
    let all = fs::read_to_string("/etc/group").ok()?;
    all.lines().find_map(|l| l.strip_prefix(GROUP)?.strip_prefix(':')?.split(':').nth(1)?.parse().ok())
}

fn group_exists() -> bool {
    gid().is_some()
}

pub(crate) fn is_forbidden_smb_path(raw: &str) -> bool {
    let norm = raw.trim().trim_end_matches('/');
    let own = ["", "/var", "/home", "/mnt", "/media", "/srv", "/opt"];
    let with_all_in_it = [
        "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/root", "/proc", "/sys", "/dev", "/run", "/var/lib/timely", "/var/lib/timelyve",
        "/var/lib/lxc", "/var/lib/samba", "/var/lib/docker", "/var/log", "/var/run",
    ];
    let check = |p: &str| {
        let t = p.trim_end_matches('/');
        own.contains(&t) || with_all_in_it.iter().any(|f| t == *f || t.strip_prefix(f).is_some_and(|r| r.starts_with('/')))
    };
    if check(norm) {
        return true;
    }
    // What is there of it, and the rest.
    let mut there = Path::new(norm);
    let mut rest = Vec::new();
    loop {
        if let Ok(real) = fs::canonicalize(there) {
            return check(&rest.iter().rev().fold(real, |p, n| p.join(n)).to_string_lossy());
        }
        let (Some(name), Some(above)) = (there.file_name(), there.parent()) else { return true };
        rest.push(name.to_os_string());
        there = above;
    }
}

fn check_path(raw: &str) -> Result<String, String> {
    let path = raw.trim();
    // Samba has a meaning of its own for some signs.
    if !path.starts_with('/') || path.contains("..") || path.chars().any(|c| c.is_control() || "%\"\\;#".contains(c)) || is_forbidden_smb_path(path) {
        return Err("Share path must be a dedicated non-system absolute path".into());
    }
    Ok(path.trim_end_matches('/').to_string())
}

fn check_users(raw: &str) -> Result<String, String> {
    let names: Vec<&str> = raw.split([',', ' ']).filter(|n| !n.is_empty()).collect();
    if names.iter().any(|n| !n.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-+@".contains(&b))) {
        return Err("Invalid valid_users string".into());
    }
    Ok(names.join(" "))
}

/// A folder that is not there yet is made for everybody who may use the share.
/// One that is there stays as it is.
fn make_folder(path: &str) -> Result<(), String> {
    let p = Path::new(path);
    if p.is_dir() {
        return Ok(());
    }
    fs::create_dir_all(p).map_err(|e| format!("{path}: {e}"))?;
    if !group_exists() {
        run("groupadd", &["--system", GROUP])?;
    }
    std::os::unix::fs::lchown(p, None, gid()).map_err(|e| format!("{path}: {e}"))?;
    fs::set_permissions(p, std::os::unix::fs::PermissionsExt::from_mode(0o2775)).map_err(|e| format!("{path}: {e}"))
}

/// Whether the users of the share can write into its folder.
fn may_write(path: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(path).is_ok_and(|m| m.mode() & 0o003 == 0o003 || (Some(m.gid()) == gid() && m.mode() & 0o030 == 0o030))
}

pub fn add_share(req: AddShareRequest) -> Result<SmbShare, String> {
    let name = sanitize_tag(&req.name)?;
    // Samba makes something else of these.
    if ["global", "homes", "printers", "print$", "ipc$"].contains(&name.to_ascii_lowercase().as_str()) {
        return Err(format!("'{name}' cannot be the name of a share"));
    }
    let path = check_path(&req.path)?;
    let share = SmbShare {
        name,
        path,
        browseable: req.browseable.unwrap_or(true),
        read_only: req.read_only.unwrap_or(false),
        guest_ok: req.guest_ok.unwrap_or(true),
        valid_users: check_users(req.valid_users.as_deref().unwrap_or_default())?,
        available: true,
    };
    change_shares(|list| {
        if list.iter().any(|s| s.name.eq_ignore_ascii_case(&share.name)) {
            return Err(format!("SMB share '{}' already exists", share.name));
        }
        make_folder(&share.path)?;
        list.push(share.clone());
        Ok(share)
    })
}

#[derive(Debug, Deserialize)]
pub struct EditShareRequest {
    pub path: Option<String>,
    pub browseable: Option<bool>,
    pub read_only: Option<bool>,
    pub guest_ok: Option<bool>,
    pub valid_users: Option<String>,
    /// Give the group of the shares the right to write to all that is in the
    /// folder. The owners stay.
    #[serde(default)]
    pub let_users_write: bool,
}

pub fn edit_share(name: &str, req: EditShareRequest) -> Result<SmbShare, String> {
    let path = req.path.as_deref().map(check_path).transpose()?;
    let users = req.valid_users.as_deref().map(check_users).transpose()?;
    let share = change_shares(|list| {
        let s = list.iter_mut().find(|s| s.name == name).ok_or_else(|| format!("SMB share '{name}' not found"))?;
        if let Some(path) = path {
            make_folder(&path)?;
            s.path = path;
        }
        s.browseable = req.browseable.unwrap_or(s.browseable);
        s.read_only = req.read_only.unwrap_or(s.read_only);
        s.guest_ok = req.guest_ok.unwrap_or(s.guest_ok);
        if let Some(users) = users {
            s.valid_users = users;
            s.available = true;
        }
        Ok(s.clone())
    })?;
    if req.let_users_write {
        let gid = gid().ok_or("The group of the shares is missing")?;
        crate::nas_files::give_to_group(Path::new(&share.path), gid)?;
    }
    Ok(share)
}

pub fn delete_share(name: &str) -> Result<(), String> {
    change_shares(|list| {
        list.retain(|s| s.name != name);
        Ok(())
    })
}

fn uid_of(user: &str) -> Option<u32> {
    let out = Command::new("id").args(["-u", "--", user]).output().ok().filter(|o| o.status.success())?;
    String::from_utf8_lossy(&out.stdout).trim().parse().ok()
}

pub fn set_smb_user(username: &str, password: &str) -> Result<(), String> {
    let _lock = crate::state::lock();
    let user = sanitize_tag(username)?;
    if password.len() < 4 || password.contains('\n') {
        return Err("Password must be at least 4 characters".into());
    }
    match uid_of(&user) {
        // Files of the host belong to these.
        Some(id) if !(1000..60000).contains(&id) => return Err(format!("'{user}' is a user of the system itself. Choose another name")),
        Some(_) => {}
        None => run("useradd", &["-M", "-s", "/usr/sbin/nologin", &user])?,
    }
    let mut child = Command::new("smbpasswd")
        .args(["-a", "-s", &user])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("smbpasswd failed (install Samba first): {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = writeln!(stdin, "{password}\n{password}");
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    let mut users = list_smb_users();
    if !users.contains(&user) {
        users.push(user);
        let _ = save_smb_users(&users);
    }
    Ok(())
}

pub fn delete_smb_user(username: &str) -> Result<(), String> {
    let _lock = crate::state::lock();
    let user = sanitize_tag(username)?;
    if list_shares().iter().any(|s| names_of(&s.valid_users).any(|n| n == user)) {
        change_shares(|list| {
            list.iter_mut().for_each(|s| without_user(s, &user));
            Ok(())
        })?;
    }
    let _ = Command::new("smbpasswd").args(["-x", &user]).status();
    let mut users = list_smb_users();
    users.retain(|u| u != &user);
    save_smb_users(&users)
}

fn names_of(valid_users: &str) -> impl Iterator<Item = &str> {
    valid_users.split([',', ' ']).filter(|n| !n.is_empty())
}

fn without_user(s: &mut SmbShare, user: &str) {
    let had = names_of(&s.valid_users).count();
    let left: Vec<&str> = names_of(&s.valid_users).filter(|n| *n != user).collect();
    if left.len() < had && left.is_empty() {
        s.available = false;
    }
    s.valid_users = left.join(" ");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn share() -> SmbShare {
        serde_json::from_str(r#"{"name":"media","path":"/mnt/timely-disks/media"}"#).unwrap()
    }

    #[test]
    fn renders_valid_smb_conf() {
        let conf = render_smb_conf(&[share()]);
        for line in ["[media]", "path = /mnt/timely-disks/media", "guest ok = yes", "force group = timely-nas", "veto files = /.timely-trash/"] {
            assert!(conf.contains(line), "{line}");
        }
        assert!(!conf.contains("force user") && !conf.contains("available"));
    }

    #[test]
    fn a_share_without_its_last_user_is_not_for_all() {
        let mut s = SmbShare { guest_ok: false, valid_users: "ann, bob".into(), ..share() };
        without_user(&mut s, "eve");
        assert_eq!((s.valid_users.as_str(), s.available), ("ann bob", true));
        without_user(&mut s, "ann");
        without_user(&mut s, "bob");
        assert_eq!((s.valid_users.as_str(), s.available), ("", false));
        assert!(render_smb_conf(&[s]).contains("available = no"));
        // One for everybody stays so.
        let mut all = share();
        without_user(&mut all, "ann");
        assert!(all.available);
    }

    #[test]
    fn paths_and_names_that_samba_reads_differently() {
        for bad in ["/", "/etc", "/etc/x", "/usr/share", "/var", "/var/lib/lxc/a", "/mnt", "/proc/1/root", "relative", "/srv/a/../b", "/srv/%U", "/srv/a\n[x]", "/srv/a;b", "/no/such/../x"] {
            assert!(check_path(bad).is_err(), "{bad}");
        }
        assert_eq!(check_path(" /srv/media/ ").unwrap(), "/srv/media");
        let dir = std::env::temp_dir().join(format!("timely-smb-{}", crate::auth::random_hex(4)));
        fs::create_dir_all(&dir).unwrap();
        std::os::unix::fs::symlink("/etc", dir.join("link")).unwrap();
        assert!(is_forbidden_smb_path(&dir.join("link/new").to_string_lossy()), "through a link");
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(check_users("ann, bob").unwrap(), "ann bob");
        assert!(check_users("ann\nbob").is_err() && check_users("a]").is_err());
    }
}
