//! The AppArmor profile that LXC makes for each container.
//!
//! Docker of today reaches `/proc/sys/net` of its containers through an open
//! folder. AppArmor then sees the path without its beginning, `/sys/net/…`,
//! and a rule for the devices in `/sys` refuses it. There is no `net` in the
//! real `/sys`, so letting that one name pass opens nothing: what is reached is
//! `/proc/sys/net` of the container, which is allowed already. Newer LXC has no
//! such rule for these containers, and then nothing is changed here.

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

const LOADED: &str = "/sys/kernel/security/apparmor/policy/profiles";

/// The profile with `/sys/net` left out of that rule, or `None` if there is
/// nothing to change. Only for containers without privileges that may nest.
fn with_net(profile: &str) -> Option<String> {
    if !["### Configuration: nesting", "### Configuration: unprivileged container"].iter().all(|m| profile.lines().any(|l| l.trim() == *m)) {
        return None;
    }
    let mut changed = false;
    let lines: Vec<String> = profile
        .lines()
        .map(|line| {
            let names = line.trim().strip_prefix("deny /sys/[^").and_then(|r| r.strip_suffix("]*{,/**} wklx,"));
            match names.filter(|n| !n.contains('n') && n.bytes().all(|b| b.is_ascii_lowercase())) {
                Some(names) => {
                    changed = true;
                    [format!("[^{names}n]"), "n[^e]".into(), "ne[^t]".into(), "net?".into()].map(|n| format!("  deny /sys/{n}*{{,/**}} wklx,")).join("\n")
                }
                None => line.to_string(),
            }
        })
        .collect();
    changed.then(|| format!("{}\n", lines.join("\n")))
}

/// The container that a profile of LXC is for: `lxc-web_</var/lib/lxc>`.
fn container_of(profile: &str) -> Option<&str> {
    profile.trim().strip_prefix("lxc-")?.strip_suffix("_</var/lib/lxc>").filter(|n| !n.is_empty() && !n.contains('/') && *n != "." && *n != "..")
}

/// Name and content hash of what is loaded for containers.
fn loaded() -> Vec<(String, String)> {
    let read = |p: &Path, f: &str| fs::read_to_string(p.join(f)).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let Ok(all) = fs::read_dir(LOADED) else { return Vec::new() };
    all.flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("lxc-"))
        .filter_map(|e| {
            let p = e.path();
            let name = read(&p, "name").filter(|n| container_of(n).is_some())?;
            Some((name, read(&p, "sha256").or_else(|| read(&p, "sha1"))?))
        })
        .collect()
}

fn replace(name: &str) -> Result<(), String> {
    let Some(ct) = container_of(name) else { return Ok(()) };
    let file = format!("/var/lib/lxc/{ct}/apparmor/lxc-{ct}_<-var-lib-lxc>");
    let Some(new) = fs::read_to_string(file).ok().and_then(|text| with_net(&text)) else { return Ok(()) };
    let path = format!("/run/timely/profile-{ct}");
    crate::state::save_secret_text(Path::new(&path), &new)?;
    // Works for a container that runs, and changes nothing if it fails.
    let out = Command::new("apparmor_parser").args(["-r", "-K", &path]).output();
    let _ = fs::remove_file(&path);
    match out {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => Err(String::from_utf8_lossy(&o.stderr).trim().to_string()),
        Err(e) => Err(e.to_string()),
    }
}

/// LXC loads the profile when a container starts, also when it is restarted
/// from inside. Docker in it starts a few seconds later.
pub fn watch() {
    let mut done: HashMap<String, String> = HashMap::new();
    loop {
        let now = loaded();
        let mut changed = false;
        for (name, _) in now.iter().filter(|(name, hash)| done.get(name) != Some(hash)) {
            changed = true;
            if let Err(e) = replace(name) {
                eprintln!("AppArmor profile {name}: {e}");
            }
        }
        // What is there now is ours, or was fine as it was.
        done = if changed { loaded() } else { now }.into_iter().collect();
        std::thread::sleep(Duration::from_secs(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROFILE: &str = "profile \"lxc-a_</var/lib/lxc>\" {\n  deny /proc/sys/net?*{,/**} wklx,\n  deny /sys/[^fdck]*{,/**} wklx,\n  deny /sys/c[^l]*{,/**} wklx,\n  ### Configuration: nesting\n  ### Configuration: unprivileged container\n}\n";

    #[test]
    fn only_the_name_net_is_let_through() {
        let new = with_net(PROFILE).unwrap();
        assert!(new.contains("  deny /sys/[^fdckn]*{,/**} wklx,\n  deny /sys/n[^e]*{,/**} wklx,\n  deny /sys/ne[^t]*{,/**} wklx,\n  deny /sys/net?*{,/**} wklx,\n"));
        assert_eq!(new.lines().count(), PROFILE.lines().count() + 3);
        assert!(new.contains("  deny /proc/sys/net?*{,/**} wklx,\n") && new.contains("  deny /sys/c[^l]*{,/**} wklx,\n"));
        assert_eq!(with_net(&new), None, "once is enough");
    }

    #[test]
    fn other_containers_keep_their_rules() {
        assert_eq!(with_net(&PROFILE.replace("  ### Configuration: nesting\n", "")), None);
        assert_eq!(with_net(&PROFILE.replace("  ### Configuration: unprivileged container\n", "")), None);
        assert_eq!(with_net(&PROFILE.replace("  deny /sys/[^fdck]*{,/**} wklx,\n", "")), None, "LXC that has no such rule");
        assert_eq!(container_of("lxc-web-1_</var/lib/lxc>\n"), Some("web-1"));
        for other in ["lxc-container-default", "lxc-web_</srv/lxc>", "lxc-../x_</var/lib/lxc>", "docker-default"] {
            assert_eq!(container_of(other), None, "{other}");
        }
    }
}
