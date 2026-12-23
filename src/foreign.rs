//! Guest settings written by a version of the panel with another name.
//!
//! Container settings that LXC has no key for live in comments such as
//! `# timely-ctid: 105`. The same comments with another word in front come
//! from an older version: ignoring them would silently lose the ID, the
//! protection flag or the network mode. They are converted by the migration
//! script, or the operation is refused.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::kvm::VmConfig;

/// Knows the names older versions used. Installed by the package.
const CONVERTER: &str = "/usr/lib/timely-cloud/migrate";

const OURS: &str = "timely";

/// The word in front, when `cfg` has a panel setting that is not ours. The
/// values are checked too, so an ordinary comment does not match.
pub fn foreign_prefix(cfg: &str) -> Option<&str> {
    cfg.lines().find_map(|line| {
        let (word, setting) = line.trim().strip_prefix("# ")?.split_once('-')?;
        if word == OURS || word.is_empty() || !word.chars().all(|c| c.is_ascii_lowercase()) {
            return None;
        }
        let (key, value) = setting.split_once(':').map(|(k, v)| (k, v.trim())).unwrap_or((setting, ""));
        let number = !value.is_empty() && value.chars().all(|c| c.is_ascii_digit());
        let hit = match key {
            "ctid" => number,
            "template" => value.is_empty(),
            "protection" => value == "1",
            "net-mode" => matches!(value, "nat" | "bridge" | "none"),
            "vlan" | "rate" | "order" | "cpuunits" => number,
            _ => key.starts_with("features-") || key.starts_with("net") && key.ends_with("-vlan") && number,
        };
        hit.then_some(word)
    })
}

fn refusal(what: &str) -> String {
    format!("{what} was written by an older version of the panel and could not be converted; nothing was changed. Use a release that includes the migration first")
}

/// Container settings (LXC config or `pct.conf`) in the current form.
pub fn current_ct_config(what: &str, cfg: String) -> Result<String, String> {
    if foreign_prefix(&cfg).is_none() {
        return Ok(cfg);
    }
    let converted = convert_text(&cfg).unwrap_or_default();
    if converted.is_empty() || foreign_prefix(&converted).is_some() {
        return Err(refusal(what));
    }
    Ok(converted)
}

fn convert_text(cfg: &str) -> Option<String> {
    let mut child = Command::new(CONVERTER)
        .arg("ct-config")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdin = child.stdin.take()?;
    let input = cfg.to_string();
    let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    let out = child.wait_with_output().ok()?;
    let _ = writer.join();
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Make sure the config of an existing container is in the current form.
pub fn ensure_ct(name: &str) -> Result<(), String> {
    ensure_ct_file(&format!("Container '{name}'"), Path::new(&format!("/var/lib/lxc/{name}/config")))
}

pub fn ensure_ct_file(what: &str, path: &Path) -> Result<(), String> {
    let Ok(cfg) = fs::read_to_string(path) else { return Ok(()) };
    if foreign_prefix(&cfg).is_none() {
        return Ok(());
    }
    let converted = current_ct_config(what, cfg)?;
    let tmp = path.with_extension("timely-new");
    fs::write(&tmp, converted).map_err(|e| e.to_string())?;
    fs::rename(&tmp, path).map_err(|e| e.to_string())
}

/// Names a guest already depends on must be recorded in its config: the tag
/// its own fstab mounts a shared directory by, and the saved state it is to
/// resume from. Without them they would be guessed.
pub fn vm_needs_conversion(cfg: &VmConfig) -> bool {
    (!cfg.virtiofs_shares.is_empty() && cfg.share_tag.is_none())
        || (cfg.hibernated && cfg.hibernate_snapshot.is_none())
}

/// Convert a VM config file in place when it needs it.
pub fn ensure_vm_file(what: &str, path: &Path) -> Result<(), String> {
    let load = || {
        fs::read_to_string(path)
            .map_err(|e| e.to_string())
            .and_then(|raw| serde_json::from_str::<VmConfig>(&raw).map_err(|e| e.to_string()))
    };
    if !vm_needs_conversion(&load()?) {
        return Ok(());
    }
    let _ = Command::new(CONVERTER).arg("vm-config").arg(path).status();
    if vm_needs_conversion(&load()?) {
        return Err(refusal(what));
    }
    Ok(())
}

/// Convert guests and backups that arrived after the upgrade, e.g. from a
/// cluster node that still runs the older version.
pub fn adopt_arrivals(thorough: bool) {
    let foreign_ct = || {
        fs::read_dir("/var/lib/lxc").is_ok_and(|entries| {
            entries.flatten().any(|e| {
                fs::read_to_string(e.path().join("config")).is_ok_and(|c| foreign_prefix(&c).is_some())
            })
        })
    };
    let foreign_vm = || {
        fs::read_dir(Path::new(crate::kvm::DATA_ROOT).join("vms")).is_ok_and(|entries| {
            entries.flatten().any(|e| {
                fs::read_to_string(e.path())
                    .ok()
                    .and_then(|raw| serde_json::from_str::<VmConfig>(&raw).ok())
                    .is_some_and(|c| vm_needs_conversion(&c))
            })
        })
    };
    if Path::new(CONVERTER).exists() && (thorough || foreign_ct() || foreign_vm()) {
        let _ = Command::new(CONVERTER).arg("adopt").status();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognises_settings_of_another_version_only() {
        for cfg in ["# other-ctid: 105\n", "lxc.x = 1\n  # abc-protection: 1", "# abc-net1-vlan: 20", "# abc-template", "# abc-net-mode: nat"] {
            assert!(foreign_prefix(cfg).is_some(), "{cfg}");
        }
        for cfg in ["# timely-ctid: 105\n# timely-template\n", "# my-template config\n", "# my-order: first this", "# foo-ctid: x", "# Distribution configuration", ""] {
            assert!(foreign_prefix(cfg).is_none(), "{cfg}");
        }
    }

    #[test]
    fn unconvertible_settings_are_refused_not_dropped() {
        if Path::new(CONVERTER).exists() {
            return;
        }
        let err = current_ct_config("Backup x", "# other-ctid: 105\n".into()).unwrap_err();
        assert!(err.contains("Backup x") && err.contains("older version"));
        assert_eq!(current_ct_config("x", "# timely-ctid: 1\n".into()).unwrap(), "# timely-ctid: 1\n");
    }
}
