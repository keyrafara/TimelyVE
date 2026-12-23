//! Guest settings written by a version of the panel with another name.
//!
//! Container settings that LXC has no key for live in comments such as
//! `# timely-ctid: 105`. The same comments with another word in front come
//! from timely-cloud 1.0.5 or older: ignoring them would silently lose the ID, the
//! protection flag or the network mode, so the operation is refused. Only release
//! 1.0.6 converts them.

use std::fs;
use std::path::Path;

use crate::kvm::VmConfig;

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
    format!("{what} was written by timely-cloud 1.0.5 or older and cannot be used here; nothing was changed. Only timely-cloud 1.0.6 can restore or convert it")
}

/// Container settings (LXC config or `pct.conf`), when they are in the current form.
pub fn current_ct_config(what: &str, cfg: String) -> Result<String, String> {
    if foreign_prefix(&cfg).is_none() { Ok(cfg) } else { Err(refusal(what)) }
}

/// Refuse to work with a container whose config is in another form.
pub fn ensure_ct(name: &str) -> Result<(), String> {
    ensure_ct_file(&format!("Container '{name}'"), Path::new(&format!("/var/lib/lxc/{name}/config")))
}

pub fn ensure_ct_file(what: &str, path: &Path) -> Result<(), String> {
    let Ok(cfg) = fs::read_to_string(path) else { return Ok(()) };
    current_ct_config(what, cfg).map(drop)
}

/// Names a guest already depends on must be recorded in its config: the tag
/// its own fstab mounts a shared directory by, and the saved state it is to
/// resume from. Without them they would be guessed.
pub fn vm_needs_conversion(cfg: &VmConfig) -> bool {
    (!cfg.virtiofs_shares.is_empty() && cfg.share_tag.is_none())
        || (cfg.hibernated && cfg.hibernate_snapshot.is_none())
}

/// Refuse a VM config file that does not say which names its guest uses.
pub fn ensure_vm_file(what: &str, path: &Path) -> Result<(), String> {
    let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let cfg: VmConfig = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    if vm_needs_conversion(&cfg) { Err(refusal(what)) } else { Ok(()) }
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
    fn foreign_settings_are_refused_not_dropped() {
        let err = current_ct_config("Backup x", "# other-ctid: 105\n".into()).unwrap_err();
        assert!(err.contains("Backup x") && err.contains("1.0.6"));
        assert_eq!(current_ct_config("x", "# timely-ctid: 1\n".into()).unwrap(), "# timely-ctid: 1\n");
    }
}
