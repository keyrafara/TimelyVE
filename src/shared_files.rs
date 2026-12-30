//! Settings that all nodes of a cluster have in common.
//!
//! The primary node sends its files to the others every minute. A change that
//! was made on another node has to get to the primary first, or that would
//! undo it. Every node keeps what a file looked like when the nodes last
//! agreed; a file that looks different now was changed here.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// What may be changed on any node. The list of nodes itself is not part of it.
pub const FILES: &[&str] = &[
    "/var/lib/timely/ha.json",
    "/var/lib/timely/ha-groups.json",
    "/var/lib/timely/ha-affinity.json",
    "/var/lib/timely/firewall.json",
    "/var/lib/timely/fw-aliases.json",
    "/var/lib/timely/fw-groups.json",
    "/var/lib/timely/fw-ipsets.json",
    "/var/lib/timely/fw-options.json",
    "/var/lib/timely/fw-guest-options.json",
    "/var/lib/timely/datacenter.json",
    "/etc/timely/roles.json",
    "/etc/timely/acl.json",
    "/etc/timely/groups.json",
    "/etc/timely/users.json",
    "/etc/timely/realms.json",
    "/etc/timely/sdn.json",
    "/etc/timely/backup-schedules.json",
    "/etc/timely/pbs-jobs.json",
    "/etc/timely/esxi-sources.json",
    "/etc/timely/webauthn.json",
    "/etc/timely/mappings.json",
    "/etc/timely/cpu-models.json",
    "/etc/timely/resource-pools.json",
    "/etc/timely/ha-watchdog.json",
    "/etc/timely/ha-maintenance.json",
    "/etc/timely/security.json",
    "/etc/timely/tokens.json",
    "/etc/timely/notifications.json",
    "/etc/timely/metric-server.json",
    "/etc/timely/replication.json",
];

/// First line of the answer to `timely cluster changed-files`.
pub const ANSWER: &str = "changed-files 1";
/// Ending of a file that was sent but does not count yet.
pub const SENT: &str = ".timely-tmp";
const AGREED: &str = "/var/lib/timely/shared-files.json";
const REPORTED: &str = "/run/timely/shared-files-reported.json";

pub type Digests = BTreeMap<String, String>;

fn digest(content: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, content).as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

fn digest_of(path: &str) -> Option<String> {
    fs::read(path).ok().map(|raw| digest(&raw))
}

pub fn digests() -> Digests {
    FILES.iter().filter_map(|p| Some((p.to_string(), digest_of(p)?))).collect()
}

fn read(path: &str) -> Option<Digests> {
    serde_json::from_str(&fs::read_to_string(path).ok()?).ok()
}

fn write(path: &str, digests: &Digests) {
    let text = serde_json::to_string(digests).unwrap_or_default();
    if let Err(e) = crate::state::save_text(path, &text) {
        eprintln!("{e}");
    }
}

/// The files with changes the other nodes do not have. Before the nodes agreed
/// for the first time nothing can be said.
fn differing(now: &Digests, agreed: Option<&Digests>) -> Vec<String> {
    let Some(agreed) = agreed else { return Vec::new() };
    now.iter().filter(|(path, d)| agreed.get(*path) != Some(*d)).map(|(path, _)| path.clone()).collect()
}

/// On a member: every file with its digest, and whether the primary has to
/// fetch it.
pub fn report() -> String {
    let now = digests();
    write(REPORTED, &now);
    let changed = differing(&now, read(AGREED).as_ref());
    let lines = now.iter().map(|(path, d)| format!("{} {d} {path}\n", if changed.contains(path) { "changed" } else { "same" }));
    std::iter::once(format!("{ANSWER}\n")).chain(lines).collect()
}

/// What a member reported.
#[derive(Debug, Default, PartialEq)]
pub struct Report {
    pub digests: Digests,
    pub changed: Vec<String>,
}

pub fn parse_report(answer: &str) -> Option<Report> {
    let mut lines = answer.lines();
    if lines.next() != Some(ANSWER) {
        return None;
    }
    let mut report = Report::default();
    for line in lines {
        let mut words = line.splitn(3, ' ');
        let (Some(state), Some(digest), Some(path)) = (words.next(), words.next(), words.next()) else { continue };
        if !FILES.contains(&path) {
            continue;
        }
        if state == "changed" {
            report.changed.push(path.into());
        }
        report.digests.insert(path.into(), digest.into());
    }
    Some(report)
}

/// On a member: use the files that the primary sent, except those that were
/// changed since it asked. They are fetched the next time. `alike` were not
/// sent, because the primary has the same.
pub fn use_sent(alike: &[String]) -> usize {
    let _lock = crate::state::lock();
    let reported = read(REPORTED).unwrap_or_default();
    let known = read(AGREED);
    let first = known.is_none();
    let mut agreed = known.unwrap_or_default();
    let mut used = 0;
    for path in FILES {
        let sent = format!("{path}{SENT}");
        let now = digest_of(path);
        if Path::new(&sent).exists() {
            if now.as_ref() != reported.get(*path) {
                let _ = fs::remove_file(&sent);
                continue;
            }
            match digest_of(&sent) {
                Some(d) if fs::rename(&sent, path).is_ok() => {
                    agreed.insert(path.to_string(), d);
                    used += 1;
                }
                _ => {}
            }
        } else if let Some(d) = now.filter(|d| first || (alike.iter().any(|a| a == path) && Some(d) == reported.get(*path))) {
            agreed.insert(path.to_string(), d);
        }
    }
    write(AGREED, &agreed);
    used
}

/// On the primary: use a file from a member, unless it was changed here too.
/// Returns whether something is different now.
pub fn merge(path: &str, incoming: &[u8], node: &str) -> Result<bool, String> {
    if !FILES.contains(&path) {
        return Err(format!("{path} is not shared"));
    }
    serde_json::from_slice::<serde::de::IgnoredAny>(incoming).map_err(|e| format!("{path} of {node} is damaged ({e}) and was not used"))?;
    let _lock = crate::state::lock();
    let now = digest_of(path);
    if now.as_deref() == Some(&digest(incoming)) {
        return Ok(false);
    }
    if now.is_some() && read(AGREED).and_then(|a| a.get(path).cloned()) != now {
        return Err(format!("{path} was changed here and on {node} at the same time. The version of this node counts"));
    }
    let text = std::str::from_utf8(incoming).map_err(|e| e.to_string())?;
    if path.starts_with("/etc/") {
        crate::state::save_secret_text(path, text)?;
    } else {
        crate::state::save_text(path, text)?;
    }
    Ok(true)
}

/// On the primary, after it sent its files.
pub fn agree(sent: &Digests) {
    write(AGREED, sent);
}

/// For a node that joins a cluster: what it had before says nothing.
pub fn forget_agreement() {
    let _ = fs::remove_file(AGREED);
}

/// Bring firewall, SDN and storage in line with the files.
pub fn apply() -> usize {
    let mounts = crate::storage_pools::ensure_remote_pools_mounted();
    crate::cluster::load_softdog();
    if crate::firewall::get_fw_options().enabled {
        let _ = crate::firewall::apply_nftables();
    }
    if !crate::sdn::list_vnets().is_empty() {
        let _ = crate::sdn::apply_sdn();
    }
    mounts
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(list: &[(&str, &str)]) -> Digests {
        list.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
    }

    #[test]
    fn only_what_changed_since_the_nodes_agreed_is_reported() {
        let agreed = d(&[("a", "1"), ("b", "2"), ("gone", "3")]);
        assert!(differing(&d(&[("a", "1"), ("b", "2")]), Some(&agreed)).is_empty());
        assert_eq!(differing(&d(&[("a", "1"), ("b", "x"), ("new", "4")]), Some(&agreed)), ["b", "new"]);
        // An upgrade or a join: old files of a member are not everybody's.
        assert!(differing(&d(&[("a", "1")]), None).is_empty());
    }

    #[test]
    fn a_report_names_the_changed_files() {
        let text = format!("{ANSWER}\nchanged ab /etc/timely/users.json\nsame cd /var/lib/timely/ha.json\nchanged ef /etc/shadow\n");
        let report = parse_report(&text).unwrap();
        assert_eq!(report.changed, ["/etc/timely/users.json"]);
        assert_eq!(report.digests, d(&[("/etc/timely/users.json", "ab"), ("/var/lib/timely/ha.json", "cd")]));
        // What a node with an earlier version prints.
        assert_eq!(parse_report("Cluster: lab (3 nodes, quorate=true, corosync=false)"), None);
    }

    #[test]
    fn files_outside_the_list_are_refused() {
        assert!(merge("/etc/passwd", b"{}", "n2").is_err());
        assert!(merge("/etc/timely/users.json", b"not json", "n2").is_err());
    }
}
