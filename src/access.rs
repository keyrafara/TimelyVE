//! Who may do what: roles, permissions on a path, and what a session may reach.

use serde::{Deserialize, Serialize};

use crate::auth::{list_acls, list_groups, list_resource_pools, AclEntry, ResourcePool};

pub(crate) fn acl_matches_path(a: &AclEntry, object_path: &str) -> bool {
    if !a.propagate {
        return object_path == a.path;
    }
    a.path == "/" || object_path == a.path || object_path.starts_with(&format!("{}/", a.path))
}

fn role_rank(role: &str) -> u8 {
    match role {
        "Administrator" => 4,
        "PVEAdmin" => 3,
        "PVEVMUser" => 2,
        "PVEAuditor" => 1,
        _ => 0,
    }
}

pub(crate) fn cap_role(user_role: &str, token_role: &str) -> String {
    if role_rank(token_role) <= role_rank(user_role) {
        token_role.to_string()
    } else {
        user_role.to_string()
    }
}

fn role_has_privilege(role: &str, object_path: &str, priv_name: &str) -> bool {
    match role {
        "Administrator" => true,
        "PVEAdmin" => !matches!(
            priv_name,
            "Sys.Modify"
                | "Sys.PowerMgmt"
                | "Sys.Console"
                | "Datastore.Allocate"
                | "Permissions.Modify"
                | "Realm.Allocate"
                | "SDN.Allocate"
        ),
        "PVEVMUser" => {
            let on_guest = object_path.starts_with("/vms")
                || object_path.starts_with("/cts")
                || object_path.starts_with("/containers")
                || object_path.starts_with("/pool");
            on_guest
                && matches!(
                    priv_name,
                    "VM.Audit" | "VM.Console" | "VM.PowerMgmt" | "VM.Snapshot" | "VM.Backup" | "VM.Config.CDROM"
                )
        }
        "PVEAuditor" => priv_name.ends_with(".Audit"),
        _ => false,
    }
}

pub(crate) fn acl_matches_object_or_pool(a: &AclEntry, object_path: &str, pools: &[ResourcePool]) -> bool {
    if acl_matches_path(a, object_path) {
        return true;
    }
    if let Some(vid_s) = object_path.strip_prefix("/vms/").and_then(|s| s.split('/').next()) {
        if let Ok(vid) = vid_s.parse::<u32>() {
            return pools
                .iter()
                .filter(|p| p.vms.contains(&vid))
                .any(|p| acl_matches_path(a, &format!("/pool/{}", p.id)));
        }
    } else if let Some(ct_s) = object_path
        .strip_prefix("/cts/")
        .or_else(|| object_path.strip_prefix("/containers/"))
        .and_then(|s| s.split('/').next())
    {
        return pools
            .iter()
            .filter(|p| p.cts.iter().any(|c| c == ct_s))
            .any(|p| acl_matches_path(a, &format!("/pool/{}", p.id)));
    }
    false
}

pub fn session_acl_principal(info: &SessionInfo) -> String {
    if info.external {
        let r = if info.realm.trim().is_empty() { "external" } else { info.realm.trim() };
        format!("{}@{r}", info.username)
    } else {
        info.username.clone()
    }
}

pub fn matching_user_acls(info: &SessionInfo) -> Vec<AclEntry> {
    let principal = session_acl_principal(info);
    let member_groups: Vec<String> = if info.external {
        Vec::new()
    } else {
        list_groups()
            .into_iter()
            .filter(|g| g.members.iter().any(|m| m == &principal))
            .map(|g| format!("@{}", g.name))
            .collect()
    };
    list_acls()
        .into_iter()
        .filter(|a| a.user == principal || member_groups.contains(&a.user))
        .collect()
}

pub fn can_access_object(info: &SessionInfo, object_path: &str, write: bool) -> bool {
    if info.is_admin() {
        return true;
    }
    let user_acls = matching_user_acls(info);
    if user_acls.is_empty() {
        if !info.external && info.is_pve_admin() {
            return true;
        }
        if !info.external && info.role == "PVEAuditor" && !write {
            return true;
        }
        // Fail-closed for PVEVMUser and external users with no explicit scoped ACLs.
        return false;
    }
    let pools = list_resource_pools();
    user_acls.iter().any(|a| {
        if !acl_matches_object_or_pool(a, object_path, &pools) {
            return false;
        }
        // ACL role is always capped by the principal's base role:
        // a read-only auditor must not gain write via an ACL entry.
        let eff_role = cap_role(&info.role, &a.role);
        if !write {
            return role_rank(&eff_role) >= 1;
        }
        match eff_role.as_str() {
            "Administrator" | "PVEAdmin" => true,
            "PVEVMUser" => object_path.starts_with("/vms") || object_path.starts_with("/cts") || object_path.starts_with("/containers"),
            _ => false,
        }
    })
}

/// Whether the user may see what concerns the whole host. Other users see
/// only their guests.
pub fn can_audit_host(info: &SessionInfo) -> bool {
    info.is_pve_admin() || info.role == "PVEAuditor" || has_privilege(info, "/nodes", "Sys.Audit")
}

pub fn has_privilege(info: &SessionInfo, object_path: &str, priv_name: &str) -> bool {
    if info.is_admin() {
        return true;
    }
    let user_acls = matching_user_acls(info);
    if user_acls.is_empty() {
        if info.role == "PVEVMUser" || info.external {
            return false;
        }
        return role_has_privilege(&info.role, object_path, priv_name);
    }
    let pools = list_resource_pools();
    user_acls.iter().any(|a| {
        if !acl_matches_object_or_pool(a, object_path, &pools) {
            return false;
        }
        // ACL role is always capped by the principal's base role:
        // a read-only auditor must not gain write via an ACL entry.
        let eff_role = cap_role(&info.role, &a.role);
        role_has_privilege(&eff_role, object_path, priv_name)
    })
}

/// The privileges that changes of a guest ask for.
pub const GUEST_CHANGES: [&str; 8] =
    ["VM.Allocate", "VM.Backup", "VM.Clone", "VM.Config.*", "VM.Config.CDROM", "VM.Migrate", "VM.PowerMgmt", "VM.Snapshot"];

/// Whether the user can change the guest in any way.
pub fn may_change_guest(info: &SessionInfo, object_path: &str) -> bool {
    can_access_object(info, object_path, true) || GUEST_CHANGES.iter().any(|p| has_privilege(info, object_path, p))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionInfo {
    pub username: String,
    pub role: String,
    #[serde(default)]
    pub expires_at: u64,
    #[serde(default)]
    pub external: bool,
    #[serde(default)]
    pub token_id: Option<String>,
    #[serde(default)]
    pub realm: String,
}

impl SessionInfo {
    pub fn can_write(&self) -> bool {
        self.role != "PVEAuditor"
    }

    pub fn is_pve_admin(&self) -> bool {
        matches!(self.role.as_str(), "Administrator" | "PVEAdmin")
    }

    pub fn is_admin(&self) -> bool {
        self.role == "Administrator"
    }
}

pub(crate) fn normalize_role(raw: &str) -> Result<String, String> {
    match raw.trim() {
        "Administrator" | "PVEAdmin" | "PVEVMUser" | "PVEAuditor" => Ok(raw.trim().to_string()),
        _ => Err("Role must be Administrator, PVEAdmin, PVEVMUser, or PVEAuditor".into()),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RoleSpec {
    pub name: String,
    pub privileges: Vec<String>,
    pub description: String,
}

pub fn list_roles() -> Vec<RoleSpec> {
    vec![
        RoleSpec {
            name: "Administrator".into(),
            privileges: vec!["Sys.Audit", "Sys.Console", "Sys.Modify", "Sys.PowerMgmt", "Permissions.Modify", "Realm.Allocate", "Datastore.Allocate", "VM.Allocate", "VM.Config.*", "VM.PowerMgmt", "SDN.Allocate"]
                .into_iter().map(String::from).collect(),
            description: "Full host, cluster, firewall, storage, and RBAC administration".into(),
        },
        RoleSpec {
            name: "PVEAdmin".into(),
            privileges: vec!["Sys.Audit", "Datastore.Audit", "Datastore.AllocateSpace", "Pool.Allocate", "VM.Allocate", "VM.Audit", "VM.Backup", "VM.Clone", "VM.Config.*", "VM.Console", "VM.Migrate", "VM.PowerMgmt", "VM.Snapshot"]
                .into_iter().map(String::from).collect(),
            description: "Manage VMs, CTs, backups, schedules, and pool/space allocation without user/host-system modification".into(),
        },
        RoleSpec {
            name: "PVEVMUser".into(),
            privileges: vec!["VM.Audit", "VM.Console", "VM.PowerMgmt", "VM.Snapshot", "VM.Backup", "VM.Config.CDROM"]
                .into_iter().map(String::from).collect(),
            description: "Operate, snapshot, console, and backup guests authorized by ACL path".into(),
        },
        RoleSpec {
            name: "PVEAuditor".into(),
            privileges: vec!["Sys.Audit", "VM.Audit", "Datastore.Audit", "SDN.Audit"]
                .into_iter().map(String::from).collect(),
            description: "Read-only inspection across cluster, nodes, guests, and logs".into(),
        },
    ]
}
