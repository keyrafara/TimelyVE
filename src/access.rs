//! Who may do what: roles, permissions on a path, and what a session may reach.

use serde::{Deserialize, Serialize};

use crate::auth::{list_acls, list_groups, list_resource_pools, AclEntry, ResourcePool, UserGroup};
use crate::roles::{list_custom_roles, CustomRole};

/// Everything in one resource pool, and nothing without a permission on one.
pub const POOL_ADMIN: &str = "PVEPoolAdmin";
const POOL_ADMIN_PRIVILEGES: [&str; 16] = [
    "Datastore.AllocateSpace",
    "Datastore.Audit",
    "NAT.Allocate",
    "NAT.Audit",
    "Pool.Audit",
    "SDN.Allocate",
    "SDN.Audit",
    "SDN.Use",
    "VM.Allocate",
    "VM.Audit",
    "VM.Backup",
    "VM.Clone",
    "VM.Config.*",
    "VM.Console",
    "VM.PowerMgmt",
    "VM.Snapshot",
];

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

/// One of the four roles of which each allows more than the one below. For all
/// others only the list of their privileges counts.
fn is_ranked(role: &str) -> bool {
    role_rank(role) > 0
}

pub(crate) fn is_built_in(role: &str) -> bool {
    is_ranked(role) || role == POOL_ADMIN
}

/// Of a role that is not ranked. An unknown one has none.
fn privileges_of(role: &str, custom: &[CustomRole]) -> Vec<String> {
    if role == POOL_ADMIN {
        return POOL_ADMIN_PRIVILEGES.map(String::from).to_vec();
    }
    custom.iter().find(|r| r.name == role && !is_built_in(role)).map(|r| r.privileges.clone()).unwrap_or_default()
}

/// `VM.Config.*` includes all that begin like it.
fn includes(privileges: &[String], wanted: &str) -> bool {
    privileges.iter().any(|p| p == wanted || p.strip_suffix('*').is_some_and(|start| wanted.starts_with(start)))
}

#[derive(Debug, Clone, Copy)]
enum Ask<'a> {
    Privilege(&'a str),
    Read,
    Write,
}

fn is_guest_path(path: &str) -> bool {
    ["/vms", "/cts", "/containers"].iter().any(|p| path.starts_with(p))
}

fn role_allows(custom: &[CustomRole], role: &str, path: &str, ask: Ask) -> bool {
    if is_ranked(role) {
        return match ask {
            Ask::Privilege(p) => role_has_privilege(role, path, p),
            Ask::Read => true,
            Ask::Write => matches!(role, "Administrator" | "PVEAdmin") || role == "PVEVMUser" && is_guest_path(path),
        };
    }
    let (read, write) = match path {
        p if is_guest_path(p) => ("VM.Audit", "VM.Config.*"),
        p if p.starts_with("/pool") => ("Pool.Audit", "Pool.Allocate"),
        p if p.starts_with("/storage") => ("Datastore.Audit", "Datastore.Allocate"),
        _ => ("Sys.Audit", "Sys.Modify"),
    };
    includes(
        &privileges_of(role, custom),
        match ask {
            Ask::Privilege(p) => p,
            Ask::Read => read,
            Ask::Write => write,
        },
    )
}

/// What both roles allow.
fn both_allow(custom: &[CustomRole], a: &str, b: &str, path: &str, ask: Ask) -> bool {
    if is_ranked(a) && is_ranked(b) {
        return role_allows(custom, &cap_role(a, b), path, ask);
    }
    role_allows(custom, a, path, ask) && role_allows(custom, b, path, ask)
}

pub fn session_acl_principal(info: &SessionInfo) -> String {
    match &info.token_id {
        Some(id) if info.own_permissions => id.clone(),
        _ if info.external => {
            let r = if info.realm.trim().is_empty() { "external" } else { info.realm.trim() };
            format!("{}@{r}", info.username)
        }
        _ => info.username.clone(),
    }
}

/// What permissions depend on, read once for one question.
#[derive(Debug, Clone, Default)]
pub(crate) struct Rules {
    pub(crate) acls: Vec<AclEntry>,
    pub(crate) groups: Vec<UserGroup>,
    pub(crate) pools: Vec<ResourcePool>,
    pub(crate) roles: Vec<CustomRole>,
}

impl Rules {
    pub(crate) fn load() -> Self {
        Self { acls: list_acls(), groups: list_groups(), pools: list_resource_pools(), roles: list_custom_roles() }
    }

    pub(crate) fn has_privilege(&self, info: &SessionInfo, path: &str, privilege: &str) -> bool {
        info.is_admin() || self.allow(info, path, Ask::Privilege(privilege))
    }

    /// See [`can_access_object`].
    pub(crate) fn may_write(&self, info: &SessionInfo, path: &str) -> bool {
        info.is_admin() || self.allow(info, path, Ask::Write)
    }

    fn of<'a>(&'a self, info: &SessionInfo) -> Vec<&'a AclEntry> {
        let principal = session_acl_principal(info);
        // `Ann` and `ann` are the same for LDAP. Names with a realm are of nobody else.
        let same = |name: &str| if info.external { name.eq_ignore_ascii_case(&principal) } else { name == principal };
        let member_groups: Vec<String> = if info.own_permissions {
            Vec::new()
        } else {
            self.groups.iter().filter(|g| g.members.iter().any(|m| same(m))).map(|g| format!("@{}", g.name)).collect()
        };
        self.acls.iter().filter(|a| same(&a.user) || member_groups.contains(&a.user)).collect()
    }

    fn allow(&self, info: &SessionInfo, path: &str, ask: Ask) -> bool {
        if info.owner.as_ref().is_some_and(|o| !self.allow(o, path, ask)) {
            return false;
        }
        if info.role == "Administrator" && !info.own_permissions {
            return true;
        }
        let acls = self.of(info);
        if acls.is_empty() {
            // The others have nothing without a permission on a path.
            return !info.external && !info.own_permissions && matches!(info.role.as_str(), "PVEAdmin" | "PVEAuditor") && role_allows(&self.roles, &info.role, path, ask);
        }
        // A permission is always limited by the role of who has it.
        acls.iter().any(|a| acl_matches_object_or_pool(a, path, &self.pools) && both_allow(&self.roles, &info.role, &a.role, path, ask))
    }
}

pub fn matching_user_acls(info: &SessionInfo) -> Vec<AclEntry> {
    Rules::load().of(info).into_iter().cloned().collect()
}

pub fn can_access_object(info: &SessionInfo, object_path: &str, write: bool) -> bool {
    info.is_admin() || Rules::load().allow(info, object_path, if write { Ask::Write } else { Ask::Read })
}

/// Whether the user may see what concerns the whole host. Other users see
/// only their guests.
pub fn can_audit_host(info: &SessionInfo) -> bool {
    info.reads_all() || has_privilege(info, "/nodes", "Sys.Audit")
}

pub fn has_privilege(info: &SessionInfo, object_path: &str, priv_name: &str) -> bool {
    info.is_admin() || Rules::load().has_privilege(info, object_path, priv_name)
}

/// The privileges that changes of a guest ask for.
pub const GUEST_CHANGES: [&str; 14] = [
    "VM.Allocate",
    "VM.Backup",
    "VM.Clone",
    "VM.Config.*",
    "VM.Config.CDROM",
    "VM.Config.CPU",
    "VM.Config.Cloudinit",
    "VM.Config.Disk",
    "VM.Config.Memory",
    "VM.Config.Network",
    "VM.Config.Options",
    "VM.Migrate",
    "VM.PowerMgmt",
    "VM.Snapshot",
];

/// Whether the user can change the guest in any way.
pub fn may_change_guest(info: &SessionInfo, object_path: &str) -> bool {
    let rules = Rules::load();
    rules.may_write(info, object_path) || GUEST_CHANGES.iter().any(|p| rules.has_privilege(info, object_path, p))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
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
    /// An API token with permissions of its own, instead of those of its user.
    #[serde(default)]
    pub own_permissions: bool,
    /// The user of the token, who has to be allowed the same. `None` when `role`
    /// is already what both allow.
    #[serde(default)]
    pub owner: Option<Box<SessionInfo>>,
}

impl SessionInfo {
    fn is_everywhere(&self, roles: &[&str]) -> bool {
        !self.own_permissions && roles.contains(&self.role.as_str()) && self.owner.as_ref().is_none_or(|o| o.is_everywhere(roles))
    }

    pub fn can_write(&self) -> bool {
        let changes = |privileges: Vec<String>| privileges.iter().any(|p| !p.ends_with(".Audit"));
        let own = if is_ranked(&self.role) { self.role != "PVEAuditor" } else { changes(privileges_of(&self.role, &list_custom_roles())) };
        own && self.owner.as_ref().is_none_or(|o| o.can_write())
    }

    pub fn is_pve_admin(&self) -> bool {
        self.is_everywhere(&["Administrator", "PVEAdmin"])
    }

    pub fn is_admin(&self) -> bool {
        self.is_everywhere(&["Administrator"])
    }

    /// Sees all guests, storages, users and logs.
    pub fn reads_all(&self) -> bool {
        self.is_everywhere(&["Administrator", "PVEAdmin", "PVEAuditor"])
    }

    /// Has only what a permission on a path gives. Guests on other nodes can have
    /// the same names, so these sessions stay on this one.
    pub fn is_limited(&self) -> bool {
        self.own_permissions || !is_ranked(&self.role) || self.owner.as_ref().is_some_and(|o| o.is_limited())
    }
}

/// The session of an API token. `user` is what its user may do now.
pub(crate) fn token_session(user: SessionInfo, id: &str, role: &str, own_role: bool, own_permissions: bool, expires_at: u64) -> SessionInfo {
    let token = SessionInfo { token_id: Some(id.to_string()), expires_at, own_permissions, ..user.clone() };
    if own_permissions {
        return SessionInfo { role: role.to_string(), owner: Some(Box::new(user)), ..token };
    }
    if !own_role {
        return token;
    }
    if is_ranked(role) && is_ranked(&user.role) {
        return SessionInfo { role: cap_role(&user.role, role), ..token };
    }
    SessionInfo { role: role.to_string(), owner: Some(Box::new(user)), ..token }
}

pub(crate) fn normalize_role(raw: &str) -> Result<String, String> {
    match raw.trim() {
        r if is_ranked(r) || !privileges_of(r, &list_custom_roles()).is_empty() => Ok(r.to_string()),
        _ => Err("Role must be Administrator, PVEAdmin, PVEVMUser, PVEPoolAdmin, PVEAuditor, or one made under Permissions".into()),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RoleSpec {
    pub name: String,
    pub privileges: Vec<String>,
    pub description: String,
    pub built_in: bool,
}

pub fn list_roles() -> Vec<RoleSpec> {
    let custom = list_custom_roles().into_iter().map(|r| RoleSpec { name: r.name, privileges: r.privileges, description: r.description, built_in: false });
    built_in_roles().into_iter().chain(custom).collect()
}

pub(crate) fn built_in_roles() -> Vec<RoleSpec> {
    vec![
        RoleSpec {
            name: "Administrator".into(),
            privileges: vec!["Sys.Audit", "Sys.Console", "Sys.Modify", "Sys.PowerMgmt", "Permissions.Modify", "Realm.Allocate", "Datastore.Allocate", "VM.Allocate", "VM.Config.*", "VM.PowerMgmt", "SDN.Allocate"]
                .into_iter().map(String::from).collect(),
            description: "Full host, cluster, firewall, storage, and RBAC administration".into(),
            built_in: true,
        },
        RoleSpec {
            name: "PVEAdmin".into(),
            privileges: vec!["Sys.Audit", "Datastore.Audit", "Datastore.AllocateSpace", "Pool.Allocate", "VM.Allocate", "VM.Audit", "VM.Backup", "VM.Clone", "VM.Config.*", "VM.Console", "VM.Migrate", "VM.PowerMgmt", "VM.Snapshot"]
                .into_iter().map(String::from).collect(),
            description: "Manage VMs, CTs, backups, schedules, and pool/space allocation without user/host-system modification".into(),
            built_in: true,
        },
        RoleSpec {
            name: "PVEVMUser".into(),
            privileges: vec!["VM.Audit", "VM.Console", "VM.PowerMgmt", "VM.Snapshot", "VM.Backup", "VM.Config.CDROM"]
                .into_iter().map(String::from).collect(),
            description: "Operate, snapshot, console, and backup guests authorized by ACL path".into(),
            built_in: true,
        },
        RoleSpec {
            name: POOL_ADMIN.into(),
            privileges: privileges_of(POOL_ADMIN, &[]),
            description: "Create, change and remove guests in the resource pools authorized by ACL path".into(),
            built_in: true,
        },
        RoleSpec {
            name: "PVEAuditor".into(),
            privileges: vec!["Sys.Audit", "VM.Audit", "Datastore.Audit", "SDN.Audit"]
                .into_iter().map(String::from).collect(),
            description: "Read-only inspection across cluster, nodes, guests, and logs".into(),
            built_in: true,
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    const RANKED: [&str; 4] = ["Administrator", "PVEAdmin", "PVEVMUser", "PVEAuditor"];

    fn user(role: &str) -> SessionInfo {
        SessionInfo { username: "ann".into(), role: role.into(), ..Default::default() }
    }

    fn acl(user: &str, path: &str, role: &str) -> AclEntry {
        AclEntry { id: 1, path: path.into(), user: user.into(), role: role.into(), propagate: true }
    }

    fn rules(acls: &[AclEntry]) -> Rules {
        let pools = r#"[{"id":"web","vms":[100],"cts":["www"]},{"id":"shop","vms":[200],"cts":["till"]}]"#;
        let role = |name: &str, privileges: &[&str]| CustomRole { name: name.into(), privileges: privileges.iter().map(|p| p.to_string()).collect(), ..Default::default() };
        let roles = vec![
            role("Switch", &["VM.Audit", "VM.PowerMgmt"]),
            role("Resize", &["VM.Audit", "VM.Config.CPU", "VM.Config.Memory"]),
            role("Move", &["VM.Audit", "VM.Migrate", "VM.PowerMgmt"]),
            role("Administrator", &["VM.Audit"]),
        ];
        Rules { acls: acls.to_vec(), groups: Vec::new(), pools: serde_json::from_str(pools).unwrap(), roles }
    }

    fn has(r: &Rules, info: &SessionInfo, path: &str, privilege: &str) -> bool {
        r.allow(info, path, Ask::Privilege(privilege))
    }

    #[test]
    fn a_pool_admin_has_one_pool_and_nothing_else() {
        let r = rules(&[acl("ann", "/pool/web", POOL_ADMIN)]);
        let ann = user(POOL_ADMIN);
        for p in ["VM.Allocate", "VM.PowerMgmt", "VM.Config.*", "VM.Config.CDROM", "VM.Backup", "VM.Clone", "VM.Snapshot", "VM.Console"] {
            for path in ["/pool/web", "/vms/100", "/cts/www"] {
                assert!(has(&r, &ann, path, p), "{p} on {path}");
            }
            for path in ["/", "/pool", "/pool/shop", "/pool/web2", "/vms", "/vms/200", "/vms/300", "/cts/till", "/storage/local", "/nodes"] {
                assert!(!has(&r, &ann, path, p), "{p} on {path}");
            }
        }
        for p in ["VM.Migrate", "Sys.Audit", "Sys.Modify", "Datastore.Allocate", "Permissions.Modify", "Pool.Allocate"] {
            assert!(!has(&r, &ann, "/pool/web", p), "{p}");
        }
        assert!(r.allow(&ann, "/vms/100", Ask::Write) && r.allow(&ann, "/pool/web", Ask::Read));
        assert!(!r.allow(&ann, "/pool/web", Ask::Write) && !r.allow(&ann, "/vms/200", Ask::Read));
        assert!(!ann.is_pve_admin() && !ann.reads_all() && ann.can_write() && ann.is_limited());
        // Without a permission there is nothing.
        assert!(!has(&rules(&[]), &ann, "/pool/web", "VM.Audit"));
    }

    #[test]
    fn a_permission_never_gives_more_than_the_role_of_the_user() {
        let r = rules(&[acl("ann", "/pool/web", POOL_ADMIN)]);
        assert!(!has(&r, &user("PVEAuditor"), "/vms/100", "VM.PowerMgmt"));
        assert!(has(&r, &user("PVEAuditor"), "/vms/100", "VM.Audit"));
        assert!(has(&r, &user("PVEVMUser"), "/vms/100", "VM.PowerMgmt"));
        assert!(!has(&r, &user("PVEVMUser"), "/pool/web", "VM.Allocate"));
        assert!(has(&r, &user("PVEAdmin"), "/pool/web", "VM.Allocate"));
        assert!(!has(&r, &user("PVEAdmin"), "/vms/100", "VM.Migrate"));
        assert!(!has(&r, &user("Removed"), "/vms/100", "VM.Audit"));
        let r = rules(&[acl("ann", "/pool/web", "Administrator")]);
        assert!(has(&r, &user(POOL_ADMIN), "/vms/100", "VM.PowerMgmt"));
        assert!(!has(&r, &user(POOL_ADMIN), "/vms/100", "VM.Migrate"));
    }

    #[test]
    fn a_token_with_permissions_of_its_own_has_no_others() {
        let r = rules(&[acl("root!web", "/pool/web", POOL_ADMIN)]);
        let root = SessionInfo { username: "root".into(), role: "Administrator".into(), ..Default::default() };
        for role in [POOL_ADMIN, "PVEAdmin", "Administrator"] {
            let t = token_session(root.clone(), "root!web", role, true, true, 0);
            assert!(has(&r, &t, "/pool/web", "VM.Allocate") && has(&r, &t, "/cts/www", "VM.PowerMgmt"), "{role}");
            assert!(!has(&r, &t, "/pool/shop", "VM.Allocate") && !has(&r, &t, "/vms/200", "VM.Audit") && !has(&r, &t, "/vms/100", "VM.Migrate"), "{role}");
            assert!(!t.is_admin() && !t.is_pve_admin() && !t.reads_all() && t.is_limited(), "{role}");
            assert_eq!(session_acl_principal(&t), "root!web");
            // Nothing is left when its last permission is removed.
            assert!(!has(&rules(&[]), &t, "/vms/100", "VM.Audit"), "{role}");
            let other = token_session(root.clone(), "root!other", role, true, true, 0);
            assert!(!has(&r, &other, "/vms/100", "VM.Audit"), "{role}");
        }
        // What its user may not do, it may not either.
        let r = rules(&[acl("ann!web", "/pool/web", POOL_ADMIN), acl("ann", "/pool/shop", POOL_ADMIN)]);
        let t = token_session(user(POOL_ADMIN), "ann!web", POOL_ADMIN, true, true, 0);
        assert!(!has(&r, &t, "/vms/100", "VM.Audit") && !has(&r, &t, "/vms/200", "VM.Audit"));
    }

    #[test]
    fn other_tokens_have_what_role_and_user_both_allow() {
        let r = rules(&[acl("ann", "/pool/web", POOL_ADMIN)]);
        let t = |role: &str, own_role| token_session(user(POOL_ADMIN), "ann!t", role, own_role, false, 0);
        assert!(has(&r, &t("PVEAuditor", true), "/vms/100", "VM.Audit"));
        assert!(!has(&r, &t("PVEAuditor", true), "/vms/100", "VM.PowerMgmt") && !t("PVEAuditor", true).can_write());
        for role in ["Administrator", "PVEAdmin"] {
            let t = t(role, true);
            assert!(has(&r, &t, "/pool/web", "VM.Allocate") && !has(&r, &t, "/vms/100", "VM.Migrate") && !has(&r, &t, "/vms/200", "VM.Audit"));
            assert!(!t.is_admin() && !t.is_pve_admin() && !t.reads_all());
        }
        assert_eq!(t("Administrator", false).role, POOL_ADMIN);
        // No permission on a path, so nothing: neither for the pool role nor for a removed one.
        for role in [POOL_ADMIN, "Removed"] {
            let t = token_session(user("Administrator"), "ann!t", role, true, false, 0);
            assert!(!has(&rules(&[]), &t, "/vms/100", "VM.Audit") && !t.is_admin());
        }
    }

    #[test]
    fn a_role_of_ones_own_gives_what_it_names() {
        let r = rules(&[acl("ann", "/vms/100", "Switch"), acl("ann", "/vms/200", "Resize")]);
        let ann = user("PVEPoolAdmin");
        assert!(has(&r, &ann, "/vms/100", "VM.PowerMgmt") && has(&r, &ann, "/vms/100", "VM.Audit"));
        for p in ["VM.Config.*", "VM.Config.CPU", "VM.Console", "VM.Allocate", "VM.Snapshot"] {
            assert!(!has(&r, &ann, "/vms/100", p), "{p}");
        }
        assert!(has(&r, &ann, "/vms/200", "VM.Config.CPU") && has(&r, &ann, "/vms/200", "VM.Config.Memory"));
        for p in ["VM.Config.*", "VM.Config.Disk", "VM.Config.CDROM", "VM.PowerMgmt"] {
            assert!(!has(&r, &ann, "/vms/200", p), "{p}");
        }
        assert!(!r.allow(&ann, "/vms/200", Ask::Write) && r.allow(&ann, "/vms/200", Ask::Read));
        // A user with such a role has nothing without a permission.
        assert!(!has(&rules(&[]), &user("Switch"), "/vms/100", "VM.Audit") && user("Switch").is_limited());
        // Nobody changes what a built-in role is.
        assert_eq!(privileges_of(POOL_ADMIN, &r.roles).len(), POOL_ADMIN_PRIVILEGES.len());
        assert!(privileges_of("Administrator", &r.roles).is_empty() && has(&r, &user("Administrator"), "/", "Sys.Modify"));
    }

    /// For each pair of roles, of a user and of a permission or a token: what
    /// both allow, and never more. Two of the ranked roles stay as they were,
    /// see below.
    #[test]
    fn two_roles_allow_what_both_allow() {
        let names = ["Administrator", "PVEAdmin", "PVEVMUser", "PVEAuditor", POOL_ADMIN, "Switch", "Resize", "Move", "Removed"];
        let r = rules(&[]);
        for a in names {
            for b in names {
                if is_ranked(a) && is_ranked(b) {
                    continue;
                }
                for path in ["/vms/100", "/cts/www", "/pool/web", "/storage/local", "/nodes"] {
                    for p in crate::roles::PRIVILEGES.iter().chain(&["Sys.Modify", "Permissions.Modify", "Pool.Allocate"]) {
                        let alone = |role| role_allows(&r.roles, role, path, Ask::Privilege(p));
                        let both = both_allow(&r.roles, a, b, path, Ask::Privilege(p));
                        assert_eq!(both, alone(a) && alone(b), "{a} and {b}: {p} on {path}");
                    }
                }
            }
        }
        // The same through a session: a user, a permission of the user, a token.
        let r = rules(&[acl("ann", "/pool/web", "Move")]);
        let t = token_session(user(POOL_ADMIN), "ann!t", "Switch", true, false, 0);
        assert!(has(&r, &t, "/vms/100", "VM.PowerMgmt") && !has(&r, &t, "/vms/100", "VM.Migrate") && !has(&r, &t, "/vms/100", "VM.Allocate"));
        assert!(!has(&r, &t, "/vms/200", "VM.Audit"));
        let t = token_session(user("Switch"), "ann!t", "PVEAdmin", true, false, 0);
        assert!(has(&r, &t, "/vms/100", "VM.PowerMgmt") && !has(&r, &t, "/vms/100", "VM.Config.*") && !t.is_pve_admin() && !t.reads_all());
        let r = rules(&[acl("root!t", "/pool/web", "Move")]);
        let root = SessionInfo { username: "root".into(), role: "Administrator".into(), ..Default::default() };
        let t = token_session(root, "root!t", "Switch", true, true, 0);
        assert!(has(&r, &t, "/vms/100", "VM.PowerMgmt") && !has(&r, &t, "/vms/100", "VM.Migrate") && !has(&r, &t, "/vms/200", "VM.Audit"));
    }

    /// As in 1.4.0, for each pair of the roles that there were.
    #[test]
    fn the_ranked_roles_stay_what_they_were() {
        for u in RANKED {
            for t in RANKED {
                let s = token_session(user(u), "ann!t", t, true, false, 0);
                assert_eq!(s.role, cap_role(u, t));
                assert!(s.owner.is_none() && !s.is_limited());
                assert_eq!(token_session(user(u), "ann!t", t, false, false, 0).role, u);
            }
        }
        let r = rules(&[]);
        assert!(has(&r, &user("PVEAdmin"), "/vms/300", "VM.Allocate") && !has(&r, &user("PVEAdmin"), "/", "Sys.Modify"));
        assert!(r.allow(&user("PVEAdmin"), "/storage/local", Ask::Write) && r.allow(&user("PVEAuditor"), "/vms/300", Ask::Read));
        assert!(!r.allow(&user("PVEVMUser"), "/vms/100", Ask::Read) && !r.allow(&user("PVEAuditor"), "/vms/100", Ask::Write));
        let r = rules(&[acl("ann", "/vms/100", "PVEVMUser")]);
        assert!(r.allow(&user("PVEVMUser"), "/vms/100", Ask::Write) && has(&r, &user("PVEAdmin"), "/vms/100", "VM.Console"));
        assert!(!has(&r, &user("PVEAdmin"), "/vms/100", "VM.Config.*") && !has(&r, &user("PVEAdmin"), "/vms/200", "VM.Audit"));
        let ext = SessionInfo { external: true, realm: "corp".into(), ..user("PVEAdmin") };
        assert!(!has(&rules(&[]), &ext, "/vms/100", "VM.Audit"));
        assert!(has(&rules(&[acl("ann@corp", "/vms/100", "PVEAdmin")]), &ext, "/vms/100", "VM.Audit"));
    }
}
