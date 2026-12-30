//! Roles made by an Administrator, next to the built-in ones of `access.rs`.

use serde::{Deserialize, Serialize};

use crate::access::is_built_in;
use crate::kvm::sanitize_tag;

const ROLES_FILE: &str = "/etc/timely/roles.json";

/// What a role can be made of. Changes of the host, of users and of permissions
/// need an Administrator.
pub const PRIVILEGES: [&str; 26] = [
    "Datastore.Allocate",
    "Datastore.AllocateSpace",
    "Datastore.Audit",
    "NAT.Allocate",
    "NAT.Audit",
    "Pool.Audit",
    "SDN.Allocate",
    "SDN.Audit",
    "SDN.Use",
    "Sys.Audit",
    "VM.Allocate",
    "VM.Audit",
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
    "VM.Console",
    "VM.Migrate",
    "VM.PowerMgmt",
    "VM.Snapshot",
];

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CustomRole {
    pub name: String,
    #[serde(default)]
    pub privileges: Vec<String>,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateRoleRequest {
    pub name: String,
    pub privileges: Vec<String>,
    #[serde(default)]
    pub description: String,
}

/// What is left out stays as it is.
#[derive(Debug, Deserialize)]
pub struct UpdateRoleRequest {
    pub privileges: Option<Vec<String>>,
    pub description: Option<String>,
}

pub fn list_custom_roles() -> Vec<CustomRole> {
    std::fs::read_to_string(ROLES_FILE).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

fn save(roles: &[CustomRole]) -> Result<(), String> {
    let _ = std::fs::create_dir_all("/etc/timely");
    crate::state::save_json(ROLES_FILE, &roles.to_vec())
}

fn checked_name(raw: &str) -> Result<String, String> {
    let name = sanitize_tag(raw)?;
    let lower = name.to_ascii_lowercase();
    if is_built_in(&name) || lower == "administrator" || lower.starts_with("pve") || lower.starts_with("timely") {
        return Err(format!("The name '{name}' is reserved for built-in roles"));
    }
    Ok(name)
}

fn checked_privileges(raw: &[String]) -> Result<Vec<String>, String> {
    let mut privileges: Vec<String> = raw.iter().map(|p| p.trim().to_string()).collect();
    if let Some(p) = privileges.iter().find(|p| !PRIVILEGES.contains(&p.as_str())) {
        return Err(format!("A role cannot have the privilege '{p}'"));
    }
    privileges.sort();
    privileges.dedup();
    if privileges.is_empty() { Err("A role needs at least one privilege".into()) } else { Ok(privileges) }
}

fn checked_description(raw: &str) -> Result<String, String> {
    let text = raw.trim();
    if text.chars().count() > 200 || text.chars().any(char::is_control) {
        return Err("The description is one line of up to 200 characters".into());
    }
    Ok(text.to_string())
}

fn created(roles: &[CustomRole], req: &CreateRoleRequest) -> Result<CustomRole, String> {
    let name = checked_name(&req.name)?;
    if roles.iter().any(|r| r.name.eq_ignore_ascii_case(&name)) {
        return Err(format!("The role '{name}' exists already"));
    }
    Ok(CustomRole { name, privileges: checked_privileges(&req.privileges)?, description: checked_description(&req.description)? })
}

fn updated(role: &CustomRole, req: &UpdateRoleRequest) -> Result<CustomRole, String> {
    Ok(CustomRole {
        name: role.name.clone(),
        privileges: req.privileges.as_deref().map_or(Ok(role.privileges.clone()), checked_privileges)?,
        description: req.description.as_deref().map_or(Ok(role.description.clone()), checked_description)?,
    })
}

fn not_in_use(name: &str) -> Result<(), String> {
    let users = crate::auth::role_users(name);
    if users.is_empty() { Ok(()) } else { Err(format!("The role '{name}' is in use by {}", users.join(", "))) }
}

pub fn create_role(req: &CreateRoleRequest) -> Result<CustomRole, String> {
    let _lock = crate::state::lock();
    let mut roles = list_custom_roles();
    let role = created(&roles, req)?;
    not_in_use(&role.name)?;
    roles.push(role.clone());
    save(&roles)?;
    Ok(role)
}

pub fn update_role(name: &str, req: &UpdateRoleRequest) -> Result<CustomRole, String> {
    let _lock = crate::state::lock();
    let mut roles = list_custom_roles();
    let role = roles.iter_mut().find(|r| r.name == name).ok_or_else(|| not_custom(name))?;
    *role = updated(role, req)?;
    let role = role.clone();
    save(&roles)?;
    Ok(role)
}

pub fn delete_role(name: &str) -> Result<(), String> {
    let _lock = crate::state::lock();
    let mut roles = list_custom_roles();
    let before = roles.len();
    roles.retain(|r| r.name != name);
    if roles.len() == before {
        return Err(not_custom(name));
    }
    not_in_use(name)?;
    save(&roles)
}

fn not_custom(name: &str) -> String {
    if is_built_in(name) { format!("The role '{name}' is built in and stays as it is") } else { format!("There is no role '{name}'") }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wanted(name: &str, privileges: &[&str]) -> CreateRoleRequest {
        CreateRoleRequest { name: name.into(), privileges: privileges.iter().map(|p| p.to_string()).collect(), description: " Night shift ".into() }
    }

    #[test]
    fn a_role_has_a_free_name_and_known_privileges() {
        let ops = created(&[], &wanted("ops", &["VM.PowerMgmt", "VM.Audit", "VM.Audit"])).unwrap();
        assert_eq!(ops.privileges, ["VM.Audit", "VM.PowerMgmt"]);
        assert_eq!(ops.description, "Night shift");
        for name in ["", "a b", "../x", "Administrator", "administrator", "PVEAdmin", "PVEPoolAdmin", "pveops", "TimelyCloud", "OPS", "ops"] {
            assert!(created(&[ops.clone()], &wanted(name, &["VM.Audit"])).is_err(), "{name}");
        }
        for privileges in [&[][..], &["*"], &["VM.*"], &["Sys.Modify"], &["Permissions.Modify"], &["VM.Audit", "vm.audit"], &[""]] {
            assert!(created(&[], &wanted("other", privileges)).is_err(), "{privileges:?}");
        }
    }

    #[test]
    fn a_change_leaves_what_it_does_not_name() {
        let ops = created(&[], &wanted("ops", &["VM.Audit"])).unwrap();
        let change = |json: &str| updated(&ops, &serde_json::from_str(json).unwrap());
        assert_eq!(change("{}").unwrap(), ops);
        let more = change(r#"{"privileges":["VM.Console","VM.Audit"]}"#).unwrap();
        assert_eq!((more.privileges.len(), more.description.as_str()), (2, "Night shift"));
        assert_eq!(change(r#"{"description":"x"}"#).unwrap().privileges, ["VM.Audit"]);
        assert!(change(r#"{"privileges":[]}"#).is_err() && change(r#"{"description":"a\nb"}"#).is_err());
    }
}
