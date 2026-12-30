//! The list of the API for the page API in the panel. What a route needs and
//! does is in `api_doc.txt`, its parameters are in `api_params.json`. The tests
//! compare both with the code and write the second file anew when
//! `TIMELY_WRITE_API_PARAMS=1` is set.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

const ROUTES: &str = include_str!("api_doc.txt");
const PARAMS: &str = include_str!("api_params.json");

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Param {
    pub name: String,
    /// `path`, `query`, `body` or `file`
    #[serde(rename = "in")]
    pub place: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub required: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub text: String,
}

/// For names that mean the same everywhere and have no comment in the code.
const WORDS: &[(&str, &str)] = &[
    ("agent", "The guest agent of QEMU is used"),
    ("balloon_min_mb", "Least memory when the host needs some back; 0 for a fixed size"),
    ("bios", "seabios or ovmf"),
    ("bridge", "Bridge the guest is connected to"),
    ("cicustom", "Snippets to use, as user=local:snippets/a.yaml"),
    ("cidr", "Network, as 10.20.0.0/24"),
    ("comment", "A note"),
    ("compression", "zstd or gzip"),
    ("console_mode", "tty or shell"),
    ("cores", "CPU cores"),
    ("cpu_limit", "Most CPU time in cores; 0 for no limit"),
    ("cpu_type", "CPU model, as host or x86-64-v2-AES"),
    ("cpu_units", "Share of the CPU when it is busy"),
    ("cts", "Names of containers"),
    ("disk_bus", "virtio, scsi or sata"),
    ("disk_gb", "Size of the disk in GB"),
    ("dist", "Distribution, as debian"),
    ("dns", "Name servers"),
    ("dry_run", "Only say what would be done"),
    ("force", "Also when it exists or runs"),
    ("gateway", "IPv4 gateway"),
    ("hookscript", "Script that runs at start and stop"),
    ("interval_hours", "Hours between two runs"),
    ("ip_cidr", "IPv4 address with its network, as 10.0.0.5/24"),
    ("ipv6_cidr", "IPv6 address with its network"),
    ("ipv6_gateway", "IPv6 gateway"),
    ("iso", "Name of an ISO image"),
    ("limits", "What the guests of the pool may have together: cores, memory_mb, disk_gb. Swap of containers counts as RAM; snapshots and backups are not counted as disk. What is left out has no limit"),
    ("linked", "Use the disk of the original, which has to be a template"),
    ("local_template", "Name of an image on a storage"),
    ("mac_addr", "MAC address"),
    ("memory_mb", "Memory in MB"),
    ("net_mode", "bridge, nat or none"),
    ("nic_model", "virtio, e1000, vmxnet3 or rtl8139"),
    ("onboot", "Start with the host"),
    ("password", "Password"),
    ("privileges", "Names of privileges"),
    ("propagate", "Also for everything below the path"),
    ("protection", "The guest cannot be removed"),
    ("release", "Release of the distribution, as trixie"),
    ("role", "Name of a role"),
    ("size_gb", "Size in GB"),
    ("sockets", "CPU sockets"),
    ("ssh_key", "Public SSH keys, one on each line"),
    ("startup_order", "Place in the order of starting"),
    ("storage", "Name of a storage; local when left out"),
    ("swap_mb", "Swap in MB; none when left out in a resource pool with a limit for RAM"),
    ("tags", "Labels"),
    ("target_id", "ID of the new guest; the next free one when left out"),
    ("target_storage", "Storage for the disks; the same when left out"),
    ("unprivileged", "Root of the container is not root of the host"),
    ("vlan", "VLAN tag, 1 to 4094"),
    ("vms", "IDs of VMs"),
];

struct Route {
    group: &'static str,
    method: &'static str,
    path: &'static str,
    needs: &'static str,
    text: &'static str,
}

fn routes() -> Vec<Route> {
    let mut group = "";
    let mut list = Vec::new();
    for line in ROUTES.lines().filter(|l| !l.is_empty()) {
        if let Some(name) = line.strip_prefix("== ") {
            group = name;
            continue;
        }
        let mut parts = line.splitn(3, " | ");
        let (Some(route), Some(needs), Some(text)) = (parts.next(), parts.next(), parts.next()) else { continue };
        let Some((method, path)) = route.split_once(' ') else { continue };
        list.push(Route { group, method, path, needs, text });
    }
    list
}

fn params() -> BTreeMap<String, Vec<Param>> {
    serde_json::from_str(PARAMS).unwrap_or_default()
}

/// Every route with its method, parameters and the privilege it needs.
pub fn document() -> Value {
    let mut params = params();
    let list: Vec<Value> = routes()
        .iter()
        .map(|r| {
            let mut own = params.remove(&format!("{} {}", r.method, r.path)).unwrap_or_default();
            for p in own.iter_mut().filter(|p| p.text.is_empty()) {
                p.text = WORDS.iter().find(|w| w.0 == p.name).map(|w| w.1.to_string()).unwrap_or_default();
            }
            json!({ "group": r.group, "method": r.method, "path": r.path, "needs": r.needs, "text": r.text, "params": own })
        })
        .collect();
    json!(list)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAEMON: &str = include_str!("bin/timely_daemon.rs");
    /// Parameters that no struct lists.
    const OTHERS: &[(&str, &str, &str, &str, bool)] = &[
        ("GET /nas/upload", "root", "query", "string", true),
        ("GET /nas/upload", "path", "query", "string", false),
        ("GET /nas/upload", "name", "query", "string", true),
        ("GET /nas/upload", "size", "query", "integer", true),
        ("GET /nas/upload", "modified", "query", "integer", false),
        ("PUT /nas/upload", "root", "query", "string", true),
        ("PUT /nas/upload", "path", "query", "string", false),
        ("PUT /nas/upload", "name", "query", "string", true),
        ("PUT /nas/upload", "size", "query", "integer", true),
        ("PUT /nas/upload", "modified", "query", "integer", false),
        ("PUT /nas/upload", "offset", "query", "integer", true),
        ("PUT /nas/upload", "replace", "query", "1 or 0", false),
        ("DELETE /nas/upload", "root", "query", "string", true),
        ("DELETE /nas/upload", "path", "query", "string", false),
        ("DELETE /nas/upload", "name", "query", "string", true),
        ("DELETE /nas/upload", "size", "query", "integer", false),
        ("DELETE /nas/upload", "modified", "query", "integer", false),
        ("POST /nas/change", "action", "body", "folder, rename, move, trash, restore or delete", true),
        ("POST /nas/change", "path", "body", "string", false),
        ("POST /nas/change", "name", "body", "string", false),
        ("POST /nas/change", "paths", "body", "list of string", false),
        ("POST /nas/change", "to", "body", "string", false),
        ("POST /nas/change", "ids", "body", "list of string", false),
    ];

    fn daemon() -> &'static str {
        DAEMON.split("\nmod tests {").next().unwrap()
    }

    /// Method, path and handler of every `.route(` of the API.
    fn code_routes() -> Vec<(String, String, &'static str)> {
        let mut list = Vec::new();
        for call in daemon().split(".route(").skip(1) {
            let Some((path, rest)) = call.trim_start().strip_prefix('"').and_then(|r| r.split_once('"')) else { continue };
            let path = match path.strip_prefix("/api/v1") {
                Some(p) => p,
                None if path == "/metrics" => path,
                None => continue,
            };
            // Up to the bracket that closes `.route(`.
            let mut open = 1;
            let end = rest.find(|c| { open += (c == '(') as i32 - (c == ')') as i32; open == 0 }).unwrap();
            let methods: Vec<_> = ["get", "post", "put", "delete", "patch", "any"]
                .iter()
                .flat_map(|m| rest[..end].match_indices(&format!("{m}(")).map(move |(i, _)| (i, *m)).collect::<Vec<_>>())
                .filter(|(i, _)| *i == 0 || !rest.as_bytes()[i - 1].is_ascii_alphanumeric() && rest.as_bytes()[i - 1] != b'_')
                .collect();
            assert!(!methods.is_empty(), "{path}");
            for (at, method) in methods {
                let handler = rest[at + method.len() + 1..].split(|c: char| !c.is_ascii_alphanumeric() && c != '_').next().unwrap();
                list.push((method.to_ascii_uppercase(), path.to_string(), handler));
            }
        }
        list
    }

    /// Signature and body.
    fn handler(name: &str) -> (&'static str, &'static str) {
        let code = daemon();
        let at = code.find(&format!("fn {name}(")).unwrap_or_else(|| panic!("no handler {name}"));
        let all = &code[at..at + code[at..].find("\n}\n").unwrap()];
        let start = all.find(") -> ").unwrap_or_else(|| panic!("no answer of {name}"));
        all.split_at(start)
    }

    fn sources() -> Vec<String> {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
        let mut list = vec![daemon().to_string()];
        let mut files: Vec<_> = std::fs::read_dir(dir).unwrap().map(|f| f.unwrap().path()).filter(|p| p.extension().is_some_and(|e| e == "rs")).collect();
        files.sort();
        list.extend(files.iter().map(|p| std::fs::read_to_string(p).unwrap()));
        list
    }

    /// Between the brackets of `struct name`.
    fn body_of<'a>(sources: &'a [String], name: &str) -> Option<&'a str> {
        sources.iter().find_map(|s| {
            let at = s.find(&format!("struct {name} {{"))?;
            let rest = &s[at + s[at..].find('{')? + 1..];
            Some(&rest[..rest.find('}')?])
        })
    }

    fn kind_of(sources: &[String], ty: &str) -> String {
        let inside = |outer: &str| ty.strip_prefix(outer).and_then(|t| t.strip_suffix('>'));
        if let Some(t) = inside("Option<").or(inside("Box<")) {
            return kind_of(sources, t);
        }
        if let Some(t) = inside("Vec<") {
            return format!("list of {}", kind_of(sources, t));
        }
        match ty {
            "String" | "PathBuf" => "string".into(),
            "bool" => "boolean".into(),
            "f32" | "f64" => "number".into(),
            "u8" | "u16" | "u32" | "u64" | "i32" | "i64" | "usize" => "integer".into(),
            t if t.contains("Map<") || t.ends_with("Value") || t.ends_with("Claims") => "object".into(),
            t => {
                let name = t.rsplit("::").next().unwrap();
                let Some(_) = body_of(sources, name) else {
                    assert!(sources.iter().any(|s| s.contains(&format!("enum {name} {{"))), "unknown type {ty}");
                    return "string".into();
                };
                let fields: Vec<_> = fields(sources, name).into_iter().map(|p| format!("{}: {}", p.name, p.kind)).collect();
                format!("object {{{}}}", fields.join(", "))
            }
        }
    }

    fn fields(sources: &[String], name: &str) -> Vec<Param> {
        let body = body_of(sources, name).unwrap_or_else(|| panic!("no struct {name}"));
        let (mut list, mut hints, mut text) = (Vec::new(), String::new(), Vec::new());
        // Several fields on one line, or one on each.
        let lines = body.lines().map(|l| if l.trim_start().starts_with("//") { l } else { l.split(" //").next().unwrap() }).flat_map(|l| if l.trim_start().starts_with(['/', '#']) || !l.contains(", ") || l.contains("<") && l.matches(": ").count() < 2 { vec![l] } else { l.split(", ").collect() });
        for line in lines.map(str::trim).filter(|l| !l.is_empty()) {
            if let Some(words) = line.strip_prefix("///") {
                text.push(words.trim().to_string());
                continue;
            }
            if line.starts_with("#[") {
                hints.push_str(line);
                continue;
            }
            if line.starts_with("//") {
                continue;
            }
            let field = line.trim_end_matches(',');
            let field = field.trim_start_matches("pub(crate) ").trim_start_matches("pub ").trim_start_matches("r#");
            let (name, ty) = field.split_once(": ").unwrap_or_else(|| panic!("no field: {line}"));
            if hints.contains("flatten") {
                // Those of an enum are in OTHERS.
                if body_of(sources, ty).is_some() {
                    list.extend(fields(sources, ty));
                }
            } else if !hints.contains("skip)") && !hints.contains("skip,") {
                let name = hints.split("rename = \"").nth(1).and_then(|r| r.split('"').next()).unwrap_or(name);
                let optional = ty.starts_with("Option<") || hints.contains("default");
                list.push(Param { name: name.into(), place: String::new(), kind: kind_of(sources, ty), required: !optional, text: text.join(" ") });
            }
            hints.clear();
            text.clear();
        }
        list
    }

    fn code_params(sources: &[String], route: &str, name: &str) -> Vec<Param> {
        let (signature, _) = handler(name);
        let path = route.split_once(' ').unwrap().1;
        let param = |name: &str, place: &str, kind: &str, required| Param { name: name.into(), place: place.into(), kind: kind.into(), required, text: String::new() };
        let mut list: Vec<Param> = path.split('{').skip(1).map(|p| p.split('}').next().unwrap()).map(|p| {
            let number = matches!(p, "vmid" | "idx") || p == "id" && (signature.contains("Path<u") || signature.contains("Path<(u"));
            param(p, "path", if number { "integer" } else { "string" }, true)
        }).collect();
        for (taker, place) in [("Query<", "query"), ("Json<", "body")] {
            for ty in signature.split(taker).skip(1).map(|t| t.split('>').next().unwrap()).filter(|t| !t.starts_with("HashMap")) {
                list.extend(fields(sources, ty.rsplit("::").next().unwrap()).into_iter().map(|p| Param { place: place.into(), ..p }));
            }
        }
        if signature.contains("Multipart") {
            list.push(param("file", "file", "file", true));
        }
        list.extend(OTHERS.iter().filter(|o| o.0 == route).map(|o| param(o.1, o.2, o.3, o.4)));
        list
    }

    #[test]
    fn every_route_is_in_the_list() {
        let mut code: Vec<_> = code_routes().into_iter().map(|(m, p, _)| format!("{m} {p}")).filter(|r| !r.ends_with("*path}") && !r.contains(" /internal/")).collect();
        let mut listed: Vec<_> = routes().iter().map(|r| format!("{} {}", r.method, r.path)).collect();
        assert!(code.len() > 300);
        let missing: Vec<_> = code.iter().filter(|r| !listed.contains(r)).collect();
        assert!(missing.is_empty(), "add to src/api_doc.txt: {missing:#?}");
        let gone: Vec<_> = listed.iter().filter(|r| !code.contains(r)).collect();
        assert!(gone.is_empty(), "remove from src/api_doc.txt: {gone:#?}");
        code.sort();
        listed.sort();
        assert_eq!(code, listed);
        assert_eq!(ROUTES.lines().filter(|l| !l.is_empty() && !l.starts_with("== ")).count(), listed.len());
        assert!(routes().iter().all(|r| !r.group.is_empty() && !r.needs.is_empty() && !r.text.is_empty()));
    }

    #[test]
    fn the_list_is_there_in_indonesian() {
        let words = include_str!("assets/ui/i18n.js");
        // The same word in both languages, or names only.
        let same = ["Administrator", "PVEAdmin", "Host"];
        let known = |text: &str| text.is_empty() || same.contains(&text) || text.contains(" on /") && !text.contains([',', ';']) || words.contains(&format!("\n  {}: \"", json!(text)));
        let list = document();
        let texts = list.as_array().unwrap().iter().flat_map(|r| {
            let own = r["params"].as_array().unwrap().iter().map(|p| &p["text"]);
            [&r["group"], &r["needs"], &r["text"]].into_iter().chain(own).filter_map(Value::as_str).collect::<Vec<_>>()
        });
        let missing: std::collections::BTreeSet<_> = texts.filter(|t| !known(t)).collect();
        assert!(missing.is_empty(), "add to WORDS in src/assets/ui/i18n.js: {missing:#?}");
    }

    #[test]
    fn parameters_are_those_of_the_code() {
        let sources = sources();
        let mut wanted = BTreeMap::new();
        for (method, path, name) in code_routes() {
            let route = format!("{method} {path}");
            if routes().iter().any(|r| r.method == method && r.path == path) {
                let list = code_params(&sources, &route, name);
                if !list.is_empty() {
                    wanted.insert(route, list);
                }
            }
        }
        if std::env::var("TIMELY_WRITE_API_PARAMS").is_ok() {
            let entries: Vec<_> = wanted.iter().map(|(route, list)| {
                let rows: Vec<_> = list.iter().map(|p| format!("    {}", serde_json::to_string(p).unwrap())).collect();
                format!("  {}: [\n{}\n  ]", serde_json::to_string(route).unwrap(), rows.join(",\n"))
            }).collect();
            let text = format!("{{\n{}\n}}\n", entries.join(",\n"));
            std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/src/api_params.json"), text).unwrap();
            return;
        }
        let known = params();
        for (route, list) in &wanted {
            assert_eq!(known.get(route), Some(list), "{route}: run the tests once with TIMELY_WRITE_API_PARAMS=1");
        }
        assert_eq!(known.len(), wanted.len());
    }

    /// What the code asks for has to be in the list.
    #[test]
    fn privileges_are_those_of_the_code() {
        let mut wrong = Vec::new();
        for (method, path, name) in code_routes() {
            let Some(row) = routes().into_iter().find(|r| r.method == method && r.path == path) else { continue };
            let (_, body) = handler(name);
            let mut asked = Vec::new();
            for (call, words) in [
                ("require_admin(", "Administrator"),
                ("nas_answer(", "Administrator"),
                ("require_pve_admin(", "PVEAdmin"),
                ("require_host_audit(", "Sys.Audit on /nodes"),
                ("req.privileges()", "for what"),
                ("require_place(", "VM.Allocate on /pool/{pool}"),
                ("clone_place(", "/pool/{pool}"),
            ] {
                if body.contains(call) { asked.push(words.to_string()); }
            }
            for start in ["VM.", "SDN.", "NAT.", "Datastore.", "Pool.", "Sys."] {
                asked.extend(body.split(&format!("\"{start}")).skip(1).map(|p| format!("{start}{}", p.split('"').next().unwrap())));
            }
            let open = !["require_", "nas_answer("].iter().any(|g| body.contains(g));
            if open != (row.needs == "nobody") && !path.starts_with("/auth/") {
                wrong.push(format!("{method} {path}: {} (nobody: {open})", row.needs));
            }
            for a in asked.iter().filter(|a| !row.needs.contains(a.as_str()) && !(row.needs.contains("VM.Config") && a.starts_with("VM.Config"))) {
                wrong.push(format!("{method} {path}: {} without {a}", row.needs));
            }
            if row.needs == "Administrator" && !body.contains("require_admin(") && !body.contains("nas_answer(") {
                wrong.push(format!("{method} {path}: no Administrator in the code"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }
}
