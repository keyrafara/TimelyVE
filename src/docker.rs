//! Docker on this host.
//!
//! Docker refuses everything that is forwarded and not its own, so guests
//! behind this host lose the internet. It has a chain for the rules of others,
//! which it keeps when it starts again. The rules here let through what was
//! let through without Docker: guests to the way out of this host, their public
//! ports, answers, and what stays on one bridge. Rules of the administrator in that chain come
//! first.

use std::process::Command;

const CHAIN: &str = "DOCKER-USER";
const MARK: &str = "timely-net:";

#[derive(Debug, Clone, PartialEq)]
struct Rule {
    /// Tells it from others, and what it is for.
    name: String,
    matches: Vec<String>,
}

fn rule(name: String, matches: &[&str]) -> Rule {
    Rule { name: format!("{MARK}{name}"), matches: matches.iter().map(|m| m.to_string()).collect() }
}

/// `guests`: bridges of guests behind this host, `+` at the end for any ending.
/// `ports`: bridges whose guests are in the network outside.
fn wanted(guests: &[String], ways_out: &[String], ports: &[String], filters_bridges: bool) -> Vec<Rule> {
    let mut out = Vec::new();
    for guest in guests {
        for way in ways_out.iter().filter(|w| *w != guest) {
            out.push(rule(format!("{guest}>{way}"), &["-i", guest, "-o", way]));
        }
        // Answers, and the public ports: only what this host forwards there.
        if ways_out.iter().any(|w| w != guest) {
            out.push(rule(format!(">{guest}"), &["-o", guest, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED,DNAT"]));
            out.push(rule(format!("{guest}>"), &["-i", guest, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED"]));
        }
    }
    if filters_bridges {
        out.extend(guests.iter().filter(|g| !g.ends_with('+')).chain(ports).map(|b| rule(format!("{b}={b}"), &["-i", b, "-o", b, "-m", "physdev", "--physdev-is-bridged"])));
    }
    out
}

/// From `iptables -S DOCKER-USER`: the names of our rules, and the place before
/// the last rule if that is the `RETURN` of older versions.
fn present(rules: &str) -> (Vec<String>, usize) {
    let lines: Vec<&str> = rules.lines().filter(|l| l.starts_with("-A ")).collect();
    let names = lines
        .iter()
        .filter_map(|l| l.split_whitespace().skip_while(|w| *w != "--comment").nth(1).map(|n| n.trim_matches('"').to_string()))
        .filter(|n| n.starts_with(MARK))
        .collect();
    let end = lines.iter().position(|l| *l == format!("-A {CHAIN} -j RETURN")).unwrap_or(lines.len());
    (names, end + 1)
}

fn run(program: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(program).args(["-w", "5"]).args(args).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

fn apply(program: &str, wanted: &[Rule]) {
    let Some(rules) = run(program, &["-S", CHAIN]) else { return };
    let (names, _) = present(&rules);
    for line in rules.lines().filter_map(|l| l.strip_prefix("-A ")) {
        // Another way out, or a bridge that is gone.
        let ours = present(&format!("-A {line}")).0;
        if ours.iter().any(|n| !wanted.iter().any(|w| w.name == *n)) {
            let args: Vec<&str> = std::iter::once("-D").chain(line.split_whitespace().map(|w| w.trim_matches('"'))).collect();
            run(program, &args);
        }
    }
    for rule in wanted.iter().filter(|w| !names.contains(&w.name)) {
        let place = run(program, &["-S", CHAIN]).map_or(1, |r| present(&r).1).to_string();
        let mut args = vec!["-I", CHAIN, &place];
        args.extend(rule.matches.iter().map(String::as_str));
        args.extend(["-m", "comment", "--comment", &rule.name, "-j", "ACCEPT"]);
        if run(program, &args).is_some() {
            println!("Docker is on this host: {} may pass", rule.name.trim_start_matches(MARK));
        }
    }
}

/// Called every few seconds: Docker may be installed later.
pub fn keep_passing(guests: &[String], ways_out: &[String]) {
    let ports: Vec<String> = std::fs::read_dir("/sys/class/net")
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().join("bridge").is_dir())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.starts_with("vmbr") && !guests.contains(n))
        .collect();
    for (program, switch) in [("iptables", "bridge-nf-call-iptables"), ("ip6tables", "bridge-nf-call-ip6tables")] {
        let filters = std::fs::read_to_string(format!("/proc/sys/net/bridge/{switch}")).is_ok_and(|v| v.trim() == "1");
        // Guests behind this host have no IPv6.
        let ways: &[String] = if program == "iptables" { ways_out } else { &[] };
        apply(program, &wanted(guests, ways, &ports, filters));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_way_out_and_answers_pass() {
        let list = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let rules = wanted(&list(&["tcloud+", "timelynat0"]), &list(&["vmbr0"]), &list(&["vmbr0"]), false);
        assert_eq!(rules.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), ["timely-net:tcloud+>vmbr0", "timely-net:>tcloud+", "timely-net:tcloud+>", "timely-net:timelynat0>vmbr0", "timely-net:>timelynat0", "timely-net:timelynat0>"]);
        // Nothing new comes in but what this host forwards.
        assert_eq!(rules[1].matches.last().unwrap(), "RELATED,ESTABLISHED,DNAT");
        assert_eq!(rules[2].matches.last().unwrap(), "RELATED,ESTABLISHED");
        let bridged = wanted(&list(&["tcloud+", "vmbr1"]), &[], &list(&["vmbr0"]), true);
        assert_eq!(bridged.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), ["timely-net:vmbr1=vmbr1", "timely-net:vmbr0=vmbr0"]);
        assert!(bridged.iter().all(|r| r.matches.contains(&"--physdev-is-bridged".to_string())));
        // A guest whose bridge is the way out itself needs nothing.
        assert!(wanted(&list(&["vmbr0"]), &list(&["vmbr0"]), &[], false).is_empty());
    }

    #[test]
    fn rules_of_the_administrator_come_first() {
        let old = "-N DOCKER-USER\n-A DOCKER-USER -s 10.0.0.9/32 -j DROP\n-A DOCKER-USER -j RETURN\n";
        assert_eq!(present(old), (vec![], 2));
        let new = "-N DOCKER-USER\n-A DOCKER-USER -s 10.0.0.9/32 -j DROP\n-A DOCKER-USER -i tcloud+ -o eth0 -m comment --comment \"timely-net:tcloud+>eth0\" -j ACCEPT\n";
        assert_eq!(present(new), (vec!["timely-net:tcloud+>eth0".to_string()], 3));
        assert_eq!(present("-N DOCKER-USER\n"), (vec![], 1));
    }
}
