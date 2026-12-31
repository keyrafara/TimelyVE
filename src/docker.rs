//! Docker on this host.
//!
//! Docker refuses everything that is forwarded and not its own, so guests
//! behind this host lose the internet. It has a chain for the rules of others,
//! which it keeps when it starts again. The rules here let through what was
//! let through without Docker: guests to the way out of this host, their public
//! ports, answers, and what stays on one bridge. Rules of the administrator in that chain come
//! first.

use crate::passing::{forward, iptables, words, Behind, Pass, DOCKER as CHAIN, MARK};

/// `ports`: bridges whose guests are in the network outside.
fn wanted(behind: &Behind, ports: &[String]) -> Vec<Pass> {
    let mut out = forward(behind);
    if behind.filters_bridges {
        out.extend(ports.iter().map(|b| Pass { name: format!("{MARK}{b}={b}"), from: b.clone(), to: b.clone(), bridged: true, ..Default::default() }));
    }
    out
}

/// From `iptables -S DOCKER-USER`: the names of our rules, and the place before
/// the last rule if that is the `RETURN` of older versions.
fn present(rules: &str) -> (Vec<String>, usize) {
    let lines: Vec<&str> = rules.lines().filter(|l| l.starts_with("-A ")).collect();
    let names = lines.iter().filter_map(|l| words(l).into_iter().skip_while(|w| *w != "--comment").nth(1)).filter(|n| n.starts_with(MARK)).collect();
    let end = lines.iter().position(|l| *l == format!("-A {CHAIN} -j RETURN")).unwrap_or(lines.len());
    (names, end + 1)
}

fn apply(program: &str, wanted: &[Pass]) {
    let Some(rules) = iptables(program, &["-S", CHAIN]) else { return };
    let (names, _) = present(&rules);
    for line in rules.lines().filter_map(|l| l.strip_prefix("-A ")) {
        // Another way out, or a bridge that is gone.
        let ours = present(&format!("-A {line}")).0;
        if ours.iter().any(|n| !wanted.iter().any(|w| w.name == *n)) {
            let words = words(line);
            let args: Vec<&str> = std::iter::once("-D").chain(words.iter().map(String::as_str)).collect();
            iptables(program, &args);
        }
    }
    for pass in wanted.iter().filter(|w| !names.contains(&w.name)) {
        let place = iptables(program, &["-S", CHAIN]).map_or(1, |r| present(&r).1).to_string();
        let args = pass.iptables();
        let args: Vec<&str> = ["-I", CHAIN, &place].into_iter().chain(args.iter().map(String::as_str)).collect();
        if iptables(program, &args).is_some() {
            println!("Docker is on this host: {} may pass", pass.name.trim_start_matches(MARK));
        }
    }
}

/// Called every few seconds: Docker may be installed later.
pub(crate) fn keep_passing(behind: &Behind) {
    let ports: Vec<String> = std::fs::read_dir("/sys/class/net")
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().join("bridge").is_dir())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.starts_with("vmbr") && !behind.guests.contains(n))
        .collect();
    apply("iptables", &wanted(behind, &ports));
    // Guests behind this host have no IPv6.
    let filters_bridges = std::fs::read_to_string("/proc/sys/net/bridge/bridge-nf-call-ip6tables").is_ok_and(|v| v.trim() == "1");
    apply("ip6tables", &wanted(&Behind { ways_out: vec![], forwarded: vec![], filters_bridges, ..behind.clone() }, &ports));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_way_out_and_answers_pass() {
        let list = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let behind = |guests: &[&str], ways_out: &[&str], filters_bridges| Behind { guests: list(guests), ways_out: list(ways_out), filters_bridges, ..Default::default() };
        let rules = wanted(&behind(&["lan+", "timelynat0"], &["vmbr0"], false), &list(&["vmbr0"]));
        assert_eq!(rules.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), ["timely-net:lan+>vmbr0", "timely-net:>lan+", "timely-net:lan+>", "timely-net:timelynat0>vmbr0", "timely-net:>timelynat0", "timely-net:timelynat0>"]);
        // Nothing new comes in but what this host forwards.
        assert_eq!(rules[1].states, ["RELATED", "ESTABLISHED", "DNAT"]);
        assert_eq!(rules[2].states, ["RELATED", "ESTABLISHED"]);
        let bridged = wanted(&behind(&["lan+", "vmbr1"], &[], true), &list(&["vmbr0"]));
        assert_eq!(bridged.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), ["timely-net:vmbr1=vmbr1", "timely-net:vmbr0=vmbr0"]);
        assert!(bridged.iter().all(|r| r.iptables().contains(&"--physdev-is-bridged".to_string())));
        // A guest whose bridge is the way out itself needs nothing.
        assert!(wanted(&behind(&["vmbr0"], &["vmbr0"], false), &[]).is_empty());
    }

    #[test]
    fn rules_of_the_administrator_come_first() {
        let old = "-N DOCKER-USER\n-A DOCKER-USER -s 10.0.0.9/32 -j DROP\n-A DOCKER-USER -j RETURN\n";
        assert_eq!(present(old), (vec![], 2));
        let new = "-N DOCKER-USER\n-A DOCKER-USER -s 10.0.0.9/32 -j DROP\n-A DOCKER-USER -i lan+ -o eth0 -m comment --comment \"timely-net:lan+>eth0\" -j ACCEPT\n";
        assert_eq!(present(new), (vec!["timely-net:lan+>eth0".to_string()], 3));
        assert_eq!(present("-N DOCKER-USER\n"), (vec![], 1));
    }
}
