//! A firewall of the administrator that refuses at its end.
//!
//! Some systems come with one: the images of Oracle Cloud, for example, end
//! `INPUT` and `FORWARD` with a REJECT. What our own tables accept is seen by
//! those chains as well, so guests behind this host had no address, no names and
//! no internet. Here goes, right before the refusal and nowhere else, what these
//! guests need: DHCP, DNS and ping at the host, the way out, answers, and the
//! public ports that this host forwards. Every rule of the administrator that
//! says something about these packets still comes first, and what a guest in a
//! private network may reach is decided by its own table (`private_net`).
//!
//! A host without such a refusal gets none of these rules. They are never
//! written into a file, carry a name, and go when they are not needed.

use serde_json::{json, Value};
use std::{collections::{BTreeMap, BTreeSet}, path::Path, process::Command, sync::Mutex};

/// In the comment of every rule, before what it is for.
pub(crate) const MARK: &str = "timely-net:";
/// Docker keeps this chain for the rules of others, see `docker`.
pub(crate) const DOCKER: &str = "DOCKER-USER";
const HOOKS: [&str; 3] = ["INPUT", "FORWARD", "OUTPUT"];

/// Something that may pass.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Pass {
    pub name: String,
    /// Bridges; `+` at the end stands for any ending.
    pub from: String,
    pub to: String,
    pub source: String,
    pub target: String,
    pub proto: &'static str,
    pub sport: u16,
    pub dport: u16,
    /// RELATED, ESTABLISHED, DNAT
    pub states: &'static [&'static str],
    /// What stays on one bridge and only comes along here.
    pub bridged: bool,
}

const ANSWERS: &[&str] = &["RELATED", "ESTABLISHED"];
const COMES_IN: &[&str] = &["RELATED", "ESTABLISHED", "DNAT"];

impl Pass {
    fn new(name: String) -> Self {
        Self { name: format!("{MARK}{name}"), ..Default::default() }
    }

    pub(crate) fn iptables(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut add = |args: &[&str]| out.extend(args.iter().map(|a| a.to_string()));
        for (flag, value) in [("-i", &self.from), ("-o", &self.to), ("-s", &self.source), ("-d", &self.target)] {
            if !value.is_empty() {
                add(&[flag, value]);
            }
        }
        if !self.proto.is_empty() {
            add(&["-p", self.proto]);
        }
        if self.proto == "icmp" {
            add(&["--icmp-type", "echo-request"]);
        }
        for (flag, port) in [("--sport", self.sport), ("--dport", self.dport)] {
            if port > 0 {
                add(&[flag, &port.to_string()]);
            }
        }
        if !self.states.is_empty() {
            add(&["-m", "conntrack", "--ctstate", &self.states.join(",")]);
        }
        if self.bridged {
            add(&["-m", "physdev", "--physdev-is-bridged"]);
        }
        add(&["-m", "comment", "--comment", &self.name, "-j", "ACCEPT"]);
        out
    }

    /// The same for nft. A chain takes one of these for every state.
    fn nft(&self) -> Vec<String> {
        let mut out = String::new();
        for (key, value) in [("iifname", &self.from), ("oifname", &self.to)] {
            if !value.is_empty() {
                out += &format!("{key} \"{}\" ", value.replace('+', "*"));
            }
        }
        for (key, value) in [("ip saddr", &self.source), ("ip daddr", &self.target)] {
            if !value.is_empty() {
                out += &format!("{key} {value} ");
            }
        }
        if self.proto == "icmp" {
            out += "icmp type echo-request ";
        }
        for (key, port) in [("sport", self.sport), ("dport", self.dport)] {
            if port > 0 {
                out += &format!("{} {key} {port} ", self.proto);
            }
        }
        let end = |state: &str| format!("{out}{state}accept comment \"{}\"", self.name);
        let mut all = Vec::new();
        if self.states.is_empty() {
            all.push(end(""));
        } else {
            all.push(end("ct state established,related "));
        }
        if self.states.contains(&"DNAT") {
            all.push(end("ct status dnat "));
        }
        all
    }
}

/// Guests behind this host.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Behind {
    /// Their bridges.
    pub guests: Vec<String>,
    /// Those of them where this host answers DHCP and DNS.
    pub served: Vec<String>,
    pub ways_out: Vec<String>,
    /// Protocol, address and port of guests elsewhere that this host forwards a
    /// public port to.
    pub forwarded: Vec<(&'static str, String, u16)>,
    /// Whether what stays on a bridge is filtered too (br_netfilter).
    pub filters_bridges: bool,
}

/// The bridges of all private networks.
pub(crate) fn private() -> String {
    format!("{}+", crate::private_net::PREFIX)
}

/// What is let through without a firewall as well, in front of a refusal.
pub(crate) fn forward(b: &Behind) -> Vec<Pass> {
    let mut out = Vec::new();
    for guest in &b.guests {
        if *guest == private() {
            // Where these may go, and nowhere else, says a table of their own.
            out.push(Pass { from: guest.clone(), ..Pass::new(format!("{guest}>")) });
            out.push(Pass { to: guest.clone(), states: COMES_IN, ..Pass::new(format!(">{guest}")) });
            continue;
        }
        let ways: Vec<&String> = b.ways_out.iter().filter(|w| *w != guest).collect();
        for way in &ways {
            out.push(Pass { from: guest.clone(), to: way.to_string(), ..Pass::new(format!("{guest}>{way}")) });
        }
        // Answers, and the public ports: only what this host forwards there.
        if !ways.is_empty() {
            out.push(Pass { to: guest.clone(), states: COMES_IN, ..Pass::new(format!(">{guest}")) });
            out.push(Pass { from: guest.clone(), states: ANSWERS, ..Pass::new(format!("{guest}>")) });
        }
    }
    for (proto, ip, port) in &b.forwarded {
        out.push(Pass { target: ip.clone(), proto, dport: *port, states: COMES_IN, ..Pass::new(format!(">{ip}:{port}/{proto}")) });
        out.push(Pass { source: ip.clone(), proto, sport: *port, states: ANSWERS, ..Pass::new(format!("{ip}:{port}/{proto}>")) });
    }
    if b.filters_bridges {
        out.extend(b.guests.iter().filter(|g| !g.ends_with('+')).map(|g| Pass { from: g.clone(), to: g.clone(), bridged: true, ..Pass::new(format!("{g}={g}")) }));
    }
    out
}

fn wanted(hook: &str, b: &Behind) -> Vec<Pass> {
    let mut out = Vec::new();
    for guest in &b.served {
        let from = |what: &str, proto, dport| Pass { from: guest.clone(), proto, dport, ..Pass::new(format!("{guest}>host:{what}")) };
        match hook {
            "INPUT" => {
                out.extend([from("dhcp", "udp", 67), from("dns/udp", "udp", 53), from("dns/tcp", "tcp", 53), from("ping", "icmp", 0)]);
                out.push(Pass { from: guest.clone(), states: ANSWERS, ..Pass::new(format!("{guest}>host")) });
            }
            "OUTPUT" => {
                out.push(Pass { to: guest.clone(), proto: "udp", sport: 67, ..Pass::new(format!("host:dhcp>{guest}")) });
                out.push(Pass { to: guest.clone(), states: ANSWERS, ..Pass::new(format!("host>{guest}")) });
            }
            _ => {}
        }
    }
    if hook == "FORWARD" { forward(b) } else { out }
}

// --- where a chain refuses ---------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Does {
    Refuse,
    Accept,
    Return,
    /// To another chain, and whether it comes back.
    Go(String, bool),
    /// Goes back to the chain before for some packets.
    MayReturn,
    /// Only for some packets, or something else.
    Other,
}

#[derive(Debug, Clone, PartialEq)]
struct Line {
    does: Does,
    /// Of one of our rules.
    name: Option<String>,
    /// How to take it away.
    handle: String,
}

#[derive(Debug, Default, PartialEq)]
struct Chain {
    lines: Vec<Line>,
    /// The policy of a chain that packets enter first.
    drops: bool,
}

type Chains = BTreeMap<String, Chain>;

/// A chain and the place of the line that refuses; behind the last one it is the policy.
type Place = (String, usize);

/// Follows packets that no rule of the administrator speaks of. There can be more
/// than one place where they are refused, when a chain sends some of them back:
/// ufw has one like that. Says whether some come out at the end of the chain.
fn follow(chains: &Chains, name: &str, depth: usize, out: &mut Vec<Place>) -> bool {
    let Some(chain) = chains.get(name).filter(|_| depth < 16) else { return true };
    let mut some = false;
    for (i, line) in chain.lines.iter().enumerate().filter(|(_, l)| l.name.is_none()) {
        match &line.does {
            Does::Refuse => {
                if !out.contains(&(name.into(), i)) {
                    out.push((name.into(), i));
                }
                return some;
            }
            Does::Accept => return some,
            Does::Return => return true,
            Does::MayReturn => some = true,
            // `docker` puts the rules there.
            Does::Go(to, _) if to == DOCKER => return some,
            Does::Go(to, back) => {
                let come_back = follow(chains, to, depth + 1, out);
                if !(come_back && *back) {
                    return come_back || some;
                }
            }
            Does::Other => {}
        }
    }
    true
}

/// Where packets that enter this chain first are refused, if nobody speaks of them.
fn refusals(chains: &Chains, hook: &str) -> Vec<Place> {
    let mut out = Vec::new();
    if follow(chains, hook, 0, &mut out) {
        out.extend(chains.get(hook).filter(|c| c.drops).map(|c| (hook.to_string(), c.lines.len())));
    }
    // ufw sends DHCP and others here, only to keep them out of its log.
    follow(chains, &format!("ufw-skip-to-policy-{}", hook.to_lowercase()), 0, &mut out);
    out
}

/// What is missing before the refusal, and which of our rules are not right:
/// not wanted any more, twice, in another chain, or behind the refusal.
/// `hooks` are the chains of this kind that packets enter first.
fn compare(chains: &Chains, wants: &[(String, Vec<String>)]) -> (Vec<(String, usize, String)>, Vec<(String, String)>) {
    let mut good: BTreeSet<(String, usize)> = BTreeSet::new();
    let mut missing = Vec::new();
    for (hook, names) in wants {
        for (chain, place) in refusals(chains, hook) {
            for name in names {
                let found = chains[&chain].lines.iter().take(place).position(|l| l.name.as_ref() == Some(name));
                match found {
                    Some(i) => { good.insert((chain.clone(), i)); }
                    None => missing.push((chain.clone(), place, name.clone())),
                }
            }
        }
    }
    let wrong = chains.iter().flat_map(|(c, chain)| chain.lines.iter().enumerate().map(move |(i, l)| (c, i, l)));
    let wrong = wrong.filter(|(c, i, l)| l.name.is_some() && !good.contains(&((*c).clone(), *i))).map(|(c, _, l)| (c.clone(), l.handle.clone())).collect();
    (missing, wrong)
}

// --- iptables ----------------------------------------------------------------

/// The words of a line of `iptables -S`, which puts comments in quotes.
pub(crate) fn words(line: &str) -> Vec<String> {
    let (mut out, mut word, mut quoted, mut any) = (Vec::new(), String::new(), false, false);
    let mut letters = line.chars();
    while let Some(c) = letters.next() {
        match c {
            '\\' if quoted => word.extend(letters.next()),
            '"' => (quoted, any) = (!quoted, true),
            c if c.is_whitespace() && !quoted => {
                if any || !word.is_empty() {
                    out.push(std::mem::take(&mut word));
                }
                any = false;
            }
            c => word.push(c),
        }
    }
    if any || !word.is_empty() {
        out.push(word);
    }
    out
}

fn from_iptables(rules: &str) -> Chains {
    let mut chains = Chains::new();
    for line in rules.lines() {
        let words = words(line);
        match words.iter().map(String::as_str).collect::<Vec<_>>()[..] {
            ["-P", chain, policy] => chains.entry(chain.into()).or_default().drops = policy == "DROP",
            ["-N", chain] => { chains.entry(chain.into()).or_default(); }
            ["-A", chain, ref rest @ ..] => {
                let comment = rest.windows(2).find(|w| w[0] == "--comment").map(|w| w[1]);
                // A comment restricts nothing, and one for a whole protocol is
                // still for everything that is not named.
                let mut test = Vec::new();
                let mut all = rest.iter();
                while let Some(w) = all.next() {
                    match *w {
                        "-m" if all.as_slice().first() == Some(&"comment") => { all.next(); }
                        "--comment" | "-p" => { all.next(); }
                        w => test.push(w),
                    }
                }
                let to = |i: usize| test.get(i).copied().unwrap_or("");
                let does = match (to(0), to(1)) {
                    ("-j", "REJECT" | "DROP") => Does::Refuse,
                    ("-j", "ACCEPT") if !rest.contains(&"-p") => Does::Accept,
                    ("-j", "RETURN") if !rest.contains(&"-p") => Does::Return,
                    _ if rest.windows(2).any(|w| w == ["-j", "RETURN"]) => Does::MayReturn,
                    ("-j", chain) if !rest.contains(&"-p") => Does::Go(chain.into(), true),
                    ("-g", chain) if !rest.contains(&"-p") => Does::Go(chain.into(), false),
                    _ => Does::Other,
                };
                let handle = line.strip_prefix("-A ").unwrap_or("").into();
                chains.entry(chain.into()).or_default().lines.push(Line { does, name: comment.filter(|c| c.starts_with(MARK)).map(String::from), handle });
            }
            _ => {}
        }
    }
    chains
}

pub(crate) fn iptables(program: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(program).args(["-w", "5"]).args(args).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The kinds of iptables that have rules here. Asking the old one would load it.
fn kinds() -> Vec<&'static str> {
    let there = |p: &str| ["/usr/sbin", "/sbin", "/usr/bin"].iter().any(|d| Path::new(d).join(p).exists());
    let old = std::fs::read_to_string("/proc/net/ip_tables_names").is_ok_and(|t| t.lines().any(|l| l == "filter"));
    let mut out = Vec::new();
    match there("iptables-nft") {
        true => out.push("iptables-nft"),
        false if there("iptables") => out.push("iptables"),
        _ => {}
    }
    if old && there("iptables-legacy") {
        out.push("iptables-legacy");
    }
    out
}

fn keep_iptables(program: &str, behind: &Behind) -> bool {
    let Some(mut rules) = iptables(program, &["-S"]) else { return false };
    let wants: Vec<(&str, Vec<Pass>)> = HOOKS.iter().map(|h| (*h, wanted(h, behind))).collect();
    let names: Vec<(String, Vec<String>)> = wants.iter().map(|(h, p)| (h.to_string(), p.iter().map(|p| p.name.clone()).collect())).collect();
    let (missing, wrong) = compare(&from_iptables(&rules), &names);
    for (_, handle) in wrong.iter().filter(|(c, _)| c != DOCKER) {
        let words = words(handle);
        let args: Vec<&str> = std::iter::once("-D").chain(words.iter().map(String::as_str)).collect();
        iptables(program, &args);
    }
    if missing.is_empty() {
        return true;
    }
    let mut let_in = BTreeSet::new();
    for (hook, passes) in &wants {
        for pass in passes {
            for (chain, ..) in missing.iter().filter(|m| m.2 == pass.name) {
                // The places have moved with every change.
                let Some((_, place)) = refusals(&from_iptables(&rules), hook).into_iter().find(|p| p.0 == *chain) else { continue };
                let (place, args) = ((place + 1).to_string(), pass.iptables());
                let args: Vec<&str> = ["-I", chain, &place].into_iter().chain(args.iter().map(String::as_str)).collect();
                if iptables(program, &args).is_some() {
                    let_in.insert(pass.name.trim_start_matches(MARK));
                }
                rules = iptables(program, &["-S"]).unwrap_or(rules);
            }
        }
    }
    if !let_in.is_empty() {
        println!("The firewall of this host refuses what it does not know. Before that, these may pass: {}", let_in.into_iter().collect::<Vec<_>>().join(", "));
    }
    true
}

// --- other tables of nftables --------------------------------------------------

fn nft(args: &[&str]) -> Result<String, String> {
    let out = Command::new("nft").args(args).output().map_err(|e| format!("nft: {e}"))?;
    if out.status.success() { Ok(String::from_utf8_lossy(&out.stdout).into_owned()) } else { Err(String::from_utf8_lossy(&out.stderr).lines().next().unwrap_or("").trim().to_string()) }
}

/// Tables with a chain that refuses, or could: family, name, and the chains that
/// packets enter first with what they are for.
fn filters(list: &Value) -> BTreeMap<(String, String), Vec<(String, String)>> {
    let mut out: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for c in list["nftables"].as_array().into_iter().flatten().map(|o| &o["chain"]) {
        let text = |k: &str| c[k].as_str().unwrap_or("").to_string();
        let hook = text("hook").to_uppercase();
        let ours = text("table").starts_with("timely_");
        if text("type") == "filter" && ["ip", "inet"].contains(&&*text("family")) && HOOKS.contains(&&*hook) && !ours {
            out.entry((text("family"), text("table"))).or_default().push((text("name"), hook));
        }
    }
    out
}

fn from_nft(table: &Value) -> Chains {
    let mut chains = Chains::new();
    for object in table["nftables"].as_array().into_iter().flatten() {
        if let Some(name) = object["chain"]["name"].as_str() {
            chains.entry(name.into()).or_default().drops = object["chain"]["policy"] == "drop";
        }
        let rule = &object["rule"];
        let Some(chain) = rule["chain"].as_str() else { continue };
        let parts: Vec<&Value> = rule["expr"].as_array().into_iter().flatten().filter(|e| e.get("counter").is_none() && e.get("log").is_none()).collect();
        let does = match parts[..] {
            [e] if e.get("reject").is_some() || e.get("drop").is_some() => Does::Refuse,
            [e] if e.get("accept").is_some() => Does::Accept,
            [e] if e.get("return").is_some() => Does::Return,
            [e] if e.get("jump").is_some() => Does::Go(e["jump"]["target"].as_str().unwrap_or("").into(), true),
            [e] if e.get("goto").is_some() => Does::Go(e["goto"]["target"].as_str().unwrap_or("").into(), false),
            [.., e] if e.get("return").is_some() => Does::MayReturn,
            _ => Does::Other,
        };
        let name = rule["comment"].as_str().filter(|c| c.starts_with(MARK)).map(String::from);
        chains.entry(chain.into()).or_default().lines.push(Line { does, name, handle: rule["handle"].to_string() });
    }
    chains
}

fn keep_table(family: &str, table: &str, hooks: &[(String, String)], behind: &Behind) -> Result<(), String> {
    let read = || -> Result<Chains, String> { Ok(from_nft(&serde_json::from_str(&nft(&["-j", "list", "table", family, table])?).map_err(|e| e.to_string())?)) };
    let chains = read()?;
    // Several rules of nft can be one of these, so they come and go together.
    let wants: Vec<(String, Vec<Pass>)> = hooks.iter().map(|(chain, hook)| (chain.clone(), wanted(hook, behind))).collect();
    let names: Vec<(String, Vec<String>)> = wants.iter().map(|(c, p)| (c.clone(), p.iter().map(|p| p.name.clone()).collect())).collect();
    let (missing, wrong) = compare(&chains, &names);
    let parts: BTreeMap<&String, usize> = wants.iter().flat_map(|w| &w.1).map(|p| (&p.name, p.nft().len())).collect();
    // All rules of this name before the refusal in this chain, and no others there.
    let placed = |chain: &String, name: &String| {
        let there = chains[chain].lines.iter().filter(|l| l.name.as_ref() == Some(name)).count();
        parts.get(name) == Some(&there) && !missing.iter().any(|m| m.0 == *chain && m.2 == *name)
    };
    // `compare` knows one rule of a name; the others are right if it is.
    let kept: BTreeSet<(&String, &String)> = chains.iter().flat_map(|(c, chain)| chain.lines.iter().map(move |l| (c, l)))
        .filter(|(c, l)| l.name.is_some() && !wrong.contains(&((*c).clone(), l.handle.clone())))
        .filter_map(|(c, l)| Some((c, l.name.as_ref()?))).filter(|(c, n)| placed(c, n)).collect();
    let mut change = String::new();
    for (chain, line) in chains.iter().flat_map(|(c, chain)| chain.lines.iter().map(move |l| (c, l))) {
        if line.name.as_ref().is_some_and(|n| !kept.contains(&(chain, n))) {
            change += &format!("delete rule {family} {table} {chain} handle {}\n", line.handle);
        }
    }
    let mut let_in = BTreeSet::new();
    for (entry, passes) in &wants {
        for (chain, place) in refusals(&chains, entry) {
            for pass in passes.iter().filter(|p| !kept.contains(&(&chain, &p.name))) {
                for rule in pass.nft() {
                    change += &match chains[&chain].lines.get(place) {
                        Some(before) => format!("insert rule {family} {table} {chain} handle {} {rule}\n", before.handle),
                        None => format!("add rule {family} {table} {chain} {rule}\n"),
                    };
                }
                let_in.insert(pass.name.trim_start_matches(MARK));
            }
        }
    }
    if change.is_empty() {
        return Ok(());
    }
    // All of it or nothing.
    crate::network::load_nft(&change)?;
    if !let_in.is_empty() {
        println!("The table {family} {table} of this host refuses what it does not know. Before that, these may pass: {}", let_in.into_iter().collect::<Vec<_>>().join(", "));
    }
    Ok(())
}

fn keep_nft(behind: &Behind, seen_by_iptables: bool) {
    static SAID: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
    let list = nft(&["-j", "list", "chains"]).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or(json!({}));
    for ((family, table), hooks) in filters(&list) {
        // Those of iptables were looked at with iptables.
        if seen_by_iptables && family == "ip" && table == "filter" {
            continue;
        }
        if let Err(e) = keep_table(&family, &table, &hooks, behind) {
            let said = format!("The table {family} {table} of this host could not be looked at or changed: {e}. If guests behind this host have no network, let through there what comes from their bridges");
            if SAID.lock().unwrap_or_else(|e| e.into_inner()).insert(said.clone()) {
                eprintln!("{said}");
            }
        }
    }
}

/// Called every few seconds: somebody may load their firewall again, or have none
/// any more. Without guests behind this host, what was here for them goes.
pub(crate) fn keep(behind: &Behind) {
    static ONE: Mutex<()> = Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let mut seen = false;
    for program in kinds() {
        seen |= keep_iptables(program, behind) && program != "iptables-legacy";
    }
    keep_nft(behind, seen);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn behind() -> Behind {
        Behind { guests: vec!["tpriv+".into()], served: vec!["tpriv+".into()], ways_out: vec!["ens3".into()], ..Default::default() }
    }
    fn names(hook: &str) -> (String, Vec<String>) {
        (hook.into(), wanted(hook, &behind()).into_iter().map(|p| p.name).collect())
    }
    /// The rules as they are after `keep` in this text of `iptables -S`.
    fn after(rules: &str) -> String {
        let mut lines: Vec<String> = rules.lines().map(String::from).collect();
        let wants: Vec<_> = HOOKS.iter().map(|h| names(h)).collect();
        let (missing, wrong) = compare(&from_iptables(rules), &wants);
        for (_, handle) in wrong {
            let at = lines.iter().position(|l| *l == format!("-A {handle}")).unwrap();
            lines.remove(at);
        }
        for hook in HOOKS {
            for (pass, m) in wanted(hook, &behind()).iter().flat_map(|p| missing.iter().filter(|m| m.2 == p.name).map(|m| (p.clone(), m))) {
                let Some((chain, place)) = refusals(&from_iptables(&lines.join("\n")), hook).into_iter().find(|p| p.0 == m.0) else { continue };
                let of: Vec<usize> = (0..lines.len()).filter(|i| lines[*i].starts_with(&format!("-A {chain} "))).collect();
                let at = of.get(place).copied().unwrap_or_else(|| of.last().map_or(lines.len(), |l| l + 1));
                lines.insert(at, format!("-A {chain} {}", pass.iptables().iter().map(|w| if w.contains('>') { format!("\"{w}\"") } else { w.clone() }).collect::<Vec<_>>().join(" ")));
            }
        }
        lines.join("\n")
    }

    const ORACLE: &str = "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n-N InstanceServices\n-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT\n-A INPUT -p icmp -j ACCEPT\n-A INPUT -i lo -j ACCEPT\n-A INPUT -p tcp -m state --state NEW -m tcp --dport 22 -j ACCEPT\n-A INPUT -j REJECT --reject-with icmp-host-prohibited\n-A FORWARD -j REJECT --reject-with icmp-host-prohibited\n-A OUTPUT -d 169.254.0.0/16 -j InstanceServices\n-A InstanceServices -d 169.254.169.254/32 -p tcp -m tcp --dport 80 -m comment --comment \"See the Oracle-Provided Images section in the Oracle Cloud Infrastructure documentation for security impact of modifying or removing this rule\" -j ACCEPT";

    #[test]
    fn in_front_of_the_refusal_and_only_once() {
        let now = after(ORACLE);
        let of = |chain: &str| now.lines().filter(|l| l.starts_with(&format!("-A {chain} "))).map(String::from).collect::<Vec<_>>();
        let (input, forward) = (of("INPUT"), of("FORWARD"));
        assert_eq!((input.len(), forward.len(), of("OUTPUT").len()), (10, 3, 1));
        assert!(input[4..9].iter().all(|l| l.contains("-i tpriv+")) && input[9].contains("REJECT") && forward[2].contains("REJECT"), "{now}");
        assert_eq!(forward[0], "-A FORWARD -i tpriv+ -m comment --comment \"timely-net:tpriv+>\" -j ACCEPT");
        assert!(forward[1].contains("-o tpriv+ -m conntrack --ctstate RELATED,ESTABLISHED,DNAT"), "nothing new comes in but what this host forwards");
        // Nothing of the host is open but these.
        assert!(input[4..9].iter().all(|l| ["--dport 67", "--dport 53", "echo-request", "RELATED,ESTABLISHED"].iter().any(|w| l.contains(w))));
        assert_eq!(after(&now), now, "again, and nothing changes");
        // Somebody loads the old rules again.
        assert_eq!(after(ORACLE), now);
        // Behind the refusal, or twice, it is put right.
        let mut moved: Vec<&str> = now.lines().filter(|l| !l.contains("timely-net:>tpriv+")).collect();
        let line = now.lines().find(|l| l.contains("timely-net:>tpriv+")).unwrap();
        moved.extend([line, line]);
        let sorted = |t: &str| { let mut l: Vec<String> = t.lines().map(String::from).collect(); l.sort(); l };
        assert_eq!(sorted(&after(&moved.join("\n"))), sorted(&now));
    }

    #[test]
    fn other_hosts_stay_as_they_are() {
        for rules in [
            "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT",
            // Refuses some things only.
            "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n-A INPUT -i eth0 -j DROP\n-A FORWARD -s 10.0.0.0/8 -j REJECT\n-A INPUT -p tcp -m tcp --dport 25 -j DROP",
            // Everything passes before the refusal.
            "-P INPUT DROP\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n-A INPUT -j ACCEPT\n-A INPUT -j DROP",
            "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n-N a\n-A INPUT -j a\n-A a -j RETURN\n-A a -j DROP",
        ] {
            assert_eq!(after(rules), rules);
        }
        // Docker has a chain for this.
        let docker = "-P INPUT ACCEPT\n-P FORWARD DROP\n-P OUTPUT ACCEPT\n-N DOCKER-USER\n-A FORWARD -j DOCKER-USER";
        assert_eq!(after(docker), docker);
        // The firewall is gone: so are these.
        let open = after(ORACLE).lines().filter(|l| !l.contains("REJECT")).collect::<Vec<_>>().join("\n");
        assert!(!after(&open).contains(MARK));
    }

    #[test]
    fn a_policy_and_chains_of_chains() {
        // As ufw has it: the policy refuses.
        let ufw = "-P INPUT DROP\n-P FORWARD DROP\n-P OUTPUT ACCEPT\n-N ufw-before\n-N ufw-reject\n-A INPUT -j ufw-before\n-A INPUT -j ufw-reject\n-A FORWARD -j ufw-before\n-A ufw-before -s 10.201.1.9/32 -j DROP\n-A ufw-before -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT";
        let now = after(ufw);
        assert!(now.lines().filter(|l| l.contains(MARK)).all(|l| l.starts_with("-A INPUT ") || l.starts_with("-A FORWARD ")));
        let last = |chain: &str| now.lines().filter(|l| l.starts_with(&format!("-A {chain} "))).last().unwrap().contains(MARK);
        assert!(last("INPUT") && last("FORWARD"), "{now}");
        // Refused in a chain of its own: there, so that what stands before it counts.
        let own = "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n-N mine\n-A FORWARD -j mine\n-A mine -d 192.0.2.7/32 -j DROP\n-A mine -p udp -j REJECT\n-A mine -j DROP";
        let now = after(own);
        let mine: Vec<&str> = now.lines().filter(|l| l.starts_with("-A mine")).collect();
        assert!(mine[0].contains("192.0.2.7") && mine[1].contains(MARK) && mine[3].contains("-p udp -j REJECT") && mine.len() == 5, "{now}");
        assert_eq!(after(&now), now);
        // Chains that lead to each other end somewhere.
        assert!(refusals(&from_iptables("-P INPUT ACCEPT\n-N a\n-N b\n-A INPUT -j a\n-A a -j b\n-A b -j a"), "INPUT").is_empty());
        // Some packets come back from a chain that refuses the others.
        let twice = "-P INPUT DROP\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n-N local\n-A INPUT -j local\n-A local -m addrtype --dst-type BROADCAST -j RETURN\n-A local -m limit --limit 3/min -j LOG\n-A local -j DROP";
        assert_eq!(refusals(&from_iptables(twice), "INPUT"), [("local".to_string(), 2), ("INPUT".to_string(), 1)]);
        let now = after(twice);
        assert_eq!((now.matches(">host:dhcp").count(), after(&now)), (2, now.clone()), "{now}");
        let skips = format!("{twice}\n-N ufw-skip-to-policy-input\n-A ufw-skip-to-policy-input -j DROP\n-A INPUT -p udp -m udp --dport 67 -j ufw-skip-to-policy-input");
        assert_eq!(after(&skips).matches(">host:dhcp").count(), 3);
    }

    #[test]
    fn ports_that_go_elsewhere() {
        let b = Behind { forwarded: vec![("tcp", "192.168.1.20".into(), 80)], ..Default::default() };
        let all = forward(&b);
        assert_eq!(all[0].iptables().join(" "), "-d 192.168.1.20 -p tcp --dport 80 -m conntrack --ctstate RELATED,ESTABLISHED,DNAT -m comment --comment timely-net:>192.168.1.20:80/tcp -j ACCEPT");
        assert_eq!(all[1].nft(), ["ip saddr 192.168.1.20 tcp sport 80 ct state established,related accept comment \"timely-net:192.168.1.20:80/tcp>\""]);
        assert!(wanted("INPUT", &b).is_empty());
        let filtered = Behind { filters_bridges: true, guests: vec!["vmbr1".into(), "tpriv+".into()], ..behind() };
        assert_eq!(forward(&filtered).iter().filter(|p| p.bridged).count(), 1);
    }

    #[test]
    fn words_of_a_line() {
        assert_eq!(words(r#"-A a -m comment --comment "one \"two\" three" -j b"#), ["-A", "a", "-m", "comment", "--comment", "one \"two\" three", "-j", "b"]);
        assert_eq!(words("--comment \"\" x"), ["--comment", "", "x"]);
    }

    #[test]
    fn tables_of_the_administrator() {
        let rule = |chain: &str, handle: u32, expr: Value| json!({ "rule": { "family": "inet", "table": "filter", "chain": chain, "handle": handle, "expr": expr } });
        let table = json!({ "nftables": [
            { "chain": { "family": "inet", "table": "filter", "name": "input", "handle": 1, "type": "filter", "hook": "input", "prio": 0, "policy": "drop" } },
            { "chain": { "family": "inet", "table": "filter", "name": "forward", "handle": 2, "type": "filter", "hook": "forward", "prio": 0, "policy": "accept" } },
            { "chain": { "family": "inet", "table": "timely_private", "name": "mine", "type": "filter", "hook": "input", "policy": "accept" } },
            { "chain": { "family": "ip", "table": "nat", "name": "pre", "type": "nat", "hook": "prerouting", "policy": "accept" } },
            rule("input", 5, json!([{ "match": { "op": "==", "left": { "meta": { "key": "iifname" } }, "right": "lo" } }, { "accept": null }])),
            rule("forward", 7, json!([{ "counter": { "packets": 1, "bytes": 2 } }, { "reject": { "type": "icmpx", "expr": "admin-prohibited" } }])),
        ] });
        assert_eq!(filters(&table).into_iter().collect::<Vec<_>>(), [(("inet".to_string(), "filter".to_string()), vec![("input".to_string(), "INPUT".to_string()), ("forward".to_string(), "FORWARD".to_string())])]);
        let chains = from_nft(&table);
        assert_eq!((refusals(&chains, "input"), refusals(&chains, "forward")), (vec![("input".to_string(), 1)], vec![("forward".to_string(), 0)]));
        assert_eq!(chains["forward"].lines[0].handle, "7");
    }
}
