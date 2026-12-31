//! High availability: asks the other nodes, resets the watchdog, starts guests
//! and takes over those of a node that is gone. The rules about who may start
//! what are in `lease.rs`.
//!
//! The service `timely-ha` does this. The daemon answers the other nodes; it is
//! what `/cluster/beat` and `/cluster/agree` are for.

use crate::cluster::{self, list_ha_resources, load_cluster, local_node_name, peer_http_get, ClusterNode, ClusterState, HaResource, PeerCreds};
use crate::forget::GuestRef;
use crate::lease::{self, Ask, Beat, Claim, Claims, Heard, Round};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const CLAIMS: &str = "/var/lib/timely/ha-owners.json";
/// Which nodes had an armed watchdog when they were heard for the last time.
const ARMED: &str = "/var/lib/timely/ha-armed.json";
/// There while the watchdog of this host is armed.
const ARMED_HERE: &str = "/run/timely/ha-armed";
/// Made by `timely-guests` when it starts the guests of the host, and removed
/// when the host goes down. In between HA may start guests.
pub const GUESTS_STARTED: &str = "/run/timely/guests.started";
/// Asking for a new owner ends after this, whatever was answered.
const CLAIM_TIME: Duration = Duration::from_secs(12);
/// An agreement that nobody used is void after this. Longer than a claim takes.
const UNUSED: Duration = Duration::from_secs(120);

fn clock() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_secs() + 1000
}

pub fn key(entry: &HaResource) -> String {
    format!("{}:{}", entry.resource_type, entry.vmid)
}

fn load_claims() -> Claims {
    fs::read_to_string(CLAIMS).ok().and_then(|raw| serde_json::from_str(&raw).ok()).unwrap_or_default()
}

/// The owners as this node knows them. Entries from before 1.5.0 name it
/// themselves.
fn claims() -> Claims {
    let mut list = load_claims();
    for entry in list_ha_resources().into_iter().filter(|e| !e.owner_node.is_empty()) {
        list.entry(key(&entry)).or_insert(Claim { owner: entry.owner_node, epoch: 1, promised: None });
    }
    list
}

pub fn owner_of(entry: &HaResource) -> String {
    load_claims().remove(&key(entry)).filter(|c| !c.owner.is_empty()).map_or_else(|| entry.owner_node.clone(), |c| c.owner)
}

/// A new entry has an owner from now on, before any node asks for it.
pub fn note_owners() -> Result<(), String> {
    let _lock = crate::state::lock();
    crate::state::save_json(CLAIMS, &claims())
}

/// Save what is new, also in the list that the panel shows.
fn learn(theirs: &Claims) -> Result<bool, String> {
    let _lock = crate::state::lock();
    let mut mine = claims();
    if !lease::learn(&mut mine, theirs) {
        return Ok(false);
    }
    crate::state::save_json(CLAIMS, &mine)?;
    cluster::show_ha_owners(&mine);
    Ok(true)
}

fn is_cluster(state: &ClusterState) -> bool {
    state.nodes.len() > 1
}

/// Nodes in maintenance: when such a node is not heard of, it is down.
fn declared_down() -> BTreeSet<String> {
    cluster::get_ha_maintenance().maintenance_nodes.into_iter().collect()
}

// --- What the daemon answers ----------------------------------------------------

fn heard() -> std::sync::MutexGuard<'static, Heard> {
    static HEARD: OnceLock<Mutex<Heard>> = OnceLock::new();
    let known = || fs::read_to_string(ARMED).ok().and_then(|raw| serde_json::from_str(&raw).ok()).unwrap_or_default();
    HEARD.get_or_init(|| Mutex::new(Heard::new(clock(), known()))).lock().unwrap_or_else(|e| e.into_inner())
}

/// From the start of the daemon on, the silence of the others counts.
pub fn begin_to_listen() {
    drop(heard());
}

fn own_beat() -> Beat {
    let (primary, term) = load_cluster().map(|c| (c.primary(), c.term)).unwrap_or_default();
    Beat { node: local_node_name(), armed: Path::new(ARMED_HERE).exists(), claims: claims(), primary, term }
}

/// Another node says that it is there.
pub fn answer_beat(beat: &Beat) -> Result<Beat, String> {
    let state = load_cluster().filter(|c| c.nodes.iter().any(|n| n.name == beat.node)).ok_or_else(|| format!("'{}' is not a node of this cluster", beat.node))?;
    if beat.node == local_node_name() {
        return Err("Two nodes have the same name".into());
    }
    {
        let mut heard = heard();
        if heard.hear(clock(), &beat.node, beat.armed) {
            crate::state::save_json(ARMED, heard.armed())?;
        }
    }
    learn(&beat.claims)?;
    cluster::follow_primary(&state, &beat.primary, beat.term);
    Ok(own_beat())
}

/// Another node, or this one, wants a new owner for a guest. The answer has what
/// is known here, so that the next try has a better number.
pub fn answer_ask(ask: &Ask) -> Result<Result<Claims, (String, Claims)>, String> {
    let down = declared_down();
    let gone: BTreeSet<String> = {
        let (heard, now) = (heard(), clock());
        load_cluster().map(|c| c.nodes).unwrap_or_default().into_iter().map(|n| n.name).filter(|n| heard.is_gone(now, n, &down)).collect()
    };
    let _lock = crate::state::lock();
    let mut list = claims();
    let Some(claim) = list.get_mut(&ask.guest) else {
        return Ok(Err((format!("{} is not known here yet", ask.guest), Claims::new())));
    };
    let before = claim.clone();
    let answer = lease::agree(claim, ask, |n| gone.contains(n));
    let own = Claims::from([(ask.guest.clone(), claim.clone())]);
    if before != *claim {
        crate::state::save_json(CLAIMS, &list)?;
    }
    Ok(answer.map(|()| own.clone()).map_err(|why| (why, own)))
}

/// What is known here of the other nodes.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NodeState {
    /// Seconds since it was heard of.
    pub silent_for: u64,
    /// Its watchdog restarts it when it is cut off.
    pub armed: bool,
    pub gone: bool,
}

pub fn node_states() -> BTreeMap<String, NodeState> {
    let (me, down) = (local_node_name(), declared_down());
    let (heard, now) = (heard(), clock());
    let nodes = load_cluster().map(|c| c.nodes).unwrap_or_default();
    nodes
        .into_iter()
        .map(|n| {
            let state = if n.name == me {
                NodeState { silent_for: 0, armed: Path::new(ARMED_HERE).exists(), gone: false }
            } else {
                NodeState { silent_for: heard.age(now, &n.name), armed: heard.armed().get(&n.name) == Some(&true), gone: heard.is_gone(now, &n.name, &down) }
            };
            (n.name, state)
        })
        .collect()
}

// --- Asking the others -----------------------------------------------------------

/// What came of a request to a node.
enum Said {
    Answer(serde_json::Value),
    /// It runs a version before 1.5.0, which does not know the question.
    Older,
    Nothing,
}

async fn say(node: &ClusterNode, path: &str, token: &str, body: &serde_json::Value) -> Said {
    match cluster::peer_http_post(node, path, token, body, 4).await {
        Some((200, text)) => serde_json::from_str::<serde_json::Value>(&text).ok().and_then(|v| v.get("data").cloned()).map_or(Said::Older, Said::Answer),
        Some((404 | 405, _)) => Said::Older,
        _ => Said::Nothing,
    }
}

/// The daemon of this host, as a node.
fn myself() -> ClusterNode {
    ClusterNode { name: local_node_name(), endpoint: "http://127.0.0.1:85".into(), role: String::new(), status: String::new(), added_at: 0, tls_pin: String::new() }
}

/// Tell all other nodes that this one is there, and learn what they know.
pub async fn beat() -> Round {
    let Some(state) = load_cluster().filter(is_cluster) else { return Round { began: clock(), answers: Vec::new() } };
    let mut round = Round { began: clock(), answers: Vec::new() };
    let body = serde_json::to_value(own_beat()).unwrap_or_default();
    let mut asked = tokio::task::JoinSet::new();
    let me = local_node_name();
    for node in state.nodes.iter().filter(|n| n.name != me).cloned() {
        let (body, token) = (body.clone(), state.join_token.clone());
        asked.spawn(async move { (node.name.clone(), say(&node, "/api/v1/cluster/beat", &token, &body).await) });
    }
    while let Some(done) = asked.join_next().await {
        match done {
            Ok((_, Said::Answer(value))) => round.answers.extend(serde_json::from_value::<Beat>(value).ok()),
            Ok((node, Said::Older)) => round.answers.push(Beat { node, ..Default::default() }),
            _ => {}
        }
    }
    for answer in &round.answers {
        if let Err(e) = learn(&answer.claims) {
            eprintln!("{e}");
        }
        cluster::follow_primary(&state, &answer.primary, answer.term);
    }
    round
}

/// Whether more than half of all nodes answer now.
pub async fn has_majority() -> bool {
    let all = load_cluster().map_or(1, |c| c.nodes.len());
    let round = beat().await;
    round.is_heard(clock(), all)
}

/// Make another node, or this one, the owner of a guest. It is certain then
/// that no other node starts it.
pub async fn claim(guest: &str, to: &str) -> Result<(), String> {
    static ONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _one = ONE.lock().await;
    let from = local_node_name();
    let Some(state) = load_cluster().filter(is_cluster) else {
        let epoch = lease::next_epoch(guest, &[&claims()]);
        return learn(&Claims::from([(guest.to_string(), Claim { owner: to.into(), epoch, promised: None })])).map(|_| ());
    };
    let nodes: Vec<ClusterNode> = state.nodes.iter().filter(|n| n.name != from).cloned().chain([myself()]).collect();
    let mut better = claims();
    let mut why = String::new();
    // Another number is needed when somebody knows a higher one.
    for _ in 0..3 {
        let began = Instant::now();
        let ask = Ask { guest: guest.into(), from: from.clone(), to: to.into(), epoch: lease::next_epoch(guest, &[&better]), withdraw: false };
        let (yes, reasons, known) = ask_all(&nodes, &state.join_token, &ask).await;
        if lease::is_majority(yes, state.nodes.len()) && began.elapsed() < CLAIM_TIME {
            learn(&Claims::from([(guest.to_string(), Claim { owner: to.into(), epoch: ask.epoch, promised: None })]))?;
            beat().await;
            return Ok(());
        }
        withdraw(&nodes, &state.join_token, &ask).await;
        why = if reasons.is_empty() { "not enough nodes answered".into() } else { reasons.into_iter().collect::<Vec<_>>().join("; ") };
        let next = lease::next_epoch(guest, &[&better, &known]);
        lease::learn(&mut better, &known);
        if next <= ask.epoch + 1 {
            break;
        }
        better.entry(guest.into()).or_default().promised = Some(lease::Promise { to: String::new(), epoch: next - 1 });
    }
    Err(format!("The other nodes did not agree that {guest} belongs to {to}: {why}"))
}

/// How many have agreed, why others have not, and what they know.
async fn ask_all(nodes: &[ClusterNode], token: &str, ask: &Ask) -> (usize, BTreeSet<String>, Claims) {
    let body = serde_json::to_value(ask).unwrap_or_default();
    let mut asked = tokio::task::JoinSet::new();
    for node in nodes.iter().cloned() {
        let (body, token) = (body.clone(), token.to_string());
        asked.spawn(async move { say(&node, "/api/v1/cluster/agree", &token, &body).await });
    }
    let (mut yes, mut reasons, mut known) = (0, BTreeSet::new(), Claims::new());
    while let Some(done) = asked.join_next().await {
        let Ok(Said::Answer(answer)) = done else { continue };
        let theirs: Claims = serde_json::from_value(answer["known"].clone()).unwrap_or_default();
        for (guest, claim) in theirs {
            let old = known.entry(guest).or_insert_with(Claim::default);
            let of = |c: &Claim| c.epoch.max(c.promised.as_ref().map_or(0, |p| p.epoch));
            if of(&claim) > of(old) {
                *old = claim;
            }
        }
        if answer["agreed"] == true {
            yes += 1;
        } else {
            reasons.extend(answer["why"].as_str().map(String::from));
        }
    }
    (yes, reasons, known)
}

async fn withdraw(nodes: &[ClusterNode], token: &str, ask: &Ask) {
    ask_all(nodes, token, &Ask { withdraw: true, ..ask.clone() }).await;
}

/// For a guest that moves to another node. Does nothing for one that HA does
/// not know.
pub async fn hand_over(guest: &GuestRef, id: u32, to: &str) -> Result<(), String> {
    let name = match guest {
        GuestRef::Vm(_) => format!("vm:{id}"),
        GuestRef::Ct(..) => format!("ct:{id}"),
    };
    if !claims().contains_key(&name) {
        return Ok(());
    }
    claim(&name, to).await
}

/// Only the owner starts a guest with high availability, whoever asks for it.
pub fn may_run_here(guest: &GuestRef) -> Result<(), String> {
    if !load_cluster().is_some_and(|c| is_cluster(&c)) {
        return Ok(());
    }
    let me = local_node_name();
    let entry = list_ha_resources().into_iter().find(|r| r.enabled && cluster::is_ha_entry_of(r, guest));
    match entry.map(|e| (key(&e), owner_of(&e))) {
        Some((name, owner)) if !owner.is_empty() && owner != me => Err(format!("{name} belongs to node {owner}, which starts it (high availability). Move it here first")),
        _ => Ok(()),
    }
}

// --- The watchdog -------------------------------------------------------------------

const DEVICE: &str = "/dev/watchdog";
const STATE: &str = "/sys/class/watchdog/watchdog0/state";

#[derive(Default)]
struct Watchdog {
    file: Option<fs::File>,
    /// It could not be stopped when it was switched off.
    endless: bool,
}

impl Watchdog {
    /// Every few seconds. `heard` says that enough nodes heard this one just now.
    fn tend(&mut self, wanted: bool, heard: bool) {
        use std::io::Write;
        if !wanted {
            self.stop();
        } else if self.file.is_none() && heard {
            self.start();
        }
        if heard || self.endless {
            if let Some(file) = &mut self.file {
                let _ = file.write_all(b"1");
            }
        }
    }

    /// From here on the host restarts when the watchdog is not reset in time.
    fn start(&mut self) {
        let Some(file) = fs::OpenOptions::new().write(true).open(DEVICE).ok() else { return };
        let seconds = set_timeout(&file, lease::WATCHDOG as i32);
        if seconds.is_some_and(|s| s > 0 && s <= lease::WATCHDOG as i32) {
            self.endless = false;
            if fs::write(ARMED_HERE, "").is_ok() {
                println!("HA: the watchdog of this host is armed");
            }
        } else {
            eprintln!("HA: the watchdog of this host waits too long ({seconds:?} s), so the other nodes do not take over its guests");
        }
        self.file = Some(file);
    }

    /// Up to 1.4.0 the watchdog was used on every host where it was switched
    /// on, and went on when that service was replaced. Nobody would reset it
    /// now. One that somebody else has cannot be opened, and is left alone.
    fn take_from_before(&mut self) {
        let runs = fs::read_to_string(STATE).map_or(true, |s| s.trim() == "active");
        if !runs || Path::new(ARMED_HERE).exists() || !cluster::get_watchdog_cfg().softdog_enabled {
            return;
        }
        self.file = fs::OpenOptions::new().write(true).open(DEVICE).ok();
        self.stop();
    }

    fn stop(&mut self) {
        use std::io::Write;
        // An earlier process may have left it running.
        let left = self.file.is_none() && Path::new(ARMED_HERE).exists();
        if self.endless || (self.file.is_none() && !left) {
            return;
        }
        let mut file = self.file.take().or_else(|| fs::OpenOptions::new().write(true).open(DEVICE).ok());
        if let Some(f) = &mut file {
            let _ = f.write_all(b"V");
        }
        drop(file);
        let _ = fs::remove_file(ARMED_HERE);
        if fs::read_to_string(STATE).is_ok_and(|s| s.trim() == "active") {
            // Some cannot be stopped. It is reset for as long as the host runs.
            self.file = fs::OpenOptions::new().write(true).open(DEVICE).ok();
            self.endless = self.file.is_some();
        }
        println!("HA: the watchdog of this host is off");
    }
}

/// Returns the seconds that count now.
fn set_timeout(file: &fs::File, seconds: i32) -> Option<i32> {
    use std::os::fd::AsRawFd;
    // WDIOC_SETTIMEOUT and WDIOC_GETTIMEOUT of linux/watchdog.h
    const SET: u32 = 0xC004_5706;
    const GET: u32 = 0x8004_5707;
    let mut value: libc::c_int = seconds;
    unsafe { libc::ioctl(file.as_raw_fd(), SET as _, &mut value) };
    let mut now: libc::c_int = 0;
    (unsafe { libc::ioctl(file.as_raw_fd(), GET as _, &mut now) } == 0).then_some(now)
}

/// The latest round, for the loop that starts guests.
static ROUND: Mutex<Option<Round>> = Mutex::new(None);

fn latest_round() -> Round {
    ROUND.lock().unwrap_or_else(|e| e.into_inner()).clone().unwrap_or_default()
}

fn ticker(seconds: u64) -> tokio::time::Interval {
    let mut interval = tokio::time::interval(Duration::from_secs(seconds));
    // After a slow round the next ones do not come all at once.
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval
}

/// Heartbeats and the watchdog, in a task of their own: nothing that takes long
/// may delay them.
async fn keep_in_touch() {
    let mut watchdog = Watchdog::default();
    watchdog.take_from_before();
    let mut interval = ticker(lease::BEAT);
    let mut unused: HashMap<(String, u64), Instant> = HashMap::new();
    #[cfg(unix)]
    let mut ended = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    loop {
        tokio::select! {
            _ = interval.tick() => {}
            _ = async { match &mut ended { Some(s) => { s.recv().await; } None => std::future::pending().await } } => {
                // The host goes down and its guests have stopped, or this
                // service is updated and the next one resets it.
                if !Path::new(GUESTS_STARTED).exists() && !runs_guests() {
                    watchdog.stop();
                }
                std::process::exit(0);
            }
        }
        let state = load_cluster();
        let all = state.as_ref().map_or(1, |c| c.nodes.len());
        let round = beat().await;
        let votes = tokio::task::spawn_blocking(crate::enterprise::quorum_status).await.ok();
        let quorate = votes.is_none_or(|q| !q.corosync_installed || q.quorate);
        let heard = quorate && round.is_heard(clock(), all);
        watchdog.tend(all > 1 && cluster::get_watchdog_cfg().softdog_enabled, heard);
        if let Some(state) = state.filter(is_cluster) {
            void_unused(&state, &round, &mut unused).await;
        }
        *ROUND.lock().unwrap_or_else(|e| e.into_inner()) = Some(if heard { round } else { Round::default() });
    }
}

fn runs_guests() -> bool {
    crate::kvm::list_vms().unwrap_or_default().iter().any(|v| v.status != "stopped") || crate::lxc::list_containers().unwrap_or_default().iter().any(|c| c.state != "stopped")
}

/// A node that agreed to give a guest to this one waits for it. When nothing
/// came of that, it has to be told.
async fn void_unused(state: &ClusterState, round: &Round, since: &mut HashMap<(String, u64), Instant>) {
    let me = local_node_name();
    let mine = claims();
    let lists = round.answers.iter().map(|b| &b.claims).chain([&mine]);
    let open: BTreeSet<(String, u64)> = lists.flatten().filter_map(|(guest, c)| c.promised.as_ref().filter(|p| p.to == me).map(|p| (guest.clone(), p.epoch))).collect();
    since.retain(|k, _| open.contains(k));
    for (guest, epoch) in open {
        if since.entry((guest.clone(), epoch)).or_insert_with(Instant::now).elapsed() > UNUSED {
            let nodes: Vec<ClusterNode> = state.nodes.iter().filter(|n| n.name != me).cloned().chain([myself()]).collect();
            withdraw(&nodes, &state.join_token, &Ask { guest, from: me.clone(), to: me.clone(), epoch, withdraw: true }).await;
        }
    }
}

// --- The guests ----------------------------------------------------------------------

/// What HA does with the guests of this host and of those that are gone.
struct Turn {
    me: String,
    state: Option<ClusterState>,
    /// Of the others.
    nodes: BTreeMap<String, NodeState>,
    maintenance: Vec<String>,
}

impl Turn {
    fn all(&self) -> usize {
        self.state.as_ref().map_or(1, |c| c.nodes.len())
    }

    fn is_alone(&self) -> bool {
        self.all() <= 1
    }

    fn others(&self) -> impl Iterator<Item = &ClusterNode> {
        self.state.iter().flat_map(|c| &c.nodes).filter(|n| n.name != self.me)
    }

    fn is_gone(&self, node: &str) -> bool {
        self.nodes.get(node).is_some_and(|n| n.gone)
    }

    /// Heard of a short time ago.
    fn is_there(&self, node: &str) -> bool {
        self.nodes.get(node).is_some_and(|n| n.silent_for < lease::BEAT * 4)
    }

    /// Ask every node that is not gone for a guest. `None` when one of them
    /// does not answer: it may run there.
    async fn look_for(&self, ha: &HaResource) -> Option<Vec<(String, bool)>> {
        let token = self.state.as_ref().map(|c| c.join_token.clone()).unwrap_or_default();
        let list = if ha.resource_type == "ct" { "/api/v1/containers" } else { "/api/v1/vms" };
        let mut found = Vec::new();
        for node in self.others().filter(|n| !self.is_gone(&n.name)) {
            let answer = peer_http_get(node, list, &token, PeerCreds::default()).await?;
            let guests = answer.get("data")?.as_array()?.clone();
            found.extend(guests.iter().filter(|g| cluster::is_guest_of(ha, g)).map(|g| (node.name.clone(), cluster::runs_guest_of(ha, g))));
        }
        Some(found)
    }
}

/// Every 15 seconds. Heartbeats go on beside it.
pub async fn run() {
    tokio::spawn(keep_in_touch());
    let mut interval = ticker(15);
    let mut tries: HashMap<String, u32> = HashMap::new();
    let mut told: BTreeSet<String> = BTreeSet::new();
    loop {
        interval.tick().await;
        let _ = tokio::task::spawn_blocking(crate::storage_pools::ensure_remote_pools_mounted).await;
        let _ = tokio::task::spawn_blocking(cluster::load_softdog).await;
        let list = list_ha_resources();
        if list.is_empty() {
            continue;
        }
        let state = load_cluster();
        let nodes = match &state {
            Some(c) if is_cluster(c) => peer_http_get(&myself(), "/api/v1/cluster/heard", &c.join_token, PeerCreds::default()).await,
            _ => None,
        };
        let nodes = nodes.and_then(|v| serde_json::from_value(v.get("data")?.clone()).ok()).unwrap_or_default();
        let turn = Turn { me: local_node_name(), state, nodes, maintenance: cluster::get_ha_maintenance().maintenance_nodes };
        if turn.is_alone() || latest_round().is_heard(clock(), turn.all()) {
            cluster::promote_first_node(&turn.nodes);
            guests_of(&turn, &list, &mut tries, &mut told).await;
        }
    }
}

async fn guests_of(turn: &Turn, list: &[HaResource], tries: &mut HashMap<String, u32>, told: &mut BTreeSet<String>) {
    let vms = crate::kvm::list_vms().unwrap_or_default();
    let cts = crate::lxc::list_containers().unwrap_or_default();
    // Name and state here, for a container and a VM alike.
    let here = |ha: &HaResource| {
        if ha.resource_type == "ct" {
            cts.iter().find(|c| if ha.ct_name.is_empty() { c.ctid == ha.vmid } else { c.name == ha.ct_name }).map(|c| (c.name.clone(), c.state.clone()))
        } else {
            vms.iter().find(|v| v.config.id == ha.vmid).map(|v| (v.config.name.clone(), v.status.clone()))
        }
    };
    let running: Vec<String> = list.iter().filter(|h| here(h).is_some_and(|(_, s)| s == "running")).map(key).collect();
    for ha in list {
        let (name, owner) = (key(ha), owner_of(ha));
        let is_mine = owner.is_empty() || owner == turn.me;
        let guest = here(ha);
        let runs = guest.as_ref().is_some_and(|(_, s)| s == "running");
        if !is_mine {
            if runs && turn.is_gone(&owner) {
                // It arrived here, and the node it came from has not said so.
                tell(told, &name, claim(&name, &turn.me).await);
            } else if !runs && guest.is_some() {
                if let Some(state) = &turn.state {
                    cluster::drop_taken_over_guest(ha, &owner, &state.nodes, &state.join_token).await;
                }
            } else if runs && ha.resource_type == "ct" && !told.contains(&format!("{name} twice")) {
                // Nothing here starts it like that, but somebody can.
                let there = turn.look_for(ha).await.unwrap_or_default();
                if there.iter().any(|(node, runs)| *runs && *node == owner) {
                    told.insert(format!("{name} twice"));
                    let text = format!("{name} runs here and on {owner}, to which it belongs. Two of them damage its disk: stop the one on {}", turn.me);
                    eprintln!("HA: {text}");
                    let _ = crate::system::dispatch_alert("ha-runs-twice", "error", &format!("ha-twice:{name}"), "A container runs on two nodes", &text).await;
                }
            }
        }
        if !ha.enabled || turn.maintenance.contains(&turn.me) || !Path::new(GUESTS_STARTED).exists() {
            continue;
        }
        if ha.desired_state == "stopped" && is_mine && runs {
            stop(ha, guest.as_ref().map_or("", |g| &g.0));
        }
        if ha.desired_state != "started" {
            continue;
        }
        if runs {
            tries.remove(&name);
            told.remove(&name);
            continue;
        }
        if is_mine {
            start_own(turn, ha, guest, tries, told).await;
        } else if turn.is_gone(&owner) {
            take_over(turn, ha, &owner, guest, &running, tries, told).await;
        } else if turn.nodes.get(&owner).is_some_and(|n| n.silent_for >= lease::FENCE_AFTER) && told.insert(format!("{name} waits")) {
            eprintln!("HA: {name} stays down: node {owner} does not answer, and its watchdog was not armed. It may still run there. Set {owner} to maintenance when you are sure that it is off");
        }
    }
}

/// The same reason is written once.
fn tell(told: &mut BTreeSet<String>, name: &str, result: Result<(), String>) -> bool {
    match result {
        Ok(()) => {
            told.remove(name);
            true
        }
        Err(e) => {
            if told.insert(name.to_string()) {
                eprintln!("HA: {e}");
            }
            false
        }
    }
}

fn stop(ha: &HaResource, name: &str) {
    if !cluster::ha_still_wants(ha, "stopped") {
        return;
    }
    let _ = if ha.resource_type == "ct" { crate::lxc::container_action(name, "stop") } else { crate::kvm::stop_vm(ha.vmid, false) };
}

/// A guest of this node that does not run.
async fn start_own(turn: &Turn, ha: &HaResource, guest: Option<(String, String)>, tries: &mut HashMap<String, u32>, told: &mut BTreeSet<String>) {
    let name = key(ha);
    if guest.as_ref().is_some_and(|(_, state)| !state.eq_ignore_ascii_case("stopped")) {
        return;
    }
    if !turn.is_alone() {
        let round = latest_round();
        if !round.may_start(clock(), turn.all(), &turn.me, &name, &claims()) {
            return;
        }
        let Some(others) = turn.look_for(ha).await else {
            tell(told, &name, Err(format!("the start of {name} waits, because a node did not answer")));
            return;
        };
        // It is somewhere else, such as after a move that this node was not told of.
        let elsewhere = others.iter().find(|(_, runs)| *runs).or_else(|| others.first().filter(|_| guest.is_none()));
        if let Some((node, _)) = elsewhere {
            tell(told, &name, claim(&name, node).await);
            return;
        }
    }
    let Some((guest_name, _)) = guest else { return };
    let wanted = if ha.resource_type == "ct" { guest_name.as_str() } else { "" };
    let Some(_lock) = cluster::lock_for_ha_start(ha, wanted) else { return };
    let count = tries.entry(name).or_insert(0);
    if *count >= ha.max_restart.max(1) {
        return;
    }
    *count += 1;
    if start(ha, &guest_name, told).await {
        announce(&format!("Started {} {} ({guest_name}) on {}", ha.resource_type.to_uppercase(), ha.vmid, turn.me)).await;
    }
}

async fn start(ha: &HaResource, name: &str, told: &mut BTreeSet<String>) -> bool {
    let done = if ha.resource_type == "ct" { crate::lxc::container_action(name, "start") } else { crate::kvm::start_vm(ha.vmid) };
    tell(told, &key(ha), done.map_err(|e| format!("{} did not start: {e}", key(ha))))
}

async fn announce(text: &str) {
    println!("HA: {text}");
    if crate::system::get_notification_config().notify_on_ha {
        let _ = crate::system::dispatch_notification("HA Auto-Recovery", text).await;
    }
}

/// The owner is gone. Its settings are here since the last sync, and its disks
/// have to be on a storage that this node has as well.
async fn take_over(turn: &Turn, ha: &HaResource, owner: &str, guest: Option<(String, String)>, running: &[String], tries: &mut HashMap<String, u32>, told: &mut BTreeSet<String>) {
    let name = key(ha);
    let count = tries.get(&format!("{name} from {owner}")).copied().unwrap_or(0);
    if count >= ha.max_relocate.max(1) || !is_best_place(turn, ha, running).await {
        return;
    }
    if let Err(e) = cluster::check_shadow(ha, guest.is_some()) {
        tell(told, &name, Err(format!("{name} cannot be taken over from {owner}: {e}")));
        return;
    }
    let Some(others) = turn.look_for(ha).await else {
        tell(told, &name, Err(format!("taking over {name} waits, because a node did not answer")));
        return;
    };
    if others.iter().any(|(_, runs)| *runs) {
        return;
    }
    if !tell(told, &name, claim(&name, &turn.me).await) {
        return;
    }
    tries.insert(format!("{name} from {owner}"), count + 1);
    let Some(_lock) = cluster::lock_for_ha_start(ha, &ha.ct_name) else { return };
    let ready = if guest.is_some() { Ok(()) } else { cluster::use_shadow(ha) };
    if tell(told, &name, ready) {
        let guest_name = guest.map(|(n, _)| n).unwrap_or_else(|| ha.ct_name.clone());
        if start(ha, &guest_name, told).await {
            announce(&format!("Failover started {} {} on {} (from {owner}, which is down)", ha.resource_type.to_uppercase(), ha.vmid, turn.me)).await;
        }
    }
}

/// Groups first, then rules about guests that stay together or apart, then load.
/// Should two nodes both think so, only one of them gets the guest.
async fn is_best_place(turn: &Turn, ha: &HaResource, running: &[String]) -> bool {
    let groups = cluster::list_ha_groups();
    let group = groups.iter().find(|g| g.name == ha.group);
    let allowed = |node: &str| group.is_none_or(|g| !g.restricted || g.nodes.iter().any(|n| n == node)) && !turn.maintenance.iter().any(|m| m == node);
    let priority = |node: &str| group.and_then(|g| g.priorities.get(node).copied()).unwrap_or(0);
    let others: Vec<&ClusterNode> = turn.others().filter(|n| turn.is_there(&n.name) && allowed(&n.name)).collect();
    if !allowed(&turn.me) || others.iter().any(|n| priority(&n.name) > priority(&turn.me)) {
        return false;
    }
    let name = key(ha);
    let rule = |kind: &str| cluster::list_ha_affinity().iter().any(|r| r.kind == kind && r.resources.contains(&name) && r.resources.iter().any(|o| *o != name && running.contains(o)));
    if rule("negative") {
        return false;
    }
    if rule("positive") {
        return true;
    }
    let own = crate::telemetry::collect_telemetry();
    let own = own.cpu_usage_pct as f64 + own.mem_used_bytes as f64 * 100.0 / (own.mem_total_bytes as f64).max(1.0);
    let token = turn.state.as_ref().map(|c| c.join_token.clone()).unwrap_or_default();
    for node in others.into_iter().filter(|n| priority(&n.name) == priority(&turn.me)) {
        let Some(answer) = peer_http_get(node, "/api/v1/node/telemetry", &token, PeerCreds::default()).await else { continue };
        let value = |key: &str| answer.get("telemetry").and_then(|t| t.get(key)?.as_f64());
        let load = value("cpu_usage_pct").unwrap_or(50.0) + value("mem_used_bytes").unwrap_or(0.0) * 100.0 / value("mem_total_bytes").unwrap_or(1.0).max(1.0);
        if load + 1.0 < own || ((load - own).abs() <= 1.0 && node.name < turn.me) {
            return false;
        }
    }
    true
}
