//! Which node a guest with high availability belongs to.
//!
//! A guest must never run on two nodes. Every node has a list with the owner of
//! each guest, and only the owner starts it. Another node becomes the owner when
//! more than half of all nodes agree, and a node agrees only
//!
//! - when the owner gives the guest away itself, or
//! - when it has not heard of the owner for [`FENCE_AFTER`] and the watchdog of
//!   the owner is armed.
//!
//! A node resets its watchdog only as long as more than half of all nodes hear
//! it. Two such halves have a node in common. So when a majority has not heard
//! of a node for that long, its watchdog has restarted it before, whatever is
//! wrong with the network.
//!
//! The rules are in this file without any network or clock, and the tests try
//! them with thousands of failures. `ha.rs` asks the other nodes.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Seconds. A node that was not heard of for this long is gone.
pub const FENCE_AFTER: u64 = 60;
/// How old the answers of the others may be when the watchdog is reset.
pub const LEASE: u64 = 10;
/// The watchdog restarts the host this long after it was reset for the last time.
pub const WATCHDOG: u64 = 30;
/// Between two rounds of asking the others.
pub const BEAT: u64 = 5;

// Even with a slow watchdog the old owner is down before anybody takes over.
const _: () = assert!(LEASE + WATCHDOG + 15 <= FENCE_AFTER);

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Claim {
    pub owner: String,
    /// Higher with every new owner.
    pub epoch: u64,
    /// Another node wants the guest, and this one has agreed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub promised: Option<Promise>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Promise {
    pub to: String,
    pub epoch: u64,
}

/// By guest, as `vm:100` or `ct:101`.
pub type Claims = BTreeMap<String, Claim>;

/// What a node says every few seconds, and what it gets as an answer.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Beat {
    pub node: String,
    /// Whether its watchdog restarts it when it is cut off.
    #[serde(default)]
    pub armed: bool,
    #[serde(default)]
    pub claims: Claims,
    /// Which node sends the common settings, and how often that has changed.
    #[serde(default)]
    pub primary: String,
    #[serde(default)]
    pub term: u64,
}

/// A node asks another one to agree to a new owner.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Ask {
    pub guest: String,
    /// The node that asks.
    pub from: String,
    pub to: String,
    pub epoch: u64,
    /// It did not get enough, so what was agreed is void.
    #[serde(default)]
    pub withdraw: bool,
}

/// What a node knows of the others. `now` is in seconds and never goes back.
#[derive(Debug, Clone, Default)]
pub struct Heard {
    since: u64,
    last: BTreeMap<String, u64>,
    armed: BTreeMap<String, bool>,
}

impl Heard {
    /// Of a node that has just begun to listen: all others count as heard now.
    pub fn new(now: u64, armed: BTreeMap<String, bool>) -> Self {
        Self { since: now, last: BTreeMap::new(), armed }
    }

    /// Returns whether something is new that has to be kept.
    pub fn hear(&mut self, now: u64, node: &str, armed: bool) -> bool {
        self.last.insert(node.to_string(), now);
        self.armed.insert(node.to_string(), armed) != Some(armed)
    }

    pub fn armed(&self) -> &BTreeMap<String, bool> {
        &self.armed
    }

    pub fn age(&self, now: u64, node: &str) -> u64 {
        now.saturating_sub(self.last.get(node).copied().unwrap_or(self.since).max(self.since))
    }

    /// Whether it is certain that nothing runs on this node. `down` are nodes
    /// that an administrator has declared to be down, by their maintenance.
    pub fn is_gone(&self, now: u64, node: &str, down: &BTreeSet<String>) -> bool {
        self.age(now, node) >= FENCE_AFTER && (down.contains(node) || self.armed.get(node) == Some(&true))
    }
}

/// More than half of all.
pub fn is_majority(count: usize, all: usize) -> bool {
    count * 2 > all
}

/// The answer of a node to another one that wants a new owner for a guest.
/// `claim` is changed when it agrees, and has to be saved before it says so.
pub fn agree(claim: &mut Claim, ask: &Ask, is_gone: impl Fn(&str) -> bool) -> Result<(), String> {
    let mine = |p: &Promise| p.to == ask.to && p.epoch == ask.epoch;
    if ask.withdraw {
        claim.promised.take_if(|p| mine(p));
        return Ok(());
    }
    if ask.epoch <= claim.epoch {
        return Err(format!("{} belongs to {} since then", ask.guest, claim.owner));
    }
    if let Some(other) = claim.promised.as_ref().filter(|p| !mine(p)) {
        if ask.epoch <= other.epoch || (other.to != ask.to && !is_gone(&other.to)) {
            return Err(format!("{} is just going to {}", ask.guest, other.to));
        }
    }
    let given = claim.owner.is_empty() || claim.owner == ask.from || claim.owner == ask.to;
    if !given && !is_gone(&claim.owner) {
        return Err(format!("{} belongs to {}, which is not known to be down", ask.guest, claim.owner));
    }
    claim.promised = Some(Promise { to: ask.to.clone(), epoch: ask.epoch });
    Ok(())
}

/// Take over what others know better. Returns whether something is new.
pub fn learn(mine: &mut Claims, theirs: &Claims) -> bool {
    let mut new = false;
    for (guest, claim) in theirs {
        let known = mine.entry(guest.clone()).or_default();
        // The same number for two owners only comes from settings of before 1.5.0.
        if claim.epoch > known.epoch || (claim.epoch == known.epoch && claim.owner > known.owner) {
            known.owner = claim.owner.clone();
            known.epoch = claim.epoch;
            known.promised.take_if(|p| p.epoch <= claim.epoch);
            new = true;
        }
    }
    new
}

/// The number for the next owner, above all that anybody has seen.
pub fn next_epoch(guest: &str, lists: &[&Claims]) -> u64 {
    let of = |c: &Claim| c.epoch.max(c.promised.as_ref().map_or(0, |p| p.epoch));
    lists.iter().filter_map(|l| l.get(guest)).map(of).max().unwrap_or(0) + 1
}

/// What the nodes said in the last round, seen by the one that asked.
#[derive(Debug, Clone, Default)]
pub struct Round {
    /// When it began. An answer is at least as new as this.
    pub began: u64,
    pub answers: Vec<Beat>,
}

impl Round {
    /// Enough nodes heard this one. It counts itself.
    pub fn is_heard(&self, now: u64, all: usize) -> bool {
        is_majority(self.answers.len() + 1, all) && now.saturating_sub(self.began) <= LEASE
    }

    /// Whether the owner may start the guest. Nobody may have agreed to give it
    /// to another node.
    pub fn may_start(&self, now: u64, all: usize, me: &str, guest: &str, mine: &Claims) -> bool {
        let owner = |c: Option<&Claim>| c.is_some_and(|c| c.owner == me && c.promised.as_ref().is_none_or(|p| p.to == me));
        let others = self.answers.iter().filter_map(|b| b.claims.get(guest));
        let epoch = mine.get(guest).map_or(0, |c| c.epoch);
        self.is_heard(now, all) && owner(mine.get(guest)) && others.into_iter().all(|c| (c.epoch < epoch || (c.epoch == epoch && c.owner == me)) && c.promised.as_ref().is_none_or(|p| p.to == me))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claim(owner: &str, epoch: u64) -> Claim {
        Claim { owner: owner.into(), epoch, promised: None }
    }

    fn ask(from: &str, to: &str, epoch: u64) -> Ask {
        Ask { guest: "vm:1".into(), from: from.into(), to: to.into(), epoch, withdraw: false }
    }

    #[test]
    fn a_node_is_gone_only_with_a_watchdog_and_after_a_while() {
        let none = BTreeSet::new();
        let mut heard = Heard::new(100, BTreeMap::new());
        // Nothing is known after a start.
        assert!(!heard.is_gone(100 + FENCE_AFTER, "a", &none));
        assert!(heard.hear(110, "a", true) && !heard.hear(120, "a", true));
        assert!(!heard.is_gone(119 + FENCE_AFTER, "a", &none));
        assert!(heard.is_gone(120 + FENCE_AFTER, "a", &none));
        heard.hear(130, "a", false);
        assert!(!heard.is_gone(999, "a", &none));
        assert!(heard.is_gone(999, "a", &BTreeSet::from(["a".to_string()])));
        assert!(!heard.is_gone(131, "a", &BTreeSet::from(["a".to_string()])));
        // What was known before a restart counts, but only from now on.
        let again = Heard::new(1000, BTreeMap::from([("a".to_string(), true)]));
        assert!(!again.is_gone(1000 + FENCE_AFTER - 1, "a", &none) && again.is_gone(1000 + FENCE_AFTER, "a", &none));
    }

    #[test]
    fn only_the_owner_or_its_end_gives_a_guest_away() {
        let alive = |_: &str| false;
        let mut c = claim("a", 3);
        assert!(agree(&mut c, &ask("b", "b", 4), alive).is_err());
        assert!(agree(&mut c, &ask("a", "b", 3), alive).is_err(), "too old");
        agree(&mut c, &ask("a", "b", 4), alive).unwrap();
        agree(&mut c, &ask("a", "b", 4), alive).unwrap();
        // One at a time, until it says that nothing came of it.
        assert!(agree(&mut c, &ask("a", "c", 5), alive).is_err());
        assert!(agree(&mut c, &ask("a", "a", 5), alive).is_err());
        agree(&mut c, &Ask { withdraw: true, ..ask("a", "b", 4) }, alive).unwrap();
        assert_eq!(c, claim("a", 3));
        // Both the owner and the one that was agreed on are down.
        agree(&mut c, &ask("b", "b", 4), |n| n == "a").unwrap();
        assert!(agree(&mut c, &ask("c", "c", 5), |n| n == "a").is_err());
        agree(&mut c, &ask("c", "c", 5), |_| true).unwrap();
        assert_eq!(c.promised, Some(Promise { to: "c".into(), epoch: 5 }));
    }

    #[test]
    fn a_returning_node_learns_the_new_owner_first() {
        let mut mine = Claims::from([("vm:1".into(), claim("a", 1))]);
        let theirs = Claims::from([("vm:1".into(), claim("b", 2)), ("ct:7".into(), claim("c", 1))]);
        let round = Round { began: 5, answers: vec![Beat { node: "b".into(), claims: theirs.clone(), ..Default::default() }] };
        assert!(!round.may_start(6, 3, "a", "vm:1", &mine), "somebody knows more");
        assert!(learn(&mut mine, &theirs) && !learn(&mut mine, &theirs));
        assert_eq!((mine["vm:1"].owner.as_str(), mine["ct:7"].owner.as_str()), ("b", "c"));
        assert!(!learn(&mut mine, &Claims::from([("vm:1".into(), claim("a", 1))])));
        // Without an answer nothing is started, nor when one has agreed to another owner.
        let mine = Claims::from([("vm:1".into(), claim("a", 2))]);
        let with = |c: Claim| Round { began: 5, answers: vec![Beat { claims: Claims::from([("vm:1".into(), c)]), ..Default::default() }] };
        assert!(with(claim("a", 2)).may_start(6, 3, "a", "vm:1", &mine));
        assert!(!with(claim("a", 2)).may_start(6 + LEASE, 3, "a", "vm:1", &mine), "too old");
        assert!(!with(claim("a", 2)).may_start(6, 5, "a", "vm:1", &mine), "not enough");
        assert!(!with(Claim { promised: Some(Promise { to: "b".into(), epoch: 3 }), ..claim("a", 2) }).may_start(6, 3, "a", "vm:1", &mine));
        assert!(!Round::default().may_start(0, 3, "a", "vm:1", &mine));
        assert_eq!(next_epoch("vm:1", &[&mine, &with(Claim { promised: Some(Promise { to: "b".into(), epoch: 8 }), ..claim("a", 2) }).answers[0].claims]), 9);
    }

    // --- Many failures ----------------------------------------------------------

    /// Always the same numbers, so that a failure can be repeated.
    struct Dice(u64);
    impl Dice {
        fn roll(&mut self, sides: u64) -> u64 {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (self.0 >> 33) % sides
        }
        fn one_in(&mut self, n: u64) -> bool {
            self.roll(n) == 0
        }
    }

    struct Host {
        name: String,
        /// On its disk.
        claims: Claims,
        known_armed: BTreeMap<String, bool>,
        /// Gone with a restart.
        up: bool,
        back_at: u64,
        heard: Heard,
        round: Round,
        wants: Option<(Ask, u64, BTreeSet<String>)>,
        withdraw: Vec<Ask>,
        runs: bool,
        reset_at: Option<u64>,
        next_beat: u64,
    }

    /// Hosts in one cluster with one guest, second by second. Links break in one
    /// or both directions, hosts lose power, messages take time or get lost.
    struct World {
        now: u64,
        hosts: Vec<Host>,
        cut: BTreeSet<(usize, usize)>,
        dice: Dice,
        takeovers: u32,
    }

    impl World {
        fn new(seed: u64, count: usize) -> Self {
            let names: Vec<String> = (0..count).map(|i| format!("n{i}")).collect();
            let first = Claims::from([("vm:1".to_string(), claim("n0", 1))]);
            let hosts = names.iter().map(|n| Host { name: n.clone(), claims: first.clone(), known_armed: BTreeMap::new(), up: true, back_at: 0, heard: Heard::new(0, BTreeMap::new()), round: Round::default(), wants: None, withdraw: Vec::new(), runs: n == "n0", reset_at: None, next_beat: 0 });
            Self { now: 0, hosts: hosts.collect(), cut: BTreeSet::new(), dice: Dice(seed), takeovers: 0 }
        }

        fn passes(&mut self, a: usize, b: usize) -> bool {
            self.hosts[a].up && self.hosts[b].up && !self.cut.contains(&(a, b)) && !self.dice.one_in(50)
        }

        fn down(&mut self, i: usize, seconds: u64) {
            let now = self.now;
            let h = &mut self.hosts[i];
            (h.up, h.runs, h.reset_at, h.wants, h.back_at) = (false, false, None, None, now + seconds);
        }

        fn second(&mut self) {
            self.now += 1;
            let (now, count) = (self.now, self.hosts.len());
            for i in 0..count {
                if !self.hosts[i].up {
                    if now >= self.hosts[i].back_at {
                        let h = &mut self.hosts[i];
                        (h.up, h.round, h.next_beat) = (true, Round::default(), now);
                        h.heard = Heard::new(now, h.known_armed.clone());
                    }
                    continue;
                }
                // The watchdog, which may be a little late.
                if self.hosts[i].reset_at.is_some_and(|t| now >= t + WATCHDOG + 2) {
                    let seconds = 5 + self.dice.roll(90);
                    self.down(i, seconds);
                    continue;
                }
                if now >= self.hosts[i].next_beat {
                    self.beat(i);
                }
                self.act(i);
            }
            let running = self.hosts.iter().filter(|h| h.runs).count();
            assert!(running <= 1, "runs {running} times at {now}");
        }

        fn beat(&mut self, i: usize) {
            let now = self.now;
            // Some rounds are slow: the answers are used late.
            let late = if self.dice.one_in(20) { self.dice.roll(15) } else { 0 };
            self.hosts[i].next_beat = now + BEAT + late;
            let me = Beat { node: self.hosts[i].name.clone(), armed: true, claims: self.hosts[i].claims.clone(), ..Default::default() };
            let mut round = Round { began: now.saturating_sub(late), answers: Vec::new() };
            for j in (0..self.hosts.len()).filter(|j| *j != i) {
                if !self.passes(i, j) {
                    continue;
                }
                let h = &mut self.hosts[j];
                h.heard.hear(now.saturating_sub(late), &me.node, true);
                h.known_armed.insert(me.node.clone(), true);
                learn(&mut h.claims, &me.claims);
                let answer = Beat { node: h.name.clone(), armed: true, claims: h.claims.clone(), ..Default::default() };
                if self.passes(j, i) {
                    round.answers.push(answer);
                }
            }
            let all = self.hosts.len();
            let h = &mut self.hosts[i];
            for answer in &round.answers {
                learn(&mut h.claims, &answer.claims);
            }
            if round.is_heard(now, all) {
                h.reset_at = Some(now);
            }
            h.round = round;
        }

        fn act(&mut self, i: usize) {
            let (now, all, none) = (self.now, self.hosts.len(), BTreeSet::new());
            let me = self.hosts[i].name.clone();
            // Voids of what came to nothing, until they arrive.
            for ask in std::mem::take(&mut self.hosts[i].withdraw) {
                let mut left = false;
                for j in 0..all {
                    if i == j || self.passes(i, j) {
                        let _ = agree(self.hosts[j].claims.entry("vm:1".into()).or_default(), &ask, |_| false);
                    } else {
                        left = true;
                    }
                }
                if left && self.hosts[i].claims["vm:1"].epoch < ask.epoch {
                    self.hosts[i].withdraw.push(ask);
                }
            }
            if let Some((ask, until, mut yes)) = self.hosts[i].wants.take() {
                for j in 0..all {
                    let ready = !yes.contains(&self.hosts[j].name) && self.dice.one_in(2);
                    if !ready || (i != j && !self.passes(i, j)) {
                        continue;
                    }
                    let heard = self.hosts[j].heard.clone();
                    let ok = agree(self.hosts[j].claims.entry("vm:1".into()).or_default(), &ask, |n| heard.is_gone(now, n, &none)).is_ok();
                    // The answer may get lost although it has agreed.
                    if ok && (i == j || self.passes(j, i)) {
                        yes.insert(self.hosts[j].name.clone());
                    }
                }
                if is_majority(yes.len(), all) {
                    let new = Claims::from([("vm:1".to_string(), Claim { owner: ask.to.clone(), epoch: ask.epoch, promised: None })]);
                    learn(&mut self.hosts[i].claims, &new);
                    self.hosts[i].runs = ask.to == me;
                    self.takeovers += 1;
                } else if now < until {
                    self.hosts[i].wants = Some((ask, until, yes));
                } else {
                    self.hosts[i].withdraw.push(Ask { withdraw: true, ..ask });
                }
                return;
            }
            let h = &self.hosts[i];
            let owner = h.claims["vm:1"].owner.clone();
            if owner == me {
                if h.runs && self.dice.one_in(400) {
                    self.hosts[i].runs = false; // it crashed, or somebody stops it to move it
                    if self.dice.one_in(2) {
                        let to = format!("n{}", self.dice.roll(all as u64));
                        let h = &self.hosts[i];
                        let epoch = next_epoch("vm:1", &[&h.claims]);
                        self.hosts[i].wants = Some((Ask { guest: "vm:1".into(), from: me, to, epoch, withdraw: false }, now + 5, BTreeSet::new()));
                    }
                } else if !h.runs && h.withdraw.is_empty() && h.round.may_start(now, all, &me, "vm:1", &h.claims) {
                    self.hosts[i].runs = true;
                }
            } else if h.withdraw.is_empty() && h.heard.is_gone(now, &owner, &none) && self.dice.one_in(4) {
                let mut lists: Vec<&Claims> = h.round.answers.iter().map(|b| &b.claims).collect();
                lists.push(&h.claims);
                let epoch = next_epoch("vm:1", &lists);
                self.hosts[i].wants = Some((Ask { guest: "vm:1".into(), from: me.clone(), to: me, epoch, withdraw: false }, now + 5, BTreeSet::new()));
            }
        }

        fn trouble(&mut self) {
            let all = self.hosts.len() as u64;
            match self.dice.roll(6) {
                0 => {
                    let (i, seconds) = (self.dice.roll(all) as usize, 1 + self.dice.roll(200));
                    self.down(i, seconds);
                }
                1 => {
                    self.cut.insert((self.dice.roll(all) as usize, self.dice.roll(all) as usize));
                }
                2 => {
                    // One node loses its network.
                    let i = self.dice.roll(all) as usize;
                    self.cut.extend((0..all as usize).flat_map(|j| [(i, j), (j, i)]));
                }
                _ => self.cut.clear(),
            }
        }
    }

    #[test]
    fn a_guest_never_runs_twice() {
        let (mut takeovers, mut ran, mut seconds) = (0, 0u64, 0u64);
        for seed in 0..240 {
            let mut world = World::new(seed, [3, 3, 4, 5][seed as usize % 4]);
            for t in 0..4000u64 {
                if world.dice.one_in(90) {
                    world.trouble();
                }
                // In the end everything is repaired.
                if t == 3600 {
                    world.cut.clear();
                }
                world.second();
                ran += u64::from(world.hosts.iter().any(|h| h.runs));
                seconds += 1;
                if t > 3600 && world.cut.len() > 2 {
                    world.cut.clear();
                }
            }
            takeovers += world.takeovers;
        }
        // It has to be good for something as well.
        assert!(takeovers > 400, "{takeovers} new owners");
        assert!(ran * 100 / seconds > 60, "ran {ran} of {seconds} seconds");
    }

    /// The same with the times of before: shows that the test finds it.
    #[test]
    fn the_test_finds_a_guest_that_runs_twice() {
        let twice = |ignore: bool| {
            (0..40).any(|seed| {
                std::panic::catch_unwind(|| {
                    let mut world = World::new(seed, 3);
                    for _ in 0..2000 {
                        if world.dice.one_in(90) {
                            world.trouble();
                        }
                        if ignore {
                            // Others wait only half as long.
                            let now = world.now;
                            for h in &mut world.hosts {
                                for t in h.heard.last.values_mut() {
                                    if now - *t == FENCE_AFTER / 3 {
                                        *t = t.saturating_sub(FENCE_AFTER);
                                    }
                                }
                                h.heard.since = 0;
                            }
                        }
                        world.second();
                    }
                })
                .is_err()
            })
        };
        let hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let (found, good) = (twice(true), twice(false));
        std::panic::set_hook(hook);
        assert!(found && !good);
    }
}
