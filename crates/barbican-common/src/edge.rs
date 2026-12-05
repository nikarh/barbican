//! The edge protocol: how an edge agent (on a router) follows what an agent blocks.
//!
//! An edge keeps one TLS connection to each agent it follows (the agent's certificate pinned by its fingerprint),
//! and speaks the binary frames of [`wire`] over it. It opens with a [`wire::Hello`]: its token, where its copy of
//! the agent's state is (`epoch` and `seq`), the version of the list it has, and what it is (version, backend,
//! enforcing or dry run). The agent checks the token and answers with a [`wire::Welcome`], then with what the edge
//! needs: everything since `seq` from its [`Journal`], or, when it can't (another epoch, which means the agent
//! restarted; or changes too old to still be in its journal), the whole state with `full` set. The combined list of
//! countries and blocklists follows when the edge's version isn't the agent's. From then on the agent pushes each
//! change as it happens, and the list when it changes; the edge sends status reports (what it applied, what its
//! firewall dropped, the other agents it follows) when connected, when something changed, and every minute. Both
//! sides ping after [`wire::HEARTBEAT`] without sending anything else, and give up on a connection that was silent
//! for [`wire::SILENCE`]; the edge then connects again, backing off while it fails.
//!
//! Times are unix seconds of the sender's clock. Changes say what the agent's clock was when they were sent, so an
//! edge with a wrong clock (a router without a battery-backed clock, before NTP) still counts the remaining time
//! right; status reports do the same the other way round.

pub mod wire;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::net::Net;
use crate::nft::Block;

/// The protocol's revision: bumped on every change to it, compatible or not.
///
/// What a change may do without breaking older peers: append fields to a frame (receivers ignore bytes past the
/// fields they know; a status report grows by its extensions), add frame types (ignored by receivers that don't
/// know them) and add flags (unknown bits are ignored). Whatever a peer must not ignore (a new kind of block, say)
/// is sent only to peers whose revision has it: [`Speaks::common`] says which that is.
pub const REVISION: u16 = 3;
/// The oldest revision of the other side this side works with. A change that removes something or changes what it
/// means raises it past the revisions it breaks; a change that only adds leaves it.
///
/// Revision 2 had no revisions, only a version both sides had to share, and the layout of hellos and welcomes
/// without `oldest`: an agent still speaks it to edges of that revision (an agent of revision 2 refuses edges of
/// any other).
pub const OLDEST: u16 = 2;
/// What each revision added: what a peer of an older revision goes without, for the warning that says so.
pub const ADDED: &[(u16, &str)] = &[(
    3,
    "telling working version differences from incompatible ones",
)];

/// The revisions one side speaks: its own, and the oldest of the other side's it works with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Speaks {
    pub revision: u16,
    pub oldest: u16,
}

/// How two sides' revisions fit together, as one of them sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fit {
    Same,
    /// They work together; the peer is older and should be updated.
    PeerOlder,
    /// They work together; this side is older and should be updated.
    PeerNewer,
    /// The peer is too old for this side: it must be updated.
    PeerTooOld,
    /// This side is too old for the peer: it must be updated.
    PeerTooNew,
}

impl Speaks {
    /// This build's.
    pub const THIS: Self = Self {
        revision: REVISION,
        oldest: OLDEST,
    };
    /// Revision 2's, which had neither.
    pub const LEGACY: Self = Self {
        revision: 2,
        oldest: 2,
    };

    #[must_use]
    pub fn fit(self, peer: Self) -> Fit {
        if peer.revision < self.oldest {
            Fit::PeerTooOld
        } else if self.revision < peer.oldest {
            Fit::PeerTooNew
        } else if peer.revision < self.revision {
            Fit::PeerOlder
        } else if peer.revision > self.revision {
            Fit::PeerNewer
        } else {
            Fit::Same
        }
    }

    /// The revision both speak: what may be sent to the peer.
    #[must_use]
    pub fn common(self, peer: Self) -> u16 {
        self.revision.min(peer.revision)
    }

    /// What to say to the peer about itself, in the layout its revision reads.
    #[must_use]
    pub fn towards(self, peer: Self) -> Self {
        if peer.revision <= Self::LEGACY.revision {
            Self::LEGACY
        } else {
            self
        }
    }

    /// Why the two don't work together, or what the older one goes without when they do; `None` when they speak
    /// the same revision. `me` and `peer` name the two sides: `"agent"`, `"edge"`.
    #[must_use]
    pub fn note(self, peer: Self, me: &str, theirs: &str) -> Option<String> {
        let (mine, other) = (self.revision, peer.revision);
        Some(match self.fit(peer) {
            Fit::Same => return None,
            Fit::PeerTooOld => format!(
                "the {theirs} speaks edge protocol revision {other}, this {me} works with {} and later: update the \
                 {theirs}",
                self.oldest
            ),
            Fit::PeerTooNew => format!(
                "the {theirs} works with edge protocol revision {} and later, this {me} speaks {mine}: update this \
                 {me}",
                peer.oldest
            ),
            Fit::PeerOlder => mismatch(other, mine, theirs, me, theirs),
            Fit::PeerNewer => mismatch(mine, other, me, theirs, me),
        })
    }
}

fn mismatch(older: u16, newer: u16, older_name: &str, newer_name: &str, update: &str) -> String {
    let missing: Vec<&str> = ADDED
        .iter()
        .filter(|(r, _)| *r > older && *r <= newer)
        .map(|(_, what)| *what)
        .collect();
    let mut note = format!(
        "the {older_name} speaks edge protocol revision {older}, the {newer_name} {newer}: they work together, but \
         update the {update}"
    );
    if !missing.is_empty() {
        note.push_str(" for: ");
        note.push_str(&missing.join("; "));
    }
    note
}

/// A block as sent to edges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeBlock {
    pub net: Net,
    /// Unix seconds of the agent's clock; `None` for never.
    pub until: Option<u64>,
}

/// The combined list's identity.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListRef {
    pub version: String,
    pub count: usize,
}

/// What an edge needs to catch up: written as [`wire::ChangesFrame`]s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Changes {
    /// Changes when the agent restarts; ask with it next time.
    pub epoch: String,
    /// The state's sequence number; ask for what comes after it next time.
    pub seq: u64,
    /// The agent's clock when it answered.
    pub now: u64,
    /// `block` and `allow` are the whole state: forget what came before from this agent.
    pub full: bool,
    pub block: Vec<EdgeBlock>,
    pub unblock: Vec<Net>,
    pub allow: Vec<Net>,
    pub unallow: Vec<Net>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Op {
    Block(EdgeBlock),
    Unblock(Net),
    Allow(Net),
    Unallow(Net),
}

/// The agent's side: the state edges should mirror, and the recent changes to it.
#[derive(Debug)]
pub struct Journal {
    epoch: String,
    seq: u64,
    blocks: BTreeMap<Net, Option<u64>>,
    allows: BTreeSet<Net>,
    list: ListRef,
    /// `(seq, op)`: the op that made the state `seq`.
    log: VecDeque<(u64, Op)>,
    capacity: usize,
}

impl Journal {
    /// `epoch` must differ from the agent's previous runs; `capacity` is how many changes are kept for edges that
    /// fell behind (older ones get the whole state).
    #[must_use]
    pub fn new(epoch: String, capacity: usize) -> Self {
        Self {
            epoch,
            seq: 0,
            blocks: BTreeMap::new(),
            allows: BTreeSet::new(),
            list: ListRef::default(),
            log: VecDeque::new(),
            capacity,
        }
    }

    #[must_use]
    pub fn seq(&self) -> u64 {
        self.seq
    }

    #[must_use]
    pub fn epoch(&self) -> &str {
        &self.epoch
    }

    fn push(&mut self, op: Op) {
        self.seq += 1;
        self.log.push_back((self.seq, op));
        while self.log.len() > self.capacity {
            self.log.pop_front();
        }
    }

    /// Replaces the state, recording the difference. Returns whether anything changed.
    pub fn set(&mut self, blocks: &[Block], allows: &[Net], list: ListRef) -> bool {
        let before = self.seq;
        let mut wanted: BTreeMap<Net, Option<u64>> = BTreeMap::new();
        for b in blocks {
            // Of several blocks of one address the longest counts, as in the firewall.
            let entry = wanted.entry(b.net).or_insert(b.until);
            *entry = match (*entry, b.until) {
                (None, _) | (_, None) => None,
                (Some(x), Some(y)) => Some(x.max(y)),
            };
        }
        let gone: Vec<Net> = self
            .blocks
            .keys()
            .filter(|n| !wanted.contains_key(n))
            .copied()
            .collect();
        for net in gone {
            self.blocks.remove(&net);
            self.push(Op::Unblock(net));
        }
        for (net, until) in wanted {
            if self.blocks.get(&net) != Some(&until) {
                self.blocks.insert(net, until);
                self.push(Op::Block(EdgeBlock { net, until }));
            }
        }
        let wanted: BTreeSet<Net> = allows.iter().copied().collect();
        let gone: Vec<Net> = self.allows.difference(&wanted).copied().collect();
        for net in gone {
            self.allows.remove(&net);
            self.push(Op::Unallow(net));
        }
        for net in wanted {
            if self.allows.insert(net) {
                self.push(Op::Allow(net));
            }
        }
        if self.list != list {
            self.list = list;
            // Not a change to mirror element by element, but connections waiting for news must see it.
            self.seq += 1;
        }
        self.seq != before
    }

    /// What an edge that has `epoch` at `since` needs.
    #[must_use]
    pub fn since(&self, epoch: &str, since: u64, now: u64) -> Changes {
        let mut changes = Changes {
            epoch: self.epoch.clone(),
            seq: self.seq,
            now,
            full: false,
            block: Vec::new(),
            unblock: Vec::new(),
            allow: Vec::new(),
            unallow: Vec::new(),
        };
        // The log must reach back to the change right after `since`.
        let covered = self
            .log
            .front()
            .map_or(since == self.seq, |(first, _)| *first <= since + 1);
        if epoch != self.epoch || since > self.seq || !covered {
            changes.full = true;
            changes.block = self
                .blocks
                .iter()
                .map(|(net, until)| EdgeBlock {
                    net: *net,
                    until: *until,
                })
                .collect();
            changes.allow = self.allows.iter().copied().collect();
            return changes;
        }
        // Only the last op of each address counts.
        let mut last: HashMap<Net, &Op> = HashMap::new();
        let mut last_allow: HashMap<Net, &Op> = HashMap::new();
        for (_, op) in self.log.iter().filter(|(seq, _)| *seq > since) {
            match op {
                Op::Block(b) => {
                    last.insert(b.net, op);
                }
                Op::Unblock(net) => {
                    last.insert(*net, op);
                }
                Op::Allow(net) | Op::Unallow(net) => {
                    last_allow.insert(*net, op);
                }
            }
        }
        for op in last.values().chain(last_allow.values()) {
            match op {
                Op::Block(b) => changes.block.push(*b),
                Op::Unblock(net) => changes.unblock.push(*net),
                Op::Allow(net) => changes.allow.push(*net),
                Op::Unallow(net) => changes.unallow.push(*net),
            }
        }
        changes.block.sort_by_key(|b| b.net);
        changes.unblock.sort();
        changes.allow.sort();
        changes.unallow.sort();
        changes
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ApplyError {
    #[error("changes of another epoch, or not following the last ones")]
    OutOfOrder,
    #[error("the frames of one change disagree on what they are")]
    Inconsistent,
}

/// The edge's side: its copy of one agent's state. Times are kept in the edge's own clock.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mirror {
    pub epoch: String,
    pub seq: u64,
    /// Unix seconds of the edge's clock; `None` for never.
    pub blocks: BTreeMap<Net, Option<u64>>,
    pub allows: BTreeSet<Net>,
}

impl Mirror {
    /// Applies the frames of one change (all of them: the last without `more`), received at `local_now` (the
    /// edge's clock). Returns whether anything changed.
    pub fn apply(
        &mut self,
        frames: &[wire::ChangesFrame<'_>],
        local_now: u64,
    ) -> Result<bool, ApplyError> {
        let Some(first) = frames.first() else {
            return Ok(false);
        };
        if frames
            .iter()
            .any(|f| f.seq != first.seq || f.epoch != first.epoch || f.full != first.full)
        {
            return Err(ApplyError::Inconsistent);
        }
        let local = |until: Option<u64>| {
            until.map(|u| u.saturating_sub(first.now).saturating_add(local_now))
        };
        let changed;
        if first.full {
            let before = (
                std::mem::take(&mut self.blocks),
                std::mem::take(&mut self.allows),
            );
            for f in frames {
                self.blocks
                    .extend(f.blocks.iter().map(|b| (b.net, local(b.until))));
                self.allows.extend(f.allows.iter());
            }
            changed = before.0 != self.blocks || before.1 != self.allows;
        } else {
            if first.epoch != self.epoch || first.seq < self.seq {
                return Err(ApplyError::OutOfOrder);
            }
            changed = frames.iter().any(|f| {
                !(f.blocks.is_empty()
                    && f.unblocks.is_empty()
                    && f.allows.is_empty()
                    && f.unallows.is_empty())
            });
            for f in frames {
                for net in f.unblocks.iter() {
                    self.blocks.remove(&net);
                }
                for b in f.blocks.iter() {
                    self.blocks.insert(b.net, local(b.until));
                }
                for net in f.unallows.iter() {
                    self.allows.remove(&net);
                }
                self.allows.extend(f.allows.iter());
            }
        }
        first.epoch.clone_into(&mut self.epoch);
        self.seq = first.seq;
        Ok(changed)
    }

    /// Drops blocks that ran out by `local_now`.
    pub fn expire(&mut self, local_now: u64) {
        self.blocks
            .retain(|_, until| until.is_none_or(|u| u > local_now));
    }
}

/// The union of several agents' states, as the firewall should have it.
#[must_use]
pub fn merge<'a>(mirrors: impl IntoIterator<Item = &'a Mirror>) -> (Vec<Block>, Vec<Net>) {
    let mut blocks = Vec::new();
    let mut allows = HashSet::new();
    for m in mirrors {
        blocks.extend(m.blocks.iter().map(|(net, until)| Block {
            net: *net,
            until: *until,
        }));
        allows.extend(m.allows.iter().copied());
    }
    let mut allows: Vec<Net> = allows.into_iter().collect();
    allows.sort();
    (blocks, allows)
}

/// A list as text, as the agent stores lists: a header with the version, then one prefix per line.
#[must_use]
pub fn render_list(version: &str, nets: &[Net]) -> String {
    let mut out = String::with_capacity(nets.len() * 18 + 32);
    out.push_str("# barbican list ");
    out.push_str(version);
    out.push('\n');
    for net in nets {
        out.push_str(&net.to_string());
        out.push('\n');
    }
    out
}

/// Parses [`render_list`]'s output: the version and the prefixes.
pub fn parse_list(body: &str) -> Result<(String, Vec<Net>), crate::net::ParseError> {
    let mut lines = body.lines();
    let version = lines
        .next()
        .and_then(|l| l.strip_prefix("# barbican list "))
        .ok_or_else(|| crate::net::ParseError("missing list header".to_owned()))?
        .to_owned();
    let nets = lines
        .filter(|l| !l.trim().is_empty())
        .map(str::parse)
        .collect::<Result<_, _>>()?;
    Ok((version, nets))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> Net {
        s.parse().unwrap()
    }

    fn block(s: &str, until: Option<u64>) -> Block {
        Block { net: net(s), until }
    }

    /// Sends changes over the wire and applies what arrives.
    fn apply(mirror: &mut Mirror, changes: &Changes, local_now: u64) -> Result<bool, ApplyError> {
        let mut buf = Vec::new();
        wire::encode_changes(&mut buf, changes);
        let mut frames = Vec::new();
        let mut rest = buf.as_slice();
        while let Some(n) = wire::complete(rest).unwrap() {
            let wire::Frame::Changes(c) = wire::decode(&rest[4..n]).unwrap() else {
                panic!("not changes");
            };
            frames.push(c);
            rest = &rest[n..];
        }
        mirror.apply(&frames, local_now)
    }

    #[test]
    fn mirror_follows_the_journal() {
        let mut journal = Journal::new("e1".to_owned(), 100);
        let mut mirror = Mirror::default();
        let list = ListRef {
            version: "v1".to_owned(),
            count: 3,
        };
        assert!(journal.set(
            &[
                block("192.0.2.1", Some(2_000)),
                block("198.51.100.0/24", None)
            ],
            &[net("10.0.0.0/8")],
            list.clone()
        ));
        let first = journal.since("", 0, 1_000);
        assert!(first.full);
        // The edge's clock is 50 seconds ahead.
        assert!(apply(&mut mirror, &first, 1_050).unwrap());
        assert_eq!(mirror.blocks[&net("192.0.2.1")], Some(2_050));

        assert!(!journal.set(
            &[
                block("192.0.2.1", Some(2_000)),
                block("198.51.100.0/24", None)
            ],
            &[net("10.0.0.0/8")],
            list.clone()
        ));
        assert!(journal.set(
            &[
                block("192.0.2.1", Some(5_000)),
                block("203.0.113.9", Some(3_000))
            ],
            &[],
            list.clone()
        ));
        let changes = journal.since("e1", mirror.seq, 1_100);
        assert!(!changes.full);
        assert_eq!(changes.unblock, vec![net("198.51.100.0/24")]);
        assert_eq!(changes.unallow, vec![net("10.0.0.0/8")]);
        assert_eq!(changes.block.len(), 2);
        assert!(apply(&mut mirror, &changes, 1_100).unwrap());
        assert_eq!(mirror.blocks.len(), 2);
        assert_eq!(mirror.blocks[&net("192.0.2.1")], Some(5_000));
        assert!(mirror.allows.is_empty());

        // Nothing new: an empty answer at the same seq.
        let changes = journal.since("e1", mirror.seq, 1_200);
        assert!(!changes.full && changes.block.is_empty() && changes.unblock.is_empty());
        assert!(!apply(&mut mirror, &changes, 1_200).unwrap());

        // The same whole state again changes nothing.
        let mut again = mirror.clone();
        assert!(!apply(&mut again, &journal.since("", 0, 1_100), 1_100).unwrap());

        mirror.expire(3_500);
        assert_eq!(mirror.blocks.len(), 1);
    }

    #[test]
    fn full_state_when_behind_or_restarted() {
        let mut journal = Journal::new("e2".to_owned(), 2);
        for i in 1..=5u64 {
            journal.set(
                &[block(&format!("192.0.2.{i}"), None)],
                &[],
                ListRef::default(),
            );
        }
        // Each set replaced the previous block: an unblock and a block, so the log of 2 holds the last set only.
        assert!(journal.since("e2", 6, 0).full);
        assert!(!journal.since("e2", journal.seq() - 2, 0).full);
        assert!(journal.since("e1", journal.seq(), 0).full);
        assert!(journal.since("e2", journal.seq() + 5, 0).full);
        let full = journal.since("other", 0, 0);
        assert_eq!(
            full.block,
            vec![EdgeBlock {
                net: net("192.0.2.5"),
                until: None
            }]
        );
    }

    #[test]
    fn mirror_refuses_out_of_order_changes() {
        let mut journal = Journal::new("e".to_owned(), 10);
        journal.set(&[block("192.0.2.1", None)], &[], ListRef::default());
        let mut mirror = Mirror::default();
        apply(&mut mirror, &journal.since("", 0, 0), 0).unwrap();
        let mut stale = journal.since("e", mirror.seq, 0);
        stale.epoch = "x".to_owned();
        assert_eq!(apply(&mut mirror, &stale, 0), Err(ApplyError::OutOfOrder));
    }

    #[test]
    fn list_change_wakes_followers() {
        let mut journal = Journal::new("e".to_owned(), 10);
        let seq = journal.seq();
        assert!(journal.set(
            &[],
            &[],
            ListRef {
                version: "v2".to_owned(),
                count: 1
            }
        ));
        assert!(journal.seq() > seq);
    }

    #[test]
    fn merge_unions_agents() {
        let mut a = Mirror::default();
        a.blocks.insert(net("192.0.2.1"), Some(10));
        a.allows.insert(net("10.0.0.0/8"));
        let mut b = Mirror::default();
        b.blocks.insert(net("192.0.2.1"), None);
        b.allows.insert(net("10.0.0.0/8"));
        let (blocks, allows) = merge([&a, &b]);
        assert_eq!(blocks.len(), 2);
        assert_eq!(allows, vec![net("10.0.0.0/8")]);
    }

    #[test]
    fn list_round_trip() {
        let nets = vec![net("198.51.100.0/24"), net("2001:db8::/32")];
        let body = render_list("abc", &nets);
        assert_eq!(parse_list(&body).unwrap(), ("abc".to_owned(), nets));
        assert!(parse_list("198.51.100.0/24\n").is_err());
        assert!(parse_list("# barbican list x\nnope\n").is_err());
    }

    #[test]
    fn revisions_fit() {
        let s = |revision, oldest| Speaks { revision, oldest };
        let agent = s(5, 3);
        assert_eq!(agent.fit(s(5, 3)), Fit::Same);
        // Older, but not older than the agent works with.
        assert_eq!(agent.fit(s(3, 3)), Fit::PeerOlder);
        assert_eq!(agent.common(s(3, 3)), 3);
        assert_eq!(agent.fit(s(2, 2)), Fit::PeerTooOld);
        // Newer, and still working with this one.
        assert_eq!(agent.fit(s(7, 4)), Fit::PeerNewer);
        assert_eq!(agent.common(s(7, 4)), 5);
        assert_eq!(agent.fit(s(7, 6)), Fit::PeerTooNew);
        // Both see the same.
        assert_eq!(s(7, 4).fit(agent), Fit::PeerOlder);
        assert_eq!(s(7, 6).fit(agent), Fit::PeerTooOld);

        // Revision 2 is answered in its own layout.
        assert_eq!(Speaks::THIS.towards(Speaks::LEGACY), Speaks::LEGACY);
        assert_eq!(Speaks::THIS.towards(Speaks::THIS), Speaks::THIS);
    }

    #[test]
    fn notes_say_which_side_to_update() {
        let s = |revision, oldest| Speaks { revision, oldest };
        assert_eq!(s(5, 3).note(s(5, 3), "agent", "edge"), None);
        let older = s(REVISION, 2)
            .note(Speaks::LEGACY, "agent", "edge")
            .unwrap();
        assert!(
            older.contains("work together") && older.ends_with(ADDED[0].1),
            "{older}"
        );
        assert!(older.contains("update the edge"), "{older}");
        let newer = Speaks::LEGACY
            .note(s(REVISION, 2), "agent", "edge")
            .unwrap();
        assert!(newer.contains("update the agent"), "{newer}");
        let too_old = s(5, 4).note(s(3, 3), "agent", "edge").unwrap();
        assert!(too_old.ends_with("update the edge"), "{too_old}");
        let too_new = s(3, 3).note(s(5, 4), "edge", "agent").unwrap();
        assert!(too_new.ends_with("update this edge"), "{too_new}");
    }
}
