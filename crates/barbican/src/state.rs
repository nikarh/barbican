//! What the hub knows right now, in memory: rules, policy, active bans, the allow and deny lists, trusted
//! addresses and blocklists. The database has the same; this is what decisions and the edges' blocks are made from.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use barbican_common::edge::ListRef;
use barbican_common::net::{Family, Net, aggregate_iter};
use barbican_common::nft::Block;

use crate::db::{BanRow, EntryRow};
use crate::feeds::{Effect, FeedDef, Loaded};
use crate::rules::{Policy, Rule};

#[derive(Debug, Clone)]
pub struct Feed {
    pub def: FeedDef,
    pub loaded: Arc<Loaded>,
    /// The last attempt, failed or not.
    pub fetched: Option<i64>,
    /// The last fetch without an error.
    pub succeeded: Option<i64>,
    /// When its list last changed.
    pub changed: Option<i64>,
    pub error: Option<String>,
    /// Failed attempts in a row (since the hub started): failed fetches are tried again sooner than the refresh.
    pub failures: u32,
    /// What it does, from `def` and `loaded`: [`Feed::refresh`] makes it again after either changed.
    pub effect: Arc<Effect>,
}

impl Feed {
    /// A feed not fetched yet.
    #[must_use]
    pub fn new(def: FeedDef) -> Self {
        let mut feed = Self {
            def,
            loaded: Arc::default(),
            fetched: None,
            succeeded: None,
            changed: None,
            error: None,
            failures: 0,
            effect: Arc::default(),
        };
        feed.refresh();
        feed
    }

    /// Works out what it does again, after its definition or contents changed.
    pub fn refresh(&mut self) {
        self.effect = Arc::new(Effect::of(&self.def, &self.loaded));
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trusted {
    pub user: String,
    pub until: i64,
}

/// The active bans, with single-address bans indexed by address: every hit asks whether its address is banned.
#[derive(Debug, Default)]
pub struct Bans {
    rows: Vec<BanRow>,
    /// Index into `rows` of each single-address ban (the latest one, if several).
    hosts: HashMap<IpAddr, usize>,
    /// Indexes into `rows` of prefix bans.
    nets: Vec<usize>,
}

impl Bans {
    #[must_use]
    pub fn new(rows: Vec<BanRow>) -> Self {
        let mut bans = Self {
            rows,
            ..Self::default()
        };
        bans.index();
        bans
    }

    fn index(&mut self) {
        self.hosts.clear();
        self.nets.clear();
        for (i, row) in self.rows.iter().enumerate() {
            if row.net.is_host() {
                self.hosts.insert(row.net.addr(), i);
            } else {
                self.nets.push(i);
            }
        }
    }

    pub fn push(&mut self, row: BanRow) {
        let i = self.rows.len();
        if row.net.is_host() {
            self.hosts.insert(row.net.addr(), i);
        } else {
            self.nets.push(i);
        }
        self.rows.push(row);
    }

    /// Keeps the bans `keep` says to keep.
    pub fn retain(&mut self, keep: impl FnMut(&BanRow) -> bool) {
        let before = self.rows.len();
        self.rows.retain(keep);
        if self.rows.len() != before {
            self.index();
        }
    }

    /// The ban in force at `now` that covers the address.
    #[must_use]
    pub fn of(&self, ip: IpAddr, now: i64) -> Option<&BanRow> {
        let active = |b: &&BanRow| b.until.is_none_or(|u| u > now);
        let ip = barbican_common::net::canonical(ip);
        self.hosts
            .get(&ip)
            .and_then(|i| self.rows.get(*i))
            .filter(active)
            .or_else(|| {
                self.nets
                    .iter()
                    .filter_map(|i| self.rows.get(*i))
                    .filter(active)
                    .find(|b| b.net.contains_ip(ip))
            })
    }

    pub fn iter(&self) -> std::slice::Iter<'_, BanRow> {
        self.rows.iter()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
}

impl<'a> IntoIterator for &'a Bans {
    type Item = &'a BanRow;
    type IntoIter = std::slice::Iter<'a, BanRow>;
    fn into_iter(self) -> Self::IntoIter {
        self.rows.iter()
    }
}

#[derive(Debug, Default)]
pub struct State {
    /// In the order they are tried (the compiled ones are the app's rule set).
    pub rules: Vec<Rule>,
    pub policy: Policy,
    pub bans: Bans,
    pub entries: Vec<EntryRow>,
    pub trust: HashMap<IpAddr, Trusted>,
    pub feeds: Vec<Feed>,
    /// From the configuration: never acted on.
    pub exempt: Vec<Net>,
    /// The prefixes of the blocked countries and continents, and which ones they are of.
    pub countries: Arc<Vec<Net>>,
    pub countries_of: (Vec<String>, Vec<String>),
    /// Whether the lists have IPv6 (`countries` holds its prefixes then): only when the host or an edge loads it.
    pub ipv6_lists: bool,
}

/// The list sets' content and its identity, per family.
#[derive(Debug, Clone, Default)]
pub struct Lists {
    /// The IPv4 prefixes, then the IPv6 ones when `ipv6`; merged.
    pub nets: Arc<Vec<Net>>,
    /// Whether `nets` has IPv6: computed only when the host or an edge loads it.
    pub ipv6: bool,
    /// Of the IPv4 prefixes; empty before the lists are first computed.
    pub version_v4: String,
    /// Of all of them, with IPv6; empty without.
    pub version: String,
}

/// FNV-1a: a stable hash for identifying list contents (not for security).
fn fnv(bytes: impl Iterator<Item = u8>, mut hash: u64) -> u64 {
    for b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

impl State {
    /// Whether no rule may act on the address: it is exempt, on the allow list, or in a feed that allows.
    #[must_use]
    pub fn allowed(&self, ip: IpAddr, now: i64) -> bool {
        self.exempt.iter().any(|n| n.contains_ip(ip))
            || self
                .entries
                .iter()
                .any(|e| e.allow && e.until.is_none_or(|u| u > now) && e.net.contains_ip(ip))
            || self.feeds.iter().any(|f| f.effect.allowed.contains(ip))
    }

    /// The active ban that covers the address, if any.
    #[must_use]
    pub fn ban_of(&self, ip: IpAddr, now: i64) -> Option<&BanRow> {
        self.bans.of(ip, now)
    }

    /// Whether the address is on the deny list.
    #[must_use]
    pub fn denied(&self, ip: IpAddr, now: i64) -> bool {
        self.entries
            .iter()
            .any(|e| !e.allow && e.until.is_none_or(|u| u > now) && e.net.contains_ip(ip))
    }

    #[must_use]
    pub fn trusted(&self, ip: IpAddr, now: i64) -> Option<&Trusted> {
        self.trust.get(&ip).filter(|t| t.until > now)
    }

    /// The names of the enabled feeds that list the address.
    #[must_use]
    pub fn listed(&self, ip: IpAddr) -> Vec<&str> {
        self.feeds
            .iter()
            .filter(|f| f.effect.listed.contains(ip))
            .map(|f| f.def.name.as_str())
            .collect()
    }

    /// The names of the enabled data lists (feeds that neither block nor allow) that list the address: the ones
    /// whose ban length counts.
    #[must_use]
    pub fn listed_data(&self, ip: IpAddr) -> Vec<&str> {
        self.feeds
            .iter()
            .filter(|f| !f.def.block && !f.def.allow && f.effect.listed.contains(ip))
            .map(|f| f.def.name.as_str())
            .collect()
    }

    /// Drops the caps on bans of lists that aren't data lists in use (any more): only those cap bans, and a cap
    /// that does nothing isn't kept. Whether any was dropped.
    pub fn prune_list_caps(&mut self) -> bool {
        let before = self.policy.list_lengths.len();
        let feeds = &self.feeds;
        self.policy.list_lengths.retain(|l| {
            feeds
                .iter()
                .any(|f| f.def.name == l.list && f.def.enabled && !f.def.block && !f.def.allow)
        });
        self.policy.list_lengths.len() != before
    }

    /// Forgets bans that ran out (the edges' kernels lifted them already), and trust that expired.
    pub fn expire_bans(&mut self, now: i64) {
        self.bans.retain(|b| b.until.is_none_or(|u| u > now));
        self.trust.retain(|_, t| t.until > now);
    }

    /// When the next allow entry runs out: the edges have to be told then, nothing times it out.
    #[must_use]
    pub fn next_due(&self, now: i64) -> Option<i64> {
        self.entries
            .iter()
            .filter(|e| e.allow)
            .filter_map(|e| e.until)
            .filter(|u| *u > now)
            .min()
    }

    /// Drops bans and entries that ran out, and trust that expired.
    pub fn expire(&mut self, now: i64) {
        self.bans.retain(|b| b.until.is_none_or(|u| u > now));
        self.entries.retain(|e| e.until.is_none_or(|u| u > now));
        self.trust.retain(|_, t| t.until > now);
    }

    /// Blocks (bans and the deny list) and allows (exempt, the allow list and the feeds that allow), as the
    /// edges get them.
    #[must_use]
    pub fn blocks_and_allows(&self, now: i64) -> (Vec<Block>, Vec<Net>) {
        let until = |u: Option<i64>| u.map(|u| u64::try_from(u).unwrap_or(0));
        let mut blocks: Vec<Block> = self
            .bans
            .iter()
            .filter(|b| b.until.is_none_or(|u| u > now))
            .map(|b| Block {
                net: b.net,
                until: until(b.until),
            })
            .collect();
        let mut allows = self.exempt.clone();
        for feed in &self.feeds {
            allows.extend(feed.effect.allow.iter().copied());
        }
        for e in &self.entries {
            if e.until.is_some_and(|u| u <= now) {
                continue;
            }
            if e.allow {
                allows.push(e.net);
            } else {
                blocks.push(Block {
                    net: e.net,
                    until: until(e.until),
                });
            }
        }
        allows.sort();
        allows.dedup();
        (blocks, allows)
    }

    /// The list sets' content: blocked countries and the feeds that block. IPv6 only with `ipv6_lists`.
    #[must_use]
    pub fn lists(&self) -> Lists {
        // Straight from the countries and feeds: no copy of them all before merging.
        let all = || {
            self.countries
                .iter()
                .chain(self.feeds.iter().flat_map(|f| f.effect.block.iter()))
                .copied()
        };
        let mut nets = aggregate_iter(all().filter(|n| n.family() == Family::V4));
        let mut hash = fnv(b"barbican".iter().copied(), 0xcbf2_9ce4_8422_2325);
        for net in &nets {
            hash = fnv(net.to_bytes().into_iter(), hash);
        }
        let version_v4 = format!("{hash:016x}");
        let version = if self.ipv6_lists {
            let v6 = aggregate_iter(all().filter(|n| n.family() == Family::V6));
            for net in &v6 {
                hash = fnv(net.to_bytes().into_iter(), hash);
            }
            nets.extend(v6);
            format!("{hash:016x}")
        } else {
            String::new()
        };
        Lists {
            nets: Arc::new(nets),
            ipv6: self.ipv6_lists,
            version_v4,
            version,
        }
    }
}

impl Lists {
    /// The version an edge that loads IPv6 or not gets, `None` while it isn't computed: before the lists are, or
    /// for IPv6 until an edge that loads it connects. Without IPv6 a version of its own, so that an edge switching
    /// IPv6 on gets the whole list.
    #[must_use]
    pub fn version_for(&self, ipv6: bool) -> Option<String> {
        if self.version_v4.is_empty() {
            None
        } else if ipv6 {
            self.ipv6.then(|| self.version.clone())
        } else {
            Some(format!("{}+v4", self.version_v4))
        }
    }

    /// For the journal: changes whenever any edge's list does.
    #[must_use]
    pub fn reference(&self) -> ListRef {
        ListRef {
            version: self.version_for(self.ipv6).unwrap_or_default(),
            count: self.nets.len(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feeds::Content;
    use barbican_common::net::aggregate;

    fn n(s: &str) -> Net {
        s.parse().unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn ban(id: i64, net: &str, until: Option<i64>) -> BanRow {
        BanRow {
            id,
            net: n(net),
            ip: None,
            rule: None,
            reason: String::new(),
            created: 0,
            until,
            lifted: None,
            lifted_by: None,
        }
    }

    fn entry(net: &str, allow: bool, until: Option<i64>) -> EntryRow {
        EntryRow {
            id: 0,
            net: n(net),
            allow,
            note: String::new(),
            created: 0,
            until,
        }
    }

    #[test]
    fn lookups() {
        let mut state = State {
            exempt: vec![n("10.0.0.0/8")],
            bans: Bans::new(vec![
                ban(1, "203.0.113.0/24", Some(100)),
                ban(2, "198.51.100.1", None),
            ]),
            entries: vec![
                entry("192.0.2.0/24", true, None),
                entry("192.0.2.128/25", false, Some(50)),
            ],
            ..State::default()
        };
        state.trust.insert(
            ip("198.51.100.9"),
            Trusted {
                user: "a".into(),
                until: 100,
            },
        );
        assert!(state.allowed(ip("10.1.2.3"), 0));
        assert!(state.allowed(ip("192.0.2.200"), 0));
        assert!(!state.allowed(ip("203.0.113.1"), 0));
        assert_eq!(state.ban_of(ip("203.0.113.77"), 50).map(|b| b.id), Some(1));
        assert_eq!(state.ban_of(ip("203.0.113.77"), 100), None);
        assert!(state.denied(ip("192.0.2.200"), 10));
        assert!(!state.denied(ip("192.0.2.200"), 60));
        assert!(state.trusted(ip("198.51.100.9"), 99).is_some());
        assert!(state.trusted(ip("198.51.100.9"), 100).is_none());

        let (blocks, allows) = state.blocks_and_allows(10);
        assert_eq!(blocks.len(), 3);
        assert_eq!(allows, vec![n("10.0.0.0/8"), n("192.0.2.0/24")]);
        state.expire(100);
        assert_eq!(state.bans.len(), 1);
        assert_eq!(state.entries.len(), 1);
        assert!(state.trust.is_empty());
    }

    #[test]
    fn lists_version_follows_content() {
        let mut state = State {
            countries: Arc::new(vec![n("198.51.100.0/24")]),
            ipv6_lists: true,
            ..State::default()
        };
        let a = state.lists();
        assert_eq!(a.version, state.lists().version);
        state.feeds.push(Feed {
            def: FeedDef {
                id: 1,
                name: "x".into(),
                url: String::new(),
                enabled: true,
                block: true,
                allow: false,
                refresh_secs: 3_600,
                username: None,
                password: None,
                content: Content::Addresses,
                select: None,
                catalog: None,
                networks: Vec::new(),
            },
            loaded: Arc::new(Loaded::from_data("203.0.113.0/24\n")),
            fetched: None,
            succeeded: None,
            changed: None,
            error: None,
            failures: 0,
            effect: Arc::default(),
        });
        state.feeds[0].refresh();
        let b = state.lists();
        assert_ne!(a.version, b.version);
        assert_eq!(b.nets.len(), 2);
        assert_eq!(state.listed(ip("203.0.113.5")), vec!["x"]);
        // A blocking list's ban length doesn't count; a data list's does.
        assert_eq!(state.listed_data(ip("203.0.113.5")), Vec::<&str>::new());
        state.feeds[0].def.block = false;
        state.feeds[0].refresh();
        assert_eq!(state.lists().version, a.version);
        assert_eq!(state.listed(ip("203.0.113.5")), vec!["x"]);
        assert_eq!(state.listed_data(ip("203.0.113.5")), vec!["x"]);

        // A cap stays while its list is a data list in use, and goes once it isn't, or if no list has its name.
        let cap = |list: &str| crate::rules::ListLength {
            list: list.into(),
            secs: 3_600,
        };
        state.policy.list_lengths = vec![cap("x"), cap("gone")];
        assert!(state.prune_list_caps());
        assert_eq!(state.policy.list_lengths, vec![cap("x")]);
        assert!(!state.prune_list_caps());
        state.feeds[0].def.allow = true;
        assert!(state.prune_list_caps());
        assert_eq!(state.policy.list_lengths, Vec::new());
    }

    /// IPv6 is in the lists only when something loads it; the IPv4 version doesn't change with it.
    #[test]
    fn lists_have_ipv6_only_when_wanted() {
        let mut state = State {
            countries: Arc::new(vec![
                n("198.51.100.0/25"),
                n("198.51.100.128/25"),
                n("2001:db8::/33"),
            ]),
            ..State::default()
        };
        state.feeds.push(Feed {
            def: FeedDef {
                id: 1,
                name: "x".into(),
                url: String::new(),
                enabled: true,
                block: true,
                allow: false,
                refresh_secs: 3_600,
                username: None,
                password: None,
                content: Content::Addresses,
                select: None,
                catalog: None,
                networks: Vec::new(),
            },
            loaded: Arc::new(Loaded::from_data(
                "203.0.113.0/24\n2001:db8:1::/48\n2001:db8:8000::/48\n",
            )),
            fetched: None,
            succeeded: None,
            changed: None,
            error: None,
            failures: 0,
            effect: Arc::default(),
        });
        state.feeds[0].refresh();
        let v4 = state.lists();
        assert_eq!(*v4.nets, vec![n("198.51.100.0/24"), n("203.0.113.0/24")]);
        assert!(!v4.ipv6 && v4.version.is_empty());
        assert_eq!(v4.version_for(true), None);
        assert_eq!(v4.version_for(false), Some(format!("{}+v4", v4.version_v4)));
        assert_eq!(v4.reference().version, format!("{}+v4", v4.version_v4));

        state.ipv6_lists = true;
        let all = state.lists();
        assert_eq!(
            *all.nets,
            vec![
                n("198.51.100.0/24"),
                n("203.0.113.0/24"),
                n("2001:db8::/33"),
                n("2001:db8:8000::/48")
            ]
        );
        // The same IPv4 version; the whole list's is the hash of all of it, as before families were apart.
        assert_eq!(all.version_v4, v4.version_v4);
        let mut hash = fnv(b"barbican".iter().copied(), 0xcbf2_9ce4_8422_2325);
        for net in aggregate(&all.nets) {
            hash = fnv(net.to_bytes().into_iter(), hash);
        }
        assert_eq!(all.version, format!("{hash:016x}"));
        assert_eq!(all.version_for(true), Some(all.version.clone()));
        assert_eq!(all.version_for(false), v4.version_for(false));
        assert_ne!(all.reference(), v4.reference());
        assert_eq!(Lists::default().version_for(false), None);
    }

    #[test]
    fn a_feed_that_allows_is_allowed_everywhere() {
        let mut state = State::default();
        state.feeds.push(Feed {
            def: FeedDef {
                id: 1,
                name: "cdn".into(),
                url: String::new(),
                enabled: true,
                block: false,
                allow: true,
                refresh_secs: 3_600,
                username: None,
                password: None,
                content: Content::Addresses,
                select: None,
                catalog: None,
                networks: Vec::new(),
            },
            loaded: Arc::new(Loaded::from_data(
                "162.158.0.0/15
",
            )),
            fetched: None,
            succeeded: None,
            changed: None,
            error: None,
            failures: 0,
            effect: Arc::default(),
        });
        state.feeds[0].refresh();
        // Never banned, allowed on the firewall and the edges, and not in the list sets.
        assert!(state.allowed(ip("162.158.1.2"), 0));
        assert!(!state.allowed(ip("203.0.113.1"), 0));
        assert!(state.blocks_and_allows(0).1.contains(&n("162.158.0.0/15")));
        assert_eq!(state.lists().nets.len(), 0);
        state.feeds[0].def.enabled = false;
        state.feeds[0].refresh();
        assert!(!state.allowed(ip("162.158.1.2"), 0));
        assert_eq!(state.blocks_and_allows(0).1.len(), 0);
    }
}
