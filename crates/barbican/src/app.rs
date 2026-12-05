//! What every part of the hub shares.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use barbican_common::edge::Journal;
use tokio::sync::{Notify, broadcast, watch};

use crate::api::{Blocking, EdgeStatus, Live, SourceStatus};
use crate::config::Config;
use crate::db::Db;
use crate::geo::Geo;
use crate::rules::RuleSet;
use crate::state::{Lists, State};

/// A source's counters, updated for every line.
#[derive(Debug, Default)]
pub struct SourceCounters {
    pub lines: std::sync::atomic::AtomicU64,
    pub parsed: std::sync::atomic::AtomicU64,
    pub last_line: std::sync::atomic::AtomicI64,
}

/// Live items kept for subscribers to come: as many as the UI's feed shows.
const LIVE_RECENT: usize = 40;

pub struct App {
    pub config: Config,
    pub db: Db,
    pub state: RwLock<State>,
    /// The compiled rules every source matches lines against; replaced as a whole.
    pub rules: watch::Sender<Arc<RuleSet>>,
    pub rules_generation: std::sync::atomic::AtomicU64,
    pub geo: RwLock<Arc<Geo>>,
    /// The lists' content, as last computed.
    pub lists: RwLock<Lists>,
    /// Wakes the loop that hands the state to the edges.
    pub publish_wake: Notify,
    /// Recomputes the prefixes of blocked countries (after the policy or the database changed).
    pub countries_wake: Notify,
    /// Whether the lists have IPv6: since an edge that loads it connected.
    pub ipv6_lists: std::sync::atomic::AtomicBool,
    pub feeds_wake: Notify,
    pub journal: Mutex<Journal>,
    /// The journal's sequence number, for edge connections waiting for news.
    pub journal_seq: watch::Sender<u64>,
    /// The UI's live feed; subscribe with [`App::live`], which also gives the latest items.
    live: broadcast::Sender<Live>,
    /// The latest live items, oldest first: what a new subscriber is shown first. Locked while publishing, so that
    /// a subscriber gets each item once, either from here or from the channel.
    live_recent: Mutex<VecDeque<Live>>,
    pub sources: Mutex<BTreeMap<String, SourceStatus>>,
    /// Lines read and matched per source, counted without a lock.
    pub source_counters: Mutex<BTreeMap<String, Arc<SourceCounters>>>,
    /// Where each source got to, not saved yet (saved every few seconds, and as the agent stops).
    pub unsaved_cursors: Mutex<BTreeMap<String, Arc<Mutex<Option<String>>>>>,
    /// Every configured edge client, by name: connected or not, and what it last reported.
    pub edges: watch::Sender<BTreeMap<String, EdgeStatus>>,
    pub blocking: Mutex<Blocking>,
    /// What the edges' firewalls dropped in total, by edge.
    pub drops: Mutex<BTreeMap<String, crate::drops::Drops>>,
    pub geo_updates: Mutex<GeoUpdates>,
    pub http: reqwest::Client,
    /// The edge API's certificate fingerprint, once it listens.
    pub edge_fingerprint: std::sync::OnceLock<String>,
}

/// How the downloads of the geolocation databases went.
#[derive(Debug, Default, Clone)]
pub struct GeoUpdates {
    /// When the agent last looked for databases due a download.
    pub checked: Option<i64>,
    /// Why the last download of the country database failed, while it keeps failing.
    pub country_error: Option<String>,
    pub asn_error: Option<String>,
}

/// The HTTP client for downloads (geolocation databases, blocklists), with rustls on aws-lc-rs.
#[must_use]
pub fn http_client() -> reqwest::Client {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    reqwest::Client::builder()
        .user_agent(concat!("barbican/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(std::time::Duration::from_secs(20))
        .build()
        .unwrap_or_default()
}

#[must_use]
pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

impl App {
    pub fn new(config: Config, db: Db, http: reqwest::Client) -> Arc<Self> {
        let epoch = format!("{:x}", now() ^ i64::from(std::process::id()) << 32);
        let (journal_seq, _) = watch::channel(0);
        let (live, _) = broadcast::channel(1_024);
        let (rules, _) = watch::channel(Arc::new(RuleSet::default()));
        let (edges, _) = watch::channel(
            config
                .edge
                .iter()
                .flat_map(|e| &e.clients)
                .map(|c| {
                    (
                        c.name.clone(),
                        EdgeStatus {
                            name: c.name.clone(),
                            ..EdgeStatus::default()
                        },
                    )
                })
                .collect(),
        );
        Arc::new(Self {
            config,
            db,
            state: RwLock::new(State::default()),
            rules,
            rules_generation: std::sync::atomic::AtomicU64::new(0),
            geo: RwLock::new(Arc::new(Geo::default())),
            lists: RwLock::new(Lists::default()),
            publish_wake: Notify::new(),
            countries_wake: Notify::new(),
            ipv6_lists: std::sync::atomic::AtomicBool::new(false),
            feeds_wake: Notify::new(),
            journal: Mutex::new(Journal::new(epoch, 10_000)),
            journal_seq,
            live,
            live_recent: Mutex::new(VecDeque::with_capacity(LIVE_RECENT)),
            sources: Mutex::new(BTreeMap::new()),
            source_counters: Mutex::new(BTreeMap::new()),
            unsaved_cursors: Mutex::new(BTreeMap::new()),
            edges,
            drops: Mutex::new(BTreeMap::new()),
            blocking: Mutex::new(Blocking::default()),
            geo_updates: Mutex::new(GeoUpdates::default()),
            http,
            edge_fingerprint: std::sync::OnceLock::new(),
        })
    }

    pub fn geo(&self) -> Arc<Geo> {
        self.geo.read().map(|g| Arc::clone(&g)).unwrap_or_default()
    }

    /// An edge that loads IPv6 connected: the lists get IPv6 from now on (computed once, then kept up to date).
    pub fn want_ipv6_lists(&self) {
        if !self
            .ipv6_lists
            .swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            tracing::info!("An edge loads IPv6: adding IPv6 to the lists");
            self.countries_wake.notify_one();
        }
    }

    /// Every configured edge client, by name.
    pub fn edges(&self) -> Vec<crate::api::EdgeStatus> {
        self.edges.borrow().values().cloned().collect()
    }

    /// Sends to the UI's live subscribers, if any, and keeps it among the latest items for those to come.
    pub fn publish(&self, live: Live) {
        let Ok(mut recent) = self.live_recent.lock() else {
            let _ = self.live.send(live);
            return;
        };
        if recent.len() == LIVE_RECENT {
            recent.pop_front();
        }
        recent.push_back(live.clone());
        let _ = self.live.send(live);
    }

    /// The latest live items (oldest first), and what is published from now on.
    pub fn live(&self) -> (Vec<Live>, broadcast::Receiver<Live>) {
        let recent = self.live_recent.lock();
        let receiver = self.live.subscribe();
        let items = recent
            .map(|r| r.iter().cloned().collect())
            .unwrap_or_default();
        (items, receiver)
    }
}
