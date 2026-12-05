//! Handing the state to the edges, through their journal, whenever it changes; and the parts of the state derived
//! from others: the rule set sources match with, and the lists (blocked countries and blocking feeds).

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use barbican_common::net::NetSet;

use crate::app::{App, now};
use crate::feeds::Content;
use crate::rules::{AgentList, RuleSet};

/// Compiles the rules again (after rules, feeds, or the allow list changed) and hands them to the sources.
///
/// The rule set is handed over while the state is still read: compiling takes a while, and two rebuilds at once (a
/// feed fetched as another one is removed) would otherwise hand theirs over in either order, the older state last.
/// A change of the state waits for the handover, so the rebuild that follows it hands over last.
pub fn rebuild_rules(app: &App) {
    let names: Vec<&str> = app.config.sources.iter().map(|s| s.name.as_str()).collect();
    let Ok(state) = app.state.read() else { return };
    let generation = app.rules_generation.fetch_add(1, Ordering::Relaxed) + 1;
    let set = {
        let now = now();
        let mut allowed = state.exempt.clone();
        allowed.extend(
            state
                .entries
                .iter()
                .filter(|e| e.allow && e.until.is_none_or(|u| u > now))
                .map(|e| e.net),
        );
        for feed in &state.feeds {
            allowed.extend(feed.effect.allow.iter().copied());
        }
        let feeds: Vec<(&str, Arc<NetSet>)> = state
            .feeds
            .iter()
            .filter(|f| f.def.enabled && f.def.content != Content::Agents)
            .map(|f| (f.def.name.as_str(), Arc::clone(&f.effect.listed)))
            .collect();
        let agents: Vec<AgentList<'_>> = state
            .feeds
            .iter()
            .filter(|f| f.def.enabled)
            .filter_map(|f| Some((f.def.name.as_str(), Arc::clone(f.loaded.agents.as_ref()?))))
            .collect();
        RuleSet::new(
            generation,
            state.rules.clone(),
            &names,
            &feeds,
            &agents,
            NetSet::new(&allowed),
        )
    };
    match set {
        Ok(set) => {
            app.rules.send_replace(Arc::new(set));
        }
        // Rules are checked when saved; one that doesn't compile any more keeps the previous set in force.
        Err(e) => {
            tracing::error!(error = %e, "Rules don't compile; the previous ones stay in force");
        }
    }
}

/// Recomputes the prefixes of the blocked countries and continents, when they or the database changed.
pub async fn refresh_countries(app: &Arc<App>) {
    let (countries, continents) = match app.state.read() {
        Ok(state) => (
            state.policy.blocked_countries.clone(),
            state.policy.blocked_continents.clone(),
        ),
        Err(_) => return,
    };
    let geo = app.geo();
    let wanted = (countries.clone(), continents.clone());
    // IPv6 only once an edge that loads it connected.
    let ipv6 = app.ipv6_lists.load(Ordering::SeqCst);
    let nets = tokio::task::spawn_blocking(move || geo.networks_of(&countries, &continents, ipv6))
        .await
        .unwrap_or_default();
    tracing::info!(prefixes = nets.len(), ipv6, countries = ?wanted.0, continents = ?wanted.1, "Country blocks computed");
    if let Ok(mut state) = app.state.write() {
        state.countries = Arc::new(nets);
        state.countries_of = wanted;
        state.ipv6_lists = ipv6;
    }
    refresh_lists(app);
}

/// Recomputes the list sets' content (after countries or feeds changed).
///
/// Stored while the state is still read, as [`rebuild_rules`] hands its rules over: merging the lists takes a while,
/// and two refreshes at once (countries computed as a feed is removed) would otherwise store theirs in either order,
/// and the older content would stay, here and on the edges, until the next change.
pub fn refresh_lists(app: &App) {
    let Ok(state) = app.state.read() else { return };
    let lists = state.lists();
    if let Ok(mut current) = app.lists.write() {
        *current = lists;
    }
    drop(state);
    app.publish_wake.notify_one();
}

/// Puts the state in the edges' journal once, after expiring what ran out.
pub fn apply(app: &App) {
    let now = now();
    let lists = app.lists.read().map(|l| l.clone()).unwrap_or_default();
    let (block, allow, expired_rules) = {
        let Ok(mut state) = app.state.write() else {
            return;
        };
        let entries = state.entries.len();
        state.expire(now);
        let (block, allow) = state.blocks_and_allows(now);
        (block, allow, entries != state.entries.len())
    };
    if expired_rules {
        // An allow entry that ran out no longer exempts its addresses.
        rebuild_rules(app);
    }
    if let Ok(mut blocking) = app.blocking.lock() {
        blocking.blocks = block.len() as u64;
        blocking.listed = lists.nets.len() as u64;
    }
    if let Ok(mut journal) = app.journal.lock()
        && journal.set(&block, &allow, lists.reference())
    {
        app.journal_seq.send_replace(journal.seq());
    }
}

/// How long a change waits before it goes to the edges: not at all after a quiet `batch`, so a
/// lone ban is in place at once; otherwise until `batch` after the last apply, so that a burst is applied in a few
/// goes rather than one per change.
fn hold(last_applied: Option<Instant>, batch: Duration) -> Duration {
    last_applied.map_or(Duration::ZERO, |t| batch.saturating_sub(t.elapsed()))
}

/// Applies the state whenever something changed, and when an allow entry runs out (bans the edges' kernels time out
/// by themselves; they are forgotten here every minute).
pub async fn run(app: Arc<App>) {
    let tick = Duration::from_secs(60);
    let batch = crate::config::Edge::batch_interval(app.config.edge.as_ref());
    let mut last_applied = None;
    loop {
        let due = app
            .state
            .read()
            .ok()
            .and_then(|state| state.next_due(now()));
        let wait = due.map_or(tick, |at| {
            Duration::from_secs(u64::try_from(at - now() + 1).unwrap_or(1)).min(tick)
        });
        let woken = tokio::select! {
            () = app.publish_wake.notified() => {
                tokio::time::sleep(hold(last_applied, batch)).await;
                true
            }
            () = tokio::time::sleep(wait) => false,
        };
        if woken || due.is_some_and(|at| at <= now()) {
            apply(&app);
            last_applied = Some(Instant::now());
        } else if let Ok(mut state) = app.state.write() {
            state.expire_bans(now());
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;

    #[test]
    fn a_change_waits_only_within_the_batch_interval() {
        let batch = Duration::from_millis(200);
        assert_eq!(hold(None, batch), Duration::ZERO);
        let long_ago = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
        assert_eq!(hold(Some(long_ago), batch), Duration::ZERO);
        let held = hold(Some(Instant::now()), batch);
        assert!(
            held > Duration::from_millis(150) && held <= batch,
            "{held:?}"
        );
        assert_eq!(hold(Some(Instant::now()), Duration::ZERO), Duration::ZERO);
    }

    use barbican_common::net::Net;

    use super::*;
    use crate::db::Db;
    use crate::feeds::{FeedDef, Loaded};
    use crate::state::Feed;

    /// What the edges are handed: what is in force, with what ran out forgotten; and the counts the UI shows.
    #[tokio::test]
    async fn apply_hands_what_is_in_force_to_the_edges() {
        let app = App::new(
            toml::from_str("").unwrap(),
            Db::memory().await,
            crate::app::http_client(),
        );
        let now = now();
        let n = |s: &str| s.parse::<Net>().unwrap();
        let ban = |id, net: &str, until| crate::db::BanRow {
            id,
            net: n(net),
            ip: None,
            rule: None,
            reason: String::new(),
            created: 0,
            until: Some(until),
            lifted: None,
            lifted_by: None,
        };
        let allow = |net: &str, until| crate::db::EntryRow {
            id: 0,
            net: n(net),
            allow: true,
            note: String::new(),
            created: 0,
            until,
        };
        {
            let mut state = app.state.write().unwrap();
            state.bans = crate::state::Bans::new(vec![
                ban(1, "203.0.113.7", now + 3_600),
                ban(2, "203.0.113.8", now - 1),
            ]);
            state.entries = vec![
                allow("192.0.2.0/24", Some(now - 1)),
                allow("198.51.100.0/24", None),
            ];
        }
        apply(&app);
        let journal = app.journal.lock().unwrap().since("", 0, 0);
        let blocked: Vec<Net> = journal.block.iter().map(|b| b.net).collect();
        assert_eq!(blocked, vec![n("203.0.113.7")]);
        assert_eq!(journal.allow, vec![n("198.51.100.0/24")]);
        let state = app.state.read().unwrap();
        assert_eq!((state.bans.len(), state.entries.len()), (1, 1));
        drop(state);
        assert_eq!(app.blocking.lock().unwrap().blocks, 1);
        // Nothing changed since: the edges aren't woken for nothing.
        let seq = *app.journal_seq.borrow();
        apply(&app);
        assert_eq!(*app.journal_seq.borrow(), seq);
    }

    /// A feed that blocks 198.51.100.0/24.
    fn blocking_feed() -> Feed {
        let mut feed = Feed::new(FeedDef {
            id: 1,
            name: "x".to_owned(),
            url: "https://example.com/".to_owned(),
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
        });
        feed.loaded = Arc::new(Loaded::from_data("198.51.100.0/24\n"));
        feed.refresh();
        feed
    }

    /// Lists refreshed all the time on another thread (countries computed, another feed fetched) never leave an
    /// older content in place: once a change's own refresh returns, the lists are the state's.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "a stress test: run it locally with `cargo test -- --ignored`"]
    async fn the_lists_follow_the_last_change() {
        let app = App::new(
            toml::from_str("").unwrap(),
            Db::memory().await,
            crate::app::http_client(),
        );
        // Enough prefixes for merging them to take a while: separate /32s, not mergeable.
        let countries: Vec<Net> = (0..20_000u32)
            .map(|i| Net::host(std::net::Ipv4Addr::from(0x0b00_0000 + i * 2).into()))
            .collect();
        if let Ok(mut state) = app.state.write() {
            state.countries = Arc::new(countries);
        }
        let stop = Arc::new(AtomicBool::new(false));
        let background = {
            let (app, stop) = (Arc::clone(&app), Arc::clone(&stop));
            std::thread::spawn(move || {
                // Now and then, as the agent's refreshes come: back to back, they would keep the state read for good.
                while !stop.load(Ordering::Relaxed) {
                    refresh_lists(&app);
                    std::thread::sleep(std::time::Duration::from_micros(500));
                }
            })
        };
        let listed = |app: &App| app.lists.read().unwrap().nets.len();
        for round in 0..30 {
            {
                let mut state = app.state.write().unwrap();
                if round % 2 == 0 {
                    state.feeds.push(blocking_feed());
                } else {
                    state.feeds.clear();
                }
            }
            refresh_lists(&app);
            let expected = 20_000 + usize::from(round % 2 == 0);
            assert_eq!(listed(&app), expected, "round {round}");
        }
        stop.store(true, Ordering::Relaxed);
        background.join().unwrap();
    }
}
