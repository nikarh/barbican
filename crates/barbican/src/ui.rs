//! What the UI's methods do.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use barbican_common::net::{Net, NetSet};
use serde::Serialize;
use serde_json::Value;
use sqlx::{QueryBuilder, Row, Sqlite};

use crate::api::{
    Activity, ActivitySort, BanCreateParams, BansParams, BlockCoverage, Call, Count,
    CoverageParams, DayStat, Entry, EntrySaveParams, ErrorCode, EventRow, EventsParams, Feed,
    FeedNetwork as FeedNetworkRow, FeedOverlap, FeedsApplyParams, GeoDatabase, GeoStatus,
    IpActivityParams, IpDetail, IpFilter, IpRow, IpSort, IpsParams, Live, Meta, OverlapWith,
    Overview, Page, PlaceExtent, RpcError, TrustInfo,
};
use crate::app::{App, now};
use crate::db::{self, BanRow, EntryRow};
use crate::feeds::{Content, FeedDef};
use crate::publish::{rebuild_rules, refresh_lists};
use crate::rules::{Compiled, Policy, Rule};
use crate::signal::Kind;
use crate::state::Feed as StateFeed;

const DEFAULT_LIMIT: u32 = 100;
const MAX_LIMIT: u32 = 1_000;

fn error(code: ErrorCode, message: impl Into<String>) -> RpcError {
    RpcError {
        code,
        message: message.into(),
    }
}

fn bad(message: impl Into<String>) -> RpcError {
    error(ErrorCode::BadRequest, message)
}

fn internal(e: impl std::fmt::Display) -> RpcError {
    tracing::error!(error = %e, "A UI call failed");
    error(ErrorCode::Internal, e.to_string())
}

fn json(value: impl Serialize) -> Result<Value, RpcError> {
    serde_json::to_value(value).map_err(internal)
}

fn net(s: &str) -> Result<Net, RpcError> {
    let net: Net = s
        .parse()
        .map_err(|_| bad(format!("{s:?} is not an address or a prefix")))?;
    if net.is_never_blocked() {
        return Err(bad(format!(
            "{net} can't be blocked (loopback, link-local, multicast or everything)"
        )));
    }
    Ok(net)
}

fn limit(limit: Option<u32>) -> i64 {
    i64::from(limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT))
}

pub async fn call(app: &Arc<App>, call: Call) -> Result<Value, RpcError> {
    match call {
        Call::MetaGet => json(meta(app)),
        Call::OverviewGet => json(overview(app).await?),
        Call::IpsList(p) => json(ips(app, p).await?),
        Call::IpGet(p) => json(ip(app, &p.ip).await?),
        Call::IpActivity(p) => json(ip_activity(app, &p).await?),
        Call::EventsList(p) => json(events(app, p).await?),
        Call::BansList(p) => json(bans(app, p).await?),
        Call::BanCreate(p) => json(ban_create(app, p).await?),
        Call::BanLift(p) => ban_lift(app, p.id).await.map(|()| Value::Null),
        Call::EntriesList => json(entries(app)),
        Call::EntrySave(p) => json(entry_save(app, p).await?),
        Call::EntryDelete(p) => entry_delete(app, p.id).await.map(|()| Value::Null),
        Call::TrustRemove(p) => trust_remove(app, &p.ip).await.map(|()| Value::Null),
        Call::RulesList => json(
            app.state
                .read()
                .map(|s| s.rules.clone())
                .unwrap_or_default(),
        ),
        Call::RulesDefaults => json(crate::rules::defaults()),
        Call::RuleSave(rule) => json(rule_save(app, rule).await?),
        Call::RuleDelete(p) => rule_delete(app, p.id).await.map(|()| Value::Null),
        Call::RulesOrder(p) => rules_order(app, &p.ids).await.map(|()| Value::Null),
        Call::PolicyGet => json(
            app.state
                .read()
                .map(|s| s.policy.clone())
                .unwrap_or_default(),
        ),
        Call::PolicyUpdate(policy) => json(policy_update(app, policy).await?),
        Call::CountriesCoverage(p) => json(coverage(app, p).await?),
        Call::GeoipStatus => json(geo_status(app)),
        Call::FeedsList => json(feeds(app)),
        Call::FeedsCatalog => json(crate::feeds::catalog::catalog()),
        Call::FeedsApply(p) => json(feeds_apply(app, p).await?),
        Call::FeedSave(def) => json(feed_save(app, def).await?),
        Call::FeedNetworks(p) => json(feed_networks(app, p.id)?),
        Call::FeedOverlap(p) => json(feed_overlap(app, p.id)?),
        Call::FeedDelete(p) => feed_delete(app, p.id).await.map(|()| Value::Null),
        Call::FeedRefresh(p) => {
            crate::run::fetch_feed(app, p.id).await;
            Ok(Value::Null)
        }
        // Handled by the connection itself.
        Call::EdgesList => json(app.edges()),
        Call::LiveSubscribe | Call::EdgesSubscribe | Call::Unsubscribe(_) => {
            Err(bad("not a plain call"))
        }
    }
}

pub fn meta(app: &App) -> Meta {
    let geo = app.geo();
    Meta {
        version: crate::VERSION.to_owned(),
        sources: app.config.sources.iter().map(|s| s.name.clone()).collect(),
        has_countries: geo.has_countries(),
        has_asns: geo.has_asns(),
        edge_api: app.config.edge.is_some(),
        edge_fingerprint: app.edge_fingerprint.get().cloned(),
    }
}

/// Looks up the addresses of ip ids, for showing bans.
fn addr(bytes: Option<&[u8]>) -> Option<IpAddr> {
    bytes.and_then(db::addr_from_bytes)
}

fn ban_of_row(row: &sqlx::sqlite::SqliteRow) -> Result<crate::api::Ban, RpcError> {
    let net_bytes: Vec<u8> = row.try_get("net").map_err(internal)?;
    let ban = BanRow {
        id: row.try_get("id").map_err(internal)?,
        net: Net::from_bytes(&net_bytes)
            .ok_or_else(|| internal("a stored ban's address is broken"))?,
        ip: row.try_get("ip").map_err(internal)?,
        rule: row.try_get("rule").map_err(internal)?,
        reason: row.try_get("reason").map_err(internal)?,
        created: row.try_get("created").map_err(internal)?,
        until: row.try_get("until").map_err(internal)?,
        lifted: row.try_get("lifted").map_err(internal)?,
        lifted_by: row.try_get("lifted_by").map_err(internal)?,
    };
    let bytes: Option<Vec<u8>> = row.try_get("addr").map_err(internal)?;
    let ip = addr(bytes.as_deref());
    let country: Option<String> = row.try_get("country").map_err(internal)?;
    Ok(crate::api::ban(&ban, ip, country))
}

const BAN_COLUMNS: &str = "SELECT ban.id, ban.net, ban.ip, ban.rule, ban.reason, ban.created, ban.until, ban.lifted, \
     ban.lifted_by, ip.addr, ip.country FROM ban LEFT JOIN ip ON ip.id = ban.ip";

/// The month's events, summed per hour and rule, as the overview shows them.
#[derive(Debug, Default, PartialEq, Eq)]
struct EventSums {
    /// Per day of the 30 days from `since`.
    days: Vec<i64>,
    /// Per rule (rule 0, events no rule matched, left out), the most first.
    rules: Vec<(i64, i64)>,
    /// From `today` on.
    today: i64,
}

impl EventSums {
    /// From `(hour, rule, count)` rows of `event_hour` (hours from `since` on).
    fn of(rows: &[(i64, i64, i64)], since: i64, today: i64) -> Self {
        let mut sums = Self {
            days: vec![0; 30],
            ..Self::default()
        };
        let mut rules: HashMap<i64, i64> = HashMap::new();
        for &(hour, rule, count) in rows {
            let at = hour * 3_600;
            if let Some(day) = usize::try_from((at - since).div_euclid(86_400))
                .ok()
                .and_then(|d| sums.days.get_mut(d))
            {
                *day += count;
            }
            if rule != 0 {
                *rules.entry(rule).or_default() += count;
            }
            if at >= today {
                sums.today += count;
            }
        }
        sums.rules = rules.into_iter().collect();
        sums.rules
            .sort_unstable_by_key(|&(rule, n)| (std::cmp::Reverse(n), rule));
        sums
    }
}

/// The events of the hours from `since` on, summed per hour and rule (the `event_hour` table): a few thousand rows
/// for a month, read in the order of its key, instead of a month of events summed and sorted.
async fn event_hours(
    pool: &sqlx::SqlitePool,
    since: i64,
) -> Result<Vec<(i64, i64, i64)>, RpcError> {
    sqlx::query_as::<_, (i64, i64, i64)>("SELECT hour, rule, count FROM event_hour WHERE hour >= ?")
        .bind(since.div_euclid(3_600))
        .fetch_all(pool)
        .await
        .map_err(internal)
}

/// Bans per day of the 30 days from `since`: a count of each day's range of `ban_created`, rather than grouping
/// (and sorting) the month's bans.
async fn bans_by_day(pool: &sqlx::SqlitePool, since: i64) -> Result<Vec<i64>, RpcError> {
    let rows: Vec<(i64, i64)> = sqlx::query_as(
        "WITH RECURSIVE d(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM d WHERE i < 29)
         SELECT i, (SELECT count(*) FROM ban WHERE created >= ?1 + i * 86400 AND created < ?1 + (i + 1) * 86400)
         FROM d",
    )
    .bind(since)
    .fetch_all(pool)
    .await
    .map_err(internal)?;
    let mut days = vec![0; 30];
    for (i, n) in rows {
        if let Some(day) = usize::try_from(i).ok().and_then(|i| days.get_mut(i)) {
            *day = n;
        }
    }
    Ok(days)
}

/// The sources' status, with their counters as they are now.
fn sources(app: &App) -> Vec<crate::api::SourceStatus> {
    use std::sync::atomic::Ordering;
    let counters = app
        .source_counters
        .lock()
        .map(|c| c.clone())
        .unwrap_or_default();
    app.sources
        .lock()
        .map(|s| {
            s.values()
                .map(|status| {
                    let mut status = status.clone();
                    if let Some(c) = counters.get(&status.name) {
                        status.lines = c.lines.load(Ordering::Relaxed);
                        status.parsed = c.parsed.load(Ordering::Relaxed);
                        let last = c.last_line.load(Ordering::Relaxed);
                        status.last_line = (last != 0).then_some(last);
                    }
                    status
                })
                .collect()
        })
        .unwrap_or_default()
}

async fn overview(app: &Arc<App>) -> Result<Overview, RpcError> {
    let pool = &app.db.pool;
    let now = now();
    let today = now - now.rem_euclid(86_400);
    let since = today - 29 * 86_400;
    let scalar = |sql: &'static str, bind: i64| async move {
        sqlx::query_scalar::<_, i64>(sql)
            .bind(bind)
            .fetch_one(pool)
            .await
            .map_err(internal)
    };
    // At once, on the pool's connections.
    let countries = async {
        sqlx::query_as::<_, (Option<String>, i64)>(
            "SELECT ip.country, count(*) AS n FROM ban JOIN ip ON ip.id = ban.ip WHERE ban.created >= ?
             GROUP BY ip.country ORDER BY n DESC LIMIT 12",
        )
        .bind(since)
        .fetch_all(pool)
        .await
        .map_err(internal)
    };
    let recent = async {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "{BAN_COLUMNS} ORDER BY ban.id DESC LIMIT 12"
        )))
        .fetch_all(pool)
        .await
        .map_err(internal)
    };
    let counts = async {
        let bans_today = scalar("SELECT count(*) FROM ban WHERE created >= ?", today).await?;
        let ips = scalar("SELECT count(*) FROM ip WHERE last_seen >= ?", 0).await?;
        Ok::<_, RpcError>((bans_today, ips))
    };
    let ((bans_today, ips), hours, bans_by_day, countries, recent_rows) = tokio::try_join!(
        counts,
        event_hours(pool, since),
        bans_by_day(pool, since),
        countries,
        recent
    )?;
    let events = EventSums::of(&hours, since, today);
    let days = (0..30u8)
        .map(|i| DayStat {
            day: since + i64::from(i) * 86_400,
            events: events.days.get(usize::from(i)).copied().unwrap_or(0),
            bans: bans_by_day.get(usize::from(i)).copied().unwrap_or(0),
        })
        .collect();
    let recent = recent_rows
        .iter()
        .map(ban_of_row)
        .collect::<Result<Vec<_>, _>>()?;

    let (bans_active, trusted, rule_names) = app
        .state
        .read()
        .map(|s| {
            let names: Vec<(i64, String)> =
                s.rules.iter().map(|r| (r.id, r.name.clone())).collect();
            (
                i64::try_from(s.bans.len()).unwrap_or(0),
                i64::try_from(s.trust.len()).unwrap_or(0),
                names,
            )
        })
        .unwrap_or_default();
    Ok(Overview {
        bans_active,
        bans_today,
        events_today: events.today,
        ips,
        trusted,
        blocking: app.blocking.lock().map(|b| b.clone()).unwrap_or_default(),
        sources: sources(app),
        days,
        countries: countries
            .into_iter()
            .map(|(c, n)| Count {
                key: c.unwrap_or_else(|| "?".to_owned()),
                count: n,
            })
            .collect(),
        rules: events
            .rules
            .into_iter()
            .map(|(id, n)| Count {
                key: rule_names
                    .iter()
                    .find(|(i, _)| *i == id)
                    .map_or_else(|| format!("#{id}"), |(_, n)| n.clone()),
                count: n,
            })
            .collect(),
        recent,
    })
}

/// The address range a search term means: a whole address or prefix, or the start of an IPv4 address
/// (`203.0.113` is 203.0.113.0/24).
fn search_range(query: &str) -> Option<(Vec<u8>, Vec<u8>)> {
    let net = query.parse::<Net>().ok().or_else(|| {
        let parts: Vec<&str> = query.trim_end_matches('.').split('.').collect();
        if parts.is_empty() || parts.len() > 3 || parts.iter().any(|p| p.parse::<u8>().is_err()) {
            return None;
        }
        let mut octets = [0u8; 4];
        for (o, p) in octets.iter_mut().zip(&parts) {
            *o = p.parse().ok()?;
        }
        let len = u8::try_from(parts.len() * 8).ok()?;
        Some(Net::prefix(IpAddr::from(octets), len))
    })?;
    let inner = net.inner();
    let (first, last) = match inner {
        ipnet::IpNet::V4(n) => (
            n.network().octets().to_vec(),
            n.broadcast().octets().to_vec(),
        ),
        ipnet::IpNet::V6(n) => (
            n.network().octets().to_vec(),
            n.broadcast().octets().to_vec(),
        ),
    };
    Some((first, last))
}

fn ips_where(qb: &mut QueryBuilder<Sqlite>, p: &IpsParams, now: i64) {
    qb.push(" WHERE 1 = 1");
    match p.filter {
        IpFilter::All => {}
        IpFilter::Banned => {
            qb.push(" AND EXISTS (SELECT 1 FROM ban WHERE ban.ip = ip.id AND ban.lifted IS NULL AND (ban.until IS NULL OR ban.until > ");
            qb.push_bind(now);
            qb.push("))");
        }
        IpFilter::Trusted => {
            qb.push(" AND EXISTS (SELECT 1 FROM trust WHERE trust.ip = ip.id AND trust.until > ");
            qb.push_bind(now);
            qb.push(")");
        }
    }
    let Some(query) = p.query.as_deref().map(str::trim).filter(|q| !q.is_empty()) else {
        return;
    };
    if let Some((first, last)) = search_range(query) {
        qb.push(" AND length(ip.addr) = ");
        qb.push_bind(i64::try_from(first.len()).unwrap_or(0));
        qb.push(" AND ip.addr BETWEEN ");
        qb.push_bind(first);
        qb.push(" AND ");
        qb.push_bind(last);
    } else if query.len() == 2 && query.chars().all(|c| c.is_ascii_alphabetic()) {
        qb.push(" AND ip.country = ");
        qb.push_bind(query.to_ascii_uppercase());
    } else if let Some(number) = query
        .strip_prefix("AS")
        .or(query.strip_prefix("as"))
        .and_then(|n| n.parse::<i64>().ok())
    {
        qb.push(" AND ip.asn = ");
        qb.push_bind(number);
    } else {
        qb.push(" AND asn.name LIKE ");
        qb.push_bind(format!("%{query}%"));
    }
}

async fn ips(app: &Arc<App>, p: IpsParams) -> Result<Page<IpRow>, RpcError> {
    let now = now();
    let mut qb = QueryBuilder::<Sqlite>::new(
        "SELECT ip.addr, ip.country, ip.asn, asn.name AS as_name, ip.first_seen, ip.last_seen, ip.hits FROM ip \
         LEFT JOIN asn ON asn.number = ip.asn",
    );
    ips_where(&mut qb, &p, now);
    let column = match p.sort {
        IpSort::LastSeen => "ip.last_seen",
        IpSort::FirstSeen => "ip.first_seen",
        IpSort::Hits => "ip.hits",
        IpSort::Country => "ip.country",
    };
    qb.push(format_args!(
        " ORDER BY {column} {}, ip.id DESC",
        if p.ascending { "ASC" } else { "DESC" }
    ));
    qb.push(" LIMIT ");
    qb.push_bind(limit(p.limit));
    qb.push(" OFFSET ");
    qb.push_bind(i64::from(p.offset));
    let rows = qb.build().fetch_all(&app.db.pool).await.map_err(internal)?;

    let mut count =
        QueryBuilder::<Sqlite>::new("SELECT count(*) FROM ip LEFT JOIN asn ON asn.number = ip.asn");
    ips_where(&mut count, &p, now);
    let total: i64 = count
        .build_query_scalar()
        .fetch_one(&app.db.pool)
        .await
        .map_err(internal)?;

    let state = app.state.read().map_err(internal)?;
    let rows = rows
        .iter()
        .filter_map(|row| {
            let bytes: Vec<u8> = row.try_get("addr").ok()?;
            let ip = addr(Some(&bytes))?;
            let ban = state.ban_of(ip, now);
            Some(IpRow {
                ip: ip.to_string(),
                country: row.try_get("country").ok()?,
                asn: row.try_get("asn").ok()?,
                as_name: row.try_get("as_name").ok()?,
                first_seen: row.try_get("first_seen").ok()?,
                last_seen: row.try_get("last_seen").ok()?,
                hits: row.try_get("hits").ok()?,
                banned: ban.is_some() || state.denied(ip, now),
                ban_until: ban.and_then(|b| b.until),
                trusted: state.trusted(ip, now).is_some(),
            })
        })
        .collect();
    Ok(Page { rows, total })
}

async fn ip(app: &Arc<App>, text: &str) -> Result<IpDetail, RpcError> {
    let ip: IpAddr = text
        .trim()
        .parse()
        .map_err(|_| bad(format!("{text:?} is not an address")))?;
    let ip = barbican_common::net::canonical(ip);
    let now = now();
    let pool = &app.db.pool;
    let info = app.geo().lookup(ip);
    let row: Option<(i64, i64, i64, i64)> =
        sqlx::query_as("SELECT id, first_seen, last_seen, hits FROM ip WHERE addr = ?")
            .bind(db::addr_bytes(ip))
            .fetch_optional(pool)
            .await
            .map_err(internal)?;
    let (ban_count, activity_count) = if let Some((id, ..)) = row {
        let bans: i64 = sqlx::query_scalar("SELECT count(*) FROM ban WHERE ip = ?")
            .bind(id)
            .fetch_one(pool)
            .await
            .map_err(internal)?;
        let activity: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM (SELECT 1 FROM event WHERE ip = ? GROUP BY what, source, rule)",
        )
        .bind(id)
        .fetch_one(pool)
        .await
        .map_err(internal)?;
        (bans, activity)
    } else {
        (0, 0)
    };
    let state = app.state.read().map_err(internal)?;
    let active_ban = state
        .ban_of(ip, now)
        .map(|b| crate::api::ban(b, b.ip.map(|_| ip), info.country.clone()));
    let country_blocked = info.country.as_ref().is_some_and(|c| {
        state
            .policy
            .blocked_countries
            .iter()
            .any(|b| b.eq_ignore_ascii_case(c))
    }) || state
        .policy
        .blocked_continents
        .iter()
        .any(|b| crate::geo::in_area(b, info.country.as_deref(), info.continent.as_deref()));
    Ok(IpDetail {
        ip: ip.to_string(),
        country: info.country.clone(),
        continent: info.continent.clone(),
        asn: info.asn.map(i64::from),
        as_name: info.as_name.clone(),
        first_seen: row.map(|r| r.1),
        last_seen: row.map(|r| r.2),
        hits: row.map_or(0, |r| r.3),
        listed: state.listed(ip).into_iter().map(str::to_owned).collect(),
        country_blocked,
        trusted: state.trusted(ip, now).map(|t| TrustInfo {
            user: t.user.clone(),
            until: t.until,
        }),
        allowed: state.allowed(ip, now),
        denied: state.denied(ip, now),
        active_ban,
        ban_count,
        activity_count,
    })
}

/// The id of an address the hub has seen, from its text.
async fn ip_id(pool: &sqlx::SqlitePool, text: &str) -> Result<Option<i64>, RpcError> {
    let ip: IpAddr = text
        .trim()
        .parse()
        .map_err(|_| bad(format!("{text:?} is not an address")))?;
    sqlx::query_scalar("SELECT id FROM ip WHERE addr = ?")
        .bind(db::addr_bytes(barbican_common::net::canonical(ip)))
        .fetch_optional(pool)
        .await
        .map_err(internal)
}

/// What an address did: its events summed by what, source and rule, a page at a time. The address's events are
/// read through the primary key (they are its prefix); only they are grouped and sorted.
async fn ip_activity(app: &Arc<App>, p: &IpActivityParams) -> Result<Page<Activity>, RpcError> {
    let pool = &app.db.pool;
    let Some(id) = ip_id(pool, &p.ip).await? else {
        return Ok(Page {
            rows: Vec::new(),
            total: 0,
        });
    };
    let order = match p.sort {
        ActivitySort::Last => "max(event.hour)",
        ActivitySort::First => "min(event.hour)",
        ActivitySort::Count => "sum(event.count)",
        ActivitySort::What => "what.text",
    };
    let direction = if p.ascending { "ASC" } else { "DESC" };
    let rows: Vec<(i64, String, String, i64, i64, i64, i64)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT what.kind, what.text, source.name, event.rule, sum(event.count), min(event.hour), max(event.hour)
         FROM event JOIN what ON what.id = event.what JOIN source ON source.id = event.source
         WHERE event.ip = ? GROUP BY event.what, event.source, event.rule
         ORDER BY {order} {direction}, event.what, event.source, event.rule LIMIT ? OFFSET ?"
    )))
    .bind(id)
    .bind(limit(p.limit))
    .bind(i64::from(p.offset))
    .fetch_all(pool)
    .await
    .map_err(internal)?;
    let total: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM (SELECT 1 FROM event WHERE ip = ? GROUP BY what, source, rule)",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .map_err(internal)?;
    let rows = rows
        .into_iter()
        .filter_map(|(kind, what, source, rule, count, first, last)| {
            Some(Activity {
                kind: Kind::from_code(kind)?,
                what,
                source,
                rule,
                count,
                first: first * 3_600,
                last: last * 3_600 + 3_599,
            })
        })
        .collect();
    Ok(Page { rows, total })
}

fn events_where(qb: &mut QueryBuilder<Sqlite>, p: &EventsParams) -> Result<(), RpcError> {
    qb.push(" WHERE 1 = 1");
    if let Some(ip) = p.ip.as_deref().filter(|s| !s.is_empty()) {
        let ip: IpAddr = ip
            .trim()
            .parse()
            .map_err(|_| bad(format!("{ip:?} is not an address")))?;
        qb.push(" AND event.ip = (SELECT id FROM ip WHERE addr = ");
        qb.push_bind(db::addr_bytes(ip));
        qb.push(")");
    }
    if let Some(rule) = p.rule {
        qb.push(" AND event.rule = ");
        qb.push_bind(rule);
    }
    if let Some(source) = p.source.as_deref() {
        qb.push(" AND source.name = ");
        qb.push_bind(source);
    }
    if let Some(kind) = p.kind {
        qb.push(" AND what.kind = ");
        qb.push_bind(kind.code());
    }
    if let Some(query) = p.query.as_deref().map(str::trim).filter(|q| !q.is_empty()) {
        qb.push(" AND what.text LIKE ");
        qb.push_bind(format!("%{query}%"));
    }
    Ok(())
}

async fn events(app: &Arc<App>, p: EventsParams) -> Result<Page<EventRow>, RpcError> {
    const FROM: &str = " FROM event JOIN ip ON ip.id = event.ip JOIN what ON what.id = event.what \
                        JOIN source ON source.id = event.source";
    let mut qb = QueryBuilder::<Sqlite>::new(
        "SELECT event.hour, ip.addr, ip.country, what.kind, what.text, source.name, event.rule, event.count",
    );
    qb.push(FROM);
    events_where(&mut qb, &p)?;
    // All descending: the order of event_hour_order read backwards, so a page needs no sort.
    qb.push(" ORDER BY event.hour DESC, event.ip DESC, event.what DESC LIMIT ");
    qb.push_bind(limit(p.limit));
    qb.push(" OFFSET ");
    qb.push_bind(i64::from(p.offset));
    let rows = qb.build().fetch_all(&app.db.pool).await.map_err(internal)?;
    // Counting a large table exactly is slow: past 100 000 the count stops.
    let mut count = QueryBuilder::<Sqlite>::new("SELECT count(*) FROM (SELECT 1");
    count.push(FROM);
    events_where(&mut count, &p)?;
    count.push(" LIMIT 100000)");
    let total: i64 = count
        .build_query_scalar()
        .fetch_one(&app.db.pool)
        .await
        .map_err(internal)?;
    let rows = rows
        .iter()
        .filter_map(|row| {
            Some(EventRow {
                hour: row.try_get::<i64, _>("hour").ok()? * 3_600,
                ip: addr(row.try_get::<Vec<u8>, _>("addr").ok().as_deref())?.to_string(),
                country: row.try_get("country").ok()?,
                kind: Kind::from_code(row.try_get("kind").ok()?)?,
                what: row.try_get("text").ok()?,
                source: row.try_get("name").ok()?,
                rule: row.try_get("rule").ok()?,
                count: row.try_get("count").ok()?,
            })
        })
        .collect();
    Ok(Page { rows, total })
}

fn bans_where(qb: &mut QueryBuilder<Sqlite>, p: &BansParams, now: i64) -> Result<(), RpcError> {
    qb.push(" WHERE 1 = 1");
    if let Some(ip) = p.ip.as_deref().filter(|s| !s.is_empty()) {
        let ip: IpAddr = ip
            .trim()
            .parse()
            .map_err(|_| bad(format!("{ip:?} is not an address")))?;
        qb.push(" AND ban.ip = (SELECT id FROM ip WHERE addr = ");
        qb.push_bind(db::addr_bytes(barbican_common::net::canonical(ip)));
        qb.push(")");
    }
    if p.active {
        qb.push(" AND ban.lifted IS NULL AND (ban.until IS NULL OR ban.until > ");
        qb.push_bind(now);
        qb.push(")");
    }
    let Some(query) = p.query.as_deref().map(str::trim).filter(|q| !q.is_empty()) else {
        return Ok(());
    };
    if let Some((first, last)) = search_range(query) {
        qb.push(" AND length(ip.addr) = ");
        qb.push_bind(i64::try_from(first.len()).unwrap_or(0));
        qb.push(" AND ip.addr BETWEEN ");
        qb.push_bind(first);
        qb.push(" AND ");
        qb.push_bind(last);
    } else if query.len() == 2 && query.chars().all(|c| c.is_ascii_alphabetic()) {
        qb.push(" AND ip.country = ");
        qb.push_bind(query.to_ascii_uppercase());
    } else {
        qb.push(" AND ban.reason LIKE ");
        qb.push_bind(format!("%{query}%"));
    }
    Ok(())
}

async fn bans(app: &Arc<App>, p: BansParams) -> Result<Page<crate::api::Ban>, RpcError> {
    let now = now();
    let mut qb = QueryBuilder::<Sqlite>::new(BAN_COLUMNS);
    bans_where(&mut qb, &p, now)?;
    qb.push(" ORDER BY ban.id DESC LIMIT ");
    qb.push_bind(limit(p.limit));
    qb.push(" OFFSET ");
    qb.push_bind(i64::from(p.offset));
    let rows = qb.build().fetch_all(&app.db.pool).await.map_err(internal)?;
    let mut count =
        QueryBuilder::<Sqlite>::new("SELECT count(*) FROM ban LEFT JOIN ip ON ip.id = ban.ip");
    bans_where(&mut count, &p, now)?;
    let total: i64 = count
        .build_query_scalar()
        .fetch_one(&app.db.pool)
        .await
        .map_err(internal)?;
    let rows = rows.iter().map(ban_of_row).collect::<Result<Vec<_>, _>>()?;
    Ok(Page { rows, total })
}

async fn ban_create(app: &Arc<App>, p: BanCreateParams) -> Result<crate::api::Ban, RpcError> {
    let net = net(&p.net)?;
    let now = now();
    if p.secs.is_some_and(|s| s <= 0) {
        return Err(bad("a ban lasts a positive number of seconds"));
    }
    let until = p.secs.map(|s| now.saturating_add(s));
    let reason = if p.reason.trim().is_empty() {
        "By hand".to_owned()
    } else {
        p.reason.trim().to_owned()
    };
    let mut conn = app.db.pool.acquire().await.map_err(internal)?;
    // A single address is also recorded as an address, so it shows up with its history.
    let ip_id = if net.is_host() {
        let info = app.geo().lookup(net.addr());
        Some(
            db::ip_seen(
                &mut conn,
                &db::addr_bytes(net.addr()),
                now,
                info.country.as_deref(),
                info.asn.map(i64::from),
            )
            .await
            .map_err(internal)?,
        )
    } else {
        None
    };
    let id = db::ban_insert(&mut conn, &net, ip_id, None, &reason, now, until)
        .await
        .map_err(internal)?;
    let row = BanRow {
        id,
        net,
        ip: ip_id,
        rule: None,
        reason,
        created: now,
        until,
        lifted: None,
        lifted_by: None,
    };
    let country = app.geo().lookup(net.addr()).country;
    let ban = crate::api::ban(&row, net.is_host().then(|| net.addr()), country);
    if let Ok(mut state) = app.state.write() {
        state.bans.push(row);
    }
    app.publish_wake.notify_one();
    app.publish(Live::Ban { ban: ban.clone() });
    Ok(ban)
}

async fn ban_lift(app: &Arc<App>, id: i64) -> Result<(), RpcError> {
    if !db::ban_lift(&app.db.pool, id, now(), "ui")
        .await
        .map_err(internal)?
    {
        return Err(error(ErrorCode::NotFound, "no such ban in force"));
    }
    if let Ok(mut state) = app.state.write() {
        state.bans.retain(|b| b.id != id);
    }
    app.publish_wake.notify_one();
    app.publish(Live::Lift { id });
    Ok(())
}

fn entry(row: &EntryRow) -> Entry {
    Entry {
        id: row.id,
        net: row.net.to_string(),
        allow: row.allow,
        note: row.note.clone(),
        created: row.created,
        until: row.until,
    }
}

fn entries(app: &App) -> Vec<Entry> {
    app.state
        .read()
        .map(|s| s.entries.iter().map(entry).collect())
        .unwrap_or_default()
}

async fn entry_save(app: &Arc<App>, p: EntrySaveParams) -> Result<Entry, RpcError> {
    // Allowing a range everything is in would turn everything off; denying it would cut the host off.
    let net = net(&p.net)?;
    let now = now();
    if p.secs.is_some_and(|s| s <= 0) {
        return Err(bad("an entry lasts a positive number of seconds"));
    }
    let until = p.secs.map(|s| now.saturating_add(s));
    let id = db::entry_upsert(&app.db.pool, &net, p.allow, p.note.trim(), now, until)
        .await
        .map_err(internal)?;
    let row = EntryRow {
        id,
        net,
        allow: p.allow,
        note: p.note.trim().to_owned(),
        created: now,
        until,
    };
    if let Ok(mut state) = app.state.write() {
        state.entries.retain(|e| e.id != id);
        state.entries.push(row.clone());
    }
    rebuild_rules(app);
    app.publish_wake.notify_one();
    Ok(entry(&row))
}

async fn entry_delete(app: &Arc<App>, id: i64) -> Result<(), RpcError> {
    if !db::entry_delete(&app.db.pool, id).await.map_err(internal)? {
        return Err(error(ErrorCode::NotFound, "no such entry"));
    }
    if let Ok(mut state) = app.state.write() {
        state.entries.retain(|e| e.id != id);
    }
    rebuild_rules(app);
    app.publish_wake.notify_one();
    Ok(())
}

async fn trust_remove(app: &Arc<App>, text: &str) -> Result<(), RpcError> {
    let ip: IpAddr = text
        .trim()
        .parse()
        .map_err(|_| bad(format!("{text:?} is not an address")))?;
    let ip = barbican_common::net::canonical(ip);
    db::untrust(&app.db.pool, &db::addr_bytes(ip))
        .await
        .map_err(internal)?;
    if let Ok(mut state) = app.state.write() {
        state.trust.remove(&ip);
    }
    Ok(())
}

fn validate(rule: &Rule) -> Result<(), RpcError> {
    if rule.name.trim().is_empty() {
        return Err(bad("a rule needs a name"));
    }
    Compiled::new(rule.clone(), &[], &[])
        .map(|_| ())
        .map_err(|e| bad(e.to_string()))
}

async fn rule_save(app: &Arc<App>, mut rule: Rule) -> Result<Rule, RpcError> {
    validate(&rule)?;
    rule.name = rule.name.trim().to_owned();
    let id = rule.id;
    rule.id = 0;
    let definition = serde_json::to_string(&rule).map_err(internal)?;
    if id == 0 {
        if app
            .state
            .read()
            .is_ok_and(|s| s.rules.len() >= crate::rules::MAX_RULES)
        {
            return Err(bad(format!("at most {} rules", crate::rules::MAX_RULES)));
        }
        rule.id = db::rule_insert(&app.db.pool, &definition)
            .await
            .map_err(internal)?;
    } else {
        if !db::rule_update(&app.db.pool, id, &definition)
            .await
            .map_err(internal)?
        {
            return Err(error(ErrorCode::NotFound, "no such rule"));
        }
        rule.id = id;
    }
    if let Ok(mut state) = app.state.write() {
        match state.rules.iter_mut().find(|r| r.id == rule.id) {
            Some(existing) => *existing = rule.clone(),
            None => state.rules.push(rule.clone()),
        }
    }
    rebuild_rules(app);
    Ok(rule)
}

async fn rule_delete(app: &Arc<App>, id: i64) -> Result<(), RpcError> {
    if !db::rule_delete(&app.db.pool, id).await.map_err(internal)? {
        return Err(error(ErrorCode::NotFound, "no such rule"));
    }
    if let Ok(mut state) = app.state.write() {
        state.rules.retain(|r| r.id != id);
    }
    rebuild_rules(app);
    Ok(())
}

async fn rules_order(app: &Arc<App>, ids: &[i64]) -> Result<(), RpcError> {
    db::rules_order(&app.db.pool, ids).await.map_err(internal)?;
    if let Ok(mut state) = app.state.write() {
        state
            .rules
            .sort_by_key(|r| ids.iter().position(|i| *i == r.id).unwrap_or(usize::MAX));
    }
    rebuild_rules(app);
    Ok(())
}

async fn policy_update(app: &Arc<App>, mut policy: Policy) -> Result<Policy, RpcError> {
    let code = |c: &mut String| {
        *c = c.trim().to_ascii_uppercase();
        c.len() == 2 && c.chars().all(|x| x.is_ascii_uppercase())
    };
    for c in &mut policy.blocked_countries {
        if !code(c) {
            return Err(bad(format!("{c:?} is not a country code")));
        }
    }
    for c in &mut policy.blocked_continents {
        *c = c.trim().to_ascii_uppercase();
        if !crate::geo::is_area(c) {
            let codes: Vec<&str> = crate::geo::CONTINENTS
                .into_iter()
                .chain(crate::geo::REGIONS.iter().map(|(code, _)| *code))
                .collect();
            return Err(bad(format!(
                "{c:?} is not a continent or region code ({})",
                codes.join(", ")
            )));
        }
    }
    if policy.asn_lengths.iter().any(|l| l.asn == 0)
        || policy.list_lengths.iter().any(|l| l.list.trim().is_empty())
    {
        return Err(bad("an ASN length needs a number, a list length a list"));
    }
    for l in &mut policy.country_lengths {
        if !code(&mut l.country) {
            return Err(bad(format!("{:?} is not a country code", l.country)));
        }
    }
    policy.blocked_countries.sort();
    policy.blocked_countries.dedup();
    policy.blocked_continents.sort();
    policy.blocked_continents.dedup();
    if policy.ban_secs == 0
        || policy.max_ban_secs == 0
        || policy.trust_secs == 0
        || policy.retention_days == 0
    {
        return Err(bad("lengths must be positive"));
    }
    // Only data lists in use cap bans: a cap on another list wouldn't do anything.
    if let Ok(s) = app.state.read() {
        policy.list_lengths.retain(|l| {
            s.feeds
                .iter()
                .any(|f| f.def.name == l.list && f.def.enabled && !f.def.block && !f.def.allow)
        });
    }
    let json = serde_json::to_string(&policy).map_err(internal)?;
    db::set_setting(&app.db.pool, crate::run::POLICY, &json)
        .await
        .map_err(internal)?;
    let countries_changed = app.state.write().is_ok_and(|mut s| {
        let changed = s.policy.blocked_countries != policy.blocked_countries
            || s.policy.blocked_continents != policy.blocked_continents;
        s.policy = policy.clone();
        changed
    });
    if countries_changed {
        app.countries_wake.notify_one();
    }
    Ok(policy)
}

async fn coverage(app: &App, p: CoverageParams) -> Result<BlockCoverage, RpcError> {
    if p.countries.len() + p.continents.len() > 300 {
        return Err(bad("too many countries and continents"));
    }
    // IPv6 counts only when an edge blocks it.
    let ipv6 = app.ipv6_lists.load(std::sync::atomic::Ordering::SeqCst);
    let geo = app.geo();
    // The first question may make the summary it is answered from (a fifth of a second).
    let coverage =
        tokio::task::spawn_blocking(move || geo.coverage(&p.countries, &p.continents, ipv6))
            .await
            .map_err(internal)?;
    let Some(c) = coverage else {
        return Ok(BlockCoverage {
            available: false,
            ipv6,
            countries: Vec::new(),
            continents: Vec::new(),
            total: crate::api::Extent::default(),
            known: crate::api::Extent::default(),
        });
    };
    Ok(BlockCoverage {
        available: true,
        ipv6,
        countries: c
            .countries
            .into_iter()
            .map(|(code, continent, extent)| PlaceExtent {
                regions: crate::geo::regions_of(&code),
                code,
                continent,
                extent: extent.into(),
            })
            .collect(),
        continents: c
            .continents
            .into_iter()
            .map(|(code, extent)| PlaceExtent {
                code,
                continent: None,
                regions: Vec::new(),
                extent: extent.into(),
            })
            .collect(),
        total: c.total.into(),
        known: c.known.into(),
    })
}

fn geo_status(app: &App) -> GeoStatus {
    let geo = app.geo();
    let updates = app
        .geo_updates
        .lock()
        .map(|u| u.clone())
        .unwrap_or_default();
    let download = app.config.geoip.download;
    let max_age = i64::try_from(crate::geo::MAX_AGE.as_secs()).unwrap_or(i64::MAX);
    let database = |path: Option<&std::path::Path>, info: Option<crate::geo::DbInfo>, error| {
        let written = path.and_then(crate::geo::written);
        GeoDatabase {
            path: path.map(|p| p.display().to_string()),
            kind: info.as_ref().map(|i| i.kind.clone()),
            description: info.as_ref().and_then(|i| i.description.clone()),
            built: info.map(|i| i.built),
            written,
            due: (download && path.is_some()).then(|| written.map_or_else(now, |w| w + max_age)),
            error,
        }
    };
    let check = i64::try_from(crate::geo::CHECK_EVERY.as_secs()).unwrap_or(i64::MAX);
    GeoStatus {
        download,
        checked: updates.checked,
        next_check: updates.checked.filter(|_| download).map(|c| c + check),
        max_age,
        country: database(
            app.config.geoip.country.as_deref(),
            geo.country_info(),
            updates.country_error,
        ),
        asn: database(
            app.config.geoip.asn.as_deref(),
            geo.asn_info(),
            updates.asn_error,
        ),
    }
}

fn feed(f: &StateFeed) -> Feed {
    let mut def = f.def.clone();
    // The password stays on the server.
    if def.password.is_some() {
        def.password = Some(String::new());
    }
    Feed {
        def,
        fetched: f.fetched,
        succeeded: f.succeeded,
        changed: f.changed,
        next: crate::run::feed_due(f).map(|due| due.max(now())),
        count: i64::try_from(f.loaded.entries).unwrap_or(0),
        extent: crate::geo::Extent::of(&f.loaded.nets).into(),
        error: f.error.clone(),
        failures: f.failures,
        covered_by: None,
        covered_all: false,
    }
}

/// For each feed, another feed of the same use that holds 95% or more of its addresses (by IPv4 addresses, or IPv6
/// space for a list without IPv4).
fn covered_by(
    feeds: &[(i64, crate::feeds::Use, Arc<NetSet>, String)],
) -> Vec<Option<(String, bool)>> {
    let sizes: Vec<(u64, u128)> = feeds.iter().map(|(_, _, set, _)| set.size()).collect();
    feeds
        .iter()
        .zip(&sizes)
        .map(|((id, use_, set, _), &(v4, v6))| {
            if *use_ == crate::feeds::Use::Off || (v4 == 0 && v6 == 0) {
                return None;
            }
            feeds
                .iter()
                .filter(|(other, u, _, _)| other != id && u == use_)
                .filter_map(|(_, _, other, name)| {
                    let (s4, s6) = set.shared(other);
                    let covered = if v4 > 0 {
                        s4 >= v4 - v4 / 20
                    } else {
                        s6 >= v6 - v6 / 20
                    };
                    covered.then_some((s4, s6, name))
                })
                .max_by_key(|(s4, s6, _)| (*s4, *s6))
                // Measured as the overlap is shown: by IPv4 addresses when the list has some.
                .map(|(s4, s6, name)| (name.clone(), if v4 > 0 { s4 == v4 } else { s6 == v6 }))
        })
        .collect()
}

fn feeds(app: &App) -> Vec<Feed> {
    let Ok((mut shown, sets)) = app.state.read().map(|s| {
        let shown: Vec<Feed> = s.feeds.iter().map(feed).collect();
        let sets: Vec<_> = s
            .feeds
            .iter()
            .map(|f| {
                let use_ = if f.def.content == Content::Agents {
                    crate::feeds::Use::Off
                } else {
                    f.def.use_()
                };
                (
                    f.def.id,
                    use_,
                    Arc::clone(&f.effect.listed),
                    f.def.name.clone(),
                )
            })
            .collect();
        (shown, sets)
    }) else {
        return Vec::new();
    };
    for (f, covered) in shown.iter_mut().zip(covered_by(&sets)) {
        if let Some((name, all)) = covered {
            f.covered_by = Some(name);
            f.covered_all = all;
        }
    }
    shown
}

async fn feed_save(app: &Arc<App>, def: FeedDef) -> Result<Feed, RpcError> {
    let saved = save_feed(app, def).await?;
    prune_list_caps(app).await?;
    rebuild_rules(app);
    refresh_lists(app);
    app.feeds_wake.notify_one();
    Ok(saved)
}

/// Removes, then saves, feeds; the rules and lists are rebuilt once, after all of them.
async fn feeds_apply(app: &Arc<App>, p: FeedsApplyParams) -> Result<Vec<Feed>, RpcError> {
    let mut result = Ok(());
    for id in p.delete {
        if let Err(e) = delete_feed(app, id).await {
            result = Err(e);
            break;
        }
    }
    if result.is_ok() {
        for def in p.save {
            if let Err(e) = save_feed(app, def).await {
                result = Err(e);
                break;
            }
        }
    }
    prune_list_caps(app).await?;
    rebuild_rules(app);
    refresh_lists(app);
    app.feeds_wake.notify_one();
    result.map(|()| feeds(app))
}

/// Drops the caps of lists that are no longer data lists in use ([`crate::state::State::prune_list_caps`]),
/// and saves the policy if any was. Also saves a cap a renamed list took along.
async fn prune_list_caps(app: &Arc<App>) -> Result<(), RpcError> {
    let json = {
        let mut state = app.state.write().map_err(internal)?;
        state.prune_list_caps();
        serde_json::to_string(&state.policy).map_err(internal)?
    };
    let stored = db::setting(&app.db.pool, crate::run::POLICY)
        .await
        .map_err(internal)?;
    if stored.as_deref() != Some(json.as_str()) {
        db::set_setting(&app.db.pool, crate::run::POLICY, &json)
            .await
            .map_err(internal)?;
    }
    Ok(())
}

/// Saves a feed, without rebuilding the rules and lists.
async fn save_feed(app: &Arc<App>, mut def: FeedDef) -> Result<Feed, RpcError> {
    def.name = def.name.trim().to_owned();
    if def.name.is_empty() {
        return Err(bad("a feed needs a name"));
    }
    let url = reqwest::Url::parse(def.url.trim()).map_err(|e| bad(format!("the URL: {e}")))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(bad("the URL must be http or https"));
    }
    def.url = url.to_string();
    if def.block && def.allow {
        return Err(bad(
            "a feed either blocks or allows what it lists, not both",
        ));
    }
    if def.content == Content::Agents && (def.block || def.allow) {
        return Err(bad(
            "a list of user agents is for rules only: it can't block or allow addresses",
        ));
    }
    if def.content != Content::Networks {
        def.networks.clear();
    }
    def.networks.sort_by_key(|n| n.asn);
    def.networks.dedup_by_key(|n| n.asn);
    def.select = def
        .select
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    if def.select.as_deref().is_some_and(|s| !s.starts_with('/')) {
        return Err(bad(
            "a JSON pointer starts with /, e.g. /services/Googlebot",
        ));
    }
    def.refresh_secs = def.refresh_secs.max(crate::run::FEED_MIN_REFRESH);
    let previous = app.state.read().ok().and_then(|s| {
        s.feeds
            .iter()
            .find(|f| f.def.id == def.id)
            .map(|f| f.def.clone())
    });
    if app.state.read().is_ok_and(|s| {
        s.feeds
            .iter()
            .any(|f| f.def.name == def.name && f.def.id != def.id)
    }) {
        return Err(bad(format!("a feed is named {:?} already", def.name)));
    }
    // An empty password from the UI keeps the stored one.
    if def.password.as_deref() == Some("") {
        def.password = previous.as_ref().and_then(|p| p.password.clone());
    }
    let id = def.id;
    def.id = 0;
    let definition = serde_json::to_string(&def).map_err(internal)?;
    // The same list read the same way: its copy stays.
    let same_source = previous.as_ref().is_some_and(|p| {
        p.url == def.url
            && p.username == def.username
            && p.content == def.content
            && p.select == def.select
    });
    if id == 0 {
        def.id = db::feed_insert(&app.db.pool, &definition)
            .await
            .map_err(internal)?;
    } else {
        if previous.is_none()
            || !db::feed_update(&app.db.pool, id, &definition, same_source)
                .await
                .map_err(internal)?
        {
            return Err(error(ErrorCode::NotFound, "no such feed"));
        }
        def.id = id;
    }
    let mut state = app.state.write().map_err(internal)?;
    // A cap on the list's bans goes with its name.
    if let Some(old) = previous.as_ref().filter(|p| p.name != def.name) {
        for l in &mut state.policy.list_lengths {
            if l.list == old.name {
                l.list.clone_from(&def.name);
            }
        }
    }
    if let Some(existing) = state.feeds.iter_mut().find(|f| f.def.id == def.id) {
        if same_source {
            existing.def = def;
        } else {
            *existing = StateFeed::new(def);
        }
        existing.refresh();
        Ok(feed(existing))
    } else {
        let new = StateFeed::new(def);
        let shown = feed(&new);
        state.feeds.push(new);
        Ok(shown)
    }
}

/// The networks of a list of networks, with their size, largest first.
fn feed_networks(app: &App, id: i64) -> Result<Vec<FeedNetworkRow>, RpcError> {
    let loaded = app
        .state
        .read()
        .map_err(internal)?
        .feeds
        .iter()
        .find(|f| f.def.id == id)
        .map(|f| Arc::clone(&f.loaded))
        .ok_or_else(|| error(ErrorCode::NotFound, "no such feed"))?;
    let geo = app.geo();
    let mut rows: Vec<FeedNetworkRow> = loaded
        .networks
        .iter()
        .map(|n| FeedNetworkRow {
            asn: n.asn,
            name: n.name.clone().or_else(|| {
                n.nets
                    .first()
                    .and_then(|net| geo.lookup(net.addr()).as_name)
            }),
            extent: crate::geo::Extent::of(&n.nets).into(),
        })
        .collect();
    rows.sort_by(|a, b| {
        (b.extent.v4_addresses, b.extent.v6_networks)
            .cmp(&(a.extent.v4_addresses, a.extent.v6_networks))
    });
    Ok(rows)
}

/// How much of a list the other lists (of addresses or networks, that are on) hold too.
fn feed_overlap(app: &App, id: i64) -> Result<FeedOverlap, RpcError> {
    // IPv6 space counted in /48 networks, as extents are.
    let v6 = |n: u128| u64::try_from(n >> 80).unwrap_or(u64::MAX);
    let (this, others) = {
        let state = app.state.read().map_err(internal)?;
        let this = state
            .feeds
            .iter()
            .find(|f| f.def.id == id)
            .ok_or_else(|| error(ErrorCode::NotFound, "no such feed"))?;
        // A list that is off is compared as it would be when on.
        let this = if this.def.enabled {
            Arc::clone(&this.effect.listed)
        } else {
            Arc::clone(&this.loaded.set)
        };
        let others: Vec<(i64, String, Arc<NetSet>)> = state
            .feeds
            .iter()
            .filter(|f| f.def.id != id && f.def.enabled && f.def.content != Content::Agents)
            .map(|f| (f.def.id, f.def.name.clone(), Arc::clone(&f.effect.listed)))
            .collect();
        (this, others)
    };
    let (v4, v6_all) = this.size();
    let mut union = Vec::new();
    let mut with = Vec::new();
    for (other_id, name, set) in &others {
        let (s4, s6) = this.shared(set);
        if s4 == 0 && s6 == 0 {
            continue;
        }
        let (o4, o6) = set.size();
        with.push(OverlapWith {
            id: *other_id,
            name: name.clone(),
            v4: s4,
            v6: v6(s6),
            other_v4: o4,
            other_v6: v6(o6),
        });
        union.push(Arc::clone(set));
    }
    // What none of the others holds: the list less their union.
    let (covered4, covered6) = this.shared(&NetSet::union(&union));
    with.sort_by_key(|w| std::cmp::Reverse((w.v4, w.v6)));
    Ok(FeedOverlap {
        v4,
        v6: v6(v6_all),
        unique_v4: v4 - covered4.min(v4),
        unique_v6: v6(v6_all.saturating_sub(covered6)),
        others: with,
    })
}

async fn feed_delete(app: &Arc<App>, id: i64) -> Result<(), RpcError> {
    delete_feed(app, id).await?;
    prune_list_caps(app).await?;
    rebuild_rules(app);
    refresh_lists(app);
    Ok(())
}

async fn delete_feed(app: &Arc<App>, id: i64) -> Result<(), RpcError> {
    if !db::feed_delete(&app.db.pool, id).await.map_err(internal)? {
        return Err(error(ErrorCode::NotFound, "no such feed"));
    }
    if let Ok(mut state) = app.state.write() {
        state.feeds.retain(|f| f.def.id != id);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A list 95% or more in another used the same way is covered by it; wholly, or almost.
    #[test]
    fn covered_wholly_or_almost() {
        use crate::feeds::Use;
        use barbican_common::net::{Net, NetSet};
        let set = |nets: &[&str]| {
            let nets: Vec<Net> = nets.iter().map(|n| n.parse().unwrap()).collect();
            Arc::new(NetSet::new(&nets))
        };
        let wide = set(&["198.51.100.0/24"]);
        let part = set(&["198.51.100.128/25"]);
        // 100 of 102 addresses (98%) in the wide one.
        let almost = set(&[
            "198.51.100.0/26",
            "198.51.100.64/27",
            "198.51.100.96/30",
            "203.0.113.0/31",
        ]);
        let feeds = [
            (1, Use::Block, wide, "wide".to_owned()),
            (2, Use::Block, part, "part".to_owned()),
            (3, Use::Block, almost, "almost".to_owned()),
            (4, Use::Data, set(&["198.51.100.0/28"]), "data".to_owned()),
            // All its IPv4 addresses in the wide one, its IPv6 networks in none: compared by IPv4, all of it.
            (
                5,
                Use::Block,
                set(&["198.51.100.104/29", "2001:db8::/48"]),
                "mixed".to_owned(),
            ),
        ];
        let covered = covered_by(&feeds);
        assert_eq!(covered[0], None);
        assert_eq!(covered[1], Some(("wide".to_owned(), true)));
        assert_eq!(covered[2], Some(("wide".to_owned(), false)));
        // Used differently: not compared.
        assert_eq!(covered[3], None);
        assert_eq!(covered[4], Some(("wide".to_owned(), true)));
    }

    #[test]
    fn event_sums() {
        let since = 1_000 * 86_400;
        let today = since + 29 * 86_400;
        let hour = |day: i64, h: i64| (since + day * 86_400) / 3_600 + h;
        let rows = [
            (hour(0, 0), 1, 2),
            (hour(0, 23), 0, 3),
            (hour(1, 5), 2, 7),
            (hour(29, 1), 1, 4),
            (hour(29, 2), 0, 1),
            // Past the 30 days: counted in no day, but in its rule.
            (hour(30, 0), 2, 1),
        ];
        let sums = EventSums::of(&rows, since, today);
        assert_eq!(&sums.days[..2], &[5, 7]);
        assert_eq!(sums.days[29], 5);
        assert_eq!(sums.days.iter().sum::<i64>(), 17);
        assert_eq!(sums.rules, vec![(2, 8), (1, 6)]);
        assert_eq!(sums.today, 6);
    }

    #[test]
    fn search_ranges() {
        let (a, b) = search_range("203.0.113").unwrap();
        assert_eq!((a, b), (vec![203, 0, 113, 0], vec![203, 0, 113, 255]));
        let (a, b) = search_range("198.51.100.7").unwrap();
        assert_eq!(a, b);
        assert_eq!(search_range("2001:db8::/32").unwrap().0.len(), 16);
        assert!(search_range("DE").is_none());
        assert!(search_range("hosting").is_none());
        assert!(search_range("300.1").is_none());
    }
}
