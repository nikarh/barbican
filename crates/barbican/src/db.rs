//! The SQLite database: addresses, what they did, decisions, lists, rules and settings.

use std::collections::HashMap;
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use barbican_common::net::Net;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{SqliteConnection, SqlitePool};

pub type Error = sqlx::Error;

#[derive(Debug, Clone)]
pub struct Db {
    pub pool: SqlitePool,
}

/// A ban in the database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BanRow {
    pub id: i64,
    pub net: Net,
    pub ip: Option<i64>,
    pub rule: Option<i64>,
    pub reason: String,
    pub created: i64,
    pub until: Option<i64>,
    pub lifted: Option<i64>,
    pub lifted_by: Option<String>,
}

/// An allow or deny entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryRow {
    pub id: i64,
    pub net: Net,
    pub allow: bool,
    pub note: String,
    pub created: i64,
    pub until: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustRow {
    pub addr: Net,
    pub user: String,
    pub since: i64,
    pub until: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedRow {
    pub id: i64,
    pub definition: String,
    pub fetched: Option<i64>,
    pub succeeded: Option<i64>,
    pub changed: Option<i64>,
    pub count: Option<i64>,
    pub error: Option<String>,
    pub etag: Option<String>,
    pub data: Option<String>,
}

fn net(bytes: &[u8]) -> Result<Net, Error> {
    Net::from_bytes(bytes).ok_or_else(|| Error::Decode("an address of the wrong length".into()))
}

/// The address bytes the `ip` table stores: 4 or 16, no prefix length.
#[must_use]
pub fn addr_bytes(ip: std::net::IpAddr) -> Vec<u8> {
    match barbican_common::net::canonical(ip) {
        std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
        std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

/// An address from the `ip` table's bytes.
#[must_use]
pub fn addr_from_bytes(bytes: &[u8]) -> Option<std::net::IpAddr> {
    match bytes.len() {
        4 => <[u8; 4]>::try_from(bytes).ok().map(std::net::IpAddr::from),
        16 => <[u8; 16]>::try_from(bytes).ok().map(std::net::IpAddr::from),
        _ => None,
    }
}

impl Db {
    /// Opens (and creates or migrates) the database.
    pub async fn open(path: &Path) -> Result<Self, Error> {
        if let Some(dir) = path.parent()
            && !dir.as_os_str().is_empty()
        {
            std::fs::create_dir_all(dir).map_err(Error::Io)?;
        }
        let options = SqliteConnectOptions::from_str("sqlite://")?
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .foreign_keys(true)
            .busy_timeout(Duration::from_secs(10));
        // temp_store stays the default: the sorts of GROUP BY and ORDER BY over many events spill to temporary
        // files. Kept in memory (temp_store = MEMORY), the memory SQLite frees after them stays with the process:
        // hundreds of MB with a million events and the overview refreshed every 15 seconds.
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(options)
            .await?;
        sqlx::migrate!().run(&pool).await?;
        Ok(Self { pool })
    }

    /// An in-memory database, for tests and `barbican replay`.
    pub async fn memory_db() -> Result<Self, Error> {
        let options = SqliteConnectOptions::from_str("sqlite::memory:")?.foreign_keys(true);
        // One connection: each connection to :memory: is a database of its own.
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await?;
        sqlx::migrate!().run(&pool).await?;
        Ok(Self { pool })
    }

    #[cfg(test)]
    pub async fn memory() -> Self {
        Self::memory_db().await.unwrap()
    }
}

// --- Addresses and events ---------------------------------------------------------------------------------------

/// How many bans there are, lifted and run out ones included.
pub async fn bans_count(pool: &SqlitePool) -> Result<i64, Error> {
    let row = sqlx::query!("SELECT count(*) AS n FROM ban")
        .fetch_one(pool)
        .await?;
    Ok(row.n)
}

/// Adds an address, or counts one more hit of it. Returns its id.
pub async fn ip_seen(
    conn: &mut SqliteConnection,
    addr: &[u8],
    now: i64,
    country: Option<&str>,
    asn: Option<i64>,
) -> Result<i64, Error> {
    let row = sqlx::query!(
        "INSERT INTO ip (addr, country, asn, first_seen, last_seen, hits) VALUES (?, ?, ?, ?, ?, 1)
         ON CONFLICT (addr) DO UPDATE SET last_seen = max(last_seen, excluded.last_seen), hits = hits + 1,
             country = coalesce(excluded.country, country), asn = coalesce(excluded.asn, asn)
         RETURNING id",
        addr,
        country,
        asn,
        now,
        now
    )
    .fetch_one(&mut *conn)
    .await?;
    Ok(row.id)
}

/// Rows as a JSON array of arrays of integers, for a statement that reads them with `json_each`: one statement for
/// many rows, instead of one each (each is a round trip to the database's thread).
fn json_rows<const N: usize>(rows: impl IntoIterator<Item = [i64; N]>) -> String {
    use std::fmt::Write as _;
    let mut json = String::from("[");
    for row in rows {
        if json.len() > 1 {
            json.push(',');
        }
        json.push('[');
        for (i, value) in row.iter().enumerate() {
            if i > 0 {
                json.push(',');
            }
            let _ = write!(json, "{value}");
        }
        json.push(']');
    }
    json.push(']');
    json
}

/// Hits of an address not counted in the database yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hits {
    pub count: i64,
    pub last_seen: i64,
}

/// Counts more hits of addresses, by their id. One statement updates them all, and SQLite updates a row once in it
/// however many of its rows match: an id given twice would count only one of its hits. Keyed by id, they can't be.
pub async fn ip_hits(conn: &mut SqliteConnection, hits: &HashMap<i64, Hits>) -> Result<(), Error> {
    let rows = json_rows(
        hits.iter()
            .filter(|(_, h)| h.count > 0)
            .map(|(id, h)| [*id, h.count, h.last_seen]),
    );
    if rows.len() <= 2 {
        return Ok(());
    }
    sqlx::query!(
        "UPDATE ip SET hits = hits + (r.value ->> 1), last_seen = max(last_seen, r.value ->> 2)
         FROM json_each(?) AS r WHERE ip.id = r.value ->> 0",
        rows
    )
    .execute(&mut *conn)
    .await?;
    Ok(())
}

pub async fn asn_name(conn: &mut SqliteConnection, number: i64, name: &str) -> Result<(), Error> {
    sqlx::query!(
        "INSERT INTO asn (number, name) VALUES (?, ?) ON CONFLICT (number) DO UPDATE SET name = excluded.name
         WHERE name != excluded.name",
        number,
        name
    )
    .execute(&mut *conn)
    .await?;
    Ok(())
}

pub async fn what_id(conn: &mut SqliteConnection, kind: i64, text: &str) -> Result<i64, Error> {
    let row = sqlx::query!(
        "INSERT INTO what (kind, text) VALUES (?, ?) ON CONFLICT (kind, text) DO UPDATE SET kind = excluded.kind
         RETURNING id",
        kind,
        text
    )
    .fetch_one(&mut *conn)
    .await?;
    Ok(row.id)
}

pub async fn source_id(conn: &mut SqliteConnection, name: &str) -> Result<i64, Error> {
    let row = sqlx::query!(
        "INSERT INTO source (name) VALUES (?) ON CONFLICT (name) DO UPDATE SET name = excluded.name RETURNING id",
        name
    )
    .fetch_one(&mut *conn)
    .await?;
    Ok(row.id)
}

/// Counts events: `(ip, hour, rule, source, what, count)`.
pub async fn events_add(
    conn: &mut SqliteConnection,
    rows: impl IntoIterator<Item = [i64; 6]>,
) -> Result<(), Error> {
    let rows = json_rows(rows);
    if rows.len() <= 2 {
        return Ok(());
    }
    // `WHERE true`: without it, SQLite would read ON CONFLICT as part of the join.
    sqlx::query!(
        "INSERT INTO event (ip, hour, rule, source, what, count)
         SELECT r.value ->> 0, r.value ->> 1, r.value ->> 2, r.value ->> 3, r.value ->> 4, r.value ->> 5
         FROM json_each(?) AS r WHERE true
         ON CONFLICT (ip, hour, rule, source, what) DO UPDATE SET count = count + excluded.count",
        rows
    )
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Deletes events from before `hour`, and the addresses and texts nothing refers to any more.
///
/// With `everything`, it looks for those among all of them; otherwise only among the ones the deleted events had:
/// going through every address and text holds the write lock for seconds once the database is out of the page cache.
/// Something else can leave an address unreferenced too (trust that ends after its events are gone), so the hub
/// looks through everything once when it starts.
pub async fn prune(pool: &SqlitePool, hour: i64, everything: bool) -> Result<u64, Error> {
    use futures_util::TryStreamExt as _;
    let mut tx = pool.begin().await?;
    let mut events = 0;
    let mut ips = std::collections::BTreeSet::new();
    let mut whats = std::collections::BTreeSet::new();
    {
        let mut deleted = sqlx::query!("DELETE FROM event WHERE hour < ? RETURNING ip, what", hour)
            .fetch(&mut *tx);
        while let Some(row) = deleted.try_next().await? {
            events += 1;
            ips.insert(row.ip);
            whats.insert(row.what);
        }
    }
    if events == 0 && !everything {
        return Ok(0);
    }
    if everything {
        sqlx::query!(
            "DELETE FROM ip WHERE NOT EXISTS (SELECT 1 FROM event WHERE event.ip = ip.id)
               AND NOT EXISTS (SELECT 1 FROM ban WHERE ban.ip = ip.id)
               AND NOT EXISTS (SELECT 1 FROM trust WHERE trust.ip = ip.id)"
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query!(
            "DELETE FROM what WHERE NOT EXISTS (SELECT 1 FROM event WHERE event.what = what.id)"
        )
        .execute(&mut *tx)
        .await?;
    } else {
        let ips = serde_json::to_string(&ips).map_err(|e| Error::Decode(e.into()))?;
        let whats = serde_json::to_string(&whats).map_err(|e| Error::Decode(e.into()))?;
        sqlx::query!(
            "DELETE FROM ip WHERE id IN (SELECT value FROM json_each(?))
               AND NOT EXISTS (SELECT 1 FROM event WHERE event.ip = ip.id)
               AND NOT EXISTS (SELECT 1 FROM ban WHERE ban.ip = ip.id)
               AND NOT EXISTS (SELECT 1 FROM trust WHERE trust.ip = ip.id)",
            ips
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query!(
            "DELETE FROM what WHERE id IN (SELECT value FROM json_each(?))
               AND NOT EXISTS (SELECT 1 FROM event WHERE event.what = what.id)",
            whats
        )
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(events)
}

// --- Bans -------------------------------------------------------------------------------------------------------

pub async fn ban_insert(
    conn: &mut SqliteConnection,
    net: &Net,
    ip: Option<i64>,
    rule: Option<i64>,
    reason: &str,
    created: i64,
    until: Option<i64>,
) -> Result<i64, Error> {
    let bytes = net.to_bytes();
    let row = sqlx::query!(
        "INSERT INTO ban (net, ip, rule, reason, created, until) VALUES (?, ?, ?, ?, ?, ?) RETURNING id",
        bytes,
        ip,
        rule,
        reason,
        created,
        until
    )
    .fetch_one(&mut *conn)
    .await?;
    Ok(row.id)
}

/// Bans not lifted and not run out at `now`.
pub async fn bans_active(pool: &SqlitePool, now: i64) -> Result<Vec<BanRow>, Error> {
    let rows = sqlx::query!(
        "SELECT id, net, ip, rule, reason, created, until, lifted, lifted_by FROM ban
         WHERE lifted IS NULL AND (until IS NULL OR until > ?) ORDER BY id",
        now
    )
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|r| {
            Ok(BanRow {
                id: r.id,
                net: net(&r.net)?,
                ip: r.ip,
                rule: r.rule,
                reason: r.reason,
                created: r.created,
                until: r.until,
                lifted: r.lifted,
                lifted_by: r.lifted_by,
            })
        })
        .collect()
}

/// Lifts a ban before its time. Returns whether there was an active one.
pub async fn ban_lift(pool: &SqlitePool, id: i64, now: i64, by: &str) -> Result<bool, Error> {
    let done = sqlx::query!(
        "UPDATE ban SET lifted = ?, lifted_by = ? WHERE id = ? AND lifted IS NULL",
        now,
        by,
        id
    )
    .execute(pool)
    .await?;
    Ok(done.rows_affected() > 0)
}

/// How many bans an address has had.
pub async fn bans_of(conn: &mut SqliteConnection, ip: i64) -> Result<i64, Error> {
    let row = sqlx::query!("SELECT count(*) AS n FROM ban WHERE ip = ?", ip)
        .fetch_one(&mut *conn)
        .await?;
    Ok(row.n)
}

// --- Allow and deny lists ---------------------------------------------------------------------------------------

pub async fn entries(pool: &SqlitePool) -> Result<Vec<EntryRow>, Error> {
    let rows = sqlx::query!("SELECT id, net, kind, note, created, until FROM entry ORDER BY id")
        .fetch_all(pool)
        .await?;
    rows.into_iter()
        .map(|r| {
            Ok(EntryRow {
                id: r.id,
                net: net(&r.net)?,
                allow: r.kind == "allow",
                note: r.note,
                created: r.created,
                until: r.until,
            })
        })
        .collect()
}

/// Adds an entry, or replaces the note and time of the same one.
pub async fn entry_upsert(
    pool: &SqlitePool,
    net: &Net,
    allow: bool,
    note: &str,
    created: i64,
    until: Option<i64>,
) -> Result<i64, Error> {
    let bytes = net.to_bytes();
    let kind = if allow { "allow" } else { "deny" };
    let row = sqlx::query!(
        "INSERT INTO entry (net, kind, note, created, until) VALUES (?, ?, ?, ?, ?)
         ON CONFLICT (net, kind) DO UPDATE SET note = excluded.note, until = excluded.until RETURNING id",
        bytes,
        kind,
        note,
        created,
        until
    )
    .fetch_one(pool)
    .await?;
    Ok(row.id)
}

pub async fn entry_delete(pool: &SqlitePool, id: i64) -> Result<bool, Error> {
    let done = sqlx::query!("DELETE FROM entry WHERE id = ?", id)
        .execute(pool)
        .await?;
    Ok(done.rows_affected() > 0)
}

// --- Trust ------------------------------------------------------------------------------------------------------

pub async fn trust(
    conn: &mut SqliteConnection,
    ip: i64,
    user: &str,
    now: i64,
    until: i64,
) -> Result<(), Error> {
    sqlx::query!(
        "INSERT INTO trust (ip, user, since, until) VALUES (?, ?, ?, ?)
         ON CONFLICT (ip) DO UPDATE SET user = excluded.user, until = max(until, excluded.until)",
        ip,
        user,
        now,
        until
    )
    .execute(&mut *conn)
    .await?;
    Ok(())
}

pub async fn trusted(pool: &SqlitePool, now: i64) -> Result<Vec<TrustRow>, Error> {
    let rows = sqlx::query!(
        "SELECT ip.addr, trust.user, trust.since, trust.until FROM trust JOIN ip ON ip.id = trust.ip
         WHERE trust.until > ?",
        now
    )
    .fetch_all(pool)
    .await?;
    rows.into_iter()
        .map(|r| {
            let addr = addr_from_bytes(&r.addr)
                .ok_or_else(|| Error::Decode("an address of the wrong length".into()))?;
            Ok(TrustRow {
                addr: Net::host(addr),
                user: r.user,
                since: r.since,
                until: r.until,
            })
        })
        .collect()
}

pub async fn untrust(pool: &SqlitePool, addr: &[u8]) -> Result<bool, Error> {
    let done = sqlx::query!(
        "DELETE FROM trust WHERE ip = (SELECT id FROM ip WHERE addr = ?)",
        addr
    )
    .execute(pool)
    .await?;
    Ok(done.rows_affected() > 0)
}

// --- Rules, settings, cursors -----------------------------------------------------------------------------------

/// `(id, definition)` in order.
pub async fn rules(pool: &SqlitePool) -> Result<Vec<(i64, String)>, Error> {
    let rows = sqlx::query!("SELECT id, definition FROM rule ORDER BY position, id")
        .fetch_all(pool)
        .await?;
    Ok(rows.into_iter().map(|r| (r.id, r.definition)).collect())
}

pub async fn rule_insert(pool: &SqlitePool, definition: &str) -> Result<i64, Error> {
    let row = sqlx::query!(
        "INSERT INTO rule (position, definition) VALUES ((SELECT coalesce(max(position), 0) + 1 FROM rule), ?)
         RETURNING id",
        definition
    )
    .fetch_one(pool)
    .await?;
    Ok(row.id)
}

pub async fn rule_update(pool: &SqlitePool, id: i64, definition: &str) -> Result<bool, Error> {
    let done = sqlx::query!(
        "UPDATE rule SET definition = ? WHERE id = ?",
        definition,
        id
    )
    .execute(pool)
    .await?;
    Ok(done.rows_affected() > 0)
}

pub async fn rule_delete(pool: &SqlitePool, id: i64) -> Result<bool, Error> {
    let done = sqlx::query!("DELETE FROM rule WHERE id = ?", id)
        .execute(pool)
        .await?;
    Ok(done.rows_affected() > 0)
}

/// Puts the rules in this order (ids not listed keep their place after them).
pub async fn rules_order(pool: &SqlitePool, ids: &[i64]) -> Result<(), Error> {
    let mut tx = pool.begin().await?;
    for (position, id) in ids.iter().enumerate() {
        let position = i64::try_from(position).unwrap_or(i64::MAX);
        sqlx::query!("UPDATE rule SET position = ? WHERE id = ?", position, id)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await
}

pub async fn setting(pool: &SqlitePool, key: &str) -> Result<Option<String>, Error> {
    let row = sqlx::query!("SELECT value FROM setting WHERE key = ?", key)
        .fetch_optional(pool)
        .await?;
    Ok(row.map(|r| r.value))
}

pub async fn set_setting(pool: &SqlitePool, key: &str, value: &str) -> Result<(), Error> {
    sqlx::query!(
        "INSERT INTO setting (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        key,
        value
    )
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn cursor(pool: &SqlitePool, source: &str) -> Result<Option<String>, Error> {
    let row = sqlx::query!("SELECT position FROM cursor WHERE source = ?", source)
        .fetch_optional(pool)
        .await?;
    Ok(row.map(|r| r.position))
}

pub async fn set_cursor(
    conn: &mut SqliteConnection,
    source: &str,
    position: &str,
) -> Result<(), Error> {
    sqlx::query!(
        "INSERT INTO cursor (source, position) VALUES (?, ?) ON CONFLICT (source) DO UPDATE SET position = excluded.position",
        source,
        position
    )
    .execute(&mut *conn)
    .await?;
    Ok(())
}

// --- Feeds ------------------------------------------------------------------------------------------------------

pub async fn feeds(pool: &SqlitePool) -> Result<Vec<FeedRow>, Error> {
    let rows = sqlx::query_as!(
        FeedRow,
        "SELECT id, definition, fetched, succeeded, changed, count, error, etag, data FROM feed ORDER BY id"
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn feed_insert(pool: &SqlitePool, definition: &str) -> Result<i64, Error> {
    let row = sqlx::query!(
        "INSERT INTO feed (definition) VALUES (?) RETURNING id",
        definition
    )
    .fetch_one(pool)
    .await?;
    Ok(row.id)
}

/// Saves a feed's definition; a changed URL forgets the last copy.
pub async fn feed_update(
    pool: &SqlitePool,
    id: i64,
    definition: &str,
    keep_data: bool,
) -> Result<bool, Error> {
    let done = sqlx::query!(
        "UPDATE feed SET definition = ?,
             data = CASE WHEN ? THEN data END, etag = CASE WHEN ? THEN etag END, fetched = CASE WHEN ? THEN fetched END,
             succeeded = CASE WHEN ? THEN succeeded END, changed = CASE WHEN ? THEN changed END
         WHERE id = ?",
        definition,
        keep_data,
        keep_data,
        keep_data,
        keep_data,
        keep_data,
        id
    )
    .execute(pool)
    .await?;
    Ok(done.rows_affected() > 0)
}

pub async fn feed_delete(pool: &SqlitePool, id: i64) -> Result<bool, Error> {
    let done = sqlx::query!("DELETE FROM feed WHERE id = ?", id)
        .execute(pool)
        .await?;
    Ok(done.rows_affected() > 0)
}

/// A feed's new list and how many prefixes it has.
pub type FeedData<'a> = (&'a str, i64);

/// Records a fetch: new data (with its count) and the etag, the same list again (no data), or only an error that
/// keeps the last good copy.
pub async fn feed_fetched(
    pool: &SqlitePool,
    id: i64,
    now: i64,
    result: Result<(Option<FeedData<'_>>, Option<&str>), &str>,
) -> Result<(), Error> {
    match result {
        Ok((new, etag)) => {
            let (data, count) = new.unzip();
            sqlx::query!(
                "UPDATE feed SET fetched = ?, succeeded = ?, error = NULL, etag = ?,
                     changed = CASE WHEN ? IS NULL THEN changed ELSE ? END,
                     count = coalesce(?, count), data = coalesce(?, data)
                 WHERE id = ?",
                now,
                now,
                etag,
                data,
                now,
                count,
                data,
                id
            )
            .execute(pool)
            .await?;
        }
        Err(error) => {
            sqlx::query!(
                "UPDATE feed SET fetched = ?, error = ? WHERE id = ?",
                now,
                error,
                id
            )
            .execute(pool)
            .await?;
        }
    }
    Ok(())
}

/// Every place's drop totals.
pub async fn drops_load(
    pool: &SqlitePool,
) -> Result<std::collections::BTreeMap<String, crate::drops::Drops>, Error> {
    use barbican_common::nft::{Counter, Counters};
    let rows = sqlx::query!(
        "SELECT place, since, blocked_packets, blocked_bytes, listed_packets, listed_bytes, last_blocked_packets,
             last_blocked_bytes, last_listed_packets, last_listed_bytes FROM drops"
    )
    .fetch_all(pool)
    .await?;
    let n = |v: i64| u64::try_from(v).unwrap_or(0);
    let counters = |bp, bb, lp, lb| Counters {
        blocked: Counter {
            packets: n(bp),
            bytes: n(bb),
        },
        listed: Counter {
            packets: n(lp),
            bytes: n(lb),
        },
    };
    Ok(rows
        .into_iter()
        .map(|r| {
            (
                r.place,
                crate::drops::Drops {
                    since: r.since,
                    total: counters(
                        r.blocked_packets,
                        r.blocked_bytes,
                        r.listed_packets,
                        r.listed_bytes,
                    ),
                    last: counters(
                        r.last_blocked_packets,
                        r.last_blocked_bytes,
                        r.last_listed_packets,
                        r.last_listed_bytes,
                    ),
                },
            )
        })
        .collect())
}

/// Saves a place's drop totals.
pub async fn drops_save(
    pool: &SqlitePool,
    place: &str,
    d: &crate::drops::Drops,
) -> Result<(), Error> {
    let i = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
    let (bp, bb, lp, lb) = (
        i(d.total.blocked.packets),
        i(d.total.blocked.bytes),
        i(d.total.listed.packets),
        i(d.total.listed.bytes),
    );
    let (xbp, xbb, xlp, xlb) = (
        i(d.last.blocked.packets),
        i(d.last.blocked.bytes),
        i(d.last.listed.packets),
        i(d.last.listed.bytes),
    );
    sqlx::query!(
        "INSERT INTO drops (place, since, blocked_packets, blocked_bytes, listed_packets, listed_bytes,
             last_blocked_packets, last_blocked_bytes, last_listed_packets, last_listed_bytes)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (place) DO UPDATE SET blocked_packets = excluded.blocked_packets,
             blocked_bytes = excluded.blocked_bytes, listed_packets = excluded.listed_packets,
             listed_bytes = excluded.listed_bytes, last_blocked_packets = excluded.last_blocked_packets,
             last_blocked_bytes = excluded.last_blocked_bytes, last_listed_packets = excluded.last_listed_packets,
             last_listed_bytes = excluded.last_listed_bytes",
        place,
        d.since,
        bp,
        bb,
        lp,
        lb,
        xbp,
        xbb,
        xlp,
        xlb
    )
    .execute(pool)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `event_hour` is `event` summed per hour and rule, whatever adds, counts or deletes events.
    #[tokio::test]
    async fn event_hours_follow_events() {
        let db = Db::memory().await;
        let mut conn = db.pool.acquire().await.unwrap();
        let a = ip_seen(&mut conn, &[192, 0, 2, 1], 0, None, None)
            .await
            .unwrap();
        let b = ip_seen(&mut conn, &[192, 0, 2, 2], 0, None, None)
            .await
            .unwrap();
        let source = source_id(&mut conn, "web").await.unwrap();
        let x = what_id(&mut conn, 1, "/x").await.unwrap();
        let y = what_id(&mut conn, 1, "/y").await.unwrap();
        // In one statement, the same event twice among them.
        events_add(
            &mut conn,
            [
                (a, 10, 1, x, 2),
                (a, 10, 1, x, 3),
                (b, 10, 1, y, 1),
                (a, 10, 0, y, 4),
                (b, 11, 2, x, 5),
                (a, 12, 1, x, 6),
            ]
            .map(|(ip, hour, rule, what, count)| [ip, hour, rule, source, what, count]),
        )
        .await
        .unwrap();
        drop(conn);
        let hours = || async {
            sqlx::query_as::<_, (i64, i64, i64)>(
                "SELECT hour, rule, count FROM event_hour ORDER BY hour, rule",
            )
            .fetch_all(&db.pool)
            .await
            .unwrap()
        };
        assert_eq!(
            hours().await,
            vec![(10, 0, 4), (10, 1, 6), (11, 2, 5), (12, 1, 6)]
        );
        assert_eq!(prune(&db.pool, 11, false).await.unwrap(), 3);
        assert_eq!(hours().await, vec![(11, 2, 5), (12, 1, 6)]);
    }

    #[tokio::test]
    async fn hits_are_counted_per_address_in_one_statement() {
        async fn read(conn: &mut SqliteConnection) -> Vec<(i64, i64, i64)> {
            sqlx::query_as("SELECT id, hits, last_seen FROM ip ORDER BY id")
                .fetch_all(conn)
                .await
                .unwrap()
        }
        let db = Db::memory().await;
        let mut conn = db.pool.acquire().await.unwrap();
        let a = ip_seen(&mut conn, &[192, 0, 2, 1], 100, None, None)
            .await
            .unwrap();
        let b = ip_seen(&mut conn, &[192, 0, 2, 2], 100, None, None)
            .await
            .unwrap();
        let before = read(&mut conn).await;
        let hits = HashMap::from([
            (
                a,
                Hits {
                    count: 3,
                    last_seen: 150,
                },
            ),
            // An earlier time doesn't move it back.
            (
                b,
                Hits {
                    count: 2,
                    last_seen: 50,
                },
            ),
        ]);
        ip_hits(&mut conn, &hits).await.unwrap();
        // Nothing to count: no statement.
        ip_hits(
            &mut conn,
            &HashMap::from([(
                a,
                Hits {
                    count: 0,
                    last_seen: 999,
                },
            )]),
        )
        .await
        .unwrap();
        let after = read(&mut conn).await;
        assert_eq!(after[0], (a, before[0].1 + 3, 150));
        assert_eq!(after[1], (b, before[1].1 + 2, 100));
    }

    #[tokio::test]
    async fn temporary_data_is_not_kept_in_memory() {
        let dir = std::env::temp_dir().join(format!("barbican-db-{}", std::process::id()));
        let db = Db::open(&dir.join("barbican.db")).await.unwrap();
        let temp_store: i64 = sqlx::query_scalar("PRAGMA temp_store")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        db.pool.close().await;
        let _ = std::fs::remove_dir_all(&dir);
        // 0: the default (files); 2 would be memory.
        assert_eq!(temp_store, 0);
    }

    #[tokio::test]
    async fn drop_totals_round_trip() {
        use barbican_common::nft::{Counter, Counters};
        let db = Db::memory().await;
        let c = |p: u64| Counters {
            blocked: Counter {
                packets: p,
                bytes: p * 60,
            },
            listed: Counter {
                packets: p + 1,
                bytes: 0,
            },
        };
        let mut d = crate::drops::Drops::first(100, c(3));
        drops_save(&db.pool, "", &d).await.unwrap();
        d.add(c(1));
        drops_save(&db.pool, "", &d).await.unwrap();
        drops_save(&db.pool, "wifi", &crate::drops::Drops::first(7, c(9)))
            .await
            .unwrap();
        let back = drops_load(&db.pool).await.unwrap();
        assert_eq!(back[""], d);
        assert_eq!(back["wifi"].since, 7);
        assert_eq!(back[""].total.blocked.packets, 4);
    }

    fn n(s: &str) -> Net {
        s.parse().unwrap()
    }

    #[tokio::test]
    async fn addresses_events_and_pruning() {
        let db = Db::memory().await;
        let mut conn = db.pool.acquire().await.unwrap();
        let a = addr_bytes("192.0.2.1".parse().unwrap());
        let id = ip_seen(&mut conn, &a, 100, Some("DE"), None).await.unwrap();
        assert_eq!(
            ip_seen(&mut conn, &a, 200, None, Some(64_500))
                .await
                .unwrap(),
            id
        );
        let w = what_id(&mut conn, 1, "GET /.env → 404").await.unwrap();
        assert_eq!(what_id(&mut conn, 1, "GET /.env → 404").await.unwrap(), w);
        let s = source_id(&mut conn, "web").await.unwrap();
        events_add(&mut conn, [[id, 1, 7, s, w, 1]]).await.unwrap();
        events_add(&mut conn, [[id, 1, 7, s, w, 2]]).await.unwrap();
        events_add(&mut conn, [[id, 9, 7, s, w, 1]]).await.unwrap();
        let row = sqlx::query!("SELECT sum(count) AS n FROM event")
            .fetch_one(&mut *conn)
            .await
            .unwrap();
        assert_eq!(row.n, Some(4));
        let ip = sqlx::query!("SELECT country, asn, hits, last_seen FROM ip")
            .fetch_one(&mut *conn)
            .await
            .unwrap();
        assert_eq!(
            (ip.country.as_deref(), ip.asn, ip.hits, ip.last_seen),
            (Some("DE"), Some(64_500), 2, 200)
        );
        drop(conn);

        assert_eq!(prune(&db.pool, 5, false).await.unwrap(), 1);
        // The address still has an event.
        let count = sqlx::query!("SELECT count(*) AS n FROM ip")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(count.n, 1);
        assert_eq!(prune(&db.pool, 100, false).await.unwrap(), 1);
        let count = sqlx::query!(
            "SELECT (SELECT count(*) FROM ip) AS ips, (SELECT count(*) FROM what) AS whats"
        )
        .fetch_one(&db.pool)
        .await
        .unwrap();
        assert_eq!((count.ips, count.whats), (0, 0));
    }

    #[tokio::test]
    async fn pruning_looks_at_what_the_deleted_events_had() {
        let db = Db::memory().await;
        let mut conn = db.pool.acquire().await.unwrap();
        let s = source_id(&mut conn, "web").await.unwrap();
        let mut ip = async |a: &str| {
            ip_seen(&mut conn, &addr_bytes(a.parse().unwrap()), 1, None, None)
                .await
                .unwrap()
        };
        let (old, both, lone) = (
            ip("192.0.2.1").await,
            ip("192.0.2.2").await,
            ip("192.0.2.3").await,
        );
        let x = what_id(&mut conn, 1, "/x").await.unwrap();
        let y = what_id(&mut conn, 1, "/y").await.unwrap();
        what_id(&mut conn, 1, "/unused").await.unwrap();
        events_add(&mut conn, [[old, 1, 0, s, x, 1]]).await.unwrap();
        events_add(&mut conn, [[both, 1, 0, s, x, 1]])
            .await
            .unwrap();
        events_add(&mut conn, [[both, 9, 0, s, y, 1]])
            .await
            .unwrap();
        events_add(&mut conn, [[old, 1, 0, s, y, 1]]).await.unwrap();
        drop(conn);
        let left = async || {
            sqlx::query_as::<_, (i64, i64)>(
                "SELECT (SELECT count(*) FROM ip), (SELECT count(*) FROM what)",
            )
            .fetch_one(&db.pool)
            .await
            .unwrap()
        };

        // Nothing to delete: nothing else is looked at.
        assert_eq!(prune(&db.pool, 1, false).await.unwrap(), 0);
        assert_eq!(left().await, (3, 3));
        // The address and text only the deleted events had go; the ones newer events have stay, and so do the
        // ones none of the deleted events had.
        assert_eq!(prune(&db.pool, 5, false).await.unwrap(), 3);
        assert_eq!(left().await, (2, 2));
        let ids: Vec<i64> = sqlx::query_scalar("SELECT id FROM ip ORDER BY id")
            .fetch_all(&db.pool)
            .await
            .unwrap();
        assert_eq!(ids, vec![both, lone]);
        // Looking at everything finds the rest.
        assert_eq!(prune(&db.pool, 5, true).await.unwrap(), 0);
        assert_eq!(left().await, (1, 1));
    }

    #[tokio::test]
    async fn bans() {
        let db = Db::memory().await;
        let mut conn = db.pool.acquire().await.unwrap();
        let ip = ip_seen(
            &mut conn,
            &addr_bytes("203.0.113.9".parse().unwrap()),
            0,
            None,
            None,
        )
        .await
        .unwrap();
        let a = ban_insert(
            &mut conn,
            &n("203.0.113.9"),
            Some(ip),
            Some(1),
            "probe",
            10,
            Some(100),
        )
        .await
        .unwrap();
        let b = ban_insert(
            &mut conn,
            &n("198.51.100.0/24"),
            None,
            None,
            "by hand",
            10,
            None,
        )
        .await
        .unwrap();
        ban_insert(&mut conn, &n("192.0.2.1"), None, None, "old", 1, Some(5))
            .await
            .unwrap();
        assert_eq!(bans_of(&mut conn, ip).await.unwrap(), 1);
        drop(conn);
        let active = bans_active(&db.pool, 50).await.unwrap();
        assert_eq!(active.iter().map(|b| b.id).collect::<Vec<_>>(), vec![a, b]);
        assert_eq!(active[1].net, n("198.51.100.0/24"));
        assert!(ban_lift(&db.pool, a, 60, "ui").await.unwrap());
        assert!(!ban_lift(&db.pool, a, 61, "ui").await.unwrap());
        assert_eq!(bans_active(&db.pool, 60).await.unwrap().len(), 1);
        assert_eq!(bans_active(&db.pool, 200).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn entries_trust_rules_settings() {
        let db = Db::memory().await;
        let id = entry_upsert(&db.pool, &n("192.0.2.0/24"), true, "office", 1, None)
            .await
            .unwrap();
        assert_eq!(
            entry_upsert(&db.pool, &n("192.0.2.0/24"), true, "home", 2, Some(9))
                .await
                .unwrap(),
            id
        );
        entry_upsert(&db.pool, &n("192.0.2.0/24"), false, "", 3, None)
            .await
            .unwrap();
        let all = entries(&db.pool).await.unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(
            (all[0].note.as_str(), all[0].until, all[0].allow),
            ("home", Some(9), true)
        );
        assert!(entry_delete(&db.pool, id).await.unwrap());

        let mut conn = db.pool.acquire().await.unwrap();
        let a = addr_bytes("2001:db8::7".parse().unwrap());
        let ip = ip_seen(&mut conn, &a, 0, None, None).await.unwrap();
        trust(&mut conn, ip, "alice", 10, 100).await.unwrap();
        trust(&mut conn, ip, "alice", 20, 50).await.unwrap();
        drop(conn);
        let t = trusted(&db.pool, 60).await.unwrap();
        assert_eq!((t[0].addr, t[0].until), (n("2001:db8::7"), 100));
        assert!(untrust(&db.pool, &a).await.unwrap());
        assert_eq!(trusted(&db.pool, 0).await.unwrap(), Vec::new());

        let r1 = rule_insert(&db.pool, "{\"a\":1}").await.unwrap();
        let r2 = rule_insert(&db.pool, "{\"b\":2}").await.unwrap();
        rules_order(&db.pool, &[r2, r1]).await.unwrap();
        assert_eq!(
            rules(&db.pool)
                .await
                .unwrap()
                .iter()
                .map(|r| r.0)
                .collect::<Vec<_>>(),
            vec![r2, r1]
        );
        assert!(rule_update(&db.pool, r1, "{}").await.unwrap());
        assert!(rule_delete(&db.pool, r1).await.unwrap());

        assert_eq!(setting(&db.pool, "policy").await.unwrap(), None);
        set_setting(&db.pool, "policy", "{}").await.unwrap();
        set_setting(&db.pool, "policy", "{\"x\":1}").await.unwrap();
        assert_eq!(
            setting(&db.pool, "policy").await.unwrap().as_deref(),
            Some("{\"x\":1}")
        );

        let f = feed_insert(&db.pool, "{}").await.unwrap();
        feed_fetched(
            &db.pool,
            f,
            5,
            Ok((Some(("192.0.2.0/24\n", 1)), Some("e1"))),
        )
        .await
        .unwrap();
        // Not modified: checked, not changed.
        feed_fetched(&db.pool, f, 6, Ok((None, Some("e1"))))
            .await
            .unwrap();
        feed_fetched(&db.pool, f, 7, Err("timeout")).await.unwrap();
        let feed = &feeds(&db.pool).await.unwrap()[0];
        assert_eq!(
            (feed.data.as_deref(), feed.error.as_deref(), feed.count),
            (Some("192.0.2.0/24\n"), Some("timeout"), Some(1))
        );
        assert_eq!(
            (feed.fetched, feed.succeeded, feed.changed),
            (Some(7), Some(6), Some(5))
        );
        feed_update(&db.pool, f, "{\"url\":2}", false)
            .await
            .unwrap();
        let feed = &feeds(&db.pool).await.unwrap()[0];
        assert_eq!(
            (feed.data.as_deref(), feed.succeeded, feed.changed),
            (None, None, None)
        );
    }
}
