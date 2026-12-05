//! Timestamps in logs, and times given on the command line.

pub use barbican_common::time::{rfc3339, split_timestamped};

/// A time given on the command line: `2026-02-12T10:00:00Z`, a date (`2026-02-12`, its start in UTC), or an age back
/// from `now`: `30d`, `12h`, `90m`. Unix seconds.
pub fn arg(s: &str, now: i64) -> Result<i64, String> {
    if let Some(t) = rfc3339(s) {
        return Ok(t);
    }
    if let Some(t) = rfc3339(&format!("{s}T00:00:00Z")) {
        return Ok(t);
    }
    let (number, unit) = s.split_at(s.len().saturating_sub(1));
    let n: i64 = number
        .parse()
        .map_err(|_| format!("{s:?} isn't a time, a date or an age"))?;
    let secs = match unit {
        "d" => 86_400,
        "h" => 3_600,
        "m" => 60,
        _ => return Err(format!("{s:?}: an age ends in d, h or m")),
    };
    Ok(now - n * secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_dates_and_ages() {
        let now = 1_800_000_000;
        assert_eq!(arg("2026-02-12", now), Ok(1_770_854_400));
        assert_eq!(arg("2026-02-12T01:00:00Z", now), Ok(1_770_858_000));
        assert_eq!(arg("30d", now), Ok(now - 30 * 86_400));
        assert_eq!(arg("12h", now), Ok(now - 12 * 3_600));
        assert_eq!(arg("90m", now), Ok(now - 90 * 60));
        assert!(arg("soon", now).is_err());
        assert!(arg("3w", now).is_err());
    }
}
