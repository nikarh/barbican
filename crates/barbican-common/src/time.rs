//! Timestamps in logs.

/// Days since 1970-01-01 of a date (Howard Hinnant's `days_from_civil`).
fn days(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = (month + 9) % 12;
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn number(s: &str) -> Option<i64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Unix seconds of an RFC 3339 time, as Docker and VictoriaLogs write them: `2026-11-10T15:42:51.995856621Z` or
/// with an offset (`+02:00`). Fractions are dropped.
#[must_use]
pub fn rfc3339(s: &str) -> Option<i64> {
    let (date, rest) = s.split_once(['T', 't', ' '])?;
    let mut parts = date.splitn(3, '-');
    let year = number(parts.next()?)?;
    let month = number(parts.next()?)?;
    let day = number(parts.next()?)?;
    let hms = rest.get(..8)?;
    let mut parts = hms.splitn(3, ':');
    let hour = number(parts.next()?)?;
    let minute = number(parts.next()?)?;
    let second = number(parts.next()?)?;
    let mut zone = rest.get(8..)?;
    if let Some(fraction) = zone.strip_prefix('.') {
        let digits = fraction.bytes().take_while(u8::is_ascii_digit).count();
        zone = fraction.get(digits..)?;
    }
    let offset = match zone {
        "Z" | "z" => 0,
        _ => {
            let sign = match zone.as_bytes().first()? {
                b'+' => 1,
                b'-' => -1,
                _ => return None,
            };
            let (h, m) = zone.get(1..)?.split_once(':')?;
            sign * (number(h)? * 3_600 + number(m)? * 60)
        }
    };
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    Some(days(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + second - offset)
}

/// Splits a line written with a leading RFC 3339 time (`docker logs --timestamps`) into the time and the rest.
#[must_use]
pub fn split_timestamped(line: &str) -> Option<(i64, &str)> {
    let (time, rest) = line.split_once(' ')?;
    Some((rfc3339(time)?, rest))
}

/// The nanoseconds of an RFC 3339 time's fraction (`.5` is 500 000 000).
#[must_use]
pub fn fraction(time: &str) -> i128 {
    let Some((_, rest)) = time.split_once('.') else {
        return 0;
    };
    let digits: String = rest
        .chars()
        .take_while(char::is_ascii_digit)
        .take(9)
        .collect();
    format!("{digits:0<9}").parse().unwrap_or(0)
}

/// Unix nanoseconds of an RFC 3339 time.
#[must_use]
pub fn rfc3339_nanos(s: &str) -> Option<i128> {
    Some(i128::from(rfc3339(s)?) * 1_000_000_000 + fraction(s))
}

/// The date of a number of days since 1970-01-01 (Howard Hinnant's `civil_from_days`).
fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(month <= 2), month, day)
}

/// Unix nanoseconds as an RFC 3339 time in UTC, with nine digits of fraction: `2026-11-10T15:42:51.995856621Z`.
#[must_use]
pub fn format_rfc3339_nanos(ns: i128) -> String {
    let seconds = i64::try_from(ns.div_euclid(1_000_000_000)).unwrap_or(0);
    let nanos = ns.rem_euclid(1_000_000_000);
    let (year, month, day) = civil(seconds.div_euclid(86_400));
    let time = seconds.rem_euclid(86_400);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{nanos:09}Z",
        time / 3_600,
        time % 3_600 / 60,
        time % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formatted_times_read_back_as_the_same() {
        assert_eq!(format_rfc3339_nanos(0), "1970-01-01T00:00:00.000000000Z");
        assert_eq!(
            format_rfc3339_nanos(1_770_858_000_123_456_789),
            "2026-02-12T01:00:00.123456789Z"
        );
        // Leap days, the ends of months and years, and a time before 1970.
        for ns in [
            951_782_400_000_000_000_i128,
            1_709_164_799_999_999_999,
            1_798_761_599_500_000_000,
            -1_000_000_001,
        ] {
            let text = format_rfc3339_nanos(ns);
            assert_eq!(rfc3339_nanos(&text), Some(ns), "{text}");
        }
        assert_eq!(
            format_rfc3339_nanos(1_709_164_799_999_999_999),
            "2024-02-28T23:59:59.999999999Z"
        );
    }

    #[test]
    fn fractions() {
        assert_eq!(fraction("2026-11-10T15:42:51.995856621Z"), 995_856_621);
        assert_eq!(fraction("2026-11-10T15:42:51.5Z"), 500_000_000);
        assert_eq!(fraction("2026-11-10T15:42:51Z"), 0);
        assert_eq!(rfc3339_nanos("1970-01-01T00:00:01.5Z"), Some(1_500_000_000));
    }

    #[test]
    fn parses() {
        assert_eq!(rfc3339("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            rfc3339("2026-11-10T15:42:51.995856621Z"),
            Some(1_794_325_371)
        );
        assert_eq!(rfc3339("2026-11-10T17:42:51+02:00"), Some(1_794_325_371));
        assert_eq!(rfc3339("2024-02-29T00:00:00Z"), Some(1_709_164_800));
        assert_eq!(rfc3339("2026-13-01T00:00:00Z"), None);
        assert_eq!(rfc3339("2026-11-10"), None);
        assert_eq!(rfc3339("garbage"), None);
        assert_eq!(
            split_timestamped("2026-11-10T15:42:51.1Z Invalid user a from 192.0.2.1"),
            Some((1_794_325_371, "Invalid user a from 192.0.2.1"))
        );
    }
}
