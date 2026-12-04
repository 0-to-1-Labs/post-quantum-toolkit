//! Dates and timestamps with no time zone database: UTC only.

use std::time::{SystemTime, UNIX_EPOCH};

/// Seconds in one day.
pub const DAY: i64 = 86_400;

/// Days from 1970-01-01 to a civil date (proleptic Gregorian calendar).
pub fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The civil date of a day number.
pub fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// `YYYY-MM-DD` for a day number.
pub fn format_day(days: i64) -> String {
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}")
}

/// `YYYY-MM-DDTHH:MM:SSZ` for a timestamp.
pub fn format_timestamp(seconds: i64) -> String {
    let rest = seconds.rem_euclid(DAY);
    format!(
        "{}T{:02}:{:02}:{:02}Z",
        format_day(seconds.div_euclid(DAY)),
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

fn number(text: &str) -> Option<i64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// Parses `YYYY-MM-DD` into a day number.
pub fn parse_day(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let (y, m, d) = (
        number(&text[0..4])?,
        number(&text[5..7])?,
        number(&text[8..10])?,
    );
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    Some(days_from_civil(y, m, d))
}

/// Parses an RFC 3339 time (`2026-12-04T04:43:20+00:00`, `…Z`, `….952Z`) into
/// seconds since 1970-01-01 UTC. Returns `None` for every other text.
pub fn parse_timestamp(text: &str) -> Option<i64> {
    if text.len() < 20 || !text.is_ascii() {
        return None;
    }
    let day = parse_day(&text[0..10])?;
    let bytes = text.as_bytes();
    if !matches!(bytes[10], b'T' | b't' | b' ') || bytes[13] != b':' || bytes[16] != b':' {
        return None;
    }
    let (h, mi, s) = (
        number(&text[11..13])?,
        number(&text[14..16])?,
        number(&text[17..19])?,
    );
    if h > 23 || mi > 59 || s > 60 {
        return None;
    }
    let mut rest = &text[19..];
    if let Some(fraction) = rest.strip_prefix('.') {
        let digits = fraction.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            return None;
        }
        rest = &fraction[digits..];
    }
    let offset = match rest {
        "Z" | "z" => 0,
        _ => {
            let sign = match rest.as_bytes().first()? {
                b'+' => 1,
                b'-' => -1,
                _ => return None,
            };
            if rest.len() != 6 || rest.as_bytes()[3] != b':' {
                return None;
            }
            sign * (number(&rest[1..3])? * 3600 + number(&rest[4..6])? * 60)
        }
    };
    Some(day * DAY + h * 3600 + mi * 60 + s - offset)
}

/// The time now, in seconds since 1970-01-01 UTC.
pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Parses a `--since` value: `7d`, `24h`, or `YYYY-MM-DD`. Returns the first
/// second of the range.
pub fn parse_since(text: &str, now: i64) -> Option<i64> {
    if let Some(day) = parse_day(text) {
        return Some(day * DAY);
    }
    let (count, unit) = text.split_at(text.len().checked_sub(1)?);
    let count = number(count)?;
    match unit {
        "d" => Some(now - count * DAY),
        "h" => Some(now - count * 3600),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_dates_round_trip() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2026, 12, 4), 20_791);
        assert_eq!(format_day(20_791), "2026-12-04");
        for days in [-1, 0, 59, 60, 365, 11_016, 19_782, 20_791, 47_482] {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), days);
        }
        assert_eq!(format_day(days_from_civil(2024, 2, 29)), "2024-02-29");
    }

    #[test]
    fn timestamps_of_every_proxy_parse_to_the_same_second() {
        let expected = 20_791 * DAY + 4 * 3600 + 43 * 60 + 20;
        for text in [
            "2026-12-04T04:43:20+00:00", // nginx
            "2026-12-04T04:43:20Z",      // HAProxy, Envoy
            "2026-12-04T04:43:20.952Z",  // Caddy
            "2026-12-04T06:43:20+02:00",
            "2026-12-03T23:43:20-05:00",
        ] {
            assert_eq!(parse_timestamp(text), Some(expected), "{text}");
        }
        assert_eq!(format_timestamp(expected), "2026-12-04T04:43:20Z");
    }

    #[test]
    fn bad_timestamps_give_none() {
        for text in [
            "",
            "yesterday",
            "2026-12-04",
            "2026-13-04T04:43:20Z",
            "2026-12-04T25:43:20Z",
            "2026-12-04T04:43:20",
            "2026-12-04T04:43:20.Z",
            "2026-12-04T04:43:20+0000",
            "2026-12-04T04:43:20Zé",
        ] {
            assert_eq!(parse_timestamp(text), None, "{text}");
        }
    }

    #[test]
    fn since_values() {
        let now = 20_791 * DAY + 100;
        assert_eq!(parse_since("7d", now), Some(now - 7 * DAY));
        assert_eq!(parse_since("24h", now), Some(now - DAY));
        assert_eq!(parse_since("2026-12-01", now), Some(20_788 * DAY));
        for bad in ["", "d", "7", "7w", "-7d", "soon"] {
            assert_eq!(parse_since(bad, now), None, "{bad}");
        }
    }
}
