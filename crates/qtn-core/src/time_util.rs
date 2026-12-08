//! Zero-dependency exact UTC clock & ASN.1 / RFC 3339 formatting utilities (`v0.5.0`).
//!
//! Uses `std::time::SystemTime` and Howard Hinnant's proleptic Gregorian `civil_from_days`
//! formula (exact across all leap years including 2000, 2028, 2100, up to year 9999).
//! Eliminates all hardcoded v0.3.0 certificate/CRL/ARI timestamps.

use std::time::{SystemTime, UNIX_EPOCH};

pub const SECS_PER_HOUR: i64 = 3_600;
pub const SECS_PER_DAY: i64 = 86_400;
/// Backdate `notBefore` by 5 minutes to tolerate client clock skew (CA/B BR convention).
pub const CLOCK_SKEW_BACKDATE_SECS: i64 = 300;
/// Default leaf certificate validity (`90` days, strictly `<= 100`-day Chrome 2027 cap).
pub const DEFAULT_LEAF_VALIDITY_DAYS: i64 = 90;
/// Short-lived Chrome CQRP / MTC leaf certificate validity (`7` days).
pub const SHORTLIVED_LEAF_VALIDITY_DAYS: i64 = 7;

/// Returns current UNIX timestamp in whole UTC seconds.
pub fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Converts days since `1970-01-01` to `(year, month 1..=12, day 1..=31)`.
/// Reference: Howard Hinnant, "chrono-Compatible Low-Level Date Algorithms".
pub const fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

/// Converts `(year, month 1..=12, day 1..=31)` to days since `1970-01-01` (inverse of
/// [`civil_from_days`], Howard Hinnant's `days_from_civil`).
pub const fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64; // [0, 399]
    let m = month as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + day as u64 - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146_097 + doe as i64 - 719_468
}

/// Strictly parses an RFC 5280 §4.1.2.5 time exactly as [`format_x509_time_from_unix`] emits it:
/// `YYMMDDHHMMSSZ` (`UTCTime`, years 1970..=2049) or `YYYYMMDDHHMMSSZ` (`GeneralizedTime`,
/// years >= 2050). Returns the UNIX timestamp, or `None` for anything else (wrong length,
/// non-digits, out-of-range fields, non-canonical encodings, missing `Z`).
pub fn parse_x509_time(ts: &str) -> Option<u64> {
    let b = ts.as_bytes();
    let digits = match b.len() {
        13 | 15 => &b[..b.len() - 1],
        _ => return None,
    };
    if b[b.len() - 1] != b'Z' || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let num = |s: &[u8]| s.iter().fold(0i64, |acc, d| acc * 10 + i64::from(d - b'0'));
    let (year, rest) = if b.len() == 13 {
        let yy = num(&digits[..2]);
        (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &digits[2..])
    } else {
        (num(&digits[..4]), &digits[4..])
    };
    let (month, day) = (num(&rest[..2]) as u32, num(&rest[2..4]) as u32);
    let (hour, minute, second) = (num(&rest[4..6]), num(&rest[6..8]), num(&rest[8..10]));
    if !(1..=12).contains(&month) || day == 0 || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let unix = days * SECS_PER_DAY + hour * 3_600 + minute * 60 + second;
    if unix < 0 {
        return None;
    }
    // Round-trip check rejects impossible dates (Feb 30) and non-canonical forms
    // (`GeneralizedTime` before 2050, `UTCTime` for 1950..=1969 which predates UNIX time).
    (format_x509_time_from_unix(unix as u64) == ts).then_some(unix as u64)
}

/// Breaks a UNIX timestamp (seconds) into `(year, month, day, hour, minute, second)` in UTC.
pub const fn utc_components(unix_secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = unix_secs.div_euclid(SECS_PER_DAY);
    let rem = unix_secs.rem_euclid(SECS_PER_DAY) as u32;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    let (year, month, day) = civil_from_days(days);
    (year, month, day, hour, minute, second)
}

/// Formats a UNIX UTC timestamp per **RFC 5280 §4.1.2.5**:
/// - `1950 <= year <= 2049` → 13-char `YYMMDDHHMMSSZ` (`UTCTime`)
/// - `year >= 2050` (or `< 1950`) → 15-char `YYYYMMDDHHMMSSZ` (`GeneralizedTime`)
pub fn format_x509_time_from_unix(unix_secs: u64) -> String {
    let (year, month, day, hour, minute, second) = utc_components(unix_secs as i64);
    if (1950..=2049).contains(&year) {
        format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            year % 100,
            month,
            day,
            hour,
            minute,
            second
        )
    } else {
        format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}Z",
            year, month, day, hour, minute, second
        )
    }
}

/// Formats a UNIX UTC timestamp as RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_rfc3339_from_unix(unix_secs: u64) -> String {
    let (year, month, day, hour, minute, second) = utc_components(unix_secs as i64);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, month, day, hour, minute, second
    )
}

/// Current UTC timestamp formatted for X.509 (`UTCTime` or `GeneralizedTime`).
pub fn x509_now_utc() -> String {
    format_x509_time_from_unix(unix_now_secs())
}

/// Current UTC timestamp shifted by `delta_secs` formatted for X.509.
pub fn x509_offset_secs_utc(delta_secs: i64) -> String {
    let shifted = (unix_now_secs() as i64).saturating_add(delta_secs).max(0) as u64;
    format_x509_time_from_unix(shifted)
}

/// Current UTC timestamp shifted by `delta_days` formatted for X.509.
pub fn x509_offset_days_utc(delta_days: i64) -> String {
    x509_offset_secs_utc(delta_days.saturating_mul(SECS_PER_DAY))
}

/// Computes `(not_before_unix, not_after_unix, not_before_x509, not_after_x509)` for a certificate
/// of `validity_days` issued at `issued_unix_secs`, backdated by `CLOCK_SKEW_BACKDATE_SECS`
/// (5 min). The validity period is INCLUSIVE of both bounds (RFC 5280 §4.1.2.5, CA/B BR §1.6.1:
/// `notAfter - notBefore + 1 s`), so it equals `validity_days * 86400` seconds exactly and a
/// 7-day certificate is a BR "Short-lived Subscriber Certificate" (`<= 604,800 s`).
pub fn leaf_validity_window_at(issued_unix_secs: u64, validity_days: i64) -> (u64, u64, String, String) {
    let not_before = issued_unix_secs.saturating_sub(CLOCK_SKEW_BACKDATE_SECS as u64);
    let span = (validity_days.max(1) * SECS_PER_DAY) as u64;
    let not_after = not_before.saturating_add(span - 1);
    (
        not_before,
        not_after,
        format_x509_time_from_unix(not_before),
        format_x509_time_from_unix(not_after),
    )
}

/// [`leaf_validity_window_at`] for a certificate issued now.
pub fn leaf_validity_window(validity_days: i64) -> (u64, u64, String, String) {
    leaf_validity_window_at(unix_now_secs(), validity_days)
}

/// Computes a dynamic **RFC 9773 ACME Renewal Information (ARI)** `suggestedWindow` `(start, end)`:
/// - If `is_revoked`: immediate renewal window `[now, now + 1h]`.
/// - Otherwise: centered at 2/3 of certificate lifetime, width = `clamp(lifetime / 12, 1h, 48h)`
///   (clipped at `notAfter`).
pub fn compute_ari_window_rfc3339(
    not_before_unix: u64,
    not_after_unix: u64,
    is_revoked: bool,
) -> (String, String) {
    let now = unix_now_secs();
    if is_revoked || not_after_unix <= not_before_unix {
        return (
            format_rfc3339_from_unix(now),
            format_rfc3339_from_unix(now.saturating_add(SECS_PER_HOUR as u64)),
        );
    }
    let lifetime = not_after_unix - not_before_unix;
    let center = not_before_unix + (lifetime * 2) / 3;
    let half_width = (lifetime / 24).clamp(1_800, 24 * 3_600);
    let start = center.saturating_sub(half_width);
    let end = (center.saturating_add(half_width)).min(not_after_unix);
    (
        format_rfc3339_from_unix(start),
        format_rfc3339_from_unix(end),
    )
}
