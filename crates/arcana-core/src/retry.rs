//! Backoff bounds and `Retry-After` parsing.

/// Inclusive `(low, cap)` bounds of the jittered delay before the next delivery.
///
/// Requires `1 <= min <= base <= max`, which configuration validation enforces.
pub fn backoff_bounds(attempt: u64, base: u64, min: u64, max: u64) -> (u64, u64) {
    let exponent = attempt.saturating_sub(1).min(30);
    let cap = base.saturating_mul(1 << exponent).min(max);
    ((cap / 2).max(min), cap)
}

/// Seconds requested by a single `Retry-After` value; anything malformed is `None`.
pub fn retry_after(value: &str, now_ms: u64) -> Option<u64> {
    let value = value.trim_matches([' ', '\t']);
    if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        return Some(value.parse().unwrap_or(u64::MAX));
    }
    let date = crate::time::parse_http_date(value, now_ms)?;
    Some(date.saturating_sub(now_ms).div_ceil(1_000))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds() {
        for (attempt, bounds) in [
            (1, (10, 10)),
            (2, (10, 20)),
            (3, (20, 40)),
            (9, (1_280, 2_560)),
            (10, (1_800, 3_600)),
            (u64::MAX, (1_800, 3_600)),
        ] {
            assert_eq!(backoff_bounds(attempt, 10, 10, 3_600), bounds, "{attempt}");
        }
    }

    #[test]
    fn retry_after_values() {
        const NOW: u64 = 1_798_588_800_123;
        for (value, seconds) in [
            ("0", Some(0)),
            (" 120\t", Some(120)),
            ("99999999999999999999999", Some(u64::MAX)),
            ("Wed, 30 Dec 2026 00:00:02 GMT", Some(2)),
            ("Wed, 30 Dec 2026 00:00:00 GMT", Some(0)),
            ("Wed Dec 30 00:01:00 2026", Some(60)),
            ("60, 120", None),
            ("Wed, 30 Dec 2026 00:00:02 GMT, 120", None),
            ("-1", None),
            ("1.5", None),
            ("", None),
        ] {
            assert_eq!(retry_after(value, NOW), seconds, "{value}");
        }
    }
}
