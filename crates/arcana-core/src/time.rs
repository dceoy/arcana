//! Fixed-width timestamps, UUIDv7 and HTTP-date parsing.

const DAY_MS: u64 = 86_400_000;
const WEEKDAYS: [&str; 7] = [
    "Thursday",
    "Friday",
    "Saturday",
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Days since 1970-01-01 of a proleptic Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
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

/// `YYYY-MM-DDTHH:MM:SS.sssZ`.
pub fn rfc3339(ms: u64) -> String {
    let (y, mo, d) = civil_from_days((ms / DAY_MS) as i64);
    let t = ms % DAY_MS;
    format!(
        "{y:04}-{mo:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z",
        t / 3_600_000,
        t / 60_000 % 60,
        t / 1_000 % 60,
        t % 1_000
    )
}

fn number(s: &str, start: usize, len: usize) -> Option<i64> {
    let digits = s.get(start..start + len)?;
    digits
        .bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| digits.parse().ok())?
}

fn epoch_ms(date: (i64, i64, i64), time: (i64, i64, i64)) -> Option<u64> {
    let days = days_from_civil(date.0, date.1, date.2);
    let seconds = days * 86_400 + time.0 * 3_600 + time.1 * 60 + time.2;
    u64::try_from(seconds).ok()?.checked_mul(1_000)
}

/// Accepts exactly the output format of [`rfc3339`].
pub fn parse_rfc3339(s: &str) -> Option<u64> {
    let date = (number(s, 0, 4)?, number(s, 5, 2)?, number(s, 8, 2)?);
    let time = (number(s, 11, 2)?, number(s, 14, 2)?, number(s, 17, 2)?);
    let ms = epoch_ms(date, time)? + number(s, 20, 3)? as u64;
    // Formatting back rejects wrong separators, impossible dates and trailing bytes.
    (rfc3339(ms) == s).then_some(ms)
}

/// Builds a lowercase UUIDv7 from an epoch timestamp and 10 random bytes.
pub fn uuid_v7(ms: u64, random: [u8; 10]) -> String {
    let mut b = [0u8; 16];
    b[..6].copy_from_slice(&ms.to_be_bytes()[2..]);
    b[6..].copy_from_slice(&random);
    b[6] = 0x70 | (b[6] & 0x0F);
    b[8] = 0x80 | (b[8] & 0x3F);
    let h = crate::auth::hex(&b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}

/// Returns the embedded millisecond timestamp of a canonical lowercase UUIDv7.
pub fn uuid_v7_ms(s: &str) -> Option<u64> {
    let valid = s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            14 => b == b'7',
            19 => matches!(b, b'8' | b'9' | b'a' | b'b'),
            _ => matches!(b, b'0'..=b'9' | b'a'..=b'f'),
        });
    if !valid {
        return None;
    }
    u64::from_str_radix(&format!("{}{}", &s[..8], &s[9..13]), 16).ok()
}

/// Parses the three RFC 9110 `HTTP-date` formats; `now_ms` resolves two-digit years.
pub fn parse_http_date(s: &str, now_ms: u64) -> Option<u64> {
    if !s.is_ascii() {
        return None;
    }
    let month = |name: &str| MONTHS.iter().position(|m| *m == name).map(|i| i as i64 + 1);
    let time_at = |i: usize| Some((number(s, i, 2)?, number(s, i + 3, 2)?, number(s, i + 6, 2)?));
    let (year, mon, day, time) = match s.find(',') {
        Some(3) => (
            number(s, 12, 4)?,
            month(s.get(8..11)?)?,
            number(s, 5, 2)?,
            time_at(17)?,
        ),
        Some(c) => {
            let current = civil_from_days((now_ms / DAY_MS) as i64).0;
            let mut year = current - current % 100 + number(s, c + 9, 2)?;
            if year > current + 50 {
                year -= 100;
            }
            (
                year,
                month(s.get(c + 5..c + 8)?)?,
                number(s, c + 2, 2)?,
                time_at(c + 12)?,
            )
        }
        None => {
            let day = s.get(8..10)?.trim_start();
            (
                number(s, 20, 4)?,
                month(s.get(4..7)?)?,
                number(day, 0, day.len())?,
                time_at(11)?,
            )
        }
    };
    let ms = epoch_ms((year, mon, day), time)?;
    let weekday = WEEKDAYS[(ms / DAY_MS % 7) as usize];
    let (y, _, d) = civil_from_days((ms / DAY_MS) as i64);
    let m = MONTHS[mon as usize - 1];
    let t = &rfc3339(ms)[11..19];
    let short = &weekday[..3];
    [
        format!("{short}, {d:02} {m} {y:04} {t} GMT"),
        format!("{weekday}, {d:02}-{m}-{:02} {t} GMT", y % 100),
        format!("{short} {m} {d:2} {t} {y:04}"),
    ]
    .iter()
    .any(|canonical| canonical == s)
    .then_some(ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_798_588_800_123;

    #[test]
    fn rfc3339_is_strict() {
        assert_eq!(rfc3339(NOW), "2026-12-30T00:00:00.123Z");
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00.000Z");
        for (s, ok) in [
            ("2026-12-30T00:00:00.123Z", true),
            ("2028-02-29T23:59:59.999Z", true),
            ("2026-02-29T00:00:00.000Z", false),
            ("2026-12-30T24:00:00.000Z", false),
            ("2026-12-30T00:00:60.000Z", false),
            ("2026-12-30 00:00:00.123Z", false),
            ("2026-12-30T00:00:00.123z", false),
            ("2026-12-30T00:00:00Z", false),
            ("2026-12-30T00:00:00.123Z ", false),
            ("2026-1é-30T00:00:00.123Z", false),
        ] {
            assert_eq!(parse_rfc3339(s).is_some(), ok, "{s}");
        }
    }

    #[test]
    fn uuid_round_trips_its_timestamp() {
        let id = uuid_v7(NOW, [0xFF; 10]);
        assert_eq!(uuid_v7_ms(&id), Some(NOW));
        for bad in [
            id.to_uppercase(),
            id.replacen('7', "4", 1).replace("-7", "-4"),
            format!("{id}0"),
            id.replace('-', "0"),
        ] {
            assert_eq!(uuid_v7_ms(&bad), None, "{bad}");
        }
    }

    #[test]
    fn http_dates() {
        for (s, ms) in [
            ("Sun, 06 Nov 1994 08:49:37 GMT", Some(784_111_777_000)),
            ("Sunday, 06-Nov-94 08:49:37 GMT", Some(784_111_777_000)),
            ("Sun Nov  6 08:49:37 1994", Some(784_111_777_000)),
            ("Wed, 30 Dec 2026 00:00:00 GMT", Some(1_798_588_800_000)),
            ("Mon, 06 Nov 1994 08:49:37 GMT", None),
            ("Sun, 06 Nov 1994 08:49:37 GMT, 120", None),
            ("Sun, 06 Nov 1994 08:49:37 UTC", None),
            ("Sun Nov 6 08:49:37 1994", None),
            ("Sun Nov  6 08:49:37 1994 GMT", None),
            ("Sun, 31 Feb 2027 00:00:00 GMT", None),
            ("", None),
            (",", None),
        ] {
            assert_eq!(parse_http_date(s, NOW), ms, "{s}");
        }
    }
}
