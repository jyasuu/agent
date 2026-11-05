//! A minimal cron (stage 7f). Five fields: minute hour day-of-month month day-of-week.
//!
//! Each field is a comma list of items, and an item is a number, `*`, `*/n` or a range `a-b`.
//! Names (`mon`, `jan`), `?`, `L`, `a-b/n` and the `@daily` shorthands are refused at parse time, so a
//! schedule is never quietly read differently from how it was written.
//!
//! Time is UTC, always. A schedule fires for the minute it matches and for no other: there is no
//! back-fill, so a daemon that was down at 03:00 does not run the 03:00 job when it comes back at 03:40.
//! Whether a minute has already been run is the store's business (`Store::schedule_fire`), not this module's.
use anyhow::{anyhow, bail, Result};

/// One parsed schedule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cron {
    minutes: u64,
    hours: u32,
    dom: u32,
    months: u16,
    /// Bit 0 is Sunday. Cron's `7` also means Sunday and is folded into bit 0.
    dow: u8,
    dom_any: bool,
    dow_any: bool,
}

/// Parse one field into a bit set over `lo..=hi`. The bool says the field was a bare `*`.
fn field(text: &str, lo: u32, hi: u32, what: &str) -> Result<(u64, bool)> {
    if text.is_empty() {
        bail!("{what} is empty");
    }
    let mut mask = 0u64;
    for item in text.split(',') {
        if item.is_empty() {
            bail!("{what} has an empty item in '{text}'");
        }
        let (range, step) = match item.split_once('/') {
            Some((r, s)) => {
                if r != "*" {
                    bail!("{what}: a step is allowed only after '*' ('{item}')");
                }
                let n: u32 = s.parse().map_err(|_| anyhow!("{what}: '{s}' is not a number"))?;
                if n == 0 {
                    bail!("{what}: a step of 0");
                }
                (r, n)
            }
            None => (item, 1),
        };
        let (a, b) = if range == "*" {
            (lo, hi)
        } else if let Some((a, b)) = range.split_once('-') {
            let a: u32 = a.parse().map_err(|_| anyhow!("{what}: '{a}' is not a number"))?;
            let b: u32 = b.parse().map_err(|_| anyhow!("{what}: '{b}' is not a number"))?;
            if a > b {
                bail!("{what}: the range {a}-{b} runs backwards");
            }
            (a, b)
        } else {
            let n: u32 = range.parse().map_err(|_| anyhow!("{what}: '{range}' is not a number, '*', '*/n' or a range"))?;
            (n, n)
        };
        if a < lo || b > hi {
            bail!("{what}: {a}-{b} is outside {lo}-{hi}");
        }
        let mut v = a;
        while v <= b {
            mask |= 1u64 << v;
            v += step;
        }
    }
    Ok((mask, text == "*"))
}

impl Cron {
    pub fn parse(expr: &str) -> Result<Cron> {
        let parts: Vec<&str> = expr.split_whitespace().collect();
        if parts.len() != 5 {
            bail!("a schedule needs five fields (minute hour day-of-month month day-of-week), got {}", parts.len());
        }
        let (minutes, _) = field(parts[0], 0, 59, "minute")?;
        let (hours, _) = field(parts[1], 0, 23, "hour")?;
        let (dom, dom_any) = field(parts[2], 1, 31, "day-of-month")?;
        let (months, _) = field(parts[3], 1, 12, "month")?;
        let (dow, dow_any) = field(parts[4], 0, 7, "day-of-week")?;
        // 7 is Sunday too.
        let dow = ((dow & 0x7f) | ((dow >> 7) & 1)) as u8;
        Ok(Cron { minutes, hours: hours as u32, dom: dom as u32, months: months as u16, dow, dom_any, dow_any })
    }

    /// Does the minute containing `t` (seconds since the Unix epoch, UTC) match?
    pub fn matches(&self, t: i64) -> bool {
        let days = t.div_euclid(86_400);
        let secs = t.rem_euclid(86_400);
        let (_, month, day) = civil(days);
        let hour = (secs / 3600) as u32;
        let minute = ((secs % 3600) / 60) as u32;
        // 1970-01-01 was a Thursday.
        let weekday = (days + 4).rem_euclid(7) as u32;
        if self.minutes & (1u64 << minute) == 0 || self.hours & (1u32 << hour) == 0 || self.months & (1u16 << month) == 0 {
            return false;
        }
        let dom_ok = self.dom & (1u32 << day) != 0;
        let dow_ok = self.dow & (1u8 << weekday) != 0;
        // The classic rule: when both day fields are restricted, either one matching is enough.
        if !self.dom_any && !self.dow_any {
            dom_ok || dow_ok
        } else {
            dom_ok && dow_ok
        }
    }
}

/// The start of the minute containing `t`: the "slot" a schedule fires for.
pub fn slot_of(t: i64) -> i64 {
    t - t.rem_euclid(60)
}

/// "2026-11-04 12:30 UTC", for the text of a scheduled session and for the owner to read.
pub fn utc_label(t: i64) -> String {
    let (y, m, d) = civil(t.div_euclid(86_400));
    let secs = t.rem_euclid(86_400);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02} UTC", secs / 3600, (secs % 3600) / 60)
}

/// (year, month 1-12, day 1-31) of a day count since 1970-01-01. Howard Hinnant's civil-from-days.
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    // 2026-11-04 is a Wednesday. 12:30:00 UTC on that day:
    const WED_1230: i64 = 1_793_795_400;

    #[test]
    fn civil_date_and_weekday_are_right() {
        assert_eq!(civil(WED_1230.div_euclid(86_400)), (2026, 11, 4));
        assert_eq!((WED_1230.div_euclid(86_400) + 4).rem_euclid(7), 3);
    }

    #[test]
    fn fields_match_as_written() {
        assert!(Cron::parse("30 12 * * *").unwrap().matches(WED_1230));
        assert!(!Cron::parse("31 12 * * *").unwrap().matches(WED_1230));
        assert!(Cron::parse("*/10 * * * *").unwrap().matches(WED_1230));
        assert!(!Cron::parse("*/7 * * * *").unwrap().matches(WED_1230));
        assert!(Cron::parse("0,30 11-13 * * *").unwrap().matches(WED_1230));
        assert!(Cron::parse("30 12 4 11 *").unwrap().matches(WED_1230));
        assert!(Cron::parse("30 12 * * 3").unwrap().matches(WED_1230));
        assert!(!Cron::parse("30 12 * * 4").unwrap().matches(WED_1230));
    }

    #[test]
    fn seven_is_sunday() {
        let sunday = WED_1230 + 4 * 86_400;
        assert!(Cron::parse("30 12 * * 7").unwrap().matches(sunday));
        assert!(Cron::parse("30 12 * * 0").unwrap().matches(sunday));
        assert!(!Cron::parse("30 12 * * 7").unwrap().matches(WED_1230));
    }

    #[test]
    fn restricted_day_fields_are_ored() {
        // The 15th, or any Wednesday: the 4th is a Wednesday.
        assert!(Cron::parse("30 12 15 * 3").unwrap().matches(WED_1230));
        assert!(!Cron::parse("30 12 15 * 4").unwrap().matches(WED_1230));
    }

    #[test]
    fn what_it_does_not_understand_it_refuses() {
        for bad in ["", "* * * *", "* * * * * *", "60 * * * *", "* 24 * * *", "* * 0 * *", "* * * 13 *", "* * * * 8", "5-1 * * * *", "*/0 * * * *", "1-5/2 * * * *", "mon * * * *", "@daily", "1,,2 * * * *", "a * * * *"] {
            assert!(Cron::parse(bad).is_err(), "'{bad}' should be refused");
        }
    }

    #[test]
    fn label_reads_as_utc() {
        assert_eq!(utc_label(WED_1230), "2026-11-04 12:30 UTC");
    }

    #[test]
    fn slot_is_the_start_of_the_minute() {
        assert_eq!(slot_of(WED_1230 + 59), WED_1230);
        assert_eq!(slot_of(WED_1230), WED_1230);
    }
}
