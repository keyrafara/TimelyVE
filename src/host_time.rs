//! The clock of the host in its own time zone: what somebody means who writes
//! "02:00".

const DAY: u64 = 86_400;

/// The broken down time, with changes of the zone since this program began.
fn broken_down(at: u64) -> Option<libc::tm> {
    let at = libc::time_t::try_from(at).ok()?;
    let mut out: libc::tm = unsafe { std::mem::zeroed() };
    let found = unsafe {
        libc::tzset();
        libc::localtime_r(&at, &mut out)
    };
    (!found.is_null()).then_some(out)
}

/// Seconds since 1970 as the clock on the wall shows them.
pub fn local(at: u64) -> u64 {
    at.saturating_add_signed(broken_down(at).map_or(0, |t| t.tm_gmtoff as i64))
}

/// The zone at this moment, like "WIB, UTC+7".
pub fn zone(at: u64) -> String {
    let Some(t) = broken_down(at).filter(|t| !t.tm_zone.is_null()) else { return "UTC".into() };
    let name = unsafe { std::ffi::CStr::from_ptr(t.tm_zone) }.to_string_lossy();
    zone_text(&name, t.tm_gmtoff as i64)
}

fn zone_text(name: &str, offset: i64) -> String {
    let minutes = offset.abs() / 60;
    let sign = if offset < 0 { '-' } else { '+' };
    let mut utc = format!("UTC{sign}{}", minutes / 60);
    if minutes % 60 > 0 {
        utc.push_str(&format!(":{:02}", minutes % 60));
    }
    // Zones without letters have the offset for a name.
    match name {
        "UTC" => name.into(),
        _ if name.starts_with(['+', '-']) => utc,
        _ => format!("{name}, {utc}"),
    }
}

/// Seconds after midnight of "02:00".
pub fn time_of_day(text: &str) -> Option<u64> {
    let (h, m) = text.trim().split_once(':')?;
    let (h, m): (u64, u64) = (h.parse().ok()?, m.parse().ok()?);
    (h < 24 && m < 60).then_some(h * 3600 + m * 60)
}

/// Whether the turn of something has come that runs every few days at `start`.
/// All times are local. `last` is when it began the last time, 0 for never. Only
/// the days between the turns count, so one that was late, or a day with 23 or 25
/// hours, does not move the next.
pub fn turn_has_come(now: u64, last: u64, days: u64, start: u64) -> bool {
    let turn = |at: u64| (at as i64 - start as i64).div_euclid(DAY as i64);
    let today = now % DAY >= start;
    if last == 0 {
        return today;
    }
    // One of yesterday that was missed is made up for, unless the next is nearer.
    let since = (now as i64 - start as i64).rem_euclid(DAY as i64) as u64;
    (today || since <= DAY / 2) && turn(now) - turn(last) >= days.max(1) as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: u64 = 3600;
    const D: u64 = 20_000 * DAY;

    #[test]
    fn the_next_turn_does_not_depend_on_when_the_last_one_ended() {
        let daily = |now: u64, last: u64| turn_has_come(now, last, 1, 2 * H);
        // For the first time today, or tomorrow when it is too early.
        assert!(!daily(D + H, 0) && daily(D + 2 * H, 0) && daily(D + 20 * H, 0));
        // Late, or by hand in the afternoon: tomorrow at two all the same.
        for last in [2 * H, 5 * H, 15 * H, 25 * H] {
            assert!(!daily(D + 26 * H - 1, D + last), "{last}");
            assert!(daily(D + 26 * H, D + last), "{last}");
        }
        // Missed while the host was off.
        assert!(daily(D + 30 * H, D + 2 * H));
        // Of yesterday: made up for soon after midnight, but not shortly before the next.
        let late = |now: u64, last: u64| turn_has_come(now, last, 1, 23 * H);
        assert!(late(D + 24 * H + 600, D - H) && !late(D + 24 * H + 600, D + 23 * H));
        assert!(!daily(D + 24 * H + H, D - 22 * H) && daily(D + 26 * H, D - 22 * H));
    }

    #[test]
    fn every_few_days() {
        let weekly = |days: u64| turn_has_come(D + days * DAY + 2 * H, D + 2 * H + 5, 7, 2 * H);
        assert!(!weekly(1) && !weekly(6) && weekly(7) && weekly(9));
    }

    #[test]
    fn once_when_the_clocks_change() {
        // 02:00 becomes 03:00, and a turn at 02:30 comes at 03:00.
        assert!(turn_has_come(D + 3 * H, D - DAY + 2 * H + 1800, 1, 2 * H + 1800));
        // 03:00 becomes 02:00, and 02:30 is there twice.
        let first = D + 2 * H + 1800;
        assert!(turn_has_come(first, first - DAY, 1, 2 * H + 1800));
        assert!(!turn_has_come(D + 2 * H, first, 1, 2 * H + 1800));
        assert!(!turn_has_come(first + 60, first, 1, 2 * H + 1800));
        assert!(turn_has_come(first + DAY, first, 1, 2 * H + 1800));
    }

    #[test]
    fn zones_are_written_as_people_know_them() {
        assert_eq!(zone_text("WIB", 7 * 3600), "WIB, UTC+7");
        assert_eq!(zone_text("NST", -(3 * 3600 + 1800)), "NST, UTC-3:30");
        assert_eq!(zone_text("+03", 3 * 3600), "UTC+3");
        assert_eq!(zone_text("UTC", 0), "UTC");
        assert_eq!(time_of_day("02:30"), Some(9000));
        assert!(["", "24:00", "2", "02:60"].iter().all(|t| time_of_day(t).is_none()));
    }

    #[test]
    fn the_zone_of_the_host_is_the_one_of_date() {
        let at = 1_700_000_000;
        let out = std::process::Command::new("date").args(["-d", &format!("@{at}"), "+%z"]).output().unwrap();
        let z: i64 = String::from_utf8_lossy(&out.stdout).trim().parse().unwrap();
        assert_eq!(local(at) as i64 - at as i64, (z / 100 * 60 + z % 100) * 60);
    }
}
