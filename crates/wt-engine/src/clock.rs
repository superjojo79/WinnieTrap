//! Horloge systeme injectee et formatage HTTP IMF-fixdate (sans crate de date,
//! ADR-0002 D23).

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use wt_core::Clock;

/// Horloge systeme reelle : epoch en microsecondes et monotone en millisecondes.
#[derive(Debug, Clone)]
pub struct SystemClock {
    start: Instant,
}

impl SystemClock {
    /// Capture l'origine monotone.
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
        }
    }

    /// Millisecondes Unix courantes.
    pub fn unix_millis(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0)
    }

    /// Secondes Unix courantes.
    pub fn unix_seconds(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0)
    }

    /// Date HTTP IMF-fixdate courante.
    pub fn imf_fixdate(&self) -> String {
        format_imf_fixdate(self.unix_seconds())
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn epoch_micros(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| u64::try_from(duration.as_micros()).unwrap_or(u64::MAX))
            .unwrap_or(0)
    }

    fn monotonic_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

/// Horloge deterministe pour les tests.
#[derive(Debug, Clone, Copy)]
pub struct FixedClock {
    /// Microsecondes epoch fixes.
    pub epoch_micros: u64,
    /// Millisecondes monotones fixes.
    pub monotonic_ms: u64,
}

impl Clock for FixedClock {
    fn epoch_micros(&self) -> u64 {
        self.epoch_micros
    }

    fn monotonic_ms(&self) -> u64 {
        self.monotonic_ms
    }
}

const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Millisecondes Unix courantes (horloge systeme).
pub fn unix_millis_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Secondes Unix courantes (horloge systeme).
pub fn unix_seconds_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

/// Formate une date HTTP IMF-fixdate (RFC 9110 5.6.7) depuis l'epoque Unix en
/// secondes : `Thu, 01 Jan 1970 00:00:00 GMT`.
pub fn format_imf_fixdate(epoch_seconds: u64) -> String {
    let days = epoch_seconds.checked_div(86_400).unwrap_or(0);
    let second_of_day = epoch_seconds.checked_rem(86_400).unwrap_or(0);
    let hour = second_of_day.checked_div(3_600).unwrap_or(0);
    let minute = second_of_day
        .checked_rem(3_600)
        .unwrap_or(0)
        .checked_div(60)
        .unwrap_or(0);
    let second = second_of_day.checked_rem(60).unwrap_or(0);
    let (year, month, day) = civil_from_days(days);
    let weekday_index =
        usize::try_from(days.saturating_add(4).checked_rem(7).unwrap_or(0)).unwrap_or(0);
    let month_index = usize::try_from(month.saturating_sub(1).min(11)).unwrap_or(0);
    let weekday = WEEKDAYS.get(weekday_index).copied().unwrap_or("Thu");
    let month_name = MONTHS.get(month_index).copied().unwrap_or("Jan");
    format!("{weekday}, {day:02} {month_name} {year:04} {hour:02}:{minute:02}:{second:02} GMT")
}

/// Conversion jours depuis l'epoque -> (annee, mois, jour), algorithme civil de
/// Howard Hinnant (identique a la conversion pure de `wt-core::time`).
fn civil_from_days(days_since_epoch: u64) -> (u64, u64, u64) {
    let z = i64::try_from(days_since_epoch)
        .unwrap_or(i64::MAX)
        .saturating_add(719_468);
    let era = z.checked_div(146_097).unwrap_or(0);
    let day_of_era = z.saturating_sub(era.saturating_mul(146_097));
    let year_of_era = day_of_era
        .saturating_sub(day_of_era.checked_div(1_460).unwrap_or(0))
        .saturating_add(day_of_era.checked_div(36_524).unwrap_or(0))
        .saturating_sub(day_of_era.checked_div(146_096).unwrap_or(0))
        .checked_div(365)
        .unwrap_or(0);
    let year = year_of_era.saturating_add(era.saturating_mul(400));
    let day_of_year = day_of_era.saturating_sub(
        year_of_era
            .saturating_mul(365)
            .saturating_add(year_of_era.checked_div(4).unwrap_or(0))
            .saturating_sub(year_of_era.checked_div(100).unwrap_or(0)),
    );
    let month_prime = day_of_year
        .saturating_mul(5)
        .saturating_add(2)
        .checked_div(153)
        .unwrap_or(0);
    let day = day_of_year
        .saturating_sub(
            month_prime
                .saturating_mul(153)
                .saturating_add(2)
                .checked_div(5)
                .unwrap_or(0),
        )
        .saturating_add(1);
    let month = if month_prime < 10 {
        month_prime.saturating_add(3)
    } else {
        month_prime.saturating_sub(9)
    };
    let civil_year = if month <= 2 {
        year.saturating_add(1)
    } else {
        year
    };
    (
        u64::try_from(civil_year).unwrap_or(0),
        u64::try_from(month).unwrap_or(1),
        u64::try_from(day).unwrap_or(1),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imf_fixdate_epoch() {
        assert_eq!(format_imf_fixdate(0), "Thu, 01 Jan 1970 00:00:00 GMT");
    }

    #[test]
    fn imf_fixdate_known_rfc_example() {
        assert_eq!(
            format_imf_fixdate(784_111_777),
            "Sun, 06 Nov 1994 08:49:37 GMT"
        );
    }

    #[test]
    fn imf_fixdate_end_of_year() {
        // 2026-12-31T23:59:59Z
        assert_eq!(
            format_imf_fixdate(1_798_761_599),
            "Thu, 31 Dec 2026 23:59:59 GMT"
        );
    }

    #[test]
    fn imf_fixdate_leap_day() {
        // 2024-02-29T12:34:56Z
        assert_eq!(
            format_imf_fixdate(1_709_210_096),
            "Thu, 29 Feb 2024 12:34:56 GMT"
        );
    }

    #[test]
    fn system_clock_is_monotonic_and_positive() {
        let clock = SystemClock::new();
        assert!(clock.epoch_micros() > 1_600_000_000_000_000);
        assert!(clock.unix_millis() > 1_600_000_000_000);
        assert!(unix_millis_now() > 1_600_000_000_000);
        assert!(clock.unix_seconds() > 1_600_000_000);
        assert!(unix_seconds_now() > 1_600_000_000);
        let mut last = clock.monotonic_ms();
        for _ in 0..1_000 {
            if last >= 10 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
            let next = clock.monotonic_ms();
            assert!(next >= last);
            last = next;
        }
        assert!(last >= 10);
        let formatted = clock.imf_fixdate();
        assert!(formatted.ends_with(" GMT"));
        assert!(formatted.contains(" 20"));
    }

    #[test]
    fn fixed_clock_returns_configured_values() {
        let clock = FixedClock {
            epoch_micros: 42,
            monotonic_ms: 7,
        };
        assert_eq!(clock.epoch_micros(), 42);
        assert_eq!(clock.monotonic_ms(), 7);
    }
}
