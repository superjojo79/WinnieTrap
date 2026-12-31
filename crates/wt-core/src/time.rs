//! Formatage RFC 3339 UTC a la microseconde, pur et sans dependance horaire
//! (ADR-0002 D23) : `YYYY-MM-DDTHH:MM:SS.ffffffZ`.

/// Formate un horodatage en microsecondes depuis l'epoque Unix (1970-01-01T00:00:00Z).
///
/// Fonction totale : toute valeur `u64` est acceptee (les annees au-dela de 9999
/// sont imprimees avec plus de quatre chiffres).
pub fn format_rfc3339_micros(epoch_micros: u64) -> String {
    let seconds = epoch_micros.checked_div(1_000_000).unwrap_or(0);
    let micros = epoch_micros.checked_rem(1_000_000).unwrap_or(0);
    let days = seconds.checked_div(86_400).unwrap_or(0);
    let second_of_day = seconds.checked_rem(86_400).unwrap_or(0);
    let hour = second_of_day.checked_div(3_600).unwrap_or(0);
    let minute = second_of_day
        .checked_rem(3_600)
        .unwrap_or(0)
        .checked_div(60)
        .unwrap_or(0);
    let second = second_of_day.checked_rem(60).unwrap_or(0);
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{micros:06}Z")
}

/// Conversion jours depuis l'epoque -> (annee, mois, jour) par l'algorithme civil
/// de Howard Hinnant, valable pour tout jour non negatif.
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
