//! Captures bornees (ADR-0001 D19, ADR-0005 D11) : troncature par projection,
//! budget par evenement, SHA-256 des octets observes d'origine.

use crate::hash::{base64url_encode, sha256_hex};
use crate::model::CaptureEncoding;

/// Capture bornee d'octets observes.
///
/// `observed_bytes` compte les octets avant troncature, `stored_bytes` ceux
/// effectivement conserves ; `sha256` porte toujours sur les octets observes
/// d'origine (avant troncature) ; `value` encode les octets stockes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedCapture {
    /// Encodage de `value` (`utf8_lossy` ou `base64` cote regle, `base64url` cote evenement).
    pub encoding: CaptureEncoding,
    /// Octets stockes encodes (`utf8_lossy` ou base64url sans remplissage).
    pub value: String,
    /// Nombre d'octets observes avant troncature.
    pub observed_bytes: u64,
    /// Nombre d'octets conserves apres troncature.
    pub stored_bytes: u64,
    /// Vrai si `observed_bytes > stored_bytes`.
    pub truncated: bool,
    /// SHA-256 hexadecimal minuscule des octets observes d'origine.
    pub sha256: String,
}

impl BoundedCapture {
    /// Nom d'encodage de l'enveloppe d'evenement (`utf8_lossy` ou `base64url`).
    pub fn encoding_name(&self) -> &'static str {
        self.encoding.event_name()
    }
}

/// Projette des octets observes dans une capture bornee.
///
/// `max_stored` borne la projection (min de la borne du selecteur et de la
/// limite `max_capture_bytes`) ; `budget` est le budget restant de l'evenement
/// (`max_capture_budget_bytes`), decremente des octets stockes.
pub fn project_bytes(
    observed: &[u8],
    encoding: CaptureEncoding,
    max_stored: u64,
    budget: &mut u64,
) -> BoundedCapture {
    let allowed = max_stored.min(*budget);
    let keep = crate::usz(allowed).min(observed.len());
    let stored = observed.get(..keep).unwrap_or(&[]);
    let stored_bytes = stored.len() as u64;
    *budget = budget.saturating_sub(stored_bytes);
    let value = match encoding {
        CaptureEncoding::Utf8Lossy => String::from_utf8_lossy(stored).into_owned(),
        CaptureEncoding::Base64 => base64url_encode(stored),
    };
    BoundedCapture {
        encoding,
        value,
        observed_bytes: observed.len() as u64,
        stored_bytes,
        truncated: observed.len() > stored.len(),
        sha256: sha256_hex(observed),
    }
}
