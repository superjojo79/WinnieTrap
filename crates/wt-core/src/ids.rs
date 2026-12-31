//! Sources injectees : horloge, identifiants et entropie (ADR-0002 D12, ADR-0005 D9).
//!
//! `wt-core` ne lit jamais l'horloge ni l'alea du systeme : tout est fourni par
//! l'appelant au travers de ces traits, avec des implementations de test
//! deterministes (`SeededUuidV7`, `derive_seed`).

use rand_chacha::ChaCha12Rng;
use rand_chacha::rand_core::{Rng, SeedableRng};
use uuid::Uuid;

use crate::hash::sha256_bytes;

/// Horloge injectee : horodatage epoch en microsecondes et source monotone en
/// millisecondes (budgets, tarpit).
pub trait Clock {
    /// Microsecondes depuis l'epoque Unix (1970-01-01T00:00:00Z).
    fn epoch_micros(&self) -> u64;
    /// Millisecondes monotones (budgets de session, delais).
    fn monotonic_ms(&self) -> u64;
}

/// Source d'identifiants d'evenements (UUIDv7).
pub trait IdSource {
    /// Produit le prochain identifiant d'evenement pour l'horodatage donne
    /// (millisecondes Unix).
    fn next_id(&mut self, unix_millis: u64) -> String;
}

/// Source d'entropie injectee : derive une graine de 32 octets par libelle
/// (par exemple un identifiant de session ou de flux).
pub trait EntropySource {
    /// Graine deterministe de 32 octets pour un libelle.
    fn derive_seed(&self, label: &[u8]) -> [u8; 32];
}

/// Derivation pure d'une graine : `SHA-256(parent || 0x00 || label)`.
pub fn derive_seed(parent: &[u8; 32], label: &[u8]) -> [u8; 32] {
    let mut input = Vec::with_capacity(parent.len().saturating_add(1).saturating_add(label.len()));
    input.extend_from_slice(parent);
    input.push(0x00);
    input.extend_from_slice(label);
    sha256_bytes(&input)
}

/// Formate un UUIDv7 (RFC 9562) a partir de l'horodatage en millisecondes et de
/// deux aleas (12 bits utiles pour `rand_a`, 62 bits utiles pour `rand_b`).
pub fn uuid_v7(unix_millis: u64, rand_a: u16, rand_b: u64) -> String {
    let millis = unix_millis & 0xFFFF_FFFF_FFFF;
    let [_, _, b2, b3, b4, b5, b6, b7] = millis.to_be_bytes();
    let time_low = u32::from_be_bytes([b2, b3, b4, b5]);
    let time_mid = u16::from_be_bytes([b6, b7]);
    let time_high_and_version = 0x7000 | (rand_a & 0x0FFF);
    let [r0, r1, r2, r3, r4, r5, r6, r7] = (rand_b & 0x3FFF_FFFF_FFFF_FFFF).to_be_bytes();
    let node = [0x80 | (r0 & 0x3F), r1, r2, r3, r4, r5, r6, r7];
    Uuid::from_fields(time_low, time_mid, time_high_and_version, &node).to_string()
}

/// Generateur d'UUIDv7 deterministe seede par ChaCha12 (tests, rejeu).
pub struct SeededUuidV7 {
    rng: ChaCha12Rng,
}

impl SeededUuidV7 {
    /// Cree la source a partir d'une graine de 32 octets.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            rng: ChaCha12Rng::from_seed(seed),
        }
    }
}

impl IdSource for SeededUuidV7 {
    fn next_id(&mut self, unix_millis: u64) -> String {
        let [_, _, _, _, _, _, high, low] = self.rng.next_u64().to_be_bytes();
        let rand_a = u16::from_be_bytes([high & 0x0F, low]);
        let rand_b = self.rng.next_u64();
        uuid_v7(unix_millis, rand_a, rand_b)
    }
}
