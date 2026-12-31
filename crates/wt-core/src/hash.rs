//! Hachage SHA-256, encodage hexadecimal minuscule et base64.

use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};

/// SHA-256 des octets donnes.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

/// SHA-256 en hexadecimal minuscule (64 caracteres).
pub fn sha256_hex(data: &[u8]) -> String {
    hex_lower(&sha256_bytes(data))
}

/// Encodage hexadecimal minuscule.
pub fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Encodage base64url sans remplissage (RFC 4648 section 5), utilise par les
/// captures d'evenements (ADR-0005 D11).
pub fn base64url_encode(input: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(input)
}

/// Encodage base64 standard avec remplissage (corps `static.body.base64` des regles).
pub fn base64_standard_encode(input: &[u8]) -> String {
    STANDARD.encode(input)
}

/// Decodage base64 standard avec remplissage canonique obligatoire.
pub fn base64_standard_decode(input: &str) -> Result<Vec<u8>, base64::DecodeError> {
    STANDARD.decode(input)
}
