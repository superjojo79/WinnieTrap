//! Entropie du moteur : lecture unique de la graine OS et analyse de la graine
//! configuree (ADR-0002 D12, ADR-0005 D13/D14).

use wt_core::Salts;

use crate::error::{EngineError, Result};

/// Longueur hexadecimale exacte d'une graine (32 octets).
pub const SEED_HEX_LEN: usize = 64;

/// Lit une graine de 32 octets depuis la source d'entropie du systeme.
///
/// Cette lecture n'est effectuee qu'au demarrage, et uniquement pour les cas
/// internes sans graine fournie. Les binaires exigent `--seed`.
pub fn read_os_seed() -> Result<[u8; 32]> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed)
        .map_err(|error| EngineError::new("entropy", format!("lecture OS impossible: {error}")))?;
    Ok(seed)
}

/// Tire les deux sels d'un evenement `wt.event/0.2` du generateur du systeme,
/// jamais de la graine du leurre.
pub fn read_os_salts() -> Result<Salts> {
    Ok(Salts {
        source: read_os_seed()?,
        capture: read_os_seed()?,
    })
}

/// Analyse une graine de 64 caracteres hexadecimaux minuscules (`0-9a-f`).
pub fn parse_seed_hex(text: &str) -> Result<[u8; 32]> {
    if text.len() != SEED_HEX_LEN {
        return Err(EngineError::new(
            "cli",
            format!(
                "--seed doit contenir exactement {SEED_HEX_LEN} caracteres hexadecimaux minuscules"
            ),
        ));
    }
    let bytes = text.as_bytes();
    let mut seed = [0u8; 32];
    let mut index = 0usize;
    while index < 32 {
        let high_pos = index.saturating_mul(2);
        let low_pos = high_pos.saturating_add(1);
        let Some(&high) = bytes.get(high_pos) else {
            return Err(EngineError::new("cli", "--seed invalide"));
        };
        let Some(&low) = bytes.get(low_pos) else {
            return Err(EngineError::new("cli", "--seed invalide"));
        };
        let Some(high_value) = hex_nibble(high) else {
            return Err(EngineError::new(
                "cli",
                "--seed doit contenir uniquement des chiffres hexadecimaux minuscules [0-9a-f]",
            ));
        };
        let Some(low_value) = hex_nibble(low) else {
            return Err(EngineError::new(
                "cli",
                "--seed doit contenir uniquement des chiffres hexadecimaux minuscules [0-9a-f]",
            ));
        };
        let Some(byte) = high_value
            .checked_mul(16)
            .and_then(|value| value.checked_add(low_value))
        else {
            return Err(EngineError::new("cli", "--seed invalide"));
        };
        let Some(slot) = seed.get_mut(index) else {
            return Err(EngineError::new("cli", "--seed invalide"));
        };
        *slot = byte;
        index = index.saturating_add(1);
    }
    Ok(seed)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => byte.checked_sub(b'0'),
        b'a'..=b'f' => byte
            .checked_sub(b'a')
            .and_then(|value| value.checked_add(10)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_seed_accepts_64_lowercase_hex() {
        let text = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
        let seed = parse_seed_hex(text).unwrap();
        assert_eq!(seed[0], 0x00);
        assert_eq!(seed[1], 0x01);
        assert_eq!(seed[15], 0x0f);
        assert_eq!(seed[16], 0x10);
        assert_eq!(seed[31], 0x1f);
    }

    #[test]
    fn parse_seed_accepts_ff() {
        let seed = parse_seed_hex(&"f".repeat(64)).unwrap();
        assert_eq!(seed, [0xff; 32]);
    }

    #[test]
    fn parse_seed_rejects_uppercase() {
        let text = "000102030405060708090A0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
        assert!(parse_seed_hex(text).is_err());
    }

    #[test]
    fn parse_seed_rejects_wrong_length_and_non_hex() {
        assert!(parse_seed_hex("").is_err());
        assert!(parse_seed_hex(&"0".repeat(63)).is_err());
        assert!(parse_seed_hex(&"0".repeat(65)).is_err());
        assert!(parse_seed_hex(&"g".repeat(64)).is_err());
        assert!(parse_seed_hex(&"é".repeat(32)).is_err());
    }

    #[test]
    fn os_seed_returns_32_bytes() {
        let a = read_os_seed().unwrap();
        let b = read_os_seed().unwrap();
        assert_eq!(a.len(), 32);
        assert_eq!(b.len(), 32);
        assert_ne!(a, b);
    }
}
