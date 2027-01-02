//! TCP Fast Open doit etre inactif sur la socket d'ecoute : sinon des donnees
//! arrivent avant la fin de la poignee de main et `accept()` ne prouve plus que
//! l'adresse source a repondu (`wt.event/0.2`).
//!
//! Le leurre ne pose jamais l'option sur sa socket. Reste le reglage Linux qui
//! l'active sur toute ecoute. Il est lu au demarrage seulement : un changement
//! ulterieur n'est pas vu.

use std::path::Path;

use crate::engine::EventVersion;
use crate::error::{EngineError, Result};

/// Reglage Linux lu au demarrage.
pub const SYSCTL_PATH: &str = "/proc/sys/net/ipv4/tcp_fastopen";
/// Bits « cote serveur » (`0x2`) et « toutes les ecoutes, sans option de
/// socket » (`0x400`) de `net.ipv4.tcp_fastopen`.
const FORCED_ON_EVERY_LISTENER: u32 = 0x402;

/// Refuse un reglage qui active TCP Fast Open sur toute ecoute, ou illisible.
pub fn check_sysctl(content: &str) -> Result<()> {
    let value: u32 = content.trim().parse().map_err(|_| {
        EngineError::new(
            "listen",
            "net.ipv4.tcp_fastopen illisible : refus par prudence",
        )
    })?;
    if value & FORCED_ON_EVERY_LISTENER == FORCED_ON_EVERY_LISTENER {
        return Err(EngineError::new(
            "listen",
            format!(
                "net.ipv4.tcp_fastopen={value} active TCP Fast Open sur toute ecoute : \
                 retirer le bit 0x400, ou lancer le banc d'essai en wt.event/0.1"
            ),
        ));
    }
    Ok(())
}

/// Verifie le reglage de l'hote avant d'ouvrir l'ecoute, en 0.2 seulement.
/// Hors Linux, une ecoute sans option de socket n'a pas TCP Fast Open.
pub fn check_listener_tcp_fast_open(version: EventVersion, sysctl: &Path) -> Result<()> {
    if version != EventVersion::V02 || !cfg!(target_os = "linux") {
        return Ok(());
    }
    let content = std::fs::read_to_string(sysctl).map_err(|error| {
        EngineError::new(
            "listen",
            format!("net.ipv4.tcp_fastopen illisible : {error}"),
        )
    })?;
    check_sysctl(&content)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_fast_open_left_to_the_socket_option() {
        for value in ["0", "1\n", "2", "3", "1024", "1025", "519"] {
            assert!(check_sysctl(value).is_ok(), "{value}");
        }
    }

    #[test]
    fn refuses_fast_open_forced_on_every_listener() {
        for value in ["1026", "1027\n", "1543"] {
            assert!(check_sysctl(value).is_err(), "{value}");
        }
    }

    #[test]
    fn refuses_an_unreadable_value() {
        for value in ["", "abc", "-1"] {
            assert!(check_sysctl(value).is_err(), "{value}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn host_setting_is_checked_in_0_2_only() {
        let path = std::env::temp_dir().join(format!("wt-tfo-{}", std::process::id()));
        std::fs::write(&path, "1027\n").unwrap();
        assert!(check_listener_tcp_fast_open(EventVersion::V02, &path).is_err());
        assert!(check_listener_tcp_fast_open(EventVersion::V01, &path).is_ok());
        std::fs::write(&path, "1\n").unwrap();
        assert!(check_listener_tcp_fast_open(EventVersion::V02, &path).is_ok());
        std::fs::remove_file(&path).unwrap();
        assert!(check_listener_tcp_fast_open(EventVersion::V02, &path).is_err());
    }
}
