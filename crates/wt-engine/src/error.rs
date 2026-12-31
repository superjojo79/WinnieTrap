//! Erreurs typees du moteur.

use std::fmt;

/// Erreur du moteur : code stable et message lisible (jamais de donnee
/// attaquant non filtree dans les diagnostics).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineError {
    /// Code court stable (`cli`, `schema`, `io`, `spool`, ...).
    pub code: &'static str,
    /// Message diagnostic.
    pub message: String,
}

impl EngineError {
    /// Construit une erreur.
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// Ajoute un contexte au message.
    #[must_use]
    pub fn with_context(mut self, context: &str) -> Self {
        self.message = format!("{context}: {}", self.message);
        self
    }
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.code, self.message)
    }
}

impl std::error::Error for EngineError {}

/// Alias de resultat du moteur.
pub type Result<T> = std::result::Result<T, EngineError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_formats_code_and_message_and_context_is_prefixed() {
        let error = EngineError::new("cli", "option invalide").with_context("arguments");
        assert_eq!(error.to_string(), "[cli] arguments: option invalide");
    }
}
