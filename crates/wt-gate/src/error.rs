//! Diagnostics structures du gate.

use serde::Serialize;

/// Diagnostic structure emis par une commande du gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Diagnostic {
    /// Code stable (par exemple `E_SCHEMA`, `E_PROFILE_INCOHERENT`).
    pub code: String,
    /// Chemin logique ou fichier concerne.
    pub path: String,
    /// Message lisible.
    pub message: String,
    /// Valeur requise (optionnelle, pour les diagnostics de capacites).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required: Option<String>,
    /// Valeur annoncee (optionnelle, pour les diagnostics de capacites).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub announced: Option<String>,
}

impl Diagnostic {
    /// Construit un diagnostic simple.
    pub fn new(
        code: impl Into<String>,
        path: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            path: path.into(),
            message: message.into(),
            required: None,
            announced: None,
        }
    }

    /// Ajoute les valeurs requise et annoncee.
    pub fn with_values(
        mut self,
        required: Option<impl Into<String>>,
        announced: Option<impl Into<String>>,
    ) -> Self {
        self.required = required.map(Into::into);
        self.announced = announced.map(Into::into);
        self
    }
}

/// Erreur interne du gate (message structure).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateError {
    /// Diagnostic associe.
    pub diagnostic: Diagnostic,
}

impl GateError {
    /// Construit une erreur a partir d'un code, d'un chemin et d'un message.
    pub fn new(
        code: impl Into<String>,
        path: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            diagnostic: Diagnostic::new(code, path, message),
        }
    }
}

impl std::fmt::Display for GateError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{} [{}] {}",
            self.diagnostic.code, self.diagnostic.path, self.diagnostic.message
        )
    }
}

impl std::error::Error for GateError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gate_error_display_includes_code_path_and_message() {
        let error = GateError::new("E_DEMO", "some.path", "message explicite");
        assert_eq!(error.to_string(), "E_DEMO [some.path] message explicite");
    }
}
