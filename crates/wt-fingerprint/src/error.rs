//! Erreurs typees du moteur d'empreinte (fail-closed).

use std::fmt;

use crate::profile::{CapabilityMode, CapabilityName, LatencyMode};

/// Erreur de deserialisation, de validation ou de resolution d'un profil.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileError {
    /// Profil JSON malforme, champ inconnu, valeur manquante ou de type incorrect.
    Json(String),
    /// Aucune regle fournie ne correspond a la reference du profil.
    RuleNotFound { rule_id: String },
    /// Plusieurs regles fournies portent l'identifiant reference.
    DuplicateRule { rule_id: String },
    /// Version de regle divergente entre le profil et le paquet fourni.
    RuleVersionMismatch {
        rule_id: String,
        expected: String,
        actual: String,
    },
    /// Schema de regle different de `wt.rule/0.1`.
    RuleSchemaMismatch {
        rule_id: String,
        expected: String,
        actual: String,
    },
    /// Corps de ressource par defaut invalide (base64 strict refuse).
    ResourceBodyInvalid {
        rule_id: String,
        path: String,
        detail: String,
    },
    /// Capacite declaree plusieurs fois dans un profil.
    DuplicateCapability { capability: CapabilityName },
    /// Mode de capacite incompatible avec la forme de sa cible.
    CapabilityTargetMismatch {
        capability: CapabilityName,
        mode: CapabilityMode,
    },
    /// Mode `calibrated` sans preuve de calibration.
    CalibrationProofMissing { capability: CapabilityName },
    /// Mode `observed` ou `unsupported` marque `required: true`.
    ObservedCapabilityRequired { capability: CapabilityName },
    /// Champs de latence incompatibles avec le mode declare.
    LatencyMeasurementMismatch { mode: LatencyMode },
    /// Echec de serialisation ou de canonicalisation du profil resolu.
    Canonical(String),
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ProfileError {}

/// Erreur de rendu HTTP/1.x octet-exact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RenderError {
    /// Statut absent de la table des phrases de raison.
    UnknownStatus(u16),
    /// En-tete du plan en collision avec un en-tete gere par le moteur.
    ReservedHeader { name: String },
    /// Nom d'en-tete contenant CR, LF ou NUL.
    InvalidHeaderName { name: String },
    /// Valeur d'en-tete contenant CR, LF ou NUL.
    InvalidHeaderValue { name: String },
    /// Date injectee vide ou contenant CR, LF ou NUL.
    InvalidDate,
}

impl fmt::Display for RenderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for RenderError {}

/// Erreur de decodage d'un corps statique.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourceError {
    /// Base64 standard invalide.
    InvalidBase64 { detail: String },
}

impl fmt::Display for ResourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ResourceError {}
