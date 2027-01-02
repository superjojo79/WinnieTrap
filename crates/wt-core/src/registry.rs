//! Registre d'evenements `wt.event.registry/0.1` et `0.2` (ADR-0001 D20).

use serde::Deserialize;

use crate::events_v2::{DefenseClassification, EVENT_SCHEMA_VERSION_V2};

/// Format attendu du registre 0.2.
const REGISTRY_SCHEMA_V2: &str = "wt.event.registry/0.2";
/// Format attendu du registre 0.1.
pub const REGISTRY_SCHEMA: &str = "wt.event.registry/0.1";
/// Format attendu du schema de regle.
pub const RULE_SCHEMA_VERSION: &str = "wt.rule/0.1";

fn violation(message: impl Into<String>) -> String {
    message.into()
}

/// Entree du registre d'evenements.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryEvent {
    /// Type d'evenement.
    #[serde(rename = "type")]
    pub event_type: String,
    /// Genre (`rule_event`, `input_error`, `engine_error`).
    pub kind: String,
    /// Categorie.
    pub category: String,
    /// Severite.
    pub severity: String,
    /// Techniques ATT&CK autorisees (absent pour les erreurs).
    #[serde(default)]
    pub attack_techniques_allowed: bool,
    /// Description.
    pub description: String,
    /// Classe defensive (registre 0.2 uniquement).
    #[serde(default)]
    pub defense_classification: Option<DefenseClassification>,
    /// Codes fermes (evenements d'erreur uniquement).
    #[serde(default)]
    pub codes: Vec<String>,
}

/// Entree reservee du registre.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReservedEvent {
    /// Type reserve.
    #[serde(rename = "type")]
    pub event_type: String,
    /// Statut.
    pub status: String,
    /// Version d'arrivee.
    pub available_from: String,
    /// Motif.
    pub reason: String,
}

/// Registre d'evenements `wt.event.registry/0.1` ou `0.2`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventRegistry {
    /// Schema du registre.
    pub registry_schema: String,
    /// Version du registre.
    pub registry_version: String,
    /// Description.
    pub description: String,
    /// Version d'enveloppe declaree.
    pub envelope_schema_version: String,
    /// Identifiant du schema d'enveloppe.
    pub envelope_schema_id: String,
    /// Fichier du schema d'enveloppe.
    pub envelope_schema_file: String,
    /// Version du schema de regle.
    pub rule_schema_version: String,
    /// Genres d'evenements admis.
    pub event_kinds: Vec<String>,
    /// Categories admises.
    pub categories: Vec<String>,
    /// Severites admises.
    pub severities: Vec<String>,
    /// Frameworks ATT&CK admis.
    pub attack_frameworks: Vec<String>,
    /// Classes defensives admises (registre 0.2 uniquement).
    #[serde(default)]
    pub defense_classifications: Vec<DefenseClassification>,
    /// Types d'evenements declares.
    pub events: Vec<RegistryEvent>,
    /// Types reserves (non emis en 0.1).
    #[serde(default)]
    pub reserved: Vec<ReservedEvent>,
}

impl EventRegistry {
    /// Evenement de registre par type.
    pub fn find(&self, event_type: &str) -> Option<&RegistryEvent> {
        self.events
            .iter()
            .find(|event| event.event_type == event_type)
    }

    /// Evenement de registre par genre.
    pub fn find_kind(&self, kind: &str) -> Option<&RegistryEvent> {
        self.events.iter().find(|event| event.kind == kind)
    }

    /// Classe defensive d'un type ; `not_eligible` si le registre n'en dit rien.
    pub fn classification(&self, event_type: &str) -> DefenseClassification {
        self.find(event_type)
            .and_then(|event| event.defense_classification)
            .unwrap_or(DefenseClassification::NotEligible)
    }

    pub(crate) fn validate_consistency(&self, version: &str) -> Result<(), String> {
        let second = version == EVENT_SCHEMA_VERSION_V2;
        let (registry_schema, envelope_file) = if second {
            (REGISTRY_SCHEMA_V2, "wt.event-0.2.schema.json")
        } else {
            (REGISTRY_SCHEMA, "wt.event-0.1.schema.json")
        };
        if self
            .events
            .iter()
            .any(|event| event.defense_classification.is_some() != second)
        {
            return Err(violation(
                "registre: classe defensive attendue pour chaque type en 0.2 seulement",
            ));
        }
        if self.registry_schema != registry_schema {
            return Err(violation(format!(
                "registre: registry_schema attendu {registry_schema}, recu {}",
                self.registry_schema
            )));
        }
        if self.envelope_schema_version != version {
            return Err(violation(format!(
                "registre: envelope_schema_version attendu {version}, recu {}",
                self.envelope_schema_version
            )));
        }
        if self.envelope_schema_file != envelope_file {
            return Err(violation(format!(
                "registre: fichier d'enveloppe inattendu {}",
                self.envelope_schema_file
            )));
        }
        if self.rule_schema_version != RULE_SCHEMA_VERSION {
            return Err(violation(format!(
                "registre: rule_schema_version attendu {RULE_SCHEMA_VERSION}, recu {}",
                self.rule_schema_version
            )));
        }
        if self.events.is_empty() {
            return Err(violation("registre: aucun type d'evenement declare"));
        }
        for kind in ["rule_event", "input_error", "engine_error"] {
            if !self.event_kinds.iter().any(|declared| declared == kind) {
                return Err(violation(format!("registre: genre manquant {kind}")));
            }
            if self.find_kind(kind).is_none() {
                return Err(violation(format!(
                    "registre: aucun evenement pour le genre {kind}"
                )));
            }
        }
        for (index, event) in self.events.iter().enumerate() {
            if self
                .events
                .iter()
                .skip(index.saturating_add(1))
                .any(|other| other.event_type == event.event_type)
            {
                return Err(violation(format!(
                    "registre: type duplique {}",
                    event.event_type
                )));
            }
            if !self.event_kinds.iter().any(|kind| kind == &event.kind) {
                return Err(violation(format!(
                    "registre: genre inconnu pour {}",
                    event.event_type
                )));
            }
            if !self.categories.iter().any(|item| item == &event.category) {
                return Err(violation(format!(
                    "registre: categorie inconnue pour {}",
                    event.event_type
                )));
            }
            if !self.severities.iter().any(|item| item == &event.severity) {
                return Err(violation(format!(
                    "registre: severite inconnue pour {}",
                    event.event_type
                )));
            }
        }
        Ok(())
    }
}
