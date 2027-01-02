//! Contrat d'evenement : schema, registre et coherence d'une ligne NDJSON.
//! Partage par le sink de test et le recepteur (ADR-0012 D22). Les schemas
//! sont fournis deja lus : ce module ne fait aucune E/S.

use jsonschema::Validator;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::events::EVENT_SCHEMA_VERSION;
use crate::events::{ErrorBody, EventEnvelope, EventKind, Integrity, RuleEventBody, RuleRef};
use crate::events_v2::{EVENT_SCHEMA_VERSION_V2, EventEnvelopeV2};
use crate::registry::EventRegistry;
use crate::{AttackTechnique, EventCategory, MAX_EVENT_BYTES_CAP, Severity};

/// Validateurs d'enveloppe et registres des deux versions.
pub struct EventContract {
    /// Validateur du schema d'enveloppe 0.1.
    pub event: Validator,
    /// Registre 0.1.
    pub registry: EventRegistry,
    /// Validateur du schema d'enveloppe 0.2.
    pub event_v2: Validator,
    /// Registre 0.2.
    pub registry_v2: EventRegistry,
}

fn compile(schema: &Value) -> Result<Validator, String> {
    jsonschema::draft202012::options()
        .should_validate_formats(true)
        .build(schema)
        .map_err(|error| format!("compilation du schema impossible: {error}"))
}

fn check_schema(validator: &Validator, value: &Value) -> Result<(), String> {
    let mut errors = validator.iter_errors(value);
    let Some(first) = errors.next() else {
        return Ok(());
    };
    let path = first.instance_path().to_string();
    let count = 1usize.saturating_add(errors.count());
    Err(format!(
        "evenement: validation echouee ({count} erreur(s)), premiere a {path}: {first}"
    ))
}

/// Type la valeur et exige que la ligne recue soit sa serialisation compacte :
/// sinon une cle repetee ou des espaces, ignores a la lecture, seraient
/// stockes sans etre couverts par l'empreinte.
fn canonical<T>(value: &Value, line: &str) -> Result<EventHeader, String>
where
    T: DeserializeOwned + Serialize,
    EventHeader: From<T>,
{
    let typed: T = serde_json::from_value(value.clone())
        .map_err(|error| format!("enveloppe typee invalide: {error}"))?;
    let written = serde_json::to_string(&typed).map_err(|error| error.to_string())?;
    if written != line {
        return Err("ligne non canonique".to_owned());
    }
    Ok(EventHeader::from(typed))
}

impl EventContract {
    /// Compile les deux schemas d'enveloppe et controle les deux registres.
    pub fn new(
        schema: &Value,
        registry: Value,
        schema_v2: &Value,
        registry_v2: Value,
    ) -> Result<Self, String> {
        let parse = |value: Value, version: &str| {
            let registry: EventRegistry = serde_json::from_value(value)
                .map_err(|error| format!("registre invalide: {error}"))?;
            registry.validate_consistency(version)?;
            Ok::<_, String>(registry)
        };
        Ok(Self {
            event: compile(schema)?,
            registry: parse(registry, EVENT_SCHEMA_VERSION)?,
            event_v2: compile(schema_v2)?,
            registry_v2: parse(registry_v2, EVENT_SCHEMA_VERSION_V2)?,
        })
    }

    /// Valide une ligne NDJSON d'evenement (taille, schema, registre,
    /// coherence genre/corps/triplet) et renvoie l'enveloppe typee.
    pub fn validate_line(&self, line: &str) -> Result<ValidatedEvent, String> {
        if line.is_empty() {
            return Err("ligne vide".to_owned());
        }
        if line.contains('\n') || line.contains('\r') {
            return Err("retour ligne interdit dans une ligne d'evenement".to_owned());
        }
        let length = u64::try_from(line.len()).unwrap_or(u64::MAX);
        if length > MAX_EVENT_BYTES_CAP {
            return Err(format!(
                "ligne trop longue ({length} octets > {MAX_EVENT_BYTES_CAP})"
            ));
        }
        if !line.starts_with("{\"schema_version\":") {
            return Err("le premier champ serialise doit etre schema_version".to_owned());
        }
        let value: Value =
            serde_json::from_str(line).map_err(|error| format!("JSON invalide: {error}"))?;
        let second =
            value.get("schema_version").and_then(Value::as_str) == Some(EVENT_SCHEMA_VERSION_V2);
        let (validator, registry) = if second {
            (&self.event_v2, &self.registry_v2)
        } else {
            (&self.event, &self.registry)
        };
        check_schema(validator, &value)?;
        let envelope = if second {
            canonical::<EventEnvelopeV2>(&value, line)?
        } else {
            canonical::<EventEnvelope>(&value, line)?
        };
        Self::check_registry(registry, &envelope, &value)?;
        if second {
            let declared = value.get("defense_classification");
            let event_type = envelope
                .rule_event
                .as_ref()
                .map(|body| body.event_type.as_str())
                .or_else(|| {
                    envelope
                        .input_error
                        .as_ref()
                        .map(|body| body.event_type.as_str())
                })
                .or_else(|| {
                    envelope
                        .engine_error
                        .as_ref()
                        .map(|body| body.event_type.as_str())
                })
                .unwrap_or_default();
            let expected = serde_json::to_value(registry.classification(event_type)).ok();
            if declared != expected.as_ref() {
                return Err(format!("classe defensive divergente pour {event_type}"));
            }
        }
        Ok(ValidatedEvent { envelope, value })
    }

    pub(crate) fn check_registry(
        registry: &EventRegistry,
        envelope: &EventHeader,
        value: &Value,
    ) -> Result<(), String> {
        if envelope.schema_version != registry.envelope_schema_version {
            return Err(format!(
                "schema_version {} hors registre",
                envelope.schema_version
            ));
        }
        match envelope.event_kind {
            EventKind::RuleEvent => {
                let Some(body) = envelope.rule_event.as_ref() else {
                    return Err("rule_event absent".to_owned());
                };
                if envelope.input_error.is_some() || envelope.engine_error.is_some() {
                    return Err("corps d'erreur present sur rule_event".to_owned());
                }
                if envelope.rule.is_none() {
                    return Err("rule absente sur rule_event".to_owned());
                }
                let Some(entry) = registry.find(&body.event_type) else {
                    return Err(format!("type de regle hors registre: {}", body.event_type));
                };
                if entry.kind != "rule_event" {
                    return Err(format!(
                        "type {} n'est pas de genre rule_event",
                        body.event_type
                    ));
                }
                let category = category_name(body.category);
                let severity = severity_name(body.severity);
                if entry.category != category || entry.severity != severity {
                    return Err(format!(
                        "triplet (type, category, severity) divergent pour {}: ({category}, {severity})",
                        body.event_type
                    ));
                }
                Self::check_attack(
                    registry,
                    &body.attack,
                    entry.attack_techniques_allowed,
                    value.pointer("/rule_event/attack"),
                )
            }
            EventKind::InputError => {
                let Some(body) = envelope.input_error.as_ref() else {
                    return Err("input_error absent".to_owned());
                };
                if envelope.rule_event.is_some() || envelope.engine_error.is_some() {
                    return Err("corps multiples sur input_error".to_owned());
                }
                Self::check_error_body(
                    registry,
                    &body.event_type,
                    body.category,
                    body.severity,
                    &body.code,
                    "input_error",
                    value
                        .pointer("/input_error/code")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                    "input.error",
                )
            }
            EventKind::EngineError => {
                let Some(body) = envelope.engine_error.as_ref() else {
                    return Err("engine_error absent".to_owned());
                };
                if envelope.rule_event.is_some() || envelope.input_error.is_some() {
                    return Err("corps multiples sur engine_error".to_owned());
                }
                Self::check_error_body(
                    registry,
                    &body.event_type,
                    body.category,
                    body.severity,
                    &body.code,
                    "engine_error",
                    value
                        .pointer("/engine_error/code")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                    "engine.error",
                )
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn check_error_body(
        registry: &EventRegistry,
        event_type: &str,
        category: EventCategory,
        severity: Severity,
        code: &str,
        kind: &str,
        raw_code: &str,
        expected_type: &str,
    ) -> Result<(), String> {
        if event_type != expected_type {
            return Err(format!(
                "type d'erreur inattendu: {event_type} (attendu {expected_type})"
            ));
        }
        if code != raw_code {
            return Err("code d'erreur incoherent".to_owned());
        }
        let Some(entry) = registry.find(event_type) else {
            return Err(format!("type d'erreur hors registre: {event_type}"));
        };
        if entry.kind != kind {
            return Err(format!("genre de registre divergent pour {event_type}"));
        }
        let category_name = category_name(category);
        let severity_name = severity_name(severity);
        if entry.category != category_name || entry.severity != severity_name {
            return Err(format!(
                "triplet divergent pour {event_type}: ({category_name}, {severity_name})"
            ));
        }
        if !entry.codes.iter().any(|allowed| allowed == code) {
            return Err(format!(
                "code d'erreur hors registre pour {event_type}: {code}"
            ));
        }
        Ok(())
    }

    pub(crate) fn check_attack(
        registry: &EventRegistry,
        attack: &[AttackTechnique],
        allowed: bool,
        raw_attack: Option<&Value>,
    ) -> Result<(), String> {
        if let Some(array) = raw_attack.and_then(Value::as_array)
            && array.len() != attack.len()
        {
            return Err("liste attack incoherente".to_owned());
        }
        if !allowed && !attack.is_empty() {
            return Err("techniques ATT&CK interdites pour ce type".to_owned());
        }
        for technique in attack {
            let framework = serde_json::to_value(&technique.framework)
                .ok()
                .and_then(|value| value.as_str().map(str::to_owned))
                .unwrap_or_default();
            if !registry
                .attack_frameworks
                .iter()
                .any(|item| item == &framework)
            {
                return Err(format!("framework ATT&CK hors registre: {framework}"));
            }
        }
        Ok(())
    }
}

fn category_name(category: EventCategory) -> String {
    match serde_json::to_value(category) {
        Ok(Value::String(text)) => text,
        _ => String::new(),
    }
}

fn severity_name(severity: Severity) -> String {
    match serde_json::to_value(severity) {
        Ok(Value::String(text)) => text,
        _ => String::new(),
    }
}

/// Champs communs aux enveloppes 0.1 et 0.2.
#[derive(Debug, Clone)]
pub struct EventHeader {
    /// Version du schema.
    pub schema_version: String,
    /// Identifiant de l'evenement.
    pub event_id: String,
    /// Genre.
    pub event_kind: EventKind,
    /// Regle concernee.
    pub rule: Option<RuleRef>,
    /// Corps d'evenement de regle.
    pub rule_event: Option<RuleEventBody>,
    /// Corps d'erreur d'entree.
    pub input_error: Option<ErrorBody>,
    /// Corps d'erreur interne.
    pub engine_error: Option<ErrorBody>,
    /// Chainage.
    pub integrity: Integrity,
}

impl From<EventEnvelope> for EventHeader {
    fn from(event: EventEnvelope) -> Self {
        Self {
            schema_version: event.schema_version,
            event_id: event.event_id,
            event_kind: event.event_kind,
            rule: event.rule,
            rule_event: event.rule_event,
            input_error: event.input_error,
            engine_error: event.engine_error,
            integrity: event.integrity,
        }
    }
}

impl From<EventEnvelopeV2> for EventHeader {
    fn from(event: EventEnvelopeV2) -> Self {
        Self {
            schema_version: event.schema_version,
            event_id: event.event_id,
            event_kind: event.event_kind,
            rule: event.rule,
            rule_event: event.rule_event,
            input_error: event.input_error,
            engine_error: event.engine_error,
            integrity: Integrity {
                stream_id: event.integrity.stream_id,
                sequence: event.integrity.sequence,
                prev_hash: event.integrity.prev_hash,
                hash: event.integrity.hash,
            },
        }
    }
}

/// Enveloppe validee (typee + valeur JSON d'origine).
#[derive(Debug, Clone)]
pub struct ValidatedEvent {
    /// Champs communs types.
    pub envelope: EventHeader,
    /// Valeur JSON validee.
    pub value: Value,
}
