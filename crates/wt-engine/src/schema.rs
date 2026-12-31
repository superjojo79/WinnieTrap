//! Chargement strict des schemas JSON (rule, profile, event, backend) et du
//! registre d'evenements, validation locale sans reseau (ADR-0002 D23,
//! ADR-0005 D9-D12, D14).

use std::fs;
use std::path::Path;

use jsonschema::Validator;
use serde::Deserialize;
use serde_json::Value;
use wt_core::{
    AttackTechnique, EVENT_SCHEMA_VERSION, EventCategory, EventEnvelope, EventKind,
    MAX_EVENT_BYTES_CAP, Severity,
};

use crate::error::{EngineError, Result};

/// Taille maximale d'un fichier de configuration/schema charge au demarrage.
pub const MAX_CONFIG_FILE_BYTES: u64 = 8_388_608;
/// Chemin relatif du schema de regle.
pub const RULE_SCHEMA_REL: &str = "rule/0.1/rule.schema.json";
/// Chemin relatif du schema de profil de leurre.
pub const PROFILE_SCHEMA_REL: &str = "decoy/0.1/profile.schema.json";
/// Chemin relatif du schema d'evenement.
pub const EVENT_SCHEMA_REL: &str = "event/0.1/wt.event-0.1.schema.json";
/// Chemin relatif du registre d'evenements.
pub const REGISTRY_REL: &str = "event/0.1/registry.json";
/// Chemin relatif du schema de descripteur de backend.
pub const BACKEND_SCHEMA_REL: &str = "backend/0.1/descriptor.schema.json";
/// Format attendu du registre.
pub const REGISTRY_SCHEMA: &str = "wt.event.registry/0.1";
/// Format attendu du schema de regle.
pub const RULE_SCHEMA_VERSION: &str = "wt.rule/0.1";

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

/// Registre d'evenements `wt.event.registry/0.1`.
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

    fn validate_consistency(&self) -> Result<()> {
        if self.registry_schema != REGISTRY_SCHEMA {
            return Err(EngineError::new(
                "schema",
                format!(
                    "registre: registry_schema attendu {REGISTRY_SCHEMA}, recu {}",
                    self.registry_schema
                ),
            ));
        }
        if self.envelope_schema_version != EVENT_SCHEMA_VERSION {
            return Err(EngineError::new(
                "schema",
                format!(
                    "registre: envelope_schema_version attendu {EVENT_SCHEMA_VERSION}, recu {}",
                    self.envelope_schema_version
                ),
            ));
        }
        if self.envelope_schema_file != "wt.event-0.1.schema.json" {
            return Err(EngineError::new(
                "schema",
                format!(
                    "registre: fichier d'enveloppe inattendu {}",
                    self.envelope_schema_file
                ),
            ));
        }
        if self.rule_schema_version != RULE_SCHEMA_VERSION {
            return Err(EngineError::new(
                "schema",
                format!(
                    "registre: rule_schema_version attendu {RULE_SCHEMA_VERSION}, recu {}",
                    self.rule_schema_version
                ),
            ));
        }
        if self.events.is_empty() {
            return Err(EngineError::new(
                "schema",
                "registre: aucun type d'evenement declare",
            ));
        }
        for kind in ["rule_event", "input_error", "engine_error"] {
            if !self.event_kinds.iter().any(|declared| declared == kind) {
                return Err(EngineError::new(
                    "schema",
                    format!("registre: genre manquant {kind}"),
                ));
            }
            if self.find_kind(kind).is_none() {
                return Err(EngineError::new(
                    "schema",
                    format!("registre: aucun evenement pour le genre {kind}"),
                ));
            }
        }
        for (index, event) in self.events.iter().enumerate() {
            if self
                .events
                .iter()
                .skip(index.saturating_add(1))
                .any(|other| other.event_type == event.event_type)
            {
                return Err(EngineError::new(
                    "schema",
                    format!("registre: type duplique {}", event.event_type),
                ));
            }
            if !self.event_kinds.iter().any(|kind| kind == &event.kind) {
                return Err(EngineError::new(
                    "schema",
                    format!("registre: genre inconnu pour {}", event.event_type),
                ));
            }
            if !self.categories.iter().any(|item| item == &event.category) {
                return Err(EngineError::new(
                    "schema",
                    format!("registre: categorie inconnue pour {}", event.event_type),
                ));
            }
            if !self.severities.iter().any(|item| item == &event.severity) {
                return Err(EngineError::new(
                    "schema",
                    format!("registre: severite inconnue pour {}", event.event_type),
                ));
            }
        }
        Ok(())
    }
}

/// Ensemble des validateurs et du registre charges depuis `--schema`.
pub struct SchemaSet {
    /// Validateur du schema de regle.
    pub rule: Validator,
    /// Validateur du schema de profil.
    pub profile: Validator,
    /// Validateur du schema d'enveloppe d'evenement.
    pub event: Validator,
    /// Validateur du schema de descripteur de backend.
    pub backend: Validator,
    /// Registre d'evenements.
    pub registry: EventRegistry,
}

impl SchemaSet {
    /// Charge et compile tous les schemas depuis la racine `schema/`.
    pub fn load(schema_root: &Path) -> Result<Self> {
        let metadata = fs::metadata(schema_root).map_err(|error| {
            EngineError::new(
                "schema",
                format!(
                    "racine de schema inaccessible {}: {error}",
                    schema_root.display()
                ),
            )
        })?;
        if !metadata.is_dir() {
            return Err(EngineError::new(
                "schema",
                format!("racine de schema non repertoire: {}", schema_root.display()),
            ));
        }
        let rule = compile_schema(&schema_root.join(RULE_SCHEMA_REL), "rule")?;
        let profile = compile_schema(&schema_root.join(PROFILE_SCHEMA_REL), "profile")?;
        let event = compile_schema(&schema_root.join(EVENT_SCHEMA_REL), "event")?;
        let backend = compile_schema(&schema_root.join(BACKEND_SCHEMA_REL), "backend")?;
        let registry_value =
            read_bounded_json(&schema_root.join(REGISTRY_REL), "registre d'evenements")?;
        let registry: EventRegistry = serde_json::from_value(registry_value)
            .map_err(|error| EngineError::new("schema", format!("registre invalide: {error}")))?;
        registry.validate_consistency()?;
        Ok(Self {
            rule,
            profile,
            event,
            backend,
            registry,
        })
    }

    /// Valide une valeur JSON de regle.
    pub fn validate_rule_value(&self, value: &Value) -> Result<()> {
        validate_with(&self.rule, value, "regle")
    }

    /// Valide une valeur JSON de profil.
    pub fn validate_profile_value(&self, value: &Value) -> Result<()> {
        validate_with(&self.profile, value, "profil")
    }

    /// Valide une valeur JSON d'enveloppe d'evenement.
    pub fn validate_event_value(&self, value: &Value) -> Result<()> {
        validate_with(&self.event, value, "evenement")
    }

    /// Valide une valeur JSON de descripteur de backend.
    pub fn validate_backend_value(&self, value: &Value) -> Result<()> {
        validate_with(&self.backend, value, "descripteur de backend")
    }

    /// Valide une ligne NDJSON d'evenement (taille, schema, registre,
    /// coherence genre/corps/triplet) et renvoie l'enveloppe typee.
    pub fn validate_event_line(&self, line: &str) -> std::result::Result<ValidatedEvent, String> {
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
        validate_with(&self.event, &value, "evenement").map_err(|error| error.message)?;
        let envelope: EventEnvelope = serde_json::from_value(value.clone())
            .map_err(|error| format!("enveloppe typee invalide: {error}"))?;
        self.check_registry(&envelope, &value)?;
        Ok(ValidatedEvent { envelope, value })
    }

    fn check_registry(
        &self,
        envelope: &EventEnvelope,
        value: &Value,
    ) -> std::result::Result<(), String> {
        if envelope.schema_version != self.registry.envelope_schema_version {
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
                let Some(entry) = self.registry.find(&body.event_type) else {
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
                self.check_attack(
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
                self.check_error_body(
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
                self.check_error_body(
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
    fn check_error_body(
        &self,
        event_type: &str,
        category: EventCategory,
        severity: Severity,
        code: &str,
        kind: &str,
        raw_code: &str,
        expected_type: &str,
    ) -> std::result::Result<(), String> {
        if event_type != expected_type {
            return Err(format!(
                "type d'erreur inattendu: {event_type} (attendu {expected_type})"
            ));
        }
        if code != raw_code {
            return Err("code d'erreur incoherent".to_owned());
        }
        let Some(entry) = self.registry.find(event_type) else {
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

    fn check_attack(
        &self,
        attack: &[AttackTechnique],
        allowed: bool,
        raw_attack: Option<&Value>,
    ) -> std::result::Result<(), String> {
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
            if !self
                .registry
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

/// Enveloppe validee (typee + valeur JSON d'origine).
#[derive(Debug, Clone)]
pub struct ValidatedEvent {
    /// Enveloppe typee.
    pub envelope: EventEnvelope,
    /// Valeur JSON validee.
    pub value: Value,
}

/// Lit un fichier JSON borne : rejette BOM, non-UTF-8, taille excessive.
pub fn read_bounded_json(path: &Path, label: &str) -> Result<Value> {
    let metadata = fs::metadata(path).map_err(|error| {
        EngineError::new(
            "schema",
            format!("{label}: fichier inaccessible {}: {error}", path.display()),
        )
    })?;
    if !metadata.is_file() {
        return Err(EngineError::new(
            "schema",
            format!("{label}: {} n'est pas un fichier", path.display()),
        ));
    }
    if metadata.len() > MAX_CONFIG_FILE_BYTES {
        return Err(EngineError::new(
            "schema",
            format!(
                "{label}: fichier trop volumineux ({} octets > {MAX_CONFIG_FILE_BYTES})",
                metadata.len()
            ),
        ));
    }
    let bytes = fs::read(path).map_err(|error| {
        EngineError::new(
            "schema",
            format!("{label}: lecture impossible {}: {error}", path.display()),
        )
    })?;
    let length = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if length > MAX_CONFIG_FILE_BYTES {
        return Err(EngineError::new(
            "schema",
            format!("{label}: fichier trop volumineux apres lecture"),
        ));
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(EngineError::new(
            "schema",
            format!("{label}: BOM UTF-8 interdit dans {}", path.display()),
        ));
    }
    let text = std::str::from_utf8(&bytes).map_err(|error| {
        EngineError::new(
            "schema",
            format!("{label}: UTF-8 invalide dans {}: {error}", path.display()),
        )
    })?;
    serde_json::from_str(text).map_err(|error| {
        EngineError::new(
            "schema",
            format!("{label}: JSON invalide dans {}: {error}", path.display()),
        )
    })
}

fn compile_schema(path: &Path, label: &str) -> Result<Validator> {
    let value = read_bounded_json(path, label)?;
    jsonschema::draft202012::options()
        .should_validate_formats(true)
        .build(&value)
        .map_err(|error| {
            EngineError::new(
                "schema",
                format!("{label}: compilation du schema impossible: {error}"),
            )
        })
}

fn validate_with(validator: &Validator, value: &Value, label: &str) -> Result<()> {
    let mut errors = validator.iter_errors(value);
    let Some(first) = errors.next() else {
        return Ok(());
    };
    let path = first.instance_path().to_string();
    let detail = first.to_string();
    let count = 1usize.saturating_add(errors.count());
    Err(EngineError::new(
        "schema",
        format!("{label}: validation echouee ({count} erreur(s)), premiere a {path}: {detail}"),
    ))
}

/// Charge un fichier JSON (regle/profil) puis le valide contre le schema.
pub fn load_validated(path: &Path, label: &str, validator: &Validator) -> Result<Value> {
    let value = read_bounded_json(path, label)?;
    validate_with(validator, &value, label)?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use wt_core::Clock;

    fn schema_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../schema")
    }

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    #[test]
    fn load_schema_set_succeeds() {
        let set = SchemaSet::load(&schema_root()).unwrap();
        assert_eq!(set.registry.envelope_schema_version, EVENT_SCHEMA_VERSION);
        assert!(set.registry.find("wt.http.path_traversal").is_some());
        assert!(set.registry.find("input.error").is_some());
        assert!(set.registry.find("engine.error").is_some());
    }

    #[test]
    fn load_schema_set_fails_on_missing_root() {
        let error = SchemaSet::load(&schema_root().join("absent"))
            .err()
            .unwrap();
        assert_eq!(error.code, "schema");
    }

    #[test]
    fn rule_and_profile_values_validate() {
        let set = SchemaSet::load(&schema_root()).unwrap();
        let rule =
            read_bounded_json(&repo_root().join("rules/WT-R-0001/rule.json"), "regle").unwrap();
        set.validate_rule_value(&rule).unwrap();
        let profile = read_bounded_json(
            &repo_root().join("decoys/apache-2.4.49/profile.json"),
            "profil",
        )
        .unwrap();
        set.validate_profile_value(&profile).unwrap();
        let bad = serde_json::json!({"manifest": {}});
        assert!(set.validate_rule_value(&bad).is_err());
    }

    #[test]
    fn validate_event_line_rejects_bad_inputs() {
        let set = SchemaSet::load(&schema_root()).unwrap();
        assert!(set.validate_event_line("").is_err());
        assert!(set.validate_event_line("{}").is_err());
        assert!(
            set.validate_event_line("{\"schema_version\":\"x\"}\n")
                .is_err()
        );
        assert!(
            set.validate_event_line(&format!(
                "{{\"schema_version\":\"wt.event/0.1\",\"x\":\"{}\"}}",
                "a".repeat(20_000)
            ))
            .is_err()
        );
        assert!(
            set.validate_event_line("{\"schema_version\":\"x\"} trailing")
                .is_err()
        );
    }

    #[test]
    fn validate_event_line_accepts_real_engine_event() {
        let set = SchemaSet::load(&schema_root()).unwrap();
        let rule_pkg: wt_core::RulePackage = serde_json::from_value(
            read_bounded_json(&repo_root().join("rules/WT-R-0001/rule.json"), "regle").unwrap(),
        )
        .unwrap();
        let env = wt_core::RenderEnv::new("web-intranet-01", 80);
        let ctx = wt_core::EvalContext::new(&env, [7u8; 32]);
        let request = wt_core::Request::structured(
            "GET",
            "/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd",
            "HTTP/1.1",
            &[("Host", "web-intranet-01")],
            b"",
        );
        let evaluation = wt_core::evaluate_initial(&rule_pkg, &request, &ctx);
        let pending = wt_core::pending_events(&rule_pkg, &evaluation);
        assert!(!pending.is_empty());
        let mut chain = wt_core::EventChain::new("01900000-0000-7000-8000-000000000001");
        let clock = crate::clock::FixedClock {
            epoch_micros: 1_700_000_000_000_000,
            monotonic_ms: 10,
        };
        let mut ids = wt_core::SeededUuidV7::from_seed([9u8; 32]);
        let profile_json = read_bounded_json(
            &repo_root().join("decoys/apache-2.4.49/profile.json"),
            "profil",
        )
        .unwrap();
        let profile =
            wt_fingerprint::DecoyProfile::from_json_str(&profile_json.to_string()).unwrap();
        let resolved = wt_fingerprint::resolve_profile(&profile, &[&rule_pkg]).unwrap();
        let digest = resolved.digest().unwrap();
        let meta = wt_core::EnvelopeMeta {
            decoy: wt_core::DecoyRef {
                id: "apache-2.4.49".to_owned(),
                instance_id: "01900000-0000-7000-8000-000000000002".to_owned(),
            },
            environment: wt_core::Environment {
                backend: wt_core::Backend::PodmanContainer,
                profile_id: resolved.profile_id.clone(),
                profile_digest: digest,
            },
            source: wt_core::Source {
                ip: "127.0.0.1".to_owned(),
                port: 40000,
                transport: wt_core::Transport::Tcp,
                established: true,
            },
        };
        let limits = wt_core::EffectiveLimits::from_rule(&rule_pkg);
        let sealed = chain
            .seal(
                &pending[0],
                &meta,
                clock.epoch_micros(),
                &clock,
                &mut ids,
                limits.max_event_bytes,
            )
            .unwrap();
        let validated = set.validate_event_line(&sealed.line).unwrap();
        assert_eq!(validated.envelope.event_kind, EventKind::RuleEvent);
    }

    #[test]
    fn read_bounded_json_rejects_bom_and_invalid_utf8() {
        let dir = std::env::temp_dir().join(format!("wt-engine-schema-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let bom = dir.join("bom.json");
        fs::write(&bom, b"\xEF\xBB\xBF{}").unwrap();
        assert!(read_bounded_json(&bom, "test").is_err());
        let utf8 = dir.join("utf8.json");
        fs::write(&utf8, b"{\xff}").unwrap();
        assert!(read_bounded_json(&utf8, "test").is_err());
        let ok = dir.join("ok.json");
        fs::write(&ok, b"{\"a\":1}").unwrap();
        assert_eq!(read_bounded_json(&ok, "test").unwrap()["a"], 1);
        assert!(read_bounded_json(&dir.join("missing.json"), "test").is_err());
        assert!(read_bounded_json(&dir, "test").is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    fn seal_test_pending(set: &SchemaSet, pending: &wt_core::PendingEvent) -> ValidatedEvent {
        let rule_pkg: wt_core::RulePackage = serde_json::from_value(
            read_bounded_json(&repo_root().join("rules/WT-R-0001/rule.json"), "regle").unwrap(),
        )
        .unwrap();
        let profile_json = read_bounded_json(
            &repo_root().join("decoys/apache-2.4.49/profile.json"),
            "profil",
        )
        .unwrap();
        let profile =
            wt_fingerprint::DecoyProfile::from_json_str(&profile_json.to_string()).unwrap();
        let resolved = wt_fingerprint::resolve_profile(&profile, &[&rule_pkg]).unwrap();
        let digest = resolved.digest().unwrap();
        let meta = wt_core::EnvelopeMeta {
            decoy: wt_core::DecoyRef {
                id: "apache-2.4.49".to_owned(),
                instance_id: "01900000-0000-7000-8000-000000000002".to_owned(),
            },
            environment: wt_core::Environment {
                backend: wt_core::Backend::PodmanContainer,
                profile_id: resolved.profile_id.clone(),
                profile_digest: digest,
            },
            source: wt_core::Source {
                ip: "127.0.0.1".to_owned(),
                port: 40000,
                transport: wt_core::Transport::Tcp,
                established: true,
            },
        };
        let limits = wt_core::EffectiveLimits::from_rule(&rule_pkg);
        let clock = crate::clock::FixedClock {
            epoch_micros: 1_700_000_000_000_000,
            monotonic_ms: 10,
        };
        let mut chain = wt_core::EventChain::new("01900000-0000-7000-8000-000000000001");
        let mut ids = wt_core::SeededUuidV7::from_seed([9u8; 32]);
        let sealed = chain
            .seal(
                pending,
                &meta,
                clock.epoch_micros(),
                &clock,
                &mut ids,
                limits.max_event_bytes,
            )
            .unwrap();
        set.validate_event_line(&sealed.line).unwrap()
    }

    fn valid_rule_event(set: &SchemaSet) -> ValidatedEvent {
        let rule_pkg: wt_core::RulePackage = serde_json::from_value(
            read_bounded_json(&repo_root().join("rules/WT-R-0001/rule.json"), "regle").unwrap(),
        )
        .unwrap();
        let env = wt_core::RenderEnv::new("web-intranet-01", 80);
        let ctx = wt_core::EvalContext::new(&env, [7u8; 32]);
        let request = wt_core::Request::structured(
            "GET",
            "/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd",
            "HTTP/1.1",
            &[("Host", "web-intranet-01")],
            b"",
        );
        let evaluation = wt_core::evaluate_initial(&rule_pkg, &request, &ctx);
        let pending = wt_core::pending_events(&rule_pkg, &evaluation);
        assert!(!pending.is_empty());
        seal_test_pending(set, &pending[0])
    }

    fn valid_input_error(set: &SchemaSet) -> ValidatedEvent {
        let pending = wt_core::PendingEvent::input_error(
            None,
            wt_core::InputErrorCode::MalformedRequest,
            None,
        );
        seal_test_pending(set, &pending)
    }

    #[test]
    fn registry_find_kind_and_error_entries_work() {
        let set = SchemaSet::load(&schema_root()).unwrap();
        assert_eq!(
            set.registry.find_kind("input_error").unwrap().event_type,
            "input.error"
        );
        assert!(set.registry.find_kind("absent").is_none());
    }

    #[test]
    fn registry_consistency_rejects_each_invariant_violation() {
        let set = SchemaSet::load(&schema_root()).unwrap();

        let mut missing_kind = set.registry.clone();
        missing_kind
            .event_kinds
            .retain(|kind| kind != "input_error");
        let error = missing_kind.validate_consistency().unwrap_err();
        assert!(error.message.contains("genre manquant input_error"));

        let mut bogus_kind = set.registry.clone();
        bogus_kind.events.push(RegistryEvent {
            event_type: "wt.test.bogus-kind".to_owned(),
            kind: "bogus".to_owned(),
            category: "attack".to_owned(),
            severity: "high".to_owned(),
            attack_techniques_allowed: false,
            description: "test".to_owned(),
            codes: Vec::new(),
        });
        let error = bogus_kind.validate_consistency().unwrap_err();
        assert!(error.message.contains("genre inconnu"));

        let mut bogus_category = set.registry.clone();
        bogus_category.events.push(RegistryEvent {
            event_type: "wt.test.bogus-category".to_owned(),
            kind: "rule_event".to_owned(),
            category: "bogus".to_owned(),
            severity: "high".to_owned(),
            attack_techniques_allowed: false,
            description: "test".to_owned(),
            codes: Vec::new(),
        });
        let error = bogus_category.validate_consistency().unwrap_err();
        assert!(error.message.contains("categorie inconnue"));

        let mut bogus_severity = set.registry.clone();
        bogus_severity.events.push(RegistryEvent {
            event_type: "wt.test.bogus-severity".to_owned(),
            kind: "rule_event".to_owned(),
            category: "attack".to_owned(),
            severity: "bogus".to_owned(),
            attack_techniques_allowed: false,
            description: "test".to_owned(),
            codes: Vec::new(),
        });
        let error = bogus_severity.validate_consistency().unwrap_err();
        assert!(error.message.contains("severite inconnue"));

        let mut empty = set.registry.clone();
        empty.events.clear();
        assert!(empty.validate_consistency().is_err());
    }

    #[test]
    fn profile_and_event_schema_validators_reject_invalid_values() {
        let set = SchemaSet::load(&schema_root()).unwrap();
        assert!(set.validate_profile_value(&serde_json::json!({})).is_err());
        assert!(set.validate_event_value(&serde_json::json!({})).is_err());
    }

    #[test]
    fn event_line_rejects_cr_lf_and_length_boundaries() {
        let set = SchemaSet::load(&schema_root()).unwrap();
        for line in [
            "{\"schema_version\":\"x\"}\n",
            "{\"schema_version\":\"x\"}\r",
        ] {
            let error = set.validate_event_line(line).unwrap_err();
            assert!(error.contains("retour ligne interdit"), "{error}");
        }
        let prefix = "{\"schema_version\":\"wt.event/0.1\",\"x\":\"";
        let suffix = "\"}";
        let max = usize::try_from(MAX_EVENT_BYTES_CAP).unwrap();
        let padding = max - prefix.len() - suffix.len();
        let exact = format!("{prefix}{}{suffix}", "a".repeat(padding));
        assert_eq!(exact.len(), max);
        let error = set.validate_event_line(&exact).unwrap_err();
        assert!(!error.contains("trop longue"), "{error}");
        let over = format!("{prefix}{}{suffix}", "a".repeat(padding + 1));
        assert_eq!(over.len(), max + 1);
        let error = set.validate_event_line(&over).unwrap_err();
        assert!(error.contains("trop longue"), "{error}");
    }

    #[test]
    fn check_registry_rejects_error_body_on_rule_event() {
        let set = SchemaSet::load(&schema_root()).unwrap();
        let validated = valid_rule_event(&set);
        let mut extra_input = validated.envelope.clone();
        extra_input.input_error = Some(
            serde_json::from_value(serde_json::json!({
                "type": "input.error",
                "category": "error",
                "severity": "low",
                "code": "malformed_request"
            }))
            .unwrap(),
        );
        assert!(set.check_registry(&extra_input, &validated.value).is_err());
        let mut extra_engine = validated.envelope.clone();
        extra_engine.engine_error = Some(
            serde_json::from_value(serde_json::json!({
                "type": "engine.error",
                "category": "error",
                "severity": "medium",
                "code": "internal_error"
            }))
            .unwrap(),
        );
        assert!(set.check_registry(&extra_engine, &validated.value).is_err());
    }

    #[test]
    fn check_registry_rejects_single_divergent_field_of_triplet() {
        let set = SchemaSet::load(&schema_root()).unwrap();
        let validated = valid_rule_event(&set);
        let mut category_only = validated.envelope.clone();
        category_only.rule_event.as_mut().unwrap().category = EventCategory::Error;
        assert!(
            set.check_registry(&category_only, &validated.value)
                .is_err()
        );
        let mut severity_only = validated.envelope.clone();
        severity_only.rule_event.as_mut().unwrap().severity = Severity::Low;
        assert!(
            set.check_registry(&severity_only, &validated.value)
                .is_err()
        );
    }

    #[test]
    fn check_registry_rejects_engine_error_mixed_with_either_other_body() {
        let set = SchemaSet::load(&schema_root()).unwrap();
        let validated_input = valid_input_error(&set);
        let engine_body: wt_core::events::ErrorBody = serde_json::from_value(serde_json::json!({
            "type": "engine.error",
            "category": "error",
            "severity": "medium",
            "code": "internal_error"
        }))
        .unwrap();
        let mut with_input = validated_input.envelope.clone();
        with_input.event_kind = EventKind::EngineError;
        with_input.engine_error = Some(engine_body.clone());
        let mut value = validated_input.value.clone();
        value.as_object_mut().unwrap().insert(
            "engine_error".to_owned(),
            serde_json::to_value(&engine_body).unwrap(),
        );
        assert_eq!(
            set.check_registry(&with_input, &value),
            Err("corps multiples sur engine_error".to_owned())
        );

        let validated_rule = valid_rule_event(&set);
        let mut with_rule = validated_input.envelope.clone();
        with_rule.event_kind = EventKind::EngineError;
        with_rule.rule = validated_rule.envelope.rule.clone();
        with_rule.input_error = None;
        with_rule.engine_error = Some(engine_body);
        with_rule.rule_event = validated_rule.envelope.rule_event.clone();
        let mut value = validated_input.value.clone();
        value.as_object_mut().unwrap().insert(
            "engine_error".to_owned(),
            serde_json::to_value(with_rule.engine_error.as_ref().unwrap()).unwrap(),
        );
        value.as_object_mut().unwrap().remove("input_error");
        assert_eq!(
            set.check_registry(&with_rule, &value),
            Err("corps multiples sur engine_error".to_owned())
        );
    }

    #[test]
    fn check_registry_rejects_rule_or_engine_body_on_input_error() {
        let set = SchemaSet::load(&schema_root()).unwrap();
        let validated = valid_input_error(&set);
        let validated_rule = valid_rule_event(&set);
        let mut with_rule = validated.envelope.clone();
        with_rule.rule_event = validated_rule.envelope.rule_event.clone();
        with_rule.rule = validated_rule.envelope.rule.clone();
        assert_eq!(
            set.check_registry(&with_rule, &validated.value),
            Err("corps multiples sur input_error".to_owned())
        );
        let mut with_engine = validated.envelope.clone();
        with_engine.engine_error = Some(
            serde_json::from_value(serde_json::json!({
                "type": "engine.error",
                "category": "error",
                "severity": "medium",
                "code": "internal_error"
            }))
            .unwrap(),
        );
        assert_eq!(
            set.check_registry(&with_engine, &validated.value),
            Err("corps multiples sur input_error".to_owned())
        );
    }

    #[test]
    fn check_error_body_validates_every_registry_field() {
        let set = SchemaSet::load(&schema_root()).unwrap();
        set.check_error_body(
            "input.error",
            EventCategory::Error,
            Severity::Low,
            "malformed_request",
            "input_error",
            "malformed_request",
            "input.error",
        )
        .unwrap();
        assert!(
            set.check_error_body(
                "engine.error",
                EventCategory::Error,
                Severity::Low,
                "malformed_request",
                "input_error",
                "malformed_request",
                "input.error",
            )
            .is_err()
        );
        assert!(
            set.check_error_body(
                "input.error",
                EventCategory::Error,
                Severity::Low,
                "malformed_request",
                "input_error",
                "limit_exceeded",
                "input.error",
            )
            .is_err()
        );
        assert!(
            set.check_error_body(
                "input.absent",
                EventCategory::Error,
                Severity::Low,
                "malformed_request",
                "input_error",
                "malformed_request",
                "input.absent",
            )
            .is_err()
        );
        assert!(
            set.check_error_body(
                "input.error",
                EventCategory::Error,
                Severity::Low,
                "malformed_request",
                "rule_event",
                "malformed_request",
                "input.error",
            )
            .is_err()
        );
        assert!(
            set.check_error_body(
                "input.error",
                EventCategory::Attack,
                Severity::Low,
                "malformed_request",
                "input_error",
                "malformed_request",
                "input.error",
            )
            .is_err()
        );
        assert!(
            set.check_error_body(
                "input.error",
                EventCategory::Error,
                Severity::High,
                "malformed_request",
                "input_error",
                "malformed_request",
                "input.error",
            )
            .is_err()
        );
        assert!(
            set.check_error_body(
                "input.error",
                EventCategory::Error,
                Severity::Low,
                "bogus_code",
                "input_error",
                "bogus_code",
                "input.error",
            )
            .is_err()
        );
        let validated = valid_input_error(&set);
        assert_eq!(validated.envelope.event_kind, EventKind::InputError);
    }

    #[test]
    fn check_attack_rejects_incoherence_forbidden_and_unknown_framework() {
        let set = SchemaSet::load(&schema_root()).unwrap();
        let valid = AttackTechnique {
            framework: "mitre_attack".to_owned(),
            technique: "T1083".to_owned(),
        };
        let bad_framework = AttackTechnique {
            framework: "unknown".to_owned(),
            technique: "T1083".to_owned(),
        };
        set.check_attack(&[], true, None).unwrap();
        set.check_attack(std::slice::from_ref(&valid), true, None)
            .unwrap();
        assert!(set.check_attack(&[], false, None).is_ok());
        assert!(
            set.check_attack(
                std::slice::from_ref(&valid),
                true,
                Some(&serde_json::json!([])),
            )
            .is_err()
        );
        assert!(set.check_attack(&[valid], false, None).is_err());
        assert!(set.check_attack(&[bad_framework], true, None).is_err());
    }

    #[test]
    fn read_bounded_json_enforces_exact_file_size_limit() {
        let dir =
            std::env::temp_dir().join(format!("wt-engine-schema-size-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let max = usize::try_from(MAX_CONFIG_FILE_BYTES).unwrap();
        let exact = dir.join("exact.json");
        let mut exact_bytes = vec![b' '; max];
        exact_bytes[0] = b'1';
        fs::write(&exact, &exact_bytes).unwrap();
        let value = read_bounded_json(&exact, "test").unwrap();
        assert_eq!(value, serde_json::json!(1));

        let over = dir.join("over.json");
        let mut over_bytes = vec![b' '; max + 1];
        over_bytes[0] = b'1';
        fs::write(&over, &over_bytes).unwrap();
        let error = read_bounded_json(&over, "test").unwrap_err();
        assert!(
            error.message.contains("fichier trop volumineux ("),
            "{}",
            error.message
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
