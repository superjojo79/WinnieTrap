//! Chargement strict des schemas JSON (rule, profile, event, backend) et du
//! registre d'evenements, validation locale sans reseau (ADR-0002 D23,
//! ADR-0005 D9-D12, D14).

use std::fs;
use std::path::Path;

use jsonschema::Validator;
use serde_json::Value;
use wt_core::EventContract;
pub use wt_core::{EventHeader, EventRegistry, ValidatedEvent};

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
/// Chemin relatif du schema d'enveloppe 0.2.
pub const EVENT_V2_SCHEMA_REL: &str = "event/0.2/wt.event-0.2.schema.json";
/// Chemin relatif du registre d'evenements 0.2.
pub const REGISTRY_V2_REL: &str = "event/0.2/registry.json";
/// Chemin relatif du schema de descripteur de backend.
pub const BACKEND_SCHEMA_REL: &str = "backend/0.1/descriptor.schema.json";

/// Ensemble des validateurs et du registre charges depuis `--schema`.
pub struct SchemaSet {
    /// Validateur du schema de regle.
    pub rule: Validator,
    /// Validateur du schema de profil.
    pub profile: Validator,
    /// Validateur du schema de descripteur de backend.
    pub backend: Validator,
    /// Contrat d'evenement (enveloppes et registres).
    pub contract: EventContract,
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
        let backend = compile_schema(&schema_root.join(BACKEND_SCHEMA_REL), "backend")?;
        let contract = load_contract(schema_root)?;
        Ok(Self {
            rule,
            profile,
            backend,
            contract,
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
        validate_with(&self.contract.event, value, "evenement")
    }

    /// Valide une valeur JSON de descripteur de backend.
    pub fn validate_backend_value(&self, value: &Value) -> Result<()> {
        validate_with(&self.backend, value, "descripteur de backend")
    }

    /// Valide une ligne NDJSON d'evenement (voir `EventContract`).
    pub fn validate_event_line(&self, line: &str) -> std::result::Result<ValidatedEvent, String> {
        self.contract.validate_line(line)
    }
}

/// Lit et compile le contrat d'evenement sous la racine `schema/`.
pub fn load_contract(schema_root: &Path) -> Result<EventContract> {
    let read = |relative: &str| read_bounded_json(&schema_root.join(relative), relative);
    EventContract::new(
        &read(EVENT_SCHEMA_REL)?,
        read(REGISTRY_REL)?,
        &read(EVENT_V2_SCHEMA_REL)?,
        read(REGISTRY_V2_REL)?,
    )
    .map_err(|message| EngineError::new("schema", message))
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
    use wt_core::{EVENT_SCHEMA_VERSION, EventKind};

    fn schema_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../schema")
    }

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    #[test]
    fn load_schema_set_succeeds() {
        let set = SchemaSet::load(&schema_root()).unwrap();
        assert_eq!(
            set.contract.registry.envelope_schema_version,
            EVENT_SCHEMA_VERSION
        );
        assert!(
            set.contract
                .registry
                .find("wt.http.path_traversal")
                .is_some()
        );
        assert!(set.contract.registry.find("input.error").is_some());
        assert!(set.contract.registry.find("engine.error").is_some());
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
            session: None,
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

    #[test]
    fn profile_and_event_schema_validators_reject_invalid_values() {
        let set = SchemaSet::load(&schema_root()).unwrap();
        assert!(set.validate_profile_value(&serde_json::json!({})).is_err());
        assert!(set.validate_event_value(&serde_json::json!({})).is_err());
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
