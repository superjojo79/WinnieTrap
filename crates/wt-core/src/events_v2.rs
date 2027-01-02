//! Enveloppe `wt.event/0.2` (ADR-0005 D15, ADR-0008 D8) : session, preuve de
//! transport, classe defensive et sections `source` et `capture` effacables.
//!
//! `integrity.hash` couvre l'ossature, c'est-a-dire l'enveloppe sans `source`,
//! `capture` ni `hash`. Chaque section effacable est liee a l'ossature par un
//! engagement sale. Les sels sont fournis par l'appelant : ce module ne lit
//! jamais l'alea du systeme.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::canonical::{CanonicalError, canonicalize_json};
use crate::events::{
    CaptureValue, DecoyRef, EnvelopeMeta, Environment, ErrorBody, EventChain, EventError,
    EventKind, PendingEvent, RawCapture, RuleEventBody, RuleRef, Transport, error_bodies,
};
use crate::hash::{hex_lower, sha256_bytes};
use crate::ids::{Clock, IdSource};
use crate::time::format_rfc3339_micros;

/// Version du schema d'evenement 0.2.
pub const EVENT_SCHEMA_VERSION_V2: &str = "wt.event/0.2";

/// Sections effacables, dans l'ordre du contrat.
pub const ERASABLE_SECTIONS: [&str; 2] = ["source", "capture"];

/// Classe defensive d'un evenement (ADR-0003 D6), portee par son type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DefenseClassification {
    /// Condition d'exploitation d'une CVE emulee satisfaite.
    ExploitAttempt,
    /// Requete malveillante reconnue sans exploiter la vulnerabilite emulee.
    MaliciousRequestMatched,
    /// Tout le reste.
    NotEligible,
}

/// Fondement de la preuve de transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportBasis {
    /// `accept()` a rendu la connexion, sans TCP Fast Open.
    TcpAccept,
}

/// Preuve que l'adresse source a repondu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransportEvidence {
    /// Transport.
    pub transport: Transport,
    /// Fondement.
    pub basis: TransportBasis,
    /// Acceptation de la connexion (RFC 3339 UTC microsecondes).
    pub accepted_at: String,
    /// Rang de la requete dans la connexion, a partir de 1.
    pub request_index: u64,
}

/// Faits de session fournis par le leurre, un jeu par requete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionMeta {
    /// UUIDv7 de la connexion TCP.
    pub session_id: String,
    /// Acceptation de la connexion, en microsecondes Unix.
    pub accepted_micros: u64,
    /// Rang de la requete dans la connexion.
    pub request_index: u64,
}

/// Les deux sels d'un evenement, de 256 bits chacun.
#[derive(Clone, Copy)]
pub struct Salts {
    /// Sel de la section `source`.
    pub source: [u8; 32],
    /// Sel de la section `capture`.
    pub capture: [u8; 32],
}

/// Section effacable `source`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceSection {
    /// Sel de l'engagement.
    pub salt: String,
    /// Adresse IP du client.
    pub ip: String,
    /// Port source.
    pub port: u16,
}

/// Section effacable `capture`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureSection {
    /// Sel de l'engagement.
    pub salt: String,
    /// Requete brute observee.
    pub raw: RawCapture,
    /// Captures des selecteurs.
    pub captures: Vec<CaptureValue>,
}

/// Engagements des sections effacables (`null` si la section n'existe pas).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Commitments {
    /// Engagement de `source`.
    pub source: Option<String>,
    /// Engagement de `capture`.
    pub capture: Option<String>,
}

/// Integrite et chainage 0.2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntegrityV2 {
    /// Identifiant du flux.
    pub stream_id: String,
    /// Numero de sequence, a partir de 1.
    pub sequence: u64,
    /// Hash du precedent evenement du flux.
    pub prev_hash: String,
    /// Engagements des sections effacables.
    pub commitments: Commitments,
    /// SHA-256 canonique de l'ossature.
    pub hash: String,
}

/// Enveloppe `wt.event/0.2`, dans l'ordre de serialisation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventEnvelopeV2 {
    /// Version du schema.
    pub schema_version: String,
    /// Identifiant UUIDv7.
    pub event_id: String,
    /// Type d'evenement.
    pub event_kind: EventKind,
    /// Date d'occurrence.
    pub occurred_at: String,
    /// Date d'emission.
    pub emitted_at: String,
    /// Regle concernee, cle toujours presente.
    pub rule: Option<RuleRef>,
    /// Leurre.
    pub decoy: DecoyRef,
    /// Environnement declare.
    pub environment: Environment,
    /// Connexion TCP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Preuve de transport.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_evidence: Option<TransportEvidence>,
    /// Classe defensive.
    pub defense_classification: DefenseClassification,
    /// Section effacable : source reseau.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceSection>,
    /// Corps d'evenement de regle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_event: Option<RuleEventBody>,
    /// Corps d'erreur d'entree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_error: Option<ErrorBody>,
    /// Corps d'erreur interne.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_error: Option<ErrorBody>,
    /// Section effacable : octets recus.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture: Option<CaptureSection>,
    /// Integrite et chainage.
    pub integrity: IntegrityV2,
}

/// Evenement 0.2 scelle et sa ligne NDJSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedEventV2 {
    /// Enveloppe complete.
    pub envelope: EventEnvelopeV2,
    /// Ligne JSON compacte.
    pub line: String,
}

/// Engagement d'une section : `SHA-256(canonique({"section", "value"}))`.
pub fn section_commitment(section: &str, value: &Value) -> Result<String, CanonicalError> {
    let preimage = json!({"section": section, "value": value});
    let canonical = canonicalize_json(&preimage)?;
    Ok(hex_lower(&sha256_bytes(canonical.as_bytes())))
}

/// Empreinte de l'ossature : sans `source`, `capture` ni `integrity.hash`.
pub fn skeleton_hash(event: &Value) -> Result<[u8; 32], CanonicalError> {
    let mut body = event.clone();
    if let Some(root) = body.as_object_mut() {
        for section in ERASABLE_SECTIONS {
            root.remove(section);
        }
        if let Some(integrity) = root.get_mut("integrity").and_then(Value::as_object_mut) {
            integrity.remove("hash");
        }
    }
    let canonical = canonicalize_json(&body)?;
    Ok(sha256_bytes(canonical.as_bytes()))
}

/// Verifie a la reception les engagements, l'empreinte, les sels et l'ordre des
/// dates d'un evenement 0.2 deja valide par le schema. Toute section presente
/// est exigee conforme ; une section absente doit avoir un engagement nul.
pub fn verify_v2(event: &Value) -> Result<(), &'static str> {
    for section in ERASABLE_SECTIONS {
        let declared = event
            .pointer(&format!("/integrity/commitments/{section}"))
            .and_then(Value::as_str);
        let computed = match event.get(section) {
            Some(value) => Some(
                section_commitment(section, value).map_err(|_| "canonicalisation impossible")?,
            ),
            None => None,
        };
        if declared != computed.as_deref() {
            return Err("engagement de section incoherent");
        }
    }
    let digest = skeleton_hash(event).map_err(|_| "canonicalisation impossible")?;
    if event.pointer("/integrity/hash").and_then(Value::as_str) != Some(&hex_lower(&digest)) {
        return Err("hash d'enveloppe incoherent");
    }
    let salt = |section: &str| event.pointer(&format!("/{section}/salt"));
    if salt("source").is_some() && salt("source") == salt("capture") {
        return Err("sel partage entre sections");
    }
    let captures = event.pointer("/capture/captures").and_then(Value::as_array);
    for item in event
        .pointer("/capture/raw")
        .into_iter()
        .chain(captures.into_iter().flatten())
    {
        let size = |key: &str| item.get(key).and_then(Value::as_u64);
        let (Some(observed), Some(stored)) = (size("observed_bytes"), size("stored_bytes")) else {
            return Err("troncature incoherente");
        };
        let truncated = item.get("truncated").and_then(Value::as_bool);
        if stored > observed || truncated != Some(observed > stored) {
            return Err("troncature incoherente");
        }
    }
    // Format fixe RFC 3339 a six decimales : l'ordre des chaines est celui des dates.
    let time = |pointer: &str| event.pointer(pointer).and_then(Value::as_str);
    let occurred = time("/occurred_at");
    if occurred > time("/emitted_at") || time("/transport_evidence/accepted_at") > occurred {
        return Err("dates incoherentes");
    }
    Ok(())
}

impl EventChain {
    /// Scelle un evenement 0.2. `session` n'est facultative que pour une erreur
    /// interne sans connexion : ni session, ni preuve, ni source dans ce cas.
    /// La chaine n'est modifiee qu'en cas de succes.
    #[allow(clippy::too_many_arguments)]
    pub fn seal_v2(
        &mut self,
        pending: &PendingEvent,
        meta: &EnvelopeMeta,
        classification: DefenseClassification,
        salts: &Salts,
        occurred_micros: u64,
        clock: &dyn Clock,
        ids: &mut dyn IdSource,
        max_event_bytes: u64,
    ) -> Result<SealedEventV2, EventError> {
        let session = meta.session.as_ref();
        if session.is_none() && pending.body.kind() != EventKind::EngineError {
            return Err(EventError::MissingSession);
        }
        let occurred_micros = occurred_micros.max(session.map_or(0, |facts| facts.accepted_micros));
        let emitted_micros = occurred_micros.max(clock.epoch_micros());
        let event_id = ids.next_id(emitted_micros.checked_div(1_000).unwrap_or(0));
        let (rule_event, input_error, engine_error) = error_bodies(&pending.body);
        let source = session.map(|_| SourceSection {
            salt: hex_lower(&salts.source),
            ip: meta.source.ip.clone(),
            port: meta.source.port,
        });
        let capture = pending.capture.as_ref().map(|capture| CaptureSection {
            salt: hex_lower(&salts.capture),
            raw: capture.raw.clone(),
            captures: capture.captures.clone(),
        });
        let commit = |section: &str, value: Result<Value, serde_json::Error>| {
            let value = value.map_err(|error| CanonicalError::Serialization(error.to_string()))?;
            section_commitment(section, &value)
        };
        let commitments = Commitments {
            source: source
                .as_ref()
                .map(|value| commit("source", serde_json::to_value(value)))
                .transpose()?,
            capture: capture
                .as_ref()
                .map(|value| commit("capture", serde_json::to_value(value)))
                .transpose()?,
        };
        let mut envelope = EventEnvelopeV2 {
            schema_version: EVENT_SCHEMA_VERSION_V2.to_string(),
            event_id,
            event_kind: pending.body.kind(),
            occurred_at: format_rfc3339_micros(occurred_micros),
            emitted_at: format_rfc3339_micros(emitted_micros),
            rule: pending.rule.clone(),
            decoy: meta.decoy.clone(),
            environment: meta.environment.clone(),
            session_id: session.map(|facts| facts.session_id.clone()),
            transport_evidence: session.map(|facts| TransportEvidence {
                transport: meta.source.transport,
                basis: TransportBasis::TcpAccept,
                accepted_at: format_rfc3339_micros(facts.accepted_micros),
                request_index: facts.request_index,
            }),
            defense_classification: classification,
            source,
            rule_event,
            input_error,
            engine_error,
            capture,
            integrity: IntegrityV2 {
                stream_id: self.stream_id().to_owned(),
                sequence: self.next_sequence(),
                prev_hash: self.prev_hash_hex(),
                commitments,
                hash: String::new(),
            },
        };
        let value = serde_json::to_value(&envelope)
            .map_err(|error| CanonicalError::Serialization(error.to_string()))?;
        let hash = skeleton_hash(&value)?;
        envelope.integrity.hash = hex_lower(&hash);
        let line = serde_json::to_string(&envelope)
            .map_err(|error| CanonicalError::Serialization(error.to_string()))?;
        let size = line.len() as u64;
        let limit = max_event_bytes.min(crate::MAX_EVENT_BYTES_CAP);
        if size > limit {
            return Err(EventError::TooLarge { size, max: limit });
        }
        self.advance(hash);
        Ok(SealedEventV2 { envelope, line })
    }
}
