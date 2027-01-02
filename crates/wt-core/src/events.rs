//! Enveloppe d'evenement `wt.event/0.1` (ADR-0005 D9-D11) : construction a
//! partir d'une horloge et d'une source d'identifiants injectees,
//! canonicalisation, hash SHA-256 et chainage par flux.

use std::fmt::{self, Display};

use serde::{Deserialize, Serialize};

use crate::canonical::{CanonicalError, canonicalize_json};
use crate::capture::BoundedCapture;
use crate::events_v2::SessionMeta;
use crate::hash::{hex_lower, sha256_bytes};
use crate::ids::{Clock, IdSource};
use crate::interpreter::{Evaluation, EvaluationOutcome, RuleEventEmission};
use crate::model::{AttackTechnique, EventCategory, RulePackage, Severity};
use crate::time::format_rfc3339_micros;

/// Version du schema d'evenement.
pub const EVENT_SCHEMA_VERSION: &str = "wt.event/0.1";

/// `prev_hash` du premier evenement d'un flux : 64 zeros hexadecimaux.
pub const INITIAL_PREV_HASH: [u8; 32] = [0u8; 32];

/// `prev_hash` initial sous forme hexadecimale (64 zeros).
pub const INITIAL_PREV_HASH_HEX: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Type d'evenement de l'enveloppe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    /// Evenement de regle.
    RuleEvent,
    /// Erreur d'entree (requete malformee ou refusee).
    InputError,
    /// Erreur interne du moteur (fail-closed).
    EngineError,
}

/// Code d'erreur d'entree (ADR-0005 D9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputErrorCode {
    /// Requete malformee.
    MalformedRequest,
    /// Version HTTP non supportee.
    UnsupportedVersion,
    /// Methode HTTP inconnue (hors ensemble implemente).
    UnsupportedMethod,
    /// Codage de transfert non supporte (chunked, etc.).
    UnsupportedTransferCoding,
    /// Cadrage ambigu (`Content-Length` + `Transfer-Encoding`, doubles `Content-Length`).
    AmbiguousFraming,
    /// Limite explicite depassee.
    LimitExceeded,
}

impl InputErrorCode {
    /// Code textuel de l'enveloppe.
    pub fn code(self) -> &'static str {
        match self {
            InputErrorCode::MalformedRequest => "malformed_request",
            InputErrorCode::UnsupportedVersion => "unsupported_version",
            InputErrorCode::UnsupportedMethod => "unsupported_method",
            InputErrorCode::UnsupportedTransferCoding => "unsupported_transfer_coding",
            InputErrorCode::AmbiguousFraming => "ambiguous_framing",
            InputErrorCode::LimitExceeded => "limit_exceeded",
        }
    }
}

/// Code d'erreur interne du moteur (ADR-0005 D9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineErrorCode {
    /// Erreur interne.
    InternalError,
    /// Echec du sink.
    SinkFailure,
    /// Echec du spool.
    SpoolFailure,
    /// Violation d'invariant (reference manquante, fail-closed).
    InvariantViolation,
    /// Violation de schema.
    SchemaViolation,
}

impl EngineErrorCode {
    /// Code textuel de l'enveloppe.
    pub fn code(self) -> &'static str {
        match self {
            EngineErrorCode::InternalError => "internal_error",
            EngineErrorCode::SinkFailure => "sink_failure",
            EngineErrorCode::SpoolFailure => "spool_failure",
            EngineErrorCode::InvariantViolation => "invariant_violation",
            EngineErrorCode::SchemaViolation => "schema_violation",
        }
    }
}

/// Backend d'execution du leurre.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Backend {
    /// Conteneur Podman.
    PodmanContainer,
    /// Processus natif.
    NativeProcess,
    /// Machine virtuelle.
    Vm,
}

/// Transport de la source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    /// TCP.
    Tcp,
}

/// Reference de regle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleRef {
    /// Identifiant de regle.
    pub id: String,
    /// Version de regle.
    pub version: String,
}

/// Reference de leurre.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecoyRef {
    /// Identifiant du leurre.
    pub id: String,
    /// Instance du leurre.
    pub instance_id: String,
}

/// Environnement declare du leurre.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Environment {
    /// Backend.
    pub backend: Backend,
    /// Identifiant du profil resolu.
    pub profile_id: String,
    /// Digest du profil resolu par `wt-fingerprint`.
    pub profile_digest: String,
}

/// Source reseau de la requete.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    /// Adresse IP du client.
    pub ip: String,
    /// Port source.
    pub port: u16,
    /// Transport.
    pub transport: Transport,
    /// Vrai si la connexion TCP etait etablie.
    pub established: bool,
}

/// Corps d'un evenement de regle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleEventBody {
    /// Type d'evenement (`wt.<domaine>.<action>`).
    #[serde(rename = "type")]
    pub event_type: String,
    /// Categorie.
    pub category: EventCategory,
    /// Severite.
    pub severity: Severity,
    /// Techniques ATT&CK.
    #[serde(default)]
    pub attack: Vec<AttackTechnique>,
}

/// Corps d'un evenement d'erreur (`input_error` ou `engine_error`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorBody {
    /// Type d'evenement (`input.error` ou `engine.error`).
    #[serde(rename = "type")]
    pub event_type: String,
    /// Categorie (`error`).
    pub category: EventCategory,
    /// Severite (`low` pour `input_error`, `medium` pour `engine_error`).
    pub severity: Severity,
    /// Code d'erreur.
    pub code: String,
}

/// Capture brute de la requete (base64url sans remplissage).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawCapture {
    /// Encodage (`base64url`).
    pub encoding: String,
    /// Valeur encodee.
    pub value: String,
    /// Octets observes avant troncature.
    pub observed_bytes: u64,
    /// Octets conserves.
    pub stored_bytes: u64,
    /// Vrai si tronquee.
    pub truncated: bool,
    /// SHA-256 hexadecimal des octets observes d'origine.
    pub sha256: String,
}

impl RawCapture {
    /// Projette une capture bornee en capture brute d'enveloppe.
    pub fn from_bounded(capture: &BoundedCapture) -> Self {
        Self {
            encoding: capture.encoding.event_name().to_string(),
            value: capture.value.clone(),
            observed_bytes: capture.observed_bytes,
            stored_bytes: capture.stored_bytes,
            truncated: capture.truncated,
            sha256: capture.sha256.clone(),
        }
    }
}

/// Capture nommee d'un selecteur de la regle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureValue {
    /// Identifiant du selecteur.
    pub id: String,
    /// Encodage (`utf8_lossy` ou `base64url`).
    pub encoding: String,
    /// Valeur encodee.
    pub value: String,
    /// Octets observes avant troncature.
    pub observed_bytes: u64,
    /// Octets conserves.
    pub stored_bytes: u64,
    /// Vrai si tronquee.
    pub truncated: bool,
    /// SHA-256 hexadecimal des octets observes d'origine.
    pub sha256: String,
}

impl CaptureValue {
    /// Projette une capture bornee en capture nommee d'enveloppe.
    pub fn from_bounded(id: &str, capture: &BoundedCapture) -> Self {
        Self {
            id: id.to_string(),
            encoding: capture.encoding.event_name().to_string(),
            value: capture.value.clone(),
            observed_bytes: capture.observed_bytes,
            stored_bytes: capture.stored_bytes,
            truncated: capture.truncated,
            sha256: capture.sha256.clone(),
        }
    }
}

/// Bloc `capture` de l'enveloppe : capture brute et captures nommees.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventCapture {
    /// Requete brute observee.
    pub raw: RawCapture,
    /// Captures des selecteurs, dans l'ordre declare.
    pub captures: Vec<CaptureValue>,
}

impl EventCapture {
    /// Construit le bloc `capture` d'une evaluation de regle (present si des
    /// octets ont ete recus).
    pub fn from_evaluation(evaluation: &Evaluation) -> Option<Self> {
        let raw = evaluation.raw_capture.as_ref()?;
        Some(Self {
            raw: RawCapture::from_bounded(raw),
            captures: evaluation
                .captures
                .iter()
                .map(|report| CaptureValue::from_bounded(&report.id, &report.capture))
                .collect(),
        })
    }

    /// Construit un bloc `capture` reduit a la requete brute (erreur d'entree).
    pub fn from_raw(raw: &BoundedCapture) -> Self {
        Self {
            raw: RawCapture::from_bounded(raw),
            captures: Vec::new(),
        }
    }
}

/// Bloc d'integrite et de chainage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Integrity {
    /// Identifiant du flux.
    pub stream_id: String,
    /// Numero de sequence, a partir de 1.
    pub sequence: u64,
    /// Hash du precedent evenement du flux (64 zeros pour le premier).
    pub prev_hash: String,
    /// SHA-256 hexadecimal canonique de l'enveloppe sans `integrity.hash`.
    pub hash: String,
}

/// Enveloppe `wt.event/0.1`.
///
/// `schema_version` est le premier champ serialise.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventEnvelope {
    /// Version du schema (`wt.event/0.1`).
    pub schema_version: String,
    /// Identifiant UUIDv7 de l'evenement.
    pub event_id: String,
    /// Type d'evenement.
    pub event_kind: EventKind,
    /// Date d'occurrence (RFC 3339 UTC microsecondes).
    pub occurred_at: String,
    /// Date d'emission (RFC 3339 UTC microsecondes, >= `occurred_at`).
    pub emitted_at: String,
    /// Regle concernee (`null` si hors regle).
    pub rule: Option<RuleRef>,
    /// Leurre.
    pub decoy: DecoyRef,
    /// Environnement declare.
    pub environment: Environment,
    /// Source reseau.
    pub source: Source,
    /// Corps d'evenement de regle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_event: Option<RuleEventBody>,
    /// Corps d'erreur d'entree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_error: Option<ErrorBody>,
    /// Corps d'erreur interne.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_error: Option<ErrorBody>,
    /// Captures (present si des octets ont ete recus pour une regle ou une erreur d'entree).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture: Option<EventCapture>,
    /// Integrite et chainage.
    pub integrity: Integrity,
}

/// Corps de l'enveloppe selon le type d'evenement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventPayload {
    /// Evenement de regle.
    RuleEvent(RuleEventBody),
    /// Erreur d'entree.
    InputError {
        /// Code d'erreur.
        code: InputErrorCode,
    },
    /// Erreur interne.
    EngineError {
        /// Code d'erreur.
        code: EngineErrorCode,
    },
}

impl EventPayload {
    /// Type d'evenement de l'enveloppe.
    pub fn kind(&self) -> EventKind {
        match self {
            EventPayload::RuleEvent(_) => EventKind::RuleEvent,
            EventPayload::InputError { .. } => EventKind::InputError,
            EventPayload::EngineError { .. } => EventKind::EngineError,
        }
    }
}

/// Evenement a sceller : tout sauf l'identite de correlation, l'horodatage et
/// l'integrite, fournis par `EventChain::seal`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingEvent {
    /// Regle concernee.
    pub rule: Option<RuleRef>,
    /// Corps.
    pub body: EventPayload,
    /// Captures.
    pub capture: Option<EventCapture>,
}

impl PendingEvent {
    /// Evenement de regle a partir d'une emission de l'interpreteur.
    pub fn rule_event(
        rule: RuleRef,
        emission: &RuleEventEmission,
        capture: Option<EventCapture>,
    ) -> Self {
        Self {
            rule: Some(rule),
            body: EventPayload::RuleEvent(RuleEventBody {
                event_type: emission.event_type.clone(),
                category: emission.category,
                severity: emission.severity,
                attack: emission.attack.clone(),
            }),
            capture,
        }
    }

    /// Evenement d'erreur d'entree (capture brute si des octets ont ete recus).
    pub fn input_error(
        rule: Option<RuleRef>,
        code: InputErrorCode,
        raw: Option<&BoundedCapture>,
    ) -> Self {
        Self {
            rule,
            body: EventPayload::InputError { code },
            capture: raw.map(EventCapture::from_raw),
        }
    }

    /// Evenement d'erreur interne (jamais de capture, ADR-0005 D9).
    pub fn engine_error(rule: Option<RuleRef>, code: EngineErrorCode) -> Self {
        Self {
            rule,
            body: EventPayload::EngineError { code },
            capture: None,
        }
    }
}

impl PendingEvent {
    /// Allege un evenement trop long pour sa borne : vide la capture derivee la
    /// plus lourde en JSON, marquee tronquee, sa taille et son SHA-256
    /// d'origine conserves. Les octets bruts, seuls a faire foi (ADR-0005 D11),
    /// ne sont pas touches. Rend `false` s'il n'y a plus rien a vider.
    pub fn shed_capture(&mut self) -> bool {
        let heaviest = self.capture.iter_mut().flat_map(|capture| {
            capture
                .captures
                .iter_mut()
                .filter(|item| !item.value.is_empty())
        });
        match heaviest.max_by_key(|item| {
            serde_json::Value::from(item.value.as_str())
                .to_string()
                .len()
        }) {
            Some(item) => {
                item.value.clear();
                item.stored_bytes = 0;
                item.truncated = true;
                true
            }
            None => false,
        }
    }
}

/// Traduit une evaluation en evenements a sceller (un par emission de regle,
/// un seul pour une erreur d'entree ou interne).
pub fn pending_events(rule: &RulePackage, evaluation: &Evaluation) -> Vec<PendingEvent> {
    let rule_ref = RuleRef {
        id: rule.manifest.id.clone(),
        version: rule.manifest.version.clone(),
    };
    match &evaluation.outcome {
        EvaluationOutcome::Rule { events } => {
            let capture = EventCapture::from_evaluation(evaluation);
            events
                .iter()
                .map(|emission| {
                    PendingEvent::rule_event(rule_ref.clone(), emission, capture.clone())
                })
                .collect()
        }
        EvaluationOutcome::InputError { code } => vec![PendingEvent::input_error(
            Some(rule_ref),
            *code,
            evaluation.raw_capture.as_ref(),
        )],
        EvaluationOutcome::EngineError { code } => {
            vec![PendingEvent::engine_error(Some(rule_ref), *code)]
        }
    }
}

/// Metadonnees d'environnement fournies par l'appelant pour chaque evenement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeMeta {
    /// Leurre.
    pub decoy: DecoyRef,
    /// Environnement declare.
    pub environment: Environment,
    /// Source reseau.
    pub source: Source,
    /// Faits de session (`wt.event/0.2` ; ignores en 0.1).
    pub session: Option<SessionMeta>,
}

/// Erreur de scellement d'evenement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventError {
    /// Ligne NDJSON serialisee superieure a la borne `max_event_bytes`.
    TooLarge {
        /// Taille produite en octets.
        size: u64,
        /// Borne appliquee.
        max: u64,
    },
    /// Erreur de canonicalisation.
    Canonical(CanonicalError),
    /// Evenement 0.2 de regle ou d'entree sans session.
    MissingSession,
}

impl Display for EventError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EventError::TooLarge { size, max } => {
                write!(f, "evenement de {size} octets superieur a la borne {max}")
            }
            EventError::Canonical(error) => write!(f, "canonicalisation impossible : {error}"),
            EventError::MissingSession => write!(f, "session absente d'un evenement 0.2"),
        }
    }
}

impl std::error::Error for EventError {}

impl From<CanonicalError> for EventError {
    fn from(error: CanonicalError) -> Self {
        EventError::Canonical(error)
    }
}

/// Calcule le hash de l'enveloppe : SHA-256 hex de la forme canonique de
/// l'enveloppe privee de `integrity.hash`.
pub fn envelope_hash(envelope: &EventEnvelope) -> Result<[u8; 32], CanonicalError> {
    let mut value = serde_json::to_value(envelope)
        .map_err(|error| CanonicalError::Serialization(error.to_string()))?;
    if let Some(object) = value.as_object_mut()
        && let Some(integrity) = object
            .get_mut("integrity")
            .and_then(serde_json::Value::as_object_mut)
    {
        integrity.remove("hash");
    }
    let canonical = canonicalize_json(&value)?;
    Ok(sha256_bytes(canonical.as_bytes()))
}

/// Corps d'enveloppe d'un evenement : un seul des trois est present.
pub(crate) fn error_bodies(
    body: &EventPayload,
) -> (Option<RuleEventBody>, Option<ErrorBody>, Option<ErrorBody>) {
    match body {
        EventPayload::RuleEvent(body) => (Some(body.clone()), None, None),
        EventPayload::InputError { code } => (
            None,
            Some(ErrorBody {
                event_type: "input.error".to_string(),
                category: EventCategory::Error,
                severity: Severity::Low,
                code: code.code().to_string(),
            }),
            None,
        ),
        EventPayload::EngineError { code } => (
            None,
            None,
            Some(ErrorBody {
                event_type: "engine.error".to_string(),
                category: EventCategory::Error,
                severity: Severity::Medium,
                code: code.code().to_string(),
            }),
        ),
    }
}

/// Evenement scelle : enveloppe complete et sa ligne NDJSON (sans saut de ligne).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedEvent {
    /// Enveloppe complete, `integrity.hash` renseigne.
    pub envelope: EventEnvelope,
    /// Ligne JSON compacte (sans `\n` final).
    pub line: String,
}

/// Chaine d'evenements d'un flux : sequence croissante a partir de 1 et
/// `prev_hash` chaine (64 zeros au premier evenement).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventChain {
    stream_id: String,
    next_sequence: u64,
    prev_hash: [u8; 32],
}

impl EventChain {
    /// Ouvre un flux : sequence 1, `prev_hash` = 64 zeros.
    pub fn new(stream_id: impl Into<String>) -> Self {
        Self {
            stream_id: stream_id.into(),
            next_sequence: 1,
            prev_hash: INITIAL_PREV_HASH,
        }
    }

    /// Identifiant du flux.
    pub fn stream_id(&self) -> &str {
        &self.stream_id
    }

    /// Numero de sequence du prochain evenement scelle.
    pub fn next_sequence(&self) -> u64 {
        self.next_sequence
    }

    /// `prev_hash` hexadecimal attendu pour le prochain evenement.
    pub fn prev_hash_hex(&self) -> String {
        hex_lower(&self.prev_hash)
    }

    /// Avance la chaine apres un scellement reussi.
    pub(crate) fn advance(&mut self, hash: [u8; 32]) {
        self.next_sequence = self.next_sequence.saturating_add(1);
        self.prev_hash = hash;
    }

    /// Scelle un evenement : horodatages (`emitted_at = max(occurred, horloge)`),
    /// identifiant UUIDv7, hash canonique, verification de `max_event_bytes`,
    /// puis mise a jour de la chaine.
    ///
    /// En cas d'erreur (`TooLarge`, `Canonical`), la chaine n'est pas modifiee
    /// et l'identifiant consomme n'est pas reutilise.
    pub fn seal(
        &mut self,
        pending: &PendingEvent,
        meta: &EnvelopeMeta,
        occurred_micros: u64,
        clock: &dyn Clock,
        ids: &mut dyn IdSource,
        max_event_bytes: u64,
    ) -> Result<SealedEvent, EventError> {
        let emitted_micros = occurred_micros.max(clock.epoch_micros());
        let occurred_at = format_rfc3339_micros(occurred_micros);
        let emitted_at = format_rfc3339_micros(emitted_micros);
        let event_id = ids.next_id(emitted_micros.checked_div(1_000).unwrap_or(0));
        let (rule_event, input_error, engine_error) = error_bodies(&pending.body);
        let mut envelope = EventEnvelope {
            schema_version: EVENT_SCHEMA_VERSION.to_string(),
            event_id,
            event_kind: pending.body.kind(),
            occurred_at,
            emitted_at,
            rule: pending.rule.clone(),
            decoy: meta.decoy.clone(),
            environment: meta.environment.clone(),
            source: meta.source.clone(),
            rule_event,
            input_error,
            engine_error,
            capture: pending.capture.clone(),
            integrity: Integrity {
                stream_id: self.stream_id.clone(),
                sequence: self.next_sequence,
                prev_hash: hex_lower(&self.prev_hash),
                hash: String::new(),
            },
        };
        let hash = envelope_hash(&envelope)?;
        envelope.integrity.hash = hex_lower(&hash);
        let line = serde_json::to_string(&envelope).map_err(|error| {
            EventError::Canonical(CanonicalError::Serialization(error.to_string()))
        })?;
        let size = line.len() as u64;
        let limit = max_event_bytes.min(crate::MAX_EVENT_BYTES_CAP);
        if size > limit {
            return Err(EventError::TooLarge { size, max: limit });
        }
        self.advance(hash);
        Ok(SealedEvent { envelope, line })
    }
}
