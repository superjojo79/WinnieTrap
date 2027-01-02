//! Noyau pur et synchrone de WinnieTrap (ADR-0002 D3, ADR-0005).
//!
//! Aucune I/O, aucun acces reseau, aucun acces direct a l'horloge ou a l'alea :
//! tout est injecte par l'appelant (`Clock`, `IdSource`, `EntropySource`,
//! environnement de rendu, graine de delai). Toutes les operations sont bornees
//! et deterministes a graine fixee.
//!
//! Modules :
//! - [`model`] : types serde du paquet de regle `wt.rule/0.1` ;
//! - [`views`] : vues de correspondance (brut, decode pourcent, normalise) ;
//! - [`interpreter`] : interpreteur pur d'une requete HTTP normalisee ;
//! - [`capture`] : captures bornees (troncature, budget, SHA-256) ;
//! - [`events`] : enveloppe `wt.event/0.1`, chainage, scellement ;
//! - [`events_v2`] : enveloppe `wt.event/0.2`, sections effacables ;
//! - [`canonical`] : canonicalisation JSON (sous-ensemble RFC 8785) ;
//! - [`fingerprint`] : environnement de rendu des pages d'erreur, digest de profil ;
//! - [`hash`], [`text`], [`time`], [`ids`] : primitives pures.

#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::float_cmp,
        clippy::too_many_lines,
        clippy::cast_possible_truncation,
        clippy::cast_lossless,
        clippy::cast_sign_loss,
        clippy::uninlined_format_args,
        clippy::manual_let_else,
        clippy::match_same_arms,
        clippy::items_after_statements,
        clippy::needless_range_loop,
        clippy::redundant_clone,
        clippy::field_reassign_with_default,
        clippy::similar_names,
        clippy::too_many_arguments,
        clippy::doc_markdown,
        clippy::missing_panics_doc
    )
)]

#[cfg(test)]
mod tests;

pub mod canonical;
pub mod capture;
pub mod contract;
pub mod events;
pub mod events_v2;
pub mod fingerprint;
pub mod hash;
pub mod ids;
pub mod interpreter;
pub mod model;
pub mod reception;
pub mod registry;
pub mod text;
pub mod time;
pub mod views;

pub use canonical::{CanonicalError, canonicalize_json};
pub use capture::{BoundedCapture, project_bytes};
pub use contract::{EventContract, EventHeader, ValidatedEvent};
pub use events::{
    Backend, CaptureValue, DecoyRef, EVENT_SCHEMA_VERSION, EngineErrorCode, EnvelopeMeta,
    Environment, EventCapture, EventChain, EventEnvelope, EventError, EventKind, EventPayload,
    INITIAL_PREV_HASH_HEX, InputErrorCode, Integrity, PendingEvent, RawCapture, RuleEventBody,
    RuleRef, SealedEvent, Source, Transport, envelope_hash, pending_events,
};
pub use events_v2::{
    CaptureSection, Commitments, DefenseClassification, EVENT_SCHEMA_VERSION_V2, EventEnvelopeV2,
    IntegrityV2, Salts, SealedEventV2, SessionMeta, SourceSection, TransportBasis,
    TransportEvidence, section_commitment, skeleton_hash, verify_v2,
};
pub use fingerprint::{RenderEnv, canonical_profile_digest, profile_digest};
pub use hash::{
    base64_standard_decode, base64_standard_encode, base64url_encode, hex_lower, sha256_bytes,
    sha256_hex,
};
pub use ids::{Clock, EntropySource, IdSource, SeededUuidV7, derive_seed, uuid_v7};
pub use interpreter::{
    BUILTIN_ERROR_BODY, BUILTIN_ERROR_CONTENT_TYPE, CaptureReport, EffectiveLimits, EvalContext,
    Evaluation, EvaluationOutcome, Request, RequestBuildError, RequestHeader, ResponsePlan,
    RuleEventEmission, STATUS_BAD_REQUEST, STATUS_HTTP_VERSION_NOT_SUPPORTED,
    STATUS_INTERNAL_SERVER_ERROR, STATUS_NOT_IMPLEMENTED, STATUS_REQUEST_HEADER_FIELDS_TOO_LARGE,
    Trace, encode_binding, evaluate, evaluate_initial, request_from_structured, split_target,
};
pub use model::{
    AttackTechnique, AuthorKind, Behavior, BindingEncode, Canary, CaptureEncoding, CaptureFrom,
    CaptureSelector, Cvss, DefaultResource, DelayMs, Engagement, ErrorPage, EventCategory,
    ExpectedEvent, ExpectedResponse, Fallback, Fidelity, FidelityTarget, Fingerprint, Header,
    HeaderOperand, HeaderPair, HttpMethod, Limits, Manifest, Matcher, MethodOperand, NumOp,
    NumericOperand, Product, Provenance, RawRequest, Response, RulePackage, RuleSource, RuleTest,
    Safety, Severity, SourceKind, StaticBody, StringOp, StringOperand, StructuredRequest, Surface,
    SurfaceProtocol, SurfaceTransport, TableEntry, TableMatch, Tarpit, Telemetry, TelemetryEvent,
    TemplateBinding, TestCovers, TestExpect, TestKind, TestRequest, Transition, View,
};

/// Bornes absolues du format (ADR-0001 D20, ADR-0005 D12).
pub const MAX_MATCH_BYTES_CAP: u64 = 4096;
/// Borne absolue d'une projection de capture.
pub const MAX_CAPTURE_BYTES_CAP: u64 = 2048;
/// Borne absolue du budget de captures par evenement.
pub const MAX_CAPTURE_BUDGET_BYTES_CAP: u64 = 8192;
/// Borne absolue d'une ligne d'evenement NDJSON.
pub const MAX_EVENT_BYTES_CAP: u64 = 16_384;
/// Borne absolue d'un delai de reponse.
pub const MAX_DELAY_MS_CAP: u64 = 10_000;
/// Profondeur maximale d'un arbre de matcher (ADR-0001 D9).
pub const MAX_MATCHER_DEPTH: usize = 8;
/// Nombre maximal de noeuds d'un arbre de matcher (ADR-0001 D9).
pub const MAX_MATCHER_NODES: usize = 64;
/// Profondeur maximale d'imbrication des tables de reponses (ADR-0001 D9).
pub const MAX_RESPONSE_DEPTH: usize = 4;

/// Conversion `u64 -> usize` (exacte sur les cibles 64 bits visees).
#[inline]
pub(crate) fn usz(value: u64) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

pub use reception::{
    BatchError, Chains, KnownRules, NewLine, Plan, SINK_ACK_SCHEMA, SinkAck, check_event,
    split_batch,
};
pub use registry::{EventRegistry, RegistryEvent, ReservedEvent};
