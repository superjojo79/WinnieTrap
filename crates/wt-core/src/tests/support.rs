//! Helpers partages par les tests d'evenements et d'interpreteur.

use std::collections::BTreeMap;

use crate::capture::BoundedCapture;
use crate::events::{Backend, DecoyRef, EnvelopeMeta, Environment, Source, Transport};
use crate::ids::{Clock, IdSource};
use crate::model::{
    AuthorKind, Behavior, CaptureEncoding, Fidelity, FidelityTarget, Fingerprint, Limits, Manifest,
    Product, Provenance, RulePackage, Safety, Severity, Surface, SurfaceProtocol, SurfaceTransport,
    Telemetry,
};

/// Horloge fixe injectee.
pub struct FixedClock {
    pub epoch: u64,
    pub monotonic: u64,
}

impl FixedClock {
    pub fn new(epoch: u64) -> Self {
        Self {
            epoch,
            monotonic: 0,
        }
    }
}

impl Clock for FixedClock {
    fn epoch_micros(&self) -> u64 {
        self.epoch
    }

    fn monotonic_ms(&self) -> u64 {
        self.monotonic
    }
}

/// Source d'identifiants deterministe qui enregistre les horodatages recus.
pub struct RecordingIds {
    prefix: String,
    pub seen: Vec<u64>,
}

impl RecordingIds {
    pub fn new(prefix: &str) -> Self {
        Self {
            prefix: prefix.to_string(),
            seen: Vec::new(),
        }
    }
}

impl IdSource for RecordingIds {
    fn next_id(&mut self, unix_millis: u64) -> String {
        self.seen.push(unix_millis);
        format!("{}-{:04}", self.prefix, self.seen.len())
    }
}

/// Metadonnees d'enveloppe fixes.
pub fn meta() -> EnvelopeMeta {
    EnvelopeMeta {
        decoy: DecoyRef {
            id: "decoy-1".to_string(),
            instance_id: "inst-1".to_string(),
        },
        environment: Environment {
            backend: Backend::PodmanContainer,
            profile_id: "profile-1".to_string(),
            profile_digest: "abcd".to_string(),
        },
        source: Source {
            ip: "203.0.113.7".to_string(),
            port: 44444,
            transport: Transport::Tcp,
            established: true,
        },
        session: None,
    }
}

/// Paquet de regle minimal (sans matcher, sans transition, sans reponse).
pub fn minimal_rule(id: &str, version: &str) -> RulePackage {
    RulePackage {
        rule_schema: "wt.rule/0.1".to_string(),
        manifest: Manifest {
            id: id.to_string(),
            version: version.to_string(),
            title: "Test".to_string(),
            cves: None,
            product: Product {
                vendor: "V".to_string(),
                name: "P".to_string(),
                component: None,
                emulated_version: "1.0".to_string(),
                versions_vulnerable: vec![],
                versions_fixed: vec![],
            },
            severity: Severity::Low,
            cvss: None,
            provenance: Provenance {
                author_kind: AuthorKind::Human,
                author: "tests".to_string(),
                skill: None,
                skill_version: None,
                model: None,
                generated_at: "2026-12-31".to_string(),
            },
            license: "MIT OR Apache-2.0".to_string(),
            sources: vec![],
            fidelity: Fidelity {
                target: FidelityTarget::NotClaimed,
                known_gaps: vec![],
            },
            requirements: None,
        },
        surface: Surface {
            protocol: SurfaceProtocol::Http,
            transport: SurfaceTransport::Cleartext,
            matchers: BTreeMap::new(),
        },
        behavior: Behavior {
            states: vec!["start".to_string()],
            initial_state: "start".to_string(),
            responses: BTreeMap::new(),
            transitions: vec![],
            fallback: crate::model::Fallback {
                emit: vec![],
                respond: "R-1".to_string(),
            },
        },
        fingerprint: Fingerprint {
            server_header: "T/1.0".to_string(),
            default_headers: vec![],
            allowed_methods: vec![],
            error_pages: BTreeMap::new(),
            version_strings: vec![],
            default_resources: None,
        },
        capture: vec![],
        telemetry: Telemetry { events: vec![] },
        engagement: None,
        safety: Safety {
            limits: Limits {
                max_request_bytes: 8192,
                max_match_bytes: 4096,
                max_header_count: 16,
                max_header_value_bytes: 256,
                max_body_bytes: 1024,
                max_capture_bytes: 64,
                max_capture_budget_bytes: 256,
                max_event_bytes: 4096,
                max_response_bytes: 1024,
                max_delay_ms: 100,
                max_requests_per_session: 100,
                max_session_duration_ms: 60_000,
            },
            ignored_headers: vec![],
        },
        tests: vec![],
    }
}

/// Capture bornee construite directement.
pub fn capture(
    encoding: CaptureEncoding,
    value: &str,
    observed: u64,
    stored: u64,
    truncated: bool,
    sha: &str,
) -> BoundedCapture {
    BoundedCapture {
        encoding,
        value: value.to_string(),
        observed_bytes: observed,
        stored_bytes: stored,
        truncated,
        sha256: sha.to_string(),
    }
}
