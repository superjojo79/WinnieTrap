//! Orchestration d'une requete : session `wt-core`, selection du plan effectif
//! (ressources par defaut), scellement chaine + validation schema/registre,
//! ajout durable au spool, rendu HTTP par `wt-fingerprint` (ADR-0005 D14/D15,
//! D19 ; ADR-0004).

use std::sync::Arc;
use std::time::Instant;

use tokio::sync::Mutex;
use wt_core::{
    Backend, DecoyRef, DefenseClassification, EngineErrorCode, EnvelopeMeta, Environment,
    EvalContext, Evaluation, EvaluationOutcome, EventChain, EventError, EventPayload, PendingEvent,
    RenderEnv, Request, ResponsePlan, RulePackage, RuleRef, Salts, SeededUuidV7, SessionMeta,
    Source, Transport, derive_seed, evaluate, evaluate_initial, pending_events,
};
use wt_core::{Clock, IdSource};
use wt_fingerprint::{
    ConnectionPolicy, HttpVersion, RenderError, RenderOptions, ResolvedProfile,
    default_resource_plan, render_response,
};

use crate::clock::SystemClock;
use crate::entropy::read_os_salts;
use crate::error::Result;
use crate::schema::SchemaSet;
use crate::spool::{AppendItem, Spool};

/// Parametres de construction du moteur d'execution.
pub struct EngineParams {
    /// Paquet de regle valide.
    pub rule: Arc<RulePackage>,
    /// Profil resolu.
    pub resolved: Arc<ResolvedProfile>,
    /// Digest SHA-256 du profil resolu.
    pub profile_digest: String,
    /// Schemas et registre valides.
    pub schema: Arc<SchemaSet>,
    /// Poignee du spool durable.
    pub spool: Spool,
    /// Graine de 32 octets.
    pub seed: [u8; 32],
    /// Flux courant (UUIDv7 genere au demarrage).
    pub stream_id: String,
    /// Instance du leurre (UUIDv7).
    pub instance_id: String,
    /// Nom d'hote du profil.
    pub hostname: String,
    /// Port du profil.
    pub port: u16,
    /// Version d'enveloppe emise.
    pub event_version: EventVersion,
}

/// Version d'enveloppe emise par le leurre ; une seule par flux.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventVersion {
    /// `wt.event/0.1`, reserve au banc d'essai.
    V01,
    /// `wt.event/0.2`, exigee en exposition reelle.
    V02,
}

struct ChainState {
    chain: EventChain,
    ids: SeededUuidV7,
}

/// Etat de session HTTP (une connexion TCP).
#[derive(Debug, Clone)]
pub struct SessionState {
    rule_state: String,
    requests_served: u64,
    started: Instant,
    session_id: String,
    accepted_micros: u64,
}

impl SessionState {
    /// Faits de session de la requete en cours (apres son evaluation).
    fn facts(&self) -> SessionMeta {
        SessionMeta {
            session_id: self.session_id.clone(),
            accepted_micros: self.accepted_micros,
            request_index: self.requests_served,
        }
    }

    /// Nombre de requetes deja traitees sur la session.
    pub fn requests_served(&self) -> u64 {
        self.requests_served
    }
}

/// Resultat de l'enqueue d'evenements dans le spool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnqueueResult {
    /// Tous les evenements ont ete scelles, valides et ajoutes durablement.
    Captured,
    /// Ajout refuse par le spool (saturation ou E/S) : aucun evenement capture.
    SpoolFailed,
    /// Une erreur `engine.error` n'a pas pu etre validee : fail-closed sticky.
    SchemaFatal,
}

/// Moteur d'execution du leurre.
pub struct EngineRuntime {
    /// Regle chargee.
    pub rule: Arc<RulePackage>,
    /// Profil resolu.
    pub resolved: Arc<ResolvedProfile>,
    /// Digest du profil.
    pub profile_digest: String,
    /// Limites effectives.
    pub limits: wt_core::EffectiveLimits,
    /// Schemas et registre.
    pub schema: Arc<SchemaSet>,
    /// Horloge systeme.
    pub clock: Arc<SystemClock>,
    /// Spool durable.
    pub spool: Spool,
    /// Backend declare (pour l'enveloppe).
    pub backend: Backend,
    /// Identifiant de leurre (profil).
    pub decoy_id: String,
    /// Instance du leurre.
    pub instance_id: String,
    /// Flux courant.
    pub stream_id: String,
    hostname: String,
    port: u16,
    delay_seed: [u8; 32],
    event_version: EventVersion,
    salts: fn() -> Result<Salts>,
    session_ids: std::sync::Mutex<SeededUuidV7>,
    chain: Mutex<ChainState>,
}

impl EngineRuntime {
    /// Construit le moteur : derive les graines, initialise la chaine a la
    /// sequence 1 et `prev_hash` = 64 zeros.
    pub fn new(params: EngineParams) -> Self {
        let limits = wt_core::EffectiveLimits::from_rule(&params.rule);
        let delay_seed = derive_seed(&params.seed, b"eval-delay");
        let ids_seed = derive_seed(&params.seed, b"event-ids");
        let session_seed = derive_seed(&params.seed, b"session-ids");
        let backend = backend_from_profile(&params.resolved);
        let decoy_id = params.resolved.decoy_id.clone();
        let chain = EventChain::new(params.stream_id.clone());
        Self {
            rule: params.rule,
            resolved: params.resolved,
            profile_digest: params.profile_digest,
            limits,
            schema: params.schema,
            clock: Arc::new(SystemClock::new()),
            spool: params.spool,
            backend,
            decoy_id,
            instance_id: params.instance_id,
            stream_id: params.stream_id,
            hostname: params.hostname,
            port: params.port,
            delay_seed,
            event_version: params.event_version,
            salts: read_os_salts,
            session_ids: std::sync::Mutex::new(SeededUuidV7::from_seed(session_seed)),
            chain: Mutex::new(ChainState {
                chain,
                ids: SeededUuidV7::from_seed(ids_seed),
            }),
        }
    }

    /// Ouvre la session d'une connexion TCP qui vient d'etre acceptee, dans
    /// l'etat initial de la regle.
    pub fn open_session(&self) -> SessionState {
        let accepted_micros = self.clock.epoch_micros();
        // Le generateur reste utilisable apres une panique : il n'a pas
        // d'invariant a proteger.
        let session_id = self
            .session_ids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .next_id(accepted_micros.checked_div(1_000).unwrap_or(0));
        SessionState {
            rule_state: self.rule.initial_state().to_owned(),
            requests_served: 0,
            started: Instant::now(),
            session_id,
            accepted_micros,
        }
    }

    /// Evalue une requete dans le contexte de la session (etat initial puis
    /// `state_after`).
    pub fn evaluate(&self, request: &Request, session: &mut SessionState) -> Evaluation {
        let env = RenderEnv::new(&self.hostname, self.port);
        let ctx = EvalContext::new(&env, self.delay_seed);
        let evaluation = if session.requests_served == 0 {
            evaluate_initial(&self.rule, request, &ctx)
        } else {
            evaluate(&self.rule, &session.rule_state, request, &ctx)
        };
        session.rule_state.clone_from(&evaluation.state_after);
        session.requests_served = session.requests_served.saturating_add(1);
        evaluation
    }

    /// Plan effectif : remplace par la ressource par defaut pour GET/HEAD si
    /// la regle n'a pas de reponse specifique (evenement `wt.http.unmatched`
    /// conserve).
    pub fn effective_plan(&self, request: &Request, evaluation: &Evaluation) -> ResponsePlan {
        if matches!(evaluation.outcome, EvaluationOutcome::Rule { .. })
            && let Ok(Some(plan)) =
                default_resource_plan(&self.rule, &request.method, &request.target)
        {
            return plan;
        }
        evaluation.response.clone()
    }

    /// Metadonnees d'enveloppe de la requete en cours d'une session, a
    /// construire apres son evaluation.
    pub fn envelope_meta(
        &self,
        source_ip: String,
        source_port: u16,
        session: &SessionState,
    ) -> EnvelopeMeta {
        EnvelopeMeta {
            session: Some(session.facts()),
            decoy: DecoyRef {
                id: self.decoy_id.clone(),
                instance_id: self.instance_id.clone(),
            },
            environment: Environment {
                backend: self.backend,
                profile_id: self.resolved.profile_id.clone(),
                profile_digest: self.profile_digest.clone(),
            },
            source: Source {
                ip: source_ip,
                port: source_port,
                transport: Transport::Tcp,
                established: true,
            },
        }
    }

    /// Version HTTP de rendu (HTTP/1.0 explicite, HTTP/1.1 sinon, y compris
    /// pour les erreurs d'entree).
    pub fn response_http_version(version: &[u8]) -> HttpVersion {
        if version == b"HTTP/1.0" {
            HttpVersion::Http10
        } else {
            HttpVersion::Http11
        }
    }

    /// Vrai si l'evaluation impose la fermeture (erreur d'entree/interne).
    pub fn evaluation_forces_close(evaluation: &Evaluation) -> bool {
        !matches!(evaluation.outcome, EvaluationOutcome::Rule { .. })
    }

    /// Vrai si la session a atteint une borne (requetes ou duree).
    pub fn session_exhausted(&self, session: &SessionState) -> bool {
        let elapsed_ms = u64::try_from(session.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        session.requests_served >= self.limits.max_requests_per_session
            || elapsed_ms >= self.limits.max_session_duration_ms
    }

    /// Politique de connexion effective pour la reponse.
    pub fn keep_alive_allowed(
        &self,
        request_keep_alive: bool,
        evaluation: &Evaluation,
        session: &SessionState,
    ) -> bool {
        if !request_keep_alive {
            return false;
        }
        if Self::evaluation_forces_close(evaluation) {
            return false;
        }
        !self.session_exhausted(session)
    }

    /// Rendu HTTP d'un plan via `wt-fingerprint`.
    pub fn render_plan(
        &self,
        plan: &ResponsePlan,
        version: HttpVersion,
        keep_alive: bool,
        head_only: bool,
        date_imf_fixdate: &str,
    ) -> std::result::Result<Vec<u8>, RenderError> {
        let options = RenderOptions {
            date_imf_fixdate,
            version,
            connection: if keep_alive {
                ConnectionPolicy::KeepAlive
            } else {
                ConnectionPolicy::Close
            },
            head_only,
        };
        render_response(plan, &options)
    }

    /// Rendu neutre fail-closed (503, 500) avec les en-tetes par defaut du
    /// produit, sans corps, et repli minimal sans en-tete de framework.
    pub fn render_neutral(
        &self,
        status: u16,
        version: HttpVersion,
        head_only: bool,
        date_imf_fixdate: &str,
    ) -> Vec<u8> {
        let plan = ResponsePlan {
            status,
            headers: self.rule.fingerprint.default_headers.clone(),
            body: Vec::new(),
            delay_ms: 0,
        };
        match self.render_plan(&plan, version, false, head_only, date_imf_fixdate) {
            Ok(bytes) => bytes,
            Err(_) => {
                let reason = wt_fingerprint::reason_phrase(status).unwrap_or("Error");
                let version_str = version.as_str();
                format!(
                    "{version_str} {status} {reason}\r\nDate: {date_imf_fixdate}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
                .into_bytes()
            }
        }
    }

    /// Scelle, valide et ajoute les evenements d'une evaluation dans le spool.
    pub async fn enqueue(
        &self,
        evaluation: &Evaluation,
        meta: &EnvelopeMeta,
        occurred_micros: u64,
    ) -> EnqueueResult {
        let pending = pending_events(&self.rule, evaluation);
        self.enqueue_pending(pending, meta, occurred_micros).await
    }

    async fn enqueue_pending(
        &self,
        pending: Vec<PendingEvent>,
        meta: &EnvelopeMeta,
        occurred_micros: u64,
    ) -> EnqueueResult {
        let mut guard = self.chain.lock().await;
        let mut trial = guard.chain.clone();
        let mut items: Vec<AppendItem> = Vec::new();
        let mut schema_fatal = false;
        for event in pending {
            let mut attempt = trial.clone();
            match self.seal_line(&mut attempt, &event, meta, occurred_micros, &mut guard.ids) {
                Ok(sealed) => {
                    let terminal = matches!(event.body, EventPayload::EngineError { .. });
                    match self.schema.validate_event_line(&sealed) {
                        Ok(_) => {
                            trial = attempt;
                            items.push(AppendItem {
                                line: sealed,
                                terminal,
                            });
                        }
                        Err(_) => {
                            // L'evenement scelle viole schema/registre : on
                            // l'ecarte (chaine non avancee) et on emet
                            // engine.error schema_violation.
                            match self.seal_engine_error(
                                &mut trial,
                                &mut guard.ids,
                                meta,
                                occurred_micros,
                                EngineErrorCode::SchemaViolation,
                            ) {
                                Some(item) => items.push(item),
                                None => {
                                    schema_fatal = true;
                                    break;
                                }
                            }
                        }
                    }
                }
                Err(SealFailure::Entropy) => {
                    // Sans sel, aucun evenement 0.2 n'est effacable : fail-closed.
                    schema_fatal = true;
                    break;
                }
                Err(SealFailure::Event | SealFailure::TooLarge) => {
                    // Echec de scellement (trop grand/canonicalisation) :
                    // chaine inchangee, on emet engine.error internal_error.
                    match self.seal_engine_error(
                        &mut trial,
                        &mut guard.ids,
                        meta,
                        occurred_micros,
                        EngineErrorCode::InternalError,
                    ) {
                        Some(item) => items.push(item),
                        None => {
                            schema_fatal = true;
                            break;
                        }
                    }
                }
            }
        }
        if schema_fatal {
            self.spool.record_fatal("schema_violation");
            return EnqueueResult::SchemaFatal;
        }
        if items.is_empty() {
            return EnqueueResult::Captured;
        }
        match self.spool.append(items).await {
            Ok(_) => {
                guard.chain = trial;
                EnqueueResult::Captured
            }
            Err(_) => EnqueueResult::SpoolFailed,
        }
    }

    fn seal_engine_error(
        &self,
        trial: &mut EventChain,
        ids: &mut SeededUuidV7,
        meta: &EnvelopeMeta,
        occurred_micros: u64,
        code: EngineErrorCode,
    ) -> Option<AppendItem> {
        let rule_ref = RuleRef {
            id: self.rule.manifest.id.clone(),
            version: self.rule.manifest.version.clone(),
        };
        let pending = PendingEvent::engine_error(Some(rule_ref), code);
        let sealed = self
            .seal_line(trial, &pending, meta, occurred_micros, ids)
            .ok()?;
        match self.schema.validate_event_line(&sealed) {
            Ok(_) => Some(AppendItem {
                line: sealed,
                terminal: true,
            }),
            Err(_) => None,
        }
    }

    /// Scelle un evenement dans la version du flux et rend sa ligne NDJSON. Un
    /// evenement trop long perd ses captures derivees une a une : l'attaque,
    /// sa classe et ses octets bruts restent.
    fn seal_line(
        &self,
        chain: &mut EventChain,
        pending: &PendingEvent,
        meta: &EnvelopeMeta,
        occurred_micros: u64,
        ids: &mut SeededUuidV7,
    ) -> std::result::Result<String, SealFailure> {
        let mut pending = pending.clone();
        let mut sealed = self.try_seal_line(chain, &pending, meta, occurred_micros, ids);
        // Boucle bornee : une regle declare au plus 32 captures (ADR-0001 D19).
        for _ in 0..32 {
            if !matches!(sealed, Err(SealFailure::TooLarge)) || !pending.shed_capture() {
                break;
            }
            sealed = self.try_seal_line(chain, &pending, meta, occurred_micros, ids);
        }
        sealed
    }

    fn try_seal_line(
        &self,
        chain: &mut EventChain,
        pending: &PendingEvent,
        meta: &EnvelopeMeta,
        occurred_micros: u64,
        ids: &mut SeededUuidV7,
    ) -> std::result::Result<String, SealFailure> {
        let clock = self.clock.as_ref();
        let max = self.limits.max_event_bytes;
        match self.event_version {
            EventVersion::V01 => chain
                .seal(pending, meta, occurred_micros, clock, ids, max)
                .map(|sealed| sealed.line),
            EventVersion::V02 => {
                let salts = (self.salts)().map_err(|_| SealFailure::Entropy)?;
                let classification = match &pending.body {
                    EventPayload::RuleEvent(body) => self
                        .schema
                        .contract
                        .registry_v2
                        .classification(&body.event_type),
                    _ => DefenseClassification::NotEligible,
                };
                chain
                    .seal_v2(
                        pending,
                        meta,
                        classification,
                        &salts,
                        occurred_micros,
                        clock,
                        ids,
                        max,
                    )
                    .map(|sealed| sealed.line)
            }
        }
        .map_err(|error| match error {
            EventError::TooLarge { .. } => SealFailure::TooLarge,
            _ => SealFailure::Event,
        })
    }

    /// Tente d'ajouter un `engine.error spool_failure` (reserve) apres un echec
    /// d'ajout du spool. N'echoue jamais bruyamment : l'etat du spool porte la
    /// trace d'urgence.
    pub async fn enqueue_spool_failure(&self, meta: &EnvelopeMeta, occurred_micros: u64) -> bool {
        let mut guard = self.chain.lock().await;
        let mut trial = guard.chain.clone();
        let Some(item) = self.seal_engine_error(
            &mut trial,
            &mut guard.ids,
            meta,
            occurred_micros,
            EngineErrorCode::SpoolFailure,
        ) else {
            drop(guard);
            self.spool.record_fatal("schema_violation");
            return false;
        };
        match self.spool.append(vec![item]).await {
            Ok(_) => {
                guard.chain = trial;
                true
            }
            Err(_) => {
                drop(guard);
                self.spool.record_reject("spool_failure");
                false
            }
        }
    }
}

enum SealFailure {
    Entropy,
    Event,
    TooLarge,
}

fn backend_from_profile(resolved: &ResolvedProfile) -> Backend {
    match resolved.backend.backend_type {
        wt_fingerprint::BackendType::PodmanContainer => Backend::PodmanContainer,
        wt_fingerprint::BackendType::NativeProcess => Backend::NativeProcess,
        wt_fingerprint::BackendType::Vm => Backend::Vm,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;
    use wt_core::events::RuleEventBody;
    use wt_core::{Clock, EventCategory, EventKind, InputErrorCode, RuleEventEmission, Severity};

    struct Harness {
        runtime: EngineRuntime,
        dir: PathBuf,
        handle: Option<JoinHandle<()>>,
    }

    use std::thread::JoinHandle;

    impl Drop for Harness {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    fn schema_set() -> Arc<SchemaSet> {
        Arc::new(SchemaSet::load(&repo_root().join("schema")).unwrap())
    }

    fn harness(name: &str, retention_ms: u64) -> Harness {
        let schema = schema_set();
        let rule_value = crate::schema::read_bounded_json(
            &repo_root().join("rules/WT-R-0001/rule.json"),
            "regle",
        )
        .unwrap();
        let rule: RulePackage = serde_json::from_value(rule_value).unwrap();
        let profile_text =
            std::fs::read_to_string(repo_root().join("decoys/apache-2.4.49/profile.json")).unwrap();
        let profile = wt_fingerprint::DecoyProfile::from_json_str(&profile_text).unwrap();
        let resolved = Arc::new(wt_fingerprint::resolve_profile(&profile, &[&rule]).unwrap());
        let digest = resolved.digest().unwrap();
        let dir =
            std::env::temp_dir().join(format!("wt-engine-runtime-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let stream_id = "01900000-0000-7000-8000-0000000000aa".to_owned();
        let spool_config = crate::spool::SpoolConfig {
            dir: dir.clone(),
            stream_id: stream_id.clone(),
            normal_bytes: 1_000_000,
            normal_events: 1_000,
            reserve_bytes: 100_000,
            reserve_events: 10,
            retention_ms,
        };
        let (spool, handle) = Spool::open(spool_config).unwrap();
        let runtime = EngineRuntime::new(EngineParams {
            rule: Arc::new(rule),
            resolved,
            profile_digest: digest,
            schema,
            spool,
            seed: [7u8; 32],
            stream_id,
            instance_id: "01900000-0000-7000-8000-0000000000bb".to_owned(),
            hostname: "web-intranet-01".to_owned(),
            port: 80,
            event_version: EventVersion::V01,
        });
        Harness {
            runtime,
            dir,
            handle: Some(handle),
        }
    }

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(future)
    }

    fn traversal_request() -> Request {
        Request::structured(
            "GET",
            "/cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd",
            "HTTP/1.1",
            &[("Host", "web-intranet-01"), ("User-Agent", "curl/8.5.0")],
            b"",
        )
    }

    fn shutdown(mut harness: Harness) {
        let spool = harness.runtime.spool.clone();
        block_on(async { spool.shutdown().await.unwrap() });
        if let Some(handle) = harness.handle.take() {
            handle.join().unwrap();
        }
        let _ = std::fs::remove_dir_all(&harness.dir);
        harness.dir = PathBuf::new();
    }

    #[test]
    fn evaluate_traversal_and_enqueue_valid_event() {
        let harness = harness("happy", 0);
        let request = traversal_request();
        let mut session = harness.runtime.open_session();
        let evaluation = harness.runtime.evaluate(&request, &mut session);
        assert!(matches!(evaluation.outcome, EvaluationOutcome::Rule { .. }));
        assert_eq!(evaluation.response.status, 200);
        assert_eq!(session.requests_served(), 1);
        let plan = harness.runtime.effective_plan(&request, &evaluation);
        assert_eq!(plan.status, 200);
        let meta = harness.runtime.envelope_meta(
            "127.0.0.1".to_owned(),
            40000,
            &harness.runtime.open_session(),
        );
        let occurred = harness.runtime.clock.epoch_micros();
        let result = block_on(harness.runtime.enqueue(&evaluation, &meta, occurred));
        assert_eq!(result, EnqueueResult::Captured);
        let spool = harness.runtime.spool.clone();
        let batch = block_on(spool.next_batch(&[], 100, 1_048_576))
            .unwrap()
            .unwrap();
        assert_eq!(batch.entries.len(), 1);
        let validated = harness
            .runtime
            .schema
            .validate_event_line(&batch.entries[0].line)
            .unwrap();
        assert_eq!(validated.envelope.event_kind, EventKind::RuleEvent);
        assert_eq!(validated.envelope.integrity.sequence, 1);
        assert_eq!(
            validated.envelope.integrity.prev_hash,
            wt_core::INITIAL_PREV_HASH_HEX
        );
        assert_eq!(
            validated.envelope.rule_event.unwrap().event_type,
            "wt.http.path_traversal"
        );
        shutdown(harness);
    }

    #[test]
    fn second_request_uses_state_after_first_evaluation() {
        let mut harness = harness("state", 0);
        // Variante a etat terminal : la regle livree revient toujours a `start`.
        let rule = Arc::make_mut(&mut harness.runtime.rule);
        rule.behavior.states.push("done".to_owned());
        for transition in &mut rule.behavior.transitions {
            transition.next = "done".to_owned();
        }
        let request = traversal_request();
        let mut session = harness.runtime.open_session();
        let first = harness.runtime.evaluate(&request, &mut session);
        assert_eq!(first.response.status, 200);
        let second = harness.runtime.evaluate(&request, &mut session);
        assert_eq!(second.response.status, 404);
        assert_eq!(session.requests_served(), 2);
        shutdown(harness);
    }

    #[test]
    fn default_resource_replaces_plan_but_keeps_unmatched_event() {
        let harness = harness("resource", 0);
        let request = Request::structured(
            "GET",
            "/robots.txt",
            "HTTP/1.1",
            &[("Host", "web-intranet-01")],
            b"",
        );
        let mut session = harness.runtime.open_session();
        let evaluation = harness.runtime.evaluate(&request, &mut session);
        assert!(matches!(evaluation.outcome, EvaluationOutcome::Rule { .. }));
        let plan = harness.runtime.effective_plan(&request, &evaluation);
        assert_eq!(plan.status, 200);
        assert_eq!(plan.body, b"User-agent: *\nDisallow: /cgi-bin/\n");
        let pending = pending_events(&harness.runtime.rule, &evaluation);
        assert!(pending.iter().any(|event| match &event.body {
            EventPayload::RuleEvent(RuleEventBody { event_type, .. }) =>
                event_type == "wt.http.unmatched",
            _ => false,
        }));
        // HEAD : corps omis, Content-Length plein.
        let bytes = harness
            .runtime
            .render_plan(
                &plan,
                HttpVersion::Http11,
                false,
                true,
                "Thu, 01 Jan 1970 00:00:00 GMT",
            )
            .unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.ends_with("\r\n\r\n"));
        assert!(text.contains("Content-Length: 34\r\n"));
        assert!(!text.contains("Disallow"));
        assert!(text.contains("Connection: close\r\n"));
        shutdown(harness);
    }

    #[test]
    fn schema_violation_is_replaced_by_terminal_engine_error() {
        let harness = harness("schema", 0);
        let emission = RuleEventEmission {
            id: "EV-999".to_owned(),
            event_type: "wt.unknown.type".to_owned(),
            category: EventCategory::Attack,
            severity: Severity::High,
            attack: Vec::new(),
            fields: Vec::new(),
        };
        let rule_ref = RuleRef {
            id: "WT-R-0001".to_owned(),
            version: "0.1.0".to_owned(),
        };
        let pending = PendingEvent::rule_event(rule_ref, &emission, None);
        let meta = harness.runtime.envelope_meta(
            "127.0.0.1".to_owned(),
            40000,
            &harness.runtime.open_session(),
        );
        let occurred = harness.runtime.clock.epoch_micros();
        let result = block_on(
            harness
                .runtime
                .enqueue_pending(vec![pending], &meta, occurred),
        );
        assert_eq!(result, EnqueueResult::Captured);
        let spool = harness.runtime.spool.clone();
        let batch = block_on(spool.next_batch(&[], 100, 1_048_576))
            .unwrap()
            .unwrap();
        assert_eq!(batch.entries.len(), 1);
        let validated = harness
            .runtime
            .schema
            .validate_event_line(&batch.entries[0].line)
            .unwrap();
        assert_eq!(validated.envelope.event_kind, EventKind::EngineError);
        assert_eq!(
            validated.envelope.engine_error.unwrap().code,
            "schema_violation"
        );
        assert_eq!(validated.envelope.integrity.sequence, 1);
        let snap = block_on(spool.snapshot()).unwrap();
        assert_eq!(snap.terminal_events, 1);
        assert_eq!(snap.normal_events, 0);
        shutdown(harness);
    }

    #[test]
    fn chain_continues_across_requests_and_sessions() {
        let harness = harness("chain", 0);
        let request =
            Request::structured("GET", "/", "HTTP/1.1", &[("Host", "web-intranet-01")], b"");
        let meta = harness.runtime.envelope_meta(
            "127.0.0.1".to_owned(),
            40000,
            &harness.runtime.open_session(),
        );
        let occurred = harness.runtime.clock.epoch_micros();
        let mut session = harness.runtime.open_session();
        for _ in 0..3 {
            let evaluation = harness.runtime.evaluate(&request, &mut session);
            assert_eq!(
                block_on(harness.runtime.enqueue(&evaluation, &meta, occurred)),
                EnqueueResult::Captured
            );
        }
        let spool = harness.runtime.spool.clone();
        let batch = block_on(spool.next_batch(&[], 100, 1_048_576))
            .unwrap()
            .unwrap();
        assert_eq!(batch.entries.len(), 3);
        let mut prev = wt_core::INITIAL_PREV_HASH_HEX.to_owned();
        for (index, entry) in batch.entries.iter().enumerate() {
            let env = harness
                .runtime
                .schema
                .validate_event_line(&entry.line)
                .unwrap()
                .envelope;
            assert_eq!(env.integrity.sequence, u64::try_from(index + 1).unwrap());
            assert_eq!(env.integrity.prev_hash, prev);
            prev = env.integrity.hash.clone();
        }
        shutdown(harness);
    }

    #[test]
    fn input_error_is_enqueued_as_input_error_event() {
        let harness = harness("inputerr", 0);
        let request = Request::structured("FOO", "/", "HTTP/1.1", &[("Host", "a")], b"");
        let mut session = harness.runtime.open_session();
        let evaluation = harness.runtime.evaluate(&request, &mut session);
        assert_eq!(
            evaluation.input_error(),
            Some(InputErrorCode::UnsupportedMethod)
        );
        let plan = harness.runtime.effective_plan(&request, &evaluation);
        assert_eq!(plan.status, 501);
        assert!(EngineRuntime::evaluation_forces_close(&evaluation));
        let meta = harness.runtime.envelope_meta(
            "127.0.0.1".to_owned(),
            40000,
            &harness.runtime.open_session(),
        );
        let occurred = harness.runtime.clock.epoch_micros();
        assert_eq!(
            block_on(harness.runtime.enqueue(&evaluation, &meta, occurred)),
            EnqueueResult::Captured
        );
        let spool = harness.runtime.spool.clone();
        let batch = block_on(spool.next_batch(&[], 100, 1_048_576))
            .unwrap()
            .unwrap();
        let validated = harness
            .runtime
            .schema
            .validate_event_line(&batch.entries[0].line)
            .unwrap();
        assert_eq!(validated.envelope.event_kind, EventKind::InputError);
        assert_eq!(
            validated.envelope.input_error.unwrap().code,
            "unsupported_method"
        );
        shutdown(harness);
    }

    #[test]
    fn session_limits_force_close_at_request_and_duration_bounds() {
        let harness = harness("limits", 0);
        let request =
            Request::structured("GET", "/", "HTTP/1.1", &[("Host", "web-intranet-01")], b"");
        let mut session = harness.runtime.open_session();
        let max = harness.runtime.limits.max_requests_per_session;
        for _ in 0..max {
            let evaluation = harness.runtime.evaluate(&request, &mut session);
            let keep = harness
                .runtime
                .keep_alive_allowed(true, &evaluation, &session);
            if session.requests_served() >= max {
                assert!(!keep);
            } else {
                assert!(keep);
            }
        }
        assert!(harness.runtime.session_exhausted(&session));
        let mut fresh = harness.runtime.open_session();
        let evaluation = harness.runtime.evaluate(&request, &mut fresh);
        fresh.started = Instant::now()
            .checked_sub(Duration::from_millis(
                harness
                    .runtime
                    .limits
                    .max_session_duration_ms
                    .saturating_add(1),
            ))
            .unwrap();
        assert!(
            !harness
                .runtime
                .keep_alive_allowed(true, &evaluation, &fresh)
        );
        assert!(
            !harness
                .runtime
                .keep_alive_allowed(false, &evaluation, &fresh)
        );
        shutdown(harness);
    }

    #[test]
    fn spool_failure_fallback_emits_engine_error_when_capacity_allows() {
        let schema = schema_set();
        let rule_value = crate::schema::read_bounded_json(
            &repo_root().join("rules/WT-R-0001/rule.json"),
            "regle",
        )
        .unwrap();
        let rule: RulePackage = serde_json::from_value(rule_value).unwrap();
        let profile_text =
            std::fs::read_to_string(repo_root().join("decoys/apache-2.4.49/profile.json")).unwrap();
        let profile = wt_fingerprint::DecoyProfile::from_json_str(&profile_text).unwrap();
        let resolved = Arc::new(wt_fingerprint::resolve_profile(&profile, &[&rule]).unwrap());
        let digest = resolved.digest().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "wt-engine-runtime-spoolfail-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let stream_id = "01900000-0000-7000-8000-0000000000cc".to_owned();
        let spool_config = crate::spool::SpoolConfig {
            dir: dir.clone(),
            stream_id: stream_id.clone(),
            normal_bytes: 10,
            normal_events: 1,
            reserve_bytes: 100_000,
            reserve_events: 10,
            retention_ms: 0,
        };
        let (spool, handle) = Spool::open(spool_config).unwrap();
        let runtime = EngineRuntime::new(EngineParams {
            rule: Arc::new(rule),
            resolved,
            profile_digest: digest,
            schema,
            spool,
            seed: [7u8; 32],
            stream_id,
            instance_id: "01900000-0000-7000-8000-0000000000dd".to_owned(),
            hostname: "web-intranet-01".to_owned(),
            port: 80,
            event_version: EventVersion::V01,
        });
        let request = traversal_request();
        let mut session = runtime.open_session();
        let evaluation = runtime.evaluate(&request, &mut session);
        let meta = runtime.envelope_meta("127.0.0.1".to_owned(), 40000, &session);
        let occurred = runtime.clock.epoch_micros();
        let result = block_on(runtime.enqueue(&evaluation, &meta, occurred));
        assert_eq!(result, EnqueueResult::SpoolFailed);
        assert!(runtime.spool.is_saturated());
        assert!(block_on(runtime.enqueue_spool_failure(&meta, occurred)));
        let batch = block_on(runtime.spool.next_batch(&[], 100, 1_048_576))
            .unwrap()
            .unwrap();
        assert_eq!(batch.entries.len(), 1);
        let validated = runtime
            .schema
            .validate_event_line(&batch.entries[0].line)
            .unwrap();
        assert_eq!(validated.envelope.event_kind, EventKind::EngineError);
        assert_eq!(
            validated.envelope.engine_error.unwrap().code,
            "spool_failure"
        );
        assert_eq!(validated.envelope.integrity.sequence, 1);
        block_on(runtime.spool.shutdown()).unwrap();
        handle.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn render_neutral_fallback_produces_503() {
        let harness = harness("neutral", 0);
        let bytes = harness.runtime.render_neutral(
            503,
            HttpVersion::Http11,
            false,
            "Thu, 01 Jan 1970 00:00:00 GMT",
        );
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.starts_with("HTTP/1.1 503 Service Unavailable\r\n"));
        assert!(text.ends_with("\r\n\r\n"));
        assert!(text.contains("Connection: close\r\n"));
        shutdown(harness);
    }

    /// Une attaque bourree de caracteres qui s'allongent en JSON (`%01`
    /// decode, guillemets) depasse la borne : elle doit rester une attaque.
    #[test]
    fn an_oversized_attack_keeps_its_class_and_raw_bytes() {
        for version in [EventVersion::V01, EventVersion::V02] {
            let mut harness = harness("oversized", 60_000);
            harness.runtime.event_version = version;
            let target = format!(
                "/cgi-bin/{}{}/.%2e/.%2e/.%2e/.%2e/.%2e/etc/passwd",
                "\"".repeat(600),
                "%01".repeat(1_100)
            );
            let agent = "\"".repeat(512);
            let request = Request::structured(
                "GET",
                &target,
                "HTTP/1.1",
                &[("Host", "web-intranet-01"), ("User-Agent", &agent)],
                b"",
            );
            let mut session = harness.runtime.open_session();
            let evaluation = harness.runtime.evaluate(&request, &mut session);
            let meta = harness.runtime.envelope_meta(
                "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255".to_owned(),
                65_535,
                &session,
            );
            let occurred = harness.runtime.clock.epoch_micros();
            let result = block_on(harness.runtime.enqueue(&evaluation, &meta, occurred));
            assert_eq!(result, EnqueueResult::Captured);
            let batch = block_on(harness.runtime.spool.next_batch(&[], 16, 100_000))
                .unwrap()
                .unwrap();
            let line = &batch.entries[0].line;
            let event = harness.runtime.schema.validate_event_line(line).unwrap();
            assert_eq!(event.value["rule_event"]["type"], "wt.http.path_traversal");
            if version == EventVersion::V02 {
                assert_eq!(event.value["defense_classification"], "exploit_attempt");
                wt_core::verify_v2(&event.value).unwrap();
            }
            assert!(
                !event.value["capture"]["raw"]["value"]
                    .as_str()
                    .unwrap()
                    .is_empty()
            );
            let captures = event.value["capture"]["captures"].as_array().unwrap();
            assert!(captures.iter().any(|item| item["value"] == ""
                && item["truncated"] == true
                && item["stored_bytes"] == 0
                && item["observed_bytes"].as_u64() > Some(0)));
            // Seul ce qui depasse est retire.
            assert!(captures.iter().any(|item| item["value"] != ""));
            shutdown(harness);
        }
    }

    #[test]
    fn missing_salts_are_fail_closed() {
        let mut harness = harness("no-salt", 60_000);
        harness.runtime.event_version = EventVersion::V02;
        harness.runtime.salts = || Err(crate::error::EngineError::new("entropy", "panne"));
        let mut session = harness.runtime.open_session();
        let evaluation = harness.runtime.evaluate(&traversal_request(), &mut session);
        let meta = harness
            .runtime
            .envelope_meta("127.0.0.1".to_owned(), 40000, &session);
        let occurred = harness.runtime.clock.epoch_micros();
        let result = block_on(harness.runtime.enqueue(&evaluation, &meta, occurred));
        assert_eq!(result, EnqueueResult::SchemaFatal);
        // Le drapeau est pose par le fil du spool : l'instantane le synchronise.
        block_on(harness.runtime.spool.snapshot()).unwrap();
        assert!(harness.runtime.spool.is_saturated());
        shutdown(harness);
    }
}
