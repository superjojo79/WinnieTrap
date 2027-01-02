//! Binome `winnietrap-decoy` : chargement/validation regle + profil + backend,
//! serveur HTTP/1.x en clair, evaluation `wt-core`, spool durable, client
//! sink et arret propre (ADR-0005 D7, D15-D19, ADR-0004).

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout, timeout_at};
use wt_core::{Clock, FidelityTarget, IdSource, RulePackage, SeededUuidV7, derive_seed};
use wt_fingerprint::{DecoyProfile, HttpVersion, resolve_profile};

use crate::admission::{ConnectionLimits, SourceQuota};
use crate::backend::BackendDescriptor;
use crate::clock::unix_millis_now;
use crate::config::DecoyConfig;
use crate::engine::{EngineParams, EngineRuntime, EnqueueResult, EventVersion, SessionState};
use crate::error::{EngineError, Result};
use crate::http_wire::{ParseOutcome, ParsedRequest, incomplete_outcome, parse_next};
use crate::schema::{SchemaSet, load_validated};
use crate::sink_client::{SHUTDOWN_BUDGET_MS, SinkClient};
use crate::spool::{Spool, SpoolConfig};
use crate::tfo::{SYSCTL_PATH, check_listener_tcp_fast_open};

/// Taille maximale d'un fragment de lecture TCP (octets).
pub const READ_CHUNK_BYTES: usize = 8_192;
/// Delai d'inactivite de lecture d'une requete (ms).
pub const READ_IDLE_TIMEOUT_MS: u64 = 5_000;
/// Intervalle minimal entre deux ecritures du compte de connexions refusees
/// (ms) : un attaquant ne doit pas provoquer une ecriture disque par refus.
pub const REFUSAL_REPORT_INTERVAL_MS: u64 = 1_000;
/// Periode de scrutation de l'arret par la boucle d'acceptation (ms).
const ACCEPT_POLL_MS: u64 = 50;

/// Runtime charge et spool ouvert, avant liaison du socket d'ecoute.
pub struct LoadedDecoy {
    /// Moteur d'execution partage.
    pub runtime: Arc<EngineRuntime>,
    /// Thread d'E/S du spool a joindre apres `shutdown`.
    pub spool_thread: JoinHandle<()>,
}

fn folder_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Verifie la coherence regle/profil comme le gate (D-033, ADR-0005 D7).
pub fn check_coherence(
    rule: &RulePackage,
    profile: &DecoyProfile,
    rule_dir: &Path,
    decoy_dir: &Path,
) -> Result<()> {
    if rule.rule_schema != "wt.rule/0.1" {
        return Err(EngineError::new(
            "coherence",
            format!("schema de regle non supporte: {}", rule.rule_schema),
        ));
    }
    if folder_name(rule_dir) != rule.rule_id() {
        return Err(EngineError::new(
            "coherence",
            format!(
                "le dossier de regle ({}) doit correspondre a manifest.id ({})",
                folder_name(rule_dir),
                rule.rule_id()
            ),
        ));
    }
    if folder_name(decoy_dir) != profile.decoy_id {
        return Err(EngineError::new(
            "coherence",
            format!(
                "le dossier de leurre ({}) doit correspondre a decoy_id ({})",
                folder_name(decoy_dir),
                profile.decoy_id
            ),
        ));
    }
    if profile.rules.len() != 1 {
        return Err(EngineError::new(
            "coherence",
            "le profil doit referencer exactement une regle",
        ));
    }
    let Some(rule_ref) = profile.rules.first() else {
        return Err(EngineError::new(
            "coherence",
            "reference de regle absente du profil",
        ));
    };
    if rule_ref.id != rule.rule_id() {
        return Err(EngineError::new(
            "coherence",
            "le profil reference une autre regle",
        ));
    }
    if rule_ref.version != rule.rule_version() {
        return Err(EngineError::new(
            "coherence",
            "version de regle incoherente entre profil et regle",
        ));
    }
    let schema_ref = serde_json::to_value(rule_ref.rule_schema)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_default();
    if schema_ref != "wt.rule/0.1" {
        return Err(EngineError::new(
            "coherence",
            "schema de reference different de wt.rule/0.1",
        ));
    }
    let expected_artifact = format!("rules/{}/rule.json", rule.rule_id());
    let normalized = rule_ref.artifact.replace('\\', "/");
    if normalized != expected_artifact {
        return Err(EngineError::new(
            "coherence",
            "chemin d'artefact de regle incoherent",
        ));
    }
    if profile.fidelity.target != rule.manifest.fidelity.target {
        return Err(EngineError::new(
            "coherence",
            "fidelity.target du profil different de celui de la regle",
        ));
    }
    // L'egalite des cibles est deja verifiee ci-dessus ; une seule cible
    // restante a controler.
    if rule.manifest.fidelity.target != FidelityTarget::NotClaimed {
        return Err(EngineError::new(
            "coherence",
            "aucun rapport de calibration frais: cible de fidelite superieure a not_claimed refusee",
        ));
    }
    Ok(())
}

/// Charge schemas, regle, profil, backend declaration, ouvre le spool et
/// construit le moteur. Aucune socket n'est ouverte ici.
pub fn load_decoy(config: &DecoyConfig) -> Result<LoadedDecoy> {
    let schema = SchemaSet::load(&config.schema_root)?;
    let rule_path = config.rule_dir.join("rule.json");
    let rule_value = load_validated(&rule_path, "regle", &schema.rule)?;
    let rule: RulePackage = serde_json::from_value(rule_value)
        .map_err(|error| EngineError::new("rule", format!("regle typee invalide: {error}")))?;

    let profile_path = config.decoy_dir.join("profile.json");
    let profile_value = load_validated(&profile_path, "profil", &schema.profile)?;
    let profile: DecoyProfile = serde_json::from_value(profile_value)
        .map_err(|error| EngineError::new("profile", format!("profil type invalide: {error}")))?;

    check_coherence(&rule, &profile, &config.rule_dir, &config.decoy_dir)?;

    let resolved = resolve_profile(&profile, &[&rule]).map_err(|error| {
        EngineError::new(
            "profile",
            format!("resolution du profil impossible: {error}"),
        )
    })?;
    let digest = resolved.digest().map_err(|error| {
        EngineError::new("profile", format!("digest du profil impossible: {error}"))
    })?;
    if resolved.backend.backend_type != wt_fingerprint::BackendType::PodmanContainer {
        return Err(EngineError::new(
            "backend",
            "backend non supporte en M0: podman_container uniquement",
        ));
    }
    let descriptor = BackendDescriptor::declared_podman(&schema)?;
    descriptor.check_profile(&resolved)?;

    let hostname = resolved.environment_markers.hostname.clone();
    let port = resolved.environment_markers.port.get();
    let schema = Arc::new(schema);
    let rule = Arc::new(rule);
    let resolved = Arc::new(resolved);

    let mut id_source = SeededUuidV7::from_seed(derive_seed(&config.seed, b"stream-id"));
    let now_ms = unix_millis_now();
    let stream_id = id_source.next_id(now_ms);
    let mut instance_source = SeededUuidV7::from_seed(derive_seed(&config.seed, b"instance-id"));
    let instance_id = instance_source.next_id(now_ms);

    let spool_config = SpoolConfig::from_decoy(config, stream_id.clone());
    let (spool, spool_thread) = Spool::open(spool_config)?;

    let runtime = EngineRuntime::new(EngineParams {
        rule,
        resolved,
        profile_digest: digest,
        schema,
        spool,
        seed: config.seed,
        stream_id,
        instance_id,
        hostname,
        port,
        event_version: config.event_version,
    });
    check_rule_types(&runtime.rule, &runtime.schema, config.event_version)?;
    Ok(LoadedDecoy {
        runtime: Arc::new(runtime),
        spool_thread,
    })
}

/// Compte des connexions refusees, reporte par lots dans `state.json`.
struct RefusalReport {
    pending: u64,
    next_report: Instant,
}

impl RefusalReport {
    fn new() -> Self {
        Self {
            pending: 0,
            next_report: Instant::now(),
        }
    }

    fn record(&mut self) {
        self.pending = self.pending.saturating_add(1);
    }

    /// Reporte le compte s'il est non nul et que l'intervalle est ecoule.
    fn report_if_due(&mut self, spool: &Spool) {
        if Instant::now() >= self.next_report {
            self.report(spool);
        }
    }

    /// Reporte le compte sans attendre. Il est conserve si le spool est occupe.
    fn report(&mut self, spool: &Spool) {
        if self.pending > 0 && spool.record_refused_connections(self.pending) {
            self.pending = 0;
            self.next_report = deadline_after(Duration::from_millis(REFUSAL_REPORT_INTERVAL_MS));
        }
    }
}

/// Accepte et sert les connexions jusqu'a l'arret, puis les draine (2 s).
///
/// Au plafond global, la boucle cesse d'accepter (ADR-0002 D16). Au plafond
/// d'une source, la connexion est fermee aussitot et seulement comptee : un
/// evenement par refus permettrait de saturer le spool.
async fn serve(
    listener: &TcpListener,
    runtime: &Arc<EngineRuntime>,
    limits: ConnectionLimits,
    stop: &watch::Receiver<bool>,
) {
    let poll = Duration::from_millis(ACCEPT_POLL_MS);
    let quota = SourceQuota::new(limits.max_connections_per_source);
    let mut refusals = RefusalReport::new();
    let mut connections: JoinSet<()> = JoinSet::new();
    while !*stop.borrow() {
        while connections.try_join_next().is_some() {}
        refusals.report_if_due(&runtime.spool);
        if connections.len() >= limits.max_connections {
            let _ = timeout(poll, connections.join_next()).await;
            continue;
        }
        match timeout(poll, listener.accept()).await {
            Ok(Ok((stream, peer))) => {
                let Some(permit) = quota.try_acquire(peer.ip()) else {
                    refusals.record();
                    continue;
                };
                let runtime = Arc::clone(runtime);
                let stop = stop.clone();
                connections.spawn(async move {
                    let _permit = permit;
                    handle_connection(stream, peer, runtime, limits, stop).await;
                });
            }
            Ok(Err(_)) => {
                // Erreur d'acceptation transitoire : ne pas casser la boucle.
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(_) => {}
        }
    }
    refusals.report(&runtime.spool);
    let drain = async { while connections.join_next().await.is_some() {} };
    if tokio::time::timeout(Duration::from_secs(2), drain)
        .await
        .is_err()
    {
        connections.abort_all();
        while connections.join_next().await.is_some() {}
    }
}

/// Avertissement de demarrage pour la version reservee au banc d'essai.
fn version_warning(version: EventVersion) -> Option<&'static str> {
    match version {
        EventVersion::V01 => Some(
            "avertissement : wt.event/0.1 est reserve au banc d'essai, jamais a une exposition reelle",
        ),
        EventVersion::V02 => None,
    }
}

/// Refuse une regle dont un type manque au registre de la version emise :
/// chaque attaque deviendrait `engine.error schema_violation`.
fn check_rule_types(rule: &RulePackage, schema: &SchemaSet, version: EventVersion) -> Result<()> {
    let registry = match version {
        EventVersion::V01 => &schema.contract.registry,
        EventVersion::V02 => &schema.contract.registry_v2,
    };
    match rule
        .telemetry
        .events
        .iter()
        .find(|event| registry.find(&event.event_type).is_none())
    {
        Some(event) => Err(EngineError::new(
            "schema",
            format!(
                "type {} absent du registre de la version d'evenement choisie",
                event.event_type
            ),
        )),
        None => Ok(()),
    }
}

/// Point d'entree du binaire `winnietrap-decoy`.
pub async fn run_decoy(config: DecoyConfig) -> Result<()> {
    check_listener_tcp_fast_open(config.event_version, Path::new(SYSCTL_PATH))?;
    if let Some(warning) = version_warning(config.event_version) {
        eprintln!("{warning}");
    }
    let loaded = load_decoy(&config)?;
    let runtime = loaded.runtime;
    let spool_thread = loaded.spool_thread;

    let listener = match TcpListener::bind(config.listen).await {
        Ok(listener) => listener,
        Err(error) => {
            let _ = runtime.spool.shutdown().await;
            drop(runtime);
            let _ = spool_thread.join();
            return Err(EngineError::new(
                "listen",
                format!("ecoute impossible sur {}: {error}", config.listen),
            ));
        }
    };

    let client = SinkClient::spawn(
        runtime.spool.clone(),
        config.sink_socket.clone(),
        config.seed,
    );

    let (stop_tx, stop_rx) = watch::channel(false);
    let signal_task = tokio::spawn(async move {
        let _ = wait_for_signal().await;
        let _ = stop_tx.send(true);
    });

    serve(&listener, &runtime, config.connections, &stop_rx).await;
    signal_task.abort();
    client
        .shutdown(Duration::from_millis(SHUTDOWN_BUDGET_MS))
        .await;
    let _ = runtime.spool.shutdown().await;
    drop(runtime);
    let _ = spool_thread.join();
    Ok(())
}

#[cfg(unix)]
async fn wait_for_signal() -> Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut terminate = signal(SignalKind::terminate()).map_err(|error| {
        EngineError::new("signal", format!("signal SIGTERM indisponible: {error}"))
    })?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|error| {
        EngineError::new("signal", format!("signal SIGINT indisponible: {error}"))
    })?;
    let (tx, mut rx) = watch::channel(false);
    let tx_term = tx.clone();
    let term_task = tokio::spawn(async move {
        let _ = terminate.recv().await;
        let _ = tx_term.send(true);
    });
    let int_task = tokio::spawn(async move {
        let _ = interrupt.recv().await;
        let _ = tx.send(true);
    });
    let _ = rx.changed().await;
    term_task.abort();
    int_task.abort();
    Ok(())
}

#[cfg(not(unix))]
async fn wait_for_signal() -> Result<()> {
    tokio::signal::ctrl_c().await.map_err(|error| {
        EngineError::new("signal", format!("signal d'arret indisponible: {error}"))
    })
}

enum ReadMore {
    Data(usize),
    Eof,
    Timeout,
    Stopped,
}

async fn read_more<S: AsyncRead + Unpin>(
    stream: &mut S,
    chunk: &mut [u8; READ_CHUNK_BYTES],
    stop: &mut watch::Receiver<bool>,
    deadline: Instant,
) -> ReadMore {
    if *stop.borrow() {
        return ReadMore::Stopped;
    }
    // `timeout_at` interroge d'abord la lecture : sans ce controle, un client
    // dont les octets sont toujours prets ne verrait jamais l'echeance.
    if Instant::now() >= deadline {
        return ReadMore::Timeout;
    }
    let idle = deadline_after(Duration::from_millis(READ_IDLE_TIMEOUT_MS));
    match timeout_at(idle.min(deadline), stream.read(chunk)).await {
        Ok(Ok(0)) | Ok(Err(_)) => ReadMore::Eof,
        Ok(Ok(count)) => ReadMore::Data(count),
        Err(_) => ReadMore::Timeout,
    }
}

fn deadline_after(delay: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(delay).unwrap_or(now)
}

/// Envoie une reponse dans un delai absolu. Rend `false` si le client ne lit
/// pas assez vite ou a ferme : la connexion doit alors etre abandonnee.
async fn write_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    bytes: &[u8],
    limit: Duration,
) -> bool {
    matches!(timeout(limit, stream.write_all(bytes)).await, Ok(Ok(())))
}

async fn handle_connection<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    peer: SocketAddr,
    runtime: Arc<EngineRuntime>,
    limits: ConnectionLimits,
    mut stop: watch::Receiver<bool>,
) {
    let mut session = runtime.open_session();
    let mut buffer: Vec<u8> = Vec::new();
    let mut chunk = [0u8; READ_CHUNK_BYTES];
    let session_deadline = deadline_after(Duration::from_millis(
        runtime.limits.max_session_duration_ms,
    ));
    // Fixee au premier octet d'une requete, effacee quand elle est complete.
    let mut request_deadline: Option<Instant> = None;

    loop {
        if runtime.spool.is_saturated() {
            runtime.spool.record_reject("saturated");
            let date = runtime.clock.imf_fixdate();
            let response = runtime.render_neutral(503, HttpVersion::Http11, false, &date);
            let _ = write_response(&mut stream, &response, limits.write_timeout).await;
            let _ = stream.shutdown().await;
            return;
        }
        let (parsed, final_attempt) = match parse_next(&buffer, &runtime.limits) {
            ParseOutcome::Ready(request) => (Some(request), false),
            ParseOutcome::NeedMore => {
                if request_deadline.is_none() && !buffer.is_empty() {
                    request_deadline = Some(deadline_after(limits.request_timeout));
                }
                let deadline = request_deadline
                    .map_or(session_deadline, |request| request.min(session_deadline));
                match read_more(&mut stream, &mut chunk, &mut stop, deadline).await {
                    ReadMore::Data(count) => {
                        let take = count.min(chunk.len());
                        if let Some(bytes) = chunk.get(..take) {
                            buffer.extend_from_slice(bytes);
                        }
                        continue;
                    }
                    ReadMore::Stopped => return,
                    ReadMore::Eof | ReadMore::Timeout => {
                        (incomplete_outcome(&buffer, &runtime.limits), true)
                    }
                }
            }
        };
        let Some(parsed) = parsed else {
            return;
        };
        request_deadline = None;
        let consumed = parsed.consumed.min(buffer.len());
        let remaining = buffer.split_off(consumed);
        buffer = remaining;
        let response = process_request(
            &runtime,
            &peer,
            &mut session,
            &parsed,
            final_attempt,
            &mut stop,
        )
        .await;
        match response {
            Some((bytes, keep_alive)) => {
                if !write_response(&mut stream, &bytes, limits.write_timeout).await {
                    return;
                }
                if !keep_alive || final_attempt {
                    let _ = stream.shutdown().await;
                    return;
                }
            }
            None => {
                // Fail-closed : 503 neutre deja rendu, fermeture immediate.
                return;
            }
        }
    }
}

fn final_keep_alive(base_keep_alive: bool, final_attempt: bool, degraded: bool) -> bool {
    base_keep_alive && !final_attempt && !degraded
}

fn has_delay(delay_ms: u64) -> bool {
    delay_ms > 0
}

async fn process_request(
    runtime: &Arc<EngineRuntime>,
    peer: &SocketAddr,
    session: &mut SessionState,
    parsed: &ParsedRequest,
    final_attempt: bool,
    stop: &mut watch::Receiver<bool>,
) -> Option<(Vec<u8>, bool)> {
    if runtime.spool.is_saturated() {
        runtime.spool.record_reject("saturated");
        let date = runtime.clock.imf_fixdate();
        let version = EngineRuntime::response_http_version(&parsed.request.version);
        let bytes = runtime.render_neutral(503, version, parsed.head_only, &date);
        return Some((bytes, false));
    }
    let occurred = runtime.clock.epoch_micros();
    let evaluation = runtime.evaluate(&parsed.request, session);
    let meta = runtime.envelope_meta(peer.ip().to_string(), peer.port(), session);
    let enqueue = runtime.enqueue(&evaluation, &meta, occurred).await;
    let date = runtime.clock.imf_fixdate();
    let version = EngineRuntime::response_http_version(&parsed.request.version);
    match enqueue {
        EnqueueResult::Captured => {
            let plan = runtime.effective_plan(&parsed.request, &evaluation);
            let keep_alive = final_keep_alive(
                runtime.keep_alive_allowed(parsed.keep_alive, &evaluation, session),
                final_attempt,
                parsed.degraded,
            );
            let bytes =
                match runtime.render_plan(&plan, version, keep_alive, parsed.head_only, &date) {
                    Ok(bytes) => bytes,
                    Err(_) => runtime.render_neutral(500, version, parsed.head_only, &date),
                };
            if *stop.borrow() {
                return None;
            }
            if has_delay(plan.delay_ms) {
                tokio::time::sleep(Duration::from_millis(plan.delay_ms)).await;
            }
            Some((bytes, keep_alive))
        }
        EnqueueResult::SpoolFailed => {
            let _ = runtime.enqueue_spool_failure(&meta, occurred).await;
            let bytes = runtime.render_neutral(503, version, parsed.head_only, &date);
            Some((bytes, false))
        }
        EnqueueResult::SchemaFatal => {
            let bytes = runtime.render_neutral(503, version, parsed.head_only, &date);
            Some((bytes, false))
        }
    }
}

#[cfg(test)]
#[path = "decoy_connection_tests.rs"]
mod connection_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    fn load_rule_profile() -> (RulePackage, DecoyProfile) {
        let root = repo_root();
        let rule_value =
            crate::schema::read_bounded_json(&root.join("rules/WT-R-0001/rule.json"), "regle")
                .unwrap();
        let rule: RulePackage = serde_json::from_value(rule_value).unwrap();
        let profile_text =
            std::fs::read_to_string(root.join("decoys/apache-2.4.49/profile.json")).unwrap();
        let profile = DecoyProfile::from_json_str(&profile_text).unwrap();
        (rule, profile)
    }

    #[test]
    fn coherence_accepts_repo_pair() {
        let root = repo_root();
        let (rule, profile) = load_rule_profile();
        check_coherence(
            &rule,
            &profile,
            &root.join("rules/WT-R-0001"),
            &root.join("decoys/apache-2.4.49"),
        )
        .unwrap();
    }

    #[test]
    fn coherence_rejects_mismatches() {
        let root = repo_root();
        let (rule, profile) = load_rule_profile();
        let rule_dir = root.join("rules/WT-R-0001");
        let decoy_dir = root.join("decoys/apache-2.4.49");
        assert!(check_coherence(&rule, &profile, &root.join("rules/AUTRE"), &decoy_dir).is_err());
        assert!(check_coherence(&rule, &profile, &rule_dir, &root.join("decoys/AUTRE")).is_err());
        let mut bad = profile.clone();
        bad.decoy_id = "apache-2.4.49".to_owned();
        bad.rules.clear();
        assert!(check_coherence(&rule, &bad, &rule_dir, &decoy_dir).is_err());
        let mut bad = profile.clone();
        if let Some(reference) = bad.rules.first_mut() {
            reference.id = "WT-R-9999".to_owned();
        }
        assert!(check_coherence(&rule, &bad, &rule_dir, &decoy_dir).is_err());
        let mut bad = profile.clone();
        if let Some(reference) = bad.rules.first_mut() {
            reference.version = "9.9.9".to_owned();
        }
        assert!(check_coherence(&rule, &bad, &rule_dir, &decoy_dir).is_err());
        let mut bad = profile.clone();
        if let Some(reference) = bad.rules.first_mut() {
            reference.artifact = "rules/WT-R-0001/autre.json".to_owned();
        }
        assert!(check_coherence(&rule, &bad, &rule_dir, &decoy_dir).is_err());
        let mut bad = profile.clone();
        bad.fidelity.target = FidelityTarget::AutomatedSurface;
        assert!(check_coherence(&rule, &bad, &rule_dir, &decoy_dir).is_err());
        let mut bad_rule = rule.clone();
        bad_rule.rule_schema = "wt.rule/0.2".to_owned();
        assert!(check_coherence(&bad_rule, &profile, &rule_dir, &decoy_dir).is_err());
    }

    #[test]
    fn coherence_rejects_automated_surface_on_rule_and_profile() {
        let root = repo_root();
        let (mut rule, mut profile) = load_rule_profile();
        rule.manifest.fidelity.target = FidelityTarget::AutomatedSurface;
        profile.fidelity.target = FidelityTarget::AutomatedSurface;
        assert!(
            check_coherence(
                &rule,
                &profile,
                &root.join("rules/WT-R-0001"),
                &root.join("decoys/apache-2.4.49"),
            )
            .is_err()
        );
    }

    #[test]
    fn final_keep_alive_requires_base_final_and_non_degraded() {
        assert!(final_keep_alive(true, false, false));
        assert!(!final_keep_alive(false, false, false));
        assert!(!final_keep_alive(true, true, false));
        assert!(!final_keep_alive(true, false, true));
        assert!(!final_keep_alive(false, true, true));
    }

    #[test]
    fn delay_is_enabled_only_above_zero() {
        assert!(!has_delay(0));
        assert!(has_delay(1));
        assert!(has_delay(250));
    }

    #[test]
    fn a_rule_type_unknown_to_the_chosen_registry_is_refused() {
        let schema = SchemaSet::load(&repo_root().join("schema")).unwrap();
        let (mut rule, _) = load_rule_profile();
        for version in [EventVersion::V01, EventVersion::V02] {
            assert!(check_rule_types(&rule, &schema, version).is_ok());
        }
        rule.telemetry.events[0].event_type = "wt.http.code_injection".to_owned();
        assert!(check_rule_types(&rule, &schema, EventVersion::V01).is_err());
        assert!(check_rule_types(&rule, &schema, EventVersion::V02).is_ok());
    }

    #[test]
    fn only_the_bench_format_is_warned_about() {
        assert!(version_warning(EventVersion::V01).is_some_and(|text| text.contains("0.1")));
        assert_eq!(version_warning(EventVersion::V02), None);
    }
}
