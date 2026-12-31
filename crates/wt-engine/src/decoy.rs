//! Binome `winnietrap-decoy` : chargement/validation regle + profil + backend,
//! serveur HTTP/1.x en clair, evaluation `wt-core`, spool durable, client
//! sink et arret propre (ADR-0005 D7, D15-D19, ADR-0004).

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;
use wt_core::{Clock, FidelityTarget, IdSource, RulePackage, SeededUuidV7, derive_seed};
use wt_fingerprint::{DecoyProfile, HttpVersion, resolve_profile};

use crate::backend::BackendDescriptor;
use crate::clock::unix_millis_now;
use crate::config::DecoyConfig;
use crate::engine::{EngineParams, EngineRuntime, EnqueueResult, SessionState};
use crate::error::{EngineError, Result};
use crate::http_wire::{ParseOutcome, ParsedRequest, incomplete_outcome, parse_next};
use crate::schema::{SchemaSet, load_validated};
use crate::sink_client::{SHUTDOWN_BUDGET_MS, SinkClient};
use crate::spool::{Spool, SpoolConfig};

/// Taille maximale d'un fragment de lecture TCP (octets).
pub const READ_CHUNK_BYTES: usize = 8_192;
/// Delai d'inactivite de lecture d'une requete (ms).
pub const READ_IDLE_TIMEOUT_MS: u64 = 5_000;
/// Nombre maximal de connexions simultanees suivies.
pub const MAX_CONNECTIONS: usize = 128;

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
    });
    Ok(LoadedDecoy {
        runtime: Arc::new(runtime),
        spool_thread,
    })
}

/// Point d'entree du binaire `winnietrap-decoy`.
pub async fn run_decoy(config: DecoyConfig) -> Result<()> {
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

    let (stop_tx, mut stop_rx) = watch::channel(false);
    let signal_stop = stop_tx.clone();
    let signal_task = tokio::spawn(async move {
        let _ = wait_for_signal().await;
        let _ = signal_stop.send(true);
    });

    let mut connections: JoinSet<()> = JoinSet::new();
    loop {
        if *stop_rx.borrow() {
            break;
        }
        match tokio::time::timeout(Duration::from_millis(50), listener.accept()).await {
            Ok(Ok((stream, peer))) => {
                while connections.len() >= MAX_CONNECTIONS {
                    let _ = connections.join_next().await;
                }
                let runtime = Arc::clone(&runtime);
                let stop = stop_rx.clone();
                connections.spawn(async move {
                    handle_connection(stream, peer, runtime, stop).await;
                });
            }
            Ok(Err(_)) => {
                // Erreur d'acceptation transitoire : ne pas casser la boucle.
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(_) => {}
        }
    }
    let _ = stop_tx.send(true);
    let _ = &mut stop_rx;
    signal_task.abort();
    let drain = async { while connections.join_next().await.is_some() {} };
    if tokio::time::timeout(Duration::from_secs(2), drain)
        .await
        .is_err()
    {
        connections.abort_all();
        while connections.join_next().await.is_some() {}
    }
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

async fn read_more(
    stream: &mut TcpStream,
    chunk: &mut [u8; READ_CHUNK_BYTES],
    stop: &mut watch::Receiver<bool>,
) -> ReadMore {
    if *stop.borrow() {
        return ReadMore::Stopped;
    }
    let delay = Duration::from_millis(READ_IDLE_TIMEOUT_MS);
    match tokio::time::timeout(delay, tokio::io::AsyncReadExt::read(stream, chunk)).await {
        Ok(Ok(0)) | Ok(Err(_)) => ReadMore::Eof,
        Ok(Ok(count)) => ReadMore::Data(count),
        Err(_) => ReadMore::Timeout,
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    runtime: Arc<EngineRuntime>,
    mut stop: watch::Receiver<bool>,
) {
    let mut session = SessionState::new(&runtime.rule);
    let mut buffer: Vec<u8> = Vec::new();
    let mut chunk = [0u8; READ_CHUNK_BYTES];

    loop {
        if runtime.spool.is_saturated() {
            runtime.spool.record_reject("saturated");
            let date = runtime.clock.imf_fixdate();
            let response = runtime.render_neutral(503, HttpVersion::Http11, false, &date);
            let _ = stream.write_all(&response).await;
            let _ = stream.shutdown().await;
            return;
        }
        let (parsed, final_attempt) = match parse_next(&buffer, &runtime.limits) {
            ParseOutcome::Ready(request) => (Some(request), false),
            ParseOutcome::NeedMore => match read_more(&mut stream, &mut chunk, &mut stop).await {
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
            },
        };
        let Some(parsed) = parsed else {
            return;
        };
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
                if stream.write_all(&bytes).await.is_err() {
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
    let meta = runtime.envelope_meta(peer.ip().to_string(), peer.port());
    let occurred = runtime.clock.epoch_micros();
    let evaluation = runtime.evaluate(&parsed.request, session);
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
}
