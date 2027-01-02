//! Spool durable local : journal NDJSON append-only, thread d'E/S dedie hors
//! runtime, chaine d'acquittement separee, reserve pour erreurs terminales,
//! reprise apres redemarrage et purge securisee (ADR-0005 D14/D21/D22,
//! arbitrage A-04/A-26).
//!
//! Fichiers dans `--spool-dir` (documentes dans le README du crate) :
//! - `events.ndjson` : journal append-only, une ligne `wt.event/0.1` par
//!   evenement (sans saut de ligne dans la ligne) ;
//! - `ack.json` : position acquittee durable par flux
//!   `{"schema":"wt.spool.ack/0.1","streams":{"<stream_id>":{"through_seq":N}}}` ;
//! - `state.json` : rapport d'etat/urgence `wt.spool.state/0.1` (compteurs,
//!   saturation, capacites, erreurs), lisible hors du chemin nominal.
//!
//! Toute ecriture est faite par le thread `wt-spool-io` ; les taches tokio ne
//! touchent jamais aux fichiers. L'ajout au journal est acquitte au thread
//! appelant apres `write_all` + `sync_data`. Un acquittement sink est persiste
//! dans `ack.json` (tmp + fsync + remplacement) avant d'etre marque en memoire.
//! Un evenement n'est retire du journal qu'apres acquittement durable et
//! expiration du delai de reprise (`--replay-retention-ms`).
//!
//! Un journal purge en partie commence au-dela de la sequence 1. A l'ouverture,
//! `ack.json` doit prouver que les sequences absentes ont ete acquittees ; sinon
//! le journal est refuse. La position du flux courant reste donc dans `ack.json`
//! meme quand tous ses evenements sont purges.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::oneshot;
use wt_core::MAX_EVENT_BYTES_CAP;

use crate::config::DecoyConfig;
use crate::error::{EngineError, Result};

/// Nom du journal dans le repertoire de spool.
pub const JOURNAL_FILE: &str = "events.ndjson";
/// Nom du fichier de position acquittee durable.
pub const ACK_FILE: &str = "ack.json";
/// Nom du rapport d'etat/urgence.
pub const STATE_FILE: &str = "state.json";
/// Schema du fichier d'acquittement.
pub const ACK_SCHEMA: &str = "wt.spool.ack/0.1";
/// Schema du fichier d'etat.
pub const STATE_SCHEMA: &str = "wt.spool.state/0.1";
/// Taille maximale d'un lot d'evenements (client sink).
pub const BATCH_MAX_EVENTS: usize = 100;
/// Taille maximale du corps d'un lot (client sink, 1 Mio).
pub const BATCH_MAX_BYTES: usize = 1_048_576;
/// Capacite de la file de commandes du thread d'E/S.
pub const COMMAND_CHANNEL_CAPACITY: usize = 256;
/// Periode de reveil du thread d'E/S (purge des acquittes, etat).
pub const IO_TICK: Duration = Duration::from_millis(100);

/// Configuration d'ouverture du spool.
#[derive(Debug, Clone)]
pub struct SpoolConfig {
    /// Repertoire du spool.
    pub dir: PathBuf,
    /// Flux courant (nouveau UUIDv7 a chaque demarrage, D14).
    pub stream_id: String,
    /// Capacite nominale en octets (hors reserve).
    pub normal_bytes: u64,
    /// Capacite nominale en evenements (hors reserve).
    pub normal_events: u64,
    /// Reserve dediee aux erreurs terminales en octets.
    pub reserve_bytes: u64,
    /// Reserve dediee aux erreurs terminales en evenements.
    pub reserve_events: u64,
    /// Delai de reprise avant purge des acquittes (ms).
    pub retention_ms: u64,
}

impl SpoolConfig {
    /// Construit la configuration depuis la CLI du leurre.
    pub fn from_decoy(config: &DecoyConfig, stream_id: String) -> Self {
        Self {
            dir: config.spool_dir.clone(),
            stream_id,
            normal_bytes: config.normal_capacity_bytes(),
            normal_events: config.normal_capacity_events(),
            reserve_bytes: config.reserve_bytes,
            reserve_events: config.reserve_events,
            retention_ms: config.replay_retention_ms,
        }
    }
}

/// Erreur du spool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpoolError {
    /// Capacite nominale ou reserve depassee (fail-closed).
    Saturated,
    /// Erreur d'E/S du thread dedie.
    Io(String),
    /// Donnees ou protocole invalide.
    Invalid(String),
    /// File de commandes pleine (fail-closed).
    Busy,
    /// Thread d'E/S arrete.
    Closed,
}

impl std::fmt::Display for SpoolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Saturated => f.write_str("capacite du spool saturee"),
            Self::Io(message) => write!(f, "erreur d'E/S du spool: {message}"),
            Self::Invalid(message) => write!(f, "donnees invalides: {message}"),
            Self::Busy => f.write_str("file de commandes du spool pleine"),
            Self::Closed => f.write_str("thread d'E/S du spool arrete"),
        }
    }
}

impl std::error::Error for SpoolError {}

impl From<SpoolError> for EngineError {
    fn from(error: SpoolError) -> Self {
        EngineError::new("spool", error.to_string())
    }
}

/// Element a ajouter au journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppendItem {
    /// Ligne JSON scellee (sans saut de ligne).
    pub line: String,
    /// Vrai pour un evenement terminal `engine.error` (puise dans la reserve).
    pub terminal: bool,
}

/// Accuse d'ajout au journal (durable apres `sync_data`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppendReceipt {
    /// Nombre d'evenements captures.
    pub events: u64,
    /// Octets ecrits (lignes + sauts de ligne).
    pub bytes: u64,
}

/// Entree d'un lot sink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpoolEntry {
    /// Numero de sequence du flux.
    pub sequence: u64,
    /// Ligne JSON scellee.
    pub line: String,
    /// Taille de la ligne + saut de ligne.
    pub bytes: usize,
}

/// Lot d'evenements d'un seul flux, sequences consecutives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpoolBatch {
    /// Flux du lot.
    pub stream_id: String,
    /// Evenements du lot.
    pub entries: Vec<SpoolEntry>,
    /// Taille totale du corps NDJSON.
    pub body_bytes: usize,
    /// Age du plus ancien evenement du lot (ms).
    pub oldest_age_ms: u64,
    /// Derniere sequence du lot.
    pub last_sequence: u64,
}

/// Resultat d'un acquittement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AckOutcome {
    /// Nouveaux evenements marques acquittes.
    pub newly_acked: u64,
    /// Position acquittee durable du flux.
    pub through_seq: u64,
}

/// Instantane du spool (etat memoire du thread d'E/S).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SpoolSnapshot {
    /// Schema du rapport.
    pub schema: String,
    /// Flux courant.
    pub stream_id: String,
    /// Saturation effective.
    pub saturated: bool,
    /// Motif de saturation.
    pub saturated_reason: Option<String>,
    /// Erreur d'E/S fatale.
    pub io_error: bool,
    /// Erreur fatale (ex. schema impossible a sceller).
    pub fatal_error: bool,
    /// Evenements stockes (tous flux, acquittes non purges compris).
    pub stored_events: u64,
    /// Octets stockes.
    pub stored_bytes: u64,
    /// Evenements non acquittes.
    pub unacked_events: u64,
    /// Octets non acquittes.
    pub unacked_bytes: u64,
    /// Occupation nominale en evenements.
    pub normal_events: u64,
    /// Occupation nominale en octets.
    pub normal_bytes: u64,
    /// Capacite nominale en evenements.
    pub normal_capacity_events: u64,
    /// Capacite nominale en octets.
    pub normal_capacity_bytes: u64,
    /// Occupation de la reserve en evenements.
    pub terminal_events: u64,
    /// Occupation de la reserve en octets.
    pub terminal_bytes: u64,
    /// Reserve en evenements.
    pub reserve_capacity_events: u64,
    /// Reserve en octets.
    pub reserve_capacity_bytes: u64,
    /// Total accepte depuis l'ouverture.
    pub accepted_events: u64,
    /// Total acquitte.
    pub acked_events: u64,
    /// Total purge.
    pub purged_events: u64,
    /// Ajouts rejetes (toutes causes).
    pub rejected_events: u64,
    /// Ajouts terminaux rejetes.
    pub terminal_rejected_events: u64,
    /// Connexions refusees par le quota par source (aucun evenement emis).
    pub refused_connections: u64,
    /// Echecs d'ecriture d'ack.json.
    pub ack_failures: u64,
    /// Echecs de compaction.
    pub purge_failures: u64,
    /// Delai de reprise configure.
    pub replay_retention_ms: u64,
    /// Nombre de flux actifs dans le journal.
    pub active_streams: u64,
    /// Horodatage de l'instantane (ms Unix).
    pub updated_unix_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AckFile {
    schema: String,
    streams: BTreeMap<String, AckStream>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AckStream {
    through_seq: u64,
}

#[derive(Debug, Clone)]
struct JournalEntry {
    stream_id: String,
    sequence: u64,
    line: String,
    bytes: usize,
    terminal: bool,
    appended_at_ms: u64,
    acked_at_ms: Option<u64>,
}

#[derive(Debug, Clone)]
struct LineInfo {
    stream_id: String,
    sequence: u64,
    terminal: bool,
}

enum SpoolCommand {
    Append {
        items: Vec<AppendItem>,
        reply: oneshot::Sender<std::result::Result<AppendReceipt, SpoolError>>,
    },
    NextBatch {
        exclude_streams: Vec<String>,
        max_events: usize,
        max_bytes: usize,
        reply: oneshot::Sender<std::result::Result<Option<SpoolBatch>, SpoolError>>,
    },
    Ack {
        stream_id: String,
        through_seq: u64,
        reply: oneshot::Sender<std::result::Result<AckOutcome, SpoolError>>,
    },
    RecordReject {
        reason: &'static str,
    },
    RecordFatal {
        reason: &'static str,
    },
    RecordRefusedConnections {
        count: u64,
    },
    Snapshot {
        reply: oneshot::Sender<SpoolSnapshot>,
    },
    Shutdown {
        reply: oneshot::Sender<()>,
    },
}

struct SpoolShared {
    tx: Mutex<SyncSender<SpoolCommand>>,
    saturated: AtomicBool,
    io_error: AtomicBool,
}

/// Poignee runtime du spool (clonable, sans E/S fichier directe).
#[derive(Clone)]
pub struct Spool {
    inner: Arc<SpoolShared>,
}

impl Spool {
    /// Ouvre (ou recupere) le spool dans un thread d'E/S dedie et attend la fin
    /// de l'initialisation. Une erreur d'ouverture/recuperation est remontee de
    /// maniere synchrone.
    pub fn open(config: SpoolConfig) -> Result<(Self, JoinHandle<()>)> {
        let (tx, rx) = sync_channel::<SpoolCommand>(COMMAND_CHANNEL_CAPACITY);
        let (startup_tx, startup_rx) = sync_channel::<std::result::Result<(), SpoolError>>(1);
        let shared = Arc::new(SpoolShared {
            tx: Mutex::new(tx),
            saturated: AtomicBool::new(false),
            io_error: AtomicBool::new(false),
        });
        let shared_thread = Arc::clone(&shared);
        let thread = std::thread::Builder::new()
            .name("wt-spool-io".to_owned())
            .spawn(move || spool_thread(rx, startup_tx, shared_thread, config))
            .map_err(|error| {
                EngineError::new(
                    "spool",
                    format!("impossible de demarrer le thread d'E/S: {error}"),
                )
            })?;
        match startup_rx.recv_timeout(Duration::from_secs(10)) {
            Ok(Ok(())) => Ok((Self { inner: shared }, thread)),
            Ok(Err(error)) => {
                let _ = thread.join();
                Err(EngineError::new("spool", error.to_string()))
            }
            Err(error) => {
                let _ = thread.join();
                Err(EngineError::new(
                    "spool",
                    format!("initialisation du spool non confirmee: {error}"),
                ))
            }
        }
    }

    fn send(&self, command: SpoolCommand) -> std::result::Result<(), SpoolError> {
        let guard = self
            .inner
            .tx
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.try_send(command).map_err(|error| match error {
            TrySendError::Full(_) => SpoolError::Busy,
            TrySendError::Disconnected(_) => SpoolError::Closed,
        })
    }

    /// Ajoute un ensemble d'evenements (tout ou rien, durable avant reponse).
    pub async fn append(
        &self,
        items: Vec<AppendItem>,
    ) -> std::result::Result<AppendReceipt, SpoolError> {
        if items.is_empty() {
            return Ok(AppendReceipt {
                events: 0,
                bytes: 0,
            });
        }
        let (reply, receiver) = oneshot::channel();
        self.send(SpoolCommand::Append { items, reply })?;
        receiver.await.map_err(|_| SpoolError::Closed)?
    }

    /// Recupere le prochain lot d'un flux non exclu.
    pub async fn next_batch(
        &self,
        exclude_streams: &[String],
        max_events: usize,
        max_bytes: usize,
    ) -> std::result::Result<Option<SpoolBatch>, SpoolError> {
        let (reply, receiver) = oneshot::channel();
        self.send(SpoolCommand::NextBatch {
            exclude_streams: exclude_streams.to_vec(),
            max_events,
            max_bytes,
            reply,
        })?;
        receiver.await.map_err(|_| SpoolError::Closed)?
    }

    /// Persiste durablement la position acquittee d'un flux.
    pub async fn ack(
        &self,
        stream_id: &str,
        through_seq: u64,
    ) -> std::result::Result<AckOutcome, SpoolError> {
        let (reply, receiver) = oneshot::channel();
        self.send(SpoolCommand::Ack {
            stream_id: stream_id.to_owned(),
            through_seq,
            reply,
        })?;
        receiver.await.map_err(|_| SpoolError::Closed)?
    }

    /// Instantane de l'etat du spool.
    pub async fn snapshot(&self) -> std::result::Result<SpoolSnapshot, SpoolError> {
        let (reply, receiver) = oneshot::channel();
        self.send(SpoolCommand::Snapshot { reply })?;
        receiver.await.map_err(|_| SpoolError::Closed)
    }

    /// Arrete proprement le thread d'E/S apres vidage de l'etat.
    pub async fn shutdown(&self) -> std::result::Result<(), SpoolError> {
        let (reply, receiver) = oneshot::channel();
        self.send(SpoolCommand::Shutdown { reply })?;
        receiver.await.map_err(|_| SpoolError::Closed)
    }

    /// Vrai si le leurre doit refuser toute nouvelle requete (503 + close).
    pub fn is_saturated(&self) -> bool {
        self.inner.saturated.load(Ordering::Acquire) || self.inner.io_error.load(Ordering::Acquire)
    }

    /// Signale un rejet fail-closed (compteur + etat, sans bloquer).
    pub fn record_reject(&self, reason: &'static str) {
        let _ = self.send(SpoolCommand::RecordReject { reason });
    }

    /// Ajoute un lot de connexions refusees par le quota par source au rapport
    /// d'etat. Rend `false` si la commande n'a pas pu etre deposee : l'appelant
    /// conserve alors son compte et le represente.
    pub fn record_refused_connections(&self, count: u64) -> bool {
        self.send(SpoolCommand::RecordRefusedConnections { count })
            .is_ok()
    }

    /// Signale une erreur fatale non journalisable (fail-closed sticky).
    pub fn record_fatal(&self, reason: &'static str) {
        let _ = self.send(SpoolCommand::RecordFatal { reason });
    }
}

fn spool_thread(
    rx: Receiver<SpoolCommand>,
    startup_tx: SyncSender<std::result::Result<(), SpoolError>>,
    shared: Arc<SpoolShared>,
    config: SpoolConfig,
) {
    let now = crate::clock::unix_millis_now();
    let mut state = match IoState::open(config, now) {
        Ok(state) => state,
        Err(error) => {
            let _ = startup_tx.send(Err(error));
            return;
        }
    };
    update_shared(&shared, &state);
    let _ = startup_tx.send(Ok(()));
    loop {
        match rx.recv_timeout(IO_TICK) {
            Ok(SpoolCommand::Append { items, reply }) => {
                let result = state.append(items, crate::clock::unix_millis_now());
                update_shared(&shared, &state);
                let _ = reply.send(result);
            }
            Ok(SpoolCommand::NextBatch {
                exclude_streams,
                max_events,
                max_bytes,
                reply,
            }) => {
                let result = state.next_batch(
                    &exclude_streams,
                    max_events,
                    max_bytes,
                    crate::clock::unix_millis_now(),
                );
                let _ = reply.send(result);
            }
            Ok(SpoolCommand::Ack {
                stream_id,
                through_seq,
                reply,
            }) => {
                let now = crate::clock::unix_millis_now();
                let result = state.ack(stream_id, through_seq, now);
                if state.dirty {
                    state.write_state(now, false);
                }
                update_shared(&shared, &state);
                let _ = reply.send(result);
            }
            Ok(SpoolCommand::RecordReject { reason }) => {
                state.record_reject(reason, crate::clock::unix_millis_now());
                update_shared(&shared, &state);
            }
            Ok(SpoolCommand::RecordFatal { reason }) => {
                state.record_fatal(reason, crate::clock::unix_millis_now());
                update_shared(&shared, &state);
            }
            Ok(SpoolCommand::RecordRefusedConnections { count }) => {
                state.record_refused_connections(count, crate::clock::unix_millis_now());
            }
            Ok(SpoolCommand::Snapshot { reply }) => {
                let snapshot = state.snapshot(crate::clock::unix_millis_now());
                let _ = reply.send(snapshot);
            }
            Ok(SpoolCommand::Shutdown { reply }) => {
                state.shutdown(crate::clock::unix_millis_now());
                update_shared(&shared, &state);
                let _ = reply.send(());
                return;
            }
            Err(RecvTimeoutError::Timeout) => {
                let now = crate::clock::unix_millis_now();
                let _ = state.compact(now);
                if state.dirty {
                    state.write_state(now, false);
                }
                update_shared(&shared, &state);
            }
            Err(RecvTimeoutError::Disconnected) => {
                state.shutdown(crate::clock::unix_millis_now());
                update_shared(&shared, &state);
                return;
            }
        }
    }
}

fn update_shared(shared: &SpoolShared, state: &IoState) {
    let (saturated, io_error) = state.saturation_flags();
    shared.saturated.store(saturated, Ordering::Release);
    shared.io_error.store(io_error, Ordering::Release);
}

struct IoState {
    journal_path: PathBuf,
    ack_path: PathBuf,
    state_path: PathBuf,
    journal: Option<File>,
    entries: Vec<JournalEntry>,
    acked_through: BTreeMap<String, u64>,
    stream_id: String,
    current_last_seq: u64,
    cap_normal_bytes: u64,
    cap_normal_events: u64,
    cap_reserve_bytes: u64,
    cap_reserve_events: u64,
    retention_ms: u64,
    normal_bytes: u64,
    normal_events: u64,
    terminal_bytes: u64,
    terminal_events: u64,
    unacked_bytes: u64,
    unacked_events: u64,
    accepted_events: u64,
    acked_events: u64,
    purged_events: u64,
    rejected_events: u64,
    terminal_rejected_events: u64,
    refused_connections: u64,
    ack_failures: u64,
    purge_failures: u64,
    capacity_saturated: bool,
    capacity_reason: Option<&'static str>,
    io_error: bool,
    fatal_error: bool,
    fatal_reason: Option<&'static str>,
    dirty: bool,
}

impl IoState {
    fn open(config: SpoolConfig, now: u64) -> std::result::Result<Self, SpoolError> {
        if config.stream_id.is_empty() {
            return Err(SpoolError::Invalid("stream_id vide".to_owned()));
        }
        fs::create_dir_all(&config.dir).map_err(|error| {
            SpoolError::Io(format!(
                "creation du repertoire {} impossible: {error}",
                config.dir.display()
            ))
        })?;
        let metadata = fs::metadata(&config.dir).map_err(|error| {
            SpoolError::Io(format!(
                "repertoire {} inaccessible: {error}",
                config.dir.display()
            ))
        })?;
        if !metadata.is_dir() {
            return Err(SpoolError::Invalid(format!(
                "{} n'est pas un repertoire",
                config.dir.display()
            )));
        }
        let journal_path = config.dir.join(JOURNAL_FILE);
        let ack_path = config.dir.join(ACK_FILE);
        let state_path = config.dir.join(STATE_FILE);
        recover_replaced(&journal_path)?;
        recover_replaced(&ack_path)?;
        recover_replaced(&state_path)?;
        let acked = load_ack_file(&ack_path)?;
        let entries = load_journal(&journal_path, &acked, now)?;
        let mut state = Self {
            journal_path,
            ack_path,
            state_path,
            journal: None,
            entries,
            acked_through: BTreeMap::new(),
            stream_id: config.stream_id,
            current_last_seq: 0,
            cap_normal_bytes: config.normal_bytes,
            cap_normal_events: config.normal_events,
            cap_reserve_bytes: config.reserve_bytes,
            cap_reserve_events: config.reserve_events,
            retention_ms: config.retention_ms,
            normal_bytes: 0,
            normal_events: 0,
            terminal_bytes: 0,
            terminal_events: 0,
            unacked_bytes: 0,
            unacked_events: 0,
            accepted_events: 0,
            acked_events: 0,
            purged_events: 0,
            rejected_events: 0,
            terminal_rejected_events: 0,
            refused_connections: 0,
            ack_failures: 0,
            purge_failures: 0,
            capacity_saturated: false,
            capacity_reason: None,
            io_error: false,
            fatal_error: false,
            fatal_reason: None,
            dirty: false,
        };
        state.apply_acked(acked, now)?;
        state.rebuild_counters();
        state.accepted_events = u64::try_from(state.entries.len()).unwrap_or(u64::MAX);
        state.current_last_seq = state
            .entries
            .iter()
            .filter(|entry| entry.stream_id == state.stream_id)
            .map(|entry| entry.sequence)
            .max()
            .unwrap_or(0);
        state.journal = Some(open_journal_append(&state.journal_path)?);
        state.write_state(now, true);
        state.dirty = false;
        Ok(state)
    }

    fn apply_acked(
        &mut self,
        positions: BTreeMap<String, u64>,
        now: u64,
    ) -> std::result::Result<(), SpoolError> {
        let mut acked: BTreeMap<String, u64> = BTreeMap::new();
        for (stream_id, through_seq) in positions {
            let max_seq = self
                .entries
                .iter()
                .filter(|entry| entry.stream_id == stream_id)
                .map(|entry| entry.sequence)
                .max();
            let Some(max_seq) = max_seq else {
                continue;
            };
            if through_seq > max_seq {
                return Err(SpoolError::Invalid(format!(
                    "ack.json: through_seq {through_seq} superieur a la sequence maximale {max_seq} du flux {stream_id}"
                )));
            }
            if through_seq == 0 {
                continue;
            }
            let mut newly = 0u64;
            for entry in &mut self.entries {
                if entry.stream_id == stream_id
                    && entry.sequence <= through_seq
                    && entry.acked_at_ms.is_none()
                {
                    entry.acked_at_ms = Some(now);
                    newly = newly.saturating_add(1);
                }
            }
            self.acked_events = self.acked_events.saturating_add(newly);
            acked.insert(stream_id, through_seq);
        }
        self.acked_through = acked;
        Ok(())
    }

    fn rebuild_counters(&mut self) {
        self.normal_bytes = 0;
        self.normal_events = 0;
        self.terminal_bytes = 0;
        self.terminal_events = 0;
        self.unacked_bytes = 0;
        self.unacked_events = 0;
        for entry in &self.entries {
            let bytes = u64::try_from(entry.bytes).unwrap_or(u64::MAX);
            if entry.terminal {
                self.terminal_bytes = self.terminal_bytes.saturating_add(bytes);
                self.terminal_events = self.terminal_events.saturating_add(1);
            } else {
                self.normal_bytes = self.normal_bytes.saturating_add(bytes);
                self.normal_events = self.normal_events.saturating_add(1);
            }
            if entry.acked_at_ms.is_none() {
                self.unacked_bytes = self.unacked_bytes.saturating_add(bytes);
                self.unacked_events = self.unacked_events.saturating_add(1);
            }
        }
    }

    fn normal_full(&self) -> bool {
        self.normal_bytes >= self.cap_normal_bytes || self.normal_events >= self.cap_normal_events
    }

    fn reserve_full(&self) -> bool {
        self.terminal_bytes >= self.cap_reserve_bytes
            || self.terminal_events >= self.cap_reserve_events
    }

    fn saturation_flags(&self) -> (bool, bool) {
        let saturated = self.io_error
            || self.fatal_error
            || self.capacity_saturated
            || self.normal_full()
            || self.reserve_full();
        (saturated, self.io_error)
    }

    fn saturated_reason(&self) -> Option<&'static str> {
        if self.io_error {
            Some("io_error")
        } else if self.fatal_error {
            Some(self.fatal_reason.unwrap_or("fatal_error"))
        } else if self.capacity_saturated {
            Some(self.capacity_reason.unwrap_or("capacity"))
        } else if self.normal_full() {
            Some("normal_capacity")
        } else if self.reserve_full() {
            Some("reserve_capacity")
        } else {
            None
        }
    }

    fn snapshot(&self, now: u64) -> SpoolSnapshot {
        let (saturated, io_error) = self.saturation_flags();
        let stored_events = self.normal_events.saturating_add(self.terminal_events);
        let stored_bytes = self.normal_bytes.saturating_add(self.terminal_bytes);
        let mut streams: Vec<&str> = Vec::new();
        for entry in &self.entries {
            if !streams.contains(&entry.stream_id.as_str()) {
                streams.push(entry.stream_id.as_str());
            }
        }
        SpoolSnapshot {
            schema: STATE_SCHEMA.to_owned(),
            stream_id: self.stream_id.clone(),
            saturated,
            saturated_reason: self.saturated_reason().map(str::to_owned),
            io_error,
            fatal_error: self.fatal_error,
            stored_events,
            stored_bytes,
            unacked_events: self.unacked_events,
            unacked_bytes: self.unacked_bytes,
            normal_events: self.normal_events,
            normal_bytes: self.normal_bytes,
            normal_capacity_events: self.cap_normal_events,
            normal_capacity_bytes: self.cap_normal_bytes,
            terminal_events: self.terminal_events,
            terminal_bytes: self.terminal_bytes,
            reserve_capacity_events: self.cap_reserve_events,
            reserve_capacity_bytes: self.cap_reserve_bytes,
            accepted_events: self.accepted_events,
            acked_events: self.acked_events,
            purged_events: self.purged_events,
            rejected_events: self.rejected_events,
            terminal_rejected_events: self.terminal_rejected_events,
            refused_connections: self.refused_connections,
            ack_failures: self.ack_failures,
            purge_failures: self.purge_failures,
            replay_retention_ms: self.retention_ms,
            active_streams: u64::try_from(streams.len()).unwrap_or(u64::MAX),
            updated_unix_ms: now,
        }
    }

    fn write_state(&mut self, now: u64, sync: bool) {
        self.write_state_with(now, sync, &mut |path, bytes, sync| {
            write_atomic(path, bytes, sync)
        });
    }

    fn write_state_with<F>(&mut self, now: u64, sync: bool, write: &mut F)
    where
        F: FnMut(&Path, &[u8], bool) -> std::result::Result<(), SpoolError>,
    {
        let report = self.snapshot(now);
        if let Ok(bytes) = serde_json::to_vec(&report)
            && write(&self.state_path, &bytes, sync).is_err()
            && !sync
        {
            let _ = write(&self.state_path, &bytes, true);
        }
        self.dirty = false;
    }

    fn mark_dirty(&mut self) {
        self.dirty = true;
    }

    fn append(
        &mut self,
        items: Vec<AppendItem>,
        now: u64,
    ) -> std::result::Result<AppendReceipt, SpoolError> {
        if items.is_empty() {
            return Ok(AppendReceipt {
                events: 0,
                bytes: 0,
            });
        }
        // Apres un echec d'ecriture, la fin du journal est inconnue : un nouvel
        // ajout pourrait se coller a une ligne tronquee et corrompre le milieu.
        if self.io_error {
            return Err(SpoolError::Io("journal en erreur, ajout refuse".to_owned()));
        }
        let was_saturated = self.saturation_flags().0;
        let mut expected_seq = self.current_last_seq.saturating_add(1);
        let mut normal_add_events = 0u64;
        let mut normal_add_bytes = 0u64;
        let mut terminal_add_events = 0u64;
        let mut terminal_add_bytes = 0u64;
        let mut checked: Vec<(String, LineInfo, usize)> = Vec::with_capacity(items.len());
        let item_count = u64::try_from(items.len()).unwrap_or(u64::MAX);
        for item in items {
            let info = inspect_line(&item.line).map_err(SpoolError::Invalid)?;
            if info.stream_id != self.stream_id {
                return Err(SpoolError::Invalid(
                    "stream_id de la ligne different du flux courant".to_owned(),
                ));
            }
            if info.sequence != expected_seq {
                return Err(SpoolError::Invalid(format!(
                    "sequence {} inattendue (attendu {expected_seq})",
                    info.sequence
                )));
            }
            if info.terminal != item.terminal {
                return Err(SpoolError::Invalid(
                    "classification terminale incoherente avec event_kind".to_owned(),
                ));
            }
            expected_seq = expected_seq.saturating_add(1);
            let bytes = u64::try_from(item.line.len().saturating_add(1)).unwrap_or(u64::MAX);
            if item.terminal {
                terminal_add_events = terminal_add_events.saturating_add(1);
                terminal_add_bytes = terminal_add_bytes.saturating_add(bytes);
            } else {
                normal_add_events = normal_add_events.saturating_add(1);
                normal_add_bytes = normal_add_bytes.saturating_add(bytes);
            }
            let line_bytes = bytes_usize(&item.line);
            checked.push((item.line, info, line_bytes));
        }
        let _ = item_count;
        let has_normal = normal_add_events > 0;
        let has_terminal = terminal_add_events > 0;
        let normal_ok = !has_normal
            || (self.normal_bytes.saturating_add(normal_add_bytes) <= self.cap_normal_bytes
                && self.normal_events.saturating_add(normal_add_events) <= self.cap_normal_events);
        let terminal_ok = !has_terminal
            || (self.terminal_bytes.saturating_add(terminal_add_bytes) <= self.cap_reserve_bytes
                && self.terminal_events.saturating_add(terminal_add_events)
                    <= self.cap_reserve_events);
        if !normal_ok || !terminal_ok {
            if !normal_ok {
                self.rejected_events = self.rejected_events.saturating_add(1);
                self.capacity_reason = Some("normal_capacity");
            } else {
                self.rejected_events = self.rejected_events.saturating_add(1);
                self.terminal_rejected_events = self.terminal_rejected_events.saturating_add(1);
                self.capacity_reason = Some("reserve_capacity");
            }
            self.capacity_saturated = true;
            self.write_state(now, true);
            return Err(SpoolError::Saturated);
        }
        let mut buffer: Vec<u8> = Vec::with_capacity(
            usize::try_from(normal_add_bytes.saturating_add(terminal_add_bytes)).unwrap_or(0),
        );
        for (line, _, _) in &checked {
            buffer.extend_from_slice(line.as_bytes());
            buffer.push(b'\n');
        }
        let Some(file) = self.journal.as_mut() else {
            self.io_error = true;
            self.capacity_reason = Some("io_error");
            self.write_state(now, true);
            return Err(SpoolError::Io("journal ferme".to_owned()));
        };
        let write_result = file.write_all(&buffer).and_then(|()| file.sync_data());
        if let Err(error) = write_result {
            self.io_error = true;
            self.capacity_reason = Some("io_error");
            self.write_state(now, true);
            return Err(SpoolError::Io(format!("ecriture du journal: {error}")));
        }
        let mut added_bytes = 0u64;
        for (line, info, bytes) in checked {
            let bytes_u64 = u64::try_from(bytes).unwrap_or(u64::MAX);
            self.entries.push(JournalEntry {
                stream_id: info.stream_id,
                sequence: info.sequence,
                line,
                bytes,
                terminal: info.terminal,
                appended_at_ms: now,
                acked_at_ms: None,
            });
            self.current_last_seq = info.sequence;
            added_bytes = added_bytes.saturating_add(bytes_u64);
            if info.terminal {
                self.terminal_bytes = self.terminal_bytes.saturating_add(bytes_u64);
                self.terminal_events = self.terminal_events.saturating_add(1);
            } else {
                self.normal_bytes = self.normal_bytes.saturating_add(bytes_u64);
                self.normal_events = self.normal_events.saturating_add(1);
            }
            self.unacked_bytes = self.unacked_bytes.saturating_add(bytes_u64);
            self.unacked_events = self.unacked_events.saturating_add(1);
            self.accepted_events = self.accepted_events.saturating_add(1);
        }
        let now_saturated = self.saturation_flags().0;
        if now_saturated && !was_saturated {
            self.write_state(now, true);
        } else {
            self.mark_dirty();
        }
        Ok(AppendReceipt {
            events: item_count,
            bytes: added_bytes,
        })
    }

    fn next_batch(
        &self,
        exclude_streams: &[String],
        max_events: usize,
        max_bytes: usize,
        now: u64,
    ) -> std::result::Result<Option<SpoolBatch>, SpoolError> {
        let max_events = max_events.max(1);
        let max_bytes = max_bytes.max(1);
        let Some(start_index) = self.entries.iter().position(|entry| {
            entry.acked_at_ms.is_none() && !exclude_streams.contains(&entry.stream_id)
        }) else {
            return Ok(None);
        };
        let Some(first) = self.entries.get(start_index) else {
            return Ok(None);
        };
        let stream_id = first.stream_id.clone();
        let first_sequence = first.sequence;
        let mut expected_sequence = first_sequence;
        let mut selected: Vec<SpoolEntry> = Vec::new();
        let mut body_bytes = 0usize;
        for entry in self.entries.iter().skip(start_index) {
            if entry.stream_id != stream_id {
                continue;
            }
            if entry.acked_at_ms.is_some() {
                continue;
            }
            if entry.sequence != expected_sequence {
                break;
            }
            if selected.len() >= max_events {
                break;
            }
            if !selected.is_empty() && body_bytes.saturating_add(entry.bytes) > max_bytes {
                break;
            }
            selected.push(SpoolEntry {
                sequence: entry.sequence,
                line: entry.line.clone(),
                bytes: entry.bytes,
            });
            body_bytes = body_bytes.saturating_add(entry.bytes);
            expected_sequence = expected_sequence.saturating_add(1);
        }
        let Some(last) = selected.last() else {
            return Ok(None);
        };
        let last_sequence = last.sequence;
        Ok(Some(SpoolBatch {
            stream_id,
            entries: selected,
            body_bytes,
            oldest_age_ms: now.saturating_sub(first.appended_at_ms),
            last_sequence,
        }))
    }

    fn ack(
        &mut self,
        stream_id: String,
        through_seq: u64,
        now: u64,
    ) -> std::result::Result<AckOutcome, SpoolError> {
        let max_seq = self
            .entries
            .iter()
            .filter(|entry| entry.stream_id == stream_id)
            .map(|entry| entry.sequence)
            .max();
        let Some(max_seq) = max_seq else {
            return Err(SpoolError::Invalid(format!(
                "acquittement d'un flux inconnu: {stream_id}"
            )));
        };
        if through_seq > max_seq {
            return Err(SpoolError::Invalid(format!(
                "through_seq {through_seq} superieur a la sequence maximale {max_seq}"
            )));
        }
        let existing = self.acked_through.get(&stream_id).copied().unwrap_or(0);
        let effective = existing.max(through_seq);
        let mut newly = 0u64;
        if effective > existing {
            self.acked_through.insert(stream_id.clone(), effective);
            if let Err(error) = self.persist_ack_file() {
                self.ack_failures = self.ack_failures.saturating_add(1);
                self.acked_through.insert(stream_id.clone(), existing);
                if existing == 0 {
                    self.acked_through.remove(&stream_id);
                }
                self.write_state(now, false);
                return Err(error);
            }
            for entry in &mut self.entries {
                if entry.stream_id == stream_id
                    && entry.sequence <= effective
                    && entry.acked_at_ms.is_none()
                {
                    entry.acked_at_ms = Some(now);
                    let bytes = u64::try_from(entry.bytes).unwrap_or(u64::MAX);
                    self.unacked_bytes = self.unacked_bytes.saturating_sub(bytes);
                    self.unacked_events = self.unacked_events.saturating_sub(1);
                    self.acked_events = self.acked_events.saturating_add(1);
                    newly = newly.saturating_add(1);
                }
            }
            self.mark_dirty();
        }
        if let Err(error) = self.compact(now) {
            self.purge_failures = self.purge_failures.saturating_add(1);
            let _ = error;
            self.mark_dirty();
        }
        Ok(AckOutcome {
            newly_acked: newly,
            through_seq: effective,
        })
    }

    fn persist_ack_file(&self) -> std::result::Result<(), SpoolError> {
        let mut streams = BTreeMap::new();
        for (stream_id, through_seq) in &self.acked_through {
            if *through_seq > 0 {
                streams.insert(
                    stream_id.clone(),
                    AckStream {
                        through_seq: *through_seq,
                    },
                );
            }
        }
        let file = AckFile {
            schema: ACK_SCHEMA.to_owned(),
            streams,
        };
        let bytes = serde_json::to_vec(&file)
            .map_err(|error| SpoolError::Invalid(format!("serialisation ack: {error}")))?;
        write_atomic(&self.ack_path, &bytes, true)
    }

    fn compact(&mut self, now: u64) -> std::result::Result<usize, SpoolError> {
        // Seul le debut contigu de chaque flux est purge : si l'horloge recule,
        // un acquittement recent peut expirer avant un plus ancien, et le purger
        // laisserait un trou dans le journal.
        let mut kept_streams: BTreeSet<&str> = BTreeSet::new();
        let mut removable: Vec<usize> = Vec::new();
        for (index, entry) in self.entries.iter().enumerate() {
            let expired = entry
                .acked_at_ms
                .is_some_and(|acked_at| now.saturating_sub(acked_at) >= self.retention_ms);
            if expired && !kept_streams.contains(entry.stream_id.as_str()) {
                removable.push(index);
            } else {
                kept_streams.insert(entry.stream_id.as_str());
            }
        }
        if removable.is_empty() {
            return Ok(0);
        }
        let mut buffer: Vec<u8> = Vec::new();
        for (index, entry) in self.entries.iter().enumerate() {
            if removable.contains(&index) {
                continue;
            }
            buffer.extend_from_slice(entry.line.as_bytes());
            buffer.push(b'\n');
        }
        let tmp = with_suffix(&self.journal_path, ".tmp");
        let write_tmp = (|| -> io::Result<()> {
            let mut file = File::create(&tmp)?;
            file.write_all(&buffer)?;
            file.sync_all()
        })();
        if let Err(error) = write_tmp {
            let _ = fs::remove_file(&tmp);
            return Err(SpoolError::Io(format!("compaction: ecriture tmp: {error}")));
        }
        self.journal = None;
        if let Err(error) = replace_path(&tmp, &self.journal_path) {
            let _ = fs::remove_file(&tmp);
            return Err(SpoolError::Io(format!("compaction: remplacement: {error}")));
        }
        match open_journal_append(&self.journal_path) {
            Ok(file) => self.journal = Some(file),
            Err(error) => {
                self.io_error = true;
                self.capacity_reason = Some("io_error");
                self.write_state(now, true);
                return Err(error);
            }
        }
        let removed = removable.len();
        let mut remaining = Vec::with_capacity(self.entries.len().saturating_sub(removed));
        for (index, entry) in self.entries.drain(..).enumerate() {
            if !removable.contains(&index) {
                remaining.push(entry);
            }
        }
        self.entries = remaining;
        self.purged_events = self
            .purged_events
            .saturating_add(u64::try_from(removed).unwrap_or(u64::MAX));
        self.rebuild_counters();
        // Le journal purge doit etre durable avant qu'une position quitte
        // `ack.json`. Le flux courant garde la sienne : il peut encore croitre.
        if sync_parent(&self.journal_path).is_ok() {
            let mut active: BTreeSet<&str> = self
                .entries
                .iter()
                .map(|entry| entry.stream_id.as_str())
                .collect();
            active.insert(self.stream_id.as_str());
            let before_keys = self.acked_through.len();
            self.acked_through
                .retain(|stream_id, _| active.contains(stream_id.as_str()));
            if self.acked_through.len() != before_keys {
                let _ = self.persist_ack_file();
            }
        }
        self.capacity_saturated = false;
        self.capacity_reason = None;
        self.mark_dirty();
        Ok(removed)
    }

    fn record_reject(&mut self, _reason: &'static str, now: u64) {
        self.rejected_events = self.rejected_events.saturating_add(1);
        self.write_state(now, true);
    }

    fn record_refused_connections(&mut self, count: u64, now: u64) {
        self.refused_connections = self.refused_connections.saturating_add(count);
        self.write_state(now, false);
    }

    fn record_fatal(&mut self, reason: &'static str, now: u64) {
        self.fatal_error = true;
        self.fatal_reason = Some(reason);
        self.rejected_events = self.rejected_events.saturating_add(1);
        self.write_state(now, true);
    }

    fn shutdown(&mut self, now: u64) {
        let _ = self.compact(now);
        self.write_state(now, true);
        self.journal = None;
    }
}

fn bytes_usize(line: &str) -> usize {
    line.len().saturating_add(1)
}

fn inspect_line(line: &str) -> std::result::Result<LineInfo, String> {
    if line.is_empty() {
        return Err("ligne vide".to_owned());
    }
    if line.contains('\n') || line.contains('\r') {
        return Err("retour ligne interdit dans une ligne".to_owned());
    }
    let length = u64::try_from(line.len()).unwrap_or(u64::MAX);
    if length > MAX_EVENT_BYTES_CAP {
        return Err(format!(
            "ligne trop longue ({length} octets > {MAX_EVENT_BYTES_CAP})"
        ));
    }
    if !line.starts_with('{') || !line.ends_with('}') {
        return Err("ligne JSON objet attendue".to_owned());
    }
    let value: Value =
        serde_json::from_str(line).map_err(|error| format!("ligne JSON invalide: {error}"))?;
    let Some(object) = value.as_object() else {
        return Err("objet JSON attendu".to_owned());
    };
    let known = [
        wt_core::EVENT_SCHEMA_VERSION,
        wt_core::EVENT_SCHEMA_VERSION_V2,
    ];
    let version = object.get("schema_version").and_then(Value::as_str);
    if !version.is_some_and(|version| known.contains(&version)) {
        return Err("schema_version d'evenement inattendu".to_owned());
    }
    let event_kind = object
        .get("event_kind")
        .and_then(Value::as_str)
        .ok_or_else(|| "event_kind absent".to_owned())?;
    let terminal = match event_kind {
        "rule_event" | "input_error" => false,
        "engine_error" => true,
        _ => return Err(format!("event_kind inconnu: {event_kind}")),
    };
    let integrity = object
        .get("integrity")
        .and_then(Value::as_object)
        .ok_or_else(|| "integrity absente".to_owned())?;
    let stream_id = integrity
        .get("stream_id")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "integrity.stream_id absent".to_owned())?;
    let sequence = integrity
        .get("sequence")
        .and_then(Value::as_u64)
        .filter(|sequence| *sequence >= 1)
        .ok_or_else(|| "integrity.sequence absente ou nulle".to_owned())?;
    Ok(LineInfo {
        stream_id: stream_id.to_owned(),
        sequence,
        terminal,
    })
}

/// Lit les positions acquittees durables par flux (vide si le fichier manque).
fn load_ack_file(path: &Path) -> std::result::Result<BTreeMap<String, u64>, SpoolError> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => {
            return Err(SpoolError::Io(format!(
                "lecture de {} impossible: {error}",
                path.display()
            )));
        }
    };
    if bytes.len() > 1_048_576 {
        return Err(SpoolError::Invalid("ack.json trop volumineux".to_owned()));
    }
    let file: AckFile = serde_json::from_slice(&bytes)
        .map_err(|error| SpoolError::Invalid(format!("ack.json invalide: {error}")))?;
    if file.schema != ACK_SCHEMA {
        return Err(SpoolError::Invalid(format!(
            "ack.json: schema attendu {ACK_SCHEMA}, recu {}",
            file.schema
        )));
    }
    Ok(file
        .streams
        .into_iter()
        .map(|(stream_id, ack)| (stream_id, ack.through_seq))
        .collect())
}

fn load_journal(
    path: &Path,
    acked: &BTreeMap<String, u64>,
    now: u64,
) -> std::result::Result<Vec<JournalEntry>, SpoolError> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(SpoolError::Io(format!(
                "lecture du journal {} impossible: {error}",
                path.display()
            )));
        }
    };
    let last_newline = bytes.iter().rposition(|&byte| byte == b'\n');
    let complete_len = match last_newline {
        Some(position) => position.saturating_add(1),
        None => 0,
    };
    if complete_len < bytes.len() {
        let file = OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|error| SpoolError::Io(format!("ouverture du journal: {error}")))?;
        file.set_len(u64::try_from(complete_len).unwrap_or(u64::MAX))
            .map_err(|error| SpoolError::Io(format!("troncature queue: {error}")))?;
        file.sync_all()
            .map_err(|error| SpoolError::Io(format!("sync troncature: {error}")))?;
    }
    let Some(complete) = bytes.get(..complete_len) else {
        return Ok(Vec::new());
    };
    if complete.is_empty() {
        return Ok(Vec::new());
    }
    let Some(body) = complete.get(..complete.len().saturating_sub(1)) else {
        return Ok(Vec::new());
    };
    let mut entries: Vec<JournalEntry> = Vec::new();
    let mut last_sequences: BTreeMap<String, u64> = BTreeMap::new();
    if !body.is_empty() {
        for line_bytes in body.split(|&byte| byte == b'\n') {
            if line_bytes.is_empty() {
                return Err(SpoolError::Invalid(
                    "journal corrompu: ligne vide en milieu de fichier".to_owned(),
                ));
            }
            let line = std::str::from_utf8(line_bytes)
                .map_err(|_| SpoolError::Invalid("journal corrompu: UTF-8 invalide".to_owned()))?;
            let info = inspect_line(line)
                .map_err(|message| SpoolError::Invalid(format!("journal corrompu: {message}")))?;
            let (expected, contiguous) = match last_sequences.get(&info.stream_id) {
                Some(last) => {
                    let expected = last.saturating_add(1);
                    (expected, info.sequence == expected)
                }
                None => {
                    // Debut de flux : les sequences absentes doivent avoir ete
                    // acquittees, donc purgees, et non perdues.
                    let expected = acked
                        .get(&info.stream_id)
                        .map_or(1, |through_seq| through_seq.saturating_add(1));
                    (expected, info.sequence <= expected)
                }
            };
            if !contiguous {
                return Err(SpoolError::Invalid(format!(
                    "journal corrompu: sequence {} inattendue (attendu {expected}) pour {}",
                    info.sequence, info.stream_id
                )));
            }
            last_sequences.insert(info.stream_id.clone(), info.sequence);
            entries.push(JournalEntry {
                stream_id: info.stream_id,
                sequence: info.sequence,
                line: line.to_owned(),
                bytes: bytes_usize(line),
                terminal: info.terminal,
                appended_at_ms: now,
                acked_at_ms: None,
            });
        }
    }
    Ok(entries)
}

fn open_journal_append(path: &Path) -> std::result::Result<File, SpoolError> {
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|error| SpoolError::Io(format!("ouverture du journal en ajout: {error}")))
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut value = path.as_os_str().to_owned();
    value.push(suffix);
    PathBuf::from(value)
}

fn recover_replaced(dest: &Path) -> std::result::Result<(), SpoolError> {
    let tmp = with_suffix(dest, ".tmp");
    match fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(SpoolError::Io(format!(
                "nettoyage de {} impossible: {error}",
                tmp.display()
            )));
        }
    }
    let backup = with_suffix(dest, ".bak");
    let dest_exists = dest.exists();
    let backup_exists = backup.exists();
    if !dest_exists && backup_exists {
        fs::rename(&backup, dest).map_err(|error| {
            SpoolError::Io(format!(
                "recuperation de {} depuis {} impossible: {error}",
                dest.display(),
                backup.display()
            ))
        })?;
    } else if dest_exists {
        let _ = fs::remove_file(&backup);
    }
    Ok(())
}

fn write_atomic(dest: &Path, bytes: &[u8], sync: bool) -> std::result::Result<(), SpoolError> {
    let tmp = with_suffix(dest, ".tmp");
    let result = (|| -> io::Result<()> {
        let mut file = File::create(&tmp)?;
        file.write_all(bytes)?;
        if sync {
            file.sync_all()?;
        } else {
            file.flush()?;
        }
        Ok(())
    })();
    if let Err(error) = result {
        let _ = fs::remove_file(&tmp);
        return Err(SpoolError::Io(format!(
            "ecriture de {} impossible: {error}",
            dest.display()
        )));
    }
    if let Err(error) = replace_path(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(SpoolError::Io(format!(
            "remplacement de {} impossible: {error}",
            dest.display()
        )));
    }
    if sync {
        sync_parent(dest)?;
    }
    Ok(())
}

/// Rend durable le renommage d'un fichier en synchronisant son repertoire.
/// Windows n'offre pas d'equivalent par `File` : le renommage y est journalise
/// par NTFS.
fn sync_parent(path: &Path) -> std::result::Result<(), SpoolError> {
    if cfg!(unix)
        && let Some(parent) = path.parent()
    {
        File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|error| {
                SpoolError::Io(format!(
                    "synchronisation de {} impossible: {error}",
                    parent.display()
                ))
            })?;
    }
    Ok(())
}

#[cfg(windows)]
fn replace_path(tmp: &Path, dest: &Path) -> io::Result<()> {
    let backup = with_suffix(dest, ".bak");
    match fs::remove_file(&backup) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let had_dest = match fs::rename(dest, &backup) {
        Ok(()) => true,
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => return Err(error),
    };
    match fs::rename(tmp, dest) {
        Ok(()) => {
            if had_dest {
                let _ = fs::remove_file(&backup);
            }
            Ok(())
        }
        Err(error) => {
            if had_dest {
                let _ = fs::rename(&backup, dest);
            }
            Err(error)
        }
    }
}

#[cfg(not(windows))]
fn replace_path(tmp: &Path, dest: &Path) -> io::Result<()> {
    fs::rename(tmp, dest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(name: &str) -> PathBuf {
        let unique = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "wt-engine-spool-{}-{}-{}",
            std::process::id(),
            unique,
            name
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn config(dir: &Path, stream: &str) -> SpoolConfig {
        SpoolConfig {
            dir: dir.to_path_buf(),
            stream_id: stream.to_owned(),
            normal_bytes: 1_000_000,
            normal_events: 1_000,
            reserve_bytes: 100_000,
            reserve_events: 10,
            retention_ms: 0,
        }
    }

    fn line(stream: &str, seq: u64, kind: &str) -> String {
        format!(
            "{{\"schema_version\":\"wt.event/0.1\",\"event_kind\":\"{kind}\",\"integrity\":{{\"stream_id\":\"{stream}\",\"sequence\":{seq},\"prev_hash\":\"0\",\"hash\":\"h{seq}\"}}}}"
        )
    }

    fn item(stream: &str, seq: u64, kind: &str) -> AppendItem {
        AppendItem {
            line: line(stream, seq, kind),
            terminal: kind == "engine_error",
        }
    }

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(future)
    }

    #[test]
    fn append_batch_ack_and_purge_zero_retention() {
        let dir = temp_dir("basic");
        let stream = "01900000-0000-7000-8000-000000000001";
        let (spool, handle) = Spool::open(config(&dir, stream)).unwrap();
        block_on(async {
            let receipt = spool
                .append(vec![
                    item(stream, 1, "rule_event"),
                    item(stream, 2, "rule_event"),
                ])
                .await
                .unwrap();
            assert_eq!(receipt.events, 2);
            assert!(receipt.bytes > 0);
            let snap = spool.snapshot().await.unwrap();
            assert_eq!(snap.unacked_events, 2);
            assert_eq!(snap.normal_events, 2);
            assert_eq!(snap.accepted_events, 2);
            let batch = spool
                .next_batch(&[], 100, 1_048_576)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(batch.stream_id, stream);
            assert_eq!(batch.entries.len(), 2);
            assert_eq!(batch.entries[0].sequence, 1);
            assert_eq!(batch.entries[1].sequence, 2);
            assert_eq!(batch.last_sequence, 2);
            assert_eq!(
                batch.body_bytes,
                batch.entries.iter().map(|e| e.bytes).sum::<usize>()
            );
            let ack = spool.ack(stream, 2).await.unwrap();
            assert_eq!(ack.newly_acked, 2);
            assert_eq!(ack.through_seq, 2);
            let snap = spool.snapshot().await.unwrap();
            assert_eq!(snap.unacked_events, 0);
            assert_eq!(snap.stored_events, 0, "purge immediate avec retention 0");
            assert_eq!(snap.purged_events, 2);
            assert!(
                spool
                    .next_batch(&[], 100, 1_048_576)
                    .await
                    .unwrap()
                    .is_none()
            );
            let ack_file = fs::read_to_string(dir.join(ACK_FILE)).unwrap();
            assert!(ack_file.contains("wt.spool.ack/0.1"));
            let snapshot_json: Value =
                serde_json::from_str(&fs::read_to_string(dir.join(STATE_FILE)).unwrap()).unwrap();
            assert_eq!(snapshot_json["schema"], STATE_SCHEMA);
            assert_eq!(snapshot_json["purged_events"], 2);
            spool.shutdown().await.unwrap();
        });
        handle.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recovery_keeps_unacked_and_uses_new_stream() {
        let dir = temp_dir("recovery");
        let stream_a = "01900000-0000-7000-8000-00000000000a";
        let stream_b = "01900000-0000-7000-8000-00000000000b";
        let (spool, handle) = Spool::open(config(&dir, stream_a)).unwrap();
        block_on(async {
            spool
                .append(vec![
                    item(stream_a, 1, "rule_event"),
                    item(stream_a, 2, "input_error"),
                ])
                .await
                .unwrap();
            spool.shutdown().await.unwrap();
        });
        handle.join().unwrap();

        let mut cfg_b = config(&dir, stream_b);
        cfg_b.retention_ms = 60_000;
        let (spool_b, handle_b) = Spool::open(cfg_b).unwrap();
        block_on(async {
            let snap = spool_b.snapshot().await.unwrap();
            assert_eq!(snap.unacked_events, 2);
            assert_eq!(snap.active_streams, 1);
            spool_b
                .append(vec![item(stream_b, 1, "rule_event")])
                .await
                .unwrap();
            let batch_a = spool_b
                .next_batch(&[], 100, 1_048_576)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(batch_a.stream_id, stream_a);
            assert_eq!(batch_a.entries.len(), 2);
            let batch_b = spool_b
                .next_batch(&[stream_a.to_owned()], 100, 1_048_576)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(batch_b.stream_id, stream_b);
            assert_eq!(batch_b.entries[0].sequence, 1);
            spool_b.ack(stream_a, 1).await.unwrap();
            spool_b.ack(stream_a, 2).await.unwrap();
            spool_b.ack(stream_b, 1).await.unwrap();
            let snap = spool_b.snapshot().await.unwrap();
            assert_eq!(snap.unacked_events, 0);
            // retention 60 s : les acquittes restent stockes
            assert_eq!(snap.stored_events, 3);
            spool_b.shutdown().await.unwrap();
        });
        handle_b.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recovery_applies_ack_file_and_purges_after_tick() {
        let dir = temp_dir("ackrecover");
        let stream_a = "01900000-0000-7000-8000-00000000001a";
        let mut cfg = config(&dir, stream_a);
        cfg.retention_ms = 3_600_000;
        let (spool, handle) = Spool::open(cfg).unwrap();
        block_on(async {
            spool
                .append(vec![item(stream_a, 1, "rule_event")])
                .await
                .unwrap();
            spool.ack(stream_a, 1).await.unwrap();
            spool.shutdown().await.unwrap();
        });
        handle.join().unwrap();
        // Reouverture avec un autre flux et une retention nulle : l'ack est
        // relu, l'evenement n'est plus servi, puis purge au tick.
        let stream_b = "01900000-0000-7000-8000-00000000001b";
        let (spool_b, handle_b) = Spool::open(config(&dir, stream_b)).unwrap();
        block_on(async {
            let snap = spool_b.snapshot().await.unwrap();
            assert_eq!(snap.unacked_events, 0);
            assert_eq!(snap.stored_events, 1);
            assert!(
                spool_b
                    .next_batch(&[], 100, 1_048_576)
                    .await
                    .unwrap()
                    .is_none()
            );
            spool_b.shutdown().await.unwrap();
        });
        handle_b.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn torn_tail_is_truncated_and_middle_corruption_fails() {
        let dir = temp_dir("torn");
        fs::create_dir_all(&dir).unwrap();
        let stream = "01900000-0000-7000-8000-00000000002a";
        let good = line(stream, 1, "rule_event");
        let content = format!("{good}\n{{\"schema_version\":\"wt.event/0.1\",");
        fs::write(dir.join(JOURNAL_FILE), content.as_bytes()).unwrap();
        let (spool, handle) = Spool::open(config(&dir, stream)).unwrap();
        block_on(async {
            let snap = spool.snapshot().await.unwrap();
            assert_eq!(snap.stored_events, 1);
            assert_eq!(snap.unacked_events, 1);
            spool.shutdown().await.unwrap();
        });
        handle.join().unwrap();
        let recovered = fs::read_to_string(dir.join(JOURNAL_FILE)).unwrap();
        assert_eq!(recovered, format!("{good}\n"));
        let _ = fs::remove_dir_all(&dir);

        let dir_bad = temp_dir("corrupt");
        fs::create_dir_all(&dir_bad).unwrap();
        let bad = format!("not-json\n{good}\n");
        fs::write(dir_bad.join(JOURNAL_FILE), bad.as_bytes()).unwrap();
        assert!(Spool::open(config(&dir_bad, stream)).is_err());
        let _ = fs::remove_dir_all(&dir_bad);

        let dir_gap = temp_dir("gap");
        fs::create_dir_all(&dir_gap).unwrap();
        let gap = format!(
            "{}\n{}\n",
            line(stream, 1, "rule_event"),
            line(stream, 3, "rule_event")
        );
        fs::write(dir_gap.join(JOURNAL_FILE), gap.as_bytes()).unwrap();
        assert!(Spool::open(config(&dir_gap, stream)).is_err());
        let _ = fs::remove_dir_all(&dir_gap);
    }

    #[test]
    fn partially_purged_journal_reopens_and_delivers_remaining_event() {
        let old = "01900000-0000-7000-8000-0000000000b1";
        let new = "01900000-0000-7000-8000-0000000000b2";
        // Purge complete puis nouvel evenement (sink arrete), et purge partielle.
        for first_batch in [1u64, 2] {
            let dir = temp_dir("partialpurge");
            let mut state = IoState::open(config(&dir, old), 0).unwrap();
            for seq in 1..=first_batch {
                state.append(vec![item(old, seq, "rule_event")], 0).unwrap();
            }
            state.ack(old.to_owned(), 1, 0).unwrap();
            if first_batch == 1 {
                assert!(state.entries.is_empty());
                state.append(vec![item(old, 2, "rule_event")], 0).unwrap();
            }
            state.shutdown(0);
            drop(state);

            let mut state = IoState::open(config(&dir, new), 0).unwrap();
            assert_eq!(state.unacked_events, 1);
            let batch = state.next_batch(&[], 100, 1_048_576, 0).unwrap().unwrap();
            assert_eq!(batch.stream_id, old);
            assert_eq!(batch.entries.len(), 1);
            assert_eq!(batch.entries[0].sequence, 2);
            state.ack(old.to_owned(), 2, 0).unwrap();
            assert!(state.entries.is_empty());
            drop(state);
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn journal_start_must_be_covered_by_ack_file() {
        let stream = "01900000-0000-7000-8000-0000000000b3";
        let other = "01900000-0000-7000-8000-0000000000b4";
        let open = |first: u64, acks: &[(&str, u64)]| {
            let dir = temp_dir("ackcover");
            fs::create_dir_all(&dir).unwrap();
            let journal = format!(
                "{}\n{}\n",
                line(stream, first, "rule_event"),
                line(stream, first + 1, "rule_event")
            );
            fs::write(dir.join(JOURNAL_FILE), journal).unwrap();
            if !acks.is_empty() {
                write_ack_file(&dir, acks);
            }
            let result = IoState::open(config(&dir, other), 0).map(|state| state.unacked_events);
            let _ = fs::remove_dir_all(&dir);
            result
        };
        assert_eq!(open(3, &[(stream, 2)]), Ok(2));
        assert_eq!(open(3, &[(stream, 3)]), Ok(1));
        assert_eq!(open(1, &[]), Ok(2));
        // Trous reels : position trop basse, absente, ou d'un autre flux.
        for (first, acks) in [(3, vec![(stream, 1)]), (2, vec![]), (2, vec![(other, 5)])] {
            assert!(matches!(open(first, &acks), Err(SpoolError::Invalid(_))));
        }
    }

    #[test]
    fn compact_never_leaves_a_hole_when_clock_goes_back() {
        let dir = temp_dir("clockback");
        let stream = "01900000-0000-7000-8000-0000000000b5";
        let other = "01900000-0000-7000-8000-0000000000b6";
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join(JOURNAL_FILE),
            format!("{}\n", line(other, 1, "rule_event")),
        )
        .unwrap();
        let mut cfg = config(&dir, stream);
        cfg.retention_ms = 1_000;
        let mut state = IoState::open(cfg.clone(), 0).unwrap();
        state
            .append(
                vec![item(stream, 1, "rule_event"), item(stream, 2, "rule_event")],
                0,
            )
            .unwrap();
        state.ack(stream.to_owned(), 1, 10_000).unwrap();
        state.ack(stream.to_owned(), 2, 5_000).unwrap();
        state.ack(other.to_owned(), 1, 5_000).unwrap();
        // Seul l'autre flux est purge : la sequence 1 retient la sequence 2.
        assert_eq!(state.compact(6_000).unwrap(), 1);
        assert_eq!(state.entries.len(), 2);
        assert!(state.entries.iter().all(|entry| entry.stream_id == stream));
        drop(state);
        let mut state = IoState::open(cfg, 6_000).unwrap();
        assert_eq!(state.compact(7_000).unwrap(), 2);
        drop(state);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn append_after_io_error_never_touches_the_journal() {
        let dir = temp_dir("ioerrorappend");
        let stream = "01900000-0000-7000-8000-0000000000b7";
        let mut state = IoState::open(config(&dir, stream), 0).unwrap();
        // Ecriture partielle simulee : une ligne tronquee en fin de journal.
        state
            .journal
            .as_mut()
            .unwrap()
            .write_all(b"{\"sch")
            .unwrap();
        state.io_error = true;
        let result = state.append(vec![item(stream, 1, "engine_error")], 0);
        assert!(matches!(result, Err(SpoolError::Io(_))));
        assert_eq!(fs::read(dir.join(JOURNAL_FILE)).unwrap(), b"{\"sch");
        drop(state);
        assert!(IoState::open(config(&dir, stream), 0).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn sync_parent_reports_missing_directory() {
        let dir = temp_dir("syncparent");
        assert!(matches!(
            sync_parent(&dir.join(ACK_FILE)),
            Err(SpoolError::Io(_))
        ));
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(sync_parent(&dir.join(ACK_FILE)), Ok(()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn capacity_and_reserve_are_separate_and_saturation_is_sticky_until_purge() {
        let dir = temp_dir("capacity");
        let stream = "01900000-0000-7000-8000-00000000003a";
        let mut cfg = config(&dir, stream);
        let sample_bytes = u64::try_from(line(stream, 1, "rule_event").len() + 1).unwrap();
        cfg.normal_bytes = sample_bytes;
        cfg.normal_events = 1;
        cfg.reserve_bytes = sample_bytes.saturating_mul(2).saturating_add(512);
        cfg.reserve_events = 1;
        cfg.retention_ms = 0;
        let (spool, handle) = Spool::open(cfg).unwrap();
        block_on(async {
            spool
                .append(vec![item(stream, 1, "rule_event")])
                .await
                .unwrap();
            assert!(spool.is_saturated());
            let snap = spool.snapshot().await.unwrap();
            assert!(snap.saturated);
            assert_eq!(snap.saturated_reason.as_deref(), Some("normal_capacity"));
            // Les erreurs terminales puisent dans la reserve separee.
            spool
                .append(vec![item(stream, 2, "engine_error")])
                .await
                .unwrap();
            assert!(!spool.snapshot().await.unwrap().fatal_error);
            assert!(spool.snapshot().await.unwrap().reserve_capacity_bytes > 0);
            // Une seconde erreur terminale depasse la reserve.
            let overflow = spool
                .append(vec![item(stream, 3, "engine_error")])
                .await
                .unwrap_err();
            assert_eq!(overflow, SpoolError::Saturated);
            // Une seconde normale depasse aussi (sequence 3 attendue apres
            // echec terminal ? non : l'echec n'a pas avance la sequence).
            let normal_overflow = spool
                .append(vec![item(stream, 3, "rule_event")])
                .await
                .unwrap_err();
            assert_eq!(normal_overflow, SpoolError::Saturated);
            // Le lot normal n'a pas ete accepte ; le lot 1 et l'engine.error 2
            // sont servis. Une fois acquittes et purges, la saturation tombe.
            let batch = spool
                .next_batch(&[], 100, 1_048_576)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(batch.entries.len(), 2);
            assert_eq!(batch.entries[1].sequence, 2);
            spool.ack(stream, 2).await.unwrap();
            let snap = spool.snapshot().await.unwrap();
            assert!(!snap.saturated);
            assert_eq!(snap.normal_events, 0);
            assert_eq!(snap.terminal_events, 0);
            assert_eq!(snap.purged_events, 2);
            spool
                .append(vec![item(stream, 3, "rule_event")])
                .await
                .unwrap();
            spool.shutdown().await.unwrap();
        });
        handle.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn append_validates_stream_sequence_kind_and_terminal_flag() {
        let dir = temp_dir("validate");
        let stream = "01900000-0000-7000-8000-00000000004a";
        let (spool, handle) = Spool::open(config(&dir, stream)).unwrap();
        block_on(async {
            let wrong_stream = AppendItem {
                line: line("01900000-0000-7000-8000-000000000099", 1, "rule_event"),
                terminal: false,
            };
            assert!(matches!(
                spool.append(vec![wrong_stream]).await.unwrap_err(),
                SpoolError::Invalid(_)
            ));
            let wrong_seq = AppendItem {
                line: line(stream, 2, "rule_event"),
                terminal: false,
            };
            assert!(matches!(
                spool.append(vec![wrong_seq]).await.unwrap_err(),
                SpoolError::Invalid(_)
            ));
            let wrong_terminal = AppendItem {
                line: line(stream, 1, "rule_event"),
                terminal: true,
            };
            assert!(matches!(
                spool.append(vec![wrong_terminal]).await.unwrap_err(),
                SpoolError::Invalid(_)
            ));
            let newline = AppendItem {
                line: format!("{}\n", line(stream, 1, "rule_event")),
                terminal: false,
            };
            assert!(matches!(
                spool.append(vec![newline]).await.unwrap_err(),
                SpoolError::Invalid(_)
            ));
            assert!(spool.append(Vec::new()).await.unwrap().events == 0);
            spool.shutdown().await.unwrap();
        });
        handle.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn batch_limits_and_exclusion_work() {
        let dir = temp_dir("batch");
        let stream = "01900000-0000-7000-8000-00000000005a";
        let mut cfg = config(&dir, stream);
        cfg.retention_ms = 60_000;
        let (spool, handle) = Spool::open(cfg).unwrap();
        block_on(async {
            for seq in 1..=5 {
                spool
                    .append(vec![item(stream, seq, "rule_event")])
                    .await
                    .unwrap();
            }
            let excluded = spool
                .next_batch(&[stream.to_owned()], 100, 1_048_576)
                .await
                .unwrap();
            assert!(excluded.is_none());
            let batch = spool.next_batch(&[], 2, 1_048_576).await.unwrap().unwrap();
            assert_eq!(batch.entries.len(), 2);
            assert_eq!(batch.last_sequence, 2);
            let first_bytes = batch.entries[0].bytes;
            let small = spool
                .next_batch(&[], 100, first_bytes + 1)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(small.entries.len(), 1);
            let second_bytes = batch.entries[1].bytes;
            let exact = spool
                .next_batch(&[], 100, first_bytes + second_bytes)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(exact.entries.len(), 2);
            spool.ack(stream, 2).await.unwrap();
            let next = spool
                .next_batch(&[], 100, 1_048_576)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(next.entries[0].sequence, 3);
            assert_eq!(next.entries.len(), 3);
            // Acquittement au-dela de la sequence maximale ou flux inconnu.
            assert!(matches!(
                spool.ack(stream, 99).await.unwrap_err(),
                SpoolError::Invalid(_)
            ));
            assert!(matches!(
                spool.ack("unknown", 1).await.unwrap_err(),
                SpoolError::Invalid(_)
            ));
            assert_eq!(spool.ack(stream, 0).await.unwrap().newly_acked, 0);
            spool.shutdown().await.unwrap();
        });
        handle.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reject_and_fatal_record_state_and_close() {
        let dir = temp_dir("reject");
        let stream = "01900000-0000-7000-8000-00000000006a";
        let (spool, handle) = Spool::open(config(&dir, stream)).unwrap();
        block_on(async {
            spool.record_reject("saturated");
            spool.record_fatal("schema_violation");
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            loop {
                let snap = spool.snapshot().await.unwrap();
                if snap.fatal_error && snap.rejected_events >= 2 {
                    assert!(snap.saturated);
                    assert_eq!(snap.saturated_reason.as_deref(), Some("schema_violation"));
                    break;
                }
                assert!(std::time::Instant::now() < deadline);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            spool.shutdown().await.unwrap();
        });
        handle.join().unwrap();
        let state: Value =
            serde_json::from_str(&fs::read_to_string(dir.join(STATE_FILE)).unwrap()).unwrap();
        assert_eq!(state["fatal_error"], true);
        assert_eq!(state["rejected_events"], 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn refused_connections_are_counted_without_rejecting_events() {
        let dir = temp_dir("refused");
        let stream = "01900000-0000-7000-8000-00000000006b";
        let (spool, handle) = Spool::open(config(&dir, stream)).unwrap();
        block_on(async {
            assert!(spool.record_refused_connections(3));
            assert!(spool.record_refused_connections(4));
            let snap = spool.snapshot().await.unwrap();
            assert_eq!(snap.refused_connections, 7);
            assert_eq!(snap.rejected_events, 0);
            assert!(!snap.saturated);
            // Visible sans arreter le leurre.
            let state: Value =
                serde_json::from_str(&fs::read_to_string(dir.join(STATE_FILE)).unwrap()).unwrap();
            assert_eq!(state["refused_connections"], 7);
            spool.shutdown().await.unwrap();
        });
        handle.join().unwrap();
        assert!(!spool.record_refused_connections(1));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_fails_on_invalid_paths_and_ack_schema() {
        let dir = temp_dir("badack");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(ACK_FILE), b"{\"schema\":\"bad\",\"streams\":{}}").unwrap();
        let stream = "01900000-0000-7000-8000-00000000007a";
        assert!(Spool::open(config(&dir, stream)).is_err());
        let _ = fs::remove_dir_all(&dir);

        let file_path = temp_dir("isfile");
        fs::write(&file_path, b"x").unwrap();
        assert!(Spool::open(config(&file_path, stream)).is_err());
        let _ = fs::remove_file(&file_path);

        let mut empty_stream = config(&temp_dir("emptystream"), "");
        empty_stream.stream_id = String::new();
        assert!(Spool::open(empty_stream).is_err());
    }

    #[test]
    fn windows_backup_recovery_restores_missing_dest() {
        let dir = temp_dir("backup");
        fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("file.json");
        let backup = with_suffix(&dest, ".bak");
        fs::write(&backup, b"{}").unwrap();
        recover_replaced(&dest).unwrap();
        assert!(dest.exists());
        assert!(!backup.exists());
        let tmp = with_suffix(&dest, ".tmp");
        fs::write(&tmp, b"x").unwrap();
        recover_replaced(&dest).unwrap();
        assert!(!tmp.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn inspect_line_rejects_malformed() {
        assert!(inspect_line("").is_err());
        assert!(inspect_line("{}").is_err());
        assert!(inspect_line("{\"schema_version\":\"wt.event/0.1\"}").is_err());
        assert!(inspect_line(
            "{\"schema_version\":\"wt.event/0.1\",\"event_kind\":\"rule_event\",\"integrity\":{\"stream_id\":\"s\",\"sequence\":0}}"
        )
        .is_err());
        assert!(inspect_line(
            "{\"schema_version\":\"wt.event/0.1\",\"event_kind\":\"rule_event\",\"integrity\":{\"stream_id\":\"s\",\"sequence\":1}}"
        )
        .is_ok());
        assert!(inspect_line(&"x".repeat(20_000)).is_err());
    }

    fn write_ack_file(dir: &Path, streams: &[(&str, u64)]) {
        let map = streams
            .iter()
            .map(|(stream_id, through_seq)| {
                (
                    (*stream_id).to_owned(),
                    AckStream {
                        through_seq: *through_seq,
                    },
                )
            })
            .collect();
        let file = AckFile {
            schema: ACK_SCHEMA.to_owned(),
            streams: map,
        };
        fs::write(dir.join(ACK_FILE), serde_json::to_vec(&file).unwrap()).unwrap();
    }

    fn padded_line(stream: &str, seq: u64, target: usize) -> String {
        let base = line(stream, seq, "rule_event");
        assert!(target > base.len());
        let mut padded = String::with_capacity(target);
        padded.push_str(&base[..base.len() - 1]);
        padded.push_str(&" ".repeat(target - base.len()));
        padded.push('}');
        padded
    }

    fn sized_ack_json(target: usize) -> String {
        const BEFORE: &str = "{\"schema\":\"wt.spool.ack/0.1\",\"streams\":{\"";
        const AFTER: &str = "\":{\"through_seq\":0}}}";
        assert!(target >= BEFORE.len() + AFTER.len());
        format!(
            "{BEFORE}{}{AFTER}",
            "k".repeat(target - BEFORE.len() - AFTER.len())
        )
    }

    #[test]
    fn ack_read_error_is_not_treated_as_missing() {
        let dir = temp_dir("ackreaderr");
        fs::create_dir_all(&dir).unwrap();
        let stream = "01900000-0000-7000-8000-0000000000a1";
        fs::create_dir(dir.join(ACK_FILE)).unwrap();
        let result = IoState::open(config(&dir, stream), 0);
        assert!(matches!(result, Err(SpoolError::Io(_))));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ack_file_size_boundary_is_inclusive() {
        let stream = "01900000-0000-7000-8000-0000000000a2";
        let dir_ok = temp_dir("acksizeok");
        fs::create_dir_all(&dir_ok).unwrap();
        let exact = sized_ack_json(1_048_576);
        assert_eq!(exact.len(), 1_048_576);
        fs::write(dir_ok.join(ACK_FILE), exact).unwrap();
        let state = IoState::open(config(&dir_ok, stream), 0).unwrap();
        drop(state);
        let _ = fs::remove_dir_all(&dir_ok);

        let dir_big = temp_dir("acksizetoolarge");
        fs::create_dir_all(&dir_big).unwrap();
        let too_large = sized_ack_json(1_048_577);
        assert_eq!(too_large.len(), 1_048_577);
        fs::write(dir_big.join(ACK_FILE), too_large).unwrap();
        let result = IoState::open(config(&dir_big, stream), 0);
        assert!(matches!(result, Err(SpoolError::Invalid(_))));
        let _ = fs::remove_dir_all(&dir_big);
    }

    #[test]
    fn recovery_ack_through_seq_boundary() {
        let stream = "01900000-0000-7000-8000-0000000000a3";

        let dir_ok = temp_dir("ackthroughok");
        fs::create_dir_all(&dir_ok).unwrap();
        let journal = format!(
            "{}\n{}\n",
            line(stream, 1, "rule_event"),
            line(stream, 2, "rule_event")
        );
        fs::write(dir_ok.join(JOURNAL_FILE), &journal).unwrap();
        write_ack_file(&dir_ok, &[(stream, 1)]);
        let mut cfg = config(&dir_ok, stream);
        cfg.retention_ms = 60_000;
        let state = IoState::open(cfg, 0).unwrap();
        assert_eq!(state.unacked_events, 1);
        assert_eq!(state.acked_events, 1);
        drop(state);
        let _ = fs::remove_dir_all(&dir_ok);

        let dir_bad = temp_dir("ackthroughbad");
        fs::create_dir_all(&dir_bad).unwrap();
        fs::write(dir_bad.join(JOURNAL_FILE), journal).unwrap();
        write_ack_file(&dir_bad, &[(stream, 3)]);
        let result = IoState::open(config(&dir_bad, stream), 0);
        assert!(matches!(result, Err(SpoolError::Invalid(_))));
        let _ = fs::remove_dir_all(&dir_bad);
    }

    #[test]
    fn apply_ack_file_marks_only_matching_stream_and_sequence() {
        let dir = temp_dir("ackscope");
        fs::create_dir_all(&dir).unwrap();
        let stream_a = "01900000-0000-7000-8000-0000000000a4";
        let stream_b = "01900000-0000-7000-8000-0000000000a5";
        let journal = format!(
            "{}\n{}\n{}\n",
            line(stream_a, 1, "rule_event"),
            line(stream_a, 2, "rule_event"),
            line(stream_b, 1, "rule_event")
        );
        fs::write(dir.join(JOURNAL_FILE), journal).unwrap();
        write_ack_file(&dir, &[(stream_a, 1)]);
        let mut cfg = config(&dir, stream_a);
        cfg.retention_ms = 60_000;
        let state = IoState::open(cfg, 0).unwrap();
        assert_eq!(state.acked_events, 1);
        assert_eq!(state.unacked_events, 2);
        let acked_count = state
            .entries
            .iter()
            .filter(|entry| entry.acked_at_ms.is_some())
            .count();
        assert_eq!(acked_count, 1);
        let acked = state
            .entries
            .iter()
            .find(|entry| entry.acked_at_ms.is_some())
            .unwrap();
        assert_eq!(acked.stream_id, stream_a);
        assert_eq!(acked.sequence, 1);
        drop(state);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reserve_saturation_tracks_events_and_bytes_bounds() {
        let stream = "01900000-0000-7000-8000-0000000000a6";
        let terminal_bytes = u64::try_from(line(stream, 1, "engine_error").len() + 1).unwrap();

        let dir_events = temp_dir("reserveevents");
        let mut cfg_events = config(&dir_events, stream);
        cfg_events.reserve_events = 1;
        cfg_events.reserve_bytes = u64::MAX;
        let mut state_events = IoState::open(cfg_events, 0).unwrap();
        state_events
            .append(vec![item(stream, 1, "engine_error")], 0)
            .unwrap();
        assert_eq!(state_events.saturation_flags(), (true, false));
        assert_eq!(state_events.saturated_reason(), Some("reserve_capacity"));
        drop(state_events);
        let _ = fs::remove_dir_all(&dir_events);

        let dir_bytes = temp_dir("reservebytes");
        let mut cfg_bytes = config(&dir_bytes, stream);
        cfg_bytes.reserve_events = 100;
        cfg_bytes.reserve_bytes = terminal_bytes;
        let mut state_bytes = IoState::open(cfg_bytes, 0).unwrap();
        state_bytes
            .append(vec![item(stream, 1, "engine_error")], 0)
            .unwrap();
        assert_eq!(state_bytes.saturation_flags(), (true, false));
        assert_eq!(state_bytes.saturated_reason(), Some("reserve_capacity"));
        drop(state_bytes);
        let _ = fs::remove_dir_all(&dir_bytes);
    }

    #[test]
    fn write_state_retries_synchronously_only_after_non_sync_failure() {
        let dir = temp_dir("writestateretry");
        let stream = "01900000-0000-7000-8000-0000000000a7";
        let mut state = IoState::open(config(&dir, stream), 0).unwrap();
        let mut attempts = Vec::new();
        state.write_state_with(10, false, &mut |_path, _bytes, sync| {
            attempts.push(sync);
            if sync {
                Ok(())
            } else {
                Err(SpoolError::Io("echec transitoire".to_owned()))
            }
        });
        assert_eq!(attempts, vec![false, true]);
        assert!(!state.dirty);

        let mut ok_attempts = Vec::new();
        state.write_state_with(10, false, &mut |_path, _bytes, sync| {
            ok_attempts.push(sync);
            Ok(())
        });
        assert_eq!(ok_attempts, vec![false]);

        let mut sync_attempts = Vec::new();
        state.dirty = true;
        state.write_state_with(11, true, &mut |_path, _bytes, sync| {
            sync_attempts.push(sync);
            Ok(())
        });
        assert_eq!(sync_attempts, vec![true]);
        assert!(!state.dirty);
        drop(state);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn terminal_append_is_not_blocked_by_existing_normal_over_cap() {
        let dir = temp_dir("terminalovercap");
        fs::create_dir_all(&dir).unwrap();
        let stream = "01900000-0000-7000-8000-0000000000a8";
        let journal = format!("{}\n", line(stream, 1, "rule_event"));
        fs::write(dir.join(JOURNAL_FILE), journal).unwrap();
        let mut cfg = config(&dir, stream);
        cfg.normal_bytes = 1;
        cfg.normal_events = 1;
        cfg.reserve_bytes = 1_000_000;
        cfg.reserve_events = 100;
        let mut state = IoState::open(cfg, 0).unwrap();
        let receipt = state
            .append(vec![item(stream, 2, "engine_error")], 10)
            .unwrap();
        assert_eq!(receipt.events, 1);
        assert_eq!(state.terminal_events, 1);
        drop(state);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn normal_append_is_not_blocked_by_existing_reserve_over_cap() {
        let dir = temp_dir("normaloverreserve");
        fs::create_dir_all(&dir).unwrap();
        let stream = "01900000-0000-7000-8000-0000000000ab";
        let journal = format!("{}\n", line(stream, 1, "engine_error"));
        fs::write(dir.join(JOURNAL_FILE), journal).unwrap();
        let mut cfg = config(&dir, stream);
        cfg.reserve_bytes = 1;
        cfg.reserve_events = 1;
        let mut state = IoState::open(cfg, 0).unwrap();
        let receipt = state
            .append(vec![item(stream, 2, "rule_event")], 10)
            .unwrap();
        assert_eq!(receipt.events, 1);
        assert_eq!(state.normal_events, 1);
        drop(state);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn persist_ack_file_omits_zero_sequence_entries() {
        let dir = temp_dir("ackzero");
        fs::create_dir_all(&dir).unwrap();
        let stream = "01900000-0000-7000-8000-0000000000ac";
        let other = "01900000-0000-7000-8000-0000000000ad";
        let mut cfg = config(&dir, stream);
        cfg.reserve_bytes = 1_000_000;
        let mut state = IoState::open(cfg, 0).unwrap();
        state.acked_through.insert(stream.to_owned(), 0);
        state.acked_through.insert(other.to_owned(), 3);
        state.persist_ack_file().unwrap();
        let positions = load_ack_file(&state.ack_path).unwrap();
        assert_eq!(positions, BTreeMap::from([(other.to_owned(), 3)]));
        drop(state);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn capacity_overflow_classifies_normal_and_reserve_rejections() {
        let stream = "01900000-0000-7000-8000-0000000000a9";
        let normal_bytes = u64::try_from(line(stream, 1, "rule_event").len() + 1).unwrap();

        let dir_normal = temp_dir("normaloverflow");
        let mut cfg_normal = config(&dir_normal, stream);
        cfg_normal.normal_bytes = normal_bytes;
        cfg_normal.normal_events = 1;
        let mut state_normal = IoState::open(cfg_normal, 0).unwrap();
        state_normal
            .append(vec![item(stream, 1, "rule_event")], 0)
            .unwrap();
        assert_eq!(
            state_normal
                .append(vec![item(stream, 2, "rule_event")], 0)
                .unwrap_err(),
            SpoolError::Saturated
        );
        assert_eq!(state_normal.capacity_reason, Some("normal_capacity"));
        assert_eq!(state_normal.rejected_events, 1);
        assert_eq!(state_normal.terminal_rejected_events, 0);
        drop(state_normal);
        let _ = fs::remove_dir_all(&dir_normal);

        let dir_reserve = temp_dir("reserveoverflow");
        let mut cfg_reserve = config(&dir_reserve, stream);
        cfg_reserve.reserve_events = 1;
        let mut state_reserve = IoState::open(cfg_reserve, 0).unwrap();
        state_reserve
            .append(vec![item(stream, 1, "engine_error")], 0)
            .unwrap();
        assert_eq!(
            state_reserve
                .append(vec![item(stream, 2, "engine_error")], 0)
                .unwrap_err(),
            SpoolError::Saturated
        );
        assert_eq!(state_reserve.capacity_reason, Some("reserve_capacity"));
        assert_eq!(state_reserve.rejected_events, 1);
        assert_eq!(state_reserve.terminal_rejected_events, 1);
        drop(state_reserve);
        let _ = fs::remove_dir_all(&dir_reserve);
    }

    #[test]
    fn append_dirty_flag_tracks_saturation_transition() {
        let stream = "01900000-0000-7000-8000-0000000000aa";
        let dir_plain = temp_dir("dirtyplain");
        let mut state_plain = IoState::open(config(&dir_plain, stream), 0).unwrap();
        state_plain
            .append(vec![item(stream, 1, "rule_event")], 10)
            .unwrap();
        assert!(state_plain.dirty, "un ajout non sature differe l'ecriture");
        drop(state_plain);
        let _ = fs::remove_dir_all(&dir_plain);

        let dir_sat = temp_dir("dirtysat");
        let normal_bytes = u64::try_from(line(stream, 1, "rule_event").len() + 1).unwrap();
        let mut cfg_sat = config(&dir_sat, stream);
        cfg_sat.normal_bytes = normal_bytes;
        cfg_sat.normal_events = 1;
        let mut state_sat = IoState::open(cfg_sat, 0).unwrap();
        state_sat
            .append(vec![item(stream, 1, "rule_event")], 10)
            .unwrap();
        assert!(
            !state_sat.dirty,
            "la transition vers la saturation ecrit l'etat immediatement"
        );
        drop(state_sat);
        let _ = fs::remove_dir_all(&dir_sat);
    }

    #[test]
    fn compact_retains_active_ack_and_persists_removed_ack() {
        let stream = "01900000-0000-7000-8000-0000000000ab";

        let dir_keep = temp_dir("compactkeep");
        let mut cfg_keep = config(&dir_keep, stream);
        cfg_keep.retention_ms = 60_000;
        let mut state_keep = IoState::open(cfg_keep, 0).unwrap();
        state_keep
            .append(
                vec![item(stream, 1, "rule_event"), item(stream, 2, "rule_event")],
                0,
            )
            .unwrap();
        state_keep.ack(stream.to_owned(), 1, 0).unwrap();
        assert_eq!(state_keep.compact(60_000).unwrap(), 1);
        assert_eq!(state_keep.entries.len(), 1);
        assert_eq!(state_keep.acked_through.get(stream), Some(&1));
        let ack_json: Value =
            serde_json::from_str(&fs::read_to_string(dir_keep.join(ACK_FILE)).unwrap()).unwrap();
        assert_eq!(ack_json["streams"][stream]["through_seq"], 1);
        drop(state_keep);
        let _ = fs::remove_dir_all(&dir_keep);

        let dir_drop = temp_dir("compactdrop");
        let old = "01900000-0000-7000-8000-0000000000aa";
        fs::create_dir_all(&dir_drop).unwrap();
        fs::write(
            dir_drop.join(JOURNAL_FILE),
            format!("{}\n", line(old, 1, "rule_event")),
        )
        .unwrap();
        let mut state_drop = IoState::open(config(&dir_drop, stream), 0).unwrap();
        state_drop
            .append(vec![item(stream, 1, "rule_event")], 0)
            .unwrap();
        state_drop.ack(stream.to_owned(), 1, 0).unwrap();
        state_drop.ack(old.to_owned(), 1, 0).unwrap();
        assert!(state_drop.entries.is_empty());
        // L'ancien flux est oublie ; le flux courant garde sa position.
        assert_eq!(
            state_drop.acked_through,
            BTreeMap::from([(stream.to_owned(), 1)])
        );
        let ack_json: Value =
            serde_json::from_str(&fs::read_to_string(dir_drop.join(ACK_FILE)).unwrap()).unwrap();
        assert_eq!(
            ack_json["streams"],
            serde_json::json!({ stream: { "through_seq": 1 } })
        );
        drop(state_drop);
        let _ = fs::remove_dir_all(&dir_drop);
    }

    #[test]
    fn shutdown_compacts_expired_acked_entries() {
        let dir = temp_dir("shutdowncompact");
        let stream = "01900000-0000-7000-8000-0000000000ac";
        let mut cfg = config(&dir, stream);
        cfg.retention_ms = 1_000;
        let mut state = IoState::open(cfg, 0).unwrap();
        state
            .append(vec![item(stream, 1, "rule_event")], 0)
            .unwrap();
        state.ack(stream.to_owned(), 1, 0).unwrap();
        assert_eq!(state.entries.len(), 1);
        state.shutdown(1_000);
        assert!(state.entries.is_empty());
        assert_eq!(state.purged_events, 1);
        drop(state);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn inspect_line_rejects_embedded_line_breaks_and_brace_mismatch() {
        let stream = "inspect";
        let base = line(stream, 1, "rule_event");
        let with_lf = base.replacen(",\"event_kind\"", ",\n\"event_kind\"", 1);
        let with_cr = base.replacen(",\"event_kind\"", ",\r\"event_kind\"", 1);
        assert!(inspect_line(&with_lf).is_err());
        assert!(inspect_line(&with_cr).is_err());
        assert!(inspect_line(&format!(" {base}")).is_err());
        assert!(inspect_line(&format!("{base} ")).is_err());
    }

    #[test]
    fn inspect_line_enforces_max_length_boundary() {
        let cap = usize::try_from(MAX_EVENT_BYTES_CAP).unwrap();
        let at_cap = padded_line("inspect", 1, cap);
        let over_cap = padded_line("inspect", 1, cap + 1);
        let under_cap = padded_line("inspect", 1, cap - 1);
        assert_eq!(at_cap.len(), cap);
        assert!(inspect_line(&under_cap).is_ok());
        assert!(inspect_line(&at_cap).is_ok());
        assert!(inspect_line(&over_cap).is_err());
    }

    #[test]
    fn load_journal_read_error_is_not_treated_as_missing() {
        let dir = temp_dir("journalreaderr");
        fs::create_dir_all(&dir).unwrap();
        let journal = dir.join(JOURNAL_FILE);
        fs::create_dir(&journal).unwrap();
        fs::write(journal.join("block"), b"x").unwrap();
        let result = load_journal(&journal, &BTreeMap::new(), 0);
        assert!(matches!(result, Err(SpoolError::Io(_))));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_journal_does_not_rewrite_complete_file() {
        let dir = temp_dir("journalreadonly");
        fs::create_dir_all(&dir).unwrap();
        let journal = dir.join(JOURNAL_FILE);
        let stream = "01900000-0000-7000-8000-0000000000ad";
        fs::write(&journal, format!("{}\n", line(stream, 1, "rule_event"))).unwrap();
        let original = fs::metadata(&journal).unwrap().permissions();
        let mut readonly = original.clone();
        readonly.set_readonly(true);
        fs::set_permissions(&journal, readonly).unwrap();
        let result = load_journal(&journal, &BTreeMap::new(), 0);
        fs::set_permissions(&journal, original).unwrap();
        let entries = result.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].sequence, 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recover_replaced_propagates_non_notfound_tmp_error() {
        let dir = temp_dir("recovererr");
        fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("file.json");
        let tmp = with_suffix(&dest, ".tmp");
        fs::create_dir(&tmp).unwrap();
        fs::write(tmp.join("block"), b"x").unwrap();
        let result = recover_replaced(&dest);
        assert!(matches!(result, Err(SpoolError::Io(_))));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn replace_path_windows_handles_missing_backup_and_backup_errors() {
        let dir_ok = temp_dir("replaceok");
        fs::create_dir_all(&dir_ok).unwrap();
        let dest = dir_ok.join("dest.json");
        let tmp = with_suffix(&dest, ".tmp");
        fs::write(&tmp, b"new").unwrap();
        replace_path(&tmp, &dest).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"new");
        assert!(!tmp.exists());
        let _ = fs::remove_dir_all(&dir_ok);

        let dir_err = temp_dir("replacebackuperr");
        fs::create_dir_all(&dir_err).unwrap();
        let dest = dir_err.join("dest.json");
        let tmp = with_suffix(&dest, ".tmp");
        let backup = with_suffix(&dest, ".bak");
        fs::create_dir(&backup).unwrap();
        fs::write(backup.join("block"), b"x").unwrap();
        fs::write(&tmp, b"new").unwrap();
        let result = replace_path(&tmp, &dest);
        assert!(result.is_err());
        assert!(!dest.exists());
        let _ = fs::remove_dir_all(&dir_err);

        let dir_existing = temp_dir("replaceexisting");
        fs::create_dir_all(&dir_existing).unwrap();
        let dest = dir_existing.join("dest.json");
        let tmp = with_suffix(&dest, ".tmp");
        let backup = with_suffix(&dest, ".bak");
        fs::write(&dest, b"old").unwrap();
        fs::write(&backup, b"stale").unwrap();
        fs::write(&tmp, b"new").unwrap();
        replace_path(&tmp, &dest).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"new");
        assert!(!tmp.exists());
        assert!(!backup.exists());
        let _ = fs::remove_dir_all(&dir_existing);

        let dir_rollback = temp_dir("replacerollback");
        fs::create_dir_all(&dir_rollback).unwrap();
        let dest = dir_rollback.join("dest.json");
        let tmp = with_suffix(&dest, ".tmp");
        let backup = with_suffix(&dest, ".bak");
        fs::write(&dest, b"old").unwrap();
        assert!(replace_path(&tmp, &dest).is_err());
        assert_eq!(fs::read(&dest).unwrap(), b"old");
        assert!(!backup.exists());
        let _ = fs::remove_dir_all(&dir_rollback);
    }

    #[test]
    fn spool_error_display_is_explicit_for_each_variant() {
        assert_eq!(
            SpoolError::Saturated.to_string(),
            "capacite du spool saturee"
        );
        assert_eq!(
            SpoolError::Io("lecture".to_owned()).to_string(),
            "erreur d'E/S du spool: lecture"
        );
        assert_eq!(
            SpoolError::Invalid("schema".to_owned()).to_string(),
            "donnees invalides: schema"
        );
        assert_eq!(
            SpoolError::Busy.to_string(),
            "file de commandes du spool pleine"
        );
        assert_eq!(
            SpoolError::Closed.to_string(),
            "thread d'E/S du spool arrete"
        );
    }

    #[test]
    fn duplicate_ack_does_not_mark_state_dirty() {
        let dir = temp_dir("ackduplicate");
        fs::create_dir_all(&dir).unwrap();
        let stream = "01900000-0000-7000-8000-0000000000ae";
        let mut cfg = config(&dir, stream);
        cfg.retention_ms = 60_000;
        let mut state = IoState::open(cfg, 0).unwrap();
        state
            .append(vec![item(stream, 1, "rule_event")], 0)
            .unwrap();
        state.ack(stream.to_owned(), 1, 0).unwrap();
        state.dirty = false;
        let outcome = state.ack(stream.to_owned(), 1, 0).unwrap();
        assert_eq!(outcome.newly_acked, 0);
        assert!(
            !state.dirty,
            "un acquittement deja applique ne reprogramme pas l'ecriture d'etat"
        );
        drop(state);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ack_persist_failure_restores_previous_acked_through() {
        let dir = temp_dir("ackrollback");
        fs::create_dir_all(&dir).unwrap();
        let stream = "01900000-0000-7000-8000-0000000000af";
        let mut cfg = config(&dir, stream);
        cfg.retention_ms = 60_000;
        let mut state = IoState::open(cfg, 0).unwrap();
        state
            .append(
                vec![item(stream, 1, "rule_event"), item(stream, 2, "rule_event")],
                0,
            )
            .unwrap();
        state.ack(stream.to_owned(), 1, 0).unwrap();
        assert_eq!(state.acked_through.get(stream), Some(&1));
        state.ack_path = dir.join("absent-parent").join(ACK_FILE);
        let err = state.ack(stream.to_owned(), 2, 0).unwrap_err();
        assert!(matches!(err, SpoolError::Io(_)));
        assert_eq!(state.acked_through.get(stream), Some(&1));
        assert_eq!(state.ack_failures, 1);
        drop(state);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn spool_config_from_decoy_uses_effective_capacities() {
        let args: Vec<String> = [
            "--rule",
            "rules/WT-R-0001",
            "--decoy",
            "decoys/apache-2.4.49",
            "--schema",
            "schema",
            "--listen",
            "127.0.0.1:8080",
            "--spool-dir",
            "spool",
            "--sink-socket",
            "/tmp/s.sock",
            "--seed",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "--spool-bytes",
            "2048",
            "--spool-events",
            "20",
            "--spool-reserve-bytes",
            "512",
            "--spool-reserve-events",
            "4",
            "--replay-retention-ms",
            "1234",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        let decoy = DecoyConfig::from_args(&args).unwrap();
        let cfg = SpoolConfig::from_decoy(&decoy, "stream".to_owned());
        assert_eq!(cfg.normal_bytes, 1536);
        assert_eq!(cfg.normal_events, 16);
        assert_eq!(cfg.reserve_bytes, 512);
        assert_eq!(cfg.reserve_events, 4);
        assert_eq!(cfg.retention_ms, 1234);
    }
}
