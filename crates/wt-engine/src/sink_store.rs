//! Magasin durable du sink de test : validation schema/registre/chaine,
//! deduplication et ajout NDJSON synchronise avant accuse (ADR-0005 D14, D16,
//! D17, D19).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde_json::Value;
use wt_core::events::EventEnvelope;
use wt_core::{EventKind, INITIAL_PREV_HASH_HEX, RulePackage, envelope_hash, hex_lower, verify_v2};

use crate::error::{EngineError, Result};
use crate::schema::{SchemaSet, ValidatedEvent, read_bounded_json};
use crate::sink_client::SinkAck;

/// Taille maximale d'un corps de lot accepte (octets).
pub const MAX_BATCH_BODY_BYTES: usize = 4_194_304;
/// Nombre maximal d'evenements par lot.
pub const MAX_BATCH_EVENTS: usize = 10_000;

/// Erreur d'ingestion avec statut HTTP associe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    /// Requete en conflit avec le contrat (400).
    BadRequest(&'static str),
    /// Lot trop grand (413).
    TooLarge(&'static str),
    /// Echec d'E/S du journal (500, reessayable).
    Io(String),
}

impl StoreError {
    /// Statut HTTP de refus.
    pub fn status(&self) -> u16 {
        match self {
            Self::BadRequest(_) => 400,
            Self::TooLarge(_) => 413,
            Self::Io(_) => 500,
        }
    }

    /// Code d'erreur court, sans donnee attaquant.
    pub fn code(&self) -> &'static str {
        match self {
            Self::BadRequest(message) | Self::TooLarge(message) => message,
            Self::Io(_) => "io_error",
        }
    }
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadRequest(message) | Self::TooLarge(message) => formatter.write_str(message),
            Self::Io(message) => write!(formatter, "erreur d'E/S du sink: {message}"),
        }
    }
}

/// Resultat d'ingestion d'un lot valide.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchAccepted {
    /// Accuse a renvoyer (unique 200 + `wt.sink.ack/0.1`).
    pub ack: SinkAck,
    /// Nombre d'evenements nouvellement ecrits (0 si lot deja acquitte).
    pub new_events: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StoredEvent {
    event_id: String,
    hash: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct StreamState {
    through_seq: u64,
    events: BTreeMap<u64, StoredEvent>,
    version: Option<String>,
    sessions: BTreeMap<String, SessionTrack>,
}

/// Faits d'une session `wt.event/0.2` que ses evenements suivants respectent.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SessionTrack {
    ip: Option<Value>,
    port: Option<Value>,
    accepted_at: Option<Value>,
    request_index: u64,
    occurred_at: Option<Value>,
}

impl StreamState {
    /// Refuse un flux qui melange les versions, ou une session dont la source
    /// ou l'acceptation change, ou dont le rang de requete recule. Plusieurs
    /// evenements d'une meme requete partagent son rang et son instant.
    fn admit(&mut self, event: &ValidatedEvent) -> std::result::Result<(), &'static str> {
        let version = &event.envelope.schema_version;
        if self.version.get_or_insert_with(|| version.clone()) != version {
            return Err("versions d'enveloppe melangees dans un flux");
        }
        let Some(id) = event.value.get("session_id").and_then(Value::as_str) else {
            return Ok(());
        };
        let track = SessionTrack {
            ip: event.value.pointer("/source/ip").cloned(),
            port: event.value.pointer("/source/port").cloned(),
            accepted_at: event
                .value
                .pointer("/transport_evidence/accepted_at")
                .cloned(),
            request_index: event
                .value
                .pointer("/transport_evidence/request_index")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            occurred_at: event.value.get("occurred_at").cloned(),
        };
        if let Some(previous) = self.sessions.get(id)
            && (previous.ip != track.ip
                || previous.port != track.port
                || previous.accepted_at != track.accepted_at
                || track.request_index < previous.request_index
                // Les evenements d'une meme requete partagent son instant.
                || (track.request_index == previous.request_index
                    && track.occurred_at != previous.occurred_at))
        {
            return Err("session incoherente");
        }
        self.sessions.insert(id.to_owned(), track);
        Ok(())
    }

    fn expected_prev(&self, sequence: u64) -> Option<String> {
        if sequence <= 1 {
            Some(INITIAL_PREV_HASH_HEX.to_owned())
        } else {
            self.events
                .get(&sequence.saturating_sub(1))
                .map(|event| event.hash.clone())
        }
    }
}

/// Magasin NDJSON du sink de test.
pub struct SinkStore {
    schema: SchemaSet,
    rules: BTreeSet<(String, String)>,
    path: PathBuf,
    file: File,
    file_len: u64,
    streams: BTreeMap<String, StreamState>,
    seen_event_ids: BTreeSet<String>,
    accepted_events: u64,
}

/// Charge les regles referencees depuis `--rules` et verifie leur schema.
pub fn load_rules(rules_dir: &Path, schema: &SchemaSet) -> Result<BTreeSet<(String, String)>> {
    let metadata = fs::metadata(rules_dir).map_err(|error| {
        EngineError::new(
            "sink",
            format!(
                "repertoire de regles inaccessible {}: {error}",
                rules_dir.display()
            ),
        )
    })?;
    if !metadata.is_dir() {
        return Err(EngineError::new(
            "sink",
            format!("chemin de regles non repertoire: {}", rules_dir.display()),
        ));
    }
    let entries = fs::read_dir(rules_dir).map_err(|error| {
        EngineError::new(
            "sink",
            format!(
                "lecture des regles impossible {}: {error}",
                rules_dir.display()
            ),
        )
    })?;
    let mut rules = BTreeSet::new();
    let mut directories: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| {
            EngineError::new("sink", format!("entree de regles illisible: {error}"))
        })?;
        let path = entry.path();
        if path.is_dir() {
            directories.push(path);
        }
    }
    let mut saw_rule_file = false;
    for directory in directories {
        let rule_path = directory.join("rule.json");
        if !rule_path.is_file() {
            continue;
        }
        saw_rule_file = true;
        let value = read_bounded_json(&rule_path, "regle")?;
        schema.validate_rule_value(&value)?;
        let package: RulePackage = serde_json::from_value(value).map_err(|error| {
            EngineError::new(
                "sink",
                format!("regle typee invalide {}: {error}", rule_path.display()),
            )
        })?;
        let key = (
            package.manifest.id.clone(),
            package.manifest.version.clone(),
        );
        if !rules.insert(key.clone()) {
            return Err(EngineError::new(
                "sink",
                format!("regle dupliquee {} {}", key.0, key.1),
            ));
        }
    }
    if !saw_rule_file {
        return Err(EngineError::new(
            "sink",
            format!("aucune regle trouvee sous {}", rules_dir.display()),
        ));
    }
    Ok(rules)
}

impl SinkStore {
    /// Ouvre (ou cree) le fichier NDJSON et reconstruit l'etat des flux et la
    /// deduplication a partir du contenu existant.
    pub fn open(
        path: PathBuf,
        schema: SchemaSet,
        rules: BTreeSet<(String, String)>,
    ) -> Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|error| {
                EngineError::new(
                    "sink",
                    format!("creation du repertoire NDJSON impossible: {error}"),
                )
            })?;
        }
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|error| {
                EngineError::new(
                    "sink",
                    format!(
                        "ouverture du fichier NDJSON impossible {}: {error}",
                        path.display()
                    ),
                )
            })?;
        let metadata = file.metadata().map_err(|error| {
            EngineError::new("sink", format!("metadonnees NDJSON illisibles: {error}"))
        })?;
        let file_len = metadata.len();
        let read_only = OpenOptions::new().read(true).open(&path).map_err(|error| {
            EngineError::new("sink", format!("relecture NDJSON impossible: {error}"))
        })?;
        let mut store = Self {
            schema,
            rules,
            path,
            file: read_only,
            file_len,
            streams: BTreeMap::new(),
            seen_event_ids: BTreeSet::new(),
            accepted_events: 0,
        };
        store.recover()?;
        store.file = file;
        file = store.file.try_clone().map_err(|error| {
            EngineError::new("sink", format!("descripteur NDJSON non clonable: {error}"))
        })?;
        drop(file);
        store
            .file
            .seek(SeekFrom::End(0))
            .map_err(|_| EngineError::new("sink", "positionnement NDJSON impossible"))?;
        Ok(store)
    }

    fn recover(&mut self) -> Result<()> {
        let mut reader = BufReader::new(&self.file);
        let mut line = String::new();
        loop {
            line.clear();
            let read = reader.read_line(&mut line).map_err(|error| {
                EngineError::new("sink", format!("lecture NDJSON invalide: {error}"))
            })?;
            if read == 0 {
                break;
            }
            if !line.ends_with('\n') {
                return Err(EngineError::new(
                    "sink",
                    "fichier NDJSON corrompu: ligne finale sans saut de ligne",
                ));
            }
            let content = line.strip_suffix('\n').unwrap_or(&line);
            let content = content.strip_suffix('\r').unwrap_or(content);
            if content.is_empty() || content.contains('\r') {
                return Err(EngineError::new(
                    "sink",
                    "fichier NDJSON corrompu: ligne vide ou retour chariot isole",
                ));
            }
            let corrupt = |error: &str| {
                EngineError::new(
                    "sink",
                    format!("fichier NDJSON corrompu ({error}): enveloppe invalide"),
                )
            };
            let event = self.validate_envelope(content).map_err(corrupt)?;
            let envelope = &event.envelope;
            let stream_id = envelope.integrity.stream_id.clone();
            let state = self.streams.entry(stream_id).or_default();
            let sequence = envelope.integrity.sequence;
            if sequence != state.through_seq.saturating_add(1) {
                return Err(EngineError::new(
                    "sink",
                    "fichier NDJSON corrompu: sequence non consecutive",
                ));
            }
            let expected_prev = state.expected_prev(sequence).ok_or_else(|| {
                EngineError::new("sink", "fichier NDJSON corrompu: predecesseur absent")
            })?;
            if envelope.integrity.prev_hash != expected_prev {
                return Err(EngineError::new(
                    "sink",
                    "fichier NDJSON corrompu: prev_hash incoherent",
                ));
            }
            state.admit(&event).map_err(corrupt)?;
            if !self.seen_event_ids.insert(envelope.event_id.clone()) {
                return Err(EngineError::new(
                    "sink",
                    "fichier NDJSON corrompu: event_id duplique",
                ));
            }
            state.events.insert(
                sequence,
                StoredEvent {
                    event_id: envelope.event_id.clone(),
                    hash: envelope.integrity.hash.clone(),
                },
            );
            state.through_seq = sequence;
            self.accepted_events = self.accepted_events.saturating_add(1);
        }
        Ok(())
    }

    fn validate_envelope(&self, line: &str) -> std::result::Result<ValidatedEvent, &'static str> {
        let validated = self
            .schema
            .validate_event_line(line)
            .map_err(|_| "schema ou registre invalide")?;
        let envelope = &validated.envelope;
        if let Some(rule) = envelope.rule.as_ref() {
            let key = (rule.id.clone(), rule.version.clone());
            if !self.rules.contains(&key) {
                return Err("regle inconnue");
            }
        }
        if envelope.event_kind == EventKind::RuleEvent && envelope.rule.is_none() {
            return Err("rule_event sans reference de regle");
        }
        if envelope.schema_version == wt_core::EVENT_SCHEMA_VERSION_V2 {
            verify_v2(&validated.value)?;
        } else {
            let typed: EventEnvelope = serde_json::from_value(validated.value.clone())
                .map_err(|_| "version d'enveloppe non supportee")?;
            let digest = envelope_hash(&typed).map_err(|_| "canonicalisation impossible")?;
            if hex_lower(&digest) != typed.integrity.hash {
                return Err("hash d'enveloppe incoherent");
            }
        }
        Ok(validated)
    }

    /// Ingenere un lot NDJSON d'un seul flux. Tout ou rien : validation
    /// complete puis ecriture + `sync_data` avant mise a jour de l'etat.
    pub fn ingest_batch(&mut self, body: &[u8]) -> std::result::Result<BatchAccepted, StoreError> {
        if body.is_empty() {
            return Err(StoreError::BadRequest("lot vide"));
        }
        if body.len() > MAX_BATCH_BODY_BYTES {
            return Err(StoreError::TooLarge("lot trop grand"));
        }
        let text =
            std::str::from_utf8(body).map_err(|_| StoreError::BadRequest("utf8 invalide"))?;
        let Some(without_trailer) = text.strip_suffix('\n') else {
            return Err(StoreError::BadRequest("lot sans saut de ligne final"));
        };
        if without_trailer.is_empty() {
            return Err(StoreError::BadRequest("lot vide"));
        }
        let mut lines: Vec<&str> = Vec::new();
        for raw in without_trailer.split('\n') {
            if raw.is_empty() {
                return Err(StoreError::BadRequest("ligne vide dans le lot"));
            }
            if raw.contains('\r') {
                return Err(StoreError::BadRequest("retour chariot interdit"));
            }
            lines.push(raw);
        }
        if lines.len() > MAX_BATCH_EVENTS {
            return Err(StoreError::TooLarge("trop d'evenements dans le lot"));
        }
        let mut trial_streams = self.streams.clone();
        let mut trial_seen = self.seen_event_ids.clone();
        let mut new_lines: Vec<String> = Vec::new();
        let mut batch_stream: Option<String> = None;
        let mut new_events: u64 = 0;
        for line in &lines {
            let event = self
                .validate_envelope(line)
                .map_err(StoreError::BadRequest)?;
            let envelope = &event.envelope;
            let stream_id = envelope.integrity.stream_id.clone();
            match &batch_stream {
                Some(expected) if expected != &stream_id => {
                    return Err(StoreError::BadRequest("lot multi-flux"));
                }
                Some(_) => {}
                None => batch_stream = Some(stream_id.clone()),
            }
            let sequence = envelope.integrity.sequence;
            let state = trial_streams.entry(stream_id).or_default();
            if sequence <= state.through_seq {
                let Some(stored) = state.events.get(&sequence) else {
                    return Err(StoreError::BadRequest("sequence acquittee absente"));
                };
                if stored.event_id != envelope.event_id || stored.hash != envelope.integrity.hash {
                    return Err(StoreError::BadRequest("evenement deja acquitte divergent"));
                }
                let Some(expected_prev) = state.expected_prev(sequence) else {
                    return Err(StoreError::BadRequest("predecesseur absent"));
                };
                if envelope.integrity.prev_hash != expected_prev {
                    return Err(StoreError::BadRequest("prev_hash incoherent"));
                }
                continue;
            }
            if sequence != state.through_seq.saturating_add(1) {
                return Err(StoreError::BadRequest("sequence non consecutive"));
            }
            let Some(expected_prev) = state.expected_prev(sequence) else {
                return Err(StoreError::BadRequest("predecesseur absent"));
            };
            if envelope.integrity.prev_hash != expected_prev {
                return Err(StoreError::BadRequest("prev_hash incoherent"));
            }
            state.admit(&event).map_err(StoreError::BadRequest)?;
            if trial_seen.contains(&envelope.event_id) {
                return Err(StoreError::BadRequest("event_id duplique"));
            }
            trial_seen.insert(envelope.event_id.clone());
            state.events.insert(
                sequence,
                StoredEvent {
                    event_id: envelope.event_id.clone(),
                    hash: envelope.integrity.hash.clone(),
                },
            );
            state.through_seq = sequence;
            new_lines.push((*line).to_owned());
            new_events = new_events.saturating_add(1);
        }
        let Some(stream_id) = batch_stream else {
            return Err(StoreError::BadRequest("lot vide"));
        };
        let through_seq = trial_streams
            .get(&stream_id)
            .map(|state| state.through_seq)
            .unwrap_or(0);
        if new_events == 0 {
            return Ok(BatchAccepted {
                ack: SinkAck::new(stream_id, through_seq, 0),
                new_events: 0,
            });
        }
        let mut payload: Vec<u8> = Vec::new();
        for line in &new_lines {
            payload.extend_from_slice(line.as_bytes());
            payload.push(b'\n');
        }
        let payload_len = u64::try_from(payload.len()).unwrap_or(u64::MAX);
        if let Err(error) = self
            .file
            .write_all(&payload)
            .and_then(|()| self.file.sync_data())
        {
            let _ = self.file.set_len(self.file_len);
            let _ = self.file.seek(SeekFrom::End(0));
            return Err(StoreError::Io(error.to_string()));
        }
        self.file_len = self.file_len.saturating_add(payload_len);
        self.streams = trial_streams;
        self.seen_event_ids = trial_seen;
        self.accepted_events = self.accepted_events.saturating_add(new_events);
        Ok(BatchAccepted {
            ack: SinkAck::new(stream_id, through_seq, new_events),
            new_events,
        })
    }

    /// Nombre cumule d'evenements acceptes.
    pub fn accepted_events(&self) -> u64 {
        self.accepted_events
    }

    /// Nombre de flux connus.
    pub fn streams_count(&self) -> usize {
        self.streams.len()
    }

    /// Chemin du journal NDJSON.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Synchronise et ferme le journal (arret propre).
    pub fn close(&mut self) -> std::io::Result<()> {
        let _ = self.file.flush();
        self.file.sync_all()
    }

    /// Nombre maximal de lignes d'un lot (re-export pour les tests).
    pub fn max_batch_events() -> usize {
        MAX_BATCH_EVENTS
    }
}

/// Construit un contexte d'enveloppe de test deterministe.
#[cfg(test)]
pub(crate) fn test_meta() -> wt_core::events::EnvelopeMeta {
    use wt_core::{Backend, DecoyRef, Environment, Source, Transport};
    wt_core::events::EnvelopeMeta {
        decoy: DecoyRef {
            id: "apache-2.4.49".to_owned(),
            instance_id: "01900000-0000-7000-8000-0000000000bb".to_owned(),
        },
        environment: Environment {
            backend: Backend::PodmanContainer,
            profile_id: "http-cleartext-apache-2-4-49-lab".to_owned(),
            profile_digest: "a".repeat(64),
        },
        source: Source {
            ip: "127.0.0.1".to_owned(),
            port: 40000,
            transport: Transport::Tcp,
            established: true,
        },
        session: None,
    }
}

/// Version de WT-R-0001 livree dans le depot, pour que les tests du sink suivent
/// son evolution.
#[cfg(test)]
pub(crate) fn shipped_rule_version() -> String {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/WT-R-0001/rule.json");
    let value = crate::schema::read_bounded_json(&path, "regle").expect("regle lisible");
    value["manifest"]["version"]
        .as_str()
        .expect("version de regle")
        .to_owned()
}

/// Scelle des evenements de test dans une chaine (`wt.http.unmatched` ou
/// `input.error`) pour alimenter le sink.
#[cfg(test)]
pub(crate) fn seal_test_events(count: usize, stream_id: &str) -> Vec<String> {
    use wt_core::{
        EventChain, InputErrorCode, PendingEvent, RuleEventEmission, RuleRef, SeededUuidV7,
    };

    use crate::clock::FixedClock;

    let clock = FixedClock {
        epoch_micros: 1_798_761_600_000_000,
        monotonic_ms: 10,
    };
    let mut chain = EventChain::new(stream_id);
    let mut ids = SeededUuidV7::from_seed([5u8; 32]);
    let meta = test_meta();
    let mut lines = Vec::new();
    for index in 0..count {
        let pending = if index % 2 == 0 {
            let emission = RuleEventEmission {
                id: "EV-004".to_owned(),
                event_type: "wt.http.unmatched".to_owned(),
                category: wt_core::EventCategory::Probe,
                severity: wt_core::Severity::Low,
                attack: Vec::new(),
                fields: Vec::new(),
            };
            PendingEvent::rule_event(
                RuleRef {
                    id: "WT-R-0001".to_owned(),
                    version: shipped_rule_version(),
                },
                &emission,
                None,
            )
        } else {
            PendingEvent::input_error(
                Some(RuleRef {
                    id: "WT-R-0001".to_owned(),
                    version: shipped_rule_version(),
                }),
                InputErrorCode::UnsupportedMethod,
                None,
            )
        };
        let sealed = chain
            .seal(
                &pending,
                &meta,
                1_798_761_600_000_000,
                &clock,
                &mut ids,
                16_384,
            )
            .unwrap();
        lines.push(sealed.line);
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use wt_core::RuleRef;

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    fn schema_set() -> SchemaSet {
        SchemaSet::load(&repo_root().join("schema")).unwrap()
    }

    fn setup(name: &str) -> (SinkStore, PathBuf) {
        let schema = schema_set();
        let rules = load_rules(&repo_root().join("rules"), &schema).unwrap();
        let path = std::env::temp_dir().join(format!(
            "wt-sink-store-{}-{name}/events.ndjson",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(path.parent().unwrap());
        let store = SinkStore::open(path.clone(), schema, rules).unwrap();
        (store, path)
    }

    fn body_of(lines: &[String]) -> Vec<u8> {
        let mut body = Vec::new();
        for line in lines {
            body.extend_from_slice(line.as_bytes());
            body.push(b'\n');
        }
        body
    }

    fn tamper(line: &str, mutate: impl FnOnce(&mut EventEnvelope)) -> String {
        let mut envelope: EventEnvelope = serde_json::from_str(line).unwrap();
        mutate(&mut envelope);
        let digest = envelope_hash(&envelope).unwrap();
        envelope.integrity.hash = hex_lower(&digest);
        serde_json::to_string(&envelope).unwrap()
    }

    #[test]
    fn store_error_exposes_status_code_and_display() {
        let bad = StoreError::BadRequest("lot vide");
        assert_eq!(bad.status(), 400);
        assert_eq!(bad.code(), "lot vide");
        assert_eq!(bad.to_string(), "lot vide");

        let large = StoreError::TooLarge("lot trop grand");
        assert_eq!(large.status(), 413);
        assert_eq!(large.code(), "lot trop grand");
        assert_eq!(large.to_string(), "lot trop grand");

        let io = StoreError::Io("disque plein".to_owned());
        assert_eq!(io.status(), 500);
        assert_eq!(io.code(), "io_error");
        assert_eq!(io.to_string(), "erreur d'E/S du sink: disque plein");
    }

    #[test]
    fn close_propagates_sync_failure() {
        let (mut store, path) = setup("closefail");
        #[cfg(unix)]
        {
            store.file = File::open("/dev/null").unwrap();
        }
        #[cfg(windows)]
        {
            store.file = File::open(&path).unwrap();
        }
        assert!(store.close().is_err());
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn counters_and_batch_capacity_are_exact() {
        assert_eq!(SinkStore::max_batch_events(), MAX_BATCH_EVENTS);
        let (mut store, path) = setup("counters");
        assert_eq!(store.streams_count(), 0);
        assert_eq!(store.accepted_events(), 0);
        let stream_a = "01900000-0000-7000-8000-000000000110";
        let stream_b = "01900000-0000-7000-8000-000000000111";
        let first = seal_test_events(1, stream_a);
        let second = seal_test_events(1, stream_b);
        let alternate = seal_test_events(2, stream_b);
        let alternate_id: String = serde_json::from_str::<EventEnvelope>(&alternate[1])
            .unwrap()
            .event_id;
        let distinct = tamper(&second[0], |env| {
            env.event_id = alternate_id;
        });
        store.ingest_batch(&body_of(&first)).unwrap();
        assert_eq!(store.streams_count(), 1);
        assert_eq!(store.accepted_events(), 1);
        store.ingest_batch(&body_of(&[distinct])).unwrap();
        assert_eq!(store.streams_count(), 2);
        assert_eq!(store.accepted_events(), 2);
        store.close().unwrap();
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn input_error_without_rule_is_accepted() {
        use crate::clock::FixedClock;
        use wt_core::{EventChain, InputErrorCode, PendingEvent, SeededUuidV7};

        let (mut store, path) = setup("input-error-no-rule");
        let clock = FixedClock {
            epoch_micros: 1_798_761_600_000_000,
            monotonic_ms: 10,
        };
        let mut chain = EventChain::new("01900000-0000-7000-8000-000000000113");
        let mut ids = SeededUuidV7::from_seed([6u8; 32]);
        let pending = PendingEvent::input_error(None, InputErrorCode::UnsupportedMethod, None);
        let sealed = chain
            .seal(
                &pending,
                &test_meta(),
                1_798_761_600_000_000,
                &clock,
                &mut ids,
                16_384,
            )
            .unwrap();
        let accepted = store.ingest_batch(&body_of(&[sealed.line])).unwrap();
        assert_eq!(accepted.new_events, 1);
        assert_eq!(accepted.ack.through_seq, 1);
        store.close().unwrap();
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn exact_body_and_event_count_limits_are_inclusive() {
        let (mut store, path) = setup("exact-limits");
        let mut max_body = vec![b'a'; MAX_BATCH_BODY_BYTES - 1];
        max_body.push(b'\n');
        assert_eq!(max_body.len(), MAX_BATCH_BODY_BYTES);
        assert_eq!(
            store.ingest_batch(&max_body).unwrap_err(),
            StoreError::BadRequest("schema ou registre invalide")
        );
        let max_events = "x\n".repeat(MAX_BATCH_EVENTS);
        assert_eq!(
            store.ingest_batch(max_events.as_bytes()).unwrap_err(),
            StoreError::BadRequest("schema ou registre invalide")
        );
        assert_eq!(store.accepted_events(), 0);
        assert_eq!(fs::metadata(&path).unwrap().len(), 0);
        store.close().unwrap();
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn same_event_id_with_divergent_hash_is_refused() {
        let (mut store, path) = setup("divergent-hash");
        let stream = "01900000-0000-7000-8000-000000000112";
        let lines = seal_test_events(1, stream);
        store.ingest_batch(&body_of(&lines)).unwrap();
        let same_id_new_hash = tamper(&lines[0], |env| {
            env.source.port = env.source.port.saturating_add(1);
        });
        assert_eq!(
            store
                .ingest_batch(&body_of(&[same_id_new_hash]))
                .unwrap_err(),
            StoreError::BadRequest("evenement deja acquitte divergent")
        );
        assert_eq!(store.accepted_events(), 1);
        store.close().unwrap();
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn accept_batch_then_dedup_and_file_durable() {
        let (mut store, path) = setup("basic");
        let lines = seal_test_events(2, "01900000-0000-7000-8000-000000000101");
        let body = body_of(&lines);
        let accepted = store.ingest_batch(&body).unwrap();
        assert_eq!(accepted.new_events, 2);
        assert_eq!(accepted.ack.schema_version, "wt.sink.ack/0.1");
        assert_eq!(accepted.ack.through_seq, 2);
        assert_eq!(accepted.ack.accepted, 2);
        assert_eq!(
            accepted.ack.stream_id,
            "01900000-0000-7000-8000-000000000101"
        );
        let on_disk = fs::read_to_string(&path).unwrap();
        assert_eq!(on_disk, String::from_utf8(body.clone()).unwrap());
        let len_before = fs::metadata(&path).unwrap().len();
        // Rejeu identique : idempotent, aucune reecriture.
        let duplicate = store.ingest_batch(&body).unwrap();
        assert_eq!(duplicate.new_events, 0);
        assert_eq!(duplicate.ack.through_seq, 2);
        assert_eq!(duplicate.ack.accepted, 0);
        assert_eq!(fs::metadata(&path).unwrap().len(), len_before);
        store.close().unwrap();
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn mixed_duplicate_prefix_and_new_tail_is_accepted() {
        let (mut store, path) = setup("mixed");
        let stream = "01900000-0000-7000-8000-000000000102";
        let lines = seal_test_events(3, stream);
        let first = store.ingest_batch(&body_of(&lines[..2])).unwrap();
        assert_eq!(first.ack.through_seq, 2);
        let mixed = store.ingest_batch(&body_of(&lines)).unwrap();
        assert_eq!(mixed.new_events, 1);
        assert_eq!(mixed.ack.through_seq, 3);
        assert_eq!(mixed.ack.accepted, 1);
        assert_eq!(store.accepted_events(), 3);
        assert_eq!(store.streams_count(), 1);
        store.close().unwrap();
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn gaps_bad_prev_hash_and_divergent_duplicates_are_refused_without_write() {
        let (mut store, path) = setup("errors");
        let stream = "01900000-0000-7000-8000-000000000103";
        let lines = seal_test_events(3, stream);
        let err = store.ingest_batch(&body_of(&lines[1..2])).unwrap_err();
        assert_eq!(err, StoreError::BadRequest("sequence non consecutive"));
        assert_eq!(err.status(), 400);
        assert_eq!(fs::metadata(&path).unwrap().len(), 0);

        let mut bad_prev = serde_json::from_str::<EventEnvelope>(&lines[0]).unwrap();
        bad_prev.integrity.prev_hash = "f".repeat(64);
        let digest = envelope_hash(&bad_prev).unwrap();
        bad_prev.integrity.hash = hex_lower(&digest);
        let bad_line = serde_json::to_string(&bad_prev).unwrap();
        let err = store.ingest_batch(&body_of(&[bad_line])).unwrap_err();
        assert_eq!(err, StoreError::BadRequest("prev_hash incoherent"));
        assert_eq!(fs::metadata(&path).unwrap().len(), 0);

        let tampered = tamper(&lines[0], |env| {
            env.event_id = "01900000-0000-7000-8000-000000000999".to_owned();
        });
        // hash recalcule mais chainage coherent : accepte en sequence 1
        assert!(
            store
                .ingest_batch(&body_of(std::slice::from_ref(&tampered)))
                .is_ok()
        );
        // meme sequence 1 avec un autre contenu => divergent
        let divergent = tamper(&lines[0], |env| {
            env.event_id = "01900000-0000-7000-8000-000000000998".to_owned();
        });
        let err = store.ingest_batch(&body_of(&[divergent])).unwrap_err();
        assert_eq!(
            err,
            StoreError::BadRequest("evenement deja acquitte divergent")
        );
        // rejeu du tampered : accepte (dedup)
        let replay = store.ingest_batch(&body_of(&[tampered])).unwrap();
        assert_eq!(replay.new_events, 0);
        store.close().unwrap();
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn hash_tamper_rule_unknown_schema_and_multi_stream_rejected() {
        let (mut store, path) = setup("validate");
        let stream = "01900000-0000-7000-8000-000000000104";
        let lines = seal_test_events(2, stream);

        // hash non recalcule
        let mut envelope: EventEnvelope = serde_json::from_str(&lines[0]).unwrap();
        envelope.integrity.hash = "0".repeat(64);
        let bad_hash = serde_json::to_string(&envelope).unwrap();
        assert_eq!(
            store.ingest_batch(&body_of(&[bad_hash])).unwrap_err(),
            StoreError::BadRequest("hash d'enveloppe incoherent")
        );

        // regle inconnue
        let unknown_rule = tamper(&lines[0], |env| {
            env.rule = Some(RuleRef {
                id: "WT-R-9999".to_owned(),
                version: shipped_rule_version(),
            });
        });
        assert_eq!(
            store.ingest_batch(&body_of(&[unknown_rule])).unwrap_err(),
            StoreError::BadRequest("regle inconnue")
        );

        // schema invalide
        assert_eq!(
            store
                .ingest_batch(b"{\"schema_version\":\"wt.event/0.1\"}\n")
                .unwrap_err(),
            StoreError::BadRequest("schema ou registre invalide")
        );

        // lot multi-flux
        let other_lines = seal_test_events(1, "01900000-0000-7000-8000-000000000105");
        let mixed = format!("{}\n{}\n", lines[0], other_lines[0]);
        assert_eq!(
            store.ingest_batch(mixed.as_bytes()).unwrap_err(),
            StoreError::BadRequest("lot multi-flux")
        );
        assert_eq!(store.accepted_events(), 0);
        assert_eq!(fs::metadata(&path).unwrap().len(), 0);
        store.close().unwrap();
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn framing_limits_and_event_id_uniqueness() {
        let (mut store, path) = setup("framing");
        assert_eq!(
            store.ingest_batch(b"").unwrap_err(),
            StoreError::BadRequest("lot vide")
        );
        assert_eq!(
            store.ingest_batch(b"{}\n").unwrap_err(),
            StoreError::BadRequest("schema ou registre invalide")
        );
        assert_eq!(
            store.ingest_batch(b"x").unwrap_err(),
            StoreError::BadRequest("lot sans saut de ligne final")
        );
        assert_eq!(
            store.ingest_batch(b"\n").unwrap_err(),
            StoreError::BadRequest("lot vide")
        );
        assert_eq!(
            store.ingest_batch(b"\n\n").unwrap_err(),
            StoreError::BadRequest("ligne vide dans le lot")
        );
        assert_eq!(
            store.ingest_batch(b"a\rb\n").unwrap_err(),
            StoreError::BadRequest("retour chariot interdit")
        );
        assert_eq!(
            store.ingest_batch(b"\xff\n").unwrap_err(),
            StoreError::BadRequest("utf8 invalide")
        );
        let big = vec![b'a'; MAX_BATCH_BODY_BYTES + 1];
        assert_eq!(
            store.ingest_batch(&big).unwrap_err(),
            StoreError::TooLarge("lot trop grand")
        );
        // event_id deja vu sur un autre flux => refuse
        let stream_a = "01900000-0000-7000-8000-000000000106";
        let stream_b = "01900000-0000-7000-8000-000000000107";
        let a = seal_test_events(1, stream_a);
        store.ingest_batch(&body_of(&a)).unwrap();
        let env_a: EventEnvelope = serde_json::from_str(&a[0]).unwrap();
        let b = seal_test_events(1, stream_b);
        let duplicated_id = tamper(&b[0], |env| {
            env.event_id = env_a.event_id.clone();
            env.integrity.stream_id = stream_b.to_owned();
        });
        assert_eq!(
            store.ingest_batch(&body_of(&[duplicated_id])).unwrap_err(),
            StoreError::BadRequest("event_id duplique")
        );
        // trop d'evenements (le controle de cardinalite precede la validation)
        let many = "x\n".repeat(MAX_BATCH_EVENTS + 1);
        let err = store.ingest_batch(many.as_bytes()).unwrap_err();
        assert!(matches!(err, StoreError::TooLarge(_)));
        store.close().unwrap();
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn recovery_rebuilds_state_and_rejects_corruption() {
        let schema = schema_set();
        let rules = load_rules(&repo_root().join("rules"), &schema).unwrap();
        let dir = std::env::temp_dir().join(format!("wt-sink-recover-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("events.ndjson");
        let stream = "01900000-0000-7000-8000-000000000109";
        let lines = seal_test_events(2, stream);
        {
            let mut store = SinkStore::open(path.clone(), schema_set(), rules.clone()).unwrap();
            store.ingest_batch(&body_of(&lines)).unwrap();
            store.close().unwrap();
        }
        // Nouvelle ouverture : etat reconstruit, dedup toujours active.
        {
            let mut store = SinkStore::open(path.clone(), schema_set(), rules.clone()).unwrap();
            assert_eq!(store.accepted_events(), 2);
            assert_eq!(store.streams_count(), 1);
            let replay = store.ingest_batch(&body_of(&lines)).unwrap();
            assert_eq!(replay.new_events, 0);
            assert_eq!(replay.ack.through_seq, 2);
            store.close().unwrap();
        }
        // Ligne finale tronquee => refus au demarrage.
        let corrupt = dir.join("corrupt.ndjson");
        fs::write(&corrupt, &lines[0]).unwrap();
        let err = SinkStore::open(corrupt, schema_set(), rules.clone())
            .err()
            .expect("corruption detectee");
        assert!(err.message.contains("corrompu"));
        // Ligne vide et retour chariot isole => refus explicite de recuperation.
        let empty = dir.join("empty.ndjson");
        fs::write(&empty, "\n").unwrap();
        let err = SinkStore::open(empty, schema_set(), rules.clone())
            .err()
            .expect("ligne vide detectee");
        assert!(err.message.contains("ligne vide ou retour chariot isole"));
        let lone_cr = dir.join("lone-cr.ndjson");
        fs::write(&lone_cr, "a\rb\n").unwrap();
        let err = SinkStore::open(lone_cr, schema, rules)
            .err()
            .expect("retour chariot isole detecte");
        assert!(err.message.contains("ligne vide ou retour chariot isole"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_rules_rejects_bad_directory() {
        let schema = schema_set();
        assert!(load_rules(&repo_root().join("rules/WT-R-0001/rule.json"), &schema).is_err());
        let empty =
            std::env::temp_dir().join(format!("wt-sink-rules-empty-{}", std::process::id()));
        let _ = fs::remove_dir_all(&empty);
        fs::create_dir_all(&empty).unwrap();
        assert!(load_rules(&empty, &schema).is_err());
        let _ = fs::remove_dir_all(&empty);
    }

    const STREAM_V2: &str = "01900000-0000-7000-8000-0000000000c2";

    /// Scelle des erreurs d'entree 0.2 d'une meme session, une par rang donne.
    fn seal_v2_events(requests: &[(u64, &str)]) -> Vec<String> {
        let requests: Vec<_> = requests
            .iter()
            .map(|&(index, ip)| (index, ip, 40_000, 1_798_761_500_000_000))
            .collect();
        seal_v2_session(&requests)
    }

    fn seal_v2_session(requests: &[(u64, &str, u16, u64)]) -> Vec<String> {
        use wt_core::{
            DefenseClassification, EventChain, InputErrorCode, PendingEvent, Salts, SeededUuidV7,
            SessionMeta,
        };

        let clock = crate::clock::FixedClock {
            epoch_micros: 1_798_761_600_000_000,
            monotonic_ms: 10,
        };
        let mut chain = EventChain::new(STREAM_V2);
        let mut ids = SeededUuidV7::from_seed([6u8; 32]);
        requests
            .iter()
            .map(|&(request_index, ip, port, accepted_micros)| {
                let mut meta = test_meta();
                meta.source.ip = ip.to_owned();
                meta.source.port = port;
                meta.session = Some(SessionMeta {
                    session_id: "01900000-0000-7000-8000-000000000001".to_owned(),
                    accepted_micros,
                    request_index,
                });
                let salts = Salts {
                    source: [1; 32],
                    capture: [2; 32],
                };
                chain
                    .seal_v2(
                        &PendingEvent::input_error(None, InputErrorCode::MalformedRequest, None),
                        &meta,
                        DefenseClassification::NotEligible,
                        &salts,
                        1_798_761_600_000_000,
                        &clock,
                        &mut ids,
                        16_384,
                    )
                    .unwrap()
                    .line
            })
            .collect()
    }

    #[test]
    fn v2_session_is_accepted_and_survives_recovery() {
        let (mut store, path) = setup("v2-session");
        // Deux evenements d'une meme requete partagent son rang.
        let lines = seal_v2_events(&[(1, "127.0.0.1"), (1, "127.0.0.1"), (2, "127.0.0.1")]);
        assert_eq!(store.ingest_batch(&body_of(&lines)).unwrap().new_events, 3);
        drop(store);
        let rules = load_rules(&repo_root().join("rules"), &schema_set()).unwrap();
        let reopened = SinkStore::open(path, schema_set(), rules).unwrap();
        assert_eq!(reopened.accepted_events(), 3);
    }

    #[test]
    fn v2_incoherent_session_is_refused() {
        for (name, requests) in [
            ("backwards", [(2, "127.0.0.1"), (1, "127.0.0.1")]),
            ("source", [(1, "127.0.0.1"), (2, "127.0.0.2")]),
        ] {
            let (mut store, _path) = setup(&format!("v2-session-{name}"));
            let lines = seal_v2_events(&requests);
            assert_eq!(
                store.ingest_batch(&body_of(&lines)),
                Err(StoreError::BadRequest("session incoherente")),
                "{name}"
            );
            assert_eq!(store.accepted_events(), 0);
        }
    }

    #[test]
    fn v2_session_keeps_its_port_and_accept_time() {
        let first = (1, "127.0.0.1", 40_000, 1_798_761_500_000_000);
        for (name, second) in [
            ("port", (2, "127.0.0.1", 40_001, 1_798_761_500_000_000)),
            ("accept", (2, "127.0.0.1", 40_000, 1_798_761_500_000_001)),
        ] {
            let (mut store, _path) = setup(&format!("v2-session-{name}"));
            assert_eq!(
                store.ingest_batch(&body_of(&seal_v2_session(&[first, second]))),
                Err(StoreError::BadRequest("session incoherente")),
                "{name}"
            );
        }
    }

    #[test]
    fn v2_tampering_is_refused() {
        let (mut store, _path) = setup("v2-tamper");
        let lines = seal_v2_events(&[(1, "127.0.0.1")]);
        let altered = vec![lines[0].replace("\"ip\":\"127.0.0.1\"", "\"ip\":\"127.0.0.9\"")];
        assert_eq!(
            store.ingest_batch(&body_of(&altered)),
            Err(StoreError::BadRequest("engagement de section incoherent"))
        );
        let classified = vec![lines[0].replace("not_eligible", "exploit_attempt")];
        assert_eq!(
            store.ingest_batch(&body_of(&classified)),
            Err(StoreError::BadRequest("schema ou registre invalide"))
        );
    }

    #[test]
    fn a_continuous_chain_cannot_change_version() {
        use wt_core::{
            DefenseClassification, EventChain, InputErrorCode, PendingEvent, Salts, SeededUuidV7,
            SessionMeta,
        };

        let clock = crate::clock::FixedClock {
            epoch_micros: 1_798_761_600_000_000,
            monotonic_ms: 10,
        };
        let mut chain = EventChain::new(STREAM_V2);
        let mut ids = SeededUuidV7::from_seed([6u8; 32]);
        let mut meta = test_meta();
        let pending = PendingEvent::input_error(None, InputErrorCode::MalformedRequest, None);
        let first = chain
            .seal(&pending, &meta, 0, &clock, &mut ids, 16_384)
            .unwrap();
        meta.session = Some(SessionMeta {
            session_id: "01900000-0000-7000-8000-000000000001".to_owned(),
            accepted_micros: 1_798_761_500_000_000,
            request_index: 1,
        });
        let salts = Salts {
            source: [1; 32],
            capture: [2; 32],
        };
        let second = chain
            .seal_v2(
                &pending,
                &meta,
                DefenseClassification::NotEligible,
                &salts,
                1_798_761_600_000_000,
                &clock,
                &mut ids,
                16_384,
            )
            .unwrap();
        let (mut store, _path) = setup("v2-mixed");
        assert_eq!(
            store.ingest_batch(&body_of(&[first.line, second.line])),
            Err(StoreError::BadRequest(
                "versions d'enveloppe melangees dans un flux"
            ))
        );
        assert_eq!(store.accepted_events(), 0);
    }

    #[test]
    fn v2_events_of_one_request_share_their_time() {
        let lines = seal_v2_events(&[(1, "127.0.0.1"), (1, "127.0.0.1")]);
        let (store, _path) = setup("v2-same-rank");
        let mut state = StreamState::default();
        let first = store.validate_envelope(&lines[0]).unwrap();
        state.admit(&first).unwrap();
        let mut later = store.validate_envelope(&lines[1]).unwrap();
        later.value["occurred_at"] = Value::from("2027-01-01T00:00:50.000000Z");
        assert_eq!(state.admit(&later), Err("session incoherente"));
    }
}
