//! Configuration CLI des deux binaires (analyse manuelle stricte, sans clap).
//!
//! Toute option inconnue, dupliquee, manquante ou invalide est refusee avant
//! toute ouverture de socket ou de fichier.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use wt_core::{EVENT_SCHEMA_VERSION, EVENT_SCHEMA_VERSION_V2};

use crate::admission::ConnectionLimits;
use crate::engine::EventVersion;
use crate::entropy::parse_seed_hex;
use crate::error::{EngineError, Result};

/// Capacite par defaut du spool en octets (64 Mio).
pub const DEFAULT_SPOOL_BYTES: u64 = 67_108_864;
/// Capacite par defaut du spool en evenements.
pub const DEFAULT_SPOOL_EVENTS: u64 = 100_000;
/// Reserve par defaut pour erreurs terminales en octets (1 Mio).
pub const DEFAULT_RESERVE_BYTES: u64 = 1_048_576;
/// Reserve par defaut pour erreurs terminales en evenements.
pub const DEFAULT_RESERVE_EVENTS: u64 = 64;
/// Delai de reprise par defaut avant purge des evenements acquittes (30 s).
pub const DEFAULT_REPLAY_RETENTION_MS: u64 = 30_000;
/// Delai de reprise maximal configurable (1 h).
pub const MAX_REPLAY_RETENTION_MS: u64 = 3_600_000;
/// Nombre de threads worker tokio par defaut.
pub const DEFAULT_WORKER_THREADS: usize = 2;
/// Borne haute des threads worker tokio.
pub const MAX_WORKER_THREADS: usize = 8;

/// Connexions simultanees par defaut, toutes sources confondues.
pub const DEFAULT_MAX_CONNECTIONS: usize = 128;
/// Borne haute des connexions simultanees (budget memoire et descripteurs).
pub const MAX_MAX_CONNECTIONS: usize = 1_024;
/// Connexions simultanees par defaut pour une meme source.
pub const DEFAULT_MAX_CONNECTIONS_PER_SOURCE: usize = 16;
/// Delai par defaut de reception d'une requete entiere (10 s).
pub const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 10_000;
/// Delai par defaut d'envoi d'une reponse (5 s).
pub const DEFAULT_WRITE_TIMEOUT_MS: u64 = 5_000;
/// Borne haute des delais de requete et d'ecriture (60 s).
pub const MAX_IO_TIMEOUT_MS: u64 = 60_000;

/// Configuration du leurre `winnietrap-decoy`.
#[derive(Debug, Clone)]
pub struct DecoyConfig {
    /// Repertoire de regle contenant `rule.json`.
    pub rule_dir: PathBuf,
    /// Repertoire de leurre contenant `profile.json`.
    pub decoy_dir: PathBuf,
    /// Racine du repertoire `schema/`.
    pub schema_root: PathBuf,
    /// Adresse d'ecoute `ip:port`.
    pub listen: SocketAddr,
    /// Repertoire du spool durable.
    pub spool_dir: PathBuf,
    /// Chemin de la socket Unix du sink.
    pub sink_socket: PathBuf,
    /// Graine de 32 octets (64 hex minuscules).
    pub seed: [u8; 32],
    /// Capacite du spool en octets.
    pub spool_bytes: u64,
    /// Capacite du spool en evenements.
    pub spool_events: u64,
    /// Reserve pour erreurs terminales en octets.
    pub reserve_bytes: u64,
    /// Reserve pour erreurs terminales en evenements.
    pub reserve_events: u64,
    /// Delai de reprise avant purge des acquittes (ms).
    pub replay_retention_ms: u64,
    /// Threads worker tokio.
    pub worker_threads: usize,
    /// Bornes appliquees aux connexions entrantes.
    pub connections: ConnectionLimits,
    /// Version d'enveloppe emise (`wt.event/0.2` par defaut).
    pub event_version: EventVersion,
}

/// Configuration du sink de test `wt-test-sink`.
#[derive(Debug, Clone)]
pub struct SinkConfig {
    /// Chemin de la socket Unix d'ingestion.
    pub socket: PathBuf,
    /// Fichier NDJSON de sortie.
    pub ndjson: PathBuf,
    /// Adresse d'ecoute de l'interface de sante (lecture seule).
    pub test_listen: SocketAddr,
    /// Racine du repertoire `schema/`.
    pub schema_root: PathBuf,
    /// Repertoire des regles.
    pub rules_dir: PathBuf,
}

const DECOY_REQUIRED: [&str; 7] = [
    "--rule",
    "--decoy",
    "--schema",
    "--listen",
    "--spool-dir",
    "--sink-socket",
    "--seed",
];
const DECOY_OPTIONAL: [&str; 11] = [
    "--event-version",
    "--spool-bytes",
    "--spool-events",
    "--spool-reserve-bytes",
    "--spool-reserve-events",
    "--replay-retention-ms",
    "--worker-threads",
    "--max-connections",
    "--max-connections-per-source",
    "--request-timeout-ms",
    "--write-timeout-ms",
];
const SINK_REQUIRED: [&str; 5] = [
    "--socket",
    "--ndjson",
    "--test-listen",
    "--schema",
    "--rules",
];

fn parse_flags(args: &[String]) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    let mut index = 0usize;
    while index < args.len() {
        let Some(arg) = args.get(index) else {
            break;
        };
        if !arg.starts_with("--") || arg == "--" {
            return Err(EngineError::new(
                "cli",
                format!("argument inattendu (option --nom valeur attendue): {arg}"),
            ));
        }
        let (name, value) = if let Some((left, right)) = arg.split_once('=') {
            (left.to_owned(), right.to_owned())
        } else {
            let next_index = index.saturating_add(1);
            let Some(value) = args.get(next_index) else {
                return Err(EngineError::new(
                    "cli",
                    format!("valeur manquante pour {arg}"),
                ));
            };
            index = next_index;
            (arg.clone(), value.clone())
        };
        if name.len() <= 2 {
            return Err(EngineError::new("cli", format!("option invalide: {name}")));
        }
        if map.insert(name.clone(), value).is_some() {
            return Err(EngineError::new("cli", format!("option dupliquee: {name}")));
        }
        index = index.saturating_add(1);
    }
    Ok(map)
}

fn reject_unknown(map: &BTreeMap<String, String>, allowed: &[&str]) -> Result<()> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(EngineError::new("cli", format!("option inconnue: {key}")));
        }
    }
    Ok(())
}

fn require(map: &mut BTreeMap<String, String>, key: &str) -> Result<String> {
    map.remove(key)
        .ok_or_else(|| EngineError::new("cli", format!("option requise manquante: {key} <valeur>")))
}

fn parse_path(value: String, key: &str) -> Result<PathBuf> {
    if value.is_empty() {
        return Err(EngineError::new(
            "cli",
            format!("{key}: chemin vide interdit"),
        ));
    }
    if value.contains('\0') {
        return Err(EngineError::new(
            "cli",
            format!("{key}: caractere NUL interdit dans un chemin"),
        ));
    }
    Ok(PathBuf::from(value))
}

fn parse_socket_addr(value: &str, key: &str) -> Result<SocketAddr> {
    SocketAddr::from_str(value)
        .map_err(|error| EngineError::new("cli", format!("{key}: adresse invalide: {error}")))
}

fn parse_u64(value: &str, key: &str) -> Result<u64> {
    value
        .parse::<u64>()
        .map_err(|error| EngineError::new("cli", format!("{key}: entier invalide: {error}")))
}

fn optional_u64(map: &mut BTreeMap<String, String>, key: &str, default: u64) -> Result<u64> {
    match map.remove(key) {
        Some(value) => parse_u64(&value, key),
        None => Ok(default),
    }
}

fn bounded_usize(
    map: &mut BTreeMap<String, String>,
    key: &str,
    default: usize,
    min: usize,
    max: usize,
) -> Result<usize> {
    let value = match map.remove(key) {
        Some(raw) => usize::try_from(parse_u64(&raw, key)?).unwrap_or(usize::MAX),
        None => default,
    };
    if !(min..=max).contains(&value) {
        return Err(EngineError::new(
            "cli",
            format!("{key} doit etre dans {min}..={max}"),
        ));
    }
    Ok(value)
}

fn io_timeout(map: &mut BTreeMap<String, String>, key: &str, default: u64) -> Result<Duration> {
    let value = optional_u64(map, key, default)?;
    if !(1..=MAX_IO_TIMEOUT_MS).contains(&value) {
        return Err(EngineError::new(
            "cli",
            format!("{key} doit etre dans 1..={MAX_IO_TIMEOUT_MS}"),
        ));
    }
    Ok(Duration::from_millis(value))
}

fn connection_limits(map: &mut BTreeMap<String, String>) -> Result<ConnectionLimits> {
    let max_connections = bounded_usize(
        map,
        "--max-connections",
        DEFAULT_MAX_CONNECTIONS,
        2,
        MAX_MAX_CONNECTIONS,
    )?;
    // Strictement inferieur au plafond global : une source seule ne doit
    // jamais pouvoir occuper toutes les places.
    let max_connections_per_source = bounded_usize(
        map,
        "--max-connections-per-source",
        DEFAULT_MAX_CONNECTIONS_PER_SOURCE,
        1,
        max_connections.saturating_sub(1),
    )?;
    Ok(ConnectionLimits {
        max_connections,
        max_connections_per_source,
        request_timeout: io_timeout(map, "--request-timeout-ms", DEFAULT_REQUEST_TIMEOUT_MS)?,
        write_timeout: io_timeout(map, "--write-timeout-ms", DEFAULT_WRITE_TIMEOUT_MS)?,
    })
}

/// Absente, la version est la 0.2 : la 0.1 doit etre demandee, pour le banc
/// d'essai seulement.
fn event_version(value: Option<String>) -> Result<EventVersion> {
    match value.as_deref() {
        None | Some(EVENT_SCHEMA_VERSION_V2) => Ok(EventVersion::V02),
        Some(EVENT_SCHEMA_VERSION) => Ok(EventVersion::V01),
        Some(_) => Err(EngineError::new(
            "cli",
            format!("--event-version: {EVENT_SCHEMA_VERSION} ou {EVENT_SCHEMA_VERSION_V2}"),
        )),
    }
}

impl DecoyConfig {
    /// Analyse les arguments du leurre.
    pub fn from_args(args: &[String]) -> Result<Self> {
        let mut map = parse_flags(args)?;
        let mut allowed: Vec<&str> = DECOY_REQUIRED.to_vec();
        allowed.extend(DECOY_OPTIONAL);
        reject_unknown(&map, &allowed)?;
        let rule_dir = parse_path(require(&mut map, "--rule")?, "--rule")?;
        let decoy_dir = parse_path(require(&mut map, "--decoy")?, "--decoy")?;
        let schema_root = parse_path(require(&mut map, "--schema")?, "--schema")?;
        let listen_raw = require(&mut map, "--listen")?;
        let listen = parse_socket_addr(&listen_raw, "--listen")?;
        let spool_dir = parse_path(require(&mut map, "--spool-dir")?, "--spool-dir")?;
        let sink_socket_raw = require(&mut map, "--sink-socket")?;
        if sink_socket_raw.is_empty() || sink_socket_raw.contains('\0') {
            return Err(EngineError::new(
                "cli",
                "--sink-socket: chemin vide ou invalide",
            ));
        }
        let sink_socket = PathBuf::from(sink_socket_raw);
        let seed_raw = require(&mut map, "--seed")?;
        let seed = parse_seed_hex(&seed_raw)?;
        let spool_bytes = optional_u64(&mut map, "--spool-bytes", DEFAULT_SPOOL_BYTES)?;
        let spool_events = optional_u64(&mut map, "--spool-events", DEFAULT_SPOOL_EVENTS)?;
        let reserve_bytes = optional_u64(&mut map, "--spool-reserve-bytes", DEFAULT_RESERVE_BYTES)?;
        let reserve_events =
            optional_u64(&mut map, "--spool-reserve-events", DEFAULT_RESERVE_EVENTS)?;
        let replay_retention_ms = optional_u64(
            &mut map,
            "--replay-retention-ms",
            DEFAULT_REPLAY_RETENTION_MS,
        )?;
        let workers_raw = optional_u64(
            &mut map,
            "--worker-threads",
            u64::try_from(DEFAULT_WORKER_THREADS).unwrap_or(2),
        )?;
        let worker_threads = usize::try_from(workers_raw)
            .map_err(|_| EngineError::new("cli", "--worker-threads: valeur hors bornes (1..=8)"))?;
        if !(1..=MAX_WORKER_THREADS).contains(&worker_threads) {
            return Err(EngineError::new(
                "cli",
                "--worker-threads doit etre dans 1..=8",
            ));
        }
        let connections = connection_limits(&mut map)?;
        let event_version = event_version(map.remove("--event-version"))?;
        if spool_bytes == 0 || spool_events == 0 {
            return Err(EngineError::new(
                "cli",
                "--spool-bytes et --spool-events doivent etre superieurs a 0",
            ));
        }
        if reserve_bytes >= spool_bytes {
            return Err(EngineError::new(
                "cli",
                "--spool-reserve-bytes doit etre strictement inferieur a --spool-bytes",
            ));
        }
        if reserve_events >= spool_events {
            return Err(EngineError::new(
                "cli",
                "--spool-reserve-events doit etre strictement inferieur a --spool-events",
            ));
        }
        if replay_retention_ms > MAX_REPLAY_RETENTION_MS {
            return Err(EngineError::new(
                "cli",
                format!("--replay-retention-ms doit etre <= {MAX_REPLAY_RETENTION_MS}"),
            ));
        }
        Ok(Self {
            rule_dir,
            decoy_dir,
            schema_root,
            listen,
            spool_dir,
            sink_socket,
            seed,
            spool_bytes,
            spool_events,
            reserve_bytes,
            reserve_events,
            replay_retention_ms,
            worker_threads,
            connections,
            event_version,
        })
    }

    /// Capacite effective en octets (hors reserve).
    pub fn normal_capacity_bytes(&self) -> u64 {
        self.spool_bytes.saturating_sub(self.reserve_bytes)
    }

    /// Capacite effective en evenements (hors reserve).
    pub fn normal_capacity_events(&self) -> u64 {
        self.spool_events.saturating_sub(self.reserve_events)
    }
}

impl SinkConfig {
    /// Analyse les arguments du sink de test.
    pub fn from_args(args: &[String]) -> Result<Self> {
        let mut map = parse_flags(args)?;
        reject_unknown(&map, &SINK_REQUIRED)?;
        let socket = parse_path(require(&mut map, "--socket")?, "--socket")?;
        let ndjson = parse_path(require(&mut map, "--ndjson")?, "--ndjson")?;
        let test_listen_raw = require(&mut map, "--test-listen")?;
        let test_listen = parse_socket_addr(&test_listen_raw, "--test-listen")?;
        let schema_root = parse_path(require(&mut map, "--schema")?, "--schema")?;
        let rules_dir = parse_path(require(&mut map, "--rules")?, "--rules")?;
        Ok(Self {
            socket,
            ndjson,
            test_listen,
            schema_root,
            rules_dir,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|value| (*value).to_owned()).collect()
    }

    fn valid_decoy_args() -> Vec<String> {
        args(&[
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
            "/tmp/sink.sock",
            "--seed",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        ])
    }

    fn valid_sink_args() -> Vec<String> {
        args(&[
            "--socket",
            "sink.sock",
            "--ndjson",
            "events.ndjson",
            "--test-listen",
            "127.0.0.1:18080",
            "--schema",
            "schema",
            "--rules",
            "rules",
        ])
    }

    #[test]
    fn decoy_parses_required_options_and_defaults() {
        let config = DecoyConfig::from_args(&valid_decoy_args()).unwrap();
        assert_eq!(config.listen, "127.0.0.1:8080".parse().unwrap());
        assert_eq!(config.spool_bytes, DEFAULT_SPOOL_BYTES);
        assert_eq!(config.spool_events, DEFAULT_SPOOL_EVENTS);
        assert_eq!(config.reserve_bytes, DEFAULT_RESERVE_BYTES);
        assert_eq!(config.reserve_events, DEFAULT_RESERVE_EVENTS);
        assert_eq!(config.replay_retention_ms, DEFAULT_REPLAY_RETENTION_MS);
        assert_eq!(config.worker_threads, DEFAULT_WORKER_THREADS);
        assert_eq!(config.seed[31], 0x1f);
        assert_eq!(config.normal_capacity_bytes(), 67_108_864 - 1_048_576);
        assert_eq!(config.normal_capacity_events(), 100_000 - 64);
    }

    fn with_options(options: &[&str]) -> Result<DecoyConfig> {
        let mut list = valid_decoy_args();
        list.extend(args(options));
        DecoyConfig::from_args(&list)
    }

    #[test]
    fn connection_limits_have_documented_defaults() {
        assert_eq!(
            with_options(&[]).unwrap().connections,
            ConnectionLimits {
                max_connections: 128,
                max_connections_per_source: 16,
                request_timeout: Duration::from_secs(10),
                write_timeout: Duration::from_secs(5),
            }
        );
    }

    #[test]
    fn connection_limits_accept_both_ends_of_their_range() {
        let low = with_options(&[
            "--max-connections=2",
            "--max-connections-per-source=1",
            "--request-timeout-ms=1",
            "--write-timeout-ms=1",
        ])
        .unwrap()
        .connections;
        assert_eq!(low.max_connections, 2);
        assert_eq!(low.max_connections_per_source, 1);
        assert_eq!(low.request_timeout, Duration::from_millis(1));
        assert_eq!(low.write_timeout, Duration::from_millis(1));
        let high = with_options(&[
            "--max-connections=1024",
            "--max-connections-per-source=1023",
            "--request-timeout-ms=60000",
            "--write-timeout-ms=60000",
        ])
        .unwrap()
        .connections;
        assert_eq!(high.max_connections, 1_024);
        assert_eq!(high.max_connections_per_source, 1_023);
        assert_eq!(high.request_timeout, Duration::from_secs(60));
        assert_eq!(high.write_timeout, Duration::from_secs(60));
    }

    #[test]
    fn connection_limits_refuse_values_out_of_range() {
        let cases: [(&[&str], &str); 10] = [
            (
                &["--max-connections=1", "--max-connections-per-source=1"],
                "--max-connections doit",
            ),
            (&["--max-connections=1025"], "--max-connections doit"),
            (&["--max-connections=abc"], "--max-connections: entier"),
            (
                &["--max-connections-per-source=0"],
                "--max-connections-per-source doit etre dans 1..=127",
            ),
            (
                &["--max-connections-per-source=128"],
                "--max-connections-per-source doit",
            ),
            // Le defaut par source ne passe pas sous un plafond global plus bas.
            (
                &["--max-connections=16"],
                "--max-connections-per-source doit etre dans 1..=15",
            ),
            (&["--request-timeout-ms=0"], "--request-timeout-ms doit"),
            (&["--request-timeout-ms=60001"], "--request-timeout-ms doit"),
            (&["--write-timeout-ms=0"], "--write-timeout-ms doit"),
            (&["--write-timeout-ms=60001"], "--write-timeout-ms doit"),
        ];
        for (options, expected) in cases {
            let error = with_options(options).unwrap_err();
            assert!(error.message.contains(expected), "{options:?}: {error}");
        }
    }

    #[test]
    fn decoy_accepts_equals_syntax_and_optional_bounds() {
        let mut list = valid_decoy_args();
        list.push("--spool-bytes=2048".to_owned());
        list.push("--spool-events=10".to_owned());
        list.push("--spool-reserve-bytes=512".to_owned());
        list.push("--spool-reserve-events=2".to_owned());
        list.push("--replay-retention-ms=0".to_owned());
        list.push("--worker-threads=8".to_owned());
        let config = DecoyConfig::from_args(&list).unwrap();
        assert_eq!(config.spool_bytes, 2048);
        assert_eq!(config.spool_events, 10);
        assert_eq!(config.reserve_bytes, 512);
        assert_eq!(config.reserve_events, 2);
        assert_eq!(config.replay_retention_ms, 0);
        assert_eq!(config.worker_threads, 8);
    }

    #[test]
    fn decoy_rejects_missing_required_option() {
        for key in DECOY_REQUIRED {
            let mut list = Vec::new();
            let mut skip = false;
            for arg in valid_decoy_args() {
                if skip {
                    skip = false;
                    continue;
                }
                if arg == key {
                    skip = true;
                    continue;
                }
                list.push(arg);
            }
            let error = DecoyConfig::from_args(&list).unwrap_err();
            assert!(error.message.contains(key), "attendu {key}: {error}");
        }
    }

    #[test]
    fn decoy_rejects_unknown_duplicate_and_bare_arguments() {
        let mut list = valid_decoy_args();
        list.push("--unknown".to_owned());
        list.push("x".to_owned());
        assert!(
            DecoyConfig::from_args(&list)
                .unwrap_err()
                .message
                .contains("inconnue")
        );
        let mut dup = valid_decoy_args();
        dup.push("--seed".to_owned());
        dup.push("0".repeat(64));
        assert!(
            DecoyConfig::from_args(&dup)
                .unwrap_err()
                .message
                .contains("dupliquee")
        );
        let mut bare = valid_decoy_args();
        bare.push("positional".to_owned());
        assert!(DecoyConfig::from_args(&bare).is_err());
        let mut missing = valid_decoy_args();
        missing.push("--worker-threads".to_owned());
        assert!(
            DecoyConfig::from_args(&missing)
                .unwrap_err()
                .message
                .contains("manquante")
        );
    }

    #[test]
    fn bare_double_dash_is_rejected_as_unexpected_argument_even_with_a_follower() {
        let error = DecoyConfig::from_args(&args(&["--", "valeur"])).unwrap_err();
        assert!(
            error.message.contains("inattendu"),
            "message inattendu: {}",
            error.message
        );
    }

    #[test]
    fn decoy_rejects_invalid_values() {
        let mut bad_seed = valid_decoy_args();
        let pos = bad_seed.iter().position(|a| a == "--seed").unwrap();
        bad_seed[pos + 1] = "ABC".to_owned();
        assert!(
            DecoyConfig::from_args(&bad_seed)
                .unwrap_err()
                .message
                .contains("--seed")
        );

        let mut bad_addr = valid_decoy_args();
        let pos = bad_addr.iter().position(|a| a == "--listen").unwrap();
        bad_addr[pos + 1] = "not-an-addr".to_owned();
        assert!(
            DecoyConfig::from_args(&bad_addr)
                .unwrap_err()
                .message
                .contains("--listen")
        );

        let mut zero_bytes = valid_decoy_args();
        zero_bytes.push("--spool-bytes".to_owned());
        zero_bytes.push("0".to_owned());
        assert!(DecoyConfig::from_args(&zero_bytes).is_err());

        let mut workers = valid_decoy_args();
        workers.push("--worker-threads".to_owned());
        workers.push("9".to_owned());
        assert!(
            DecoyConfig::from_args(&workers)
                .unwrap_err()
                .message
                .contains("1..=8")
        );

        let mut reserve = valid_decoy_args();
        reserve.push("--spool-bytes".to_owned());
        reserve.push("1024".to_owned());
        reserve.push("--spool-reserve-bytes".to_owned());
        reserve.push("1024".to_owned());
        assert!(DecoyConfig::from_args(&reserve).is_err());

        let mut retention = valid_decoy_args();
        retention.push("--replay-retention-ms".to_owned());
        retention.push((MAX_REPLAY_RETENTION_MS + 1).to_string());
        assert!(DecoyConfig::from_args(&retention).is_err());

        let mut bad_int = valid_decoy_args();
        bad_int.push("--spool-events".to_owned());
        bad_int.push("abc".to_owned());
        assert!(DecoyConfig::from_args(&bad_int).is_err());
    }

    #[test]
    fn sink_parses_valid_and_rejects_unknown() {
        let config = SinkConfig::from_args(&valid_sink_args()).unwrap();
        assert_eq!(config.test_listen, "127.0.0.1:18080".parse().unwrap());
        let mut bad = valid_sink_args();
        bad.push("--extra".to_owned());
        bad.push("1".to_owned());
        assert!(SinkConfig::from_args(&bad).is_err());
        let mut missing = valid_sink_args();
        missing.truncate(2);
        assert!(SinkConfig::from_args(&missing).is_err());
    }

    #[test]
    fn decoy_rejects_empty_or_nul_sink_socket() {
        let mut empty = valid_decoy_args();
        let pos = empty.iter().position(|a| a == "--sink-socket").unwrap();
        empty[pos + 1] = String::new();
        assert!(
            DecoyConfig::from_args(&empty)
                .unwrap_err()
                .message
                .contains("--sink-socket")
        );

        let mut nul = valid_decoy_args();
        let pos = nul.iter().position(|a| a == "--sink-socket").unwrap();
        nul[pos + 1] = "/tmp/sink\0.sock".to_owned();
        assert!(
            DecoyConfig::from_args(&nul)
                .unwrap_err()
                .message
                .contains("--sink-socket")
        );
    }

    #[test]
    fn decoy_rejects_zero_spool_bounds_with_dedicated_message() {
        let mut zero_bytes = valid_decoy_args();
        zero_bytes.push("--spool-bytes".to_owned());
        zero_bytes.push("0".to_owned());
        let bytes_error = DecoyConfig::from_args(&zero_bytes).unwrap_err();
        assert!(bytes_error.message.contains("superieurs a 0"));

        let mut zero_events = valid_decoy_args();
        zero_events.push("--spool-events".to_owned());
        zero_events.push("0".to_owned());
        let events_error = DecoyConfig::from_args(&zero_events).unwrap_err();
        assert!(events_error.message.contains("superieurs a 0"));
    }

    #[test]
    fn decoy_accepts_max_replay_retention() {
        let mut retention = valid_decoy_args();
        retention.push("--replay-retention-ms".to_owned());
        retention.push(MAX_REPLAY_RETENTION_MS.to_string());
        let config = DecoyConfig::from_args(&retention).unwrap();
        assert_eq!(config.replay_retention_ms, MAX_REPLAY_RETENTION_MS);
    }

    #[test]
    fn event_version_defaults_to_0_2_and_0_1_must_be_asked() {
        let parsed = DecoyConfig::from_args(&valid_decoy_args()).unwrap();
        assert_eq!(parsed.event_version, EventVersion::V02);
        for (value, expected) in [
            ("wt.event/0.1", EventVersion::V01),
            ("wt.event/0.2", EventVersion::V02),
        ] {
            let mut list = valid_decoy_args();
            list.extend(args(&["--event-version", value]));
            assert_eq!(
                DecoyConfig::from_args(&list).unwrap().event_version,
                expected
            );
        }
        let mut list = valid_decoy_args();
        list.extend(args(&["--event-version", "wt.event/0.3"]));
        assert!(DecoyConfig::from_args(&list).is_err());
    }
}
