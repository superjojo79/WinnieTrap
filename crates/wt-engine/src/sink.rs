//! Sink de test local `wt-test-sink` : ingestion HTTP/1.1 sur socket Unix
//! (tokio + httparse, sans hyper cote serveur) et interface de sante TCP en
//! lecture seule sur `--test-listen` (ADR-0005 D16, D19).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

#[cfg(unix)]
use tokio::sync::{Mutex, watch};

use crate::config::SinkConfig;
use crate::error::{EngineError, Result};
use crate::schema::SchemaSet;
#[cfg(unix)]
use crate::sink_store::StoreError;
use crate::sink_store::{SinkStore, load_rules};

/// Taille maximale d'une tete HTTP de requete (octets).
pub const HEAD_MAX_BYTES: usize = 65_536;
/// Taille maximale d'une requete de sante (octets).
pub const HEALTH_REQUEST_MAX_BYTES: usize = 2_048;
/// Nombre maximal d'en-tetes acceptes.
pub const MAX_HEADERS: usize = 64;
/// Delai de lecture d'une requete (ms).
pub const READ_TIMEOUT_MS: u64 = 5_000;
/// Delai de lecture d'une sonde de sante (ms).
pub const HEALTH_TIMEOUT_MS: u64 = 2_000;
/// Nombre maximal de connexions d'ingestion suivies.
pub const MAX_CONNECTIONS: usize = 32;
/// Schema du rapport de sante.
pub const HEALTH_SCHEMA: &str = "wt.sink.status/0.1";
/// Schema du corps d'erreur du sink.
pub const ERROR_SCHEMA: &str = "wt.sink.error/0.1";

/// Compteurs de sante atomiques (aucune donnee attaquant).
#[derive(Debug, Default)]
pub struct HealthCounters {
    accepted_events: AtomicU64,
    streams: AtomicU64,
}

impl HealthCounters {
    /// Met a jour les compteurs depuis le magasin.
    pub fn update(&self, accepted_events: u64, streams: usize) {
        self.accepted_events
            .store(accepted_events, Ordering::Release);
        self.streams.store(
            u64::try_from(streams).unwrap_or(u64::MAX),
            Ordering::Release,
        );
    }

    /// Corps JSON de `/healthz`.
    pub fn health_body(&self) -> String {
        let accepted = self.accepted_events.load(Ordering::Acquire);
        let streams = self.streams.load(Ordering::Acquire);
        format!(
            "{{\"schema_version\":\"{HEALTH_SCHEMA}\",\"status\":\"ok\",\"accepted_events\":{accepted},\"streams\":{streams}}}"
        )
    }
}

/// Route de sante reconnue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthRoute {
    /// `GET /healthz`.
    Healthz,
    /// Methode non autorisee (405).
    MethodNotAllowed,
    /// Chemin inconnu (404).
    NotFound,
    /// Requete malformee (400).
    BadRequest,
}

/// Analyse la ligne de requete de l'interface de sante (lecture seule).
pub fn route_health_request_line(line: &str) -> HealthRoute {
    let mut parts = line.split(' ');
    let Some(method) = parts.next() else {
        return HealthRoute::BadRequest;
    };
    let Some(target) = parts.next() else {
        return HealthRoute::BadRequest;
    };
    let Some(version) = parts.next() else {
        return HealthRoute::BadRequest;
    };
    if parts.next().is_some() {
        return HealthRoute::BadRequest;
    }
    if !version.starts_with("HTTP/1.") {
        return HealthRoute::BadRequest;
    }
    if target != "/healthz" {
        return HealthRoute::NotFound;
    }
    if method != "GET" {
        return HealthRoute::MethodNotAllowed;
    }
    HealthRoute::Healthz
}

/// Vrai si le type de contenu est `application/x-ndjson` (parametres ignores).
pub fn media_type_is_ndjson(value: &str) -> bool {
    let base = value.split(';').next().unwrap_or("").trim();
    base.eq_ignore_ascii_case("application/x-ndjson")
}

fn reason_phrase(status: u16) -> &'static str {
    wt_fingerprint::reason_phrase(status).unwrap_or("Error")
}

fn build_response(status: u16, content_type: &str, body: &[u8]) -> Vec<u8> {
    let head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        reason_phrase(status),
        body.len()
    );
    let mut response = head.into_bytes();
    response.extend_from_slice(body);
    response
}

fn error_response(status: u16, code: &str) -> Vec<u8> {
    let body = format!(
        "{{\"schema_version\":\"{ERROR_SCHEMA}\",\"status\":{status},\"error\":\"{code}\"}}"
    );
    build_response(status, "application/json", body.as_bytes())
}

/// Point d'entree du binaire `wt-test-sink`.
pub async fn run_sink(config: SinkConfig) -> Result<()> {
    // Validation complete AVANT toute ecoute.
    let schema = SchemaSet::load(&config.schema_root)?;
    let rules = load_rules(&config.rules_dir, &schema)?;
    let store = SinkStore::open(config.ndjson.clone(), schema, rules)?;
    let counters = Arc::new(HealthCounters::default());
    counters.update(store.accepted_events(), store.streams_count());

    #[cfg(not(unix))]
    {
        let _ = &store;
        let _ = &counters;
        let _ = config.test_listen;
        let _ = &config.socket;
        Err(EngineError::new(
            "sink",
            "socket Unix indisponible sous Windows : wt-test-sink ne peut pas demarrer (utilisez WSL2/Linux)",
        ))
    }

    #[cfg(unix)]
    {
        let socket_path = config.socket.clone();
        ensure_socket_parent(&socket_path)?;
        if socket_path.exists() {
            std::fs::remove_file(&socket_path).map_err(|error| {
                EngineError::new(
                    "sink",
                    format!("nettoyage de socket existante impossible: {error}"),
                )
            })?;
        }
        let listener = tokio::net::UnixListener::bind(&socket_path).map_err(|error| {
            EngineError::new(
                "sink",
                format!(
                    "ecoute socket Unix impossible {}: {error}",
                    socket_path.display()
                ),
            )
        })?;
        {
            use std::os::unix::fs::PermissionsExt;
            let permissions = std::fs::Permissions::from_mode(0o700);
            std::fs::set_permissions(&socket_path, permissions).map_err(|error| {
                EngineError::new(
                    "sink",
                    format!("permissions de socket impossibles: {error}"),
                )
            })?;
        }
        let health_listener = tokio::net::TcpListener::bind(config.test_listen)
            .await
            .map_err(|error| {
                EngineError::new(
                    "sink",
                    format!("ecoute de sante impossible {}: {error}", config.test_listen),
                )
            })?;
        let store = Arc::new(Mutex::new(store));
        let (stop_tx, stop_rx) = watch::channel(false);
        let health_task = tokio::spawn(health_loop(
            health_listener,
            Arc::clone(&counters),
            stop_rx.clone(),
        ));
        let ingest_task = tokio::spawn(ingest_loop(
            listener,
            Arc::clone(&store),
            Arc::clone(&counters),
            stop_rx,
        ));
        wait_shutdown_signal().await?;
        let _ = stop_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), health_task).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), ingest_task).await;
        {
            let mut guard = store.lock().await;
            let _ = guard.close();
        }
        let _ = std::fs::remove_file(&socket_path);
        Ok(())
    }
}

/// Cree le repertoire parent de la socket s'il est declare et non vide.
#[cfg(unix)]
fn ensure_socket_parent(socket_path: &std::path::Path) -> Result<()> {
    if let Some(parent) = socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|error| {
            EngineError::new(
                "sink",
                format!("creation du repertoire de socket impossible: {error}"),
            )
        })?;
    }
    Ok(())
}

#[cfg(unix)]
async fn wait_shutdown_signal() -> Result<()> {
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
#[allow(dead_code)]
async fn wait_shutdown_signal() -> Result<()> {
    tokio::signal::ctrl_c().await.map_err(|error| {
        EngineError::new("signal", format!("signal d'arret indisponible: {error}"))
    })
}

#[cfg(unix)]
async fn health_loop(
    listener: tokio::net::TcpListener,
    counters: Arc<HealthCounters>,
    stop: watch::Receiver<bool>,
) {
    loop {
        if *stop.borrow() {
            break;
        }
        match tokio::time::timeout(Duration::from_millis(50), listener.accept()).await {
            Ok(Ok((mut stream, _peer))) => {
                if handle_health_connection(&mut stream, &counters)
                    .await
                    .is_err()
                {
                    // connexion abandonnee sans detail
                }
            }
            Ok(Err(_)) => {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(_) => {}
        }
    }
}

#[cfg_attr(not(unix), allow(dead_code))]
async fn handle_health_connection(
    stream: &mut tokio::net::TcpStream,
    counters: &HealthCounters,
) -> std::io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut buffer: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 512];
    let deadline = Duration::from_millis(HEALTH_TIMEOUT_MS);
    let read = async {
        loop {
            if find_head_end(&buffer).is_some() || buffer.len() >= HEALTH_REQUEST_MAX_BYTES {
                break Ok::<(), std::io::Error>(());
            }
            let count = stream.read(&mut chunk).await?;
            if count == 0 {
                break Ok(());
            }
            let take = count.min(HEALTH_REQUEST_MAX_BYTES.saturating_sub(buffer.len()));
            if let Some(bytes) = chunk.get(..take) {
                buffer.extend_from_slice(bytes);
            }
        }
    };
    if tokio::time::timeout(deadline, read).await.is_err() {
        return Ok(());
    }
    let head_text = String::from_utf8_lossy(&buffer);
    let first_line = head_text.lines().next().unwrap_or("");
    let response = match route_health_request_line(first_line) {
        HealthRoute::Healthz => {
            build_response(200, "application/json", counters.health_body().as_bytes())
        }
        HealthRoute::MethodNotAllowed => error_response(405, "method_not_allowed"),
        HealthRoute::NotFound => error_response(404, "not_found"),
        HealthRoute::BadRequest => error_response(400, "bad_request"),
    };
    let _ = stream.write_all(&response).await;
    let _ = stream.shutdown().await;
    Ok(())
}

/// Cherche le terminateur `\r\n\r\n` et renvoie l'index de fin de tete.
#[cfg_attr(not(unix), allow(dead_code))]
fn find_head_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|index| index.saturating_add(4))
}

#[cfg(unix)]
async fn ingest_loop(
    listener: tokio::net::UnixListener,
    store: Arc<Mutex<SinkStore>>,
    counters: Arc<HealthCounters>,
    stop: watch::Receiver<bool>,
) {
    let mut connections = tokio::task::JoinSet::new();
    loop {
        if *stop.borrow() {
            break;
        }
        match tokio::time::timeout(Duration::from_millis(50), listener.accept()).await {
            Ok(Ok((stream, _peer))) => {
                while connections.len() >= MAX_CONNECTIONS {
                    let _ = connections.join_next().await;
                }
                let store = Arc::clone(&store);
                let counters = Arc::clone(&counters);
                connections.spawn(async move {
                    handle_ingest_connection(stream, &store, &counters).await;
                });
            }
            Ok(Err(_)) => {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(_) => {}
        }
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while connections.join_next().await.is_some() {}
    })
    .await;
    connections.abort_all();
}

/// Requete d'ingestion analysee.
#[cfg(unix)]
struct IngestHead {
    method: String,
    target: String,
    content_type: Option<String>,
    content_length: Option<u64>,
    has_transfer_encoding: bool,
    head_len: usize,
}

#[cfg(unix)]
fn parse_ingest_head(buffer: &[u8]) -> std::result::Result<Option<IngestHead>, u16> {
    let Some(head_len) = find_head_end(buffer) else {
        return Ok(None);
    };
    let Some(head_bytes) = buffer.get(..head_len) else {
        return Err(400);
    };
    std::str::from_utf8(head_bytes).map_err(|_| 400u16)?;
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut request = httparse::Request::new(&mut headers);
    match request.parse(head_bytes) {
        Ok(httparse::Status::Complete(_)) => {}
        Ok(httparse::Status::Partial) => return Ok(None),
        Err(_) => return Err(400),
    }
    let Some(method) = request.method else {
        return Err(400);
    };
    let Some(target) = request.path else {
        return Err(400);
    };
    let version = request.version.unwrap_or(1);
    if version > 1 {
        return Err(505);
    }
    let mut content_type: Option<String> = None;
    let mut content_length: Option<u64> = None;
    let mut has_transfer_encoding = false;
    for header in request.headers.iter() {
        if header.name.eq_ignore_ascii_case("content-type") {
            if content_type.is_some() {
                return Err(400);
            }
            let value = std::str::from_utf8(header.value).map_err(|_| 400u16)?;
            content_type = Some(value.to_owned());
        } else if header.name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(400);
            }
            let value = std::str::from_utf8(header.value).map_err(|_| 400u16)?;
            let trimmed = value.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(400);
            }
            let parsed = trimmed.parse::<u64>().map_err(|_| 400u16)?;
            content_length = Some(parsed);
        } else if header.name.eq_ignore_ascii_case("transfer-encoding") {
            has_transfer_encoding = true;
        }
    }
    Ok(Some(IngestHead {
        method: method.to_owned(),
        target: target.to_owned(),
        content_type,
        content_length,
        has_transfer_encoding,
        head_len,
    }))
}

#[cfg(unix)]
async fn handle_ingest_connection(
    mut stream: tokio::net::UnixStream,
    store: &Mutex<SinkStore>,
    counters: &HealthCounters,
) {
    use tokio::io::AsyncWriteExt;
    let deadline = Duration::from_millis(READ_TIMEOUT_MS);
    let mut buffer: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let outcome = read_and_serve(
        &mut stream,
        &mut buffer,
        &mut chunk,
        deadline,
        store,
        counters,
    )
    .await;
    match outcome {
        Ok(response) | Err(response) => {
            let _ = stream.write_all(&response).await;
        }
    }
    let _ = stream.shutdown().await;
}

#[cfg(unix)]
fn body_length_within_limit(length_usize: usize) -> bool {
    length_usize <= crate::sink_store::MAX_BATCH_BODY_BYTES
}

#[cfg(unix)]
async fn read_and_serve(
    stream: &mut tokio::net::UnixStream,
    buffer: &mut Vec<u8>,
    chunk: &mut [u8; 8192],
    deadline: Duration,
    store: &Mutex<SinkStore>,
    counters: &HealthCounters,
) -> std::result::Result<Vec<u8>, Vec<u8>> {
    use tokio::io::AsyncReadExt;
    // Lecture de la tete.
    let head = loop {
        match parse_ingest_head(buffer) {
            Ok(Some(head)) => break head,
            Ok(None) => {}
            Err(status) => {
                return Err(error_response(status, "bad_request"));
            }
        }
        if buffer.len() >= HEAD_MAX_BYTES {
            return Err(error_response(431, "head_too_large"));
        }
        let read = tokio::time::timeout(deadline, stream.read(chunk)).await;
        let Ok(Ok(count)) = read else {
            return Err(error_response(408, "timeout"));
        };
        if count == 0 {
            return Err(error_response(400, "incomplete_request"));
        }
        let room = HEAD_MAX_BYTES.saturating_sub(buffer.len());
        let take = count.min(room);
        if let Some(bytes) = chunk.get(..take) {
            buffer.extend_from_slice(bytes);
        }
    };

    // Controles methodes/chemin/type/cadrage avant lecture du corps.
    if head.method != "POST" {
        return Err(error_response(405, "method_not_allowed"));
    }
    if head.target != "/v1/events" {
        return Err(error_response(404, "not_found"));
    }
    if head.has_transfer_encoding {
        return Err(error_response(501, "transfer_encoding_not_supported"));
    }
    let Some(content_type) = head.content_type.as_deref() else {
        return Err(error_response(415, "unsupported_media_type"));
    };
    if !media_type_is_ndjson(content_type) {
        return Err(error_response(415, "unsupported_media_type"));
    }
    let Some(length) = head.content_length else {
        return Err(error_response(400, "missing_content_length"));
    };
    let length_usize = usize::try_from(length).map_err(|_| error_response(413, "too_large"))?;
    if !body_length_within_limit(length_usize) {
        return Err(error_response(413, "too_large"));
    }
    let mut body: Vec<u8> = Vec::with_capacity(length_usize);
    if let Some(extra) = buffer.get(head.head_len..) {
        let take = extra.len().min(length_usize);
        if let Some(bytes) = extra.get(..take) {
            body.extend_from_slice(bytes);
        }
    }
    while body.len() < length_usize {
        let read = tokio::time::timeout(deadline, stream.read(chunk)).await;
        let Ok(Ok(count)) = read else {
            return Err(error_response(408, "timeout"));
        };
        if count == 0 {
            return Err(error_response(400, "incomplete_body"));
        }
        let room = length_usize.saturating_sub(body.len());
        let take = count.min(room);
        if let Some(bytes) = chunk.get(..take) {
            body.extend_from_slice(bytes);
        }
    }
    // Ingestion atomique sous verrou.
    let mut guard = store.lock().await;
    match guard.ingest_batch(&body) {
        Ok(accepted) => {
            counters.update(guard.accepted_events(), guard.streams_count());
            let ack_body = accepted.ack.to_json();
            Ok(build_response(200, "application/json", ack_body.as_bytes()))
        }
        Err(error) => {
            let status = error.status();
            let code = error.code();
            if matches!(error, StoreError::Io(_)) {
                eprintln!("wt-test-sink: erreur d'E/S pendant l'ingestion (statut {status})");
            } else {
                eprintln!("wt-test-sink: lot refuse (statut {status}, code {code})");
            }
            Err(error_response(status, code))
        }
    }
}

/// Construit le contexte de sante pour un test.
pub fn test_health_counters(accepted: u64, streams: usize) -> HealthCounters {
    let counters = HealthCounters::default();
    counters.update(accepted, streams);
    counters
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_routes_are_strict_and_neutral() {
        assert_eq!(
            route_health_request_line("GET /healthz HTTP/1.1"),
            HealthRoute::Healthz
        );
        assert_eq!(
            route_health_request_line("GET / HTTP/1.1"),
            HealthRoute::NotFound
        );
        assert_eq!(
            route_health_request_line("POST /healthz HTTP/1.1"),
            HealthRoute::MethodNotAllowed
        );
        assert_eq!(
            route_health_request_line("GET /healthz?x=1 HTTP/1.1"),
            HealthRoute::NotFound
        );
        assert_eq!(
            route_health_request_line("GET /healthz"),
            HealthRoute::BadRequest
        );
        assert_eq!(
            route_health_request_line("GET /healthz HTTP/1.1 extra"),
            HealthRoute::BadRequest
        );
        assert_eq!(
            route_health_request_line("GET /healthz HTTP/2.0"),
            HealthRoute::BadRequest
        );
        assert_eq!(route_health_request_line(""), HealthRoute::BadRequest);
    }

    #[test]
    fn health_body_shape_is_bounded() {
        let counters = test_health_counters(5, 2);
        assert_eq!(
            counters.health_body(),
            "{\"schema_version\":\"wt.sink.status/0.1\",\"status\":\"ok\",\"accepted_events\":5,\"streams\":2}"
        );
    }

    #[test]
    fn ndjson_media_type_is_case_insensitive_with_parameters() {
        assert!(media_type_is_ndjson("application/x-ndjson"));
        assert!(media_type_is_ndjson("Application/X-NDJSON; charset=utf-8"));
        assert!(!media_type_is_ndjson("application/json"));
        assert!(!media_type_is_ndjson(""));
    }

    #[test]
    fn responses_have_expected_status_and_no_framework_marker() {
        let ok = build_response(200, "application/json", b"{}");
        let text = String::from_utf8(ok).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(text.contains("Content-Length: 2\r\n"));
        assert!(text.contains("Connection: close\r\n"));
        assert!(text.ends_with("\r\n\r\n{}"));
        let err = error_response(400, "bad_request");
        let text = String::from_utf8(err).unwrap();
        assert!(text.starts_with("HTTP/1.1 400 Bad Request\r\n"));
        assert!(text.contains("\"error\":\"bad_request\""));
    }

    #[test]
    fn head_end_detection() {
        assert_eq!(find_head_end(b"GET / HTTP/1.1\r\n\r\n"), Some(18));
        assert_eq!(find_head_end(b"abc\r\n"), None);
        assert_eq!(find_head_end(b"\r\n\r\n"), Some(4));
    }

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(future)
    }

    #[cfg(unix)]
    #[test]
    fn socket_parent_creation_skips_empty_parent_and_creates_missing_directories() {
        assert!(ensure_socket_parent(std::path::Path::new("winnietrap-test.sock")).is_ok());
        let dir = std::env::temp_dir().join(format!("wt-sink-parent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let nested = dir.join("a/b/sink.sock");
        ensure_socket_parent(&nested).unwrap();
        assert!(nested.parent().unwrap().is_dir());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn parse_ingest_head_version_and_content_length_boundaries() {
        let head =
            b"POST /v1/events HTTP/1.1\r\nContent-Type: application/x-ndjson\r\nContent-Length: 2\r\n\r\n";
        let parsed = parse_ingest_head(head).unwrap().unwrap();
        assert_eq!(parsed.method, "POST");
        assert_eq!(parsed.target, "/v1/events");
        assert_eq!(parsed.content_type.as_deref(), Some("application/x-ndjson"));
        assert_eq!(parsed.content_length, Some(2));
        assert_eq!(parsed.head_len, head.len());

        let http10 = b"POST /v1/events HTTP/1.0\r\nContent-Length: 0\r\n\r\n";
        let parsed = parse_ingest_head(http10).unwrap().unwrap();
        assert_eq!(parsed.content_length, Some(0));

        let partial = b"POST /v1/events HTTP/1.1\r\nContent-Length: 2\r\n";
        assert!(parse_ingest_head(partial).unwrap().is_none());

        let plus = b"POST /v1/events HTTP/1.1\r\nContent-Length: +5\r\n\r\n";
        assert_eq!(parse_ingest_head(plus).err(), Some(400));

        let empty = b"POST /v1/events HTTP/1.1\r\nContent-Length: \r\n\r\n";
        assert_eq!(parse_ingest_head(empty).err(), Some(400));

        let non_digit = b"POST /v1/events HTTP/1.1\r\nContent-Length: 5x\r\n\r\n";
        assert_eq!(parse_ingest_head(non_digit).err(), Some(400));
    }

    #[cfg(unix)]
    fn test_store(name: &str) -> (SinkStore, std::path::PathBuf) {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let schema = SchemaSet::load(&root.join("schema")).unwrap();
        let rules = load_rules(&root.join("rules"), &schema).unwrap();
        let path = std::env::temp_dir().join(format!(
            "wt-sink-http-{}-{name}/events.ndjson",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
        let store = SinkStore::open(path.clone(), schema, rules).unwrap();
        (store, path)
    }

    #[cfg(unix)]
    #[test]
    fn ingest_connection_reads_body_chunks_and_answers_200() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        block_on(async {
            let (store, path) = test_store("ingest-body");
            let store = Mutex::new(store);
            let counters = HealthCounters::default();
            let (mut client, server) = tokio::net::UnixStream::pair().unwrap();
            let task = tokio::spawn(async move {
                handle_ingest_connection(server, &store, &counters).await;
            });
            let stream_id = "01900000-0000-7000-8000-0000000000c1";
            let lines = crate::sink_store::seal_test_events(1, stream_id);
            let body = format!("{}\n", lines[0]);
            let head = format!(
                "POST /v1/events HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            client.write_all(head.as_bytes()).await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            client.write_all(body.as_bytes()).await.unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            let text = String::from_utf8(response).unwrap();
            assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
            assert!(text.contains("\"accepted\":1"), "{text}");
            assert!(text.contains(stream_id), "{text}");
            task.await.unwrap();
            let _ = std::fs::remove_dir_all(path.parent().unwrap());
        });
    }

    #[cfg(unix)]
    #[test]
    fn ingest_connection_refuses_length_above_batch_limit_before_reading_body() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        block_on(async {
            let (store, path) = test_store("ingest-too-large");
            let store = Mutex::new(store);
            let counters = HealthCounters::default();
            let (mut client, server) = tokio::net::UnixStream::pair().unwrap();
            let task = tokio::spawn(async move {
                handle_ingest_connection(server, &store, &counters).await;
            });
            let too_large = crate::sink_store::MAX_BATCH_BODY_BYTES + 1;
            let head = format!(
                "POST /v1/events HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-ndjson\r\nContent-Length: {too_large}\r\n\r\n"
            );
            client.write_all(head.as_bytes()).await.unwrap();
            client.shutdown().await.unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            let text = String::from_utf8(response).unwrap();
            assert!(text.starts_with("HTTP/1.1 413 "), "{text}");
            assert!(text.contains("too_large"), "{text}");
            task.await.unwrap();
            let _ = std::fs::remove_dir_all(path.parent().unwrap());
        });
    }

    #[cfg(unix)]
    #[test]
    fn body_length_limit_is_inclusive_and_rejects_one_more_byte() {
        assert!(body_length_within_limit(0));
        assert!(body_length_within_limit(
            crate::sink_store::MAX_BATCH_BODY_BYTES
        ));
        assert!(!body_length_within_limit(
            crate::sink_store::MAX_BATCH_BODY_BYTES + 1
        ));
    }

    #[cfg(not(unix))]
    #[test]
    fn shutdown_signal_pends_on_non_unix_until_interrupt() {
        let pending = block_on(async {
            tokio::time::timeout(Duration::from_millis(20), wait_shutdown_signal()).await
        });
        assert!(pending.is_err());
    }
}
