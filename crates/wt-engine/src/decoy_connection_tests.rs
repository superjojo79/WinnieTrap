//! Bornes de connexion du leurre : echeances de lecture, de session et
//! d'ecriture, plafonds et compte des refus (issue #2).

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;
use tokio::io::{DuplexStream, duplex};
use tokio::net::TcpStream;

use super::*;

const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
const REQUEST_CLOSE: &[u8] = b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
/// Marge au-dela de laquelle une echeance est consideree comme non tenue.
const MARGIN: Duration = Duration::from_secs(4);

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    runtime: Arc<EngineRuntime>,
    spool_thread: JoinHandle<()>,
    dir: PathBuf,
}

impl Fixture {
    fn new(session_ms: Option<u64>) -> Self {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let dir = std::env::temp_dir().join(format!(
            "wt-engine-connection-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let args: Vec<String> = [
            ("--rule", root.join("rules/WT-R-0001")),
            ("--decoy", root.join("decoys/apache-2.4.49")),
            ("--schema", root.join("schema")),
            ("--listen", PathBuf::from("127.0.0.1:0")),
            ("--spool-dir", dir.clone()),
            ("--sink-socket", dir.join("sink.sock")),
            ("--seed", PathBuf::from("07".repeat(32))),
        ]
        .into_iter()
        .flat_map(|(name, value)| [name.to_owned(), value.to_string_lossy().into_owned()])
        .collect();
        let loaded = load_decoy(&DecoyConfig::from_args(&args).unwrap()).unwrap();
        let mut runtime = loaded.runtime;
        if let Some(duration) = session_ms {
            Arc::get_mut(&mut runtime)
                .unwrap()
                .limits
                .max_session_duration_ms = duration;
        }
        Self {
            runtime,
            spool_thread: loaded.spool_thread,
            dir,
        }
    }

    /// Arrete le spool et rend les evenements et le rapport d'etat.
    async fn finish(self) -> (Vec<Value>, Value) {
        self.runtime.spool.shutdown().await.unwrap();
        self.spool_thread.join().unwrap();
        let journal = std::fs::read_to_string(self.dir.join("events.ndjson")).unwrap_or_default();
        let events = journal
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let state = std::fs::read_to_string(self.dir.join("state.json")).unwrap();
        let _ = std::fs::remove_dir_all(&self.dir);
        (events, serde_json::from_str(&state).unwrap())
    }
}

fn limits(request_ms: u64, write_ms: u64) -> ConnectionLimits {
    ConnectionLimits {
        max_connections: 8,
        max_connections_per_source: 4,
        request_timeout: Duration::from_millis(request_ms),
        write_timeout: Duration::from_millis(write_ms),
    }
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

/// Sert une extremite d'un tube en memoire de `capacity` octets.
fn connect(
    fixture: &Fixture,
    limits: ConnectionLimits,
    capacity: usize,
) -> (
    DuplexStream,
    tokio::task::JoinHandle<()>,
    watch::Sender<bool>,
) {
    let (client, server) = duplex(capacity);
    let (stop_tx, stop_rx) = watch::channel(false);
    let peer = "192.0.2.1:40000".parse().unwrap();
    let runtime = Arc::clone(&fixture.runtime);
    let task = tokio::spawn(handle_connection(server, peer, runtime, limits, stop_rx));
    (client, task, stop_tx)
}

/// Envoie un octet toutes les 20 ms jusqu'a la fermeture par le leurre.
async fn drip(client: DuplexStream, prefix: &[u8]) -> Vec<u8> {
    let (mut reader, mut writer) = tokio::io::split(client);
    writer.write_all(prefix).await.unwrap();
    let dripping = tokio::spawn(async move {
        while writer.write_all(b"a").await.is_ok() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    let mut response = Vec::new();
    timeout(MARGIN, reader.read_to_end(&mut response))
        .await
        .expect("connexion lente toujours ouverte")
        .unwrap();
    dripping.abort();
    response
}

/// `prefix` a une longueur multiple de 3, pour un base64 independant de la suite.
fn assert_single_input_error(events: &[Value], prefix: &str) {
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["event_kind"], "input_error");
    assert_eq!(events[0]["source"]["ip"], "192.0.2.1");
    let text = events[0].to_string();
    let encoded = wt_core::base64_standard_encode(prefix.as_bytes());
    assert!(
        text.contains(encoded.trim_end_matches('=')),
        "octets recus absents: {text}"
    );
}

#[test]
fn dripped_request_expires_at_request_deadline_with_input_error() {
    let fixture = Fixture::new(None);
    block_on(async {
        let started = Instant::now();
        let (client, task, _stop) = connect(&fixture, limits(400, 1_000), 4_096);
        let response = drip(client, b"GET / HTTP/1.1\r\nXYZ: ").await;
        assert!(started.elapsed() >= Duration::from_millis(400));
        assert!(response.starts_with(b"HTTP/1.1 400 "));
        task.await.unwrap();
        let (events, _) = fixture.finish().await;
        assert_single_input_error(&events, "GET / HTTP/1.1\r\nXYZ: ");
    });
}

#[test]
fn dripped_request_expires_at_session_deadline_with_input_error() {
    let fixture = Fixture::new(Some(400));
    block_on(async {
        let started = Instant::now();
        let (client, task, _stop) = connect(&fixture, limits(60_000, 1_000), 4_096);
        let response = drip(client, b"GET / HTTP/1.1\r\nXYZ: ").await;
        assert!(started.elapsed() >= Duration::from_millis(400));
        assert!(response.starts_with(b"HTTP/1.1 400 "));
        task.await.unwrap();
        let (events, _) = fixture.finish().await;
        assert_single_input_error(&events, "GET / HTTP/1.1\r\nXYZ: ");
    });
}

#[test]
fn silent_connection_closes_at_session_deadline_without_event() {
    let fixture = Fixture::new(Some(300));
    block_on(async {
        // Le delai de requete ne court pas avant le premier octet.
        let (mut client, task, _stop) = connect(&fixture, limits(1, 1_000), 4_096);
        let started = Instant::now();
        let mut response = Vec::new();
        timeout(MARGIN, client.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert!(started.elapsed() >= Duration::from_millis(250));
        assert!(response.is_empty());
        task.await.unwrap();
        assert!(fixture.finish().await.0.is_empty());
    });
}

#[test]
fn request_deadline_restarts_for_each_request() {
    let fixture = Fixture::new(None);
    block_on(async {
        let (mut client, task, _stop) = connect(&fixture, limits(1_500, 1_000), 65_536);
        let (head, tail) = REQUEST.split_at(10);
        let mut chunk = [0u8; 8_192];
        // 3 x 700 ms depassent un delai unique, pas un delai par requete.
        for _ in 0..3 {
            client.write_all(head).await.unwrap();
            tokio::time::sleep(Duration::from_millis(700)).await;
            client.write_all(tail).await.unwrap();
            let count = client.read(&mut chunk).await.unwrap();
            let text = String::from_utf8_lossy(&chunk[..count]).into_owned();
            assert!(text.contains("Connection: keep-alive"), "{text}");
        }
        drop(client);
        task.await.unwrap();
        let (events, _) = fixture.finish().await;
        assert_eq!(events.len(), 3);
        assert!(
            events
                .iter()
                .all(|event| event["event_kind"] == "rule_event")
        );
    });
}

#[test]
fn expired_deadline_wins_over_bytes_already_available() {
    block_on(async {
        let (mut client, mut server) = duplex(64);
        client.write_all(b"abc").await.unwrap();
        let (_stop_tx, mut stop) = watch::channel(false);
        let mut chunk = [0u8; READ_CHUNK_BYTES];
        let expired = Instant::now();
        assert!(matches!(
            read_more(&mut server, &mut chunk, &mut stop, expired).await,
            ReadMore::Timeout
        ));
        let later = deadline_after(Duration::from_secs(5));
        assert!(matches!(
            read_more(&mut server, &mut chunk, &mut stop, later).await,
            ReadMore::Data(3)
        ));
    });
}

#[test]
fn client_that_never_reads_is_dropped_at_write_deadline() {
    let fixture = Fixture::new(None);
    block_on(async {
        // Tube plus petit que la reponse : l'ecriture reste bloquee.
        let (mut client, task, _stop) = connect(&fixture, limits(5_000, 300), 64);
        let started = Instant::now();
        client.write_all(REQUEST).await.unwrap();
        timeout(MARGIN, task)
            .await
            .expect("ecriture bloquee sans echeance")
            .unwrap();
        assert!(started.elapsed() >= Duration::from_millis(300));
        // L'evenement precede la reponse : il n'est pas perdu.
        assert_eq!(fixture.finish().await.0.len(), 1);
    });
}

#[test]
fn write_deadline_applies_to_a_real_socket() {
    block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let limit = Duration::from_millis(300);
        let _idle = TcpStream::connect(address).await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        // Par blocs : Windows accepte un envoi unique de toute taille tant que
        // son tampon n'est pas deja plein. 64 Mio depassent les tampons TCP.
        let block = vec![b'x'; 64 * 1_024];
        let mut blocked = false;
        for _ in 0..1_024 {
            if !write_response(&mut server, &block, limit).await {
                blocked = true;
                break;
            }
        }
        assert!(blocked, "ecriture jamais bloquee");
        let mut client = TcpStream::connect(address).await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        assert!(write_response(&mut server, b"ok", limit).await);
        let mut received = [0u8; 2];
        client.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"ok");
    });
}

struct Server {
    address: SocketAddr,
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

async fn start(fixture: &Fixture, limits: ConnectionLimits) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stop_rx) = watch::channel(false);
    let runtime = Arc::clone(&fixture.runtime);
    let task = tokio::spawn(async move {
        serve(&listener, &runtime, limits, &stop_rx).await;
    });
    Server {
        address,
        stop,
        task,
    }
}

/// Reponse complete, ou vide si la connexion a ete refusee.
async fn exchange(address: SocketAddr) -> Vec<u8> {
    let mut stream = TcpStream::connect(address).await.unwrap();
    let mut response = Vec::new();
    let _ = stream.write_all(REQUEST_CLOSE).await;
    let _ = timeout(MARGIN, stream.read_to_end(&mut response)).await;
    response
}

/// Ouvre une connexion et attend qu'elle soit servie, donc admise.
async fn hold(address: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream.write_all(REQUEST).await.unwrap();
    let mut chunk = [0u8; 8_192];
    let count = timeout(MARGIN, stream.read(&mut chunk))
        .await
        .unwrap()
        .unwrap();
    assert!(count > 0, "connexion refusee");
    stream
}

#[test]
fn source_limit_refuses_the_next_connection_then_frees_the_place() {
    let fixture = Fixture::new(None);
    block_on(async {
        let mut bounds = limits(5_000, 1_000);
        bounds.max_connections_per_source = 2;
        let server = start(&fixture, bounds).await;
        let first = hold(server.address).await;
        let _second = hold(server.address).await;
        for _ in 0..3 {
            assert!(exchange(server.address).await.is_empty());
        }
        drop(first);
        let deadline = deadline_after(MARGIN);
        let mut refused = 3;
        while exchange(server.address).await.is_empty() {
            refused += 1;
            assert!(Instant::now() < deadline, "place jamais rendue");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        server.stop.send(true).unwrap();
        server.task.await.unwrap();
        let (events, state) = fixture.finish().await;
        // Deux connexions tenues et une servie : aucun evenement par refus.
        assert_eq!(events.len(), 3);
        assert_eq!(state["refused_connections"], refused);
        assert_eq!(state["rejected_events"], 0);
    });
}

#[test]
fn global_limit_delays_the_next_connection_until_a_place_is_free() {
    let fixture = Fixture::new(None);
    block_on(async {
        let mut bounds = limits(5_000, 1_000);
        bounds.max_connections = 2;
        let server = start(&fixture, bounds).await;
        let first = hold(server.address).await;
        let _second = hold(server.address).await;
        let waiting = tokio::spawn(exchange(server.address));
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(!waiting.is_finished(), "plafond global non applique");
        drop(first);
        assert!(waiting.await.unwrap().starts_with(b"HTTP/1.1 "));
        server.stop.send(true).unwrap();
        server.task.await.unwrap();
        assert_eq!(fixture.finish().await.1["refused_connections"], 0);
    });
}

#[test]
fn stop_is_honoured_while_the_global_limit_is_reached() {
    let fixture = Fixture::new(None);
    block_on(async {
        let mut bounds = limits(5_000, 1_000);
        bounds.max_connections = 1;
        let server = start(&fixture, bounds).await;
        let _held = hold(server.address).await;
        server.stop.send(true).unwrap();
        timeout(MARGIN, server.task).await.unwrap().unwrap();
        fixture.finish().await;
    });
}

#[test]
fn refusals_are_reported_in_batches() {
    let fixture = Fixture::new(None);
    block_on(async {
        let spool = &fixture.runtime.spool;
        let mut report = RefusalReport::new();
        report.record();
        report.report_if_due(spool);
        assert_eq!(spool.snapshot().await.unwrap().refused_connections, 1);
        // Dans l'intervalle, le compte est retenu.
        report.record();
        report.record();
        report.next_report = deadline_after(Duration::from_secs(60));
        report.report_if_due(spool);
        assert_eq!(spool.snapshot().await.unwrap().refused_connections, 1);
        // Un compte nul ne repousse pas le prochain report.
        report.report(spool);
        assert_eq!(spool.snapshot().await.unwrap().refused_connections, 3);
        let next = report.next_report;
        tokio::time::sleep(Duration::from_millis(5)).await;
        report.report(spool);
        assert_eq!(report.next_report, next);
        spool.shutdown().await.unwrap();
        // Spool ferme : le compte n'est pas perdu.
        report.record();
        report.report(spool);
        assert_eq!(report.pending, 1);
    });
    let _ = std::fs::remove_dir_all(&fixture.dir);
}
