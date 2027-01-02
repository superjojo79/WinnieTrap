#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::uninlined_format_args,
    clippy::manual_let_else
)]

mod common;

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::*;

fn spawn_sink(
    temp: &TempDir,
    health_port: u16,
    socket: &Path,
    ndjson: &Path,
    stderr: Option<&Path>,
) -> ChildGuard {
    let mut command = sink_command(temp, health_port, socket, ndjson);
    if let Some(path) = stderr {
        let file = fs::File::create(path).expect("fichier stderr sink");
        command.stderr(Stdio::from(file));
    }
    let child = ChildGuard::new(command.spawn().expect("lancement wt-test-sink"));
    assert!(
        wait_sink_ready(health_port, Duration::from_secs(20)),
        "sink non pret"
    );
    child
}

fn wait_sink_ready(port: u16, deadline: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < deadline {
        if let Ok(response) = try_tcp(
            port,
            b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        ) && status_of(response.as_bytes()) == 200
        {
            return true;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    false
}

fn try_tcp(port: u16, request: &[u8]) -> std::io::Result<String> {
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    stream.write_all(request)?;
    let mut response = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(count) => {
                if let Some(bytes) = chunk.get(..count) {
                    response.extend_from_slice(bytes);
                }
            }
            Err(error)
                if error.kind() == ErrorKind::WouldBlock || error.kind() == ErrorKind::TimedOut =>
            {
                break;
            }
            Err(_) => break,
        }
    }
    Ok(String::from_utf8_lossy(&response).into_owned())
}

fn health(port: u16) -> String {
    try_tcp(
        port,
        b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .expect("sante joignable")
}

fn wait_health_counts(
    port: u16,
    accepted_events: u64,
    streams: usize,
    deadline: Duration,
) -> serde_json::Value {
    let start = Instant::now();
    loop {
        let body = json_body(&health(port));
        if body["accepted_events"].as_u64() == Some(accepted_events)
            && body["streams"].as_u64() == u64::try_from(streams).ok()
        {
            return body;
        }
        if start.elapsed() >= deadline {
            return body;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
}

fn json_body(response: &str) -> serde_json::Value {
    let body = response
        .split_once("\r\n\r\n")
        .map(|(_, body)| body)
        .unwrap_or("");
    serde_json::from_str(body).unwrap_or_else(|_| panic!("corps JSON attendu: {body:?}"))
}

fn unix_request(socket: &Path, request: &[u8]) -> String {
    let mut stream = UnixStream::connect(socket).expect("connexion socket sink");
    let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
    stream.write_all(request).expect("ecriture requete sink");
    let mut response = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(count) => {
                if let Some(bytes) = chunk.get(..count) {
                    response.extend_from_slice(bytes);
                }
            }
            Err(error)
                if error.kind() == ErrorKind::WouldBlock || error.kind() == ErrorKind::TimedOut =>
            {
                break;
            }
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&response).into_owned()
}

fn post_ndjson(socket: &Path, body: &str) -> String {
    let request = format!(
        "POST /v1/events HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-ndjson\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    unix_request(socket, request.as_bytes())
}

fn wait_file_contains(path: &Path, needle: &str, deadline: Duration) -> String {
    let start = Instant::now();
    loop {
        let text = fs::read_to_string(path).unwrap_or_default();
        if text.contains(needle) || start.elapsed() >= deadline {
            return text;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
}

#[test]
fn happy_path_end_to_end_sink_health_and_dedup() {
    let temp = TempDir::new("e2e-happy");
    let health_port = free_port();
    let socket = temp.path.join("sink.sock");
    let ndjson = temp.path.join("events.ndjson");
    let decoy_port = free_port();
    let mut sink = spawn_sink(&temp, health_port, &socket, &ndjson, None);
    let mut decoy = ChildGuard::new(
        decoy_command(&temp, decoy_port, &[])
            .spawn()
            .expect("lancement leurre"),
    );
    assert!(
        wait_ready(decoy_port, Duration::from_secs(20)),
        "leurre non pret"
    );

    let health_text = health(health_port);
    assert!(health_text.starts_with("HTTP/1.1 200 OK"));
    let health_json = json_body(&health_text);
    assert_eq!(health_json["schema_version"], "wt.sink.status/0.1");
    assert_eq!(health_json["status"], "ok");
    assert_eq!(health_json["accepted_events"], 0);

    // La sonde de sante ne porte pas l'ingestion.
    let ingest_on_health = try_tcp(
        health_port,
        b"POST /v1/events HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .expect("requete sante");
    assert_eq!(status_of(ingest_on_health.as_bytes()), 404);
    let refused_method = try_tcp(
        health_port,
        b"POST /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .expect("requete sante");
    assert_eq!(status_of(refused_method.as_bytes()), 405);
    let unknown = try_tcp(
        health_port,
        b"GET /hasard HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .expect("requete sante");
    assert_eq!(status_of(unknown.as_bytes()), 404);

    let response = send_raw(decoy_port, &fixture_raw("HP-001"));
    assert_eq!(status_of(&response), 200);
    let lines = wait_ndjson_lines(&ndjson, 1, Duration::from_secs(20));
    assert_eq!(lines.len(), 1, "evenement recu par le sink");
    let values = json_lines(&lines);
    let event = values.first().expect("evenement json");
    assert_eq!(event["schema_version"], "wt.event/0.2");
    assert_eq!(event["defense_classification"], "exploit_attempt");
    assert_eq!(event["transport_evidence"]["basis"], "tcp_accept");
    assert_eq!(event["transport_evidence"]["request_index"], 1);
    assert_eq!(event["source"]["ip"], "127.0.0.1");
    assert_ne!(event["source"]["salt"], event["capture"]["salt"]);
    assert_eq!(event["event_kind"], "rule_event");
    let types = event_types(&lines);
    assert!(types.iter().any(|kind| kind == "wt.http.path_traversal"));
    assert_eq!(event["integrity"]["sequence"], 1);
    assert_eq!(event["integrity"]["prev_hash"], "0".repeat(64));
    let stream_id = event["integrity"]["stream_id"]
        .as_str()
        .expect("stream_id")
        .to_owned();

    let health_json = wait_health_counts(health_port, 1, 1, Duration::from_secs(20));
    assert_eq!(health_json["accepted_events"], 1);
    assert_eq!(health_json["streams"], 1);

    // Rejeu du meme lot : acquitte de facon idempotente sans reecriture.
    let before = fs::read(&ndjson).expect("ndjson lisible");
    let duplicate = post_ndjson(&socket, &format!("{}\n", lines[0]));
    assert!(
        duplicate.starts_with("HTTP/1.1 200 OK"),
        "acquittement duplicat: {duplicate}"
    );
    let ack = json_body(&duplicate);
    assert_eq!(ack["schema_version"], "wt.sink.ack/0.1");
    assert_eq!(ack["stream_id"], stream_id);
    assert_eq!(ack["through_seq"], 1);
    assert_eq!(ack["accepted"], 0);
    let after = fs::read(&ndjson).expect("ndjson lisible");
    assert_eq!(before, after, "aucune reecriture du journal");

    // Un lot invalide est refuse en bloc, sans ajout.
    let bad = post_ndjson(&socket, "{\"schema_version\":\"wt.event/0.1\"}\n");
    assert!(
        bad.starts_with("HTTP/1.1 400"),
        "refus du lot invalide: {bad}"
    );
    let unchanged = fs::read(&ndjson).expect("ndjson lisible");
    assert_eq!(before, unchanged, "aucune ecriture partielle");

    std::thread::sleep(Duration::from_millis(1600));
    let stable = fs::read_to_string(&ndjson).expect("ndjson lisible");
    assert_eq!(
        stable.lines().count(),
        1,
        "pas de doublon apres acquittement"
    );

    kill_child(&mut decoy);
    kill_child(&mut sink);
}

#[test]
fn degraded_sink_restart_recovers_without_duplicate() {
    let temp = TempDir::new("e2e-restart");
    let health_port = free_port();
    let socket = temp.path.join("sink.sock");
    let ndjson = temp.path.join("events.ndjson");
    let decoy_port = free_port();
    let mut decoy = ChildGuard::new(
        decoy_command(&temp, decoy_port, &[])
            .spawn()
            .expect("lancement leurre"),
    );
    assert!(
        wait_ready(decoy_port, Duration::from_secs(20)),
        "leurre non pret"
    );

    // Phase 1 : sink absent, l'evenement reste dans le spool.
    let response = send_raw(decoy_port, &fixture_raw("HP-001"));
    assert_eq!(status_of(&response), 200);
    let spooled = wait_lines(&temp, 1, Duration::from_secs(15));
    assert_eq!(spooled.len(), 1);
    std::thread::sleep(Duration::from_millis(1200));
    assert_eq!(read_spool_lines(&temp).len(), 1, "aucune perte sans sink");

    let mut sink = spawn_sink(&temp, health_port, &socket, &ndjson, None);
    let lines = wait_ndjson_lines(&ndjson, 1, Duration::from_secs(15));
    assert_eq!(lines.len(), 1, "recuperation apres demarrage sink");
    let values = json_lines(&lines);
    assert_eq!(values[0]["integrity"]["sequence"], 1);

    // Phase 2 : sink arrete apres acquittement du premier evenement.
    kill_child(&mut sink);
    std::thread::sleep(Duration::from_millis(150));
    let response = send_raw(decoy_port, &fixture_raw("HP-001"));
    assert_eq!(status_of(&response), 200);
    let spooled = wait_lines(&temp, 2, Duration::from_secs(15));
    assert_eq!(spooled.len(), 2, "second evenement conserve dans le spool");
    std::thread::sleep(Duration::from_millis(1000));
    assert_eq!(
        fs::read_to_string(&ndjson)
            .unwrap_or_default()
            .lines()
            .count(),
        1,
        "sink arrete : pas de nouvelle ecriture"
    );

    let health_port2 = free_port();
    let mut sink = spawn_sink(&temp, health_port2, &socket, &ndjson, None);
    let lines = wait_ndjson_lines(&ndjson, 2, Duration::from_secs(15));
    assert_eq!(lines.len(), 2, "reprise au premier evenement non acquitte");
    let values = json_lines(&lines);
    assert_eq!(values[0]["integrity"]["sequence"], 1);
    assert_eq!(values[1]["integrity"]["sequence"], 2);
    assert_eq!(
        values[0]["integrity"]["stream_id"], values[1]["integrity"]["stream_id"],
        "meme flux avant redemarrage du leurre"
    );

    std::thread::sleep(Duration::from_millis(1800));
    let lines = fs::read_to_string(&ndjson)
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    assert_eq!(lines.len(), 2, "aucun doublon dans le ndjson apres reprise");
    let health_json = json_body(&health(health_port2));
    assert_eq!(health_json["accepted_events"], 2);

    kill_child(&mut decoy);
    kill_child(&mut sink);
}

#[test]
fn non_retryable_4xx_pauses_stream_and_keeps_spool() {
    let temp = TempDir::new("e2e-pause");
    let socket = temp.path.join("sink.sock");
    let listener = UnixListener::bind(&socket).expect("socket factice");
    listener
        .set_nonblocking(true)
        .expect("socket non bloquante");
    let stop = Arc::new(AtomicBool::new(false));
    let requests = Arc::new(AtomicUsize::new(0));
    let stop_thread = Arc::clone(&stop);
    let requests_thread = Arc::clone(&requests);
    let handle = std::thread::spawn(move || {
        while !stop_thread.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    requests_thread.fetch_add(1, Ordering::SeqCst);
                    let mut chunk = [0u8; 2048];
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                    let _ = stream.read(&mut chunk);
                    let _ = stream.write_all(
                        b"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    let _ = stream.flush();
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }
    });

    let decoy_port = free_port();
    let stderr_path = temp.path.join("decoy.stderr");
    let stderr_file = fs::File::create(&stderr_path).expect("stderr leurre");
    let mut command = decoy_command(&temp, decoy_port, &[]);
    command.stderr(Stdio::from(stderr_file));
    let mut decoy = ChildGuard::new(command.spawn().expect("lancement leurre"));
    assert!(
        wait_ready(decoy_port, Duration::from_secs(20)),
        "leurre non pret"
    );
    let response = send_raw(decoy_port, &fixture_raw("HP-001"));
    assert_eq!(status_of(&response), 200);

    let text = wait_file_contains(&stderr_path, "mis en pause", Duration::from_secs(15));
    assert!(
        text.contains("mis en pause"),
        "alerte stderr attendue sur refus non rejouable: {text:?}"
    );
    std::thread::sleep(Duration::from_millis(800));
    let spooled = read_spool_lines(&temp);
    assert_eq!(spooled.len(), 1, "le spool conserve l'evenement en pause");
    assert_eq!(
        requests.load(Ordering::SeqCst),
        1,
        "le flux en pause ne doit pas etre rejoue"
    );
    let ack_path = temp.path.join("spool/ack.json");
    if ack_path.exists() {
        let ack = fs::read_to_string(&ack_path).unwrap_or_default();
        assert!(
            ack.contains("\"through_seq\":0") || !ack.contains("\"through_seq\":1"),
            "aucun acquittement pour un lot refuse: {ack}"
        );
    }

    stop.store(true, Ordering::SeqCst);
    let _ = handle.join();
    kill_child(&mut decoy);
    let _ = fs::remove_file(&socket);
}

fn stop_with_sigterm(child: &mut std::process::Child) {
    let status = std::process::Command::new("kill")
        .arg("-TERM")
        .arg(child.id().to_string())
        .status()
        .expect("envoi SIGTERM");
    assert!(status.success(), "SIGTERM refuse");
    assert!(child.wait().expect("arret du leurre").success());
}

fn wait_spool_purged(temp: &TempDir) {
    let start = Instant::now();
    while !read_spool_lines(temp).is_empty() {
        assert!(
            start.elapsed() < Duration::from_secs(15),
            "purge du spool attendue"
        );
        std::thread::sleep(Duration::from_millis(30));
    }
}

#[test]
fn decoy_restarts_after_purge_and_delivers_pending_event() {
    let temp = TempDir::new("e2e-purge");
    let socket = temp.path.join("sink.sock");
    let ndjson = temp.path.join("events.ndjson");
    let extra = ["--replay-retention-ms=0".to_owned()];
    let mut sink = spawn_sink(&temp, free_port(), &socket, &ndjson, None);
    let decoy_port = free_port();
    let mut decoy = decoy_command(&temp, decoy_port, &extra)
        .spawn()
        .expect("lancement leurre");
    assert!(wait_ready(decoy_port, Duration::from_secs(20)));
    assert_eq!(
        status_of(&send_raw(decoy_port, &fixture_raw("HP-001"))),
        200
    );
    assert_eq!(
        wait_ndjson_lines(&ndjson, 1, Duration::from_secs(20)).len(),
        1
    );
    wait_spool_purged(&temp);

    // Sink arrete : le second evenement reste seul dans le journal (sequence 2).
    kill_child(&mut sink);
    assert_eq!(
        status_of(&send_raw(decoy_port, &fixture_raw("HP-001"))),
        200
    );
    assert_eq!(wait_lines(&temp, 1, Duration::from_secs(15)).len(), 1);
    stop_with_sigterm(&mut decoy);

    let decoy_port = free_port();
    let mut decoy = ChildGuard::new(
        decoy_command(&temp, decoy_port, &extra)
            .spawn()
            .expect("relance leurre"),
    );
    assert!(
        wait_ready(decoy_port, Duration::from_secs(20)),
        "le leurre doit redemarrer apres purge"
    );
    let mut sink = spawn_sink(&temp, free_port(), &socket, &ndjson, None);
    let lines = wait_ndjson_lines(&ndjson, 2, Duration::from_secs(20));
    assert_eq!(lines.len(), 2, "evenement restant livre");
    let values = json_lines(&lines);
    assert_eq!(values[1]["integrity"]["sequence"], 2);
    assert_eq!(
        values[0]["integrity"]["stream_id"],
        values[1]["integrity"]["stream_id"]
    );
    kill_child(&mut decoy);
    kill_child(&mut sink);
}

#[test]
fn bench_format_0_1_is_still_accepted_by_the_sink() {
    let temp = TempDir::new("e2e-format-0-1");
    let health_port = free_port();
    let socket = temp.path.join("sink.sock");
    let ndjson = temp.path.join("events.ndjson");
    let decoy_port = free_port();
    let mut sink = spawn_sink(&temp, health_port, &socket, &ndjson, None);
    let extra = ["--event-version".to_owned(), "wt.event/0.1".to_owned()];
    let mut decoy = ChildGuard::new(
        decoy_command(&temp, decoy_port, &extra)
            .spawn()
            .expect("lancement leurre"),
    );
    assert!(
        wait_ready(decoy_port, Duration::from_secs(20)),
        "leurre non pret"
    );
    let response = send_raw(decoy_port, &fixture_raw("HP-001"));
    assert_eq!(status_of(&response), 200);
    let lines = wait_ndjson_lines(&ndjson, 1, Duration::from_secs(20));
    let event = json_lines(&lines).pop().expect("evenement");
    assert_eq!(event["schema_version"], "wt.event/0.1");
    assert_eq!(event["source"]["established"], true);
    assert!(event.get("session_id").is_none());
    kill_child(&mut decoy);
    kill_child(&mut sink);
}

#[test]
fn events_of_one_connection_share_their_session() {
    let temp = TempDir::new("e2e-session");
    let health_port = free_port();
    let socket = temp.path.join("sink.sock");
    let ndjson = temp.path.join("events.ndjson");
    let decoy_port = free_port();
    let mut sink = spawn_sink(&temp, health_port, &socket, &ndjson, None);
    let mut decoy = ChildGuard::new(
        decoy_command(&temp, decoy_port, &[])
            .spawn()
            .expect("lancement leurre"),
    );
    assert!(
        wait_ready(decoy_port, Duration::from_secs(20)),
        "leurre non pret"
    );
    let mut stream =
        std::net::TcpStream::connect(("127.0.0.1", decoy_port)).expect("connexion leurre");
    for _ in 0..2 {
        std::io::Write::write_all(&mut stream, &fixture_raw("HP-001")).expect("ecriture");
    }
    let lines = wait_ndjson_lines(&ndjson, 2, Duration::from_secs(20));
    let events = json_lines(&lines);
    assert_eq!(events.len(), 2, "les deux evenements acceptes par le sink");
    assert_eq!(events[0]["session_id"], events[1]["session_id"]);
    assert_eq!(events[0]["source"]["port"], events[1]["source"]["port"]);
    assert_eq!(events[0]["transport_evidence"]["request_index"], 1);
    assert_eq!(events[1]["transport_evidence"]["request_index"], 2);
    drop(stream);
    kill_child(&mut decoy);
    kill_child(&mut sink);
}
