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
use std::process::{Command, Stdio};

use common::*;

fn assert_startup_failure(mut command: Command, port: u16, label: &str) {
    let output = command
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("execution binaire");
    assert!(!output.status.success(), "{label}: doit echouer");
    assert!(
        !String::from_utf8_lossy(&output.stderr).trim().is_empty(),
        "{label}: stderr attendu"
    );
    assert!(
        port_is_free(port),
        "{label}: le port ne doit pas etre ecoute"
    );
}

#[test]
fn decoy_rejects_invalid_seed_without_listening() {
    let temp = TempDir::new("cli-seed");
    let port = free_port();
    let mut command = Command::new(env!("CARGO_BIN_EXE_winnietrap-decoy"));
    command
        .arg("--rule")
        .arg(repo_root().join("rules/WT-R-0001"))
        .arg("--decoy")
        .arg(repo_root().join("decoys/apache-2.4.49"))
        .arg("--schema")
        .arg(repo_root().join("schema"))
        .arg("--listen")
        .arg(format!("127.0.0.1:{port}"))
        .arg("--spool-dir")
        .arg(temp.path.join("spool"))
        .arg("--sink-socket")
        .arg(temp.path.join("sink.sock"))
        .arg("--seed")
        .arg("ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef0123456789");
    assert_startup_failure(command, port, "graine majuscule");
}

#[test]
fn decoy_rejects_short_seed_and_missing_required_flag() {
    let temp = TempDir::new("cli-short");
    let port = free_port();
    let mut bad = Command::new(env!("CARGO_BIN_EXE_winnietrap-decoy"));
    bad.arg("--rule")
        .arg(repo_root().join("rules/WT-R-0001"))
        .arg("--decoy")
        .arg(repo_root().join("decoys/apache-2.4.49"))
        .arg("--schema")
        .arg(repo_root().join("schema"))
        .arg("--listen")
        .arg(format!("127.0.0.1:{port}"))
        .arg("--spool-dir")
        .arg(temp.path.join("spool"))
        .arg("--sink-socket")
        .arg(temp.path.join("sink.sock"))
        .arg("--seed")
        .arg("00");
    assert_startup_failure(bad, port, "graine courte");

    let missing = Command::new(env!("CARGO_BIN_EXE_winnietrap-decoy"));
    assert_startup_failure(missing, port, "arguments absents");
}

#[test]
fn decoy_rejects_missing_schema_and_inconsistent_profile() {
    let temp = TempDir::new("cli-schema");
    let port = free_port();
    let mut missing_schema = Command::new(env!("CARGO_BIN_EXE_winnietrap-decoy"));
    missing_schema
        .arg("--rule")
        .arg(repo_root().join("rules/WT-R-0001"))
        .arg("--decoy")
        .arg(repo_root().join("decoys/apache-2.4.49"))
        .arg("--schema")
        .arg(temp.path.join("schema-absent"))
        .arg("--listen")
        .arg(format!("127.0.0.1:{port}"))
        .arg("--spool-dir")
        .arg(temp.path.join("spool"))
        .arg("--sink-socket")
        .arg(temp.path.join("sink.sock"))
        .arg("--seed")
        .arg(SEED);
    assert_startup_failure(missing_schema, port, "schema absent");

    // Profil coherent au schema mais fidelity.target divergent de la regle.
    let bad_decoy = temp.path.join("apache-2.4.49");
    fs::create_dir_all(&bad_decoy).expect("repertoire leurre");
    let profile_text = fs::read_to_string(repo_root().join("decoys/apache-2.4.49/profile.json"))
        .expect("profil source");
    let mut profile: serde_json::Value = serde_json::from_str(&profile_text).expect("json profil");
    profile["fidelity"]["target"] = serde_json::Value::String("automated_surface".to_owned());
    fs::write(
        bad_decoy.join("profile.json"),
        serde_json::to_string(&profile).expect("serialisation profil"),
    )
    .expect("ecriture profil");
    let mut inconsistent = Command::new(env!("CARGO_BIN_EXE_winnietrap-decoy"));
    inconsistent
        .arg("--rule")
        .arg(repo_root().join("rules/WT-R-0001"))
        .arg("--decoy")
        .arg(&bad_decoy)
        .arg("--schema")
        .arg(repo_root().join("schema"))
        .arg("--listen")
        .arg(format!("127.0.0.1:{port}"))
        .arg("--spool-dir")
        .arg(temp.path.join("spool"))
        .arg("--sink-socket")
        .arg(temp.path.join("sink.sock"))
        .arg("--seed")
        .arg(SEED);
    assert_startup_failure(inconsistent, port, "profil incoherent");
}

#[test]
fn sink_rejects_missing_rules_or_schema_without_listening() {
    let temp = TempDir::new("cli-sink");
    let health_port = free_port();
    let socket = temp.path.join("sink.sock");
    let ndjson = temp.path.join("events.ndjson");
    let mut command = Command::new(env!("CARGO_BIN_EXE_wt-test-sink"));
    command
        .arg("--socket")
        .arg(&socket)
        .arg("--ndjson")
        .arg(&ndjson)
        .arg("--test-listen")
        .arg(format!("127.0.0.1:{health_port}"))
        .arg("--schema")
        .arg(repo_root().join("schema"))
        .arg("--rules")
        .arg(temp.path.join("rules-absent"));
    assert_startup_failure(command, health_port, "regles absentes");

    let mut missing_schema = Command::new(env!("CARGO_BIN_EXE_wt-test-sink"));
    missing_schema
        .arg("--socket")
        .arg(&socket)
        .arg("--ndjson")
        .arg(&ndjson)
        .arg("--test-listen")
        .arg(format!("127.0.0.1:{health_port}"))
        .arg("--schema")
        .arg(temp.path.join("schema-absent"))
        .arg("--rules")
        .arg(repo_root().join("rules"));
    assert_startup_failure(missing_schema, health_port, "schema sink absent");

    let missing = Command::new(env!("CARGO_BIN_EXE_wt-test-sink"));
    assert_startup_failure(missing, health_port, "arguments sink absents");
}

#[cfg(windows)]
#[test]
fn windows_decoy_serves_http_and_spools_without_sink_socket() {
    use std::process::Stdio;
    use std::time::Duration;

    let temp = TempDir::new("win-decoy");
    let port = free_port();
    let stderr_path = temp.path.join("stderr.log");
    let stderr_file = fs::File::create(&stderr_path).expect("fichier stderr");
    let mut command = decoy_command(&temp, port, &[]);
    command.stderr(Stdio::from(stderr_file));
    let mut child = ChildGuard::new(command.spawn().expect("lancement leurre"));
    assert!(wait_ready(port, Duration::from_secs(20)), "leurre non pret");
    let response = send_raw(
        port,
        b"GET / HTTP/1.1\r\nHost: web-intranet-01\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status_of(&response), 200);
    let lines = wait_lines(&temp, 1, Duration::from_secs(10));
    assert!(!lines.is_empty(), "evenement spool attendu");
    assert!(
        event_types(&lines)
            .iter()
            .any(|kind| kind == "wt.http.unmatched"),
        "evenement unmatched attendu: {:?}",
        event_types(&lines)
    );
    let mut message = String::new();
    for _ in 0..50 {
        message = fs::read_to_string(&stderr_path).unwrap_or_default();
        if message.contains("socket Unix indisponible") {
            break;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    assert!(
        message.contains("socket Unix indisponible"),
        "message Windows attendu dans stderr: {message:?}"
    );
    kill_child(&mut child);
}
