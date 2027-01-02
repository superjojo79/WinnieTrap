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

use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use common::*;

fn read_until_eof(stream: &mut TcpStream) -> Vec<u8> {
    let mut response = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(count) => response.extend_from_slice(&chunk[..count]),
            Err(error)
                if error.kind() == ErrorKind::WouldBlock || error.kind() == ErrorKind::TimedOut =>
            {
                panic!("le serveur n'a pas ferme la connexion a temps");
            }
            Err(error) => panic!("lecture impossible: {error}"),
        }
    }
    response
}

fn spawn_decoy(temp: &TempDir, port: u16, extra: &[String]) -> ChildGuard {
    let child = ChildGuard::new(
        decoy_command(temp, port, extra)
            .spawn()
            .expect("lancement winnietrap-decoy"),
    );
    assert!(wait_ready(port, Duration::from_secs(25)), "leurre non pret");
    child
}

#[test]
fn happy_path_traversal_response_and_chained_event() {
    let temp = TempDir::new("http-happy");
    let port = free_port();
    let mut child = spawn_decoy(&temp, port, &[]);
    let response = send_raw(port, &fixture_raw("HP-001"));
    assert_eq!(status_of(&response), 200, "statut traversee");
    let text = String::from_utf8_lossy(&response);
    assert!(
        text.starts_with("HTTP/1.1 200"),
        "ligne de statut: {text:?}"
    );
    assert_eq!(header_value(&text, "Content-Type"), Some("text/plain"));
    assert!(
        text.contains("Server: Apache/2.4.49 (Unix)"),
        "banniere emulee absente"
    );
    let body = String::from_utf8_lossy(body_of(&response)).into_owned();
    assert!(
        body.contains("root:x:0:0"),
        "corps passwd synthetique attendu: {body:?}"
    );
    assert!(!body.contains("honeypot") && !body.to_ascii_lowercase().contains("winnietrap"));

    let lines = wait_lines(&temp, 1, Duration::from_secs(10));
    assert_eq!(lines.len(), 1, "un evenement attendu: {lines:?}");
    let values = json_lines(&lines);
    let event = values.first().expect("valeur json");
    assert_eq!(event["schema_version"], "wt.event/0.2");
    assert_eq!(event["event_kind"], "rule_event");
    let types = event_types(&lines);
    assert!(
        types.iter().any(|kind| kind == "wt.http.path_traversal"),
        "types: {types:?}"
    );
    assert_eq!(event["integrity"]["sequence"], 1);
    assert_eq!(event["integrity"]["prev_hash"], "0".repeat(64));
    let stream = event["integrity"]["stream_id"].as_str().unwrap_or("");
    assert_eq!(stream.len(), 36);
    kill_child(&mut child);
}

#[test]
fn traversal_variants_are_classified_as_attacks() {
    let temp = TempDir::new("http-variants");
    let port = free_port();
    let mut child = spawn_decoy(&temp, port, &[]);
    let attack = "wt.http.path_traversal";
    let probe = "wt.http.unmatched";
    let cases: [(&str, u16, &str); 8] = [
        ("EP-002", 404, attack),
        ("HP-006", 200, attack),
        ("HP-007", 403, attack),
        ("HP-008", 200, attack),
        ("BD-019", 404, attack),
        ("BD-017", 404, probe),
        ("BD-018", 404, probe),
        ("BD-014", 405, probe),
    ];
    for (index, (case, status, kind)) in cases.into_iter().enumerate() {
        let response = send_raw(port, &fixture_raw(case));
        assert_eq!(status_of(&response), status, "cas {case}");
        let lines = wait_lines(&temp, index + 1, Duration::from_secs(10));
        assert_eq!(lines.len(), index + 1, "un seul evenement pour {case}");
        let event = json_lines(&lines).pop().expect("evenement");
        assert_eq!(event["rule_event"]["type"], kind, "cas {case}");
        let severity = if kind == attack { "high" } else { "low" };
        assert_eq!(event["rule_event"]["severity"], severity, "cas {case}");
    }
    kill_child(&mut child);
}

#[test]
fn attacks_are_detected_on_every_request_of_a_connection() {
    let temp = TempDir::new("http-reuse");
    let port = free_port();
    let mut child = spawn_decoy(&temp, port, &[]);
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connexion");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("delai de lecture");
    for case in ["FP-001", "HP-004", "HP-001", "HP-001", "HP-007"] {
        stream.write_all(&fixture_raw(case)).expect("ecriture");
    }
    stream
        .shutdown(std::net::Shutdown::Write)
        .expect("fin d'ecriture");
    let text = String::from_utf8_lossy(&read_until_eof(&mut stream)).into_owned();
    let statuses = text
        .match_indices("HTTP/1.1 ")
        .filter_map(|(index, prefix)| text.get(index + prefix.len()..index + prefix.len() + 3))
        .collect::<Vec<_>>();
    assert_eq!(statuses, ["200", "403", "200", "200", "403"]);
    let lines = wait_lines(&temp, 5, Duration::from_secs(10));
    assert_eq!(
        event_types(&lines),
        [
            "wt.http.unmatched",
            "wt.http.unmatched",
            "wt.http.path_traversal",
            "wt.http.path_traversal",
            "wt.http.path_traversal"
        ]
    );
    kill_child(&mut child);
}

#[test]
fn root_and_options_look_like_a_default_server() {
    let temp = TempDir::new("http-root");
    let port = free_port();
    let mut child = spawn_decoy(&temp, port, &[]);
    for (index, case) in ["FP-001", "FP-008", "HP-010"].into_iter().enumerate() {
        let response = send_raw(port, &fixture_raw(case));
        assert_eq!(status_of(&response), 200, "cas {case}");
        let text = String::from_utf8_lossy(&response).into_owned();
        assert_eq!(
            header_value(&text, "Server"),
            Some("Apache/2.4.49 (Unix)"),
            "cas {case}"
        );
        let body = body_of(&response);
        match case {
            "FP-001" => assert!(!body.is_empty()),
            "HP-010" => {
                assert!(body.is_empty());
                assert_eq!(header_value(&text, "Allow"), Some("GET,POST,OPTIONS,HEAD"));
                assert_eq!(header_value(&text, "Content-Length"), Some("0"));
            }
            _ => assert!(body.is_empty()),
        }
        let lines = wait_lines(&temp, index + 1, Duration::from_secs(10));
        assert_eq!(
            event_types(&lines).last().map(String::as_str),
            Some("wt.http.unmatched"),
            "cas {case}"
        );
    }
    kill_child(&mut child);
}

#[test]
fn post_body_is_kept_in_raw_capture() {
    let temp = TempDir::new("http-raw-capture");
    let port = free_port();
    let mut child = spawn_decoy(&temp, port, &[]);
    let request = fixture_raw("EP-005");
    assert!(request.ends_with(b"\r\n\r\nhello"), "corps attendu");
    assert_eq!(status_of(&send_raw(port, &request)), 404);
    let lines = wait_lines(&temp, 1, Duration::from_secs(10));
    let event = json_lines(&lines).pop().expect("evenement");
    let raw = &event["capture"]["raw"];
    assert_eq!(raw["value"], wt_core::base64url_encode(&request));
    assert_eq!(raw["observed_bytes"], request.len());
    assert_eq!(raw["truncated"], false);
    kill_child(&mut child);
}

#[test]
fn error_paths_are_classified_by_core() {
    let temp = TempDir::new("http-errors");
    let port = free_port();
    let mut child = spawn_decoy(&temp, port, &[]);
    let cases: [(&str, u16); 8] = [
        ("EP-001", 505),
        ("EP-003", 501),
        ("EP-004", 400),
        ("BD-004", 400),
        ("BD-005", 501),
        ("BD-006", 501),
        ("BD-008", 400),
        ("BD-009", 431),
    ];
    for (case, expected) in cases {
        let response = send_raw(port, &fixture_raw(case));
        assert_eq!(status_of(&response), expected, "cas {case}");
    }
    let lines = wait_lines(&temp, cases.len(), Duration::from_secs(10));
    assert_eq!(lines.len(), cases.len(), "un evenement input.error par cas");
    let kinds = json_lines(&lines)
        .iter()
        .filter_map(|value| value["event_kind"].as_str().map(str::to_owned))
        .collect::<Vec<_>>();
    assert!(
        kinds.iter().all(|kind| kind == "input_error"),
        "kinds: {kinds:?}"
    );
    let codes = error_codes(&lines);
    assert!(codes.contains(&"unsupported_version".to_owned()));
    assert!(codes.contains(&"unsupported_method".to_owned()));
    assert!(codes.contains(&"malformed_request".to_owned()));
    assert!(codes.contains(&"ambiguous_framing".to_owned()));
    assert!(codes.contains(&"unsupported_transfer_coding".to_owned()));
    assert!(codes.contains(&"limit_exceeded".to_owned()));
    kill_child(&mut child);
}

#[test]
fn attack_followed_by_extra_bytes_is_served_and_recorded_as_attack() {
    let temp = TempDir::new("http-trailing");
    let port = free_port();
    let mut decoy = spawn_decoy(&temp, port, &[]);
    // Requete proche de la borne : les octets en trop la font depasser au tampon.
    let mut request =
        b"GET /cgi-bin/.%2e/%2e%2e/%2e%2e/etc/passwd HTTP/1.1\r\nHost: web-intranet-01\r\n"
            .to_vec();
    for index in 0..11 {
        request.extend_from_slice(format!("X-Pad-{index:02}: {}\r\n", "p".repeat(1000)).as_bytes());
    }
    request.extend_from_slice(b"\r\n");
    request.extend_from_slice(&[b'A'; 8000]);
    let response = send_raw(port, &request);
    assert_eq!(status_of(&response), 200);
    let lines = wait_lines(&temp, 1, Duration::from_secs(10));
    assert_eq!(
        event_types(&lines).first().map(String::as_str),
        Some("wt.http.path_traversal")
    );
    kill_child(&mut decoy);
}

#[test]
fn boundaries_headers_target_and_default_resources() {
    let temp = TempDir::new("http-bounds");
    let port = free_port();
    let mut child = spawn_decoy(&temp, port, &[]);

    // BD-007 : cible de 4096 octets -> ressource inconnue 404 + unmatched.
    let response = send_raw(port, &fixture_raw("BD-007"));
    assert_eq!(status_of(&response), 404, "BD-007");
    let lines = wait_lines(&temp, 1, Duration::from_secs(10));
    assert!(
        event_types(&lines)
            .iter()
            .any(|kind| kind == "wt.http.unmatched"),
        "unmatched attendu pour BD-007"
    );

    // FP-003 : robots.txt par defaut, sans perdre wt.http.unmatched.
    let response = send_raw(port, &fixture_raw("FP-003"));
    assert_eq!(status_of(&response), 200, "FP-003");
    assert_eq!(body_of(&response), b"User-agent: *\nDisallow: /cgi-bin/\n");
    let lines = wait_lines(&temp, 2, Duration::from_secs(10));
    let unmatched_count = event_types(&lines)
        .iter()
        .filter(|kind| kind.as_str() == "wt.http.unmatched")
        .count();
    assert!(unmatched_count >= 2, "unmatched BD-007 et FP-003 conserves");

    // FP-004 : favicon par defaut.
    let response = send_raw(port, &fixture_raw("FP-004"));
    assert_eq!(status_of(&response), 200, "FP-004");
    assert_eq!(
        header_value(&String::from_utf8_lossy(&response), "Content-Type"),
        Some("image/x-icon")
    );
    let digest = wt_core::hex_lower(&wt_core::sha256_bytes(body_of(&response)));
    assert_eq!(
        digest,
        "11cbf830db3e729fd94ef14e3d284ed540cd44d9697a013d87baed0976d0b205"
    );

    // FP-005 : HTTP/1.0 ferme et repond en HTTP/1.0.
    let response = send_raw(port, &fixture_raw("FP-005"));
    assert_eq!(status_of(&response), 200, "FP-005");
    assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.0 200"));

    // FP-006 et BD-015 : HEAD sans corps.
    let response = send_raw(port, &fixture_raw("FP-006"));
    assert_eq!(status_of(&response), 200, "FP-006");
    assert!(body_of(&response).is_empty(), "HEAD robots sans corps");
    let response = send_raw(port, &fixture_raw("BD-015"));
    assert_eq!(status_of(&response), 200, "BD-015");
    assert!(body_of(&response).is_empty(), "HEAD traversee sans corps");
    let lines = wait_lines(&temp, 6, Duration::from_secs(10));
    assert!(
        event_types(&lines)
            .iter()
            .any(|kind| kind == "wt.http.path_traversal"),
        "evenement de traversee attendu pour BD-015: {:?}",
        event_types(&lines)
    );
    kill_child(&mut child);
}

#[test]
fn keep_alive_serves_multiple_requests_on_one_connection() {
    let temp = TempDir::new("http-keepalive");
    let port = free_port();
    let mut child = spawn_decoy(&temp, port, &[]);
    let one = b"GET /absente HTTP/1.1\r\nHost: web-intranet-01\r\n\r\n".to_vec();
    let mut two = one.clone();
    two.extend_from_slice(&one);
    let response = send_raw(port, &two);
    let text = String::from_utf8_lossy(&response);
    assert_eq!(
        text.matches("HTTP/1.1 404").count(),
        2,
        "deux reponses sur la meme connexion: {text:?}"
    );
    assert!(text.contains("Connection: keep-alive"));
    let lines = wait_lines(&temp, 2, Duration::from_secs(10));
    assert_eq!(lines.len(), 2);
    assert_eq!(
        event_types(&lines)
            .iter()
            .filter(|kind| kind.as_str() == "wt.http.unmatched")
            .count(),
        2
    );
    kill_child(&mut child);
}

#[test]
fn spool_saturation_returns_503_and_closes_without_loss() {
    let temp = TempDir::new("http-saturation");
    let port = free_port();
    let extra = vec![
        "--spool-events".to_owned(),
        "2".to_owned(),
        "--spool-bytes".to_owned(),
        "1000000".to_owned(),
        "--spool-reserve-events".to_owned(),
        "1".to_owned(),
        "--spool-reserve-bytes".to_owned(),
        "1000".to_owned(),
    ];
    let mut child = spawn_decoy(&temp, port, &extra);
    let request = b"GET / HTTP/1.1\r\nHost: web-intranet-01\r\nConnection: close\r\n\r\n";
    let first = send_raw(port, request);
    assert_eq!(status_of(&first), 200, "premiere requete capturee");
    let lines = wait_lines(&temp, 1, Duration::from_secs(10));
    assert_eq!(lines.len(), 1);
    let second = send_raw(port, request);
    assert_eq!(status_of(&second), 503, "saturation: 503 neutre");
    let text = String::from_utf8_lossy(&second);
    assert!(
        text.contains("Connection: close"),
        "fermeture sur saturation"
    );
    std::thread::sleep(Duration::from_millis(100));
    let lines = read_spool_lines(&temp);
    assert_eq!(lines.len(), 1, "aucun evenement perdu ni invente");
    kill_child(&mut child);
}

#[test]
fn restart_with_existing_spool_creates_new_stream_and_continues() {
    let temp = TempDir::new("http-restart");
    let port1 = free_port();
    let mut child = spawn_decoy(&temp, port1, &[]);
    let response = send_raw(port1, &fixture_raw("HP-001"));
    assert_eq!(status_of(&response), 200);
    let first = wait_lines(&temp, 1, Duration::from_secs(10));
    assert_eq!(first.len(), 1);
    kill_child(&mut child);
    std::thread::sleep(Duration::from_millis(100));

    let port2 = free_port();
    let mut child = spawn_decoy(&temp, port2, &[]);
    let response = send_raw(port2, &fixture_raw("HP-001"));
    assert_eq!(status_of(&response), 200);
    let lines = wait_lines(&temp, 2, Duration::from_secs(10));
    assert_eq!(lines.len(), 2, "aucune perte apres redemarrage");
    let values = json_lines(&lines);
    let stream1 = values[0]["integrity"]["stream_id"].as_str().unwrap_or("");
    let stream2 = values[1]["integrity"]["stream_id"].as_str().unwrap_or("");
    assert_ne!(
        stream1, stream2,
        "nouveau stream_id apres redemarrage (D14)"
    );
    assert_eq!(values[0]["integrity"]["sequence"], 1);
    assert_eq!(values[1]["integrity"]["sequence"], 1);
    kill_child(&mut child);
}

fn strip_date(response: &[u8]) -> Vec<u8> {
    let Some(split) = response.windows(4).position(|window| window == b"\r\n\r\n") else {
        return response.to_vec();
    };
    let head = String::from_utf8_lossy(&response[..split]);
    let kept: Vec<&str> = head
        .split("\r\n")
        .filter(|line| !line.starts_with("Date:"))
        .collect();
    let mut out = kept.join("\r\n").into_bytes();
    out.extend_from_slice(&response[split..]);
    out
}

#[test]
fn same_seed_gives_same_responses() {
    let temp1 = TempDir::new("http-det1");
    let port1 = free_port();
    let mut child1 = spawn_decoy(&temp1, port1, &[]);
    let first = send_raw(port1, &fixture_raw("HP-001"));
    assert_eq!(status_of(&first), 200);
    kill_child(&mut child1);

    let temp2 = TempDir::new("http-det2");
    let port2 = free_port();
    let mut child2 = spawn_decoy(&temp2, port2, &[]);
    let second = send_raw(port2, &fixture_raw("HP-001"));
    assert_eq!(status_of(&second), 200);
    kill_child(&mut child2);

    assert_eq!(strip_date(&first), strip_date(&second));
}

#[test]
fn closing_requests_shut_down_connection_promptly() {
    let temp = TempDir::new("http-close");
    let port = free_port();
    let mut child = spawn_decoy(&temp, port, &[]);
    let cases: [&[u8]; 2] = [
        b"GET /absente HTTP/1.0\r\n\r\n",
        b"GET /absente HTTP/1.1\r\nHost: web-intranet-01\r\nConnection: close\r\n\r\n",
    ];
    for request in cases {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connexion");
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        stream.write_all(request).expect("ecriture");
        let response = read_until_eof(&mut stream);
        assert_eq!(status_of(&response), 404);
        let text = String::from_utf8_lossy(&response);
        assert!(
            text.contains("Connection: close"),
            "fermeture attendue: {text:?}"
        );
    }
    kill_child(&mut child);
}

/// Une seule adresse ouvre 128 connexions lentes ; une autre doit etre servie.
/// Linux seulement : toute la plage 127.0.0.0/8 y est locale.
#[cfg(target_os = "linux")]
#[test]
fn slow_connections_from_one_address_do_not_block_another() {
    let temp = TempDir::new("http-slow-source");
    let port = free_port();
    let mut child = spawn_decoy(&temp, port, &[]);
    let mut slow: Vec<TcpStream> = (0..128)
        .map(|_| TcpStream::connect(("127.0.0.1", port)).expect("connexion lente"))
        .collect();
    for stream in &mut slow {
        // Les connexions au-dela du quota sont deja fermees par le leurre.
        let _ = stream.write_all(b"GET / HTTP/1.1\r\nX: ");
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let response = runtime.block_on(async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.2:0".parse().unwrap()).unwrap();
        let mut stream = socket
            .connect(format!("127.0.0.1:{port}").parse().unwrap())
            .await
            .unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(4), stream.read_to_end(&mut response))
            .await
            .expect("client legitime bloque")
            .unwrap();
        response
    });
    assert!(response.starts_with(b"HTTP/1.1 "), "reponse attendue");
    let events = json_lines(&wait_lines(&temp, 1, Duration::from_secs(4)));
    assert_eq!(events.len(), 1, "aucun evenement par connexion refusee");
    assert_eq!(events[0]["source"]["ip"], "127.0.0.2");

    // 128 tentatives, 16 places : 112 refus, reportes au plus une fois par seconde.
    let state_path = temp.path.join("spool/state.json");
    let started = std::time::Instant::now();
    loop {
        let refused = std::fs::read_to_string(&state_path)
            .ok()
            .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
            .and_then(|state| state["refused_connections"].as_u64());
        if refused == Some(112) {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "refus comptes: {refused:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    kill_child(&mut child);
}
