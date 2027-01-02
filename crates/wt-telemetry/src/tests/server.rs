use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::Mutex;

use super::{DAY_ONE, STREAM, body, open, scratch, seal};
use crate::server::{MAX_CONNECTIONS, MAX_HEAD_BYTES, bind, serve};
use crate::store::MAX_BATCH_BYTES;

fn run<F: Future<Output = ()>>(future: F) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future);
}

fn start(root: &Path) -> PathBuf {
    let socket = root.join("rx.sock");
    let store = open(&root.join("store")).unwrap();
    let listener = bind(&socket).unwrap();
    tokio::spawn(serve(listener, Arc::new(Mutex::new(store))));
    socket
}

async fn exchange(socket: &Path, parts: &[&[u8]]) -> String {
    let mut stream = UnixStream::connect(socket).await.unwrap();
    for part in parts {
        // Le serveur peut avoir deja refuse et ferme.
        if stream.write_all(part).await.is_err() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let _ = stream.shutdown().await;
    let mut response = String::new();
    let _ = stream.read_to_string(&mut response).await;
    response
}

fn head(length: usize) -> String {
    format!("POST /v1/events HTTP/1.1\r\nHost: sink\r\nContent-Length: {length}\r\n\r\n")
}

#[test]
fn a_batch_is_stored_and_acknowledged_even_when_fragmented() {
    let root = scratch("srv-happy");
    run(async {
        let socket = start(&root);
        assert_eq!(
            fs::metadata(&socket).unwrap().permissions().mode() & 0o777,
            0o660
        );
        let payload = body(&seal(STREAM, &[DAY_ONE], 1));
        let request = [head(payload.len()).into_bytes(), payload].concat();
        let (first, rest) = request.split_at(10);
        let (second, third) = rest.split_at(200);
        let response = exchange(&socket, &[first, second, third]).await;
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
        assert!(response.ends_with(&format!(
            "{{\"schema_version\":\"wt.sink.ack/0.1\",\"stream_id\":\"{STREAM}\",\"through_seq\":1,\"accepted\":1}}"
        )));
    });
    let _ = fs::remove_dir_all(root);
}

#[test]
fn bad_requests_are_refused() {
    let root = scratch("srv-refused");
    run(async {
        let socket = start(&root);
        let long = format!(
            "POST /v1/events HTTP/1.1\r\nX: {}",
            "a".repeat(MAX_HEAD_BYTES)
        );
        for (request, status, code) in [
            ("rien\r\n\r\n".to_owned(), 400, "requete malformee"),
            (
                "GET /v1/events HTTP/1.1\r\n\r\n".to_owned(),
                405,
                "methode refusee",
            ),
            (
                "POST /autre HTTP/1.1\r\n\r\n".to_owned(),
                404,
                "chemin inconnu",
            ),
            (
                "POST /v1/events HTTP/1.1\r\n\r\n".to_owned(),
                411,
                "longueur obligatoire",
            ),
            (
                "POST /v1/events HTTP/1.1\r\nContent-Length: +1\r\n\r\n".to_owned(),
                400,
                "longueur invalide",
            ),
            (
                "POST /v1/events HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n"
                    .to_owned(),
                400,
                "longueur invalide",
            ),
            (
                "POST /v1/events HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n".to_owned(),
                400,
                "codage de transfert refuse",
            ),
            (head(MAX_BATCH_BYTES + 1), 413, "lot trop grand"),
            // A la borne exacte, le corps est attendu.
            (head(MAX_BATCH_BYTES), 400, "requete tronquee"),
            (head(10), 400, "requete tronquee"),
            (long, 400, "tete trop longue"),
            (
                format!("{}x\n", head(2)),
                400,
                "version d'enveloppe refusee",
            ),
        ] {
            let response = exchange(&socket, &[request.as_bytes()]).await;
            assert!(
                response.starts_with(&format!("HTTP/1.1 {status} ")),
                "{code}: {response}"
            );
            assert!(
                response.ends_with(&format!("{{\"error\":\"{code}\"}}")),
                "{response}"
            );
        }
    });
    let _ = fs::remove_dir_all(root);
}

#[test]
fn connections_are_capped_and_silent_ones_expire() {
    let root = scratch("srv-cap");
    run(async {
        let socket = start(&root);
        let mut idle = Vec::new();
        for _ in 0..MAX_CONNECTIONS {
            idle.push(UnixStream::connect(&socket).await.unwrap());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        let request: &[&[u8]] = &[b"GET /v1/events HTTP/1.1\r\n\r\n"];
        let blocked = tokio::time::timeout(Duration::from_secs(1), exchange(&socket, request));
        assert!(blocked.await.is_err());
        // Les connexions muettes sont coupees au bout du delai de lecture.
        let mut closed = String::new();
        let read =
            tokio::time::timeout(Duration::from_secs(6), idle[0].read_to_string(&mut closed));
        assert_eq!(read.await.unwrap().unwrap(), 0);
        assert!(
            exchange(&socket, request)
                .await
                .starts_with("HTTP/1.1 405 ")
        );
    });
    let _ = fs::remove_dir_all(root);
}

#[test]
fn only_an_abandoned_socket_is_replaced() {
    let root = scratch("srv-bind");
    run(async {
        let path = root.join("rx.sock");
        let live = bind(&path).unwrap();
        assert!(bind(&path).is_err());
        drop(live);
        drop(bind(&path).unwrap());
        let file = root.join("fichier");
        fs::write(&file, b"precieux").unwrap();
        assert!(bind(&file).is_err());
        assert_eq!(fs::read(&file).unwrap(), b"precieux");
        assert!(bind(&root.join("fichier/rx.sock")).is_err());
    });
    let _ = fs::remove_dir_all(root);
}

#[test]
fn a_head_of_exactly_the_limit_is_still_read() {
    let root = scratch("srv-head");
    run(async {
        let socket = start(&root);
        let mut head = "POST /v1/events HTTP/1.1\r\nX: ".to_owned();
        head.push_str(&"a".repeat(MAX_HEAD_BYTES - head.len()));
        let response = exchange(&socket, &[head.as_bytes(), b"\r\n\r\n"]).await;
        assert!(response.starts_with("HTTP/1.1 411 "), "{response}");
    });
    let _ = fs::remove_dir_all(root);
}
