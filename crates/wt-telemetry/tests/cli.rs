//! Le binaire `wt-receiver`, tel qu'on le lance.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::indexing_slicing))]

use std::process::Command;

fn binary() -> Command {
    Command::new(env!("CARGO_BIN_EXE_wt-receiver"))
}

#[test]
fn bad_arguments_fail_with_the_usage() {
    let output = binary().arg("--autre").output().unwrap();
    assert!(!output.status.success());
    let text = String::from_utf8(output.stderr).unwrap();
    assert!(text.contains("usage: wt-receiver"), "{text}");
}

#[cfg(unix)]
#[test]
fn it_serves_until_stopped() {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::time::Duration;

    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let root = std::env::temp_dir().join(format!("wt-rx-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let socket = root.join("rx.sock");
    let mut child = binary()
        .arg("--socket")
        .arg(&socket)
        .arg("--store")
        .arg(root.join("store"))
        .arg("--schema")
        .arg(repo.join("schema"))
        .arg("--rules")
        .arg(repo.join("rules"))
        .spawn()
        .unwrap();
    let mut stream = None;
    for _ in 0..200 {
        if let Ok(connected) = UnixStream::connect(&socket) {
            stream = Some(connected);
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let mut response = String::new();
    if let Some(mut stream) = stream {
        let _ = stream.write_all(b"GET /v1/events HTTP/1.1\r\n\r\n");
        let _ = stream.read_to_string(&mut response);
    }
    let running = child.try_wait().unwrap().is_none();
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&root);
    assert!(running);
    assert!(response.starts_with("HTTP/1.1 405 "), "{response}");
}
