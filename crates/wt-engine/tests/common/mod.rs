#![allow(dead_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::uninlined_format_args,
    clippy::manual_let_else
)]

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const SEED: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

static COUNTER: AtomicU64 = AtomicU64::new(0);

pub fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

pub struct TempDir {
    pub path: PathBuf,
}

impl TempDir {
    pub fn new(label: &str) -> Self {
        let unique = COUNTER.fetch_add(1, Ordering::SeqCst);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "wt-engine-{label}-{}-{nanos}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("creation repertoire temporaire");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

pub fn fixture_raw(case: &str) -> Vec<u8> {
    if case == "BD-009" {
        let mut data = String::from(
            "GET /cgi-bin/ HTTP/1.1\r\nHost: web-intranet-01\r\nUser-Agent: boundary/1.0\r\n",
        );
        for index in 1..=63 {
            data.push_str(&format!("X-Pad-{index:02}: p\r\n"));
        }
        data.push_str("\r\n");
        return data.into_bytes();
    }
    let path = repo_root().join(format!("rules/WT-R-0001/fixtures/{case}.txt"));
    let text = fs::read_to_string(&path).expect("fixture lisible");
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("# raw_b64 = ") {
            let encoded = rest.trim();
            if !encoded.is_empty() && !encoded.starts_with('(') {
                let raw = wt_core::base64_standard_decode(encoded).expect("base64 fixture");
                return raw;
            }
        }
    }
    let marker = "----- DEBUT OCTETS DE LA REQUETE -----";
    let end_marker = "----- FIN OCTETS DE LA REQUETE -----";
    if let (Some(start), Some(end)) = (text.find(marker), text.find(end_marker))
        && end > start
    {
        let slice = &text[start + marker.len()..end];
        let slice = slice.strip_prefix("\r\n").unwrap_or(slice);
        let slice = slice.strip_prefix('\n').unwrap_or(slice);
        let slice = slice.strip_suffix("\r\n").unwrap_or(slice);
        let slice = slice.strip_suffix('\n').unwrap_or(slice);
        return slice.as_bytes().to_vec();
    }
    panic!("fixture {case} sans octets exploitables");
}

/// Port libre, choisi sans jamais ouvrir de socket d'ecoute. Un `bind` d'essai
/// peut etre herite, entre `fork` et `exec`, par le processus qu'un autre test
/// lance : il accepte alors une connexion a la place du leurre, qui semble pret
/// trop tot. Chaque processus de test a sa tranche, sous la plage ephemere
/// (32768 et plus sous Linux, 49152 et plus sous Windows).
pub fn free_port() -> u16 {
    const FIRST: u32 = 20_000;
    const SLICES: u32 = 375;
    const SLICE_PORTS: u32 = 32;
    static ISSUED: AtomicU32 = AtomicU32::new(0);
    let slice = FIRST + (std::process::id() % SLICES) * SLICE_PORTS;
    loop {
        let offset = ISSUED.fetch_add(1, Ordering::SeqCst);
        assert!(offset < SLICE_PORTS, "tranche de ports epuisee");
        let port = u16::try_from(slice + offset).expect("port valide");
        let address = SocketAddr::from(([127, 0, 0, 1], port));
        if TcpStream::connect_timeout(&address, Duration::from_millis(200)).is_err() {
            return port;
        }
    }
}

pub fn port_is_free(port: u16) -> bool {
    TcpListener::bind(("127.0.0.1", port)).is_ok()
}

pub fn wait_ready(port: u16, deadline: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < deadline {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    false
}

pub fn decoy_command(temp: &TempDir, port: u16, extra: &[String]) -> Command {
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
        .arg(SEED);
    for item in extra {
        command.arg(item);
    }
    command.stdout(Stdio::null()).stderr(Stdio::null());
    command
}

pub fn sink_command(_temp: &TempDir, health_port: u16, socket: &Path, ndjson: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_wt-test-sink"));
    command
        .arg("--socket")
        .arg(socket)
        .arg("--ndjson")
        .arg(ndjson)
        .arg("--test-listen")
        .arg(format!("127.0.0.1:{health_port}"))
        .arg("--schema")
        .arg(repo_root().join("schema"))
        .arg("--rules")
        .arg(repo_root().join("rules"));
    command.stdout(Stdio::null()).stderr(Stdio::null());
    command
}

pub struct ChildGuard {
    child: Child,
}

impl ChildGuard {
    pub fn new(child: Child) -> Self {
        Self { child }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn kill_child(guard: &mut ChildGuard) {
    let _ = guard.child.kill();
    let _ = guard.child.wait();
}

pub fn send_raw(port: u16, request: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connexion leurre");
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    stream.write_all(request).expect("ecriture requete");
    let mut response = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut got_something = false;
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(count) => {
                if let Some(bytes) = chunk.get(..count) {
                    response.extend_from_slice(bytes);
                }
                if !got_something {
                    got_something = true;
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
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
    response
}

pub fn status_of(response: &[u8]) -> u16 {
    let text = String::from_utf8_lossy(response);
    let first = text.lines().next().unwrap_or("");
    first
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0)
}

pub fn header_value<'a>(response: &'a str, name: &str) -> Option<&'a str> {
    for line in response.split("\r\n") {
        if let Some((key, value)) = line.split_once(':')
            && key.eq_ignore_ascii_case(name)
        {
            return Some(value.trim());
        }
    }
    None
}

pub fn body_of(response: &[u8]) -> &[u8] {
    match response.windows(4).position(|window| window == b"\r\n\r\n") {
        Some(index) => response.get(index + 4..).unwrap_or(&[]),
        None => &[],
    }
}

pub fn read_spool_lines(temp: &TempDir) -> Vec<String> {
    let path = temp.path.join("spool/events.ndjson");
    match fs::read_to_string(path) {
        Ok(text) => text.lines().map(str::to_owned).collect(),
        Err(_) => Vec::new(),
    }
}

pub fn wait_lines(temp: &TempDir, count: usize, deadline: Duration) -> Vec<String> {
    let start = Instant::now();
    loop {
        let lines = read_spool_lines(temp);
        if lines.len() >= count || start.elapsed() >= deadline {
            return lines;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
}

pub fn wait_ndjson_lines(path: &Path, count: usize, deadline: Duration) -> Vec<String> {
    let start = Instant::now();
    loop {
        let lines = fs::read_to_string(path)
            .map(|text| text.lines().map(str::to_owned).collect::<Vec<_>>())
            .unwrap_or_default();
        if lines.len() >= count || start.elapsed() >= deadline {
            return lines;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
}

pub fn json_lines(lines: &[String]) -> Vec<serde_json::Value> {
    lines
        .iter()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .collect()
}

pub fn event_types(lines: &[String]) -> Vec<String> {
    json_lines(lines)
        .iter()
        .filter_map(|value| {
            value
                .pointer("/rule_event/type")
                .and_then(|v| v.as_str().map(str::to_owned))
        })
        .collect()
}

pub fn error_codes(lines: &[String]) -> Vec<String> {
    json_lines(lines)
        .iter()
        .filter_map(|value| {
            value
                .pointer("/input_error/code")
                .or_else(|| value.pointer("/engine_error/code"))
                .and_then(|v| v.as_str().map(str::to_owned))
        })
        .collect()
}
