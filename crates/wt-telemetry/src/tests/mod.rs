//! Tests du recepteur, sur donnees synthetiques.

mod config;
#[cfg(unix)]
mod server;
mod store;

use std::path::{Path, PathBuf};

use wt_core::{
    DefenseClassification, EventChain, InputErrorCode, PendingEvent, RuleRef, Salts, SeededUuidV7,
    SessionMeta,
};

use crate::config::{load_contract, load_rules};
use crate::store::Store;

pub(crate) const STREAM: &str = "01900000-0000-7000-8000-000000000310";
/// 2027-01-01T00:00:00Z.
pub(crate) const DAY_ONE: u64 = 1_798_761_600_000_000;
pub(crate) const DAY: u64 = 86_400_000_000;

pub(crate) fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Repertoire neuf et propre a un test.
pub(crate) fn scratch(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("wt-rx-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).unwrap();
    path
}

pub(crate) fn open(root: &Path) -> Result<Store, String> {
    Store::open(
        root.to_path_buf(),
        load_contract(&repo().join("schema")).unwrap(),
        load_rules(&repo().join("rules")).unwrap(),
    )
}

struct Fixed(u64);

impl wt_core::Clock for Fixed {
    fn epoch_micros(&self) -> u64 {
        self.0
    }

    fn monotonic_ms(&self) -> u64 {
        0
    }
}

/// Chaine 0.2 : un evenement par date d'occurrence donnee.
pub(crate) fn seal(stream: &str, dates: &[u64], seed: u8) -> Vec<String> {
    use wt_core::{Backend, DecoyRef, EnvelopeMeta, Environment, Source, Transport};

    let rules = load_rules(&repo().join("rules")).unwrap();
    let (id, version) = rules.into_iter().next().unwrap();
    let pending = PendingEvent::input_error(
        Some(RuleRef { id, version }),
        InputErrorCode::UnsupportedMethod,
        None,
    );
    let mut chain = EventChain::new(stream);
    let mut ids = SeededUuidV7::from_seed([seed; 32]);
    let salts = Salts {
        source: [1; 32],
        capture: [2; 32],
    };
    let first = dates.iter().copied().min().unwrap_or(DAY_ONE);
    let clock = Fixed(dates.iter().copied().max().unwrap_or(DAY_ONE));
    dates
        .iter()
        .enumerate()
        .map(|(index, &occurred)| {
            let meta = EnvelopeMeta {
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
                    port: 40_000,
                    transport: Transport::Tcp,
                    established: true,
                },
                session: Some(SessionMeta {
                    session_id: format!("01900000-0000-7000-8000-{index:012}"),
                    accepted_micros: first,
                    request_index: 1,
                }),
            };
            chain
                .seal_v2(
                    &pending,
                    &meta,
                    DefenseClassification::NotEligible,
                    &salts,
                    occurred,
                    &clock,
                    &mut ids,
                    16_384,
                )
                .unwrap()
                .line
        })
        .collect()
}

pub(crate) fn body(lines: &[String]) -> Vec<u8> {
    lines
        .iter()
        .flat_map(|line| line.bytes().chain(std::iter::once(b'\n')))
        .collect()
}
