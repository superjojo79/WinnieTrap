//! Client sink du leurre : livraison des lots du spool en HTTP/1.1 sur socket
//! Unix (ADR-0005 D16/D17/D19).
//!
//! Le client vit dans une tache dediee, independante de la boucle de service
//! HTTP. Il n'ouvre que la socket Unix configuree, une requete en vol a la
//! fois, sans redirection ni proxy. Sur les plateformes sans socket Unix
//! (Windows), le client est inactif : un message explicite est emis sur stderr
//! et le spool continue d'accumuler les evenements sans perte.

use std::path::PathBuf;
use std::time::Duration;

use rand_chacha::ChaCha12Rng;
use rand_chacha::rand_core::{Rng, SeedableRng};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use wt_core::derive_seed;

use crate::spool::{BATCH_MAX_BYTES, BATCH_MAX_EVENTS, Spool, SpoolEntry};

#[cfg(not(unix))]
use hyper as _;

/// Version de l'accuse de reception du sink.
pub const SINK_ACK_SCHEMA: &str = "wt.sink.ack/0.1";
/// Delai de connexion (ms).
pub const CONNECT_TIMEOUT_MS: u64 = 1_000;
/// Delai de requete (ms).
pub const REQUEST_TIMEOUT_MS: u64 = 5_000;
/// Intervalle minimal avant vidage force par age (ms).
pub const FLUSH_AGE_MS: u64 = 1_000;
/// Base du repli exponentiel (ms).
pub const RETRY_BASE_MS: u64 = 100;
/// Plafond du repli (ms).
pub const RETRY_MAX_MS: u64 = 30_000;
/// Plafond de `Retry-After` (secondes).
pub const RETRY_AFTER_CAP_SECS: u64 = 30;
/// Borne basse de la gigue (pour mille).
pub const JITTER_MIN_PER_MILLE: u64 = 800;
/// Borne haute de la gigue (pour mille).
pub const JITTER_MAX_PER_MILLE: u64 = 1_200;
/// Taille maximale d'un corps d'accuse lu (octets).
pub const ACK_BODY_MAX_BYTES: usize = 65_536;
/// Budget d'arret du client (ms).
pub const SHUTDOWN_BUDGET_MS: u64 = 3_000;

/// Accuse de reception unique emis par le sink apres ecriture durable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SinkAck {
    /// Version du contrat d'accuse.
    pub schema_version: String,
    /// Flux accuse.
    pub stream_id: String,
    /// Derniere sequence durablement acceptee.
    pub through_seq: u64,
    /// Nombre d'evenements nouvellement acceptes dans ce lot.
    pub accepted: u64,
}

impl SinkAck {
    /// Construit un accuse conforme `wt.sink.ack/0.1`.
    pub fn new(stream_id: String, through_seq: u64, accepted: u64) -> Self {
        Self {
            schema_version: SINK_ACK_SCHEMA.to_owned(),
            stream_id,
            through_seq,
            accepted,
        }
    }

    /// Serialisation JSON compacte.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| {
            format!(
                "{{\"schema_version\":\"{SINK_ACK_SCHEMA}\",\"stream_id\":\"\",\"through_seq\":0,\"accepted\":0}}"
            )
        })
    }
}

/// Analyse un corps d'accuse ; `None` si non conforme.
pub fn parse_ack(body: &[u8]) -> Option<SinkAck> {
    let text = std::str::from_utf8(body).ok()?;
    let ack: SinkAck = serde_json::from_str(text).ok()?;
    if ack.schema_version != SINK_ACK_SCHEMA {
        return None;
    }
    Some(ack)
}

/// Analyse un en-tete `Retry-After` en secondes entieres (delta-seconds).
///
/// Retourne `None` si la valeur n'est pas un entier decimal positif ou nul
/// (les dates HTTP ne sont pas prises en charge, faute de crate de date).
pub fn parse_retry_after(value: &str) -> Option<u64> {
    let trimmed = value.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    trimmed.parse::<u64>().ok()
}

/// Calcule le delai avant nouvelle tentative (ms).
///
/// - `Retry-After` present : valeur en secondes plafonnee a 30 s, plancher
///   100 ms pour eviter une boucle active ;
/// - sinon : repli exponentiel `100 ms * 2^attempt` plafonne a 30 s, avec une
///   gigue deterministe de +/- 20 % derivee de la graine et du numero de
///   tentative ; le resultat reste dans `[100, 30000]`.
pub fn backoff_delay_ms(seed: &[u8; 32], attempt: u32, retry_after_secs: Option<u64>) -> u64 {
    if let Some(seconds) = retry_after_secs {
        let capped = seconds
            .saturating_mul(1_000)
            .min(RETRY_AFTER_CAP_SECS.saturating_mul(1_000));
        return capped.max(RETRY_BASE_MS);
    }
    let shift = attempt.min(16);
    let factor = 1u64.checked_shl(shift).unwrap_or(u64::MAX);
    let base = RETRY_BASE_MS.saturating_mul(factor).min(RETRY_MAX_MS);
    let label = attempt.to_le_bytes();
    let jitter_seed = derive_seed(&derive_seed(seed, b"sink-backoff"), &label);
    let mut rng = ChaCha12Rng::from_seed(jitter_seed);
    let span = JITTER_MAX_PER_MILLE
        .saturating_sub(JITTER_MIN_PER_MILLE)
        .saturating_add(1);
    let offset = u64::from(rng.next_u32()).checked_rem(span).unwrap_or(0);
    let per_mille = JITTER_MIN_PER_MILLE.saturating_add(offset);
    let jittered = base
        .checked_mul(per_mille)
        .and_then(|value| value.checked_div(1_000))
        .unwrap_or(base);
    jittered.clamp(RETRY_BASE_MS, RETRY_MAX_MS)
}

/// Construit le corps NDJSON d'un lot (une ligne par evenement, terminee par
/// un saut de ligne).
pub fn build_batch_body(entries: &[SpoolEntry]) -> Vec<u8> {
    let total: usize = entries.iter().fold(0usize, |acc, entry| {
        acc.saturating_add(entry.line.len().saturating_add(1))
    });
    let mut body = Vec::with_capacity(total);
    for entry in entries {
        body.extend_from_slice(entry.line.as_bytes());
        body.push(b'\n');
    }
    body
}

/// Vrai si un lot doit etre envoye immediatement (un des declencheurs).
pub fn batch_is_due(
    entry_count: usize,
    body_bytes: usize,
    oldest_age_ms: u64,
    stopping: bool,
) -> bool {
    stopping
        || entry_count >= BATCH_MAX_EVENTS
        || body_bytes >= BATCH_MAX_BYTES
        || oldest_age_ms >= FLUSH_AGE_MS
}

/// Resultat de la classification d'une reponse du sink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery {
    /// Accuse valide : les evenements jusqu'a `through_seq` sont acquittes.
    Accepted(SinkAck),
    /// Echec temporaire : reessayer apres un delai.
    Retry {
        /// Valeur `Retry-After` en secondes si presente et valide.
        retry_after: Option<u64>,
    },
    /// Violation de contrat : flux mis en pause, spool conserve.
    NonRetryable {
        /// Code de statut HTTP.
        status: u16,
        /// Motif court.
        detail: &'static str,
    },
}

/// Classifie une reponse HTTP du sink pour un lot donne.
pub fn classify_reply(
    status: u16,
    retry_after: Option<u64>,
    body: &[u8],
    batch_stream: &str,
    last_sequence: u64,
) -> Delivery {
    if status == 200 {
        return match parse_ack(body) {
            Some(ack) if ack.stream_id == batch_stream && ack.through_seq >= last_sequence => {
                Delivery::Accepted(ack)
            }
            _ => Delivery::NonRetryable {
                status,
                detail: "accuse invalide",
            },
        };
    }
    if status == 408 || status == 429 || (500..=599).contains(&status) {
        return Delivery::Retry { retry_after };
    }
    if (400..=499).contains(&status) {
        return Delivery::NonRetryable {
            status,
            detail: "refus 4xx",
        };
    }
    if (200..=299).contains(&status) {
        return Delivery::NonRetryable {
            status,
            detail: "2xx non unique",
        };
    }
    Delivery::NonRetryable {
        status,
        detail: "statut inattendu",
    }
}

/// Poignee du client sink (tache dediee).
pub struct SinkClient {
    stop: watch::Sender<bool>,
    join: tokio::task::JoinHandle<()>,
}

impl SinkClient {
    /// Demarre le client sink dans une tache dediee.
    pub fn spawn(spool: Spool, socket: PathBuf, seed: [u8; 32]) -> Self {
        let (stop, receiver) = watch::channel(false);
        #[cfg(unix)]
        let join = tokio::spawn(async move {
            client_loop(spool, socket, seed, receiver).await;
        });
        #[cfg(not(unix))]
        let join = {
            let _ = (socket, seed);
            eprintln!(
                "winnietrap-decoy: socket Unix indisponible sous Windows : client sink inactif, le spool conserve les evenements"
            );
            tokio::spawn(async move {
                let _ = spool;
                let mut receiver = receiver;
                while !*receiver.borrow() {
                    if receiver.changed().await.is_err() {
                        break;
                    }
                }
            })
        };
        Self { stop, join }
    }

    /// Arrete le client en tentant un dernier vidage borne, puis abandonne la
    /// tache si le budget est depasse.
    pub async fn shutdown(mut self, budget: Duration) {
        let _ = self.stop.send(true);
        if tokio::time::timeout(budget, &mut self.join).await.is_err() {
            self.join.abort();
            let _ = self.join.await;
        }
    }
}

/// Vrai si la boucle doit s'arreter apres un acquittement : uniquement quand
/// l'acquittement a echoue et que l'arret est demande.
#[cfg_attr(not(unix), allow(dead_code))]
fn should_break_after_ack(ack_failed: bool, stopping: bool) -> bool {
    ack_failed && stopping
}

/// Ajoute un flux a la liste des flux en pause s'il n'y figure pas deja.
#[cfg_attr(not(unix), allow(dead_code))]
fn mark_stream_paused(paused: &mut Vec<String>, stream_id: &str) {
    if !paused.iter().any(|known| known.as_str() == stream_id) {
        paused.push(stream_id.to_owned());
    }
}

/// Attend un changement d'arret ou un delai (ms) ; renvoie vrai si l'arret
/// est demande.
#[cfg(unix)]
async fn wait_or_stop(receiver: &mut watch::Receiver<bool>, delay_ms: u64) -> bool {
    if *receiver.borrow() {
        return true;
    }
    if delay_ms == 0 {
        return false;
    }
    let delay = Duration::from_millis(delay_ms);
    let _ = tokio::time::timeout(delay, receiver.changed()).await;
    *receiver.borrow()
}

#[cfg(unix)]
async fn client_loop(
    spool: Spool,
    socket: PathBuf,
    seed: [u8; 32],
    mut receiver: watch::Receiver<bool>,
) {
    let mut paused: Vec<String> = Vec::new();
    let mut attempt: u32 = 0;
    loop {
        let stopping = *receiver.borrow();
        let Ok(batch) = spool
            .next_batch(&paused, BATCH_MAX_EVENTS, BATCH_MAX_BYTES)
            .await
        else {
            if stopping {
                break;
            }
            let _ = wait_or_stop(&mut receiver, 50).await;
            continue;
        };
        let Some(batch) = batch else {
            if stopping {
                break;
            }
            let _ = wait_or_stop(&mut receiver, 25).await;
            continue;
        };
        let stopping = *receiver.borrow();
        if !batch_is_due(
            batch.entries.len(),
            batch.body_bytes,
            batch.oldest_age_ms,
            stopping,
        ) {
            let _ = wait_or_stop(&mut receiver, 25).await;
            continue;
        }
        let body = build_batch_body(&batch.entries);
        match post_batch(&socket, body).await {
            Ok(reply) => match classify_reply(
                reply.status,
                reply.retry_after,
                &reply.body,
                &batch.stream_id,
                batch.last_sequence,
            ) {
                Delivery::Accepted(ack) => {
                    attempt = 0;
                    let ack_failed = spool.ack(&batch.stream_id, ack.through_seq).await.is_err();
                    if should_break_after_ack(ack_failed, stopping) {
                        break;
                    }
                }
                Delivery::Retry { retry_after } => {
                    if stopping {
                        break;
                    }
                    let delay = backoff_delay_ms(&seed, attempt, retry_after);
                    attempt = attempt.saturating_add(1);
                    let _ = wait_or_stop(&mut receiver, delay).await;
                }
                Delivery::NonRetryable { status, detail } => {
                    eprintln!(
                        "winnietrap-decoy: sink a refuse le lot (statut {status}, {detail}) : flux {} mis en pause, spool conserve",
                        batch.stream_id
                    );
                    mark_stream_paused(&mut paused, &batch.stream_id);
                    if stopping {
                        break;
                    }
                }
            },
            Err(_) => {
                if stopping {
                    break;
                }
                let delay = backoff_delay_ms(&seed, attempt, None);
                attempt = attempt.saturating_add(1);
                let _ = wait_or_stop(&mut receiver, delay).await;
            }
        }
    }
}

/// Reponse HTTP brute du sink.
#[cfg(unix)]
struct HttpReply {
    status: u16,
    retry_after: Option<u64>,
    body: Vec<u8>,
}

#[cfg(unix)]
struct UnixIo {
    inner: tokio::net::UnixStream,
}

#[cfg(unix)]
impl hyper::rt::Read for UnixIo {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let remaining = buf.remaining();
        if remaining == 0 {
            return std::task::Poll::Ready(Ok(()));
        }
        let capacity = remaining.min(8192);
        let mut temp = [0u8; 8192];
        let Some(slice) = temp.get_mut(..capacity) else {
            return std::task::Poll::Ready(Ok(()));
        };
        let mut read_buf = tokio::io::ReadBuf::new(slice);
        match tokio::io::AsyncRead::poll_read(
            std::pin::Pin::new(&mut self.get_mut().inner),
            cx,
            &mut read_buf,
        ) {
            std::task::Poll::Pending => std::task::Poll::Pending,
            std::task::Poll::Ready(Ok(())) => {
                let filled = read_buf.filled();
                if !filled.is_empty() {
                    buf.put_slice(filled);
                }
                std::task::Poll::Ready(Ok(()))
            }
            std::task::Poll::Ready(Err(error)) => std::task::Poll::Ready(Err(error)),
        }
    }
}

#[cfg(unix)]
impl hyper::rt::Write for UnixIo {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bytes: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        tokio::io::AsyncWrite::poll_write(std::pin::Pin::new(&mut self.get_mut().inner), cx, bytes)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        tokio::io::AsyncWrite::poll_flush(std::pin::Pin::new(&mut self.get_mut().inner), cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        tokio::io::AsyncWrite::poll_shutdown(std::pin::Pin::new(&mut self.get_mut().inner), cx)
    }
}

/// Corps de requete hyper minimal a un seul bloc.
#[cfg(unix)]
struct FullBody {
    data: Option<hyper::body::Bytes>,
}

#[cfg(unix)]
impl hyper::body::Body for FullBody {
    type Data = hyper::body::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<std::result::Result<hyper::body::Frame<Self::Data>, Self::Error>>>
    {
        let this = self.get_mut();
        std::task::Poll::Ready(
            this.data
                .take()
                .map(|chunk| Ok(hyper::body::Frame::data(chunk))),
        )
    }

    fn is_end_stream(&self) -> bool {
        self.data.is_none()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        let len = self.data.as_ref().map(|data| data.len()).unwrap_or(0);
        hyper::body::SizeHint::with_exact(u64::try_from(len).unwrap_or(0))
    }
}

#[cfg(unix)]
fn response_body_exceeds_limit(collected: usize, incoming: usize) -> bool {
    collected.saturating_add(incoming) > ACK_BODY_MAX_BYTES
}

#[cfg(unix)]
async fn post_batch(socket: &std::path::Path, body: Vec<u8>) -> Result<HttpReply, String> {
    use hyper::body::Body as _;
    use std::future::poll_fn;

    let connect = async {
        let stream = tokio::net::UnixStream::connect(socket)
            .await
            .map_err(|error| format!("connexion socket Unix impossible: {error}"))?;
        let io = UnixIo { inner: stream };
        hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|error| format!("poignee de main HTTP/1.1 impossible: {error}"))
    };
    let (mut sender, connection) =
        tokio::time::timeout(Duration::from_millis(CONNECT_TIMEOUT_MS), connect)
            .await
            .map_err(|_| "delai de connexion depasse".to_owned())??;
    let connection_task = tokio::spawn(async move {
        let _ = connection.await;
    });
    let length = body.len();
    let request = hyper::Request::builder()
        .method(hyper::Method::POST)
        .uri("/v1/events")
        .header(hyper::header::HOST, "localhost")
        .header(hyper::header::CONTENT_TYPE, "application/x-ndjson")
        .header(hyper::header::CONTENT_LENGTH, length.to_string())
        .body(FullBody {
            data: Some(hyper::body::Bytes::from(body)),
        });
    let result: std::result::Result<HttpReply, String> = match request {
        Ok(request) => {
            let exchange = async {
                let response = sender
                    .send_request(request)
                    .await
                    .map_err(|error| format!("requete sink impossible: {error}"))?;
                let status = response.status().as_u16();
                let retry_after = response
                    .headers()
                    .get(hyper::header::RETRY_AFTER)
                    .and_then(|value| value.to_str().ok())
                    .and_then(parse_retry_after);
                let mut incoming = std::pin::pin!(response.into_body());
                let mut collected: Vec<u8> = Vec::new();
                loop {
                    let frame = poll_fn(|cx| incoming.as_mut().poll_frame(cx)).await;
                    match frame {
                        None => break,
                        Some(Err(error)) => {
                            return Err(format!("corps de reponse sink invalide: {error}"));
                        }
                        Some(Ok(frame)) => {
                            if let Ok(data) = frame.into_data() {
                                if response_body_exceeds_limit(collected.len(), data.len()) {
                                    return Err("corps de reponse sink trop grand".to_owned());
                                }
                                collected.extend_from_slice(&data);
                            }
                        }
                    }
                }
                Ok(HttpReply {
                    status,
                    retry_after,
                    body: collected,
                })
            };
            match tokio::time::timeout(Duration::from_millis(REQUEST_TIMEOUT_MS), exchange).await {
                Ok(inner) => inner,
                Err(_) => Err("delai de requete sink depasse".to_owned()),
            }
        }
        Err(error) => Err(format!("requete sink invalide: {error}")),
    };
    connection_task.abort();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(sequence: u64, line: &str) -> SpoolEntry {
        SpoolEntry {
            sequence,
            line: line.to_owned(),
            bytes: line.len() + 1,
        }
    }

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(future)
    }

    #[test]
    fn ack_break_requires_failure_and_stop() {
        assert!(should_break_after_ack(true, true));
        assert!(!should_break_after_ack(true, false));
        assert!(!should_break_after_ack(false, true));
        assert!(!should_break_after_ack(false, false));
    }

    #[test]
    fn paused_streams_are_recorded_once_and_distinct_streams_are_added() {
        let mut paused = Vec::new();
        mark_stream_paused(&mut paused, "stream-a");
        assert_eq!(paused, vec!["stream-a".to_owned()]);
        mark_stream_paused(&mut paused, "stream-a");
        assert_eq!(paused, vec!["stream-a".to_owned()]);
        mark_stream_paused(&mut paused, "stream-b");
        assert_eq!(paused, vec!["stream-a".to_owned(), "stream-b".to_owned()]);
    }

    #[test]
    fn shutdown_signals_stop_and_joins_within_budget() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        block_on(async {
            let (stop, mut receiver) = watch::channel(false);
            let observed = Arc::new(AtomicBool::new(false));
            let observed_task = Arc::clone(&observed);
            let join = tokio::spawn(async move {
                let saw_stop = match receiver.changed().await {
                    Ok(()) => *receiver.borrow(),
                    Err(_) => false,
                };
                observed_task.store(saw_stop, Ordering::SeqCst);
            });
            let client = SinkClient { stop, join };
            client.shutdown(Duration::from_secs(1)).await;
            assert!(observed.load(Ordering::SeqCst));
        });
    }

    #[cfg(unix)]
    #[test]
    fn full_body_reports_end_of_stream_and_exact_size_hint() {
        use hyper::body::Body as _;

        let empty = FullBody { data: None };
        assert!(empty.is_end_stream());
        assert_eq!(empty.size_hint().exact(), Some(0));
        let full = FullBody {
            data: Some(hyper::body::Bytes::from_static(b"abc")),
        };
        assert!(!full.is_end_stream());
        assert_eq!(full.size_hint().exact(), Some(3));
    }

    #[cfg(unix)]
    #[test]
    fn response_body_limit_is_inclusive_and_rejects_one_more_byte() {
        assert!(!response_body_exceeds_limit(0, 0));
        assert!(!response_body_exceeds_limit(0, ACK_BODY_MAX_BYTES));
        assert!(response_body_exceeds_limit(0, ACK_BODY_MAX_BYTES + 1));
        assert!(!response_body_exceeds_limit(ACK_BODY_MAX_BYTES - 1, 1));
        assert!(response_body_exceeds_limit(ACK_BODY_MAX_BYTES, 1));
        assert!(response_body_exceeds_limit(1, ACK_BODY_MAX_BYTES));
    }

    #[cfg(unix)]
    #[test]
    fn wait_or_stop_reports_stop_state_and_honours_delay() {
        block_on(async {
            let (_stopped_tx, mut stopped_rx) = watch::channel(true);
            assert!(wait_or_stop(&mut stopped_rx, 0).await);
            assert!(wait_or_stop(&mut stopped_rx, 25).await);

            let (_idle_tx, mut idle_rx) = watch::channel(false);
            assert!(!wait_or_stop(&mut idle_rx, 0).await);
            assert!(!wait_or_stop(&mut idle_rx, 1).await);

            let (tx, mut rx) = watch::channel(false);
            let sender = tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(10)).await;
                let _ = tx.send(true);
            });
            assert!(wait_or_stop(&mut rx, 1_000).await);
            sender.await.unwrap();
        });
    }

    #[cfg(not(unix))]
    #[test]
    fn non_unix_spawn_waits_for_stop_until_shutdown() {
        use crate::spool::SpoolConfig;

        block_on(async {
            let dir =
                std::env::temp_dir().join(format!("wt-sink-client-spawn-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let config = SpoolConfig {
                dir: dir.clone(),
                stream_id: "01900000-0000-7000-8000-0000000002a1".to_owned(),
                normal_bytes: 100_000,
                normal_events: 100,
                reserve_bytes: 10_000,
                reserve_events: 10,
                retention_ms: 0,
            };
            let (spool, handle) = Spool::open(config).unwrap();
            let client =
                SinkClient::spawn(spool.clone(), PathBuf::from("unused-sink.sock"), [7u8; 32]);
            tokio::task::yield_now().await;
            assert!(!client.join.is_finished());
            assert!(!*client.stop.borrow());
            client.shutdown(Duration::from_secs(1)).await;
            let _ = spool.shutdown().await;
            let _ = handle.join();
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn build_batch_body_is_ndjson_one_line_per_event() {
        let entries = vec![entry(1, "{\"a\":1}"), entry(2, "{\"b\":2}")];
        let body = build_batch_body(&entries);
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            "{\"a\":1}\n{\"b\":2}\n"
        );
        assert!(build_batch_body(&[]).is_empty());
    }

    #[test]
    fn batch_triggers_are_first_term() {
        assert!(!batch_is_due(1, 10, 999, false));
        assert!(batch_is_due(1, 10, 1_000, false));
        assert!(batch_is_due(100, 10, 0, false));
        assert!(batch_is_due(1, BATCH_MAX_BYTES, 0, false));
        assert!(batch_is_due(1, 10, 0, true));
    }

    #[test]
    fn retry_after_parsing_and_cap() {
        assert_eq!(parse_retry_after("12"), Some(12));
        assert_eq!(parse_retry_after(" 0 "), Some(0));
        assert_eq!(parse_retry_after(""), None);
        assert_eq!(parse_retry_after("-1"), None);
        assert_eq!(parse_retry_after("+5"), None);
        assert_eq!(parse_retry_after("5x"), None);
        assert_eq!(parse_retry_after("abc"), None);
        assert_eq!(parse_retry_after("Wed, 21 Oct 2015 07:28:00 GMT"), None);
        let seed = [3u8; 32];
        assert_eq!(backoff_delay_ms(&seed, 0, Some(120)), 30_000);
        assert_eq!(backoff_delay_ms(&seed, 0, Some(5)), 5_000);
        assert_eq!(backoff_delay_ms(&seed, 0, Some(0)), RETRY_BASE_MS);
    }

    #[test]
    fn exponential_backoff_is_bounded_and_deterministic() {
        let seed = [9u8; 32];
        let other = [10u8; 32];
        for attempt in 0..12u32 {
            let a = backoff_delay_ms(&seed, attempt, None);
            let b = backoff_delay_ms(&seed, attempt, None);
            assert_eq!(a, b);
            assert!((RETRY_BASE_MS..=RETRY_MAX_MS).contains(&a));
            if attempt >= 10 {
                assert!(a <= RETRY_MAX_MS);
                assert!(a >= RETRY_MAX_MS.saturating_mul(800) / 1_000);
            }
            let expected_base = RETRY_BASE_MS
                .saturating_mul(1u64 << attempt.min(16))
                .min(RETRY_MAX_MS);
            let low = expected_base
                .checked_mul(JITTER_MIN_PER_MILLE)
                .and_then(|v| v.checked_div(1_000))
                .unwrap_or(expected_base)
                .clamp(RETRY_BASE_MS, RETRY_MAX_MS);
            let high = expected_base
                .checked_mul(JITTER_MAX_PER_MILLE)
                .and_then(|v| v.checked_div(1_000))
                .unwrap_or(expected_base)
                .clamp(RETRY_BASE_MS, RETRY_MAX_MS);
            assert!(
                (low..=high).contains(&a),
                "attempt {attempt}: {a} hors [{low},{high}]"
            );
        }
        // La graine influence la gigue (au moins une tentative differe).
        let differs = (0..8u32).any(|attempt| {
            backoff_delay_ms(&seed, attempt, None) != backoff_delay_ms(&other, attempt, None)
        });
        assert!(differs);
    }

    #[test]
    fn backoff_extremes_stay_in_bounds() {
        let seed = [1u8; 32];
        assert!(backoff_delay_ms(&seed, 0, None) >= RETRY_BASE_MS);
        let maxed = backoff_delay_ms(&seed, u32::MAX, None);
        assert!((RETRY_MAX_MS.saturating_mul(800) / 1_000..=RETRY_MAX_MS).contains(&maxed));
        assert_eq!(backoff_delay_ms(&seed, 0, Some(u64::MAX)), 30_000);
    }

    #[test]
    fn ack_roundtrip_and_classification() {
        let ack = SinkAck::new("stream-1".to_owned(), 7, 2);
        let json = ack.to_json();
        assert_eq!(
            json,
            "{\"schema_version\":\"wt.sink.ack/0.1\",\"stream_id\":\"stream-1\",\"through_seq\":7,\"accepted\":2}"
        );
        assert_eq!(parse_ack(json.as_bytes()), Some(ack.clone()));
        assert_eq!(
            classify_reply(200, None, json.as_bytes(), "stream-1", 7),
            Delivery::Accepted(ack)
        );
        assert!(matches!(
            classify_reply(200, None, json.as_bytes(), "stream-1", 9),
            Delivery::NonRetryable { status: 200, .. }
        ));
        assert!(matches!(
            classify_reply(200, None, json.as_bytes(), "stream-2", 1),
            Delivery::NonRetryable { status: 200, .. }
        ));
        assert!(matches!(
            classify_reply(200, None, b"{}", "stream-1", 1),
            Delivery::NonRetryable { status: 200, .. }
        ));
        assert!(matches!(
            classify_reply(201, None, b"", "stream-1", 1),
            Delivery::NonRetryable { status: 201, .. }
        ));
        assert!(matches!(
            classify_reply(204, None, b"", "stream-1", 1),
            Delivery::NonRetryable { status: 204, .. }
        ));
        assert_eq!(
            classify_reply(429, Some(3), b"", "stream-1", 1),
            Delivery::Retry {
                retry_after: Some(3)
            }
        );
        assert_eq!(
            classify_reply(408, None, b"", "stream-1", 1),
            Delivery::Retry { retry_after: None }
        );
        assert_eq!(
            classify_reply(503, Some(1), b"", "stream-1", 1),
            Delivery::Retry {
                retry_after: Some(1)
            }
        );
        assert!(matches!(
            classify_reply(400, None, b"", "stream-1", 1),
            Delivery::NonRetryable { status: 400, .. }
        ));
        assert!(matches!(
            classify_reply(404, None, b"", "stream-1", 1),
            Delivery::NonRetryable { status: 404, .. }
        ));
        assert!(matches!(
            classify_reply(302, None, b"", "stream-1", 1),
            Delivery::NonRetryable { status: 302, .. }
        ));
    }

    #[test]
    fn parse_ack_rejects_unknown_fields_and_wrong_schema() {
        let body = b"{\"schema_version\":\"wt.sink.ack/0.2\",\"stream_id\":\"s\",\"through_seq\":1,\"accepted\":1}";
        assert!(parse_ack(body).is_none());
        let body = b"{\"schema_version\":\"wt.sink.ack/0.1\",\"stream_id\":\"s\",\"through_seq\":1,\"accepted\":1,\"x\":2}";
        assert!(parse_ack(body).is_none());
        let body = b"not json";
        assert!(parse_ack(body).is_none());
    }
}
