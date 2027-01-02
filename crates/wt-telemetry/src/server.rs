//! `POST /v1/events` sur socket Unix de test (ADR-0012 D8). Une requete par
//! connexion, 8 connexions au plus, lecture bornee en taille et en temps. Le
//! mTLS remplacera la socket a l'etape suivante.

use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UnixListener;
use tokio::sync::{Mutex, Semaphore};

use crate::config::{Config, load_contract, load_rules};
use crate::store::{MAX_BATCH_BYTES, Store};

/// Connexions simultanees.
pub const MAX_CONNECTIONS: usize = 8;
/// Octets de tete HTTP.
pub const MAX_HEAD_BYTES: usize = 8_192;
/// Delai total de lecture d'une requete.
pub const READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Attente apres un echec d'`accept`.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// Ouvre la socket en acces proprietaire et groupe. Seule une socket
/// abandonnee, que personne n'ecoute, est remplacee.
pub fn bind(path: &Path) -> io::Result<UnixListener> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_socket() => {
            if StdUnixStream::connect(path).is_ok() {
                return Err(io::Error::other("un autre processus ecoute cette socket"));
            }
            std::fs::remove_file(path)?;
        }
        Ok(_) => return Err(io::Error::other("le chemin existe et n'est pas une socket")),
        // Chemin absent ; toute autre anomalie fera echouer l'ouverture.
        Err(_) => {}
    }
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    Ok(listener)
}

/// Sert les connexions. Au-dela du plafond, elles attendent leur tour.
pub async fn serve(listener: UnixListener, store: Arc<Mutex<Store>>) -> io::Result<()> {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let slot = slots
            .clone()
            .acquire_owned()
            .await
            .map_err(io::Error::other)?;
        // Une erreur passagere (descripteurs epuises) n'arrete pas la reception.
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(error) => {
                eprintln!("alerte : connexion non acceptee : {error}");
                tokio::time::sleep(ACCEPT_BACKOFF).await;
                continue;
            }
        };
        let store = store.clone();
        tokio::spawn(async move {
            handle(stream, &store).await;
            drop(slot);
        });
    }
}

/// Ouvre le stockage puis sert la socket jusqu'a l'arret du processus.
pub fn run(config: Config) -> Result<(), String> {
    let store = Store::open(
        config.store,
        load_contract(&config.schema)?,
        load_rules(&config.rules)?,
    )?;
    eprintln!(
        "avertissement : sans authentification ni scellement, donnees synthetiques seulement ; {} evenements relus",
        store.accepted_events()
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| error.to_string())?;
    runtime.block_on(async {
        let listener = bind(&config.socket).map_err(|error| error.to_string())?;
        serve(listener, Arc::new(Mutex::new(store)))
            .await
            .map_err(|error| error.to_string())
    })
}

/// Requete lue : corps complet, ou statut de refus.
enum Request {
    Batch(Vec<u8>),
    Refused(u16, &'static str),
}

/// Tete analysee : longueur de la tete et du corps annonce.
fn parse_head(bytes: &[u8]) -> Result<Option<(usize, usize)>, (u16, &'static str)> {
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut request = httparse::Request::new(&mut headers);
    let head = match request.parse(bytes) {
        Ok(httparse::Status::Complete(head)) => head,
        Ok(httparse::Status::Partial) => return Ok(None),
        Err(_) => return Err((400, "requete malformee")),
    };
    if request.path != Some("/v1/events") {
        return Err((404, "chemin inconnu"));
    }
    if request.method != Some("POST") {
        return Err((405, "methode refusee"));
    }
    let mut length = None;
    for header in request.headers.iter() {
        if header.name.eq_ignore_ascii_case("transfer-encoding") {
            return Err((400, "codage de transfert refuse"));
        }
        if header.name.eq_ignore_ascii_case("content-length") {
            let value = std::str::from_utf8(header.value)
                .ok()
                .filter(|text| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()))
                .and_then(|text| text.parse::<usize>().ok());
            if length.is_some() || value.is_none() {
                return Err((400, "longueur invalide"));
            }
            length = value;
        }
    }
    let Some(length) = length else {
        return Err((411, "longueur obligatoire"));
    };
    if length > MAX_BATCH_BYTES {
        return Err((413, "lot trop grand"));
    }
    Ok(Some((head, length)))
}

async fn read_request(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Request> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4_096];
    loop {
        match parse_head(&buffer) {
            Err((status, code)) => return Ok(Request::Refused(status, code)),
            Ok(Some((head, length))) => {
                let total = head.saturating_add(length);
                if buffer.len() >= total {
                    let body = buffer.get(head..total).unwrap_or_default().to_vec();
                    return Ok(Request::Batch(body));
                }
            }
            Ok(None) => {
                if buffer.len() > MAX_HEAD_BYTES {
                    return Ok(Request::Refused(400, "tete trop longue"));
                }
            }
        }
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Ok(Request::Refused(400, "requete tronquee"));
        }
        buffer.extend_from_slice(chunk.get(..read).unwrap_or_default());
    }
}

async fn handle(mut stream: impl AsyncRead + AsyncWrite + Unpin, store: &Mutex<Store>) {
    let Ok(Ok(request)) = tokio::time::timeout(READ_TIMEOUT, read_request(&mut stream)).await
    else {
        return;
    };
    let (status, body) = match request {
        Request::Batch(body) => match store.lock().await.ingest(&body) {
            Ok(ack) => (200, ack.to_json()),
            Err(refusal) => {
                // Aucune donnee d'origine attaquante dans l'alerte (D20).
                eprintln!("alerte : lot refuse : {}", refusal.code());
                (refusal.status(), error_body(refusal.code()))
            }
        },
        Request::Refused(status, code) => (status, error_body(code)),
    };
    let response = format!(
        "HTTP/1.1 {status} -\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    // Un accuse non lu sera redemande : la deduplication l'absorbe.
    if stream.write_all(response.as_bytes()).await.is_ok() {
        let _ = stream.shutdown().await;
    }
}

fn error_body(code: &str) -> String {
    format!("{{\"error\":\"{code}\"}}")
}
