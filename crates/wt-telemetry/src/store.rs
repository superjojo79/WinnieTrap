//! Stockage en ajout seul, un fichier NDJSON par flux et par jour d'occurrence
//! (ADR-0012 D17). Un lot est accepte en tout ou rien et n'est accuse qu'apres
//! synchronisation (D8). Aucune base : l'etat des chaines est rejoue au
//! demarrage.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde_json::Value;
use wt_core::{
    BatchError, Chains, EVENT_SCHEMA_VERSION_V2, EventContract, KnownRules, NewLine, SinkAck,
    split_batch,
};

/// Evenements par lot (D8).
pub const MAX_BATCH_EVENTS: usize = 100;
/// Octets par lot (D8).
pub const MAX_BATCH_BYTES: usize = 1_048_576;

/// Refus d'un lot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Contenu refuse ; code sans donnee attaquant.
    Rejected(&'static str),
    /// Lot trop grand.
    TooLarge,
    /// Ecriture impossible : aucun accuse (D21).
    Unavailable(String),
}

impl Refusal {
    /// Statut HTTP.
    pub fn status(&self) -> u16 {
        match self {
            Self::Rejected(_) => 400,
            Self::TooLarge => 413,
            Self::Unavailable(_) => 503,
        }
    }

    /// Code court, sans donnee attaquant.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Rejected(code) => code,
            Self::TooLarge => "lot trop grand",
            Self::Unavailable(_) => "stockage indisponible",
        }
    }
}

/// Stockage du recepteur.
pub struct Store {
    root: PathBuf,
    contract: EventContract,
    rules: KnownRules,
    chains: Chains,
}

/// Jour `AAAA-MM-JJ` d'une date d'occurrence, seul admis comme nom de fichier.
fn day_of(occurred_at: &str) -> Option<&str> {
    let day = occurred_at.get(..10)?;
    let shaped = day.bytes().enumerate().all(|(index, byte)| {
        if index == 4 || index == 7 {
            byte == b'-'
        } else {
            byte.is_ascii_digit()
        }
    });
    shaped.then_some(day)
}

/// Un identifiant de flux sert de nom de repertoire : forme UUID stricte.
fn is_stream_id(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => matches!(byte, b'0'..=b'9' | b'a'..=b'f'),
        })
}

#[cfg(unix)]
fn private_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
}

#[cfg(not(unix))]
fn private_dir(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)
}

fn private_append(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Rend durable la creation d'une entree du repertoire.
fn sync_dir(path: &Path) -> io::Result<()> {
    if cfg!(unix) {
        File::open(path)?.sync_all()?;
    }
    Ok(())
}

/// Lignes completes d'un fichier. Une fin sans saut de ligne vient d'une
/// coupure pendant l'ecriture, jamais accusee : elle est mise de cote.
fn complete_lines(path: &Path) -> io::Result<Vec<String>> {
    let bytes = fs::read(path)?;
    let end = bytes
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(0, |position| position.saturating_add(1));
    let (complete, tail) = bytes.split_at_checked(end).unwrap_or((&bytes, &[]));
    if !tail.is_empty() {
        let mut aside = private_append(&path.with_extension("partial"))?;
        aside.write_all(tail)?;
        aside.sync_all()?;
        let file = OpenOptions::new().write(true).open(path)?;
        file.set_len(u64::try_from(end).unwrap_or(u64::MAX))?;
        file.sync_all()?;
        eprintln!(
            "alerte : fin d'ecriture incomplete mise de cote : {}",
            path.display()
        );
    }
    let text = std::str::from_utf8(complete)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "utf8 invalide"))?;
    Ok(text.lines().map(str::to_owned).collect())
}

impl Store {
    /// Ouvre le repertoire et rejoue chaque flux. Toute incoherence de ce qui
    /// est deja stocke arrete le demarrage.
    pub fn open(root: PathBuf, contract: EventContract, rules: KnownRules) -> Result<Self, String> {
        let mut store = Self {
            root,
            contract,
            rules,
            chains: Chains::default(),
        };
        private_dir(&store.root).map_err(|error| error.to_string())?;
        store.recover()?;
        Ok(store)
    }

    fn recover(&mut self) -> Result<(), String> {
        let io = |error: io::Error| format!("stockage illisible: {error}");
        for stream in fs::read_dir(&self.root).map_err(io)? {
            let stream = stream.map_err(io)?.path();
            let name = stream
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("");
            if !stream.is_dir() || !is_stream_id(name) {
                return Err(format!("entree inattendue: {}", stream.display()));
            }
            // L'ordre est celui de la sequence, pas celui des jours : l'horloge
            // du leurre peut reculer.
            let mut lines = BTreeMap::new();
            for day in fs::read_dir(&stream).map_err(io)? {
                let day = day.map_err(io)?.path();
                if day
                    .extension()
                    .is_some_and(|extension| extension == "partial")
                {
                    continue;
                }
                for line in complete_lines(&day).map_err(io)? {
                    let value: Value = serde_json::from_str(&line)
                        .map_err(|_| format!("ligne illisible: {}", day.display()))?;
                    let sequence = value.pointer("/integrity/sequence").and_then(Value::as_u64);
                    let filed = value
                        .get("occurred_at")
                        .and_then(Value::as_str)
                        .and_then(day_of);
                    let stem = day.file_stem().and_then(|stem| stem.to_str());
                    if value
                        .pointer("/integrity/stream_id")
                        .and_then(Value::as_str)
                        != Some(name)
                        || filed.is_none()
                        || filed != stem
                    {
                        return Err(format!("evenement mal range: {}", day.display()));
                    }
                    let Some(sequence) = sequence else {
                        return Err(format!("sequence absente: {}", day.display()));
                    };
                    if lines.insert(sequence, line).is_some() {
                        return Err(format!("sequence repetee: {}", day.display()));
                    }
                }
            }
            for line in lines.values() {
                self.chains
                    .replay(&self.contract, &self.rules, line)
                    .map_err(|error| format!("flux {name} incoherent: {error}"))?;
            }
        }
        Ok(())
    }

    /// Evenements stockes.
    pub fn accepted_events(&self) -> u64 {
        self.chains.accepted_events()
    }

    /// Accepte un lot d'un seul flux, en tout ou rien.
    pub fn ingest(&mut self, body: &[u8]) -> Result<SinkAck, Refusal> {
        if body.len() > MAX_BATCH_BYTES {
            return Err(Refusal::TooLarge);
        }
        let lines = split_batch(body, MAX_BATCH_EVENTS).map_err(|error| match error {
            BatchError::TooMany => Refusal::TooLarge,
            BatchError::Invalid(code) => Refusal::Rejected(code),
        })?;
        // D10 : la 0.1 n'est pas effacable sans rompre la chaine.
        for line in &lines {
            let version = serde_json::from_str::<Value>(line).ok();
            let version = version
                .as_ref()
                .and_then(|value| value.get("schema_version"));
            if version.and_then(Value::as_str) != Some(EVENT_SCHEMA_VERSION_V2) {
                return Err(Refusal::Rejected("version d'enveloppe refusee"));
            }
        }
        let plan = self
            .chains
            .plan(&self.contract, &self.rules, &lines)
            .map_err(Refusal::Rejected)?;
        let ack = SinkAck::new(plan.stream_id.clone(), plan.through_seq, plan.new_events());
        if !plan.new_lines.is_empty() {
            self.write(&plan.stream_id, &plan.new_lines)?;
            self.chains.commit(plan);
        }
        Ok(ack)
    }

    /// Ecrit par jour puis synchronise ; en cas d'echec, chaque fichier touche
    /// retrouve sa longueur.
    fn write(&self, stream_id: &str, lines: &[NewLine]) -> Result<(), Refusal> {
        if !is_stream_id(stream_id) {
            return Err(Refusal::Rejected("identifiant de flux invalide"));
        }
        let mut days: BTreeMap<&str, Vec<u8>> = BTreeMap::new();
        for line in lines {
            let day =
                day_of(&line.occurred_at).ok_or(Refusal::Rejected("date d'occurrence invalide"))?;
            let payload = days.entry(day).or_default();
            payload.extend_from_slice(line.line.as_bytes());
            payload.push(b'\n');
        }
        let directory = self.root.join(stream_id);
        let mut touched = Vec::new();
        let result = append_days(&self.root, &directory, &days, &mut touched);
        result.map_err(|error| {
            for (file, length) in touched {
                if file.set_len(length).and_then(|()| file.sync_all()).is_err() {
                    eprintln!("alerte : lot partiel non retire, a verifier");
                }
            }
            Refusal::Unavailable(error.to_string())
        })
    }
}

fn append_days(
    root: &Path,
    directory: &Path,
    days: &BTreeMap<&str, Vec<u8>>,
    touched: &mut Vec<(File, u64)>,
) -> io::Result<()> {
    let new_stream = !directory.is_dir();
    private_dir(directory)?;
    if new_stream {
        sync_dir(root)?;
    }
    for (day, payload) in days {
        let path = directory.join(format!("{day}.ndjson"));
        let new_file = !path.exists();
        let mut file = private_append(&path)?;
        let length = file.metadata()?.len();
        touched.push((file.try_clone()?, length));
        file.write_all(payload)?;
        file.sync_all()?;
        if new_file {
            sync_dir(directory)?;
        }
    }
    Ok(())
}
