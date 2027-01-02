//! Arguments du recepteur et chargement du contrat d'evenement et des regles.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;
use wt_core::{EventContract, KnownRules, RulePackage};

/// Taille maximale d'un fichier de schema ou de regle.
pub const MAX_FILE_BYTES: u64 = 8_388_608;

/// Arguments du recepteur.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Socket Unix d'ingestion.
    pub socket: PathBuf,
    /// Repertoire de stockage.
    pub store: PathBuf,
    /// Racine `schema/`.
    pub schema: PathBuf,
    /// Repertoire des regles connues.
    pub rules: PathBuf,
}

/// Aide d'appel.
pub const USAGE: &str =
    "usage: wt-receiver --socket <chemin> --store <repertoire> --schema <dir> --rules <dir>";

/// Analyse `--nom valeur` ; les quatre arguments sont obligatoires et uniques.
pub fn parse(arguments: &[String]) -> Result<Config, String> {
    let mut socket = None;
    let mut store = None;
    let mut schema = None;
    let mut rules = None;
    let mut remaining = arguments.iter();
    while let Some(name) = remaining.next() {
        let slot = match name.as_str() {
            "--socket" => &mut socket,
            "--store" => &mut store,
            "--schema" => &mut schema,
            "--rules" => &mut rules,
            _ => return Err(format!("argument inconnu: {name}")),
        };
        let Some(value) = remaining.next() else {
            return Err(format!("valeur manquante pour {name}"));
        };
        if slot.replace(PathBuf::from(value)).is_some() {
            return Err(format!("argument repete: {name}"));
        }
    }
    let required = |value: Option<PathBuf>, name: &str| {
        value.ok_or_else(|| format!("argument obligatoire: {name}"))
    };
    Ok(Config {
        socket: required(socket, "--socket")?,
        store: required(store, "--store")?,
        schema: required(schema, "--schema")?,
        rules: required(rules, "--rules")?,
    })
}

fn read_json(path: &Path) -> Result<Value, String> {
    let fail = |reason: String| format!("{}: {reason}", path.display());
    let metadata = fs::metadata(path).map_err(|error| fail(error.to_string()))?;
    if !metadata.is_file() || metadata.len() > MAX_FILE_BYTES {
        return Err(fail("fichier attendu, de taille bornee".to_owned()));
    }
    let bytes = fs::read(path).map_err(|error| fail(error.to_string()))?;
    serde_json::from_slice(&bytes).map_err(|error| fail(error.to_string()))
}

/// Charge le contrat d'evenement sous la racine `schema/`.
pub fn load_contract(root: &Path) -> Result<EventContract, String> {
    let read = |relative: &str| read_json(&root.join(relative));
    EventContract::new(
        &read("event/0.1/wt.event-0.1.schema.json")?,
        read("event/0.1/registry.json")?,
        &read("event/0.2/wt.event-0.2.schema.json")?,
        read("event/0.2/registry.json")?,
    )
}

/// Regles connues : `<dir>/*/rule.json`. Au moins une.
pub fn load_rules(directory: &Path) -> Result<KnownRules, String> {
    let entries =
        fs::read_dir(directory).map_err(|error| format!("{}: {error}", directory.display()))?;
    let mut rules = KnownRules::new();
    for entry in entries {
        let path = entry
            .map_err(|error| error.to_string())?
            .path()
            .join("rule.json");
        if !path.is_file() {
            continue;
        }
        let package: RulePackage = serde_json::from_value(read_json(&path)?)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        if !rules.insert((package.manifest.id, package.manifest.version)) {
            return Err(format!("{}: regle dupliquee", path.display()));
        }
    }
    if rules.is_empty() {
        return Err(format!("{}: aucune regle", directory.display()));
    }
    Ok(rules)
}
