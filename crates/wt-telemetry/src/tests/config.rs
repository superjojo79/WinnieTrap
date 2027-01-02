use std::fs;

use super::{repo, scratch};
use crate::config::{Config, MAX_FILE_BYTES, load_contract, load_rules, parse};

fn arguments(text: &str) -> Vec<String> {
    text.split_whitespace().map(str::to_owned).collect()
}

#[test]
fn every_argument_is_required_once() {
    let all = "--socket s --store d --schema c --rules r";
    assert_eq!(
        parse(&arguments(all)),
        Ok(Config {
            socket: "s".into(),
            store: "d".into(),
            schema: "c".into(),
            rules: "r".into(),
        })
    );
    for name in ["--socket", "--store", "--schema", "--rules"] {
        let without: Vec<_> = arguments(all)
            .chunks(2)
            .filter(|pair| pair[0] != name)
            .flatten()
            .cloned()
            .collect();
        assert_eq!(
            parse(&without),
            Err(format!("argument obligatoire: {name}"))
        );
    }
    for (text, reason) in [
        ("--socket s --socket t", "argument repete: --socket"),
        ("--socket", "valeur manquante pour --socket"),
        ("--autre x", "argument inconnu: --autre"),
    ] {
        assert_eq!(parse(&arguments(text)), Err(reason.to_owned()));
    }
}

#[test]
fn contract_and_rules_load_from_the_repository() {
    load_contract(&repo().join("schema")).unwrap();
    assert!(load_contract(&repo().join("rules")).is_err());
    assert!(!load_rules(&repo().join("rules")).unwrap().is_empty());
}

#[test]
fn rules_must_exist_be_unique_and_bounded() {
    let root = scratch("rules");
    assert!(load_rules(&root).unwrap_err().contains("aucune regle"));
    assert!(load_rules(&root.join("absent")).is_err());
    let rule = fs::read(repo().join("rules/WT-R-0001/rule.json")).unwrap();
    fs::create_dir(root.join("a")).unwrap();
    fs::write(root.join("a/rule.json"), &rule).unwrap();
    fs::create_dir(root.join("vide")).unwrap();
    assert_eq!(load_rules(&root).unwrap().len(), 1);
    fs::create_dir(root.join("b")).unwrap();
    fs::write(root.join("b/rule.json"), &rule).unwrap();
    assert!(load_rules(&root).unwrap_err().contains("regle dupliquee"));
    // Un octet de trop apres des espaces, qui resteraient un JSON valide.
    let mut padded = rule;
    padded.resize(usize::try_from(MAX_FILE_BYTES).unwrap(), b' ');
    fs::write(root.join("b/rule.json"), &padded).unwrap();
    assert!(load_rules(&root).unwrap_err().contains("regle dupliquee"));
    padded.push(b' ');
    fs::write(root.join("b/rule.json"), &padded).unwrap();
    assert!(load_rules(&root).unwrap_err().contains("taille bornee"));
    let _ = fs::remove_dir_all(root);
}
