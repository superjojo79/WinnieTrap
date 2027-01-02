use std::fs;
use std::path::Path;

use super::{DAY, DAY_ONE, STREAM, body, open, repo, scratch, seal};
use crate::config::load_contract;
use crate::store::{MAX_BATCH_BYTES, MAX_BATCH_EVENTS, Refusal, Store, is_stream_id, sync_dir};

fn day_file(root: &Path, day: &str) -> String {
    fs::read_to_string(root.join(STREAM).join(format!("{day}.ndjson"))).unwrap_or_default()
}

#[test]
fn events_are_filed_by_stream_and_day_and_survive_a_restart() {
    let root = scratch("happy");
    let lines = seal(STREAM, &[DAY_ONE, DAY_ONE + DAY, DAY_ONE + 1], 1);
    let mut store = open(&root).unwrap();
    let ack = store.ingest(&body(&lines[..2])).unwrap();
    assert_eq!((ack.through_seq, ack.accepted), (2, 2));
    // L'horloge du leurre a recule : le troisieme revient au premier jour.
    assert_eq!(store.ingest(&body(&lines)).unwrap().accepted, 1);
    assert_eq!(store.accepted_events(), 3);
    assert_eq!(
        day_file(&root, "2027-01-01"),
        format!("{}\n{}\n", lines[0], lines[2])
    );
    assert_eq!(day_file(&root, "2027-01-02"), format!("{}\n", lines[1]));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&root.join(STREAM)), 0o700);
        assert_eq!(mode(&root.join(STREAM).join("2027-01-01.ndjson")), 0o600);
        assert_eq!(mode(&root.join(".lock")), 0o600);
    }

    drop(store);
    let mut store = open(&root).unwrap();
    assert_eq!(store.accepted_events(), 3);
    let again = store.ingest(&body(&lines)).unwrap();
    assert_eq!((again.through_seq, again.accepted), (3, 0));
    assert_eq!(day_file(&root, "2027-01-02"), format!("{}\n", lines[1]));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn refused_batches_write_nothing() {
    let root = scratch("refused");
    let mut store = open(&root).unwrap();
    let lines = seal(STREAM, &[DAY_ONE, DAY_ONE], 1);
    for (payload, refusal) in [
        (
            body(&lines[1..]),
            Refusal::Rejected("sequence non consecutive"),
        ),
        (
            Vec::new(),
            Refusal::Rejected("lot sans saut de ligne final"),
        ),
        (
            b"{\"schema_version\":\"wt.event/0.1\"}\n".to_vec(),
            Refusal::Rejected("version d'enveloppe refusee"),
        ),
        (
            b"pas du json\n".to_vec(),
            Refusal::Rejected("version d'enveloppe refusee"),
        ),
        (
            body(&[lines[0].replace("40000", "40001")]),
            Refusal::Rejected("schema ou registre invalide"),
        ),
    ] {
        let got = store.ingest(&payload).unwrap_err();
        assert!(
            got == refusal || matches!(got, Refusal::Rejected(_)) && got.status() == 400,
            "{got:?}"
        );
    }
    assert_eq!(
        store.ingest(b"{\"schema_version\":\"wt.event/0.1\"}\n"),
        Err(Refusal::Rejected("version d'enveloppe refusee"))
    );
    assert_eq!(store.accepted_events(), 0);
    // Seul le verrou existe.
    assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
    let _ = fs::remove_dir_all(root);
}

#[test]
fn batch_bounds_are_inclusive() {
    let root = scratch("bounds");
    let mut store = open(&root).unwrap();
    let lines = seal(STREAM, &vec![DAY_ONE; MAX_BATCH_EVENTS + 1], 1);
    assert_eq!(store.ingest(&body(&lines)), Err(Refusal::TooLarge));
    assert_eq!(
        store
            .ingest(&body(&lines[..MAX_BATCH_EVENTS]))
            .unwrap()
            .accepted,
        100
    );
    let mut exact = vec![b'a'; MAX_BATCH_BYTES];
    exact[MAX_BATCH_BYTES - 1] = b'\n';
    assert_eq!(
        store.ingest(&exact),
        Err(Refusal::Rejected("version d'enveloppe refusee"))
    );
    exact.push(b'\n');
    assert_eq!(store.ingest(&exact), Err(Refusal::TooLarge));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn a_write_failure_gives_no_ack_and_leaves_no_partial_batch() {
    let root = scratch("full");
    let mut store = open(&root).unwrap();
    let lines = seal(STREAM, &[DAY_ONE, DAY_ONE + DAY], 1);
    // Le second fichier du lot ne peut pas etre ouvert.
    fs::create_dir_all(root.join(STREAM).join("2027-01-02.ndjson")).unwrap();
    let refusal = store.ingest(&body(&lines)).unwrap_err();
    assert_eq!(
        (refusal.status(), refusal.code()),
        (503, "stockage indisponible")
    );
    assert_eq!(day_file(&root, "2027-01-01"), "");
    assert_eq!(store.accepted_events(), 0);
    fs::remove_dir(root.join(STREAM).join("2027-01-02.ndjson")).unwrap();
    assert_eq!(store.ingest(&body(&lines)).unwrap().accepted, 2);
    let _ = fs::remove_dir_all(root);
}

#[test]
fn an_interrupted_write_is_set_aside_at_startup() {
    let root = scratch("torn");
    let lines = seal(STREAM, &[DAY_ONE, DAY_ONE], 1);
    open(&root).unwrap().ingest(&body(&lines[..1])).unwrap();
    let path = root.join(STREAM).join("2027-01-01.ndjson");
    let torn = format!("{}\n{}", lines[0], &lines[1][..40]);
    fs::write(&path, torn).unwrap();
    for _ in 0..2 {
        assert_eq!(open(&root).unwrap().accepted_events(), 1);
        assert_eq!(day_file(&root, "2027-01-01"), format!("{}\n", lines[0]));
        assert_eq!(
            fs::read_to_string(path.with_extension("partial")).unwrap(),
            lines[1][..40]
        );
    }
    let _ = fs::remove_dir_all(root);
}

#[test]
fn a_damaged_store_stops_the_startup() {
    let lines = seal(STREAM, &[DAY_ONE, DAY_ONE, DAY_ONE], 1);
    let text = |picked: &[usize]| -> String {
        picked
            .iter()
            .map(|&index| format!("{}\n", lines[index]))
            .collect()
    };
    let other = "01900000-0000-7000-8000-000000000311";
    for (case, directory, file, content) in [
        ("removed", STREAM, "2027-01-01.ndjson", text(&[0, 2])),
        ("repeated", STREAM, "2027-01-01.ndjson", text(&[0, 0])),
        (
            "edited",
            STREAM,
            "2027-01-01.ndjson",
            text(&[0]).replace("40000", "40001"),
        ),
        ("wrong-day", STREAM, "2027-01-02.ndjson", text(&[0])),
        ("wrong-stream", other, "2027-01-01.ndjson", text(&[0])),
        ("stranger", "pas-un-flux", "2027-01-01.ndjson", text(&[0])),
        ("garbage", STREAM, "2027-01-01.ndjson", "x\n".to_owned()),
    ] {
        let root = scratch(case);
        fs::create_dir_all(root.join(directory)).unwrap();
        fs::write(root.join(directory).join(file), content).unwrap();
        assert!(open(&root).is_err(), "{case}");
        let _ = fs::remove_dir_all(root);
    }
    let root = scratch("file-at-root");
    fs::write(root.join(STREAM), text(&[0])).unwrap();
    assert!(open(&root).is_err());
    let _ = fs::remove_dir_all(root);
}

#[test]
fn only_a_canonical_uuid_names_a_stream_directory() {
    assert!(is_stream_id(STREAM));
    for name in [
        "".to_owned(),
        "0190".to_owned(),
        "z".repeat(36),
        STREAM.replace('-', "0"),
        STREAM.to_uppercase().replace('0', "A"),
        format!("{STREAM}0"),
        format!("../{}", &STREAM[3..]),
    ] {
        assert!(!is_stream_id(&name), "{name}");
    }
    // Un repertoire etranger, meme vide, arrete le demarrage.
    let root = scratch("foreign-dir");
    fs::create_dir(root.join("autre")).unwrap();
    assert!(open(&root).is_err());
    let _ = fs::remove_dir_all(root);
}

#[test]
fn a_missing_store_is_created_private_and_sync_reports_errors() {
    let root = scratch("missing");
    let store = root.join("a/b");
    open(&store).unwrap();
    assert!(store.is_dir());
    sync_dir(&store).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&store).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        assert!(sync_dir(&root.join("absent")).is_err());
    }
    let _ = fs::remove_dir_all(root);
}

/// Une coupure pendant l'ecriture laisse un debut du lot, quel que soit
/// l'ordre des jours : chaque coupure possible doit redemarrer.
#[test]
fn a_cut_batch_spanning_days_out_of_order_still_restarts() {
    let lines = seal(STREAM, &[DAY_ONE + DAY, DAY_ONE, DAY_ONE + DAY], 1);
    let root = scratch("segments");
    let mut store = open(&root).unwrap();
    store.ingest(&body(&lines)).unwrap();
    let second_day = root.join(STREAM).join("2027-01-02.ndjson");
    assert_eq!(
        fs::read_to_string(&second_day).unwrap(),
        format!("{}\n{}\n", lines[0], lines[2])
    );
    drop(store);
    // Coupure apres le deuxieme troncon.
    fs::write(&second_day, format!("{}\n", lines[0])).unwrap();
    assert_eq!(open(&root).unwrap().accepted_events(), 2);
    let _ = fs::remove_dir_all(root);
}

#[test]
fn a_failed_later_segment_removes_the_earlier_ones() {
    let lines = seal(STREAM, &[DAY_ONE, DAY_ONE + DAY, DAY_ONE], 1);
    let root = scratch("rollback-order");
    let mut store = open(&root).unwrap();
    fs::create_dir_all(root.join(STREAM).join("2027-01-02.ndjson")).unwrap();
    assert_eq!(store.ingest(&body(&lines)).unwrap_err().status(), 503);
    assert_eq!(day_file(&root, "2027-01-01"), "");
    let _ = fs::remove_dir_all(root);
}

#[test]
fn a_batch_that_cannot_be_removed_suspends_writes() {
    let lines = seal(STREAM, &[DAY_ONE], 1);
    let root = scratch("stuck");
    let mut store = open(&root).unwrap();
    let failure = || Err(std::io::Error::other("panne"));
    // Rien a retirer, ou retrait reussi : les ecritures continuent.
    assert_eq!(store.settle(Ok(()), &[]), Ok(()));
    assert!(store.settle(failure(), &[]).is_err());
    assert!(
        store
            .settle(failure(), &[(root.join("absent"), 0)])
            .is_err()
    );
    assert_eq!(store.ingest(&body(&lines)).unwrap_err().status(), 503);
    assert_eq!(store.accepted_events(), 0);
    drop(store);
    assert_eq!(
        open(&root).unwrap().ingest(&body(&lines)).unwrap().accepted,
        1
    );
    let _ = fs::remove_dir_all(root);
}

#[test]
fn one_receiver_per_store_and_a_rule_upgrade_does_not_block_restart() {
    let lines = seal(STREAM, &[DAY_ONE], 1);
    let root = scratch("lock");
    let mut store = open(&root).unwrap();
    store.ingest(&body(&lines)).unwrap();
    let error = open(&root).err().unwrap();
    assert!(error.contains("deja ouvert"), "{error}");
    drop(store);
    // Redemarrage apres changement de version de la regle.
    let rules = [("WT-R-0001".to_owned(), "99.0.0".to_owned())].into();
    let schema = load_contract(&repo().join("schema")).unwrap();
    let store = Store::open(root.clone(), schema, rules).unwrap();
    assert_eq!(store.accepted_events(), 1);
    let _ = fs::remove_dir_all(root);
}
