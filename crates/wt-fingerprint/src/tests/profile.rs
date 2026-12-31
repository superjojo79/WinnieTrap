//! Modele ferme du profil de leurre : refus des champs inconnus, des valeurs
//! manquantes et des types hors domaine ; bornes des valeurs de capacite.

use std::num::NonZeroU16;

use serde::Deserialize;

use super::*;
use crate::{
    BackendType, CalibratedTarget, Capability, CapabilityMode, CapabilityName, CapabilityTarget,
    CapabilityValue, DerivedTarget, EnumTarget, ExactTarget, LatencyMode, NullOnly, Nullable,
    ProfileFormat, RangeTarget, RuleSchemaFormat,
};
use wt_core::FidelityTarget;

fn assert_json_error(result: Result<DecoyProfile, ProfileError>, label: &str) {
    match result {
        Err(ProfileError::Json(message)) => {
            assert!(!message.is_empty(), "{label} : message d'erreur vide");
        }
        other => panic!("{label} : attendu ProfileError::Json, obtenu {other:?}"),
    }
}

fn assert_bad(base: &str, label: &str, mutate: impl FnOnce(&mut Value)) {
    assert_json_error(mutate_profile_json(base, mutate), label);
}

#[test]
fn rejects_unknown_fields_at_every_level() {
    assert_json_error(
        mutate_profile_json(APACHE_PROFILE_JSON, |value| {
            value
                .as_object_mut()
                .expect("objet")
                .insert("unexpected".to_owned(), Value::Bool(true));
        }),
        "racine",
    );
    assert_json_error(
        mutate_profile_json(APACHE_PROFILE_JSON, |value| {
            value
                .as_object_mut()
                .expect("objet")
                .insert("unexpected".to_owned(), Value::Null);
        }),
        "racine null",
    );
    assert_json_error(
        mutate_profile_json(APACHE_PROFILE_JSON, |value| {
            value["rules"][0]["unexpected"] = Value::from(1);
        }),
        "reference de regle",
    );
    assert_json_error(
        mutate_profile_json(APACHE_PROFILE_JSON, |value| {
            value["fidelity"]["unexpected"] = Value::from(1);
        }),
        "fidelite",
    );
    assert_json_error(
        mutate_profile_json(APACHE_PROFILE_JSON, |value| {
            value["backend"]["unexpected"] = Value::from(1);
        }),
        "backend",
    );
    assert_json_error(
        mutate_profile_json(APACHE_PROFILE_JSON, |value| {
            value["environment_markers"]["unexpected"] = Value::from(1);
        }),
        "marqueurs d'environnement",
    );
    assert_json_error(
        mutate_profile_json(APACHE_PROFILE_JSON, |value| {
            value["environment_markers"]["latency"]["unexpected"] = Value::from(1);
        }),
        "latence",
    );
    assert_json_error(
        mutate_profile_json(APACHE_PROFILE_JSON, |value| {
            value["capabilities"][0]["unexpected"] = Value::from(1);
        }),
        "capacite",
    );
    assert_json_error(
        mutate_profile_json(FEATURES_PROFILE_JSON, |value| {
            value["environment_markers"]["neighbours"][0]["unexpected"] = Value::from(1);
        }),
        "voisin",
    );
    assert_json_error(
        mutate_profile_json(FEATURES_PROFILE_JSON, |value| {
            value["capabilities"][0]["target"]["unexpected"] = Value::from(1);
        }),
        "cible range",
    );
    assert_json_error(
        mutate_profile_json(FEATURES_PROFILE_JSON, |value| {
            value["capabilities"][2]["target"]["unexpected"] = Value::from(1);
        }),
        "cible enum",
    );
    assert_json_error(
        mutate_profile_json(FEATURES_PROFILE_JSON, |value| {
            value["capabilities"][5]["target"]["unexpected"] = Value::from(1);
        }),
        "cible exact",
    );
    assert_json_error(
        mutate_profile_json(FEATURES_PROFILE_JSON, |value| {
            value["capabilities"][6]["target"]["unexpected"] = Value::from(1);
        }),
        "cible derived",
    );
    assert_json_error(
        mutate_profile_json(FEATURES_PROFILE_JSON, |value| {
            value["capabilities"][7]["target"]["unexpected"] = Value::from(1);
        }),
        "cible calibrated",
    );
}

#[test]
fn rejects_missing_required_root_fields() {
    for field in [
        "profile_format",
        "profile_id",
        "profile_version",
        "decoy_id",
        "rules",
        "fidelity",
        "backend",
        "environment_markers",
        "capabilities",
        "accepted_gaps",
    ] {
        let result = mutate_profile_json(APACHE_PROFILE_JSON, |value| {
            value.as_object_mut().expect("objet").remove(field);
        });
        assert_json_error(result, field);
    }

    let without_description = mutate_profile_json(APACHE_PROFILE_JSON, |value| {
        value.as_object_mut().expect("objet").remove("description");
    })
    .expect("description optionnelle absente");
    assert!(without_description.description.is_none());

    assert_json_error(
        mutate_profile_json(APACHE_PROFILE_JSON, |value| {
            value["description"] = Value::Null;
        }),
        "description null",
    );
}

#[test]
fn rejects_missing_required_nested_fields() {
    for field in ["id", "version", "rule_schema", "artifact"] {
        let result = mutate_profile_json(APACHE_PROFILE_JSON, |value| {
            value["rules"][0]
                .as_object_mut()
                .expect("objet")
                .remove(field);
        });
        assert_json_error(result, field);
    }
    assert_json_error(
        mutate_profile_json(APACHE_PROFILE_JSON, |value| {
            value["fidelity"]
                .as_object_mut()
                .expect("objet")
                .remove("target");
        }),
        "fidelity.target",
    );
    assert_json_error(
        mutate_profile_json(APACHE_PROFILE_JSON, |value| {
            value["backend"]
                .as_object_mut()
                .expect("objet")
                .remove("type");
        }),
        "backend.type",
    );

    for field in [
        "hostname",
        "aliases",
        "address",
        "port",
        "certificate",
        "theme",
        "compatible_modules",
        "latency",
        "neighbours",
    ] {
        let result = mutate_profile_json(APACHE_PROFILE_JSON, |value| {
            value["environment_markers"]
                .as_object_mut()
                .expect("objet")
                .remove(field);
        });
        assert_json_error(result, field);
    }

    for field in ["mode", "target_ms", "tolerance_ms"] {
        let result = mutate_profile_json(FEATURES_PROFILE_JSON, |value| {
            value["environment_markers"]["latency"]
                .as_object_mut()
                .expect("objet")
                .remove(field);
        });
        assert_json_error(result, field);
    }

    for field in ["capability", "mode", "required", "target", "proof"] {
        let result = mutate_profile_json(APACHE_PROFILE_JSON, |value| {
            value["capabilities"][0]
                .as_object_mut()
                .expect("objet")
                .remove(field);
        });
        assert_json_error(result, field);
    }

    for field in ["hostname", "address"] {
        let result = mutate_profile_json(FEATURES_PROFILE_JSON, |value| {
            value["environment_markers"]["neighbours"][0]
                .as_object_mut()
                .expect("objet")
                .remove(field);
        });
        assert_json_error(result, field);
    }

    assert_json_error(
        mutate_profile_json(FEATURES_PROFILE_JSON, |value| {
            value["capabilities"][5]["target"]
                .as_object_mut()
                .expect("objet")
                .remove("value");
        }),
        "exact.value",
    );
    assert_json_error(
        mutate_profile_json(FEATURES_PROFILE_JSON, |value| {
            value["capabilities"][2]["target"]
                .as_object_mut()
                .expect("objet")
                .remove("value");
        }),
        "enum.value",
    );
    let missing_allowed = mutate_profile_json(FEATURES_PROFILE_JSON, |value| {
        value["capabilities"][2]["target"]
            .as_object_mut()
            .expect("objet")
            .remove("allowed");
    })
    .expect("sans allowed, la forme devient une cible exacte structurelle");
    assert_eq!(missing_allowed.capabilities[2].mode, CapabilityMode::Enum);
    assert_eq!(
        missing_allowed.capabilities[2].target,
        Nullable::Value(CapabilityTarget::Exact(ExactTarget {
            value: CapabilityValue::Integer(1),
            tolerance: None,
        }))
    );
    for field in ["min", "max", "value"] {
        let result = mutate_profile_json(FEATURES_PROFILE_JSON, |value| {
            value["capabilities"][0]["target"]
                .as_object_mut()
                .expect("objet")
                .remove(field);
        });
        assert_json_error(result, "range");
    }
    assert_json_error(
        mutate_profile_json(FEATURES_PROFILE_JSON, |value| {
            value["capabilities"][6]["target"]
                .as_object_mut()
                .expect("objet")
                .remove("formula");
        }),
        "derived.formula",
    );
    for field in ["value", "tolerance"] {
        let result = mutate_profile_json(FEATURES_PROFILE_JSON, |value| {
            value["capabilities"][7]["target"]
                .as_object_mut()
                .expect("objet")
                .remove(field);
        });
        assert_json_error(result, "calibrated");
    }
    let missing_digest = mutate_profile_json(FEATURES_PROFILE_JSON, |value| {
        value["capabilities"][7]["target"]
            .as_object_mut()
            .expect("objet")
            .remove("calibration_digest");
    })
    .expect("sans digest, la forme devient une cible exacte structurelle");
    assert_eq!(
        missing_digest.capabilities[7].mode,
        CapabilityMode::Calibrated
    );
    assert_eq!(
        missing_digest.capabilities[7].target,
        Nullable::Value(CapabilityTarget::Exact(ExactTarget {
            value: CapabilityValue::Integer(29200),
            tolerance: Some(512),
        }))
    );
}

#[test]
fn exact_target_tolerance_is_optional_but_never_null() {
    let exact: ExactTarget = serde_json::from_str(r#"{"value":1500}"#).expect("sans tolerance");
    assert_eq!(
        exact,
        ExactTarget {
            value: CapabilityValue::Integer(1500),
            tolerance: None,
        }
    );
    assert_eq!(
        serde_json::to_string(&exact).expect("serialisation"),
        r#"{"value":1500}"#
    );

    let with_tolerance: ExactTarget =
        serde_json::from_str(r#"{"value":1500,"tolerance":0}"#).expect("tolerance zero");
    assert_eq!(
        with_tolerance,
        ExactTarget {
            value: CapabilityValue::Integer(1500),
            tolerance: Some(0),
        }
    );
    assert_eq!(
        serde_json::to_string(&with_tolerance).expect("serialisation"),
        r#"{"value":1500,"tolerance":0}"#
    );
    assert!(serde_json::from_str::<ExactTarget>(r#"{"value":1500,"tolerance":null}"#).is_err());
    assert!(serde_json::from_str::<ExactTarget>(r#"{"value":1500,"tolerance":-1}"#).is_err());
    assert!(
        serde_json::from_str::<ExactTarget>(r#"{"value":1500,"tolerance":4294967296}"#).is_err()
    );
    assert!(serde_json::from_str::<ExactTarget>(r#"{"value":1500,"tolerance":"0"}"#).is_err());

    assert_json_error(
        mutate_profile_json(FEATURES_PROFILE_JSON, |value| {
            value["capabilities"][5]["target"]["tolerance"] = Value::Null;
        }),
        "tolerance null dans le profil",
    );
}

#[test]
fn rejects_wrong_enum_values_and_wrong_primitive_types() {
    for (label, replacement) in [
        (
            "profile_format version",
            Value::from("wt.decoy-profile/0.2"),
        ),
        ("profile_format null", Value::Null),
        ("profile_format nombre", Value::from(1)),
        ("profile_id nombre", Value::from(42)),
        ("profile_version null", Value::Null),
        ("decoy_id tableau", Value::Array(vec![])),
        ("rules objet", Value::Object(serde_json::Map::new())),
        ("fidelity tableau", Value::Array(vec![])),
        ("backend chaine", Value::from("podman")),
        ("environment_markers null", Value::Null),
        ("capabilities objet", Value::Object(serde_json::Map::new())),
        ("accepted_gaps chaine", Value::from("gap")),
    ] {
        let field = match label {
            l if l.starts_with("profile_format") => "profile_format",
            l if l.starts_with("profile_id") => "profile_id",
            l if l.starts_with("profile_version") => "profile_version",
            l if l.starts_with("decoy_id") => "decoy_id",
            l if l.starts_with("rules") => "rules",
            l if l.starts_with("fidelity") => "fidelity",
            l if l.starts_with("backend") => "backend",
            l if l.starts_with("environment_markers") => "environment_markers",
            l if l.starts_with("capabilities") => "capabilities",
            l if l.starts_with("accepted_gaps") => "accepted_gaps",
            _ => panic!("libelle inconnu"),
        };
        let result = mutate_profile_json(APACHE_PROFILE_JSON, |value| {
            value[field] = replacement;
        });
        assert_json_error(result, label);
    }

    assert_bad(APACHE_PROFILE_JSON, "rule_schema", |value| {
        value["rules"][0]["rule_schema"] = Value::from("wt.rule/0.2");
    });
    assert_bad(APACHE_PROFILE_JSON, "fidelity.target", |value| {
        value["fidelity"]["target"] = Value::from("assured");
    });
    assert_bad(APACHE_PROFILE_JSON, "backend.type", |value| {
        value["backend"]["type"] = Value::from("docker");
    });
    assert_bad(APACHE_PROFILE_JSON, "capability", |value| {
        value["capabilities"][0]["capability"] = Value::from("net.tcp.unknown");
    });
    assert_bad(APACHE_PROFILE_JSON, "mode", |value| {
        value["capabilities"][0]["mode"] = Value::from("fuzzy");
    });
    assert_bad(APACHE_PROFILE_JSON, "latency.mode", |value| {
        value["environment_markers"]["latency"]["mode"] = Value::from("estimated");
    });

    assert_bad(APACHE_PROFILE_JSON, "hostname null", |value| {
        value["environment_markers"]["hostname"] = Value::Null;
    });
    assert_bad(APACHE_PROFILE_JSON, "aliases chaine", |value| {
        value["environment_markers"]["aliases"] = Value::from("a");
    });
    assert_bad(APACHE_PROFILE_JSON, "address nombre", |value| {
        value["environment_markers"]["address"] = Value::from(1);
    });
    assert_bad(APACHE_PROFILE_JSON, "port chaine", |value| {
        value["environment_markers"]["port"] = Value::from("80");
    });
    assert_bad(APACHE_PROFILE_JSON, "port zero", |value| {
        value["environment_markers"]["port"] = Value::from(0);
    });
    assert_bad(APACHE_PROFILE_JSON, "port negatif", |value| {
        value["environment_markers"]["port"] = Value::from(-1);
    });
    assert_bad(APACHE_PROFILE_JSON, "port trop grand", |value| {
        value["environment_markers"]["port"] = Value::from(65536);
    });
    assert_bad(APACHE_PROFILE_JSON, "port flottant", |value| {
        value["environment_markers"]["port"] = json_value("80.5");
    });
    assert_bad(APACHE_PROFILE_JSON, "certificat chaine", |value| {
        value["environment_markers"]["certificate"] = Value::from("cert");
    });
    assert_bad(APACHE_PROFILE_JSON, "certificat booleen", |value| {
        value["environment_markers"]["certificate"] = Value::Bool(false);
    });
    assert_bad(APACHE_PROFILE_JSON, "certificat zero", |value| {
        value["environment_markers"]["certificate"] = Value::from(0);
    });
    assert_bad(APACHE_PROFILE_JSON, "certificat objet", |value| {
        value["environment_markers"]["certificate"] = Value::Object(serde_json::Map::new());
    });
    assert_bad(APACHE_PROFILE_JSON, "certificat tableau", |value| {
        value["environment_markers"]["certificate"] = Value::Array(vec![]);
    });
    assert_bad(APACHE_PROFILE_JSON, "theme nombre", |value| {
        value["environment_markers"]["theme"] = Value::from(3);
    });
    assert_bad(APACHE_PROFILE_JSON, "theme booleen", |value| {
        value["environment_markers"]["theme"] = Value::Bool(true);
    });
    assert_bad(APACHE_PROFILE_JSON, "modules nombre", |value| {
        value["environment_markers"]["compatible_modules"] = Value::Array(vec![Value::from(1)]);
    });
    assert_bad(APACHE_PROFILE_JSON, "latence chaine", |value| {
        value["environment_markers"]["latency"] = Value::from("none");
    });
    assert_bad(APACHE_PROFILE_JSON, "latency target_ms chaine", |value| {
        value["environment_markers"]["latency"]["target_ms"] = Value::from("5");
    });
    assert_bad(APACHE_PROFILE_JSON, "latency target_ms negatif", |value| {
        value["environment_markers"]["latency"]["target_ms"] = Value::from(-1);
    });
    assert_bad(
        APACHE_PROFILE_JSON,
        "latency tolerance_ms flottant",
        |value| {
            value["environment_markers"]["latency"]["tolerance_ms"] = json_value("2.5");
        },
    );
    assert_bad(APACHE_PROFILE_JSON, "neighbours adresse nombre", |value| {
        value["environment_markers"]["neighbours"] =
            Value::Array(vec![json_value(r#"{"hostname":"peer","address":42}"#)]);
    });
    assert_bad(APACHE_PROFILE_JSON, "capability required nombre", |value| {
        value["capabilities"][0]["required"] = Value::from(1);
    });
    assert_bad(APACHE_PROFILE_JSON, "capability required null", |value| {
        value["capabilities"][0]["required"] = Value::Null;
    });
    assert_bad(APACHE_PROFILE_JSON, "capability proof nombre", |value| {
        value["capabilities"][0]["proof"] = Value::from(7);
    });
    assert_bad(APACHE_PROFILE_JSON, "cible inconnue", |value| {
        value["capabilities"][0]["target"] = json_value(r#"{"other":1}"#);
    });

    assert_bad(FEATURES_PROFILE_JSON, "enum value absent", |value| {
        value["capabilities"][2]["target"] = json_value(r#"{"allowed":[0,1]}"#);
    });
    assert_bad(FEATURES_PROFILE_JSON, "range sans max", |value| {
        value["capabilities"][0]["target"] = json_value(r#"{"min":1,"value":64}"#);
    });
    assert_bad(FEATURES_PROFILE_JSON, "range min flottant", |value| {
        value["capabilities"][0]["target"] = json_value(r#"{"min":1.5,"max":255,"value":64}"#);
    });
    assert_bad(FEATURES_PROFILE_JSON, "derived formule nombre", |value| {
        value["capabilities"][6]["target"] = json_value(r#"{"formula":42}"#);
    });
    assert_bad(
        FEATURES_PROFILE_JSON,
        "calibrated tolerance negative",
        |value| {
            value["capabilities"][7]["target"]["tolerance"] = Value::from(-1);
        },
    );

    let modified = mutate_profile_json(APACHE_PROFILE_JSON, |value| {
        value["environment_markers"]["port"] = Value::from(1);
        value["environment_markers"]["theme"] = Value::from("dark");
    })
    .expect("port 1 et theme chaine acceptes");
    assert_eq!(modified.environment_markers.port, NonZeroU16::MIN);
    assert_eq!(
        modified.environment_markers.theme,
        Nullable::Value("dark".to_owned())
    );

    let null_theme = mutate_profile_json(APACHE_PROFILE_JSON, |value| {
        value["environment_markers"]["theme"] = Value::Null;
    })
    .expect("theme null accepte");
    assert_eq!(null_theme.environment_markers.theme, Nullable::Null);
}

#[test]
fn rejects_invalid_json_documents() {
    for text in [
        "",
        "{",
        "[]",
        "null",
        "42",
        r#"{"profile_format":"wt.decoy-profile/0.1"} trailing"#,
        concat!(
            r#"{"profile_format":"wt.decoy-profile/0.1","profile_id":"x","profile_version":"0.1.0","#,
            r#""decoy_id":"x","rules":[],"fidelity":{"target":"not_claimed"},"backend":{"type":"vm"},"#,
            r#""environment_markers":{"hostname":"h","aliases":[],"address":"192.0.2.1","port":80,"#,
            r#""certificate":null,"theme":null,"compatible_modules":[],"latency":{"mode":"documented_not_measured","#,
            r#""target_ms":null,"tolerance_ms":null},"neighbours":[]},"capabilities":[],"accepted_gaps":[]} extra"#
        ),
    ] {
        assert_json_error(DecoyProfile::from_json_str(text), "document JSON");
    }
}

#[test]
fn capability_value_boundaries_and_rejections() {
    assert_eq!(
        serde_json::from_str::<CapabilityValue>("0").expect("zero"),
        CapabilityValue::Integer(0)
    );
    assert_eq!(
        serde_json::from_str::<CapabilityValue>("4294967295").expect("u32 max"),
        CapabilityValue::Integer(u32::MAX)
    );
    assert_eq!(
        serde_json::from_str::<CapabilityValue>("true").expect("booleen vrai"),
        CapabilityValue::Bool(true)
    );
    assert_eq!(
        serde_json::from_str::<CapabilityValue>("false").expect("booleen faux"),
        CapabilityValue::Bool(false)
    );
    assert_eq!(
        serde_json::from_str::<CapabilityValue>("\"texte\"").expect("texte"),
        CapabilityValue::Text("texte".to_owned())
    );
    assert_eq!(
        serde_json::from_str::<CapabilityValue>("\"é\"").expect("texte unicode"),
        CapabilityValue::Text("é".to_owned())
    );

    for text in [
        "-1",
        "4294967296",
        "18446744073709551616",
        "1.5",
        "1.0",
        "null",
        "[]",
        "{}",
    ] {
        assert!(
            serde_json::from_str::<CapabilityValue>(text).is_err(),
            "valeur de capacite refusee : {text}"
        );
    }

    assert_eq!(
        serde_json::to_string(&CapabilityValue::Integer(42)).expect("entier"),
        "42"
    );
    assert_eq!(
        serde_json::to_string(&CapabilityValue::Bool(false)).expect("booleen"),
        "false"
    );
    assert_eq!(
        serde_json::to_string(&CapabilityValue::Text("x".to_owned())).expect("texte"),
        "\"x\""
    );

    let value = json_value("4294967295");
    assert_eq!(
        mutate_profile_json(FEATURES_PROFILE_JSON, |profile| {
            profile["capabilities"][8]["target"]["value"] = value;
        })
        .expect("valeur u32 max acceptee")
        .capabilities[8]
            .target
            .clone(),
        Nullable::Value(CapabilityTarget::Calibrated(CalibratedTarget {
            value: CapabilityValue::Integer(u32::MAX),
            tolerance: 0,
            calibration_digest: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                .to_owned(),
        }))
    );
    assert_json_error(
        mutate_profile_json(FEATURES_PROFILE_JSON, |profile| {
            profile["capabilities"][0]["target"]["value"] = Value::from(-1);
        }),
        "valeur negative dans le profil",
    );
    assert_json_error(
        mutate_profile_json(FEATURES_PROFILE_JSON, |profile| {
            profile["capabilities"][0]["target"]["value"] = Value::from(4294967296_u64);
        }),
        "valeur hors u32 dans le profil",
    );
    assert_json_error(
        mutate_profile_json(FEATURES_PROFILE_JSON, |profile| {
            profile["capabilities"][0]["target"]["value"] = json_value("1.0");
        }),
        "valeur flottante dans le profil",
    );
}

#[test]
fn null_only_and_nullable_semantics() {
    assert_eq!(
        serde_json::from_str::<NullOnly>("null").expect("null"),
        NullOnly
    );
    assert_eq!(
        serde_json::to_string(&NullOnly).expect("serialisation null"),
        "null"
    );
    for text in ["0", "false", "\"\"", "[]", "{}"] {
        let error = serde_json::from_str::<NullOnly>(text).expect_err("NullOnly refuse");
        assert!(
            error.to_string().contains("null"),
            "message d'attente NullOnly pour {text} : {error}"
        );
    }

    assert_eq!(
        serde_json::from_str::<Nullable<u32>>("null").expect("null"),
        Nullable::Null
    );
    assert_eq!(
        serde_json::from_str::<Nullable<u32>>("0").expect("zero"),
        Nullable::Value(0)
    );
    assert_eq!(
        serde_json::from_str::<Nullable<u32>>("4294967295").expect("max"),
        Nullable::Value(u32::MAX)
    );
    assert!(serde_json::from_str::<Nullable<u32>>("-1").is_err());
    assert!(serde_json::from_str::<Nullable<u32>>("1.0").is_err());
    assert!(serde_json::from_str::<Nullable<u32>>("\"1\"").is_err());

    let value_error =
        serde_json::from_str::<CapabilityValue>("-1").expect_err("entier negatif refuse");
    assert!(
        value_error
            .to_string()
            .contains("un entier 0..=4294967295, un booleen ou une chaine"),
        "message d'attente CapabilityValue : {value_error}"
    );
    let float_error = serde_json::from_str::<CapabilityValue>("1.5").expect_err("flottant refuse");
    assert!(
        float_error
            .to_string()
            .contains("un entier 0..=4294967295, un booleen ou une chaine"),
        "message d'attente CapabilityValue : {float_error}"
    );
    assert_eq!(
        serde_json::to_string(&Nullable::<u32>::Null).expect("null"),
        "null"
    );
    assert_eq!(
        serde_json::to_string(&Nullable::Value(7_u32)).expect("valeur"),
        "7"
    );

    #[derive(Debug, Deserialize)]
    struct Holder {
        value: Nullable<u32>,
    }

    assert!(serde_json::from_str::<Holder>("{}").is_err());
    assert_eq!(
        serde_json::from_str::<Holder>(r#"{"value":null}"#)
            .expect("null presente")
            .value,
        Nullable::Null
    );
    assert_eq!(
        serde_json::from_str::<Holder>(r#"{"value":5}"#)
            .expect("valeur presente")
            .value,
        Nullable::Value(5)
    );
}

#[test]
fn serde_names_cover_registry_and_modes() {
    for (name, expected) in [
        (CapabilityName::NetIpv4Ttl, "net.ipv4.ttl"),
        (CapabilityName::NetIpv6HopLimit, "net.ipv6.hop_limit"),
        (CapabilityName::NetTcpTimestamps, "net.tcp.timestamps"),
        (CapabilityName::NetTcpSack, "net.tcp.sack"),
        (
            CapabilityName::NetTcpWindowScaling,
            "net.tcp.window_scaling",
        ),
        (CapabilityName::NetInterfaceMtu, "net.interface.mtu"),
        (CapabilityName::NetTcpMss, "net.tcp.mss"),
        (
            CapabilityName::NetTcpInitialWindow,
            "net.tcp.initial_window",
        ),
        (
            CapabilityName::NetTcpWindowScaleValue,
            "net.tcp.window_scale_value",
        ),
        (CapabilityName::NetTcpOptionOrder, "net.tcp.option_order"),
        (CapabilityName::NetIpv4IpId, "net.ipv4.ip_id"),
        (CapabilityName::NetTcpQuirks, "net.tcp.quirks"),
        (CapabilityName::NetTcpIsn, "net.tcp.isn"),
        (CapabilityName::NetIcmpResponses, "net.icmp.responses"),
        (CapabilityName::NetTcpRst, "net.tcp.rst"),
    ] {
        let quoted = format!("\"{expected}\"");
        assert_eq!(
            serde_json::to_string(&name).expect("nom de capacite"),
            quoted
        );
        assert_eq!(
            serde_json::from_str::<CapabilityName>(&quoted).expect("relecture capacite"),
            name
        );
    }
    assert!(serde_json::from_str::<CapabilityName>("\"net.tcp.unknown\"").is_err());

    for (mode, expected) in [
        (CapabilityMode::Exact, "exact"),
        (CapabilityMode::Enum, "enum"),
        (CapabilityMode::Range, "range"),
        (CapabilityMode::Derived, "derived"),
        (CapabilityMode::Calibrated, "calibrated"),
        (CapabilityMode::Observed, "observed"),
        (CapabilityMode::Unsupported, "unsupported"),
    ] {
        let quoted = format!("\"{expected}\"");
        assert_eq!(serde_json::to_string(&mode).expect("mode"), quoted);
        assert_eq!(
            serde_json::from_str::<CapabilityMode>(&quoted).expect("relecture mode"),
            mode
        );
    }
    for (mode, expected) in [
        (
            LatencyMode::DocumentedNotMeasured,
            "documented_not_measured",
        ),
        (LatencyMode::Calibrated, "calibrated"),
    ] {
        let quoted = format!("\"{expected}\"");
        assert_eq!(serde_json::to_string(&mode).expect("latence"), quoted);
        assert_eq!(
            serde_json::from_str::<LatencyMode>(&quoted).expect("relecture latence"),
            mode
        );
    }
    for (target, expected) in [
        (FidelityTarget::NotClaimed, "not_claimed"),
        (FidelityTarget::AutomatedSurface, "automated_surface"),
        (FidelityTarget::ManualInteraction, "manual_interaction"),
        (FidelityTarget::CompleteExploit, "complete_exploit"),
    ] {
        let quoted = format!("\"{expected}\"");
        assert_eq!(serde_json::to_string(&target).expect("cible"), quoted);
        assert_eq!(
            serde_json::from_str::<FidelityTarget>(&quoted).expect("relecture cible"),
            target
        );
    }
    assert!(serde_json::from_str::<FidelityTarget>("\"assured\"").is_err());

    for (backend, expected) in [
        (BackendType::PodmanContainer, "podman_container"),
        (BackendType::NativeProcess, "native_process"),
        (BackendType::Vm, "vm"),
    ] {
        let quoted = format!("\"{expected}\"");
        assert_eq!(serde_json::to_string(&backend).expect("backend"), quoted);
        assert_eq!(
            serde_json::from_str::<BackendType>(&quoted).expect("relecture backend"),
            backend
        );
    }
    assert!(serde_json::from_str::<BackendType>("\"docker\"").is_err());

    assert!(serde_json::from_str::<ProfileFormat>("\"wt.decoy-profile/0.1\"").is_ok());
    assert!(serde_json::from_str::<ProfileFormat>("\"wt.decoy-profile/0.2\"").is_err());
    assert!(serde_json::from_str::<RuleSchemaFormat>("\"wt.rule/0.1\"").is_ok());
    assert!(serde_json::from_str::<RuleSchemaFormat>("\"wt.rule/0.2\"").is_err());

    let capability = Capability {
        capability: CapabilityName::NetTcpSack,
        mode: CapabilityMode::Enum,
        required: true,
        target: Nullable::Value(CapabilityTarget::Enum(EnumTarget {
            value: CapabilityValue::Bool(true),
            allowed: vec![CapabilityValue::Bool(false), CapabilityValue::Bool(true)],
        })),
        proof: Nullable::Null,
    };
    let serialized = serde_json::to_value(&capability).expect("capacite");
    assert_eq!(serialized["capability"], Value::from("net.tcp.sack"));
    assert_eq!(serialized["mode"], Value::from("enum"));
    assert_eq!(serialized["target"]["allowed"][0], Value::Bool(false));
    assert_eq!(
        serde_json::from_value::<Capability>(serialized).expect("relecture capacite"),
        capability
    );

    let target = CapabilityTarget::Exact(ExactTarget {
        value: CapabilityValue::Text("x".to_owned()),
        tolerance: None,
    });
    assert_eq!(
        serde_json::to_string(&target).expect("cible exact"),
        r#"{"value":"x"}"#
    );
    let target = CapabilityTarget::Range(RangeTarget {
        min: 1,
        max: 255,
        value: 64,
    });
    assert_eq!(
        serde_json::to_string(&target).expect("cible range"),
        r#"{"min":1,"max":255,"value":64}"#
    );
    let target = CapabilityTarget::Derived(DerivedTarget {
        formula: "mtu_minus_40".to_owned(),
    });
    assert_eq!(
        serde_json::to_string(&target).expect("cible derivee"),
        r#"{"formula":"mtu_minus_40"}"#
    );
    let target = CapabilityTarget::Calibrated(CalibratedTarget {
        value: CapabilityValue::Integer(7),
        tolerance: 0,
        calibration_digest: "c".repeat(64),
    });
    assert_eq!(
        serde_json::from_str::<CapabilityTarget>(
            &serde_json::to_string(&target).expect("cible calibree")
        )
        .expect("relecture cible calibree"),
        target
    );
}

#[test]
fn profile_error_display_matches_debug_and_error_trait() {
    let error = ProfileError::Json("boom".to_owned());
    assert_eq!(error.to_string(), format!("{error:?}"));
    let dynamic: &dyn std::error::Error = &error;
    assert!(dynamic.source().is_none());
}
