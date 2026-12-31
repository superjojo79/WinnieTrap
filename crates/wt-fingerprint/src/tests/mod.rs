//! Tests unitaires de `wt-fingerprint` : resolution de profil, rendu HTTP/1.x
//! octet-exact, ressources par defaut, et non-regression sur les fixtures
//! valides des schemas de regle et de profil de leurre.

mod fixtures;
mod http;
mod profile;
mod resolve;
mod resources;

use crate::{ConnectionPolicy, DecoyProfile, HttpVersion, ProfileError, RenderOptions};
use serde_json::Value;
use wt_core::{Header, Request, ResponsePlan, RulePackage, evaluate_initial};

pub(crate) const APACHE_PROFILE_JSON: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../decoys/apache-2.4.49/profile.json"
));
pub(crate) const APACHE_PROFILE_FIXTURE_JSON: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../schema/decoy/0.1/fixtures/valid/profile_apache-2.4.49.json"
));
pub(crate) const MINIMAL_PROFILE_JSON: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../schema/decoy/0.1/fixtures/valid/profile_minimal.json"
));
pub(crate) const FEATURES_PROFILE_JSON: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../schema/decoy/0.1/fixtures/valid/profile_features.json"
));
pub(crate) const BOUNDARIES_PROFILE_JSON: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../schema/decoy/0.1/fixtures/valid/profile_boundaries-max.json"
));
pub(crate) const RULE_0001_JSON: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../rules/WT-R-0001/rule.json"
));
pub(crate) const RULE_9001_JSON: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../schema/rule/0.1/fixtures/valid/WT-R-9001-minimal.json"
));
pub(crate) const RULE_9003_JSON: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../schema/rule/0.1/fixtures/valid/WT-R-9003-full-features.json"
));
pub(crate) const RULE_9004_JSON: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../schema/rule/0.1/fixtures/valid/WT-R-9004-boundaries-max.json"
));
pub(crate) const RULE_9005_JSON: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../schema/rule/0.1/fixtures/valid/WT-R-9005-fixture-sha256-mixed.json"
));
pub(crate) const RULE_9006_JSON: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../schema/rule/0.1/fixtures/valid/WT-R-9006-fixture-sha256-all.json"
));
pub(crate) const GOLDEN_APACHE_CANONICAL: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/golden/apache_resolved_profile.json"
));
pub(crate) const GOLDEN_APACHE_DIGEST: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/golden/apache_resolved_profile.digest"
));

pub(crate) fn parse_profile(json: &str) -> DecoyProfile {
    DecoyProfile::from_json_str(json).expect("profil valide")
}

pub(crate) fn parse_rule(json: &str) -> RulePackage {
    serde_json::from_str(json).expect("regle valide")
}

pub(crate) fn apache_profile() -> DecoyProfile {
    parse_profile(APACHE_PROFILE_JSON)
}

pub(crate) fn apache_rule() -> RulePackage {
    parse_rule(RULE_0001_JSON)
}

/// WT-R-0001 a la version que citent les profils de fixture du schema : ces
/// fixtures ne suivent pas les versions livrees de la regle.
pub(crate) fn fixture_rule_0001() -> RulePackage {
    let mut rule = apache_rule();
    rule.manifest.version = "0.1.0".to_owned();
    rule
}

pub(crate) fn golden_digest() -> &'static str {
    GOLDEN_APACHE_DIGEST.trim_end()
}

pub(crate) fn fixed_date() -> &'static str {
    "Thu, 31 Dec 2026 00:00:00 GMT"
}

pub(crate) fn options(
    version: HttpVersion,
    connection: ConnectionPolicy,
    head_only: bool,
) -> RenderOptions<'static> {
    RenderOptions {
        date_imf_fixdate: fixed_date(),
        version,
        connection,
        head_only,
    }
}

pub(crate) fn header(name: &str, value: &str) -> Header {
    Header {
        name: name.to_owned(),
        value: value.to_owned(),
    }
}

pub(crate) fn plan(status: u16, headers: Vec<Header>, body: &[u8], delay_ms: u64) -> ResponsePlan {
    ResponsePlan {
        status,
        headers,
        body: body.to_vec(),
        delay_ms,
    }
}

pub(crate) fn json_value(text: &str) -> Value {
    serde_json::from_str(text).expect("JSON valide")
}

pub(crate) fn parse_profile_value(value: &Value) -> Result<DecoyProfile, ProfileError> {
    DecoyProfile::from_json_str(&serde_json::to_string(value).expect("serialisation JSON"))
}

pub(crate) fn mutate_profile_json(
    base: &str,
    mutate: impl FnOnce(&mut Value),
) -> Result<DecoyProfile, ProfileError> {
    let mut value = json_value(base);
    mutate(&mut value);
    parse_profile_value(&value)
}

pub(crate) fn evaluate_request(
    rule: &RulePackage,
    method: &str,
    target: &str,
    version: &str,
    hostname: &str,
    port: u16,
) -> wt_core::Evaluation {
    let env = wt_core::RenderEnv::new(hostname, port);
    let request = Request::structured(method, target, version, &[("Host", hostname)], b"");
    evaluate_initial(rule, &request, &wt_core::EvalContext::new(&env, [7u8; 32]))
}

pub(crate) fn unmatched_event_count(evaluation: &wt_core::Evaluation) -> usize {
    evaluation
        .rule_events()
        .iter()
        .filter(|event| event.event_type == "wt.http.unmatched")
        .count()
}
