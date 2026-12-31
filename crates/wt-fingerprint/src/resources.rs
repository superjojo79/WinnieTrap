//! Ressources par defaut de l'empreinte (`fingerprint.default_resources`).

use wt_core::{
    Header, ResponsePlan, RulePackage, StaticBody, base64_standard_decode, split_target,
};

use crate::error::ResourceError;

/// Decode un corps statique de regle (`inline`, `base64` standard ou `empty`).
///
/// Le decodage base64 est strict (alphabet standard, remplissage canonique).
pub fn decode_static_body(body: &StaticBody) -> Result<Vec<u8>, ResourceError> {
    match body {
        StaticBody::Inline(text) => Ok(text.as_bytes().to_vec()),
        StaticBody::Base64(encoded) => {
            base64_standard_decode(encoded).map_err(|error| ResourceError::InvalidBase64 {
                detail: error.to_string(),
            })
        }
        StaticBody::Empty => Ok(Vec::new()),
    }
}

/// Cherche une ressource par defaut et retourne le plan 200 associe.
///
/// Seules les methodes `GET` et `HEAD` (comparaison exacte, sensible a la casse)
/// sont servies. La cible est comparee par chemin exact, sans sa query (premier
/// `?` inclus). Le plan contient les en-tetes par defaut de la regle, puis
/// `Content-Type`, le corps decode et `delay_ms = 0`. La premiere ressource
/// declaree l'emporte si plusieurs partagent le meme chemin.
///
/// Le moteur applique ce plan a la place du plan d'evaluation tout en emettant
/// l'evenement de repli de la regle ; cette fonction n'emet aucun evenement.
pub fn default_resource_plan(
    rule: &RulePackage,
    method: &[u8],
    target: &[u8],
) -> Result<Option<ResponsePlan>, ResourceError> {
    if method != b"GET" && method != b"HEAD" {
        return Ok(None);
    }
    let Some(resources) = &rule.fingerprint.default_resources else {
        return Ok(None);
    };
    let (path, _query) = split_target(target);
    let Some(resource) = resources
        .iter()
        .find(|resource| resource.path.as_bytes() == path)
    else {
        return Ok(None);
    };
    let body = decode_static_body(&resource.body)?;
    let mut headers = rule.fingerprint.default_headers.clone();
    headers.push(Header {
        name: "Content-Type".to_owned(),
        value: resource.content_type.clone(),
    });
    Ok(Some(ResponsePlan {
        status: 200,
        headers,
        body,
        delay_ms: 0,
    }))
}
