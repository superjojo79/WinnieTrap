# wt-fingerprint

Empreinte pure et synchrone de WinnieTrap (ADR-0002 D4/D18, ADR-0004) : résolution
déterministe d'un profil de leurre, rendu HTTP/1.x octet-exact et ressources par
défaut.

## Responsabilités et frontière

- **Dans la crate** : modèle typé fermé du profil `wt.decoy-profile/0.1`,
  composition `règle -> leurre` en `ResolvedProfile` canonique avec digest SHA-256,
  sérialisation d'un `wt_core::ResponsePlan` en octets HTTP/1.0 ou HTTP/1.1,
  décodage des corps statiques et recherche exacte des ressources par défaut.
- **Hors de la crate** : aucune I/O, aucun réseau, aucun thread, aucune horloge,
  aucune temporisation (`delay_ms` est ignoré ici), aucune substitution de gabarit
  (les pages d'erreur sont déjà rendues par `wt-core`), aucune gestion de socket
  ni de keep-alive, aucun TLS, aucun HTTP/2, aucun chunked, aucune règle métier
  d'évaluation. La date IMF-fixdate, la version HTTP et la politique de connexion
  sont injectées par l'appelant.

## API publique

```rust
// Profil fermé (deny_unknown_fields, clés Nullable obligatoires)
DecoyProfile::from_json_str(json: &str) -> Result<DecoyProfile, ProfileError>;

// Résolution et canonicalisation
resolve_profile(profile: &DecoyProfile, rules: &[&RulePackage])
    -> Result<ResolvedProfile, ProfileError>;
ResolvedProfile::to_json_value(&self) -> Result<serde_json::Value, ProfileError>;
ResolvedProfile::to_canonical_json(&self) -> Result<String, ProfileError>;
ResolvedProfile::digest(&self) -> Result<String, ProfileError>;

// Rendu HTTP/1.x
render_response(plan: &wt_core::ResponsePlan, options: &RenderOptions<'_>)
    -> Result<Vec<u8>, RenderError>;
reason_phrase(status: u16) -> Option<&'static str>;

// Ressources par défaut
decode_static_body(body: &wt_core::StaticBody) -> Result<Vec<u8>, ResourceError>;
default_resource_plan(rule: &RulePackage, method: &[u8], target: &[u8])
    -> Result<Option<wt_core::ResponsePlan>, ResourceError>;
```

Les types et erreurs publiques sont réexportés à la racine : `DecoyProfile`,
`ResolvedProfile`, `ProductMarkers`, `ResourceMarker`, `HttpVersion`,
`ConnectionPolicy`, `RenderOptions`, `ProfileError`, `RenderError`,
`ResourceError`, ainsi que les types du modèle de profil (`Nullable`, `NullOnly`,
`Backend`, `Fidelity`, `Capability*`, `Latency*`, etc.).

### Résolution `règle -> leurre`

`resolve_profile` valide d'abord le profil (latence, matrice
`mode`/`target`/`required`/`proof`, doublons de capacités), puis sélectionne pour
chaque référence `profile.rules` exactement un paquet de règle de même `id`, même
`version` et de schéma `wt.rule/0.1` (0 paquet : `RuleNotFound`, plusieurs :
`DuplicateRule`, divergence : `RuleVersionMismatch` ou `RuleSchemaMismatch`). Les
paquets fournis non référencés sont ignorés. Les marqueurs produit viennent
exclusivement de `rule.fingerprint` ; les marqueurs d'environnement, la fidélité,
le backend, les capacités et les écarts viennent du profil. Un corps de ressource
invalide (base64 strict) est refusé par `ResourceBodyInvalid` avec le chemin fautif.

### Forme JSON de `ResolvedProfile`

Objet à clés stables, canonicalisé par `wt-core` (sous-ensemble RFC 8785, clés
triées) ; `description` est omise si absente. Digest = SHA-256 hexadécimal
minuscule de la forme canonique (`wt_core::profile_digest` /
`canonical_profile_digest`).

Clés de premier niveau : `accepted_gaps`, `backend`, `capabilities`, `decoy_id`,
`description` (optionnelle), `environment_markers`, `fidelity`,
`product_markers`, `profile_format`, `profile_id`, `profile_version`, `rules`.

`rules` reprend les références du profil dans leur ordre (`artifact`, `id`,
`rule_schema`, `version`). `product_markers` est aligné sur `rules` (même ordre) ;
chaque entrée contient `allowed_methods`, `default_headers`, `default_resources`
(toujours un tableau, chaque élément `{body_sha256, content_type, path}`),
`error_pages` (objet indexé par statut), `rule_id`, `server_header`,
`version_strings`.

Golden : `tests/golden/apache_resolved_profile.json` (6710 octets) et son digest
`5593b8335c82bce8a5d719ca527aa53eae3c10b5bee84298733cc90a752f01e1` pour
`decoys/apache-2.4.49/profile.json` + `rules/WT-R-0001/rule.json`.

## Rendu HTTP/1.x : règles d'assemblage

Ordre exact des octets émis :

1. Ligne de statut `HTTP/1.x NNN Raison\r\n` (table couvrant les statuts normalisés
   courants et tous les statuts de page d'erreur du schéma ; statut inconnu =
   `RenderError::UnknownStatus`).
2. `Date: <date injectée>\r\n` toujours en premier.
3. Les en-têtes du plan dans leur ordre exact, casse et doublons préservés
   (`Nom: valeur\r\n`). `wt-core` place déjà `Server` dans `plan.headers` via
   `fingerprint.default_headers` : le rendu ne l'ajoute pas et ne déduplique rien.
4. `Content-Length: <longueur pleine du corps>\r\n` toujours calculé, jamais dupliqué.
5. `Connection: close|keep-alive\r\n` selon la politique injectée.
6. CRLF final, puis le corps (omis en mode HEAD, `Content-Length` conservé).

Refus typés (fail-closed) avant toute émission : statut inconnu, date vide ou
contenant CR/LF/NUL, en-tête en collision insensible à la casse avec `Date`,
`Content-Length`, `Connection` ou `Transfer-Encoding` (`ReservedHeader`), nom ou
valeur contenant CR, LF ou NUL (`InvalidHeaderName` / `InvalidHeaderValue`).
Aucun en-tête de framework n'est ajouté et `Transfer-Encoding: chunked` n'est
jamais émis ; aucun `Connection` fourni par le plan n'est accepté (géré par la
politique). Le rendu ne vérifie pas la syntaxe IMF-fixdate complète au-delà de
ces interdictions et laisse `delay_ms` intact (ignoré).

## Ressources par défaut

`default_resource_plan` accepte uniquement les méthodes exactes `GET` et `HEAD`
(sensibles à la casse), compare le chemin exactement après retrait de la query
(`wt_core::split_target`), prend la première ressource correspondante et renvoie
un plan `200` dont les en-têtes sont `default_headers` puis `Content-Type`
(ajouté en fin), avec `delay_ms = 0` et le corps décodé (`inline` UTF-8, `base64`
strict ou `empty`). Le mode HEAD n'est pas appliqué ici : le plan contient le
corps, le rendu avec `head_only` l'omet. Toute autre méthode, tout chemin inconnu
ou un tableau `default_resources` absent/vide donne `Ok(None)` ; une base64
invalide sur une ressource sélectionnée donne `ResourceError::InvalidBase64`.
Le moteur décide d'appliquer ce plan à la place du plan d'évaluation tout en
émettant l'événement de repli de la règle (FP-003/FP-004/FP-006).

## Limites

Pas de TLS, pas de HTTP/2, pas de keep-alive géré ici (simple en-tête de
politique), pas d'horloge ni de socket, pas de temporisation, pas de chunked, pas
de substitution de gabarits, pas de validation sémantique complète du schéma
(les bornes/patterns non structurels restent du ressort du gate `wt validate`).
