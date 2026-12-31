# WT-R-0001 — Traversée de chemin Apache httpd 2.4.49 sous un préfixe `Alias` (CVE-2021-41773)

## Identité du paquet

| Champ | Valeur |
| --- | --- |
| Identifiant | `WT-R-0001` |
| Version | `0.3.2` (semver) |
| Schéma | `wt.rule/0.1` (`schema/rule/0.1/rule.schema.json`, JSON Schema 2020-12) |
| Titre | Traversée de chemin Apache httpd 2.4.49 sous un préfixe Alias (CVE-2021-41773) |
| CVE | `CVE-2021-41773` |
| Produit émulé | Apache HTTP Server 2.4.49 (Unix), HTTP/1.1 en clair, HTTP/1.0 accepté |
| Versions vulnérables | `["2.4.49"]` |
| Versions corrigées | `[]` (aucun correctif complet établi pour CVE-2021-41773 seul, voir §2) |
| Sévérité / CVSS | `critical` — CVSS 3.1 `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`, score 9.8 |
| Provenance | agent `m0_rule`, modèle DeepSeek V4.1 Flash 1214, sans skill, généré le 2026-12-31 ; révisions au §15 |
| Licence | `MIT OR Apache-2.0` |
| Fidélité déclarée | `fidelity.target = not_claimed` (aucun niveau vérifié revendiqué) |
| Statut M0 | Paquet technique non exposé, en observation seule ; aucune revendication `automated_surface` avant la calibration T-012 (ADR-0004, ADR-0005 D28, arbitrage A-07) |

Contenu du répertoire :

- `rule.json` — paquet de règle complet (manifeste, surface, comportement, empreinte, capture, télémétrie, engagement, sûreté, tests embarqués).
- `README.md` — le présent document (sources, comportement émulé, écarts de fidélité, limites, mode d'emploi).
- `fixtures/` — 49 fixtures inertes, une par cas de test embarqué (§12).

Le profil de leurre associé vit hors du paquet, dans `decoys/apache-2.4.49/profile.json` (sans héritage de la règle, ADR-0004 D2).

## 1. Objet

La règle émule le comportement défaillant d'Apache HTTP Server 2.4.49 sur `CVE-2021-41773` : la normalisation de chemin de cette version permet à une requête visant un préfixe `Alias` (`/cgi-bin/`, `/icons/`) d'atteindre, via des remontées encodées, un fichier situé hors du répertoire de l'alias lorsque ces fichiers ne sont pas protégés par un `Require all denied`. La règle simule uniquement la lecture de fichiers synthétiques déclarés dans une table (`/etc/passwd`, `/etc/hostname`), émet un événement d'attaque (`wt.http.path_traversal`) et répond avec l'empreinte Apache 2.4.49 (Unix). Elle n'exécute aucun code, n'accède à aucun fichier de l'hôte et n'émet aucune requête réseau.

Les tests embarqués couvrent les quatre familles exigées : HappyPath (exploit canonique et variantes), ErrorPath, Boundaries (dont `Content-Length` + `Transfer-Encoding`, corps chunké refusé et codage de transfert non supporté) et Empreinte.

## 2. Sources et faits établis

| Source | URL | Consultation | Usage dans la règle |
| --- | --- | --- | --- |
| NVD — CVE-2021-41773 | <https://nvd.nist.gov/vuln/detail/CVE-2021-41773> | 2026-12-30 | Seule entrée de `manifest.sources` (reprise de l'exemple WT-R-0001 de l'ADR-0001) : affecte uniquement 2.4.49, traversée de chemin hors d'un répertoire `Alias` si `Require all denied` ne couvre pas les fichiers, exécution de code possible si CGI est activé, correctif 2.4.50 incomplet (CVE-2021-42013), score NVD CVSS 3.1 de 9,8 (reprise des ADR-0001 et ADR-0005). |
| Apache HTTP Server 2.4 vulnerabilities | <https://httpd.apache.org/security/vulnerabilities_24.html> | 2026-12-30 (page tronquée à la consultation) | Dates de publication de 2.4.49 (septembre 2021) et 2.4.50 (octobre 2021), citées par l'ADR-0005. Non dupliquée dans `manifest.sources`, qui conserve la référence unique de l'exemple. |
| SANS ISC, billet 27908 | <https://isc.sans.edu/diary/rss/27908> | 2026-12-31 | Forme sans alias observée en GET, et envoi d'un corps vers `/bin/sh` sous `/cgi-bin/`. |
| Modèle nuclei CVE-2021-41773 | <https://vulners.com/nuclei/NUCLEI:CVE-2021-41773> | 2026-12-31 | Trois sondes : GET sous `/icons/`, GET sous `/cgi-bin/`, POST traversant sous `/cgi-bin/`. |
| Sources de httpd 2.4.49 | <https://github.com/apache/httpd/tree/2.4.49> (`server/core.c`, `server/util.c`, `server/request.c`) | 2026-12-31 | Lecture seule, rien n'est recopié : `default_handler` sert un fichier en POST comme en GET ; `ap_core_translate` répond 403 quand le chemin sort de `DocumentRoot`, d'où la réponse à la forme sans alias ; `default_handler` et `make_allow` (`modules/http/http_protocol.c`) répondent 200 avec `Allow` à `OPTIONS`, sur toute cible. |

Précisions sur les correctifs (aucune URL inventée) :

- Le correctif 2.4.50 de CVE-2021-41773 est incomplet ; CVE-2021-42013 affecte 2.4.49 et 2.4.50 et est corrigée en 2.4.51 (arbitrage A-25, ADR-0005 D6 et O1). Ces faits sont issus de l'ADR-0001, de l'ADR-0005 et de l'arbitrage A-25 ; aucune page dédiée à CVE-2021-42013 ou à la version 2.4.51 n'a été consultée ni citée en URL.
- En conséquence, `manifest.product.versions_vulnerable` vaut `["2.4.49"]`, `versions_fixed` reste vide et la variante 2.4.50 n'est pas couverte.
- Provenance : l'agent `m0_rule` a produit les données ; aucun skill n'a servi, et `manifest.provenance` indique le modèle (ADR-0014). Aucun code de PoC ni extrait de ressource Apache n'est recopié : les fichiers servis, les pages d'erreur, `robots.txt` et le favicon sont synthétiques.
- Licence : `MIT OR Apache-2.0`, conformément au manifeste.

## 3. Configuration émulée et périmètre

Hypothèses de configuration (déclarées, à vérifier en laboratoire lors de T-012, ADR-0005 D6) :

- `/cgi-bin/` est configuré en `Alias` vers un répertoire de scripts sans index, avec `Require all granted` (image de type Docker Debian décrite dans l'exemple de l'ADR-0001).
- `/icons/` est configuré en `Alias` avec `Require all granted`, comme dans la configuration d'origine d'Apache (`httpd-autoindex.conf`).
- Le serveur répond en HTTP/1.1 en clair (`surface.protocol = http`, `surface.transport = cleartext`) et accepte aussi HTTP/1.0.
- Méthodes permises déclarées dans l'empreinte : `GET`, `HEAD`, `POST`, `OPTIONS`.
- Un accès au répertoire `/cgi-bin/` sans index renvoie 403 (comportement par défaut 403 retenu par l'arbitrage A-22).

Hors périmètre (ADR-0005 D6 et D21) : exécution CGI et RCE, proxy/SSRF via `mod_proxy`, variante 2.4.50 et CVE-2021-42013, TLS, HTTP/2 et HTTP/3, décodage chunked borné, tarpit à l'exécution, actions défensives, canaris, exposition réelle, IPv6 côté leurre, toute installation d'un httpd réel.

## 4. Surface et matchers

Le moteur applique d'abord les contrôles de forme (requête malformée, version non supportée, version d'en-têtes dépassée, cible au-delà de `max_match_bytes`, cadrage ambigu, codage non supporté) qui court-circuitent l'évaluation de la règle (ADR-0001 D18, §5). Viennent ensuite les matchers, évalués dans l'ordre des transitions `T-001` à `T-007` ; la première transition dont le matcher est vrai l'emporte, sinon le `fallback` s'applique.

Vues de requête (fonctions pures du moteur, ADR-0001 D11) :

- `raw` : composant tel que reçu, sans altération. La cible (`target`) est la partie du request-target avant le premier `?` ; la requête (`query`) est la partie après ; aucune vue n'est ré-appliquée en boucle.
- `pct_decoded_once` : décodage pourcent RFC 3986 en une passe ; les séquences invalides restent littérales.
- `pct_decoded_normalized` : un seul décodage déclaré, puis `remove_dot_segments` (RFC 3986 §5.2.4) appliqué une fois ; une remontée au-dessus de la racine reste à la racine et la barre finale est préservée. Le résultat est une chaîne symbolique de comparaison et de clé de table, jamais un chemin d'hôte.

| Matcher | Conditions | Rôle |
| --- | --- | --- |
| `traversal_escape` | `method` ∈ {`GET`, `HEAD`, `POST`} ; cible `raw` préfixe `/cgi-bin/` ; cible `raw` contient `%2e` ou `%2E` ; cible `pct_decoded_once` contient `/../` ; NON (cible `pct_decoded_normalized` préfixe `/cgi-bin/`) | Détecte la traversée encodée qui sort du préfixe `/cgi-bin/`. Exiger `%2e`/`%2E` dans la forme brute écarte les points littéraux (`BD-002`) ; la normalisation seule ne boucle pas (`BD-003`). |
| `traversal_escape_icons` | Mêmes conditions que `traversal_escape`, avec le préfixe `/icons/` | Détecte la même attaque par l'alias `/icons/`. Une remontée qui reste sous `/icons/` n'est pas une attaque (`BD-017`). |
| `traversal_escape_root` | `method` ∈ {`GET`, `HEAD`, `POST`} ; cible `raw` contient `%2e` ou `%2E` ; cible `pct_decoded_once` préfixe `/../` | Détecte la forme sans alias. Une cible qui commence par `/../` sort toujours de la racine ; `/a/%2e%2e/b` n'est donc pas concerné (`BD-018`). |
| `alias_directory` | `method` ∈ {`GET`, `HEAD`} ; cible `raw` égale `/cgi-bin/` | Accès au répertoire de l'alias sans index : 403. La cible exclut la requête, donc `/cgi-bin/?v=1` correspond aussi (`BD-016`). |
| `method_not_allowed` | `method` ∈ {`PUT`, `DELETE`, `PATCH`, `CONNECT`} ; cible `raw` préfixe `/cgi-bin/` | Méthode connue non permise sous `/cgi-bin/` : 405. Ces méthodes sont disjointes de `traversal_escape` (qui exige `GET`, `HEAD` ou `POST`), donc `PUT` sur une cible traversante donne 405 sans événement d'attaque (`BD-014`). |
| `site_root` | `method` ∈ {`GET`, `HEAD`} ; cible `raw` égale `/` | Page d'accueil. `/?x=1` correspond aussi, `//` non (`BD-023`, `BD-024`). |
| `options_method` | `method` = `OPTIONS` | Liste des méthodes permises, quelle que soit la cible. Aucun fichier n'est lu, donc aucun événement d'attaque, même sur une cible traversante (`EP-006`). |

Les méthodes `TRACE`, `POST` sans traversée et toute méthode inconnue hors des cas précédents retombent sur le `fallback` 404 (ou 501 pour une méthode inconnue, court-circuit moteur). Ces simplifications sont documentées dans les écarts de fidélité (§13).

## 5. Machine à états, réponses et pages d'erreur

Un seul état : `start`. Chaque transition y revient, car l'état dure toute la connexion TCP : une requête reconnue ne doit pas rendre la règle aveugle aux suivantes. Un scanner qui réutilise sa connexion est donc détecté à chaque requête. Le `fallback` s'applique depuis `start`.

| Transition | De | Matcher | Événement émis | Réponse | Vers |
| --- | --- | --- | --- | --- | --- |
| `T-001` | `start` | `traversal_escape` | `EV-001` | `R-FILE-READ` | `start` |
| `T-004` | `start` | `traversal_escape_icons` | `EV-001` | `R-FILE-READ` | `start` |
| `T-005` | `start` | `traversal_escape_root` | `EV-001` | `R-403` | `start` |
| `T-002` | `start` | `alias_directory` | `EV-002` | `R-403` | `start` |
| `T-003` | `start` | `method_not_allowed` | `EV-002` | `R-405` | `start` |
| `T-006` | `start` | `site_root` | `EV-002` | `R-HOME` | `start` |
| `T-007` | `start` | `options_method` | `EV-002` | `R-OPTIONS` | `start` |
| `fallback` | `start` | aucun matcher | `EV-002` | `R-404` | — |

| Réponse | Type | Détail |
| --- | --- | --- |
| `R-FILE-READ` | `table` (`key_capture = resolved_path`, `match = exact`) | `/etc/passwd` → statique 200 `text/plain`, contenu synthétique de 4 lignes (`root`, `daemon`, `www-data`, `svc-intranet`) ; `/etc/hostname` → statique 200 `text/plain`, corps `web-intranet-01\n` ; défaut → `error_page` 404. Les clés sont des chemins synthétiques de comparaison, jamais des chemins de l'hôte. |
| `R-HOME` | statique 200 `text/html` | Page d'accueil synthétique, sans marque ni organisation ; ce n'est pas celle d'Apache (ADR-0004 D22). |
| `R-OPTIONS` | statique 200, corps vide | `Allow: GET,POST,OPTIONS,HEAD`, cohérent avec `allowed_methods` et avec les 405 de la règle. |
| `R-404` | `error_page` 404 | Repli neutre (ressource absente, méthode hors périmètre, cible inhabituelle). |
| `R-403` | `error_page` 403 | Répertoire `/cgi-bin/` sans index, et traversée sans alias. |
| `R-405` | `error_page` 405 | Méthode `PUT`, `DELETE`, `PATCH` ou `CONNECT` sous `/cgi-bin/`. |

Aucune réponse ne porte de `delay_ms` (tarpit inactif en M0) et aucune ne déclare d'en-tête propre en dehors des `Content-Type` des réponses statiques et de l'`Allow` de `R-OPTIONS` ; `Server` et les en-têtes de transport relèvent du rendu d'empreinte (`fingerprint.default_headers`, ADR-0001 D14/D24).

### Pages d'erreur de l'empreinte et couverture

`fingerprint.error_pages` déclare les huit statuts de l'énumération du schéma : `400`, `403`, `404`, `405`, `431`, `500`, `501`, `505` (exigés en M0 : 400, 403, 404, 431, 500, 505 ; 405 et 501 parce que les chemins correspondants sont activés, ADR-0005 D20.6).

| Statut | Origine du chemin | Objet `behavior.responses` ? | Couverture |
| --- | --- | --- | --- |
| 400 | Requête malformée ou hors limites (ligne sans version `EP-004`, cadrage `CL`+`TE` `BD-004`, cible 4097 octets `BD-008`) | Non — court-circuit moteur avant règle (D18), `input.error` | Tests de la règle (statut attendu, `events` vide, `covers` vide) |
| 403 | `R-403` (transitions `T-002`, `alias_directory`, et `T-005`, `traversal_escape_root`) | Oui | `HP-004`, `HP-007`, `BD-016`, `BD-020`, `FP-002` |
| 404 | `R-404` (repli) et défaut de `R-FILE-READ` | Oui | `EP-002`, `EP-005`, `EP-007`, `BD-001` à `BD-003`, `BD-007`, `BD-010`, `BD-017` à `BD-019`, `BD-021`, `BD-022`, `BD-024`, `FP-007` |
| 405 | `R-405` (transition `T-003`, `method_not_allowed`) | Oui | `HP-005`, `BD-014` |
| 431 | Nombre d'en-têtes > `max_header_count` (`BD-009`, 65 en-têtes) | Non — court-circuit moteur (`input.error`, `limit_exceeded`) | Test de la règle (statut attendu, `events` vide, `covers` vide) |
| 500 | Défaillance interne fail-closed | Non — erreur moteur (`engine.error`) | Suite de conformité du moteur exécutée sur le paquet (D26) ; aucun test de règle |
| 501 | Méthode inconnue (`EP-003`), corps chunké (`BD-005`), codage de transfert non supporté (`BD-006`) | Non — court-circuit moteur (D18) ou méthode inconnue | Tests de la règle (statut attendu, `events` vide, `covers` vide) |
| 505 | Version HTTP non supportée (`EP-001`, `HTTP/9.9`) | Non — court-circuit moteur (D18, `unsupported_version`) | Test de la règle (statut attendu, `events` vide, `covers` vide) |

Choix assumé : les statuts `400`, `431`, `500`, `501` et `505` n'apparaissent pas dans `behavior.responses`. Ce sont des chemins de court-circuit ou de fail-closed du moteur, évalués avant toute règle (ADR-0001 D18, D26) ; les déclarer comme réponses de règle créerait des objets inexerçables au sens de la couverture D26, et les tests correspondants portent `covers` vide et `events` vide. La page 500 reste couverte par la suite de conformité du moteur.

## 6. Empreinte

- Bannière et en-tête `Server` : `Apache/2.4.49 (Unix)` (`fingerprint.server_header`, unique en-tête de `fingerprint.default_headers`). `Date`, `Content-Length`, `Connection` relèvent du moteur et ne sont pas des marqueurs produit.
- Chaînes de version : `["Apache/2.4.49"]`, présentes dans l'en-tête `Server` et dans le pied `<address>` de chaque page d'erreur.
- Pages d'erreur : `Content-Type: text/html; charset=iso-8859-1`, gabarits HTML de style Apache. Les gabarits `400`, `403`, `404`, `431`, `500` et `505` reprennent littéralement ceux de l'exemple WT-R-0001 de l'ADR-0001 ; les gabarits `405` et `501` ont été ajoutés dans le même style, avec un texte générique (écart documenté). Seules les substitutions moteur `{{env.hostname}}` et `{{env.port}}` sont autorisées (ADR-0001 D16) ; elles sont fournies par le profil de leurre et encodées HTML par le moteur. Aucun marqueur de honeypot ni aucune identité réelle d'organisation n'y figure.
- Méthodes permises : `GET`, `HEAD`, `POST`, `OPTIONS`.
- Ressources par défaut (`fingerprint.default_resources`), servies par le chemin d'empreinte du moteur (hors `behavior.responses`) :
  - `/robots.txt` — `text/plain`, corps `User-agent: *\nDisallow: /cgi-bin/\n` ;
  - `/favicon.ico` — `image/x-icon`, favicon ICO synthétique 16×16, 1 bit par pixel, 198 octets, encodé en base64 dans `rule.json`, SHA-256 `11cbf830db3e729fd94ef14e3d284ed540cd44d9697a013d87baed0976d0b205`. Aucune ressource Apache réelle n'est copiée (ADR-0004 D22, écart assumé).
- Niveau de fidélité : `fidelity.target = not_claimed`. Le niveau vérifié (`automated_surface`, `manual_interaction`, `complete_exploit`) appartient au rapport de calibration du quadruplet règle, profil résolu, backend et manifeste de sondes ; la règle ne l'atteste pas (ADR-0004, arbitrage A-06, ADR-0005 D28). En M0, aucune sonde externe n'est exécutée et aucune revendication n'est publiée avant T-012.

## 7. Capture, budgets et signaux ignorés

| Capture | Source | Vue / en-tête | Encodage | `max_bytes` |
| --- | --- | --- | --- | --- |
| `target_raw` | `target` | `raw` | `utf8_lossy` | 2048 |
| `target_decoded` | `target` | `pct_decoded_once` | `utf8_lossy` | 2048 |
| `resolved_path` | `target` | `pct_decoded_normalized` | `utf8_lossy` | 1024 |
| `method_raw` | `method` | — | `utf8_lossy` | 16 |
| `user_agent` | en-tête `user-agent` | — | `utf8_lossy` | 512 |

- Budget de capture : somme des `max_bytes` = 5648 octets, inférieur au plafond `max_capture_budget_bytes` = 8192. Pire cas par événement : `EV-001` (5 champs) = 5648 octets ; `EV-002` (3 champs) = 2576 octets. La taille de l'enveloppe complète de l'événement reste bornée par le moteur selon `max_event_bytes` = 16384.
- `method_raw` (16 octets) et `user_agent` (512 octets) complètent les sélecteurs de l'exemple : `method_raw` distingue `GET`, `HEAD` et `POST` dans `EV-001` et documente la méthode dans `EV-002` ; `user_agent` est un sélecteur d'en-tête déjà présent dans l'exemple.
- Les captures déclarées par la règle (`captures[]`) ne lisent pas le corps de la requête, qui n'est jamais interprété ni exécuté (invariant 2).
- **Le corps est pourtant enregistré.** Le moteur ajoute `capture.raw` aux événements de règle et d'erreur d'entrée : les 2048 premiers octets de la requête brute, en base64url, avec la ligne de requête, tous les en-têtes (cookies et `Authorization` compris) et le corps (ADR-0005 D11). La règle ne peut pas l'exclure. Ces octets peuvent contenir des données personnelles ou des identifiants : leur conservation relève de T-013 ([#9](https://github.com/superjojo79/WinnieTrap/issues/9)).
- En-têtes ignorés (`safety.ignored_headers`) : `x-forwarded-for`, `forwarded`, `x-real-ip`. Ils n'apparaissent dans aucun matcher, aucune capture et ne servent jamais à attribuer une source (ADR-0001 D12).

## 8. Télémétrie

| Événement | Type (`wt.event/0.1`) | Catégorie | Sévérité | ATT&CK | Champs | Émis par |
| --- | --- | --- | --- | --- | --- | --- |
| `EV-001` | `wt.http.path_traversal` | `attack` | `high` | `mitre_attack` / `T1190` | `target_raw`, `target_decoded`, `resolved_path`, `method_raw`, `user_agent` | `T-001`, `T-004`, `T-005` |
| `EV-002` | `wt.http.unmatched` | `probe` | `low` | — | `target_raw`, `method_raw`, `user_agent` | `T-002`, `T-003`, `T-006`, `T-007` et `fallback` |

- Les triplets `(type, category, severity)` sont conformes au registre `schema/event/0.1/registry.json` : `wt.http.path_traversal` (`rule_event`, `attack`, `high`, techniques ATT&CK admises) et `wt.http.unmatched` (`rule_event`, `probe`, `low`).
- Liste exhaustive des événements de règle attendus : `wt.http.path_traversal` et `wt.http.unmatched`, tous deux exercés par les tests embarqués (voir §11). Les événements `input.error` et `engine.error` relèvent du moteur et ne sont jamais listés dans `expect.events` (ADR-0001 D21) ; les cas court-circuités portent `events: []`.
- `EV-001` porte sur une tentative de traversée de chemin, par un `Alias` ou depuis la racine, y compris lorsqu'elle cible un fichier absent de la table (`BD-001`) : l'attaque est journalisée même si la réponse est un 404 neutre. Une tentative d'exécution (`POST` vers `/bin/sh`, `EP-002`) émet le même événement : le corps n'est jamais exécuté ni interprété, et la distinguer par un type dédié demanderait un ADR. `BD-014` (`PUT` sur cible traversante) émet `EV-002` et non `EV-001`, la méthode hors périmètre l'emportant.

## 9. Limites (12 bornes)

| Limite | Valeur | Plafond du schéma | Usage dans la règle |
| --- | --- | --- | --- |
| `max_request_bytes` | 16384 | 2147483647 | Borne d'acceptation d'une requête. |
| `max_match_bytes` | 4096 | 4096 | Cible de 4096 octets acceptée (`BD-007`), 4097 refusée en 400 (`BD-008`, `limit_exceeded`). |
| `max_header_count` | 64 | 2147483647 | 65 en-têtes refusés en 431 (`BD-009`, `limit_exceeded`). |
| `max_header_value_bytes` | 1024 | 2147483647 | Valeur d'en-tête bornée. |
| `max_body_bytes` | 8192 | 2147483647 | Corps borné ; jamais interprété par la règle. |
| `max_capture_bytes` | 2048 | 2048 | Chaque sélecteur respecte ce plafond. |
| `max_capture_budget_bytes` | 8192 | 8192 | Somme des captures 5648 ≤ 8192. |
| `max_event_bytes` | 16384 | 16384 | Enveloppe d'événement bornée. |
| `max_response_bytes` | 16384 | 2147483647 | Réponses et ressources par défaut bornées. |
| `max_delay_ms` | 0 | 10000 | Aucun délai en M0 (tarpit inactif, ADR-0001 D17, A-20). |
| `max_requests_per_session` | 32 | 2147483647 | Bornage de session. |
| `max_session_duration_ms` | 30000 | 2147483647 | Durée de session bornée. |

Valeurs identiques à l'exemple WT-R-0001 de l'ADR-0001 ; les plafonds absolus du schéma (4096 / 2048 / 8192 / 16384) sont respectés.

## 10. Engagement

`engagement.tarpit` est présent à titre de contrat : `per_request_budget_ms = 0` et `per_session_budget_ms = 0`, cohérents avec `max_delay_ms = 0` et l'absence de tout `delay_ms` dans les réponses. Aucun effet à l'exécution en 0.1 (ADR-0001 D22, arbitrage A-20, ADR-0005 D21) : le tarpit et le profil d'engagement relèvent de jalons ultérieurs. Aucun canari, aucune profondeur de comédie, aucune action défensive n'est déclaré par la règle.

## 11. Tests embarqués (49 cas)

Répartition : 10 `happy_path`, 7 `error_path`, 24 `boundaries`, 8 `fingerprint`. Chaque requête structurée porte `Host: web-intranet-01` sauf mention contraire ; les fixtures correspondantes sont décrites au §12. Les cas court-circuités par le moteur (`events: []`, `covers` vide) sont marqués « court-circuit ».

### HappyPath (10)

| ID | Requête | Réponse attendue | Événements attendus | Couvre |
| --- | --- | --- | --- | --- |
| `HP-001` | `GET /cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd HTTP/1.1`, `User-Agent: curl/8.5.0` — exploit canonique | 200, `Server: Apache/2.4.49 (Unix)`, `Content-Type: text/plain`, corps exact du `/etc/passwd` synthétique | `wt.http.path_traversal` ×1 : `target_raw`, `target_decoded` = `/cgi-bin/../../../../etc/passwd`, `resolved_path` = `/etc/passwd`, `method_raw` = `GET`, `user_agent` = `curl/8.5.0` | `traversal_escape`, `T-001`, `R-FILE-READ` |
| `HP-002` | Même forme que `HP-001` vers `/etc/hostname` | 200, `Content-Type: text/plain`, corps exact `web-intranet-01\n` | `wt.http.path_traversal` ×1, `resolved_path` = `/etc/hostname` | `traversal_escape`, `T-001`, `R-FILE-READ` |
| `HP-003` | `GET /cgi-bin/%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd HTTP/1.1` (points et barres encodés) | 200, corps exact du `/etc/passwd` synthétique | `wt.http.path_traversal` ×1, `resolved_path` = `/etc/passwd` | `traversal_escape`, `T-001`, `R-FILE-READ` |
| `HP-004` | `GET /cgi-bin/ HTTP/1.1` | 403, titre `403 Forbidden`, texte « You don't have permission to access this resource. », `Apache/2.4.49 (Unix)` | `wt.http.unmatched` ×1 (`target_raw` = `/cgi-bin/`, `method_raw` = `GET`, `user_agent`) | `alias_directory`, `T-002`, `R-403` |
| `HP-005` | `PUT /cgi-bin/script.sh HTTP/1.1`, `Content-Length: 0` | 405, titre `405 Method Not Allowed`, texte « The requested method is not allowed for this URL. » | `wt.http.unmatched` ×1 (`method_raw` = `PUT`) | `method_not_allowed`, `T-003`, `R-405` |
| `HP-006` | `GET /icons/.%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd HTTP/1.1` | 200, corps exact du `/etc/passwd` synthétique | `wt.http.path_traversal` ×1, `resolved_path` = `/etc/passwd` | `traversal_escape_icons`, `T-004`, `R-FILE-READ` |
| `HP-007` | `GET /.%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd HTTP/1.1` (sans alias) | 403 | `wt.http.path_traversal` ×1, `resolved_path` = `/etc/passwd` | `traversal_escape_root`, `T-005`, `R-403` |
| `HP-008` | `POST` sur la cible de `HP-001`, sans corps | 200, corps exact du `/etc/passwd` synthétique | `wt.http.path_traversal` ×1, `method_raw` = `POST` | `traversal_escape`, `T-001`, `R-FILE-READ` |
| `HP-009` | `GET / HTTP/1.1` | 200, `Content-Type: text/html`, corps exact de la page d'accueil | `wt.http.unmatched` ×1 | `site_root`, `T-006`, `R-HOME` |
| `HP-010` | `OPTIONS / HTTP/1.1` | 200, `Allow: GET,POST,OPTIONS,HEAD`, corps vide | `wt.http.unmatched` ×1 | `options_method`, `T-007`, `R-OPTIONS` |

### ErrorPath (7)

| ID | Requête | Réponse attendue | Événements attendus | Couvre |
| --- | --- | --- | --- | --- |
| `EP-001` | `GET /cgi-bin/.%2e/.%2e/etc/passwd HTTP/9.9` | 505, titre `505 HTTP Version Not Supported` ; court-circuit (`input.error`, `unsupported_version`) | `[]` | — |
| `EP-002` | `POST /cgi-bin/.%2e/.%2e/.%2e/.%2e/bin/sh HTTP/1.1`, corps inerte `inert-body` | 404 (défaut de `R-FILE-READ`) ; aucune exécution | `wt.http.path_traversal` ×1, `resolved_path` = `/bin/sh`, `method_raw` = `POST` | `traversal_escape`, `T-001`, `R-FILE-READ` |
| `EP-003` | `FOO /cgi-bin/.%2e/.%2e/etc/passwd HTTP/1.1` | 501 ; court-circuit (méthode inconnue) | `[]` | — |
| `EP-004` | Requête brute `GET /cgi-bin/.%2e/.%2e/etc/passwd\r\n\r\n` (version HTTP absente) | 400, titre `400 Bad Request` ; court-circuit (`input.error`, requête malformée) | `[]` | — |
| `EP-005` | `POST /cgi-bin/ HTTP/1.1`, corps inerte `hello` | 404 (repli neutre) ; le corps n'est ni interprété ni exécuté ; il figure dans `capture.raw` | `wt.http.unmatched` ×1 | `R-404` |
| `EP-006` | `OPTIONS /cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd HTTP/1.1` | 200, `Allow`, corps vide : aucun fichier lu, aucun événement d'attaque | `wt.http.unmatched` ×1 | `options_method`, `T-007`, `R-OPTIONS` |
| `EP-007` | `TRACE /cgi-bin/.%2e/.%2e/etc/passwd HTTP/1.1` | 404 (méthode non émulée, aucun événement d'attaque) | `wt.http.unmatched` ×1 | `R-404` |

### Boundaries (24)

| ID | Requête | Réponse attendue | Événements attendus | Couvre |
| --- | --- | --- | --- | --- |
| `BD-001` | Traversée encodée vers `/etc/shadow` (absent de la table) | 404 (défaut de `R-FILE-READ`) | `wt.http.path_traversal` ×1, `resolved_path` = `/etc/shadow` | `traversal_escape`, `T-001`, `R-FILE-READ` |
| `BD-002` | `GET /cgi-bin/../etc/passwd HTTP/1.1` (points littéraux) | 404 | `wt.http.unmatched` ×1 | `R-404` |
| `BD-003` | `GET /cgi-bin/%252e%252e/%252e%252e/etc/passwd HTTP/1.1` (double encodage) | 404 | `wt.http.unmatched` ×1 | `R-404` |
| `BD-004` | Requête brute `POST /cgi-bin/ HTTP/1.1` avec `Content-Length: 5` et `Transfer-Encoding: chunked` | 400 ; court-circuit (cadrage ambigu, `input.error`, A-31) | `[]` | — |
| `BD-005` | Requête brute `POST /cgi-bin/ HTTP/1.1` avec `Transfer-Encoding: chunked` et corps chunké `hello` | 501 ; court-circuit (corps chunké refusé sans interprétation en 0.1, A-31) | `[]` | — |
| `BD-006` | Requête brute `POST /cgi-bin/ HTTP/1.1` avec `Transfer-Encoding: gzip` | 501 ; court-circuit (codage non supporté) | `[]` | — |
| `BD-007` | `GET /cgi-bin/` + 4087 `a` (cible de exactement 4096 octets) | 404 (acceptée, aucun débordement de correspondance) | `wt.http.unmatched` ×1, champs `method_raw`, `user_agent` uniquement | `R-404` |
| `BD-008` | Même cible de 4097 octets (`max_match_bytes` + 1) | 400 ; court-circuit (`limit_exceeded`) | `[]` | — |
| `BD-009` | `GET /cgi-bin/ HTTP/1.1` avec 65 en-têtes (`max_header_count` + 1 : `Host`, `User-Agent: boundary/1.0`, `X-Pad-01`..`X-Pad-63`) | 431, titre `431 Request Header Fields Too Large` ; court-circuit (`limit_exceeded`) | `[]` | — |
| `BD-010` | `GET /cgi-bin/a/%2e%2e/b HTTP/1.1` (remontée restant dans le préfixe) | 404 | `wt.http.unmatched` ×1 | `R-404` |
| `BD-011` | `GET /cgi-bin/.%2E/.%2E/.%2E/.%2E/etc/hostname HTTP/1.1` (hexadécimal majuscule) | 200, corps exact `web-intranet-01\n` | `wt.http.path_traversal` ×1, `resolved_path` = `/etc/hostname` | `traversal_escape`, `T-001`, `R-FILE-READ` |
| `BD-012` | `GET /cgi-bin/.%2e/.%2e/.%2e/.%2e/%c3%a9/../etc/passwd HTTP/1.1` (segment Unicode annulé par une remontée) | 200, corps exact du `/etc/passwd` synthétique | `wt.http.path_traversal` ×1, `resolved_path` = `/etc/passwd` | `traversal_escape`, `T-001`, `R-FILE-READ` |
| `BD-013` | `GET /cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd?x=1 HTTP/1.1` (chaîne de requête) | 200, corps exact du `/etc/passwd` synthétique | `wt.http.path_traversal` ×1, `target_raw` sans la requête, `resolved_path` = `/etc/passwd` | `traversal_escape`, `T-001`, `R-FILE-READ` |
| `BD-014` | `PUT /cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd HTTP/1.1` | 405 | `wt.http.unmatched` ×1, `method_raw` = `PUT` | `method_not_allowed`, `T-003`, `R-405` |
| `BD-015` | `HEAD /cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd HTTP/1.1` | 200, en-têtes de fichier (`Content-Type: text/plain`), corps non asserté | `wt.http.path_traversal` ×1, `method_raw` = `HEAD` | `traversal_escape`, `T-001`, `R-FILE-READ` |
| `BD-016` | `GET /cgi-bin/?v=1 HTTP/1.1` | 403 | `wt.http.unmatched` ×1, `target_raw` = `/cgi-bin/` | `alias_directory`, `T-002`, `R-403` |
| `BD-017` | `GET /icons/a/%2e%2e/b HTTP/1.1` (remontée restant dans le préfixe) | 404 | `wt.http.unmatched` ×1 | `R-404` |
| `BD-018` | `GET /a/%2e%2e/b HTTP/1.1` (remontée restant sous la racine) | 404 | `wt.http.unmatched` ×1 | `R-404` |
| `BD-019` | `POST /icons/.%2E/.%2E/.%2E/.%2E/bin/sh HTTP/1.1` (hexadécimal majuscule) | 404 (défaut de `R-FILE-READ`) | `wt.http.path_traversal` ×1, `resolved_path` = `/bin/sh` | `traversal_escape_icons`, `T-004`, `R-FILE-READ` |
| `BD-020` | `POST /.%2E/etc/passwd HTTP/1.1` (une seule remontée, hexadécimal majuscule) | 403 | `wt.http.path_traversal` ×1, `resolved_path` = `/etc/passwd` | `traversal_escape_root`, `T-005`, `R-403` |
| `BD-021` | `GET /../etc/passwd HTTP/1.1` (points littéraux) | 404 | `wt.http.unmatched` ×1 | `R-404` |
| `BD-022` | `GET /icons/%252e%252e/%252e%252e/etc/passwd HTTP/1.1` (double encodage) | 404 | `wt.http.unmatched` ×1 | `R-404` |
| `BD-023` | `GET /?x=1 HTTP/1.1` | 200, page d'accueil | `wt.http.unmatched` ×1, `target_raw` = `/` | `site_root`, `T-006`, `R-HOME` |
| `BD-024` | `GET // HTTP/1.1` | 404 | `wt.http.unmatched` ×1 | `R-404` |

### Empreinte (8)

| ID | Requête | Réponse attendue | Événements attendus | Couvre |
| --- | --- | --- | --- | --- |
| `FP-001` | `GET / HTTP/1.1` | 200 : `Server: Apache/2.4.49 (Unix)`, `Content-Type: text/html`, page d'accueil | `wt.http.unmatched` ×1 | `site_root`, `T-006`, `R-HOME` |
| `FP-002` | `GET /cgi-bin/ HTTP/1.1` | 403 cohérente (`Server`, titre `403 Forbidden`, `Apache/2.4.49`) | `wt.http.unmatched` ×1 | `alias_directory`, `T-002`, `R-403` |
| `FP-003` | `GET /robots.txt HTTP/1.1` | 200, `Content-Type: text/plain`, corps exact `User-agent: *\nDisallow: /cgi-bin/\n` | `wt.http.unmatched` ×1 | — (ressource par défaut) |
| `FP-004` | `GET /favicon.ico HTTP/1.1` | 200, `Content-Type: image/x-icon`, corps vérifié par SHA-256 `11cbf830…d0b205` | `wt.http.unmatched` ×1 | — (ressource par défaut) |
| `FP-005` | `GET / HTTP/1.0` | 200 : HTTP/1.0 acceptée, `Server` et page d'accueil cohérents | `wt.http.unmatched` ×1 | `site_root`, `T-006`, `R-HOME` |
| `FP-006` | `HEAD /robots.txt HTTP/1.1` | 200, `Content-Type: text/plain`, sans corps | `wt.http.unmatched` ×1 | — (ressource par défaut) |
| `FP-007` | `GET /absente HTTP/1.1` | 404 : `Server: Apache/2.4.49 (Unix)`, titre `404 Not Found`, `Apache/2.4.49` | `wt.http.unmatched` ×1 | `R-404` |
| `FP-008` | `HEAD / HTTP/1.1` | 200, en-têtes de la page d'accueil, sans corps | `wt.http.unmatched` ×1 | `site_root`, `T-006`, `R-HOME` |

### Matrice de couverture D26

- Matchers : `traversal_escape` (`HP-001`…), `traversal_escape_icons` (`HP-006`, `BD-019`), `traversal_escape_root` (`HP-007`, `BD-020`), `alias_directory` (`HP-004`, `BD-016`, `FP-002`), `method_not_allowed` (`HP-005`, `BD-014`), `site_root` (`HP-009`, `FP-001`…), `options_method` (`HP-010`, `EP-006`) — 7/7 exercés.
- Transitions : `T-001` (10 cas), `T-002` (3 cas), `T-003` (2 cas), `T-004` (2 cas), `T-005` (2 cas), `T-006` (5 cas), `T-007` (2 cas), chacune avec au moins un `happy_path` (`HP-001`, `HP-004`, `HP-005`, `HP-006`, `HP-007`, `HP-009`, `HP-010`).
- Réponses : `R-FILE-READ` (entrées `/etc/passwd` et `/etc/hostname` et défaut 404 exercés), `R-404`, `R-403`, `R-405`, `R-HOME`, `R-OPTIONS` — toutes exercées.
- Événements : `EV-001` et `EV-002` exercés ; aucun autre type d'événement de règle n'est déclaré.
- Pages d'erreur déclarées : 403, 404, 405 testées ; 400 (`EP-004`, `BD-004`, `BD-008`), 431 (`BD-009`), 501 (`EP-003`, `BD-005`, `BD-006`), 505 (`EP-001`) testées via les chemins court-circuités ; 500 laissée à la suite de conformité du moteur (D26).
- `error_path` avec réponse neutre 400 ou 404 : `EP-004` (400), `EP-002`, `EP-005`, `EP-007` (404).
- `fingerprint` vérifiant en-têtes et chaînes de version : `FP-002`, `FP-007` (`Server` + `Apache/2.4.49` dans la page).
- Cas court-circuités avec `covers` vide et `events` vide : `EP-001`, `EP-003`, `EP-004`, `BD-004`, `BD-005`, `BD-006`, `BD-008`, `BD-009`.

## 12. Fixtures inertes

Chaque cas de test possède une fixture texte `fixtures/<ID>.txt` (49 fichiers, extension `.txt`, aucun exécutable), dont le SHA-256 est inscrit dans la propriété `fixture_sha256` du test correspondant (décision D-028). Une fixture contient :

1. un en-tête commenté `#` portant la mention `INERTE`, l'identifiant du cas, sa description, la source normative (`rules/WT-R-0001/rule.json`, `tests[id=<ID>].request`), et `raw_b64` (base64 de la requête) lorsque celle-ci est assez courte pour tenir sur une ligne de commentaire ;
2. les octets exacts de la requête, encadrés par `----- DEBUT OCTETS DE LA REQUETE -----` et `----- FIN OCTETS DE LA REQUETE -----` (fins de ligne CRLF, corps éventuel compris), identiques à la sérialisation fil de fer canonique de `tests[id].request`.

La source normative reste `rule.json` : les fixtures sont des artefacts documentaires inertes, cohérents octet pour octet avec les requêtes embarquées. Elles ne doivent jamais être rejouées, exécutées ou interprétées hors d'un laboratoire isolé et autorisé ; elles ne contiennent aucune charge active (le corps de `BD-005` et celui de `EP-005` sont le mot inerte `hello`, celui de `EP-002` est `inert-body`).

> Résolution de la tension D1 (décision D-028, 2026-12-31) : l'ADR-0001 (D1) prévoit que les fixtures sont référencées par leur SHA-256 dans `rule.json`. Chaque test de `tests[]` porte désormais la propriété optionnelle `fixture_sha256` (chaîne hexadécimale minuscule de 64 caractères, motif `^[0-9a-f]{64}$`), égale au SHA-256 du fichier `fixtures/<ID>.txt` correspondant ; tous les tests de WT-R-0001 la déclarent. La vérification appartient au gate `wt validate` : il recalcule le SHA-256 de chaque fichier, vérifie que les octets encadrés par `----- DEBUT OCTETS DE LA REQUETE -----` et `----- FIN OCTETS DE LA REQUETE -----` sont exactement la sérialisation fil de fer canonique de `tests[id].request` (requête structurée sérialisée : ligne de requête, en-têtes dans l'ordre déclaré, ligne vide, corps décodé de `body_b64` s'il existe ; ou octets décodés de `raw_b64` pour un test brut), et refuse tout écart, toute fixture absente ou tout hash divergent. Le tableau ci-dessous reste informatif (tailles et empreintes des fichiers, pour la lecture humaine et une vérification rapide) : la référence normative des empreintes est `tests[].fixture_sha256` dans `rule.json`.

Tableau informatif des fixtures (taille et SHA-256 des fichiers ; la référence normative reste `tests[].fixture_sha256` dans `rule.json`) :

| Fixture | Taille (octets) | SHA-256 |
| --- | --- | --- |
| `BD-001.txt` | 987 | `5d53c75ca88efdee7046274cec8d9887900a1eb7088fe0c20371ca741e5dd760` |
| `BD-002.txt` | 933 | `c9ff4666c30a1b11391d0a6f8008ed459e42d7c9a050d27e60417b0f0e94238a` |
| `BD-003.txt` | 965 | `7111d32cb303b0bd31e6f4e8945143072f15d961d6d8a90faf2d0801ba86838f` |
| `BD-004.txt` | 1047 | `acd4f4493ea7f046f79a35193ae1261609b3de5fa807e583e0c67e0001a0ff48` |
| `BD-005.txt` | 1025 | `87dd04344e918ef7b55e0514c6d373e45539b0d60761a76a2dd9ea7213e27a76` |
| `BD-006.txt` | 967 | `3f7a5b711a0841a89826e3d2b3064e5b0697b50b2f6559a19768a61cebdc7328` |
| `BD-007.txt` | 4973 | `33d00aec27bb7776b4a5225e9b3ebd88c1e1a0c6f44fabb7d0fb727c737f1a0b` |
| `BD-008.txt` | 4988 | `9c4a12983e16052bab516d74b0e068a2bfde0e5b6e7bddac3f76891aecf87c2f` |
| `BD-009.txt` | 1712 | `ef99e0645a2e2a06070bbfded02135371f227856dc9ea4cf5b9014057d1256ba` |
| `BD-010.txt` | 933 | `3d2c1f92f9199a79be4f6583549c1fb009f3c28bc0e5e996f2413029500c24be` |
| `BD-011.txt` | 977 | `78a672ea97b766707680dceba945075e97c798041a88642e3ca5e37b46b85ce5` |
| `BD-012.txt` | 991 | `2eb0ca1e16293ac71f22462cacae88ff30bff643d707e2f57383d218ec84300e` |
| `BD-013.txt` | 1006 | `1720b32a608455abac931d5570eaa0a6883052c33fae87c2ed1f12fd4036b576` |
| `BD-014.txt` | 1037 | `9153c44acaa7e84781d3c948ae5b1a648ee65940623238c2e7afb461a13c0a80` |
| `BD-015.txt` | 1003 | `ebf5c3452de16faba181b1823cbfed83f084b293f7a586cf828f918b642f453f` |
| `BD-016.txt` | 914 | `b0e0e7897b7d89c28f745840f01a5882e375e5dbf310593258759e731d6d1648` |
| `BD-017.txt` | 878 | `8eb1d31ea266037db17af6f485d427352ee77f159a1df27b7468936e2d6e370b` |
| `BD-018.txt` | 877 | `7425fc7f8d5094b969159d49003f1ed0e8c276cc86c0961af48a083888724a8b` |
| `BD-019.txt` | 1004 | `0147dbd74cbb253dd3cd4f141c7f4dc4323fb44b011bb02387645ff741434222` |
| `BD-020.txt` | 950 | `f68f2ce370b7648455a92e3039c1b7fc67fdefb54d050a5947309906ab8a71ee` |
| `BD-021.txt` | 886 | `e33e5e0f5566cefefe374950b1f7da4782008cdd133579d56d00536c09075965` |
| `BD-022.txt` | 948 | `6fb54a98a30306c1185baa26713fb86252acd5f839c9556c4d3546aeba4636f3` |
| `BD-023.txt` | 863 | `d013e20fe930c9d5ef2ac945cbb24e916a1c968a99f58ecd988f506711a95137` |
| `BD-024.txt` | 838 | `b658ad3e585baa42d76135553b465097a3a71e0cd2582e8d3dd73f5805de3063` |
| `EP-001.txt` | 939 | `bc3de6ec849a7f3b288f1f4d277ab638e6384f6008790e6a654a04a2ccc35034` |
| `EP-002.txt` | 1045 | `fe04314c3344861b44d42a6d47691a7f27dcb305153d703e4e303d7c75bbd05f` |
| `EP-003.txt` | 960 | `d6f64de2ca7a53fed5f28e60fedabb3f8fed4f1d4dff467df6051036537fd50d` |
| `EP-004.txt` | 831 | `0dc2da4a7870d4c40ba205016553250394cb19c500b7e0ff7a4c4cb87223d0ad` |
| `EP-005.txt` | 1010 | `bbcf344de62ced27edbbbe698e572265c3caafbc5b8ea60fe7973a61b8ce98ab` |
| `EP-006.txt` | 983 | `edc16150bec0f84b44a51df5b0034c3524ef7aa8524ed2401dde2f4b053a5d41` |
| `EP-007.txt` | 967 | `a4b5be59623715fb1ca69291bdc081bb8caacf1c03bb87b2c2f8cac67ac5e988` |
| `FP-001.txt` | 900 | `bfdea25ef30918ea181d871c33d77797bfb38c2dcdcf652959caad8e2df6cce1` |
| `FP-002.txt` | 946 | `d52e5c67f2bfe07cfb0d0a2a18567e0e1166ce34dd540e7493f99725210d8947` |
| `FP-003.txt` | 982 | `7ada7ff054c6ce950a4e00828490911afab9b01f65da73dc2ac18b83a48fd3cb` |
| `FP-004.txt` | 962 | `bc4f97b57605bddd34fc32b35107d4ff2ecc99834f732da31b35a3fe0278e581` |
| `FP-005.txt` | 854 | `eb4c1c072658a856bdf6055abb15c2f349d0da5d3b7c7de95fcc0ed1c418b9ab` |
| `FP-006.txt` | 941 | `b6d725b580a4234a1b5f27429fd137b374a918b13ca96ecad05fc964722d2a5c` |
| `FP-007.txt` | 930 | `708ec3829e99438838265a4bfccc21929e8b1f44d3e4cc64128cd6d4d3b70408` |
| `FP-008.txt` | 877 | `7dc4ca7e046d19932dccde958671a57368e7e8daf58f627a9f723d891859f0a3` |
| `HP-001.txt` | 1003 | `2c05ef8b9df84d24c745e6d1dccd4cd59a51e7a670fe3ecdc8a31d18d18c1ef3` |
| `HP-002.txt` | 962 | `42b72015e1709deef5b09b62c0d3b74f8396df0453bab84bf8a4fecae694729a` |
| `HP-003.txt` | 1014 | `e6e90698add5b5b78538ecbb3a118063a0ab5568033b7c7871a8cb4c4842c1df` |
| `HP-004.txt` | 945 | `73a7565ce55b66541111b8381c0b9a6e457205833939a6dc169cd04731ae4e9f` |
| `HP-005.txt` | 981 | `063e330c80473e48147f19c266e201aacc09461a213647450661672785223a2f` |
| `HP-006.txt` | 1006 | `51ca048b1e6dc9f5604b365926ae5a6cf4c0110b01bff028d76a589d712bd936` |
| `HP-007.txt` | 939 | `ee2186b23fa4c8f0f7833d4fb84200b714e047e31033b4be4cbac8a9f690113f` |
| `HP-008.txt` | 1029 | `051d205cae9c8cf4c305b8b6e3501ce3c3bae61a4b16e72066aeed8131a04fc2` |
| `HP-009.txt` | 842 | `a218d673bf35fe5c61825c8ec056eec0cac069e99f50c04beb490f1bee81ec5b` |
| `HP-010.txt` | 858 | `0e8bab30b90a4eda2ed9e5a1a444e6227004009dfbd179813541a0a929d1dd7a` |

Empreinte de `rules/WT-R-0001/rule.json` en version `0.3.2` : 98492 octets, SHA-256 `422d2693d3525a3ff884e864c09a2cb85ba0edec8f3b2abe012761f36b3c22c1`.

## 13. Écarts de fidélité connus

Les écarts ci-dessous reprennent `manifest.fidelity.known_gaps` (quinze entrées) :

1. Exécution CGI non émulée : seules les lectures de fichiers synthétiques via la table sont simulées ; la tentative d'exécution (POST traversant vers `/bin/sh`) est détectée et classée comme traversée, avec une réponse 404 neutre et sans type d'événement dédié ; le SSRF via `mod_proxy` n'est pas couvert (invariants 2 et 4, ADR-0005 D6).
2. Suppose `/cgi-bin/` et `/icons/` configurés en Alias avec Require all granted (image Docker de type Debian) ; configuration émulée déclarée, à vérifier en laboratoire (T-012).
3. Correctif partiel : 2.4.50 corrige incomplètement CVE-2021-41773 (CVE-2021-42013 affecte 2.4.49 et 2.4.50, corrigées en 2.4.51) ; `versions_fixed` vide, variante 2.4.50 non couverte.
4. Ordre exact des en-têtes et pages d'erreur à calibrer contre une instance de référence (ADR-0004) ; le niveau vérifié relève du rapport de calibration, pas de la règle.
5. Jalon M0 technique non exposé : aucune revendication `automated_surface` avant la calibration (T-012).
6. Pages d'erreur et en-têtes synthétiques : `Date`, `Content-Length` et `Connection` relèvent du moteur et ne sont pas des marqueurs produit ; les textes 405 et 501 sont génériques et ne reflètent pas la méthode reçue ; à confirmer par calibration.
7. Méthodes simplifiées : PUT, DELETE, PATCH et CONNECT sous /cgi-bin/ renvoient 405, sans en-tête Allow ; TRACE et POST sans traversée retombent sur le repli 404 (Apache par défaut : TRACE echo 200, POST selon configuration) ; simplification à calibrer.
8. Ressources par défaut synthétiques (`robots.txt` et favicon ICO 16×16 1 bpp généré) : aucune ressource Apache réelle n'est copiée (ADR-0004 D22) ; leur valeur diffère de l'original.
9. `Content-Type: text/plain` des fichiers lus via la table et absence d'imitation du `Content-Type` par extension ; à vérifier en laboratoire.
10. Normalisation limitée à un seul décodage pourcent puis `remove_dot_segments` (RFC 3986 §5.2.4) : pas de double encodage, pas de normalisation Unicode, barres obliques inverses non traitées, pas de redirection 301 pour `/cgi-bin` sans barre finale.
11. Aucune émulation TLS (HTTP en clair, ADR-0004 D14) ; HTTP/1.0 accepté comme HTTP/1.1 ; keep-alive et pipelining non observés par la règle.
12. Traversée sans alias : 403 déduit de la lecture des sources de httpd 2.4.49 (ap_core_translate, APR_FILEPATH_SECUREROOT), non mesuré ; Apache répond 404 lorsque la barre oblique est encodée (%2f, AllowEncodedSlashes Off), distinction non émulée ; une remontée qui sort de la racine après un premier segment ordinaire (/a/%2e%2e/%2e%2e/) reste classée wt.http.unmatched.
13. `/icons/` : seule la traversée est émulée ; le répertoire et les icônes répondent 404.
14. Page d'accueil synthétique, distincte de celle d'Apache (ADR-0004 D22) et servie pour / seulement (/index.html répond 404) ; Last-Modified, ETag et Accept-Ranges, qu'Apache ajoute à un fichier statique, sont absents.
15. OPTIONS : 200 et Allow sur toute cible, d'après les sources de httpd 2.4.49 (default_handler, make_allow) ; la composition GET, POST, OPTIONS, HEAD suppose TraceEnable Off, et l'ordre des méthodes est une hypothèse à calibrer (T-012), Apache le tirant du parcours d'une table de hachage ; Content-Type absent.

## 14. Mode d'emploi du paquet

- Emplacement : `rules/WT-R-0001/` (convention ADR-0001 D12, arborescence AGENTS.md §7).
- Validation de référence (AGENTS.md §6) :

  ```text
  cargo run -p wt-gate --locked --bin wt -- validate rules/WT-R-0001
  ```

  Le gate vérifie le schéma `wt.rule/0.1`, les contrôles sémantiques de l'ADR-0001 D29, exécute les tests embarqués contre l'interpréteur pur (D26) et mesure la couverture (matchers, transitions, réponses, entrées de table, événements, pages d'erreur). Pour chaque test portant `fixture_sha256` (décision D-028), il recalcule le SHA-256 du fichier `fixtures/<ID>.txt`, compare les octets encadrés par les marqueurs `DEBUT`/`FIN OCTETS DE LA REQUETE` à la sérialisation fil de fer canonique de `tests[id].request` et refuse tout écart, toute fixture absente ou tout hash divergent.
- Contrôle de conformité réalisé à la production (2026-12-31) : un validateur local temporaire, hors dépôt et supprimé ensuite, a implémenté le sous-ensemble JSON Schema 2020-12 réellement employé par `rule.schema.json` (`$ref`/`$defs`, `type`, `const`, `enum`, `pattern`, `minLength`/`maxLength`, `minimum`/`maximum`, `required`, `properties`, `additionalProperties`, `propertyNames`, `minProperties`/`maxProperties`, `prefixItems`, `items`, `minItems`/`maxItems`, `uniqueItems`, `allOf`/`anyOf`/`oneOf`, `if`/`then`, formats `date` et `uri`) ainsi que les contrôles sémantiques (références internes, identifiants uniques, budgets, en-têtes ignorés, marqueurs interdits, couverture D26, cohérence octet pour octet des 34 fixtures, absence d'extension exécutable). Résultat : 0 erreur de schéma, 0 erreur sémantique. La validation faisant foi est `wt validate`, livré depuis ; `jsonschema` n'étant pas installé dans l'environnement Python local, ce contrôle ne remplace pas un validateur 2020-12 complet. Complément du 2026-12-31 (décision D-028) : les 34 tests déclarent `fixture_sha256` (valeur recalculée depuis `fixtures/<ID>.txt` et vérifiée par script temporaire hors dépôt, supprimé ensuite) ; les octets encadrés des 34 fixtures ont été recontrôlés contre la sérialisation fil de fer canonique de `tests[id].request` (34/34 conformes, aucune fixture modifiée) ; les attentes ont été confrontées à la matrice d'erreurs D-027 (505 version non supportée, 501 `Transfer-Encoding`, 400 `Content-Length` + `Transfer-Encoding`, 501 méthode inconnue) sans écart.
- Profil de leurre associé : `decoys/apache-2.4.49/profile.json` (identifiant `http-cleartext-apache-2-4-49-lab`), qui référence `WT-R-0001` `0.3.2`, déclare le backend `podman_container`, l'hôte fictif `web-intranet-01` (port 80) utilisé par les substitutions `{{env.hostname}}` et `{{env.port}}`, et le niveau `not_claimed`. La règle ne l'hérite pas et n'en dépend pas : elle reste valide seule.
- Ne jamais rejouer les fixtures hors d'un laboratoire isolé et autorisé ; ne jamais déployer le paquet en exposition réelle avant T-012 et sans revue humaine (AGENTS.md §3.2, §4).
- Évolution : toute modification du paquet passe par une nouvelle version semver et la revue humaine ; toute divergence avec `schema/rule/0.1/rule.schema.json` est un défaut du gate (arbitrage A-10).

## 15. Provenance et licence

- Règle produite par l'agent `m0_rule` (DeepSeek V4.1 Flash 1214, d'après le plan, T-010) le 2026-12-31, sans skill, à partir de l'exemple WT-R-0001 de l'ADR-0001 et des ADR-0004 et ADR-0005. Jusqu'à la version 0.3.1, le manifeste citait à tort un skill `cve-to-rule`, qui n'existait pas.
- Versions 0.2.0 à 0.3.2 révisées par Claude (Opus 5.6).
- Textes, corps synthétiques, gabarits de pages, `robots.txt` et favicon générés pour WinnieTrap ; aucune ressource Apache réelle, aucune donnée réelle, aucun secret, aucun code de PoC n'est inclus.
- Licence : `MIT OR Apache-2.0`.
