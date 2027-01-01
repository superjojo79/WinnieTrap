# Laboratoire de calibration d'empreinte — T-012 (issue #8)

Ce répertoire contient le manifeste, le banc Podman rejouable et le rapport versionné de la campagne de calibration **T-012** de la règle **WT-R-0001** (Apache httpd 2.4.49) contre une référence Apache réelle et le leurre WinnieTrap.

## Résultat de la campagne 2027-01-01

- Rapport versionné : [`reports/T-012-2027-01-01/report.md`](reports/T-012-2027-01-01/report.md) et [`report.json`](reports/T-012-2027-01-01/report.json).
- Verdict : **`verified_level = not_claimed`**, cible normative `fidelity.target = not_claimed` dans la règle et le profil ; `automated_surface` est seulement l'objectif de campagne et n'est pas revendiqué. La campagne a été exécutée (3 démarrages à froid, isolement prouvé) mais plusieurs contrôles verrouillés applicables échouent, y compris le champ requis G14. Voir la matrice et les écarts G01 à G18 dans le rapport.
- Relecture indépendante D27 **rendue le 2027-01-01** (agent distinct, lecture seule, Amazon Ergo 1.0 effort high) : **corrections requises avant fusion** (B1-B3, I1-I5) ; l'avis ne vaut pas acceptation, T-012 n'est pas clos et l'exception M0 est maintenue.
- Les sorties brutes restent **hors suivi Git**, sous `deploy/podman/out/fingerprint-lab/<RunId>/` (répertoire ignoré par `deploy/podman/.gitignore`, règle `out/`). Elles sont inventoriées avec tailles et SHA-256 dans `reports/T-012-2027-01-01/raw-capture-manifest.json` (1159 fichiers). Ce répertoire est dans le worktree mais ignoré par Git : les captures ne sont pas physiquement hors du dépôt et l'exigence D27 n'est pas strictement satisfaite sur ce point (#63).

## Contenu

| Chemin | Rôle |
| --- | --- |
| `manifest.json` | Manifeste de sondes T-012 : entrées verrouillées, outils, bases de signatures, topologie, contrôles cURL, politique de sorties brutes. |
| `reference/` | Image et configuration du banc Apache httpd 2.4.49 de référence : `Containerfile`, `apache-wt-cal.conf` (`mod_cgid`, `ScriptAlias /cgi-bin/`, `Alias /icons/`, `TraceEnable On`, `ServerSignature Off`), fixture `fixtures/passwd` synthétique. |
| `probe/` | Image de sonde et scripts : `Containerfile`, `selected-templates.txt` (8 modèles nuclei épinglés), `scripts/toolchain.py`, `favicon_probe.py`, `run_round.py`, `normalize.py`. |
| `run-campaign.ps1` | Script de campagne rejouable (PowerShell 5.1) : construction des images, réseau `--internal`, volume de sortie, 3 manches à froid, sondes, normalisation, preuves d'isolement, garde-fous de rejeu et nettoyage ciblé. |
| `validate-report.py` | Validation hors-ligne (stdlib Python, sans réseau) du manifeste, du rapport, du descripteur, des hashes et de `SHA256SUMS` ; portée structurelle et d'intégrité, pas preuve sémantique. |
| `reports/T-012-2027-01-01/` | Rapport versionné, observations normalisées sans corps de page réelle, champs bruts nmap/p0f, descripteur backend, manifeste de capture brut et sommes SHA-256. |

## Prérequis

1. Lire d'abord [`docs/guides/poste-windows-podman.md`](../../docs/guides/poste-windows-podman.md). Podman tourne dans la machine Podman locale pilotée depuis Windows ; aucun `sudo`, aucun `podman machine rm/reset`, aucun `podman system prune`. Ne supprimer aucune image, conteneur, réseau ou volume hors `wt-cal-*` créés par la campagne ; aucune restauration Podman sans accord du propriétaire (voir #65).
2. Podman 5.8.x, Netavark 1.17.x, WSL2 (noyau 6.18.x attesté lors de la campagne), PowerShell 5.1.
3. Le leurre local `localhost/winnietrap-decoy:m0` doit être construit au préalable et correspondre à l'ID et au digest consignés dans `manifest.json` (`decoy_image.id`, `decoy_image.digest`) ; `run-campaign.ps1` refuse la campagne en cas d'écart. Le conteneur de référence utilise l'image de base `docker.io/library/httpd@sha256:4b5cb7697fea2aa6d398504c381b693a54ae9ad5e6317fcdbb7a2d9b8c3b1364` et le conteneur de sonde `docker.io/library/debian@sha256:89752e4ca018819124905ecbc6990f385c0e2aab3b7cf7ccb104d7ad3fc5ab5b`. Les images de base doivent être disponibles ou téléchargées depuis l'hôte **avant** la campagne ; le réseau interne du laboratoire n'a aucun accès Internet.
4. Optionnel pour la validation : Python 3.10+ (WSL Ubuntu ou Windows). `jsonschema` n'est pas requis ; s'il est présent, `validate-report.py` valide aussi le descripteur contre `schema/backend/0.1/descriptor.schema.json`. En son absence, le contrôle est signalé `IGNORE` dans le résumé, jamais `OK`.

Aucune dépendance à la CI ordinaire : le script n'est pas exécuté en intégration continue.

## Rejouer la campagne

Depuis la racine du dépôt, dans PowerShell 5.1 :

```powershell
powershell -ExecutionPolicy Bypass -File tools\fingerprint-lab\run-campaign.ps1 -RunId 20270101 -Rounds 3
```

Options : `-Rounds` doit valoir au moins 3 (valeur inférieure refusée), `-RawRoot <chemin>` pour un répertoire de sorties brutes (un répertoire existant non vide est refusé), `-SkipBuild` pour réutiliser les images locales, `-SkipCleanup` pour conserver les ressources `wt-cal-*` (à réserver au débogage ; toujours nettoyer ensuite).

Le script :

- vérifie l'image leurre contre `manifest.json` (ID et digest) avant la campagne ;
- construit `wt-cal-apache-ref:<RunId>` (référence Apache réelle, conteneur éphémère non privilégié au minimum nécessaire, sans montage de l'hôte ni secret) et `wt-cal-probe:<RunId>` (sonde) ;
- crée un réseau Podman `--internal --disable-dns wt-cal-net-<RunId>` sans port publié, sans NAT ni forwarding, et un volume `wt-cal-out-<RunId>` pour les sorties de sonde ;
- démarre pour chaque manche un conteneur de référence, le leurre `wt-cal-decoy-<RunId>-r<N>` (read-only, uid 10001, `--cap-drop=ALL`, `--no-new-privileges`, limites CPU/RAM/PID, aucun port publié, graine fixe) et le conteneur de sonde (read-only, `NET_RAW` uniquement, volume `/out`) ;
- exécute les sondes verrouillées sur les **deux seules cibles déclarées** : `curl` (24 contrôles), `nmap -sV`, `nmap -O` (port 80 ouvert, port 81 fermé), `p0f` passif sur l'interface `eth0` du conteneur de sonde, `whatweb`, `httpx`, `nuclei` en détection non intrusive (8 modèles épinglés, aucun fuzzing), sonde de favicon ; TLS et `openssl s_client` sont `not_applicable` avec motif (profil HTTP clair) ;
- vérifie l'absence de route par défaut IPv4/IPv6 et l'échec de sortie Internet depuis la sonde, inspecte le réseau et les ports publiés, journalise les commandes hôtes ;
- consigne l'inventaire des images avant et après dans `cleanup.json` (`images_before`, `images_after`, `cleanup_policy`) ;
- normalise les observations dans `normalized.json` (brut, hors suivi Git) ; le rapport versionné `observations.json`/`report.json` de la campagne 2027-01-01 a été rédigé à partir de ce fichier et des champs bruts nmap/p0f, mais aucun script versionné ne reproduit encore cette rédaction (limite connue, voir #63) ;
- nettoie dans un bloc `finally` les conteneurs, réseaux, volumes et images `wt-cal-*` créés, sans toucher aux autres ressources.

## Isolation et sécurité

- Réseau dédié `--internal`, sans route Internet, sans DNS, sans NAT/forwarding, aucun port publié, aucune écoute sur `0.0.0.0` de l'hôte.
- Aucune sonde vers l'hôte, la passerelle, les autres conteneurs ou une cible publique : uniquement les deux conteneurs déclarés du laboratoire.
- Requêtes inertes et chemins synthétiques uniquement. Le POST vers `/cgi-bin/.../bin/sh` utilise la commande de test inerte `echo Content-Type: text/plain; echo; echo wt-cal-inert` dans le conteneur éphémère ; aucun payload actif décodé n'est versionné.
- Aucune image, page Apache, favicon, binaire ni PCAP n'est copié dans le dépôt (ADR-0004 D22/D24). `observations.json` ne contient pas de `body_excerpt` ni de contenu de page stock.
- Le conteneur de référence démarre httpd en root dans l'espace de noms utilisateur rootless (nécessaire pour lier le port 80 et utiliser `mod_cgid`) ; le descripteur backend versionné décrit le leurre non-root. Cette distinction est rappelée dans le rapport.
- Nettoyage par le script ciblé uniquement sur les ressources `wt-cal-*` qu'il crée ; les autres conteneurs, images, réseaux et volumes doivent être préservés. Ne jamais lancer `podman system prune` ni `podman machine rm/reset`. Une suppression manuelle hors périmètre survenue pendant la campagne est consignée dans l'erratum du rapport (§12), suivie par l'issue #65 et reprise dans les limites ci-dessous ; aucune restauration, suppression ou prune n'a été tentée depuis.

## Vérifier le rapport hors-ligne

Depuis la racine du dépôt, avec Python 3 (WSL2 Ubuntu ou Python local) :

```powershell
python3 tools/fingerprint-lab/validate-report.py --report-dir tools/fingerprint-lab/reports/T-012-2027-01-01
```

Le manifeste brut référence le répertoire ignoré par un chemin relatif à la racine du dépôt (`deploy/podman/out/fingerprint-lab/20270101`) ; le validateur le résout relativement à la racine, sans chemin absolu personnel dans les fichiers versionnés.

Le validateur contrôle notamment : JSON valide, champs requis du rapport, cible normative `fidelity.target` comparée à la règle et au profil, hashes des 13 entrées verrouillées du manifeste, hashes du quadruplet (règle, profil, profil résolu, descripteur, manifeste), contraintes structurelles du descripteur backend, absence de `body_excerpt` et de page réelle dans `observations.json`, cohérence et identité des gaps et du verdict `not_claimed`, présence exacte des 24 contrôles C01-C24 sans doublon, modes et bornes D11, motifs `not_applicable`, preuve d'isolement des 3 manches, minimum p0f (≥ 30 observations), `SHA256SUMS`, et — si le répertoire brut ignoré est présent — tailles et SHA-256 des 1159 sorties brutes. `--skip-raw` ignore explicitement ce dernier contrôle (affiché `IGNORE`) ; l'absence du répertoire brut sans `--skip-raw` est une erreur. Un contrôle ignoré n'est jamais compté comme `OK`.

Portée : structurelle et d'intégrité, pas preuve sémantique du fond (le croisement exhaustif rapport/observations/champs bruts reste à faire, #63). Compteurs : 1125 fichiers parcourus par `normalize.py` + 24 fichiers `round-N/host` + 9 fichiers hôte de premier niveau + `normalized.json` = 1159 fichiers dans `raw-capture-manifest.json`. Le résultat exact de la dernière exécution est consigné dans `reports/T-012-2027-01-01/report.md` §10.

## Limites connues

- Relecture indépendante D27 rendue le 2027-01-01 : corrections requises avant fusion (B1-B3, I1-I5) ; l'avis ne vaut pas acceptation, le verdict `not_claimed` est confirmé, T-012 n'est pas clos et l'exception M0 est maintenue.
- Erratum de nettoyage (B1) : lors de la campagne, deux images hors périmètre (`docker.io/library/nginx:alpine` et `docker.io/library/curlimages/curl:8.16.0`) ont été supprimées manuellement. Elles ne sont créées ni par les Containerfiles ni par `run-campaign.ps1`, ne figurent pas dans `host-commands.json` et ne sont pas restaurables à l'identique depuis les preuves. Décision propriétaire et audit requis (#65) ; la fusion de la PR #8 est bloquée tant que la décision n'est pas tracée ; aucune restauration sans accord. Voir `reports/T-012-2027-01-01/report.md` §12.
- Rapport intermédiaire à rédaction manuelle non scriptée (B2) : la génération versionnée des livrables n'est pas reproductible automatiquement ; ce n'est pas une baseline D27 reproductible (#63).
- Aucun match OS exact `nmap -O` ; les champs bruts sont comparés et identiques hors exemptions de l'invariant 7 (`SCAN.CU`, `SCAN.M`, `SCAN.TM`, `SEQ.SP`, `SEQ.ISR`, `SEQ.TS`, `SEQ.TI`, `SEQ.CI`, `SEQ.II`). Les classes `TI=Z`, `CI=Z`, `II=I` sont consignées pour D26 et `SEQ.TS` varie 21/22 ; les 6 XML `<osfingerprint>` ne sont pas restitués dans `report.md`.
- p0f : les événements SYN et requête HTTP portent `subj=cli` et sont attribués à la sonde, les événements SYN+ACK et réponse HTTP portent `subj=srv` et sont attribués à la cible ; `target_counts` à `cli=0` pour la cible s'explique par cette attribution. La signature SYN décrit la sonde, pas la cible ; SYN+ACK `subj=srv` et MTU brut 65520 concordent, la réponse HTTP `subj=srv` diffère (G16).
- Timing déclaré `documented_not_measured` : non mesuré, il n'est pas compté comme concordant.
- G10, G12 et G14 sont des champs requis bloquant `automated_surface` (G14 : page d'accueil et ressources par défaut, par symétrie avec G12) ; seuls G17 et G18 (outillage) ne le bloquent pas.
- Artefacts de sonde : `mtu_inferred_from_mss=41` est un faux positif du normaliseur sur `mss*1` (le brut indique `raw_mtu=65520`) ; le `body_size`/`body_sha256` du contrôle HEAD cURL reflète le dump d'en-têtes, pas une entité (#63).
- Images construites localement sans digest de dépôt : leurs IDs sont les identifiants de cette construction locale, sans garantie de reproductibilité bit à bit ; les digests des images de base sont consignés. `iproute2` et `unzip` ne sont pas épinglés dans `probe/Containerfile` (#63).
- D27 localisation des captures : sorties brutes dans un répertoire ignoré du worktree, hors suivi Git mais pas physiquement hors dépôt ; D27 n'est pas strictement satisfait sur ce point (#63).
- Les écarts de ressources/page par défaut sont assumés D22 (aucun contenu Apache réel copié) et ne doivent jamais être présentés comme identiques.
