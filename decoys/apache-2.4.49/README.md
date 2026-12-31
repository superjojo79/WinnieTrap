# Leurre `apache-2.4.49` — profil `http-cleartext-apache-2-4-49-lab`

Profil normatif du leurre du paquet `WT-R-0001` (CVE-2021-41773, Apache HTTP Server 2.4.49 Unix, HTTP en clair), jalon M0 non exposé. Le fichier `profile.json` est conforme au schéma `schema/decoy/0.1/profile.schema.json` (`wt.decoy-profile/0.1`) et au vocabulaire du registre `schema/decoy/0.1/registry.json`.

## Contenu

- `profile.json` — profil autonome versionné, sans hérédité depuis la règle : la composition reste strictement `règle -> leurre` (ADR-0004 D2).
- `README.md` — le présent document.

Le profil ne contient ni `profile_digest` (calculé par `wt-fingerprint` sur le `ResolvedProfile` canonique, D1/D18), ni niveau de fidélité vérifié, ni rapport de calibration (artefact séparé, D4/D18) : `fidelity.target` vaut `not_claimed`. Il ne contient ni graine de déploiement (D3), ni secret, ni section `deployment`, `runtime` ou `probes`, ni duplication des marqueurs produit (D2). La topologie est portée par `wt-engine` et le `BackendDescriptor` (`schema/backend/0.1/descriptor.schema.json`, D5 à D10), les sondes par le manifeste de calibration T-012.

## Règle et environnement

- Règle référencée : `WT-R-0001` version `0.3.2`, schéma `wt.rule/0.1`, artefact `rules/WT-R-0001/rule.json`. Bannière, en-têtes, pages d'erreur, ressources par défaut et favicon vivent dans la règle, non surchargeables.
- Backend requis : `podman_container`.
- Marqueurs d'environnement fictifs : hôte `web-intranet-01`, alias `web-intranet-01.intranet.invalid`, adresse `192.0.2.80` (bloc documentaire TEST-NET-1, RFC 5737), port 80, aucun certificat ni thème, aucun module compatible, aucun voisin, latence `documented_not_measured` (D24).

## Données enregistrées

Chaque événement de règle ou d'erreur d'entrée conserve dans `capture.raw` jusqu'à 2048 octets de la requête brute : en-têtes, cookies et corps compris. Le profil ne permet pas de le désactiver. La conservation et l'effacement sont fixés par l'[ADR-0008](../../docs/adr/0008-conservation-et-effacement.md), accepté le 2027-01-01 ; ils s'appliquent avant toute exposition réelle.

## Capacités

Le profil ne revendique ni `exact` ni `calibrated` : toutes les preuves sont nulles et les capacités non démontrées restent en `observed` ou `unsupported`.

| Capacité | Mode | Exigée | Cible |
| --- | --- | --- | --- |
| `net.ipv4.ttl` | `range` | oui | 1–255, cible 64 |
| `net.ipv6.hop_limit` | `unsupported` | non | aucune |
| `net.tcp.timestamps` | `enum` | oui | 0/1/2, cible 1 |
| `net.tcp.sack` | `enum` | oui | booléen, cible true |
| `net.tcp.window_scaling` | `enum` | oui | booléen, cible true |
| `net.interface.mtu` | `observed` | non | aucune |
| `net.tcp.mss` | `observed` | non | aucune |
| `net.tcp.initial_window` | `observed` | non | aucune |
| `net.tcp.window_scale_value` | `observed` | non | aucune |
| `net.tcp.option_order` | `observed` | non | aucune |
| `net.ipv4.ip_id` | `observed` | non | aucune |
| `net.tcp.isn` | `observed` | non | aucune |
| `net.tcp.quirks` | `observed` | non | aucune |
| `net.icmp.responses` | `unsupported` | non | aucune |
| `net.tcp.rst` | `unsupported` | non | aucune |

Les capacités exigées restent à vérifier contre le descripteur de l'hôte lors de la calibration (T-012) ; une capacité absente ou hors registre est refusée par défaut (D15). Aucune capacité TLS n'est déclarée en 0.1 (D14/T-014).

## Écarts assumés

Les écarts sont listés dans `profile.json` (`accepted_gaps`) : ressources par défaut synthétiques portées par la règle, pages d'erreur et en-têtes à calibrer lors de T-012, configuration `/cgi-bin/` supposée, absence de capacité TLS, valeurs non mesurées au sens de D24 et jalon M0 non exposé sans rapport de calibration. Voir `rules/WT-R-0001/README.md` et `docs/adr/0004-empreinte-et-backends.md`.
