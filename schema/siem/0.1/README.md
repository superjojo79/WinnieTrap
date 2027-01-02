# Ligne d'export vers un SIEM 0.1 (`wt.siem/0.1`)

> Contrat commun à tous les SIEM (T-031, [#50](https://github.com/superjojo79/WinnieTrap/issues/50)). Le récepteur qui l'écrit n'existe pas encore ([ADR-0012](../../../docs/adr/0012-recepteur-evenements.md) D18, [#48](https://github.com/superjojo79/WinnieTrap/issues/48)). Aucun connecteur ne définit son propre format : il traduit celui-ci.

Une ligne NDJSON contient `schema_version`, `record_kind`, et un objet du même nom que la nature :

| `record_kind` | Contenu |
| --- | --- |
| `event` | Événement `wt.event/0.2` tel que reçu, sans `capture` ni `source.salt` |
| `seal` | Scellement `wt.seal/0.1`, défini avec le récepteur (ADR-0012 D12) |
| `alert` | Alerte du récepteur : `code`, `severity`, `occurred_at`, `decoy_id`, `stream_id`. Aucun texte libre |
| `block_alert` | Réservé à l'alerte de blocage de M1a (T-011). Refusé par le schéma 0.1 |

## Ce que le contrat garantit

- **Aucune capture au SIEM** (ADR-0008 D7) : le schéma est fermé et refuse `capture`. L'engagement `integrity.commitments.capture` indique seulement qu'une capture existait à la réception.
- **Aucun sel.** Un sel resté au SIEM permettrait de retrouver l'adresse par essais après son effacement (ADR-0008 D8).
- **Chaîne vérifiable.** `integrity.hash` se recalcule à partir de `event` sans `source`.
- **Aucune clé `srcip`.** Wazuh 4 lit l'adresse à bloquer dans ce champ. Sans elle, une attaque exportée ne peut pas déclencher de blocage qui contournerait les garde-fous de l'ADR-0003.

Un connecteur garde les lignes dont il ne connaît pas la nature : une nature ajoutée plus tard ne doit pas être perdue.

## Règle d'écriture des fichiers

Mesurée avec l'agent Wazuh 4.14.11 ([détail](../../../connectors/siem/wazuh-4/README.md)) : l'agent **ignore les lignes déjà présentes dans un fichier au nom nouveau** quand il le découvre. Le récepteur doit donc :

1. écrire toujours dans le même fichier, `winnietrap.ndjson`, créé vide avant la première ligne ;
2. ajouter des lignes entières, jamais réécrire ni tronquer ;
3. tourner par renommage vers un nom que l'agent ne lit pas (`winnietrap.ndjson.<date>`), puis recréer le même nom ;
4. garder le fichier tourné 24 h (ADR-0012 D18), pour rattraper un agent arrêté pendant la rotation.

Si l'agent est arrêté pendant une rotation, la fin non lue de l'ancien fichier manque au SIEM. Le trou se voit dans `integrity.sequence` ; les lignes se rejouent depuis le fichier tourné, ou depuis le récepteur après 24 h. Un rejeu peut créer des doublons, à reconnaître par `event_id`.

## Fixtures

`fixtures/valid/event_*.json` sont les projections des événements valides de [`event/0.2`](../../event/0.2/README.md). `crates/wt-gate/tests/siem_schema_0_1.rs` vérifie les fixtures, la projection, le recalcul de l'empreinte et l'absence de dérive entre les deux schémas.
