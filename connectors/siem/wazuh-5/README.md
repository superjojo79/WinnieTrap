# Wazuh 5.0

Traduit les lignes [`wt.siem/0.1`](../../../schema/siem/0.1/README.md) pour Wazuh 5.0. **Lecture seule : aucune réponse active n'est livrée ni activée.** Pour Wazuh 4.14, voir [wazuh-4](../wazuh-4/README.md).

## Installation

1. Sur l'hôte du récepteur, installer un agent Wazuh qui lit `/var/lib/wt-receiver/export/winnietrap.ndjson`.
2. Créer l'intégration dans l'espace *draft* de l'indexeur, avec un compte autorisé :

   ```bash
   export WAZUH_INDEXER_URL=https://indexeur:9200 WAZUH_INDEXER_CA=/chemin/root-ca.pem
   export WAZUH_INDEXER_USER=... WAZUH_INDEXER_PASSWORD=...
   python3 deploy.py
   ```

3. L'espace doit avoir un décodeur racine qui range le JSON dans `_tmp_json`, comme `decoder/core-wazuh-message/0` [1]. S'il manque, le créer et le choisir comme racine.
4. Promouvoir de *draft* à *test*, vérifier, puis promouvoir à *custom* et créer un détecteur sur l'intégration `winnietrap`. Ces gestes restent à l'administrateur : `deploy.py` ne promeut rien. Il ne met pas à jour une intégration existante ; la supprimer d'abord.

`./test.sh` fait ces étapes jusqu'à *test* dans un indexeur jetable et contrôle chaque fixture.

| Règle | Niveau |
| --- | --- |
| Tentative d'exploitation | `high` |
| Alerte du récepteur, leurre silencieux par exemple | `high` |
| Requête malveillante sans exploitation | `medium` |
| Panne du leurre | `medium` |

Les sondes, requêtes invalides, scellements et natures inconnues sont décodés sans créer de détection. La ligne d'origine reste entière dans `event.original`.

## L'adresse de l'attaquant est dans `related.ip`

Ce choix est volontaire. La réponse active `block-ip` de Wazuh 5 lit l'adresse dans `source.ip`. Essai du 2027-01-02 avec le programme `block-ip` de l'agent 5.0.0 : il accepte une adresse placée dans `source.ip`, et s'arrête sur « Cannot read 'source.ip' from data » si elle est seulement dans `related.ip`. Un moniteur trop large ne peut donc pas bloquer à partir d'une attaque exportée, hors des garde-fous de l'ADR-0003. Seule la future alerte de blocage (T-011, [#19](https://github.com/superjojo79/WinnieTrap/issues/19)) remplira `source.ip`.

Contrepartie : les recherches et la géolocalisation fondées sur `source.ip` ne voient pas ces adresses. Chercher `related.ip`.

## Durées de conservation : à faire avant toute exposition réelle

**Les réglages d'origine ne respectent pas l'ADR-0008 D7.** Lus sur l'indexeur 5.0.0, ils ferment un index à 20 Go par fragment ou 200 millions de documents, sans limite d'âge, puis comptent le délai d'effacement :

| Flux | Délai après fermeture |
| --- | --- |
| `wazuh-events-v5-*` | 1 h |
| `wazuh-events-raw-v5` | 4 h |
| `wazuh-findings-v5-*` | 90 jours |

Sur une petite installation, un index peut rester ouvert des mois, et l'adresse source avec lui. Il faut ajouter une fermeture par âge (`min_index_age`) et réduire le délai des détections, pour que la somme ne dépasse pas 60 jours pendant M0c, puis 30. Ces flux sont partagés avec le reste de l'institution : la décision lui revient.

## Non vérifié

La lecture du fichier par l'agent 5.0, le détecteur en production, et un blocage de bout en bout. Les pertes de lecture mesurées avec l'agent 4.14 sont à mesurer de nouveau.

## Sources

Consultée le 2027-01-02.

1. Wazuh, [exemple de détection complète](https://documentation.wazuh.com/current/user-manual/data-analysis/detection-workflow.html).
