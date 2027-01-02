# Microsoft Sentinel

> **Non essayé sur Azure.** Le modèle est écrit d'après la documentation et contrôlé hors ligne par `check.py` (colonnes et chemins JSON). Il faut un espace de test avant de s'y fier.

Crée deux tables, une règle de collecte et deux règles d'analyse pour les lignes [`wt.siem/0.1`](../../../schema/siem/0.1/README.md). Aucun playbook, aucune action.

## Installation

1. Installer l'agent Azure Monitor sur l'hôte du récepteur. Hors d'Azure, l'hôte doit d'abord être relié par Azure Arc.
2. Déployer [template.json](template.json) dans le groupe de ressources de l'espace Sentinel :

   ```bash
   az deployment group what-if --resource-group GROUPE --template-file template.json --parameters workspaceName=ESPACE
   az deployment group create --resource-group GROUPE --template-file template.json --parameters workspaceName=ESPACE
   ```

3. Associer la règle de collecte `winnietrap` à l'hôte du récepteur.

Une règle d'automatisation déjà présente dans Sentinel peut réagir à tout incident. Vérifier qu'aucune ne bloque une adresse à partir des incidents WinnieTrap : ce serait contourner les garde-fous de l'ADR-0003.

## Choix

- **Lecture en texte, puis `parse_json`.** La collecte JSON de l'agent n'accepte pas les objets imbriqués [1].
- **`RawData` garde la ligne entière**, y compris pour une nature inconnue.
- **Les scellements ont leur table**, `WinnieTrapSeal_CL`, gardée 365 jours car sans adresse.

## Durées de conservation

`eventRetentionDays` vaut 60 pendant M0c, puis 30 (ADR-0008 D5). Deux pièges, selon Microsoft [2] :

- après une réduction de durée, les données anciennes restent encore 30 jours ;
- à 30 jours, elles peuvent rester 31 jours, sauf si l'espace active `immediatePurgeDataOn30Days`.

## À vérifier au premier essai

- **Découpage des lignes.** L'agent cherche une date pour délimiter un enregistrement, et prend la fin de ligne s'il n'en trouve pas. Nos lignes contiennent des dates au milieu : confirmer qu'elles ne sont pas coupées.
- **Rotation.** Microsoft demande de garder les fichiers deux jours ; l'ADR-0012 D18 les supprime après 24 h. Le fichier renommé n'est plus lu par l'agent, donc mesurer la perte si l'agent est arrêté.
- **Retard de livraison.** Les règles d'analyse regardent les événements des dernières 24 h. Une ligne livrée plus tard est stockée sans créer d'alerte.

## Sources

Consultées le 2027-01-02.

1. Microsoft, [collecte d'un fichier JSON](https://learn.microsoft.com/en-us/azure/azure-monitor/vm/data-collection-log-json).
2. Microsoft, [durée de conservation](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/data-retention-configure).
3. Microsoft, [fonctions KQL admises dans une transformation](https://learn.microsoft.com/en-us/azure/azure-monitor/data-collection/data-collection-transformations-kql).
