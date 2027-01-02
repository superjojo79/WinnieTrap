# Splunk Enterprise

> **Non essayé sur Splunk.** Les fichiers sont écrits d'après la documentation 10.4 et contrôlés hors ligne par `check.py` sur les exemples du contrat. Aucune image Splunk n'a été lancée : ses conditions restreignent le développement d'un logiciel qui s'y intègre à but commercial [1].

Deux index, un type de source et deux alertes pour les lignes [`wt.siem/0.1`](../../../schema/siem/0.1/README.md). Les alertes s'affichent dans Splunk, sans aucune action.

## Installation

1. Sur l'hôte du récepteur, copier [agent/inputs.conf](agent/inputs.conf) dans `etc/apps/winnietrap/local` de l'Universal Forwarder. Son compte doit pouvoir lire le dossier d'export. La sortie vers Splunk (`outputs.conf`, TLS) reste à configurer par l'institution.
2. Sur le serveur Splunk, copier [serveur](serveur) dans `etc/apps/winnietrap/local`, puis redémarrer. En installation répartie : `indexes`, `props` et `transforms` sur les indexeurs, `props` et `savedsearches` sur la tête de recherche. Si un Heavy Forwarder traite les lignes avant, lui donner aussi `props` et `transforms`.
3. Limiter l'accès aux deux index aux rôles concernés : ils contiennent des adresses IP.

La version gratuite de Splunk n'a ni alertes ni comptes : elle ne convient pas.

Ne pas associer une action de blocage à ces alertes : ce serait contourner les garde-fous de l'ADR-0003. Les champs ne sont pas renommés vers le modèle commun de Splunk (`src`), pour ne pas alimenter une réponse automatique déjà en place.

## Durées de conservation

Splunk efface un bloc entier, quand son événement le plus récent atteint l'âge fixé [2]. Par défaut, un bloc couvre jusqu'à 90 jours et l'index garde six ans [3]. Ici, un bloc couvre un jour, et se ferme après un jour sans donnée.

| Index | Réglage | Durée au plus |
| --- | --- | --- |
| `winnietrap_event`, pendant M0c | 59 jours + 1 | 60 jours |
| `winnietrap_event`, ensuite | `frozenTimePeriodInSecs = 2505600` | 30 jours |
| `winnietrap_seal` | 364 jours + 1 | 365 jours |

L'âge se compte depuis `occurred_at`. Ne pas définir `coldToFrozenDir` ni `coldToFrozenScript` : les données seraient archivées au lieu d'être effacées. Les sauvegardes et exports de Splunk ne suivent pas ces durées.

## À vérifier au premier essai

- **Expiration.** L'effacement réel après la durée fixée, et le nombre de blocs : un par jour reste petit, mais Splunk déconseille d'en créer beaucoup.
- **Rotation.** Selon la documentation, Splunk reconnaît un fichier renommé à ses 256 premiers octets [4]. L'agent devrait donc reprendre la fin non lue du fichier tourné, ce que l'agent Wazuh ne fait pas. À mesurer, agent arrêté pendant la rotation.
- **Petit fichier.** Une première ligne de moins de 256 octets, comme une alerte du récepteur, doit être lue sans attendre.
- **Scellements.** Leur format n'est pas encore défini (#48) : sans `occurred_at`, Splunk choisit lui-même la date.
- **Alertes.** Une ligne livrée en retard doit encore alerter, jusqu'à 7 jours.

## Sources

Consultées le 2027-01-02.

1. Splunk, [conditions générales](https://www.splunk.com/en_us/legal/splunk-general-terms.html), §1.2 vi.
2. Splunk, [effacement et archivage](https://docs.splunk.com/Documentation/Splunk/latest/Indexer/Setaretirementandarchivingpolicy).
3. Splunk, [indexes.conf 10.4](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.4/configuration-file-reference/10.4.0-configuration-file-reference/indexes.conf), [props.conf](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.4/configuration-file-reference/10.4.5-configuration-file-reference/props.conf) et [savedsearches.conf](https://help.splunk.com/en/data-management/splunk-enterprise-admin-manual/10.4/configuration-file-reference/10.4.5-configuration-file-reference/savedsearches.conf).
4. Splunk, [rotation des fichiers](https://help.splunk.com/en/splunk-enterprise/get-started/get-data-in/9.4/get-data-from-files-and-directories/how-the-splunk-platform-handles-log-file-rotation).
