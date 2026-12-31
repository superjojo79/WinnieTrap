# Corpus d'attaques indépendants

Ce répertoire contient des corpus inertes, versionnés par CVE, destinés à mesurer la détection des variantes d'attaque sans reprendre les hypothèses des tests embarqués dans les règles.

Chaque corpus est constitué depuis des sources publiques externes avant lecture de la règle évaluée. Les requêtes HTTP brutes sont encodées en base64, accompagnées de leur source, de leur licence, de leur date de consultation, de leur verdict attendu et d'une empreinte SHA-256. Des requêtes légitimes ou proches mesurent les faux positifs.

## Corpus disponibles

| CVE | Version | Entrées | État |
| --- | --- | --- | --- |
| [CVE-2021-41773](CVE-2021-41773/README.md) | 1.0.0 | 8 attaques, 7 non-attaques | figé, mesures à consigner |

## Règles de sûreté

- Ne jamais versionner une requête décodée, un script de PoC ou un exécutable.
- Ne jamais rejouer une entrée contre une cible réseau réelle.
- Ne jamais modifier un verdict ou une requête pour masquer une régression : créer une nouvelle version du corpus et documenter le motif.
- Conserver les notices de licence et les attributions dans chaque corpus.
- Le rejeu local utilise uniquement l'interpréteur de règles ; les corps reçus restent inertes.