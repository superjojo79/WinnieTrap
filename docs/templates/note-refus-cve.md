# Note de refus ou de report — CVE-AAAA-NNNNN

> Gabarit à copier dans la note de travail de la CVE (ou dans le dossier de la future règle) et à joindre à la PR ou à l'issue de validation. Remplir chaque section ; écrire `Non établi` plutôt que de supposer. La décision d'accepter un refus, une voie B ou une voie C appartient au propriétaire du dépôt (ADR-0011) ; l'agent propose et documente.

## 1. Identification

| Champ | Valeur |
| --- | --- |
| Statut | Brouillon / Soumise / Acceptée / Réexamen demandé |
| Date de la note | AAAA-MM-JJ |
| Auteur ou agent | |
| Version de la grille | [`docs/cve-selection.md`](../cve-selection.md), date et commit de référence |
| CVE | CVE-AAAA-NNNNN |
| Produit et versions affectées | |
| Éditeur | |
| Type de faille (CWE) | |
| Entrée KEV | Oui / Non — `dateAdded`, `dueDate`, `catalogVersion`, SHA-256 de l'instantané |
| Classement final | D — refus / B — report pour évolution du schéma / C — report pour module WebAssembly |
| Motif D (si voie D) | `interet_non_etabli` / `effet_invisible` / `source_insuffisante` / `fidelite_impossible` |
| Critères | I : I1 / I2 / I0 — O : O1 / O0 / O? — S : S1 / S? — F : conforme / violation / non évalué |
| Issue de validation | #10 ou autre numéro, sans validation par l'agent |

## 2. Sources consultées

Toutes les sources doivent avoir une URL exacte et une date de consultation. Distinguer les sources primaires (CISA/KEV, NVD/CVE, avis de l'éditeur, correctif) des sources secondaires (analyse, article, PoC public). Ne pas recopier de secret, de donnée réelle ni de payload actif.

| ID | URL | Date de consultation | Type | Ce que la source établit | Ce qu'elle n'établit pas |
| --- | --- | --- | --- | --- | --- |
| S01 | https://... | AAAA-MM-JJ | Primaire / Secondaire | | |
| S02 | | | | | |

## 3. Critère non rempli et preuve

### 3.1 Faits vérifiés

Décrire uniquement ce que les sources citées établissent, avec les références `S01`, `S02`, etc.

- Requête ou entrée déclencheuse :
- Réponse ou comportement attendu :
- Versions vulnérables et corrigées :
- Preuve d'exploitation citée (KEV, avis éditeur, incident, PoC public) :
- Élément observable dans le trafic reçu avant exécution :

### 3.2 Critère non rempli

Cocher le ou les critères et expliquer précisément ce qui manque.

- **I — Intérêt** : I0, aucune preuve d'exploitation publique n'est citée. Rappeler que l'absence de preuve n'est pas une preuve d'absence d'exploitation ; le KEV priorise sans exclure.
- **O — Observabilité** : O0, la requête malveillante est indiscernable d'une requête légitime, ou l'effet n'est visible que côté réponse ou hors réseau ; O?, aucune source ne décrit l'élément déclencheur dans le trafic reçu.
- **S — Sources** : S?, source absente, inaccessible, trop générale, ne décrivant que la requête ou seulement la réponse. Préciser la partie manquante (requête, réponse, statut, corps, en-têtes).
- **F — Fidélité et sûreté** : la réponse ou le comportement ne peuvent pas être émulés sans violer un invariant (exécution ou désérialisation d'un contenu attaquant, sortie réseau déclenchée par l'attaquant, secret ou identifiant réel requis, borne impossible à tenir).
- **Pourquoi la voie A ne convient pas** :
- **Pourquoi les voies B et C ne conviennent pas** (ou pourquoi elles sont préférées, voir section 6) :

## 4. Décision demandée

- Décision sollicitée : accepter le refus / demander une réévaluation / fournir une source manquante / autoriser l'ouverture d'une évolution de schéma (B) / autoriser la préparation d'un module WebAssembly après l'ADR de #22 (C).
- Ce qui permettrait de rouvrir le dossier : source publique décrivant la requête et la réponse attendue, correctif ou avis complété, PoC public documenté, précision de l'éditeur.
- Date de réexamen suggérée :
- Responsable de la validation : propriétaire du dépôt, dans l'issue indiquée au point 1 ; l'agent ne valide pas et ne fusionne pas.

## 5. Limites et périmètre

- Limites de la recherche : sources non exhaustives, barrières de langue, contenus payants ou protégés, sources secondaires non reproduites localement.
- Aucune conclusion au-delà des sources : ne pas écrire « non exploité » lorsque le critère I0 s'applique ; écrire « exploitation non établie par les sources consultées à la date indiquée ».
- Aucune donnée réelle, aucun secret, aucun payload actif n'est joint à cette note.
- Aucune modification de code, de règle, de schéma, d'ADR ou de plan n'est incluse dans cette note.
- Prérequis de télémétrie séparés (le cas échéant) : type d'événement manquant à ouvrir dans T-019 ou par ADR ; ce prérequis ne change pas la voie d'émulation.

## 6. Consignes de consignation pour une voie B ou C

Utiliser cette section lorsqu'une CVE est classée B ou C : la règle ne peut pas encore être écrite sans une évolution ou un module, mais la CVE n'est pas refusée. Une note de report doit permettre au propriétaire de décider sans relire l'analyse.

### 6.1 Voie B — nouvelle primitive déclarative

- **Primitive générique manquante** : nom court et description en une phrase (par exemple variable de session, corrélation de cookie entre requêtes, décodage chunké borné).
- **Besoins couverts** : lister au moins deux CVE ou produits qui en bénéficieraient, avec un exemple d'usage par CVE.
- **Pourquoi la primitive est générique** : ce qu'elle apporte au schéma de règle, indépendamment d'une CVE ou d'un produit.
- **Sémantique déclarative proposée** : entrées, portée (session, requête, transition), opérations autorisées, valeurs interdites, interaction avec les captures et les gabarits.
- **Bornes et sûreté** : taille maximale, durée de vie, nombre de variables, absence de calcul arbitraire, absence d'exécution de contenu attaquant, comportement fail-closed.
- **Pourquoi A ne suffit pas** : capacité exacte du schéma `wt.rule/0.1` qui manque, sans contournement.
- **Pourquoi C n'est pas nécessaire** : le besoin ne relève ni d'un protocole binaire ni d'un calcul de réponse hors données.
- **Impact attendu** : version de schéma, migration ou rétrocompatibilité, mise à jour du gate, du moteur, des tests et de la documentation.
- **Alternative sans changement de schéma** : précision ou refus explicite si aucun contournement acceptable n'existe.
- **Décision demandée** : accepter l'ouverture d'une évolution de schéma ou d'un ADR ; ne pas coder la règle avant acceptation.

### 6.2 Voie C — module WebAssembly

- **Protocole binaire ou calcul concerné** : nom du protocole, version, couche (TCP, UDP, autre), ou calcul de réponse impossible à exprimer en données.
- **Ce qui ne peut pas être exprimé en données** : champs binaires, cadrage, états, transformation ou calcul, avec référence de source et de vecteur de test.
- **Pourquoi A et B ne suffisent pas** : capacité manquante du schéma ou primitive déclarative inadaptée.
- **Faisabilité sans exécuter de code attaquant** : comment le module se limite à reconnaître, parser borné et répondre sans exécuter, désérialiser ni interpréter le contenu attaquant (invariants 2 et 4).
- **Données et calculs du module** : entrées, sorties, état, dépendances, absence d'accès réseau ou fichier non prévu par le moteur.
- **Bornes, mémoire et déterminisme** : mémoire maximale, tailles, durée, nombre d'états, graine et reproductibilité des réponses et événements.
- **Dépendance** : ADR de #22 accepté par le propriétaire ; ne pas créer ni coder le module avant cette acceptation.
- **Tests et vecteurs attendus** : requêtes de référence, réponses attendues, cas d'erreur, bornes, fixtures inertes encodées, événements attendus.
- **Limites de fidélité** : ce que le module ne reproduit pas et comment l'écart est déclaré.
- **Décision demandée** : autoriser la préparation du module après acceptation de l'ADR de #22, ou refuser la voie C et basculer en voie D `fidelite_impossible`.

## 7. Journal des révisions

| Date | Auteur | Modification |
| --- | --- | --- |
| AAAA-MM-JJ | | Création |
