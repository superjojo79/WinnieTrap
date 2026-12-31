# 0009 — Jalons intermédiaires M0b et M0c, découpage de M3

- Date : 2026-12-31
- Statut : Accepté sous réserve de la fusion de la PR qui l'introduit ; cette fusion par l'utilisateur vaut revue humaine et acceptation
- Décideur : utilisateur (accord du 2026-12-31 sur l'ordre des étapes)
- Rédacteur : Claude (Opus 5.6)
- Relecture : aucune revue croisée par un autre agent ; revue humaine dans la PR
- Amende : ADR-0005 D1, D15, D22, D24 (section d'amendement datée ajoutée en fin de fichier)
- Remplace : aucun
- Remplacé par : aucun

## Contexte

L'ADR-0005 D1 fixe six jalons, M0 à M5, et exige un ADR ou un amendement pour toute fonctionnalité ajoutée ou déplacée. Le bilan du 2026-12-31 a relevé trois faiblesses dans ce découpage :

1. **Le skill `cve-to-rule` n'est rattaché à aucun jalon.** AGENTS.md et la vision le placent « en phase 3 », terme qui ne correspond à aucun jalon de l'ADR-0005. Or la chaîne CVE -> règle est le premier maillon du pipeline de référence (AGENTS.md §1). Avec une seule règle, rien ne prouve que le format se généralise.
2. **Aucun jalon ne prévoit d'observation réelle avant M1.** Le rodage de l'ADR-0003 D20 porte sur les décisions d'une action ; il suppose donc le moteur de réponse déjà construit. La qualité du signal qui déclenchera les blocages n'est mesurée nulle part avant ce développement.
3. **M3 regroupe quatre surfaces menées en parallèle** (Entra, Wazuh, Azure/Windows, Fortinet), en plus du contrat commun et de la supervision. Le jalon n'est acceptable qu'en bloc (ADR-0005 D2), alors que la revue humaine est le goulot (vision, 10.1).

L'examen des ADR fait apparaître deux dépendances que le plan ne portait pas :

- **Une règle d'une autre nature exige une nouvelle version du registre d'événements.** Le registre 0.1 ne contient qu'un type d'attaque, `wt.http.path_traversal` (ADR-0001 D20), et toute nouvelle valeur d'énumération impose une nouvelle version (ADR-0005 D15).
- **M1 suppose un ancrage au SIEM qu'aucun jalon ne livre.** L'ADR-0005 D22 exige un audit « ancré au SIEM » ; M0 exclut la poussée SIEM et le sink distant (D21), et le sink de test n'a pas d'authentification (D19).

## Décision

### Cadre

D1. Les jalons s'exécutent dans cet ordre : M0, M0b, M0c, M1, M2, M3a, M3b, M4, M5. Les numéros existants sont conservés, car ils sont cités dans les ADR acceptés, `deny.toml` et le code. L'ADR-0005 D2 et D3 (validation, Definition of Done) s'appliquent à chaque jalon, y compris les nouveaux. Dans les ADR antérieurs, « M3 » désigne désormais l'ensemble M3a et M3b.

### Jalon M0b — généralisation du format de règle

D2. Prérequis : M0 accepté.

D3. Périmètre :

- `wt.event/0.2` tel que défini par l'ADR-0005 D15 et D22 (`session_id`, `transport_evidence`, `defense_classification`, correspondance normative), avec les types d'événements requis par la deuxième règle ;
- skill `skills/cve-to-rule/SKILL.md` : gabarits, listes de contrôle, résumé du schéma généré avec test de dérive (ADR-0001 D30, D-019), et note de refus motivée lorsqu'une CVE n'est pas émulable ;
- règle `WT-R-0002`, produite avec ce skill, et son profil de leurre.

D4. La CVE de `WT-R-0002` est choisie au démarrage du jalon selon ces critères : produit autre qu'Apache httpd ; HTTP/1.1 en clair ; exploitation observable en une seule requête, le schéma 0.1 ne portant pas de variables de session ; déclencheur situé ailleurs que dans le seul chemin (corps, en-tête ou query) ; sources publiques citables. Une règle trop proche de `WT-R-0001` ne démontrerait rien. CVE-2017-9841 (PHPUnit) est candidate ; l'utilisateur valide le choix dans l'issue [#10](https://github.com/superjojo79/WinnieTrap/issues/10).

D5. Critère de sortie :

- `wt validate` vert pour les deux règles, et taxonomie de tests complète ;
- aucune modification propre à un produit dans `wt-core` ou `wt-engine` : une primitive manquante est ajoutée au schéma de manière générique et versionnée, ou consignée comme limite ;
- écart mesuré et documenté entre la sortie brute du skill et la règle acceptée ;
- provenance exacte : la version de skill déclarée existe dans le dépôt ;
- au moins une note de refus produite sur une CVE non émulable ;
- revue humaine de la règle.

D6. Hors périmètre : exposition réelle, action défensive, TLS, protocoles autres que HTTP/1.1, publication automatique de règles.

### Jalon M0c — observation réelle

D7. Prérequis bloquants, tous vérifiés avant l'ouverture du premier port :

- M0b accepté ;
- T-012 close pour chaque leurre exposé ;
- T-013 : ADR de conservation et d'effacement accepté et appliqué. L'adresse IP source et les requêtes capturées peuvent être des données personnelles (AGENTS.md §8) ;
- signalement privé de vulnérabilité opérationnel, puisque `SECURITY.md` y renvoie ;
- hôte dédié et isolé, autorisé par son hébergeur, désigné par l'utilisateur. Le poste de développement (D-003) ne convient pas ;
- récepteur d'événements authentifié et hors de l'hôte du leurre, décidé par un ADR et mis en œuvre (T-021). Le sink de test reste réservé au banc.

D8. Périmètre : leurres exposés en observation seule, sans moteur de réponse, sans connecteur et sans route sortante depuis le leurre ; collecte en `wt.event/0.2` ; revue humaine des événements ; procédure d'arrêt immédiat.

D9. Mesures. Un **faux positif** est un événement de catégorie `attack` dont la revue des captures montre qu'il ne correspond pas à une tentative d'exploitation. Un **faux négatif** est une tentative d'exploitation d'une CVE émulée classée `probe` ou non reconnue ; il est recherché dans un échantillon de `wt.http.unmatched`. Un leurre n'ayant pas d'usager légitime, le taux de faux positifs mesuré ici ne préjuge pas de celui des canaris de M4.

D10. Critère de sortie :

- au moins 14 jours consécutifs d'observation et au moins 20 événements `attack` relus. À défaut de volume après 30 jours, le rapport conclut explicitement à un échantillon insuffisant et l'utilisateur décide de la suite. Ces valeurs sont des hypothèses à confirmer ;
- aucun faux positif inexpliqué parmi les événements éligibles au blocage ;
- chaque faux négatif trouvé est corrigé ou documenté ;
- aucune perte ni rupture de chaîne d'événements inexpliquée, aucun flux sortant du leurre ;
- purge conforme à T-013 démontrée ;
- rapport versionné, sans adresse IP ni payload actif.

D11. M0c ne remplace pas le rodage de l'ADR-0003 D20, qui reste exigé en M1 : M0c mesure la qualité du signal, le rodage mesure les décisions de l'action.

### Jalon M1

D12. M0b et M0c acceptés s'ajoutent aux prérequis bloquants de M1 (ADR-0005 D22). L'ancrage externe de l'audit s'appuie sur le récepteur décidé en T-021. Le reste du périmètre et des critères de M1 est inchangé.

### Jalons M3a et M3b

D13. **M3a** livre le contrat commun des connecteurs, Wazuh seul et la vue de supervision en lecture seule. Pour Wazuh, la remontée d'alertes est livrée d'abord ; les actions viennent ensuite et sont livrées désactivées. Si T-021 retient Wazuh comme récepteur, M3a réutilise cette remontée au lieu d'en créer une seconde.

D14. **M3b** livre Entra, Azure/Windows et Fortinet, un connecteur à la fois, chacun avec son ADR, sa PR et sa revue. L'ordre est fixé à l'acceptation de M3a, selon les laboratoires alors disponibles.

D15. Les critères de sortie et exclusions de l'ADR-0005 D24 s'appliquent à chaque connecteur dans son jalon : validation contre simulateur, livraison désactivée, activation réelle seulement après campagne en laboratoire autorisé.

## Conséquences

- `docs/plan.md`, AGENTS.md, README, vision et index des ADR sont alignés dans la même PR.
- Les tâches T-017 à T-022 sont créées dans `docs/plan.md`.
- Le blocage automatique est livré plus tard que prévu. C'est le coût assumé pour ne pas construire une action sur un signal non mesuré.
- `wt.event/0.2` est avancé de M1 à M0b ; ses consommateurs (sink, gate, moteur) évoluent dans ce jalon.

## Points contestés et objections

- **M0c peut fournir peu de données.** Un hôte unique peut n'attirer que des scanners de masse, sans opérateur ciblé. Le résultat valide le tri des signaux courants, pas la crédibilité face à un humain.
- **Le skill reste une production d'agent.** La revue humaine et le gate demeurent les contrôles ; le skill n'accorde aucune confiance supplémentaire à une règle.
- **Le numéro 0008 est laissé libre.** L'issue [#9](https://github.com/superjojo79/WinnieTrap/issues/9) le réserve à l'ADR de conservation et d'effacement (T-013).
- **Trois prérequis de M0c dépendent de l'utilisateur ou d'un tiers** : l'hôte, l'accord de l'hébergeur et l'activation du signalement privé.

## Alternatives écartées

- **Renuméroter les jalons M0 à M8** : rejeté, chaque référence existante à M1-M5 deviendrait fausse dans des ADR que le processus interdit de réécrire.
- **Observer pendant le rodage de M1** : rejeté, un signal défectueux ne serait découvert qu'après le développement du connecteur, du service privilégié et de la console.
- **Écrire `WT-R-0002` sans le skill** : rejeté, cela testerait le format mais pas la chaîne de production.
- **Observer avant la deuxième règle** : possible techniquement, mais rejeté ; les défauts de format seraient découverts après l'exposition et la campagne serait à refaire.

## Références

- [ADR-0001](0001-format-de-regle.md) D20, D30 et « Primitives manquantes » ; [ADR-0003](0003-posture-et-garde-fous.md) D20 ; [ADR-0005](0005-decoupage-et-m0.md) D1, D2, D3, D15, D19, D21, D22, D24.
- [AGENTS.md](../../AGENTS.md) §1, §3.4, §4, §8, §9 ; [vision](../vision/capacites-defensives-et-engagement.md) §10.
- [Plan](../plan.md) : D-003, D-019, D-053, D-054.
