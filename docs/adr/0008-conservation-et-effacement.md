# 0008 — Conservation et effacement des données

- Date : 2026-12-31
- Statut : Accepté (propriétaire du dépôt, 2027-01-01)
- Décideur : propriétaire du dépôt (acceptation explicite du 2027-01-01, question de revue dans le fil de travail)
- Rédacteur : Claude (Opus 5.6), tâche T-013, issue [#9](https://github.com/superjojo79/WinnieTrap/issues/9)
- Relecture : aucune à ce jour ; points marqués **[DPO]** à faire valider par un délégué à la protection des données ou un juriste
- Remplace : aucun
- Remplacé par : aucun

> Proposition technique, pas un avis juridique. Les durées sont des choix du projet, pas des durées réglementaires.

## Contexte

**Position de l'utilisateur (2026-12-31).** Les leurres et canaris sont passifs : ils ne surveillent personne et ne réagissent que si on les sollicite. Cet ADR part de là. Il ne crée aucun préalable à la détection interne ; il règle seulement ce que devient la trace laissée par une sollicitation.

**Cette trace peut être une donnée personnelle.** Chaque événement contient l'adresse IP et le port source, et `capture.raw` contient la requête brute, en-têtes, cookies et corps compris, jusqu'à 2 048 octets par projection (ADR-0005 D11, issue [#4](https://github.com/superjojo79/WinnieTrap/issues/4)). La Cour de justice a jugé qu'une adresse IP dynamique peut être une donnée personnelle pour un exploitant de site (*Breyer*, C-582/14) [1]. Le corps peut aussi contenir les identifiants volés d'un tiers, étranger à l'attaque.

**Trois tensions à résoudre.**

1. L'invariant 6 interdit de perdre une preuve ; la minimisation demande de ne pas la garder sans fin.
2. L'invariant 14 veut qu'une altération du journal soit détectée. En `wt.event/0.1`, le `hash` couvre l'adresse et la capture : les effacer rend l'événement invérifiable, comme une falsification.
3. Un hachage simple de l'adresse ne l'anonymise pas : l'espace IPv4 se parcourt entièrement.

Seul le spool a aujourd'hui une purge (D-037). Aucune exposition réelle n'a eu lieu ; M0 n'utilise que des données synthétiques.

## Décision

### Principes

D1. Une donnée capturée a une seule finalité : **détecter et comprendre une attaque contre l'institution, et permettre de s'en protéger**. Sont exclus : l'évaluation d'une personne, la mesure d'activité du personnel, la publication d'adresses et l'enrichissement nominatif.

D2. Quatre classes de données, avec un sort distinct :

| Classe | Contenu | Règle |
| --- | --- | --- |
| **Capture** | `capture` : octets bruts et champs extraits | La plus sensible. Durée courte, jamais copiée au SIEM par défaut. |
| **Source** | adresse IP et port | Même durée par défaut, effaçable séparément. |
| **Ossature** | type, règle, leurre, horodatages, identifiants aléatoires, chaîne de hachage | Reste vérifiable après effacement des deux premières. |
| **Statistique** | comptages par jour, règle ou type, sans adresse ni identifiant d'événement | Pas de limite. Un comptage qui isolerait une source n'en est pas une. |

D3. **La capture est conservée entière, sans masquage dans le leurre, mais peu de temps.** Masquer exigerait d'analyser davantage un contenu hostile, et ferait perdre la preuve quand la charge se trouve justement dans un cookie ou un en-tête. En contrepartie : durée courte, chiffrement, accès restreint, absence du SIEM, et masquage à l'affichage des valeurs de `Authorization`, `Cookie` et `Proxy-Authorization`, levé par une action tracée.

D4. Toute durée court à partir de `occurred_at`, et non de la réception : un retard de livraison ne prolonge rien. L'effacement est automatique et quotidien. Son échec déclenche une alerte.

### Durées

D5. Durée de la capture et de la source au récepteur : **60 jours pendant M0c, puis 30 jours**. Pendant M0c, l'ADR-0009 D11 prévoit jusqu'à 30 jours d'observation ; il en faut autant pour la relecture et le rapport. Ensuite, le mois est l'ordre de grandeur cité en exemple par l'étude de Sokol, Míšek et Husák pour un honeypot de production [2]. La recommandation de la CNIL sur la journalisation (six mois à un an) vise la traçabilité des utilisateurs habilités [3] : elle ne justifie pas de garder aussi longtemps des requêtes capturées par un leurre.

D6. **Incident avéré.** Un événement rattaché à un incident par une décision humaine nominative et motivée est copié dans un dossier d'incident : seuls les événements utiles, avec leur preuve d'intégrité. Durée : jusqu'à la clôture, puis 12 mois, ou jusqu'à la fin de la procédure en justice. Le besoin est réexaminé tous les six mois. L'original suit son cours normal.

### Fiche par magasin

D7. Chaque magasin respecte la fiche ci-dessous. La finalité est celle de D1, sauf mention contraire. La base légale est celle de D12.

| Magasin | Contenu | Durée | Accès | Chiffrement | Effacement | Sauvegarde |
| --- | --- | --- | --- | --- | --- | --- |
| **Spool du leurre** (existant) | Événements complets en attente | Acquitté : 30 s par défaut, 1 h au plus (D-037). Non acquitté : jusqu'à livraison ; alerte à 24 h, arrêt du leurre à 7 jours, puis export ou purge par décision tracée | Compte de service du leurre, administrateur de l'hôte | Volume chiffré | Automatique par le moteur | Aucune |
| **Récepteur** (T-021) | Événements complets | Capture et source : D5. Ossature : 12 mois | Analystes nommés ; accès à une capture tracé | Volume chiffré, transport TLS | Automatique, selon D8 et D9 | Selon D11 |
| **SIEM** | Événements **sans capture**, scellements | Source : D5. Ossature : 12 mois | Équipe de sécurité, index dédié | Selon le SIEM | Politique d'expiration de l'index, vérifiée avant exposition | Mêmes durées |
| **Dossiers d'incident** | Événements sélectionnés, captures utiles | D6 | Personnes désignées au dossier | Archive chiffrée | Manuel, à échéance, tracé | Une copie, même échéance |
| **Journaux techniques** | Codes d'erreur et compteurs, sans adresse source ni contenu reçu | 30 jours | Administrateurs | Volume chiffré | Rotation du système | Aucune |
| **Audit des actions** (M1a) | Décision, cible, motif, événement source | 12 mois ; l'adresse cible est une partie effaçable au sens de D8 | Équipe de sécurité, auditeur | Volume chiffré | Automatique au récepteur | Selon D11 |
| **Liste de blocage** (M1a) | Adresse, motif codé, expiration | TTL de l'ADR-0003 D10 : 900 s par défaut, 3 600 s au plus | Équipements déclarés | Transport TLS | Retrait à expiration ; seul l'audit garde l'historique | Aucune |
| **Console** (M1b) | Comptes, sessions, authentifications du personnel. Finalité : sécurité et imputabilité des décisions | Journal d'authentification : 6 mois. Compte : durée de l'habilitation | Administrateurs, auditeur | Volume chiffré | Automatique | Selon D11 |
| **Sink de test** | Données synthétiques | Durée du test | Développeur | Sans objet | Par le harnais | Aucune |

Les bandes, copies et exports non listés sont interdits. Les équipements qui consomment la liste tiennent leurs propres journaux, sous la responsabilité de l'institution ; T-011 doit le leur signaler.

### Effacer sans casser la chaîne

D8. **La chaîne porte sur des engagements, pas sur les données effaçables.** À partir de `wt.event/0.2` :

- `source` et `capture` sont deux **sections effaçables**. Chacune contient un `salt` propre de 256 bits, tiré du générateur cryptographique du système, jamais de la graine du leurre ;
- `integrity.commitments` contient, pour chaque section, `SHA-256` de la forme canonique de `{"section": <nom>, "value": <section, salt compris>}` ;
- `integrity.hash` est calculé sur l'enveloppe **sans les sections effaçables**, mais avec leurs engagements.

Effacer une section, c'est supprimer la section entière, sel compris. La chaîne reste vérifiable. Sans le sel, l'engagement ne permet plus de tester une adresse candidate. Le CEPD décrit cette approche pour les chaînes de blocs : l'empreinte salée reste une donnée personnelle tant que le sel existe, et n'est plus rattachable ensuite, à condition que le sel soit bien choisi et n'ait pas fuité [4]. **Une copie oubliée du sel annule donc l'effacement** ; c'est pourquoi D7 énumère toutes les copies.

D9. **Un effacement légitime se distingue d'une falsification.** Le récepteur écrit d'abord un enregistrement d'effacement dans un journal lui-même chaîné et scellé (ADR du récepteur, T-021) : flux, plage de séquences, sections, motif codé (`retention`, `request`, `third_party_data`), date et acteur. Il efface ensuite. Le vérificateur applique cette table :

| État de la section | Enregistrement d'effacement | Verdict |
| --- | --- | --- |
| Présente, engagement conforme | Absent | Valide |
| Présente, engagement non conforme | Indifférent | **Falsification** |
| Absente | Présent | Effacée régulièrement |
| Absente | Absent | **Falsification ou perte** |
| Présente | Présent | Effacement incomplet, à reprendre |

D10. À 12 mois, l'ossature est supprimée par tranches complètes depuis le début d'un flux. Le dernier scellement de la tranche est conservé : il sert de nouveau point de départ à la vérification.

D11. **Sauvegardes.** Rotation de 14 jours au plus, chiffrées. Une donnée effacée peut donc y subsister 14 jours : la durée annoncée est celle de D5 plus 14 jours. Une restauration rejoue les effacements avant toute réouverture. Le journal d'effacement est sauvegardé séparément.

### Cadre RGPD

D12. **Base légale [DPO].** Elle dépend de l'institution :

- organisme privé : intérêt légitime, article 6(1)(f). Le considérant 49 reconnaît comme tel le traitement strictement nécessaire et proportionné à la sécurité des réseaux [5] ;
- autorité publique dans l'exécution de ses missions : l'article 6(1)(f) est exclu [6]. L'article 6(1)(e), mission d'intérêt public, est la piste à examiner, avec le texte qui fonde la mission.

D13. **Mise en balance proposée** (à verser au registre) :

| Étape | Analyse |
| --- | --- |
| Intérêt | Détecter une attaque réelle contre l'institution et l'arrêter. |
| Nécessité | Sans adresse, pas de blocage ; sans requête, pas de distinction entre attaque et erreur. Un comptage anonyme ne suffit pas. |
| Impact | Faible pour un visiteur : le leurre n'offre aucun service légitime et n'est annoncé nulle part. Plus élevé pour un tiers dont l'adresse est partagée ou dont les identifiants volés sont rejoués. |
| Attentes | Celui qui envoie une requête à un serveur s'attend à ce qu'elle soit journalisée. |
| Mesures | Leurre passif, durées de D5, capture hors du SIEM, accès tracés, TTL court, aucune décision sur une personne. |

D14. **Information des personnes [DPO].** Un leurre ne peut pas s'annoncer sans perdre son utilité. Proposition : mentionner la télémétrie de sécurité, sans désigner les leurres, dans la notice de confidentialité de l'institution. Point à trancher par le DPO : l'exception d'effort disproportionné figure à l'article 14, applicable aux données non collectées auprès de la personne ; or la requête peut être vue comme collectée auprès d'elle, ce qui relèverait de l'article 13.

D15. **Droits.** Une demande suit la procédure de l'institution. Le demandeur fournit l'adresse et la plage horaire ; comme une adresse peut être partagée, il doit aussi rendre plausible qu'il l'utilisait. Une demande fondée est exécutée par l'effacement de D9. Un refus est motivé, par exemple par une procédure en justice (article 17(3)(e)) [7].

D16. **Données d'un tiers.** Si la relecture révèle des identifiants volés ou des données d'une personne étrangère à l'attaque, la capture est effacée sans attendre l'échéance, sauf incident avéré. L'institution décide s'il faut prévenir la personne ou l'organisme concerné.

D17. **Destinataires et transferts.** Destinataires : équipe de sécurité, SIEM, équipements consommant la liste de blocage. Un SIEM hébergé ou administré hors de l'Espace économique européen constitue un transfert à encadrer **[DPO]**. Aucune capture n'est envoyée à un service externe d'analyse, **y compris un modèle d'IA hébergé par un tiers**, sans décision explicite de l'utilisateur : les agents du projet travaillent sur des fixtures synthétiques ou réécrites, jamais sur des captures réelles.

D18. **Registre.** Trois entrées à préparer par l'institution : télémétrie des leurres, liste de blocage, console. L'issue de mise en œuvre fournit le texte prérempli à partir de D1, D5, D7 et D17.

D19. **Analyse d'impact [DPO].** Une AIPD n'apparaît pas requise d'emblée : le volume est limité, aucun profil n'est constitué et aucune décision ne vise une personne. La liste belge cite toutefois le traitement « à grande échelle et/ou systématique » de données de communication ou de métadonnées [8]. Proposition : une note d'une page, avant M0c, qui consigne la conclusion et sa raison. **Elle ne bloque pas le jalon**, sauf si le DPO conclut à la nécessité d'une AIPD.

D20. **Leurres internes et canaris (M4a).** Mêmes règles, sans préalable supplémentaire. Un déclenchement laisse l'adresse du poste, le compte factice utilisé et la requête : capture et source à 30 jours, dossier d'incident si une compromission est confirmée. La conclusion porte sur un poste ou un compte, jamais sur la faute d'une personne (ADR-0009 D17). Le droit du travail applicable peut ajouter une règle propre au pays **[DPO]**.

## Conséquences

Aucun code dans cette PR. Après acceptation, une issue par travail :

1. `wt.event/0.2` : sections effaçables, sels et engagements (T-019, puis moteur, gate et sink).
2. Récepteur : effacement quotidien, journal d'effacement, vérificateur appliquant D9, accès tracés (T-021).
3. Spool : alerte à 24 h, arrêt à 7 jours pour un événement non acquitté.
4. Export vers le SIEM sans `capture`, et contrôle de l'expiration de l'index.
5. Essai de purge exigé par l'ADR-0009 D11 : données synthétiques vieillies, effacement, vérification de la chaîne, restauration d'une sauvegarde.
6. Textes préremplis : registre, note d'AIPD, mention d'information, procédure de demande.
7. AGENTS.md §8 : renvoi vers cet ADR et interdiction de D17.

Les événements `wt.event/0.1` ne sont pas effaçables sans rupture de chaîne : **aucune exposition réelle en 0.1**. L'ADR-0009 D9 prévoit déjà M0c en 0.2.

L'ADR-0006 D38 décrit un journal d'audit sans API de suppression. C'est compatible : l'effacement est une tâche du récepteur, non une fonction de la console.

## Points contestés et objections

- **Trente jours peuvent être trop courts** pour relier une attaque à une compromission découverte des mois plus tard. L'ossature reste 12 mois et permet de dater l'activité, mais sans l'adresse. Allonger la seule source est possible, puisque les deux sections sont indépendantes ; cela demande une justification mesurée en M0c.
- **Garder la capture en clair expose des identifiants volés.** C'est le prix de la preuve. L'alternative serait de l'effacer dès la fin de la relecture ; elle dépend d'une discipline humaine, donc elle n'est pas retenue comme seul mécanisme.
- **Un administrateur du récepteur peut effacer à tort en écrivant un motif valable.** Le journal d'effacement, ancré au SIEM, rend l'acte visible sans l'empêcher.
- **Une suppression de fichier n'efface pas physiquement un SSD.** Le chiffrement du volume couvre ce cas ; la destruction du support reste une procédure de l'institution.

## Alternatives écartées

- **Chiffrer chaque événement et détruire sa clé** : un magasin de clés de plus à protéger et à sauvegarder, pour le même résultat.
- **Recalculer la chaîne après effacement** : indiscernable d'une falsification.
- **Sortir l'adresse et la capture dans un magasin séparé dès le leurre** : deux écritures à rendre atomiques, donc un risque de perte (invariant 6).
- **Remplacer l'adresse par un pseudonyme dès la capture** : le blocage a besoin de l'adresse, et la table de correspondance serait à protéger tout autant.
- **Tronquer l'adresse en /24 après échéance** : garde une donnée potentiellement personnelle pour un gain d'analyse faible.
- **Ne garder que l'empreinte du corps** : impossible de relire un faux positif, alors que M0c repose sur cette relecture.
- **Une durée unique d'un an** : simple, mais sans rapport démontré avec le besoin.

## Références

Consultées le 2026-12-31.

1. CJUE, 19 octobre 2016, *Breyer*, C-582/14, d'après [Covington, Inside Privacy](https://www.insideprivacy.com/international/cjeu-confirms-dynamic-ip-addresses-to-be-personal-data/) ; l'arrêt lui-même n'a pas été relu.
2. P. Sokol, J. Míšek, M. Husák, [*Honeypots and honeynets: issues of privacy*](https://jis-eurasipjournals.springeropen.com/articles/10.1186/s13635-017-0057-4), 2017. Antérieur à l'application du RGPD : raisonne sur la directive 95/46/CE.
3. CNIL, [recommandation relative aux mesures de journalisation](https://cnil.fr/la-cnil-publie-une-recommandation-relative-aux-mesures-de-journalisation).
4. CEPD, [lignes directrices 02/2025 sur la chaîne de blocs](https://www.edpb.europa.eu/system/files/2026-07/edpb_guidelines_202502_blockchain_v2_en.pdf), version 2.0 du 7 juillet 2026, § 52. Transposées ici par analogie : WinnieTrap n'utilise pas de chaîne de blocs.
5. RGPD, [considérant 49](https://gdpr-text.com/fr/read/recital-49). Voir aussi CEPD, [lignes directrices 1/2024 sur l'intérêt légitime](https://www.edpb.europa.eu/system/files/2026-11/edpb_guidelines_202401_legitimateinterest_v2_en.pdf), version 2.0 du 10 novembre 2026, § 25 à 29 et 57 ; leur section 4.6, propre à la sécurité des réseaux, n'a pas pu être lue et reste à vérifier.
6. RGPD, [article 6, paragraphe 1](https://www.springlex.eu/fr/packages/gdpr/gdpr-regulation/article-6/), et CNIL, [bases légales](https://cnil.fr/fr/les-bases-legales/liceite-essentiel-sur-les-bases-legales).
7. RGPD, [chapitre III, articles 12 à 23](https://cnil.fr/reglement-europeen-protection-donnees/chapitre3).
8. Autorité de protection des données (Belgique), [décision 01/2019](https://www.AutoriteProtectionDonnees.be/publications/decision-n-01-2019-du-16-janvier-2019.pdf), point 7. À remplacer par la liste du pays de déploiement.

Documents internes : [AGENTS.md](../../AGENTS.md) §2 (invariants 6, 9, 14) et §8 ; [ADR-0003](0003-posture-et-garde-fous.md) D10 ; [ADR-0005](0005-decoupage-et-m0.md) D9 à D18 ; [ADR-0006](0006-console.md) D38 ; [ADR-0009](0009-jalons-intermediaires.md) D8 à D17 ; [plan](../plan.md) D-022, D-037.

## Précision du 2027-01-02 (D-058)

Décision du propriétaire, en réponse à la question posée dans le fil de travail. Le texte d'origine n'est pas réécrit ; ce point n'y était pas fixé.

Le **journal d'effacement** (D9) complète la fiche par magasin de D7 :

| Contenu | Durée | Accès | Chiffrement | Effacement | Sauvegarde |
| --- | --- | --- | --- | --- | --- |
| Flux, plage de séquences, sections, motif codé, date et acteur ; aucune adresse, aucun contenu capturé | 12 mois à partir de la date de l'effacement | Équipe de sécurité, auditeur | Volume chiffré | Automatique, par tranches complètes, dernier scellement conservé (comme D10) | Séparée (D11), même durée |

Un événement est toujours supprimé avant la preuve de son effacement : son ossature expire 12 mois après `occurred_at`, et l'effacement est postérieur à cette date. Après une restauration, les ossatures échues sont supprimées avant toute vérification. L'acteur peut être un membre du personnel : cette donnée sert à l'imputabilité, avec la même durée.
