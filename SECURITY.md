# Politique de sécurité

## Versions couvertes

WinnieTrap n'a pas encore de version publiée. Tant que le projet reste en phase de développement, seule la branche `master` reçoit des correctifs de sécurité. Ce tableau sera mis à jour à chaque version publiée.

| Version | Couverte |
| --- | --- |
| `master` (développement) | oui |
| Aucune version publiée | non applicable |

## Signaler une vulnérabilité

Signaler en privé via les signalements de vulnérabilité GitHub : onglet « Security » du dépôt, bouton « Report a vulnerability ». Ne pas ouvrir d'issue publique, de discussion ni de pull request contenant les détails d'une vulnérabilité non corrigée.

Le signalement doit contenir, sans données réelles ni contenu offensif actif :

- une description de la vulnérabilité et de son impact ;
- les composants concernés (crate, schéma, règle, connecteur, console) et la version ou le commit ;
- les étapes de reproduction minimales, sur un banc de test isolé ou avec des données synthétiques ;
- toute mesure d'atténuation connue.

## Périmètre

Sont dans le périmètre :

- le moteur, les schémas, le gate, les profils de leurres, les règles, les playbooks, les connecteurs, les collecteurs et la console ;
- une évasion d'un garde-fou déclaré comme invariant dans `AGENTS.md` (par exemple : exécution de code issu d'une règle, sortie réseau déclenchée par un contenu attaquant, action hors catalogue, ciblage d'une cible protégée, perte silencieuse d'un événement, falsification non détectée d'un journal) ;
- une dépendance ou un composant tiers livré par le projet.

Ne sont pas dans le périmètre :

- le signalement d'un honeypot comme vulnérable parce qu'il émule une version vulnérable : c'est son objet, documenté dans chaque règle ;
- les résultats d'un outil automatisé sans démonstration d'impact ;
- les tests sur des systèmes qui ne vous appartiennent pas ou sans autorisation écrite ;
- les attaques par déni de service à saturer un banc de test local non exposé.

## Engagement

- Accusé de réception sous 5 jours ouvrés.
- Évaluation initiale et réponse sous 10 jours ouvrés.
- Divulgation coordonnée : accord sur une date après correction, ou 90 jours par défaut si aucun accord n'est trouvé.
- Crédit au signaleur sauf demande contraire.

## Règles pour les signaleurs

- Ne pas exécuter de charge active contre une infrastructure réelle, ni contre une instance WinnieTrap exposée sur Internet.
- Ne pas utiliser le hacking back, ni aucune action offensive, même pour démontrer le risque : le projet ne l'accepte pas et ne l'aidera pas.
- Ne pas inclure de secret ou de donnée personnelle réelle dans le signalement.
- Respecter les lois applicables, notamment en matière d'accès non autorisé à un système.

## Sécurité de la chaîne d'approvisionnement

Le détail des exigences (SCA bloquant, SBOM CycloneDX, mutation, revue humaine, aucune fusion automatique) figure dans `AGENTS.md` (§3.3 à §3.6).
