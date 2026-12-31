#!/bin/sh
# Point d'entrée du sink de test M0.
#
# Le volume de socket est monté avec :U (propriété du uid 10001 du sink) ;
# ce script applique des permissions restrictives avant de lancer le binaire :
#   - umask 0077 : la socket Unix créée par le sink est au plus 0700/0600 ;
#   - répertoire /run/winnietrap en 0700 : le leurre, qui utilise le même uid
#     10001 dans son propre conteneur et monte ce volume en lecture seule, peut
#     traverser le répertoire et se connecter au fichier socket sans pouvoir
#     le modifier, le supprimer ni créer d'autre entrée ;
#   - données du sink (/var/lib/winnietrap/sink) créées avec umask 0077.
#
# Le binaire reste seul processus (exec) : pas de shell résident, pas de
# gestionnaire de signaux intermédiaire ; SIGTERM lui est adressé directement.
set -eu

umask 0077

if [ -d /run/winnietrap ]; then
    chmod 0700 /run/winnietrap 2>/dev/null || true
fi

exec /usr/local/bin/wt-test-sink "$@"
