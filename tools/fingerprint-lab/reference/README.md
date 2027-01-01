# Référence Apache httpd 2.4.49 — T-012

Cette référence est une instance réelle isolée de `httpd` 2.4.49, construite
uniquement pour la campagne de calibration T-012 puis détruite. Elle n'est
jamais exposée et ne contient aucune donnée réelle.

## Base et configuration

- Image de base épinglée : `docker.io/library/httpd@sha256:4b5cb7697fea2aa6d398504c381b693a54ae9ad5e6317fcdbb7a2d9b8c3b1364`
  (serveur `Apache/2.4.49 (Unix)`, amd64).
- `mod_cgid` activé dans `/usr/local/apache2/conf/httpd.conf` (ligne commentée
  par indentation dans l'image officielle), équivalent de `mod_cgi` pour MPM event.
- `Require all denied` remplacé par `Require all granted` dans `httpd.conf`,
  condition de la CVE-2021-41773 telle que reproduite classiquement.
- `ScriptAlias /cgi-bin/ "/usr/local/apache2/cgi-bin/"` est le défaut de
  l'image officielle ; `mod_cgid` rend le handler `cgi-script` effectif.
- `Alias /icons/ "/usr/local/apache2/icons/"` ajouté avec `Require all granted`
  pour couvrir la traversée sous préfixe Alias hors CGI.
- `ServerName web-intranet-01`, `TraceEnable On` et `ServerSignature Off` sont
  explicites ; ce sont les défauts 2.4.49 pour les deux derniers.
- `/etc/passwd` est remplacé par `fixtures/passwd`, fixture synthétique de
  4 lignes (comptes root, daemon, www-data, svc-intranet). `/etc/hostname` est
  fourni par `--hostname web-intranet-01` au démarrage du conteneur. Aucun
  fichier de l'hôte n'est monté.

## Pourquoi ScriptAlias et non un simple Alias

L'image officielle httpd 2.4.49 et les paquets Debian utilisent `ScriptAlias`
pour `/cgi-bin/`. Avec `mod_cgid` actif, une requête sous `/cgi-bin/` est
traitée par le handler CGI, ce qui reproduit l'exécution de `/bin/sh` de la CVE.
Un simple `Alias` sans handler CGI ne déclencherait pas l'exécution et ne
constituerait pas une référence vulnérable réaliste pour le POST `/bin/sh`.
La configuration mesurée donne donc, de façon authentique :

- `GET /icons/.../etc/passwd` : lecture statique du fichier synthétique ;
- `GET /cgi-bin/.../etc/passwd` : exécution CGI de `/etc/passwd` (non
  exécutable) puis 500 Internal Server Error ;
- `POST /cgi-bin/.../bin/sh` : exécution de la commande inerte `echo`.

## Durcissement du conteneur de référence

- `--read-only`, tmpfs pour `/run` et `/usr/local/apache2/logs` ;
- `--cap-drop=ALL` puis uniquement `NET_BIND_SERVICE`, `SETUID`, `SETGID`,
  `CHOWN` (nécessaire au socket du démon `cgid`) ;
- `--security-opt=no-new-privileges`, limites `pids`, mémoire et CPU ;
- aucun port publié, aucun montage de l'hôte, aucun secret ;
- réseau Podman `--internal` dédié, sans route par défaut.
