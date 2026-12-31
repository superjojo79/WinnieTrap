# Utiliser Podman et cargo sur un poste Windows avec WSL

Consignes pour tout agent (ou humain) qui travaille sur WinnieTrap depuis un poste Windows équipé de Podman et d'une distribution WSL Ubuntu. Elles reprennent le parcours Windows + Podman déjà éprouvé sur le projet Myrmacta et l'adaptent aux scripts de ce dépôt.

## L'essentiel

**Podman n'est pas dans Ubuntu : il tourne dans sa propre machine WSL, `podman-machine-default`, pilotée depuis Windows.** Ne pas l'installer dans Ubuntu et ne pas demander de mot de passe `sudo`.

| Besoin | Où l'exécuter | Commande | État |
| --- | --- | --- | --- |
| Images et démonstration M0 | PowerShell | `powershell -ExecutionPolicy Bypass -File deploy\podman\demo.ps1` | Réussi le 2026-12-31, Podman 5.8.10 |
| Build et tests Windows | PowerShell | commandes `cargo` d'`AGENTS.md`, section 6 | Réussi |
| Tests Linux, sockets Unix comprises | Ubuntu (WSL) | mêmes commandes `cargo`, sans Podman | Réussi (527 tests) |
| `demo.sh` | Ubuntu (WSL) | client distant, voir plus bas | **À vérifier sur le poste** |

Par défaut, utiliser `demo.ps1`. `demo.sh` n'est utile que pour la preuve WSL2 demandée par l'ADR-0005 (D20.10).

## Podman depuis Windows

```powershell
# Un terminal ou un agent ouvert avant l'installation de Podman garde l'ancien PATH.
$env:Path = [Environment]::GetEnvironmentVariable('Path','Machine') + ';' + [Environment]::GetEnvironmentVariable('Path','User')

podman machine list
podman machine start   # seulement si la machine est arrêtée
podman info            # doit répondre avant toute autre commande
```

`podman compose` n'est pas utilisé par ce dépôt.

## `demo.sh` depuis Ubuntu, sans `sudo`

Le script appelle `podman`. Il suffit de lui fournir un client Linux qui parle à la machine Podman existante. La machine partage sa socket avec les autres distributions WSL sous `/mnt/wsl/podman-sockets/` ([documentation Podman Desktop](https://podman-desktop.io/docs/podman/accessing-podman-from-another-wsl-instance)).

Installation du client, une seule fois, dans le répertoire personnel :

```bash
(
set -eu
v=5.8.10   # même version que la machine : podman version, côté Windows
sha=6a216fef5b33ae974d524757b37b4d6032ec1c882c9430f1179633b2a5576643
f=podman-remote-static-linux_amd64.tar.gz
dir="$HOME/.local/opt/podman-remote-$v"
mkdir -p "$dir"
cd "$dir"
curl -fsSLO "https://github.com/containers/podman/releases/download/v$v/$f"
echo "$sha  $f" | sha256sum -c -
tar xzf "$f"
ln -sfn podman-remote-static-linux_amd64 bin/podman
)
```

Pour une autre version, prendre l'empreinte dans le fichier `shasums` de la même release.

À chaque session, depuis la racine du dépôt :

```bash
export PATH="$HOME/.local/opt/podman-remote-5.8.10/bin:$PATH"
export CONTAINER_HOST=unix:///mnt/wsl/podman-sockets/podman-machine-default/podman-user.sock
podman info
bash deploy/podman/demo.sh
```

À savoir :

- **Pas d'alias.** Un alias `podman` n'est pas vu par un script bash, d'où le lien symbolique.
- **Pas de `podman.exe` à la place.** `demo.sh` passe à `podman cp` un chemin Linux, que le client Windows ne sait pas interpréter.
- **Machine rootless.** La socket est `podman-user.sock`. Ne pas passer à `podman-root.sock` : la démonstration doit rester rootless.
- **Montages.** Un chemin monté avec `-v` est résolu dans la machine Podman, pas dans Ubuntu. Les scripts du dépôt n'utilisent que des volumes nommés : conserver ce choix.

## cargo sous Windows et sous WSL

- Sous Windows, si `cargo` est introuvable : `$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"`.
- Sous Ubuntu, si `cargo` est introuvable : `. "$HOME/.cargo/env"`.
- **Ne jamais partager `target/` entre les deux.** Sous Ubuntu, travailler dans un clone placé dans le système de fichiers Linux (plus rapide que `/mnt/c`) ou définir `CARGO_TARGET_DIR="$HOME/.cache/winnietrap-target"`. Pour la mutation, suivre D-044 : copie du dépôt, sans `CARGO_TARGET_DIR` partagé.
- Depuis PowerShell, préférer `wsl -d Ubuntu -e bash -lc '...'` : `-e` évite qu'un premier shell interprète les `$`. Le nom exact de la distribution est donné par `wsl -l -v`.

## En cas d'erreur

| Symptôme | Cause probable | Action |
| --- | --- | --- |
| `podman` introuvable dans PowerShell | PATH ancien | Recharger le PATH |
| `podman` introuvable dans Ubuntu | Normal : Podman est dans sa machine | Utiliser `demo.ps1`, ou le client distant |
| `unable to connect to Podman socket` | Machine arrêtée | `podman machine start` côté Windows |
| `/mnt/wsl/podman-sockets/` absent | Machine arrêtée, ou d'un autre nom | `podman machine list`, puis `find /mnt/wsl/podman-sockets -name '*.sock'` |
| `permission denied` sur la socket | Le compte Ubuntu n'est pas dans le groupe de la socket (GID 1000 attendu en rootless) | Relever `id` et `ls -ln` sur la socket, puis s'arrêter et le signaler |
| `$'\r': command not found` | Script extrait en CRLF | Vérifier `git config core.autocrlf` et l'attribut `eol`, sans convertir le script à la main |
| Port `127.0.0.1:18080` injoignable ou occupé | Autre démonstration en cours, ou redirection WSL | `podman ps` ; ne jamais publier sur `0.0.0.0` |

## Limites à respecter

- Ne jamais demander, saisir ni enregistrer le mot de passe `sudo`. Ne pas le contourner avec `wsl -u root`.
- Ne pas exécuter `wsl --shutdown`, `podman machine rm`, `podman machine reset` ni `podman system prune` : la machine Podman est partagée avec d'autres projets du poste.
- Ne supprimer que les ressources `wt-*` créées par sa propre exécution.
- Si une action exige des droits administrateur, s'arrêter et donner au propriétaire la commande exacte et l'erreur exacte.
- Ne pas déclarer `demo.sh` réussi sans un `report.txt` qui contient `RESULTAT=succes`.
