#!/usr/bin/env bash
# Tests de mutation-scope.sh sur un dépôt temporaire.
set -euo pipefail

script="$(cd "$(dirname "$0")" && pwd)/mutation-scope.sh"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
cd "${work}"
git init -q .
git config user.name test
git config user.email test@example.invalid
git config commit.gpgsign false

mkdir -p crates/a/src gate docs .cargo rules/R
printf 'fn f() {}\n#[test]\nfn t1() {}\n#[tokio::test]\nasync fn t2() {}\n' > crates/a/src/lib.rs
printf '[{"id":"crates/a/src/lib.rs:1:1: x","justification":"j","reviewer":"r"}]\n' > gate/mutation-baseline.json
touch Cargo.lock .cargo/mutants.toml docs/a.md rules/R/rule.json
git add -A
git commit -qm base

failures=0
check() { # nom, mode attendu, commande de modification
  git checkout -q -B case master 2>/dev/null || git checkout -q -B case main
  eval "$3"
  git add -A
  git commit -qm "$1" --allow-empty
  actual="$(bash "${script}" HEAD^ HEAD | sed -n 's/^mode=//p')"
  if [ "${actual}" = "$2" ]; then
    echo "ok   $1"
  else
    echo "FAIL $1 : attendu $2, obtenu ${actual}"
    failures=$((failures + 1))
  fi
}

rs=crates/a/src/lib.rs
bl=gate/mutation-baseline.json
check "aucun changement" none ':'
check "documentation" none 'echo x > docs/a.md; echo y > docs/é.md'
check "documentation supprimée" none 'git rm -q docs/a.md'
check "code modifié" diff "sed -i 's/fn f() {}/fn f() { g() }/' ${rs}"
check "test ajouté" diff "printf '#[test]\nfn t3() {}\n' >> ${rs}"
check "test renommé" diff "sed -i 's/t1/t9/' ${rs}"
check "règle modifiée" diff 'echo {} > rules/R/rule.json'
check "fichier renommé" diff "git mv ${rs} crates/a/src/b.rs"
check "test supprimé" full "sed -i '2,3d' ${rs}"
check "test asynchrone supprimé" full "sed -i '4,5d' ${rs}"
check "test ignoré" full "sed -i '2a #[ignore]' ${rs}"
check "fichier Rust supprimé" full "git rm -q ${rs}"
check "donnée de test supprimée" full 'git rm -q rules/R/rule.json'
check "nom de fichier échappé" full 'touch "crates/a/src/x\"y.rs"'
check "lockfile" full 'echo x > Cargo.lock'
check "configuration cargo-mutants" full 'echo x > .cargo/mutants.toml'
check "baseline décalée" diff "sed -i 's/:1:1:/:7:1:/' ${bl}"
check "baseline, autre mutant" full "sed -i 's/: x/: y/' ${bl}"
check "baseline, justification" full "sed -i 's/\"j\"/\"k\"/' ${bl}"

if bash "${script}" absent HEAD > /dev/null 2>&1; then
  echo "FAIL commit inconnu accepté"
  failures=$((failures + 1))
fi
[ "${failures}" -eq 0 ]
