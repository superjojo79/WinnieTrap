#!/usr/bin/env bash
# Choisit la portée de la mutation d'une PR (ADR-0010).
#
# Usage : mutation-scope.sh BASE HEAD
# Écrit « mode=none|diff|full » puis « reason=... » sur la sortie standard.
#   none : ni code Rust, ni donnée de test, ni configuration de mutation ;
#   diff : mutants des lignes modifiées seulement ;
#   full : la PR peut affaiblir des tests ou la mesure hors de son diff.
# Toute erreur sort avec un code non nul : le travail de CI échoue alors.
set -euo pipefail

base="$(git rev-parse --verify "$1^{commit}")"
head="$(git rev-parse --verify "$2^{commit}")"
baseline=gate/mutation-baseline.json

verdict() {
  printf 'mode=%s\nreason=%s\n' "$1" "$2"
  exit 0
}

# Baseline sans les numéros de ligne et de colonne : un simple décalage de
# lignes n'exige pas le passage complet, wt gate vérifie que chaque entrée
# désigne toujours un mutant existant.
normalized_baseline() {
  git show "$1:${baseline}" |
    jq -cS 'map(.id |= sub(":[0-9]+:[0-9]+: "; ": ")) | sort'
}

# Nombre de lignes du fichier $2 au commit $1 qui répondent au motif $3.
count() {
  git show "$1:$2" | awk -v pattern="$3" '$0 ~ pattern { n++ } END { print n + 0 }'
}

changes="$(git -c core.quotePath=false diff --name-status --find-renames "${base}" "${head}")"
relevant=false

while IFS=$'\t' read -r status old new; do
  [ -n "${status}" ] || continue
  new="${new:-${old}}"
  for path in "${old}" "${new}"; do
    case "${path}" in
      \"*)
        # Nom que git échappe : il échapperait aussi aux motifs ci-dessous.
        verdict full "nom de fichier inhabituel" ;;
      Cargo.lock | Cargo.toml | crates/*/Cargo.toml | rust-toolchain.toml | .cargo/*)
        verdict full "configuration de build ou de mutation modifiée : ${path}" ;;
      crates/* | rules/* | schema/* | decoys/* | gate/*)
        relevant=true ;;
    esac
  done
  case "${status}:${old}" in
    D:crates/* | D:rules/* | D:schema/* | D:decoys/* | D:gate/*)
      verdict full "code ou donnée de test supprimé : ${old}" ;;
    A:*) continue ;;
  esac
  if [ "${old}" = "${baseline}" ]; then
    before="$(normalized_baseline "${base}")"
    after="$(normalized_baseline "${head}")"
    [ "${before}" = "${after}" ] || verdict full "baseline de mutation modifiée"
  fi
  if [[ "${old}" == *.rs ]]; then
    test_attribute='^[[:space:]]*#\[([a-z_]+::)?test[](]'
    ignore_attribute='#\[(cfg_attr\(.*)?ignore'
    tests_before="$(count "${base}" "${old}" "${test_attribute}")"
    tests_after="$(count "${head}" "${new}" "${test_attribute}")"
    [ "${tests_after}" -ge "${tests_before}" ] || verdict full "tests supprimés : ${old}"
    ignored_before="$(count "${base}" "${old}" "${ignore_attribute}")"
    ignored_after="$(count "${head}" "${new}" "${ignore_attribute}")"
    [ "${ignored_after}" -le "${ignored_before}" ] || verdict full "tests ignorés : ${new}"
  fi
done <<<"${changes}"

if [ "${relevant}" = true ]; then
  verdict diff "mutants des lignes modifiées"
fi
verdict none "ni code Rust ni donnée de test modifiés"
