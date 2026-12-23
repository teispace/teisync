#!/usr/bin/env bash
# Runs one shell block of docs/operations.md, the one after `<!-- rehearsal: NAME -->`, as the guide shows it, in
# deploy/ (where the guide's commands run). Placeholders in angle brackets are replaced from $REHEARSAL_SUBST, a file
# of `<placeholder>=value` lines; one left unreplaced fails the run, as does a block that is gone: the guide and the
# rehearsal can't drift apart.
set -euo pipefail
name="${1:?usage: run-doc.sh <block name>}"
root="$(cd "$(dirname "$0")/../.." && pwd)"
block="$(awk -v marker="<!-- rehearsal: $name -->" '
  $0 == marker { want = 1; next }
  want && /^```/ { if (inside) exit; inside = 1; next }
  inside { print }
' "$root/docs/operations.md")"
if [[ -z $block ]]; then
  echo "::error file=docs/operations.md::no shell block marked <!-- rehearsal: $name -->"
  exit 1
fi
# A value is taken as it is (bash 5.2 would read `&` in it as the matched text).
shopt -u patsub_replacement 2>/dev/null || true
if [[ -n ${REHEARSAL_SUBST:-} && -f $REHEARSAL_SUBST ]]; then
  while IFS= read -r line; do
    [[ -n $line ]] || continue
    key="${line%%>=*}>" value="${line#*>=}"
    block="${block//"$key"/$value}"
  done < "$REHEARSAL_SUBST"
fi
if left="$(grep -oE '<[A-Za-z][^<>]*>' <<< "$block")"; then
  echo "::error file=docs/operations.md::block $name has placeholders the rehearsal doesn't fill: $left"
  exit 1
fi
echo "::group::docs/operations.md: $name"
echo "$block"
echo "::endgroup::"
cd "$root/deploy"
bash -euo pipefail -c "$block"
