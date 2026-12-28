#!/usr/bin/env bash
# The apps' schema fixtures (#215): crates/schema/tests/fixtures/<app>/ (its README says what each file is).
#
#   scripts/app-schemas.sh refresh            # every app
#   scripts/app-schemas.sh refresh teiride    # one app
#
# For each app, takes the newest commit on the app repository's main branch that changed its schema file (`gh`, with
# read access to the app's repository). When the file changed since the copy here, the copy here becomes
# `released.*`, the new file `schema.*`, `source.toml` names both commits, and the golden files (device tables and
# the compatibility report) are regenerated. Then the fixture tests run: review the diff, and list any new breaking
# change or refusal in crates/schema/tests/fixtures/apps.rs with a note on #215 rather than hiding it.
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
fixtures="$repo/crates/schema/tests/fixtures"

field() { sed -n "s/^$2 = \"\(.*\)\"\$/\1/p" "$fixtures/$1/source.toml"; }

refresh() {
  local app=$1 dir="$fixtures/$1" src path held commit ext tmp
  [[ -f "$dir/source.toml" ]] || { echo "no fixture named $app" >&2; exit 2; }
  src=$(field "$app" repository)
  path=$(field "$app" path)
  held=$(field "$app" commit)
  ext=${path##*.}
  commit=$(gh api "repos/$src/commits?path=$path&sha=main&per_page=1" --jq '.[0].sha')
  if [[ -z "$commit" || "$commit" == "$held" ]]; then
    echo "$app: $src $path last changed at ${held:0:8}, as held here"
    return
  fi
  tmp=$(mktemp)
  gh api -H 'Accept: application/vnd.github.raw' "repos/$src/contents/$path?ref=$commit" >"$tmp"
  mv "$dir/schema.$ext" "$dir/released.$ext"
  mv "$tmp" "$dir/schema.$ext"
  cat >"$dir/source.toml" <<EOF
# Where schema.$ext and released.$ext come from: the app's file at the commit that last changed it, and at the change
# before (scripts/app-schemas.sh writes this file).
repository = "$src"
path = "$path"
commit = "$commit"
released_commit = "$held"
EOF
  echo "$app: ${held:0:8} -> ${commit:0:8}"
}

case "${1:-}" in
  refresh)
    shift
    # shellcheck disable=SC2046 # one word per fixture directory
    [[ $# -gt 0 ]] || set -- $(cd "$fixtures" && ls -d -- */ | tr -d /)
    for app in "$@"; do refresh "$app"; done
    cd "$repo"
    TEISYNC_UPDATE_GENERATED=1 cargo test -q -p teisync-schema --test app_schemas >/dev/null || true
    cargo test -q -p teisync-schema --test app_schemas
    cargo test -q -p teisync-codegen --test app_schemas
    git status --short -- "$fixtures"
    ;;
  *)
    sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac
