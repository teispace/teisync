#!/usr/bin/env bash
# teisync releases: one version for every package (docs/releasing.md).
#
#   scripts/release.sh check               # the workspace is releasable as is (CI runs this)
#   scripts/release.sh published           # the crates that go to crates.io, one per line
#   scripts/release.sh unpublished         # those of them crates.io doesn't have at this version yet
#   scripts/release.sh prepare 0.2.0       # branch release/v0.2.0 off origin/main: version bump and CHANGELOG
#   scripts/release.sh tag 0.2.0           # after that branch's PR merged: tag it and push the tag
#   DRY_RUN=1 scripts/release.sh tag 0.2.0 # every check, but no tag
#
# Pushing the tag is the one command that releases: .github/workflows/release.yml builds, signs and publishes
# everything from it. `prepare` needs cargo-release and git-cliff (`cargo install cargo-release git-cliff`); all need jq.
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo"

# What releases branch from and are tagged on; RELEASE_BASE=<ref> tries the scripts on another branch.
base="${RELEASE_BASE:-origin/main}"

die() {
  echo "release: $*" >&2
  exit 1
}

workspace_version() {
  "$repo/sdk/scripts/version.sh"
}

# Every package has the workspace version, every teisync-* requirement in [workspace.dependencies] asks for it, and
# every package that will be published has what crates.io needs and depends only on published packages.
check() {
  local version meta bad
  version="$(workspace_version)"
  meta="$(cargo metadata --format-version 1 --no-deps --locked)"

  bad="$(jq -r --arg v "$version" '.packages[] | select(.version != $v) | "\(.name) \(.version)"' <<<"$meta")"
  [[ -z "$bad" ]] || die "packages not at the workspace version $version: $bad"

  bad="$(sed -n '/^\[workspace.dependencies\]/,/^\[/p' Cargo.toml | grep -E '^teisync[a-z-]* = ' |
    grep -v -F "version = \"$version\"" || true)"
  [[ -z "$bad" ]] || die "[workspace.dependencies] entries not at $version: $bad"

  # The Helm chart runs the image of the same version.
  bad="$(grep -E '^(version|appVersion): ' deploy/helm/teisync/Chart.yaml | tr -d '"' |
    grep -v -E "^(version|appVersion): $version\$" || true)"
  [[ -z "$bad" ]] || die "deploy/helm/teisync/Chart.yaml not at $version: $bad"

  # `publish = false` shows as an empty list; null means any registry.
  bad="$(jq -r '.packages[] | select(.publish != [])
    | select((.description // "") == "" or (.license // "") == "" or (.repository // "") == "") | .name' <<<"$meta")"
  [[ -z "$bad" ]] || die "published packages missing a description, licence or repository: $bad"

  bad="$(jq -r '
    ([.packages[] | select(.publish == []) | .name]) as $private
    | .packages[] | select(.publish != []) | . as $p
    | .dependencies[] | select(.kind != "dev" and (.name as $n | $private | index($n)))
    | "\($p.name) -> \(.name)"' <<<"$meta")"
  [[ -z "$bad" ]] || die "published packages depending on unpublished ones: $bad"

  echo "release check: $version"
  jq -r '.packages[] | select(.publish != []) | "  publish   \(.name)"' <<<"$meta" | sort
  jq -r '.packages[] | select(.publish == []) | "  internal  \(.name)"' <<<"$meta" | sort
}

published() {
  cargo metadata --format-version 1 --no-deps --locked | jq -r '.packages[] | select(.publish != []) | .name' | sort
}

# The published crates whose workspace version isn't on crates.io yet (its sparse index), so a release workflow run
# that stopped part way publishes only the rest when it runs again.
unpublished() {
  local version names name index code
  version="$(workspace_version)"
  # Its own statement, so a failing `published` stops here (errexit skips a command substitution in a for list).
  names="$(published)"
  [[ -n "$names" ]] || die "no published crates found"
  index="$(mktemp)"
  for name in $names; do
    # Every teisync name has four letters or more: the index path is ab/cd/abcd...
    code="$(curl -sS --retry 3 -o "$index" -w '%{http_code}' "https://index.crates.io/${name:0:2}/${name:2:2}/$name")"
    case "$code" in
      200) jq -e --arg v "$version" 'select(.vers == $v)' "$index" >/dev/null || echo "$name" ;;
      404) echo "$name" ;;
      *) rm -f "$index"; die "crates.io's index answered $code for $name" ;;
    esac
  done
  rm -f "$index"
}

prepare() {
  local version="$1" current branch
  version="$("$repo/sdk/scripts/version.sh" "$version")"
  command -v cargo-release >/dev/null || die "needs cargo-release: cargo install cargo-release"
  command -v git-cliff >/dev/null || die "needs git-cliff: cargo install git-cliff"
  [[ -z "$(git status --porcelain)" ]] || die "the working tree has changes"
  git rev-parse -q --verify "refs/tags/v$version" >/dev/null && die "v$version is already tagged"

  git fetch -q origin main --tags
  branch="release/v$version"
  git switch -c "$branch" "$base"

  current="$(workspace_version)"
  if [[ "$version" != "$current" ]]; then
    cargo release version "$version" --execute --no-confirm
  fi
  sed -i.bak -E "s/^version: .*/version: $version/; s/^appVersion: .*/appVersion: \"$version\"/" deploy/helm/teisync/Chart.yaml
  rm deploy/helm/teisync/Chart.yaml.bak
  # The plain manifests carry the version too; CI fails the release PR until they're rendered again.
  if command -v helm >/dev/null; then
    deploy/kubernetes/render.sh
  else
    echo "no helm here: run deploy/kubernetes/render.sh before pushing" >&2
  fi
  git cliff --tag "v$version" --output CHANGELOG.md
  check

  git add -A
  git commit -s -q -m "chore(release): v$version"
  echo
  echo "Next: push $branch and open its pull request, titled exactly \"chore(release): v$version\":"
  echo "  git push -u origin $branch"
  echo "  gh pr create --title \"chore(release): v$version\" --body \"The v$version release (docs/releasing.md).\""
  echo "Once it has merged: scripts/release.sh tag $version"
}

# Tags the squash-merged release commit on origin/main and pushes the tag, which starts the release workflow.
tag() {
  local version="$1" commit toml
  version="$("$repo/sdk/scripts/version.sh" "$version")"
  git fetch -q origin main --tags
  git rev-parse -q --verify "refs/tags/v$version" >/dev/null && die "v$version is already tagged"

  # The newest commit whose subject is exactly the release's, less the " (#123)" a squash merge appends. awk reads
  # to the end: exiting early would fail the pipe (pipefail).
  commit="$(git log "$base" --format='%H %s' | sed -E 's/ \(#[0-9]+\)$//' |
    awk -v want="chore(release): v$version" '{ h = $1; sub(/^[^ ]+ /, "") } !found && $0 == want { print h; found = 1 }')"
  [[ -n "$commit" ]] || die "no \"chore(release): v$version\" commit on $base: merge the release PR first"
  toml="$(git show "$commit:Cargo.toml" | sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"$/\1/p')"
  [[ "$toml" == "$version" ]] || die "$commit has version $toml, not $version"
  [[ "$(git show "$commit:CHANGELOG.md")" == *"## [$version]"* ]] || die "$commit's CHANGELOG.md has no $version section"
  # A tag nothing builds would spend the version: tags are never moved or reused.
  git cat-file -e "$commit:.github/workflows/release.yml" 2>/dev/null ||
    die "$commit has no .github/workflows/release.yml to publish the tag"

  if [[ -n "${DRY_RUN:-}" ]]; then
    echo "would tag $commit as v$version and push the tag"
    return
  fi
  # An annotated tag; git signs it when tag.gpgSign is set (docs/releasing.md).
  git tag -a "v$version" -m "teisync $version" "$commit"
  git push origin "v$version"
  echo "pushed v$version ($commit): https://github.com/teispace/teisync/actions/workflows/release.yml"
}

case "${1:-}" in
  check) check ;;
  published) published ;;
  unpublished) unpublished ;;
  prepare) [[ $# -eq 2 ]] || die "usage: scripts/release.sh prepare <version>"; prepare "$2" ;;
  tag) [[ $# -eq 2 ]] || die "usage: scripts/release.sh tag <version>"; tag "$2" ;;
  *) sed -n '2,12p' "$0" >&2; exit 2 ;;
esac
