#!/usr/bin/env bash
# teisync releases: one version for every package (docs/releasing.md).
#
#   scripts/release.sh check               # the workspace is releasable as is (CI runs this)
#   scripts/release.sh published           # the crates that go to crates.io, one per line
#   scripts/release.sh unpublished [0.2.0] # those of them crates.io doesn't have at that version yet
#   scripts/release.sh semver [0.2.0]      # the version is a big enough step from the last release (CI, prepare)
#   scripts/release.sh prepare 0.2.0       # branch release/v0.2.0 off origin/main: version bump and CHANGELOG
#   scripts/release.sh tag 0.2.0           # after that branch's PR merged: sign the tag and push it
#   DRY_RUN=1 scripts/release.sh tag 0.2.0 # every check, but no tag
#   scripts/release.sh verify 0.2.0        # after the release workflow: every registry has it (read only)
#
# Pushing the tag is the one command that releases: .github/workflows/release.yml builds, signs and publishes
# everything from it. `prepare` needs cargo-release, git-cliff and cargo-semver-checks
# (`cargo install cargo-release git-cliff cargo-semver-checks`); all need jq, `verify` curl.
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

# The published crates whose version ($1, else the workspace version) isn't on crates.io yet (its sparse index), so a
# release workflow run that stopped part way publishes only the rest when it runs again.
unpublished() {
  local version="${1:-}" names name index code
  [[ -n "$version" ]] || version="$(workspace_version)"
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

# MAJOR.MINOR.PATCH of a version, without its -prerelease.
core() {
  echo "${1%%-*}"
}

# $1 < $2, both MAJOR.MINOR.PATCH.
version_lt() {
  [[ "$1" != "$2" && "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n 1)" == "$1" ]]
}

# The part of a version Cargo keeps compatible within: the leftmost non-zero of MAJOR.MINOR.PATCH (1.4.2 -> 1,
# 0.4.2 -> 0.4, 0.0.2 -> 0.0.2). Two versions with different keys may break each other.
compat_key() {
  local major minor patch
  IFS=. read -r major minor patch <<<"$1"
  if ((major > 0)); then
    echo "$major"
  elif ((minor > 0)); then
    echo "0.$minor"
  else
    echo "0.0.$patch"
  fi
}

# The newest release (vMAJOR.MINOR.PATCH, release candidates aside) in $1's history that is older than version $2,
# without its v; empty when there is none.
previous_release() {
  local ref="$1" target tag newest=""
  target="$(core "$2")"
  for tag in $(git tag -l 'v[0-9]*' --merged "$ref" | sed 's/^v//' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+$' || true); do
    if version_lt "$tag" "$target" && { [[ -z "$newest" ]] || version_lt "$newest" "$tag"; }; then
      newest="$tag"
    fi
  done
  echo "$newest"
}

# Version $1 (the workspace's when empty) is a big enough step from the previous release in $2's history:
#   - a breaking change since then (a Conventional Commit with `!` or a `BREAKING CHANGE:` footer) needs a version
#     Cargo treats as incompatible: a new minor while on 0.x, a new major from 1.0;
#   - from 1.0, a feature needs at least a new minor;
#   - cargo-semver-checks compares every published crate's public API with the previous release's tag, allowing
#     what this step allows, so a breaking change without its `!` is caught too.
semver() {
  local version="${1:-}" ref="$2" prev new release_type breaking features
  version="$("$repo/sdk/scripts/version.sh" ${version:+"$version"})"
  prev="$(previous_release "$ref" "$version")"
  if [[ -z "$prev" ]]; then
    echo "semver: no release before $version in $ref's history, nothing to compare with"
    return
  fi
  new="$(core "$version")"

  # Commits since the previous release, one record each: the subject, then a line per `BREAKING CHANGE:` footer.
  breaking="$(git log --format='%x1e%h %s%n%b' "v$prev..$ref" | awk '
    BEGIN { RS = "\036" }
    NF {
      n = split($0, line, "\n"); subject = line[1]; hit = 0
      if (subject ~ /^[0-9a-f]+ [a-z]+(\([^)]*\))?!:/) hit = 1
      for (i = 2; i <= n; i++) if (line[i] ~ /^BREAKING[ -]CHANGE:/) hit = 1
      if (hit) print "  " subject
    }')"
  features="$(git log --format='%h %s' "v$prev..$ref" | grep -E '^[0-9a-f]+ feat(\([^)]*\))?!?:' || true)"

  echo "semver: $prev -> $version, $(git rev-list --count "v$prev..$ref") commits"
  if [[ -n "$breaking" ]]; then
    echo "breaking changes since $prev:"
    echo "$breaking"
  fi
  if [[ "$(compat_key "$prev")" != "$(compat_key "$new")" ]]; then
    release_type="major" # in cargo-semver-checks' terms: anything goes, including 0.x minor bumps
  elif [[ -n "$breaking" ]]; then
    die "$version is compatible with $prev in Cargo's terms, but there are breaking changes: the next version is $(next_breaking "$prev")"
  elif [[ "${prev%%.*}" != 0 && "${prev%.*}" == "${new%.*}" ]]; then
    [[ -z "$features" ]] || die "$version is a patch to $prev, but there are features: the next version is ${prev%%.*}.$(($(cut -d. -f2 <<<"$prev") + 1)).0"
    release_type="patch"
  else
    # From 1.0, a new minor; on 0.x, a patch, which Cargo treats the way it treats a minor from 1.0.
    release_type="minor"
  fi

  command -v cargo-semver-checks >/dev/null ||
    die "needs cargo-semver-checks to compare the API with v$prev: cargo install cargo-semver-checks"
  # cargo-semver-checks stops at a crate the baseline doesn't have, so a crate added since is listed, not compared.
  local old names name args=()
  old="$(baseline_packages "v$prev")"
  names="$(published)"
  for name in $names; do
    if grep -q -x -F "$name" <<<"$old"; then
      args+=(--package "$name")
    else
      echo "semver: $name is new since $prev, not checked"
    fi
  done
  if ((${#args[@]} == 0)); then
    echo "semver: no published crate existed at v$prev, nothing to compare"
    return
  fi
  echo "semver: comparing the published crates' API with v$prev (as a $release_type release)"
  # Crates without a library (the server) are skipped by cargo-semver-checks.
  cargo semver-checks "${args[@]}" --baseline-rev "v$prev" --release-type "$release_type"
}

# The package names in every Cargo.toml at revision $1, one per line. awk reads to the end: exiting early would fail
# the pipe (pipefail).
baseline_packages() {
  local rev="$1" manifest
  for manifest in $(git ls-tree -r --name-only "$rev" | grep -E '(^|/)Cargo\.toml$'); do
    git show "$rev:$manifest" | awk '
      /^\[/ { in_package = ($0 == "[package]") }
      in_package && !found && /^name *= *"/ { sub(/^name *= *"/, ""); sub(/".*/, ""); print; found = 1 }'
  done
}

# The first version that may break compatibility with $1.
next_breaking() {
  local major minor patch
  IFS=. read -r major minor patch <<<"$1"
  if ((major > 0)); then
    echo "$((major + 1)).0.0"
  elif ((minor > 0)); then
    echo "0.$((minor + 1)).0"
  else
    echo "0.0.$((patch + 1))"
  fi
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
  git rev-parse -q --verify "refs/heads/$branch" >/dev/null && die "branch $branch exists: delete it to start again"
  local back
  back="$(git symbolic-ref -q --short HEAD || git rev-parse HEAD)"
  git switch -q -c "$branch" "$base"

  # Before anything changes: a version too small for what changed stops here, back where it started and without the
  # branch, so it can run again. Its own process, so errexit holds inside it.
  if ! "$repo/scripts/release.sh" semver "$version"; then
    git checkout -q "$back"
    git branch -q -D "$branch"
    die "not preparing $version (back on $back)"
  fi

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

  # A signed tag: git signs with user.signingkey, in gpg.format (openpgp, ssh or x509). UNSIGNED=1 makes an
  # annotated tag without a signature, for a maintainer who has no signing key yet (docs/releasing.md).
  local how=(-s)
  if [[ -n "${UNSIGNED:-}" ]]; then
    how=(-a)
  elif [[ -z "$(git config user.signingkey || true)" && "$(git config gpg.format || echo openpgp)" != openpgp ]]; then
    die "no user.signingkey to sign the tag with (docs/releasing.md, \"Signed tags\"), or UNSIGNED=1"
  fi

  if [[ -n "${DRY_RUN:-}" ]]; then
    echo "would tag $commit as v$version (git tag ${how[*]}) and push the tag"
    return
  fi
  git tag "${how[@]}" "v$version" -m "teisync $version" "$commit"
  if [[ -z "${UNSIGNED:-}" ]] && ! grep -q -E '^-----BEGIN (PGP|SSH) SIGNATURE-----$' <<<"$(git cat-file tag "v$version")"; then
    git tag -d "v$version" >/dev/null
    die "git made v$version without a signature: check user.signingkey and gpg.format"
  fi
  git push origin "v$version"
  echo "pushed v$version ($commit): https://github.com/teispace/teisync/actions/workflows/release.yml"
  echo "Once the workflow has finished: scripts/release.sh verify $version"
}

# Read-only checks that release $1 reached everyone it should, for after the release workflow has finished. Every
# check runs; the exit status is non-zero if one failed. Maven Central can take half an hour to show a release.
verify() {
  local version code fails=0 sha body token pending
  version="$("$repo/sdk/scripts/version.sh" "$1")"
  local api=https://api.github.com/repos/teispace/teisync
  local auth=()
  [[ -n "${GITHUB_TOKEN:-}" ]] && auth=(-H "Authorization: Bearer $GITHUB_TOKEN")
  body="$(mktemp)"

  ok() { echo "  ok    $*"; }
  bad() { echo "  FAIL  $*"; fails=$((fails + 1)); }
  # GET $1 into $body; prints the HTTP status.
  get() { curl -sS --retry 3 -o "$body" -w '%{http_code}' ${auth[@]+"${auth[@]}"} "$1" || true; }

  echo "verify: teisync $version"

  # The tag: annotated, and signed with a key GitHub knows for its tagger.
  code="$(get "$api/git/ref/tags/v$version")"
  if [[ "$code" != 200 ]]; then
    bad "tag v$version: GitHub answered $code"
  elif [[ "$(jq -r .object.type "$body")" != tag ]]; then
    bad "tag v$version is a lightweight tag, so it has no signature"
  else
    sha="$(jq -r .object.sha "$body")"
    code="$(get "$api/git/tags/$sha")"
    if [[ "$code" == 200 && "$(jq -r .verification.verified "$body")" == true ]]; then
      ok "tag v$version is signed ($(jq -r .verification.reason "$body"))"
    else
      bad "tag v$version: signature not verified by GitHub ($(jq -r '.verification.reason // "no answer"' "$body" 2>/dev/null))"
    fi
  fi

  # The GitHub release and its files.
  code="$(get "$api/releases/tags/v$version")"
  if [[ "$code" != 200 ]]; then
    bad "GitHub release v$version: GitHub answered $code"
  else
    if [[ "$(jq -r .draft "$body")" == false ]]; then
      ok "GitHub release v$version is published"
    else
      bad "GitHub release v$version is still a draft"
    fi
    [[ "$(jq -r .prerelease "$body")" == "$([[ "$version" == *-* ]] && echo true || echo false)" ]] ||
      bad "GitHub release v$version: pre-release is $(jq -r .prerelease "$body")"
    local file
    for file in SHA256SUMS SHA256SUMS.sigstore.json \
      "teisync-server-$version-linux-amd64.tar.gz" "teisync-server-$version-linux-arm64.tar.gz" \
      "CTeisync-$version.xcframework.zip" "teisync-$version-maven.zip" "teisync-server-$version.cdx.json"; do
      if jq -e --arg f "$file" 'any(.assets[]; .name == $f)' "$body" >/dev/null; then
        ok "release file $file"
      else
        bad "release file $file is missing"
      fi
    done
  fi

  # crates.io: every published crate at this version.
  if pending="$(unpublished "$version")"; then
    if [[ -z "$pending" ]]; then
      ok "crates.io has every published crate at $version"
    else
      bad "crates.io lacks $version of: $(paste -s -d ' ' - <<<"$pending")"
    fi
  else
    bad "crates.io: couldn't read the index"
  fi

  # GHCR: the image, pulled anonymously as anyone would.
  code="$(get "https://ghcr.io/token?scope=repository:teispace/teisync-server:pull")"
  token="$(jq -r '.token // empty' "$body" 2>/dev/null || true)"
  if [[ "$code" != 200 || -z "$token" ]]; then
    bad "ghcr.io/teispace/teisync-server: no anonymous pull token ($code): is the package public?"
  else
    code="$(curl -sS -o /dev/null -w '%{http_code}' -I -H "Authorization: Bearer $token" \
      -H 'Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json' \
      "https://ghcr.io/v2/teispace/teisync-server/manifests/$version" || true)"
    if [[ "$code" == 200 ]]; then
      ok "ghcr.io/teispace/teisync-server:$version"
    else
      bad "ghcr.io/teispace/teisync-server:$version: the registry answered $code"
    fi
  fi

  # Maven Central: the POM of com.teispace:teisync.
  code="$(curl -sS -o /dev/null -w '%{http_code}' -I \
    "https://repo1.maven.org/maven2/com/teispace/teisync/$version/teisync-$version.pom" || true)"
  if [[ "$code" == 200 ]]; then
    ok "Maven Central com.teispace:teisync:$version"
  else
    bad "Maven Central com.teispace:teisync:$version: answered $code (pressed Publish in the portal? it can take 30 minutes)"
  fi

  # SwiftPM: the tag in teispace/teisync-swift.
  # No credential prompt: a repository that doesn't exist (yet) asks for one over https.
  if [[ -n "$(GIT_TERMINAL_PROMPT=0 git ls-remote --tags https://github.com/teispace/teisync-swift "refs/tags/v$version" 2>/dev/null)" ]]; then
    ok "teispace/teisync-swift has v$version"
  else
    bad "teispace/teisync-swift has no v$version"
  fi

  rm -f "$body"
  echo "verify: $fails failed. Signatures and provenance: the release notes, or docs/supply-chain.md"
  ((fails == 0))
}

case "${1:-}" in
  check) check ;;
  semver) [[ $# -le 2 ]] || die "usage: scripts/release.sh semver [<version>]"; semver "${2:-}" HEAD ;;
  verify) [[ $# -eq 2 ]] || die "usage: scripts/release.sh verify <version>"; verify "$2" ;;
  published) published ;;
  unpublished) [[ $# -le 2 ]] || die "usage: scripts/release.sh unpublished [<version>]"; unpublished "${2:-}" ;;
  prepare) [[ $# -eq 2 ]] || die "usage: scripts/release.sh prepare <version>"; prepare "$2" ;;
  tag) [[ $# -eq 2 ]] || die "usage: scripts/release.sh tag <version>"; tag "$2" ;;
  *) sed -n '2,15p' "$0" >&2; exit 2 ;;
esac
