#!/usr/bin/env bash
# Signs com.teispace:teisync:<version> from a Maven repository that scripts/release.sh made and uploads it to the
# Maven Central Portal as a USER_MANAGED deployment: the portal validates it, and a person presses Publish there.
# The release workflow runs it on a tag (.github/workflows/release.yml, `publish-maven`).
#
#   CENTRAL_USERNAME=… CENTRAL_PASSWORD=… GPG_KEY="$(cat key.asc)" GPG_PASSPHRASE=… \
#     sdk/kotlin/scripts/publish-central.sh dist/kotlin/repo 0.2.0
#   DRY_RUN=1 GPG_KEY=… sdk/kotlin/scripts/publish-central.sh dist/kotlin/repo 0.2.0   # sign and bundle, no upload
#
# The username and password are a Central Portal user token (central.sonatype.com → Account → Generate User Token),
# not the account's login. Central requires a PGP signature (.asc) on every file; the checksums are already there.
set -euo pipefail

repo="$(cd "$1" && pwd)"
version="$2"
dir="com/teispace/teisync/$version"
: "${GPG_KEY:?}"
[[ -n "${DRY_RUN:-}" ]] || : "${CENTRAL_USERNAME:?}" "${CENTRAL_PASSWORD:?}"
[[ -d "$repo/$dir" ]] || { echo "no $dir in $repo" >&2; exit 1; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
export GNUPGHOME="$work/gnupg"
mkdir -m 0700 "$GNUPGHOME"
gpg --batch --quiet --import <<<"$GPG_KEY"

cp -R "$repo/." "$work/repo"
cd "$work/repo"
for f in "$dir"/*; do
  case "$f" in
    *.md5 | *.sha1 | *.sha256 | *.sha512 | *.asc) ;;
    *) gpg --batch --yes --quiet --pinentry-mode loopback --passphrase-fd 0 --armor --detach-sign "$f" \
         <<<"${GPG_PASSPHRASE:-}" ;;
  esac
done
# Only the version's directory: Central builds maven-metadata.xml itself.
zip -qr "$work/bundle.zip" "$dir"
unzip -l "$work/bundle.zip"
for f in "$dir"/*.asc; do
  gpg --batch --quiet --verify "$f" "${f%.asc}"
done
if [[ -n "${DRY_RUN:-}" ]]; then
  echo "dry run: signed and bundled, not uploaded"
  exit 0
fi

auth="Authorization: Bearer $(printf '%s:%s' "$CENTRAL_USERNAME" "$CENTRAL_PASSWORD" | base64 | tr -d '\n')"
api="https://central.sonatype.com/api/v1/publisher"
id="$(curl -sS --fail-with-body -H "$auth" -F "bundle=@$work/bundle.zip" \
  "$api/upload?name=teisync-$version&publishingType=USER_MANAGED")"
echo "deployment $id"

# Wait for the portal's validation: VALIDATED means ready to publish by hand; FAILED lists what's wrong.
for _ in $(seq 60); do
  status="$(curl -sS --fail-with-body -X POST -H "$auth" "$api/status?id=$id")"
  state="$(jq -r .deploymentState <<<"$status")"
  case "$state" in
    VALIDATED | PUBLISHING | PUBLISHED)
      echo "deployment $id is $state: publish it at https://central.sonatype.com/publishing/deployments"
      exit 0 ;;
    FAILED)
      jq . <<<"$status" >&2
      exit 1 ;;
  esac
  sleep 10
done
echo "deployment $id still $state after ten minutes" >&2
exit 1
