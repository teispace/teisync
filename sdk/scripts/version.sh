#!/usr/bin/env bash
# Prints the SDK release version: $1 when given, else the workspace version in Cargo.toml. Refuses anything that
# isn't semver (MAJOR.MINOR.PATCH with an optional -prerelease), so a typo can't become a published version.
#
#   sdk/scripts/version.sh          # 0.1.0
#   sdk/scripts/version.sh 0.2.0-rc.1
set -euo pipefail

repo="$(cd "$(dirname "$0")/../.." && pwd)"
version="${1:-}"
if [[ -z "$version" ]]; then
  version="$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"$/\1/p' "$repo/Cargo.toml")"
fi
if ! [[ "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$ ]]; then
  echo "not a release version: '$version' (want MAJOR.MINOR.PATCH[-pre])" >&2
  exit 1
fi
echo "$version"
