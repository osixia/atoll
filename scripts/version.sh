#!/usr/bin/env bash
# Prints the version of the binaries and images built from this tree: that
# of VERSION, followed by -dev and the revision, with .modified if the tree
# holds uncommitted changes; VERSION alone with RELEASE=1, refused on a
# modified tree.
set -euo pipefail
cd "$(dirname "$0")/.."
version="$(tr -d '[:space:]' <VERSION)"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "VERSION: x.y.z expected, not $version." >&2; exit 1; }
revision="$(git rev-parse --short=12 HEAD 2>/dev/null || true)"
modified=""
[[ -n "$revision" && -n "$(git status --porcelain --untracked-files=no 2>/dev/null)" ]] && modified=.modified
if [[ "${RELEASE:-}" == 1 ]]; then
	[[ -n "$revision" && -z "$modified" ]] || { echo "A release is built from a committed tree only." >&2; exit 1; }
	echo "$version"
elif [[ -n "$revision" ]]; then
	echo "$version-dev+$revision$modified"
else
	echo "$version-dev"
fi
