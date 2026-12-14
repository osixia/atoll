#!/usr/bin/env bash
# Installs the voice of the screen reader (ARCHITECTURE.md 10.8): Pocket TTS and
# its French voice, as atoll/pocket-tts publishes them, in
# /usr/local/libexec/osixia-atoll/pocket-tts, owned by root. Called by
# install-deps.sh; does nothing when this version is already there.
#
#   scripts/install-pocket-tts.sh [ARCHIVE]
#
# With no argument, use the pinned published archive or the pinned local
# build before publication. An explicit ARCHIVE is a developer override.
set -euo pipefail

version=4.0.1-1
name=osixia-atoll-pocket-tts-$version
url=https://gitlab.osixia.net/api/v4/projects/atoll%2Fpocket-tts/packages/generic/pocket-tts/$version/$name-linux-x86_64.tar.gz
# Filled once atoll/pocket-tts has published this version.
sha256=
local_sha256=bae0af806bba86d6244e40311a4e1f0f18e439b714e999e355c607fcff0d9118
target=/usr/local/libexec/osixia-atoll/pocket-tts

if [[ $(cat "$target/VERSION" 2>/dev/null) == "$version" && $# == 0 ]]; then
	echo "The voice of the screen reader is installed ($version)."
	exit 0
fi
[[ $(uname -m) == x86_64 ]] || { echo "No voice for $(uname -m): the screen reader stays silent." >&2; exit 0; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
archive=$work/$name.tar.gz
if (($#)); then
	cp -- "$1" "$archive"
	echo "Local archive, not checked: $(sha256sum "$archive" | cut -d' ' -f1)"
elif [[ -n $sha256 ]]; then
	curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
		--tlsv1.2 --output "$archive" "$url"
	echo "$sha256  $archive" | sha256sum --check --quiet --strict
else
	filename=$name-linux-x86_64.tar.gz
	local_build=$(dirname "$0")/../../pocket-tts/dist/$filename
	if [[ ! -s $local_build ]]; then
		local_build=$HOME/Workspace/gitlab.osixia.net/atoll/pocket-tts/dist/$filename
	fi
	if [[ ! -s $local_build ]]; then
		echo "atoll/pocket-tts $version is not published yet and no local build was found." >&2
		exit 0
	fi
	cp -- "$local_build" "$archive"
	echo "$local_sha256  $archive" | sha256sum --check --quiet --strict
fi

# One directory, named after the version: nothing else is extracted.
tar -xzf "$archive" -C "$work" --no-same-owner --no-same-permissions "$name/"
[[ -x $work/$name/pocket-tts ]] || { echo "The archive holds no pocket-tts executable." >&2; exit 1; }
echo "$version" >"$work/$name/VERSION"

echo "Installing the voice of the screen reader in $target"
sudo install -d -o root -g root -m 0755 "$(dirname "$target")"
sudo rm -rf "$target.new"
sudo cp -r "$work/$name" "$target.new"
sudo chown -R root:root "$target.new"
sudo chmod -R u=rwX,go=rX "$target.new"
sudo rm -rf "$target.old"
[[ ! -e $target ]] || sudo mv "$target" "$target.old"
sudo mv "$target.new" "$target"
sudo rm -rf "$target.old"
