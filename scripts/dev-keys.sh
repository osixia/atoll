#!/usr/bin/env bash
# Makes the keys of this development computer, once (ARCHITECTURE.md 12.9),
# by osixia-atoll-islet keygen, in .osixia-atoll-dev-signing (folder 0700
# ignored by Git, secrets 0600), each with its public part beside it (.pub):
# publisher.key, of the publisher osixia-dev, which signs the islets of make
# dev-islets, publisher.pub given by the Makefile to the builds;
# guest-update.key, which signs the updates of the guest service
# (osixia-atoll-guest-packages). Never with RELEASE=1.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ "${RELEASE:-}" != 1 ]] || { echo "No key of development in a release." >&2; exit 1; }
dir=.osixia-atoll-dev-signing
keygen() { "${OSIXIA_ATOLL_DEV_GO:-go}" run -tags headless ./ui/cmd/osixia-atoll-islet keygen "$1"; }
install -d -m 0700 "$dir"

# A key made before keygen: 64 raw bytes, which osixia-atoll-guest-packages reads no
# more. A new one blocks the updates of the islets that pinned the old one
# until they are built again.
guest="$dir/guest-update.key"
if [[ -e "$guest" ]] && ! grep -qxE '[0-9a-f]{64}' "$guest" 2>/dev/null; then
	echo "$guest is in the old format: remove it to make a new key, then build the islets again." >&2
	exit 1
fi
if [[ ! -e "$guest" ]]; then
	keygen "$guest" >/dev/null
	echo "Key of the guest updates made." >&2
fi

[[ -s "$dir/publisher.pub" && -s "$dir/publisher.key" ]] && exit 0
[[ ! -e "$dir/publisher.key" ]] || { echo "$dir/publisher.key without its public part: remove it to make a new key." >&2; exit 1; }
public="$(keygen "$dir/publisher.key")"
[[ "$public" =~ ^[0-9a-f]{64}$ ]] || { rm -f "$dir/publisher.key" "$dir/publisher.pub"; echo "Unexpected public key." >&2; exit 1; }
echo "Key of osixia-dev made: $public" >&2
