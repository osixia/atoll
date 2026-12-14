#!/usr/bin/env bash
# Builds the islets of development from their recipes (ARCHITECTURE.md
# 12.9) into the folder of the files to add, a registry as any other
# (osixia-atoll-islet release -to), signed by the publisher osixia-dev of
# this computer (scripts/dev-keys.sh), with the guest service of bin/ (make
# build): « Ajouter → Depuis Osixia » proposes them as « Osixia
# Development ». Only the recipes that changed are built again, REBUILD
# those to build all the same (all, or recipes separated by commas). ISLETS
# is the folder of the recipes (by default islets/ next to this
# repository, else ~/Workspace/gitlab.osixia.net/atoll/islets).
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ -n ${ISLETS:-} ]]; then islets=$ISLETS
elif [[ -d ../islets ]]; then islets=$(cd ../islets && pwd)
else islets=$HOME/Workspace/gitlab.osixia.net/atoll/islets; fi
key=.osixia-atoll-dev-signing/publisher.key
tool=bin/osixia-atoll-islet
# In the space the session uses (ARCHITECTURE.md 6.0.1): the vault, or the
# space in clear while a move put off leaves it to serve. The interface hands
# its choice to the windows it starts once the space is open
# (personal.Settle): read there, the rule is not written twice. Without such
# a window (session starting, or none), its rule: the vault mounted, the
# only one of this account, and nothing left to move in the space in clear
# (spacemove.Pending).
person="" where=""
while read -r pid comm; do
	[[ $comm == osixia-atoll-ui ]] || continue
	env=$(tr '\0' '\n' <"/proc/$pid/environ" 2>/dev/null) || continue
	p=$(sed -n 's/^OSIXIA_ATOLL_PERSON=//p' <<<"$env")
	w=$(sed -n 's/^OSIXIA_ATOLL_SPACE=//p' <<<"$env")
	[[ $p =~ ^[0-9a-f]{16}$ && $w =~ ^(vault|clear)$ ]] && person=$p where=$w
done < <(ps -u "$(id -u)" -o pid=,comm= --sort=start_time)
if [[ -z $person ]]; then
	for d in /var/lib/osixia-atoll/spaces/*/; do
		[[ -O $d && $(basename "$d") =~ ^[0-9a-f]{16}$ ]] && mountpoint -q "$d" && person=$(basename "$d") where=vault
	done
	if [[ -n $person ]]; then
		for f in /var/lib/osixia-atoll/people/"$(id -u)"/"$person"/{*,.[!.]*,..?*}; do
			[[ -e $f || -L $f ]] || continue
			case $(basename "$f") in .osixia-atoll-agent | lost+found) ;; *) where=clear ;; esac
		done
	else
		for d in /var/lib/osixia-atoll/people/"$(id -u)"/*/; do
			[[ -O $d && $(basename "$d") =~ ^[0-9a-f]{16}$ ]] && person=$(basename "$d") where=clear
		done
	fi
fi
case $where in
vault) out=/var/lib/osixia-atoll/spaces/$person/incoming ;;
clear) out=/var/lib/osixia-atoll/people/$(id -u)/$person/incoming ;;
*) out=/var/lib/osixia-atoll/people/$(id -u)/space/incoming ;;
esac
work="${XDG_CACHE_HOME:-$HOME/.cache}/osixia-atoll-dev-islets"
[[ -d "$islets" ]] || { echo "No recipes in $islets: give ISLETS=folder." >&2; exit 1; }
[[ -x "$tool" && -s "$key" ]] || { echo "Run make build first." >&2; exit 1; }
[[ -O "${out%/incoming}" ]] || { echo "No space of yours in ${out%/incoming}: start the Osixia Atoll session first." >&2; exit 1; }

# The image a base starts from, and the two discs of Windows, fetched here: on an Atoll station, the tool
# fetches only through the browser of Atoll. It checks the image against the
# fingerprint of the recipe all the same, and removes one that does not match.
images="${XDG_DATA_HOME:-$HOME/.local/share}/osixia-atoll-islets/images"
# fetch_image RECIPE SOURCE EXT: the source (source, drivers) of the recipe,
# under the name the tool looks for, its fingerprint and EXT (.qcow2 for the
# cloud image of a Linux base, .iso for the two discs of Windows).
fetch_image() {
	local recipe="$1" source="$2" ext="$3" block url sum check
	block="$(tr -d '\n' < "$recipe" | sed -nE 's/.*"'"$source"'"[[:space:]]*:[[:space:]]*\{([^}]*)\}.*/\1/p')"
	[[ -n "$block" ]] || return 0
	url="$(grep -Eo '"url"[[:space:]]*:[[:space:]]*"https://[^"]+"' <<<"$block" | head -1 | sed -E 's/.*"(https:[^"]+)"/\1/')" || true
	sum="$(grep -Eo '"sha512"[[:space:]]*:[[:space:]]*"[0-9a-f]{128}"' <<<"$block" | head -1 | grep -Eo '[0-9a-f]{128}')" && check=sha512sum ||
		{ sum="$(grep -Eo '"sha256"[[:space:]]*:[[:space:]]*"[0-9a-f]{64}"' <<<"$block" | head -1 | grep -Eo '[0-9a-f]{64}')" && check=sha256sum; } || true
	[[ -n "$url" && -n "$sum" && ! -s "$images/$sum$ext" ]] || return 0
	install -d -m 0700 "$images"
	echo "Fetching $url" >&2
	curl --fail --location --proto '=https' --tlsv1.2 --continue-at - -o "$images/$sum$ext.part" "$url"
	echo "$sum  $images/$sum$ext.part" | "$check" --check --quiet ||
		{ rm -f "$images/$sum$ext.part"; echo "$url does not match the fingerprint of $recipe." >&2; exit 1; }
	mv "$images/$sum$ext.part" "$images/$sum$ext"
}

install -d -m 0700 "$out" "$work"
for recipe in "$islets"/*/islet.json; do
	if grep -Eq '"system"[[:space:]]*:[[:space:]]*"windows"' "$recipe"; then
		fetch_image "$recipe" source .iso
		fetch_image "$recipe" drivers .iso
	else
		fetch_image "$recipe" source .qcow2
	fi
done
# The working copies of the tool, from a build cut short: each build starts
# again from its recipe.
for recipe in "$islets"/*/islet.json; do
	"$tool" delete "$(basename "$(dirname "$recipe")")" 2>/dev/null || true
done
"$tool" release "$islets" -to "$out" -out "$work" -publisher osixia-dev -name "Osixia Development" -key "$key" -rebuild "${REBUILD:-}"
echo "Ready in « Ajouter → Depuis Osixia », after make dev if the key of osixia-dev is new to osixia-atoll-agent." >&2
