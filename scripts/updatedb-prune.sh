#!/usr/bin/env bash
# Keeps the directories of Osixia Atoll out of the index of the files that
# plocate or mlocate builds as root (PRUNEPATHS of updatedb.conf): the
# names of the files of an open vault would land in it, and walking a vault
# suspended while the computer is locked would wait until it is unlocked
# (ARCHITECTURE.md 2.1). Only the paths missing are added, the rest of the
# file left as it is; those added are noted in RECORD, and only those are
# taken away at the uninstallation.
# Usage: updatedb-prune.sh add|remove [CONF] [RECORD]
set -euo pipefail
action=${1:-}
conf=${2:-/etc/updatedb.conf}
record=${3:-/var/lib/osixia-atoll/agent/updatedb-pruned}
paths=(/var/lib/osixia-atoll /run/osixia-atoll)
[[ $action == add || $action == remove ]] || { echo "Usage: updatedb-prune.sh add|remove [CONF] [RECORD]" >&2; exit 2; }
# No indexer installed: nothing to keep out.
[[ -f $conf && ! -L $conf ]] || exit 0

# The last PRUNEPATHS line, the one that applies: its number, and its value
# when written between double quotes, the form the distributions use.
line=$(grep -n '^[[:space:]]*PRUNEPATHS[[:space:]]*=' "$conf" | tail -n 1 | cut -d: -f1) || true
value=
if [[ -n $line ]]; then
	text=$(sed -n "${line}p" "$conf")
	pattern='^[[:space:]]*PRUNEPATHS[[:space:]]*=[[:space:]]*"([^"]*)"[[:space:]]*$'
	if [[ ! $text =~ $pattern ]]; then
		echo "PRUNEPATHS of $conf is not in a form this script changes: left as it is." >&2
		exit 0
	fi
	value=${BASH_REMATCH[1]}
fi

# write puts PRUNEPATHS="$1" in place of the line that applies, or at the
# end without one, or removes that line when $2 is "drop"; the rest stays.
write() {
	local tmp
	tmp=$(mktemp "$conf.XXXXXX")
	if [[ ${2:-} == drop ]]; then
		awk -v n="$line" 'NR != n' "$conf" >"$tmp"
	elif [[ -n $line ]]; then
		PRUNE_VALUE=$1 awk -v n="$line" 'NR == n { print "PRUNEPATHS=\"" ENVIRON["PRUNE_VALUE"] "\""; next } { print }' "$conf" >"$tmp"
	else
		{ cat "$conf"; printf 'PRUNEPATHS="%s"\n' "$1"; } >"$tmp"
	fi
	chmod --reference="$conf" "$tmp"
	chown --reference="$conf" "$tmp" 2>/dev/null || true
	mv -f "$tmp" "$conf"
}

read -ra entries <<<"$value"
if [[ $action == add ]]; then
	added=()
	for path in "${paths[@]}"; do
		[[ " ${entries[*]} " == *" $path "* ]] && continue
		entries+=("$path")
		added+=("$path")
	done
	((${#added[@]})) || exit 0
	install -d -m 0700 "$(dirname "$record")"
	# A line made here is taken away with its paths.
	[[ -n $line ]] || echo "#line" >>"$record"
	printf '%s\n' "${added[@]}" >>"$record"
	write "${entries[*]}"
	exit 0
fi

[[ -f $record ]] || exit 0
mapfile -t noted <"$record"
kept=()
for entry in "${entries[@]}"; do
	[[ " ${noted[*]} " == *" $entry "* ]] || kept+=("$entry")
done
if [[ -n $line ]]; then
	if ((${#kept[@]} == 0)) && [[ " ${noted[*]} " == *" #line "* ]]; then
		write "" drop
	elif ((${#kept[@]} != ${#entries[@]})); then
		write "${kept[*]}"
	fi
fi
rm -f "$record"
