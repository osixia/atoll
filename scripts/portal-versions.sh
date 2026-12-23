#!/usr/bin/env bash
# The last step of cloud-init sends the installed packages over the build
# console. The checksum catches interleaved messages and incomplete output.
set -euo pipefail
export LC_ALL=C

validate() {
	[[ -s $1 && $(stat -c %s "$1") -le 1048576 ]]
	if grep -aEvq '^[a-z0-9][a-z0-9+.-]+:[a-z0-9-]+ [0-9][a-zA-Z0-9+:~.-]*$' "$1"; then
		exit 1
	fi
	awk 'seen[$1]++ { exit 1 }' "$1"
	for package in cage firefox-esr; do
		grep -aq "^$package:" "$1" || { echo "Portal image lacks $package" >&2; exit 1; }
	done
}

case "${1:-}" in
emit)
	list=$(mktemp)
	trap 'rm -f "$list"' EXIT
	dpkg-query -W -f='${db:Status-Status} ${Package}:${Architecture} ${Version}\n' |
		sed -n 's/^installed //p' >"$list"
	echo
	sed 's/^/atoll-package /' "$list"
	echo "atoll-inventory $(sha256sum <"$list" | cut -d' ' -f1)"
	;;
read)
	log=$2
	# The VM does not choose file names. Only accept Debian package/version
	# pairs, bounded even if the build console contains binary output.
	[[ $(stat -c %s "$log") -le 67108864 ]]
	sed -n 's/^atoll-package //p' "$log" | tr -d '\r' | head -c 1048577 >"$3"
	validate "$3"
	sum=$(sed -n 's/^atoll-inventory //p' "$log" | tr -d '\r' | head -c 66)
	[[ $sum == "$(sha256sum <"$3" | cut -d' ' -f1)" ]]
	;;
check)
	cd "$2"
	validate VERSIONS
	sha256sum portal.qcow2 VERSIONS | cmp - SHA256SUMS
	;;
*) exit 2 ;;
esac
