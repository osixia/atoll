#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Stand in for the guest's dpkg database, including a removed package.
dpkg-query() {
	printf '%s\n' 'installed cage:amd64 1.0-1' 'config-files obsolete 1' \
		'installed firefox-esr:amd64 120.0~deb13u1' 'installed libx:amd64 2:1.0+1' "${extra:-not-installed unused }"
}
export -f dpkg-query
capture() {
	echo 'unrelated console output'
	bash scripts/portal-versions.sh emit | sed 's/$/\r/'
}
check() { bash scripts/portal-versions.sh read "$work/log" "$work/VERSIONS"; }
reject() {
	if check; then echo "Unexpectedly accepted $1" >&2; exit 1; fi
}
capture >"$work/log"
check
printf '%s\n' 'cage:amd64 1.0-1' 'firefox-esr:amd64 120.0~deb13u1' 'libx:amd64 2:1.0+1' | cmp - "$work/VERSIONS"
echo disk >"$work/portal.qcow2"
(cd "$work" && sha256sum portal.qcow2 VERSIONS >SHA256SUMS)
bash scripts/portal-versions.sh check "$work"
echo changed >"$work/portal.qcow2"
if bash scripts/portal-versions.sh check "$work" >/dev/null; then exit 1; fi
sed -i '/^cage:/d' "$work/VERSIONS"
(cd "$work" && sha256sum portal.qcow2 VERSIONS >SHA256SUMS)
if bash scripts/portal-versions.sh check "$work" 2>/dev/null; then exit 1; fi
sed -i '/libx/d' "$work/log"
reject 'truncated inventory'
capture | sed '/atoll-inventory/d' >"$work/log"
reject 'missing checksum'
export extra='installed ../other 1'
capture >"$work/log"
reject 'invalid package name with a matching checksum'
extra='installed cage:amd64 1.0-1'
capture >"$work/log"
reject 'duplicate package'
