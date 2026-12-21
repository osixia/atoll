#!/usr/bin/env bash
# Builds the Debian packages of Osixia Atoll (ARCHITECTURE.md 13.3) from what
# make build leaves in bin/, into bin/deb, by debhelper (debian/). With
# package names, only those; without, all those whose files are in bin/.
# Never run as root: the packages need none (Rules-Requires-Root: no).
#
# The version follows scripts/version.sh, with ~dev and the time of the
# build in place of -dev, so that each build of development is newer than
# the one before and older than the release: apt installs it.
set -euo pipefail
cd "$(dirname "$0")/.."
((EUID != 0)) || { echo "Build the packages without sudo." >&2; exit 1; }
command -v dh >/dev/null || { echo "Missing debhelper: run make deps first." >&2; exit 1; }

version=$(bash scripts/version.sh)
# The version the packages need of each other (debian/rules): this one, or in
# development the lowest of its base, below every ~dev build of it.
export OSIXIA_MINIMUM=$version
if [[ $version == *-dev* ]]; then
	OSIXIA_MINIMUM=${version%%-dev*}~dev
	version=${version/-dev/\~dev$(date -u +%Y%m%d%H%M%S)}
fi

# The packages of debian/control whose files are all in bin/; one without
# files (osixia-atoll-desktop, osixia-atoll-station) always.
available() {
	local package=$1 line source
	[[ -f debian/$package.install ]] || return 0
	while read -r line; do
		[[ -z $line || $line == \#* ]] && continue
		source=${line%% *}
		[[ $source == bin/* ]] || continue
		[[ -e $source ]] || return 1
	done <"debian/$package.install"
}

mapfile -t all < <(sed -n 's/^Package: //p' debian/control)
if (($# > 0)); then
	packages=("$@")
else
	packages=()
	for package in "${all[@]}"; do
		if available "$package"; then
			packages+=("$package")
		else
			echo "== $package : fichiers absents de bin/, paquet non construit"
		fi
	done
fi
((${#packages[@]} > 0)) || { echo "No package to build." >&2; exit 1; }
for package in "${packages[@]}"; do
	[[ " ${all[*]} " == *" $package "* ]] || { echo "Unknown package: $package" >&2; exit 1; }
	available "$package" || { echo "$package: files missing in bin/ (make build)." >&2; exit 1; }
done

# debian/changelog only carries the version: it is written at each build,
# and ignored by Git.
cat >debian/changelog <<EOF
osixia-atoll ($version) unstable; urgency=medium

  * Built from this tree (scripts/packages.sh).

 -- Osixia Atoll <atoll@osixia.net>  $(date -R)
EOF

mkdir -p bin/deb
options=()
for package in "${packages[@]}"; do
	options+=("-p$package")
	rm -f bin/deb/"${package}"_*.deb
	rm -f bin/deb/"${package}"_*.deb.cdx.json
done
DEB_RULES_REQUIRES_ROOT=no DH_OPTIONS="${options[*]}" debian/rules clean >/dev/null
DEB_RULES_REQUIRES_ROOT=no DH_OPTIONS="${options[*]}" debian/rules binary
if [[ ${RELEASE:-} == 1 ]]; then
	for package in "${packages[@]}"; do
		files=(bin/deb/"${package}"_*.deb)
		((${#files[@]} == 1)) && [[ -f ${files[0]} ]] || exit 1
		# Publish the exact inventory shipped in this package.
		dpkg-deb --fsys-tarfile "${files[0]}" | tar -xOf - "./usr/share/doc/$package/sbom.cdx.json" >"${files[0]}.cdx.json"
		test -s "${files[0]}.cdx.json"
	done
fi
DEB_RULES_REQUIRES_ROOT=no DH_OPTIONS="${options[*]}" debian/rules clean >/dev/null
echo "== Paquets $version dans bin/deb :"
for package in "${packages[@]}"; do
	ls bin/deb/"${package}"_*.deb
done
