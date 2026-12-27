# Steps shared by the images of the system VMs (ARCHITECTURE.md 11.6),
# sourced by the system VM build scripts. Everything comes from a tree of
# Debian forky, the distribution of our ISO, made apart by mmdebstrap
# without root (sysvm_tree): its kernel, its modules, the tools, their
# libraries, the firmware and the configuration they need, never a file of
# the computer that builds, so that an image does not depend on it. The
# init of the image is the agent of the VM.

# The packages of the tree, for all the system VMs; a build script asks for
# its own among them (sysvm_packages).
SYSVM_PACKAGES=(
	# USB VM
	usbredirect alsa-utils
	# network VM
	network-manager wpasupplicant dbus-daemon iproute2 nftables openssl-provider-legacy tayga-core ca-certificates wireless-regdb pkcs11-provider p11-kit-modules
	# VPN VM
	wireguard-tools strongswan-charon strongswan-libcharon libstrongswan strongswan-swanctl libcharon-extra-plugins libcharon-extauth-plugins
	# Bluetooth VM
	bluez bluez-alsa-utils libasound2-plugin-bluez
	# conversion VM of the sends made safe: poppler opens the PDF, fontconfig
	# and DejaVu stand for the fonts a PDF does not carry; LibreOffice without
	# interface turns the office documents into PDF, Liberation, Carlito and
	# Caladea standing for the fonts of Office with the same widths
	poppler-utils fontconfig-config fonts-dejavu-core
	libreoffice-core-nogui libreoffice-writer-nogui libreoffice-calc-nogui libreoffice-impress-nogui
	fonts-liberation fonts-crosextra-carlito fonts-crosextra-caladea
	# VM of the captive portals: Firefox in the cage kiosk, seatd which opens
	# its screen and inputs, the keyboard layouts, the pointer, French; e2fsprogs for
	# the disk of the downloads of the browser of islet creation
	cage seatd xkb-data firefox-esr firefox-esr-l10n-fr adwaita-icon-theme dbus-session-bus-common tzdata e2fsprogs
	shared-mime-info locales
	# the firmware of the network cards and Bluetooth adapters
	firmware-iwlwifi firmware-realtek firmware-atheros firmware-mediatek firmware-misc-nonfree
)
SYSVM_SUITE=forky
SYSVM_MIRROR=${SYSVM_MIRROR:-http://deb.debian.org/debian}
# The tree, made again when its packages change, after a week (the
# corrections of Debian), or with SYSVM_REFRESH=1.
sysvm_cache=bin/.sysvm-root
SYSVM_TREE=$sysvm_cache/tree

# sysvm_fresh tells a tree made of the packages wanted, less than a week ago.
sysvm_fresh() {
	local stamp=$sysvm_cache/stamp
	[[ -f "$stamp" && "$(cat "$stamp")" == "$SYSVM_SUITE $SYSVM_MIRROR ${SYSVM_PACKAGES[*]}" && -n "$(find "$stamp" -mtime -7)" ]]
}

# sysvm_hold makes the tree when needed and keeps it from being made again
# until sysvm_release or the end of the shell: images are built beside one
# another, and beside make dev. A shared lock is held while the tree is read,
# an exclusive one alone to make it again; the shared lock is let go before
# asking the exclusive one, so that two builds that both find the tree stale
# do not wait for each other, and the stamp is checked again under each.
# SYSVM_HELD, exported, tells the build scripts this shell runs that the
# tree is held for them: they keep its lock, inherited, and take no other.
sysvm_hold() {
	local refresh=${SYSVM_REFRESH:-}
	mkdir -p bin
	exec {sysvm_lock}>"$sysvm_cache.lock"
	while :; do
		flock -s "$sysvm_lock" || exit 1
		if [[ -z $refresh ]] && sysvm_fresh; then
			export SYSVM_HELD=1
			return
		fi
		flock -u "$sysvm_lock"
		flock -x "$sysvm_lock" || exit 1
		if [[ -n $refresh ]] || ! sysvm_fresh; then
			sysvm_tree
		fi
		# Made once for a refresh; another build may make it again before the
		# shared lock is back, the loop checks it then.
		refresh=
	done
}

# sysvm_release lets the tree be made again.
sysvm_release() {
	exec {sysvm_lock}>&-
	unset SYSVM_HELD
}

# sysvm_tree makes the tree, under the exclusive lock of sysvm_hold: the
# packages installed, and the package of the kernel of linux-image-amd64
# downloaded beside them, not installed (its initramfs is of no use).
# Unprivileged: mmdebstrap writes a tar, unpacked here without its devices
# nor owners.
sysvm_tree() (
	local wanted="$SYSVM_SUITE $SYSVM_MIRROR ${SYSVM_PACKAGES[*]}" stamp=$sysvm_cache/stamp
	for tool in mmdebstrap tar dpkg-deb dpkg-query; do
		command -v "$tool" >/dev/null || { echo "Missing $tool: run make deps first." >&2; exit 1; }
	done
	# SYSVM_KEYRING gives another keyring of the Debian archive, where the
	# distribution one is too old for forky (Ubuntu).
	local keyring=${SYSVM_KEYRING:-/usr/share/keyrings/debian-archive-keyring.gpg}
	[[ -f $keyring ]] || { echo "Missing the Debian archive keyring $keyring: run make deps first, or give SYSVM_KEYRING." >&2; exit 1; }
	echo "Debian $SYSVM_SUITE tree of the system VMs in $SYSVM_TREE…"
	rm -rf "$sysvm_cache"
	mkdir -p "$SYSVM_TREE"
	local packages
	packages=$(IFS=,; echo "${SYSVM_PACKAGES[*]}")
	# The kernel, downloaded in the tree: the package linux-image-amd64 points
	# at, and those it is made of in forky (the kernel, its modules and their
	# lists).
	cat >"$sysvm_cache/kernel.sh" <<'EOS'
set -e
mkdir -p /kernel
cd /kernel
image=$(apt-cache depends linux-image-amd64 | sed -n 's/^ *Depends: \(linux-image-[0-9].*\)/\1/p' | head -1)
release=${image#linux-image-}
apt-get download -q "$image"
for part in linux-base linux-binary linux-modules; do
	if apt-cache show "$part-$release" >/dev/null 2>&1; then apt-get download -q "$part-$release"; fi
done
EOS
	mmdebstrap --mode=unshare --variant=apt --components=main,non-free-firmware \
		--keyring="$keyring" --include="$packages" \
		--customize-hook="copy-in $sysvm_cache/kernel.sh /tmp" --customize-hook='chroot "$1" sh /tmp/kernel.sh' \
		"$SYSVM_SUITE" - "$SYSVM_MIRROR" 2>"$sysvm_cache/mmdebstrap.log" |
		tar -x -C "$SYSVM_TREE" --exclude=./dev --no-same-owner --no-same-permissions --delay-directory-restore ||
		{ echo "The tree of the system VMs could not be made: $sysvm_cache/mmdebstrap.log" >&2; exit 1; }
	local kernel=("$SYSVM_TREE"/kernel/linux-image-*.deb)
	[[ -f "${kernel[0]}" ]] || { echo "No kernel in the tree: $sysvm_cache/mmdebstrap.log" >&2; exit 1; }
	# What the tree is made of: the images record it, make dev compares it.
	{
		echo "linux $(dpkg-deb -f "${kernel[0]}" Package) $(dpkg-deb -f "${kernel[0]}" Version)"
		dpkg-query --admindir="$SYSVM_TREE/var/lib/dpkg" -W -f '${Package} ${Version}\n'
	} >"$sysvm_cache/packages"
	echo "$wanted" >"$stamp"
)

# sysvm_begin OUT AGENT makes the tree when needed and holds it until the
# end of the build (sysvm_hold), unpacks its kernel and modules, and starts
# the image in $image with AGENT, a Go package, as its init.
sysvm_begin() {
	# Debian user sessions may omit the directory of depmod and modprobe.
	PATH="$PATH:/usr/sbin"
	out=$1
	for tool in depmod modprobe cpio zstd go; do
		command -v "$tool" >/dev/null || { echo "Missing $tool." >&2; exit 1; }
	done
	if [[ -n ${SYSVM_HELD:-} ]]; then
		[[ -f $sysvm_cache/stamp ]] || { echo "No tree of the system VMs: $SYSVM_TREE." >&2; exit 1; }
	else
		sysvm_hold
	fi
	root=$PWD/$SYSVM_TREE
	mkdir -p "$out"
	work="$(mktemp -d)"
	trap 'rm -rf "$work"' EXIT
	local kernel=("$root"/kernel/linux-image-*.deb)
	release=$(dpkg-deb -f "${kernel[0]}" Package)
	release=${release#linux-image-}
	mkdir -p "$work/root"
	for deb in "$root"/kernel/*.deb; do dpkg-deb -x "$deb" "$work/root"; done
	# The tools are those of the tree, read where the build scripts look.
	ln -s "$root" "$work/tools"
	# The firmware is copied with its links followed (cp -L): none may lead
	# outside the tree, but those the build scripts resolve (sysvm_resolve).
	local outside
	outside=$(cd "$root/lib/firmware" && find . -type l -lname '/*' ! -name 'regulatory.db*')
	[[ -z "$outside" ]] || { echo "Firmware links outside the tree: $outside" >&2; exit 1; }
	base="$work/root"
	[[ -d "$base/usr/lib/modules/$release" && ! -d "$base/lib/modules/$release" ]] && base="$work/root/usr"
	depmod -b "$base" "$release"
	image="$work/image"
	mkdir -p "$image"/{dev,proc,sys,lib/modules}
	# What the image is made of, for the assistance (sysvm.ReadVersions):
	# the version of the product, then each package and its version.
	local version
	version="$(bash scripts/version.sh)"
	versions="$work/VERSIONS"
	echo "osixia-atoll $version" >"$versions"
	: >"$work/taken"
	: >"$work/kernel-taken"
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X github.com/osixia/atoll/contracts/buildinfo.version=$version" -o "$image/init" "$2"
	# An empty root for unprivileged parsers, with the same static program.
	# cpio records the hard link once; no second executable in memory.
	mkdir -p "$image/worker"
	ln "$image/init" "$image/worker/init"
	# The packages of this repository the agent is made of, for
	# scripts/install-packages.sh to tell an image older than its code.
	go list -deps -f '{{if not .Standard}}{{.Dir}}{{end}}' "$2" | sed -n "s|^$PWD/||p" >"$out/sources"
	: >"$image/lib/modules/load"
}

# sysvm_resolve PATH gives the file of the tree a path of the tree leads to,
# its links followed in the tree: an absolute link, such as those of
# /etc/alternatives, would lead outside it.
sysvm_resolve() {
	local p=$1 t i
	for ((i = 0; i < 40; i++)); do
		[[ -L "$root$p" ]] || { echo "$p"; return; }
		t=$(readlink "$root$p")
		if [[ $t == /* ]]; then p=$t; else p=$(dirname "$p")/$t; fi
	done
	echo "Too many links: $1" >&2
	return 1
}

# The named packages are prerequisites. VERSIONS comes from the files
# actually taken, including dependencies outside this list.
sysvm_packages() {
	local p
	for p in "$@"; do
		[[ $(dpkg-query --admindir="$root/var/lib/dpkg" -W -f '${db:Status-Status}' "$p") == installed ]] ||
			{ echo "Missing package in the VM tree: $p" >&2; exit 1; }
	done
}

# dpkg's lists have one path per line. Reject ambiguous paths before
# converting the NUL-delimited input to that format.
sysvm_record() {
	awk -v RS='\0' '/\n/ || /^\.\.(\/|$)/ { print "Invalid VM file: " $0 >"/dev/stderr"; exit 1 }
		{ print "/" $0 }' >>"$work/taken"
}

# Record the actual bytes copied through a link (including merged /usr).
sysvm_tree_files() {
	(($#)) || return 0
	realpath -ze --relative-to="$root" -- "${@/#/$root}" | sysvm_record
}

sysvm_install() {
	local src
	src=$(sysvm_resolve "$2")
	sysvm_tree_files "$src"
	install -D -m "$1" "$root$src" "$3"
}

# A directory copied with its links preserved: the links themselves
# belong to a package, their targets need not be present in this image.
sysvm_directory() {
	(cd "$root" && find "${1#/}" ! -type d -print0) | sysvm_record || return 1
	cp -a "$root$1" "$2"
}

# Join all paths at once with dpkg's file lists, including configuration
# registered by ucf. Kernel packages are unpacked apart, not installed.
sysvm_inventory() {
	local deb pkg
	dpkg-query --admindir="$root/var/lib/dpkg" -W -f '${db:Status-Status} ${binary:Package} ${Package}:${Architecture} ${Version}\n' |
		awk '$1=="installed" { print $2, $3, $4 }' >"$work/packages"
	: >"$work/kernel-files"
	for deb in "$root"/kernel/*.deb; do
		pkg=$(dpkg-deb -W --showformat='${Package}:${Architecture} ${Version}' "$deb")
		# Use the paths only, not the digests.
		dpkg-deb --ctrl-tarfile "$deb" | tar -xO ./md5sums |
			awk -v pkg="$pkg" '{print pkg, substr($0,35)}' >>"$work/kernel-files"
	done
	awk '
		FILENAME==ARGV[1] { kernel[$0]=1; next }
		FILENAME==ARGV[2] { if ($3 in kernel) {print $1, $2; delete kernel[$3]} ; next }
		FILENAME==ARGV[3] { want[$0]=1; next }
		FILENAME==ARGV[4] { versions[$1]=$2 " " $3; next }
		FILENAME==ARGV[5] { if ($2 in want) owner[$2]=$1; next }
		($0 in want) {
			p=FILENAME; sub(/.*\//, "", p); sub(/\.list$/, "", p)
			owner[$0]=p
		}
		END {
			for (f in kernel) {print "Unowned kernel file: " f >"/dev/stderr"; bad=1}
			for (f in want) {
				if (!(owner[f] in versions)) {print "Unowned VM file: " f >"/dev/stderr"; bad=1}
				else print versions[owner[f]]
			}
			exit bad
		}' "$work/kernel-taken" "$work/kernel-files" "$work/taken" "$work/packages" "$root/var/lib/ucf/registry" "$root"/var/lib/dpkg/info/*.list |
		LC_ALL=C sort -u >>"$versions"
}

# sysvm_libs [DIR...] -- FILE... lists the libraries the files load, found
# in the tree by its own loader, never in the computer (its cache
# inhibited): their paths in the tree. DIR are more directories of the tree
# to look in. A library missing, or found outside the tree, stops the build.
sysvm_libs() {
	local dirs="$root/usr/lib/x86_64-linux-gnu:$root/usr/lib" file line
	while [[ $1 != -- ]]; do dirs="$root$1:$dirs"; shift; done
	shift
	for file in "$@"; do
		"$root/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2" --inhibit-cache --library-path "$dirs" --list "$file" ||
			{ echo "Libraries of $file not found." >&2; return 1; }
	done | while read -r line; do
		[[ $line == *"not found"* ]] && { echo "Missing library in the tree: $line" >&2; return 1; }
		set -- $line
		if [[ $2 == "=>" ]]; then line=$3; else line=$1; fi
		[[ $line == /* ]] || continue
		[[ $line == "$root"/* ]] || { echo "Library outside the tree: $line" >&2; return 1; }
		echo "${line#"$root"}"
	done
}

# sysvm_tools PATH... installs tools of the tree in the image, with the
# libraries they load and the loader.
sysvm_tools() {
	local tool lib
	for tool in "$@"; do
		sysvm_install 0755 "$tool" "$image$tool"
	done
	{
		echo /lib64/ld-linux-x86-64.so.2
		sysvm_libs -- "${@/#/$root}" || exit 1
	} | sort -u | while read -r lib; do
		# Executable, as in the tree: the kernel runs the loader of the tools.
		sysvm_install 0755 "$lib" "$image$lib"
	done
}

# sysvm_ipsec PLUGIN... installs strongSwan (ARCHITECTURE.md 9), from its
# packages of the tree: charon and swanctl, its libraries of /usr/lib/ipsec,
# the plugins named alone, and the libraries of the tree they load; and a
# strongswan.conf
# that loads those plugins and nothing else.
sysvm_ipsec() {
	local ipsec=/usr/lib/ipsec lib p
	sysvm_install 0755 "$ipsec/charon" "$image$ipsec/charon"
	sysvm_install 0755 "/usr/sbin/swanctl" "$image/usr/sbin/swanctl"
	for lib in "$work/tools$ipsec"/lib*.so.0.0.0; do
		sysvm_install 0755 "${lib#"$work/tools"}" "$image$ipsec/$(basename "$lib")"
		ln -sf "$(basename "$lib")" "$image$ipsec/$(basename "$lib" .0.0)"
	done
	for p in "$@"; do
		sysvm_install 0755 "$ipsec/plugins/libstrongswan-$p.so" "$image$ipsec/plugins/libstrongswan-$p.so"
	done
	{
		echo /lib64/ld-linux-x86-64.so.2
		local plugins=()
		for p in "$@"; do plugins+=("$root$ipsec/plugins/libstrongswan-$p.so"); done
		sysvm_libs "$ipsec" -- "$root$ipsec/charon" "$root/usr/sbin/swanctl" "$root$ipsec"/lib*.so.0.0.0 "${plugins[@]}" || exit 1
	} | sort -u | while read -r lib; do
		[[ $lib == "$ipsec"/* ]] && continue
		sysvm_install 0755 "$lib" "$image$lib"
	done
	# glibc loads libgcc_s itself to cancel a thread, which strongSwan does:
	# the loader does not list it, and without it swanctl and charon abort
	# (found by a tunnel between two containers, 17 November 2026).
	lib="$root/usr/lib/x86_64-linux-gnu/libgcc_s.so.1"
	[[ -f "$lib" ]] || { echo "Missing libgcc_s.so.1 in the tree." >&2; exit 1; }
	sysvm_install 0755 "${lib#"$root"}" "$image/usr/lib/x86_64-linux-gnu/libgcc_s.so.1"
	mkdir -p "$image/etc/swanctl"
	# MD4, which EAP-MSCHAPv2 hashes the password with, is in the legacy
	# provider of OpenSSL alone (openssl-provider-legacy). charon logs to its
	# standard error, which osixia-atoll-vpnvm-agent passes on unread: the VM has no
	# syslog; osixia-atoll-vpnvm-agent reads why a tunnel fails from error-notify, on its
	# default socket, /run/strongswan/charon.enfy.
	# swanctl reads its own list of plugins, keys and certificates alone.
	# osixia-atoll-vpnvm-agent routes each tunnel and puts on it the address the server
	# gives: charon installs neither routes nor that address.
	printf 'charon {\n\tload_modular = no\n\tload = %s\n\tinstall_routes = no\n\tinstall_virtual_ip = no\n\tplugins {\n\t\topenssl {\n\t\t\tload_legacy = yes\n\t\t}\n\t}\n\tfilelog {\n\t\tstderr {\n\t\t\tdefault = 1\n\t\t\tike_name = yes\n\t\t}\n\t}\n}\nswanctl {\n\tload = pem pkcs1 pkcs8 x509 openssl nonce random\n}\n' "$*" >"$image/etc/strongswan.conf"
}

# sysvm_modules MODULE... adds the modules and their dependencies, listed in
# load order, which the agent loads at its start.
sysvm_modules() {
	for m in "$@"; do
		# Without the configuration of the computer, whose install rules hide
		# some modules, such as those of ALSA.
		modprobe -C /dev/null -d "$base" -S "$release" --show-depends "$m"
	done | awk '$1 == "insmod" { print $2 }' | while read -r path; do
		name="$(basename "$path")"
		grep -qx "$name" "$image/lib/modules/load" && continue
		realpath -e --relative-to="$work/root" "$path" >>"$work/kernel-taken"
		cp "$path" "$image/lib/modules/$name"
		echo "$name" >>"$image/lib/modules/load"
	done
}

# sysvm_card DRIVER [MODULE...] adds the driver of PCI network cards, with the
# modules it asks for by name, which no dependency tells. The VM loads it only
# when a card is present (agent/internal/vminit/cards.go).
sysvm_card() {
	local driver=$1 line=$1 path name m
	for m in "$@"; do
		while read -r path; do
			name="$(basename "$path")"
			realpath -e --relative-to="$work/root" "$path" >>"$work/kernel-taken"
			cp "$path" "$image/lib/modules/$name"
			line+=" $name"
		done < <(modprobe -C /dev/null -d "$base" -S "$release" --show-depends "$m" | awk '$1 == "insmod" { print $2 }')
	done
	echo "$line" >>"$image/lib/modules/cards"
	local found
	found="$(awk -v d="$driver" '$1 == "alias" && $2 ~ /^pci:/ && $3 == d { print $2, d }' "$base/lib/modules/$release/modules.alias")"
	[[ -n "$found" ]] || { echo "No PCI card for $driver." >&2; exit 1; }
	echo "$found" >>"$image/lib/modules/cards.alias"
}

# sysvm_verity_tools checks the tools of sysvm_verity: mkfs.erofs of
# erofs-utils, veritysetup of cryptsetup-bin, in /usr/sbin, out of the PATH
# of an account on Debian.
sysvm_verity_tools() {
	command -v mkfs.erofs >/dev/null || { echo "Missing mkfs.erofs: run make deps first." >&2; exit 1; }
	veritysetup=$(command -v veritysetup || echo /usr/sbin/veritysetup)
	[[ -x $veritysetup ]] || { echo "Missing veritysetup: run make deps first." >&2; exit 1; }
}

# sysvm_verity DIR DISK PARAMS makes DISK, a read-only disk of the VM: an
# EROFS of DIR followed by its dm-verity hash tree. PARAMS, a file of the
# initramfs, receives the root hash and what opens it (vminit.OpenVerity).
sysvm_verity() {
	local dir=$1 disk=$2 params=$3 size salt verity root_hash
	rm -f "$disk"
	mkfs.erofs --quiet -zlz4hc -T0 --all-root -U 00000000-0000-0000-0000-000000000000 "$disk" "$dir"
	size=$(stat -c %s "$disk")
	((size % 4096 == 0)) || { echo "$disk is not made of blocks of 4096 bytes." >&2; exit 1; }
	# The hash tree after the file system, without superblock: its parameters
	# are those of the initramfs alone. The salt comes from the content, so
	# that the same content gives the same image.
	salt=$(sha256sum "$disk" | cut -d' ' -f1)
	verity=$("$veritysetup" format --no-superblock --hash=sha256 --data-block-size=4096 --hash-block-size=4096 \
		--data-blocks=$((size / 4096)) --hash-offset="$size" --salt="$salt" "$disk" "$disk")
	root_hash=$(sed -n 's/^Root hash:[[:space:]]*\([0-9a-f]\{64\}\)$/\1/p' <<<"$verity")
	[[ -n $root_hash ]] || { echo "No root hash for $disk: $verity" >&2; exit 1; }
	mkdir -p "$(dirname "$params")"
	printf 'data-blocks %d\nhash-start %d\nroot-hash %s\nsalt %s\n' $((size / 4096)) $((size / 4096)) "$root_hash" "$salt" >"$params"
}

# sysvm_finish NAME writes the kernel, the initramfs and their manifest in
# $out. QEMU keeps a copy of the initramfs after boot. Compress it for
# every VM. SYSVM_LOG_MODULES, in development, tells on the console the
# modules the kernel asks for and the image lacks.
sysvm_finish() {
	local vmlinuz="$work/root/boot/vmlinuz-$release"
	[[ -f "$vmlinuz" ]] || vmlinuz="$work/root/usr/lib/modules/$release/vmlinuz"
	realpath -e --relative-to="$work/root" "$vmlinuz" >>"$work/kernel-taken"
	sysvm_inventory
	install -m 0644 "$vmlinuz" "$out/vmlinuz"
	if [[ -n "${SYSVM_LOG_MODULES:-}" ]]; then : >"$image/lib/modules/log-requests"; fi
	(cd "$image" && find . -mindepth 1 | LC_ALL=C sort | cpio --quiet -o -H newc -R 0:0) |
		zstd -q -9 -T1 >"$out/initramfs.cpio"
	echo "$release" >"$out/release"
	install -m 0644 "$versions" "$out/VERSIONS"
	# osixia-atoll-agent starts the VM only from these bytes (ARCHITECTURE.md 11.6),
	# and reports only these versions.
	(cd "$out" && sha256sum vmlinuz initramfs.cpio VERSIONS >SHA256SUMS)
	echo "$1 image for $release in $out: $(wc -l <"$image/lib/modules/load") modules, $(du -sm "$image" | cut -f1) MiB unpacked, $(($(stat -c %s "$out/initramfs.cpio") / 1048576)) MiB packed."
}
