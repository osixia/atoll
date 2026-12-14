# Steps shared by the images of the system VMs (ARCHITECTURE.md 11.6),
# sourced by scripts/build-usbvm.sh and scripts/build-vpnvm.sh: the kernel
# of the distribution, downloaded as a package, and an initramfs whose init
# is the agent of the VM, with the modules and tools it needs. Without root:
# the kernel of /boot is readable by root only.
#
#   KERNEL_RELEASE   kernel to use, the running one by default

# sysvm_begin OUT AGENT checks the tools, downloads the kernel and its
# modules, and starts the image in $image with AGENT, a Go package, as its
# init.
sysvm_begin() {
	out=$1
	release="${KERNEL_RELEASE:-$(uname -r)}"
	for tool in apt-get dpkg-deb depmod modprobe cpio go ldd; do
		command -v "$tool" >/dev/null || { echo "Missing $tool." >&2; exit 1; }
	done
	mkdir -p "$out"
	work="$(mktemp -d)"
	trap 'rm -rf "$work"' EXIT
	# The kernel and its modules: Debian ships the modules in linux-image,
	# Ubuntu in linux-modules.
	packages="$work/packages"
	mkdir -p "$packages" "$work/root" "$work/tools"
	sysvm_download "linux-image-$release"
	dpkg-deb -x "$packages"/linux-image-*.deb "$work/root"
	if [[ ! -d "$work/root/lib/modules/$release/kernel" && ! -d "$work/root/usr/lib/modules/$release/kernel" ]]; then
		sysvm_download "linux-modules-$release"
		dpkg-deb -x "$packages"/linux-modules-*.deb "$work/root"
	fi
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
	echo "linux $(dpkg-deb -f "$packages"/linux-image-*.deb Version)" >>"$versions"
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

# sysvm_download PACKAGE... puts the packages of the distribution in
# $packages, from bin/.packages when it holds the same bytes as the
# archive, by their SHA-512 as apt announces it, downloaded there otherwise:
# the images share the kernel, 190 MB.
sysvm_download() {
	local cache=bin/.packages
	mkdir -p "$cache"
	for p in "$@"; do
		local uri file size sum
		read -r uri file size sum < <(apt-get download --print-uris -q "$p")
		# An epoch is written %3a in the name of the file.
		[[ "$file" =~ ^[A-Za-z0-9.+~%_-]+\.deb$ && "$sum" == SHA512:* ]] || { echo "No package $p." >&2; exit 1; }
		if [[ ! -f "$cache/$file" ]] || ! echo "${sum#SHA512:}  $cache/$file" | sha512sum -c --status -; then
			rm -f "$cache/$file"
			(cd "$cache" && apt-get download -q "$p" >/dev/null)
		fi
		cp "$cache/$file" "$packages/"
	done
}

# sysvm_packages PACKAGE... downloads packages of the distribution and
# extracts them in $work/tools, for sysvm_tools.
# The tools come from the archive, the libraries they load from this station
# (sysvm_tools): a station behind the archive gives a library a tool of the
# same source no longer runs with (dbus-daemon, 9 December 2026), and the VM
# stops at once. The build stops before.
sysvm_packages() {
	sysvm_download "$@"
	local p deb source version station
	for p in "$@"; do
		deb=("$packages/${p}"_*.deb)
		dpkg-deb -x "${deb[0]}" "$work/tools"
		version=$(dpkg-deb -f "${deb[0]}" Version)
		echo "$p $version" >>"$versions"
		source=$(dpkg-deb -f "${deb[0]}" Source)
		source=${source%% *}
		station=$(dpkg-query -W -f '${db:Status-Abbrev} ${source:Package} ${Version} ${Package}\n' 2>/dev/null |
			awk -v s="${source:-$p}" -v v="$version" '!found && $1 == "ii" && $2 == s && $3 != v { print $4 " " $3; found = 1 }')
		if [[ -n "$station" ]]; then
			echo "$p $version is newer than ${station% *} ${station#* } on this computer: update it first (sudo apt upgrade)." >&2
			exit 1
		fi
	done
}

# sysvm_station_files PATH... records the packages of this station that
# files copied from it into the image belong to, such as firmware.
sysvm_station_files() {
	{ dpkg -S "$@" $(readlink -f "$@") 2>/dev/null || true; } | cut -d: -f1 | tr ',' '\n' | tr -d ' ' | sort -u | while read -r p; do
		echo "$p $(dpkg-query -W -f '${Version}' "$p")" >>"$versions"
	done
}

# sysvm_tools PATH... installs tools of $work/tools in the image, with the
# libraries they load, those of this station, as the kernel is of its
# distribution.
sysvm_tools() {
	for tool in "$@"; do
		install -D -m 0755 "$work/tools$tool" "$image$tool"
	done
	for tool in "$@"; do
		if ldd "$image$tool" | grep -q "not found"; then
			echo "Missing libraries of $tool: run make deps first." >&2
			exit 1
		fi
		ldd "$image$tool" | awk '$2 == "=>" { print $3; next } $1 ~ /^\// { print $1 }'
	done | sort -u | while read -r lib; do
		# Executable, as on the station: the kernel runs the loader of the tools.
		install -D -m 0755 "$(readlink -f "$lib")" "$image$lib"
	done
}

# sysvm_ipsec PLUGIN... installs strongSwan (ARCHITECTURE.md 9), from its
# packages already in $work/tools: charon and swanctl, its libraries of
# /usr/lib/ipsec, which ldd does not find on the station, the plugins named
# alone, and the libraries of the station they load; and a strongswan.conf
# that loads those plugins and nothing else.
sysvm_ipsec() {
	local ipsec=/usr/lib/ipsec lib p
	install -D -m 0755 "$work/tools$ipsec/charon" "$image$ipsec/charon"
	install -D -m 0755 "$work/tools/usr/sbin/swanctl" "$image/usr/sbin/swanctl"
	for lib in "$work/tools$ipsec"/lib*.so.0.0.0; do
		install -D -m 0755 "$lib" "$image$ipsec/$(basename "$lib")"
		ln -sf "$(basename "$lib")" "$image$ipsec/$(basename "$lib" .0.0)"
	done
	for p in "$@"; do
		install -D -m 0755 "$work/tools$ipsec/plugins/libstrongswan-$p.so" "$image$ipsec/plugins/libstrongswan-$p.so"
	done
	for lib in "$image$ipsec/charon" "$image/usr/sbin/swanctl" "$image$ipsec"/lib*.so.0 "$image$ipsec"/plugins/*.so; do
		if LD_LIBRARY_PATH="$image$ipsec" ldd "$lib" | grep -q "not found"; then
			echo "Missing libraries of $lib: run make deps first." >&2
			exit 1
		fi
		LD_LIBRARY_PATH="$image$ipsec" ldd "$lib" | awk -v ipsec="$image$ipsec" '$2 == "=>" && index($3, ipsec) != 1 { print $3 }'
	done | sort -u | while read -r lib; do
		install -D -m 0755 "$(readlink -f "$lib")" "$image$lib"
	done
	# glibc loads libgcc_s itself to cancel a thread, which strongSwan does:
	# ldd does not list it, and without it swanctl and charon abort (found by
	# a tunnel between two containers, 17 November 2026).
	lib="$(gcc -print-file-name=libgcc_s.so.1 2>/dev/null || true)"
	[[ -f "$lib" && "$lib" == /* ]] || lib="$(ldconfig -p | awk '$1 == "libgcc_s.so.1" && /x86-64/ { print $NF; exit }')"
	[[ -f "$lib" ]] || { echo "Missing libgcc_s.so.1: run make deps first." >&2; exit 1; }
	install -D -m 0755 "$(readlink -f "$lib")" "$image/usr/lib/x86_64-linux-gnu/libgcc_s.so.1"
	mkdir -p "$image/etc/swanctl"
	# MD4, which EAP-MSCHAPv2 hashes the password with, is in the legacy
	# provider of OpenSSL alone (openssl-provider-legacy). charon logs to its
	# standard error, which osixia-atoll-vpnvm-agent passes on unread: the VM has no
	# syslog; osixia-atoll-vpnvm-agent reads why a tunnel fails from error-notify, on its
	# default socket, /var/run/charon.enfy.
	# swanctl reads its own list of plugins, keys and certificates alone.
	# osixia-atoll-vpnvm-agent routes each tunnel and puts on it the address the server
	# gives: charon installs neither routes nor that address.
	printf 'charon {\n\tload_modular = no\n\tload = %s\n\tinstall_routes = no\n\tinstall_virtual_ip = no\n\tplugins {\n\t\topenssl {\n\t\t\tload_legacy = yes\n\t\t}\n\t}\n\tfilelog {\n\t\tstderr {\n\t\t\tdefault = 1\n\t\t\tike_name = yes\n\t\t}\n\t}\n}\nswanctl {\n\tload = pem pkcs1 pkcs8 x509 openssl nonce random\n}\n' "$*" >"$image/etc/strongswan.conf"
}

# sysvm_modules MODULE... adds the modules and their dependencies, listed in
# load order, which the agent loads at its start.
sysvm_modules() {
	for m in "$@"; do
		# Without the configuration of this station, whose install rules hide
		# some modules, such as those of ALSA.
		modprobe -C /dev/null -d "$base" -S "$release" --show-depends "$m"
	done | awk '$1 == "insmod" { print $2 }' | while read -r path; do
		name="$(basename "$path")"
		grep -qx "$name" "$image/lib/modules/load" && continue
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

# sysvm_finish NAME writes the kernel, the initramfs and their manifest in
# $out. SYSVM_COMPRESS compresses the initramfs: while the kernel unpacks it,
# the VM holds both. SYSVM_LOG_MODULES, in development, tells on the console the
# modules the kernel asks for and the image lacks.
sysvm_finish() {
	install -m 0644 "$work/root/boot/vmlinuz-$release" "$out/vmlinuz"
	if [[ -n "${SYSVM_LOG_MODULES:-}" ]]; then : >"$image/lib/modules/log-requests"; fi
	(cd "$image" && find . -mindepth 1 | LC_ALL=C sort | cpio --quiet -o -H newc -R 0:0) |
		if [[ -n "${SYSVM_COMPRESS:-}" ]]; then zstd -q -9 -T1; else cat; fi >"$out/initramfs.cpio"
	echo "$release" >"$out/release"
	install -m 0644 "$versions" "$out/VERSIONS"
	# osixia-atoll-agent starts the VM only from these bytes (ARCHITECTURE.md 11.6),
	# and reports only these versions.
	(cd "$out" && sha256sum vmlinuz initramfs.cpio VERSIONS >SHA256SUMS)
	echo "$1 image for $release in $out: $(wc -l <"$image/lib/modules/load") modules, $(du -sm "$image" | cut -f1) MiB unpacked, $(($(stat -c %s "$out/initramfs.cpio") / 1048576)) MiB packed."
}
