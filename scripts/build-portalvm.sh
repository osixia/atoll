#!/usr/bin/env bash
# Builds the image of the VM of the pages of captive portals (ARCHITECTURE.md
# 9.4) in bin/portalvm, as the other system VMs: the kernel of the
# distribution, and an initramfs whose init is osixia-atoll-portalvm-agent
# (scripts/sysvm-image.sh). Firefox, the cage kiosk and what they need go on
# its one disk, read-only, system.erofs, followed by its dm-verity hash tree,
# whose root hash is in the initramfs: the VM reads no block of the disk but
# those built, and has no systemd, shell, package manager nor udev. The tool
# of islet creation runs the same image in its own profile (ARCHITECTURE.md
# 12.8).
#
# scripts/try-portalvm.sh opens a page in it. osixia-atoll-agent still runs
# the image of scripts/vm.sh image portal.
#
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/sysvm-image.sh

sysvm_verity_tools
sysvm_begin bin/portalvm ./agent/cmd/osixia-atoll-portalvm-agent
sysvm_packages cage seatd xkb-data firefox-esr firefox-esr-l10n-fr adwaita-icon-theme dbus-daemon dbus-session-bus-common \
	fontconfig-config fonts-dejavu-core locales libgtk-3-common tzdata e2fsprogs iproute2
# Before it, cage stops as Firefox asks for the whole screen.
cage_version=$(dpkg-query --admindir="$root/var/lib/dpkg" -W -f '${Version}' cage)
dpkg --compare-versions "$cage_version" ge 0.3.0 || { echo "cage $cage_version is too old: 0.3.0 at least." >&2; exit 1; }
system="$work/system"
mkdir -p "$system"/{proc,sys,dev,run,tmp,home/browser,downloads,etc,usr/bin,usr/sbin,usr/lib,usr/lib64,usr/lib/locale,usr/share/icons/default}
# As in the tree, whose loader is named by /lib64.
ln -s usr/lib "$system/lib"
ln -s usr/lib64 "$system/lib64"

# A package whole, without what is only read by people or by a desktop.
whole() {
	local file
	while read -r file; do
		[[ $file =~ ^/usr/share/(doc|man|lintian|bug|applications|metainfo|locale)/ ]] && continue
		[[ -L "$root$file" || -f "$root$file" ]] || continue
		mkdir -p "$system$(dirname "$file")"
		cp -a "$root$file" "$system$file"
		printf '%s\0' "${file#/}" | sysvm_record
	done <"$root/var/lib/dpkg/info/$1.list"
}
whole firefox-esr
whole firefox-esr-l10n-fr
whole xkb-data

# The programs, with the libraries they load, those of Firefox included: it
# names some of them itself, which the loader finds beside it.
programs=(/usr/bin/cage /usr/sbin/seatd /usr/bin/dbus-daemon /usr/bin/ip /usr/sbin/mkfs.ext4)
image="$system" sysvm_tools "${programs[@]}"
firefox=/usr/lib/firefox-esr
mapfile -t firefox_elf < <(find "$root$firefox" -type f -exec sh -c 'for f; do [ "$(head -c 4 "$f")" = "$(printf "\177ELF")" ] && echo "$f"; done' sh {} +)
((${#firefox_elf[@]} > 0)) || { echo "No program in $firefox." >&2; exit 1; }
# Where Firefox uses the NSS of the distribution, it loads by their names
# alone the modules of its hashes, with their signatures.
nss=/usr/lib/x86_64-linux-gnu
for lib in libsoftokn3 libfreebl3 libfreeblpriv3; do
	[[ -f "$root$nss/$lib.so" ]] || continue
	firefox_elf+=("$root$nss/$lib.so")
	sysvm_install 0755 "$nss/$lib.so" "$system$nss/$lib.so"
	[[ ! -f "$root$nss/$lib.chk" ]] || sysvm_install 0644 "$nss/$lib.chk" "$system$nss/$lib.chk"
done
# The pictures of GTK, in its windows and its choice of a file, without
# which it stops the browser: gdk-pixbuf has them read by glycin, in
# programs apart, each in the sandbox of bubblewrap. PNG, JPEG and SVG are
# enough.
sysvm_packages libgdk-pixbuf-2.0-0 shared-mime-info
pixbuf=/usr/lib/x86_64-linux-gnu/libgdk_pixbuf-2.0.so.0
pixbuf_libs=$(sysvm_libs -- "$root$pixbuf")
if [[ $pixbuf_libs == */libglycin* ]]; then
	sysvm_packages glycin-loaders bubblewrap
	loaders=(/usr/bin/bwrap)
	for conf in "$root"/usr/share/glycin-loaders/*/conf.d/glycin-{image-rs,svg}.conf; do
		sysvm_install 0644 "${conf#"$root"}" "$system${conf#"$root"}"
		loaders+=("$(sed -n 's/^Exec=//p' "$conf" | head -1)")
	done
	image="$system" sysvm_tools "${loaders[@]}"
elif [[ $pixbuf_libs != */libpng* ]]; then
	echo "The gdk-pixbuf of the tree reads PNG neither itself nor by glycin." >&2
	exit 1
fi
sysvm_libs "$firefox" -- "${firefox_elf[@]}" | sort -u | while read -r lib; do
	[[ $lib == "$firefox"/* ]] && continue
	sysvm_install 0755 "$lib" "$system$lib"
done

# The fonts and their configuration, as in the conversion VM.
sysvm_install 0644 /etc/fonts/fonts.conf "$system/etc/fonts/fonts.conf"
mkdir -p "$system/etc/fonts/conf.d" "$system/usr/share/fonts/truetype"
for conf in "$root"/etc/fonts/conf.d/*.conf; do
	sysvm_install 0644 "${conf#"$root"}" "$system/etc/fonts/conf.d/"
done
sysvm_directory /usr/share/fonts/truetype/dejavu "$system/usr/share/fonts/truetype/"
# The pointer, which cage draws.
mkdir -p "$system/usr/share/icons/Adwaita"
sysvm_install 0644 /usr/share/icons/Adwaita/index.theme "$system/usr/share/icons/Adwaita/index.theme"
sysvm_directory /usr/share/icons/Adwaita/cursors "$system/usr/share/icons/Adwaita/"
printf '[Icon Theme]\nInherits=Adwaita\n' >"$system/usr/share/icons/default/index.theme"
# What libinput knows of the devices.
sysvm_directory /usr/share/libinput "$system/usr/share/"
tree_run() { "$root/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2" --inhibit-cache --library-path "$root/usr/lib/x86_64-linux-gnu" "$root$1" "${@:2}"; }
# French, for the windows of GTK; that of Firefox comes with it. The package
# gives the locale as sources, the tool of the tree compiles it.
sysvm_tree_files /usr/share/i18n/locales/fr_FR /usr/share/i18n/charmaps/UTF-8.gz
I18NPATH="$root/usr/share/i18n" tree_run /usr/bin/localedef --no-archive -i fr_FR -f UTF-8 "$system/usr/lib/locale/fr_FR.UTF-8"
sysvm_install 0644 /usr/share/locale/fr/LC_MESSAGES/gtk30.mo "$system/usr/share/locale/fr/LC_MESSAGES/gtk30.mo"
# The settings of GTK, without which its windows stop: the package gives
# them in XML, and compiles them as it installs. The tool of the tree makes
# them again here, from the same files.
schemas=/usr/share/glib-2.0/schemas
mkdir -p "$system$schemas" "$work/schemas"
for file in "$root$schemas"/*.xml; do
	sysvm_tree_files "${file#"$root"}"
	cp "$file" "$work/schemas/"
done
tree_run /usr/lib/x86_64-linux-gnu/glib-2.0/glib-compile-schemas --targetdir="$system$schemas" "$work/schemas"
# The kinds of files, by which GTK knows a picture, made again the same way.
mkdir -p "$work/mime/packages" "$system/usr/share/mime"
for file in "$root"/usr/share/mime/packages/*.xml; do
	sysvm_tree_files "${file#"$root"}"
	cp "$file" "$work/mime/packages/"
done
tree_run /usr/bin/update-mime-database "$work/mime"
install -m 0644 "$work/mime/mime.cache" "$system/usr/share/mime/mime.cache"
sysvm_install 0644 /usr/share/dbus-1/session.conf "$system/usr/share/dbus-1/session.conf"
sysvm_install 0644 /usr/share/zoneinfo/Europe/Paris "$system/usr/share/zoneinfo/Europe/Paris"
sysvm_install 0644 /etc/mke2fs.conf "$system/etc/mke2fs.conf"

# Its one account beside root, that of the tools (vminit.WorkerUID), its
# names by the DNS of the network, and what the init writes at each start
# (system.go).
printf 'root:x:0:0::/:/nonexistent\nbrowser:x:64001:64001::/home/browser:/nonexistent\n' >"$system/etc/passwd"
printf 'root:x:0:\nbrowser:x:64001:\n' >"$system/etc/group"
printf 'passwd: files\ngroup: files\nhosts: files dns\n' >"$system/etc/nsswitch.conf"
printf '127.0.0.1 localhost\n' >"$system/etc/hosts"
ln -s /run/osixia-atoll/resolv.conf "$system/etc/resolv.conf"
ln -s /run/osixia-atoll/machine-id "$system/etc/machine-id"
mkdir -p "$system/etc/firefox/policies"
ln -s /run/osixia-atoll/policies.json "$system/etc/firefox/policies/policies.json"
chmod -R a+rX,go-w "$system"
[[ -z "$(find "$system" -perm /6000)" ]] || { echo "Files with the rights of another account in the image." >&2; exit 1; }
sysvm_verity "$system" "$out/system.erofs" "$image/etc/system.verity"
echo "Browser: $(du -sm "$system" | cut -f1) MiB unpacked, system.erofs $(($(stat -c %s "$out/system.erofs") / 1048576)) MiB with its hash tree."

# The disk, its dm-verity and its file system; the network, the screen, the
# keyboard and the pointer; the variables of the computer; the disk of the
# downloads of islet creation.
sysvm_modules virtio-rng virtio_blk dm-verity erofs virtio_net virtio-gpu virtio_input evdev qemu_fw_cfg ext4
sysvm_finish "Portal VM"
(cd "$out" && sha256sum system.erofs >>SHA256SUMS)
