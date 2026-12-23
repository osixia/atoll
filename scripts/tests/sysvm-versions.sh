#!/usr/bin/env bash
set -euo pipefail
source scripts/sysvm-image.sh

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
root=$work/tree
versions=$work/VERSIONS
mkdir -p "$root"/{var/lib/dpkg/info,var/lib/ucf,usr/lib,etc/example,kernel}
touch "$root/usr/lib/libtest.so.1" "$root/etc/example/config" "$root/kernel/example.deb"
ln -s libtest.so.1 "$root/usr/lib/libtest.so"
echo /usr/lib/libtest.so.1 >"$root/var/lib/dpkg/info/libtest:amd64.list"
echo 'example /etc/example/config' >"$root/var/lib/ucf/registry"
dpkg-query() {
	echo 'installed libtest:amd64 libtest:amd64 1:2.0+1'
	echo 'installed example example:all 2.0'
	echo 'installed unused unused:amd64 1'
}
dpkg-deb() {
	case $1 in
		-W) echo 'linux-binary-example:amd64 6.1' ;;
		--ctrl-tarfile) tar -C "$work" -cf - ./md5sums ;;
		*) exit 1 ;;
	esac
}
printf '%032d  boot/vmlinuz\n' 0 >"$work/md5sums"
echo boot/vmlinuz >"$work/kernel-taken"
sysvm_install 0755 /usr/lib/libtest.so "$work/image/libtest.so"
sysvm_tree_files /usr/lib/libtest.so.1
sysvm_directory /etc/example "$work/image/"
sysvm_inventory
diff - "$versions" <<'LIST'
example:all 2.0
libtest:amd64 1:2.0+1
linux-binary-example:amd64 6.1
LIST

reject() {
	if sysvm_inventory 2>"$work/error"; then echo "Accepted $1" >&2; exit 1; fi
	grep -Fq "$1" "$work/error"
}
echo boot/unknown >>"$work/kernel-taken"
reject 'Unowned kernel file: boot/unknown'
: >"$work/kernel-taken"
touch "$root/usr/lib/unknown"
sysvm_tree_files /usr/lib/unknown
reject 'Unowned VM file: /usr/lib/unknown'
touch "$root/etc/example/"$'first\nsecond'
if sysvm_directory /etc/example "$work/image/" 2>"$work/error"; then
	echo "Accepted ambiguous path" >&2
	exit 1
fi
