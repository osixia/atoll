#!/usr/bin/env bash
# Builds the image of the disposable conversion VM of the sends made safe
# (ARCHITECTURE.md 11.7, « Rendre sûr ») in bin/convertvm: the kernel of the
# distribution, downloaded as a package, and an initramfs whose init is
# osixia-atoll-convertvm-agent, with pdfinfo and pdftoppm of poppler-utils,
# which open the PDF, and fonts for the text whose fonts a PDF does not
# carry (scripts/sysvm-image.sh). The images are decoded by Go itself. No
# network card, no display: the VM receives its documents on its
# virtio-serial port only.
#
# LibreOffice, which turns the office documents into PDF, is too large for
# the memory of the VM: it goes on its one disk, read-only, office.erofs, an
# EROFS of LibreOffice without interface, its libraries and its fonts,
# followed by its dm-verity hash tree. The root hash goes in the initramfs,
# which osixia-atoll-agent checks before each start: the VM reads no block of
# the disk but those built.
#
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/sysvm-image.sh

# The disk of LibreOffice: mkfs.erofs of erofs-utils, veritysetup of
# cryptsetup-bin, in /usr/sbin, out of the PATH of an account on Debian.
command -v mkfs.erofs >/dev/null || { echo "Missing mkfs.erofs: run make deps first." >&2; exit 1; }
veritysetup=$(command -v veritysetup || echo /usr/sbin/veritysetup)
[[ -x $veritysetup ]] || { echo "Missing veritysetup: run make deps first." >&2; exit 1; }
sysvm_begin bin/convertvm ./agent/cmd/osixia-atoll-convertvm-agent
sysvm_packages poppler-utils fontconfig-config fonts-dejavu-core
sysvm_tools /usr/bin/pdfinfo /usr/bin/pdftoppm
# The configuration of fontconfig, its links followed in the tree (they are
# absolute, sysvm_resolve), and the fonts it finds: DejaVu stands for the
# fonts a PDF names without carrying them.
install -D -m 0644 "$root/etc/fonts/fonts.conf" "$image/etc/fonts/fonts.conf"
mkdir -p "$image/etc/fonts/conf.d" "$image/usr/share/fonts/truetype"
for conf in "$root"/etc/fonts/conf.d/*.conf; do
	install -m 0644 "$root$(sysvm_resolve "/etc/fonts/conf.d/$(basename "$conf")")" "$image/etc/fonts/conf.d/"
done
cp -r "$root/usr/share/fonts/truetype/dejavu" "$image/usr/share/fonts/truetype/"
[[ -z "$(find "$image/usr/share/fonts" -type l)" ]] || { echo "Links among the fonts." >&2; exit 1; }

# LibreOffice: the root it runs in, from the tree, its absolute links kept,
# which lead inside it. Its fonts, all those of the tree: DejaVu, OpenSymbol,
# and Liberation (Arial, Times New Roman, Courier New), Carlito (Calibri)
# and Caladea (Cambria), of the same widths as the fonts of Office, so that
# a document keeps its pages.
office_packages=(libreoffice-core-nogui libreoffice-writer-nogui libreoffice-calc-nogui libreoffice-impress-nogui libreoffice-draw-nogui fonts-opensymbol
	fonts-liberation fonts-crosextra-carlito fonts-crosextra-caladea)
sysvm_packages "${office_packages[@]}"
office="$work/office"
mkdir -p "$office"/{proc,dev,tmp,work,etc,usr/lib,usr/share,lib64}
for dir in usr/lib/libreoffice usr/share/libreoffice etc/libreoffice usr/share/liblangtag usr/share/libnumbertext usr/share/libexttextcat usr/share/fonts; do
	[[ -d "$root/$dir" ]] || { echo "Missing /$dir in the tree." >&2; exit 1; }
	mkdir -p "$office/$(dirname "$dir")"
	cp -a "$root/$dir" "$office/$(dirname "$dir")/"
done
install -D -m 0644 "$root/etc/fonts/fonts.conf" "$office/etc/fonts/fonts.conf"
mkdir -p "$office/etc/fonts/conf.d"
for conf in "$root"/etc/fonts/conf.d/*.conf; do
	install -m 0644 "$root$(sysvm_resolve "/etc/fonts/conf.d/$(basename "$conf")")" "$office/etc/fonts/conf.d/"
done
# The libraries of its programs and modules, from the tree, and the loader;
# with the modules of NSS that LibreOffice loads by their names alone, for
# its hashes (without them, no PDF is written), and their signatures.
nss=/usr/lib/x86_64-linux-gnu
for lib in libsoftokn3 libfreebl3 libfreeblpriv3; do
	install -D -m 0644 "$root$nss/$lib.chk" "$office$nss/$lib.chk"
done
mapfile -t office_elf < <(find "$root/usr/lib/libreoffice/program" -type f -exec sh -c 'for f; do [ "$(head -c 4 "$f")" = "$(printf "\177ELF")" ] && echo "$f"; done' sh {} +)
{
	echo /lib64/ld-linux-x86-64.so.2
	echo "$nss/libsoftokn3.so" "$nss/libfreebl3.so" "$nss/libfreeblpriv3.so" | tr ' ' '\n'
	sysvm_libs /usr/lib/libreoffice/program -- "${office_elf[@]}" "$root$nss/libsoftokn3.so" "$root$nss/libfreebl3.so" "$root$nss/libfreeblpriv3.so" || exit 1
} | sort -u | while read -r lib; do
	[[ $lib == /usr/lib/libreoffice/* ]] && continue
	install -D -m 0755 "$root$(sysvm_resolve "$lib")" "$office$lib"
done
# Its account, that of the tools (vminit.WorkerUID).
printf 'root:x:0:0::/:/nonexistent\noffice:x:64001:64001::/work:/nonexistent\n' >"$office/etc/passwd"
printf 'root:x:0:\noffice:x:64001:\n' >"$office/etc/group"
chmod -R a+rX,go-w "$office"
rm -f "$out/office.erofs"
mkfs.erofs --quiet -zlz4hc -T0 --all-root -U 00000000-0000-0000-0000-000000000000 "$out/office.erofs" "$office"
size=$(stat -c %s "$out/office.erofs")
((size % 4096 == 0)) || { echo "office.erofs is not made of blocks of 4096 bytes." >&2; exit 1; }
# The hash tree after the file system, without superblock: its parameters
# are those of the initramfs alone. The salt comes from the content, so that
# the same content gives the same image.
salt=$(sha256sum "$out/office.erofs" | cut -d' ' -f1)
verity=$("$veritysetup" format --no-superblock --hash=sha256 --data-block-size=4096 --hash-block-size=4096 \
	--data-blocks=$((size / 4096)) --hash-offset="$size" --salt="$salt" "$out/office.erofs" "$out/office.erofs")
root_hash=$(sed -n 's/^Root hash:[[:space:]]*\([0-9a-f]\{64\}\)$/\1/p' <<<"$verity")
[[ -n $root_hash ]] || { echo "No root hash for office.erofs: $verity" >&2; exit 1; }
printf 'data-blocks %d\nhash-start %d\nroot-hash %s\nsalt %s\n' $((size / 4096)) $((size / 4096)) "$root_hash" "$salt" >"$image/etc/office.verity"
echo "LibreOffice: $(du -sm "$office" | cut -f1) MiB unpacked, office.erofs $(($(stat -c %s "$out/office.erofs") / 1048576)) MiB with its hash tree."

# virtio-rng gives the randomness of the host; the port is built in; the
# disk of LibreOffice, its dm-verity and its file system.
sysvm_modules virtio-rng virtio_blk dm-verity erofs
sysvm_finish "Conversion VM"
