#!/usr/bin/env bash
# Builds the image of the disposable conversion VM of the sends made safe
# (ARCHITECTURE.md 11.7, « Rendre sûr ») in bin/convertvm: the kernel of the
# distribution, downloaded as a package, and an initramfs whose init is
# osixia-atoll-convertvm-agent, with pdfinfo and pdftoppm of poppler-utils,
# which open the PDF, and fonts for the text whose fonts a PDF does not
# carry (scripts/sysvm-image.sh). The images are decoded by Go itself. No
# network card, no display, no disk: the VM receives its documents on its
# virtio-serial port only.
#
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/sysvm-image.sh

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
# virtio-rng gives the randomness of the host; the port is built in.
sysvm_modules virtio-rng
sysvm_finish "Conversion VM"
