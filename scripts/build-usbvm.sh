#!/usr/bin/env bash
# Builds the image of the USB system VM (ARCHITECTURE.md 11.6.1) in
# bin/usbvm: the kernel of the distribution, downloaded as a package, and an
# initramfs whose init is osixia-atoll-usbvm-agent, with the modules the VM needs and
# their dependencies, listed in load order (scripts/sysvm-image.sh).
#
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/sysvm-image.sh

# Storage and file systems of USB drives, keyboards, touch screens,
# sound cards and USB/IP export of the VM, and vsock, where
# osixia-atoll-agent opens the streams of the devices given to
# the environments, and the Bluetooth adapters, whose firmware the kernel loads
# before the host holds them (cmac for the Bluetooth of the kernel, which
# could no longer load it). Debian ships the USB controllers (Renesas ones
# by their own driver) and file
# systems as modules. thunderbolt drives the Thunderbolt and
# USB4 controllers given with the USB ones: it opens the USB and DisplayPort
# tunnels of the docks; no PCIe tunnel is ever authorized here, and osixia-atoll-agent
# keeps the computer from driving one (agent/internal/usbvm/thunderbolt.go).
# sdhci_pci and mmc_block read the memory cards of a reader given with the
# USB controllers of its group; dummy_hcd and usb_f_mass_storage show the card
# as a USB drive (card.go of the agent).
wanted=(xhci_pci xhci_pci_renesas ehci_pci ohci_pci uhci_hcd
	usb-storage uas sd_mod vfat ext4 exfat isofs nls_cp437 nls_utf8 nls_iso8859-1
	evdev usbhid hid-generic hid-multitouch snd-usb-audio usbip-host vmw_vsock_virtio_transport btusb cmac thunderbolt
	sdhci_pci mmc_block dummy_hcd usb_f_mass_storage)

sysvm_begin bin/usbvm ./agent/cmd/osixia-atoll-usbvm-agent
# usbredirect, the redirection USB of QEMU, which serves a device to an
# environment, and aplay, which plays and records the sound of a sound card
# for the computer (alsa-utils; arecord is aplay under another name), with
# the configuration of ALSA aplay reads.
sysvm_packages usbredirect alsa-utils
sysvm_tools /usr/bin/usbredirect /usr/bin/aplay
ln -s aplay "$image/usr/bin/arecord"
sysvm_install 0644 "/usr/share/alsa/alsa.conf" "$image/usr/share/alsa/alsa.conf"
for dir in cards pcm; do sysvm_directory "/usr/share/alsa/$dir" "$image/usr/share/alsa/"; done
# The firmware of the Bluetooth adapters, those of the tree, as Intel
# does not declare its own in its module.
mkdir -p "$image/lib/firmware"
(cd "$root/lib/firmware" && shopt -s nullglob && cp -rL --parents intel/ibt-* rtl_bt/* mediatek/BT_RAM_CODE_* mediatek/mt7*/BT_RAM_CODE_* qca/rampatch_usb_* qca/nvm_usb_* "$image/lib/firmware/")
(cd "$image/lib/firmware" && find . -type f -printf '/lib/firmware/%P\0') >"$work/firmware"
mapfile -d '' -t firmware <"$work/firmware"
sysvm_tree_files "${firmware[@]}"
# The NTFS driver: ntfs3, or ntfs from Linux 7.3 (usbfiles tries both).
ntfs=ntfs3
modinfo -b "$base" -k "$release" ntfs3 >/dev/null 2>&1 || ntfs=ntfs
sysvm_modules "${wanted[@]}" "$ntfs"
sysvm_finish "USB VM"
