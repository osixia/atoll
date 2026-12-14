#!/usr/bin/env bash
# Builds the image of the USB system VM (ARCHITECTURE.md 11.6.1) in
# bin/usbvm: the kernel of the distribution, downloaded as a package, and an
# initramfs whose init is osixia-atoll-usbvm-agent, with the modules the VM needs and
# their dependencies, listed in load order (scripts/sysvm-image.sh).
#
#   KERNEL_RELEASE   kernel to use, the running one by default
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/sysvm-image.sh

# The storage and file systems of the keys (vfat and ext4 are built into the
# kernel), keyboards, touch screens, sound cards and USB/IP export of the
# VM, and vsock, where osixia-atoll-agent opens the streams of the devices given to
# the environments, and the Bluetooth adapters, whose firmware the kernel loads
# before the host holds them (cmac for the Bluetooth of the kernel, which
# could no longer load it); the USB controllers and virtio-serial are built
# into the kernel of Debian and Ubuntu. thunderbolt drives the Thunderbolt and
# USB4 controllers given with the USB ones: it opens the USB and DisplayPort
# tunnels of the docks; no PCIe tunnel is ever authorized here, and osixia-atoll-agent
# keeps the computer from driving one (agent/internal/usbvm/thunderbolt.go).
wanted=(usb-storage uas exfat ntfs3 isofs nls_utf8 nls_iso8859-1 usbhid hid-generic hid-multitouch snd-usb-audio usbip-host vmw_vsock_virtio_transport btusb cmac thunderbolt)

sysvm_begin bin/usbvm ./agent/cmd/osixia-atoll-usbvm-agent
# usbredirect, the redirection USB of QEMU, which serves a device to an
# environment, and aplay, which plays and records the sound of a sound card
# for the computer (alsa-utils; arecord is aplay under another name), with
# the configuration of ALSA aplay reads.
sysvm_packages usbredirect alsa-utils
sysvm_tools /usr/bin/usbredirect /usr/bin/aplay
ln -s aplay "$image/usr/bin/arecord"
install -D -m 0644 /usr/share/alsa/alsa.conf "$image/usr/share/alsa/alsa.conf"
cp -r /usr/share/alsa/cards /usr/share/alsa/pcm "$image/usr/share/alsa/"
# The firmware of the Bluetooth adapters, those of this station, as Intel
# does not declare its own in its module.
mkdir -p "$image/lib/firmware"
(cd /lib/firmware && shopt -s nullglob && cp -a --parents intel/ibt-* rtl_bt/* mediatek/BT_RAM_CODE_* mediatek/mt7*/BT_RAM_CODE_* qca/rampatch_usb_* qca/nvm_usb_* "$image/lib/firmware/")
# The packages of this station the configuration of ALSA and the firmware
# come from.
sysvm_station_files /usr/share/alsa/alsa.conf $(cd "$image/lib/firmware" && find . -type f | sed "s|^\.|/lib/firmware|")
sysvm_modules "${wanted[@]}"
sysvm_finish "USB VM"
