#!/usr/bin/env bash
# Builds the image of the Bluetooth system VM (ARCHITECTURE.md 11.6.4) in
# bin/btvm: the kernel of the distribution, downloaded as a package, and an
# initramfs whose init is osixia-atoll-btvm-agent, with BlueZ, bluealsa and the modules
# the VM needs (scripts/sysvm-image.sh).
#
#   KERNEL_RELEASE   kernel to use, the running one by default
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/sysvm-image.sh

command -v zstd >/dev/null || { echo "Missing zstd." >&2; exit 1; }
# The Bluetooth stack of the kernel, which decodes what comes over the
# radio here rather than on the host; the virtual adapter osixia-atoll-agent feeds
# the packets of the real one into (hci_vhci); RFCOMM, which carries the
# commands of the headsets (hands-free); the input devices BlueZ creates
# for keyboards and mice (hidp for the classic ones, uhid for Low
# Energy, hid-generic); vsock, where osixia-atoll-agent opens
# the streams of the adapter, the sound and the input; cmac for the Low
# Energy pairing, with AES (aesni_intel); the crypto interface of the kernel
# (af_alg, algif_*), which BlueZ asks for in a loop without it (essai du
# 14 novembre 2026).
wanted=(bluetooth hci_vhci rfcomm hidp uhid hid-generic vmw_vsock_virtio_transport cmac aesni_intel af_alg algif_hash algif_skcipher)

sysvm_begin bin/btvm ./agent/cmd/osixia-atoll-btvm-agent
# bluetoothd is BlueZ; dbus-daemon the bus BlueZ, bluealsa and osixia-atoll-btvm-agent
# talk over, inside the VM only; bluealsa encodes and decodes the sound of
# the audio devices (bluez-alsa), and its ALSA plugin with aplay, which
# plays and records that sound for the computer, as the USB VM does for
# USB sound cards. obexd, the file transfer, is left out.
sysvm_packages bluez dbus-daemon bluez-alsa-utils libasound2-plugin-bluez alsa-utils
sysvm_tools /usr/libexec/bluetooth/bluetoothd /usr/bin/dbus-daemon /usr/bin/bluealsa /usr/bin/aplay \
	/usr/lib/x86_64-linux-gnu/alsa-lib/libasound_module_pcm_bluealsa.so /usr/lib/x86_64-linux-gnu/alsa-lib/libasound_module_ctl_bluealsa.so
ln -s aplay "$image/usr/bin/arecord"
install -D -m 0644 /usr/share/alsa/alsa.conf "$image/usr/share/alsa/alsa.conf"
cp -r /usr/share/alsa/cards /usr/share/alsa/pcm "$image/usr/share/alsa/"
install -D -m 0644 "$work/tools/etc/alsa/conf.d/20-bluealsa.conf" "$image/etc/alsa/conf.d/20-bluealsa.conf"
# The packages of this station the configuration of ALSA comes from.
sysvm_station_files /usr/share/alsa/alsa.conf
sysvm_modules "${wanted[@]}"
SYSVM_COMPRESS=1 sysvm_finish "Bluetooth VM"
