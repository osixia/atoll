#!/usr/bin/env bash
# Installs what the prototype needs on a Debian or Ubuntu development
# station. Run it again after a change of station: it only adds what is
# missing.
#
#   build     GTK3 and WebKit2GTK for Wails
#   host      the services the interface drives: PipeWire, NetworkManager,
#             BlueZ, UPower, power-profiles-daemon
#   labwc     the target compositor and the tools the interface drives under
#             it: wlr-randr and kanshi for the screens, swayidle and wlopm to
#             turn the screens off after inactivity, wlsunset for the night
#             light, and the SVG loader GTK draws the banner of the captive
#             portal with; grim, in development only, to capture the screens
#             of the session and check what the interface draws
#   voice     Pocket TTS and its French voice, for the screen reader of the
#             interface (scripts/install-pocket-tts.sh)
#   vm        KVM/QEMU and libvirt for the environments (ARCHITECTURE.md
#             11.1): SPICE and OpenGL display modules, the SPICE viewer and the
#             SPICE GTK headers for the Osixia Atoll viewer, UEFI and TPM firmware,
#             and the tools to prepare a cloud image; a udev rule gives the
#             user the USB devices passed to the VMs; usbredirect and
#             alsa-utils, whose libraries go into the image of the USB system
#             VM, and the libraries of bluez-alsa for the Bluetooth system VM
#
# Go and Node.js already in the PATH are kept, whatever installed them (nvm,
# an official archive): apt only installs them when they are missing or too
# old.
set -euo pipefail

packages=(
	# build
	pkg-config libgtk-3-dev libpipewire-0.3-dev
	# the interface, Wails 3 on GTK 4 (the viewer keeps GTK 3: spice-gtk)
	libgtk-4-dev libwebkitgtk-6.0-dev
	# host
	pipewire-bin wireplumber network-manager bluez upower power-profiles-daemon
	# osixia-atoll-recover: administrator authorization in an added session
	pkexec
	# osixia-atoll-agent: the links of the system VMs and the filtering of the host
	nftables iproute2
	# the kernel tests of the VPN VM (scripts/tests/vm-workers.sh), from /usr
	wireguard-tools
	# osixia-atoll-agent: the vault of each person, an image LUKS2 with ext4;
	# veritysetup also makes the hash tree of the disk of LibreOffice of the
	# conversion VM (scripts/build-convertvm.sh)
	cryptsetup-bin e2fsprogs
	# osixia-atoll-agent: a vault opened by a security key, the tools of libfido2
	fido2-tools
	# the virtual TPM of every islet (osixia-atoll-swtpm)
	swtpm
	# compressed initramfs of the system VMs
	zstd
	# the Debian packages of Osixia Atoll (scripts/packages.sh, ARCHITECTURE.md 13.3)
	debhelper dpkg-dev dh-apparmor
	# chrony is installed only inside the ISO (osixia-atoll-station in
	# debian/control). Installing it here would replace the developer's
	# time service.
	# the system of our ISO (osixia-atoll-system, ARCHITECTURE.md 13.3): its
	# Debian trees, and that of the images of the system VMs (scripts/sysvm-image.sh),
	# built without root in a user namespace
	mmdebstrap uidmap debian-archive-keyring
	# the ISO of an organization (osixia-atoll-org iso, ARCHITECTURE.md 6.0):
	# its partition, its EFI partition and the ISO made again; erofs-utils
	# also makes the disk of LibreOffice of the conversion VM
	xorriso erofs-utils mtools fdisk
	# labwc
	labwc wlr-randr kanshi swayidle wlopm wlsunset librsvg2-common
	# development: screen captures of the labwc session
	grim
	# vm
	qemu-system-x86 qemu-system-arm qemu-efi-aarch64 qemu-utils qemu-system-gui qemu-system-modules-spice qemu-system-modules-opengl
	libvirt-daemon libvirt-daemon-driver-qemu libvirt-clients virt-viewer libspice-client-gtk-3.0-dev ovmf swtpm swtpm-tools cloud-image-utils
	# the USB system VM: the libraries of usbredirect and aplay, copied into
	# its image
	usbredirect alsa-utils
	# the Bluetooth system VM: the libraries of bluealsad (bluez-alsa), the
	# one its sound codecs need that a station lacks, copied into its image;
	# bluez-alsa itself is not installed on the station, whose sound stays
	# PipeWire's
	libspandsp2t64
)

# recent reports whether version $2 is at least $3 for the command $1.
recent() {
	command -v "$1" >/dev/null && [ "$(printf '%s\n%s\n' "$3" "$2" | sort -V | head -1)" = "$3" ]
}
go_version() { go env GOVERSION 2>/dev/null | sed 's/^go//'; }
node_version() { node --version 2>/dev/null | sed 's/^v//'; }

recent go "$(go_version)" 1.27.5 || packages+=(golang-go)
# Debian's npm package pulls hundreds of node-* packages: only without Node.js.
recent node "$(node_version)" 20 || packages+=(nodejs npm)

missing=()
for p in "${packages[@]}"; do
	dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q "install ok installed" || missing+=("$p")
done
if ((${#missing[@]})); then
	echo "Installing: ${missing[*]}"
	sudo apt-get install -y "${missing[@]}"
else
	echo "All packages are installed."
fi

# The VMs of the prototype run in the libvirt session of the user: QEMU opens
# the USB devices given to them itself, which needs write access to their
# device node. Development only: this gives the user of the active local
# session access to every USB device, where the agent will grant one device
# to one VM through qemu:///system (ARCHITECTURE.md 10.4).
usb_rule=/etc/udev/rules.d/70-osixia-atoll-dev-usb.rules
usb_rule_content='SUBSYSTEM=="usb", ENV{DEVTYPE}=="usb_device", TAG+="uaccess"'
if [ "$(cat "$usb_rule" 2>/dev/null)" != "$usb_rule_content" ]; then
	echo "Installing $usb_rule: USB devices for the development VMs"
	echo "$usb_rule_content" | sudo tee "$usb_rule" >/dev/null
	sudo udevadm control --reload
	sudo udevadm trigger --subsystem-match=usb --action=change
fi

# The voice of the screen reader, Pocket TTS, from atoll/pocket-tts: not in Debian or
# Ubuntu (ARCHITECTURE.md 10.8).
bash "$(dirname "$0")/install-pocket-tts.sh"

# apt may provide versions too old for the prototype.
status=0
recent go "$(go_version)" 1.27.5 || { echo "Go 1.27.5 or later is needed: https://go.dev/dl/" >&2; status=1; }
recent node "$(node_version)" 20 || { echo "Node.js 20 or later is needed, for example through nvm." >&2; status=1; }
exit $status
