#!/usr/bin/env bash
# Installs the packages of Osixia Atoll built by scripts/packages.sh, for make
# dev (ARCHITECTURE.md 13.3); explicit administrator action, run by sudo.
#
#   sudo bash scripts/install-packages.sh [--dev-hardware] [--dev-session] PACKAGE.deb…
#
# osixia-atoll-agent serves the account whose session is shown on the screen
# (ARCHITECTURE.md 6.2). A drop-in of its unit gives the settings of
# development, kept from one run to the next:
#   OSIXIA_ATOLL_USBVM_DEVICES   host USB devices given one by one to the USB
#                                VM (vendor:product,…), for a computer
#                                without IOMMU
#   OSIXIA_ATOLL_HOST_EXTRA_LINKS links the computer may use besides the
#                                firewall VM (docker0,br-*,veth*…)
#   OSIXIA_ATOLL_VAULT_SUSPEND   true wipes the key of the vault while the
#                                computer is locked (ARCHITECTURE.md 11.1.3)
# --dev-hardware loads the modules of the USB VM now, turns on BlueZ for the
# Bluetooth the USB VM relays, and waits for the system VMs.
# --dev-session installs the login entry « Atoll — développement » and its
# launcher (make install-dev-session), development tools kept out of the
# packages; without package, only them.
#
# osixia-atoll-agent is restarted only when one of its packages, or of the
# system VMs, is installed, when it does not run, or when the socket of the
# guest gateway is made: the packages of the interface alone leave it, its
# system VMs and the islets alone.
#
# The installation of before (scripts under /usr/local, agent.env, masked
# units, updatedb.conf, the session of install-session.sh) is taken away
# first, its settings kept in the drop-in.
set -euo pipefail
cd "$(dirname "$0")/.."
dev_hardware=false
dev_session=false
while [[ ${1:-} == --* ]]; do
	case $1 in
	--dev-hardware) dev_hardware=true ;;
	--dev-session) dev_session=true ;;
	*) echo "Unknown option: $1" >&2; exit 2 ;;
	esac
	shift
done
if ((EUID != 0)); then
	echo "Run with sudo: sudo bash scripts/install-packages.sh [--dev-hardware] [--dev-session] PACKAGE.deb…" >&2
	exit 1
fi
(($# > 0)) || $dev_session || { echo "Give the packages to install (scripts/packages.sh)." >&2; exit 2; }
# The packages that osixia-atoll-agent does not run: installing them alone
# does not restart it.
interface_packages=" osixia-atoll-ui osixia-atoll-fetch osixia-atoll-viewer osixia-atoll-guest-gateway osixia-atoll-session osixia-atoll-islet-builder osixia-atoll-desktop osixia-atoll-station "
agent_changed=false
gateway_changed=false
for deb in "$@"; do
	[[ $deb == bin/deb/*.deb && -f $deb ]] || { echo "Not a package of bin/deb: $deb" >&2; exit 1; }
	package=$(basename "$deb")
	package=${package%%_*}
	[[ $interface_packages == *" $package "* ]] || agent_changed=true
	[[ $package != osixia-atoll-guest-gateway ]] || gateway_changed=true
done

# The login entry of the development session, and its launcher.
dev_session_entry=/usr/share/wayland-sessions/osixia-atoll-dev.desktop
dev_session_start=/usr/local/libexec/osixia-atoll/osixia-atoll-dev-session-start
install_dev_session() {
	install -D -m 0755 ui/deploy/session/osixia-atoll-dev-session-start "$dev_session_start"
	install -D -m 0644 ui/deploy/session/osixia-atoll-dev.desktop "$dev_session_entry"
}
if $dev_session; then
	install_dev_session
	if (($# == 0)); then
		echo "Development session entry installed; the checkout is selected by each account."
		exit 0
	fi
fi
if $dev_hardware; then
	command -v runuser >/dev/null || { echo "Missing runuser (util-linux): needed to check the agent as the session account." >&2; exit 1; }
	[[ -x bin/osixia-atoll-dev-hardware ]] || { echo "Build the development hardware helper first: make build" >&2; exit 1; }
fi
# An image of a system VM older than the code of osixia-atoll-agent may not speak
# its contract any more: its agent refuses what it does not know, and the
# VM starts again in a loop (essai du 27 octobre 2026).
for vm in usbvm vpnvm fwvm netvm btvm; do
	[[ -f bin/$vm/initramfs.cpio && -f bin/$vm/sources ]] || continue
	if [[ ! -f bin/$vm/VERSIONS ]]; then
		echo "The image bin/$vm has no versions: make dev builds it." >&2
		exit 1
	fi
	mapfile -t sources <bin/$vm/sources
	if [[ ${#sources[@]} -gt 0 && -n "$(find "${sources[@]}" -maxdepth 1 -name '*.go' ! -name '*_test.go' -newer "bin/$vm/initramfs.cpio" -print -quit)" ]]; then
		echo "The image bin/$vm is older than the code of osixia-atoll-agent: make dev builds it." >&2
		exit 1
	fi
done

dropin_dir=/etc/systemd/system/osixia-atoll-agent.service.d
dropin=$dropin_dir/osixia-atoll-dev.conf
old_env=/etc/osixia-atoll/agent.env

# The units of before the renaming (host-agent.service), taken away once;
# the settings of the development session kept.
if [[ -e /etc/systemd/system/host-agent.service.d || -e /usr/lib/systemd/system/host-agent.service ]]; then
	echo "== Retrait de host-agent.service (renommé osixia-atoll-agent.service)"
	systemctl stop host-agent.service 2>/dev/null || true
	systemctl disable host-agent.service 2>/dev/null || true
	if [[ -d /etc/systemd/system/host-agent.service.d && ! -e $dropin_dir ]]; then
		mv /etc/systemd/system/host-agent.service.d "$dropin_dir"
	fi
	rm -rf /etc/systemd/system/host-agent.service.d
fi

# setting NAME: its value in the drop-in, else in agent.env of before, else
# in the environment of this command. Never sourced as shell code.
setting() {
	local name=$1 value=""
	if [[ -f $dropin ]] && grep -q "^Environment=$name=" "$dropin"; then
		value=$(sed -n "s/^Environment=$name=//p" "$dropin" | tail -n 1)
	elif [[ -f $old_env ]] && grep -q "^$name=" "$old_env"; then
		value=$(sed -n "s/^$name=//p" "$old_env" | tail -n 1)
	else
		value=${!name:-}
	fi
	printf '%s' "$value"
}
usb_devices=$(setting OSIXIA_ATOLL_USBVM_DEVICES)
extra_links=$(setting OSIXIA_ATOLL_HOST_EXTRA_LINKS)
vault_suspend=$(setting OSIXIA_ATOLL_VAULT_SUSPEND)
vault_suspend=${vault_suspend:-false}
[[ $vault_suspend == true || $vault_suspend == false ]] || { echo "OSIXIA_ATOLL_VAULT_SUSPEND is true or false." >&2; exit 1; }
[[ $usb_devices =~ ^[0-9a-fA-F:,]*$ ]] || { echo "OSIXIA_ATOLL_USBVM_DEVICES: vendor:product separated by commas." >&2; exit 1; }
[[ $extra_links =~ ^[A-Za-z0-9_.*,-]*$ ]] || { echo "OSIXIA_ATOLL_HOST_EXTRA_LINKS: link names separated by commas." >&2; exit 1; }

# The installation of before, by scripts/install-agent.sh, taken away once.
if [[ -e /usr/local/libexec/osixia-atoll/host-agent || -e /etc/systemd/system/host-agent.service ]]; then
	echo "== Retrait de l’installation précédente (/usr/local)"
	systemctl stop host-agent.service 2>/dev/null || true
	systemctl disable osixia-atoll-vault.socket host-agent.service 2>/dev/null || true
	masked=/var/lib/osixia-atoll/agent/masked-update-units
	if [[ -f $masked ]]; then
		while read -r unit; do
			[[ $unit =~ ^[A-Za-z0-9@._-]+$ ]] && systemctl unmask "$unit" >/dev/null 2>&1 || true
		done <"$masked"
		rm -f "$masked"
	fi
	bash scripts/updatedb-prune.sh remove
	rm -f /etc/apt/apt.conf.d/99osixia-atoll-updates \
		/etc/systemd/system/host-agent.service \
		/etc/systemd/system/osixia-atoll-vault.socket \
		/etc/systemd/system/osixia-atoll-vault@.service \
		/etc/pipewire/client.conf.d/90-osixia-atoll-capture.conf \
		/etc/NetworkManager/conf.d/90-osixia-atoll-connectivity.conf \
		/etc/modules-load.d/osixia-atoll.conf \
		/usr/local/libexec/osixia-atoll/host-agent \
		/usr/local/libexec/osixia-atoll/vault \
		/usr/local/libexec/osixia-atoll/recover \
		/usr/local/bin/osixia-atoll \
		/usr/local/share/applications/osixia-atoll-recover.desktop
	rm -rf /usr/local/libexec/osixia-atoll/file-relay-root \
		/usr/local/libexec/osixia-atoll/guest-updates
	for vm in usbvm vpnvm fwvm netvm btvm portal; do
		rm -rf "/usr/local/share/osixia-atoll/$vm"
	done
	systemctl daemon-reload
fi

# The session of before, by scripts/install-session.sh under /usr/local,
# taken away once; the entry of the development session follows the new
# launcher. The entry Osixia Atoll is now that of osixia-atoll-session.
if [[ -e /usr/local/bin/osixia-atoll-session || -e /usr/local/bin/osixia-atoll-ui ]]; then
	echo "== Retrait de la session installée sous /usr/local"
	for program in osixia-atoll-session osixia-atoll-ui osixia-atoll-guest-gateway osixia-atoll-viewer osixia-atoll-fetch osixia-atoll-islet osixia-atoll-guest-agent osixia-atoll-guest-agent.exe; do
		rm -f "/usr/local/bin/$program"
	done
	rm -rf /usr/local/share/osixia-atoll/labwc
	rmdir /usr/local/share/osixia-atoll 2>/dev/null || true
	rm -f /etc/xdg/xdg-desktop-portal/osixia-atoll-portals.conf
	[[ ! -e $dev_session_entry ]] || install_dev_session
fi

install -d -m 0755 "$dropin_dir"
cat >"$dropin.new" <<EOF
# Written by scripts/install-packages.sh (make dev): the settings of
# development.
[Service]
Environment=OSIXIA_ATOLL_USBVM_DEVICES=$usb_devices
Environment=OSIXIA_ATOLL_HOST_EXTRA_LINKS=$extra_links
Environment=OSIXIA_ATOLL_VAULT_SUSPEND=$vault_suspend
EOF
chmod 0644 "$dropin.new"
mv -f "$dropin.new" "$dropin"
rm -f "$old_env"

echo "== Installation des paquets"
apt-get install -y --allow-downgrades "${@/#/./}"

if $dev_hardware; then
	# Loaded at each start by the package of the USB VM; now too.
	if [[ -f /usr/lib/modules-load.d/osixia-atoll-vhci.conf ]]; then
		modprobe hci_vhci
		modprobe vhci_hcd
	fi
	systemctl enable --now bluetooth.service
fi

systemctl daemon-reload
systemctl enable --now osixia-atoll-vault.socket
# The guest gateway, a system service (ARCHITECTURE.md 7.1), started again
# with its new program; the guest agents and the interface reconnect alone.
# Its socket made now, root's: osixia-atoll-agent gives it to the session
# account when it starts, so it starts again too.
if [[ -f /usr/lib/systemd/system/osixia-atoll-guest-gateway.socket ]]; then
	if ! systemctl is-active --quiet osixia-atoll-guest-gateway.socket; then
		systemctl enable --now osixia-atoll-guest-gateway.socket
		agent_changed=true
	fi
	systemctl enable osixia-atoll-guest-gateway.service
	if $gateway_changed; then
		systemctl restart osixia-atoll-guest-gateway.service
	else
		systemctl start osixia-atoll-guest-gateway.service
	fi
fi
systemctl enable osixia-atoll-agent.service
if $agent_changed || ! systemctl is-active --quiet osixia-atoll-agent.service; then
	systemctl restart osixia-atoll-agent.service
fi
systemctl is-active --quiet osixia-atoll-agent.service
# The system VMs are waited for by make dev once the interface is reloaded:
# the firewall VM runs only for the Osixia Atoll session that interface claims
# (ARCHITECTURE.md 11.6.5), which an interface older than the agent cannot.
