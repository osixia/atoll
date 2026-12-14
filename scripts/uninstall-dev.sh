#!/usr/bin/env bash
# Called after the user's environments have shut down, by dev-workflow.sh.
# Keep the checkout, guest disks and private configuration for a later reinstall.
# DESTDIR only stages file removal for tests; it never touches the real machine.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $# -eq 1 ]] || { echo "Give the session account." >&2; exit 2; }
account=$1
id -u "$account" >/dev/null
destination=${DESTDIR:-}
if [[ -n $destination ]]; then
	destination=$(readlink -m -- "$destination")
	[[ $destination != / ]] || { echo "DESTDIR must name a staging directory, not /." >&2; exit 2; }
fi
if [[ -z $destination ]]; then
	((EUID == 0)) || { echo "Use make dev-off." >&2; exit 1; }
	# Repeat the guard under the intended session account before touching the
	# host protections. A failed libvirt query must keep the installation.
	guest_names=$(runuser -u "$account" -- env "XDG_RUNTIME_DIR=/run/user/$(id -u "$account")" virsh -c qemu:///session list --name)
	while IFS= read -r name; do
		if [[ $name = osixia-atoll-* ]]; then
			echo "Un îlot fonctionne encore : désinstallation interrompue." >&2
			exit 1
		fi
	done <<<"$guest_names"
	bash scripts/recover-dev.sh
	# Recovery is best-effort. Refuse to remove the files on which an agent
	# still running could depend.
	if systemctl is-active --quiet osixia-atoll-agent.service || systemctl is-enabled --quiet osixia-atoll-agent.service; then
		echo "L’agent fonctionne encore ou reste activé : désinstallation interrompue." >&2
		exit 1
	fi
	system_names=$(virsh -c qemu:///system list --name)
	while IFS= read -r name; do
		if [[ $name =~ ^osixia-atoll-(bluetooth|network|firewall|vpn|usb)$ ]]; then
			echo "Une VM système fonctionne encore : désinstallation interrompue." >&2
			exit 1
		fi
	done <<<"$system_names"
fi
# The session chosen at login for this account, given back: our choice only.
# A person who already chose another desktop keeps it, and no empty account
# profile is made.
accounts="$destination/var/lib/AccountsService/users"
if [[ -f $accounts/$account ]]; then
	sed -i '/^Session=osixia-atoll\(-dev\)\?$/d' "$accounts/$account"
fi
# The vaults of the people stay (/var/lib/osixia-atoll/vaults): their data.
if [[ -z $destination ]]; then
	systemctl disable --now osixia-atoll-vault.socket 2>/dev/null || true
	# The packages of Osixia Atoll (scripts/packages.sh), purged: their units,
	# accounts stay, as Debian leaves them.
	mapfile -t packages < <(dpkg-query -W -f='${Package} ${Status}\n' 'osixia-atoll-*' 2>/dev/null | awk '$4 == "installed" {print $1}')
	if ((${#packages[@]} > 0)); then
		apt-get purge -y "${packages[@]}"
	fi
fi
# The entry of the development session and its launcher (make
# install-dev-session); what scripts/install-session.sh installed before the
# packages.
rm -f "$destination/usr/share/wayland-sessions/osixia-atoll-dev.desktop" \
	"$destination/usr/local/libexec/osixia-atoll/osixia-atoll-dev-session-start" \
	"$destination/usr/share/wayland-sessions/osixia-atoll.desktop" \
	"$destination/etc/xdg/xdg-desktop-portal/osixia-atoll-portals.conf"
for program in osixia-atoll-session osixia-atoll-ui osixia-atoll-guest-gateway osixia-atoll-viewer osixia-atoll-fetch osixia-atoll-islet osixia-atoll-guest-agent osixia-atoll-guest-agent.exe; do
	rm -f "$destination/usr/local/bin/$program"
done
rm -rf -- "$destination/usr/local/share/osixia-atoll/labwc"
rm -f "$destination/etc/systemd/system/osixia-atoll-agent.service.d/osixia-atoll-dev.conf"
rmdir "$destination/etc/systemd/system/osixia-atoll-agent.service.d" 2>/dev/null || true
# What scripts/install-agent.sh installed before the packages.
if [[ -z $destination ]]; then
	# The automatic updates of the distribution, given back.
	masked=/var/lib/osixia-atoll/agent/masked-update-units
	if [[ -f $masked ]]; then
		while read -r unit; do
			[[ $unit =~ ^[A-Za-z0-9@._-]+$ ]] && systemctl unmask "$unit" >/dev/null 2>&1 || true
		done <"$masked"
		rm -f "$masked"
	fi
	# The index of the files walks them again.
	bash scripts/updatedb-prune.sh remove
fi
rm -f "$destination/etc/apt/apt.conf.d/99osixia-atoll-updates"
rm -f "$destination/etc/systemd/system/osixia-atoll-agent.service" \
	"$destination/etc/systemd/system/osixia-atoll-vault.socket" \
	"$destination/etc/systemd/system/osixia-atoll-vault@.service" \
	"$destination/usr/local/libexec/osixia-atoll/vault" \
	"$destination/etc/pipewire/client.conf.d/90-osixia-atoll-capture.conf" \
	"$destination/etc/NetworkManager/conf.d/90-osixia-atoll-connectivity.conf" \
	"$destination/run/NetworkManager/conf.d/91-osixia-atoll-connectivity.conf" \
	"$destination/etc/udev/rules.d/70-osixia-atoll-dev-usb.rules" \
	"$destination/usr/local/libexec/osixia-atoll/osixia-atoll-agent" \
	"$destination/usr/local/libexec/osixia-atoll/recover" \
	"$destination/usr/local/bin/osixia-atoll" \
	"$destination/usr/share/polkit-1/actions/net.osixia.atoll.recover.policy" \
	"$destination/usr/local/share/applications/osixia-atoll-recover.desktop"
for vm in usbvm vpnvm fwvm netvm btvm; do
	rm -rf -- "$destination/usr/local/share/osixia-atoll/$vm"
done
rm -rf -- "$destination/run/osixia-atoll" "$destination/usr/local/libexec/osixia-atoll/pocket-tts"
if [[ -z $destination ]]; then
	systemctl daemon-reload
	systemctl reset-failed osixia-atoll-agent.service 2>/dev/null || true
	udevadm control --reload
	udevadm trigger --subsystem-match=usb --action=change
	echo "Les paquets partagés, les réglages privés et les disques sont conservés."
fi
