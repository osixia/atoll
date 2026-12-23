#!/bin/sh
# Installs the Osixia Atoll service in a Linux islet: run with sudo from this disc.
set -eu
here=$(dirname "$(readlink -f "$0")")
[ "$(id -u)" = 0 ] || { echo "Lancez : sudo sh $0" >&2; exit 1; }
case "$(uname -m)" in
 x86_64) arch=amd64; suffix=; efi=X64; grub=x64;;
 aarch64|arm64) arch=arm64; suffix=-arm64; efi=AA64; grub=aa64;;
 *) echo "Ce type d’ordinateur n’est pas pris en charge." >&2; exit 1;;
esac
# Finish optional package installation before replacing a running guest agent and
# starting its bounded health check.
if command -v apt-get >/dev/null; then
	apt-get install -y spice-vdagent || echo "spice-vdagent n'a pas pu être installé."
	if command -v nautilus >/dev/null; then
		apt-get install -y python3-nautilus || echo "python3-nautilus n'a pas pu être installé : « Envoyer vers… » manquera dans Fichiers."
	fi
fi
install -d -o root -g root -m 0755 /usr/local/libexec/osixia-atoll /usr/local/lib/osixia-atoll/guest
install -o root -g root -m 0755 "$here/osixia-atoll-guest-agent$suffix" /usr/local/libexec/osixia-atoll/guest-updater
/usr/local/libexec/osixia-atoll/guest-updater install-update "$here/guest-updates/linux-$arch.atupd" "$here/guest-updates/update-key.pub"
ln -sfn /usr/local/lib/osixia-atoll/guest/osixia-atoll-guest-agent /usr/local/bin/osixia-atoll-guest-agent
cat >/etc/systemd/user/osixia-atoll-guest-agent.service <<'UNIT'
[Unit]
Description=Osixia Atoll guest service
After=pipewire.service wireplumber.service
# Only the session of a person: never that of the login screen, whose
# account would take the place of the person and receive nothing.
ConditionUser=!@system
ConditionPathExists=/dev/virtio-ports/net.osixia.atoll.guest-agent

[Service]
ExecStart=/usr/local/libexec/osixia-atoll/guest-updater supervise
Restart=always
RestartSec=2

[Install]
WantedBy=default.target
UNIT
cat >/etc/systemd/system/osixia-atoll-guest-update.socket <<'UNIT'
[Unit]
Description=Osixia Atoll signed guest updates
[Socket]
ListenStream=/run/osixia-atoll-guest-update.sock
SocketMode=0666
Backlog=4
[Install]
WantedBy=sockets.target
UNIT
cat >/etc/systemd/system/osixia-atoll-guest-update.service <<'UNIT'
[Unit]
Description=Osixia Atoll signed guest updater
StartLimitIntervalSec=60
StartLimitBurst=12
[Service]
ExecStart=/usr/local/libexec/osixia-atoll/guest-updater update-service
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/usr/local/lib/osixia-atoll/guest
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX
CapabilityBoundingSet=
UMask=0022
MemoryMax=128M
TasksMax=16
Environment=GOMAXPROCS=2
RuntimeMaxSec=120
UNIT
# Tells the computer, before the login screen, that the system of the islet
# has started: it then gives the islet its network and USB devices
# (ARCHITECTURE.md 11.1). It only holds the port open, opened by systemd
# before the account changes; nothing goes through it.
cat >/etc/systemd/system/osixia-atoll-presence.service <<'UNIT'
[Unit]
Description=Osixia Atoll presence
Before=systemd-user-sessions.service
StartLimitIntervalSec=0
[Service]
ExecStart=/usr/bin/env sleep infinity
StandardInput=file:/dev/virtio-ports/net.osixia.atoll.presence
Restart=always
RestartSec=2
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
PrivateNetwork=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=none
CapabilityBoundingSet=
MemoryMax=16M
TasksMax=4
UNIT
systemctl daemon-reload
systemctl enable --now osixia-atoll-guest-update.socket
# The session of the person may open the channels of the service: the guest agent,
# and the files port the host opens only during a send between islets.
cat >/etc/udev/rules.d/70-osixia-atoll.rules <<'RULE'
SUBSYSTEM=="virtio-ports", ATTR{name}=="net.osixia.atoll.guest-agent", TAG+="uaccess"
SUBSYSTEM=="virtio-ports", ATTR{name}=="net.osixia.atoll.files", TAG+="uaccess"
SUBSYSTEM=="virtio-ports", ATTR{name}=="net.osixia.atoll.presence", TAG+="systemd", ENV{SYSTEMD_WANTS}+="osixia-atoll-presence.service"
RULE
udevadm control --reload
udevadm trigger --subsystem-match=virtio-ports
systemctl --global enable osixia-atoll-guest-agent.service
# « Envoyer vers… » in the right click of Files (GNOME) and Dolphin (KDE), and
# « Envoyer des fichiers » in the menu of the applications: each only runs
# osixia-atoll-guest-agent send.
install -D -m 0644 "$here/osixia-atoll-send.py" /usr/share/nautilus-python/extensions/osixia-atoll-send.py
install -D -m 0644 "$here/osixia-atoll-send.desktop" /usr/share/kio/servicemenus/osixia-atoll-send.desktop
install -D -m 0644 "$here/osixia-atoll-send-files.desktop" /usr/share/applications/osixia-atoll-send-files.desktop
# The sizes of the screens in Atoll go through the SPICE agent; the right
# click of Files needs its Python extensions.
# Atoll starts with a new firmware, which only finds the fallback boot loader.
if [ -d /boot/efi/EFI ] && [ ! -e /boot/efi/EFI/BOOT/BOOT${efi}.EFI ]; then
	for name in debian ubuntu fedora; do
		if [ -e "/boot/efi/EFI/$name/shim${grub}.efi" ] || [ -e "/boot/efi/EFI/$name/grub${grub}.efi" ]; then
			mkdir -p /boot/efi/EFI/BOOT
			cp -n "/boot/efi/EFI/$name"/* /boot/efi/EFI/BOOT/ 2>/dev/null || true
			if [ -e /boot/efi/EFI/BOOT/shim${grub}.efi ]; then
				cp /boot/efi/EFI/BOOT/shim${grub}.efi /boot/efi/EFI/BOOT/BOOT${efi}.EFI
			else
				cp /boot/efi/EFI/BOOT/grub${grub}.efi /boot/efi/EFI/BOOT/BOOT${efi}.EFI
			fi
			break
		fi
	done
fi
echo "Service installé : il démarrera à votre prochaine ouverture de session."
systemctl --machine="${SUDO_USER:-root}@.host" --user daemon-reload 2>/dev/null || true
systemctl --machine="${SUDO_USER:-root}@.host" --user restart osixia-atoll-guest-agent.service 2>/dev/null || true
