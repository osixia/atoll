#!/bin/bash
# Builds an islet from its recipe, as root, in the VM of osixia-atoll-islet build
# (ARCHITECTURE.md 12.9), then stops it. Its output goes to the serial
# console, which osixia-atoll-islet reads; its last line says how it ended.
#
#   osixia-atoll-build.sh build   from the disc "cidata": runs the setup.sh of the
#                          recipe, installs the Osixia Atoll service and
#                          this script for the next builds, removes cloud-init
#   osixia-atoll-build.sh finish  from the disk: what each islet must not share
#                          with another built from it goes, then the disk is
#                          trimmed for its export
#   osixia-atoll-build.sh unit    from systemd: the mode the hypervisor gives
#                          (fw_cfg), never a disc or a device of an islet
set -uo pipefail

console=/dev/ttyS0
case "${1:-}" in
build | finish)
	# The login prompt of the serial console hangs it up as it starts, and
	# what this script writes would be lost: none until the next start.
	systemctl mask --runtime --now serial-getty@ttyS0.service >/dev/null 2>&1 || true
	;;
esac
[ -w "$console" ] && exec >"$console" 2>&1

status=FAILED
finish() {
	rm -f /etc/apt/apt.conf.d/90-osixia-atoll-build
	echo "ATOLL-BUILD-$status"
	sync
	systemctl poweroff --no-block 2>/dev/null || poweroff -f
}

fwcfg=/sys/firmware/qemu_fw_cfg/by_name/opt/net.osixia.atoll.build/raw
installed=/usr/local/libexec/osixia-atoll/osixia-atoll-build.sh

case "${1:-}" in
unit)
	modprobe qemu_fw_cfg 2>/dev/null || true
	[ -r "$fwcfg" ] || exit 0
	mode=$(head -c 16 "$fwcfg")
	case "$mode" in
	build)
		seed=/run/osixia-atoll-build/seed
		mkdir -p "$seed"
		mount -o ro LABEL=cidata "$seed" || { trap finish EXIT; echo "Le disque de la recette manque."; exit 1; }
		exec bash "$seed/osixia-atoll-build.sh" build
		;;
	finish) exec bash "$installed" finish ;;
	*) exit 0 ;;
	esac
	;;
build)
	trap finish EXIT
	set -e
	seed=$(dirname "$(readlink -f "$0")")
	tools=/run/osixia-atoll-build/tools
	mkdir -p "$tools"
	mount -o ro LABEL=OSIXIA-ATOLL "$tools"
	# No question on a configuration file while nobody is at the screen.
	printf 'Dpkg::Options { "--force-confdef"; "--force-confold"; };\nAPT::Get::Assume-Yes "true";\n' >/etc/apt/apt.conf.d/90-osixia-atoll-build
	echo "== Recette"
	export OSIXIA_ATOLL_BUILD_FILES="$seed/files" OSIXIA_ATOLL_BUILD_COMMON="$seed/common" DEBIAN_FRONTEND=noninteractive
	bash "$seed/setup.sh"
	echo "== Service Osixia Atoll"
	sh "$tools/osixia-atoll-install-guest-agent.sh"
	echo "== Constructions suivantes"
	install -d -m 0755 /usr/local/libexec/osixia-atoll
	install -m 0755 "$seed/osixia-atoll-build.sh" "$installed"
	cat >/etc/systemd/system/osixia-atoll-build.service <<UNIT
[Unit]
Description=Osixia Atoll islet build, only when its builder asks
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=$installed unit

[Install]
WantedBy=multi-user.target
UNIT
	systemctl enable osixia-atoll-build.service
	# cloud-init would look for a configuration at each start, on any disc
	# labelled cidata: an islet keeps none of it.
	if [ -d /etc/cloud ] || command -v cloud-init >/dev/null; then
		echo "== Retrait de cloud-init"
		if command -v apt-get >/dev/null; then
			apt-get purge -y cloud-init cloud-guest-utils cloud-initramfs-growroot || apt-get purge -y cloud-init
			apt-get autoremove -y --purge
		elif command -v dnf >/dev/null; then
			dnf remove -y cloud-init
		fi
		rm -rf /etc/cloud /var/lib/cloud
	fi
	umount "$tools" || true
	status=OK
	;;
finish)
	trap finish EXIT
	set -e
	echo "== Ce qui ne se partage pas"
	if command -v apt-get >/dev/null; then
		apt-get clean
		rm -rf /var/lib/apt/lists/*
	elif command -v dnf >/dev/null; then
		dnf clean all
	fi
	# Each islet gets its own identifiers at its first start.
	: >/etc/machine-id
	rm -f /var/lib/dbus/machine-id /etc/ssh/ssh_host_*
	rm -rf /var/lib/systemd/random-seed /tmp/* /var/tmp/*
	journalctl --rotate >/dev/null 2>&1 || true
	journalctl --vacuum-time=1s >/dev/null 2>&1 || true
	find /var/log -type f -exec truncate -s 0 {} + 2>/dev/null || true
	echo "== Disque"
	fstrim -av || true
	status=OK
	;;
*)
	echo "usage: osixia-atoll-build.sh build|finish|unit" >&2
	exit 2
	;;
esac
