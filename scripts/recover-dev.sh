#!/usr/bin/env bash
# Puts the development computer back as it was without Osixia Atoll: stops and
# disables osixia-atoll-agent, gives the cards and the USB controllers back to the host,
# and removes its rules, links and settings. Its VMs of the session (the
# environments) and its saved Wi-Fi passwords (/var/lib/osixia-atoll/agent) stay.
# make dev sets everything up again (scripts/install-packages.sh).
#
# Each step goes on when another fails: on a computer without network or
# keyboard, as much as possible must come back. Run with sudo.
set -u

if [[ $EUID -ne 0 ]]; then
	echo "Run with sudo: sudo bash scripts/recover-dev.sh" >&2
	exit 1
fi

step() { echo "== $*"; }

# Restrict driver restoration to the cards of Atoll's system VMs, read from
# libvirt before they stop: the page Protection gives them, nothing else
# lists them. In particular, never unbind the VFIO devices of an unrelated
# virtual machine. libvirt gives them back itself when it stops them; this
# is for what it leaves on vfio-pci.
declare -A assigned=()
for vm in usb network; do
	xml=$(virsh -c qemu:///system dumpxml "osixia-atoll-$vm" 2>/dev/null) || continue
	# The source of a PCI host device has no type, unlike the address of a
	# device inside the VM.
	while IFS=' ' read -r domain bus slot function; do
		assigned["$(printf '%04x:%02x:%02x.%x' "$domain" "$bus" "$slot" "$function")"]=1
	done < <(grep -oE "<address domain='0x[0-9a-fA-F]{1,4}' bus='0x[0-9a-fA-F]{1,2}' slot='0x[0-9a-fA-F]{1,2}' function='0x[0-7]'" <<<"$xml" | sed -E "s/[^']*'([^']*)'/\1 /g; s/ $//")
done

step "Stopping the agent, for good"
systemctl disable --now osixia-atoll-agent.service 2>/dev/null

step "Stopping the system VMs: libvirt gives their cards back to the host"
for vm in bluetooth network firewall vpn usb; do
	virsh -c qemu:///system destroy "osixia-atoll-$vm" 2>/dev/null
done

step "Removing the rules"
nft delete table inet osixia-atoll 2>/dev/null

step "Removing the links"
for dev in /sys/class/net/at-*; do
	[[ -e $dev ]] && ip link delete "$(basename "$dev")"
done

step "Giving the relayed network cards back"
conf=/run/NetworkManager/conf.d/90-osixia-atoll-relay.conf
if [[ -f $conf ]]; then
	for name in $(grep -o 'interface-name:[^;]*' "$conf" | cut -d: -f2); do
		tc qdisc del dev "$name" ingress 2>/dev/null
		sysctl -q -w "net.ipv6.conf.$name.disable_ipv6=0"
	done
	rm -f "$conf"
fi
rm -f /run/systemd/timesyncd.conf.d/90-osixia-atoll.conf
rm -f /etc/modules-load.d/osixia-atoll.conf

step "Giving the USB and network controllers back to their drivers"
for pci in "${!assigned[@]}"; do
	path=/sys/bus/pci/drivers/vfio-pci/$pci
	[[ -e $path ]] || continue
	echo "$pci" >/sys/bus/pci/drivers/vfio-pci/unbind
	echo >"/sys/bus/pci/devices/$pci/driver_override"
	echo "$pci" >/sys/bus/pci/drivers_probe
done

step "Giving the PCIe ports of the Thunderbolt controllers back to the host"
# Held from the host while the USB VM had their controller (osixia-atoll-usbvm,
# agent/internal/devhardware/thunderbolt.go).
for port in /sys/bus/pci/devices/*; do
	[[ $(cat "$port/driver_override" 2>/dev/null) = osixia-atoll-usbvm ]] || continue
	echo >"$port/driver_override"
	basename "$port" >/sys/bus/pci/drivers_probe
	echo 1 >"$port/rescan"
done

step "Looking for network cards left without a driver"
# A card reset for its VM can stay off its bus for minutes, and the single probe
# above then fails for good. Probe again while waiting, only once it answers,
# and carry on after a bounded time: the Wi-Fi and the USB must not wait for it.
lost=()
for pci in "${!assigned[@]}"; do
	path=/sys/bus/pci/devices/$pci
	[[ $(cat "$path/class" 2>/dev/null) = 0x02* && ! -e $path/driver ]] && lost+=("$(basename "$path")")
done
for ((card_pass = 0; ${#lost[@]} && card_pass < 24; card_pass++)); do
	missing=false
	for pci in "${lost[@]}"; do
		path=/sys/bus/pci/devices/$pci
		[[ -e $path/driver ]] && continue
		[[ $(od -A n -t x1 -N 2 "$path/config" 2>/dev/null) = " ff ff" ]] || echo "$pci" >/sys/bus/pci/drivers_probe
		[[ -e $path/driver ]] || missing=true
	done
	$missing || break
	sleep 5
done

step "Letting the host use its USB devices again"
echo 1 >/sys/module/usbcore/parameters/authorized_default
for bus in /sys/bus/usb/devices/usb*; do
	echo 1 >"$bus/authorized_default"
	echo 1 >"$bus/interface_authorized_default"
done
# Returning a controller enumerates its devices asynchronously. Hubs behind
# docks, and their children, may appear after the first pass through sysfs.
# Already present devices can retain authorized=0 despite the new defaults.
for ((usb_pass = 0; usb_pass < 30; usb_pass++)); do
	for device in /sys/bus/usb/devices/*/authorized; do
		# Interfaces must be authorized below, together with drivers_probe.
		[[ ${device%/authorized} = *:* ]] && continue
		[[ -f $device && $(cat "$device" 2>/dev/null) = 0 ]] && echo 1 >"$device"
	done
	for interface in /sys/bus/usb/devices/*:*; do
		[[ -f $interface/authorized ]] || continue
		if [[ $(cat "$interface/authorized" 2>/dev/null) = 0 ]]; then
			echo 1 >"$interface/authorized"
			basename "$interface" >/sys/bus/usb/drivers_probe
		fi
	done
	sleep 0.5
done

step "Restarting the network of the host"
nmcli general reload conf 2>/dev/null
for dev in $(nmcli -t -f DEVICE,TYPE device 2>/dev/null | awk -F: '$2 == "wifi" || $2 == "ethernet" { print $1 }'); do
	nmcli device set "$dev" managed yes 2>/dev/null
done
systemctl restart NetworkManager systemd-resolved
systemctl try-restart systemd-timesyncd

step "What the computer has now"
ip -br addr | grep -v '^lo'
ip route show default
for pci in "${!assigned[@]}"; do
	[[ $(basename "$(readlink -f "/sys/bus/pci/devices/$pci/driver" 2>/dev/null)") = vfio-pci ]] && echo "Still on vfio-pci: $pci"
done
for pci in "${lost[@]}"; do
	# Read last, well after the probe: a card can take its driver then fall off
	# its bus again as soon as it sees the cable.
	if [[ -e /sys/bus/pci/devices/$pci/driver && $(od -A n -t x1 -N 2 "/sys/bus/pci/devices/$pci/config" 2>/dev/null) != " ff ff" ]]; then
		echo "Network card $pci found again. If it does not connect, restart the computer."
	else
		echo "Network card $pci is not back: restart the computer."
	fi
done
# The session of the person who ran this: their environments stay on, as said.
if [[ -n ${SUDO_USER:-} ]]; then
	running=$(sudo -u "$SUDO_USER" env "XDG_RUNTIME_DIR=/run/user/$SUDO_UID" virsh -c qemu:///session list --name 2>/dev/null | grep -v '^$' | tr '\n' ' ')
	[[ -n $running ]] && echo "Still running, without network: $running(bash scripts/vm.sh stop <name>)"
fi
echo "Done. To set Osixia Atoll up again: make dev"
