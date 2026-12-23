#!/usr/bin/env bash
# Usage: bash scripts/tests/iso-uefi.sh DEVELOPMENT.iso
# Only a local development ISO with systemd.debug_shell=/dev/ttyS0.
# Use an empty organization to install unattended on a new virtual disk.
set -euo pipefail
umask 077
cd_root=$(cd "$(dirname "$0")/../.." && pwd)
probe=$cd_root/scripts/tests/iso-boot.sh
org=$cd_root/bin/osixia-atoll-org
if ((EUID == 0 || $# != 1)) || [[ ! -f $1 || ! -x $org || ! -w /dev/kvm ]]; then
	echo "Expected a development ISO, bin/osixia-atoll-org and KVM access as a regular user." >&2
	exit 2
fi
iso=$(realpath "$1")
work=$(mktemp -d "$cd_root/bin/iso-uefi.XXXXXXXX")
echo "Local test disk, firmware, TPM and logs: $work"
cd "$work"
"$org" ca -name Essai test-ca.key >/dev/null
"$org" keygen test.key >/dev/null
"$org" certify -ca test-ca.key -pub test.pub -name Essai -out test.crt
"$org" file -key test.key -certificate test.crt -authority test-ca.crt -out test.atollorg
"$org" iso -in "$iso" -file test.atollorg -out install.iso >seal.log 2>&1
cp /usr/share/OVMF/OVMF_VARS_4M.fd vars.fd
qemu-img create -q -f qcow2 disk.qcow2 40G
mkdir tpm
# Keep the serial login of a development image from competing with its
# debug shell. The drop-in lives only in this VM, for the current boot.
getty=$(printf '[Unit]\nConditionPathExists=/run/atoll-test-enable-getty\n' | base64 -w0)

# Keep the firmware, TPM and disk together for the two installed boots.
boot() (
	set -e
	name=$1
	mkdir "$name"
	swtpm socket --tpm2 --tpmstate dir=tpm --ctrl type=unixio,path="$name/tpm" --terminate >"$name/tpm.log" 2>&1 &
	tpm=$!
	trap 'kill "$tpm" 2>/dev/null || true' EXIT
	for _ in {1..100}; do [[ ! -S $name/tpm ]] || break; sleep .1; done
	[[ -S $name/tpm ]]
	extra=()
	if [[ $name == install ]]; then
		extra=(-device qemu-xhci -drive if=none,id=stick,format=raw,readonly=on,file=install.iso
		       -device usb-storage,drive=stick,removable=on,bootindex=1)
	fi
	mkfifo "$name/serial.in" "$name/serial.out"
	exec 3<>"$name/serial.in"
	# Bound the output even if the guest floods its console.
	: >"$name/console.log"
	head -c 4194304 <"$name/serial.out" >"$name/console.log" &
	reader=$!
	trap 'kill "$tpm" "$reader" 2>/dev/null || true' EXIT
	echo "Starting $name"
	timeout -k 15s 30m qemu-system-x86_64 -enable-kvm -cpu host -smp 4 -m 8192 \
		-smbios "type=11,value=io.systemd.credential.binary:systemd.unit-dropin.serial-getty@ttyS0.service=$getty" \
		-machine q35,smm=on,kernel-irqchip=split -global driver=cfi.pflash01,property=secure,value=on \
		-device intel-iommu,intremap=on,caching-mode=on \
		-drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.secboot.fd \
		-drive if=pflash,format=raw,file=vars.fd \
		-chardev socket,id=tpm,path="$name/tpm" -tpmdev emulator,id=tpmdev,chardev=tpm -device tpm-tis,tpmdev=tpmdev \
		-drive if=none,id=disk,file=disk.qcow2,format=qcow2 -device virtio-blk-pci,drive=disk,bootindex=2 \
		"${extra[@]}" -display none -nic none -monitor none -serial pipe:"$name/serial" >"$name/qemu.log" 2>&1 &
	vm=$!
	trap 'kill "$vm" "$tpm" "$reader" 2>/dev/null || true' EXIT
	if [[ $name != install ]]; then
		# Never send characters to the firmware. Wait for the debug shell.
		for _ in {1..240}; do
			kill -0 "$vm"
			grep -aq 'root@.*# ' "$name/console.log" && break
			sleep 1
		done
		grep -aq 'root@.*# ' "$name/console.log"
		printf 'export TERM=dumb SYSTEMD_PAGER=cat; set +o history; unset PROMPT_COMMAND; PS1=; PS2=; stty -echo\r' >&3
		# Wait inside the guest, including when the UI is up before renewal ends.
		printf '%s\r' 'systemctl is-system-running --wait >/dev/null; while test -d /run/osixia-atoll/disk-key; do sleep 2; done; echo; echo CHECK-READY' >&3
		until grep -aq '^CHECK-READY[[:space:]]*$' "$name/console.log"; do
			kill -0 "$vm"
			sleep 2
		done
		printf '%s\r' 'journalctl -b -u osixia-atoll-disk-key.service -o cat --no-pager -n 40' >&3
		printf 'set -o pipefail; base64 -d <<ENDCHECK | bash\r' >&3
		base64 -w 256 "$probe" | tr '\n' '\r' >&3
		printf 'ENDCHECK\r' >&3
		printf '%s\r' 'result=$?; echo; echo "ATOLL-CHECK=$result"; systemctl poweroff' >&3
	fi
	wait "$vm"
	if [[ $name != install ]]; then
		grep -aE '^(ok |FAIL |ATOLL-CHECK=)' "$name/console.log" | LC_ALL=C tr -cd '[:print:]\n' || true
		grep -aq '^ATOLL-CHECK=[01][[:space:]]*$' "$name/console.log"
	fi
)
boot install
boot first
boot second
for name in first second; do
	grep -aq '^ATOLL-CHECK=0[[:space:]]*$' "$name/console.log"
done
