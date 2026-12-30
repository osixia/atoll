#!/usr/bin/env bash
# Usage: bash scripts/tests/iso-uefi.sh DEVELOPMENT.iso [install]
#        bash scripts/tests/iso-uefi.sh DIRECTORY
# Only a local development ISO with systemd.debug_shell=/dev/ttyS0. Seals it
# to a trial organization, unless it already is, installs unattended on a
# new virtual disk, then starts twice. "install" stops after the
# installation, the directory it gave takes up from there. The installer
# wants a computer of 8 GiB; the starts take 4. iso-system.sh goes on from
# the directory.
set -euo pipefail
umask 077
. "$(dirname "$0")/iso-vm.sh"
org=$root/bin/osixia-atoll-org
if ((EUID == 0 || $# < 1 || $# > 2)) || [[ ! -w /dev/kvm || ${2:-install} != install || (! -f $1 && ! -f $1/installed.qcow2) ]]; then
	echo "Expected a development ISO, or the directory of an installed one, and KVM access as a regular user." >&2
	exit 2
fi
# sealed ISO: its kernel command line already names an organization.
sealed() { LC_ALL=C grep -aoEm1 'osixia-atoll\.organization=[0-9a-f]{64}' "$1" | grep -qv '=0*$'; }

if [[ -f $1 ]]; then
	iso=$(realpath "$1")
	mkdir -p "$root/bin"
	work=$(mktemp -d "$root/bin/iso-uefi.XXXXXXXX")
	echo "Local test disk, firmware, TPM and logs: $work"
	cd "$work"
	if ! sealed "$iso"; then
		[[ -x $org ]] || { echo "bin/osixia-atoll-org is missing." >&2; exit 2; }
		"$org" ca -name Essai test-ca.key >/dev/null
		"$org" keygen test.key >/dev/null
		"$org" certify -ca test-ca.key -pub test.pub -name Essai -out test.crt
		"$org" file -key test.key -certificate test.crt -authority test-ca.crt -out test.atollorg
		"$org" iso -in "$iso" -file test.atollorg -out install.iso >seal.log 2>&1
		iso=$work/install.iso
	fi
	mkdir installed installed/tpm
	cp /usr/share/OVMF/OVMF_VARS_4M.fd installed/vars.fd
	qemu-img create -q -f qcow2 installing.qcow2 40G
	vm_state=$work/installed
	echo "Starting install"
	mapfile -t disk < <(vm_disk installing.qcow2)
	# It ends by restarting on the disk: the first start is another VM.
	vm_start install 7168 "${disk[@]}" -no-reboot -device qemu-xhci \
		-drive "if=none,id=stick,format=raw,readonly=on,file=$iso" -device usb-storage,drive=stick,removable=on,bootindex=1
	vm_end 1800
	grep -aq 'reboot: Restarting system' install/console.log || { echo "The installation did not end by restarting." >&2; exit 1; }
	rm -f install.iso
	# Kept as installed, never started: the starts write over it.
	mv installing.qcow2 installed.qcow2
	chmod 400 installed.qcow2
	[[ ${2:-} != install ]] || exit 0
else
	work=$(realpath "$1")
	cd "$work"
	rm -rf first second started started.qcow2 probe.tar
fi
cp -r installed started
qemu-img create -q -f qcow2 -b installed.qcow2 -F qcow2 started.qcow2
tar -cf probe.tar -C "$tests" iso-boot.sh
vm_state=$work/started
status=0
for name in first second; do
	echo "Starting $name"
	mapfile -t disk < <(vm_disk started.qcow2; vm_files probe.tar)
	vm_start "$name" 4096 "${disk[@]}"
	vm_ready || { echo "FAIL $name: no answer"; exit 1; }
	guest 300 'bash /run/atoll-files/iso-boot.sh' | tee "$name/report" || status=1
	vm_off || status=1
done
exit "$status"
