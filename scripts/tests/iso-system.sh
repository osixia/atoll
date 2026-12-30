#!/usr/bin/env bash
# Usage: bash scripts/tests/iso-system.sh DIRECTORY checks|usb|tpm
#        bash scripts/tests/iso-system.sh DIRECTORY disks DEVELOPMENT.iso
#        bash scripts/tests/iso-system.sh DIRECTORY update PUBLICATION
# Goes on from the disk iso-uefi.sh installed in DIRECTORY, never written:
# each trial has its own layer and copy of the firmware and TPM, erased at
# the end; the logs stay in DIRECTORY.
#   checks  the hardening of the installed system (iso-checks.sh)
#   usb     a USB controller for the USB VM, another left to the computer
#   tpm     the first start cut at each step of the clear of the TPM
#   disks   installations that must stop before they write (sealed ISO)
#   update  two failed updates, the computer back on its version by itself;
#           PUBLICATION, of a newer version by the same keys, holds uki/ and
#           repo/ (system-builder/README.md)
# Every trial is run; the exit status is 1 after a FAIL.
set -euo pipefail
umask 077
. "$(dirname "$0")/iso-vm.sh"
usage() { sed -n '2,5s/^# //p' "$0" >&2; exit 2; }
((EUID != 0 && $# >= 2)) && [[ -f $1/installed.qcow2 && -w /dev/kvm ]] || usage
mode=$2 source=
case $mode in
checks | usb | tpm) (($# == 2)) || usage ;;
disks) (($# == 3)) && [[ -f $3 ]] || usage; source=$(realpath "$3") ;;
update) (($# == 3)) && [[ -d $3/uki && -d $3/repo ]] || usage; source=$(realpath "$3") ;;
*) usage ;;
esac
cd "$1"
[[ $mode != @(checks|usb|update) || -f started.qcow2 ]] || { echo "Finish iso-uefi.sh $1 first." >&2; exit 2; }
logs=$mode.$(date +%H%M%S)
mkdir "$logs"
echo "Logs: $PWD/$logs"
clean() {
	vm_clean
	rm -rf "$logs"/*.qcow2 "$logs"/*.tar "$logs"/state "$logs"/*.img
}
trap clean EXIT
failed=0
ok() { echo "ok $*"; }
fail() { echo "FAIL $*"; failed=1; }
# trial BASE: a layer over installed or started, with its firmware and TPM.
trial() {
	rm -rf "$logs/disk.qcow2" "$logs/state"
	qemu-img create -q -f qcow2 -b "../$1.qcow2" -F qcow2 "$logs/disk.qcow2"
	cp -r "$1" "$logs/state"
	vm_state=$logs/state
}
tar -cf "$logs/files.tar" -C "$tests" iso-boot.sh iso-checks.sh
start() { # NAME [QEMU ARGUMENT...]
	local name=$1 arguments
	shift
	echo "Starting $name"
	mapfile -t arguments < <(vm_disk "$logs/disk.qcow2"; vm_files "$logs/files.tar")
	vm_start "$logs/$name" 4096 "${arguments[@]}" "$@"
}
probe() { # SCRIPT [OPTION...]: its report, and its verdict in ours
	guest 900 "bash /run/atoll-files/$*" | tee "$vm_dir/report" || failed=1
	grep -q '^ok ' "$vm_dir/report" || fail "$1: no report"
}
# has LABEL SECONDS COMMAND EXPECTED: what a command of the guest says.
has() {
	local found
	found=$(guest "$2" "$3" | grep -v '^$' | paste -sd' ') || true
	if [[ $found == "$4" ]]; then ok "$1"; else fail "$1: found \"$found\", expected \"$4\""; fi
}

checks() {
	trial started
	start checks
	vm_ready || { fail "checks: no answer"; return; }
	probe iso-checks.sh reboots
	local before
	before=$(guest 20 'cat /proc/sys/kernel/random/boot_id')
	for _ in {1..10}; do vm_monitor sendkey ctrl-alt-delete; sleep .3; done
	sleep 10
	has "Ctrl+Alt+Del, even repeated, does nothing" 20 'cat /proc/sys/kernel/random/boot_id; systemctl is-system-running' "$before running"
	vm_off || fail "checks: power off"
}

usb() {
	trial started
	truncate -s 64M "$logs/stick.img"
	# The second controller shares the IOMMU group of its bridge with a
	# device that is no USB: it stays with the computer.
	start usb -device qemu-xhci,id=given -device usb-kbd,bus=given.0 \
		-device pcie-pci-bridge,id=bridge -device qemu-xhci,id=kept,bus=bridge,addr=1 -device pci-testdev,bus=bridge,addr=2 \
		-device usb-kbd,bus=kept.0 -device usb-mouse,bus=kept.0 \
		-drive "if=none,id=stick,format=raw,file=$logs/stick.img" -device usb-storage,bus=kept.0,drive=stick
	vm_ready || { fail "usb: no answer"; return; }
	probe iso-checks.sh usb
	vm_off || fail "usb: power off"
}

# The unit of the first start says each step on the console, where the host
# cuts the power, and waits before the first.
steps=$(dropin osixia-atoll-seal-disks.service '[Service]\nExecStartPre=/bin/echo ATOLL-BEFORE-CLEAR\nExecStartPre=/bin/sleep 45\nStandardOutput=file:/dev/ttyS0\nStandardError=file:/dev/ttyS0\n')
cut() { # NAME STEP
	trial installed
	start "$1" -smbios "$steps"
	if vm_sees 300 "$2"; then vm_cut; ok "$1: power cut"; else fail "$1: step not seen"; vm_clean; return 1; fi
}
clears="journalctl -b -o cat --no-pager -u osixia-atoll-seal-disks.service | grep -c 'TPM cleared'"
opens='cryptsetup open --test-passphrase --token-only --token-type systemd-tpm2'
tpm() {
	local status
	trial installed
	start before-clear -smbios "$steps"
	if vm_sees 300 ATOLL-BEFORE-CLEAR && vm_shell; then
		# Without this, the refusal below would prove nothing.
		if guest 40 "$opens \$(cryptsetup status root | sed -n 's/^ *device: *//p')" >/dev/null; then
			ok "the provisional lock opens root before the clear"
		else
			fail "the provisional lock opens root before the clear"
		fi
		! grep -aq 'TPM cleared' "$vm_dir/console.log" || fail "before-clear: cut too late"
		vm_cut
		start after-before-clear -device pcie-root-port,id=bay,chassis=9
		if vm_ready; then
			probe iso-boot.sh
			has "TPM cleared at the start after the cut" 30 "$clears" 1
			# The disk copied before its first start: its lock is dead.
			qemu-img create -q -f qcow2 -b ../installed.qcow2 -F qcow2 "$logs/old.qcow2"
			vm_monitor "drive_add 0 if=none,id=old,file=$logs/old.qcow2,format=qcow2"
			vm_monitor "device_add virtio-blk-pci,drive=old,serial=atoll-old,bus=bay"
			guest 60 'until ls /dev/disk/by-id/virtio-atoll-old-part* >/dev/null 2>&1; do sleep 1; done; udevadm settle' >/dev/null || fail "copy of the disk not seen"
			status=0
			guest 60 "for p in /dev/disk/by-id/virtio-atoll-old-part*; do cryptsetup isLuks \$p && cryptsetup luksDump \$p | grep -q systemd-tpm2 && old=\$p; done; test -n \"\$old\" || exit 9; $opens \$old" >"$vm_dir/old" || status=$?
			case $status in
			0) fail "the lock of a disk copied before the first start opens no more: it opened" ;;
			1 | 2) ok "the lock of a disk copied before the first start opens no more: $(grep -aoE 'TPM_RC_[A-Z_]+|integrity[^,.]*' "$vm_dir/old" | head -n 1)" ;;
			*) fail "the lock of a disk copied before the first start: no answer ($status)" ;;
			esac
		else
			fail "after-before-clear: no answer"
		fi
		vm_off || fail "after-before-clear: power off"
	else
		fail "before-clear: step not seen"
		vm_clean
	fi
	if cut after-lock 'bound to Secure Boot'; then
		start after-after-lock
		if vm_ready; then
			probe iso-boot.sh
			has "TPM not cleared again once the lock is there" 30 "$clears" 0
		else
			fail "after-after-lock: no answer"
		fi
		vm_off || fail "after-after-lock: power off"
	fi
	if cut after-clear 'TPM cleared'; then
		# The limit the architecture tells: root is lost.
		start after-after-clear -no-reboot
		if vm_sees 240 'root@.*# '; then
			fail "root lost after a cut between the clear and the lock: it opened"
		elif vm_alive; then
			fail "root lost after a cut between the clear and the lock: neither opened nor restarted"
		else
			ok "root lost after a cut between the clear and the lock"
		fi
		vm_clean
	fi
}

# refuses NAME TEXT DISK... : an installation that must stop with TEXT.
# During is a command of the host, once the content of the ISO is checked.
refuses() {
	local name=$1 text=$2 during=$3
	shift 3
	mkdir "$logs/state" "$logs/state/tpm"
	cp /usr/share/OVMF/OVMF_VARS_4M.fd "$logs/state/vars.fd"
	vm_state=$logs/state
	echo "Starting $name"
	vm_start "$logs/$name" 7168 -no-reboot -device qemu-xhci -device pcie-root-port,id=bay,chassis=9 \
		-drive "if=none,id=stick,format=raw,readonly=on,file=$source" -device usb-storage,drive=stick,removable=on,bootindex=1 "$@"
	if ! vm_shell; then
		fail "$name: no answer"
	else
		if [[ -n $during ]]; then
			guest 300 'until pgrep -f "ostree fsck" >/dev/null; do sleep .2; done' >/dev/null || fail "$name: check of the ISO not seen"
			$during
		fi
		if guest 420 "until journalctl -b -o cat -u osixia-atoll-install.service | grep -qF '$text'; do sleep 1; done" >/dev/null; then
			ok "$name: stopped, $text"
		else
			fail "$name: \"$text\" not said"
		fi
		guest 20 'journalctl -b -o cat -u osixia-atoll-install.service -n 5' >"$vm_dir/report" || true
	fi
	vm_clean
	rm -rf "$logs/state"
}
virtio() { printf '%s\n' -drive "if=none,id=$1,$2" -device "virtio-blk-pci,drive=$1,id=$1${3:+,$3}"; }
blocks() { stat -c %b "$@" | paste -sd' '; }
disks() {
	local full=$logs/full.img empty=$logs/empty.img before first second broken
	truncate -s 40G "$full" "$empty"
	mkfs.ext4 -q -F -L essai "$full"
	sync -f "$full"
	before=$(sha256sum < <(head -c 64M "$full"))" $(blocks "$full" "$empty")"
	mapfile -t first < <(virtio a "format=raw,file=$full")
	mapfile -t second < <(virtio b "format=raw,file=$empty")
	refuses not-empty "disk is not empty" '' "${first[@]}"
	refuses several "several disks" '' "${first[@]}" "${second[@]}"
	printf '[inject-error]\nevent = "read_aio"\nerrno = "5"\n' >"$logs/errors.conf"
	mapfile -t broken < <(virtio b "format=raw,file=blkdebug:$logs/errors.conf:$empty")
	refuses unreadable "blkid /dev/" '' "${broken[@]}"
	mapfile -t second < <(virtio b "format=raw,file=$empty" bus=bay)
	refuses unplugged "no longer eligible" unplug "${second[@]}"
	if [[ $(sha256sum < <(head -c 64M "$full"))" $(blocks "$full" "$empty")" == "$before" ]]; then
		ok "nothing written on the disks"
	else
		fail "disks written"
	fi
}
unplug() { vm_monitor device_del b; }

in_a() { # LABEL: back on A, B marked as failed
	has "$1: back on the version before" 20 'grep -o "slot_suffix=_." /proc/cmdline' slot_suffix=_a
	guest 20 'ls /efi/EFI/Linux' >"$vm_dir/efi" || true
	if grep -qE -- '-b\+0-1\.efi$' "$vm_dir/efi"; then ok "$1: trial used up"; else fail "$1: trial used up: $(paste -sd' ' "$vm_dir/efi")"; fi
	probe iso-boot.sh
}
update() {
	local b broken
	b=$(cd "$source/uki" && ls -- *-b.efi)
	# An UKI whose system is missing: the start fails before the agent.
	tar -rf "$logs/files.tar" -C "$source/uki" "$b"
	trial started
	start no-system
	if vm_ready; then
		guest 60 "cp '/run/atoll-files/$b' '/efi/EFI/Linux/${b%.efi}+1.efi' && sync -f /efi" >/dev/null || fail "no-system: UKI not copied"
		vm_again
		printf 'systemctl reboot\r' >&7
		if vm_shell 900 && vm_ready; then in_a no-system; else fail "no-system: did not come back"; fi
	else
		fail "no-system: no answer"
	fi
	vm_off || fail "no-system: power off"

	# A whole version whose agent never starts: the delay brings A back.
	tar -cf "$logs/version.tar" -C "$source" uki repo
	broken=$(dropin osixia-atoll-agent.service '[Service]\nExecStartPre=/bin/sh -c "if grep -q slot_suffix=_b /proc/cmdline; then exit 1; fi"\n')
	trial started
	start staging -smbios "$broken" -drive "if=none,id=version,file=$logs/version.tar,format=raw,readonly=on" \
		-device virtio-blk-pci,drive=version,serial=atoll-version
	if vm_ready && guest 900 'mkdir -p /var/lib/osixia-atoll/agent/system-update/incoming && tar -xf /dev/disk/by-id/virtio-atoll-version --no-same-owner -C /var/lib/osixia-atoll/agent/system-update/incoming && systemctl start osixia-atoll-system-prepare.service && systemctl start osixia-atoll-system-stage.service && systemctl restart osixia-atoll-agent.service' >"$vm_dir/stage" &&
		guest 180 'until ls /efi/EFI/Linux | grep -q -- "-b+1.efi"; do sleep 1; done; sync -f /efi' >/dev/null; then
		ok "new version ready for its trial"
		vm_cut
		rm "$logs/version.tar"
		start agent-failing -smbios "$broken"
		if vm_shell; then
			has "trial of the new version" 20 'grep -o "slot_suffix=_." /proc/cmdline' slot_suffix=_b
			vm_again
			if vm_shell 900 && vm_ready; then in_a agent-failing; else fail "agent-failing: did not come back by itself"; fi
		else
			fail "agent-failing: no answer"
		fi
		vm_off || fail "agent-failing: power off"
		start after-failure -smbios "$broken"
		if vm_ready; then in_a after-failure; else fail "after-failure: no answer"; fi
		vm_off || fail "after-failure: power off"
	else
		fail "new version not ready: $(tail -n 5 "$vm_dir/stage" 2>/dev/null | paste -sd'|')"
		vm_clean
	fi
}
"$mode"
exit "$failed"
