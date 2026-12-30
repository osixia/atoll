#!/usr/bin/env bash
# Run as root inside a freshly installed, encrypted development VM, once the
# first start is over, then again after reboot. Read-only, no keys or journal
# contents in the report. See system-builder/README.md.
set -uo pipefail
export LC_ALL=C
if ((EUID != 0)) || [[ ! -x /usr/libexec/osixia-atoll/osixia-atoll-agent ]] ||
   ! grep -qw ostree /proc/cmdline || grep -qw osixia-atoll.install /proc/cmdline; then
	echo "Run inside the installed Atoll VM as root." >&2
	exit 2
fi

failed=0
check() {
	local label=$1
	shift
	if "$@"; then
		echo "ok $label"
	else
		echo "FAIL $label"
		failed=1
	fi
}

root_locked() {
	grep -q '^root:\*:' /etc/passwd ||
		{ grep -q '^root:x:' /etc/passwd && grep -q '^root:\*:' /etc/shadow; }
}
no_elevation() {
	! command -v sudo >/dev/null && ! command -v pkexec >/dev/null
}
secure_boot() {
	local flag=/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c
	[[ $(od -An -tu1 -j4 -N1 "$flag") =~ ^[[:space:]]*1$ ]]
}
audio_driver() {
	qemu-system-x86_64 -audiodev help | grep -Ex '[[:space:]]*pipewire[[:space:]]*' >/dev/null
}
firewall_started() {
	# Include early messages and follow new ones. Shutting down before the
	# nested VM connects can leave libvirt waiting for several minutes.
	local message='' reader
	exec 4< <(exec journalctl -b -u osixia-atoll-agent.service -o cat --no-pager \
		--follow --no-tail --grep='fwvm: agent started')
	reader=$!
	IFS= read -r -t 90 message <&4 || message=''
	exec 4<&-
	kill "$reader" 2>/dev/null || true
	wait "$reader" 2>/dev/null || true
	[[ $message == *'fwvm: agent started'* ]]
}
first_start_over() {
	# osixia-atoll-seal-disks ended well, and marked the TPM ready and no
	# lock provisional (ARCHITECTURE.md 6.0.1, « Premier démarrage »).
	local unit=osixia-atoll-seal-disks.service
	[[ $(systemctl show -p LoadState --value $unit) == loaded &&
	   $(systemctl show -p ActiveState --value $unit) == inactive &&
	   $(systemctl show -p Result --value $unit) == success &&
	   $(systemctl show -p ExecMainStartTimestampMonotonic --value $unit) != 0 ]] &&
		[[ -f /run/osixia-atoll/tpm-ready && ! -e /run/osixia-atoll/provisional-lock ]]
}
header() {
	local device
	device=$(cryptsetup status "$1" | awk '$1 == "device:" {print $2}') || return 1
	[[ -b $device ]] || return 1
	cryptsetup luksDump --dump-json-metadata "$device" | tr -d '[:space:]'
}
# How many times the pattern $2 is in the text $1.
count() { grep -oE "$2" <<<"$1" | wc -l; }
root_sealed() {
	# One lock of the TPM, bound to PCR 7 and to the signed policy of
	# PCR 11, beside the key of root; neither the provisional lock of the
	# installation, nor its note, nor a lock waiting for another dbx.
	local h
	h=$(header root) || return 1
	[[ $(count "$h" '"type":"systemd-tpm2"') == 1 && $h == *'"tpm2-pcrs":[7]'* && $h == *'"tpm2_pubkey_pcrs":[11]'* &&
	   $(count "$h" '"type":"luks2"') == 2 && $(count "$h" '"type":"osixia-atoll-chain"') == 1 &&
	   $h != *'"osixia-atoll-tpm-cleared"'* && $h != *'"osixia-atoll-next-pcr7"'* ]]
}
data_by_key() {
	# No lock of the TPM: its key alone, kept in root.
	local h
	h=$(header osixia-atoll-data) || return 1
	[[ $(count "$h" '"type":"luks2"') == 1 && $h == *'"tokens":{}'* ]]
}
encrypted_swap() {
	local path rest
	cryptsetup status osixia-atoll-swap >/dev/null || return 1
	while read -r path rest; do
		[[ $path -ef /dev/mapper/osixia-atoll-swap ]] && return 0
	done </proc/swaps
	return 1
}

check "Secure Boot" secure_boot
check "kernel lockdown" grep -Fq '[confidentiality]' /sys/kernel/security/lockdown
check "ptrace" grep -qx 3 /proc/sys/kernel/yama/ptrace_scope
check "SysRq" grep -qx 0 /proc/sys/kernel/sysrq
check "root password locked" root_locked
check "sudo and pkexec absent" no_elevation
check "EFI mounted" systemctl is-active --quiet efi.mount
check "EFI mount options" findmnt -rn -o TARGET -M /efi -O nodev,nosuid,noexec
check "first start over" first_start_over
check "root sealed to the start alone" root_sealed
check "data opened by its key alone" data_by_key
check "data mount" findmnt -rn -o TARGET -M /var/lib/osixia-atoll -S /dev/mapper/osixia-atoll-data -O nodev,nosuid,noexec
check "encrypted swap active" encrypted_swap
check "agent" systemctl is-active --quiet osixia-atoll-agent.service
check "QEMU PipeWire" audio_driver
check "firewall connected during boot" firewall_started
exit "$failed"
