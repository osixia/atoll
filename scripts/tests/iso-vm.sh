# shellcheck shell=bash disable=SC2034,SC2154
# Sourced by iso-uefi.sh and iso-system.sh: one UEFI VM at a time, Secure
# Boot firmware, software TPM, IOMMU, no network, driven by the debug shell
# of a development ISO on its serial port. vm_state, set by the caller, is
# the directory of vars.fd and tpm/, which follow the disk of the VM.
tests=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$tests/../.." && pwd)
vm='' vm_tpm='' vm_logs='' vm_dir='' vm_from=1

vm_clean() {
	local pid
	for pid in "$vm" "$vm_tpm" $vm_logs; do kill "$pid" 2>/dev/null || true; done
	[[ -z $vm ]] || wait "$vm" 2>/dev/null || true
	vm='' vm_tpm='' vm_logs=''
}
trap vm_clean EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

dropin() { # UNIT LINES: a drop-in of systemd that lives in this VM only
	printf 'type=11,value=io.systemd.credential.binary:systemd.unit-dropin.%s=%s' "$1" "$(printf '%b' "$2" | base64 -w0)"
}

# vm_start DIRECTORY MEMORY [QEMU ARGUMENT...]: a new directory of logs.
vm_start() {
	local _ memory=$2
	vm_dir=$1 vm_from=1
	shift 2
	mkdir "$vm_dir"
	mkfifo "$vm_dir"/{serial,monitor}.{in,out}
	swtpm socket --tpm2 --tpmstate "dir=$vm_state/tpm" --ctrl "type=unixio,path=$vm_dir/tpm" --terminate >"$vm_dir/tpm.log" 2>&1 &
	vm_tpm=$!
	for _ in {1..100}; do [[ ! -S $vm_dir/tpm ]] || break; sleep .1; done
	# Bound the output even if the guest floods its console.
	: >"$vm_dir/console.log"
	head -c 8388608 <"$vm_dir/serial.out" >"$vm_dir/console.log" &
	vm_logs=$!
	head -c 1048576 <"$vm_dir/monitor.out" >"$vm_dir/monitor.log" &
	vm_logs+=" $!"
	# The serial login of a development image would compete with its debug
	# shell. Two threads a core, for the check of hyperthreading.
	timeout -k 15s 40m qemu-system-x86_64 -enable-kvm -cpu host -smp 4,sockets=1,cores=2,threads=2 -m "$memory" \
		-smbios "$(dropin serial-getty@ttyS0.service '[Unit]\nConditionPathExists=/run/atoll-test-enable-getty\n')" \
		-machine q35,smm=on,kernel-irqchip=split -global driver=cfi.pflash01,property=secure,value=on \
		-device intel-iommu,intremap=on,caching-mode=on \
		-drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.secboot.fd \
		-drive "if=pflash,format=raw,file=$vm_state/vars.fd" \
		-chardev "socket,id=tpm,path=$vm_dir/tpm" -tpmdev emulator,id=tpmdev,chardev=tpm -device tpm-tis,tpmdev=tpmdev \
		-display none -nic none -serial "pipe:$vm_dir/serial" \
		-chardev "pipe,id=monitor,path=$vm_dir/monitor" -mon chardev=monitor "$@" >"$vm_dir/qemu.log" 2>&1 &
	vm=$!
	exec 7<>"$vm_dir/serial.in" 8<>"$vm_dir/monitor.in"
}
vm_disk() { # FILE: the disk of the computer
	printf '%s\n' -drive "if=none,id=disk,file=$1,format=qcow2,discard=unmap" -device virtio-blk-pci,drive=disk,bootindex=2
}
vm_files() { # TAR: files for the guest, behind a stable name
	printf '%s\n' -drive "if=none,id=files,file=$1,format=raw,readonly=on" -device virtio-blk-pci,drive=files,serial=atoll-files
}
vm_monitor() { printf '%s\n' "$*" >&8; }
vm_alive() { kill -0 "$vm" 2>/dev/null; }

# vm_sees SECONDS PATTERN: the console shows it before the VM stops, since
# vm_again if the VM was to restart by itself.
vm_sees() {
	local end=$((SECONDS + $1))
	until tail -c "+$vm_from" "$vm_dir/console.log" | grep -aE -- "$2" >/dev/null; do
		vm_alive && ((SECONDS < end)) || return 1
		sleep .2
	done
}
vm_again() { vm_from=$(($(stat -c %s "$vm_dir/console.log") + 1)); }
# vm_shell [SECONDS]: never send characters to the firmware, wait for the shell.
vm_shell() {
	vm_sees "${1:-240}" 'root@.*# ' || return 1
	printf 'export TERM=dumb SYSTEMD_PAGER=cat; set +o history +H; unset PROMPT_COMMAND; PS1=; PS2=; stty -echo\r' >&7
	guest 30 true >/dev/null
}
# guest SECONDS COMMAND: one line of at most 1000 characters. Prints what it
# says and returns its status, 124 without an answer.
guest() {
	local seconds=$1 call from mark
	call=$(($(grep -ac '^ATOLL-END-' "$vm_dir/console.log") + 1))
	mark="ATOLL-END-$call="
	from=$(($(stat -c %s "$vm_dir/console.log") + 1))
	printf "{ %s\n} </dev/null 2>&1; printf '\\\\nATOLL-END-%%s=%%s\\\\n' %s \$?\n" "$2" "$call" | tr '\n' '\r' >&7
	vm_sees "$seconds" "^${mark}[0-9]+[[:space:]]*\$" || return 124
	tail -c "+$from" "$vm_dir/console.log" | tr -cd '[:print:]\n' | sed "/^$mark/,\$d; /^$/d"
	return "$(tr -cd '[:print:]\n' <"$vm_dir/console.log" | sed -n "s/^$mark\([0-9]*\).*/\1/p" | tail -n 1)"
}
# vm_ready: the start is over, that of the TPM included, and the files there.
vm_ready() {
	vm_shell || return 1
	guest 600 'systemctl is-system-running --wait >/dev/null; for i in {1..60}; do test -e /run/osixia-atoll/tpm-ready && break; sleep 2; done; true' >/dev/null || return 1
	guest 60 'mkdir -p /run/atoll-files && tar -xf /dev/disk/by-id/virtio-atoll-files -C /run/atoll-files' >/dev/null
}
# vm_end SECONDS: waits for the end of the VM.
vm_end() {
	local end=$((SECONDS + $1))
	while vm_alive; do
		((SECONDS < end)) || { vm_clean; return 1; }
		sleep .5
	done
	vm_clean
}
vm_off() { printf 'systemctl poweroff\r' >&7; vm_end 180; }
# vm_cut: the power goes off, nothing written after.
vm_cut() { kill -KILL "$(pgrep -P "$vm" -x qemu-system-x86)" 2>/dev/null; vm_clean; }
