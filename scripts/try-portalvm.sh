#!/usr/bin/env bash
# Opens a page in the image of scripts/build-portalvm.sh, apart from Osixia
# Atoll: QEMU under this account, on its user network, seen in
# remote-viewer. Nothing of what is installed changes.
#
#   scripts/try-portalvm.sh portal http://example.org   a captive portal: from a
#       snapshot with the browser started, made the first time, as
#       osixia-atoll-agent opens it
#   scripts/try-portalvm.sh creation https://www.debian.org   the browser of islet
#       creation, started afresh; the first file downloaded stops the VM and
#       goes to bin/portalvm-try/downloaded
#
# TRY_ACCEL=tcg emulates the processor, very slowly, on a computer without
# KVM; TRY_VIEWER= opens no window.
set -euo pipefail
cd "$(dirname "$0")/.."
profile=${1:-} page=${2:-}
[[ $profile == portal || $profile == creation ]] && [[ $page =~ ^https?://[^[:space:]]+$ ]] || { sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
accel=${TRY_ACCEL:-kvm} viewer=${TRY_VIEWER-remote-viewer}
for tool in qemu-system-x86_64 qemu-img $viewer; do
	command -v "$tool" >/dev/null || { echo "Missing $tool: run make deps first." >&2; exit 1; }
done
image=bin/portalvm
[[ -f $image/SHA256SUMS ]] || { echo "No image: run scripts/build-portalvm.sh first." >&2; exit 1; }
(cd "$image" && sha256sum -c --quiet SHA256SUMS)
work=bin/portalvm-try
mkdir -p "$work"
# The path of a socket is bounded, that of this repository is not.
sockets=$(mktemp -d)
monitor=
finish() {
	[[ -z $monitor ]] || kill "$monitor" 2>/dev/null || true
	rm -rf "$sockets"
}
trap finish EXIT

# As the definitions of osixia-atoll-agent and of the tool of islet creation.
arguments=$(sed -n 's/^const hardened = "\(.*\)" +$/\1/p' agent/internal/sysvm/sysvm.go)$(sed -n 's/^\t"\(slab_nomerge.*\)"$/\1/p' agent/internal/sysvm/sysvm.go)
[[ $arguments == *lockdown=* && $arguments == *slab_nomerge* ]] || { echo "Kernel arguments not found in agent/internal/sysvm/sysvm.go." >&2; exit 1; }
cpu=host,vmx=off,svm=off
[[ $accel == kvm ]] || cpu=max
vars() { { printf '%s\n' "$(date +%s%N)" "$@"; head -c 4096 /dev/zero | tr '\0' '\n'; } | head -c 4096 >"$work/vars"; }
launch() {
	: >"$work/console.log"
	coproc QEMU { exec qemu-system-x86_64 -name "Osixia Atoll · essai du navigateur" -machine "q35,accel=$accel" -cpu "$cpu" -m 2048 -smp 2 \
		-nodefaults -no-user-config -no-reboot -display none -monitor stdio \
		-kernel "$image/vmlinuz" -initrd "$image/initramfs.cpio" -append "$arguments ipv6.disable=1" \
		-fw_cfg "name=opt/net.osixia.atoll/vars,file=$work/vars" \
		-drive "if=none,id=system,format=raw,readonly=on,file=$image/system.erofs" -device virtio-blk-pci,drive=system,serial=atoll-system \
		-nic user,model=virtio-net-pci -device virtio-vga,max_outputs=1,xres=1280,yres=800 \
		-spice "unix=on,addr=$sockets/spice,disable-ticketing=on,image-compression=off,disable-copy-paste=on,disable-agent-file-xfer=on" \
		-device virtio-keyboard-pci -device virtio-tablet-pci \
		-object rng-random,id=rng,filename=/dev/urandom -device virtio-rng-pci,rng=rng \
		-serial "file:$work/console.log" -sandbox on,obsolete=deny,elevateprivileges=deny,resourcecontrol=deny,spawn=deny "$@" >"$work/monitor.log" 2>&1; }
	monitor=$QEMU_PID
	exec {orders}>&"${QEMU[1]}"
}
ask() { ! kill -0 "$monitor" 2>/dev/null || printf '%s\n' "$*" >&"$orders"; }
# told WORDS SECONDS waits for WORDS on the console of the VM.
told() {
	local until=$((SECONDS + $2))
	until grep -aqF "$1" "$work/console.log"; do
		kill -0 "$monitor" 2>/dev/null || { echo "The VM stopped: $work/console.log, $work/monitor.log" >&2; exit 1; }
		((SECONDS < until)) || { echo "Not told in $2 s, « $1 »: $work/console.log" >&2; exit 1; }
		sleep 0.1
	done
}
stopped() { while kill -0 "$monitor" 2>/dev/null; do sleep 0.1; done; monitor=; }

wait=60
[[ $accel == kvm ]] || wait=1800
if [[ $profile == portal ]]; then
	# The disk of the VM is read-only: this one, empty, only keeps the snapshot.
	state=$work/state.qcow2
	if ! cmp -s "$image/SHA256SUMS" "$work/image" || [[ ! -f $state ]]; then
		rm -f "$work/image"
		qemu-img create -q -f qcow2 "$state" 1M
		vars profile=portal
		launch -drive "if=none,id=state,format=qcow2,file=$state" -device virtio-blk-pci,drive=state,serial=atoll-state
		echo "First start, until the browser is calm…"
		told "osixia-atoll-browser-ready: idle" "$wait"
		ask savevm ready
		ask quit
		stopped
		qemu-img snapshot -l "$state" | grep -q ready || { echo "No snapshot: $work/monitor.log" >&2; exit 1; }
		cp "$image/SHA256SUMS" "$work/image"
		echo "Ready in $SECONDS s; the snapshot takes $(($(stat -c '%b*%B' "$state") / 1048576)) MiB."
	fi
	vars profile=portal "start_url=$page"
	SECONDS=0
	launch -drive "if=none,id=state,format=qcow2,file=$state" -device virtio-blk-pci,drive=state,serial=atoll-state -loadvm ready
else
	rm -f "$work/downloads.raw" "$work/file.raw"
	truncate -s 17G "$work/downloads.raw"
	truncate -s $((16 * 1024 * 1024 * 1024 + 4096)) "$work/file.raw"
	vars profile=creation "start_url=$page"
	launch -drive "if=none,id=downloads,format=raw,discard=unmap,file=$work/downloads.raw" -device virtio-blk-pci,drive=downloads,serial=osixia-atoll-scratch \
		-drive "if=none,id=file,format=raw,file=$work/file.raw" -device virtio-blk-pci,drive=file,serial=osixia-atoll-file
fi
if [[ -n $viewer ]]; then
	until [[ -S $sockets/spice ]]; do sleep 0.1; done
	"$viewer" --title "Essai : $page" "spice+unix://$sockets/spice" >/dev/null 2>&1 &
	window=$!
fi
told "page given to the browser" "$wait"
echo "Page opened in $SECONDS s. The VM uses $(($(sed -n 's/^VmRSS:[[:space:]]*\([0-9]*\) kB$/\1/p' "/proc/$monitor/status") / 1024)) MiB."
if [[ -n $viewer ]]; then
	while kill -0 "$window" 2>/dev/null && kill -0 "$monitor" 2>/dev/null; do sleep 0.2; done
	kill "$window" 2>/dev/null || true
	ask quit
	stopped
elif [[ $profile == creation ]]; then
	stopped
else
	ask quit
	stopped
fi
if [[ $profile == creation ]]; then
	header=$(tail -c 4096 "$work/file.raw" | tr -d '\0')
	echo "${header:-No file downloaded.}"
	if [[ $header =~ size=([0-9]+) ]]; then
		truncate -s "${BASH_REMATCH[1]}" "$work/file.raw"
		mv "$work/file.raw" "$work/downloaded"
	fi
	rm -f "$work/downloads.raw" "$work/file.raw"
fi
