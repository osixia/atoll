#!/usr/bin/env bash
# Runs the prototype in a labwc window of the current desktop session,
# outside any VM: a guest gateway of its own and a guest agent that emulates
# the QEMU channel socket, and the interface in a nested labwc with the
# product rules (ui/deploy/labwc). With --vm, the guest gateway of the system
# instead, which make dev installs (ARCHITECTURE.md 7.1). The interface draws the Osixia Atoll bar at the top of each
# screen of this labwc, with a placeholder environment below it where a VM
# will be. Ctrl+C stops everything.
#
#   --outputs N   number of screens of the nested labwc, each in its own
#                 window (default 2)
#   --vm          drive the VMs of the islets (make dev-islets, then add
#                 them from the catalog): the interface opens again those shown when it
#                 last stopped, and its home page chooses the environments
#                 shown, instead of the placeholders
set -euo pipefail
cd "$(dirname "$0")/.."
outputs=2
vm=false
while [ $# -gt 0 ]; do
	case "$1" in
	--outputs) outputs="${2:?}"; shift ;;
	--vm) vm=true ;;
	*) echo "unknown option: $1" >&2; exit 2 ;;
	esac
	shift
done
command -v labwc >/dev/null || { echo "labwc is not installed (make deps)." >&2; exit 1; }
# The interface reads the screens and drives them under labwc with these tools.
command -v wlr-randr >/dev/null || { echo "wlr-randr is not installed (make deps)." >&2; exit 1; }
for tool in kanshi swayidle wlopm wlsunset; do
	command -v "$tool" >/dev/null || echo "Warning: $tool is not installed, the screen settings will be partly unavailable (make deps)." >&2
done
# osixia-atoll-agent refuses a program outside the logind session shown on
# the screen (ARCHITECTURE.md 6.2), as a terminal of GNOME, which runs under
# systemd --user: say it, the interface would only be refused.
if ! grep -Eq '/session-[^/]+\.scope(/|$)' /proc/self/cgroup; then
	echo "Warning: this terminal is outside a logind session (a GNOME terminal runs under systemd --user): osixia-atoll-agent will refuse the interface. Run it from a terminal of the Atoll development session." >&2
fi

run="${XDG_RUNTIME_DIR:?}/osixia-atoll-dev"
mkdir -p "$run"
chmod 700 "$run"
# Child processes must not inherit the lock (see the 9>&- redirections).
exec 9>"$run/lock"
if ! flock -n 9; then
	echo "Another prototype instance is already running." >&2
	exit 1
fi
logs="$(mktemp -d -t osixia-atoll-dev-XXXX)"

pids=()
cleanup() {
	trap - EXIT INT TERM HUP
	kill -TERM "${pids[@]}" 2>/dev/null || true
	for _ in 1 2 3 4 5 6 7 8 9 10; do
		alive=false
		for pid in "${pids[@]}"; do kill -0 "$pid" 2>/dev/null && alive=true; done
		$alive || break
		sleep 0.2
	done
	for pid in "${pids[@]}"; do kill -KILL "$pid" 2>/dev/null || true; done
	wait 2>/dev/null || true
	echo "Stopped."
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

# Without the islets, a guest gateway of its own, for this account alone,
# and a guest agent on this computer in place of an islet; it never reaches
# the islets of osixia-atoll-agent.
if ! $vm; then
	mkdir -p "$run/guest-agent/local-dev"
	bin/osixia-atoll-guest-gateway --guest-agent-dir "$run/guest-agent" --managed-guest-agent-dir= --listen "$run/gateway.sock" --ui-uid "$(id -u)" >"$logs/gateway.log" 2>&1 9>&- &
	pids+=($!)
	bin/osixia-atoll-guest-agent --volume=false --listen "$run/guest-agent/local-dev/guest-agent.sock" >"$logs/osixia-atoll-guest-agent.log" 2>&1 9>&- &
	pids+=($!)
fi
# labwc runs on a copy of the product configuration: the interface writes
# the bar rules and the mouse, keyboard and screen settings into it.
rm -rf "$run/labwc"
cp -r ui/deploy/labwc "$run/labwc"
# French keyboard (AZERTY) from the start, in the interface's own block:
# the keyboard settings can still change it.
printf '%s\n' '# osixia-atoll:keyboard' XKB_DEFAULT_LAYOUT=fr XKB_DEFAULT_VARIANT= '# /osixia-atoll:keyboard' >>"$run/labwc/environment"
interface="$PWD/bin/osixia-atoll-ui --labwc-config $run/labwc/rc.xml --bar-socket $run/bar.sock"
if $vm; then
	# The VMs get one screen per screen of this labwc; the interface starts
	# them and their viewer (ui/internal/environments).
	built=0
	for name in debian ubuntu internet windows; do
		# vm.sh says why a VM cannot be used, and warns when its disks go
		# through the page cache of this computer.
		capacity=$((outputs < 4 ? 4 : outputs))
		# Windows uses one QXL device per screen; keep its existing capacity.
		if [[ $name = windows ]]; then capacity=$outputs; fi
		if VM_SCREENS="${VM_SCREENS:-$capacity}" bash scripts/vm.sh define "$name"; then
			built=$((built + 1))
		fi
	done
	[ "$built" -gt 0 ] || { echo "No VM is built: make dev-islets, then add the islets from the catalog." >&2; exit 1; }
	startup="$interface --vms"
else
	startup="$interface --gateway $run/gateway.sock --placeholders"
fi
# Each screen of the nested labwc is a window of the current session. The
# brightness and power keys run osixia-atoll-ui: labwc finds it in its PATH, and
# the power key the interface by OSIXIA_ATOLL_BAR_SOCKET.
WLR_WL_OUTPUTS="$outputs" OSIXIA_ATOLL_BAR_SOCKET="$run/bar.sock" PATH="$PWD/bin:$PATH" labwc -C "$run/labwc" -s "$startup" \
	>"$logs/osixia-atoll-ui.log" 2>&1 9>&- &
pids+=($!)

echo "Osixia Atoll prototype running, on $outputs screens."
echo "The Osixia Atoll bar is at the top of each labwc window; click its indicators."
echo "Logs: $logs"
echo "Press Ctrl+C to stop."
wait -n "${pids[@]}"
