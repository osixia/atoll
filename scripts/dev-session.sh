#!/usr/bin/env bash
# Opt-in development session. No root execution of checkout code, no file
# watcher: a complete build is published before the running UI is touched.
set -euo pipefail
cd -P "$(dirname "$0")/.."
repository="$PWD"
helper="$repository/.tools/osixia-atoll-dev-session"
configuration="${XDG_CONFIG_HOME:-$HOME/.config}/osixia-atoll"
action="${1:-reload}"
[[ $# -le 1 ]] || { echo "Unexpected arguments." >&2; exit 2; }
((EUID != 0)) || { echo "Run this as the session account, without sudo." >&2; exit 1; }

require_helper() {
	[[ -x $helper ]] || { echo "Prepare the development session with make install-dev-session." >&2; exit 1; }
}

runtime_directory() {
	run="${XDG_RUNTIME_DIR:?}/osixia-atoll-dev"
}

build() {
	mkdir -p bin/dev-session/releases .tools
	# The lock covers the frontend too, publication and any requested restart.
	exec 8>bin/dev-session/build.lock
	flock 8
	if [[ $action != reload-built ]]; then make frontend; fi
	stage="$(mktemp -d "$repository/bin/dev-session/releases/build-XXXXXXXX")"
	trap '[[ -z ${stage:-} ]] || rm -rf -- "$stage"' EXIT
	compiler="${OSIXIA_ATOLL_DEV_GO:-go}"
	flags="${OSIXIA_ATOLL_DEV_LDFLAGS:-}"
	if [[ $action = reload-built ]]; then
		# dev-workflow just completed make build; publish those exact binaries
		# without compiling the frontend or the desktop a second time.
		for program in osixia-atoll-ui osixia-atoll-viewer osixia-atoll-fetch osixia-atoll-islet osixia-atoll-guest-agent osixia-atoll-guest-agent-arm64 osixia-atoll-guest-agent.exe; do
			[[ -x bin/$program ]] || { echo "Missing bin/$program: make dev." >&2; exit 1; }
			cp "bin/$program" "$stage/$program"
		done
		cp bin/osixia-atoll-guest-gateway "$stage/guest-gateway-session"
	else
		"$compiler" build -trimpath -ldflags "$flags" -tags production -o "$stage/osixia-atoll-ui" ./ui/cmd/osixia-atoll-ui
		"$compiler" build -trimpath -ldflags "$flags" -o "$stage/osixia-atoll-viewer" ./ui/cmd/osixia-atoll-viewer
		CGO_ENABLED=0 "$compiler" build -trimpath -ldflags "$flags" -o "$stage/guest-gateway-session" ./ui/cmd/osixia-atoll-guest-gateway
		CGO_ENABLED=0 "$compiler" build -trimpath -ldflags "$flags" -o "$stage/osixia-atoll-fetch" ./ui/cmd/osixia-atoll-fetch
		"$compiler" build -trimpath -ldflags "$flags" -tags production -o "$stage/osixia-atoll-islet" ./ui/cmd/osixia-atoll-islet
		CGO_ENABLED=0 "$compiler" build -trimpath -ldflags "$flags" -o "$stage/osixia-atoll-guest-agent" ./guest-agent/cmd/osixia-atoll-guest-agent
		GOOS=linux GOARCH=arm64 CGO_ENABLED=0 "$compiler" build -trimpath -ldflags "$flags" -o "$stage/osixia-atoll-guest-agent-arm64" ./guest-agent/cmd/osixia-atoll-guest-agent
		GOOS=windows GOARCH=amd64 CGO_ENABLED=0 "$compiler" build -trimpath -ldflags "$flags -H=windowsgui" -o "$stage/osixia-atoll-guest-agent.exe" ./guest-agent/cmd/osixia-atoll-guest-agent
		"$compiler" run -ldflags "$flags" ./system-builder/cmd/osixia-atoll-guest-packages --development --key .osixia-atoll-dev-signing/guest-update.key --linux-arm64 "$stage/osixia-atoll-guest-agent-arm64" --linux "$stage/osixia-atoll-guest-agent" --windows "$stage/osixia-atoll-guest-agent.exe"
	fi
	# Temporary, until the session is opened again: a session helper started
	# before 17 November 2026 still starts "tray-gateway --tray-dir DIR …".
	# The guest agents now have their channels in guest-agent/.
	cat >"$stage/tray-gateway" <<'SHIM'
#!/usr/bin/env bash
set -euo pipefail
[[ ${1:-} = --tray-dir && $# -ge 2 ]] || { echo "tray-gateway: expected --tray-dir DIR first." >&2; exit 2; }
dir="${XDG_RUNTIME_DIR:?}/osixia-atoll-dev/guest-agent"
mkdir -p "$dir"
exec "$(dirname "$0")/osixia-atoll-guest-gateway" --guest-agent-dir "$dir" "${@:3}"
SHIM
	chmod 0755 "$stage/tray-gateway"
	# Temporary too: a session helper started before the guest gateway
	# became a system service (ARCHITECTURE.md 7.1) still starts it with
	# "--listen RUN/gateway.sock …" and gives that socket to the interface.
	# It leads to the gateway of the system once make dev installed it; until
	# then, the gateway runs in the session as before.
	cat >"$stage/osixia-atoll-guest-gateway" <<'SHIM'
#!/usr/bin/env bash
set -euo pipefail
if [[ -S /run/osixia-atoll/guest-gateway.sock ]]; then
	listen=""
	for ((i = 1; i < $#; i++)); do
		[[ ${!i} != --listen ]] || { next=$((i + 1)); listen=${!next}; }
	done
	[[ -n $listen ]] || { echo "osixia-atoll-guest-gateway: expected --listen." >&2; exit 2; }
	ln -sfn /run/osixia-atoll/guest-gateway.sock "$listen"
	exec sleep infinity
fi
exec "$(dirname "$0")/guest-gateway-session" "$@"
SHIM
	chmod 0755 "$stage/osixia-atoll-guest-gateway"
	mkdir "$stage/guest-updates"
	local guest_update_file
	for guest_update_file in update-key.pub linux-amd64.atupd linux-arm64.atupd windows-amd64.atupd; do
		[[ -f bin/guest-updates/$guest_update_file && ! -L bin/guest-updates/$guest_update_file ]] || { echo "Missing guest update package: make build." >&2; exit 1; }
		cp "bin/guest-updates/$guest_update_file" "$stage/guest-updates/$guest_update_file"
	done
	if [[ $action != reload-built ]]; then
		"$compiler" build -trimpath -o "$helper" ./ui/cmd/osixia-atoll-dev-session
	fi
	# Readers always see a complete generation. Executing children resolve to
	# that generation, even if another build subsequently changes current.
	ln -sfn "releases/$(basename "$stage")" bin/dev-session/next
	mv -Tf bin/dev-session/next bin/dev-session/current
	stage=""
	trap - EXIT
}

case "$action" in
build)
	build
	;;
install)
	# Resolve the terminal once at installation; never install a dependency.
	terminal="${OSIXIA_ATOLL_DEV_TERMINAL:-x-terminal-emulator}"
	terminal="$(command -v "$terminal")" || { echo "Choose an installed terminal: OSIXIA_ATOLL_DEV_TERMINAL=/path/to/terminal make install-dev-session" >&2; exit 1; }
	[[ $repository != *$'\n'* && $terminal != *$'\n'* ]] || { echo "Paths must not contain newlines." >&2; exit 1; }
	build
	# The login entry, and its launcher outside the checkout; the session
	# Osixia Atoll and its desktop portals come with make dev, by its package.
	sudo bash scripts/install-packages.sh --dev-session
	dpkg-query -W -f='${Status}' osixia-atoll-session 2>/dev/null | grep -q 'install ok installed' ||
		echo "Run make dev too: it installs the packages of Osixia Atoll, its agent and its session."
	mkdir -p "$configuration"
	printf '%s\n' "$repository" >"$configuration/development-repository"
	printf '%s\n' "$terminal" >"$configuration/development-terminal"
	chmod 600 "$configuration/development-repository" "$configuration/development-terminal"
	echo "Choose Atoll — développement at the login screen. Super+Enter opens a terminal in $repository."
	;;
reload|reload-built)
	runtime_directory
	require_helper
	"$helper" status --runtime "$run"
	echo "Building; the current interface stays open until the build succeeds."
	build
	"$helper" prepare-config --runtime "$run"
	echo "Restarting the interface; the session, tools and system VMs stay open."
	"$helper" restart --runtime "$run"
	# No old UI remains after the acknowledged restart. Keep only this build.
	current="$(readlink -f bin/dev-session/current)"
	for release in "$repository"/bin/dev-session/releases/build-*; do
		[[ $release == "$current" ]] || rm -rf -- "$release"
	done
	echo "Interface launched. make dev-session-logs shows its state and follows its logs."
	;;
logs)
	runtime_directory
	require_helper
	"$helper" status --runtime "$run"
	exec tail -n 80 -F "$run/development.log"
	;;
status|terminal)
	runtime_directory
	require_helper
	exec "$helper" "$action" --runtime "$run"
	;;
session)
	runtime_directory
	require_helper
	terminal="${OSIXIA_ATOLL_DEV_TERMINAL:-}"
	if [[ -z $terminal && -f $configuration/development-terminal ]]; then
		IFS= read -r terminal <"$configuration/development-terminal"
	fi
	terminal="${terminal:-x-terminal-emulator}"
	command -v "$terminal" >/dev/null || { echo "Development terminal not found: $terminal" >&2; exit 1; }
	for tool in labwc wlr-randr flock; do command -v "$tool" >/dev/null; done
	mkdir -p "$run/guest-agent"
	chmod 700 "$run"
	exec 9>"$run/lock"
	flock -n 9 || { echo "Another Atoll session or prototype is already running." >&2; exit 1; }
	rm -rf "$run/labwc"
	cp -r ui/deploy/labwc "$run/labwc"
	# These shortcuts are deliberately absent from the product configuration.
	# Super+D minimizes the development windows: all but the interface, its
	# bars and the islets; Super+Tab brings one back.
	bindings='
    <keybind key="W-Return"><action name="Execute" command="osixia-atoll-dev-session terminal" /></keybind>
    <keybind key="W-Tab"><action name="NextWindow" /></keybind>
    <keybind key="W-Up"><action name="ToggleMaximize" /></keybind>
    <keybind key="W-d"><action name="ForEach">
      <query identifier="net.osixia.atoll.*" />
      <query identifier="osixia-atoll-vm-*" />
      <else><action name="Iconify" /></else>
    </action></keybind>'
	config="$(<"$run/labwc/rc.xml")"
	printf '%s\n' "${config/<keyboard>/<keyboard>$bindings}" >"$run/labwc/rc.xml"
	"$helper" prepare-config --runtime "$run"
	export PATH="$repository/.tools:$repository/bin/dev-session/current:$PATH"
	osixia-atoll-ui --prepare-keyboard --labwc-config "$run/labwc/rc.xml" 9>&- || echo "Could not prepare the keyboard before labwc." >&2
	export OSIXIA_ATOLL_BAR_SOCKET="$run/bar.sock"
	# Our own desktop name: the desktop portals read osixia-atoll-portals.conf
	# alone (package osixia-atoll-session), never the GNOME backend that the
	# configuration of labwc lets in and that holds them for a minute.
	export XDG_CURRENT_DESKTOP=osixia-atoll
	# A clean UI exit must also leave the tools and compositor running: the
	# logout of the interface ends labwc itself in this mode (OSIXIA_ATOLL_DEV_SESSION).
	unset OSIXIA_ATOLL_SESSION
	export OSIXIA_ATOLL_DEV_SESSION=1
	cleanup() {
		trap - EXIT INT TERM HUP
		"$helper" stop --runtime "$run" >/dev/null 2>&1 || true
		if [[ -n ${compositor:-} ]]; then
			kill -TERM "$compositor" 2>/dev/null || true
			wait "$compositor" 2>/dev/null || true
		fi
	}
	trap cleanup EXIT
	trap 'exit 0' INT TERM HUP
	# No terminal at startup: the interface opens alone, Super+Enter gives one.
	startup=("$helper" serve --repository "$repository" --runtime "$run" --terminal "$terminal")
	# -s is independent of the compositor lifetime; -S would close the session
	# if the development supervisor exits. Children do not inherit our locks.
	labwc -C "$run/labwc" -s "$(printf '%q ' "${startup[@]}")" 9>&- &
	compositor=$!
	wait "$compositor"
	;;
quit)
	# Gives the hardware back to the PC (recover-dev), then closes the session.
	# Asked from a terminal of the session: sudo needs one, and labwc is gone
	# once the session has ended.
	runtime_directory
	require_helper
	"$helper" status --runtime "$run" >/dev/null 2>&1 || { echo "Run make dev-quit from a terminal of Atoll — développement." >&2; exit 1; }
	mkdir -p bin/dev
	exec 7>bin/dev/workflow.lock
	flock -n 7 || { echo "Une préparation ou un nettoyage est en cours : attendez qu’il se termine." >&2; exit 1; }
	echo "Enregistrez votre travail dans les outils et les îlots avant de continuer."
	echo "Le réseau et l’USB reviennent au PC ; les îlots restent allumés, sans réseau, puis la session se ferme."
	read -r -p "Continuer ? [o/N] " answer || { echo "Fermeture annulée."; exit 0; }
	[[ $answer = o || $answer = O || $answer = oui ]] || { echo "Fermeture annulée."; exit 0; }
	# Without credentials, nothing changes and the session stays open.
	sudo -v || { echo "Fermeture annulée : la session reste ouverte." >&2; exit 1; }
	sudo bash scripts/recover-dev.sh || echo "La récupération a signalé une erreur (détail ci-dessus) ; la session se ferme quand même." >&2
	exec labwc --exit
	;;
*) echo "Expected build, install, reload, logs, status, terminal, session or quit." >&2; exit 2 ;;
esac
