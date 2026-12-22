#!/usr/bin/env bash
# Two daily commands: prepare and open/reload, or restore the ordinary computer.
# No background watcher. All builds finish before any privileged installation.
set -euo pipefail
cd -P "$(dirname "$0")/.."
[[ $# -eq 1 && $1 =~ ^(run|off)$ ]] || { echo "Usage: $0 run|off" >&2; exit 2; }
((EUID != 0)) || { echo "Lancez make dev ou make dev-off sans sudo." >&2; exit 1; }
action=$1
mkdir -p bin/dev
exec 7>bin/dev/workflow.lock
flock -n 7 || { echo "Une préparation ou un nettoyage est déjà en cours." >&2; exit 1; }
trap 'echo "L’opération a échoué. Le détail est ci-dessus. Pour rendre le matériel au PC : make recover-dev." >&2' ERR

helper="$PWD/.tools/osixia-atoll-dev-session"
run="${XDG_RUNTIME_DIR:?}/osixia-atoll-dev"
in_session=false
if [[ -x $helper && -S $run/development.sock ]] && "$helper" status --runtime "$run" >/dev/null 2>&1; then
	in_session=true
fi
# An unresponsive or nested prototype could reopen guests while cleanup runs.
# Require it to be closed before either changing hardware or removing gates.
if ! $in_session && [[ -e $run/lock ]]; then
	exec 8>"$run/lock"
	flock -n 8 || { echo "Un autre prototype tourne, ou la session ne répond pas. Fermez-le avant de continuer." >&2; exit 1; }
	exec 8>&-
fi

active_guests() {
	# Query failure must abort cleanup, never count as an empty list.
	local names
	names=$(virsh -c qemu:///session list --name) || return
	while IFS= read -r name; do
		[[ $name != osixia-atoll-* ]] || printf '%s\n' "$name"
	done <<<"$names"
}

creation_must_be_closed() {
	# The standalone creation tool is not a libvirt domain. Its protected
	# session must keep both its work and the agent's network during cleanup
	# or an agent upgrade. UI-only reloads can leave it open.
	local creation_lock="${XDG_RUNTIME_DIR:?}/osixia-atoll-creation-network/lock"
	mkdir -p -m 0700 "$(dirname "$creation_lock")"
	exec 6>"$creation_lock"
	flock -n 6 || { echo "Un îlot est ouvert dans l’outil de création. Éteignez-le avant de modifier ou retirer le service Atoll." >&2; return 1; }
	# Keep this lock through the entire transition, so a new creation cannot
	# start between this check and the privileged service change.
}

if [[ $action = off ]]; then
	creation_must_be_closed
	echo "Enregistrez votre travail dans les îlots avant de continuer."
	echo "Leurs systèmes vont recevoir une demande d’arrêt, sans arrêt forcé."
	echo "Atoll sera retiré du système ; vos disques, réglages et sources seront conservés."
	read -r -p "Continuer ? [o/N] " answer || { echo "Nettoyage annulé."; exit 0; }
	[[ $answer = o || $answer = O || $answer = oui ]] || { echo "Nettoyage annulé."; exit 0; }
	# Obtain credentials before closing anything. Never remove the microphone
	# gate or host isolation while an environment is still running.
	sudo -v
	guests=$(active_guests)
	while IFS= read -r name; do
		[[ -n $name ]] || continue
		# A paused guest cannot process an ACPI shutdown. Its permissions and
		# system VMs are still present at this point.
		state=$(LC_ALL=C virsh -c qemu:///session domstate "$name")
		if [[ $state = paused ]]; then virsh -c qemu:///session resume "$name"; fi
		virsh -c qemu:///session shutdown "$name"
	done <<<"$guests"
	echo "== Attente de la fermeture des îlots (jusqu’à 60 secondes)"
	for ((attempt = 0; attempt < 60; attempt++)); do
		guests=$(active_guests)
		[[ -n $guests ]] || break
		sleep 1
	done
	if [[ -n $guests ]]; then
		printf 'Fermeture encore en cours :\n%s\nFermez ces îlots, puis relancez make dev-off. Les protections restent installées.\n' "$guests" >&2
		exit 1
	fi
	if $in_session; then
		"$helper" stop --runtime "$run"
		# Older supervisors acknowledge before reaping their children. Their
		# socket is unlinked only after the bounded UI/gateway cleanup finishes.
		for ((attempt = 0; attempt < 75; attempt++)); do
			[[ -S $run/development.sock ]] || break
			sleep 0.2
		done
		[[ ! -S $run/development.sock ]] || { echo "L’interface ne s’est pas arrêtée ; les protections restent installées." >&2; exit 1; }
	fi
	# Restore our optional personal audio rule as the session account, after
	# closing the UI. Never restart PipeWire or remove microphone protections.
	if [[ -x bin/osixia-atoll-ui ]]; then bin/osixia-atoll-ui --restore-audio-policy; fi
	sudo bash scripts/uninstall-dev.sh "$(id -un)"
	echo "Atoll est retiré du système. Vos données sont conservées."
	if $in_session; then
		echo "Enregistrez aussi le travail de vos outils, puis lancez labwc --exit et choisissez votre bureau habituel à la connexion."
	fi
	exit 0
fi

echo "== Vérification des dépendances"
make deps
echo "== Construction de l’application et de l’agent"
make build
. scripts/dev-cache.sh
# The Debian tree of the images, made again when its packages change or
# after a week: the images it changes are built again. Held until they are
# built, so that another build does not make it again under them, nor between
# the fingerprint and the image (sysvm_hold).
. scripts/sysvm-image.sh
sysvm_hold
# A requested refresh is complete. Each image reuses this same tree.
unset SYSVM_REFRESH
for vm in usbvm vpnvm fwvm netvm btvm convertvm; do
	fingerprint=$(sysvm_fingerprint "$vm")
	if sysvm_current "$vm" "$fingerprint"; then
		echo "== $vm : déjà à jour"
	else
		echo "== Construction de $vm"
		SYSVM_LOG_MODULES=1 bash "scripts/build-$vm.sh"
		(cd "bin/$vm" && sha256sum -c --status SHA256SUMS)
		printf '%s\n' "$fingerprint" >"bin/$vm/dev-inputs.sha256"
	fi
done
sysvm_release

# The portal image goes into its package with the others.
echo "== Préparation du portail de connexion"
bash scripts/vm.sh image portal

# package_state PACKAGE: current when each file its debian/PACKAGE.install
# takes is the same installed (ARCHITECTURE.md 13.3); absent when one is
# missing from the tree (an image not built); stale otherwise. A package
# without files (osixia-atoll-desktop) is current once installed.
package_state() {
	local package=$1 source destination file state=current
	if [[ -f debian/$package.install ]]; then
		while read -r source destination; do
			[[ -n $source && $source != \#* ]] || continue
			for file in $source; do
				[[ -e $file ]] || { echo absent; return; }
				cmp -s "$file" "/$destination$(basename "$file")" || state=stale
			done
		done <"debian/$package.install"
	fi
	dpkg-query -W -f='${Status}' "$package" 2>/dev/null | grep -q 'install ok installed' || state=stale
	echo "$state"
}

# osixia-atoll-station is the system of our ISO, never installed here; the
# packages of the interface are installed without touching the agent
# (scripts/install-packages.sh).
stale=()
agent_side=false
for package in $(sed -n 's/^Package: //p' debian/control); do
	[[ $package != osixia-atoll-station ]] || continue
	case $(package_state "$package") in
	stale)
		stale+=("$package")
		case $package in
		osixia-atoll-recover | osixia-atoll-ui | osixia-atoll-fetch | osixia-atoll-viewer | osixia-atoll-guest-gateway | osixia-atoll-session | osixia-atoll-islet-builder | osixia-atoll-desktop) ;;
		*) agent_side=true ;;
		esac
		;;
	absent)
		echo "== $package : fichiers absents, paquet laissé de côté"
		absent_any=true
		;;
	esac
done
# osixia-atoll-desktop needs them all.
if ${absent_any:-false}; then
	kept=()
	for package in "${stale[@]}"; do
		[[ $package == osixia-atoll-desktop ]] || kept+=("$package")
	done
	stale=("${kept[@]}")
fi
agent_running() {
	systemctl is-enabled --quiet osixia-atoll-agent.service && systemctl is-active --quiet osixia-atoll-agent.service &&
		systemctl is-active --quiet osixia-atoll-vault.socket
}

if ((${#stale[@]} == 0)) && agent_running; then
	echo "== Agent déjà installé ; vérification de ses protections"
	installed_now=false
else
	installed_now=true
	if ((${#stale[@]} > 0)); then
		echo "== Construction des paquets : ${stale[*]}"
		bash scripts/packages.sh "${stale[@]}"
	fi
	if $agent_side || ! agent_running; then
		echo "== Installation ou remise en route de l’agent (le réseau et l’USB peuvent être interrompus)"
		creation_must_be_closed
	else
		echo "== Installation des paquets de l’interface : ${stale[*]}"
	fi
	debs=()
	for package in "${stale[@]}"; do
		debs+=(bin/deb/"${package}"_*.deb)
	done
	if ((${#debs[@]} == 0)); then
		debs=(bin/deb/osixia-atoll-agent_*.deb)
	fi
	sudo bash scripts/install-packages.sh --dev-hardware "${debs[@]}"
fi
# The privileged transition is over. Do not pass the reservation to a nested
# desktop which may stay open for hours and then launch the creation tool.
exec 6>&-
# check_agent waits for the system VMs; an agent installed before that does
# not answer well is restarted once, without new packages.
wait_for_session() {
	if $in_session; then
		echo "== Vérification de l’ouverture de la session Atoll"
		"$helper" wait-unlock || exit 1
	fi
}
check_agent() {
	wait_for_session
	# The agent authenticates the session account, including this read-only API.
	echo "== Attente des VM système (30 secondes au plus)"
	"$helper" wait-ready 30s && return
	if ! $installed_now; then
		echo "== L’agent ne répond pas correctement ; remise en route"
		creation_must_be_closed
		sudo systemctl restart osixia-atoll-agent.service
		wait_for_session
		local ready=0
		"$helper" wait-ready 30s || ready=$?
		exec 6>&-
		((ready == 0)) && return
	fi
	echo "== Journal de l’agent (2 dernières minutes)" >&2
	journalctl -u osixia-atoll-agent.service -b --since '2 minutes ago' -n 40 --no-pager >&2 || true
	return 1
}
# osixia-atoll-agent refuses every islet to an account that can write to the
# system libvirt itself (checkManagedLibvirtAccess), by the group of its
# socket as the account database tells it: said here, not only in its journal.
for sock in /run/libvirt/libvirt-sock /run/libvirt/virtqemud-sock; do
	[[ -S $sock && $(stat -c %A "$sock") == ?????w* ]] || continue
	group=$(stat -c %G "$sock")
	if id -nG "$(id -un)" | tr ' ' '\n' | grep -qxF "$group"; then
		echo "Attention : votre compte est dans le groupe $group, qui pilote libvirt sans osixia-atoll-agent ; il refuse alors tous les îlots. Retirez-l’en (sudo gpasswd -d $(id -un) $group), puis reconnectez-vous." >&2
		break
	fi
done
if $in_session; then
	OSIXIA_ATOLL_DEV_GO="${OSIXIA_ATOLL_DEV_GO:-go}" OSIXIA_ATOLL_DEV_LDFLAGS="${OSIXIA_ATOLL_DEV_LDFLAGS:-}" bash scripts/dev-session.sh reload-built 7>&-
	# Checked after the reload: the firewall VM runs only once the session is
	# claimed (ARCHITECTURE.md 11.6.5), which an interface older than the
	# agent cannot do.
	check_agent
else
	check_agent
	echo "== Ouverture d’Atoll dans votre bureau"
	exec 7>&-
	exec bash scripts/dev.sh --vm
fi
