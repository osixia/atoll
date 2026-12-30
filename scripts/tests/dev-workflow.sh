#!/usr/bin/env bash
# Safety and orchestration tests. Every system-changing command is a fake,
# and file removal is staged in DESTDIR. Never run dev-off on the real host.
set -euo pipefail
cd "$(dirname "$0")/../.."
repository=$PWD
fixture=$(mktemp -d /tmp/osixia-atoll-workflow-test-XXXXXXXX)
trap 'rm -rf -- "$fixture"' EXIT
mkdir -p "$fixture"/{scripts,commands,bin,src,runtime,debian}
cp scripts/{dev-workflow,dev-cache}.sh "$fixture/scripts/"
cp debian/control debian/*.install "$fixture/debian/"
# The files of the packages that make build does not leave in bin/.
while read -r source _; do
	[[ -z $source || $source == bin/* ]] && continue
	for file in $source; do
		mkdir -p "$fixture/$(dirname "$file")"
		: >"$fixture/$file"
	done
done < <(cat debian/*.install)
cd "$fixture"
export TEST_FIXTURE=$fixture TEST_CALLS="$fixture/calls" XDG_RUNTIME_DIR="$fixture/runtime"
export PATH="$fixture/commands:$PATH"
export OSIXIA_ATOLL_DEV_GO=go
unset DESTDIR
printf 'package fixture\n' >src/agent.go
for vm in usbvm vpnvm fwvm netvm btvm convertvm portalvm; do
	cat >"scripts/build-$vm.sh" <<EOF
[[ -z \${SYSVM_REFRESH:-} && -n \${SYSVM_HELD:-} ]] || exit 1
echo "build $vm" >>"\$TEST_CALLS"
mkdir -p bin/$vm
for f in vmlinuz initramfs.cpio VERSIONS release; do echo image >"bin/$vm/\$f"; done
echo src >bin/$vm/sources
(cd bin/$vm && sha256sum vmlinuz initramfs.cpio VERSIONS >SHA256SUMS)
EOF
done
# The Debian tree of the images, made without network.
cat >scripts/sysvm-image.sh <<'EOF'
sysvm_hold() {
	if [[ -n ${SYSVM_REFRESH:-} ]]; then echo refresh >>"$TEST_CALLS"; fi
	mkdir -p bin/.sysvm-root
	echo "linux test" >bin/.sysvm-root/packages
	export SYSVM_HELD=1
}
sysvm_release() { unset SYSVM_HELD; }
EOF
printf 'cat "$TEST_FIXTURE/version"\n' >scripts/version.sh
echo 0.1.0-dev+aaaaaaaaaaaa >version
printf 'echo "packages $*" >>"$TEST_CALLS"\nmkdir -p bin/deb\nfor p; do : >"bin/deb/${p}_test_amd64.deb"; done\n' >scripts/packages.sh
cat >commands/go <<'EOF'
#!/bin/bash
case $1 in
version) echo go-test ;;
list) [[ ! -e "$TEST_FIXTURE/fail-list" ]] || exit 1; echo "$TEST_FIXTURE/src/agent.go" ;;
build)
	while (($#)); do
		if [[ $1 = -o ]]; then target=$2; shift; fi
		shift
	done
	cp "$TEST_FIXTURE/helper-template" "$target"
	chmod +x "$target"
	;;
*) exit 1 ;;
esac
EOF
cat >commands/make <<'EOF'
#!/bin/bash
set -e
echo "make $*" >>"$TEST_CALLS"
[[ ! -f "$TEST_FIXTURE/fail-build" || $1 != build ]] || exit 1
case $1 in
build)
	mkdir -p .tools
	printf '#!/bin/bash\n[[ "$*" == "wait-ready 30s" ]] || exit 2\necho ready >>"$TEST_CALLS"\n[[ ! -f "$TEST_FIXTURE/fail-ready" ]]\n' >.tools/osixia-atoll-dev-session
	chmod +x .tools/osixia-atoll-dev-session
	mkdir -p bin/guest-updates
	for f in osixia-atoll-agent osixia-atoll-swtpm osixia-atoll-audio osixia-atoll-sound-relay osixia-atoll-vault osixia-atoll-erase osixia-atoll-recover osixia-atoll osixia-atoll-file-relay guest-updates/update-key.pub guest-updates/linux-amd64.atupd guest-updates/linux-arm64.atupd guest-updates/windows-amd64.atupd; do echo program >"bin/$f"; done
	;;
esac
EOF
cat >commands/sudo <<'EOF'
#!/bin/bash
echo "sudo $*" >>"$TEST_CALLS"
EOF
cat >commands/systemctl <<'EOF'
#!/bin/bash
exit 0
EOF
cat >commands/cmp <<'EOF'
#!/bin/bash
[[ ! ( -e "$TEST_FIXTURE/recovery-changed" && $2 == bin/osixia-atoll-recover ) ]] || exit 1
[[ ! ( -e "$TEST_FIXTURE/viewer-changed" && $2 == bin/osixia-atoll-viewer ) ]] || exit 1
[[ -e "$TEST_FIXTURE/installed" ]]
EOF
cat >commands/dpkg-query <<'EOF'
#!/bin/bash
# Only the state of the packages of Atoll is faked; the list of the packages
# of the station, in the fingerprints of the images, stays the real one.
if [[ "$*" != *Status* ]]; then
	/usr/bin/dpkg-query "$@" || exit
	[[ ! -e "$TEST_FIXTURE/installed" ]] || echo "osixia-atoll-vm-usb $(<"$TEST_FIXTURE/installed")"
	exit 0
fi
[[ -e "$TEST_FIXTURE/installed" ]] && echo 'install ok installed'
exit 0
EOF
cat >commands/virsh <<'EOF'
#!/bin/bash
echo "virsh $*" >>"$TEST_CALLS"
case $3 in
list) [[ ! -e "$TEST_FIXTURE/fail-query" ]] || exit 1; cat "$TEST_FIXTURE/guests" ;;
domstate) echo paused ;;
esac
EOF
cat >commands/sleep <<'EOF'
#!/bin/bash
[[ ! -e "$TEST_FIXTURE/finish-shutdown" ]] || : >"$TEST_FIXTURE/guests"
EOF
cat >scripts/dev.sh <<'EOF'
echo nested >>"$TEST_CALLS"
EOF
chmod +x commands/*
: >"$TEST_CALLS"
: >guests
fail() { echo "FAIL: $*" >&2; exit 1; }
has() { grep -Eq -- "$1" "$TEST_CALLS" || fail "missing $1"; }
lacks() { if grep -Eq -- "$1" "$TEST_CALLS"; then fail "unexpected $1"; fi; }

# One refresh for all the images, then installation; the next use skips both,
# the version of our packages, new at each installation, and the revision
# changing nothing.
SYSVM_REFRESH=1 bash scripts/dev-workflow.sh run >first.log 2>&1
has '^refresh$'
for vm in usbvm vpnvm fwvm netvm btvm convertvm portalvm; do has "build $vm"; done
has 'packages osixia-atoll-agent'
has 'packages .*osixia-atoll-recover'
has 'sudo bash scripts/install-packages.sh --dev-hardware'
echo 0.1.0~dev2 >installed
echo 0.1.0-dev+bbbbbbbbbbbb.modified >version
: >"$TEST_CALLS"
bash scripts/dev-workflow.sh run >repeat.log 2>&1
lacks "build (usbvm|vpnvm|fwvm|netvm|btvm|convertvm|portalvm)"
lacks sudo
has ready

# The optional recovery helper can change without restarting the agent.
touch recovery-changed
: >"$TEST_CALLS"
bash scripts/dev-workflow.sh run >recovery.log 2>&1
has 'packages osixia-atoll-recover$'
has 'install-packages.sh --dev-hardware bin/deb/osixia-atoll-recover_test_amd64.deb$'
lacks 'systemctl restart'
rm recovery-changed

# A package of the interface alone is installed without the agent: no
# question about the creation tool, no message of interruption.
echo program >bin/osixia-atoll-viewer
touch viewer-changed
: >"$TEST_CALLS"
bash scripts/dev-workflow.sh run >interface.log 2>&1
has 'packages osixia-atoll-viewer$'
has 'install-packages.sh --dev-hardware bin/deb/osixia-atoll-viewer_test_amd64.deb$'
grep -q 'Installation des paquets de l’interface' interface.log || fail 'interface packages announced as an agent installation'
rm viewer-changed bin/osixia-atoll-viewer

# Corrupted bytes must not be accepted just because the inputs match.
echo corrupted >>bin/usbvm/initramfs.cpio
: >"$TEST_CALLS"
bash scripts/dev-workflow.sh run >corrupt.log 2>&1
has "build usbvm"
lacks "build (vpnvm|fwvm|netvm)"

# A changed transitive source invalidates the corresponding fingerprints.
echo '// changed' >>src/agent.go
: >"$TEST_CALLS"
bash scripts/dev-workflow.sh run >changed.log 2>&1
for vm in usbvm vpnvm fwvm netvm btvm convertvm portalvm; do has "build $vm"; done
has nested

# So does another version of Atoll.
echo 0.2.0-dev+bbbbbbbbbbbb >version
: >"$TEST_CALLS"
bash scripts/dev-workflow.sh run >version.log 2>&1
for vm in usbvm vpnvm fwvm netvm btvm convertvm portalvm; do has "build $vm"; done

# Failed builds and failed dependency discovery cannot reach installation.
for failure in fail-build fail-list; do
	touch "$failure"
	: >"$TEST_CALLS"
	if bash scripts/dev-workflow.sh run >failure.log 2>&1; then fail "$failure succeeded"; fi
	lacks sudo
	rm "$failure"
done

# An installed but unhealthy agent is restarted, without new packages.
touch fail-ready
: >"$TEST_CALLS"
if bash scripts/dev-workflow.sh run >unhealthy.log 2>&1; then fail 'unhealthy agent accepted'; fi
has 'sudo systemctl restart osixia-atoll-agent.service'
lacks 'packages '
rm fail-ready

# Cleanup cancellation changes nothing. A guest that refuses to shut down,
# or an unreadable guest list, must retain all host protections.
cat >bin/osixia-atoll-ui <<'EOF'
#!/bin/bash
echo "audio-restore $*" >>"$TEST_CALLS"
[[ ! -e "$TEST_FIXTURE/fail-audio-restore" ]]
EOF
chmod +x bin/osixia-atoll-ui
: >"$TEST_CALLS"
bash scripts/dev-workflow.sh off <<<n >cancel.log 2>&1
lacks sudo
echo osixia-atoll-debian >guests
: >"$TEST_CALLS"
if bash scripts/dev-workflow.sh off <<<o >busy.log 2>&1; then fail 'busy guest accepted'; fi
has 'virsh -c qemu:///session resume osixia-atoll-debian'
has 'virsh -c qemu:///session shutdown osixia-atoll-debian'
lacks uninstall-dev
touch fail-query
: >"$TEST_CALLS"
if bash scripts/dev-workflow.sh off <<<o >query.log 2>&1; then fail 'failed query accepted'; fi
lacks uninstall-dev
rm fail-query
touch finish-shutdown
touch fail-audio-restore
: >"$TEST_CALLS"
if bash scripts/dev-workflow.sh off <<<o >audio-failure.log 2>&1; then fail 'audio restoration failure ignored'; fi
has 'audio-restore --restore-audio-policy'
lacks uninstall-dev
rm fail-audio-restore
: >"$TEST_CALLS"
bash scripts/dev-workflow.sh off <<<o >off.log 2>&1
has 'audio-restore --restore-audio-policy'
has 'sudo bash scripts/uninstall-dev.sh'

# A running nested prototype must block both preparation and removal before
# anything privileged can run.
mkdir -p "$XDG_RUNTIME_DIR/osixia-atoll-dev"
exec 9>"$XDG_RUNTIME_DIR/osixia-atoll-dev/lock"
flock 9
: >"$TEST_CALLS"
if bash scripts/dev-workflow.sh run >locked.log 2>&1; then fail 'concurrent prototype accepted'; fi
if bash scripts/dev-workflow.sh off <<<o >>locked.log 2>&1; then fail 'concurrent cleanup accepted'; fi
lacks sudo
flock -u 9
exec 9>&-

# Publishing make build's result must not rebuild the frontend; a missing
# binary must leave the published generation and current UI alone.
mkdir -p "$XDG_RUNTIME_DIR/osixia-atoll-creation-network"
exec 5>"$XDG_RUNTIME_DIR/osixia-atoll-creation-network/lock"
flock -n 5
: >"$TEST_CALLS"
if bash scripts/dev-workflow.sh off <<<o >creation-busy.log 2>&1; then fail 'cleanup accepted an open creation'; fi
lacks sudo
lacks 'helper stop'
flock -u 5
exec 5>&-

cp "$repository/scripts/dev-session.sh" scripts/
mkdir -p .tools
printf '#!/bin/bash\necho "helper $*" >>"$TEST_CALLS"\n' >helper-template
cp helper-template .tools/osixia-atoll-dev-session
chmod +x .tools/osixia-atoll-dev-session
for program in osixia-atoll-ui osixia-atoll-viewer osixia-atoll-fetch osixia-atoll-islet osixia-atoll-guest-agent osixia-atoll-guest-agent-arm64 osixia-atoll-guest-agent.exe; do
	printf '#!/bin/bash\necho %s\n' "$program" >"bin/$program"
	chmod +x "bin/$program"
done
printf '#!/bin/bash\necho gateway\n' >bin/osixia-atoll-guest-gateway
chmod +x bin/osixia-atoll-guest-gateway
mkdir -p bin/guest-updates
for package in update-key.pub linux-amd64.atupd linux-arm64.atupd windows-amd64.atupd; do printf '%s\n' "$package" >"bin/guest-updates/$package"; done
: >"$TEST_CALLS"
bash scripts/dev-session.sh reload-built >publish.log 2>&1
has 'helper restart'
lacks 'make frontend'
for program in osixia-atoll-ui osixia-atoll-viewer osixia-atoll-fetch osixia-atoll-islet osixia-atoll-guest-agent osixia-atoll-guest-agent-arm64 osixia-atoll-guest-agent.exe; do
	/usr/bin/cmp "bin/$program" "bin/dev-session/current/$program" || fail 'published wrong binary'
done
previous=$(readlink bin/dev-session/current)
for package in update-key.pub linux-amd64.atupd linux-arm64.atupd windows-amd64.atupd; do
	/usr/bin/cmp "bin/guest-updates/$package" "bin/dev-session/current/guest-updates/$package" || fail 'published wrong guest package'
done
rm bin/guest-updates/windows-amd64.atupd
: >"$TEST_CALLS"
if bash scripts/dev-session.sh reload-built >missing-package.log 2>&1; then fail 'incomplete guest update publication accepted'; fi
[[ $(readlink bin/dev-session/current) = "$previous" ]] || fail 'missing package changed current generation'
lacks 'helper restart'
printf '%s\n' windows-amd64.atupd >bin/guest-updates/windows-amd64.atupd
rm bin/osixia-atoll-viewer
: >"$TEST_CALLS"
if bash scripts/dev-session.sh reload-built >missing.log 2>&1; then fail 'incomplete publish accepted'; fi
[[ $(readlink bin/dev-session/current) = "$previous" ]] || fail 'failed build changed current generation'
lacks 'helper restart'

# Stage the real uninstall: remove only Atoll's integration, keep private
# data, shared software, other sessions and an already chosen GNOME session.
stage="$fixture/stage"
account=$(id -un)
mkdir -p "$stage"/{etc/systemd/system,etc/pipewire/client.conf.d,etc/udev/rules.d,etc/osixia-atoll,usr/share/wayland-sessions,usr/local/bin,usr/local/libexec/osixia-atoll,usr/local/share/osixia-atoll,var/lib/AccountsService/users}
for path in etc/systemd/system/osixia-atoll-agent.service etc/pipewire/client.conf.d/90-osixia-atoll-capture.conf etc/udev/rules.d/70-osixia-atoll-dev-usb.rules usr/local/libexec/osixia-atoll/osixia-atoll-agent usr/local/bin/osixia-atoll-ui usr/share/wayland-sessions/osixia-atoll.desktop usr/share/wayland-sessions/osixia-atoll-dev.desktop usr/local/libexec/osixia-atoll/osixia-atoll-dev-session-start usr/local/bin/osixia-atoll-session; do
	touch "$stage/$path"
done
mkdir -p "$stage/usr/local/share/osixia-atoll/labwc"
touch "$stage/etc/osixia-atoll/agent.env" "$stage/usr/share/wayland-sessions/gnome.desktop"
for vm in usbvm vpnvm fwvm netvm btvm; do mkdir "$stage/usr/local/share/osixia-atoll/$vm"; done
printf '[User]\nSession=gnome\n' >"$stage/var/lib/AccountsService/users/$account"
cd "$repository"
DESTDIR="$stage" bash scripts/uninstall-dev.sh "$account" >"$fixture/staged.log" 2>&1
for path in etc/systemd/system/osixia-atoll-agent.service etc/pipewire/client.conf.d/90-osixia-atoll-capture.conf etc/udev/rules.d/70-osixia-atoll-dev-usb.rules usr/local/libexec/osixia-atoll/osixia-atoll-agent usr/local/bin/osixia-atoll-ui usr/share/wayland-sessions/osixia-atoll.desktop usr/share/wayland-sessions/osixia-atoll-dev.desktop usr/local/libexec/osixia-atoll/osixia-atoll-dev-session-start usr/local/bin/osixia-atoll-session usr/local/share/osixia-atoll/labwc usr/local/share/osixia-atoll/usbvm; do
	[[ ! -e $stage/$path ]] || fail "not removed: $path"
done
[[ -e $stage/etc/osixia-atoll/agent.env && -e $stage/usr/share/wayland-sessions/gnome.desktop ]] || fail 'unrelated or private data removed'
grep -Eq '^Session=gnome$' "$stage/var/lib/AccountsService/users/$account" || fail 'other session overwritten'
printf '[User]\nSession=osixia-atoll-dev\n' >"$stage/var/lib/AccountsService/users/$account"
DESTDIR="$stage" bash scripts/uninstall-dev.sh "$account" >>"$fixture/staged.log" 2>&1
if grep -Eq '^Session=' "$stage/var/lib/AccountsService/users/$account"; then fail 'Atoll session still selected'; fi

# Exercise the real recovery code against ordinary fixture files, never sysfs.
# Its only rewrites are the root guard and the absolute system paths.
recovery="$fixture/recovery"
mkdir -p "$recovery"/{etc/osixia-atoll,sys/bus/pci/devices,sys/bus/pci/drivers/vfio-pci,sys/bus/usb/devices,sys/module/usbcore/parameters,run}
for pci in 0000:00:14.0 0000:01:00.0 0000:02:00.0 0000:05:00.0; do
	mkdir -p "$recovery/sys/bus/pci/devices/$pci"
	echo vfio >"$recovery/sys/bus/pci/devices/$pci/driver_override"
	ln -s "$recovery/sys/bus/pci/drivers/vfio-pci" "$recovery/sys/bus/pci/devices/$pci/driver"
	ln -s "$recovery/sys/bus/pci/devices/$pci" "$recovery/sys/bus/pci/drivers/vfio-pci/$pci"
done
# The cards of the system VMs, as libvirt describes them; 0000:02:00.0 is
# another VM's, and the address inside the VM is not a card of the computer.
cat >"$fixture/commands/virsh" <<'EOF'
#!/bin/bash
[[ $3 = dumpxml ]] || exit 0
case $4 in
osixia-atoll-usb) printf "<hostdev mode='subsystem' type='pci' managed='yes'>\n  <source>\n    <address domain='0x0000' bus='0x00' slot='0x14' function='0x0'/>\n  </source>\n  <address type='pci' domain='0x0000' bus='0x05' slot='0x00' function='0x0'/>\n</hostdev>\n" ;;
osixia-atoll-network) printf "<source><address domain='0x0000' bus='0x01' slot='0x00' function='0x0'/></source>\n" ;;
*) exit 1 ;;
esac
EOF
chmod +x "$fixture/commands/virsh"
for command in nft ip nmcli tc sysctl; do
	printf '#!/bin/bash\nexit 0\n' >"$fixture/commands/$command"
	chmod +x "$fixture/commands/$command"
done
sed -e 's/if \[\[ $EUID -ne 0 \]\]; then/if false; then/' \
	-e "s|/sys/|$recovery/sys/|g" -e "s|/etc/osixia-atoll/|$recovery/etc/osixia-atoll/|g" \
	-e "s|/run/|$recovery/run/|g" scripts/recover-dev.sh >"$fixture/recover-fixture.sh"
bash "$fixture/recover-fixture.sh" >"$fixture/recover.log" 2>&1
[[ $(<"$recovery/sys/bus/pci/devices/0000:02:00.0/driver_override") = vfio ]] || fail 'unrelated VFIO device changed'
[[ $(<"$recovery/sys/bus/pci/devices/0000:00:14.0/driver_override") = '' ]] || fail 'USB controller not restored'
[[ $(<"$recovery/sys/bus/pci/devices/0000:01:00.0/driver_override") = '' ]] || fail 'network controller not restored'
[[ $(<"$recovery/sys/bus/pci/devices/0000:05:00.0/driver_override") = vfio ]] || fail 'address inside the VM taken for a card'
echo 'Development workflow tests passed.'
