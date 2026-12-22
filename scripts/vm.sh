#!/usr/bin/env bash
# Prepares and drives the development VM of an environment, through libvirt
# in the session of the user (qemu:///session): the agent will drive
# qemu:///system on the product (ARCHITECTURE.md 11.1).
#
#   scripts/vm.sh image VM   build the VM: official cloud image, a disk of
#                            its own, then a first boot that installs it and
#                            powers off (about 10 minutes)
#   scripts/vm.sh define VM  update its definition from this script, as the
#                            interface starts it (make dev-vm)
#   scripts/vm.sh start VM   start the VM, built first if needed
#   scripts/vm.sh stop VM    shut the guest down cleanly
#   scripts/vm.sh kill VM    stop the VM at once
#   scripts/vm.sh view VM    open its screens with remote-viewer, outside Osixia Atoll
#   scripts/vm.sh delete VM  remove the VM and its disk (the cloud image stays)
#
# VM is portal, the VM of the captive portals (ARCHITECTURE.md 9.4). The
# islets of development, Debian, Ubuntu and Internet, come from their recipes
# (make dev-islets), as those of a person; Windows from its recipe in
# atoll/islets-private (ARCHITECTURE.md 12.9). The portal is a
# browser VM: Debian 13 without desktop and Firefox alone, in the cage kiosk,
# in 2D, with no device but its screen and its network, which opens from a
# snapshot taken with the browser started and receives its variables from
# the host through fw_cfg (browser_vars).
set -euo pipefail
cd "$(dirname "$0")/.."

usage() { sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
command=${1:-}
name=${2:-}
case "$name" in
portal)
	environment="Portail captif"
	image_url="https://cloud.debian.org/images/cloud/trixie/latest"
	image_file=debian-13-generic-amd64.qcow2
	sums=SHA512SUMS sum=sha512sum
	;;
*) usage ;;
esac
# The portal only runs a browser, on one screen. It opens from a snapshot, in
# 2D, on a screen of a fixed size, which the viewer scales: that of its
# window under its banner (bar.PortalWidth and bar.PortalHeight in osixia-atoll-ui).
browser=false snapshot=false
case "$name" in
portal)
	browser=true snapshot=true memory_mib=${VM_MEMORY:-2048} vcpus=${VM_CPUS:-2} screens=1 disk_size=${VM_DISK:-8G}
	screen_width=1280 screen_height=800
	;;
esac
# 3D of the guest (virgl): headless, QEMU renders and sends plain images,
# with any GPU; spice, the images go to the viewer as GPU buffers, which the
# NVIDIA driver of the development station does not show; 0, 2D only.
gl=${VM_GL:-headless}
rendernode=${VM_RENDERNODE:-/dev/dri/renderD128}

export LIBVIRT_DEFAULT_URI=qemu:///session
data="${XDG_DATA_HOME:-$HOME/.local/share}/osixia-atoll/vm"
runtime="${XDG_RUNTIME_DIR:?}"
# The guest gateway of make dev watches this directory (ARCHITECTURE.md 7.1).
agent="$runtime/osixia-atoll-dev/guest-agent/$name"
display="$runtime/osixia-atoll-vm/$name"

# direct_access sets the cache of the disks. They bypass the page cache of
# the host (none): what a VM reads or writes does not stay in the memory of
# the host, in clear above the encryption of the disk, once it is closed, so
# that environments that cannot cohabit leave nothing there
# (ARCHITECTURE.md 10.2). This needs direct access to their files, which a
# tmpfs or the ecryptfs of an encrypted home refuses: on the development
# station only, they go through the page cache there (writeback), with a
# warning. The product has no such fallback.
cache=none
direct_access() {
	local probe="$data/.direct-access"
	mkdir -p "$data"
	cache=none
	if ! dd if=/dev/zero of="$probe" bs=4096 count=1 oflag=direct status=none 2>/dev/null; then
		cache=writeback
		echo "Warning: $data refuses direct access (tmpfs, ecryptfs…): the disks of the VMs go through the page cache of this computer, what they read or write may stay in its memory once they are closed. The product refuses this." >&2
	fi
	rm -f "$probe"
}

need() {
	for tool in "$@"; do
		command -v "$tool" >/dev/null || { echo "$tool is not installed (make deps)." >&2; exit 1; }
	done
}

# state prints the state of the VM, in English, or absent; virsh prints a
# blank line when the VM does not exist.
state() {
	local s
	if s=$(LC_ALL=C virsh domstate "osixia-atoll-$name" 2>/dev/null); then
		echo "$s" | head -n1
	else
		echo absent
	fi
}

# building prints the name of the VM of a first boot until it is checked:
# the interface does not take it for its islet, which it would cut from a
# network it does not provide, and a first boot cut short leaves no VM that
# looks built.
building() { echo "osixia-atoll-$name-build"; }

# drop_building removes the VM of a first boot that did not end.
drop_building() {
	LC_ALL=C virsh domstate "$(building)" >/dev/null 2>&1 || return 0
	virsh destroy "$(building)" >/dev/null 2>&1 || true
	virsh undefine --nvram --tpm --snapshots-metadata "$(building)" >/dev/null
}

# runtime_dirs creates the directories of the sockets QEMU creates.
runtime_dirs() {
	mkdir -p "$runtime/osixia-atoll-dev" "$display"
	# The portal VM has no guest service.
	[ "$name" = portal ] || mkdir -p "$agent"
	chmod 700 "$runtime/osixia-atoll-dev" "$runtime/osixia-atoll-vm"
	# The interface writes the variables of a browser VM before each opening;
	# a start from this script gives those of its snapshot.
	if $browser && [ ! -f "$display/vars" ]; then
		browser_vars manual "profile=$name"
	fi
}

# browser_vars writes the opening $1 of a browser VM, with its variables, the
# following arguments as name=value, in the fw_cfg entry of the VM: the
# number, the variables, then new lines up to the fixed size of the entry,
# which the VM reads at the size it had at its start, that of its snapshot
# (environments.varsEntry in osixia-atoll-ui).
browser_vars() {
	{ printf '%s\n' "$@"; head -c 4096 /dev/zero | tr '\0' '\n'; } | head -c 4096 >"$display/vars"
}

# browser_snapshot starts a browser VM once built, with its profile, waits
# for the browser to run and the system to be idle ("osixia-atoll-browser-ready:
# idle" on its serial console), and takes the snapshot "ready" that every
# opening restores, memory included, then stops it.
browser_snapshot() {
	browser_vars build "profile=$name"
	: >"$data/$name-console.log"
	virsh start "osixia-atoll-$name" >/dev/null
	local waited=0
	until grep -aq "osixia-atoll-browser-ready: idle" "$data/$name-console.log"; do
		sleep 1
		waited=$((waited + 1))
		if [ $waited -ge 300 ]; then
			virsh destroy "osixia-atoll-$name" >/dev/null
			echo "The VM osixia-atoll-$name did not get ready: see $data/$name-console.log" >&2
			exit 1
		fi
	done
	virsh snapshot-create-as "osixia-atoll-$name" ready "Browser started" >/dev/null
	virsh destroy "osixia-atoll-$name" >/dev/null
	browser_vars manual "profile=$name"
}

# domain prints the libvirt definition of the VM, with the identifier of the
# VM already defined: libvirt refuses another one under the same name.
domain() {
	local accel='' graphics_gl='' headless='' uuid=''
	# The portal keeps no domain here (osixia-atoll-agent runs it): one left by an
	# older make dev must not lend its identifier to the VM of its build.
	if [ "$name" != portal ] && [ "$(state)" != absent ]; then
		uuid="<uuid>$(virsh domuuid "osixia-atoll-$name" | head -n1)</uuid>"
	fi
	if $snapshot; then
		browser_domain "$uuid"
		return
	fi
	echo "No definition for $name." >&2
	exit 2
}

# browser_domain prints the definition of the portal VM (ARCHITECTURE.md
# 9.4): its screen of a fixed size, 2D, a keyboard and a tablet, the network,
# and nothing else: no USB, sound, clipboard, file transfer, guest channel
# nor SPICE agent. It boots with the BIOS, faster than UEFI, which a
# snapshot with memory also needs: once built ($data/$name.ready), it has no
# cloud-init disk any more, and the interface opens it from its snapshot
# "ready", taken with the browser started (browser_snapshot): what a session
# leaves goes away at the next opening. A reboot stops it.
browser_domain() {
	# The portal VM built while osixia-atoll-agent runs goes out through the firewall
	# VM, on the tap the agent made for it (at-portal), its snapshot with the
	# address that VM gave it; otherwise, the user network of QEMU.
	local net="<interface type='user'>
      <model type='virtio'/>
    </interface>"
	if [ "$name" = portal ] && [ -e /sys/class/net/at-portal ]; then
		net="<interface type='ethernet'>
      <target dev='at-portal' managed='no'/>
      <model type='virtio'/>
    </interface>"
	fi
	local seed=''
	if [ ! -f "$data/$name.ready" ]; then
		seed="<disk type='file' device='cdrom'>
      <driver name='qemu' type='raw' cache='$cache'/>
      <source file='$data/$name-seed.iso'/>
      <target dev='sda' bus='sata'/>
      <readonly/>
    </disk>"
	fi
	cat <<XML
<domain type='kvm'>
  <name>osixia-atoll-$name</name>
  $1
  <title>Osixia Atoll · $environment</title>
  <memory unit='MiB'>$memory_mib</memory>
  <vcpu>$vcpus</vcpu>
  <os>
    <type arch='x86_64' machine='q35'>hvm</type>
    <boot dev='hd'/>
  </os>
  <features><acpi/><apic/></features>
  <cpu mode='host-passthrough'><feature policy='disable' name='vmx'/><feature policy='disable' name='svm'/></cpu>
  <clock offset='utc'/>
  <on_poweroff>destroy</on_poweroff>
  <on_reboot>destroy</on_reboot>
  <!-- The variables of the VM, written by the interface before each
       opening, after a number of its own (browser_vars). QEMU reads them as
       it starts, a snapshot restored included. -->
  <sysinfo type='fwcfg'>
    <entry name='opt/net.osixia.atoll/vars' file='$display/vars'/>
  </sysinfo>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2' cache='$cache' discard='unmap'/>
      <source file='$data/$name.qcow2'/>
      <target dev='vda' bus='virtio'/>
    </disk>
    $seed
    <controller type='usb' model='none'/>
    $net
    <graphics type='spice'>
      <listen type='socket' socket='$display/spice.sock'/>
      <image compression='off'/>
      <clipboard copypaste='no'/>
      <filetransfer enable='no'/>
    </graphics>
    <video>
      <model type='virtio' heads='1' primary='yes'>
        <resolution x='$screen_width' y='$screen_height'/>
      </model>
    </video>
    <input type='keyboard' bus='virtio'/>
    <input type='tablet' bus='virtio'/>
    <rng model='virtio'><backend model='random'>/dev/urandom</backend></rng>
    <memballoon model='none'/>
    <serial type='file'>
      <source path='$data/$name-console.log'/>
      <target port='0'/>
    </serial>
  </devices>
</domain>
XML
}

# browser_user_data prints the first boot of a browser VM: Firefox ESR in
# French, alone under the cage compositor, as the user browser, who has no
# password and no administration right; no SSH server, automatic update nor
# console login. Firefox starts on a blank page with the enterprise policies
# of the profile of the VM, which the host gives through fw_cfg
# (opt/net.osixia.atoll/vars, read by osixia-atoll-vars):
#   portal    a kiosk, which keeps no password, form, history nor extension,
#             opens a link that asks for a new window or tab in the page,
#             answers in plain HTTP without trying HTTPS first and does not
#             detect the portal itself: the banner of the host tells it;
#   creation  the browser of islet creation (ARCHITECTURE.md 12.8).
# At each opening, osixia-atoll-vars has Firefox open the start_url variable of the
# host. osixia-atoll-browser-ready tells when to take the snapshot of the VM.
# cloud-init is then turned off: the following boots go straight to the
# browser.
browser_user_data() {
	local packages='' guest_files='' guest_commands=''
	# The cage kiosk: the cage kiosk, software rendering on its 2D screen, and the
	# kernel quiet on the serial console.
	local compositor_packages='  - cage' after_splash='' session_output=journal
	local session_environment='      # Software rendering on the 2D screen, in French.
      Environment=WLR_RENDERER=pixman WLR_NO_HARDWARE_CURSORS=1 XKB_DEFAULT_LAYOUT=fr LANG=fr_FR.UTF-8 MOZ_ENABLE_WAYLAND=1'
	local compositor='/usr/bin/cage -- /usr/local/bin/osixia-atoll-browser'
	local kernel_options='      GRUB_CMDLINE_LINUX_DEFAULT="$GRUB_CMDLINE_LINUX_DEFAULT quiet"'
	cat <<EOF
#cloud-config
hostname: osixia-atoll-$name
timezone: Europe/Paris
users:
  - name: browser
    gecos: Navigateur
    shell: /usr/sbin/nologin
    lock_passwd: true
package_update: true
packages:
$compositor_packages
  - firefox-esr
  - firefox-esr-l10n-fr
  - fonts-dejavu-core
  - systemd-resolved
  - dbus-user-session
  - util-linux-extra
$packages
write_files:
  - path: /run/portal-versions.sh
    content: |
$(sed 's/^/      /' scripts/portal-versions.sh)
  - path: /usr/local/bin/osixia-atoll-browser
    permissions: '0755'
    content: |
      #!/bin/sh
      # A blank page: osixia-atoll-vars has it open the address of each opening.
      # The portal shows it in a kiosk, which cage ends with.
      [ "\$(cat /run/osixia-atoll/profile)" = portal ] && exec firefox-esr --kiosk about:blank
      # creation: a window with its address bar, which cage ends with.
      [ "\$(cat /run/osixia-atoll/profile)" = creation ] && exec firefox-esr about:blank
      # Any other: the most restricted, the kiosk.
      exec firefox-esr --kiosk about:blank
  - path: /usr/local/sbin/osixia-atoll-vars
    permissions: '0755'
    content: |
      #!/bin/sh
      # The host gives each opening through fw_cfg (opt/net.osixia.atoll/vars): a
      # number of its own, then lines name=value, of which only the known
      # names count: profile, portal or creation, which chooses the policies
      # of the browser at its start, and start_url, the page it opens. An
      # opening restores the snapshot of the image, and QEMU reads the entry
      # again: on a new number, the clock follows the host, whose time the
      # virtual RTC keeps, and the browser opens the page. The kernel log, on
      # the serial console of the host, tells each one.
      modprobe qemu_fw_cfg
      raw=/sys/firmware/qemu_fw_cfg/by_name/opt/net.osixia.atoll/vars/raw
      user=\$(id -u browser)
      last=
      # The shell reads the entry itself: only sleep starts a process.
      while sleep 0.2; do
        number= profile= start_url=
        {
          read -r number
          while IFS='=' read -r key value && [ -n "\$key" ]; do
            case \$key in
            profile) profile=\$value ;;
            start_url) start_url=\$value ;;
            esac
          done
        } <"\$raw" 2>/dev/null
        [ -n "\$number" ] && [ "\$number" != "\$last" ] || continue
        last=\$number
        # The profile is that of the first opening, before the browser
        # starts; an unknown one is the most restricted.
        if [ ! -e /run/osixia-atoll/profile ]; then
          case \$profile in portal | creation) ;; *) profile=portal ;; esac
          ln -sf /etc/osixia-atoll/firefox-\$profile.json /etc/firefox/policies/policies.json
          mkdir -p /run/osixia-atoll
          echo "\$profile" >/run/osixia-atoll/profile
        fi
        hwclock --hctosys
        echo "<3>osixia-atoll-vars: opening \$number at \$(date -u +%FT%TZ), page « \$start_url »" >/dev/kmsg
        [ -n "\$start_url" ] || continue
        echo "\$start_url" >/run/osixia-atoll/start_url
        until runuser -u browser -- env XDG_RUNTIME_DIR=/run/user/\$user DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/\$user/bus \\
          WAYLAND_DISPLAY=wayland-0 MOZ_ENABLE_WAYLAND=1 firefox-esr "\$start_url"; do
          sleep 0.5
        done
      done
  - path: /etc/systemd/system/osixia-atoll-vars.service
    content: |
      [Unit]
      Description=Osixia Atoll variables of the browser VM
      Before=osixia-atoll-browser.service

      [Service]
      ExecStart=/usr/local/sbin/osixia-atoll-vars
      Restart=always
      RestartSec=1

      [Install]
      WantedBy=graphical.target
  - path: /usr/local/sbin/osixia-atoll-browser-ready
    permissions: '0755'
    content: |
      #!/bin/sh
      # Tells the host, on the serial console, once the browser runs and the
      # system has been calm, under a quarter of its processors, for 3 s, or
      # at the latest 30 s after the browser started: scripts/vm.sh then
      # takes the snapshot every opening restores. Each second tells the
      # load, to tune these values.
      echo "<3>osixia-atoll-browser-ready: waiting for the browser" >/dev/kmsg
      until grep -qsx firefox-esr /proc/[0-9]*/comm; do sleep 0.5; done
      cpu() { awk '/^cpu /{print \$2+\$3+\$4+\$5+\$6+\$7+\$8, \$5}' /proc/stat; }
      set -- \$(cpu); total=\$1 idle=\$2 calm=0 waited=0
      while [ \$calm -lt 3 ] && [ \$waited -lt 30 ]; do
        sleep 1
        set -- \$(cpu)
        spent=\$((\$1 - total)) rested=\$((\$2 - idle)) total=\$1 idle=\$2 waited=\$((waited + 1))
        busy=\$(( (spent - rested) * 100 / (spent > 0 ? spent : 1) ))
        echo "<3>osixia-atoll-browser-ready: \${waited} s, load \${busy} %" >/dev/kmsg
        if [ \$busy -lt 25 ]; then calm=\$((calm + 1)); else calm=0; fi
      done
      echo "<3>osixia-atoll-browser-ready: idle after \${waited} s, calm \${calm} s" >/dev/kmsg
  - path: /etc/systemd/system/osixia-atoll-browser-ready.service
    content: |
      [Unit]
      Description=Osixia Atoll browser ready for its snapshot
      After=osixia-atoll-browser.service

      [Service]
      Type=oneshot
      ExecStart=/usr/local/sbin/osixia-atoll-browser-ready

      [Install]
      WantedBy=graphical.target
  - path: /etc/systemd/system/osixia-atoll-browser.service
    content: |
      [Unit]
      Description=Osixia Atoll browser
      After=systemd-user-sessions.service network-online.target osixia-atoll-vars.service$after_splash
      Wants=network-online.target
      Conflicts=getty@tty1.service

      [Service]
      User=browser
      PAMName=login
      TTYPath=/dev/tty1
      TTYReset=yes
      TTYVHangup=yes
      TTYVTDisallocate=yes
      StandardInput=tty-fail
      StandardOutput=$session_output
      StandardError=$session_output
      UtmpIdentifier=tty1
      UtmpMode=user
$session_environment
      # The policies of the profile, which osixia-atoll-vars chooses first.
      ExecStartPre=/bin/sh -c 'until [ -e /run/osixia-atoll/profile ]; do sleep 0.2; done'
      ExecStart=$compositor
      Restart=always
      RestartSec=1

      [Install]
      WantedBy=graphical.target
  - path: /etc/osixia-atoll/firefox-portal.json
    content: |
      {"policies": {
        "DisableAppUpdate": true, "DisableTelemetry": true, "DisableFirefoxStudies": true,
        "DisablePocket": true, "DisableFirefoxAccounts": true, "DisableFeedbackCommands": true,
        "DisableDeveloperTools": true, "DisableProfileImport": true, "DisableSetDesktopBackground": true,
        "DontCheckDefaultBrowser": true, "NoDefaultBookmarks": true,
        "OverrideFirstRunPage": "", "OverridePostUpdatePage": "",
        "PasswordManagerEnabled": false, "OfferToSaveLogins": false, "DisableFormHistory": true,
        "AutofillAddressEnabled": false, "AutofillCreditCardEnabled": false,
        "ExtensionSettings": {"*": {"installation_mode": "blocked"}},
        "DNSOverHTTPS": {"Enabled": false, "Locked": true},
        "CaptivePortal": false,
        "Permissions": {
          "Camera": {"BlockNewRequests": true, "Locked": true},
          "Microphone": {"BlockNewRequests": true, "Locked": true},
          "Location": {"BlockNewRequests": true, "Locked": true},
          "Notifications": {"BlockNewRequests": true, "Locked": true}
        },
        "PromptForDownloadLocation": false, "DownloadDirectory": "/tmp",
        "Preferences": {
          "browser.link.open_newwindow": {"Value": 1, "Status": "locked"},
          "browser.link.open_newwindow.restriction": {"Value": 0, "Status": "locked"},
          "browser.link.open_newwindow.override.external": {"Value": 1, "Status": "locked"},
          "browser.tabs.opentabfor.middleclick": {"Value": false, "Status": "locked"},
          "dom.security.https_first": {"Value": false, "Status": "locked"},
          "dom.security.https_first_pbm": {"Value": false, "Status": "locked"},
          "browser.privatebrowsing.autostart": {"Value": true, "Status": "locked"},
          "network.captive-portal-service.enabled": {"Value": false, "Status": "locked"}
        }
      }}
  # creation, the browser of islet creation (ARCHITECTURE.md 12.8): HTTPS
  # only, without password, form nor extension, its downloads in
  # /downloads without asking, which osixia-atoll-export hands to the host.
  - path: /etc/osixia-atoll/firefox-creation.json
    content: |
      {"policies": {
        "DisableAppUpdate": true, "DisableTelemetry": true, "DisableFirefoxStudies": true,
        "DisablePocket": true, "DisableFirefoxAccounts": true, "DisableFeedbackCommands": true,
        "DisableDeveloperTools": true, "DisableProfileImport": true, "DisableSetDesktopBackground": true,
        "DontCheckDefaultBrowser": true, "NoDefaultBookmarks": true,
        "OverrideFirstRunPage": "", "OverridePostUpdatePage": "",
        "PasswordManagerEnabled": false, "OfferToSaveLogins": false, "DisableFormHistory": true,
        "AutofillAddressEnabled": false, "AutofillCreditCardEnabled": false,
        "ExtensionSettings": {"*": {"installation_mode": "blocked"}},
        "DNSOverHTTPS": {"Enabled": false, "Locked": true},
        "HttpsOnlyMode": "force_enabled", "RequestedLocales": ["fr"],
        "CaptivePortal": false,
        "Permissions": {
          "Camera": {"BlockNewRequests": true, "Locked": true},
          "Microphone": {"BlockNewRequests": true, "Locked": true},
          "Location": {"BlockNewRequests": true, "Locked": true},
          "Notifications": {"BlockNewRequests": true, "Locked": true}
        },
        "PromptForDownloadLocation": false, "DownloadDirectory": "/downloads",
        "Preferences": {
          "browser.download.always_ask_before_handling_new_types": {"Value": false, "Status": "locked"},
          "browser.download.useDownloadDir": {"Value": true, "Status": "locked"},
          "browser.link.open_newwindow": {"Value": 3, "Status": "locked"},
          "browser.link.open_newwindow.override.external": {"Value": 3, "Status": "locked"},
          "network.captive-portal-service.enabled": {"Value": false, "Status": "locked"}
        }
      }}
  # The file of islet creation: the downloads on a disk of their own; the
  # first one complete, its bytes on the raw disk of the host, followed at
  # its end by a header of its size and name, which the host reads
  # (ui/internal/builder/browser.go); then the VM stops. The bytes
  # copied are freed on the way, so that the file takes its room once.
  - path: /usr/local/sbin/osixia-atoll-export
    permissions: '0755'
    content: |
      #!/bin/sh
      until [ -e /run/osixia-atoll/profile ]; do sleep 0.5; done
      [ "\$(cat /run/osixia-atoll/profile)" = creation ] || exit 0
      scratch=/dev/disk/by-id/virtio-atoll-scratch out=/dev/disk/by-id/virtio-atoll-file
      tries=0
      until [ -b "\$scratch" ] && [ -b "\$out" ]; do
        tries=\$((tries + 1)); [ \$tries -le 60 ] || { echo "<3>osixia-atoll-export: no disks" >/dev/kmsg; exit 1; }
        sleep 0.5
      done
      mkfs.ext4 -q -F -m 0 -E nodiscard "\$scratch"
      mount -o discard,nosuid,nodev,noexec "\$scratch" /downloads
      chown browser:browser /downloads
      limit=\$((\$(blockdev --getsize64 "\$out") - 4096))
      header() {
        printf 'osixia-atoll-file 1\n%s\n' "\$1" | dd of="\$out" bs=4096 seek=\$((limit / 4096)) conv=notrunc,sync status=none
        sync
        echo "<3>osixia-atoll-export: \$1" >/dev/kmsg
        systemctl poweroff
        exit 0
      }
      chunk=67108864
      echo "<3>osixia-atoll-export: waiting for a download" >/dev/kmsg
      while sleep 1; do
        for f in /downloads/*; do
          [ -f "\$f" ] && [ -s "\$f" ] || continue
          case \$f in *.part) continue ;; esac
          [ -e "\$f.part" ] && continue
          size=\$(stat -c %s "\$f")
          sleep 2
          [ ! -e "\$f.part" ] && [ "\$(stat -c %s "\$f")" = "\$size" ] || continue
          [ "\$size" -le "\$limit" ] || header error=too-big
          i=0
          while [ \$((i * chunk)) -lt "\$size" ]; do
            dd if="\$f" of="\$out" bs=\$chunk skip=\$i seek=\$i count=1 iflag=fullblock conv=notrunc status=none || exit 1
            fallocate -p -o \$((i * chunk)) -l \$chunk "\$f"
            i=\$((i + 1))
          done
          sync
          header "size=\$size
      name=\$(basename "\$f" | tr -c 'A-Za-z0-9._+-' '-' | cut -c1-96)"
        done
      done
  - path: /etc/systemd/system/osixia-atoll-export.service
    content: |
      [Unit]
      Description=Osixia Atoll file of islet creation
      After=osixia-atoll-vars.service

      [Service]
      Type=simple
      ExecStart=/usr/local/sbin/osixia-atoll-export

      [Install]
      WantedBy=graphical.target
$guest_files
  # Every wired interface by DHCP, whatever its name, with the DNS of the
  # network.
  - path: /etc/systemd/network/80-osixia-atoll.network
    content: |
      [Match]
      Type=ether

      [Network]
      DHCP=yes
  - path: /etc/cloud/cloud.cfg.d/99-osixia-atoll-network.cfg
    content: |
      network: {config: disabled}
  - path: /etc/default/grub.d/90-osixia-atoll.cfg
    content: |
      GRUB_TIMEOUT=0
      # No kernel nor systemd message on the screen nor, slowly, on the
      # serial console.
$kernel_options
runcmd:
  - sed -i "s/^# *fr_FR.UTF-8/fr_FR.UTF-8/" /etc/locale.gen
  - locale-gen
  - localectl set-locale LANG=fr_FR.UTF-8
  # Nothing listens nor logs in but the browser: no SSH server, no
  # automatic update, no login on the serial console.
  - apt-get purge -y openssh-server unattended-upgrades
  - systemctl mask serial-getty@ttyS0.service
  - rm -f /etc/netplan/*cloud-init* /etc/systemd/network/*cloud-init* /etc/network/interfaces.d/*cloud-init*
  - mkdir -p /etc/firefox/policies /downloads
  - systemctl enable systemd-networkd.service systemd-resolved.service osixia-atoll-vars.service osixia-atoll-browser.service osixia-atoll-browser-ready.service osixia-atoll-export.service
$guest_commands
  - systemctl set-default graphical.target
  - update-grub
  - touch /etc/cloud/cloud-init.disabled
  - bash /run/portal-versions.sh emit >/dev/ttyS0
power_state:
  mode: poweroff
  condition: true
EOF
}

image() {
	need virsh qemu-img cloud-localds curl "$sum"
	if [ "$name" = portal ] && [ -f bin/portal/portal.qcow2 ]; then
		echo "The portal image is already in bin/portal: remove it to build it again."
		return
	fi
	if [ "$name" != portal ] && [ "$(state)" != absent ]; then
		echo "The VM osixia-atoll-$name is already built: scripts/vm.sh delete $name to build it again."
		return
	fi
	drop_building
	direct_access
	if [ ! -f "$data/$image_file" ]; then
		echo "Downloading the $environment cloud image…"
		curl -fL --progress-bar -o "$data/$image_file.part" "$image_url/$image_file"
		curl -fsSL -o "$data/$name-$sums" "$image_url/$sums"
		# Ubuntu marks the files with a star: binary mode.
		(cd "$data" && grep -E " \*?$image_file\$" "$name-$sums" | sed "s/$image_file\$/$image_file.part/" | "$sum" -c -)
		mv "$data/$image_file.part" "$data/$image_file"
	fi
	rm -f "$data/$name.ready"
	browser_user_data >"$data/$name-user-data"
	printf 'instance-id: osixia-atoll-%s\nlocal-hostname: osixia-atoll-%s\n' "$name" "$name" >"$data/$name-meta-data"
	cloud-localds "$data/$name-seed.iso" "$data/$name-user-data" "$data/$name-meta-data"
	qemu-img create -q -f qcow2 -F qcow2 -b "$data/$image_file" "$data/$name.qcow2" "$disk_size"
	: >"$data/$name-console.log"
	runtime_dirs
	direct_access
	domain >"$data/$name.xml"
	sed "s|<name>osixia-atoll-$name</name>|<name>$(building)</name>|" "$data/$name.xml" | virsh define /dev/stdin >/dev/null
	echo "First boot: cloud-init installs the system, then the VM powers off. Console: $data/$name-console.log"
	virsh start "$(building)" >/dev/null
	tail -n +1 -f "$data/$name-console.log" &
	local tail=$!
	while [ "$(LC_ALL=C virsh domstate "$(building)" 2>/dev/null | head -n1)" = running ]; do sleep 5; done
	kill "$tail" 2>/dev/null || true
	# A first boot stopped from outside leaves an image without its
	# packages: cloud-init tells its end on the console. The VM keeps its
	# name of first boot, removed by the next build.
	if ! grep -aq "Cloud-init v\..* finished at" "$data/$name-console.log" ||
		grep -aq "failed stage modules-" "$data/$name-console.log"; then
		echo "The first boot of osixia-atoll-$name did not end well (console: $data/$name-console.log): scripts/vm.sh image $name builds it again." >&2
		exit 1
	fi
	# The portal goes to osixia-atoll-agent, which runs it in qemu:///system and takes
	# its snapshot (ARCHITECTURE.md 9.4): only its disk leaves, whole, for
	# make dev to install.
	if [ "$name" = portal ]; then
		mkdir -p bin/portal
		bash scripts/portal-versions.sh read "$data/$name-console.log" bin/portal/VERSIONS.part || {
			echo "Missing or invalid portal package inventory in the build console." >&2
			exit 1
		}
		# Keep the immutable portal small enough for a cold read through composefs.
		qemu-img convert -q -c -f qcow2 -O qcow2 "$data/$name.qcow2" bin/portal/portal.qcow2.part
		qemu-img compare -q -f qcow2 -F qcow2 "$data/$name.qcow2" bin/portal/portal.qcow2.part
		mv bin/portal/VERSIONS.part bin/portal/VERSIONS
		mv bin/portal/portal.qcow2.part bin/portal/portal.qcow2
		(cd bin/portal && sha256sum portal.qcow2 VERSIONS >SHA256SUMS)
		drop_building
		rm -f "$data/$name.qcow2" "$data/$name-seed.iso"
		echo "The portal image is in bin/portal: make dev installs it for osixia-atoll-agent."
		return
	fi
	# Shut off, it keeps its disk, its TPM and its identifier.
	virsh domrename "$(building)" "osixia-atoll-$name" >/dev/null
	if $browser; then
		# From now on, the VM has no cloud-init disk; the portal opens from its
		# snapshot with the browser started.
		touch "$data/$name.ready"
		direct_access
		domain >"$data/$name.xml"
		virsh define "$data/$name.xml" >/dev/null
		if $snapshot; then
			echo "Taking the snapshot of the VM osixia-atoll-$name, browser started…"
			browser_snapshot
		fi
	fi
	echo "The portal VM is ready: the interface opens it on a captive portal."
}

# define updates the definition of a built VM from this script, for example
# after a change of VM_GL or VM_SCREENS; it applies at its next start.
define() {
	need virsh
	[ "$(state)" != absent ] || { echo "The VM osixia-atoll-$name is not built: scripts/vm.sh image $name." >&2; exit 1; }
	runtime_dirs
	direct_access
	domain >"$data/$name.xml"
	virsh define "$data/$name.xml" >/dev/null
}

start() {
	need virsh
	# The first start builds the VM.
	[ "$(state)" != absent ] || image
	define
	[ "$(state)" = running ] || virsh start "osixia-atoll-$name" >/dev/null
	echo "osixia-atoll-$name running; screens on spice+unix://$display/spice.sock"
}

case "$command" in
image) image ;;
define) define ;;
start) start ;;
stop) virsh shutdown "osixia-atoll-$name" ;;
kill) virsh destroy "osixia-atoll-$name" ;;
view) need remote-viewer; remote-viewer --title "Osixia Atoll · $environment" "spice+unix://$display/spice.sock" ;;
delete)
	drop_building
	[ "$(state)" = absent ] || { virsh destroy "osixia-atoll-$name" 2>/dev/null || true; virsh undefine --nvram --tpm --snapshots-metadata "osixia-atoll-$name"; }
	# Its restore points, with the copies of its TPM.
	rm -rf "$data/.osixia-atoll-backups/$name.qcow2"
	rm -f "$data/$name.qcow2" "$data/$name-seed.iso" "$data/$name.xml" "$data/$name-console.log" \
		"$data/$name-user-data" "$data/$name-meta-data" "$data/$name.ready"
	;;
*) usage ;;
esac
