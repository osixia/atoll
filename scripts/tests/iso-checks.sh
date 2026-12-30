#!/usr/bin/env bash
# Run as root inside the installed development VM (iso-system.sh), after
# iso-boot.sh: the hardening of ARCHITECTURE.md 6.0.1, 11.1, 11.6 and 13.2
# that a console can see. "usb" adds the controllers iso-system.sh plugs in,
# "reboots" the messages of the starts before this one. One line per check:
# ok, FAIL with what was found, skip when this VM cannot tell, look for what
# a person must read. All of them run; the exit status is 1 after a FAIL.
# Prints no key nor secret. Tries what must be refused: only in a VM whose
# disk is thrown away.
set -uo pipefail
export LC_ALL=C SYSTEMD_PAGER=cat SYSTEMD_COLORS=0
if ((EUID != 0)) || ! grep -qw ostree /proc/cmdline || grep -qw osixia-atoll.install /proc/cmdline ||
	! systemd-detect-virt --quiet --vm; then
	echo "Run inside the installed Atoll VM as root." >&2
	exit 2
fi
usb=0 reboots=0
for option in "$@"; do
	case $option in
	usb) usb=1 ;;
	reboots) reboots=1 ;;
	*) echo "Unknown option: $option" >&2; exit 2 ;;
	esac
done

failed=0
say() { printf '%s\n' "$*" | tr -cd '[:print:]\n'; }
fail() { say "FAIL $1: ${2:0:600}"; failed=1; }
# is LABEL FOUND EXPECTED
is() { if [[ $2 == "$3" ]]; then say "ok $1"; else fail "$1" "found \"$2\", expected \"$3\""; fi; }
# none LABEL TEXT: nothing must have been found.
none() { if [[ -z $2 ]]; then say "ok $1"; else fail "$1" "$(paste -sd'|' <<<"$2")"; fi; }
# refused LABEL REASON COMMAND...: it must fail, and for that reason.
refused() {
	local label=$1 reason=$2 out
	shift 2
	if out=$("$@" 2>&1 </dev/null); then
		fail "$label" "accepted: $out"
	elif grep -Eiq -- "$reason" <<<"$out"; then
		say "ok $label"
	else
		fail "$label" "failed for another reason: $out"
	fi
}
# look LABEL TEXT: nothing when the text is empty.
look() { [[ -z $2 ]] || while IFS= read -r line; do say "look $1: ${line:0:300}"; done <<<"$(head -n 12 <<<"$2")"; }
property() { systemctl show -P "$2" "$1"; }
words() { tr -s '[:space:]' ' ' <<<"$1" | sed 's/^ //; s/ $//'; }
# as ACCOUNT COMMAND...: with the groups of the account, no privilege.
as() {
	local account=$1
	shift
	setpriv --reuid="$account" --regid="$account" --init-groups --inh-caps=-all --bounding-set=-all "$@"
}

cmdline=" $(</proc/cmdline) "

# The kernel, 6.0.1 « Noyau durci » and « Noyau verrouillé ».
missing=
for option in rd.shell=0 rd.emergency=reboot usbcore.authorized_default=0 \
	modprobe.blacklist=xhci_pci,xhci_pci_renesas,ehci_pci,ohci_pci,uhci_hcd \
	sysctl.kernel.sysrq=0 lockdown=confidentiality sysctl.kernel.yama.ptrace_scope=3 \
	intel_iommu=on iommu=force iommu.strict=1 efi=disable_early_pci_dma nosmt=force mitigations=auto pti=on \
	init_on_alloc=1 init_on_free=1 slab_nomerge page_alloc.shuffle=1 randomize_kstack_offset=on \
	vsyscall=none debugfs=off ipv6.disable=1; do
	[[ $cmdline == *" $option "* ]] || missing+="$option "
done
none "kernel options" "$missing"

smt=/sys/devices/system/cpu/smt/control
case $(cat $smt 2>&1) in
forceoff)
	say "ok hyperthreading off"
	refused "hyperthreading not turned on again by root" "not permitted" bash -c "echo on >$smt"
	is "hyperthreading still off" "$(<$smt)" forceoff
	;;
notsupported | notimplemented) say "skip hyperthreading: this processor has none" ;;
*) fail "hyperthreading off" "$(cat $smt 2>&1)" ;;
esac

conf=/usr/lib/sysctl.d/90-osixia-atoll.conf
seen=0 wrong=
while IFS='=' read -r key want; do
	key=$(words "$key") want=$(words "$want")
	[[ -n $key && $key != '#'* ]] || continue
	seen=$((seen + 1))
	# The glob of the links: each of them.
	# shellcheck disable=SC2231
	for file in /proc/sys/${key//.//}; do
		found=$(words "$(cat "$file" 2>&1)")
		[[ $found == "$want" ]] || wrong+="${file#/proc/sys/}=$found, not $want"$'\n'
	done
done < <(cat $conf)
((seen > 0)) || wrong="$conf empty or missing"
none "sysctl as in the signed file" "${wrong%$'\n'}"
# Those ARCHITECTURE.md 6.0.1 names, whatever the file says.
wrong=
while read -r key want; do
	found=$(words "$(cat "/proc/sys/${key//.//}" 2>&1)")
	[[ $found == "$want" ]] || wrong+="$key=$found, not $want"$'\n'
done <<'LIST'
kernel.kptr_restrict 2
kernel.dmesg_restrict 1
kernel.perf_event_paranoid 3
kernel.unprivileged_bpf_disabled 1
net.core.bpf_jit_harden 2
kernel.kexec_load_disabled 1
fs.protected_symlinks 1
fs.protected_hardlinks 1
fs.protected_fifos 2
fs.protected_regular 2
fs.suid_dumpable 0
kernel.core_pattern |/bin/false
net.ipv4.conf.all.accept_redirects 0
net.ipv4.conf.all.send_redirects 0
net.ipv4.conf.all.accept_source_route 0
net.ipv4.tcp_syncookies 1
net.ipv4.ip_forward 1
LIST
none "sysctl of the architecture" "${wrong%$'\n'}"
is "debugfs absent" "$(grep -cw debugfs /proc/filesystems) $(findmnt -rn -t debugfs | wc -l)" "0 0"
if [[ -e /proc/sys/net/ipv6/conf ]]; then fail "no IPv6" "/proc/sys/net/ipv6/conf exists"; else say "ok no IPv6"; fi
refused "kernel log closed to an account" "not permitted" as osixia-atoll-start dmesg
is "kernel addresses hidden from an account" "$(as osixia-atoll-start awk '$1 !~ /^0+$/ {n++} END {print n + 0}' /proc/kallsyms 2>&1)" 0
none "no fault of the IOMMU" "$(journalctl -b -k -o cat --no-pager | grep -E 'DMAR:.*[Ff]ault|DMAR:.*DMA (Read|Write)|AMD-Vi: Event logged' | sort -u | head -n 5)"

# The modules, 6.0.1 « Chargement des modules verrouillé ».
for unit in systemd-modules-load osixia-atoll-hold-usb osixia-atoll-modules-lock; do
	is "$unit" "$(property $unit.service ActiveState) $(property $unit.service Result)" "active success"
done
while read -r flag unit module; do
	loaded=no
	[[ ! -d /sys/module/$module ]] || loaded=yes
	if grep -qw "$flag" /proc/cpuinfo; then
		is "$module loaded for this processor" "$(property "$unit" ActiveState) loaded=$loaded" "active loaded=yes"
	else
		is "$module left out on this processor" "$(property "$unit" ActiveState) $(property "$unit" Result) loaded=$loaded" "inactive exec-condition loaded=no"
	fi
done <<'LIST'
vmx osixia-atoll-kvm-intel.service kvm_intel
svm osixia-atoll-kvm-amd.service kvm_amd
LIST
modules=/usr/lib/modules/$(uname -r)
builtin=$(sed 's|.*/||; s/\.ko$//; s/-/_/g' "$modules/modules.builtin")
wrong=
while read -r module; do
	[[ -n $module && $module != '#'* ]] || continue
	# On a processor without AES, aesni_intel refuses to load.
	[[ $module != aesni_intel ]] || grep -qw aes /proc/cpuinfo || continue
	[[ -d /sys/module/${module//-/_} ]] || grep -qx "${module//-/_}" <<<"$builtin" || wrong+="$module "
done < <(cat /etc/modules-load.d/osixia-atoll-iso.conf || echo missing-list)
none "modules used later loaded before the lock" "$wrong"
is "loading of modules locked" "$(cat /proc/sys/kernel/modules_disabled)" 1
# A module of this kernel, without dependency, that nothing loaded.
unused=
while IFS=: read -r path _; do
	module=${path##*/} module=${module%.ko}
	[[ -d /sys/module/${module//-/_} ]] || { unused=$module; break; }
done < <(grep -E '^kernel/(fs|net)/[^:]*\.ko: *$' "$modules/modules.dep")
if [[ -n $unused ]]; then
	refused "module $unused refused to root" "not permitted" modprobe "$unused"
else
	fail "module refused to root" "no unused module found to try"
fi
refused "lock of the modules kept" "invalid argument|not permitted" bash -c 'echo 0 >/proc/sys/kernel/modules_disabled'
is "loading of modules still locked" "$(cat /proc/sys/kernel/modules_disabled)" 1
locked=$(property osixia-atoll-modules-lock.service ActiveEnterTimestampMonotonic)
for unit in osixia-atoll-agent libvirtd osixia-atoll-start; do
	started=$(property $unit.service ExecMainStartTimestampMonotonic)
	if ((${locked:-0} > 0 && ${started:-0} >= locked)); then
		say "ok modules locked before $unit"
	else
		fail "modules locked before $unit" "locked at ${locked:-?} us, $unit started at ${started:-?} us"
	fi
done
look "wait for the sound" "$(journalctl -b -o cat --no-pager -u osixia-atoll-modules-lock.service | grep 'wait-sound:')"

# The system, 6.0.1 « Système durci ».
options() { # LABEL TARGET OPTION...
	local label=$1 target=$2 have missing=
	shift 2
	have=",$(findmnt -rn -o OPTIONS -M "$target" | tail -n 1),"
	for option in "$@"; do [[ $have == *",$option,"* ]] || missing+="$option "; done
	none "$label" "${missing:+$missing missing from $have}"
}
stateroot=/sysroot/ostree/deploy/osixia-atoll/var
for target in /var "$stateroot" /tmp /dev/shm /var/lib/osixia-atoll /efi; do
	options "mount of $target" "$target" nosuid nodev noexec
done
options "processes of others hidden" /proc hidepid=invisible gid=60400
is "group that sees the processes" "$(getent group osixia-atoll-proc | cut -d: -f1,3)" osixia-atoll-proc:60400
for directory in /var/tmp "$stateroot/tmp" /tmp /dev/shm; do
	program=$directory/atoll-check-$$
	cp /usr/bin/true "$program" && chmod 755 "$program"
	refused "nothing runs from $directory" "permission denied" "$program"
	rm -f "$program"
done
none "an account sees only its processes" "$(as osixia-atoll-start sh -c 'for p in /proc/[0-9]*; do test -O "$p" || echo "$p"; done' 2>/dev/null | head -n 5)"
is "setuid and setgid programs" "$(words "$(find / -xdev -type f -perm /6000 -printf '%m %p\n')")" "4754 /usr/lib/dbus-1.0/dbus-daemon-launch-helper"
# Under Secure Boot, systemd-boot neither waits nor edits without loader.conf:
# nothing unsigned there but an empty random seed it leaves as it is.
extra=()
if [[ $(od -An -tu1 -j4 -N1 /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c 2>/dev/null | tr -d ' ') != 1 ]]; then
	is "boot menu without editor nor wait" "$(words "$(cat /efi/loader/loader.conf 2>&1)")" "timeout 0 editor no"
	extra=(! -path /efi/loader/loader.conf)
fi
none "nothing unexpected on the EFI partition" "$(find /efi -type f ! -path /efi/EFI/BOOT/BOOTX64.EFI ! -path '/efi/EFI/Linux/osixia-atoll-*.efi' ! -path '/efi/EFI/Linux/osixia-atoll-*.pending' ! -path /efi/loader/random-seed "${extra[@]}" 2>&1)"
is "random seed empty and read-only" "$(stat -c '%s %A' /efi/loader/random-seed 2>&1)" "0 -r-x------"
wrong=
for unit in chrony.service apt-daily.timer apt-daily-upgrade.timer e2scrub_all.timer e2scrub_reap.service \
	ctrl-alt-del.target systemd-boot-random-seed.service auditd.service audit-rules.service libvirt-guests.service tpm-udev.path; do
	[[ $(property $unit LoadState) == masked ]] || wrong+="$unit "
done
none "masked units" "$wrong"
# The build refuses an unknown unit: here, those /etc gained since, but the
# mount of data and the swap the installer writes.
units() { (cd "$1" && find . -type l -printf '%P %l\n' | sort); }
none "units enabled as in the signed tree" "$(comm -13 <(units /usr/etc/systemd/system) <(units /etc/systemd/system) |
	grep -vE '^(local-fs\.target\.wants/var-lib-osixia\\x2datoll\.mount|swap\.target\.wants/dev-mapper-osixia\\x2datoll\\x2dswap\.swap) ')"
none "no unit in failure" "$(systemctl --failed --no-legend --plain)"
for unit in osixia-atoll-agent osixia-atoll-start; do
	is "$unit started once" "$(property $unit.service ActiveState) $(property $unit.service NRestarts)" "active 0"
done
is "files of the start window for its account" "$(property osixia-atoll-start.service UMask)" 0077
wrong=
for setting in llmnr mdns; do
	state=$(resolvectl $setting 2>&1) || wrong+="$setting: $state"$'\n'
	grep -q '^Global: no$' <<<"$state" || wrong+="$setting: $(head -n 1 <<<"$state")"$'\n'
done
none "no LLMNR nor multicast DNS" "${wrong%$'\n'}"
# Values that would change nothing if they were accepted.
login1() {
	as osixia-atoll-start busctl call org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager "$@"
}
refused "next start not chosen by an account" "access denied" login1 SetRebootToBootLoaderEntry s ""
refused "boot menu not asked by an account" "access denied" login1 SetRebootToBootLoaderMenu t 18446744073709551615
refused "firmware settings not asked by an account" "access denied" login1 SetRebootToFirmwareSetup b false
refused "restart parameter not given by an account" "access denied" login1 SetRebootParameter s ""
is "no core dump by default" "$(systemctl show -P DefaultLimitCORE)" 0
dump=$(mktemp -d /run/atoll-check.XXXXXX)
bash -c 'cd "$0" && ulimit -c unlimited && sh -c "kill -SEGV \$\$"; true' "$dump" >/dev/null 2>&1
none "a crash leaves no file" "$(ls -A "$dump")"
rm -rf "$dump"

# The journal, 13.2.
journald=$(systemd-analyze cat-config systemd/journald.conf 2>/dev/null | grep -v '^#')
for setting in Storage=persistent Seal=yes MaxFileSec=1week Audit=keep MaxRetentionSec=365d; do
	is "journal $setting" "$(grep "^${setting%%=*}=" <<<"$journald" | tail -n 1)" "$setting"
done
directory=/var/log/journal/$(</etc/machine-id)
is "journal kept on the disk" "$(stat -c '%F %U %G' "$directory" 2>&1)" "directory root systemd-journal"
refused "journal not read by an account" "permission denied" as osixia-atoll-start cat "$directory/system.journal"
if ((reboots)); then
	starts=$(journalctl --list-boots --no-pager -q | grep -cE '^ *-?[0-9]+ ')
	if ((starts >= 2)); then say "ok journal of $starts starts kept"; else fail "journal of the starts before kept" "$starts start"; fi
	# Once for all starts: the TPM is never cleared again (6.0.1).
	sealing=$(journalctl -o cat --no-pager -u osixia-atoll-seal-disks.service)
	for message in 'TPM cleared, the provisional lock' 'bound to Secure Boot (PCR 7)' 'clear of the TPM forbidden to the system'; do
		is "first start, once: $message" "$(grep -cF "$message" <<<"$sealing")" 1
	done
fi
is "audit of the kernel off" "$(property osixia-atoll-audit.service ActiveState) $(property osixia-atoll-audit.service ConditionResult)" "inactive no"
is "audit state" "$(auditctl -s 2>&1 | awk '$1 == "enabled" || $1 == "pid" {printf "%s=%s ", $1, $2}')" "enabled=0 pid=0 "
is "no audit rule" "$(auditctl -l 2>&1)" "No rules"
is "audit socket of the journal" "$(property systemd-journald-audit.socket ActiveState)" active
none "only AppArmor in the audit records" "$(journalctl -b -o cat --no-pager _TRANSPORT=audit | grep -v 'apparmor=' | head -n 5)"

# The disks, 6.0.1 « Liaison au TPM » and « Rien de ce qu’une personne laisse ».
keys=/etc/cryptsetup-keys.d
is "keys of the disks for root alone" "$(words "$(stat -c '%a %U %n' $keys $keys/osixia-atoll-root.key $keys/osixia-atoll-data.key 2>&1)")" \
	"700 root $keys 400 root $keys/osixia-atoll-root.key 400 root $keys/osixia-atoll-data.key"
backing() { cryptsetup status "$1" | awk '$1 == "device:" {print $2}'; }
plugin=(/usr/lib/*/cryptsetup/libcryptsetup-token-systemd-tpm2.so)
if [[ ! -e ${plugin[0]} ]]; then
	say "skip TPM refusing the running system: cryptsetup has no TPM token"
elif output=$(timeout 60 cryptsetup open --test-passphrase --token-only "$(backing root)" 2>&1 </dev/null); then
	fail "TPM refuses root to the running system" "it opened"
else
	say "ok TPM refuses root to the running system"
	look "refusal of the TPM" "$(tail -n 3 <<<"$output")"
fi
is "swap encrypted alone" "$(awk 'NR > 1 {print $1}' /proc/swaps | xargs -r readlink -f | paste -sd' ')" "$(readlink -f /dev/mapper/osixia-atoll-swap)"
is "swap key drawn at each start" "$(cryptsetup status osixia-atoll-swap | awk '$1 == "type:" || $1 == "cipher:" {printf "%s ", $2}')" "PLAIN aes-xts-plain64 "
none "no readable swap on the partition" "$(blkid -p -o value -s TYPE "$(backing osixia-atoll-swap)" 2>/dev/null)"

# The virtual machines, 11.1 and 11.6. An islet needs an open vault: the
# firewall VM stands for them.
is "AppArmor profile of the TPM of the islets" "$(grep '^osixia-atoll-swtpm ' /sys/kernel/security/apparmor/profiles)" "osixia-atoll-swtpm (enforce)"
label=$(cat "/proc/$(property osixia-atoll-agent.service MainPID)/attr/apparmor/current" 2>&1)
is "agent under its AppArmor profile" "${label%% *}" osixia-atoll-agent
qemu=$(pgrep -f 'guest=osixia-atoll-firewall' | head -n 1)
if [[ -n $qemu ]]; then
	is "firewall VM under its account" "$(ps -o uid= -p "$qemu" | tr -d ' ')" $((0x41548003))
	label=$(cat "/proc/$qemu/attr/apparmor/current")
	if [[ $label == libvirt-*"(enforce)" ]]; then say "ok firewall VM confined"; else fail "firewall VM confined" "$label"; fi
	# The other system VMs and the islets only cross the common directory.
	common=/var/lib/libvirt/qemu
	mapfile -t private < <(find $common -mindepth 1 -maxdepth 1 -type d -name 'domain-*')
	stranger() { # GROUP COMMAND...: an account of no VM, in that group
		setpriv --reuid=$((0x4154ff00)) --regid=$((0x4154ff00)) --groups="$(getent group "$1" | cut -d: -f3)" --inh-caps=-all --bounding-set=-all "${@:2}"
	}
	for group in osixia-atoll-vms osixia-atoll-islets; do
		if stranger $group test -x $common; then say "ok $group cross $common"; else fail "$group cross $common" "refused"; fi
		refused "$group do not list it" "permission denied" stranger $group ls $common
		refused "$group do not write in it" "permission denied" stranger $group touch $common/atoll-check
		if ((${#private[@]})); then
			refused "$group kept from the directory of a VM" "permission denied" stranger $group ls "${private[0]}"
		else
			fail "$group kept from the directory of a VM" "no directory of a VM"
		fi
		refused "$group do not signal its QEMU" "not permitted|no such process" stranger $group bash -c "kill -0 $qemu"
	done
else
	fail "firewall VM running" "no QEMU"
fi
for socket in libvirt-sock libvirt-sock-ro; do
	is "$socket for root alone" "$(stat -L -c '%a %U %G' /run/libvirt/$socket 2>&1)" "600 root root"
done
is "ISO marked for its programs" "$(cat /usr/lib/osixia-atoll/iso 2>&1)" "Osixia Atoll"

# The time, 11.6.3: one client, with one right.
clock=$(property osixia-atoll-time.service MainPID)
if ((${clock:-0} > 0)); then
	is "time client under its account" "$(ps -o user= -p "$clock" | tr -d ' ')" _chrony
	is "time client may only set the time" "$(awk '$1 == "CapEff:" {print $2}' "/proc/$clock/status")" 0000000002000000
else
	say "skip time client: not running"
fi

if ((usb)); then
	# The USB, 11.6.1 « Quels contrôleurs » and 11.6.2: iso-system.sh gives
	# one controller that can go to the USB VM and one that cannot.
	is "USB devices not authorized by default" "$(cat /sys/module/usbcore/parameters/authorized_default)" 0
	given=() kept=()
	for device in /sys/bus/pci/devices/*; do
		[[ $(<"$device/class") == 0x0c03* ]] || continue
		if [[ $(<"$device/driver_override") == vfio-pci ]]; then given+=("$device"); else kept+=("$device"); fi
	done
	is "controllers given and kept" "${#given[@]} ${#kept[@]}" "1 1"
	driver() { local link; link=$(readlink "$1/driver"); echo "${link##*/}"; }
	libvirt() { virsh -c qemu:///system "$1" osixia-atoll-usb 2>/dev/null | head -n 1; }
	running() { # until the USB VM runs, another one than domain $1
		for _ in {1..180}; do
			[[ $(libvirt domstate) == running && $(libvirt domid) != "$1" ]] && return 0
			sleep 1
		done
		return 1
	}
	held() {
		local device wrong=
		for device in "${given[@]}"; do
			[[ $(<"$device/driver_override") == vfio-pci && $(driver "$device") =~ ^(vfio-pci)?$ ]] || wrong+="${device##*/}: driver $(driver "$device") "
		done
		none "$1" "$wrong"
	}
	turns=()
	if running ""; then
		say "ok USB VM running"
		turns=(1 2 3)
	else
		fail "USB VM running" "no domain; $(journalctl -b -o cat --no-pager -u osixia-atoll-agent.service | grep -E 'usbvm:|holders:' | tail -n 5 | paste -sd'|')"
	fi
	for device in "${given[@]}"; do is "controller given held by the USB VM" "$(driver "$device")" vfio-pci; done
	for device in "${kept[@]}"; do is "controller kept driven by the computer" "$(driver "$device")" xhci_hcd; done
	holding=$(property osixia-atoll-hold-usb.service ExecMainStartTimestampMonotonic)
	first=$(journalctl -b -k -o short-monotonic --no-pager | sed -nE '/xhci_hcd/ {s/^\[ *([0-9]+)\.([0-9]{6})\].*/\1\2/p; q}')
	if ((10#${first:-0} > ${holding:-0} && ${holding:-0} > 0)); then
		say "ok no USB driver before osixia-atoll-hold-usb"
	else
		fail "no USB driver before osixia-atoll-hold-usb" "driver at ${first:-?} us, service at ${holding:-?} us"
	fi
	inputs=0 others=0 wrong=
	for interface in /sys/bus/usb/devices/*-*:*; do
		[[ -e $interface/authorized ]] || continue
		class=$(<"$interface/bInterfaceClass") linked=$(driver "$interface")
		if [[ $class == 03 || $class == 09 ]]; then
			[[ $(<"$interface/authorized") == 1 && -n $linked ]] || wrong+="${interface##*/} class $class not driven "
			[[ $class != 03 ]] || inputs=$((inputs + 1))
		else
			others=$((others + 1))
			[[ $(<"$interface/authorized") == 0 && -z $linked ]] || wrong+="${interface##*/} class $class driver ${linked:-none} "
		fi
	done
	none "on the controller kept, keyboards and mice alone" "$wrong"
	is "devices found there" "$inputs inputs, $others other" "2 inputs, 1 other"
	none "no USB disk on the computer" "$(lsblk -Sno NAME,TRAN | grep -w usb)"
	# The USB VM killed: it comes back, the computer takes nothing.
	for turn in "${turns[@]}"; do
		before=$(libvirt domid)
		virsh -c qemu:///system destroy osixia-atoll-usb >/dev/null 2>&1
		held "controller not taken back, USB VM killed ($turn)"
		sleep 1
		# What is plugged there, but the hubs of the controller itself.
		none "nothing plugged there authorized, USB VM killed ($turn)" "$(for device in "${given[@]}"; do
			grep -lx 1 "$device"/usb*/*-*/authorized 2>/dev/null; done)"
		if running "$before"; then say "ok USB VM back ($turn)"; else fail "USB VM back ($turn)" "$(libvirt domstate)"; fi
	done
	look "time added to the start" "$(systemd-analyze blame --no-pager | grep -E 'osixia-atoll-(hold-usb|modules-lock)')"
fi

# For a person to read: not a verdict.
look "refused by AppArmor" "$(journalctl -b -o cat --no-pager _TRANSPORT=audit + _TRANSPORT=kernel | grep 'apparmor="DENIED"' |
	sed -E 's/audit\([^)]*\)//; s/ (pid|fsuid|ouid)=[0-9]+//g' | sort | uniq -c | sort -rn)"
look "refused by the locked kernel" "$(journalctl -b -k -o cat --no-pager | grep 'Lockdown:' | sort | uniq -c)"
look "errors of PAM or FUSE" "$(journalctl -b -p err -o cat --no-pager | grep -iE 'pam_|fuse' | sort | uniq -c)"
look "service started again" "$(systemctl list-units --all --type=service --no-legend --plain | awk '{print $1}' |
	while read -r unit; do n=$(property "$unit" NRestarts); [[ ${n:-0} == 0 ]] || echo "$unit $n"; done)"
look "size of the journal" "$(journalctl --disk-usage 2>&1)"
exit "$failed"
