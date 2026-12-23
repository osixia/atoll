#!/usr/bin/env bash
# Use a private, trusted extraction of the offline laboratory.
set -euo pipefail
umask 077
die() { echo "$*" >&2; exit 1; }
[[ $# == 3 && $EUID != 0 ]] || die "Usage sans sudo : bash labo.sh DOSSIER base|uc|wc verifier|demarrer|voir"
case $2 in base|uc|wc) ;; *) die "Variante inconnue" ;; esac
cd -P -- "$1/ab/$2"
[[ -O . && ! -L windows.qcow2 && ! -L tpm ]] || die "Copie privée requise"
[[ $(stat -c %a .) == 700 ]] || die "Réserver le dossier de la variante à son propriétaire (0700)"
if [[ $3 == voir ]]; then
    [[ -S spice.sock ]] || die "Visionneuse indisponible"
    exec remote-viewer --auto-resize=never --spice-disable-audio --spice-disable-usbredir "spice+unix://$PWD/spice.sock"
fi
[[ $3 == verifier || $3 == demarrer ]] || die "Action inconnue"
exec 9>../labo.lock
flock -n 9 || die "Une variante est déjà active"
for file in ../reference.qcow2 windows.qcow2 tpm/tpm2-00.permall vars.fd ../../bunny24.iso ../../bunny.iso ../film.iso; do
    [[ -s $file && -f $file && ! -L $file ]] || die "Fichier absent ou inattendu : $file"
done
if [[ $3 == verifier ]]; then
    qemu-img info --backing-chain windows.qcow2
    qemu-img check -f qcow2 windows.qcow2
    exit
fi
[[ -r /dev/kvm && -w /dev/kvm ]] || die "KVM inaccessible"
firmware=/usr/share/OVMF/OVMF_CODE_4M.secboot.fd
[[ -r $firmware ]] || die "Firmware OVMF absent"
case $(grep -m1 '^vendor_id' /proc/cpuinfo) in
    *GenuineIntel*) virt=vmx=off ;;
    *AuthenticAMD*) virt=svm=off ;;
    *) die "Processeur non testé" ;;
esac
swtpm socket --tpm2 --tpmstate dir=tpm --ctrl type=unixio,path=tpm.sock --terminate &
tpm_pid=$!
trap 'kill "$tpm_pid" 2>/dev/null || true; wait "$tpm_pid" 2>/dev/null || true' EXIT
for ((i=0;i<100;i++)); do
    [[ ! -S tpm.sock ]] || break
    sleep 0.05
done
[[ -S tpm.sock ]] && kill -0 "$tpm_pid" || die "Démarrage du TPM impossible"
qemu-system-x86_64 -name "qxl-check-$2" -no-user-config -nodefaults \
    -machine q35,accel=kvm,smm=on -global driver=cfi.pflash01,property=secure,value=on \
    -cpu "host,$virt,hv-relaxed=on,hv-vapic=on,hv-time=on" -smp 4,sockets=1,cores=4,threads=1 -m 8192 \
    -rtc base=localtime -nic none -display none -monitor none -serial none -parallel none \
    -sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny \
    -drive "if=pflash,unit=0,format=raw,readonly=on,file=$firmware" \
    -drive if=pflash,unit=1,format=raw,file=vars.fd \
    -chardev socket,id=chrtpm,path=tpm.sock -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-tis,tpmdev=tpm0 \
    -drive file=windows.qcow2,format=qcow2,if=none,id=disk -device ide-hd,drive=disk,bus=ide.0,bootindex=1 \
    -drive file=../../bunny24.iso,format=raw,if=none,id=film,readonly=on,media=cdrom -device ide-cd,drive=film,bus=ide.1 \
    -drive file=../../bunny.iso,format=raw,if=none,id=alt,readonly=on,media=cdrom -device ide-cd,drive=alt,bus=ide.2 \
    -drive file=../film.iso,format=raw,if=none,id=tests,readonly=on,media=cdrom -device ide-cd,drive=tests,bus=ide.4 \
    -device qxl-vga,ram_size_mb=64,vram_size_mb=256,vgamem_mb=16 -device qxl,ram_size_mb=64,vram_size_mb=64 \
    -spice unix=on,addr=spice.sock,disable-ticketing=on,disable-copy-paste=on,disable-agent-file-xfer=on,streaming-video=off
