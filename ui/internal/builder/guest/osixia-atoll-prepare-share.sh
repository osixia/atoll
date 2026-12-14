#!/bin/sh
# Takes from a Linux islet what must not follow it to other people: its identity
# and the traces of this session. It does not look into your documents.
set -eu
[ "$(id -u)" = 0 ] || { echo "Lancez : sudo sh $0" >&2; exit 1; }
truncate -s 0 /etc/machine-id
rm -f /var/lib/dbus/machine-id
rm -f /etc/ssh/ssh_host_*
rm -rf /var/lib/NetworkManager/*.lease /var/lib/dhcp/* /tmp/* /var/tmp/*
find /etc/NetworkManager/system-connections -type f -delete 2>/dev/null || true
find /var/log -type f -delete 2>/dev/null || true
for home in /root /home/*; do
	rm -f "$home/.bash_history" "$home/.lesshst" "$home/.viminfo" "$home/.ssh/known_hosts" 2>/dev/null || true
done
command -v cloud-init >/dev/null && cloud-init clean --logs 2>/dev/null || true
if command -v apt-get >/dev/null; then apt-get clean; fi
# Regenerates the host keys at the next start where the system does not.
if [ -d /etc/systemd/system ] && command -v ssh-keygen >/dev/null; then
	cat >/etc/systemd/system/osixia-atoll-sshkeys.service <<'UNIT'
[Unit]
Description=New SSH host keys
ConditionPathExists=!/etc/ssh/ssh_host_ed25519_key
Before=ssh.service
[Service]
Type=oneshot
ExecStart=/usr/bin/ssh-keygen -A
[Install]
WantedBy=multi-user.target
UNIT
	systemctl enable osixia-atoll-sshkeys.service >/dev/null 2>&1 || true
fi
echo "Terminé. Vos documents ne sont pas touchés. Éteignez maintenant cet îlot."
