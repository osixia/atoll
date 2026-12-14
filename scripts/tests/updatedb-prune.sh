#!/usr/bin/env bash
# The directories of Osixia Atoll kept out of the index of the files
# (scripts/updatedb-prune.sh), on copies of updatedb.conf: never the real one.
set -euo pipefail
cd "$(dirname "$0")/../.."
script=$PWD/scripts/updatedb-prune.sh
work=$(mktemp -d /tmp/osixia-atoll-updatedb-test-XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
fail() { echo "updatedb-prune: $*" >&2; exit 1; }

debian='PRUNE_BIND_MOUNTS="yes"
# PRUNENAMES=".git .bzr .hg .svn"
PRUNEPATHS="/tmp /var/spool /media /var/lib/os-prober /var/lib/ceph /home/.ecryptfs /var/lib/schroot"
PRUNEFS="NFS afs autofs binfmt_misc proc sysfs tmpfs"'

# Added once, the rest of the file unchanged, then given back as it was.
conf=$work/updatedb.conf record=$work/agent/pruned
printf '%s\n' "$debian" >"$conf"
chmod 0644 "$conf"
cp "$conf" "$work/before"
bash "$script" add "$conf" "$record"
bash "$script" add "$conf" "$record"
grep -qx 'PRUNEPATHS="/tmp /var/spool /media /var/lib/os-prober /var/lib/ceph /home/.ecryptfs /var/lib/schroot /var/lib/osixia-atoll /run/osixia-atoll"' "$conf" || fail "not added once: $(grep PRUNEPATHS "$conf")"
diff <(grep -v '^PRUNEPATHS=' "$work/before") <(grep -v '^PRUNEPATHS=' "$conf") >/dev/null || fail "other lines changed"
[[ $(stat -c %a "$conf") == 644 ]] || fail "mode changed"
bash "$script" remove "$conf" "$record"
cmp -s "$work/before" "$conf" || fail "not given back: $(diff "$work/before" "$conf")"
[[ ! -e $record ]] || fail "record left"

# A path there before stays at the uninstallation.
sed 's|^PRUNEPATHS="/tmp|PRUNEPATHS="/run/osixia-atoll /tmp|' "$work/before" >"$conf"
cp "$conf" "$work/kept"
bash "$script" add "$conf" "$record"
[[ $(grep -o '/run/osixia-atoll' "$conf" | wc -l) == 1 ]] || fail "a path added twice"
bash "$script" remove "$conf" "$record"
cmp -s "$work/kept" "$conf" || fail "a path of before taken away: $(grep PRUNEPATHS "$conf")"

# Without PRUNEPATHS: a line added, taken away after.
grep -v '^PRUNEPATHS=' "$work/before" >"$conf"
cp "$conf" "$work/without"
bash "$script" add "$conf" "$record"
grep -qx 'PRUNEPATHS="/var/lib/osixia-atoll /run/osixia-atoll"' "$conf" || fail "no line added"
bash "$script" remove "$conf" "$record"
cmp -s "$work/without" "$conf" || fail "the line added stayed"

# A form not understood is left as it is; without the file, nothing.
printf "PRUNEPATHS='/tmp'\n" >"$conf"
cp "$conf" "$work/quoted"
bash "$script" add "$conf" "$record" 2>/dev/null
cmp -s "$work/quoted" "$conf" || fail "a form not understood changed"
bash "$script" add "$work/missing.conf" "$record"
[[ ! -e $work/missing.conf ]] || fail "a file made"
bash "$script" remove "$work/missing.conf" "$record"
echo "updatedb-prune: ok"
