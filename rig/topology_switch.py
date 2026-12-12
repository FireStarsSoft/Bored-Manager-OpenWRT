"""Pinned guest configuration switch; only the isolated scale VM is allowed."""
import re

PACKAGES=['network','firewall','dhcp','bm_pppoe','bm_wanbind','bm_agent']


def switch_script(root, backup_hash, original, candidate):
    if (not re.fullmatch(r'/root/bm-rig-topology-[0-9]+',root)
            or set(original)!=set(PACKAGES) or set(candidate)!=set(PACKAGES)
            or not all(re.fullmatch('[0-9a-f]{64}',h) for h in [backup_hash,*original.values(),*candidate.values()])):
        raise ValueError('pinned private kit and all configuration hashes required')
    hashes='\n'.join(f"{original[n]}  original/{n}\n{candidate[n]}  candidate/{n}" for n in PACKAGES)
    current='\n'.join(f'''[ ! -L /etc/config/{n} ]
current=$(sha256sum /etc/config/{n}); current=${{current%% *}}
case "$current" in {original[n]}|{candidate[n]}) ;; *) echo 'Unexpected config: {n}' >&2; exit 1;; esac''' for n in PACKAGES)
    apply='\n'.join(f'''cp -p original/{n} next-{n}
cat candidate/{n} > next-{n}
mv next-{n} /etc/config/{n}''' for n in PACKAGES)
    verified='\n'.join(f'{original[n]}  /etc/config/{n}' for n in PACKAGES)
    candidate_verified='\n'.join(f'{candidate[n]}  /etc/config/{n}' for n in PACKAGES)
    return f'''#!/bin/sh
set -eu
[ "$(cat /proc/sys/kernel/hostname)" = bm-scale-s500 ]
[ ! -L '{root}' ] && [ -d '{root}' ]
cd '{root}'
owned=0
if [ "$#" != 1 ] && [ "$#" != 0 ]; then
    [ "$#" = 4 ]
    [ "${{1:-}}" = candidate ] || [ "${{1:-}}" = original ]
    printf '%s' "$2" | grep -Eq '^[0-9a-f]{{64}}$'
    printf '%s' "$3" | grep -Eq '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$'
    printf '%s' "$4" | grep -Eq '^[0-9a-f]{{64}}$'
    [ "$(cat /proc/sys/kernel/random/boot_id)" = "$3" ]
    echo "$4  {root}/switch.sh" | sha256sum -c -
    [ ! -e "owned-$2" ] && [ ! -L "owned-$2" ]
    (set -C; umask 077; printf '%s:%s\\n' "$1" "$3" > "owned-$2")
    owned=1
fi
echo '{backup_hash}  backup.tar' | sha256sum -c -
sha256sum -c - <<'BM_FILES'
{hashes}
BM_FILES
{current}
case "${{1:-verify}}" in
verify) exit 0;;
candidate)
[ ! -e candidate-attempted ]
if [ "$owned" = 1 ]; then
sha256sum -c - <<'BM_BEFORE_CANDIDATE'
{verified}
BM_BEFORE_CANDIDATE
fi
[ ! -e /etc/bm/state/wanbind-rig_multi1.json ]
[ ! -e /etc/bm/state/wanbind-rig_multi2.json ]
touch candidate-attempted
for service in bm-agent bm-pppoe bm-wanbind; do /etc/init.d/$service stop; done
{apply}
touch candidate-written
;;
original)
if [ "$owned" = 1 ]; then
sha256sum -c - <<'BM_BEFORE_ORIGINAL'
{candidate_verified}
BM_BEFORE_ORIGINAL
fi
for service in bm-agent bm-pppoe bm-wanbind; do /etc/init.d/$service stop; done
for name in wanbind-rig_multi1.json wanbind-rig_multi2.json; do
    [ ! -L /etc/bm/state/$name ]
    if [ -e /etc/bm/state/$name ]; then [ -f /etc/bm/state/$name ]; cp -p /etc/bm/state/$name ./$name.saved; rm /etc/bm/state/$name; fi
done
tar -C /etc -xf backup.tar
sha256sum -c - <<'BM_ORIGINAL'
{verified}
BM_ORIGINAL
touch original-written
;;
*) exit 1;;
esac
sync
if [ "$owned" = 1 ]; then
    echo "$4  {root}/switch.sh" | sha256sum -c -
    echo '{backup_hash}  backup.tar' | sha256sum -c -
    if [ "$1" = candidate ]; then
sha256sum -c - <<'BM_OWNED_CANDIDATE'
{candidate_verified}
BM_OWNED_CANDIDATE
    else
sha256sum -c - <<'BM_OWNED_ORIGINAL'
{verified}
BM_OWNED_ORIGINAL
    fi
    [ "$(cat /proc/sys/kernel/random/boot_id)" = "$3" ]
    # A fresh serial receipt is emitted only after all live checks, in the
    # same shell that immediately requests reboot. No background boot adoption.
    printf '\\nBM_TOPOLOGY_OWNED:%s:%s:%s:%s\\n' "$1" "$2" "$3" "$4" > /dev/console
    exec reboot
fi
# The console receipt is delivered before reboot. The host watchdog and
# original backup survive /tmp and guest process loss.
(sleep 3; reboot) >/dev/null 2>&1 </dev/null &
'''


def validate_kit(value):
    if (not isinstance(value,dict) or value.get('schema')!=1 or value.get('target')!='bm-scale-s500'
            or value.get('ssh')!='127.0.0.1:2222'
            or not re.fullmatch(r'/root/bm-rig-topology-[0-9]+',value.get('remote',''))
            or not re.fullmatch('[0-9a-f]{64}',value.get('switchSha256',''))):
        raise ValueError('invalid isolated topology recovery kit')
    script=switch_script(value['remote'],value['backupSha256'],value['originalHashes'],value['candidateHashes'])
    from lab_session import digest
    if digest(script.encode())!=value['switchSha256']:raise ValueError('recovery script hash differs')
    return script
