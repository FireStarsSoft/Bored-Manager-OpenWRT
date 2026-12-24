"""Persistent, hash-checked file rollback for the isolated scale VM trial."""
import re

from netifd_flush import ORIGINAL_BINARY_SHA256, digest


def switch_script(remote, config_hash, patched_hash):
    if (not re.fullmatch(r'/root/bm-rig-netifd-[0-9]+', remote)
            or not all(re.fullmatch('[0-9a-f]{64}', h) for h in [config_hash, patched_hash])
            or patched_hash == ORIGINAL_BINARY_SHA256):
        raise ValueError('invalid persistent scale-VM recovery kit')
    return f'''#!/bin/sh
set -eu
[ "$(cat /proc/sys/kernel/hostname)" = bm-scale-s500 ]
[ -d '{remote}' ] && [ ! -L '{remote}' ]
cd '{remote}'
exec 9>switch.lock
flock -x 9
echo '{config_hash}  config.sha256' | sha256sum -c -
sha256sum -c config.sha256
echo '{ORIGINAL_BINARY_SHA256}  netifd-original' | sha256sum -c -
echo '{patched_hash}  netifd-patched' | sha256sum -c -
pending=$(uci changes)
[ -z "$pending" ]
[ "$(uci get bm_agent.main.native)" = 0 ]
[ -f /sbin/netifd ] && [ ! -L /sbin/netifd ]
current=$(sha256sum /sbin/netifd); current=${{current%% *}}
case "$current" in '{ORIGINAL_BINARY_SHA256}'|'{patched_hash}') ;; *) exit 1;; esac
mode=${{1:-verify}}
case "$mode" in
verify) exit 0;;
patched) expected='{patched_hash}'; file=netifd-patched;;
original|recover) expected='{ORIGINAL_BINARY_SHA256}'; file=netifd-original;;
*) exit 1;;
esac
if [ "$current" != "$expected" ]; then
 temp=/sbin/netifd.bm-{remote.rsplit('-', 1)[1]}
 [ ! -e "$temp" ] && [ ! -L "$temp" ]
 trap 'rm -f "$temp"' EXIT
 cp -p netifd-original "$temp"
 cat "$file" > "$temp"
 echo "$expected  $temp" | sha256sum -c -
 mv -f "$temp" /sbin/netifd
fi
sync
# Normal transitions deliberately do not restart here: the parent uses the
# existing measured network/cold-boot controllers. Emergency rollback uses
# reboot because restarting the known-broken original at scale repeats F1.
if [ "$mode" = recover ]; then
 (sleep 3; reboot) >/dev/null 2>&1 </dev/null &
fi
'''


def validate_kit(kit):
    if (not isinstance(kit, dict) or kit.get('schema') != 1 or kit.get('target') != 'bm-scale-s500'
            or kit.get('ssh') != '127.0.0.1:2222'):
        raise ValueError('not a scale VM netifd recovery kit')
    script = switch_script(kit['remote'], kit['configSha256'], kit['patchedSha256'])
    if digest(script.encode()) != kit.get('switchSha256'):
        raise ValueError('recovery script hash changed')
    return script
