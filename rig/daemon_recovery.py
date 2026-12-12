"""Validate real daemon identities and generate bounded lab recovery actions."""
import re

from measurement_quality import process_identity, process_problem
from reconnect_proof import recovery_script as validate_identity


def identities(rows):
    if not isinstance(rows, list) or len(rows) != 3:
        raise ValueError('expected exactly three module daemon processes')
    found = {}
    for row in rows:
        name = row.get('name')
        if name not in ['agentd', 'pppoed', 'wanbindd'] or name in found:
            raise ValueError('missing or duplicated module daemon')
        argv = (row.get('cmdline') or '').split()
        if not argv or argv[0] not in ['/usr/bin/ucode', 'ucode'] or '/usr/share/bm/'+name+'.uc' not in argv:
            raise ValueError('daemon command does not match its identity')
        if not re.fullmatch(r'/proc/[1-9][0-9]*', row.get('path', '')) or process_problem(row):
            raise ValueError('daemon identity or resources unread/exhausted')
        found[name] = process_identity(row)
    if len(set(found.values())) != 3:
        raise ValueError('daemon process identities overlap')
    return found


def restarted(before, after):
    old, new = identities(before), identities(after)
    if any(old[name] == new[name] for name in old):
        raise ValueError('at least one requested daemon did not restart')
    return {name: {'before': old[name], 'after': new[name]} for name in old}


def service_script(remote, boot, config_hash):
    validate_identity(remote, boot, config_hash, 'r5101')
    return f'''#!/bin/sh
set -eu
cd '{remote}'
[ "$(cat /proc/sys/kernel/hostname)" = bm-scale-s500 ]
[ "$(cat /proc/sys/kernel/random/boot_id)" = '{boot}' ]
flock -x 9
echo '{config_hash}  config.sha256' | sha256sum -c -
sha256sum -c config.sha256
[ "$(uci -q get bm_agent.main.native)" = 0 ]
pending=$(uci changes)
[ -z "$pending" ]
mode=${{1:-recover}}
case "$mode" in verify) exit 0;; restart|recover) ;; *) exit 1;; esac
failed=0
for service in bm-agent bm-pppoe bm-wanbind; do
    if [ "$mode" = restart ]; then
        PKG_UPGRADE=1 /etc/init.d/$service restart || failed=1
    elif ! /etc/init.d/$service running; then
        PKG_UPGRADE=1 /etc/init.d/$service start || failed=1
    fi
done
exit "$failed"
'''
