"""Bounded synthetic-rule diagnostics on the empty upgrade VM."""
import re

from reconnect_proof import recovery_script as validate_identity

BASELINE = {0: 'local', 32766: 'main', 32767: 'default'}


def inventory(text, count):
    if type(count) is not int or count not in [0, 1000, 2500]: raise ValueError('unsupported diagnostic rule count')
    defaults, fixture = {name:0 for name in BASELINE.values()}, []
    for row in text.splitlines():
        if not row.strip(): continue
        hit = re.fullmatch(r'([0-9]+):\s+from (\S+) lookup (\S+)\s*', row)
        if not hit: raise ValueError('unexpected rule selector or attributes')
        pref, source, table = int(hit[1]), hit[2], hit[3]
        if pref in BASELINE and source == 'all' and table == BASELINE[pref]: defaults[table] += 1
        elif 20000 <= pref < 20000+count and source in ['192.0.2.42', '192.0.2.42/32'] and table == '200': fixture.append(pref)
        else: raise ValueError('unowned rule in diagnostic VM: '+row)
    if len(set(fixture)) != len(fixture): raise ValueError('duplicate fixture rule priority')
    return dict(defaults=defaults, fixtureRemaining=len(fixture), fixturePriorities=sorted(fixture),
                defaultExcess={k:max(0,v-1) for k,v in defaults.items()}, defaultMissing=[k for k,v in defaults.items() if v == 0])


def fixture_script(remote, boot, config_hash, count):
    validate_identity(remote, boot, config_hash, 'r5101')
    if type(count) is not int or count not in [0, 1000, 2500]: raise ValueError('unsupported diagnostic rule count')
    return f'''#!/bin/sh
set -eu
cd '{remote}'
[ "$(cat /proc/sys/kernel/hostname)" = bm-upgrade-acceptance ]
[ "$(cat /proc/sys/kernel/random/boot_id)" = '{boot}' ]
flock -n 9
echo '{config_hash}  config.sha256' | sha256sum -c -
sha256sum -c config.sha256
pending=$(uci changes)
[ -z "$pending" ]
mode=${{1:-verify}}
case "$mode" in
verify) exit 0;;
add)
 i=0
 while [ "$i" -lt {count} ]; do
  ip -4 rule add pref "$((20000+i))" from 192.0.2.42/32 lookup 200
  i=$((i+1))
 done
 exit 0;;
restart) /etc/init.d/network restart; exit $?;;
cleanup) ;;
*) exit 1;;
esac
# Refuse any unexpected rule before removing this run's scoped fixture or
# restoring the known three-rule baseline of this otherwise empty VM.
ip -4 rule show > current.rules
awk '
NF == 5 && $2 == "from" && $4 == "lookup" {{
 p=$1; sub(/:$/, "", p)
 if ((p==0 && $3=="all" && $5=="local") || (p==32766 && $3=="all" && $5=="main") || (p==32767 && $3=="all" && $5=="default")) next
 if (p>=20000 && p<{20000+count} && ($3=="192.0.2.42" || $3=="192.0.2.42/32") && $5=="200") next
}}
{{ exit 1 }}' current.rules
while read -r pref from address lookup table; do
 case "$address" in 192.0.2.42|192.0.2.42/32)
  ip -4 rule del pref "${{pref%:}}" from 192.0.2.42/32 lookup 200;;
 esac
done < current.rules
for item in '0 local' '32766 main' '32767 default'; do
 set -- $item
 pref=$1; table=$2
 number=$(awk -v p="$pref:" -v t="$table" '$1==p && $3=="all" && $5==t {{n++}} END {{print n+0}}' current.rules)
 while [ "$number" -gt 1 ]; do
  ip -4 rule del pref "$pref" from all lookup "$table"
  number=$((number-1))
 done
 if [ "$number" -eq 0 ]; then ip -4 rule add pref "$pref" from all lookup "$table"; fi
done
'''
