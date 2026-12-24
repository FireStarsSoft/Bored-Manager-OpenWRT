#!/usr/bin/env python3
"""Prove old -> candidate -> old by serial -> candidate on loaded VM :2222.

Only the reference PPPoE / rig_clients workload is implemented. Both builds
must contain all six APKs, native must stay off, and the independent console
plus a guest watchdog must be ready before installation. No production target.
"""
import argparse
import json
import os
import pathlib
import re
import runpy
import shlex
import subprocess
import time

from candidate_payload import build_set, NAMES
from lab_session import LabSession, digest
from peer_state import read_peer_state
from rig_cases import RIG, load_profile
from rig_runner import target_lock, source_hashes
from rule_equivalence import prove

CONFIGS = ['network', 'firewall', 'dhcp', 'bm_agent', 'bm_pppoe', 'bm_wanbind']
SNAPSHOTS = {
    'config': 'sha256sum ' + ' '.join('/etc/config/' + n for n in CONFIGS),
    'firmware': 'sha256sum /sbin/netifd /sbin/ubusd /sbin/fw4 /usr/share/ucode/fw4.uc /usr/lib/ucode/rtnl.so /etc/init.d/dnsmasq /lib/functions/network.sh',
    'packages': 'apk info -v | sort', 'rules': 'ip -4 rule show', 'routes': 'ip -4 route show table all',
    'links': 'ip -o link show', 'nft': 'nft -s list ruleset', 'pids': 'pidof netifd ubusd',
    'boot': 'cat /proc/sys/kernel/random/boot_id',
    'tuning': 'sha256sum /etc/sysctl.d/60-bm-scale.conf; sysctl net.ipv4.neigh.default.gc_thresh1 net.ipv4.neigh.default.gc_thresh2 net.ipv4.neigh.default.gc_thresh3 net.netfilter.nf_conntrack_max',
}


def dnsmasq_resources(raw):
    rows, processes, pairs, seen, main = json.loads(raw), [], set(), set(), False
    if not isinstance(rows, list) or not rows:
        raise ValueError('dnsmasq processes unread')
    for row in rows:
        if not isinstance(row, dict) or not re.fullmatch('/proc/[1-9][0-9]*', row.get('path', '')) or row['path'] in seen:
            raise ValueError('unread or duplicate dnsmasq process identity')
        seen.add(row['path'])
        argv = (row.get('cmdline') or '').split('\0')
        if argv[0] not in ['/sbin/ujail', '/usr/sbin/dnsmasq'] or not any(re.fullmatch(r'/var/etc/dnsmasq\.conf\.[A-Za-z0-9_]+', part) for part in argv):
            raise ValueError('unexpected dnsmasq process command')
        main |= argv[0] == '/usr/sbin/dnsmasq'
        used = row.get('fdCount')
        limits = re.search(r'Max open files\s+(\d+)\s+(\d+)\s+files', row.get('limits') or '')
        if type(used) is not int or not 0 < used < 64 or not limits:
            raise ValueError('unread dnsmasq FD usage/limit or reference FD gate exceeded')
        soft, hard = map(int, limits.groups())
        if soft != 1024 or hard < soft:
            raise ValueError('dnsmasq has a different or invalid reference FD limit')
        pairs.add((soft, hard))
        processes.append({'path': row['path'], 'argv': argv, 'fdUsed': used})
    if not main or len(pairs) != 1:
        raise ValueError('dnsmasq main missing or FD limits differ between processes')
    return {'processes': processes, 'fdLimits': list(next(iter(pairs))), 'fdGateExclusive': 64}


def restore_script(remote, boot, old_names):
    if not re.fullmatch('/tmp/bm-rig-transition-[0-9]+', remote) or not re.fullmatch('[0-9a-f-]{36}', boot) or set(old_names) != NAMES:
        raise ValueError('unverified recovery identity or artifact set')
    apks = ' '.join(remote + '/old-' + name + '.apk' for name in sorted(old_names))
    return f'''#!/bin/sh
set -eu
cd '{remote}'
[ "$(cat /proc/sys/kernel/hostname)" = bm-scale-s500 ]
[ "$(cat /proc/sys/kernel/random/boot_id)" = '{boot}' ]
sha256sum -c config.sha256
sha256sum -c artifacts.sha256
if [ "$#" -gt 0 ]; then [ "$1" != verify ] || exit 0; fi
flock -x 9
apk add --allow-untrusted --force-reinstall {apks}
tar -C / -xf config.tar
sleep 5
for service in bm-agent bm-pppoe bm-wanbind; do PKG_UPGRADE=1 /etc/init.d/$service restart; done
touch restored.ok
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['profile', 'before-build', 'after-build', 'out']:
        parser.add_argument('--' + name, required=True)
    for name in ['before-revision', 'after-revision', 'wan', 'lan']:
        parser.add_argument('--' + name, type=int, required=True)
    parser.add_argument('--maintenance', action='store_true')
    parser.add_argument('--plan', action='store_true', help='Verify both APK sets locally without contacting the VM')
    parser.add_argument('--idle-upgrade', action='store_true', help='Explicit zero-load upgrade VM package transition')
    parser.add_argument('--ordinary-guard-policy', action='store_true', help='Exclusive ordinary off/auto/absent no-override settings trial; exact original config undo')
    parser.add_argument('--ordinary-uninstall', action='store_true', help='Exclusive actual module check/apply uninstall with temporal reads and exact normal restore')
    parser.add_argument('--uninstall-translation-manifest')
    parser.add_argument('--uninstall-translation-source-manifest')
    parser.add_argument('--uninstall-node')
    parser.add_argument('--uninstall-node-sha256')
    parser.add_argument('--uninstall-node-providers')
    parser.add_argument('--uninstall-node-providers-sha256')
    parser.add_argument('--uninstall-runtime', help='Offline actual module/host preparation receipt for this frozen candidate')
    parser.add_argument('--uninstall-runtime-sha256')
    parser.add_argument('--uninstall-history-baseline', help='Pinned full read-only history inventory; omitted retains baseline-only fixture')
    parser.add_argument('--uninstall-history-baseline-sha256')
    parser.add_argument('--signature-check-inputs', help='Pinned same-version300 manifest/signature/public-key request; CHECK only')
    parser.add_argument('--signature-check-inputs-sha256', help='Exact signature CHECK request SHA256; requires paired path')
    parser.add_argument('--signed-negative-inputs', help='Pinned fixed signed-refusal catalog request; separate current17 idle workflow')
    parser.add_argument('--signed-negative-inputs-sha256', help='Exact signed-negative request SHA256; requires paired path')
    parser.add_argument('--signed-negative-part', choices=('first5', 'last4-staging',
        'remaining-first2', 'remaining-validation4', 'staging-only', 'architecture-only'),
        help='One fixed bounded negative window; no positive install')
    parser.add_argument('--inventory-only', action='store_true', help='With --idle-upgrade, read current correspondence without staging')
    parser.add_argument('--ui-phase', choices=('reinstall','luci260'), help='With --idle-upgrade, exact two-UI phase on unchanged current-six core; always restores original UI')
    parser.add_argument('--genuine241-manifest', help='Exact retained signed2.4.1 five-APK manifest; current-six remains normal undo target')
    parser.add_argument('--genuine241-source-manifest', help='Exact physical pkg-v2.4.1 tag source manifest matched to legacy APKs')
    parser.add_argument('--genuine241-functional',action='store_true',help='Opt in to the fixed two-WAN/two-client upgrade data plane; exact idle closure required before the next phase')
    parser.add_argument('--genuine241-startup',help='Pinned complete same-boot upgrade-only resume-lab start receipt')
    parser.add_argument('--genuine241-startup-sha256')
    parser.add_argument('--legacy-luci-apk', help='Exact retained luci-app-bm-2.6.0-r1.apk; UI phase only')
    parser.add_argument('--legacy-luci-sha256', help='Required exact retained LuCI2.6 artifact SHA256')
    parser.add_argument('--ui-password-file', help='Private root password file for bounded HTTP/session observations; never written to evidence')
    parser.add_argument('--ui-http-port', type=int, default=18081, help='Pinned upgrade QEMU loopback HTTP forward (18081 only); UI phase only')
    for name in ('before-build-sha256', 'after-build-sha256', 'source-manifest-sha256'):
        parser.add_argument('--'+name)
    args = parser.parse_args()
    if args.ordinary_uninstall:
        import package_idle_upgrade as idle
        from ordinary_uninstall import validate_options
        try: profile=validate_options(args,idle)
        except ValueError as error: parser.error(str(error))
        return idle.run_idle(args,profile,ordinary_uninstall=True)
    if any(getattr(args,name) is not None for name in ('uninstall_translation_manifest',
            'uninstall_translation_source_manifest','uninstall_node','uninstall_node_sha256',
            'uninstall_node_providers','uninstall_node_providers_sha256','uninstall_runtime','uninstall_runtime_sha256',
            'uninstall_history_baseline','uninstall_history_baseline_sha256')):
        parser.error('uninstall inputs require --ordinary-uninstall')
    if args.ordinary_guard_policy:
        import package_idle_upgrade as idle
        from ordinary_guard_policy import validate_options
        try: profile=validate_options(args,idle)
        except ValueError as error: parser.error(str(error))
        return idle.run_idle(args,profile,ordinary_guard=True)
    if any(value is not None for value in (args.signed_negative_inputs,
            args.signed_negative_inputs_sha256, args.signed_negative_part)):
        import package_idle_upgrade as idle
        from package_signed_negative import validate_options
        try: profile=validate_options(args,idle)
        except ValueError as error: parser.error(str(error))
        return idle.run_idle(args,profile,signature_negative=True)
    if args.signature_check_inputs is not None or args.signature_check_inputs_sha256 is not None:
        import package_idle_upgrade as idle
        from package_signed_check import validate_signature_options
        try: profile=validate_signature_options(args,idle)
        except ValueError as error: parser.error(str(error))
        return idle.run_idle(args,profile,signature_check=True)
    if args.idle_upgrade:
        from package_idle_upgrade import run_idle, run_ui, validate_options, validate_ui_options, validate_genuine241_options
        if args.genuine241_manifest or args.genuine241_source_manifest:
            try:profile=validate_genuine241_options(args)
            except ValueError as error:parser.error(str(error))
            return run_idle(args,profile,genuine241=True)
        if args.genuine241_functional or args.genuine241_startup or args.genuine241_startup_sha256:
            parser.error('functional upgrade fixture requires the explicit genuine241 phase')
        if args.ui_phase:
            try: profile=validate_ui_options(args)
            except ValueError as error: parser.error(str(error))
            return run_ui(args,profile)
        if any((args.legacy_luci_apk,args.legacy_luci_sha256,args.ui_password_file)) or args.ui_http_port!=18081:
            parser.error('UI observation/artifact flags require --ui-phase')
        try: profile = validate_options(args)
        except ValueError as error: parser.error(str(error))
        return run_idle(args, profile)
    if args.ordinary_guard_policy or args.inventory_only or args.ui_phase or args.genuine241_manifest or args.genuine241_source_manifest or args.genuine241_functional or args.genuine241_startup or args.genuine241_startup_sha256 or any((args.before_build_sha256, args.after_build_sha256, args.source_manifest_sha256,
            args.legacy_luci_apk,args.legacy_luci_sha256,args.ui_password_file)) or args.ui_http_port!=18081:
        parser.error('idle package flags require --idle-upgrade')
    if not args.maintenance or os.geteuid() != 0 or not 1 <= args.wan <= 500 or not 1 <= args.lan <= 1000:
        parser.error('root, --maintenance and reference load 1..500 WAN / 1..1000 IP required')
    profile = load_profile(args.profile)
    if profile['role'] != 'scale': parser.error('only the isolated scale VM :2222 is implemented')
    out = pathlib.Path(args.out).resolve()
    if out.is_relative_to(RIG.parent): parser.error('evidence must be outside the public repository')
    out.mkdir(parents=True, exist_ok=False, mode=0o700)
    report = {'schema': 1, 'case': 'loaded-package-transition', 'complete': False, 'target': profile['name'],
              'ssh': '127.0.0.1:2222', 'requestedLoad': {'wan': args.wan, 'lan': args.lan},
              'rollbackProved': False, 'retainedCandidate': False, 'toolHashes': source_hashes(), 'dnsQueries': []}
    vm = LabSession(profile, out, report)
    vm.save()
    old = new = None
    armed = False
    validate_page = runpy.run_path(str(RIG / 'transport-vm.py'))['validate_page']

    def snapshot(label):
        return {key: vm.read(label+'-'+key, command).decode() for key, command in SNAPSHOTS.items()}

    def payload(label, files):
        sums = ''.join(value['sha256'] + '  /' + name + '\n' for name, value in files.items() if not name.startswith('etc/config/'))
        vm.run(label, 'sha256sum -c -', sums.encode())

    def inventory(label):
        value = {}
        for obj, method, field, count, extra in [('bm.pppoe', 'sessions', 'sessions', args.wan, {}),
                ('bm.wanbind', 'assignments', 'assignments', args.lan, {'instance': 'rig_clients'})]:
            rows = []
            while len(rows) < count:
                page = vm.call(label+'-'+field+'-'+str(len(rows)), obj, method, {**extra, 'offset': len(rows), 'limit': 500})
                chunk, _ = validate_page(page, field, len(rows), 500, count, field == 'sessions')
                rows.extend(chunk)
            value[field] = rows
        vm.check(label+' complete up WANs', len({r['section'] for r in value['sessions']}) == args.wan and all(r['status'] == 'up' for r in value['sessions']))
        vm.check(label+' distinct bound IP/MACs', len({r['ip'] for r in value['assignments']}) == args.lan
                 and len({r['mac'] for r in value['assignments']}) == args.lan and all(r['wanStatus'] == 'bound' for r in value['assignments']))
        (out / (label+'-inventory.json')).write_text(json.dumps(value, indent=2)+'\n')
        return value

    def mapping(value):
        return sorted((r['ip'], r['mac'], r['wan'], r['table']) for r in value['assignments'])

    def ready(label, revision):
        end, attempt = time.monotonic()+120, 0
        while time.monotonic() < end:
            values = []
            for name, obj, method, body in [('agent', 'bm.agent', 'info', {}),
                    ('ppp', 'bm.pppoe', 'sessions', {'offset': 0, 'limit': 1}), ('binding', 'bm.wanbind', 'info', {})]:
                response = vm.run(f'{label}-{name}-{attempt}', 'ubus -t 15 call '+obj+' '+method+' '+shlex.quote(json.dumps(body)), expected=None)
                try: value = json.loads(response.stdout) if response.returncode == 0 else {}
                except ValueError: value = {}
                values.append(value if isinstance(value, dict) else {})
            agent, ppp, binder = values
            instance = next((v for v in binder.get('instances', []) if v['id'] == 'rig_clients'), {})
            if (agent.get('contractRev') == revision and ppp.get('read') is True and ppp.get('complete') is True
                    and ppp.get('total') == args.wan and binder.get('read') is True and binder.get('complete') is True
                    and instance.get('bound') == args.lan and instance.get('waiting') == 0):
                vm.check(label+' safe ucode', agent['backend'] == 'ucode' and agent['native']['rulesSafe'] is True
                         and agent['native']['autoQualified'] is False and agent['guard']['armed'] is False)
                return
            attempt += 1
            time.sleep(2)
        raise RuntimeError(label+' workload/readiness did not recover')

    def dns(label):
        local = vm.run(label+'-local-dns', 'nslookup localhost 127.0.0.1')
        vm.check(label+' actual localhost DNS reply', b'Address: 127.0.0.1' in local.stdout)
        raw_fds = vm.run(label+'-dnsmasq-fds', 'ucode -', (RIG/'dns-resources.uc').read_bytes()).stdout
        resources = dnsmasq_resources(raw_fds)
        report.setdefault('dnsmasqResources', {})[label] = resources
        vm.check(label+' FD limits preserved', resources['fdLimits'] == report['dnsmasqResources']['before']['fdLimits'])
        lease_rows = [line.split() for line in vm.read(label+'-leases', 'cat /tmp/dhcp.leases').decode().splitlines()]
        vm.check(label+' exact complete lease rows', len(lease_rows) == args.lan and all(len(v) >= 4 for v in lease_rows))
        leases = {v[1]: v for v in lease_rows}
        now = int(vm.read(label+'-time', 'date +%s'))
        vm.check(label+' all leases current', len(leases) == args.lan and len({v[2] for v in leases.values()}) == args.lan
                 and all(int(v[0]) > now for v in leases.values()))
        for index in sorted({1, args.lan}):
            mac = '02:42:39:' + ':'.join(f'{b:02x}' for b in index.to_bytes(3, 'big'))
            lease = leases[mac]
            for protocol in ['udp', 'tcp']:
                reply = subprocess.run(['ip', 'netns', 'exec', f'bmr-s5c{index:04d}', 'python3', str(RIG/'dns-client.py'), protocol, lease[3]+'.lan', lease[2]], capture_output=True, timeout=12)
                report['dnsQueries'].append({'label': label, 'index': index, 'protocol': protocol, 'exit': reply.returncode,
                                              'stdout': reply.stdout.decode(), 'stderr': reply.stderr.decode()})
                vm.check(label+f' client {index} {protocol} DNS', reply.returncode == 0 and json.loads(reply.stdout)['ok'] is True)

    def stable(label, packages):
        current = snapshot(label)
        for key, before in report['before'].items():
            if key == 'rules':
                report[label+'RuleProof'] = prove(before, current[key], report['before']['routes'], current['routes'], [v['ip'] for v in report['beforeInventory']['assignments']])
                vm.check(label+' full rule equivalence', True)
            elif packages or key != 'packages': vm.check(label+' preserves '+key, before == current[key])
        value = inventory(label)
        vm.check(label+' assignments preserved', mapping(value) == mapping(report['beforeInventory']))
        report[label+'Peer'] = read_peer_state([v['ip'] for v in value['sessions']], vm.root/'work')
        dns(label)

    def install(label):
        artifacts = ' '.join(vm.remote+'/new-'+n+'.apk' for n in sorted(NAMES))
        vm.run(label+'-install', 'apk add --allow-untrusted --force-reinstall '+artifacts, timeout=180)
        time.sleep(5) # Let the package's delayed upgrade hook finish.
        vm.run(label+'-restart', 'for service in bm-agent bm-pppoe bm-wanbind; do PKG_UPGRADE=1 /etc/init.d/$service restart || exit; done')
        ready(label, args.after_revision)
        payload(label+'-payload', new['payload'])
        stable(label, False)

    with target_lock(profile):
        try:
            apk = vm.root/'sdk/staging_dir/host/bin/apk'
            old, new = build_set(args.before_build, apk), build_set(args.after_build, apk)
            report['builds'] = {label: {'path': v['report'], 'sha256': v['sha256']} for label, v in [('before', old), ('after', new)]}
            if args.plan:
                report['planReady'] = True
                report['state'] = 'planned; no VM contact'
                report['payloadFiles'] = {'before': len(old['payload']), 'after': len(new['payload'])}
                vm.save()
                print(json.dumps({k: report[k] for k in ['planReady', 'state', 'payloadFiles']}))
                return 0
            vm.ownership()
            board = vm.call('board', 'system', 'board')
            vm.check('reference QEMU firmware', board['hostname'] == 'bm-scale-s500' and 'QEMU' in board['model']
                     and board['release']['version'] == '25.12.5' and board['release']['target'] == 'x86/64'
                     and board['release']['revision'] == 'r33051-f5dae5ece4')
            vm.check('native explicitly off', vm.read('native', 'uci get bm_agent.main.native').strip() == b'0')
            payload('before-payload', old['payload'])
            ready('before', args.before_revision)
            report['before'] = snapshot('before')
            report['beforeInventory'] = inventory('before')
            dns('before')
            vm.console('test "$(cat /proc/sys/kernel/random/boot_id)" = '+shlex.quote(report['before']['boot'].strip()), 'preflight')
            vm.run('prepare', 'umask 077; mkdir '+vm.remote)
            sums = []
            for label, build in [('old', old), ('new', new)]:
                for name, artifact in sorted(build['packages'].items()):
                    body = artifact['file'].read_bytes()
                    vm.check(label+' '+name+' sealed APK', digest(body) == artifact['sha256'])
                    file = label+'-'+name+'.apk'
                    vm.upload(file, body); sums.append(digest(body)+'  '+file)
            vm.upload('artifacts.sha256', ('\n'.join(sums)+'\n').encode())
            vm.run('backup', 'tar -C / -cf '+vm.remote+'/config.tar '+' '.join('etc/config/'+n for n in CONFIGS)+' etc/sysctl.d/60-bm-scale.conf')
            backup = vm.read('backup-bytes', 'cat '+vm.remote+'/config.tar')
            private = vm.root/'recovery'/vm.stamp
            private.mkdir(parents=True, mode=0o700)
            (private/'config.tar').write_bytes(backup)
            os.chmod(private/'config.tar', 0o600)
            report['privateBackup'] = {'path': str(private/'config.tar'), 'sha256': digest(backup)}
            vm.upload('config.sha256', (digest(backup)+'  config.tar\n').encode())
            restore = restore_script(vm.remote, report['before']['boot'].strip(), old['packages'])
            wrapper = '#!/bin/sh\nsh '+vm.remote+'/restore-body.sh "$@" 9>'+vm.remote+'/restore.lock\n'
            vm.upload('restore-body.sh', restore.encode()); vm.upload('restore.sh', wrapper.encode())
            (private/'restore-body.sh').write_text(restore); (private/'restore.sh').write_text(wrapper)
            watchdog = f'''#!/bin/sh
trap '' HUP
echo $$ > {vm.remote}/watchdog.pid
i=0
while [ "$i" -lt 900 ]; do
[ ! -f {vm.remote}/disarm ] || exit 0
sleep 2
i=$((i+1))
done
sh {vm.remote}/restore.sh
'''
            vm.upload('watchdog.sh', watchdog.encode())
            vm.run('syntax', 'sh -n '+vm.remote+'/restore-body.sh && sh -n '+vm.remote+'/watchdog.sh')
            vm.console('sh '+vm.remote+'/restore.sh verify', 'verify')
            vm.run('watchdog', 'sh '+vm.remote+'/watchdog.sh >'+vm.remote+'/watchdog.log 2>&1 </dev/null &')
            armed = True
            time.sleep(1)
            vm.run('watchdog-alive', 'kill -0 $(cat '+vm.remote+'/watchdog.pid)')
            install('candidate-first')
            vm.console('sh '+vm.remote+'/restore.sh', 'rollback')
            ready('rollback', args.before_revision)
            payload('rollback-payload', old['payload']); stable('rollback', True)
            for name in sorted(set(new['payload'])-set(old['payload'])):
                vm.run('rollback-extra', 'test ! -e '+shlex.quote('/'+name))
            report['rollbackProved'] = True
            install('candidate-final')
            vm.check('runner source unchanged', report['toolHashes'] == source_hashes())
            report['complete'] = report['retainedCandidate'] = True
        except (Exception, KeyboardInterrupt) as error:
            report['error'] = f'{type(error).__name__}: {error}'
        finally:
            if armed:
                try:
                    if not report['complete']:
                        vm.console('sh '+vm.remote+'/restore.sh', 'failure-recovery')
                        ready('failure-recovery', args.before_revision)
                        payload('failure-payload', old['payload']); stable('failure-recovery', True)
                        report['restoredOnFailure'] = True
                    vm.run('disarm', 'touch '+vm.remote+'/disarm'); time.sleep(3)
                    pid = vm.read('watchdog-pid', 'cat '+vm.remote+'/watchdog.pid').decode().strip()
                    vm.check('watchdog PID numeric', pid.isdigit())
                    vm.run('watchdog-exited', 'test ! -d /proc/'+pid)
                    report['watchdogExited'] = True
                except Exception as error:
                    report['recoveryError'] = f'{type(error).__name__}: {error}'
                    report['complete'] = False
            vm.save()
    print(json.dumps({k: report.get(k) for k in ['complete', 'rollbackProved', 'retainedCandidate', 'restoredOnFailure', 'watchdogExited', 'error', 'recoveryError']}))
    print(str(out/'result.json'))
    return 0 if report['complete'] else 1


if __name__ == '__main__': raise SystemExit(main())
