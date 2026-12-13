#!/usr/bin/env python3
"""Test the pinned LuCI stats fix on an owned lab VM, then restore original.

No production target, package installation, network restart or retained patch.
The scale case also runs the existing HTTP and rapid/settled browser cases.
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

from lab_session import LabSession, digest
from rig_cases import RIG, load_profile
from rig_runner import execute, fingerprint, source_hashes, target_lock
from luci_artifact import verified_files, stage_and_check

PREPARE = runpy.run_path(str(RIG / 'prepare-luci-stats.py'))
TARGET = '/usr/share/rpcd/ucode/luci'
METADATA = 'ucode -e ' + shlex.quote("import { lstat } from 'fs'; let s = lstat('" + TARGET
    + "'); if (!s || s.type != 'file') exit(1); printf('%o:%d:%d\\n', s.mode, s.uid, s.gid);")
SNAPSHOTS = {
    'boot': 'cat /proc/sys/kernel/random/boot_id',
    'config': r'find /etc/config -type f -exec sha256sum {} \; | sort',
    'packages': 'apk --no-network --repositories-file /dev/null info -v | sort',
    'firmware': 'sha256sum /sbin/netifd /sbin/ubusd /sbin/fw4 /usr/share/ucode/fw4.uc /usr/lib/ucode/rtnl.so /etc/init.d/dnsmasq /lib/functions/network.sh',
    'module': r'find /usr/share/bm /www/bm -type f -exec sha256sum {} \; | sort',
    'rules': 'ip -4 rule show', 'routes': 'ip -4 route show table all',
    'links': 'ip -o link show', 'nft': 'nft -s list ruleset',
    'publishers': 'ubus list network.device; ubus list network.interface',
    'pids': 'pidof netifd ubusd',
}


def preparation(file):
    file = pathlib.Path(file).resolve()
    report = json.loads(file.read_text())
    original = (file.parent / 'original.uc').read_bytes()
    patched = (file.parent / 'patched.uc').read_bytes()
    calculated, _ = PREPARE['prepare'](original)
    if (report.get('complete') is not True or report.get('applied') is not False
            or report.get('originalSha256') != digest(original)
            or report.get('patchedSha256') != digest(patched)
            or calculated.encode() != patched):
        raise ValueError('preparation is incomplete, changed or not the reviewed patch')
    return original, patched


def switch_script(remote, hostname, boot, original, patched):
    if (not re.fullmatch(r'/tmp/bm-rig-transition-[0-9]+', remote)
            or hostname not in ['bm-scale-s500', 'bm-upgrade-acceptance']
            or not re.fullmatch(r'[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}', boot)
            or not all(re.fullmatch(r'[0-9a-f]{64}', x) for x in [original, patched])
            or original != PREPARE['ORIGINAL_SHA256']):
        raise ValueError('unverified switch identity, paths or hashes')
    return f'''#!/bin/sh
set -eu
cd '{remote}'
[ "$(cat /proc/sys/kernel/hostname)" = '{hostname}' ]
[ "$(cat /proc/sys/kernel/random/boot_id)" = '{boot}' ]
flock -x 9
sha256sum -c files.sha256
[ -f '{TARGET}' ] && [ ! -L '{TARGET}' ]
current=$(sha256sum '{TARGET}'); current=${{current%% *}}
case "$current" in '{original}'|'{patched}') ;; *) echo 'Unrecognized current file; refusing overwrite' >&2; exit 1;; esac
mode=${{1:-original}}
case "$mode" in
verify) exit 0;;
original) expected='{original}'; file=original.uc;;
patched) expected='{patched}'; file=patched.uc;;
*) exit 1;;
esac
if [ "$current" != "$expected" ]; then
    temp='{TARGET}.bm-{remote.rsplit('-', 1)[1]}'
    [ ! -e "$temp" ] && [ ! -L "$temp" ]
    trap 'rm -f "$temp"' EXIT
    cp -p original.uc "$temp"
    cat "$file" > "$temp"
    echo "$expected  $temp" | sha256sum -c -
    mv -f "$temp" '{TARGET}'
fi
# A previous attempt may have restored the file before rpcd restart failed.
# Repeating recovery must also retry the service, even at the expected hash.
/etc/init.d/rpcd restart
echo "$mode" > last-switch
'''


def windows_path(path):
    return subprocess.check_output(['wslpath', '-w', str(path)], text=True).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['profile', 'preparation', 'out', 'node', 'password-file']:
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--browser', help='Chrome path on the Node host; required for scale')
    parser.add_argument('--windows-node', action='store_true', help='Convert paths for a Windows node.exe run from WSL')
    parser.add_argument('--wsl-distro', default='Ubuntu')
    parser.add_argument('--wan', type=int)
    parser.add_argument('--lan', type=int)
    parser.add_argument('--contract-rev', type=int, default=16)
    parser.add_argument('--artifact', help='Optional separate LuCI artifact; exercise its signed installer and rejection cases')
    parser.add_argument('--usign', help='Existing host usign executable for temporary lab signatures')
    parser.add_argument('--maintenance', action='store_true')
    parser.add_argument('--plan', action='store_true', help='Validate local inputs without contacting the VM')
    args = parser.parse_args()
    if not args.maintenance or os.geteuid() != 0:
        parser.error('root and --maintenance required')
    profile = load_profile(args.profile)
    if profile['role'] not in ['scale', 'upgrade']:
        parser.error('only the two isolated lab VMs are permitted')
    if profile['role'] == 'scale' and (not args.browser or args.wan != 500 or args.lan != 1000):
        parser.error('scale case requires browser and the prepared 500 WAN / 1000 IP workload')
    if profile['role'] == 'upgrade' and (args.wan is not None or args.lan is not None):
        parser.error('upgrade case makes no load claim')
    if not pathlib.Path(args.node).is_file() or not pathlib.Path(args.password_file).is_file():
        parser.error('existing Node executable and private password file required')
    if not re.fullmatch(r'[A-Za-z0-9_.-]+', args.wsl_distro):
        parser.error('invalid WSL distribution')
    original, patched = preparation(args.preparation)
    if args.artifact:
        if not args.usign or not pathlib.Path(args.usign).is_file(): parser.error('--artifact requires existing --usign')
        verified_files(args.artifact, original, patched)
    elif args.usign: parser.error('--usign requires --artifact')
    out = pathlib.Path(args.out).resolve()
    if out.is_relative_to(RIG.parent): parser.error('evidence must be outside the public repository')
    out.mkdir(parents=True, exist_ok=False, mode=0o700)
    report = {'schema': 1, 'case': 'luci-stats-original-patched-original', 'complete': False,
              'target': profile['name'], 'ssh': f"127.0.0.1:{profile['port']}",
              'toolHashes': source_hashes(), 'profileSha256': fingerprint(args.profile),
              'preparationSha256': fingerprint(args.preparation), 'originalSha256': digest(original),
              'patchedSha256': digest(patched), 'rollbackProved': False, 'retainedPatch': False,
              'children': [], 'statsProbes': [], 'qualification': 'VM file transition and UI; not IPv6 traffic or capacity qualification'}
    vm = LabSession(profile, out, report)
    vm.save()
    armed = False
    validate_page = runpy.run_path(str(RIG / 'transport-vm.py'))['validate_page']

    def snapshot(label):
        values = {}
        for key, command in SNAPSHOTS.items():
            result = vm.run(label+'-'+key, command)
            vm.check(label+' '+key+' readable without command errors', not result.stderr and bool(result.stdout.strip()))
            values[key] = result.stdout.decode()
        return values

    def inventory(label):
        if profile['role'] != 'scale': return None
        value = {}
        for obj, field, count, extra in [('bm.pppoe', 'sessions', args.wan, {}),
                ('bm.wanbind', 'assignments', args.lan, {'instance': 'rig_clients'})]:
            rows = []
            while len(rows) < count:
                reply = vm.call(label+'-'+field+'-'+str(len(rows)), obj, field, {**extra, 'offset': len(rows), 'limit': 500})
                chunk, _ = validate_page(reply, field, len(rows), 500, count, field == 'sessions')
                rows.extend(chunk)
            value[field] = rows
        vm.check(label+' full connected workload', len({v['section'] for v in value['sessions']}) == args.wan
                 and all(v['status'] == 'up' for v in value['sessions'])
                 and len({v['ip'] for v in value['assignments']}) == args.lan
                 and len({v['mac'] for v in value['assignments']}) == args.lan
                 and all(v['wanStatus'] == 'bound' for v in value['assignments']))
        (out/(label+'-workload.json')).write_text(json.dumps(value, indent=2)+'\n')
        return {'sessions': sorted((v['section'], v['ip']) for v in value['sessions']),
                'assignments': sorted((v['ip'], v['mac'], v['wan'], v['table']) for v in value['assignments'])}

    def stable(label, file_sha):
        vm.check(label+' LuCI hash', vm.read(label+'-luci-sha', 'sha256sum '+TARGET).decode().split()[0] == file_sha)
        vm.check(label+' LuCI metadata', vm.read(label+'-luci-stat', METADATA) == report['metadata'].encode())
        current = snapshot(label)
        for key, before in report['before'].items():
            vm.check(label+' preserves '+key, current[key] == before)
        vm.check(label+' preserves IP/WAN mapping', inventory(label) == report['beforeWorkload'])

    def stats(label):
        def publishers(suffix):
            # CLI list with a nonmatching pattern exits with NOT_FOUND.
            # Listing names successfully then filtering distinguishes empty from unread.
            objects = vm.read(label+'-ipv6-'+suffix, 'ubus list').decode().splitlines()
            vm.check(label+' ubus object list readable', 'luci' in objects and 'system' in objects)
            return sorted(v[8:] for v in objects if v.startswith('odhcp6c.') and len(v) > 8)
        expected = publishers('publishers')
        for index in range(3):
            start = time.monotonic()
            value = vm.call(label+'-stats-'+str(index), 'luci', 'getOdhcp6cStats')
            elapsed = round((time.monotonic()-start)*1000, 3)
            vm.check(label+' stats match current IPv6 publishers', isinstance(value.get('result'), dict)
                     and sorted(value['result']) == expected and all(isinstance(v, dict) for v in value['result'].values()))
            report['statsProbes'].append({'label': label, 'elapsedMs': elapsed, 'publishedInterfaces': expected})
        vm.check(label+' IPv6 publisher list unchanged', publishers('after') == expected)

    def child(label, script, extra):
        convert = windows_path if args.windows_node else str
        directory = out/label
        argv = [args.node, convert(RIG/script), '--profile', convert(pathlib.Path(args.profile).resolve()),
                '--out', convert(directory), '--password-file', args.password_file]
        if args.windows_node: argv += ['--wsl-distro', args.wsl_distro]
        argv += extra
        record = {'label': label, 'result': str(directory/'result.json'), 'complete': False}
        report['children'].append(record); vm.save()
        try:
            record['exit'] = execute(argv, out/(label+'.stdout'), out/(label+'.stderr'), 240,
                                     'maintenance', profile['role'], cwd=RIG.parent)
            result = json.loads((directory/'result.json').read_text())
            record['resultSha256'] = fingerprint(directory/'result.json')
            record['complete'] = record['exit'] == 0 and result.get('complete') is True and result.get('sessionDestroyed') is True
        except Exception as error:
            record['error'] = f'{type(error).__name__}: {error}'
        vm.save()

    with target_lock(profile):
        try:
            if args.plan:
                report['planReady'] = True
                report['state'] = 'planned; no VM contact'
                vm.save()
                print(json.dumps({'planReady': True, 'target': report['target'], 'ssh': report['ssh']}))
                return 0
            vm.ownership()
            board = vm.call('board', 'system', 'board')
            vm.check('pinned VM firmware', board['hostname'] == vm.hostname and 'QEMU' in board['model']
                     and board['release']['version'] == '25.12.5' and board['release']['target'] == 'x86/64'
                     and board['release']['revision'] == 'r33051-f5dae5ece4')
            report['board'] = board
            vm.run('regular-original', 'test -f '+TARGET+' && test ! -L '+TARGET)
            vm.check('original file matches reviewed preparation', vm.read('original', 'cat '+TARGET) == original)
            report['metadata'] = vm.read('original-stat', METADATA).decode()
            vm.check('root-owned regular firmware mode', report['metadata'].strip() in ['644:0:0', '755:0:0'])
            report['before'] = snapshot('before')
            report['beforeWorkload'] = inventory('before')
            vm.console('test "$(cat /proc/sys/kernel/random/boot_id)" = '+shlex.quote(report['before']['boot'].strip()), 'preflight')
            if profile['role'] == 'upgrade': stats('original')
            else: report['originalStats'] = 'Known aggregate timeout; not replayed on the loaded VM. Original bytes verified.'
            vm.run('prepare', 'umask 077; mkdir '+vm.remote+' && cp -p '+TARGET+' '+vm.remote+'/original.uc')
            vm.upload('patched.uc', patched)
            vm.upload('files.sha256', (digest(original)+'  original.uc\n'+digest(patched)+'  patched.uc\n').encode())
            vm.run('backup-config', 'tar -C / -cf '+vm.remote+'/config.tar etc/config')
            backup = vm.read('backup-bytes', 'cat '+vm.remote+'/config.tar')
            private = vm.root/'recovery'/vm.stamp
            private.mkdir(parents=True, exist_ok=False, mode=0o700)
            for name, data in [('config.tar', backup), ('original.uc', original), ('patched.uc', patched)]:
                (private/name).write_bytes(data); os.chmod(private/name, 0o600)
            report['privateBackup'] = {'path': str(private), 'configSha256': digest(backup)}
            script = switch_script(vm.remote, vm.hostname, report['before']['boot'].strip(), digest(original), digest(patched))
            wrapper = '#!/bin/sh\nsh '+vm.remote+'/switch-body.sh "$@" 9>'+vm.remote+'/switch.lock\n'
            for name, text in [('switch-body.sh', script), ('switch.sh', wrapper)]:
                vm.upload(name, text.encode()); (private/name).write_text(text)
            watchdog = f'''#!/bin/sh
trap '' HUP
echo $$ > {vm.remote}/watchdog.pid
i=0
while [ "$i" -lt 450 ]; do
[ ! -f {vm.remote}/disarm ] || exit 0
sleep 2
i=$((i+1))
done
sh {vm.remote}/switch.sh original
'''
            vm.upload('watchdog.sh', watchdog.encode())
            vm.run('syntax', 'sh -n '+vm.remote+'/switch-body.sh && sh -n '+vm.remote+'/watchdog.sh && ucode -c -o '+vm.remote+'/compiled.uc '+vm.remote+'/patched.uc')
            vm.console('sh '+vm.remote+'/switch.sh verify', 'verify')
            vm.run('watchdog', 'sh '+vm.remote+'/watchdog.sh >'+vm.remote+'/watchdog.log 2>&1 </dev/null &')
            armed = True
            time.sleep(1)
            vm.run('watchdog-alive', 'kill -0 $(cat '+vm.remote+'/watchdog.pid)')
            report['retainedPatch'] = None  # Until the actual file is read after recovery.
            vm.save()
            if args.artifact:
                installer, trust = stage_and_check(vm, args.artifact, args.usign, original, patched)
                vm.run('signed-apply', installer+' apply '+trust)
                vm.run('signed-apply-idempotent', installer+' apply '+trust)
                vm.run('signed-restart', '/etc/init.d/rpcd restart'); time.sleep(3)
                stable('signed-first', digest(patched))
                stats('signed-first')
                vm.run('signed-rollback', installer+' rollback '+trust)
                vm.run('signed-rollback-idempotent', installer+' rollback '+trust)
                vm.run('signed-rollback-restart', '/etc/init.d/rpcd restart'); time.sleep(3)
                stable('signed-rollback', digest(original))
                report['artifact']['signedRollbackProved'] = True
                vm.run('signed-apply-again', installer+' apply '+trust)
                vm.run('signed-restart-again', '/etc/init.d/rpcd restart')
            else:
                vm.run('apply', 'sh '+vm.remote+'/switch.sh patched')
            time.sleep(3)
            stats('patched')
            stable('patched-before-ui', digest(patched))
            child('http', 'rpc-http.mjs', [])
            if profile['role'] == 'scale':
                for mode in ['rapid', 'settled']:
                    child('browser-'+mode, 'luci-browser.mjs', ['--browser', args.browser, '--lan', str(args.lan),
                          '--source', 'rig_clients', '--contract-rev', str(args.contract_rev), '--navigation-mode', mode])
            stable('patched-after-ui', digest(patched))
            vm.check('all HTTP/browser cases passed and sessions destroyed', all(v['complete'] for v in report['children']))
            vm.check('runner and inputs unchanged', report['toolHashes'] == source_hashes()
                     and report['profileSha256'] == fingerprint(args.profile)
                     and report['preparationSha256'] == fingerprint(args.preparation)
                     and preparation(args.preparation) == (original, patched))
            report['complete'] = True
        except (Exception, KeyboardInterrupt) as error:
            report['error'] = f'{type(error).__name__}: {error}'
        finally:
            if armed:
                try:
                    vm.console('sh '+vm.remote+'/switch.sh original', 'restore-original')
                    time.sleep(3)
                    stable('restored', digest(original))
                    report['retainedPatch'] = False
                    if profile['role'] == 'upgrade': stats('restored')
                    report['rollbackProved'] = True
                    vm.run('disarm', 'touch '+vm.remote+'/disarm')
                    time.sleep(3)
                    pid = vm.read('watchdog-pid', 'cat '+vm.remote+'/watchdog.pid').decode().strip()
                    vm.check('watchdog PID numeric', pid.isdigit())
                    vm.run('watchdog-exited', 'test ! -d /proc/'+pid)
                    report['watchdogExited'] = True
                except Exception as error:
                    report['recoveryError'] = f'{type(error).__name__}: {error}'
                    report['complete'] = False
            if args.artifact and 'artifact' in report:
                try:
                    vm.run('remove-lab-trust', 'rm -f '+vm.remote+'/luci-trust/bm-lab.pub '+vm.remote+'/luci-lab.pub')
                    report['artifact']['guestLabTrustRemoved'] = True
                except Exception as error:
                    report['artifact']['cleanupError'] = str(error); report['complete'] = False
            vm.save()
    print(json.dumps({key: report.get(key) for key in ['target', 'ssh', 'complete', 'rollbackProved', 'watchdogExited', 'error', 'recoveryError']}))
    print(str(out/'result.json'))
    return 0 if report['complete'] else 1


if __name__ == '__main__': raise SystemExit(main())
