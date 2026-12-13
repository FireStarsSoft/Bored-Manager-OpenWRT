#!/usr/bin/env python3
"""Check original/control/patched/original netifd on the empty upgrade VM.

The existing rule diagnostic owns fixture injection, restart, kernel evidence
and exact cleanup. One parent target lock stays held across every transition.
No package installation, production target or retained firmware change.
"""
import argparse
import datetime as dt
import json
import os
import pathlib
import runpy
import subprocess
import time

from lab_session import LabSession, digest
from netifd_flush import ORIGINAL_BINARY_SHA256, build_inputs, switch_script
from rig_cases import RIG, load_profile
from rig_runner import fingerprint, save_json, source_hashes, target_lock

PROBE = runpy.run_path(str(RIG/'network-default-probe.py'))


def accepted_child(result, count, expected):
    if not (result.get('complete') is True and result.get('restored') is True
            and result.get('inputsUnchanged') is True and result.get('watchdogExited') is True
            and result.get('watchdogFired') is False and result.get('fixtureRuleCount') == count
            and type(result.get('reproduced')) is bool and result['reproduced'] == expected
            and not any(result.get(k) for k in ['error', 'recoveryError', 'watchdogError'])):
        raise ValueError('rule diagnostic did not prove the expected outcome and restoration')
    observed = result.get('observedAfterRestart', {})
    if not expected and (observed.get('fixtureRemaining') != 0
            or observed.get('defaults') != dict(local=1, main=1, default=1)
            or observed.get('defaultMissing') != []
            or observed.get('defaultExcess') != dict(local=0, main=0, default=0)):
        raise ValueError('patched kernel did not flush every fixture with exact defaults')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['profile', 'build', 'out']: parser.add_argument('--'+name, required=True)
    parser.add_argument('--maintenance', action='store_true')
    parser.add_argument('--plan', action='store_true')
    args = parser.parse_args(); profile = load_profile(args.profile)
    if profile['role'] != 'upgrade' or not args.maintenance or (not args.plan and os.geteuid() != 0):
        parser.error('only the empty upgrade VM with root and --maintenance; --plan is offline')
    binaries = build_inputs(args.build)
    out = pathlib.Path(args.out).resolve()
    if out.is_relative_to(RIG.parent): parser.error('external evidence directory required')
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    report = dict(schema=1, case='netifd-flush-transition', complete=False, restored=False,
        target=profile['name'], ssh='127.0.0.1:2223', trialOnly=True, retainedPatch=None,
        startedAt=dt.datetime.now(dt.timezone.utc).isoformat(), toolHashes=source_hashes(),
        profileSha256=fingerprint(args.profile), buildSha256=fingerprint(args.build), children=[],
        qualification='empty VM firmware flush and rollback; not 500-WAN recovery or endurance')
    vm = LabSession(profile, out, report); vm.save()
    if args.plan:
        report.update(planReady=True, state='planned; no VM contact'); vm.save()
        print(json.dumps({'planReady': True})); return 0
    armed = False
    def snapshot(label):
        value = {key: vm.read(label+'-'+key, command).decode() for key, command in PROBE['SNAPSHOTS'].items()}
        save_json(out/(label+'-snapshot.json'), value); return value
    def child(kind, count, repeat, expected, descriptor):
        label = f'{kind}-{count}-{repeat}'; directory = out/label
        row = dict(label=label, complete=False, expectedReproduced=expected)
        report['children'].append(row); vm.save()
        row['exit'] = PROBE['main'](['--profile', args.profile, '--out', str(directory),
            '--rules', str(count), '--maintenance'], lock_descriptor=descriptor)
        value = json.loads((directory/'result.json').read_text())
        row.update(resultSha256=fingerprint(directory/'result.json'), reproduced=value.get('reproduced'),
                   observedAfterRestart=value.get('observedAfterRestart'))
        vm.save(); accepted_child(value, count, expected)
        vm.check(label+' child exit', row['exit'] == 0)
        row['complete'] = True; vm.save()
    def switch(kind, label):
        vm.console('sh '+vm.remote+'/switch.sh '+kind, label, seconds=180)
        until = time.monotonic()+120
        while True:
            try:
                got = vm.read(label+'-running-hash', 'pid=$(pidof netifd) && test -n "$pid" && sha256sum /proc/$pid/exe').decode().split()[0]
                wanted = ORIGINAL_BINARY_SHA256 if kind == 'original' else digest(binaries[kind])
                vm.check(label+' running binary identity', got == wanted)
                vm.call(label+'-board', 'system', 'board'); return
            except (ValueError, RuntimeError, subprocess.TimeoutExpired):
                if time.monotonic() >= until: raise
                time.sleep(2)
    with target_lock(profile) as descriptor:
        try:
            vm.ownership(); board = vm.call('board', 'system', 'board')
            vm.check('exact firmware and VM', board['hostname'] == vm.hostname and 'QEMU' in board['model']
                and board['release']['version'] == '25.12.5' and board['release']['target'] == 'x86/64'
                and board['release']['revision'] == 'r33051-f5dae5ece4')
            before = snapshot('before'); report['before'] = before
            PROBE['inventory'](before['rules'], 0)
            vm.run('original-regular', 'test -f /sbin/netifd && test ! -L /sbin/netifd')
            original = vm.read('original-binary', 'cat /sbin/netifd')
            vm.check('pinned rollback binary', digest(original) == ORIGINAL_BINARY_SHA256)
            vm.console('test "$(cat /proc/sys/kernel/random/boot_id)" = '+before['boot'].strip(), 'preflight')
            for count in [0, 1000, 2500]: child('original-before', count, 1, count > 0, descriptor)
            vm.run('prepare', 'umask 077; mkdir '+vm.remote+' && cp -p /sbin/netifd '+vm.remote+'/netifd-original && tar -C /etc -cf '+vm.remote+'/config.tar config')
            backup = subprocess.check_output(vm.ssh+['cat '+vm.remote+'/config.tar'], timeout=40)
            private = vm.root/'recovery'/('netifd-flush-'+vm.stamp); private.mkdir(mode=0o700, parents=True)
            for name, body in [('config.tar', backup), ('netifd-original', original)]:
                with (private/name).open('xb') as stream: os.fchmod(stream.fileno(), 0o600); stream.write(body)
            report['privateBackup'] = dict(path=str(private), configSha256=digest(backup), binarySha256=digest(original))
            vm.check('configuration backup hash', vm.read('backup-hash', 'sha256sum '+vm.remote+'/config.tar').decode().split()[0] == digest(backup))
            for kind in ['control', 'patched']: vm.upload('netifd-'+kind, binaries[kind])
            vm.upload('files.sha256', ''.join(digest(body)+'  netifd-'+kind+'\n'
                for kind, body in [('original', original), ('control', binaries['control']), ('patched', binaries['patched'])]).encode())
            vm.upload('config.sha256', before['config'].encode())
            script = switch_script(vm.remote, vm.hostname, before['boot'].strip(), digest(before['config'].encode()),
                                   digest(binaries['control']), digest(binaries['patched']))
            vm.upload('switch-body.sh', script.encode())
            vm.upload('switch.sh', ('#!/bin/sh\nsh '+vm.remote+'/switch-body.sh "$@" 9>'+vm.remote+'/switch.lock\n').encode())
            vm.run('syntax', 'sh -n '+vm.remote+'/switch-body.sh')
            vm.run('linkage', '/lib/ld-musl-x86_64.so.1 --list '+vm.remote+'/netifd-patched')
            vm.console('sh '+vm.remote+'/switch.sh verify', 'verify')
            watchdog = f'''#!/bin/sh
trap '' HUP
echo $$ > {vm.remote}/watchdog.pid
i=0
while [ "$i" -lt 1200 ]; do
 [ ! -f {vm.remote}/disarm ] || exit 0
 sleep 2
 i=$((i+1))
done
touch {vm.remote}/fired
sh {vm.remote}/switch.sh original
'''
            vm.upload('watchdog.sh', watchdog.encode())
            vm.run('arm', 'sh '+vm.remote+'/watchdog.sh >'+vm.remote+'/watchdog.log 2>&1 </dev/null &')
            armed = True; time.sleep(1)
            vm.run('watchdog-alive', 'kill -0 $(cat '+vm.remote+'/watchdog.pid)')
            switch('control', 'apply-control')
            for count in [1000, 2500]: child('control', count, 1, True, descriptor)
            switch('patched', 'apply-patched')
            child('patched', 0, 1, False, descriptor)
            for repeat in range(1, 4):
                for count in [1000, 2500]: child('patched', count, repeat, False, descriptor)
            switch('original', 'restore-original')
            for count in [0, 1000, 2500]: child('original-after', count, 1, count > 0, descriptor)
            report['experimentComplete'] = True
        except (Exception, KeyboardInterrupt) as error:
            report['error'] = type(error).__name__+': '+str(error)
        finally:
            if armed:
                try:
                    switch('original', 'final-restore')
                    restored = snapshot('restored')
                    for key in [*PROBE['KEEP'], 'rules']:
                        vm.check('restored '+key, restored[key] == before[key])
                    vm.check('file rollback hash', vm.read('restored-hash', 'sha256sum /sbin/netifd').decode().split()[0] == ORIGINAL_BINARY_SHA256)
                    report.update(restored=True, retainedPatch=False)
                    vm.console('touch '+vm.remote+'/disarm', 'disarm'); time.sleep(3)
                    pid = vm.read('watchdog-pid', 'cat '+vm.remote+'/watchdog.pid').decode().strip()
                    vm.check('watchdog PID numeric', pid.isdigit()); vm.run('watchdog-exited', 'test ! -d /proc/'+pid)
                    fired = vm.run('watchdog-fired', 'test -e '+vm.remote+'/fired', expected=None)
                    vm.check('watchdog marker read', fired.returncode in [0, 1])
                    report.update(watchdogExited=True, watchdogFired=fired.returncode == 0)
                except (Exception, KeyboardInterrupt) as error:
                    report['recoveryError'] = type(error).__name__+': '+str(error)
            report['inputsUnchanged'] = (report['toolHashes'] == source_hashes()
                and report['profileSha256'] == fingerprint(args.profile) and report['buildSha256'] == fingerprint(args.build)
                and build_inputs(args.build) == binaries)
            report['complete'] = (report.get('experimentComplete') is True and report.get('restored') is True
                and report.get('watchdogExited') is True and report.get('watchdogFired') is False
                and report['inputsUnchanged'] and not report.get('error') and not report.get('recoveryError'))
            report['finishedAt'] = dt.datetime.now(dt.timezone.utc).isoformat(); vm.save()
    print(json.dumps({k: report.get(k) for k in ['complete', 'restored', 'error', 'recoveryError']}))
    return 0 if report['complete'] else 1


if __name__ == '__main__': raise SystemExit(main())
