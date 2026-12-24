#!/usr/bin/env python3
"""Trial the verified minimal netifd fix at 500 WAN/1000 IP, then cold-boot back.

Requires a successful empty-VM transition. Reuses the network and cold-boot
controllers with one uninterrupted parent lock and a persistent rollback kit.
The original firmware is never restarted into the loaded kernel during normal
rollback: its known flush failure would invalidate the restored baseline.
"""
import argparse
import contextlib
import datetime as dt
import json
import os
import pathlib
import runpy
import subprocess
import sys
import time

from lab_session import LabSession
from measurement_quality import process_identity
from netifd_flush import ORIGINAL_BINARY_SHA256, build_inputs, digest
from netifd_scale import switch_script, validate_kit
from network_recovery import kernel_proof
from rig_cases import RIG, load_profile
from rig_runner import fingerprint, save_json, source_hashes, target_lock
from scale_state import ReferenceState

NETWORK = runpy.run_path(str(RIG/'network-window.py'))['main']
COLD = runpy.run_path(str(RIG/'cold-boot-window.py'))['main']
CHECK_CHILD = runpy.run_path(str(RIG/'netifd-flush-vm.py'))['accepted_child']


def upgrade_proof(file, build):
    file = pathlib.Path(file).resolve(); value = json.loads(file.read_text())
    if (not all(value.get(k) is True for k in ['complete', 'restored', 'experimentComplete', 'inputsUnchanged', 'watchdogExited'])
            or value.get('watchdogFired') is not False or value.get('retainedPatch') is not False
            or value.get('case') != 'netifd-flush-transition' or value.get('target') != 'bm-upgrade-acceptance'
            or value.get('ssh') != '127.0.0.1:2223' or value.get('buildSha256') != fingerprint(build)):
        raise ValueError('same-build upgrade VM trial and rollback must finish first')
    expected = ([(f'original-before-{n}-1', n, n > 0) for n in [0, 1000, 2500]]
        + [(f'control-{n}-1', n, True) for n in [1000, 2500]] + [('patched-0-1', 0, False)]
        + [(f'patched-{n}-{r}', n, False) for r in range(1, 4) for n in [1000, 2500]]
        + [(f'original-after-{n}-1', n, n > 0) for n in [0, 1000, 2500]])
    if [row.get('label') for row in value['children']] != [row[0] for row in expected]:
        raise ValueError('upgrade trial matrix is incomplete')
    for row, (label, count, reproduced) in zip(value['children'], expected):
        child = file.parent/label/'result.json'
        if row.get('complete') is not True or fingerprint(child) != row['resultSha256']:
            raise ValueError('upgrade child evidence changed')
        CHECK_CHILD(json.loads(child.read_text()), count, reproduced)
    return dict(path=str(file), sha256=fingerprint(file), checks=len(expected))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['profile', 'build', 'upgrade-result', 'wire-clients', 'out']: parser.add_argument('--'+name, required=True)
    parser.add_argument('--maintenance', action='store_true'); parser.add_argument('--plan', action='store_true')
    args = parser.parse_args(); profile = load_profile(args.profile)
    if profile['role'] != 'scale' or not args.maintenance or (not args.plan and os.geteuid() != 0):
        parser.error('isolated scale VM, root and --maintenance required; --plan is offline')
    binaries = build_inputs(args.build); upgrade = upgrade_proof(args.upgrade_result, args.build)
    out, wire = pathlib.Path(args.out).resolve(), pathlib.Path(args.wire_clients).resolve()
    if out.is_relative_to(RIG.parent) or not wire.is_file(): parser.error('external evidence and fresh DHCP proof required')
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    report = dict(schema=1, case='netifd-flush-scale', complete=False, restored=False, trialOnly=True, applied=False,
        target=profile['name'], ssh='127.0.0.1:2222', backend='ucode', requestedLoad=dict(wan=500, lan=1000),
        startedAt=dt.datetime.now(dt.timezone.utc).isoformat(), toolHashes=source_hashes(),
        profileSha256=fingerprint(args.profile), buildSha256=fingerprint(args.build), wireSha256=fingerprint(wire),
        upgradeProof=upgrade, children=[], qualification='reference topology network recovery with firmware rollback; not endurance or production')
    vm = LabSession(profile, out, report); reader = ReferenceState(vm, 500, 1000); vm.save()
    if args.plan:
        report.update(planReady=True, state='planned; no VM contact'); vm.save()
        print(json.dumps({'planReady': True})); return 0
    watchdog = None; armed = False; before = None; prepared = False
    def running_binary(label, expected):
        value = vm.read(label, 'pid=$(pidof netifd) && test -n "$pid" && sha256sum /proc/$pid/exe').decode().split()[0]
        vm.check(label+' hash', value == expected)
    def child(label, function, extra, lock_fd):
        directory = out/label; row = dict(label=label, complete=False); report['children'].append(row); vm.save()
        argv = ['--profile', args.profile, '--out', str(directory), '--wire-clients', str(wire),
                '--wan', '500', '--lan', '1000', '--maintenance', *extra]
        with (out/(label+'.log')).open('x') as log, contextlib.redirect_stdout(log):
            row['exit'] = function(argv, lock_descriptor=lock_fd)
        value = json.loads((directory/'result.json').read_text())
        row.update(resultSha256=fingerprint(directory/'result.json'), complete=row['exit'] == 0 and value.get('complete') is True)
        vm.save(); vm.check(label+' full result', row['complete']); return value
    with target_lock(profile) as lock_fd:
        try:
            vm.ownership(); before = reader.read('before')
            kernel_proof(before['snapshot'], before['snapshot'], before['inventory'], before['inventory'], require_recreated=False)
            report['before'] = before; vm.save()
            running_binary('original-running', ORIGINAL_BINARY_SHA256)
            original = vm.read('original-binary', 'cat /sbin/netifd')
            vm.check('original file hash', digest(original) == ORIGINAL_BINARY_SHA256)
            board = vm.call('board', 'system', 'board')
            vm.check('pinned scale firmware', board['hostname'] == vm.hostname and 'QEMU' in board['model']
                and board['release']['target'] == 'x86/64' and board['release']['version'] == '25.12.5'
                and board['release']['revision'] == 'r33051-f5dae5ece4')
            vm.console('test "$(cat /proc/sys/kernel/random/boot_id)" = '+before['snapshot']['boot'].strip(), 'preflight')
            # Validate the boot/client proof before changing even an on-disk binary.
            dhcp = runpy.run_path(str(RIG/'dhcp-boot-vm.py'))['main']
            captured = out/'dhcp-before.json'
            with (out/'dhcp-before.log').open('x') as log, contextlib.redirect_stdout(log):
                code = dhcp(['--profile', args.profile, '--phase', 'capture', '--input', str(wire), '--output', str(captured),
                             '--clients', '1000', '--maintenance'], lock_descriptor=lock_fd)
            vm.check('fresh original DHCP identity', code == 0 and json.loads(captured.read_text()).get('complete') is True)
            vm.remote = '/root/bm-rig-netifd-'+vm.stamp
            vm.run('prepare', 'umask 077; mkdir '+vm.remote+' && cp -p /sbin/netifd '+vm.remote+'/netifd-original && tar -C /etc -cf '+vm.remote+'/backup.tar config bm')
            backup = subprocess.check_output(vm.ssh+['cat '+vm.remote+'/backup.tar'], timeout=60)
            private = vm.root/'recovery'/('netifd-'+vm.stamp); private.mkdir(mode=0o700, parents=True)
            for name, body in [('backup.tar', backup), ('netifd-original', original)]:
                with (private/name).open('xb') as stream: os.fchmod(stream.fileno(), 0o600); stream.write(body)
            report['privateRecovery'] = dict(path=str(private), backupSha256=digest(backup), originalSha256=digest(original))
            vm.check('config/state backup hash', vm.read('backup-hash', 'sha256sum '+vm.remote+'/backup.tar').decode().split()[0] == digest(backup))
            vm.upload('netifd-patched', binaries['patched']); vm.upload('config.sha256', before['snapshot']['config'].encode())
            script = switch_script(vm.remote, digest(before['snapshot']['config'].encode()), digest(binaries['patched']))
            vm.upload('switch.sh', script.encode()); vm.run('syntax', 'sh -n '+vm.remote+'/switch.sh')
            vm.run('linkage', '/lib/ld-musl-x86_64.so.1 --list '+vm.remote+'/netifd-patched')
            vm.console('sh '+vm.remote+'/switch.sh verify', 'verify'); prepared = True
            kit = dict(schema=1, target=vm.hostname, ssh='127.0.0.1:2222', remote=vm.remote,
                configSha256=digest(before['snapshot']['config'].encode()), patchedSha256=digest(binaries['patched']), switchSha256=digest(script.encode()))
            validate_kit(kit); kit_file = private/'kit.json'; save_json(kit_file, kit); report['kit'] = kit
            guard = private/'guard'; guard.mkdir(mode=0o700)
            start = process_identity({'path': str(os.getpid()), 'stat': pathlib.Path('/proc/self/stat').read_text()})[1]
            with (guard/'process.log').open('xb') as log:
                watchdog = subprocess.Popen([sys.executable, str(RIG/'netifd-flush-watchdog.py'), '--profile', args.profile,
                    '--kit', str(kit_file), '--kit-sha256', fingerprint(kit_file), '--directory', str(guard),
                    '--controller-pid', str(os.getpid()), '--controller-start', str(start)],
                    stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
            until = time.monotonic()+10
            while not (guard/'watchdog.json').exists() and watchdog.poll() is None and time.monotonic() < until: time.sleep(.1)
            vm.check('independent rollback watchdog armed', watchdog.poll() is None
                and json.loads((guard/'watchdog.json').read_text()).get('armed') is True)
            armed = True; vm.console('sh '+vm.remote+'/switch.sh patched', 'stage-patched')
            report['applied'] = True; vm.save()
            child('patched-network', NETWORK, ['--cycles', '3'], lock_fd)
            running_binary('patched-running', digest(binaries['patched']))
            report['patchedState'] = reader.read('patched-after'); report['networkRecoveryComplete'] = True; vm.save()
        except (Exception, KeyboardInterrupt) as error:
            report['error'] = type(error).__name__+': '+str(error)
        finally:
            if prepared:
                try:
                    vm.console('sh '+vm.remote+'/switch.sh original', 'stage-original')
                    if report.get('applied'):
                        # Reuse the complete cold-boot/DHCP/traffic controller;
                        # never restart the broken original into 2505 live rules.
                        value = child('rollback-cold-boot', COLD, ['--cycles', '1'], lock_fd)
                        last = value['cycles'][-1]['wireProof']
                        report['restoredWire'] = last
                    running_binary('restored-running', ORIGINAL_BINARY_SHA256)
                    after = reader.read('restored'); report['restoredState'] = after
                    for key in ['config', 'packages', 'firmware', 'module', 'luci', 'native', 'networkInit', 'nft', 'publishers']:
                        vm.check('restored '+key, after['snapshot'][key] == before['snapshot'][key])
                    report['restoredKernel'] = kernel_proof(before['snapshot'], after['snapshot'], before['inventory'],
                        after['inventory'], require_recreated=False, allow_remap=True)
                    report.update(restored=True, retainedPatch=False)
                    if armed:
                        (guard/'disarm').touch(exist_ok=False); code = watchdog.wait(timeout=10)
                        saved = json.loads((guard/'watchdog.json').read_text())
                        vm.check('watchdog exited without intervention', code == 0 and saved.get('complete') is True
                            and saved.get('fired') is False and saved.get('exitReason') == 'disarmed')
                        report.update(watchdogExited=True, watchdogFired=False)
                except (Exception, KeyboardInterrupt) as error:
                    report['recoveryError'] = type(error).__name__+': '+str(error)
                    if armed: report['watchdogRecoveryPending'] = str(guard/'watchdog.json')
            try:
                report['inputsUnchanged'] = (report['toolHashes'] == source_hashes() and report['profileSha256'] == fingerprint(args.profile)
                    and report['buildSha256'] == fingerprint(args.build) and report['wireSha256'] == fingerprint(wire)
                    and upgrade_proof(args.upgrade_result, args.build) == upgrade and build_inputs(args.build) == binaries)
            except Exception as error: report['provenanceError'] = str(error)
            report['complete'] = (report.get('networkRecoveryComplete') is True and report.get('restored') is True
                and report.get('watchdogExited') is True and report.get('watchdogFired') is False
                and report.get('inputsUnchanged') is True and not any(report.get(k) for k in ['error', 'recoveryError', 'provenanceError']))
            report['finishedAt'] = dt.datetime.now(dt.timezone.utc).isoformat(); vm.save()
    print(json.dumps({k: report.get(k) for k in ['complete', 'restored', 'error', 'recoveryError']}))
    return 0 if report['complete'] else 1


if __name__ == '__main__': raise SystemExit(main())
