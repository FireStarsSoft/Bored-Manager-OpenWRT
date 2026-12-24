#!/usr/bin/env python3
"""Measure one explicit backend on the owned load VM and restore ucode.

Uses the existing latency and actual client-forwarding primitives. One window
never qualifies automatic native selection, alternating A/B pairs or endurance.
"""
import argparse
import contextlib
import datetime as dt
import json
import os
import pathlib
import re
import runpy
import shlex
import signal
import threading
import time

from lab_session import LabSession, digest
from latency_summary import summarize
from backend_reference import BackendReference, reference_required, reference_complete
from rig_cases import RIG, load_profile, plan_case
from rig_runner import execute, fingerprint, save_json, source_hashes, target_lock
MEASURE = runpy.run_path(str(RIG/'measure-vm.py'))['main']


def inprocess_deadline_ready():
    """Never borrow an active outer timer or run a main-thread signal in a worker."""
    if (threading.current_thread() is not threading.main_thread()
            or not all(hasattr(signal, name) for name in
                       ('SIGALRM', 'ITIMER_REAL', 'getitimer', 'setitimer'))):
        raise ValueError('guarded in-process measurement needs a POSIX main-thread deadline')
    if signal.getitimer(signal.ITIMER_REAL) != (0.0, 0.0):
        raise ValueError('guarded measurement refuses an already active process timer')


@contextlib.contextmanager
def measurement_process_scope(seconds, role, *, cleanup_seconds=120):
    """Bound the same-process child without weakening the inherited kernel lease.

    The first expiry interrupts the collector; its own read-only final evidence
    gets at most cleanup_seconds before another expiry. On unwind the enclosing
    backend's existing watchdog/config recovery runs outside this child timer.
    Even a collector which catches the timeout cannot return a passing child.
    """
    if (type(seconds) not in (int, float) or seconds <= 0
            or type(cleanup_seconds) not in (int, float) or not 0 < cleanup_seconds <= 120):
        raise ValueError('bounded measurement and cleanup deadlines required')
    inprocess_deadline_ready()
    previous_handler = signal.getsignal(signal.SIGALRM)
    previous_timer = signal.getitimer(signal.ITIMER_REAL)
    previous_env = {key: os.environ.get(key) for key in ('RIG_TARGET', 'RIG_MODE')}
    expired = False

    def deadline(_number, _frame):
        nonlocal expired
        if not expired:
            expired = True
            signal.setitimer(signal.ITIMER_REAL, cleanup_seconds)
            raise TimeoutError('managed measurement exceeded its child wall deadline')
        raise TimeoutError('managed measurement cleanup exceeded its bounded deadline')

    try:
        signal.signal(signal.SIGALRM, deadline)
        os.environ.update(RIG_TARGET='router' if role == 'router' else 'vm', RIG_MODE='maintenance')
        signal.setitimer(signal.ITIMER_REAL, seconds)
        yield
        if expired:
            raise TimeoutError('managed measurement exceeded its child wall deadline')
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous_handler)
        signal.setitimer(signal.ITIMER_REAL, *previous_timer)
        for key, value in previous_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

SNAPSHOTS = dict(runpy.run_path(str(RIG/'luci-stats-vm.py'))['SNAPSHOTS'])
SNAPSHOTS['config'] = r'find /etc/config -type f ! -name bm_agent -exec sha256sum {} \; | sort'
SNAPSHOTS['module'] = r'find /usr/share/bm /usr/share/ucode/bm /www/bm -type f -exec sha256sum {} \; | sort'
SNAPSHOTS['luci'] = 'sha256sum /usr/share/rpcd/ucode/luci'
SNAPSHOTS['native'] = 'sha256sum /usr/lib/ucode/bmfast.so'
VALIDATE_PAGE = runpy.run_path(str(RIG/'transport-vm.py'))['validate_page']


def only_native_changed(before, after):
    return (before.count(b"option native '0'") == 1
            and before.replace(b"option native '0'", b"option native '1'") == after)


def completed(report):
    children = report.get('children', [])
    return (all(report.get(key) is True for key in
                ['measurementPassed', 'rollbackProved', 'watchdogExited', 'inputsUnchanged'])
            and not any(report.get(key) for key in ['error', 'recoveryError', 'provenanceError', 'peerProfileErrors'])
            and [row.get('label') for row in children] ==
                ['forwarding-before', 'latency', 'forwarding-after', 'forwarding-restored']
            and all(row.get('complete') is True for row in children)
            and (not reference_required(report) or reference_complete(report)))


def switch_script(remote, boot, original, candidate):
    if (not re.fullmatch(r'/tmp/bm-rig-transition-[0-9]+', remote)
            or not re.fullmatch(r'[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}', boot)
            or not all(re.fullmatch(r'[0-9a-f]{64}', h) for h in [original, candidate])):
        raise ValueError('unverified recovery path, boot or config hashes')
    return f'''#!/bin/sh
set -eu
cd '{remote}'
[ "$(cat /proc/sys/kernel/hostname)" = bm-scale-s500 ]
[ "$(cat /proc/sys/kernel/random/boot_id)" = '{boot}' ]
flock -x 9
sha256sum -c config.sha256
[ -f /etc/config/bm_agent ] && [ ! -L /etc/config/bm_agent ]
pending=$(uci -q changes bm_agent)
[ -z "$pending" ]
current=$(sha256sum /etc/config/bm_agent); current=${{current%% *}}
case "$current" in '{original}'|'{candidate}') ;; *) echo 'Unrecognized agent configuration; refusing overwrite' >&2; exit 1;; esac
mode=${{1:-original}}
case "$mode" in
verify) exit 0;;
original) file=original.config; expected='{original}';;
bmfast) file=candidate/bm_agent; expected='{candidate}';;
*) exit 1;;
esac
if [ "$current" != "$expected" ]; then
stage=$(mktemp /etc/config/.bm-backend.XXXXXX)
trap 'rm -f "$stage"' EXIT
cp -p original.config "$stage"
cat "$file" > "$stage"
echo "$expected  $stage" | sha256sum -c -
[ ! -L /etc/config/bm_agent ]
echo "$current  /etc/config/bm_agent" | sha256sum -c -
mv -f "$stage" /etc/config/bm_agent
fi
# Retry every service even if a previous attempt wrote the file but failed to
# restart a daemon. The configuration hash alone is not runtime recovery.
failed=0
for service in bm-agent bm-pppoe bm-wanbind; do
    PKG_UPGRADE=1 /etc/init.d/$service restart || failed=1
done
exit "$failed"
'''


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['profile', 'out', 'wire-clients']: parser.add_argument('--'+name, required=True)
    parser.add_argument('--backend', choices=['ucode', 'bmfast'], required=True)
    parser.add_argument('--wan', type=int, required=True)
    parser.add_argument('--lan', type=int, required=True)
    parser.add_argument('--samples', type=int, default=20)
    parser.add_argument('--interval-seconds', type=int, default=5)
    parser.add_argument('--minimum-passes', type=int, default=0)
    parser.add_argument('--maintenance', action='store_true')
    parser.add_argument('--plan', action='store_true')
    parser.add_argument('--peer-profile')
    parser.add_argument('--peer-profile-sha256')
    args = parser.parse_args(argv)
    if bool(args.peer_profile) != bool(args.peer_profile_sha256):
        parser.error('--peer-profile and --peer-profile-sha256 are required together')
    if not args.maintenance or os.geteuid() != 0: parser.error('root and explicit lab --maintenance required')
    profile = load_profile(args.profile)
    if profile['role'] != 'scale': parser.error('only bm-scale-s500 127.0.0.1:2222 is supported')
    if not 1 <= args.wan <= 500 or not 1 <= args.lan <= 1000: parser.error('reference load is 1..500 WAN / 1..1000 LAN client IPs')
    out = pathlib.Path(args.out).resolve()
    if out.is_relative_to(RIG.parent): parser.error('evidence must be outside the public repository')
    wire = pathlib.Path(args.wire_clients).resolve()
    options = {**vars(args), 'wire_clients': str(wire), 'include_dump': False}
    latency = plan_case('latency', profile, options, out/'latency/raw.json')
    transport = plan_case('forwarding', profile, options, out/'unused.json')
    if not wire.is_file(): parser.error('a verified real DHCP input file is required')
    managed_peer = None
    if args.peer_profile:
        from peer_profile import load_managed_profile
        managed_peer = load_managed_profile(args.peer_profile, args.peer_profile_sha256, profile)
        inprocess_deadline_ready()
    out.mkdir(parents=True, exist_ok=False, mode=0o700)
    report = {'schema': 1, 'case': 'backend-measurement-window', 'complete': False,
              'target': profile['name'], 'ssh': '127.0.0.1:2222', 'backend': args.backend,
              'startedAt': dt.datetime.now(dt.timezone.utc).isoformat(),
              'requestedLoad': {'wan': args.wan, 'lan': args.lan}, 'toolHashes': source_hashes(),
              'profileSha256': fingerprint(args.profile), 'wireSha256': fingerprint(wire),
              'rollbackProved': False, 'children': [], 'calibrated': False, 'qualified': False,
              'qualification': 'one window with forwarding and recovery; not 3 alternating pairs, other topologies or 24h endurance'}
    vm = LabSession(profile, out, report); vm.save()
    peer_guard = None
    if managed_peer is not None:
        report.update(peerProfile=managed_peer['pin'], peerProfileChecks=[], peerProfileErrors=[])
    armed = False
    initial_config = None
    reference = None

    def peer_check(label):
        if peer_guard is not None:
            try:
                report['peerProfileChecks'].append(peer_guard.verify(label)); vm.save()
            except (Exception, KeyboardInterrupt) as error:
                report['peerProfileErrors'].append(dict(label=label, error=type(error).__name__+': '+str(error)))
                vm.save(); raise

    def cleanup_peer_check(label):
        try:
            peer_check(label)
        except (Exception, KeyboardInterrupt):
            # Preserve the original failure and still run the owned guest recovery.
            pass

    def reference_state(label):
        if reference is None:
            return
        peer_check(label+'-reference-before')
        try:
            reference.capture(label)
        finally:
            cleanup_peer_check(label+'-reference-after')
        if report.get('peerProfileErrors'):
            raise ValueError('managed peer identity failed around reference '+label)

    def inventory(label):
        value = {}
        for obj, field, count, extra in [('bm.pppoe', 'sessions', args.wan, {}),
                ('bm.wanbind', 'assignments', args.lan, {'instance': 'rig_clients'})]:
            rows = []
            while len(rows) < count:
                reply = vm.call(label+'-'+field+'-'+str(len(rows)), obj, field, {**extra, 'offset': len(rows), 'limit': 500})
                chunk, _ = VALIDATE_PAGE(reply, field, len(rows), 500, count, field == 'sessions')
                rows.extend(chunk)
            value[field] = rows
        vm.check(label+' complete connected WAN/IP load', len({v['section'] for v in value['sessions']}) == args.wan
                 and all(v['status'] == 'up' for v in value['sessions'])
                 and len({v['ip'] for v in value['assignments']}) == args.lan
                 and len({v['mac'] for v in value['assignments']}) == args.lan
                 and all(v['wanStatus'] == 'bound' for v in value['assignments']))
        save_json(out/(label+'-inventory.json'), value)
        return {'sessions': sorted((v['section'], v['ip']) for v in value['sessions']),
                'assignments': sorted((v['ip'], v['mac'], v['wan'], v['table']) for v in value['assignments'])}

    def snapshot(label):
        values = {}
        for key, command in SNAPSHOTS.items():
            result = vm.run(label+'-'+key, command)
            vm.check(label+' readable '+key, not result.stderr and bool(result.stdout.strip()))
            values[key] = result.stdout.decode()
        return values

    def stable(label):
        current = snapshot(label)
        for key, value in report['before'].items(): vm.check(label+' preserves '+key, current[key] == value)
        vm.check(label+' preserves every IP/WAN mapping', inventory(label) == report['beforeInventory'])

    def ready(label, backend):
        end, attempt = time.monotonic()+180, 0
        while time.monotonic() < end:
            values = []
            for obj, method, body in [('bm.agent', 'info', {}), ('bm.pppoe', 'sessions', {'limit': 1}), ('bm.wanbind', 'info', {})]:
                response = vm.run(label+'-'+obj+'-'+str(attempt), 'ubus -t 15 call '+obj+' '+method+' '+shlex.quote(json.dumps(body)), expected=None)
                try: value = json.loads(response.stdout) if response.returncode == 0 else {}
                except ValueError: value = {}
                values.append(value if isinstance(value, dict) else {})
            agent, ppp, binder = values
            instance = next((v for v in binder.get('instances', []) if v.get('id') == 'rig_clients'), {})
            if (agent.get('interfaces', {}).get('complete') is True and ppp.get('read') is True
                    and ppp.get('complete') is True and ppp.get('total') == args.wan
                    and binder.get('read') is True and binder.get('complete') is True
                    and instance.get('bound') == args.lan and instance.get('waiting') == 0):
                fast = agent.get('native', {})
                vm.check(label+' expected compatible backend', agent.get('backend') == backend and fast.get('rulesSafe') is True
                         and fast.get('compatible') is True and fast.get('autoQualified') is False
                         and agent.get('guard', {}).get('armed') is False
                         and (backend != 'bmfast' or fast.get('available') is True and fast.get('abi') == 1))
                report[label+'Agent'] = agent
                return
            attempt += 1
            time.sleep(2)
        raise RuntimeError(label+' workload/readiness did not recover within 180 seconds')

    def child(label, case):
        peer_check(label+'-before')
        directory = out/label; directory.mkdir()
        plan = plan_case(case, profile, options, directory/'raw.json')
        row = {'label': label, 'plan': plan, 'complete': False}
        report['children'].append(row); vm.save()
        try:
            if case == 'latency' and managed_peer is not None:
                row.update(managedInProcess=True, childDeadlineSeconds=plan['timeoutSeconds'],
                           childCleanupDeadlineSeconds=120)
                with (directory/'stdout.log').open('x') as stdout, (directory/'stderr.log').open('x') as stderr:
                    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                        with measurement_process_scope(plan['timeoutSeconds'], profile['role']):
                            row['exit'] = MEASURE(plan['argv'][2:], lock_descriptor=lock_fd)
            else:
                row['exit'] = execute(plan['argv'], directory/'stdout.log', directory/'stderr.log', plan['timeoutSeconds'],
                                      'maintenance', profile['role'])
        except TimeoutError as error:
            row.update(timedOut=True, error=str(error)); vm.save()
            raise
        finally:
            cleanup_peer_check(label+'-after')
        if report.get('peerProfileErrors'):
            raise ValueError('managed peer identity failed around '+label)
        raw = json.loads((directory/'raw.json').read_text())
        row['rawSha256'] = fingerprint(directory/'raw.json')
        if case == 'latency':
            summary = summarize(raw); save_json(directory/'summary.json', summary)
            row['summaryPassed'] = summary['passed']
        row['complete'] = row['exit'] == 0 and raw.get('complete') is True and row.get('summaryPassed', True)
        vm.check(label+' actual evidence passed', row['complete'])

    with target_lock(profile) as lock_fd:
        try:
            if args.plan:
                report.update(planReady=True, state='planned; no VM contact', latency=latency, forwarding=transport,
                              livePeerVerified=False)
                vm.save(); print(json.dumps({'planReady': True, 'backend': args.backend})); return 0
            vm.ownership()
            if managed_peer is not None:
                from peer_profile import PeerProfileGuard
                peer_guard = PeerProfileGuard(vm, managed_peer, lock_fd)
                peer_check('initial')
            board = vm.call('board', 'system', 'board')
            vm.check('reference firmware and VM', board['hostname'] == vm.hostname and 'QEMU' in board['model']
                     and board['release']['version'] == '25.12.5' and board['release']['target'] == 'x86/64'
                     and board['release']['revision'] == 'r33051-f5dae5ece4')
            vm.run('no-uncommitted-agent-config', 'pending=$(uci -q changes bm_agent) && test -z "$pending" && test "$(uci get bm_agent.main.native)" = 0')
            if reference_required(report):
                context = managed_peer.get('mappingPolicy') if managed_peer is not None else None
                reference = BackendReference(vm, context=context)
            ready('before', 'ucode')
            report['before'] = snapshot('before')
            report['beforeInventory'] = inventory('before')
            reference_state('before')
            initial_config = vm.read('original-config', 'cat /etc/config/bm_agent')
            vm.console('test "$(cat /proc/sys/kernel/random/boot_id)" = '+shlex.quote(report['before']['boot'].strip()), 'preflight')
            vm.run('prepare', 'umask 077; mkdir '+vm.remote+' && mkdir '+vm.remote+'/candidate '+vm.remote+'/staging && cp -p /etc/config/bm_agent '+vm.remote+'/original.config && cp -p /etc/config/bm_agent '+vm.remote+'/candidate/bm_agent')
            uci = 'uci -c '+vm.remote+'/candidate -t '+vm.remote+'/staging '
            vm.run('candidate-flag', uci+'set bm_agent.main.native=1 && '+uci+'commit bm_agent')
            candidate = vm.read('candidate-config', 'cat '+vm.remote+'/candidate/bm_agent')
            before_export = vm.read('before-export', 'uci export bm_agent')
            after_export = vm.read('candidate-export', uci+'export bm_agent')
            vm.check('candidate changes only native flag', only_native_changed(before_export, after_export))
            vm.upload('config.sha256', (digest(initial_config)+'  original.config\n'+digest(candidate)+'  candidate/bm_agent\n').encode())
            private = vm.root/'recovery'/vm.stamp; private.mkdir(parents=True, mode=0o700)
            (private/'bm_agent').write_bytes(initial_config); os.chmod(private/'bm_agent', 0o600)
            report['privateBackup'] = {'path': str(private/'bm_agent'), 'sha256': digest(initial_config)}
            script = switch_script(vm.remote, report['before']['boot'].strip(), digest(initial_config), digest(candidate))
            vm.upload('switch-body.sh', script.encode())
            vm.upload('switch.sh', ('#!/bin/sh\nsh '+vm.remote+'/switch-body.sh "$@" 9>'+vm.remote+'/switch.lock\n').encode())
            loops = (latency['timeoutSeconds'] + 3*transport['timeoutSeconds'] + 1200 + 1)//2
            watchdog = f'''#!/bin/sh
trap '' HUP
echo $$ > {vm.remote}/watchdog.pid
i=0
while [ "$i" -lt {loops} ]; do
[ ! -f {vm.remote}/disarm ] || exit 0
sleep 2
i=$((i+1))
done
sh {vm.remote}/switch.sh original
'''
            report['watchdogSeconds'] = loops*2
            vm.upload('watchdog.sh', watchdog.encode())
            vm.run('syntax', 'sh -n '+vm.remote+'/switch-body.sh && sh -n '+vm.remote+'/watchdog.sh')
            vm.console('sh '+vm.remote+'/switch.sh verify', 'verify')
            vm.run('watchdog', 'sh '+vm.remote+'/watchdog.sh >'+vm.remote+'/watchdog.log 2>&1 </dev/null &')
            armed = True; time.sleep(1)
            vm.run('watchdog-alive', 'kill -0 $(cat '+vm.remote+'/watchdog.pid)')
            if args.backend == 'bmfast': vm.run('select-native', 'sh '+vm.remote+'/switch.sh bmfast', timeout=90)
            ready('selected', args.backend); stable('selected')
            child('forwarding-before', 'forwarding')
            reference_state('measurement-before')
            child('latency', 'latency')
            reference_state('measurement-after')
            child('forwarding-after', 'forwarding')
            reference_state('traffic-after')
            stable('measured')
            report['measurementPassed'] = True
        except (Exception, KeyboardInterrupt) as error:
            report['error'] = f'{type(error).__name__}: {error}'
        finally:
            cleanup_peer_check('cleanup-before')
            if armed:
                try:
                    vm.console('sh '+vm.remote+'/switch.sh original', 'restore-ucode')
                    ready('restored', 'ucode'); stable('restored')
                    vm.check('agent configuration restored byte-for-byte', vm.read('restored-config', 'cat /etc/config/bm_agent') == initial_config)
                    reference_state('restored-before')
                    child('forwarding-restored', 'forwarding')
                    reference_state('closing')
                    if reference is not None:
                        reference.close()
                    report['rollbackProved'] = True
                    vm.run('disarm', 'touch '+vm.remote+'/disarm'); time.sleep(3)
                    pid = vm.read('watchdog-pid', 'cat '+vm.remote+'/watchdog.pid').decode().strip()
                    vm.check('watchdog PID numeric', pid.isdigit())
                    vm.run('watchdog-exited', 'test ! -d /proc/'+pid)
                    report['watchdogExited'] = True
                except (Exception, KeyboardInterrupt) as error:
                    report['recoveryError'] = f'{type(error).__name__}: {error}'; report['complete'] = False
            cleanup_peer_check('cleanup-after')
            try:
                report['inputsUnchanged'] = (report['toolHashes'] == source_hashes()
                    and report['profileSha256'] == fingerprint(args.profile) and report['wireSha256'] == fingerprint(wire))
                vm.check('tool/profile/client input unchanged', report['inputsUnchanged'])
            except Exception as error:
                report['provenanceError'] = f'{type(error).__name__}: {error}'; report['complete'] = False
            report['finishedAt'] = dt.datetime.now(dt.timezone.utc).isoformat()
            report['complete'] = completed(report)
            vm.save()
    print(json.dumps({key: report.get(key) for key in ['target', 'ssh', 'backend', 'complete', 'rollbackProved', 'watchdogExited', 'error', 'recoveryError']}))
    print(str(out/'result.json'))
    return 0 if report['complete'] else 1


if __name__ == '__main__': raise SystemExit(main())
