#!/usr/bin/env python3
"""Record one read-only backend run on the isolated VM, with verified workload."""
import argparse
import contextlib
import hashlib
import json
import os
import pathlib
import shlex
import subprocess

from observe import ssh_args
from measurement_context import host_context, validate_context
from resource_limits import validate_limits
from peer_state import read_peer_state
from measurement_quality import quality_problems
from lab_session import LabSession
from rig_cases import load_profile
from rig_runner import fingerprint, source_hashes, target_lock, verify_target_lock


def dependency_hashes():
    return {name: hashlib.sha256(pathlib.Path(__file__).with_name(name).read_bytes()).hexdigest()
            for name in ['measurement_context.py', 'measurement_quality.py', 'pass_totals.py', 'resource_limits.py', 'observe.py', 'peer_state.py']}


def problems(result, sessions, assignments, backend='ucode', expected_samples=20, expected_instances=None):
    failures = []
    if expected_instances is not None:
        if (not isinstance(expected_instances,dict) or set(expected_instances)!={'rig_multi1','rig_multi2'}
                or any(type(n) is not int or n<1 for n in expected_instances.values())
                or sum(expected_instances.values())!=assignments or result.get('assignmentScope')!=''):
            failures.append('multi-instance assignment scope/counts differ')
    try:
        validate_limits(result.get('kernelLimitsBefore'), assignments)
    except ValueError as error:
        failures.append(str(error))
    if result.get('kernelLimitsBefore') != result.get('kernelLimitsAfter'):
        failures.append('kernel table limits changed during measurement')
    if result.get('agent', {}).get('backend') != backend:
        failures.append('agent backend differs from requested ' + backend)
    fast = result.get('backend', {})
    if backend == 'bmfast' and (fast.get('available') is not True or fast.get('abi') != 1):
        failures.append('measurement process is not using native ABI 1')
    if backend == 'ucode' and fast.get('available') is not False:
        failures.append('measurement process is not using ucode')
    if not result.get('processesRead'):
        failures.append('not all three daemons were read')
    if len(result.get('samples', [])) != expected_samples or result.get('requestedSamples',20) != expected_samples:
        failures.append(f'expected {expected_samples} samples')
    before = {row['path'] for row in result.get('cpuBefore', [])}
    after = {row['path'] for row in result.get('cpuAfter', [])}
    if before != after:
        failures.append('a daemon restarted during measurement')
    limits = result.get('platformLimitsBefore', {})
    if set(limits) != {'ubusd', 'netifd', 'odhcpd', 'dnsmasq'} or any(
            not row.get('processes') or any(not p.get('limits') for p in row['processes'])
            for row in limits.values() if row.get('running')):
        failures.append('platform daemon resource limits were not read')
    identity_limits = lambda scopes: {name: [(p.get('path'), p.get('limits')) for p in scope.get('processes', [])]
                                     for name, scope in scopes.items()}
    if identity_limits(limits) != identity_limits(result.get('platformLimitsAfter', {})):
        failures.append('platform daemon or resource limits changed during measurement')
    if not all(limits.get(name, {}).get('running') for name in ['ubusd', 'netifd', 'dnsmasq']):
        failures.append('ubusd, netifd or dnsmasq is not running')
    for index, sample in enumerate(result.get('samples', [])):
        if sample.get('dump', {}).get('skipped') is not True and sample.get('dump', {}).get('ok') is not True:
            failures.append(f'sample {index}: requested dump did not answer')
        for name in ['sessions', 'assignments', 'wanInfo', 'agent', 'pppoe', 'binding', 'links']:
            if sample.get(name, {}).get('ok') is not True:
                failures.append(f'sample {index}: {name} did not answer')
        page = sample.get('sessions', {}).get('value', {})
        if page.get('total') != sessions or page.get('read') is not True or page.get('complete') is not True:
            failures.append(f'sample {index}: session scope is incomplete or differs from requested load')
        rows = page.get('sessions', [])
        if len(rows) != min(sessions, 500) or any(row.get('status') != 'up' for row in rows):
            failures.append(f'sample {index}: sampled sessions are not all up')
        assigned = sample.get('assignments', {}).get('value', {})
        if assigned.get('total') != assignments or len(assigned.get('assignments', [])) != min(assignments, 500):
            failures.append(f'sample {index}: assignment scope differs from requested load')
        info = sample.get('wanInfo', {}).get('value', {})
        wanted=expected_instances if isinstance(expected_instances,dict) else {'rig_clients':assignments}
        instances=info.get('instances',[])
        if expected_instances is not None and (info.get('complete') is not True or len(instances)!=len(wanted)
                or {r.get('id') for r in instances}!=set(wanted)):
            failures.append(f'sample {index}: instance inventory differs')
        for name,count in wanted.items():
            instance=next((r for r in instances if r.get('id')==name),{})
            if info.get('read') is not True or instance.get('bound')!=count or instance.get('waiting')!=0:
                failures.append(f'sample {index}: binding instance {name} is not completely seated')
    return failures


def main(argv=None, *, lock_descriptor=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['identity', 'known-hosts', 'output']:
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--sessions', type=int, default=500)
    parser.add_argument('--assignments', type=int, default=500)
    parser.add_argument('--backend', choices=['ucode', 'bmfast'], default='ucode')
    parser.add_argument('--peer-work', help='owned rig work directory; defaults beside identity .secrets directory')
    parser.add_argument('--profile', help='scale profile required with managed peer pins')
    parser.add_argument('--peer-profile')
    parser.add_argument('--peer-profile-sha256')
    parser.add_argument('--samples', type=int, default=20,
                        help='20..120 observations; cached observations are not independent passes')
    parser.add_argument('--interval-seconds', type=int, default=5, help='1..60 seconds between observations')
    parser.add_argument('--minimum-passes', type=int, default=0, help='required new observed passes per daemon; 100 for A/B')
    parser.add_argument('--include-dump', action='store_true',
                        help='potentially disruptive aggregate dump; requires VM maintenance mode')
    args = parser.parse_args(argv)
    if bool(args.peer_profile) != bool(args.peer_profile_sha256):
        parser.error('--peer-profile and --peer-profile-sha256 are required together')
    if args.peer_profile and not args.profile:
        parser.error('--profile is required with managed peer pins')
    if not 20 <= args.samples <= 120:
        parser.error('samples must be 20..120')
    if not 1 <= args.interval_seconds <= 60 or not 0 <= args.minimum_passes < args.samples:
        parser.error('interval must be 1..60 and minimum passes must be 0..samples-1')
    if not 1 <= args.sessions <= 5000 or not 1 <= args.assignments <= 5000:
        parser.error('sessions and assignments must be 1..5000')
    if args.include_dump and (os.environ.get('RIG_TARGET') != 'vm' or os.environ.get('RIG_MODE') != 'maintenance'):
        parser.error('--include-dump requires RIG_TARGET=vm and RIG_MODE=maintenance')
    profile = load_profile(args.profile) if args.profile else None
    managed_peer = None
    if args.peer_profile:
        from peer_profile import load_ordinary_profile
        if profile['role'] != 'scale':
            parser.error('managed measurement requires the isolated scale profile')
        for option, key in [('identity', 'identity'), ('known_hosts', 'knownHosts')]:
            if pathlib.Path(getattr(args, option)).resolve() != pathlib.Path(profile[key]).resolve():
                parser.error('measurement credentials differ from managed scale profile')
        work = pathlib.Path(profile['rigRoot']) / 'work'
        if args.peer_work and pathlib.Path(args.peer_work).resolve() != work.resolve():
            parser.error('--peer-work differs from managed scale profile')
        args.peer_work = str(work)
        managed_peer = load_ordinary_profile(args.peer_profile, args.peer_profile_sha256, profile)
    if lock_descriptor is not None:
        if profile is None:
            parser.error('an inherited measurement lease requires --profile')
        verify_target_lock(profile, lock_descriptor)
    lease = (target_lock(profile) if managed_peer is not None and lock_descriptor is None
             else contextlib.nullcontext(lock_descriptor))
    with lease as lock_fd:
        return collect(args, profile, managed_peer, lock_fd)


def collect(args, profile, managed_peer, lock_fd):
    ssh = ssh_args('vm', '127.0.0.1', 2222, args.identity, args.known_hosts)
    fd = os.open(args.output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    result = {'complete': False, 'target': 'vm', 'calibrated': False, 'expectedBackend': args.backend,
              'ssh': '127.0.0.1:2222'}
    peer_guard = None
    if managed_peer is not None:
        result.update(peerProfile=managed_peer['pin'], toolHashes=source_hashes(),
                      profileSha256=fingerprint(args.profile), peerProfileChecks=[], peerProfileErrors=[])

    def peer_check(label):
        if peer_guard is None:
            return
        try:
            result['peerProfileChecks'].append(peer_guard.verify(label))
        except (Exception, KeyboardInterrupt) as error:
            result['peerProfileErrors'].append(dict(label=label, error=type(error).__name__+': '+str(error)))
            raise
    def read(command, data=None, timeout=30):
        return subprocess.run(ssh + [command], input=b'' if data is None else data,
                              capture_output=True, check=True, timeout=timeout).stdout
    def inventory():
        found = {}
        for obj, method, field, identity, expected, extra in [
            ('bm.pppoe', 'sessions', 'sessions', 'section', args.sessions, {}),
            ('bm.wanbind', 'assignments', 'assignments', 'ip', args.assignments, {'instance': 'rig_clients'}),
        ]:
            rows = []
            for offset in range(0, expected, 500):
                query = {**extra, 'offset': offset, 'limit': 500}
                reply = json.loads(read(f'ubus call {obj} {method} ' + shlex.quote(json.dumps(query))))
                if reply.get('total') != expected or (method == 'sessions' and
                        (reply.get('read') is not True or reply.get('complete') is not True)):
                    raise RuntimeError(f'{obj}.{method}: incomplete scope before/after measurement')
                page = reply.get(field, [])
                if len(page) != min(500, expected - offset):
                    raise RuntimeError(f'{obj}.{method}: missing rows at offset {offset}')
                rows.extend(page)
            if len({row[identity] for row in rows}) != expected:
                raise RuntimeError(f'{obj}.{method}: duplicate identities across pages')
            if method == 'sessions' and any(row.get('status') != 'up' for row in rows):
                raise RuntimeError('not all sessions are up')
            if method == 'assignments' and any(row.get('wanStatus') != 'bound' for row in rows):
                raise RuntimeError('not all clients are bound')
            found[field] = rows
        info = json.loads(read('ubus call bm.wanbind info'))
        if info.get('read') is not True:
            raise RuntimeError('WAN view is not yet fully read')
        return found
    try:
        if managed_peer is not None:
            from peer_profile import OrdinaryPeerProfileGuard
            reads = pathlib.Path(args.output).parent / 'peer-profile-reads'
            reads.mkdir(mode=0o700, exist_ok=False)
            peer_guard = OrdinaryPeerProfileGuard(LabSession(profile, reads, result), managed_peer, lock_fd)
        peer_check('initial')
        result['hostContext'] = host_context()
        result['measurementDependencyHashes'] = dependency_hashes()
        result['guestBootId'] = read('cat /proc/sys/kernel/random/boot_id').decode().strip()
        validate_context(result)
        board = json.loads(read('ubus call system board'))
        if board.get('release', {}).get('target') != 'x86/64' or 'QEMU' not in board.get('model', ''):
            raise RuntimeError('not the isolated QEMU VM')
        source = pathlib.Path(__file__).with_name('measure.uc').read_bytes()
        hashes = 'find /usr/share/ucode/bm -type f | sort | xargs sha256sum'
        installed_before = read(hashes).decode()
        config_hashes = ('sha256sum /etc/config/network /etc/config/dhcp /etc/config/firewall /etc/config/bm_* && '
                         'if [ -f /etc/sysctl.d/60-bm-scale.conf ]; then sha256sum /etc/sysctl.d/60-bm-scale.conf; '
                         'else echo absent:/etc/sysctl.d/60-bm-scale.conf; fi')
        config_before = read(config_hashes).decode()
        platform_hashes = ('sha256sum /etc/init.d/network /etc/init.d/dnsmasq '
                           '/usr/share/ucode/fw4.uc /usr/lib/ucode/rtnl.so /lib/functions/network.sh')
        result['platformSourceHashes'] = read(platform_hashes).decode()
        native_hash = 'if [ -f /usr/lib/ucode/bmfast.so ]; then sha256sum /usr/lib/ucode/bmfast.so; else echo absent; fi'
        result['nativeModuleHash'] = read(native_hash).decode().strip()
        result['installedPackages'] = read('apk info -v | sort').decode()
        result['inventoryBefore'] = inventory()
        peer_work = args.peer_work or pathlib.Path(args.identity).resolve().parent.parent / 'work'
        result['peerBefore'] = read_peer_state([row['ip'] for row in result['inventoryBefore']['sessions']], peer_work)
        command = f'BM_RIG_MEASURE_SAMPLES={args.samples} BM_RIG_MEASURE_INTERVAL={args.interval_seconds} ' + ('BM_RIG_MEASURE_DUMP=1 ucode -' if args.include_dump else 'ucode -')
        result.update(json.loads(read(command, source, timeout=max(240,args.samples*(args.interval_seconds+3)+30))))
        peer_check('measured')
        result['measurementSourceSha256'] = hashlib.sha256(source).hexdigest()
        result['measurementRunnerSha256'] = hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest()
        result['installedSourceHashes'] = installed_before
        result['configurationHashes'] = config_before
        result['requestedLoad'] = {'sessions': args.sessions, 'assignments': args.assignments}
        result['problems'] = problems(result, args.sessions, args.assignments, args.backend, args.samples)
        result['minimumPasses'] = args.minimum_passes
        result['problems'].extend(quality_problems(result, args.minimum_passes))
        if installed_before != read(hashes).decode():
            result['problems'].append('installed source changed during measurement')
        if result['measurementDependencyHashes'] != dependency_hashes():
            result['problems'].append('measurement dependencies changed during measurement')
        if config_before != read(config_hashes).decode():
            result['problems'].append('configuration changed during measurement')
        if result['platformSourceHashes'] != read(platform_hashes).decode():
            result['problems'].append('platform firmware or init scripts changed during measurement')
        if result['nativeModuleHash'] != read(native_hash).decode().strip() or result['installedPackages'] != read('apk info -v | sort').decode():
            result['problems'].append('native module or installed packages changed during measurement')
        result['inventoryAfter'] = inventory()
        result['peerAfter'] = read_peer_state([row['ip'] for row in result['inventoryAfter']['sessions']], peer_work)
        if result['hostContext'] != host_context() or result['guestBootId'] != read('cat /proc/sys/kernel/random/boot_id').decode().strip():
            result['problems'].append('host context or guest boot changed during measurement')
        result['complete'] = not result['problems']
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        result['error'] = str(error)
        result['complete'] = False
    finally:
        if peer_guard is not None:
            try:
                peer_check('final')
                if (result['toolHashes'] != source_hashes()
                        or result['profileSha256'] != fingerprint(args.profile)):
                    raise ValueError('managed measurement source or profile changed')
            except (Exception, KeyboardInterrupt) as error:
                result.setdefault('error', type(error).__name__+': '+str(error))
                result.setdefault('peerProfileCleanupErrors', []).append(type(error).__name__+': '+str(error))
                result['complete'] = False
            if result['peerProfileErrors']:
                result['complete'] = False
        with os.fdopen(fd, 'w') as stream:
            json.dump(result, stream, indent=2)
            stream.write('\n')
    print(json.dumps({k: result.get(k) for k in ['complete', 'problems', 'error']}))
    return 0 if result['complete'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
