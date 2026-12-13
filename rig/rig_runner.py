"""Persist fixed-case runs, retain failed evidence, and serialize a target."""
import contextlib
import datetime as dt
import hashlib
import json
import os
import pathlib
import signal
import subprocess

from elapsed_clock import now, clock_name
from rig_cases import RIG


def fingerprint(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


def source_hashes():
    return {p.name: fingerprint(p) for p in sorted(RIG.iterdir())
            if p.is_file() and p.suffix in ['.py', '.uc', '.sh', '.mjs', '.json', '.template']}


def save_json(path, value, *, compact=False):
    temp = path.with_suffix('.tmp')
    with temp.open('w', encoding='utf-8') as stream:
        if compact:
            # dumps uses the native one-shot encoder; dump iterates every small
            # token in Python even when no pretty-printing was requested.
            stream.write(json.dumps(value, separators=(',', ':'), ensure_ascii=False, allow_nan=False))
        else:
            json.dump(value, stream, indent=2, ensure_ascii=False, allow_nan=False)
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temp, path)


@contextlib.contextmanager
def target_lock(profile):
    # Kernel locks release on process death; a stale PID text never permits
    # bypassing a live lock. All bm-test cases share this lock, including reads.
    import fcntl
    work = pathlib.Path(profile['rigRoot']) / 'work'
    work.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (work / 'bm-test.lock').open('a+') as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise RuntimeError('another bm-test run owns this target; do not bypass its lock') from error
        stream.seek(0)
        stream.truncate()
        json.dump({'pid': os.getpid(), 'name': profile['name'], 'host': profile['host'], 'port': profile['port']}, stream)
        stream.flush()
        try:
            yield stream.fileno()
        finally:
            fcntl.flock(stream, fcntl.LOCK_UN)


def verify_target_lock(profile, descriptor):
    """Verify a controller's in-process lease without unlocking it on return.

    This is for composing helpers in the SAME process. Standalone CLIs always
    acquire their own lock; there is no command-line bypass or PID-file trust.
    """
    import fcntl
    import stat
    if type(descriptor) is not int or descriptor < 3:
        raise ValueError('invalid controller lock descriptor')
    path = pathlib.Path(profile['rigRoot'])/'work/bm-test.lock'
    actual, wanted = os.fstat(descriptor), path.stat()
    if (path.is_symlink() or not stat.S_ISREG(actual.st_mode)
            or (actual.st_dev, actual.st_ino) != (wanted.st_dev, wanted.st_ino)):
        raise ValueError('controller descriptor is not this target lock')
    record = json.loads(os.pread(descriptor, 4096, 0))
    if record != {'pid': os.getpid(), 'name': profile['name'], 'host': profile['host'], 'port': profile['port']}:
        raise ValueError('controller lock identity differs from this process/profile')
    # flock on the same open-file description is idempotent. Never unlock it
    # here: that would release the outer controller's protection as well.
    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)


def execute(argv, output, error_output, timeout, mode, role, cwd=None, *, on_start=None,
            resource_telemetry=False, resource_record=None):
    if type(resource_telemetry) is not bool:
        raise ValueError('explicit resource telemetry bool required')
    resources = None
    if resource_telemetry:
        import math
        import time
        from decision_session import _CommandResources
        from lab_session import _spool_exited
        if (type(resource_record) is not dict or type(timeout) not in (int, float)
                or not math.isfinite(timeout) or not 0 < timeout <= 7200):
            raise ValueError('retained telemetry record and original finite deadline required')
        if not all(hasattr(os,name) for name in ('waitid','P_PID','WEXITED','WNOHANG','WNOWAIT')):
            raise ValueError('owned pre-reap observation unavailable')
        resources = _CommandResources(resource_record)
    elif resource_record is not None:
        raise ValueError('resource record requires explicit telemetry opt-in')
    env = {**os.environ, 'RIG_TARGET': 'router' if role == 'router' else 'vm', 'RIG_MODE': mode,
           'PYTHONDONTWRITEBYTECODE': '1'}
    with output.open('xb') as stdout, error_output.open('xb') as stderr:
        process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                   env=env, start_new_session=True, cwd=cwd)
        try:
            if on_start is not None: on_start(process)
            if resources is None:
                return process.wait(timeout=timeout)
            deadline = time.monotonic()+timeout
            resources.value.update(commandDeadlineMonotonic=deadline,
                deadlineScope='original execute budget; observation never renews it')
            while True:
                # WNOWAIT reserves this exact child's PID until the original
                # wait. Sampling remains subject to its existing cadence/caps.
                exited = _spool_exited(process)
                resources.sample(process)
                remaining = deadline-time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(argv, timeout)
                if exited:
                    return process.wait(timeout=remaining)
                time.sleep(min(.01, remaining))
        except BaseException:
            # Stop only this runner's process group. An interrupted SSH write
            # can be uncertain remotely: retain that fact, never replay it.
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
            raise
        finally:
            if resources is not None:
                try: resources.finish(process)
                except BaseException as error:
                    resources.value.update(complete=False,
                        finalizationError=type(error).__name__+': '+str(error)[:256])
                    if isinstance(error,(KeyboardInterrupt,SystemExit)):raise


# Keep the default identity explicit; caller-supplied executors retain their
# existing ownership, transport and telemetry contract.
_DEFAULT_EXECUTE = execute


def managed_latency_default(plan, profile, out, options, lock_descriptor):
    """Compose the original managed measurement under this process's lease."""
    import io
    import runpy
    import sys
    import time
    from rig_cases import plan_case
    if plan != plan_case('latency', profile, options, out / 'raw.json'):
        raise ValueError('managed latency requires the exact original plan and argv')
    verify_target_lock(profile, lock_descriptor)
    deadline = time.monotonic() + plan['timeoutSeconds']
    previous_bytecode = sys.dont_write_bytecode
    previous_environment = os.environ.get('PYTHONDONTWRITEBYTECODE')
    try:
        # The current interpreter must also avoid bytecode writes while loading
        # the same original helper used by the owned forwarding controller.
        sys.dont_write_bytecode = True
        os.environ['PYTHONDONTWRITEBYTECODE'] = '1'
        original = runpy.run_path(str(RIG / 'backend-window.py'))
        with (out / 'stdout.log').open('xb') as stdout_raw, (out / 'stderr.log').open('xb') as stderr_raw:
            with (io.TextIOWrapper(stdout_raw, encoding='utf-8', write_through=True) as stdout,
                  io.TextIOWrapper(stderr_raw, encoding='utf-8', write_through=True) as stderr):
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    # Both phases fit INSIDE the original executor's total wall
                    # budget. The existing helper retains swallowed-expiry failure.
                    remaining = deadline - time.monotonic()
                    if remaining <= 120:
                        raise TimeoutError('managed latency has no original collection and cleanup reserve')
                    with original['measurement_process_scope'](remaining - 120, profile['role'], cleanup_seconds=120):
                        os.environ['RIG_MODE'] = plan['mode']
                        try:
                            result = original['MEASURE'](plan['argv'][2:], lock_descriptor=lock_descriptor)
                        except SystemExit as error:
                            # Match a POSIX Python CLI exit without escaping the
                            # runner's failed/raw-evidence publication path.
                            if error.code is None:
                                result = 0
                            elif isinstance(error.code, int):
                                result = error.code & 255
                            else:
                                print(error.code, file=sys.stderr)
                                result = 1
    finally:
        sys.dont_write_bytecode = previous_bytecode
        if previous_environment is None:
            os.environ.pop('PYTHONDONTWRITEBYTECODE', None)
        else:
            os.environ['PYTHONDONTWRITEBYTECODE'] = previous_environment
    if time.monotonic() >= deadline:
        raise TimeoutError('managed latency exceeded its original total wall budget')
    return result


def run_case(plan, profile, out, options, executor=execute, *, lock_descriptor=None):
    out = pathlib.Path(out).resolve()
    if out.is_relative_to(RIG.parent):
        raise ValueError('evidence must be outside the public repository')
    # Directory reuse is rejected even if a prior process left a partial run.
    out.mkdir(parents=True, exist_ok=False, mode=0o700)
    report = {'schema': 1, 'state': 'running', 'complete': False, 'calibrated': False,
              'startedAt': dt.datetime.now(dt.timezone.utc).isoformat(), 'plan': plan,
              'toolHashes': source_hashes(), 'profileSha256': fingerprint(profile['profilePath']),
              'elapsedClock': clock_name(), 'inputs': {}, 'exitCode': None}
    raw = out / 'raw.json'
    save_json(out / 'result.json', report)
    start = now()
    try:
        for name in ['identity', 'knownHosts']:
            if not pathlib.Path(profile[name]).is_file():
                raise ValueError(f'{name} not found; register/pin credentials before testing')
        if options.get('wire_clients'):
            wire = pathlib.Path(options['wire_clients']).resolve()
            report['inputs']['wireClients'] = {'path': str(wire), 'sha256': fingerprint(wire)}
        if options.get('cached_addresses'):
            cached = pathlib.Path(options['cached_addresses']).resolve()
            pin = options.get('cached_addresses_sha256')
            if fingerprint(cached) != pin:
                raise ValueError('historical DHCP capture checksum changed')
            report['inputs']['cachedAddresses'] = {'path': str(cached), 'sha256': pin}
        if options.get('reacquire_addresses'):
            historical = pathlib.Path(options['reacquire_addresses']).resolve()
            pin = options.get('reacquire_addresses_sha256')
            if fingerprint(historical) != pin:
                raise ValueError('historical DHCP renewal checksum changed')
            report['inputs']['reacquireAddresses'] = {'path': str(historical), 'sha256': pin}
        if lock_descriptor is not None: verify_target_lock(profile, lock_descriptor)
        with (target_lock(profile) if lock_descriptor is None else contextlib.nullcontext(lock_descriptor)) as held_descriptor:
            save_json(out / 'result.json', report)
            managed = (plan['case'] == 'latency' and executor is _DEFAULT_EXECUTE and
                       (options.get('peer_profile') or options.get('peer_profile_sha256') or
                        any(type(word) is str and word.startswith('--peer-profile') for word in plan['argv'])))
            if managed:
                report['exitCode'] = managed_latency_default(plan, profile, out, options, held_descriptor)
            else:
                report['exitCode'] = executor(plan['argv'], out / 'stdout.log', out / 'stderr.log',
                                              plan['timeoutSeconds'], plan['mode'], profile['role'])
            if raw.is_file():
                report['rawSha256'] = fingerprint(raw)
                value = json.loads(raw.read_text(encoding='utf-8'))
                report['rawComplete'] = value.get('complete') is True
            else:
                raise ValueError('test produced no raw evidence')
            report['sourceUnchanged'] = report['toolHashes'] == source_hashes()
            report['profileUnchanged'] = report['profileSha256'] == fingerprint(profile['profilePath'])
            report['inputsUnchanged'] = all(fingerprint(v['path']) == v['sha256'] for v in report['inputs'].values())
            if plan['case'] == 'latency':
                from latency_summary import summarize
                summary = summarize(value)
                save_json(out / 'summary.json', summary)
                report['summarySha256'] = fingerprint(out / 'summary.json')
                report['summaryPassed'] = summary['passed']
            report['complete'] = (report['exitCode'] == 0 and report['rawComplete']
                                  and report['sourceUnchanged'] and report['profileUnchanged']
                                  and report['inputsUnchanged'] and report.get('summaryPassed', True))
            report['state'] = 'passed' if report['complete'] else 'failed'
    except (Exception, KeyboardInterrupt) as error:
        report['state'] = 'interrupted' if isinstance(error, (KeyboardInterrupt, subprocess.TimeoutExpired)) else 'failed'
        report['error'] = f'{type(error).__name__}: {error}'
        if plan['mode'] == 'maintenance':
            report['recovery'] = 'Inspect raw evidence and target before retrying; an interrupted write may have taken effect.'
    finally:
        report['elapsedSeconds'] = now() - start
        report['finishedAt'] = dt.datetime.now(dt.timezone.utc).isoformat()
        save_json(out / 'result.json', report)
    return report
