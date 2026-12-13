#!/usr/bin/env python3
"""Run native parity from /tmp on the isolated VM, without installing native."""
import argparse
import datetime as dt
import hashlib
import json
import os
import pathlib
import re
import shlex
import subprocess
import time
from elapsed_clock import snapshot as clock_snapshot, interval as clock_interval

from observe import ssh_args


def require_vm(environment):
    if environment.get('RIG_TARGET') != 'vm' or environment.get('RIG_MODE') != 'maintenance':
        raise ValueError('requires RIG_TARGET=vm and RIG_MODE=maintenance')


def probe_timeout(value):
    if not re.fullmatch(r'[0-9]+', str(value)) or not 120 <= int(value) <= 900:
        raise argparse.ArgumentTypeError('probe timeout must be 120..900 seconds')
    return int(value)


def probe_runner(directory, timeout_ms):
    """One fresh ucode parent owns exactly one child, so its SIGCHLD is unambiguous."""
    if (not re.fullmatch(r'/tmp/bm-native-[A-Za-z0-9]{6,}', directory)
            or type(timeout_ms) is not int or not 1 <= timeout_ms <= 900000):
        raise ValueError('private probe directory and finite milliseconds required')
    argv = ['/usr/bin/ucode', '-L', directory + '/*.so', directory + '/probe.uc']
    return ("let code = system(" + json.dumps(argv) + ', ' + str(timeout_ms) + ');\n'
            "warn(sprintf('BM_NATIVE_CHILD_STATUS=%J\\n', code));\n"
            "exit(type(code) != 'int' ? 125 : code < 0 ? 128 - code : code);\n").encode()


def transfer_verified(run, remote, payload):
    if not re.fullmatch(r'/tmp/bm-native-[A-Za-z0-9]{6,}/(?:bmfast\.so|probe\.uc)', remote):
        raise ValueError('private native probe file required')
    digest = hashlib.sha256(payload).hexdigest()
    code, raw, error = run('cat > ' + shlex.quote(remote), payload)
    if code:
        raise RuntimeError('probe file transfer failed: ' + error)
    code, raw, error = run('sha256sum ' + shlex.quote(remote))
    if code or raw.split() != [digest, remote]:
        raise RuntimeError('probe file checksum mismatch: ' + remote)
    return {'sha256': digest, 'bytes': len(payload), 'transferVerified': True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['identity', 'known-hosts', 'module', 'output']:
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--probe-timeout', type=probe_timeout, default=120)
    args = parser.parse_args()
    require_vm(os.environ)
    ssh = ssh_args('vm', '127.0.0.1', 2222, args.identity, args.known_hosts)
    output = os.open(args.output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    evidence = {'schema': 1, 'at': dt.datetime.now(dt.timezone.utc).isoformat(), 'target': 'vm',
                'installed': False, 'ok': False, 'probeTimeoutSeconds': args.probe_timeout,
                'sourceSha256': {name: hashlib.sha256(pathlib.Path(__file__).with_name(name).read_bytes()).hexdigest()
                                 for name in ['native-vm.py', 'native-parity.uc', 'elapsed_clock.py', 'observe.py']}}
    temporary = None
    def run(command, data=None, timeout=120):
        result = subprocess.run(ssh + [command], input=data, capture_output=True, timeout=timeout)
        return result.returncode, result.stdout.decode(), result.stderr.decode()
    try:
        code, raw, error = run('ubus call system board')
        board = json.loads(raw)
        if code or board.get('release', {}).get('target') != 'x86/64' or 'QEMU' not in board.get('model', ''):
            raise RuntimeError('the endpoint is not the isolated QEMU x86/64 VM')
        evidence['board'] = board
        code, raw, error = run('mktemp -d /tmp/bm-native-XXXXXX')
        if code or not re.fullmatch(r'/tmp/bm-native-[A-Za-z0-9]{6,}', raw.strip()):
            raise RuntimeError('VM temporary directory was not created')
        temporary = raw.strip()
        evidence['artifacts'] = {}
        for name, payload in [('bmfast.so', pathlib.Path(args.module).read_bytes()),
                              ('probe.uc', pathlib.Path(__file__).with_name('native-parity.uc').read_bytes())]:
            evidence['artifacts'][name] = transfer_verified(run, temporary + '/' + name, payload)
        command = 'BM_NATIVE_LEASES=' + shlex.quote(temporary + '/leases') + ' ucode -'
        probe_clock = clock_snapshot()
        try:
            code, raw, error = run(command, probe_runner(temporary, args.probe_timeout * 1000),
                                   args.probe_timeout + 20)
        except subprocess.TimeoutExpired as error:
            evidence['partialStderr'] = (error.stderr or b'').decode(errors='replace')
            evidence['timedOut'] = True
            raise
        finally:
            evidence['hostClockInterval'] = clock_interval(probe_clock)
            evidence['probeElapsedSeconds'] = evidence['hostClockInterval']['elapsedSeconds']
        evidence.update(exit=code, stderr=error)
        statuses = re.findall(r'^BM_NATIVE_CHILD_STATUS=(-?[0-9]+)$', error, re.M)
        evidence['childStatus'] = int(statuses[0]) if len(statuses) == 1 else None
        if evidence['childStatus'] is None:
            raise RuntimeError('remote watchdog did not return a child status')
        if evidence['childStatus'] < 0:
            evidence['terminatedSignal'] = -evidence['childStatus']
            evidence['timedOut'] = (evidence['childStatus'] == -9 and
                                    evidence['probeElapsedSeconds'] >= args.probe_timeout)
            raise RuntimeError('native probe terminated by signal ' + str(evidence['terminatedSignal']))
        try:
            evidence['result'] = json.loads(raw)
        except ValueError:
            evidence['raw'] = raw[:16384]
            raise
        code, raw, error = run('ubus call bm.agent info')
        evidence['agentAfter'] = json.loads(raw)
        evidence['ok'] = evidence['exit'] == 0 and evidence['result'].get('ok') is True and code == 0 and evidence['agentAfter'].get('backend') == 'ucode'
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
        evidence['error'] = str(error)
    finally:
        if temporary:
            try:
                code, raw, error = run('rm -f ' + shlex.quote(temporary + '/bmfast.so') + ' ' + shlex.quote(temporary + '/leases') + ' ' + shlex.quote(temporary + '/probe.uc') + ' && rmdir ' + shlex.quote(temporary))
                evidence['cleanup'] = {'exit': code, 'error': error}
            except (OSError, subprocess.TimeoutExpired) as error:
                code = 1
                evidence['cleanup'] = {'exit': None, 'error': str(error)}
            if code:
                evidence['ok'] = False
        with os.fdopen(output, 'w') as stream:
            json.dump(evidence, stream, indent=2)
            stream.write('\n')
    print(json.dumps({'ok': evidence['ok'], 'evidence': args.output, 'installed': False}))
    return 0 if evidence['ok'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
