#!/usr/bin/env python3
"""Raise live ubusd/netifd FD limits in the isolated VM for explicit scale tests.

Does not edit firmware init scripts or production defaults. A daemon restart
loses this setting; evidence must record the live limits used for each run.
"""
import argparse
import json
import os
import re
import subprocess

from observe import ssh_args


def require_vm(environment):
    if environment.get('RIG_TARGET') != 'vm' or environment.get('RIG_MODE') != 'maintenance':
        raise ValueError('requires RIG_TARGET=vm and RIG_MODE=maintenance')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['identity', 'known-hosts', 'output']:
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--nofile', type=int, choices=[4096, 8192, 16384, 32768], default=16384)
    parser.add_argument('--include-dnsmasq', action='store_true', help='also raise all dnsmasq process limits for the VM scale test')
    args = parser.parse_args()
    require_vm(os.environ)
    ssh = ssh_args('vm', '127.0.0.1', 2222, args.identity, args.known_hosts)
    fd = os.open(args.output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    evidence = {'target': 'vm', 'nofile': args.nofile, 'processes': [], 'complete': False,
                'persistent': False}

    def run(command):
        return subprocess.run(ssh + [command], input=b'', capture_output=True, check=True, timeout=90).stdout.decode()

    try:
        # ubusd may have no descriptor left to accept an identity RPC. Read the
        # firmware identity over the already pinned VM SSH host key instead.
        release = run('cat /etc/openwrt_release')
        model = run('cat /tmp/sysinfo/model')
        if not re.search(r"^DISTRIB_TARGET='x86/64'$", release, re.M) or 'QEMU' not in model:
            raise RuntimeError('not the isolated QEMU x86/64 VM')
        evidence['firmware'] = release
        evidence['model'] = model.strip()
        for name in ['ubusd', 'netifd'] + (['dnsmasq'] if args.include_dnsmasq else []):
            pids = run('pidof ' + name).split()
            if not pids or (name != 'dnsmasq' and len(pids) != 1):
                raise RuntimeError('unexpected process count for ' + name)
            for pid in pids:
                if not re.fullmatch(r'[1-9][0-9]*', pid) or run(f'cat /proc/{pid}/comm').strip() != name:
                    raise RuntimeError('unexpected process identity for ' + name)
                evidence['processes'].append({'name': name, 'pid': int(pid),
                                             'limitsBefore': run(f'cat /proc/{pid}/limits')})
        run('apk info -e prlimit >/dev/null 2>&1 || apk add prlimit')
        for row in evidence['processes']:
            pid = row['pid']
            if run(f'cat /proc/{pid}/comm').strip() != row['name']:
                raise RuntimeError('process identity changed')
            run(f'prlimit --pid {pid} --nofile={args.nofile}:{args.nofile}')
            row['limitsAfter'] = run(f'cat /proc/{pid}/limits')
            if not re.search(rf'^Max open files\s+{args.nofile}\s+{args.nofile}\s+files', row['limitsAfter'], re.M):
                raise RuntimeError('the requested limit was not applied')
        evidence['complete'] = True
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        evidence['error'] = str(error)
        if isinstance(error, subprocess.CalledProcessError):
            evidence['errorOutput'] = (error.stdout + error.stderr).decode(errors='replace')
    finally:
        with os.fdopen(fd, 'w') as stream:
            json.dump(evidence, stream, indent=2)
            stream.write('\n')
    print(json.dumps({'complete': evidence['complete'], 'nofile': args.nofile, 'error': evidence.get('error')}))
    return 0 if evidence['complete'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
