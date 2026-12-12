#!/usr/bin/env python3
"""Restart the isolated VM's network with explicit scale-test FD limits.

The VM init script is backed up privately. This is a rig-only firmware
adjustment, not an installer policy for physical routers. odhcpd must already
be stopped for the large IPv4 workload, whose aggregate dump exceeds ubus.
"""
import argparse
import hashlib
import json
import os
import pathlib
import re
import shlex
import subprocess
import time

from observe import ssh_args


def require_vm(environment):
    if environment.get('RIG_TARGET') != 'vm' or environment.get('RIG_MODE') != 'maintenance':
        raise ValueError('requires RIG_TARGET=vm and RIG_MODE=maintenance')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['identity', 'known-hosts', 'backup-dir', 'output']:
        parser.add_argument('--' + name, required=True)
    args = parser.parse_args()
    require_vm(os.environ)
    ssh = ssh_args('vm', '127.0.0.1', 2222, args.identity, args.known_hosts)
    fd = os.open(args.output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    evidence = {'target': 'vm', 'complete': False, 'nofile': 16384, 'vmInitChanged': False}
    temporary = None

    def run(cmd, data=b'', timeout=30):
        return subprocess.run(ssh + [cmd], input=data, capture_output=True, check=True, timeout=timeout).stdout

    try:
        release = run('cat /etc/openwrt_release').decode()
        if not re.search(r"^DISTRIB_TARGET='x86/64'$", release, re.M) or b'QEMU' not in run('cat /tmp/sysinfo/model'):
            raise RuntimeError('not the isolated QEMU VM')
        if run('pidof odhcpd || true').strip():
            raise RuntimeError('odhcpd is still running; resolve the aggregate-dump workload condition first')
        if run('command -v setsid').strip() != b'/usr/bin/setsid':
            raise RuntimeError('the VM needs /usr/bin/setsid to survive the management reconnect')
        original = run('cat /etc/init.d/network')
        anchor = b'\tprocd_set_param command /sbin/netifd\n'
        added = b'\tprocd_append_param limits nofile="16384 16384"\n'
        if original.count(added) == 1:
            original = original.replace(added, b'')
            evidence['resumedPreparedInit'] = True
        # Append AFTER any core limit, so the existing limits table is kept.
        closing = b'\tprocd_close_instance\n'
        if original.count(anchor) != 1 or original.count(closing) != 1 or b'nofile=' in original:
            raise RuntimeError('unexpected or already modified network init script')
        updated = original.replace(closing, added + closing)
        directory = pathlib.Path(args.backup_dir).resolve()
        if str(directory).startswith('/mnt/'):
            raise RuntimeError('backup must stay on the private Linux filesystem')
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        directory.chmod(0o700)
        backup = directory / ('network-init-' + time.strftime('%Y%m%dT%H%M%S'))
        with os.fdopen(os.open(backup, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), 'wb') as stream:
            stream.write(original)
        evidence['backup'] = {'path': str(backup), 'sha256': hashlib.sha256(original).hexdigest()}
        evidence['pidBefore'] = run('pidof netifd').decode().strip()
        temporary = run('umask 077; mktemp -d /tmp/bm-rig-network.XXXXXX').decode().strip()
        if not re.fullmatch(r'/tmp/bm-rig-network\.[A-Za-z0-9]{6}', temporary):
            temporary = None
            raise RuntimeError('unexpected temporary directory')
        evidence['jobDirectory'] = temporary
        path = shlex.quote(temporary)
        run('cat > ' + path + '/init', updated)
        run('sh -n ' + path + '/init && cat ' + path + '/init > /etc/init.d/network')
        evidence['vmInitChanged'] = True
        if run('cat /etc/init.d/network') != updated:
            raise RuntimeError('init read-back differs')
        evidence['initSha256'] = hashlib.sha256(updated).hexdigest()
        # Survive the temporary loss of the management interface. The result
        # is checked from the next pinned SSH connection, never assumed.
        job = ('#!/bin/sh\nprintf "started\\n" > ' + path + '/started\n/etc/init.d/network restart > ' + path + '/restart.log 2>&1\n'
               'printf "%s\\n" "$?" > ' + path + '/exit\n')
        run('cat > ' + path + '/run', job.encode())
        run('/usr/bin/setsid /bin/sh ' + path + '/run >' + path + '/launcher.log 2>&1 </dev/null &')
        for attempt in range(60):
            try:
                if run('cat ' + path + '/started', timeout=5).strip() != b'started':
                    raise RuntimeError('the recovery job did not start')
                evidence['jobStarted'] = True
                code = run('cat ' + path + '/exit', timeout=5).strip()
                evidence['restartExit'] = int(code)
                break
            except subprocess.SubprocessError:
                time.sleep(2)
        else:
            raise RuntimeError('network restart did not finish within the recovery window')
        evidence['restartLog'] = run('cat ' + path + '/restart.log').decode()
        if evidence['restartExit'] != 0:
            raise RuntimeError('network restart failed')
        evidence['pidAfter'] = run('pidof netifd').decode().strip()
        pid = evidence['pidAfter']
        if not re.fullmatch(r'[1-9][0-9]*', pid):
            raise RuntimeError('expected one netifd')
        evidence['limits'] = run(f'cat /proc/{pid}/limits').decode()
        if not re.search(r'^Max open files\s+16384\s+16384\s+files', evidence['limits'], re.M):
            raise RuntimeError('netifd did not start with the requested FD limit')
        evidence['networkObject'] = run('ubus -t 5 list network').decode().strip()
        evidence['lan'] = json.loads(run('ubus -t 5 call network.interface.lan status'))
        evidence['complete'] = evidence['networkObject'] == 'network' and evidence['pidAfter'] != evidence['pidBefore']
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        evidence['error'] = str(error)
        if isinstance(error, subprocess.CalledProcessError):
            evidence['errorOutput'] = (error.stdout + error.stderr).decode(errors='replace')
    finally:
        # Keep the small remote job log when recovery failed, for diagnosis.
        if temporary and evidence['complete']:
            path = shlex.quote(temporary)
            try:
                run('rm -f ' + ' '.join(path + '/' + name for name in ['init', 'run', 'exit', 'restart.log', 'started', 'launcher.log']) + ' && rmdir ' + path)
            except (OSError, subprocess.SubprocessError):
                evidence['cleanupError'] = temporary
        with os.fdopen(fd, 'w') as stream:
            json.dump(evidence, stream, indent=2)
            stream.write('\n')
    print(json.dumps({k: evidence.get(k) for k in ['complete', 'pidBefore', 'pidAfter', 'backup', 'error']}))
    return 0 if evidence['complete'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
