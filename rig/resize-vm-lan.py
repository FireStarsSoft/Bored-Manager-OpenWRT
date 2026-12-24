#!/usr/bin/env python3
"""Back up and resize only the isolated VM's 10.10.0.1 test LAN DHCP range."""
import argparse
import hashlib
import io
import json
import os
import pathlib
import re
import shlex
import subprocess
import tarfile
import time

from observe import ssh_args


def require_vm(environment):
    if environment.get('RIG_TARGET') != 'vm' or environment.get('RIG_MODE') != 'maintenance':
        raise ValueError('requires RIG_TARGET=vm and RIG_MODE=maintenance')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['identity', 'known-hosts', 'backup-dir', 'output']:
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--clients', type=int, required=True)
    parser.add_argument('--defer-dhcp', action='store_true',
                        help='prepare LAN/config only; follow with refresh-vm-dhcp.py at large interface counts')
    args = parser.parse_args()
    require_vm(os.environ)
    if not 1 <= args.clients <= 5000:
        parser.error('clients must be 1..5000')
    ssh = ssh_args('vm', '127.0.0.1', 2222, args.identity, args.known_hosts)
    evidence = {'target': 'vm', 'clients': args.clients, 'complete': False,
                'dhcpRestarted': False, 'dhcpRefreshRequired': args.defer_dhcp}
    fd = os.open(args.output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    temporary = None

    def run(command):
        return subprocess.run(ssh + [command], input=b'', capture_output=True, check=True, timeout=90).stdout

    try:
        board = json.loads(run('ubus call system board'))
        if board.get('release', {}).get('target') != 'x86/64' or 'QEMU' not in board.get('model', ''):
            raise RuntimeError('not the isolated QEMU VM')
        if run('uci -q get network.lan.ipaddr').strip() != b'10.10.0.1':
            raise RuntimeError('LAN is not the dedicated 10.10.0.1 test network')
        directory = pathlib.Path(args.backup_dir).resolve()
        if str(directory).startswith('/mnt/'):
            raise RuntimeError('credential-bearing backup must stay on the private Linux filesystem')
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        directory.chmod(0o700)
        backup = directory / ('before-lan-' + time.strftime('%Y%m%dT%H%M%S') + '.tar.gz')
        temporary = run('umask 077; mktemp -d /tmp/bm-rig-lan.XXXXXX').decode().strip()
        if not re.fullmatch(r'/tmp/bm-rig-lan\.[A-Za-z0-9]{6}', temporary):
            temporary = None
            raise RuntimeError('unexpected backup path')
        run('sysupgrade -b ' + shlex.quote(temporary + '/config.tar.gz'))
        data = run('cat ' + shlex.quote(temporary + '/config.tar.gz'))
        with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as archive:
            if not {'etc/config/network', 'etc/config/dhcp'} <= set(archive.getnames()):
                raise RuntimeError('backup lacks network/DHCP configuration')
        local = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(local, 'wb') as stream:
            stream.write(data)
        evidence['backup'] = {'path': str(backup), 'sha256': hashlib.sha256(data).hexdigest()}
        mask = '255.255.240.0' if args.clients <= 3500 else '255.255.224.0'
        command = '\n'.join([
            'set -e', f'uci set network.lan.netmask={mask}',
            'uci set dhcp.lan.start=100', f'uci set dhcp.lan.limit={args.clients + 200}',
            f"uci set 'dhcp.@dnsmasq[0].dhcpleasemax={args.clients + 500}'",
            'uci commit network', 'uci commit dhcp', 'ubus call network reload',
        ])
        run(command)
        evidence['netmask'] = run('uci get network.lan.netmask').decode().strip()
        evidence['dhcpLimit'] = int(run('uci get dhcp.lan.limit'))
        evidence['leaseCapacity'] = int(run("uci get 'dhcp.@dnsmasq[0].dhcpleasemax'"))
        prefix = 20 if args.clients <= 3500 else 19
        for attempt in range(10):
            status = json.loads(run('ubus call network.interface.lan status'))
            addresses = status.get('ipv4-address', [])
            if status.get('up') is True and any(row.get('address') == '10.10.0.1' and row.get('mask') == prefix for row in addresses):
                break
            time.sleep(1)
        evidence['lanRuntime'] = {'up': status.get('up'), 'addresses': addresses}
        if status.get('up') is not True or not any(row.get('address') == '10.10.0.1' and row.get('mask') == prefix for row in addresses):
            raise RuntimeError('LAN has not reached the requested runtime address; DHCP was not restarted')
        # dnsmasq derives its range from netifd's live addresses. Starting it
        # before the LAN is ready can silently generate a config with no range.
        if not args.defer_dhcp:
            run('/etc/init.d/dnsmasq restart')
            evidence['dhcpRestarted'] = True
        evidence['complete'] = (evidence['netmask'] == mask and evidence['dhcpLimit'] == args.clients + 200
                                and evidence['leaseCapacity'] == args.clients + 500 and status.get('up') is True
                                and any(row.get('address') == '10.10.0.1' and row.get('mask') == prefix for row in addresses))
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, tarfile.TarError) as error:
        evidence['error'] = str(error)
        if isinstance(error, subprocess.CalledProcessError):
            evidence['errorOutput'] = (error.stdout + error.stderr).decode(errors='replace')
    finally:
        if temporary:
            try:
                run('rm -f ' + shlex.quote(temporary + '/config.tar.gz') + ' && rmdir ' + shlex.quote(temporary))
            except (OSError, subprocess.SubprocessError):
                evidence['cleanupError'] = 'could not remove temporary backup'
        with os.fdopen(fd, 'w') as stream:
            json.dump(evidence, stream, indent=2)
            stream.write('\n')
    print(json.dumps(evidence))
    return 0 if evidence['complete'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
