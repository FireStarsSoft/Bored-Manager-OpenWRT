#!/usr/bin/env python3
"""Refresh the isolated VM's DHCP init using individually read interface status.

OpenWrt's network shell library otherwise obtains an aggregate netifd dump,
which can exceed ubus's message ceiling under the large PPPoE workload. The
cache below includes every configured DHCP interface. A DNS filter for exactly
the dedicated LAN is supported; other filters are refused rather than silently
omitting their network facts.
It does not patch firmware or claim the unmodified init supports this workload.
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


CONFIG = r'''
import * as uci from 'uci';
let config = uci.cursor();
let scope = { dhcp: [], dnsmasq: [] };
config.foreach('dhcp', 'dhcp', s => {
    push(scope.dhcp, { interface: s.interface });
});
config.foreach('dhcp', 'dnsmasq', s => {
    push(scope.dnsmasq, { interface: s.interface, notinterface: s.notinterface, instance: s.instance });
});
printf('%J\n', scope);
'''


def cache_names(scope):
    """Require every DHCP network and the one supported DNS filter in the cache."""
    if not isinstance(scope, dict) or not isinstance(scope.get('dhcp'), list) or not isinstance(scope.get('dnsmasq'), list):
        raise ValueError('unread DHCP scope')
    names = set()
    for section in scope['dhcp']:
        if not isinstance(section, dict) or not isinstance(section.get('interface'), str):
            raise ValueError('DHCP section has no interface')
        names.add(section['interface'])
    if 'lan' not in names or names - {'lan', 'wan', 'wan6', 'loopback'}:
        raise ValueError('DHCP scope differs from the dedicated rig networks')
    for section in scope['dnsmasq']:
        if not isinstance(section, dict):
            raise ValueError('unread dnsmasq scope')
        if section.get('notinterface') is not None or section.get('instance') is not None:
            raise ValueError('extra dnsmasq interface scope needs an explicit cache policy')
        selected = section.get('interface')
        if selected is not None and selected != 'lan' and selected != ['lan']:
            raise ValueError('only the dedicated LAN DNS filter is supported')
    return sorted(names)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['identity', 'known-hosts', 'output']:
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--prepare-limits', action='store_true', help='back up VM dnsmasq init and set its FD limit to 16384')
    parser.add_argument('--backup-dir')
    args = parser.parse_args()
    require_vm(os.environ)
    if args.prepare_limits and not args.backup_dir:
        parser.error('--prepare-limits requires --backup-dir on the private Linux filesystem')
    ssh = ssh_args('vm', '127.0.0.1', 2222, args.identity, args.known_hosts)
    fd = os.open(args.output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    evidence = {'target': 'vm', 'complete': False, 'aggregateDumpUsed': False}
    temporary = None

    def run(command, data=b'', timeout=30):
        return subprocess.run(ssh + [command], input=data, capture_output=True, check=True, timeout=timeout).stdout

    try:
        board = json.loads(run('ubus call system board'))
        if board.get('release', {}).get('target') != 'x86/64' or 'QEMU' not in board.get('model', ''):
            raise RuntimeError('not the isolated QEMU VM')
        source = run('cat /lib/functions/network.sh').decode()
        init = run('cat /etc/init.d/dnsmasq')
        if '[ -z "$__NETWORK_CACHE" ]' not in source or 'network_flush_cache' in init.decode():
            raise RuntimeError('firmware does not support the expected per-invocation network cache')
        before = run('sha256sum /etc/config/dhcp /etc/config/network')
        evidence['configurationScope'] = json.loads(run('ucode -', CONFIG.encode()))
        names = cache_names(evidence['configurationScope'])
        rows = []
        for name in names:
            if not re.fullmatch(r'[A-Za-z0-9_]+', name):
                raise RuntimeError('unexpected interface name')
            value = json.loads(run('ubus call network.interface.' + name + ' status'))
            value['interface'] = name
            if name == 'lan' and (value.get('up') is not True or not any(
                    a.get('address') == '10.10.0.1' for a in value.get('ipv4-address', []))):
                raise RuntimeError('the dedicated LAN is not ready')
            rows.append(value)
        evidence['cache'] = {'interface': rows}
        cache = json.dumps(evidence['cache']).encode()
        if len(cache) > 65536 or before != run('sha256sum /etc/config/dhcp /etc/config/network'):
            raise RuntimeError('cache is too large or configuration changed')
        if args.prepare_limits:
            directory = pathlib.Path(args.backup_dir).resolve()
            if str(directory).startswith('/mnt/'):
                raise RuntimeError('init backup must stay on the private Linux filesystem')
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            directory.chmod(0o700)
            backup = directory / ('dnsmasq-init-' + time.strftime('%Y%m%dT%H%M%S'))
            with os.fdopen(os.open(backup, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), 'wb') as stream:
                stream.write(init)
            added = b'\tprocd_set_param limits nofile="16384 16384"\n'
            anchor = b'\tprocd_set_param command $PROG -C $CONFIGFILE -k -x /var/run/dnsmasq/dnsmasq."${cfg}".pid\n'
            if added not in init:
                if init.count(anchor) != 1 or re.search(rb'procd_\w+_param limits', init):
                    raise RuntimeError('unexpected dnsmasq init; limits were not changed')
                updated = init.replace(anchor, added + anchor)
                run('sh -n', updated)
                run('cat > /etc/init.d/dnsmasq', updated)
                if run('cat /etc/init.d/dnsmasq') != updated:
                    raise RuntimeError('init read-back differs')
            else:
                updated = init
            evidence['vmInitLimits'] = {'backup': str(backup), 'beforeSha256': hashlib.sha256(init).hexdigest(),
                                        'afterSha256': hashlib.sha256(updated).hexdigest(), 'nofile': 16384}
        temporary = run('umask 077; mktemp /tmp/bm-rig-dhcp.XXXXXX').decode().strip()
        if not re.fullmatch(r'/tmp/bm-rig-dhcp\.[A-Za-z0-9]{6}', temporary):
            temporary = None
            raise RuntimeError('unexpected temporary path')
        path = shlex.quote(temporary)
        run('cat > ' + path, cache)
        evidence['restartOutput'] = run('export __NETWORK_CACHE="$(cat ' + path + ')"; /etc/init.d/dnsmasq restart', timeout=120).decode()
        evidence['configurationHashes'] = before.decode()
        if before != run('sha256sum /etc/config/dhcp /etc/config/network'):
            raise RuntimeError('configuration changed during refresh')
        for attempt in range(10):
            evidence['pids'] = run('pidof dnsmasq || true').decode().split()
            if evidence['pids']:
                break
            time.sleep(1)
        evidence['limits'] = {}
        for pid in evidence['pids']:
            if not re.fullmatch(r'[1-9][0-9]*', pid):
                raise RuntimeError('unexpected process identity')
            evidence['limits'][pid] = run(f'cat /proc/{pid}/limits').decode()
        evidence['ranges'] = run("grep '^dhcp-range=' /var/etc/dnsmasq.conf.*").decode()
        evidence['complete'] = bool(evidence['pids']) and '10.10.0.' in evidence['ranges']
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        evidence['error'] = str(error)
        if isinstance(error, subprocess.CalledProcessError):
            evidence['errorOutput'] = (error.stdout + error.stderr).decode(errors='replace')
    finally:
        if temporary:
            try:
                run('rm -f ' + shlex.quote(temporary))
            except (OSError, subprocess.SubprocessError):
                evidence['cleanupError'] = temporary
        with os.fdopen(fd, 'w') as stream:
            json.dump(evidence, stream, indent=2)
            stream.write('\n')
    print(json.dumps({k: evidence.get(k) for k in ['complete', 'ranges', 'error', 'errorOutput']}))
    return 0 if evidence['complete'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
