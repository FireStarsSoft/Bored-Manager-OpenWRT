#!/usr/bin/env python3
"""Repair orphaned VLANs from the rig's four 500-session pools after netifd loss.

Only VM maintenance is accepted. Every candidate must still be down with
DEVICE_CLAIM_FAILED, match its expected UCI section/device/table and have the
expected eth2 parent and VLAN ID. Success here means a retry was issued;
connected-session inventory is a separate acceptance check.
"""
import argparse
import json
import os
import subprocess

from observe import ssh_args


def require_vm(environment):
    if environment.get('RIG_TARGET') != 'vm' or environment.get('RIG_MODE') != 'maintenance':
        raise ValueError('requires RIG_TARGET=vm and RIG_MODE=maintenance')


SOURCE = r'''
import * as ubus from 'ubus';
import * as rtnl from 'rtnl';
import * as uci from 'uci';
let bus = ubus.connect(null, 5);
let board = bus.call('system', 'board', {});
if (board?.release?.target != 'x86/64' || !match(board?.model ?? '', /QEMU/))
    die('not the isolated VM');
let config = uci.cursor();
let repaired = 0;
let skipped = 0;
for (let pool in [ ['r5', 101, 600], ['r259', 601, 1100], ['r44d', 1101, 1600], ['r641', 1601, 2100] ]) {
    for (let vlan = pool[1]; vlan <= pool[2]; vlan++) {
        let name = pool[0] + vlan;
        let device = 'eth2.' + vlan;
        let cfg = config.get_all('network', name);
        if (cfg?.proto != 'pppoe' || cfg?.device != device || int(cfg?.ip4table) != 10000 + vlan)
            die('rig configuration differs at ' + name);
        let status = bus.call('network.interface.' + name, 'status', {});
        if (status === null) die('netifd did not answer ' + name);
        let failed = false;
        for (let error in status.errors ?? [])
            if (error.code == 'DEVICE_CLAIM_FAILED') failed = true;
        if (status.up || status.pending || !failed) { skipped++; continue; }
        let link = bus.call('network.device', 'status', { name: device });
        if (link?.parent != 'eth2' || link?.vid != vlan || status.device != device)
            die('unexpected device identity at ' + name);
        rtnl.request(rtnl.const.RTM_DELLINK, 0, { dev: device });
        let error = rtnl.error();
        if (error !== null) die('kernel refused ' + name + ': ' + error);
        bus.call('network.interface.' + name, 'up', {});
        let errorCode = bus.error(true);
        printf('%J\n', { name: name, vlan: vlan, retryStatus: errorCode });
        if (errorCode) die('netifd refused the retry for ' + name);
        repaired++;
    }
}
printf('%J\n', { complete: true, retries: repaired, skipped: skipped });
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['identity', 'known-hosts', 'output']:
        parser.add_argument('--' + name, required=True)
    args = parser.parse_args()
    require_vm(os.environ)
    ssh = ssh_args('vm', '127.0.0.1', 2222, args.identity, args.known_hosts)
    fd = os.open(args.output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    evidence = {'target': 'vm', 'complete': False}
    try:
        result = subprocess.run(ssh + ['ucode -'], input=SOURCE.encode(), capture_output=True, timeout=600)
        evidence.update(exit=result.returncode, output=result.stdout.decode(errors='replace'), error=result.stderr.decode(errors='replace'))
        lines = evidence['output'].splitlines()
        evidence['result'] = json.loads(lines[-1]) if lines else {}
        evidence['complete'] = result.returncode == 0 and evidence['result'].get('complete') is True
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        evidence['error'] = str(error)
        if isinstance(error, subprocess.TimeoutExpired):
            evidence['partialOutput'] = (error.stdout or b'').decode(errors='replace')
    finally:
        with os.fdopen(fd, 'w') as stream:
            json.dump(evidence, stream, indent=2)
            stream.write('\n')
    print(json.dumps({k: evidence.get(k) for k in ['complete', 'result', 'error']}))
    return 0 if evidence['complete'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
