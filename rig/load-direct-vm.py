#!/usr/bin/env python3
"""Create or grow one direct pool on isolated VM :2222; never repeat an action.

The private accel-ppp server must already listen on untagged bmr-wan. Test a
small pool first. A successful write is not evidence of connected sessions.
"""
import argparse
import hashlib
import json
import os
import pathlib
import re
import shlex
import subprocess
from elapsed_clock import now as elapsed_now, clock_name

from direct_load import pool_spec, validate_previous, payload_args
from observe import ssh_args


def require_vm(environment):
    if environment.get('RIG_TARGET') != 'vm' or environment.get('RIG_MODE') != 'maintenance':
        raise ValueError('requires isolated VM maintenance')


RECORD = r'''
import * as records from 'bm.pppoe.ctl.records';
let one = records.pool(getenv('BM_RIG_POOL'));
printf('%J\n', one ? {
    id:one.id, prefix:one.prefix, mode:one.mode, carrier:one.carrier,
    carrierMode:one.carrierMode, macMode:one.macMode, tableBase:one.tableBase, zone:one.zone,
    credentialsMatch:one.username == 'rig' && one.password == 'rigpass',
    slots:map(one.members, m => m.vlan)
} : null);
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['identity', 'known-hosts', 'output']:
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--group', required=True, type=int)
    parser.add_argument('--count', required=True, type=int)
    parser.add_argument('--previous-count', type=int, default=0)
    args = parser.parse_args()
    require_vm(os.environ)
    spec = pool_spec(args.group, args.count)
    if not 0 <= args.previous_count < args.count:
        parser.error('previous count must be smaller than desired count')
    ssh = ssh_args('vm', '127.0.0.1', 2222, args.identity, args.known_hosts)
    report = {'vm':'QEMU scale rig', 'ssh':'127.0.0.1:2222', 'complete':False,
              'requested':args.count, 'previousCount':args.previous_count, 'pool':spec['id'],
              'results':[], 'elapsedClock':clock_name(), 'sourceSha256': {name:hashlib.sha256(pathlib.Path(__file__).with_name(name).read_bytes()).hexdigest()
                                           for name in ['elapsed_clock.py', 'load-direct-vm.py','direct_load.py']}}
    fd = os.open(args.output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    temporary = None

    def run(command, data=b'', timeout=40):
        started = elapsed_now()
        result = subprocess.run(ssh+[command],input=data,capture_output=True,timeout=timeout)
        report['results'].append({'command':command,'exit':result.returncode,
            'stdout':result.stdout.decode(errors='replace'),'stderr':result.stderr.decode(errors='replace'),
            'elapsedSeconds':elapsed_now()-started})
        result.check_returncode()
        return result.stdout

    def record():
        return json.loads(run('BM_RIG_POOL='+shlex.quote(spec['id'])+' ucode -',RECORD.encode()))

    def payload_call(method):
        nonlocal temporary
        temporary = run('umask 077; mktemp /tmp/bm-pool.XXXXXX').decode().strip()
        if not re.fullmatch(r'/tmp/bm-pool\.[A-Za-z0-9]{6}',temporary):
            temporary = None
            raise RuntimeError('unexpected payload path')
        run('cat > '+shlex.quote(temporary),json.dumps(spec).encode())
        answer = json.loads(run('ubus -t 300 call bm.pppoe '+method+' '+shlex.quote(json.dumps(
            payload_args(method,spec['id'],temporary))),timeout=360))
        run('rm -f '+shlex.quote(temporary))
        temporary = None
        return answer

    try:
        board = json.loads(run('ubus call system board'))
        if board.get('release',{}).get('target')!='x86/64' or 'QEMU' not in board.get('model',''):
            raise RuntimeError('not the isolated QEMU VM')
        report['guestBootId'] = run('cat /proc/sys/kernel/random/boot_id').decode().strip()
        info = json.loads(run('ubus call bm.agent info'))
        if info.get('backend')!='ucode' or info.get('guard',{}).get('armed'):
            raise RuntimeError('ucode without an armed guard is required')
        pool_info = json.loads(run('ubus call bm.pppoe info'))
        if pool_info.get('router',{}).get('flowOffload') is not True:
            raise RuntimeError('flow offload must already be enabled; no automatic firewall reload')
        before = record()
        validate_previous(before,spec,args.previous_count)
        report['recordBefore'] = before
        total, seen = None, set()
        for offset in range(0,5000,500):
            page = json.loads(run('ubus call bm.pppoe sessions '+shlex.quote(json.dumps({'offset':offset,'limit':500}))))
            count = page.get('total')
            rows = page.get('sessions',[])
            if (type(count) is not int or not 1 <= count <= 5000 or total is not None and count!=total
                    or page.get('read') is not True or page.get('complete') is not True
                    or len(rows)!=min(500,count-offset) or any(r.get('status')!='up' for r in rows)):
                raise RuntimeError('existing workload is not completely up; do not increase it')
            total = count
            for row in rows:
                if row['section'] in seen: raise RuntimeError('duplicate existing session')
                seen.add(row['section'])
            if len(seen)==total: break
        if len(seen)!=total or total+args.count-args.previous_count>5000:
            raise RuntimeError('requested workload exceeds 5000')
        report['sessionsBefore'] = total
        checked = payload_call('pool_check')
        report['preflight'] = checked
        if checked.get('ok') is not True:
            raise RuntimeError('direct pool preflight refused; no action was sent')
        # The check consumes its private source file. Create a new one for the
        # single mutation; never retry it after a timeout or uncertain answer.
        method = 'pool_set' if args.previous_count else 'pool_create'
        applied = payload_call(method)
        report['applied'] = applied
        expected_new = args.count-args.previous_count
        if applied.get('ok') is not True:
            raise RuntimeError('direct pool write refused; inspect partial state')
        if method=='pool_create' and applied.get('created')!=expected_new:
            raise RuntimeError('wrong created count')
        if method=='pool_set' and (len(applied.get('changed',{}).get('added',[]))!=expected_new
                                   or applied.get('changed',{}).get('removed')):
            raise RuntimeError('unexpected change set')
        after = record()
        expected = {**(before or {}), 'id':spec['id'],'prefix':spec['prefix'],'mode':'multi','carrier':'eth2',
                    'carrierMode':'direct','macMode':'inherit','tableBase':14000,'zone':'bmwanpool',
                    'credentialsMatch':True,'slots':[r['vlan'] for r in spec['members']]}
        if after!=expected or run('cat /proc/sys/kernel/random/boot_id').decode().strip()!=report['guestBootId']:
            raise RuntimeError('record read-back or boot differs')
        report['recordAfter'] = after
        report['complete'] = True
    except (OSError,ValueError,KeyError,RuntimeError,subprocess.SubprocessError) as error:
        report['error'] = str(error)
    finally:
        if temporary:
            try: run('rm -f '+shlex.quote(temporary))
            except (OSError,subprocess.SubprocessError): report['cleanupError'] = temporary
        with os.fdopen(fd,'w') as stream: json.dump(report,stream,indent=2); stream.write('\n')
        print(json.dumps({k:report.get(k) for k in ['vm','ssh','complete','pool','requested','error']}),flush=True)
    return 0 if report['complete'] else 1


if __name__=='__main__':
    raise SystemExit(main())
