#!/usr/bin/env python3
"""Collect incomplete as well as healthy workload state from an isolated VM.

No configuration, service, process or kernel state is changed. A complete
collection is not an acceptance verdict. Never substitutes unread data by zero.
"""
import argparse
import datetime as dt
import json
import pathlib
import re
import socket
import subprocess
import time

from lab_session import LabSession
from rig_cases import RIG, load_profile
from rig_runner import fingerprint, source_hashes, target_lock


CONSOLE_READS = {
    'clock': 'date -u; cat /proc/uptime /proc/sys/kernel/random/boot_id',
    'management': 'ip -4 addr show dev eth0; ip -4 addr show dev eth1; ip -4 route show table main',
    'listeners': 'netstat -lntp',
    'dropbear': 'uci -q show dropbear; pidof dropbear netifd ubusd',
    'memory': 'cat /proc/meminfo',
    'input': 'nft list chain inet fw4 input',
    'input-wan': 'nft list chain inet fw4 input_wan',
    'management-route': 'ip -4 route get 10.0.2.2; ip -4 neigh show dev eth1; ip -4 rule show | head -n 12',
    'management-counters': "cat /proc/net/dev | grep -E 'eth1:|eth2:|Inter|face'; cat /proc/net/sockstat",
    'cpu': 'cat /proc/stat /proc/loadavg /proc/pressure/cpu /proc/pressure/io',
    'kernel': 'dmesg | tail -n 80',
    'conntrack': 'cat /proc/sys/net/netfilter/nf_conntrack_count /proc/sys/net/netfilter/nf_conntrack_max',
    'file-handles': 'cat /proc/sys/fs/file-nr; ls -d /proc/[0-9]* | wc -l',
    'management-status': 'ubus -t 3 call network.interface.wan status',
    'capacity': 'ubus -t 3 call bm.agent capacity',
    'network-errors': "logread | grep -E 'dropbear|firewall|ubus|out of memory|SYN' | tail -n 100",
    'log': 'logread -l 100',
    'fw4-print': 'fw4 print',
}

# Read only the small, fixed set of infrastructure processes, never arbitrary
# command lines (which can contain credentials). Keep FD lists so socket inode
# numbers can be matched with a subsequent bounded syscall trace if needed.
for _process in ['netifd', 'ubusd', 'dropbear', 'procd', 'rpcd']:
    CONSOLE_READS['proc-'+_process] = ('for p in $(pidof '+_process+'); do echo PID=$p; '
        'cat /proc/$p/stat /proc/$p/wchan /proc/$p/limits; done')
    CONSOLE_READS['fd-'+_process] = ('for p in $(pidof '+_process+'); do echo PID=$p; ls -l /proc/$p/fd; done')


def console_command(names=None):
    names=list(CONSOLE_READS) if names is None else names
    if not names or any(name not in CONSOLE_READS for name in names):raise ValueError('unknown console read')
    return '; '.join("printf '\\nBM_READ_BEGIN:"+name+"\\n'; "+command+
        "; bm_read_rc=$?; printf '\\nBM_READ_END:"+name+":%s\\n' \"$bm_read_rc\""
        for name,command in CONSOLE_READS.items() if name in names)+'; true'


def console_results(body,names=None):
    body=body.replace('\r','')
    result={}
    for name in (CONSOLE_READS if names is None else names):
        hits=re.findall(r'(?:^|\n)BM_READ_BEGIN:'+re.escape(name)+r'\n(.*?)\nBM_READ_END:'+re.escape(name)+r':([0-9]+)\n',body,re.S)
        if len(hits)!=1:raise ValueError('missing or duplicate console diagnostic block: '+name)
        result[name]=dict(raw=hits[0][0],exit=int(hits[0][1]))
    return result


def console_snapshot(vm,label,firmware_inputs=False):
    """The caller must hold this VM's target lock, including in recovery paths."""
    result={}
    # Short independently acknowledged commands avoid overflowing a serial
    # input buffer while the guest is busy. Never send a large pasted program.
    for name in CONSOLE_READS:
        if name=='fw4-print' and not firmware_inputs:continue
        part=label+'-'+name
        vm.console(console_command([name]),part,seconds=90 if name=='fw4-print' else 15)
        result.update(console_results((vm.out/(part+'.console')).read_text(errors='replace'),[name]))
        vm.report.setdefault('consoleDiagnostics',{})[label]=result;vm.save()
    if vm.hostname=='bm-scale-s500':
        monitor=vm.root/'work/qemu.sock'
        if monitor.is_symlink() or monitor.resolve()!=monitor:raise ValueError('changed QEMU monitor path')
        rows={}
        for command in ['info network','info usernet']:
            with socket.socket(socket.AF_UNIX) as stream:
                stream.settimeout(3);stream.connect(str(monitor));vm.receive(stream,1)
                stream.sendall((command+'\n').encode())
                raw=vm.receive(stream,2).decode(errors='replace')
                if '(qemu)' not in raw:raise ValueError('QEMU diagnostic reply incomplete')
                rows[command]=raw
        vm.report.setdefault('qemuNetworkDiagnostics',{})[label]=rows;vm.save()
    return result


def page_next(reply, field, offset, limit=500):
    """Only advance on a real, complete page; keep a reason otherwise."""
    if not isinstance(reply,dict): return None,'not an object'
    rows=reply.get(field)
    total=reply.get('filteredCount',reply.get('total'))
    if (not isinstance(rows,list) or type(total) is not int or total<0
            or reply.get('offset')!=offset or reply.get('limit')!=limit):
        return None,'page metadata unread'
    if reply.get('read') is False or reply.get('complete') is False:
        return None,'page unread or auditing'
    # capped means this response omits rows outside its page. With readable
    # totals it is a reason to fetch the next page, not to stop at row 500.
    if offset+len(rows)>total or len(rows)>limit: return None,'page count exceeds total/limit'
    if offset+len(rows)==total:return None,None
    if not rows:return None,'empty intermediate page'
    return offset+len(rows),None


def dump_summary(raw):
    try:value=json.loads(raw) if raw is not None else None
    except ValueError:value=None
    rows=value.get('interface') if isinstance(value,dict) else None
    if not isinstance(rows,list) or any(not isinstance(row,dict) or not isinstance(row.get('interface'),str) for row in rows):
        return dict(read=False,count=None,reason='netifd dump did not return a complete interface array')
    names=[row['interface'] for row in rows]
    if len(names)!=len(set(names)):return dict(read=False,count=None,reason='duplicate dump interface identities')
    return dict(read=True,count=len(rows),jsonBytes=len(raw.encode()),
        management=[{key:row.get(key) for key in ['interface','up','device','l3_device']} for row in rows if row['interface'] in ['lan','wan']])


def input_branches(raw):
    if not isinstance(raw,str):return dict(read=False,lines=[])
    hit=re.search(r'\bchain input \{\n(.*?)\n\s*\}\n',raw,re.S)
    if not hit:return dict(read=False,lines=[])
    lines=[line.strip() for line in hit[1].splitlines() if 'jump input_' in line]
    return dict(read=True,lines=lines)


def read_failures(report):
    """Include command exits inside successful console transport envelopes.

    consoleDiagnostics is persisted after each block, even if a later read
    interrupts the sample before it acquires its final console field.
    """
    failed=[row['label'] for row in report.get('runs',[]) if row.get('exit')!=0]
    for label,blocks in report.get('consoleDiagnostics',{}).items():
        failed.extend(label+':'+name for name,value in blocks.items() if value.get('exit')!=0)
    for index,sample in enumerate(report.get('samples',[]),1):
        failed.extend(f'sample-{index}:'+name for name in ['peer-sessions','peer-stat','peer-log']
                      if name+'Exit' in sample and sample[name+'Exit']!=0)
    return list(dict.fromkeys(failed))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ['profile','out']:parser.add_argument('--'+name,required=True)
    parser.add_argument('--samples',type=int,default=3)
    parser.add_argument('--interval-seconds',type=int,default=10)
    parser.add_argument('--plan',action='store_true')
    parser.add_argument('--console-only',action='store_true',help='one bounded read-only serial collection when SSH is unavailable')
    parser.add_argument('--fw4-inputs',action='store_true',help='potentially disruptive dump plus fw4 print; never apply the rendered ruleset')
    parser.add_argument('--maintenance',action='store_true')
    args=parser.parse_args();profile=load_profile(args.profile)
    if profile['role'] not in ['scale','upgrade']:parser.error('only isolated VMs :2222/:2223')
    if not 1<=args.samples<=6 or not 1<=args.interval_seconds<=60:parser.error('samples 1..6, interval 1..60')
    if args.console_only and args.samples!=1:parser.error('--console-only requires --samples 1')
    if args.fw4_inputs and (not args.maintenance or args.samples!=1):
        parser.error('--fw4-inputs requires --maintenance --samples 1')
    out=pathlib.Path(args.out).resolve()
    if out.is_relative_to(RIG.parent):parser.error('use a new private evidence directory')
    out.mkdir(parents=True,exist_ok=False,mode=0o700)
    report=dict(schema=1,case='diagnose-vm',complete=False,acceptance=False,target=profile['name'],
        ssh=f"{profile['host']}:{profile['port']}",startedAt=dt.datetime.now(dt.timezone.utc).isoformat(),samples=[],
        toolHashes=source_hashes(),profileSha256=fingerprint(args.profile),
        scope='bounded diagnostic collection, not a healthy-workload or forwarding verdict')
    vm=LabSession(profile,out,report);vm.save()
    if args.plan:
        report.update(planReady=True,state='planned; no target contacted');vm.save();return 0
    def raw(label,command,data=b'',timeout=25):
        result=vm.run(label,command,data,timeout=timeout,expected=None)
        return result.stdout.decode(errors='replace') if result.returncode==0 else None
    def call(label,obj,method,body=None):
        import shlex
        body=raw(label,'ubus -t 15 call '+obj+' '+method+' '+shlex.quote(json.dumps(body or {})))
        try:return json.loads(body) if body is not None else None
        except ValueError:return None
    with target_lock(profile):
        try:
            vm.ownership()
            for index in range(args.samples):
                label=f'sample-{index+1}';sample={'at':dt.datetime.now(dt.timezone.utc).isoformat(),'info':{},'pages':{},'pageProblems':[]}
                report['samples'].append(sample);vm.save()
                if args.fw4_inputs and not args.console_only:
                    vm.console('test "$(cat /proc/sys/kernel/hostname)" = '+vm.hostname,label+'-console-preflight')
                    stable='cat /proc/sys/kernel/random/boot_id; sha256sum /etc/config/network /etc/config/firewall /usr/share/ucode/fw4.uc; nft -s list chain inet fw4 input'
                    before=vm.read(label+'-fw4-state-before',stable)
                    try:
                        dumped=raw(label+'-fw4-netifd-dump','ubus -t 15 call network.interface dump')
                        sample['dump']=dump_summary(dumped);vm.save()
                        printed=raw(label+'-fw4-print','fw4 print',timeout=90)
                        sample['renderedInput']=input_branches(printed);vm.save()
                    finally:
                        after=vm.read(label+'-fw4-state-after',stable)
                        sample['stateUnchanged']=before==after
                        vm.check('fw4 diagnostic did not alter boot config source or active input rules',before==after)
                    continue
                if args.console_only:
                    sample['console']=console_snapshot(vm,label+'-console',firmware_inputs=args.fw4_inputs)
                    sample['consoleReadFailures']=[name for name,value in sample['console'].items() if value['exit']!=0]
                    vm.save();continue
                for name in ['agent','pppoe','wanbind']:
                    sample['info'][name]=call(label+'-'+name+'-info','bm.'+name,'info')
                    call(label+'-'+name+'-stats','bm.'+name,'stats')
                binder=sample['info']['wanbind']
                scopes=[('bm.pppoe','sessions',{})]
                instances=binder.get('instances') if isinstance(binder,dict) else None
                if isinstance(instances,list) and len(instances)<=32:
                    scopes += [('bm.wanbind','assignments',{'instance':row['id']}) for row in instances
                               if isinstance(row,dict) and isinstance(row.get('id'),str)]
                else:sample['pageProblems'].append('binding instances unread or diagnostic cap of 32 exceeded')
                for scope,(obj,method,extra) in enumerate(scopes):
                    offset=0;key=method+':'+str(extra.get('instance','all'));pages=[];sample['pages'][key]=pages
                    for _ in range(12):
                        value=call(label+f'-scope-{scope}-offset-{offset}',obj,method,{**extra,'offset':offset,'limit':500})
                        pages.append(value);offset,problem=page_next(value,method,offset)
                        if problem:sample['pageProblems'].append(key+': '+problem)
                        if offset is None:break
                    else:sample['pageProblems'].append(key+': diagnostic collection capped at 6000 rows')
                for name,command in {
                    'clock':'date +%s; cat /proc/uptime; cat /proc/sys/kernel/random/boot_id',
                    'rules':'ip -4 rule show','routes':'ip -4 route show table all','addresses':'ip -o -4 addr show',
                    'links':'ip -o link show','counters':'cat /proc/net/dev','memory':'cat /proc/meminfo',
                    'log':'logread -l 2000','kernel':'dmesg','limits':'cat /proc/sys/net/netfilter/nf_conntrack_count; cat /proc/sys/net/netfilter/nf_conntrack_max',
                }.items():raw(label+'-'+name,command)
                raw(label+'-processes','ucode -',(RIG/'daemon-processes.uc').read_bytes())
                if profile['role']=='scale':
                    work=pathlib.Path(profile['rigRoot'])/'work'
                    pid=int((work/'accel-pppd.pid').read_text())
                    argv=pathlib.Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0')
                    if not argv[0].endswith(b'/accel-pppd') or str(work/'accel-ppp.conf').encode() not in argv:
                        raise ValueError('owned peer identity differs')
                    for name,command in [('peer-sessions',[str(work/'accel-ppp/build/accel-cmd/accel-cmd'),'show','sessions']),
                                         ('peer-stat',[str(work/'accel-ppp/build/accel-cmd/accel-cmd'),'show','stat']),
                                         ('peer-log',['tail','-n','2000',str(work/'accel-runtime.log')])]:
                        result=subprocess.run(command,stdin=subprocess.DEVNULL,capture_output=True,timeout=25)
                        (out/(label+'-'+name+'.stdout')).write_bytes(result.stdout)
                        (out/(label+'-'+name+'.stderr')).write_bytes(result.stderr)
                        sample[name+'Exit']=result.returncode
                vm.save()
                if index+1<args.samples:time.sleep(args.interval_seconds)
        except (Exception,KeyboardInterrupt) as error:report['error']=type(error).__name__+': '+str(error)
        finally:
            report['inputsUnchanged']=report['toolHashes']==source_hashes() and report['profileSha256']==fingerprint(args.profile)
            report['complete']=not report.get('error') and report['inputsUnchanged'] and len(report['samples'])==args.samples
            report['readFailures']=read_failures(report)
            report['readComplete']=(report['complete'] and not report['readFailures']
                                    and not any(sample.get('pageProblems') for sample in report['samples']))
            report['finishedAt']=dt.datetime.now(dt.timezone.utc).isoformat();vm.save()
    print(json.dumps({key:report.get(key) for key in ['complete','readComplete','acceptance','error','readFailures']}))
    return 0 if report['complete'] else 1


if __name__=='__main__':raise SystemExit(main())
