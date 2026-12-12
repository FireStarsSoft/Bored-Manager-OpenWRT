#!/usr/bin/env python3
"""Check ordinary UCI-interface convergence without flapping any real WAN.

Creates ten private bmn interfaces, observes netifd and two daemon views, and
always restores the original network bytes and IPv4 rules. Not callback-loss,
dynamic-interface, reconnect, recovery, throughput or production acceptance.
"""
import argparse
import contextlib
import hashlib
import json
import os
import pathlib
import random
import re
import shlex
import shutil
import subprocess
import time

from lab_session import LabSession
from rig_cases import RIG, load_profile
from rig_runner import fingerprint, source_hashes, target_lock
from scale_state import ReferenceState

NAMES=tuple('bmn'+str(i) for i in range(10))
PROCESS_NAMES=('agent','pppoe','binding','ubusd','netifd','dnsmasq','odhcpd')
POLL_UCODE=r'''import { connect } from 'ubus';
let bus=connect(); if(bus==null) die('ubus unavailable');
let names=json(getenv('BM_NOTIFY_NAMES') ?? '[]');
let out={at:time(),truth:{},errors:[]};
function ask(object,method,args) {
    try { let value=bus.call(object,method,args); if(type(value)=='object') return value; }
    catch(e) { push(out.errors,{object:object,method:method,error:''+e}); }
    return null;
}
if(getenv('BM_NOTIFY_TRUTH')=='1')
    for(let name in names) out.truth[name]=ask('network.interface.'+name,'status',{});
out.agent=ask('bm.agent','interfaces',{filter:'bmn',offset:0,limit:500});
out.binding=ask('bm.wanbind','wans',{filter:'bmn',offset:0,limit:500});
printf('%J\n',out);
'''
RUNTIME_UCODE=r'''import { connect } from 'ubus';
import { readfile, glob } from 'fs';
let bus=connect();if(bus==null) die('ubus unavailable');
let out={boot:trim(readfile('/proc/sys/kernel/random/boot_id') ?? ''),
    pppoe:bus.call('bm.pppoe','stats',{}),binding:bus.call('bm.wanbind','stats',{}),
    processes:{agent:[],pppoe:[],binding:[],ubusd:[],netifd:[],dnsmasq:[],odhcpd:[]},sessions:{}};
let scripts={agent:'agentd',pppoe:'pppoed',binding:'wanbindd'};
for(let path in glob('/proc/[0-9]*/cmdline')) {
    let body=readfile(path);if(type(body)!='string') continue;
    let argv=split(body,chr(0));let dir=replace(path,/\/cmdline$/,'');
    let who=trim(readfile(dir+'/comm') ?? '');let chosen=null;
    if(index(['ubusd','netifd','dnsmasq','odhcpd'],who)>=0) chosen=who;
    for(let key in keys(scripts))
        if(index(argv,'/usr/share/bm/'+scripts[key]+'.uc')>=0 && index(['ucode','/usr/bin/ucode'],argv[0])>=0) chosen=key;
    if(chosen!=null) push(out.processes[chosen],{pid:int(substr(dir,6)),stat:readfile(dir+'/stat')});
}
for(let name in json(getenv('BM_NOTIFY_SESSIONS') ?? '[]')) {
    let value=bus.call('network.interface.'+name,'status',{});
    out.sessions[name]=type(value)=='object' ? {up:value.up,l3Device:value.l3_device,uptime:value.uptime} : null;
}
printf('%J\n',out);
'''

class ConvergenceFailure(RuntimeError):pass

def event_plan(seed):
    if type(seed) is not int or not 0<=seed<2**32:raise ValueError('seed must be a uint32')
    rng=random.Random(seed);state={n:False for n in NAMES};events=[]
    for i in range(20):
        name=rng.choice(NAMES);state[name]=not state[name]
        events.append({'kind':'toggle','targets':{name:state[name]}})
    events.extend([{'kind':'burst-up','targets':dict.fromkeys(NAMES,True)},
                   {'kind':'burst-down','targets':dict.fromkeys(NAMES,False)},
                   {'kind':'reload','targets':dict.fromkeys(NAMES,False)},
                   {'kind':'delete','targets':dict.fromkeys(NAMES,None)}])
    return events

def truth_value(row):
    if not isinstance(row,dict) or type(row.get('up')) is not bool:raise ValueError('truth up is unread')
    addresses=row.get('ipv4-address',[])
    if not isinstance(addresses,list) or len(addresses)>1:raise ValueError('fixture IPv4 is unread or ambiguous')
    address=None
    if addresses:
        one=addresses[0]
        if not isinstance(one,dict) or not isinstance(one.get('address'),str) or type(one.get('mask')) is not int:
            raise ValueError('truth IPv4 is unread')
        address=(one['address'],one['mask'])
    device=row.get('l3_device') or ''
    if not isinstance(device,str):raise ValueError('truth l3 device is unread')
    return {'up':row['up'],'l3Device':device,'ipv4':address}

def view_matches(reply,field,name,truth):
    # Both shipped APIs publish read on the page envelope. That read applies
    # to its rows; a row-level explicit unread value still refuses the row.
    if not isinstance(reply,dict) or reply.get('read') is not True:return False
    rows=reply.get(field)
    if not isinstance(rows,list):return False
    exact=[r for r in rows if isinstance(r,dict) and r.get('name')==name]
    if len(exact)!=1:return False
    row=exact[0]
    if row.get('read') is False or type(row.get('up')) is not bool:return False
    address=row.get('ipv4')
    if field=='interfaces':
        expected='' if truth['ipv4'] is None else truth['ipv4'][0]+'/'+str(truth['ipv4'][1])
        if not isinstance(address,str) or address!=expected:return False
    else:
        if address is None:actual=None
        elif isinstance(address,dict) and isinstance(address.get('addr'),str) and type(address.get('mask')) is int:
            actual=(address['addr'],address['mask'])
        else:return False
        if actual!=truth['ipv4']:return False
    if 'l3Device' not in row:return False
    device=row['l3Device']
    # The wanbind wire contract permits null when a down interface has no
    # layer-3 device; agent exposes the same absence as an empty string.
    if field=='wans' and device is None and truth['up'] is False:device=''
    return row['up']==truth['up'] and device==truth['l3Device']

def views_absent(poll,names):
    for key,field in (('agent','interfaces'),('binding','wans')):
        reply=poll.get(key)
        if not isinstance(reply,dict) or reply.get('read') is not True or not isinstance(reply.get(field),list):return False
        if any(not isinstance(row,dict) for row in reply[field]):return False
        if any(row.get('name') in names for row in reply[field]):return False
    return True

def convergence_ms(earliest,finished):
    if not all(type(v) in (int,float) for v in (earliest,finished)) or finished<earliest:
        raise ValueError('convergence timestamps unread or reversed')
    return (finished-earliest)*1000

def normalize_processes(groups):
    if not isinstance(groups,dict) or set(groups)!=set(PROCESS_NAMES):raise ValueError('seven process groups are required')
    result={}
    for name,rows in groups.items():
        if not isinstance(rows,list) or not rows:raise ValueError('unread process group: '+name)
        found=[]
        for row in rows:
            if type(row.get('pid')) is not int or not isinstance(row.get('stat'),str):raise ValueError('unread process identity')
            fields=row['stat'].rsplit(')',1)[1].split()
            found.append([row['pid'],int(fields[19])])
        if len({p[0] for p in found})!=len(found):raise ValueError('duplicate process identity')
        result[name]=sorted(found)
    return result

def assignment_map(rows):
    if not isinstance(rows,list) or len(rows)!=1000:raise ValueError('1000 assignments are required')
    result={}
    for row in rows:
        mac,wan=row.get('mac'),row.get('wan')
        if not isinstance(mac,str) or not isinstance(wan,str) or not wan or mac in result:raise ValueError('assignment identity unread/duplicate')
        result[mac]=wan
    return result

def invariants(before,after,before_map,after_map):
    errors=[]
    for label,value in (('before',before),('after',after)):
        stats=value.get('pppoe') or {};live=stats.get('live') or {}
        if stats.get('sessions')!=500:errors.append(label+': PPP session count is not 500')
        if live.get('subscribed') is not True or live.get('detached') is not False:errors.append(label+': PPP notify subscription unread/detached')
    old=before.get('pppoe',{}).get('redials');new=after.get('pppoe',{}).get('redials')
    if type(old) is not int or type(new) is not int or old!=new:errors.append('PPP redials changed or unread')
    groups=before.get('processes')
    if (not isinstance(groups,dict) or set(groups)!=set(PROCESS_NAMES) or any(not rows for rows in groups.values())
            or groups!=after.get('processes')):errors.append('process PID/start identities changed or unread')
    sessions=before.get('sessions') or {};current=after.get('sessions') or {}
    if len(sessions)!=500 or set(sessions)!=set(current):errors.append('PPP session identity set changed or unread')
    else:
        for name,one in sessions.items():
            two=current[name]
            if (not isinstance(one,dict) or not isinstance(two,dict) or one.get('up') is not True or two.get('up') is not True
                    or not isinstance(one.get('l3Device'),str) or not one['l3Device'] or one['l3Device']!=two.get('l3Device')
                    or type(one.get('uptime')) is not int or type(two.get('uptime')) is not int or two['uptime']<one['uptime']):
                errors.append('PPP device/uptime changed or unread: '+name)
    if not isinstance(before_map,dict) or len(before_map)!=1000 or before_map!=after_map:errors.append('1000-client MAC/WAN mapping changed or unread')
    return errors

def cleanup_errors(original_uci,current_uci,original_sha,current_sha,original_rules,current_rules):
    result=[]
    if not original_uci or current_uci!=original_uci:result.append('network UCI does not match baseline')
    if not re.fullmatch(r'[0-9a-f]{64}',original_sha or '') or original_sha!=current_sha:result.append('network bytes do not match baseline')
    if not original_rules or original_rules!=current_rules:result.append('IPv4 rules do not match baseline')
    return result

def setup_script():
    lines=['set -eu']
    for i,name in enumerate(NAMES):
        values={name+'_dev':'device',name+'_dev.type':'bridge',name+'_dev.name':'br-'+name,
                name+'_dev.bridge_empty':'1',name:'interface',name+'.device':'br-'+name,
                name+'.proto':'static',name+'.ipaddr':'198.18.200.'+str(i+1),name+'.netmask':'255.255.255.255',name+'.auto':'0'}
        lines.extend('uci set '+shlex.quote('network.'+key+'='+value) for key,value in values.items())
    return '\n'.join(lines+['uci commit network','ubus -t 15 call network reload {}'])

def delete_script():
    return 'set -eu; '+'; '.join('uci -q delete network.'+name+suffix+' || true' for name in NAMES for suffix in ('','_dev'))+'; uci commit network; ubus -t 15 call network reload {}'

def direct(vm,command,data=b''):
    got=subprocess.run(vm.ssh+[command],input=data,capture_output=True,timeout=20)
    if got.returncode or got.stderr:raise RuntimeError('read-only poll failed: '+got.stderr.decode(errors='replace'))
    return got.stdout

def poll(vm,names,truth=True):
    command='BM_NOTIFY_NAMES='+shlex.quote(json.dumps(list(names)))+' BM_NOTIFY_TRUTH='+('1' if truth else '0')+' ucode -'
    try:return json.loads(direct(vm,command,POLL_UCODE.encode()))
    except (OSError,ValueError,RuntimeError,subprocess.TimeoutExpired) as error:return {'readError':type(error).__name__+': '+str(error)}

def wait_event(vm,event,start,log):
    targets=event['targets'];last_mismatch=dict.fromkeys(targets,start);truth_times={};converged={};deadline=start+35
    while True:
        began=time.monotonic();value=poll(vm,targets);finished=time.monotonic()
        log.write(json.dumps({'monotonic':finished,'event':event,'poll':value})+'\n');log.flush()
        matched_now=set()
        for name,wanted in targets.items():
            try:actual=truth_value(value.get('truth',{}).get(name))
            except ValueError:continue
            if actual['up'] is not wanted:
                last_mismatch[name]=finished;continue
            if name not in truth_times:
                truth_times[name]={'earliest':last_mismatch[name],'observed':finished}
                deadline=max(deadline,finished+35)
            if view_matches(value.get('agent'),'interfaces',name,actual) and view_matches(value.get('binding'),'wans',name,actual):
                matched_now.add(name)
                if name not in converged:
                    converged[name]={'truthChangedInterval':[truth_times[name]['earliest'],truth_times[name]['observed']],
                                     'observedConvergedAt':finished,
                                     'convergenceUpperBoundMs':convergence_ms(truth_times[name]['earliest'],finished)}
        if len(matched_now)==len(targets):
            maximum=max(row['convergenceUpperBoundMs'] for row in converged.values())
            if maximum>35000:raise ConvergenceFailure('daemon convergence exceeds 35000 ms')
            return {'complete':True,'targets':converged,'maxConvergenceMs':maximum}
        if finished>=deadline:raise ConvergenceFailure('truth/view convergence did not complete in the bounded window')
        time.sleep(max(0,2-(time.monotonic()-began)))

def runtime(vm,label,session_names):
    command='BM_NOTIFY_SESSIONS='+shlex.quote(json.dumps(sorted(session_names)))+' ucode -'
    value=json.loads(vm.run(label,command,RUNTIME_UCODE.encode(),timeout=60).stdout)
    value['processes']=normalize_processes(value.get('processes'))
    (vm.out/(label+'.json')).write_text(json.dumps(value,indent=2)+'\n')
    return value

def cleanup(vm,baseline,log):
    old=vm.out/'network.original';uci=(vm.out/'network.uci.before').read_bytes();rules=(vm.out/'rules.before').read_bytes()
    boot=vm.read('cleanup-boot','cat /proc/sys/kernel/random/boot_id').decode().strip()
    if boot!=baseline['boot']:raise RuntimeError('cleanup refuses a changed guest boot')
    pending=vm.read('cleanup-pending','uci changes').decode()
    if any(not re.match(r'^-?network\.bmn[0-9](?:_dev)?(?:[.=]|$)',line) for line in pending.splitlines()):
        raise RuntimeError('cleanup refuses foreign pending UCI changes')
    start=time.monotonic();vm.run('delete-fixtures',delete_script())
    while True:
        began=time.monotonic();value=poll(vm,NAMES,truth=False);at=time.monotonic()
        log.write(json.dumps({'kind':'delete','monotonic':at,'poll':value})+'\n');log.flush()
        if views_absent(value,NAMES):break
        if at-start>=60:raise ConvergenceFailure('deleted fixture rows remain after 60 seconds')
        time.sleep(max(0,2-(time.monotonic()-began)))
    deletion_ms=convergence_ms(start,at)
    deadline=time.monotonic()+60
    while True:
        current=direct(vm,'uci show network')
        if current==uci:break
        if time.monotonic()>=deadline:raise RuntimeError('cleanup UCI differs; original bytes were not overwritten')
        time.sleep(2)
    body=old.read_bytes()
    if hashlib.sha256(body).hexdigest()!=baseline['networkSha256']:raise RuntimeError('saved network backup changed')
    vm.run('restore-network-bytes','cat > /etc/config/network',body)
    digest=vm.read('restored-network-sha','sha256sum /etc/config/network').decode().split()[0]
    deadline=time.monotonic()+60
    while True:
        current_rules=direct(vm,'ip -4 rule show')
        if current_rules==rules:break
        if time.monotonic()>=deadline:raise RuntimeError('cleanup IPv4 rules differ')
        time.sleep(2)
    failures=cleanup_errors(uci,current,baseline['networkSha256'],digest,rules,current_rules)
    if failures:raise RuntimeError('; '.join(failures))
    return {'complete':True,'deleteConvergenceMs':deletion_ms,'networkSha256':digest,'uciEqual':True,'rulesEqual':True}

@contextlib.contextmanager
def recorded_lock(profile,vm):
    try:
        with target_lock(profile):yield
    except (Exception,KeyboardInterrupt) as error:
        vm.report.setdefault('error',type(error).__name__+': '+str(error))
        vm.report['complete']=False;vm.report['finishedAt']=time.time();vm.save()
        raise

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile',required=True);parser.add_argument('--out',required=True)
    parser.add_argument('--plan',action='store_true');parser.add_argument('--maintenance',action='store_true')
    parser.add_argument('--cleanup-from');parser.add_argument('--seed',type=int,default=5001000)
    args=parser.parse_args();profile=load_profile(args.profile);events=event_plan(args.seed)
    if (profile['role'],profile['name'],profile['host'],profile['port'])!=('scale','bm-scale-s500','127.0.0.1',2222):parser.error('only the named scale VM 127.0.0.1:2222 is supported')
    if not args.plan and (not args.maintenance or os.geteuid()!=0):parser.error('live/cleanup requires root and --maintenance')
    out=pathlib.Path(args.out).resolve()
    if out.is_relative_to(RIG.parent):parser.error('output must be outside the public source repository')
    out.mkdir(parents=True,exist_ok=False)
    report={'schema':1,'complete':False,'acceptance':False,'target':profile['name'],'ssh':'127.0.0.1:2222',
            'profileSha256':fingerprint(args.profile),'sourceSha256':source_hashes(),'seed':args.seed,'eventPlan':events,
            'events':[],'mutationIntent':False,'cleanupComplete':False,'startedAt':time.time(),
            'scope':'ordinary UCI interfaces; dynamic interfaces outside UCI remain a known limitation'}
    vm=LabSession(profile,out,report);baseline=None;before=None;reference=None
    if args.plan:
        report.update(complete=True,planOnly=True,vmContact=False);vm.save();print(json.dumps({'complete':True,'planOnly':True,'events':events}));return 0
    vm.save()
    with (out/'polls.jsonl').open('x') as log,recorded_lock(profile,vm):
        try:
            vm.ownership();vm.console('true','root-console',seconds=15)
            if args.cleanup_from:
                previous=pathlib.Path(args.cleanup_from).resolve();saved=json.loads(previous.read_text())
                if (saved.get('target')!=profile['name'] or saved.get('ssh')!='127.0.0.1:2222'
                        or saved.get('profileSha256')!=report['profileSha256'] or saved.get('mutationIntent') is not True
                        or not isinstance(saved.get('baseline'),dict)):
                    raise ValueError('cleanup receipt does not identify owned fixtures on this VM')
                for name in ('network.original','network.uci.before','rules.before'):
                    shutil.copyfile(previous.parent/name,out/name)
                baseline=saved['baseline'];report['baseline']=baseline;report['mutationIntent']=True
                report['cleanupOf']=str(previous)
            else:
                pending=vm.read('pending-uci','uci changes')
                if pending.strip():raise ValueError('pending UCI changes; no mutation allowed')
                text=vm.read('network-uci-before','uci show network')
                if re.search(rb'^network\.bmn[^.=]*=',text,re.M):raise ValueError('pre-existing bmn fixture section; no mutation allowed')
                body=vm.read('network-original','cat /etc/config/network')
                (out/'network.original').write_bytes(body);(out/'network.uci.before').write_bytes(text)
                rules=vm.read('rules-before','ip -4 rule show');(out/'rules.before').write_bytes(rules)
                reference=ReferenceState(vm,500,1000).read('reference-before')
                names=[r['section'] for r in reference['inventory']['sessions']]
                if set(names)!={'r'+str(i) for i in range(5101,5601)}:raise ValueError('reference PPP identity set differs')
                before=runtime(vm,'runtime-before',names)
                baseline={'boot':before['boot'],'networkSha256':hashlib.sha256(body).hexdigest()}
                report['baseline']=baseline;report['beforeMap']=assignment_map(reference['inventory']['assignments'])
                initial_errors=invariants(before,before,report['beforeMap'],report['beforeMap'])
                if initial_errors:raise ValueError('baseline invariant unread: '+'; '.join(initial_errors))
                report['mutationIntent']=True;vm.save();vm.run('create-fixtures',setup_script(),timeout=60)
                initial={'kind':'setup-reload','targets':dict.fromkeys(NAMES,False)}
                report['setup']=wait_event(vm,initial,time.monotonic(),log);vm.save()
                for index,event in enumerate(events[:-1]):
                    row={'index':index,**event,'complete':False};report['events'].append(row);vm.save()
                    start=time.monotonic()
                    if event['kind']=='reload':vm.run('event-'+str(index),'ubus -t 15 call network reload {}')
                    else:
                        commands=['ubus -t 15 call network.interface.'+name+(' up {}' if up else ' down {}') for name,up in event['targets'].items()]
                        vm.run('event-'+str(index),'set -eu; '+'; '.join(commands))
                    row.update(wait_event(vm,event,start,log));vm.save()
        except (Exception,KeyboardInterrupt) as error:
            report['error']=type(error).__name__+': '+str(error)
            report['failureClass']='product-or-environment' if isinstance(error,ConvergenceFailure) else 'controller-or-prerequisite'
        finally:
            if report['mutationIntent'] and baseline is not None:
                try:
                    report['cleanup']=cleanup(vm,baseline,log);report['cleanupComplete']=True
                except (Exception,KeyboardInterrupt) as error:report['cleanupError']=type(error).__name__+': '+str(error)
            if before is not None and report['cleanupComplete']:
                try:
                    after_reference=ReferenceState(vm,500,1000).read('reference-after')
                    after=runtime(vm,'runtime-after',before['sessions'])
                    report['invariantErrors']=invariants(before,after,report['beforeMap'],assignment_map(after_reference['inventory']['assignments']))
                    report['passDeltas']={}
                    for name in ('pppoe','binding'):
                        old=before[name].get('passTotals') or {};new=after[name].get('passTotals') or {}
                        a,b=old.get('overBudget'),new.get('overBudget')
                        report['passDeltas'][name]={'overBudget':b-a if type(a) is int and type(b) is int and b>=a else None,
                            'maxMsBefore':old.get('maxMs'),'maxMsAfter':new.get('maxMs'),
                            'flag10Seconds':type(new.get('maxMs')) in (int,float) and new['maxMs']>10000,
                            'note':'maxMs is a lifetime counter; latency is recorded and is not an acceptance blocker'}
                except (Exception,KeyboardInterrupt) as error:report['invariantReadError']=type(error).__name__+': '+str(error)
            try:report['inputsUnchanged']=report['sourceSha256']==source_hashes() and report['profileSha256']==fingerprint(args.profile)
            except (Exception,KeyboardInterrupt) as error:
                report['inputsUnchanged']=False;report['provenanceError']=type(error).__name__+': '+str(error)
            report['complete']=(report['cleanupComplete'] and report['inputsUnchanged']
                and not any(report.get(k) for k in ('error','cleanupError','invariantReadError','invariantErrors','provenanceError'))
                and (bool(args.cleanup_from) or len(report['events'])==23 and all(r['complete'] is True for r in report['events'])))
            report['acceptance']=report['complete'] and not args.cleanup_from
            report['finishedAt']=time.time();report['machineSeconds']=report['finishedAt']-report['startedAt'];vm.save()
    print(json.dumps({k:report.get(k) for k in ('complete','acceptance','error','cleanupError','invariantErrors','invariantReadError','cleanupComplete')}))
    return 0 if report['complete'] else 1
if __name__=='__main__':raise SystemExit(main())
