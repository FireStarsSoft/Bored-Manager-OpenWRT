#!/usr/bin/env python3
"""Capture bounded netifd/ubusd syscalls on an identified isolated VM.

Uses a previously verified diagnostic binary. Tracing affects scheduling;
these results cannot serve as performance acceptance measurements.
"""
import argparse
import json
import pathlib
import re
import shlex
import time

from lab_session import LabSession
from rig_cases import RIG, load_profile
from rig_runner import fingerprint, source_hashes, target_lock
from vm_trace import TraceSession, ROLES


# Read-only guest projection: no raw status, configuration or consumer bodies
# leave the guest. Hashes and token-presence summaries do not establish safety.
READINESS_CODE = r'''
import * as fs from 'fs';
import { connect } from 'ubus';
let boot=trim(fs.readfile('/proc/sys/kernel/random/boot_id',128)||''),host=trim(fs.readfile('/proc/sys/kernel/hostname',128)||'');
if(host!=ARGV[1]||!match(boot,/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/))die('notify readiness guest identity refused');
let errors=[], binaries=[], consumers=[], processes=[];
function problem(path,why) { push(errors,{path:path,reason:why});return {path:path,state:why}; }
function same(a,b) { return sprintf('%J',a)==sprintf('%J',b); }
function stamp(s) { return s?{type:s.type,uid:s.uid,gid:s.gid,mode:s.mode,nlink:s.nlink,inode:s.inode,dev:s.dev,size:s.size,mtime:s.mtime,ctime:s.ctime}:null; }
function regular(path) {
 let parts=split(path,'/'),p='';
 for(let i=1;i<length(parts)-1;i++){p+='/'+parts[i];let s=fs.lstat(p);if(!s||s.type!='directory'||s.uid!==0)return null;}
 let s=fs.lstat(path);return s&&s.type=='file'&&s.uid===0&&s.nlink===1?stamp(s):null;
}
function hash(path) {
 let f=fs.popen('/usr/bin/sha256sum '+path,'r');if(!f)return null;
 let line=f.read(512),extra=f.read(1),rc=f.close();
 let m=match(line||'',/^([a-f0-9]{64})  /);return !extra&&rc===0&&m?m[1]:null;
}
function pin(path,summary) {
 let before=regular(path);if(!before)return problem(path,fs.lstat(path)?'unread':'absent');
 if(before.size>16777216||(summary&&before.size>65536))return problem(path,'capped');
 let sha=hash(path),flags={};if(!sha)return problem(path,'unread');
 if(summary){let f=fs.open(path,'r');if(!f)return problem(path,'unread');let body=f.read(65537);f.close();
  if(type(body)!='string'||length(body)!=before.size)return problem(path,'changed');
  for(let token in ['IFUPDATE_DATA','ifupdate','ubus','uci','firewall','/etc/init.d/','zone','ip4table'])flags[token]=index(body,token)>=0;
 }
 if(!same(before,regular(path))||sha!=hash(path))return problem(path,'changed');
 return {path:path,state:'read',bytes:before.size,sha256:sha,identity:before,summary:summary?flags:null};
}
for(let path in ['/sbin/netifd','/sbin/ubusd','/usr/bin/ucode'])push(binaries,pin(path,false));
for(let dir in ['/lib','/usr/lib','/usr/lib/ucode']){
 let names=fs.lsdir(dir);if(type(names)!='array'){push(binaries,problem(dir,'unread'));continue;}
 if(length(names)>512){push(binaries,problem(dir,'capped'));continue;}
 for(let name in sort(names)){
  if(!(match(name,/^lib(ubus|ubox|ucode)[A-Za-z0-9_.-]*\.so[0-9.]*$/)||(dir=='/usr/lib/ucode'&&name in ['ubus.so','fs.so','uloop.so'])))continue;
  let path=dir+'/'+name,s=fs.lstat(path);
  if(s&&s.type=='link'){
   let f=fs.popen('/bin/readlink -f '+path,'r'),target=f?f.read(513):null,extra=f?f.read(1):null,rc=f?f.close():-1;
   target=target?trim(target):null;
   if(extra||rc!==0||!target||!match(target,/^\/(lib|usr\/lib)\/[A-Za-z0-9_.\/-]+$/)||index(target,'..')>=0){push(binaries,problem(path,'unread'));continue;}
   let row=pin(target,false);row.alias=path;if(!same(stamp(s),stamp(fs.lstat(path))))row=problem(path,'changed');push(binaries,row);
  }else push(binaries,pin(path,false));
 }
}
for(let role in ['libubus','libubox','libucode']){let found=false;for(let row in binaries)if(row.state=='read'&&index(row.path,'/'+role)>=0)found=true;if(!found)push(binaries,problem(role,'unread'));}
let dir='/etc/hotplug.d/iface',dirBefore=fs.lstat(dir),names=dirBefore&&dirBefore.type=='directory'&&dirBefore.uid===0?fs.lsdir(dir):null;
if(type(names)!='array')push(consumers,problem(dir,dirBefore?'unread':'absent'));
else if(length(names)>64)push(consumers,problem(dir,'capped'));
else {let total=0;for(let name in sort(names)){
 if(!match(name,/^[A-Za-z0-9_.-]{1,128}$/)||name in ['.','..']){push(consumers,problem('/etc/hotplug.d/iface','unread'));continue;}
 let path='/etc/hotplug.d/iface/'+name,s=fs.lstat(path);total+=s?.size||0;
 if(total>262144){push(consumers,problem(path,'capped'));break;}push(consumers,pin(path,true));
}let dirNamesAfter=fs.lsdir(dir);if(type(dirNamesAfter)!='array'||!same(stamp(dirBefore),stamp(fs.lstat(dir)))||!same(sort(names),sort(dirNamesAfter)))push(consumers,problem(dir,'changed'));
else push(consumers,{path:dir,state:'read',kind:'directory',identity:stamp(dirBefore),entries:length(names)});}
if(fs.lstat('/etc/hotplug.json'))push(consumers,pin('/etc/hotplug.json',true));else push(consumers,{path:'/etc/hotplug.json',state:'absent'});
for(let role in ['netifd','ubusd']){
 let f=fs.popen('/bin/busybox pidof '+role,'r'),text=f?trim(f.read(128)||''):null,extra=f?f.read(1):null,rc=f?f.close():-1;
 if(extra||rc!==0||!text||!match(text,/^[1-9][0-9]*$/)){push(processes,problem(role,'unread'));continue;}
 let base='/proc/'+text,stat=fs.readfile(base+'/stat',8193),status=fs.readfile(base+'/status',8193),cut=stat?rindex(stat,') '):-1;
 let uid=match(status||'',/\nUid:[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]+([0-9]+)/);
 let cmd=fs.readfile(base+'/cmdline',513),exe=fs.readlink(base+'/exe'),argvSha=hash(base+'/cmdline');
 if(cut<0||length(stat)>8192||!uid||!cmd||length(cmd)>512||exe!='/sbin/'+role||!argvSha){push(processes,problem(role,'unread'));continue;}
 let last=fs.readfile(base+'/stat',8193),end=last?rindex(last,') '):-1,lastUid=match(fs.readfile(base+'/status',8193)||'',/\nUid:[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]+([0-9]+)/);
 if(end<0||length(last)>8192||split(substr(stat,cut+2),' ')[19]!=split(substr(last,end+2),' ')[19]||exe!=fs.readlink(base+'/exe')||argvSha!=hash(base+'/cmdline')||!same(uid,lastUid)){push(processes,problem(role,'changed'));continue;}
 // Only executable path and argv digest, never arbitrary arguments.
 push(processes,{path:role,state:'read',pid:int(text),startTicks:split(substr(stat,cut+2),' ')[19],exe:exe,argvSha256:argvSha,uids:[int(uid[1]),int(uid[2]),int(uid[3]),int(uid[4])]});
}
let bus=connect(),status=bus?bus.call('network.interface.'+ARGV[0],'status',{}):null,metadata=[];
let iface={name:ARGV[0],state:type(status)=='object'?'read':'unread',up:type(status?.up)=='bool'?status.up:null,metadata:metadata,metadataState:type(status?.data)=='object'?'read':'unread',unlistedKeyCount:null};
if(type(status?.data)=='object'){
 let count=0;for(let key,value in status.data){if(key in ['zone','ip4table','ip6table','metric','delegate','ipv6','mtu'])push(metadata,{key:key,type:type(value),preexisting:true,semantic:true,safeActor:false});else count++;}iface.unlistedKeyCount=count;
}
if(iface.state!='read')push(errors,{reason:'interface-status-unread'});
if(iface.metadataState!='read')push(errors,{reason:'interface-metadata-unread'});
if(type(iface.up)!='bool')push(errors,{reason:'interface-up-unread'});
if(boot!=trim(fs.readfile('/proc/sys/kernel/random/boot_id',128)||'')||host!=trim(fs.readfile('/proc/sys/kernel/hostname',128)||''))die('notify readiness closing guest identity refused');
printf('%J\n',{schema:1,bootId:boot,hostname:host,binaries:binaries,consumers:consumers,processes:processes,interface:iface,errors:errors});
'''


def readiness_snapshot(vm, interface, label, deadline, report):
    from decision_session import bounded_command, decode, timed_command
    from lab_session import digest
    remaining=deadline-time.monotonic()
    if remaining<=0:raise TimeoutError('notify readiness deadline')
    data=READINESS_CODE.encode()
    if len(data)>65536:raise ValueError('notify readiness fixed source exceeds stdin cap')
    record=dict(inputBytes=len(data),inputSha256=digest(data));report['readinessCommands'].append(record)
    # Existing ucode system deadline owns only its direct collector child.
    # Fixed source uses bounded stdin, as in transition_readiness.ReadVM.
    command='ulimit -t 20 && ulimit -v 65536 && exec '+timed_command(['/usr/bin/ucode','--','-',interface,vm.hostname],25000)
    result=bounded_command(vm.ssh+[command],timeout=min(30,remaining),stdout_cap=131072,stderr_cap=16384,
        input_bytes=data,record=record,on_record=lambda row:vm.save(),out_dir=vm.out,label=label)
    if (result['stderr']!=b'bm-decision-command rc=0\n' or record.get('remoteSystemReturns')!=[0]
            or record.get('remoteDescendantsUnknown') is not False):
        raise ValueError('notify readiness direct collector status or guest stderr unread')
    value=decode(result['stdout'])
    if (type(value) is not dict or set(value)!={'schema','bootId','hostname','binaries','consumers','processes','interface','errors'}
            or type(value['schema']) is not int or value['schema']!=1 or value['hostname']!=vm.hostname or re.fullmatch(r'[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}',value['bootId'] or '') is None
            or any(type(value[k]) is not list or len(value[k])>128 for k in ('binaries','consumers','processes','errors'))
            or type(value['interface']) is not dict or value['interface'].get('name')!=interface):
        raise ValueError('notify readiness projection unread')
    if (not all(type(row) is dict and row.get('state') in ('read','absent','unread','capped','changed') for key in ('binaries','consumers','processes') for row in value[key])
            or len(value['processes'])!=2 or {row.get('path') for row in value['processes']}!={'netifd','ubusd'}
            or any(row.get('state')!='read' for row in value['processes'])
            or not {'/sbin/netifd','/sbin/ubusd','/usr/bin/ucode'} <= {row.get('path') for row in value['binaries']}
            or any(row.get('state')!='read' for row in value['binaries'])
            or any(not any('/'+role in row.get('path','') for row in value['binaries']) for role in ('libubus','libubox','libucode'))
            or any(row.get('state')!='read' and not (row.get('path')=='/etc/hotplug.json' and row.get('state')=='absent') for row in value['consumers'])
            or value['interface'].get('state')!='read' or value['interface'].get('metadataState')!='read'
            or type(value['interface'].get('up')) is not bool):
        raise ValueError('notify readiness required census unread')
    for row in value['processes']:
        if (set(row)!={'path','state','pid','startTicks','exe','argvSha256','uids'} or type(row['pid']) is not int or row['pid']<1
                or type(row['startTicks']) is not str or re.fullmatch('[0-9]+',row['startTicks']) is None
                or row['exe']!='/sbin/'+row['path'] or type(row['argvSha256']) is not str or re.fullmatch('[a-f0-9]{64}',row['argvSha256']) is None
                or type(row['uids']) is not list or len(row['uids'])!=4 or any(type(uid) is not int or not 0<=uid<4294967295 for uid in row['uids'])):
            raise ValueError('notify readiness process tuple unread')
    metadata=value['interface'].get('metadata')
    if (type(metadata) is not list or len(metadata)>7 or type(value['interface'].get('unlistedKeyCount')) is not int
            or value['interface']['unlistedKeyCount']<0 or any(type(row) is not dict or set(row)!={'key','type','preexisting','semantic','safeActor'}
            or row['key'] not in ('zone','ip4table','ip6table','metric','delegate','ipv6','mtu') or row['type'] not in ('null','bool','int','double','string','array','object')
            or row['preexisting'] is not True or row['semantic'] is not True or row['safeActor'] is not False for row in metadata)):
        raise ValueError('notify readiness redacted metadata schema unread')
    for row in value['binaries']:
        if row['state']=='read' and (type(row.get('sha256')) is not str or re.fullmatch('[a-f0-9]{64}',row['sha256']) is None
                or type(row.get('bytes')) is not int or not 0<=row['bytes']<=16777216):
            raise ValueError('notify readiness installed hash unread')
    directory=[row for row in value['consumers'] if row.get('path')=='/etc/hotplug.d/iface']
    if (len(directory)!=1 or directory[0].get('state')!='read' or directory[0].get('kind')!='directory'
            or type(directory[0].get('entries')) is not int or not 0<=directory[0]['entries']<=64
            or type(directory[0].get('identity')) is not dict or directory[0]['identity'].get('type')!='directory'
            or directory[0]['identity'].get('uid')!=0):
        raise ValueError('notify readiness consumer directory census unread')
    return value


def notify_readiness(profile, out, report, interface, plan=False):
    report.update(case='notify-actor-readiness',readOnly=True,safeActor=False,applied=False,liveReady=False,VMContacted=False,
        protocolCorrespondence=None,correspondenceReason='Installed hashes alone do not prove source/binary correspondence or consumer safety',
        metrics=dict.fromkeys(('sourcePublished','brokerForwarded','sourceToCallbackLatency','globalBacklog','deliveryDrop')),
        readinessCommands=[],secondaryErrors=[],interface=interface)
    vm=LabSession(profile,out,report)
    vm.save()
    if plan:report.update(planReady=True,VMContacted=False);vm.save();return 0
    deadline=time.monotonic()+90;primary=None
    try:
        with target_lock(profile):
            vm.ownership()
            report['VMContacted']=True
            before=readiness_snapshot(vm,interface,'notify-readiness-opening',deadline,report)
            report['readiness']=before;vm.save()
            after=readiness_snapshot(vm,interface,'notify-readiness-closing',deadline,report)
            report['readinessClosing']=after;vm.ownership()
            report['observationsUnchanged']=before==after
            report['inputsUnchanged']=report['toolHashes']==source_hashes() and report['profileSha256']==fingerprint(profile['profilePath'])
            report['complete']=not before['errors'] and before==after and report['inputsUnchanged']
            if not report['complete']:raise ValueError('notify readiness incomplete, unread or changed')
    except (Exception,KeyboardInterrupt) as error:
        primary=error
        report.update(complete=False,error=type(error).__name__+': '+str(error)[:512])
        report['secondaryErrors']=[str(note)[:512] for note in getattr(error,'__notes__',[])[:8]]
    finally:
        if time.monotonic()>=deadline:report.update(complete=False,error=report.get('error','notify readiness deadline'))
        try:vm.save()
        except (Exception,KeyboardInterrupt) as publication:
            if primary is not None:
                primary.add_note('notify readiness final publication: '+str(publication)[:512]);raise primary
            raise
    return 0 if report['complete'] else 1


TRACING_READINESS_CODE = r'''
import * as fs from 'fs';
let boot=trim(fs.readfile('/proc/sys/kernel/random/boot_id',128)||''),host=trim(fs.readfile('/proc/sys/kernel/hostname',128)||'');
if(length(ARGV)!=1||host!=ARGV[0]||!match(boot,/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/))die('notify tracing census guest identity refused');
let errors=[];
function same(a,b){return sprintf('%J',a)==sprintf('%J',b);}
function stamp(s){return s?{type:s.type,uid:s.uid,gid:s.gid,mode:s.mode,nlink:s.nlink,inode:s.inode,dev:s.dev,size:s.size}:null;}
function bad(path,state){if(state!='absent')push(errors,{path:path,reason:state});return {path:path,state:state,identity:stamp(fs.lstat(path))};}
function text(path,cap){let s=fs.lstat(path);if(!s)return bad(path,'absent');if(s.type!='file')return bad(path,'unread');let body=fs.readfile(path,cap+1);if(type(body)!='string')return bad(path,'unread');if(length(body)>cap)return bad(path,'capped');return {path:path,state:'read',identity:stamp(s),value:body};}
function fixed(command,cap){let f=fs.popen(command,'r');if(!f)return null;let body=f.read(cap+1),rc=f.close();return type(body)=='string'&&length(body)<=cap&&rc===0?body:null;}
function hash(path){let line=fixed('/usr/bin/sha256sum '+path,512),m=match(line||'',/^([a-f0-9]{64})  /);return m?m[1]:null;}
function pin(path){let s=fs.lstat(path),before=stamp(s);if(!s)return bad(path,'absent');if(s.type!='file'||s.uid!==0||s.nlink!==1)return bad(path,'unread');if(s.size>16777216)return bad(path,'capped');let sha=hash(path);if(!sha)return bad(path,'unread');if(!same(before,stamp(fs.lstat(path)))||sha!=hash(path))return bad(path,'changed');return {path:path,state:'read',identity:before,bytes:s.size,sha256:sha};}
let release=text('/proc/sys/kernel/osrelease',256);if(release.state=='read')release.value=trim(release.value);
let names=['UPROBES','UPROBE_EVENTS','FTRACE','TRACEPOINTS','EVENT_TRACING','FTRACE_SYSCALLS','KPROBE_EVENTS','PERF_EVENTS','KALLSYMS','DEBUG_INFO','BPF','BPF_SYSCALL'];
let config={path:'/proc/config.gz',state:'absent',identity:null,sha256:null,flags:[]};for(let name in names)push(config.flags,{name:'CONFIG_'+name,state:'unknown',value:null});
let gz=fs.lstat(config.path);
if(gz){config.identity=stamp(gz);let compressed=fs.readfile(config.path,262145),sha=hash(config.path);
 if(gz.type!='file'||type(compressed)!='string'||length(compressed)>262144||!sha)config.state='unread';
 else {let body=fixed('/bin/busybox zcat /proc/config.gz',1048576);config.state=body===null?'unread':'read';config.sha256=sha;
  if(body!==null)for(let line in split(body,'\n'))for(let row in config.flags){let m=match(line,/^(CONFIG_[A-Z0-9_]+)=([ymn])$/),n=match(line,/^# (CONFIG_[A-Z0-9_]+) is not set$/);if(m&&m[1]==row.name){row.state='read';row.value=m[2];}else if(n&&n[1]==row.name){row.state='read';row.value='n';}}
  if(!same(config.identity,stamp(fs.lstat(config.path)))||sha!=hash(config.path))config.state='changed';
 }
 if(config.state!='read')push(errors,{path:config.path,reason:config.state});
}
let binaries=[];for(let path in ['/sbin/netifd','/sbin/ubusd','/usr/bin/ucode','/lib/libubus.so.20251202','/lib/libubox.so.20260213','/usr/lib/libucode.so.20230711','/usr/lib/ucode/fs.so','/usr/lib/ucode/ubus.so','/usr/lib/ucode/uloop.so'])push(binaries,pin(path));
let tools=[];for(let name in ['readelf','objdump','perf','bpftrace','gdb','strace']){let found=fixed('command -v '+name,512),path=found?trim(found):null;if(!path)push(tools,{name:name,state:'absent',path:null,identity:null});else if(!match(path,/^\/(usr\/)?s?bin\/[A-Za-z0-9_.-]+$/))push(tools,{name:name,state:'unread',path:null,identity:null});else {let s=fs.lstat(path);push(tools,{name:name,state:s?'read':'unread',path:path,identity:stamp(s)});}}
let mounts=text('/proc/self/mountinfo',65536),roots=[];
for(let path in ['/sys/kernel/tracing','/sys/kernel/debug/tracing']){
 let mount=null;if(mounts.state=='read')for(let line in split(mounts.value,'\n')){let parts=split(line,' - '),left=split(parts[0],' '),right=split(parts[1]||'',' ');if(left[4]==path&&right[0]=='tracefs')mount={path:path,filesystem:'tracefs'};else if(path=='/sys/kernel/debug/tracing'&&left[4]=='/sys/kernel/debug'&&right[0]=='debugfs'&&!mount)mount={path:'/sys/kernel/debug',filesystem:'debugfs'};}
 let s=fs.lstat(path),root={path:path,state:mounts.state!='read'?'unread':!mount?'not-mounted':!s?'absent':s.type!='directory'?'unread':'read',mount:mount,identity:stamp(s),presence:[],controls:[],counters:[]};
 if(root.state=='unread')push(errors,{path:path,reason:'unread'});
 if(root.state=='read'){
  for(let name in ['uprobe_events','events/uprobes','instances','available_events']){let p=path+'/'+name,t=fs.lstat(p);push(root.presence,{path:p,state:t?'read':'absent',identity:stamp(t)});}
  for(let name in ['trace_clock','current_tracer','tracing_on']){let row=text(path+'/'+name,2048);if(row.state=='read'){row.value=trim(row.value);if(!match(row.value,/^[][A-Za-z0-9_ -]{1,2048}$/)){row=bad(row.path,'unread');}}push(root.controls,row);}
  for(let name in ['per_cpu/cpu0/stats','per_cpu/cpu1/stats','uprobe_profile']){let row=text(path+'/'+name,4096);if(row.state=='read'){
   let values=[];for(let line in split(row.value,'\n')){line=trim(line);if(!line)continue;if(name=='uprobe_profile'){let fields=split(line,/[ \t]+/);if(length(fields)!=3||!match(fields[1],/^[0-9]+$/)||!match(fields[2],/^[0-9]+$/)){row.state='unread';break;}push(values,{index:length(values),hits:fields[1],misses:fields[2]});}else {let m=match(line,/^([a-z ]+):[ \t]*([0-9]+(\.[0-9]+)?)$/);if(!m||!(m[1] in ['entries','overrun','commit overrun','bytes','oldest event ts','now ts','dropped events','read events'])){row.state='unread';break;}push(values,{key:m[1],value:m[2]});}}
   row.value=row.state=='read'?values:null;if(row.state!='read')push(errors,{path:row.path,reason:row.state});
  }push(root.counters,row);}
 }
 push(roots,root);
}
if(boot!=trim(fs.readfile('/proc/sys/kernel/random/boot_id',128)||'')||host!=trim(fs.readfile('/proc/sys/kernel/hostname',128)||''))die('notify tracing census closing identity refused');
printf('%J\n',{schema:1,bootId:boot,hostname:host,kernelRelease:release,config:config,binaries:binaries,tools:tools,traceRoots:roots,errors:errors});
'''

TRACING_BINARIES=('/sbin/netifd','/sbin/ubusd','/usr/bin/ucode','/lib/libubus.so.20251202',
    '/lib/libubox.so.20260213','/usr/lib/libucode.so.20230711','/usr/lib/ucode/fs.so',
    '/usr/lib/ucode/ubus.so','/usr/lib/ucode/uloop.so')
TRACING_ROOTS=('/sys/kernel/tracing','/sys/kernel/debug/tracing')
TRACING_CONFIG=('UPROBES','UPROBE_EVENTS','FTRACE','TRACEPOINTS','EVENT_TRACING','FTRACE_SYSCALLS',
    'KPROBE_EVENTS','PERF_EVENTS','KALLSYMS','DEBUG_INFO','BPF','BPF_SYSCALL')


def tracing_static(value):
    # Counter values are observations, never static configuration or zero-loss proof.
    return {**value,'traceRoots':[{**root,'counters':[{k:v for k,v in row.items() if k!='value'}
        for row in root['counters']]} for root in value['traceRoots']]}


def tracing_snapshot(vm,label,deadline,report):
    from decision_session import bounded_command,decode,timed_command
    from lab_session import digest
    remaining=deadline-time.monotonic()
    if remaining<=0:raise TimeoutError('notify tracing census deadline')
    data=TRACING_READINESS_CODE.encode()
    if len(data)>65536:raise ValueError('fixed tracing census exceeds stdin cap')
    record=dict(inputBytes=len(data),inputSha256=digest(data));report['readinessCommands'].append(record)
    command='ulimit -t 20 && ulimit -v 65536 && exec '+timed_command(['/usr/bin/ucode','--','-',vm.hostname],25000)
    result=bounded_command(vm.ssh+[command],timeout=min(30,remaining),stdout_cap=131072,stderr_cap=16384,
        input_bytes=data,record=record,on_record=lambda row:vm.save(),out_dir=vm.out,label=label)
    if result['stderr']!=b'bm-decision-command rc=0\n' or record.get('remoteSystemReturns')!=[0] or record.get('remoteDescendantsUnknown') is not False:
        raise ValueError('notify tracing census direct collector status or stderr unread')
    value=decode(result['stdout'])
    if (type(value) is not dict or set(value)!={'schema','bootId','hostname','kernelRelease','config','binaries','tools','traceRoots','errors'}
            or type(value['schema']) is not int or value['schema']!=1 or value['hostname']!=vm.hostname
            or type(value['bootId']) is not str or re.fullmatch(r'[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}',value['bootId']) is None
            or any(type(value[k]) is not list or len(value[k])>64 for k in ('binaries','tools','traceRoots','errors'))):
        raise ValueError('notify tracing census projection unread')
    def rows(items,paths,states=('read','absent','unread','capped','changed')):
        return (len(items)==len(paths) and all(type(row) is dict and row.get('state') in states
                and (row['state']!='absent' or row.get('identity') is None and 'value' not in row) for row in items)
            and {row.get('path') for row in items}==set(paths))
    def identity(row):
        pin=row.get('identity')
        return (type(pin) is dict and set(pin)=={'type','uid','gid','mode','nlink','inode','dev','size'}
            and pin['type'] in ('file','directory','link','char','block','fifo','socket')
            and all(type(pin[k]) is int and pin[k]>=0 for k in ('uid','gid','mode','nlink','inode','size'))
            and type(pin['dev']) is dict and set(pin['dev'])=={'major','minor'}
            and all(type(pin['dev'][k]) is int and pin['dev'][k]>=0 for k in ('major','minor')))
    if (not rows(value['binaries'],TRACING_BINARIES) or not rows(value['traceRoots'],TRACING_ROOTS,('read','absent','unread','not-mounted'))
            or type(value['kernelRelease']) is not dict or value['kernelRelease'].get('path')!='/proc/sys/kernel/osrelease'
            or type(value['config']) is not dict or value['config'].get('path')!='/proc/config.gz'
            or type(value['config'].get('flags')) is not list or len(value['config']['flags'])!=len(TRACING_CONFIG)
            or {row.get('name') for row in value['config']['flags'] if type(row) is dict}!={'CONFIG_'+k for k in TRACING_CONFIG}
            or len(value['tools'])!=6 or {row.get('name') for row in value['tools'] if type(row) is dict}!= {'readelf','objdump','perf','bpftrace','gdb','strace'}):
        raise ValueError('notify tracing census fixed scope unread')
    release=value['kernelRelease'];config=value['config']
    if (release.get('state') not in ('read','absent','unread','capped')
            or release.get('state')=='read' and (not identity(release) or type(release.get('value')) is not str
                or re.fullmatch(r'[A-Za-z0-9_.+-]{1,256}',release['value']) is None)
            or config.get('state') not in ('read','absent','unread','changed')
            or config.get('state')=='read' and (not identity(config) or type(config.get('sha256')) is not str
                or re.fullmatch('[a-f0-9]{64}',config['sha256']) is None)
            or config.get('state')=='absent' and (config.get('identity') is not None or config.get('sha256') is not None
                or any(row.get('state')!='unknown' or row.get('value') is not None for row in config['flags']))):
        raise ValueError('notify tracing census kernel/config pin unread')
    for row in value['binaries']:
        if row['state']=='read' and (type(row.get('bytes')) is not int or not 0<=row['bytes']<=16777216
                or type(row.get('sha256')) is not str or re.fullmatch('[a-f0-9]{64}',row['sha256']) is None or not identity(row)
                or row['identity']['type']!='file' or row['identity']['uid']!=0 or row['identity']['nlink']!=1
                or row['identity']['size']!=row['bytes']):
            raise ValueError('notify tracing census binary pin unread')
    for row in value['tools']:
        if (row.get('state') not in ('read','absent','unread')
                or row.get('state')=='read' and (not identity(row) or type(row.get('path')) is not str
                    or re.fullmatch(r'/(usr/)?s?bin/[A-Za-z0-9_.-]+',row['path']) is None)
                or row.get('state')=='absent' and (row.get('path') is not None or row.get('identity') is not None)):
            raise ValueError('notify tracing census tool presence unread')
    for row in value['config']['flags']:
        if row.get('state') not in ('read','unknown') or (row['state']=='read' and row.get('value') not in ('y','m','n')) or (row['state']=='unknown' and row.get('value') is not None):
            raise ValueError('notify tracing census config flag unread')
    for root in value['traceRoots']:
        if any(type(root.get(k)) is not list for k in ('presence','controls','counters')):raise ValueError('notify tracing census root unread')
        if root['state']=='not-mounted' and root.get('mount') is not None:raise ValueError('unmounted tracefs has contradictory mount evidence')
        if root['state']=='read':
            if (not identity(root) or root['identity']['type']!='directory' or type(root.get('mount')) is not dict
                    or root['mount'] not in (dict(path=root['path'],filesystem='tracefs'),dict(path='/sys/kernel/debug',filesystem='debugfs'))
                    or root['path']=='/sys/kernel/tracing' and root['mount']['filesystem']!='tracefs'):
                raise ValueError('notify tracing census mount identity unread')
            if (not rows(root['presence'],[root['path']+'/'+p for p in ('uprobe_events','events/uprobes','instances','available_events')],('read','absent'))
                    or not rows(root['controls'],[root['path']+'/'+p for p in ('trace_clock','current_tracer','tracing_on')],('read','absent','unread','capped'))
                    or not rows(root['counters'],[root['path']+'/'+p for p in ('per_cpu/cpu0/stats','per_cpu/cpu1/stats','uprobe_profile')],('read','absent','unread','capped'))):
                raise ValueError('notify tracing census per-root scope unread')
            for row in root['controls']:
                if row['state']=='read' and (not identity(row) or type(row.get('value')) is not str or re.fullmatch(r'[A-Za-z0-9_ \[\]-]{1,2048}',row['value']) is None):raise ValueError('trace control metadata unread')
            for row in root['counters']:
                if row['state']=='read':
                    if not identity(row) or type(row.get('value')) is not list or len(row['value'])>128:raise ValueError('trace counter metadata unread')
                    for i,v in enumerate(row['value']):
                        if row['path'].endswith('/uprobe_profile'):
                            valid=(type(v) is dict and set(v)=={'index','hits','misses'} and type(v['index']) is int and v['index']==i
                                and all(type(v[k]) is str and re.fullmatch('[0-9]+',v[k]) for k in ('hits','misses')))
                        else:
                            valid=(type(v) is dict and set(v)=={'key','value'} and v['key'] in ('entries','overrun','commit overrun','bytes','oldest event ts','now ts','dropped events','read events')
                                and type(v['value']) is str and re.fullmatch(r'[0-9]+(\.[0-9]+)?',v['value']))
                        if not valid:raise ValueError('trace counter value unread')
            if any(row['state']=='read' and not identity(row) for row in root['presence']):raise ValueError('trace presence metadata unread')
        elif root['presence'] or root['controls'] or root['counters']:raise ValueError('unmounted tracefs cannot grant file observations')
    return value


def notify_tracing_readiness(profile,out,report,plan=False):
    report.update(case='notify-tracing-readiness',readOnly=True,applied=False,liveReady=False,VMContacted=False,
        safeActor=False,protocolCorrespondence=None,capabilityQualified=False,collectorScope='direct collector child only; no probe or loss qualification',
        metrics=dict.fromkeys(('sourcePublished','brokerForwarded','sourceToCallbackLatency','globalBacklog','deliveryDrop')),
        readinessCommands=[],secondaryErrors=[])
    vm=LabSession(profile,out,report);vm.save()
    if plan:report.update(planReady=True);vm.save();return 0
    deadline=time.monotonic()+90;primary=None
    try:
        with target_lock(profile):
            vm.ownership();report['VMContacted']=True
            before=tracing_snapshot(vm,'notify-tracing-opening',deadline,report);report['readiness']=before;vm.save()
            after=tracing_snapshot(vm,'notify-tracing-closing',deadline,report);report['readinessClosing']=after;vm.ownership()
            report['staticObservationsUnchanged']=tracing_static(before)==tracing_static(after)
            report['dynamicCountersChanged']=[a['counters']!=b['counters'] for a,b in zip(before['traceRoots'],after['traceRoots'])]
            report['inputsUnchanged']=report['toolHashes']==source_hashes() and report['profileSha256']==fingerprint(profile['profilePath'])
            observed=[before['kernelRelease'],before['config'],*before['binaries'],*before['tools'],*before['traceRoots']]
            observed += [row for root in before['traceRoots'] for key in ('presence','controls','counters') for row in root[key]]
            report['complete']=(not before['errors'] and report['staticObservationsUnchanged'] and report['inputsUnchanged']
                and before['kernelRelease'].get('state')=='read' and all(row['state']=='read' for row in before['binaries'])
                and not any(row.get('state') in ('unread','capped','changed') for row in observed))
            if not report['complete']:raise ValueError('notify tracing census unread, capped or static identity changed')
    except (Exception,KeyboardInterrupt) as error:
        primary=error;report.update(complete=False,error=type(error).__name__+': '+str(error)[:512])
        report['secondaryErrors']=[str(note)[:512] for note in getattr(error,'__notes__',[])[:8]]
    finally:
        if time.monotonic()>=deadline:report.update(complete=False,error=report.get('error','notify tracing census deadline'))
        try:vm.save()
        except (Exception,KeyboardInterrupt) as publication:
            if primary is not None:primary.add_note('notify tracing census final publication: '+str(publication)[:512]);raise primary
            raise
    return 0 if report['complete'] else 1


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ['profile','out']:parser.add_argument('--'+name,required=True)
    parser.add_argument('--strace-bin')
    parser.add_argument('--notify-readiness',action='store_true')
    parser.add_argument('--notify-tracing-readiness',action='store_true')
    parser.add_argument('--interface')
    parser.add_argument('--maintenance',action='store_true');parser.add_argument('--plan',action='store_true')
    args=parser.parse_args(argv);profile=load_profile(args.profile)
    if args.notify_tracing_readiness:
        if args.notify_readiness or args.interface is not None or args.maintenance or args.strace_bin is not None:
            parser.error('tracing census forbids actor readiness/interface/maintenance/strace flags')
        if (profile['role'],profile['host'],profile['port']) not in [('scale','127.0.0.1',2222),('upgrade','127.0.0.1',2223)] or profile['name']!={'scale':'bm-scale-s500','upgrade':'bm-upgrade-acceptance'}.get(profile['role']):
            parser.error('tracing census requires an identified isolated target')
    elif args.notify_readiness:
        if (profile['role'],profile['host'],profile['port']) not in [('scale','127.0.0.1',2222),('upgrade','127.0.0.1',2223)] or profile['name']!={'scale':'bm-scale-s500','upgrade':'bm-upgrade-acceptance'}.get(profile['role']) or args.maintenance or args.strace_bin is not None:
            parser.error('read-only notify readiness requires isolated target and forbids --maintenance/--strace-bin')
        if args.interface is None:args.interface='wan'
        if re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}',args.interface) is None or args.interface in ('.','..'):
            parser.error('canonical interface name required')
    elif args.interface is not None or not args.strace_bin:
        parser.error('trace mode requires --strace-bin and forbids --interface')
    if not (args.notify_readiness or args.notify_tracing_readiness) and (profile['role'] not in ['scale','upgrade'] or not args.maintenance):
        parser.error('isolated VM with --maintenance required')
    if args.notify_readiness or args.notify_tracing_readiness:
        from host_underlay import path_no_links
        out=path_no_links(pathlib.Path(args.out).absolute())
    else:out=pathlib.Path(args.out).resolve()
    if out.is_relative_to(RIG.parent):parser.error('new external evidence required')
    out.mkdir(mode=0o700,parents=True,exist_ok=False)
    report=dict(schema=1,complete=False,acceptance=False,target=profile['name'],
        ssh=f"127.0.0.1:{profile['port']}",toolHashes=source_hashes(),profileSha256=fingerprint(args.profile))
    if args.notify_readiness:return notify_readiness(profile,out,report,args.interface,args.plan)
    if args.notify_tracing_readiness:return notify_tracing_readiness(profile,out,report,args.plan)
    vm=LabSession(profile,out,report);tracer=TraceSession(vm,args.strace_bin)
    if args.plan:
        report.update(planReady=True,applied=False,processes=list(ROLES),secondsEach=10);vm.save();return 0
    before=None;created=False
    command='cat /proc/sys/kernel/random/boot_id; sha256sum /etc/config/network /etc/config/firewall /sbin/netifd /sbin/ubusd; pidof netifd ubusd'
    with target_lock(profile):
        try:
            vm.ownership();before=vm.read('trace-before',command)
            vm.run('trace-stage','umask 077; mkdir '+vm.remote);created=True;tracer.stage()
            results=[tracer.capture(role,'trace-'+role) for role in ROLES]
            report['complete']=all(row['complete'] for row in results)
        except Exception as error:report['error']=f'{type(error).__name__}: {error}'
        finally:
            try:
                if before is not None:vm.check('unchanged boot processes configuration and firmware',vm.read('trace-after',command)==before)
                if created:
                    files=['diagnostic-strace','diagnostic-trace.sh','diagnostic-file.sh']+[role+'.'+suffix for role in ROLES for suffix in ['trace','meta','stderr']]
                    vm.run('trace-cleanup','rm -f '+' '.join(vm.remote+'/'+name for name in files)+'; rmdir '+vm.remote)
            except Exception as error:report['cleanupError']=str(error)
            report['inputsUnchanged']=report['toolHashes']==source_hashes() and report['profileSha256']==fingerprint(args.profile)
            report['complete']=report['complete'] and report['inputsUnchanged'] and not report.get('cleanupError');vm.save()
    print({key:report.get(key) for key in ['complete','acceptance','error','cleanupError']})
    return 0 if report['complete'] else 1


if __name__=='__main__':raise SystemExit(main())
