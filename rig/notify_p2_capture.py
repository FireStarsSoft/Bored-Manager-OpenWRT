"""Opt-in P2 leg for the existing ordinary three-receiver composition.

Pinned retained native executable only. Collection is not delivery/source/global
qualification; root owns guest trials and separately registered integration.
"""
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import time
import uuid
import hashlib

import decision_session as ds
from host_underlay import decode, read_file
import notify_finite_delivery as finite
import notify_ordinary_actor as actor
from notify_measurement import LIMITED_EXEC
from notify_netifd_context import LIBUBUS_SHA256
from notify_ordinary_receivers import (joint_account, P2_CLOSE_IDENTITY_CAP as CLOSE_IDENTITY_CAP,
    P2_CLOSE_READ_CAP as CLOSE_READ_CAP, P2_CLOSE_CAP as CLOSE_CAP, P2_CLOSE_SCAN_CAP as CLOSE_SCAN_CAP)

BINARY_SHA256=finite.P2_SHA256
BINARY_BYTES=25096
SECONDS=9
STDOUT_CAP=1<<20
STDERR_CAP=16384
PROC_PROOF_CAP=262144
# Cumulative stat intake across both full guards; never reset on a retry.
# Only an authenticated lifecycle context gets the two-attempt allowance.
PROC_STAT_CAP=2<<20
PROC_WATCHDOG_STAT_CAP=4<<20
# Full 500-WAN process observations are outside the product latency budget.
# The combined command has one total bound; its READY child remains 1000 ms.
PROC_OBSERVE_SECONDS=5
STARTUP_SECONDS=2
STARTUP_READY_SECONDS=6
ARM_SECONDS=STARTUP_SECONDS+STARTUP_READY_SECONDS
TRANSPORT_SECONDS=15
ROOT_RE=r'/tmp/bm-rig-transition-[0-9]{10,20}-p2-witness'
WIRE_CAP=8<<20
WIRE_SYSCALLS=('execve','execveat','socket','socketpair','connect','read','readv','recvmsg','recvfrom',
    'write','writev','sendmsg','sendto','close','close_range','dup','dup2','dup3','fcntl','shutdown',
    'clone','clone3','fork','vfork','exit','exit_group','sendmmsg','recvmmsg','io_uring_setup',
    'io_uring_enter','io_uring_register','pidfd_getfd','sendfile','splice','vmsplice','tee')


def wire_argv(root):
    """The existing binary traces its direct native child from its first exec."""
    finite.need(re.fullmatch(ROOT_RE,root),'P2 wire fixed root')
    return [root+'/strace','-q','-I','1','-ttt','-T','-s','65536','-xx','-v','-e',
        'trace='+','.join(WIRE_SYSCALLS),'-o',root+'/monitor.trace',root+'/p2',str(SECONDS),str(STDOUT_CAP)]

COMMON=r'''import * as fs from 'fs';
function check(ok,why){if(!ok)die('P2 '+why);}
function text(p,n){let s=fs.readfile(p,n+1);check(type(s)=='string'&&length(s)<=n,'read '+p);return s;}
function hash(p){let f=fs.popen('/usr/bin/sha256sum '+p,'r'),s=f?f.read(512):null,x=f?f.read(1):null,rc=f?f.close():-1,m=match(s||'',/^([a-f0-9]{64})  /);check(!x&&rc===0&&m,'hash '+p);return m[1];}
function stamp(s){check(s,'stamp');return {dev:s.dev,inode:s.inode,uid:s.uid,gid:s.gid,mode:s.mode};}
function same(a,b){return sprintf('%J',a)==sprintf('%J',b);}
let root=ARGV[0];check(length(ARGV)==1&&match(root,/^\/tmp\/bm-rig-transition-[0-9]{10,20}-p2-witness$/),'fixed root');
function metadata(){let d=fs.lstat(root),p=root+'/p2',s=fs.lstat(p);check(d&&d.type=='directory'&&d.uid===0&&d.gid===0&&d.mode===448&&same(sort(fs.lsdir(root)||[]),['p2']),'directory names/type');check(s&&s.type=='file'&&s.uid===0&&s.gid===0&&s.mode===448&&s.nlink===1&&s.size===25096,'binary metadata');let h=hash(p);check(h=='4bf8ad1eef792fe563efbfcd8ec2d16ef7850931fae0bc64ff68e59f444320f0','binary SHA');return {directory:stamp(d),file:stamp(s),bytes:s.size,sha256:h};}
'''
META=COMMON+"printf('%J\\n',metadata());"

MAP_BACKING=r'''
function map_backing(p,a,b){check(type(a)=='int'&&type(b)=='int'&&a>=0&&a<b,'map backing range');return p+'/map_files/'+sprintf('%x-%x',a,b);}
'''

# Finite full-census fences, not continuous child-absence observation. Read
# complete stat records, emit stable identities/counts, and declare omission.
# 1024 admits the supported 500 PPP leaders plus a finite 524-process host
# allowance. Independent task, byte, output and time fences still fail closed.
PROC_GUARD=r'''
let procStatCap=2097152;
let procBytes=0,procReads=0,procTasks=0,procPhase='opening',procOpening=null;
function proc_read(path,pid){let body=fs.readfile(path,8193),readError=fs.error();if(!(type(body)=='string'&&length(body)<=8192)){let found=filter(procOpening||[],r=>r.pid===pid),opening=length(found)==1?{pid:found[0].pid,parentPid:found[0].parentPid,startTicks:found[0].startTicks}:null;let diagnostic=sprintf('%J',{schema:1,kind:'P2 proc stat read refusal',phase:procPhase,pid:pid,pathPrefix:substr(path,0,128),pathBytes:length(path),pathTruncated:length(path)>128,returnedType:type(body),returnedBytes:type(body)=='string'?length(body):null,readErrorType:type(readError),readErrorPrefix:type(readError)=='string'?substr(readError,0,256):null,readErrorBytes:type(readError)=='string'?length(readError):null,readErrorTruncated:type(readError)=='string'&&length(readError)>256,openingIdentity:opening,capBytes:8192,readLimitBytes:8193,recordCapBytes:4096});warn(diagnostic+'\n');}check(type(body)=='string'&&length(body)<=8192,'read '+path);return body;}
function proc_names(path,limit){let names=fs.lsdir(path);check(type(names)=='array'&&length(names)<=32768,'proc directory unread/cap');for(let n in names)check(!match(n,/^[0-9]+$/)||match(n,/^[1-9][0-9]{0,6}$/),'proc numeric name');names=sort(filter(names,n=>match(n,/^[1-9][0-9]{0,6}$/)));check(length(names)>0&&length(names)<=limit,'proc membership cap');return names;}
function proc_stat(path,pid){let body=proc_read(path,pid);procBytes+=length(body);procReads++;check(procBytes<=procStatCap,'proc stat total cap');let c=rindex(body,') '),first=index(body,' ');check(c>first&&match(substr(body,0,first),/^[1-9][0-9]{0,6}$/)&&int(substr(body,0,first))===pid,'proc stat PID');let f=split(substr(body,c+2),' ');check(length(f)>=20&&match(f[1]||'',/^[0-9]{1,7}$/)&&int(f[1])<=4194304&&match(f[19]||'',/^[0-9]{1,20}$/),'proc PPID/epoch');return {pid:pid,parentPid:int(f[1]),startTicks:f[19]};}
function proc_membership_diagnostic(names,finalNames,rows){
 let added=filter(finalNames,n=>index(names,n)<0),removed=filter(names,n=>index(finalNames,n)<0),changed=[...added,...removed];
 function identities(values){let found=filter(values||[],r=>index(changed,''+r.pid)>=0);return {count:length(found),truncated:length(found)>8,rows:map(slice(found,0,8),r=>({pid:r.pid,parentPid:r.parentPid,startTicks:r.startTicks}))};}
 let diagnostic={schema:1,kind:'P2 proc membership refusal',phase:procPhase,
  opening:map(names,n=>int(n)),final:map(finalNames,n=>int(n)),
  added:{count:length(added),truncated:length(added)>64,pids:map(slice(added,0,64),n=>int(n))},
  removed:{count:length(removed),truncated:length(removed)>64,pids:map(slice(removed,0,64),n=>int(n))},
  openingIdentities:identities(procOpening),completedIdentities:identities(rows),
  identityScope:'already-read census rows only; no fresh final identity inferred',recordCapBytes:12288};
 let body=sprintf('%J',diagnostic);
 if(length(body)>12288)body=sprintf('%J',{schema:1,kind:'P2 proc membership refusal',phase:procPhase,openingCount:length(names),finalCount:length(finalNames),addedCount:length(added),removedCount:length(removed),recordTruncated:true,recordCapBytes:12288});
 warn(body+'\n');
}
function proc_census(target){let names=proc_names('/proc',1024),rows=[];
 for(let name in names){let pid=int(name),p='/proc/'+name,before=proc_stat(p+'/stat',pid),tasks=proc_names(p+'/task',64),members=[];check(index(tasks,name)>=0,'proc leader task absent');
  for(let tid in tasks){procTasks++;check(procTasks<=4096,'proc total task cap');let t=proc_stat(p+'/task/'+tid+'/stat',int(tid));check(t.parentPid===before.parentPid,'task parent mismatch');check(t.parentPid!==target,'live child in full task census');if(tid==name)check(t.startTicks==before.startTicks,'leader task epoch');push(members,{tid:int(tid),parentPid:t.parentPid,startTicks:t.startTicks});}
  check(same(proc_names(p+'/task',64),tasks)&&same(proc_stat(p+'/stat',pid),before),'proc task/epoch drift');
  for(let t in members){let end=proc_stat(p+'/task/'+t.tid+'/stat',t.tid);check(end.parentPid===t.parentPid&&end.startTicks==t.startTicks,'task epoch drift');}
  check(same(proc_names(p+'/task',64),tasks)&&same(proc_stat(p+'/stat',pid),before),'closing task/epoch drift');
  push(rows,{pid:pid,parentPid:before.parentPid,startTicks:before.startTicks,tasks:members});
 }
 let finalNames=proc_names('/proc',1024);if(!same(finalNames,names))proc_membership_diagnostic(names,finalNames,rows);check(same(finalNames,names),'full proc membership drift');return {identities:rows,statReads:0,statBytes:0,readIdentityFields:['pid','parentPid','startTicks'],readFences:{processReads:3,taskReads:2,targetClosingReads:1},rawStatTextRetained:false};
}
function proc_children(pid){let p='/proc/'+pid+'/task/'+pid+'/children',s=fs.lstat(p),se=fs.error(),body=fs.readfile(p,4097),be=fs.error();
 if(s==null||body==null){check(s==null&&body==null&&se=='No such file or directory'&&be=='No such file or directory','children capability unread');let end=fs.lstat(p),ee=fs.error();check(end==null&&ee=='No such file or directory','children capability drift');return {available:false,capability:'ENOENT'};}
 check(se==null&&be==null&&s.type=='file'&&length(body)<=4096&&trim(body)=='','children present/unread/cap');let end=fs.lstat(p),ee=fs.error();check(ee==null&&end&&same(stamp(s),stamp(end)),'children identity drift');return {available:true,capability:'read',raw:body};
}
function proc_guard(pid){let byteStart=procBytes,readStart=procReads,census=proc_census(pid),target=filter(census.identities,r=>r.pid===pid);check(length(target)==1&&length(target[0].tasks)==1&&target[0].tasks[0].tid===pid,'native single task');let children=proc_children(pid);check(same(proc_names('/proc/'+pid+'/task',64),[''+pid]),'target task drift');let end=proc_stat('/proc/'+pid+'/stat',pid);check(end.parentPid===target[0].parentPid&&end.startTicks==target[0].startTicks,'target capability epoch drift');census.statBytes=procBytes-byteStart;census.statReads=procReads-readStart;if(procOpening==null){procOpening=census.identities;procPhase='closing';}return {census:census,children:children};}
function proc_equal(a,b){return same(a.census.identities,b.census.identities)&&same(a.children,b.children);}
'''

PROC_PREFLIGHT=(COMMON.split('let root=ARGV[0];',1)[0]+PROC_GUARD+r'''
let self=text('/proc/self/stat',8192),pid=int(substr(self,0,index(self,' ')));check(pid>0&&pid<=4194304,'preflight self PID');let first=proc_guard(pid),last=proc_guard(pid);check(proc_equal(first,last),'preflight full proc drift');printf('%J\n',{complete:true,opening:first,closing:last});
''').encode()

PROCESS=MAP_BACKING+PROC_GUARD+r'''
check(type(expected)=='object'&&same(metadata(),expected),'staged drift');
let pid=process.pid,p='/proc/'+pid;check(type(pid)=='int'&&pid>0&&pid<=4194304,'PID');
let stat=text(p+'/stat',8192),cut=rindex(stat,') ');check(cut>=0,'stat');let fields=split(substr(stat,cut+2),' '),ticks=fields[19],parent=int(fields[1]);
check(match(ticks||'',/^[1-9][0-9]{0,19}$/)&&parent>0,'process epoch');
let argv=text(p+'/cmdline',8192),exe=fs.readlink(p+'/exe'),status=text(p+'/status',8192);
check(exe==root+'/p2'&&argv==root+'/p2\x009\x001048576\x00'&&match(status,/\nUid:[ \t]+0[ \t]+0[ \t]+0[ \t]+0\n/)&&hash(p+'/exe')==expected.sha256,'executable argv UID');
let procFirst=proc_guard(pid);
let ps=text('/proc/'+parent+'/stat',8192),pc=rindex(ps,') ');check(pc>=0,'parent stat');let parentStart=split(substr(ps,pc+2),' ')[19];
check(fs.readlink('/proc/'+parent+'/exe')=='/usr/bin/ucode'&&index(text('/proc/'+parent+'/cmdline',8192),root+'/p2')>=0,'direct timed parent');
let maps=text(p+'/maps',131072),lines=split(maps,'\n');if(lines[length(lines)-1]=='')pop(lines);check(length(lines)>0&&length(lines)<=256,'maps count');
let libs={},ranges=[],last=0;
for(let line in lines){let m=match(line,/^([a-f0-9]{1,16})-([a-f0-9]{1,16}) ([r-][w-][x-][ps]) ([a-f0-9]+) ([a-f0-9]+):([a-f0-9]+) ([0-9]+)( +(.*))?$/);check(m,'maps syntax');let a=int(m[1],16),b=int(m[2],16),name=m[9]||null;check(a>=last&&a<b,'map range');last=b;if(!name||substr(name,0,1)=='[')continue;check(substr(name,0,1)=='/'&&index(name,' ')<0,'mapped path');if(name==root+'/p2')continue;check(match(name,/^\/(lib|usr\/lib)\/(libubus\.so\.20251202|libubox\.so\.20260213|libblobmsg_json\.so\.20260213|libgcc_s\.so\.1|libc\.so|libjson-c\.so\.[0-9.]+)$/),'unexpected library');let h=hash(name),backing=map_backing(p,a,b),back=fs.stat(backing),s=fs.stat(name);check(back&&s&&same(stamp(back),stamp(s))&&hash(backing)==h,'loaded backing');let row={path:name,identity:stamp(s),bytes:s.size,sha256:h};check(!libs[name]||same(libs[name],row),'library drift');libs[name]=row;push(ranges,{range:m[1]+'-'+m[2],path:name});}
let values=[];for(let name in sort(keys(libs)))push(values,libs[name]);
let ubus=filter(values,v=>match(v.path,/\/libubus\.so\.20251202$/));check(length(ubus)==1&&ubus[0].sha256=='08e2db53e069e9248c5a495543ce34367f53838a9855ffbaa25fc277a87f9206','installed libubus');
for(let name in ['libubox.so.20260213','libblobmsg_json.so.20260213','libgcc_s.so.1','libc.so'])check(length(filter(values,v=>substr(v.path,-length(name))==name))==1,'needed library');
let end=text(p+'/stat',8192),ec=rindex(end,') ');check(ec>=0&&split(substr(end,ec+2),' ')[19]==ticks&&text(p+'/cmdline',8192)==argv&&fs.readlink(p+'/exe')==exe&&maps==text(p+'/maps',131072),'closing process drift');
let procLast=proc_guard(pid);check(proc_equal(procFirst,procLast),'full process/task/PPID census drift');
let now={pid:pid,startTicks:ticks,parentPid:parent,parentStartTicks:parentStart,argv:argv,exe:exe,libraries:values,maps:maps};
if(process.startTicks!=null)check(same(now,process),'process/library epoch drift');
printf('%J\n',{process:now,mono:clock(true),procGuard:{opening:procFirst,closing:procLast}});
'''

CLOSE=r'''
check(same(metadata(),expected),'closing staged drift');
function gone(pid,start){let p='/proc/'+pid,s=fs.readfile(p+'/stat',8193);if(s==null){check(!fs.lstat(p),'unread process');return;}check(length(s)<=8192,'stat cap');let c=rindex(s,') ');check(c>=0&&split(substr(s,c+2),' ')[19]!=start,'known process remains');}
check(type(process)=='object'&&type(process.pid)=='int'&&process.startTicks!=null,'missing bound child epoch');gone(process.pid,process.startTicks);gone(process.parentPid,process.parentStartTicks);
for(let row in process.libraries){let s=fs.stat(row.path);check(s&&same(stamp(s),row.identity)&&s.size===row.bytes&&hash(row.path)==row.sha256,'closing library drift');}
// Refuse any remaining executable/argv/cwd/FD user before unlink. Never kill an unknown process.
function users(){let names=fs.lsdir('/proc');check(type(names)=='array'&&length(names)<=32768,'proc names');names=sort(filter(names,n=>match(n,/^[1-9][0-9]{0,6}$/)));check(length(names)>0&&length(names)<=1024,'proc count');let used=0,total=0,identities=[];
for(let name in names){let p='/proc/'+name,s=text(p+'/stat',8192),c=rindex(s,') ');check(c>=0,'scan stat');let f=split(substr(s,c+2),' '),start=f[19],cmd=text(p+'/cmdline',8192),exe=fs.readlink(p+'/exe'),cwd=fs.readlink(p+'/cwd');check(match(start||'',/^[0-9]{1,20}$/)&&int(substr(s,0,index(s,' ')))===int(name),'scan PID/epoch syntax');let kernel=cmd==''&&(f[0]=='Z'||(int(f[6])&2097152));check(exe!=null||kernel,'scan exe');check(cwd!=null||kernel,'scan cwd');check(index(cmd,root)<0&&(exe==null||index(exe,root)<0)&&(cwd==null||index(cwd,root)<0),'namespace user');let ds=fs.opendir(p+'/fd');check(ds,'FD directory');let mark=ds.tell();check(type(mark)=='int','FD tell');function namesAt(){let out=[];while(true){let n=ds.read();if(n==null){check(fs.error()==null,'FD read');break;}if(n=='.'||n=='..')continue;check(match(n,/^[0-9]+$/)&&length(out)<4096,'FD name');push(out,n);}return sort(out);}let fds=namesAt(),links=[];for(let fd in fds){let link=fs.readlink(p+'/fd/'+fd);check(type(link)=='string'&&length(link)<=4096&&index(link,root)<0,'FD user/unread');push(links,{fd:fd,link:link});used++;total+=length(link);}let end=text(p+'/stat',8192),ec=rindex(end,') ');check(ec>=0&&split(substr(end,ec+2),' ')[19]==start&&text(p+'/cmdline',8192)==cmd&&fs.readlink(p+'/exe')==exe&&fs.readlink(p+'/cwd')==cwd,'scan epoch');check(ds.seek(mark)===true&&same(namesAt(),fds),'FD set drift');for(let row in links)check(fs.readlink(p+'/fd/'+row.fd)==row.link,'FD link drift');check(ds.close()===true,'FD close');total+=length(s)+length(cmd)+length(exe||'')+length(cwd||'');check(used<=65536&&total<=2097152,'scan cap');push(identities,{pid:int(name),startTicks:start,argv:cmd,exe:exe,cwd:cwd,fds:links});}
let last=fs.lsdir('/proc');check(type(last)=='array'&&same(sort(filter(last,n=>match(n,/^[1-9][0-9]{0,6}$/))),names),'proc drift');check(length(sprintf('%J',identities))<=1048576,'semantic scan receipt cap');return {processes:length(names),fds:used,bytes:total,identities:identities};}
let first=users(),last=users();
let scans={schema:1,kind:'P2 close semantic scans',opening:first,closing:last};
let scanReceipt=sprintf('%J',scans);check(length(scanReceipt)<=4193280,'close scan receipt cap');
let equal=same(first.identities,last.identities);if(!equal)printf('%s\n',scanReceipt);
check(equal,'closing semantic scan drift');
let receipt=sprintf('%J',{closed:true,users:{processes:first.processes,fds:first.fds,bytes:first.bytes},semanticScans:scans});
check(length(receipt)<4194304,'close receipt cap');
let finalMetadata=metadata();
if(!same(finalMetadata,expected))warn('P2 close metadata mismatch\n');
check(same(finalMetadata,expected),'closing metadata drift');
check(fs.unlink(root+'/p2')===true&&fs.rmdir(root)===true&&!fs.lstat(root),'exact namespace removal');printf('%s\n',receipt);
'''

READY=r'''import {connect} from 'ubus';
let u=connect();if(!u)die('P2 ready connect');let r=u.call(ARGV[0],'status',{bm_refactor_trace:ARGV[1]});if(type(r)!='object')die('P2 ready status');u.disconnect();printf('%J\n',{object:ARGV[0],method:'status',nonce:ARGV[1],reply:r,mono:clock(true)});
'''

# Separate programs keep the default direct timed-ucode parent contract intact.
# The raw file is created with wx before launch; growing size is bounded, while
# its inode/owner/mode and both staged executable pins remain fixed.
TRACE_COMMON=COMMON.replace("same(sort(fs.lsdir(root)||[]),['p2'])",
    "same(sort(fs.lsdir(root)||[]),['monitor.trace','p2','strace'])").replace(
    'return {directory:stamp(d),file:stamp(s),bytes:s.size,sha256:h};',r'''
let t=fs.lstat(root+'/strace'),r=fs.lstat(root+'/monitor.trace');
check(t&&t.type=='file'&&t.uid===0&&t.gid===0&&t.mode===448&&t.nlink===1&&t.size===1382984,'tracer metadata');
let th=hash(root+'/strace');check(th=='2f9e2f25b6849ebb1ef8189a9685b34b1277e34d47ef8e6c69076f7e495088ee','tracer SHA');
check(r&&r.type=='file'&&r.uid===0&&r.gid===0&&r.mode===384&&r.nlink===1&&r.size<8388608,'wire raw metadata/cap');
return {directory:stamp(d),file:stamp(s),bytes:s.size,sha256:h,
tracer:{identity:stamp(t),bytes:t.size,sha256:th},trace:stamp(r)};''')

TRACE_CHAIN=r'''
let attached=match(status,/\nTracerPid:[ \t]+([0-9]+)\n/);check(attached&&attached[1]==''+parent,'P2 exact tracer');
let tp='/proc/'+parent,ts=text(tp+'/status',8192),ta=text(tp+'/cmdline',8192),tm=text(tp+'/maps',131072);
check(fs.readlink(tp+'/exe')==root+'/strace'&&hash(tp+'/exe')==expected.tracer.sha256&&ta==wireSpec.tracerArgv&&
 match(ts,/\nUid:[ \t]+0[ \t]+0[ \t]+0[ \t]+0\n/)&&match(ts,/\nTracerPid:[ \t]+0\n/),'owned tracer exe/argv/UID');
let tf=split(substr(ps,pc+2),' '),timed=int(tf[1]),te=proc_stat('/proc/'+timed+'/stat',timed),tc=text('/proc/'+timed+'/cmdline',8192),tu=text('/proc/'+timed+'/status',8192);
check(timed>0&&fs.readlink('/proc/'+timed+'/exe')=='/usr/bin/ucode'&&tc==wireSpec.timedArgv&&match(tu,/\nUid:[ \t]+0[ \t]+0[ \t]+0[ \t]+0\n/),'direct timed tracer parent');
let tr=filter(procFirst.census.identities,r=>r.pid===parent),tt=filter(procFirst.census.identities,r=>r.pid===timed);
check(length(tr)==1&&tr[0].startTicks==parentStart&&tr[0].parentPid===timed&&length(tr[0].tasks)==1&&tr[0].tasks[0].tid===parent,'tracer generation/task');
check(length(tt)==1&&tt[0].startTicks==te.startTicks&&length(tt[0].tasks)==1&&tt[0].tasks[0].tid===timed,'timed parent generation/task');
let children=filter(procFirst.census.identities,r=>r.parentPid===parent),timedChildren=filter(procFirst.census.identities,r=>r.parentPid===timed);
check(length(children)==1&&children[0].pid===pid&&length(timedChildren)==1&&timedChildren[0].pid===parent,'exact owned chain children');
let tracerLibs={},lastRange=0,ml=split(tm,'\n');if(ml[length(ml)-1]=='')pop(ml);check(length(ml)>0&&length(ml)<=256,'tracer maps count');
for(let line in ml){let m=match(line,/^([a-f0-9]{1,16})-([a-f0-9]{1,16}) ([r-][w-][x-][ps]) ([a-f0-9]+) ([a-f0-9]+):([a-f0-9]+) ([0-9]+)( +(.*))?$/);check(m,'tracer maps syntax');let a=int(m[1],16),b=int(m[2],16),name=m[9]||null;check(a>=lastRange&&a<b,'tracer map range');lastRange=b;if(!name||substr(name,0,1)=='[')continue;
if(!(name==root+'/strace'||name=='/lib/libc.so'||name=='/lib/libgcc_s.so.1')){
// Only already-read fields. At most 1536 prefix bytes, each JSON-escaped to
// at most six bytes, plus bounded scalars: this record is below 12288 bytes.
let diagnostic=sprintf('%J',{schema:1,kind:'P2 tracer mapped path refusal',pid:parent,startTicks:parentStart,rangeStart:m[1],rangeEnd:m[2],pathBytes:length(name),lineBytes:length(line),pathPrefix:substr(name,0,512),linePrefix:substr(line,0,1024),pathTruncated:length(name)>512,lineTruncated:length(line)>1024,recordCapBytes:12288});
warn(diagnostic+'\n');
}
check(name==root+'/strace'||name=='/lib/libc.so'||name=='/lib/libgcc_s.so.1','tracer mapped path');let backing=map_backing(tp,a,b),s=fs.stat(name),actual=fs.stat(backing),h=hash(name);check(s&&actual&&same(stamp(s),stamp(actual))&&hash(backing)==h,'tracer mapped backing');let row={path:name,identity:stamp(s),bytes:s.size,sha256:h};check(!tracerLibs[name]||same(tracerLibs[name],row),'tracer library drift');tracerLibs[name]=row;}
check(tracerLibs[root+'/strace']&&tracerLibs[root+'/strace'].sha256==expected.tracer.sha256&&tracerLibs['/lib/libc.so'],'tracer required mappings');
function socket_proof(){let names=sort(fs.lsdir(p+'/fd')||[]);check(length(names)>0&&length(names)<=64,'P2 FD set/cap');let rows=[],sockets=[];
for(let fd in names){check(match(fd,/^(0|[1-9][0-9]{0,6})$/),'P2 FD name');let link=fs.readlink(p+'/fd/'+fd);check(type(link)=='string'&&length(link)<=4096,'P2 FD unread/cap');push(rows,{fd:int(fd),link:link});let m=match(link,/^socket:\[([1-9][0-9]*)\]$/);if(m)push(sockets,{fd:int(fd),inode:m[1]});}
check(length(sockets)==1,'P2 unique socket/no aliases');let socket=sockets[0],info=text(p+'/fdinfo/'+socket.fd,4096),unix=text(p+'/net/unix',262144),matches=[];
for(let line in split(unix,'\n')){let words=split(trim(line),/[ \t]+/);if(length(words)>=7&&words[6]==socket.inode)push(matches,line);}check(length(matches)==1,'P2 socket kernel row');
check(same(sort(fs.lsdir(p+'/fd')||[]),names),'P2 FD set drift');for(let row in rows)check(fs.readlink(p+'/fd/'+row.fd)==row.link,'P2 FD link drift');check(text(p+'/fdinfo/'+socket.fd,4096)==info,'P2 FD info drift');return {fd:socket.fd,socketInode:socket.inode,fdInfo:info,fdRows:rows,socketRow:matches[0]};}
let socketFirst=socket_proof(),tracerValues=[];for(let name in sort(keys(tracerLibs)))push(tracerValues,tracerLibs[name]);
let tracerFDs=sort(fs.lsdir(tp+'/fd')||[]),traceFDs=[],tracerLinks=[];check(length(tracerFDs)>0&&length(tracerFDs)<=64,'tracer FD cap');
for(let fd in tracerFDs){check(match(fd,/^(0|[1-9][0-9]{0,6})$/),'tracer FD name');let link=fs.readlink(tp+'/fd/'+fd);check(type(link)=='string'&&length(link)<=4096&&link!='socket:['+socketFirst.socketInode+']','tracer FD unread/socket alias');push(tracerLinks,{fd:fd,link:link});if(link==root+'/monitor.trace'){check(same(stamp(fs.stat(tp+'/fd/'+fd)),expected.trace),'tracer output backing');push(traceFDs,fd);}}
check(length(traceFDs)==1,'tracer exact output FD');let timedHash=hash('/proc/'+timed+'/exe');
let wireEpoch={tracerPid:parent,tracerStartTicks:parentStart,tracerArgv:ta,tracerExe:root+'/strace',tracerMaps:tm,tracerLibraries:tracerValues,
timedPid:timed,timedStartTicks:te.startTicks,timedArgv:tc,timedExeSha256:timedHash,tracerFDs:tracerLinks,socket:socketFirst,bootId:trim(text('/proc/sys/kernel/random/boot_id',128))};
check(match(wireEpoch.bootId,/^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$/),'P2 boot');
'''
TRACE_PROCESS=PROCESS.replace("check(fs.readlink('/proc/'+parent+'/exe')=='/usr/bin/ucode'&&index(text('/proc/'+parent+'/cmdline',8192),root+'/p2')>=0,'direct timed parent');",TRACE_CHAIN).replace(
    'let now={pid:pid,',r'''check(same(socketFirst,socket_proof())&&text(tp+'/cmdline',8192)==ta&&text(tp+'/maps',131072)==tm&&fs.readlink(tp+'/exe')==root+'/strace'&&proc_stat(tp+'/stat',parent).startTicks==parentStart&&same(proc_stat('/proc/'+timed+'/stat',timed),te)&&text('/proc/'+timed+'/cmdline',8192)==tc&&fs.readlink('/proc/'+timed+'/exe')=='/usr/bin/ucode'&&hash('/proc/'+timed+'/exe')==timedHash&&trim(text('/proc/sys/kernel/random/boot_id',128))==wireEpoch.bootId,'closing traced chain/socket drift');
check(same(sort(fs.lsdir(tp+'/fd')||[]),tracerFDs),'tracer FD set drift');for(let row in tracerLinks)check(fs.readlink(tp+'/fd/'+row.fd)==row.link,'tracer FD link drift');
for(let row in tracerValues){if(row.path==root+'/strace')continue;check(libs[row.path]&&same(libs[row.path],row),'shared tracer/P2 runtime backing');}
let now={wire:wireEpoch,pid:pid,''')

TRACE_CLOSE=CLOSE.replace('gone(process.parentPid,process.parentStartTicks);',
    "gone(process.parentPid,process.parentStartTicks);gone(process.wire.timedPid,process.wire.timedStartTicks);")
TRACE_CLOSE=TRACE_CLOSE.replace('for(let row in process.libraries)',
    'for(let row in [...process.libraries,...process.wire.tracerLibraries])').replace(
    "check(fs.unlink(root+'/p2')===true",r'''let raw=fs.lstat(root+'/monitor.trace');check(type(retained)=='object'&&raw&&same(stamp(raw),expected.trace)&&raw.size===retained.bytes&&hash(root+'/monitor.trace')==retained.sha256,'retained wire raw CAS');
check(fs.unlink(root+'/monitor.trace')===true&&fs.unlink(root+'/strace')===true&&fs.unlink(root+'/p2')===true''')


WATCHDOG_OBSERVATION=r'''
let cohortPending=null,cohortFailures=[],cohortAttempt=0,cohortAnchor=null;
function cohort_anchor(value){if(cohortAnchor==null)cohortAnchor=value;else check(same(cohortAnchor,value),'native/parent/library observation drift');}
function cohort_file(name,pin,body){let path=cohort.remote+'/'+name,s=fs.lstat(path);check(s&&s.type=='file'&&s.uid===0&&s.gid===0&&s.mode===384&&s.nlink===1&&s.size===pin.bytes&&same(stamp(s),pin.identity),'watchdog staged file');check(text(path,pin.bytes)==body&&hash(path)==pin.sha256,'watchdog staged body/hash');let end=fs.lstat(path);check(end&&same(stamp(end),pin.identity)&&end.nlink===1&&end.size===pin.bytes,'watchdog staged closing');}
function cohort_fence(){let tmp=fs.lstat('/tmp'),d=fs.lstat(cohort.remote);check(tmp&&tmp.type=='directory'&&tmp.uid===0&&d&&d.type=='directory'&&same(stamp(d),cohort.directory),'watchdog root');check(trim(text('/proc/sys/kernel/random/boot_id',128))==cohort.bootId,'watchdog boot');cohort_file('owner',cohort.ownerPin,cohort.owner+'\n');cohort_file('watchdog.sh',cohort.scriptPin,cohort.script);
 let path=cohort.remote+'/watchdog.identity',s=fs.lstat(path);check(s&&s.type=='file'&&s.uid===0&&s.gid===0&&s.mode===384&&s.nlink===1&&s.size<=256,'watchdog identity metadata');let identity=text(path,256);check(identity==cohort.pid+' '+cohort.startTicks+' '+cohort.owner+'\n','watchdog identity token');let before=proc_stat('/proc/'+cohort.pid+'/stat',cohort.pid),argv=text('/proc/'+cohort.pid+'/cmdline',8192),status=text('/proc/'+cohort.pid+'/status',8192);check(before.startTicks==cohort.startTicks&&argv=='/bin/sh\x00'+cohort.remote+'/watchdog.sh\x00'&&match(status,/\nUid:[ \t]+0[ \t]+0[ \t]+0[ \t]+0\n/),'watchdog epoch/argv/UID');check(same(proc_stat('/proc/'+cohort.pid+'/stat',cohort.pid),before)&&text('/proc/'+cohort.pid+'/cmdline',8192)==argv,'watchdog closing epoch/argv');let end=fs.lstat(path);check(end&&same(stamp(s),stamp(end))&&s.size===end.size&&s.nlink===end.nlink&&text(path,256)==identity,'watchdog identity closing');check(same(stamp(fs.lstat(cohort.remote)),cohort.directory),'watchdog root closing');}
function cohort_census(value){let rows=filter(value.census.identities,r=>r.pid===cohort.pid);check(length(rows)==1&&rows[0].startTicks==cohort.startTicks&&length(rows[0].tasks)==1&&rows[0].tasks[0].tid===cohort.pid,'watchdog full census epoch/task');}
cohort_churn=function(path,pid,body,error,opening,diagnostic){if(!(procPhase=='closing'&&path=='/proc/'+pid+'/stat'&&body===null&&error=='No such file or directory'&&opening&&opening.parentPid===cohort.pid&&pid!==cohort.pid))return;
 let cursor=process.pid,seen=[];while(cursor>0){check(index(seen,cursor)<0&&length(seen)<512,'protected process ancestry');push(seen,cursor);let row=filter(procOpening,r=>r.pid===cursor);check(length(row)==1,'protected process ancestor missing');cursor=row[0].parentPid;}
 check(length(diagnostic)<=4096,'watchdog diagnostic cap');if(index(seen,pid)>=0){warn(diagnostic+'\n');die('P2 protected native/parent process disappeared');}try{cohort_fence();}catch(error){warn(diagnostic+'\n');die('P2 watchdog authentication refused: '+error);}cohortPending=diagnostic;die('P2 authenticated watchdog child disappeared');};
function cohort_refuse(error){for(let diagnostic in cohortFailures)warn(diagnostic+'\n');die('P2 full observation refused: '+error);}
'''


def watchdog_descriptor(value):
    """Only a lifecycle-derived context is used by the wrapper below."""
    finite.keys(value,('remote','owner','bootId','directory','ownerPin','scriptPin','script','pid','startTicks'),'P2 watchdog context')
    finite.need(re.fullmatch(r'/tmp/bm-rig-transition-[0-9]{10,20}-receiver-witness',value['remote']) and
        re.fullmatch(r'[a-f0-9]{32}',value['owner']) and re.fullmatch(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}',value['bootId']), 'P2 watchdog root/owner/boot')
    finite.integer(value['pid'],1,4194304,'P2 watchdog PID')
    finite.need(type(value['startTicks']) is str and re.fullmatch(r'[0-9]{1,20}',value['startTicks']),'P2 watchdog epoch')
    finite.keys(value['directory'],('dev','inode','uid','gid','mode'),'P2 watchdog directory')
    def device(row):
        finite.keys(row,('major','minor'),'P2 watchdog device')
        for key in row:finite.integer(row[key],0,(1<<32)-1,'P2 watchdog device '+key)
    device(value['directory']['dev'])
    for key in ('inode','uid','gid','mode'):finite.integer(value['directory'][key],0,(1<<63)-1,'P2 watchdog directory '+key)
    finite.need(value['directory']['uid']==value['directory']['gid']==0 and value['directory']['mode']==448,'P2 watchdog directory ownership')
    for name,body in (('ownerPin',(value['owner']+'\n').encode()),('scriptPin',value['script'].encode())):
        pin=value[name];finite.keys(pin,('identity','bytes','sha256','nlink'),'P2 watchdog pin')
        finite.keys(pin['identity'],('dev','inode','uid','gid','mode'),'P2 watchdog file identity')
        device(pin['identity']['dev'])
        for key in ('inode','uid','gid','mode'):finite.integer(pin['identity'][key],0,(1<<63)-1,'P2 watchdog pin '+key)
        finite.need(pin['identity']['uid']==pin['identity']['gid']==0 and pin['identity']['mode']==384 and
            type(pin['nlink']) is int and pin['nlink']==1 and type(pin['bytes']) is int and 0<pin['bytes']<=256<<10 and
            pin['bytes']==len(body) and pin['sha256']==finite.sha(body),'P2 watchdog exact staged pin')
    return value


def observation_program(body,cohort):
    if cohort is None:return body
    watchdog_descriptor(cohort)
    prefix=MAP_BACKING+PROC_GUARD
    finite.need(body.startswith(prefix),'P2 complete observation prefix')
    emission="printf('%J\\n',{process:now,mono:clock(true),procGuard:{opening:procFirst,closing:procLast}});"
    finite.need(body.count(emission)==1,'P2 complete observation publication')
    guard=PROC_GUARD.replace("warn(diagnostic+'\\n');", "cohort_churn(path,pid,body,readError,opening,diagnostic);warn(diagnostic+'\\n');",1)
    budget='let procStatCap=2097152;'
    finite.need(guard.count(budget)==1,'P2 watchdog phase budget seam')
    guard=guard.replace(budget,'let procStatCap=4194304;',1)
    core=body[len(prefix):].replace(emission,"check(procFirst.census.statBytes+procLast.census.statBytes<=2097152,'P2 successful observation stat cap');return {process:now,mono:clock(true),procGuard:{opening:procFirst,closing:procLast}};",1)
    core=core.replace('let procFirst=proc_guard(pid);','let procFirst=proc_guard(pid);cohort_census(procFirst);',1)
    anchor=core.split('let now=',1)[1].split(';',1)[0]
    finite.need(anchor.startswith('{') and anchor.endswith('}') and core.count('let now=')==1,'P2 original complete process anchor')
    core=core.replace('let procLast=proc_guard(pid);','cohort_anchor('+anchor+');let procLast=proc_guard(pid);cohort_census(procLast);',1)
    core=core.replace('if(process.startTicks!=null)', 'cohort_anchor(now);if(process.startTicks!=null)',1)
    return (MAP_BACKING+'\nlet cohort_churn;\n'+guard+'\nlet cohort='+json.dumps(cohort,separators=(',',':'))+';\n'+WATCHDOG_OBSERVATION+
        '\nfunction observation_once(){\n'+core+'\n}\n'+r'''
let observation=null;
for(cohortAttempt=1;cohortAttempt<=2;cohortAttempt++){
 procPhase='opening';procOpening=null;cohortPending=null;
 try{cohort_fence();observation=observation_once();cohort_fence();break;}
 catch(error){if(cohortPending==null)cohort_refuse(error);let diagnostic=cohortPending;cohortPending=null;push(cohortFailures,diagnostic);try{cohort_fence();}catch(fenceError){cohort_refuse(fenceError);}if(cohortAttempt===2)cohort_refuse(error);}
}
check(observation&&cohortAttempt<=2,'complete observation absent');
let context={};for(let key in keys(cohort))if(key!='script')context[key]=cohort[key];
observation.observation={context:context,attempts:cohortAttempt,failedDiagnostics:cohortFailures,statBytes:procBytes,statReads:procReads,tasks:procTasks};
printf('%J\n',observation);
''')


def observation_receipt(value,context,process,guards):
    watchdog_descriptor(context)
    finite.keys(value,('context','attempts','failedDiagnostics','statBytes','statReads','tasks'),'P2 observation receipt')
    finite.need(value['context']=={key:item for key,item in context.items() if key!='script'},'P2 observation bound context')
    finite.integer(value['attempts'],1,2,'P2 observation attempts')
    finite.integer(value['statBytes'],1,PROC_WATCHDOG_STAT_CAP,'P2 observation cumulative bytes')
    finite.integer(value['statReads'],1,524288,'P2 observation cumulative reads')
    finite.integer(value['tasks'],1,4096,'P2 observation cumulative tasks')
    failed=value['failedDiagnostics']
    finite.need(type(failed) is list and len(failed)==value['attempts']-1,'P2 observation failure count')
    protected={process['pid'],process['parentPid'],context['pid']}
    if type(process.get('wire')) is dict:protected.add(process['wire']['timedPid'])
    for raw in failed:
        finite.need(type(raw) is str and 0<len(raw.encode())<=4096 and '\n' not in raw,'P2 observation diagnostic cap')
        diagnostic=json.loads(raw)
        finite.keys(diagnostic,('schema','kind','phase','pid','pathPrefix','pathBytes','pathTruncated','returnedType','returnedBytes',
            'readErrorType','readErrorPrefix','readErrorBytes','readErrorTruncated','openingIdentity','capBytes','readLimitBytes','recordCapBytes'), 'P2 observation exact diagnostic')
        finite.integer(diagnostic['pid'],1,4194304,'P2 observation vanished PID')
        pid=diagnostic['pid'];identity=diagnostic['openingIdentity']
        finite.keys(identity,('pid','parentPid','startTicks'),'P2 observation opening identity')
        finite.need(type(identity['pid']) is int and identity['pid']==pid and type(identity['parentPid']) is int and identity['parentPid']==context['pid'] and
            type(identity['startTicks']) is str and re.fullmatch(r'[0-9]{1,20}',identity['startTicks']) and pid not in protected,
            'P2 observation authenticated cohort child')
        path='/proc/'+str(pid)+'/stat'
        expected=dict(schema=1,kind='P2 proc stat read refusal',phase='closing',pid=pid,pathPrefix=path,pathBytes=len(path),pathTruncated=False,
            returnedType=None,returnedBytes=None,readErrorType='string',readErrorPrefix='No such file or directory',readErrorBytes=25,
            readErrorTruncated=False,openingIdentity=identity,capBytes=8192,readLimitBytes=8193,recordCapBytes=4096)
        finite.need(diagnostic==expected and type(diagnostic['schema']) is int and type(diagnostic['pathBytes']) is int and
            type(diagnostic['capBytes']) is int and type(diagnostic['readLimitBytes']) is int and type(diagnostic['recordCapBytes']) is int,
            'P2 observation retry diagnostic differs')
        finite.need(diagnostic['pathTruncated'] is False and diagnostic['readErrorTruncated'] is False and
            type(diagnostic['readErrorBytes']) is int,'P2 observation diagnostic scalar types')
    proc_receipt(guards)
    for edge in ('opening','closing'):
        census=guards[edge]['census'];rows=[row for row in census['identities'] if row['pid']==context['pid']]
        finite.need(len(rows)==1 and rows[0]['startTicks']==context['startTicks'] and len(rows[0]['tasks'])==1 and rows[0]['tasks'][0]['tid']==context['pid'],
            'P2 observation watchdog complete census')
    finite.need(value['statBytes']>=sum(guards[edge]['census']['statBytes'] for edge in ('opening','closing')) and
        value['statReads']>=sum(guards[edge]['census']['statReads'] for edge in ('opening','closing')),'P2 observation cumulative counters')


def program(body,expected,process,*,root=None,wire=None,retained=None,cohort=None):
    common=TRACE_COMMON if wire is not None else COMMON
    if root is not None:
        finite.need(re.fullmatch(ROOT_RE,root),'P2 fixed embedded cleanup root')
        common=common.replace('let root=ARGV[0];check(length(ARGV)==1&&','let root='+json.dumps(root)+';check(length(ARGV)==0&&')
    extra='' if wire is None else '\nlet wireSpec='+json.dumps(wire,separators=(',',':'))+';let retained='+json.dumps(retained,separators=(',',':'))+';'
    return (common+'\nlet expected='+json.dumps(expected,separators=(',',':'))+';let process='+json.dumps(process,separators=(',',':'))+';'+extra+'\n'+observation_program(body,cohort)).encode()


def arm_program(expected,process,nonce,*,wire=None,cohort=None):
    """One guarded transport; the original full proof precedes a timed child.

    The child has the original whole READY one-second system() bound and
    independently refuses output above its original 16 KiB cap. No temporary
    files, shell interpolation, or concurrent owner commands are introduced.
    """
    finite.need(re.fullmatch(r'bm_n1go_[a-f0-9]{32}',nonce),'P2 ready nonce')
    bounded=READY.replace("printf('%J\\n',", "let receipt=sprintf('%J\\n',",1)
    bounded=bounded.rstrip()+"if(length(receipt)>16384)die('P2 ready receipt cap');printf('%s',receipt);\n"
    child=['/usr/bin/ucode','-e',bounded,actor.OBJECTS[0],nonce]
    body=observation_program(TRACE_PROCESS if wire is not None else PROCESS,cohort)
    emission="printf('%J\\n',{process:now,mono:clock(true),procGuard:{opening:procFirst,closing:procLast}});"
    if cohort is not None:emission="printf('%J\\n',observation);"
    finite.need(body.count(emission)==1,'P2 exact proof publication seam')
    # A child inherits fd1, but printf's parent stdio buffer need not be flushed
    # before system(). Publish this same JSON line through one checked handle.
    published="let p2ProofLine=sprintf('%J\\n',{process:now,mono:clock(true),procGuard:{opening:procFirst,closing:procLast}});check(length(p2ProofLine)<="+str(PROC_PROOF_CAP)+",'P2 proof receipt cap');let p2ProofOutput=fs.open('/dev/stdout','w');check(p2ProofOutput&&p2ProofOutput.write(p2ProofLine)==length(p2ProofLine)&&p2ProofOutput.flush()===true&&p2ProofOutput.close()===true,'P2 proof publication');"
    if cohort is not None:published=published.replace('{process:now,mono:clock(true),procGuard:{opening:procFirst,closing:procLast}}','observation')
    body=body.replace(emission,published,1)
    body+='\nlet readyRC=system('+json.dumps(child,separators=(',',':'))+",1000);if(readyRC!==0){warn(sprintf('bm-decision-command rc=%J\\n',readyRC));die('P2 ready bounded child');}\n"
    return program(body,expected,process,wire=wire)


def prefix(path):
    """Bounded append-only snapshot. A growing raw file is not a closed pin."""
    before=path.lstat();finite.need(stat.S_ISREG(before.st_mode) and before.st_nlink==1,'P2 live raw type/link')
    with path.open('rb') as stream:
        opened=os.fstat(stream.fileno());body=stream.read(STDOUT_CAP+1);after=os.fstat(stream.fileno())
    current=path.lstat()
    finite.need(all((s.st_dev,s.st_ino)==(before.st_dev,before.st_ino) and stat.S_ISREG(s.st_mode) and s.st_nlink==1 for s in (opened,after,current)) and len(body)<=STDOUT_CAP,'P2 live raw identity/cap')
    return body


def wire_chunks(raw,*,root,fd):
    """Strict single-task, from-exec routing, never a header scan or resync.

    File-loader reads are retained in the original trace but are not ubus bytes.
    The selected socket must be newly created and connected in this trace, then
    equal the independently sampled kernel FD. No socket aliases or exports are
    accepted. These finite rules do not grant general descriptor history.
    """
    import wire_producer as producer
    finite.need(type(raw) is bytes and 0<len(raw)<WIRE_CAP and raw.endswith(b'\n'),'P2 wire raw cap/termination')
    finite.integer(fd,0,1048576,'P2 wire FD');wire_argv(root)
    lines=raw.splitlines(keepends=True);finite.need(len(lines)<8192,'P2 wire record cap reached')
    sockets=set();connected=False;closed=False;executed=False;exited=False;chunks=[];provenance=[];offset=0
    for ordinal,line in enumerate(lines,1):
        finite.need(0<len(line)<=65536,'P2 wire record bytes')
        text=line[:-1].decode('ascii','strict')
        finite.need('...' not in text and ' resumed>' not in text and not exited,'P2 wire incomplete/post-exit record')
        if re.fullmatch(r'[0-9]+\.[0-9]{6} \+\+\+ exited with 0 \+\+\+',text):
            finite.need(executed and connected,'P2 wire missing exec/connect');exited=True;continue
        if re.fullmatch(r'[0-9]+\.[0-9]{6} exit(?:_group)?\(0\)[ \t]{1,64}= \?(?: <[0-9]+\.[0-9]+>)?',text):
            finite.need(connected,'P2 wire premature exit');continue
        hit=re.fullmatch(r'([0-9]+\.[0-9]{6}) ([a-z0-9_]+)\((.*)\)[ \t]{1,64}= (-?[0-9]+)(?: ([A-Z][A-Z0-9_]+) \([^\r\n]*\))? <[0-9]+\.[0-9]+>',text)
        finite.need(hit is not None and hit[2] in WIRE_SYSCALLS,'P2 wire syscall grammar')
        call=hit[2];args=producer._split(hit[3]) if hit[3] else [];returned=int(hit[4]);finite.integer(returned,-2**63,2**63-1,'P2 wire return')
        finite.need((returned==-1 and hit[5] is not None) or (returned>=0 and hit[5] is None),'P2 wire return/errno')
        if call in ('execve','execveat'):
            finite.need(call=='execve' and not executed and ordinal==1 and returned==0 and len(args)==3,'P2 first exact exec')
            finite.need(producer._bytes(args[0])==(root+'/p2').encode() and args[1]=='['+', '.join('"'+''.join('\\x%02x'%b for b in s.encode())+'"' for s in (root+'/p2',str(SECONDS),str(STDOUT_CAP)))+']','P2 wire exec argv')
            executed=True;continue
        finite.need(executed,'P2 wire missing initial exec')
        if call in ('clone','clone3','fork','vfork','socketpair'):
            finite.need(returned==-1,'P2 wire child/shared socket');continue
        if call in ('sendmmsg','recvmmsg','io_uring_setup','io_uring_enter','io_uring_register','pidfd_getfd','sendfile','splice','vmsplice','tee'):
            finite.need(returned==-1,'P2 unsupported async/export/transfer API');continue
        if call=='socket':
            finite.need(len(args)==3 and returned not in sockets,'P2 wire socket arity/reuse')
            if returned>=0:
                finite.need(0<=returned<=1048576,'P2 socket FD cap')
                if args[0]=='AF_UNIX' and args[1] in ('SOCK_STREAM','SOCK_STREAM|SOCK_CLOEXEC','SOCK_STREAM|SOCK_NONBLOCK','SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK') and args[2]=='0':sockets.add(returned)
                else:finite.need(returned!=fd,'P2 unexpected selected socket')
            continue
        source=producer._number(args[0],maximum=1048576) if args else None
        if call=='connect':
            finite.need(len(args)==3,'P2 connect arity')
            if source==fd:
                finite.need(returned==0 and source in sockets and not connected,'P2 wire socket birth/connect')
                address=re.fullmatch(r'\{sa_family=AF_UNIX, sun_path=("(?:\\x[0-9a-f]{2})*")\}',args[1])
                finite.need(address and producer._bytes(address[1]) in (b'/var/run/ubus/ubus.sock',b'/var/run/ubus.sock'),'P2 exact ubus socket route')
                connected=True
            continue
        if call in ('dup','dup2','dup3','fcntl'):
            active=connected or fd in sockets
            if call=='fcntl' and source==fd and active:
                finite.need(len(args) in (2,3) and args[1] in ('F_GETFD','F_GETFL','F_SETFD','F_SETFL'),'P2 selected FD export/unknown fcntl')
                finite.need(returned>=0,'P2 selected fcntl failure')
                if args[1]=='F_SETFD':finite.need(len(args)==3 and args[2]=='FD_CLOEXEC' and returned==0,'P2 fcntl close-on-exec')
                if args[1]=='F_SETFL':finite.need(len(args)==3 and args[2] in ('O_RDONLY|O_NONBLOCK','O_RDWR|O_NONBLOCK','O_NONBLOCK') and returned==0,'P2 fcntl socket flags')
            elif returned>=0 and active and (call!='fcntl' or (len(args)>1 and args[1] in ('F_DUPFD','F_DUPFD_CLOEXEC'))):
                target=producer._number(args[1],maximum=1048576) if call in ('dup2','dup3') else returned
                finite.need(fd not in (source,target,returned),'P2 selected alias/replacement')
            continue
        if call=='close_range':
            finite.need(len(args)==3,'P2 close_range arity');last=producer._number(args[1],maximum=2**32-1)
            finite.need(returned<0 or not (connected or fd in sockets) or not source<=fd<=last,'P2 selected close_range');continue
        if call=='close':
            finite.need(len(args)==1,'P2 close arity')
            if source==fd:
                if connected:finite.need(not closed and returned==0,'P2 selected close');closed=True
                elif returned==0:sockets.discard(fd)
            elif returned==0:sockets.discard(source)
            continue
        if call=='shutdown':finite.need(source!=fd or not connected or returned<0,'P2 selected shutdown');continue
        if call=='sendmsg' and source!=fd and returned>=0:
            finite.need(False,'P2 foreign sendmsg/export unknown')
        if source!=fd or not connected:continue
        finite.need(connected and not closed and call in producer.SYSCALLS,'P2 selected syscall outside socket epoch')
        record=producer.parse_record(line)
        finite.need(record['errno'] in (None,'EAGAIN','EINTR'),'P2 selected receive/send errno')
        if call in producer.READS:
            # libubus reconnect reads HELLO's empty root body with count0.
            # A zero offer says nothing about EOF; a positive offer returning0
            # is a disconnected monitor and cannot qualify the input prefix.
            finite.need(record['returned']!=0 or sum(record['declaredLengths'])==0,'P2 selected premature EOF')
            if record['returned']>0:
                body=bytes.fromhex(record['successfulHex']);chunks.append(body)
                provenance.append(dict(ordinal=ordinal,rawSha256=record['rawSha256'],syscall=call,streamOffset=offset,bytes=len(body)));offset+=len(body)
        # parse_record also rejects ancillary export/truncation on sendmsg.
    finite.need(exited and connected and chunks,'P2 wire normal exit/complete receive unread')
    return chunks,dict(rawSha256=hashlib.sha256(raw).hexdigest(),rawBytes=len(raw),records=len(lines),receivedBytes=offset,
        fd=fd,provenance=provenance,alignedFromBirth=True,normalExitObserved=True,descriptorHistoryQualified=False,
        sourceComplete=False,deliveryDrop=None,acceptance=False)


def target(owner):
    p=owner.vm.profile
    context=actor.owner_target(owner)
    finite.need((owner.vm.hostname,p.get('host'),p.get('port'))==context.key()[:3] and type(p.get('port')) is int,'P2 exact isolated target')
    finite.need(re.fullmatch(r'/tmp/bm-rig-transition-[0-9]{10,20}',owner.vm.remote or ''),'P2 owner kit root')


def proc_receipt(value):
    """Validate compact real-census evidence; full stat text is not retained."""
    finite.keys(value,('opening','closing'),'P2 proc guard');total=0;tasks=0
    for sample in value.values():
        finite.keys(sample,('census','children'),'P2 proc sample');census=sample['census'];child=sample['children']
        finite.keys(census,('identities','statReads','statBytes','readIdentityFields','readFences','rawStatTextRetained'),'P2 proc census')
        finite.need(type(census['identities']) is list and 0<len(census['identities'])<=1024,'P2 proc count')
        seen=set();sample_tasks=0
        for row in census['identities']:
            finite.keys(row,('pid','parentPid','startTicks','tasks'),'P2 proc identity')
            finite.integer(row['pid'],1,4194304,'P2 census PID');finite.integer(row['parentPid'],0,4194304,'P2 census PPID')
            finite.need(row['pid'] not in seen and type(row['startTicks']) is str and re.fullmatch(r'[0-9]{1,20}',row['startTicks']),'P2 census epoch/duplicate');seen.add(row['pid'])
            finite.need(type(row['tasks']) is list and 0<len(row['tasks'])<=64,'P2 census tasks');tids=set()
            for task in row['tasks']:
                finite.keys(task,('tid','parentPid','startTicks'),'P2 census task');tasks+=1;sample_tasks+=1
                finite.integer(task['tid'],1,4194304,'P2 task TID');finite.integer(task['parentPid'],0,4194304,'P2 task PPID')
                finite.need(task['tid'] not in tids and task['parentPid']==row['parentPid'] and type(task['startTicks']) is str and re.fullmatch(r'[0-9]{1,20}',task['startTicks']),'P2 task epoch/duplicate');tids.add(task['tid'])
                if task['tid']==row['pid']:finite.need(task['startTicks']==row['startTicks'],'P2 leader epoch')
            finite.need(row['pid'] in tids,'P2 census leader missing')
        finite.integer(census['statReads'],1,10000,'P2 stat read count');finite.integer(census['statBytes'],1,PROC_STAT_CAP,'P2 stat bytes');total+=census['statBytes']
        finite.need(census['statReads']==3*len(seen)+2*sample_tasks+1 and census['readIdentityFields']==['pid','parentPid','startTicks']
            and census['rawStatTextRetained'] is False,'P2 complete read projection/omission')
        finite.keys(census['readFences'],('processReads','taskReads','targetClosingReads'),'P2 read fences')
        finite.need(all(type(census['readFences'][key]) is int and census['readFences'][key]==count for key,count in
            (('processReads',3),('taskReads',2),('targetClosingReads',1))),'P2 exact read fences')
        finite.need(type(child) is dict and type(child.get('available')) is bool,'P2 children capability')
        if child['available']:finite.keys(child,('available','capability','raw'),'P2 children');finite.need(child['capability']=='read' and type(child['raw']) is str and len(child['raw'].encode())<=4096 and not child['raw'].strip(),'P2 children not empty')
        else:finite.keys(child,('available','capability'),'P2 missing children');finite.need(child['capability']=='ENOENT','P2 missing capability differs')
    finite.need(total<=PROC_STAT_CAP and tasks<=4096,'P2 census total cap')
    finite.need(value['opening']['census']['identities']==value['closing']['census']['identities'] and value['opening']['children']==value['closing']['children'],'P2 census closing drift')
    return value


def pre_apply_capability(owner):
    """Existing leased read-only owner, before receiver namespace or hook writes."""
    target(owner);owner.guard()
    value=decode(owner.command('p2-proc-preflight',['/usr/bin/ucode','--','-'],PROC_PREFLIGHT,cap=PROC_PROOF_CAP,seconds=PROC_OBSERVE_SECONDS))
    finite.keys(value,('complete','opening','closing'),'P2 proc preflight');finite.need(value['complete'] is True,'P2 proc preflight incomplete')
    proc_receipt({key:value[key] for key in ('opening','closing')});owner.guard()
    owner.row['p2ProcCapability']=value;owner.vm.save()
    return value


def startup(raw):
    row=decode(raw)
    finite.keys(row,('kind','guestMonotonicNs','client','seconds','pid','maxBytes'),'P2 start')
    finite.need(row['kind']=='start' and type(row['seconds']) is int and row['seconds']==SECONDS and type(row['maxBytes']) is int and row['maxBytes']==STDOUT_CAP,'P2 configured start')
    for name,hi in (('pid',4194304),('client',2**32-1),('guestMonotonicNs',2**64-1)):finite.integer(row[name],1,hi,'P2 '+name)
    return row


def ready_frame(raw,nonce,started):
    finite.need(type(raw) is bytes and len(raw)<=STDOUT_CAP,'P2 ready raw cap')
    parts=raw.split(b'\n');rows=parts[:-1]
    finite.need(len(parts[-1])<2048,'P2 incomplete live record cap')
    finite.need(len(rows)<=8192 and all(0<len(r)+1<=2048 for r in rows),'P2 ready record cap')
    finite.need(rows and startup(rows[0])==started,'P2 ready start drift')
    matching=[];outgoing=[]
    for row in rows[1:]:
        value=decode(row);finite.need(type(value) is dict and value.get('kind')=='frame','P2 ready ended/malformed')
        if value.get('control')==nonce:
            # The pinned tracer emits JSON booleans. Numeric0/1 remains the
            # explicit legacy fixture schema used by the finite frame decoder.
            direction=finite.flag(value.get('send'),'P2 ready direction')
            finite.need(type(value.get('type')) is int and value['type']==5 and value.get('method')=='status','P2 ready control route')
            finite.integer(value.get('object'),1,2**32-1,'P2 ready object')
            finite.integer(value.get('guestMonotonicNs'),started['guestMonotonicNs'],2**64-1,'P2 ready clock')
            for name in ('client','peer'):finite.integer(value.get(name),1,2**32-1,'P2 ready '+name)
            finite.integer(value.get('messageSequence'),0,65535,'P2 ready message sequence')
            if direction==0:
                finite.need(not matching and not outgoing and value['peer']==value['object'],'P2 duplicate/wrong ingress marker')
                matching.append(value)
            else:
                finite.need(len(matching)==1 and not outgoing,'P2 outgoing-only/duplicate ready marker')
                ingress=matching[0]
                finite.need(type(direction) is type(ingress['send']) and value['peer']==ingress['client']
                    and value['object']==ingress['object'] and value['messageSequence']==ingress['messageSequence']
                    and value['guestMonotonicNs']>=ingress['guestMonotonicNs'],'P2 ready paired route')
                outgoing.append(value)
    finite.need(len(matching)<=1,'P2 duplicate ready marker')
    return matching[0] if matching else None


def common_window(inner,header,ready,frames,requests):
    finite.need(inner.get('complete') is True and inner.get('clock')=='guest CLOCK_MONOTONIC','P2 inner collection/clock')
    begin=max(finite.ns(inner.get('recordingStarted',inner['started'])),ready)
    end=min(finite.ns(inner.get('recordingFinished',min(inner['finished'],inner['started']+inner['seconds']))),frames[-1]['guestMonotonicNs'],header['guestMonotonicNs']+SECONDS*10**9)
    finite.need(begin<end and type(requests) is list and len(requests)==5,'P2 common recording window')
    previous=begin
    for name,row in zip(actor.NAMES,requests):
        start,stop=finite.ns(row['started']),finite.ns(row['finished'])
        finite.need(row.get('interface')==name and row.get('object')=='network.interface.'+name and row.get('method')=='up' and row.get('accepted') is True and previous<=start<=stop<end,'P2 selected up outside common window')
        previous=stop
    return begin,end


class OrdinaryP2Capture:
    """One-use inner wrapper, usable through existing ReceiverCollector factory."""
    def __init__(self,owner,binary_path,*,inner_factory,tracer_path=None):
        target(owner);finite.need(getattr(owner,'collector',None) is None,'P2 collector already assigned')
        self.owner=owner;self.binary=Path(binary_path);self.body,self.binary_pin=read_file(self.binary,STDOUT_CAP)
        finite.need(len(self.body)==BINARY_BYTES and self.binary_pin['sha256']==BINARY_SHA256,'P2 exact retained binary')
        self.module_pin=read_file(__file__,1<<20)[1];self.remote=owner.vm.remote+'-p2-witness'
        self.tool_pins=[read_file(sys.modules[n].__file__,1<<20)[1] for n in ('decision_session','host_underlay','notify_finite_delivery','notify_ordinary_actor','notify_measurement','notify_netifd_context','notify_ordinary_receivers')]
        self.stdout=owner.vm.out/'p2.stdout';self.stderr=owner.vm.out/'p2.stderr'
        self.tracer=None;self.tracer_pin=None;self.wire_spec=None;self.wire_retained=None
        if tracer_path is not None:
            import shlex
            import notify_monitor_wire
            import ubus_wire
            import wire_producer
            import vm_trace
            self.tracer=vm_trace.verified_binary(tracer_path);self.tracer_body,self.tracer_pin=read_file(self.tracer,2<<20)
            finite.need(len(self.tracer_body)==1382984 and self.tracer_pin['sha256']==vm_trace.BINARY_SHA256,'P2 retained wire tracer size/hash')
            traced=wire_argv(self.remote);timed=shlex.split(ds.timed_command(traced,TRANSPORT_SECONDS*1000))
            self.wire_spec=dict(tracerArgv='\0'.join(traced)+'\0',timedArgv='\0'.join(timed)+'\0')
            self.tool_pins.extend(read_file(m.__file__,1<<20)[1] for m in (notify_monitor_wire,ubus_wire,wire_producer,vm_trace))
        self.inner=inner_factory(owner)
        finite.need(owner.collector is None or owner.collector is self.inner,'P2 inner registration differs')
        self.row=dict(complete=False,collectionComplete=False,censored=True,acceptance=False,measurementComplete=False,sourceComplete=False,
            deliveryDrop=None,globalBacklog=None,globalNotifyAccepted=False,physicalJoint8MiBCap=False,errors=[],cleanup={'complete':False},
            binary=self.binary_pin,module=self.module_pin,remote=self.remote,secondsConfigured=SECONDS,maxBytes=STDOUT_CAP)
        self.created=False;self.create_attempted=False;self.staged=None;self.process=None;self.child=None;self.header=None;self.began=None;self.ready=None
        self.attempted=False;self.prepared=False;self.arm_attempted=False;self.finished=False;self.closed=False
        if self.tracer is not None:self.row.update(fullMonitorInputRequested=True,fullMonitorInputComplete=False,monitorInputCensored=True,
            monitorInputTracer=self.tracer_pin,descriptorHistoryQualified=False,exclusiveWriterQualified=False,peerSocketQualified=False)
        actor.stamp_target(self.row,owner)
        owner.collector=self;owner.row['p2Capture']=self.row;self.save()

    def save(self):
        try:self.owner.vm.save()
        except (Exception,KeyboardInterrupt) as error:
            self.row.update(complete=False,collectionComplete=False,censored=True,publicationError=str(error));self.owner.row['complete']=False
            if self.tracer is not None:self.row.update(fullMonitorInputComplete=False,monitorInputCensored=True)
            if getattr(self.owner,'actor_report',None) is not None:self.owner.actor_report['complete']=False
            raise

    def local_guard(self):
        target(self.owner)
        finite.need(read_file(self.binary,STDOUT_CAP)[1]==self.binary_pin and read_file(__file__,1<<20)[1]==self.module_pin,'P2 local source/binary drift')
        finite.need(all(read_file(p['path'],1<<20)[1]==p for p in self.tool_pins),'P2 local dependency drift')
        if self.tracer is not None:finite.need(read_file(self.tracer,2<<20)[1]==self.tracer_pin,'P2 local wire tracer drift')

    def guard(self):
        target(self.owner);self.owner.guard();self.local_guard()

    def command(self,label,argv,data=b'',*,cap=65536,seconds=2):
        # OrdinaryOwner.command supplies uncached full opening/closing guards.
        self.local_guard();value=self.owner.command('p2-'+label,argv,data,cap=cap,seconds=seconds);self.local_guard();return value

    def metadata(self,label):
        code=META if self.tracer is None else TRACE_COMMON+"printf('%J\\n',metadata());"
        row=decode(self.command(label,['/usr/bin/ucode','--','-',self.remote],code.encode(),cap=4096))
        keys={'directory','file','bytes','sha256'}|({'tracer','trace'} if self.tracer is not None else set())
        finite.need(type(row) is dict and set(row)==keys and row['bytes']==BINARY_BYTES and row['sha256']==BINARY_SHA256,'P2 metadata schema')
        if self.staged is not None:finite.need(row==self.staged,'P2 staged identity drift')
        return row

    def process_proof(self,label):
        want=self.process or dict(pid=self.header['pid'],startTicks=None)
        code=PROCESS if self.tracer is None else TRACE_PROCESS
        cohort=self.watchdog_context()
        row=decode(self.command(label,['/usr/bin/ucode','--','-',self.remote],program(code,self.staged,want,wire=self.wire_spec,cohort=cohort),cap=PROC_PROOF_CAP,seconds=PROC_OBSERVE_SECONDS))
        return self.record_process_proof(row)

    def watchdog_context(self):
        from notify_ordinary_owner import OrdinaryOwner
        from notify_ordinary_receivers import ReceiverCollector,ReceiverLifecycle
        outer=getattr(self.owner,'collector',None)
        if outer is self or outer is None:
            self.observation_context=None;return None
        finite.need(type(outer) is ReceiverCollector and outer.inner is self and outer.owner is self.owner,
            'P2 exact receiver wrapper')
        lifecycle=outer.lifecycle
        finite.need(type(lifecycle) is ReceiverLifecycle and lifecycle.collector is outer and
            type(self.owner) is OrdinaryOwner and type(lifecycle.io) is OrdinaryOwner and
            lifecycle.parent is self.owner.vm and lifecycle.io.lease is self.owner.lease and
            lifecycle.vm.profile==self.owner.vm.profile and lifecycle.vm.remote==self.owner.vm.remote and
            lifecycle.remote==self.owner.vm.remote+'-receiver-witness' and lifecycle.owner==lifecycle.io.run_id and
            lifecycle.boot==self.owner.before['bootId'] and lifecycle.applied is True and lifecycle.armed is True and
            lifecycle.staging_complete is True and outer.prepared is True,'P2 exact active receiver lifecycle/lease')
        wd=lifecycle.report.get('watchdog',{})
        finite.need(wd.get('armed') is True and wd.get('stopped') is False and type(wd.get('seconds')) is int and
            wd['seconds']==1800 and type(wd.get('ack')) is str and re.fullmatch(r'[1-9][0-9]* [0-9]+',wd['ack']),
            'P2 issued watchdog ACK')
        pid,start=wd['ack'].split(' ')
        value=dict(remote=lifecycle.remote,owner=lifecycle.owner,bootId=lifecycle.boot,directory=lifecycle.directory,
            ownerPin=lifecycle.staged_pins['owner'],scriptPin=lifecycle.staged_pins['watchdog.sh'],
            script=lifecycle.parts['watchdog.sh'],pid=int(pid),startTicks=start)
        value=json.loads(json.dumps(value));watchdog_descriptor(value)
        finite.need(lifecycle.script_pins['watchdog.sh']==value['scriptPin']['sha256'],'P2 original watchdog script binding')
        if getattr(self,'observation_context',None) is not None:
            finite.need(value==self.observation_context,'P2 watchdog context drift')
        self.observation_context=value
        self.row['watchdogObservationContext']=value
        return value

    def record_process_proof(self,row):
        context=getattr(self,'observation_context',None)
        finite.keys(row,('process','mono','procGuard')+(('observation',) if context is not None else ()),'P2 process proof')
        if context is not None:observation_receipt(row['observation'],context,row['process'],row['procGuard'])
        proc_receipt(row['procGuard']);now=finite.mono(row['mono'])
        value=row['process'];finite.need(type(value) is dict and value.get('pid')==self.header['pid'],'P2 process PID')
        if self.process is not None:finite.need(value==self.process,'P2 bound process drift')
        self.process=value;self.row.setdefault('processProofs',[]).append(row)
        finite.need(self.header['guestMonotonicNs']<=now<self.header['guestMonotonicNs']+SECONDS*10**9,'P2 process recording deadline')
        return now

    def retain_failed_startup_proof(self,index,data):
        """Retain only a closed, exact first proof; never recover readiness.

        Inner nonzero returns remain visible to the existing stderr parser.
        A negative return still means remote descendants are unknown. This
        proof binds only the already-known monitor for normal namespace undo.
        """
        self.guard()
        commands=self.owner.row['commands']
        finite.need(len(commands)==index+1,'P2 failed startup command census')
        record=commands[index];label=record.get('label')
        finite.need(type(label) is str and re.fullmatch(r'ordinary-[0-9]+-p2-startup-ready',label),'P2 failed startup command label')
        finite.need(record.get('inputBytes')==len(data) and record.get('inputSha256')==hashlib.sha256(data).hexdigest(),'P2 failed startup input drift')
        cleanup=record.get('cleanup',{})
        finite.need(record.get('state')=='finished' and type(record.get('exit')) is int and record['exit']==1 and
            cleanup.get('stopped') is True and cleanup.get('errors')==[] and cleanup.get('pendingPid') is None,'P2 failed startup child unclosed')
        returns=record.get('remoteSystemReturns')
        finite.need(type(returns) is list and len(returns)==2 and all(type(rc) is int for rc in returns) and
            returns[0]!=0 and returns[1]==254 and record.get('remoteSystemReturn')==254 and
            record.get('remoteSystemScope')=='reported-direct-children-only' and
            record.get('remoteDescendantsUnknown') is any(rc<0 for rc in returns),'P2 failed startup nested return unread')
        raw={}
        for channel,cap in (('stdout',PROC_PROOF_CAP),('stderr',STDERR_CAP)):
            wanted=record.get(channel,{})
            finite.need(type(wanted) is dict and wanted.get('truncated') is False and
                wanted.get('path')==str(self.owner.vm.out/(label+'.'+channel)),'P2 failed startup retained path/truncation')
            body,actual=read_file(wanted['path'],cap)
            finite.need(all(actual.get(k)==wanted.get(k) for k in ('path','bytes','sha256')) and
                record.get(channel+'Bytes')==len(body),'P2 failed startup raw pin drift')
            raw[channel]=body
        parsed=[int(rc) for rc in re.findall(rb'^bm-decision-command rc=(-?[0-9]+)$',raw['stderr'],re.M)]
        finite.need(parsed==returns and raw['stderr'].endswith(b'bm-decision-command rc=254\n'),'P2 failed startup stderr return drift')
        parts=raw['stdout'].splitlines(keepends=True)
        finite.need(len(parts)==1 and parts[0].endswith(b'\n'),'P2 failed startup partial/extra proof')
        # Roll back the binding if its strict validator or closing guard fails.
        # Retention failure is published by arm_transaction and never accepted.
        previous=self.process;count=len(self.row.get('processProofs',[]))
        try:
            self.record_process_proof(decode(parts[0]));self.guard()
        except (Exception,KeyboardInterrupt):
            self.process=previous
            if 'processProofs' in self.row:del self.row['processProofs'][count:]
            raise
        self.row['startupProofRetention']=dict(complete=True,commandLabel=label,stdout=record['stdout'],stderr=record['stderr'],
            nestedReturn=returns[0],remoteDescendantsUnknown=record['remoteDescendantsUnknown'],
            scope='Known monitor process identity for normal namespace undo only; READY refused; no remote descendant closure grant')

    def prepare(self):
        finite.need(not self.attempted and not self.closed,'P2 prepare reused');self.attempted=True
        self.create_attempted=True
        self.command('mkdir',['/bin/sh','-c','set -eu; umask 077; mkdir '+self.remote]);self.created=True
        self.command('stage',['/bin/sh','-c','set -eu; test ! -e '+self.remote+'/p2; test ! -L '+self.remote+'/p2; umask 077; cat > '+self.remote+'/p2; chmod 700 '+self.remote+'/p2'],self.body,cap=4096)
        if self.tracer is not None:
            path=self.remote+'/strace'
            self.command('stage-tracer',['/bin/sh','-c','set -eu; test ! -e '+path+'; test ! -L '+path+'; umask 077; : > '+path],cap=4096)
            for offset in range(0,len(self.tracer_body),524288):
                self.command('append-tracer',['/bin/sh','-c','cat >> '+path],self.tracer_body[offset:offset+524288],cap=4096)
            self.command('mode-tracer',['/bin/chmod','700',path],cap=4096)
            code=b"import * as fs from 'fs';let p=ARGV[0],f=fs.open(p,'wx',0600);if(!f||f.close()!==true)die('P2 fresh wire output');"
            self.command('stage-wire-raw',['/usr/bin/ucode','--','-',self.remote+'/monitor.trace'],code,cap=4096)
        self.staged=self.metadata('staged');self.row['staged']=self.staged
        if hasattr(self.inner,'prepare'):self.inner.prepare()
        self.prepared=True;self.guard();self.save()

    def arm(self):
        finite.need(self.prepared and not self.arm_attempted and not self.closed,'P2 unprepared/reused arm');self.arm_attempted=True
        self.metadata('pre-arm');self.began=time.monotonic()
        end=self.began+ARM_SECONDS
        timing=dict(clock='host CLOCK_MONOTONIC',began=self.began,deadline=end,armSeconds=ARM_SECONDS,
            startupDeadline=self.began+STARTUP_SECONDS,startupSeconds=STARTUP_SECONDS,startupReadySeconds=STARTUP_READY_SECONDS,
            milestones=[],prefixPolls=0,admitted=False,refused=False)
        self.row['armTiming']=timing
        def mark(name):
            finite.need(len(timing['milestones'])<16,'P2 arm milestone cap')
            timing['milestones'].append(dict(stage=name,mono=time.monotonic()))
        try:self.arm_transaction(end,timing,mark)
        except (Exception,KeyboardInterrupt) as error:
            timing.update(refused=True,errorType=type(error).__name__,error=str(error)[:1024],errorTruncated=len(str(error))>1024)
            mark('refused');self.save();raise

    def arm_transaction(self,end,timing,mark):
        argv=[self.remote+'/p2',str(SECONDS),str(STDOUT_CAP)]
        command='umask 077; ulimit -t 20 && ulimit -v 65536 && exec '+ds.timed_command(argv,TRANSPORT_SECONDS*1000)
        if self.tracer is not None:command='export TZ=UTC0; umask 077; ulimit -t 20 && ulimit -v 65536 && ulimit -f 8192 && exec '+ds.timed_command(wire_argv(self.remote),TRANSPORT_SECONDS*1000)
        with self.stdout.open('xb') as out,self.stderr.open('xb') as err:
            self.child=subprocess.Popen([sys.executable,'-B','-c',LIMITED_EXEC,str(STDOUT_CAP),*self.owner.vm.ssh,command],stdin=subprocess.DEVNULL,stdout=out,stderr=err,start_new_session=True)
        mark('launch-dispatched')
        self.row['localChildPid']=self.child.pid;self.save()
        while time.monotonic()<min(end,self.began+STARTUP_SECONDS):
            with self.stdout.open('rb') as stream:line=stream.readline(2049)
            if line.endswith(b'\n'):
                self.header=startup(line);break
            if self.child.poll() is not None:break
            time.sleep(.01)
        finite.need(self.header is not None and time.monotonic()<self.began+STARTUP_SECONDS,
            'P2 start deadline; no up permitted');mark('startup-visible')
        self.nonce='bm_n1go_'+uuid.uuid4().hex
        want=self.process or dict(pid=self.header['pid'],startTicks=None)
        mark('proof-ready-command-start')
        data=arm_program(self.staged,want,self.nonce,wire=self.wire_spec,cohort=self.watchdog_context());index=len(self.owner.row['commands'])
        try:raw=self.command('startup-ready',['/usr/bin/ucode','--','-',self.remote],data,cap=PROC_PROOF_CAP,seconds=STARTUP_READY_SECONDS)
        except (Exception,KeyboardInterrupt) as primary:
            try:self.retain_failed_startup_proof(index,data)
            except (Exception,KeyboardInterrupt) as retention:
                self.row['startupProofRetention']=dict(complete=False,errorType=type(retention).__name__,error=str(retention)[:1024],errorTruncated=len(str(retention))>1024)
                primary.add_note('P2 startup proof retention refused: '+str(retention)[:1024])
            raise
        mark('proof-ready-command-return')
        parts=raw.splitlines(keepends=True)
        finite.need(len(parts)==2 and all(p.endswith(b'\n') for p in parts) and len(raw)<=PROC_PROOF_CAP and len(parts[1])<=16384,'P2 startup/ready receipt cap/termination')
        self.record_process_proof(decode(parts[0]));mark('process-proof-validated')
        reply=decode(parts[1])
        finite.keys(reply,('object','method','nonce','reply','mono'),'P2 ready RPC')
        finite.need(reply['object']==actor.OBJECTS[0] and reply['method']=='status' and reply['nonce']==self.nonce and type(reply['reply']) is dict,'P2 ready receipt')
        mark('ready-rpc-validated')
        while time.monotonic()<end:
            body=prefix(self.stdout)
            timing.update(prefixPolls=timing['prefixPolls']+1,lastPrefixMono=time.monotonic(),lastPrefixBytes=len(body))
            if timing['prefixPolls']==1:mark('first-prefix-visible')
            marker=ready_frame(body,self.nonce,self.header)
            if marker is not None:
                self.ready=max(marker['guestMonotonicNs'],finite.mono(reply['mono']));self.row.update(startup=self.header,ready=marker,readyRpc=reply);mark('ready-marker-visible');break
            if self.child.poll() is not None:break
            time.sleep(.01)
        timing['admissionMono']=time.monotonic()
        finite.need(self.ready is not None and timing['admissionMono']<end,'P2 positive monitor readiness deadline; no up permitted')
        timing['admitted']=True;mark('admitted')
        self.inner.arm();self.guard()
        finite.need(self.ready is not None and not self.closed and self.child.poll() is None and time.monotonic()<self.began+SECONDS,'P2 inactive or expired after inner arm')
        self.save()

    def before_up(self):
        self.guard();finite.need(self.ready is not None and not self.closed and self.child.poll() is None,'P2 monitor inactive')
        self.process_proof('before-up');self.inner.before_up()
        finite.need(self.child.poll() is None and time.monotonic()<self.began+SECONDS,'P2 expired during before-up')

    def retain_wire(self):
        """Reuse the source collector's bounded exact-file transfer pattern.

        Only normal transport termination plus the exact three gone generations
        permits reading a closed trace. Failed generations stay retained.
        """
        if self.wire_retained is not None:return self.wire_body
        finite.need(self.tracer is not None and self.process is not None and self.child is not None and self.child.poll() is not None,'P2 wire closure unbound/live')
        dead=TRACE_CLOSE.split('// Refuse any remaining',1)[0]+"printf('%J\\n',{dead:true});"
        value=decode(self.command('wire-closed',['/usr/bin/ucode','--','-',self.remote],program(dead,self.staged,self.process,wire=self.wire_spec),cap=4096))
        finite.need(value=={'dead':True},'P2 wire generations not closed')
        code=r'''import * as fs from 'fs';let p=ARGV[0],s=fs.lstat(p);if(!s||s.type!='file'||s.uid!==0||s.gid!==0||s.mode!==384||s.nlink!==1||s.size>8388608)die('P2 wire pin metadata/cap');let f=fs.popen('/usr/bin/sha256sum '+p,'r'),v=f?f.read(512):null,e=f?f.read(1):null,rc=f?f.close():-1;if(e||rc!==0||!match(v||'',/^[a-f0-9]{64}  /))die('P2 wire pin hash');printf('%J\n',{bytes:s.size,sha256:substr(v,0,64),inode:s.inode,dev:s.dev,mtime:s.mtime,ctime:s.ctime});'''
        remote=self.remote+'/monitor.trace'
        meta=decode(self.command('wire-raw-pin',['/usr/bin/ucode','--','-',remote],code.encode(),cap=4096))
        finite.keys(meta,('bytes','sha256','inode','dev','mtime','ctime'),'P2 wire raw metadata')
        finite.integer(meta['bytes'],0,WIRE_CAP,'P2 wire raw bytes');finite.need(type(meta['sha256']) is str and re.fullmatch(r'[a-f0-9]{64}',meta['sha256']),'P2 wire raw SHA')
        finite.need(meta['inode']==self.staged['trace']['inode'] and meta['dev']==self.staged['trace']['dev'],'P2 wire staged raw inode')
        chunk=r'''import * as fs from 'fs';let p=ARGV[0],m=json(ARGV[1]),o=int(ARGV[2]),n=int(ARGV[3]);function check(){let s=fs.lstat(p);if(!s||s.type!='file'||s.uid!==0||s.gid!==0||s.mode!==384||s.nlink!==1||s.size!==m.bytes||s.inode!==m.inode||sprintf('%J',s.dev)!=sprintf('%J',m.dev)||s.mtime!==m.mtime||s.ctime!==m.ctime)die('P2 wire raw identity drift');let f=fs.popen('/usr/bin/sha256sum '+p,'r'),v=f?f.read(512):null,e=f?f.read(1):null,rc=f?f.close():-1;if(e||rc!==0||substr(v||'',0,64)!=m.sha256)die('P2 wire raw hash drift');}check();let v=fs.readfile(p,m.bytes+1);if(type(v)!='string'||length(v)!=m.bytes||o<0||n<1||n>1048576||o+n>m.bytes)die('P2 wire raw chunk');check();printf('%s',substr(v,o,n));'''
        path=self.owner.vm.out/'p2-monitor.trace'
        chunks=[]
        with path.open('xb') as stream:
            for offset in range(0,meta['bytes'],1<<20):
                count=min(1<<20,meta['bytes']-offset)
                body=self.command('wire-raw-chunk',['/usr/bin/ucode','--','-',remote,json.dumps(meta,separators=(',',':')),str(offset),str(count)],chunk.encode(),cap=count)
                finite.need(len(body)==count and stream.write(body)==count,'P2 wire transfer short write')
                command=self.owner.row['commands'][-1]
                retained,chunk_pin=read_file(command['stdout']['path'],1<<20)
                finite.need(retained==body and all(chunk_pin[k]==command['stdout'][k] for k in ('path','bytes','sha256')),
                    'P2 wire retained command bytes/hash')
                chunks.append(dict(channel=command['label']+'-stdout',offset=offset,pin=chunk_pin))
            stream.flush();os.fsync(stream.fileno())
        body,pin=read_file(path,WIRE_CAP)
        finite.need(len(body)==meta['bytes'] and pin['sha256']==meta['sha256'],'P2 wire transfer bytes/hash')
        self.wire_retained=meta;self.wire_body=body;self.row.update(monitorInputRaw=pin,monitorInputGuestPin=meta,monitorInputRawRetained=True)
        self.row['monitorInputTransport']=dict(schema=1,kind='P2 monitor wire transport',assembled='p2-monitor',assembledPin=pin,chunks=chunks)
        self.metadata('wire-raw-closing');self.save();return body

    def decode_wire(self,p2_raw,window):
        import notify_monitor_wire as monitor
        import ubus_wire as wire
        epoch=self.process['wire'];socket=epoch['socket']
        chunks,receipt=wire_chunks(self.wire_body,root=self.remote,fd=socket['fd'])
        key=wire.StreamKey(epoch['bootId'],self.process['pid'],int(self.process['startTicks']),1,socket['fd'],int(socket['socketInode']),1,'read')
        decoder=monitor.MonitorReassembler(key,aligned=True)
        for chunk in chunks:decoder.feed(chunk)
        decoded=decoder.finish(normal_close=True);binding=monitor.bind_p2(decoded,p2_raw,window)
        finite.need(binding.get('bijectionComplete') is True,'P2 full monitor/P2 occurrence bijection')
        safe={key:value for key,value in binding.items() if key!='matches'}
        self.row.update(monitorInputReceipt=receipt,monitorInputDecode=decoded.receipt,monitorInputBinding=safe,
            fullMonitorInputComplete=True,monitorInputCensored=False)

    def account_raw(self):
        pins=[('p2',self.row.get('stdout')),('p2-transport',self.row.get('stderr'))]
        if self.tracer is not None:pins.append(('p2-monitor',self.row.get('monitorInputRaw')))
        inner=self.inner.row
        holder_semantic=[]
        if inner.get('selectedSocketLedgerRequested') is True:
            fences=inner.get('source',{}).get('holderFences')
            finite.need(type(fences) is list and len(fences)==2 and [f.get('label') for f in fences if type(f) is dict]==['opening','closing'],'P2 selected holder fences missing')
            joint=inner.get('jointRaw',{})
            finite.need(joint.get('complete') is True,'P2 selected inner joint accounting incomplete')
            import notify_selected_socket as selected
            context=inner.get('source',{}).get('holderWatchdogContext')
            for fence in fences:
                raw=fence.get('raw');key='source-holders-'+fence['label'];accounted=joint.get('pins')
                finite.need(type(raw) is dict and {'path','bytes','sha256'}<=set(raw)
                    and type(raw['path']) is str and type(raw['bytes']) is int and 0<=raw['bytes']<=selected.holder_output_cap(context)
                    and type(raw['sha256']) is str and re.fullmatch('[a-f0-9]{64}',raw['sha256'])
                    and type(accounted) is dict and key in accounted and accounted[key]==raw,
                    'P2 selected holder omitted from joint raw')
            if context is not None:
                from notify_ordinary_receivers import source_holder_semantic_receipts,prefix_holder_semantic_receipts
                source=self.inner.source
                finite.need(source.row==inner['source'] and getattr(source,'holder_context',None)==context,'P2 holder actual source/context drift')
                original=source_holder_semantic_receipts(source.row)
                finite.need(joint.get('holderSemanticReceipts')==original,'P2 holder typed inner metadata drift')
                holder_semantic=prefix_holder_semantic_receipts(original,'inner-')
        finite.need(bool(holder_semantic) or not inner.get('jointRaw',{}).get('holderSemanticReceipts'),'P2 unexpected holder typed receipt')
        if type(inner.get('jointRaw')) is dict:pins.extend(('inner-'+n,p) for n,p in inner['jointRaw']['pins'].items())
        else:pins.extend([('observer',inner.get('stdout')),('observer-transport',inner.get('stderr'))])
        for command in self.owner.row.get('commands',[]):
            if re.search(r'-p2-',command.get('label','')):pins.extend((command['label']+'-'+c,command.get(c)) for c in ('stdout','stderr'))
        wire=self.row.get('monitorInputTransport')
        finite.need(wire is not None or not any(re.search(r'-p2-wire-raw-chunk-stdout$',name) for name,_ in pins),
            'P2 wire transport receipt missing')
        semantic = []
        for name,pin in pins:
            if (re.fullmatch(r'ordinary-[0-9]{3,}-p2-normal-close-stdout',name)
                    and type(self.row.get('closingNamespace')) is dict and 'semanticScans' in self.row['closingNamespace']):
                from notify_ordinary_receivers import p2_semantic_receipt
                commands=[command for command in self.owner.row['commands'] if str(command.get('label',''))+'-stdout'==name]
                finite.need(len(commands)==1,'P2 exact owned normal close command missing')
                command=commands[0]
                expected=program(CLOSE if self.tracer is None else TRACE_CLOSE,self.staged,self.process,
                    root=self.remote,wire=self.wire_spec,retained=self.wire_retained)
                finite.need(command.get('inputBytes')==len(expected) and command.get('inputSha256')==actor.sha256(expected)
                    and command.get('state')=='finished' and type(command.get('exit')) is int and command['exit']==0
                    and not command.get('error') and not command.get('artifactError')
                    and command.get('remoteSystemReturns')==[0] and command.get('remoteDescendantsUnknown') is False
                    and command.get('cleanup',{}).get('stopped') is True and command.get('stdout')==pin
                    and pin.get('truncated') is False,'P2 exact owned normal close receipt refused')
                body,current=read_file(pin['path'],CLOSE_CAP)
                finite.need(all(current[key]==pin[key] for key in ('path','bytes','sha256')),
                    'P2 normal close accounting transport drift')
                finite.need(p2_semantic_receipt(body)==self.row.get('closingNamespace'),
                    'P2 normal close accounting receipt correspondence')
                semantic.append(dict(schema=1,kind='P2 normal-close semantic receipt',channel=name,pin=current))
        self.row['jointRaw']=joint_account(pins,p2_wire=wire,p2_semantic=semantic or None,holder_semantic=holder_semantic or None)

    def finish(self):
        if self.finished:finite.need(self.row['complete'] is True,'P2 previous finish failed');return self.row
        self.finished=True;failures=[];raw=None;rows=None
        try:
            finite.need(self.child is not None,'P2 never launched');self.child.wait(timeout=max(.01,self.began+TRANSPORT_SECONDS-time.monotonic()))
            raw,pin=read_file(self.stdout,STDOUT_CAP);errors,epin=read_file(self.stderr,STDERR_CAP);self.row.update(stdout=pin,stderr=epin)
            finite.need(self.child.returncode==0 and errors==b'bm-decision-command rc=0\n','P2 direct return/transport stderr')
            rows=finite.lines(raw,2048);finite.need(rows[-1].get('reason')=='deadline','P2 non-normal capture stop')
        except (Exception,KeyboardInterrupt) as error:failures.append('P2 finish: '+str(error))
        if self.tracer is not None:
            try:self.retain_wire()
            except (Exception,KeyboardInterrupt) as error:failures.append('P2 wire retention: '+str(error))
        try:self.row['inner']=self.inner.finish()
        except (Exception,KeyboardInterrupt) as error:failures.append('inner finish: '+str(error));self.row['inner']=self.inner.row
        try:
            finite.need(rows is not None and self.header is not None and self.ready is not None,'P2 capture/ready unread')
            ups=[p for p in (getattr(self.owner,'actor_report',None) or {}).get('phases',[]) if p.get('phase')=='up' and p.get('complete') is True]
            finite.need(len(ups)==1,'P2 actual up phase unread')
            begin,end=common_window(self.row['inner'],self.header,self.ready,rows,ups[0]['requests'])
            frames=finite.p2(raw,(begin,end));inner=self.row['inner']
            self.row.update(clock='guest CLOCK_MONOTONIC',started=inner['started'],finished=inner['finished'],seconds=inner['seconds'],rawSha256=inner['rawSha256'],
                recordingStarted=begin/1e9,recordingFinished=end/1e9,recordingStartedNs=begin,recordingFinishedNs=end,collectorWindowCoveredUp=True,frames=len(frames))
            if self.tracer is not None:self.decode_wire(raw,(begin,end))
        except (Exception,KeyboardInterrupt) as error:failures.append('P2 common window/parser: '+str(error))
        try:self.close()
        except (Exception,KeyboardInterrupt) as error:failures.append('P2 close: '+str(error))
        try:self.account_raw()
        except (Exception,KeyboardInterrupt) as error:failures.append('P2 joint raw: '+str(error))
        self.row['errors'].extend(failures);self.row.update(complete=not failures,collectionComplete=not failures,censored=bool(failures))
        if self.tracer is not None and failures:self.row.update(fullMonitorInputComplete=False,monitorInputCensored=True)
        try:
            self.guard();self.save();self.guard()
            for pin in self.row.get('jointRaw',{}).get('pins',{}).values():finite.need(read_file(pin['path'],8<<20)[1]==pin,'P2 publication raw drift')
        except (Exception,KeyboardInterrupt) as error:
            self.row.update(complete=False,collectionComplete=False,censored=True)
            if self.tracer is not None:self.row.update(fullMonitorInputComplete=False,monitorInputCensored=True)
            self.row['errors'].append('closing publication: '+str(error));raise
        finite.need(not failures,'P2 capture failed: '+'; '.join(failures));return self.row

    def close(self):
        if self.closed:finite.need(self.row['cleanup']['complete'] is True,'P2 previous cleanup failed');return
        self.closed=True;failures=[]
        try:self.inner.close()
        except (Exception,KeyboardInterrupt) as error:failures.append('inner close: '+str(error))
        try:
            finite.need(not self.create_attempted or self.created,'P2 creation receipt unread; namespace retained')
            if self.child is not None:
                if self.child.poll() is None:
                    try:self.child.wait(timeout=max(.01,self.began+TRANSPORT_SECONDS-time.monotonic()))
                    except subprocess.TimeoutExpired:os.killpg(self.child.pid,signal.SIGKILL);self.child.wait(timeout=3);failures.append('local transport hardwall; guest closure unproved')
                finite.need(self.child.poll() is not None,'P2 local child remains')
            if self.created:
                finite.need(self.staged is not None and self.process is not None,'P2 partial/unbound namespace retained')
                if self.tracer is not None:self.retain_wire()
                code=CLOSE if self.tracer is None else TRACE_CLOSE
                receipt=decode(self.command('normal-close',['/usr/bin/ucode','--','-'],program(code,self.staged,self.process,root=self.remote,wire=self.wire_spec,retained=self.wire_retained),cap=CLOSE_CAP,seconds=5))
                finite.need(type(receipt) is dict and receipt.get('closed') is True,'P2 normal close receipt')
                self.row['closingNamespace']=receipt
            self.guard()
        except (Exception,KeyboardInterrupt) as error:failures.append('owned namespace: '+str(error))
        self.row['cleanup']=dict(complete=not failures,errors=failures,temporaryState='retained-or-unread' if failures else 'closed',path=self.remote)
        if failures:self.row.update(complete=False,collectionComplete=False,censored=True)
        if self.tracer is not None and failures:self.row.update(fullMonitorInputComplete=False,monitorInputCensored=True)
        self.save();finite.need(not failures,'P2 normal closure failed: '+'; '.join(failures))
