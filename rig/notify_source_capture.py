"""Fixed netifd source capture for the existing leased ordinary fixture owner.

No lease acquisition, actor, service restart, recovery or acceptance. The owner
must close this component before removing its kit. Live prerequisites and joins
are never granted by clean parser output or caller declarations.
"""
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import time

import notify_ordinary_actor as actor
import notify_source_timeout_probe as launcher
from decision_session import timed_command # Retained cleanup/test seam; never in capture launch ancestry.
from host_underlay import decode, read_file
from notify_measurement import LIMITED_EXEC, mono
from notify_wire_path import source_iov_candidates
from vm_trace import BINARY_SHA256, verified_binary
from wire_producer import CaptureBudget, Limits
import wire_producer as producer

MAX_BYTES = 8 << 20
STATUS_CAP = 48128
DIAGNOSTIC_CAP = 16384
WATCHDOG_CAP = 1024
SIGNAL_CAP = 1024
TRANSPORT_CAP = 16384
STATUS_PAIR_CAP=STATUS_CAP+TRANSPORT_CAP
TRACE_CAP = MAX_BYTES - STATUS_CAP - DIAGNOSTIC_CAP - WATCHDOG_CAP - SIGNAL_CAP - TRANSPORT_CAP
LIBUBUS_SHA256 = '08e2db53e069e9248c5a495543ce34367f53838a9855ffbaa25fc277a87f9206'
SYSCALLS = ('sendmsg', 'close', 'close_range', 'dup', 'dup2', 'dup3', 'fcntl',
            'connect', 'socket', 'socketpair', 'execve', 'execveat', 'clone', 'clone3', 'fork', 'vfork')


def require(ok, why):
    if not ok: raise ValueError('source capture ' + why)


def integer(value, low, high):
    require(type(value) is int and low <= value <= high, 'exact bounded integer required')
    return value


def sha(body): return hashlib.sha256(body).hexdigest()


# Bounded /proc projection. map_files is intentionally followed only after an
# exact expected pathname check: its hash is of the actual mapped backing file.
# Refuse permission denial/deleted mapping rather than hash only a replacement.
CENSUS = r'''
import * as fs from 'fs';
function check(ok,why){if(!ok)die('source census '+why);}
function same(a,b){return sprintf('%J',a)==sprintf('%J',b);}
function text(p,n){let v=fs.readfile(p,n+1);check(type(v)=='string'&&length(v)<=n,'read '+p);return v;}
function hash(p){let f=fs.popen('/usr/bin/sha256sum '+p,'r');check(f,'hash open');let s=f.read(512),x=f.read(1),rc=f.close(),m=match(s||'',/^([a-f0-9]{64})  /);check(!x&&rc===0&&m,'hash '+p);return m[1];}
function stamp(s){return s?{dev:s.dev,inode:s.inode,uid:s.uid,gid:s.gid,mode:s.mode,nlink:s.nlink,size:s.size,mtime:s.mtime,ctime:s.ctime,type:s.type}:null;}
function pin(p){let s=stamp(fs.lstat(p));check(s&&s.type=='file'&&s.uid===0&&s.nlink===1&&s.size<=16777216,'regular '+p);let h=hash(p);check(same(s,stamp(fs.lstat(p)))&&h==hash(p),'file changed');return {path:p,sha256:h,identity:s};}
let host=trim(text('/proc/sys/kernel/hostname',128)),boot=trim(text('/proc/sys/kernel/random/boot_id',128));
check(length(ARGV)==6&&host==ARGV[0]&&(host in ['bm-upgrade-acceptance','bm-scale-s500'])&&match(boot,/^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$/),'host/boot');
let pid=ARGV[1],fd=ARGV[2],lib=ARGV[3],expected=ARGV[4],wantedTracer=ARGV[5],root='/proc/'+pid;
check(match(pid,/^[1-9][0-9]{0,6}$/)&&int(pid)<=4194304&&match(fd,/^(0|[1-9][0-9]{0,6})$/)&&int(fd)<=1048576,'PID/FD');
check(match(lib,/^\/(lib|usr\/lib)\/libubus[A-Za-z0-9_.-]*\.so[A-Za-z0-9_.-]*$/)&&match(expected,/^[a-f0-9]{64}$/)&&match(wantedTracer,/^(0|[1-9][0-9]{0,6})$/),'library/tracer');
let stat=text(root+'/stat',8192),cut=rindex(stat,') ');check(cut>=0,'stat');let ticks=split(substr(stat,cut+2),' ')[19];
check(match(ticks||'',/^[1-9][0-9]{0,19}$/)&&fs.readlink(root+'/exe')=='/sbin/netifd','netifd exe/start');
let status=text(root+'/status',8192),tracer=match(status,/\nTracerPid:[ \t]+([0-9]+)\n/);
check(match(status,/\nUid:[ \t]+0[ \t]+0[ \t]+0[ \t]+0\n/)&&tracer&&tracer[1]==wantedTracer,'UID/tracer');
let tasks=sort(fs.lsdir(root+'/task')||[]);check(same(tasks,[pid]),'single writer task required');
let link=fs.readlink(root+'/fd/'+fd),inode=match(link||'',/^socket:\[([1-9][0-9]*)\]$/);check(inode,'socket FD');
let fdinfo=text(root+'/fdinfo/'+fd,4096),maps=text(root+'/maps',131072),loaded=pin(lib);check(loaded.sha256==expected,'exact libubus');
let ranges=[];for(let line in split(maps,'\n')){
 if(index(line,'libubus')<0)continue;
 let m=match(line,/^([a-f0-9]+-[a-f0-9]+) ([rwxps-]{4}) ([a-f0-9]+) ([a-f0-9]+):([a-f0-9]+) ([0-9]+) +(.+)$/);
 check(m&&m[7]==lib&&int(m[6])==loaded.identity.inode&&int(m[4],16)==loaded.identity.dev.major&&int(m[5],16)==loaded.identity.dev.minor,'mapped lib identity');
 let p=root+'/map_files/'+m[1];check(fs.readlink(p)==lib&&hash(p)==expected,'actual mapped backing bytes');push(ranges,{range:m[1],permissions:m[2],offset:m[3],backingSha256:expected});
}
check(length(ranges)>0&&length(ranges)<=16,'libubus mappings');
let unix=text(root+'/net/unix',262144),sockets=[];for(let line in split(unix,'\n')){let words=split(trim(line),/[ \t]+/);if(length(words)>=7&&words[6]==inode[1])push(sockets,line);}
check(length(sockets)==1,'socket census row');let exe=pin('/sbin/netifd'),argv=hash(root+'/cmdline'),runtime=[];
check(hash(root+'/exe')==exe.sha256,'actual loaded netifd bytes');
for(let p in ['/lib/libc.so','/lib/libgcc_s.so.1'])push(runtime,pin(p));
let last=text(root+'/stat',8192),end=rindex(last,') '),lastStatus=text(root+'/status',8192);
check(end>=0&&split(substr(last,end+2),' ')[19]==ticks&&fs.readlink(root+'/exe')=='/sbin/netifd'&&hash(root+'/cmdline')==argv&&same(exe,pin('/sbin/netifd'))&&same(loaded,pin(lib)),'process/file drift');
check(same(tasks,sort(fs.lsdir(root+'/task')||[]))&&link==fs.readlink(root+'/fd/'+fd)&&fdinfo==text(root+'/fdinfo/'+fd,4096)&&maps==text(root+'/maps',131072)&&same(tracer,match(lastStatus,/\nTracerPid:[ \t]+([0-9]+)\n/)),'task/FD/map drift');
check(boot==trim(text('/proc/sys/kernel/random/boot_id',128))&&host==trim(text('/proc/sys/kernel/hostname',128)),'boot drift');
printf('%J\n',{schema:1,hostname:host,bootId:boot,pid:int(pid),startTicks:ticks,fd:int(fd),socketInode:inode[1],fdLink:link,fdInfo:fdinfo,tasks:tasks,tracerPid:int(wantedTracer),exe:exe,argvSha256:argv,loadedLib:loaded,mapRanges:ranges,mapsSha256:hash(root+'/maps'),socketRows:sockets,runtime:runtime,mono:clock(true)});
'''


# This code runs in a separate ucode child, outside the supervisor's uloop.
# Recheck both process epochs immediately before signalling. Its system() can
# consume only its own kill child's SIGCHLD, never the supervisor's watchdog.
SIGNAL_HELPER = r'''
import * as fs from 'fs';
let e=json(ARGV[0]);
function check(ok,why){if(!ok)die('source signal '+why);}
function stat(pid){let s=fs.readfile('/proc/'+pid+'/stat',8193);check(type(s)=='string'&&length(s)<=8192,'stat unread');let c=rindex(s,') ');check(c>=0,'stat grammar');let a=split(substr(s,c+2),' ');check(length(a)>=20&&match(a[19]||'',/^[1-9][0-9]{0,19}$/),'stat fields');return {parent:a[1],start:a[19]};}
check(type(e)=='object'&&match(e.dir||'',/^\/tmp\/bm-rig-transition-[0-9]+-source-witness$/)&&match(e.run||'',/^[a-f0-9]{32}$/),'scope');
check(type(e.pid)=='int'&&type(e.watchdogPid)=='int'&&e.pid>0&&e.pid<=4194304&&e.watchdogPid>0&&e.watchdogPid<=4194304&&e.pid!=e.watchdogPid&&match(e.start||'',/^[1-9][0-9]{0,19}$/)&&match(e.watchdogStart||'',/^[1-9][0-9]{0,19}$/),'epochs');
check(!fs.lstat(e.dir+'/signal-status'),'fresh receipt');
let w=stat(e.watchdogPid),s=stat(e.pid);
check(w.start==e.watchdogStart&&fs.readlink('/proc/'+e.watchdogPid+'/exe')=='/usr/bin/ucode'&&s.start==e.start&&s.parent==''+e.watchdogPid&&fs.readlink('/proc/'+e.pid+'/exe')==e.dir+'/strace','owned epochs');
let rc=system(['/bin/kill','-TERM',''+e.pid],1000),body=sprintf('%J\n',{schema:1,runId:e.run,pid:e.pid,startTicks:e.start,signal:'TERM',return:rc});
check(length(body)<=1024,'receipt cap');let out=fs.open(e.dir+'/signal-status','wx',0600);check(out&&out.write(body)==length(body)&&out.flush()===true&&out.close()===true,'receipt write');exit(rc===0?0:1);
'''


# A single direct child execs the retained tracer. uloop.process's callback
# right-shifts wait status (signal exit may appear 0); do not use it alone as
# clean-exit proof. Exact process disappearance + tracee TracerPid=0 are required.
SUPERVISOR = r'''
import * as fs from 'fs';import * as loop from 'uloop';
function source_main(args,wrapped){
function check(ok,why){if(!ok)die('source supervisor '+why);}
function text(p,n){let s=fs.readfile(p,n+1);check(type(s)=='string'&&length(s)<=n,'read '+p);return s;}
function ticks(pid){let s=fs.readfile('/proc/'+pid+'/stat',8193);if(s==null)return null;check(length(s)<=8192,'stat cap');let c=rindex(s,') ');check(c>=0,'stat parse');return split(substr(s,c+2),' ')[19];}
function elapsed(a,b){return (b[0]-a[0])*1000000000+b[1]-a[1];}
let dir=args[0],pid=args[1],fd=args[2],run=args[3],seconds=int(args[4]),start=args[5];
check(length(args)==6&&match(dir,/^\/tmp\/bm-rig-transition-[0-9]+-source-witness$/)&&match(pid,/^[1-9][0-9]{0,6}$/)&&match(fd,/^(0|[1-9][0-9]{0,6})$/)&&match(run,/^[a-f0-9]{32}$/)&&seconds===7,'argv');
check(ticks(pid)==start&&fs.readlink('/proc/'+pid+'/exe')=='/sbin/netifd','target identity');
let output=fs.open('/dev/stdout','w');check(output,'output');function emit(row){if(wrapped)row={schema:2,kind:'source',nonce:run,self:stat('self'),status:text('/proc/self/status',8192),record:row};let s=sprintf('%J\n',row);check(length(s)<=16384&&output.write(s)==length(s)&&output.flush()===true,'receipt write');}
let errors=[],child=null,watchdogPid=null,watchdogStart=null,childPid=null,childStart=null,childExit=null,armed=null,stopped=null,forced=false,done=false,signalled=false,signalChild=null,signalPid=null,signalDone=false,signalExit=null,ownedAtSignal=false;
let launched=clock(true),deadline=launched[0]*1000000000+launched[1]+10000000000;
function owned(){let s=childPid?fs.readfile('/proc/'+childPid+'/stat',8193):null,m=match(s||'',/^[0-9]+ \(.*\) [A-Z] ([0-9]+) /);return childPid&&watchdogStart&&ticks(watchdogPid)==watchdogStart&&fs.readlink('/proc/'+watchdogPid+'/exe')=='/usr/bin/ucode'&&m&&m[1]==''+watchdogPid&&ticks(childPid)==childStart&&fs.readlink('/proc/'+childPid+'/exe')==dir+'/strace';}
function settle(){if(done&&signalDone)loop.end();}
function stop(sig){
 if(!owned()){push(errors,'tracer identity unread before signal');return;}
 if(sig=='TERM'){
  check(!signalChild&&!fs.lstat(dir+'/signal-status'),'fresh signal receipt');ownedAtSignal=true;
  let epochs=sprintf('%J',{dir:dir,run:run,pid:childPid,start:childStart,watchdogPid:watchdogPid,watchdogStart:watchdogStart});check(length(epochs)<=512,'signal argv cap');
  signalChild=loop.process('/usr/bin/ucode',[dir+'/signal.uc',epochs],{},function(code){signalExit=code;signalDone=true;if(code!==0)push(errors,'signal helper return');settle();});
  check(signalChild,'signal launch');signalPid=signalChild.pid();
 }else{
  // Forced safety stop is never a clean recording. It also runs asynchronously
  // so system() cannot consume SIGCHLD belonging to the watched watchdog.
  signalChild=loop.process('/bin/kill',['-KILL',''+childPid],{},function(code){signalExit=code;signalDone=true;settle();});check(signalChild,'forced signal launch');
 }
}
loop.init();
// This independent existing system() deadline owns the exact direct tracer,
// not a shell/actor descendant. It still expires if this supervisor fails.
let args=[dir+'/strace','-qq','-I','1','-ttt','-T','-s','65536','-xx','-v','-e','trace=sendmsg,close,close_range,dup,dup2,dup3,fcntl,connect,socket,socketpair,execve,execveat,clone,clone3,fork,vfork','-o',dir+'/trace','-p',pid];
let code='let rc=system('+sprintf('%J',args)+',10000);printf("%J\\n",{directTracerReturn:rc});exit(rc===0?0:1);';
// All path/number content is validated above; generated code contains no
// single quotes. The shell execs the watchdog and cannot remain its parent.
let command="set -eu; ulimit -f 8111; exec /usr/bin/ucode -e '"+code+"' > "+dir+'/watchdog-status 2> '+dir+'/diagnostic';
child=loop.process('/bin/sh',['-c',command],{},function(code){childExit=code;done=true;settle();});check(child,'launch');watchdogPid=child.pid();
let timer=null;timer=loop.timer(10,function(){
 try{
  let now=clock(true),ws=ticks(watchdogPid),we=fs.readlink('/proc/'+watchdogPid+'/exe');
  if(watchdogStart==null&&ws!=null&&we=='/usr/bin/ucode')watchdogStart=ws;
  let status=text('/proc/'+pid+'/status',8192),tr=match(status,/\nTracerPid:[ \t]+([0-9]+)\n/);
  check(ticks(pid)==start&&fs.readlink('/proc/'+pid+'/exe')=='/sbin/netifd'&&tr,'tracee epoch');
  if(childPid==null&&int(tr[1])>0){childPid=int(tr[1]);childStart=ticks(childPid);}
  let a=fs.lstat(dir+'/trace'),b=fs.lstat(dir+'/diagnostic');
  check((!a||a.type=='file')&&(!b||b.type=='file'),'raw type');
  if((a&&a.size>8305664)||(b&&b.size>16384))push(errors,'raw byte cap');
  if(armed==null&&tr[1]==''+childPid&&owned()){armed=now;emit({kind:'header',schema:1,runId:run,pid:int(pid),fd:int(fd),startTicks:start,tracerPid:childPid,tracerStartTicks:childStart,mono:armed,seconds:seconds});}
  if(armed==null&&elapsed(launched,now)>2000000000)push(errors,'attach readiness deadline');
  if(!signalled&&(length(errors)||now[0]*1000000000+now[1]>=deadline||(armed!=null&&elapsed(armed,now)>=seconds*1000000000))){stopped=now;signalled=true;stop('TERM');}
  if(signalled&&elapsed(stopped,now)>2000000000){forced=true;if(owned())stop('KILL');loop.end();return;}
  check(timer.set(10)===true,'timer rearm');
 }catch(e){push(errors,''+e);if(!signalled){stopped=clock(true);signalled=true;stop('TERM');}else{forced=true;stop('KILL');loop.end();}}
});check(timer,'timer');loop.run();
if(!done&&owned()){forced=true;stop('KILL');}
loop.done();
let tracerGone=childStart!=null&&ticks(childPid)!=childStart,targetSame=ticks(pid)==start&&fs.readlink('/proc/'+pid+'/exe')=='/sbin/netifd';
let detached=targetSame&&match(text('/proc/'+pid+'/status',8192),/\nTracerPid:[ \t]+0\n/);
let end=clock(true),duration=armed&&stopped?elapsed(armed,stopped):null,watchdog=json(text(dir+'/watchdog-status',1024)),receipt=json(text(dir+'/signal-status',1024));
let expected={schema:1,runId:run,pid:childPid,startTicks:childStart,signal:'TERM',return:0};
if(!done||childExit!==1||type(watchdog)!='object'||watchdog.directTracerReturn!==-15||!signalDone||signalExit!==0||sprintf('%J',receipt)!=sprintf('%J',expected)||!ownedAtSignal||!signalled||forced||!tracerGone||!detached||duration==null||duration<seconds*1000000000||elapsed(launched,stopped)>10000000000)push(errors,'closure or actual recording bound');
emit({kind:'footer',schema:1,runId:run,mono:end,recordingFinished:stopped,reportedUloopExit:childExit,directTracerReturn:watchdog?.directTracerReturn,tracerGone:tracerGone,detached:!!detached,forced:forced,complete:length(errors)==0,errors:errors,intentionalTerm:ownedAtSignal,signalHelperReturn:signalExit,signalReceipt:receipt,signalHelperPid:signalPid,signalHelperReaped:signalDone,watchdogReaped:done,watchdogPid:watchdogPid,watchdogStartTicks:watchdogStart,launchedMono:launched});
check(output.close()===true,'output close');exit(length(errors)?1:0);
}
// SOURCE ENTRY
source_main(ARGV,false);
'''


def fork_supervisor(*, selected_socket_ledger=False, capture_profile='all'):
    """Only the opt-in tracer argv changes; ownership and bounds stay fixed."""
    from notify_source_fork import profile_flags
    old=[line for line in SUPERVISOR.splitlines() if line.startswith("let args=[dir+'/strace',")]
    require(len(old)==1,'fixed supervisor tracer seam')
    require(type(selected_socket_ledger) is bool,'typed selected socket ledger')
    flags=profile_flags(capture_profile,socket_annotations=selected_socket_ledger)
    new="let args=[dir+'/strace',"+','.join(repr(v) for v in flags)+",'-o',dir+'/trace','-p',pid];"
    return SUPERVISOR.replace(old[0],new)


def source_program(run,args,*,fork_diagnostic=False,selected_socket_ledger=False,capture_profile='all'):
    """One fixed supervisor body, directly called after the existing gate."""
    require(type(args) is list and len(args)==6 and all(type(x) is str and 0<len(x)<=512 for x in args),'source launch arguments')
    require(re.fullmatch(r'/tmp/bm-rig-transition-[0-9]+-source-witness',args[0]) and args[3]==run and args[4]=='7','source launch scope/window')
    integer(int(args[1]),1,4194304);integer(int(args[2]),0,1048576)
    require(re.fullmatch('[1-9][0-9]{0,19}',args[5]),'source launch epoch')
    require(type(fork_diagnostic) is bool,'typed fork diagnostic')
    require(type(selected_socket_ledger) is bool and (not selected_socket_ledger or fork_diagnostic),'selected ledger requires explicit fork profile')
    from notify_source_fork import profile_flags
    profile_flags(capture_profile,socket_annotations=selected_socket_ledger)
    require(fork_diagnostic or capture_profile=='all','capture profile requires fork tracing')
    code=(fork_supervisor(selected_socket_ledger=selected_socket_ledger,capture_profile=capture_profile) if fork_diagnostic else SUPERVISOR).split('// SOURCE ENTRY\n')[0]
    # The unchanged owned common prefix already imports fs. Keep the loop
    # import and exact function body; do not duplicate the fs binding.
    code=code[code.index(';')+1:]
    program=(code+'\nfunction callbacks(nonce){source_main('+json.dumps(args,separators=(',',':'))+',true);};\n').encode()
    return program


def source_launch(run,args,script=None,*,fork_diagnostic=False,selected_socket_ledger=False,capture_profile='all'):
    if script is None:script=read_file(launcher.SCRIPT,16384)[0]
    return launcher.owned_launch(run,'timeout',script,target_program=source_program(run,args,fork_diagnostic=fork_diagnostic,selected_socket_ledger=selected_socket_ledger,capture_profile=capture_profile))


def source_status(raw,run,boot,*,stderr=b'',prefix=False):
    require(type(raw) is bytes and 0<len(raw)<=STATUS_CAP and type(stderr) is bytes and len(stderr)<=STATUS_PAIR_CAP and len(raw)+len(stderr)<=STATUS_PAIR_CAP,'source owned status shared cap')
    proof=launcher.disconnect_prefix(raw,run,boot,stderr=stderr,source=True) if prefix else launcher.decode_owned(raw,run,boot,'timeout',stderr=stderr,marker=True,source=True)
    return proof


def census_value(raw, *, pid, fd, libubus_path, tracer_pid, target_context=actor.IDLE_TARGET):
    value = decode(raw)
    keys = {'schema','hostname','bootId','pid','startTicks','fd','socketInode','fdLink','fdInfo','tasks','tracerPid',
            'exe','argvSha256','loadedLib','mapRanges','mapsSha256','socketRows','runtime','mono'}
    require(type(value) is dict and set(value) == keys and type(value['schema']) is int and value['schema'] == 1,
            'census schema')
    require(value['hostname'] == target_context.name and re.fullmatch(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', value['bootId'] or ''), 'census target/boot')
    for key, wanted in (('pid',pid),('fd',fd),('tracerPid',tracer_pid)):
        integer(value[key],0,4194304); require(value[key] == wanted, 'census ' + key)
    require(type(value['startTicks']) is str and re.fullmatch('[1-9][0-9]{0,19}',value['startTicks']), 'start ticks')
    integer(int(value['startTicks']),1,2**64-1)
    require(type(value['socketInode']) is str and re.fullmatch('[1-9][0-9]{0,19}',value['socketInode']), 'socket inode')
    integer(int(value['socketInode']),1,2**64-1)
    require(value['fdLink'] == 'socket:[' + value['socketInode'] + ']' and value['tasks'] == [str(pid)], 'FD/task census')
    require(type(value['fdInfo']) is str and len(value['fdInfo']) <= 4096, 'FD info')
    require(re.findall(r'^ino:\s+([0-9]+)$',value['fdInfo'],re.M)==[value['socketInode']],'FD info inode')
    for key in ('argvSha256','mapsSha256'): require(type(value[key]) is str and re.fullmatch('[a-f0-9]{64}',value[key]), key)
    def pin(row,path):
        require(type(row) is dict and set(row)=={'path','sha256','identity'} and row['path']==path, 'file pin schema')
        require(type(row['sha256']) is str and re.fullmatch('[a-f0-9]{64}',row['sha256']) and type(row['identity']) is dict, 'file pin unread')
        value=row['identity']; require(set(value)=={'dev','inode','uid','gid','mode','nlink','size','mtime','ctime','type'} and value['type']=='file','file stamp schema')
        require(type(value['dev']) is dict and set(value['dev'])=={'major','minor'},'file device')
        for one in value['dev'].values():integer(one,0,2**32-1)
        for name in ('inode','uid','gid','mode','nlink','size','mtime','ctime'):integer(value[name],0,2**64-1)
        require(value['uid']==0 and value['nlink']==1 and value['inode']>0 and value['mode']<=4095 and value['size']<=16<<20,'file metadata bounds')
    for key, path in (('exe','/sbin/netifd'),('loadedLib',libubus_path)):
        row=value[key]; require(type(row) is dict and set(row)=={'path','sha256','identity'} and row['path']==path, 'file pin schema')
        pin(row,path)
    require(value['loadedLib']['sha256'] == LIBUBUS_SHA256, 'mapped lib pin')
    require(type(value['mapRanges']) is list and 1 <= len(value['mapRanges']) <= 16, 'mapped range census')
    for row in value['mapRanges']:
        require(type(row) is dict and set(row)=={'range','permissions','offset','backingSha256'} and re.fullmatch('[a-f0-9]+-[a-f0-9]+',row['range'] or '') and row['backingSha256']==LIBUBUS_SHA256, 'actual map backing pin')
        require(type(row['permissions']) is str and re.fullmatch('[rwxps-]{4}',row['permissions']) and type(row['offset']) is str and re.fullmatch('[a-f0-9]+',row['offset']),'map grammar')
        begin,end=(int(x,16) for x in row['range'].split('-'));require(0<=begin<end<2**64,'map address bounds')
    require(len({row['range'] for row in value['mapRanges']})==len(value['mapRanges']) and any('x' in row['permissions'] for row in value['mapRanges']),'mapped executable range census')
    require(type(value['socketRows']) is list and len(value['socketRows']) == 1 and type(value['socketRows'][0]) is str, 'socket rows')
    words=value['socketRows'][0].split();require(len(words) in (7,8) and words[4]=='0001' and words[5]=='03' and words[6]==value['socketInode'],'connected UNIX stream row')
    require(type(value['runtime']) is list and len(value['runtime']) == 2 and all(type(row) is dict for row in value['runtime']) and {row.get('path') for row in value['runtime']}=={'/lib/libc.so','/lib/libgcc_s.so.1'}, 'tracer runtime census')
    for row in value['runtime']:
        pin(row,row['path'])
    mono(value['mono'])
    return value


def stable_identity(value):
    # Heap extent and kernel reference counts may change during ordinary work.
    # Retain their raw hash/row, compare the actual library and socket endpoint.
    row={key: value[key] for key in value if key not in ('mono','tracerPid','mapsSha256','socketRows')}
    words=value['socketRows'][0].split()
    row['socketEndpoint']={'type':words[4],'state':words[5],'inode':words[6]}
    return row


# Compiled explicitly by SourceStopNativeTests. This is closure evidence only,
# separate from the source replay/recording acceptance schema.
DETACHED_PROCESSES = r'''// fixed source process closure
import * as fs from 'fs';
function ticks(pid){let names=fs.lsdir('/proc');if(type(names)!='array'||length(names)>4096)die('source closing process census');if(!(''+pid in names))return null;let s=fs.readfile('/proc/'+pid+'/stat',8193);if(s==null)die('source closing stat unread');let c=rindex(s,') ');if(length(s)>8192||c<0)die('source closing stat');return split(substr(s,c+2),' ')[19];}
let e=expected;if(!e||type(e.pid)!='int'||type(e.tracerPid)!='int'||type(e.watchdogPid)!='int')die('source closure expectation');
if(ticks(e.pid)!=e.startTicks||fs.readlink('/proc/'+e.pid+'/exe')!='/sbin/netifd'||!match(fs.readfile('/proc/'+e.pid+'/status',8193)||'',/\nTracerPid:[ \t]+0\n/))die('source closing tracee');
if(ticks(e.tracerPid)==e.tracerStartTicks||ticks(e.watchdogPid)==e.watchdogStartTicks)die('source owned process still present');
printf('%J\n',{complete:true,pid:e.pid,startTicks:e.startTicks,tracerGone:true,watchdogGone:true,detached:true});
'''


def owner_source_epoch(owner):
    require(type(getattr(owner,'before',None)) is dict and type(owner.before.get('bootId')) is str and re.fullmatch(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}',owner.before['bootId']),'owner boot epoch')
    require(getattr(owner,'processes',None) is not None and 'netifd' in owner.processes,'owner netifd census missing')
    process=owner.processes['netifd'].key()
    require(type(process) is tuple and len(process)==3,'owner process key')
    integer(process[0],1,4194304)
    require(type(process[1]) is str and re.fullmatch('[1-9][0-9]{0,19}',process[1]) and type(process[2]) is str and re.fullmatch('[a-f0-9]{64}',process[2]),'owner process key unread')
    return (owner.before['bootId'],*process)


def route_record(line, selected_fd):
    """Strict completed record routing; foreign payloads never become ubus.

    Keep unknown syntax or thread/exec changes censored. Known operations on
    unrelated FD numbers do not imply loss on the selected stream.
    """
    require(type(line) is bytes and line.endswith(b'\n') and len(line)<=65536,'routing record bound')
    try:text=line[:-1].decode('ascii','strict')
    except UnicodeError as error:raise ValueError('source capture routing non-ASCII') from error
    require('...' not in text and ' resumed>' not in text,'routing incomplete record')
    hit=re.fullmatch(r'([0-9]+\.[0-9]{6}) ([a-z0-9_]+)\((.*)\)[ \t]{1,64}= (-?[0-9]+)(?: ([A-Z][A-Z0-9_]+) \([^\r\n]*\))? <[0-9]+\.[0-9]+>',text)
    require(hit is not None and hit[2] in SYSCALLS,'routing grammar/syscall')
    call=hit[2];args=producer._split(hit[3]) if hit[3] else [];returned=int(hit[4]);integer(returned,-2**63,2**63-1)
    require((returned==-1 and hit[5] is not None) or (returned>=0 and hit[5] is None),'routing return/error')
    if call in ('clone','clone3','fork','vfork','execve','execveat'):
        return 'unknown',call,None
    if call in ('socket','socketpair'):
        # New descriptors cannot replace an open selected FD. A contradictory
        # returned selected descriptor remains unknown, never adopted.
        return ('unknown' if returned==selected_fd else 'unrelated'),call,None
    fd=producer._number(args[0],maximum=1048576)
    if call=='sendmsg':return ('selected' if fd==selected_fd else 'unrelated'),call,fd
    if call=='close_range':
        require(len(args)==3,'close_range arity');last=producer._number(args[1],maximum=2**32-1)
        return ('unknown' if fd<=selected_fd<=last else 'unrelated'),call,fd
    if call in ('dup2','dup3'):
        require(len(args)==(2 if call=='dup2' else 3),'duplicate arity')
        target=producer._number(args[1],maximum=1048576)
        return ('unknown' if selected_fd in (fd,target,returned) else 'unrelated'),call,fd
    if call in ('close','dup','fcntl','connect'):
        require((call in ('close','dup') and len(args)==1) or (call=='fcntl' and len(args) in (2,3)) or (call=='connect' and len(args)==3),'lifecycle arity')
        return ('unknown' if fd==selected_fd or (call in ('dup','fcntl') and returned==selected_fd) else 'unrelated'),call,fd
    raise ValueError('source capture unclassified routing')


def replay(raw, diagnostic, status, watchdog_status, transport_stderr, *, stream, run_id, signal_status=None, owned_launcher=False, fork_diagnostic=False, selected_socket_ledger=False, capture_profile='all'):
    """Closed retained capture only. Metadata is necessary, never a live grant."""
    require(all(type(body) is bytes for body in (raw,diagnostic,status,watchdog_status,transport_stderr)), 'raw channels')
    require(len(raw)<=TRACE_CAP and len(diagnostic)<=DIAGNOSTIC_CAP and len(status)<=STATUS_CAP and len(watchdog_status)<=WATCHDOG_CAP and len(transport_stderr)<=(STATUS_PAIR_CAP if owned_launcher else TRANSPORT_CAP) and (not owned_launcher or len(status)+len(transport_stderr)<=STATUS_PAIR_CAP), 'channel byte caps')
    budget=CaptureBudget(Limits())
    if signal_status is not None:require(type(signal_status) is bytes and len(signal_status)<=SIGNAL_CAP,'signal raw cap')
    for name, data in (('trace',raw),('diagnostic',diagnostic+watchdog_status+transport_stderr+(signal_status or b'')),('fixture',status)):
        kept,refusal=budget.consume(name,data); require(refusal is None and kept==data, 'shared encoded cap')
    require(type(owned_launcher) is bool,'typed owned launcher schema')
    require(not any(budget.pending.values()) and not diagnostic and (owned_launcher or transport_stderr==b'bm-decision-command rc=0\n'), 'diagnostic/pending bytes')
    outer=source_status(status,run_id,stream['boot'],stderr=transport_stderr) if owned_launcher else None
    rows=outer['sourceRows'] if outer else [decode(line) for line in status.splitlines()]
    require(len(rows)==2 and all(type(row) is dict for row in rows) and rows[0].get('kind')=='header' and rows[1].get('kind')=='footer', 'status records')
    header,footer=rows
    watchdog=decode(watchdog_status)
    require(type(watchdog) is dict and set(watchdog)=={'directTracerReturn'} and type(watchdog['directTracerReturn']) is int,'watchdog direct child return')
    old_footer={'kind','schema','runId','mono','recordingFinished','reportedUloopExit','directTracerReturn','tracerGone','detached','forced','complete','errors'}
    new_stop='intentionalTerm' in footer
    added={'intentionalTerm','signalHelperReturn','signalReceipt','signalHelperPid','signalHelperReaped','watchdogReaped','watchdogPid','watchdogStartTicks','launchedMono'}
    require(set(header)=={'kind','schema','runId','pid','fd','startTicks','tracerPid','tracerStartTicks','mono','seconds'} and set(footer)==old_footer|(added if new_stop else set()),'status schema')
    require(type(run_id) is str and re.fullmatch('[a-f0-9]{32}',run_id),'run identity')
    require(header.get('schema')==1 and type(header.get('schema')) is int and footer.get('schema')==1 and type(footer.get('schema')) is int and header.get('runId')==footer.get('runId')==run_id, 'status run')
    require(type(header.get('seconds')) is int and 1<=header['seconds']<=9 and type(header.get('pid')) is int and header['pid']==stream['pid'] and type(header.get('fd')) is int and header['fd']==stream['fd'] and header.get('startTicks')==str(stream['start_ticks']), 'status source epoch')
    integer(header.get('tracerPid'),1,4194304)
    require(type(header.get('tracerStartTicks')) is str and re.fullmatch('[1-9][0-9]{0,19}',header['tracerStartTicks']), 'tracer epoch')
    require(footer.get('complete') is True and footer.get('tracerGone') is True and footer.get('detached') is True and footer.get('forced') is False and footer.get('errors')==[] and type(footer.get('reportedUloopExit')) is int and type(footer.get('directTracerReturn')) is int,'closed tracer')
    if new_stop:
        require(header['seconds']==7 and watchdog['directTracerReturn']==footer['directTracerReturn']==-15 and footer['reportedUloopExit']==1,'intentional TERM return')
        require(footer['intentionalTerm'] is True and type(footer['signalHelperReturn']) is int and footer['signalHelperReturn']==0,'intentional TERM helper')
        require(signal_status is not None,'intentional TERM raw receipt unread')
        receipt=decode(signal_status)
        expected=dict(schema=1,runId=run_id,pid=header['tracerPid'],startTicks=header['tracerStartTicks'],signal='TERM',**{'return':0})
        require(type(receipt) is dict and set(receipt)==set(expected) and all(type(receipt[key]) is type(value) and receipt[key]==value for key,value in expected.items()) and json.dumps(footer['signalReceipt'],sort_keys=True)==json.dumps(receipt,sort_keys=True),'intentional TERM exact raw receipt')
        integer(footer['watchdogPid'],1,4194304)
        integer(footer['signalHelperPid'],1,4194304)
        require(footer['signalHelperReaped'] is True and footer['watchdogReaped'] is True and len({header['pid'],header['tracerPid'],footer['watchdogPid'],footer['signalHelperPid']})==4,'distinct reaped source helper identities')
        require(type(footer['watchdogStartTicks']) is str and re.fullmatch('[1-9][0-9]{0,19}',footer['watchdogStartTicks']),'watchdog epoch')
        launched=mono(footer['launchedMono'])
        require(0<=mono(header['mono'])-launched<=2*10**9 and mono(footer['recordingFinished'])-launched<=10**10,'independent outer/attach bound')
    else:
        require(signal_status is None and watchdog['directTracerReturn']==footer['directTracerReturn']==0 and footer['reportedUloopExit']==0,'legacy clean-exit proof only')
    began=mono(header.get('mono'));stopped=mono(footer.get('recordingFinished'));finished=mono(footer.get('mono'))
    require(header['seconds']*10**9<=stopped-began<=10**10 and stopped<=finished<=stopped+5*10**9,'actual monotonic window')
    require(type(fork_diagnostic) is bool,'typed fork replay')
    require(type(selected_socket_ledger) is bool and (not selected_socket_ledger or fork_diagnostic),'typed selected ledger requires fork replay')
    from notify_source_fork import profile_flags
    profile_flags(capture_profile,socket_annotations=selected_socket_ledger)
    require(fork_diagnostic or capture_profile=='all','capture profile requires fork replay')
    if fork_diagnostic:
        import notify_source_fork as fork
        ledger=fork.replay(raw,root_pid=stream['pid'],root_epoch={key:stream[key] for key in ('boot','pid','start_ticks')},run_id=run_id,selected_fd=stream['fd'],capture_profile=capture_profile,**({'socket_annotations':True} if selected_socket_ledger else {}))
        return dict(collectionComplete=True,rawClosureComplete=True,sourceCandidateReplayComplete=False,
            candidateReplayCensored=True,forkDiagnostic=ledger,acceptance=False,sourceComplete=False,
            deliveryDrop=None,globalBacklog=None,peerSocketQualified=False,exclusiveWriterQualified=False,liveProfileQualified=False,
            clock='guest CLOCK_MONOTONIC',started=began/1e9,finished=stopped/1e9,seconds=header['seconds'],
            rawSha256=sha(raw),rawBytes=len(raw),encodedBytes=budget.bytes,header=header,footer=footer)
    records=[];events=[];unrelated=[];positions=[]
    for ordinal,line in enumerate(raw.splitlines(keepends=True),1):
        try:
            route,call,fd=route_record(line,stream['fd'])
            observed=dict(ordinal=ordinal,syscall=call,fd=fd,rawBytes=len(line),rawSha256=sha(line))
            if route=='selected':records.append(dict(taskPid=stream['pid'],raw=line));positions.append(ordinal)
            elif route=='unrelated':unrelated.append(observed)
            else:events.append({**observed,'error':'selected FD lifecycle or task transition; epoch unknown'})
        except (ValueError,TypeError,KeyError) as error:
            events.append(dict(ordinal=ordinal,rawSha256=sha(line),error=str(error)))
    candidates=source_iov_candidates(records,stream=stream)
    for candidate in candidates['candidates']:
        # Parser ordinal counts sendmsg attempts; retain original trace order
        # separately when lifecycle records are interspersed.
        candidate['traceOrdinal']=positions[candidate['ordinal']-1]
    clean=not events and candidates['complete'] is True
    return dict(collectionComplete=True if new_stop else clean,rawClosureComplete=True,sourceCandidateReplayComplete=clean,
        candidateReplayCensored=not clean,lifecycleOrUnknownRecords=events,unrelatedRecords=unrelated,
        acceptance=False,sourceComplete=False,deliveryDrop=None,globalBacklog=None,
        peerSocketQualified=False,exclusiveWriterQualified=False,liveProfileQualified=False,
        clock='guest CLOCK_MONOTONIC',started=began/1e9,finished=stopped/1e9,seconds=header['seconds'],
        rawSha256=sha(raw),rawBytes=len(raw),encodedBytes=budget.bytes,header=header,footer=footer,candidates=candidates)


class SourceCapture:
    """Owner-compatible prepare/arm/before_up/finish/close, one use only."""
    def __init__(self, owner, tracer_path, *, pid, fd, libubus_path, seconds=7, fork_diagnostic=False, selected_socket_ledger=False):
        self.owner=owner;self.pid=integer(pid,1,4194304);self.fd=integer(fd,0,1048576);self.seconds=integer(seconds,7,7)
        context=actor.owner_target(owner)
        require((owner.vm.hostname,owner.vm.profile.get('host'),owner.vm.profile.get('port'))==context.key()[:3] and type(owner.vm.profile.get('port')) is int,'isolated target')
        require(type(libubus_path) is str and re.fullmatch(r'/(lib|usr/lib)/libubus[A-Za-z0-9_.-]*\.so[A-Za-z0-9_.-]*',libubus_path),'lib path')
        require(re.fullmatch(r'/tmp/bm-rig-transition-[0-9]+',owner.vm.remote or ''),'private owner kit')
        self.owner_epoch=owner_source_epoch(owner);require(self.owner_epoch[1]==pid,'caller PID differs from actor owner')
        require(type(fork_diagnostic) is bool,'typed fork diagnostic');self.fork_diagnostic=fork_diagnostic
        require(type(selected_socket_ledger) is bool and (not selected_socket_ledger or fork_diagnostic),'selected ledger requires explicit fork profile');self.selected_socket_ledger=selected_socket_ledger
        self.capture_profile='all'
        self.lib=libubus_path;self.binary=verified_binary(tracer_path);self.binary_body,self.binary_pin=read_file(self.binary,32<<20)
        require(self.binary_pin['sha256']==BINARY_SHA256,'exact retained tracer hash')
        self.source_pin=read_file(__file__,1<<20)[1];self.remote=owner.vm.remote+'-source-witness'
        import uuid
        self.run=uuid.uuid4().hex;self.child=None;self.created=False;self.attempted=False;self.arm_attempted=False;self.prepared=False;self.closed=False;self.finished=False;self.header=None;self.before=None;self.staged=None;self.directory=None;self.final_metadata=None
        self.status=owner.vm.out/'source-status.stdout';self.stderr=owner.vm.out/'source-status.stderr'
        self.row=dict(complete=False,collectionComplete=False,acceptance=False,sourceComplete=False,deliveryDrop=None,globalBacklog=None,
            diagnostic=True,readOnly=False,tracingAttempted=False,tracingAttached=False,tracedLatencyPerformanceAcceptance=False,
            binary=self.binary_pin,module=self.source_pin,runId=self.run,profile={'fullByteFlags':['-qq','-I','1','-ttt','-T','-s','65536','-xx','-v'],'syscalls':list(SYSCALLS),'traceFdFilter':False},
            liveProfileQualified=False,peerSocketQualified=False,exclusiveWriterQualified=False,cleanup={'complete':False})
        actor.stamp_target(self.row,owner)
        owner.row['sourceCapture']=self.row;owner.vm.save()
        if self.fork_diagnostic:
            import notify_source_fork as fork
            self.fork_pin=read_file(fork.__file__,1<<20)[1]
            self.row.update(forkDiagnosticRequested=True,forkModule=self.fork_pin,
                profile={'fullByteFlags':list(fork.PROFILE),'syscalls':'all','traceFdFilter':False},
                descriptorHistoryQualified=False,finiteDescendantNoninterferenceQualified=False)
            self.save()
        if self.selected_socket_ledger:
            import notify_selected_socket as selected
            self.capture_profile=selected.CAPTURE_PROFILE
            self.selected_pin=read_file(selected.__file__,1<<20)[1]
            self.row.update(selectedSocketLedgerRequested=True,selectedSocketModule=self.selected_pin,
                profile={'fullByteFlags':list(selected.fork.profile_flags(self.capture_profile,socket_annotations=True)),'syscalls':self.capture_profile,'traceFdFilter':False},captureProfile=self.capture_profile,holderFences=[],selectedSocketLedgerQualified=False)
            self.save()

    def demote_selected_ledger(self,error):
        """A parsed finite ledger cannot survive a failed publication boundary."""
        if not getattr(self,'selected_socket_ledger',False):return
        self.row['selectedSocketLedgerQualified']=False
        self.row['selectedSocketLedgerError']=type(error).__name__+': '+str(error)
        ledger=self.row.get('selectedSocketLedger')
        if type(ledger) is dict:
            ledger.update(selectedSocketLedgerQualified=False,qualifiedLedgerAvailable=False,censored=True)

    def save(self):
        try:self.owner.vm.save()
        except (Exception,KeyboardInterrupt) as error:
            self.demote_selected_ledger(error)
            self.row.update(complete=False,collectionComplete=False,publicationError=str(error))
            try:self.owner.vm.save()
            except (Exception,KeyboardInterrupt) as secondary:error.add_note('source failed-publication retry: '+str(secondary))
            raise

    def local_guard(self):
        require(owner_source_epoch(self.owner)==self.owner_epoch,'actor owner source epoch drift')
        require(read_file(self.binary,32<<20)[1]==self.binary_pin and read_file(__file__,1<<20)[1]==self.source_pin,'local source/tracer drift')
        if getattr(self,'fork_diagnostic',False):
            import notify_source_fork as fork
            require(read_file(fork.__file__,1<<20)[1]==self.fork_pin,'fork parser source drift')
        if getattr(self,'selected_socket_ledger',False):
            import notify_selected_socket as selected
            require(read_file(selected.__file__,1<<20)[1]==self.selected_pin,'selected socket parser source drift')
            expected_profile=getattr(self,'capture_profile','all')
            require(expected_profile==selected.CAPTURE_PROFILE and self.row.get('captureProfile')==expected_profile and self.row.get('profile')==dict(fullByteFlags=list(selected.fork.profile_flags(expected_profile,socket_annotations=True)),syscalls=expected_profile,traceFdFilter=False),'selected capture profile drift')

    def guard(self):
        try:
            self.owner.guard();self.local_guard()
        except (Exception,KeyboardInterrupt) as error:
            self.demote_selected_ledger(error);raise

    def supervisor_body(self):
        return fork_supervisor(selected_socket_ledger=getattr(self,'selected_socket_ledger',False),capture_profile=getattr(self,'capture_profile','all')) if getattr(self,'fork_diagnostic',False) else SUPERVISOR


    def holder_watchdog_context(self,label):
        """Issue only from the actual prepare/finish wrapper and shared lease."""
        from notify_ordinary_owner import OrdinaryOwner
        from notify_ordinary_receivers import ReceiverCollector,ReceiverLifecycle
        from notify_ordinary_capture import OrdinaryCapture
        from notify_p2_capture import OrdinaryP2Capture,watchdog_descriptor
        outer=getattr(self.owner,'collector',None)
        if outer is None or type(outer) in (OrdinaryCapture,OrdinaryP2Capture):
            require(getattr(self,'holder_context',None)is None,'holders bound receiver context disappeared')
            return None
        require(type(outer)is ReceiverCollector and type(outer.inner)is OrdinaryP2Capture and
            type(outer.inner.inner)is OrdinaryCapture and outer.inner.inner.source is self and
            outer.owner is self.owner and outer.inner.owner is self.owner and outer.inner.inner.owner is self.owner,
            'holders exact receiver/P2/source prepare chain')
        inner=outer.inner.inner;p2=outer.inner;lifecycle=outer.lifecycle
        require(type(self.owner)is OrdinaryOwner and type(lifecycle)is ReceiverLifecycle and lifecycle.collector is outer and
            type(lifecycle.io)is OrdinaryOwner and lifecycle.parent is self.owner.vm and lifecycle.io.lease is self.owner.lease and
            lifecycle.vm.profile==self.owner.vm.profile and lifecycle.vm.remote==self.owner.vm.remote and
            lifecycle.remote==self.owner.vm.remote+'-receiver-witness' and lifecycle.owner==lifecycle.io.run_id and
            lifecycle.boot==self.owner.before['bootId']==self.before['bootId'] and lifecycle.applied is True and
            lifecycle.armed is True and lifecycle.staging_complete is True and lifecycle.actor_started is True,
            'holders exact receiver lifecycle/lease/boot')
        require(label in ('opening','closing') and all(x.attempted is True and x.closed is False for x in (outer,p2,inner)) and
            self.closed is False and p2.created is True and p2.staged is not None,'holders active exact prepare chain')
        if label=='opening':
            require(self.attempted is False and self.prepared is False and all(x.prepared is False and x.finished is False for x in (outer,p2,inner)),
                'holders opening precedes source staging and collector preparation')
        else:require(self.prepared is True and self.finished is True and all(x.prepared is True and x.finished is True for x in (outer,p2,inner)),
            'holders closing uses actual full finish chain')
        wd=lifecycle.report.get('watchdog',{})
        require(wd.get('armed')is True and wd.get('stopped')is False and type(wd.get('seconds'))is int and wd['seconds']==1800 and
            type(wd.get('ack'))is str and re.fullmatch(r'[1-9][0-9]* [0-9]+',wd['ack']),'holders issued watchdog ACK')
        pid,start=wd['ack'].split(' ')
        value=dict(remote=lifecycle.remote,owner=lifecycle.owner,bootId=lifecycle.boot,directory=lifecycle.directory,
            ownerPin=lifecycle.staged_pins['owner'],scriptPin=lifecycle.staged_pins['watchdog.sh'],script=lifecycle.parts['watchdog.sh'],pid=int(pid),startTicks=start)
        value=json.loads(json.dumps(value));watchdog_descriptor(value)
        require(lifecycle.script_pins['watchdog.sh']==value['scriptPin']['sha256'],'holders original staged watchdog script')
        if getattr(self,'holder_context',None)is not None:require(value==self.holder_context,'holders watchdog context drift')
        self.holder_context=value;self.row['holderWatchdogContext']=value
        return value

    def holder_census(self,label):
        import notify_selected_socket as selected
        context=self.holder_watchdog_context(label);program=selected.holder_program(context)
        raw=self.command('holders-'+label,['/usr/bin/ucode','--','-',str(self.pid),self.before['startTicks'],self.before['socketInode']],program.encode(),cap=selected.holder_output_cap(context))
        value=selected.holder_value(raw,boot=self.before['bootId'],pid=self.pid,start_ticks=self.before['startTicks'],socket_inode=self.before['socketInode'],watchdog_context=context)
        path=self.owner.vm.out/('source-holders-'+str(len(self.row['holderFences']))+'-'+label+'.json')
        with path.open('xb') as output:require(output.write(raw)==len(raw),'holder local write');output.flush();os.fsync(output.fileno())
        pin=read_file(path,selected.holder_output_cap(context))[1]
        self.row['holderFences'].append(dict(label=label,raw=pin,value=value,programSha256=sha(program.encode())))
        self.save();return raw

    def command(self,label,argv,data=b'',cap=131072):
        try:
            self.local_guard()
            # OrdinaryOwner.command supplies uncached full opening/closing guards.
            value=self.owner.command('source-'+label,argv,data,cap=cap,seconds=25)
            self.local_guard();return value
        except (Exception,KeyboardInterrupt) as error:
            self.demote_selected_ledger(error);raise

    def census(self,label,tracer=0):
        row=census_value(self.command(label,['/usr/bin/ucode','--','-',actor.owner_target(self.owner).name,str(self.pid),str(self.fd),self.lib,LIBUBUS_SHA256,str(tracer)],CENSUS.encode()),pid=self.pid,fd=self.fd,libubus_path=self.lib,tracer_pid=tracer,target_context=actor.owner_target(self.owner))
        require((row['bootId'],row['pid'],row['startTicks'],row['exe']['sha256'])==self.owner_epoch,'source differs from actor owner epoch')
        if self.before is not None:require(stable_identity(row)==stable_identity(self.before),'current source census drift')
        return row

    def runtime_census(self,label):
        script,pin=read_file(launcher.SCRIPT,16384);module=read_file(launcher.__file__,65536)[1];demux=read_file(launcher.signal.__file__,65536)[1]
        if hasattr(self,'launcher_pin'):
            require(pin==self.launcher_pin and module==self.launcher_module_pin and demux==self.launcher_demux_pin,'consumed launcher changed')
        else:
            self.launcher_pin=pin;self.launcher_module_pin=module;self.launcher_demux_pin=demux
            self.owner.evidence_pins=[*getattr(self.owner,'evidence_pins',[]),pin,module,demux]
        raw=self.command(label,['/usr/bin/ucode','--','-',self.run,'inventory'],script,cap=65536)
        value=launcher.runtime_value(raw,self.run,self.before['bootId'])
        if hasattr(self,'runtime_before'):require(value==self.runtime_before,'current launcher runtime backing drift')
        self.row[label]=value;self.save();return value

    def prepare(self):
        require(not self.attempted,'prepare reused');self.before=self.census('before');self.row['before']=self.before
        self.runtime_before=self.runtime_census('runtimeBefore')
        if getattr(self,'selected_socket_ledger',False):self.holders_opening_raw=self.holder_census('opening')
        self.attempted=True
        self.command('mkdir',['/bin/sh','-c','set -eu; umask 077; mkdir '+self.remote]);self.created=True
        code="import * as fs from 'fs';let s=fs.lstat(ARGV[0]),n=fs.lsdir(ARGV[0]);if(!s||s.type!='directory'||s.uid!==0||s.mode!==448||type(n)!='array'||length(n))die('source fresh empty directory');printf('%J\\n',{dev:s.dev,inode:s.inode,uid:s.uid,gid:s.gid,mode:s.mode});"
        self.directory=decode(self.command('empty-directory',['/usr/bin/ucode','--','-',self.remote],code.encode()))
        require(type(self.directory) is dict and set(self.directory)=={'dev','inode','uid','gid','mode'} and self.directory['uid']==0 and type(self.directory['uid']) is int and self.directory['mode']==448 and type(self.directory['mode']) is int,'empty directory ownership')
        self.row['directory']=self.directory;self.save()
        files={'strace':self.binary_body,'census.uc':CENSUS.encode(),'supervisor.uc':self.supervisor_body().encode(),'signal.uc':SIGNAL_HELPER.encode()}
        for name,body in files.items():
            path=self.remote+'/'+name
            self.command('stage-'+name,['/bin/sh','-c','set -eu; test ! -e '+path+'; test ! -L '+path+'; umask 077; : > '+path])
            for offset in range(0,len(body),524288):self.command('append-'+name,['/bin/sh','-c','cat >> '+path],body[offset:offset+524288])
            self.command('mode-'+name,['/bin/chmod','700' if name=='strace' else '600',path])
        self.staged=self.metadata('staged');self.row['staged']=self.staged;self.save()
        # Actual guest compiler/import availability must succeed before ptrace.
        for name in ('census.uc','supervisor.uc','signal.uc'):
            self.command('compile-'+name,['/usr/bin/ucode','-c','-o','/dev/null',self.remote+'/'+name])
        self.prepare_launch()
        self.prepared=True;self.guard();self.save()

    def prepare_launch(self):
        """Build the fixed launch bytes before any finite monitor is armed.

        This is not a guest observation. arm() still reads the current source
        epoch and complete staged kit, and rereads every consumed launcher pin.
        """
        require(self.child is None and not self.closed and not hasattr(self,'prepared_launch'),
            'launch preparation reused or already active')
        began=time.monotonic()
        args=[self.remote,str(self.pid),str(self.fd),self.run,str(self.seconds),self.before['startTicks']]
        script,pin=read_file(launcher.SCRIPT,16384);module=read_file(launcher.__file__,65536)[1];demux=read_file(launcher.signal.__file__,65536)[1]
        require(pin==self.launcher_pin and module==self.launcher_module_pin and demux==self.launcher_demux_pin,
            'prepared launcher changed during preparation')
        flags=(getattr(self,'fork_diagnostic',False),getattr(self,'selected_socket_ledger',False),getattr(self,'capture_profile','all'))
        command,body=(source_launch(self.run,args,script,fork_diagnostic=True,capture_profile=flags[2],**({'selected_socket_ledger':True} if flags[1] else {})) if flags[0] else source_launch(self.run,args,script))
        self.prepared_launch=(tuple(args),flags,command,body,sha(body))
        self.row['launchPreparation']=dict(clock='host CLOCK_MONOTONIC',began=began,finished=time.monotonic(),
            guestObservation=False,inputBytes=len(body),inputSha256=self.prepared_launch[4])
        self.row['ownedLauncher']=dict(command=command,inputBytes=len(body),inputSha256=self.prepared_launch[4],script=self.launcher_pin,module=self.launcher_module_pin,demuxModule=self.launcher_demux_pin,
            ownedDeadlineSeconds=17,remoteEnvelopeSeconds=18,localEnvelopeSeconds=20,remoteSystemReturnsDeclared=False)

    def arm_mark(self,stage):
        timing=self.row['armTiming']
        require(len(timing['milestones'])<8,'arm milestone cap')
        timing['milestones'].append(dict(stage=stage,mono=time.monotonic()))

    def metadata(self,label):
        code=r'''import * as fs from 'fs';let d=ARGV[0],names=sort(fs.lsdir(d)||[]),s=fs.lstat(d);if(!s||s.type!='directory'||s.uid!==0||s.mode!==448||sprintf('%J',names)!=sprintf('%J',json(ARGV[1])))die('source kit names');function stamp(x){return {dev:x.dev,inode:x.inode,uid:x.uid,gid:x.gid,mode:x.mode};}let rows=[];for(let n in names){let p=d+'/'+n,x=fs.lstat(p);if(!x||x.type!='file'||x.uid!==0||x.nlink!==1||x.size>33554432)die('source file');let f=fs.popen('/usr/bin/sha256sum '+p,'r'),v=f?f.read(512):null,e=f?f.read(1):null,rc=f?f.close():-1;if(e||rc!==0||!match(v||'',/^[a-f0-9]{64}  /))die('source hash');push(rows,{name:n,bytes:x.size,sha256:substr(v,0,64),identity:stamp(x)});}printf('%J\n',{directory:stamp(s),files:rows});'''
        names=['census.uc','strace','supervisor.uc','signal.uc']+(['diagnostic','trace','watchdog-status','signal-status'] if self.child is not None else [])
        row=decode(self.command(label,['/usr/bin/ucode','--','-',self.remote,json.dumps(sorted(names))],code.encode()))
        require(type(row) is dict and set(row)=={'directory','files'} and type(row['files']) is list,'kit metadata')
        require(row['directory']==self.directory,'created directory ownership drift')
        expected={'strace':self.binary_body,'census.uc':CENSUS.encode(),'supervisor.uc':self.supervisor_body().encode(),'signal.uc':SIGNAL_HELPER.encode()}
        for name,body in expected.items():
            found=[r for r in row['files'] if r.get('name')==name];require(len(found)==1 and found[0]['sha256']==sha(body) and found[0]['bytes']==len(body),'staged source pin')
        if self.staged is not None:
            require(row['directory']==self.staged['directory'],'kit directory replaced')
            for old in self.staged['files']:require(old in row['files'],'kit fixed file identity changed')
        return row

    def arm(self):
        require(self.prepared and self.child is None and not self.closed and hasattr(self,'prepared_launch'),'unprepared/reused arm')
        self.row['armTiming']=dict(clock='host CLOCK_MONOTONIC',sourceSeconds=self.seconds,milestones=[])
        self.arm_mark('entered')
        self.census('pre-arm');self.arm_mark('preattach-census-verified')
        self.metadata('pre-arm-kit');self.arm_mark('preattach-kit-verified')
        args=[self.remote,str(self.pid),str(self.fd),self.run,str(self.seconds),self.before['startTicks']]
        script,pin=read_file(launcher.SCRIPT,16384);module=read_file(launcher.__file__,65536)[1];demux=read_file(launcher.signal.__file__,65536)[1]
        require(pin==self.launcher_pin and module==self.launcher_module_pin and demux==self.launcher_demux_pin,'prepared launcher changed before arm')
        prepared_args,flags,command,body,digest=self.prepared_launch
        descriptor=dict(command=command,inputBytes=len(body),inputSha256=digest,script=pin,module=module,demuxModule=demux,
            ownedDeadlineSeconds=17,remoteEnvelopeSeconds=18,localEnvelopeSeconds=20,remoteSystemReturnsDeclared=False)
        require(tuple(args)==prepared_args and flags==(getattr(self,'fork_diagnostic',False),getattr(self,'selected_socket_ledger',False),getattr(self,'capture_profile','all'))
            and type(command) is str and type(body) is bytes and sha(body)==digest
            and self.row['ownedLauncher']==descriptor,'prepared launch vector/body drift')
        self.arm_mark('prepared-launch-verified')
        self.began=time.monotonic()
        self.arm_attempted=True
        self.row['tracingAttempted']=True;self.save()
        with self.status.open('xb') as output,self.stderr.open('xb') as errors:
            self.child=subprocess.Popen([sys.executable,'-B','-c',LIMITED_EXEC,str(STATUS_PAIR_CAP),*self.owner.vm.ssh,command],stdin=subprocess.PIPE,stdout=output,stderr=errors,start_new_session=True)
            require(self.child.stdin.write(body)==len(body),'source launcher stdin short write');self.child.stdin.close()
        self.arm_mark('launch-dispatched')
        self.row['localChildPid']=self.child.pid;self.save()
        while time.monotonic()<self.began+3:
            with self.status.open('rb') as output:raw=output.read(STATUS_CAP+1)
            with self.stderr.open('rb') as errors:transport=errors.read(STATUS_PAIR_CAP+1)
            require(len(raw)<=STATUS_CAP and len(transport)<=STATUS_PAIR_CAP and len(raw)+len(transport)<=STATUS_PAIR_CAP,'live source status shared cap')
            end=raw.rfind(b'\n');prefix=raw[:end+1];error_prefix=transport[:transport.rfind(b'\n')+1]
            proof=source_status(prefix,self.run,self.before['bootId'],stderr=error_prefix,prefix=True) if prefix else None
            if proof:
                self.arm_mark('status-prefix-visible')
                self.row['launcherPrefix']=proof
                prefix_pins={}
                for name,data in (('stdout',prefix),('stderr',error_prefix)):
                    path=self.owner.vm.out/('source-status.'+name+'.prefix')
                    with path.open('xb') as saved:
                        require(saved.write(data)==len(data),'source prefix short write');saved.flush();os.fsync(saved.fileno())
                    kept,prefix_pins[name]=read_file(path,STATUS_PAIR_CAP)
                    require(kept==data,'source prefix retention')
                self.row['launcherPrefixPins']=prefix_pins
                self.owner.evidence_pins=[*self.owner.evidence_pins,*prefix_pins.values()]
                header=proof['sourceHeader'];require(type(header) is dict and header.get('kind')=='header' and header.get('runId')==self.run and type(header.get('tracerPid')) is int,'ready header')
                require(type(header.get('pid')) is int and header['pid']==self.pid and type(header.get('fd')) is int and header['fd']==self.fd and header.get('startTicks')==self.before['startTicks'] and type(header.get('seconds')) is int and header['seconds']==self.seconds,'ready source/window')
                mono(header.get('mono'));self.header=header;self.row['ready']=self.census('ready',header['tracerPid']);self.arm_mark('ready-census-verified')
                self.row['tracingAttached']=True;self.before_up();self.arm_mark('before-up-verified');self.save();return
            if self.child.poll() is not None:break
            time.sleep(.01)
        raise TimeoutError('source tracer not armed; no selected fixture up permitted')

    def before_up(self):
        self.guard();require(self.header is not None and self.child.poll() is None and time.monotonic()<self.began+self.seconds,'source recording no longer active')
        self.census('before-up',self.header['tracerPid'])
        require(self.child.poll() is None and time.monotonic()<self.began+self.seconds,'source window ended during pre-up census')

    def retrieve(self,name,cap):
        """Closed file transfer in <=1MiB commands, with unchanged guest pins."""
        require(name in ('trace','diagnostic','watchdog-status','signal-status'),'fixed raw name')
        code=r'''import * as fs from 'fs';let p=ARGV[0],s=fs.lstat(p),n=int(ARGV[1]);if(!s||s.type!='file'||s.uid!==0||s.nlink!==1||s.size>n)die('source raw cap/type');let f=fs.popen('/usr/bin/sha256sum '+p,'r'),v=f?f.read(512):null,e=f?f.read(1):null,rc=f?f.close():-1;if(e||rc!==0||!match(v||'',/^[a-f0-9]{64}  /))die('source raw hash');printf('%J\n',{bytes:s.size,sha256:substr(v,0,64),inode:s.inode,dev:s.dev,mtime:s.mtime,ctime:s.ctime});'''
        meta=decode(self.command('raw-pin-'+name,['/usr/bin/ucode','--','-',self.remote+'/'+name,str(cap)],code.encode(),cap=4096))
        require(type(meta) is dict and set(meta)=={'bytes','sha256','inode','dev','mtime','ctime'},'raw metadata schema')
        integer(meta['bytes'],0,cap);require(type(meta['sha256']) is str and re.fullmatch('[a-f0-9]{64}',meta['sha256']),'raw metadata pin')
        chunk=r'''import * as fs from 'fs';let p=ARGV[0],m=json(ARGV[1]),o=int(ARGV[2]),n=int(ARGV[3]);function check(){let s=fs.lstat(p);if(!s||s.type!='file'||s.uid!==0||s.nlink!==1||s.size!==m.bytes||s.inode!==m.inode||sprintf('%J',s.dev)!=sprintf('%J',m.dev)||s.mtime!==m.mtime||s.ctime!==m.ctime)die('source raw identity drift');let f=fs.popen('/usr/bin/sha256sum '+p,'r'),v=f?f.read(512):null,e=f?f.read(1):null,rc=f?f.close():-1;if(e||rc!==0||substr(v||'',0,64)!=m.sha256)die('source raw hash drift');}check();let v=fs.readfile(p,m.bytes+1);if(type(v)!='string'||length(v)!=m.bytes||o<0||n<1||n>1048576||o+n>m.bytes)die('source raw chunk');check();printf('%s',substr(v,o,n));'''
        path=self.owner.vm.out/('source-'+name+'.raw')
        with path.open('xb') as file:
            for offset in range(0,meta['bytes'],1048576):
                count=min(1048576,meta['bytes']-offset)
                body=self.command('raw-chunk-'+name,['/usr/bin/ucode','--','-',self.remote+'/'+name,json.dumps(meta,separators=(',',':')),str(offset),str(count)],chunk.encode(),cap=count)
                require(len(body)==count,'raw chunk byte count');require(file.write(body)==count,'local raw short write')
            file.flush();os.fsync(file.fileno())
        body,pin=read_file(path,cap)
        require(pin['bytes']==meta['bytes'] and pin['sha256']==meta['sha256'],'local/guest raw transfer pin')
        return body,pin

    def finish(self):
        if self.finished:
            require(self.row.get('complete') is True,'previous capture failed');return self.row
        self.finished=True
        primary=None
        try:
            require(self.child is not None,'capture never armed')
            failures=[]
            try:self.child.wait(timeout=max(.01,self.began+20-time.monotonic()))
            except Exception as error:failures.append('collector wait: '+type(error).__name__+': '+str(error))
            # Attempt every raw channel, even if status or exit is already bad.
            bodies={};pins={}
            for name,path,cap in (('status',self.status,STATUS_CAP),('transportStderr',self.stderr,STATUS_PAIR_CAP)):
                try:bodies[name],pins[name]=read_file(path,cap)
                except (Exception,KeyboardInterrupt) as error:failures.append(str(error))
            for name,cap in (('trace',TRACE_CAP),('diagnostic',DIAGNOSTIC_CAP),('watchdog-status',WATCHDOG_CAP),('signal-status',SIGNAL_CAP)):
                try:
                    bodies[name],pins[name]=self.retrieve(name,cap)
                except (Exception,KeyboardInterrupt) as error:failures.append(name+': '+str(error))
            self.row['rawPins']=pins;self.row['captureErrors']=failures;self.save();require(not failures,'raw retention: '+'; '.join(failures))
            after=self.census('after');self.row['after']=after
            current=self.metadata('raw-closing-kit')
            for name in ('trace','diagnostic','watchdog-status','signal-status'):
                found=[r for r in current['files'] if r['name']==name]
                require(len(found)==1 and found[0]['sha256']==pins[name]['sha256'] and found[0]['bytes']==pins[name]['bytes'],'retained/guest raw pin differs')
            self.final_metadata=current;self.row['rawClosingMetadata']=current
            self.row['rawRetentionComplete']=True
            outer=source_status(bodies['status'],self.run,self.before['bootId'],stderr=bodies['transportStderr'])
            self.verify_prefixes(bodies['status'],bodies['transportStderr']);self.row['launcherClosure']=outer
            self.process_closure(bodies['status'],bodies['transportStderr'])
            require(self.child.returncode==0,'transport child exit')
            stream=dict(boot=self.before['bootId'],pid=self.pid,start_ticks=int(self.before['startTicks']),fd_table_generation=1,fd=self.fd,socket_inode=int(self.before['socketInode']),socket_epoch=1,direction='write')
            proof=replay(bodies['trace'],bodies['diagnostic'],bodies['status'],bodies['watchdog-status'],bodies['transportStderr'],stream=stream,run_id=self.run,signal_status=bodies['signal-status'],owned_launcher=True,
                **({'fork_diagnostic':True} if getattr(self,'fork_diagnostic',False) else {}),
                **({'selected_socket_ledger':True,'capture_profile':getattr(self,'capture_profile','all')} if getattr(self,'selected_socket_ledger',False) else {}))
            self.row.update(proof);self.row['streamEpochsAreDeclarations']=True;self.row['complete']=proof['collectionComplete']
            if getattr(self,'selected_socket_ledger',False):
                import notify_selected_socket as selected
                closing=self.holder_census('closing')
                for fence in self.row['holderFences']:require(read_file(fence['raw']['path'],selected.holder_output_cap(getattr(self,'holder_context',None)))[1]==fence['raw'],'retained holder fence drift')
                require(sum(len(v) for v in bodies.values())+sum(f['raw']['bytes'] for f in self.row['holderFences'])<=MAX_BYTES,'shared raw cap including holder fences')
                self.row['selectedSocketLedger']=selected.replay(bodies['trace'],root_pid=self.pid,
                    root_epoch=dict(boot=self.before['bootId'],pid=self.pid,start_ticks=int(self.before['startTicks'])),run_id=self.run,
                    selected_fd=self.fd,socket_inode=int(self.before['socketInode']),opening_raw=self.holders_opening_raw,closing_raw=closing,
                    interval=[proof['header']['mono'],proof['footer']['recordingFinished']],watchdog_context=getattr(self,'holder_context',None),capture_profile=getattr(self,'capture_profile','all'))
                self.row['selectedSocketLedgerQualified']=self.row['selectedSocketLedger']['selectedSocketLedgerQualified']
            return self.row
        except (Exception,KeyboardInterrupt) as error:
            self.demote_selected_ledger(error)
            primary=error;self.row.update(complete=False,collectionComplete=False,error=type(error).__name__+': '+str(error));raise
        finally:
            try:self.close()
            except (Exception,KeyboardInterrupt) as error:
                self.demote_selected_ledger(error)
                self.row.update(complete=False,collectionComplete=False,cleanupError=str(error))
                if primary is None:raise
                primary.add_note('source close: '+str(error))
            self.save()

    def verify_prefixes(self,status,stderr):
        pins=self.row.get('launcherPrefixPins')
        require(type(pins) is dict and set(pins)=={'stdout','stderr'},'both launcher prefix pins required')
        for name,body in (('stdout',status),('stderr',stderr)):
            prefix,pin=read_file(pins[name]['path'],STATUS_PAIR_CAP)
            require(pin==pins[name] and body.startswith(prefix) and self.row['launcherPrefix'][('rawSha256' if name=='stdout' else 'stderrSha256')]==pin['sha256'],'retained launcher prefix changed')

    def process_closure(self,status,transport_stderr=None):
        """Current process disappearance is cleanup evidence, never replay green."""
        if status.startswith(b'bm-owned-start '):
            if transport_stderr is None:transport_stderr=read_file(self.stderr,STATUS_PAIR_CAP)[0]
            outer=source_status(status,self.run,self.before['bootId'],stderr=transport_stderr);self.row['launcherClosure']=outer
            self.verify_prefixes(status,transport_stderr)
            require(hasattr(self,'runtime_before'),'opening launcher runtime unread')
            self.runtime_census('runtimeAfter')
            closed=self.command('launcher-process-closure',['/usr/bin/ucode','--','-'],launcher.closure_body(self.run,outer['pidEpochs']),cap=16384)
            launcher.decode_closure(closed,self.run,outer['pidEpochs']);rows=outer['sourceRows']
        else:rows=[decode(line) for line in status.splitlines()]
        require(len(rows)==2 and type(rows[0]) is dict and type(rows[1]) is dict,'closure status records')
        header,footer=rows
        require(header.get('kind')=='header' and footer.get('kind')=='footer' and header.get('runId')==footer.get('runId')==self.run,'closure run identity')
        require((header.get('pid'),header.get('fd'),header.get('startTicks'))==(self.pid,self.fd,self.before['startTicks']),'closure selected source')
        integer(header.get('tracerPid'),1,4194304);integer(footer.get('watchdogPid'),1,4194304)
        integer(footer.get('signalHelperPid'),1,4194304)
        require(footer.get('signalHelperReaped') is True and footer.get('watchdogReaped') is True,'owned children reaping unread')
        for value in (header.get('tracerStartTicks'),footer.get('watchdogStartTicks')):
            require(type(value) is str and re.fullmatch('[1-9][0-9]{0,19}',value),'closure known process start')
        require(header['tracerPid']!=footer['watchdogPid'] and footer.get('tracerGone') is True and footer.get('detached') is True,'closure footer detached')
        expected={key:header[key] for key in ('pid','startTicks','tracerPid','tracerStartTicks')}
        expected.update({key:footer[key] for key in ('watchdogPid','watchdogStartTicks')})
        code='let expected='+json.dumps(expected,separators=(',',':'))+';\n'+DETACHED_PROCESSES
        proof=decode(self.command('detached-processes',['/usr/bin/ucode','--','-'],code.encode(),cap=16384))
        expected_proof=dict(complete=True,pid=self.pid,startTicks=self.before['startTicks'],tracerGone=True,watchdogGone=True,detached=True)
        require(type(proof) is dict and set(proof)==set(expected_proof) and all(type(proof[key]) is type(value) and proof[key]==value for key,value in expected_proof.items()),'fresh source process closure')
        self.row['processClosure']=proof;self.row['processClosureComplete']=True;self.save()
        return proof

    def close(self):
        if self.closed:
            require(self.row['cleanup'].get('complete') is True,'prior closure failed');return
        self.closed=True;failures=[]
        if self.arm_attempted and self.child is None:failures.append('launch completion unread; kit retained')
        if self.child is not None:
            try:
                # Wait for the independent bounded guest supervisor first;
                # cutting transport never substitutes for remote detach proof.
                if self.child.poll() is None:self.child.wait(timeout=max(.01,self.began+20-time.monotonic()))
            except (Exception,KeyboardInterrupt) as error:
                failures.append('guest closure unread: '+str(error))
                if self.child.poll() is None:os.killpg(self.child.pid,signal.SIGKILL)
            finally:
                try:self.child.wait(timeout=3)
                except (Exception,KeyboardInterrupt) as error:failures.append('local child: '+str(error))
            try:self.row['closing']=self.census('closing')
            except (Exception,KeyboardInterrupt) as error:failures.append('remote detach/source: '+str(error))
            # Cleanup is independent of recording/decoder acceptance. Every
            # raw channel and actual process disappearance must still qualify.
            if not (self.row.get('rawRetentionComplete') is True and self.row.get('processClosureComplete') is True):
                failures.append('retention/process closure incomplete; kit retained')
            else:
                try:
                    require(set(self.row.get('rawPins',{}))=={'status','transportStderr','trace','diagnostic','watchdog-status','signal-status'},'all retained source channels required')
                    for name,pin in self.row['rawPins'].items():require(read_file(pin['path'],MAX_BYTES)[1]==pin,'retained raw drift before cleanup '+name)
                    if getattr(self,'selected_socket_ledger',False):
                        import notify_selected_socket as selected
                        for fence in self.row['holderFences']:require(read_file(fence['raw']['path'],selected.holder_output_cap(getattr(self,'holder_context',None)))[1]==fence['raw'],'retained holder drift before cleanup')
                    self.owner.check('source-cleanup-five-epochs')
                    self.process_closure(read_file(self.status,STATUS_CAP)[0])
                except (Exception,KeyboardInterrupt) as error:failures.append('cleanup evidence: '+str(error))
        if self.attempted and not self.created:failures.append('mkdir completion unread; directory retained')
        if self.created and not failures:
            try:
                require(self.staged is not None,'partial staging; kit retained')
                current=self.metadata('cleanup-kit')
                if self.final_metadata is not None:require(current==self.final_metadata,'raw or kit drift after retention')
                code=r'''import * as fs from 'fs';let d=ARGV[0];function stamp(s){return s?{dev:s.dev,inode:s.inode,uid:s.uid,gid:s.gid,mode:s.mode}:null;}if(sprintf('%J',stamp(fs.lstat(d)))!=sprintf('%J',expected.directory)||sprintf('%J',sort(fs.lsdir(d)||[]))!=sprintf('%J',map(expected.files,x=>x.name)))die('source cleanup directory');for(let r in expected.files){let p=d+'/'+r.name,s=fs.lstat(p);if(!s||s.type!='file'||s.nlink!==1||s.size!=r.bytes||sprintf('%J',stamp(s))!=sprintf('%J',r.identity))die('source cleanup identity');let f=fs.popen('/usr/bin/sha256sum '+p,'r'),v=f?f.read(512):null,e=f?f.read(1):null,rc=f?f.close():-1;if(e||rc!==0||substr(v||'',0,64)!=r.sha256)die('source cleanup hash');}for(let r in expected.files)if(!fs.unlink(d+'/'+r.name))die('source cleanup unlink');if(!fs.rmdir(d)||fs.lstat(d))die('source cleanup rmdir');print('closed\n');'''
                # Metadata exceeds timed_command's 1024-byte single-argument
                # cap. Put exact JSON into bounded stdin source, never argv.
                code='let expected=json('+json.dumps(json.dumps(current,separators=(',',':')))+');\n'+code
                require(self.command('cleanup',['/usr/bin/ucode','--','-',self.remote],code.encode())==b'closed\n','cleanup receipt')
                self.created=False
            except (Exception,KeyboardInterrupt) as error:failures.append(str(error))
        try:self.guard()
        except (Exception,KeyboardInterrupt) as error:failures.append(str(error))
        self.row['cleanup']=dict(complete=not failures,errors=failures,temporaryState='retained-or-unread' if failures else 'closed',path=self.remote)
        if failures:
            self.demote_selected_ledger(ValueError('closure: '+'; '.join(failures)))
            self.row.update(complete=False,collectionComplete=False)
        self.save();require(not failures,'closure: '+'; '.join(failures))
