"""Finite selected-inode write ledger; never a general all-FD history proof.

SELF inode is obtained by pinned strace -yy at syscall entry. PEER/path text
may be cached and is retained only as formatting, never endpoint evidence.
Current holder scans sample fences; they do not assert continuous absence.
"""
import hashlib
import json
import re

import notify_source_fork as fork
import ubus_wire as wire
import wire_producer as producer

MAX_BYTES=8<<20
MAX_RECORDS=8192
HOLDER_CAP=65536
# Finite two-sample intake, separate from the unchanged 64 KiB output cap.
# Authenticated retries retain cumulative bytes; successful samples stay 2 MiB.
HOLDER_READ_BYTES=2<<20
HOLDER_WATCHDOG_READ_BYTES=8<<20
HOLDER_WATCHDOG_CAP=512<<10
PROFILE=(*fork.PROFILE,'-yy')
CAPTURE_PROFILE='all-minus-epoll_pwait'
SAFE_CALLS=frozenset(('read','readv','pread64','preadv','preadv2','recvfrom','recvmsg','recvmmsg',
    'epoll_wait','epoll_pwait','epoll_pwait2','epoll_ctl','poll','ppoll','select','pselect6',
    'clock_gettime','clock_gettime64','gettimeofday','time','nanosleep','clock_nanosleep','restart_syscall',
    'rt_sigaction','rt_sigprocmask','rt_sigreturn','sigaltstack','kill','tgkill','tkill','wait4','waitid',
    'brk','mmap','mmap2','munmap','mprotect','mremap','madvise','futex','futex_time64','getrandom',
    'getpid','getppid','gettid','getuid','geteuid','getgid','getegid','getresuid','getresgid',
    'getcwd','uname','sysinfo','getrlimit','prlimit64','getrusage','times','sched_getaffinity','sched_yield',
    'stat','lstat','fstat','newfstatat','statx','statfs','fstatfs','readlink','readlinkat','access','faccessat','faccessat2',
    'getdents','getdents64','lseek','fcntl','dup','close','socket','socketpair','connect','shutdown','setsockopt','getsockopt',
    'getsockname','getpeername','bind','listen','accept','accept4','ioctl','open','openat','openat2','pipe','pipe2',
    'unlink','unlinkat','rename','renameat','renameat2','mkdir','mkdirat','rmdir','chmod','fchmod','fchmodat',
    'chown','lchown','fchown','fchownat','utimensat','umask','fsync','fdatasync',
    'fork','vfork','clone','clone3','exit','exit_group'))


def need(ok,why):
    if not ok:raise ValueError('selected socket '+why)


def integer(value,low,high):
    need(type(value) is int and low<=value<=high,'typed integer')
    return value


def sha(body):return hashlib.sha256(body).hexdigest()


# Full bounded process/task/FD reads; compact stable identities are emitted.
# Full stat/link text is deliberately not emitted. The trusted program and its
# exact raw output are pinned by SourceCapture, not claimed as a raw-text log.
HOLDERS=r'''
import * as fs from 'fs';
function check(v,w){if(!v)die('selected holders '+w);}
function same(a,b){return sprintf('%J',a)==sprintf('%J',b);}
let holderReadCap=2097152;
let bytes=0,reads=0,fdReads=0,taskReads=0;
function text(p,n){let v=fs.readfile(p,n+1);check(type(v)=='string'&&length(v)<=n,'read '+p);bytes+=length(v);reads++;check(bytes<=holderReadCap,'read bytes cap');return v;}
function names(p,cap,zero){let v=fs.lsdir(p);check(type(v)=='array'&&length(v)<=32768,'directory '+p);v=sort(filter(v,n=>match(n,zero?/^[0-9]{1,7}$/:/^[1-9][0-9]{0,6}$/)));check(length(v)<=cap,'name cap');return v;}
function stat(p,pid){let s=text(p,8192),c=rindex(s,') '),i=index(s,' ');check(c>i&&substr(s,0,i)==''+pid,'stat PID');let f=split(substr(s,c+2),' ');check(length(f)>=20&&match(f[1]||'',/^[0-9]{1,7}$/)&&int(f[1])<=4194304&&match(f[19]||'',/^[0-9]{1,20}$/),'stat fields');return [pid,int(f[1]),f[19]];}
function sample(){let ps=names('/proc',1024,false),rows=[],holders=[];
 for(let name in ps){let pid=int(name),p='/proc/'+name,s=stat(p+'/stat',pid),ts=names(p+'/task',64,false),tasks=[],selected=[];
  check(length(ts)>0&&index(ts,name)>=0,'leader task');
  for(let t in ts){taskReads++;check(taskReads<=4096,'task cap');let a=stat(p+'/task/'+t+'/stat',int(t));check(a[1]===s[1],'task PPID');if(t==name)check(a[2]==s[2],'leader epoch');push(tasks,a);selected=[];
  let fp=p+'/task/'+t+'/fd',ds=fs.opendir(fp);check(ds,'FD directory');let mark=ds.tell();check(type(mark)=='int','FD tell');
  function fdnames(){let out=[];while(true){let n=ds.read();if(n==null){check(fs.error()==null,'FD read');break;}if(n=='.'||n=='..')continue;check(match(n,/^[0-9]{1,7}$/)&&int(n)<=1048576&&length(out)<4096,'FD cap/name');push(out,n);}return sort(out);}
  let fds=fdnames(),links=[];for(let fd in fds){let v=fs.readlink(fp+'/'+fd);check(type(v)=='string'&&length(v)<=4096,'FD unread');bytes+=length(v);fdReads++;check(bytes<=holderReadCap&&fdReads<=65536,'FD read cap');push(links,[fd,v]);if(v=='socket:['+ARGV[2]+']')push(selected,int(fd));}
  check(ds.seek(mark)===true&&same(fdnames(),fds),'FD membership drift');for(let row in links){let v=fs.readlink(fp+'/'+row[0]);check(v===row[1],'FD link drift');bytes+=length(v);fdReads++;check(bytes<=holderReadCap&&fdReads<=65536,'FD closing cap');}check(ds.close()===true,'FD directory close');check(same(a,stat(p+'/task/'+t+'/stat',int(t))),'task epoch drift');if(length(selected))push(holders,{pid:pid,tid:int(t),startTicks:s[2],taskStartTicks:a[2],fds:selected});}
  check(same(ts,names(p+'/task',64,false))&&same(s,stat(p+'/stat',pid)),'process/task drift');push(rows,[s[0],s[1],s[2],tasks]);
 }
 check(same(ps,names('/proc',1024,false)),'process membership drift');return {identities:rows,holders:holders};
}
check(length(ARGV)==3&&match(ARGV[0],/^[1-9][0-9]{0,6}$/)&&match(ARGV[1],/^[1-9][0-9]{0,19}$/)&&match(ARGV[2],/^[1-9][0-9]{0,19}$/),'arguments');
let monoBefore=clock(true),boot=trim(text('/proc/sys/kernel/random/boot_id',128)),first=sample(),last=sample();check(same(first,last),'full census drift');
check(boot==trim(text('/proc/sys/kernel/random/boot_id',128)),'boot drift');let target=filter(first.identities,r=>r[0]===int(ARGV[0]));check(length(target)==1&&target[0][2]==ARGV[1]&&length(target[0][3])==1&&target[0][3][0][0]===int(ARGV[0]),'target epoch/task');
let out={schema:1,bootId:boot,pid:int(ARGV[0]),startTicks:ARGV[1],socketInode:ARGV[2],identities:first.identities,holders:first.holders,readBytes:bytes,statAndTextReads:reads,fdReads:fdReads,taskReads:taskReads,monoBefore:monoBefore,monoAfter:clock(true),rawStatTextRetained:false,rawFdLinksRetained:false,continuousAbsenceQualified:false,scope:'two finite full process/task/FD samples'};
let body=sprintf('%J\n',out);check(length(body)<=65536,'output cap');printf('%s',body);
'''


def _holder_value(raw,*,boot,pid,start_ticks,socket_inode):
    need(type(raw) is bytes and 0<len(raw)<=HOLDER_CAP and raw.endswith(b'\n'),'holder raw/cap')
    def pairs(values):
        out={}
        for key,value in values:need(key not in out,'duplicate holder key');out[key]=value
        return out
    row=json.loads(raw,object_pairs_hook=pairs)
    need(type(row) is dict and set(row)=={'schema','bootId','pid','startTicks','socketInode','identities','holders','readBytes','statAndTextReads','fdReads','taskReads','monoBefore','monoAfter','rawStatTextRetained','rawFdLinksRetained','continuousAbsenceQualified','scope'},'holder schema')
    need(type(row['schema']) is int and row['schema']==1 and row['bootId']==boot and type(boot) is str and re.fullmatch('[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}',boot),'holder boot/schema')
    integer(pid,1,4194304);need(type(row['pid']) is int and row['pid']==pid and row['startTicks']==str(start_ticks) and row['socketInode']==str(socket_inode),'holder target')
    need(type(row['startTicks']) is str and re.fullmatch('[1-9][0-9]{0,19}',row['startTicks']) and type(row['socketInode']) is str and re.fullmatch('[1-9][0-9]{0,19}',row['socketInode']),'holder epoch/inode')
    need(type(row['identities']) is list and 0<len(row['identities'])<=1024,'holder process count')
    seen=set();total_tasks=0;target=None
    for item in row['identities']:
        need(type(item) is list and len(item)==4,'holder identity')
        p,parent,start,tasks=item;integer(p,1,4194304);integer(parent,0,4194304)
        need(p not in seen and type(start) is str and re.fullmatch('[0-9]{1,20}',start),'holder duplicate/start');seen.add(p)
        need(type(tasks) is list and 0<len(tasks)<=64,'holder task count');tids=set()
        for t in tasks:
            need(type(t) is list and len(t)==3,'holder task');integer(t[0],1,4194304);integer(t[1],0,4194304)
            need(t[0] not in tids and t[1]==parent and type(t[2]) is str and re.fullmatch('[0-9]{1,20}',t[2]),'holder task identity');tids.add(t[0]);total_tasks+=1
            if t[0]==p:need(t[2]==start,'holder leader epoch')
        need(p in tids,'holder leader absent')
        if p==pid:target=item
    need(total_tasks<=2048 and target is not None and target[2]==str(start_ticks) and target[3]==[[pid,target[1],str(start_ticks)]],'holder target membership')
    need(type(row['holders']) is list and len(row['holders'])==1,'outside selected inode holder')
    h=row['holders'][0];need(type(h) is dict and set(h)=={'pid','tid','startTicks','taskStartTicks','fds'} and type(h['pid']) is int and h['pid']==pid and type(h['tid']) is int and h['tid']==pid and h['startTicks']==h['taskStartTicks']==str(start_ticks),'root holder only')
    need(type(h['fds']) is list and 0<len(h['fds'])<=4096,'holder FD count')
    for fd in h['fds']:integer(fd,0,1048576)
    need(len(set(h['fds']))==len(h['fds']),'duplicate holder FD')
    integer(row['readBytes'],1,HOLDER_READ_BYTES);integer(row['statAndTextReads'],1,10000);integer(row['fdReads'],1,65536);integer(row['taskReads'],1,4096)
    need(row['taskReads']==2*total_tasks and row['statAndTextReads']==4*len(seen)+4*total_tasks+2,'holder full read count')
    need(row['rawStatTextRetained'] is False and row['rawFdLinksRetained'] is False and row['continuousAbsenceQualified'] is False and row['scope']=='two finite full process/task/FD samples','holder finite scope')
    need(monotonic(row['monoBefore'])<=monotonic(row['monoAfter']),'holder monotonic order')
    return row


# Failure provenance is separate from retry eligibility and success receipts.
# It performs no extra proc/FD reads and emits at most4KiB within the existing
# command stderr cap. The bounded tail is a summary, not a full census digest.
HOLDER_DIAGNOSTICS=r'''
holderDiagnostic=function(why){
 if(!holderInSample||holderDiagnosticSent)return;holderDiagnosticSent=true;
 let rows=holderRows||[],n=length(rows),tail=map(slice(rows,n>4?n-4:0),r=>slice(r,0,3)),message=''+why;
 let record={schema:1,kind:'holder census failure context',complete:false,acceptance:false,diagnosticOnly:true,attempt:holderAttempt,phase:holderPhase,active:holderActive,readFailure:holderReadFailure,
  processCount:holderPS===null?null:length(holderPS),completedCount:n,completedTail:tail,omittedCompleted:n-length(tail),
  firstSamplePresent:holderFirst!==null,firstSampleProcessCount:holderFirst===null?null:length(holderFirst.identities),
  fullCompletedRowsRetained:false,completedRowsDigest:null,mono:clock(true),counters:holder_counts(),error:substr(message,0,512),errorBytes:length(message),diagnosticByteCap:4096};
 let body=sprintf('%J\n',record);
 if(length(body)>4096)body=sprintf('%J\n',{schema:1,kind:record.kind,complete:false,acceptance:false,diagnosticOnly:true,attempt:holderAttempt,phase:holderPhase,active:holderActive,
  readFailure:holderReadFailure,completedCount:n,omittedCompleted:n,firstSamplePresent:holderFirst!==null,counters:holder_counts(),error:substr(message,0,128),omittedDiagnosticBytes:length(body),diagnosticByteCap:4096});
 if(length(body)>4096)body=sprintf('%J\n',{schema:1,kind:record.kind,complete:false,acceptance:false,diagnosticOnly:true,attempt:holderAttempt,phase:holderPhase,
  active:holderActive===null?null:{pid:holderActive.pid,opening:holderActive.opening,progress:holderActive.progress},completedCount:n,omittedCompleted:n,
  counters:holder_counts(),error:substr(message,0,128),omittedDiagnosticBytes:length(body),diagnosticByteCap:4096});
 warn(body);
};
'''


# Optional receiver-watchdog context never changes the default full census.
HOLDER_WATCHDOG=r'''
let holderChildrenAvailable=null;
function holder_counts(){return {readBytes:bytes,statAndTextReads:reads,fdReads:fdReads,taskReads:taskReads};}
function holder_difference(a,b){let out={};for(let k in keys(a)){check(a[k]>=b[k],'cumulative counter drift');out[k]=a[k]-b[k];}return out;}
function holder_stamp(s){check(s,'watchdog metadata');return {dev:s.dev,gid:s.gid,inode:s.inode,mode:s.mode,uid:s.uid};}
function holder_file(name,pin,body){let path=cohort.remote+'/'+name,s=fs.lstat(path);check(s&&s.type=='file'&&s.nlink===1&&s.size===pin.bytes&&same(holder_stamp(s),pin.identity),'watchdog staged metadata');check(text(path,pin.bytes)===body,'watchdog full pinned body');let end=fs.lstat(path);check(end&&same(holder_stamp(end),pin.identity)&&end.size===s.size&&end.nlink===1,'watchdog staged closing');}
function holder_cohort(){let tmp=fs.lstat('/tmp'),d=fs.lstat(cohort.remote);check(tmp&&tmp.type=='directory'&&tmp.uid===0&&d&&d.type=='directory'&&same(holder_stamp(d),cohort.directory),'watchdog root');check(trim(text('/proc/sys/kernel/random/boot_id',128))===cohort.bootId,'watchdog boot');holder_file('owner',cohort.ownerPin,cohort.owner+'\n');holder_file('watchdog.sh',cohort.scriptPin,cohort.script);
 let path=cohort.remote+'/watchdog.identity',s=fs.lstat(path);check(s&&s.type=='file'&&s.uid===0&&s.gid===0&&s.mode===384&&s.nlink===1&&s.size<=256,'watchdog identity metadata');let identity=text(path,256);check(identity===cohort.pid+' '+cohort.startTicks+' '+cohort.owner+'\n','watchdog identity token');let before=stat('/proc/'+cohort.pid+'/stat',cohort.pid),argv=text('/proc/'+cohort.pid+'/cmdline',8192),status=text('/proc/'+cohort.pid+'/status',8192);check(before[2]===cohort.startTicks&&argv==='/bin/sh\x00'+cohort.remote+'/watchdog.sh\x00'&&match(status,/\nUid:[ \t]+0[ \t]+0[ \t]+0[ \t]+0\n/),'watchdog epoch/argv/UID');check(same(stat('/proc/'+cohort.pid+'/stat',cohort.pid),before)&&text('/proc/'+cohort.pid+'/cmdline',8192)===argv,'watchdog closing epoch/argv');let end=fs.lstat(path);check(end&&same(holder_stamp(s),holder_stamp(end))&&s.size===end.size&&end.nlink===1&&text(path,256)===identity&&same(holder_stamp(fs.lstat(cohort.remote)),cohort.directory),'watchdog identity/root closing');}
function holder_children_available(path){fs.error();let s=fs.lstat(path),se=fs.error(),available=s!==null;
 if(available)check(se===null&&s.type==='file','children capability metadata');
 else{check(se==='No such file or directory','children capability unread');fs.error();let body=fs.readfile(path,257),be=fs.error();reads++;if(type(body)==='string')bytes+=length(body);check(bytes<=holderReadCap&&reads<=32768,'read bytes/count cap');check(body===null&&be==='No such file or directory','children capability unread');fs.error();let end=fs.lstat(path),ee=fs.error();check(end===null&&ee==='No such file or directory','children capability drift');}
 if(holderChildrenAvailable===null)holderChildrenAvailable=available;else check(holderChildrenAvailable===available,'children capability drift');return available;}
function holder_direct_children(){let ps=names('/proc',1024,false),children=[];
 for(let name in ps){let pid=int(name),path='/proc/'+name+'/stat',before=stat(path,pid),after=stat(path,pid);check(same(before,after),'watchdog child census epoch drift');if(before[1]===cohort.pid)push(children,before);}
 check(same(ps,names('/proc',1024,false)),'watchdog child census membership drift');check(length(children)<=1,'watchdog direct child set');return children;}
function holder_child(){let path='/proc/'+cohort.pid+'/task/'+cohort.pid+'/children',available=holder_children_available(path),body=available?text(path,256):null,census=available?null:holder_direct_children(),names=available?(trim(body)==''?[]:split(trim(body),/\s+/)):map(census,r=>''+r[0]);check(length(names)<=1&&(!length(names)||match(names[0],/^[1-9][0-9]{0,6}$/)),'watchdog direct child set');if(!length(names))return null;
 let pid=int(names[0]);check(pid!==int(ARGV[0])&&pid!==cohort.pid,'protected child PID');let p='/proc/'+pid,a=stat(p+'/stat',pid),argv=text(p+'/cmdline',8192),status=text(p+'/status',8192),exe=fs.readlink(p+'/exe');check(a[1]===cohort.pid&&argv==='sleep\x001\x00'&&exe==='/bin/busybox'&&match(status,/\nUid:[ \t]+0[ \t]+0[ \t]+0[ \t]+0\n/),'prospective watchdog child epoch/argv/UID/exe');if(!available)check(same(a,census[0]),'watchdog child census epoch drift');check(same(a,stat(p+'/stat',pid))&&text(p+'/cmdline',8192)===argv&&fs.readlink(p+'/exe')===exe&&(!available||text(path,256)===body),'prospective watchdog child closing');return a;}
holderChurn=function(path,body,error){if(!(holderInSample&&holderChild!==null&&path==='/proc/'+holderChild[0]+'/stat'&&body===null&&error==='No such file or directory'&&(holderPhase==='opening'||holderPhase==='closing')))return;
 holderInSample=false;holder_cohort();holderPending={schema:1,kind:'authenticated watchdog child stat disappearance',attempt:holderAttempt,phase:holderPhase,path:path,readError:error,identity:holderChild,processes:holderPS,completed:holderRows,first:holderFirst,mono:clock(true),counters:holder_counts()};die('selected holders authenticated child disappeared');};
function holder_without(values,old,newchild){return filter(values,v=>(old===null||v[0]!==old[0])&&(newchild===null||v[0]!==newchild[0]));}
function holder_failed_join(failed,value,child){let old=failed.identity,ps=map(value.identities,r=>''+r[0]);check(same(filter(failed.processes,p=>p!==''+old[0]&&(child===null||p!==''+child[0])),filter(ps,p=>p!==''+old[0]&&(child===null||p!==''+child[0]))),'unrelated failed-observation process membership drift');for(let row in failed.completed){if(row[0]===old[0])continue;let found=filter(value.identities,r=>r[0]===row[0]);check(length(found)===1&&same(found[0],row),'unrelated failed-observation identity drift');}if(failed.first!==null){check(same(holder_without(failed.first.identities,old,child),holder_without(value.identities,old,child))&&same(failed.first.holders,value.holders),'complete earlier census/holder drift');}}
function holder_execute(){let auth={readBytes:0,statAndTextReads:0,fdReads:0,taskReads:0},failedCounts={readBytes:0,statAndTextReads:0,fdReads:0,taskReads:0};
 for(let attempt=1;attempt<=2;attempt++){holderAttempt=attempt;holderPending=null;holderInSample=false;holder_cohort();holderChild=holder_child();holder_cohort();let before=holder_counts();holderPhase=null;holderPS=null;holderRows=null;holderFirst=null;
  try{holderInSample=true;let value=holderOnce();holderInSample=false;let success=holder_difference(holder_counts(),before);check(success.readBytes<=2097152,'successful holder observation read cap');holder_cohort();check(same(holder_child(),holderChild),'watchdog child closing drift');holder_cohort();
   let wd=filter(value.identities,r=>r[0]===cohort.pid);check(length(wd)===1&&wd[0][2]===cohort.startTicks&&length(wd[0][3])===1,'watchdog complete census epoch/task');if(holderChild!==null){let child=filter(value.identities,r=>r[0]===holderChild[0]);check(length(child)===1&&same(slice(child[0],0,3),holderChild)&&length(child[0][3])===1,'bound child complete census epoch/task');}
   check(same(map(filter(value.identities,r=>r[1]===cohort.pid),r=>slice(r,0,3)),holderChild===null?[]:[holderChild]),'watchdog direct child set');
   for(let fail in holderFailures)holder_failed_join(fail,value,holderChild);let total=holder_counts();for(let k in keys(total)){value[k]=total[k];auth[k]=total[k]-success[k]-failedCounts[k];check(auth[k]>=0,'observation accounting');}
   value.observation={schema:1,contextSha256:cohortSha,attempts:attempt,failures:holderFailures,successCounts:success,failedCounts:failedCounts,authenticationCounts:auth,child:holderChild};let body=sprintf('%J\n',value);check(length(body)<=524288,'output cap');printf('%s',body);return;
  }catch(error){holderInSample=false;if(holderPending===null||attempt===2){let terminalText=v=>v===null?null:substr(''+v,0,128);
   let terminalIdentity=r=>r===null?null:[r[0],r[1],terminalText(r[2])];
   let terminalSummary=r=>({kind:terminalText(r.kind),attempt:r.attempt,phase:terminalText(r.phase),path:terminalText(r.path),readError:terminalText(r.readError),identity:terminalIdentity(r.identity),processCount:length(r.processes||[]),completedCount:length(r.completed||[]),firstSamplePresent:r.first!==null,firstSampleProcessCount:r.first===null?null:length(r.first.identities),fullCensusRetained:false,completedRowsDigest:null});
   let terminalMessage=''+error,summaries=map(slice(holderFailures,0,1),terminalSummary);
   if(holderPending!==null)push(summaries,terminalSummary(holderPending));
   let terminalBody=sprintf('%J\n',{schema:1,kind:'whole holder observation refused',complete:false,acceptance:false,diagnosticOnly:true,attempt:attempt,phase:terminalText(holderPhase),failureCount:length(holderFailures),pendingPresent:holderPending!==null,summaries:summaries,
    active:holderActive===null?null:{pid:holderActive.pid,opening:terminalIdentity(holderActive.opening),progress:terminalText(holderActive.progress)},readFailure:holderReadFailure===null?null:{path:terminalText(holderReadFailure.path),error:terminalText(holderReadFailure.error)},counters:holder_counts(),error:substr(terminalMessage,0,256),errorBytes:length(terminalMessage),fullCensusRetained:false,completedRowsDigest:null,terminalDiagnosticByteCap:8192});
   if(length(terminalBody)>8192)terminalBody=sprintf('%J\n',{schema:1,kind:'whole holder observation refused',complete:false,acceptance:false,diagnosticOnly:true,attempt:attempt,phase:terminalText(holderPhase),failureCount:length(holderFailures),pendingPresent:holderPending!==null,counters:holder_counts(),error:substr(terminalMessage,0,128),errorBytes:length(terminalMessage),omittedDiagnosticBytes:length(terminalBody),fullCensusRetained:false,completedRowsDigest:null,terminalDiagnosticByteCap:8192});
   warn(terminalBody);
   die('selected holders complete observation refused: '+substr(terminalMessage,0,256));}let count=holder_difference(holder_counts(),before);for(let k in keys(count))failedCounts[k]+=count[k];push(holderFailures,holderPending);}
 }
 check(false,'observation attempts exhausted');}
'''


def holder_output_cap(watchdog_context=None):
    '''Default framing stays64KiB; only a validated WD context gets512KiB.'''
    if watchdog_context is None:return HOLDER_CAP
    from notify_p2_capture import watchdog_descriptor
    watchdog_descriptor(watchdog_context)
    return HOLDER_WATCHDOG_CAP


def holder_program(context=None):
    '''One RPC, at most two entire observations, original shared caps.'''
    if context is None:return HOLDERS
    from notify_p2_capture import watchdog_descriptor
    watchdog_descriptor(context)
    serialized=json.dumps(context,separators=(',',':'),sort_keys=True)
    begin="let monoBefore=clock(true),boot=trim(text('/proc/sys/kernel/random/boot_id',128)),first=sample(),last=sample();"
    tail="let body=sprintf('%J\\n',out);check(length(body)<=65536,'output cap');printf('%s',body);"
    need(HOLDERS.count(begin)==HOLDERS.count(tail)==1,'whole holder observation seams')
    head,core=HOLDERS.split(begin,1);core=begin+core
    arguments="check(length(ARGV)==3&&match(ARGV[0],/^[1-9][0-9]{0,6}$/)&&match(ARGV[1],/^[1-9][0-9]{0,19}$/)&&match(ARGV[2],/^[1-9][0-9]{0,19}$/),'arguments');"
    need(head.count(arguments)==1,'holder original argument seam');head=head.replace(arguments,'')
    old="function text(p,n){let v=fs.readfile(p,n+1);check(type(v)=='string'&&length(v)<=n,'read '+p);bytes+=length(v);reads++;check(bytes<=holderReadCap,'read bytes cap');return v;}"
    new="let holderChurn;\nfunction text(p,n){let v=fs.readfile(p,n+1),error=fs.error();if(!(type(v)=='string'&&length(v)<=n)){holderReadFailure={path:p,error:error,bodyType:type(v),bodyBytes:type(v)=='string'?length(v):null};if(holderChurn)holderChurn(p,v,error);check(false,'read '+p+' errno='+error);}bytes+=length(v);reads++;check(bytes<=holderReadCap&&reads<=32768,'read bytes/count cap');return v;}"
    need(head.count(old)==1,'holder bounded read seam');head=head.replace(old,new)
    original="function sample(){let ps=names('/proc',1024,false),rows=[],holders=[];"
    need(head.count(original)==1,'holder full sample seam');head=head.replace(original,original+'holderPS=ps;holderRows=rows;')
    original="for(let name in ps){let pid=int(name),p='/proc/'+name,s=stat(p+'/stat',pid),ts=names(p+'/task',64,false),tasks=[],selected=[];"
    replacement="for(let name in ps){let pid=int(name),p='/proc/'+name;holderPhase='opening';let s=stat(p+'/stat',pid),ts=names(p+'/task',64,false),tasks=[],selected=[];"
    need(head.count(original)==1,'holder initial stat seam');head=head.replace(original,replacement)
    original="check(same(ts,names(p+'/task',64,false))&&same(s,stat(p+'/stat',pid)),'process/task drift');"
    replacement="holderPhase='closing';"+original
    need(head.count(original)==1,'holder closing stat seam');head=head.replace(original,replacement)
    # Diagnostic-only assignments: original reads, checks and retry code stay.
    def diagnostic_seam(before,after):
        nonlocal head
        need(head.count(before)==1,'holder diagnostic seam');head=head.replace(before,after,1)
    diagnostic_seam("function check(v,w){if(!v)die('selected holders '+w);}",
        "function check(v,w){if(!v){holderDiagnostic(w);die('selected holders '+w);}}")
    diagnostic_seam('holderPS=ps;holderRows=rows;',
        'holderPS=ps;holderRows=rows;holderActive=null;holderReadFailure=null;holderDiagnosticSent=false;')
    diagnostic_seam("holderPhase='opening';let s=stat(p+'/stat',pid),ts=names(p+'/task',64,false),tasks=[],selected=[];",
        "holderPhase='opening';holderActive={pid:pid,opening:null,progress:'opening-process-stat',tasksListed:null,tasksStarted:0,tasksCompleted:0,task:null,taskOpening:null,fdsListed:null,fdOpeningReads:0,fdClosingReads:0,fdDirectoryClosed:false,selectedReferenceSeen:false,listedTasksScanned:false};let s=stat(p+'/stat',pid);holderActive.opening=s;holderActive.progress='task-membership-opening';let ts=names(p+'/task',64,false),tasks=[],selected=[];holderActive.tasksListed=length(ts);")
    diagnostic_seam('for(let t in ts){taskReads++;',
        "for(let t in ts){holderActive.task=int(t);holderActive.tasksStarted++;holderActive.taskOpening=null;holderActive.fdsListed=null;holderActive.fdOpeningReads=0;holderActive.fdClosingReads=0;holderActive.fdDirectoryClosed=false;holderActive.progress='task-opening-stat';taskReads++;")
    diagnostic_seam("let a=stat(p+'/task/'+t+'/stat',int(t));", "let a=stat(p+'/task/'+t+'/stat',int(t));holderActive.taskOpening=a;")
    diagnostic_seam("let fp=p+'/task/'+t+'/fd',ds=fs.opendir(fp);", "holderActive.progress='fd-directory-opening';let fp=p+'/task/'+t+'/fd',ds=fs.opendir(fp);")
    diagnostic_seam('let fds=fdnames(),links=[];for(let fd in fds){',
        "holderActive.progress='fd-membership-opening';let fds=fdnames(),links=[];holderActive.fdsListed=length(fds);for(let fd in fds){holderActive.progress='fd-opening-read';")
    diagnostic_seam("bytes+=length(v);fdReads++;check(bytes<=holderReadCap&&fdReads<=65536,'FD read cap');",
        "bytes+=length(v);fdReads++;holderActive.fdOpeningReads++;holderActive.selectedReferenceSeen=holderActive.selectedReferenceSeen||v=='socket:['+ARGV[2]+']';check(bytes<=holderReadCap&&fdReads<=65536,'FD read cap');")
    diagnostic_seam("check(ds.seek(mark)===true&&same(fdnames(),fds),'FD membership drift');for(let row in links){",
        "holderActive.progress='fd-membership-closing';check(ds.seek(mark)===true&&same(fdnames(),fds),'FD membership drift');for(let row in links){holderActive.progress='fd-closing-read';")
    diagnostic_seam("bytes+=length(v);fdReads++;check(bytes<=holderReadCap&&fdReads<=65536,'FD closing cap');",
        "bytes+=length(v);fdReads++;holderActive.fdClosingReads++;check(bytes<=holderReadCap&&fdReads<=65536,'FD closing cap');")
    diagnostic_seam("check(ds.close()===true,'FD directory close');check(same(a,stat(p+'/task/'+t+'/stat',int(t))),'task epoch drift');",
        "holderActive.progress='fd-directory-closing';check(ds.close()===true,'FD directory close');holderActive.fdDirectoryClosed=true;holderActive.progress='task-closing-stat';check(same(a,stat(p+'/task/'+t+'/stat',int(t))),'task epoch drift');holderActive.tasksCompleted++;")
    diagnostic_seam("holderPhase='closing';check(same(ts,names(p+'/task',64,false))", "holderActive.listedTasksScanned=true;holderActive.progress='closing-process-task';holderPhase='closing';check(same(ts,names(p+'/task',64,false))")
    need(head.count('fdReads<=65536')==2,'holder WD FD budget seams')
    head=head.replace('fdReads<=65536','fdReads<=131072')
    core=core.replace('first=sample(),last=sample();','first=sample();holderFirst=first;let last=sample();',1).replace(tail,'return out;',1)
    declarations='let holderPending=null,holderFailures=[],holderAttempt=0,holderPhase=null,holderPS=null,holderRows=null,holderFirst=null,holderChild=null,holderInSample=false,holderOnce,holderActive=null,holderReadFailure=null,holderDiagnosticSent=false,holderDiagnostic;\n'
    need(head.count("import * as fs from 'fs';")==1,'holder import seam')
    head=head.replace("import * as fs from 'fs';","import * as fs from 'fs';\n"+declarations)
    budget='let holderReadCap=2097152;'
    need(head.count(budget)==1,'holder watchdog phase budget seam')
    head=head.replace(budget,'let holderReadCap=8388608;',1)
    return head+'\nlet cohort='+serialized+';let cohortSha='+json.dumps(sha(serialized.encode()))+';\n'+HOLDER_WATCHDOG+HOLDER_DIAGNOSTICS+'\nholderOnce=function(){\n'+core+'\n};\n'+arguments+'\nholder_execute();\n'


def holder_observation(row,context):
    '''Validate retained optional accounting only with an explicit pinned context.'''
    from notify_p2_capture import watchdog_descriptor
    watchdog_descriptor(context)
    need(type(row) is dict and 'observation'in row,'authenticated holder observation required')
    need(set(row)=={'schema','bootId','pid','startTicks','socketInode','identities','holders','readBytes','statAndTextReads','fdReads','taskReads','monoBefore','monoAfter','rawStatTextRetained','rawFdLinksRetained','continuousAbsenceQualified','scope','observation'},'contextual holder schema')
    proof=row['observation'];wanted={'schema','contextSha256','attempts','failures','successCounts','failedCounts','authenticationCounts','child'}
    need(type(proof)is dict and set(proof)==wanted and type(proof['schema'])is int and proof['schema']==1,'holder observation schema')
    need(proof['contextSha256']==sha(json.dumps(context,separators=(',',':'),sort_keys=True).encode()),'holder context exact binding')
    integer(proof['attempts'],1,2);need(type(proof['failures'])is list and len(proof['failures'])==proof['attempts']-1,'holder total-two attempts')
    counts=('readBytes','statAndTextReads','fdReads','taskReads')
    for name in ('successCounts','failedCounts','authenticationCounts'):
        need(type(proof[name])is dict and set(proof[name])==set(counts),'holder counter schema')
        for k in counts:integer(proof[name][k],0,HOLDER_WATCHDOG_READ_BYTES if k=='readBytes' else 524288)
    for k in counts:need(row[k]==sum(proof[n][k]for n in ('successCounts','failedCounts','authenticationCounts')),'holder cumulative accounting')
    child=proof['child']
    def identity(v):
        need(type(v)is list and len(v)==3,'holder bound child');integer(v[0],1,4194304)
        need(type(v[1])is int and v[1]==context['pid'] and type(v[2])is str and re.fullmatch('[0-9]{1,20}',v[2])and v[0]not in (context['pid'],row['pid']),'holder child exact parent/epoch')
    if child is not None:identity(child)
    if not proof['failures']:need(all(v==0 for v in proof['failedCounts'].values()),'no failed read accounting without failed observation')
    for failure in proof['failures']:
        need(type(failure)is dict and set(failure)=={'schema','kind','attempt','phase','path','readError','identity','processes','completed','first','mono','counters'},'exact retained failed observation')
        identity(failure['identity']);old=failure['identity']
        need(type(failure['schema'])is int and failure['schema']==1 and failure['kind']=='authenticated watchdog child stat disappearance'and type(failure['attempt'])is int and failure['attempt']==1 and failure['phase']in ('opening','closing')and failure['path']=='/proc/'+str(old[0])+'/stat'and failure['readError']=='No such file or directory','exact eligible failure predicate')
        monotonic(failure['mono']);need(monotonic(failure['mono'])<=monotonic(row['monoBefore']),'failed observation precedes full successful observation')
        need(type(failure['processes'])is list and 0<len(failure['processes'])<=1024 and len(set(failure['processes']))==len(failure['processes'])and all(type(p)is str and re.fullmatch('[1-9][0-9]{0,6}',p)for p in failure['processes']),'retained failed complete PID enumeration')
        drop={old[0]}|({child[0]}if child else set())
        need({int(p)for p in failure['processes']}-drop=={v[0]for v in row['identities']}-drop,'retained unrelated PID membership exact')
        need(type(failure['completed'])is list and len(failure['completed'])<=1024,'retained completed rows')
        for prior in failure['completed']:
            need(type(prior)is list and len(prior)==4,'retained failed row shape')
            if prior[0]!=old[0]:need(prior in row['identities'],'retained completed identity unchanged')
        first=failure['first']
        if first is not None:
            need(type(first)is dict and set(first)=={'identities','holders'},'retained failed complete first census')
            need([v for v in first['identities']if v[0]not in drop]==[v for v in row['identities']if v[0]not in drop]and first['holders']==row['holders'],'retained complete earlier census unchanged')
        need(type(failure['counters'])is dict and set(failure['counters'])==set(counts),'failed counters shape')
        for k in counts:integer(failure['counters'][k],0,row[k])
    wd=[v for v in row['identities']if v[0]==context['pid']]
    need(len(wd)==1 and wd[0][2]==context['startTicks']and len(wd[0][3])==1,'holder complete watchdog identity')
    need([v[:3] for v in row['identities'] if v[1]==context['pid']]==([] if child is None else [child]),'holder complete direct child set')
    if child is not None:need(any(v[:3]==child and len(v[3])==1 for v in row['identities']),'holder complete prebound child identity')
    base={k:v for k,v in row.items()if k!='observation'};base.update(proof['successCounts'])
    _holder_value((json.dumps(base,separators=(',',':'))+'\n').encode(),boot=row['bootId'],pid=row['pid'],start_ticks=row['startTicks'],socket_inode=row['socketInode'])
    integer(row['readBytes'],1,HOLDER_WATCHDOG_READ_BYTES);integer(row['statAndTextReads'],1,32768);integer(row['fdReads'],1,131072);integer(row['taskReads'],1,4096)
    return row


def holder_value(raw,*,boot,pid,start_ticks,socket_inode,watchdog_context=None):
    if watchdog_context is None:return _holder_value(raw,boot=boot,pid=pid,start_ticks=start_ticks,socket_inode=socket_inode)
    need(type(raw)is bytes and 0<len(raw)<=holder_output_cap(watchdog_context) and raw.endswith(b'\n'),'holder raw/cap')
    def pairs(values):
        out={}
        for key,value in values:need(key not in out,'duplicate holder key');out[key]=value
        return out
    row=json.loads(raw,object_pairs_hook=pairs)
    need(type(row)is dict and row.get('bootId')==boot and row.get('pid')==pid and row.get('startTicks')==str(start_ticks)and row.get('socketInode')==str(socket_inode),'holder contextual target')
    return holder_observation(row,watchdog_context)



def fd_reference(text):
    """Strict fresh SELF only. A bare/unknown FD can never mean unrelated."""
    need(type(text) is str and len(text)<=8192,'FD annotation cap')
    hit=re.fullmatch(r'([0-9]{1,7})<(.+)>',text)
    need(hit is not None,'FD annotation unavailable');fd=integer(int(hit[1]),0,1048576);annotation=hit[2]
    unix=re.fullmatch(r'(?:UNIX|UNIX-STREAM):\[([1-9][0-9]{0,19})(?:->[1-9][0-9]{0,19})?(?:,"(?:[^"\\]|\\.)*")?\]',annotation)
    fallback=re.fullmatch(r'socket:\[([1-9][0-9]{0,19})\]',annotation)
    if unix or fallback:return dict(fd=fd,kind='socket',selfInode=int((unix or fallback)[1]),annotation=annotation,peerQualified=False)
    # Non-UNIX socket protocols still expose SELF as the first inode. Do not
    # infer UNIX destination from PEER, addresses or a numeric descriptor.
    other=re.fullmatch(r'(?:TCP|TCPv6|UDP|UDPv6|NETLINK):\[([1-9][0-9]{0,19})(?::[^\r\n]*)?\]',annotation)
    if other:return dict(fd=fd,kind='socket',selfInode=int(other[1]),annotation=annotation,peerQualified=False)
    # -xx hex-encodes non-socket link/path annotations. Decode only a full
    # bounded annotation, after the plain fresh SELF socket cases above. The
    # decoded text is NEVER passed to socket/PEER parsing and raw is retained.
    non_socket=annotation
    if r'\x' in annotation:
        need(len(annotation)<=4*2048,'decoded FD annotation cap')
        need(re.fullmatch(r'(?:\\x[0-9a-fA-F]{2})+',annotation) is not None,'mixed/malformed FD hex annotation')
        decoded=bytes.fromhex(annotation.replace(r'\x',''))
        need(len(decoded)<=2048 and all(32<=byte<=126 for byte in decoded),'non-printable FD hex annotation')
        non_socket=decoded.decode('ascii')
    need(bool(re.fullmatch(r'(?:/[^\r\n]*|pipe:\[[1-9][0-9]{0,19}\]|anon_inode:\[[A-Za-z0-9_:-]+\])',non_socket)),'unsupported FD annotation')
    return dict(fd=fd,kind='non-socket',selfInode=None,annotation=annotation,peerQualified=False)


def monotonic(value):
    need(type(value) is list and len(value)==2,'exact monotonic pair')
    return integer(value[0],0,(1<<53)-1)*1_000_000_000+integer(value[1],0,999999999)


def replay(raw,*,root_pid,root_epoch,run_id,selected_fd,socket_inode,opening_raw,closing_raw,interval,watchdog_context=None,capture_profile='all'):
    """Derive a narrow ledger from retained bytes, never caller proof booleans."""
    flags=fork.profile_flags(capture_profile,socket_annotations=True)
    need(type(raw) is bytes and len(raw)<=MAX_BYTES and raw.count(b'\n')<=MAX_RECORDS,'trace cap')
    need(type(root_epoch) is dict and set(root_epoch)=={'boot','pid','start_ticks'} and root_epoch['pid']==root_pid,'actual root epoch')
    integer(socket_inode,1,(1<<64)-1);integer(selected_fd,0,1048576)
    need(type(interval) is list and len(interval)==2,'source monotonic interval')
    start,end=map(monotonic,interval);need(7_000_000_000<=end-start<=10_000_000_000,'retained seven-second profile actual interval')
    opening=holder_value(opening_raw,boot=root_epoch['boot'],pid=root_pid,start_ticks=root_epoch['start_ticks'],socket_inode=socket_inode,watchdog_context=watchdog_context)
    closing=holder_value(closing_raw,boot=root_epoch['boot'],pid=root_pid,start_ticks=root_epoch['start_ticks'],socket_inode=socket_inode,watchdog_context=watchdog_context)
    need(monotonic(opening['monoAfter'])<=start and monotonic(closing['monoBefore'])>=end,'holder/source interval fences')
    need(opening['holders']==closing['holders'] and selected_fd in opening['holders'][0]['fds'],'holder root/alias bookend drift')
    parsed=fork.replay(raw,root_pid=root_pid,root_epoch=root_epoch,run_id=run_id,selected_fd=selected_fd,socket_annotations=True,capture_profile=capture_profile)
    errors=[];attempts=[];frames=[]
    def refuse(why,row=None):errors.append(dict(reason=why,physicalOrdinals=[] if row is None else row['physicalOrdinals']))
    if not(parsed['parserComplete'] and parsed['taskLineageQualified'] and parsed['taskClosureQualified']):refuse('fork framing/lineage/closure incomplete')
    calls=parsed.get('calls')
    if calls is None:
        need(parsed.get('parserComplete') is False and type(parsed.get('errors')) is list and bool(parsed['errors']) and parsed.get('censored') is True,'missing fork calls without incomplete diagnostic')
        calls=[]
    need(type(calls) is list,'fork calls schema')
    for row in calls:
        call=row['syscall'];args=row['arguments']
        if call not in SAFE_CALLS and call not in fork.WRITES:refuse('unknown potentially relevant syscall',row)
        if call in fork.ASYNC or call in ('pidfd_getfd','ptrace','unshare','setns') or any(x in args for x in ('CLONE_FILES','CLONE_THREAD','SCM_RIGHTS')):
            refuse('async/shared-table/transfer operation',row)
        if call in ('sendmsg','recvmsg','sendmmsg','recvmmsg'):
            # Every ancillary schema must be explicit zero, even on another
            # socket: an unresolved passed selected alias cannot be waived.
            if not re.search(r'msg_controllen=0(?:,|\})',args) or re.search(r'msg_control=(?!NULL(?:,|\}))',args):refuse('unknown ancillary/transfer',row)
        if call in ('close_range','execve','execveat','dup2','dup3','socketcall','fcntl64','send','sendfile64','process_vm_writev'):
            refuse('unsupported table/task mutation',row)
        if call in ('fcntl','dup'):
            try:
                ref=fd_reference(producer._split(args)[0])
                if ref['selfInode']==socket_inode and row['taskPid']!=root_pid:refuse('descendant selected alias operation',row)
                if call=='fcntl' and ref['selfInode']==socket_inode and not re.search(r', F_(?:DUPFD|DUPFD_CLOEXEC|GETFD|GETFL)(?:,|$)',args):refuse('unsupported selected descriptor control',row)
            except ValueError:refuse('unknown alias descriptor',row)
        if call in ('close','connect','shutdown','setsockopt','ioctl','bind','listen'):
            try:
                first=producer._split(args)[0];reference=fd_reference(first)
                if reference['selfInode']==socket_inode and not(call=='close' and row['taskPid']==root_pid and reference['fd']!=selected_fd and row['result']=='0'):
                    refuse('selected endpoint mutation',row)
            except ValueError:refuse('unknown mutation descriptor',row)
        if call not in fork.WRITES:continue
        attempt=dict(taskPid=row['taskPid'],taskIdentity=row['taskIdentity'],syscall=call,
            physicalOrdinals=row['physicalOrdinals'],physicalSha256=row['physicalSha256'],argumentsSha256=sha(args.encode()),
            result=row['result'],returnValue=row['returnValue'],selected=None,fd=None,selfInode=None)
        attempts.append(attempt)
        try:
            parts=producer._split(args);index={'splice':2,'tee':1,'copy_file_range':2}.get(call,0)
            need(len(parts)>index,'write destination argument');ref=fd_reference(parts[index]);attempt.update(fd=ref['fd'],selfInode=ref['selfInode'],selected=ref['selfInode']==socket_inode)
            if not attempt['selected']:continue
            need(row['taskPid']==root_pid,'descendant selected write')
            need(call=='sendmsg','unsupported selected write form')
            buffers,sizes=producer._buffers(call,parts)
            need(len(buffers)==2 and sizes[0]==8 and all(len(b)==n for b,n in zip(buffers,sizes)),'whole two-iovec frame')
            need(type(row['returnValue']) is int and row['returnValue']==sum(sizes) and row['result']==str(sum(sizes)),'partial/failed/unknown selected result')
            body=b''.join(buffers);frame=wire.decode_frame(body)
            frames.append(dict(ordinal=len(frames)+1,writeAttemptOrdinal=len(attempts),taskIdentity=row['taskIdentity'],fd=ref['fd'],selfInode=socket_inode,
                physicalOrdinals=row['physicalOrdinals'],physicalSha256=row['physicalSha256'],wireHex=body.hex(),wireSha256=sha(body),wireBytes=len(body),
                type=frame.type,sequence=frame.seq,peer=frame.peer,clock='source interval only; no syscall wallclock mapping'))
        except (ValueError,wire.CodecError) as error:refuse(str(error),row)
    qualified=not errors and bool(frames)
    result=dict(schema=1,selectedSocketLedgerQualified=qualified,qualifiedLedgerAvailable=qualified,
        scope='finite traced root selected-inode complete sendmsg two-iovec writes with current holder fences',
        profile=list(flags),rootEpoch=root_epoch,selectedFd=selected_fd,socketInode=socket_inode,
        exactSourceMonotonic=interval,sourceStartMonotonicNs=start,sourceEndMonotonicNs=end,
        rawSha256=sha(raw),rawBytes=len(raw),openingRawSha256=sha(opening_raw),closingRawSha256=sha(closing_raw),
        holderProgramSha256=sha(holder_program(watchdog_context).encode()),openingHolders=opening,closingHolders=closing,
        allWriteAttempts=attempts,frames=frames,errors=errors,forkPhysicalRecords=parsed['physicalRecords'],
        forkErrors=parsed['errors'],forkParserComplete=parsed['parserComplete'],forkCensored=parsed['censored'],
        continuousAbsenceQualified=False,descriptorHistoryQualified=False,exclusiveWriterQualified=False,
        sourceComplete=False,acceptance=False,deliveryDrop=None,globalBacklog=None,
        censored=not qualified,selectedIngressBijectionQualified=False)
    if capture_profile!='all':result['captureProfile']=capture_profile
    return result
