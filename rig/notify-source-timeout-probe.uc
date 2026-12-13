// Standalone owned-process diagnostic. Signals target only owned nonce processes;
// no staging, network/configuration fixtures or service changes.
import * as fs from 'fs';
function check(ok, why) { if (!ok) die('source timeout probe ' + why); }
function text(path, cap) {
 let s = fs.readfile(path, cap + 1);
 check(type(s) == 'string' && length(s) <= cap, 'read ' + path); return s;
}
function stat(pid) {
 let s = text('/proc/' + pid + '/stat', 1024), c = rindex(s, ') '), p = match(s, /^([1-9][0-9]*) /);
 let a = c >= 0 ? split(substr(s, c + 2), ' ') : [];
 check(p && length(a) >= 20 && match(a[19], /^[1-9][0-9]{0,19}$/), 'stat');
 return {pid:int(p[1]), parentPid:int(a[1]), startTicks:a[19], raw:s};
}
function snapshot() {
 return {mono:clock(true), stat:stat('self'), status:text('/proc/self/status',8192),
         exe:fs.readlink('/proc/self/exe'), cwd:fs.readlink('/proc/self/cwd')};
}
let written=0;
function emit(row) { let s=sprintf('%J\n',row),out=fs.open('/dev/stdout','w');written+=length(s);
 check(out && length(s)<=49152 && written<=65536 && out.write(s)==length(s) && out.flush()===true && out.close()===true,'record output'); }
function owned(nonce) {
 let names=fs.lsdir('/proc'), rows=[]; check(type(names)=='array' && length(names)<=8192,'process cap');
 for(let n in names) {
  if(!match(n,/^[1-9][0-9]{0,6}$/))continue;
  let base='/proc/'+n, cmd=fs.readfile(base+'/cmdline',8193);
  if(type(cmd)!='string') { check(!fs.lstat(base),'unread cmdline'); continue; }
  check(length(cmd)<=8192,'cmdline cap');
  if(index(cmd,nonce)<0)continue;
  let s=stat(n), status=text(base+'/status',8192), exe=fs.readlink(base+'/exe');
  check(match(status,/\nUid:[ \t]+0[ \t]+0[ \t]+0[ \t]+0\n/) && type(exe)=='string','owned uid/exe');
  let last=stat(n);check(text(base+'/cmdline',8192)==cmd && last.pid==s.pid && last.startTicks==s.startTicks,'owned epoch drift');
  push(rows,{stat:s,cmdline:cmd,exe:exe,status:status}); check(length(rows)<=16,'owned cap');
 }
 return rows;
}
function stamp(s) { return s ? {dev:s.dev,inode:s.inode,uid:s.uid,gid:s.gid,mode:s.mode,nlink:s.nlink,size:s.size,mtime:s.mtime,ctime:s.ctime,type:s.type}:null; }
function hash(p) {
 check(match(p,/^\/[A-Za-z0-9_.\/-]+$/),'hash path');
 let f=fs.popen('/usr/bin/sha256sum '+p,'r');check(f,'hash open');
 let s=f.read(512), x=f.read(1), rc=f.close(), m=match(s||'',/^([a-f0-9]{64})  /);
 check(!x && rc===0 && m,'hash');return m[1];
}
function pin(p) {
 let s=stamp(fs.lstat(p));check(s && s.type=='file' && s.uid===0 && s.nlink===1 && s.size>0 && s.size<=16777216,'pin file');
 let h=hash(p);check(sprintf('%J',s)==sprintf('%J',stamp(fs.lstat(p))) && h==hash(p),'pin drift');
 return {path:p,sha256:h,identity:s};
}
// Fixed tool metadata only. A failed lstat is not evidence of absence: the
// bounded readable parent listing must independently omit the exact name.
function toolpath(p) {
 check(type(p)=='string' && length(p)<=512 && match(p,/^\/[A-Za-z0-9_.\/-]+$/),'tool path');
 let parts=[];for(let x in split(p,'/')){if(x=='' || x=='.')continue;if(x=='..'){check(length(parts)>0,'tool parent');pop(parts);}else push(parts,x);}
 return '/'+join('/',parts);
}
function toolmeta(input) {
 let chain=[],p=input;
 try {
  for(let hop=0;hop<=4;hop++) {
   p=toolpath(p);check(!filter(chain,function(v){return v.path==p;})[0],'tool link cycle');
   let cut=rindex(p,'/'),parent=cut==0?'/':substr(p,0,cut),name=substr(p,cut+1);
   let names=fs.lsdir(parent);check(type(names)=='array' && length(names)<=8192,'tool parent unread/cap');
   let s=stamp(fs.lstat(p));
   if(!s){check(index(names,name)<0,'tool lstat unread');let again=fs.lsdir(parent);check(type(again)=='array' && length(again)<=8192 && index(again,name)<0 && !fs.lstat(p),'tool absence drift');return {input:input,state:'absent',chain:chain,missing:p};}
   check(index(names,name)>=0,'tool parent drift');
   if(s.type=='link') {
    check(hop<4 && s.uid===0,'tool link bound/owner');let target=fs.readlink(p);
    check(type(target)=='string' && length(target)>0 && length(target)<=512 && match(target,/^[A-Za-z0-9_.\/-]+$/),'tool readlink');
    check(fs.readlink(p)==target && sprintf('%J',s)==sprintf('%J',stamp(fs.lstat(p))),'tool link drift');
    push(chain,{path:p,identity:s,target:target});p=substr(target,0,1)=='/'?target:parent+'/'+target;continue;
   }
   let value=pin(p);push(chain,{path:p,identity:value.identity,target:null});
   for(let link in chain)if(link.target!==null)check(fs.readlink(link.path)==link.target && sprintf('%J',link.identity)==sprintf('%J',stamp(fs.lstat(link.path))),'tool chain drift');
   return {input:input,state:'present',chain:chain,pin:value};
  }
 } catch(e) { return {input:input,state:'unread',chain:chain,error:substr(''+e,0,512)}; }
 die('source timeout probe tool loop');
}
function tools(nonce) {
 let paths=['/usr/bin/timeout','/bin/timeout','/usr/bin/coreutils','/bin/busybox','/bin/sleep','/bin/kill'],rows=[];
 for(let p in paths)push(rows,toolmeta(p));
 return {schema:1,kind:'tools',nonce:nonce,bootId:trim(text('/proc/sys/kernel/random/boot_id',128)),mono:clock(true),tools:rows};
}
// OWNED COMMON END
function loaded_exe(p) {
 // sha256sum is a child: /proc/self would identify that child, not this reader.
 let before=stat('self'), root='/proc/'+before.pid;
 check(fs.readlink(root+'/exe')==p.path && hash(root+'/exe')==p.sha256,'loaded exe');
 let after=stat('self');check(before.pid==after.pid && before.startTicks==after.startTicks,'loaded reader epoch');
 return p.sha256;
}
function mapped_span(span) {
 check(type(span)=='string' && match(span,/^[a-f0-9]{1,16}-[a-f0-9]{1,16}$/),'map span grammar');
 let parts=split(span,'-'),a=int(parts[0],16),b=int(parts[1],16);
 check(type(a)=='int' && type(b)=='int' && a>=0 && b>a,'map span range');return sprintf('%x-%x',a,b);
}
function loaded_backing(root,reader,line,span,p,v,nonce) {
 let canonical=mapped_span(span),backing=root+'/map_files/'+canonical;fs.error();let link=fs.readlink(backing),linkError=fs.error(),h=null,hashError=null,attempted=link==p;
 if(attempted){try{h=hash(backing);}catch(e){hashError=substr(''+e,0,512);}}
 if(link==p && h==v.sha256)return true;
 fs.error();let st=stamp(fs.lstat(backing)),stError=fs.error();fs.error();
 let status=fs.readfile('/proc/'+reader.pid+'/status',8193),statusError=fs.error();
 if(type(status)!='string' || length(status)>8192){status=null;statusError=statusError||'status bound';}
 emit({schema:1,kind:'runtimeBackingFailure',nonce:nonce,mono:clock(true),reader:reader,
  readerAfter:stat('self'),status:status,statusError:statusError,mapLine:substr(line,0,4096),
  mapLineBytes:length(line),mapLineTruncated:length(line)>4096,mapPath:p,span:span,canonicalSpan:canonical,backingPath:backing,
  readlink:link,readlinkError:linkError,hashAttempted:attempted,backingSha256:h,hashError:hashError,
  backingLstat:st,backingLstatError:stError,filePin:v});
 check(false,'loaded backing');
}
function runtime(nonce) {
 // Import, but do not initialize the loop or spawn children during metadata.
 let loop=require('uloop'), reader=stat('self'), root='/proc/'+reader.pid;
 let maps=text(root+'/maps',65536), files={}, selected=[];
 for(let line in split(maps,'\n')) {
  if(line=='')continue;
  let m=match(line,/^([a-f0-9]+-[a-f0-9]+) ([rwxps-]{4}) ([a-f0-9]+) ([a-f0-9]+):([a-f0-9]+) ([0-9]+)( +(.*))?$/);
  check(m,'maps grammar');let p=m[8]||null;if(!p || substr(p,0,1)!='/')continue;
  check(match(p,/^\/[A-Za-z0-9_.\/-]+$/),'mapped pathname');
  if(!files[p])files[p]=pin(p);let v=files[p];
  check(int(m[6])==v.identity.inode && int(m[4],16)==v.identity.dev.major && int(m[5],16)==v.identity.dev.minor,'mapped identity');
  loaded_backing(root,reader,line,m[1],p,v,nonce);
  push(selected,{path:p,permissions:m[2],offset:m[3],sha256:v.sha256});check(length(selected)<=128 && length(keys(files))<=16,'runtime cap');
 }
 let busy=pin('/bin/busybox'), exe=pin('/usr/bin/ucode');
 loaded_exe(exe);
 let last=stat('self');check(reader.pid==last.pid && reader.startTicks==last.startTicks,'runtime reader epoch');
 return {busybox:busy,ucode:exe,files:files,mappings:selected,maps:maps};
}
function header(nonce,mode) {
 return {schema:1,kind:'header',nonce:nonce,variant:mode,hostname:trim(text('/proc/sys/kernel/hostname',128)),
 bootId:trim(text('/proc/sys/kernel/random/boot_id',128)),kernelRelease:trim(text('/proc/sys/kernel/osrelease',128)),
 signalNumber:17,beforeInit:snapshot(),owned:owned(nonce)};
}
function hardwall(nonce) {
 emit(header(nonce,'hardwall'));sleep(3000);
 emit({schema:1,kind:'normalFinish',nonce:nonce,mono:clock(true)});
}
function callbacks(nonce) {
 let loop=require('uloop');emit(header(nonce,'timeout'));
 check(loop.init()===true,'loop init');let initialized=snapshot(),cbs=[],children=[],fired=false;
 function cb(role,rc){push(cbs,{role:role,return:rc,mono:clock(true)});}
 let a=loop.process('/bin/true',[],{},function(rc){cb('true',rc);});check(a,'true child');
 let p=a.pid();push(children,{role:'true',pid:p,stat:stat(p)});
 let b=loop.process('/bin/sh',['-c','exit 7'],{},function(rc){cb('exit7',rc);});check(b,'exit7 child');
 p=b.pid();push(children,{role:'exit7',pid:p,stat:stat(p)});
 let timer=loop.timer(1000,function(){fired=true;loop.end();});check(timer,'timer');loop.run();
 let after=snapshot();loop.done();emit({schema:1,kind:'footer',nonce:nonce,variant:'timeout',
 afterInit:initialized,afterLoop:after,children:children,callbacks:cbs,timerFired:fired,owned:owned(nonce)});
}
// OWNED SIGNAL COMMON
let ownedExec=['/usr/bin/ucode','--','-'];
function ms(t){return t[0]*1000+t[1]/1000000;}
function bits(s,k){let m=match(s,regexp('(^|\n)'+k+':[ \t]+([a-fA-F0-9]{16})(\n|$)'));check(m,'signal mask '+k);return int(m[2],16);}
function process(p){
 let a=stat(p),base='/proc/'+a.pid,v={stat:a,exe:fs.readlink(base+'/exe'),cmdline:text(base+'/cmdline',8192),status:text(base+'/status',8192)};
 let b=stat(p);check(a.pid==b.pid && a.startTicks==b.startTicks && a.parentPid==b.parentPid && text(base+'/cmdline',8192)==v.cmdline && fs.readlink(base+'/exe')==v.exe && match(v.status,/(^|\n)Uid:[ \t]+0[ \t]+0[ \t]+0[ \t]+0\n/),'process epoch/root');return v;
}
function exact(p,n,role,parent,ticks){
 let v=process(p),prefix=join('\x00',ownedExec)+'\x00'+n+'\x00'+role+'\x00';
 check(v.exe==fs.readlink('/proc/self/exe') && substr(v.cmdline,0,length(prefix))==prefix && substr(v.cmdline,-1)=='\x00' && v.stat.parentPid==parent && (!ticks || v.stat.startTicks==ticks),'owned signal identity');return v;
}
function current(v){let p='/proc/'+v.stat.pid;if(!fs.lstat(p))return false;let x=process(v.stat.pid);check(x.stat.startTicks==v.stat.startTicks && x.stat.parentPid==v.stat.parentPid && x.exe==v.exe && x.cmdline==v.cmdline,'changed owned epoch');return true;}
function safe_emit(v){try{emit(v);}catch(e){}}
function kill_call(v,n,role,sig){
 check(current(v),'signal target gone');
 // The fixed child reports its own kernel epoch, then execs pinned kill. Core
 // system waits/reaps this exact child synchronously; no active uloop here.
 let cmd='IFS= read -r s < /proc/$$/stat || exit 98; printf "bm-owned-kill %s %s %s\\n" "$1" "$2" "$s"; exec /bin/kill "-$2" "$3"';
 let before=clock(true),rc=system(['/bin/sh','-c',cmd,'bm-owned-kill',n,sig,''+v.stat.pid]);
 safe_emit({schema:2,kind:'signal',nonce:n,role:role,signal:sig,issuer:stat('self'),target:v.stat,before:before,mono:clock(true),return:rc});check(rc===0,'owned kill return');
}
function send(v,n,role,sig){exact(v.stat.pid,n,role,v.stat.parentPid,v.stat.startTicks);kill_call(v,n,role,sig);}
function await_handler(p,n,role,parent,ticks,mask){
 let begin=clock(true),v;
 while(ms(clock(true))-ms(begin)<1000){v=exact(p,n,role,parent,ticks);if((bits(v.status,'SigCgt')&mask)==mask && !(bits(v.status,'SigBlk')&mask) && !(bits(v.status,'SigIgn')&mask))return {row:v,begin:begin,end:clock(true)};sleep(50);}
 die('source timeout probe handler not ready');
}
// OWNED WATCHDOG
function watch(n,mode,parent,start){
 let cancelled=false,handler=function(){cancelled=true;};check(signal('TERM',handler)===handler && signal('HUP','ignore')==='ignore' && signal('PIPE','ignore')==='ignore','watch signals');
 let me=process('self'),par=process(parent),target=null,armed=null,stopped=false;
 check(me.stat.parentPid==parent && par.cmdline=='/bin/sh\x00-s\x00--\x00'+n+'\x00'+mode+'\x00' && !(bits(me.status,'SigBlk')&16384),'watch parent/mask');
 safe_emit({schema:2,kind:'watchReady',nonce:n,mode:mode,self:me,parent:par,launch:start,mono:clock(true)});
 while(!cancelled && ms(clock(true))-ms(start)<17000){
  if(!target){
   let found=[];for(let v in owned(n))if(v.stat.parentPid==parent && v.exe==me.exe && v.cmdline==join('\x00',ownedExec)+'\x00'+n+'\x00owned-target-'+mode+'\x00')push(found,v);
   check(length(found)<=1,'ambiguous target');
   if(length(found)==1 && (bits(found[0].status,'SigCgt')&512) && !(bits(found[0].status,'SigBlk')&512) && !(bits(found[0].status,'SigIgn')&512)){
    target=exact(found[0].stat.pid,n,'owned-target-'+mode,parent,found[0].stat.startTicks);send(target,n,'owned-target-'+mode,'USR1');armed=clock(true);
   }
  }
  if(mode=='hardwall' && target && !stopped && ms(clock(true))-ms(armed)>=1000){check(current(target),'wall target gone');send(target,n,'owned-target-'+mode,'KILL');stopped=true;}
  sleep(50);
 }
 if(!cancelled){if(target && current(target))send(target,n,'owned-target-'+mode,'KILL');if(current(par))kill_call(par,n,'coordinator','KILL');}
 safe_emit({schema:2,kind:'watchEnd',nonce:n,mode:mode,self:stat('self'),mono:clock(true),cancelled:cancelled,forced:!cancelled,stopped:stopped,target:target?target.stat:null,armed:armed});exit(cancelled?0:1);
}
// OWNED TARGET
function gated(n,mode){
 let armed=false,h=function(){armed=true;},begin=clock(true);check(signal('USR1',h)===h,'arm handler');
 emit({schema:2,kind:'targetGate',nonce:n,mode:mode,self:process('self'),mono:begin});
 while(!armed && ms(clock(true))-ms(begin)<1000)sleep(50);
 check(armed && ms(clock(true))-ms(begin)<=1000,'arm bound');
 emit({schema:2,kind:'targetArmed',nonce:n,mode:mode,self:stat('self'),mono:clock(true)});
 if(mode=='hardwall'){sleep(3000);emit({schema:2,kind:'normalFinish',nonce:n,mono:clock(true)});}
 else callbacks(n);
}
function fixture(n){
 let flags=[],a=function(){push(flags,'USR1');},b=function(){push(flags,'TERM');};
 check(signal('USR1',a)===a && signal('TERM',b)===b,'fixture handlers');let begin=clock(true);
 emit({schema:2,kind:'fixtureReady',nonce:n,self:process('self'),parent:process(stat('self').parentPid),mono:begin});
 while(ms(clock(true))-ms(begin)<1000)sleep(50);
 emit({schema:2,kind:'fixtureEnd',nonce:n,self:stat('self'),mono:clock(true),flags:flags});
}
// OWNED PARTS END
// ENTRY: native tests execute the exact functions above separately, not this
// test-VM-only entry or any fixture pretending to implement actual uloop.
check(length(ARGV)==2 && match(ARGV[0],/^[a-f0-9]{32}$/),'arguments');
let hostname=trim(text('/proc/sys/kernel/hostname',128));
check(hostname=='bm-upgrade-acceptance' || hostname=='bm-scale-s500','target');
check(fs.readlink('/proc/self/exe')=='/usr/bin/ucode','interpreter');
if(ARGV[1]=='tools')emit(tools(ARGV[0]));
else if(ARGV[1]=='inventory')emit({schema:1,kind:'runtime',nonce:ARGV[0],bootId:trim(text('/proc/sys/kernel/random/boot_id',128)),runtime:runtime(ARGV[0])});
else if(ARGV[1]=='hardwall')hardwall(ARGV[0]);
else if(ARGV[1]=='timeout')callbacks(ARGV[0]);
else die('source timeout probe mode');
