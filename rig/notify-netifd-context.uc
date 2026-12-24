// Fixed upgrade-only sampled identity reader. No connection or mutation.
// The host independently pins ELF bodies, decodes raw fields and joins graphs.
import * as fs from 'fs';
const LIMITS={bytes:65536,recordBytes:32768,reads:32,memoryBytes:512,seconds:2};
const MAX_ADDRESS=0x7fffffffffff;
const NETIFD_SHA='295bf6bf57d55738287af7b619951bd96d8c957319cb6b7fe9505e9a9e1bcb08';
const LIB_SHA='08e2db53e069e9248c5a495543ce34367f53838a9855ffbaa25fc277a87f9206';
const LIB='/lib/libubus.so.20251202';
const LAYOUT='netifd295-libubus08e2-x86_64-le-exec-v1';
let started=clock(true), output=null, mem=null, emitted=0, reads=0, memoryBytes=0;
let scan=0, maps=[], expected=null;
function need(ok,why){if(!ok)die('netifd context '+why);}
function elapsed(){let n=clock(true);return (n[0]-started[0])*1000000000+n[1]-started[1];}
function budget(){let n=elapsed();need(n>=0&&n<=LIMITS.seconds*1000000000,'clock budget');}
function emit(row,terminal){
 // Reserve a refused footer, not a maximum-sized success identity twice.
 // A 512-byte error needs at most 3072 JSON bytes; fixed fields fit the rest.
 // Success still emits the entire closing identity under both original caps.
 let line=sprintf('%J\n',row), cap=terminal?LIMITS.bytes:LIMITS.bytes-4096;
 need(length(line)<=LIMITS.recordBytes&&emitted+length(line)<=cap,'transcript cap');
 need(output&&output.write(line)==length(line)&&output.flush()===true,'transcript write');emitted+=length(line);
}
function bounded(p,n){
 budget();let f=fs.open(p,'r');need(f,'bounded open');let v=f.read(n+1),c=f.close();
 need(type(v)=='string'&&length(v)<=n&&c===true,'bounded read/close');budget();return v;
}
function prefix(p,n){budget();let f=fs.open(p,'r');need(f,'prefix open');let v=f.read(n),c=f.close();need(type(v)=='string'&&length(v)===n&&c===true,'prefix read/close');budget();return v;}
function hexbytes(v){let chunks=[],one='';for(let i=0;i<length(v);i++){
 one+=sprintf('%02x',ord(v,i));if(i%64==63){push(chunks,one);one='';budget();}}
 if(length(one))push(chunks,one);return join('',chunks);
}
function le(v,p,n){let x=0;for(let i=n-1;i>=0;i--)x=x*256+ord(v,p+i);need(type(x)=='int'&&x>=0,'little endian integer');return x;}
function same(a,b){return sprintf('%J',a)==sprintf('%J',b);}
function typed_request(r,raw){
 need(type(r)=='object'&&length(keys(r))==12&&type(r.schema)=='int'&&r.schema===1&&
  r.hostname in ['bm-upgrade-acceptance','bm-scale-s500']&&r.libPath==LIB&&r.checkpoint in ['before','ready','closing'],'request scope');
 need(type(r.runId)=='string'&&match(r.runId,/^[a-f0-9]{32}$/)&&type(r.bootId)=='string'&&
  match(r.bootId,/^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$/)&&
  type(r.startTicks)=='string'&&match(r.startTicks,/^[1-9][0-9]{0,19}$/)&&
  type(r.socketInode)=='string'&&match(r.socketInode,/^[1-9][0-9]{0,19}$/)&&
  type(r.argvSha256)=='string'&&match(r.argvSha256,/^[a-f0-9]{64}$/),'request strings');
 need(type(r.pid)=='int'&&r.pid>0&&r.pid<=4194304&&type(r.fd)=='int'&&r.fd>=0&&r.fd<=1048576&&
  type(r.tracerPid)=='int'&&r.tracerPid>=0&&r.tracerPid<=4194304,'request integers');
 // Fixed canonical grammar rejects duplicate keys, unknown keys and escapes.
 let canonical=sprintf('{"schema":1,"runId":"%s","checkpoint":"%s","hostname":"%s","bootId":"%s","pid":%d,"startTicks":"%s","fd":%d,"socketInode":"%s","argvSha256":"%s","tracerPid":%d,"libPath":"%s"}\n',
  r.runId,r.checkpoint,r.hostname,r.bootId,r.pid,r.startTicks,r.fd,r.socketInode,r.argvSha256,r.tracerPid,r.libPath);
 need(raw==canonical,'canonical request/duplicate keys');return r;
}
function request_input(){
 need(length(ARGV)<=1,'zero or one canonical request argument');let raw;
 if(length(ARGV)===1){raw=ARGV[0];need(type(raw)=='string'&&length(raw)>0&&length(raw)<=1024,'request argument cap');}
 else raw=bounded('/dev/stdin',4096);
 return typed_request(json(raw),raw);
}
function stamp(s){need(s&&s.dev&&s.type=='file','regular backing');return {major:s.dev.major,minor:s.dev.minor,
 inode:s.inode,size:s.size,uid:s.uid,gid:s.gid,mode:s.mode,nlink:s.nlink,mtime:s.mtime,ctime:s.ctime};}
function hash(p){
 budget();let f=fs.popen('/usr/bin/sha256sum '+p,'r');need(f,'hash open');let s=f.read(512),x=f.read(1),rc=f.close();
 let m=match(s||'',/^([a-f0-9]{64})  /);need(!x&&rc===0&&m,'hash read/exit');budget();return m[1];
}
function pin(p,wanted,size,mode){
 let a=stamp(fs.lstat(p));need(a.uid===0&&a.gid===0&&a.nlink===1&&a.size===size&&a.mode===mode,'file metadata');
 let h=hash(p);need(h==wanted&&same(a,stamp(fs.lstat(p)))&&hash(p)==h,'file hash/drift');return a;
}
function setmaps(raw){
 maps=[];need(length(raw)>0&&length(raw)<=16384&&substr(raw,length(raw)-1)=='\n','maps cap/closure');
 let lines=split(raw,'\n');need(pop(lines)===''&&length(lines)>0,'maps terminal newline');
 for(let line in lines){
  let m=match(line,/^([0-9a-f]+)-([0-9a-f]+) ([r-][w-][x-][ps]) ([0-9a-f]+) ([0-9a-f]+):([0-9a-f]+) ([0-9]+)( +(.*))?$/);need(m,'maps grammar');
  let r={start:int(m[1],16),end:int(m[2],16),perms:m[3],offset:int(m[4],16),major:int(m[5],16),minor:int(m[6],16),inode:int(m[7]),path:m[9]||null};
  need(r.start>0&&r.end>r.start&&r.end<=MAX_ADDRESS+1&&r.start%4096===0&&r.end%4096===0&&r.offset%4096===0&&
   (!length(maps)||r.start>=maps[length(maps)-1].end),'maps order/range');push(maps,r);
 }
 need(length(maps)>0&&length(maps)<=256,'maps count');
}
function preparse_maps(raw,phase,pid,boot,exeSha){
 emit({kind:'identity-raw',schema:1,phase:phase,pid:pid,bootId:boot,exeSha256:exeSha,
  libSha256:LIB_SHA,maps:raw,at:clock(true)},false);setmaps(raw);
}
function elf_loads(body,kind){
 need(length(body)>=64&&substr(body,0,7)=='\x7fELF\x02\x01\x01'&&le(body,16,2)===kind&&le(body,18,2)===62&&le(body,20,4)===1,'ELF format');
 let count=le(body,56,2);need(le(body,32,8)===64&&le(body,52,2)===64&&le(body,54,2)===56&&count>0&&count<=16&&length(body)===64+56*count,'ELF headers');
 let out=[];for(let i=0;i<count;i++){
  let p=64+i*56;if(le(body,p,4)!==1)continue;
  let f=le(body,p+4,4),o=le(body,p+8,8),v=le(body,p+16,8),s=le(body,p+32,8),m=le(body,p+40,8);
  need(f in [4,5,6]&&s>0&&s<=m&&le(body,p+48,8)===4096&&o%4096===v%4096&&v+m<=MAX_ADDRESS+1,'ELF segment');push(out,{flags:f,offset:o,address:v,size:s,memory:m});
 }need(length(out)>0&&length(out)<=8,'ELF segments');return out;
}
function mapped_elf(path,backing,segments,exec){
 let chosen=[],starts=[],used={};for(let r in maps)if(r.path==path){
  need(r.major===backing.major&&r.minor===backing.minor&&r.inode===backing.inode,'map backing');push(chosen,r);
  if(r.offset===0)push(starts,r.start-segments[0].address);
 }
 need(length(chosen)>0&&segments[0].offset===0&&segments[0].address===(exec?0x400000:0)&&length(starts)===1&&
  (exec?starts[0]===0:starts[0]>0&&starts[0]%4096===0),'ELF bias');let bias=starts[0];
 for(let s in segments){
  let begin=bias+s.address,fileEnd=begin+s.size,end=begin+s.memory,p=begin;
  while(p<end){budget();let found=[];for(let r in maps)if(r.start<=p&&p<r.end)push(found,r);need(length(found)===1,'unmapped segment');let r=found[0];
   need(substr(r.perms,0,1)=='r'&&substr(r.perms,2,1)==((s.flags&1)?'x':'-'),'ELF map permissions');
   need(substr(r.perms,3,1)=='p'&&((s.flags&2)||substr(r.perms,1,1)=='-'),'ELF private/write permissions');
   let rounded=int((fileEnd+4095)/4096)*4096;
   if(p<rounded){need(r.path==path&&r.major===backing.major&&r.minor===backing.minor&&r.inode===backing.inode&&r.offset+p-r.start===s.offset+p-begin,'ELF file offset');used[''+r.start]=true;}
   else need(s.flags===6&&r.path==null&&r.major===0&&r.minor===0&&r.inode===0&&r.offset===0&&r.perms=='rw-p','ELF BSS');
   let boundary=p<fileEnd?fileEnd:rounded;p=min(end,r.end,boundary>p?boundary:end);
  }
 }need(length(keys(used))===length(chosen),'extra file mapping');return bias;
}
function identity(phase){
 let r=expected,root='/proc/'+r.pid,host=trim(bounded('/proc/sys/kernel/hostname',128)),boot=trim(bounded('/proc/sys/kernel/random/boot_id',64));
 need(host==r.hostname&&boot==r.bootId,'hostname/boot');let stat=bounded(root+'/stat',4096),cut=rindex(stat,') ');
 need(index(stat,''+r.pid+' (netifd) ')===0&&cut===length(''+r.pid)+8&&split(substr(stat,cut+2),' ')[19]==r.startTicks,'PID/start epoch');
 let status=bounded(root+'/status',8192),reader=bounded('/proc/self/status',8192),tracer=match(status,/\nTracerPid:[ \t]+([0-9]+)\n/);
 need(match(status,/\nUid:[ \t]+0[ \t]+0[ \t]+0[ \t]+0\n/)&&match(reader,/\nUid:[ \t]+0[ \t]+0[ \t]+0[ \t]+0\n/)&&tracer&&int(tracer[1])===r.tracerPid,'UID/tracer');
 let tasks=sort(fs.lsdir(root+'/task')||[]);need(same(tasks,[''+r.pid]),'single task');
 need(fs.readlink(root+'/exe')=='/sbin/netifd'&&hash(root+'/cmdline')==r.argvSha256,'executable/argv');
 let exe=pin('/sbin/netifd',NETIFD_SHA,229051,493),lib=pin(LIB,LIB_SHA,28874,420),loaded=hash(root+'/exe');need(loaded==NETIFD_SHA,'loaded exe hash');
 need(same(exe,stamp(fs.stat(root+'/exe'))),'loaded exe backing');
 let rawmaps=bounded(root+'/maps',16384);
 // Preserve actual bounded bytes before a grammar/layout refusal can abort.
 preparse_maps(rawmaps,phase,r.pid,boot,loaded);
 let eh=prefix(root+'/exe',736),lh=prefix(LIB,624);
 mapped_elf('/sbin/netifd',exe,elf_loads(eh,2),true);mapped_elf(LIB,lib,elf_loads(lh,3),false);
 let mapped=[];for(let row in maps)if(row.path==LIB){
  let range=sprintf('%x-%x',row.start,row.end),p=root+'/map_files/'+range;
  need(fs.readlink(p)==LIB&&same(stamp(fs.stat(p)),lib)&&hash(p)==LIB_SHA,'loaded library backing');push(mapped,{range:range,sha256:LIB_SHA});
 }
 need(length(mapped)>0&&length(mapped)<=16,'library mapping count');
 let link=fs.readlink(root+'/fd/'+r.fd),fi=bounded(root+'/fdinfo/'+r.fd,2048);
 need(link=='socket:['+r.socketInode+']','socket FD');let flags=match(fi,/(^|\n)flags:[ \t]+([0-7]+)\n/),ino=match(fi,/(^|\n)ino:[ \t]+([0-9]+)\n/);
 need(flags&&(int(flags[2],8)&0x80000)&&ino&&ino[2]==r.socketInode,'CLOEXEC/inode');
 let unix=bounded(root+'/net/unix',262144),sockets=[];for(let line in split(unix,'\n')){
  let words=split(trim(line),/[ \t]+/);if(length(words)>=7&&words[6]==r.socketInode){need(length(line)<=512&&(length(words)===7||length(words)===8)&&words[4]=='0001'&&words[5]=='03','connected stream');push(sockets,line);}
 }need(length(sockets)===1,'socket row cardinality');budget();
 return {hostname:host,bootId:boot,pid:r.pid,stat:stat,status:status,readerStatus:reader,tasks:tasks,
  exePath:'/sbin/netifd',exeBacking:exe,exeRootSha256:NETIFD_SHA,exeLoadedSha256:loaded,exeHeaderHex:hexbytes(eh),argvSha256:r.argvSha256,
  libPath:LIB,libBacking:lib,libRootSha256:LIB_SHA,libHeaderHex:hexbytes(lh),libMappings:mapped,
  maps:rawmaps,fdLink:link,fdInfo:fi,socketRows:sockets};
}
function stable(i){return {hostname:i.hostname,bootId:i.bootId,pid:i.pid,tasks:i.tasks,exePath:i.exePath,
 exeBacking:i.exeBacking,exeRootSha256:i.exeRootSha256,exeLoadedSha256:i.exeLoadedSha256,exeHeaderHex:i.exeHeaderHex,
 argvSha256:i.argvSha256,libPath:i.libPath,libBacking:i.libBacking,libRootSha256:i.libRootSha256,
 libHeaderHex:i.libHeaderHex,libMappings:i.libMappings,maps:i.maps,fdLink:i.fdLink,fdInfo:i.fdInfo,socketRows:i.socketRows};}
function readmem(a,n,writable){
 need(type(a)=='int'&&a>0&&a<=MAX_ADDRESS&&type(n)=='int'&&n>0&&n<=128&&a+n<=MAX_ADDRESS+1,'memory address/size');
 let allowed=false;for(let r in maps)if(r.start<=a&&a+n<=r.end&&substr(r.perms,0,1)=='r'&&(!writable||substr(r.perms,1,1)=='w'))allowed=true;
 need(allowed,'memory map');need(reads<LIMITS.reads&&memoryBytes+n<=LIMITS.memoryBytes,'memory cap');budget();
 let data=null,error=null;if(mem.seek(a,0)!==true)error='seek';else {data=mem.read(n);if(type(data)!='string'||length(data)!==n)error='short/unread';}
 let ordinal=reads++;memoryBytes+=type(data)=='string'?length(data):0;
 emit({kind:'read',scan:scan,ordinal:ordinal,address:sprintf('0x%x',a),requested:n,rawHex:type(data)=='string'?hexbytes(data):null,error:error},false);
 need(error===null,'memory read');budget();return data;
}
function project(){
 let p=le(readmem(0x438280,8,true),0,8);need(p>0&&p<=MAX_ADDRESS&&p%8===0,'context pointer');
 let fd=le(readmem(p+0x58,4,true),0,4),client=le(readmem(p+0x90,4,true),0,4);
 let name=le(readmem(0x437458,8,true),0,8),id=le(readmem(0x437460,4,true),0,4);
 need(name===0x42724d,'aggregate name pointer');let text=readmem(0x42724d,18,false);
 need(fd===expected.fd&&client>=2&&client<=0xffffffff&&id>0&&id<=0xffffffff&&length(text)===18&&
  substr(text,0,17)=='network.interface'&&ord(text,17)===0,'projected fields');
 return {context:p,fd:fd,client:client,name:name,id:id,text:hexbytes(text)};
}
let error=null,opening=null,closing=null;
try {
 output=fs.open('/dev/stdout','w');need(output,'stdout');expected=request_input();
 opening=identity('opening');budget();emit({kind:'header',schema:1,layout:LAYOUT,request:expected,limits:LIMITS,started:started,identity:opening},false);
 mem=fs.open('/proc/'+expected.pid+'/mem','r');need(mem,'read-only process memory open');
 scan=0;let first=project();scan=1;let second=project();need(same(first,second),'paired context drift');
 need(mem.close()===true,'memory close');mem=null;closing=identity('closing');need(same(stable(opening),stable(closing)),'identity/maps drift');budget();
} catch(e){error=substr(''+e,0,512);}
if(mem){try{if(mem.close()!==true&&error===null)error='memory close refused';}catch(e){if(error===null)error='memory close error';}}
try {
 emit({kind:'footer',schema:1,finished:clock(true),complete:error===null,reads:reads,memoryBytes:memoryBytes,
  bytesBeforeFooter:emitted,identity:closing,error:error},true);need(output.close()===true,'stdout close');
}catch(e){die('netifd context transcript closure refused');}
exit(error===null?0:1);
