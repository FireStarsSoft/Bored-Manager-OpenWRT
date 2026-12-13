// Read-only diagnostic, exact ubusd9f811 layout. No ubus connection or mutation.
// Host decoder MUST verify executable bytes, owner epoch and every graph link.
import * as fs from 'fs';
// The paired 500-WAN reference graph needs 28,266 uncached reads. Each scan
// retains its own cache, so the second sample cannot borrow the first sample.
const LIMITS = { bytes:3145728, recordBytes:335872, reads:32768, memoryBytes:524288,
 clients:256, objects:2048, subscriptions:128, reverse:2048, stringBytes:256, seconds:2 };
const TRAVERSAL_STEPS = 20000;
const MAX_ADDRESS = 0x7fffffffffff;
let output = fs.open('/dev/stdout','w'), mem = null, emitted = 0, reads = 0, memoryBytes = 0;
let started = clock(true), currentScan = 0, cache = {}, maps = [], bias = 0, initial = null;
let traversalSteps=0, listCache={};
function need(ok, reason) { if (!ok) die(reason); }
function elapsed() {
 let now = clock(true);
 return (now[0]-started[0])*1000000000 + now[1]-started[1];
}
function budget() { let n=elapsed(); need(n>=0 && n<=LIMITS.seconds*1000000000,'pair time cap'); }
function emit(row, terminal) {
 let line=sprintf('%J\n',row), limit=terminal ? LIMITS.bytes : LIMITS.bytes-LIMITS.recordBytes;
 need(length(line)<=LIMITS.recordBytes && emitted+length(line)<=limit,'transcript byte cap');
 need(output && output.write(line)==length(line) &&
  (!(terminal || row.kind=='header') || output.flush()===true),'transcript write/flush');
 emitted+=length(line);
}
function bounded(path, cap) {
 let f=fs.open(path,'r'); need(f,'metadata open');
 let data=f.read(cap+1), closed=f.close();
 need(type(data)=='string' && length(data)<=cap && closed===true,'metadata read/cap/close');
 return data;
}
function hexbytes(data) {
 // Fixed small chunks avoid quadratic concatenation for the bounded ELF body.
 let chunks=[], one='';
 for(let i=0;i<length(data);i++) {
  one+=sprintf('%02x',ord(data,i));
  if(i%64==63) { push(chunks,one); one=''; budget(); }
 }
 if(length(one)) push(chunks,one);
 return join('',chunks);
}
function le(data, off, n) {
 let out=0; for(let i=n-1;i>=0;i--) out=out*256+ord(data,off+i);
 need(type(out)=='int' && out>=0,'integer decode'); return out;
}
function identity(pid) {
 let s=fs.stat('/proc/'+pid+'/exe'); need(s && s.type=='file' && s.dev,'executable stat');
 return { pid:pid, bootId:trim(bounded('/proc/sys/kernel/random/boot_id',64)),
  stat:bounded('/proc/'+pid+'/stat',8192), exePath:fs.readlink('/proc/'+pid+'/exe'),
  exeBacking:{major:s.dev.major,minor:s.dev.minor,inode:s.inode,size:s.size},
  exeHex:hexbytes(bounded('/proc/'+pid+'/exe',131072)), maps:bounded('/proc/'+pid+'/maps',65536) };
}
function setmaps(raw,path) {
 maps=[]; let candidates=[];
 let lines=split(raw,'\n'); if(lines[length(lines)-1]=='') pop(lines);
 need(length(lines)>0,'maps parse');
 for(let line in lines) {
  let m=match(line,/^([0-9a-f]+)-([0-9a-f]+) ([r-][w-][x-][ps]) ([0-9a-f]+) ([0-9a-f]+:[0-9a-f]+) ([0-9]+)( +(.*))?$/);
  need(m,'maps parse');
  let row={ start:int(m[1],16), end:int(m[2],16), readable:substr(m[3],0,1)=='r' };
  need(row.start>0 && row.end>row.start && row.end<=MAX_ADDRESS+1,'maps range');
  push(maps,row);
  let name=m[8]||null;
  if(name==path && int(m[4],16)==0) push(candidates,row.start);
 }
 need(length(candidates)==1,'unique executable offset-zero mapping'); bias=candidates[0];
}
function readmem(a,n,unaligned) {
 need(type(a)=='int' && a>0 && a<=MAX_ADDRESS && type(n)=='int' && n>0 && n<=256 &&
  a+n<=MAX_ADDRESS+1 && (unaligned || a%8==0),'memory pointer/size/alignment');
 let key=sprintf('0x%x',a);
 if(exists(cache,key)) { need(length(cache[key])==n,'overlapping read shape'); return cache[key]; }
 need(reads<LIMITS.reads && memoryBytes+n<=LIMITS.memoryBytes,'memory read cap');
 budget(); let readable=false;
 for(let row in maps) if(row.readable && row.start<=a && a+n<=row.end) readable=true;
 need(readable,'memory mapping unreadable');
 if(mem.seek(a,0)!==true) {
  emit({kind:'read-error',scan:currentScan,address:key,requested:n,data:null,error:'seek'},false);
  die('memory seek');
 }
 let data=mem.read(n);
 if(type(data)!='string' || length(data)!=n) {
  emit({kind:'read-error',scan:currentScan,address:key,requested:n,
   data:type(data)=='string' ? hexbytes(data) : null,error:'short/unread'},false);
  die('memory short read');
 }
 cache[key]=data; reads++; memoryBytes+=n;
 emit({kind:'read',scan:currentScan,address:key,data:hexbytes(data)},false);
 return data;
}
function str(a) {
 let out=''; for(let i=0;i<LIMITS.stringBytes;i++) {
  let data=readmem(a+i,1,true); if(ord(data,0)==0) return out; out+=data;
 } die('path string cap');
}
function tree(a,cap) {
 let header=readmem(a,29,false), p=le(header,0,8), count=le(header,24,4), nodes=[], seen={};
 need(count<=cap && ord(header,28)==0,'tree count cap/duplicates');
 for(let i=0;i<count;i++) {
  need(p!=a && !exists(seen,sprintf('%x',p)),'tree cycle/end'); seen[sprintf('%x',p)]=true;
  let data=readmem(p,64,false); push(nodes,p); p=le(data,0,8);
 }
 need(p==a,'tree terminal/count'); return nodes;
}
function subscriptions(head,offset,cap) {
 let key=sprintf('%x:%d',head,offset);
 if(exists(listCache,key)) { need(length(listCache[key])<=cap,'subscription cached cap'); return listCache[key]; }
 let header=readmem(head,16,false), p=le(header,0,8), rows=[], seen={};
 while(p!=head) {
  need(++traversalSteps<=TRAVERSAL_STEPS,'subscription traversal cap'); budget();
  need(length(rows)<cap && p>=offset && !exists(seen,sprintf('%x',p)),'subscription cycle/cap');
  seen[sprintf('%x',p)]=true;
  let base=p-offset, data=readmem(base,48,false);
  push(rows,{base:base,subscriber:le(data,32,8),target:le(data,40,8)}); p=le(data,offset,8);
 }
 listCache[key]=rows;
 return rows;
}
function scan() {
 cache={}; listCache={}; traversalSteps=0;
 let clients=tree(bias+0x93a0,LIMITS.clients);
 for(let a in clients) readmem(a+72,4,false);
 let objects=tree(bias+0x92a0,LIMITS.objects), aggregates=[];
 for(let a in objects) {
  let key=le(readmem(a+176,8,false),0,8); readmem(a+192,8,false);
  if(key && str(key)=='network.interface') push(aggregates,a);
 }
 need(length(aggregates)==1,'aggregate cardinality');
 let selected=subscriptions(aggregates[0]+96,0,LIMITS.subscriptions);
 for(let row in selected) {
  let reverse=subscriptions(row.subscriber+112,16,LIMITS.reverse);
  for(let other in reverse) subscriptions(other.target+96,0,LIMITS.reverse);
 }
 budget();
}
let error=null, closing=null;
try {
 need(length(ARGV)==1 && match(ARGV[0],/^[1-9][0-9]{0,9}$/),'one bounded PID argument');
 let pid=int(ARGV[0]); need(pid<=2147483647,'PID range');
 need(match(bounded('/proc/self/status',8192),/\nUid:[ \t]+0[ \t]+0[ \t]+0[ \t]+0\n/),'reader root identity');
 initial=identity(pid);
 need(initial.exePath in ['/sbin/ubusd','/usr/sbin/ubusd'],'ubusd executable path');
 emit({kind:'header',schema:1,started:started,limits:LIMITS,identity:initial},false);
 setmaps(initial.maps,initial.exePath); budget();
 mem=fs.open('/proc/'+pid+'/mem','r'); need(mem,'read-only process memory open');
 for(let i=0;i<2;i++) { currentScan=i; scan(); }
 need(mem.close()===true,'memory close'); mem=null;
 closing=identity(pid); budget();
} catch(e) { error=substr(''+e,0,512); }
if(mem) { try { if(mem.close()!==true && error===null) error='memory close refused'; } catch(e) { if(error===null) error='memory close error'; } }
try {
 emit({kind:'footer',schema:1,finished:clock(true),complete:error===null,reads:reads,
  memoryBytes:memoryBytes,identity:closing,error:error},true);
 need(output.close()===true,'transcript close');
} catch(e) { die('subscriber transcript closure refused'); }
exit(error===null ? 0 : 1);
