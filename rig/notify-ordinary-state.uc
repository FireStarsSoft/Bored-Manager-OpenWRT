// Fixed bounded read-only projection for the ordinary fixture owner.
import * as fs from 'fs';
import { connect } from 'ubus';
function check(ok, why) { if (!ok) die('ordinary state: ' + why); }
function same(a,b) { return sprintf('%J',a) == sprintf('%J',b); }
function text(path, cap) {
 let v=fs.readfile(path,cap+1);check(type(v)=='string'&&length(v)<=cap,'unread/capped '+path);return v;
}
function command(value,cap) {
 let f=fs.popen(value,'r');check(f,'command open');let out=f.read(cap+1),extra=f.read(1),rc=f.close();
 check(type(out)=='string'&&length(out)<=cap&&!extra&&rc===0,'command failed/capped '+value);return out;
}
function metadata(v) { return v?{type:v.type,dev:v.dev,inode:v.inode,uid:v.uid,gid:v.gid,mode:v.mode,nlink:v.nlink,size:v.size,mtime:v.mtime,ctime:v.ctime}:null; }
function pin(path,cap,body) {
 let before=metadata(fs.lstat(path));check(before&&before.type=='file'&&before.uid===0&&before.nlink===1&&before.size<=cap,'regular '+path);
 let value=body?text(path,cap):null,line=command('/usr/bin/sha256sum '+path,512),m=match(line,/^([a-f0-9]{64})  /);
 check(m&&same(before,metadata(fs.lstat(path))),'changed '+path);
 return {path:path,identity:before,sha256:m[1],body:value};
}
let host=trim(text('/proc/sys/kernel/hostname',128)),boot=trim(text('/proc/sys/kernel/random/boot_id',128));
check((host in ['bm-upgrade-acceptance','bm-scale-s500'])&&host==ARGV[0]&&match(boot,/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/),'target');
let bus=connect(null,5);check(bus,'bus');
function call(object,method,args) {
 let result=bus.call(object,method,args),error=bus.error(true);
 check((error==null||error===0)&&type(result)=='object','RPC '+object+'.'+method);return result;
}
let publisher=call('network.interface.loopback','status',{});
check(publisher.up===true&&publisher.l3_device=='lo','original publisher');
let service=call('service','list',{}),processes={};
function processStat(value,pid) {
 let numericPid=type(pid)=='string'&&match(pid,/^[1-9][0-9]{0,6}$/)&&int(pid)<=4194304;
 let bounded=type(value)=='string'&&length(value)<=8192;
 let cut=bounded?rindex(value,') '):-1,tail=cut>=0?split(substr(value,cut+2),' '):[];
 let state=length(tail)>0?tail[0]:'',parent=length(tail)>1?tail[1]:'';
 let valid=numericPid&&bounded&&index(value,pid+' (')===0&&cut>=length(pid)+2&&
   match(state,/^[RSDZTtXxKWPI]$/)&&match(parent,/^(0|[1-9][0-9]{0,6})$/)&&int(parent)<=4194304&&
   length(tail)>=20&&match(tail[19],/^(0|[1-9][0-9]{0,19})$/);
 check(valid,sprintf('process stat malformed pid=%s bytes=%d delimiter=%d state=%s',
   numericPid?pid:'invalid',type(value)=='string'?length(value):-1,cut,
   match(state,/^[A-Za-z]$/)?state:'invalid'));
 return {pid:int(pid),state:state,ppid:int(parent)};
}
function proc(pid,expected) {
 check(type(pid)=='int'&&pid>0&&pid<=4194304,'PID');let root='/proc/'+pid;
 let first=text(root+'/stat',8192),cut=rindex(first,') '),status=text(root+'/status',8192);
 check(cut>=0,'stat');let ticks=split(substr(first,cut+2),' ')[19],exe=fs.readlink(root+'/exe');
 check(match(ticks||'',/^[1-9][0-9]{0,19}$/)&&type(exe)=='string'&&match(exe,/^\/[A-Za-z0-9_./-]+$/)&&index(exe,'..')<0,'process identity');
 if(expected)check(exe==expected,'process executable');
 let uids=match(status,/\nUid:[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]+([0-9]+)\n/);
 check(uids,'UIDs');let argv=text(root+'/cmdline',2048),argvSha=command('/usr/bin/sha256sum '+root+'/cmdline',512);
 let binary=pin(exe,16777216,false),last=text(root+'/stat',8192),end=rindex(last,') ');
 check(end>=0&&split(substr(last,end+2),' ')[19]==ticks&&fs.readlink(root+'/exe')==exe&&text(root+'/cmdline',2048)==argv,'process changed');
 return {pid:pid,startTicks:ticks,exe:exe,exeSha256:binary.sha256,argvSha256:substr(argvSha,0,64),uids:[int(uids[1]),int(uids[2]),int(uids[3]),int(uids[4])],hotplug:index(argv,'hotplug')>=0};
}
for(let role in ['netifd','ubusd']) {
 let value=trim(command('/bin/busybox pidof '+role,128));check(match(value,/^[1-9][0-9]{0,6}$/),'single '+role);
 processes[role]=proc(int(value),'/sbin/'+role);
}
for(let role in ['bm-agent','bm-pppoe','bm-wanbind']) {
 let name=role;
 if(role=='bm-pppoe'&&service['bm-pppoe']==null)name='bm-pppoe-pool';
 check(!(role=='bm-pppoe'&&service['bm-pppoe']&&service['bm-pppoe-pool']),'ambiguous pool service');
 let instances=service[name]?.instances;check(type(instances)=='object','service '+role);
 let pids=[];for(let unused,one in instances)if(type(one.pid)=='int'&&one.pid>0)push(pids,one.pid);
 check(length(pids)==1,'one service PID '+role);processes[role]=proc(pids[0],'/usr/bin/ucode');
}
let agent=call('bm.agent','info',{}),guard=call('bm.agent','guard_status',{}),pool=call('bm.pppoe','stats',{}),binding=call('bm.wanbind','info',{});
function scaleLanCount(binding) {
 check(type(binding)=='object'&&type(binding.core)=='object'&&binding.read===true&&binding.complete===true&&
  type(binding.instances)=='array'&&length(binding.instances)==1&&
  type(binding.configured)=='array'&&length(binding.configured)==1,'scale complete dynamic instance census');
 let active=binding.instances[0],configured=binding.configured[0];
 check(type(active)=='object'&&type(configured)=='object'&&active.id=='rig_clients'&&configured.id==active.id&&
  active.enabled===true&&active.ready===true&&configured.enabled===true&&configured.usable===true&&
  active.lan=='lan'&&configured.lan==active.lan&&active.carrier=='eth2'&&configured.carrier==active.carrier&&
  active.sticky===true&&configured.sticky===true&&active.remap===true&&configured.remap===true&&
  active.clientsPerWan===2&&configured.clientsPerWan===2&&active.lanCidr=='10.10.0.0/21'&&
  same(active.cidrs,['10.10.0.0/21'])&&active.range===null&&configured.rangeFrom===''&&configured.rangeTo==='',
  'scale exact dynamic instance configuration');
 check(active.bound===1000&&active.devices===1000&&active.carrying===500&&active.seats===1000&&
  active.waiting===0&&active.held===0&&active.free===0&&active.reason==='',
  'scale complete dynamic client workload');
 return active.bound;
}
let scale=host=='bm-scale-s500',lanCount=null;
if(!scale){
check(agent.backend=='ucode'&&guard.armed===false&&pool.sessions===0&&type(binding.instances)=='array'&&length(binding.instances)==0&&
 type(binding.configured)=='array'&&length(binding.configured)==0&&type(binding.core)=='object'&&binding.core.bindings===0,'empty ucode workload and guard');
 lanCount=binding.core.bindings;
}else{
 lanCount=scaleLanCount(binding);
 check(agent.backend=='ucode'&&guard.armed===false&&pool.sessions===500&&lanCount===1000,'scale ucode workload and guard');
 check(command('uci -q get bm_agent.main.native',32)=='0\n','scale native must be explicitly off');
}
let interfaces=command("ubus -t 5 list 'network.interface.*'",32768),statuses={};
for(let i=1;i<=5;i++) {
 let name=sprintf('bmg01_%03d',i);
 if(index('\n'+interfaces,'\nnetwork.interface.'+name+'\n')>=0)statuses[name]=call('network.interface.'+name,'status',{});
}
let names=null,scaleLinkDetails=null,scaleLinkRows=null;
function fullScaleLinks(raw) {
 check(type(raw)=='string'&&length(raw)>0&&length(raw)<=262144&&substr(raw,-1)=='\n','scale full link bytes/termination');
 let lines=split(raw,'\n');pop(lines);let rows=[],byName={},byIndex={};
 for(let line in lines){
  let m=match(line,/^([1-9][0-9]*): ([A-Za-z0-9_.-]{1,15})(@([A-Za-z0-9_.-]{1,15}))?: .+$/);
  check(m&&int(m[1])<=2147483647&&!byName[m[2]]&&!byIndex[m[1]],'scale malformed/duplicate link');
  let index=trim(text('/sys/class/net/'+m[2]+'/ifindex',32)),parent=trim(text('/sys/class/net/'+m[2]+'/iflink',32));
  check(index==m[1]&&match(parent,/^(0|[1-9][0-9]*)$/)&&int(parent)<=2147483647,'scale link index unread/drift');
  let row={index:int(index),name:m[2],parentReference:m[4],parentIndex:int(parent),raw:line};
  byName[row.name]=row;byIndex[index]=row;push(rows,row);
  check(length(rows)*8<=length(raw),'scale bounded link object census');
 }
 let actual=fs.lsdir('/sys/class/net'),expected=sort(keys(byName));
 check(length(rows)>0&&type(actual)=='array'&&same(sort(actual),expected),'scale complete sysfs membership');
 for(let row in rows){
  if(row.parentReference!=null){
   let numbered=match(row.parentReference,/^if([1-9][0-9]*)$/),named=byName[row.parentReference];
   check(named?named.index==row.parentIndex:numbered&&int(numbered[1])==row.parentIndex,'scale parent reference mismatch');
  }
 }
 return rows;
}
function fullScaleLinksClosed(first,last,rows,names) {
 check(last==first&&same(fullScaleLinks(last),rows),'scale full closing link/parent drift');
 check(same(sort(fs.lsdir('/sys/class/net')||[]),names),'scale closing full membership drift');
}

if(!scale){
let names=fs.lsdir('/sys/class/net');check(type(names)=='array'&&length(names)<=256,'link census');names=sort(names);
 // Preserve the historical full census and cap, with no scale fallback.
 scaleLinkRows=names;
}else{
 scaleLinkDetails=command('ip -o link show',262144);scaleLinkRows=fullScaleLinks(scaleLinkDetails);
}
names=scale?sort(map(scaleLinkRows,row=>row.name)):scaleLinkRows;
let bridge=null;
if('bm-n1g' in names) {
 check(fs.readlink('/sys/class/net/bm-n1g')=='../../devices/virtual/net/bm-n1g','bridge sysfs target');
 let path='/sys/devices/virtual/net/bm-n1g',ports=fs.lsdir(path+'/brif'),kind=fs.lstat(path+'/bridge');
 check(kind&&kind.type=='directory'&&type(ports)=='array','bridge kind/ports');
 let index=trim(text(path+'/ifindex',32));check(match(index,/^[1-9][0-9]*$/),'bridge ifindex');
 bridge={ifindex:int(index),kind:'bridge',ports:sort(ports),master:fs.readlink(path+'/master'),
   addresses:command('ip -o address show dev bm-n1g',8192),
   routes4:command('ip -4 route show table all dev bm-n1g',8192),routes6:command('ip -6 route show table all dev bm-n1g',8192)};
}
let volatilePath='/var/state/network',volatileBefore=metadata(fs.lstat(volatilePath)),volatile=null;
if(volatileBefore) {
 check(volatileBefore.type=='file'&&volatileBefore.uid===0&&volatileBefore.nlink===1&&volatileBefore.size<=131072,'volatile regular/cap');
 volatile={exists:true,body:text(volatilePath,131072),mode:volatileBefore.mode,uid:volatileBefore.uid,gid:volatileBefore.gid,identity:volatileBefore};
 check(same(volatileBefore,metadata(fs.lstat(volatilePath))),'volatile drift');
}else volatile={exists:false,body:'',mode:null,uid:null,gid:null,identity:null};
let consumers=sort(fs.lsdir('/etc/hotplug.d/iface')||[]);
check(same(consumers,['00-netstate','20-firewall']),'unreviewed hotplug consumer');
let hotplug=[];for(let path in ['/etc/hotplug.d/iface/00-netstate','/etc/hotplug.d/iface/20-firewall','/etc/hotplug.json'])push(hotplug,pin(path,65536,true));
let children=[],jobs=[],procNames=fs.lsdir('/proc'),selfPid=int(split(text('/proc/self/stat',8192),' ')[0]);check(type(procNames)=='array'&&length(procNames)<=32768,'process census');
for(let pid in procNames) {
 if(!match(pid,/^[1-9][0-9]{0,6}$/))continue;
 let stat=fs.readfile('/proc/'+pid+'/stat',8193);if(stat==null){check(!fs.lstat('/proc/'+pid),'process stat unread');continue;}
 check(length(stat)<=8192,'process stat capped');let parsed=processStat(stat,pid);
 if(parsed.ppid==processes.netifd.pid)push(children,proc(parsed.pid,null));
 let cmd=fs.readfile('/proc/'+pid+'/cmdline',2049);if(cmd==null){check(!fs.lstat('/proc/'+pid),'process argv unread');continue;}
 check(length(cmd)<=2048,'process argv capped');
 if(index(cmd,'/tmp/bm-')>=0&&index(cmd,ARGV[1])<0&&int(pid)!=selfPid)push(jobs,{pid:int(pid),argvSha256:substr(command('/usr/bin/sha256sum /proc/'+pid+'/cmdline',512),0,64)});
}
let planes=null,scalePlanes=null;
if(!scale){
let planes={rules4:command('ip -4 rule show',32768),rules6:command('ip -6 rule show',32768),
 routes4:command('ip -4 route show table all',131072),routes6:command('ip -6 route show table all',131072),
 addresses:command('ip -o address show',65536),nft:command('nft -s list ruleset',524288),
 linkDetails:command('ip -o link show',65536),firewall:command('uci -q export firewall',131072)};
 scalePlanes=planes;
}else{
 let rawPlaneBytes=length(scaleLinkDetails);
 function plane(argv,cap){let value=command(argv,cap);rawPlaneBytes+=length(value);check(rawPlaneBytes<=2097152,'scale shared raw plane cap');return value;}
 scalePlanes={rules4:plane('ip -4 rule show',131072),rules6:plane('ip -6 rule show',131072),
 routes4:plane('ip -4 route show table all',131072),routes6:plane('ip -6 route show table all',131072),
 addresses:plane('ip -o address show',262144),nft:plane('nft -s list ruleset',524288),
 linkDetails:scaleLinkDetails,firewall:plane('uci -q export firewall',131072)};
}
planes=scalePlanes;
if(scale){
 let last=command('ip -o link show',262144);
 fullScaleLinksClosed(scaleLinkDetails,last,scaleLinkRows,names);
}
check(boot==trim(text('/proc/sys/kernel/random/boot_id',128))&&host==trim(text('/proc/sys/kernel/hostname',128)),'closing target');
bus.disconnect();let value={schema:1,hostname:host,bootId:boot,processes:processes,interfaces:interfaces,links:names,bridge:bridge,
 statuses:statuses,volatile:volatile,hotplug:hotplug,children:children,activeJobs:jobs,planes:planes,mono:clock(true),backend:agent.backend,guardArmed:guard.armed,wanCount:pool.sessions,lanCount:lanCount};
function scaleEncoded(value,rawPlaneBytes) {
 check(type(rawPlaneBytes)=='int'&&rawPlaneBytes>=0&&rawPlaneBytes<=2097152,'scale shared raw plane cap');
 let encoded=sprintf('%J\n',value);
 check(length(encoded)<=2097152&&rawPlaneBytes+length(encoded)<=4194304,'scale final encoded state cap');
 return encoded;
}
if(!scale)printf('%J\n',value);
else{
 let rawPlaneBytes=0;for(let unused,text in planes)rawPlaneBytes+=length(text);
 printf('%s',scaleEncoded(value,rawPlaneBytes));
}
