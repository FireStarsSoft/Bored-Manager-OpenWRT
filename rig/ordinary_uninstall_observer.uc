// Fixed finite read-only temporal observer; package hooks remain unmodified.
import * as fs from 'fs';
import { connect } from 'ubus';
function check(ok,why){if(!ok)die('ordinary uninstall observer '+why);}
function text(p,n){let v=fs.readfile(p,n+1);check(type(v)=='string'&&length(v)<=n,'unread/capped '+p);return v;}
function command(cmd,n){let f=fs.popen(cmd,'r'),v=f?f.read(n+1):null,e=f?f.read(1):null,rc=f?f.close():-1;check(type(v)=='string'&&length(v)<=n&&!e&&rc===0,'command read '+cmd);return v;}
function mono(){let t=clock(true);check(type(t)==='array'&&length(t)===2&&type(t[0])==='int'&&type(t[1])==='int','actual monotonic clock');return t[0]+t[1]/1000000000;}
let bus=connect(null,2);check(bus,'bus');let bytes=0,began=mono();
function sample(){
 check(trim(text('/proc/sys/kernel/random/boot_id',128))===expected.boot,'same boot');
 let publishers={};for(let name,row in expected.publishers){
  let p='/proc/'+row.pid,s=text(p+'/stat',8192),cut=rindex(s,') '),status=text(p+'/status',8192),argv=text(p+'/cmdline',2048),exe=fs.readlink(p+'/exe');
  let uids=match(status,/\nUid:[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]+([0-9]+)\n/);
  check(cut>=0&&uids&&split(substr(s,cut+2),' ')[19]===row.startTicks&&exe===row.exe,'same sampled publisher epoch');
  let actual={pid:row.pid,startTicks:split(substr(s,cut+2),' ')[19],exe:exe,
   exeSha256:substr(command('/usr/bin/sha256sum '+exe,512),0,64),argvSha256:substr(command('/usr/bin/sha256sum '+p+'/cmdline',512),0,64),
   uids:[int(uids[1]),int(uids[2]),int(uids[3]),int(uids[4])],hotplug:index(argv,'hotplug')>=0};
  let end=text(p+'/stat',8192),last=rindex(end,') ');check(last>=0&&split(substr(end,last+2),' ')[19]===actual.startTicks&&fs.readlink(p+'/exe')===exe&&text(p+'/cmdline',2048)===argv&&sprintf('%J',actual)===sprintf('%J',row),'same complete sampled publisher native/body/UID/argv');publishers[name]=actual;
 }
 let service=bus.call('service','list',{}),e=bus.error(true);check((e===null||e===0)&&type(service)=='object','complete native service read');
 let hook='/etc/hotplug.d/dhcp/30-bm-wanbind',s=fs.lstat(hook);check(!s||s.type==='file','physical hook or absence');
 return {mono:mono(),services:service,publishers:publishers,hook:s?{type:s.type,dev:s.dev,inode:s.inode,mode:s.mode,size:s.size}:null,
  rules4:command('ip -4 rule show',32768),rules6:command('ip -6 rule show',32768),
  routes4:command('ip -4 route show table all',131072),routes6:command('ip -6 route show table all',131072),
  links:command('ip -o link show',65536),nft:command('nft -s list ruleset',524288)};
}
function emit(kind,value){let line=sprintf('%J\n',{kind:kind,nonce:expected.nonce,sample:value});bytes+=length(line);check(bytes<=4194304,'original finite temporal byte budget');let p=expected.path+'/uninstall-observe.log',s=fs.lstat(p);check(s&&s.type==='file'&&s.uid===0&&s.gid===0&&s.mode===0600&&s.nlink===1,'owned observer log');let f=fs.open(p,'a');check(f&&f.write(line)===length(line)&&f.flush()===true&&f.close()===true,'complete durable observer row');}
emit('ready',sample());
let stop=expected.path+'/uninstall-observe.stop',closed=false;
for(let i=0;i<1800;i++){
 check(mono()-began<180,'original uninstall duration bound');
 let s=fs.lstat(stop);if(s){check(s.type==='file'&&s.uid===0&&s.gid===0&&s.mode===0600&&s.nlink===1&&text(stop,33)===expected.nonce+'\n','only own normal stop');emit('closed',sample());closed=true;break;}
 sleep(100);emit('sample',sample());
}
bus.disconnect();check(closed,'finite observer closed by original owner');
