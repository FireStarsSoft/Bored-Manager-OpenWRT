// Fixed ordinary undo only, after original publisher/fixture/hotplug proof.
import * as fs from 'fs';
import { connect } from 'ubus';
let raw=fs.readfile('/dev/stdin',1048577);
if(type(raw)!='string'||length(raw)>1048576)die('ordinary volatile stdin cap');
let input=json(raw),path='/var/state/network',s=fs.lstat(path),e=input.expected,o=input.original;
function stamp(s){return s?{type:s.type,dev:s.dev,inode:s.inode,uid:s.uid,gid:s.gid,mode:s.mode,nlink:s.nlink,size:s.size,mtime:s.mtime,ctime:s.ctime}:null;}
if(sprintf('%J',stamp(s))!=sprintf('%J',input.expectedIdentity))die('ordinary volatile identity changed');
if(fs.lstat('/sys/class/net/bm-n1g'))die('ordinary bridge still present');
let bus=connect(null,5);if(!bus)die('ordinary publisher unavailable');
let p=bus.call('network.interface.loopback','status',{}),error=bus.error(true);
if((error!=null&&error!==0)||p?.up!==true||p?.l3_device!='lo')die('ordinary publisher unavailable');
let f=fs.popen("ubus -t 5 list 'network.interface.*'",'r'),v=f?f.read(32769):null,e=f?f.read(1):null,rc=f?f.close():-1;
if(e||rc!==0||type(v)!='string'||!length(v)||length(v)>32768||substr(v,-1)!='\n')die('ordinary interface list unread');
let lines=split(v,'\n');pop(lines);let seen={},loopback=0;
for(let line in lines){if(!match(line,/^network\.interface\.[A-Za-z0-9_.:-]+$/)||seen[line]||match(line,/^network\.interface\.bmg/))die('ordinary interface list/fixture differs');seen[line]=true;if(line=='network.interface.loopback')loopback++;}
if(loopback!==1)die('ordinary loopback registry absent');
if(e.exists){
 if(!s||s.type!='file'||s.nlink!==1||s.mode!==e.mode||s.uid!==e.uid||s.gid!==e.gid||fs.readfile(path,131073)!==e.body)die('ordinary volatile compare failed');
}else if(s)die('ordinary volatile appeared');
if(o.exists){
 if(!s||o.uid!==s.uid||o.gid!==s.gid||o.mode!==s.mode||fs.writefile(path,o.body)!==length(o.body)||fs.readfile(path,131073)!==o.body)die('ordinary volatile restore failed');
}else if(s&&!fs.unlink(path))die('ordinary volatile absence restore failed');
bus.disconnect();print('restored\n');
