// Fixed read-only inventory. This never adopts or deletes an existing kit.
import * as fs from 'fs';
function text(p,n){let v=fs.readfile(p,n+1);if(type(v)!='string'||length(v)>n)die('ordinary kit read');return v;}
function stamp(s){return s?{type:s.type,dev:s.dev,inode:s.inode,uid:s.uid,gid:s.gid,mode:s.mode,nlink:s.nlink,size:s.size,mtime:s.mtime,ctime:s.ctime}:null;}
let host=trim(text('/proc/sys/kernel/hostname',128)),boot=trim(text('/proc/sys/kernel/random/boot_id',128)),path=ARGV[0];
if(length(ARGV)!=1||host!='bm-upgrade-acceptance'||!match(path||'',/^\/tmp\/bm-rig-transition-[0-9]+$/))die('ordinary kit target/path');
let directory=stamp(fs.lstat(path)),names=[],files=[],unknown=[],errors=[];
if(directory?.type=='directory'){
 names=fs.lsdir(path);if(type(names)!='array'||length(names)>16)die('ordinary kit names unread/capped');names=sort(names);
 for(let name in names){
  if(!(name in ['actor.uc','actor.ucb','observer.uc','observer.ucb','restore.uc','restore.ucb'])){push(unknown,name);continue;}
  let p=path+'/'+name,s=stamp(fs.lstat(p)),sha=null;
  if(s?.type=='file'&&s.uid===0&&s.nlink===1&&s.size<=131072){
   let f=fs.popen('/usr/bin/sha256sum '+p,'r'),line=f?f.read(512):null,e=f?f.read(1):null,rc=f?f.close():-1,m=match(line||'',/^([a-f0-9]{64})  /);
   if(!e&&rc===0&&m&&sprintf('%J',s)==sprintf('%J',stamp(fs.lstat(p))))sha=m[1];
   else push(errors,'hash or identity unread '+name);
  }else push(errors,'file metadata unread '+name);
  push(files,{name:name,identity:s,sha256:sha,bytes:s?.size});
 }
 if(sprintf('%J',directory)!=sprintf('%J',stamp(fs.lstat(path)))||sprintf('%J',names)!=sprintf('%J',sort(fs.lsdir(path)||[])))push(errors,'directory changed');
}else push(errors,'directory absent or wrong type');
if(host!=trim(text('/proc/sys/kernel/hostname',128))||boot!=trim(text('/proc/sys/kernel/random/boot_id',128)))die('ordinary kit closing target');
printf('%J\n',{schema:1,hostname:host,bootId:boot,path:path,directory:directory,names:names,files:files,unknown:unknown,errors:errors,complete:!length(errors),adoptionsAllowed:false});
