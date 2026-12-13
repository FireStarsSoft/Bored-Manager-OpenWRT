// One fixed app exec, carried by the existing owner; raw return is preserved.
import * as fs from 'fs';
function check(ok,why){if(!ok)die('ordinary uninstall exec '+why);}
function same(a,b){return sprintf('%J',a)==sprintf('%J',b);}
function stamp(s){return s?{dev:s.dev,inode:s.inode,uid:s.uid,gid:s.gid,mode:s.mode,nlink:s.nlink,size:s.size,mtime:s.mtime,ctime:s.ctime,type:s.type}:null;}
function basic(s){return s?{dev:s.dev,inode:s.inode,uid:s.uid,gid:s.gid,mode:s.mode}:null;}
function mono(){let t=clock(true);check(type(t)==='array'&&length(t)===2&&type(t[0])==='int'&&type(t[1])==='int','actual monotonic clock');return t[0]+t[1]/1000000000;}
function quote(s){return "'"+replace(s,"'","'\\''")+"'";}
function hash(p){let f=fs.popen('/usr/bin/sha256sum '+quote(p),'r'),b=f?f.read(512):null,e=f?f.read(1):null,rc=f?f.close():-1;check(!e&&rc===0&&match(b||'',/^[a-f0-9]{64}  /),'hash');return substr(b,0,64);}
function source(p,row){check(same(stamp(fs.lstat(p)),row.identity)&&hash(p)===row.sha256&&same(stamp(fs.lstat(p)),row.identity),'immutable exact helper');}
function guard(){source(expected.path+'/guard.uc',expected.guard);let f=fs.popen('/usr/bin/ucode '+quote(expected.path+'/guard.uc'),'r'),b=f?f.read(4097):null,e=f?f.read(1):null,rc=f?f.close():-1;check(type(b)=='string'&&length(b)<=4096&&!e&&rc===0,'complete original/removed guard');}
check(match(expected.nonce||'',/^[a-f0-9]{32}$/)&&same(basic(fs.lstat(expected.path)),expected.directory),'same owner/root');
guard();let err=expected.path+'/uninstall-exec.stderr';check(!fs.lstat(err),'fresh exact transport stderr');
let f=fs.open(err,'wx',0600);check(f&&f.flush()===true&&f.close()===true,'exclusive stderr creation');let errIdentity=stamp(fs.lstat(err));
let observer=null,temporal=null;
if(expected.removal){
 source(expected.path+'/uninstall-observer.uc',expected.observer);
 let log=expected.path+'/uninstall-observe.log',stop=expected.path+'/uninstall-observe.stop';check(!fs.lstat(log)&&!fs.lstat(stop),'fresh bounded temporal output');
 let cmd='(set -C; exec /usr/bin/ucode '+quote(expected.path+'/uninstall-observer.uc')+' >'+quote(log)+' 2>&1) & echo $!';
 f=fs.popen(cmd,'r');let b=f?f.read(128):null,e=f?f.read(1):null,rc=f?f.close():-1;
 check(!e&&rc===0&&match(b||'',/^[1-9][0-9]*\n$/),'owned observer ACK');let pid=int(trim(b)),p='/proc/'+pid;
 let stat=fs.readfile(p+'/stat',8193),cut=type(stat)=='string'?rindex(stat,') '):-1;
 check(cut>=0&&length(stat)<=8192,'known acknowledged observer epoch');
 observer={pid:pid,startTicks:split(substr(stat,cut+2),' ')[19]};
 let ready=false,began=mono();for(let i=0;i<20;i++){
  let raw=fs.readfile(log,2097153);if(type(raw)=='string'&&index(raw,'\n')>=0){let first=json(substr(raw,0,index(raw,'\n')));check(first.kind==='ready'&&first.nonce===expected.nonce&&type(first.sample)=='object','actual pre-remove temporal sample');ready=true;break;}
  check(mono()-began<2,'original observer readiness bound');sleep(100);
 }check(ready,'observer ready before product apk command');
 let finalStat=fs.readfile(p+'/stat',8193),finalCut=type(finalStat)=='string'?rindex(finalStat,') '):-1,status=fs.readfile(p+'/status',8193),uids=type(status)=='string'?match(status,/\nUid:[ \t]+0[ \t]+0[ \t]+0[ \t]+0\n/):null,argv=fs.readfile(p+'/cmdline',8193);
 check(finalCut>=0&&split(substr(finalStat,finalCut+2),' ')[19]===observer.startTicks&&uids&&type(argv)==='string'&&length(argv)<=8192&&index(argv,expected.path+'/uninstall-observer.uc')>=0&&fs.readlink(p+'/exe')===fs.readlink('/proc/self/exe'),'same ready root observer executable/epoch/argv');
}
let marker='BM-UNINSTALL-EXEC-'+expected.nonce+':',script='set +e; '+expected.command+'; code=$?; printf "\\n'+marker+'%s\\n" "$code"';
f=fs.popen('/bin/sh -c '+quote(script)+' 2>'+quote(err),'r');let out=f?f.read(1048705):null,more=f?f.read(1):null,rc=f?f.close():-1;
check(type(out)=='string'&&length(out)<=1048704&&!more&&rc===0,'bounded actual command child closure');
let at=rindex(out,'\n'+marker),tail=at>=0?substr(out,at+length(marker)+1):null;check(at>=0&&match(tail||'',/^[0-9]{1,3}\n$/)&&int(tail)<=255,'actual command return sentinel');let code=int(tail);out=substr(out,0,at);
let s=stamp(fs.lstat(err));check(s&&s.type==='file'&&s.uid===0&&s.gid===0&&s.mode===0600&&s.nlink===1&&s.size<=16384&&s.inode===errIdentity.inode&&same(s.dev,errIdentity.dev),'only own stderr inode');
let errors=fs.readfile(err,16385),h=hash(err);check(type(errors)=='string'&&length(errors)<=16384&&same(s,stamp(fs.lstat(err))),'actual stderr/native closing');
check(same(s,stamp(fs.lstat(err)))&&hash(err)===h&&fs.unlink(err)===true&&!fs.lstat(err),'only exact acknowledged own stderr unlink');
if(observer){
 let stop=expected.path+'/uninstall-observe.stop';f=fs.open(stop,'wx',0600);check(f&&f.write(expected.nonce+'\n')===33&&f.flush()===true&&f.close()===true,'owned observer normal stop');
 let closed=false;for(let i=0;i<30;i++){let p='/proc/'+observer.pid,raw=fs.readfile(p+'/stat',8193);if(raw===null){check(!fs.lstat(p),'observer genuine absence');closed=true;break;}check(length(raw)<=8192,'observer stat cap');let cut=rindex(raw,') ');check(cut>=0,'observer closing stat');let fields=split(substr(raw,cut+2),' ');if(fields[19]!==observer.startTicks){closed=true;break;}if(fields[0]==='Z'){closed=true;break;}sleep(100);}check(closed,'known observer normal child closure');
 let log=expected.path+'/uninstall-observe.log',identity=stamp(fs.lstat(log)),body=fs.readfile(log,4194305);check(identity&&identity.type==='file'&&identity.uid===0&&identity.gid===0&&identity.mode===0600&&identity.nlink===1&&type(body)=='string'&&length(body)<=4194304&&same(identity,stamp(fs.lstat(log))),'complete bounded temporal log');
 let rows=split(body,'\n');check(pop(rows)===''&&length(rows)>=2&&length(rows)<=1802,'complete temporal records');let values=[];for(let row in rows){let value=json(row);check(type(value)=='object'&&value.nonce===expected.nonce,'same-owner temporal record');push(values,value);}
 check(values[0].kind==='ready'&&values[-1].kind==='closed','actual opening and normal closing temporal samples');
 temporal={complete:true,observer:observer,closed:true,identity:identity,sha256:hash(log),records:values};
}
guard();printf('%J\n',{complete:true,nonce:expected.nonce,code:code,stdout:out,stderr:errors,temporal:temporal});
