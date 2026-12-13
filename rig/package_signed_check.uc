// Owned signed-feed CHECK primitives; invoked only through the existing idle owner.
import * as fs from 'fs';
import { open as openUCI } from 'bm.api.uci';
const ROOTS=[ '/etc/config/bm_agent', '/usr/share/bm/keys', '/etc/bm/packages', '/etc/bm/state', '/etc/bm/snapshots' ];
const EXTRAS=[ '/usr/bin/usign', '/usr/lib/ucode/bmfast.so' ];
const MAX_ENTRIES=2048, MAX_LEAF=16777216, MAX_TOTAL=33554432, MAX_DEPTH=12;
function check(ok,why){if(!ok)die('package signature check '+why);}
function same(a,b){return sprintf('%J',a)==sprintf('%J',b);}
function text(path,cap){let body=fs.readfile(path,cap+1);check(type(body)=='string'&&length(body)<=cap,'bounded read');return body;}
function seen(path){fs.error();let s=fs.lstat(path),why=fs.error();check(s!==null?why===null:why==='No such file or directory','readable stat or genuine ENOENT');return s;}
function stamp(s){return s?{type:s.type,dev:s.dev,inode:s.inode,uid:s.uid,gid:s.gid,mode:s.mode,nlink:s.nlink,size:s.size,mtime:s.mtime,ctime:s.ctime}:null;}
function parents(path){let parts=split(substr(path,1),'/'),current='',out=[];for(let i=0;i<length(parts)-1;i++){current+='/'+parts[i];let s=stamp(seen(current));if(!s){push(out,{path:current,absent:true});break;}check(s.type=='directory'&&s.uid===0&&s.gid===0,'physical root parent');push(out,{path:current,identity:s});}return out;}
function hash(path){
 check(match(path,/^\/[A-Za-z0-9_+.,@~\/-]+$/)&&index(path,'/../')<0&&index(path,'//')<0,'safe shell hash path');
 let f=fs.popen('/usr/bin/sha256sum '+path,'r'),line=f?f.read(512):null,extra=f?f.read(1):null,rc=f?f.close():-1;
 check(!extra&&rc===0&&match(line||'',/^[a-f0-9]{64}  /),'full original SHA reader');return substr(line,0,64);
}
function scan(nonce){
 let rows={},total=0,count=0;
 function visit(path,depth){
  check(depth<=MAX_DEPTH&&count<MAX_ENTRIES,'finite depth/entry count');count++;
  let ancestry=parents(path),first=stamp(seen(path));
  if(!first){check(seen(path)===null&&same(ancestry,parents(path)),'absence closing');rows[path]={absent:true};return;}
  check(first.uid===0&&first.gid===0&&(first.type=='file'||first.type=='directory'),'root regular tree without links/specials');
  if(first.type=='file'){
   check(first.nlink===1&&first.size>=0&&first.size<=MAX_LEAF,'single bounded regular FILE');total+=first.size;check(total<=MAX_TOTAL,'aggregate byte cap');
   let value=hash(path);check(same(first,stamp(seen(path)))&&same(ancestry,parents(path)),'full FILE native closing');rows[path]={identity:first,bytes:first.size,sha256:value};return;
  }
  let names=fs.lsdir(path);check(type(names)=='array'&&length(names)<=MAX_ENTRIES,'complete directory list');names=sort(names);
  rows[path]={identity:first,names:names};
  for(let name in names){check(type(name)=='string'&&match(name,/^[A-Za-z0-9_+.,@~-]+$/)&&name!='.'&&name!='..','safe exact tree basename');visit(path+'/'+name,depth+1);}
  check(same(names,sort(fs.lsdir(path)))&&same(first,stamp(seen(path)))&&same(ancestry,parents(path)),'full directory/parent native closing');
 }
 for(let path in ROOTS)visit(path,0);
 for(let path in EXTRAS)visit(path,0);
 visit('/etc/bm/signature-check-'+nonce,0);
 return {rows:rows,entries:count,bytes:total};
}

let input=fs.stdin.read(2097153);check(type(input)=='string'&&length(input)<=2097152,'bounded operation request');let req=json(input);
check(type(req)=='object'&&req.operation in ['inspect','url','copy','restore-url','restore'],'fixed finite operation');
check(match(req.nonce||'',/^[a-f0-9]{32}$/)&&match(req.kit.path||'',/^\/tmp\/bm-rig-transition-[0-9]{10,20}$/),'owned request/kit');
function identity(){check(trim(text('/proc/sys/kernel/hostname',256))=='bm-upgrade-acceptance'&&trim(text('/proc/sys/kernel/random/boot_id',256))==req.boot,'original isolated guest identity');}
function basic(row){let s=row.identity||row;return {type:s.type,dev:s.dev,inode:s.inode,uid:s.uid,gid:s.gid,mode:s.mode};}
function safe(p){check(type(p)=='string'&&match(p,/^\/[A-Za-z0-9_+.,@~\/-]+$/)&&index('/'+p+'/','/../')<0&&index(p,'//')<0,'canonical fixed member');return p;}
function mutable(p){return p=='/etc/config/bm_agent'||p=='/usr/share/bm/keys/trial-'+req.nonce+'.pub'||p=='/usr/share/bm/keys';}
function addedIdentity(a,b){
 if(type(a)!='object'||type(b)!='object')return false;
 let fields=['ctime','dev','gid','inode','mode','mtime','nlink','size','type','uid'];
 if(!same(sort(keys(a)),fields)||!same(sort(keys(b)),fields))return false;
 for(let k in fields){
  if(type(a[k])!=type(b[k]))return false;
  if(k=='dev'){
   if(type(a[k])!='object'||!same(sort(keys(a[k])),['major','minor'])||!same(sort(keys(b[k])),['major','minor']))return false;
   for(let part in ['major','minor'])if(type(a[k][part])!=type(b[k][part])||a[k][part]!==b[k][part])return false;
  }else if(a[k]!==b[k])return false;
 }
 return true;
}
function added(){
 for(let name in ['signed-state.tar.gz','trial.pub']){let row=req.kit.rows[name],p=req.kit.path+'/'+name;
  check(type(row)=='object'&&addedIdentity(stamp(seen(p)),row.identity)&&hash(p)==row.sha256&&addedIdentity(stamp(seen(p)),row.identity),'exact added immutable kit body/native CAS');}
}
function leafCAS(p,row){safe(p);check(type(row)=='object'&&exists(row,'sha256')&&same(stamp(seen(p)),row.identity)&&hash(p)==row.sha256&&same(stamp(seen(p)),row.identity),'exact current owned FILE CAS');}
function parentIdentity(before,after){check(length(before)==length(after),'all original physical parents');for(let i=0;i<length(before);i++)check(before[i].path==after[i].path&&!before[i].absent&&!after[i].absent&&same(basic(before[i].identity),basic(after[i].identity)),'owned child creation preserves physical parent identity');}
function copyKnown(item){
 let p=safe(item.path),source=safe(item.source);check(mutable(p)&&!seen(p),'exclusive known destination');
 check(index(source,req.kit.path+'/')===0&&index(substr(source,length(req.kit.path)+1),'/')<0,'source in original owned kit');check(type(item.sourceRow)=='object'&&exists(item.sourceRow,'sha256')&&addedIdentity(stamp(seen(source)),item.sourceRow.identity)&&hash(source)==item.sourceRow.sha256&&addedIdentity(stamp(seen(source)),item.sourceRow.identity),'exact original KIT source body/native CAS');
 let name=substr(source,length(req.kit.path)+1);
 if(name=='trial.pub')check(p=='/usr/share/bm/keys/trial-'+req.nonce+'.pub'&&same(item.sourceRow,req.kit.rows['trial.pub']),'only exact owned trial public key copy');
 else check(false,'only the exact owned public key may be copied');
 let ancestry=parents(p),data=text(source,16777216);check(length(data)==item.sourceRow.bytes&&hash(source)==item.sourceRow.sha256,'full known source bytes');
 let f=fs.open(p,'wx',0600);check(f&&f.write(data)===length(data)&&f.flush()===true&&f.close()===true,'exclusive complete known FILE copy');
 let row=stamp(seen(p));check(row&&row.type=='file'&&row.nlink===1&&row.uid===0&&row.gid===0&&row.mode===0600&&row.size===length(data)&&hash(p)==item.sourceRow.sha256&&same(row,stamp(seen(p))),'full copied known FILE closing');parentIdentity(ancestry,parents(p));
}
function tarSubset(members){
 check(type(members)=='array'&&(same(members,[])||same(members,['etc/config/bm_agent'])),'only original agent config restore subset');let used={};
 for(let name in members){let p=safe('/'+name);check(!exists(used,name)&&substr(name,0,1)!='/'&&mutable(p)&&exists(req.baseline.rows[p]||{},'sha256'),'restore ONLY unique owned changed baseline leaf');used[name]=true;}
 if(!length(members))return;
 added();let cmd='/bin/tar -C / -xzf '+req.kit.path+'/signed-state.tar.gz '+join(' ',members);
 let f=fs.popen(cmd,'r'),body=f?f.read(4097):null,more=f?f.read(1):null,rc=f?f.close():-1;check(!more&&body==''&&rc===0,'bounded subset tar child closed');
}
function semantic(row){if(row.absent===true)return {absent:true};let s=row.identity,v={type:s.type,uid:s.uid,gid:s.gid,mode:s.mode};if(exists(row,'sha256')){v.bytes=row.bytes;v.sha256=row.sha256;}else v.names=row.names;return v;}
function finalProof(final){
 if(req.operation=='url'){
  check(same(sort(keys(final.rows)),sort(keys(req.expected.rows))),'URL operation cannot change any membership');
  for(let p,row in req.expected.rows)if(p!='/etc/config/bm_agent')check(same(final.rows[p],row),'URL leaves every other full native/body row untouched');
  let row=final.rows['/etc/config/bm_agent'],before=req.expected.rows['/etc/config/bm_agent'];
  check(row.identity.type=='file'&&row.identity.nlink===1&&row.identity.uid===before.identity.uid&&row.identity.gid===before.identity.gid&&row.identity.mode===before.identity.mode&&row.bytes<=1048576,'known completed URL write body/native receipt after exact full UCI semantic proof');return;
 }
 check(type(req.final)=='object'&&same(sort(keys(final.rows)),sort(keys(req.final.rows))),'complete restored member census');
 check(type(req.touched)=='array'&&length(req.touched)<=2048,'finite declared owned touched paths');for(let p in req.touched)check(mutable(safe(p)),'every touched path stays inside exact finite ownership scope');
 for(let p,row in req.final.rows){
  let touched=p in (req.touched||[]),ancestor=false;for(let changed in req.touched||[])if(index(changed,p+'/')===0)ancestor=true;
  if(touched){check(mutable(p)&&same(semantic(final.rows[p]),semantic(row)),'restored exact owned body/mode/UID/absence');}
  else if(ancestor&&exists(row,'names'))check(same(basic(final.rows[p]),basic(row))&&same(final.rows[p].names,row.names),'original ancestor identity/exact membership');
  else check(same(final.rows[p],row),'all untouched native/body rows exact');
 }
 for(let p in req.originalDirectories||[])check(same(basic(final.rows[p]),basic(req.baseline.rows[p])),'original baseline directory physical identity retained');
}
identity();let opening=scan(req.nonce);check(same(opening,req.expected),'entire prior owned/native census CAS');let detail={};
if(req.operation=='inspect'){
 let c=openUCI();check(c&&type(c.get_all)=='function'&&type(c.changes)=='function','existing real UCI cursor');let all=c.get_all('bm_agent'),pending=c.changes('bm_agent');
 check(type(all)=='object'&&type(all.main)=='object'&&type(pending)=='object'&&length(keys(pending))===0,'complete UCI and no uncommitted changes');detail.uci=all;
}
else if(req.operation=='url'){
 added();check(type(req.url)=='string'&&match(req.url,/^http:\/\/10\.0\.2\.2:[0-9]{1,5}\/bm-packages\.json$/),'only proved owned host mirror URL');
 let c=openUCI(),before=c?c.get_all('bm_agent'):null,pending=c?c.changes('bm_agent'):null;
 check(type(before)=='object'&&same(before,req.uci)&&type(pending)=='object'&&!length(keys(pending)),'full original UCI semantic CAS');
 let wanted=json(sprintf('%J',before));wanted.main.update_url=req.url;
 check(c.set('bm_agent','main','update_url',req.url)===true&&c.commit('bm_agent')===true,'single temporary URL commit');
 check(same(c.get_all('bm_agent'),wanted),'only intended UCI option changed');detail.uci=wanted;
}
else if(req.operation=='copy'){
 added();check(type(req.directories)=='array'&&length(req.directories)<=1&&type(req.files)=='array'&&length(req.files)==1,'finite seed/trust creations');
 for(let item in req.directories){let p=safe(item.path);check(p=='/usr/share/bm/keys'&&!seen(p)&&item.mode===0700,'only fixed absent parent creation');check(fs.mkdir(p,item.mode)===true,'exclusive owned directory');}
 for(let item in req.files)copyKnown(item);
}
else if(req.operation=='restore-url'){
 check(type(req.baseline)=='object','retained baseline');tarSubset(['etc/config/bm_agent']);
}
else{
 added();check(same(req.removeFiles,['/usr/share/bm/keys/trial-'+req.nonce+'.pub'])&&(same(req.removeDirectories,[])||same(req.removeDirectories,['/usr/share/bm/keys'])),'only exact owned trial key and optional empty parent removal');
 for(let p in req.removeFiles){safe(p);check(mutable(p)&&exists(req.expected.rows[p]||{},'sha256'),'only owned known extra');leafCAS(p,req.expected.rows[p]);check(fs.unlink(p)===true&&!seen(p),'exact owned FILE unlink');}
 for(let p in req.removeDirectories){safe(p);check(mutable(p)&&same(basic(stamp(seen(p))),basic(req.expected.rows[p]))&&same(fs.lsdir(p),[]),'known empty owned directory CAS');check(fs.rmdir(p)===true&&!seen(p),'exact owned empty rmdir');}
 tarSubset(req.restoreMembers);
}
identity();let closing=scan(req.nonce);if(req.operation=='inspect')check(same(opening,closing),'read-only inspect native/body closing');else finalProof(closing);
printf('%J\n',{schema:1,complete:true,operation:req.operation,nonce:req.nonce,opening:opening,closing:closing,detail:detail,scope:'owned finite CAS operation only; product acceptance separate'});
