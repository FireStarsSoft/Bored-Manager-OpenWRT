// Finite staging fault and owned guard inverse; subordinate to the idle owner.
import * as fs from 'fs';
const ROOTS=[ '/etc/config/bm_agent', '/usr/share/bm/keys', '/etc/bm/packages', '/etc/bm/state', '/etc/bm/snapshots' ];
const EXTRAS=[ '/usr/bin/usign', '/usr/lib/ucode/bmfast.so' ];
const MAX_ENTRIES=2048, MAX_LEAF=16777216, MAX_TOTAL=33554432, MAX_DEPTH=12;
function check(ok,why){if(!ok)die('signed staging '+why);}
function same(a,b){
 if(type(a)!=type(b))return false;
 if(type(a)=='object'){
  let fields=keys(a);if(length(fields)!=length(keys(b)))return false;
  for(let k in fields)if(!exists(b,k)||!same(a[k],b[k]))return false;
  return true;
 }
 if(type(a)=='array'){
  if(length(a)!=length(b))return false;
  for(let i=0;i<length(a);i++)if(!same(a[i],b[i]))return false;
  return true;
 }
 return a===b;
}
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

let input=fs.stdin.read(2097153);
check(type(input)=='string'&&length(input)<=2097152,'bounded operation request');
let req=json(input);
check(type(req)=='object'&&req.schema===1&&
 req.operation in ['hold-start','hold-move','hold-return','hold-close','stage-create','stage-remove','snapshot-remove'],
 'fixed operation');
let fields=['schema','operation','nonce','boot','kit','expected','final'];
if(req.operation in ['hold-start','hold-move','hold-return']){push(fields,'guardId');push(fields,'members');}
else if(req.operation=='snapshot-remove'){push(fields,'guardId');push(fields,'snapshotId');push(fields,'members');}
check(same(sort(keys(req)),sort(fields)),'exact finite request fields');
check(type(req.nonce)=='string'&&match(req.nonce,/^[a-f0-9]{32}$/)&&
 type(req.boot)=='string'&&match(req.boot,/^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$/), 'typed owner identity');
const STAGED='/etc/bm/packages/staged', SNAPSHOTS='/etc/bm/snapshots';
let hold='/etc/bm/signature-check-'+req.nonce;
function identity(){check(trim(text('/proc/sys/kernel/hostname',256))=='bm-upgrade-acceptance'&&
 trim(text('/proc/sys/kernel/random/boot_id',256))==req.boot,'isolated guest identity');}
function basic(row){let s=row.identity||row;return {type:s.type,dev:s.dev,inode:s.inode,uid:s.uid,gid:s.gid,mode:s.mode};}
function movedIdentity(row){let s=row.identity;return {basic:basic(row),nlink:s.nlink,size:s.size,mtime:s.mtime};}
function semantic(row){if(row.absent===true)return {absent:true};let s=row.identity,v={type:s.type,uid:s.uid,gid:s.gid,mode:s.mode};
 if(exists(row,'sha256')){v.bytes=row.bytes;v.sha256=row.sha256;}else v.names=row.names;return v;}
function subtree(rows,root){let out={};for(let p,row in rows)if(p==root||index(p,root+'/')===0)out[p]=row;return out;}
function guardId(value){check(type(value)=='string'&&length(value)>0&&length(value)<=64&&match(value,/^[0-9]+-guard(-[a-z0-9-]*)?$/),'explicit product guard-class ID, at most64 characters');return value;}
function kit(){
 check(type(req.kit)=='object'&&type(req.kit.path)=='string'&&
 match(req.kit.path,/^\/tmp\/bm-rig-transition-[0-9]{10,20}$/)&&type(req.kit.rows)=='object', 'original owned kit');
 let d=stamp(seen(req.kit.path));check(d&&d.type=='directory'&&d.uid===0&&d.gid===0&&d.mode===0700,'physical kit');
 for(let name in ['signed-state.tar.gz','trial.pub']){
  let row=req.kit.rows[name],p=req.kit.path+'/'+name;
  check(type(row)=='object'&&same(stamp(seen(p)),row.identity)&&hash(p)==row.sha256&&
   same(stamp(seen(p)),row.identity),'immutable added kit native/body');
 }
}
function sameMembers(root,members){
 check(type(members)=='object'&&length(keys(members))>0&&same(subtree(req.expected.rows,root),members),
  'complete exact known subtree');
 for(let p,row in members)check(p==root||index(p,root+'/')===0,'subtree ownership');
}
function unlinkKnown(p,row){
 check(type(row)=='object'&&exists(row,'sha256')&&same(stamp(seen(p)),row.identity)&&
  hash(p)==row.sha256&&same(stamp(seen(p)),row.identity),'exact known file CAS');
 check(fs.unlink(p)===true&&seen(p)===null,'exact file removal');
}
function emptyKnown(p,row){
 check(type(row)=='object'&&exists(row,'names')&&same(basic(stamp(seen(p))),basic(row))&&
  same(fs.lsdir(p),[]),'known empty owned directory');
 check(fs.rmdir(p)===true&&seen(p)===null,'exact empty directory removal');
}
identity();kit();let opening=scan(req.nonce);
check(same(opening,req.expected)&&type(req.final)=='object','entire known opening CAS');
check((!exists(req.expected.rows,'/etc/bm/state/guard.json')||req.expected.rows['/etc/bm/state/guard.json'].absent===true)&&
 seen('/etc/bm/state/guard.json')===null,'no active durable guard during native inverse');
let touched=[],created=[],moved=null,detail={};
if(req.operation=='hold-start'){
 let root=SNAPSHOTS+'/'+guardId(req.guardId);sameMembers(root,req.members);
 check(req.expected.rows[hold].absent===true&&seen(hold)===null,'fresh own hold absence');
 check(fs.mkdir(hold,0700)===true,'exclusive own hold');let actual=stamp(seen(hold));
 check(actual&&actual.type=='directory'&&actual.uid===0&&actual.gid===0&&actual.mode===0700&&
  same(actual.dev,req.members[root].identity.dev),'same filesystem owned hold');
 touched=[hold];created=[hold];
}
else if(req.operation in ['hold-move','hold-return']){
 let root=SNAPSHOTS+'/'+guardId(req.guardId),held=hold+'/guard';
 let from=req.operation=='hold-move'?root:held,to=req.operation=='hold-move'?held:root;
 sameMembers(from,req.members);let h=stamp(seen(hold)),s=req.members[from];
 check(h&&h.type=='directory'&&h.uid===0&&h.gid===0&&h.mode===0700&&same(h.dev,s.identity.dev)&&
  s.identity.type=='directory'&&seen(to)===null,'known same filesystem source/exclusive destination');
 check(fs.rename(from,to)===true&&seen(from)===null,'single exact known guard rename');
 moved={from:from,to:to};touched=[from,to,hold,SNAPSHOTS];detail.moved=moved;
}
else if(req.operation=='hold-close'){
 check(same(req.expected.rows[hold].names,[]),'empty known hold');
 emptyKnown(hold,req.expected.rows[hold]);touched=[hold];
}
else if(req.operation=='stage-create'){
 check((!exists(req.expected.rows,STAGED)||req.expected.rows[STAGED].absent===true)&&seen(STAGED)===null,
  'stage fault only on genuine absence');
 let parent=stamp(seen('/etc/bm/packages'));check(parent&&parent.type=='directory','existing package parent');
 let data='bm-rig-staging-refusal-'+req.nonce+'\n',f=fs.open(STAGED,'wx',0600);
 check(f&&f.write(data)===length(data)&&f.flush()===true&&f.close()===true,'exclusive full stage fault');
 let s=stamp(seen(STAGED));check(s&&s.type=='file'&&s.nlink===1&&s.uid===0&&s.gid===0&&s.mode===0600&&
  s.size===length(data)&&same(s,stamp(seen(STAGED))),'owned fault native closing');
 touched=[STAGED,'/etc/bm/packages'];created=[STAGED];
}
else if(req.operation=='stage-remove'){
 let row=req.expected.rows[STAGED],data='bm-rig-staging-refusal-'+req.nonce+'\n';
 check(type(row)=='object'&&row.bytes===length(data)&&text(STAGED,4096)===data,'only own nonce fault');
 unlinkKnown(STAGED,row);touched=[STAGED,'/etc/bm/packages'];
}
else{
 let id=guardId(req.snapshotId),root=SNAPSHOTS+'/'+id;
 check(id!==req.guardId,'historical guard never treated as owned new snapshot');sameMembers(root,req.members);
 let files=[],dirs=[];
 for(let p,row in req.members){if(exists(row,'sha256'))push(files,p);else{check(exists(row,'names'),'known member');push(dirs,p);}}
 for(let p in files)unlinkKnown(p,req.members[p]);
 dirs=sort(dirs,function(a,b){return length(b)-length(a)||(a<b?-1:1);});
 for(let p in dirs)emptyKnown(p,req.members[p]);
 touched=[root,SNAPSHOTS];for(let p in keys(req.members))push(touched,p);
}
identity();let closing=scan(req.nonce);
check(type(req.final.rows)=='object'&&same(sort(keys(closing.rows)),sort(keys(req.final.rows))), 'complete final membership');
for(let p,row in req.final.rows){
 let ancestor=false;for(let changed in touched)if(index(changed,p+'/')===0)ancestor=true;
 if(p in created)check(same(semantic(closing.rows[p]),semantic(row)),'created fixed body/mode/UID');
 else if(moved&&p==moved.to)check(same(movedIdentity(closing.rows[p]),movedIdentity(row))&&same(closing.rows[p].names,row.names),
  'moved top physical identity/exact names; only ctime declared');
 else if((ancestor||p in touched)&&exists(row,'names'))check(same(basic(closing.rows[p]),basic(row))&&
  same(closing.rows[p].names,row.names),'known ancestor identity/exact names');
 else check(same(closing.rows[p],row),'every other full native/body row exact');
}
printf('%J\n',{schema:1,complete:true,operation:req.operation,nonce:req.nonce,opening:opening,
 closing:closing,detail:detail,scope:'finite owned staging/guard inverse only'});

