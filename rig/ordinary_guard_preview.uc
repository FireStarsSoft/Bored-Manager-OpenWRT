// Appended to the original five-process fence; isolated serializer scratch only.
import * as previewUci from 'uci';
import { connect as previewConnect } from 'ubus';
function previewIdentity(a,b){
 let fields=['ctime','dev','gid','inode','mode','mtime','nlink','size','type','uid'];
 if(type(a)!='object'||type(b)!='object'||!same(sort(keys(a)),fields)||!same(sort(keys(b)),fields))return false;
 for(let k in fields){if(type(a[k])!=type(b[k]))return false;if(k=='dev'){if(type(a[k])!='object'||!same(sort(keys(a[k])),['major','minor'])||!same(sort(keys(b[k])),['major','minor']))return false;for(let v in ['major','minor'])if(type(a[k][v])!='int'||a[k][v]!==b[k][v])return false;}else if(a[k]!==b[k])return false;}return true;
}
check(match(expected.nonce||'',/^[a-f0-9]{32}$/),'guard preview owner nonce');
check(same(basic(fs.lstat(expected.path)),expected.directory),'guard preview owned root');
for(let p in ['/tmp/.uci','/var/run/uci']){
 let s=fs.lstat(p);check(!s||(s.type=='directory'&&s.uid===0&&s.gid===0),'guard preview physical UCI directory');
 if(s){let names=fs.lsdir(p);check(type(names)=='array'&&length(names)<=256&&(p!='/var/run/uci'||!length(names)),'guard preview no foreign override');
  for(let name in names){check(name in expected.originalRows,'known original config delta name');let path=p+'/'+name,row=stamp(fs.lstat(path));check(row&&row.type=='file'&&row.uid===0&&row.gid===0&&row.nlink===1&&row.mode===0600&&row.size===0&&hash(path)==='e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'&&same(row,stamp(fs.lstat(path))),'only empty original committed delta');}}
}
let previewBus=previewConnect(null,5);check(previewBus,'guard preview bus');
let beforeSettings=previewBus.call('bm.pppoe','settings_get',{}),busError=previewBus.error(true);
check((busError===null||busError===0)&&type(beforeSettings)=='object'&&type(beforeSettings.counter_interval)=='int'&&beforeSettings.counter_interval>=1&&beforeSettings.counter_interval<=300,'actual bounded initial setting');
previewBus.disconnect();let wanted=beforeSettings.counter_interval==300?299:beforeSettings.counter_interval+1;
let originalUci={},live=previewUci.cursor();check(live,'original real UCI cursor');
for(let name in ['bm_agent','bm_pppoe']){
 let p='/etc/config/'+name,s=stamp(fs.lstat(p)),r=expected.original[name];
 check(s&&previewIdentity(s,expected.originalRows[name].identity)&&s.type=='file'&&s.nlink===1&&s.uid===0&&s.gid===0&&s.mode===r.mode&&s.size===r.size&&hash(p)==r.sha256&&text(p,1048576)==expected.originalBodies[name]&&same(s,stamp(fs.lstat(p))),'original full backup/current config join');
 let all=live.get_all(name),changes=live.changes(name);
 check(type(all)=='object'&&type(all.main)=='object'&&type(changes)=='object'&&length(keys(changes))===0,'existing named main and no pending deltas');originalUci[name]=all;
}
let scratch=expected.path+'/guard-preview';check(!fs.lstat(scratch)&&fs.mkdir(scratch,0700)===true,'exclusive bounded preview directory');
let scratchIdentity=basic(fs.lstat(scratch));check(scratchIdentity&&scratchIdentity.uid===0&&scratchIdentity.gid===0&&scratchIdentity.mode===0700,'preview root0700');
let previewDirs={};for(let name in ['config','save','override']){let p=scratch+'/'+name;check(!fs.lstat(p)&&fs.mkdir(p,0700)===true,'exclusive isolated UCI directory');previewDirs[name]=basic(fs.lstat(p));}
let bodies={bm_agent:{},bm_pppoe:{}};
for(let name in ['bm_agent','bm_pppoe']){
 let p=scratch+'/config/'+name;
 check(!fs.lstat(p),'fresh preview leaf');
 let f=fs.open(p,'wx',expected.original[name].mode),source=expected.originalBodies[name];
 check(f&&f.write(source)===length(source)&&f.flush()===true&&f.close()===true,'complete original preview copy');
 let roles=name=='bm_agent'?['off','auto','absent']:['changed'];
 for(let role in roles){
  let previous=stamp(fs.lstat(p)),previousHash=hash(p);
  check(previous&&previous.type=='file'&&previous.nlink===1&&previous.uid===0&&previous.gid===0&&same(previous,stamp(fs.lstat(p))),'known preview leaf before reset');
  check(same(previous,stamp(fs.lstat(p)))&&hash(p)==previousHash,'preview opening CAS');f=fs.open(p,'w');check(f,'preview known leaf open');
  check(f.write(source)===length(source)&&f.flush()===true&&f.close()===true,'reset only known preview leaf');
  let c=previewUci.cursor(scratch+'/config',scratch+'/save',scratch+'/override',{strict:true});check(c,'isolated real cursor');
  check(same(c.get_all(name),originalUci[name]),'scratch parses exact original semantics');
  let expectedUci=json(sprintf('%J',originalUci[name]));
  if(name=='bm_agent'){
   if(role=='absent'){
    if(exists(expectedUci.main,'guard'))check(c.delete(name,'main','guard')===true,'remove only policy option');delete expectedUci.main.guard;
   }else{check(c.set(name,'main','guard',role)===true,'set only policy option');expectedUci.main.guard=role;}
  }else{check(c.set(name,'main','counter_interval',''+wanted)===true,'set only finite counter option');expectedUci.main.counter_interval=''+wanted;}
  check(c.save(name)===true,'same real saved-delta path as product writeOptions');
  let committing=previewUci.cursor(scratch+'/config',scratch+'/save',scratch+'/override',{strict:true});
  check(committing&&same(committing.get_all(name),expectedUci)&&committing.commit(name)===true,'same real fresh-cursor serializer commit as product');
  let fresh=previewUci.cursor(scratch+'/config',scratch+'/save',scratch+'/override',{strict:true}),actual=fresh?fresh.get_all(name):null;
  check(same(actual,expectedUci),'complete preview semantic delta');
  check(fs.chmod(p,expected.original[name].mode)===true,'original file permission for preview');
  let s=stamp(fs.lstat(p)),body=text(p,1048576),h=hash(p);
  check(s&&s.type=='file'&&s.nlink===1&&s.uid===0&&s.gid===0&&s.size===length(body)&&same(s,stamp(fs.lstat(p))),'complete serialized body/native closing');
  bodies[name][role]={body:body,sha256:h,size:length(body),mode:s.mode,uci:actual};
 }
 let last=stamp(fs.lstat(p)),lastHash=hash(p);
 check(same(last,stamp(fs.lstat(p)))&&hash(p)==lastHash&&fs.unlink(p)===true&&!fs.lstat(p),'exact last known preview leaf unlink');
}
// libuci commit truncates its own saved-delta leaves; they remain private
// creations from the two explicit save calls, never an arbitrary tree cleanup.
let deltaNames=fs.lsdir(scratch+'/save');check(type(deltaNames)=='array'&&length(deltaNames)<=2,'finite own saved-delta list');let deltaRows=[];
for(let name in deltaNames){
 check(name in ['bm_agent','bm_pppoe'],'only explicitly saved package delta');let p=scratch+'/save/'+name,s=stamp(fs.lstat(p));
 check(s&&s.type=='file'&&s.uid===0&&s.gid===0&&s.nlink===1&&s.mode===0600&&s.size===0&&hash(p)==='e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'&&same(s,stamp(fs.lstat(p))),'known committed empty saved delta');push(deltaRows,{name:name,identity:s});
}
for(let row in deltaRows){let p=scratch+'/save/'+row.name;check(same(stamp(fs.lstat(p)),row.identity)&&hash(p)==='e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'&&fs.unlink(p)===true&&!fs.lstat(p),'only exact acknowledged empty delta unlink');}
for(let name in ['config','save','override']){let p=scratch+'/'+name;check(same(basic(fs.lstat(p)),previewDirs[name])&&same(fs.lsdir(p),[])&&fs.rmdir(p)===true&&!fs.lstat(p),'exact empty known UCI preview directory unlink');}
check(same(basic(fs.lstat(scratch)),scratchIdentity)&&same(fs.lsdir(scratch),[])&&fs.rmdir(scratch)===true&&!fs.lstat(scratch),'only empty owned preview rmdir');
for(let name in ['bm_agent','bm_pppoe'])check(previewIdentity(stamp(fs.lstat('/etc/config/'+name)),expected.originalRows[name].identity)&&hash('/etc/config/'+name)==expected.original[name].sha256&&text('/etc/config/'+name,1048576)==expected.originalBodies[name],'live config unchanged by preview');
printf('%J\n',{complete:true,closed:true,nonce:expected.nonce,bodies:bodies,originalUci:originalUci,beforeSettings:beforeSettings,wanted:wanted});
