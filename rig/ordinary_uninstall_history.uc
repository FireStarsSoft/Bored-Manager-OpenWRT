// Exact baseline and one returned uninstall snapshot; delete only that ID.
import * as fs from 'fs';
import { connect } from 'ubus';
import { exportPackage } from 'bm.api.uci_text';
import { CONFIG_SCHEMA, RELEASE } from 'bm.version';
import { allRules, routes } from 'bm.api.rtnl';
import { routesText, rulesText } from 'bm.agent.model.rtnl_text';
import * as shape from 'bm.agent.model.snapshot_meta';
function check(ok,why){if(!ok)die('ordinary uninstall history '+why);}
function same(a,b){return sprintf('%J',a)==sprintf('%J',b);}
function stamp(s){return s?{type:s.type,dev:s.dev,inode:s.inode,uid:s.uid,gid:s.gid,mode:s.mode,nlink:s.nlink,size:s.size,mtime:s.mtime,ctime:s.ctime}:null;}
function basic(s){return s?{type:s.type,dev:s.dev,inode:s.inode,uid:s.uid,gid:s.gid,mode:s.mode}:null;}
function text(p,n){let v=fs.readfile(p,n+1);check(type(v)=='string'&&length(v)<=n,'bounded read');return v;}
function hash(p){let f=fs.popen('/usr/bin/sha256sum '+p,'r'),b=f?f.read(512):null,e=f?f.read(1):null,rc=f?f.close():-1;check(!e&&rc===0&&match(b||'',/^[a-f0-9]{64}  /),'hash');return substr(b,0,64);}
function census(){let rows={},count=0,bytes=0;function walk(p,depth){check(depth<=3&&count++<128,'bounded full history');let s=stamp(fs.lstat(p));check(s&&s.uid===0&&s.gid===0,'root owned native history');
 if(s.type==='file'){check(s.nlink===1&&s.mode===0600&&s.size<=262144,'regular history file');let body=text(p,262144),h=hash(p);bytes+=length(body);check(bytes<=1048576&&same(s,stamp(fs.lstat(p))),'full history body/native closing');rows[p]={identity:s,sha256:h,body:body};return;}
 check(s.type==='directory'&&s.mode===0700,'physical protected history directory');let names=fs.lsdir(p);check(type(names)==='array'&&length(names)<=16,'read complete finite history names');names=sort(names);rows[p]={identity:s,names:names};for(let name in names){check(match(name,/^[a-zA-Z0-9_.-]+$/)&&name!=='.'&&name!=='..','safe history member');walk(p+'/'+name,depth+1);}let last=fs.lsdir(p);check(type(last)==='array'&&same(names,sort(last))&&same(s,stamp(fs.lstat(p))),'history directory closing');}
 walk('/etc/bm/snapshots',0);return rows;}
// Read actual inputs using the SAME canonical renderers/model as snapshot.take().
// Only the variable ID/time metadata is conservatively bounded over the original
// 600-second owner window; no arbitrary flash reservation or count-only guess.
function rootTransition(actual,prior,delta){
 check(same(basic(actual),basic(prior))&&actual.nlink===prior.nlink+delta&&actual.mtime>=prior.mtime&&actual.ctime>=prior.ctime,
  'only proven own root membership identity delta');
}
function prospective(root,rows,exports){
 let rules=allRules(),routeDump=routes();check(type(rules)=='array'&&type(routeDump)=='array','known prospective kernel dumps');
 let ruleBody=rulesText(rules),routeBody=routesText(routeDump);
 check(type(ruleBody)=='string'&&type(routeBody)=='string'&&length(ruleBody)<=262144&&length(routeBody)<=262144,'bounded prospective diagnostics');
 let now=time(),latest=now+600;check(type(now)=='int'&&now>=0&&latest<9007199254740991,'bounded prospective time');
 let captured=shape.packages(),exportBytes=0;
 check(same(sort(keys(exports)),sort(captured)),'actual complete canonical exports');
 for(let name in captured)exportBytes+=length(exports[name]);
 let maxMeta=0,maxId=null;
 for(let at in [now,latest])for(let nth in [1,shape.ID_ATTEMPTS]){
  let id=shape.idFor('before-uninstall',at,nth);check(type(id)=='string','canonical prospective ID');
  let entry={id:id,at:latest,reason:'before-uninstall',release:RELEASE,schema:CONFIG_SCHEMA,packages:captured,baseline:false};
  let n=length(sprintf('%J\n',entry));if(n>maxMeta){maxMeta=n;maxId=id;}
 }
 let existing=[],total=0;
 for(let name in rows[root].names){
  check(shape.validId(name),'known canonical history ID');
  let path=root+'/'+name,meta=json(rows[path+'/meta.json']?.body||'null'),size=0;
  check(type(meta)=='object'&&meta.id===name&&meta.baseline===(name=='baseline'),'known full snapshot metadata');
  for(let p,row in rows)if(index(p,path+'/')===0&&row.identity.type=='file')size+=length(row.body);
  total+=size;push(existing,{id:name,at:type(meta.at)=='int'?meta.at:0,size:size,baseline:name=='baseline'});
 }
 let maximum=exportBytes+length(ruleBody)+length(routeBody)+maxMeta;
 check(length(rows[root].names)<16,'finite prospective membership');
 let plan=shape.prunePlan([...existing,{id:maxId,at:latest,size:maximum,baseline:false}],total+maximum);
 check(type(plan.remove)=='array'&&length(plan.remove)===0&&plan.overBudget===false,'prospective snapshot preserves every original history');
 return {complete:true,exportBytes:exportBytes,rulesBytes:length(ruleBody),routesBytes:length(routeBody),metadataMaximumBytes:maxMeta,
  maximumSnapshotBytes:maximum,existingBytes:total,latestAt:latest,plan:plan};
}
check(match(expected.nonce||'',/^[a-f0-9]{32}$/)&&expected.operation in ['inventory','opening','owned','delete'],'fixed history operation');
let rows=census(),root='/etc/bm/snapshots',exports=null,headroom=null;
let boot=trim(text('/proc/sys/kernel/random/boot_id',128));check(match(boot,/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/),'known guest boot');
let base=json(rows[root+'/baseline/meta.json']?.body||'null');check(base&&base.id==='baseline'&&base.baseline===true,'known protected baseline');
if(expected.operation in ['inventory','opening']){
 if(expected.operation=='opening'){
  if(expected.foreign!==null){
   check(expected.foreign.schema===1&&expected.foreign.complete===true&&expected.foreign.operation==='inventory'&&
    expected.foreign.guestBoot===boot&&same(rows,expected.foreign.rows),'pinned full foreign history CAS and boot');
  }else check(same(rows[root].names,['baseline']),'no unowned history can be pruned');
 }
 exports={};
 for(let name in shape.packages()){let value=exportPackage(name);check(type(value)=='string'&&length(value)<=65536,'actual complete pre-uninstall export');exports[name]=value;}
 headroom=prospective(root,rows,exports);
}else{
 check(expected.baseline.complete===true&&expected.baseline.guestBoot===boot,'same full opening receipt and boot');
 let originalNames=expected.baseline.rows[root].names;
 check(type(expected.snapshot)=='string'&&match(expected.snapshot,/^[0-9]+-before-uninstall(-[0-9]+)?$/)&&
  index(originalNames,expected.snapshot)<0&&same(rows[root].names,sort([...originalNames,expected.snapshot])),'original names plus only exact returned own snapshot');
 rootTransition(rows[root].identity,expected.baseline.rows[root].identity,1);
 for(let p,row in expected.baseline.rows)if(p!==root)check(same(rows[p],row),'every protected original history row exact');
 let dir=root+'/'+expected.snapshot,meta=json(rows[dir+'/meta.json']?.body||'null');
 check(meta&&meta.id===expected.snapshot&&meta.reason==='before-uninstall'&&meta.baseline===false&&
  type(meta.at)=='int'&&meta.at>=0&&meta.at<=expected.baseline.prospective.latestAt&&
  same(sort(meta.packages),sort(keys(expected.baseline.exports))),'owned snapshot metadata');
 check(same(rows[dir].names,['meta.json','routes.txt','rules.txt','uci'])&&same(rows[dir+'/uci'].names,
  sort(map(keys(expected.baseline.exports),n=>n+'.uci'))),'complete owned snapshot members');
 let ownBytes=0;for(let p,row in rows)if(index(p,dir+'/')===0&&row.identity.type=='file')ownBytes+=length(row.body);
 check(expected.baseline.prospective?.complete===true&&ownBytes<=expected.baseline.prospective.maximumSnapshotBytes,
  'actual owned snapshot within measured prospective bytes');
 for(let name,body in expected.baseline.exports)check(rows[dir+'/uci/'+name+'.uci']?.body===body,'snapshot captures pre-write config');
 if(expected.operation==='delete'){
  check(same(rows,expected.owned.rows),'full own snapshot CAS before delete');let bus=connect(null,5);check(bus,'actual restored bus');
  let value=bus.call('bm.agent','config_delete',{id:expected.snapshot}),e=bus.error(true);
  check((e===null||e===0)&&value?.ok===true,'delete only known own snapshot');bus.disconnect();rows=census();
  check(same(rows[root].names,originalNames),'all original names after own cleanup');
  rootTransition(rows[root].identity,expected.owned.rows[root].identity,-1);
  check(same(basic(rows[root].identity),basic(expected.baseline.rows[root].identity))&&
   rows[root].identity.nlink===expected.baseline.rows[root].identity.nlink,'original root identity and membership restored');
  for(let p,row in expected.baseline.rows)if(p!==root)check(same(rows[p],row),'full original history restored');
 }
}
printf('%J\n',{schema:1,complete:true,nonce:expected.nonce,operation:expected.operation,guestBoot:boot,rows:rows,exports:exports,prospective:headroom});
