// Fixed ordinary test operations, appended to original five-daemon epoch fence.
import * as guardUci from 'uci';
import { connect as guardConnect } from 'ubus';
import { exportPackage as guardExport } from 'bm.api.uci_text';
import * as guardSnapshots from 'bm.agent.model.snapshot_meta';
function gpIdentity(a,b){
 let fields=['ctime','dev','gid','inode','mode','mtime','nlink','size','type','uid'];
 if(type(a)!='object'||type(b)!='object'||!same(sort(keys(a)),fields)||!same(sort(keys(b)),fields))return false;
 for(let k in fields){if(type(a[k])!=type(b[k]))return false;if(k=='dev'){if(type(a[k])!='object'||!same(sort(keys(a[k])),['major','minor'])||!same(sort(keys(b[k])),['major','minor']))return false;for(let v in ['major','minor'])if(type(a[k][v])!='int'||a[k][v]!==b[k][v])return false;}else if(a[k]!==b[k])return false;}return true;
}
check(match(expected.nonce||'',/^[a-f0-9]{32}$/)&&expected.operation in ['inspect','phase','restore'],'fixed owner/operation');
check(same(basic(fs.lstat(expected.path)),expected.directory),'same original KIT directory');
let guardBus=guardConnect(null,5);check(guardBus,'actual guard test bus');
function gpCall(o,m,a){let v=guardBus.call(o,m,a),e=guardBus.error(true);check((e===null||e===0)&&type(v)=='object','complete actual RPC '+o+'.'+m);return v;}
function gpSeen(p){fs.error();let s=fs.lstat(p),e=fs.error();check(s!==null?e===null:e==='No such file or directory','native read or genuine absence');return s;}
function gpBasic(s){return {type:s.type,dev:s.dev,inode:s.inode,uid:s.uid,gid:s.gid,mode:s.mode};}
function gpFile(p,cap){let s=stamp(gpSeen(p));check(s&&s.type=='file'&&s.nlink===1&&s.uid===0&&s.gid===0&&s.size<=cap,'bounded original regular file');let h=hash(p);check(same(s,stamp(gpSeen(p))),'full native/body file closing');return {identity:s,sha256:h,bytes:s.size};}
function gpConfigs(){
 let d=gpSeen('/etc/config');check(d&&d.type=='directory'&&same(gpBasic(d),expected.config.directory),'original config directory identity');
 let names=fs.lsdir('/etc/config');check(type(names)=='array'&&same(sort(names),sort(keys(expected.config.original))),'exact original full config names');
 let rows={};for(let name in sort(names)){
  let p='/etc/config/'+name,r=gpFile(p,1048576),ok=false;
  for(let known in expected.config.allowed[name])if(r.sha256===known.sha256&&r.bytes===known.size&&r.identity.mode===known.mode)ok=true;
  check(ok,'only predeclared exact config hash '+name);rows[name]=r;
 }
 check(same(sort(fs.lsdir('/etc/config')),sort(names))&&same(gpBasic(gpSeen('/etc/config')),expected.config.directory),'config directory closing');return rows;
}
function gpNoDeltas(){
 let override=stamp(gpSeen('/var/run/uci'));check(!override||(override.type=='directory'&&same(fs.lsdir('/var/run/uci'),[])),'no foreign UCI override');
 let directory=stamp(gpSeen('/tmp/.uci')),rows={};
 if(directory){
  check(directory.type=='directory'&&directory.uid===0&&directory.gid===0&&directory.mode===0700,'known root UCI save directory');
  let names=fs.lsdir('/tmp/.uci');check(type(names)=='array'&&length(names)<=256,'bounded original saved-delta census');
  for(let name in sort(names)){check(name in expected.config.original,'only original config package saved delta');let p='/tmp/.uci/'+name,r=gpFile(p,0);check(r.identity.mode===0600&&r.sha256==='e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855','only empty committed saved delta');rows[name]=r;}
  check(same(sort(fs.lsdir('/tmp/.uci')),sort(names))&&same(stamp(gpSeen('/tmp/.uci')),directory),'complete saved-delta native closing');
 }
 let c=guardUci.cursor();check(c,'fresh real cursor');for(let name in keys(expected.config.original)){let v=c.changes(name);check(type(v)=='object'&&length(keys(v))===0,'no pending UCI delta '+name);}
 return {directory:directory?gpBasic(directory):null,rows:rows,override:override};
}
function gpOwnDelta(before){
 let after=gpNoDeltas();check(after.directory!==null&&'bm_pppoe' in after.rows,'acknowledged ordinary setter committed its own delta');
 if(before.directory!==null)check(same(after.directory,before.directory),'original UCI save directory identity unchanged');
 check(same(sort(keys(after.rows)),sort(keys({...before.rows,bm_pppoe:after.rows.bm_pppoe}))),'only the one declared ordinary delta can appear');
 for(let name,row in before.rows)if(name!=='bm_pppoe')check(same(after.rows[name],row),'every unrelated original saved delta full native/body unchanged');
 let row=after.rows.bm_pppoe,p='/tmp/.uci/bm_pppoe';
 if('bm_pppoe' in before.rows){
  for(let k in ['type','dev','inode','uid','gid','mode','nlink','size'])check(same(row.identity[k],before.rows.bm_pppoe.identity[k]),'only known original empty delta timestamps may change');
 }else{
  check(gpIdentity(stamp(gpSeen(p)),row.identity)&&hash(p)===row.sha256&&gpIdentity(stamp(gpSeen(p)),row.identity)&&fs.unlink(p)===true&&!gpSeen(p),'only newly created acknowledged empty ordinary delta CAS unlink');
 }
 if(before.directory===null){let s=stamp(gpSeen('/tmp/.uci'));check(s&&same(gpBasic(s),after.directory)&&same(fs.lsdir('/tmp/.uci'),[])&&same(stamp(gpSeen('/tmp/.uci')),s)&&fs.rmdir('/tmp/.uci')===true&&!gpSeen('/tmp/.uci'),'only own new empty save directory CAS rmdir');}
 let final=gpNoDeltas();check(same(final.directory,before.directory)&&same(sort(keys(final.rows)),sort(keys(before.rows)))&&same(final.override,before.override),'restore original delta membership and override native state');
 return {before:before,after:after,closing:final};
}
function gpHistory(){
 let root='/etc/bm/snapshots',d=gpSeen(root);check(d&&d.type=='directory'&&d.uid===0&&d.gid===0&&d.mode===0700,'existing physical snapshot root');
 let rows={},count=0,total=0;
 function walk(p,depth){
  check(depth<=3&&count++<128,'finite snapshot census');let s=stamp(gpSeen(p));check(s&&s.uid===0&&s.gid===0,'readable root-owned snapshot member');
  if(s.type=='file'){let r=gpFile(p,262144);total+=r.bytes;check(total<=1048576,'snapshot budget under original2MiB');rows[p]=r;return;}
  check(s.type=='directory'&&s.mode===0700,'snapshot physical directory');let names=fs.lsdir(p);check(type(names)=='array'&&length(names)<=16,'complete bounded snapshot directory');names=sort(names);
  rows[p]={identity:s,names:names};for(let name in names){check(match(name,/^[a-zA-Z0-9_.-]+$/)&&name!='.'&&name!='..','exact safe snapshot leaf');walk(p+'/'+name,depth+1);}
  check(same(sort(fs.lsdir(p)),names)&&same(s,stamp(gpSeen(p))),'full snapshot directory closing');
 }
 walk(root,0);check('baseline' in rows[root].names,'original baseline exists; no implicit new baseline');
 let base=root+'/baseline',meta=json(text(base+'/meta.json',65536));
 check(meta.id==='baseline'&&meta.baseline===true&&type(meta.packages)=='array'&&length(meta.packages)>0&&length(meta.packages)<=6,'readable protected original baseline metadata');
 for(let name in meta.packages)check(name in ['network','firewall','dhcp','bm_agent','bm_pppoe','bm_wanbind'],'original baseline declared package');
 check(same(rows[base+'/uci']?.names,sort(map(meta.packages,n=>n+'.uci'))),'original baseline complete declared exports');return {rows:rows,bytes:total};
}
function gpClosed(){
 let status=gpCall('bm.agent','guard_status',{});check(status.armed===false&&!gpSeen('/etc/bm/state/guard.json'),'actual guard record/status absent');
 let service=gpCall('service','list',{name:'bm-guard'}),instances=service['bm-guard']?.instances;
 check(instances==null||type(instances)=='object','read actual guard procd state');
 for(let unused,row in instances||{})check(row.running!==true&&!(type(row.pid)=='int'&&row.pid>0),'guard procd stopped');
 let procNames=fs.lsdir('/proc');check(type(procNames)=='array'&&length(procNames)<=32768,'complete timer census');
 for(let pid in procNames){if(!match(pid,/^[1-9][0-9]*$/))continue;let p='/proc/'+pid+'/cmdline',s=gpSeen(p);if(!s)continue;let cmd=fs.readfile(p,8193);if(cmd===null){check(!gpSeen('/proc/'+pid),'timer argv unread');continue;}check(length(cmd)<=8192&&index(cmd,'/usr/libexec/bm/guard-timer.sh')<0,'no guard timer process');}
 return {status:status,recordAbsent:true,procdStopped:true,timerAbsent:true};
}
function gpView(){let delta=gpNoDeltas(),configs=gpConfigs(),history=gpHistory(),closed=gpClosed();return {configs:configs,history:history,closed:closed,uciDelta:delta};}
function gpOriginal(rows){for(let name,row in expected.config.original)check(rows[name].sha256===row.sha256&&rows[name].bytes===row.size&&rows[name].identity.mode===row.mode&&rows[name].identity.uid===row.uid&&rows[name].identity.gid===row.gid,'exact original full config restoration '+name);}
function gpUnchangedHistory(a,b){check(same(a,b),'all original snapshot bodies/native rows unchanged');}
function gpHistoryBaseline(value){
 let rows={},root='/etc/bm/snapshots';for(let path,row in value.rows)rows[path]=path===root?{identity:gpBasic(row.identity),names:row.names}:row;
 return {rows:rows,bytes:value.bytes};
}
function gpOriginalHistory(value,original){check(same(gpHistoryBaseline(value),gpHistoryBaseline(original)),'immutable original snapshot history baseline');}
function gpRetention(history){
 let root='/etc/bm/snapshots',id='0-guard-rig-retention-reserve',rows=[];
 check(!(id in history.rows[root].names),'fresh hypothetical retention reserve');
 for(let name in history.rows[root].names){
  let path=root+'/'+name,row=history.rows[path];if(row.identity.type!=='directory')continue;
  let size=0;for(let p,one in history.rows)if(index(p,path+'/')===0&&one.identity.type==='file')size+=one.bytes;
  // Oldest-first is deliberately conservative: this is not a forecast of
  // the metadata or diagnostic bytes the product will write next.
  push(rows,{id:name,at:0,size:size,baseline:name==='baseline'});
 }
 let bytes=guardSnapshots.BUDGET_BYTES+1;
 check(type(bytes)==='int'&&bytes>history.bytes,'finite conservative product retention reserve');
 push(rows,{id:id,at:1,size:bytes,baseline:false});
 let plan=guardSnapshots.prunePlan(rows,history.bytes+bytes);
 check(type(plan)==='object'&&type(plan.remove)==='array','actual product retention plan');
 for(let removing in plan.remove)check(removing===id,'retention reserve must not prune any original history');
 return {scope:'conservative original-history protection, not a prospective byte forecast',id:id,bytes:bytes,plan:plan};
}
function gpRestore(){
 gpClosed();gpNoDeltas();gpConfigs();
 for(let name,row in expected.kitRows){let p=expected.path+'/'+name;check(gpIdentity(stamp(gpSeen(p)),row.identity)&&hash(p)===row.sha256&&gpIdentity(stamp(gpSeen(p)),row.identity),'original immutable restore input '+name);}
 let f=fs.popen('/usr/bin/ucode '+expected.path+'/config.uc','r'),body=f?f.read(4097):null,more=f?f.read(1):null,rc=f?f.close():-1;
 check(!more&&body==='configuration-restored\n'&&rc===0,'original bounded config restore child closed');gpOriginal(gpConfigs());
 let reloaded=gpCall('bm.pppoe','reload',{});check(reloaded.ok===true&&reloaded.pools===0,'actual zero-load settings reload');
 check(same(gpCall('bm.pppoe','settings_get',{}),expected.preview.beforeSettings),'original running settings restored');
}
let opening=gpView();if(expected.known!==null)check(same(opening,expected.known),'full last acknowledged native config/history CAS');
if(expected.operation==='inspect')check(expected.known===null&&(!('history' in expected)||expected.history===null),'one initial snapshot history inspection');
else{check(type(expected.known)==='object'&&type(expected.history)==='object','initial history and full last acknowledged native state required');gpOriginalHistory(opening.history,expected.history);}
let detail={},restored=false,ownHistoryChanged=false;
if(expected.operation==='inspect'){gpOriginal(opening.configs);for(let name,row in expected.originalRows)check(gpIdentity(opening.configs[name].identity,row.identity),'original native config epoch before test admission');}
else if(expected.operation==='restore'){gpRestore();restored=true;}
else{
 check(expected.policy in ['off','auto','absent'],'fixed ordinary policy');
 if(expected.policy!=='off')check(length(keys(opening.history.rows))+11<=128&&length(opening.history.rows['/etc/bm/snapshots'].names)<16,'bounded capacity for one owned snapshot before writes');
 let retention=expected.policy==='off'?null:gpRetention(opening.history);
 // One phase starts from the full original backup, so snapshot export is a
 // pre-write oracle and every actual write has a predeclared exact body hash.
 gpOriginal(opening.configs);
 let agent=expected.preview.bodies.bm_agent[expected.policy],path='/etc/config/bm_agent',before=gpFile(path,1048576);
 check(same(before,opening.configs.bm_agent)&&hash(path)===before.sha256,'policy exact current native/body CAS');
 let f=fs.open(path,'w');check(f&&f.write(agent.body)===length(agent.body)&&f.flush()===true&&f.close()===true,'fixed declared policy body write');
 check(hash(path)===agent.sha256&&gpFile(path,1048576).identity.mode===agent.mode,'exact policy body closing');
 let setup=gpConfigs(),c=guardUci.cursor();check(same(c.get_all('bm_agent'),agent.uci),'full policy UCI semantic receipt');
 gpNoDeltas();gpUnchangedHistory(gpHistory(),opening.history);gpClosed();
 let exports={};for(let name in ['network','firewall','dhcp','bm_agent','bm_pppoe','bm_wanbind']){let v=guardExport(name);check(type(v)=='string'&&length(v)<=65536,'complete pre-write original export');exports[name]=v;}
 check(same(gpConfigs(),setup),'complete known config CAS immediately before ordinary write');
 let beforeDelta=gpNoDeltas(),request={counter_interval:expected.preview.wanted},beforeCall=clock(true),beforeCallWall=time();
 check(same(sort(keys(request)),['counter_interval']),'ordinary settings request has NO guard override');
 let reply=gpCall('bm.pppoe','settings_set',request),afterCall=clock(true),changed=expected.preview.bodies.bm_pppoe.changed;
 check(reply.ok===true&&type(reply.guard)=='object'&&hash('/etc/config/bm_pppoe')===changed.sha256,'actual settings RPC and predeclared serialized result');
 check(same(guardUci.cursor().get_all('bm_pppoe'),changed.uci)&&gpCall('bm.pppoe','settings_get',{}).counter_interval===expected.preview.wanted,'actual committed and running changed setting');
 let completedConfigs=gpConfigs();for(let name,row in setup)if(name!=='bm_pppoe')check(same(completedConfigs[name],row),'all non-PPPoE config native/body rows unchanged by actual settings write');
 let deltaProof=gpOwnDelta(beforeDelta);
 let owned=null,confirmed=null,post=null;
 if(expected.policy==='off'){
  check(same(reply.guard,{armed:false}),'ordinary off without fallback reason');post=gpClosed();gpUnchangedHistory(gpHistory(),opening.history);
 }else{
  let g=reply.guard;check(g.armed===true&&type(g.snapshot)=='string'&&match(g.snapshot,/^[0-9]+-guard-settings-set(-[0-9]+)?$/)&&type(g.deadline)=='int'&&g.deadline>time()&&g.deadline<=time()+120&&int(split(g.snapshot,'-')[0])>=beforeCallWall,'genuine fresh automatic guard reply');
  let record=gpFile('/etc/bm/state/guard.json',65536),entry=json(text('/etc/bm/state/guard.json',65536)),status=gpCall('bm.agent','guard_status',{});
  check(entry.snapshot===g.snapshot&&entry.deadline===g.deadline&&entry.reason==='settings_set'&&type(entry.armedAt)=='int'&&entry.armedAt<=entry.deadline&&status.armed===true&&status.snapshot===g.snapshot&&status.deadline===g.deadline,'same raw guard record and current status');
  let live=gpCall('service','list',{name:'bm-guard'}),timer=live['bm-guard']?.instances,active=[];
  check(type(timer)=='object','actual automatic procd timer');for(let unused,row in timer)if(row.running===true&&type(row.pid)=='int'&&row.pid>0)push(active,row.pid);check(length(active)===1,'one actual automatic timer');
  let argv=text('/proc/'+active[0]+'/cmdline',8192);check(index(argv,'/usr/libexec/bm/guard-timer.sh')>=0,'actual timer command');
  let history=gpHistory(),root='/etc/bm/snapshots';
  check(!(g.snapshot in opening.history.rows[root].names),'fresh owned snapshot cannot reuse original history');
  check(same(gpBasic(history.rows[root].identity),gpBasic(opening.history.rows[root].identity))&&same(history.rows[root].names,sort([...opening.history.rows[root].names,g.snapshot])),'exact single new snapshot from own ordinary call');
  for(let p,row in opening.history.rows)if(p!==root)check(same(history.rows[p],row),'every original baseline row remains byte/native exact');
  let dir=root+'/'+g.snapshot,meta=json(text(dir+'/meta.json',65536));
  check(meta.id===g.snapshot&&meta.reason==='guard-settings_set'&&meta.baseline===false&&same(sort(meta.packages),sort(keys(exports))),'same complete owned snapshot metadata');
  check(same(history.rows[dir].names,['meta.json','routes.txt','rules.txt','uci'])&&same(history.rows[dir+'/uci'].names,sort(map(keys(exports),n=>n+'.uci'))),'exact complete owned snapshot members');
  for(let name,body in exports)check(text(dir+'/uci/'+name+'.uci',65536)===body,'automatic arm snapshot captured config BEFORE settings write '+name);
  owned={id:g.snapshot,record:record,entry:entry,status:status,timerPid:active[0],history:history};
  gpUnchangedHistory(gpHistory(),history);
  check(same(gpFile('/etc/bm/state/guard.json',65536),record)&&same(json(text('/etc/bm/state/guard.json',65536)),entry)&&gpCall('bm.agent','guard_status',{}).snapshot===g.snapshot,'exact own raw guard record CAS immediately before confirm');
  confirmed=gpCall('bm.agent','guard_confirm',{});check(confirmed.ok===true&&confirmed.snapshot===g.snapshot,'confirm exact own ordinary snapshot');post=gpClosed();
  check(gpCall('bm.pppoe','settings_get',{}).counter_interval===expected.preview.wanted&&hash('/etc/config/bm_pppoe')===changed.sha256,'setting retained AFTER actual confirm');
  gpUnchangedHistory(gpHistory(),history); // Confirm keeps history; no silent loss.
  let deleted=gpCall('bm.agent','config_delete',{id:g.snapshot});check(deleted.ok===true,'delete ONLY exact owned snapshot through existing API');
  gpOriginalHistory(gpHistory(),opening.history);ownHistoryChanged=true;
 }
 detail={policy:expected.policy,retention:retention,request:request,reply:reply,setup:setup,exports:exports,beforeCall:beforeCall,beforeCallWall:beforeCallWall,afterCall:afterCall,owned:owned,confirm:confirmed,postcondition:post,actualSetting:expected.preview.wanted,uciDelta:deltaProof};
 let restoreHistory=gpHistory();gpRestore();gpUnchangedHistory(gpHistory(),restoreHistory);restored=true;
}
let closing=gpView();if(ownHistoryChanged)gpOriginalHistory(closing.history,opening.history);else gpUnchangedHistory(closing.history,opening.history);
if(expected.operation==='inspect')check(same(closing,opening),'read-only inspection closing');else gpOriginal(closing.configs);
guardBus.disconnect();printf('%J\n',{complete:true,nonce:expected.nonce,operation:expected.operation,opening:opening,closing:closing,detail:detail,restored:restored});
