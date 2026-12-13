"""Fixed owned-interface volatile context for the upgrade fixture only.

Default phase guards remain unchanged. A context is usable only after the
same KIT's durable declaration, write intents and byte-exact restoration.
"""
import copy
import hashlib
import json
import re

from upgrade_fixture import canonical,require,validate_environment
from upgrade_config_context import ACTION_DOMAINS,PACKAGES,typed_sections

PREFIX='BM-RIG-UPGRADE241 '
JOURNAL_CAP=8<<20
RECORD_CAP=256<<10
MAX_RECORDS=64
INTERFACES={'rig241_lan':'eth1','r241101':'pppoe-r241101','r241102':'pppoe-r241102'}
FIELDS={'type','dev','inode','uid','gid','mode','nlink','size','mtime','ctime'}

def strip_cleanup_proof(body):
    """One framed fixed prelude, then the original serial log oracle."""
    require(type(body) is bytes,'complete owned restore log')
    begin=b'functional-cleanup-begin\n';end=b'functional-cleanup-end\n'
    require(body.startswith(begin) and body.count(begin)==body.count(end)==1,
            'one leading fixed cleanup frame')
    frame,tail=body[len(begin):].split(end,1)
    require(frame in (b'functional-cleanup-complete\nbm-decision-command rc=0\n',
            b'configuration-restored\nfunctional-cleanup-complete\nbm-decision-command rc=0\n',
            b'bm-decision-command rc=0\nfunctional-cleanup-complete\nbm-decision-command rc=0\n',
            b'bm-decision-command rc=0\nconfiguration-restored\nfunctional-cleanup-complete\nbm-decision-command rc=0\n'),
            'fully acknowledged fixed cleanup before unchanged serial undo')
    return tail


def volatile_value(value):
    require(type(value) is dict and set(value)=={'exists','body','mode','uid','gid','identity'} and
        value['exists'] is True and type(value['body']) is str and
        len(value['body'].encode())<=131072 and '\0' not in value['body'],
        'complete existing bounded volatile file')
    row=value['identity']
    require(type(row) is dict and set(row)==FIELDS and row['type']=='file' and
        type(row['dev']) is dict and set(row['dev'])=={'major','minor'} and
        all(type(v) is int and v>=0 for v in row['dev'].values()) and
        all(type(row[k]) is int and row[k]>=0 for k in FIELDS-{'type','dev'}) and
        row['inode']>0 and row['nlink']==1 and row['uid']==row['gid']==0 and
        row['size']==len(value['body'].encode()) and
        all(type(value[k]) is int and value[k]==row[k] for k in ('mode','uid','gid')),
        'typed physical volatile identity/body join')
    return copy.deepcopy(value)


def owned_delta(original,current,allowed):
    original=volatile_value(original);current=volatile_value(current)
    require(type(allowed) in (set,list,tuple) and set(allowed)<=set(INTERFACES),'fixed declared volatile interfaces')
    require(all(current['identity'][k]==original['identity'][k] for k in
        ('type','dev','uid','gid','mode','nlink')),'volatile immutable metadata')
    old=original['body'].splitlines(keepends=True);actual=current['body'].splitlines(keepends=True)
    retained=[];owned={}
    for line in actual:
        match=re.fullmatch(r"network\.([A-Za-z0-9_]+)\.(up|ifname)='([^'\r\n]*)'\n",line)
        if match and match[1] in INTERFACES:
            name,key,value=match.groups()
            require(name in allowed and (name,key) not in owned and
                value==('1' if key=='up' else INTERFACES[name]),
                'exact predeclared hotplug row; no duplicate or foreign value')
            owned[(name,key)]=value
        else:retained.append(line)
    require(retained==old and not any(
        re.match(r"network\.(rig241_lan|r241101|r241102)\.",line) for line in old),
        'every original non-owned volatile byte retained')
    return dict(ownedRows=sorted([name,key,value] for (name,key),value in owned.items()),
                original=original,current=current)


def restored_epoch(original,before,after,allowed,*,intent_time):
    proof=owned_delta(original,before,allowed);after=volatile_value(after)
    require(type(intent_time) is int and intent_time>=0,'closed restore intent clock')
    require(after['body']==original['body'] and
        all(after[k]==original[k] for k in ('exists','mode','uid','gid')) and
        all(after['identity'][k]==before['identity'][k] for k in
            ('type','dev','inode','uid','gid','mode','nlink')) and
        after['identity']['mtime']>=intent_time and after['identity']['ctime']>=intent_time,
        'same known file, exact original bytes/permissions, honest new native epoch')
    return dict(original=proof['original'],before=proof['current'],after=after,
                ownedRows=proof['ownedRows'],intentTime=intent_time)


def journal_records(body,*,nonce,boot,policy_sha):
    require(type(body) is bytes and len(body)<=JOURNAL_CAP,'bounded complete owned journal')
    result=[];offset=0
    for line in body.splitlines(keepends=True):
        require(line.endswith(b'\n') and len(line)<=RECORD_CAP and
            line.startswith(PREFIX.encode()),'complete owned record; foreign/partial journal refused')
        def unique(pairs):
            result={}
            for key,value in pairs:
                require(key not in result,'duplicate context JSON field')
                result[key]=value
            return result
        row=json.loads(line[len(PREFIX):],object_pairs_hook=unique)
        require(type(row) is dict and set(row)=={'schema','seq','nonce','boot','policySha256','previousBytes','event','value'} and
            row['schema']==1 and type(row['schema']) is int and
            type(row['seq']) is int and row['seq']==len(result) and
            row['nonce']==nonce and row['boot']==boot and row['policySha256']==policy_sha and
            type(row['previousBytes']) is int and row['previousBytes']==offset and
            row['event'] in ('declare','intent','cleanup-intent','volatile-intent','volatile-restored') and
            type(row['value']) is dict,'exact same-KIT ordered journal authority')
        result.append(row);offset+=len(line)
        require(len(result)<=MAX_RECORDS,'fixed record count')
    require(not result or result[0]['event']=='declare','declaration before any mutation authority')
    return result


def guard_program(expected,original_guard,policy):
    """Generate only the opt-in entry; default callers never use this function."""
    from package_idle_upgrade import source_program
    require(type(policy) is dict and policy.get('schema')==1,'explicit fixed safety policy')
    needle="fence();let selected=packages();fence();"
    require(original_guard.count(needle)==1,'one original full guard entry')
    static=original_guard.split('function fence(){',1)[1].split(
        " let f=fs.popen('/usr/bin/ucode '+expected.path+'/state.uc",1)[0]
    body=original_guard.replace(needle,SAFETY_CORE+"\n"+SAFETY_ENTRY+"\n"+needle)
    body=body.replace('FUNCTIONAL_STATIC_FENCE',static)
    return source_program({**expected,'fixture':copy.deepcopy(policy)},body)


def policy_value(owner):
    """Data is fixed before stage; later declarations must join this baseline."""
    import runpy
    from pathlib import Path
    from upgrade_fixture import environment,pool_spec,instance_spec
    from upgrade_functional import view_program,action_projection_program
    from package_idle_upgrade import CONFIG_RESTORE
    env=environment(owner.profile);view=copy.deepcopy(owner.functional_baseline_view)
    original=volatile_value(owner.original[1]['volatile'])
    require(not any(re.search(r'network\.(rig241_lan|r241101|r241102)\.',line)
        for line in original['body'].splitlines()),'no prior owned volatile rows')
    factory=runpy.run_path(str(Path(__file__).with_name('load-vm.py')))['pool_spec']
    view_source=view_program().decode()
    publication="printf('%J\\n',upgradeView());"
    require(view_source.count(publication)==1,'one original view publication')
    view_source=view_source.replace(publication,'return upgradeView();')
    projection=action_projection_program(pool_spec(factory,env),instance_spec(env)).decode()
    publication="printf('%J\\n',{view:view,actions:actions,projectedAt:now,carrierMac:mac});"
    require(projection.count(publication)==1,'one installed-source projection publication')
    projection=projection.replace(publication,'return {view:view,actions:actions,projectedAt:now,carrierMac:mac};')
    result=dict(schema=1,nonce=owner.token,environment=env,sections=typed_sections(view['sections']),
        originalVolatile=original,interfaces=INTERFACES,carrierMac=env['macs']['wan'],
        domains=[dict(id=id,package=package,names=sorted(names)) for id,package,names in ACTION_DOMAINS],
        packages=list(PACKAGES),viewProgram=view_source,projectionProgram=projection,
        legacyVersions={name:row['info']['version'] for name,row in owner.legacy_runtime['packages'].items()},
        devices=copy.deepcopy(owner.functional_device_baseline),
        shellRuntime=copy.deepcopy(owner.functional_shell_runtime),
        configRestore=copy.deepcopy(owner.config_expected),configRestoreProgram=CONFIG_RESTORE)
    result['policySha256']=hashlib.sha256(canonical(result)).hexdigest()
    return result


def declaration_value(context,view,projection,original_volatile,census,state):
    return dict(actions=copy.deepcopy(context.actions),baselineView=copy.deepcopy(view),
        originalVolatile=volatile_value(original_volatile),planSha256=context.plan_sha256,
        projectedAt=projection['projectedAt'],carrierMac=projection['carrierMac'],
        configRows=copy.deepcopy(census['configs']),legacyProcesses=copy.deepcopy(state['processes']))


# The entry runs inside the existing staged guard.uc and uses its unchanged
# package/source/ownership primitives. Dynamic modules load only after those
# physical source checks. All action and result data stays in watchdog.log.
SAFETY_CORE=r'''
function fixedSame(a,b){if(type(a)!=type(b))return false;if(type(a)=='object'){if(length(keys(a))!=length(keys(b)))return false;for(let k,v in a)if(!(k in b)||!fixedSame(v,b[k]))return false;return true;}if(type(a)=='array'){if(length(a)!=length(b))return false;for(let i=0;i<length(a);i++)if(!fixedSame(a[i],b[i]))return false;return true;}return a===b;}
function fixedDeclarationView(before,current,projectedAt){
 if(type(before)!='object'||type(current)!='object'||
  !fixedSame(sort(keys(before)),['pins','sections','time'])||!fixedSame(sort(keys(current)),['pins','sections','time']))return false;
 if(type(before.sections)!='object'||type(current.sections)!='object'||type(before.pins)!='object'||type(current.pins)!='object')return false;
 if(type(before.time)!='int'||type(current.time)!='int'||type(projectedAt)!='int'||
  before.time<0||before.time>projectedAt||projectedAt>current.time)return false;
 return fixedSame(before.sections,current.sections)&&fixedSame(before.pins,current.pins);
}
function fixedClone(v){return json(sprintf('%J',v));}
function fixedStatic(){FUNCTIONAL_STATIC_FENCE
 for(let row in expected.foreignFiles)foreign(row);
 let shell=expected.fixture.shellRuntime;check(shell.path==='/bin/busybox'&&fixedSame(stamp(fs.lstat(shell.path)),shell.identity)&&hash(shell.path)===shell.sha256&&fixedSame(stamp(fs.lstat(shell.path)),shell.identity),'unchanged original physical shell runtime');}
function fixedLog(){
 let p=expected.path+'/watchdog.log',before=stamp(fs.lstat(p));
 check(before&&before.type=='file'&&before.uid===0&&before.gid===0&&before.mode===384&&before.nlink===1&&before.size<=8388608,'owned context log native');
 let raw=text(p,8388608),rows=[],offset=0,lines=split(raw,'\n');check(pop(lines)==='','complete context journal');
 for(let line in lines){let encoded=line+'\n';check(length(encoded)<=262144&&substr(line,0,18)=='BM-RIG-UPGRADE241 ','owned complete context record');let row=json(substr(line,18));
  check(type(row)=='object'&&fixedSame(sort(keys(row)),['boot','event','nonce','policySha256','previousBytes','schema','seq','value'])&&row.schema===1&&row.seq===length(rows)&&row.nonce===expected.fixture.nonce&&row.boot===expected.boot&&row.policySha256===expected.fixture.policySha256&&row.previousBytes===offset&&type(row.value)=='object'&&row.event in ['declare','intent','cleanup-intent','volatile-intent','volatile-restored'],'context record authority/sequence');
  check(line==='BM-RIG-UPGRADE241 '+sprintf('%J',row),'one exact writer representation; duplicate fields refused');
  push(rows,row);offset+=length(encoded);check(length(rows)<=64,'context record count');}
 check(!length(rows)||rows[0].event=='declare','first declaration');check(fixedSame(before,stamp(fs.lstat(p))),'context full read closing');
 return {path:p,identity:before,raw:raw,rows:rows};
}
function fixedAppend(event,value){
 let old=fixedLog(),row={schema:1,seq:length(old.rows),nonce:expected.fixture.nonce,boot:expected.boot,policySha256:expected.fixture.policySha256,previousBytes:length(old.raw),event:event,value:value};
 let line='BM-RIG-UPGRADE241 '+sprintf('%J',row)+'\n';check(length(line)<=262144&&length(old.raw)+length(line)<=8388608&&length(old.rows)<64,'context append budget');
 check(fixedSame(old.identity,stamp(fs.lstat(old.path)))&&text(old.path,8388608)===old.raw,'context append CAS');
 let f=fs.open(old.path,'a');check(f&&f.write(line)===length(line)&&f.flush()===true&&f.close()===true,'context durable append');
 check(text(old.path,8388608)===old.raw+line,'context append full readback');return fixedLog();
}
function fixedInput(){let raw=fs.readfile('/dev/stdin',262145);check(type(raw)=='string'&&length(raw)<=262144,'context input cap');let v=json(raw);check(type(v)=='object','context input object');return v;}
function fixedView(){return loadstring(expected.fixture.viewProgram,{raw_mode:true})();}
function fixedConfigs(){
 let names=fs.lsdir('/etc/config'),rows=[];check(type(names)=='array'&&length(names)<=256,'full config directory');
 for(let name in sort(names)){check(match(name,/^[A-Za-z0-9_.-]+$/),'config name');let p='/etc/config/'+name,before=stamp(fs.lstat(p));
  check(before&&before.type=='file'&&before.uid===0&&before.gid===0&&before.nlink===1&&before.size<=1048576,'config regular metadata');let digest=hash(p);
  check(fixedSame(before,stamp(fs.lstat(p))),'config native/body closing');push(rows,{path:p,sha256:digest,identity:before});}
 return rows;
}
function fixedState(){
 let f=fs.popen('/usr/bin/ucode '+expected.path+'/state.uc bm-upgrade-acceptance '+expected.path,'r'),raw=f?f.read(2097153):null,extra=f?f.read(1):null,rc=f?f.close():-1;
 check(!extra&&rc===0&&type(raw)=='string'&&length(raw)<=2097152,'full fixture state');let value=json(raw);
 check(value.bootId===expected.boot&&value.hostname==='bm-upgrade-acceptance'&&fixedSame(value.hotplug,expected.baseline.hotplug)&&type(value.children)=='array'&&!length(value.children)&&type(value.activeJobs)=='array'&&!length(value.activeJobs),'quiescent known publisher/child state');
 return value;
}
function fixedVolatile(){
 let p='/var/state/network',before=stamp(fs.lstat(p));check(before&&before.type=='file'&&before.uid===0&&before.gid===0&&before.nlink===1&&before.size<=131072,'volatile physical file');
 let body=text(p,131072);check(fixedSame(before,stamp(fs.lstat(p)))&&length(body)===before.size,'volatile full body/native closing');
 return {exists:true,body:body,mode:before.mode,uid:before.uid,gid:before.gid,identity:before};
}
function fixedDelta(original,current,allowed){
 for(let k in ['type','dev','uid','gid','mode','nlink'])check(fixedSame(current.identity[k],original.identity[k]),'volatile immutable field');
 let lines=split(current.body,'\n'),retained=[],seen={};check(pop(lines)==='','volatile full newline');
 for(let line in lines){let m=match(line,/^network\.([A-Za-z0-9_]+)\.(up|ifname)='([^']*)'$/);
  if(m&&(m[1] in expected.fixture.interfaces)){check(m[1] in allowed,'unintended volatile interface');let key=m[1]+'.'+m[2];check(!(key in seen)&&m[3]==(m[2]=='up'?'1':expected.fixture.interfaces[m[1]]),'volatile exact owned value');seen[key]=true;}
  else push(retained,line);}
 check(join('\n',retained)+'\n'===original.body,'volatile every unrelated original byte');
}
function fixedDeclared(log){
 check(length(log.rows)&&log.rows[0].event=='declare','durable original declaration');let d=log.rows[0].value;
 check(fixedSame(sort(keys(d)),['actions','baselineView','carrierMac','configRows','legacyProcesses','originalVolatile','planSha256','projectedAt'])&&
  fixedSame(d.baselineView.sections,expected.fixture.sections)&&fixedSame(d.originalVolatile,expected.fixture.originalVolatile),'declaration original scope');
 check(type(d.actions)=='array'&&length(d.actions)===8&&type(d.planSha256)=='string'&&match(d.planSha256,/^[a-f0-9]{64}$/)&&type(d.projectedAt)=='int'&&d.projectedAt<=time()&&time()-d.projectedAt<=900&&d.carrierMac===expected.fixture.carrierMac,'declaration bounded fixed source plan');
 let states=[fixedClone(d.baselineView.sections)];
 for(let i=0;i<8;i++){let a=d.actions[i],domain=expected.fixture.domains[i];check(fixedSame(sort(keys(a)),['additions','id','package'])&&a.id===domain.id&&a.package===domain.package&&fixedSame(sort(keys(a.additions)),domain.names),'fixed action domains');
  let next=fixedClone(states[-1]);for(let name,row in a.additions){check(!(name in next[a.package])&&row['.name']===name&&row['.anonymous']===false&&type(row['.type'])=='string','new section only');next[a.package][name]=fixedClone(row);}push(states,next);}
 return {declaration:d,states:states};
}
function fixedAllowed(log){
 let allowed={},count=0,cleanups=[],restoring=false;
 for(let i=1;i<length(log.rows);i++){let row=log.rows[i],v=row.value;
  if(row.event=='intent'){check(!restoring&&fixedSame(sort(keys(v)),['actionIds','interfaces'])&&type(v.actionIds)=='array'&&type(v.interfaces)=='array','intent shape/order');for(let id in v.actionIds){check(count<8&&id===expected.fixture.domains[count].id,'intent exact action prefix');count++;}for(let name in v.interfaces){check((name in expected.fixture.interfaces)&&!(name in allowed),'one owned interface intent');allowed[name]=true;}}
  else if(row.event=='cleanup-intent'){restoring=true;check(v.group===['instance','pool','lan','config'][length(cleanups)]&&fixedSame(sort(keys(v)),v.group=='config'?['before','group']:['group']),'one ordered finite cleanup intent');check(v.group!='config'||type(v.before)=='array','full pre-restore config intent');push(cleanups,v.group);}
  else {restoring=true;check(length(cleanups)===4&&row.event in ['volatile-intent','volatile-restored'],'known post-cleanup event');}
 }
 return {interfaces:allowed,count:count,cleanups:cleanups};
}
function fixedPrefix(log,view){
 let data=fixedDeclared(log),scope=fixedAllowed(log),states=slice(data.states,0,scope.count+1);
 let state=fixedClone(data.states[scope.count]);
 for(let group in scope.cleanups){let indices=group=='instance'?[7,6]:group=='pool'?[4,5,3]:[];
  for(let index in indices){let domain=expected.fixture.domains[index];for(let name in domain.names)delete state[domain.package][name];push(states,fixedClone(state));}}
 let normalized=fixedClone(view.sections),pool=normalized.bm_pppoe.rig241;
 if(pool){let created=int(pool.created);check(match(pool.created,/^[1-9][0-9]*$/)&&created>=data.declaration.projectedAt&&created<=time(),'source-created pool clock');pool.created=data.declaration.actions[3].additions.rig241.created;}
 let found=false;for(let one in states)if(fixedSame(one,normalized))found=true;
 check(found,'full original-or-known owned config prefix; foreign state refused');
 for(let package in expected.fixture.packages){let row=view.pins[package],old=data.declaration.baselineView.pins[package];
  for(let k in ['type','dev','uid','gid','mode','nlink'])check(fixedSame(row.identity[k],old.identity[k]),'config immutable native fields');}
 let wanted={};for(let i=0;i<scope.count;i++)wanted[expected.fixture.domains[i].package]=true;
 let oldRows={},now=fixedConfigs();for(let row in data.declaration.configRows)oldRows[row.path]=row;
 check(length(now)===length(keys(oldRows)),'full config name count');
 for(let row in now){let old=oldRows[row.path],name=substr(row.path,12);check(old,'no foreign config file');
  if(!(name in wanted)){
   if(index(scope.cleanups,'config')<0)check(fixedSame(row,old),'unrelated full config native/body');
   else {check(row.sha256===old.sha256,'known original restored config bytes');for(let k in ['type','dev','uid','gid','mode','nlink','size'])check(fixedSame(row.identity[k],old.identity[k]),'known original restored config immutable metadata');}
  }
  else check(fixedSame(row,view.pins[name]),'full semantic/native config join');}
 return {data:data,scope:scope};
}
function fixedCall(object,method,args){
 let ubus=require('ubus'),bus=ubus.connect(null,10);check(bus,'owned cleanup bus');let value=bus.call(object,method,args),error=bus.error(true);bus.disconnect();
 check((error===null||error===0)&&type(value)=='object'&&value.ok===true&&!value.reason,'owned cleanup RPC acknowledgement');return value;
}
function fixedDiagnosticMeta(value){
 let raw=sprintf('%J',value),hash=2166136261;
 for(let i=0;i<length(raw);i++)hash=((hash^ord(raw,i))*16777619)&0xffffffff;
 return {type:type(value),encodedBytes:length(raw),fingerprintFNV1a32:sprintf('%08x',hash)};
}
function fixedPlaneMismatch(field,current,original){
 // Diagnostic fingerprints never authorize equality and contain no values.
 let rows=[],truncated=false;
 if(field=='planes'&&type(current)=='object'&&type(original)=='object'){
  let names=sort(keys({...original,...current}));
  for(let key in names)if(!(key in current)||!(key in original)||!fixedSame(current[key],original[key])){
   if(length(rows)>=8){truncated=true;continue;}
   push(rows,{key:substr(key,0,64),keyTruncated:length(key)>64,
    expectedPresent:key in original,actualPresent:key in current,
    expected:(key in original)?fixedDiagnosticMeta(original[key]):{type:'missing'},
    actual:(key in current)?fixedDiagnosticMeta(current[key]):{type:'missing'}});
  }
 }else push(rows,{key:substr(field,0,64),expected:fixedDiagnosticMeta(original),actual:fixedDiagnosticMeta(current)});
 let raw=sprintf('%J',{field:field,leaves:rows,truncated:truncated});
 if(length(raw)>8192)raw=sprintf('%J',{field:field,truncated:true});
 warn('bm-g241-restore-plane-mismatch '+raw+'\n');
 // Only the native link view may be captured, never another plane/config.
 // Its raw stderr is a private owned HOST artifact; equality still fails.
 if(field=='planes'&&type(current)=='object'&&type(original)=='object'&&
    type(current.linkDetails)=='string'&&!fixedSame(current.linkDetails,original.linkDetails)){
  let capture=sprintf('%J',{field:'linkDetails',actual:current.linkDetails});
  if(length(capture)<=4096)warn('bm-g241-restore-link-details-capture '+capture+'\n');
 }
}
function fixedRestored(log){
 let result=null;for(let row in log.rows)if(row.event=='volatile-restored')result=row.value;
 if(!result)return null;
 check(fixedSame(sort(keys(result)),['after','before','configRows','intentTime','original'])&&fixedSame(result.original,expected.fixture.originalVolatile),'restored context original');
 fixedDelta(result.original,result.before,fixedAllowed(log).interfaces);
 let a=result.after,b=result.before;
 check(a.body===result.original.body&&a.exists===true&&a.mode===result.original.mode&&a.uid===0&&a.gid===0,'exact restored bytes/permissions');
 for(let k in ['type','dev','inode','uid','gid','mode','nlink'])check(fixedSame(a.identity[k],b.identity[k]),'same known restored file');
 check(type(result.intentTime)=='int'&&a.identity.mtime>=result.intentTime&&a.identity.ctime>=result.intentTime&&fixedSame(a,fixedVolatile()),'honest current restored native epoch');
 return result;
}
function fixedDevices(restored){
 for(let name,old in expected.fixture.devices){let root='/sys/class/net/'+name;
  for(let k in ['ifindex','iflink'])check(int(trim(text(root+'/'+k,128)))===old[k],'fixed dedicated NIC generation');
  check(trim(text(root+'/address',128))===old.mac&&fs.readlink(root+'/master')===old.master,'fixed dedicated NIC ownership');
  if(restored)check(int(trim(text(root+'/flags',128)),16)===old.flags,'original dedicated NIC flags');
 }
}
function fixedNoWrite(log){
 check(!length(log.rows),'no declaration or write journal');fence();fixedDevices(true);
 let view=fixedView(),rows=fixedConfigs(),original=expected.fixture.configRestore.original;
 check(fixedSame(view.sections,expected.fixture.sections)&&length(rows)===length(keys(original)),'undeclared original full config scope');
 for(let row in rows){let old=original[substr(row.path,12)];check(old&&row.sha256===old.sha256,'undeclared original config bytes');
  for(let k in ['uid','gid','mode','size'])check(row.identity[k]===old[k],'undeclared original config metadata');}
 check(fixedSame(fixedVolatile(),expected.fixture.originalVolatile),'undeclared original volatile native/body');fence();
 return {noDeclarationNoWrite:true,original:fixedClone(expected.fixture.originalVolatile),configRows:rows};
}
function fixedWatchdogOwner(){
 check(length(ARGV)===2&&match(ARGV[1]||'',/^[1-9][0-9]*$/),'one actual watchdog caller PID');
 let pid=ARGV[1],path='/proc/'+pid,identity=expected.path+'/watchdog.identity',before=stamp(fs.lstat(identity));
 check(before&&before.type==='file'&&before.uid===0&&before.gid===0&&before.mode===384&&before.nlink===1&&before.size<=256,'owned original watchdog identity leaf');
 let line=text(identity,256),record=split(trim(line),' '),stat=text(path+'/stat',8192),splitAt=rindex(stat,') ');
 check(length(record)===3&&record[0]===pid&&record[2]===expected.fixture.nonce&&splitAt>=0&&split(substr(stat,splitAt+2),' ')[19]===record[1]&&line===join(' ',record)+'\n','original watchdog PID/start/token');
 let uid=match(text(path+'/status',8192),/\nUid:[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]+([0-9]+)\n/);
 check(uid&&fixedSame([int(uid[1]),int(uid[2]),int(uid[3]),int(uid[4])],[0,0,0,0]),'original watchdog root UIDs');
 let shell=expected.fixture.shellRuntime;
 check(fs.readlink(path+'/exe')===shell.path&&hash(path+'/exe')===shell.sha256&&fixedSame(stamp(fs.stat(path+'/exe')),shell.identity),'original watchdog shell runtime');
 check(text(path+'/cmdline',8192)==='/bin/sh\0'+expected.path+'/restore-body.sh\0undo\0watchdog\0','complete current restore-body argv');
 let selfStatus=text('/proc/self/status',8192),parent=match(selfStatus,/\nPPid:[ \t]+([1-9][0-9]*)\n/);check(parent,'bounded system caller');
 let parentStatus=text('/proc/'+parent[1]+'/status',8192),grand=match(parentStatus,/\nPPid:[ \t]+([1-9][0-9]*)\n/);
 check(grand&&grand[1]===pid&&fs.readlink('/proc/'+parent[1]+'/exe')==='/usr/bin/ucode'&&hash('/proc/'+parent[1]+'/exe')===hash('/usr/bin/ucode'),'actual original bounded system child ancestry');
 let finalStat=text(path+'/stat',8192),finalSplit=rindex(finalStat,') ');
 check(fixedSame(before,stamp(fs.lstat(identity)))&&text(identity,256)===line&&finalSplit>=0&&split(substr(finalStat,finalSplit+2),' ')[19]===record[1]&&text(path+'/cmdline',8192)==='/bin/sh\0'+expected.path+'/restore-body.sh\0undo\0watchdog\0','watchdog identity/process closing');
}
function fixedBindVolatile(row){
 let n=row.identity;
 expected.baseline.volatile={exists:row.exists,body:row.body,mode:row.mode,uid:row.uid,gid:row.gid,identity:{type:n.type,dev:{major:n.dev.major,minor:n.dev.minor},inode:n.inode,uid:n.uid,gid:n.gid,mode:n.mode,nlink:n.nlink,size:n.size,mtime:n.mtime,ctime:n.ctime}};
}
'''

SAFETY_ENTRY=r'''
let fixedMode=ARGV[0]||'',fixedModes=['functional-declare','functional-intent','functional-cleanup','functional-status','functional-watchdog-owner'];
if(index(fixedModes,fixedMode)>=0){
 fixedStatic();let fixedPackages=packages();fixedStatic();
 if(fixedMode==='functional-watchdog-owner'){fixedWatchdogOwner();exit(0);}
 let log=fixedLog();
 if(fixedMode!='functional-status'&&(fixedMode!='functional-cleanup'||length(log.rows)))
  for(let name,version in expected.fixture.legacyVersions)check(fixedPackages[name]?.version===version,'owned fixture requires exact known legacy payload');
 if(fixedMode=='functional-declare'){
  check(!length(log.rows),'one durable declaration');let input=fixedInput(),view=fixedView();check(fixedDeclarationView(input.baselineView,view,input.projectedAt),'declaration current full native view');
  check(fixedSame(input.configRows,fixedConfigs()),'declaration full config native rows');
  for(let row in input.configRows){let name=substr(row.path,12),old=expected.fixture.configRestore.original[name];check(old&&row.sha256===old.sha256&&row.identity.mode===old.mode&&row.identity.size===old.size,'declared original config body');}
  let projected=loadstring(expected.fixture.projectionProgram,{raw_mode:true})();
  check(projected.carrierMac===input.carrierMac&&projected.projectedAt>=input.projectedAt,'actual source projection epoch');
  projected.actions[3].additions.rig241.created=input.actions[3].additions.rig241.created;
  check(fixedSame(projected.actions,input.actions),'exact installed source action projection');
  let state=fixedState();check(fixedSame(input.legacyProcesses,state.processes),'declared complete accepted process epoch');fixedDevices(true);
  fixedAppend('declare',input);fixedDeclared(fixedLog());print('functional-declared\n');exit(0);
 }
 if(fixedMode=='functional-intent'){
  let input=fixedInput();fixedPrefix(log,fixedView());fixedAppend('intent',input);fixedAllowed(fixedLog());print('functional-intended\n');exit(0);
 }
 if(fixedMode=='functional-cleanup'){
  if(!length(log.rows)){fixedNoWrite(log);print('functional-cleanup-complete\n');exit(0);}
  let already=fixedRestored(log);
  if(already){check(fixedSame(already.configRows,fixedConfigs()),'closed cleanup current full configs');fixedBindVolatile(already.after);fence();print('functional-cleanup-complete\n');exit(0);}
  let context=fixedPrefix(log,fixedView());fixedState();fixedDevices(false);
  if(index(context.scope.cleanups,'instance')<0)fixedAppend('cleanup-intent',{group:'instance'});
  if(fixedView().sections.bm_wanbind.rig241_clients)fixedCall('bm.wanbind','instance_delete',{id:'rig241_clients'});
  fixedPrefix(fixedLog(),fixedView());
  if(index(fixedAllowed(fixedLog()).cleanups,'pool')<0)fixedAppend('cleanup-intent',{group:'pool'});
  if(fixedView().sections.bm_pppoe.rig241){let result=fixedCall('bm.pppoe','pool_delete',{id:'rig241',force:false});check(result.id==='rig241','exact removed pool');}
  fixedPrefix(fixedLog(),fixedView());
  if(index(fixedAllowed(fixedLog()).cleanups,'lan')<0)fixedAppend('cleanup-intent',{group:'lan'});
  if(fixedView().sections.network.rig241_lan)check(system('/sbin/ifdown rig241_lan')===0,'owned LAN down');
  let current=fixedView(),config=fixedClone(expected.fixture.configRestore);
  fixedPrefix(fixedLog(),current);
  if(index(fixedAllowed(fixedLog()).cleanups,'config')<0)fixedAppend('cleanup-intent',{group:'config',before:fixedConfigs()});
  for(let name,row in current.pins){let value={sha256:row.sha256,mode:row.identity.mode,size:row.identity.size};push(config.allowed[name],value);}
  loadstring('let expected=json('+sprintf('%J',sprintf('%J',config))+');\n'+expected.fixture.configRestoreProgram,{raw_mode:true})();
  for(let command in ['/bin/ubus call network reload','/etc/init.d/dnsmasq reload','/etc/init.d/firewall reload','/sbin/ip link set dev eth1 down','/sbin/ip link set dev eth2 down'])check(system(command)===0,'fixed original network restoration');
  fixedDevices(true);
  let state=fixedState(),before=fixedVolatile(),original=expected.fixture.originalVolatile;
  for(let k in ['planes','interfaces','links','bridge','statuses','backend','guardArmed','wanCount','lanCount']){
   if(!fixedSame(state[k],expected.baseline[k]))fixedPlaneMismatch(k,state[k],expected.baseline[k]);
   check(fixedSame(state[k],expected.baseline[k]),'full idle plane before volatile CAS '+k);
  }
  check(fixedSame(state.processes,context.data.declaration.legacyProcesses),'complete accepted process epoch before volatile CAS');
  fixedDelta(original,before,fixedAllowed(fixedLog()).interfaces);
  let intent=null;
  for(let row in fixedLog().rows)if(row.event=='volatile-intent'){check(!intent,'one volatile restore intent');intent=row.value;}
  if(!intent){intent={before:before,original:original,intentTime:time()};fixedAppend('volatile-intent',intent);}
  check(fixedSame(sort(keys(intent)),['before','intentTime','original'])&&fixedSame(intent.original,original)&&type(intent.intentTime)=='int','exact durable restore intent');
  fixedDelta(original,intent.before,fixedAllowed(fixedLog()).interfaces);
  if(fixedSame(before,intent.before)){
   check(fixedSame(before,fixedVolatile()),'volatile full pre-write CAS');
   check(fs.writefile('/var/state/network',original.body)===length(original.body),'original volatile bytes write');
  }else{
   check(before.body===original.body&&before.mode===original.mode,'known interrupted restore exact endpoint');
   for(let k in ['type','dev','inode','uid','gid','mode','nlink'])check(fixedSame(before.identity[k],intent.before.identity[k]),'known interrupted restore immutable identity');
   check(before.identity.mtime>=intent.intentTime&&before.identity.ctime>=intent.intentTime,'known interrupted restore honest epoch');
  }
  let after=fixedVolatile();check(after.body===original.body&&after.mode===original.mode,'volatile exact restore');
  fixedAppend('volatile-restored',{original:original,before:intent.before,after:after,intentTime:intent.intentTime,configRows:fixedConfigs()});
  fixedBindVolatile(fixedRestored(fixedLog()).after);fence();print('functional-cleanup-complete\n');exit(0);
 }
 if(!length(log.rows)){printf('%J\n',fixedNoWrite(log));exit(0);}
 let restored=fixedRestored(log);check(restored&&fixedSame(restored.configRows,fixedConfigs()),'closed restored context required');printf('%J\n',restored);exit(0);
}
if(fs.lstat(expected.path+'/watchdog.log')){
 let fixedClosed=fixedRestored(fixedLog());if(fixedClosed)fixedBindVolatile(fixedClosed.after);
}
'''
