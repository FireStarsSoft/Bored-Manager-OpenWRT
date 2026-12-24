"""Finite current-only helper/state guard inside an existing profiler owner."""

import hashlib,json,os,pathlib,re,shlex,stat

from rig_runner import verify_target_lock

from vm_boot import capture

IDENTITY="import * as fs from 'fs';\nfunction check(v,s){if(!v)die('known-helper snapshot '+s);}\nfunction same(a,b){return sprintf('%J',a)==sprintf('%J',b);}\nfunction stamp(s){return s?{type:s.type,dev:s.dev,inode:s.inode,mode:s.mode,uid:s.uid,gid:s.gid,nlink:s.nlink,size:s.size,mtime:s.mtime,ctime:s.ctime}:null;}\nfunction text(p,n){let s=fs.readfile(p,n+1),e=fs.error();check(type(s)=='string'&&length(s)<=n,'read '+p+': '+e);return s;}\nlet host=trim(text('/proc/sys/kernel/hostname',128)),boot=trim(text('/proc/sys/kernel/random/boot_id',128));\ncheck(host=='bm-scale-s500','target');\nfunction pin(p){\n let a=stamp(fs.lstat(p)),s=stamp(fs.stat(p));check(a&&s&&s.type=='file'&&s.uid===0&&s.size<=8388608,'file '+p);\n let f=fs.popen('/usr/bin/sha256sum '+p,'r');check(f,'hash opener');let h=f.read(512),tail=f.read(1),rc=f.close();\n check(!tail&&rc===0&&match(h||'',/^[a-f0-9]{64}  /),'hash '+p);\n check(same(a,stamp(fs.lstat(p)))&&same(s,stamp(fs.stat(p))),'file drift '+p);\n return {path:p,bytes:s.size,sha256:substr(h,0,64),lstat:a,stat:s};\n}\nlet paths=['/usr/share/ucode/bm/wanbind/ctl/pass.uc','/usr/share/ucode/bm/wanbind/ctl/reconcile.uc',\n '/usr/share/ucode/bm/wanbind/ctl/reconcile_adopt.uc','/usr/share/rpcd/ucode/luci',\n '/etc/hotplug.d/iface/00-netstate','/etc/hotplug.d/iface/20-firewall','/etc/hotplug.json',\n '/usr/share/bm/agentd.uc','/usr/share/bm/pppoed.uc','/usr/share/bm/wanbindd.uc',\n '/etc/init.d/network','/usr/bin/ucode','/lib/libc.so'];\nlet files=[];for(let p in paths)push(files,pin(p));\nlet configNames=fs.lsdir('/etc/config');check(type(configNames)=='array'&&length(configNames)<=128,'config census');\nconfigNames=sort(configNames);for(let n in configNames){\n check(n!='.'&&n!='..'&&match(n,/^[A-Za-z0-9_.-]+$/),'config name');push(files,pin('/etc/config/'+n));\n}\ncheck(same(configNames,sort(fs.lsdir('/etc/config'))),'config membership drift');\nlet f=fs.popen('/sbin/uci -q get bm_agent.main.native; /sbin/uci changes','r');check(f,'native opener');\nlet native=f.read(4097),tail=f.read(1),rc=f.close();check(rc===0&&!tail&&native=='0\\n','native mode/pending config');\nlet fast=fs.lstat('/usr/lib/ucode/bmfast.so'),err=fs.error();\ncheck(fast!=null||err=='No such file or directory','native artifact unread');\nlet o={schema:1,target:host,boot:boot,files:files,configNames:configNames,nativeMode:'0',nativeChanges:'',\n nativeArtifact:fast?pin('/usr/lib/ucode/bmfast.so'):null,qualification:false,acceptance:false};\ncheck(boot==trim(text('/proc/sys/kernel/random/boot_id',128)),'boot drift');\nlet out=sprintf('%J\\n',o);check(length(out)<=57344,'serialized output cap');printf('%s',out);\n"

PROCESSES="import * as fs from 'fs';\nlet bytes=0,currentPID=null;\nfunction check(v,s){if(!v)die('known-helper '+s);}\nfunction same(a,b){return sprintf('%J',a)==sprintf('%J',b);}\nfunction account(n){\n bytes+=n;check(bytes<=2097152,'aggregate read cap bytes='+bytes+' pid='+currentPID+' cap=2097152');\n}\nfunction text(p,cap){\n if(index(p,'/proc/')==0)currentPID=split(substr(p,6),'/')[0];\n let v=fs.readfile(p,cap+1),err=fs.error();\n check(type(v)=='string'&&length(v)<=cap,'read '+p+': '+err);\n account(length(v));return v;\n}\nfunction link(p,nullable){\n if(index(p,'/proc/')==0)currentPID=split(substr(p,6),'/')[0];\n let v=fs.readlink(p),err=fs.error();\n check(type(v)=='string'||(nullable&&v==null&&err=='No such file or directory'),'link '+p+': '+err);\n check(v==null||length(v)<=4096,'link cap');account(length(v||''));return v;\n}\nfunction identity(p){\n let s=text(p+'/stat',8192),c=rindex(s,') ');\n check(c>=0,'stat delimiter');let a=split(substr(s,c+2),' '),pid=substr(p,6);\n check(length(a)>=20&&match(a[19],/^[0-9]+$/)&&match(a[1],/^[0-9]+$/),'stat fields');\n check(substr(s,0,index(s,' '))==pid,'stat PID');\n return {pid:pid,start:a[19],ppid:a[1],emptyAllowed:a[0]=='Z'||(int(a[6])&2097152)!=0};\n}\nfunction stable(a,b){return a.pid==b.pid&&a.start==b.start&&a.ppid==b.ppid&&a.emptyAllowed==b.emptyAllowed;}\nfunction names(){\n let a=fs.lsdir('/proc'),err=fs.error();\n check(type(a)=='array'&&length(a)<=4096,'PID directory unread/cap: '+err);\n a=sort(filter(a,n=>match(n,/^[1-9][0-9]*$/)));check(length(a)>0,'empty PID set');return a;\n}\nfunction base(p){let a=split(p||'','/');return a[length(a)-1];}\nfunction category(cmd,exe,cwd){\n if(index(cmd,'bm-rig-')>=0||index(cmd,'watchdog')>=0||index(cmd,'observer')>=0||\n    index(exe||'','bm-rig-')>=0||index(cwd||'','bm-rig-')>=0)return 'rig-marker';\n if(!length(cmd))return 'typed-empty';\n let a=split(cmd,chr(0)),b=base(a[0]),e=base(exe);\n if(b=='ucode'||e=='ucode'){\n  for(let d in ['agentd','pppoed','wanbindd']){\n   let path='/usr/share/bm/'+d+'.uc';\n   if(same(a,['/usr/bin/ucode','-R','-S',path,''])||same(a,['ucode','-R','-S',path,'']))return 'product-'+d;\n  }\n  return 'generic-ucode';\n }\n if(b=='-ash'||b in ['sh','ash','bash','dash']||e in ['sh','ash','bash','dash'])return 'generic-shell';\n if(b=='busybox'&&a[1] in ['sh','ash'])return 'generic-shell';\n if(b=='sleep'||(b=='busybox'&&a[1]=='sleep'))return 'generic-sleep';\n if(b=='logread'&&index(cmd,'-f')>=0)return 'follow-log';\n if(b in ['strace','tcpdump','perf']||e in ['strace','tcpdump','perf'])return 'generic-tracer';\n if(b in ['python','python3']||e in ['python','python3'])return 'generic-python';\n if(exe=='/sbin/netifd'||exe=='/sbin/ubusd')return 'platform-'+base(exe);\n return 'outside-known-classes';\n}\nfunction status(p,pid){\n let s=text(p+'/status',8192),t=match(s,/\\nTracerPid:[ \\t]+([0-9]+)\\n/);\n let u=match(s,/\\nUid:[ \\t]+([0-9]+)[ \\t]+([0-9]+)[ \\t]+([0-9]+)[ \\t]+([0-9]+)\\n/);\n let n=match(s,/\\nPid:[ \\t]+([0-9]+)\\n/);\n check(t&&u&&n&&n[1]==pid,'status identity/UID/tracer');\n return {tracerPid:t[1],uids:[u[1],u[2],u[3],u[4]]};\n}\nlet self=fs.readlink('/proc/self');check(type(self)=='string'&&match(self,/^[1-9][0-9]*$/),'self readlink');\nlet selfOpening=identity('/proc/'+self),initial=names(),seen=false,rows=[],details=[];\nlet exes=[],cwds=[],classes=[];\nfunction intern(a,v){let n=index(a,v);if(n<0){n=length(a);push(a,v);}return n;}\nfor(let n in initial){\n let p='/proc/'+n,a=identity(p),cmd=text(p+'/cmdline',65536);\n check(!length(cmd)||substr(cmd,length(cmd)-1)==chr(0),'argv terminator');\n let empty=!length(cmd)&&a.emptyAllowed;\n check(length(cmd)||empty,'untyped empty argv');\n let exe=link(p+'/exe',empty),cwd=link(p+'/cwd',empty),role=category(cmd,exe,cwd);\n let relevant=role!='outside-known-classes'&&role!='typed-empty';\n let st=relevant?status(p,n):null;\n check(st==null||st.tracerPid=='0','traced process '+n);\n let z=identity(p);\n check(stable(a,z)&&text(p+'/cmdline',65536)==cmd&&link(p+'/exe',empty)==exe&&link(p+'/cwd',empty)==cwd,'process drift '+n);\n if(st)check(same(st,status(p,n)),'status drift '+n);\n push(rows,[n,a.start,a.ppid,intern(exes,exe),intern(cwds,cwd),length(cmd),intern(classes,role)]);\n if(relevant)push(details,{pid:n,start:a.start,ppid:a.ppid,argv:cmd,exe:exe,cwd:cwd,role:role,status:st});\n if(n==self){check(stable(a,selfOpening),'self opening drift');seen=true;}\n}\ncheck(seen,'self missing');\nlet parent='/proc/'+selfOpening.ppid,pa=identity(parent),parentFDs=[];\nfor(let fd in ['0','1','2'])push(parentFDs,{fd:fd,target:link(parent+'/fd/'+fd,false)});\ncheck(stable(pa,identity(parent)),'reader parent epoch drift');\nlet closing=names();check(same(initial,closing),'PID membership drift');\nlet selfClosing=identity('/proc/'+self);check(stable(selfOpening,selfClosing),'self closing drift');\nlet o={schema:1,collectionComplete:true,qualification:false,operationalAdmission:null,\n rows:rows,rowFields:['pid','start','ppid','exeIndex','cwdIndex','argvBytes','classIndex'],\n exes:exes,cwds:cwds,classes:classes,candidates:details,openingPIDSet:initial,closingPIDSet:closing,\n readerSelfOpening:selfOpening,readerSelfClosing:selfClosing,readerParent:pa,readerParentFDs:parentFDs,\n statCmdLinkStatusBytes:bytes,rawAllCmdlineRetained:false,fdTargetsRead:3,\n finiteSample:true,historicalOwnedChildrenClosed:null,unmatchedFDOnlyUsers:null,acceptance:false};\nlet out=sprintf('%J\\n',o);check(length(out)<=57344,'serialized output cap');printf('%s',out);\n"

NAMESPACE="import { lsdir,lstat,error } from 'fs';\nlet out={schema:1,complete:true,rows:[],unread:[]};\nfor(let base in ['/tmp','/root']) {\n let names=lsdir(base);if(type(names)!='array')die('namespace directory unread: '+base+': '+error());\n if(length(names)>4096)die('namespace directory cap');\n for(let name in names)if(index(name,'bm-rig-')==0) {\n  let path=base+'/'+name,s=lstat(path);if(!s)die('namespace lstat unread: '+path+': '+error());\n  push(out.rows,{path: path,type:s.type,dev:s.dev,inode:s.inode,uid:s.uid,gid:s.gid,mode:s.mode,nlink:s.nlink,size:s.size,mtime:s.mtime,ctime:s.ctime});\n }\n}\nprintf('%J\\n',out);"

def _guest_collect(vm,lock_descriptor):
 """No lock creation/adoption, mkdir, upload, process control or cleanup."""
 if vm.profile['role']!='scale' or vm.hostname!='bm-scale-s500' or vm.profile['host']!='127.0.0.1' or vm.profile['port']!=2222:
  raise ValueError('fixed scale VM only')
 def fence():
  verify_target_lock(vm.profile,lock_descriptor);vm.ownership()
 fence()
 for label,command in [('current-identity-opening','ucode -e '+shlex.quote(IDENTITY)),('current-namespace-opening','ucode -e '+shlex.quote(NAMESPACE)),('current-process-users','ucode -e '+shlex.quote(PROCESSES)),('current-namespace-closing','ucode -e '+shlex.quote(NAMESPACE)),('current-identity-closing','ucode -e '+shlex.quote(IDENTITY))]:
  fence();vm.console(command,label,seconds=15,max_bytes=65536,before_send=fence);fence()
 # Raw console blocks retained by LabSession; no inferred current or historical
 # closure boolean. Root must inspect exact JSON/command exits and bookends.
 return dict(schema=1,collected=True,qualification=False,historicalOwnedChildrenClosed=None,guestNamespaceClosed=None,acceptance=False)

def need(ok,why):
 if not ok:raise ValueError('known-helper admission '+why)

def decimal(v):return type(v) is str and re.fullmatch(r'[0-9]+',v) is not None

def strict(raw):
 def pairs(rows):
  d={}
  for k,v in rows:need(k not in d,'duplicate JSON key');d[k]=v
  return d
 return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _:(_ for _ in ()).throw(ValueError('nonfinite JSON')))

def process_assess(o,program,before,after,expected=None):
 result=dict(operationalAdmission=None,scope='finite sampled absence of named competing rig classes only',
  historicalOwnedChildrenClosed=None,unmatchedFDOnlyUsers=None,universalNamespaceClosed=None,
  globalMachineQuiet=False,acceptance=False,unresolved=[])
 try:
  need(type(o) is dict and type(o.get('schema')) is int and o['schema']==1 and o.get('collectionComplete') is True,'collection schema')
  need(o.get('qualification') is False and o.get('rawAllCmdlineRetained') is False and o.get('fdTargetsRead')==3,'finite projection scope')
  need(type(o['statCmdLinkStatusBytes']) is int and 0<=o['statCmdLinkStatusBytes']<=2097152,'read cap')
  need(o['rowFields']==['pid','start','ppid','exeIndex','cwdIndex','argvBytes','classIndex'],'row fields')
  rows={};pids=[]
  for r in o['rows']:
   need(type(r) is list and len(r)==7 and all(decimal(x) for x in r[:3]),'identity tuple')
   need(all(type(x) is int and x>=0 for x in r[3:]),'index/count types')
   need(r[0] not in rows and r[3]<len(o['exes']) and r[4]<len(o['cwds']) and r[6]<len(o['classes']) and r[5]<=65536,'tuple uniqueness/bounds')
   rows[r[0]]=r;pids.append(r[0])
  need(pids==sorted(pids)==o['openingPIDSet']==o['closingPIDSet'] and len(pids)<=4096,'full PID sets')
  selfid=o['readerSelfOpening'];need(selfid==o['readerSelfClosing'] and selfid['pid'] in rows,'self closing')
  need(rows[selfid['pid']][:3]==[selfid['pid'],selfid['start'],selfid['ppid']],'self tuple')
  parent=o['readerParent'];need(parent['pid']==selfid['ppid'] and parent['pid'] in rows and rows[parent['pid']][:3]==[parent['pid'],parent['start'],parent['ppid']],'parent tuple')
  need(o['readerParentFDs']==[dict(fd=str(i),target='/dev/ttyS0') for i in range(3)],'exact serial reader parent FD0/1/2')
  details={};roles={}
  for d in o['candidates']:
   need(type(d) is dict and set(d)=={'pid','start','ppid','argv','exe','cwd','role','status'},'candidate schema')
   need(d['pid'] in rows and d['pid'] not in details,'candidate identity/uniqueness');r=rows[d['pid']]
   need([d['pid'],d['start'],d['ppid']]==r[:3] and o['exes'][r[3]]==d['exe'] and o['cwds'][r[4]]==d['cwd'] and o['classes'][r[6]]==d['role'],'candidate tuple correspondence')
   need(type(d['argv']) is str and len(d['argv'].encode())==r[5] and d['argv'].endswith('\0'),'candidate raw argv')
   need(d['status']==dict(tracerPid='0',uids=['0']*4) if d['role']!='platform-ubusd' else d['status']==dict(tracerPid='0',uids=['81']*4),'candidate UID/tracer')
   details[d['pid']]=d;roles.setdefault(d['role'],[]).append(d)
  relevant={r[0] for r in rows.values() if o['classes'][r[6]] not in ('outside-known-classes','typed-empty')}
  need(relevant==set(details),'complete candidate ledger')
  own=details.get(selfid['pid']);need(own is not None and own['exe']=='/usr/bin/ucode','self executable')
  need(own['argv'] in ('ucode\0-e\0'+program+'\0','/usr/bin/ucode\0-e\0'+program+'\0'),'exact self invocation')
  par=details.get(parent['pid']);need(par is not None and par['role']=='generic-shell' and par['exe']=='/bin/busybox' and par['cwd']=='/root','serial parent executable/cwd')
  need(par['argv'] in ('-ash\0','/bin/ash\0','/bin/ash\0--login\0'), 'exact interactive parent argv')
  allowed={selfid['pid'],parent['pid']}
  for role in ['product-agentd','product-pppoed','product-wanbindd','platform-netifd','platform-ubusd']:
   need(len(roles.get(role,[]))==1,'one current '+role);d=roles[role][0]
   need(d['exe']==('/usr/bin/ucode' if role.startswith('product-') else '/sbin/'+role[9:]),'current product/platform executable')
   allowed.add(d['pid'])
  result['unresolved']=[d for pid,d in details.items() if pid not in allowed]
  if result['unresolved']:
   result['operationalAdmission']=False;result['reason']='unresolved known-class candidates';return result
  need(before==after,'original installed/config/runtime snapshot drift')
  if expected is None:
   result['reason']='root-selected original guest baseline missing';return result
  need(type(expected) is dict and set(expected)=={'schema','target','boot','files','configNames','nativeMode','nativeChanges','nativeArtifact'},'expected guest baseline schema')
  need(type(expected['schema']) is int and expected['schema']==1 and expected['target']=='bm-scale-s500','expected target/schema')
  for key in ['target','boot','configNames','nativeMode','nativeChanges']:need(before[key]==expected[key],'expected '+key)
  need(before['nativeMode']=='0' and before['nativeChanges']=='','native disabled/clean UCI')
  files={v['path']:v['sha256'] for v in before['files']}
  need(all(type(v) is str and re.fullmatch('[0-9a-f]{64}',v) for v in expected['files'].values()),'baseline hash schema')
  need(len(files)==len(before['files']) and files==expected['files'],'original installed/config/runtime bodies')
  native=before['nativeArtifact'];need((None if native is None else dict(path=native['path'],sha256=native['sha256']))==expected['nativeArtifact'],'native artifact baseline')
  result.update(operationalAdmission=True,reason='current finite known-class guard only; host/source/lease raw closure still required')
 except (ValueError,KeyError,TypeError,IndexError) as error:result.update(operationalAdmission=None,reason=str(error))
 return result

UNBOUND=['/etc/hotplug.d/iface/00-netstate','/etc/hotplug.d/iface/20-firewall','/etc/hotplug.json','/usr/bin/ucode','/lib/libc.so']

def stamp(v):
 need(type(v) is dict and set(v)=={'type','dev','inode','mode','uid','gid','nlink','size','mtime','ctime'},'typed file stamp')
 need(v['type'] in ['file','link'],'file/link stamp')
 need(type(v['dev']) is dict and set(v['dev'])=={'major','minor'} and all(type(n) is int and n>=0 for n in v['dev'].values()),'device stamp')
 need(all(type(v[k]) is int and v[k]>=0 for k in ['inode','mode','uid','gid','nlink','size','mtime','ctime']),'numeric stamp')
 need(v['inode']>0 and v['nlink']>0 and v['uid']==0,'stamp owner/identity')

def filepin(v):
 need(type(v) is dict and set(v)=={'path','bytes','sha256','lstat','stat'},'file snapshot shape')
 need(type(v['path']) is str and v['path'].startswith('/') and type(v['bytes']) is int and 0<=v['bytes']<=8388608,'file bytes/path')
 need(type(v['sha256']) is str and re.fullmatch('[0-9a-f]{64}',v['sha256']) is not None,'fresh hash schema')
 stamp(v['lstat']);stamp(v['stat']);need(v['stat']['type']=='file' and v['stat']['size']==v['bytes'],'fresh regular byte correspondence')

def assess_current(o,program,before,after,expected):
 result=dict(currentOnlyLiveAttributionAdmission=None,operationalAdmission=None,scope='current-only finite known-helper and installed state for one live profiler run',originalUnboundHashes={p:None for p in UNBOUND},historicalOwnedChildrenClosed=None,unmatchedFDOnlyUsers=None,universalNamespaceClosed=None,generalAdmission=None,livePassAttributionAdmission=None,performanceAcceptance=False,globalMachineQuiet=False,acceptance=False)
 try:
  base=process_assess(o,program,before,after,None)
  need(base.get('reason')=='root-selected original guest baseline missing' and base.get('unresolved')==[],'process/current snapshot refusal: '+base.get('reason','missing'))
  need(type(expected) is dict and set(expected)=={'schema','target','boot','files','configNames','nativeMode','nativeChanges','nativeArtifact'},'expected narrow shape')
  need(type(expected['schema']) is int and expected['schema']==1,'expected schema')
  need(set(k for k,v in expected['files'].items() if v is None)==set(UNBOUND) and len(expected['files'])==28,'exact five unbound +23 historical hashes')
  need(all(v is None or type(v) is str and re.fullmatch('[0-9a-f]{64}',v) is not None for v in expected['files'].values()),'historical hash schema')
  need(before==after,'fresh complete snapshot drift')
  for k in ['target','boot','configNames','nativeMode','nativeChanges']:need(before[k]==expected[k],'expected '+k)
  need(before['target']=='bm-scale-s500' and before['nativeMode']=='0' and before['nativeChanges']=='','native disabled clean/target')
  need(before.get('qualification') is False and before.get('acceptance') is False,'fresh diagnostic schema')
  need(before['configNames']==sorted(before['configNames']) and len(before['configNames'])==15 and len(set(before['configNames']))==15,'complete exact config membership')
  files={}
  for v in before['files']:
   filepin(v);need(v['path'] not in files,'duplicate fresh file');files[v['path']]=v
  need(set(files)==set(expected['files']),'all28 current file bookends')
  for p,h in expected['files'].items():
   if h is not None:need(files[p]['sha256']==h,'historical byte hash '+p)
  need({p for p in files if p.startswith('/etc/config/')}=={'/etc/config/'+n for n in before['configNames']},'config hash membership')
  native=before['nativeArtifact']
  if native is not None:filepin(native)
  need((None if native is None else dict(path=native['path'],sha256=native['sha256']))==expected['nativeArtifact'],'preserved native artifact hash')
  result.update(currentOnlyLiveAttributionAdmission=True,reason='fresh finite known-helper and23 original byte hashes;5 current typed bookends only; same current profiler lease only',unboundCurrentFiles=[files[p] for p in UNBOUND])
 except (ValueError,KeyError,TypeError,IndexError,AttributeError) as error:result['reason']=str(error)
 return result

def require(ok,why):
 if not ok:raise ValueError(why)

def proc_identity(entry):
 raw=(entry/'stat').read_text();require(len(raw.encode())<=8192,'stat cap')
 parts=raw[raw.rindex(') ')+2:].split();require(len(parts)>=20 and parts[19].isdigit(),'stat shape')
 return dict(pid=int(entry.name),startTicks=parts[19],parentPid=int(parts[1]),state=parts[0])

def same_epoch(a,b):return all(a[k]==b[k] for k in ('pid','startTicks','parentPid'))

def host_scan(tokens,controller):
 # Finite host argv/CWD/FD scan; retain unread/disappearing epochs, never signal.
 matches=[];unread=[];disappeared=[];seen=[];numeric=None;fd_count=0
 entries=list(pathlib.Path('/proc').iterdir());require(len(entries)<=8192,'proc directory cap')
 for entry in entries:
  if not entry.name.isdecimal() or int(entry.name)==os.getpid():continue
  try:
   identity=proc_identity(entry);seen.append(identity)
   if int(entry.name)==controller['pid']:numeric=identity
   with (entry/'cmdline').open('rb') as f:cmd=f.read(65537)
   require(len(cmd)<=65536,'cmdline cap');hits=[]
   if any(t.encode() in cmd for t in tokens):hits.append('argv')
   try:
    if any(t in os.readlink(entry/'cwd') for t in tokens):hits.append('cwd')
   except FileNotFoundError:
    # Same behavior as the audit, but retain the unavailable channel explicitly.
    if cmd:unread.append(dict(pid=entry.name,channel='cwd',error='FileNotFoundError'))
   fds=list((entry/'fd').iterdir());require(len(fds)<=8192,'per-process FD cap');fd_count+=len(fds);require(fd_count<=131072,'aggregate FD cap')
   for fd in fds:
    try:
     if any(t in os.readlink(fd) for t in tokens):hits.append('fd:'+fd.name)
    except FileNotFoundError:unread.append(dict(pid=entry.name,channel='fd:'+fd.name,error='FileNotFoundError'))
   closing=proc_identity(entry);require(same_epoch(identity,closing),'process epoch/parent drift: '+entry.name)
   if hits:matches.append(dict(identity=identity,hits=hits))
  except FileNotFoundError:disappeared.append(entry.name)
  except Exception as error:unread.append(dict(pid=entry.name,error=type(error).__name__+': '+str(error)))
 return dict(processes=seen,matches=matches,unread=unread,disappeared=disappeared,controllerNumericPid=numeric,fdEntries=fd_count)

# Fixed read-only collector/predicates above are independent of orchestration.
LABELS=('current-identity-opening','current-namespace-opening','current-process-users',
        'current-namespace-closing','current-identity-closing')
PHASES=('before','after')
FIXED_FILES=('/usr/share/ucode/bm/wanbind/ctl/pass.uc',
 '/usr/share/ucode/bm/wanbind/ctl/reconcile.uc','/usr/share/ucode/bm/wanbind/ctl/reconcile_adopt.uc',
 '/usr/share/rpcd/ucode/luci','/etc/hotplug.d/iface/00-netstate','/etc/hotplug.d/iface/20-firewall',
 '/etc/hotplug.json','/usr/share/bm/agentd.uc','/usr/share/bm/pppoed.uc',
 '/usr/share/bm/wanbindd.uc','/etc/init.d/network','/usr/bin/ucode','/lib/libc.so')

def identity(s):
    return tuple(getattr(s,k) for k in ('st_dev','st_ino','st_mode','st_nlink','st_size',
                                      'st_uid','st_gid','st_mtime_ns','st_ctime_ns'))

def read_pin(path,cap):
    p=pathlib.Path(path)
    need(p.is_absolute() and p==p.resolve(strict=True),'absolute physical input path')
    for parent in p.parents:need(not parent.is_symlink(),'linked input ancestry')
    a=p.lstat();need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and a.st_size<=cap,'regular input cap')
    with p.open('rb') as f:
        need(identity(os.fstat(f.fileno()))==identity(a),'input open identity')
        b=f.read(cap+1);need(len(b)<=cap and len(b)==a.st_size,'bounded complete input')
        need(identity(os.fstat(f.fileno()))==identity(a),'input read drift')
    need(identity(p.lstat())==identity(a),'input closing drift')
    return b,dict(path=str(p),bytes=len(b),sha256=hashlib.sha256(b).hexdigest(),identity=list(identity(a)))

def data_pin(spec,cap):
    need(type(spec) is dict and set(spec)=={'path','bytes','sha256'},'data pin shape')
    need(type(spec['path']) is str and type(spec['bytes']) is int and 0<=spec['bytes']<=cap,'data pin bounds')
    need(type(spec['sha256']) is str and re.fullmatch('[a-f0-9]{64}',spec['sha256']) is not None,'data pin hash')
    body,pin=read_pin(spec['path'],cap)
    need(all(pin[k]==spec[k] for k in spec),'data pin correspondence')
    return body,pin

def validate_expected(e):
    need(type(e) is dict and set(e)=={'schema','target','boot','files','configNames','nativeMode','nativeChanges','nativeArtifact'},'expected data schema')
    need(type(e['schema']) is int and e['schema']==1 and e['target']=='bm-scale-s500','expected target/schema')
    need(type(e['boot']) is str and re.fullmatch('[a-f0-9-]{36}',e['boot']) is not None,'expected boot')
    names=e['configNames'];need(type(names) is list and len(names)==15 and names==sorted(set(names)),'expected config membership')
    need(all(type(n) is str and re.fullmatch('[A-Za-z0-9_.-]+',n) is not None and n not in ('.','..') for n in names),'expected config names')
    files=e['files'];need(type(files) is dict and set(files)==set(FIXED_FILES)|{'/etc/config/'+n for n in names},'expected fixed files')
    need({p for p,h in files.items() if h is None}==set(UNBOUND),'exact five unbound originals')
    need(all(h is None or type(h) is str and re.fullmatch('[a-f0-9]{64}',h) is not None for h in files.values()),'expected known hash')
    need(e['nativeMode']=='0' and e['nativeChanges']=='','expected native disabled clean')
    fast=e['nativeArtifact'];need(fast is None or type(fast) is dict and set(fast)=={'path','sha256'} and fast['path']=='/usr/lib/ucode/bmfast.so' and type(fast['sha256']) is str and re.fullmatch('[a-f0-9]{64}',fast['sha256']) is not None,'expected native artifact')

def parse_console(raw,command,label,stamp):
    need(type(raw) is bytes and len(raw)<=65536,'console raw bytes/cap')
    need(type(stamp) is str and re.fullmatch('[0-9]+',stamp) is not None,'current owner stamp')
    marker='BM_'+stamp+'_'+label
    hits=list(re.finditer(rb'(?:^|\n)'+re.escape(marker.encode())+rb':([0-9]+)\r?\n',raw))
    need(len(hits)==1 and hits[0][1]==b'0','one closed0 console marker')
    # The sent source may be echoed but must never be interpreted as output JSON.
    values=[]
    for m in re.finditer(rb'(?:^|\n)(\{ ?"schema" ?:\s*1)',raw):
        try:
            text=raw[m.start(1):].decode('utf8');value,end=json.JSONDecoder().raw_decode(text)
            strict(text[:end]);tail=text[end:]
            pattern=r'\r?\n\r?\n'+re.escape(marker)+r':0\r?\nroot@bm-scale-s500:~# ?'
            if re.fullmatch(pattern,tail):values.append(value)
        except (ValueError,UnicodeError):pass
    need(len(values)==1,'one complete strict JSON/terminal prompt')
    return values[0]

def passive_metadata(value):
    keys={'dev','ino','bytes','mode','uid','gid','links','mtimeNs','ctimeNs'}
    need(type(value) is dict and set(value)==keys,'passive metadata schema')
    need(all(type(value[k]) is int and value[k]>=0 for k in keys),'passive metadata integer types')
    need(value['ino']>0 and value['links']==1 and value['uid']==0,'passive metadata owner/identity')

def passive_qemu(value):
    need(type(value) is dict and set(value)=={'schema','vm','ssh','http','rigRoot','uid','imageIdentity','pid','startTime','argv','cwd','executable','executableSha256'},'passive QEMU schema')
    need(type(value['schema']) is int and value['schema']==1 and value['vm']=='bm-scale-s500' and value['ssh']=='127.0.0.1:2222' and value['http']=='http://127.0.0.1:18080','passive QEMU target')
    need(all(type(value[k]) is int and value[k]>=0 for k in ('uid','pid','startTime')) and value['pid']>0 and value['uid']==0,'passive QEMU identity types')
    image=value['imageIdentity'];need(type(image) is dict and set(image)=={'device','inode','size','uid'} and all(type(v) is int and v>=0 for v in image.values()) and image['inode']>0 and image['uid']==0,'passive image identity')
    need(type(value['argv']) is list and 1<=len(value['argv'])<=128 and all(type(a) is str and len(a)<=4096 for a in value['argv']),'passive QEMU argv')
    need(all(type(value[k]) is str and value[k].startswith('/') and len(value[k])<=4096 for k in ('rigRoot','cwd','executable')),'passive QEMU paths')
    need(type(value['executableSha256']) is str and re.fullmatch('[a-f0-9]{64}',value['executableSha256']) is not None,'passive QEMU executable hash')

class CurrentOperationalGuard:
    """Finite current-state guard within the caller's existing lease and budget."""
    def __init__(self,path,sha256):
        need(type(sha256) is str and re.fullmatch('[a-f0-9]{64}',sha256) is not None,'guard spec hash')
        raw,pin=read_pin(path,65536);need(pin['sha256']==sha256,'guard spec pin')
        spec=strict(raw);need(type(spec) is dict and set(spec)=={'schema','target','expected','passiveProof'},'guard spec schema')
        need(type(spec['schema']) is int and spec['schema']==1 and spec['target']=='bm-scale-s500','guard spec target')
        body,expected_pin=data_pin(spec['expected'],57344);self.expected=strict(body);validate_expected(self.expected)
        body,passive_pin=data_pin(spec['passiveProof'],4<<20);self.passive=strict(body)
        need(self.passive.get('complete') is True and self.passive.get('currentHostGuardsPassed') is True and self.passive.get('unknown')==[],'closed selected passive host proof')
        passive_qemu(self.passive['closing']['qemu']);passive_qemu(self.passive['opening']['qemu'])
        need(self.passive['opening']['qemu']==self.passive['closing']['qemu'],'passive QEMU bookends')
        need(type(self.passive.get('backupHistoricalSha256')) is str and re.fullmatch('[a-f0-9]{64}',self.passive['backupHistoricalSha256']) is not None and self.passive.get('backupBodyRehashed') is False,'historical backup pin scope')
        self.inputs=[pin,expected_pin,passive_pin];self.evidence=[];self.phases={};self.failed=None;self.host_boot=None
        self.row=dict(schema=1,currentOnlyLiveAttributionAdmission=None,scope='finite current-only known-helper/source/config/native guard for one standalone live attribution run',
            originalUnboundHashes={p:None for p in UNBOUND},historicalOwnedChildrenClosed=None,unmatchedFDOnlyUsers=None,
            universalNamespaceClosed=None,generalAdmission=None,performanceAcceptance=False,acceptance=False,
            inputPins=self.inputs,phases=self.phases,normalPublicationClosed=False,
            backupHistoricalSha256=self.passive['backupHistoricalSha256'],backupBodyRehashed=False)

    def recheck(self):
        for pin in self.inputs+self.evidence:
            need(read_pin(pin['path'],max(pin['bytes'],1))[1]==pin,'guard input/raw identity drift')

    def demote(self,report,error):
        self.failed=self.failed or str(error);self.row['currentOnlyLiveAttributionAdmission']=None
        self.row['normalPublicationClosed']=False;self.row['error']=self.failed
        report['currentOperationalGuard']=self.row;report['currentGuardError']=self.failed;report['complete']=False

    def host_fence(self,vm):
        need(capture(vm.root)==self.passive['closing']['qemu'],'current QEMU generation/passive correspondence')
        boot=pathlib.Path('/proc/sys/kernel/random/boot_id').read_text()
        need(len(boot)<=128,'host boot cap')
        if self.host_boot is None:self.host_boot=boot
        need(boot==self.host_boot,'host boot drift')
        controls=self.passive['closing']['controls']
        need(len(controls)==5 and {pathlib.Path(r['path']).name for r in controls}=={'qemu.pid','bm-test.lock','console-control.sock','qemu.sock','console.log'},'complete passive controls')
        for r in controls:
            p=pathlib.Path(r['path']);need(p.parent==vm.root/'work' and not p.is_symlink(),'fixed control path')
            s=p.lstat();old=r['identity'];passive_metadata(old);kind=stat.S_ISSOCK if p.name in ('qemu.sock','console-control.sock') else stat.S_ISREG
            need(kind(s.st_mode) and s.st_uid==0 and s.st_nlink==1,'control type/owner')
            need((s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink)==tuple(old[k] for k in ['dev','ino','mode','uid','gid','links']),'control identity drift')
        backup=self.passive['closing']['backup'];p=pathlib.Path(backup['path'])
        need(p.is_absolute() and p==p.resolve(strict=True) and p.is_relative_to(vm.root/'backups') and p.name=='openwrt.img','fixed backup metadata path')
        s=p.lstat();old=backup['identity'];passive_metadata(old);need(stat.S_ISREG(s.st_mode) and tuple(identity(s))==tuple(old[k] for k in ['dev','ino','mode','links','bytes','uid','gid','mtimeNs','ctimeNs']),'backup metadata drift')

    def collect(self,vm,lock,budget,phase,window=None):
        need(phase in PHASES and phase not in self.phases,'unique guard phase')
        need(budget is not None,'standalone attribution budget required')
        if phase=='after':
            need(self.phases.get('before',{}).get('admission') is True,'before guard completed')
            need(window is not None and window.state.get('restored') is True and window.state.get('watchdogExited') is True,'normal restore/watchdog closure before closing guard')
        row=dict(complete=False,admission=None,consoleCalls=[]);self.phases[phase]=row
        vm.report['currentOperationalGuard']=self.row
        values=[]
        def fence():
            budget.remaining('current-guard-'+phase);verify_target_lock(vm.profile,lock);vm.ownership()
            self.recheck();self.host_fence(vm);budget.remaining('current-guard-'+phase+'-checked')
        def console(command,label,**options):
            need(label==LABELS[len(row['consoleCalls'])] and options['seconds']==15 and options['max_bytes']==65536,'exact five-call current guard')
            actual='current-'+phase+'-'+label.removeprefix('current-')
            command_path=vm.out/(actual+'.command');raw_path=vm.out/(actual+'.console')
            need(not os.path.lexists(command_path) and not os.path.lexists(raw_path),'guard evidence collision')
            source={'current-identity-opening':IDENTITY,'current-namespace-opening':NAMESPACE,'current-process-users':PROCESSES,'current-namespace-closing':NAMESPACE,'current-identity-closing':IDENTITY}[label]
            need(command=='ucode -e '+shlex.quote(source),'exact fixed collector command')
            sent=(command+"; bm_rc=$?; printf '\\nBM_"+vm.stamp+'_'+actual+":%s\\n' \"$bm_rc\"\r").encode()
            need(max(len(line) for line in sent.splitlines())<=256,'serial physical line cap')
            fence()
            with command_path.open('xb') as file:file.write(command.encode())
            cp=read_pin(command_path,16384)[1];self.evidence.append(cp)
            call=dict(label=actual,command=cp,complete=False);row['consoleCalls'].append(call);vm.save()
            prior=options['before_send']
            def before_send():fence();prior();fence()
            try:
                vm.console(command,actual,seconds=15,max_bytes=65536,before_send=before_send)
                fence();raw,rp=read_pin(raw_path,65536);self.evidence.append(rp);call['raw']=rp
                values.append(parse_console(raw,command,actual,vm.stamp));call['complete']=True
            finally:
                if os.path.lexists(raw_path) and 'raw' not in call:
                    try:call['raw']=read_pin(raw_path,65536)[1];self.evidence.append(call['raw'])
                    except (OSError,ValueError) as error:call['rawError']=str(error)
                vm.save()
        class Reader:
            def __getattr__(self,name):return console if name=='console' else getattr(vm,name)
        try:
            fence()
            owner=proc_identity(pathlib.Path('/proc')/str(os.getpid()))
            tokens=['endurance-window.py','endurance-job.py','vm-resume-watchdog.py','netifd-flush-watchdog.py','profile-context-vm.py','profile-daemon-vm.py','forwarding-diagnostic.py','/tmp/bm-rig-transition-','/root/bm-rig-topology-']
            row['hostOpening']=host_scan(tokens,owner)
            need(all(row['hostOpening'][k]==[] for k in ('matches','unread','disappeared')),'host known-helper opening unresolved')
            _guest_collect(Reader(),lock);fence()
            row['hostClosing']=host_scan(tokens,owner)
            need(all(row['hostClosing'][k]==[] for k in ('matches','unread','disappeared')),'host known-helper closing unresolved')
            need(len(values)==5 and all(c['complete'] for c in row['consoleCalls']),'all five raw calls closed')
            before,ns1,processes,ns2,after=values
            need(ns1==ns2 and ns1.get('complete') is True and ns1.get('unread')==[],'within-phase namespace metadata bookends')
            result=assess_current(processes,PROCESSES,before,after,self.expected)
            need(result['currentOnlyLiveAttributionAdmission'] is True,'current predicate refusal: '+result.get('reason','unknown'))
            if phase=='after':
                original=self.phases['before']['snapshot']
                need({r['path']:r['sha256'] for r in before['files']}=={r['path']:r['sha256'] for r in original['files']},'operation restored byte hashes')
                need({r['path']:r for r in before['files'] if r['path'] in UNBOUND}=={r['path']:r for r in original['files'] if r['path'] in UNBOUND},'operation current-five typed bookends')
                need(all(before[k]==original[k] for k in ('target','boot','configNames','nativeMode','nativeChanges','nativeArtifact')),'operation config/native/boot bookends')
            row.update(complete=True,admission=True,snapshot=before,processes=processes,namespace=ns1,decision=result)
            self.recheck();vm.save()
        except (Exception,KeyboardInterrupt) as error:
            self.demote(vm.report,error);raise

    def finish(self,vm,budget,lease_closed):
        """File-only publication after the existing owner and normal undo close."""
        try:
            need(vm.report.get('complete') is True and not self.failed,'normal profiler result complete')
            need(lease_closed is True,'owned lease descriptor closed')
            need(all(self.phases.get(p,{}).get('admission') is True for p in PHASES),'both guard phases closed')
            budget.remaining('current-guard-publication');self.recheck()
            self.row.update(currentOnlyLiveAttributionAdmission=True,normalPublicationClosed=True,ownedLeaseDescriptorClosed=True)
            # Match the real save_json wire contract while keeping tuple-valued
            # process identities in memory. Strict decoding also refuses JSON key
            # collisions; equality must cover the exact saved bytes.
            expected=(json.dumps(vm.report,indent=2,ensure_ascii=False,allow_nan=False)+'\n').encode('utf-8')
            strict(expected)
            vm.save();body,pin=read_pin(vm.out/'result.json',16<<20)
            strict(body)
            need(body==expected,'final guard publication reread');self.recheck()
            budget.remaining('current-guard-publication-closing')
        except (Exception,KeyboardInterrupt) as error:
            self.demote(vm.report,error)
            try:vm.save()
            except (Exception,KeyboardInterrupt) as save_error:self.row['failedPublicationSaveError']=str(save_error)

