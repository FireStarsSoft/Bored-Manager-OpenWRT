"""Opt-in three receiver lifecycle around the existing idle ordinary owner.

The existing two-receiver scale controller is unchanged. This module performs
only the registered upgrade diagnostic hook lifecycle and normal undo.
"""
import copy
import hashlib
import json
import os
import pathlib
import re
import shlex
import time

import decision_session as ds
from host_underlay import decode, read_file
from lab_session import LabSession
import notify_ordinary_actor as actor
from notify_ordinary_owner import OrdinaryOwner, OrdinaryCollector, run_owner, state_value, exact_target
from notify_receiver_trace import ALL_ROLES, ALL_HOOKS, HELPER, ALL_RECEIVER_LIMITS, build, analyze_all, _exact
from notify_receiver_window import scripts, metadata_command, OUTER_SECONDS, RESTORE_RESERVE, mono
from wire_producer import CaptureBudget, Limits

ROLE_SERVICE={'agent':'bm-agent','pppoe':'bm-pppoe','wanbind':'bm-wanbind'}
FOLD={'agent':'agent-fold','pppoe':'ppp-fold','wanbind':'wanbind-fold'}
STATUS_CAP=16384
P2_CLOSE_IDENTITY_CAP=1<<20
P2_CLOSE_READ_CAP=2<<20
P2_CLOSE_CAP=4<<20
P2_CLOSE_SCAN_CAP=P2_CLOSE_CAP-1024
STATUS_METADATA_CAP=16384
STATUS_SNAPSHOT_CAP=3*STATUS_CAP+STATUS_METADATA_CAP

# Only these three generation-derived files. Raw bodies follow one bounded
# metadata line, without JSON escaping multiplying their byte allowance.
STATUS_SNAPSHOT=r'''import * as fs from 'fs';
function check(ok,why){if(!ok)die('receiver status snapshot '+why);}
function same(a,b){return sprintf('%J',a)==sprintf('%J',b);}
let root=ARGV[0],generations=json(ARGV[1]),roles=['agent','pppoe','wanbind'];
check(length(ARGV)==2&&match(root,/^\/tmp\/bm-rig-transition-[0-9]{10,20}-receiver-witness\/notify-receiver$/),'fixed root');
check(type(generations)=='array'&&length(generations)==3,'three generations');
function stamp(p,directory){let s=fs.lstat(p);check(s&&s.type==(directory?'directory':'file')&&s.uid===0&&type(s.gid)=='int'&&s.gid>=0,'type/owner');
check(type(s.inode)=='int'&&s.inode>0&&type(s.dev?.major)=='int'&&type(s.dev?.minor)=='int'&&s.dev.major>=0&&s.dev.minor>=0&&s.dev.major<=0xffffffff&&s.dev.minor<=0xffffffff&&type(s.mode)=='int','stable identity');
if(directory)return {dev:s.dev,inode:s.inode,uid:s.uid,gid:s.gid,mode:s.mode};
check(type(s.nlink)=='int'&&s.nlink>0&&type(s.size)=='int'&&s.size>=0&&type(s.mtime)=='int'&&type(s.ctime)=='int','file identity');
check(s.gid===0&&s.nlink===1&&(s.mode in [0o600,0o644,0o755])&&s.size<=16384,'file metadata/cap');
return {dev:s.dev,inode:s.inode,uid:s.uid,gid:s.gid,mode:s.mode,nlink:s.nlink,size:s.size,mtime:s.mtime,ctime:s.ctime};}
function ancestors(){let parts=split(root,'/'),path='',out=[];for(let i=1;i<length(parts);i++){path+='/'+parts[i];push(out,{path:path,identity:stamp(path,true)});}return out;}
function hash(p){let f=fs.popen('/usr/bin/sha256sum '+p,'r'),v=f?f.read(512):null,e=f?f.read(1):null,rc=f?f.close():-1,m=match(v||'',/^([a-f0-9]{64})  /);check(!e&&rc===0&&m,'hash');return m[1];}
let opening=ancestors(),files=[],bodies=[];
for(let i=0;i<3;i++){let g=generations[i];check(type(g)=='object'&&same(sort(keys(g)),['pid','role','startTicks'])&&g.role==roles[i]&&type(g.pid)=='int'&&g.pid>0&&g.pid<=4194304&&type(g.startTicks)=='string'&&match(g.startTicks,/^[0-9]{1,20}$/),'generation');
let path=root+'/'+g.role+'-'+g.pid+'-'+g.startTicks+'.status.json',first=stamp(path,false),h=hash(path),body=fs.readfile(path,16385);
check(type(body)=='string'&&length(body)==first.size&&length(body)>0&&length(body)<=16384,'body cap/length');
push(files,{role:g.role,path:path,bytes:length(body),sha256:h,opening:first});push(bodies,body);}
for(let i=0;i<3;i++){let row=files[i],body=fs.readfile(row.path,16385),h=hash(row.path),last=stamp(row.path,false);
check(type(body)=='string'&&body==bodies[i]&&h==row.sha256&&same(last,row.opening),'closing body/hash/identity drift');row.closing=last;}
let closing=ancestors();check(same(opening,closing),'ancestor drift');
let header=sprintf('%J\n',{schema:1,ancestors:{opening:opening,closing:closing},files:files}),total=length(header);
check(length(header)<=16384,'metadata cap');for(let body in bodies)total+=length(body);check(total<=65536,'aggregate cap');
let output=fs.open('/dev/stdout','w');check(output&&output.write(header)==length(header),'metadata publication');
for(let body in bodies)check(output.write(body)==length(body),'body publication');
check(output.flush()===true&&output.close()===true,'publication close');
'''

def status_snapshot(raw,root,paths):
    """Decode a closed fixed snapshot, retaining the exact per-file bodies."""
    require(type(raw) is bytes and 0<len(raw)<=STATUS_SNAPSHOT_CAP,'snapshot output cap')
    def unique(pairs):
        value={}
        for key,item in pairs:
            require(key not in value,'snapshot duplicate JSON key');value[key]=item
        return value
    def decoded(body):
        try:return json.loads(body,object_pairs_hook=unique)
        except (UnicodeError,json.JSONDecodeError) as error:raise ValueError('ordinary receivers snapshot JSON unread') from error
    header,separator,remaining=raw.partition(b'\n')
    require(separator and len(header)+1<=STATUS_METADATA_CAP,'snapshot metadata termination/cap')
    value=decoded(header)
    require(type(value) is dict and set(value)=={'schema','ancestors','files'} and type(value['schema']) is int and value['schema']==1,'snapshot schema')
    ancestors=value['ancestors'];expected=['/'+ '/'.join(root.split('/')[1:i]) for i in range(2,len(root.split('/'))+1)]
    require(type(ancestors) is dict and set(ancestors)=={'opening','closing'} and _exact(ancestors['opening'],ancestors['closing'])
        and type(ancestors['opening']) is list and len(ancestors['opening'])==len(expected),'snapshot ancestor fences')
    def identity(row,directory):
        keys={'dev','inode','uid','gid','mode'} if directory else {'dev','inode','uid','gid','mode','nlink','size','mtime','ctime'}
        require(type(row) is dict and set(row)==keys
            and type(row['dev']) is dict and set(row['dev'])=={'major','minor'}
            and all(type(row['dev'][key]) is int and 0<=row['dev'][key]<=0xffffffff for key in ('major','minor'))
            and all(type(row[key]) is int and row[key]>=0 for key in keys-{'dev'})
            and row['inode']>0 and row['uid']==0,'snapshot identity schema')
        if not directory:require(row['gid']==0 and row['nlink']==1 and row['mode'] in (0o600,0o644,0o755) and row['size']<=STATUS_CAP,'snapshot file metadata')
    for row,path in zip(ancestors['opening'],expected):
        require(type(row) is dict and set(row)=={'path','identity'} and row['path']==path,'snapshot ancestor path');identity(row['identity'],True)
    require(type(value['files']) is list and len(value['files'])==3 and list(paths)==list(ALL_ROLES),'snapshot fixed file census')
    found={}
    for row,(role,path) in zip(value['files'],paths.items()):
        require(type(row) is dict and set(row)=={'role','path','bytes','sha256','opening','closing'} and row['role']==role and row['path']==path
            and type(row['bytes']) is int and 0<row['bytes']<=STATUS_CAP and type(row['sha256']) is str and re.fullmatch('[a-f0-9]{64}',row['sha256'])
            and _exact(row['opening'],row['closing']),'snapshot fixed file/pin fences')
        identity(row['opening'],False)
        body,remaining=remaining[:row['bytes']],remaining[row['bytes']:]
        require(len(body)==row['bytes']==row['opening']['size'] and actor.sha256(body)==row['sha256'],'snapshot exact body/hash')
        found[role]=(body,decoded(body),row)
    require(remaining==b'','snapshot trailing/duplicate body')
    return found,value

# Used only after original modules are restored, all diagnostic writers have
# exited and every known product channel was retained. Two complete bounded
# censuses precede exact unlink; unknown names or changed identities refuse.
NAMESPACE_CHECK = r'''import * as fs from 'fs';
let root=ARGV[0],expected=json(ARGV[1]),allowed=json(ARGV[2]);
function stamp(s){if(!s)die('receiver missing stamp');return {dev:s.dev,inode:s.inode,uid:s.uid,gid:s.gid,mode:s.mode};}
function hash(p){let f=fs.popen('/usr/bin/sha256sum '+p,'r'),h=f?f.read(512):null,e=f?f.read(1):null,rc=f?f.close():-1;if(e||rc!==0||!match(h||'',/^[a-f0-9]{64}  /))die('receiver file pin');return substr(h,0,64);}
let dirs=['compile-libs/bm','compile-libs','notify-receiver'],files=[],directories={};
function walk(rel){let p=root+(rel?'/'+rel:''),s=fs.lstat(p);if(!s||s.type!='directory'||s.uid!==0||s.mode!==448)die('receiver cleanup directory');directories[rel]=stamp(s);let names=fs.lsdir(p);if(type(names)!='array')die('receiver directory unread');for(let n in sort(names)){let r=rel?rel+'/'+n:n,v=fs.lstat(root+'/'+r);if(!v)die('receiver cleanup unread');if(v.type=='directory'){if(!(r in dirs))die('receiver unknown directory');walk(r);}else{if(!(r in allowed)||v.type!='file'||v.uid!==0||v.nlink!==1||v.size>2097152)die('receiver unknown file');let h=hash(root+'/'+r);push(files,{name:r,identity:stamp(v),bytes:v.size,sha256:h});if(length(files)>64)die('receiver cleanup cap');}}}
if(sprintf('%J',stamp(fs.lstat(root)))!=sprintf('%J',expected))die('receiver owned directory changed');walk('');
let census={directories:directories,files:files};
'''
NAMESPACE_CENSUS=NAMESPACE_CHECK+"printf('%J\\n',census);"
NAMESPACE_REMOVE=NAMESPACE_CHECK+r'''if(sprintf('%J',census)!=sprintf('%J',json(ARGV[3])))die('receiver closing CAS changed');
for(let row in files){let p=root+'/'+row.name,s=fs.lstat(p);if(!s||s.type!='file'||s.nlink!==1||s.size!==row.bytes||sprintf('%J',stamp(s))!=sprintf('%J',row.identity)||hash(p)!=row.sha256)die('receiver exact file changed');if(!fs.unlink(p))die('receiver exact unlink');}
for(let dir in dirs){let s=fs.lstat(root+'/'+dir);if(s){if(s.type!='directory'||sprintf('%J',stamp(s))!=sprintf('%J',directories[dir])||!fs.rmdir(root+'/'+dir))die('receiver owned rmdir');}}
if(sprintf('%J',stamp(fs.lstat(root)))!=sprintf('%J',directories[''])||!fs.rmdir(root)||fs.lstat(root))die('receiver root rmdir');print('closed\n');'''
PUT_CODE="import * as fs from 'fs';let p=ARGV[0],root=ARGV[1],parts=split(substr(p,length(root)+1),'/'),parent=root;for(let i=0;i<length(parts);i++){let s=fs.lstat(parent);if(!s||s.type!='directory'||s.uid!==0||s.mode!==448)die('receiver staging parent');parent+='/'+parts[i];}if(fs.lstat(p))die('receiver staging exists');let body=fs.readfile('/dev/stdin',262145);if(type(body)!='string'||length(body)>262144)die('receiver staging cap');let f=fs.open(p,'wx',0o600);if(!f||f.write(body)!==length(body)||f.flush()!==true||f.close()!==true)die('receiver staging write');let q=fs.popen('/usr/bin/sha256sum '+p,'r'),h=q?q.read(512):null,e=q?q.read(1):null,rc=q?q.close():-1;if(e||rc!==0||substr(h||'',0,64)!=ARGV[2])die('receiver staging hash');let s=fs.lstat(p);printf('%J\\n',{identity:{dev:s.dev,inode:s.inode,uid:s.uid,gid:s.gid,mode:s.mode},bytes:s.size,sha256:ARGV[2],nlink:s.nlink});"

def namespace_program(directory,allowed,census=None):
    code=NAMESPACE_CENSUS if census is None else NAMESPACE_REMOVE
    return code.replace('json(ARGV[1])',json.dumps(directory,separators=(',',':'))).replace('json(ARGV[2])',json.dumps(sorted(allowed),separators=(',',':'))).replace('ARGV[3]',json.dumps(json.dumps(census,separators=(',',':'))))

def require(ok,why):
    if not ok:raise ValueError('ordinary receivers '+why)

def demote(vm,*rows):
    vm.report['complete']=False
    if 'sourceCollectionComplete' in vm.report:vm.report['sourceCollectionComplete']=False
    for row in rows:
        row.update(complete=False,collectionComplete=False,censored=True)
        if type(row.get('protocol')) is dict:row['protocol']['complete']=False

def generation(value,role,boot,process):
    expected=['/usr/bin/ucode','-R','-S','/usr/share/bm/'+ALL_ROLES[role]+'.uc','']
    require(type(value) is dict and set(value)=={'bootId','pid','startTicks','role','argv'} and value['bootId']==boot
        and value['role']==role and type(value['pid']) is int and value['pid']==process['pid']
        and type(value['startTicks']) is str and value['startTicks']==process['startTicks'] and _exact(value['argv'],expected)
        and process['argvSha256']==actor.sha256('\0'.join(expected).encode()),'exact current role/argv/epoch differs')
    return value

def restarted(before,after):
    require(set(before)==set(after)==set(actor.DAEMONS),'five restart epochs incomplete')
    for name in ('netifd','ubusd'):require(before[name]==after[name],'original publisher/broker restarted')
    for name in ROLE_SERVICE.values():
        old,new=before[name],after[name]
        require((old['pid'],old['startTicks'])!=(new['pid'],new['startTicks']),'requested receiver did not restart')
        require({k:v for k,v in old.items() if k not in ('pid','startTicks')}==
            {k:v for k,v in new.items() if k not in ('pid','startTicks')},'receiver executable/argv/UID drift')
    require(len({after[name]['pid'] for name in ROLE_SERVICE.values()})==3,'duplicate current receiver PID')

def baseline(state,raw,original,original_raw):
    for key in ('hashes','objects','links','bridge','fixtures','volatile','children','hotplug_running','active_jobs'):
        require(getattr(state,key)==getattr(original,key),'full idle baseline differs: '+key)
    require(raw['volatile']==original_raw['volatile'] and raw['planes']==original_raw['planes']
        and raw['hotplug']==original_raw['hotplug'],'full kernel/volatile metadata/hotplug drift')

def cohort(raw,role):
    """After analyze_all, count completed typed up callback→fold occurrences.

    A completed fold returning false is a real no-op for proto:none; it is not
    a managed PPP/LAN state change or a source/delivery oracle.
    """
    rows=[decode(line) for line in raw.splitlines()];selected={};exits=set();counts={name:0 for name in actor.NAMES}
    for row in rows[1:-1]:
        if row.get('stage')=='callback' and row.get('phase')=='enter':
            payload=row['payload'];data=payload.get('data')
            if payload.get('type')=='interface.update' and type(data) is dict and data.get('interface') in counts and data.get('up') is True:
                selected[row['token']]=data['interface']
        if row.get('stage')==FOLD[role] and row.get('phase')=='exit':exits.add(row['token'])
    for token,name in selected.items():
        if token in exits:counts[name]+=1
    require(all(value>0 for value in counts.values()),'selected up callback/completed fold unread for '+role)
    return dict(completedFixtureUpFolds=counts,scope='actual completed fold, including no-op false return for unrelated proto:none')

def status_context(status,role,boot,run,pins,process):
    keys={'schema','diagnostic','acceptance','runId','pins','generation','clock','limits','state','complete','beganMono','endedMono',
        'attempted','stored','bytes','errors','outstanding'}
    require(type(status) is dict and set(status)==keys and type(status['schema']) is int and status['schema']==1
        and status['diagnostic'] is True and status['acceptance'] is False and status['runId']==run
        and _exact(status['pins'],pins) and _exact(status['limits'],ALL_RECEIVER_LIMITS) and status['clock']=='CLOCK_MONOTONIC'
        and status['state'] in ('prepared','active','window-end') and type(status['complete']) is bool
        and status['complete']==(status['state']=='window-end') and status['errors']==[]
        and all(type(status[key]) is int and status[key]>=0 for key in ('attempted','stored','bytes','outstanding'))
        and status['attempted']==status['stored'] and status['attempted']<=2046 and status['bytes']<=2<<20,'exact bounded receiver status differs')
    generation(status['generation'],role,boot,process)
    if status['state']=='prepared':
        require(status['beganMono'] is None and status['endedMono'] is None and all(status[key]==0 for key in ('attempted','stored','bytes','outstanding')),'prepared receiver already used')
    else:
        began=mono(status['beganMono'])
        if status['state']=='active':require(status['endedMono'] is None,'active receiver ended')
        else:require(10**10<=mono(status['endedMono'])-began<=15*10**9 and status['outstanding']==0,'receiver full footer boundary differs')
    return status

def up_requests(owner):
    phases=(getattr(owner,'actor_report',None) or {}).get('phases',[])
    ups=[phase for phase in phases if phase.get('phase')=='up' and phase.get('complete') is True]
    require(len(ups)==1 and len(ups[0].get('requests',[]))==5,'five actual up RPC brackets unread')
    return ups[0]['requests']

def covered(requests,begin,end):
    require(type(requests) is list and len(requests)==5,'exact five ordered up RPCs required')
    previous=begin
    for name,row in zip(actor.NAMES,requests):
        start,stop=actor.stamp(row.get('started')),actor.stamp(row.get('finished'))
        require(row.get('interface')==name and row.get('object')=='network.interface.'+name and row.get('method')=='up'
            and row.get('accepted') is True and previous<=start<=stop<end,'actual up outside common half-open recording window')
        previous=stop

def p2_wire_pin(pin,maximum):
    require(type(pin) is dict and set(pin)=={'path','bytes','sha256','identity'}
        and type(pin['path']) is str and pin['path'] and type(pin['bytes']) is int and 0<=pin['bytes']<=maximum
        and type(pin['sha256']) is str and re.fullmatch(r'[a-f0-9]{64}',pin['sha256']),
        'P2 transport full content pin schema')
    identity=pin['identity']
    require(type(identity) is dict and set(identity)=={'device','inode','size','uid'}
        and all(type(v) is int and v>=0 for v in identity.values()) and identity['size']==pin['bytes'],
        'P2 transport full identity pin schema')


def p2_wire_transport(pins,receipt):
    """Verify only the producer's consecutive P2 transfers against its trace.

    This is a record-boundary receipt, not a byte-budget exemption. Both the
    assembled file and every distinct physical transfer remain accounted.
    """
    require(type(receipt) is dict and set(receipt)=={'schema','kind','assembled','assembledPin','chunks'}
        and type(receipt['schema']) is int and receipt['schema']==1
        and receipt['kind']=='P2 monitor wire transport','P2 transport receipt schema')
    assembled=receipt['assembled'];chunks=receipt['chunks']
    require(type(assembled) is str and re.fullmatch(r'(?:inner-)*p2-monitor',assembled)
        and type(chunks) is list and 0<=len(chunks)<=8,'P2 transport receipt channels')
    prefix=assembled[:-len('p2-monitor')]
    pattern=re.compile(re.escape(prefix)+r'ordinary-(\d{3,})-p2-wire-raw-chunk-stdout')
    supplied={}
    for name,pin in pins:
        require(type(name) is str and name and name not in supplied,'P2 transport duplicate channel')
        supplied[name]=pin
    require(assembled in supplied and supplied[assembled]==receipt['assembledPin'],'P2 transport assembled membership')
    p2_wire_pin(receipt['assembledPin'],8<<20)
    body,actual=read_file(receipt['assembledPin']['path'],8<<20)
    require(actual==receipt['assembledPin'],'P2 transport assembled identity/hash')
    names=[];objects={(actual['identity']['device'],actual['identity']['inode'])};offset=0;previous=None
    for chunk in chunks:
        require(type(chunk) is dict and set(chunk)=={'channel','offset','pin'} and type(chunk['channel']) is str,
            'P2 transport chunk schema')
        name=chunk['channel'];match=pattern.fullmatch(name)
        require(match is not None and name in supplied and name not in names,'P2 transport chunk membership')
        ordinal=int(match.group(1))
        require(previous is None or ordinal==previous+1,'P2 transport chunk command order')
        require(type(chunk['offset']) is int and chunk['offset']==offset,'P2 transport chunk offset')
        pin=chunk['pin']
        p2_wire_pin(pin,1<<20)
        data,current=read_file(pin['path'],1<<20)
        declared=supplied[name]
        require(type(declared) is dict and (declared==pin or
            set(declared)=={'path','bytes','sha256','truncated'} and declared['truncated'] is False
            and all(declared[k]==pin[k] for k in ('path','bytes','sha256'))),'P2 transport supplied chunk pin')
        require(current==pin and len(data)==min(1<<20,len(body)-offset) and len(data)>0,
            'P2 transport chunk identity/hash/size')
        obj=(current['identity']['device'],current['identity']['inode'])
        require(obj not in objects,'P2 transport physical chunk alias')
        require(data==body[offset:offset+len(data)],'P2 transport chunk assembled bytes')
        objects.add(obj);names.append(name);previous=ordinal;offset+=len(data)
    require(offset==len(body) and names==[n for n,_ in pins if pattern.fullmatch(n)],
        'P2 transport exact chunk coverage/order')
    require(read_file(actual['path'],8<<20)[1]==actual,'P2 transport assembled closing identity')
    return names


def prefix_p2_wire_transport(receipt,prefix):
    """Carry the same typed physical receipt into the parent channel namespace."""
    require(prefix=='inner-','P2 transport parent prefix')
    result=copy.deepcopy(receipt)
    result['assembled']=prefix+result['assembled']
    for chunk in result['chunks']:chunk['channel']=prefix+chunk['channel']
    return result


def p2_semantic_receipt(body):
    """One bounded normal-close JSON receipt, not a trace frame or UP grant."""
    require(type(body) is bytes and 0 < len(body) <= P2_CLOSE_CAP and body.endswith(b'\n')
        and len(body.splitlines()) == 1, 'P2 semantic receipt physical bound/termination')
    def pairs(rows):
        value = {}
        for key, item in rows:
            require(key not in value, 'P2 semantic receipt duplicate key')
            value[key] = item
        return value
    value = json.loads(body, object_pairs_hook=pairs,
        parse_constant=lambda name: require(False, 'P2 semantic receipt nonfinite number'))
    require(type(value) is dict and set(value) == {'closed','users','semanticScans'} and value['closed'] is True,
        'P2 semantic receipt exact closed schema')
    scans = value['semanticScans']
    require(type(scans) is dict and set(scans) == {'schema','kind','opening','closing'}
        and type(scans['schema']) is int and scans['schema'] == 1 and scans['kind'] == 'P2 close semantic scans',
        'P2 semantic receipt scan schema')
    for scan in (scans['opening'], scans['closing']):
        require(type(scan) is dict and set(scan) == {'processes','fds','bytes','identities'}
            and all(type(scan[k]) is int for k in ('processes','fds','bytes'))
            and 1 <= scan['processes'] <= 1024 and 0 <= scan['fds'] <= 65536 and 0 <= scan['bytes'] <= P2_CLOSE_READ_CAP
            and type(scan['identities']) is list and len(scan['identities']) == scan['processes']
            and len(json.dumps(scan['identities'],separators=(',',':'),ensure_ascii=False).encode()) <= P2_CLOSE_IDENTITY_CAP,
            'P2 semantic receipt scan counters/retention bound')
        names = []; count = 0
        for row in scan['identities']:
            require(type(row) is dict and set(row) == {'pid','startTicks','argv','exe','cwd','fds'}
                and type(row['pid']) is int and 1 <= row['pid'] <= 9999999
                and type(row['startTicks']) is str and re.fullmatch(r'[0-9]{1,20}',row['startTicks'])
                and type(row['argv']) is str and len(row['argv'].encode()) <= 8192
                and all(row[k] is None or type(row[k]) is str and len(row[k].encode()) <= 8192 for k in ('exe','cwd'))
                and type(row['fds']) is list and len(row['fds']) <= 4096, 'P2 semantic receipt process identity schema')
            names.append(str(row['pid'])); fds = []
            for fd in row['fds']:
                require(type(fd) is dict and set(fd) == {'fd','link'} and type(fd['fd']) is str
                    and re.fullmatch(r'[0-9]+',fd['fd']) and type(fd['link']) is str and len(fd['link'].encode()) <= 4096,
                    'P2 semantic receipt FD identity schema')
                fds.append(fd['fd'])
            require(fds == sorted(set(fds)), 'P2 semantic receipt FD membership/order')
            count += len(fds)
        require(names == sorted(set(names)) and count == scan['fds'], 'P2 semantic receipt PID/FD counters')
    users = value['users']
    require(type(users) is dict and set(users) == {'processes','fds','bytes'}
        and all(type(users[k]) is int and users[k] == scans['opening'][k] for k in users)
        and scans['opening']['identities'] == scans['closing']['identities'],
        'P2 semantic receipt users/full identity correspondence')
    return value


def prefix_p2_semantic_receipts(receipts, prefix):
    result = copy.deepcopy(receipts)
    for row in result: row['channel'] = prefix+row['channel']
    return result


def holder_semantic_receipt(body,receipt,current_pin):
    """Validate one authenticated WD census document, never a trace exemption."""
    import notify_selected_socket as selected
    require(type(receipt) is dict and set(receipt)=={'schema','kind','channel','phase','pin','watchdogContext','source','programSha256'}
        and type(receipt['schema']) is int and receipt['schema']==1
        and receipt['kind']=='authenticated WD source holder census', 'holder semantic receipt exact schema')
    require(type(receipt['channel']) is str and receipt['phase'] in ('opening','closing')
        and re.fullmatch(r'(?:inner-){0,2}source-holders-'+receipt['phase'],receipt['channel']),
        'holder semantic exact channel/phase')
    context=receipt['watchdogContext']
    require(type(context) is dict,'holder semantic nonnull watchdog context')
    maximum=selected.holder_output_cap(context)
    p2_wire_pin(receipt['pin'],maximum)
    require(current_pin==receipt['pin'],'holder semantic current physical pin')
    require(type(body) is bytes and 0<len(body)<=maximum and body.endswith(b'\n') and len(body.splitlines())==1
        and len(body)==current_pin['bytes'] and selected.sha(body)==current_pin['sha256'],
        'holder semantic one document/body pin')
    source=receipt['source']
    require(type(source) is dict and set(source)=={'bootId','pid','startTicks','socketInode'}
        and source['bootId']==context['bootId'] and type(source['pid']) is int
        and type(source['startTicks']) is str and type(source['socketInode']) is str,
        'holder semantic exact source epoch')
    require(type(receipt['programSha256']) is str
        and receipt['programSha256']==selected.sha(selected.holder_program(context).encode()),
        'holder semantic generated program binding')
    return selected.holder_value(body,boot=source['bootId'],pid=source['pid'],start_ticks=source['startTicks'],
        socket_inode=source['socketInode'],watchdog_context=context)


def source_holder_semantic_receipts(source_row,prefix=''):
    """Derive typed metadata only from the actual SourceCapture row and fences."""
    import notify_selected_socket as selected
    require(type(source_row) is dict and prefix in ('','inner-','inner-inner-'),'holder semantic source/prefix')
    context=source_row.get('holderWatchdogContext')
    if context is None:return []
    maximum=selected.holder_output_cap(context)
    before=source_row.get('before');fences=source_row.get('holderFences')
    require(source_row.get('selectedSocketLedgerRequested') is True and type(before) is dict
        and type(fences) is list and len(fences)==2
        and [f.get('label') for f in fences if type(f) is dict]==['opening','closing'],
        'holder semantic authoritative source fences')
    epoch={key:before[key] for key in ('bootId','pid','startTicks','socketInode')}
    result=[]
    for fence in fences:
        require(set(fence)=={'label','raw','value','programSha256'},'holder semantic authoritative fence schema')
        receipt=dict(schema=1,kind='authenticated WD source holder census',channel=prefix+'source-holders-'+fence['label'],
            phase=fence['label'],pin=copy.deepcopy(fence['raw']),watchdogContext=copy.deepcopy(context),
            source=copy.deepcopy(epoch),programSha256=fence['programSha256'])
        body,current=read_file(fence['raw']['path'],maximum)
        require(holder_semantic_receipt(body,receipt,current)==fence['value'],
            'holder semantic authoritative parsed fence correspondence')
        result.append(receipt)
    return result


def prefix_holder_semantic_receipts(receipts,prefix):
    require(prefix=='inner-','holder semantic exact parent prefix')
    result=copy.deepcopy(receipts)
    for receipt in result:receipt['channel']=prefix+receipt['channel']
    return result


def joint_account(pins,*,p2_wire=None,p2_semantic=None,holder_semantic=None):
    """Account verified local reads; transport pins assert content, not past inode.

    bounded_command records transport bytes/hash/truncation. read_file records
    a local identity as well. Keep those proofs separate and return only fresh
    read_file pins in pins, so existing publication fences remain exact.
    """
    pins=list(pins)
    wire_names=[] if p2_wire is None else p2_wire_transport(pins,p2_wire)
    wire_pins={} if p2_wire is None else {c['channel']:c['pin'] for c in p2_wire['chunks']}
    semantic = {}
    if p2_semantic is not None:
        require(type(p2_semantic) is list and len(p2_semantic) == 1, 'P2 semantic receipt count')
        row = p2_semantic[0]
        require(type(row) is dict and set(row) == {'schema','kind','channel','pin'}
            and type(row['schema']) is int and row['schema'] == 1 and row['kind'] == 'P2 normal-close semantic receipt'
            and type(row['channel']) is str and re.fullmatch(r'(?:inner-)?ordinary-[0-9]{3,}-p2-normal-close-stdout',row['channel'])
            and type(row['pin']) is dict and set(row['pin']) == {'path','bytes','sha256','identity'}
            and sum(name == row['channel'] for name,pin in pins) == 1,
            'P2 semantic receipt exact channel/pin')
        semantic[row['channel']] = row['pin']
    holders={}
    if holder_semantic is not None:
        require(type(holder_semantic) is list and len(holder_semantic)==2
            and [r.get('phase') for r in holder_semantic if type(r) is dict]==['opening','closing'],
            'holder semantic exact two phase receipts')
        for receipt in holder_semantic:
            name=receipt.get('channel')
            require(type(name) is str and name not in holders and name not in semantic
                and name not in wire_names and sum(n==name for n,p in pins)==1,
                'holder semantic unique supplied channel')
            holders[name]=receipt
        require(len({r['channel'][:-len(r['phase'])] for r in holder_semantic})==1,'holder semantic same parent prefix')
    budget=CaptureBudget(Limits());unique={};channels={};transport={}
    for name,pin in pins:
        require(type(name) is str and name and name not in channels,'retained joint channel name differs')
        require(type(pin) is dict,'retained joint channel pin missing: '+name)
        fields=set(pin);verified=fields=={'path','bytes','sha256','identity'}
        require(verified or fields=={'path','bytes','sha256','truncated'},'retained joint channel pin schema differs: '+name)
        require(type(pin['path']) is str and pin['path'] and type(pin['bytes']) is int and 0<=pin['bytes']<=8<<20
            and type(pin['sha256']) is str and re.fullmatch(r'[a-f0-9]{64}',pin['sha256']),
            'retained joint channel content pin malformed: '+name)
        if verified:
            identity=pin['identity']
            require(type(identity) is dict and set(identity)=={'device','inode','size','uid'}
                and all(type(value) is int and value>=0 for value in identity.values()) and identity['size']==pin['bytes'],
                'retained joint channel identity malformed: '+name)
        else:require(pin['truncated'] is False,'retained joint channel transport truncated: '+name)
        body,current=read_file(pin['path'],8<<20)
        require(current==pin if verified else all(current[key]==pin[key] for key in ('path','bytes','sha256')),
            'retained joint channel changed: '+name)
        if name in wire_pins:require(current==wire_pins[name],'P2 transport accounting identity changed: '+name)
        if name in semantic:
            require(current == semantic[name] and name not in wire_names, 'P2 semantic receipt physical identity changed')
            p2_semantic_receipt(body)
        if name in holders:
            require(verified,'holder semantic requires physical pin')
            holder_semantic_receipt(body,holders[name],current)
        if not verified:transport[name]=copy.deepcopy(pin)
        identity=current['identity'];key=(identity['device'],identity['inode'])
        signature=(current['sha256'],current['bytes'],json.dumps(identity,sort_keys=True))
        channels[name]=current
        if key in unique:
            require(name not in wire_names and name not in semantic and name not in holders
                and not any(p['identity']['device'] == identity['device'] and p['identity']['inode'] == identity['inode']
                    for p in list(semantic.values())+[r['pin'] for r in holders.values()]),'P2 typed channel already accounted outside stream')
            require(unique[key]==signature,'same raw identity has conflicting pin');continue
        unique[key]=signature
        if name in semantic or name in holders:
            require(budget.bytes+len(body) <= 8 << 20 and budget.records+1 <= 8192,
                'joint8MiB/8192 semantic receipt bound refused: '+name)
            budget.bytes += len(body); budget.records += 1
            continue
        if re.fullmatch(r'(?:capture-)?actor-up-stdout', name):
            # Driver resources are typed snapshots, not trace/event records.
            # Preserve their fixed phase framing and the shared aggregate cap;
            # the finite assessor separately replays all epoch/RPC semantics.
            rows = actor.driver_frame_rows(body, 'up')
            require(budget.bytes+len(body) <= 8 << 20 and budget.records+len(rows) <= 8192,
                    'joint8MiB/8192 driver bound refused: '+name)
            budget.bytes += len(body); budget.records += len(rows)
            continue
        lane='fixture' if name in wire_names else 'trace'
        kept,error=budget.consume(lane,body)
        require(error is None and kept==body and (name in wire_names and name!=wire_names[-1] or not budget.pending[lane]),
            'joint8MiB/8192/record bound refused: '+name)
    for name,pin in channels.items():
        require(read_file(pin['path'],8<<20)[1]==pin,'retained joint channel closing changed: '+name)
    result=dict(complete=True,pins=channels,retainedUniqueBytes=budget.bytes,records=budget.records,
        uniqueChannels=len(unique),maxBytes=8<<20,maxRecords=8192,physicalJoint8MiBCap=False)
    if transport:result['transportPins']=transport
    if p2_wire is not None:result['p2WireTransport']=copy.deepcopy(p2_wire)
    if p2_semantic is not None:result['p2SemanticReceipts']=copy.deepcopy(p2_semantic)
    if holder_semantic is not None:result['holderSemanticReceipts']=copy.deepcopy(holder_semantic)
    return result

class ReceiverLifecycle:
    """Same lease; existing script/watchdog kit; separate bounded raw directory."""
    def __init__(self,vm,lease,source,manifest_sha,audit,audit_pin, *, scale=None):
        self.scale=scale
        self.target_context=exact_target(vm.profile,scale=scale is not None);require(audit is not None,'reviewed hotplug audit required')
        self.parent=vm;self.source=pathlib.Path(source);self.manifest_sha=actor.digest(manifest_sha)
        self.out=vm.out/'ordinary-receivers';self.out.mkdir(mode=0o700)
        self.report=dict(complete=False,restored=False,acceptance=False,pending=True,commands=[],errors=[])
        if self.target_context is actor.SCALE_TARGET:self.report['targetContext']=self.target_context.document()
        vm.report['ordinaryReceivers']=self.report
        self.vm=LabSession(vm.profile,self.out,self.report);self.vm.remote=vm.remote;self.report['remote']=vm.remote
        self.io=OrdinaryOwner(self.vm,lease,audit,audit_pin,scale=scale)
        # Outer hook lifecycle uses the existing receiver budget. The separate
        # actor owner retains its original180+90 seconds without modification.
        self.io.deadline=time.monotonic()+OUTER_SECONDS-RESTORE_RESERVE
        self.io.cleanup_deadline=self.io.deadline+RESTORE_RESERVE
        self.remote=vm.remote+'-receiver-witness';self.root=self.remote+'/notify-receiver'
        self.owner=self.io.run_id;self.originals={};self.receivers={};self.pins={};self.local_pins=[];self.staged_pins={}
        self.applied=False;self.armed=False;self.created=False;self.parts={};self.script_pins={};self.collector=None
        self.staging_complete=False;self.actor_started=False;self.create_attempted=False
        self.scale_baseline=None
        if scale is not None:
            self.profile=vm.profile;self.lease=lease;self.loaded,self.wire_pin=scale
            self.report.update(targetContext=self.target_context.document(),
                mappingPolicy=copy.deepcopy(self.loaded['descriptor'].get('mappingPolicy',__import__('host_peer').strict_context())),
                mappingPolicyWitness=copy.deepcopy(self.loaded['descriptor'].get('mappingPolicyWitness')),scaleWorkloadBefore=None,scaleWorkloadAfter=None)
        self.save()

    def save(self):
        try:self.vm.save();self.parent.save()
        except (Exception,KeyboardInterrupt) as error:
            demote(self.parent,self.report);self.report.update(pending=True,publicationError=type(error).__name__+': '+str(error))
            try:self.vm.save();self.parent.save()
            except (Exception,KeyboardInterrupt) as closing:error.add_note('receiver demoted publication: '+str(closing))
            raise

    def guard(self,label=None):
        self.io.guard()
        for pin in self.local_pins:require(read_file(pin['path'],8<<20)[1]==pin,'local sealed variant/input drift')
        for pin in self.report.get('closingRaw',{}).get('pins',{}).values():
            require(read_file(pin['local']['path'],2<<20)[1]==pin['local'],'retained closing product raw changed')

    def command(self,label,argv,data=b'',*,cap=2<<20,seconds=20,nested=0):
        self.guard();raw=self.io.command('receivers-'+label,argv,data,cap=cap,seconds=seconds,allow_failure=True,expected_nested_returns=nested)
        require(raw.exit_code==0 and raw.stderr==b'bm-decision-command rc=0\n'*nested,'bounded direct command/stderr refused')
        self.guard();self.save();return raw.stdout

    def shell(self,label,code,*,seconds=20,nested=0,cap=2<<20):
        # Script bodies travel through bounded stdin. timed_command deliberately
        # limits each argv member to1024; metadata/script fences exceed that.
        return self.command(label,['/bin/sh','-s','--'],code.encode(),seconds=seconds,nested=nested,cap=cap)

    def read_state(self,label):
        census=self.io.census('receivers-'+label+'-census')
        raw=self.command(label,['/usr/bin/ucode','--','-',self.vm.hostname,self.vm.remote],self.io.sources['notify-ordinary-state.uc'][0])
        return state_value(raw,census,self.io.audit,target_context=self.target_context)

    def stable(self,label,expected):
        state,processes,raw=self.read_state(label)
        baseline(state,raw,self.original_state,self.original_raw)
        require(raw['processes']==expected,'current full five daemon epochs differ')
        return state,processes,raw

    def put(self,path,body):
        require(path.startswith(self.remote+'/') and re.fullmatch(r'[A-Za-z0-9_./-]+',path) and '..' not in path.split('/')
            and type(body) is bytes and len(body)<=256<<10,'fixed owned staging path/body')
        pin=decode(self.command('put',['/usr/bin/ucode','-e',PUT_CODE,'--',path,self.remote,actor.sha256(body)],body,cap=4096))
        require(type(pin) is dict and set(pin)=={'identity','bytes','sha256','nlink'} and pin['bytes']==len(body)
            and pin['sha256']==actor.sha256(body) and pin['nlink']==1 and pin['identity']['uid']==pin['identity']['gid']==0
            and pin['identity']['mode']==384,'exact staging receipt unread')
        self.staged_pins[path[len(self.remote)+1:]]=pin;self.report['stagedPins']=self.staged_pins;self.save()

    def record(self,path):
        raw=self.shell('record',metadata_command(path)+' && sha256sum '+shlex.quote(path),cap=4096)
        lines=raw.decode('ascii').splitlines()
        require(len(lines)==2 and re.fullmatch(r'[0-9]+:[0-9]+:[0-9]+:0:(600|644|755):1:[0-9]+',lines[0])
            and re.fullmatch(r'[a-f0-9]{64}  '+re.escape(path),lines[1]),'guest file metadata/hash unread')
        return dict(path=path,metadata=lines[0],bytes=int(lines[0].split(':')[-1]),sha256=lines[1][:64])

    def read(self,path,cap):
        before=self.record(path);require(before['bytes']<=cap,'raw file cap')
        body=bytearray()
        for offset in range(0,before['bytes'],65536):
            chunk=self.shell('chunk','dd if='+shlex.quote(path)+' bs=65536 skip='+str(offset//65536)+' count=1 2>/dev/null',cap=65536)
            require(len(chunk)==min(65536,before['bytes']-offset),'raw transfer short/growing');body.extend(chunk)
        require(self.record(path)==before and actor.sha256(body)==before['sha256'],'raw closing pin differs')
        dest=self.out/('retained-'+str(self.io.counter)+'.raw')
        with dest.open('xb') as stream:stream.write(body);stream.flush();os.fsync(stream.fileno())
        return bytes(body),dict(remote=before,local=read_file(dest,cap)[1])

    def script_fence(self):
        return 'set -eu\n'+''.join('test "$('+ds.stat_command(self.remote+'/'+name,'%u:%a:%h')+')" = 0:600:1\ntest "$(sha256sum '+shlex.quote(self.remote+'/'+name)+' | cut -d " " -f1)" = '+sha+'\n' for name,sha in self.script_pins.items())

    def run_script(self,name,*,seconds=20):
        require(name in self.script_pins,'fixed script required')
        return self.shell(name,self.script_fence()+'/bin/sh '+shlex.quote(self.remote+'/'+name),seconds=seconds,
            nested=3 if name in ('apply.sh','restore.sh') else 0)

    def functional(self,label,reference,*,closing=False):
        """Original full state/ACK/mapping/2,000-flow proof outside ARM/P2."""
        import host_peer as hp
        from notify_receiver_window import ReadOnlyTrial
        from cold_boot import forwarding_proof,traffic_proof
        require(self.scale is not None and label in ('scale-before','scale-after'),'explicit scale functional boundary')
        self.guard(label+'-before')
        remaining=(self.io.cleanup_deadline if closing else self.io.deadline)-time.monotonic()
        require(remaining>0,'scale original outer/cleanup budget')
        directory=self.out/label;directory.mkdir(mode=0o700)
        report=dict(mappingPolicy=copy.deepcopy(self.report['mappingPolicy']),
                    mappingPolicyWitness=copy.deepcopy(self.report['mappingPolicyWitness']),
                    targetContext=self.target_context.document())
        def save():
            # Preserve the existing receiver artifact ceiling and charge a
            # complete atomic replacement before publication.
            from notify_receiver_window import MAX_ARTIFACT
            encoded=len(json.dumps(report,indent=2,ensure_ascii=False,allow_nan=False).encode())+1
            total=count=0
            for path in self.out.rglob('*'):
                count+=1
                require(count<=8192 and not path.is_symlink(),'scale artifact count/link guard')
                if path.is_file():total+=path.stat().st_size
                else:require(path.is_dir(),'scale artifact regular type')
            require(total+2*(encoded+4096)<=MAX_ARTIFACT,'scale original receiver artifact ceiling')
            hp.save_report(directory/'result.json',report)
        vm=hp.BoundedConsole(self.profile,directory,report)
        host=hp.ReadCommands(directory,seconds=min(900,remaining))
        workload=None;primary=None;after=None
        try:
            workload=hp.FunctionalWorkload(self.profile,vm,report,save,host,self.lease,reference,self.wire_pin)
            workload.io.deadline=min(workload.io.deadline,self.io.cleanup_deadline if closing else self.io.deadline)
            workload.trial=ReadOnlyTrial(self,report)
            state=workload.state('before',reference,60,reserve=0)
            workload.baseline=state;workload.flows('before',reserve=0)
            after=hp.pinned_workload_json(report['workload']['before-after-flows']['state']['path'],
                                        report['workload']['before-after-flows']['state']['sha256'])[0]
            flow=report['workload']['beforeForwarding']['raw']
            raw=hp.pinned_workload_json(flow['path'],flow['sha256'])[0]
            report['receiverTrafficClosure']=dict(
                forwarding=forwarding_proof(raw,state,dict(path=self.wire_pin['path'],sha256=self.wire_pin['sha256'])),
                afterTraffic=traffic_proof(state,after,mapping_policy=self.report['mappingPolicy']))
            self.guard(label+'-after')
        except (Exception,KeyboardInterrupt) as error:
            primary=error;report['error']=type(error).__name__+': '+str(error);raise
        finally:
            failures=[]
            if workload is not None:
                try:
                    cleaned=workload.io.cleanup()
                    require(cleaned.get('stopped') is True and not cleaned.get('errors'),'scale owned workload closure')
                except (Exception,KeyboardInterrupt) as error:failures.append(str(error))
            try:
                closed=host.close();require(closed.get('stopped') is True,'scale owned host closure')
            except (Exception,KeyboardInterrupt) as error:failures.append(str(error))
            report['ordinaryScaleClosure']=dict(complete=not failures,errors=failures)
            try:save()
            except (Exception,KeyboardInterrupt) as error:failures.append('publication: '+str(error))
            if failures:
                if primary is not None:primary.add_note('scale functional closure: '+'; '.join(failures))
                else:raise ValueError('scale functional closure: '+'; '.join(failures))
        require(after is not None and not report.get('error'),'scale complete full functional evidence')
        pin=read_file(directory/'result.json',hp.WORKLOAD_BYTES)[1]
        self.report['scaleWorkloadAfter' if closing else 'scaleWorkloadBefore']=pin;self.save()
        return after

    def prepare(self,pre_apply=None):
        self.io.preflight();self.original_state=self.io.baseline_state;self.original_raw=copy.deepcopy(self.io.raw_baseline)
        require(not self.original_state.active_jobs,'foreign active jobs')
        if getattr(self,'scale',None) is not None:self.scale_baseline=self.functional('scale-before',self.loaded['baseline'])
        if pre_apply is not None:
            require(callable(pre_apply),'pre-apply capability callback differs');pre_apply(self.io)
        self.boot=self.io.before['bootId'];self.report['original']=copy.deepcopy(self.io.row)
        self.variant=build(self.source,self.out/'variant',self.manifest_sha,all_receivers=True,
            receiver_target=actor.owner_target(self.io).name,receiver_root=self.root)
        self.pins=dict(base=self.manifest_sha,variant=self.variant['variantSha256'],template=self.variant['templateSha256'])
        self.local_pins=[read_file(self.source.parent/'source-hashes.json',8<<20)[1]]
        for pin in self.variant['inputPins']:
            body,current=read_file(pin['path'],8<<20)
            require(current['sha256']==pin['sha256'] and current['bytes']==pin['bytes'],'builder input correspondence')
            self.local_pins.append(current)
        for name in self.variant['outputs']:self.local_pins.append(read_file(self.out/'variant'/'source'/name,256<<10)[1])
        # Validate every installed original before creating a guest namespace.
        # The existing before-hooks verification still fences drift after these
        # bounded reads and before any replacement or restart.
        installed={}
        for name in sorted(ALL_HOOKS):
            path='/'+name.split('/files/',1)[1];body,pin=self.read(path,256<<10)
            require(pin['remote']['sha256']==ALL_HOOKS[name],'installed original source mismatch')
            installed[name]=body;self.originals[name]=pin['remote']
        self.shell('helper-absent','test ! -e /usr/share/ucode/bm/notify_receiver_trace.uc && test ! -L /usr/share/ucode/bm/notify_receiver_trace.uc')
        self.guard();self.create_attempted=True;self.report['namespaceCreationAttempted']=True;self.save()
        self.shell('mkdir','set -eu; umask 077; test ! -e '+shlex.quote(self.remote)+'; test ! -L '+shlex.quote(self.remote)+
            '; mkdir '+shlex.quote(self.remote)+'; mkdir '+shlex.quote(self.root))
        self.created=True
        self.directory=decode(self.command('directory',['/usr/bin/ucode','-e',"import * as fs from 'fs';let s=fs.lstat(ARGV[0]);if(!s||s.type!='directory'||s.uid!==0||s.mode!==448)die('owned directory');printf('%J',{dev:s.dev,inode:s.inode,uid:s.uid,gid:s.gid,mode:s.mode});",'--',self.remote],cap=4096))
        self.put(self.remote+'/owner',(self.owner+'\n').encode())
        for index,name in enumerate(sorted(ALL_HOOKS)):
            self.put(self.remote+'/original-'+str(index)+'.uc',installed[name])
            self.put(self.remote+'/diagnostic-'+str(index)+'.uc',read_file(self.out/'variant'/'source'/name,256<<10)[0])
        helper=read_file(self.out/'variant'/'source'/HELPER,256<<10)[0];self.put(self.remote+'/helper.uc',helper)
        control=dict(schema=1,runId=self.owner,bootId=self.boot,baseSha256=self.manifest_sha,
            variantSha256=self.pins['variant'],templateSha256=self.pins['template'])
        self.put(self.root+'/control.json',json.dumps(control,separators=(',',':')).encode())
        configs={row['path']:row['sha256'] for row in self.io.before['configs']}
        self.firmware_pins={path:self.record(path) for path in sorted(ds.FIRMWARE)}
        firmware={path:pin['sha256'] for path,pin in self.firmware_pins.items()}
        self.parts=scripts(self.remote,self.boot,self.owner,self.originals,self.variant,configs,firmware,all_receivers=True)
        self.script_pins={name:actor.sha256(code.encode()) for name,code in self.parts.items()}
        for name,code in self.parts.items():self.put(self.remote+'/'+name,code.encode())
        self.shell('shell-syntax','set -eu\n'+''.join('/bin/sh -n '+shlex.quote(self.remote+'/'+name)+'\n' for name in self.parts))
        self.shell('compile-libs','set -eu; umask 077; mkdir '+self.remote+'/compile-libs; mkdir '+self.remote+'/compile-libs/bm')
        self.put(self.remote+'/compile-libs/bm/notify_receiver_trace.uc',helper)
        for path in [self.remote+'/diagnostic-'+str(i)+'.uc' for i in range(5)]+[self.remote+'/helper.uc']:
            self.command('native-module-compile',['/usr/bin/ucode','-L',self.remote+'/compile-libs/*.uc','-c','-o','/dev/null','-'],
                ('import * as diagnostic from '+json.dumps(path)+';\n').encode())
        self.stable('before-hooks',self.original_raw['processes']);self.run_script('verify-original.sh');self.staging_complete=True
        self.armed=True;self.report['watchdog']=dict(armed=True,stopped=False,seconds=1800)
        ack=self.run_script('arm.sh');require(re.fullmatch(rb'[1-9][0-9]* [0-9]+\n',ack),'watchdog ACK unread')
        self.report['watchdog']['ack']=ack.decode().strip();self.applied=True;self.report['applied']=True;self.save()
        self.run_script('apply.sh',seconds=70);self.run_script('verify-diagnostic.sh')
        state,processes,raw=self.read_state('diagnostic-baseline');baseline(state,raw,self.original_state,self.original_raw)
        restarted(self.original_raw['processes'],raw['processes']);self.diagnostic_raw=copy.deepcopy(raw)
        self.prepared();self.report['diagnostic']=raw;self.report['variant']=self.variant;self.save()

    def stem(self,role,gen):
        generation(gen,role,self.boot,self.diagnostic_raw['processes'][ROLE_SERVICE[role]])
        return self.root+'/'+role+'-'+str(gen['pid'])+'-'+gen['startTicks']

    def statuses(self):
        require(set(self.receivers)==set(ALL_ROLES),'snapshot three current receiver generations required')
        require(re.fullmatch(r'/tmp/bm-rig-transition-[0-9]{10,20}-receiver-witness/notify-receiver',self.root),'snapshot fixed owned root')
        paths={role:self.stem(role,self.receivers[role])+'.status.json' for role in ALL_ROLES}
        generations=[{key:self.receivers[role][key] for key in ('role','pid','startTicks')} for role in ALL_ROLES]
        raw=self.command('status-snapshot',['/usr/bin/ucode','--','-',self.root,json.dumps(generations,separators=(',',':'))],
            STATUS_SNAPSHOT.encode(),cap=STATUS_SNAPSHOT_CAP)
        rows,receipt=status_snapshot(raw,self.root,paths);found={};pins={}
        for role,(body,status,remote) in rows.items():
            status_context(status,role,self.boot,self.owner,self.pins,self.diagnostic_raw['processes'][ROLE_SERVICE[role]])
            path=self.out/('status-'+str(self.io.counter)+'-'+role+'.raw')
            with path.open('xb') as stream:require(stream.write(body)==len(body),'snapshot local short write');stream.flush();os.fsync(stream.fileno())
            local=read_file(path,STATUS_CAP)[1]
            require(local['bytes']==remote['bytes'] and local['sha256']==remote['sha256'],'snapshot retained body pin')
            pins[role]=dict(remote=remote,local=local);found[role]=status
        self.report['statusSnapshot']=dict(complete=True,ancestors=receipt['ancestors'],pins=pins,maxBytes=STATUS_SNAPSHOT_CAP)
        self.save()
        return found

    def prepared(self):
        end=min(self.io.deadline,time.monotonic()+60)
        while time.monotonic()<end:
            paths=self.shell('prepared-list','find '+shlex.quote(self.root)+' -maxdepth 1 -type f -name "*.status.json" -print',cap=16384).decode('ascii').splitlines()
            require(len(paths)<=3,'extra receiver generation')
            found={}
            for path in paths:
                hit=re.fullmatch(re.escape(self.root)+r'/(agent|pppoe|wanbind)-[1-9][0-9]*-[0-9]+\.status\.json',path)
                require(hit is not None and hit[1] not in found,'receiver path/role duplicate')
                raw,pin=self.read(path,16384);status=decode(raw);role=hit[1]
                gen=generation(status.get('generation'),role,self.boot,self.diagnostic_raw['processes'][ROLE_SERVICE[role]])
                require(path==self.stem(role,gen)+'.status.json' and status.get('state')=='prepared' and status.get('complete') is False
                    and status.get('beganMono') is None and status.get('endedMono') is None
                    and all(status.get(k)==0 and type(status.get(k)) is int for k in ('attempted','stored','bytes','outstanding')),'prepared sink already used')
                found[role]=gen
            if set(found)==set(ALL_ROLES):self.receivers=found;self.statuses();return
            time.sleep(.1)
        raise TimeoutError('ordinary three receivers preparation deadline')

    def close(self,owner):
        """Restore original hooks only after normal actor/collector close proof."""
        self.io.cleanup_mode=True;failures=[]
        try:
            require(not self.create_attempted or self.created,'namespace creation receipt unread; partial kit retained')
            if self.applied:
                if self.actor_started:
                    require(owner is not None and owner.row.get('restored') is True and owner.row.get('cleanup',{}).get('complete') is True,
                        'actor owner close incomplete; no foreground receiver restart')
                    state,processes,before_restore=self.stable('actor-closed-baseline',self.diagnostic_raw['processes'])
                else:
                    # Installation may stop between the three explicit restarts.
                    # No actor has run. Existing mixture-aware restore scripts
                    # retain ownership; guest original planes must still match.
                    state,processes,before_restore=self.read_state('prepare-failed-baseline')
                    baseline(state,before_restore,self.original_state,self.original_raw)
                    for name in ('netifd','ubusd'):require(before_restore['processes'][name]==self.original_raw['processes'][name],'publisher/broker drift')
                    for name in ROLE_SERVICE.values():
                        require({k:v for k,v in before_restore['processes'][name].items() if k not in ('pid','startTicks')}==
                            {k:v for k,v in self.original_raw['processes'][name].items() if k not in ('pid','startTicks')},'partial receiver argv/UID/source drift')
                self.shell('actor-kit-absent','test ! -e '+shlex.quote(self.parent.remote)+' && test ! -L '+shlex.quote(self.parent.remote))
                self.guard()
                if self.actor_started:self.run_script('verify-diagnostic.sh')
                self.shell('restore-script-fence',self.script_fence())
                path=shlex.quote(self.remote+'/restore.sh')
                command='test "$(sha256sum '+path+' | cut -d " " -f1)" = '+self.script_pins['restore.sh']+' && /bin/sh '+path
                self.vm.console(command,'ordinary-receivers-restore',seconds=min(70,self.io.cleanup_deadline-time.monotonic()),max_bytes=1<<20,
                    before_send=self.guard)
                self.run_script('verify-original.sh')
                state,processes,raw=self.read_state('original-after');baseline(state,raw,self.original_state,self.original_raw)
                restarted(before_restore['processes'],raw['processes'])
                self.report.update(restored=True,restoredEpochs=raw['processes'])
            elif hasattr(self,'original_raw'):
                self.stable('unmodified-original',self.original_raw['processes']);self.report['restored']=True
            if self.armed and self.report.get('restored') is True:
                self.run_script('disarm.sh');self.report['watchdog'].update(stopped=True,disarmed=True)
            if self.created and self.report.get('restored') is True and (not self.armed or self.report['watchdog']['stopped']):
                require(self.staging_complete,'partial/ambiguous staging retained')
                if self.applied:self.retain_product()
                self.run_script('verify-original.sh')
                epochs=self.report['restoredEpochs'] if self.applied else self.original_raw['processes']
                self.stable('original-before-namespace-close',epochs)
                self.clean_namespace()
                self.stable('original-after-namespace-close',epochs);self.guard();self.report['sourceInputsUnchanged']=True
            if getattr(self,'scale_baseline',None) is not None and self.report.get('restored') is True:
                self.functional('scale-after',self.scale_baseline,closing=True)
                self.report['scaleWorkloadRestored']=True
        except (Exception,KeyboardInterrupt) as error:failures.append(type(error).__name__+': '+str(error))
        self.report.update(complete=not failures and self.report.get('restored') is True,pending=bool(failures),errors=failures)
        self.save();require(not failures,'normal hook closure failed: '+'; '.join(failures))

    def retain_product(self):
        # Original-module restart has stopped the diagnostic writers. Retain
        # all six channels even when prepare/arm/finish failed, before deleting
        # their namespace. Missing, growing or over-cap raw remains on guest.
        failures=[];pins={}
        require(set(self.receivers)==set(ALL_ROLES),'unknown/partial diagnostic generations retained')
        for role,gen in self.receivers.items():
            for field,suffix,cap in (('raw','.jsonl',2<<20),('status','.status.json',16384)):
                try:
                    body,pin=self.read(self.stem(role,gen)+suffix,cap);pins[role+'-'+field]=pin
                    earlier=(self.collector.row.get('rawPins',{}) if self.collector else {}).get(role+'-'+field)
                    if earlier:require(earlier['remote']==pin['remote'],'closed product raw changed after retention')
                except (Exception,KeyboardInterrupt) as error:failures.append(role+'/'+field+': '+str(error))
        self.report['closingRaw']=dict(complete=not failures,pins=pins,errors=failures);self.save()
        require(not failures,'unread product raw retained: '+'; '.join(failures))

    def clean_namespace(self):
        # Exact names only. The recursive operation cannot follow links, and
        # its fresh metadata/hash census is compared immediately before unlink.
        allowed={'owner','helper.uc','source.lock','watchdog.identity','watchdog.log','watchdog.disarm','restore.state',*self.parts}
        allowed.update('original-'+str(i)+'.uc' for i in range(5));allowed.update('diagnostic-'+str(i)+'.uc' for i in range(5))
        allowed.update('candidate-'+str(i)+'.identity' for i in range(5));allowed.update('restored-'+str(i)+'.identity' for i in range(5))
        allowed.update({'helper.identity','compile-libs/bm/notify_receiver_trace.uc','notify-receiver/control.json','notify-receiver/arm.json'})
        for role,gen in self.receivers.items():
            stem=self.stem(role,gen)[len(self.remote)+1:];allowed.update({stem+'.jsonl',stem+'.status.json'})
        code=namespace_program(self.directory,allowed)
        argv=['/usr/bin/ucode','--','-',self.remote]
        raw=self.command('closing-namespace',argv,code.encode(),cap=65536);census=decode(raw)
        files={row['name']:row for row in census['files']}
        for name,pin in self.staged_pins.items():
            require(name in files and {key:value for key,value in files[name].items() if key!='name'}==
                {key:value for key,value in pin.items() if key!='nlink'},'staged file closing identity/hash changed')
        for pin in self.report.get('closingRaw',{}).get('pins',{}).values():
            remote=pin['remote'];name=remote['path'][len(self.remote)+1:];row=files.get(name,{})
            require(row.get('sha256')==remote['sha256'] and row.get('bytes')==remote['bytes'],'retained raw closing hash changed')
            stamp=row.get('identity',{});dev=stamp.get('dev',{})
            require(remote['metadata']==':'.join(map(str,(dev.get('major'),dev.get('minor'),stamp.get('inode'),stamp.get('uid'),
                format(stamp.get('mode',0),'o'),1,row.get('bytes')))),'retained raw closing identity changed')
        self.report['closingNamespace']=census;self.save()
        # Re-run the same bounded census, byte-for-byte, before the exact file
        # loop. No glob/rm-rf or computed unbounded deletion is used.
        remove=namespace_program(self.directory,allowed,census)
        require(self.command('namespace-remove',argv,remove.encode(),cap=4096)==b'closed\n','owned namespace close receipt')
        self.shell('namespace-absent','test ! -e '+self.remote+' && test ! -L '+self.remote);self.report['namespaceClosed']=True

class ReceiverCollector:
    """Three product sinks plus registered observer or existing source compositor."""
    def __init__(self,owner,lifecycle,inner_factory=None):
        require(owner.collector is None,'collector already registered')
        self.owner=owner;self.lifecycle=lifecycle
        # Existing OrdinaryCapture registers itself before constructor IO. If it
        # fails, owner finally still closes it. After success register this
        # wrapper before prepare, without temporarily clearing owner.collector.
        self.inner=OrdinaryCollector(owner) if inner_factory is None else inner_factory(owner)
        require(owner.collector is None or owner.collector is self.inner,'inner collector registration differs')
        self.row=dict(complete=False,collectionComplete=False,acceptance=False,censored=True,errors=[],
            physicalJoint8MiBCap=False,deliveryDrop=None,globalBacklog=None)
        actor.stamp_target(self.row,owner)
        self.prepared=False;self.attempted=False;self.finished=False;self.closed=False;self.began=None
        owner.collector=self;lifecycle.collector=self;owner.row['threeReceiverCapture']=self.row

    def save(self):
        try:self.owner.vm.save();self.lifecycle.save()
        except (Exception,KeyboardInterrupt) as error:
            demote(self.owner.vm,self.row,self.owner.row)
            self.row['publicationError']=type(error).__name__+': '+str(error)
            try:self.owner.vm.save();self.lifecycle.save()
            except (Exception,KeyboardInterrupt) as closing:error.add_note('receiver collector demoted publication: '+str(closing))
            raise

    def prepare(self):
        require(not self.attempted,'collector preparation reused');self.attempted=True
        self.owner.check('receiver-prepared-owner')
        require(self.owner.raw_baseline['processes']==self.lifecycle.diagnostic_raw['processes'],'actor preflight did not refresh diagnostic five epochs')
        self.lifecycle.run_script('verify-diagnostic.sh')
        require(all(status['state']=='prepared' for status in self.lifecycle.statuses().values()),'three prepared sinks required')
        if hasattr(self.inner,'prepare'):self.inner.prepare()
        self.prepared=True;self.save()

    def arm(self):
        require(self.prepared and self.began is None and not self.closed,'unprepared/reused receiver arm')
        self.owner.check('receiver-arm-before');self.lifecycle.run_script('verify-diagnostic.sh')
        self.inner.arm()
        roles={role:dict(pid=gen['pid'],startTicks=gen['startTicks']) for role,gen in self.lifecycle.receivers.items()}
        self.began=time.monotonic()
        self.lifecycle.put(self.lifecycle.root+'/arm.json',json.dumps(dict(schema=1,runId=self.lifecycle.owner,
            bootId=self.lifecycle.boot,variantSha256=self.lifecycle.pins['variant'],seconds=10,roles=roles),separators=(',',':')).encode())
        while time.monotonic()<self.began+2:
            statuses=self.lifecycle.statuses()
            if all(status['state']=='active' for status in statuses.values()):
                require(time.monotonic()<self.began+2,'three receivers arm late');self.row['armed']=statuses;self.save();return
            time.sleep(.01)
        raise TimeoutError('three ordinary receivers did not arm within existing2s')

    def before_up(self):
        self.owner.check('receiver-before-up');self.lifecycle.run_script('verify-diagnostic.sh');self.inner.before_up()
        require(self.began is not None and not self.closed and time.monotonic()<self.began+10
            and all(status['state']=='active' for status in self.lifecycle.statuses().values()),'three receivers no longer recording')

    def finish(self):
        if self.finished:require(self.row['complete'] is True,'previous three receiver finish failed');return self.row
        self.finished=True;failures=[];captures={};raw_pins=[]
        try:self.row['inner']=self.inner.finish()
        except (Exception,KeyboardInterrupt) as error:failures.append('inner: '+str(error));self.row['inner']=self.inner.row
        try:
            require(self.began is not None,'three receiver arm never completed')
            while time.monotonic()<self.began+15:
                statuses=self.lifecycle.statuses()
                if all(status['state']=='window-end' for status in statuses.values()):break
                time.sleep(.1)
            else:raise TimeoutError('three receiver footer deadline')
            self.owner.check('receiver-closed-owner');self.lifecycle.run_script('verify-diagnostic.sh')
        except (Exception,KeyboardInterrupt) as error:failures.append('receiver closure: '+str(error))
        # Retain every raw/status channel even after another leg failed. No
        # failed/overflow prefix is discarded to make the joint cap pass.
        for role,gen in self.lifecycle.receivers.items():
            captures[role]={}
            for field,suffix,cap in (('raw','.jsonl',2<<20),('status','.status.json',16384)):
                try:
                    body,pin=self.lifecycle.read(self.lifecycle.stem(role,gen)+suffix,cap)
                    captures[role][field]=body;raw_pins.append(('receiver-'+role+'-'+field,pin['local']))
                    self.row.setdefault('rawPins',{})[role+'-'+field]=pin
                except (Exception,KeyboardInterrupt) as error:failures.append(role+'/'+field+': '+str(error))
        try:
            proof=analyze_all(captures,self.lifecycle.owner,self.lifecycle.pins,self.lifecycle.receivers)
            proof['selectedCohort']={role:cohort(captures[role]['raw'],role) for role in ALL_ROLES}
            self.row['receivers']=proof
            inner=self.row['inner'];require(inner.get('complete') is True and inner.get('clock')=='guest CLOCK_MONOTONIC','inner incomplete/clock')
            begin=max(mono(proof['recordingStarted'])/1e9,actor.stamp(inner.get('recordingStarted',inner['started'])))
            end=min(mono(proof['recordingFinished'])/1e9,actor.stamp(inner.get('recordingFinished',min(inner['finished'],inner['started']+inner['seconds']))))
            require(begin<end,'empty joint recording intersection');covered(up_requests(self.owner),begin,end)
            self.row.update(clock='guest CLOCK_MONOTONIC',seconds=inner['seconds'],started=inner['started'],finished=inner['finished'],
                recordingStarted=begin,recordingFinished=end,rawSha256=inner['rawSha256'],collectorWindowCoveredUp=True)
        except (Exception,KeyboardInterrupt) as error:failures.append('receiver/cohort intersection: '+str(error))
        try:
            inner=self.row['inner']
            if type(inner.get('jointRaw')) is dict:raw_pins.extend(('inner-'+name,pin) for name,pin in inner['jointRaw']['pins'].items())
            else:raw_pins.extend([('observer',self.inner.row.get('stdout')),('observer-transport',self.inner.row.get('stderr'))])
            for command in self.owner.row['commands']:
                if command.get('label','').endswith('-driver-up'):
                    raw_pins.extend(('actor-up-'+channel,command.get(channel)) for channel in ('stdout','stderr'))
            publication=getattr(self.owner,'_up_publication_journal',None)
            if publication is not None:raw_pins.append(('before-up-publication',publication.accounting_pin(self.owner)))
            wire=inner.get('jointRaw',{}).get('p2WireTransport')
            semantic=inner.get('jointRaw',{}).get('p2SemanticReceipts')
            holders=inner.get('jointRaw',{}).get('holderSemanticReceipts')
            context=inner.get('inner',{}).get('source',{}).get('holderWatchdogContext')
            if context is not None:
                source=self.inner.inner.source
                require(source.row==inner.get('inner',{}).get('source') and getattr(source,'holder_context',None)==context,
                    'receiver holder actual source/context drift')
                expected=source_holder_semantic_receipts(source.row,'inner-')
                require(holders==expected,'receiver holder typed inner metadata drift')
            else:require(holders is None,'receiver unexpected holder typed receipt')
            self.row['jointRaw']=joint_account(raw_pins,p2_wire=None if wire is None else prefix_p2_wire_transport(wire,'inner-'),
                p2_semantic=None if semantic is None else prefix_p2_semantic_receipts(semantic,'inner-'),
                holder_semantic=None if holders is None else prefix_holder_semantic_receipts(holders,'inner-'))
        except (Exception,KeyboardInterrupt) as error:failures.append('joint capture budget: '+str(error))
        self.row.update(complete=not failures,collectionComplete=not failures,censored=bool(failures),errors=failures)
        try:self.close()
        except (Exception,KeyboardInterrupt) as error:failures.append('close: '+str(error));self.row.update(complete=False,collectionComplete=False,censored=True)
        self.save();require(not failures,'three receiver capture failed: '+'; '.join(failures));return self.row

    def close(self):
        if self.closed:require(self.row.get('ownedChildClosed') is True,'previous receiver wrapper close failed');return
        self.closed=True
        # Product sinks close their actual10s recording themselves. Keep their
        # original modules/processes alive through the actor owner's close.
        self.inner.close();self.owner.guard();self.row['ownedChildClosed']=True

def run_with_receivers(vm,lease,*,source,manifest_sha,audit,audit_pin,inner_factory=None,ordinary_context=None,pre_apply=None,scale=None):
    """No CLI override: root explicitly invokes this opt-in leased seam."""
    lifecycle=ReceiverLifecycle(vm,lease,source,manifest_sha,audit,audit_pin,**({'scale':scale} if scale is not None else {}));owner=None;primary=None
    try:
        if pre_apply is None:lifecycle.prepare()
        else:lifecycle.prepare(pre_apply=pre_apply)
        lifecycle.actor_started=True
        owner=run_owner(vm,lease,audit=audit,audit_pin=audit_pin,**({'scale':scale} if scale is not None else {}),
            collector_factory=lambda current:ReceiverCollector(current,lifecycle,inner_factory),
            **({'ordinary_context':ordinary_context} if ordinary_context is not None else {}))
        return owner
    except (Exception,KeyboardInterrupt) as error:primary=error;raise
    finally:
        try:lifecycle.close(owner)
        except (Exception,KeyboardInterrupt) as error:
            demote(vm,*([owner.row] if owner is not None else []))
            try:vm.save()
            except (Exception,KeyboardInterrupt) as publication:error.add_note('receiver lifecycle demoted publication: '+str(publication))
            if primary is None:raise
            primary.add_note('ordinary three receiver lifecycle close: '+str(error))
