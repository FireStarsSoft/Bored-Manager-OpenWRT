"""Finite config contexts for undoing the declared upgrade241 fixture only.

This does not relax the original idle oracle or restore algorithm. A complete
current view must equal a predeclared action prefix before its exact body and
native rows can be passed to the original restore program.
"""
import copy
import hashlib
import json
import re

from upgrade_fixture import canonical,require,validate_environment

PACKAGES=('network','dhcp','firewall','bm_pppoe','bm_wanbind')
MAX_ACTIONS=16
NATIVE_FIELDS=('type','dev','uid','gid','mode','nlink')
ACTION_DOMAINS=(('lan-network','network',{'rig241_lan','rig241_wan_device'}),('lan-dhcp','dhcp',{'rig241_dhcp'}),
    ('lan-firewall','firewall',{'rig241lan','rig241forward'}),
    ('pool-record','bm_pppoe',{'rig241','rig241_101','rig241_102'}),
    ('pool-network','network',{'bmd_rig241_101','bmd_rig241_102','r241101','r241102'}),
    ('pool-firewall','firewall',{'rig241wan'}),('binding-instance','bm_wanbind',{'rig241_clients'}),
    ('binding-firewall','firewall',{'bmw_rig241_clients_0'}))
CLEANUP_GROUPS=(('instance',('binding-firewall','binding-instance')),
    ('pool',('pool-network','pool-firewall','pool-record')))


def typed_sections(value):
    require(type(value) is dict and set(value)==set(PACKAGES),'complete functional UCI package views')
    for package,rows in value.items():
        require(type(rows) is dict and len(rows)<=2048,'bounded full UCI section map')
        for name,row in rows.items():
            require(type(name) is str and type(row) is dict and row.get('.name')==name and
                type(row.get('.type')) is str and type(row.get('.anonymous')) is bool,'typed UCI section identity')
            require(all(type(k) is str and (type(v) is str or type(v) is bool and k=='.anonymous' or
                type(v) is list and all(type(x) is str for x in v)) for k,v in row.items()),'typed complete UCI options')
    return copy.deepcopy(value)


def config_rows(census):
    rows=census.get('configs')
    require(type(rows) is list and 1<=len(rows)<=256,'complete original config set')
    result={r['path'].removeprefix('/etc/config/'):r for r in rows}
    require(len(result)==len(rows) and all(r['path']=='/etc/config/'+name for name,r in result.items()),'unique full config paths')
    return result


class ConfigContext:
    def __init__(self,environment,baseline,sections,actions,original_restore,*,created_after=None):
        self.environment=validate_environment(environment)
        self.baseline=copy.deepcopy(baseline);self.sections=typed_sections(sections)
        self.original_restore=copy.deepcopy(original_restore)
        require(type(actions) is list and len(actions)==len(ACTION_DOMAINS),'complete finite declared action plan')
        self.actions=copy.deepcopy(actions);self.states=[copy.deepcopy(self.sections)]
        self.changed=[set()];ids=set()
        for action,domain in zip(self.actions,ACTION_DOMAINS):
            require(type(action) is dict and set(action)=={'id','package','additions'} and
                type(action['id']) is str and action['id'] not in ids and action['package'] in PACKAGES and
                type(action['additions']) is dict and action['additions'],'exact named action')
            require((action['id'],action['package'],set(action['additions']))==domain,'exact fixed upgrade action domain')
            ids.add(action['id']);package=action['package'];next_state=copy.deepcopy(self.states[-1])
            for name,row in action['additions'].items():
                require(name.startswith(('rig241','r241','bmd_rig241','bmw_rig241_clients_')) and name not in next_state[package],
                        'new declared rig241 section; no existing section adoption')
                next_state[package][name]=copy.deepcopy(row)
            typed_sections(next_state);self.states.append(next_state)
            self.changed.append(self.changed[-1]|{package})
        self.intent_count=0;self.accepted=None;self.touched=set();self.cleanup_states=[];self.cleanup_groups=[]
        require(created_after is None or type(created_after) is int and created_after>0,'source clock lower bound')
        self.created_after=created_after;self.created_value=None
        self.plan_sha256=hashlib.sha256(canonical(self.actions)).hexdigest()

    def intent(self,action_id):
        require(self.intent_count<len(self.actions) and self.actions[self.intent_count]['id']==action_id,
                'next exact declared action; no replay or omitted prefix')
        self.intent_count+=1
        self.touched.add(self.actions[self.intent_count-1]['package'])

    def cleanup_intent(self,group):
        require(self.accepted is not None and len(self.cleanup_groups)<len(CLEANUP_GROUPS) and
            CLEANUP_GROUPS[len(self.cleanup_groups)][0]==group,'known cleanup order and accepted current context')
        self.cleanup_groups.append(group);state=copy.deepcopy(self.accepted['sections'])
        for action_id in CLEANUP_GROUPS[len(self.cleanup_groups)-1][1]:
            action=next(a for a in self.actions if a['id']==action_id);package=action['package']
            for name in action['additions']:state[package].pop(name,None)
            self.cleanup_states.append(copy.deepcopy(state));self.touched.add(package)

    def accept(self,census,sections,*,pins,observed_time=None):
        sections=typed_sections(sections)
        candidates=self.states[:self.intent_count+1]+self.cleanup_states
        actual_created=None
        def compare(value):
            value=copy.deepcopy(value);pool=value['bm_pppoe'].get('rig241')
            if pool is not None and self.created_after is not None:
                pool['created']=self.actions[3]['additions']['rig241']['created']
            return canonical(value)
        if self.created_after is not None and 'rig241' in sections['bm_pppoe']:
            actual_created=sections['bm_pppoe']['rig241'].get('created')
            require(type(actual_created) is str and re.fullmatch('[1-9][0-9]{0,11}',actual_created) and
                type(observed_time) is int and self.created_after<=int(actual_created)<=observed_time and
                observed_time-self.created_after<=600 and
                (self.created_value is None or actual_created==self.created_value),
                'one source-created pool timestamp inside the original bounded window')
        matches=[i for i,state in enumerate(candidates) if compare(state)==compare(sections)]
        require(matches,'complete known action prefix; foreign or unknown partial refused')
        index=matches[0];before=config_rows(self.baseline);current=config_rows(census)
        require(type(pins) is dict and pins=={name:current[name] for name in PACKAGES},
                'UCI semantic read/native-body pins must join the complete census')
        require(set(current)==set(before),'unchanged full fifteen-config name set')
        require({k:v for k,v in census.items() if k!='configs'}==
                {k:v for k,v in self.baseline.items() if k!='configs'},'same boot/runtime/broker/full installed DB and firmware')
        allowed=self.touched
        for name,row in current.items():
            old=before[name]
            if name not in allowed:
                require(row==old,'unrelated config native/body drift '+name)
            else:
                a,b=row['identity'],old['identity']
                require(canonical({k:a[k] for k in NATIVE_FIELDS})==canonical({k:b[k] for k in NATIVE_FIELDS}) and a['type']=='file' and
                    a['uid']==a['gid']==0 and a['nlink']==1 and type(a['size']) is int and
                    0<=a['size']<=1048576 and type(row.get('sha256')) is str and re.fullmatch('[a-f0-9]{64}',row['sha256']),
                    'owned config immutable metadata '+name)
        self.accepted=dict(census=copy.deepcopy(census),sections=sections,prefix=index,
                           planSha256=self.plan_sha256)
        if actual_created is not None:self.created_value=actual_created
        return copy.deepcopy(self.accepted)

    def restore_expected(self):
        require(self.accepted is not None,'proved full known config context before restore')
        result=copy.deepcopy(self.original_restore)
        for name,row in config_rows(self.accepted['census']).items():
            identity=row['identity']
            value=dict(sha256=row['sha256'],mode=identity['mode'],size=identity['size'])
            if value not in result['allowed'][name]:result['allowed'][name].append(value)
        return result

    def restore_program(self,original_program):
        """Native context CAS prefix followed by the original restore verbatim."""
        require(type(original_program) is str and self.accepted is not None,'unchanged restore program and proved context')
        context=config_rows(self.accepted['census'])
        prefix='import * as bindfs from "fs";\nlet bindExpected=json('+json.dumps(json.dumps(context,separators=(',',':')))+');\n'
        prefix+=r'''function bindCheck(ok,why){if(!ok)die('upgrade241 config context '+why);}
function bindStamp(s){return s?{type:s.type,dev:s.dev,inode:s.inode,uid:s.uid,gid:s.gid,mode:s.mode,nlink:s.nlink,size:s.size,mtime:s.mtime,ctime:s.ctime}:null;}
function bindSame(a,b){if(type(a)!=type(b))return false;if(type(a)=='object'){if(length(keys(a))!=length(keys(b)))return false;for(let k,v in a)if(!(k in b)||!bindSame(v,b[k]))return false;return true;}if(type(a)=='array'){if(length(a)!=length(b))return false;for(let i=0;i<length(a);i++)if(!bindSame(a[i],b[i]))return false;return true;}return a===b;}
let bindNames=bindfs.lsdir('/etc/config');bindCheck(type(bindNames)=='array'&&length(bindNames)==length(keys(bindExpected)),'full names');
for(let name in bindNames){bindCheck(name in bindExpected,'foreign name');let row=bindExpected[name],p='/etc/config/'+name;
 bindCheck(bindSame(bindStamp(bindfs.lstat(p)),row.identity),'exact accepted native row');let f=bindfs.popen('/usr/bin/sha256sum '+p,'r'),h=f?f.read(512):null,e=f?f.read(1):null,rc=f?f.close():-1;
 bindCheck(!e&&rc===0&&match(h||'',/^[a-f0-9]{64}  /)&&substr(h,0,64)==row.sha256&&bindSame(bindStamp(bindfs.lstat(p)),row.identity),'accepted body/native closing');}
'''
        return prefix+original_program
