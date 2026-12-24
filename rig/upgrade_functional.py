"""Owned small forwarding subwindow of the existing genuine241 transaction.

The enclosing package owner retains its original target lock, source/console/
backup/watchdog and deadline guards. This module parameterizes existing DHCP,
namespace, peer, kernel and flow engines; it cannot start a transaction or VM.
"""
import copy
import ipaddress
import json
import os
import pathlib
import re
import runpy
import shlex
import stat
import time

from upgrade_fixture import (environment,environment_sha,topology_plan,selected_clients,pool_spec,
    instance_spec,legacy_identity,legacy_sessions,legacy_assignments,stable_sessions,
    legacy_source_authority,empty_owned_configuration,require)
from upgrade_config_context import ConfigContext,PACKAGES
from topology_clients import TopologyClients
from flow_batch import run_batch
from peer_state import read_peer_state
from dhcp_wire import active_leases,verified_clients
from network_recovery import kernel_proof

VIEW_FUNCTIONS=r'''import * as viewfs from 'fs';import { cursor as viewCursor } from 'uci';
function viewCheck(ok,why){if(!ok)die('upgrade241 UCI view '+why);}
function viewSame(a,b){if(type(a)!=type(b))return false;if(type(a)=='object'){if(length(keys(a))!=length(keys(b)))return false;for(let k,v in a)if(!(k in b)||!viewSame(v,b[k]))return false;return true;}if(type(a)=='array'){if(length(a)!=length(b))return false;for(let i=0;i<length(a);i++)if(!viewSame(a[i],b[i]))return false;return true;}return a===b;}
function viewStamp(s){return s?{type:s.type,dev:s.dev,inode:s.inode,uid:s.uid,gid:s.gid,mode:s.mode,nlink:s.nlink,size:s.size,mtime:s.mtime,ctime:s.ctime}:null;}
function viewHash(p){let f=viewfs.popen('/usr/bin/sha256sum '+p,'r'),v=f?f.read(512):null,e=f?f.read(1):null,rc=f?f.close():-1;viewCheck(!e&&rc===0&&match(v||'',/^[a-f0-9]{64}  /),'full hash');return substr(v,0,64);}
function viewPin(name){let p='/etc/config/'+name,s=viewStamp(viewfs.lstat(p));viewCheck(s&&s.type=='file'&&s.uid===0&&s.gid===0&&s.nlink===1&&s.size<=1048576,'physical root file');let h=viewHash(p);viewCheck(sprintf('%J',s)==sprintf('%J',viewStamp(viewfs.lstat(p))),'pin closing');return {path:p,identity:s,sha256:h};}
function upgradeView(){let result={sections:{},pins:{},time:time()},c=viewCursor();viewCheck(c,'cursor');
 for(let package in ['network','dhcp','firewall','bm_pppoe','bm_wanbind']){let before=viewPin(package),rows={};
 viewCheck(c.foreach(package,null,(row)=>{let name=row['.name'];viewCheck(type(name)=='string'&&!(name in rows)&&length(keys(rows))<2048,'unique sections');let one={};for(let k,v in row)if(k!='.index')one[k]=v;rows[name]=one;})!==null,'complete package read');
 viewCheck(sprintf('%J',before)==sprintf('%J',viewPin(package)),'semantic/native body join');result.sections[package]=rows;result.pins[package]=before;}
 return result;}
'''

DEVICE_VIEW=r'''import * as fs from 'fs';function check(ok,why){if(!ok)die('upgrade241 guest device '+why);}
function text(path){let v=fs.readfile(path,129);check(type(v)=='string'&&length(v)<=128,'bounded sysfs');return trim(v);}
let ip=fs.stat('/sbin/ip');check(ip&&ip.type==='file'&&ip.uid===0&&ip.gid===0&&(ip.mode&73)===73,'root-owned executable /sbin/ip');
let probe=fs.popen('/sbin/ip -o link show dev eth1','r'),line=probe?probe.read(4097):null,tail=probe?probe.read(1):null,rc=probe?probe.close():-1;
check(type(line)=='string'&&length(line)<=4096&&!tail&&rc===0&&match(line,/^[1-9][0-9]*: eth1[:@]/),'working bounded /sbin/ip read');
let out={};for(let name in ['eth1','eth2']){let root='/sys/class/net/'+name,index=text(root+'/ifindex'),parent=text(root+'/iflink'),flags=text(root+'/flags'),mac=text(root+'/address');
check(match(index,/^[1-9][0-9]*$/)&&match(parent,/^[1-9][0-9]*$/)&&match(flags,/^0x[0-9a-f]+$/)&&text(root+'/type')=='1','native geometry');out[name]={ifindex:int(index),iflink:int(parent),flags:int(flags,16),mac:mac,master:fs.readlink(root+'/master')};}printf('%J\n',out);'''

WAN_CARRIER_VIEW=r'''import * as fs from 'fs';import {connect} from 'ubus';
function check(ok,why){if(!ok)die('upgrade241 carrier '+why);}
function text(path){let v=fs.readfile(path,129);check(type(v)=='string'&&length(v)<=128,'bounded sysfs');return trim(v);}
function master(path){fs.error();let s=fs.lstat(path),e=fs.error();check(s!==null?e===null:e==='No such file or directory','readable master or genuine absence');
 if(s===null)return null;check(s.type==='link','native master symlink');fs.error();let target=fs.readlink(path),why=fs.error();
 check(why===null&&type(target)=='string'&&length(target)>0&&length(target)<=128,'readable master symlink');return target;}
function physical(){let root='/sys/class/net/eth2',index=text(root+'/ifindex'),parent=text(root+'/iflink'),flags=text(root+'/flags'),mac=text(root+'/address');
 check(match(index,/^[1-9][0-9]*$/)&&match(parent,/^[1-9][0-9]*$/)&&match(flags,/^0x[0-9a-f]+$/)&&text(root+'/type')=='1'&&match(mac,/^[a-f0-9]{2}(:[a-f0-9]{2}){5}$/),'native geometry');
 return {ifindex:int(index),iflink:int(parent),flags:int(flags,16),mac:mac,master:master(root+'/master')};}
let before=physical(),b=connect(null,5);check(b,'bus');let v=b.call('network.device','status',{}),e=b.error(true);b.disconnect();
check((e===null||e===0)&&type(v)=='object','map unread');let after=physical();check(sprintf('%J',before)===sprintf('%J',after),'native drift');
printf('%J\n',{deviceMap:v,physicalBefore:before,physicalAfter:after});'''


def passive_wan_view(value,mac,original):
    """Join the legacy map to the same-window physical peer-backed NIC.

    netifd omits macaddr for a device which is present but down. Absence at
    that source does not supply a MAC; the bounded sysfs read does.
    """
    require(type(value) is dict and set(value)=={'deviceMap','physicalBefore','physicalAfter'},
            'complete carrier map and native read window')
    for native in (value['physicalBefore'],value['physicalAfter']):
        require(type(native) is dict and set(native)=={'ifindex','iflink','flags','mac','master'} and
                all(type(native[k]) is int and native[k]>0 for k in ('ifindex','iflink')) and
                type(native['flags']) is int and native['flags']>=0 and not native['flags']&1 and
                native['master'] is None and type(native['mac']) is str and native['mac']==mac and
                native==original,'same exact physical WAN identity, MAC and down state')
    device_map=value['deviceMap']
    require(type(device_map) is dict and type(device_map.get('eth2')) is dict,
            'declared physical WAN must be visible in the legacy netifd device map')
    row=device_map['eth2']
    require(row.get('present') is True and row.get('up') is False and
            ('macaddr' not in row or type(row['macaddr']) is str and row['macaddr']==mac),
            'passive peer-backed WAN present, still down and without a conflicting MAC')
    return copy.deepcopy(device_map)


def view_program():
    return (VIEW_FUNCTIONS+"printf('%J\\n',upgradeView());\n").encode()


def action_projection_program(spec,instance):
    """Read installed legacy pure constructors; never execute their writers."""
    code=VIEW_FUNCTIONS+"import * as fixtureCfg from 'bm.pppoe.config';import * as fixtureSections from 'bm.pppoe.sections';import * as fixturePrepare from 'bm.wanbind.prepare';\n"
    code+='let fixtureSpec=json('+json.dumps(json.dumps(spec,separators=(',',':')))+');\n'
    code+='let fixtureInstance=json('+json.dumps(json.dumps(instance,separators=(',',':')))+');\n'
    code+=r'''let view=upgradeView(),now=time(),record=fixtureCfg.fromSpec('rig241',fixtureSpec);
let mac=trim(viewfs.readfile('/sys/class/net/eth2/address',128)||'');viewCheck(match(mac,/^[a-f0-9]{2}(:[a-f0-9]{2}){5}$/),'actual WAN MAC');
let want=fixtureSections.desired(record,mac),actions=[];
function section(name,kind,values){return {...values,'.name':name,'.type':kind,'.anonymous':false};}
for(let name,row in view.sections.network)viewCheck(!(row['.type']=='device'&&row.name=='eth2')&&row.device!='eth2'&&!(type(row.device)=='array'&&index(row.device,'eth2')>=0),'dedicated WAN must not adopt an existing device/interface declaration');
push(actions,{id:'lan-network',package:'network',additions:{rig241_wan_device:section('rig241_wan_device','device',{name:'eth2'}),rig241_lan:section('rig241_lan','interface',{proto:'static',device:'eth1',ipaddr:'10.241.0.1',netmask:'255.255.255.0'})}});
push(actions,{id:'lan-dhcp',package:'dhcp',additions:{rig241_dhcp:section('rig241_dhcp','dhcp',{interface:'rig241_lan',start:'100',limit:'2',leasetime:'1h',force:'1',ignore:'0',ra:'disabled',dhcpv6:'disabled',ndp:'disabled'})}});
push(actions,{id:'lan-firewall',package:'firewall',additions:{rig241lan:section('rig241lan','zone',{name:'rig241lan',network:['rig241_lan'],input:'ACCEPT',output:'ACCEPT',forward:'REJECT'}),rig241forward:section('rig241forward','forwarding',{src:'rig241lan',dest:'rig241wan'})}});
let pool={mode:record.mode,prefix:record.prefix,carrier:record.carrier,carrier_mode:record.carrierMode,mac_mode:record.macMode,username:record.username,password:record.password,table_base:sprintf('%d',record.tableBase),ipv6:record.ipv6,peerdns:record.peerdns?'1':'0',defaultroute:record.defaultroute?'1':'0',zone:record.zone,masq:record.masq?'1':'0',mtu_fix:record.mtuFix?'1':'0',lan_forward:record.lanForward?'1':'0',created:sprintf('%d',record.created)};
let members={rig241:section('rig241','pool',pool)};for(let vlan in [101,102]){let name='rig241_'+vlan;members[name]=section(name,'member',{pool:'rig241',vlan:sprintf('%d',vlan)});}
push(actions,{id:'pool-record',package:'bm_pppoe',additions:members});let network={};for(let name,row in want.devices)network[name]=section(name,'device',row);for(let name,row in want.interfaces)network[name]=section(name,'interface',row);
push(actions,{id:'pool-network',package:'network',additions:network});
push(actions,{id:'pool-firewall',package:'firewall',additions:{rig241wan:section('rig241wan','zone',{input:'REJECT',output:'ACCEPT',forward:'REJECT',name:'rig241wan',masq:'1',mtu_fix:'1',device:['pppoe-r241+']})}});
let binder={enabled:'1',lan:'rig241_lan',carrier:'eth2',sticky:'1',remap:'0',clients_per_wan:'1',rule_pref_base:'20000',catch_all_pref:'30000',catch_all_table:'253',wan_warn_uptime:'5',wan_error_grace:'20',release_grace:'120'};
push(actions,{id:'binding-instance',package:'bm_wanbind',additions:{rig241_clients:section('rig241_clients','instance',binder)}});
let forwarding=fixturePrepare.instanceForwardingName('rig241_clients',0);viewCheck(forwarding=='bmw_rig241_clients_0','exact existing instance forwarding name');let forwards={};forwards[forwarding]=section(forwarding,'forwarding',{src:'rig241lan',dest:'rig241wan'});
push(actions,{id:'binding-firewall',package:'firewall',additions:forwards});
printf('%J\n',{view:view,actions:actions,projectedAt:now,carrierMac:mac});
'''
    return code.encode()


def write_sections_program(action,before):
    """One declared UCI commit, fenced against its exact pre-action view."""
    from package_idle_upgrade import source_program
    expected=dict(action=action,before=before)
    code=VIEW_FUNCTIONS+r'''let current=upgradeView();viewCheck(viewSame(current.sections,expected.before.sections)&&viewSame(current.pins,expected.before.pins),'exact pre-action config context');
let c=viewCursor(),a=expected.action;for(let name,row in a.additions){viewCheck(!c.get(a.package,name),'new owned section absence');viewCheck(c.set(a.package,name,row['.type']),'section create');for(let k,v in row)if(substr(k,0,1)!='.')viewCheck(c.set(a.package,name,k,v),'option write');}viewCheck(c.commit(a.package)!==null,'single package commit');printf('%J\n',upgradeView());'''
    return source_program(expected,code)


def owned_action_script(path,guard_body,argv):
    """Same physical KIT checks and FD9 lock, within the direct argv bound.

    Repeating the general lstat shell expansion for each file exceeded the
    command reader's 1024-character argument limit. Check both native rows in
    one ucode invocation; retain each body hash and the original lock loop.
    """
    from package_idle_upgrade import sha
    import decision_session as ds
    require(type(path) is str and re.fullmatch(r'/tmp/bm-rig-transition-[0-9]{10,20}',path),
            'fixed owned action KIT path')
    require(type(guard_body) is bytes and guard_body and type(argv) is list and argv and argv[0] in (
        '/usr/bin/ucode','/sbin/ifup','/etc/init.d/dnsmasq','/etc/init.d/firewall','/bin/ubus'),
        'fixed owned action command surface')
    require(argv[0]!='/bin/ubus' or argv==['/bin/ubus','call','network','reload'],
            'only the existing network reload for declared fixture devices')
    native='import{lstat}from"fs";for(let p in ARGV){let s=lstat(p);if(!s||s.type!=="file"||s.uid!==0||s.mode!==384||s.nlink!==1||type(s.size)!=="int"||s.size<0)exit(1);}'
    script='set -eu\numask 077\nkit='+shlex.quote(path)+'\n'
    script+='/usr/bin/ucode -e '+shlex.quote(native)+' -- "$kit/guard.uc" "$kit/phase.lock"\n'
    for name,body in (('guard.uc',guard_body),('phase.lock',b'')):
        script+='[ "$(sha256sum "$kit/'+name+'" | cut -d " " -f1)" = '+sha(body)+' ]\n'
    script+='exec 9>"$kit/phase.lock"\n'+ds.bounded_lock()
    return script+'exec '+shlex.join(argv)


def save_cleanup_link_details(record,out):
    """Retain only the exact link-view diagnostic from a known failed child.

    This private artifact cannot authorize restoration or replace the original
    full-plane comparison. The primary cleanup exception always survives.
    """
    from host_underlay import read_file
    require(type(record) is dict and record.get('label','').endswith('-functional-safety-functional-cleanup') and
            type(record.get('exit')) is int and record['exit']!=0 and
            record.get('cleanup')==dict(stopped=True,errors=[],pendingPid=None) and
            record.get('remoteDescendantsUnknown') is False,
            'known failed cleanup child before private diagnostic capture')
    row=record['stderr'];raw,pin=read_file(row['path'],16384)
    require(row.get('truncated') is False and pin['sha256']==row['sha256'] and len(raw)==row['bytes'],
            'complete exact failed cleanup stderr')
    marker=b'bm-g241-restore-link-details-capture '
    lines=[line[len(marker):] for line in raw.splitlines() if line.startswith(marker)]
    if not lines:return None
    require(len(lines)==1 and len(lines[0])<=4096,'one bounded exact link diagnostic')
    value=json.loads(lines[0])
    require(type(value) is dict and set(value)=={'field','actual'} and value['field']=='linkDetails' and
            type(value['actual']) is str,'only the known native linkDetails value')
    out=pathlib.Path(out);before=out.lstat()
    require(stat.S_ISDIR(before.st_mode) and before.st_uid==os.geteuid() and not before.st_mode&0o077,
            'private owned artifact parent')
    directory=out/'g241-link-details-mismatch';directory.mkdir(mode=0o700)
    path=directory/'actual.json'
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as stream:
        stream.write(lines[0]+b'\n');stream.flush();os.fsync(stream.fileno())
    return dict(artifact=read_file(path,4097)[1],sourceStderr=pin,
                diagnosticOnly=True,restorationProved=False)


class UpgradeFunctionalWindow:
    def __init__(self,owner):
        self.owner=owner;self.environment=environment(owner.profile);self.profile=owner.profile
        require(owner.stage_ready and owner.armed and owner.accepted_build is owner.legacy and
                owner.row.get('genuine241Phase',{}).get('complete') is True and owner.cleanup_mode is False,
                'proved installed genuine241 in forward budget before functional window')
        self.row=dict(schema=1,complete=False,restored=False,environment=self.environment,
                      environmentSha256=environment_sha(self.environment),actions=[],errors=[])
        owner.row['genuine241Functional']=self.row;owner.vm.save()
        self.context=None;self.clients=None;self.original=None;self.installed=None;self.current_view=None
        self.write_intent=False
        self.volatile_context=None

    def guard(self):
        self.owner.guard()
        require(self.owner.accepted_build is self.owner.legacy and self.owner.armed,'same installed legacy owner before normal cleanup')
        from lab_resume import upgrade_host_epoch,upgrade_peer_epoch
        startup=self.owner.functional_startup
        present=self.clients is not None and self.clients.report['prepared'] and not self.clients.report['restored']
        require(upgrade_host_epoch(self.environment,clients=present)==startup['hostLinkEpoch'] and
                upgrade_peer_epoch(self.environment)==startup['peerEpoch'],'complete native-bound dedicated host/peer epoch')
        from vm_boot import regular_file,file_hash
        for name,digest in startup['peerFiles'].items():
            regular_file(name);require(file_hash(name)==digest,'dedicated original peer input/native body')

    def remote(self,command):
        self.guard()
        require(type(command) is str and len(command)<=4096,'bounded existing workload command')
        return self.owner.command('functional-read',['/bin/sh','-c',command],cap=2<<20,seconds=40).decode()

    def call(self,obj,method='info',args=None):
        self.guard()
        allowed={'bm.agent':{'info'},'bm.pppoe':{'info','stats','sessions','pool_check','pool_add','pool_delete'},
                 'bm.wanbind':{'info','assignments','instance_check','instance_set','instance_delete'},
                 'system':{'board'},'network.interface.rig241_lan':{'status'}}
        require(obj in allowed and method in allowed[obj],'fixed functional RPC scope')
        request=dict(object=obj,method=method,args=args or {})
        program="import {connect} from 'ubus';let request=json("+json.dumps(json.dumps(request,separators=(',',':')))+");"
        program+="let bus=connect(null,20);if(!bus)die('upgrade241 RPC connect');let value=bus.call(request.object,request.method,request.args),error=bus.error(true);if((error!==null&&error!==0)||type(value)!='object')die('upgrade241 RPC unread');bus.disconnect();printf('%J\\n',value);"
        command=self.owned_command if method in ('pool_add','pool_delete','instance_set','instance_delete') else self.owner.command
        return json.loads(command('functional-rpc-'+method,['/usr/bin/ucode','--','-'],program.encode()))

    def owned_command(self,label,argv,data=b'',*,cap=2<<20,seconds=40):
        """Use the existing phase lock for every potentially live mutator."""
        self.guard();self.owner.metadata(label+'-owned-kit')
        script=owned_action_script(self.owner.vm.remote,self.owner.bodies['guard.uc'],argv)
        return self.owner.command(label,['/bin/sh','-c',script],data,cap=cap,seconds=seconds)

    def census(self,label):
        from package_idle_upgrade import CENSUS,UBUSD_SHA256,census_value
        return census_value(self.owner.command('functional-'+label+'-census',
            ['/usr/bin/ucode','--','-',self.owner.vm.hostname,UBUSD_SHA256],CENSUS.encode()),self.owner.vm.hostname)

    def view(self):
        return json.loads(self.owner.command('functional-config-view',['/usr/bin/ucode','--','-'],view_program()))

    def guest_devices(self):
        return json.loads(self.owner.command('functional-guest-devices',['/usr/bin/ucode','--','-'],DEVICE_VIEW.encode(),cap=4096))

    def carrier_view(self):
        value=json.loads(self.owner.command('functional-wan-carrier-view',
            ['/usr/bin/ucode','--','-'],WAN_CARRIER_VIEW.encode(),cap=65536))
        device_map=passive_wan_view(value,self.environment['macs']['wan'],self.guest_original['eth2'])
        self.row['wanCarrierView']=device_map
        self.row['wanCarrierPhysical']=copy.deepcopy({k:value[k] for k in ('physicalBefore','physicalAfter')})
        self.owner.vm.save()
        return device_map

    def accept(self,label):
        census=self.census(label);view=self.view()
        proof=self.context.accept(census,view['sections'],pins=view['pins'],observed_time=view['time']);self.current_view=view
        self.row.setdefault('contexts',[]).append(dict(label=label,**proof));self.owner.vm.save();return proof

    def configuration_action(self,action):
        self.write_intent=True
        self.safety_call('functional-intent',dict(actionIds=[action['id']],interfaces=[]))
        self.context.intent(action['id']);entry=dict(id=action['id'],state='intent');self.row['actions'].append(entry);self.owner.vm.save()
        self.owned_command('functional-'+action['id'],['/usr/bin/ucode','--','-'],
            write_sections_program(action,self.current_view))
        proof=self.accept(action['id'])
        require(proof['prefix']==self.context.intent_count,'complete declared single commit; partial prefix is cleanup only')
        entry['state']='closed';self.owner.vm.save()

    def safety_call(self,mode,value=None):
        require(mode in ('functional-declare','functional-intent','functional-cleanup','functional-status'),
            'fixed staged safety entry')
        self.guard()
        data=b'' if value is None else json.dumps(value,separators=(',',':')).encode()
        require(len(data)<=256<<10,'fixed staged context input bound')
        try:
            raw=self.owned_command('functional-safety-'+mode,
                ['/usr/bin/ucode',self.owner.vm.remote+'/guard.uc',mode],data,
                cap=32<<10,seconds=120 if mode=='functional-cleanup' else 40)
        except BaseException:
            if mode=='functional-cleanup':
                try:
                    captured=save_cleanup_link_details(self.owner.row['commands'][-1],self.owner.vm.out)
                    if captured:self.row['cleanupLinkDetailsCapture']=captured
                except Exception as error:
                    self.row['cleanupLinkDetailsCaptureError']=type(error).__name__+': '+str(error)
                try:self.owner.vm.save()
                except BaseException as error:
                    self.row['cleanupLinkDetailsPublicationError']=type(error).__name__+': '+str(error)
            raise
        if mode=='functional-status':return json.loads(raw)
        expected={'functional-declare':b'functional-declared\n','functional-intent':b'functional-intended\n',
                  'functional-cleanup':b'functional-cleanup-complete\n'}[mode]
        require(raw==expected or mode=='functional-cleanup' and raw==b'configuration-restored\n'+expected,
            'complete fixed guest safety response')
        return raw

    def prepare(self):
        self.guard();census,state=self.owner.snapshot('functional-idle-before',config_restored=True,packages_changed=True)
        self.owner.correspondence('functional-installed241-before',self.owner.legacy,census)
        self.original=(copy.deepcopy(census),copy.deepcopy(state));self.installed=copy.deepcopy(self.owner.row['functional-installed241-before'])
        self.row['legacySourceAuthority']=legacy_source_authority(self.owner.legacy_runtime,self.installed['payload'])
        self.guest_original=self.guest_devices()
        require(set(self.guest_original)=={'eth1','eth2'} and all(
            self.guest_original[name]['mac']==self.environment['macs'][side] and
            self.guest_original[name]['master'] is None and not self.guest_original[name]['flags']&1
            for side,name in (('lan','eth1'),('wan','eth2'))),
            'both dedicated guest NICs initially down, unattached and bound to exact QEMU MACs')
        self.row['guestDeviceBaseline']=copy.deepcopy(self.guest_original);self.owner.vm.save()
        factory=runpy.run_path(str(pathlib.Path(__file__).with_name('load-vm.py')))['pool_spec']
        self.pool=pool_spec(factory,self.environment);self.instance=instance_spec(self.environment)
        projection=json.loads(self.owner.command('functional-declared-actions',['/usr/bin/ucode','--','-'],
            action_projection_program(self.pool,self.instance)))
        self.current_view=projection['view'];self.actions=projection['actions']
        empty_owned_configuration(self.current_view['sections'])
        self.context=ConfigContext(self.environment,census,self.current_view['sections'],self.actions,
            self.owner.config_expected,created_after=projection['projectedAt'])
        self.context.accept(census,self.current_view['sections'],pins=self.current_view['pins'],observed_time=self.current_view['time'])
        self.row.update(original=dict(census=census,state=state),declaredActions=self.actions,planSha256=self.context.plan_sha256)
        self.owner.vm.save()
        from upgrade_volatile import declaration_value
        self.safety_call('functional-declare',declaration_value(self.context,self.current_view,projection,
            self.owner.original[1]['volatile'],census,state))
        for action in self.actions[:3]:self.configuration_action(action)
        self.safety_call('functional-intent',dict(actionIds=[],interfaces=['rig241_lan']))
        self.owned_command('functional-network-reload',['/bin/ubus','call','network','reload'],seconds=40)
        self.carrier_view()
        self.owned_command('functional-lan-up',['/sbin/ifup','rig241_lan'],seconds=40)
        self.owned_command('functional-dhcp-reload',['/etc/init.d/dnsmasq','reload'],seconds=40)
        gate=self.call('bm.pppoe','pool_check',self.pool)
        require(gate.get('ok') is True,'genuine241 source pool validation')
        self.safety_call('functional-intent',dict(actionIds=[a['id'] for a in self.actions[3:6]],
            interfaces=['r241101','r241102']))
        for action in self.actions[3:6]:self.context.intent(action['id'])
        self.row['actions'].append(dict(id='pool-create',state='intent'));self.owner.vm.save()
        reply=self.call('bm.pppoe','pool_add',self.pool);proof=self.accept('pool-create')
        require(proof['prefix']==6,'complete source-declared pool write; partial prefix is cleanup only')
        require(reply.get('ok') is True and reply.get('id')=='rig241' and reply.get('created')==2,'two owned PPP members created')
        self.row['actions'][-1]['state']='closed';self.owner.vm.save()
        # The LAN forwarding references the zone created by pool-firewall.
        # Reload only after the complete six-action prefix is acknowledged.
        self.owned_command('functional-firewall-reload',['/etc/init.d/firewall','reload'],seconds=40)

    def inventory(self,clients):
        agent=self.call('bm.agent');ppp=self.call('bm.pppoe');binder=self.call('bm.wanbind')
        legacy_identity(agent,ppp,binder)
        page=self.call('bm.pppoe','sessions',dict(offset=0))
        stats=self.call('bm.pppoe','stats');sessions=legacy_sessions(page,stats,self.environment)
        assignments=self.call('bm.wanbind','assignments',dict(instance='rig241_clients'))
        selected=legacy_assignments(assignments,binder,sessions,clients,self.environment)
        return dict(agent=agent,pppoe=ppp,bindingInfo=binder,sessionPage=page,stats=stats,sessions=sessions,
                    assignments=assignments['assignments'],clients=clients,selected=selected)

    def kernel(self,label):
        commands=dict(links=['/sbin/ip','-o','link','show'],rules=['/sbin/ip','-4','rule','show'],
            routes=['/sbin/ip','-4','route','show','table','all'],vlans=['/bin/cat','/proc/net/vlan/config'])
        return {key:self.owner.command('functional-'+label+'-'+key,argv).decode() for key,argv in commands.items()}

    def exercise(self):
        require(self.owner.cleanup_mode is False,'functional traffic is never accepted under cleanup budget')
        self.guard()
        rig=pathlib.Path(__file__).resolve().parent
        wire_path=self.owner.vm.out/'genuine241-functional-dhcp.json'
        dhcp=runpy.run_path(str(rig/'dhcp-wire-vm.py'))['main']
        argv=['--identity',self.profile['identity'],'--known-hosts',self.profile['knownHosts'],
              '--output',str(wire_path),'--clients','2','--window','1','--rate','4']
        require(dhcp(argv,upgrade_owner=self)==0,'both actual DHCP handshakes completed')
        proof=json.loads(wire_path.read_bytes());self.owner.inputs.append(__import__('host_underlay').read_file(wire_path,2<<20)[1])
        boot=self.original[0]['bootId'];lan=ipaddress.ip_interface(self.environment['lan'])
        leased=active_leases(self.remote('cat /tmp/dhcp.leases'),int(self.remote('date +%s')))
        clients=verified_clients(proof,lan,boot,2,leased,upgrade_fixture=self.environment)
        gate=self.call('bm.wanbind','instance_check',self.instance)
        require(gate.get('ok') is True,'exact two-client legacy binding preflight')
        self.safety_call('functional-intent',dict(actionIds=['binding-instance','binding-firewall'],interfaces=[]))
        self.context.intent('binding-instance');self.context.intent('binding-firewall')
        self.row['actions'].append(dict(id='binding-instance',state='intent'));self.owner.vm.save()
        reply=self.call('bm.wanbind','instance_set',self.instance);context=self.accept('instance-set')
        require(context['prefix']==8,'complete source-declared instance and forwarding write')
        require(reply.get('ok') is True and reply.get('unverified')==0,'legacy binding apply acknowledged and verified')
        self.row['actions'][-1]['state']='closed';self.owner.vm.save()
        before=self.inventory(clients);kernel_before=self.kernel('before')
        kernel_proof(kernel_before,kernel_before,before,before,require_recreated=False,
                     clients_per_wan=1,upgrade_fixture=self.environment)
        selected=selected_clients(clients,self.environment);by_ip={r['ip']:r for r in before['selected']}
        selected=[{**r,**{k:by_ip[r['ip']][k] for k in ('wan','wanIp','table','pref')}} for r in selected]
        self.clients=TopologyClients(topology_plan(self.environment),self.owner.vm.out/'upgrade241-clients',
                                     upgrade_fixture=self.environment)
        self.clients.prepare(selected);self.row['clientOwnership']=self.clients.report;self.owner.vm.save()
        peer_before,peer_before_evidence=self.peer_observation('before',before['sessions'])
        census_before=self.census('traffic-before');traffic={};self.row['traffic']=traffic;self.owner.vm.save()
        run_batch(selected,traffic,self.owner.vm.save,window=1,upgrade_fixture=self.environment)
        require(traffic.get('complete') is True,'all two-client TCP/UDP actual WAN-source transactions')
        after=self.inventory(clients);kernel_after=self.kernel('after')
        kernel=kernel_proof(kernel_before,kernel_after,before,after,require_recreated=False,
            clients_per_wan=1,upgrade_fixture=self.environment)
        require(before['selected']==after['selected'] and stable_sessions(before['sessions'],after['sessions']),
                'current actual WAN/client mapping unchanged across traffic')
        peer_after,peer_after_evidence=self.peer_observation('after',after['sessions'])
        require(all(peer_before[k]==peer_after[k] for k in ('pid','sessions','kernelPeers')),
                'same real peer process/interface/address/MAC epoch across traffic')
        require(census_before==self.census('traffic-closing'),'same installed241/config/native/broker/boot across traffic')
        self.accept('traffic-closing');self.guard()
        self.row.update(before=before,after=after,kernel=kernel,peerBefore=peer_before,peerAfter=peer_after,
                        peerEvidenceBefore=peer_before_evidence,peerEvidenceAfter=peer_after_evidence,
                        sameInstalledEpoch=True,forwardingComplete=True)
        self.owner.vm.save()

    def peer_observation(self,label,sessions):
        evidence=dict(path=str(self.owner.vm.out/('upgrade241-peer-'+label+'.json')),stage=label)
        value=read_peer_state([r['ip'] for r in sessions],self.environment['work'],
            evidence=evidence,upgrade_fixture=self.environment)
        require(value.get('read') is True and evidence.get('saved') is True and
                evidence.get('complete') is True and evidence.get('read') is True,
                'full bounded actual peer/kernel raw evidence must close and publish')
        return value,evidence

    def run(self):
        primary=None
        try:self.prepare();self.exercise()
        except BaseException as error:
            primary=error;self.row['errors'].append(type(error).__name__+': '+str(error));self.owner.vm.save()
        if primary is not None:
            # The original owner anchors this reserve at forward deadline+240.
            # A failed test gets one proven-prefix undo, never acceptance or a
            # fresh deadline. Unknown partial state still retains its KIT.
            self.owner.cleanup_mode=True
        try:self.restore()
        except BaseException as error:
            self.row['cleanupError']=type(error).__name__+': '+str(error);self.owner.vm.save()
            if primary is None:primary=error
        if primary is not None:raise primary
        require(self.owner.cleanup_mode is False and time.monotonic()<self.owner.deadline and
                self.row.get('forwardingComplete') is True and self.row['restored'],
                'forward-budget forwarding plus full normal cleanup')
        self.row['complete']=True;self.owner.vm.save();return self.row

    def restore(self):
        """Known partial contexts only; unknown state retains original KIT."""
        if self.row['restored']:return
        if self.context is None:
            require(not self.write_intent,'unknown functional write without a complete context retained')
            self.owner.snapshot('functional-no-write-closing',config_restored=True,packages_changed=True)
            self.row.update(restored=True,zeroLoadRestored=True);self.owner.vm.save();return
        self.accept('pre-restore')
        if self.clients is not None and self.clients.report['clients']:self.clients.restore()
        from package_idle_upgrade import phase_equal
        from upgrade_volatile import restored_epoch
        self.safety_call('functional-cleanup')
        result=self.safety_call('functional-status')
        require(type(result) is dict,'complete staged restoration context')
        if 'noDeclarationNoWrite' in result:
            require(set(result)=={'noDeclarationNoWrite','original','configRows'} and
                result['noDeclarationNoWrite'] is True and not self.write_intent and
                self.context.intent_count==0 and not self.context.touched and
                not self.row['actions'] and self.clients is None,
                'proved undeclared context without any owned write/client intent')
            require(result['configRows']==self.original[0]['configs'] and
                result['original']==self.original[1]['volatile']==self.owner.original[1]['volatile'],
                'undeclared full original config/volatile native epoch')
            self.row.update(guestCleanupClosed=True,noDeclarationNoWrite=True)
        else:
            require(set(result)=={'original','before','after','intentTime','configRows'},
                'complete staged restoration context')
            require(result['original']==self.owner.original[1]['volatile'],'same original host/staged volatile authority')
            self.volatile_context=restored_epoch(self.owner.original[1]['volatile'],result['before'],result['after'],
                ('rig241_lan','r241101','r241102'),intent_time=result['intentTime'])
            self.row.update(guestCleanupClosed=True,volatileContext=copy.deepcopy(self.volatile_context))
        self.owner.vm.save()
        require(self.guest_devices()==self.guest_original,'both exact original native guest NIC flag states')
        self.owner.ready('functional-idle-ready',0,build=self.owner.legacy)
        census,state=self.owner.snapshot('functional-idle-restored',config_restored=True,packages_changed=True)
        expected=copy.deepcopy(self.original)
        if self.volatile_context is not None:expected[1]['volatile']=self.volatile_context['after']
        phase_equal(expected,census,state,previous=self.original[1],config_restored=True,packages_changed=False)
        self.owner.correspondence('functional-installed241-closing',self.owner.legacy,census)
        require(all(self.owner.row['functional-installed241-closing'][k]==self.installed[k] for k in
            ('installedDB','payload','translationFiles','foreignRecordHashes')),
            'same full installed genuine241 package/native epoch across functional window')
        self.owner.metadata('functional-restore-kit-closing');self.guard()
        self.row.update(restored=True,zeroLoadRestored=True,sourceUnchanged=True);self.owner.vm.save()
