"""Read-only, exact-build ubusd client transmit-queue sampling.

The retained native probe is an input, never built or installed by this module.
Its two matching AVL scans are not an atomic snapshot or a continuous maximum.
"""
import hashlib
import json
import os
import pathlib
import re
import shlex
import time
from decimal import Decimal

from decision_session import bounded_command, timed_command
from host_underlay import decode, host_identity, path_no_links, read_file
from lab_resume import upgrade_argv, expected_upgrade_argv
from measurement_quality import process_identity
from rig_runner import source_hashes, verify_target_lock
from rig_cases import upgrade_profile_root
from vm_boot import reference_argv, regular_file

PROBE_SHA256 = '84b94c57687f42cbd0f1de5ed265497315101ced8c70b79448abd4b73c040330'
PROBE_SOURCE_SHA256 = '8c285d12a040141277743eb9d3ca3be5ec58db26c5284d90c96a4f177331ea34'
UBUSD_SHA256 = '9f81168df31477b241dc47273fc9ebed8dad0e0cbe36fa76c28faa00987499a0'
PROBE_BYTES = 24088
MAX_RAW = 8 << 20
MAX_LINE = 4 << 20
MAX_CLIENTS = 32768
MAX_TXQ = 1048576
KERNEL = '6.12.94'
LAYOUT = dict(clientSize=256, treeSize=48, treeCountOffset=24, clientListOffset=0,
    clientIdOffset=56, clientFdOffset=72, txqOffset=184, txqLenOffset=208,
    clientsSymbolOffset=37792)
MEMORY_METHOD = 'pread on read-only /proc/PID/mem'
SAMPLE_KEYS = {'sample','atMonotonic','readMs','stable','clients','queues',
    'queuedClients','totalTxqBytes','maxTxqBytes'}
FOOTER_KEYS = {'complete','samples','stableSamples','maxReadMs','intervalMs',
    'pid','startTicks','memoryMethod'}


def integer(value, minimum, maximum, what):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError('queue '+what+' integer/range unread')
    return value


def limits(samples=30, interval_ms=100):
    integer(samples, 1, 100, 'samples')
    integer(interval_ms, 10, 1000, 'intervalMs')
    if (samples-1)*interval_ms >= 10000:
        raise ValueError('queue scheduled span must leave final read within 10 seconds')
    return samples, interval_ms


def target(profile):
    expected = {'scale': ('bm-scale-s500',2222,'bm-rig'),
        'upgrade': ('bm-upgrade-acceptance',2223,'bm-upgrade-acceptance')}.get(profile.get('role'))
    root = pathlib.Path(profile.get('rigRoot',''))
    if (expected is None or profile.get('name') != expected[0] or profile.get('host') != '127.0.0.1'
            or type(profile.get('port')) is not int or profile['port'] != expected[1]
            or not root.is_absolute() or root == root.parent or '..' in root.parts
            or (profile.get('role') == 'scale' and root.name != expected[2])):
        raise ValueError('queue requires exact named isolated scale2222 or upgrade2223 profile')
    if profile['role'] == 'upgrade': upgrade_profile_root(profile)
    return expected[0]


def probe_input(path):
    body, pin = read_file(path, PROBE_BYTES)
    if pin['sha256'] != PROBE_SHA256 or pin['bytes'] != PROBE_BYTES:
        raise ValueError('queue requires the retained exact read-only probe binary')
    return body, pin


def decimal_ns(value, scale, what):
    # Parse JSON decimal text directly; do not round a double or a uint64 epoch.
    if type(value) is not Decimal or not value.is_finite() or value < 0 or value > Decimal('1000000000000'):
        raise ValueError('queue '+what+' decimal unread')
    scaled=value*scale
    if scaled != scaled.to_integral_value():
        raise ValueError('queue '+what+' precision unread')
    return int(scaled)


def analyze(raw, *, samples, interval_ms, pid, start_ticks):
    """Strict helper stdout parser. A failed sample invalidates the whole window."""
    limits(samples,interval_ms)
    integer(pid,1,4194304,'pid');integer(start_ticks,1,2**64-1,'startTicks')
    if type(raw) is not bytes or not raw or len(raw)>MAX_RAW or not raw.endswith(b'\n'):
        raise ValueError('queue raw empty/capped/truncated')
    lines=raw.splitlines()
    if len(lines)!=samples+1 or any(not line or len(line)>MAX_LINE for line in lines):
        raise ValueError('queue raw record count/size differs')
    def unique(items):
        result={}
        for key,value in items:
            if key in result:raise ValueError('queue duplicate JSON key')
            result[key]=value
        return result
    def invalid(_):raise ValueError('queue nonfinite JSON')
    try:
        rows=[json.loads(line,object_pairs_hook=unique,parse_float=Decimal,parse_constant=invalid) for line in lines]
    except (UnicodeError,RecursionError,json.JSONDecodeError) as error:
        raise ValueError('queue malformed JSON') from error
    footer=rows[-1]
    if (type(footer) is not dict or set(footer)!=FOOTER_KEYS or footer['complete'] is not True
            or footer['memoryMethod']!=MEMORY_METHOD):
        raise ValueError('queue footer incomplete or unsupported memory method')
    for key,expected in (('samples',samples),('stableSamples',samples),('intervalMs',interval_ms),('pid',pid),('startTicks',start_ticks)):
        integer(footer[key],1,2**64-1,'footer '+key)
        if footer[key]!=expected:raise ValueError('queue footer '+key+' differs')
    maximum_read=decimal_ns(footer['maxReadMs'],1000000,'maxReadMs')
    previous=None; previous_cost=0; maximum=0; sample_rows=[]; max_cost=0
    for index,row in enumerate(rows[:-1]):
        if type(row) is not dict or set(row)!=SAMPLE_KEYS or row['stable'] is not True:
            raise ValueError('queue unstable or malformed sample')
        if integer(row['sample'],0,samples-1,'sample')!=index:
            raise ValueError('queue sample sequence differs')
        stamp=decimal_ns(row['atMonotonic'],1000000000,'atMonotonic')
        cost=decimal_ns(row['readMs'],1000000,'readMs')
        if stamp<=0 or cost>10000000000 or (previous is not None and stamp<=previous):
            raise ValueError('queue sample clock/read bound differs')
        if previous is not None and stamp-previous>10000000000:
            raise ValueError('queue sample scheduling bound differs')
        if previous is not None and stamp-previous+2<max(interval_ms*1000000,previous_cost):
            raise ValueError('queue sample interval/read clock differs')
        previous=stamp;previous_cost=cost;max_cost=max(max_cost,cost)
        clients=integer(row['clients'],0,MAX_CLIENTS,'clients')
        queued=integer(row['queuedClients'],0,clients,'queuedClients')
        total=integer(row['totalTxqBytes'],0,MAX_CLIENTS*MAX_TXQ,'totalTxqBytes')
        largest=integer(row['maxTxqBytes'],0,MAX_TXQ,'maxTxqBytes')
        queues=row['queues']
        if type(queues) is not list or len(queues)!=queued:
            raise ValueError('queue client record count differs')
        ids=set();fds=set();actual=0;biggest=0
        for queue in queues:
            if type(queue) is not dict or set(queue)!={'clientId','fd','txqBytes','txqOffset'}:
                raise ValueError('queue client record malformed')
            client=integer(queue['clientId'],0,2**32-1,'clientId')
            fd=integer(queue['fd'],0,1048576,'fd')
            count=integer(queue['txqBytes'],1,MAX_TXQ,'txqBytes')
            integer(queue['txqOffset'],0,2**32-1,'txqOffset')
            if client in ids or fd in fds:raise ValueError('queue duplicate client ID/FD')
            ids.add(client);fds.add(fd);actual+=count;biggest=max(biggest,count)
        if actual!=total or biggest!=largest:
            raise ValueError('queue total/max byte count differs')
        maximum=max(maximum,total)
        sample_rows.append(dict(sample=index,atMonotonicNs=str(stamp),readNs=cost,clients=clients,
            queuedClients=queued,totalTxqBytes=total,maxTxqBytes=largest,queues=queues))
    if max_cost!=maximum_read:raise ValueError('queue footer maximum read cost differs')
    actual_ns=int(sample_rows[-1]['atMonotonicNs'])-int(sample_rows[0]['atMonotonicNs'])+sample_rows[-1]['readNs']
    if actual_ns>10000000000:raise ValueError('queue actual capture including final read exceeds 10 seconds')
    return dict(collectionComplete=True,measurementComplete=True,measurementScope='sampled-ubusd-all-client-txq-bytes',
        acceptance=False,globalNotifyAccepted=False,current500Wan1000LanAccepted=False,
        metric=dict(name='sampledAllClientTxqBytes',unit='bytes',endpoint='ubusd:all-clients:txq_len',
            aggregation='sum per matching two-scan sample',maximumObservedBytes=maximum,
            continuousPeak=False,atomicSnapshot=False),samples=sample_rows,intervalMs=interval_ms,
        maxReadNs=maximum_read,actualCaptureNs=actual_ns,pid=pid,startTicks=str(start_ticks),memoryMethod=MEMORY_METHOD,
        kernelQueues=dict(state='unread',unit=None,value=None),deliveryDrop=None,
        raw=dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest()),
        limitations=['Two equal scans are a consistency check, not atomicity.',
            'Queues can fill and drain between samples; maximumObservedBytes is not a continuous peak.',
            'Helper read cost affects scheduling; actual timestamps and read costs are retained.',
            'Kernel socket queues and source-to-recipient delivery joins are not measured.'])


# Fixed stdin collector; emits only identities, metadata and hashes.
CENSUS = r'''
import * as fs from 'fs';
function diecheck(ok,why){if(!ok)die('queue census '+why);}
function same(a,b){return sprintf('%J',a)==sprintf('%J',b);}
function text(path,cap){let s=fs.readfile(path,cap+1);diecheck(type(s)=='string'&&length(s)<=cap,'read '+path);return s;}
function stamp(s){return s?{type:s.type,dev:s.dev,inode:s.inode,uid:s.uid,gid:s.gid,mode:s.mode,nlink:s.nlink,size:s.size,mtime:s.mtime,ctime:s.ctime}:null;}
function hash(path){let f=fs.popen('/usr/bin/sha256sum '+path,'r');diecheck(f,'hash open');let s=f.read(512),extra=f.read(1),rc=f.close();let m=match(s||'',/^([a-f0-9]{64})  /);diecheck(!extra&&rc===0&&m,'hash '+path);return m[1];}
function pin(path){let before=stamp(fs.lstat(path));diecheck(before&&before.type=='file'&&before.uid===0&&before.nlink===1&&before.size<=16777216,'regular '+path);let sha=hash(path);diecheck(same(before,stamp(fs.lstat(path)))&&sha==hash(path),'changed '+path);return {path:path,sha256:sha,identity:before};}
let boot=trim(text('/proc/sys/kernel/random/boot_id',128)),host=trim(text('/proc/sys/kernel/hostname',128));
diecheck(host==ARGV[0]&&match(boot,/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/),'guest identity');
let f=fs.popen('/bin/uname -m','r'),arch=f?f.read(32):null,extra=f?f.read(1):null,rc=f?f.close():-1;
diecheck(!extra&&rc===0&&trim(arch||'')=='x86_64','architecture');
let kernel=trim(text('/proc/sys/kernel/osrelease',128));diecheck(kernel=='6.12.94','kernel');
f=fs.popen('/bin/busybox pidof ubusd','r');let p=f?trim(f.read(128)||''):null;extra=f?f.read(1):null;rc=f?f.close():-1;
diecheck(!extra&&rc===0&&p&&match(p,/^[1-9][0-9]{0,6}$/)&&int(p)<=4194304,'ubusd PID source');
let base='/proc/'+p,stat=text(base+'/stat',8192),cut=rindex(stat,') ');diecheck(cut>=0,'stat');
let ticks=split(substr(stat,cut+2),' ')[19],uids=match(text(base+'/status',8192),/\nUid:[ \t]+81[ \t]+81[ \t]+81[ \t]+81\n/);
diecheck(match(ticks||'',/^[1-9][0-9]{0,19}$/)&&uids&&fs.readlink(base+'/exe')=='/sbin/ubusd','ubusd identity');
let argv=hash(base+'/cmdline'),binary=pin('/sbin/ubusd');diecheck(binary.sha256==ARGV[1],'exact ubusd binary');
let configs=[],dir='/etc/config',names=fs.lsdir(dir),before=stamp(fs.lstat(dir));
diecheck(before&&before.type=='directory'&&before.uid===0&&type(names)=='array'&&length(names)<=256,'config directory');
for(let name in sort(names)){diecheck(match(name,/^[A-Za-z0-9_.-]{1,128}$/)&&!(name in ['.','..']),'config name');push(configs,pin(dir+'/'+name));}
diecheck(same(names,sort(fs.lsdir(dir)))&&same(before,stamp(fs.lstat(dir))),'config directory drift');
let firmware=[];for(let path in ['/sbin/netifd','/usr/bin/ucode','/usr/lib/ucode/fs.so','/usr/lib/ucode/ubus.so','/lib/apk/db/installed'])push(firmware,pin(path));
let last=text(base+'/stat',8192),end=rindex(last,') ');
diecheck(end>=0&&split(substr(last,end+2),' ')[19]==ticks&&same(uids,match(text(base+'/status',8192),/\nUid:[ \t]+81[ \t]+81[ \t]+81[ \t]+81\n/))&&fs.readlink(base+'/exe')=='/sbin/ubusd'&&hash(base+'/cmdline')==argv&&same(binary,pin('/sbin/ubusd')),'closing ubusd identity');
diecheck(boot==trim(text('/proc/sys/kernel/random/boot_id',128))&&host==trim(text('/proc/sys/kernel/hostname',128)),'closing guest identity');
printf('%J\n',{schema:1,bootId:boot,hostname:host,kernel:kernel,architecture:trim(arch),ubusd:{pid:int(p),startTicks:ticks,exe:'/sbin/ubusd',uids:[81,81,81,81],argvSha256:argv,binary:binary},configs:configs,firmware:firmware});
'''


def census_value(raw, hostname):
    value=decode(raw)
    if (type(value) is not dict or set(value)!={'schema','bootId','hostname','kernel','architecture','ubusd','configs','firmware'}
            or value['schema']!=1 or type(value['schema']) is not int or value['hostname']!=hostname
            or value['kernel']!=KERNEL or value['architecture']!='x86_64'
            or re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',value['bootId'] or '') is None):
        raise ValueError('queue guest census identity/schema differs')
    daemon=value['ubusd']
    if (type(daemon) is not dict or set(daemon)!={'pid','startTicks','exe','uids','argvSha256','binary'}
            or daemon['exe']!='/sbin/ubusd' or re.fullmatch('[a-f0-9]{64}',daemon['argvSha256'] or '') is None
            or type(daemon['uids']) is not list or daemon['uids']!=[81,81,81,81] or any(type(uid) is not int for uid in daemon['uids'])
            or type(daemon['startTicks']) is not str or re.fullmatch('[1-9][0-9]{0,19}',daemon['startTicks']) is None):
        raise ValueError('queue ubusd epoch unread')
    integer(daemon['pid'],1,4194304,'census PID');integer(int(daemon['startTicks']),1,2**64-1,'census startTicks')
    if (type(value['configs']) is not list or not 1<=len(value['configs'])<=256
            or type(value['firmware']) is not list or len(value['firmware'])!=5):
        raise ValueError('queue census file lists malformed')
    paths=set()
    for row in [daemon['binary'],*value['configs'],*value['firmware']]:
        if (type(row) is not dict or set(row)!={'path','sha256','identity'} or type(row['path']) is not str
                or re.fullmatch(r'/[A-Za-z0-9_./-]+',row['path']) is None or '..' in row['path'].split('/')
                or row['path'] in paths or re.fullmatch('[a-f0-9]{64}',row['sha256'] or '') is None
                or type(row['identity']) is not dict or row['identity'].get('type')!='file'
                or row['identity'].get('uid')!=0 or row['identity'].get('nlink')!=1):
            raise ValueError('queue census file pin malformed')
        paths.add(row['path'])
        stamp=row['identity']
        if (set(stamp)!={'type','dev','inode','uid','gid','mode','nlink','size','mtime','ctime'}
                or type(stamp['dev']) is not dict or set(stamp['dev'])!={'major','minor'}
                or any(type(stamp['dev'][key]) is not int or stamp['dev'][key]<0 for key in ('major','minor'))
                or any(type(stamp[key]) is not int or stamp[key]<0 for key in ('inode','uid','gid','mode','nlink','size','mtime','ctime'))
                or stamp['inode']<1 or stamp['mode']>4095 or stamp['size']>16<<20):
            raise ValueError('queue census file identity malformed')
    if (daemon['binary']['path']!='/sbin/ubusd' or daemon['binary']['sha256']!=UBUSD_SHA256
            or type(value['configs']) is not list or not 1<=len(value['configs'])<=256
            or any(not row['path'].startswith('/etc/config/') for row in value['configs'])
            or {row['path'] for row in value['firmware']}!={'/sbin/netifd','/usr/bin/ucode','/usr/lib/ucode/fs.so','/usr/lib/ucode/ubus.so','/lib/apk/db/installed'}):
        raise ValueError('queue census exact binary/config/firmware set differs')
    return value


def qemu_epoch(profile):
    root=path_no_links(pathlib.Path(profile['rigRoot']))
    pidfile=root/'work/qemu.pid';body,pin=read_file(pidfile,32)
    if re.fullmatch(rb'[1-9][0-9]*\n?',body) is None:raise ValueError('queue QEMU PID source unread')
    pid=int(body);proc=pathlib.Path('/proc')/str(pid)
    stat_before=(proc/'stat').read_text();exe=(proc/'exe').resolve(strict=True)
    argv=(proc/'cmdline').read_bytes().rstrip(b'\0').decode().split('\0')
    expected=reference_argv(root) if profile['role']=='scale' else expected_upgrade_argv(profile)
    uid=re.search(r'^Uid:\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)$',(proc/'status').read_text(),re.M)
    if (exe.name!='qemu-system-x86_64' or argv not in (expected,[str(exe),*expected[1:]])
            or uid is None or any(int(n)!=os.getuid() for n in uid.groups())
            or process_identity(dict(path=str(pid),stat=stat_before))!=process_identity(dict(path=str(pid),stat=(proc/'stat').read_text()))):
        raise ValueError('queue exact QEMU identity/argv/owner differs')
    return dict(pid=pid,startTicks=process_identity(dict(path=str(pid),stat=stat_before))[1],argv=argv,
        pidFile=pin,executable=read_file(exe,64<<20)[1],imageIdentity=regular_file(root/'work/openwrt.img'))


class QueueWindow:
    """Same-process leased, bounded collector with owned temporary helper only."""
    def __init__(self, vm, lease, probe_path, *, samples=30, interval_ms=100):
        target(vm.profile);limits(samples,interval_ms)
        self.vm=vm;self.profile=dict(vm.profile);self.lease=lease;self.samples=samples;self.interval_ms=interval_ms
        self.probe,self.probe_pin=probe_input(probe_path)
        self.inputs={key:read_file(self.profile[key],1<<20)[1] for key in ('profilePath','identity','knownHosts')}
        self.tools=source_hashes();self.host=host_identity();self.qemu=qemu_epoch(self.profile)
        self.deadline=time.monotonic()+180;self.created=False;self.staged=None;self.before=None;self.directory=None
        self.prepare_attempted=False
        self.remote=vm.remote+'/queue-probe'
        if re.fullmatch(r'/tmp/bm-rig-transition-[0-9]+',vm.remote) is None:raise ValueError('queue owned temp path differs')
        self.row=dict(complete=False,collectionComplete=False,measurementComplete=False,globalNotifyAccepted=False,
            deliveryDrop=None,probe=self.probe_pin,probeSourceSha256=PROBE_SOURCE_SHA256,
            exactUbusdSha256=UBUSD_SHA256,layout=LAYOUT,samplesRequested=samples,intervalMs=interval_ms,
            commands=[],cleanup=dict(complete=False),sourceInputsUnchanged=False)
        vm.report['queueMeasurement']=self.row;vm.save()

    def guard(self):
        verify_target_lock(self.profile,self.lease)
        if self.vm.profile!=self.profile or source_hashes()!=self.tools:
            raise ValueError('queue leased profile/tool source drift')
        if (probe_input(self.probe_pin['path'])[1]!=self.probe_pin
                or any(read_file(self.profile[key],1<<20)[1]!=pin for key,pin in self.inputs.items())):
            raise ValueError('queue local input drift')
        if host_identity()!=self.host or qemu_epoch(self.profile)!=self.qemu:
            raise ValueError('queue host/QEMU epoch drift')
        self.vm.ownership()

    def command(self,label,argv,data=b'',cap=131072,seconds=25):
        if type(data) is not bytes or len(data)>65536:raise ValueError('queue fixed stdin byte bound')
        self.guard();remaining=self.deadline-time.monotonic()
        if remaining<=0:raise TimeoutError('queue outer deadline')
        record=dict(label=label,inputBytes=len(data),inputSha256=hashlib.sha256(data).hexdigest())
        self.row['commands'].append(record);self.vm.save()
        command='ulimit -t 20 && ulimit -v 65536 && ulimit -f 32768 && exec '+timed_command(argv,int(seconds*1000))
        result=bounded_command(self.vm.ssh+[command],timeout=min(seconds+3,remaining),stdout_cap=cap,stderr_cap=16384,
            input_bytes=data,record=record,on_record=lambda row:self.vm.save(),out_dir=self.vm.out,label=label)
        if label=='queue-prepare':self.created=True
        self.guard()
        if (result['stderr']!=b'bm-decision-command rc=0\n' or record.get('remoteSystemReturns')!=[0]
                or record.get('remoteDescendantsUnknown') is not False
                or record.get('cleanup',{}).get('stopped') is not True
                or any(record.get(name,{}).get('truncated') is not False for name in ('stdout','stderr'))):
            raise ValueError('queue command status/output/cleanup incomplete')
        return result['stdout']

    def census(self,label):
        value=census_value(self.command(label,['/usr/bin/ucode','--','-',self.vm.hostname,UBUSD_SHA256],CENSUS.encode()),self.vm.hostname)
        if self.before is not None and value!=self.before:raise ValueError('queue guest boot/PID/source/config/firmware drift')
        return value

    def metadata(self,label):
        # ucode lstat protocol avoids dependence on BusyBox stat build flags.
        source=r'''import * as fs from 'fs';
let dir=ARGV[0],file=dir+'/queue-probe',d=fs.lstat(dir),s=fs.lstat(file),names=fs.lsdir(dir);
if(!d||d.type!='directory'||d.uid!==0||d.mode!==448||!s||s.type!='file'||s.uid!==0||s.nlink!==1||s.mode!==448||s.size!==24088||type(names)!='array'||length(names)!=1||names[0]!='queue-probe')die('queue helper ownership');
let f=fs.popen('/usr/bin/sha256sum '+file,'r'),line=f?f.read(512):null,extra=f?f.read(1):null,rc=f?f.close():-1;
if(extra||rc!==0||!line||substr(line,0,64)!=ARGV[1])die('queue helper checksum');
function stamp(v){return {type:v.type,dev:v.dev,inode:v.inode,uid:v.uid,gid:v.gid,mode:v.mode,nlink:v.nlink,size:v.size,mtime:v.mtime,ctime:v.ctime};}
let result={directory:stamp(d),file:stamp(s),sha256:ARGV[1]};
if(sprintf('%J',stamp(fs.lstat(dir)))!=sprintf('%J',result.directory)||sprintf('%J',stamp(fs.lstat(file)))!=sprintf('%J',result.file))die('queue helper changed');printf('%J\n',result);
'''
        value=decode(self.command(label,['/usr/bin/ucode','--','-',self.vm.remote,PROBE_SHA256],source.encode()))
        if type(value) is not dict or set(value)!={'directory','file','sha256'} or value['sha256']!=PROBE_SHA256:
            raise ValueError('queue helper metadata unread')
        if (self.directory is not None and {key:value['directory'].get(key) for key in self.directory}!=self.directory):
            raise ValueError('queue staged directory ownership drift')
        if self.staged is not None and value!=self.staged:raise ValueError('queue helper metadata/ownership drift')
        return value

    def empty_directory(self,label):
        source=r'''import * as fs from 'fs';let p=ARGV[0],s=fs.lstat(p),names=fs.lsdir(p);
if(!s||s.type!='directory'||s.uid!==0||s.mode!==448||type(names)!='array'||length(names))die('queue empty owner directory');
printf('%J\n',{dev:s.dev,inode:s.inode,uid:s.uid,gid:s.gid,mode:s.mode});'''
        row=decode(self.command(label,['/usr/bin/ucode','--','-',self.vm.remote],source.encode()))
        if type(row) is not dict or set(row)!={'dev','inode','uid','gid','mode'} or row['uid']!=0 or row['mode']!=448:
            raise ValueError('queue empty directory ownership unread')
        if self.directory is not None and row!=self.directory:raise ValueError('queue empty directory ownership drift')
        return row

    def remove_owned(self):
        # Compare pins and unlink in the same fixed guest supervisor invocation.
        source=r'''import * as fs from 'fs';let dir=ARGV[0],file=dir+'/queue-probe',expected=json(ARGV[1]);
function stamp(v){return v?{type:v.type,dev:v.dev,inode:v.inode,uid:v.uid,gid:v.gid,mode:v.mode,nlink:v.nlink,size:v.size,mtime:v.mtime,ctime:v.ctime}:null;}
function same(a,b){return sprintf('%J',a)==sprintf('%J',b);}
let d=stamp(fs.lstat(dir)),s=stamp(fs.lstat(file)),names=fs.lsdir(dir);
if(!same(d,expected.directory)||!same(s,expected.file)||type(names)!='array'||length(names)!=1||names[0]!='queue-probe')die('queue cleanup ownership drift');
let f=fs.popen('/usr/bin/sha256sum '+file,'r'),line=f?f.read(512):null,extra=f?f.read(1):null,rc=f?f.close():-1;
if(extra||rc!==0||!line||substr(line,0,64)!=expected.sha256||!same(d,stamp(fs.lstat(dir)))||!same(s,stamp(fs.lstat(file))))die('queue cleanup pin drift');
if(!fs.unlink(file)||!fs.rmdir(dir)||fs.lstat(dir))die('queue cleanup incomplete');print('removed\n');'''
        raw=self.command('queue-cleanup',['/usr/bin/ucode','--','-',self.vm.remote,json.dumps(self.staged,separators=(',',':'))],source.encode())
        if raw!=b'removed\n':raise ValueError('queue cleanup receipt unread')

    def collect(self):
        self.before=self.census('queue-before');self.row['guestBefore']=self.before
        # The preexisting prefix is refused; mkdir never follows/reuses it.
        self.prepare_attempted=True
        self.command('queue-prepare',['/bin/sh','-c','set -eu; umask 077; mkdir '+self.vm.remote])
        self.created=True
        self.directory=self.empty_directory('queue-empty-owner')
        self.command('queue-stage',['/bin/sh','-c','set -eu; umask 077; test -d '+self.vm.remote+'; test ! -e '+self.remote+'; cat > '+self.remote+'; chmod 700 '+self.remote],self.probe)
        self.staged=self.metadata('queue-staged');self.row['stagedIdentity']=self.staged
        layout=decode(self.command('queue-layout',[self.remote,'--layout']))
        if type(layout) is not dict or layout!=LAYOUT or any(type(n) is not int for n in layout.values()):
            raise ValueError('queue exact helper layout differs')
        self.census('queue-pre-capture');self.metadata('queue-pre-capture-helper')
        daemon=self.before['ubusd']
        raw=self.command('queue-samples',[self.remote,str(daemon['pid']),str(self.samples),str(self.interval_ms)],cap=MAX_RAW,seconds=25)
        proof=analyze(raw,samples=self.samples,interval_ms=self.interval_ms,pid=daemon['pid'],start_ticks=int(daemon['startTicks']))
        self.metadata('queue-post-capture-helper');self.row['guestAfter']=self.census('queue-after')
        self.row.update(proof);self.vm.save()
        return self.row

    def close(self):
        failures=[]
        if self.prepare_attempted and not self.created:
            failures.append('queue prepare completion unread; no unverified directory removed')
        if self.created:
            try:
                # A missing/replaced/extra helper is a refusal, never rm -rf.
                if self.staged is None:
                    self.empty_directory('queue-cleanup-empty-owner')
                    self.command('queue-cleanup-empty',['/bin/sh','-c','rmdir '+self.vm.remote])
                else:
                    self.metadata('queue-cleanup-helper')
                    self.remove_owned()
                self.command('queue-cleanup-absent',['/bin/sh','-c','test ! -e '+self.vm.remote+' && test ! -L '+self.vm.remote])
                self.row['guestClosing']=self.census('queue-closing')
            except (Exception,KeyboardInterrupt) as error:failures.append(type(error).__name__+': '+str(error))
        try:self.guard();self.row['sourceInputsUnchanged']=True
        except (Exception,KeyboardInterrupt) as error:failures.append(type(error).__name__+': '+str(error))
        self.row['cleanup']=dict(complete=not failures,errors=failures,temporaryDirectory=self.vm.remote,
            directoryOwnershipVerified=self.directory is not None,helperOwnershipVerified=self.staged is not None,
            temporaryState='retained-or-unread' if failures and self.prepare_attempted else 'closed')
        self.row['complete']=(self.row['collectionComplete'] and self.row['sourceInputsUnchanged'] and not failures)
        if not self.row['complete']:self.row['measurementComplete']=False
        self.vm.save()
        if failures:raise ValueError('queue cleanup/closing failed: '+'; '.join(failures))
