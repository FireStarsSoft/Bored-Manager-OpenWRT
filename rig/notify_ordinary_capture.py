"""Finite ordinary observer/source composition under the existing owner's lease.

Discovery is read-only. Source capture is temporary diagnostic ptrace. Clean
local composition never grants source completeness, peer identity or delivery.
"""
import json
import re

import notify_ordinary_actor as actor
import notify_source_capture as source
from host_underlay import decode, read_file
from wire_producer import CaptureBudget, Limits


# A bounded initial projection selects a candidate only. The existing complete
# source census then verifies actual map_files backing bytes and FD identity.
DISCOVERY = r'''
import * as fs from 'fs';
function check(ok,why){if(!ok)die('ordinary endpoint '+why);}
function text(p,n){let s=fs.readfile(p,n+1);check(type(s)=='string'&&length(s)<=n,'read '+p);return s;}
function hash(p){let f=fs.popen('/usr/bin/sha256sum '+p,'r'),s=f?f.read(512):null,e=f?f.read(1):null,rc=f?f.close():-1,m=match(s||'',/^([a-f0-9]{64})  /);check(!e&&rc===0&&m,'hash '+p);return m[1];}
check(length(ARGV)==1&&match(ARGV[0],/^[1-9][0-9]{0,6}$/)&&int(ARGV[0])<=4194304,'PID');
let p='/proc/'+ARGV[0],host=trim(text('/proc/sys/kernel/hostname',128)),boot=trim(text('/proc/sys/kernel/random/boot_id',128));
check(host in ['bm-upgrade-acceptance','bm-scale-s500'],'hostname');
let stat=text(p+'/stat',8192),cut=rindex(stat,') ');check(cut>=0,'stat');let ticks=split(substr(stat,cut+2),' ')[19];
let exe=fs.readlink(p+'/exe'),sha=hash(p+'/exe'),status=text(p+'/status',8192),tasks=sort(fs.lsdir(p+'/task')||[]);
check(exe=='/sbin/netifd'&&match(status,/\nUid:[ \t]+0[ \t]+0[ \t]+0[ \t]+0\n/)&&match(status,/\nTracerPid:[ \t]+0\n/)&&sprintf('%J',tasks)==sprintf('%J',[ARGV[0]]),'process');
let names=sort(fs.lsdir(p+'/fd')||[]);check(length(names)>0&&length(names)<=1024,'FD count');let fds=[];
for(let n in names){check(match(n,/^(0|[1-9][0-9]{0,6})$/)&&int(n)<=1048576,'FD number');let link=fs.readlink(p+'/fd/'+n);check(type(link)=='string'&&length(link)<=4096,'FD link');push(fds,{fd:int(n),link:link});}
let maps=text(p+'/maps',131072),unix=text(p+'/net/unix',262144);
let last=text(p+'/stat',8192),end=rindex(last,') '),lastStatus=text(p+'/status',8192);check(end>=0&&split(substr(last,end+2),' ')[19]==ticks&&exe==fs.readlink(p+'/exe')&&sha==hash(p+'/exe')&&match(lastStatus,/\nUid:[ \t]+0[ \t]+0[ \t]+0[ \t]+0\n/)&&match(lastStatus,/\nTracerPid:[ \t]+0\n/),'process drift');
check(sprintf('%J',names)==sprintf('%J',sort(fs.lsdir(p+'/fd')||[]))&&sprintf('%J',tasks)==sprintf('%J',sort(fs.lsdir(p+'/task')||[]))&&maps==text(p+'/maps',131072),'inventory drift');
for(let row in fds)check(row.link==fs.readlink(p+'/fd/'+row.fd),'FD changed');
check(boot==trim(text('/proc/sys/kernel/random/boot_id',128))&&host==trim(text('/proc/sys/kernel/hostname',128)),'boot drift');
printf('%J\n',{schema:1,hostname:host,bootId:boot,pid:int(ARGV[0]),startTicks:ticks,exe:exe,exeSha256:sha,tasks:tasks,fds:fds,maps:maps,unix:unix,mono:clock(true)});
'''


def discovery_value(raw, epoch, *, target_context=actor.IDLE_TARGET):
    source.require(type(raw) is bytes and len(raw)<=524288,'discovery encoded cap')
    value=decode(raw)
    keys={'schema','hostname','bootId','pid','startTicks','exe','exeSha256','tasks','fds','maps','unix','mono'}
    source.require(type(value) is dict and set(value)==keys and type(value['schema']) is int and value['schema']==1,'discovery schema')
    source.integer(value['pid'],1,4194304)
    source.require(value['hostname']==target_context.name and value['exe']=='/sbin/netifd' and
        (value['bootId'],value['pid'],value['startTicks'],value['exeSha256'])==epoch and value['tasks']==[str(epoch[1])],'discovery owner epoch')
    source.mono(value['mono'])
    source.require(type(value['fds']) is list and 1<=len(value['fds'])<=1024,'discovery FD count')
    links={}
    for row in value['fds']:
        source.require(type(row) is dict and set(row)=={'fd','link'},'discovery FD schema')
        fd=source.integer(row['fd'],0,1048576)
        source.require(fd not in links and type(row['link']) is str and len(row['link'].encode())<=4096 and '\0' not in row['link'],'discovery FD link')
        links[fd]=row['link']
    source.require(type(value['maps']) is str and len(value['maps'].encode())<=131072 and type(value['unix']) is str and len(value['unix'].encode())<=262144,'discovery proc caps')
    libraries=set()
    for line in value['maps'].splitlines():
        if 'libubus' not in line:continue
        hit=re.fullmatch(r'[a-f0-9]+-[a-f0-9]+ [rwxps-]{4} [a-f0-9]+ [a-f0-9]+:[a-f0-9]+ [0-9]+ +(/(?:lib|usr/lib)/libubus[A-Za-z0-9_.-]*\.so[A-Za-z0-9_.-]*)',line)
        source.require(hit is not None,'ambiguous mapped libubus pathname')
        libraries.add(hit[1])
    source.require(len(libraries)==1,'exactly one mapped libubus path required')
    unix={}
    lines=value['unix'].splitlines()
    source.require(lines and lines[0].split()==['Num','RefCount','Protocol','Flags','Type','St','Inode','Path'],'UNIX table header')
    for line in lines[1:]:
        fields=line.split()
        source.require(len(fields) in (7,8) and re.fullmatch('[a-fA-F0-9]+:',fields[0]) and
            all(re.fullmatch('[a-fA-F0-9]+',word) for word in fields[1:6]) and re.fullmatch('[1-9][0-9]*',fields[6]),'UNIX table row')
        source.require(fields[6] not in unix,'duplicate UNIX inode')
        unix[fields[6]]=fields
    candidates=[]
    for fd,link in links.items():
        hit=re.fullmatch(r'socket:\[([1-9][0-9]*)\]',link)
        if hit and hit[1] in unix:
            row=unix[hit[1]]
            if row[4]=='0001' and row[5]=='03':candidates.append((fd,hit[1]))
    source.require(len(candidates)==1,'exactly one connected AF_UNIX stream FD required')
    return value,dict(pid=epoch[1],fd=candidates[0][0],socketInode=candidates[0][1],libubus_path=libraries.pop(),peerSocketQualified=False)


def discover(owner):
    owner.guard();epoch=source.owner_source_epoch(owner)
    raw=owner.command('source-endpoint-discovery',['/usr/bin/ucode','--','-',str(epoch[1])],DISCOVERY.encode(),cap=524288,seconds=25)
    owner.guard();source.require(source.owner_source_epoch(owner)==epoch,'owner epoch drift during discovery')
    value,endpoint=discovery_value(raw,epoch,target_context=actor.owner_target(owner))
    return value,endpoint


def intersection(observer,witness,requests):
    for row,seconds in ((observer,10),(witness,7)):
        source.require(type(row) is dict and row.get('complete') is True and row.get('clock')=='guest CLOCK_MONOTONIC' and type(row.get('seconds')) is int and row['seconds']==seconds,'composite closed leg/window')
        actor.digest(row.get('rawSha256'))
        start,end=actor.stamp(row.get('started')),actor.stamp(row.get('finished'))
        source.require(seconds<=end-start<=seconds+5,'composite actual leg bounds')
    began=max(observer['started'],witness['started'])
    ended=min(observer['finished'],observer['started']+10,witness['finished'],witness['started']+7)
    source.require(began<ended,'composite empty actual intersection')
    counts=observer.get('observedFixtureUpCounts')
    source.require(type(counts) is dict and set(counts)==set(actor.NAMES) and all(type(n) is int and n>0 for n in counts.values()),'composite positive observer cohort required')
    source.require(type(requests) is list and len(requests)==5,'composite five up RPC brackets required')
    previous=began
    for name,row in zip(actor.NAMES,requests):
        source.require(type(row) is dict and row.get('interface')==name and row.get('object')=='network.interface.'+name and row.get('method')=='up' and row.get('accepted') is True,'composite ordered up cohort')
        start,end=actor.stamp(row.get('started')),actor.stamp(row.get('finished'))
        source.require(previous<=start<=end<ended,'composite up outside actual intersection')
        previous=end
    return began,ended


class OrdinaryCapture:
    """One owner, two existing collectors; prepare before actor creation/up."""
    def __init__(self,owner,tracer_path,*,fork_diagnostic=False,selected_socket_ledger=False):
        source.require(type(fork_diagnostic) is bool,'typed ordinary fork diagnostic')
        self.fork_diagnostic=fork_diagnostic
        source.require(type(selected_socket_ledger) is bool and (not selected_socket_ledger or fork_diagnostic),'selected ordinary ledger requires fork profile')
        self.selected_socket_ledger=selected_socket_ledger
        source.require(getattr(owner,'collector',None) is None,'owner collector already assigned')
        self.owner=owner;self.tracer_path=tracer_path;self.observer=None;self.source=None
        self.prepared=False;self.attempted=False;self.arm_attempted=False;self.finished=False;self.closed=False
        self.row=dict(complete=False,collectionComplete=False,censored=True,acceptance=False,sourceComplete=False,deliveryDrop=None,globalBacklog=None,
            peerSocketQualified=False,globalNotifyAccepted=False,cleanup={'complete':False},errors=[],
            jointAcceptanceMaxBytes=8<<20,jointAcceptanceMaxRecords=8192,
            independentDeclaredChannelBytes=source.MAX_BYTES+(8<<20)+16384,
            physicalJoint8MiBCap=False)
        owner.collector=self # Register BEFORE any preparation can fail.
        actor.stamp_target(self.row,owner)
        owner.row['ordinaryCapture']=self.row
        self.row['module']=read_file(__file__,1<<20)[1]
        self.row['discoverySourceSha256']=source.sha(DISCOVERY.encode())
        if selected_socket_ledger:self.row.update(selectedSocketLedgerRequested=True,selectedSocketLedgerQualified=False)
        self.save()

    def save(self):
        try:self.owner.vm.save()
        except (Exception,KeyboardInterrupt) as error:
            self.row.update(complete=False,collectionComplete=False,censored=True,publicationError=str(error));self.owner.row['complete']=False
            if getattr(self.owner,'actor_report',None) is not None:self.owner.actor_report['complete']=False
            try:self.owner.vm.save()
            except (Exception,KeyboardInterrupt) as secondary:error.add_note('composite failed-publication retry: '+str(secondary))
            raise

    def prepare(self):
        source.require(not self.attempted and not self.closed,'composite prepare reused');self.attempted=True
        self.owner.guard()
        value,endpoint=discover(self.owner);self.row['discovery']=value;self.row['endpoint']=endpoint;self.save()
        self.source=source.SourceCapture(self.owner,self.tracer_path,pid=endpoint['pid'],fd=endpoint['fd'],libubus_path=endpoint['libubus_path'],
            **({'fork_diagnostic':True} if self.fork_diagnostic else {}),
            **({'selected_socket_ledger':True} if self.selected_socket_ledger else {}))
        self.source.prepare()
        source.require(self.source.before['socketInode']==endpoint['socketInode'],'discovered socket changed before preparation')
        from notify_ordinary_owner import OrdinaryCollector
        self.observer=OrdinaryCollector(self.owner)
        self.row.update(observer=self.observer.row,source=self.source.row)
        self.prepared=True;self.owner.guard();self.save()

    def arm(self):
        source.require(self.prepared and not self.arm_attempted and not self.closed,'composite unprepared/reused arm')
        self.arm_attempted=True;self.observer.arm();self.source.arm();self.observer.before_up();self.save()

    def before_up(self):
        source.require(self.arm_attempted and not self.closed,'composite not armed')
        self.observer.before_up();self.source.before_up();self.observer.before_up()

    def finish(self):
        if self.finished:
            source.require(self.row['complete'] is True,'composite previous failure');return self.row
        self.finished=True;failures=[]
        # Both finish paths run even after partial arm or the first leg fails.
        for name,leg in (('source',self.source),('observer',self.observer)):
            if leg is None:failures.append(name+' not prepared');continue
            try:self.row[name]=leg.finish()
            except (Exception,KeyboardInterrupt) as error:failures.append(name+': '+type(error).__name__+': '+str(error));self.row[name]=leg.row
        try:self.account_raw()
        except (Exception,KeyboardInterrupt) as error:failures.append('joint raw: '+str(error))
        try:
            phases=(getattr(self.owner,'actor_report',None) or {}).get('phases',[])
            ups=[p for p in phases if p.get('phase')=='up' and p.get('complete') is True]
            source.require(len(ups)==1,'composite actual up phase unread')
            began,ended=intersection(self.row['observer'],self.row['source'],ups[0].get('requests'))
            self.row.update(clock='guest CLOCK_MONOTONIC',started=self.row['observer']['started'],finished=self.row['observer']['finished'],seconds=10,
                recordingStarted=began,recordingFinished=ended,rawSha256=self.row['observer']['rawSha256'],collectorWindowCoveredUp=True)
        except (Exception,KeyboardInterrupt) as error:failures.append('intersection: '+str(error))
        self.row['errors'].extend(failures)
        self.row.update(complete=not failures,collectionComplete=not failures,censored=bool(failures))
        # Raw/process closure and semantic writer coverage are separate. Forks
        # remain retained/censored even when the new bounded capture is closed.
        self.row.update(sourceCandidateReplayComplete=self.row['source'].get('sourceCandidateReplayComplete',False),
            candidateReplayCensored=self.row['source'].get('candidateReplayCensored',True))
        if self.fork_diagnostic:
            self.row['forkDiagnostic']=self.row['source'].get('forkDiagnostic')
        primary=None
        try:
            source.require(not failures,'composite capture failed: '+'; '.join(failures));return self.row
        except (Exception,KeyboardInterrupt) as error:primary=error;raise
        finally:
            try:self.close()
            except (Exception,KeyboardInterrupt) as error:
                self.row.update(complete=False,collectionComplete=False,censored=True)
                if primary is None:raise
                primary.add_note('composite closure: '+str(error))
            self.save()

    def account_raw(self):
        source.require(self.source is not None and self.observer is not None,'joint legs missing')
        files=[('source-status',self.source.status,source.STATUS_CAP,self.source.row.get('rawPins',{}).get('status')),
            ('source-transport',self.source.stderr,source.STATUS_PAIR_CAP,self.source.row.get('rawPins',{}).get('transportStderr')),
            ('observer',self.observer.stdout,8<<20,self.observer.row.get('stdout')),
            ('observer-transport',self.observer.stderr,16384,self.observer.row.get('stderr'))]
        for name,cap in (('trace',source.TRACE_CAP),('diagnostic',source.DIAGNOSTIC_CAP),('watchdog-status',source.WATCHDOG_CAP),('signal-status',source.SIGNAL_CAP)):
            files.append(('source-'+name,self.owner.vm.out/('source-'+name+'.raw'),cap,self.source.row.get('rawPins',{}).get(name)))
        holder_semantic=[]
        if self.selected_socket_ledger:
            fences=self.source.row.get('holderFences')
            source.require(self.source.row.get('selectedSocketLedgerRequested') is True and type(fences) is list and len(fences)==2,'joint selected holder fences missing')
            source.require([f.get('label') for f in fences if type(f) is dict]==['opening','closing'],'joint selected holder labels')
            for fence in fences:
                pin=fence.get('raw');source.require(type(pin) is dict and type(pin.get('path')) is str,'joint selected holder pin')
                import notify_selected_socket as selected
                context=self.source.row.get('holderWatchdogContext')
                if context is not None:source.require(getattr(self.source,'holder_context',None)==context,'joint holder context/source drift')
                files.append(('source-holders-'+fence['label'],pin['path'],selected.holder_output_cap(context),pin))
            if self.source.row.get('holderWatchdogContext') is not None:
                from notify_ordinary_receivers import source_holder_semantic_receipts
                holder_semantic=source_holder_semantic_receipts(self.source.row)
        typed={r['channel']:r for r in holder_semantic}
        budget=CaptureBudget(Limits());pins={};failures=[];objects=set();holder_objects=set()
        for name,path,cap,expected in files:
            try:
                body,pin=read_file(path,cap);pins[name]=pin
                source.require(type(expected) is dict and pin==expected,'closed raw pin mismatch '+name)
                if name=='source-transport':
                    source.require('source-status' in pins and pins['source-status']['bytes']+pin['bytes']<=source.STATUS_PAIR_CAP,'joint source status pair cap')
                if typed:
                    identity=pin['identity'];key=(identity['device'],identity['inode'])
                    source.require(key not in holder_objects and (name not in typed or key not in objects),'joint holder raw physical alias')
                    objects.add(key)
                if name in typed:
                    from notify_ordinary_receivers import holder_semantic_receipt
                    holder_semantic_receipt(body,typed[name],pin)
                    source.require(budget.bytes+len(body)<=8<<20 and budget.records+1<=8192,'joint holder8MiB/8192 bound')
                    budget.bytes+=len(body);budget.records+=1;holder_objects.add(key)
                    continue
                kept,refusal=budget.consume('trace',body)
                source.require(refusal is None and kept==body and not budget.pending['trace'],'joint cap/pending record '+name)
            except (Exception,KeyboardInterrupt) as error:failures.append(name+': '+str(error))
        self.row['jointRaw']=dict(pins=pins,retainedBytes=sum(pin['bytes'] for pin in pins.values()),
            accountedBytes=budget.bytes,records=budget.records,maxBytes=8<<20,maxRecords=8192,complete=not failures,errors=failures)
        if holder_semantic:self.row['jointRaw']['holderSemanticReceipts']=holder_semantic
        self.save();source.require(not failures,'joint raw accounting failed: '+'; '.join(failures))

    def close(self):
        if self.closed:
            source.require(self.row['cleanup']['complete'] is True,'composite prior close failed');return
        self.closed=True;failures=[]
        for name,leg in (('source',self.source),('observer',self.observer)):
            if leg is not None:
                try:leg.close()
                except (Exception,KeyboardInterrupt) as error:failures.append(name+': '+str(error))
        try:self.owner.guard()
        except (Exception,KeyboardInterrupt) as error:failures.append('owner: '+str(error))
        self.row['cleanup']=dict(complete=not failures,errors=failures)
        if failures:self.row.update(complete=False,collectionComplete=False,censored=True)
        self.save();source.require(not failures,'composite closure failed: '+'; '.join(failures))
