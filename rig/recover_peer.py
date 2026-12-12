"""Recovery-only composition of an immutable original host-peer controller.

This module never reads or substitutes an expected guest boot. The original
controller still owns pidfd stop, inode exchange, startup and restoration.
"""
import copy
import hashlib
import importlib
import importlib.abc
import importlib.util
import json
import os
import pathlib
import re
import stat
import sys
import time

MAX_SEAL=2*1024**2
WATCHDOG_STARTUP_SECONDS=90 # immutable full-source validation, not a product latency budget
FLAGS=dict(recoveryOnly=True,acceptance=False,workloadVerified=False,complete=False,guestBootQualified=False)


def file_bytes(path,maximum=MAX_SEAL):
    path=pathlib.Path(path).absolute()
    if path.resolve()!=path or any(p.is_symlink() for p in (path,*path.parents)):
        raise ValueError('recovery source/input path redirected')
    before=path.stat()
    if not stat.S_ISREG(before.st_mode) or before.st_size>maximum:raise ValueError('bounded regular recovery source required')
    stamp=lambda row:tuple(getattr(row,key) for key in
        ('st_dev','st_ino','st_size','st_mode','st_uid','st_gid','st_mtime_ns','st_ctime_ns'))
    with os.fdopen(os.open(path,os.O_RDONLY|getattr(os,'O_NOFOLLOW',0)),'rb') as stream:
        if stamp(os.fstat(stream.fileno()))!=stamp(before):raise ValueError('recovery opened source differs from path')
        body=stream.read(maximum+1)
        if (len(body)>maximum or len(body)!=before.st_size or stamp(os.fstat(stream.fileno()))!=stamp(before)
                or stamp(path.stat())!=stamp(before)):
            raise ValueError('recovery source/input changed while reading')
    return body


def sha(path,maximum=MAX_SEAL):return hashlib.sha256(file_bytes(path,maximum)).hexdigest()


def controller_source(manifest_path,expected):
    manifest_path=pathlib.Path(manifest_path).absolute()
    if not re.fullmatch(r'[0-9a-f]{64}',expected or '') or sha(manifest_path)!=expected:
        raise ValueError('original controller manifest checksum differs')
    manifest=json.loads(file_bytes(manifest_path))
    if not isinstance(manifest,dict) or not manifest:raise ValueError('original controller manifest unread')
    tree=manifest_path.parent/'source';rig=tree/'rig'
    for name,digest in manifest.items():
        if (not isinstance(name,str) or not name or ':' in name or name.startswith('/') or '\\' in name
                or '..' in pathlib.PurePosixPath(name).parts or str(pathlib.PurePosixPath(name))!=name
                or not re.fullmatch(r'[0-9a-f]{64}',digest or '')):
            raise ValueError('original controller manifest path/hash invalid')
        if sha(tree/name,64*1024**2)!=digest:raise ValueError('original frozen controller source differs: '+name)
    return rig,manifest


def original_modules(rig,manifest):
    """Load canonical original imports only in this isolated CLI process."""
    rig=pathlib.Path(rig)
    # recover_peer is this façade's distinct namespace, never an original
    # controller dependency. Canonical original modules must all start fresh.
    names={path.stem for path in rig.glob('*.py') if '-' not in path.stem and path.stem!='recover_peer'}
    for name in names:
        existing=sys.modules.get(name)
        if existing is not None:
            raise ValueError('another controller is already imported: '+name)
    # Frozen controllers may retain declared bytecode. Never read/write that
    # cache: compile the exact manifest-pinned source for every rig import.
    class SourceLoader(importlib.abc.SourceLoader):
        def get_filename(self,name):return str(rig/(name+'.py'))
        def get_data(self,path):return file_bytes(path,64*1024**2)
        def get_code(self,name):
            body=self.get_data(self.get_filename(name))
            if hashlib.sha256(body).hexdigest()!=manifest.get('rig/'+name+'.py'):
                raise ValueError('original imported source checksum differs: '+name)
            return compile(body,self.get_filename(name),'exec',dont_inherit=True)
    class SourceFinder(importlib.abc.MetaPathFinder):
        def find_spec(self,name,path=None,target=None):
            if name in names:return importlib.util.spec_from_loader(name,SourceLoader())
            return None
    sys.meta_path.insert(0,SourceFinder())
    sys.path.insert(0,str(rig))
    h=importlib.import_module('host_peer');p=importlib.import_module('peer_profile')
    for name in names:
        module=sys.modules.get(name)
        if module is not None and pathlib.Path(module.__file__).resolve().parent!=rig:
            raise ValueError('original controller dependency origin differs: '+name)
    return h,p


def recovery_flags(report):
    if any(report.get(key) is not value for key,value in FLAGS.items()):
        raise ValueError('recovery-only flags changed; no workload/boot grant')
    if report.get('recoveryCase')!='failed-topology-host-recovery':raise ValueError('recovery journal scope differs')


def safe_publish(h,path,report):
    """Final publication cannot mask a primary action/cleanup failure."""
    try:h.save_report(path,report);return True
    except BaseException as error:
        report.setdefault('saveErrors',[]).append(type(error).__name__+': '+str(error))
        report.update(hostRestoreComplete=False,recoveryPending=True)
        return False


def wait_watchdog_ack(h,guard,pin,controller,report,*,seconds=WATCHDOG_STARTUP_SECONDS,clock=None,sleep=None):
    """Bound startup separately; never permit mutation on timeout/exit/unread ACK."""
    if type(seconds) not in (int,float) or not 0<seconds<=WATCHDOG_STARTUP_SECONDS:
        raise ValueError('bounded recovery watchdog startup wait required')
    if (not isinstance(pin,dict) or not all(key in pin for key in ('path','bytes','sha256','identity'))
            or pin['path']!=str(guard.private/'descriptor.json') or not isinstance(controller,dict)
            or set(controller)!={'pid','startTime'} or type(controller['pid']) is not int or controller['pid']<=1
            or type(controller['startTime']) is not int or controller['startTime']<=0):
        raise ValueError('exact fresh watchdog descriptor/controller required')
    clock=clock or time.monotonic;sleep=sleep or time.sleep
    began=clock();deadline=began+seconds
    startup=report['watchdogStartup']=dict(maxSeconds=seconds,acknowledged=False,childPid=guard.child.pid,
        scope='independent source validation and arm receipt only; restore/product budgets unchanged')
    try:
        while True:
            remaining=deadline-clock()
            if remaining<=0:raise TimeoutError('independent recovery watchdog startup acknowledgement timed out')
            code=guard.child.poll()
            if code is not None:raise ValueError('independent recovery watchdog exited before arming: '+str(code))
            path=guard.private/'watchdog.json'
            if path.exists():
                body,receipt=h.read_file(path,MAX_SEAL);ack=h.decode(body)
                if (not isinstance(ack,dict) or not isinstance(ack.get('descriptor'),dict)
                        or ack.get('schema')!=1 or ack.get('armed') is not True or ack.get('fired') is not False
                        or ack.get('complete') is not False or ack.get('controller')!=controller
                        or any(ack.get('descriptor',{}).get(key)!=pin.get(key) for key in ('path','bytes','sha256','identity'))):
                    raise ValueError('new exact recovery watchdog acknowledgement differs')
                if guard.child.poll() is not None:raise ValueError('independent recovery watchdog exited during acknowledgement')
                if clock()>=deadline:raise TimeoutError('independent recovery watchdog acknowledgement exceeded startup deadline')
                startup.update(acknowledged=True,receipt=receipt)
                return ack
            sleep(min(.1,remaining))
    except BaseException as error:
        startup['error']=type(error).__name__+': '+str(error);raise
    finally:startup['elapsedSeconds']=max(0,clock()-began)


def publish_watchdog_failure(owner,error):
    """Separate worker failure receipt; never race or overwrite the parent journal."""
    h=owner.h
    try:
        body,journal_pin=h.read_file(owner.journal,32*1024**2);latest=h.decode(body)
        owner.check_inputs(latest)
        ownership=('descriptor','private','controller','recoverySeal','inputs','toolHashes','moduleRecord',
            'configRecord','slotRecord','activePeer','events','slotRetired','lastStoppedPeer','lastStoppedPidfile')
        if any(latest.get(key)!=owner.report.get(key) for key in ownership):
            raise ValueError('worker failure journal ownership differs; no refresh adoption')
        value=dict(schema=1,case='failed-topology-host-recovery-watchdog-error',
            recoveryCase='failed-topology-host-recovery',recoveryPending=True,hostRestoreComplete=False,
            descriptor=latest.get('descriptor'),recoverySeal=latest.get('recoverySeal'),controller=latest.get('controller'),
            journalObserved=journal_pin,parentError=latest.get('error'),
            watchdogFacadeError=type(error).__name__+': '+str(error)[:2048],
            watchdogRollbackError=owner.report.get('watchdogRollbackError'),**FLAGS)
        path=h.path_no_links(pathlib.Path(owner.descriptor['private'])/'facade-watchdog-error.json')
        payload=(json.dumps(value,sort_keys=True,allow_nan=False)+'\n').encode()
        if len(payload)>16*1024:raise ValueError('bounded worker failure receipt exceeded')
        with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o600),'wb') as stream:
            stream.write(payload);stream.flush();os.fsync(stream.fileno())
        if os.name=='posix':
            fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:os.fsync(fd)
            finally:os.close(fd)
        return dict(published=True,receipt=h.read_file(path,16*1024)[1])
    except BaseException as failure:
        return dict(published=False,recoveryPending=True,error=type(failure).__name__+': '+str(failure)[:2048])


def dispose_under_lease(h,report,trial,reader,guard,recheck):
    """Continue disposal after a primary error; disarm only a proved host restore."""
    def failure(label,error):
        report.setdefault('cleanupErrors',[]).append(label+': '+type(error).__name__+': '+str(error))
        report.update(hostRestoreComplete=False,recoveryPending=True)
    if trial is not None:
        for attempt in range(2):
            try:trial.close();break
            except BaseException as error:failure('trial-attempt-'+str(attempt+1),error)
    if reader is not None:
        report.update(reads=reader.records,artifactBytes=reader.bytes)
        for attempt in range(2):
            try:
                report['childCleanupBeforeUnlock']=reader.close()
                if report['childCleanupBeforeUnlock'].get('stopped'):break
                raise ValueError('owned host children remain')
            except BaseException as error:failure('reader-attempt-'+str(attempt+1),error)
        report['ownedChildrenPending']=report.get('childCleanupBeforeUnlock',{}).get('stopped') is not True
    if guard is not None and report.get('hostRestoreComplete') is True and not report.get('cleanupErrors'):
        try:
            recheck();report['watchdogCleanup']=guard.disarm()
            body,watch_pin=h.read_file(guard.private/'watchdog.json');raw=h.decode(body)
            if (not report['watchdogCleanup'].get('stopped') or report['watchdogCleanup'].get('exit')!=0
                    or raw.get('complete') is not True or raw.get('exitReason')!='disarmed'
                    or raw.get('fired') is not False):
                raise ValueError('new recovery watchdog disposal receipt differs')
            report['watchdog']=dict(helperOnly=True,scope='original host watchdog/disarm completion; no workload or guest boot grant',
                pin=watch_pin,raw=raw)
        except BaseException as error:failure('watchdog',error)
    if guard is not None and not report.get('watchdogCleanup',{}).get('stopped'):
        try:report['watchdogPending']=guard.pending()
        except BaseException as error:failure('watchdog-pending',error)
    report['recoveryPending']=True # even successful host recovery grants no workload/boot


def validate_geometry(value,original,activation,descriptor_pin,journal,private):
    allowed={'private','journalPath','managedRollback','workloadFlowArgv'}
    if ({k:v for k,v in value.items() if k not in allowed}!={k:v for k,v in original.items() if k not in allowed}
            or value.get('managedRollback')!=dict(activation=activation,descriptor=descriptor_pin)
            or value.get('private')!=str(private) or value.get('journalPath')!=str(journal)):
        raise ValueError('host recovery changed immutable activation/guest/mutation pins')


class Recovery:
    def __init__(self,h,p,profile,loaded,failed,failed_pin,manifest,manifest_sha,tools):
        self.h,self.p,self.profile,self.loaded=h,p,profile,loaded
        self.failed,self.failed_pin=failed,failed_pin
        self.manifest,self.manifest_sha,self.tools=pathlib.Path(manifest),manifest_sha,tools

    def sources(self):
        if sha(self.manifest)!=self.manifest_sha:raise ValueError('original controller manifest changed')
        for name,pin in self.tools.items():
            if sha(pin['path'])!=pin['sha256']:raise ValueError('recovery facade source changed: '+name)
        if self.h.source_pins()!=self.loaded['descriptor']['toolHashes']:
            raise ValueError('original recovery controller source changed')

    def old_guard(self):
        h=self.h;loaded=self.loaded;original=loaded['descriptor'];old=pathlib.Path(original['private'])
        active=loaded['report']
        if (active.get('phase')!='activate' or active.get('state')!='closed'
                or any(active.get(key) is not True for key in ('complete','managedActive','workloadVerified','sourceUnchanged','inputsUnchanged'))
                or active.get('recoveryPending') is not False or any(active.get(key) for key in ('error','rollbackError','provenanceError'))):
            raise ValueError('immutable CLOSED managed activation required for failed-topology host recovery')
        controller=loaded['report'].get('controller',{})
        if h.controller_alive(controller.get('pid'),controller.get('start')):
            raise ValueError('activation controller remains alive')
        body,disarm=h.read_file(old/'disarm',1024);raw,watch_pin=h.read_file(old/'watchdog.json',MAX_SEAL)
        watch=h.decode(raw)
        if (body!=(loaded['descriptorPin']['sha256']+'\n').encode()
                or watch.get('descriptor',{}).get('sha256')!=loaded['descriptorPin']['sha256']
                or watch.get('complete') is not True or watch.get('exitReason')!='disarmed'
                or watch.get('fired') is not False or watch.get('recoveryPending') is not False):
            raise ValueError('old activation watchdog/disarm not CLOSED unchanged')
        return dict(disarm=disarm,watchdog=watch_pin)

    def failure(self):
        h=self.h;value,pin=h.pinned_json(self.failed_pin['path'],self.failed_pin['sha256'])
        if value!=self.failed or pin!=self.failed_pin:raise ValueError('failed topology receipt changed')
        if (value.get('schema')!=1 or value.get('case')!='topology-window' or value.get('target')!=self.profile['name']
                or value.get('ssh')!='127.0.0.1:2222' or value.get('complete') is not False
                or not value.get('finishedAt') or not (value.get('error') or value.get('recoveryError'))
                or value.get('peerProfile')!=self.loaded['pin'] or value.get('inputsUnchanged') is not True
                or value.get('peerRollbackAttempted') or value.get('topologyHandoff')):
            raise ValueError('closed failed pre-handoff topology required; no imported boot grant')
        generation=value.get('kit',{}).get('recoveryIdentity',{})
        original=self.loaded['descriptor']
        if generation.get('hostIdentity')!=original['hostIdentity'] or generation.get('vmIdentity')!=original['vmIdentity']:
            raise ValueError('failed topology host/QEMU generation differs')
        from topology_owned_boot import verify_recovery_generation
        verify_recovery_generation(self.profile,generation)

    def preflight(self,vm,lease):
        self.sources();self.failure();old=self.old_guard()
        self.p.PeerProfileGuard(vm,self.loaded,lease).verify_host('host-recovery-before')
        return old

    def stage(self,out,lease,old):
        h=self.h;original=self.loaded['descriptor'];active=self.loaded['report']
        context=self.p._mapping_context(active,original)
        private=h.path_no_links(pathlib.Path(self.profile['rigRoot'])/'recovery'/('peer-profile-rollback-'+str(time.time_ns())))
        private.mkdir(mode=0o700,parents=True,exist_ok=False);journal=h.path_no_links(pathlib.Path(out)/'result.json')
        descriptor=copy.deepcopy(original)
        descriptor.update(private=str(private),journalPath=str(journal),managedRollback=dict(
            activation=self.loaded['pin'],descriptor=self.loaded['descriptorPin']))
        from rig_cases import plan_case
        inputs=copy.deepcopy(active['inputs']);inputs['peerProfile']=self.loaded['pin'];inputs['failedTopology']=self.failed_pin
        options=dict(wan=500,lan=1000,maintenance=True,wire_clients=inputs['wireClients']['path'])
        descriptor['workloadFlowArgv']=[plan_case('forwarding',self.profile,options,
            pathlib.Path(out)/('forwarding-'+label)/'raw.json')['argv'] for label in ('before','patched','original')]
        validate_geometry(descriptor,original,self.loaded['pin'],self.loaded['descriptorPin'],journal,private)
        h.save_report(private/'descriptor.json',descriptor);dp=h.file_record(private/'descriptor.json')
        lock=os.fstat(lease)
        report=dict(schema=1,case=h.trial_case(h.CONFIG_TRIAL),trialMode=h.CONFIG_TRIAL,phase='rollback',
            recoveryCase='failed-topology-host-recovery',state='recovery-running',target=self.profile['name'],ssh='127.0.0.1:2222',
            descriptor=dp,private=str(private),toolHashes=h.source_pins(),inputs=inputs,controller=dict(pid=os.getpid(),start=h.process_start(os.getpid())),
            moduleRecord=copy.deepcopy(active['moduleRecord']),configRecord=copy.deepcopy(active['configRecord']),
            slotRecord=copy.deepcopy(active['slotRecord']),activePeer=copy.deepcopy(active['activePeer']),events=copy.deepcopy(active.get('events',[])),
            recoveryPending=True,hostRestoreComplete=False,guestBootScope='unqualified; original descriptor boot retained as history only',
            qualificationUnproven=True,historicalSource=self.loaded['pin'],historicalEventCount=len(active.get('events',[])),
            workload=dict(pending=True,originalWorkloadRestored=False),**FLAGS)
        if 'mappingPolicy' in original:report['mappingPolicy']=copy.deepcopy(context)
        if 'mappingPolicyWitness' in original:report['mappingPolicyWitness']=copy.deepcopy(original['mappingPolicyWitness'])
        seal=dict(schema=1,activation=self.loaded['pin'],originalDescriptor=self.loaded['descriptorPin'],failedTopology=self.failed_pin,
            originalManifest=dict(path=str(self.manifest),sha256=self.manifest_sha),facadeSources=self.tools,oldGuard=old,
            descriptor=dp,journal=str(journal),private=str(private),inputs=inputs,controller=report['controller'],
            lock=dict(device=lock.st_dev,inode=lock.st_ino))
        h.save_report(private/'recovery-seal.json',seal);report['recoverySeal']=h.read_file(private/'recovery-seal.json')[1]
        h.save_report(journal,report)
        self.descriptor,self.descriptor_pin,self.seal,self.report,self.journal=descriptor,dp,seal,report,journal
        self.check(report,lease,initial=True)
        return descriptor,report

    def attach(self,descriptor,pin,report):
        self.descriptor,self.report=descriptor,report
        self.journal=pathlib.Path(descriptor['journalPath'])
        raw,seal_pin=self.h.read_file(pathlib.Path(descriptor['private'])/'recovery-seal.json')
        self.seal=self.h.decode(raw)
        if report.get('recoverySeal')!=seal_pin:raise ValueError('new recovery seal pin differs')
        self.descriptor_pin=self.seal['descriptor']
        if any(pin.get(key)!=self.descriptor_pin.get(key) for key in ('path','sha256','bytes')):
            raise ValueError('watchdog descriptor differs from new sealed inode record')
        if report.get('controller')!=self.seal.get('controller'):
            raise ValueError('watchdog journal controller differs from sealed recovery controller')

    def check(self,report,lease,initial=False):
        from rig_runner import verify_target_lock
        verify_target_lock(self.profile,lease)
        locked=os.fstat(lease)
        if dict(device=locked.st_dev,inode=locked.st_ino)!=self.seal['lock']:raise ValueError('recovery target lock inode differs')
        self.check_inputs(report,initial=initial)

    def closing_check(self,report,lease):
        controller_source(self.manifest,self.manifest_sha)
        self.check(report,lease)
        for name,pin in self.seal['inputs'].items():
            if not isinstance(pin,dict) or not all(key in pin for key in ('path','sha256','bytes')):
                raise ValueError('recovery input pin unread: '+name)
            actual=self.h.read_file(pin['path'],32*1024**2)[1]
            if any(actual.get(key)!=pin[key] for key in ('path','sha256','bytes','identity') if key in pin):
                raise ValueError('recovery input changed: '+name)
        report.update(sourceUnchanged=True,inputsUnchanged=True)

    def check_inputs(self,report,initial=False):
        """Worker arm checks immutable inputs; restoration additionally needs its lease."""
        h=self.h;self.sources();self.failure();recovery_flags(report)
        if report.get('activeWorkloadChild') or report.get('workloadChildIntent'):
            raise ValueError('host-only recovery cannot adopt a workload child')
        lock_path=h.path_no_links(pathlib.Path(self.profile['rigRoot'])/'work/bm-test.lock')
        locked=lock_path.stat()
        if not stat.S_ISREG(locked.st_mode) or dict(device=locked.st_dev,inode=locked.st_ino)!=self.seal['lock']:
            raise ValueError('recovery named target lock inode differs')
        raw,seal_pin=h.read_file(pathlib.Path(self.descriptor['private'])/'recovery-seal.json')
        if h.decode(raw)!=self.seal or report.get('recoverySeal')!=seal_pin:raise ValueError('recovery seal changed')
        if (self.old_guard()!=self.seal['oldGuard'] or self.seal['activation']!=self.loaded['pin']
                or self.seal['originalDescriptor']!=self.loaded['descriptorPin'] or self.seal['failedTopology']!=self.failed_pin
                or report.get('inputs')!=self.seal['inputs'] or report.get('controller')!=self.seal['controller']
                or self.seal['originalManifest']!=dict(path=str(self.manifest),sha256=self.manifest_sha)
                or self.seal['facadeSources']!=self.tools or self.seal['descriptor']!=self.descriptor_pin
                or self.seal['journal']!=str(self.journal) or self.seal['private']!=self.descriptor['private']):
            raise ValueError('host recovery sealed journal geometry differs')
        if h.read_file(self.loaded['pin']['path'])[1]!=self.loaded['pin']:raise ValueError('original activation changed')
        actual=h.file_record(pathlib.Path(self.descriptor['private'])/'descriptor.json')
        if not h.same_object(actual,self.descriptor_pin):raise ValueError('new recovery descriptor inode/content changed')
        validate_geometry(self.descriptor,self.loaded['descriptor'],self.loaded['pin'],self.loaded['descriptorPin'],self.journal,
            pathlib.Path(self.descriptor['private']))
        h.validate_descriptor(self.descriptor,self.descriptor_pin,self.profile,self.loaded['report']['inputs']['profile'])
        h.validate_journal(report,self.descriptor,self.descriptor_pin)
        if initial:
            for key in ('moduleRecord','configRecord','slotRecord','activePeer','events'):
                if report.get(key)!=self.loaded['report'].get(key):raise ValueError('initial host recovery object/process record differs')

    def factory(self,lease):
        owner=self;h=self.h
        class Restore(h.Trial):
            def __init__(trial,profile,descriptor,report,reader,save):
                owner.check(report,lease)
                owner.report=report
                def sealed_save():
                    recovery_flags(report);report['recoveryPending']=True;save()
                super().__init__(profile,descriptor,report,reader,sealed_save)
            def guard(trial):
                owner.check(trial.report,lease);return super().guard()
            def restore(trial):
                try:
                    super().restore();trial.guard()
                    trial.report['hostRestoreComplete']=(trial.report.get('originalFileRestored') is True
                        and trial.report.get('originalServerReady') is True)
                    trial.save()
                except BaseException:
                    trial.report.update(hostRestoreComplete=False,recoveryPending=True);raise
        return Restore
