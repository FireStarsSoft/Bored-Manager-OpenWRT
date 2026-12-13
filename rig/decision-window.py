#!/usr/bin/env python3
"""Same-boot isolated sticky decision diagnostic; ordinary acceptance stays false."""
import argparse
import contextlib
import copy
import datetime as dt
import json
import os
import pathlib
import re
import runpy
import shlex
import sys
import time

import decision_session as ds
import host_peer as hp
import vm_boot
from rig_cases import RIG, load_profile
from rig_runner import target_lock, verify_target_lock, source_hashes

OUTER_SECONDS = 1800
RESTORE_RESERVE = 480
INNER_SECONDS = 900
MAX_ARTIFACT = 128 << 20
INPUTS = {'profile','originalBuild','diagnosticBuild','apkTool','variantProof','baseManifest',
          'originalManifest','before','wireClients','hostPeerBuild','manualRecovery','baselineForwarding','coldProof'}


def load_plan(path, digest):
    """Offline only: exact sealed APK/source correspondence and immutable inputs."""
    raw,manifest_pin = hp.read_file(path,1 << 20)
    if manifest_pin['sha256']!=ds.pin(digest):raise ValueError('input manifest pin mismatch')
    value=hp.decode(raw)
    if (not isinstance(value,dict) or set(value) != {'schema','inputs','toolHashes'}
            or type(value['schema']) is not int or value['schema'] != 1
            or not isinstance(value['inputs'],dict) or set(value['inputs']) != INPUTS
            or not isinstance(value['toolHashes'],dict)):
        raise ValueError('exact decision input schema required')
    pins, values = {}, {}
    for name,row in value['inputs'].items():
        if not isinstance(row,dict) or set(row) != {'path','sha256'}:
            raise ValueError('exact input path/checksum required')
        body,pins[name] = hp.read_file(row['path'],32 << 20)
        if pins[name]['sha256'] != ds.pin(row['sha256']):raise ValueError('input pin mismatch: '+name)
        if name != 'apkTool':values[name] = hp.decode(body)
    if value['toolHashes'] != source_hashes():raise ValueError('exact frozen rig source pins required')
    profile = load_profile(pins['profile']['path']);hp.scale_profile(profile)
    original = ds.inspect_build(pins['originalBuild']['path'],pins['originalBuild']['sha256'],
                                pins['apkTool']['path'],pins['apkTool']['sha256'])
    diagnostic = ds.inspect_build(pins['diagnosticBuild']['path'],pins['diagnosticBuild']['sha256'],
                                  pins['apkTool']['path'],pins['apkTool']['sha256'])
    checked = ds.correspondence(original,diagnostic)
    variant = ds.verify_variant(checked,pins['variantProof']['path'],pins['variantProof']['sha256'],
        pins['baseManifest']['path'],pins['baseManifest']['sha256'],
        pins['originalManifest']['path'],pins['originalManifest']['sha256'])
    hp.validate_build(values['hostPeerBuild'],profile)
    scope = hp.workload_inputs(values['before'],values['wireClients'])
    recovery = hp.recovery_inputs(values['manualRecovery'],pins['manualRecovery'],
        values['baselineForwarding'],pins['baselineForwarding'],values['coldProof'],pins['coldProof'],profile,pins['profile'])
    if recovery['guestBootId'] != scope['guestBootId']:raise ValueError('same-boot recovery/reference required')
    diagnostic_reference(values['before'],checked)
    return dict(inputs=pins,inputManifest=manifest_pin,values=values,profile=profile,checked=checked,
                variant=variant,scope=scope,toolHashes=value['toolHashes'])


def snapshot_hashes(text, required):
    rows = {}
    for line in text.splitlines():
        hit = re.fullmatch(r'([a-f0-9]{64})  (/[^\s]+)',line)
        if not hit or hit[2] in rows:raise ValueError('snapshot hash inventory unread')
        rows[hit[2]] = hit[1]
    if not required <= rows.keys():raise ValueError('snapshot required pins unread')
    return {name:rows[name] for name in required}


def diagnostic_reference(original, checked):
    """Retarget only the sealed four-file module delta, preserving the oracle."""
    value = copy.deepcopy(original)
    rows = {}
    for line in original['snapshot']['module'].splitlines():
        match = re.fullmatch(r'([0-9a-f]{64})  (/[^\s]+)', line)
        if not match or match[2] in rows:
            raise ValueError('reference module checksum inventory unread')
        rows[match[2]] = match[1]
    for name in checked['modified']:
        path = '/' + name
        if rows.get(path) != checked['original']['payload'][name]['sha256']:
            raise ValueError('reference differs from sealed original module')
        rows[path] = checked['diagnosticBuild']['payload'][name]['sha256']
    added = checked['added']
    if '/' + added in rows:
        raise ValueError('diagnostic helper already present')
    rows['/' + added] = checked['diagnosticBuild']['payload'][added]['sha256']
    value['snapshot']['module'] = ''.join(sorted(digest + '  ' + path + '\n' for path, digest in rows.items()))
    return value


def trace_process_guard(pid,start):
    if type(pid) is not int or not 0<pid<=1<<22 or not isinstance(start,str) or not re.fullmatch('[0-9]{1,20}',start):
        raise ValueError('trace process identity unread')
    argv=['/usr/bin/ucode','-R','-S','/usr/share/bm/wanbindd.uc']
    size=sum(len(arg)+1 for arg in argv)
    expected=shlex.quote('\\n'.join(argv))
    return (f'test "$(sed \'s/.*) //\' /proc/{pid}/stat | cut -d \' \' -f20)" = {start} || exit 1; '
        f'test "$(wc -c < /proc/{pid}/cmdline)" -eq {size} || exit 1; '
        f'test "$(tr \'\\000\' \'\\n\' < /proc/{pid}/cmdline)" = "$(printf {expected})" || exit 1; ')


class ReadOnlyPeerGuard:
    """Prove the recorded peer generation; never adopt or alter a closed trial."""
    def __init__(self, profile, expected, build, report, reader, tools, lease):
        self.profile, self.expected, self.build = profile, expected, build
        self.report, self.reader, self.tools = report, reader, tools
        self.lease, self.read_count = lease, 0
        self.root = pathlib.Path(profile['rigRoot'])
        self.capture = hp.peer_capture(self.root)
        self.descriptor = dict(guestBootId=expected['guestBootId'])
        report['activePeer'] = copy.deepcopy(expected['peerIdentity'])

    def guard(self):
        verify_target_lock(self.profile,self.lease)
        if source_hashes() != self.tools:
            raise ValueError('diagnostic frozen tools changed')
        if hp.host_identity() != self.expected['hostIdentity'] or vm_boot.capture(self.root) != self.expected['vmIdentity']:
            raise ValueError('diagnostic host/QEMU generation changed')
        peer = self.capture.identity(full=True)
        if peer != self.expected['peerIdentity']:
            raise ValueError('diagnostic owned peer generation changed; no adoption')
        original = self.build['binaries']['original']['sha256']
        hp.check_build_tree(self.build, original)
        module = self.root / 'work/accel-ppp/build' / hp.MODULE
        self.read_count += 1
        mapped = hp.loaded_module(peer, module, self.reader, 'readonly-maps-'+str(self.read_count))
        if mapped['file']['sha256'] != original:
            raise ValueError('diagnostic peer does not load original host module')


class Session:
    """Compose existing same-boot helpers; no alternate readiness/repair policy."""
    def __init__(self, plan, out, lease):
        self.plan,self.out,self.lease = plan,out,lease
        self.profile,self.inputs = plan['profile'],plan['inputs']
        self.reference,self.checked = plan['values']['before'],plan['checked']
        self.started = time.monotonic();self.deadline = self.started+OUTER_SECONDS
        self.workloads=[];self.inner_report=None;self.prepared=None;self.generated=None
        self.report=dict(schema=1,case='sticky-decision-window',state='running',complete=False,
            diagnostic=True,acceptance=False,coldAccepted=False,target='bm-scale-s500',ssh='127.0.0.1:2222',
            startedAt=dt.datetime.now(dt.timezone.utc).isoformat(),inputManifest=plan['inputManifest'],
            inputs=self.inputs,toolHashes=plan['toolHashes'],variant=plan['variant'],workloadPlan=plan['scope'],
            limits=dict(maxSeconds=OUTER_SECONDS,moduleWatchdogSeconds=OUTER_SECONDS,
                innerSeconds=INNER_SECONDS,hostWatchdogSeconds=1200,rollbackReserveSeconds=RESTORE_RESERVE,
            maxArtifactBytes=MAX_ARTIFACT),commands=[],children=[],workloadRecoveryPending=True,moduleRecoveryPending=False)
        self.vm=hp.BoundedConsole(self.profile,out,self.report)
        self.host_main=runpy.run_path(str(RIG/'host-peer.py'))['main']
        self.save()

    def save(self):hp.save_report(self.out/'result.json',self.report)
    def remaining(self):return max(0,self.deadline-time.monotonic())

    def guard(self, expected=None):
        verify_target_lock(self.profile,self.lease)
        if source_hashes()!=self.plan['toolHashes']:raise ValueError('frozen diagnostic tools changed')
        if hp.read_file(self.plan['inputManifest']['path'],1 << 20)[1]!=self.plan['inputManifest']:
            raise ValueError('diagnostic input manifest changed')
        if expected is not None:
            if hp.host_identity()!=expected['hostIdentity'] or vm_boot.capture(pathlib.Path(self.profile['rigRoot']))!=expected['vmIdentity']:
                raise ValueError('same host/QEMU generation required')

    def command(self,label,command,*,data=None,seconds=30,cap=2 << 20,recovery=False):
        self.guard(self.prepared)
        budget=self.remaining()-(0 if recovery else RESTORE_RESERVE)
        if budget<=0:raise TimeoutError('outer diagnostic reserved deadline')
        self.artifacts()
        if not recovery and self.report['artifactBytes']+cap+16385+(32 << 20)>MAX_ARTIFACT:
            raise ValueError('diagnostic artifact reserve exhausted before command')
        record=dict(label=label);self.report['commands'].append(record);self.save()
        if self.prepared is not None:
            command='set -eu; test "$(id -u)" = 0; test "$(cat /proc/sys/kernel/hostname)" = bm-scale-s500; test "$(cat /proc/sys/kernel/random/boot_id)" = '+self.prepared['guestBootId']+'; '+command
        result=ds.bounded_command(self.vm.ssh+[command],timeout=min(seconds,budget),stdout_cap=cap,
            input_bytes=data,record=record,on_record=lambda _:self.save(),out_dir=self.out,
            label=f'{len(self.report["commands"]):04d}-'+label)
        self.artifacts();return result['stdout']

    def script(self,name,*,seconds=30,recovery=False):
        body=self.generated['scripts'][name].encode()
        remote=self.generated['remote']+'/'+name
        command='test "$(sha256sum '+shlex.quote(remote)+' | cut -d " " -f1)" = '+ds.sha(body)+' && /bin/sh '+shlex.quote(remote)
        return self.command(name.replace('.','-'),command,seconds=seconds,recovery=recovery)

    def artifacts(self):
        count,total=0,0
        for directory,dirs,files in os.walk(self.out,followlinks=False):
            for name in dirs+files:
                path=pathlib.Path(directory)/name
                if path.is_symlink():raise ValueError('redirected diagnostic evidence refused')
            for name in files:
                count+=1;total+=(pathlib.Path(directory)/name).stat().st_size
                if count>10000 or total>MAX_ARTIFACT:raise ValueError('diagnostic artifact cap exceeded')
        self.report['artifactBytes']=total

    def host_args(self,phase,directory):
        args=['--phase',phase,'--profile',self.inputs['profile']['path'],'--out',str(directory)]
        for flag,name in [('build-proof','hostPeerBuild')]:
            args+=['--'+flag,self.inputs[name]['path'],'--build-sha256',self.inputs[name]['sha256']]
        if phase=='prepare':
            for flag,hashflag,name in [('manual-recovery','manual-sha256','manualRecovery'),
                    ('baseline-forwarding','forwarding-sha256','baselineForwarding'),('cold-proof','cold-sha256','coldProof')]:
                args+=['--'+flag,self.inputs[name]['path'],'--'+hashflag,self.inputs[name]['sha256']]
        return args

    def host_call(self,phase,label,args=None):
        self.guard(self.prepared)
        if phase=='prepare' and self.remaining()<180+RESTORE_RESERVE:
            raise TimeoutError('insufficient preparation budget before reserved module rollback')
        directory=self.out/label
        child=dict(phase=phase,directory=str(directory),diagnostic=True,acceptance=False,coldAccepted=False,state='intent')
        self.report['children'].append(child);self.save()
        started=time.monotonic()
        try:code=self.host_main(self.host_args(phase,directory)+(args or []),lock_descriptor=self.lease)
        except (Exception,KeyboardInterrupt,SystemExit) as error:
            child.update(state='closure-unread',error=type(error).__name__+': '+str(error)[:2048])
            raise ValueError('inner '+phase+' failed before closed proof: '+child['error']) from error
        finally:
            child['elapsedSeconds']=time.monotonic()-started;self.save()
        value,pin=hp.pinned_json(directory/'result.json',hp.file_record(directory/'result.json')['sha256'])
        child.update(state='closed',exit=code,result=pin,complete=value.get('complete'));self.save();self.artifacts()
        child['childrenStopped']=value.get('childCleanup',{}).get('stopped') is True and (
            phase!='trial' or (value.get('watchdogCleanup',{}).get('stopped') is True
                and value.get('workloadChildCleanupBeforeUnlock',{}).get('stopped') is True))
        if (value.get('state')!='closed' or value.get('sourceUnchanged') is not True
                or value.get('inputsUnchanged') is not True or value.get('acceptance') is not False):
            raise ValueError('inner child provenance/closure unread')
        return value,pin,code

    def workload(self,label,expected,reference):
        directory=self.out/label;directory.mkdir(mode=0o700)
        report=dict(schema=1,case='sticky-decision-workload',state='running',diagnostic=True,acceptance=False,coldAccepted=False)
        save=lambda:hp.save_report(directory/'result.json',report)
        vm=hp.BoundedConsole(self.profile,directory,report)
        host=hp.ReadCommands(directory,seconds=min(900,self.remaining()))
        functional=hp.FunctionalWorkload(self.profile,vm,report,save,host,self.lease,reference,self.inputs['wireClients'])
        # Only shorten the existing workload budget, never extend it.
        functional.io.deadline=min(functional.io.deadline,self.deadline-(0 if label=='after-module' else RESTORE_RESERVE))
        functional.trial=ReadOnlyPeerGuard(self.profile,expected,self.plan['values']['hostPeerBuild'],
            report,host,self.plan['toolHashes'],self.lease)
        self.workloads.append((functional,host,report,save));return functional

    def preflight(self):
        value,pin,code=self.host_call('prepare','prepare-original')
        if code!=0 or value.get('complete') is not True:raise ValueError('original host preparation failed')
        self.prepared=value['preparation'];self.report['originalPreparation']=pin
        if self.prepared['guestBootId']!=self.plan['scope']['guestBootId']:raise ValueError('guest boot differs from immutable reference')
        functional=self.workload('before-module',self.prepared,self.reference)
        state=functional.state('original-before',self.reference,60,reserve=0)
        functional.baseline=state;functional.flows('original-before',reserve=0)
        # Snapshot workload readers are capped and persist the actual bytes before decode.
        sticky=functional.vm.read('original-sticky-pin','cat '+ds.STICKY)
        hp.sticky_proof(hp.decode(sticky),state['inventory'])
        pins=dict(target='bm-scale-s500',host='127.0.0.1',port=2222,boot=self.prepared['guestBootId'],
            taskId=str(time.time_ns()),config=snapshot_hashes(state['snapshot']['config'],ds.CONFIGS),
            firmware=snapshot_hashes(state['snapshot']['firmware'],ds.FIRMWARE),stickySha256=ds.sha(sticky))
        self.generated=ds.scripts(pins,self.checked)
        raw=self.command('trace-before',ds.trace_discovery(self.prepared['guestBootId']),cap=16384)
        self.prior_traces={row['directory'] for row in ds.trace_discovery(self.prepared['guestBootId'],raw)}
        self.report['priorTraceDirectories']=sorted(self.prior_traces)
        self.report['moduleSession']=dict(pins=pins,remote=self.generated['remote'],owner=self.generated['owner'],
            scriptSha256=self.generated['scriptSha256'],watchdogSeconds=self.generated['watchdogSeconds'])
        self.save()

    def stage(self):
        self.command('prepare-module','/bin/sh -s',data=self.generated['scripts']['prepare.sh'].encode(),seconds=30)
        remote=self.generated['remote'];items={name:body.encode() for name,body in self.generated['scripts'].items()}
        for name,inventory in [('original.apk',self.checked['original']),('diagnostic.apk',self.checked['diagnosticBuild'])]:
            row=inventory['packages']['bm-wanbind'];body=ds.read_regular(row['file'],ds.MAX_APK)
            if ds.sha(body)!=row['sha256']:raise ValueError('sealed module APK changed before staging')
            items[name]=body
        for name,body in items.items():
            path=remote+'/'+name
            command='set -eu; umask 077; test -d '+remote+'; test ! -L '+remote+'; test "$('+ds.stat_command(remote,'%u:%a',kind='directory')+')" = 0:700; test -f '+remote+'/owner; test ! -L '+remote+'/owner; test "$('+ds.stat_command(remote+'/owner','%u:%a:%h')+')" = 0:600:1; test "$(cat '+remote+'/owner)" = '+self.generated['owner']+'; (set -C; cat > '+shlex.quote(path)+'); test "$(sha256sum '+shlex.quote(path)+' | cut -d " " -f1)" = '+ds.sha(body)
            self.command('stage-'+name.replace('.','-'),command,data=body,seconds=30,cap=16384)
        self.report['staged']=True;self.save()

    def arm(self):
        self.report['moduleRecoveryPending']=True;self.save()
        body=self.command('arm-module-watchdog',self.generated['watchdogCommand'],seconds=15,cap=16384)
        if not re.fullmatch(rb'[1-9][0-9]* [0-9]+\n',body):raise ValueError('module watchdog PID/start unread')
        self.report.update(moduleWatchdogArmed=True,moduleWatchdogIdentity=body.decode().strip());self.save()

    def install(self):
        self.report['installIntent']=True;self.save()
        self.script('install.sh',seconds=240)
        self.script('verify-diagnostic.sh');self.report['diagnosticInstalled']=True;self.save()

    def baseline(self):
        reference=diagnostic_reference(self.reference,self.checked)
        functional=self.workload('diagnostic-baseline',self.prepared,reference)
        state=functional.state('diagnostic',reference,60,reserve=0)
        # Pending reads may advance the suffix; consume the exact state pin returned by the reader's proof.
        self.diag_pin=functional.report['workload']['diagnostic']['state']
        self.report['diagnosticBaseline']=self.diag_pin;self.save()
        self.trace_ready(state)

    def trace_ready(self,state):
        """Require a live, source-pinned observer before any peer disruption."""
        rows=[row for row in state.get('daemons',[]) if row.get('name')=='wanbindd']
        if len(rows)!=1:raise ValueError('diagnostic daemon identity unread')
        path,start=hp.process_identity(rows[0]);match=re.fullmatch(r'/proc/([1-9][0-9]*)',path or '')
        if not match or rows[0].get('cmdline','').strip()!='/usr/bin/ucode -R -S /usr/share/bm/wanbindd.uc':
            raise ValueError('diagnostic daemon command differs')
        pid=int(match[1]);boot=self.prepared['guestBootId'];start=str(start)
        commands=ds.trace_commands(boot,pid,start)
        guard=trace_process_guard(pid,start)
        raw=self.command('trace-ready',guard+commands['status'],cap=16384)
        status=ds.decode(raw);variant=self.plan['values']['variantProof']
        pins=dict(base=variant['baseManifestSha256'],patch=variant['patchSha256'],template=variant['templateSha256'])
        expected=dict(bootId=boot,pid=pid,startTicks=start,directory=commands['directory'],sourceClass='diagnostic-variant')
        if (status.get('schema')!=1 or status.get('diagnostic') is not True or status.get('acceptance') is not False
                or status.get('generation')!=expected or status.get('pins')!=pins
                or status.get('state')!='active' or status.get('complete') is not False
                or status.get('clock')!='CLOCK_MONOTONIC' or status.get('limits')!=ds.TRACE_LIMITS
                or status.get('endedMono') is not None or status.get('endedWall') is not None):
            raise ValueError('diagnostic observer is not active on the pinned generation/source')
        if (type(status.get('stored')) is not int or not 1<=status['stored']<=ds.TRACE_LIMITS['records']
                or type(status.get('bytes')) is not int or not 1<=status['bytes']<=ds.TRACE_LIMITS['bytes']
                or type(status.get('attempted')) is not int or status['attempted']!=status['stored'] or status.get('lastError') is not None
                or any(type(status.get(k)) is not int or status[k]!=0 for k in
                    ('dropped','snapshotIncomplete','oversize','writeErrors','metadataErrors','cleanupErrors'))):
            raise ValueError('diagnostic observer has unread, lost or failed records')
        self.report['traceReady']=dict(generation=expected,statusSha256=ds.sha(raw),stored=status['stored'],
            diagnostic=True,acceptance=False)
        self.save()

    def prepare_inner(self):
        value,pin,code=self.host_call('prepare','prepare-diagnostic')
        if code!=0 or value.get('complete') is not True or any(value['preparation'].get(key)!=self.prepared.get(key)
                for key in ('hostIdentity','vmIdentity','peerIdentity','guestBootId','originalBuildFiles')):
            raise ValueError('diagnostic pretrial generation changed')
        self.prepare_pin=pin;self.save()

    def inner(self):
        self.artifacts()
        if self.report['artifactBytes']+(64 << 20)>MAX_ARTIFACT:
            raise ValueError('inner and original workload artifact reserves exhausted')
        args=['--prepare-proof',self.prepare_pin['path'],'--prepare-sha256',self.prepare_pin['sha256'],
              '--verify-workload','--before',self.diag_pin['path'],'--before-sha256',self.diag_pin['sha256'],
              '--wire-clients',self.inputs['wireClients']['path'],'--wire-sha256',self.inputs['wireClients']['sha256']]
        # Inner trial keeps its own 900/1200 budgets and watchdog; borrowed lease remains ours.
        value,pin,code=self.host_call('trial','host-peer-trial',args)
        self.inner_report=value;self.report['innerTrial']=pin
        self.report['innerComplete']=code==0 and value.get('complete') is True
        self.save()
        if not self.report['innerComplete']:raise ValueError('diagnostic host peer trial failed: '+str(value.get('error','incomplete'))[:1024])

    def collect(self):
        if self.generated is None:return
        boot=self.prepared['guestBootId']
        raw=self.command('trace-discover',ds.trace_discovery(boot),cap=16384)
        generations=[row for row in ds.trace_discovery(boot,raw) if row['directory'] not in self.prior_traces]
        self.report['traceComplete']=False
        traces=self.report.setdefault('traceCollections',[]);attempt=[];traces.append(attempt);self.save()
        variant=self.plan['values']['variantProof']
        pins=dict(base=variant['baseManifestSha256'],patch=variant['patchSha256'],template=variant['templateSha256'])
        for i,commands in enumerate(generations):
            row=dict(directory=commands['directory'],complete=False,diagnostic=True,acceptance=False);attempt.append(row);self.save()
            try:
                pid,start=commands['directory'].rsplit('-',2)[-2:];pid=int(pid)
                status=self.command(f'trace-{i}-initial',commands['status'],cap=16384)
                initial=ds.decode(status)
                if initial.get('state')=='active':
                    try:
                        self.command(f'trace-{i}-stop',commands['stop'],cap=16384)
                        # Existing hook timer is one second; one bounded settling delay, no observer polling.
                        budget=self.remaining()-RESTORE_RESERVE
                        if budget<1.2:raise TimeoutError('trace sealing would consume module rollback reserve')
                        time.sleep(1.2)
                    except (Exception,KeyboardInterrupt) as error:
                        row['stopError']=type(error).__name__+': '+str(error)[:512];self.save()
                before=self.command(f'trace-{i}-identity-before',commands['identity'],cap=16384)
                status=self.command(f'trace-{i}-status-before',commands['status'],cap=16384)
                records=self.command(f'trace-{i}-records',commands['records'],cap=8 << 20)
                after_status=self.command(f'trace-{i}-status-after',commands['status'],cap=16384)
                after=self.command(f'trace-{i}-identity-after',commands['identity'],cap=16384)
                if before!=after or status!=after_status:raise ValueError('trace generation changed during collection')
                row['summary']=ds.trace_summary(status,records,boot,pid,start,pins)
                row['complete']=row['summary']['complete'] is True and not row.get('stopError')
            except (Exception,KeyboardInterrupt) as error:
                row['error']=type(error).__name__+': '+str(error)[:2048]
            self.save()
        self.report['traceComplete']=bool(attempt) and all(row['complete'] for row in attempt)
        self.save()
        if not self.report['traceComplete']:raise ValueError('trace generation missing, incomplete or unread')

    def restore(self):
        self.report['moduleRecoveryPending']=True;self.save()
        self.guard(self.prepared)
        try:self.script('restore.sh',seconds=240,recovery=True)
        except (Exception,KeyboardInterrupt) as error:
            self.report.update(moduleSshRestoreError=type(error).__name__+': '+str(error)[:2048],moduleRecoveryPending=True)
            self.save();raise
        self.script('verify-original.sh',seconds=30,recovery=True)
        self.report.update(moduleRestored=True,moduleRecoveryPending=False);self.save()

    def host_restored(self):
        if self.inner_report is None:
            # No inner mutation was started: prove the preflight peer again.
            if any(c['phase']=='trial' for c in self.report['children']):return False
            self.after_expected=self.prepared;return True
        value=self.inner_report
        if (value.get('originalFileRestored') is not True or value.get('originalServerReady') is not True
                or value.get('recoveryPending') is not False or not isinstance(value.get('activePeer'),dict)
                or value.get('watchdogCleanup',{}).get('stopped') is not True
                or value.get('childCleanupBeforeUnlock',{}).get('stopped') is not True
                or value.get('workloadChildCleanupBeforeUnlock',{}).get('stopped') is not True):
            return False
        self.after_expected=copy.deepcopy(self.prepared);self.after_expected['peerIdentity']=value['activePeer']
        return True

    def verify_original(self):
        functional=self.workload('after-module',self.after_expected,self.reference)
        state=functional.state('original-after',self.reference,150,reserve=0)
        functional.baseline=state;functional.flows('original-after',reserve=0)
        self.report.update(originalWorkloadRestored=True,workloadRecoveryPending=False);self.save()

    def disarm(self):
        body=self.script('disarm-watchdog.sh',seconds=10,recovery=True)
        if body!=b'owned-watchdog-stopped\n':raise ValueError('owned module watchdog exit unread')
        self.report['watchdogExited']=True;self.save()

    def close(self):
        errors=[]
        for functional,host,report,save in self.workloads:
            for label,cleanup in [('childCleanup',functional.io.cleanup),('hostCleanup',host.close)]:
                try:
                    report[label]=cleanup()
                    if report[label].get('stopped') is not True or report[label].get('errors'):
                        raise ValueError('parent workload child cleanup pending')
                except BaseException as error:
                    errors.append(type(error).__name__+': '+str(error)[:512]);report[label+'Error']=str(error)[:512]
            report['reads']=functional.io.records;report['hostReads']=host.records
            report.update(state='closed',acceptance=False,diagnostic=True)
            try:save()
            except BaseException as error:errors.append(type(error).__name__+': '+str(error)[:512])
        self.report['childrenStopped']=not errors and all(
            row.get('cleanup',{}).get('stopped') is True for row in self.report['commands']) and all(
            child.get('childrenStopped') is True for child in self.report['children'])
        for label,check in [('inputsUnchanged',lambda:all(hp.read_file(pin['path'],32 << 20)[1]==pin for pin in self.inputs.values())),
                ('inputManifestUnchanged',lambda:hp.read_file(self.plan['inputManifest']['path'],1 << 20)[1]==self.plan['inputManifest']),
                ('sourceUnchanged',lambda:source_hashes()==self.plan['toolHashes']),
                ('sealedApksUnchanged',lambda:all(ds.sha(ds.read_regular(row['file'],ds.MAX_APK))==row['sha256']
                    for inventory in (self.checked['original'],self.checked['diagnosticBuild']) for row in inventory['packages'].values()))]:
            try:self.report[label]=check()
            except BaseException as error:
                self.report[label]=False;errors.append(label+': '+type(error).__name__+': '+str(error)[:512])
        try:
            if self.remaining()<=0:raise TimeoutError('no outer budget for final variant verification')
            pins=self.inputs
            self.report['variantUnchanged']=ds.verify_variant(self.checked,pins['variantProof']['path'],pins['variantProof']['sha256'],
                pins['baseManifest']['path'],pins['baseManifest']['sha256'],pins['originalManifest']['path'],
                pins['originalManifest']['sha256'],timeout_seconds=min(90,self.remaining()))==self.plan['variant']
        except BaseException as error:
            self.report['variantUnchanged']=False;errors.append('variantUnchanged: '+type(error).__name__+': '+str(error)[:512])
        self.report['withinDeadline']=self.remaining()>0
        self.report.update(state='closed',finishedAt=dt.datetime.now(dt.timezone.utc).isoformat(),elapsedSeconds=time.monotonic()-self.started)
        try:self.artifacts()
        except BaseException as error:errors.append(type(error).__name__+': '+str(error)[:512])
        self.report['closeErrors']=errors;self.save()
        if errors:raise ValueError('; '.join(errors))
        if not all(self.report[k] for k in ('inputsUnchanged','inputManifestUnchanged','sourceUnchanged','sealedApksUnchanged','variantUnchanged','withinDeadline')):
            raise ValueError('diagnostic provenance changed')


def run_window(session):
    """Ordering only; session methods reuse the sealed and workload helpers."""
    report = session.report
    armed = False
    collected = False
    try:
        session.preflight()
        session.stage()
        # Arm before install; even a partially failed arm requires checked restore.
        armed = True
        session.arm()
        session.install()
        session.baseline()
        session.prepare_inner()
        if session.remaining() < INNER_SECONDS + RESTORE_RESERVE:
            raise TimeoutError('insufficient outer budget for inner trial and module rollback')
        session.inner()
        session.collect()
        collected = True
    except (Exception, KeyboardInterrupt) as error:
        report.setdefault('error', type(error).__name__ + ': ' + str(error)[:2048])
    finally:
        if armed:
            if not collected:
                try:session.collect()
                except (Exception, KeyboardInterrupt) as error:
                    report['traceError'] = type(error).__name__ + ': ' + str(error)[:2048]
            try:
                session.restore()
                if session.host_restored():session.verify_original()
                else:report['workloadRecoveryPending'] = True
            except (Exception, KeyboardInterrupt) as error:
                report['recoveryError'] = type(error).__name__ + ': ' + str(error)[:2048]
            if report.get('moduleRestored') is True:
                try:session.disarm()
                except (Exception, KeyboardInterrupt) as error:
                    report['watchdogCleanupError'] = type(error).__name__ + ': ' + str(error)[:2048]
        try:session.close()
        except (Exception, KeyboardInterrupt) as error:
            report['cleanupError'] = type(error).__name__ + ': ' + str(error)[:2048]
        report['complete'] = (report.get('moduleRestored') is True
            and report.get('originalWorkloadRestored') is True and report.get('innerComplete') is True
            and report.get('traceComplete') is True and report.get('watchdogExited') is True
            and report.get('childrenStopped') is True
            and not any(report.get(key) for key in ('error', 'traceError', 'recoveryError', 'watchdogCleanupError', 'cleanupError')))
        session.save()
    return 0 if report['complete'] else 1


def main(argv=None,lock_descriptor=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--phase',choices=('plan','run'),required=True)
    parser.add_argument('--input',required=True);parser.add_argument('--input-sha256',required=True)
    parser.add_argument('--out',required=True);parser.add_argument('--maintenance',action='store_true')
    args=parser.parse_args(argv)
    if args.phase=='run' and (not args.maintenance or sys.platform!='linux' or os.geteuid()!=0):
        parser.error('explicit maintenance and owned WSL Linux root required')
    started=time.monotonic();plan=load_plan(args.input,args.input_sha256)
    if lock_descriptor is not None:verify_target_lock(plan['profile'],lock_descriptor)
    out=hp.path_no_links(args.out)
    if out.is_relative_to(RIG.parent):parser.error('new private evidence directory required outside public source')
    out.mkdir(parents=True,mode=0o700,exist_ok=False)
    if args.phase=='plan':
        report=dict(schema=1,case='sticky-decision-window',phase='plan',state='closed',complete=True,
            diagnostic=True,acceptance=False,coldAccepted=False,vmAccess=False,installed=False,
            inputManifest=plan['inputManifest'],inputs=plan['inputs'],toolHashes=plan['toolHashes'],
            variant=plan['variant'],workloadPlan=plan['scope'],elapsedSeconds=time.monotonic()-started)
        hp.save_report(out/'result.json',report);return 0
    session=None;finished=False
    try:
        with target_lock(plan['profile']) if lock_descriptor is None else contextlib.nullcontext(lock_descriptor) as lease:
            verify_target_lock(plan['profile'],lease)
            session=Session(plan,out,lease)
            code=run_window(session)
            finished=True
        return code
    except (Exception,KeyboardInterrupt) as error:
        if session is None:raise
        message=type(error).__name__+': '+str(error)[:2048]
        session.report.update(complete=False,state='closed')
        session.report['lockCleanupError' if finished else 'controllerError']=message
        session.report.setdefault('error',message)
        session.save()
        return 1


if __name__=='__main__':raise SystemExit(main())
