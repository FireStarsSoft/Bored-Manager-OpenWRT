"""Bounded extra-subscriber diagnostics; unknown transport metrics stay null."""
import hashlib
import json
import os
import pathlib
import re
import signal
import subprocess
import sys
import time
import uuid

from host_underlay import decode, read_file
from rig_runner import fingerprint, source_hashes, verify_target_lock

MAX_BYTES = 8 * 1024**2
MAX_RECORD = 65536
MAX_EVENTS = 8192
MAX_SECONDS = 10
UNKNOWN = ('netifdPublished', 'brokerDelivered', 'daemonConsumed', 'sourceToConsumeLatencyMs',
           'deliveryDrop', 'backlog', 'kernelOriginLatencyMs')
LIMITED_EXEC = ('import os,resource,sys;resource.setrlimit(resource.RLIMIT_FSIZE,(int(sys.argv[1]),)*2);'
                'os.execvp(sys.argv[2],sys.argv[2:])')


def mono(value):
    if (not isinstance(value, list) or len(value) != 2 or any(type(n) is not int for n in value)
            or value[0] < 0 or not 0 <= value[1] < 1000000000):
        raise ValueError('notify monotonic clock unread')
    return value[0]*1000000000+value[1]


def generation(value):
    if (not isinstance(value, dict) or set(value) != {'bootId', 'pid', 'startTicks'}
            or not isinstance(value.get('bootId'),str)
            or not re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', value['bootId'])
            or type(value.get('pid')) is not int or value['pid'] <= 0
            or not isinstance(value.get('startTicks'), str) or not re.fullmatch(r'[0-9]+', value['startTicks'])):
        raise ValueError('notify observer generation unread')
    return value


def runtime(vm, label):
    """Installed bytes only; this does not establish publisher/broker identity."""
    from decision_session import bounded_command
    paths=('/usr/bin/ucode','/sbin/netifd','/sbin/ubusd')
    row=dict(complete=False)
    vm.report.setdefault('notifyRuntimeReads',[]).append(row)
    value=bounded_command([*vm.ssh,'sha256sum '+' '.join(paths)],timeout=20,stdout_cap=4096,stderr_cap=16384,
        record=row,on_record=lambda unused:vm.save(),out_dir=vm.out,label=label)
    if value['stderr']:raise ValueError('notify installed runtime unread')
    lines=value['stdout'].decode('ascii').splitlines()
    if len(lines)!=len(paths) or any(not re.fullmatch(r'[0-9a-f]{64}  '+re.escape(path),line) for path,line in zip(paths,lines)):
        raise ValueError('notify installed runtime hashes malformed')
    row['complete']=True;vm.save()
    return {path:line[:64] for path,line in zip(paths,lines)}


def analyze(raw, run_id, source_sha, boot):
    """Count only received callbacks. Local sequence/hash is never a wire ID."""
    if (not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_BYTES or not raw.endswith(b'\n')
            or not re.fullmatch(r'[0-9a-f]{32}', run_id or '')
            or not re.fullmatch(r'[0-9a-f]{64}', source_sha or '')):
        raise ValueError('notify capture bytes/expected pins unread')
    lines = raw.splitlines()
    if not 2 <= len(lines) <= MAX_EVENTS+2 or any(not line or len(line) > MAX_RECORD for line in lines):
        raise ValueError('notify line/count cap')
    rows = [decode(line) for line in lines]
    if any(not isinstance(row, dict) for row in rows): raise ValueError('notify row schema unread')
    first, last = rows[0], rows[-1]
    if (first.get('kind') != 'header' or last.get('kind') != 'footer'
            or type(first.get('schema')) is not int or first['schema'] != 1
            or type(last.get('schema')) is not int or last['schema'] != 1
            or first.get('diagnostic') is not True or first.get('runId') != run_id or last.get('runId') != run_id
            or first.get('sourceSha256') != source_sha or first.get('object') != 'network.interface'
            or first.get('clock') != 'CLOCK_MONOTONIC'
            or type(first.get('seconds')) is not int or not 1 <= first['seconds'] <= MAX_SECONDS
            or first.get('limits') != dict(records=MAX_EVENTS, bytes=MAX_BYTES, recordBytes=MAX_RECORD, seconds=MAX_SECONDS)
            or any(type(n) is not int for n in first['limits'].values())
            or generation(first.get('generation')) != generation(last.get('generation'))
            or first['generation']['bootId'] != boot):
        raise ValueError('notify header/footer/source/boot differs')
    events = rows[1:-1]
    if (last.get('complete') is not True or last.get('reason') != 'window-end' or last.get('errors') != []
            or any(type(last.get(key)) is not int or last[key] != len(events) for key in ('attempted', 'stored'))):
        raise ValueError('notify capture incomplete; capture loss is not delivery loss')
    beginning, previous = mono(first.get('mono')), mono(first.get('mono'))
    hashes = []; received = removed = 0
    for sequence, row in enumerate(events, 1):
        stamp = mono(row.get('mono'))
        if type(row.get('sequence')) is not int or row['sequence'] != sequence or stamp < previous:
            raise ValueError('notify capture sequence/clock drift')
        previous = stamp
        value = row.get('payload')
        if not isinstance(value, dict): raise ValueError('notify raw payload unread')
        if row.get('kind') == 'observer-receive':
            if set(value) != {'type', 'data', 'info'} or not isinstance(value['type'], str) or not value['type'] or not isinstance(value['info'], dict):
                raise ValueError('notify callback projection unread')
            received += 1
            body = json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
            hashes.append(hashlib.sha256(body).hexdigest())
        elif row.get('kind') == 'object-remove':
            removed += 1
            raise ValueError('notify aggregate object removed; generation cannot be adopted')
        else: raise ValueError('notify unknown capture stage')
    ending = mono(last.get('mono'))
    if (ending < previous or ending-beginning < first['seconds']*1000000000
            or ending-beginning > (first['seconds']+5)*1000000000):
        raise ValueError('notify closing monotonic bound differs')
    return dict(collectionComplete=True, measurementComplete=False, acceptance=False, liveReady=False,
        observerReceived=received, observerObjectRemovals=removed, duplicatePayloadOccurrences=len(hashes)-len(set(hashes)),
        generation=first['generation'], capturedSeconds=(ending-beginning)/1000000000,
        rawSha256=hashlib.sha256(raw).hexdigest(), rawBytes=len(raw), metrics={key: None for key in UNKNOWN},
        captureWriteLoss=0, subscriberDeliveryLoss=None, historyEvictions=None,
        scope='complete bounded extra-subscriber stream only; callback order/hash is not source identity; delivery/backlog/latency unknown')


class NotifyCapture:
    """Same-process leased collector; only its own SSH child is signalled."""
    def __init__(self, profile, lease, *, guard=None, seconds=10):
        if type(seconds) is not int or not 1 <= seconds <= MAX_SECONDS:
            raise ValueError('notify seconds1..10')
        self.profile, self.lease, self.guard, self.seconds = profile, lease, guard, seconds
        self.child = None; self.row = None; self.finished = False

    def check(self, vm, label):
        verify_target_lock(self.profile, self.lease)
        if vm.profile != self.profile: raise ValueError('notify profile differs from leased controller')
        if hasattr(self,'tools') and source_hashes()!=self.tools:
            raise ValueError('notify controller tools changed')
        if hasattr(self,'script_pin') and read_file(pathlib.Path(self.script_pin['path']),MAX_RECORD)[1]!=self.script_pin:
            raise ValueError('notify observer source changed')
        if self.guard is not None: self.guard.verify(label)
        vm.ownership()
        if hasattr(self,'host_identity'):
            from host_underlay import host_identity, scale_profile
            import vm_boot
            if host_identity()!=self.host_identity or vm_boot.capture(scale_profile(self.profile))!=self.vm_identity:
                raise ValueError('notify host/QEMU generation drift')

    def arm(self, vm, label):
        if self.child is not None or self.row is not None or not re.fullmatch(r'[a-z0-9-]{1,64}', label):
            raise ValueError('notify capture reused/label differs')
        self.check(vm, label+'-before')
        from host_underlay import host_identity, scale_profile
        import vm_boot
        self.host_identity=host_identity();self.vm_identity=vm_boot.capture(scale_profile(self.profile))
        self.vm, self.label = vm, label
        self.tools = source_hashes(); self.run = uuid.uuid4().hex
        self.runtime=runtime(vm,label+'-runtime-before')
        script = pathlib.Path(__file__).with_name('notify-observer.uc')
        self.script_bytes, self.script_pin = read_file(script, MAX_RECORD)
        self.boot = vm.read(label+'-boot', 'cat /proc/sys/kernel/random/boot_id').decode('ascii').strip()
        generation(dict(bootId=self.boot, pid=1, startTicks='0'))
        if not re.fullmatch(r'/tmp/bm-rig-transition-[0-9]+', vm.remote): raise ValueError('notify remote kit differs')
        self.name = 'notify-'+self.run+'.uc'; self.remote = vm.remote+'/'+self.name
        vm.upload(self.name, self.script_bytes)
        vm.run(label+'-syntax', 'ucode -c '+self.remote+' -o '+vm.remote+'/notify-'+self.run+'.compiled',timeout=20)
        self.stdout, self.stderr = vm.out/(label+'-notify.stdout'), vm.out/(label+'-notify.stderr')
        self.row = dict(label=label, complete=False, acceptance=False, mode='extra-subscriber diagnostic',
            runId=self.run, observerSource=self.script_pin, seconds=self.seconds, cleanup=dict(stopped=False))
        vm.report.setdefault('notifyCaptures', []).append(self.row); vm.save()
        command = ('test "$(cat /proc/sys/kernel/random/boot_id)" = '+self.boot+' && '
            'echo "'+self.script_pin['sha256']+'  '+self.remote+'" | sha256sum -c - >/dev/null && '
            'BM_NOTIFY_RUN='+self.run+' BM_NOTIFY_SHA='+self.script_pin['sha256']+' BM_NOTIFY_SECONDS='+str(self.seconds)+
            ' exec ucode '+self.remote)
        self.began = time.monotonic()
        with self.stdout.open('xb') as out, self.stderr.open('xb') as err:
            self.child = subprocess.Popen([sys.executable, '-B', '-c', LIMITED_EXEC, str(MAX_BYTES), *vm.ssh, command],
                stdin=subprocess.DEVNULL, stdout=out, stderr=err, start_new_session=True)
        self.row.update(childPid=self.child.pid, argv=[*vm.ssh,command]); vm.save()
        end = self.began+2
        while time.monotonic() < end:
            with self.stdout.open('rb') as out: prefix = out.readline(MAX_RECORD+1)
            if prefix.endswith(b'\n'):
                header = decode(prefix)
                if (not isinstance(header, dict) or header.get('kind') != 'header' or header.get('runId') != self.run
                        or header.get('sourceSha256') != self.script_pin['sha256']
                        or generation(header.get('generation'))['bootId'] != self.boot):
                    raise ValueError('notify startup receipt differs')
                self.row['startup'] = header
                self.check(vm,label+'-armed'); vm.save(); return self.row
            if self.child.poll() is not None: break
            time.sleep(.01)
        raise RuntimeError('notify subscriber not armed within2s; no mutation permitted')

    def before_mutation(self, vm, label):
        self.check(vm,label+'-before-mutation')
        if (self.child is None or self.child.poll() is not None or self.row is None
                or self.row.get('startup') is None or time.monotonic()>=self.began+self.seconds):
            raise ValueError('notify observation already ended before controlled mutation')

    def finish(self, vm, label):
        if self.finished: return self.row
        self.finished = True
        primary = None
        try:
            if self.child is None: return self.row
            self.child.wait(timeout=max(.01,self.began+self.seconds+5-time.monotonic()))
            raw, pin = read_file(self.stdout, MAX_BYTES); errors, error_pin = read_file(self.stderr, 16384)
            self.row.update(stdout=pin, stderr=error_pin)
            if self.child.returncode != 0: raise ValueError('notify child failed: '+str(self.child.returncode))
            if errors: raise ValueError('notify unread stderr')
            proof = analyze(raw,self.run,self.script_pin['sha256'],self.boot)
            self.check(vm,label+'-closing')
            if (vm.read(label+'-closing-boot','cat /proc/sys/kernel/random/boot_id').decode('ascii').strip()!=self.boot
                    or source_hashes()!=self.tools or read_file(pathlib.Path(self.script_pin['path']),MAX_RECORD)[1]!=self.script_pin):
                raise ValueError('notify boot/source drift')
            if runtime(vm,label+'-runtime-after')!=self.runtime:raise ValueError('notify installed runtime bytes changed')
            vm.run(label+'-closing-source', 'echo "'+self.script_pin['sha256']+'  '+self.remote+'" | sha256sum -c -',timeout=20)
            if read_file(self.stdout, MAX_BYTES)[1]!=pin or read_file(self.stderr,16384)[1]!=error_pin:
                raise ValueError('notify raw artifacts drift')
            self.row.update(proof=proof,installedRuntime=self.runtime,complete=True)
        except (Exception,KeyboardInterrupt) as error:
            primary=error
            if self.row is not None:self.row.update(complete=False,error=type(error).__name__+': '+str(error))
            raise
        finally:
            failures=[]
            if self.child is not None:
                try:
                    if self.child.poll() is None: os.killpg(self.child.pid,signal.SIGKILL)
                    self.child.wait(timeout=3)
                except (OSError,subprocess.TimeoutExpired) as error:failures.append(str(error))
            if self.row is not None:
                for key,path,cap in (('stdout',self.stdout,MAX_BYTES),('stderr',self.stderr,16384)):
                    if key not in self.row:
                        try:self.row[key]=read_file(path,cap)[1]
                        except Exception as error:failures.append(key+' retention: '+str(error))
            if self.row is not None and not failures:
                try:
                    self.check(vm,label+'-cleanup')
                    startup=self.row.get('startup')
                    if startup is not None:
                        vm.run(label+'-guest-exited','test ! -d /proc/'+str(startup['generation']['pid']),timeout=20)
                        self.row['guestObserverExited']=True
                    vm.run(label+'-cleanup-source',
                        'test "$(cat /proc/sys/kernel/random/boot_id)" = '+self.boot+' && '
                        'echo "'+self.script_pin['sha256']+'  '+self.remote+'" | sha256sum -c - >/dev/null && '
                        'rm -f '+self.remote+' '+vm.remote+'/notify-'+self.run+'.compiled',timeout=20)
                except (Exception,KeyboardInterrupt) as error:
                    failures.append('temporary observer cleanup: '+str(error))
            if self.row is not None:
                self.row['cleanup']=dict(stopped=not failures,errors=failures,pendingPid=self.child.pid if failures else None)
                if failures:self.row['complete']=False
                try:vm.save()
                except Exception as error:
                    self.row.update(complete=False,publicationError=str(error))
                    if primary is not None:primary.add_note('notify publication: '+str(error))
                    else:raise
            if failures:
                if primary is not None:primary.add_note('notify cleanup: '+'; '.join(failures))
                else:raise RuntimeError('notify cleanup failed: '+'; '.join(failures))
        return self.row
