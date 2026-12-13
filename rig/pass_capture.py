"""Compose the existing bounded pass observer inside a verified topology lock."""
from pass_observer import analyze
from resource_observer import ResourceCapture
from vm_boot import process as qemu_process
from rig_runner import source_hashes, fingerprint, save_json
from rig_cases import RIG
import json
import hashlib
import os
import pathlib
import re
import stat
import copy
from resource_observer import MAX_BYTES


SETUP_REFERENCE_MAX_BYTES = 1024 * 1024
SETUP_REFERENCE_SCHEMA = 'bm-setup-diagnostic-reference-v1'
SETUP_ARTIFACT_NAMES = ('summary.json', 'guest.jsonl', 'host.jsonl', 'guest.stderr')


def setup_file(path, limit, *, body=False):
    """Read only physical bounded files; large artifacts are hashed, not decoded."""
    path=pathlib.Path(path)
    def identity(value):
        return (value.st_dev,value.st_ino,value.st_size,value.st_mtime_ns,value.st_ctime_ns)
    before=path.lstat()
    if not stat.S_ISREG(before.st_mode) or not 0 <= before.st_size <= limit:
        raise ValueError('bounded physical setup artifact required: '+path.name)
    digest=hashlib.sha256();size=0;chunks=[]
    with path.open('rb') as stream:
        if identity(os.fstat(stream.fileno()))!=identity(before):
            raise ValueError('setup artifact changed before read: '+path.name)
        while True:
            chunk=stream.read(65536)
            if not chunk:break
            size+=len(chunk)
            if size>limit:raise ValueError('setup artifact exceeded byte bound: '+path.name)
            digest.update(chunk)
            if body:chunks.append(chunk)
        if identity(os.fstat(stream.fileno()))!=identity(before):
            raise ValueError('setup artifact changed during read: '+path.name)
    if identity(path.lstat())!=identity(before) or size!=before.st_size:
        raise ValueError('setup artifact changed after read: '+path.name)
    return dict(name=path.name,sha256=digest.hexdigest(),bytes=size), b''.join(chunks) if body else None


def setup_reference_value(result):
    """Project the completed producer result; retain all existing consumer fields."""
    value={key:result.get(key) for key in ('complete','mode','request','diagnosticOnly','calibrated',
        'acceptance','performanceAccepted','enduranceAccepted','inputsUnchanged','toolHashes','observerSourceSha256')}
    value['guest']={key:result.get('guest',{}).get(key) for key in ('collectionComplete',
        'initialLifetimeLeftCensored','mode','initialLifetime','observedWindow','recordingBounds','sha256')}
    value['host']=dict(sha256=result.get('host',{}).get('sha256'))
    return value


def read_setup_reference(path, pin):
    """Decode <=1MiB only; pin the untouched full artifacts by streaming hash.

    The caller pins the source-produced projection receipt. Large JSON is not
    re-decoded here; its exact body/raw provenance remains hash-bound to it.
    """
    path=pathlib.Path(path)
    receipt,body=setup_file(path,SETUP_REFERENCE_MAX_BYTES,body=True)
    if receipt['sha256']!=pin:raise ValueError('setup diagnostic summary pin changed')
    value=json.loads(body)
    if not isinstance(value,dict):raise ValueError('setup diagnostic object required')
    if 'schema' not in value and 'artifacts' not in value:
        return value  # Compatibility: the original bounded direct-summary contract.
    if (value.get('schema')!=SETUP_REFERENCE_SCHEMA or set(value)!={'schema','summary','artifacts'}
            or not isinstance(value.get('summary'),dict) or not isinstance(value.get('artifacts'),dict)
            or set(value['artifacts'])!=set(SETUP_ARTIFACT_NAMES)):
        raise ValueError('setup diagnostic compact reference schema differs')
    for name in SETUP_ARTIFACT_NAMES:
        expected=value['artifacts'][name]
        if (not isinstance(expected,dict) or set(expected)!={'name','sha256','bytes'} or expected['name']!=name
                or type(expected['bytes']) is not int or not 0 <= expected['bytes'] <= MAX_BYTES
                or not isinstance(expected['sha256'],str) or not re.fullmatch('[a-f0-9]{64}',expected['sha256'])):
            raise ValueError('setup diagnostic artifact descriptor differs: '+name)
        actual,_=setup_file(path.parent/name,MAX_BYTES)
        if actual!=expected:raise ValueError('setup diagnostic full artifact pin changed: '+name)
    summary=value['summary']
    if (not isinstance(summary.get('guest'),dict) or not isinstance(summary.get('host'),dict)
            or summary['guest'].get('sha256')!=value['artifacts']['guest.jsonl']['sha256']
            or summary.get('host',{}).get('sha256')!=value['artifacts']['host.jsonl']['sha256']):
        raise ValueError('setup diagnostic raw provenance differs')
    return summary


def diagnostic_budget(samples, interval, minimum_passes):
    if (type(samples) is not int or not 20 <= samples <= 120
            or type(interval) is not int or not 1 <= interval <= 60
            or samples * interval > 840 or type(minimum_passes) is not int or minimum_passes != 0):
        raise ValueError('pass diagnostics require 20..120 samples, at most 840 scheduled seconds and minimum-passes 0')


class PassCapture(ResourceCapture):
    """900-second guest bound; stream/cleanup limits shared with throughput."""
    file_prefix = ''
    guest_script = 'pass-observer.uc'
    stop_environment = 'BM_RIG_OBSERVER_STOP'
    guest_seconds = 900
    host_samples = 925

    def __init__(self, vm, directory, *, setup=False, guard=None, identities=None, boot=None):
        if type(setup) is not bool or (setup and (not callable(guard) or not isinstance(identities, dict) or boot is None)):
            raise ValueError('setup diagnostic requires an observed owner, boot and three daemon identities')
        super().__init__(vm, directory, None, 1)
        self.setup, self.guard = setup, guard
        self.tools=source_hashes() if setup else None
        self.request = dict(mode='setup', seconds=120, boot=boot, identities=identities) if setup else None
        if setup:
            self.stop_environment = 'BM_RIG_OBSERVER_MODE=setup BM_RIG_OBSERVER_SECONDS=120 BM_RIG_OBSERVER_STOP'
            self.host_samples=125
        self.pids.pop('peer')
        self.marker = vm.remote + ('/observer-setup-stop' if setup else '/observer-stop')

    def validate_owner(self):
        if self.guard is not None:self.guard('setup-observer-owner')
        if self.setup and self.tools!=source_hashes():raise ValueError('setup observer source changed')
        self.vm.ownership()
        identity = qemu_process(self.vm.root)
        if identity is None or identity['pid'] != self.pids['qemu']:
            raise ValueError('exact reference QEMU identity required before pass diagnostics')

    def sample_host(self):
        value = super().sample_host()
        # The load rig has one host veth per client. Repeating that complete
        # table for 900 seconds would exhaust the diagnostic byte budget;
        # topology latency needs CPU/scheduling context, not host link totals.
        value.pop('netdev', None)
        value['omitted'] = ['host per-interface byte counters; available in the shorter throughput observer']
        # Retain the original summarize-observer input names as aliases. RAW
        # clock, tick rate and thread counters remain available in the same row.
        value['monotonic'] = value['monotonicMs'] / 1000
        value['qemuStat'] = value['processes']['qemu']['stat']
        return value

    def analyze_guest(self, rows):
        return analyze(rows, setup_request=self.request)

    def poll_host(self):
        if not self.setup:return super().poll_host()
        try:
            with self.file('host.jsonl').open('xb') as stream:
                for _ in range(self.host_samples):
                    body=(json.dumps(self.sample_host())+'\n').encode()
                    if stream.tell()+len(body)>MAX_BYTES:raise ValueError('host setup output exceeded byte bound')
                    stream.write(body);stream.flush()
                    # The setup guest closes on its own schedule. Do not keep
                    # sampling while ordinary DHCP/forwarding proceeds later.
                    if self.process.poll() is not None or self.stop.wait(1):return
                raise ValueError('host setup observer expired')
        except Exception as error:self.errors.append(str(error))

    def finish(self):
        if self.finished is not None:return self.finished
        if self.setup and self.process is not None:
            try:
                # Wait for the requested guest window before the inherited stop
                # and cleanup. A timeout/early exit remains failed evidence.
                self.process.wait(timeout=125)
                self.validate_owner()
            except (Exception, KeyboardInterrupt) as error:
                self.errors.append('setup scheduled close: '+type(error).__name__+': '+str(error))
        result=super().finish()
        if self.setup:
            stderr=self.file('guest.stderr')
            if not stderr.is_file() or stderr.stat().st_size:
                result['complete']=False;result['errors'].append('setup guest stderr missing or nonempty')
            result.update(mode='setup',request=self.request,diagnosticOnly=True,calibrated=False,
                          performanceAccepted=False,enduranceAccepted=False,toolHashes=self.tools,
                          observerSourceSha256=fingerprint(RIG/self.guest_script),inputsUnchanged=self.tools==source_hashes())
            if result['inputsUnchanged'] is not True:
                result['complete']=False;result['errors'].append('setup observer closing source changed')
            save_json(self.file('summary.json'),result)
            self.setup_summary_pin=setup_file(self.file('summary.json'),MAX_BYTES)[0]
            self.setup_summary_reference=copy.deepcopy(setup_reference_value(result))
        return result

    def setup_reference(self):
        """Publish a small handoff after finish; never rewrite/drop full evidence."""
        result=self.finished
        if not self.setup or result is None or result.get('complete') is not True:
            raise ValueError('completed setup diagnostic required before reference')
        artifacts={name:setup_file(self.file(name),MAX_BYTES)[0] for name in SETUP_ARTIFACT_NAMES}
        if artifacts['summary.json']!=getattr(self,'setup_summary_pin',None) or artifacts['guest.stderr']['bytes']!=0:
            raise ValueError('setup diagnostic completed summary/stderr changed')
        value=dict(schema=SETUP_REFERENCE_SCHEMA,summary=self.setup_summary_reference,artifacts=artifacts)
        if (value['summary']['guest']['sha256']!=artifacts['guest.jsonl']['sha256']
                or value['summary']['host']['sha256']!=artifacts['host.jsonl']['sha256']):
            raise ValueError('setup diagnostic producer raw provenance differs')
        body=(json.dumps(value,indent=2,ensure_ascii=False,allow_nan=False)+'\n').encode('utf-8')
        if len(body)>SETUP_REFERENCE_MAX_BYTES:raise ValueError('setup diagnostic reference exceeded byte bound')
        path=self.file('setup-reference.json');save_json(path,value)
        receipt,_=setup_file(path,SETUP_REFERENCE_MAX_BYTES)
        return dict(path=str(path),sha256=receipt['sha256'],bytes=receipt['bytes'])
