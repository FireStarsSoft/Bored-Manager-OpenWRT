"""Strict parser and owned-controller regression; fixtures do not qualify a VM."""
import ast
import contextlib
import copy
import hashlib
import json
import os
import pathlib
import runpy
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import sampled_ubusd_queue as queue
from rig_runner import save_json

RIG=pathlib.Path(__file__).parent
BOOT='11111111-2222-3333-4444-555555555555'


def records():
    return [dict(sample=0,atMonotonic=10.000000000,readMs=0.100000,stable=True,clients=3,
        queues=[dict(clientId=100,fd=6,txqBytes=17,txqOffset=4),dict(clientId=200,fd=8,txqBytes=23,txqOffset=0)],
        queuedClients=2,totalTxqBytes=40,maxTxqBytes=23),
        dict(sample=1,atMonotonic=10.100000000,readMs=0.200000,stable=True,clients=2,
        queues=[],queuedClients=0,totalTxqBytes=0,maxTxqBytes=0),
        dict(complete=True,samples=2,stableSamples=2,maxReadMs=0.200000,intervalMs=100,
        pid=1038,startTicks=2**63+123,memoryMethod=queue.MEMORY_METHOD)]


def encode(rows):return ('\n'.join(json.dumps(row,separators=(',',':'),allow_nan=False) for row in rows)+'\n').encode()
def analyze(rows):return queue.analyze(encode(rows),samples=2,interval_ms=100,pid=1038,start_ticks=2**63+123)


class QueueParserTests(unittest.TestCase):
    def test_all_clients_sampled_bytes_include_queued_clients_only_in_details_and_keep_units(self):
        rows=records();original=copy.deepcopy(rows);proof=analyze(rows)
        self.assertEqual(proof['metric']['maximumObservedBytes'],40)
        self.assertEqual(proof['metric']['unit'],'bytes')
        self.assertEqual(proof['metric']['endpoint'],'ubusd:all-clients:txq_len')
        self.assertEqual(proof['samples'][0]['clients'],3)
        self.assertEqual(proof['samples'][0]['queuedClients'],2)
        self.assertEqual(proof['startTicks'],str(2**63+123))
        self.assertEqual(proof['samples'][0]['atMonotonicNs'],'10000000000')
        self.assertEqual(proof['maxReadNs'],200000)
        self.assertTrue(proof['measurementComplete']);self.assertFalse(proof['globalNotifyAccepted'])
        self.assertFalse(proof['current500Wan1000LanAccepted']);self.assertFalse(proof['metric']['atomicSnapshot'])
        self.assertFalse(proof['metric']['continuousPeak']);self.assertIsNone(proof['deliveryDrop'])
        self.assertEqual(proof['kernelQueues']['state'],'unread');self.assertIsNone(proof['kernelQueues']['value'])
        self.assertEqual(rows,original)

    def test_real_retained_quiet_window_replays_all_thirty_rows(self):
        raw=REAL_RAW
        proof=queue.analyze(raw,samples=30,interval_ms=100,pid=1038,start_ticks=586)
        self.assertEqual(len(proof['samples']),30);self.assertEqual(proof['maxReadNs'],620349)
        self.assertEqual(proof['metric']['maximumObservedBytes'],0)
        self.assertIsNone(proof['deliveryDrop']);self.assertFalse(proof['globalNotifyAccepted'])
        self.assertEqual(proof['raw']['sha256'],hashlib.sha256(raw).hexdigest())

    def test_uint64_epoch_is_exact_and_bool_fractional_or_overflow_refused(self):
        for epoch in (1,2**53+1,2**63+123,2**64-1):
            rows=records();rows[-1]['startTicks']=epoch
            proof=queue.analyze(encode(rows),samples=2,interval_ms=100,pid=1038,start_ticks=epoch)
            self.assertEqual(proof['startTicks'],str(epoch))
        for epoch in (True,0,-1,1.0,2**64):
            with self.subTest(epoch=epoch),self.assertRaises(ValueError):
                queue.analyze(encode(records()),samples=2,interval_ms=100,pid=1038,start_ticks=epoch)

    def test_unstable_missing_extra_truncated_duplicate_json_and_nonfinite_are_fatal(self):
        raw=encode(records())
        bad=[b'',raw[:-1],raw+b'{}\n',raw.split(b'\n',1)[1:],b'{}\n{}\n{}\n',
            raw.replace(b'"stable":true',b'"stable":false',1),
            raw.replace(b'"sample":0',b'"sample":0,"sample":0',1),
            raw.replace(b'10.0',b'NaN',1),raw.replace(b'10.0',b'Infinity',1),b'x'*(queue.MAX_RAW+1)]
        for body in bad:
            with self.subTest(body=body[:40]),self.assertRaises(ValueError):
                queue.analyze(body,samples=2,interval_ms=100,pid=1038,start_ticks=2**63+123)

    def test_footer_identity_count_method_and_read_cost_must_match(self):
        changes=dict(complete=False,samples=3,stableSamples=1,intervalMs=101,pid=1039,
            startTicks=2**63+124,memoryMethod='process_vm_readv',maxReadMs=0.3)
        for key,value in changes.items():
            with self.subTest(key=key),self.assertRaises(ValueError):
                rows=records();rows[-1][key]=value;analyze(rows)

    def test_inconsistent_sums_counts_duplicate_ids_or_fds_and_invalid_ranges_refuse(self):
        changes=[lambda r:r[0].__setitem__('totalTxqBytes',41),lambda r:r[0].__setitem__('maxTxqBytes',24),
            lambda r:r[0].__setitem__('queuedClients',1),lambda r:r[0].__setitem__('clients',1),
            lambda r:r[0]['queues'][1].__setitem__('clientId',100),lambda r:r[0]['queues'][1].__setitem__('fd',6),
            lambda r:r[0]['queues'][0].__setitem__('fd',-1),lambda r:r[0]['queues'][0].__setitem__('fd',1048577),
            lambda r:r[0]['queues'][0].__setitem__('clientId',2**32),lambda r:r[0]['queues'][0].__setitem__('txqOffset',-1),
            lambda r:r[0]['queues'][0].__setitem__('txqBytes',0),lambda r:r[0]['queues'][0].__setitem__('txqBytes',1048577),
            lambda r:r[0].__setitem__('clients',32769),lambda r:r[0].__setitem__('totalTxqBytes',True),
            lambda r:r[0].__setitem__('sample',True),lambda r:r[0]['queues'][0].__setitem__('fd',6.0)]
        for change in changes:
            with self.subTest(change=change),self.assertRaises(ValueError):
                rows=records();change(rows);analyze(rows)

    def test_clock_precision_sequence_interval_and_actual_ten_second_limit_refuse(self):
        changes=[lambda r:r[0].__setitem__('atMonotonic',0),lambda r:r[1].__setitem__('atMonotonic',10.0),
            lambda r:r[1].__setitem__('atMonotonic',10.099),lambda r:r[1].__setitem__('sample',0),
            lambda r:r[0].__setitem__('atMonotonic',10.0000000001),lambda r:r[0].__setitem__('readMs',0.0000001),
            lambda r:r[0].__setitem__('readMs',-0.1),lambda r:r[1].__setitem__('atMonotonic',20.0)]
        for change in changes:
            with self.subTest(change=change),self.assertRaises(ValueError):
                rows=records();change(rows);analyze(rows)
        rows=records();rows[1]['atMonotonic']=19.9998
        self.assertEqual(analyze(rows)['actualCaptureNs'],10_000_000_000)
        rows[1]['atMonotonic']=19.999800001
        with self.assertRaisesRegex(ValueError,'actual capture'):analyze(rows)

    def test_bounds_leave_final_read_room_and_do_not_accept_bool_settings(self):
        self.assertEqual(queue.limits(),(30,100))
        for samples,interval in ((0,100),(101,100),(True,100),(1,True),(1,9),(1,1001),(11,1000)):
            with self.subTest(samples=samples,interval=interval),self.assertRaises(ValueError):queue.limits(samples,interval)

    def test_only_named_endpoints_and_retained_binary_are_admitted(self):
        for role,name,port,basename in (('scale','bm-scale-s500',2222,'bm-rig'),('upgrade','bm-upgrade-acceptance',2223,'bm-upgrade-acceptance')):
            profile=dict(role=role,name=name,host='127.0.0.1',port=port,rigRoot=str(pathlib.Path(tempfile.gettempdir())/basename))
            self.assertEqual(queue.target(profile),name)
            for key,value in (('name','foreign'),('port',22),('host','192.0.2.1'),('role','router')):
                with self.subTest(key=key),self.assertRaises(ValueError):queue.target({**profile,key:value})
        with self.assertRaises(ValueError):queue.probe_input(__file__)


def census():
    identity=dict(type='file',dev=dict(major=8,minor=1),inode=500,uid=0,gid=0,mode=493,nlink=1,size=64,mtime=1,ctime=1)
    def pin(path,sha='1'*64):return dict(path=path,sha256=sha,identity=copy.deepcopy(identity))
    return dict(schema=1,bootId=BOOT,hostname='bm-upgrade-acceptance',kernel=queue.KERNEL,architecture='x86_64',
        ubusd=dict(pid=1038,startTicks=str(2**63+123),exe='/sbin/ubusd',uids=[81]*4,argvSha256='2'*64,binary=pin('/sbin/ubusd',queue.UBUSD_SHA256)),
        configs=[pin('/etc/config/network')],firmware=[pin(path) for path in ('/sbin/netifd','/usr/bin/ucode','/usr/lib/ucode/fs.so','/usr/lib/ucode/ubus.so','/lib/apk/db/installed')])


class QueueGuardTests(unittest.TestCase):
    def test_census_preserves_uint64_epoch_and_nonroot_daemon_identity(self):
        body=census();self.assertEqual(queue.census_value(json.dumps(body).encode(),'bm-upgrade-acceptance'),body)
        changes=[lambda r:r['ubusd'].__setitem__('uids',[0]*4),lambda r:r['ubusd'].__setitem__('uids',[81,81,81,82]),
            lambda r:r.__setitem__('kernel','foreign'),lambda r:r.__setitem__('architecture','aarch64'),
            lambda r:r['ubusd']['binary'].__setitem__('sha256','0'*64),lambda r:r['ubusd'].__setitem__('startTicks',str(2**64)),
            lambda r:r['firmware'].pop(),lambda r:r['configs'][0]['identity'].__setitem__('nlink',2),
            lambda r:r['configs'][0]['identity'].__setitem__('inode',True),lambda r:r['configs'].append(copy.deepcopy(r['configs'][0]))]
        for change in changes:
            with self.subTest(change=change),self.assertRaises(ValueError):
                row=census();change(row);queue.census_value(json.dumps(row).encode(),'bm-upgrade-acceptance')

    def test_guard_rechecks_lease_inputs_source_host_and_qemu(self):
        window=queue.QueueWindow.__new__(queue.QueueWindow)
        window.profile={};window.lease=42;window.vm=SimpleNamespace(profile={},ownership=lambda:None)
        window.tools={'tool':'a'};window.host={'boot':'b'};window.qemu={'pid':3}
        window.probe_pin={'path':'probe','sha256':'c'};window.inputs={}
        with patch.object(queue,'verify_target_lock'),patch.object(queue,'source_hashes',return_value=window.tools),\
                patch.object(queue,'host_identity',return_value=window.host),patch.object(queue,'qemu_epoch',return_value=window.qemu),\
                patch.object(queue,'probe_input',return_value=(b'',window.probe_pin)):
            window.guard()
            for name,value in (('source_hashes',{}),('host_identity',{}),('qemu_epoch',{}),('probe_input',(b'',{}))):
                with self.subTest(name=name),patch.object(queue,name,return_value=value),self.assertRaises(ValueError):window.guard()
            with patch.object(queue,'verify_target_lock',side_effect=ValueError('expired lease')),self.assertRaisesRegex(ValueError,'expired lease'):window.guard()
            window.vm.profile['port']=2223
            with self.assertRaisesRegex(ValueError,'profile/tool source drift'):window.guard()

    def test_close_removes_only_verified_staged_helper_and_keeps_failure_fatal(self):
        for fault in (None,'metadata','remove','closing','guard'):
            with self.subTest(fault=fault):
                events=[];window=queue.QueueWindow.__new__(queue.QueueWindow)
                window.created=True;window.prepare_attempted=True;window.staged={'owned':1}
                window.directory={'inode':1}
                window.vm=SimpleNamespace(remote='/tmp/bm-rig-transition-1',save=lambda:events.append('save'))
                window.row=dict(collectionComplete=True,measurementComplete=True,sourceInputsUnchanged=False)
                def operation(name,result=None):
                    events.append(name)
                    if fault==name:raise ValueError(name+' fault')
                    return result
                window.metadata=lambda label:operation('metadata')
                window.remove_owned=lambda:operation('remove')
                window.command=lambda *args:operation('absent')
                window.census=lambda label:operation('closing',{})
                window.guard=lambda:operation('guard')
                if fault:
                    with self.assertRaises(ValueError):window.close()
                    self.assertFalse(window.row['complete']);self.assertFalse(window.row['measurementComplete'])
                    self.assertFalse(window.row['cleanup']['complete'])
                    if fault=='metadata':self.assertNotIn('remove',events)
                else:
                    window.close();self.assertTrue(window.row['complete'])
                    self.assertEqual(events,['metadata','remove','absent','closing','guard','save'])

    def test_ambiguous_prepare_or_partial_staging_never_claims_cleaned(self):
        for created in (False,True):
            events=[];window=queue.QueueWindow.__new__(queue.QueueWindow)
            window.created=created;window.prepare_attempted=True;window.staged=None
            window.directory=None
            window.vm=SimpleNamespace(remote='/tmp/bm-rig-transition-1',save=lambda:None)
            window.row=dict(collectionComplete=False,measurementComplete=False,sourceInputsUnchanged=False)
            window.guard=lambda:None
            window.empty_directory=lambda label:(_ for _ in ()).throw(ValueError('partial helper not verified'))
            window.command=lambda *args:events.append('remove')
            with self.assertRaises(ValueError):window.close()
            self.assertEqual(events,[]);self.assertFalse(window.row['cleanup']['complete'])


class QueueCliTests(unittest.TestCase):
    def tool(self):return runpy.run_path(str(RIG/'measure-notify-vm.py'))['main']

    def fixture(self,root,role='upgrade'):
        name,port,basename=('bm-upgrade-acceptance',2223,'bm-upgrade-acceptance') if role=='upgrade' else ('bm-scale-s500',2222,'bm-rig')
        path=root/'profile.json';path.write_text(json.dumps(dict(schema=1,role=role,name=name,host='127.0.0.1',port=port,rigRoot=str(root/basename))))
        return path

    def test_missing_pins_conflicting_modes_and_maintenance_refuse_before_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);profile=self.fixture(root);out=root/'out';main=self.tool()
            for flags in ([],['--mode','backlog','--maintenance'],['--queue-probe','missing','--maintenance'],
                    ['--mode','reconnect','--maintenance'],['--mode','backlog','--queue-probe','missing','--maintenance','--seconds','9']):
                with self.subTest(flags=flags),self.assertRaises((SystemExit,ValueError,FileNotFoundError)):
                    main(['--profile',str(profile),'--out',str(out),*flags])
                self.assertFalse(out.exists())

    def test_default_passive_and_reconnect_still_refuse_upgrade(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);profile=self.fixture(root);out=root/'out';main=self.tool()
            for flags in ([],['--mode','passive'],['--mode','reconnect','--wire-clients','a','--wire-sha256','b','--peer-profile','c','--peer-profile-sha256','d']):
                with self.subTest(flags=flags),self.assertRaises(SystemExit):main(['--profile',str(profile),'--out',str(out),'--maintenance','--plan',*flags])
                self.assertFalse(out.exists())

    def test_plan_has_no_vm_contact_and_reports_only_queue_scope(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);profile=self.fixture(root);out=root/'out';main=self.tool()
            with patch.object(queue,'probe_input',return_value=(b'probe',dict(sha256=queue.PROBE_SHA256))),\
                    patch.dict(main.__globals__,target_lock=lambda *args:(_ for _ in ()).throw(AssertionError('VM contact'))):
                code=main(['--profile',str(profile),'--out',str(out),'--mode','backlog','--queue-probe','pinned','--maintenance','--plan'])
            report=json.loads((out/'result.json').read_text());self.assertEqual(code,0)
            self.assertEqual((report['target'],report['ssh']),('bm-upgrade-acceptance','127.0.0.1:2223'))
            self.assertEqual((report['samples'],report['intervalMs']),(30,100));self.assertTrue(report['planReady'])
            self.assertFalse(report['complete']);self.assertFalse(report['measurementComplete'])
            self.assertFalse(report['globalNotifyAccepted']);self.assertTrue(all(value is None for value in report['metrics'].values()))

    def test_actual_controller_finally_closes_failed_capture_and_rejects_cleanup_or_fence_failure(self):
        for fault in ('collect','close','final-guard',None):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                root=pathlib.Path(directory);profile=self.fixture(root);out=root/'out';main=self.tool();events=[]
                class Window:
                    def __init__(self,vm,*args,**kw):self.row=dict(complete=False);self.vm=vm
                    def collect(self):
                        events.append('collect')
                        if fault=='collect':raise ValueError('primary collect')
                    def close(self):
                        events.append('close');self.row['complete']=fault!='collect'
                        self.vm.save()
                        if fault=='close':raise ValueError('cleanup failure')
                    def guard(self):
                        events.append('guard')
                        if fault=='final-guard':raise ValueError('closing fence')
                @contextlib.contextmanager
                def lease(profile):events.append('lease');yield 42;events.append('released')
                with patch.object(queue,'probe_input',return_value=(b'probe',dict(sha256=queue.PROBE_SHA256))),\
                        patch.object(queue,'QueueWindow',Window),patch.dict(main.__globals__,target_lock=lease,
                            os=SimpleNamespace(name='posix',geteuid=lambda:0,replace=os.replace)):
                    code=main(['--profile',str(profile),'--out',str(out),'--mode','backlog','--queue-probe','pinned','--maintenance'])
                report=json.loads((out/'result.json').read_text());self.assertIn('close',events)
                self.assertEqual(events[-1],'released');self.assertEqual(code,0 if fault is None else 1)
                self.assertEqual(report['measurementComplete'],fault is None);self.assertFalse(report['globalNotifyAccepted'])
                self.assertTrue(all(value is None for value in report['metrics'].values()))
                if fault=='final-guard':self.assertTrue((out/'unclosed-result.json').exists())


@unittest.skipUnless(os.name=='posix','bounded transport requires POSIX')
class QueueLocalTransportTests(unittest.TestCase):
    def test_actual_bounded_transport_retains_success_and_overflow_prefix(self):
        for oversized in (False,True):
            with self.subTest(oversized=oversized),tempfile.TemporaryDirectory() as directory:
                root=pathlib.Path(directory);window=queue.QueueWindow.__new__(queue.QueueWindow);events=[]
                source="import sys;sys.stdout.write('"+('x'*256 if oversized else 'ok')+"');sys.stderr.write('bm-decision-command rc=0\\n')"
                window.vm=SimpleNamespace(ssh=[sys.executable,'-c',source],out=root,save=lambda:None)
                window.row=dict(commands=[]);window.deadline=time.monotonic()+5;window.guard=lambda:events.append('guard')
                if oversized:
                    with self.assertRaisesRegex(ValueError,'output exceeds'):window.command('local',['/bin/true'],cap=128,seconds=1)
                else:self.assertEqual(window.command('local',['/bin/true'],cap=128,seconds=1),b'ok')
                record=window.row['commands'][0]
                self.assertEqual(record['state'],'finished');self.assertTrue(record['cleanup']['stopped'])
                self.assertEqual(record['stdout']['sha256'],hashlib.sha256((root/'local.stdout').read_bytes()).hexdigest())
                self.assertTrue((root/'local.stderr').exists());self.assertGreaterEqual(len(events),1)


class QueueGuestSyntaxTests(unittest.TestCase):
    def test_all_fixed_guest_ucode_sources_compile_with_actual_pinned_runtime(self):
        runtime=os.environ.get('UCODE_BIN') or shutil.which('ucode')
        self.assertTrue(runtime,'whole POSIX gate must supply actual UCODE_BIN')
        argv=[runtime]
        if os.environ.get('UCODE_FS_DIR'):argv+=['-L',os.environ['UCODE_FS_DIR']+'/*.so']
        tree=ast.parse(pathlib.Path(queue.__file__).read_text())
        fragments=[queue.CENSUS]
        for node in ast.walk(tree):
            if isinstance(node,ast.FunctionDef) and node.name in ('metadata','empty_directory','remove_owned'):
                assignments=[part for part in ast.walk(node) if isinstance(part,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='source' for t in part.targets)]
                self.assertEqual(len(assignments),1);fragments.append(ast.literal_eval(assignments[0].value))
        self.assertEqual(len(fragments),4)
        with tempfile.TemporaryDirectory() as directory:
            for index,source in enumerate(fragments):
                path=pathlib.Path(directory)/('guest-'+str(index)+'.uc');path.write_text(source)
                result=subprocess.run([*argv,'-c',str(path),'-o',str(path)+'.out'],capture_output=True,timeout=5)
                self.assertEqual(result.returncode,0,result.stderr)


REAL_RAW = b'''{"sample":0,"atMonotonic":37726.279379908,"readMs":0.030091,"stable":true,"clients":12,"queues":[],"queuedClients":0,"totalTxqBytes":0,"maxTxqBytes":0}
{"sample":1,"atMonotonic":37726.379475588,"readMs":0.176863,"stable":true,"clients":12,"queues":[],"queuedClients":0,"totalTxqBytes":0,"maxTxqBytes":0}
{"sample":2,"atMonotonic":37726.479572042,"readMs":0.065993,"stable":true,"clients":12,"queues":[],"queuedClients":0,"totalTxqBytes":0,"maxTxqBytes":0}
{"sample":3,"atMonotonic":37726.579663080,"readMs":0.066451,"stable":true,"clients":12,"queues":[],"queuedClients":0,"totalTxqBytes":0,"maxTxqBytes":0}
{"sample":4,"atMonotonic":37726.679748651,"readMs":0.065290,"stable":true,"clients":12,"queues":[],"queuedClients":0,"totalTxqBytes":0,"maxTxqBytes":0}
{"sample":5,"atMonotonic":37726.779881344,"readMs":0.206250,"stable":true,"clients":12,"queues":[],"queuedClients":0,"totalTxqBytes":0,"maxTxqBytes":0}
{"sample":6,"atMonotonic":37726.880053254,"readMs":0.216758,"stable":true,"clients":12,"queues":[],"queuedClients":0,"totalTxqBytes":0,"maxTxqBytes":0}
{"sample":7,"atMonotonic":37726.980183711,"readMs":0.069767,"stable":true,"clients":12,"queues":[],"queuedClients":0,"totalTxqBytes":0,"maxTxqBytes":0}
{"sample":8,"atMonotonic":37727.080277705,"readMs":0.255097,"stable":true,"clients":12,"queues":[],"queuedClients":0,"totalTxqBytes":0,"maxTxqBytes":0}
{"sample":9,"atMonotonic":37727.180357308,"readMs":0.069950,"stable":true,"clients":12,"queues":[],"queuedClients":0,"totalTxqBytes":0,"maxTxqBytes":0}
{"sample":10,"atMonotonic":37727.280435543,"readMs":0.047916,"stable":true,"clients":12,"queues":[],"queuedClients":0,"totalTxqBytes":0,"maxTxqBytes":0}
{"sample":11,"atMonotonic":37727.380515353,"readMs":0.065760,"stable":true,"clients":12,"queues":[],"queuedClients":0,"totalTxqBytes":0,"maxTxqBytes":0}
{"sample":12,"atMonotonic":37727.480592696,"readMs":0.143082,"stable":true,"clients":12,"queues":[],"queuedClients":0,"totalTxqBytes":0,"maxTxqBytes":0}
{"sample":13,"atMonotonic":37727.580685203,"readMs":0.066101,"stable":true,"clients":12,"queues":[],"queuedClients":0,"totalTxqBytes":0,"maxTxqBytes":0}
{"sample":14,"atMonotonic":37727.680785665,"readMs":0.205331,"stable":true,"clients":12,"queues":[],"queuedClients":0,"totalTxqBytes":0,"maxTxqBytes":0}
{"sample":15,"atMonotonic":37727.780869163,"readMs":0.070630,"stable":true,"clients":12,"queues":[],"queuedClients":0,"totalTxqBytes":0,"maxTxqBytes":0}
{"sample":16,"atMonotonic":37727.881060746,"readMs":0.620349,"stable":true,"clients":12,"queues":[],"queuedClients":0,"totalTxqBytes":0,"maxTxqBytes":0}
{"sample":17,"atMonotonic":37727.981183345,"readMs":0.069966,"stable":true,"clients":12,"queues":[],"queuedClients":0,"totalTxqBytes":0,"maxTxqBytes":0}
{"sample":18,"atMonotonic":37728.081300088,"readMs":0.209134,"stable":true,"clients":12,"queues":[],"queuedClients":0,"totalTxqBytes":0,"maxTxqBytes":0}
{"sample":19,"atMonotonic":37728.181383056,"readMs":0.066823,"stable":true,"clients":12,"queues":[],"queuedClients":0,"totalTxqBytes":0,"maxTxqBytes":0}
{"sample":20,"atMonotonic":37728.281465592,"readMs":0.052805,"stable":true,"clients":12,"queues":[],"queuedClients":0,"totalTxqBytes":0,"maxTxqBytes":0}
{"sample":21,"atMonotonic":37728.381586661,"readMs":0.220215,"stable":true,"clients":12,"queues":[],"queuedClients":0,"totalTxqBytes":0,"maxTxqBytes":0}
{"sample":22,"atMonotonic":37728.481674696,"readMs":0.065553,"stable":true,"clients":12,"queues":[],"queuedClients":0,"totalTxqBytes":0,"maxTxqBytes":0}
{"sample":23,"atMonotonic":37728.581797852,"readMs":0.069240,"stable":true,"clients":12,"queues":[],"queuedClients":0,"totalTxqBytes":0,"maxTxqBytes":0}
{"sample":24,"atMonotonic":37728.681916523,"readMs":0.215483,"stable":true,"clients":12,"queues":[],"queuedClients":0,"totalTxqBytes":0,"maxTxqBytes":0}
{"sample":25,"atMonotonic":37728.782025156,"readMs":0.189960,"stable":true,"clients":12,"queues":[],"queuedClients":0,"totalTxqBytes":0,"maxTxqBytes":0}
{"sample":26,"atMonotonic":37728.882138325,"readMs":0.214546,"stable":true,"clients":12,"queues":[],"queuedClients":0,"totalTxqBytes":0,"maxTxqBytes":0}
{"sample":27,"atMonotonic":37728.982231398,"readMs":0.073208,"stable":true,"clients":12,"queues":[],"queuedClients":0,"totalTxqBytes":0,"maxTxqBytes":0}
{"sample":28,"atMonotonic":37729.082353570,"readMs":0.225820,"stable":true,"clients":12,"queues":[],"queuedClients":0,"totalTxqBytes":0,"maxTxqBytes":0}
{"sample":29,"atMonotonic":37729.182441870,"readMs":0.067839,"stable":true,"clients":12,"queues":[],"queuedClients":0,"totalTxqBytes":0,"maxTxqBytes":0}
{"complete":true,"samples":30,"stableSamples":30,"maxReadMs":0.620349,"intervalMs":100,"pid":1038,"startTicks":586,"memoryMethod":"pread on read-only /proc/PID/mem"}
'''
