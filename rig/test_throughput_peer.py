"""Managed peer wiring through the real throughput controller; no VM or traffic.

Endpoint/namespace operations are fakes. The CLOSED-profile plan/refusal test
uses the existing real-loader synthetic fixture, entirely in a temporary root.
"""
import contextlib
import copy
import io
import json
import pathlib
import runpy
import sys
import tempfile
import types
import unittest
from unittest import mock

from rig_runner import fingerprint

RIG=pathlib.Path(__file__).parent
TOOL=runpy.run_path(str(RIG/'throughput-vm.py'))
BOOT='11111111-2222-3333-4444-555555555555'


class Harness:
    def __init__(self,directory,*,managed=True,plan=False,repeats=1,fault=None):
        self.root=pathlib.Path(directory);self.events=[];self.locked=False;self.processes=[]
        self.managed=managed;self.fault=fault;self.report=None;self.loaded_count=0;self.guard_count=0
        self.profile=self.root/'profile.json';self.wire=self.root/'wire.json';self.activation=self.root/'activation.json'
        self.profile.write_text(json.dumps(dict(schema=1,name='bm-scale-s500',role='scale',
            host='127.0.0.1',port=2222,rigRoot=str(self.root/'owned'))))
        self.wire.write_text('{}');self.activation.write_text('{"fixture":true}')
        self.pin=dict(path=str(self.activation),sha256=fingerprint(self.activation))
        self.out=self.root/'result'
        self.argv=['throughput-vm.py','--profile',str(self.profile),'--out',str(self.out),
            '--wire-clients',str(self.wire),'--wan','500','--lan','1000','--clients','1',
            '--streams','1','--seconds','10','--repeats',str(repeats),'--protocol','tcp','--maintenance']
        if managed:self.argv+=['--peer-profile',str(self.activation),'--peer-profile-sha256',self.pin['sha256']]
        if plan:self.argv+=['--plan']
        self.module=types.ModuleType('peer_profile')
        self.module.load_ordinary_profile=self.load
        harness=self
        class Guard:
            def __init__(self,vm,loaded,lease):
                harness.guard_count+=1
                if not harness.locked or lease!=37 or loaded['pin']!=harness.pin:raise AssertionError('incorrect shared lease/pin')
            def verify(self,label):
                if not harness.locked:raise AssertionError('guard ran outside lock')
                harness.events.append('guard:'+label)
                if harness.fault==label:raise ValueError('managed peer generation/config changed')
                if harness.fault=='pin-drift' and label=='round-1-after':harness.activation.write_text('changed')
                return dict(verified=True,guestBootId=BOOT,peerPid=42,configSha256='1'*64,moduleSha256='2'*64)
        self.module.OrdinaryPeerProfileGuard=Guard
        class VM:
            def __init__(self,profile,out,report):
                self.profile=profile;self.root=harness.root/'owned';self.ssh=['fixture-ssh'];harness.report=report
            def save(self):
                (harness.out/'result.json').write_text(json.dumps(harness.report))
            def ownership(self):
                harness.events.append('ownership')
                if harness.fault=='early':raise RuntimeError('ownership failed')
            def check(self,label,ok):
                if not ok:raise ValueError(label)
            def read(self,label,command):
                if label.endswith('-cpu'):return b'cpu 1 0 1 50 0 0 0 0\n'
                if label.endswith('-mem'):return b'MemTotal: 2048000 kB\nMemAvailable: 1800000 kB\n'
                if label.endswith('-conntrack'):return b'10\n'
                if label=='leases':return b'100\n'
                raise AssertionError('unexpected guest read '+label)
            def call(self,label,obj,method):return dict(rssKb=100)
        class Reader:
            def __init__(self,vm,wan,lan):
                if (wan,lan)!=(500,1000):raise AssertionError('background scope changed')
            def read(self,label):
                harness.events.append('state:'+label)
                if harness.fault=='state' and label=='round-1-state':raise ValueError('client identities/WANs/tables changed')
                return dict(snapshot=dict(boot=BOOT+'\n',config='same',rules='rules',routes='routes',links='links',vlans='vlans'),
                    inventory=dict(sessions=[dict(section='r5101',ip='10.64.0.2')],
                        assignments=[dict(ip='10.10.0.2',mac='02:42:00:00:00:01',wan='r5101',wanIp='10.64.0.2',wanStatus='bound')]))
            def processes(self,*args):return []
        class Neighbor:
            def __init__(self,*args):pass
            def start(self):harness.events.append('neighbors-start')
            def finish(self):
                harness.events.append('neighbors-finish')
                if harness.fault=='neighbor-cleanup':raise RuntimeError('neighbor cleanup failed')
                return True
        self.vm_class,self.reader_class,self.neighbor_class=VM,Reader,Neighbor

    def load(self,path,sha,profile):
        self.loaded_count+=1
        if path!=str(self.activation) or sha!=self.pin['sha256']:raise AssertionError('profile pin changed')
        return dict(pin=self.pin)

    @contextlib.contextmanager
    def lease(self,profile):
        self.locked=True;self.events.append('lock')
        try:yield 37
        finally:self.events.append('unlock');self.locked=False

    def popen(self,argv,**kwargs):
        self.events.append('process:'+('server' if '-s' in argv else 'client'))
        sample=dict(bytes=1000000,bits_per_second=800000,seconds=10,retransmits=2)
        test=dict(protocol='TCP',num_streams=1,reverse=0,omit=0,duration=10)
        port=int(argv[argv.index('-p')+1])
        if '-s' in argv:
            row=dict(socket=6,local_host='10.64.0.1',local_port=port,remote_host='10.64.0.2')
            end=dict(sum_received=sample)
        else:
            row=dict(socket=5,local_host='10.10.0.2',remote_host='10.64.0.1',remote_port=port)
            end=dict(sum_sent=sample)
        kwargs['stdout'].write(json.dumps(dict(start=dict(test_start=test,connected=[row]),end=end)).encode())
        kwargs['stdout'].flush()
        proc=mock.Mock(returncode=0);proc.poll.return_value=0;proc.wait.return_value=0
        if self.fault=='exit-observation':
            def poll():
                if 'stop' in self.events:raise OSError('owned child exit observation failed')
                return 0
            proc.poll.side_effect=poll
        self.processes.append(proc);return proc

    def stop(self,proc):
        self.events.append('stop')
        if self.fault=='stop-cleanup':raise OSError('owned child cleanup failed')

    def execute(self,*,module=None):
        binary=self.root/'iperf3';binary.write_bytes(b'fixture iperf3')
        reservation=mock.MagicMock();reservation.__enter__.return_value=reservation
        reservation.getsockname.return_value=('10.64.0.1',5201)
        read_text=pathlib.Path.read_text
        def local_text(path,*args,**kwargs):
            if str(path)=='/proc/stat':return 'cpu 1 0 1 50 0 0 0 0\n'
            if str(path)=='/proc/meminfo':return 'MemTotal: 2048000 kB\nMemAvailable: 1800000 kB\n'
            return read_text(path,*args,**kwargs)
        original_import=__import__
        def importing(name,*args,**kwargs):
            if not self.managed and name=='peer_profile':raise AssertionError('normal mode imported managed helper')
            return original_import(name,*args,**kwargs)
        patches=dict(LabSession=self.vm_class,ReferenceState=self.reader_class,NeighborWatch=self.neighbor_class,
            target_lock=self.lease,host_context=lambda:{},inspect_client=lambda row,*args:dict(row,namespace='fixture'),
            verified_clients=lambda *args:[dict(ip='10.10.0.2',mac='02:42:00:00:00:01')],active_leases=lambda *args:{},
            read_peer_state=lambda *args:dict(pid=42,read=True),listening=lambda *args:True,stop_owned=self.stop,
            cpu_summary=lambda *args:{},cpu_load=lambda *args:{},
            aggregate_window=lambda *args:dict(attempts=2,unread=0,errors=0,clockErrors=0,overBudget=0),distribution=lambda *args:{})
        def kernel(*args,**kwargs):
            self.events.append('kernel')
            if kwargs!={'require_recreated':False}:raise AssertionError('strict kernel oracle changed')
            return dict(wanCount=500,lanCount=1000)
        patches['kernel_proof']=kernel
        with (mock.patch.dict(TOOL['main'].__globals__,patches),mock.patch.dict(sys.modules,{'peer_profile':module or self.module}),
              mock.patch('builtins.__import__',side_effect=importing),mock.patch.object(sys,'argv',self.argv),
              mock.patch.object(TOOL['subprocess'],'Popen',side_effect=self.popen),
              mock.patch.object(TOOL['subprocess'],'check_output',side_effect=[str(binary)+'\n','iperf3 fixture']),
              mock.patch.object(TOOL['socket'],'socket',return_value=reservation),
              mock.patch.object(pathlib.Path,'read_text',autospec=True,side_effect=local_text),
              mock.patch.object(TOOL['os'],'geteuid',return_value=0),contextlib.redirect_stdout(io.StringIO())):
            return TOOL['main']()


class ThroughputPeerTests(unittest.TestCase):
    def test_success_brackets_each_round_and_cleanup_inside_same_lock(self):
        with tempfile.TemporaryDirectory() as d:
            h=Harness(d,repeats=2);self.assertEqual(h.execute(),0)
            checks=h.report['peerProfile']['checks']
            self.assertEqual([v['label'] for v in checks],['initial','round-1-before','round-1-after',
                'round-2-before','round-2-after','cleanup-before','cleanup-after'])
            self.assertTrue(all(v['verified'] for v in checks));self.assertTrue(h.report['complete'])
            self.assertEqual(h.report['offeredMbpsPerStream'],None)
            self.assertEqual(h.report['peerProfile']['pin'],h.pin)
            self.assertIn('peer_profile.py',h.report['toolHashes']);self.assertIn('host_peer.py',h.report['toolHashes'])
            self.assertLess(h.events.index('guard:initial'),h.events.index('ownership'))
            self.assertLess(h.events.index('guard:round-1-before'),h.events.index('process:server'))
            self.assertLess(h.events.index('guard:cleanup-after'),h.events.index('unlock'))

    def test_initial_or_before_round_drift_starts_no_traffic(self):
        for fault in ('initial','round-1-before'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d:
                h=Harness(d,fault=fault);self.assertEqual(h.execute(),1)
                self.assertFalse(h.report['complete']);self.assertFalse(h.processes)
                self.assertTrue(any(v['label']=='cleanup-after' for v in h.report['peerProfile']['checks']))
                failed=[v for v in h.report['peerProfile']['checks'] if v['label']==fault][0]
                self.assertFalse(failed['verified']);self.assertIn('generation/config changed',failed['error'])

    def test_after_round_drift_remains_failed_even_if_final_identity_recovers(self):
        with tempfile.TemporaryDirectory() as d:
            h=Harness(d,fault='round-1-after');self.assertEqual(h.execute(),1)
            self.assertFalse(h.report['rounds'][0]['complete']);self.assertFalse(h.report['complete'])
            self.assertTrue(h.report['processesExited']);self.assertEqual(h.events.count('stop'),2)
            self.assertTrue(h.report['peerProfile']['checks'][-1]['verified'])
            self.assertIn('generation/config changed',h.report['error'])

    def test_workload_failure_and_cleanup_drift_keep_original_error(self):
        with tempfile.TemporaryDirectory() as d:
            h=Harness(d,fault='state');original=h.module.OrdinaryPeerProfileGuard
            class Guard(original):
                def verify(self,label):
                    if label in ('round-1-failed-after','cleanup-before','cleanup-after'):
                        h.events.append('guard:'+label);raise ValueError('peer drift during cleanup')
                    return super().verify(label)
            h.module.OrdinaryPeerProfileGuard=Guard
            self.assertEqual(h.execute(),1)
            self.assertEqual(h.report['error'],'ValueError: client identities/WANs/tables changed')
            self.assertEqual(len(h.report['peerProfileErrors']),3);self.assertEqual(h.events.count('stop'),2)
            self.assertFalse(h.report['complete']);self.assertTrue(h.report['processesExited'])

    def test_cleanup_faults_still_check_identity_and_fail(self):
        for fault in ('early','stop-cleanup','exit-observation','neighbor-cleanup','cleanup-before','cleanup-after'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d:
                h=Harness(d,fault=fault);self.assertEqual(h.execute(),1)
                self.assertFalse(h.report['complete']);self.assertIn('guard:cleanup-after',h.events)
                self.assertIn('neighbors-finish',h.events)
                self.assertLess(h.events.index('guard:cleanup-after'),h.events.index('unlock'))

    def test_changed_activation_input_fails_provenance(self):
        with tempfile.TemporaryDirectory() as d:
            h=Harness(d,fault='pin-drift');self.assertEqual(h.execute(),1)
            self.assertFalse(h.report['inputsUnchanged']);self.assertFalse(h.report['complete'])

    def test_normal_mode_does_not_import_guard_and_keeps_existing_criteria(self):
        with tempfile.TemporaryDirectory() as d:
            h=Harness(d,managed=False);self.assertEqual(h.execute(),0)
            self.assertNotIn('peerProfile',h.report);self.assertEqual(h.loaded_count,0);self.assertEqual(h.guard_count,0)
            self.assertTrue(h.report['complete']);self.assertEqual(h.report['offeredMbpsPerStream'],None)

    def test_offline_plan_loads_pin_without_lock_guard_or_target_contact(self):
        with tempfile.TemporaryDirectory() as d:
            h=Harness(d,plan=True);self.assertEqual(h.execute(),0)
            self.assertEqual(h.loaded_count,1);self.assertEqual(h.guard_count,0);self.assertFalse(h.events)
            self.assertTrue(h.report['planReady']);self.assertFalse(h.report['complete'])
            self.assertEqual(h.report['peerProfile']['checks'],[])

    def test_unpaired_flags_refuse_before_loader_and_output(self):
        for missing in ('--peer-profile','--peer-profile-sha256'):
            with self.subTest(missing=missing),tempfile.TemporaryDirectory() as d:
                h=Harness(d,plan=True);i=h.argv.index(missing);del h.argv[i:i+2]
                with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit) as error:h.execute()
                self.assertEqual(error.exception.code,2);self.assertFalse(h.out.exists());self.assertEqual(h.loaded_count,0)

    def test_real_loader_plan_and_unsealed_corrupt_proof_refusal_are_offline(self):
        import host_peer
        import peer_profile
        from test_peer_profile import managed_fixture,json_file
        with tempfile.TemporaryDirectory() as d,managed_fixture(pathlib.Path(d)/'fixture') as f:
            h=Harness(pathlib.Path(d),plan=True)
            h.argv[h.argv.index('--profile')+1]=f['profile']['profilePath']
            h.argv[h.argv.index('--peer-profile')+1]=f['activationPin']['path']
            h.argv[h.argv.index('--peer-profile-sha256')+1]=f['activationPin']['sha256']
            with (mock.patch.object(host_peer,'host_identity',side_effect=AssertionError('offline plan read host')),
                  mock.patch.object(peer_profile,'OrdinaryPeerProfileGuard',side_effect=AssertionError('offline plan contacted peer'))):
                self.assertEqual(h.execute(module=peer_profile),0)
                self.assertEqual(h.report['peerProfile']['pin'],f['activationPin'])
                self.assertFalse(h.events)
                for fault in ('running','hash','corrupt'):
                    with self.subTest(fault=fault):
                        h.out=pathlib.Path(d)/('refused-'+fault)
                        h.argv[h.argv.index('--out')+1]=str(h.out)
                        report=copy.deepcopy(f['report']);report['state']='running' if fault=='running' else 'closed'
                        pin=json_file(pathlib.Path(d)/'refused-activation.json',report)
                        if fault=='corrupt':
                            pathlib.Path(pin['path']).write_text('{');pin['sha256']=fingerprint(pin['path'])
                        h.argv[h.argv.index('--peer-profile')+1]=pin['path']
                        h.argv[h.argv.index('--peer-profile-sha256')+1]='0'*64 if fault=='hash' else pin['sha256']
                        with self.assertRaises(ValueError):h.execute(module=peer_profile)
                        self.assertFalse(h.out.exists())


@contextlib.contextmanager
def lcp_harness(h, *, packet_fault=None):
    """Actual main and LCPCapture; only external I/O and clock labels are seams.

    Physical JSONL is produced by the real filtered-header reader/finish.
    Fake packet sockets, inventory/VM/endpoints and clock labels prove local
    composition, not AF_PACKET reception, Linux clock or VM acceptance.
    """
    import lcp_capture
    import threading
    import time
    from test_lcp_capture import ROWS, DEVICES, IDENTITY, Receiver, frame
    read_text=pathlib.Path.read_text
    proc_text={pathlib.Path('/proc/stat'):'cpu 1 0 1 50 0 0 0 0\n',
               pathlib.Path('/proc/meminfo'):'MemTotal: 2048000 kB\nMemAvailable: 1800000 kB\n'}
    def local_text(path,*args,**kwargs):
        # Compare exact Path objects, not their platform-specific rendering or
        # a basename. Other paths must keep using the actual filesystem.
        if path in proc_text:return proc_text[path]
        return read_text(path,*args,**kwargs)
    original_reader=h.reader_class
    class Reader(original_reader):
        def read(self,label):
            value=super().read(label)
            value['inventory']['sessions']=copy.deepcopy(ROWS)
            value['inventory']['sessions'][0]['ip']='10.64.0.2'
            return value
    h.reader_class=Reader
    h.argv+=['--capture-lcp','--lcp-wans','r5101']
    made=[];drained=threading.Event();actual_type=lcp_capture.LCPCapture
    class Capture(actual_type):
        def start(self):
            h.events.append('lcp-start')
            if self.seconds!=120 or len(self.inventory)!=500 or self.report['selectedSections']!=['r5101']:
                raise AssertionError('LCP producer scope changed')
            def create(*args):
                if args!=(17,lcp_capture.socket.SOCK_RAW,0):raise AssertionError('packet socket geometry changed')
                name=DEVICES[len(made)]
                frames=[(frame(code=code,reverse=code==10,magic=111 if code==9 else 222)[:34],[],0,(name,0x8100,4 if code==9 else 0,1,b'')) for code in (9,10)]
                sock=Receiver(frames,drops=1 if packet_fault=='drops' and not made else 0)
                if packet_fault=='start' and made:
                    sock.bind=lambda address: (_ for _ in ()).throw(OSError('controlled LCP bind failure'))
                made.append(sock);return sock
            with mock.patch.object(lcp_capture.socket,'socket',side_effect=create):
                value=super().start()
            if not drained.wait(1):raise AssertionError('local header producer did not drain')
            return value
        def finish(self):
            h.events.append('lcp-finish')
            value=super().finish()
            if packet_fault=='finish':raise OSError('controlled LCP finish failure')
            return value
    def ready(socks,*args):
        available=[sock for sock in socks if sock.frames]
        if not available:
            drained.set();time.sleep(.001)
        return available,[],[]
    with (mock.patch.object(lcp_capture,'LCPCapture',Capture),
          mock.patch.object(lcp_capture,'interface_identity',return_value=IDENTITY),
          mock.patch.object(lcp_capture.socket,'AF_PACKET',17,create=True),
          mock.patch.object(lcp_capture.socket,'MSG_TRUNC',32,create=True),
          mock.patch.object(lcp_capture.socket,'MSG_CTRUNC',8,create=True),
          mock.patch.object(lcp_capture.select,'select',side_effect=ready),
          mock.patch.object(lcp_capture,'clock_name',return_value='CLOCK_MONOTONIC_RAW'),
          mock.patch.object(pathlib.Path,'read_text',new=local_text),
          mock.patch.object(TOOL['os'],'geteuid',return_value=0,create=True),
          mock.patch.dict(TOOL['main'].__globals__,{'clock_name':lambda:'CLOCK_MONOTONIC_RAW'})):
        yield made


class ThroughputLCPTests(unittest.TestCase):
    def test_lcp_actual_main_and_header_producer_span_traffic_and_state(self):
        with tempfile.TemporaryDirectory() as d:
            h=Harness(d,managed=False)
            other=h.root/'proc';other.mkdir()
            (other/'stat').write_text('actual unrelated stat')
            (other/'meminfo').write_text('actual unrelated meminfo')
            with lcp_harness(h) as made:
                self.assertEqual(pathlib.Path('/proc/stat').read_text(),'cpu 1 0 1 50 0 0 0 0\n')
                self.assertEqual(pathlib.Path('/proc/meminfo').read_text(),'MemTotal: 2048000 kB\nMemAvailable: 1800000 kB\n')
                self.assertEqual((other/'stat').read_text(),'actual unrelated stat')
                self.assertEqual((other/'meminfo').read_text(),'actual unrelated meminfo')
                self.assertEqual(h.execute(),0)
            capture=h.report['rounds'][0]['lcpCapture'];artifact=h.out/'round-1/lcp.jsonl'
            self.assertTrue(capture['complete']);self.assertTrue(capture['stopped'])
            self.assertEqual(capture['records'],4);self.assertEqual(capture['interfaceRecords'],{'bmr-wan':2,'bmr-tap1':2})
            self.assertEqual(capture['artifact']['sha256'],fingerprint(artifact));self.assertEqual(capture['artifact']['bytes'],artifact.stat().st_size)
            self.assertEqual(capture['maxBytes'],16*1024**2);self.assertEqual(capture['maxSeconds'],120)
            self.assertTrue(all(sock.closed for sock in made));self.assertTrue(h.report['diagnostic'])
            self.assertEqual(h.report['offeredMbpsPerStream'],None);self.assertNotIn('peerProfile',h.report)
            self.assertLess(h.events.index('lcp-start'),h.events.index('process:server'))
            self.assertLess(h.events.index('state:round-1-state'),h.events.index('lcp-finish'))
            self.assertLess(h.events.index('kernel'),h.events.index('lcp-finish'))
            self.assertLess(h.events.index('lcp-finish'),h.events.index('unlock'))
            rows=list(map(json.loads,artifact.read_text().splitlines()))
            for device in ('bmr-wan','bmr-tap1'):
                self.assertEqual([x['event'] for x in rows if x['device']==device],['Echo-Request','Echo-Reply'])

    def test_lcp_plan_and_invalid_selection_are_offline_before_output(self):
        with tempfile.TemporaryDirectory() as d:
            h=Harness(d,managed=False,plan=True)
            with lcp_harness(h):self.assertEqual(h.execute(),0)
            self.assertFalse(h.events);self.assertFalse(h.processes)
            self.assertEqual(h.report['lcpSelectedSections'],['r5101']);self.assertEqual(h.report['lcpCaptureWindowSeconds'],120)
            self.assertTrue(h.report['diagnostic']);self.assertFalse(h.report['complete'])
        for flags in (['--capture-lcp'],['--lcp-wans','r5101'],['--capture-lcp','--lcp-wans',''],
                      ['--capture-lcp','--lcp-wans','r5100'],['--capture-lcp','--lcp-wans','r5101,r5101'],
                      ['--capture-lcp','--lcp-wans',','.join('r5'+str(v) for v in range(101,110))]):
            with self.subTest(flags=flags),tempfile.TemporaryDirectory() as d:
                h=Harness(d,managed=False,plan=True);h.argv+=flags
                with mock.patch.object(TOOL['os'],'geteuid',return_value=0,create=True),contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit) as error:h.execute()
                self.assertEqual(error.exception.code,2);self.assertFalse(h.out.exists());self.assertFalse(h.events)
        for name,value in (('--wan','499'),('--lan','999')):
            with self.subTest(name=name),tempfile.TemporaryDirectory() as d:
                h=Harness(d,managed=False,plan=True);h.argv[h.argv.index(name)+1]=value
                with lcp_harness(h),contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit) as error:h.execute()
                self.assertEqual(error.exception.code,2);self.assertFalse(h.out.exists());self.assertFalse(h.events)

    def test_lcp_start_incomplete_and_finish_faults_close_and_keep_primary_workload_error(self):
        for packet_fault in ('start','drops','finish'):
            with self.subTest(packet_fault=packet_fault),tempfile.TemporaryDirectory() as d:
                h=Harness(d,managed=False)
                with lcp_harness(h,packet_fault=packet_fault) as made:self.assertEqual(h.execute(),1)
                self.assertFalse(h.report['complete']);self.assertFalse(h.report['rounds'][0]['complete'])
                self.assertTrue(all(sock.closed for sock in made));self.assertIn('lcp-finish',h.events)
                self.assertIn('neighbors-finish',h.events);self.assertTrue(h.report['processesExited'])
                if packet_fault=='start':
                    self.assertFalse(h.processes);self.assertIn('controlled LCP bind failure',h.report['error'])
                    self.assertEqual(h.report['rounds'][0]['lcpCapture']['endReason'],'start-error')
                    self.assertNotEqual(h.report['rounds'][0]['lcpCapture'].get('stopped'),True)
                    self.assertNotIn('artifact',h.report['rounds'][0]['lcpCapture'])
                if packet_fault=='drops':self.assertFalse(h.report['rounds'][0]['lcpCapture']['complete'])
        with tempfile.TemporaryDirectory() as d:
            h=Harness(d,fault='state')
            with lcp_harness(h,packet_fault='drops') as made:self.assertEqual(h.execute(),1)
            self.assertEqual(h.report['error'],'ValueError: client identities/WANs/tables changed')
            self.assertIn('LCP diagnostic collection incomplete',h.report['lcpCaptureErrors'][0])
            self.assertEqual(h.events.count('stop'),2);self.assertTrue(all(sock.closed for sock in made))
            self.assertFalse(h.report['rounds'][0]['lcpCapture']['complete']);self.assertFalse(h.report['complete'])


if __name__=='__main__':unittest.main()
