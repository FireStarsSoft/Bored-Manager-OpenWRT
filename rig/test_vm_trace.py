import base64
import contextlib
import importlib.util
import json
import pathlib
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from lab_session import digest
from vm_trace import CAPTURE_BYTES, serial_file, verified_binary


def transfer(data):
    return '\nBM_TRACE_FILE_BEGIN\n'+digest(data)+'\n'+str(len(data))+'\n'+base64.b64encode(data[:CAPTURE_BYTES]).decode()+'\nBM_TRACE_FILE_END\n'


class TraceTests(unittest.TestCase):
    def test_real_bytes_and_partial_transfer_are_distinct_from_missing_or_corrupted(self):
        raw=b'poll(5) = 0\n'
        data, meta=serial_file(transfer(raw).replace('\n','\r\n'),'netifd.trace')
        self.assertEqual(data,raw);self.assertFalse(meta['truncated'])
        _, partial=serial_file(transfer(b'x'*(CAPTURE_BYTES+1)),'netifd.trace')
        self.assertTrue(partial['truncated']);self.assertEqual(partial['originalBytes'],CAPTURE_BYTES+1)
        for bad in [transfer(raw)+transfer(raw),transfer(raw).replace(digest(raw),'0'*64),
                    transfer(raw).replace('BM_TRACE_FILE_END','missing'),transfer(raw).replace('12\n','13\n'),
                    transfer(raw).replace(base64.b64encode(raw).decode(),'!invalid!')]:
            with self.assertRaises(ValueError):serial_file(bad,'netifd.trace')
        self.assertEqual(serial_file(transfer(b''),'empty')[0],b'')

    def test_unverified_binary_is_refused_and_helper_is_posix(self):
        with self.assertRaises(ValueError):verified_binary(__file__)
        for name in ['vm-trace.sh','vm-trace-transfer.sh']:
            result=subprocess.run(['sh','-n',str(pathlib.Path(__file__).with_name(name))],capture_output=True)
            self.assertEqual(result.returncode,0,result.stderr)


class NotifyReadinessTests(unittest.TestCase):
    def setUp(self):
        spec=importlib.util.spec_from_file_location('notify_readiness_cli',pathlib.Path(__file__).with_name('trace-vm.py'))
        self.cli=importlib.util.module_from_spec(spec);spec.loader.exec_module(self.cli)
        self.temp=tempfile.TemporaryDirectory(prefix='bm-notify-readiness-');self.addCleanup(self.temp.cleanup)
        self.root=pathlib.Path(self.temp.name)
        self.profile=self.root/'upgrade.json'
        self.profile.write_text(json.dumps(dict(schema=1,role='upgrade',name='bm-upgrade-acceptance',host='127.0.0.1',port=2223,rigRoot=str(self.root/'rig'))))

    def argv(self,*extra):
        return ['--profile',str(self.profile),'--out',str(self.root/'out'),'--notify-readiness',*extra]

    def observation(self):
        # Literal guest projection: metadata values/other key names were redacted
        # before the transport; presence never qualifies an actor.
        return dict(schema=1,bootId='01234567-89ab-cdef-0123-456789abcdef',hostname='bm-upgrade-acceptance',
            binaries=[dict(path=p,state='read',bytes=123,sha256='1'*64) for p in ('/sbin/netifd','/sbin/ubusd','/usr/bin/ucode','/lib/libubus.so.20250102','/lib/libubox.so.20250102','/lib/libucode.so')],
            consumers=[dict(path='/etc/hotplug.json',state='absent'),dict(path='/etc/hotplug.d/iface',state='read',kind='directory',entries=0,identity=dict(type='directory',uid=0,inode=45))],
            processes=[dict(path=p,state='read',pid=81+i,startTicks='234',exe='/sbin/'+p,argvSha256='2'*64,uids=[81]*4) for i,p in enumerate(('netifd','ubusd'))],
            interface=dict(name='wan',state='read',up=True,metadata=[dict(key='zone',type='string',preexisting=True,semantic=True,safeActor=False)],metadataState='read',unlistedKeyCount=3),errors=[])

    @contextlib.contextmanager
    def owned_fixture(self,values=None,*,lock_error=False,child_failure=False,stderr=False,oversize=False,save_failure=False,persistent_save_failure=False,status_stderr=None):
        cli=self.cli;events=[];values=list(values or [self.observation(),self.observation()])
        from decision_session import bounded_command as actual_bounded
        from rig_runner import save_json
        class ReadOnlyVM:
            def __init__(self,profile,out,report):self.out=out;self.report=report;self.ssh=['fixture-ssh'];self.hostname='bm-upgrade-acceptance'
            def save(self):
                if persistent_save_failure and self.report.get('error'):raise OSError('persistent owned publication failed')
                if save_failure and not self.report.get('error') and any(row.get('state')=='finished' for row in self.report['readinessCommands']) and 'save-failed' not in events:
                    events.append('save-failed');raise OSError('owned publication failed')
                save_json(self.out/'result.json',self.report)
            def ownership(self):events.append('ownership')
            def forbidden(self,*args,**kwargs):raise AssertionError('readiness entered VM mutation or unbounded read')
            run=read=upload=console=call=forbidden
        @contextlib.contextmanager
        def lease(profile):
            events.append('lock')
            if lock_error:raise RuntimeError('another bm-test run owns this target')
            try:yield 77
            finally:events.append('unlock')
        def command(argv,**kwargs):
            events.append('bounded-read')
            self.assertEqual(argv[0],'fixture-ssh');self.assertEqual(len(argv),2)
            self.assertTrue(argv[1].startswith('ulimit -t 20 && ulimit -v 65536 && exec '))
            supervisor=shlex.split(argv[1].split('exec ',1)[1])
            self.assertEqual(supervisor[:2],['/usr/bin/ucode','-e']);self.assertEqual(len(supervisor),3)
            self.assertIn('system(["/usr/bin/ucode", "--", "-", "wan", "bm-upgrade-acceptance"], 25000)',supervisor[2])
            self.assertNotIn('busybox timeout',argv[1])
            self.assertEqual(kwargs['input_bytes'],cli.READINESS_CODE.encode());self.assertLessEqual(len(kwargs['input_bytes']),65536)
            self.assertEqual(kwargs['record']['inputSha256'],digest(kwargs['input_bytes']))
            self.assertLessEqual(kwargs['timeout'],30);self.assertEqual(kwargs['stdout_cap'],131072)
            self.assertEqual(kwargs['stderr_cap'],16384)
            if child_failure:
                code="import sys;print('safe failed prefix');sys.stderr.write('bm-decision-command rc=7\\n');sys.exit(7)"
            elif oversize:code="import sys;print('x'*131073);sys.stderr.write('bm-decision-command rc=0\\n')"
            else:
                marker=status_stderr if status_stderr is not None else 'bm-decision-command rc=0\n'
                if stderr:marker='read warning\n'+marker
                code='import sys;print('+repr(json.dumps(values.pop(0)))+');sys.stderr.write('+repr(marker)+')'
            return actual_bounded([sys.executable,'-c',code],**kwargs)
        with mock.patch.object(cli,'LabSession',ReadOnlyVM),mock.patch.object(cli,'target_lock',lease),\
                mock.patch.object(cli,'TraceSession',side_effect=AssertionError('tracer instantiated')),\
                mock.patch('decision_session.bounded_command',side_effect=command):
            yield events

    def saved(self):return json.loads((self.root/'out/result.json').read_text())

    def test_actual_cli_help_plan_and_incompatible_flags_never_need_a_tracer_or_vm(self):
        script=str(pathlib.Path(__file__).with_name('trace-vm.py'))
        help_result=subprocess.run([sys.executable,'-B',script,'--help'],capture_output=True,timeout=5)
        self.assertEqual(help_result.returncode,0);self.assertIn(b'--notify-readiness',help_result.stdout)
        result=subprocess.run([sys.executable,'-B',script,*self.argv('--plan')],capture_output=True,timeout=5)
        self.assertEqual(result.returncode,0,result.stderr);self.assertFalse(self.saved()['VMContacted']);self.assertFalse(self.saved()['safeActor'])
        for flags in (['--maintenance'],['--strace-bin','/never/read'],['--strace-bin',''],['--interface','wan;reboot'],['--interface','../wan']):
            with self.subTest(flags=flags):
                result=subprocess.run([sys.executable,'-B',script,*self.argv(*flags)],capture_output=True,timeout=5)
                self.assertEqual(result.returncode,2,result.stderr)

    def test_success_uses_exclusive_owner_and_real_bounded_redacted_publication_only(self):
        with self.owned_fixture() as events:self.assertEqual(self.cli.main(self.argv()),0)
        self.assertEqual(events,['lock','ownership','bounded-read','bounded-read','ownership','unlock'])
        report=self.saved();self.assertTrue(report['complete']);self.assertTrue(report['observationsUnchanged'])
        self.assertFalse(report['safeActor']);self.assertFalse(report['applied']);self.assertFalse(report['liveReady'])
        self.assertIsNone(report['protocolCorrespondence']);self.assertTrue(all(value is None for value in report['metrics'].values()))
        self.assertEqual(report['readiness']['consumers'][0]['state'],'absent')
        self.assertEqual(report['readiness']['interface']['unlistedKeyCount'],3)
        for row in report['readinessCommands']:
            self.assertEqual(row['exit'],0);self.assertTrue(row['cleanup']['stopped'])
            self.assertEqual(row['remoteSystemReturns'],[0]);self.assertFalse(row['remoteDescendantsUnknown'])
            body=pathlib.Path(row['stdout']['path']).read_bytes();self.assertNotIn(b'password',body);self.assertNotIn(b'value',body)

    def test_missing_duplicate_negative_or_foreign_supervisor_status_cannot_complete(self):
        # Real bounded local output parses the same retained direct-child markers.
        # Even a well-formed success JSON cannot replace exactly one status zero.
        markers=('', 'bm-decision-command rc=0\nbm-decision-command rc=0\n',
            'bm-decision-command rc=-9\n', 'bm-decision-command rc=-9\nbm-decision-command rc=0\n',
            'unread guest diagnostic\nbm-decision-command rc=0\n')
        for i,marker in enumerate(markers):
            with self.subTest(marker=marker):
                argv=self.argv();argv[3]=str(self.root/('status-'+str(i)))
                with self.owned_fixture(status_stderr=marker):self.assertEqual(self.cli.main(argv),1)
                report=json.loads((self.root/('status-'+str(i))/'result.json').read_text())
                self.assertFalse(report['complete']);self.assertFalse(report['safeActor'])
                row=report['readinessCommands'][0];self.assertEqual(row['exit'],0);self.assertTrue(row['cleanup']['stopped'])
                self.assertEqual(pathlib.Path(row['stderr']['path']).read_text(),marker)
                if '-9' in marker:self.assertTrue(row['remoteDescendantsUnknown'])

    def test_active_lock_refusal_is_durable_and_makes_no_remote_read(self):
        with self.owned_fixture(lock_error=True) as events:self.assertEqual(self.cli.main(self.argv()),1)
        self.assertEqual(events,['lock']);self.assertFalse(self.saved()['complete']);self.assertFalse(self.saved()['VMContacted'])
        self.assertIn('owns this target',self.saved()['error'])

    def test_unread_changed_boot_and_wrong_hostname_never_publish_success(self):
        unread=self.observation();unread['errors']=[dict(reason='interface-status-unread')];unread['interface']['state']='unread'
        changed=self.observation();changed['bootId']='fedcba98-7654-3210-fedc-ba9876543210'
        wrong=self.observation();wrong['hostname']='foreign'
        for values in ([unread,unread],[self.observation(),changed],[wrong]):
            with self.subTest(values=values):
                out=self.root/'out'
                # Separate fresh outputs; never reuse or rewrite a verdict.
                target=self.root/('case-'+str(len(list(self.root.glob('case-*')))))
                argv=self.argv();argv[3]=str(target)
                with self.owned_fixture(values):self.assertEqual(self.cli.main(argv),1)
                report=json.loads((target/'result.json').read_text());self.assertFalse(report['complete']);self.assertFalse(report['safeActor'])

    def test_real_nonzero_read_child_retains_primary_and_bounded_failure_prefix(self):
        with self.owned_fixture(child_failure=True):self.assertEqual(self.cli.main(self.argv()),1)
        report=self.saved();self.assertFalse(report['complete']);self.assertIn('exit 7',report['error'])
        row=report['readinessCommands'][0];self.assertEqual(row['exit'],7);self.assertTrue(row['cleanup']['stopped'])
        self.assertEqual(pathlib.Path(row['stdout']['path']).read_text(),'safe failed prefix\n')

    def test_real_capped_and_stderr_read_children_cannot_complete(self):
        for mode in ('oversize','stderr'):
            with self.subTest(mode=mode):
                argv=self.argv();argv[3]=str(self.root/mode)
                with self.owned_fixture(**{mode:True}):self.assertEqual(self.cli.main(argv),1)
                report=json.loads((self.root/mode/'result.json').read_text());self.assertFalse(report['complete'])
                self.assertTrue(report['readinessCommands'][0]['cleanup']['stopped'])

    def test_changed_pid_start_executable_and_consumer_digest_are_not_restamped(self):
        for key,new in (('pid',99),('startTicks','235'),('exe','/sbin/foreign')):
            changed=self.observation();changed['processes'][0][key]=new
            argv=self.argv();argv[3]=str(self.root/key)
            with self.owned_fixture([self.observation(),changed]):self.assertEqual(self.cli.main(argv),1)
            self.assertFalse(json.loads((self.root/key/'result.json').read_text())['complete'])
        changed=self.observation();changed['consumers']=[dict(path='/etc/hotplug.json',state='read',sha256='3'*64)]
        argv=self.argv();argv[3]=str(self.root/'consumer')
        with self.owned_fixture([self.observation(),changed]):self.assertEqual(self.cli.main(argv),1)
        self.assertFalse(json.loads((self.root/'consumer/result.json').read_text())['complete'])

    def test_unread_shapes_and_missing_consumer_directory_are_refused(self):
        cases=[]
        for mutate in (lambda row:row['interface'].update(up=None),lambda row:row['interface'].update(metadataState='unread'),
                lambda row:row.update(processes=[]),lambda row:row['processes'][0].update(startTicks='unknown'),
                lambda row:row['binaries'][0].update(state='unread'),lambda row:row.update(binaries=row['binaries'][:3]),
                lambda row:row['consumers'][0].update(state='unread'),
                lambda row:row.update(consumers=[dict(path='/etc/hotplug.d/iface',state='absent')])):
            row=self.observation();mutate(row);cases.append(row)
        for i,row in enumerate(cases):
            argv=self.argv();argv[3]=str(self.root/('unread-'+str(i)))
            with self.owned_fixture([row]):self.assertEqual(self.cli.main(argv),1)
            report=json.loads((self.root/('unread-'+str(i))/'result.json').read_text());self.assertFalse(report['complete'])

    def test_command_failure_survives_secondary_owned_publication_failure(self):
        with self.owned_fixture(child_failure=True,save_failure=True) as events:self.assertEqual(self.cli.main(self.argv()),1)
        self.assertIn('save-failed',events);self.assertIn('exit 7',self.saved()['error']);self.assertFalse(self.saved()['complete'])
        self.assertTrue(any('owned publication failed' in note for note in self.saved()['secondaryErrors']))

    def test_budget_setup_refusal_does_not_run_collection(self):
        marker=self.root/'collected'
        result=subprocess.run(['sh','-c','ulimit -t invalid && ulimit -v 65536 && printf collected > "$1"','readiness-budget',str(marker)],capture_output=True,timeout=5)
        self.assertNotEqual(result.returncode,0);self.assertFalse(marker.exists())

    def test_persistent_final_publication_failure_cannot_mask_actual_command_failure(self):
        with self.owned_fixture(child_failure=True,persistent_save_failure=True):
            with self.assertRaisesRegex(ValueError,'exit 7') as caught:self.cli.main(self.argv())
        self.assertTrue(any('persistent owned publication failed' in note for note in caught.exception.__notes__))
        self.assertFalse(self.saved()['complete'])

    def test_production_wrong_endpoint_and_wrong_named_profile_are_refused_before_output(self):
        for change in (dict(role='router',host='192.0.2.1',port=22),dict(port=2222),dict(name='foreign')):
            with self.subTest(change=change):
                value=json.loads(self.profile.read_text());value.update(change)
                other=self.root/('profile-'+str(len(list(self.root.glob('profile-*'))))+'.json');other.write_text(json.dumps(value))
                argv=self.argv();argv[1]=str(other)
                with mock.patch.object(self.cli,'LabSession',side_effect=AssertionError('VM instantiated')):
                    with self.assertRaises((SystemExit,ValueError)):self.cli.main(argv)
                self.assertFalse((self.root/'out').exists())


class NotifyTracingReadinessTests(unittest.TestCase):
    setUp=NotifyReadinessTests.setUp
    saved=NotifyReadinessTests.saved

    def argv(self,*extra):
        return ['--profile',str(self.profile),'--out',str(self.root/'out'),'--notify-tracing-readiness',*extra]

    def observation(self,mounted=False):
        def pin(kind='file',size=123):
            return dict(type=kind,uid=0,gid=0,mode=420,nlink=1,inode=42,dev=dict(major=0,minor=1),size=size)
        roots=[]
        for path in self.cli.TRACING_ROOTS:
            row=dict(path=path,state='not-mounted',mount=None,identity=None,presence=[],controls=[],counters=[])
            if mounted and path=='/sys/kernel/tracing':
                row.update(state='read',mount=dict(path=path,filesystem='tracefs'),identity=pin('directory'))
                row['presence']=[dict(path=path+'/'+p,state='read',identity=pin('directory' if p in ('events/uprobes','instances') else 'file')) for p in ('uprobe_events','events/uprobes','instances','available_events')]
                row['controls']=[dict(path=path+'/'+p,state='read',identity=pin(),value=v) for p,v in (('trace_clock','local [mono]'),('current_tracer','nop'),('tracing_on','0'))]
                row['counters']=[dict(path=path+'/'+p,state='read',identity=pin(),value=[dict(key='entries',value='2'),dict(key='overrun',value='0')]) for p in ('per_cpu/cpu0/stats','per_cpu/cpu1/stats')]
                row['counters'].append(dict(path=path+'/uprobe_profile',state='read',identity=pin(),value=[dict(index=0,hits='9007199254740993',misses='0')]))
            roots.append(row)
        return dict(schema=1,bootId='01234567-89ab-cdef-0123-456789abcdef',hostname='bm-upgrade-acceptance',
            kernelRelease=dict(path='/proc/sys/kernel/osrelease',state='read',identity=pin(),value='6.6.86'),
            config=dict(path='/proc/config.gz',state='absent',identity=None,sha256=None,
                flags=[dict(name='CONFIG_'+p,state='unknown',value=None) for p in self.cli.TRACING_CONFIG]),
            binaries=[dict(path=p,state='read',identity=pin(),bytes=123,sha256='1'*64) for p in self.cli.TRACING_BINARIES],
            tools=[dict(name=p,state='absent',path=None,identity=None) for p in ('readelf','objdump','perf','bpftrace','gdb','strace')],traceRoots=roots,errors=[])

    @contextlib.contextmanager
    def owned_fixture(self,values=None,*,lock_error=False,child_failure=False,marker='bm-decision-command rc=0\n',oversize=False,persistent_save_failure=False,raw_body=None):
        events=[];values=list(values or [self.observation(),self.observation()]);cli=self.cli
        from decision_session import bounded_command as actual_bounded
        from rig_runner import save_json
        class VM:
            def __init__(self,profile,out,report):self.out=out;self.report=report;self.ssh=['fixture-ssh'];self.hostname='bm-upgrade-acceptance'
            def save(self):
                if persistent_save_failure and self.report.get('error'):raise OSError('persistent owned publication failed')
                save_json(self.out/'result.json',self.report)
            def ownership(self):events.append('ownership')
            def forbidden(self,*args,**kwargs):raise AssertionError('tracing census entered mutation/unbounded read')
            run=read=upload=console=call=forbidden
        @contextlib.contextmanager
        def lease(profile):
            events.append('lock')
            if lock_error:raise RuntimeError('another run owns this target')
            try:yield 77
            finally:events.append('unlock')
        def command(argv,**kwargs):
            events.append('bounded-read');self.assertEqual(argv[0],'fixture-ssh');self.assertEqual(len(argv),2)
            self.assertTrue(argv[1].startswith('ulimit -t 20 && ulimit -v 65536 && exec '))
            supervisor=shlex.split(argv[1].split('exec ',1)[1]);self.assertEqual(supervisor[:2],['/usr/bin/ucode','-e'])
            self.assertIn('system(["/usr/bin/ucode", "--", "-", "bm-upgrade-acceptance"], 25000)',supervisor[2])
            self.assertEqual(kwargs['input_bytes'],cli.TRACING_READINESS_CODE.encode());self.assertLessEqual(len(kwargs['input_bytes']),65536)
            self.assertEqual(kwargs['record']['inputSha256'],digest(kwargs['input_bytes']))
            self.assertLessEqual(kwargs['timeout'],30);self.assertEqual(kwargs['stdout_cap'],131072);self.assertEqual(kwargs['stderr_cap'],16384)
            if child_failure:code="import sys;print('safe failure prefix');sys.stderr.write('bm-decision-command rc=7\\n');sys.exit(7)"
            elif oversize:code="import sys;print('x'*131073);sys.stderr.write('bm-decision-command rc=0\\n')"
            elif raw_body is not None:code='import sys;sys.stdout.buffer.write('+repr(raw_body)+');sys.stderr.write('+repr(marker)+')'
            else:code='import sys;print('+repr(json.dumps(values.pop(0)))+');sys.stderr.write('+repr(marker)+')'
            return actual_bounded([sys.executable,'-c',code],**kwargs)
        with mock.patch.object(cli,'LabSession',VM),mock.patch.object(cli,'target_lock',lease),mock.patch.object(cli,'TraceSession',side_effect=AssertionError('tracer constructed')),mock.patch('decision_session.bounded_command',side_effect=command):yield events

    def run_case(self,values=None,**kwargs):
        out=self.root/('case-'+str(len(list(self.root.glob('case-*')))));argv=self.argv();argv[3]=str(out)
        with self.owned_fixture(values,**kwargs) as events:status=self.cli.main(argv)
        return status,json.loads((out/'result.json').read_text()),events

    def test_actual_cli_plan_and_incompatible_flags_do_not_contact_vm(self):
        script=str(pathlib.Path(__file__).with_name('trace-vm.py'))
        result=subprocess.run([sys.executable,'-B',script,*self.argv('--plan')],capture_output=True,timeout=5)
        self.assertEqual(result.returncode,0,result.stderr);self.assertFalse(self.saved()['VMContacted']);self.assertFalse(self.saved()['capabilityQualified'])
        for flags in (['--interface','wan'],['--maintenance'],['--strace-bin',''],['--notify-readiness'],['--command','mount tracefs']):
            with self.subTest(flags=flags):
                result=subprocess.run([sys.executable,'-B',script,*self.argv(*flags)],capture_output=True,timeout=5)
                self.assertEqual(result.returncode,2,result.stderr)

    def test_typed_absent_inventory_is_complete_but_never_qualified(self):
        status,report,events=self.run_case();self.assertEqual(status,0);self.assertTrue(report['complete'])
        self.assertEqual(events,['lock','ownership','bounded-read','bounded-read','ownership','unlock'])
        self.assertEqual(report['readiness']['config']['state'],'absent')
        self.assertTrue(all(v['state']=='unknown' for v in report['readiness']['config']['flags']))
        for key in ('acceptance','liveReady','safeActor','capabilityQualified','applied'):self.assertIs(report[key],False)
        self.assertTrue(all(v is None for v in report['metrics'].values()));self.assertIsNone(report['protocolCorrespondence'])
        for row in report['readinessCommands']:self.assertTrue(row['cleanup']['stopped']);self.assertEqual(row['remoteSystemReturns'],[0])

    def test_dynamic_counter_changes_preserve_exact_strings_without_static_drift(self):
        first=self.observation(True);last=self.observation(True)
        last['traceRoots'][0]['counters'][2]['value'][0]['hits']='9007199254740995'
        status,report,_=self.run_case([first,last]);self.assertEqual(status,0);self.assertTrue(report['staticObservationsUnchanged'])
        self.assertEqual(report['dynamicCountersChanged'],[True,False]);self.assertIsNone(report['metrics']['deliveryDrop'])
        self.assertEqual(report['readinessClosing']['traceRoots'][0]['counters'][2]['value'][0]['hits'],'9007199254740995')

    def test_static_drift_missing_counter_changed_state_and_new_errors_are_fatal(self):
        mutations=(lambda v:v.update(bootId='fedcba98-7654-3210-fedc-ba9876543210'),
            lambda v:v['kernelRelease'].update(value='6.6.87'),lambda v:v['binaries'][0].update(sha256='2'*64),
            lambda v:v['traceRoots'][0]['controls'][0].update(value='[local] mono'),
            lambda v:v['traceRoots'][0]['counters'].pop(),lambda v:v['traceRoots'][0]['counters'][0].update(state='absent'),
            lambda v:v.update(errors=[dict(path='/proc/config.gz',reason='unread')]))
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                last=self.observation(True);mutate(last);status,report,_=self.run_case([self.observation(True),last])
                self.assertEqual(status,1);self.assertFalse(report['complete'])

    def test_missing_binary_unread_config_malformed_projection_and_untyped_counts_refuse(self):
        mutations=(lambda v:v['binaries'][0].update(state='absent'),lambda v:v['config'].update(state='unread'),
            lambda v:v['tools'][0].update(state='unexpected'),lambda v:v.update(schema=True),lambda v:v.update(hostname='foreign'),
            lambda v:v['binaries'][0]['identity'].update(uid=True),lambda v:v['traceRoots'][0]['counters'][0]['value'][0].update(value=2),
            lambda v:v['traceRoots'][0]['counters'][2]['value'][0].update(index=True))
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                value=self.observation(True);mutate(value);status,report,_=self.run_case([value,value])
                self.assertEqual(status,1);self.assertFalse(report['complete'])

    def test_active_lock_and_nonisolated_profile_refuse_before_guest(self):
        status,report,events=self.run_case(lock_error=True);self.assertEqual(status,1);self.assertEqual(events,['lock']);self.assertFalse(report['VMContacted'])
        for change in (dict(name='foreign'),dict(port=2222),dict(role='router',host='192.0.2.1',port=22)):
            value=json.loads(self.profile.read_text());value.update(change);self.profile.write_text(json.dumps(value))
            with mock.patch.object(self.cli,'LabSession',side_effect=AssertionError('VM constructed')):
                with self.assertRaises((SystemExit,ValueError)):self.cli.main(self.argv())

    def test_contradictory_nested_states_and_absent_config_cannot_complete(self):
        for field in ('presence','controls','counters'):
            with self.subTest(field=field):
                value=self.observation(True);value['traceRoots'][0][field][0]['state']='not-mounted'
                status,report,_=self.run_case([value,value]);self.assertEqual(status,1);self.assertFalse(report['complete'])
        for change in (dict(state='read',value='y'),dict(state='unknown',value='y')):
            with self.subTest(change=change):
                value=self.observation();value['config']['flags'][0].update(change)
                status,report,_=self.run_case([value,value]);self.assertEqual(status,1);self.assertFalse(report['complete'])
        value=self.observation();value['traceRoots'][0]['mount']=dict(path='/sys/kernel/tracing',filesystem='tracefs')
        status,report,_=self.run_case([value,value]);self.assertEqual(status,1);self.assertFalse(report['complete'])

    def test_nonzero_cap_and_reserved_status_failures_retain_local_cleanup(self):
        cases=(dict(child_failure=True),dict(oversize=True),dict(marker=''),dict(marker='bm-decision-command rc=-9\n'),
            dict(marker='bm-decision-command rc=0\nbm-decision-command rc=0\n'),dict(marker='warning\nbm-decision-command rc=0\n'))
        for kwargs in cases:
            with self.subTest(kwargs=kwargs):
                status,report,_=self.run_case(**kwargs);self.assertEqual(status,1);self.assertFalse(report['complete'])
                self.assertTrue(report['readinessCommands'][0]['cleanup']['stopped'])
                if kwargs.get('child_failure'):self.assertIn('exit 7',report['error'])

    def test_primary_command_failure_survives_persistent_final_publication_failure(self):
        with self.owned_fixture(child_failure=True,persistent_save_failure=True):
            with self.assertRaisesRegex(ValueError,'exit 7') as caught:self.cli.main(self.argv())
        self.assertTrue(any('persistent owned publication failed' in v for v in caught.exception.__notes__))
        self.assertFalse(self.saved()['complete'])

    def test_exact_device_schema_and_optional_pinned_actual_raw_replay(self):
        malformed=(1,True,None,[],{'major':0},{'minor':1},{'major':0,'minor':1,'extra':2},
            {'major':True,'minor':1},{'major':0,'minor':False},{'major':-1,'minor':1},
            {'major':0,'minor':-1},{'major':0.0,'minor':1},{'major':0,'minor':'1'})
        for dev in malformed:
            with self.subTest(dev=dev):
                value=self.observation();value['kernelRelease']['identity']['dev']=dev
                status,report,_=self.run_case([value,value]);self.assertEqual(status,1);self.assertFalse(report['complete'])
        import os,stat
        path=os.environ.get('BM_NOTIFY_CENSUS_REPLAY');sha=os.environ.get('BM_NOTIFY_CENSUS_SHA256');size=os.environ.get('BM_NOTIFY_CENSUS_BYTES')
        if not any((path,sha,size)):return
        self.assertTrue(all((path,sha,size)),'replay path, SHA256 and exact byte size are required together')
        self.assertRegex(sha,r'^[a-f0-9]{64}$');self.assertRegex(size,r'^[1-9][0-9]{0,5}$');self.assertLessEqual(int(size),131072)
        path=pathlib.Path(path);opening=path.lstat();self.assertTrue(stat.S_ISREG(opening.st_mode));self.assertEqual(opening.st_nlink,1)
        with path.open('rb') as stream:raw=stream.read(131073)
        self.assertEqual(len(raw),int(size));self.assertEqual(digest(raw),sha);self.assertEqual(path.lstat(),opening)
        status,report,_=self.run_case(raw_body=raw);self.assertEqual(status,0);self.assertTrue(report['complete'])
        self.assertEqual(report['readiness'],json.loads(raw));self.assertEqual(report['readinessClosing'],json.loads(raw))
        for row in report['readinessCommands']:
            self.assertEqual(pathlib.Path(row['stdout']['path']).read_bytes(),raw)
        self.assertFalse(report['capabilityQualified']);self.assertFalse(report['liveReady']);self.assertFalse(report['acceptance'])
        self.assertTrue(all(v is None for v in report['metrics'].values()))
        with path.open('rb') as stream:closing=stream.read(131073)
        self.assertEqual(len(closing),int(size));self.assertEqual(digest(closing),sha);self.assertEqual(path.lstat(),opening)
        print('PINNED_NOTIFY_CENSUS_RAW_REPLAY_PASSED bytes='+size+' sha256='+sha)

    def test_real_ucode_literal_compile_and_bounded_fixed_parser_execution(self):
        import os
        runtime=os.environ.get('UCODE_BIN');module=os.environ.get('UCODE_FS_DIR')
        if not runtime or not module:self.skipTest('real pinned ucode and fs module required')
        from decision_session import bounded_command,timed_command
        runtime_files=[pathlib.Path(runtime),pathlib.Path(module)/'fs.so',pathlib.Path(module)/'libucode.so.0']
        opening={str(p):digest(p.read_bytes()) for p in runtime_files}
        compile_result=bounded_command([runtime,'-L',module,'-c','-o',str(self.root/'collector.ucb'),'-'],input_bytes=self.cli.TRACING_READINESS_CODE.encode(),timeout=15,stdout_cap=8192,stderr_cap=8192)
        self.assertEqual(compile_result['stdout'],b'');self.assertEqual(compile_result['stderr'],b'')
        # Execute the unchanged literal against this isolated local Linux host.
        # Its optional/absent observations are not evidence about an OpenWrt VM.
        native=shlex.split(timed_command([runtime,'-L',module,'--','-',os.uname().nodename],25000));native[0]=runtime
        actual=bounded_command(native,input_bytes=self.cli.TRACING_READINESS_CODE.encode(),timeout=30,stdout_cap=131072,stderr_cap=16384)
        self.assertTrue(actual['stderr'].endswith(b'bm-decision-command rc=0\n'))
        diagnostics=actual['stderr'][:-len(b'bm-decision-command rc=0\n')]
        if diagnostics:
            self.assertFalse(pathlib.Path('/bin/busybox').exists())
            self.assertEqual(diagnostics,b'sh: 1: /bin/busybox: not found\n')
            self.assertEqual(json.loads(actual['stdout'])['config']['state'],'unread')
            self.assertIn(dict(path='/proc/config.gz',reason='unread'),json.loads(actual['stdout'])['errors'])
        self.assertEqual(json.loads(actual['stdout'])['hostname'],os.uname().nodename)
        # This identity came from real fs.lstat in the unchanged literal above,
        # not from the finite fs fixture below or a Python os.stat conversion.
        native_dev=json.loads(actual['stdout'])['kernelRelease']['identity']['dev']
        self.assertIs(type(native_dev),dict);self.assertEqual(set(native_dev),{'major','minor'})
        for part in ('major','minor'):self.assertIs(type(native_dev[part]),int);self.assertGreaterEqual(native_dev[part],0)
        # Evaluate the exact literal's mount/config/counter loops with finite fs
        # fixtures. This proves syntax/runtime semantics, not target capability.
        fixture=dict(self.observation(True))
        files={'/proc/sys/kernel/random/boot_id':fixture['bootId'],'/proc/sys/kernel/hostname':fixture['hostname'],
            '/proc/sys/kernel/osrelease':'6.6.86\n','/proc/self/mountinfo':'1 0 0:1 / /sys/kernel/tracing rw - tracefs tracefs rw\n',
            '/sys/kernel/tracing/trace_clock':'local [mono]\n','/sys/kernel/tracing/current_tracer':'nop\n','/sys/kernel/tracing/tracing_on':'0\n',
            '/sys/kernel/tracing/per_cpu/cpu0/stats':'entries: 2\noverrun: 0\nnow ts: 123.456\n',
            '/sys/kernel/tracing/per_cpu/cpu1/stats':'entries: 0\noverrun: 0\n',
            '/sys/kernel/tracing/uprobe_profile':'private_probe_name 9007199254740993 0\n','/proc/config.gz':'compressed fixture'}
        prefix='let files='+json.dumps(files)+'; let fs={lstat:function(p){if(p=="/sys/kernel/debug/tracing")return null;return {type:p=="/sys/kernel/tracing"?"directory":"file",uid:0,gid:0,mode:420,nlink:1,inode:42,dev:{major:0,minor:1},size:123};},readfile:function(p,cap){return files[p];},popen:function(cmd,mode){return {read:function(cap){if(index(cmd,"sha256sum")>=0)return "'+('1'*64)+'  fixed\\n";if(index(cmd,"zcat")>=0)return "CONFIG_UPROBES=y\\n# CONFIG_BPF is not set\\n";return "";},close:function(){return 0;}};}};\n'
        literal=self.cli.TRACING_READINESS_CODE.replace("import * as fs from 'fs';",prefix,1)
        supervisor=shlex.split(timed_command([runtime,'--','-',fixture['hostname']],25000))
        supervisor[0]=runtime
        got=bounded_command(supervisor,input_bytes=literal.encode(),timeout=30,stdout_cap=131072,stderr_cap=16384)
        self.assertEqual(got['stderr'],b'bm-decision-command rc=0\n')
        value=json.loads(got['stdout']);self.assertEqual(value['errors'],[])
        self.assertEqual(value['config']['flags'][0]['value'],'y');self.assertEqual(value['config']['flags'][-2]['value'],'n')
        root=value['traceRoots'][0];self.assertEqual(root['mount'],dict(path='/sys/kernel/tracing',filesystem='tracefs'))
        self.assertEqual(root['counters'][2]['value'],[dict(index=0,hits='9007199254740993',misses='0')])
        self.assertNotIn(b'private_probe_name',got['stdout']);self.assertEqual(root['counters'][0]['value'][-1],dict(key='now ts',value='123.456'))
        self.assertEqual(opening,{str(p):digest(p.read_bytes()) for p in runtime_files})
        print('REAL_TRACING_READINESS_LITERAL_COMPILED_AND_PARSER_EXECUTED')

if __name__=='__main__':unittest.main()
