"""Source opt-in CLI tests; mocks prove wiring, never a live endpoint/trace."""
import contextlib
import copy
import ast
import json
import os
import pathlib
import runpy
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import notify_ordinary_owner as owner
import notify_ordinary_capture as composite
import notify_source_capture as source

RIG=pathlib.Path(__file__).parent


class OrdinarySourceCliTests(unittest.TestCase):
    def test_selected_factory_passes_spec3_and_explicit_options_with_full_pin_save_drift_guard(self):
        tree=ast.parse((RIG/'measure-notify-vm.py').read_bytes())
        node=next(n for n in ast.walk(tree) if isinstance(n,ast.FunctionDef) and n.name=='ordinary_factory')
        factory_code=compile(ast.fix_missing_locations(ast.Module(body=[node],type_ignores=[])),'actual-ordinary-factory','exec')
        from host_underlay import read_file
        for drift in (False,True):
            with self.subTest(drift=drift),tempfile.TemporaryDirectory() as directory:
                root=pathlib.Path(directory);pins={};events=[]
                for key in ('report','bookends'):
                    path=root/key;path.write_bytes(b'closed native evidence\n');pins[key]=read_file(path,100)[1]
                def guard():
                    events.append('guard')
                    for pin in pins.values():
                        if read_file(pin['path'],100)[1]!=pin:raise ValueError('selected native closing drift')
                def save():
                    events.append('save')
                    if drift:(root/'report').write_bytes(b'drift\n')
                current=SimpleNamespace(row={},vm=SimpleNamespace(save=save))
                capture=lambda value,tracer,**kw:(value,tracer,kw)
                scope=dict(selected_native=pins,receiver_guard=guard,OrdinaryCapture=capture,source_tracer='pinned-strace',
                    args=SimpleNamespace(actor_source_forks=True,actor_selected_socket_ledger=True))
                exec(factory_code,scope)
                if drift:
                    with self.assertRaisesRegex(ValueError,'closing drift'):scope['ordinary_factory'](current)
                else:
                    value,tracer,kw=scope['ordinary_factory'](current)
                    self.assertIs(value,current);self.assertEqual(tracer,'pinned-strace')
                    self.assertEqual(kw,dict(fork_diagnostic=True,selected_socket_ledger=True))
                    self.assertEqual(events,['guard','save','guard'])
                self.assertEqual(current.row['selectedSocketNativeProfile'],{k:{n:p[n] for n in ('path','bytes','sha256')} for k,p in pins.items()})
                self.assertTrue(all('identity' in pin for pin in pins.values()))

    def test_selected_plan_keeps_native_pins_diagnostic_and_rejects_changed_checksum(self):
        import notify_p2_capture as p2
        for native in ('absent','pinned','wrong-hash'):
            with self.subTest(native=native),tempfile.TemporaryDirectory() as directory:
                root=pathlib.Path(directory);main=self.tool();original=main.__globals__['read_file']
                def read(path,*args,**kw):
                    if str(path)=='retained-p2':return b'P'*p2.BINARY_BYTES,dict(path='retained-p2',bytes=p2.BINARY_BYTES,sha256=p2.BINARY_SHA256)
                    return original(path,*args,**kw)
                flags=['--plan','--actor-selected-socket-ledger','--actor-source-forks','--actor-p2-full-input',
                    '--actor-ordinary-context','--actor-all-receivers','--actor-source-tracer','retained-strace',
                    '--actor-p2-probe','retained-p2','--actor-netifd-executable','exe','--actor-netifd-library','lib','--actor-finite-delivery']
                if native!='absent':
                    for key in ('profile','bookends'):
                        path=root/key;path.write_bytes(b'{"complete":false}\n');pin=original(path,100)[1]
                        flags.extend(['--actor-selected-native-'+key,str(path),'--actor-selected-native-'+key+'-sha256',
                            'a'*64 if native=='wrong-hash' and key=='profile' else pin['sha256']])
                values=dict(read_file=read,receiver_source=lambda:(RIG.parent,dict(path='fixture-manifest',sha256='f'*64)),
                    target_lock=lambda *args:self.fail('selected plan acquired target lease'))
                with self.pinned(),patch.object(owner,'context_inputs',return_value=((b'exe',{'sha256':'a'*64}),(b'lib',{'sha256':'b'*64}))),patch.dict(main.__globals__,values):
                    if native=='wrong-hash':
                        with self.assertRaises(SystemExit):main(self.args(root,flags))
                        self.assertFalse((root/'out').exists());continue
                    self.assertEqual(main(self.args(root,flags)),0)
                row=json.loads((root/'out/result.json').read_text())
                self.assertTrue(row['planReady']);self.assertTrue(row['selectedSocketLedgerRequested'])
                self.assertFalse(row['selectedSocketLedgerQualified']);self.assertFalse(row['selectedSocketNativeProfileQualified'])
                self.assertIsNone(row['metrics']['deliveryDrop']);self.assertFalse(row['acceptance'])
                self.assertEqual(row['selectedSocketNativeProfile'] is None,native=='absent')

    def test_selected_flags_and_native_pin_pairs_refuse_before_any_input_or_output(self):
        complete=['--actor-source-forks','--actor-p2-full-input','--actor-ordinary-context',
            '--actor-all-receivers','--actor-source-tracer','missing','--actor-p2-probe','missing']
        cases=[[],*([flag for flag in complete if flag!=missing] for missing in
            ('--actor-source-forks','--actor-p2-full-input','--actor-ordinary-context','--actor-all-receivers'))]
        cases.extend([*complete,*extra] for extra in (
            ['--actor-selected-native-profile','missing'],
            ['--actor-selected-native-profile','missing','--actor-selected-native-profile-sha256','a'*64,
                '--actor-selected-native-bookends','missing','--actor-selected-native-bookends-sha256','bad']))
        for flags in cases:
            with self.subTest(flags=flags),tempfile.TemporaryDirectory() as directory:
                root=pathlib.Path(directory)
                with patch.object(source,'verified_binary',side_effect=AssertionError('invalid selected flags reached input')),self.assertRaises(SystemExit):
                    self.tool()(self.args(root,['--actor-selected-socket-ledger',*flags]))
                self.assertFalse((root/'out').exists())
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory)
            with self.assertRaises(SystemExit):self.tool()(self.args(root,['--actor-selected-native-profile','missing']))
            self.assertFalse((root/'out').exists())

    def test_p2_full_input_conflicts_refuse_before_inputs_output_or_lease(self):
        required=['--actor-all-receivers','--actor-source-tracer','missing','--actor-p2-probe','missing']
        cases=[[],required[:1],required[:-2],required[1:]]
        cases.extend([*required,*extra] for extra in (['--actor-preflight'],['--actor-inspect-kit','/tmp/bm-rig-transition-123'],
            ['--actor-subscriber-census'],['--actor-signal-probe'],['--actor-timeout-probe'],['--actor-disconnect-probe'],['--actor-netifd-context'],['--mode','passive']))
        for flags in cases:
            with self.subTest(flags=flags),tempfile.TemporaryDirectory() as directory:
                root=pathlib.Path(directory)
                with patch.object(source,'verified_binary',side_effect=AssertionError('invalid full input reached input validation')),self.assertRaises(SystemExit):
                    self.tool()(self.args(root,['--actor-p2-full-input',*flags]))
                self.assertFalse((root/'out').exists())

    def test_p2_full_input_plan_is_local_and_explicitly_unqualified(self):
        import notify_p2_capture as p2
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);main=self.tool();original=main.__globals__['read_file']
            def read(path,*args,**kw):
                if str(path)=='retained-p2':return b'P'*p2.BINARY_BYTES,dict(path='retained-p2',bytes=p2.BINARY_BYTES,sha256=p2.BINARY_SHA256)
                return original(path,*args,**kw)
            def no_lease(*args):self.fail('full input plan acquired target lease')
            globals=dict(read_file=read,receiver_source=lambda:(RIG.parent,dict(path='fixture-manifest',sha256='f'*64)),target_lock=no_lease)
            flags=['--plan','--actor-all-receivers','--actor-source-tracer','retained-strace','--actor-p2-probe','retained-p2','--actor-p2-full-input']
            with self.pinned(),patch.dict(main.__globals__,globals),patch.object(owner,'run_owner',side_effect=AssertionError('plan ran owner')):
                self.assertEqual(main(self.args(root,flags)),0)
            row=json.loads((root/'out/result.json').read_text())
            self.assertTrue(row['planReady']);self.assertTrue(row['p2FullMonitorInputRequested']);self.assertFalse(row['p2FullMonitorInputComplete'])
            for name in ('complete','collectionComplete','sourceComplete','peerSocketQualified','exclusiveWriterQualified','acceptance'):self.assertIs(row[name],False)
            self.assertTrue(all(value is None for value in row['metrics'].values()))

    def test_fork_option_refuses_incompatible_scope_before_any_input_or_output(self):
        cases=([],['--actor-source-tracer','missing','--actor-finite-delivery'],['--actor-source-tracer','missing','--actor-preflight'],
            ['--actor-source-tracer','missing','--actor-signal-probe'],['--actor-source-tracer','missing','--mode','passive'])
        for flags in cases:
            with self.subTest(flags=flags),tempfile.TemporaryDirectory() as directory:
                root=pathlib.Path(directory)
                with patch.object(source,'verified_binary',side_effect=AssertionError('invalid fork flags reached inputs')),self.assertRaises(SystemExit):
                    self.tool()(self.args(root,['--actor-source-forks',*flags]))
                self.assertFalse((root/'out').exists())

    def test_fork_plan_is_explicitly_unqualified_and_never_takes_lease(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);main=self.tool()
            with self.pinned(),patch.dict(main.__globals__,target_lock=lambda *args:self.fail('fork plan acquired lease')):
                self.assertEqual(main(self.args(root,['--plan','--actor-source-tracer','retained-strace','--actor-source-forks'])),0)
            row=json.loads((root/'out/result.json').read_text())
            self.assertTrue(row['forkDiagnosticRequested']);self.assertFalse(row['descriptorHistoryQualified'])
            self.assertFalse(row['finiteDescendantNoninterferenceQualified']);self.assertFalse(row['acceptance'])

    def tool(self):return runpy.run_path(str(RIG/'measure-notify-vm.py'))['main']

    def profile(self,root):
        path=root/'profile.json';path.write_text(json.dumps(dict(schema=1,role='upgrade',name='bm-upgrade-acceptance',host='127.0.0.1',port=2223,rigRoot=str(root/'bm-upgrade-acceptance'))))
        return path

    def args(self,root,extra=()):
        return ['--profile',str(self.profile(root)),'--out',str(root/'out'),'--mode','ordinary-actor','--maintenance',*extra]

    def pinned(self):
        return patch.multiple(source,verified_binary=lambda p:pathlib.Path(p),read_file=lambda *a:(b'binary',dict(path='retained-strace',bytes=6,sha256=source.BINARY_SHA256)))

    def test_option_conflicts_refuse_before_output_or_tracer_validation(self):
        cases=[['--mode',mode,'--actor-source-tracer','missing','--plan'] for mode in ('passive','reconnect','backlog')]
        cases += [['--actor-source-tracer','missing','--plan',*flags] for flags in
            (['--actor-preflight'],['--actor-inspect-kit','/tmp/bm-rig-transition-123'])]
        for flags in cases:
            with self.subTest(flags=flags),tempfile.TemporaryDirectory() as directory:
                root=pathlib.Path(directory)
                with patch.object(source,'verified_binary',side_effect=AssertionError('invalid options reached tracer read')),self.assertRaises(SystemExit):self.tool()(self.args(root,flags))
                self.assertFalse((root/'out').exists())

    def test_real_wrong_binary_and_changed_second_hash_refuse_before_output(self):
        for second in (False,True):
            with self.subTest(second=second),tempfile.TemporaryDirectory() as directory:
                root=pathlib.Path(directory);tracer=root/'strace';tracer.write_bytes(b'not the retained binary')
                scope=patch.object(source,'verified_binary',return_value=tracer) if second else contextlib.nullcontext()
                with scope,self.assertRaises(ValueError):self.tool()(self.args(root,['--plan','--actor-source-tracer',str(tracer)]))
                self.assertFalse((root/'out').exists())

    def test_plan_is_offline_and_every_acceptance_metric_stays_unqualified(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);main=self.tool()
            with self.pinned(),patch.dict(main.__globals__,target_lock=lambda *a:self.fail('plan took lease')),patch.object(owner,'run_owner',side_effect=AssertionError('plan ran owner')):
                code=main(self.args(root,['--plan','--actor-source-tracer','retained-strace']))
            row=json.loads((root/'out/result.json').read_text());self.assertEqual(code,0)
            for name in ('complete','collectionComplete','sourceCollectionComplete','acceptance','sourceComplete','peerSocketQualified','exclusiveWriterQualified','globalNotifyAccepted','tracedLatencyPerformanceAcceptance'):
                self.assertIs(row[name],False,name)
            self.assertTrue(row['ptraceDiagnostic']);self.assertTrue(row['planReady']);self.assertTrue(all(value is None for value in row['metrics'].values()))
            self.assertEqual(row['sourceTracer']['sha256'],source.BINARY_SHA256)
            for name in ('notify_source_capture.py','notify_ordinary_capture.py','measure-notify-vm.py'):self.assertIn(name,row['toolHashes'])

    def actual(self,root,*,enabled=True,fault=None,complete=True):
        main=self.tool();seen=[]
        @contextlib.contextmanager
        def lease(profile):seen.append('lease');yield 42;seen.append('released')
        token=object()
        def make(actual_owner,tracer):seen.append(('factory',actual_owner,str(tracer)));return token
        def run(vm,fd,**kw):
            seen.append(('run',fd));self.assertFalse(kw['preflight_only'])
            if enabled:self.assertIs(kw['collector_factory']('actual-owner'),token)
            else:self.assertNotIn('collector_factory',kw)
            vm.report['ordinaryActor']=dict(complete=True,protocol=dict(complete=True),collector=dict(complete=True),
                ordinaryCapture=dict(complete=complete,collectionComplete=complete,cleanup=dict(complete=True)))
            def guard():
                if fault=='guard':raise ValueError('closing guard failed')
            return SimpleNamespace(guard=guard)
        flags=['--actor-hotplug-audit','audit','--actor-hotplug-audit-sha256','a'*64]
        if enabled:flags+=['--actor-source-tracer','retained-strace']
        with self.pinned(),patch.object(owner,'audit_input',return_value=({},{})),patch.object(owner,'run_owner',run),patch.object(composite,'OrdinaryCapture',make),patch.dict(main.__globals__,target_lock=lease,os=SimpleNamespace(name='posix',geteuid=lambda:0,replace=os.replace)):
            code=main(self.args(root,flags))
        return code,json.loads((root/'out/result.json').read_text()),seen

    def test_opt_in_passes_factory_and_distinguishes_collection_from_acceptance(self):
        with tempfile.TemporaryDirectory() as directory:
            code,row,seen=self.actual(pathlib.Path(directory))
            self.assertEqual(code,0);self.assertEqual(seen[2],('factory','actual-owner','retained-strace'));self.assertEqual(seen[-1],'released')
            self.assertTrue(row['sourceCollectionComplete']);self.assertTrue(row['collectionComplete']);self.assertFalse(row['sourceComplete']);self.assertFalse(row['acceptance']);self.assertTrue(all(v is None for v in row['metrics'].values()))

    def test_missing_composite_success_cannot_borrow_observer_or_owner_complete(self):
        with tempfile.TemporaryDirectory() as directory:
            code,row,seen=self.actual(pathlib.Path(directory),complete=False)
            self.assertEqual(code,1);self.assertFalse(row['complete']);self.assertFalse(row['collectionComplete']);self.assertFalse(row['actorQualified'])

    def test_default_actor_passes_no_factory_and_has_original_output_shape(self):
        with tempfile.TemporaryDirectory() as directory:
            code,row,seen=self.actual(pathlib.Path(directory),enabled=False)
            self.assertEqual(code,0);self.assertTrue(row['collectionComplete']);self.assertNotIn('sourceCaptureRequested',row);self.assertNotIn('sourceCollectionComplete',row)
            self.assertFalse(any(isinstance(event,tuple) and event[0]=='factory' for event in seen))

    def test_failed_final_guard_demotes_composite_and_preserves_optimistic_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);code,row,seen=self.actual(root,fault='guard')
            self.assertEqual(code,1);self.assertFalse(row['complete']);self.assertFalse(row['sourceCollectionComplete']);self.assertFalse(row['ordinaryActor']['ordinaryCapture']['complete'])
            self.assertTrue(row['ordinaryActor']['ordinaryCapture']['censored']);self.assertFalse(row['ordinaryActor']['protocol']['complete'])
            # run_owner fake does not publish a prior result. Production owner
            # publication and after-replace failure are tested separately below.

    def test_after_replace_publication_failure_republishes_failed_closure(self):
        from lab_session import LabSession
        original=LabSession.save
        seen=[]
        def save(vm):
            original(vm);seen.append(copy.deepcopy(vm.report))
            if len(seen)==1:raise OSError('after optimistic replace')
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory)
            with patch.object(LabSession,'save',save):code,row,events=self.actual(root)
            self.assertEqual(code,1);self.assertFalse(row['complete']);self.assertFalse(row['sourceCollectionComplete'])
            self.assertTrue((root/'out/unclosed-result.json').is_file());self.assertTrue(seen[0]['complete']);self.assertFalse(seen[-1]['complete'])

class OrdinarySourceV8NativeTests(unittest.TestCase):
    def test_actual_fs_all_source_guest_fragments_compile_without_execution(self):
        binary,module=os.environ.get('UCODE_BIN'),os.environ.get('UCODE_FS_DIR')
        self.assertTrue(binary and module,'explicit retained native ucode/fs required')
        fragments=[]
        for name in ('notify_source_capture.py','notify_ordinary_capture.py'):
            tree=ast.parse((RIG/name).read_text())
            for node in ast.walk(tree):
                if isinstance(node,ast.Constant) and isinstance(node.value,str) and node.value.lstrip().startswith("import * as fs from 'fs';"):
                    body=node.value
                    if 'expected.directory' in body:body='let expected={};\n'+body
                    fragments.append((name,node.lineno,body))
        self.assertEqual(len(fragments),9,'original eight fixed source guest bodies plus owned signal helper covered; detached closure body has its own required native test')
        with tempfile.TemporaryDirectory() as directory:
            # Existing retained host runtime has real fs but no uloop plugin.
            # This explicit nonexecuting import fixture proves syntax only;
            # SourceCapture.prepare must compile real guest imports before ptrace.
            fixture=pathlib.Path(directory)/'uloop.uc'
            fixture.write_text(''.join("export function "+name+"(){die('syntax only');};\n" for name in ('init','process','timer','end','run','done')))
            for number,(name,line,body) in enumerate(fragments):
                with self.subTest(source=name,line=line):
                    script=pathlib.Path(directory)/('source%d.uc'%number);script.write_text(body)
                    got=subprocess.run([binary,'-L',str(pathlib.Path(module)/'*.so'),'-L',str(pathlib.Path(directory)/'*.uc'),'-c','-o',str(script)+'.ucb',str(script)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10,check=False)
                    self.assertEqual(got.returncode,0,got.stderr.decode(errors='replace'));self.assertEqual(got.stdout,b'')
                    self.assertTrue(pathlib.Path(str(script)+'.ucb').stat().st_size>0)


if __name__=='__main__':unittest.main()
