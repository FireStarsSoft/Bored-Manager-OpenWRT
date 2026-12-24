"""Finite guard fixtures; no VM, SSH, signals or installed files."""
import copy
import hashlib
import json
import os
import pathlib
import socket
import subprocess
import tempfile
import types
import unittest
from unittest import mock

import profile_current_guard as guard


def fixture():
    names=sorted(['bm_agent','bm_agent.apk-new','bm_pppoe','bm_pppoe.apk-new','bm_wanbind',
        'bm_wanbind.apk-new','dhcp','dropbear','firewall','luci','network','rpcd','system','uhttpd','attendedsysupgrade'])
    files={p:(None if p in guard.UNBOUND else 'a'*64) for p in guard.FIXED_FILES}
    files.update({'/etc/config/'+n:'a'*64 for n in names})
    expected=dict(schema=1,target='bm-scale-s500',boot='11111111-1111-1111-1111-111111111111',files=files,
        configNames=names,nativeMode='0',nativeChanges='',nativeArtifact=dict(path='/usr/lib/ucode/bmfast.so',sha256='b'*64))
    stamp=dict(type='file',dev=dict(major=1,minor=2),inode=12,mode=33188,uid=0,gid=0,nlink=1,size=1,mtime=3,ctime=4)
    def file(path,h):return dict(path=path,bytes=1,sha256=h or 'c'*64,lstat=copy.deepcopy(stamp),stat=copy.deepcopy(stamp))
    snapshot={k:copy.deepcopy(expected[k]) for k in ['schema','target','boot','configNames','nativeMode','nativeChanges']}
    snapshot.update(files=[file(p,h) for p,h in files.items()],nativeArtifact=file(expected['nativeArtifact']['path'],'b'*64),qualification=False,acceptance=False)
    o=dict(schema=1,collectionComplete=True,qualification=False,rawAllCmdlineRetained=False,fdTargetsRead=3,
        statCmdLinkStatusBytes=20000,rowFields=['pid','start','ppid','exeIndex','cwdIndex','argvBytes','classIndex'],
        rows=[],exes=[],cwds=['/root'],classes=[],candidates=[])
    roles=['rig-marker','generic-shell','product-agentd','product-pppoed','product-wanbindd','platform-netifd','platform-ubusd']
    for index,role in enumerate(roles):
        pid=str(101+index);ppid='102' if index==0 else '1';exe='/usr/bin/ucode'
        argv='ucode\0-e\0'+guard.PROCESSES+'\0' if index==0 else '-ash\0'
        if role.startswith('product-'):argv='/usr/bin/ucode\0-R\0-S\0/usr/share/bm/'+role[8:]+'.uc\0'
        if role.startswith('platform-'):exe='/sbin/'+role[9:];argv=exe+'\0'
        if index==1:exe='/bin/busybox'
        if exe not in o['exes']:o['exes'].append(exe)
        o['classes'].append(role);o['rows'].append([pid,'123',ppid,o['exes'].index(exe),0,len(argv.encode()),index])
        o['candidates'].append(dict(pid=pid,start='123',ppid=ppid,argv=argv,exe=exe,cwd='/root',role=role,
            status=dict(tracerPid='0',uids=['81' if role=='platform-ubusd' else '0']*4)))
    o['openingPIDSet']=[r[0] for r in o['rows']];o['closingPIDSet']=copy.deepcopy(o['openingPIDSet'])
    o['readerSelfOpening']=dict(pid='101',start='123',ppid='102');o['readerSelfClosing']=copy.deepcopy(o['readerSelfOpening'])
    o['readerParent']=dict(pid='102',start='123',ppid='1');o['readerParentFDs']=[dict(fd=str(n),target='/dev/ttyS0') for n in range(3)]
    return o,snapshot,expected


class CurrentGuardPredicateTests(unittest.TestCase):
    def check(self,change,want=None):
        o,b,e=fixture();z=copy.deepcopy(b);change(o,b,z,e)
        value=guard.assess_current(o,guard.PROCESSES,b,z,e)
        self.assertIs(value['currentOnlyLiveAttributionAdmission'],want,value)
        for key in ['operationalAdmission','generalAdmission','historicalOwnedChildrenClosed','universalNamespaceClosed','livePassAttributionAdmission','unmatchedFDOnlyUsers']:self.assertIsNone(value[key])
        self.assertFalse(value['acceptance']);self.assertFalse(value['performanceAcceptance']);return value

    def test_current_predicate_positive_keeps_original_five_null(self):
        value=self.check(lambda *a:None,True);self.assertEqual(list(value['originalUnboundHashes'].values()),[None]*5)

    def test_unknown_helper_uid_tracer_parent_and_pid_membership_refuse(self):
        changes=[lambda o,b,z,e:o['candidates'][1].update(argv='-ash\0extra\0'),
            lambda o,b,z,e:o['candidates'][0]['status'].update(tracerPid='42'),
            lambda o,b,z,e:o['candidates'][0]['status'].update(uids=['1']*4),
            lambda o,b,z,e:o['readerParentFDs'][0].update(target='/dev/pts/0'),
            lambda o,b,z,e:o['closingPIDSet'].append('999')]
        for change in changes:
            with self.subTest(change=changes.index(change)):self.check(change)

    def test_unread_and_aggregate_read_overcap_refuse(self):
        for change in [lambda o,b,z,e:o.update(collectionComplete=False),lambda o,b,z,e:o.update(statCmdLinkStatusBytes=2097153)]:self.check(change)

    def test_additional_generic_sleep_remains_unresolved(self):
        def change(o,b,z,e):
            o['exes'].append('/bin/busybox');o['classes'].append('generic-sleep')
            o['rows'].append(['108','123','1',len(o['exes'])-1,0,8,len(o['classes'])-1])
            o['candidates'].append(dict(pid='108',start='123',ppid='1',argv='sleep\0'+'1\0',exe='/bin/busybox',cwd='/root',role='generic-sleep',status=dict(tracerPid='0',uids=['0']*4)))
            o['openingPIDSet'].append('108');o['closingPIDSet'].append('108')
        value=self.check(change);self.assertIn('unresolved known-class',value['reason'])

    def test_known_hash_config_and_native_changes_refuse(self):
        def hash_change(o,b,z,e):b['files'][0]['sha256']=z['files'][0]['sha256']='d'*64
        for change in [hash_change,lambda o,b,z,e:z.update(nativeMode='1'),lambda o,b,z,e:z['configNames'].pop(),
            lambda o,b,z,e:z['nativeArtifact'].update(sha256='d'*64)]:self.check(change)

    def test_current_five_missing_bool_inode_and_typed_drift_refuse(self):
        for change in [lambda o,b,z,e:z['files'][4]['stat'].update(inode=13),
            lambda o,b,z,e:(b['files'][4]['stat'].update(inode=True),z['files'][4]['stat'].update(inode=True)),
            lambda o,b,z,e:(b['files'].pop(4),z['files'].pop(4)),lambda o,b,z,e:z['files'][4].update(sha256='d'*64)]:self.check(change)


class CurrentGuardLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=pathlib.Path(self.tmp.name).resolve()
        self.o,self.snapshot,self.expected=fixture();self.out=self.root/'out';self.out.mkdir()
        def data(name,value):
            p=self.root/name;p.write_text(json.dumps(value)+'\n');b=p.read_bytes();return dict(path=str(p),bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
        self.expected_pin=data('expected.json',self.expected)
        qemu=dict(schema=1,vm='bm-scale-s500',ssh='127.0.0.1:2222',http='http://127.0.0.1:18080',rigRoot=str(self.root),uid=0,imageIdentity=dict(device=1,inode=1,size=1,uid=0),pid=1,startTime=1,argv=['qemu-system-x86_64'],cwd='/',executable='/usr/bin/qemu-system-x86_64',executableSha256='a'*64)
        self.passive_pin=data('passive.json',dict(complete=True,currentHostGuardsPassed=True,unknown=[],opening=dict(qemu=qemu),closing=dict(qemu=qemu),backupHistoricalSha256='a'*64,backupBodyRehashed=False))
        self.spec=dict(schema=1,target='bm-scale-s500',expected=self.expected_pin,passiveProof=self.passive_pin)
        self.spec_pin=data('spec.json',self.spec);self.guard=guard.CurrentOperationalGuard(self.spec_pin['path'],self.spec_pin['sha256'])
        self.report=dict(complete=False);self.vm=types.SimpleNamespace(out=self.out,root=self.root,stamp='12345',
            hostname='bm-scale-s500',profile=dict(role='scale',host='127.0.0.1',port=2222),report=self.report,
            ownership=mock.Mock(),console=self.console,save=self.save)
        self.budget=types.SimpleNamespace(remaining=mock.Mock(return_value=100))
        self.window=types.SimpleNamespace(state=dict(restored=True,watchdogExited=True));self.raw_fault=None
        self.patch=mock.patch.multiple(guard,verify_target_lock=mock.Mock(),host_scan=mock.Mock(return_value=dict(matches=[],unread=[],disappeared=[])),proc_identity=mock.Mock(return_value=dict(pid=os.getpid(),startTicks='1',parentPid=1)))
        self.patch.start();self.addCleanup(self.patch.stop)
        self.host=mock.patch.object(self.guard,'host_fence');self.host.start();self.addCleanup(self.host.stop)

    def save(self):
        from lab_session import LabSession
        LabSession.save(self.vm)

    def console(self,command,label,**options):
        options['before_send']();suffix=label.removeprefix('current-before-').removeprefix('current-after-')
        ns=dict(schema=1,complete=True,rows=[],unread=[])
        value=self.o if suffix=='process-users' else ns if suffix.startswith('namespace-') else self.snapshot
        raw=json.dumps(value).encode()+b'\r\n\r\nBM_12345_'+label.encode()+b':0\r\nroot@bm-scale-s500:~# '
        if self.raw_fault:raw=self.raw_fault(raw)
        (self.out/(label+'.console')).write_bytes(raw)

    def collect(self,phase='before'):
        self.guard.collect(self.vm,object(),self.budget,phase,self.window)

    def test_same_owner_five_calls_unique_labels_and_final_publication(self):
        self.collect();self.assertIsNone(self.guard.row['currentOnlyLiveAttributionAdmission'])
        # A normal atomic replacement of known instrumented source may change its inode.
        for row in self.snapshot['files'][:3]:row['lstat']['inode']=row['stat']['inode']=20
        self.collect('after');self.report['complete']=True;self.guard.finish(self.vm,self.budget,True)
        self.assertTrue(self.guard.row['currentOnlyLiveAttributionAdmission']);self.assertTrue(self.guard.row['normalPublicationClosed'])
        self.assertEqual(len(list(self.out.glob('*.console'))),10);self.assertEqual(len(list(self.out.glob('*.command'))),10)
        self.assertIsNone(self.guard.row['historicalOwnedChildrenClosed']);self.assertIsNone(self.guard.row['unmatchedFDOnlyUsers'])

    def test_evidence_collision_refuses_before_console_dispatch(self):
        (self.out/'current-before-identity-opening.command').write_text('foreign')
        with self.assertRaisesRegex(ValueError,'collision'):self.collect()
        self.assertFalse(list(self.out.glob('*.console')));self.assertFalse(self.report['complete'])

    def test_repeat_phase_and_after_without_restore_refuse(self):
        with self.assertRaises(ValueError):self.collect('after')
        self.collect()
        with self.assertRaises(ValueError):self.collect()
        for key in ['restored','watchdogExited']:
            self.window.state[key]=False
            with self.assertRaisesRegex(ValueError,'restore/watchdog'):self.collect('after')
            self.window.state[key]=True

    def test_marker_nonzero_duplicate_missing_prompt_and_censor_refuse(self):
        self.raw_fault=lambda b:b.replace(b':0\r\nroot',b':254\r\nroot')
        with self.assertRaises(ValueError):self.collect()
        self.assertIsNone(self.guard.row['currentOnlyLiveAttributionAdmission'])
        raw=b'{"schema":1}\r\n\r\nBM_1_current-before-identity-opening:0\r\nroot@bm-scale-s500:~# '
        for fault in [lambda b:b.replace(b':0\r\nroot',b':254\r\nroot'),lambda b:b+b'\nBM_1_current-before-identity-opening:0\r\n',lambda b:b[:-25],lambda b:b'x'*65537]:
            with self.assertRaises(ValueError):guard.parse_console(fault(raw),'fixed','current-before-identity-opening','1')

    def test_current_host_unread_refuses_before_guest(self):
        guard.host_scan.return_value=dict(matches=[],unread=['unread'],disappeared=[])
        with self.assertRaisesRegex(ValueError,'host known-helper'):self.collect()
        self.assertFalse(list(self.out.glob('*.console')))

    def test_lease_and_budget_refusal_precede_any_console_or_command_write(self):
        guard.verify_target_lock.side_effect=ValueError('lease')
        with self.assertRaises(ValueError):self.collect()
        self.assertFalse(list(self.out.glob('*.command')))
        self.guard.phases.clear();guard.verify_target_lock.side_effect=None;self.budget.remaining.side_effect=TimeoutError('budget')
        with self.assertRaises(TimeoutError):self.collect()
        self.assertFalse(list(self.out.glob('*.command')))

    def test_spec_and_expected_pin_drift_refuse_before_guest(self):
        pathlib.Path(self.expected_pin['path']).write_text('{}')
        with self.assertRaisesRegex(ValueError,'drift'):self.collect()
        self.assertFalse(list(self.out.glob('*.command')))

    def test_between_phase_current_five_drift_refuses(self):
        self.collect();self.snapshot['files'][4]['stat']['inode']=100
        self.snapshot['files'][4]['lstat']['inode']=100
        with self.assertRaisesRegex(ValueError,'current-five'):self.collect('after')
        self.assertIsNone(self.guard.row['currentOnlyLiveAttributionAdmission'])

    def test_raw_identity_swap_demotes_final_publication(self):
        self.collect();self.collect('after');self.report['complete']=True
        path=self.out/'current-before-process-users.console';body=path.read_bytes();replacement=self.out/'replacement';replacement.write_bytes(body);os.replace(replacement,path)
        self.guard.finish(self.vm,self.budget,True)
        self.assertFalse(self.report['complete']);self.assertIsNone(self.guard.row['currentOnlyLiveAttributionAdmission'])

    def test_failed_publication_and_unclosed_lease_never_grant(self):
        self.collect();self.collect('after');self.report['complete']=True
        saved=self.vm.save;self.vm.save=mock.Mock(side_effect=[OSError('save failed'),None])
        self.guard.finish(self.vm,self.budget,True)
        self.assertFalse(self.report['complete']);self.assertIsNone(self.guard.row['currentOnlyLiveAttributionAdmission'])
        self.vm.save=saved;self.report['complete']=True;self.guard.finish(self.vm,self.budget,False)
        self.assertFalse(self.report['complete'])

    def test_spec_is_finite_data_not_library_or_executable_loading(self):
        for change in [lambda s:s.update(library='/arbitrary.py'),lambda s:s.update(schema=True),lambda s:s['expected'].update(bytes=True),lambda s:s['expected'].update(path='../relative')]:
            value=copy.deepcopy(self.spec);change(value);p=self.root/('bad-'+str(len(list(self.root.iterdir())))+'.json');p.write_text(json.dumps(value))
            with self.assertRaises((ValueError,OSError)):guard.CurrentOperationalGuard(str(p),hashlib.sha256(p.read_bytes()).hexdigest())

    def test_duplicate_keys_nan_and_oversized_spec_refuse(self):
        for index,body in enumerate([b'{"schema":1,"schema":1}',b'{"schema":NaN}',b'x'*65537]):
            p=self.root/('invalid-'+str(index)+'.json');p.write_bytes(body)
            with self.assertRaises(ValueError):guard.CurrentOperationalGuard(str(p),hashlib.sha256(body).hexdigest())
        with self.assertRaises(ValueError):guard.passive_metadata(dict(dev=1,ino=1,bytes=1,mode=33188,uid=False,gid=0,links=1,mtimeNs=1,ctimeNs=1))

    def test_input_symlink_refuses_and_final_budget_expiry_demotes(self):
        alias=self.root/'alias.json';alias.symlink_to(pathlib.Path(self.spec_pin['path']))
        with self.assertRaises(ValueError):guard.CurrentOperationalGuard(str(alias),self.spec_pin['sha256'])
        self.collect();self.collect('after');self.report['complete']=True
        self.budget.remaining.side_effect=TimeoutError('closing deadline')
        self.guard.finish(self.vm,self.budget,True)
        self.assertFalse(self.report['complete']);self.assertFalse(self.guard.row['normalPublicationClosed'])

    def test_fresh_host_control_and_backup_metadata_fences(self):
        self.host.stop();work=self.root/'work';work.mkdir();controls=[];sockets=[]
        def old(p):
            s=p.lstat();return dict(path=str(p),identity=dict(dev=s.st_dev,ino=s.st_ino,bytes=s.st_size,mode=s.st_mode,uid=s.st_uid,gid=s.st_gid,links=s.st_nlink,mtimeNs=s.st_mtime_ns,ctimeNs=s.st_ctime_ns))
        for name in ['qemu.pid','bm-test.lock','console-control.sock','qemu.sock','console.log']:
            p=work/name
            if name.endswith('.sock'):
                sock=socket.socket(socket.AF_UNIX);sock.bind(str(p));sockets.append(sock);self.addCleanup(sock.close)
            else:p.write_bytes(b'1')
            controls.append(old(p))
        backup=self.root/'backups/b1/openwrt.img';backup.parent.mkdir(parents=True);backup.write_bytes(b'backup')
        self.guard.passive['closing'].update(controls=controls,backup=old(backup))
        with mock.patch.object(guard,'capture',return_value=self.guard.passive['closing']['qemu']):
            self.guard.host_fence(self.vm)
            backup.write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError,'backup metadata'):self.guard.host_fence(self.vm)

    def test_qemu_epoch_drift_and_guarded_current_host_matches_refuse(self):
        self.host.stop()
        with mock.patch.object(guard,'capture',return_value=dict(vm='bm-scale-s500',pid=99)):
            with self.assertRaisesRegex(ValueError,'QEMU'):self.collect()
        self.assertFalse(list(self.out.glob('*.command')))


class CurrentGuardNativeTests(unittest.TestCase):
    def test_all_three_unchanged_readonly_programs_compile_real_ucode(self):
        binary=os.environ.get('UCODE_BIN');fsdir=os.environ.get('UCODE_FS_DIR')
        self.assertTrue(binary and fsdir,'pinned real ucode/fs required by bounded native gate')
        with tempfile.TemporaryDirectory(prefix='current-guard-') as tmp:
            root=pathlib.Path(tmp)
            for name in ['IDENTITY','NAMESPACE','PROCESSES']:
                p=root/(name+'.uc');p.write_text(getattr(guard,name))
                value=subprocess.run([binary,'-L',fsdir,'-c','-o',str(root/(name+'.ucb')),str(p)],capture_output=True,timeout=5)
                self.assertLessEqual(len(value.stdout),65536);self.assertLessEqual(len(value.stderr),16384)
                self.assertEqual(value.returncode,0,(name,value.stderr.decode(errors='replace')))






class CurrentGuardPublicationWireTests(unittest.TestCase):
    """Real saver plus the real producer's tuple-valued window report shape."""

    def setUp(self):
        from daemon_profile_window import DaemonProfileWindow
        from daemon_recovery import identities
        from lab_session import LabSession
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.out=pathlib.Path(self.tmp.name).resolve()
        self.guard=object.__new__(guard.CurrentOperationalGuard)
        self.guard.failed=None;self.guard.phases={p:dict(admission=True) for p in ('before','after')}
        self.guard.row={};self.guard.recheck=mock.Mock()
        self.vm=object.__new__(LabSession);self.vm.out=self.out;self.vm.hostname='bm-scale-s500'
        self.vm.report=dict(complete=True,currentOperationalGuard=self.guard.row,largeInteger=2**63+17,text='Việt Nam')
        window=DaemonProfileWindow(self.vm,attribution=True,run_id='a'*32)
        for index,label in enumerate(('original','instrumented','instrumented-closing','restored')):
            rows=[]
            for number,role in enumerate(('agentd','pppoed','wanbindd')):
                pid=100+number;start=900+number+(index if role=='wanbindd' else 0)
                fields=['S']+['0']*18+[str(start)]
                rows.append(dict(name=role,path='/proc/'+str(pid),cmdline='/usr/bin/ucode -R -S /usr/share/bm/'+role+'.uc',
                    stat=str(pid)+' (ucode) '+' '.join(fields),fdCount=3,limits='Max open files 1024 1024 files\n',status='VmRSS:\t100 kB\n'))
            found=identities(rows)
            self.assertTrue(all(type(value) is tuple for value in found.values()))
            window.state['epochs'][label]=dict(epoch=dict(bootId='b'*36,pid=102,startTicks=str(found['wanbindd'][1])),
                identities=found,executable=dict(path='/usr/bin/ucode',sha256='c'*64))
        self.budget=types.SimpleNamespace(remaining=mock.Mock(return_value=100))

    def finish(self):self.guard.finish(self.vm,self.budget,True)

    def refused(self,reason):
        self.assertFalse(self.vm.report['complete'])
        self.assertIsNone(self.guard.row['currentOnlyLiveAttributionAdmission'])
        self.assertFalse(self.guard.row['normalPublicationClosed'])
        self.assertIn(reason,self.vm.report['currentGuardError'])

    def test_real_save_nested_epoch_tuples_match_exact_wire_and_keep_integer_precision(self):
        tuples=self.vm.report['profileWindow']['epochs']['original']['identities']
        self.finish()
        self.assertTrue(self.vm.report['complete']);self.assertTrue(self.guard.row['normalPublicationClosed'])
        raw=(self.out/'result.json').read_bytes()
        self.assertEqual(raw,(json.dumps(self.vm.report,indent=2,ensure_ascii=False,allow_nan=False)+'\n').encode('utf-8'))
        parsed=guard.strict(raw);self.assertEqual(parsed['largeInteger'],2**63+17)
        self.assertEqual(parsed['text'],'Việt Nam')
        self.assertTrue(all(type(v) is tuple for v in tuples.values()))
        self.assertTrue(all(type(v) is list for v in parsed['profileWindow']['epochs']['original']['identities'].values()))
        self.assertNotEqual(parsed,self.vm.report)
        self.assertIsNone(self.guard.row.get('historicalOwnedChildrenClosed'))

    def test_real_save_then_changed_value_refuses_and_persists_demotion(self):
        saved=self.vm.save
        def tamper():
            saved();p=self.out/'result.json';p.write_bytes(p.read_bytes().replace(b'9223372036854775825',b'9223372036854775826'))
        self.vm.save=tamper;self.finish();self.refused('final guard publication reread')
        self.assertFalse(guard.strict((self.out/'result.json').read_bytes())['complete'])

    def test_real_save_then_nonexact_whitespace_refuses(self):
        saved=self.vm.save
        def tamper():
            saved();p=self.out/'result.json';p.write_bytes(p.read_bytes()+b'\n')
        self.vm.save=tamper;self.finish();self.refused('final guard publication reread')

    def test_real_saved_duplicate_json_keys_refuse_before_byte_equality(self):
        saved=self.vm.save
        def tamper():
            saved();p=self.out/'result.json';p.write_bytes(p.read_bytes().replace(b'{',b'{"complete": true,',1))
        self.vm.save=tamper;self.finish();self.refused('duplicate JSON key')

    def test_expected_integer_string_key_collision_refuses_without_lossy_normalization(self):
        self.vm.report['collision']={1:'integer','1':'string'}
        self.finish();self.refused('duplicate JSON key')

    def test_expected_nonfinite_value_refuses_and_records_failed_demotion_save(self):
        self.vm.report['invalid']=float('nan');self.finish();self.refused('Out of range float values')
        self.assertIn('Out of range float values',self.guard.row['failedPublicationSaveError'])
        self.assertFalse((self.out/'result.json').exists())

    def test_expected_unserializable_value_refuses(self):
        self.vm.report['invalid']=object();self.finish();self.refused('not JSON serializable')
        self.assertIn('not JSON serializable',self.guard.row['failedPublicationSaveError'])
        self.assertFalse((self.out/'result.json').exists())

    def test_real_save_failure_refuses_and_records_failed_demotion_save(self):
        with mock.patch('lab_session.save_json',side_effect=OSError('publication save blocked')):
            self.finish()
        self.refused('publication save blocked')
        self.assertEqual(self.guard.row['failedPublicationSaveError'],'publication save blocked')

    def test_publication_read_failure_demotes_and_real_save_retains_failure(self):
        with mock.patch.object(guard,'read_pin',side_effect=OSError('publication read blocked')):
            self.finish()
        self.refused('publication read blocked')
        self.assertFalse(guard.strict((self.out/'result.json').read_bytes())['complete'])

    def test_real_publication_file_cap_remains_fail_closed(self):
        saved=self.vm.save
        def oversized():
            saved();p=self.out/'result.json'
            with p.open('ab') as stream:stream.write(b' '*(16<<20))
        self.vm.save=oversized;self.finish();self.refused('regular input cap')

if __name__=='__main__':unittest.main()
