"""Offline refusal and state-machine checks; no VM or host-network contact."""
import copy
import contextlib
import io
import json
import math
import os
import pathlib
import runpy
import shlex
import shutil
import socket
import subprocess
import tempfile
import types
import unittest
from unittest import mock

import topology_owned_boot as owned
from cold_boot import traffic_proof
from lab_session import ConsoleCaptureLimit
import lab_session
from load_topology import topology
from topology_switch import PACKAGES, switch_script
from test_network_window import workload as reference_workload
from mapping_policy import state_context
from test_cold_boot import configured_cold_state, CAPTURED_RATE_WINDOWS
from test_mapping_policy import swap_clients

OLD = '11111111-1111-1111-1111-111111111111'
NEW = '22222222-2222-2222-2222-222222222222'
RESTORED = '33333333-3333-3333-3333-333333333333'
NONCE = 'a'*64
SHA = 'b'*64
SHUTDOWN = b'[ 123.000000] reboot: Restarting system\r\n'
BANNER = b'[    0.000000] Linux version 6.12.0 (fixture)\r\n'
# Exact captured GRUB-to-kernel framing: LF/CR leaves one CR before '['.
CAPTURED_GRUB_BOOT = (
    b"  Booting `OpenWrt'\n\r\n\r"
    b'[    0.000000] Linux version 6.12.94 (builder@buildhost) '
    b'(x86_64-openwrt-linux-musl-gcc (OpenWrt GCC 14.3.0 r33051-f5dae5ece4) '
    b'14.3.0, GNU ld (GNU Binutils) 2.44) #0 SMP Mon Jun 29 12:59:20 2026\r\n'
)


def receipt(phase='candidate', boot=OLD):
    return ('BM_TOPOLOGY_OWNED:'+phase+':'+NONCE+':'+boot+':'+SHA).encode()


def serial(phase='candidate', boot=OLD):
    return b'checked shell output\r\n'+receipt(phase,boot)+b'\r\n'+SHUTDOWN+BANNER


def portable_reports(test):
    # Windows ordering tests exercise bounded file/ACK parsing. Directory fsync
    # and actual atomic exchange remain mandatory in the separate POSIX tests.
    if os.name=='nt':
        import host_peer as h
        import host_underlay
        patch=mock.patch.object(h,'save_report',h.atomic_save_report);patch.start();test.addCleanup(patch.stop)
        def read(path,maximum=h.MAX_FILE):
            path=h.path_no_links(path);before=h.vm_boot.regular_file(path)
            body=path.read_bytes()
            if len(body)>maximum or h.vm_boot.regular_file(path)!=before:raise ValueError('bounded Windows fixture changed')
            return body,dict(path=str(path),bytes=len(body),sha256=owned.digest(body),identity=before)
        for module in (h,host_underlay):
            patch=mock.patch.object(module,'read_file',read);patch.start();test.addCleanup(patch.stop)


def full_reference():
    snapshot,inventory=reference_workload(wan=500,lan=1000)
    snapshot['boot']=RESTORED+'\n'
    for row in inventory['sessions']:row.update(rxBps=0,txBps=0)
    for field in ('config','packages','firmware','module','luci','native','networkInit','nft','publishers'):
        snapshot[field]='unchanged '+field
    return dict(snapshot=snapshot,inventory=inventory)


def recovery_fixture():
    """External host/process observations; no report grants a runtime owner."""
    return dict(hostIdentity=dict(bootId=OLD,kernel='fixture',networkNamespace='net:[1]'),
        vmIdentity=dict(schema=1,vm='bm-scale-s500',ssh='127.0.0.1:2222',http='http://127.0.0.1:18080',
            rigRoot='/fixture/bm-rig',uid=0,pid=123,startTime=456,cwd='/',argv=['qemu-system-x86_64','-name','bm-scale-s500'],
            executable='/usr/bin/qemu-system-x86_64',executableSha256=SHA,
            imageIdentity=dict(device=1,inode=2,size=1024,uid=0)),
        controls={name:dict(path='/fixture/bm-rig/work/'+name,device=1,inode=index,kind=kind)
            for index,(name,kind) in enumerate((('console-control.sock','socket'),('qemu.sock','socket'),('console.log','file')),3)})


GENERATION_FIELDS=(('vmIdentity','pid'),('vmIdentity','startTime'),('vmIdentity','argv'),
    ('vmIdentity','executable'),('vmIdentity','executableSha256'),('vmIdentity','cwd'),
    ('vmIdentity','imageIdentity','device'),('vmIdentity','imageIdentity','inode'),('vmIdentity','imageIdentity','size'),
    ('controls','console-control.sock','inode'),('controls','qemu.sock','inode'),('controls','console.log','inode'),
    ('hostIdentity','bootId'),('hostIdentity','kernel'),('hostIdentity','networkNamespace'))


def generation_drift(value,field):
    row=value
    for key in field[:-1]:row=row[key]
    key=field[-1];old=row[key]
    row[key]=old+1 if type(old) is int else old+['--foreign'] if isinstance(old,list) else old+'-foreign'


class RecoveryGenerationTests(unittest.TestCase):
    def test_exact_host_process_image_and_controls_refuse_each_changed_field(self):
        import host_peer as h
        expected=recovery_fixture();current=copy.deepcopy(expected)
        with mock.patch.object(h,'scale_profile',return_value=pathlib.Path('/fixture/bm-rig')), \
                mock.patch.object(h,'host_identity',side_effect=lambda:copy.deepcopy(current['hostIdentity'])), \
                mock.patch.object(h.vm_boot,'capture',side_effect=lambda _:copy.deepcopy(current['vmIdentity'])), \
                mock.patch.object(owned,'_recovery_controls',side_effect=lambda _:copy.deepcopy(current['controls'])):
            self.assertEqual(owned.recovery_identity({}),expected)
            self.assertEqual(owned.verify_recovery_generation({},expected),expected)
            for field in GENERATION_FIELDS:
                current=copy.deepcopy(expected);generation_drift(current,field)
                with self.subTest(field=field),self.assertRaisesRegex(ValueError,'generation differs'):
                    owned.verify_recovery_generation({},expected)
            for invalid in (None,{},dict(expected,guestBootId=OLD)):
                with self.subTest(invalid=invalid),self.assertRaises(ValueError):owned.verify_recovery_generation({},invalid)

    def test_capture_refuses_drift_between_initial_and_closing_observations(self):
        import host_peer as h
        expected=recovery_fixture();changed=copy.deepcopy(expected);generation_drift(changed,('vmIdentity','startTime'))
        with mock.patch.object(h,'scale_profile',return_value=pathlib.Path('/fixture/bm-rig')), \
                mock.patch.object(h,'host_identity',return_value=expected['hostIdentity']), \
                mock.patch.object(h.vm_boot,'capture',side_effect=[expected['vmIdentity'],changed['vmIdentity']]), \
                mock.patch.object(owned,'_recovery_controls',return_value=expected['controls']), \
                self.assertRaisesRegex(ValueError,'changed while capturing'):
            owned.recovery_identity({})

    @unittest.skipUnless(os.name=='posix','actual Unix control socket/inode proof requires POSIX')
    def test_actual_control_inodes_survive_append_but_refuse_replacement_link_and_wrong_type(self):
        with tempfile.TemporaryDirectory() as temp,contextlib.ExitStack() as stack:
            root=pathlib.Path(temp);work=root/'work';work.mkdir()
            for name in ('console-control.sock','qemu.sock'):
                stream=stack.enter_context(socket.socket(socket.AF_UNIX));stream.bind(str(work/name))
            log=work/'console.log';log.write_bytes(b'old boot')
            baseline=owned._recovery_controls(root)
            with log.open('ab') as stream:stream.write(SHUTDOWN+BANNER)
            self.assertEqual(owned._recovery_controls(root),baseline)
            log.rename(work/'old-console.log');log.write_bytes(b'foreign console')
            self.assertNotEqual(owned._recovery_controls(root),baseline)
            log.unlink();log.symlink_to(work/'old-console.log')
            with self.assertRaises(ValueError):owned._recovery_controls(root)
            log.unlink();log.write_bytes(b'original console')
            (work/'qemu.sock').unlink();(work/'qemu.sock').write_bytes(b'not a socket')
            with self.assertRaisesRegex(ValueError,'control type'):owned._recovery_controls(root)

    def console_fixture(self,out,current,expected,events,prompt_change=None):
        vm=lab_session.LabSession.__new__(lab_session.LabSession)
        vm.out=out;vm.hostname='bm-scale-s500';vm.stamp='123';vm.serial=out/'console-control.sock'
        vm.ownership=mock.Mock();vm.check=lambda label,ok:None if ok else self.fail(label)
        stream=mock.Mock();stream.__enter__=mock.Mock(return_value=stream);stream.__exit__=mock.Mock(return_value=False)
        stream.sendall.side_effect=lambda body:events.append(('send',body))
        replies=[b'root@bm-scale-s500:~# ',b'\nBM_123_restore-original:0\n']
        def receive(*args):
            if len(replies)==2 and prompt_change:prompt_change()
            return replies.pop(0)
        vm.receive=receive
        def fence():
            events.append(('fence',None));owned.verify_recovery_generation({},expected)
        return vm,stream,fence

    def test_console_prompt_wait_generation_drift_sends_no_restore_command(self):
        for field in GENERATION_FIELDS:
            expected=recovery_fixture();current=copy.deepcopy(expected);events=[]
            with tempfile.TemporaryDirectory() as temp:
                vm,stream,fence=self.console_fixture(pathlib.Path(temp),current,expected,events,
                    lambda:generation_drift(current,field))
                with self.subTest(field=field),mock.patch.object(lab_session.socket,'socket',return_value=stream), \
                        mock.patch.object(lab_session.socket,'AF_UNIX',1,create=True), \
                        mock.patch.object(owned,'recovery_identity',side_effect=lambda _:copy.deepcopy(current)), \
                        self.assertRaisesRegex(ValueError,'generation differs'):
                    vm.console('sh /pinned/switch.sh original','restore-original',before_send=fence)
                self.assertEqual(stream.sendall.call_args_list,[mock.call(b'\r')])

    def test_console_same_generation_fences_after_prompt_and_optional_default_stays_compatible(self):
        for checked in (False,True):
            expected=recovery_fixture();events=[]
            with tempfile.TemporaryDirectory() as temp:
                vm,stream,fence=self.console_fixture(pathlib.Path(temp),expected,expected,events)
                with mock.patch.object(lab_session.socket,'socket',return_value=stream), \
                        mock.patch.object(lab_session.socket,'AF_UNIX',1,create=True), \
                        mock.patch.object(owned,'recovery_identity',return_value=expected):
                    vm.console('sh /pinned/switch.sh original','restore-original',before_send=fence if checked else None)
                self.assertEqual(stream.sendall.call_count,2)
                self.assertIn(b'switch.sh original',stream.sendall.call_args.args[0])
                self.assertEqual([event[0] for event in events],['send','fence','send'] if checked else ['send','send'])
                vm.ownership.assert_called_once()
        vm=lab_session.LabSession.__new__(lab_session.LabSession);vm.ownership=mock.Mock()
        with mock.patch.object(lab_session.socket,'socket') as connect,self.assertRaises(ValueError):
            vm.console('restore','restore',before_send={})
        vm.ownership.assert_not_called();connect.assert_not_called()


class SerialContinuityTests(unittest.TestCase):
    def test_captured_grub_lf_cr_kernel_banner_is_one_ordered_transition(self):
        self.assertEqual(owned.digest(CAPTURED_GRUB_BOOT),'e7d46c59bebca61aabd5687d1717c8d759a6bcad00cd28ace9dc3418139db818')
        body = receipt()+b'\r\n'+SHUTDOWN+CAPTURED_GRUB_BOOT
        self.assertEqual(owned.serial_transition(body,receipt()),dict(receipts=1,shutdowns=1,boots=1,ordered=True))

    def test_captured_grub_framing_keeps_counts_order_and_exact_receipt_strict(self):
        good = receipt()+b'\r\n'+SHUTDOWN+CAPTURED_GRUB_BOOT
        banner = CAPTURED_GRUB_BOOT[CAPTURED_GRUB_BOOT.index(b'['):]
        bad = [good.replace(receipt(),b''),good+receipt()+b'\r\n',
               good.replace(SHUTDOWN,b''),good+SHUTDOWN,
               good.replace(banner,b''),good+b'\r'+banner,
               receipt()+b'\r\n'+CAPTURED_GRUB_BOOT+SHUTDOWN,
               good.replace(NONCE.encode(),b'c'*64),good.replace(OLD.encode(),NEW.encode()),
               good.replace(SHA.encode(),b'd'*64),good.replace(receipt(),receipt('original')),
               good.replace(b'\n\r[',b'\n\r\r['),
               good.replace(b'\n\r[',b'\n\x1b[0m['),
               good.replace(b'\n\r[',b'\nroot@bm-scale-s500:~# ['),
               good+BANNER]
        for index,body in enumerate(bad):
            with self.subTest(case=index),self.assertRaises(ValueError):
                owned.serial_transition(body,receipt())

    def test_exact_emitted_receipt_and_one_ordered_transition(self):
        body = b"root@bm-scale-s500:~# printf 'BM_TOPOLOGY_OWNED:echoed'\r\n"+serial()
        self.assertEqual(owned.serial_transition(body,receipt()),dict(receipts=1,shutdowns=1,boots=1,ordered=True))

    def test_missing_duplicate_wrong_or_early_transition_is_refused(self):
        good = serial()
        bad = [b'', good.replace(receipt(),b''), good+receipt()+b'\n', good+SHUTDOWN, good+BANNER,
               BANNER+good, SHUTDOWN+good, BANNER+SHUTDOWN+receipt()+b'\n',
               good.replace(receipt(),receipt('original')), good.replace(NONCE.encode(),b'c'*64),
               good.replace(OLD.encode(),NEW.encode()), good.replace(SHA.encode(),b'd'*64),
               b'root@bm-scale-s500:~# '+receipt()+b'\n'+SHUTDOWN+BANNER]
        for body in bad:
            with self.subTest(body=body[:80]),self.assertRaises(ValueError):
                owned.serial_transition(body,receipt())

    def test_capture_is_bounded_and_unread_is_not_empty(self):
        with mock.patch.object(owned,'MAX_SERIAL',8):
            for body in (None,'receipt',serial()):
                with self.subTest(type=type(body)),self.assertRaises(ValueError):
                    owned.serial_transition(body,receipt())


class OwnedBootStateTests(unittest.TestCase):
    def setUp(self):
        portable_reports(self)
        self.temp = tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.out = pathlib.Path(self.temp.name)
        self.plan = topology('multi')
        self.vm = mock.Mock(out=self.out,profile=dict(name='fixture'),report={})
        self.vm.read.side_effect = lambda label,command: (NEW+'\n').encode()
        self.owner = owned.TopologyOwnedBoot.__new__(owned.TopologyOwnedBoot)
        self.owner.vm,self.owner.loaded,self.owner.lease = self.vm,dict(pin=dict(path='activation',sha256=SHA)),9
        self.owner.kit = dict(remote='/root/bm-rig-topology-1234',switchSha256=SHA,
                              originalHashes={n:'1'*64 for n in PACKAGES},candidateHashes={n:'2'*64 for n in PACKAGES})
        self.owner.plan,self.owner.base = self.plan,mock.Mock()
        self.owner.base.verify.return_value=dict(verified=True,guestBootId=OLD)
        self.owner.initial_boot,self.owner.current_boot = OLD,OLD
        self.owner.boots,self.owner.state = {OLD},'old'
        self.owner.controller,self.owner.serial_identity = (123,456),(1,2)
        self.owner.steps,self.owner.checks = [],[]
        self.owner._scope = mock.Mock(return_value=types.SimpleNamespace(st_size=0))
        self.owner._history = mock.Mock()
        self.owner._config = mock.Mock()
        self.owner._slice = mock.Mock(return_value=serial())
        self.owner.serial_fd = 10
        guard = mock.patch.object(owned,'PeerProfileGuard',return_value=self.owner.base)
        guard.start();self.addCleanup(guard.stop)
        serial_socket = mock.patch.object(owned.socket,'AF_UNIX',1,create=True)
        serial_socket.start();self.addCleanup(serial_socket.stop)

    def observed(self,phase='candidate',boot=NEW):
        self.owner.current_boot=boot;self.owner.state=phase+'-observed'
        self.owner.boots.add(boot)
        self.owner.steps=[dict(phase=phase,receipt=receipt(phase),serialPin=dict(path='serial',sha256=SHA),raw=None)]
        self.owner._slice.return_value=serial(phase)
        self.vm.read.side_effect=lambda label,command:(boot+'\n').encode()

    def workload(self):
        clients=[dict(ip='10.10.'+str(i//250)+'.'+str(i%250+2),mac='02:00:00:00:'+format(i//256,'02x')+':'+format(i%256,'02x'),
                      wan='wan'+str(i//2),wanIp='100.64.'+str(i//250)+'.'+str(i%250+2),table=10000+i//2,pref=20000+i) for i in range(1000)]
        state=dict(boot=NEW,clients=clients,kernel=dict(complete=True,wanCount=500,lanCount=1000))
        flow=self.flow(clients)
        dhcp=[dict(complete=True,guestBootId=NEW,reusedAcknowledged=0,acknowledged=500,requested=500) for _ in range(2)]
        return state,flow,dhcp

    def flow(self,clients):
        selected=[{**row,'token':(b'BMS5'+b'a'*16+i.to_bytes(4,'big')).hex()} for i,row in enumerate(clients)]
        observed=[dict(protocol=p,token=(bytes.fromhex(row['token'])+p[0].encode()).hex(),source=[row['wanIp'],1234],
                       client=row['ip'],wan=row['wan']) for row in selected for p in ('tcp','udp')]
        return dict(complete=True,selected=selected,observed=observed)

    def restoration(self):
        states=[]
        for epoch,boot in ((0,OLD),(1,RESTORED)):
            snapshot,inventory=reference_workload(epoch,wan=500,lan=1000)
            for field in ('config','packages','firmware','module','luci','native','networkInit','nft','publishers'):
                snapshot[field]='unchanged '+field
            snapshot['boot']=boot+'\n'
            for row in inventory['sessions']:row.update(rxBps=0,txBps=0)
            states.append(dict(snapshot=snapshot,inventory=inventory))
        proof=owned.restored_proof(*states)
        flow=self.flow(states[1]['inventory']['assignments']);flow['guestBootId']=RESTORED
        dhcp=[dict(complete=True,guestBootId=RESTORED,reusedAcknowledged=0,acknowledged=1000,requested=1000)]
        return states[0],states[1],proof,flow,dhcp

    def current(self,state,dhcp):
        reader=owned.TopologyState.__new__(owned.TopologyState)
        reader.vm,reader.plan=self.vm,self.plan
        names=[row['name'] for row in self.plan['lans'] if row['dhcpClients']]
        reader.proofs=dict(zip(names,dhcp));paths={}
        for name,row in reader.proofs.items():
            paths[name]=self.out/(name+'.json');paths[name].write_text(json.dumps(row))
        reader.read=mock.Mock(side_effect=[copy.deepcopy(state),copy.deepcopy(state)])
        return reader,paths

    def test_initial_guard_still_uses_exact_original_boot(self):
        self.owner.verify('initial',require_qualified=False)
        self.owner.base.verify.assert_called_once_with('initial')
        with self.assertRaisesRegex(ValueError,'not qualified'):self.owner.verify('measurement')

    def test_checked_trigger_uses_one_fresh_nonce_and_foreground_command(self):
        self.owner._scope.return_value=types.SimpleNamespace(st_size=4)
        self.vm.receive.side_effect=[b'root@bm-scale-s500:~# ',b'\n'+receipt()+b'\n']
        stream=mock.MagicMock()
        with mock.patch.object(owned.secrets,'token_hex',return_value=NONCE), \
                mock.patch.object(owned.os,'pread',return_value=b'old\n',create=True), \
                mock.patch.object(owned.socket,'socket',return_value=stream):
            self.owner.trigger('candidate')
        sent=stream.__enter__.return_value.sendall.call_args_list[-1].args[0]
        self.assertEqual(sent,('sh /root/bm-rig-topology-1234/switch.sh candidate '+NONCE+' '+OLD+' '+SHA+'\r').encode())
        self.assertEqual(self.owner.state,'candidate-triggered')
        self.owner._config.assert_called_once_with('owned-candidate-preswitch',self.owner.kit['originalHashes'])
        self.assertTrue((self.out/'owned-candidate-trigger.console').is_file())
        with self.assertRaisesRegex(ValueError,'replay'):self.owner.trigger('candidate')

    def test_pretrigger_identity_or_config_error_prevents_console_mutation(self):
        for stage in ('identity','config'):
            self.owner.state='old'
            self.owner.base.verify.side_effect=ValueError('foreign boot') if stage=='identity' else None
            self.owner._config.side_effect=ValueError('foreign config') if stage=='config' else None
            with mock.patch.object(owned.socket,'socket') as stream, self.assertRaisesRegex(ValueError,'foreign'):
                self.owner.trigger('candidate')
            stream.assert_not_called()
            self.assertEqual(self.owner.state,'old')

    def test_incomplete_trigger_capture_is_preserved_and_never_observed(self):
        self.owner._scope.return_value=types.SimpleNamespace(st_size=4)
        self.vm.receive.side_effect=[b'root@bm-scale-s500:~# ',ConsoleCaptureLimit(b'partial owned capture')]
        with mock.patch.object(owned.secrets,'token_hex',return_value=NONCE), \
                mock.patch.object(owned.os,'pread',return_value=b'old\n',create=True), \
                mock.patch.object(owned.socket,'socket',return_value=mock.MagicMock()), \
                self.assertRaises(ConsoleCaptureLimit):self.owner.trigger('candidate')
        self.assertEqual(self.owner.state,'candidate-triggered')
        self.assertIn(b'partial owned capture',(self.out/'owned-candidate-trigger.console').read_bytes())
        self.assertNotIn(NEW,self.owner.boots)

    def test_all_phase_replay_and_wrong_order_refuse_before_console(self):
        for state,phase in [('old','original'),('candidate-triggered','candidate'),('candidate-triggered','original'),
                            ('candidate-observed','candidate'),('original-observed','original'),('original-qualified','candidate'),
                            ('candidate-qualified','unknown')]:
            self.owner.state=state
            with self.subTest(state=state,phase=phase),self.assertRaisesRegex(ValueError,'replay|order'):
                self.owner.trigger(phase)
        self.vm.ownership.assert_not_called()

    def test_boot_cannot_be_adopted_without_a_issued_transition(self):
        self.observed()
        for boot in (OLD,NEW,RESTORED,'invalid'):
            with self.subTest(boot=boot),self.assertRaisesRegex(ValueError,'out-of-order'):
                self.owner.observe(boot)
        self.vm.console.assert_not_called()

    def test_new_boot_requires_console_ssh_and_host_brackets(self):
        self.owner.state='candidate-triggered'
        self.owner.steps=[dict(phase='candidate',receipt=receipt(),raw=None)]
        self.owner.observe(NEW)
        self.assertEqual(self.owner.state,'candidate-observed')
        self.vm.console.assert_called_once()
        self.assertEqual(self.owner.base.verify_host.call_count,5)
        self.assertTrue((self.out/'owned-candidate-serial.bin').is_file())
        self.assertEqual(self.owner.loaded,dict(pin=dict(path='activation',sha256=SHA)))

    def test_ssh_disagreement_cannot_publish_observed_boot(self):
        self.owner.state='candidate-triggered';self.owner.steps=[dict(phase='candidate',receipt=receipt(),raw=None)]
        self.vm.read.side_effect=lambda label,command:(RESTORED+'\n').encode()
        with self.assertRaisesRegex(ValueError,'console/SSH'):self.owner.observe(NEW)
        self.assertEqual(self.owner.state,'candidate-triggered')
        self.assertNotIn(NEW,self.owner.boots)
        self.assertFalse((self.out/'owned-candidate-serial.bin').exists())

    def test_late_foreign_boot_and_late_extra_serial_boot_refuse(self):
        self.observed();self.owner.state='candidate-qualified'
        self.vm.read.side_effect=lambda label,command:(RESTORED+'\n').encode()
        with self.assertRaisesRegex(ValueError,'guest boot changed'):self.owner.verify('late')
        self.vm.read.side_effect=lambda label,command:(NEW+'\n').encode()
        self.owner._slice.return_value=serial()+BANNER
        with self.assertRaisesRegex(ValueError,'continuity'):self.owner.verify('late-reset')

    def test_extra_reset_or_boot_during_config_reads_fails_closing_boundary(self):
        for extra in (SHUTDOWN,BANNER,SHUTDOWN+BANNER):
            self.observed();self.owner.state='candidate-qualified'
            self.owner._slice.return_value=serial()
            self.owner._config.side_effect=lambda *_:setattr(self.owner._slice,'return_value',serial()+extra)
            with self.subTest(extra=extra),self.assertRaisesRegex(ValueError,'continuity'):
                self.owner.verify('closing-config-race')
            self.assertEqual(self.owner.checks,[])

    def test_extra_boot_during_final_source_scope_cannot_return_verified(self):
        self.observed();self.owner.state='candidate-qualified'
        calls=[]
        def scope():
            calls.append(True)
            if len(calls)==2:self.owner._slice.return_value=serial()+BANNER
        self.owner._scope.side_effect=scope
        with self.assertRaisesRegex(ValueError,'continuity'):self.owner.verify('closing-scope-race')
        self.assertEqual(self.owner.checks,[])

    def test_drift_and_unqualified_transition_cannot_measure(self):
        self.observed()
        with self.assertRaisesRegex(ValueError,'not qualified'):self.owner.verify('measure')
        self.owner.state='candidate-qualified';self.owner._scope.side_effect=ValueError('source changed')
        with self.assertRaisesRegex(ValueError,'source changed'):self.owner.verify('measure')

    def test_current_full_dhcp_kernel_mapping_and_flows_qualify(self):
        self.observed();state,flow,dhcp=self.workload()
        reader,paths=self.current(state,dhcp)
        forward=mock.Mock(return_value=flow)
        evidence=self.owner.qualify_current(reader,forward,paths)
        self.assertEqual(self.owner.state,'candidate-qualified')
        self.assertEqual(self.owner.steps[0]['qualification']['flows'],2000)
        self.assertEqual(reader.read.call_count,2);self.assertEqual(forward.call_count,1)
        self.assertEqual(evidence['state'],state)
        self.assertEqual(self.owner.steps[0]['qualification']['currentReader'],'TopologyState')

    def test_imported_complete_dictionary_cannot_supply_qualification(self):
        self.observed();state,flow,dhcp=self.workload()
        with self.assertRaisesRegex(ValueError,'same-controller'):
            self.owner.qualify_current(state,flow,dhcp)
        self.assertEqual(self.owner.state,'candidate-observed')

    def test_current_reader_and_dhcp_provenance_are_rechecked(self):
        for fault in ('vm','plan','proof','file','state'):
            self.observed();state,flow,dhcp=self.workload();reader,paths=self.current(state,dhcp)
            if fault=='vm':reader.vm=mock.Mock()
            if fault=='plan':reader.plan={}
            if fault=='proof':reader.proofs={}
            if fault=='state':
                changed=copy.deepcopy(state);changed['clients'][0]['pref']+=1
                reader.read.side_effect=[state,changed]
            def forward(current):
                if fault=='file':next(iter(paths.values())).write_text('{}')
                return flow
            with self.subTest(fault=fault),self.assertRaisesRegex(ValueError,'reader|current|workload'):
                self.owner.qualify_current(reader,forward,paths)
            self.assertEqual(self.owner.state,'candidate-observed')

    def test_partial_failed_reused_foreign_workload_cannot_qualify(self):
        for fault in ('state-boot','kernel-unread','kernel-count','client-count','flow-failed','flow-count','mapping',
                      'wan-source-mapping','priority','duplicate-ip','duplicate-mac',
                      'ack-failed','ack-reused','ack-boot','ack-count','ack-missing'):
            self.observed();state,flow,dhcp=self.workload()
            if fault=='state-boot':state['boot']=OLD
            elif fault=='kernel-unread':state['kernel']['complete']=False
            elif fault=='kernel-count':state['kernel']['wanCount']=499
            elif fault=='client-count':state['clients'].pop()
            elif fault=='flow-failed':flow['complete']=False
            elif fault=='flow-count':flow['observed'].pop()
            elif fault=='mapping':flow['selected'][0]['wan']='foreign'
            elif fault=='wan-source-mapping':flow['selected'][0]['wanIp']='100.65.0.1'
            elif fault=='priority':flow['selected'][0]['pref']+=1
            elif fault=='duplicate-ip':state['clients'][0]['ip']=state['clients'][1]['ip']
            elif fault=='duplicate-mac':state['clients'][0]['mac']=state['clients'][1]['mac']
            elif fault=='ack-failed':dhcp[0]['complete']=False
            elif fault=='ack-reused':dhcp[0]['reusedAcknowledged']=1
            elif fault=='ack-boot':dhcp[0]['guestBootId']=OLD
            elif fault=='ack-count':dhcp[0]['acknowledged']=499
            elif fault=='ack-missing':dhcp=[]
            with self.subTest(fault=fault),self.assertRaisesRegex(ValueError,'not qualified'):
                self.owner._qualify(state,flow,dhcp)
            self.assertEqual(self.owner.state,'candidate-observed')

    def test_actual_flow_oracle_rejects_summary_only_foreign_source_and_replayed_tokens(self):
        for fault in ('empty','source','protocol','token','client','wan','duplicate','short-token'):
            self.observed();state,flow,dhcp=self.workload()
            if fault=='empty':flow['observed']=[{}]*2000
            elif fault=='source':flow['observed'][0]['source'][0]='100.65.0.1'
            elif fault=='protocol':flow['observed'][0]['protocol']='icmp'
            elif fault=='token':flow['observed'][0]['token']='f'*50
            elif fault=='client':flow['observed'][0]['client']='10.1.1.1'
            elif fault=='wan':flow['observed'][0]['wan']='foreign'
            elif fault=='duplicate':flow['observed'][0]=copy.deepcopy(flow['observed'][1])
            elif fault=='short-token':flow['selected'][0]['token']='aa'
            with self.subTest(fault=fault),self.assertRaisesRegex(ValueError,'source/token/protocol'):
                self.owner._qualify(state,flow,dhcp)
            self.assertEqual(self.owner.state,'candidate-observed')

    def test_measurement_witness_requires_same_object_profile_and_lease(self):
        self.observed();self.owner.state='candidate-qualified'
        for vm,loaded,lease in [(mock.Mock(profile={}),self.owner.loaded,9),(self.vm,{},9),(self.vm,self.owner.loaded,10)]:
            with self.assertRaisesRegex(ValueError,'witness/lease/profile'):
                self.owner.measurement_guard(vm,loaded,lease)
        guard=self.owner.measurement_guard(self.vm,self.owner.loaded,9)
        self.assertEqual(guard.verify('child')['guestBootId'],NEW)

    def test_failed_candidate_is_preserved_after_restoration_qualification(self):
        self.observed('original',RESTORED);self.vm.report['error']='original candidate failure'
        baseline,state,proof,flow,dhcp=self.restoration()
        self.assertEqual(proof['kernelProof']['movedClients'],[])
        self.assertIs(type(proof['kernelProof']['movedClients']),list)
        self.assertEqual((proof['kernelProof']['wanCount'],proof['kernelProof']['lanCount']),(500,1000))
        path=self.out/'original.json';path.write_text(json.dumps(dhcp[0]))
        flow['dhcpEvidence']=dict(path=str(path),sha256=owned.digest(path.read_bytes()))
        reader=owned.ReferenceState.__new__(owned.ReferenceState)
        reader.vm,reader.wan,reader.lan=self.vm,500,1000
        reader.read=mock.Mock(side_effect=[state,state])
        with mock.patch.object(owned,'restored_proof',wraps=owned.restored_proof) as restore:
            evidence=self.owner.qualify_current(reader,lambda _:flow,{'original':path},baseline=baseline)
            self.assertEqual(restore.call_count,2)
        self.assertEqual(evidence['recoveryProof'],proof)
        self.assertEqual(self.owner.state,'original-qualified')
        self.assertEqual(self.vm.report['error'],'original candidate failure')
        self.assertNotIn('complete',self.vm.report)

    def test_original_requires_real_empty_list_schema_and_refuses_moved_client_ids(self):
        _,state,proof,flow,dhcp=self.restoration()
        for moved in (0,False,None,{},(),'',set(),[dict(ip=state['inventory']['assignments'][0]['ip'])],['client-id']):
            self.observed('original',RESTORED);bad=copy.deepcopy(proof)
            bad['kernelProof']['movedClients']=moved
            with self.subTest(moved=moved),self.assertRaisesRegex(ValueError,'not qualified'):
                self.owner._qualify(state,flow,dhcp,recovery_proof=bad)
            self.assertEqual(self.owner.state,'original-observed')
        self.observed('original',RESTORED);bad=copy.deepcopy(proof);bad['kernelProof'].pop('movedClients')
        with self.assertRaisesRegex(ValueError,'not qualified'):
            self.owner._qualify(state,flow,dhcp,recovery_proof=bad)

    def original_current(self, before, after, flow, dhcp):
        path=self.out/'original-current.json';path.write_text(json.dumps(dhcp[0]))
        flow['dhcpEvidence']=dict(path=str(path),sha256=owned.digest(path.read_bytes()))
        reader=owned.ReferenceState.__new__(owned.ReferenceState)
        reader.vm,reader.wan,reader.lan=self.vm,500,1000
        reader.read=mock.Mock(side_effect=[before,after])
        return reader,{'original':path}

    def configured_original(self, remap=True):
        baseline=configured_cold_state(OLD,remap);state=configured_cold_state(RESTORED,remap)
        swap_clients(state);flow=self.flow(state['inventory']['assignments']);flow['guestBootId']=RESTORED
        dhcp=[dict(complete=True,guestBootId=RESTORED,reusedAcknowledged=0,acknowledged=1000,requested=1000)]
        return baseline,state,flow,dhcp,state_context(baseline)

    def test_configured_owned_original_allows_sealed_outage_remap_then_freezes_2000_flows(self):
        self.observed('original',RESTORED);self.vm.report['error']='preserved failed candidate'
        baseline,before,flow,dhcp,context=self.configured_original();self.owner.mapping_policy=context
        after=copy.deepcopy(before)
        for old,new in zip(before['inventory']['sessions'],after['inventory']['sessions']):old['uptime']=10;new['uptime']=25
        original=copy.deepcopy((baseline,before,after))
        reader,paths=self.original_current(before,after,flow,dhcp)
        proof=self.owner.qualify_current(reader,lambda current:flow,paths,baseline=baseline)
        self.assertEqual(len(proof['recoveryProof']['kernelProof']['movedClients']),2)
        self.assertEqual(self.owner.state,'original-qualified')
        qualification=self.owner.steps[-1]['qualification']
        self.assertEqual((qualification['clients'],qualification['flows'],qualification['freshAcknowledged']),(1000,2000,1000))
        self.assertEqual(qualification['mappingPolicy'],context)
        self.assertEqual(qualification['mappingPolicyWitness'],after['mappingPolicyWitness'])
        self.assertEqual(self.owner.original_qualification['readyState'],before)
        self.assertEqual((baseline,before,after),original)
        self.assertEqual(self.vm.report['error'],'preserved failed candidate');self.assertNotIn('complete',self.vm.report)

    def test_configured_owned_original_strict_default_and_remap_false_never_accept_moves(self):
        for remap,inherited in ((True,False),(False,True)):
            self.observed('original',RESTORED)
            baseline,before,flow,dhcp,context=self.configured_original(remap)
            self.owner.mapping_policy=context if inherited else dict(schema=1,mode='strict')
            reader,paths=self.original_current(before,copy.deepcopy(before),flow,dhcp)
            with self.subTest(remap=remap,inherited=inherited),self.assertRaises(ValueError):
                self.owner.qualify_current(reader,lambda _:flow,paths,baseline=baseline)
            self.assertEqual(self.owner.state,'original-observed')

    def test_configured_owned_original_rejects_movement_pref_and_foreign_state_during_traffic(self):
        for fault in ('mapping','pref','wan-ip','foreign-route','stale-rule','boot','metadata'):
            self.observed('original',RESTORED)
            baseline,before,flow,dhcp,context=self.configured_original();self.owner.mapping_policy=context
            after=copy.deepcopy(before)
            if fault=='mapping':swap_clients(after,2,3)
            elif fault=='pref':
                one,two=after['inventory']['assignments'][2:4];one['pref'],two['pref']=two['pref'],one['pref']
            elif fault=='wan-ip':after['inventory']['sessions'][0]['ip']='192.0.2.1'
            elif fault=='foreign-route':after['snapshot']['routes']+='\n203.0.113.0/24 dev eth9'
            elif fault=='stale-rule':after['snapshot']['rules']+='\n20000: from 10.10.0.1 lookup 10101'
            elif fault=='boot':after['snapshot']['boot']=NEW+'\n'
            else:after['inventory']['assignments'][0]['host']='foreign'
            reader,paths=self.original_current(before,after,flow,dhcp)
            with self.subTest(fault=fault),self.assertRaises(ValueError):
                self.owner.qualify_current(reader,lambda _:flow,paths,baseline=baseline)
            self.assertEqual(self.owner.state,'original-observed')

    def test_configured_owned_original_requires_fresh_policy_ack_and_source_oracle(self):
        for fault in ('missing-witness','raw-policy','ack-reuse','flow-source','flow-token','flow-boot'):
            self.observed('original',RESTORED)
            baseline,before,flow,dhcp,context=self.configured_original();self.owner.mapping_policy=context
            after=copy.deepcopy(before)
            if fault=='missing-witness':after.pop('mappingPolicyWitness')
            elif fault=='raw-policy':after['mappingPolicyWitness']['manualBindings']['sha256']='0'*64
            elif fault=='ack-reuse':dhcp[0]['reusedAcknowledged']=1
            elif fault=='flow-source':flow['observed'][-1]['source'][0]='192.0.2.1'
            elif fault=='flow-token':flow['observed'][-1]['token']='00'*25
            else:flow['guestBootId']=OLD
            reader,paths=self.original_current(before,after,flow,dhcp)
            with self.subTest(fault=fault),self.assertRaises(ValueError):
                self.owner.qualify_current(reader,lambda _:flow,paths,baseline=baseline)
            self.assertEqual(self.owner.state,'original-observed')

    def test_configured_owned_rollback_pins_ready_state_and_refuses_changed_handoff_input(self):
        self.observed('original',RESTORED)
        baseline,before,flow,dhcp,context=self.configured_original();self.owner.mapping_policy=context
        reader,paths=self.original_current(before,copy.deepcopy(before),flow,dhcp)
        self.owner.qualify_current(reader,lambda _:flow,paths,baseline=baseline)
        current=self.owner.original_qualification
        for name,key in (('readyStatePath','readyState'),('statePath','state')):
            pathlib.Path(current[name]).write_text(json.dumps(current[key]))
        self.owner.loaded.update(descriptor=dict(mappingPolicy=context),report={})
        pins=self.owner.rollback_inputs(self.vm.profile,self.owner.loaded,self.owner.lease)
        self.assertEqual(pins['readyState']['path'],current['readyStatePath'])
        changed=copy.deepcopy(before);swap_clients(changed,2,3)
        pathlib.Path(current['readyStatePath']).write_text(json.dumps(changed))
        with self.assertRaisesRegex(ValueError,'ready state changed'):
            self.owner.rollback_inputs(self.vm.profile,self.owner.loaded,self.owner.lease)
        self.assertEqual(self.owner.state,'original-qualified')

    def test_original_current_captured_finite_rate_changes_preserve_ready_map_and_kernel(self):
        # Numeric rate pairs come from two complete captured traffic windows.
        # Uptime advances; all identities, assignments and kernel bytes stay exact.
        for phase, changed in ((0,291),(1,434)):
            with self.subTest(phase=phase,changedWanRates=changed):
                self.observed('original',RESTORED)
                self.vm.report['error']='preserved prior verdict'
                baseline,before,proof,flow,dhcp=self.restoration()
                after=copy.deepcopy(before)
                samples=[json.loads(CAPTURED_RATE_WINDOWS[phase*2+n]) for n in (0,1)]
                self.assertEqual([len(rows) for rows in samples],[500,500])
                for state,rates,age in ((before,samples[0],407),(after,samples[1],553)):
                    for row,(rx,tx) in zip(state['inventory']['sessions'],rates):
                        row.update(uptime=age,rxBps=rx,txBps=tx)
                        for value in (rx,tx):
                            self.assertIn(type(value),(int,float))
                            self.assertTrue(math.isfinite(value) and value>=0)
                self.assertEqual(before['snapshot'],after['snapshot'])
                self.assertEqual(before['inventory']['assignments'],after['inventory']['assignments'])
                self.assertEqual(len(before['inventory']['assignments']),1000)
                allowed={'uptime','rxBps','txBps'}
                for old,new in zip(before['inventory']['sessions'],after['inventory']['sessions']):
                    self.assertEqual({k:v for k,v in old.items() if k not in allowed},
                                     {k:v for k,v in new.items() if k not in allowed})
                for direction in ('rxBps','txBps'):
                    self.assertEqual(sum(old[direction]!=new[direction] for old,new in zip(
                        before['inventory']['sessions'],after['inventory']['sessions'])),changed)
                strict=traffic_proof(before,after)
                self.assertEqual((strict['wanCount'],strict['lanCount']),(500,1000))
                self.assertEqual(strict['movedClients'],[])
                self.assertFalse(strict['remapAllowed'])
                self.assertEqual(owned.restored_proof(baseline,before),proof)
                self.assertEqual(owned.restored_proof(baseline,after),proof)
                reader,paths=self.original_current(before,after,flow,dhcp)
                preserved=copy.deepcopy((before,after))
                # Call the real producer, including its original_inventory_stable fence.
                evidence=self.owner.qualify_current(reader,lambda _:flow,paths,baseline=baseline)
                self.assertTrue(owned.original_inventory_stable(before['inventory'],after['inventory']))
                self.assertEqual(self.owner.state,'original-qualified')
                self.assertEqual(evidence['recoveryProof'],proof)
                self.assertEqual(self.owner.steps[-1]['qualification']['flows'],2000)
                self.assertEqual(self.owner.steps[-1]['qualification']['freshAcknowledged'],1000)
                self.assertEqual((before,after),preserved)
                self.assertEqual(self.vm.report['error'],'preserved prior verdict')
                self.assertNotIn('complete',self.vm.report)

    def test_original_current_fractional_and_decreasing_rates_preserve_complete_proof(self):
        self.observed('original',RESTORED)
        baseline,before,proof,flow,dhcp=self.restoration();after=copy.deepcopy(before)
        for old,new in zip(before['inventory']['sessions'],after['inventory']['sessions']):
            old.update(uptime=407,rxBps=0.5,txBps=1.25)
            new.update(uptime=553,rxBps=0.0,txBps=0)
        saved=copy.deepcopy((before,after))
        kernel=traffic_proof(before,after)
        self.assertEqual((kernel['wanCount'],kernel['lanCount']),(500,1000))
        self.assertEqual(kernel['movedClients'],[])
        reader,paths=self.original_current(before,after,flow,dhcp)
        evidence=self.owner.qualify_current(reader,lambda _:flow,paths,baseline=baseline)
        self.assertEqual(self.owner.state,'original-qualified')
        self.assertEqual(evidence['recoveryProof'],proof)
        self.assertEqual((self.owner.steps[-1]['qualification']['flows'],
                          self.owner.steps[-1]['qualification']['freshAcknowledged']),(2000,1000))
        self.assertEqual((before,after),saved)

    def test_original_current_missing_or_invalid_rate_on_either_read_cannot_qualify(self):
        faults=(('missing',None),('null',None),('true',True),('false',False),('string','0'),
                ('negative',-1),('negative-fraction',-0.5),('nan',float('nan')),
                ('infinite',float('inf')),('negative-infinite',-float('inf')),('overflow',10**400))
        for side in ('before','after','both'):
            for field in ('rxBps','txBps'):
                for fault,value in faults:
                    with self.subTest(side=side,field=field,fault=fault):
                        self.observed('original',RESTORED)
                        baseline,before,proof,flow,dhcp=self.restoration();after=copy.deepcopy(before)
                        for old,new in zip(before['inventory']['sessions'],after['inventory']['sessions']):
                            old['uptime']=407;new['uptime']=553
                        states=(before,after) if side=='both' else (before if side=='before' else after,)
                        for state in states:
                            row=state['inventory']['sessions'][0]
                            if fault=='missing':row.pop(field)
                            else:row[field]=value
                        preserved=json.dumps((before,after),sort_keys=True)
                        self.assertEqual(owned.restored_proof(baseline,before),proof)
                        self.assertEqual(owned.restored_proof(baseline,after),proof)
                        self.assertFalse(owned.original_inventory_stable(before['inventory'],after['inventory']))
                        with self.assertRaisesRegex(ValueError,'rate unread/invalid'):
                            traffic_proof(before,after)
                        reader,paths=self.original_current(before,after,flow,dhcp)
                        with self.assertRaisesRegex(ValueError,'original current state/flow provenance differs'):
                            self.owner.qualify_current(reader,lambda _:flow,paths,baseline=baseline)
                        self.assertEqual(self.owner.state,'original-observed')
                        self.assertNotIn('complete',self.vm.report)
                        self.assertEqual(json.dumps((before,after),sort_keys=True),preserved)

    def test_configured_owned_rollback_inputs_accept_captured_valid_rate_changes(self):
        for phase,changed in ((0,291),(1,434),(None,500)):
            with self.subTest(phase=phase,changedWanRates=changed):
                self.observed('original',RESTORED)
                baseline,before,flow,dhcp,context=self.configured_original();self.owner.mapping_policy=context
                after=copy.deepcopy(before)
                samples=([[0.5,1.25] for _ in range(500)],[[0,0.0] for _ in range(500)]) if phase is None else [
                    json.loads(CAPTURED_RATE_WINDOWS[phase*2+n]) for n in (0,1)]
                self.assertEqual([len(rows) for rows in samples],[500,500])
                for state,rates,age in ((before,samples[0],407),(after,samples[1],553)):
                    for row,(rx,tx) in zip(state['inventory']['sessions'],rates):
                        row.update(uptime=age,rxBps=rx,txBps=tx)
                for field in ('rxBps','txBps'):
                    self.assertEqual(sum(old[field]!=new[field] for old,new in zip(
                        before['inventory']['sessions'],after['inventory']['sessions'])),changed)
                kernel=traffic_proof(before,after,mapping_policy=context)
                self.assertEqual((kernel['wanCount'],kernel['lanCount']),(500,1000))
                self.assertEqual(kernel['movedClients'],[])
                saved=copy.deepcopy((before,after))
                reader,paths=self.original_current(before,after,flow,dhcp)
                evidence=self.owner.qualify_current(reader,lambda _:flow,paths,baseline=baseline)
                self.assertEqual(len(evidence['recoveryProof']['kernelProof']['movedClients']),2)
                current=self.owner.original_qualification
                for path,key in (('readyStatePath','readyState'),('statePath','state')):
                    pathlib.Path(current[path]).write_text(json.dumps(current[key]))
                self.owner.loaded.update(descriptor=dict(mappingPolicy=context),report={})
                pins=self.owner.rollback_inputs(self.vm.profile,self.owner.loaded,self.owner.lease)
                for key,path in (('readyState','readyStatePath'),('state','statePath'),('wire','wirePath')):
                    self.assertEqual(pins[key]['path'],current[path])
                    self.assertEqual(pins[key]['sha256'],owned.digest(pathlib.Path(current[path]).read_bytes()))
                self.assertEqual(self.owner.steps[-1]['qualification']['flows'],2000)
                self.assertEqual(self.owner.steps[-1]['qualification']['freshAcknowledged'],1000)
                self.assertEqual(self.owner.state,'original-qualified')
                self.assertEqual((before,after),saved)

    def test_configured_owned_rollback_inputs_reject_invalid_rates_even_when_reads_agree(self):
        faults=(('missing',None),('null',None),('true',True),('false',False),('string','0'),
                ('negative',-1),('negative-fraction',-0.5),('infinite',float('inf')),
                ('negative-infinite',-float('inf')),('overflow',10**400))
        for field in ('rxBps','txBps'):
            for fault,value in faults:
                with self.subTest(field=field,fault=fault):
                    self.observed('original',RESTORED)
                    baseline,before,flow,dhcp,context=self.configured_original();self.owner.mapping_policy=context
                    after=copy.deepcopy(before)
                    reader,paths=self.original_current(before,after,flow,dhcp)
                    self.owner.qualify_current(reader,lambda _:flow,paths,baseline=baseline)
                    current=self.owner.original_qualification
                    for key,path in (('readyState','readyStatePath'),('state','statePath')):
                        row=current[key]['inventory']['sessions'][0]
                        if fault=='missing':row.pop(field)
                        else:row[field]=value
                        pathlib.Path(current[path]).write_text(json.dumps(current[key]))
                    self.owner.loaded.update(descriptor=dict(mappingPolicy=context),report={})
                    # The files match the retained objects and still pass the full
                    # same-phase mapping/kernel oracle. Invalid rates must refuse.
                    self.assertEqual(traffic_proof(before,after,mapping_policy=context)['movedClients'],[])
                    self.assertEqual(owned.kernel_transition(current['readyState'],current['state'],context,
                        cross_outage=False)['movedClients'],[])
                    # Strict JSON decoding refuses these values before the
                    # ready-map fence; this earlier refusal is exact, not bypassed.
                    expected = '^nonfinite JSON value$' if fault in ('infinite','negative-infinite') else 'rollback ready mapping changed'
                    with self.assertRaisesRegex(ValueError,expected):
                        self.owner.rollback_inputs(self.vm.profile,self.owner.loaded,self.owner.lease)
                    self.assertEqual(self.owner.state,'original-qualified')
                    self.assertFalse(hasattr(self.owner,'handoff_grant'))

    def test_original_current_session_age_advances_without_changing_identity(self):
        self.observed('original',RESTORED);self.vm.report['error']='preserved candidate failure'
        baseline,before,proof,flow,dhcp=self.restoration();after=copy.deepcopy(before)
        for old,new in zip(before['inventory']['sessions'],after['inventory']['sessions']):
            old.update(uptime=407,redials=0,rxBps=0,txBps=0,errorCode='',username='fixture')
            new.update(uptime=553,redials=0,rxBps=0,txBps=0,errorCode='',username='fixture')
        self.assertNotEqual(before['inventory'],after['inventory'])
        self.assertEqual(owned.restored_proof(baseline,before),proof)
        self.assertEqual(owned.restored_proof(baseline,after),proof)
        reader,paths=self.original_current(before,after,flow,dhcp)
        saved=copy.deepcopy((before,after))
        evidence=self.owner.qualify_current(reader,lambda _:flow,paths,baseline=baseline)
        self.assertEqual(self.owner.state,'original-qualified')
        self.assertEqual(evidence['recoveryProof'],proof)
        self.assertEqual(self.owner.steps[-1]['qualification']['flows'],2000)
        self.assertEqual(self.owner.steps[-1]['qualification']['freshAcknowledged'],1000)
        self.assertEqual((before,after),saved)
        self.assertEqual(evidence['state']['inventory']['sessions'][0]['uptime'],553)
        self.assertEqual(self.vm.report['error'],'preserved candidate failure')
        self.assertNotIn('complete',self.vm.report)

    def test_original_current_age_exception_keeps_all_other_inventory_fields_exact(self):
        for field,value in (('username','foreign'),('redials',1),('rxBps',None),('txBps',True),
                            ('errorCode','foreign'),('unrecognizedMetadata','foreign')):
            self.observed('original',RESTORED)
            baseline,before,_,flow,dhcp=self.restoration();after=copy.deepcopy(before)
            for old,new in zip(before['inventory']['sessions'],after['inventory']['sessions']):
                old.update(uptime=407,username='fixture',redials=0,rxBps=0,txBps=0,errorCode='')
                new.update(uptime=553,username='fixture',redials=0,rxBps=0,txBps=0,errorCode='')
            after['inventory']['sessions'][0][field]=value
            # These fields are outside the cold-boot kernel oracle. The local
            # through-forwarding continuity comparison must still reject them.
            owned.restored_proof(baseline,after)
            reader,paths=self.original_current(before,after,flow,dhcp)
            with self.subTest(field=field),self.assertRaisesRegex(ValueError,'provenance differs'):
                self.owner.qualify_current(reader,lambda _:flow,paths,baseline=baseline)
            self.assertEqual(self.owner.state,'original-observed')

    def test_original_current_unread_or_decreased_session_age_cannot_qualify(self):
        for age in (None,False,'553',-1,406,'missing'):
            self.observed('original',RESTORED)
            baseline,before,_,flow,dhcp=self.restoration();after=copy.deepcopy(before)
            for old,new in zip(before['inventory']['sessions'],after['inventory']['sessions']):
                old['uptime']=407;new['uptime']=553
            if age=='missing':after['inventory']['sessions'][0].pop('uptime')
            else:after['inventory']['sessions'][0]['uptime']=age
            reader,paths=self.original_current(before,after,flow,dhcp)
            with self.subTest(age=age),self.assertRaisesRegex(ValueError,'provenance differs'):
                self.owner.qualify_current(reader,lambda _:flow,paths,baseline=baseline)
            self.assertEqual(self.owner.state,'original-observed')

    def test_original_current_age_exception_keeps_boot_and_ack_flow_pins_exact(self):
        for fault in ('flow-boot','ack-path','ack-hash','current-boot','assignment-metadata'):
            self.observed('original',RESTORED)
            baseline,before,_,flow,dhcp=self.restoration();after=copy.deepcopy(before)
            for old,new in zip(before['inventory']['sessions'],after['inventory']['sessions']):
                old['uptime']=407;new['uptime']=553
            reader,paths=self.original_current(before,after,flow,dhcp)
            if fault=='flow-boot':flow['guestBootId']=OLD
            elif fault=='ack-path':flow['dhcpEvidence']['path']='foreign'
            elif fault=='ack-hash':flow['dhcpEvidence']['sha256']='c'*64
            elif fault=='current-boot':after['snapshot']['boot']=NEW+'\n'
            else:after['inventory']['assignments'][0]['host']='foreign'
            with self.subTest(fault=fault),self.assertRaisesRegex(ValueError,'provenance differs'):
                self.owner.qualify_current(reader,lambda _:flow,paths,baseline=baseline)
            self.assertEqual(self.owner.state,'original-observed')

    def test_real_restoration_oracle_still_refuses_mapping_and_kernel_drift(self):
        baseline,state,_,flow,dhcp=self.restoration()
        path=self.out/'original.json';path.write_text(json.dumps(dhcp[0]))
        flow['dhcpEvidence']=dict(path=str(path),sha256=owned.digest(path.read_bytes()))
        for fault in ('mapping','kernel'):
            self.observed('original',RESTORED);changed=copy.deepcopy(state)
            if fault=='mapping':changed['inventory']['assignments'][0]['wan']='foreign'
            else:changed['snapshot']['rules']=changed['snapshot']['rules'].replace('20000: from 10.10.0.1 lookup 10101','')
            reader=owned.ReferenceState.__new__(owned.ReferenceState)
            reader.vm,reader.wan,reader.lan=self.vm,500,1000
            reader.read=mock.Mock(side_effect=[changed,changed])
            with self.subTest(fault=fault),self.assertRaises(ValueError):
                self.owner.qualify_current(reader,lambda _:flow,{'original':path},baseline=baseline)
            self.assertEqual(self.owner.state,'original-observed')

    def transfer_fixture(self,fault=None):
        import host_peer as h
        root=self.out/('transfer-'+str(len(list(self.out.iterdir()))));root.mkdir()
        old=root/'topology/guard';old.mkdir(parents=True);peer=root/'peer';peer.mkdir()
        h.save_report(old.parent/'kit.json',{})
        grant=root/'grant.json';h.save_report(grant,{})
        self.observed('original',RESTORED);self.owner.state='original-qualified'
        self.owner.source=dict(fixture=SHA);self.owner.guard_directory=old
        self.owner.verify=mock.Mock(return_value=dict(verified=True))
        self.owner.handoff_grant=h.read_file(grant)[1]
        descriptor=dict(ownedTopologyRecovery=dict(grant=self.owner.handoff_grant))
        h.save_report(peer/'descriptor.json',descriptor);pin=h.file_record(peer/'descriptor.json')
        dp=h.read_file(peer/'descriptor.json')[1]
        ack=dict(armed=True,fired=False,complete=False,descriptor=dp,controller=dict(pid=123,startTime=456))
        if fault=='descriptor':ack['descriptor']['sha256']='0'*64
        elif fault=='controller':ack['controller']['startTime']=999
        elif fault=='fired':ack['fired']=True
        h.save_report(peer/'watchdog.json',ack)
        child=mock.Mock();child.poll.return_value=0 if fault=='exited' else None
        if fault=='new-exit-after-stop':child.poll.side_effect=[None,0]
        guard=types.SimpleNamespace(private=peer,child=child)
        self.owner.watchdog=mock.Mock()
        def stop(timeout):
            self.assertEqual(self.owner.state,'handoff-consumed')
            if fault=='stop':raise subprocess.TimeoutExpired('old topology watchdog',timeout)
            stopped=owned.topology_disarm(old,h.read_file(old.parent/'kit.json')[1],dict(pid=123,start=456))
            value=dict(complete=True,fired=False,**stopped)
            if fault=='receipt':value['transfer']['sha256']='0'*64
            h.save_report(old/'watchdog.json',value)
            return 0
        self.owner.watchdog.wait.side_effect=stop
        return guard,pin,old

    def test_exact_new_watchdog_ack_precedes_consumption_and_old_stop_precedes_mutation(self):
        guard,pin,old=self.transfer_fixture()
        handoff=self.owner.transfer_watchdog(guard,pin)
        self.assertEqual(self.owner.state,'handoff-consumed')
        self.assertTrue((old/'disarm').exists());self.assertIn('oldWatchdogPin',handoff)
        # Exercise the actual terminal state guard even though transport reads
        # were replaced for this file/acknowledgement-only test.
        actual=owned.TopologyOwnedBoot.verify.__get__(self.owner)
        with self.assertRaisesRegex(ValueError,'consumed'):actual('measure-after-transfer')
        with self.assertRaises(ValueError):self.owner.transfer_watchdog(guard,pin)

    def test_bad_arm_proof_never_consumes_and_stop_failure_keeps_terminal_owner(self):
        for fault in ('descriptor','controller','fired','exited','stop','receipt','new-exit-after-stop'):
            guard,pin,old=self.transfer_fixture(fault)
            with self.subTest(fault=fault),self.assertRaises((ValueError,subprocess.TimeoutExpired)):
                self.owner.transfer_watchdog(guard,pin)
            consumed=fault in ('stop','receipt','new-exit-after-stop')
            self.assertEqual(self.owner.state,'handoff-consumed' if consumed else 'original-qualified')
            self.assertEqual((old/'disarm').exists(),consumed)

    def test_serial_rotation_truncation_overwrite_and_limits_fail(self):
        step=dict(offset=4,tailOffset=0,tail=b'old\n')
        self.owner._slice=owned.TopologyOwnedBoot._slice.__get__(self.owner)
        for size,prefix,suffix in [(3,b'old\n',b''),(owned.MAX_SERIAL+5,b'old\n',b''),(8,b'bad\n',b'boot'),(8,b'old\n',b'b')]:
            self.owner._scope.return_value=types.SimpleNamespace(st_size=size)
            with mock.patch.object(owned.os,'pread',side_effect=[prefix,suffix],create=True),self.assertRaises(ValueError):
                self.owner._slice(step)
        self.owner._scope.side_effect=ValueError('rotated')
        with self.assertRaisesRegex(ValueError,'rotated'):self.owner._slice(step)

    def test_prior_receipt_suffix_is_immutable(self):
        self.owner.steps=[dict(raw=b'original receipt')]
        self.owner._slice.return_value=b'changed receipt'
        self.owner._history=owned.TopologyOwnedBoot._history.__get__(self.owner)
        with self.assertRaisesRegex(ValueError,'prior serial'):self.owner._history()

    def test_scope_requires_same_controller_source_inputs_lease_and_armed_watchdog(self):
        self.owner._scope=owned.TopologyOwnedBoot._scope.__get__(self.owner)
        self.owner.source=dict(source=SHA)
        self.owner.inputs_unchanged=mock.Mock(return_value=True)
        self.owner.watchdog=mock.Mock();self.owner.watchdog.poll.return_value=None
        self.owner.guard_directory=self.out
        (self.out/'watchdog.json').write_text('{"armed":true,"fired":false,"complete":false}')
        self.owner.serial=mock.Mock();self.owner.serial.is_symlink.return_value=False
        self.owner.serial.resolve.return_value=self.owner.serial
        identity=types.SimpleNamespace(st_dev=1,st_ino=2,st_size=0)
        self.owner.serial.stat.return_value=identity
        with mock.patch.object(owned,'verify_target_lock') as lease, \
                mock.patch.object(owned,'source_hashes',return_value=self.owner.source), \
                mock.patch.object(owned.TopologyOwnedBoot,'_controller',return_value=self.owner.controller), \
                mock.patch.object(owned.os,'fstat',return_value=identity):
            self.owner._scope();lease.assert_called_once_with(self.vm.profile,9)
            self.owner.inputs_unchanged.return_value=False
            with self.assertRaisesRegex(ValueError,'controller/source/inputs'):self.owner._scope()
            self.owner.inputs_unchanged.return_value=True;self.owner.watchdog.poll.return_value=1
            with self.assertRaisesRegex(ValueError,'not armed'):self.owner._scope()
            self.owner.watchdog.poll.return_value=None
            (self.out/'watchdog.json').write_text('{"armed":true,"fired":true,"complete":false}')
            with self.assertRaisesRegex(ValueError,'proof changed'):self.owner._scope()

    def test_host_identity_bracket_cannot_relax_original_guest_boot(self):
        from peer_profile import PeerProfileGuard
        loaded=dict(pin=dict(path='fixture',sha256=SHA),report={},descriptor=dict(guestBootId=OLD))
        vm=mock.Mock();vm.read.return_value=(NEW+'\n').encode()
        guard=PeerProfileGuard(vm,loaded,9)
        with mock.patch.object(guard,'_host_check') as host, \
                mock.patch('peer_profile._helper',return_value=types.SimpleNamespace(BOOT_PATTERN=owned.BOOT.pattern)):
            proof=guard.verify_host('identity');self.assertNotIn('guestBootId',proof)
            with self.assertRaisesRegex(ValueError,'guest boot changed'):guard.verify('ordinary')
            self.assertEqual(host.call_count,2)


class ScopedSwitchTests(unittest.TestCase):
    def test_generated_owned_and_legacy_script_has_real_shell_syntax(self):
        if os.name=='nt':self.skipTest('guest switch syntax requires the real POSIX gate')
        shell=shutil.which('sh')
        if shell is None:self.skipTest('requires a real POSIX shell')
        text=switch_script('/root/bm-rig-topology-1234','3'*64,{n:'1'*64 for n in PACKAGES},{n:'2'*64 for n in PACKAGES})
        subprocess.run([shell,'-n'],input=text.encode(),check=True,capture_output=True,timeout=5)

    def test_owned_mode_is_foreground_and_legacy_recovery_stays_boot_independent(self):
        text=switch_script('/root/bm-rig-topology-1234','3'*64,{n:'1'*64 for n in PACKAGES},{n:'2'*64 for n in PACKAGES})
        owned_mode=text.split('sync\nif [ "$owned" = 1 ]; then',1)[1].split('\nfi\n# The console receipt',1)[0]
        self.assertIn('exec reboot',owned_mode)
        self.assertNotIn('sleep',owned_mode)
        self.assertIn('BM_TOPOLOGY_OWNED',owned_mode)
        self.assertIn('(sleep 3; reboot)',text)
        self.assertEqual(text.count('[ "$(cat /proc/sys/kernel/random/boot_id)" = "$3" ]'),2)
        self.assertIn('[ ! -e "owned-$2" ]',text)
        self.assertIn('set -C',text)
        self.assertLess(owned_mode.rindex('cat /proc/sys/kernel/random/boot_id'),owned_mode.index('printf'))
        original=text.split('original)\n',1)[1].split('\n;;',1)[0]
        self.assertIn('if [ "$owned" = 1 ]; then',original)
        self.assertIn('2'*64+'  /etc/config/network',original)
        self.assertLess(original.index('BM_BEFORE_ORIGINAL'),original.index('for service'))

    @unittest.skipIf(os.name=='nt','requires real POSIX scoped guest-script fixture')
    def test_owned_original_mixed_known_config_refuses_before_service_stop_or_extract(self):
        # Run the actual generated shell against a private file-only guest
        # fixture. A hash accepted by the emergency path must not be enough
        # for the explicitly owned original phase.
        with tempfile.TemporaryDirectory() as temporary:
            root=pathlib.Path(temporary);kit=root/'kit';kit.mkdir()
            config=root/'etc/config';config.mkdir(parents=True)
            for name in ('original','candidate'):(kit/name).mkdir()
            original={};candidate={}
            for name in PACKAGES:
                old=('old-'+name).encode();new=('new-'+name).encode()
                original[name]=owned.digest(old);candidate[name]=owned.digest(new)
                (kit/'original'/name).write_bytes(old);(kit/'candidate'/name).write_bytes(new)
                (config/name).write_bytes(old if name=='network' else new)
            backup=kit/'backup.tar';backup.write_bytes(b'pinned backup never extracted')
            (root/'hostname').write_text('bm-scale-s500\n');(root/'boot').write_text(NEW+'\n')
            service=root/'etc/init.d';service.mkdir()
            for name in ('bm-agent','bm-pppoe','bm-wanbind'):
                script=service/name;script.write_text('#!/bin/sh\necho stopped >> '+str(root/'stopped')+'\n');script.chmod(0o700)
            text=switch_script('/root/bm-rig-topology-1234',owned.digest(backup.read_bytes()),original,candidate)
            text=text.replace('/root/bm-rig-topology-1234',str(kit)).replace('/etc',str(root/'etc'))
            text=text.replace('/proc/sys/kernel/hostname',str(root/'hostname')).replace('/proc/sys/kernel/random/boot_id',str(root/'boot'))
            text=text.replace('/dev/console',str(root/'console'))
            text=text.replace('exec reboot','exit 99').replace('(sleep 3; reboot)','(exit 99)')
            script=kit/'switch.sh';script.write_text(text)
            before={name:(config/name).read_bytes() for name in PACKAGES}
            got=subprocess.run(['sh',str(script),'original',NONCE,NEW,owned.digest(script.read_bytes())],capture_output=True,timeout=5)
            self.assertNotEqual(got.returncode,0)
            self.assertFalse((root/'stopped').exists());self.assertFalse((root/'console').exists())
            self.assertEqual(before,{name:(config/name).read_bytes() for name in PACKAGES})


class OwnedControllerTests(unittest.TestCase):
    """Exercise the real enclosing controller order with explicit fake transports."""
    def run_window(self,fault=None,*,configured=False):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup)
        root=pathlib.Path(temporary.name);prepared=root/'prepared';prepared.mkdir();(prepared/'config').mkdir()
        for name in PACKAGES:(prepared/'config'/name).write_bytes(b'candidate')
        for name in ('result.json','topology.json'):(prepared/name).write_text('{}')
        wire=root/'wire.json';wire.write_text('{}');profile_file=root/'scale.json';profile_file.write_text('{}')
        out=root/'out';events=[];plan=topology('multi')
        profile=dict(name='bm-scale-s500',role='scale',identity='fixture',knownHosts='fixture')
        generation=recovery_fixture()
        loaded=dict(pin=dict(path='fixture',sha256=SHA),report={},descriptor=dict(
            hostIdentity=copy.deepcopy(generation['hostIdentity']),vmIdentity=copy.deepcopy(generation['vmIdentity'])))
        if fault=='managed-generation':generation_drift(generation,('vmIdentity','startTime'))
        candidate=[dict(ip=str(i),wan='wan'+str(i//2)) for i in range(1000)]
        baseline=dict(snapshot=dict(boot=OLD+'\n'),inventory=dict(assignments=candidate))
        mapping_context=dict(schema=1,mode='strict')
        if configured:
            baseline=configured_cold_state(OLD);mapping_context=state_context(baseline)
            for value in (loaded['report'],loaded['descriptor']):
                value.update(mappingPolicy=mapping_context,mappingPolicyWitness=baseline['mappingPolicyWitness'])
        modules={'fixture':'hash'}
        config=dict(candidateHashes={n:owned.digest(b'candidate') for n in PACKAGES},
                    inputHashes={n:owned.digest(b'original') for n in PACKAGES},modules=modules)
        controller={}
        sticky_labels=('topology-sticky-before','owned-candidate-workload-before',
                       'owned-candidate-workload-after','topology-after-measurement','topology-pre-restore')
        class Session:
            def __init__(vm,profile,out,report):
                vm.profile,vm.out,vm.report=profile,out,report;vm.root=root;vm.stamp='1234'
                controller['vm']=vm
            def save(vm):(vm.out/'result.json').write_text(json.dumps(vm.report))
            def check(vm,label,good):
                if not good:raise ValueError(label)
            def ownership(vm):events.append('ownership')
            def call(vm,label,obj,*args):return dict(hostname='bm-scale-s500',release=dict(version='25.12.5',revision='r33051-f5dae5ece4'))
            def read(vm,label,command):
                if label=='sticky':return b'{}'
                return b'backup' if label=='backup' else b'original'
            def run(vm,label,command,*args,**kwargs):
                if label.startswith(('candidate-boot','original-boot')):
                    boot=NEW if label.startswith('candidate') else RESTORED
                    return types.SimpleNamespace(returncode=0,stderr=b'',stdout=(boot+'\n'+json.dumps(dict(read=True,complete=True,total=500))).encode())
                return types.SimpleNamespace(returncode=0,stderr=b'',stdout=b'')
            def upload(vm,*args):pass
            def console(vm,command,label,**kwargs):
                if label=='emergency-original':
                    self.assertTrue(callable(kwargs.get('before_send')));kwargs['before_send']()
                events.append('console-'+label)
        class Reference:
            def __init__(reader,vm,*args,**kwargs):
                reader.vm=vm
                self.assertEqual(kwargs,dict(mapping_policy='configured',mapping_policy_context=mapping_context) if configured else {})
                if configured:events.append('configured-original-reader')
            def read(reader,label):
                return baseline if label=='before' else dict(snapshot=dict(boot=RESTORED+'\n'),inventory=dict(assignments=candidate))
        class TopologyReader:
            # This fake proves controller obligations, not kernel/cache bytes.
            def __init__(reader,vm,plan,proofs):
                reader.vm,reader.plan,reader.proofs=vm,plan,proofs
                reader.verify_sticky=False;reader.sticky_guard=None;reader.sticky_witnesses=[]
                controller.setdefault('readers',[]).append(reader);events.append('sticky-mode-disabled')
            def enable_sticky(reader,guard):
                self.assertIn('topology-read-topology-before-0',events)
                self.assertFalse(reader.verify_sticky);self.assertIsNone(reader.sticky_guard)
                self.assertEqual(reader.sticky_witnesses,[]);self.assertTrue(callable(guard))
                self.assertEqual(reader.plan,plan)
                self.assertNotIn('sticky_reader',controller)
                reader.verify_sticky=True;reader.sticky_guard=guard
                controller['sticky_reader']=reader;events.append('sticky-enabled')
            def check_sticky(reader,labels=None):
                if not reader.verify_sticky:raise ValueError('topology sticky mode is not enabled')
                actual=[row['label'] for row in reader.sticky_witnesses]
                events.append('sticky-check-'+('final' if labels is not None else actual[-1]))
                if (not actual or len(actual)!=len(set(actual))
                        or any(row['complete'] is not True or row['fixtureOnly'] is not True
                               or row['verifySticky'] is not True for row in reader.sticky_witnesses)):
                    raise ValueError('controller fixture sticky witnesses missing or incomplete')
                if labels is not None:
                    self.assertEqual(tuple(labels),sticky_labels)
                    if actual!=list(labels):raise ValueError('controller fixture sticky required state boundaries differ')
                return True
            def page(reader,*args):return [dict(status='up',ip=str(i)) for i in range(500)]
            def read(reader,label):
                events.append('topology-read-'+label)
                state=dict(boot=NEW,clients=candidate,kernel=dict(complete=True))
                if reader.verify_sticky:
                    row=dict(label=label,complete=False,fixtureOnly=True,verifySticky=True)
                    reader.sticky_witnesses.append(row)
                    reader.sticky_guard(label+'-fixture-before')
                    state['controllerStickyLabel']=label
                    reader.sticky_guard(label+'-fixture-after');row['complete']=True
                return state
        class Host:
            def __init__(host,*args):pass
            def prepare(host):return dict(prepared=True)
            def restore(host):events.append('host-restored');return dict(restored=True)
        class Clients:
            def __init__(clients,*args):clients.report={}
            def prepare(clients,*args):clients.report=dict(prepared=True)
            def restore(clients):events.append('clients-restored');clients.report=dict(restored=True)
        class Watchdog:
            def poll(watchdog):return None
            def wait(watchdog,timeout):
                events.append('watchdog-disarmed')
                (controller['guard']/'watchdog.json').write_text(json.dumps(dict(armed=False,fired=False,complete=True,exitReason='disarmed')))
                return 0
        def popen(argv,**kwargs):
            directory=pathlib.Path(argv[argv.index('--directory')+1]);controller['guard']=directory
            ack=copy.deepcopy(generation)
            if fault=='watch-generation':generation_drift(ack,('vmIdentity','pid'))
            (directory/'watchdog.json').write_text(json.dumps(dict(armed=True,fired=False,complete=False,recoveryIdentity=ack)))
            return Watchdog()
        class Guard:
            def __init__(guard,vm,loaded,lease):pass
            def verify(guard,label):events.append('base-'+label);return dict(label=label,verified=True)
        class Owner:
            def __init__(owner,vm,loaded,lease,*args):
                self.assertEqual(lease,41);owner.vm=vm;owner.state='old';owner.current_boot=OLD
                controller['owner']=owner
            def verify(owner,label,require_qualified=True):
                events.append('guard-'+label)
                if controller.get('prepActive'):
                    self.assertIs(owner,controller['owner']);self.assertIs(owner.vm,controller['vm'])
                    self.assertEqual(owner.current_boot,NEW);self.assertEqual(owner.state,'candidate-observed')
                    self.assertFalse(require_qualified)
                    controller['prepTrace'].append(('owner',label));events.append('prep-owner-'+label)
                if owner.state.endswith('-triggered'):raise ValueError('transition not observed')
                return dict(label=label,verified=True)
            def trigger(owner,phase):
                events.append('trigger-'+phase);owner.state=phase+'-triggered'
                if phase=='candidate' and fault=='trigger':raise ValueError('primary partial trigger failure')
            def observe(owner,boot):
                events.append('observe-'+boot);owner.current_boot=boot
                owner.state=('candidate' if boot==NEW else 'original')+'-observed'
            def qualify_current(owner,reader,forward,paths,baseline=None):
                phase='candidate' if owner.current_boot==NEW else 'original'
                events.append('current-read-'+phase)
                state=reader.read('owned-'+phase+'-workload-before');value=forward(state)
                after=reader.read('owned-'+phase+'-workload-after')
                events.append('qualified-'+phase);owner.state=phase+'-qualified'
                return dict(state=after,forwarding=value,recoveryProof=dict(guestBootId=RESTORED))
            def rollback_inputs(owner,*args):
                events.append('rollback-inputs')
                return dict(state=dict(path='same-current-state',sha256=SHA),wire=dict(path='same-fresh-ACK',sha256=SHA))
            def close(owner):events.append('owner-closed')
        @contextlib.contextmanager
        def lock(profile):
            events.append('lock')
            try:yield 41
            finally:events.append('unlock')
        def sticky_lease(checked_profile,lease):
            self.assertIs(checked_profile,profile);self.assertEqual(lease,41)
            self.assertIn('lock',events);self.assertNotIn('unlock',events)
            if controller.get('prepActive'):
                self.assertNotIn('sticky-enabled',events)
                controller['prepTrace'].append(('lease',lease));events.append('prep-lease-checked')
            else:events.append('sticky-lease-checked')
        def source_probe():
            if controller.get('prepActive'):
                controller['prepTrace'].append(('source',));events.append('prep-source-checked')
            return {}
        def sticky_phase(checked_plan,before,after):
            reader=controller['sticky_reader']
            self.assertIs(checked_plan,plan);self.assertTrue(reader.verify_sticky)
            observed=[row['label'] for row in reader.sticky_witnesses]
            for state in (before,after):self.assertIn(state['controllerStickyLabel'],observed)
            for key in ('clients','kernel','boot'):self.assertEqual(before[key],after[key])
            events.append('sticky-phase-'+after['controllerStickyLabel'])
            return dict(complete=True,fixtureOnly=True)
        @contextlib.contextmanager
        def measurement_scope(seconds,role,**kwargs):
            self.assertIn(seconds,(140,1020));self.assertEqual(role,'scale');events.append('measurement-scope')
            yield
        @contextlib.contextmanager
        def preparation_scope(seconds,role,**kwargs):
            self.assertEqual(role,'scale');self.assertGreater(seconds,0);self.assertLessEqual(seconds,180)
            self.assertNotIn('sticky-enabled',events);self.assertNotIn('measurement',events)
            controller['prepRemaining']=seconds;events.append('preparation-scope')
            self.assertNotIn('prepActive',controller)
            controller['prepActive']=True;controller['prepTrace']=[]
            try:
                yield
                labels=['publication-setup-before','fixture-publication-before',
                        'fixture-publication-after','publication-setup-after']
                self.assertEqual(controller['prepTrace'],
                    [step for label in labels for step in [('lease',41),('owner',label),('source',)]])
                self.assertEqual(events.count('prep-lease-checked'),4)
                self.assertEqual(events.count('prep-source-checked'),4)
                self.assertEqual([event for event in events if event.startswith('prep-owner-')],
                    ['prep-owner-'+label for label in labels])
                self.assertNotIn('sticky-enabled',events);self.assertNotIn('measurement',events)
            finally:controller['prepActive']=False
        def publication_ready(reader,before,deadline,guard):
            self.assertFalse(reader.verify_sticky);self.assertEqual(reader.sticky_witnesses,[])
            self.assertIn('topology-read-topology-before-0',events)
            remaining=deadline-ns['time'].monotonic()
            self.assertGreater(remaining,0);self.assertLessEqual(remaining,controller['prepRemaining'])
            self.assertLessEqual(remaining,180);self.assertTrue(callable(guard))
            guard('fixture-publication-before');events.append('publication-ready')
            reader.vm.report['topologyPublicationReadiness']=dict(phase='setup',complete=True,ready=True,
                fixtureOnly=True,functionalCredit=False,performanceCredit=False,deadline=deadline)
            reader.vm.save();guard('fixture-publication-after')
            self.assertNotIn('sticky-enabled',events);return before
        def peer_rollback(argv,*,lock_descriptor,owned_topology):
            self.assertEqual(lock_descriptor,41);self.assertIs(owned_topology,controller['owner'])
            self.assertEqual(owned_topology.state,'original-qualified')
            if configured:
                self.assertEqual(argv[argv.index('--mapping-policy')+1],'configured');events.append('configured-peer-rollback')
            else:self.assertNotIn('--mapping-policy',argv)
            directory=pathlib.Path(argv[argv.index('--out')+1]);directory.mkdir()
            (directory/'result.json').write_text('{"complete":false,"recoveryOnly":true}')
            events.append('new-watchdog-armed')
            if fault=='handoff-arm':raise ValueError('new guard exact acknowledgement missing')
            owned_topology.state='handoff-consumed';events.append('owner-consumed')
            (controller['guard']/'disarm').write_text('transfer-token')
            if fault=='handoff-stop':raise ValueError('old guard stop not proved')
            Watchdog().wait(10)
            controller['vm'].report['watchdog']=json.loads((controller['guard']/'watchdog.json').read_text())
            controller['vm'].report['topologyHandoff']=dict(verified=True)
            events.append('host-peer-restore')
            if fault=='peer':raise ValueError('unknown peer startup generation')
            events.append('peer-qualified');events.append('new-watchdog-disarmed')
            (directory/'result.json').write_text('{"complete":true}')
            return 0
        def measure(argv,*,lock_descriptor,owned_boot,phase_budget):
            self.assertIs(type(phase_budget),tuple);self.assertEqual(len(phase_budget),4)
            self.assertEqual(phase_budget[:2],(20,1));self.assertTrue(callable(phase_budget[2]))
            self.assertIs(phase_budget[3],controller['vm'].report)
            self.assertEqual(lock_descriptor,41);self.assertIs(owned_boot,controller['owner'])
            self.assertEqual(owned_boot.state,'candidate-qualified')
            self.assertIn('--verify-topology-sticky',argv);events.append('measurement')
            directory=pathlib.Path(argv[argv.index('--out')+1]);directory.mkdir()
            (directory/'summary.json').write_text('{"passed":true,"complete":true}')
            if fault=='measurement':raise TimeoutError('primary measurement deadline')
            return 0
        def dhcp(argv,*,lock_descriptor):
            self.assertEqual(lock_descriptor,41);events.append('dhcp-'+argv[argv.index('--phase')+1])
            pathlib.Path(argv[argv.index('--output')+1]).write_text('{"complete":true}')
            return 0
        def execute(argv,*args):
            destination=pathlib.Path(argv[argv.index('--output')+1]);destination.write_text('{"complete":true}')
            events.append('flow-reference' if destination.name=='raw.json' else 'dhcp-candidate')
            return 0
        def batch(rows,report,save):events.append('flow-candidate');report['complete']=True;save()
        main=runpy.run_path(str(pathlib.Path(__file__).parent/'topology-window.py'))['main'];ns=main.__globals__
        original_read=pathlib.Path.read_text
        def read_text(path,*args,**kwargs):
            return 'fixture' if str(path).replace('\\','/')=='/proc/self/stat' else original_read(path,*args,**kwargs)
        args=['--profile',str(profile_file),'--prepared',str(prepared),'--wire-clients',str(wire),'--out',str(out),
              '--maintenance','--peer-profile','fixture','--peer-profile-sha256',SHA,'--measure-samples','20',
              '--interval-seconds','1','--minimum-passes','0']
        with mock.patch.dict(ns,load_profile=lambda _:profile,prepared=lambda _:(plan,config),LabSession=Session,
                             ReferenceState=Reference,TopologyState=TopologyReader,HostTopology=Host,TopologyClients=Clients,
                             TopologyOwnedBoot=Owner,owned_boot_ready=lambda:None,MEASUREMENT_READY=lambda:None,
                             recovery_identity=lambda _:copy.deepcopy(generation),verify_recovery_generation=lambda *_:None,
                             verify_target_lock=sticky_lease,
                             PREPARATION_SCOPE=preparation_scope,
                             MEASUREMENT_SCOPE=measurement_scope,MEASURE=measure,PEER_ROLLBACK=peer_rollback,DHCP_BOOT=dhcp,target_lock=lock,
                             source_hashes=source_probe,MODULES=lambda:(None,modules),sticky_proof=lambda *_:{},
                             restored_proof=lambda *_:dict(guestBootId=RESTORED),read_peer_state=lambda *_:{},run_batch=batch,execute=execute,
                             reference_forwarding_plan=lambda profile,proof,directory:dict(argv=['--output',str(directory/'raw.json')],timeoutSeconds=20),
                             process_identity=lambda _:(123,456)), \
                mock.patch.object(ns['subprocess'],'Popen',side_effect=popen), \
                mock.patch.object(ns['time'],'sleep',return_value=None), \
                mock.patch.object(pathlib.Path,'read_text',read_text), \
                mock.patch.object(os,'geteuid',return_value=0,create=True),mock.patch.object(os,'fchmod',create=True), \
                mock.patch('peer_profile.load_managed_profile',return_value=loaded),mock.patch('peer_profile.PeerProfileGuard',Guard), \
                mock.patch('peer_profile._mapping_context',return_value=mapping_context), \
                mock.patch('topology_sticky.same_phase',side_effect=sticky_phase), \
                mock.patch('topology_sticky.await_publication',side_effect=publication_ready), \
                mock.patch('peer_profile.restored_rollback_witness',return_value=dict(rollback=dict(path='closed-peer-rollback',sha256=SHA))), \
                contextlib.redirect_stdout(io.StringIO()):
            code=main(args)
        report=json.loads((out/'result.json').read_text());reader=controller.get('sticky_reader')
        diagnostic=json.dumps(dict(error=report.get('error'),recoveryError=report.get('recoveryError'),
            peerRollbackError=report.get('peerRollbackError'),stickyCleanupError=report.get('topologyStickyCleanupError'),
            events=events),sort_keys=True)
        # wait_ppp constructs separate page-only readers at both boot boundaries.
        # They must not replace the exact reader that explicitly enabled sticky.
        for poll_reader in controller.get('readers',[]):
            if poll_reader is reader:continue
            self.assertFalse(poll_reader.verify_sticky,diagnostic)
            self.assertIsNone(poll_reader.sticky_guard,diagnostic)
            self.assertEqual(poll_reader.sticky_witnesses,[],diagnostic)
            self.assertEqual(poll_reader.proofs,{},diagnostic)
        if reader is None:
            self.assertIn(fault,('managed-generation','watch-generation','trigger'),diagnostic)
            self.assertEqual(report['topologyStickyWitnesses'],[]);self.assertFalse(report['topologyStickyComplete'])
            self.assertNotIn('sticky-enabled',events);self.assertNotIn('sticky-check-final',events)
        else:
            self.assertTrue(reader.verify_sticky,diagnostic);self.assertTrue(callable(reader.sticky_guard),diagnostic)
            self.assertIn(reader,controller['readers'],diagnostic)
            self.assertIs(reader.vm,controller['vm'],diagnostic);self.assertTrue(reader.proofs,diagnostic)
            self.assertEqual(report['topologyStickyWitnesses'],reader.sticky_witnesses,diagnostic)
            self.assertTrue(all(row['fixtureOnly'] and row['verifySticky'] for row in report['topologyStickyWitnesses']))
            for first,last in [('sticky-mode-disabled','topology-read-topology-before-0'),
                               ('topology-read-topology-before-0','sticky-enabled'),
                               ('sticky-enabled','topology-read-topology-sticky-before')]:
                self.assertLess(events.index(first),events.index(last))
            self.assertEqual(events.count('sticky-enabled'),1)
            self.assertEqual(events.count('sticky-lease-checked'),2*len(reader.sticky_witnesses))
            actual=[row['label'] for row in reader.sticky_witnesses]
            if fault=='measurement':
                self.assertEqual(actual,list(sticky_labels[:3]));self.assertFalse(report['topologyStickyComplete'])
                self.assertIn('controller fixture sticky required state boundaries differ',report['topologyStickyCleanupError'])
                self.assertNotIn('topology-read-topology-pre-restore',events)
            else:
                self.assertEqual(actual,list(sticky_labels));self.assertTrue(report['topologyStickyComplete'])
                for first,last in [('topology-read-topology-pre-restore','sticky-check-topology-pre-restore'),
                                   ('sticky-check-topology-pre-restore','trigger-original'),
                                   ('sticky-check-topology-pre-restore','new-watchdog-armed')]:
                    self.assertLess(events.index(first),events.index(last))
            self.assertIn('sticky-check-final',events)
            if 'watchdog-disarmed' in events:
                self.assertLess(events.index('watchdog-disarmed'),events.index('sticky-check-final'))
            self.assertLess(events.index('sticky-check-final'),events.index('unlock'))
        return code,report,events,controller.get('guard')

    def test_configured_controller_inherits_validated_activation_mode_into_reader_and_same_owner_handoff(self):
        code,report,events,_=self.run_window(configured=True)
        self.assertEqual(code,0);self.assertTrue(report['complete']);self.assertTrue(report['restored'])
        self.assertEqual(report['mappingPolicy']['mode'],'configured')
        self.assertEqual(report['mappingPolicyWitness']['context'],report['mappingPolicy'])
        self.assertIn('configured-original-reader',events);self.assertIn('configured-peer-rollback',events)
        self.assertLess(events.index('qualified-original'),events.index('configured-peer-rollback'))
        self.assertLess(events.index('new-watchdog-armed'),events.index('owner-consumed'))
        self.assertLess(events.index('watchdog-disarmed'),events.index('host-peer-restore'))

    def test_managed_descriptor_or_watchdog_generation_mismatch_refuses_before_candidate(self):
        for fault in ('managed-generation','watch-generation'):
            code,report,events,guard=self.run_window(fault)
            with self.subTest(fault=fault):
                self.assertEqual(code,1);self.assertFalse(report['complete'])
                self.assertIn('generation' if fault=='managed-generation' else 'watchdog armed',report['error'])
                self.assertNotIn('trigger-candidate',events);self.assertNotIn('measurement',events)
                self.assertNotIn('host-peer-restore',events)
                if fault=='managed-generation':self.assertIsNone(guard)

    def test_controller_qualifies_before_measurement_and_restores_before_disarm_and_unlock(self):
        code,report,events,guard=self.run_window()
        self.assertEqual(code,0);self.assertTrue(report['complete']);self.assertTrue(report['restored'])
        for a,b in [('trigger-candidate','observe-'+NEW),('qualified-candidate','measurement'),
                    ('measurement','trigger-original'),('trigger-original','observe-'+RESTORED),
                    ('qualified-original','new-watchdog-armed'),('new-watchdog-armed','owner-consumed'),
                    ('owner-consumed','watchdog-disarmed'),('watchdog-disarmed','host-peer-restore'),
                    ('peer-qualified','new-watchdog-disarmed'),('new-watchdog-disarmed','unlock')]:
            self.assertLess(events.index(a),events.index(b))
        self.assertTrue((guard/'disarm').exists())

    def test_partial_trigger_preserves_failure_and_uses_independent_restore_without_disarm(self):
        code,report,events,guard=self.run_window('trigger')
        self.assertEqual(code,1);self.assertFalse(report['complete']);self.assertFalse(report['restored'])
        self.assertIn('primary partial trigger failure',report['error'])
        self.assertIn('transition not observed',report['recoveryError'])
        self.assertTrue(report['emergencyUsed']);self.assertTrue(report['watchdogRecoveryPending'])
        self.assertIn('console-emergency-original',events);self.assertNotIn('trigger-original',events)
        self.assertNotIn('measurement',events);self.assertFalse((guard/'disarm').exists())

    def test_measurement_failure_remains_failed_after_strict_normal_restore(self):
        code,report,events,guard=self.run_window('measurement')
        self.assertEqual(code,1);self.assertFalse(report['complete']);self.assertTrue(report['restored'])
        self.assertIn('primary measurement deadline',report['error'])
        self.assertIn('qualified-original',events);self.assertIn('watchdog-disarmed',events)
        self.assertFalse(report.get('emergencyUsed',False));self.assertTrue((guard/'disarm').exists())

    def test_handoff_failures_keep_guest_restored_and_never_reenter_owner_or_guest_emergency(self):
        for fault in ('handoff-arm','handoff-stop','peer'):
            code,report,events,guard=self.run_window(fault)
            with self.subTest(fault=fault):
                self.assertEqual(code,1);self.assertTrue(report['restored']);self.assertFalse(report['complete'])
                self.assertIn('peerRollbackError',report);self.assertTrue(report['peerRecoveryPending'])
                self.assertNotIn('console-emergency-original',events)
                self.assertEqual(events.count('trigger-original'),1)
                if fault!='peer':self.assertNotIn('host-peer-restore',events)
                self.assertNotIn('new-watchdog-disarmed',events)


class RecoveryOverlapTests(unittest.TestCase):
    def setUp(self):
        portable_reports(self)
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=pathlib.Path(self.temp.name);(self.root/'work').mkdir()
        self.lock_path=self.root/'work/bm-test.lock';self.lock_path.write_text('fixture lease')
        self.profile=dict(rigRoot=str(self.root))

    def test_only_real_shared_lock_conflict_retries_and_wait_has_finite_own_budget(self):
        clock=[0.0];attempts=[];events=[]
        @contextlib.contextmanager
        def lock(profile):
            attempts.append(True)
            if len(attempts)<3:
                try:raise BlockingIOError('flock busy')
                except BlockingIOError as cause:raise RuntimeError('another bm-test run') from cause
            events.append('acquired')
            try:yield 9
            finally:events.append('released')
        timer=types.SimpleNamespace(monotonic=lambda:clock[0],sleep=lambda n:clock.__setitem__(0,clock[0]+n))
        with mock.patch.object(owned,'time',timer),mock.patch.object(owned,'verify_target_lock'):
            with owned.recovery_lock(self.profile,lambda:events.append('checked'),lambda:False,seconds=1,lock=lock) as lease:
                self.assertEqual(lease,9);events.append('action')
        self.assertEqual(len(attempts),3);self.assertEqual(events[-3:],['checked','action','released'])
        for error in (RuntimeError('unrelated runtime failure'),ValueError('foreign source')):
            manager=mock.Mock();manager.__enter__=mock.Mock(side_effect=error)
            with self.assertRaises(type(error)):
                with owned.recovery_lock(self.profile,lambda:None,lambda:False,lock=lambda _:manager):pass
            manager.__enter__.assert_called_once()
        @contextlib.contextmanager
        def busy(_):
            error=RuntimeError('another bm-test run');error.__cause__=BlockingIOError();raise error
            yield 9
        with mock.patch.object(owned,'time',timer),self.assertRaises(TimeoutError):
            with owned.recovery_lock(self.profile,lambda:None,lambda:False,seconds=.25,lock=busy):pass
        self.assertGreaterEqual(clock[0],.65)

    def test_disarm_rechecked_before_retry_and_after_acquisition(self):
        for boundary in ('retry','acquired'):
            checks=[];released=[];marker=[False]
            @contextlib.contextmanager
            def lock(profile):
                if boundary=='retry' and not checks:
                    checks.append(True);marker[0]=True
                    try:raise BlockingIOError()
                    except BlockingIOError as cause:raise RuntimeError('busy') from cause
                marker[0]=True
                try:yield 9
                finally:released.append(True)
            with mock.patch.object(owned,'verify_target_lock'),mock.patch.object(owned.time,'sleep',return_value=None):
                with owned.recovery_lock(self.profile,lambda:None,lambda:marker[0],lock=lock) as lease:
                    self.assertIsNone(lease)
            self.assertEqual(bool(released),boundary=='acquired')

    def test_lock_inode_and_source_drift_while_waiting_refuse_without_action(self):
        for fault in ('inode','pin'):
            attempts=[]
            @contextlib.contextmanager
            def lock(profile):
                attempts.append(True)
                if fault=='inode':
                    renamed=self.lock_path.with_name('old-lock');self.lock_path.rename(renamed);self.lock_path.write_text('foreign lease')
                error=RuntimeError('busy');error.__cause__=BlockingIOError();raise error
                yield 9
            def recheck():
                if attempts and fault=='pin':raise ValueError('sealed descriptor/source changed')
            with self.subTest(fault=fault),mock.patch.object(owned.time,'sleep',return_value=None),self.assertRaisesRegex(ValueError,'inode|source'):
                with owned.recovery_lock(self.profile,recheck,lambda:False,lock=lock):self.fail('action after drift')
            self.assertEqual(len(attempts),1)

    def test_peer_death_recovery_both_lock_orders_late_death_and_async_guest_boot_remain_unqualified(self):
        import host_peer as h
        import peer_profile as p
        for order in ('guest-first','peer-first'):
            directory=self.root/order;directory.mkdir();clock=[0.0];events=[];attempt=[0]
            grant=dict(lock=dict(device=self.lock_path.stat().st_dev,inode=self.lock_path.stat().st_ino))
            h.save_report(directory/'grant.json',grant)
            descriptor=dict(private=str(directory),journalPath=str(directory/'result.json'),toolHashes={},
                ownedTopologyRecovery=dict(grant=h.read_file(directory/'grant.json')[1]))
            h.save_report(directory/'descriptor.json',descriptor);pin=h.read_file(directory/'descriptor.json')[1]
            h.save_report(directory/'result.json',dict(complete=False,workloadVerified=False))
            trial=mock.Mock()
            trial.restore.side_effect=lambda:events.append('peer-host-restored')
            reader=mock.Mock(records=[],bytes=0);reader.close.return_value=dict(stopped=True)
            @contextlib.contextmanager
            def lock(profile):
                attempt[0]+=1
                if order=='guest-first' and attempt[0]==1:
                    events.append('guest-restore-requested')
                    try:raise BlockingIOError()
                    except BlockingIOError as cause:raise RuntimeError('other guard owns lease') from cause
                events.append('lock')
                try:yield 9
                finally:
                    events.append('unlock')
                    if order=='peer-first':events.append('guest-restore-requested')
            alive=[True,False]
            def controller(*args):
                value=alive.pop(0)
                if not value:clock[0]=1210.0 # after the arm deadline; own reserve must still be900s
                return value
            timer=types.SimpleNamespace(monotonic=lambda:clock[0],sleep=lambda n:clock.__setitem__(0,clock[0]+n),time_ns=lambda:1)
            with mock.patch.object(h,'validate_descriptor',return_value=directory),mock.patch.object(h,'validate_journal'), \
                    mock.patch.object(h,'controller_alive',side_effect=controller),mock.patch.object(h,'source_pins',return_value={}), \
                    mock.patch.object(h,'ReadCommands',return_value=reader) as reads,mock.patch.object(h,'verify_target_lock'), \
                    mock.patch.object(owned,'verify_target_lock'),mock.patch.object(h,'time',timer),mock.patch.object(owned,'time',timer):
                result=h.watchdog(self.profile,{},descriptor,pin,123,456,lock=lock,factory=lambda *_:trial)
            reads.assert_called_once_with(directory,seconds=900)
            self.assertFalse(result['complete']);self.assertFalse(result['workloadVerified']);self.assertTrue(result['recoveryOnly'])
            report=json.loads((directory/'result.json').read_text())
            self.assertFalse(report['complete']);self.assertFalse(report['workloadVerified']);self.assertTrue(report['recoveryOnly'])
            events.append('asynchronous-guest-reboot') # legacy switch.sh reboots after the released lock
            self.assertLess(events.index('peer-host-restored'),events.index('asynchronous-guest-reboot'))
            if order=='guest-first':self.assertLess(events.index('guest-restore-requested'),events.index('peer-host-restored'))
            else:self.assertLess(events.index('peer-host-restored'),events.index('guest-restore-requested'))
            with self.assertRaises(ValueError):p.restored_rollback_witness(directory/'result.json',h.read_file(directory/'result.json')[1]['sha256'],self.profile)

    def test_guest_watchdog_retries_overlap_but_rechecks_pins_and_disarm_before_console_action(self):
        import host_peer as h
        watch=runpy.run_path(str(pathlib.Path(__file__).with_name('topology-watchdog.py')))['main']
        for fault in ('overlap','kit-drift','disarm'):
            directory=self.root/'recovery'/fault/'guard';directory.mkdir(parents=True)
            kit=dict(schema=1,target='bm-scale-s500',ssh='127.0.0.1:2222',remote='/root/bm-rig-topology-1234',
                backupSha256=SHA,originalHashes={n:'1'*64 for n in PACKAGES},candidateHashes={n:'2'*64 for n in PACKAGES},
                recoveryIdentity=recovery_fixture())
            kit['switchSha256']=owned.digest(switch_script(kit['remote'],kit['backupSha256'],kit['originalHashes'],kit['candidateHashes']).encode())
            path=directory.parent/'kit.json';h.save_report(path,kit);pin=h.read_file(path)[1]
            profile=dict(self.profile,role='scale');attempts=[];vm=mock.Mock()
            @contextlib.contextmanager
            def lock(_):
                attempts.append(True)
                if len(attempts)==1:
                    if fault=='kit-drift':path.write_bytes(b'foreign backup/config kit')
                    elif fault=='disarm':(directory/'disarm').write_bytes(b'')
                    try:raise BlockingIOError('peer guard recovery owns lease')
                    except BlockingIOError as cause:raise RuntimeError('shared target busy') from cause
                yield 9
            argv=['watch','--profile','unused','--kit',str(path),'--kit-sha256',pin['sha256'],
                '--directory',str(directory),'--controller-pid','123','--controller-start','456']
            with mock.patch.dict(watch.__globals__,load_profile=lambda _:profile,ALIVE=mock.Mock(side_effect=[True,False]),
                    LabSession=mock.Mock(return_value=vm),verify_recovery_generation=lambda *_:None), \
                    mock.patch.object(owned,'target_lock',lock),mock.patch.object(owned,'verify_target_lock'), \
                    mock.patch.object(owned.time,'sleep',return_value=None),mock.patch.object(os,'geteuid',return_value=0,create=True),mock.patch('sys.argv',argv):
                code=watch()
            result=json.loads((directory/'watchdog.json').read_text())
            if fault=='overlap':
                self.assertEqual(code,0);self.assertEqual(len(attempts),2);vm.console.assert_called_once()
                self.assertTrue(result['guestRestoreLaunched']);self.assertIn('forwarding require verification',result['limitation'])
            else:
                vm.console.assert_not_called();self.assertEqual(len(attempts),1)
                self.assertEqual(code,1 if fault=='kit-drift' else 0)
            self.assertTrue(result['fired']) # An emergency/disarm race is never a normal owned transfer.

    def run_generation_watchdog(self,boundary,field=None):
        import host_peer as h
        watch=runpy.run_path(str(pathlib.Path(__file__).with_name('topology-watchdog.py')))['main']
        directory=self.root/'recovery'/str(len(list(self.root.glob('recovery/*'))))/'guard';directory.mkdir(parents=True)
        expected=recovery_fixture();current=copy.deepcopy(expected);attempts=[];events=[]
        kit=dict(schema=1,target='bm-scale-s500',ssh='127.0.0.1:2222',remote='/root/bm-rig-topology-1234',
            backupSha256=SHA,originalHashes={n:'1'*64 for n in PACKAGES},candidateHashes={n:'2'*64 for n in PACKAGES},
            recoveryIdentity=expected)
        kit['switchSha256']=owned.digest(switch_script(kit['remote'],kit['backupSha256'],kit['originalHashes'],kit['candidateHashes']).encode())
        path=directory.parent/'kit.json';h.save_report(path,kit);pin=h.read_file(path)[1]
        profile=dict(self.profile,role='scale')
        if boundary=='arm':generation_drift(current,field)
        @contextlib.contextmanager
        def lock(_):
            attempts.append(True)
            if boundary=='queued' and len(attempts)==1:
                generation_drift(current,field)
                try:raise BlockingIOError('peer guard owns the same lease')
                except BlockingIOError as cause:raise RuntimeError('target lock busy') from cause
            if boundary=='postlock':generation_drift(current,field)
            yield 9
        stream=mock.Mock();stream.__enter__=mock.Mock(return_value=stream);stream.__exit__=mock.Mock(return_value=False)
        stream.sendall.side_effect=lambda body:events.append(body)
        def factory(profile,out,report):
            vm=lab_session.LabSession.__new__(lab_session.LabSession)
            vm.out=out;vm.hostname='bm-scale-s500';vm.stamp='123';vm.serial=self.root/'work/console-control.sock'
            vm.ownership=mock.Mock()
            def check(label,ok):
                if not ok:raise ValueError(label)
            vm.check=check;replies=[b'root@bm-scale-s500:~# ',b'\nBM_123_restore-original:0\n']
            def receive(*args):
                if len(replies)==2 and boundary=='prompt':generation_drift(current,field)
                return replies.pop(0)
            vm.receive=receive
            return vm
        argv=['watch','--profile','unused','--kit',str(path),'--kit-sha256',pin['sha256'],
            '--directory',str(directory),'--controller-pid','123','--controller-start','456']
        with mock.patch.dict(watch.__globals__,load_profile=lambda _:profile,ALIVE=mock.Mock(side_effect=[True,False]),
                LabSession=factory,source_hashes=lambda:{'fixture-source':SHA}), \
                mock.patch.object(owned,'recovery_identity',side_effect=lambda _:copy.deepcopy(current)), \
                mock.patch.object(owned,'target_lock',lock),mock.patch.object(owned,'verify_target_lock'), \
                mock.patch.object(owned.time,'sleep',return_value=None),mock.patch.object(lab_session.socket,'socket',return_value=stream), \
                mock.patch.object(lab_session.socket,'AF_UNIX',1,create=True), \
                mock.patch.object(os,'geteuid',return_value=0,create=True),mock.patch('sys.argv',argv):
            code=watch()
        return code,json.loads((directory/'watchdog.json').read_text()),attempts,events

    def test_generation_drift_before_arm_while_queued_after_lock_or_during_prompt_never_sends_restore(self):
        for boundary in ('arm','queued','postlock','prompt'):
            for field in GENERATION_FIELDS:
                with self.subTest(boundary=boundary,field=field):
                    code,result,attempts,sends=self.run_generation_watchdog(boundary,field)
                    self.assertEqual(code,1);self.assertFalse(result['complete']);self.assertTrue(result['recoveryPending'])
                    self.assertIn('generation differs',result['error']);self.assertNotIn('guestRestoreLaunched',result)
                    self.assertEqual(result['armed'],boundary!='arm');self.assertEqual(result['fired'],boundary!='arm')
                    self.assertEqual(len(attempts),0 if boundary=='arm' else 1)
                    self.assertEqual(sends,[b'\r'] if boundary=='prompt' else [])

    def test_same_generation_recovery_requests_original_without_claiming_workload_acceptance(self):
        code,result,attempts,sends=self.run_generation_watchdog('same')
        self.assertEqual(code,0);self.assertEqual(len(attempts),1);self.assertEqual(len(sends),2)
        self.assertIn(b'switch.sh original',sends[1]);self.assertTrue(result['guestRestoreLaunched'])
        self.assertEqual(result['recoveryIdentity'],recovery_fixture());self.assertTrue(result['recoveryPending'])
        self.assertNotIn('workloadVerified',result)


def full_forwarding(state,wire_pin):
    """Concrete 1000 identities and exact 2000 source/token/protocol records."""
    selected=[];observed=[]
    for index,row in enumerate(state['inventory']['assignments']):
        token=b'BMS5'+bytes.fromhex('12'*16)+index.to_bytes(4,'big')
        selected.append(dict(row,token=token.hex()))
        for protocol in ('tcp','udp'):
            observed.append(dict(protocol=protocol,token=(token+protocol[0].encode()).hex(),
                source=[row['wanIp'],10000+index],client=row['ip'],wan=row['wan']))
    return dict(complete=True,vm='bm-scale-s500',ssh='127.0.0.1:2222',clients=1000,errors=[],
        guestBootId=state['snapshot']['boot'].strip(),selected=selected,
        results=[dict(exit=0) for _ in selected],observed=observed,
        dhcpEvidence=dict(path=wire_pin['path'],sha256=wire_pin['sha256']))


class TopologyFlowClosureTests(unittest.TestCase):
    def test_host_bridge_rejects_imported_nonrollback_half_and_lease_less_owner_before_any_input(self):
        main=runpy.run_path(str(pathlib.Path(__file__).with_name('host-peer.py')))['main']
        owner=owned.TopologyOwnedBoot.__new__(owned.TopologyOwnedBoot)
        for value,phase,lease,extra in (({},'rollback',9,[]),(owner,'prepare',9,[]),(owner,'rollback',None,[]),
                (owner,'rollback',9,['--owned-reboot-emergency','/imported'])):
            with mock.patch.dict(main.__globals__,read_file=mock.Mock(side_effect=AssertionError('unqualified bridge read input'))), \
                    contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit) as error:
                main(['--phase',phase,'--profile','/never-read']+extra,lock_descriptor=lease,owned_topology=value)
            self.assertEqual(error.exception.code,2)

    def test_final_source_token_protocol_and_full_identity_oracle_refuses_changed_complete_reports(self):
        import peer_profile as p
        state=full_reference()
        wire=dict(path='/fixture/ACK.json',sha256=SHA);raw=full_forwarding(state,wire)
        p._topology_forwarding(raw,state,dict(name='bm-scale-s500'),wire)
        for fault in ('source','token','protocol','duplicate','wanIp','table','ack','boot','empty-observations'):
            changed=copy.deepcopy(raw)
            if fault=='source':changed['observed'][0]['source'][0]='10.99.0.1'
            elif fault=='token':changed['observed'][0]['token']='00'*25
            elif fault=='protocol':changed['observed'][0]['protocol']='icmp'
            elif fault=='duplicate':changed['observed'][1]=changed['observed'][0]
            elif fault in ('wanIp','table'):changed['selected'][0][fault]='foreign'
            elif fault=='ack':changed['dhcpEvidence']['sha256']='0'*64
            elif fault=='boot':changed['guestBootId']=NEW
            else:changed['observed']=[{}]*2000
            with self.subTest(fault=fault),self.assertRaises((ValueError,KeyError)):
                p._topology_forwarding(changed,state,dict(name='bm-scale-s500'),wire)


class HostBridgeControllerTests(unittest.TestCase):
    def setUp(self):portable_reports(self)

    def test_arm_stop_and_closing_fence_failures_leave_new_guard_pending_without_owner_reentry(self):
        import host_peer as h
        import peer_profile as p
        from test_host_peer import CONFIG_BODY
        for fault in ('arm','stop','fence'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as d:
                root=pathlib.Path(d);rig=root/'bm-rig';(rig/'work').mkdir(parents=True)
                profile=dict(schema=1,role='scale',name='bm-scale-s500',host='127.0.0.1',port=2222,
                    http='http://127.0.0.1:18080',rigRoot=str(rig),identity=str(rig/'key'),knownHosts=str(rig/'known'))
                def pin(name,value):h.save_report(root/name,value);return h.read_file(root/name)[1]
                profile_pin=pin('profile.json',profile);build=pin('build.json',{})
                config=root/'original.conf';config.write_bytes(CONFIG_BODY);config_pin=h.read_file(config)[1]
                state=full_reference()
                state_pin=pin('state.json',state);wire=pin('wire.json',{});activation=pin('activation.json',{})
                loaded=dict(pin=activation,baseline=state,descriptor={},report=dict(inputs=dict(build=build,unitCacheConfig=config_pin)))
                owner=owned.TopologyOwnedBoot.__new__(owned.TopologyOwnedBoot);owner.state='original-qualified'
                owner.rollback_inputs=mock.Mock(return_value=dict(state=state_pin,wire=wire));owner.verify=mock.Mock(return_value=dict(verified=True))
                events=[];captured={};trial=mock.Mock();guard=mock.Mock()
                guard.pending.return_value=dict(stopped=False,disarmed=False,recoveryPending=True)
                if fault=='arm':guard.arm.side_effect=ValueError('exact new watcher ACK missing')
                def transfer(*_):
                    owner.state='handoff-consumed';events.append('consumed')
                    if fault=='stop':raise ValueError('old transfer stop failed')
                    return dict(oldWatchdog=dict(complete=True))
                owner.transfer_watchdog=mock.Mock(side_effect=transfer)
                main=runpy.run_path(str(pathlib.Path(__file__).with_name('host-peer.py')))['main'];ns=main.__globals__
                def stage(profile,loaded,report,save,vm,journal,**kwargs):
                    captured['report']=report;private=rig/'recovery/peer-profile-rollback-123';private.mkdir(parents=True)
                    descriptor=dict(private=str(private),guestBootId=RESTORED);report['descriptor']=pin('descriptor.json',descriptor)
                    return descriptor
                def restore():
                    events.append('host-restore');captured['report'].update(originalFileRestored=True,originalServerReady=True,recoveryPending=False)
                trial.restore.side_effect=restore
                def functional(*args,**kwargs):
                    report=args[2];report['workload']={};value=mock.Mock()
                    value.io=mock.Mock(records=[],bytes=0,extra_bytes=0,deadline=999999999.0)
                    value.io.cleanup.return_value=dict(stopped=True)
                    value.original.side_effect=lambda:report['workload'].update(originalWorkloadRestored=True)
                    return value
                reader=mock.Mock(records=[],bytes=0);reader.close.return_value=dict(stopped=True)
                argv=['--phase','rollback','--profile',profile_pin['path'],'--out',str(root/'out'),'--unit-cache-500','--verify-workload',
                    '--peer-profile',activation['path'],'--peer-profile-sha256',activation['sha256'],
                    '--before',state_pin['path'],'--before-sha256',state_pin['sha256'],'--wire-clients',wire['path'],'--wire-sha256',wire['sha256']]
                with mock.patch.dict(ns,load_profile=lambda _:profile,scale_profile=lambda _:rig,verify_target_lock=lambda *_:None,
                        validate_build=lambda *_:dict(originalSha256=SHA),workload_inputs=lambda *_:{},source_pins=lambda:{},
                        ReadCommands=mock.Mock(return_value=reader),BoundedConsole=mock.Mock(),Trial=mock.Mock(return_value=trial),
                        FunctionalWorkload=functional,WatchdogChild=mock.Mock(return_value=guard)), \
                        mock.patch.object(p,'load_rollback_profile',return_value=loaded),mock.patch.object(p,'stage_rollback',side_effect=stage), \
                        mock.patch.object(p,'topology_rollback_boundary',side_effect=ValueError('late extra reboot after final flows')) as fence, \
                        mock.patch.object(h,'process_start',return_value=123),mock.patch.object(ns['sys'],'platform','linux'), \
                        mock.patch.object(os,'geteuid',return_value=0,create=True),contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(main(argv,lock_descriptor=9,owned_topology=owner),1)
                report=json.loads((root/'out/result.json').read_text())
                guard.disarm.assert_not_called();guard.pending.assert_called_once();self.assertFalse(report['complete'])
                self.assertTrue(report['recoveryPending']);self.assertEqual(owner.verify.call_count,1)
                if fault=='fence':
                    fence.assert_called_once();trial.restore.assert_called_once();self.assertIn('late extra reboot',report['topologyCleanupError'])
                    self.assertTrue(report['originalFileRestored'])
                else:trial.restore.assert_not_called();fence.assert_not_called()


class ClosingShellConsole:
    """Real LabSession framing + a bounded-input model, never a VM socket.

    A 510-byte physical-line model matches the retained prefix. It does not
    establish the compiled guest's input limit. Only fixture paths reach sh.
    """
    def __init__(self,root):
        self.root=pathlib.Path(root).absolute();self.root.mkdir()
        self.config=self.root/'config';self.config.mkdir()
        self.hashes={}
        for name in PACKAGES:
            path=self.config/name;path.write_bytes(('original '+name+'\n').encode())
            self.hashes[name]=owned.digest(path.read_bytes())
        self.boot=self.root/'boot';self.boot.write_text(RESTORED+'\n')
        self.counter=self.root/'boot-reads';self.bin=self.root/'bin';self.bin.mkdir()
        cat=self.bin/'cat'
        cat.write_text('''#!/bin/sh
if [ "$1" != "$BM_CLOSING_BOOT" ]; then exec /bin/cat "$@"; fi
n=0
if [ -f "$BM_CLOSING_COUNTER" ]; then n=$(/bin/cat "$BM_CLOSING_COUNTER"); fi
n=$((n + 1)); printf '%s\\n' "$n" > "$BM_CLOSING_COUNTER"
/bin/cat "$@"; rc=$?
if [ "$BM_CLOSING_DRIFT" = 1 ] && [ "$n" = 1 ]; then
    printf '%s\\n' "$BM_CLOSING_FOREIGN_BOOT" > "$BM_CLOSING_BOOT"
fi
exit "$rc"
''')
        cat.chmod(0o700)
        self.hostname='bm-scale-s500';self.stamp='1791254513964550891'
        self.serial=self.root/'not-a-live-socket'
        self.command_transform=lambda command:command
        self.output_transform=lambda body:body
        self.drift_after_first_boot=False;self.commands=[];self.checks=[]
        self.wires=[];self.outputs=[];self.accepted=None;self.result=None

    def ownership(self):
        pass # Host/source/lease observations are already supplied by the shared fixture.

    def check(self,label,passed):
        self.checks.append((label,passed))
        if not passed:raise RuntimeError(label)

    def receive(self,stream,seconds,max_bytes=None):
        body=self.outputs.pop(0) if self.outputs else b''
        if stream.sent:self.clock=stream.seconds+1
        if max_bytes is not None and len(body)>max_bytes:raise AssertionError('fixture output bound')
        return body

    def execute(self,wire):
        self.wires.append(wire)
        self.accepted=b'\n'.join(line[:510] for line in wire.split(b'\n'))
        command=self.accepted.decode().replace('\r','\n')
        command=command.replace('/proc/sys/kernel/random/boot_id',shlex.quote(str(self.boot)))
        for name in PACKAGES:
            command=command.replace('/etc/config/'+name,shlex.quote(str(self.config/name)))
        if '/etc/config/' in command or '/proc/sys/kernel/' in command:
            raise AssertionError('untranslated guest path would escape fixture')
        shell=shutil.which('sh')
        if not shell:raise AssertionError('mandatory POSIX shell is missing')
        env=dict(os.environ,PATH=str(self.bin)+os.pathsep+os.environ.get('PATH',''),
            BM_CLOSING_BOOT=str(self.boot),BM_CLOSING_COUNTER=str(self.counter),
            BM_CLOSING_DRIFT='1' if self.drift_after_first_boot else '0',BM_CLOSING_FOREIGN_BOOT=NEW)
        self.result=subprocess.run([shell],input=command.encode(),capture_output=True,env=env,timeout=6)
        # Model command echo + Enter before emitted output. An echoed printf
        # expression is deliberately not a standalone success-marker line.
        body=self.accepted.rstrip(b'\r')+b'\r\n'+self.output_transform(self.result.stdout+self.result.stderr)
        with self.serial_log.open('ab') as stream:stream.write(body)
        self.outputs.append(body)

    def console(self,command,label,seconds=180,max_bytes=None,*,before_send=None):
        self.commands.append(command);self.clock=0
        transport=self
        class Stream:
            def __init__(self):self.sent=False;self.seconds=seconds
            def __enter__(self):return self
            def __exit__(self,*args):pass
            def settimeout(self,value):assert value==3
            def connect(self,path):assert path==str(transport.serial)
            def sendall(self,body):
                if body==b'\r':transport.outputs.append(b'root@bm-scale-s500:~# ')
                else:self.sent=True;transport.execute(body)
        # Replace the lab_session time *binding*, not subprocess's real timeout clock.
        with mock.patch.object(lab_session.socket,'socket',return_value=Stream()), \
             mock.patch.object(lab_session,'time',types.SimpleNamespace(monotonic=lambda:self.clock)):
            lab_session.LabSession.console(self,self.command_transform(command),label,seconds,max_bytes,before_send=before_send)


@contextlib.contextmanager
def topology_rollback_fixture(directory,*,closing_shell=False):
    """Actual mint/stage/descriptor/slot/closure; only external host I/O is fake."""
    import host_peer as h
    import peer_profile as p
    from rig_runner import target_lock
    from test_peer_profile import owned_reboot_fixture,json_file
    from cold_boot import restored_proof
    source_pins=h.source_pins
    with owned_reboot_fixture(directory) as f0:
        f=f0['f'];root=pathlib.Path(directory);loaded=f0['loaded'];state=copy.deepcopy(f0['state'])
        state['snapshot']['boot']=RESTORED+'\n'
        wire=dict(f['wire'],guestBootId=RESTORED,reusedAcknowledged=0,newAcknowledged=1000)
        wire['clients']=[dict(row,xid=row['xid']+10000) for row in wire['clients']]
        out=root/'topology-result';out.mkdir();wp=json_file(out/'original-ACK.json',wire)
        sp=json_file(out/'owned-original-workload-after-state.json',state);raw=full_forwarding(state,wp)
        old=h.scale_profile(f['profile'])/'recovery/topology-1234/guard';old.mkdir(parents=True)
        backup=b'exact topology backup';(old.parent/'backup.tar').write_bytes(backup)
        shell_console=ClosingShellConsole(root/'closing-guest') if closing_shell else None
        kit=dict(schema=1,target='bm-scale-s500',ssh='127.0.0.1:2222',remote='/root/bm-rig-topology-1234',
            backupSha256=owned.digest(backup),originalHashes=shell_console.hashes if closing_shell else {n:'1'*64 for n in PACKAGES},candidateHashes={n:'2'*64 for n in PACKAGES})
        kit['switchSha256']=owned.digest(switch_script(kit['remote'],kit['backupSha256'],kit['originalHashes'],kit['candidateHashes']).encode())
        json_file(old.parent/'kit.json',kit)
        owner=owned.TopologyOwnedBoot.__new__(owned.TopologyOwnedBoot)
        owner.vm=mock.Mock(profile=f['profile'],out=out,report={});owner.loaded=copy.deepcopy(loaded)
        owner.source=owned.source_hashes();owner.controller=(os.getpid(),h.process_start(os.getpid()))
        owner.kit,owner.guard_directory=kit,old;owner.initial_boot=loaded['descriptor']['guestBootId']
        owner.current_boot,owner.state=RESTORED,'original-observed';owner.plan=topology('multi')
        owner.verify=mock.Mock(return_value=dict(verified=True)) # SSH/console are external I/O, never fixture contact.
        owner.steps=[];owner.checks=[];bodies=[];offset=0
        for phase,previous,boot,nonce in (('candidate',owner.initial_boot,NEW,'a'*64),('original',NEW,RESTORED,'c'*64)):
            mark=('BM_TOPOLOGY_OWNED:'+phase+':'+nonce+':'+previous+':'+kit['switchSha256']).encode()
            body=mark+b'\r\n'+SHUTDOWN+BANNER+b'root prompt\r\n';bodies.append(body)
            owner.steps.append(dict(phase=phase,previousBootId=previous,guestBootId=boot,nonce=nonce,receipt=mark,offset=offset,tailOffset=0,tail=b''))
            offset+=len(body)
        serial_path=h.scale_profile(f['profile'])/'work/console.log';serial_path.write_bytes(b''.join(bodies));owner.serial=serial_path
        record=serial_path.stat();owner.serial_identity=(record.st_dev,record.st_ino)
        owner.serial_fd=os.open(serial_path,os.O_RDONLY);owner._slice=mock.Mock(return_value=bodies[-1])
        try:
            owner._qualify(state,raw,[wire],recovery_proof=restored_proof(loaded['baseline'],state))
            owner.steps[-1]['qualification']['currentReader']='ReferenceState'
            owner.original_qualification=dict(state=state,forwarding=raw,statePath=sp['path'],wirePath=wp['path'])
            report=copy.deepcopy(f['report']);report.update(phase='rollback',managedActive=False,complete=False,
                toolHashes=source_pins(),workloadVerified=False)
            report['inputs'].update(before=sp,wireClients=wp,peerProfile=loaded['pin'])
            journal=root/'rollback/result.json';journal.parent.mkdir();save=lambda:json_file(journal,report)
            original_bytes=pathlib.Path(loaded['pin']['path']).read_bytes()
            with mock.patch.object(h,'source_pins',source_pins),mock.patch.object(h,'controller_alive',return_value=False),target_lock(f['profile']) as lease:
                owner.lease=lease
                descriptor=p.stage_rollback(f['profile'],loaded,report,save,mock.Mock(),journal,owned_topology=owner,lease=lease)
                h.validate_descriptor(descriptor,report['descriptor'],f['profile'],report['inputs']['profile'])
                private=pathlib.Path(descriptor['private']);dp=h.read_file(private/'descriptor.json')[1]
                ack=dict(armed=True,fired=False,complete=False,descriptor=dp,
                    controller=dict(pid=owner.controller[0],startTime=owner.controller[1]))
                json_file(private/'watchdog.json',ack);child=mock.Mock();child.poll.return_value=None
                owner.watchdog=mock.Mock()
                def stop(timeout):
                    closed=owned.topology_disarm(old,h.read_file(old.parent/'kit.json')[1],dict(pid=owner.controller[0],start=owner.controller[1]))
                    json_file(old/'watchdog.json',dict(complete=True,fired=False,**closed));return 0
                owner.watchdog.wait.side_effect=stop
                report['topologyHandoff']=owner.transfer_watchdog(types.SimpleNamespace(private=private,child=child),report['descriptor'])
                trial=h.Trial(f['profile'],descriptor,report,mock.Mock(),save)
                try:
                    trial.stop_active=mock.Mock(side_effect=lambda:report.update(activePeer=None))
                    def start(_):
                        peer=dict(pid=57,parent=123,start='125',argv=descriptor['peerArgv'],configSha256=f['original']['sha256'])
                        report['activePeer']=peer;trial.event(dict(state='owned-peer-identified',peer=peer))
                    trial.start=mock.Mock(side_effect=start);trial.restore()
                    trial.readiness=mock.Mock();trial.restore() # Actual exchange/retire are idempotent on the exact pair.
                    self_kernel=h.kernel_proof(state['snapshot'],state['snapshot'],state['inventory'],state['inventory'],require_recreated=False,allow_remap=False)
                    workload={label:dict(complete=True,state=json_file(journal.parent/(label+'-0-state.json'),state),kernelProof=self_kernel,
                        stickyProof=dict(activeChoices=1000,storedChoices=1000,allActiveClientsPersisted=True)) for label in ('before','original','original-after-flows')}
                    flowdir=journal.parent/'forwarding-original';flowdir.mkdir()
                    raw_pin=json_file(flowdir/'raw.json',raw);result_pin=json_file(flowdir/'result.json',dict(complete=True,rawSha256=raw_pin['sha256']))
                    workload.update(originalForwarding=dict(complete=True,raw=raw_pin,result=result_pin,flows=2000,mappingUnchanged=True),
                        originalWorkloadRestored=True,pending=False)
                    boot=journal.parent/'workload-1.stdout';boot.write_text(RESTORED+'\n')
                    report.update(workload=workload,workloadReads=[dict(label='original-after-flows-0-boot',exit=0,stdout=h.read_file(boot)[1])],
                        state='closed',complete=True,workloadVerified=True,sourceUnchanged=True,inputsUnchanged=True,
                        watchdogCleanup=dict(stopped=True,disarmed=True,exit=0),childCleanupBeforeUnlock=dict(stopped=True),
                        workloadChildCleanupBeforeUnlock=dict(stopped=True))
                    if shell_console is None:
                        closing_vm=mock.Mock(out=journal.parent)
                        def console(command,label):
                            body=b'BM_TOPOLOGY_ROLLBACK_BOOT:'+RESTORED.encode()+b'\r\nBM_123_topology-rollback-closing:0\r\n'
                            (journal.parent/(label+'.console')).write_bytes(body)
                            with serial_path.open('ab') as stream:stream.write(body)
                        closing_vm.console.side_effect=console
                    else:
                        closing_vm=shell_console;closing_vm.out=journal.parent;closing_vm.serial_log=serial_path
                    report['topologyCleanupBoundary']=p.topology_rollback_boundary(closing_vm,descriptor,f['profile'],lease)
                    pin=json_file(journal,report)
                    yield dict(f=f,loaded=loaded,owner=owner,descriptor=descriptor,report=report,pin=pin,save=save,trial=trial,
                        originalBytes=original_bytes,raw=raw,wirePin=wp,state=state,lease=lease,serialPath=serial_path,closingVM=closing_vm)
                finally:trial.close()
        finally:os.close(owner.serial_fd)


@unittest.skipIf(os.name=='nt','requires real POSIX flock and atomic owned-file exchange in the full gate')
class ClosingConsoleTransportTests(unittest.TestCase):
    def fresh_output(self,vm,name):
        vm.out=vm.root/name;vm.out.mkdir()
        vm.boot.write_text(RESTORED+'\n');vm.counter.unlink(missing_ok=True)
        return vm.out/'topology-rollback-closing-serial.bin'

    def assert_no_success_boot(self,vm):
        self.assertNotIn(b'BM_TOPOLOGY_ROLLBACK_BOOT:',vm.result.stdout)
        # The unchanged LabSession suffix prints the failed AND-list's status;
        # printf itself can finish successfully, so sh's final status is not it.
        self.assertIn(('BM_'+vm.stamp+'_topology-rollback-closing:1\n').encode(),vm.result.stdout)

    def test_bounded_lines_execute_identical_predicates_with_real_shell_and_current_boot(self):
        with tempfile.TemporaryDirectory() as d,topology_rollback_fixture(d,closing_shell=True) as x:
            vm=x['closingVM'];checks=vm.commands[0].split(' &&\n')
            expected=['test "$(cat /proc/sys/kernel/random/boot_id)" = '+RESTORED]
            for name,digest in vm.hashes.items():
                expected.extend(['test ! -L /etc/config/'+name,
                    'test "$(sha256sum /etc/config/'+name+' | cut -d\' \' -f1)" = '+digest])
            expected.extend([expected[0],
                'printf \'BM_TOPOLOGY_ROLLBACK_BOOT:%s\\n\' "$(cat /proc/sys/kernel/random/boot_id)"'])
            self.assertEqual(checks,expected);self.assertEqual(len(checks),15)
            # Measure actual LabSession send bytes, including its completion suffix.
            self.assertEqual(len(vm.wires[0].split(b'\n')),15)
            self.assertLess(max(map(len,vm.wires[0].split(b'\n'))),256)
            self.assertEqual(vm.accepted,vm.wires[0]);self.assertEqual(vm.result.returncode,0)
            self.assertEqual(vm.counter.read_text().strip(),'3')
            console=(vm.out/'topology-rollback-closing.console').read_bytes()
            import peer_profile as p
            p._topology_console_closure(console,RESTORED)
            pin=x['report']['topologyCleanupBoundary']['serial']
            original_offset=x['owner'].steps[1]['offset']
            self.assertGreater(original_offset,0)
            expected_serial=x['serialPath'].read_bytes()[original_offset:]
            self.assertTrue(expected_serial.startswith(x['owner'].steps[1]['receipt']+b'\r\n'))
            self.assertEqual(pathlib.Path(pin['path']).read_bytes(),expected_serial)
            self.assertEqual(x['owner'].state,'handoff-consumed')

    def test_old_single_line_truncates_before_completion_and_cannot_publish_serial_grant(self):
        import peer_profile as p
        with tempfile.TemporaryDirectory() as d,topology_rollback_fixture(d,closing_shell=True) as x:
            vm=x['closingVM'];serial_pin=self.fresh_output(vm,'old-line')
            vm.command_transform=lambda command:command.replace(' &&\n',' && ')
            with self.assertRaisesRegex(RuntimeError,'topology-rollback-closing console completed'):
                p.topology_rollback_boundary(vm,x['descriptor'],x['f']['profile'],x['lease'])
            self.assertGreater(len(vm.wires[-1]),1000)
            self.assertEqual(len(vm.accepted),510)
            self.assertEqual(vm.accepted,vm.wires[-1][:510])
            body=(vm.out/'topology-rollback-closing.console').read_bytes()
            self.assertNotIn(b'BM_TOPOLOGY_ROLLBACK_BOOT:',body)
            self.assertNotIn(b'BM_'+vm.stamp.encode()+b'_topology-rollback-closing:',body)
            self.assertFalse(serial_pin.exists())

    def test_each_hash_and_symlink_failure_stops_chain_without_serial_grant(self):
        import peer_profile as p
        with tempfile.TemporaryDirectory() as d,topology_rollback_fixture(d,closing_shell=True) as x:
            vm=x['closingVM']
            for name in PACKAGES:
                path=vm.config/name;original=path.read_bytes()
                for kind in ('hash','symlink'):
                    with self.subTest(config=name,fault=kind):
                        serial_pin=self.fresh_output(vm,kind+'-'+name)
                        if kind=='hash':path.write_bytes(original+b'changed\n')
                        else:
                            target=vm.root/('same-bytes-'+name);target.write_bytes(original)
                            path.unlink();path.symlink_to(target)
                            self.assertEqual(owned.digest(target.read_bytes()),vm.hashes[name])
                        try:
                            with self.assertRaisesRegex(RuntimeError,'topology-rollback-closing console completed'):
                                p.topology_rollback_boundary(vm,x['descriptor'],x['f']['profile'],x['lease'])
                            self.assert_no_success_boot(vm);self.assertFalse(serial_pin.exists())
                            self.assertIn(('_topology-rollback-closing:1\n').encode(),vm.result.stdout)
                        finally:
                            if path.is_symlink():path.unlink()
                            path.write_bytes(original)

    def test_first_and_final_boot_predicates_refuse_without_serial_grant(self):
        import peer_profile as p
        with tempfile.TemporaryDirectory() as d,topology_rollback_fixture(d,closing_shell=True) as x:
            vm=x['closingVM']
            for phase in ('first','final'):
                with self.subTest(phase=phase):
                    serial_pin=self.fresh_output(vm,'boot-'+phase)
                    vm.drift_after_first_boot=phase=='final'
                    if phase=='first':vm.boot.write_text(NEW+'\n')
                    with self.assertRaisesRegex(RuntimeError,'topology-rollback-closing console completed'):
                        p.topology_rollback_boundary(vm,x['descriptor'],x['f']['profile'],x['lease'])
                    self.assert_no_success_boot(vm);self.assertFalse(serial_pin.exists())
                    self.assertEqual(vm.counter.read_text().strip(),'1' if phase=='first' else '2')

    def test_unread_duplicate_foreign_and_failed_markers_cannot_publish_serial_grant(self):
        import peer_profile as p
        with tempfile.TemporaryDirectory() as d,topology_rollback_fixture(d,closing_shell=True) as x:
            vm=x['closingVM']
            boot_line=b'BM_TOPOLOGY_ROLLBACK_BOOT:'+RESTORED.encode()+b'\n'
            done=b'BM_'+vm.stamp.encode()+b'_topology-rollback-closing:0\n'
            faults={
                'missing-boot':(lambda body:body.replace(boot_line,b''),ValueError),
                'duplicate-boot':(lambda body:body.replace(boot_line,boot_line*2),ValueError),
                'foreign-boot':(lambda body:body.replace(boot_line,boot_line.replace(RESTORED.encode(),NEW.encode())),ValueError),
                'missing-completion':(lambda body:body.replace(done,b''),RuntimeError),
                'duplicate-completion':(lambda body:body.replace(done,done*2),ValueError),
                'failed-completion':(lambda body:body.replace(done,done.replace(b':0\n',b':1\n')),RuntimeError),
            }
            for name,(transform,error) in faults.items():
                with self.subTest(fault=name):
                    serial_pin=self.fresh_output(vm,name);vm.output_transform=transform
                    with self.assertRaises(error):
                        p.topology_rollback_boundary(vm,x['descriptor'],x['f']['profile'],x['lease'])
                    self.assertEqual(vm.result.returncode,0) # Only the explicit transport corruption is under test.
                    self.assertFalse(serial_pin.exists())


@unittest.skipIf(os.name=='nt','requires real POSIX flock and atomic owned-file exchange in the full gate')
class TopologyRollbackClosureTests(unittest.TestCase):
    def test_closing_fence_refuses_late_reboot_serial_change_unknown_token_and_unread_console(self):
        import peer_profile as p
        with tempfile.TemporaryDirectory() as d,topology_rollback_fixture(d) as x:
            path=x['serialPath'];original=path.read_bytes();vm=mock.Mock(out=pathlib.Path(x['pin']['path']).parent)
            for fault in ('late-boot','truncation','unknown-token','replacement','unread-console','foreign-console-boot'):
                moved=None
                if fault=='late-boot':path.write_bytes(original+SHUTDOWN+BANNER)
                elif fault=='truncation':path.write_bytes(original[:20])
                elif fault=='unknown-token':path.write_bytes(original+b'BM_TOPOLOGY_OWNED:foreign\r\n')
                elif fault=='replacement':
                    moved=path.with_name('retained-original-console.log');path.rename(moved);path.write_bytes(original)
                def console(command,label):
                    if fault=='unread-console':raise ValueError('console unread')
                    (vm.out/(label+'.console')).write_bytes(b'BM_TOPOLOGY_ROLLBACK_BOOT:'+NEW.encode()+b'\r\nBM_123_topology-rollback-closing:0\r\n')
                vm.console.side_effect=console
                try:
                    with self.subTest(fault=fault),self.assertRaises(ValueError):
                        p.topology_rollback_boundary(vm,x['descriptor'],x['f']['profile'],x['lease'])
                finally:
                    if moved is not None:path.unlink();moved.rename(path)
                    path.write_bytes(original)

    def test_actual_minted_bridge_restores_original_inode_and_closes_real_500_1000_proof(self):
        import host_peer as h
        import peer_profile as p
        with tempfile.TemporaryDirectory() as d,topology_rollback_fixture(d) as x:
            witness=p.restored_rollback_witness(x['pin']['path'],x['pin']['sha256'],x['f']['profile'])
            self.assertEqual(witness['guestBootId'],RESTORED);self.assertEqual(witness['strictProof']['kernelProof']['movedClients'],[])
            self.assertEqual(pathlib.Path(x['loaded']['pin']['path']).read_bytes(),x['originalBytes'])
            self.assertTrue(h.same_object(h.file_record(x['f']['original']['path']),x['f']['original']))
            self.assertEqual(x['owner'].state,'handoff-consumed');self.assertEqual(x['trial'].stop_active.call_count,1)
            self.assertIn(x['report']['topologyHandoff']['oldWatchdogPin'],witness['rawPins'])
            # Closure parsing is historical evidence; it never grants a runtime owner.
            with self.assertRaisesRegex(ValueError,'consumed'):owned.TopologyOwnedBoot.verify(x['owner'],'replayed')

    def test_real_closure_refuses_recovery_only_failed_transfer_and_changed_final_oracle(self):
        import host_peer as h
        import peer_profile as p
        with tempfile.TemporaryDirectory() as d,topology_rollback_fixture(d) as x:
            original=copy.deepcopy(x['report'])
            for fault in ('recoveryOnly','topologyTransferFailed','workloadVerified','old-receipt','closing-boot','final-source'):
                report=copy.deepcopy(original)
                if fault in ('recoveryOnly','topologyTransferFailed'):report[fault]=True
                elif fault=='workloadVerified':report[fault]=False
                elif fault=='old-receipt':report['topologyHandoff']['oldWatchdog']['transfer']['sha256']='0'*64
                elif fault=='closing-boot':report['topologyCleanupBoundary']['guestBootId']=NEW
                else:
                    raw=copy.deepcopy(x['raw']);raw['observed'][0]['source'][0]='10.99.0.1'
                    flow=report['workload']['originalForwarding'];h.save_report(flow['raw']['path'],raw);flow['raw']=h.read_file(flow['raw']['path'])[1]
                    h.save_report(flow['result']['path'],dict(complete=True,rawSha256=flow['raw']['sha256']));flow['result']=h.read_file(flow['result']['path'])[1]
                h.save_report(x['pin']['path'],report);pin=h.read_file(x['pin']['path'])[1]
                with self.subTest(fault=fault),self.assertRaises(ValueError):p.restored_rollback_witness(pin['path'],pin['sha256'],x['f']['profile'])


@contextlib.contextmanager
def original_peer_fixture(test):
    """Physical file/FD pins and real full kernel/ACK/flow oracles; external reads mocked."""
    import host_peer as h
    import peer_profile
    from types import SimpleNamespace
    with tempfile.TemporaryDirectory() as temp,contextlib.ExitStack() as stack:
        root=pathlib.Path(temp).resolve();work=root/'work';work.mkdir();out=root/'out';out.mkdir()
        config=work/'accel-ppp.conf';config.write_bytes(b'original fixture config\n')
        module=work/'accel-ppp/build'/h.MODULE;module.parent.mkdir(parents=True);module.write_bytes(b'original fixture module\n')
        serial_path=work/'console.log';serial_path.write_bytes(b'old console\n')
        guard_directory=root/'guard';guard_directory.mkdir()
        generation=recovery_fixture();generation['controls']['console.log'].update(
            path=str(serial_path),device=serial_path.stat().st_dev,inode=serial_path.stat().st_ino)
        (guard_directory/'watchdog.json').write_text(json.dumps(dict(armed=True,fired=False,complete=False,recoveryIdentity=generation)))
        state=full_reference();state['snapshot']['boot']=OLD+'\n'
        # The shared kernel fixture includes the gateway; real ACK clients may not.
        client=state['inventory']['assignments'][0]
        rule=f"{client['pref']}: from {client['ip']} lookup {client['table']}"
        assert client['ip']=='10.10.0.1' and state['snapshot']['rules'].splitlines().count(rule)==1
        assert all(row['ip']!='10.10.4.1' for row in state['inventory']['assignments'])
        client['ip']='10.10.4.1'
        state['snapshot']['rules']=state['snapshot']['rules'].replace(rule,f"{client['pref']}: from {client['ip']} lookup {client['table']}")
        current=copy.deepcopy(state);boot=[OLD];phase=['original'];peer={'pid':123,'start':456}
        packages={name:(name+' original\n').encode() for name in PACKAGES}
        candidate={name:(name+' candidate\n').encode() for name in PACKAGES}
        kit=dict(remote='/root/bm-rig-topology-1234',switchSha256=SHA,recoveryIdentity=copy.deepcopy(generation),
            originalHashes={name:owned.digest(body) for name,body in packages.items()},
            candidateHashes={name:owned.digest(body) for name,body in candidate.items()})
        vm=SimpleNamespace(root=root,out=out,profile=dict(name='bm-scale-s500',rigRoot=str(root)),report={},
            save=mock.Mock(),console=mock.Mock(),ownership=mock.Mock(),serial=work/'console-control.sock')
        def read(label,command):
            if command=='cat /proc/sys/kernel/random/boot_id':return (boot[0]+'\n').encode()
            for name in PACKAGES:
                if command=='test ! -L /etc/config/'+name+' && cat /etc/config/'+name:
                    return (packages if phase[0]=='original' else candidate)[name]
            raise AssertionError('unexpected guest read '+command)
        vm.read=mock.Mock(side_effect=read)
        def identity(full=True):
            return dict(peer,configSha256=owned.digest(config.read_bytes()),cliSha256=SHA,exeSha256=SHA,
                config=dict(device=config.stat().st_dev,inode=config.stat().st_ino))
        def maps(path):
            row=module.stat()
            return '00001000-00002000 r-xp 00000000 %02x:%02x %s %s\n'%(os.major(row.st_dev),os.minor(row.st_dev),row.st_ino,module)
        source={'fixture':SHA};inputs=[True];leases=[]
        stack.enter_context(mock.patch.object(owned,'source_hashes',side_effect=lambda:copy.deepcopy(source)))
        stack.enter_context(mock.patch.object(owned.TopologyOwnedBoot,'_controller',return_value=(123,456)))
        stack.enter_context(mock.patch.object(owned,'verify_target_lock',side_effect=lambda p,l:leases.append((p,l))))
        stack.enter_context(mock.patch.object(owned,'recovery_identity',side_effect=lambda _:copy.deepcopy(generation)))
        stack.enter_context(mock.patch.object(h,'scale_profile',return_value=root))
        stack.enter_context(mock.patch.object(h,'peer_capture',return_value=SimpleNamespace(identity=identity)))
        stack.enter_context(mock.patch.object(h,'read_text',side_effect=maps))
        stack.enter_context(mock.patch.object(peer_profile,'ORIGINAL_CONFIG',owned.digest(config.read_bytes())))
        stack.enter_context(mock.patch.object(peer_profile,'ORIGINAL_MODULE',owned.digest(module.read_bytes())))
        # Platform-specific FD primitives are mandatory in these POSIX tests.
        wire=dict(complete=True,ssh='127.0.0.1:2222',requested=1000,acknowledged=1000,
            lan='10.10.0.1/21',guestBootId=OLD,clients=[dict(row,state='bound',offer=row['ip'],xid=i,
                leaseSeconds=3600,serverMac='52:54:00:42:19:01') for i,row in enumerate(state['inventory']['assignments'])])
        wp=out/'wire.json';wp.write_text(json.dumps(wire));wire_pin=dict(path=str(wp),sha256=owned.digest(wp.read_bytes()))
        capture=dict(case='DHCP-before-boot',complete=True,guestBootId=OLD,wireReport=copy.deepcopy(wire),input=wire_pin,
            leaseText='\n'.join('2000 '+row['mac']+' '+row['ip']+' bmr *' for row in wire['clients']),serverTime=1000,
            configUnchanged=True,bootUnchanged=True,inputUnchanged=True,sourceUnchanged=True,namespaceRestored=True)
        cp=out/'capture.json';cp.write_text(json.dumps(capture))
        flow=full_forwarding(state,wire_pin);fp=out/'forward.json';fp.write_text(json.dumps(flow))
        sticky=dict(schema=1,sticky={r['mac']:r['wan'] for r in state['inventory']['assignments']},
            assignedAt={r['mac']:123 for r in state['inventory']['assignments']},held={})
        reference=owned.ReferenceState.__new__(owned.ReferenceState)
        reference.vm,reference.wan,reference.lan=vm,500,1000
        reference.read=mock.Mock(side_effect=lambda _:copy.deepcopy(current))
        base=owned.OriginalPeerIdentityGuard(vm,41)
        def make():
            return owned.OriginalPeerMeasurementOwner(vm,base,41,kit,topology('multi'),mock.Mock(poll=lambda:None),
                guard_directory,lambda:inputs[0],reference=reference,baseline=state,sticky=sticky,
                wire_path=wp,capture_path=cp,forward_path=fp)
        yield SimpleNamespace(root=root,vm=vm,base=base,make=make,state=state,current=current,wire=wire,capture=capture,flow=flow,
            wire_path=wp,capture_path=cp,forward_path=fp,sticky=sticky,config=config,module=module,serial=serial_path,
            generation=generation,peer=peer,source=source,inputs=inputs,boot=boot,phase=phase,leases=leases,guard=guard_directory)


@unittest.skipUnless(os.name=='posix','original owner requires actual POSIX no-follow FD/serial and module device proof')
class OriginalPeerOwnerTests(unittest.TestCase):
    def test_fresh_original_constructor_uses_real_full_kernel_ack_sticky_and_2000_flow_oracles(self):
        with original_peer_fixture(self) as f:
            owner=f.make();self.addCleanup(owner.close)
            self.assertEqual(owner.state,'old');self.assertEqual(owner.initial_boot,OLD)
            self.assertEqual(owner.original_proof['forwarding']['flows'],2000)
            self.assertEqual(owner.original_proof['kernel']['wanCount'],500)
            self.assertEqual(owner.original_proof['kernel']['lanCount'],1000)
            self.assertTrue(owner.original_proof['currentAck']);self.assertTrue(owner.original_proof['sticky'])
            self.assertFalse(owner.report()['managedActivation']);self.assertFalse(hasattr(owner,'loaded'))
            self.assertTrue(all(lease==41 for _,lease in f.leases))
            owner.verify('closing',require_qualified=False)

    def test_current_original_kernel_mapping_sticky_ack_and_flow_refusals_reach_real_oracles(self):
        faults=('kernel','mapping','sticky','held','expired','missing-ack','source','token','protocol','duplicate','flow-ack','capture')
        for fault in faults:
            with self.subTest(fault=fault),original_peer_fixture(self) as f:
                baseline=f.make();baseline.close()  # Prove a valid full baseline first.
                if fault=='kernel':f.current['snapshot']['rules']='unread'
                elif fault=='mapping':f.current['inventory']['assignments'][-1]['wan']='foreign'
                elif fault=='sticky':f.sticky['sticky'].pop(next(iter(f.sticky['sticky'])))
                elif fault=='held':f.sticky['held'][next(iter(f.sticky['sticky']))]=1
                elif fault=='expired':f.capture['leaseText']=''
                elif fault=='missing-ack':f.wire['clients'].pop();f.capture['wireReport']=copy.deepcopy(f.wire)
                elif fault=='source':f.flow['observed'][-1]['source'][0]='192.0.2.1'
                elif fault=='token':f.flow['observed'][-1]['token']='00'*25
                elif fault=='protocol':f.flow['observed'][-1]['protocol']='icmp'
                elif fault=='duplicate':f.flow['observed'][-1]=copy.deepcopy(f.flow['observed'][0])
                elif fault=='flow-ack':f.flow['dhcpEvidence']['sha256']='0'*64
                else:f.capture['bootUnchanged']=False
                f.wire_path.write_text(json.dumps(f.wire));wire_pin=dict(path=str(f.wire_path),sha256=owned.digest(f.wire_path.read_bytes()))
                f.capture['input']=wire_pin
                if fault!='flow-ack':f.flow['dhcpEvidence']=wire_pin
                f.capture_path.write_text(json.dumps(f.capture));f.forward_path.write_text(json.dumps(f.flow))
                with self.assertRaises((ValueError,KeyError)):f.make()
                self.assertFalse(f.vm.console.called)

    def test_same_byte_original_config_module_replacement_and_process_generation_are_not_adopted(self):
        for fault in ('config','module','pid','start','qemu','source'):
            with self.subTest(fault=fault),original_peer_fixture(self) as f:
                f.base.verify('positive')
                if fault in ('config','module'):
                    path=getattr(f,fault);body=path.read_bytes();path.rename(path.with_suffix('.old'));path.write_bytes(body)
                elif fault in ('pid','start'):f.peer[fault]+=1
                elif fault=='qemu':f.generation['vmIdentity']['startTime']+=1
                else:f.source['fixture']='0'*64
                with self.assertRaisesRegex(ValueError,'changed'):f.base.verify('negative')

    def transition(self,owner,f):
        stream=mock.MagicMock();receipt_body=receipt()
        f.vm.receive=mock.Mock(side_effect=[b'root@bm-scale-s500:~# ',b'\n'+receipt_body+b'\n'])
        with mock.patch.object(owned.secrets,'token_hex',return_value=NONCE),mock.patch.object(owned.socket,'socket',return_value=stream):
            owner.trigger('candidate')
        self.assertEqual(owner.state,'candidate-triggered')
        with f.serial.open('ab') as output:output.write(serial())
        f.boot[0]=NEW;f.phase[0]='candidate'
        owner.observe(NEW)
        self.assertEqual(owner.state,'candidate-observed')
        self.assertIn(NONCE.encode(),stream.__enter__.return_value.sendall.call_args_list[-1].args[0])

    def candidate(self,owner,f):
        state,flow,dhcp=OwnedBootStateTests.workload(self)
        reader=owned.TopologyState.__new__(owned.TopologyState);reader.vm,reader.plan=f.vm,owner.plan
        names=[lan['name'] for lan in owner.plan['lans'] if lan['dhcpClients']]
        reader.proofs=dict(zip(names,dhcp));paths={}
        for name,proof in reader.proofs.items():
            paths[name]=f.root/(name+'.json');paths[name].write_text(json.dumps(proof))
        reader.read=mock.Mock(side_effect=[copy.deepcopy(state),copy.deepcopy(state)])
        return reader,paths,state,flow

    flow=OwnedBootStateTests.flow

    def test_original_owner_advances_only_after_exact_issued_token_console_ssh_and_phase_config(self):
        with original_peer_fixture(self) as f:
            owner=f.make();self.addCleanup(owner.close)
            with self.assertRaises((ValueError,IndexError)):owner.observe(NEW)
            self.transition(owner,f)
            reader,paths,state,flow=self.candidate(owner,f)
            result=owner.qualify_current(reader,lambda _:flow,paths)
            self.assertEqual(result['state'],state);self.assertEqual(owner.state,'candidate-qualified')
            self.assertEqual(owner.steps[-1]['qualification']['flows'],2000)
            owner.measurement_guard(f.vm,41).verify('current')
            self.assertEqual(owner.base.expected['peer']['pid'],123)
            self.assertFalse(owner.report()['managedActivation'])

    def test_issued_transition_rejects_wrong_receipt_extra_boot_and_unexplained_guest_boot(self):
        for fault in ('receipt','extra','guest'):
            with self.subTest(fault=fault),original_peer_fixture(self) as f:
                owner=f.make();self.addCleanup(owner.close);self.transition(owner,f)
                if fault=='guest':f.boot[0]=RESTORED
                else:
                    body=f.serial.read_bytes()
                    f.serial.write_bytes(body.replace(NONCE.encode(),b'c'*64) if fault=='receipt' else body+BANNER)
                with self.assertRaises(ValueError):owner.verify('negative',require_qualified=False)
                self.assertEqual(owner.current_boot,NEW)

    def test_candidate_partial_kernel_ack_and_forwarding_fail_before_measurement_guard(self):
        for fault in ('kernel','count','ack','timestamp-boot','source','duplicate','changed-after'):
            with self.subTest(fault=fault),original_peer_fixture(self) as f:
                owner=f.make();self.addCleanup(owner.close);self.transition(owner,f)
                reader,paths,state,flow=self.candidate(owner,f)
                if fault=='kernel':state['kernel']['complete']=False
                elif fault=='count':state['clients'].pop()
                elif fault=='ack':next(iter(reader.proofs.values()))['acknowledged']=499
                elif fault=='timestamp-boot':next(iter(reader.proofs.values()))['guestBootId']=OLD
                elif fault=='source':flow['observed'][-1]['source'][0]='192.0.2.1'
                elif fault=='duplicate':flow['observed'][-1]=copy.deepcopy(flow['observed'][0])
                if fault=='changed-after':
                    changed=copy.deepcopy(state);changed['clients'][-1]['wan']='foreign'
                    reader.read.side_effect=[copy.deepcopy(state),changed]
                else:reader.read.side_effect=[copy.deepcopy(state),copy.deepcopy(state)]
                for name,proof in reader.proofs.items():paths[name].write_text(json.dumps(proof))
                with self.assertRaises(ValueError):owner.qualify_current(reader,lambda _:flow,paths)
                self.assertEqual(owner.state,'candidate-observed')
                with self.assertRaisesRegex(ValueError,'qualified'):owner.measurement_guard(f.vm,41)

    def test_scope_evidence_source_inputs_watchdog_console_and_generation_drift_prevents_trigger(self):
        for fault in ('evidence','inputs','source','watchdog','generation','serial'):
            with self.subTest(fault=fault),original_peer_fixture(self) as f:
                owner=f.make();self.addCleanup(owner.close)
                if fault=='evidence':f.capture_path.write_text('{}')
                elif fault=='inputs':f.inputs[0]=False
                elif fault=='source':f.source['fixture']='0'*64
                elif fault=='watchdog':(f.guard/'watchdog.json').write_text('{}')
                elif fault=='generation':f.generation['vmIdentity']['pid']+=1
                else:f.serial.rename(f.root/'old-console');f.serial.write_bytes(b'old console\n')
                with mock.patch.object(owned.socket,'socket') as stream,self.assertRaises(ValueError):owner.trigger('candidate')
                stream.assert_not_called();self.assertEqual(owner.state,'old')

    def test_measurement_owner_cannot_replay_lease_profile_unqualified_closed_or_managed_handoff(self):
        with original_peer_fixture(self) as f:
            owner=f.make();self.addCleanup(owner.close)
            with self.assertRaisesRegex(ValueError,'qualified'):owner.measurement_guard(f.vm,41)
            self.transition(owner,f);reader,paths,state,flow=self.candidate(owner,f)
            owner.qualify_current(reader,lambda _:flow,paths)
            owner.measurement_guard(f.vm,41)
            with self.assertRaisesRegex(ValueError,'lease'):owner.measurement_guard(f.vm,42)
            with self.assertRaisesRegex(ValueError,'profile'):owner.measurement_guard(types.SimpleNamespace(profile={}),41)
            with self.assertRaisesRegex(ValueError,'same qualified'):owner.rollback_inputs(f.vm.profile,{},41)
            owner.close()
            with self.assertRaisesRegex(ValueError,'qualified'):owner.measurement_guard(f.vm,41)


if __name__=='__main__':unittest.main()
