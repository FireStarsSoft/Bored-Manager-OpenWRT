import copy
import json
import pathlib
import runpy
import tempfile
import unittest
from unittest.mock import patch

import boundary_transport as bt
import transition_readiness as tr
from scale_state import PendingWorkload
from support_boundary import fixture
from test_network_window import workload
from test_transition_readiness import Clock, FakePeer, FakeReader, VM

PROOF=runpy.run_path(str(pathlib.Path(__file__).with_name('support-boundary-window.py')))['restored_firewall_proof']


def nft_fixture(extra=False):
    # Public synthetic ruleset with the ten fw4 shapes observed during removal.
    # Private raw snapshots are replayed separately, without rewriting them.
    groups=[
        ('input',['iifname "{dev}" jump input_bmwanpool comment "!fw4: Handle bmwanpool IPv4/IPv6 input traffic"']),
        ('forward',['iifname "{dev}" jump forward_bmwanpool comment "!fw4: Handle bmwanpool IPv4/IPv6 forward traffic"']),
        ('output',['oifname "{dev}" jump output_bmwanpool comment "!fw4: Handle bmwanpool IPv4/IPv6 output traffic"']),
        ('accept_to_bmwanpool',[
            'meta nfproto ipv4 oifname "{dev}" ct state invalid counter drop comment "!fw4: Prevent NAT leakage"',
            'oifname "{dev}" counter accept comment "!fw4: accept bmwanpool IPv4/IPv6 traffic"']),
        ('reject_from_bmwanpool',['iifname "{dev}" counter jump handle_reject comment "!fw4: reject bmwanpool IPv4/IPv6 traffic"']),
        ('reject_to_bmwanpool',['oifname "{dev}" counter jump handle_reject comment "!fw4: reject bmwanpool IPv4/IPv6 traffic"']),
        ('srcnat',['oifname "{dev}" jump srcnat_bmwanpool comment "!fw4: Handle bmwanpool IPv4/IPv6 srcnat traffic"']),
        ('mangle_postrouting',['oifname "{dev}" tcp flags & (fin | syn | rst) == syn tcp option maxseg size set rt mtu comment "!fw4: Zone bmwanpool IPv4/IPv6 egress MTU fixing"']),
        ('mangle_forward',['iifname "{dev}" tcp flags & (fin | syn | rst) == syn tcp option maxseg size set rt mtu comment "!fw4: Zone bmwanpool IPv4/IPv6 ingress MTU fixing"']),
    ]
    rows=['table inet fw4 {','\tchain foreign {','\t\tiifname "eth1" counter accept','\t}']
    for name,rules in groups:
        rows.append('\tchain '+name+' {')
        for dev in ['pppoe-r5*']+(['pppoe-rxb*'] if extra else []):
            rows.extend('\t\t'+rule.format(dev=dev) for rule in rules)
        rows.append('\t}')
    return '\n'.join(rows+['}'])+'\n'


def state(extra=False):
    snapshot,inventory=workload()
    snapshot.update(nft=nft_fixture(extra),boot='same-boot',packages='same-packages',config='formatting')
    return dict(snapshot=snapshot,inventory=inventory,configSemantics='same-semantics',
        infos=dict(agent=dict(interfaces=dict(complete=True,auditing=None))))


class BoundaryFirewallTests(unittest.TestCase):
    def test_exact_original_passes_and_ten_fixture_rules_are_pending(self):
        before,current=nft_fixture(),nft_fixture(True)
        self.assertEqual(len(current.splitlines())-len(before.splitlines()),10)
        self.assertIsNone(tr.restored_boundary_nft(before,before))
        with self.assertRaises(tr.PendingBoundaryFirewall):tr.restored_boundary_nft(before,current)

    def test_loss_order_duplicate_unknown_and_mutated_rules_fail(self):
        before,current=nft_fixture(),nft_fixture(True)
        lines=current.splitlines(keepends=True)
        added=next(line for line in lines if 'pppoe-rxb*' in line)
        reference=next(line for line in lines if 'pppoe-r5*' in line)
        cases=[current.replace(reference,'',1),current.replace(added,'',1),current.replace(added,added+added,1),
            current.replace('pppoe-rxb*','pppoe-other*'),current.replace('iifname "eth1" counter accept','iifname "eth1" counter drop'),
            current.replace(added,added.replace('jump input_bmwanpool','accept'),1),
            current.replace(reference+added,added+reference,1),current+'# extra\n',current.replace('chain input','chain wrong',1)]
        for candidate in cases:
            with self.subTest(candidate=candidate),self.assertRaises(ValueError) as error:
                tr.restored_boundary_nft(before,candidate)
            self.assertNotIsInstance(error.exception,PendingWorkload)

    def test_structural_mapping_kernel_and_other_state_changes_precede_pending_nft(self):
        before=state();current=state(True)
        with self.assertRaises(tr.PendingBoundaryFirewall):PROOF(before,current,'same-semantics')
        changes=[lambda v:v.update(configSemantics='changed'),
            lambda v:v['snapshot'].update(boot='changed'),
            lambda v:v['snapshot'].update(rules=v['snapshot']['rules'].replace('32766: from all lookup main','')),
            lambda v:v['inventory']['assignments'][0].update(mac='02:42:39:ff:ff:ff'),
            lambda v:v['inventory']['assignments'][0].update(wan='r5102',table=10102,wanIp=v['inventory']['sessions'][1]['ip']),
            lambda v:v['inventory']['sessions'].append(dict(v['inventory']['sessions'][0]))]
        for change in changes:
            candidate=copy.deepcopy(current);change(candidate)
            with self.subTest(change=change),self.assertRaises(ValueError) as error:PROOF(before,candidate,'same-semantics')
            self.assertNotIsInstance(error.exception,PendingWorkload)

    def test_pending_wait_uses_one_deadline_and_accepts_exact_baseline_only(self):
        with tempfile.TemporaryDirectory() as directory:
            clock=Clock();vm=VM(pathlib.Path(directory))
            with patch.object(tr,'PeerSessionCapture',FakePeer),patch.object(tr,'ReadCommands',FakeReader), \
                    patch.object(tr.time,'monotonic',clock.monotonic),patch.object(tr.time,'sleep',clock.sleep):
                waiter=tr.TransitionReadiness(vm,'restore')
                values=iter([state(True),state()])
                got=waiter.wait(lambda *args:next(values),lambda v:PROOF(state(),v,'same-semantics'),peer=False)
                self.assertEqual(got,state());self.assertEqual(clock.sleeps,[5]);self.assertEqual(waiter.reader.deadline,180)
                self.assertIn('ten retiring fixture',waiter.report['observations'][0]['pendingStatus'])
                self.assertEqual(len(waiter.report['observations']),2);waiter.close()

    def test_persistent_fixture_times_out_without_extending_budget(self):
        with tempfile.TemporaryDirectory() as directory:
            clock=Clock();vm=VM(pathlib.Path(directory))
            with patch.object(tr,'PeerSessionCapture',FakePeer),patch.object(tr,'ReadCommands',FakeReader), \
                    patch.object(tr.time,'monotonic',clock.monotonic),patch.object(tr.time,'sleep',clock.sleep):
                waiter=tr.TransitionReadiness(vm,'restore')
                with self.assertRaises(TimeoutError):
                    waiter.wait(lambda *args:state(True),lambda v:PROOF(state(),v,'same-semantics'),peer=False)
                self.assertEqual(clock.now,180);self.assertEqual(waiter.reader.deadline,180)
                self.assertFalse(waiter.report['ready']);waiter.close()


def failed_legacy():
    pool,binding=fixture('direct')
    return dict(case='support-boundary',target='bm-scale-s500',ssh='127.0.0.1:2222',finishedAt='closed',
        complete=False,boundaryProved=True,inputsUnchanged=True,staticClientRestored=False,
        hostRecoveryError='boundary namespace cleanup was incomplete',staticForwarding=dict(complete=True),
        carrierMode='direct',fixture=dict(pool=pool,binding=binding))


class BoundaryClientCleanupTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=pathlib.Path(self.temp.name)
        self.item=bt.StaticClient(self.root,self.root/'static-client.json')
        self.item.directory.mkdir();self.marker=self.item.directory/(self.item.identity['namespace']+'.json')
        self.marker.write_text(json.dumps(dict(identity=self.item.identity,state='ready')))
        self.item.created=True;self.item.attempted=True;self.item.indices=dict(host=42,client=43)
        self.item.report.update(state='ready',indices=dict(self.item.indices));self.item.save()
    def tearDown(self):self.temp.cleanup()

    def test_deleting_is_persisted_before_delete_and_wait_uses_pinned_index(self):
        events=[]
        def delete(argv):
            if argv[2]=='delete':
                self.assertEqual(json.loads(self.item.journal.read_text())['state'],'deleting');events.append('delete')
            return b''
        def removed(*args):
            self.assertEqual(args,('bmr-s5c1001','bmr-s5v1001',42));events.append('wait')
            self.assertTrue(self.marker.exists())
        with patch.object(bt,'ensure_client',return_value=self.item.identity), \
                patch.object(bt,'link',side_effect=[dict(ifindex=42),dict(ifindex=43)]), \
                patch.object(bt,'run',side_effect=delete),patch.object(bt,'wait_removed',side_effect=removed):
            self.item.restore()
        self.assertEqual(events,['delete','wait']);self.assertFalse(self.marker.exists())
        self.assertEqual(json.loads(self.item.journal.read_text()),dict(schema=1,identity=self.item.identity,
            state='restored',indices=dict(host=42,client=43)))

    def test_changed_identity_or_process_fails_before_deletion(self):
        for indices,pids in [([44,43],b''),([42,44],b''),([42,43],b'123\n')]:
            with patch.object(bt,'ensure_client',return_value=self.item.identity), \
                    patch.object(bt,'link',side_effect=[dict(ifindex=index) for index in indices]), \
                    patch.object(bt,'run',return_value=pids) as command,patch.object(bt,'wait_removed') as wait:
                with self.assertRaises(ValueError):self.item.restore()
                self.assertFalse(any('delete' in call.args[0] for call in command.call_args_list));wait.assert_not_called()
            self.assertEqual(json.loads(self.item.journal.read_text())['state'],'ready');self.assertTrue(self.marker.exists())

    def test_wait_failure_keeps_journal_and_marker_and_absent_resume_does_not_delete(self):
        with patch.object(bt,'ensure_client',return_value=self.item.identity), \
                patch.object(bt,'link',side_effect=[dict(ifindex=42),dict(ifindex=43)]), \
                patch.object(bt,'run',return_value=b''),patch.object(bt,'wait_removed',side_effect=ValueError('bounded wait')):
            with self.assertRaisesRegex(ValueError,'bounded wait'):self.item.restore()
        self.assertEqual(json.loads(self.item.journal.read_text())['state'],'deleting');self.assertTrue(self.marker.exists())
        resumed=bt.StaticClient.from_journal(self.root,self.item.journal)
        with patch.object(bt.os.path,'lexists',return_value=False),patch.object(bt,'wait_removed') as wait,patch.object(bt,'run') as command:
            resumed.restore();command.assert_not_called();wait.assert_called_once_with('bmr-s5c1001','bmr-s5v1001',42)
        self.assertFalse(self.marker.exists());self.assertEqual(resumed.report['state'],'restored')

    def test_bad_or_incomplete_journal_is_not_adopted(self):
        original=copy.deepcopy(self.item.report)
        for candidate in [dict(original,state='creating'),dict(original,indices=dict(host=True,client=43)),
                          dict(original,identity={**original['identity'],'veth':'other'}),dict(original,extra=True)]:
            self.item.journal.write_text(json.dumps(candidate))
            with self.assertRaises(ValueError):bt.StaticClient.from_journal(self.root,self.item.journal)

    def test_legacy_only_retires_exact_marker_after_two_fresh_absence_checks(self):
        raw=self.marker.read_bytes()
        with patch.object(bt.os.path,'lexists',return_value=False) as namespace,patch.object(bt,'link',return_value=None) as veth, \
                patch.object(bt,'run') as command:
            got=bt.retire_absent_legacy_marker(self.root,failed_legacy());command.assert_not_called()
        self.assertEqual(namespace.call_count,2);self.assertEqual(veth.call_count,2);self.assertFalse(self.marker.exists())
        self.assertTrue(got['markerRetired']);self.assertEqual(got['markerSha256'],bt.hashlib.sha256(raw).hexdigest())

    def test_legacy_live_objects_read_failure_wrong_report_or_marker_remain(self):
        cases=[(True,None),(False,dict(ifindex=42))]
        for named,current in cases:
            with patch.object(bt.os.path,'lexists',return_value=named),patch.object(bt,'link',return_value=current):
                with self.assertRaises(ValueError):bt.retire_absent_legacy_marker(self.root,failed_legacy())
            self.assertTrue(self.marker.exists())
        with patch.object(bt.os.path,'lexists',return_value=False),patch.object(bt,'link',side_effect=RuntimeError('unread')):
            with self.assertRaises(RuntimeError):bt.retire_absent_legacy_marker(self.root,failed_legacy())
        for failed in [dict(failed_legacy(),complete=True),dict(failed_legacy(),inputsUnchanged=False),
                       dict(failed_legacy(),staticClientOwnership={}),dict(failed_legacy(),ssh='other')]:
            with self.assertRaises(ValueError):bt.retire_absent_legacy_marker(self.root,failed)
        self.marker.write_text(json.dumps(dict(identity={**self.item.identity,'ip':'10.10.7.249'},state='ready')))
        with self.assertRaises(ValueError):bt.retire_absent_legacy_marker(self.root,failed_legacy())
        self.assertTrue(self.marker.exists())

    def test_legacy_second_absence_check_cannot_accept_reappeared_object(self):
        with patch.object(bt.os.path,'lexists',return_value=False),patch.object(bt,'link',side_effect=[None,dict(ifindex=42)]):
            with self.assertRaises(ValueError):bt.retire_absent_legacy_marker(self.root,failed_legacy())
        self.assertTrue(self.marker.exists())


if __name__=='__main__':unittest.main()
