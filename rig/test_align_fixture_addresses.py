"""Address-only lifecycle and real primitive tests; no VM or live fixture access."""
import copy
import inspect
import ipaddress
import json
import os
import pathlib
import hashlib
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import align_fixture_addresses as align
import transport_clients as original
from test_transport_retirement import ModelIO, native_rows


class AddressModel(ModelIO):
    """Independent collision oracle; it never invokes a namespace creator."""
    def __init__(self):
        super().__init__()
        self.old_rows = [dict(mac=v['mac'], ip=v['ip']) for v in self.identities.values()]
        self.fresh = copy.deepcopy(self.old_rows)
        indices = [998, 999, 1000]
        old = [self.fresh[i-1]['ip'] for i in indices]
        for index, ip in zip(indices, (old[1], old[2], old[0])):
            self.fresh[index-1]['ip'] = ip
        self.expected_indices = indices
        self.plan_sha256 = '1'*64
        self.serial = 0
        self.fail_action = None
        for value in self.live.values():value[3][0]['flags']=[]
        for index in (1,998,999,1000):
            self.live[index][2][1]['addr_info'].append(dict(family='inet6',
                local=original.retirement_eui64(self.identities[index]['mac'],'fe80::/64'),
                prefixlen=64,scope='link'))
            self.live[index][5].extend([dict(dst='fe80::/64',dev='eth0',protocol='kernel'),
                dict(dst='ff00::/8',dev='eth0',protocol='kernel',type='multicast',table='local')])

    def marker(self, old, expected):
        align.need(self.pins.get(old['namespace']) == expected, 'model full marker preimage')

    def archive_copy(self, old, expected):
        self.marker(old, expected)
        self.events.append(('archive', old['index']))
        if self.fail_action == ('archive', old['index']): raise OSError('archive failure')
        return dict(preserved=True, body=copy.deepcopy(self.values[old['namespace']]))

    def publish_marker(self, old, expected, value):
        self.marker(old, expected)
        kind = 'ready' if value['state'] == 'ready' else 'nonready'
        self.events.append((kind, old['index']))
        if self.fail_action == (kind, old['index']): raise OSError(kind+' publication failure')
        self.serial += 1
        self.values[old['namespace']] = copy.deepcopy(value)
        self.pins[old['namespace']] = dict(inode=50000+self.serial, sha256='new'+str(self.serial))
        return copy.deepcopy(self.pins[old['namespace']])

    def address(self, operation, identity):
        index = identity['index']; self.events.append((operation, index))
        live = self.live[index]
        if operation == 'del':
            # Independent simulated kernel effects. Do not call the expected
            # projection functions being tested by execute/phase_client.
            live[2][1]['addr_info'] = [a for a in live[2][1]['addr_info'] if a['family']=='inet6']
            live[3][:] = []
        else:
            # Adding any address while another admitted old address remains
            # is an independent failure, even if its own IP is not a collision.
            for target in self.expected_indices:
                align.need(not any(a.get('family') == 'inet'
                    for row in self.live[target][2] if row['ifname'] == 'eth0'
                    for a in row['addr_info']) or
                    ('add', target) in self.events[:-1], 'all old addresses must be absent before any add')
            align.need(not any(a.get('local') == identity['ip'] for v in self.live.values()
                for row in v[2] if row['ifname'] == 'eth0' for a in row['addr_info']), 'collision')
            live[2][1]['addr_info'] = [dict(family='inet',local=identity['ip'],prefixlen=21)] + [
                a for a in live[2][1]['addr_info'] if a['family']=='inet6']
            live[3][:] = [dict(dst='10.10.0.0/21',dev='eth0',protocol='kernel',prefsrc=identity['ip'])]
        if self.fail_action == (operation, index): raise OSError(operation+' return uncertain')

    def restore_default(self, identity, captured):
        index=identity['index'];self.events.append(('restore',index))
        align.need(not any(r.get('dst')=='default' for r in self.live[index][3]),'no overwrite of default')
        self.live[index][3].insert(0,dict(dst='default',gateway='10.10.0.1',dev='eth0',flags=[]))
        if self.fail_action == ('restore',index):raise OSError('restore return uncertain')

    @staticmethod
    def from_rows(rows):
        return dict(zip(('namespace', 'links', 'addresses', 'routes', 'pids', 'ipv6Routes'), copy.deepcopy(rows)))

    def raw_value(self, index):
        return self.from_rows(self.live[index])

    def phase_client(self, old, tree, expected):
        actual = self.raw_value(old['index'])
        align.need(align.client_equal(actual, expected), 'model phase drift')
        return actual


class MemoryJournal:
    def __init__(self, fail=None): self.values=[]; self.fail=fail
    def __call__(self, report):
        self.values.append(copy.deepcopy(report))
        if self.fail and any(r['state'] == self.fail for r in report['actions']):
            raise OSError('durable intent failed')


class AddressPlanTests(unittest.TestCase):
    def test_complete_permutation_and_original1000_identity_oracle(self):
        io = AddressModel(); before = align.plan(io)
        self.assertEqual(before['identities']['affected'], [998, 999, 1000])
        self.assertEqual(len(before['clients']), 1000)
        self.assertFalse(any(isinstance(e, tuple) for e in io.events))
        changed = copy.deepcopy(io.old_rows); changed[0]['ip'] = '10.10.7.240'
        with self.assertRaisesRegex(ValueError, 'historical'):
            align.identities(io.values, io.fresh, changed, io.expected_indices)

    def test_wrong_affected_set_or_nonpermutation_refuses_before_write(self):
        for fault in ('set', 'fresh-ip', 'duplicate', 'missing', 'marker-state', 'native-identity'):
            io = AddressModel()
            if fault == 'set': io.expected_indices = [998, 999]
            elif fault == 'fresh-ip': io.fresh[-1]['ip'] = '10.10.7.250'
            elif fault == 'duplicate': io.fresh[-1]['ip'] = io.fresh[-2]['ip']
            elif fault == 'missing': io.fresh.pop()
            elif fault == 'marker-state': io.values['bmr-s5c0998']['state'] = 'creating'
            else: io.values['bmr-s5c0998']['identity']['mac'] = '02:42:39:00:00:01'
            with self.subTest(fault=fault), self.assertRaises(ValueError): align.plan(io)
            self.assertFalse(any(isinstance(e, tuple) for e in io.events))

    def test_historical_and_current_boot_authority_remain_distinct(self):
        source = inspect.getsource(align.historical_rows)
        self.assertIn('recorded, LAN, boot, 1000, pairs', source)
        self.assertIs(align.AlignmentIO.current_wire, original.ReadyRetirementIO.current_wire)
        self.assertIn("self.opening['bootId']", inspect.getsource(align.AlignmentIO.current_wire))
        self.assertIn('active_leases', inspect.getsource(align.AlignmentIO.current_wire))

    def test_plan_roundtrip_and_exact_domain_duplicate_and_nonfinite_refusal(self):
        before = align.plan(AddressModel()); raw = align.encode_plan(before)
        self.assertTrue(align.plan_equal(before, align.decode_plan(raw)))
        self.assertEqual(json.loads(raw)['format'], 'address-alignment-original-context-codec-v1')
        for bad in (b'{"schema":1,"schema":1}', b'{"x":NaN}', b'{}', raw+b'{}'):
            with self.subTest(raw=bad[:30]), self.assertRaises(Exception): align.decode_plan(bad)
        changed = copy.deepcopy(before); changed['context']['source']='foreign'
        self.assertFalse(align.plan_equal(before, changed))

    def test_unknown_routes_explicit_default_source_and_multihoming_refuse(self):
        for fault in ('prefsrc', 'src', 'nexthops', 'unknown', 'multihome', 'pid', 'ipv6'):
            io = AddressModel(); index=998
            if fault in ('prefsrc','src'):io.live[index][3][0][fault] = io.identities[index]['ip']
            elif fault == 'nexthops':io.live[index][3][0]['nexthops'] = []
            elif fault == 'unknown':io.live[index][3][0]['table'] = 100
            elif fault == 'multihome':io.live[index][2][1]['addr_info'].append(dict(family='inet',local='10.10.7.200',prefixlen=21))
            elif fault == 'pid':io.live[index][4].append(123)
            else:io.live[index][5].append(dict(dst='default',dev='eth0',gateway='fe80::1'))
            with self.subTest(fault=fault), self.assertRaises(ValueError):align.plan(io)

    def test_generated_kernel_route_sources_map_but_default_is_byte_exact(self):
        io=AddressModel(); old=io.identities[998]; new=original.client_identity(io.fresh[997], align.LAN)
        before=io.client(old,io.tree(None,None)); before['routes'] += [
            dict(type='local',dst=old['ip'],dev='eth0',table='local',protocol='kernel',scope='host',prefsrc=old['ip'],flags=[]),
            dict(type='broadcast',dst='10.10.7.255',dev='eth0',table='local',protocol='kernel',scope='link',prefsrc=old['ip'],flags=[])]
        align.route_rows(before,old); expected=align.mapped_client(before,old,new)
        self.assertEqual(before['routes'][0],expected['routes'][0])
        self.assertEqual(expected['routes'][-2]['dst'],new['ip'])
        self.assertEqual(expected['routes'][-1]['dst'],'10.10.7.255')
        self.assertEqual(expected['routes'][-1]['prefsrc'],new['ip'])
        absent=align.absent_client(before,old)
        self.assertEqual(absent['routes'],[])
        self.assertFalse(any(a['family']=='inet' for a in absent['addresses'][1]['addr_info']))
        self.assertEqual([a for a in before['addresses'][1]['addr_info'] if a['family']=='inet6'],
                         absent['addresses'][1]['addr_info'])


class AddressExecutionTests(unittest.TestCase):
    def run_model(self, io=None, journal=None):
        io=io or AddressModel(); journal=journal or MemoryJournal()
        before=align.plan(io);io.events=[]
        report=align.execute(io,before,journal)
        return io,journal,report

    def test_all_three_removed_before_any_add_native_objects_preserved(self):
        io=AddressModel(); native=copy.deepcopy(io.live); tree=io.tree(None,None);pins=copy.deepcopy(io.pins)
        io,journal,report=self.run_model(io)
        self.assertEqual([v for v in io.events if isinstance(v,tuple) and v[0] in ('del','add')],
            [('del',998),('del',999),('del',1000),('add',998),('add',999),('add',1000)])
        self.assertTrue(report['operationComplete']);self.assertFalse(report['complete'])
        self.assertEqual(report['published'],[998,999,1000]);self.assertEqual(io.tree(None,None),tree)
        for i in range(1,1001):
            self.assertEqual(io.live[i][:2],native[i][:2])
            self.assertEqual(io.live[i][5],native[i][5])
            self.assertEqual([a for a in io.live[i][2][1]['addr_info'] if a['family']=='inet6'],
                             [a for a in native[i][2][1]['addr_info'] if a['family']=='inet6'])
            if i<=997:self.assertEqual(io.pins['bmr-s5c%04d'%i],pins['bmr-s5c%04d'%i])
        self.assertTrue(all(not v['complete'] for v in journal.values))
        self.assertEqual(len(report['after']['clients']),1000)
        # Exercise the actual durable per-action writer: the old activeIndex
        # bug left998/999 nonready even though the summary published allthree.
        for failure in (None,998,999):
            with self.subTest(durableAction=failure),tempfile.TemporaryDirectory() as temp:
                model=AddressModel();prepared=align.plan(model)
                if failure is not None:model.fail_action=('add',failure)
                disk=align.Journal(pathlib.Path(temp))
                if failure is None:align.execute(model,prepared,disk)
                else:
                    with self.assertRaisesRegex(OSError,'uncertain'):align.execute(model,prepared,disk)
                for index in (998,999,1000):
                    action=json.loads((pathlib.Path(temp)/'actions'/('%04d.json'%index)).read_bytes())
                    self.assertEqual(action['index'],index)
                    if failure is None:self.assertEqual(action['state'],'ready')
                    elif index==failure:self.assertEqual(action['state'],'add-ip-intent')
                head=json.loads((pathlib.Path(temp)/'result.json').read_bytes())
                self.assertEqual(head['activeIndex'],1000 if failure is None else failure)


    def test_each_uncertain_delete_or_add_stops_without_later_mutation_or_ready(self):
        for operation in ('del','add','restore'):
            for index in (998,999,1000):
                io=AddressModel();before=align.plan(io);io.fail_action=(operation,index);io.events=[];journal=MemoryJournal()
                with self.subTest(operation=operation,index=index),self.assertRaisesRegex(OSError,'uncertain'):
                    align.execute(io,before,journal)
                mutations=[e for e in io.events if isinstance(e,tuple) and e[0] in ('del','add','restore','ready')]
                self.assertEqual(mutations[-1],(operation,index))
                self.assertTrue(all(io.values['bmr-s5c%04d'%i]['state']=='address-aligning' for i in (998,999,1000)))
                self.assertFalse(journal.values[-1]['complete']);self.assertIn('error',journal.values[-1])

    def test_archive_nonready_and_ready_publication_failures_keep_honest_phase(self):
        for operation in ('archive','nonready','ready'):
            io=AddressModel();before=align.plan(io);io.fail_action=(operation,999);io.events=[];journal=MemoryJournal()
            with self.subTest(operation=operation),self.assertRaises(OSError):align.execute(io,before,journal)
            self.assertEqual(io.events[-1],(operation,999))
            self.assertFalse(journal.values[-1]['complete'])
            if operation in ('archive','nonready'):
                self.assertFalse(any(e[0] in ('add','del') for e in io.events if isinstance(e,tuple)))

    def test_durable_intent_failure_prevents_its_command(self):
        for phase,command in (('remove-ip-intent','del'),('add-ip-intent','add'),
                              ('restore-default-intent','restore')):
            io=AddressModel();before=align.plan(io);io.events=[];journal=MemoryJournal(phase)
            with self.subTest(phase=phase),self.assertRaisesRegex(OSError,'intent'):
                align.execute(io,before,journal)
            self.assertFalse(any(e[0]==command for e in io.events if isinstance(e,tuple)))
            self.assertEqual(journal.values[-1]['actions'][0]['state'],phase)

    def test_context_marker_kernel_or_protected_tree_drift_refuses_zero_mutations(self):
        for fault in ('context','marker','client','bridge'):
            io=AddressModel();before=align.plan(io);io.events=[]
            if fault=='context':io.context['source']='changed'
            elif fault=='marker':io.pins['bmr-s5c0001']['inode']+=1
            elif fault=='client':io.live[1][1][1]['ifindex']+=1
            else:io.links['bmr-s5l1']['ifindex']+=1
            with self.subTest(fault=fault),self.assertRaises(ValueError):align.execute(io,before,MemoryJournal())
            self.assertFalse(any(isinstance(e,tuple) for e in io.events))

    def test_marker_cas_replacement_between_snapshot_and_write_refuses(self):
        io=AddressModel();before=align.plan(io);real=io.archive_copy
        def changed(old,pin):
            value=real(old,pin);io.pins[old['namespace']]['inode']+=1;return value
        io.archive_copy=changed;io.events=[]
        with self.assertRaisesRegex(ValueError,'preimage'):align.execute(io,before,MemoryJournal())
        self.assertFalse(any(e[0] in ('add','del') for e in io.events if isinstance(e,tuple)))

    def test_default_survival_or_extra_route_after_delete_refuses_before_first_add(self):
        for fault in ('default-survives','extra'):
            io=AddressModel();before=align.plan(io);real=io.address;io.events=[]
            def changed(op,identity):
                real(op,identity)
                if op=='del':
                    if fault=='default-survives':io.live[identity['index']][3].append(dict(dst='default',gateway='10.10.0.1',dev='eth0',flags=[]))
                    else:io.live[identity['index']][3].append(dict(dst='10.10.7.7',dev='eth0'))
            io.address=changed
            with self.subTest(fault=fault),self.assertRaisesRegex(ValueError,'phase'):align.execute(io,before,MemoryJournal())
            self.assertFalse(any(e[0]=='add' for e in io.events if isinstance(e,tuple)))

    def test_failure_publication_does_not_replace_original_exception(self):
        io=AddressModel();before=align.plan(io);io.fail_action=('del',998)
        class FailingJournal(MemoryJournal):
            def __call__(self,report):
                super().__call__(report)
                if 'error' in report:raise RuntimeError('publication failed')
        with self.assertRaisesRegex(OSError,'del return uncertain') as got:
            align.execute(io,before,FailingJournal())
        self.assertTrue(any('publication failed' in note for note in got.exception.__notes__))


class CompletionVerificationTests(unittest.TestCase):
    @staticmethod
    def fixture():
        io=AddressModel();io.qemu=dict(pid=7,startTicks=123)
        io.context.update(qemu=copy.deepcopy(io.qemu),sourceManifestSha256='a'*64,
                          peer=dict(identity='original'),configs=dict(original='hash'))
        before=align.plan(io);align.execute(io,before,MemoryJournal())
        values,pins=io.markers();proof=dict(schema=1,qemuEpoch=copy.deepcopy(io.qemu),values=values,pins=pins)
        io.context['sourceManifestSha256']='b'*64;io.saved_plan_pin=dict(sha256='c'*64)
        prior=dict(schema=1,phase='address-alignment',complete=False,operationComplete=False,
            error='ValueError: artifact reserve exhausted before read',removed=[998,999,1000],
            added=[998,999,1000],published=[998,999,1000],snapshots=dict(before=dict(sha256='c'*64)))
        io.events=[]
        return io,before,proof,prior

    def verify_without_mutation(self,io,before,proof,prior,previous='a'*64):
        from contextlib import ExitStack
        with ExitStack() as stack:
            forbidden=[stack.enter_context(patch.object(io,name,side_effect=AssertionError('mutation callback: '+name)))
                       for name in ('address','restore_default','publish_marker','archive_copy')]
            try:return align.verify_completed(io,before,proof,prior,previous)
            finally:
                for callback in forbidden:callback.assert_not_called()

    def test_readonly_completion_full1000_saved_native_and_marker_lineage(self):
        io,before,proof,prior=self.fixture();saved=copy.deepcopy((before,proof,prior))
        result=self.verify_without_mutation(io,before,proof,prior)
        self.assertTrue(result['verificationComplete']);self.assertFalse(result['complete'])
        self.assertFalse(result['fixtureMutations']);self.assertFalse(result['oldFailureRewritten'])
        self.assertEqual(len(result['after']['clients']),1000)
        self.assertEqual(result['after']['markerPins'],proof['pins'])
        self.assertEqual((before,proof,prior),saved)
        self.assertEqual(result['sourceTransition'],dict(savedManifestSHA256='a'*64,currentManifestSHA256='b'*64))
        main=inspect.getsource(align.main)
        self.assertIn('elif args.verify_completed:',main)
        self.assertIn("previous_manifest[n] == digest",main)
        self.assertIn("'closing'",main)
        self.assertLess(main.index("'final-closing.json'"),main.index('finalClosingPassed=True'))

    def test_readonly_completion_refuses_each_protected_drift_without_mutation(self):
        base=self.fixture()
        faults=('old-source','before-pin','not-all-published','other-failure','qemu','peer',
                '997-pin','bridge-pin','missing-marker','new-ready-identity','current-marker',
                '997-mac','new-ip','default','namespace','veth','ipv6','bridge','source','current')
        for fault in faults:
            io,before,proof,prior=copy.deepcopy(base);previous='a'*64
            if fault=='old-source':previous='e'*64
            elif fault=='before-pin':prior['snapshots']['before']['sha256']='d'*64
            elif fault=='not-all-published':prior['published']=[998,999]
            elif fault=='other-failure':prior['error']='ValueError: unrelated refusal'
            elif fault=='qemu':io.qemu['startTicks']+=1
            elif fault=='peer':io.context['peer']['identity']='foreign'
            elif fault=='997-pin':proof['pins']['bmr-s5c0997']['inode']+=1
            elif fault=='bridge-pin':proof['pins']['bmr-s5l1']['inode']+=1
            elif fault=='missing-marker':proof['pins'].pop('bmr-s5c0997')
            elif fault=='new-ready-identity':proof['values']['bmr-s5c0998']['identity']['ip']='10.10.7.250'
            elif fault=='current-marker':io.pins['bmr-s5c0998']['inode']+=1
            elif fault=='997-mac':io.live[997][1][1]['address']='02:42:39:ff:ff:ff'
            elif fault=='new-ip':io.live[998][2][1]['addr_info'][0]['local']='10.10.7.250'
            elif fault=='default':io.live[999][3][0]['gateway']='10.10.0.2'
            elif fault=='namespace':io.live[997][0]['ino']+=1
            elif fault=='veth':io.live[997][1][1]['ifindex']+=1
            elif fault=='ipv6':io.live[998][5].append(dict(dst='default',dev='eth0',gateway='fe80::1'))
            elif fault=='bridge':io.links['bmr-s5l1']['ifindex']+=1
            elif fault=='source':io.guard=lambda:(_ for _ in ()).throw(ValueError('source drift'))
            elif fault=='current':io.before_write=lambda:(_ for _ in ()).throw(ValueError('current jobs/lease drift'))
            with self.subTest(fault=fault),self.assertRaises(ValueError):
                self.verify_without_mutation(io,before,proof,prior,previous)


class AlignmentPrimitiveTests(unittest.TestCase):
    def test_only_address_mutations_are_exposed_no_retirement_init_or_backup_override(self):
        io=align.AlignmentIO.__new__(align.AlignmentIO);calls=[];io.host=lambda args,cap:calls.append((args,cap))
        identity=original.client_identity(dict(mac='02:42:39:00:03:e6',ip='10.10.3.171'),align.LAN)
        io.address('del',identity);io.address('add',identity)
        self.assertEqual(calls[0][0],['-n','bmr-s5c0998','-4','addr','del','10.10.3.171/21','dev','eth0'])
        self.assertEqual(calls[1][0][4],'add')
        captured=dict(dst='default',gateway='10.10.0.1',dev='eth0',flags=[])
        io.restore_default(identity,captured)
        self.assertEqual(calls[2][0],['-n','bmr-s5c0998','-4','route','add','default','via','10.10.0.1','dev','eth0'])
        for foreign in (dict(captured,prefsrc=identity['ip']),dict(captured,metric=1),dict(captured,protocol='static')):
            with self.assertRaises(ValueError):io.restore_default(identity,foreign)
        for name in ('delete','recreate','verify_backup'):self.assertFalse(hasattr(io,name))
        self.assertNotIn('ReadyRetirementIO.__init__(',inspect.getsource(align.AlignmentIO.__init__))
        self.assertIn('verify_backup(raw, self.opening)',inspect.getsource(align.AlignmentIO.console_backup))

    def test_tool_local48_raw_reserve_preserves_original32_and_pre_spawn_refusal(self):
        import host_underlay
        original_read=host_underlay.ReadCommands.read;original_proc=host_underlay.ReadCommands.proc_read
        self.assertEqual(host_underlay.MAX_BYTES,32<<20)
        with tempfile.TemporaryDirectory() as temp:
            base=pathlib.Path(temp);new=align.host_reader(base,seconds=10)
            self.assertEqual(align.HOST_RAW_BYTES,48<<20)
            for name,method in (('read',original_read),('proc_read',original_proc)):
                bound=getattr(new,name)
                self.assertIs(bound.__self__,new);self.assertIs(bound.__func__.__code__,method.__code__)
                self.assertEqual(bound.__func__.__defaults__,method.__defaults__)
                self.assertEqual(set(bound.__func__.__globals__),set(method.__globals__))
                self.assertEqual([k for k in method.__globals__ if
                    bound.__func__.__globals__[k] is not method.__globals__[k]],['MAX_BYTES'])
            old=host_underlay.ReadCommands(base,seconds=10);old.bytes=31_441_801
            with patch.object(host_underlay.subprocess,'Popen') as spawn:
                with self.assertRaisesRegex(ValueError,'reserve'):old.read('old32',['/bin/true'],2<<20)
                spawn.assert_not_called()
            new.bytes=31_441_801
            self.assertEqual(new.read('new48',['/bin/true'],2<<20),b'')
            self.assertEqual(new.records[-1]['exit'],0)
            new.bytes=(48<<20)-(2<<20)-host_underlay.MAX_STDERR
            self.assertEqual(new.read('exact48',['/bin/true'],2<<20),b'')
            new.bytes+=1;records=len(new.records)
            with patch.object(host_underlay.subprocess,'Popen') as spawn:
                with self.assertRaisesRegex(ValueError,'reserve'):new.read('over48',['/bin/true'],2<<20)
                spawn.assert_not_called()
            self.assertEqual(len(new.records),records)
            old.bytes=(32<<20)-(256<<10)+1
            with self.assertRaisesRegex(ValueError,'reserve'):old.proc_read('old-proc','/proc/self/stat')
            new.bytes=(48<<20)-(256<<10)
            self.assertTrue(new.proc_read('new-proc','/proc/self/stat'))
            new.bytes=(48<<20)-(256<<10)+1;records=len(new.records)
            with patch.object(host_underlay,'read_text') as read:
                with self.assertRaisesRegex(ValueError,'reserve'):new.proc_read('over-proc','/proc/self/stat')
                read.assert_not_called()
            self.assertEqual(len(new.records),records)
        self.assertEqual(host_underlay.MAX_BYTES,32<<20)
        self.assertIs(host_underlay.ReadCommands.read,original_read)
        self.assertIs(host_underlay.ReadCommands.proc_read,original_proc)

    def test_real_marker_archive_and_atomic_publication_keep_original_bytes(self):
        # POSIX ownership primitives are meaningful only in the Linux runner.
        self.assertEqual(os.name,'posix')
        with tempfile.TemporaryDirectory() as temp:
            base=pathlib.Path(temp);directory=base/'markers';directory.mkdir(mode=0o700)
            archives=base/'archive';archives.mkdir(mode=0o700)
            identity=original.client_identity(dict(mac='02:42:39:00:00:01',ip='10.10.0.100'),align.LAN)
            path=directory/(identity['namespace']+'.json')
            body=(json.dumps(dict(identity=identity,state='ready'),indent=2)+'\n').encode();path.write_bytes(body)
            io=align.AlignmentIO.__new__(align.AlignmentIO);io.directory=directory;io.archive_root=archives;io.guard=lambda:None
            _,pin=io.marker_body(path)
            saved=io.archive_copy(identity,pin)
            self.assertEqual(path.read_bytes(),body);self.assertEqual(pathlib.Path(saved['path']).read_bytes(),body)
            pending=dict(identity=identity,state='address-aligning',planSha256='1'*64)
            next_pin=io.publish_marker(identity,pin,pending)
            self.assertEqual(json.loads(path.read_bytes()),pending);self.assertNotEqual(next_pin,pin)
            with self.assertRaises(ValueError):io.publish_marker(identity,pin,dict(identity=identity,state='ready'))
            self.assertEqual(json.loads(path.read_bytes()),pending)

    def test_fsync_and_journal_budget_failure_are_fatal_not_success(self):
        self.assertEqual(os.name,'posix')
        with tempfile.TemporaryDirectory() as temp:
            out=pathlib.Path(temp);journal=align.Journal(out)
            with patch.object(align,'fsync_directory',side_effect=OSError('directory fsync failed')):
                with self.assertRaisesRegex(OSError,'fsync'):journal.write(out/'fact.json',{'x':1},65536)
            journal.used=(32<<20)-1
            with self.assertRaisesRegex(ValueError,'budget'):journal.write(out/'last.json',{'x':1},65536)
            self.assertFalse((out/'last.json').exists())
        with tempfile.TemporaryDirectory() as temp:
            out=pathlib.Path(temp);journal=align.Journal(out)
            # Original ReadCommands metadata, not inline stdout bodies.
            records=[dict(label='retire-%06d'%i,command=['/usr/bin/ip','-n','bmr-s5c%04d'%(i%1000+1),'-j','addr','show'],
                startedAtNs=1700000000000000000+i,finishedAtNs=1700000000000001000+i,exit=0,
                timedOut=False,outputLimit=False,maxStdoutBytes=2<<20,maxStderrBytes=16384,
                perReadTimeoutSeconds=10,pid=10000+i,elapsedSeconds=.001,
                stdout=dict(path='/owned/fixture-ledger/中文/retire-%06d.stdout'%i,bytes=1278,sha256='a'*64),
                stderr=dict(path='/owned/fixture-ledger/retire-%06d.stderr'%i,bytes=0,sha256='b'*64)) for i in range(12000)]
            raw=json.dumps(records,ensure_ascii=False,separators=(',',':')).encode()
            descriptor=journal.record_chunks('host-commands',records)
            self.assertEqual(align.Journal.join_records(descriptor),raw)
            self.assertEqual(descriptor['recordCount'],12000)
            self.assertTrue(all(r['bytes']<=1<<20 for r in descriptor['chunks']))
            used=journal.used;files=sorted(out.glob('host-commands*'))
            journal.publish_failure(dict(complete=False,error='original failure',hostCommands=records))
            failure=json.loads((out/'failure.json').read_bytes())
            self.assertEqual(failure['error'],'original failure')
            self.assertEqual(failure['hostCommands'],descriptor)
            self.assertEqual(sorted(out.glob('host-commands*')),files)
            self.assertLess(journal.used-used,65536)
            self.assertEqual(align.Journal.join_records(failure['hostCommands']),raw)
            swapped=copy.deepcopy(descriptor);swapped['chunks'][:2]=reversed(swapped['chunks'][:2])
            with self.assertRaises(ValueError):align.Journal.join_records(swapped)
            # LedgerB fails before descriptor creation. Never attach the
            # already complete, unrelated ledgerA to this original failure.
            (out/'failure.json').unlink()
            journal.publish_failure(dict(complete=False,error='original B failure',
                                         hostCommands=[dict(elapsedSeconds=float('nan'))]))
            other=json.loads((out/'failure.json').read_bytes())
            self.assertEqual(other['error'],'original B failure')
            self.assertEqual(other['hostCommands']['recordCount'],1)
            self.assertFalse(other['hostCommands']['complete'])
            self.assertIsNone(other['hostCommands']['sha256'])
            self.assertEqual(other['hostCommands']['chunks'],[])
        for fault in ('partial-write','budget'):
            with self.subTest(retention=fault),tempfile.TemporaryDirectory() as temp:
                out=pathlib.Path(temp);journal=align.Journal(out);write=journal.write;calls=[]
                def fail(path,value,cap):
                    if path.name.startswith('host-commands'):
                        calls.append(path.name)
                        if len(calls)==2:raise OSError('chunk write failed')
                    return write(path,value,cap)
                if fault=='partial-write':journal.write=fail
                else:journal.used=(32<<20)-200000
                with self.assertRaises((ValueError,OSError)):journal.record_chunks('host-commands',records)
                self.assertFalse(journal.record_ledgers[0][1]['complete'])
                count=len(calls)
                journal.publish_failure(dict(complete=False,error='retained primary',hostCommands=records))
                self.assertEqual(len(calls),count)  # no retry or duplicate ledger
                failure=json.loads((out/'failure.json').read_bytes())
                self.assertFalse(failure['hostCommands']['complete'])
                self.assertEqual(failure['error'],'retained primary')

    def test_source_inputs_and_cleanup_use_original_full_closing_surface(self):
        source=inspect.getsource(align.main)
        for text in ('original._retirement_sources(root, manifest)', 'original.retirement_closing',
                     'signal.alarm(1800)', '(1 << 30, 1 << 30)', "default=75"):
            self.assertIn(text,source)
        self.assertLess(source.index("'final-closing.json'"),source.index("report['complete'] = True"))
        with self.assertRaises(ValueError):original.retirement_closing(None,None,lambda:None,lambda v:None)
        # Actual CLI bootstrap, not a textual order assertion. An otherwise
        # valid tiny source tree executes an import sentinel; source mutation
        # and undeclared import-path extras must refuse before that sentinel.
        for fault in ('none','body','extra'):
            with self.subTest(bootstrap=fault),tempfile.TemporaryDirectory() as temp:
                base=pathlib.Path(temp);root=base/'source';rig=root/'rig';rig.mkdir(parents=True)
                script=rig/'align_fixture_addresses.py';script.write_bytes(pathlib.Path(align.__file__).read_bytes())
                sentinel=base/'imported';module=rig/'transport_clients.py'
                module.write_text('import pathlib\npathlib.Path('+repr(str(sentinel))+').write_text("imported")\nraise ValueError("IMPORT_SENTINEL")\n')
                manifest={p.relative_to(root).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in (script,module)}
                raw=(json.dumps(manifest)+'\n').encode();(base/'source-hashes.json').write_bytes(raw)
                if fault=='body':module.write_text(module.read_text()+'# changed\n')
                elif fault=='extra':(rig/'foreign.py').write_text('raise AssertionError("foreign")\n')
                got=subprocess.run([sys.executable,'-I','-B',str(script),'--source-manifest-sha256',hashlib.sha256(raw).hexdigest()],
                    input=b'',capture_output=True,timeout=5)
                self.assertNotEqual(got.returncode,0);self.assertEqual(sentinel.exists(),fault=='none')
                if fault=='none':self.assertIn(b'IMPORT_SENTINEL',got.stderr)
                else:self.assertNotIn(b'IMPORT_SENTINEL',got.stderr)


if __name__ == '__main__':
    unittest.main()
