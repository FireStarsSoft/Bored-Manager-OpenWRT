import copy
import json
import pathlib
import shlex
import subprocess
import tempfile
import unittest

from scale_state import PendingWorkload, PendingReferenceCohort, ReferenceState, SNAPSHOTS
from network_recovery import reference_inventory
from test_daemon_window import processes as daemons
from test_network_window import processes as platform, workload


class ReadOnlyVM:
    def __init__(self, out):
        self.out = pathlib.Path(out)
        self.kernel, self.inventory = workload(wan=500, lan=1000)
        self.info = {
            'agent': dict(interfaces=dict(complete=True), backend='ucode',
                          native=dict(rulesSafe=True, compatible=True, autoQualified=False), guard=dict(armed=False)),
            'pppoe': dict(read=True, complete=True),
            'wanbind': dict(read=True, complete=True, auditing=None, instances=[dict(id='rig_clients', bound=1000, waiting=0)])}
        self.memory = 'MemTotal: 2048000 kB\nMemAvailable: 1500000 kB\n'
        self.daemons, self.platform = daemons(10), platform()
        self.pages, self.adjust = [], lambda field, offset, page: page
        self.error_label = None
        self.manual_bindings = None

    def run(self, label, command, data=b'', **kwargs):
        if label == self.error_label:
            return subprocess.CompletedProcess(command, 0, b'', b'unread')
        words = shlex.split(command)
        if command == 'ucode -':
            body = self.daemons if label.endswith('-daemons') else self.platform
        elif command == 'cat /proc/meminfo':
            body = self.memory
        elif command in SNAPSHOTS.values():
            field = next(key for key, value in SNAPSHOTS.items() if value == command)
            body = self.kernel.get(field, 'read '+field+'\n')
        elif len(words) == 7 and words[:4] == ['ubus', '-t', '10', 'call']:
            if words[5] == 'info':
                body = self.info[words[4].removeprefix('bm.')]
            elif words[5] == 'bindings':
                if json.loads(words[6]) != dict(source='manual',offset=0,limit=1):
                    raise AssertionError('manual policy query differs')
                body = self.manual_bindings
            else:
                field, query = words[5], json.loads(words[6]); offset, limit = query['offset'], query['limit']
                self.pages.append((field, offset)); rows = self.inventory[field]
                body = dict(total=len(rows), offset=offset, limit=limit, capped=offset+limit < len(rows), read=True, complete=True,
                            **{field: rows[offset:offset+limit], 'filtered' if field == 'sessions' else 'filteredCount': len(rows)})
                body = self.adjust(field, offset, body)
        else:
            raise AssertionError('unexpected command: '+command)
        encoded = body if isinstance(body, str) else json.dumps(body)
        return subprocess.CompletedProcess(command, 0, encoded.encode(), b'')


def canonical_assignment_drift(vm, totals=(1000, 906), corrupt=None):
    """The assignments producer publishes a fresh seven-key window per call."""
    vm.kernel.setdefault('boot','aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n')
    original = copy.deepcopy(vm.inventory['assignments'])
    def adjust(field, offset, page):
        if field != 'assignments': return page
        total = totals[offset // 500]
        rows = copy.deepcopy(original[offset:min(offset+500, total)])
        # Known recovery states remain captured; they never become bound data.
        for i, row in enumerate(rows):
            row['wanStatus'] = ('error' if i < (284 if offset == 0 else 6)
                                else 'warning' if offset == 0 and i < 292 else 'bound')
        value = dict(assignments=rows, total=total, filteredCount=total,
                     offset=offset, limit=500, capped=offset+500 < total, sort='')
        return corrupt(value) if corrupt is not None and offset == 500 else value
    vm.adjust = adjust
    return original


class ReferencePageDriftTests(unittest.TestCase):
    def test_canonical_1000_to_906_is_typed_incoherent_read_then_full_read(self):
        with tempfile.TemporaryDirectory() as d:
            vm=ReadOnlyVM(d);before=copy.deepcopy(vm.inventory)
            original=canonical_assignment_drift(vm)
            with self.assertRaises(PendingWorkload) as caught:
                ReferenceState(vm,500,1000).read('drift',assignment_cohort_before=before)
            self.assertEqual(type(caught.exception).__name__,'PendingReferencePageDrift')
            evidence=caught.exception.evidence
            self.assertEqual(evidence['pageTotals'],[1000,906]);self.assertEqual(evidence['pageOffsets'],[0,500])
            self.assertEqual(evidence['observed'],906);self.assertFalse(evidence['fullyPaginated'])
            self.assertFalse(evidence['workloadComplete']);self.assertTrue(evidence['baselineMappingUnchanged'])
            self.assertEqual(vm.inventory['assignments'],original)
            self.assertFalse((vm.out/'drift-state.json').exists())
            vm.adjust=lambda field,offset,page:page
            full=ReferenceState(vm,500,1000).read('full',assignment_cohort_before=before)
            self.assertEqual(full['inventory'],before)

    def test_reverse_total_drift_with_1000_rows_never_qualifies_full_state(self):
        with tempfile.TemporaryDirectory() as d:
            vm=ReadOnlyVM(d);before=copy.deepcopy(vm.inventory);canonical_assignment_drift(vm,(906,1000))
            with self.assertRaises(PendingWorkload) as caught:
                ReferenceState(vm,500,1000).read('drift',assignment_cohort_before=before)
            self.assertEqual(type(caught.exception).__name__,'PendingReferencePageDrift')
            self.assertEqual(caught.exception.evidence['observed'],1000)
            self.assertFalse(caught.exception.evidence['fullyPaginated']);self.assertFalse((vm.out/'drift-state.json').exists())

    def test_generic_reader_still_refuses_canonical_total_drift(self):
        with tempfile.TemporaryDirectory() as d:
            vm=ReadOnlyVM(d);canonical_assignment_drift(vm)
            with self.assertRaises(RuntimeError):ReferenceState(vm,500,1000).read('ordinary')
            self.assertFalse((vm.out/'ordinary-state.json').exists())

    def test_drifting_page_rejects_malformed_flags_scope_offset_and_batch(self):
        changes={
            'offset-gap':lambda p:{**p,'offset':501},'offset-order':lambda p:{**p,'offset':0},
            'limit':lambda p:{**p,'limit':499},'capped':lambda p:{**p,'capped':True},
            'filter':lambda p:{**p,'filteredCount':905},'bool-total':lambda p:{**p,'total':True},
            'oversize':lambda p:{**p,'total':1001,'filteredCount':1001},
            'unread':lambda p:{**p,'read':False},'incomplete':lambda p:{**p,'complete':False},
            'bad-ok':lambda p:{**p,'ok':0},'unknown':lambda p:{**p,'auditing':None},
            'sort':lambda p:{**p,'sort':'ip'},'gap':lambda p:{**p,'assignments':p['assignments'][:-1]},
            'empty':lambda p:{**p,'assignments':[]}}
        for name,change in changes.items():
            with self.subTest(name=name),tempfile.TemporaryDirectory() as d:
                vm=ReadOnlyVM(d);before=copy.deepcopy(vm.inventory);canonical_assignment_drift(vm,corrupt=change)
                with self.assertRaises((ValueError,RuntimeError)) as caught:
                    ReferenceState(vm,500,1000).read('bad',assignment_cohort_before=before)
                self.assertNotIsInstance(caught.exception,PendingWorkload)
                self.assertFalse((vm.out/'bad-state.json').exists())

    def test_drifting_page_rejects_foreign_duplicate_mapping_schema_and_WAN_rows(self):
        changes={'ip':lambda p:p['assignments'][-1].update(ip='192.0.2.1'),
            'mac':lambda p:p['assignments'][-1].update(mac='02:aa:bb:cc:dd:ee'),
            'wan':lambda p:p['assignments'][-1].update(wan='r5101'),
            'table':lambda p:p['assignments'][-1].update(table=10101),
            'pref':lambda p:p['assignments'][-1].update(pref=29999),
            'device':lambda p:p['assignments'][-1].update(device='foreign'),
            'address':lambda p:p['assignments'][-1].update(wanIp='192.0.2.1'),
            'status':lambda p:p['assignments'][-1].update(wanStatus='unknown'),
            'duplicate':lambda p:p['assignments'].__setitem__(-1,copy.deepcopy(p['assignments'][0]))}
        for name,change in changes.items():
            with self.subTest(name=name),tempfile.TemporaryDirectory() as d:
                vm=ReadOnlyVM(d);before=copy.deepcopy(vm.inventory)
                def corrupt(page):change(page);return page
                canonical_assignment_drift(vm,corrupt=corrupt)
                with self.assertRaises(ValueError) as caught:
                    ReferenceState(vm,500,1000).read('bad',assignment_cohort_before=before)
                self.assertNotIsInstance(caught.exception,PendingWorkload)
        with tempfile.TemporaryDirectory() as d:
            vm=ReadOnlyVM(d);before=copy.deepcopy(vm.inventory);canonical_assignment_drift(vm)
            vm.inventory['sessions'][-1]['device']='foreign'
            with self.assertRaisesRegex(ValueError,'WAN identity changed'):
                ReferenceState(vm,500,1000).read('bad-wan',assignment_cohort_before=before)

    def test_total_drift_requires_fresh_configured_witness_and_boot_config_continuity(self):
        for field in ('policy','config','boot'):
            with self.subTest(field=field),tempfile.TemporaryDirectory() as d:
                vm=ConfiguredScaleStateTests().configured(d);before=copy.deepcopy(vm.inventory)
                state=ReferenceState(vm,500,1000,mapping_policy='configured').read('baseline')
                from mapping_policy import state_context
                reader=ReferenceState(vm,500,1000,mapping_policy='configured',mapping_policy_context=state_context(state))
                canonical_assignment_drift(vm);previous=vm.adjust
                def changed(which,offset,page):
                    result=previous(which,offset,page)
                    if which=='assignments' and offset==500:
                        if field=='policy':vm.info['wanbind']['instances'][0]['remap']=False
                        else:vm.kernel[field]+='changed\n'
                    return result
                vm.adjust=changed
                # policy info is already captured, so change the manual scope to
                # make the freshly read witness independently refuse this read.
                if field=='policy':vm.manual_bindings['total']=1
                with self.assertRaises(ValueError) as caught:
                    reader.read('bad',assignment_cohort_before=before)
                self.assertNotIsInstance(caught.exception,PendingWorkload)

    def test_configured_total_drift_remap_requires_explicit_outage_permission(self):
        from test_mapping_policy import swap_clients
        for cross in (False,True):
            with self.subTest(cross=cross),tempfile.TemporaryDirectory() as d:
                vm=ConfiguredScaleStateTests().configured(d);before=copy.deepcopy(vm.inventory)
                swap_clients(dict(inventory=vm.inventory,snapshot=vm.kernel));canonical_assignment_drift(vm)
                with self.assertRaises(ValueError) as caught:
                    ReferenceState(vm,500,1000,mapping_policy='configured').read('drift',
                        assignment_cohort_before=before,assignment_cohort_cross_outage=cross)
                if cross:
                    self.assertIsInstance(caught.exception,PendingWorkload)
                    self.assertEqual(caught.exception.evidence['observedMappingChanges'],2)
                    self.assertFalse(caught.exception.evidence['fullyPaginated'])
                else:self.assertNotIsInstance(caught.exception,PendingWorkload)


class ConfiguredScaleStateTests(unittest.TestCase):
    def configured(self, directory, remap=True):
        from test_mapping_policy import policy_inputs
        vm=ReadOnlyVM(directory);info,vm.manual_bindings,config=policy_inputs(remap)
        vm.info['wanbind']=info;vm.kernel['config']=config
        return vm

    def test_configured_reader_captures_fresh_raw_policy_and_rechecks_sealed_context(self):
        from mapping_policy import state_context
        with tempfile.TemporaryDirectory() as d:
            vm=self.configured(d)
            state=ReferenceState(vm,500,1000,mapping_policy='configured').read('initial')
            context=state_context(state)
            self.assertTrue(context['allocationPolicy']['remap'])
            later=ReferenceState(vm,500,1000,mapping_policy='configured',mapping_policy_context=context).read('later')
            self.assertEqual(state_context(later,context),context)
            vm.info['wanbind']['instances'][0]['remap']=False
            with self.assertRaisesRegex(ValueError,'sealed context'):
                ReferenceState(vm,500,1000,mapping_policy='configured',mapping_policy_context=context).read('drift')
            self.assertFalse((vm.out/'drift-state.json').exists())

    def test_configured_reader_rejects_configuration_change_between_actual_reads(self):
        with tempfile.TemporaryDirectory() as d:
            vm=self.configured(d)
            def change(field,offset,page):
                if field=='assignments' and offset==500:vm.kernel['config']+='changed\n'
                return page
            vm.adjust=change
            with self.assertRaisesRegex(ValueError,'configuration changed during read'):
                ReferenceState(vm,500,1000,mapping_policy='configured').read('drift')
            self.assertFalse((vm.out/'drift-state.json').exists())

    def test_remapped_short_cohort_requires_explicit_configured_outage_and_stays_pending(self):
        from test_mapping_policy import swap_clients
        for remap,cross in ((True,True),(True,False),(False,True)):
            with self.subTest(remap=remap,cross=cross),tempfile.TemporaryDirectory() as d:
                vm=self.configured(d,remap);before=copy.deepcopy(vm.inventory)
                state=dict(inventory=vm.inventory,snapshot=vm.kernel);swap_clients(state)
                vm.inventory['assignments']=vm.inventory['assignments'][:696]
                reader=ReferenceState(vm,500,1000,mapping_policy='configured')
                if remap and cross:
                    with self.assertRaises(PendingReferenceCohort) as pending:
                        reader.read('short',assignment_cohort_before=before,assignment_cohort_cross_outage=cross)
                    self.assertEqual(pending.exception.evidence['observedMappingChanges'],2)
                    self.assertFalse(pending.exception.evidence['baselineMappingUnchanged'])
                    self.assertFalse(pending.exception.evidence['workloadComplete'])
                else:
                    with self.assertRaises(ValueError) as bad:
                        reader.read('short',assignment_cohort_before=before,assignment_cohort_cross_outage=cross)
                    self.assertNotIsInstance(bad.exception,PendingWorkload)
                self.assertFalse((vm.out/'short-state.json').exists())

    def test_configured_remapped_cohort_cannot_hide_foreign_identity_or_capacity(self):
        from test_mapping_policy import swap_clients
        for field in ('foreign','capacity','pref','status'):
            with self.subTest(field=field),tempfile.TemporaryDirectory() as d:
                vm=self.configured(d);before=copy.deepcopy(vm.inventory)
                swap_clients(dict(inventory=vm.inventory,snapshot=vm.kernel))
                # Include both clients for the first WAN before testing capacity.
                vm.inventory['assignments']=vm.inventory['assignments'][:696]
                if field=='foreign':vm.inventory['assignments'][-1]['mac']='02:aa:bb:cc:dd:ee'
                elif field=='capacity':vm.inventory['assignments'][-1].update(
                    **{key:vm.inventory['assignments'][0][key] for key in ('wan','table','wanIp')})
                elif field=='pref':vm.inventory['assignments'][-1]['pref']=29999
                else:vm.inventory['assignments'][-1]['wanStatus']='unknown'
                with self.assertRaises(ValueError) as bad:
                    ReferenceState(vm,500,1000,mapping_policy='configured').read('bad',
                        assignment_cohort_before=before,assignment_cohort_cross_outage=True)
                self.assertNotIsInstance(bad.exception,PendingWorkload)


class ScaleStateTests(unittest.TestCase):
    def test_baseline_cohort_reads_all_696_rows_and_never_saves_partial_state(self):
        # Actual failed activation6d85: normal metadata696/500/cappedtrue,
        # with400 error +100 bound rows in the first page after full info.
        with tempfile.TemporaryDirectory() as directory:
            vm = ReadOnlyVM(directory); before = copy.deepcopy(vm.inventory)
            vm.inventory['assignments'] = vm.inventory['assignments'][:696]
            for row in vm.inventory['assignments'][:400]: row['wanStatus'] = 'error'
            captured = copy.deepcopy(vm.inventory)
            with self.assertRaises(PendingReferenceCohort) as pending:
                ReferenceState(vm, 500, 1000).read('short', assignment_cohort_before=before)
            self.assertEqual(pending.exception.evidence, dict(expected=1000, observed=696,
                fullyPaginated=True, baselineMappingUnchanged=True, workloadComplete=False))
            self.assertEqual(vm.pages, [('sessions', 0), ('assignments', 0), ('assignments', 500)])
            self.assertEqual(vm.inventory, captured)
            self.assertFalse((vm.out/'short-state.json').exists())
            vm.inventory = before
            result = ReferenceState(vm, 500, 1000).read('full', assignment_cohort_before=before)
            self.assertEqual(len(result['inventory']['assignments']), 1000)
            self.assertEqual(result['inventory'], before)

    def test_short_cohort_remains_hard_error_without_explicit_baseline(self):
        with tempfile.TemporaryDirectory() as directory:
            vm = ReadOnlyVM(directory); vm.inventory['assignments'] = vm.inventory['assignments'][:696]
            with self.assertRaises(RuntimeError): ReferenceState(vm, 500, 1000).read('ordinary')
            self.assertEqual(vm.pages, [('sessions', 0), ('assignments', 0)])

    def test_pending_cohort_rejects_malformed_unread_and_changing_page_contract(self):
        changes = {
            'drift': lambda p: {**p, 'total': 695, 'filteredCount': 695},
            'offset': lambda p: {**p, 'offset': 499},
            'limit': lambda p: {**p, 'limit': 196},
            'filter': lambda p: {**p, 'filteredCount': 695},
            'capped': lambda p: {**p, 'capped': True},
            'empty': lambda p: {**p, 'assignments': []},
            'unread': lambda p: {**p, 'read': False},
            'audit': lambda p: {**p, 'auditing': {'done': 696, 'total': 1000}},
            'sort': lambda p: {**p, 'sort': 'ip'},
            'null': lambda p: None,
        }
        for name, change in changes.items():
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                vm = ReadOnlyVM(directory); before = copy.deepcopy(vm.inventory)
                vm.inventory['assignments'] = vm.inventory['assignments'][:696]
                vm.adjust = lambda field, offset, page: change(page) if field == 'assignments' and offset == 500 else page
                with self.assertRaises((ValueError, RuntimeError)) as failure:
                    ReferenceState(vm, 500, 1000).read('bad-page', assignment_cohort_before=before)
                self.assertNotIsInstance(failure.exception, PendingWorkload)
                self.assertFalse((vm.out/'bad-page-state.json').exists())

    def test_pending_cohort_rejects_foreign_duplicate_changed_mapping_and_unknown_status(self):
        changes = {
            'foreign-mac': lambda vm: vm.inventory['assignments'][-1].update(mac='02:aa:bb:cc:dd:ee'),
            'foreign-ip': lambda vm: vm.inventory['assignments'][-1].update(ip='10.10.7.250'),
            'mapping': lambda vm: vm.inventory['assignments'][-1].update(wan='r5101', table=10101),
            'pref': lambda vm: vm.inventory['assignments'][-1].update(pref=29999),
            'bool-table': lambda vm: vm.inventory['assignments'][-1].update(table=True),
            'duplicate': lambda vm: vm.inventory['assignments'].__setitem__(-1, copy.deepcopy(vm.inventory['assignments'][0])),
            'schema': lambda vm: vm.inventory['assignments'][-1].update(auditing=True),
            'status': lambda vm: vm.inventory['assignments'][-1].update(wanStatus='unknown'),
            'address': lambda vm: vm.inventory['assignments'][-1].update(wanIp='192.0.2.1'),
            'wan-mac': lambda vm: vm.inventory['sessions'][-1].update(mac='02:aa:bb:cc:dd:ee'),
            'wan-status': lambda vm: vm.inventory['sessions'][-1].update(status='unknown'),
        }
        for name, change in changes.items():
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                vm = ReadOnlyVM(directory); before = copy.deepcopy(vm.inventory)
                vm.inventory['assignments'] = vm.inventory['assignments'][:696]; change(vm)
                with self.assertRaises((ValueError, RuntimeError)) as failure:
                    ReferenceState(vm, 500, 1000).read('bad-client', assignment_cohort_before=before)
                self.assertNotIsInstance(failure.exception, PendingWorkload)
                self.assertFalse((vm.out/'bad-client-state.json').exists())

    def test_pending_cohort_rejects_oversized_empty_and_invalid_baseline_scope(self):
        for size in (0, 1001):
            with self.subTest(size=size), tempfile.TemporaryDirectory() as directory:
                vm = ReadOnlyVM(directory); before = copy.deepcopy(vm.inventory)
                vm.inventory['assignments'] = (vm.inventory['assignments']+[vm.inventory['assignments'][0]])[:size]
                with self.assertRaises((ValueError, RuntimeError)) as failure:
                    ReferenceState(vm, 500, 1000).read('bad-size', assignment_cohort_before=before)
                self.assertNotIsInstance(failure.exception, PendingWorkload)
        with tempfile.TemporaryDirectory() as directory:
            vm = ReadOnlyVM(directory); before = copy.deepcopy(vm.inventory)
            vm.inventory['assignments'] = vm.inventory['assignments'][:696]
            before['assignments'].pop()
            with self.assertRaisesRegex(ValueError, 'scope invalid'):
                ReferenceState(vm, 500, 1000).read('bad-baseline', assignment_cohort_before=before)
            with self.assertRaisesRegex(ValueError, 'ordinary 500/1000'):
                ReferenceState(vm, 500, 1000, interface_audit_total=505).read('audit', assignment_cohort_before=before)

    def test_compact_state_preserves_full_object_and_default_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            vm = ReadOnlyVM(directory)
            vm.kernel['config'] = 'read config\n# UTF-8: giữ nguyên\n'
            ordinary = ReferenceState(vm, 500, 1000).read('ordinary')
            compact = ReferenceState(vm, 500, 1000, compact=True).read('compact')
            ordinary_bytes = (vm.out/'ordinary-state.json').read_bytes()
            compact_bytes = (vm.out/'compact-state.json').read_bytes()
            self.assertEqual(ordinary, compact)
            self.assertEqual(json.loads(compact_bytes), ordinary)
            self.assertEqual(ordinary_bytes, (json.dumps(ordinary, indent=2, ensure_ascii=False,
                                                       allow_nan=False)+'\n').encode())
            self.assertEqual(compact_bytes, (json.dumps(ordinary, separators=(',', ':'), ensure_ascii=False,
                                                      allow_nan=False)+'\n').encode())
            self.assertLess(len(compact_bytes), len(ordinary_bytes))
            self.assertEqual(len(compact['inventory']['assignments']), 1000)
            self.assertEqual(len(compact['inventory']['sessions']), 500)

    def test_shared_writer_keeps_nonfinite_refusal_and_atomic_previous_file(self):
        from rig_runner import save_json
        with tempfile.TemporaryDirectory() as directory:
            for compact in (False, True):
                path = pathlib.Path(directory)/('compact.json' if compact else 'ordinary.json')
                save_json(path, {'kept': 'é'}, compact=compact)
                before = path.read_bytes()
                with self.assertRaises(ValueError):
                    save_json(path, {'invalid': float('nan')}, compact=compact)
                self.assertEqual(path.read_bytes(), before)

    def test_complete_state_reads_the_last_page_and_actual_rss_without_an_info_rss_field(self):
        with tempfile.TemporaryDirectory() as directory:
            vm = ReadOnlyVM(directory)
            result = ReferenceState(vm, 500, 1000).read('ready')
            self.assertEqual(vm.pages, [('sessions', 0), ('assignments', 0), ('assignments', 500)])
            self.assertEqual(result['inventory']['assignments'][-1], vm.inventory['assignments'][-1])
            self.assertNotIn('rssKb', result['infos']['wanbind'])
            self.assertEqual(json.loads((vm.out/'ready-state.json').read_text()), result)

    def test_unread_incomplete_null_audit_and_wrong_instance_are_never_zero_or_ready(self):
        changes = [
            ('agent', None), ('agent', dict(interfaces=None)), ('pppoe', dict(read=False, complete=True)),
            ('wanbind', dict(read=True, complete=False, instances=[])),
            ('wanbind', dict(read=True, complete=True, instances=None)),
            ('wanbind', dict(read=True, complete=True, instances=[dict(id='other', bound=1000, waiting=0)])),
            ('wanbind', dict(read=True, complete=True, instances=[dict(id='rig_clients', bound=1000, waiting=False)])),
        ]
        for field, value in changes:
            with self.subTest(field=field, value=value), tempfile.TemporaryDirectory() as directory:
                vm = ReadOnlyVM(directory); vm.info[field] = value
                with self.assertRaises(PendingWorkload): ReferenceState(vm, 500, 1000).read('ready')
                self.assertFalse((vm.out/'ready-state.json').exists())
        with tempfile.TemporaryDirectory() as directory:
            vm = ReadOnlyVM(directory); vm.error_label = 'ready-agent'
            with self.assertRaises(PendingWorkload): ReferenceState(vm, 500, 1000).read('ready')

    def test_invalid_last_page_or_duplicate_last_client_cannot_complete(self):
        changes = [lambda p: {**p, 'total': 999}, lambda p: {**p, 'assignments': []},
                   lambda p: {**p, 'capped': True}, lambda p: None,
                   lambda p: {**p, 'assignments': [*p['assignments'][:-1], p['assignments'][0]]}]
        for change in changes:
            with self.subTest(change=change), tempfile.TemporaryDirectory() as directory:
                vm = ReadOnlyVM(directory)
                vm.adjust = lambda field, offset, page: change(page) if field == 'assignments' and offset == 500 else page
                with self.assertRaises((ValueError, RuntimeError)): ReferenceState(vm, 500, 1000).read('ready')
                self.assertFalse((vm.out/'ready-state.json').exists())

    def test_resource_limits_are_from_process_and_meminfo_not_summary_claims(self):
        changes = [lambda vm: setattr(vm, 'memory', 'MemTotal: 2048000 kB\nMemAvailable: 307199 kB\n'),
                   lambda vm: setattr(vm, 'memory', ''),
                   lambda vm: vm.daemons[2].update(status='VmRSS:\t40001 kB\n'),
                   lambda vm: vm.daemons[2].update(status='unread'),
                   lambda vm: vm.daemons[0].update(fdCount=1024),
                   lambda vm: vm.platform[0].update(fdCount=None)]
        for change in changes:
            with self.subTest(change=change), tempfile.TemporaryDirectory() as directory:
                vm = ReadOnlyVM(directory); change(vm)
                with self.assertRaises((ValueError, RuntimeError)): ReferenceState(vm, 500, 1000).read('ready')
                self.assertFalse((vm.out/'ready-state.json').exists())

    def test_known_recovery_status_is_pending_without_normalizing_evidence_or_oracle(self):
        for status in ('error', 'warning', 'dialing'):
            with self.subTest(status=status), tempfile.TemporaryDirectory() as directory:
                vm = ReadOnlyVM(directory)
                for row in vm.inventory['assignments'][:896]: row['wanStatus'] = status
                original = copy.deepcopy(vm.inventory)
                with self.assertRaisesRegex(PendingWorkload, '896 recovery statuses'):
                    ReferenceState(vm, 500, 1000).read('recovering')
                self.assertEqual(vm.inventory, original)
                self.assertEqual(vm.pages, [('sessions', 0), ('assignments', 0), ('assignments', 500)])
                self.assertFalse((vm.out/'recovering-state.json').exists())
                with self.assertRaises(ValueError): reference_inventory(vm.inventory)
                for row in vm.inventory['assignments']: row['wanStatus'] = 'bound'
                result = ReferenceState(vm, 500, 1000).read('recovered')
                self.assertEqual(len(result['inventory']['assignments']), 1000)

    def test_recovery_status_cannot_hide_corruption_in_either_page(self):
        changes = {
            'duplicate IP': lambda rows: rows[-1].update(ip=rows[0]['ip']),
            'duplicate MAC': lambda rows: rows[-1].update(mac=rows[0]['mac']),
            'duplicate priority': lambda rows: rows[-1].update(pref=rows[0]['pref']),
            'bad priority type': lambda rows: rows[-1].update(pref=True),
            'bad priority band': lambda rows: rows[-1].update(pref=30000),
            'unknown WAN': lambda rows: rows[-1].update(wan='foreign'),
            'wrong table': lambda rows: rows[-1].update(table=999),
            'wrong WAN IP': lambda rows: rows[-1].update(wanIp='10.64.99.99'),
            'invalid client IP': lambda rows: rows[-1].update(ip='not-an-address'),
            'PPP overlap': lambda rows: rows[-1].update(ip='10.64.1.1'),
            'unknown status': lambda rows: rows[-1].update(wanStatus='unknown'),
            'missing status': lambda rows: rows[-1].pop('wanStatus'),
        }
        for name, change in changes.items():
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                vm = ReadOnlyVM(directory)
                vm.inventory['assignments'][0]['wanStatus'] = 'error'
                # Corruption in the final page must win over early-page pending.
                change(vm.inventory['assignments'])
                original = copy.deepcopy(vm.inventory)
                with self.assertRaises(ValueError) as failure:
                    ReferenceState(vm, 500, 1000).read('corrupt')
                self.assertNotIsInstance(failure.exception, PendingWorkload)
                self.assertEqual(vm.inventory, original)
                self.assertFalse((vm.out/'corrupt-state.json').exists())

    def test_known_session_recovery_is_pending_and_never_saved_as_baseline(self):
        for status in ('error', 'down', 'dialing'):
            for address in ('', '10.64.1.1'):
                with self.subTest(status=status, address=address), tempfile.TemporaryDirectory() as directory:
                    vm = ReadOnlyVM(directory)
                    session = vm.inventory['sessions'][0]
                    session.update(status=status, ip=address)
                    for row in vm.inventory['assignments']:
                        if row['wan'] == session['section']: row.update(wanStatus='error', wanIp=address)
                    original = copy.deepcopy(vm.inventory)
                    with self.assertRaisesRegex(PendingWorkload, 'reference sessions not ready: 1 recovery statuses'):
                        ReferenceState(vm, 500, 1000).read('recovering')
                    self.assertEqual(vm.inventory, original)
                    self.assertEqual(vm.pages, [('sessions', 0), ('assignments', 0), ('assignments', 500)])
                    self.assertFalse((vm.out/'recovering-state.json').exists())
                    with self.assertRaises(ValueError): reference_inventory(vm.inventory)
                    vm.inventory = workload(wan=500, lan=1000)[1]
                    recovered = ReferenceState(vm, 500, 1000).read('recovered')
                    reference_inventory(recovered['inventory'])

    def test_pending_sessions_cannot_hide_structural_or_binding_corruption(self):
        changes = {
            'wrong session table': lambda inv: inv['sessions'][-1].update(table=999),
            'unknown session': lambda inv: inv['sessions'][-1].update(section='foreign'),
            'duplicate section': lambda inv: inv['sessions'][-1].update(section=inv['sessions'][0]['section']),
            'duplicate PPP IP': lambda inv: inv['sessions'][-1].update(ip=inv['sessions'][1]['ip']),
            'duplicate PPP MAC': lambda inv: inv['sessions'][-1].update(mac=inv['sessions'][0]['mac']),
            'invalid nonempty IP': lambda inv: inv['sessions'][0].update(ip='bad'),
            'missing IP': lambda inv: inv['sessions'][0].pop('ip'),
            'disabled': lambda inv: inv['sessions'][0].update(autostart=False),
            'unknown session status': lambda inv: inv['sessions'][-1].update(status='unknown'),
            'unknown WAN': lambda inv: inv['assignments'][-1].update(wan='foreign'),
            'wrong binding table': lambda inv: inv['assignments'][-1].update(table=999),
            'wrong WAN IP': lambda inv: inv['assignments'][-1].update(wanIp='10.64.99.99'),
            'duplicate client IP': lambda inv: inv['assignments'][-1].update(ip=inv['assignments'][0]['ip']),
            'duplicate client MAC': lambda inv: inv['assignments'][-1].update(mac=inv['assignments'][0]['mac']),
            'duplicate priority': lambda inv: inv['assignments'][-1].update(pref=inv['assignments'][0]['pref']),
            'unknown binding status': lambda inv: inv['assignments'][-1].update(wanStatus='unknown'),
        }
        for name, change in changes.items():
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                vm = ReadOnlyVM(directory)
                session = vm.inventory['sessions'][0]; session.update(status='error', ip='')
                for row in vm.inventory['assignments']:
                    if row['wan'] == session['section']: row.update(wanStatus='error', wanIp='')
                change(vm.inventory)
                original = copy.deepcopy(vm.inventory)
                with self.assertRaises(ValueError) as failure:
                    ReferenceState(vm, 500, 1000).read('corrupt')
                self.assertNotIsInstance(failure.exception, PendingWorkload)
                self.assertEqual(vm.inventory, original)
                self.assertFalse((vm.out/'corrupt-state.json').exists())

    def test_later_binding_read_can_observe_valid_ip_while_session_read_is_recovering(self):
        with tempfile.TemporaryDirectory() as directory:
            vm = ReadOnlyVM(directory)
            session = vm.inventory['sessions'][0]; session.update(status='error', ip='')
            for row in vm.inventory['assignments']:
                if row['wan'] == session['section']: row.update(wanStatus='error', wanIp='10.64.99.1')
            original = copy.deepcopy(vm.inventory)
            with self.assertRaisesRegex(PendingWorkload, 'reference sessions not ready: 1 recovery statuses'):
                ReferenceState(vm, 500, 1000).read('cross-page')
            self.assertEqual(vm.inventory, original)
            self.assertFalse((vm.out/'cross-page-state.json').exists())
            for field, bad in [('wanIp', 'bad'), ('wanIp', None), ('wan', 'foreign'),
                    ('table', 999), ('wanStatus', 'bound'), ('wanStatus', 'unknown')]:
                vm.inventory = copy.deepcopy(original)
                affected = next(row for row in vm.inventory['assignments'] if row['wan'] == session['section'])
                affected[field] = bad
                with self.subTest(field=field, bad=bad), self.assertRaises(ValueError) as failure:
                    ReferenceState(vm, 500, 1000).read('corrupt')
                self.assertNotIsInstance(failure.exception, PendingWorkload)
            vm.inventory = copy.deepcopy(original)
            vm.inventory['sessions'][0].update(status='up', ip='10.64.99.2')
            with self.assertRaises(ValueError) as failure:
                ReferenceState(vm, 500, 1000).read('stable-mismatch')
            self.assertNotIsInstance(failure.exception, PendingWorkload)

    def test_unknown_status_alone_is_terminal_and_transport_timeout_is_pending(self):
        for status in ('unknown', 'missing', '', None, 'available'):
            with self.subTest(status=status), tempfile.TemporaryDirectory() as directory:
                vm = ReadOnlyVM(directory); vm.inventory['assignments'][-1]['wanStatus'] = status
                with self.assertRaises(ValueError) as failure:
                    ReferenceState(vm, 500, 1000).read('unknown')
                self.assertNotIsInstance(failure.exception, PendingWorkload)
        with tempfile.TemporaryDirectory() as directory:
            vm = ReadOnlyVM(directory)
            vm.run = lambda *args, **kwargs: subprocess.CompletedProcess('ubus', 249, b'', b'Request timed out')
            with self.assertRaisesRegex(PendingWorkload, 'unread response: timeout-agent'):
                ReferenceState(vm, 500, 1000).read('timeout')
            self.assertFalse((vm.out/'timeout-state.json').exists())

    def test_guard_native_and_scope_must_match_reference(self):
        for field, value in [('guard', None), ('guard', {'armed': True}), ('native', None),
                             ('native', {'rulesSafe': False}), ('backend', 'native')]:
            with self.subTest(field=field, value=value), tempfile.TemporaryDirectory() as directory:
                vm = ReadOnlyVM(directory); vm.info['agent'][field] = copy.deepcopy(value)
                with self.assertRaises(ValueError): ReferenceState(vm, 500, 1000).read('ready')
        for wan, lan in [(True, 1), (500, 1001), (501, 1000), (0, 1000)]:
            with self.assertRaises(ValueError): ReferenceState(None, wan, lan)


if __name__ == '__main__': unittest.main()
