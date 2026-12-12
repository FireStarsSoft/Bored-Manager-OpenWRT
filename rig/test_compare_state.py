import contextlib
import copy
import hashlib
import io
import json
import os
import pathlib
import runpy
import tempfile
import unittest
from unittest.mock import patch

import compare_state
from cold_boot import restored_proof
from test_cold_boot import state
from test_network_window import workload

RIG = pathlib.Path(__file__).parent
MAIN = runpy.run_path(str(RIG/'compare-state.py'))['main']


def captured(epoch=0, wan=2, lan=4, remap=True):
    value = state(epoch)
    kernel, inventory = workload(epoch, wan=wan, lan=lan)
    value['snapshot'].update(kernel); value['inventory'] = inventory
    value['infos'] = dict(pppoe=dict(read=True, complete=True, auditing=None, blind=None),
        wanbind=dict(read=True, complete=True, auditing=None, blind=None, configured=[dict(
            id='rig_clients', sticky=True, remap=remap, clientsPerWan=2, wanErrorGrace=20)]))
    return value


def moved_state():
    value = captured(1)
    for index, target in [(0, 1), (1, 0)]:
        row = value['inventory']['assignments'][index]
        wan = value['inventory']['sessions'][target]
        original = f"{row['pref']}: from {row['ip']} lookup {row['table']}"
        row.update(wan=wan['section'], table=wan['table'], wanIp=wan['ip'], assignedAt=1700000000+index)
        value['snapshot']['rules'] = value['snapshot']['rules'].replace(original,
            f"{row['pref']}: from {row['ip']} lookup {row['table']}")
    return value


def ready_page(value):
    return dict(sessions=copy.deepcopy(value['inventory']['sessions']), offset=0, limit=500, total=2,
                filtered=2, capped=False, truncated=False, blind=None, read=True, complete=True, auditing=None)


class CompareStateTests(unittest.TestCase):
    def call(self, before=None, after=None, *, ready=None, prepare=None, hook=None, extra=()):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory); out = root/'output'
            values = dict(before=captured() if before is None else before, after=captured(1) if after is None else after)
            if ready is not None: values['ready-sessions'] = ready
            argv = ['--wan', '2', '--lan', '4', '--out', str(out), *extra]
            paths = {}
            for name, value in values.items():
                path = root/(name+'.json'); path.write_text(json.dumps(value), encoding='utf-8'); paths[name] = path
                argv.extend(['--'+name, str(path), '--'+name+'-sha256', hashlib.sha256(path.read_bytes()).hexdigest()])
            if prepare: prepare(root, paths, argv)
            manager = hook(root, paths) if hook else contextlib.nullcontext()
            with manager, contextlib.redirect_stdout(io.StringIO()): code = MAIN(argv)
            result = json.loads((out/'result.json').read_bytes())
            retained = {name: (out/(name+'.json')).read_bytes() for name in values if (out/(name+'.json')).exists()}
            return code, result, retained

    def test_real_cli_matches_existing_cold_oracle_and_keeps_nonacceptance_scope(self):
        before, after = captured(), captured(1)
        code, result, retained = self.call(before, after)
        self.assertEqual(code, 0); self.assertTrue(result['complete']); self.assertTrue(result['strictRestored'])
        self.assertEqual(result['comparison']['strictColdRestoration']['proof'], restored_proof(before, after))
        self.assertTrue(result['inputsUnchanged']); self.assertTrue(result['sourceUnchanged'])
        for key in ('acceptance', 'workloadVerified', 'guestBootQualified', 'liveReads'): self.assertIs(result[key], False)
        self.assertEqual(json.loads(retained['before']), before)
        self.assertEqual(set(result['toolSources']), set(compare_state.SOURCE_FILES))

    def test_completed_diff_records_real_moves_without_relaxing_strict_restoration(self):
        after = moved_state()
        code, result, _ = self.call(after=after)
        self.assertEqual(code, 0); self.assertTrue(result['complete']); self.assertFalse(result['strictRestored'])
        comp = result['comparison']; diagnostic = comp['configuredRemapKernel']
        self.assertEqual(len(comp['mappingChanges']), 2)
        self.assertEqual(comp['clientFields']['wan']['changedCount'], 2)
        self.assertEqual(len(diagnostic['proof']['movedClients']), 2)
        self.assertTrue(diagnostic['available']); self.assertTrue(diagnostic['valid']); self.assertTrue(diagnostic['allowRemap'])
        self.assertIn('identities/WANs/tables changed', comp['strictColdRestoration']['error'])
        self.assertEqual(comp['mappingChanges'][0]['after'], after['inventory']['assignments'][0])
        self.assertEqual(comp['assignmentTimes'], [dict(unix=1700000000, clients=1), dict(unix=1700000001, clients=1)])

    def test_disabled_unknown_changed_or_unfenced_policy_never_becomes_allowed_remap(self):
        before, after = captured(remap=False), moved_state()
        after['infos']['wanbind']['configured'][0]['remap'] = False
        comp = compare_state.compare(before, after, 2, 4)
        self.assertFalse(comp['configuredRemapKernel']['valid']); self.assertFalse(comp['configuredRemapKernel']['allowRemap'])
        for change in (lambda x: x.pop('infos'), lambda x: x['infos']['wanbind'].update(configured=None),
                       lambda x: x['infos']['wanbind']['configured'][0].update(remap=False),
                       lambda x: x['snapshot'].update(config='changed config')):
            after = moved_state(); change(after)
            diagnostic = compare_state.compare(captured(), after, 2, 4)['configuredRemapKernel']
            self.assertFalse(diagnostic['available']); self.assertIsNone(diagnostic['valid']); self.assertIsNone(diagnostic['allowRemap'])

    def test_foreign_rule_change_is_a_failed_kernel_comparison_not_a_pass(self):
        after = captured(1); after['snapshot']['rules'] += '\n100: from 192.0.2.1 lookup 99'
        code, result, _ = self.call(after=after)
        self.assertEqual(code, 0); self.assertFalse(result['strictRestored'])
        self.assertFalse(result['comparison']['configuredRemapKernel']['valid'])
        self.assertIn('foreign rule order changed', result['comparison']['configuredRemapKernel']['error'])

    def test_missing_optional_fields_remain_unknown_and_same_boot_is_not_cold_restored(self):
        code, result, _ = self.call(after=captured())
        self.assertEqual(code, 0); self.assertFalse(result['strictRestored'])
        self.assertIn('different, readable guest boot ID', result['comparison']['strictColdRestoration']['error'])
        host = result['comparison']['clientFields']['host']
        self.assertFalse(host['known']); self.assertIsNone(host['changedCount']); self.assertEqual(host['unreadOrUnmatched'], 4)

    def test_half_partial_null_audit_and_invalid_kernel_inputs_do_not_become_zero_counts(self):
        changes = (lambda x: x['snapshot'].update(rules=None), lambda x: x['inventory']['assignments'].pop(),
                   lambda x: x['inventory']['sessions'][0].update(status='dialing', ip=''),
                   lambda x: x['infos']['pppoe'].update(complete=False, auditing={'done': 0}),
                   lambda x: x['infos']['wanbind'].update(read=False), lambda x: x.update(inventory=None),
                   lambda x: x.update(snapshot=None), lambda x: x['snapshot'].update(boot='unread'),
                   lambda x: x['inventory']['sessions'].__setitem__(0, None),
                   lambda x: x['inventory']['assignments'][0].update(mac='unread'),
                   lambda x: x['snapshot'].update(rules=x['snapshot']['rules'].replace('20000: from 10.10.0.1 lookup 10101', '')))
        for change in changes:
            after = captured(1); change(after)
            code, result, _ = self.call(after=after)
            self.assertEqual(code, 1); self.assertFalse(result['complete']); self.assertIsNone(result['comparison'])
            self.assertIsNone(result['strictRestored']); self.assertIn('error', result)

    def test_readiness_page_reconstructs_a_second_address_change_without_causal_claim(self):
        ready = ready_page(captured(2))
        code, result, retained = self.call(ready=ready)
        self.assertEqual(code, 0); comp = result['comparison']['readyToAfter']
        self.assertTrue(comp['identitiesUnchanged']); self.assertEqual(len(comp['addressChanges']), 2)
        self.assertEqual(comp['addressChanges'][0]['readyIp'], ready['sessions'][0]['ip'])
        self.assertEqual(comp['addressChanges'][0]['afterIp'], captured(1)['inventory']['sessions'][0]['ip'])
        self.assertIsNone(comp['addressChanges'][0]['readyUptime'])
        self.assertEqual(json.loads(retained['ready-sessions']), ready)

    def test_incomplete_or_ambiguous_readiness_capture_refuses_completed_comparison(self):
        for change in (lambda x: x.update(capped=True), lambda x: x.update(complete=False),
                       lambda x: x.pop('truncated'), lambda x: x.update(offset=1), lambda x: x.update(total=1),
                       lambda x: x['sessions'].__setitem__(0, None),
                       lambda x: x['sessions'][1].update(ip=x['sessions'][0]['ip'])):
            page = ready_page(captured(2)); change(page)
            code, result, _ = self.call(ready=page)
            self.assertEqual(code, 1); self.assertFalse(result['complete']); self.assertIsNone(result['strictRestored'])

    def test_wrong_pin_duplicate_json_and_nonfinite_input_are_retained_as_errors(self):
        def wrong(root, paths, argv): argv[argv.index('--after-sha256')+1] = '0'*64
        code, result, _ = self.call(prepare=wrong)
        self.assertEqual(code, 1); self.assertIn('SHA-256 pin differs', result['error'])
        for body in (b'{"snapshot":null,"snapshot":null}', b'{"number":NaN}'):
            def replace(root, paths, argv):
                paths['after'].write_bytes(body); argv[argv.index('--after-sha256')+1] = hashlib.sha256(body).hexdigest()
            code, result, _ = self.call(prepare=replace)
            self.assertEqual(code, 1); self.assertIsNone(result['comparison'])

    def test_closing_input_drift_invalidates_the_computed_verdict_and_retains_original_bytes(self):
        actual = compare_state.compare
        def hook(root, paths):
            def drift(*args):
                value = actual(*args); paths['after'].write_text('{"different":true}')
                return value
            return patch.dict(MAIN.__globals__, compare=drift)
        code, result, retained = self.call(hook=hook)
        self.assertEqual(code, 1); self.assertFalse(result['inputsUnchanged']); self.assertIsNone(result['strictRestored'])
        self.assertEqual(json.loads(retained['after']), captured(1))

    def test_closing_actual_copied_source_drift_refuses_completion(self):
        actual = compare_state.compare
        def hook(root, paths):
            source = root/'sources'; source.mkdir()
            for name in compare_state.SOURCE_FILES: (source/name).write_bytes((RIG/name).read_bytes())
            def drift(*args):
                value = actual(*args); path = source/'vm_boot.py'; path.write_bytes(path.read_bytes()+b'\n# changed source\n')
                return value
            stack = contextlib.ExitStack(); stack.enter_context(patch.object(compare_state, 'RIG', source))
            stack.enter_context(patch.dict(MAIN.__globals__, compare=drift)); return stack
        code, result, _ = self.call(hook=hook)
        self.assertEqual(code, 1); self.assertTrue(result['inputsUnchanged']); self.assertFalse(result['sourceUnchanged'])
        self.assertIsNone(result['strictRestored']); self.assertIn('SHA-256 pin differs', result['error'])

    def test_reader_bounds_and_identity_replacement_without_body_change(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory); path = root/'input'; path.write_bytes(b'original')
            body, pin = compare_state.read_file(path)
            replacement = root/'replacement'; replacement.write_bytes(body); os.replace(replacement, path)
            with self.assertRaisesRegex(ValueError, 'identity changed'): compare_state.recheck([pin])
            empty = root/'empty'; empty.write_bytes(b'')
            with self.assertRaises(ValueError): compare_state.read_file(empty)
            large = root/'large'; large.write_bytes(b'x'*(compare_state.MAX_BYTES+1))
            with self.assertRaisesRegex(ValueError, 'within4MiB'): compare_state.read_file(large)

    def test_real_hardlinked_file_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory); path = root/'input'; path.write_bytes(b'original')
            try: os.link(path, root/'hardlink')
            except PermissionError as error:
                if os.name != 'nt': raise
                self.skipTest('Windows hardlink creation permission unavailable; mandatory on POSIX: '+str(error))
            with self.assertRaisesRegex(ValueError, 'without links'): compare_state.read_file(path)

    def test_redirected_parent_or_input_path_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory); actual = root/'actual'; actual.mkdir(); (actual/'input').write_bytes(b'original')
            link = root/'linked'
            try: link.symlink_to(actual, target_is_directory=True)
            except OSError as error: self.skipTest('local symlink permission unavailable: '+str(error))
            with self.assertRaisesRegex(ValueError, 'redirected'): compare_state.read_file(link/'input')

    def test_output_collision_and_half_readiness_flags_refuse_without_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            out = pathlib.Path(directory)/'exists'; out.mkdir(); marker = out/'keep'; marker.write_text('retained')
            argv = ['--before', 'unused', '--before-sha256', '0'*64, '--after', 'unused', '--after-sha256', '0'*64, '--out', str(out)]
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit): MAIN(argv)
            self.assertEqual(marker.read_text(), 'retained')
            argv[-1] = str(out.parent/'new'); argv.extend(['--ready-sessions', 'unused'])
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit): MAIN(argv)
            self.assertFalse((out.parent/'new').exists())

    def test_real500_1000_fixture_keeps_the_last_client_and_all_ready_address_changes(self):
        before, after = captured(wan=500, lan=1000), captured(1, wan=500, lan=1000)
        ready = ready_page(captured(2, wan=500, lan=1000)); ready.update(total=500, filtered=500)
        comp = compare_state.compare(before, after, 500, 1000, ready)
        self.assertEqual(comp['clientCountAfter'], 1000); self.assertEqual(len(comp['readyToAfter']['addressChanges']), 500)
        self.assertEqual(comp['capacityAfter'], {2: 500}); self.assertTrue(comp['strictColdRestoration']['restored'])
        after['inventory']['assignments'][-1]['ip'] = '10.10.7.254'
        with self.assertRaisesRegex(ValueError, 'owned kernel rule'): compare_state.compare(before, after, 500, 1000)


if __name__ == '__main__':
    unittest.main()
