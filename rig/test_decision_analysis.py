"""Closed synthetic evidence only; no live targets or private archive inputs."""
import copy
import importlib.util
import json
import pathlib
import tempfile
import unittest
from unittest import mock

import decision_session as ds

spec = importlib.util.spec_from_file_location('decision_analysis', pathlib.Path(__file__).with_name('analyze-decision-trace.py'))
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)
BOOT = '12345678-1234-1234-1234-123456789abc'
MAC = '02:00:00:00:00:01'


def save(path, value):
    body = json.dumps(value, separators=(',', ':')).encode()
    path.write_bytes(body)
    return dict(path=str(path), bytes=len(body), sha256=ds.sha(body))


def decisions():
    wan = dict(name='r5101', state='error', usable=False, uptime=0, load=2, room=False,
               holders=[MAC, '02:00:00:00:00:02'], holderCount=2, errorSince=80,
               present=True, freePosition=None, cachedUsable=False)
    return [dict(kind='state-loaded', instance='rig_clients', stickyCount=1000, heldCount=0),
        dict(kind='bound-error-remap', instance='rig_clients', mac=MAC, ip='10.10.0.2',
             policyNow=100, grace=20, stickyBefore='r5101', boundBefore='r5101', selected='r5101',
             stickySource='saved-state', facts=dict(read=True, complete=True), wans=[wan]),
        dict(kind='bind', instance='rig_clients', mac=MAC, ip='10.10.0.2', policyNow=100, grace=20,
             branch='fallback', origin='lease', selected='r5102', boundAfter='r5102', result=True,
             causeSequence=2, decisionClass='bound-error-remap-followup', stickySource='saved-state',
             stickyBefore='r5101', wans=[wan], selectedInput=dict(name='r5102', load=1, room=True)),
        dict(kind='bind', instance='rig_clients', mac=MAC, ip='10.10.0.2', policyNow=101, grace=20,
             branch='fallback', origin='lease', selected='r5103', boundAfter='r5103', result=True,
             causeSequence=None, decisionClass='initial-saved-choice-fallback', stickySource='saved-state', wans=[])]


def fixture(root, rows=None, incomplete=False, pid=10):
    root = pathlib.Path(root)
    path = root / 'result.json'
    directory = ds.trace_commands(BOOT, pid, '200')['directory']
    source = dict(base='a'*64, patch='b'*64, template='c'*64)
    variant = dict(schema=1, case='sticky-decision-trace-build', complete=True, diagnostic=True, acceptance=False,
                   baseManifestSha256=source['base'], patchSha256=source['patch'], templateSha256=source['template'])
    variant_pin = save(root / 'variant.json', variant)
    rows = copy.deepcopy(decisions() if rows is None else rows)
    for i, row in enumerate(rows, 1):
        row.setdefault('sequence', i)
        row.update(schema=1, generation=f'{BOOT}:{pid}:200', mono=[i + 1, 0], wall=1000 + i)
    raw = b''.join(json.dumps(row, separators=(',', ':')).encode() + b'\n' for row in rows)
    attempted = max([row['sequence'] for row in rows] + [0])
    status = dict(schema=1, diagnostic=True, acceptance=False, generation=dict(bootId=BOOT, pid=pid,
        startTicks='200', directory=directory, sourceClass='diagnostic-variant'), pins=source,
        clock='CLOCK_MONOTONIC', policyClock='caller ctx.now (wall seconds)', limits=ds.TRACE_LIMITS,
        beganMono=[1, 0], endedMono=[100, 0], beganWall=1000, endedWall=2000,
        attempted=attempted, stored=len(rows), bytes=len(raw), dropped=attempted-len(rows), snapshotIncomplete=0,
        oversize=0, writeErrors=0, metadataErrors=0, cleanupErrors=0, lastError=None,
        state='capacity' if incomplete else 'sealed', complete=not incomplete)
    if incomplete and status['dropped'] == 0:
        status.update(attempted=attempted+1, dropped=1)
    status_body = json.dumps(status, separators=(',', ':')).encode()
    identity = b'1:11:0:700\n1:12:0:600\n1:13:0:600\n'
    commands = []
    for i, (label, body) in enumerate(zip(['identity-before', 'status-before', 'records', 'status-after', 'identity-after'],
                                        [identity, status_body, raw, status_body, identity])):
        artifact = root / f'{i:04d}-trace-0-{label}.stdout'
        artifact.write_bytes(body)
        commands.append(dict(label='trace-0-'+label, state='finished', exit=0, cleanup=dict(stopped=True, errors=[]),
                             stdout=dict(path=str(artifact), bytes=len(body), sha256=ds.sha(body), truncated=False)))
    summary = ds.trace_summary(status_body, raw, BOOT, pid, '200', source)
    baseline_pin = save(root / 'before.json', dict(snapshot=dict(boot=BOOT+'\n'), inventory=dict(assignments=[
        dict(mac=MAC, ip='10.10.0.2', wan='r5101', table=101)])))
    report = dict(schema=1, case='sticky-decision-window', state='closed', complete=False,
        diagnostic=True, acceptance=False, coldAccepted=False, target='bm-scale-s500', ssh='127.0.0.1:2222',
        startedAt='1970-01-01T00:16:39+00:00', finishedAt='1970-01-01T00:33:21+00:00',
        error='original strict mapping failed', innerComplete=False, traceComplete=not incomplete,
        moduleRestored=True, originalWorkloadRestored=False, commands=commands,
        toolHashes={'decision_session.py': reader.sources()['decoder']['sha256']},
        moduleSession=dict(pins=dict(boot=BOOT)), inputs=dict(variantProof=variant_pin, before=baseline_pin),
        variant=dict(baseManifestSha256=source['base'], variantReportSha256=variant_pin['sha256']),
        traceCollections=[[dict(directory=directory, complete=summary['complete'], diagnostic=True, acceptance=False, summary=summary)]],
        **{key: True for key in reader.PROVENANCE})
    pin = save(path, report)
    return path, report, pin


class AnalysisTests(unittest.TestCase):
    def read(self, path, report, baseline=False):
        pin = save(path, report)
        return reader.analyze(path, pin['sha256'], baseline)

    def test_rule_loss_and_stray_context_retained_without_claiming_choices(self):
        rows=[dict(kind='kernel-rule-stray',instance='rig_clients',mac=MAC,ip='10.10.0.2',
            policyNow=99,grace=20,boundBefore='r5101',boundAfter=None,ruleSource='pass-scoped-rule',
            previousRule=dict(pref=20000,cidr='10.10.0.2/32',table=101),
            rule=dict(pref=20000,cidr='10.10.0.2/32',table=101),resolvedWan=None,
            rejectReason='no-table-owner',ownedRuleObserved=True,removeAttempted=True,removeResult=False),
            dict(kind='kernel-ownership-loss',instance='rig_clients',mac=MAC,ip='10.10.0.2',
            policyNow=100,grace=20,boundBefore='r5101',boundAfter=None,ruleSource='pass-scoped-rule',
            previousRule=dict(pref=20000,cidr='10.10.0.2/32',table=101),rule=None,resolvedWan=None,
            rejectReason='no-scoped-rule-in-pass',ownedRuleObserved=False,removeAttempted=False,removeResult=None)]
        with tempfile.TemporaryDirectory() as root:
            path,report,pin=fixture(root,rows)
            result=reader.analyze(path,pin['sha256'],True)
            self.assertTrue(result['analysisComplete'],result['errors'])
            timeline=result['traces'][0]['timeline']
            for observed,expected in zip(timeline,rows):
                for field,value in expected.items():self.assertEqual(observed[field],value)
            self.assertEqual(result['clients'],[])
            self.assertFalse(result['acceptance']);self.assertFalse(result['coldAccepted'])
            self.assertIn('do not prove',result['interpretation'])

    def test_failed_window_observations_cause_grace_holders_and_choices(self):
        with tempfile.TemporaryDirectory() as root:
            path, report, pin = fixture(root)
            result = reader.analyze(path, pin['sha256'], True)
            self.assertTrue(result['analysisComplete'], result['errors'])
            self.assertFalse(result['window']['complete'])
            self.assertEqual(result['window']['error'], 'original strict mapping failed')
            self.assertFalse(result['acceptance']); self.assertFalse(result['coldAccepted']); self.assertFalse(result['vmAccess'])
            timeline = result['traces'][0]['timeline']
            self.assertEqual(timeline[2]['recordedCauseLink'], 'matched')
            self.assertEqual(timeline[1]['policyTimerComparisons'][0], dict(wan='r5101', policyElapsed=20, graceComparison='at-or-beyond'))
            self.assertEqual(timeline[1]['wans'][0]['holderCount'], 2)
            self.assertEqual(timeline[1]['wans'][0]['holders'][0], MAC)
            self.assertEqual(result['observedCounts']['decisionClass']['initial-saved-choice-fallback'], 1)
            client = result['clients'][0]
            self.assertTrue(client['firstChoiceDiffersFromBaseline'])
            self.assertEqual(client['differences'][0]['before'], 'r5102')
            self.assertEqual(client['differences'][0]['after'], 'r5103')
            self.assertEqual(client['observations'], 2)

    def test_cap_and_missing_cause_are_explicit_not_absence(self):
        with tempfile.TemporaryDirectory() as root:
            row = decisions()[2]; row['sequence'] = 3
            path, report, pin = fixture(root, [row], True)
            result = reader.analyze(path, pin['sha256'])
            self.assertTrue(result['analysisComplete'], result['errors'])
            self.assertFalse(result['tracesComplete'])
            self.assertEqual(result['traces'][0]['summary']['status']['dropped'], 2)
            self.assertEqual(result['traces'][0]['timeline'][0]['recordedCauseLink'], 'missing')
            self.assertIsNone(result['clients'][0]['firstChoiceDiffersFromBaseline'])

    def test_missing_raw_hash_corruption_unsealed_and_identity_drift_refuse(self):
        for failure in ('missing', 'corrupt', 'unsealed', 'identity', 'summary', 'truncated'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as root:
                path, report, pin = fixture(root)
                if failure == 'missing':
                    pathlib.Path(report['commands'][2]['stdout']['path']).unlink()
                elif failure == 'corrupt':
                    pathlib.Path(report['commands'][2]['stdout']['path']).write_bytes(b'foreign')
                elif failure == 'truncated':
                    report['commands'][2]['stdout']['truncated'] = True
                elif failure == 'summary':
                    report['traceCollections'][0][0]['summary']['records'] += 1
                elif failure == 'identity':
                    body = b'1:11:0:700\n1:12:0:600\n1:99:0:600\n'
                    row = report['commands'][4]['stdout']; pathlib.Path(row['path']).write_bytes(body)
                    row.update(bytes=len(body), sha256=ds.sha(body))
                else:
                    status = report['traceCollections'][0][0]['summary']['status']
                    status.update(state='active', complete=False, endedMono=None, endedWall=None)
                    body = json.dumps(status, separators=(',', ':')).encode()
                    for i in (1, 3):
                        row = report['commands'][i]['stdout']; pathlib.Path(row['path']).write_bytes(body)
                        row.update(bytes=len(body), sha256=ds.sha(body))
                    report['traceCollections'][0][0]['summary']['statusSha256'] = ds.sha(body)
                result = self.read(path, report)
                self.assertFalse(result['analysisComplete'])
                self.assertIsNone(result['observedCounts'])
                self.assertIsNone(result['observedRows'])
                self.assertTrue(result['collections'][0]['analysisError'])
                if failure == 'unsealed':
                    self.assertEqual(result['collections'][0]['rawStatus']['state'], 'active')
                    self.assertFalse(result['collections'][0]['rawStatusValidated'])

    def test_report_must_be_closed_pinned_and_decoder_exact(self):
        for field, value in [('state', 'running'), ('acceptance', True), ('complete', None), ('finishedAt', None),
                             ('toolHashes', {'decision_session.py': 'f'*64})]:
            with self.subTest(field=field), tempfile.TemporaryDirectory() as root:
                path, report, _ = fixture(root); report[field] = value
                result = self.read(path, report)
                self.assertFalse(result['analysisComplete']); self.assertIsNone(result['observedCounts'])
                self.assertIsNone(result['observedRows'])

    def test_validated_empty_trace_has_zero_observed_rows(self):
        with tempfile.TemporaryDirectory() as root:
            path, report, pin = fixture(root, rows=[])
            result = reader.analyze(path, pin['sha256'])
            self.assertTrue(result['analysisComplete'], result['errors'])
            self.assertTrue(result['tracesComplete'])
            self.assertEqual(result['observedRows'], 0)
            self.assertEqual(result['observedCounts']['kind'], {})
        with tempfile.TemporaryDirectory() as root:
            path, _, _ = fixture(root)
            self.assertFalse(reader.analyze(path, '0'*64)['analysisComplete'])

    def test_missing_and_error_collections_never_report_zero_observations(self):
        for collections in ([], [[]], [[dict(directory=ds.trace_commands(BOOT, 10, '200')['directory'],
                                              complete=False, error='collector read failed')]]):
            with tempfile.TemporaryDirectory() as root:
                path, report, _ = fixture(root); report['traceCollections'] = collections
                result = self.read(path, report)
                self.assertFalse(result['analysisComplete']); self.assertIsNone(result['observedCounts'])

    def test_duplicate_read_deduplicates_observed_decisions(self):
        with tempfile.TemporaryDirectory() as root:
            path, report, _ = fixture(root)
            report['traceCollections'].append(copy.deepcopy(report['traceCollections'][0]))
            result = self.read(path, report)
            self.assertTrue(result['analysisComplete'], result['errors'])
            self.assertEqual(len(result['traces']), 1); self.assertEqual(result['observedRows'], 4)
            self.assertTrue(result['collections'][1]['duplicateObservation'])

    def test_choice_difference_references_last_actual_observation(self):
        with tempfile.TemporaryDirectory() as root:
            rows = decisions(); rows.insert(3, copy.deepcopy(rows[2]))
            path, report, pin = fixture(root, rows)
            result = reader.analyze(path, pin['sha256'])
            self.assertTrue(result['analysisComplete'], result['errors'])
            self.assertEqual(result['clients'][0]['differences'][0]['previous']['row'], 3)

    def test_valid_trace_then_output_capped_trace_counts_only_retained_rows(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            path, report, pin = fixture(root)
            first = reader.analyze(path, pin['sha256'])
            raw_rows = [ds.decode(row) for row in pathlib.Path(report['commands'][2]['stdout']['path']).read_bytes().splitlines()]
            choices = reader.observations(raw_rows, 0)[2]
            first_cost = len(reader.bounded_json(first['traces'][0])) + len(reader.bounded_json(choices))
            second_root = root/'second'; second_root.mkdir()
            _, second, _ = fixture(second_root, pid=11)
            for command in second['commands']:
                command['label'] = command['label'].replace('trace-0-', 'trace-1-')
            report['commands'].extend(second['commands'])
            report['traceCollections'][0].extend(second['traceCollections'][0])
            with mock.patch.object(reader, 'MAX_OUTPUT', 2*first_cost+2):
                result = self.read(path, report)
            self.assertFalse(result['analysisComplete'])
            self.assertEqual(result['observedRows'], 4)
            self.assertEqual(len(result['traces']), 1)
            self.assertEqual(result['observedCounts']['kind']['bind'], 2)
            self.assertIn('timeline reserve', result['collections'][1]['analysisError'])

    def test_rows_input_output_and_structural_bounds(self):
        for constant, cap in [('MAX_ROWS', 2), ('MAX_INPUT', 10), ('MAX_OUTPUT', 100)]:
            with self.subTest(constant=constant), tempfile.TemporaryDirectory() as root:
                path, report, pin = fixture(root)
                with mock.patch.object(reader, constant, cap):
                    result = reader.analyze(path, pin['sha256'])
                self.assertFalse(result['analysisComplete'])
        with self.assertRaises(ValueError): reader.structure({'holders': ['x']*129})
        with self.assertRaises(ValueError): reader.bounded_json({'x': 'x'*100}, cap=20)

    def test_baseline_boot_identity_and_source_drift(self):
        with tempfile.TemporaryDirectory() as root:
            path, report, pin = fixture(root)
            baseline = pathlib.Path(report['inputs']['before']['path'])
            report['inputs']['before'] = save(baseline, dict(snapshot=dict(boot='foreign'), inventory=dict(assignments=[])))
            self.assertFalse(self.read(path, report, True)['analysisComplete'])
        with tempfile.TemporaryDirectory() as root:
            path, _, pin = fixture(root)
            original = reader.sources()
            changed = copy.deepcopy(original); changed['reader']['sha256'] = 'f'*64
            with mock.patch.object(reader, 'sources', side_effect=[original, changed]):
                result = reader.analyze(path, pin['sha256'])
            self.assertFalse(result['analysisComplete'])
            self.assertIn('source changed', result['errors'][-1])

    def test_paths_symlink_escape_and_exclusive_output(self):
        with tempfile.TemporaryDirectory() as root:
            path, report, pin = fixture(root)
            out = pathlib.Path(root)/'analysis.json'
            args = ['--report', str(path), '--report-sha256', pin['sha256'], '--out', str(out)]
            self.assertEqual(reader.main(args), 0)
            self.assertTrue(json.loads(out.read_bytes())['analysisComplete'])
            with self.assertRaises(FileExistsError): reader.main(args)
            with tempfile.TemporaryDirectory() as outside:
                foreign = pathlib.Path(outside)/'identity'; foreign.write_bytes(pathlib.Path(report['commands'][0]['stdout']['path']).read_bytes())
                report['commands'][0]['stdout']['path'] = str(foreign)
                self.assertFalse(self.read(path, report)['analysisComplete'])
            if hasattr(pathlib.Path, 'symlink_to'):
                identity = pathlib.Path(report['commands'][4]['stdout']['path'])
                target = identity.with_suffix('.target'); identity.rename(target)
                try:
                    identity.symlink_to(target)
                except OSError:
                    return
                report['commands'][0]['stdout']['path'] = str(pathlib.Path(root)/'0000-trace-0-identity-before.stdout')
                self.assertFalse(self.read(path, report)['analysisComplete'])

    def test_dotdot_artifact_and_output_are_refused_before_access(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            window = root/'window'; window.mkdir()
            sibling = root/'sibling'; sibling.mkdir()
            path, report, pin = fixture(window)
            original = pathlib.Path(report['commands'][0]['stdout']['path'])
            (sibling/'identity.stdout').write_bytes(original.read_bytes())
            report['commands'][0]['stdout']['path'] = str(window/'..'/'sibling'/'identity.stdout')
            result = self.read(path, report)
            self.assertFalse(result['analysisComplete'])
            self.assertIn('path traversal', result['collections'][0]['analysisError'])
            self.assertIsNone(result['observedRows'])
            out = window/'..'/'escaped-analysis.json'
            with mock.patch.object(reader, 'analyze') as analyze, self.assertRaises(SystemExit):
                reader.main(['--report', str(path), '--report-sha256', pin['sha256'], '--out', str(out)])
            analyze.assert_not_called()
            self.assertFalse((root/'escaped-analysis.json').exists())


if __name__ == '__main__': unittest.main()
