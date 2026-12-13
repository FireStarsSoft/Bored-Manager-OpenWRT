import collections
import contextlib
import hashlib
import io
import json
import os
import pathlib
import runpy
import tempfile
import unittest
from unittest.mock import patch

MODULE = runpy.run_path(str(pathlib.Path(__file__).with_name('summarize-lcp.py')))
summarize = MODULE['summarize']
main = MODULE['main']


def row(event='Echo-Request', elapsed=1, identifier=7, device='bmr-wan', *, sid=9, magic=111):
    own, peer = '02:82:45:0a:00:65', '6a:ba:a2:1e:94:e8'
    reply = event in ('Echo-Reply', 'PADS', 'Terminate-Ack')
    result = dict(observedAtNs=1790964000000000000+int(elapsed*1e9), elapsedSeconds=elapsed,
        device=device, packetType=4 if reply else 3, sourceMac=peer if reply else own,
        targetMac=own if reply else peer, clientMac=own, section='r5101',
        direction='to-client' if reply else 'from-client', sid=sid,
        vlan=dict(source='inline', id=101, tci=101, tpid=0x8100),
        pppoeCode={'PADS': 0x65, 'PADT': 0xa7}.get(event, 0), event=event)
    if event not in ('PADS', 'PADT'):
        result.update(lcpCode={'Echo-Request': 9, 'Echo-Reply': 10, 'Terminate-Request': 5, 'Terminate-Ack': 6}[event],
                      identifier=identifier)
    if event.startswith('Echo-'): result['magic'] = magic
    return result


def fixture(root, rows, *, complete=True):
    run = root/'run'; run.mkdir()
    raw = b''.join((json.dumps(value)+'\n').encode() for value in rows)
    artifact = run/'cycle-1-lcp.jsonl'; artifact.write_bytes(raw)
    counts = collections.Counter(value['device'] for value in rows)
    capture = dict(complete=complete, maxBytes=MODULE['LIMIT'], maxSeconds=1800,
        records=len(rows), bytes=len(raw), inventoryWans=500, selectedWans=1, selectedSections=['r5101'], errors=[],
        interfaceRecords={name: counts[name] for name in MODULE['DEVICES']},
        socketStatistics={name: dict(packets=counts[name], drops=0) for name in MODULE['DEVICES']},
        stopped=True, identityUnchanged=True, endReason='controller-stop', truncated=False,
        lossFlagSeen=False, incompleteClose=False,
        artifact=dict(file=artifact.name, bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest()))
    report = dict(case='cold-boots', finishedAt='2026-10-02T17:56:00+00:00', complete=False, restored=True,
                  target='bm-scale-s500', ssh='127.0.0.1:2222', requestedLoad=dict(wan=500, lan=1000),
                  error='original cold forwarding failure', cycles=[dict(lcpCapture=capture)])
    (run/'result.json').write_text(json.dumps(report))
    return run, report, artifact


def save(run, report): (run/'result.json').write_text(json.dumps(report))


def echo(summary):
    return summary['cycles'][0]['wans'][0]['sessions'][0]['echo']


class LCPSummaryTests(unittest.TestCase):
    def test_standalone_and_existing_log_mode_preserve_diagnostic_provenance(self):
        for mode in ['lcp-only', 'log-only']:
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                run, report, _ = fixture(pathlib.Path(directory), [row(), row(device='bmr-tap1')])
                report.update(captureMode=mode, diagnostic=True, lcpCaptureRequested=True,
                    peerCaptureRequested=False, peerSessionsCaptureRequested=False, lcpSelectedSections=['r5101'])
                save(run, report); result = summarize(run)
                self.assertEqual(result['captureMode'], mode); self.assertTrue(result['captureProvenance']['verified'])
                self.assertFalse(result['acceptance']); self.assertTrue(result['diagnosticOnly'])
                self.assertFalse(result['coldComplete']); self.assertEqual(result['coldErrors']['error'], report['error'])

    def test_parent_mode_contradictions_and_standalone_missing_fields_refuse(self):
        wrong = [dict(captureMode='none'), dict(diagnostic=False), dict(lcpCaptureRequested=False),
                 dict(captureMode='lcp-only'), dict(lcpSelectedSections=['r5111'])]
        for changes in wrong:
            with self.subTest(changes=changes),tempfile.TemporaryDirectory() as directory:
                run,report,_=fixture(pathlib.Path(directory),[row(),row(device='bmr-tap1')]);report.update(changes);save(run,report)
                with self.assertRaises(ValueError):summarize(run)
        for observer in ['logCapture','bindingBeforeDhcp','peerCapture','peerSessionsCapture']:
            with self.subTest(observer=observer),tempfile.TemporaryDirectory() as directory:
                run,report,_=fixture(pathlib.Path(directory),[row(),row(device='bmr-tap1')])
                report.update(captureMode='lcp-only',diagnostic=True,lcpCaptureRequested=True,
                    peerCaptureRequested=False,peerSessionsCaptureRequested=False,lcpSelectedSections=['r5101'])
                report['cycles'][0][observer]={};save(run,report)
                with self.assertRaises(ValueError):summarize(run)

    def test_legacy_parent_missing_mode_stays_unknown_without_acceptance(self):
        with tempfile.TemporaryDirectory() as directory:
            run,_,_=fixture(pathlib.Path(directory),[row(),row(device='bmr-tap1')]);result=summarize(run)
        self.assertIsNone(result['captureMode']);self.assertFalse(result['captureProvenance']['verified'])
        self.assertIsNone(result['captureProvenance']['diagnostic'])
        self.assertFalse(result['acceptance']);self.assertTrue(result['diagnosticOnly'])
        self.assertIn('unknown',result['limitations'][0])

    def test_pairing_keeps_points_separate_sorts_time_and_allows_distinct_endpoint_magic(self):
        rows = [row('Echo-Reply', 2, magic=222), row('Echo-Request', 1)]
        rows += [row('Echo-Request', 1.1, device='bmr-tap1'), row('Echo-Reply', 2.1, device='bmr-tap1', magic=333)]
        with tempfile.TemporaryDirectory() as directory:
            run, _, _ = fixture(pathlib.Path(directory), rows)
            result = summarize(run)
        self.assertFalse(result['acceptance']); self.assertFalse(result['absenceProof'])
        self.assertEqual((result['target'], result['ssh']), ('bm-scale-s500', '127.0.0.1:2222'))
        self.assertEqual(result['requestedLoad'], dict(wan=500, lan=1000))
        self.assertFalse(result['coldComplete']); self.assertEqual(result['coldErrors']['error'], 'original cold forwarding failure')
        sessions = result['cycles'][0]['wans'][0]['sessions']
        self.assertEqual(len(sessions), 2)
        for session in sessions:
            self.assertEqual(session['echo']['observedPairs'], 1)
            self.assertEqual(session['echo']['unmatchedRequests'], 0)
            self.assertEqual(session['echo']['unmatchedReplies'], 0)
            self.assertEqual(session['directions']['from-client']['eventCounts'], {'Echo-Request': 1})
            self.assertEqual(session['directions']['from-client']['magicValues'], [111])
            self.assertEqual(session['echo']['senderMagicChanges'], 0)
        self.assertEqual(result['limits']['echoPairWindowSeconds'], 60)

    def test_reply_cannot_pair_across_points_or_outside_horizon(self):
        rows = [row(elapsed=1), row('Echo-Reply', 2, device='bmr-tap1'), row('Echo-Reply', 62)]
        with tempfile.TemporaryDirectory() as directory:
            run, _, _ = fixture(pathlib.Path(directory), rows)
            sessions = summarize(run)['cycles'][0]['wans'][0]['sessions']
        self.assertEqual(sum(value['echo']['observedPairs'] for value in sessions), 0)
        self.assertEqual(sum(value['echo']['unmatchedRequests'] for value in sessions), 1)
        self.assertEqual(sum(value['echo']['unmatchedReplies'] for value in sessions), 2)

    def test_other_sid_and_equal_time_ordering_remain_visible(self):
        rows = [row(elapsed=1), row('Echo-Reply', 1), row('Echo-Reply', 2, sid=10)]
        with tempfile.TemporaryDirectory() as directory:
            run, _, _ = fixture(pathlib.Path(directory), rows, complete=False)
            value = summarize(run)['cycles'][0]['wans'][0]['echo']
        self.assertEqual(value['observedPairs'], 1); self.assertEqual(value['equalTimePairs'], 1)
        self.assertEqual(value['unmatchedReplies'], 1)

    def test_empty_incomplete_capture_is_retained_without_an_absence_claim(self):
        with tempfile.TemporaryDirectory() as directory:
            run, _, _ = fixture(pathlib.Path(directory), [], complete=False)
            result = summarize(run)
        self.assertFalse(result['absenceProof']); self.assertFalse(result['cycles'][0]['captureComplete'])
        self.assertEqual(result['cycles'][0]['wans'][0]['records'], 0)
        self.assertTrue(result['cycles'][0]['restrictions'])

    def test_repeated_identifier_chooses_latest_request_and_retains_ambiguity(self):
        rows = [row(elapsed=1), row(elapsed=2), row('Echo-Reply', 3)]
        with tempfile.TemporaryDirectory() as directory:
            run, _, _ = fixture(pathlib.Path(directory), rows, complete=False)
            value = echo(summarize(run))
        self.assertEqual(value['observedPairs'], 1); self.assertEqual(value['ambiguousPairs'], 1)
        self.assertEqual(value['repeatedRequestIdentifiers'], 1); self.assertEqual(value['unmatchedRequests'], 1)
        self.assertEqual(value['observedDelaySeconds'], dict(min=1, max=1))

    def test_duplicate_reply_is_not_matched_twice(self):
        rows = [row(), row('Echo-Reply', 2), row('Echo-Reply', 3)]
        with tempfile.TemporaryDirectory() as directory:
            run, _, _ = fixture(pathlib.Path(directory), rows, complete=False)
            value = echo(summarize(run))
        self.assertEqual(value['observedPairs'], 1); self.assertEqual(value['unmatchedReplies'], 1)
        self.assertEqual(value['duplicateReplyCandidates'], 1); self.assertEqual(value['repeatedReplyIdentifiers'], 1)

    def test_changed_sender_magic_is_retained_without_claiming_a_restart(self):
        rows = [row(magic=111), row(elapsed=2, magic=222), row('Echo-Reply', 3, magic=333)]
        with tempfile.TemporaryDirectory() as directory:
            run, _, _ = fixture(pathlib.Path(directory), rows, complete=False)
            session = summarize(run)['cycles'][0]['wans'][0]['sessions'][0]
        self.assertEqual(session['directions']['from-client']['magicValues'], [111, 222])
        self.assertEqual(session['echo']['senderMagicChanges'], 1)
        self.assertEqual(session['echo']['ambiguousPairs'], 1)

    def test_reused_sid_is_split_at_boundaries_and_old_request_remains_unmatched(self):
        rows = [row(), row('PADT', 2), row('PADS', 3), row('Echo-Reply', 4), row(elapsed=5), row('Echo-Reply', 6)]
        with tempfile.TemporaryDirectory() as directory:
            run, _, _ = fixture(pathlib.Path(directory), rows, complete=False)
            sessions = summarize(run)['cycles'][0]['wans'][0]['sessions']
        self.assertEqual([value['observedSegment'] for value in sessions], [0, 1, 2])
        self.assertEqual(sessions[0]['echo']['unmatchedRequests'], 1)
        self.assertEqual(sessions[2]['echo']['unmatchedReplies'], 1)
        self.assertEqual(sessions[2]['echo']['observedPairs'], 1)

    def test_incomplete_capture_retains_restrictions_drops_and_original_error(self):
        with tempfile.TemporaryDirectory() as directory:
            run, report, _ = fixture(pathlib.Path(directory), [row()], complete=False)
            capture = report['cycles'][0]['lcpCapture']
            capture.update(endReason='time-limit', lossFlagSeen=True, truncated=True, errors=['collector expired'])
            capture['socketStatistics']['bmr-wan']['drops'] = 3; save(run, report)
            result = summarize(run); cycle = result['cycles'][0]
        self.assertFalse(cycle['captureComplete']); self.assertTrue(cycle['restrictions'])
        self.assertEqual(cycle['drops']['bmr-wan']['drops'], 3)
        self.assertEqual(result['coldErrors']['error'], 'original cold forwarding failure')
        self.assertFalse(result['acceptance'])

    def test_hash_truncation_and_unfinished_or_false_complete_reports_are_refused(self):
        for change in ['hash', 'truncated-row', 'unfinished', 'false-complete', 'limit', 'rows', 'escape']:
            with self.subTest(change=change), tempfile.TemporaryDirectory() as directory:
                run, report, artifact = fixture(pathlib.Path(directory), [row(), row(device='bmr-tap1')])
                capture = report['cycles'][0]['lcpCapture']
                if change == 'hash': capture['artifact']['sha256'] = '0'*64
                elif change == 'truncated-row':
                    raw = artifact.read_bytes().rstrip(b'\n'); artifact.write_bytes(raw)
                    capture['bytes'] = capture['artifact']['bytes'] = len(raw)
                    capture['artifact']['sha256'] = hashlib.sha256(raw).hexdigest()
                elif change == 'unfinished': report.pop('finishedAt')
                elif change == 'false-complete': capture['lossFlagSeen'] = True
                elif change == 'limit': capture['maxBytes'] += 1
                elif change == 'rows': capture['records'] = MODULE['MAX_ROWS']+1
                elif change == 'escape': capture['artifact']['file'] = '../outside.jsonl'
                save(run, report)
                with self.assertRaises(ValueError): summarize(run)

    def test_wrong_target_address_load_and_inventory_counts_are_refused(self):
        for change in ['target', 'ssh', 'missing-target', 'wan', 'lan', 'inventory', 'selected', 'boolean-selected']:
            with self.subTest(change=change), tempfile.TemporaryDirectory() as directory:
                run, report, _ = fixture(pathlib.Path(directory), [row()], complete=False)
                capture = report['cycles'][0]['lcpCapture']
                if change == 'target': report['target'] = 'bm-upgrade-acceptance'
                elif change == 'ssh': report['ssh'] = '127.0.0.1:2223'
                elif change == 'missing-target': report.pop('target')
                elif change == 'wan': report['requestedLoad']['wan'] = 499
                elif change == 'lan': report['requestedLoad']['lan'] = 999
                elif change == 'inventory': capture['inventoryWans'] = 499
                elif change == 'selected': capture['selectedWans'] = 2
                elif change == 'boolean-selected': capture['selectedWans'] = True
                save(run, report)
                with self.assertRaises(ValueError): summarize(run)

    def test_row_ceiling_boundary_without_a_large_fixture(self):
        with patch.dict(summarize.__globals__, MAX_ROWS=2):
            for count in [2, 3]:
                with self.subTest(count=count), tempfile.TemporaryDirectory() as directory:
                    rows = [row(device='bmr-wan' if index % 2 == 0 else 'bmr-tap1') for index in range(count)]
                    run, _, _ = fixture(pathlib.Path(directory), rows, complete=False)
                    if count == 2: self.assertEqual(summarize(run)['cycles'][0]['records'], 2)
                    else:
                        with self.assertRaises(ValueError): summarize(run)

    def test_malformed_payload_duplicate_keys_and_boolean_numbers_are_refused(self):
        for change in [lambda value: value.update(payload='forbidden'), lambda value: value.update(identifier=True),
                       lambda value: value.update(magic='unread'), lambda value: value['vlan'].update(id=102),
                       lambda value: value.update(elapsedSeconds=float('nan'))]:
            with self.subTest(change=change), tempfile.TemporaryDirectory() as directory:
                value = row(); change(value)
                run, _, _ = fixture(pathlib.Path(directory), [value], complete=False)
                with self.assertRaises(ValueError): summarize(run)
        with self.assertRaises(ValueError): MODULE['decode'](b'{"device":"a","device":"b"}')

    @unittest.skipUnless(os.name == 'posix', 'symlink support')
    def test_symlink_artifact_and_symlink_parent_are_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory); run, _, artifact = fixture(root, [row()], complete=False)
            real = root/'real.jsonl'; artifact.rename(real); artifact.symlink_to(real)
            with self.assertRaises(ValueError): summarize(run)
            alias = root/'alias'; alias.symlink_to(run, target_is_directory=True)
            with self.assertRaises(ValueError): summarize(alias)

    def test_input_mutation_during_analysis_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            run, _, artifact = fixture(pathlib.Path(directory), [row()], complete=False)
            real_read = summarize.__globals__['read_file']; calls = []
            def read(path):
                calls.append(str(path))
                if len(calls) == 3: artifact.write_bytes(artifact.read_bytes()+b'\n')
                return real_read(path)
            with patch.dict(summarize.__globals__, read_file=read), self.assertRaisesRegex(ValueError, 'changed during analysis'):
                summarize(run)

    def test_cli_creates_private_new_output_and_never_overwrites_or_writes_into_run(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory); run, _, _ = fixture(root, [row()], complete=False)
            output = root/'summary.json'
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(['--run', str(run), '--out', str(output)]), 0)
            self.assertFalse(json.loads(output.read_text())['acceptance'])
            original = output.read_bytes()
            for target in [output, run/'summary.json']:
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    main(['--run', str(run), '--out', str(target)])
            self.assertEqual(original, output.read_bytes())
            if os.name == 'posix': self.assertEqual(output.stat().st_mode & 0o777, 0o600)


def throughput_fixture(directory):
    """Real main + header producer, with external VM/socket/clock-label seams."""
    from test_throughput_peer import Harness, lcp_harness
    h=Harness(directory,managed=False,fault='state')
    with lcp_harness(h) as sockets:
        if h.execute()!=1 or h.report.get('error')!='ValueError: client identities/WANs/tables changed':
            raise AssertionError('actual failed throughput producer did not reach workload oracle')
        if not all(s.closed for s in sockets):raise AssertionError('local packet handles remain open')
    return h.out,h.report,h.out/'round-1/lcp.jsonl'


class ThroughputLCPSummaryTests(unittest.TestCase):
    def test_actual_throughput_failed_parent_and_distinct_magic_are_not_cold_acceptance(self):
        with tempfile.TemporaryDirectory() as d:
            run,report,artifact=throughput_fixture(d);result=summarize(run)
            self.assertFalse(result['throughputComplete']);self.assertFalse(result['acceptance'])
            self.assertFalse(result['absenceProof']);self.assertFalse(result['causalityProof'])
            self.assertNotIn('cycles',result);self.assertNotIn('coldComplete',result)
            self.assertEqual(result['captureMode'],'throughput-lcp');self.assertTrue(result['inputsUnchanged'])
            self.assertEqual(result['throughputErrors']['error'],report['error'])
            self.assertEqual(result['rounds'][0]['records'],4);self.assertTrue(result['rounds'][0]['captureComplete'])
            self.assertEqual(result['rounds'][0]['input']['sha256'],hashlib.sha256(artifact.read_bytes()).hexdigest())
            self.assertEqual(result['rounds'][0]['wans'][0]['echo']['observedPairs'],2)
            self.assertEqual(len(result['rounds'][0]['wans'][0]['sessions']),2)
            for group in result['rounds'][0]['wans'][0]['sessions']:
                self.assertEqual(group['echo']['observedPairs'],1)
                self.assertEqual(group['directions']['from-client']['magicValues'],[111])
                self.assertEqual(group['directions']['to-client']['magicValues'],[222])

    def test_actual_throughput_parent_capture_and_source_mutants_refuse_after_positive(self):
        import copy
        with tempfile.TemporaryDirectory() as d:
            run,original,artifact=throughput_fixture(d);self.assertEqual(summarize(run)['rounds'][0]['records'],4)
            parent_cases=[('complete',True,'completion'),('processesExited',False,'closed reference'),
                ('diagnostic',False,'closed reference'),('lcpCaptureRequested',False,'closed reference'),
                ('lcpCaptureWindowSeconds',120.0,'closed reference'),('captureLog',None,'closed reference'),
                ('captureResources',1,'closed reference'),('finishedAt',None,'timestamp'),
                ('finishedAt','2026-10-02T17:56:00','closed reference'),('elapsedClock','unknown','closed reference'),
                ('lcpSelectedSections',[['r5101']],'selection'),('lcpSelectedSections',['r5101','r5101'],'selection'),
                ('requestedLoad',dict(wan=499,lan=1000),'closed reference'),('cycles',[],'closed reference'),
                ('measuredClients',True,'traffic bounds'),('protocol','sctp','traffic bounds'),
                ('offeredMbpsPerStream',True,'pacing'),('repeats',0,'traffic bounds')]
            for key,value,message in parent_cases:
                with self.subTest(parent=key,value=value):
                    report=copy.deepcopy(original);report[key]=value;save(run,report)
                    with self.assertRaisesRegex(ValueError,message):summarize(run)
            capture_cases=[('complete',1,'closed bounded'),('maxSeconds',121,'closed bounded'),
                ('maxBytes',MODULE['LIMIT']+1,'closed bounded'),('snaplen',True,'closed bounded'),
                ('inventoryWans',499,'closed bounded'),('selectedWans',True,'closed bounded'),
                ('selectedSections',['r5111'],'closed bounded'),('stopped',False,'closed bounded'),
                ('incompleteClose',True,'closed bounded'),('truncated',True,'completion contradicts'),
                ('lossFlagSeen',True,'completion contradicts'),('identityUnchanged',False,'completion contradicts'),
                ('errors',['actual failure'],'completion contradicts'),('records',5,'row budget/count'),
                ('interfaceRecords',{'bmr-wan':1,'bmr-tap1':2},'point counts'),
                ('socketStatistics',{'bmr-wan':dict(packets=2,drops=1),'bmr-tap1':dict(packets=2,drops=0)},'completion contradicts')]
            for key,value,message in capture_cases:
                with self.subTest(capture=key,value=value):
                    report=copy.deepcopy(original);report['rounds'][0]['lcpCapture'][key]=value;save(run,report)
                    with self.assertRaisesRegex(ValueError,message):summarize(run)
            for name in ('throughput-vm.py','lcp_capture.py','elapsed_clock.py','summarize-lcp.py'):
                with self.subTest(source=name):
                    report=copy.deepcopy(original);report['toolHashes'][name]='0'*64;save(run,report)
                    with self.assertRaisesRegex(ValueError,'producer source differs'):summarize(run)
            report=copy.deepcopy(original);report['rounds'][0]['lcpCapture']['artifact']['file']='../lcp.jsonl';save(run,report)
            with self.assertRaisesRegex(ValueError,'fixed throughput capture artifact'):summarize(run)
            save(run,original);self.assertEqual(summarize(run)['rounds'][0]['records'],4)

    def test_actual_throughput_raw_prefix_refusals_and_cli_publication_keep_failure(self):
        import copy
        with tempfile.TemporaryDirectory() as d:
            run,original,artifact=throughput_fixture(d);raw=artifact.read_bytes()
            self.assertFalse(summarize(run)['throughputComplete'])
            rows=[json.loads(line) for line in raw.splitlines()]
            changes=[]
            for key,value,message in [('payload','SECRET','fields malformed'),('sid',True,'identity/time'),
                                      ('elapsedSeconds',120,'exceeds window'),('magic',True,'LCP header malformed')]:
                modified=copy.deepcopy(rows);modified[0][key]=value
                changes.append((b''.join((json.dumps(r)+'\n').encode() for r in modified),message))
            changes.append((raw.rstrip(b'\n'),'truncated throughput'))
            lines=raw.splitlines();lines[0]=lines[0][:-1]+b',"event":"Echo-Request"}'
            changes.append((b'\n'.join(lines)+b'\n','duplicate JSON key'))
            for body,message in changes:
                with self.subTest(message=message):
                    artifact.write_bytes(body);report=copy.deepcopy(original);capture=report['rounds'][0]['lcpCapture']
                    capture['bytes']=len(body);capture['artifact'].update(bytes=len(body),sha256=hashlib.sha256(body).hexdigest());save(run,report)
                    with self.assertRaisesRegex(ValueError,message):summarize(run)
            artifact.write_bytes(raw+b' ');save(run,original)
            with self.assertRaisesRegex(ValueError,'hash/bytes differ'):summarize(run)
            artifact.write_bytes(raw);save(run,original)
            output=pathlib.Path(d)/'summary.json'
            with contextlib.redirect_stdout(io.StringIO()):self.assertEqual(main(['--run',str(run),'--out',str(output)]),0)
            published=json.loads(output.read_text());self.assertFalse(published['throughputComplete'])
            self.assertFalse(published['acceptance']);self.assertEqual(published['rounds'][0]['records'],4)
            saved=output.read_bytes()
            with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):main(['--run',str(run),'--out',str(output)])
            self.assertEqual(output.read_bytes(),saved);self.assertEqual(artifact.read_bytes(),raw)
            self.assertFalse(summarize(run)['throughputComplete'])


if __name__ == '__main__': unittest.main()
