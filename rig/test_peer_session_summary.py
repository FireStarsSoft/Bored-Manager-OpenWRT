import base64
import contextlib
import copy
import hashlib
import io
import json
import pathlib
import runpy
import tempfile
import unittest
import zlib
from unittest.mock import patch

import peer_sessions

MODULE = runpy.run_path(str(pathlib.Path(__file__).with_name('summarize-peer-sessions.py')))
summarize,main,summary_bytes = [MODULE[key] for key in ['summarize','main','summary_bytes']]
WALL = 1790964000000000000
CALLER = '02:82:45:0a:00:65'


def session(ifname='ppp1',ip='10.64.1.1',uptime='00:02:00',caller=CALLER):
    return [ifname,'rig',caller,ip,'pppoe','active',uptime,'extra-cell']


def row(at=0,sessions=None):
    if sessions is None: sessions = [session(uptime='00:02:'+str(int(at)).zfill(2))]
    raw = ('ifname | username | calling-sid | ip | type | state | uptime | extra\n'
           +'-------+----------+-------------+----+------+-------+--------+------\n'
           +''.join(' | '.join(values)+'\n' for values in sessions)).encode()
    return dict(observedAtNs=WALL+int(at*1e9),finishedAtNs=WALL+int(at*1e9)+1000000,
        at=1000+at,finishedElapsedSeconds=1000+at+.001,elapsedSeconds=at,clock='CLOCK_MONOTONIC_RAW',
        phase='baseline' if at == 0 else 'background',errors=[],read=True,identityVerified=True,observerMs=1,
        cli=dict(exit=0,timedOut=False,outputLimit=False,pid=888,stdoutBytes=len(raw),
            stdoutSha256=hashlib.sha256(raw).hexdigest(),stderrBytes=0,stderrBase64=''),
        sessions=peer_sessions.session_table(raw),**({} if at == 0 else dict(intervalSeconds=5)))


def unread(at=0):
    value = row(at); value.pop('sessions'); value.update(read=False,errors=['fixture CLI failure'])
    raw = b'fixture error'
    value['cli'].update(exit=1,stdoutBytes=len(raw),stdoutSha256=hashlib.sha256(raw).hexdigest(),
                        stdoutBase64=base64.b64encode(raw).decode())
    return value


def fixture(root,rows,*,complete=True):
    run = root/'run'; run.mkdir()
    work = '/home/fixture/bm-rig/work'
    peer = dict(pid=777,parent=1,start='100',bootId='fixture-boot-id',
        argv=[work+'/accel-ppp/build/accel-pppd/accel-pppd','-d','-c',work+'/accel-ppp.conf','-p',work+'/accel-pppd.pid'],
        executable=[1,2,10,100,100],config=[1,3,10,100,100],pidfile=[1,4,4,100,100],
        exeSha256='a'*64,configSha256='b'*64)
    identity = dict(**peer,cli=[1,5,10,100,100],cliSha256='c'*64,
        listener=dict(inode='9876',networkNamespace='net:[123]',endpoint='127.0.0.1:2001'))
    ended = max([value['elapsedSeconds'] for value in rows]+[0])+1
    capture = dict(schema=1,complete=complete,acceptance=False,diagnosticOnly=True,maxBytes=peer_sessions.MAX_BYTES,
        maxSeconds=1800,intervalSeconds=5,maximumGapSeconds=6,perReadTimeoutSeconds=3,
        maxStdoutBytes=peer_sessions.MAX_STDOUT,maxStderrBytes=peer_sessions.MAX_STDERR,maxRows=2000,
        maxDecodedTableBytes=peer_sessions.MAX_TABLE_BYTES,maxTcpInventoryBytes=peer_sessions.MAX_TCP_BYTES,
        reservedSampleBytes=peer_sessions.MAX_SAMPLE_BYTES,tableEncoding='zlib-base64-json-rows',samples=len(rows),bytes=0,
        gaps=0,errorCount=0,errors=[],clock='CLOCK_MONOTONIC_RAW',identity=identity,finalIdentity=copy.deepcopy(identity),
        stopped=True,ownedChildCleaned=True,identityUnchanged=True,sourceUnchanged=True,endReason='controller-stop',
        sourceSha256=hashlib.sha256(pathlib.Path(peer_sessions.__file__).read_bytes()).hexdigest(),
        startedAtNs=WALL,finishedAtNs=WALL+int(ended*1e9),startedElapsedSeconds=1000,finishedElapsedSeconds=1000+ended,
        command=[work+'/accel-ppp/build/accel-cmd/accel-cmd','-4','-n','-H','127.0.0.1','-p','2001','-t','1500ms','show','sessions'],
        phases=dict(baseline='synchronous before controller poweroff',background='every five seconds through controller verification/recovery/cleanup'))
    report = dict(case='cold-boots',finishedAt='2026-10-03T01:00:00+00:00',complete=False,restored=True,
        diagnostic=True,peerCaptureRequested=True,peerSessionsCaptureRequested=True,captureMode='peer-only',
        target='bm-scale-s500',ssh='127.0.0.1:2222',requestedLoad=dict(wan=500,lan=1000),error='original cold failure',
        cycles=[dict(peerCapture=dict(identity=peer,stopped=True),peerSessionsCapture=capture)])
    write(run,report,rows=rows)
    return run,report,run/'cycle-1-peer-sessions.jsonl'


def write(run,report,*,rows=None,raw=None):
    if rows is not None: raw = b''.join((json.dumps(value)+'\n').encode() for value in rows)
    if raw is not None:
        artifact = run/'cycle-1-peer-sessions.jsonl'; artifact.write_bytes(raw)
        capture = report['cycles'][0]['peerSessionsCapture']; capture['bytes'] = len(raw)
        capture['artifact'] = dict(file=artifact.name,bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
    (run/'result.json').write_text(json.dumps(report))


class PeerSessionSummaryTests(unittest.TestCase):
    def test_closed_cohorts_keep_old_new_coexistence_and_reappearance_uncertainty(self):
        rows = [row(),row(5,[session(uptime='00:02:05'),session('ppp2','10.64.2.1','00:00:20')]),
                row(10,[session('ppp2','10.64.2.1','00:00:25')]),row(15,[]),
                row(20,[session('ppp2','10.64.2.1','00:00:35')])]
        with tempfile.TemporaryDirectory() as directory:
            run,_,_ = fixture(pathlib.Path(directory),rows); result = summarize(run)
        cycle = result['cycles'][0]
        self.assertTrue(cycle['analysisComplete']); self.assertTrue(cycle['captureComplete'])
        self.assertFalse(result['acceptance']); self.assertFalse(result['complete']); self.assertFalse(result['causalityProof'])
        self.assertEqual(result['coldErrors']['error'],'original cold failure')
        self.assertEqual(len(cycle['cohorts']),3)
        self.assertEqual(cycle['cohorts'][0]['observations'],2); self.assertTrue(cycle['cohorts'][0]['baselineKey'])
        self.assertFalse(cycle['cohorts'][1]['baselineKey']); self.assertTrue(cycle['cohorts'][1]['callingSidObservedAtBaseline'])
        self.assertEqual(cycle['cohorts'][2]['reason'],'key-reappeared-after-unobserved-sample')
        self.assertEqual(cycle['timeline'][1]['counts']['callingSidsWithBaselineAndLaterKeys'],1)
        self.assertEqual(cycle['timeline'][1]['counts']['baselineKeysPresent'],1)
        self.assertEqual(cycle['timeline'][2]['counts']['baselineKeysNotObserved'],1)
        self.assertEqual(cycle['timeline'][3]['counts']['rows'],0)
        self.assertEqual([value['rawLine'] for value in cycle['timeline']],list(range(1,6)))
        self.assertEqual(result['keyFields'],['calling-sid','ifname','ip'])
        self.assertEqual(cycle['timeline'][4]['observations'][0][2:4],['00:00:35',35])
        self.assertEqual(cycle['timeline'][0]['table']['columns'][-1],'extra')

    def test_uptime_reset_and_same_ip_different_interface_create_separate_segments(self):
        rows = [row(),row(5,[session(uptime='00:00:01')]),row(10,[session('ppp9',uptime='00:00:06')])]
        with tempfile.TemporaryDirectory() as directory:
            run,_,_ = fixture(pathlib.Path(directory),rows); cycle = summarize(run)['cycles'][0]
        self.assertEqual(len(cycle['cohorts']),3)
        self.assertEqual(cycle['cohorts'][1]['reason'],'uptime-reset')
        self.assertEqual(cycle['cohorts'][2]['reason'],'first-observation')
        self.assertFalse(cycle['cohorts'][2]['baselineKey'])

    def test_unread_baseline_and_gaps_remain_unknown_without_inferred_zero_or_continuity(self):
        rows = [unread(),row(5),row(15)]; rows[2]['intervalSeconds'] = 10
        with tempfile.TemporaryDirectory() as directory:
            run,report,_ = fixture(pathlib.Path(directory),rows,complete=False)
            capture = report['cycles'][0]['peerSessionsCapture']; capture.update(gaps=1,errorCount=1,errors=['fixture CLI failure'])
            write(run,report); cycle = summarize(run)['cycles'][0]
        self.assertFalse(cycle['analysisComplete']); self.assertFalse(cycle['baselineReadable'])
        self.assertIsNone(cycle['baselineKeys']); self.assertIsNone(cycle['timeline'][0]['counts']['rows'])
        for name in ['duplicateKeys','callingSidsWithMultipleKeys','unparsedUptimes']:
            self.assertIsNone(cycle['timeline'][0]['counts'][name])
        self.assertIsNone(cycle['timeline'][1]['counts']['baselineKeysPresent'])
        self.assertTrue(cycle['timeline'][2]['gap']); self.assertEqual(len(cycle['cohorts']),2)
        self.assertEqual(cycle['cohorts'][1]['reason'],'after-unread-or-gap')
        self.assertIn('fixture CLI failure',cycle['timeline'][0]['errors'])

    def test_missing_final_identity_is_retained_for_closed_incomplete_collection(self):
        with tempfile.TemporaryDirectory() as directory:
            run,report,_ = fixture(pathlib.Path(directory),[row()],complete=False)
            capture = report['cycles'][0]['peerSessionsCapture']
            capture.pop('finalIdentity'); capture.pop('identityUnchanged')
            capture.update(errorCount=1,errors=['listener namespace read failed']); write(run,report)
            cycle = summarize(run)['cycles'][0]
        self.assertFalse(cycle['captureComplete']); self.assertIsNone(cycle['finalIdentity'])
        self.assertIsNone(cycle['captureIdentityUnchanged']); self.assertTrue(cycle['captureErrors'])

    def test_duplicate_keys_and_unparsed_uptime_keep_every_raw_row(self):
        rows = [row(0,[session(),session()]),row(5,[session(uptime='unread')])]
        with tempfile.TemporaryDirectory() as directory:
            run,_,_ = fixture(pathlib.Path(directory),rows,complete=False); cycle = summarize(run)['cycles'][0]
        self.assertFalse(cycle['analysisComplete']); self.assertEqual(cycle['timeline'][0]['counts']['duplicateKeys'],1)
        self.assertEqual(len(cycle['timeline'][0]['observations']),2)
        self.assertEqual(cycle['timeline'][1]['observations'][0][2:4],['unread',None])

    def test_active_wrong_target_mode_load_and_cleanup_are_refused(self):
        changes = [('finishedAt',None),('target','bm-upgrade-acceptance'),('ssh','127.0.0.1:2223'),
                   ('captureMode','none'),('diagnostic',False),('peerSessionsCaptureRequested',False),
                   ('requestedLoad',dict(wan=499,lan=1000))]
        for name,value in changes:
            with self.subTest(name=name),tempfile.TemporaryDirectory() as directory:
                run,report,_ = fixture(pathlib.Path(directory),[row()]); report[name] = value; write(run,report)
                with self.assertRaises(ValueError): summarize(run)
        for name,value in [('stopped',False),('ownedChildCleaned',False),('pendingChildPid',123),('identityUnchanged',False),('errorCount',1)]:
            with self.subTest(name=name),tempfile.TemporaryDirectory() as directory:
                run,report,_ = fixture(pathlib.Path(directory),[row()]); report['cycles'][0]['peerSessionsCapture'][name] = value
                write(run,report)
                with self.assertRaises(ValueError): summarize(run)

    def test_artifact_hash_path_symlink_command_and_peer_correspondence_are_refused(self):
        for kind in ['hash','escape','symlink','command','listener','proc']:
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as directory:
                root = pathlib.Path(directory); run,report,artifact = fixture(root,[row()])
                capture = report['cycles'][0]['peerSessionsCapture']
                if kind == 'hash': artifact.write_bytes(artifact.read_bytes()+b'\n')
                elif kind == 'escape': capture['artifact']['file'] = '../other.jsonl'
                elif kind == 'symlink':
                    outside = root/'outside'; artifact.rename(outside); artifact.symlink_to(outside)
                elif kind == 'command': capture['command'][-1] = 'terminate'
                elif kind == 'listener': capture['identity']['listener']['endpoint'] = '0.0.0.0:2001'
                else: report['cycles'][0]['peerCapture']['identity']['start'] = '200'
                write(run,report)
                with self.assertRaises(ValueError): summarize(run)

    def test_malformed_truncated_duplicate_json_and_nonfinite_numbers_are_refused(self):
        for raw in [b'{bad}\n',json.dumps(row()).encode(),b'{"read":true,"read":false}\n',b'{"at":NaN}\n']:
            with self.subTest(raw=raw[:20]),tempfile.TemporaryDirectory() as directory:
                run,report,_ = fixture(pathlib.Path(directory),[row()]); write(run,report,raw=raw)
                with self.assertRaises(ValueError): summarize(run)

    def test_table_hash_count_columns_and_decompression_bomb_are_refused(self):
        for kind in ['hash','count','columns','bomb']:
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as directory:
                rows = [row()]; table = rows[0]['sessions']
                if kind == 'hash': table['decodedSha256'] = '0'*64
                elif kind == 'count': table['rows'] = 2
                elif kind == 'columns': table['columns'][-1] = 'uptime'
                else: table['data'] = base64.b64encode(zlib.compress(b'x'*(peer_sessions.MAX_TABLE_BYTES+1))).decode()
                run,_,_ = fixture(pathlib.Path(directory),rows)
                with self.assertRaises(ValueError): summarize(run)

    def test_cli_error_prefix_hash_and_read_flags_cannot_be_forged(self):
        for kind in ['hash','stderr','exit','payload']:
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as directory:
                rows = [unread()] if kind == 'hash' else [row()]
                if kind == 'hash': rows[0]['cli']['stdoutSha256'] = '0'*64
                elif kind == 'stderr': rows[0]['cli'].update(stderrBytes=1,stderrBase64='eA==')
                elif kind == 'exit': rows[0]['cli']['exit'] = 1
                else: rows[0]['unexpectedPayload'] = 'refused'
                run,_,_ = fixture(pathlib.Path(directory),rows,complete=False)
                with self.assertRaises(ValueError): summarize(run)

    def test_row_cohort_decoded_input_and_output_bounds_are_enforced(self):
        for name,value,rows in [('MAX_SAMPLES',1,[row(),row(5)]),('MAX_COHORTS',1,[row(0,[session(),session('ppp2')])]),
                                ('MAX_DECODED_TOTAL',1,[row()])]:
            with self.subTest(name=name),tempfile.TemporaryDirectory() as directory:
                run,_,_ = fixture(pathlib.Path(directory),rows)
                with patch.dict(summarize.__globals__,{name:value}),self.assertRaises(ValueError): summarize(run)
        with tempfile.TemporaryDirectory() as directory:
            run,_,_ = fixture(pathlib.Path(directory),[row()])
            with patch.dict(MODULE['read_file'].__globals__,MAX_BYTES=32),self.assertRaises(ValueError): summarize(run)
        with patch.dict(summary_bytes.__globals__,MAX_BYTES=16),self.assertRaisesRegex(ValueError,'bounded output'):
            summary_bytes(dict(value='x'*100))

    def test_aggregate_decode_limit_is_checked_before_next_table_is_decoded(self):
        rows = [row(),row(5)]
        with tempfile.TemporaryDirectory() as directory:
            run,_,_ = fixture(pathlib.Path(directory),rows)
            with patch.dict(summarize.__globals__,MAX_DECODED_TOTAL=rows[0]['sessions']['decodedBytes']), \
                    patch.dict(summarize.__globals__,decode_session_table=unittest.mock.Mock(wraps=peer_sessions.decode_session_table)):
                decoder = summarize.__globals__['decode_session_table']
                with self.assertRaisesRegex(ValueError,'aggregate decoded'): summarize(run)
                self.assertEqual(decoder.call_count,1)

    def test_original_identity_only_source_is_hashed_but_never_executed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory); run,report,_ = fixture(root,[row()])
            source = root/'peer_sessions.py'
            body = pathlib.Path(peer_sessions.__file__).read_bytes().replace(b"self.proc/'thread-self/ns/net'",b"self.proc/'self/ns/net'")
            source.write_bytes(body)
            report['cycles'][0]['peerSessionsCapture']['sourceSha256'] = hashlib.sha256(source.read_bytes()).hexdigest(); write(run,report)
            with patch('runpy.run_path',side_effect=AssertionError('old source must never execute')) as execute:
                result = summarize(run,source)
                execute.assert_not_called()
        self.assertNotEqual(result['decoderSha256'],result['decoderCorrespondence']['captureSourceSha256'])
        self.assertTrue(result['sourcesUnchanged']); self.assertTrue(result['decoderCorrespondence']['signatureSha256'])

    def test_changed_decoder_body_bounds_or_wrong_source_hash_are_refused(self):
        for kind in ['body','bound','hash','duplicate','symlink','cap','augassign','annassign','rebind','mutation']:
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as directory:
                root = pathlib.Path(directory); run,report,_ = fixture(root,[row()])
                source = root/'peer_sessions.py'; body = pathlib.Path(peer_sessions.__file__).read_bytes()
                if kind == 'body': body = body.replace(b'rows = json.loads(body)',b'rows = json.loads(body) + []')
                elif kind == 'bound': body = body.replace(b'MAX_ROWS = 2000',b'MAX_ROWS = 2001')
                elif kind == 'duplicate': body += b'\nMAX_ROWS = 2000\n'
                elif kind == 'augassign': body += b'\nMAX_ROWS += 1\n'
                elif kind == 'annassign': body += b'\nMAX_ROWS: int = 2001\n'
                elif kind == 'rebind': body += b'\nzlib = replacement\n'
                elif kind == 'mutation': body += b'\nzlib.decompressobj = replacement\n'
                source.write_bytes(body)
                report['cycles'][0]['peerSessionsCapture']['sourceSha256'] = hashlib.sha256(body).hexdigest() if kind != 'hash' else 'f'*64
                if kind == 'symlink':
                    other = root/'other'; source.rename(other); source.symlink_to(other)
                write(run,report)
                with patch.dict(summarize.__globals__,MAX_SOURCE_BYTES=1 if kind == 'cap' else MODULE['MAX_SOURCE_BYTES']),self.assertRaises(ValueError):
                    summarize(run,source)

    def test_impossible_complete_windows_are_refused_but_incomplete_contradictions_stay_explicit(self):
        for kind in ['before-last','tail','duration','wall','wall-last','baseline','gap']:
            for complete in [True,False]:
                with self.subTest(kind=kind,complete=complete),tempfile.TemporaryDirectory() as directory:
                    rows = [row(),row(5)]
                    run,report,_ = fixture(pathlib.Path(directory),rows,complete=complete)
                    capture = report['cycles'][0]['peerSessionsCapture']
                    if kind == 'before-last': capture['finishedElapsedSeconds'] = 1004
                    elif kind == 'tail': capture['finishedElapsedSeconds'] = 1020
                    elif kind == 'duration': capture['finishedElapsedSeconds'] = 2801
                    elif kind == 'wall': capture['finishedAtNs'] = capture['startedAtNs']-1
                    elif kind == 'wall-last': capture['finishedAtNs'] = capture['startedAtNs']+4000000000
                    elif kind == 'baseline':
                        capture['startedElapsedSeconds'] = 990
                        for value in rows: value['elapsedSeconds'] += 10
                    else:
                        rows[1] = row(15); rows[1]['intervalSeconds'] = 15
                        capture['finishedElapsedSeconds'] = 1016
                    write(run,report,rows=rows)
                    if complete:
                        with self.assertRaisesRegex(ValueError,'completion contradicts'): summarize(run)
                    else:
                        cycle = summarize(run)['cycles'][0]
                        self.assertFalse(cycle['analysisComplete']); self.assertTrue(cycle['analysisErrors'])
                        if kind != 'gap': self.assertTrue(cycle['captureWindow']['errors'])

    def test_evidence_and_capture_source_drift_during_analysis_are_refused(self):
        for kind in ['artifact','source']:
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as directory:
                root = pathlib.Path(directory); run,report,artifact = fixture(root,[row()])
                source = root/'peer_sessions.py'; source.write_bytes(pathlib.Path(peer_sessions.__file__).read_bytes())
                original = summarize.__globals__['summarize_rows']
                def changed(*args):
                    result = original(*args)
                    target = artifact if kind == 'artifact' else source
                    target.write_bytes(target.read_bytes()+b'\n'); return result
                with patch.dict(summarize.__globals__,summarize_rows=changed),self.assertRaisesRegex(ValueError,'changed during analysis'):
                    summarize(run,source)

    def test_cli_creates_only_new_external_output_and_preserves_failure_provenance(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory); run,_,_ = fixture(root,[row(),row(5)])
            output = root/'summary.json'
            with contextlib.redirect_stdout(io.StringIO()): self.assertEqual(main(['--run',str(run),'--out',str(output)]),0)
            body = output.read_bytes(); result = json.loads(body)
            self.assertFalse(result['acceptance']); self.assertFalse(result['coldComplete']); self.assertTrue(result['inputsUnchanged'])
            with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit): main(['--run',str(run),'--out',str(output)])
            self.assertEqual(output.read_bytes(),body)
            inside = run/'summary.json'
            with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit): main(['--run',str(run),'--out',str(inside)])
            self.assertFalse(inside.exists())

    def test_representative_500_rows_retain_every_observation_with_bounded_serialization(self):
        rows = []
        for at in range(0,101,5):
            values = [session('ppp'+str(index),'10.64.'+str(index//254)+'.'+str(index%254+1),
                '00:'+str((120+at)//60).zfill(2)+':'+str((120+at)%60).zfill(2),
                '02:82:45:0a:'+format(index//256,'02x')+':'+format(index%256,'02x')) for index in range(500)]
            rows.append(row(at,values))
        with tempfile.TemporaryDirectory() as directory:
            run,_,_ = fixture(pathlib.Path(directory),rows); result = summarize(run); encoded = summary_bytes(result)
        cycle = result['cycles'][0]
        self.assertTrue(cycle['analysisComplete']); self.assertEqual(len(cycle['cohorts']),500)
        self.assertEqual(result['observationsTotal'],10500)
        self.assertEqual(sum(len(item['observations']) for item in cycle['timeline']),10500)
        self.assertLess(len(encoded),peer_sessions.MAX_BYTES)
        self.assertEqual(cycle['timeline'][-1]['observations'][-1][0],499)


if __name__ == '__main__': unittest.main()
