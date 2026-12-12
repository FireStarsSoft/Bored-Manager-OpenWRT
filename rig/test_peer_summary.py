import contextlib
import copy
import hashlib
import io
import json
import pathlib
import runpy
import tempfile
import unittest
from unittest.mock import patch

MODULE = runpy.run_path(str(pathlib.Path(__file__).with_name('summarize-peer.py')))
summarize = MODULE['summarize']
main = MODULE['main']
summary_bytes = MODULE['summary_bytes']


def raw_stat(pid,start=100,ticks=0,rss=25):
    fields = ['S','1']+['0']*22
    fields[11] = str(ticks); fields[19] = str(start); fields[21] = str(rss)
    return str(pid)+' (fixture peer) '+' '.join(fields)+'\n'


def row(at=0,ticks=0,*,tid=777,start=100):
    return dict(observedAtNs=1790964000000000000+int(at*1e9),elapsedSeconds=at,errors=[],clock='CLOCK_MONOTONIC_RAW',
        ticksPerSecond=100,cpu='cpu '+str(10+ticks)+' 0 0 100 0 0 0 0\ncpu0 '+str(10+ticks)+' 0 0 100 0 0 0 0\n',
        memory='MemTotal: 1024 kB\nMemAvailable: 512 kB\n',
        softnet=' '.join([format(ticks,'08x')]+['00000000']*12)+'\n',
        pressure={name:'some avg10=0.0 avg60=0.0 avg300=0.0 total='+str(10+ticks)+'\n' for name in ['cpu','memory','io']},
        stat=raw_stat(777,ticks=ticks,rss=25+int(at)),limits='Max open files 1000 1000 files\n',
        fdCount=10+int(at),observerMs=1,threads=[dict(tid=tid,stat=raw_stat(tid,start,ticks),
            schedstat=str(100+ticks*10)+' '+str(20+ticks)+' '+str(2+ticks)+'\n',
            wchan='fixture_wait\n',stack='[<0>] fixture_wait\n')])


def fixture(root,rows,*,complete=True):
    run = root/'run'; run.mkdir()
    work = '/home/fixture/bm-rig/work'
    identity = dict(pid=777,parent=1,start='100',bootId='fixture-boot-id',
        argv=[work+'/accel-ppp/build/accel-pppd/accel-pppd','-d','-c',work+'/accel-ppp.conf','-p',work+'/accel-pppd.pid'],
        executable=[1,2,10,100,100],config=[1,3,10,100,100],pidfile=[1,4,4,100,100],
        exeSha256='a'*64,configSha256='b'*64)
    artifact = run/'cycle-1-peer.jsonl'
    capture = dict(complete=complete,acceptance=False,diagnosticOnly=True,maxBytes=MODULE['MAX_BYTES'],maxSeconds=1800,
        maxThreads=64,maximumGapSeconds=1.5,intervalSeconds=1,clock='CLOCK_MONOTONIC_RAW',samples=len(rows),bytes=0,
        gaps=0,errorCount=0,errors=[],identity=identity,stopped=True,identityUnchanged=True,endReason='controller-stop')
    report = dict(case='cold-boots',finishedAt='2026-10-03T01:00:00+00:00',complete=False,restored=True,
        target='bm-scale-s500',ssh='127.0.0.1:2222',requestedLoad=dict(wan=500,lan=1000),
        error='original cold failure',cycles=[dict(peerCapture=capture)])
    write(run,report,rows)
    return run,report,artifact


def write(run,report,rows=None,raw=None):
    if rows is not None: raw = b''.join((json.dumps(value)+'\n').encode() for value in rows)
    if raw is not None:
        artifact = run/'cycle-1-peer.jsonl'; artifact.write_bytes(raw)
        capture = report['cycles'][0]['peerCapture']; capture['bytes'] = len(raw)
        capture['artifact'] = dict(file=artifact.name,bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
    (run/'result.json').write_text(json.dumps(report))


def long_capture_rows():
    # Same duration and CPU count as a long host-peer capture, with 13 threads
    # with realistic proc-stat widths; no private host data is used.
    rows = []
    for number in range(1529):
        value = row(number,number)
        value['cpu'] = ''.join(name+' '+str(100000+number)+' 10 20000 500000 10 0 100 0 0 0\n'
            for name in ['cpu',*['cpu'+str(cpu) for cpu in range(28)]])
        value['softnet'] = ''.join(' '.join([format(100000+number,'08x')]+['00000000']*11+[format(cpu,'08x')])+'\n'
            for cpu in range(28))
        value['stat'] = raw_stat(777,ticks=number).rstrip()+' '+' '.join(['1000000']*42)+'\n'
        value['threads'] = [dict(tid=tid,stat=raw_stat(tid,ticks=number).rstrip()+' '+' '.join(['1000000']*42)+'\n',
            schedstat=str(10000000000+number*1000)+' '+str(100000+number)+' '+str(10000+number)+'\n',
            wchan='fixture_wait\n',stack='[<0>] fixture_wait\n') for tid in range(777,790)]
        rows.append(value)
    return rows


class PeerSummaryTests(unittest.TestCase):
    def test_process_and_thread_cpu_are_separate_not_added(self):
        with tempfile.TemporaryDirectory() as directory:
            run,_,_ = fixture(pathlib.Path(directory),[row(),row(1,100)])
            summary = summarize(run)
        cycle = summary['cycles'][0]; interval = cycle['timeline'][1]
        self.assertTrue(cycle['captureComplete']); self.assertTrue(cycle['analysisComplete'])
        self.assertEqual(interval['process']['cpuInterval']['percentOfOneCpu'],100)
        self.assertEqual(interval['threads'][0]['cpuInterval']['percentOfOneCpu'],100)
        self.assertNotIn('totalCpu',interval)
        self.assertEqual(cycle['ranges']['processPercentOfOneCpu'],dict(min=100,max=100))
        self.assertEqual(interval['threads'][0]['schedInterval'],dict(runNs=1000,waitNs=100,timeslices=100))
        self.assertEqual(cycle['ranges']['rssPages'],dict(min=25,max=26))
        self.assertEqual(cycle['ranges']['fdCount'],dict(min=10,max=11))
        self.assertEqual(cycle['waitStates'][0]['samples'],2)
        self.assertEqual(cycle['waitStates'][0]['lastElapsedSeconds'],1)
        self.assertEqual(interval['observedAtNs'],row(1)['observedAtNs'])
        self.assertFalse(summary['complete']); self.assertFalse(summary['acceptance']); self.assertFalse(summary['causalityProof'])
        self.assertEqual(summary['coldErrors']['error'],'original cold failure')

    def test_incomplete_capture_missing_data_retains_restrictions(self):
        rows = [row()]; rows[0]['threads'][0]['stack'] = None; rows[0]['errors'] = ['stack unread']
        with tempfile.TemporaryDirectory() as directory:
            run,report,_ = fixture(pathlib.Path(directory),rows,complete=False)
            capture = report['cycles'][0]['peerCapture']; capture.update(errors=['stack unread'],errorCount=1,endReason='read-error')
            write(run,report); cycle = summarize(run)['cycles'][0]
        self.assertFalse(cycle['captureComplete']); self.assertFalse(cycle['analysisComplete'])
        self.assertTrue(cycle['restrictions']); self.assertIsNone(cycle['waitStates'][0]['stack'])
        self.assertEqual(cycle['captureErrors'],['stack unread'])

    def test_peer_only_diagnostic_requires_no_lcp_file(self):
        with tempfile.TemporaryDirectory() as directory:
            run,report,_ = fixture(pathlib.Path(directory),[row(),row(1,1)])
            report.update(captureMode='log-only',peerCaptureRequested=True,lcpCaptureRequested=False)
            write(run,report); result = summarize(run)
        self.assertTrue(result['cycles'][0]['analysisComplete']); self.assertFalse(result['acceptance'])

    def test_empty_incomplete_capture_cannot_claim_analysis_complete(self):
        with tempfile.TemporaryDirectory() as directory:
            run,_,_ = fixture(pathlib.Path(directory),[],complete=False)
            result = summarize(run)['cycles'][0]
        self.assertFalse(result['analysisComplete']); self.assertFalse(result['captureComplete'])
        self.assertEqual(result['timeline'],[]); self.assertTrue(result['analysisErrorCount'])

    def test_singleton_unread_or_malformed_psi_is_explicit_not_zero(self):
        for raw in [None,'unrecognized PSI counters\n']:
            with self.subTest(raw=raw),tempfile.TemporaryDirectory() as directory:
                rows = [row()]; rows[0]['pressure']['cpu'] = raw
                run,_,_ = fixture(pathlib.Path(directory),rows,complete=False)
                cycle = summarize(run)['cycles'][0]
            self.assertFalse(cycle['analysisComplete']); self.assertFalse(cycle['captureComplete'])
            self.assertTrue(cycle['analysisErrorCount'])
            retained = cycle['timeline'][0]
            self.assertEqual(retained['host']['pressureRaw']['cpu'],raw)
            self.assertNotIn('pressureInterval',retained['host'])
            self.assertTrue(any('cpu pressure unread' in error for error in retained['errors']))
            self.assertTrue(cycle['restrictions'])

    def test_gap_and_counter_reset_are_not_zero_or_interpolated(self):
        rows = [row(0,100),row(3,1)]; rows[1]['threads'][0]['schedstat'] = '1 1 1'
        with tempfile.TemporaryDirectory() as directory:
            run,_,_ = fixture(pathlib.Path(directory),rows,complete=False)
            cycle = summarize(run)['cycles'][0]
        interval = cycle['timeline'][1]
        self.assertTrue(interval['gap']); self.assertIsNone(interval['process']['cpuInterval'])
        self.assertIsNone(interval['threads'][0]['cpuInterval']); self.assertIsNone(interval['threads'][0]['schedInterval'])
        self.assertFalse(cycle['analysisComplete']); self.assertTrue(any('reset' in error for error in interval['errors']))

    def test_thread_restart_is_separate_and_not_merged(self):
        rows = [row(0,1),row(1,2,start=200)]
        with tempfile.TemporaryDirectory() as directory:
            run,_,_ = fixture(pathlib.Path(directory),rows,complete=False)
            cycle = summarize(run)['cycles'][0]
        self.assertEqual(len(cycle['waitStates']),2); self.assertEqual(len(cycle['threadRanges']),2)
        self.assertIsNone(cycle['timeline'][1]['threads'][0]['cpuInterval'])
        self.assertTrue(any('identity changed' in error for error in cycle['timeline'][1]['errors']))

    def test_open_wrong_target_and_load_are_refused(self):
        for field,value in [('finishedAt',None),('target','bm-upgrade-acceptance'),('ssh','127.0.0.1:2223'),('requestedLoad',dict(wan=499,lan=1000))]:
            with self.subTest(field=field), tempfile.TemporaryDirectory() as directory:
                run,report,_ = fixture(pathlib.Path(directory),[row()]); report[field] = value; write(run,report)
                with self.assertRaises(ValueError): summarize(run)

    def test_malformed_truncated_and_duplicate_json_refused_even_when_rehashed(self):
        for raw in [b'{broken}\n',json.dumps(row()).encode(),b'{"elapsedSeconds":1,"elapsedSeconds":2}\n',b'{"bad":NaN}\n']:
            with self.subTest(raw=raw[:20]),tempfile.TemporaryDirectory() as directory:
                run,report,_ = fixture(pathlib.Path(directory),[row()]); write(run,report,raw=raw)
                with self.assertRaises(ValueError): summarize(run)

    def test_artifact_hash_mismatch_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            run,_,artifact = fixture(pathlib.Path(directory),[row()]); artifact.write_bytes(artifact.read_bytes()+b'\n')
            with self.assertRaisesRegex(ValueError,'hash/bytes'): summarize(run)

    def test_path_escape_symlink_and_pinned_command_refused(self):
        for change in ['escape','symlink','argv','hash']:
            with self.subTest(change=change),tempfile.TemporaryDirectory() as directory:
                root = pathlib.Path(directory); run,report,artifact = fixture(root,[row()])
                capture = report['cycles'][0]['peerCapture']
                if change == 'escape': capture['artifact']['file'] = '../outside.jsonl'
                elif change == 'symlink':
                    outside = root/'outside'; artifact.rename(outside); artifact.symlink_to(outside)
                elif change == 'argv': capture['identity']['argv'][0] = '/unrelated/accel-pppd'
                else: capture['identity']['exeSha256'] = 'bad hash'
                write(run,report)
                with self.assertRaises(ValueError): summarize(run)

    def test_budget_and_false_completion_refused(self):
        for name,value in [('samples',1802),('maxBytes',MODULE['MAX_BYTES']+1),('maxSeconds',1801),('errorCount',1),('identityUnchanged',False)]:
            with self.subTest(name=name),tempfile.TemporaryDirectory() as directory:
                run,report,_ = fixture(pathlib.Path(directory),[row()]); report['cycles'][0]['peerCapture'][name] = value
                write(run,report)
                with self.assertRaises(ValueError): summarize(run)

    def test_row_budget_boundary_with_small_patched_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            run,_,_ = fixture(pathlib.Path(directory),[row(),row(1,1)])
            with patch.dict(summarize.__globals__,MAX_ROWS=1),self.assertRaises(ValueError): summarize(run)

    def test_source_changed_during_analysis_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            run,_,artifact = fixture(pathlib.Path(directory),[row()])
            original = summarize.__globals__['summarize_rows']
            def change(*args):
                result = original(*args); artifact.write_bytes(artifact.read_bytes()+b'\n'); return result
            with patch.dict(summarize.__globals__,summarize_rows=change),self.assertRaisesRegex(ValueError,'changed during analysis'):
                summarize(run)

    def test_malformed_stats_duplicate_threads_and_extra_fd_paths_refused(self):
        for change in ['stat','sched','duplicate','fdpaths','interval']:
            with self.subTest(change=change),tempfile.TemporaryDirectory() as directory:
                rows = [row()]
                if change == 'stat': rows[0]['stat'] = 'malformed proc stat'
                elif change == 'sched': rows[0]['threads'][0]['schedstat'] = 'malformed'
                elif change == 'duplicate': rows[0]['threads'] *= 2
                elif change == 'fdpaths': rows[0]['fdPaths'] = ['/secret']
                else: rows[0]['intervalSeconds'] = 'unknown'
                run,_,_ = fixture(pathlib.Path(directory),rows)
                with self.assertRaises(ValueError): summarize(run)

    def test_cli_new_output_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory); run,_,_ = fixture(root,[row(),row(1,1)])
            out = root/'summary.json'
            with contextlib.redirect_stdout(io.StringIO()): self.assertEqual(main(['--run',str(run),'--out',str(out)]),0)
            body = out.read_bytes(); summary = json.loads(body)
            self.assertFalse(summary['complete']); self.assertTrue(summary['inputsUnchanged'])
            self.assertTrue(summary['sourceSha256'])
            with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit): main(['--run',str(run),'--out',str(out)])
            self.assertEqual(out.read_bytes(),body)

    def test_long_capture_preserves_all_rows_raw_counters_and_shared_descriptions(self):
        rows = long_capture_rows()
        with tempfile.TemporaryDirectory() as directory:
            run,_,artifact = fixture(pathlib.Path(directory),rows)
            result = summarize(run); encoded = summary_bytes(result)
            self.assertLess(artifact.stat().st_size,MODULE['MAX_BYTES'])
        self.assertEqual(result['schema'],2)
        self.assertLessEqual(len(encoded),MODULE['MAX_BYTES'])
        cycle = result['cycles'][0]
        self.assertTrue(cycle['analysisComplete'])
        self.assertEqual(len(cycle['timeline']),1529)
        for number,item in enumerate(cycle['timeline']):
            self.assertEqual(item['rawLine'],number+1)
            self.assertEqual(item['host']['cpuRaw'],rows[number]['cpu'])
            self.assertEqual(item['host']['softnetRaw'],rows[number]['softnet'])
            self.assertEqual(item['process']['statRaw'],rows[number]['stat'])
            self.assertEqual(len(item['threads']),13)
            self.assertEqual(item['threads'][0]['statRaw'],rows[number]['threads'][0]['stat'])
        self.assertEqual(cycle['input']['file'],'cycle-1-peer.jsonl')
        self.assertTrue(cycle['input']['sha256'])
        self.assertTrue(result['sourceSha256'])
        # Reinstate only the old redundant descriptions: even compact JSON
        # then exceeds the unchanged real cap. Dropping samples is unnecessary.
        legacy = copy.deepcopy(result)
        for item in legacy['cycles'][0]['timeline']:
            for view in [item['process']['cpuInterval'],*[thread['cpuInterval'] for thread in item['threads']]]:
                if view is not None: view['scope'] = result['intervalDefinitions']['processAndThreadCpuScope']
            for name,view in (item['host'].get('cpuInterval') or {}).items():
                view['scope'] = 'all online CPUs' if name == 'cpu' else 'logical CPU '+name[3:]
                view['timing'] = result['intervalDefinitions']['hostCpuTiming']
        self.assertGreater(len((json.dumps(legacy,separators=(',',':'),allow_nan=False)+'\n').encode()),MODULE['MAX_BYTES'])

    def test_exact_encoded_output_boundary_includes_escaping_provenance_and_newline(self):
        value = dict(sourceSha256='a'*64,errors=['unread\n\u03bb'],payload='')
        overhead = len(summary_bytes(value))
        value['payload'] = 'x'*(MODULE['MAX_BYTES']-overhead)
        self.assertEqual(len(summary_bytes(value)),MODULE['MAX_BYTES'])
        value['payload'] += 'x'
        with self.assertRaisesRegex(ValueError,'exceeds bounded output'): summary_bytes(value)

    def test_summary_and_cli_refuse_true_oversize_without_writing_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory); run,_,_ = fixture(root,[row()])
            original = summarize.__globals__['summarize_rows']
            def oversized(*args):
                result = original(*args)
                result['timeline'][0]['errors'] = ['x'*4096]*8192
                return result
            with patch.dict(summarize.__globals__,summarize_rows=oversized):
                with self.assertRaisesRegex(ValueError,'exceeds bounded output'): summarize(run)
                with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):
                    main(['--run',str(run),'--out',str(root/'oversize.json')])
            self.assertFalse((root/'oversize.json').exists())

    def test_all_sample_errors_survive_the_top_level_preview(self):
        rows = [row()]; rows[0]['errors'] = ['unread counter '+str(number) for number in range(105)]
        with tempfile.TemporaryDirectory() as directory:
            run,_,_ = fixture(pathlib.Path(directory),rows,complete=False)
            result = summarize(run)
        cycle = result['cycles'][0]
        self.assertFalse(cycle['analysisComplete'])
        self.assertEqual(cycle['analysisErrorCount'],105)
        self.assertEqual(len(cycle['analysisErrors']),100)
        self.assertEqual(cycle['timeline'][0]['errors'],rows[0]['errors'])
        self.assertEqual(cycle['timeline'][0]['rawLine'],1)


if __name__ == '__main__': unittest.main()
