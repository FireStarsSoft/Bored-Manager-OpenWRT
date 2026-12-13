import copy
import base64
import contextlib
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from peer_state import (MAX_EVIDENCE_BYTES, GENERATION_BYTES, parse_sessions, validate_peer_kernel,
                        parse_kernel_routes, read_peer_state, save_evidence, echo_options, generation_evidence)


class PeerStateTests(unittest.TestCase):
    def setUp(self):
        self.sessions = parse_sessions(' ifname | username | calling-sid | ip | type | state\n'
                                       '--------+----------+-------------+----+------+------\n'
                                       ' ppp12 | rig | 02:aa:bb:cc:dd:ee | 10.64.0.2 | pppoe | active\n')
        self.addresses = [{'ifname': 'ppp12', 'flags': ['POINTOPOINT', 'UP'],
                           'addr_info': [{'local': '10.64.0.1', 'address': '10.64.0.2', 'prefixlen': 32}]}]
        self.routes = [{'dst': '10.64.0.2', 'dev': 'ppp12', 'scope': 'link', 'protocol': 'kernel'}]

    def verify(self):
        validate_peer_kernel(self.sessions, self.addresses, self.routes, ['10.64.0.2'])

    def test_actual_point_to_point_interface_and_route_are_required(self):
        self.verify()
        self.routes[0]['dst'] = '10.64.0.2/32'
        self.verify()
        self.addresses[0]['addr_info'][0]['peer'] = self.addresses[0]['addr_info'][0].pop('address')
        self.verify()

    def test_active_session_with_down_or_missing_kernel_interface_is_rejected(self):
        self.addresses[0]['flags'].remove('UP')
        with self.assertRaisesRegex(ValueError, 'ppp12.*not UP'): self.verify()
        self.addresses = []
        with self.assertRaisesRegex(ValueError, 'ppp12.*not UP'): self.verify()

    def test_wrong_point_to_point_address_or_return_interface_is_rejected(self):
        for key, value in [('local', '10.64.0.9'), ('address', '10.64.0.3'), ('prefixlen', 24)]:
            original = copy.deepcopy(self.addresses)
            self.addresses[0]['addr_info'][0][key] = value
            with self.assertRaises(ValueError): self.verify()
            self.addresses = original
        for route in [[], [{'dst': 'default', 'dev': 'eth3'}],
                      [{**self.routes[0], 'dev': 'ppp13'}], [{**self.routes[0], 'type': 'blackhole'}],
                      [{**self.routes[0], 'gateway': '10.0.2.2'}]]:
            with self.assertRaisesRegex(ValueError, 'return route'):
                validate_peer_kernel(self.sessions, self.addresses, route, ['10.64.0.2'])

    def test_mismatched_duplicate_or_unowned_sessions_are_rejected(self):
        with self.assertRaises(ValueError): validate_peer_kernel(self.sessions, self.addresses, self.routes, ['10.64.0.3'])
        with self.assertRaises(ValueError): validate_peer_kernel(self.sessions * 2, self.addresses, self.routes, ['10.64.0.2'] * 2)
        for key, value in [('username', 'another'), ('ifname', 'eth0'), ('type', 'pptp'), ('state', 'starting')]:
            rows = copy.deepcopy(self.sessions)
            rows[0][key] = value
            with self.assertRaises(ValueError): validate_peer_kernel(rows, self.addresses, self.routes, ['10.64.0.2'])

    def test_unrecognized_or_truncated_cli_output_is_not_an_empty_success(self):
        for text in ['', 'unavailable', 'ifname | ip\nppp1 | 10.64.0.2',
                     'ifname | username | calling-sid | ip | type | state\nppp12 | rig']:
            with self.assertRaises(ValueError): parse_sessions(text)

    def test_kernel_table_decodes_host_route_and_rejects_missing_or_unreachable(self):
        destination = int.from_bytes(bytes([10, 64, 0, 2]), sys.byteorder)
        header = 'Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n'
        row = f'ppp12 {destination:08X} 00000000 0005 0 0 0 FFFFFFFF 0 0 0\n'
        self.routes = parse_kernel_routes(header + row)
        self.verify()
        for change in [('0005', '0004'), ('0005', '0205'), ('0005', '0007'), ('FFFFFFFF', '00000000')]:
            self.routes = parse_kernel_routes(header + row.replace(*change))
            with self.assertRaises(ValueError): self.verify()

    def test_truncated_or_invalid_route_table_cannot_be_accepted(self):
        header = 'Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n'
        for text in ['', 'bad header', header + 'ppp12 0200400A',
                     header + 'ppp12 BAD-IP 00000000 0005 0 0 0 FFFFFFFF 0 0 0\n']:
            with self.assertRaises(ValueError): parse_kernel_routes(text)


class PeerEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.work = pathlib.Path(self.temp.name)
        (self.work / 'accel-pppd.pid').write_text('777')
        self.evidence = dict(path=str(self.work / 'peer-before.json'), stage='before')
        self.cli = ('ifname | username | calling-sid | ip | type | state\n'
                    'ppp12 | rig | 02:aa:bb:cc:dd:ee | 10.64.0.2 | pppoe | active\n').encode()
        self.addresses = [{'ifname': 'ppp12', 'flags': ['UP'],
                           'addr_info': [{'local': '10.64.0.1', 'address': '10.64.0.2', 'prefixlen': 32}]}]
        destination = int.from_bytes(bytes([10, 64, 0, 2]), sys.byteorder)
        self.routes = ('Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n'
                       f'ppp12 {destination:08X} 00000000 0005 0 0 0 FFFFFFFF 0 0 0\n')

    @contextlib.contextmanager
    def peer(self, responses=None, routes=None):
        original_text, original_bytes = pathlib.Path.read_text, pathlib.Path.read_bytes
        command = b'/owned/accel-pppd\0' + str(self.work / 'accel-ppp.conf').encode() + b'\0'

        def read_text(path, *args, **kwargs):
            if str(path) == '/proc/net/route':
                if isinstance(routes, Exception):
                    raise routes
                return self.routes if routes is None else routes
            return original_text(path, *args, **kwargs)

        def read_bytes(path, *args, **kwargs):
            if str(path) == '/proc/777/cmdline':
                return command
            return original_bytes(path, *args, **kwargs)

        if responses is None:
            responses = [subprocess.CompletedProcess([], 0, self.cli, b''),
                         subprocess.CompletedProcess([], 0, json.dumps(self.addresses).encode(), b'')]
        with mock.patch.object(pathlib.Path, 'read_text', read_text), \
                mock.patch.object(pathlib.Path, 'read_bytes', read_bytes), \
                mock.patch('peer_state.subprocess.run', side_effect=responses) as run:
            yield run

    def artifact(self):
        body = pathlib.Path(self.evidence['path']).read_bytes()
        self.assertTrue(self.evidence['saved'])
        self.assertEqual(self.evidence['bytes'], len(body))
        self.assertEqual(self.evidence['sha256'], hashlib.sha256(body).hexdigest())
        self.assertLessEqual(len(body), MAX_EVIDENCE_BYTES)
        record = json.loads(body)
        self.assertEqual(record['stage'], 'before')
        self.assertIn('startedAt', record)
        self.assertIn('finishedAt', record)
        self.assertGreaterEqual(record['elapsedSeconds'], 0)
        self.assertEqual(len(record['sourceSha256']), 64)
        if sys.platform != 'win32':
            self.assertEqual(pathlib.Path(self.evidence['path']).stat().st_mode & 0o777, 0o600)
        return record

    def test_mismatch_keeps_expected_and_actual_data_and_original_error(self):
        with self.peer() as run:
            with self.assertRaisesRegex(ValueError, 'peer sessions differ from guest PPP addresses') as caught:
                read_peer_state(['10.64.0.3'], self.work, evidence=self.evidence)
        record = self.artifact()
        self.assertEqual(run.call_count, 2)
        self.assertEqual(record['expectedIps'], ['10.64.0.3'])
        self.assertEqual(record['parsed']['sessions'][0]['ip'], '10.64.0.2')
        self.assertEqual(record['parsed']['addresses'], self.addresses)
        self.assertEqual(record['parsed']['routes'][0]['dst'], '10.64.0.2')
        self.assertEqual(record['raw']['sessions']['stdout'], self.cli.decode())
        self.assertEqual(record['raw']['routes']['stdout'], self.routes)
        self.assertEqual(record['error']['message'], str(caught.exception))
        self.assertEqual(record['readStage'], 'kernel-validation')
        self.assertFalse(record['read'])
        self.assertTrue(self.evidence['complete'])

    def test_generation_capture_failure_does_not_replace_original_or_success(self):
        failure=OSError('diagnostic fixture unavailable')
        with self.peer() as run,mock.patch('peer_state.generation_evidence',side_effect=failure):
            with self.assertRaisesRegex(ValueError,'peer sessions differ'):
                read_peer_state(['10.64.0.3'],self.work,evidence=self.evidence)
        record=self.artifact();self.assertFalse(record['generation']['complete'])
        self.assertFalse(self.evidence['generationComplete']);self.assertEqual(run.call_count,2)
        self.evidence['path']=str(self.work/'success-generation.json')
        with self.peer() as run,mock.patch('peer_state.generation_evidence',side_effect=failure):
            self.assertTrue(read_peer_state(['10.64.0.2'],self.work,evidence=self.evidence)['read'])
        self.assertFalse(self.artifact()['generation']['complete']);self.assertEqual(run.call_count,2)

    def test_success_and_optional_api_keep_legacy_summary_and_command_budget(self):
        with self.peer() as run:
            summary = read_peer_state(['10.64.0.2'], self.work, evidence=self.evidence)
        record = self.artifact()
        self.assertTrue(record['read'])
        self.assertEqual(record['readStage'], 'complete')
        self.assertNotIn('error', record)
        self.assertEqual(summary['kernelPeers'], [['ppp12', '10.64.0.2', '02:aa:bb:cc:dd:ee']])
        for call in run.call_args_list:
            self.assertEqual(call.kwargs, dict(input=b'', capture_output=True, check=True, timeout=20))
        with self.peer() as run:
            self.assertEqual(read_peer_state(['10.64.0.2'], self.work), summary)
        self.assertEqual(run.call_count, 2)
        self.assertEqual(len(list(self.work.glob('peer-*.json'))), 1)

    def test_timeout_and_command_failure_retain_partial_output(self):
        timeout = subprocess.TimeoutExpired(['sessions'], 20, output=b'partial sessions', stderr=b'timed out')
        failed = subprocess.CalledProcessError(9, ['addresses'], output=b'partial addresses', stderr=b'failed')
        for error, responses, stage, name, count in [
                (timeout, [timeout], 'sessions-read', 'sessions', 1),
                (failed, [subprocess.CompletedProcess([], 0, self.cli, b''), failed],
                 'addresses-read', 'addresses', 2)]:
            with self.subTest(stage=stage):
                self.evidence['path'] = str(self.work / (name+'.json'))
                with self.peer(responses) as run:
                    with self.assertRaises(type(error)) as caught:
                        read_peer_state(['10.64.0.2'], self.work, evidence=self.evidence)
                self.assertIs(caught.exception, error)
                record = self.artifact()
                self.assertEqual(run.call_count, count)
                self.assertEqual(record['readStage'], stage)
                self.assertEqual(record['raw'][name]['stdout'], error.stdout.decode())
                self.assertEqual(record['raw'][name]['stderr'], error.stderr.decode())
                self.assertEqual(record['raw'][name]['timedOut'], error is timeout)
                if name == 'addresses':
                    self.assertEqual(record['parsed']['sessions'][0]['ip'], '10.64.0.2')

    def test_parse_failures_keep_raw_data_without_additional_reads(self):
        for name, responses, routes, count in [
                ('sessions', [subprocess.CompletedProcess([], 0, b'bad header', b'')], None, 1),
                ('addresses', [subprocess.CompletedProcess([], 0, self.cli, b''),
                               subprocess.CompletedProcess([], 0, b'not json', b'')], None, 2),
                ('routes', None, 'bad route header', 2)]:
            with self.subTest(name=name):
                self.evidence['path'] = str(self.work / (name+'.json'))
                with self.peer(responses, routes) as run:
                    with self.assertRaises(ValueError):
                        read_peer_state(['10.64.0.2'], self.work, evidence=self.evidence)
                record = self.artifact()
                self.assertEqual(record['readStage'], name+'-parse')
                self.assertTrue(record['raw'][name]['stdout'])
                self.assertEqual(run.call_count, count)

    def test_route_read_failure_retains_earlier_data_and_error_identity(self):
        error = OSError('route read failed')
        with self.peer(routes=error) as run:
            with self.assertRaises(OSError) as caught:
                read_peer_state(['10.64.0.2'], self.work, evidence=self.evidence)
        self.assertIs(caught.exception, error)
        record = self.artifact()
        self.assertEqual(record['readStage'], 'routes-read')
        self.assertEqual(record['parsed']['addresses'], self.addresses)
        self.assertEqual(record['raw']['routes']['source'], '/proc/net/route')
        self.assertEqual(run.call_count, 2)

    def test_invalid_output_bytes_and_interrupt_are_retained(self):
        raw = b'not UTF-8: \xff'
        with self.peer([subprocess.CompletedProcess([], 0, raw, b'')]) as run:
            with self.assertRaises(UnicodeDecodeError):
                read_peer_state(['10.64.0.2'], self.work, evidence=self.evidence)
        record = self.artifact()
        self.assertEqual(base64.b64decode(record['raw']['sessions']['stdoutBase64']), raw)
        self.assertEqual(run.call_count, 1)
        self.evidence['path'] = str(self.work / 'interrupted.json')
        interrupted = KeyboardInterrupt()
        with self.peer([interrupted]) as run:
            with self.assertRaises(KeyboardInterrupt) as caught:
                read_peer_state(['10.64.0.2'], self.work, evidence=self.evidence)
        self.assertIs(caught.exception, interrupted)
        record = self.artifact()
        self.assertEqual(record['error']['type'], 'KeyboardInterrupt')
        self.assertEqual(record['readStage'], 'sessions-read')
        self.assertEqual(run.call_count, 1)

    def test_missing_owned_process_is_saved_without_commands(self):
        (self.work / 'accel-pppd.pid').unlink()
        with self.peer() as run:
            with self.assertRaises(FileNotFoundError):
                read_peer_state(['10.64.0.2'], self.work, evidence=self.evidence)
        record = self.artifact()
        self.assertEqual(record['readStage'], 'process-identity')
        self.assertEqual(record['raw'], {})
        run.assert_not_called()

    def test_existing_artifact_survives_and_write_failure_does_not_replace_result(self):
        path = pathlib.Path(self.evidence['path'])
        path.write_bytes(b'prior evidence')
        with self.peer():
            with self.assertRaisesRegex(ValueError, 'peer sessions differ'):
                read_peer_state(['10.64.0.3'], self.work, evidence=self.evidence)
        self.assertEqual(path.read_bytes(), b'prior evidence')
        self.assertFalse(self.evidence['saved'])
        self.assertIn('FileExistsError', self.evidence['writeError'])
        with self.peer():
            self.assertTrue(read_peer_state(['10.64.0.2'], self.work, evidence=self.evidence)['read'])
        self.assertEqual(path.read_bytes(), b'prior evidence')

    def test_large_evidence_is_bounded_and_marks_truncated_data(self):
        original = {'sessions': {'stdout': 'x' * (MAX_EVIDENCE_BYTES + 100)}}
        record = dict(read=False, stage='before', raw=original, parsed={}, expectedIps=['10.64.0.2'])
        save_evidence(record, self.evidence)
        body = pathlib.Path(self.evidence['path']).read_bytes()
        saved = json.loads(body)
        self.assertLessEqual(len(body), MAX_EVIDENCE_BYTES)
        self.assertFalse(self.evidence['complete'])
        self.assertEqual(saved['truncatedSections'], ['raw'])
        self.assertTrue(saved['raw']['truncated'])
        encoded = (json.dumps(original, ensure_ascii=True, indent=2)+'\n').encode()
        self.assertEqual(saved['raw']['sha256'], hashlib.sha256(encoded).hexdigest())
        self.assertEqual(saved['expectedIps'], ['10.64.0.2'])


class PeerGenerationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        root=pathlib.Path(self.tmp.name);self.work=root/'work';self.work.mkdir()
        self.config=b'[ppp]\nlcp-echo-interval=30\nlcp-echo-failure=3\n[secret]\npassword=DO-NOT-EXPORT\n'
        (self.work/'accel-ppp.conf').write_bytes(self.config)
        self.proc=root/'proc';(self.proc/'thread-self/net').mkdir(parents=True);(self.proc/'thread-self/ns').mkdir()
        (self.proc/'777/ns').mkdir(parents=True)
        for n in ['thread-self','777']:(self.proc/n/'ns/net').symlink_to('net:[123]')
        self.sys=root/'sys';bridge=self.sys/'bmr-wan';(bridge/'bridge').mkdir(parents=True);(bridge/'brif').mkdir()
        (bridge/'brif/bmr-tap1').touch();(bridge/'ifindex').write_text('10\n')
        link=self.sys/'bmr-wan.101';link.mkdir();(link/'ifindex').write_text('20\n');(link/'iflink').write_text('10\n')
        self.body=b'Id Address Device\n00000001 02:aa:bb:cc:dd:ee bmr-wan.101\n0002 02:aa:bb:cc:dd:ee bmr-wan.101\n0001 02:aa:bb:cc:dd:ff bmr-wan.101\n0003 02:00:00:00:00:01 bmr-wan.101\n0004 02:aa:bb:cc:dd:ee eth0\n'
        (self.proc/'thread-self/net/pppoe').write_bytes(self.body)
        self.sessions=[dict(username='rig',type='pppoe',**{'calling-sid':m}) for m in ['02:aa:bb:cc:dd:ee','02:aa:bb:cc:dd:ff']]

    def capture(self):return generation_evidence(self.work,777,self.sessions,proc=self.proc,sysnet=self.sys)

    def test_wire_sid_records_are_filtered_not_globally_classified_and_config_is_redacted(self):
        row=self.capture();self.assertTrue(row['complete']);self.assertEqual(len(row['rows']),3)
        self.assertEqual([x['sid'] for x in row['rows']],[1,2,1])
        self.assertEqual(row['excludedRows'],2);self.assertEqual(row['ownedLinks'],{'bmr-wan.101':dict(ifindex=20,parentIndex=10)})
        self.assertEqual(row['rawSha256'],hashlib.sha256(self.body).hexdigest())
        self.assertEqual(row['config']['sha256'],hashlib.sha256(self.config).hexdigest())
        self.assertEqual(row['config']['echo']['lcp-echo-interval'],dict(present=True,value=30))
        self.assertEqual(row['config']['echo']['lcp-echo-timeout'],dict(present=False,value=None))
        self.assertNotIn('DO-NOT-EXPORT',json.dumps(row));self.assertNotIn('password',json.dumps(row))
        self.assertNotIn('collision',row);self.assertIn('startedAt',row);self.assertIn('finishedAt',row)

    def test_echo_absence_duplicate_bad_value_and_config_cap_are_not_guessed(self):
        self.assertTrue(all(not x['present'] and x['value'] is None for x in echo_options(b'[ppp]\n').values()))
        for body in [b'[ppp]\nlcp-echo-interval=3\nlcp-echo-interval=4',b'[ppp]\nlcp-echo-failure=-1',b'[ppp]\nlcp-echo-timeout=no']:
            with self.subTest(body=body),self.assertRaises(ValueError):echo_options(body)
        (self.work/'accel-ppp.conf').write_bytes(b'x'*(GENERATION_BYTES+1))
        self.assertFalse(self.capture()['complete'])

    def test_namespace_or_link_ownership_failure_is_diagnostic_incomplete(self):
        path=self.proc/'777/ns/net';path.unlink();path.symlink_to('net:[456]')
        row=self.capture();self.assertFalse(row['complete']);self.assertIn('namespace',row['error'])
        path.unlink();path.symlink_to('net:[123]')
        (self.sys/'bmr-wan.101/iflink').write_text('99\n')
        row=self.capture();self.assertFalse(row['complete']);self.assertIn('parent',row['error'])
        (self.sys/'bmr-wan/brif/foreign0').touch();self.assertFalse(self.capture()['complete'])

    def test_missing_malformed_duplicate_or_capped_proc_is_not_zero(self):
        file=self.proc/'thread-self/net/pppoe';file.unlink()
        row=self.capture();self.assertFalse(row['complete']);self.assertNotIn('rows',row)
        for body in [b'wrong header',b'Id Address Device\n0001 bad bmr-wan.101\n',self.body+self.body.splitlines(keepends=True)[1]]:
            file.write_bytes(body);self.assertFalse(self.capture()['complete'])
        file.write_bytes(b'x'*(GENERATION_BYTES+1));row=self.capture()
        self.assertFalse(row['complete']);self.assertTrue(row['truncated']);self.assertEqual(row['readBytes'],GENERATION_BYTES+1)

    def test_config_change_during_capture_retains_incomplete_and_no_raw_config(self):
        import host_underlay
        original=host_underlay.read_file;count=0
        def read(*args):
            nonlocal count
            count+=1
            if count==2:(self.work/'accel-ppp.conf').write_bytes(self.config+b'# changed\n')
            return original(*args)
        with mock.patch('host_underlay.read_file',side_effect=read):row=self.capture()
        self.assertFalse(row['complete']);self.assertIn('config changed',row['error']);self.assertNotIn('DO-NOT-EXPORT',json.dumps(row))


if __name__ == '__main__':
    unittest.main()
