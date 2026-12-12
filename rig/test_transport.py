import copy
import base64
import hashlib
import ipaddress
import json
import pathlib
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, Mock, patch

from transport_clients import client_identity, link, marker, ready
from transport_client import exchange

transport = runpy.run_path(str(pathlib.Path(__file__).with_name('transport-vm.py')))
verify = transport['verify_observations']
validate_page = transport['validate_page']
GuestEvidence,guest_call = transport['GuestEvidence'],transport['guest_call']


class TransportTests(unittest.TestCase):
    def guest_page(self,ips):
        return dict(sessions=[dict(section='r'+str(5101+i),ip=ip,status='up' if ip else 'down') for i,ip in enumerate(ips)],
                    offset=0,limit=500,total=len(ips),filtered=len(ips),capped=False,read=True,complete=True)

    def test_guest_responses_are_retained_before_peer_rejection_without_new_calls(self):
        from peer_state import validate_peer_kernel
        for ips in [['','','10.64.0.2'],['10.64.0.2','10.64.0.2']]:
            with self.subTest(ips=ips),tempfile.TemporaryDirectory() as tmp:
                report={};evidence=GuestEvidence(pathlib.Path(tmp)/'raw.json',report)
                raw=json.dumps(self.guest_page(ips),indent=2);remote=Mock(return_value=raw)
                reply=guest_call(remote,evidence,'bm.pppoe','sessions',dict(offset=0,limit=500))
                page,_=validate_page(reply,'sessions',0,500,readable=True)
                saved=report['guestEvidence']['responses'][0];path=pathlib.Path(tmp)/saved['file']
                self.assertTrue(path.exists())
                with self.assertRaisesRegex(ValueError,'guest PPP addresses are empty or duplicated'):
                    validate_peer_kernel([],[],[],[x['ip'] for x in page])
                retained=json.loads(path.read_bytes());self.assertEqual(retained['raw'],raw)
                self.assertEqual(retained['page'],{k:reply[k] for k in ['offset','limit','total','filtered','read','complete','capped']})
                self.assertEqual(retained['responseSha256'],hashlib.sha256(raw.encode()).hexdigest())
                self.assertEqual(saved['sha256'],hashlib.sha256(path.read_bytes()).hexdigest())
                self.assertTrue(retained['complete']);self.assertIn('wall',retained['started']);self.assertIn('elapsed',retained['finished'])
                remote.assert_called_once();self.assertEqual(remote.call_args.args[0],
                    "ubus -t 20 call bm.pppoe sessions '{\"offset\": 0, \"limit\": 500}'")

    def test_unread_page_and_malformed_json_keep_original_failure_and_response(self):
        with tempfile.TemporaryDirectory() as tmp:
            report={};evidence=GuestEvidence(pathlib.Path(tmp)/'raw.json',report)
            page={**self.guest_page(['10.64.0.2']),'read':False}
            reply=guest_call(Mock(return_value=json.dumps(page)),evidence,'bm.pppoe','sessions')
            with self.assertRaisesRegex(RuntimeError,'unread or incomplete sessions'):validate_page(reply,'sessions',0,500,readable=True)
            malformed='{"sessions": '+(' '*5000)
            with self.assertRaises(json.JSONDecodeError):guest_call(Mock(return_value=malformed),evidence,'bm.pppoe','sessions')
            row=json.loads((pathlib.Path(tmp)/report['guestEvidence']['responses'][-1]['file']).read_bytes())
            self.assertEqual(row['raw'],malformed);self.assertFalse(row['truncated']);self.assertFalse(row['complete']);self.assertFalse(row['decoded'])
            self.assertFalse(report['guestEvidence']['complete'])

    def test_transport_error_retains_exact_stdout_and_is_not_replaced_by_write_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            report={};evidence=GuestEvidence(pathlib.Path(tmp)/'raw.json',report)
            failure=subprocess.CalledProcessError(1,['ssh'],output=b'\xffpartial')
            with self.assertRaises(subprocess.CalledProcessError) as caught:
                guest_call(Mock(side_effect=failure),evidence,'bm.pppoe','sessions')
            self.assertIs(caught.exception,failure)
            row=json.loads((pathlib.Path(tmp)/report['guestEvidence']['responses'][0]['file']).read_bytes())
            self.assertEqual(base64.b64decode(row['raw']),failure.stdout);self.assertFalse(row['complete'])
            with patch('os.open',side_effect=OSError('fixture denied')),self.assertRaises(subprocess.CalledProcessError) as caught:
                guest_call(Mock(side_effect=failure),evidence,'bm.pppoe','sessions')
            self.assertIs(caught.exception,failure);self.assertFalse(report['guestEvidence']['complete'])
            self.assertIn('fixture denied',report['guestEvidence']['errors'][0]['error'])

    def test_success_status_and_uncaptured_calls_keep_values_and_call_count_on_evidence_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            report={};evidence=GuestEvidence(pathlib.Path(tmp)/'raw.json',report)
            raw=' {"up":true,"name":"réseau"} ';remote=Mock(return_value=raw)
            with patch('os.open',side_effect=OSError('fixture denied')):
                self.assertEqual(guest_call(remote,evidence,'network.interface.lan','status'),json.loads(raw))
            self.assertFalse(report['guestEvidence']['complete']);self.assertEqual(evidence.state['attempted'],1)
            self.assertEqual(guest_call(remote,evidence,'system','board'),json.loads(raw))
            self.assertEqual(remote.call_count,2);self.assertEqual(evidence.state['attempted'],1)

    def test_unicode_decode_error_retains_original_bytes_and_same_exception(self):
        with tempfile.TemporaryDirectory() as tmp:
            report={};evidence=GuestEvidence(pathlib.Path(tmp)/'raw.json',report)
            failure=UnicodeDecodeError('utf-8',b'\xffresponse',0,1,'fixture invalid')
            with self.assertRaises(UnicodeDecodeError) as caught:
                guest_call(Mock(side_effect=failure),evidence,'bm.pppoe','sessions')
            self.assertIs(caught.exception,failure)
            row=json.loads((pathlib.Path(tmp)/evidence.state['responses'][0]['file']).read_bytes())
            self.assertEqual(base64.b64decode(row['raw']),failure.object)
            self.assertEqual(row['responseSha256'],hashlib.sha256(failure.object).hexdigest())
            self.assertFalse(row['complete']);self.assertFalse(row['decoded'])

    def test_evidence_or_timestamp_failure_never_replaces_functional_exception(self):
        for fault in ['timestamp','retain']:
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as tmp:
                report={};evidence=GuestEvidence(pathlib.Path(tmp)/'raw.json',report);original=ValueError('original RPC failure')
                context=(patch.dict(guest_call.__globals__,snapshot=Mock(side_effect=[{},RuntimeError('clock fixture')]))
                         if fault=='timestamp' else patch.object(evidence,'retain',side_effect=OSError('writer fixture')))
                with context,self.assertRaises(ValueError) as caught:
                    guest_call(Mock(side_effect=original),evidence,'bm.pppoe','sessions')
                self.assertIs(caught.exception,original);self.assertFalse(evidence.state['complete'])
                self.assertTrue(evidence.state['errors'])

    def test_guest_capture_caps_are_explicit_and_do_not_change_response(self):
        with tempfile.TemporaryDirectory() as tmp:
            report={};evidence=GuestEvidence(pathlib.Path(tmp)/'raw.json',report)
            value={'padding':'x'*(transport['GUEST_RESPONSE_BYTES']+1)};raw=json.dumps(value)
            self.assertEqual(guest_call(Mock(return_value=raw),evidence,'bm.wanbind'),value)
            saved=evidence.state['responses'][0];row=json.loads((pathlib.Path(tmp)/saved['file']).read_bytes())
            self.assertTrue(row['truncated']);self.assertFalse(row['complete']);self.assertEqual(len(row['raw'].encode()),4096)
            self.assertEqual(row['responseBytes'],len(raw.encode()));self.assertEqual(row['responseSha256'],hashlib.sha256(raw.encode()).hexdigest())
            self.assertLessEqual(saved['bytes'],transport['GUEST_ARTIFACT_BYTES'])
            # Exhaust a small aggregate using actual serialized bytes; never overwrite saved evidence.
            globals_=GuestEvidence.retain.__globals__
            with patch.dict(globals_,GUEST_TOTAL_BYTES=evidence.state['reservedBytes']+1):
                self.assertEqual(guest_call(Mock(return_value='{}'),evidence,'bm.wanbind'),{})
            self.assertEqual(evidence.state['saved'],1);self.assertFalse(evidence.state['complete'])
            self.assertIn('ceiling',evidence.state['errors'][-1]['error'])
            self.assertEqual(evidence.state['bytes'],sum(p.stat().st_size for p in pathlib.Path(tmp).glob('raw-guest-*.json')))

    def test_link_removed_during_lookup_requires_a_complete_same_namespace_dump(self):
        gone = subprocess.CompletedProcess([], 2, b'',
            b'RTNETLINK answers: No such device\nCannot send link get request: No such device\n')
        remaining = subprocess.CompletedProcess([], 0, b'[{"ifname":"lo","ifindex":1}]', b'')
        with patch('transport_clients.subprocess.run', side_effect=[gone, remaining]) as command:
            self.assertIsNone(link('veth', 'fixture'))
            self.assertEqual(command.call_args_list[1].args[0], ['ip', '-n', 'fixture', '-j', 'link', 'show'])
        # A recreated name is returned to the caller's ifindex/ownership check.
        recreated = subprocess.CompletedProcess([], 0, b'[{"ifname":"veth","ifindex":99}]', b'')
        with patch('transport_clients.subprocess.run', side_effect=[gone, recreated]):
            self.assertEqual(link('veth')['ifindex'], 99)

    def test_link_dump_failure_or_ambiguity_is_not_absence(self):
        gone = subprocess.CompletedProcess([], 2, b'', b'RTNETLINK answers: No such device\n')
        for code, stdout, stderr in [(1, b'[]', b'permission denied'),
                                     (0, b'[]', b'Dump was interrupted'),
                                     (0, b'{}', b''), (0, b'null', b''),
                                     (0, b'[{"ifindex":1}]', b''),
                                     (0, b'[{"ifname":"veth","ifindex":1},{"ifname":"veth","ifindex":2}]', b'')]:
            with self.subTest(code=code, stdout=stdout, stderr=stderr), \
                    patch('transport_clients.subprocess.run', side_effect=[gone, subprocess.CompletedProcess([], code, stdout, stderr)]), \
                    self.assertRaises(RuntimeError):
                link('veth')

    def test_link_permission_errors_are_not_retried_as_missing(self):
        for stderr in [b'Operation not permitted', b'Cannot open network namespace: No such file or directory']:
            with patch('transport_clients.subprocess.run', return_value=subprocess.CompletedProcess([], 1, b'', stderr)) as command, \
                    self.assertRaises(RuntimeError):
                link('veth', 'fixture')
            self.assertEqual(command.call_count, 1)
        with patch('transport_clients.subprocess.run', return_value=subprocess.CompletedProcess([], 1, b'', b'Device "veth" does not exist.')) as command:
            self.assertIsNone(link('veth'))
            self.assertEqual(command.call_count, 1)

    def test_pagination_retains_every_row_and_requires_consistent_metadata(self):
        first = {'assignments': [{'ip': i} for i in range(500)], 'total': 1000,
                 'filteredCount': 1000, 'offset': 0, 'limit': 500, 'capped': True}
        last = {**first, 'assignments': [{'ip': i} for i in range(500,1000)],
                'offset': 500, 'capped': False}
        a,total = validate_page(first,'assignments',0,500)
        b,total = validate_page(last,'assignments',500,500,total)
        self.assertEqual([r['ip'] for r in a+b],list(range(1000)))
        # A byte-bounded page can be shorter than requested and still progress.
        short = {**first, 'assignments': first['assignments'][:30]}
        self.assertEqual(len(validate_page(short,'assignments',0,500)[0]),30)
        for changes in [{'capped':False},{'capped':1},{'total':999},{'filteredCount':999},
                        {'offset':1},{'limit':499},{'assignments':[]},{'ok':False}]:
            with self.subTest(changes=changes),self.assertRaises(RuntimeError):
                validate_page({**first,**changes},'assignments',0,500,1000)
        with self.assertRaises(RuntimeError):validate_page({**last,'capped':True},'assignments',500,500,1000)
        sessions={**first,'sessions':first['assignments'],'read':True,'complete':True}
        sessions['filtered']=sessions.pop('filteredCount')
        validate_page(sessions,'sessions',0,500,readable=True)
        for key in ['read','complete']:
            with self.assertRaises(RuntimeError):validate_page({**sessions,key:False},'sessions',0,500,readable=True)

    def test_peer_oracle_cannot_accept_missing_duplicate_or_wrong_wan(self):
        wanted = {('tcp', 'a'): {'ip': '10.10.0.20', 'wan': 'r5101', 'wanIp': '10.64.0.2'},
                  ('udp', 'b'): {'ip': '10.10.0.21', 'wan': 'r5102', 'wanIp': '10.64.0.3'}}
        rows = [{'protocol': p, 'token': t, 'client': v['ip'], 'wan': v['wan'],
                 'source': (v['wanIp'], 32100), 'matchesWan': True} for (p, t), v in wanted.items()]
        verify(rows, wanted)
        bad = [rows[:1], rows + rows[:1], [rows[0], rows[0]]]
        for key, value in [('source', ('10.64.0.99', 32100)), ('client', '10.10.0.99'),
                           ('wan', 'r5999'), ('token', 'old-run'), ('protocol', 'icmp')]:
            changed = copy.deepcopy(rows)
            changed[0][key] = value
            bad.append(changed)
        for value in bad:
            with self.subTest(value=value), self.assertRaises(ValueError):
                verify(value, wanted)

    def test_dhcp_identity_cannot_escape_owned_names_or_bridge_port_budget(self):
        lan = ipaddress.ip_interface('10.10.0.1/21')
        names, groups = set(), {}
        for index in range(1, 1001):
            row = {'mac': '02:42:39:00:' + (index // 256).to_bytes(1).hex() + ':' + (index % 256).to_bytes(1).hex(),
                   'ip': str(lan.network.network_address + index + 10)}
            one = client_identity(row, lan)
            self.assertLessEqual(len(one['veth']), 15)
            names.add(one['namespace'])
            groups[one['bridge']] = groups.get(one['bridge'], 0) + 1
        self.assertEqual(len(names), 1000)
        self.assertEqual(sorted(groups.values()), [200, 400, 400])
        for row in [{'mac': '../../eth0', 'ip': '10.10.0.20'},
                    {'mac': '02:42:39:00:00:00', 'ip': '10.10.0.20'},
                    {'mac': '02:42:39:00:03:e9', 'ip': '10.10.0.20'},
                    {'mac': '02:42:39:00:00:01', 'ip': '192.0.2.1'},
                    {'mac': '02:42:39:00:00:01', 'ip': '10.10.0.1'}]:
            with self.subTest(row=row), self.assertRaises(ValueError):
                client_identity(row, lan)

    def test_partial_or_different_ownership_is_not_adopted(self):
        with tempfile.TemporaryDirectory() as directory:
            file = pathlib.Path(directory) / 'client.json'
            expected = {'namespace': 'bmr-s5c0001', 'ip': '10.10.0.20'}
            self.assertTrue(marker(file, expected))
            with self.assertRaises(RuntimeError): marker(file, expected)
            ready(file, expected)
            self.assertFalse(marker(file, expected))
            with self.assertRaises(RuntimeError): marker(file, {**expected, 'ip': '10.10.0.21'})
            self.assertEqual(json.loads(file.read_text())['identity'], expected)

    def test_tcp_partial_reads_and_udp_echo_use_distinct_kernel_sockets(self):
        token = b'BMS5' + bytes(20)
        spec = {'ip': '10.10.0.20', 'peer': '10.64.0.1', 'token': token.hex(), 'tcpPort': 39001, 'udpPort': 39002}
        tcp, udp = MagicMock(), MagicMock()
        for sock in [tcp, udp]:
            sock.__enter__.return_value = sock
            sock.getsockname.return_value = (spec['ip'], 40000)
            sock.getpeername.return_value = (spec['peer'], 39001)
        tcp.recv.side_effect = [token[:10], token[10:] + b't']
        udp.recv.return_value = token + b'u'
        with patch('transport_client.socket.socket', side_effect=[tcp, udp]):
            result = exchange(spec)
        self.assertEqual(set(result['flows']), {'tcp', 'udp'})
        tcp.sendall.assert_called_once_with(token + b't')
        udp.sendall.assert_called_once_with(token + b'u')
        tcp.bind.assert_called_once_with((spec['ip'], 0))
        udp.bind.assert_called_once_with((spec['ip'], 0))
        tcp.recv.side_effect = [b'']
        with patch('transport_client.socket.socket', return_value=tcp), self.assertRaises(RuntimeError):
            exchange(spec)
        tcp.recv.side_effect = [token + b't']
        udp.recv.return_value = b'wrong transaction'
        with patch('transport_client.socket.socket', side_effect=[tcp, udp]), self.assertRaises(RuntimeError):
            exchange(spec)


if __name__ == '__main__':
    unittest.main()
