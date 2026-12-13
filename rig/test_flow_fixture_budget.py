"""Finite two-client flow contracts; HOST sockets/children only, no VM access."""
import ast
import copy
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import types
import unittest
from unittest.mock import Mock,patch

import flow_batch
import flow_fixture_budget as f
import host_neighbors
import transport_client
import upgrade_fixture as fixture


ENV=fixture.environment(dict(role='upgrade',name='bm-upgrade-acceptance',host='127.0.0.1',
    port=2223,rigRoot='/owned/bm-upgrade-acceptance',dataPlane=fixture.KIND))
DHCP=[dict(mac='02:42:39:00:00:01',ip='10.241.0.100'),dict(mac='02:42:39:00:00:02',ip='10.241.0.101')]
CLIENTS=[{**row,'wan':'r241'+str(101+i),'wanIp':'127.0.0.1','table':10101+i,'pref':20000+i}
    for i,row in enumerate(fixture.selected_clients(DHCP,ENV))]


def neighbor():
    return dict(boot='HOST-fixture',kernel='HOST-fixture',netNamespace=1,
        limits=dict(gc_thresh1=2048,gc_thresh2=4096,gc_thresh3=8192),
        counters=dict(entriesMax=2,table_fulls=0,forced_gc_runs=0,unresolved_discards=0))


class Clock:
    def __init__(self):self.at=1000.
    def __call__(self):return self.at
    def sleep(self,n):self.at+=n


class FlowBudgetTests(unittest.TestCase):
    def test_one_absolute_origin_and_each_phase_strict_boundary(self):
        clock=Clock()
        with patch.object(f.time,'monotonic',clock):
            budget=f.Budget({})
            for name,seconds in f.ENDS.items():
                clock.at=1000+seconds-1e-6;self.assertGreater(budget.left(name),0)
                clock.at=1000+seconds
                with self.assertRaisesRegex(ValueError,'absolute deadline'):budget.left(name)
            self.assertEqual(budget.row['absoluteEnds'],dict(start=1030.,clients=1080.,close=1090.,final=1120.))
    def test_clock_unknown_boolean_nonfinite_and_rollback_refused(self):
        for value in (None,True,float('nan'),float('inf')):
            with patch.object(f.time,'monotonic',lambda:value),self.assertRaises(ValueError):f.Budget({})
        clock=Clock()
        with patch.object(f.time,'monotonic',clock):
            budget=f.Budget({});clock.at+=1;budget.left('start');clock.at-=.5
            with self.assertRaisesRegex(ValueError,'nondecreasing'):budget.left('start')
    def test_parallel_listener_clock_reads_cannot_reverse_bookends(self):
        actual_clock=f.time.monotonic;guard=threading.Lock();state=dict(active=0,maximum=0);errors=[]
        def clock():
            with guard:state['active']+=1;state['maximum']=max(state['maximum'],state['active'])
            f.time.sleep(.001)
            value=actual_clock()
            with guard:state['active']-=1
            return value
        with patch.object(f.time,'monotonic',clock):
            budget=f.Budget({})
            def worker():
                try:
                    for _ in range(10):budget.left('clients')
                except Exception as error:errors.append(str(error))
            threads=[threading.Thread(target=worker) for _ in range(2)]
            for thread in threads:thread.start()
            for thread in threads:thread.join(timeout=1)
        self.assertFalse(any(t.is_alive() for t in threads));self.assertEqual(errors,[])
        self.assertEqual(state['maximum'],1)
    def test_exact_two_owned_clients_and_window_admission(self):
        self.assertEqual(f.admit(copy.deepcopy(CLIENTS),1,ENV),ENV)
        for rows,window in ((CLIENTS[:1],1),(CLIENTS+CLIENTS[:1],1),(CLIENTS,2),(CLIENTS,True),([CLIENTS[0]]*2,1)):
            with self.subTest(count=len(rows),window=window),self.assertRaises(ValueError):f.admit(rows,window,ENV)
        for field in ('namespace','veth','ip','mac'):
            rows=copy.deepcopy(CLIENTS);rows[0][field]='foreign'
            with self.subTest(field=field),self.assertRaises(ValueError):f.admit(rows,1,ENV)
    def test_explicit_opt_in_and_generic_300_body_unchanged(self):
        with patch.object(f,'run_fixture_batch',return_value='fixture') as call:
            self.assertEqual(flow_batch.run_batch(CLIENTS,{},lambda:None,window=1,upgrade_fixture=ENV,genuine241_budget=True),'fixture')
            call.assert_called_once()
        with self.assertRaises(ValueError):flow_batch.run_batch(CLIENTS,{},lambda:None,genuine241_budget=1)
        with patch.object(f,'run_fixture_batch') as branch,patch.object(host_neighbors,'snapshot',side_effect=PermissionError('unread')):
            report=flow_batch.run_batch([dict(ip='10.10.0.2',index=1)],{},lambda:None)
            self.assertFalse(report['complete']);branch.assert_not_called()
        tree=ast.parse(Path(flow_batch.__file__).read_bytes())
        ceilings=[k.value.value for n in ast.walk(tree) if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute)
            and n.func.attr=='as_completed' for k in n.keywords if k.arg=='timeout']
        self.assertEqual(ceilings,[300])
    def test_fragmented_tcp_uses_one_whole_eight_second_allowance(self):
        clock=Clock();report=dict(errors=[],observed=[])
        class Connection:
            def __init__(self):self.timeouts=[]
            def __enter__(self):return self
            def __exit__(self,*args):pass
            def settimeout(self,left):self.timeouts.append(left)
            def recv(self,n):clock.at+=3;return b'x'
        conn=Connection()
        with patch.object(f.time,'monotonic',clock):
            echo=f.Echo(f.Budget({}),report,{})
            echo.connection(conn,('127.0.0.1',12345))
        self.assertEqual(conn.timeouts,[8,5,2]);self.assertLess(clock.at,1012)
        self.assertTrue(echo.stop.is_set());self.assertIn('whole TCP connection deadline',report['errors'][0])
    def test_four_tokens_foreign_and_duplicate_transactions_never_observations(self):
        for proto in ('tcp','udp'):
            with self.subTest(proto=proto):
                report=dict(errors=[],observed=[]);body=b'correct'
                echo=f.Echo(f.Budget({}),report,{(proto,body.hex()):CLIENTS[0]})
                self.assertTrue(echo.receive(proto,body,('127.0.0.1',12345)))
                self.assertFalse(echo.receive(proto,body,('127.0.0.1',12345)))
                self.assertEqual(len(report['observed']),1);self.assertTrue(echo.stop.is_set())
        report=dict(errors=[],observed=[]);echo=f.Echo(f.Budget({}),report,{})
        for _ in range(100):self.assertFalse(echo.receive('udp',b'foreign',('127.0.0.1',12345)))
        self.assertEqual(report['observed'],[]);self.assertLessEqual(len(report['errors']),8)
    def test_real_transport_protocol_sends_once_per_protocol_no_application_retry(self):
        sent=[]
        class Client:
            def __enter__(self):return self
            def __exit__(self,*args):pass
            def settimeout(self,v):pass
            def bind(self,v):self.source=v
            def connect(self,v):self.target=v
            def sendall(self,v):self.body=v;sent.append(v)
            def recv(self,n):return self.body
            def getsockname(self):return self.source
            def getpeername(self):return self.target
        spec=dict(ip=DHCP[0]['ip'],peer=ENV['peerAddress'],token=(b'BMS5'+b'0'*20).hex(),
            topologyLan=ENV['lanInterface'],upgradeFixture=ENV,tcpPort=12345,udpPort=12346)
        with patch.object(transport_client.socket,'socket',side_effect=lambda *a:Client()):
            result=transport_client.exchange(spec)
        self.assertEqual(len(sent),2);self.assertEqual(set(result['flows']),{'tcp','udp'})
        self.assertEqual([v[-1:] for v in sent],[b't',b'u'])
    def test_all_listener_joins_share_original_close_end(self):
        clock=Clock();timeouts=[]
        class Thread:
            def join(self,timeout):timeouts.append(timeout);clock.at+=2
            def is_alive(self):return False
        with patch.object(f.time,'monotonic',clock):
            echo=f.Echo(f.Budget({}),dict(errors=[],observed=[]),{})
            echo.threads=[Thread(),Thread(),Thread(),Thread()];clock.at=1080
            echo.close()
        self.assertEqual(timeouts,[10,8,6,4])
    def test_unknown_or_excess_worker_closure_refuses(self):
        for count in (1,5):
            with self.subTest(count=count):
                echo=f.Echo(f.Budget({}),dict(errors=[],observed=[]),{})
                echo.threads=[types.SimpleNamespace(join=lambda **k:None,is_alive=lambda:count==1) for _ in range(count)]
                with self.assertRaisesRegex(ValueError,'closure unknown'):echo.close()
    def test_join_cannot_renew_deadline_after_late_worker(self):
        clock=Clock()
        class Late:
            def join(self,timeout):clock.at+=timeout
            def is_alive(self):return False
        with patch.object(f.time,'monotonic',clock):
            echo=f.Echo(f.Budget({}),dict(errors=[],observed=[]),{});echo.threads=[Late(),Late()]
            clock.at=1089
            with self.assertRaisesRegex(ValueError,'close absolute deadline'):echo.close()
    @unittest.skipUnless(os.name=='posix','owned POSIX process groups')
    def test_real_owned_child_output_and_group_reaped(self):
        owned=f.Clients(f.Budget({}))
        try:
            code,body,errors=owned.run([sys.executable,'-I','-B','-c','import sys;sys.stdout.buffer.write(sys.stdin.buffer.read())'],b'owned-flow')
            self.assertEqual((code,body,errors),(0,b'owned-flow',b''))
            self.assertTrue(owned.budget.row['children'][0]['closed'])
        finally:owned.close()
    @unittest.skipUnless(os.name=='posix','owned POSIX process groups')
    def test_real_child_overflow_never_loaded_or_qualified(self):
        owned=f.Clients(f.Budget({}))
        try:
            with self.assertRaisesRegex(ValueError,'output'):
                owned.run([sys.executable,'-I','-B','-c','import sys;sys.stdout.buffer.write(b"x"*65537)'],b'')
        finally:owned.close()
    def test_client_timeout_stops_unstarted_second_and_uses_shared_reap(self):
        clock=Clock();child=Mock(pid=123,returncode=-9);child.poll.side_effect=[None]*3000
        with patch.object(f.time,'monotonic',clock),patch.object(f.time,'sleep',clock.sleep),patch.object(f.subprocess,'Popen',return_value=child):
            owned=f.Clients(f.Budget({}))
            with self.assertRaisesRegex(ValueError,'client25 deadline'):owned.run(['/owned/client'],b'')
            child.poll.side_effect=None;child.poll.return_value=None
            with patch.object(f.os,'killpg',side_effect=[None,ProcessLookupError()]):owned.close()
        self.assertEqual(len(owned.budget.row['children']),1)
        self.assertTrue(owned.budget.row['children'][0]['closed']);self.assertLessEqual(clock.at,1025.02)
        self.assertLessEqual(child.wait.call_args.kwargs['timeout'],65)
    def test_surviving_child_group_is_unknown_even_after_process_exit(self):
        owned=f.Clients(f.Budget({}));child=Mock(pid=123,returncode=0);owned.active=child
        owned.budget.row['children'].append(dict(created=True,closed=False,pid=123))
        with patch.object(f.os,'killpg',return_value=None),self.assertRaisesRegex(ValueError,'group closure unknown'):owned.close()
        self.assertFalse(owned.budget.row['children'][0]['closed'])

    def run_host_wire(self,*,change=None):
        # Only the HOST fixture substitutes loopback and a client socket call;
        # the real admission, protocol receiver, budgets, native close and
        # source-address observation validator remain the production functions.
        start=f.Echo.start
        def loopback(echo,peer):return start(echo,'127.0.0.1')
        def client(owned,argv,data):
            spec=json.loads(data);token=bytes.fromhex(spec['token'])
            owned.budget.row['children'].append(dict(created=True,closed=True,pid=len(owned.budget.row['children'])+100))
            for proto,kind in (('tcp',socket.SOCK_STREAM),('udp',socket.SOCK_DGRAM)):
                with socket.socket(socket.AF_INET,kind) as sock:
                    sock.settimeout(1);sock.connect(('127.0.0.1',spec[proto+'Port']))
                    body=token+proto[0].encode();sock.sendall(body)
                    self.assertEqual(sock.recv(25),body)
            return 0,b'{"flows":{"tcp":{},"udp":{}}}',b''
        with patch.object(host_neighbors,'snapshot',side_effect=lambda:neighbor()),patch.object(f.Echo,'start',loopback),patch.object(f.Clients,'run',client):
            if change:return change(lambda:f.run_fixture_batch(copy.deepcopy(CLIENTS),{},lambda:None,window=1,upgrade_fixture=ENV,verify=flow_batch.VERIFY))
            return f.run_fixture_batch(copy.deepcopy(CLIENTS),{},lambda:None,window=1,upgrade_fixture=ENV,verify=flow_batch.VERIFY)
    def test_whole_branch_real_tcp_udp_four_oracles_and_native_close(self):
        report=self.run_host_wire()
        self.assertTrue(report['complete'],report);self.assertEqual(len(report['observed']),4)
        self.assertEqual(len(report['results']),2);self.assertTrue(report['fixtureBudget']['closureKnown'])
        self.assertEqual(report['fixtureBudget']['applicationUDPRetries'],0)
    def test_unknown_child_cleanup_never_green_or_claimed_closed(self):
        def change(run):
            with patch.object(f.Clients,'close',side_effect=ValueError('unknown group')):return run()
        report=self.run_host_wire(change=change)
        self.assertFalse(report['complete']);self.assertFalse(report['fixtureBudget']['ownedClosed'])
        self.assertIn('unknown group',' '.join(report['errors']))
    def test_native_unread_after_successful_flows_never_business_pass(self):
        def change(run):
            with patch.object(host_neighbors,'snapshot',side_effect=[neighbor(),PermissionError('unread closing')]):return run()
        report=self.run_host_wire(change=change)
        self.assertEqual(len(report['observed']),4);self.assertFalse(report['complete'])
        self.assertTrue(report['fixtureBudget']['ownedClosed'])
    def test_native_closing_overrun_keeps_failure_even_when_flows_succeeded(self):
        clock=Clock()
        def change(run):
            def late(watch):clock.at=1121.;return True
            with patch.object(f.time,'monotonic',clock),patch.object(f.NeighborWatch,'finish',late):return run()
        report=self.run_host_wire(change=change)
        self.assertEqual(len(report['observed']),4);self.assertFalse(report['complete'])
        self.assertTrue(report['fixtureBudget']['ownedClosed'])
        self.assertIn('final absolute deadline',' '.join(report['errors']))
    def test_partial_missing_listener_closes_owned_socket_no_client_spawn(self):
        real_socket=socket.socket;calls=[]
        def partial(*args):
            calls.append(args)
            if len(calls)==2:raise OSError('missing UDP listener')
            return real_socket(*args)
        with patch.object(host_neighbors,'snapshot',side_effect=lambda:neighbor()),patch.object(f.socket,'socket',side_effect=partial),patch.object(f.Clients,'run') as client:
            # Bind before second creation is local and must not use fixture IP.
            original=f.Echo.start
            with patch.object(f.Echo,'start',lambda e,p:original(e,'127.0.0.1')):
                report=f.run_fixture_batch(copy.deepcopy(CLIENTS),{},lambda:None,window=1,upgrade_fixture=ENV,verify=flow_batch.VERIFY)
        self.assertFalse(report['complete']);client.assert_not_called()
        self.assertTrue(report['fixtureBudget']['ownedClosed']);self.assertIn('missing UDP',report['error'])


if __name__=='__main__':unittest.main()
