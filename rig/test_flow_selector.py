"""Owned echo lifecycle checks; local loopback is not VM forwarding evidence."""
import copy
import json
import os
import resource
import socket
import subprocess
import sys
import threading
import unittest
from unittest.mock import Mock,patch

import flow_batch as flow


class Connection:
    def __init__(self,chunks=(),sends=()):
        self.chunks=list(chunks);self.sends=list(sends);self.sent=b'';self.closed=0
    def setblocking(self,value):self.blocking=value
    def recv(self,n):
        value=self.chunks.pop(0)
        if isinstance(value,BaseException):raise value
        assert len(value)<=n
        return value
    def send(self,body):
        n=self.sends.pop(0) if self.sends else len(body)
        if isinstance(n,BaseException):raise n
        self.sent+=body[:n];return n
    def close(self):self.closed+=1


class Listener(Connection):
    def __init__(self,connections=()):super().__init__();self.connections=list(connections)
    def accept(self):return self.connections.pop(0),('127.1.0.2',12345)
    def bind(self,address):self.bound=address
    def settimeout(self,value):self.timeout=value
    def listen(self,value):self.backlog=value
    def getsockname(self):return ('127.0.0.1',12345)
    def recvfrom(self,n):raise OSError('injected listener read failure')


class Watch:
    def __init__(self,*args):self.start=Mock();self.finish=Mock(return_value=True)


class FlowSelectorTests(unittest.TestCase):
    def loop(self,connections,events,*,limit=2,receive=None):
        listener=Listener(connections);stop=threading.Event();report=dict(errors=[])
        def select(read,write,error,seconds):
            self.assertLessEqual(seconds,.25)
            event=events.pop(0)
            if event is None:stop.set();return [],[],[]
            if isinstance(event,BaseException):raise event
            return event(listener)
        with patch.object(flow.select,'select',side_effect=select):
            flow._tcp_loop(listener,stop,receive or (lambda *_:True),report,threading.Lock(),limit)
        return report,listener

    def test_fragmented_tcp_and_partial_echo_keep_all_25_bytes(self):
        body=b'x'*25;conn=Connection([body[:1],body[1:]],[1,24]);seen=[]
        report,_=self.loop([conn],[lambda l:([l],[],[]),lambda _:([conn],[],[]),lambda _:([conn],[],[]),lambda _:([],[conn],[]),lambda _:([],[conn],[]),None],receive=lambda *v:(seen.append(v) or True))
        self.assertEqual(conn.sent,body);self.assertEqual(seen,[('tcp',body,('127.1.0.2',12345))])
        self.assertEqual(conn.closed,1);self.assertEqual(report['errors'],[])
        self.assertEqual(report['tcpConnections'],dict(limit=2,maximumActive=1,accepted=1,closed=1,complete=True,closeErrors=[]))

    def test_unknown_token_never_echoes_and_owned_socket_closes(self):
        conn=Connection([b'x'*25]);seen=[]
        report,_=self.loop([conn],[lambda l:([l],[],[]),lambda _:([conn],[],[]),None],receive=lambda *v:(seen.append(v) and False))
        self.assertEqual(len(seen),1);self.assertEqual(conn.sent,b'');self.assertEqual(conn.closed,1)
        self.assertTrue(report['tcpConnections']['complete'])

    def test_short_eof_and_read_error_preserve_failed_transactions(self):
        for value in (b'',OSError('read failed')):
            with self.subTest(value=value):
                conn=Connection([value]);report,_=self.loop([conn],[lambda l:([l],[],[]),lambda _:([conn],[],[]),None])
                self.assertEqual(conn.closed,1);self.assertEqual(len(report['errors']),1)
                self.assertEqual(conn.sent,b'')

    def test_would_block_read_and_write_are_not_payload_failures(self):
        conn=Connection([BlockingIOError(),b'x'*25],[BlockingIOError(),25])
        report,_=self.loop([conn],[lambda l:([l],[],[]),lambda _:([conn],[],[]),lambda _:([conn],[],[]),lambda _:([],[conn],[]),lambda _:([],[conn],[]),None])
        self.assertEqual(conn.sent,b'x'*25);self.assertEqual(report['errors'],[]);self.assertEqual(conn.closed,1)

    def test_eight_second_read_idle_deadline_refuses_and_closes(self):
        conn=Connection();clock=[0.];events=[lambda l:([l],[],[]),lambda _:(clock.__setitem__(0,8.) or ([],[],[])),None]
        with patch.object(flow,'now',side_effect=lambda:clock[0]):report,_=self.loop([conn],events)
        self.assertEqual(report['errors'],['TCP: TCP socket timed out']);self.assertEqual(conn.closed,1)

    def test_partial_write_has_whole_eight_second_send_deadline(self):
        conn=Connection([b'x'*25],[1]);clock=[0.]
        events=[lambda l:([l],[],[]),lambda _:([conn],[],[]),lambda _:([],[conn],[]),lambda _:(clock.__setitem__(0,8.) or ([],[],[])),None]
        with patch.object(flow,'now',side_effect=lambda:clock[0]):report,_=self.loop([conn],events)
        self.assertEqual(conn.sent,b'x');self.assertEqual(conn.closed,1);self.assertIn('timed out',report['errors'][0])

    def test_connection_limit_refuses_extra_and_closes_full_inventory(self):
        a,b,c=Connection(),Connection(),Connection();listener=Listener([a,b,c]);stop=threading.Event();report=dict(errors=[])
        with patch.object(flow.select,'select',return_value=([listener],[],[])),self.assertRaisesRegex(ValueError,'inventory exceeded'):
            flow._tcp_loop(listener,stop,lambda *_:True,report,threading.Lock(),2)
        self.assertEqual([x.closed for x in (a,b,c)],[1,1,1]);self.assertEqual(report['tcpConnections']['maximumActive'],2)
        self.assertEqual(report['tcpConnections']['accepted'],3);self.assertEqual(report['tcpConnections']['closed'],3)

    def test_selector_failure_preserved_while_active_connections_close(self):
        conn=Connection();listener=Listener([conn]);stop=threading.Event();report=dict(errors=[]);fault=RuntimeError('selector failed')
        with patch.object(flow.select,'select',side_effect=[([listener],[],[]),fault]),self.assertRaises(RuntimeError) as got:
            flow._tcp_loop(listener,stop,lambda *_:True,report,threading.Lock(),2)
        self.assertIs(got.exception,fault);self.assertEqual(conn.closed,1)

    def test_stop_closes_partial_connections_without_handler_threads(self):
        conn=Connection([b'x']);report,_=self.loop([conn],[lambda l:([l],[],[]),lambda _:([conn],[],[]),None])
        self.assertEqual(conn.closed,1);self.assertEqual(conn.sent,b'');self.assertTrue(report['tcpConnections']['complete'])

    def orchestration(self,fail_at,*,save_failure=False):
        made=[];sockets=[];watch=Watch();saved=[]
        class Thread:
            def __init__(self,**kwargs):self.target=kwargs['target'];self.args=kwargs['args'];self.ident=None;self.joined=0;made.append(self)
            def start(self):
                if len(made)==fail_at:raise RuntimeError('injected native thread start failure')
                self.ident=len(made)
            def join(self,timeout):
                if self.ident is None:raise AssertionError('join before start')
                self.joined+=1
            def is_alive(self):return False
        def sock(*args):value=Listener();sockets.append(value);return value
        def save():
            saved.append(True)
            if save_failure and watch.finish.called:raise ValueError('injected final save failure')
        with patch.object(flow,'NeighborWatch',return_value=watch),patch.object(flow.threading,'Thread',Thread),patch.object(flow.socket,'socket',side_effect=sock),patch.object(flow.subprocess,'run') as run:
            report=flow.run_batch([dict(ip='10.10.0.2',index=1,wan='w',wanIp='1.2.3.4',namespace='fixture',lan=None)],{},save)
        run.assert_not_called();return report,made,sockets,watch,saved

    def test_first_listener_start_failure_never_joins_unstarted_or_skips_neighbor(self):
        report,threads,sockets,watch,saved=self.orchestration(1)
        self.assertFalse(report['complete']);self.assertIn('native thread start failure',report['error'])
        self.assertEqual(threads[0].joined,0);self.assertEqual(sockets[0].closed,1);watch.finish.assert_called_once();self.assertTrue(saved)

    def test_second_start_failure_closes_started_listener_and_preserves_primary(self):
        report,threads,sockets,watch,saved=self.orchestration(2,save_failure=True)
        self.assertFalse(report['complete']);self.assertIn('native thread start failure',report['error'])
        self.assertEqual([t.joined for t in threads],[1,0]);self.assertEqual([s.closed for s in sockets],[1,1]);watch.finish.assert_called_once()
        self.assertEqual(report['cleanupErrors'][0]['stage'],'final-save')

    def test_neighbor_finish_error_cannot_mask_start_failure(self):
        watch=Watch();watch.finish.side_effect=OSError('unread neighbor closing')
        with patch.object(flow,'NeighborWatch',return_value=watch),patch.object(flow.threading.Thread,'start',side_effect=RuntimeError('cannot start native thread')):
            with patch.object(flow.socket,'socket',return_value=Listener()):report=flow.run_batch([dict(ip='x',index=1)],{},lambda:None)
        self.assertIn('cannot start native thread',report['error']);self.assertFalse(report['complete']);self.assertEqual(report['cleanupErrors'][0]['stage'],'host-neighbors')

    def test_async_listener_error_keeps_traceback_and_unconditional_cleanup(self):
        made=[];watch=Watch()
        class Thread:
            def __init__(self,**kwargs):self.fn=kwargs['target'];self.args=kwargs['args'];self.ident=None;made.append(self)
            def start(self):self.ident=len(made);self.fn(*self.args)
            def join(self,timeout):pass
            def is_alive(self):return False
        class Executor:
            def __init__(self,**kwargs):pass
            def submit(self,fn,one):
                future=flow.concurrent.futures.Future();future.set_result(fn(one));return future
            def shutdown(self,**kwargs):pass
        good=subprocess.CompletedProcess([],0,b'{}',b'')
        with patch.object(flow,'NeighborWatch',return_value=watch),patch.object(flow.threading,'Thread',Thread),patch.object(flow.socket,'socket',side_effect=lambda *_:Listener()),patch.object(flow,'_tcp_loop',side_effect=RuntimeError('injected async selector failure')),patch.object(flow.concurrent.futures,'ThreadPoolExecutor',Executor),patch.object(flow.subprocess,'run',return_value=good):
            report=flow.run_batch([dict(ip='x',index=1,wan='w',namespace='LOCAL',lan=None)],{},lambda:None)
        self.assertFalse(report['complete']);self.assertEqual(len(made),2)
        self.assertEqual(report['listenerFailures'][0]['stage'],'listener')
        self.assertIn('injected async selector failure',report['listenerFailures'][0]['traceback'])
        self.assertIn('TCP/UDP transaction or listener failed',report['error'])
        self.assertTrue(all(v['closed'] for v in report['listenerOwnership']));watch.finish.assert_called_once()

    def test_final_oracle_runs_after_both_joins_and_refuses_late_rows(self):
        for late in ('unknown','duplicate'):
            with self.subTest(late=late):
                report={};made=[];order=[];watch=Watch();actual_verify=flow.VERIFY
                class Thread:
                    def __init__(self,**kwargs):self.ident=None;made.append(self)
                    def start(self):self.ident=len(made)
                    def join(self,timeout):
                        order.append('join')
                        if len(order)==1:
                            report['observed'].append(dict(report['observed'][0]) if late=='duplicate' else dict(protocol='tcp',token='00'*25,source=['127.0.0.1',1],client=None,wan=None))
                    def is_alive(self):return False
                class Executor:
                    def __init__(self,**kwargs):pass
                    def submit(self,fn,one):
                        future=flow.concurrent.futures.Future();future.set_result(fn(one));return future
                    def shutdown(self,**kwargs):pass
                def run(argv,*,input,**kwargs):
                    spec=json.loads(input)
                    for protocol in ('tcp','udp'):
                        report['observed'].append(dict(protocol=protocol,token=(bytes.fromhex(spec['token'])+protocol[0].encode()).hex(),source=['127.1.0.2',1],client=spec['ip'],wan='local'))
                    return subprocess.CompletedProcess(argv,0,b'{}',b'')
                def verify(rows,expected):
                    self.assertEqual(order,['join','join']);self.assertEqual(len(rows),3)
                    return actual_verify(rows,expected)
                with patch.object(flow,'NeighborWatch',return_value=watch),patch.object(flow.threading,'Thread',Thread),patch.object(flow.socket,'socket',side_effect=lambda *_:Listener()),patch.object(flow.concurrent.futures,'ThreadPoolExecutor',Executor),patch.object(flow.subprocess,'run',side_effect=run),patch.object(flow,'VERIFY',side_effect=verify) as oracle:
                    flow.run_batch([dict(ip='127.1.0.2',index=1,wan='local',wanIp='127.1.0.2',namespace='LOCAL',lan=None)],report,lambda:None)
                oracle.assert_called_once();watch.finish.assert_called_once()
                self.assertFalse(report['complete']);self.assertEqual(len(report['observed']),3)
                self.assertIn('missing/duplicate flow or unrecognized transaction',report['error'])
                self.assertEqual(report['errors'],[]);self.assertTrue(all(r['closed'] for r in report['listenerOwnership']))

    def test_partial_submit_harvests_prior_result_exception_and_cancelled(self):
        report={};watch=Watch();shutdown=[];made=[]
        class Thread:
            def __init__(self,**kwargs):self.ident=None;made.append(self)
            def start(self):self.ident=len(made)
            def join(self,timeout):pass
            def is_alive(self):return False
        class Executor:
            def __init__(self,**kwargs):self.count=0
            def submit(self,fn,one):
                self.count+=1
                if self.count==4:raise RuntimeError('submit native startup failed')
                future=flow.concurrent.futures.Future()
                if self.count==1:future.set_result(dict(ip=one['ip'],exit=0,value={},error=''))
                elif self.count==2:future.set_exception(ValueError('prior completed client exception'))
                else:future.cancel()
                return future
            def shutdown(self,**kwargs):shutdown.append(kwargs)
        clients=[dict(ip='local'+str(i),index=i,wan='w',namespace='LOCAL',lan=None) for i in range(1,6)]
        with patch.object(flow,'NeighborWatch',return_value=watch),patch.object(flow.threading,'Thread',Thread),patch.object(flow.socket,'socket',side_effect=lambda *_:Listener()),patch.object(flow.concurrent.futures,'ThreadPoolExecutor',Executor),patch.object(flow,'VERIFY') as oracle:
            flow.run_batch(clients,report,lambda:None)
        self.assertFalse(report['complete']);self.assertEqual(report['error'],'RuntimeError: submit native startup failed')
        self.assertEqual(report['results'],[dict(ip='local1',exit=0,value={},error='')])
        self.assertEqual([r['state'] for r in report['futureOutcomes']],['result','exception','cancelled'])
        self.assertIn('prior completed client exception',report['errors'][0]);self.assertIn('ValueError',report['futureOutcomes'][1]['traceback'])
        self.assertEqual(report['retainedFutures'],3);self.assertEqual(report['submissionAttempted'],4)
        self.assertEqual(report['cancelledClients'],1);self.assertEqual(report['notAttemptedClients'],1)
        self.assertEqual(report['submissionUnknownClients'],1);self.assertEqual(report['submissionFailure']['outcome'],'UNKNOWN')
        self.assertEqual(report['submissionFailure']['ip'],'local4');self.assertEqual(shutdown,[dict(wait=True,cancel_futures=True)])
        oracle.assert_not_called();watch.finish.assert_called_once();self.assertTrue(all(r['closed'] for r in report['listenerOwnership']))


@unittest.skipUnless(sys.platform=='linux' and os.environ.get('BM_FLOW_SELECTOR_SCALE_LOCAL')=='1','explicit bounded owned loopback-only scale exercise')
class FlowSelectorLocalScaleTests(unittest.TestCase):
    def test_actual_1000_tcp_udp_tokens_with_loaded_report_and_1gib_as(self):
        self.assertEqual(resource.getrlimit(resource.RLIMIT_AS),(1<<30,1<<30))
        # A portable allocated report shape, not archive/private or product data.
        loaded={'retained':[str(i)+':'+('x'*4096) for i in range(10240)]}
        clients=[dict(ip=f'127.1.{i//250}.{i%250+2}',index=i+1,namespace='LOCAL-ONLY',lan=None,wan='local'+str(i),wanIp=f'127.1.{i//250}.{i%250+2}') for i in range(1000)]
        original_socket=socket.socket;original_thread=threading.Thread;created=[]
        class BoundSocket(original_socket):
            def bind(self,address):return super().bind(('127.0.0.1',address[1]) if address[0]=='10.64.0.1' else address)
        def thread(**kwargs):created.append(kwargs['target'].__name__);return original_thread(**kwargs)
        def exchange(argv,*,input,capture_output,timeout):
            self.assertEqual(timeout,25);spec=json.loads(input);result=dict(flows={})
            for protocol,kind in [('tcp',socket.SOCK_STREAM),('udp',socket.SOCK_DGRAM)]:
                body=bytes.fromhex(spec['token'])+protocol[0].encode()
                with original_socket(socket.AF_INET,kind) as client:
                    client.settimeout(8);client.bind((spec['ip'],0));client.connect(('127.0.0.1',spec[protocol+'Port']))
                    if protocol=='tcp':
                        client.sendall(body[:1]);client.sendall(body[1:]);received=b''
                        while len(received)<25:
                            part=client.recv(25-len(received))
                            if not part:raise ValueError('short local echo')
                            received+=part
                    else:client.sendall(body);received=client.recv(256)
                    self.assertEqual(received,body);result['flows'][protocol]=dict(bytes=len(received))
            return subprocess.CompletedProcess(argv,0,json.dumps(result).encode(),b'')
        watch=Watch();saved=[]
        with patch.object(flow,'NeighborWatch',return_value=watch),patch.object(flow.socket,'socket',BoundSocket),patch.object(flow.threading,'Thread',side_effect=thread),patch.object(flow.subprocess,'run',side_effect=exchange):
            report=flow.run_batch(clients,{},lambda:saved.append(True))
        self.assertEqual(len(loaded['retained']),10240);self.assertTrue(report['complete'],report)
        self.assertEqual(len(report['results']),1000);self.assertEqual(len(report['observed']),2000)
        self.assertEqual(created.count('listen'),2);self.assertLessEqual(len(created),10)
        self.assertTrue(report['tcpConnections']['complete']);self.assertEqual(report['tcpConnections']['accepted'],1000)
        self.assertEqual(report['tcpConnections']['closed'],1000);self.assertLessEqual(report['tcpConnections']['maximumActive'],16)
        self.assertTrue(all(r['closed'] for r in report['listenerOwnership']));self.assertEqual(report['cleanupErrors'],[])
        watch.finish.assert_called_once()
        print('LOCAL_SELECTOR_SCALE '+json.dumps(dict(clients=1000,observed=2000,listenerThreads=2,totalCreatedThreads=len(created),maximumActive=report['tcpConnections']['maximumActive'],loadedReportStringBytes=sum(len(x) for x in loaded['retained']),maxRSSKiB=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,VMForwardingCredit=False)))
