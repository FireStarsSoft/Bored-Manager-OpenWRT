"""Opt-in two-client forwarding within one finite G241 flow allocation.

The general flow engine retains its existing budget. This branch creates only
two listeners, two TCP connection workers and one serial owned client process.
All blocking operations and closure share the original absolute phase ends.
"""
import json
import math
import os
import secrets
import signal
import socket
import subprocess
import tempfile
import threading
import time

from host_neighbors import NeighborWatch
from rig_cases import RIG

ENDS=dict(start=30,clients=80,close=90,final=120)
CLIENT_SECONDS=25
SOCKET_SECONDS=8
STDOUT_CAP=65536
STDERR_CAP=16384


def need(value,message):
    if not value:raise ValueError(message)


class Budget:
    def __init__(self,report):
        self.t0=time.monotonic()
        need(type(self.t0) in (int,float) and math.isfinite(self.t0),'finite flow clock')
        self.last=self.t0
        self.clockLock=threading.Lock()
        self.row=dict(schema=1,seconds=120,startedMonotonic=self.t0,
            absoluteEnds={k:self.t0+v for k,v in ENDS.items()},
            clientSeconds=25,clients=2,window=1,expectedFlows=4,
            applicationUDPRetries=0,ownedClosed=False,closureKnown=False,
            phases=[],children=[])
        report['fixtureBudget']=self.row
    def left(self,phase):
        with self.clockLock:
            now=time.monotonic()
            need(type(now) in (int,float) and math.isfinite(now) and now>=self.last,
                 'finite nondecreasing flow clock')
            self.last=now
        left=self.row['absoluteEnds'][phase]-now
        need(left>0,'genuine241 '+phase+' absolute deadline')
        return left
    def phase(self,name):
        self.left(name)
        self.row['phases'].append(dict(name=name,atMonotonic=self.last))


def admit(clients,window,environment):
    from upgrade_fixture import validate_environment,selected_clients
    need(type(window) is int and window==1 and type(clients) is list and len(clients)==2,
         'genuine241 budget requires exactly two clients/window1')
    need(all(type(row) is dict and type(row.get('index')) is int and row['index'] in (1,2)
             for row in clients),'typed genuine241 client indices')
    environment=validate_environment(environment)
    identities=selected_clients(clients,environment)
    need(all(all(row.get(k)==v for k,v in identity.items()) for row,identity in zip(clients,identities)),
         'complete owned genuine241 client identities')
    need(all(len({r[k] for r in clients})==2 for k in ('ip','index','namespace')),
         'two distinct owned clients')
    return environment


class Echo:
    def __init__(self,budget,report,expected):
        self.budget=budget;self.report=report;self.expected=expected
        self.stop=threading.Event();self.lock=threading.Lock()
        self.sockets=[];self.connections=[];self.threads=[];self.seen=set()
        self.tcpAccepted=0;self.listenerNames=set()
    def error(self,error):
        with self.lock:
            if len(self.report['errors'])<8:self.report['errors'].append(str(error)[:512])
            self.stop.set()
    def receive(self,proto,body,address):
        key=(proto,body.hex())
        with self.lock:
            wanted=self.expected.get(key)
            if wanted is None or key in self.seen:
                if len(self.report['errors'])<8:self.report['errors'].append('foreign or unexpected duplicate '+proto+' transaction')
                self.stop.set()
                return False
            self.seen.add(key)
            self.report['observed'].append(dict(protocol=proto,token=body.hex(),source=list(address),
                client=wanted['ip'],wan=wanted['wan']))
            return True
    def connection(self,conn,address):
        # A fragmented read never renews the original eight-second allowance.
        end=min(self.budget.row['absoluteEnds']['clients'],time.monotonic()+SOCKET_SECONDS)
        try:
            with conn:
                body=b''
                while len(body)<25:
                    left=min(end-time.monotonic(),self.budget.left('clients'))
                    need(left>0,'whole TCP connection deadline')
                    conn.settimeout(left);part=conn.recv(25-len(body))
                    need(bool(part),'short TCP request');body+=part
                if self.receive('tcp',body,address):
                    left=min(end-time.monotonic(),self.budget.left('clients'))
                    need(left>0,'whole TCP echo deadline');conn.settimeout(left);conn.sendall(body)
        except Exception as error:self.error('TCP: '+str(error))
    def listen(self,sock,proto):
        while not self.stop.is_set():
            try:
                sock.settimeout(min(.25,self.budget.left('clients')))
                if proto=='tcp':
                    conn,address=sock.accept()
                    with self.lock:
                        if self.stop.is_set():conn.close();return
                        if self.tcpAccepted>=2:
                            conn.close();self.report['errors'].append('extra TCP connection refused');self.stop.set();return
                        self.tcpAccepted+=1;self.connections.append(conn)
                        worker=threading.Thread(target=self.connection,args=(conn,address),daemon=True)
                        self.threads.append(worker)
                        worker.start()
                else:
                    body,address=sock.recvfrom(256)
                    if self.receive('udp',body,address):sock.sendto(body,address)
            except socket.timeout:continue
            except Exception as error:
                if not self.stop.is_set():self.error(proto+': '+str(error))
                return
    def start(self,peer):
        ports={}
        for proto,kind in (('tcp',socket.SOCK_STREAM),('udp',socket.SOCK_DGRAM)):
            self.budget.left('start')
            sock=socket.socket(socket.AF_INET,kind);self.sockets.append(sock)
            sock.bind((peer,0))
            if proto=='tcp':sock.listen(2)
            ports[proto+'Port']=sock.getsockname()[1]
            thread=threading.Thread(target=self.listen,args=(sock,proto),daemon=True)
            self.threads.append(thread);thread.start();self.listenerNames.add(proto)
        need(self.listenerNames=={'tcp','udp'} and len(self.sockets)==2,'both owned listeners required')
        return ports
    def close(self):
        self.stop.set()
        # Stop accepting before taking the bounded worker inventory. Accepted
        # connections are tracked before their workers start under this lock.
        with self.lock:
            for sock in [*self.sockets,*self.connections]:
                try:sock.shutdown(socket.SHUT_RDWR)
                except OSError:pass
                sock.close()
        index=0
        while index<len(self.threads):
            self.threads[index].join(timeout=self.budget.left('close'));self.budget.left('close');index+=1
        need(len(self.threads)<=4 and not any(t.is_alive() for t in self.threads),
             'owned listener/connection closure unknown')


class Clients:
    def __init__(self,budget):self.budget=budget;self.active=None;self.streams=[]
    def run(self,argv,data):
        # One serial worker and at most one child. Creation may not start after
        # the clients phase; reaping is charged to the original +90 close end.
        self.budget.left('clients')
        need(self.active is None and len(self.budget.row['children'])<2,'one serial genuine241 client worker')
        out=tempfile.TemporaryFile();err=tempfile.TemporaryFile();incoming=tempfile.TemporaryFile()
        self.streams.extend((out,err,incoming));incoming.write(data);incoming.seek(0)
        row=dict(argv=list(argv),created=False,closed=False);self.budget.row['children'].append(row)
        child=subprocess.Popen(argv,stdin=incoming,stdout=out,stderr=err,start_new_session=True)
        self.active=child;row.update(created=True,pid=child.pid)
        end=min(self.budget.row['absoluteEnds']['clients'],time.monotonic()+CLIENT_SECONDS)
        while True:
            need(os.fstat(out.fileno()).st_size<=STDOUT_CAP and os.fstat(err.fileno()).st_size<=STDERR_CAP,
                 'bounded genuine241 client output')
            code=child.poll()
            if code is not None:break
            left=min(end-time.monotonic(),self.budget.left('clients'))
            need(left>0,'genuine241 client25 deadline')
            time.sleep(min(.01,left))
        need(time.monotonic()<end,'genuine241 client25 deadline')
        self.budget.left('clients')
        # The pinned transport child only opens sockets; it spawns no child.
        # A surviving process group is nevertheless unknown, never assumed gone.
        self.closed_group(child)
        row.update(exit=code,closed=True);self.active=None
        out.seek(0);err.seek(0);body=out.read(STDOUT_CAP+1);errors=err.read(STDERR_CAP+1)
        need(len(body)<=STDOUT_CAP and len(errors)<=STDERR_CAP,'bounded complete client output')
        return code,body,errors
    @staticmethod
    def closed_group(child):
        try:os.killpg(child.pid,0)
        except ProcessLookupError:return
        raise ValueError('owned client group closure unknown')
    def close(self):
        child=self.active
        if child is not None:
            if child.poll() is None:os.killpg(child.pid,signal.SIGKILL)
            child.wait(timeout=self.budget.left('close'))
            self.closed_group(child)
            self.budget.left('close')
            self.budget.row['children'][-1].update(closed=True,exit=child.returncode)
            self.active=None
        for stream in self.streams:stream.close()
        self.streams=[]
        self.budget.left('close')
        need(all(r.get('closed') is True for r in self.budget.row['children']),
             'owned client closure unknown')


def run_fixture_batch(clients,report,save,*,window,upgrade_fixture,verify):
    environment=admit(clients,window,upgrade_fixture)
    report.update(complete=False,observed=[],results=[],errors=[])
    budget=Budget(report);neighbors=NeighborWatch(report,2,save)
    owned=Clients(budget);expected={};selected=[];nonce=secrets.token_bytes(16)
    for row in clients:
        token=b'BMS5'+nonce+row['index'].to_bytes(4,'big');selected.append({**row,'token':token.hex()})
        for proto in ('tcp','udp'):expected[(proto,(token+proto[0].encode()).hex())]=row
    need(len(expected)==4,'four unique genuine241 transaction identities')
    report['selected']=selected;echo=Echo(budget,report,expected);primary=None
    try:
        budget.phase('start');neighbors.start();budget.left('start')
        ports=echo.start(environment['peerAddress']);budget.left('start')
        report['listeners']=dict(address=environment['peerAddress'],**ports);save();budget.left('start')
        budget.phase('clients')
        for one in selected:
            spec=dict(ip=one['ip'],peer=environment['peerAddress'],token=one['token'],
                      topologyLan=one['lan'],upgradeFixture=environment,**ports)
            began=time.monotonic()
            code,body,errors=owned.run(['ip','netns','exec',one['namespace'],'python3',str(RIG/'transport_client.py')],json.dumps(spec).encode())
            row=dict(ip=one['ip'],namespace=one['namespace'],exit=code,
                ms=(time.monotonic()-began)*1000,value=json.loads(body) if code==0 else None,error=errors.decode())
            report['results'].append(row);save();budget.left('clients')
            need(code==0 and not errors,'client transaction failed; remaining client not started')
        need(len(report['results'])==2 and echo.seen==set(expected) and not report['errors'],
             'all four complete unique TCP/UDP transactions required')
        need(len(budget.row['children'])==2 and all(r.get('created') is True and r.get('closed') is True
             for r in budget.row['children']) and echo.tcpAccepted==2,
             'exact two owned client processes and TCP workers required')
        verify(report['observed'],expected)
    except BaseException as error:
        primary=error;report['error']=type(error).__name__+': '+str(error)
    finally:
        closed=True;budget.row['phases'].append(dict(name='close',atMonotonic=time.monotonic()))
        for close in (owned.close,echo.close):
            try:close()
            except BaseException as error:
                closed=False;report['errors'].append('closure: '+type(error).__name__+': '+str(error))
        budget.row.update(ownedClosed=closed,closureKnown=closed)
        try:
            budget.left('close');budget.phase('final')
            host_ok=neighbors.finish();budget.left('final')
            report['complete']=primary is None and closed and host_ok and not report['errors']
        except BaseException as error:
            report['complete']=False;report['errors'].append('native closing: '+str(error))
        try:
            save();budget.left('final')
        except BaseException as error:
            report['complete']=False;report['errors'].append('publication: '+str(error))
        budget.row['finishedMonotonic']=time.monotonic()
    return report
