"""Bounded TCP/UDP batch with a peer-side source-address oracle.

Callers supply independently verified client/route identities and hold the
target lock. This engine never changes namespaces, addresses or router state.
"""
import concurrent.futures
import json
import runpy
import secrets
import select
import socket
import subprocess
import threading
import traceback

from elapsed_clock import now
from host_neighbors import NeighborWatch
from rig_cases import RIG

VERIFY=runpy.run_path(str(RIG/'transport-vm.py'))['verify_observations']


def _tcp_loop(listener,stop,receive,report,lock,limit):
    """One listener owns at most twice the existing client window of sockets."""
    active={};listener.setblocking(False)
    stats=report['tcpConnections']=dict(limit=limit,maximumActive=0,accepted=0,closed=0,complete=False)
    def close(conn):
        conn.close();active.pop(conn,None);stats['closed']+=1
    def failed(conn,error):
        with lock:report['errors'].append('TCP: '+str(error))
        close(conn)
    try:
        while not stop.is_set():
            tick=now()
            for conn,state in list(active.items()):
                if tick>=state['deadline']:failed(conn,TimeoutError('TCP socket timed out'))
            readers=[listener]+[c for c,v in active.items() if v['reply'] is None]
            writers=[c for c,v in active.items() if v['reply'] is not None]
            delay=min([.25]+[max(0,v['deadline']-now()) for v in active.values()])
            readable,writable,_=select.select(readers,writers,[],delay)
            for conn in readable:
                if stop.is_set():break
                if conn is listener:
                    try:accepted,address=listener.accept()
                    except BlockingIOError:continue
                    stats['accepted']+=1
                    try:
                        if len(active)>=limit:raise ValueError('bounded TCP connection inventory exceeded')
                        accepted.setblocking(False)
                        active[accepted]=dict(address=address,body=b'',reply=None,deadline=now()+8)
                        stats['maximumActive']=max(stats['maximumActive'],len(active))
                    except BaseException:
                        try:accepted.close();stats['closed']+=1
                        except Exception as error:
                            with lock:report['errors'].append('TCP accepted socket cleanup: '+str(error))
                        raise
                    continue
                if conn not in active:continue
                state=active[conn]
                try:
                    part=conn.recv(25-len(state['body']))
                    if not part:raise ValueError('short TCP request')
                    state['body']+=part;state['deadline']=now()+8
                    if len(state['body'])==25:
                        if receive('tcp',state['body'],state['address']):state['reply']=state['body']
                        else:close(conn)
                except BlockingIOError:continue
                except Exception as error:failed(conn,error)
            for conn in writable:
                if stop.is_set():break
                if conn not in active:continue
                state=active[conn]
                try:
                    sent=conn.send(state['reply'])
                    if sent<=0:raise ValueError('short TCP echo')
                    state['reply']=state['reply'][sent:]
                    if not state['reply']:close(conn)
                except BlockingIOError:continue
                except Exception as error:failed(conn,error)
    finally:
        errors=[]
        for conn in list(active):
            try:close(conn)
            except Exception as error:errors.append(type(error).__name__+': '+str(error))
        stats['closeErrors']=errors;stats['complete']=not active and not errors
        if errors:
            with lock:report['errors'].extend('TCP cleanup: '+error for error in errors)


def run_batch(clients, report, save, *, window=8, upgrade_fixture=None, genuine241_budget=False):
    if type(genuine241_budget) is not bool:
        raise ValueError('explicit genuine241 flow budget required')
    if genuine241_budget:
        from flow_fixture_budget import run_fixture_batch
        return run_fixture_batch(clients,report,save,window=window,
                                 upgrade_fixture=upgrade_fixture,verify=VERIFY)
    if not 1<=len(clients)<=1001 or not 1<=window<=16:raise ValueError('bounded isolated workload required')
    if len({c['ip'] for c in clients})!=len(clients) or len({c['index'] for c in clients})!=len(clients):
        raise ValueError('duplicate transport client')
    peer='10.64.0.1'
    if upgrade_fixture is not None:
        from upgrade_fixture import validate_environment, selected_clients
        upgrade_fixture=validate_environment(upgrade_fixture)
        if window!=1 or len(clients)!=2:
            raise ValueError('upgrade fixture requires two clients and one in-flight transaction')
        identities=selected_clients(clients,upgrade_fixture)
        if any(any(row.get(k)!=v for k,v in identity.items()) for row,identity in zip(clients,identities)):
            raise ValueError('complete owned upgrade namespace identity required')
        peer=upgrade_fixture['peerAddress']
    report.update(complete=False,observed=[],results=[],errors=[])
    neighbors=NeighborWatch(report,len(clients),save)
    stop=threading.Event();lock=threading.Lock();sockets=[];threads=[];ports={};expected={};selected=[]
    nonce=secrets.token_bytes(16)
    for row in clients:
        token=b'BMS5'+nonce+row['index'].to_bytes(4,'big')
        selected.append({**row,'token':token.hex()})
        for proto in ['tcp','udp']:expected[(proto,(token+proto[0].encode()).hex())]=row
    report['selected']=selected

    def receive(proto,body,address):
        wanted=expected.get((proto,body.hex()))
        with lock:report['observed'].append(dict(protocol=proto,token=body.hex(),source=list(address),
                     client=wanted['ip'] if wanted else None,wan=wanted['wan'] if wanted else None))
        return wanted is not None

    def listener_error(proto,stage,error):
        with lock:
            report['errors'].append(proto+': '+str(error))
            report.setdefault('listenerFailures',[]).append(dict(protocol=proto,stage=stage,
                type=type(error).__name__,error=str(error),traceback=traceback.format_exc()))
        stop.set()

    def listen(sock,proto):
        try:
            if proto=='tcp':
                _tcp_loop(sock,stop,receive,report,lock,window*2)
            else:
                while not stop.is_set():
                    try:
                        body,address=sock.recvfrom(256)
                        if receive('udp',body,address):sock.sendto(body,address)
                    except socket.timeout:continue
        except Exception as error:
            if not (stop.is_set() and isinstance(error,OSError)):
                listener_error(proto,'listener',error)

    def client(one):
        start=now();spec=dict(ip=one['ip'],peer=peer,token=one['token'],topologyLan=one['lan'],**ports)
        if upgrade_fixture is not None:spec['upgradeFixture']=upgrade_fixture
        got=subprocess.run(['ip','netns','exec',one['namespace'],'python3',str(RIG/'transport_client.py')],
                input=json.dumps(spec).encode(),capture_output=True,timeout=25)
        return dict(ip=one['ip'],namespace=one['namespace'],exit=got.returncode,ms=(now()-start)*1000,
                    value=json.loads(got.stdout) if got.returncode==0 else None,error=got.stderr.decode())

    primary=None;executor=None;futures=[]
    report['cleanupErrors']=[];report['listenerOwnership']=[]
    def cleanup(stage,action):
        try:return action()
        except Exception as error:
            report['cleanupErrors'].append(dict(stage=stage,type=type(error).__name__,error=str(error)))
            report['complete']=False
            report.setdefault('error',f'{type(error).__name__}: {error}')
    try:
        neighbors.start()
        for proto,kind in [('tcp',socket.SOCK_STREAM),('udp',socket.SOCK_DGRAM)]:
            sock=socket.socket(socket.AF_INET,kind);sockets.append(sock);sock.bind((peer,0));sock.settimeout(.25)
            if proto=='tcp':sock.listen(window*2)
            ports[proto+'Port']=sock.getsockname()[1]
            t=threading.Thread(target=listen,args=(sock,proto),daemon=True)
            owner=dict(protocol=proto,startAttempted=True,started=False,closed=False)
            threads.append((t,owner));report['listenerOwnership'].append(owner)
            try:t.start();owner['started']=True
            except BaseException as error:
                owner.update(startError=type(error).__name__+': '+str(error),started=t.ident is not None)
                # An interrupted start with no published identity is unknown,
                # while RuntimeError from a failed native start created no thread.
                owner['startUnknown']=not isinstance(error,RuntimeError) and t.ident is None
                raise
        report['listeners']=dict(address=peer,**ports);save()
        executor=concurrent.futures.ThreadPoolExecutor(max_workers=window)
        report['submissionAttempted']=0
        for one in selected:
            report['submissionAttempted']+=1
            try:futures.append(executor.submit(client,one))
            except BaseException as error:
                # submit may have queued work before native worker startup failed.
                # No returned Future is not evidence that the client never ran.
                report['submissionFailure']=dict(ip=one['ip'],index=one['index'],
                    type=type(error).__name__,error=str(error),traceback=traceback.format_exc(),outcome='UNKNOWN')
                raise
        for done in concurrent.futures.as_completed(futures,timeout=300):
            row=done.result();report['results'].append(row)
            if row['exit']!=0:raise ValueError('client transaction failed; unstarted clients cancelled')
    except BaseException as error:
        primary=error;report['error']=f'{type(error).__name__}: {error}'
    finally:
        # Keep receivers alive while already-submitted clients drain, including
        # a partial submit failure. Harvest every retained Future exactly once.
        if executor is not None:cleanup('client-executor',lambda:executor.shutdown(wait=True,cancel_futures=True))
        report['retainedFutures']=len(futures)
        report['notAttemptedClients']=len(selected)-report.get('submissionAttempted',0)
        report['submissionUnknownClients']=int('submissionFailure' in report)
        report['cancelledClients']=sum(f.cancelled() for f in futures)
        report['futureOutcomes']=[]
        known={r['ip'] for r in report['results']}
        for one,future in zip(selected,futures):
            outcome=dict(ip=one['ip'],index=one['index'])
            report['futureOutcomes'].append(outcome)
            if future.cancelled():outcome['state']='cancelled';continue
            if not future.done():outcome['state']='pending-UNKNOWN';continue
            try:
                row=future.result();outcome['state']='result'
                if row['ip'] not in known:report['results'].append(row);known.add(row['ip'])
            except BaseException as error:
                outcome.update(state='exception',type=type(error).__name__,error=str(error),traceback=traceback.format_exc())
                report['errors'].append('client: '+str(error))
        stop.set()
        for sock in sockets:cleanup('listener-socket',sock.close)
        for thread,owner in threads:
            # Only two listener threads exist. TCP connections have no OS thread.
            if owner['started'] or thread.ident is not None:
                cleanup('listener-join-'+owner['protocol'],lambda t=thread:t.join(timeout=10))
                owner['closed']=not thread.is_alive()
            else:owner['closed']=not owner.get('startUnknown',False)
            if not owner['closed']:
                report['cleanupErrors'].append(dict(stage='listener-closure-'+owner['protocol'],error='owned listener closure unknown'))
                report['complete']=False
        host_ok=cleanup('host-neighbors',neighbors.finish)
        # The final token/WAN oracle consumes the immutable receiver result,
        # after both owned listeners closed. Never verify a moving row list.
        if primary is None:
            try:
                if report['errors'] or any(r['exit'] for r in report['results']):
                    raise ValueError('TCP/UDP transaction or listener failed')
                if (report['cleanupErrors'] or host_ok is not True
                        or any(not owner['closed'] for _,owner in threads)
                        or 'tcpConnections' in report and not report['tcpConnections']['complete']):
                    raise ValueError('owned flow closing incomplete')
                if (len(report['results'])!=len(selected) or len(futures)!=len(selected)
                        or any(r['state']!='result' for r in report['futureOutcomes'])):
                    raise ValueError('client outcomes incomplete')
                VERIFY(report['observed'],expected);report['complete']=True
            except BaseException as error:
                primary=error;report['error']=f'{type(error).__name__}: {error}'
        if report['cleanupErrors']:report.setdefault('error','owned flow cleanup failed')
        cleanup('final-save',save)
    if primary is not None and not isinstance(primary,Exception):raise primary
    return report
