#!/usr/bin/env python3
"""Measure selected client TCP/UDP throughput at an unchanged reference load.

Only bm-scale-s500 :2222 and its private PPP peer 10.64.0.1 are supported.
iperf3 is installed on the WSL host, never on the guest. No bandwidth guarantee.
"""
import argparse
import contextlib
import datetime as dt
import ipaddress
import json
import os
import pathlib
import signal
import socket
import subprocess
import time

from dhcp_renew import inspect_client
from dhcp_wire import active_leases, verified_clients
from elapsed_clock import now, clock_name
from host_neighbors import NeighborWatch
from lab_session import LabSession
from latency_summary import cpu_summary
from measurement_context import host_context
from measurement_quality import memory_values
from network_recovery import kernel_proof
from peer_state import read_peer_state
from pass_totals import aggregate_window, distribution
from rig_cases import RIG, load_profile
from rig_runner import fingerprint, save_json, source_hashes, target_lock
from resource_observer import ResourceCapture
from scale_state import ReferenceState
from throughput import pair, aggregate, cpu_load, client_argv

PEER='10.64.0.1'
LCP_SECONDS=120


def listening(process, address, port):
    """Check the server's actual socket inode; never consume its one-off test."""
    if process.poll() is not None: return False
    directory=pathlib.Path('/proc')/str(process.pid)/'fd'
    inodes=set()
    for file in directory.iterdir():
        try: name=os.readlink(file)
        except FileNotFoundError: continue
        if name.startswith('socket:['): inodes.add(name[8:-1])
    expected=socket.inet_aton(address)[::-1].hex().upper()+f':{port:04X}'
    return any(row.split()[1]==expected and row.split()[3]=='0A' and row.split()[9] in inodes
               for row in pathlib.Path('/proc/net/tcp').read_text().splitlines()[1:])


def stop_owned(process):
    if process.poll() is not None: return
    os.killpg(process.pid,signal.SIGTERM)
    try: process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid,signal.SIGKILL);process.wait(timeout=5)


def log_file_limit():
    import resource
    resource.setrlimit(resource.RLIMIT_FSIZE,(16*1024**2,16*1024**2))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ['profile','out','wire-clients']:parser.add_argument('--'+name,required=True)
    for name in ['wan','lan','clients']:parser.add_argument('--'+name,type=int,required=True)
    parser.add_argument('--streams',type=int,default=1)
    parser.add_argument('--seconds',type=int,default=20)
    parser.add_argument('--repeats',type=int,default=3)
    parser.add_argument('--protocol',choices=['tcp','udp'],required=True)
    parser.add_argument('--udp-mbps',type=int,default=1,help='per stream offered Mbps, 1..20')
    parser.add_argument('--tcp-mbps',type=int,help='optional per-stream offered Mbps, 1..100; omit for unpaced TCP')
    parser.add_argument('--capture-log',action='store_true',help='diagnostic logread stream, bounded to 16 MiB')
    parser.add_argument('--capture-resources',action='store_true',help='diagnostic 1-second guest/host /proc samples; 120 seconds and 32 MiB per round/file')
    parser.add_argument('--capture-lcp',action='store_true',help='passive diagnostic selected PPPoE/LCP headers on the owned bridge/tap; 120 seconds and 16 MiB per round')
    parser.add_argument('--lcp-wans',help='with --capture-lcp: 1..8 explicit comma-separated reference WAN sections')
    parser.add_argument('--peer-profile',help='optional pinned CLOSED managed peer activation')
    parser.add_argument('--peer-profile-sha256',help='exact SHA256 required with --peer-profile')
    parser.add_argument('--maintenance',action='store_true');parser.add_argument('--plan',action='store_true')
    args=parser.parse_args();profile=load_profile(args.profile)
    if bool(args.capture_lcp)!=bool(args.lcp_wans):
        parser.error('--capture-lcp and --lcp-wans are required together')
    lcp_sections=args.lcp_wans.split(',') if args.capture_lcp else []
    if args.capture_lcp and (args.wan!=500 or args.lan!=1000 or not 1<=len(lcp_sections)<=8
            or len(set(lcp_sections))!=len(lcp_sections)
            or any(section not in {'r5'+str(v) for v in range(101,601)} for section in lcp_sections)):
        parser.error('LCP capture requires 500 WANs/1000 clients and 1..8 unique reference WAN sections')
    if bool(args.peer_profile)!=bool(args.peer_profile_sha256):
        parser.error('--peer-profile and --peer-profile-sha256 are required together')
    if args.tcp_mbps is not None and (args.protocol!='tcp' or not 1<=args.tcp_mbps<=100):
        parser.error('--tcp-mbps requires TCP and 1..100 Mbps per stream')
    if profile['role']!='scale':parser.error('only bm-scale-s500 127.0.0.1:2222')
    if not args.maintenance or (not args.plan and os.geteuid()!=0):parser.error('root and --maintenance required; plan is offline')
    if (not 1<=args.wan<=500 or not 1<=args.lan<=1000 or not 1<=args.clients<=min(args.lan,64)
            or not 1<=args.streams<=4 or not 10<=args.seconds<=60 or not 1<=args.repeats<=3 or not 1<=args.udp_mbps<=20):
        parser.error('WAN 1..500, LAN 1..1000, measured clients 1..64, streams 1..4, seconds 10..60, repeats 1..3, UDP Mbps 1..20')
    out,wire=pathlib.Path(args.out).resolve(),pathlib.Path(args.wire_clients).resolve()
    if out.is_relative_to(RIG.parent) or not wire.is_file():parser.error('new external output and real DHCP evidence required')
    managed_peer=None
    if args.peer_profile:
        from peer_profile import load_ordinary_profile,OrdinaryPeerProfileGuard
        managed_peer=load_ordinary_profile(args.peer_profile,args.peer_profile_sha256,profile)
    out.mkdir(parents=True,exist_ok=False,mode=0o700)
    report=dict(schema=1,case='iperf3-throughput',complete=False,calibrated=False,target=profile['name'],ssh='127.0.0.1:2222',
        requestedLoad={'wan':args.wan,'lan':args.lan},measuredClients=args.clients,streamsPerClient=args.streams,
        protocol=args.protocol,seconds=args.seconds,repeats=args.repeats,rounds=[],elapsedClock=clock_name(),
        offeredMbpsPerStream=args.udp_mbps if args.protocol=='udp' else args.tcp_mbps,captureLog=args.capture_log,
        captureResources=args.capture_resources,diagnostic=args.capture_log or args.capture_resources or args.capture_lcp,
        toolHashes=source_hashes(),profileSha256=fingerprint(args.profile),wireSha256=fingerprint(wire),
        startedAt=dt.datetime.now(dt.timezone.utc).isoformat(),
        scope='selected clients at the full reference background load; per-machine observations, not a general Gbit/s promise')
    if args.capture_lcp:
        report.update(lcpCaptureRequested=True,lcpSelectedSections=lcp_sections,lcpCaptureWindowSeconds=LCP_SECONDS)
    if managed_peer is not None:report['peerProfile']=dict(pin=managed_peer['pin'],checks=[])
    vm=LabSession(profile,out,report);vm.save()
    if args.plan:
        report.update(planReady=True,state='planned; no target contacted',peer=PEER,
                      effect='temporary iperf3 processes on the host and owned client namespaces; no guest package/config changes')
        vm.save();print(json.dumps({'planReady':True}));return 0
    processes=[];reader=ReferenceState(vm,args.wan,args.lan);log_process=None;capture=None;row=None
    lcp_capture=None
    peer_guard=None;round_guard_pending=None
    neighbors=NeighborWatch(report,args.lan,vm.save)
    def peer_check(label):
        if peer_guard is None:return
        check=dict(label=label,verified=False,startedAt=dt.datetime.now(dt.timezone.utc).isoformat())
        report['peerProfile']['checks'].append(check)
        try:
            check['proof']=peer_guard.verify(label)
            if check['proof'].get('verified') is not True:raise ValueError('managed peer verification incomplete')
            check['verified']=True
        except (Exception,KeyboardInterrupt) as error:
            check['error']=type(error).__name__+': '+str(error)
            raise
        finally:check['finishedAt']=dt.datetime.now(dt.timezone.utc).isoformat()
        vm.save()
    def cleanup_peer_check(label):
        try:peer_check(label)
        except (Exception,KeyboardInterrupt) as error:
            report.setdefault('peerProfileErrors',[]).append(dict(label=label,error=type(error).__name__+': '+str(error)))
            report.setdefault('error',type(error).__name__+': '+str(error))
    def finish_capture():
        nonlocal capture
        if capture is None:return
        value=capture.finish();path=capture.directory/'resources-summary.json'
        row['resources']=dict(complete=value['complete'],path=str(path),sha256=fingerprint(path),acceptance=False)
        capture=None
        if not value['complete']:raise ValueError('resource diagnostic collection incomplete; raw files retained')
    def finish_lcp():
        nonlocal lcp_capture
        if lcp_capture is None:return
        value=lcp_capture.finish()
        row['lcpCapture']=value;lcp_capture=None;vm.save()
        if value.get('complete') is not True:
            raise ValueError('LCP diagnostic collection incomplete; raw files retained')
    def metrics(label):
        value={'cpuStat':vm.read(label+'-cpu','cat /proc/stat').decode(),
                'memory':vm.read(label+'-mem','cat /proc/meminfo').decode(),
                'conntrack':int(vm.read(label+'-conntrack','cat /proc/sys/net/netfilter/nf_conntrack_count').strip()),
                'processes':reader.processes(label+'-processes',False)}
        value['passes']={name:{'value':vm.call(label+'-'+name+'-stats','bm.'+('wanbind' if name=='binding' else name),'stats')}
                         for name in ['pppoe','binding']}
        memory=memory_values(value['memory'])
        vm.check(label+' RAM reserve',memory['MemAvailable']>=max(memory['MemTotal']*.15,65536))
        vm.check(label+' binding RSS',type(value['passes']['binding']['value'].get('rssKb')) is int
                 and 0<=value['passes']['binding']['value']['rssKb']<=40000)
        return value
    def stable(label,before):
        after=reader.read(label)
        for key in before['snapshot']:
            if key not in ['rules','routes','links','vlans']:
                vm.check(label+' stable '+key,after['snapshot'][key]==before['snapshot'][key])
        proof=kernel_proof(before['snapshot'],after['snapshot'],before['inventory'],after['inventory'],require_recreated=False)
        save_json(out/(label+'-kernel-proof.json'),proof)
        return after
    with target_lock(profile) as lock_fd,contextlib.ExitStack() as files:
        try:
            if managed_peer is not None:
                peer_guard=OrdinaryPeerProfileGuard(vm,managed_peer,lock_fd)
                peer_check('initial')
            vm.ownership();report['hostContext']=host_context()
            neighbors.start()
            if args.capture_log:
                log_process=subprocess.Popen(vm.ssh+['logread -f'],stdin=subprocess.DEVNULL,
                    stdout=files.enter_context((out/'router-live.log').open('xb')),
                    stderr=files.enter_context((out/'router-live.stderr').open('xb')),
                    start_new_session=True,preexec_fn=log_file_limit)
                processes.append(log_process)
            binary=pathlib.Path(subprocess.check_output(['which','iperf3'],text=True).strip()).resolve()
            report['iperf3']={'path':str(binary),'sha256':fingerprint(binary),
                'version':subprocess.check_output([str(binary),'--version'],text=True).strip()}
            before=reader.read('before');report['peerBefore']=read_peer_state([r['ip'] for r in before['inventory']['sessions']],vm.root/'work')
            lan=ipaddress.ip_interface('10.10.0.1/21')
            text=vm.read('leases','date +%s; cat /tmp/dhcp.leases').decode().splitlines()
            clients=verified_clients(json.loads(wire.read_text()),lan,before['snapshot']['boot'].strip(),args.lan,
                                     active_leases('\n'.join(text[1:]),int(text[0])))
            bindings={r['ip']:r for r in before['inventory']['assignments']}
            wans={r['section']:r for r in before['inventory']['sessions']}
            selected=[];used=set()
            # Prefer distinct WANs, then additional clients if a small workload
            # has fewer WANs than requested measured clients.
            ordered=sorted(clients,key=lambda r:ipaddress.IPv4Address(r['ip']))
            for distinct in [True,False]:
                for row in ordered:
                    binding=bindings[row['ip']]
                    if any(r['ip']==row['ip'] for r in selected) or distinct and binding['wan'] in used:continue
                    if (binding.get('mac')!=row['mac'] or binding.get('wanStatus')!='bound'
                            or binding.get('wanIp')!=wans.get(binding['wan'],{}).get('ip')):
                        raise ValueError('measured client DHCP identity and current WAN assignment disagree')
                    identity=inspect_client(row,lan,vm.root/'work/transport-clients')
                    selected.append({**identity,'wan':binding['wan'],'wanIp':binding['wanIp']});used.add(binding['wan'])
                    if len(selected)==args.clients:break
                if len(selected)==args.clients:break
            report['selected']=selected;vm.save()
            for repeat in range(args.repeats):
                prefix=f'round-{repeat+1}';directory=out/prefix;directory.mkdir();row=dict(complete=False,pairs=[])
                report['rounds'].append(row);vm.save();jobs=[]
                round_guard_pending=prefix
                peer_check(prefix+'-before')
                if args.capture_resources:
                    capture=ResourceCapture(vm,directory,report['peerBefore']['pid'],repeat+1)
                    capture.start()
                if args.capture_lcp:
                    from lcp_capture import LCPCapture
                    lcp_capture=LCPCapture(directory/'lcp.jsonl',before['inventory']['sessions'],
                        seconds=LCP_SECONDS,sections=lcp_sections)
                    row['lcpCapture']=lcp_capture.report
                    lcp_capture.start()
                for i,one in enumerate(selected):
                    with socket.socket() as reservation:reservation.bind((PEER,0));port=reservation.getsockname()[1]
                    base=directory/str(i)
                    server_out=files.enter_context(pathlib.Path(str(base)+'-server.json').open('xb'))
                    server_err=files.enter_context(pathlib.Path(str(base)+'-server.stderr').open('xb'))
                    server=subprocess.Popen([str(binary),'-s','-1','-4','-B',PEER,'-p',str(port),'-J','--idle-timeout','90'],
                        stdin=subprocess.DEVNULL,stdout=server_out,stderr=server_err,start_new_session=True)
                    processes.append(server);deadline=now()+10
                    while not listening(server,PEER,port):
                        if server.poll() is not None or now()>deadline:raise RuntimeError('owned iperf3 server did not bind its peer socket')
                        time.sleep(.05)
                    jobs.append(dict(client=one,port=port,base=base,server=server))
                row['before']=metrics(prefix+'-before')
                row['hostCpuBefore']=pathlib.Path('/proc/stat').read_text()
                row['hostMemoryBefore']=pathlib.Path('/proc/meminfo').read_text();started=now()
                for job in jobs:
                    one,base=job['client'],job['base']
                    command=['ip','netns','exec',one['namespace']]+client_argv(binary,peer=PEER,address=one['ip'],
                        port=job['port'],streams=args.streams,seconds=args.seconds,protocol=args.protocol,udp_mbps=args.udp_mbps,tcp_mbps=args.tcp_mbps)
                    job['process']=subprocess.Popen(command,stdin=subprocess.DEVNULL,
                        stdout=files.enter_context(pathlib.Path(str(base)+'-client.json').open('xb')),
                        stderr=files.enter_context(pathlib.Path(str(base)+'-client.stderr').open('xb')),start_new_session=True)
                    processes.append(job['process'])
                deadline=now()+args.seconds+25
                while any(job['process'].poll() is None for job in jobs):
                    if log_process is not None and log_process.poll() is not None:raise RuntimeError('diagnostic log capture stopped; inspect bounded log')
                    if now()>deadline:raise RuntimeError('throughput clients exceeded bounded duration')
                    if 'during' not in row and now()-started>=args.seconds/2:
                        row['during']=metrics(prefix+'-during')
                    time.sleep(.1)
                if any(job['process'].returncode for job in jobs):
                    raise RuntimeError('iperf3 sending client failed; inspect its retained stdout/stderr')
                for job in jobs:
                    server,client=job['server'],job['process'];server.wait(timeout=10)
                    if server.returncode or client.returncode:raise RuntimeError('iperf3 endpoint failed; raw files retained')
                    one,base=job['client'],job['base']
                    result=pair(json.loads(pathlib.Path(str(base)+'-client.json').read_text()),json.loads(pathlib.Path(str(base)+'-server.json').read_text()),
                        client_ip=one['ip'],wan_ip=one['wanIp'],peer=PEER,port=job['port'],protocol=args.protocol,streams=args.streams,seconds=args.seconds)
                    row['pairs'].append(result)
                row['summary']=aggregate(row['pairs'],now()-started);row['after']=metrics(prefix+'-after')
                row['daemonCpu']=cpu_summary(dict(cpuBefore=row['before']['processes'],cpuAfter=row['after']['processes'],
                    cpuStatBefore=row['before']['cpuStat'],cpuStatAfter=row['after']['cpuStat']))
                row['systemCpu']=cpu_load(row['before']['cpuStat'],row['after']['cpuStat'])
                row['hostCpuAfter']=pathlib.Path('/proc/stat').read_text()
                row['hostMemoryAfter']=pathlib.Path('/proc/meminfo').read_text()
                row['hostCpu']=cpu_load(row['hostCpuBefore'],row['hostCpuAfter'])
                row['passes']={}
                for name in ['pppoe','binding']:
                    delta=aggregate_window({'samples':[row[phase]['passes'] for phase in ['before','during','after'] if phase in row]},name)
                    row['passes'][name]={'distribution':distribution(delta),'outcomes':{key:delta[key] for key in ['attempts','unread','errors','clockErrors','overBudget']}}
                    vm.check(prefix+' '+name+' pass outcomes',not any(delta[key] for key in ['unread','errors','clockErrors','overBudget']))
                finish_capture()
                stable(prefix+'-state',before)
                peer_check(prefix+'-after');round_guard_pending=None
                finish_lcp()
                row['complete']=True;vm.save()
            report['peerAfter']=read_peer_state([r['ip'] for r in before['inventory']['sessions']],vm.root/'work')
            report['iperfUnchanged']=fingerprint(binary)==report['iperf3']['sha256']
        except (Exception,KeyboardInterrupt) as error:report['error']=type(error).__name__+': '+str(error)
        finally:
            if round_guard_pending is not None:cleanup_peer_check(round_guard_pending+'-failed-after')
            cleanup_peer_check('cleanup-before')
            host_ok=False
            try:
                try:finish_capture()
                except (Exception,KeyboardInterrupt) as error:report['resourceCleanupError']=type(error).__name__+': '+str(error)
                for process in processes:
                    try:stop_owned(process)
                    except (Exception,KeyboardInterrupt) as error:
                        report.setdefault('cleanupErrors',[]).append(type(error).__name__+': '+str(error))
                report['processesExited']=all(p.poll() is not None for p in processes)
                if log_process is not None:
                    report['logCapture']={'exitCode':log_process.returncode,'bytes':(out/'router-live.log').stat().st_size,
                        'maximumBytes':16*1024**2,'sha256':fingerprint(out/'router-live.log')}
                try:
                    report['inputsUnchanged']=(report['toolHashes']==source_hashes() and report['profileSha256']==fingerprint(args.profile)
                        and report['wireSha256']==fingerprint(wire)
                        and (managed_peer is None or fingerprint(managed_peer['pin']['path'])==managed_peer['pin']['sha256']))
                except (Exception,KeyboardInterrupt) as error:
                    report['inputsUnchanged']=False;report['provenanceError']=type(error).__name__+': '+str(error)
            except (Exception,KeyboardInterrupt) as error:
                report.setdefault('cleanupErrors',[]).append(type(error).__name__+': '+str(error))
                report.setdefault('error',type(error).__name__+': '+str(error))
            finally:
                try:finish_lcp()
                except (Exception,KeyboardInterrupt) as error:
                    report.setdefault('lcpCaptureErrors',[]).append(type(error).__name__+': '+str(error))
                    report.setdefault('error',type(error).__name__+': '+str(error))
                try:host_ok=neighbors.finish()
                except (Exception,KeyboardInterrupt) as error:
                    report.setdefault('cleanupErrors',[]).append(type(error).__name__+': '+str(error))
                    report.setdefault('error',type(error).__name__+': '+str(error))
                cleanup_peer_check('cleanup-after')
            report['complete']=(not report.get('error') and not report.get('cleanupErrors') and not report.get('resourceCleanupError') and not report.get('lcpCaptureErrors') and report.get('inputsUnchanged') is True and report.get('processesExited') is True
                and (not args.capture_lcp or all(r.get('lcpCapture',{}).get('complete') is True for r in report['rounds']))
                and host_ok and report.get('iperfUnchanged') is True and len(report['rounds'])==args.repeats and all(r['complete'] for r in report['rounds']))
            report['finishedAt']=dt.datetime.now(dt.timezone.utc).isoformat();vm.save()
    print(json.dumps({k:report.get(k) for k in ['complete','error','processesExited']}));return 0 if report['complete'] else 1


if __name__=='__main__':raise SystemExit(main())
