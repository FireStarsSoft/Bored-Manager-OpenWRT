"""One separately identified static client, with a real NAT source oracle."""
import ipaddress
import hashlib
import json
import os
import pathlib
import secrets
import socket
import subprocess
import threading

from support_boundary import CLIENT
from rig_runner import save_json
from topology_clients import wait_removed
from transport_clients import client_identity, ensure_client, link, run


class StaticClient:
    def __init__(self, work, journal):
        self.directory=pathlib.Path(work)/'transport-clients'
        self.journal=pathlib.Path(journal)
        self.lan=ipaddress.ip_interface('10.10.0.1/21')
        self.identity=client_identity(CLIENT,self.lan,boundary=True)
        self.created=False;self.attempted=False
        self.report=dict(schema=1,identity=self.identity,state='absent',indices=None)

    def save(self):
        save_json(self.journal,self.report)

    @classmethod
    def from_journal(cls, work, journal):
        from support_boundary import _unique_object
        item=cls(work,journal)
        if item.journal.is_symlink() or not item.journal.is_file():
            raise ValueError('regular boundary ownership journal required')
        raw=item.journal.read_bytes()
        if len(raw)>4096:raise ValueError('boundary ownership journal exceeds bound')
        value=json.loads(raw,object_pairs_hook=_unique_object)
        if (not isinstance(value,dict) or set(value)!={'schema','identity','state','indices'}
                or value.get('schema')!=1 or value.get('identity')!=item.identity
                or value.get('state') not in ['ready','deleting','restored']
                or not isinstance(value.get('indices'),dict) or set(value['indices'])!={'host','client'}
                or any(type(index) is not int or index<=0 for index in value['indices'].values())):
            raise ValueError('boundary ownership journal identity/state differs')
        item.report=value;item.indices=dict(value['indices'])
        item.created=True;item.attempted=True
        return item

    def preflight(self):
        one=self.identity
        if (self.journal.exists() or self.journal.is_symlink()
                or (self.directory/(one['namespace']+'.json')).exists()
                or pathlib.Path('/var/run/netns',one['namespace']).exists() or link(one['veth']) is not None):
            raise ValueError('boundary namespace must be absent before the test')
        # Reuse an existing reference leaf; do not create another host bridge.
        if not (self.directory/(one['bridge']+'.json')).is_file():
            raise ValueError('reference client leaf ownership is missing')

    def prepare(self):
        self.preflight()
        self.attempted=True
        self.report['state']='creating';self.save()
        one=ensure_client(CLIENT,self.lan,self.directory,boundary=True)
        self.created=True
        self.indices={key:link(name,ns)['ifindex'] for key,name,ns in
                      [('host',one['veth'],None),('client','eth0',one['namespace'])]}
        if any(type(index) is not int or index <= 0 for index in self.indices.values()):
            raise ValueError('boundary client link indices unread')
        self.report.update(state='ready',indices=dict(self.indices));self.save()
        return one

    def restore(self):
        if not self.created:
            if self.attempted:raise ValueError('interrupted namespace creation requires inspection; cleanup not proved')
            return
        one=self.identity;file=self.directory/(one['namespace']+'.json')
        if self.report['state']=='restored':
            if file.exists() or file.is_symlink() or os.path.lexists('/var/run/netns/'+one['namespace']):
                raise ValueError('restored boundary client identity reappeared')
        else:
            if (file.is_symlink() or not file.is_file()
                    or json.loads(file.read_text())!=dict(identity=one,state='ready')):
                raise ValueError('boundary ownership marker differs')
        if self.report['state'] not in ['deleting','restored'] or os.path.lexists('/var/run/netns/'+one['namespace']):
            one=ensure_client(CLIENT,self.lan,self.directory,boundary=True)
            if (link(one['veth'])['ifindex'] != self.indices['host']
                    or link('eth0',one['namespace'])['ifindex'] != self.indices['client']
                    or run(['ip','netns','pids',one['namespace']]).strip()):
                raise ValueError('boundary namespace identity changed or still has processes')
            self.report['state']='deleting';self.save()
            run(['ip','netns','delete',one['namespace']])
        wait_removed(one['namespace'],one['veth'],self.indices['host'])
        file.unlink(missing_ok=self.report['state']=='restored')
        self.report['state']='restored';self.save()
        self.created=False;self.attempted=False


def retire_absent_legacy_marker(work, failed):
    """Retire only a closed run's exact marker; never delete a live object."""
    from support_boundary import fixture, _unique_object
    if (failed.get('case')!='support-boundary' or failed.get('target')!='bm-scale-s500'
            or failed.get('ssh')!='127.0.0.1:2222' or not failed.get('finishedAt')
            or failed.get('complete') is not False or failed.get('boundaryProved') is not True
            or failed.get('inputsUnchanged') is not True or failed.get('staticClientRestored') is not False
            or failed.get('hostRecoveryError')!='boundary namespace cleanup was incomplete'
            or failed.get('staticForwarding',{}).get('complete') is not True
            or 'staticClientOwnership' in failed or failed.get('carrierMode') not in ['direct','vlan']):
        raise ValueError('closed legacy boundary namespace cleanup failure required')
    pool,binding=fixture(failed['carrierMode'])
    if failed.get('fixture')!=dict(pool=pool,binding=binding):
        raise ValueError('failed report boundary fixture differs')
    identity=client_identity(CLIENT,ipaddress.ip_interface('10.10.0.1/21'),boundary=True)
    file=pathlib.Path(work)/'transport-clients'/(identity['namespace']+'.json')
    if file.is_symlink() or not file.is_file():
        raise ValueError('regular legacy client ownership marker required')
    raw=file.read_bytes()
    if len(raw)>4096 or json.loads(raw,object_pairs_hook=_unique_object)!=dict(identity=identity,state='ready'):
        raise ValueError('legacy client ownership marker differs')
    def absent():
        if os.path.lexists('/var/run/netns/'+identity['namespace']) or link(identity['veth']) is not None:
            raise ValueError('legacy client objects still present; indices were not journaled')
    absent()
    # Recheck both ownership and live absence immediately before retiring it.
    if file.is_symlink() or file.read_bytes()!=raw:
        raise ValueError('legacy client ownership marker changed')
    absent();file.unlink()
    return dict(complete=True,identity=identity,namespaceAbsent=True,vethAbsent=True,
        markerSha256=hashlib.sha256(raw).hexdigest(),markerRetired=True,
        scope='absence-only host marker retirement; no guest or live object cleanup verdict')


def exchange(identity, wan_ip, rig):
    token=(b'BMS5'+secrets.token_bytes(16)+(1001).to_bytes(4,'big')).hex()
    sockets=[];threads=[];observed=[];errors=[];ports={}
    def serve(sock, protocol):
        try:
            if protocol=='tcp':
                conn,source=sock.accept()
                with conn:
                    conn.settimeout(10); body=b''
                    while len(body)<25:
                        part=conn.recv(25-len(body))
                        if not part: raise ValueError('short static client TCP request')
                        body+=part
                    conn.sendall(body)
            else:
                body,source=sock.recvfrom(256); sock.sendto(body,source)
            observed.append(dict(protocol=protocol,source=list(source),token=body.hex()))
        except Exception as error: errors.append(str(error))
    try:
        for protocol,kind in [('tcp',socket.SOCK_STREAM),('udp',socket.SOCK_DGRAM)]:
            sock=socket.socket(socket.AF_INET,kind);sockets.append(sock)
            sock.bind(('10.64.0.1',0));sock.settimeout(12)
            if protocol=='tcp':sock.listen(1)
            ports[protocol+'Port']=sock.getsockname()[1]
            thread=threading.Thread(target=serve,args=(sock,protocol));threads.append(thread);thread.start()
        spec=dict(ip=CLIENT['ip'],peer='10.64.0.1',token=token,**ports)
        got=subprocess.run(['ip','netns','exec',identity['namespace'],'python3',str(rig/'transport_client.py')],
                           input=json.dumps(spec),text=True,capture_output=True,timeout=25)
        for thread in threads:thread.join(timeout=14)
        if got.returncode or errors or any(t.is_alive() for t in threads):
            raise ValueError('static client real TCP/UDP failed: '+str([got.stderr,errors]))
        expected={(p,(bytes.fromhex(token)+p[0].encode()).hex(),wan_ip) for p in ['tcp','udp']}
        if len(observed)!=2 or {(r['protocol'],r['token'],r['source'][0]) for r in observed}!=expected:
            raise ValueError('static client did not reach its exact expected WAN')
        return dict(complete=True,client=CLIENT,wanIp=wan_ip,observed=observed,clientResult=json.loads(got.stdout),
                    scope='one static/direct client, not a DHCP claim or sustained throughput')
    finally:
        for sock in sockets:sock.close()
        for thread in threads:thread.join(timeout=14)


def main():
    import argparse
    import datetime as dt
    from rig_cases import RIG, load_profile
    from rig_runner import fingerprint, source_hashes, target_lock
    from support_boundary import _unique_object
    parser=argparse.ArgumentParser(description='Retire an absent legacy boundary client marker; never delete live objects')
    for name in ['profile','failed-result','failed-sha256','out']:
        parser.add_argument('--'+name,required=True)
    parser.add_argument('--maintenance',action='store_true')
    args=parser.parse_args();profile=load_profile(args.profile)
    if (os.geteuid()!=0 or not args.maintenance or profile.get('role')!='scale'
            or (profile.get('name'),profile.get('host'),profile.get('port'))!=('bm-scale-s500','127.0.0.1',2222)):
        parser.error('root, isolated scale profile and --maintenance required')
    failed_file=pathlib.Path(args.failed_result).resolve();out=pathlib.Path(args.out).resolve()
    if (out.is_relative_to(RIG.parent) or out.is_relative_to(failed_file.parent)
            or failed_file.stat().st_size>8*1024**2 or fingerprint(failed_file)!=args.failed_sha256):
        parser.error('pinned bounded failed report and separate external evidence directory required')
    failed=json.loads(failed_file.read_bytes(),object_pairs_hook=_unique_object)
    out.mkdir(mode=0o700,parents=True,exist_ok=False)
    report=dict(schema=1,case='boundary-absent-marker-cleanup',complete=False,
        target='bm-scale-s500',ssh='127.0.0.1:2222',failedResultSha256=args.failed_sha256,
        profileSha256=fingerprint(args.profile),toolHashes=source_hashes(),
        startedAt=dt.datetime.now(dt.timezone.utc).isoformat(),
        scope='fresh host absence and exact marker retirement only; original failure remains unchanged')
    try:
        with target_lock(profile):
            if fingerprint(failed_file)!=args.failed_sha256 or fingerprint(args.profile)!=report['profileSha256']:
                raise ValueError('pinned cleanup inputs changed')
            report['cleanup']=retire_absent_legacy_marker(pathlib.Path(profile['rigRoot'])/'work',failed)
            report['complete']=report['cleanup']['complete']
    except Exception as error:
        report['error']=type(error).__name__+': '+str(error)
    report['finishedAt']=dt.datetime.now(dt.timezone.utc).isoformat();save_json(out/'result.json',report)
    print(json.dumps({key:report.get(key) for key in ['complete','error']}))
    return 0 if report['complete'] else 1


if __name__=='__main__':raise SystemExit(main())
