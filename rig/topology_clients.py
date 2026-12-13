"""Journal and remove only client stacks created by one topology window."""
import ipaddress
import json
import os
import pathlib
import re
import stat
import time

from rig_runner import save_json
from transport_clients import client_identity, ensure_client, link, run


def upgrade_namespace_identity(namespace):
    """Creation-time nsfs authority, never inferred for an old journal."""
    if not re.fullmatch(r'bmr241c000[12]',namespace):
        raise ValueError('exact upgrade client namespace required')
    path=pathlib.Path('/run/netns')/namespace
    before=path.lstat()
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW),'rb') as handle:
        opened=os.fstat(handle.fileno());after=path.lstat()
        stamp=lambda row:dict(dev=row.st_dev,inode=row.st_ino,mode=row.st_mode,
                              uid=row.st_uid,gid=row.st_gid)
        if (not stat.S_ISREG(opened.st_mode) or opened.st_uid!=0 or opened.st_gid!=0
                or opened.st_ino<=0 or stamp(before)!=stamp(opened) or stamp(after)!=stamp(opened)):
            raise ValueError('owned namespace native bookend differs')
        return stamp(opened)


def upgrade_creation_owner():
    from flow_process import identity
    from host_underlay import host_identity,read_file
    before=identity('/proc',os.getpid());host=host_identity()
    if identity('/proc',os.getpid())!=before:
        raise ValueError('upgrade creator generation changed')
    group=os.getpgid(os.getpid());session=os.getsid(os.getpid())
    if identity('/proc',os.getpid())!=before:
        raise ValueError('upgrade creator group generation changed')
    unused,source=read_file(pathlib.Path(__file__).resolve(),256<<10)
    return dict(host=host,process=before,group=group,session=session,source=source)


def wait_removed(namespace, veth, host_index, timeout=10):
    """Netns unlink is synchronous; final veth unregister can finish later."""
    deadline = time.monotonic()+timeout
    while True:
        current = link(veth)
        if current is not None and current.get('ifindex') != host_index:
            raise ValueError('client veth identity changed during removal')
        if not pathlib.Path('/var/run/netns', namespace).exists() and current is None:
            return
        if time.monotonic() >= deadline:
            raise ValueError('client removal did not finish within the bounded wait: '+namespace)
        time.sleep(.05)


def legacy_deleted_client(failed, journal):
    """Reconcile the old check-after-delete failure, never arbitrary absence."""
    if (failed.get('hostRecoveryError') != 'ValueError: client namespace did not disappear'
            or failed.get('clientOwnership') != journal):
        raise ValueError('legacy removal requires the exact failed ownership report')
    pending = [row for row in journal['clients'] if row['state'] != 'restored']
    if not pending or any(row['state'] != 'ready' for row in pending):
        raise ValueError('legacy removal journal is not a ready prefix')
    index = len(pending)
    if journal['clients'][:index] != pending:
        raise ValueError('legacy removal order differs from the controller')
    return pending[-1]['identity']['namespace']


class TopologyClients:
    def __init__(self,plan,directory,*,upgrade_fixture=None):
        self.plan,self.directory=plan,pathlib.Path(directory)
        self.upgrade_fixture=upgrade_fixture
        if upgrade_fixture is not None:
            from upgrade_fixture import validate_environment
            self.upgrade_fixture=validate_environment(upgrade_fixture)
        self.report=dict(schema=1,prepared=False,restored=False,clients=[],leaves={})

    def save(self):save_json(self.directory/'ownership.json',self.report)

    def prepare(self,selected):
        if self.upgrade_fixture is not None:
            self.report['creationOwner']=upgrade_creation_owner()
        self.directory.mkdir(mode=0o700,parents=True,exist_ok=False);self.save()
        for row in selected:
            lan=next(l for l in self.plan['lans'] if l['name']==row['lan'])
            subnet=ipaddress.ip_interface(lan['gateway']+'/'+str(lan['prefix']))
            if pathlib.Path('/var/run/netns',row['namespace']).exists() or link(row['veth']) is not None:
                raise ValueError('refuse pre-existing topology namespace or veth')
            entry=dict(identity=row,state='intent');self.report['clients'].append(entry);self.save()
            identity=(ensure_client(row,subnet,self.directory,lan) if self.upgrade_fixture is None else
                      ensure_client(row,subnet,self.directory,**self.client_options(lan)))
            namespace_identity=(upgrade_namespace_identity(identity['namespace'])
                                if self.upgrade_fixture is not None else None)
            if namespace_identity is not None:
                host_index=link(identity['veth'])['ifindex']
                client_index=link('eth0',identity['namespace'])['ifindex']
                if upgrade_namespace_identity(identity['namespace'])!=namespace_identity:
                    raise ValueError('created upgrade namespace changed before ready publication')
                entry.update(state='ready',hostIndex=host_index,clientIndex=client_index,
                             namespaceIdentity=namespace_identity)
            else:
                entry.update(state='ready',hostIndex=link(identity['veth'])['ifindex'],
                             clientIndex=link('eth0',identity['namespace'])['ifindex'])
            bridge=identity['bridge']
            if bridge not in self.report['leaves']:
                self.report['leaves'][bridge]={k:dict(name=identity[k],index=link(identity[k])['ifindex'])
                                               for k in ['bridge','uplink','downlink']}
                self.report['leaves'][bridge]['rootBridge']=identity['rootBridge']
            self.save()
        self.report['prepared']=True;self.save()

    def restore(self, *, legacy_deleted=None):
        for entry in reversed(self.report['clients']):
            if entry['state']=='restored':continue
            if entry['state'] not in ['ready','deleting']:raise ValueError('interrupted client creation requires inspection')
            row=entry['identity'];ns=row['namespace'];lan=next(l for l in self.plan['lans'] if l['name']==row['lan'])
            subnet=ipaddress.ip_interface(lan['gateway']+'/'+str(lan['prefix']))
            identity=(client_identity(row,subnet,lan) if self.upgrade_fixture is None else
                      client_identity(row,subnet,**self.client_options(lan)))
            if any(row.get(k)!=v for k,v in identity.items()):raise ValueError('journal client identity differs')
            file=self.directory/(ns+'.json')
            present=pathlib.Path('/var/run/netns',ns).exists()
            current=link(row['veth'])
            legacy=ns==legacy_deleted
            if legacy:
                if present or current is not None:raise ValueError('legacy deleted client still exists; inspect before recovery')
            deleting=entry['state']=='deleting'
            if file.is_symlink() or (not file.is_file() and not (deleting and not present and current is None)):
                raise ValueError('client ownership marker is not ready')
            if file.is_file() and json.loads(file.read_text())!={'identity':identity,'state':'ready'}:
                raise ValueError('client ownership marker differs')
            if not deleting and not legacy or present:
                if self.upgrade_fixture is None: ensure_client(row,subnet,self.directory,lan)
                else: ensure_client(row,subnet,self.directory,**self.client_options(lan))
                if (link(row['veth'])['ifindex']!=entry['hostIndex'] or link('eth0',ns)['ifindex']!=entry['clientIndex']
                        or run(['ip','netns','pids',ns]).strip()):
                    raise ValueError('client identity changed or process remains')
                entry['state']='deleting';self.save()
                run(['ip','netns','delete',ns])
            elif legacy:
                entry['state']='deleting';entry['reconciledLegacyDelete']=True;self.save()
            wait_removed(ns,row['veth'],entry['hostIndex'])
            file.unlink(missing_ok=True);entry['state']='restored';self.save()
        for leaf in self.report['leaves'].values():
            if leaf.get('restored'):continue
            for key in ['bridge','uplink','downlink']:
                if (link(leaf[key]['name']) or {}).get('ifindex')!=leaf[key]['index']:
                    raise ValueError('owned client leaf identity changed')
            bridge=leaf['bridge']['name'];uplink=leaf['uplink']['name'];downlink=leaf['downlink']['name']
            ports=sorted(p.name for p in pathlib.Path('/sys/class/net',bridge,'brif').iterdir())
            if ports!=[downlink] or link(uplink).get('master')!=leaf['rootBridge'] or link(downlink).get('master')!=bridge:
                raise ValueError('owned leaf has unrelated ports')
            run(['ip','link','delete','dev',uplink]);run(['ip','link','delete','dev',bridge])
            if any(link(leaf[key]['name']) is not None for key in ['bridge','uplink','downlink']):
                raise ValueError('owned leaf cleanup incomplete')
            (self.directory/(bridge+'.json')).unlink();leaf['restored']=True;self.save()
        self.report['restored']=True;self.save()

    def client_options(self,lan):
        if self.upgrade_fixture is None:
            return dict(topology_lan=lan)
        from upgrade_fixture import topology_plan
        if self.plan != topology_plan(self.upgrade_fixture) or lan != self.plan['lans'][0]:
            raise ValueError('exact dedicated upgrade client plan required')
        return dict(upgrade_fixture=self.upgrade_fixture)
