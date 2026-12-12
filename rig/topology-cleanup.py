#!/usr/bin/env python3
"""Finish owned host cleanup after a topology controller restored its guest.

Keeps the original failure unchanged. The finished guest restoration, fresh
identity, target lock, ownership journals and a final traffic check are required.
No guest configuration, firmware, service or unrelated namespace is changed.
"""
import argparse
import copy
import datetime as dt
import ipaddress
import json
import os
import pathlib
import re
import stat
import time
import types

from host_topology import HostTopology
from lab_session import LabSession
from load_topology import topology
from network_recovery import kernel_proof
from rig_cases import RIG, load_profile, plan_case
from rig_runner import fingerprint, run_case, save_json, source_hashes, target_lock
from scale_state import ReferenceState
from topology_clients import TopologyClients, legacy_deleted_client
from transport_clients import client_identity


def finished_guest(value):
    if (value.get('case') != 'topology-window' or value.get('target') != 'bm-scale-s500'
            or value.get('ssh') != '127.0.0.1:2222' or not value.get('finishedAt')
            or value.get('restored') is not True or value.get('inputsUnchanged') is not True
            or not value.get('hostRecoveryError') or value.get('recoveryError') or value.get('watchdogError')
            or value.get('watchdog', {}).get('exitReason') != 'disarmed'
            or value.get('watchdog', {}).get('fired') is not False):
        raise ValueError('finished guest restoration and a host-only cleanup failure required')
    return topology(value['variant'])


def client_journal(plan, value, *, upgrade_fixture=None):
    if upgrade_fixture is None:
        expected_count=plan['expected']['lan']
    else:
        from upgrade_fixture import validate_environment,topology_plan
        upgrade_fixture=validate_environment(upgrade_fixture)
        if plan!=topology_plan(upgrade_fixture):raise ValueError('exact upgrade client topology required')
        expected_count=2
        creation_owner(value.get('creationOwner'))
    if value.get('schema') != 1 or value.get('prepared') is not True or len(value.get('clients', [])) != expected_count:
        raise ValueError('complete client creation journal required')
    seen = set(); leaves = set()
    for entry in value['clients']:
        row = entry['identity']; lan = next(l for l in plan['lans'] if l['name'] == row['lan'])
        subnet=ipaddress.ip_interface(lan['gateway']+'/'+str(lan['prefix']))
        identity = (client_identity(row,subnet,lan) if upgrade_fixture is None else
                    client_identity(row,subnet,upgrade_fixture=upgrade_fixture))
        if (any(row.get(k) != v for k, v in identity.items()) or identity['namespace'] in seen
                or entry.get('state') not in ['ready', 'deleting', 'restored']
                or any(type(entry.get(k)) is not int or entry[k] <= 0 for k in ['hostIndex', 'clientIndex'])):
            raise ValueError('client journal identity or state differs')
        seen.add(identity['namespace']); leaves.add(identity['bridge'])
        if upgrade_fixture is not None:
            namespace_record(entry.get('namespaceIdentity'))
        leaf = value['leaves'][identity['bridge']]
        if (leaf.get('rootBridge') != identity['rootBridge']
                or any(leaf.get(k, {}).get('name') != identity[k]
                    or type(leaf[k].get('index')) is not int or leaf[k]['index'] <= 0 for k in ['bridge', 'uplink', 'downlink'])):
            raise ValueError('client leaf journal identity differs')
    if set(value['leaves']) != leaves: raise ValueError('unexpected client leaf in journal')
    if upgrade_fixture is not None and seen!={'bmr241c0001','bmr241c0002'}:
        raise ValueError('both exact upgrade clients required')
    return value


def namespace_record(value):
    if (type(value) is not dict or set(value)!={'dev','inode','mode','uid','gid'} or
            any(type(v) is not int or v<0 for v in value.values()) or value['inode']<=0
            or value['uid']!=0 or value['gid']!=0 or not stat.S_ISREG(value['mode'])):
        raise ValueError('creation-time namespace native record required')
    return value


def creation_owner(value):
    if (type(value) is not dict or set(value)!={'host','process','group','session','source'} or
            any(type(value[k]) is not int or value[k]<=0 for k in ('group','session'))):
        raise ValueError('complete original creation owner required')
    host=value['host'];process=value['process']
    if (type(host) is not dict or set(host)!={'bootId','kernel','networkNamespace'} or
            re.fullmatch(r'[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}',host.get('bootId','')) is None or
            type(host.get('kernel')) is not str or not host['kernel'] or
            re.fullmatch(r'net:\[[0-9]+\]',host.get('networkNamespace','')) is None or
            type(process) is not dict or set(process)!={'pid','parent','start','argv'} or
            type(process['pid']) is not int or process['pid']<=0 or
            type(process['parent']) is not int or process['parent']<0 or
            type(process['start']) is not str or re.fullmatch(r'[1-9][0-9]*',process['start']) is None or
            type(process['argv']) is not list or not 0<len(process['argv'])<=64 or
            any(type(arg) is not str or not arg or '\0' in arg for arg in process['argv']) or
            sum(len(arg.encode())+1 for arg in process['argv'])>65536):
        raise ValueError('typed same-boot original creator identity required')
    source=value['source']
    if (type(source) is not dict or set(source)!={'path','bytes','sha256','identity'} or
            type(source['path']) is not str or not source['path'].endswith('/rig/topology_clients.py') or
            type(source['bytes']) is not int or not 0<source['bytes']<=256<<10 or
            type(source['sha256']) is not str or re.fullmatch('[a-f0-9]{64}',source['sha256']) is None or
            type(source['identity']) is not dict):
        raise ValueError('complete original creator source body pin required')
    return value


def upgrade_namespace_census(journal, directory, *, owned_commands=(), proc='/proc', clock=time.monotonic):
    """Existing bounded /proc census pattern, matched to recorded nsfs inodes.

    A missing named mount does not prove an FD-held namespace has closed.
    There is no alternate proc-root command-line option and no signal path.
    """
    from flow_process import identity
    from host_underlay import host_identity
    owner=creation_owner(journal['creationOwner']);root=pathlib.Path(proc)
    if host_identity(proc)!=owner['host']:raise ValueError('host boot/initial namespace changed')
    started=clock();excluded=set();pid=os.getpid()
    while pid:
        if len(excluded)>=64 or pid in excluded:raise ValueError('observer ancestor bound')
        ancestor=identity(root,pid)
        if ancestor['pid']==owner['process']['pid'] and ancestor['start']==owner['process']['start']:
            raise ValueError('original creator is still an observer ancestor')
        excluded.add(pid);pid=ancestor['parent']
    ids=sorted((p for p in root.iterdir() if p.name.isdecimal()),key=lambda p:int(p.name))
    if len(ids)>4096:raise ValueError('host process census bound')
    wanted={(namespace_record(row['namespaceIdentity'])['dev'],row['namespaceIdentity']['inode'])
            for row in journal['clients']}
    matches=[];unread=[];vanished=[];fds=0;creator_current=False
    scope=pathlib.Path(directory).parent.as_posix()
    names={entry['identity'][key] for entry in journal['clients'] for key in
           ('namespace','veth','bridge','uplink','downlink')}
    command_argv=[]
    for command in owned_commands:
        argv=command.get('argv')
        if type(argv) is not list or not argv or any(type(x) is not str or '\0' in x for x in argv):
            raise ValueError('original bounded command argv missing')
        command_argv.append(argv)
    for path in ids:
        try:
            before=identity(root,int(path.name))
            if len((path/'cmdline').read_bytes())>65536:raise ValueError('host argv byte bound')
            if before['pid']==owner['process']['pid'] and before['start']==owner['process']['start']:
                creator_current=True
            row=dict(process=before,namespace=False,fds=[],related=False)
            ns=os.stat(path/'ns/net');row['namespace']=(ns.st_dev,ns.st_ino) in wanted
            stat_body=(path/'stat').read_text()
            if len(stat_body)>16384:raise ValueError('host process stat byte bound')
            fields=stat_body.rsplit(')',1)[1].split()
            if len(fields)<20:raise ValueError('complete process group/session fields required')
            try:cwd=os.readlink(path/'cwd')
            except FileNotFoundError:
                status=(path/'status').read_text()
                if (before['argv'] or len(status)>65536 or
                        re.search(r'^Kthread:\s+1$',status,re.M) is None):raise
                cwd=''
            group,session=int(fields[2]),int(fields[3])
            owned_group=(owner['group']==owner['process']['pid'] and group==owner['group'])
            owned_session=(owner['session']==owner['process']['pid'] and session==owner['session'])
            argv=before['argv']
            ssh=(argv and pathlib.PurePosixPath(argv[0]).name=='ssh' and '-p' in argv and
                 argv[argv.index('-p')+1:argv.index('-p')+2]==['2223'])
            row['related']=before['pid'] not in excluded and (cwd==scope or cwd.startswith(scope+'/') or
                any(arg==scope or arg.startswith(scope+'/') or arg==str(RIG.parent) or
                    arg.startswith(str(RIG.parent)+'/') or arg in names for arg in argv) or
                argv in command_argv or ssh or owned_group or owned_session)
            for fd in (path/'fd').iterdir():
                fds+=1
                if fds>65536 or clock()-started>=20:raise ValueError('host FD/time census bound')
                try:
                    actual=os.stat(fd)
                    if (actual.st_dev,actual.st_ino) in wanted:
                        row['fds'].append(dict(fd=fd.name,dev=actual.st_dev,inode=actual.st_ino))
                except FileNotFoundError:continue  # An actually closed descriptor is not a holder.
            if identity(root,int(path.name))!=before:raise ValueError('host process generation changed')
            if row['namespace'] or row['fds'] or row['related']:matches.append(row)
        except FileNotFoundError:
            if path.exists():unread.append(dict(pid=int(path.name),error='incomplete live process'))
            else:vanished.append(int(path.name))
        except (OSError,ValueError,UnicodeError) as error:
            unread.append(dict(pid=int(path.name),error=type(error).__name__+': '+str(error)))
        if clock()-started>=20:raise ValueError('host process time census bound')
    if creator_current or matches or unread:
        raise ValueError('original creator/related work/namespace FD closure unresolved: '+
                         json.dumps(dict(creatorCurrent=creator_current,matches=matches,unread=unread)))
    return dict(complete=True,processes=len(ids),fds=fds,vanished=vanished,
                creatorCurrent=False,matches=[],unread=[],namespaceIdentities=sorted(wanted))


def upgrade_creator_source(journal, failed_directory, actual_source):
    creator=creation_owner(journal['creationOwner']);source=creator['source']
    creator_rig=pathlib.PurePosixPath(source['path']).parent
    argv=creator['process']['argv']
    if (any(source[k]!=actual_source[k] for k in ('bytes','sha256')) or
            str(creator_rig/'package-transition.py') not in argv or
            '--genuine241-functional' not in argv or '--out' not in argv or
            argv.count('--out')!=1 or argv.count('--genuine241-functional')!=1 or
            argv[argv.index('--out')+1:argv.index('--out')+2]!=[str(failed_directory)]):
        raise ValueError('same source-bound original functional creator required')
    return source


def upgrade_journal_file(directory):
    """Trusted physical creator journal, not merely a matching JSON pathname."""
    from host_underlay import read_file,decode
    directory=pathlib.Path(directory);parent=directory.lstat();file=directory/'ownership.json'
    before=file.lstat()
    if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid!=0 or parent.st_gid!=0 or
            stat.S_IMODE(parent.st_mode)&0o022 or not stat.S_ISREG(before.st_mode) or
            before.st_uid!=0 or before.st_gid!=0 or before.st_nlink!=1 or
            stat.S_IMODE(before.st_mode)&0o022):
        raise ValueError('trusted physical original journal/directory required')
    body,pin=read_file(file,8<<20);after=file.lstat();closing=directory.lstat()
    fields=('st_dev','st_ino','st_mode','st_uid','st_gid','st_nlink','st_size','st_mtime_ns','st_ctime_ns')
    if any(getattr(before,k)!=getattr(after,k) for k in fields) or any(
            getattr(parent,k)!=getattr(closing,k) for k in fields):
        raise ValueError('original journal/directory native closing differs')
    return decode(body),pin


def upgrade_ready_resources(plan, journal, directory, value, host_reads):
    """Dominate all of original restore, including its ensure_client calls."""
    from host_underlay import read_file,decode
    from topology_clients import upgrade_namespace_identity
    from transport_clients import link,retirement_client_value
    client_journal(plan,journal,upgrade_fixture=value)
    directory=pathlib.Path(directory);pins={};expected={'ownership.json'};ports={}
    def marker(name,identity):
        path=directory/(name+'.json');before=path.lstat()
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or before.st_uid!=0 or before.st_gid!=0
                or stat.S_IMODE(before.st_mode)&0o022):
            raise ValueError('trusted physical ready marker required')
        body,pin=read_file(path,65536)
        after=path.lstat()
        fields=('st_dev','st_ino','st_mode','st_uid','st_gid','st_nlink','st_size','st_mtime_ns','st_ctime_ns')
        if any(getattr(before,k)!=getattr(after,k) for k in fields) or decode(body)!={'identity':identity,'state':'ready'}:
            raise ValueError('ready marker body/native bookend differs')
        pins[path]=pin;expected.add(path.name)
    ip=host_reads.tool('ip');results={}
    def read(label,args,cap):return decode(host_reads.read(label,[ip,*args],cap))
    for entry in journal['clients']:
        row=entry['identity'];ns=row['namespace'];public=pathlib.Path('/run/netns',ns)
        host=link(row['veth']);present=public.exists()
        if entry['state']=='restored':
            if present or host is not None or (directory/(ns+'.json')).exists():
                raise ValueError('restored client reappeared')
            continue
        if not present or host is None:
            if entry['state']!='deleting' or present or host is not None:
                raise ValueError('missing ready resource cannot be recreated during cleanup')
            if (directory/(ns+'.json')).exists():marker(ns,row)
            continue
        if upgrade_namespace_identity(ns)!=entry['namespaceIdentity']:
            raise ValueError('ready namespace generation differs')
        marker(ns,row)
        prefix=['-n',ns]
        links=read(ns+'-links',prefix+['-d','-j','link','show'],65536)
        addresses=read(ns+'-addresses',prefix+['-j','addr','show'],65536)
        routes=read(ns+'-routes4',prefix+['-j','-4','route','show','table','all'],256<<10)
        routes6=read(ns+'-routes6',prefix+['-j','-6','route','show','table','all'],256<<10)
        pids=host_reads.read(ns+'-pids',[ip,'netns','pids',ns],16384)
        if pids.strip():raise ValueError('ready namespace has processes')
        n=entry['namespaceIdentity'];native=dict(dev=n['dev'],ino=n['inode'],mode=n['mode'],uid=n['uid'],gid=n['gid'])
        result=retirement_client_value(row,native,links,addresses,routes,[],routes6)
        eth=next(one for one in links if one['ifname']=='eth0')
        if (host['ifindex']!=entry['hostIndex'] or eth['ifindex']!=entry['clientIndex'] or
                host.get('link_index')!=entry['clientIndex'] or eth['link_index']!=entry['hostIndex'] or
                host.get('master')!=row['bridge']):
            raise ValueError('recorded reciprocal veth generation differs')
        if upgrade_namespace_identity(ns)!=n:raise ValueError('namespace census closing differs')
        ports.setdefault(row['bridge'],[]).append(row['veth']);results[ns]=result
    for bridge,leaf in journal['leaves'].items():
        current={key:link(leaf[key]['name']) for key in ('bridge','uplink','downlink')}
        if leaf.get('restored'):
            if any(one is not None for one in current.values()) or (directory/(bridge+'.json')).exists():
                raise ValueError('restored leaf reappeared')
            continue
        if any(one is None or one['ifindex']!=leaf[key]['index'] for key,one in current.items()):
            raise ValueError('missing/replaced ready leaf cannot be recreated during cleanup')
        names={key:leaf[key]['name'] for key in ('bridge','uplink','downlink')}
        names['rootBridge']=leaf['rootBridge'];marker(bridge,names)
        root=pathlib.Path('/sys/class/net',bridge)
        if (not (root/'bridge').is_dir() or
                sorted(p.name for p in (root/'brif').iterdir())!=sorted([names['downlink'],*ports.get(bridge,[])]) or
                current['uplink'].get('master')!=leaf['rootBridge'] or current['downlink'].get('master')!=bridge):
            raise ValueError('full ready leaf membership differs')
    if {path.name for path in directory.iterdir()}!=expected:
        raise ValueError('unexpected or incomplete ownership directory member')
    for path,pin in pins.items():
        if read_file(path,65536)[1]!=pin:raise ValueError('all ready marker closing differs')
    return dict(complete=True,clients=results,markerPins=[pin for pin in pins.values()])


def upgrade_guest_closure(failed, closed, value, *, read_raw=None):
    """Only a pinned original completed current-300 normal undo, never flags alone."""
    from upgrade_fixture import validate_environment
    from package_idle_upgrade import NAMES,phase_equal,census_value,state_value,CENSUS,sha,genuine241_state_program
    from host_underlay import read_file
    if read_raw is None:read_raw=read_file
    value=validate_environment(value)
    watchdog=closed.get('case')=='genuine241-watchdog-readonly-closure'
    if failed.get('case')!='genuine241-current-package-transition':
        raise ValueError('original failed functional transaction required')
    for report in (failed,closed):
        if (report.get('case') not in ('genuine241-current-package-transition','genuine241-watchdog-readonly-closure') or
                report.get('target')!=value['name'] or report.get('ssh')!='127.0.0.1:2223' or
                report.get('fullHistoricalAcceptance') is not False):
            raise ValueError('original named genuine241 transaction proof required')
    if (closed.get('remote')!=failed.get('remote') or closed.get('sourceManifest')!=failed.get('sourceManifest')
            or closed.get('builds')!=failed.get('builds')):
        raise ValueError('same original source/build/transaction authority required')
    original=failed['idlePackage']['original'];row=closed['idlePackage']
    if row.get('original')!=original:raise ValueError('same original full baseline required')
    if any(row.get('watchdog',{}).get(k)!=failed['idlePackage']['watchdog'].get(k)
           for k in ('pid','startTicks','token')):
        raise ValueError('same original watchdog transaction required')
    if not watchdog and (any(row.get(k) is not True for k in
            ('restored','normalUndoComplete','cleanupComplete','sourceInputsUnchanged',
             'foreignPackagesPreserved','kitClosed')) or row.get('retainedCandidate') is not False or
            row.get('watchdog',{}).get('closed') is not True or row['watchdog'].get('alive') is not False):
        raise ValueError('full closed original current300 undo/KIT/watchdog required')
    raw_inputs=[]
    def final_raw(kind):
        prefixes=(('watchdog-current-restored',) if watchdog else
                  ('normal-undo-closing','original-current-restored'))
        choices=[command for command in row.get('commands',[]) if any(
            command.get('label','').endswith('-'+prefix+'-'+kind)
            for prefix in prefixes)]
        if len(choices)!=1:raise ValueError('one genuine final '+kind+' raw command required')
        command=choices[0]
        if (command.get('state')!='finished' or command.get('exit')!=0 or
                command.get('cleanup')!=dict(stopped=True,errors=[],pendingPid=None) or
                command.get('remoteSystemReturns')!=[0] or command.get('remoteDescendantsUnknown') is not False):
            raise ValueError('final raw command closure incomplete')
        expected_inputs=[sha(CENSUS.encode())] if kind=='census' else [
            sha((RIG/'notify-ordinary-state.uc').read_bytes()),
            sha(genuine241_state_program(closed['builds']['before'],failed['genuineLegacy']))]
        if command.get('inputSha256') not in expected_inputs:
            raise ValueError('final raw observer source differs')
        result={}
        for channel in ('stdout','stderr'):
            descriptor=command[channel]
            if descriptor.get('truncated') is not False:raise ValueError('final raw command truncated')
            body,pin=read_raw(descriptor['path'],8<<20)
            if pin['bytes']!=descriptor['bytes'] or pin['sha256']!=descriptor['sha256']:
                raise ValueError('final raw command body/SHA differs')
            raw_inputs.append(pin);result[channel]=body
        if result['stderr']!=b'bm-decision-command rc=0\n':raise ValueError('final raw command stderr differs')
        return result['stdout']
    census=census_value(final_raw('census'),value['name'])
    unused,unused,final_state=state_value(final_raw('state'),census)
    phase=dict(census=census,state=final_state,complete=True)
    baseline=copy.deepcopy(original)
    context=row.get('genuine241Functional',{}).get('volatileContext')
    if watchdog:
        context=watchdog_guest_completion(failed,closed,phase,read_raw,raw_inputs)
    if context is not None:
        from upgrade_volatile import restored_epoch
        checked=restored_epoch(original['state']['volatile'],context['before'],context['after'],
            ('rig241_lan','r241101','r241102'),intent_time=context['intentTime'])
        if checked!=context:raise ValueError('exact original owned volatile context required')
        baseline['state']['volatile']=checked['after']
    phase_equal((baseline['census'],baseline['state']),phase['census'],phase['state'],
                restarted=None,config_restored=True,packages_changed=True)
    before=closed['builds']['before']
    if (set(before.get('packages',{}))!=set(NAMES) or before.get('nativePresent') is not True or
            any(package.get('info',{}).get('version')!='3.0.0-r1' for package in before['packages'].values())):
        raise ValueError('exact qualified original six current300 packages required')
    correspondence=(row.get('watchdog-current-restored') if watchdog else
                    row.get('original-current-restored',row.get('normal-undo-closing')))
    if type(correspondence) is not dict or correspondence.get('complete') is not True:
        raise ValueError('complete original final DB/payload/foreign correspondence required')
    for key in ('installedDB','packages','foreignRecordHashes','translationFiles','payload','nativePresent'):
        if key not in correspondence:raise ValueError('full current300 correspondence missing '+key)
    if correspondence['nativePresent'] is not True:raise ValueError('original native package not restored')
    return dict(phase=copy.deepcopy(phase),correspondence=copy.deepcopy(correspondence),
                build=copy.deepcopy(before),rawInputs=raw_inputs,watchdogCompletion=watchdog)


def watchdog_guest_completion(failed, closed, phase, read_raw, inputs):
    """Completion evidence adapter only; it cannot run or repeat restoration."""
    from host_underlay import decode
    from package_idle_upgrade import phase_log_proof,process_program,sha,config_semantics
    from upgrade_volatile import strip_cleanup_proof,journal_records,restored_epoch
    row=failed['idlePackage'];completion=closed.get('watchdogCompletion')
    wanted={'identity','identityBody','programs','oldUndoLog','journal','policySha256','processClosure'}
    if type(completion) is not dict or set(completion)!=wanted:
        raise ValueError('complete source-bound original watchdog completion required')
    original=row['watchdog'];identity=completion['identity']
    if identity!={k:original[k] for k in ('pid','startTicks','token')}:
        raise ValueError('same original watchdog PID/start/token required')
    def body(descriptor,cap):
        raw,pin=read_raw(descriptor['path'],cap)
        if pin['bytes']!=descriptor['bytes'] or pin['sha256']!=descriptor['sha256']:
            raise ValueError('watchdog retained body descriptor differs')
        inputs.append(pin);return raw
    if body(completion['identityBody'],256)!=(str(identity['pid'])+' '+identity['startTicks']+' '+identity['token']+'\n').encode():
        raise ValueError('original watchdog identity bytes differ')
    names={'watchdog.sh','restore.sh','restore-body.sh','guard.uc','config.uc','state.uc','ready.uc'}
    if set(completion['programs'])!=names:raise ValueError('all original staged safety source bodies required')
    programs={}
    for name in names:
        raw=body(completion['programs'][name],256<<10)
        if sha(raw)!=row['stagedPins'][name]['sha256']:
            raise ValueError('original immutable staged safety body differs')
        programs[name]=raw
    prefix=b'let expected=json('
    line=programs['guard.uc'].split(b'\n',1)[0]
    if not line.startswith(prefix) or not line.endswith(b');'):
        raise ValueError('original staged functional guard context required')
    expected_guard=decode(json.loads(line[len(prefix):-2]).encode())
    policy=expected_guard.get('fixture',{})
    from upgrade_fixture import canonical
    declared=policy.get('policySha256')
    policy_body={k:v for k,v in policy.items() if k!='policySha256'}
    if (declared!=completion['policySha256'] or sha(canonical(policy_body))!=declared or
            policy.get('nonce')!=identity['token'] or expected_guard.get('path')!=failed['remote'] or
            expected_guard.get('boot')!=phase['census']['bootId'] or
            policy.get('originalVolatile')!=row['original']['state']['volatile']):
        raise ValueError('exact immutable staged policy/source/boot authority required')
    log=body(completion['oldUndoLog'],8<<20)
    if not log.endswith(b'old-install-complete\n') or log.count(b'old-install-complete\n')!=1:
        raise ValueError('one completed original watchdog old install required')
    phase_log_proof(strip_cleanup_proof(log),'old-undo.log',closed['builds']['before'])
    journal=journal_records(body(completion['journal'],8<<20),nonce=identity['token'],
        boot=phase['census']['bootId'],policy_sha=declared)
    restored=[record['value'] for record in journal if record['event']=='volatile-restored']
    if len(restored)!=1:raise ValueError('one durable completed original volatile restoration required')
    result=restored[0]
    if (set(result)!={'original','before','after','intentTime','configRows'} or
            result['original']!=row['original']['state']['volatile'] or result['after']!=phase['state']['volatile']):
        raise ValueError('durable restored volatile epoch does not join actual final phase')
    configs=result['configRows']
    if (type(configs) is not list or len(configs)!=len({one['path'] for one in configs}) or
            config_semantics(dict(configs=configs))!=config_semantics(row['original']['census'])):
        raise ValueError('durable restored full configuration semantics differ')
    command=completion['processClosure']
    expected=dict(path=failed['remote'],ownerPath=failed['remote'],boot=phase['census']['bootId'],
                  processes=phase['state']['processes'],helpers=[])
    if (command.get('state')!='finished' or command.get('exit')!=0 or
            command.get('cleanup')!=dict(stopped=True,errors=[],pendingPid=None) or
            command.get('remoteSystemReturns')!=[0] or command.get('remoteDescendantsUnknown') is not False or
            command.get('inputSha256')!=sha(process_program(expected))):
        raise ValueError('original full owned process/FD observer closure required')
    for channel in ('stdout','stderr'):
        if command[channel].get('truncated') is not False:raise ValueError('owned process observer raw truncated')
    if body(command['stderr'],16384)!=b'bm-decision-command rc=0\n':raise ValueError('owned process observer stderr differs')
    processes=decode(body(command['stdout'],1<<20))
    if not processes.get('processes') or type(processes.get('fdCount')) is not int:
        raise ValueError('complete original process/FD observer receipt required')
    return restored_epoch(result['original'],result['before'],result['after'],
        ('rig241_lan','r241101','r241102'),intent_time=result['intentTime'])


def run_upgrade_cleanup(args,profile):
    """Inventory/console/backup first, then unchanged owned host client undo."""
    from host_underlay import decode,read_file,ReadCommands
    from package_idle_upgrade import IdleSession,frozen_source,tool_pins,phase_equal
    from lab_resume import upgrade_host_epoch,upgrade_peer_epoch
    from topology_clients import upgrade_namespace_identity
    from upgrade_fixture import environment,topology_plan
    value=environment(profile)
    inputs=[]
    def pinned(path,wanted,maximum=32<<20):
        body,pin=read_file(path,maximum)
        if pin['sha256']!=wanted:raise ValueError('explicit upgrade cleanup input SHA differs')
        inputs.append(pin);return decode(body)
    failed=pinned(args.failed_result,args.failed_result_sha256)
    closed=pinned(args.guest_closure,args.guest_closure_sha256)
    proof=upgrade_guest_closure(failed,closed,value)
    manifest_pin,manifest=frozen_source(failed['sourceManifest']['sha256'])
    failed_file=pathlib.Path(args.failed_result).resolve();private=failed_file.parent/'upgrade241-clients'
    out=pathlib.Path(args.out).resolve()
    if out.is_relative_to(RIG.parent) or out.is_relative_to(failed_file.parent):
        raise ValueError('separate external cleanup evidence directory required')
    out.mkdir(mode=0o700,parents=True,exist_ok=False)
    report=dict(schema=1,case='upgrade241-owned-host-cleanup',target=value['name'],ssh='127.0.0.1:2223',
        complete=False,acceptance=False,fullHistoricalAcceptance=False,startedAt=dt.datetime.now(dt.timezone.utc).isoformat(),
        failedResult=inputs[0],guestClosure=inputs[1],environment=value,errors=[])
    vm=LabSession(profile,out,report);reader=None
    with target_lock(profile) as lease:
        try:
            reader=IdleSession(vm,lease,types.SimpleNamespace(inventory_only=True),proof['build'],proof['build'],
                               tool_pins(profile),manifest_pin,manifest)
            reader.inputs+=inputs+proof['rawInputs']
            reader.preflight()  # Real current inventory, old-six, console and configuration backup.
            phase=proof['phase']
            phase_equal((phase['census'],phase['state']),reader.original[0],reader.original[1])
            if reader.row['before']!=proof['correspondence']:
                raise ValueError('fresh full DB/payload/foreign state differs from qualified current300 undo')
            startup_pin=failed['idlePackage']['functionalStartup']
            startup=pinned(startup_pin['path'],startup_pin['sha256'],8<<20)
            if (startup.get('complete') is not True or startup.get('sourceUnchanged') is not True or
                    startup.get('phase')!='start' or startup.get('environment')!=value or
                    startup.get('profiles')!=[profile] or startup.get('hostBoot')!=reader.host['bootId'] or
                    len(startup.get('vms',[]))!=1 or startup['vms'][0].get('pid')!=reader.qemu['pid']):
                raise ValueError('same-boot complete dedicated fixture startup required')
            reader.inputs+=inputs[2:]
            clients=TopologyClients(topology_plan(value),private,upgrade_fixture=value)
            host_reads=ReadCommands(out/'host-native',seconds=180);host_reads.out.mkdir(mode=0o700)
            journal,journal_pin=upgrade_journal_file(private)
            journal=client_journal(clients.plan,journal,upgrade_fixture=value)
            actual_source=read_file(RIG/'topology_clients.py',256<<10)[1]
            upgrade_creator_source(journal,failed_file.parent,actual_source)
            clients.report=copy.deepcopy(journal)
            report['clientOwnershipBefore']=copy.deepcopy(journal);report['ownershipPinBefore']=journal_pin;vm.save()
            def current_host_guard(*,restored=False):
                reader.guard()
                leaves_live=any(not leaf.get('restored') for leaf in clients.report['leaves'].values())
                if upgrade_host_epoch(value,clients=leaves_live)!=startup['hostLinkEpoch'] or upgrade_peer_epoch(value)!=startup['peerEpoch']:
                    raise ValueError('original dedicated startup bridge/peer native epoch differs')
                for path,digest in startup['peerFiles'].items():
                    if read_file(path,64<<20)[1]['sha256']!=digest:raise ValueError('original peer input body drift')
                if not restored:
                    if upgrade_journal_file(private)[1]!=journal_pin:
                        raise ValueError('ownership journal changed before original restore')
                    for entry in journal['clients']:
                        if entry['state']=='ready' and upgrade_namespace_identity(entry['identity']['namespace'])!=entry['namespaceIdentity']:
                            raise ValueError('created namespace native authority differs')
                    report['readyResourcesBefore']=upgrade_ready_resources(clients.plan,journal,private,value,host_reads)
                report['hostClosure'+('After' if restored else 'Before')]=upgrade_namespace_census(
                    journal,private,owned_commands=failed['idlePackage']['commands'])
                vm.save()
            current_host_guard()
            if upgrade_journal_file(private)[1]!=journal_pin:
                raise ValueError('ownership journal changed at original restore boundary')
            clients.restore()  # Original algorithm and wait_removed10, no signal or broad flush.
            report['clientsRestored']=clients.report['restored'];vm.save()
            current_host_guard(restored=True)
            for entry in journal['clients']:
                if pathlib.Path('/run/netns',entry['identity']['namespace']).exists():raise ValueError('owned namespace mount remains')
                from transport_clients import link
                if link(entry['identity']['veth']) is not None:raise ValueError('owned veth remains')
            reader.close_readonly()
            report.update(guestUnchanged=True,hostRestored=True,complete=True)
        except (Exception,KeyboardInterrupt) as error:
            report['errors'].append(type(error).__name__+': '+str(error))
        finally:
            # Read-only closing is attempted independently; it cannot reinstall,
            # disarm or close an unknown guest KIT after a host refusal.
            if reader is not None and reader.original is not None and not report.get('guestUnchanged'):
                try:reader.close_readonly();report['guestUnchanged']=True
                except (Exception,KeyboardInterrupt) as error:report['errors'].append('guest-closing: '+type(error).__name__+': '+str(error))
            if report['errors']:report['complete']=False
            report['finishedAt']=dt.datetime.now(dt.timezone.utc).isoformat();vm.save()
    print(json.dumps({k:report.get(k) for k in ('complete','clientsRestored','guestUnchanged','errors')}))
    return 0 if report['complete'] else 1


def host_journal(original, current):
    normalized = copy.deepcopy(current)
    if len(original['actions']) != len(current['actions']): raise ValueError('host action journal length changed')
    for before, after in zip(original['actions'], normalized['actions']):
        if after['state'] != before['state']:
            if before['state'] != 'created' or after['state'] != 'restored':
                raise ValueError('host journal did not advance through owned restoration')
            after['state'] = before['state']
    if current.get('restored') is True and any(row['state'] != 'restored' for row in current['actions']):
        raise ValueError('host restoration flag precedes its actions')
    normalized['restored'] = original['restored']
    if normalized != original: raise ValueError('host topology journal identity changed')
    return current


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['profile', 'failed-result', 'out']: parser.add_argument('--'+name, required=True)
    parser.add_argument('--maintenance', action='store_true')
    parser.add_argument('--upgrade241-fixture',action='store_true')
    parser.add_argument('--failed-result-sha256')
    parser.add_argument('--guest-closure')
    parser.add_argument('--guest-closure-sha256')
    args = parser.parse_args(); profile = load_profile(args.profile)
    if args.upgrade241_fixture:
        if (os.geteuid()!=0 or not args.maintenance or
                any(type(v) is not str or re.fullmatch(r'[a-f0-9]{64}',v) is None
                    for v in (args.failed_result_sha256,args.guest_closure_sha256)) or not args.guest_closure):
            parser.error('root, maintenance and explicit failed/guest-closure SHA pins required')
        return run_upgrade_cleanup(args,profile)
    if args.failed_result_sha256 or args.guest_closure or args.guest_closure_sha256:
        parser.error('upgrade proof options require --upgrade241-fixture')
    if os.geteuid() != 0 or profile['role'] != 'scale' or not args.maintenance:
        parser.error('root, isolated scale profile and --maintenance required')
    failed_file = pathlib.Path(args.failed_result).resolve(); failed = json.loads(failed_file.read_text())
    plan = finished_guest(failed); private = pathlib.Path(failed['privateRecovery'])
    if (private.resolve() != private or private.parent != pathlib.Path(profile['rigRoot'])/'recovery'
            or not re.fullmatch(r'topology-[0-9]+', private.name)):
        parser.error('owned topology recovery directory required')
    out = pathlib.Path(args.out).resolve()
    if out.is_relative_to(RIG.parent) or out.is_relative_to(private): parser.error('separate external evidence directory required')
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    report = dict(schema=1, case='topology-host-cleanup', target='bm-scale-s500', ssh='127.0.0.1:2222',
        complete=False, startedAt=dt.datetime.now(dt.timezone.utc).isoformat(), toolHashes=source_hashes(),
        failedResultSha256=fingerprint(failed_file), profileSha256=fingerprint(args.profile),
        scope='owned host cleanup and reference forwarding; original topology result remains failed')
    vm = LabSession(profile, out, report); reader = ReferenceState(vm, 500, 1000); vm.save()
    with target_lock(profile) as lock_fd:
        try:
            vm.ownership(); before = reader.read('before')
            vm.console('test "$(cat /proc/sys/kernel/random/boot_id)" = '+before['snapshot']['boot'].strip(), 'preflight')
            clients = TopologyClients(plan, private/'clients'); host = HostTopology(plan, private/'host')
            for name, file in [('client', clients.directory/'ownership.json'), ('host', host.path)]:
                if file.is_symlink() or not file.is_file(): raise ValueError('regular ownership journal required')
                (out/(name+'-ownership-before.json')).write_bytes(file.read_bytes())
            clients.report = client_journal(plan, json.loads((clients.directory/'ownership.json').read_text()))
            host.report = host_journal(failed['host'], json.loads(host.path.read_text()))
            legacy = None
            if failed['hostRecoveryError'] == 'ValueError: client namespace did not disappear':
                wanted = legacy_deleted_client(failed, failed['clientOwnership'])
                entry = next(row for row in clients.report['clients'] if row['identity']['namespace'] == wanted)
                if entry['state'] == 'ready':
                    legacy = legacy_deleted_client(failed, clients.report)
            report['legacyDeletedClient'] = legacy; vm.save()
            clients.restore(legacy_deleted=legacy); report['clientsRestored'] = clients.report['restored']; vm.save()
            report['hostRestored'] = host.restore()['restored']; vm.save()
            after = reader.read('after')
            for key in ['boot', 'config', 'packages', 'firmware', 'module', 'luci', 'native', 'networkInit', 'nft', 'publishers']:
                vm.check('unchanged guest '+key, before['snapshot'][key] == after['snapshot'][key])
            report['kernelProof'] = kernel_proof(before['snapshot'], after['snapshot'], before['inventory'], after['inventory'], require_recreated=False)
            wire = failed_file.parent/'dhcp-original-renew.json'
            options = dict(lan=1000, wan=500, wire_clients=str(wire), maintenance=True)
            spec = plan_case('forwarding', profile, options, out/'forwarding'/'raw.json')
            value = run_case(spec, profile, out/'forwarding', options, lock_descriptor=lock_fd)
            report['forwardingComplete'] = value['complete']; vm.check('reference forwarding after cleanup', value['complete'])
        except (Exception, KeyboardInterrupt) as error:
            report['error'] = type(error).__name__+': '+str(error)
        finally:
            report['inputsUnchanged'] = (report['toolHashes'] == source_hashes()
                and report['failedResultSha256'] == fingerprint(failed_file) and report['profileSha256'] == fingerprint(args.profile))
            report['complete'] = (all(report.get(k) is True for k in ['clientsRestored', 'hostRestored', 'forwardingComplete', 'inputsUnchanged'])
                and not report.get('error'))
            report['finishedAt'] = dt.datetime.now(dt.timezone.utc).isoformat(); vm.save()
    print(json.dumps({k: report.get(k) for k in ['complete', 'clientsRestored', 'hostRestored', 'error']}))
    return 0 if report['complete'] else 1


if __name__ == '__main__': raise SystemExit(main())
