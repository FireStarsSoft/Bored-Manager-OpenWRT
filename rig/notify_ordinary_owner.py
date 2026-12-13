"""Leased LabSession adapter for the fixed idle ordinary notify fixture.

No recovery feature, daemon restart, package installation or production target.
The existing measurement CLI owns this adapter and its shared target lock.
"""
import contextlib
import fnmatch
import hashlib
import io
import json
import os
import pathlib
import re
import shlex
import signal
import stat
import subprocess
import sys
import tarfile
import time
import uuid

import decision_session as ds
from host_underlay import decode, host_identity, read_file
from notify_measurement import analyze as analyze_notify, generation, mono, LIMITED_EXEC, MAX_BYTES, MAX_RECORD
import notify_ordinary_actor as actor
from rig_runner import source_hashes, verify_target_lock
from sampled_ubusd_queue import CENSUS, UBUSD_SHA256, census_value, qemu_epoch, target

HOTPLUG_PATHS = ('/etc/hotplug.d/iface/00-netstate', '/etc/hotplug.d/iface/20-firewall', '/etc/hotplug.json')
AUDIT_BEHAVIORS = ('netstateOwnedVolatileWrites', 'firewallRequiresMatchingZone', 'dispatcherOrdinaryIfaceOnly')
STATE_CAP = 2 << 20
OUTER_SECONDS = 180
CLEANUP_SECONDS = 90

# A successful compiler return, initial absence, and same owned directory/source
# are emitted before mode normalization. A later chmod failure cannot erase the
# trustworthy creation receipt. A failed/unknown compile is never adopted.
COMPILE = r'''
import * as fs from 'fs';
function check(ok,why){if(!ok)die('ordinary compile '+why);}
function stamp(s){return s?{dev:s.dev,inode:s.inode,uid:s.uid,gid:s.gid,mode:s.mode}:null;}
function pin(p){let s=fs.lstat(p);check(s&&s.type=='file'&&s.uid===0&&s.nlink===1&&s.size<=131072,'regular file');let f=fs.popen('/usr/bin/sha256sum '+p,'r'),v=f?f.read(512):null,e=f?f.read(1):null,rc=f?f.close():-1,m=match(v||'',/^([a-f0-9]{64})  /);check(!e&&rc===0&&m&&sprintf('%J',stamp(s))==sprintf('%J',stamp(fs.lstat(p))),'pin drift');return {identity:stamp(s),bytes:s.size,sha256:m[1]};}
let d=ARGV[0],name=ARGV[1],expected=json(ARGV[2]),source=d+'/'+name+'.uc',output=d+'/'+name+'.ucb';
check(length(ARGV)==3&&match(d||'',/^\/tmp\/bm-rig-transition-[0-9]+$/)&&name in ['actor','observer','restore'],'argv');
let directory=stamp(fs.lstat(d));check(directory&&fs.lstat(d).type=='directory'&&directory.uid===0&&directory.mode===448&&sprintf('%J',directory)==sprintf('%J',expected.directory),'owned directory');
let before=pin(source);check(sprintf('%J',before)==sprintf('%J',expected.source)&&!fs.lstat(output),'exact source/output absence');
let out=fs.open('/dev/stdout','w');check(out,'receipt output');
function emit(v){let line=sprintf('%J\n',v);check(length(line)<16384&&out.write(line)==length(line)&&out.flush()===true,'receipt publication');}
emit({kind:'compile-intent',name:name,directory:directory,source:before,outputAbsent:true});
let rc=system(['/usr/bin/ucode','-c','-o',output,source],7000);
check(rc===0,'native compiler return '+rc);
check(sprintf('%J',directory)==sprintf('%J',stamp(fs.lstat(d)))&&sprintf('%J',before)==sprintf('%J',pin(source)),'closing directory/source');
let compiled=pin(output);check(compiled.bytes>0&&compiled.identity.mode in [384,420,448],'compiled mode/bytes');
emit({kind:'compile-output',name:name,directory:directory,source:before,compilerReturn:rc,output:compiled});
check(sprintf('%J',compiled)==sprintf('%J',pin(output)),'pre-chmod output');
check(system(['/bin/chmod','600',output],1000)===0,'mode normalization');
let final=pin(output);check(final.identity.mode===384&&final.bytes===compiled.bytes&&final.sha256==compiled.sha256&&final.identity.dev.major===compiled.identity.dev.major&&final.identity.dev.minor===compiled.identity.dev.minor&&final.identity.inode===compiled.identity.inode&&final.identity.uid===compiled.identity.uid&&final.identity.gid===compiled.identity.gid,'normalized output');
emit({kind:'compile-complete',name:name,output:final});check(out.close()===true,'receipt close');
'''


def observer_header(raw, run, sha, boot, *, target_context=actor.IDLE_TARGET):
    header = decode(raw)
    if (type(header) is not dict or header.get('kind') != 'header' or header.get('runId') != run
            or header.get('sourceSha256') != sha or header.get('target') != target_context.name
            or generation(header.get('generation'))['bootId'] != boot
            or type(header.get('seconds')) is not int or header['seconds'] != 10
            or header.get('clock') != 'CLOCK_MONOTONIC'):
        raise ValueError('ordinary actual upgrade subscriber startup receipt differs')
    mono(header.get('mono'))
    return header


def exact_target(profile, *, scale=False):
    target(profile)
    if type(scale) is not bool:raise ValueError('ordinary explicit scale boolean required')
    context=actor.target_context(profile)
    if context is not (actor.SCALE_TARGET if scale else actor.IDLE_TARGET):
        raise ValueError('ordinary target differs from explicit idle/scale mode')
    return context


def audit_input(path, wanted, *, target_context=actor.IDLE_TARGET):
    if type(target_context) is not actor.OrdinaryTarget:raise ValueError('ordinary audit target context type')
    target_context.key()
    body, pin = read_file(path, 65536)
    if pin['sha256'] != actor.digest(wanted): raise ValueError('ordinary hotplug audit pin differs')
    value = decode(body)
    if (type(value) is not dict or set(value) != {'schema', 'target', 'paths', 'behaviors'}
            or type(value['schema']) is not int or value['schema'] != 1 or value['target'] != target_context.name
            or type(value['paths']) is not dict or set(value['paths']) != set(HOTPLUG_PATHS)
            or type(value['behaviors']) is not dict or set(value['behaviors']) != set(AUDIT_BEHAVIORS)
            or any(value['behaviors'][key] is not True for key in AUDIT_BEHAVIORS)):
        raise ValueError('ordinary exact-body reviewed hotplug audit schema differs')
    for digest in value['paths'].values(): actor.digest(digest)
    return value, pin


def json_hash(value):
    return actor.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode())


def firewall_matches(raw):
    """Parse the complete UCI export; fail closed on ambiguous selectors."""
    if not isinstance(raw, str) or len(raw.encode()) > 131072 or '\0' in raw:
        raise ValueError('ordinary firewall export unread/capped')
    sections = []; current = None; package = False
    for line in raw.splitlines():
        try: words = shlex.split(line, comments=True)
        except ValueError as error: raise ValueError('ordinary malformed firewall export') from error
        if not words: continue
        if words == ['package', 'firewall'] and not package:
            package = True; continue
        if words[0] == 'config' and len(words) in (2, 3):
            current = dict(kind=words[1], selectors=[]); sections.append(current); continue
        if words[0] in ('option', 'list') and len(words) == 3 and current is not None:
            if current['kind'] == 'zone' and words[1] in ('name', 'network', 'device'):
                current['selectors'].extend(words[2].split())
            continue
        raise ValueError('ordinary unsupported firewall export syntax')
    if not package: raise ValueError('ordinary firewall package header missing')
    matches = []
    for section in sections:
        if section['kind'] != 'zone': continue
        for selector in section['selectors']:
            pattern = selector.replace('+', '*')
            if any(fnmatch.fnmatchcase(name, pattern) for name in (*actor.NAMES, actor.BRIDGE)):
                matches.append(selector)
    return tuple(sorted(set(matches)))


def process_value(row, name=None):
    if (type(row) is not dict or set(row) != {'pid','startTicks','exe','exeSha256','argvSha256','uids','hotplug'}
            or type(row['uids']) is not list or len(row['uids']) != 4
            or any(type(uid) is not int or uid < 0 for uid in row['uids']) or type(row['hotplug']) is not bool):
        raise ValueError('ordinary process epoch projection unread')
    expected = '/sbin/' + name if name in ('netifd', 'ubusd') else '/usr/bin/ucode' if name else None
    if expected is not None and row['exe'] != expected: raise ValueError('ordinary process executable differs')
    wanted_uid = 81 if name == 'ubusd' else 0
    if name is not None and row['uids'] != [wanted_uid] * 4: raise ValueError('ordinary process UID differs')
    actor.digest(row['argvSha256'])
    value = actor.ProcessIdentity(row['pid'], row['startTicks'], row['exeSha256']); value.key()
    return value


def state_value(raw, census, audit=None, *, target_context=actor.IDLE_TARGET):
    value = decode(raw)
    expected = {'schema','hostname','bootId','processes','interfaces','links','bridge','statuses','volatile',
                'hotplug','children','activeJobs','planes','mono','backend','guardArmed','wanCount','lanCount'}
    if (type(value) is not dict or set(value) != expected or type(value['schema']) is not int or value['schema'] != 1
            or value['hostname'] != target_context.name or value['bootId'] != census['bootId']
            or type(value['processes']) is not dict or set(value['processes']) != set(actor.DAEMONS)):
        raise ValueError('ordinary state identity/schema differs')
    processes = {name: process_value(row, name) for name, row in value['processes'].items()}
    daemon = value['processes']['ubusd']
    if daemon['pid'] != census['ubusd']['pid'] or daemon['startTicks'] != census['ubusd']['startTicks'] or daemon['exeSha256'] != UBUSD_SHA256:
        raise ValueError('ordinary broker epoch differs from fixed census')
    planes = value['planes']
    if (type(planes) is not dict or set(planes) != {'rules4','rules6','routes4','routes6','addresses','nft','linkDetails','firewall'}
            or any(not isinstance(text, str) or '\0' in text for text in planes.values())):
        raise ValueError('ordinary state invariant planes unread')
    hotplug = value['hotplug']
    if type(hotplug) is not list or len(hotplug) != 3: raise ValueError('ordinary hotplug census incomplete')
    hp = {}
    for row in hotplug:
        if (type(row) is not dict or set(row) != {'path','identity','sha256','body'} or row['path'] not in HOTPLUG_PATHS
                or row['path'] in hp or not isinstance(row['body'], str) or len(row['body'].encode()) > 65536
                or row['sha256'] != actor.sha256(row['body'].encode()) or type(row['identity']) is not dict
                or row['identity'].get('type') != 'file' or row['identity'].get('uid') != 0 or row['identity'].get('nlink') != 1):
            raise ValueError('ordinary exact hotplug body pin unread')
        hp[row['path']] = row['sha256']
    if audit is not None and hp != audit['paths']: raise ValueError('ordinary current hotplug body differs from reviewed audit')
    if not isinstance(value['interfaces'], str) or len(value['interfaces'].encode()) > 32768:
        raise ValueError('ordinary interface registry unread')
    objects = tuple(sorted(value['interfaces'].splitlines()))
    if type(value['links']) is not list or any(not isinstance(name, str) for name in value['links']):
        raise ValueError('ordinary complete link census unread')
    links = tuple(sorted(value['links'])); bridge = None
    if value['bridge'] is not None:
        row = value['bridge']
        if (type(row) is not dict or set(row) != {'ifindex','kind','ports','master','addresses','routes4','routes6'}
                or type(row['ports']) is not list or any(not isinstance(x, str) for x in row['ports'])
                or any(row[key] != '' for key in ('addresses','routes4','routes6'))):
            raise ValueError('ordinary bridge address/route/type projection differs')
        bridge = actor.BridgeState(row['ifindex'], row['kind'], tuple(row['ports']), (), (), row['master'])
    fixtures = {}; statuses = value['statuses']
    if type(statuses) is not dict or set(statuses) - set(actor.NAMES): raise ValueError('ordinary fixture status set differs')
    for name, status in statuses.items():
        if type(status) is not dict or any(type(status.get(key)) is not bool for key in ('up','dynamic','autostart')):
            raise ValueError('ordinary full fixture state/zone/address/route differs')
        # netifd_dump_status emits all address/route/inactive arrays only in
        # IFS_UP. Accept the exact native idle down shape; never default an
        # arbitrary omitted, malformed or present field to an empty array.
        if status['up'] is False:
            if (set(status)!={'up','pending','available','autostart','dynamic','proto','device','data'}
                    or status['pending'] is not False or status['available'] is not True
                    or status['autostart'] is not False or status['dynamic'] is not True
                    or status['proto']!='none' or status['device']!=actor.BRIDGE or status['data']!={}):
                raise ValueError('ordinary native down fixture schema differs')
        elif (type(status.get('data')) is not dict or 'zone' in status['data']
                or any(type(status.get(key)) is not list or status[key] != [] for key in
                    ('ipv4-address','ipv6-address','ipv6-prefix','ipv6-prefix-assignment','route','dns-server','dns-search','neighbors'))
                or type(status.get('inactive')) is not dict or any(status['inactive'].get(key) != [] for key in
                    ('ipv4-address','ipv6-address','route','dns-server','dns-search','neighbors'))
                or status.get('l3_device') != actor.BRIDGE):
            raise ValueError('ordinary full fixture state/zone/address/route differs')
        fixtures[name] = actor.FixtureState(status.get('proto'), status['dynamic'], status['autostart'], status['up'], status.get('device'))
    vol = value['volatile']
    if (type(vol) is not dict or set(vol) != {'exists','body','mode','uid','gid','identity'} or not isinstance(vol['body'], str)):
        raise ValueError('ordinary volatile projection unread')
    volatile = actor.VolatileState(vol['exists'], vol['body'].encode(), vol['mode'], vol['uid'], vol['gid'])
    if (vol['exists'] and (type(vol['identity']) is not dict or vol['identity'].get('type') != 'file'
                          or vol['identity'].get('nlink') != 1)) or (not vol['exists'] and vol['identity'] is not None):
        raise ValueError('ordinary volatile file identity unread')
    if type(value['children']) is not list or type(value['activeJobs']) is not list or len(value['activeJobs']) > 64:
        raise ValueError('ordinary active child/job census unread/capped')
    children = tuple(sorted((process_value(row) for row in value['children']), key=lambda row: row.pid))
    hashes = {key: actor.sha256(planes[key].encode()) for key in ('rules4','rules6','routes4','routes6','addresses','nft')}
    hashes.update(configuration=json_hash(census['configs']), packages=json_hash(census['firmware'][-1:]),
                  firmware=json_hash(census['firmware']), hotplugSources=json_hash(hp), firewallZones=actor.sha256(planes['firewall'].encode()))
    state = actor.ActorState(hashes, objects, links, bridge, fixtures, volatile, children, mono(value['mono']), True,
        value['backend'], value['guardArmed'], value['wanCount'], value['lanCount'], json_hash(hp), firewall_matches(planes['firewall']),
        tuple(str(row.get('pid')) for row in value['activeJobs']), any(row['hotplug'] for row in value['children']))
    state.validate(target_context)
    return state, processes, value


def verify_backup(raw, census):
    if not isinstance(raw, bytes) or not raw or len(raw) > 8 << 20: raise ValueError('ordinary configuration backup byte cap')
    expected = {row['path'].lstrip('/'): row['sha256'] for row in census['configs']}; found = {}; total = 0
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:gz') as archive:
        for entry in archive:
            if entry.isdir() and entry.name.rstrip('/') == 'etc/config': continue
            if not entry.isfile() or entry.name not in expected or entry.name in found or entry.size > 1 << 20:
                raise ValueError('ordinary configuration backup member differs')
            body = archive.extractfile(entry).read((1 << 20) + 1); total += len(body)
            if len(body) != entry.size or total > 8 << 20: raise ValueError('ordinary expanded configuration backup cap')
            found[entry.name] = actor.sha256(body)
    if found != expected: raise ValueError('ordinary configuration backup hashes differ from fixed census')
    return actor.sha256(raw)


def context_inputs(executable, library):
    """Local exact ELF pair only; no guest path, address or hash override."""
    import notify_netifd_context as context
    values=[]
    for path,digest,kind in ((executable,context.NETIFD_SHA256,2),(library,context.LIBUBUS_SHA256,3)):
        body,pin=read_file(path,262144)
        context.elf_segments(body,digest,kind)
        values.append((body,pin))
    return tuple(values)


class _UpPublicationPreparation:
    """Allocate before arming; dated baselines never authorize an UP proof."""
    def __init__(self, owner, collector):
        from lab_session import LabSession
        from host_underlay import path_no_links
        from notify_ordinary_receivers import ReceiverLifecycle
        self.owner = owner; self.collector = collector
        self.owners = (owner, collector.lifecycle.io)
        if (type(collector.lifecycle) is not ReceiverLifecycle or owner.collector is not collector
                or collector.owner is not owner or collector.lifecycle.collector is not collector
                or self.owners[1] is owner or self.owners[1].lease is not owner.lease
                or collector.lifecycle.parent is not owner.vm or collector.lifecycle.vm is not self.owners[1].vm
                or any(type(o) is not OrdinaryOwner or type(o.vm) is not LabSession for o in self.owners)
                or any(o.tools != owner.tools or o.profile != owner.profile or o.vm.remote != owner.vm.remote for o in self.owners)
                or collector.began is not None or collector.closed or not collector.prepared
                or collector.inner.child is not None or collector.inner.began is not None
                or any(getattr(o, '_up_publication_preparation', None) is not None for o in self.owners)):
            raise ValueError('ordinary publication requires exact unarmed prepared chain')
        self.sessions = tuple(o.vm for o in self.owners)
        self.reports = tuple(vm.report for vm in self.sessions)
        self.tools = dict(owner.tools); self.outs = tuple(path_no_links(vm.out) for vm in self.sessions)
        self.path = self.outs[0]/'ordinary-before-up-publication.jsonl'
        self.fd = None; self.closed = False; self.size = 0; self.last = None
        self.used = False; self.consumed = False; self.ancestors = {}; self.compact_sessions = ()
        if (self.sessions[0] is self.sessions[1]
                or any(getattr(vm, '_ordinary_up_publication', None) is not None for vm in self.sessions)
                or any(hasattr(vm, '_ordinary_arm_compact') for vm in self.sessions)):
            raise ValueError('ordinary publication foreign pre-arm session')
        for directory in (self.path.parent, *self.path.parent.parents):
            value = directory.lstat()
            if not stat.S_ISDIR(value.st_mode): raise ValueError('ordinary publication physical directory required')
            self.ancestors[directory] = (value.st_dev, value.st_ino, value.st_mode, value.st_uid, value.st_gid)
        self.baseline = []; self.baseline_starts = []
        try:
            for o in self.owners: o.guard()
            for vm, o in zip(self.sessions, self.owners):
                vm.save()
                self.baseline.append(_UpPublicationJournal.snapshot(self, vm, 'pre-arm'))
                self.baseline_starts.append((len(vm.report['checks']), len(o.row['commands'])))
            if os.name != 'posix' or not hasattr(os, 'O_NOFOLLOW'):
                raise ValueError('ordinary publication requires no-follow POSIX output')
            self.fd = os.open(self.path, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|getattr(os,'O_CLOEXEC',0), 0o600)
            self.last = _UpPublicationJournal.stamp(os.fstat(self.fd)); self.guard()
            directory = os.open(self.path.parent, os.O_RDONLY|getattr(os,'O_DIRECTORY',0)|os.O_NOFOLLOW)
            try: os.fsync(directory)
            finally: os.close(directory)
        except BaseException:
            if self.fd is not None: os.close(self.fd); self.fd = None
            self.closed = True
            raise

    @staticmethod
    def stamp(value):
        return _UpPublicationJournal.stamp(value)

    def guard(self):
        _UpPublicationJournal.native_guard(self)
        if (self.owner.collector is not self.collector or tuple(o.vm for o in self.owners) != self.sessions
                or any(vm.report is not report or pathlib.Path(os.path.abspath(vm.out)) != out
                    for vm, report, out in zip(self.sessions, self.reports, self.outs))
                or any(o.tools != self.tools or o.lease is not self.owner.lease for o in self.owners)):
            raise ValueError('ordinary publication pre-arm identity drift')
        if self.compact_sessions and (self.compact_sessions != self.sessions or not self.used or self.consumed
                or any(getattr(vm, '_ordinary_arm_compact', None) is not self for vm in self.sessions)):
            raise ValueError('ordinary compact publication lifecycle drift')

    def compact_guard(self, vm):
        if (vm not in self.sessions or self.compact_sessions != self.sessions or not self.used
                or self.consumed or self.closed):
            raise ValueError('ordinary compact publication inactive or foreign session')
        self.guard()

    def clear_compact(self):
        # These exact in-memory slots were absent before this one-use entry.
        # Restore that default even after corruption, while retaining refusal.
        drift = False
        for vm in self.compact_sessions:
            drift = drift or getattr(vm, '_ordinary_arm_compact', None) is not self
            if hasattr(vm, '_ordinary_arm_compact'): del vm._ordinary_arm_compact
        self.compact_sessions = ()
        if drift: raise ValueError('ordinary compact publication hook drift')

    def __enter__(self):
        if self.used: raise ValueError('ordinary publication pre-arm reused')
        try:
            if any(hasattr(vm, '_ordinary_arm_compact') for vm in self.sessions):
                raise ValueError('ordinary compact publication nested or foreign hook')
            self.guard()
        except BaseException as error:
            # __exit__ is not called when first entry refuses. Preserve the
            # reserved file, but never leave its descriptor open on failure.
            try:
                if self.fd is not None: os.close(self.fd)
            except BaseException as closing: error.add_note('ordinary first-entry descriptor close: '+str(closing))
            finally: self.fd = None; self.closed = True
            raise
        self.used = True
        self.owner._up_publication_preparation = self
        try:
            for vm in self.sessions:
                self.compact_sessions += (vm,)
                vm._ordinary_arm_compact = self
            self.guard()
        except BaseException as error:
            try: self.clear_compact()
            except BaseException as closing: error.add_note('ordinary compact entry restoration: '+str(closing))
            self.owner._up_publication_preparation = None
            try:
                if self.fd is not None: os.close(self.fd)
            except BaseException as closing: error.add_note('ordinary compact entry descriptor close: '+str(closing))
            finally: self.fd = None; self.closed = True
            raise
        return self

    def consume(self, transaction):
        if (not self.used or self.consumed or transaction.owner is not self.owner
                or transaction.collector is not self.collector or transaction.owners != self.owners
                or transaction.tools != self.tools):
            raise ValueError('ordinary publication pre-arm correspondence differs')
        self.guard()
        opening = []; deltas = []
        for index, (vm, o, baseline, start) in enumerate(zip(self.sessions,self.owners,self.baseline,self.baseline_starts)):
            baseline_body, baseline_pin = read_file(baseline['path'],32 << 20)
            if baseline_pin != baseline: raise ValueError('ordinary publication pre-arm baseline drift')
            # The original arm/save path has already published these reports.
            # Require exact CURRENT full bodies; a pre-arm snapshot is not a
            # replacement for the opening observation or any guest proof.
            current_body = read_file(vm.out/'result.json',32 << 20)[0]
            before = decode(baseline_body); current = decode(current_body)
            # Compare the original writer's JSON value, including existing
            # OwnerFence tuple arrays. No default coercion or dropped fields.
            try:
                live = json.loads(json.dumps(vm.report, ensure_ascii=False, allow_nan=False))
            except (TypeError, ValueError) as error:
                self.owner.row['upPublicationLifecycleFailure'] = dict(session=index,
                    stage='live-json', errorType=type(error).__name__)
                raise ValueError('ordinary publication current report JSON encoding refused') from error
            current_equal = current == live
            checks_equal = current['checks'][:start[0]] == before['checks']
            commands_equal = current['ordinaryActor']['commands'][:start[1]] == before['ordinaryActor']['commands']
            if not current_equal or not checks_equal or not commands_equal:
                self.owner.row['upPublicationLifecycleFailure'] = dict(session=index,
                    stage='correspondence', currentReportEqual=current_equal,
                    baselineChecksEqual=checks_equal, baselineCommandsEqual=commands_equal)
                raise ValueError('ordinary publication current lifecycle publication differs')
            pin = _UpPublicationJournal.snapshot(self, vm, 'opening'); opening.append(pin)
            if pin['sha256'] != actor.sha256(current_body) or pin['bytes'] != len(current_body):
                raise ValueError('ordinary publication lifecycle snapshot drift')
            deltas.append(dict(schema=1, session=index, scope='pre-arm baseline to current transaction opening; not UP proof',
                baseline=baseline, current=pin, checks=[start[0],len(current['checks'])],
                commands=[start[1],len(current['ordinaryActor']['commands'])]))
        self.guard(); self.clear_compact(); self.consumed = True
        fd = self.fd; self.fd = None; self.closed = True
        return opening, deltas, fd, self.last

    def __exit__(self, kind, error, traceback):
        failures = []
        try: self.clear_compact()
        except BaseException as closing: failures.append(closing)
        if getattr(self.owner,'_up_publication_preparation',None) is self:
            self.owner._up_publication_preparation = None
        if self.fd is not None:
            try: self.guard()
            except BaseException as closing: failures.append(closing)
            try: os.close(self.fd)
            except BaseException as closing: failures.append(closing)
            finally: self.fd = None; self.closed = True
        if failures:
            if error is not None:
                for closing in failures: error.add_note('ordinary publication preparation close: '+str(closing))
            else: raise failures[0]
        return False


class _UpPublicationJournal:
    """Durable deltas for one exact eight-read transaction, never a replay log.

    Default LabSession.save remains the original full publication. Only the
    two owned sessions' check callbacks and this transaction's command-record
    callbacks use this journal. Every callback is detached and fsynced.
    """
    MAX_EVENTS = 128
    MAX_EVENT = 65536
    MAX_BYTES = 1 << 20
    CHECK_NAMES = ('owned QEMU process', 'reference VM CPUs and RAM')

    @staticmethod
    def encoded(value):
        return (json.dumps(value, separators=(',', ':'), ensure_ascii=True, allow_nan=False)+'\n').encode()

    @staticmethod
    def stamp(value):
        return (value.st_dev, value.st_ino, value.st_mode, value.st_uid,
                value.st_gid, value.st_nlink, value.st_size, value.st_mtime_ns, value.st_ctime_ns)

    def __init__(self, transaction):
        from lab_session import LabSession
        from host_underlay import path_no_links
        if (type(transaction) is not _UpSourceTransaction or not transaction.active
                or len(transaction.owners) != 2 or any(type(o.vm) is not LabSession for o in transaction.owners)):
            raise ValueError('ordinary publication exact transaction/sessions required')
        self.transaction = transaction
        self.sessions = tuple(o.vm for o in transaction.owners)
        if self.sessions[0] is self.sessions[1] or any(getattr(v, '_ordinary_up_publication', None) is not None for v in self.sessions):
            raise ValueError('ordinary publication nested/foreign session hook')
        self.reports = tuple(v.report for v in self.sessions)
        self.starts = tuple((len(v.report['checks']), len(o.row['commands'])) for v, o in zip(self.sessions, transaction.owners))
        self.outs = tuple(path_no_links(v.out) for v in self.sessions)
        self.path = self.outs[0] / 'ordinary-before-up-publication.jsonl'
        self.fd = None; self.count = 0; self.size = 0; self.digest = hashlib.sha256()
        self.last = None; self.closed = False; self.complete = False; self.closing_published = False; self.pin = None
        self.states = {}; self.commands = {}; self.failed = None
        # Project the complete bounded fixed records before the first event or
        # transport. This is a size reservation, not an elapsed-time guarantee.
        largest = 0
        for o, label, argv, data, cap, seconds, allow, nested in transaction.vectors:
            command = 'umask 077; ulimit -t 20 && ulimit -v 65536 && ulimit -f 32768 && exec ' + ds.timed_command(list(argv), int(seconds*1000))
            record = dict(label='ordinary-'+('9'*20)+'-'+label, inputBytes=len(data), inputSha256=actor.sha256(data),
                argv=o.vm.ssh+[command], timeout=seconds+3, startedAtNs=10**20-1, state='finished', pid=10**20-1,
                finishedAtNs=10**20-1, exit=0, error='x'*512, cleanup=dict(stopped=True, errors=[], pendingPid=None),
                stdoutBytes=cap, stderrBytes=16384, remoteSystemReturns=[0], remoteSystemReturn=0,
                remoteDescendantsUnknown=False, remoteSystemScope='reported-direct-children-only',
                **{key:dict(path=str(path_no_links(o.vm.out)/('ordinary-'+('9'*20)+'-'+label+'.'+key)),
                    bytes=maximum, sha256='f'*64, truncated=False) for key,maximum in (('stdout',cap),('stderr',16384))})
            largest = max(largest, len(self.encoded(dict(schema=1, sequence=127, kind='command', session=1, command=7, value=record))))
        check_size = len(self.encoded(dict(schema=1, sequence=127, kind='check', session=1,
            value=dict(name=max(self.CHECK_NAMES, key=len), passed=False))))
        if largest > self.MAX_EVENT or 32*largest+94*check_size+8192 > self.MAX_BYTES:
            raise ValueError('ordinary publication fixed projection exceeds original journal bounds')
        self.ancestors = {}
        for directory in (self.path.parent, *self.path.parent.parents):
            value = directory.lstat()
            if not stat.S_ISDIR(value.st_mode): raise ValueError('ordinary publication physical directory required')
            self.ancestors[directory] = (value.st_dev, value.st_ino, value.st_mode, value.st_uid, value.st_gid)
        opening = []; self.lifecycle = None
        preparation = getattr(transaction.owner, '_up_publication_preparation', None)
        if preparation is not None:
            if type(preparation) is not _UpPublicationPreparation:
                raise ValueError('ordinary publication foreign pre-arm allocation')
            opening, self.lifecycle, self.fd, self.last = preparation.consume(transaction)
        else:
            for vm in self.sessions:
                vm.save()
                opening.append(self.snapshot(vm,'opening'))
        self.opening = opening
        try:
            if os.name != 'posix' or not hasattr(os, 'O_NOFOLLOW'):
                raise ValueError('ordinary publication requires no-follow POSIX output')
            if self.fd is None:
                self.fd = os.open(self.path, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|getattr(os,'O_CLOEXEC',0), 0o600)
                self.last = self.stamp(os.fstat(self.fd))
            self.native_guard()
            directory = os.open(self.path.parent, os.O_RDONLY|getattr(os,'O_DIRECTORY',0)|os.O_NOFOLLOW)
            try: os.fsync(directory)
            finally: os.close(directory)
            self.append('opening', None, self.opening_value())
            transaction.owner._up_publication_journal = self
        except BaseException:
            if self.fd is not None: os.close(self.fd); self.fd = None
            raise

    def opening_value(self):
        value = dict(sourceSha256=json_hash(self.transaction.tools), remote=self.sessions[0].remote,
            opening=self.opening, starts=[list(v) for v in self.starts])
        if self.lifecycle is not None: value['preArmLifecycle'] = self.lifecycle
        return value

    def snapshot(self, vm, phase):
        # Original save_json has already fsynced this inode. Keep its complete
        # bytes through subsequent atomic result.json replacements, without
        # reserializing or mutating that snapshot. A fixed O_EXCL link plus a
        # directory fsync retains both full bookends; it is not a replay path.
        source = vm.out/'result.json'; before = read_file(source,32 << 20)[1]
        path = vm.out/('ordinary-before-up-'+phase+'.json')
        os.link(source,path,follow_symlinks=False)
        directory = os.open(vm.out,os.O_RDONLY|getattr(os,'O_DIRECTORY',0)|getattr(os,'O_NOFOLLOW',0))
        try: os.fsync(directory)
        finally: os.close(directory)
        after = read_file(path,32 << 20)[1]
        if (any(before[key]!=after[key] for key in ('bytes','sha256','identity'))
                or read_file(source,32 << 20)[1] != before):
            raise ValueError('ordinary publication full snapshot changed')
        return after

    def native_guard(self):
        if self.fd is None or self.closed: raise ValueError('ordinary publication closed descriptor')
        for path, expected in self.ancestors.items():
            value = path.lstat()
            if (value.st_dev, value.st_ino, value.st_mode, value.st_uid, value.st_gid) != expected or not stat.S_ISDIR(value.st_mode):
                raise ValueError('ordinary publication directory identity drift')
        value = os.fstat(self.fd)
        if (not stat.S_ISREG(value.st_mode) or value.st_uid != os.geteuid() or stat.S_IMODE(value.st_mode) != 0o600
                or value.st_nlink != 1 or value.st_size != self.size or self.stamp(value) != self.last
                or self.stamp(self.path.lstat()) != self.last):
            raise ValueError('ordinary publication file identity/size drift')

    def authority(self, vm):
        self.transaction.source_census(self.transaction.owner)
        if vm not in self.sessions: raise ValueError('ordinary publication foreign session')
        for i, session in enumerate(self.sessions):
            if (session.report is not self.reports[i] or pathlib.Path(os.path.abspath(session.out)) != self.outs[i]
                    or getattr(session, '_ordinary_up_publication', None) is not self):
                raise ValueError('ordinary publication session/report/hook drift')
        return self.sessions.index(vm)

    def append(self, kind, session, value, command=None):
        if self.failed is not None: raise ValueError('ordinary publication previously failed')
        row = dict(schema=1, sequence=self.count, kind=kind, session=session, value=value)
        if command is not None: row['command'] = command
        body = self.encoded(row)  # Detached bytes before publication.
        if self.count >= self.MAX_EVENTS or len(body) > self.MAX_EVENT or self.size+len(body) > self.MAX_BYTES:
            raise ValueError('ordinary publication event/physical byte bound')
        try:
            self.native_guard()
            offset = 0
            while offset < len(body):
                written = os.write(self.fd, body[offset:])
                if type(written) is not int or not 0 < written <= len(body)-offset:
                    raise OSError('ordinary publication incomplete write')
                offset += written
            os.fsync(self.fd)
            self.size += len(body); self.count += 1; self.digest.update(body)
            self.last = self.stamp(os.fstat(self.fd)); self.native_guard()
        except BaseException as error:
            self.failed = type(error).__name__+': '+str(error)[:512]
            raise

    def check(self, vm, value):
        index = self.authority(vm)
        if (type(value) is not dict or set(value) != {'name','passed'} or value['name'] not in self.CHECK_NAMES
                or type(value['passed']) is not bool or vm.report['checks'][-1] is not value):
            raise ValueError('ordinary publication exact ownership check required')
        self.append('check', index, value)

    def command(self, owner, value):
        index = self.authority(owner.vm)
        if owner is not self.transaction.owners[index] or owner.row['commands'][-1] is not value:
            raise ValueError('ordinary publication foreign command record')
        number = self.transaction.index-1
        expected_owner,label,argv,data,cap,seconds,allow,nested = self.transaction.vectors[number]
        if (owner is not expected_owner or type(value) is not dict or not re.fullmatch(r'ordinary-[0-9]{3,}-'+re.escape(label),value.get('label',''))
                or value.get('inputBytes') != len(data) or value.get('inputSha256') != actor.sha256(data)):
            raise ValueError('ordinary publication fixed command identity differs')
        state = value.get('state','intent'); previous = self.states.get(number)
        if state not in ({None:('intent',), 'intent':('spawn-intent',), 'spawn-intent':('running','finished'),
                         'running':('finished',)}.get(previous, ())):
            raise ValueError('ordinary publication command state/order differs')
        self.append('command', index, value, number)
        self.states[number] = state
        self.commands[number] = decode(self.encoded(value))

    def validate(self, pin, complete):
        if self.lifecycle is not None:
            if (type(self.lifecycle) is not list or len(self.lifecycle) != 2
                    or any(read_file(row['baseline']['path'],32 << 20)[1] != row['baseline'] for row in self.lifecycle)):
                raise ValueError('ordinary publication retained pre-arm lifecycle drift')
        if any(read_file(p['path'],32 << 20)[1] != p for p in self.opening):
            raise ValueError('ordinary publication opening snapshot drift')
        body, current = read_file(self.path, self.MAX_BYTES)
        if current != pin or len(body) != self.size or actor.sha256(body) != self.digest.hexdigest() or not body.endswith(b'\n'):
            raise ValueError('ordinary publication closing body/pin drift')
        lines = body.splitlines(keepends=True)
        if len(lines) != self.count or not 2 <= len(lines) <= self.MAX_EVENTS:
            raise ValueError('ordinary publication sequence count differs')
        checks = [[],[]]; commands = {}; states = {}
        for sequence, line in enumerate(lines):
            row = decode(line)
            if type(row) is not dict: raise ValueError('ordinary publication typed object required')
            keys = {'schema','sequence','kind','session','value'}|({'command'} if row.get('kind')=='command' else set())
            if (len(line)>self.MAX_EVENT or set(row)!=keys or type(row['schema']) is not int or row['schema']!=1
                    or type(row['sequence']) is not int or row['sequence']!=sequence):
                raise ValueError('ordinary publication typed sequence/schema differs')
            kind = row['kind']; session = row['session']; value = row['value']
            if sequence==0:
                if row != dict(schema=1,sequence=0,kind='opening',session=None,value=self.opening_value()):
                    raise ValueError('ordinary publication opening correspondence differs')
            elif sequence==len(lines)-1:
                if kind!='closing' or session is not None or value!=dict(complete=complete,dispatched=self.transaction.index,ends=[list(v) for v in self.ends]):
                    raise ValueError('ordinary publication closing state differs')
            elif type(session) is not int or session not in (0,1):
                raise ValueError('ordinary publication typed session differs')
            elif kind=='check':
                if type(value) is not dict or set(value)!={'name','passed'} or value['name'] not in self.CHECK_NAMES or type(value['passed']) is not bool:
                    raise ValueError('ordinary publication check schema differs')
                checks[session].append(value)
            elif kind=='command':
                number = row['command']
                if type(number) is not int or not 0<=number<8 or self.transaction.owners[session] is not self.transaction.vectors[number][0]:
                    raise ValueError('ordinary publication command owner/index differs')
                state = value.get('state','intent'); previous = states.get(number)
                if state not in ({None:('intent',),'intent':('spawn-intent',),'spawn-intent':('running','finished'),'running':('finished',)}.get(previous,())):
                    raise ValueError('ordinary publication retained command state differs')
                if previous is None and number != len(states): raise ValueError('ordinary publication retained command order differs')
                states[number] = state; commands[number] = value
            else: raise ValueError('ordinary publication unknown event')
        for i, (vm,o) in enumerate(zip(self.sessions,self.transaction.owners)):
            if checks[i] != vm.report['checks'][self.starts[i][0]:self.ends[i][0]]: raise ValueError('ordinary publication check delta differs')
            actual = o.row['commands'][self.starts[i][1]:self.ends[i][1]]
            wanted = [commands[n] for n in sorted(commands) if self.transaction.vectors[n][0] is o]
            if actual != wanted: raise ValueError('ordinary publication command delta differs')
        if complete:
            if self.transaction.index!=8 or states!={n:'finished' for n in range(8)}:
                raise ValueError('ordinary publication incomplete eight-command closure')
            for n, record in commands.items():
                if (record.get('exit')!=0 or record.get('error') or record.get('artifactError')
                        or record.get('cleanup',{}).get('stopped') is not True or record.get('remoteDescendantsUnknown') is not False):
                    raise ValueError('ordinary publication command closure differs')
                for key, cap in (('stdout',self.transaction.vectors[n][4]),('stderr',16384)):
                    raw = record.get(key,{})
                    if raw.get('truncated') is not False: raise ValueError('ordinary publication raw truncation')
                    observed = read_file(raw['path'],cap)[1]
                    if any(observed[field]!=raw[field] for field in ('path','bytes','sha256')):
                        raise ValueError('ordinary publication raw pin drift')
        return current

    def close(self, complete):
        self.ends = tuple((len(v.report['checks']),len(o.row['commands'])) for v,o in zip(self.sessions,self.transaction.owners))
        try:
            self.append('closing', None, dict(complete=complete,dispatched=self.transaction.index,ends=[list(v) for v in self.ends]))
            self.native_guard()
        finally:
            if self.fd is not None:
                os.close(self.fd); self.fd = None
            self.closed = True
        pin = read_file(self.path,self.MAX_BYTES)[1]
        self.validate(pin,complete)
        # Reuse the existing raw accounting; no additional byte/record budget.
        from notify_ordinary_receivers import joint_account
        accounted = joint_account([('before-up-publication',pin)])
        self.transaction.owner.row['upPublicationJournal'] = pin
        self.transaction.owner.row['upPublication'] = dict(complete=complete,events=self.count,bytes=self.size,
            limits=dict(events=self.MAX_EVENTS,eventBytes=self.MAX_EVENT,bytes=self.MAX_BYTES),rawAccounting=accounted,
            closingPublished=False)
        self.pin = pin; self.complete = complete

    def publish_closing(self):
        first = None; self.closing_snapshots = []
        self.transaction.owner.row.setdefault('upPublication',{})['closingPublished'] = self.complete
        for vm in reversed(self.sessions):
            try:
                vm.save()
                self.closing_snapshots.append(self.snapshot(vm,'closing'))
            except BaseException as error:
                self.transaction.owner.row['upPublication']['closingPublished'] = False
                if first is None: first = error
                else: first.add_note('ordinary other closing publication: '+str(error))
        if first is not None:
            self.transaction.owner.row['upPublication']['closingPublished'] = False
            raise first
        self.closing_published = self.complete
        self.transaction.owner.row['upPublication']['closingSnapshots'] = self.closing_snapshots

    def retain_failure(self, error):
        if self.fd is not None:
            try: os.close(self.fd)
            except BaseException as closing: error.add_note('ordinary failed publication close: '+str(closing))
            finally: self.fd = None
        self.closed = True; self.complete = False
        row = self.transaction.owner.row
        row['upPublication'] = dict(complete=False,events=self.count,bytes=self.size,closingPublished=False,
            error=type(error).__name__+': '+str(error)[:512])
        try:
            self.pin = read_file(self.path,self.MAX_BYTES)[1]
            row['upPublicationJournal'] = self.pin
        except BaseException as closing: error.add_note('ordinary failed publication pin: '+str(closing))

    def closed_native_guard(self):
        if not self.closed or self.fd is not None:
            raise ValueError('ordinary publication closed native descriptor required')
        for path, expected in self.ancestors.items():
            value = path.lstat()
            if ((value.st_dev, value.st_ino, value.st_mode, value.st_uid, value.st_gid) != expected
                    or not stat.S_ISDIR(value.st_mode)):
                raise ValueError('ordinary publication closed native ancestry drift')
        value = self.path.lstat()
        if self.stamp(value) != self.last or not stat.S_ISREG(value.st_mode):
            raise ValueError('ordinary publication closed native stamp drift')

    def accounting_pin(self, owner):
        if (owner is not self.transaction.owner or not self.closed or self.pin is None
                or owner.row.get('upPublicationJournal') != self.pin):
            raise ValueError('ordinary publication aggregate pin/closure drift')
        self.closed_native_guard()
        if read_file(self.path,self.MAX_BYTES)[1] != self.pin:
            raise ValueError('ordinary publication aggregate pin/closure drift')
        self.closed_native_guard()
        return self.pin

    def admission(self):
        if not self.closed or not self.complete or not self.closing_published:
            raise ValueError('ordinary publication not complete/published before UP')
        self.accounting_pin(self.transaction.owner)
        if len(self.closing_snapshots)!=2 or any(read_file(p['path'],32 << 20)[1]!=p for p in self.closing_snapshots):
            raise ValueError('ordinary publication closing snapshot drift')
        self.validate(self.pin,True)



class _UpSourceTransaction:
    """One fixed read-only before-UP region; only source-census observations share.

    Each original command, guest validator and other host guard still runs.
    This changes repeated source observation times to explicit full bookends;
    it is not an immutability proof between observations or a timing grant.
    """
    def __init__(self, owner, collector):
        from notify_ordinary_receivers import ReceiverCollector, ReceiverLifecycle, ALL_ROLES, STATUS_SNAPSHOT, STATUS_SNAPSHOT_CAP
        from notify_p2_capture import OrdinaryP2Capture, PROCESS, TRACE_PROCESS, program, SECONDS, PROC_OBSERVE_SECONDS, PROC_PROOF_CAP
        from notify_ordinary_capture import OrdinaryCapture
        from notify_source_capture import SourceCapture, CENSUS as SOURCE_CENSUS, LIBUBUS_SHA256
        if (type(owner) is not OrdinaryOwner or type(collector) is not ReceiverCollector
                or collector.owner is not owner or owner.collector is not collector
                or type(collector.lifecycle) is not ReceiverLifecycle
                or type(collector.inner) is not OrdinaryP2Capture
                or type(collector.inner.inner) is not OrdinaryCapture
                or type(collector.inner.inner.source) is not SourceCapture
                or type(collector.inner.inner.observer) is not OrdinaryCollector):
            raise ValueError('ordinary exact before-UP chain required')
        self.owner = owner; self.collector = collector; self.lifecycle = collector.lifecycle
        self.p2 = collector.inner; self.capture = self.p2.inner; self.source = self.capture.source
        self.observer = self.capture.observer; self.io = self.lifecycle.io
        if (type(self.io) is not OrdinaryOwner or self.io is owner or self.io.lease is not owner.lease
                or self.lifecycle.parent is not owner.vm or self.lifecycle.vm.profile != owner.profile
                or self.io.profile != owner.profile or self.lifecycle.vm.remote != owner.vm.remote
                or any(leg.owner is not owner for leg in (self.p2, self.capture, self.source, self.observer))
                or self.capture.selected_socket_ledger is not True or self.source.selected_socket_ledger is not True
                or self.lifecycle.collector is not collector or self.io.tools != owner.tools):
            raise ValueError('ordinary before-UP owner/lease/source correspondence')
        self.owners = (owner, self.io); self.tools = dict(owner.tools)
        self.identities = tuple((o.vm, o.lease, dict(o.profile), dict(o.tools)) for o in self.owners)
        self.active = False; self.used = False; self.index = 0; self.admitted = False; self.p2_seconds = SECONDS; self.publication = None
        self.vectors = []
        def add(o, label, argv, data=b'', cap=STATE_CAP, seconds=25, allow_failure=False):
            self.vectors.append((o, label, tuple(argv), data, cap, seconds, allow_failure, 0))
        for prefix in ('actor-up-before', 'receiver-before-up'):
            add(owner, prefix+'-fence', ['/usr/bin/ucode','--','-',owner.vm.hostname,UBUSD_SHA256], CENSUS.encode())
            add(owner, prefix+'-publisher', ['/usr/bin/ucode','--','-',owner.vm.hostname,owner.vm.remote], owner.sources['notify-ordinary-state.uc'][0])
        add(self.io, 'receivers-verify-diagnostic.sh', ['/bin/sh','-s','--'],
            (self.lifecycle.script_fence()+'/bin/sh '+shlex.quote(self.lifecycle.remote+'/verify-diagnostic.sh')).encode(), seconds=20, allow_failure=True)
        want = self.p2.process or dict(pid=self.p2.header['pid'], startTicks=None)
        add(owner, 'p2-before-up', ['/usr/bin/ucode','--','-',self.p2.remote],
            program(PROCESS if self.p2.tracer is None else TRACE_PROCESS, self.p2.staged, want,
                wire=self.p2.wire_spec, cohort=self.p2.watchdog_context()), cap=PROC_PROOF_CAP, seconds=PROC_OBSERVE_SECONDS)
        add(owner, 'source-before-up', ['/usr/bin/ucode','--','-',actor.owner_target(owner).name,str(self.source.pid),str(self.source.fd),
            self.source.lib,LIBUBUS_SHA256,str(self.source.header['tracerPid'])], SOURCE_CENSUS.encode(), cap=131072)
        if set(self.lifecycle.receivers) != set(ALL_ROLES): raise ValueError('ordinary three receiver generations missing')
        generations = [{key:self.lifecycle.receivers[role][key] for key in ('role','pid','startTicks')} for role in ALL_ROLES]
        add(self.io, 'receivers-status-snapshot', ['/usr/bin/ucode','--','-',self.lifecycle.root,json.dumps(generations,separators=(',',':'))],
            STATUS_SNAPSHOT.encode(), cap=STATUS_SNAPSHOT_CAP, seconds=20, allow_failure=True)
        self.vectors = tuple(self.vectors)

    def source_census(self, owner):
        if not self.active or owner not in self.owners: raise ValueError('ordinary inactive source transaction')
        for o, (vm, lease, profile, tools) in zip(self.owners, self.identities):
            if (o.vm is not vm or o.lease is not lease or o.profile != profile or o.tools != tools
                    or getattr(o, '_up_source_transaction', None) is not self):
                raise ValueError('ordinary source transaction identity drift')
        return dict(self.tools)

    def __enter__(self):
        if self.used or any(getattr(o, '_up_source_transaction', None) is not None or
                getattr(o, '_up_admission', None) is not None for o in self.owners):
            raise ValueError('ordinary source transaction nested/reused')
        self.used = True
        if source_hashes() != self.tools: raise ValueError('ordinary opening source census drift')
        self.active = True
        for o in self.owners: o._up_source_transaction = self
        try:
            from lab_session import LabSession
            if any(type(o.vm) is LabSession for o in self.owners):
                if not all(type(o.vm) is LabSession for o in self.owners):
                    raise ValueError('ordinary publication mixed session types')
                self.publication = _UpPublicationJournal(self)
                for vm in self.publication.sessions: vm._ordinary_up_publication = self.publication
            for o in self.owners: o.guard()
        except BaseException as error:
            self.clear()
            if self.publication is not None:
                try: self.publication.close(False)
                except BaseException as closing:
                    error.add_note('ordinary publication opening closure: '+str(closing)); self.publication.retain_failure(error)
                try: self.publication.publish_closing()
                except BaseException as closing: error.add_note('ordinary publication opening snapshot: '+str(closing))
            raise
        return self

    def dispatch(self, owner, label, argv, data, cap, seconds, allow_failure, nested):
        self.source_census(owner)
        if (type(argv) is not list or any(type(x) is not str for x in argv) or type(data) is not bytes
                or type(cap) is not int or type(seconds) is not int or type(allow_failure) is not bool or type(nested) is not int
                or self.index >= len(self.vectors)
                or (owner, label, tuple(argv), data, cap, seconds, allow_failure, nested) != self.vectors[self.index]):
            raise ValueError('ordinary fixed before-UP command/order differs')
        self.index += 1

    def clear(self):
        self.active = False
        for o in self.owners:
            if getattr(o, '_up_source_transaction', None) is self: o._up_source_transaction = None
        if self.publication is not None:
            for vm in self.publication.sessions: vm._ordinary_up_publication = None

    def __exit__(self, kind, error, traceback):
        self.clear()
        first = error
        try:
            if source_hashes() != self.tools or any(o.tools != self.tools for o in self.owners):
                raise ValueError('ordinary closing source census drift')
            if kind is None and self.index != len(self.vectors):
                raise ValueError('ordinary incomplete before-UP transaction')
        except BaseException as closing:
            if first is None: first = closing
            else: first.add_note('ordinary source transaction closing: '+str(closing))
        if self.publication is not None:
            try: self.publication.close(first is None)
            except BaseException as closing:
                if first is None: first = closing
                else: first.add_note('ordinary publication closing: '+str(closing))
                self.publication.retain_failure(first)
            try: self.publication.publish_closing()
            except BaseException as closing:
                if first is None: first = closing
                else: first.add_note('ordinary closing snapshot: '+str(closing))
        if first is not None:
            if error is None: raise first
            return False
        self.owner._up_admission = self
        return False

    def admit_up(self):
        # Runs after the original uncached command guard, immediately before
        # its original bounded transport. No READY, guest proof or epoch reuse.
        if (self.active or self.admitted or self.index != 8 or getattr(self.owner,'_up_admission',None) is not self
                or self.owner.collector is not self.collector
                or self.collector.inner is not self.p2 or self.p2.inner is not self.capture
                or self.capture.source is not self.source or self.capture.observer is not self.observer
                or self.collector.lifecycle is not self.lifecycle):
            raise ValueError('ordinary UP admission reused/incomplete')
        if self.publication is not None: self.publication.admission()
        self.admitted = True; self.owner._up_admission = None
        p2, source, observer, receiver = self.p2, self.source, self.observer, self.collector
        if (p2.ready is None or p2.closed or p2.child is None or p2.child.poll() is not None or time.monotonic() >= p2.began+self.p2_seconds
                or not self.capture.arm_attempted or self.capture.closed or source.header is None or source.child is None
                or source.child.poll() is not None or time.monotonic() >= source.began+source.seconds
                or observer.child is None or observer.child.poll() is not None or not hasattr(observer,'header')
                or time.monotonic() >= observer.began+10 or receiver.began is None or receiver.closed or time.monotonic() >= receiver.began+10):
            raise ValueError('ordinary finite collectors expired before UP dispatch')


class OrdinaryOwner:
    def __init__(self, vm, lease, audit=None, audit_pin=None, *, scale=None):
        self.target_context=exact_target(vm.profile,scale=scale is not None)
        self.scale=scale
        if scale is not None:
            if type(scale) is not tuple or len(scale)!=2:raise ValueError('ordinary scale requires exact managed profile and ACK tuple')
            from peer_profile import OrdinaryPeerProfileGuard,load_ordinary_profile
            import host_peer as hp
            self.loaded,self.wire_pin=scale
            if load_ordinary_profile(self.loaded['pin']['path'],self.loaded['pin']['sha256'],vm.profile)!=self.loaded:
                raise ValueError('ordinary scale managed input correspondence')
            wire,current=read_file(self.wire_pin['path'],hp.WORKLOAD_BYTES)
            if current!=self.wire_pin:raise ValueError('ordinary scale ACK pin differs')
            hp.workload_inputs(self.loaded['baseline'],decode(wire))
            self.scale_guard=OrdinaryPeerProfileGuard(vm,self.loaded,lease)
        self.vm = vm; self.profile = dict(vm.profile); self.lease = lease; self.audit = audit; self.audit_pin = audit_pin
        self.inputs = {key: read_file(self.profile[key], 1 << 20)[1] for key in ('profilePath','identity','knownHosts')}
        self.tools = source_hashes(); self.host = host_identity(); self.qemu = qemu_epoch(self.profile)
        self.run_id = uuid.uuid4().hex; self.lease_id = uuid.uuid4().hex
        self.deadline = time.monotonic() + OUTER_SECONDS; self.cleanup_deadline = self.deadline + CLEANUP_SECONDS
        self.cleanup_mode = False; self.counter = 0; self.before = None; self.raw_baseline = None; self.processes = None
        self.created = False; self.prepare_attempted = False; self.directory = None; self.staged = None; self.collector = None
        self.console_pin = None; self.backup_pin = None; self.actor_report = None
        if re.fullmatch(r'/tmp/bm-rig-transition-[0-9]+', vm.remote) is None: raise ValueError('ordinary owned temporary path differs')
        root = pathlib.Path(__file__).parent
        self.sources = {name: read_file(root / name, 65536) for name in
                        ('notify-ordinary-actor.uc','notify-observer.uc','notify-ordinary-state.uc','notify-ordinary-restore.uc','notify-ordinary-kit-inspect.uc')}
        self.row = dict(complete=False, preflightComplete=False, applied=False, restored=False, acceptance=False,
                        workloadVerified=False, deliveryDrop=None, commands=[], cleanup=dict(complete=False),
                        sources={name: pin for name, (_, pin) in self.sources.items()}, audit=audit_pin, compileJournal=[])
        actor.stamp_target(self.row,self)
        vm.report['ordinaryActor'] = self.row; vm.save()

    def source_guard_hashes(self):
        transaction = getattr(self, '_up_source_transaction', None)
        return source_hashes() if transaction is None else transaction.source_census(self)

    def prepare_up_publication(self, before_execute):
        from notify_ordinary_receivers import ReceiverCollector
        from notify_p2_capture import OrdinaryP2Capture
        from notify_ordinary_capture import OrdinaryCapture
        collector = getattr(before_execute, '__self__', None)
        if (type(collector) is not ReceiverCollector or getattr(before_execute,'__func__',None) is not ReceiverCollector.before_up
                or type(collector.inner) is not OrdinaryP2Capture or type(collector.inner.inner) is not OrdinaryCapture
                or collector.inner.inner.selected_socket_ledger is not True):
            return contextlib.nullcontext()
        return _UpPublicationPreparation(self, collector)

    def up_proof_transaction(self, before_execute):
        from notify_ordinary_receivers import ReceiverCollector
        from notify_p2_capture import OrdinaryP2Capture
        from notify_ordinary_capture import OrdinaryCapture
        collector = getattr(before_execute, '__self__', None)
        if (type(collector) is not ReceiverCollector or getattr(before_execute, '__func__', None) is not ReceiverCollector.before_up
                or type(collector.inner) is not OrdinaryP2Capture or type(collector.inner.inner) is not OrdinaryCapture
                or collector.inner.inner.selected_socket_ledger is not True):
            return contextlib.nullcontext()
        return _UpSourceTransaction(self, collector)

    def guard(self):
        verify_target_lock(self.profile, self.lease)
        if actor.target_context(self.profile) is not actor.owner_target(self):raise ValueError('ordinary target context drift')
        if getattr(self,'scale',None) is not None:
            import host_peer as hp
            if read_file(self.wire_pin['path'],hp.WORKLOAD_BYTES)[1]!=self.wire_pin:raise ValueError('ordinary scale ACK drift')
            self.scale_guard.verify('ordinary-owner')
        for pin in getattr(self,'evidence_pins',[]):
            if read_file(pin['path'],8<<20)[1]!=pin:raise ValueError('ordinary input evidence drift')
        if self.vm.profile != self.profile or self.source_guard_hashes() != self.tools: raise ValueError('ordinary profile/source drift')
        if host_identity() != self.host or qemu_epoch(self.profile) != self.qemu: raise ValueError('ordinary host/QEMU epoch drift')
        for key, pin in self.inputs.items():
            if read_file(self.profile[key], 1 << 20)[1] != pin: raise ValueError('ordinary local input drift')
        for name, (_, pin) in self.sources.items():
            if read_file(pin['path'], 65536)[1] != pin: raise ValueError('ordinary fixed source drift')
        if self.audit_pin and audit_input(self.audit_pin['path'], self.audit_pin['sha256'],target_context=actor.owner_target(self))[1] != self.audit_pin:
            raise ValueError('ordinary audit input drift')
        for pin in (self.console_pin, self.backup_pin):
            if pin and read_file(pin['path'], 8 << 20)[1] != pin: raise ValueError('ordinary console/backup receipt drift')
        for pin in getattr(self,'evidence_pins',[]):
            if read_file(pin['path'],8 << 20)[1]!=pin: raise ValueError('ordinary retained failed-trial evidence drift')
        self.vm.ownership()

    def publish_command(self, record):
        transaction = getattr(self, '_up_source_transaction', None)
        if transaction is None or transaction.publication is None: self.vm.save()
        else: transaction.publication.command(self, record)

    def command(self, label, argv, data=b'', *, cap=STATE_CAP, seconds=25, allow_failure=False, expected_nested_returns=0, hard_output=False):
        if type(hard_output) is not bool:
            raise ValueError('ordinary hard output must be an explicit bool')
        if (type(expected_nested_returns) is not int or expected_nested_returns not in (0, 3)
                or expected_nested_returns == 3 and allow_failure is not True):
            raise ValueError('ordinary fixed nested return contract')
        transaction = getattr(self, '_up_source_transaction', None)
        if transaction is not None: transaction.dispatch(self, label, argv, data, cap, seconds, allow_failure, expected_nested_returns)
        up_admission = getattr(self, '_up_admission', None) if label == 'driver-up' else None
        self.guard(); self.counter += 1; label = f'ordinary-{self.counter:03d}-' + label
        remaining = (self.cleanup_deadline if self.cleanup_mode else self.deadline) - time.monotonic()
        if remaining <= 0: raise TimeoutError('ordinary owner deadline')
        if type(data) is not bytes or len(data) > 1 << 20: raise ValueError('ordinary fixed stdin cap')
        record = dict(label=label, inputBytes=len(data), inputSha256=actor.sha256(data))
        self.row['commands'].append(record); self.publish_command(record)
        command = 'umask 077; ulimit -t 20 && ulimit -v 65536 && ulimit -f 32768 && exec ' + ds.timed_command(argv, int(seconds * 1000))
        result = None
        try:
            if up_admission is not None: up_admission.admit_up()
            result = ds.bounded_command(self.vm.ssh + [command], timeout=min(seconds + 3, remaining), stdout_cap=cap,
                stderr_cap=16384, input_bytes=data, record=record, on_record=lambda row: self.publish_command(row), out_dir=self.vm.out, label=label,
                **({'hard_output': True} if hard_output else {}))
        except (Exception, KeyboardInterrupt) as primary:
            if not allow_failure: raise
            # The existing runner retains failed raw output in finally.
            if record.get('state') != 'finished' or record.get('exit') is None: raise
            # Retention includes a cap+1 sentinel on overflow. Preserve the
            # runner's original refusal instead of masking it with read_file.
            for key, maximum in (('stdout', cap), ('stderr', 16384)):
                pin = record.get(key)
                if (type(pin) is not dict or pin.get('truncated') is not False
                        or type(pin.get('path')) is not str
                        or type(pin.get('bytes')) is not int or not 0 <= pin['bytes'] <= maximum
                        or type(record.get(key+'Bytes')) is not int or record[key+'Bytes'] != pin['bytes']): raise
                native = None
                with contextlib.suppress(OSError, TypeError, ValueError):
                    native = pathlib.Path(pin['path']).lstat()
                if native is None or not stat.S_ISREG(native.st_mode) or native.st_size != pin['bytes']: raise
            try:
                result = {key: read_file(record[key]['path'], cap if key == 'stdout' else 16384)[0] for key in ('stdout','stderr')}
            except (OSError, ValueError) as retained_error:
                primary.add_note('retained raw reread failed: '+str(retained_error))
                raise primary
        self.guard()
        returns = record.get('remoteSystemReturns')
        if (type(returns) is not list or len(returns) != expected_nested_returns + 1
                or any(type(rc) is not int or rc < 0 for rc in returns)
                or expected_nested_returns == 3 and returns != [0, 0, 0, 0]
                or expected_nested_returns == 3 and (record.get('state') != 'finished' or record.get('exit') != 0 or record.get('error'))
                or record.get('remoteDescendantsUnknown') is not False or record.get('cleanup',{}).get('stopped') is not True
                or any(record.get(key,{}).get('truncated') is not False for key in ('stdout','stderr'))):
            raise ValueError('ordinary bounded command/child closure incomplete')
        marker = f'bm-decision-command rc={returns[-1]}\n'.encode()
        if not result['stderr'].endswith(marker): raise ValueError('ordinary direct-child return marker missing')
        errors = result['stderr'][:-len(marker)]
        if not allow_failure and (returns[-1] != 0 or errors): raise ValueError('ordinary command failed/stderr')
        return actor.DriverCapture(result['stdout'], errors, returns[-1]) if allow_failure else result['stdout']

    def census(self, label):
        value = census_value(self.command(label, ['/usr/bin/ucode','--','-',self.vm.hostname,UBUSD_SHA256], CENSUS.encode()), self.vm.hostname)
        if self.before is not None and value != self.before: raise ValueError('ordinary boot/broker/config/firmware census drift')
        return value

    def projection(self, label, census=None):
        census = self.census(label + '-census') if census is None else census
        body = self.command(label, ['/usr/bin/ucode','--','-',self.vm.hostname,self.vm.remote], self.sources['notify-ordinary-state.uc'][0])
        state, processes, raw = state_value(body, census, self.audit,target_context=actor.owner_target(self))
        if self.processes is not None and processes != self.processes: raise ValueError('ordinary five-daemon epoch drift')
        if self.raw_baseline is not None and raw['processes'] != self.raw_baseline['processes']:
            raise ValueError('ordinary daemon argv/UID/source epoch drift')
        # Preserve full existing link flags/MTU/master data, excluding only owned carrier line.
        lines = ''.join(line + '\n' for line in raw['planes']['linkDetails'].splitlines()
                        if not re.match(r'^\d+: bm-n1g(?:@[^:]+)?:', line))
        if self.raw_baseline is not None and lines != self.raw_baseline['preservedLinks']:
            raise ValueError('ordinary foreign link details changed')
        raw['preservedLinks'] = lines
        self.last_projection = raw
        return state, processes, raw

    def check(self, label):
        if label.startswith('cleanup') or label.startswith('no-mutation'): self.cleanup_mode = True
        self.guard(); census = self.census(label + '-fence')
        state, processes, raw = self.projection(label + '-publisher', census)
        if self.console_pin is None or self.backup_pin is None: raise ValueError('ordinary fresh console/backup missing')
        return actor.OwnerFence(self.run_id, self.lease_id, census['bootId'], json_hash(self.tools),
            self.sources['notify-ordinary-actor.uc'][1]['sha256'], self.console_pin['sha256'], self.backup_pin['sha256'],
            processes, state.observed_ns, target=actor.owner_target(self).name,
            host=actor.owner_target(self).host,port=actor.owner_target(self).port)

    def state(self, label): return self.projection(label)[0]

    def record(self, report):
        self.actor_report = report; self.row['protocol'] = report; self.vm.save()

    def preflight(self):
        self.before = self.census('preflight-census')
        state, self.processes, self.raw_baseline = self.projection('preflight-state', self.before)
        self.baseline_state = state
        if (state.bridge is not None or actor.BRIDGE in state.links or state.hotplug_running
                or any(name.startswith('network.interface.bmg') for name in state.objects)
                or any(line.startswith(b'network.bmg') for line in state.volatile.body.splitlines())):
            raise ValueError('ordinary fixture/hotplug ownership preflight refused')
        self.console_backup()
        self.census('preflight-closing-census')
        self.row.update(preflightComplete=True, guestBefore=self.before, rawBaseline=self.raw_baseline,
                        console=self.console_pin, configurationBackup=self.backup_pin,
                        hotplugAuditQualified=self.audit is not None, sourceInputsUnchanged=True)
        self.vm.save()

    def console_backup(self):
        """Same mandatory fresh receipts for preflight or proved normal undo."""
        nonce = 'BM_ORDINARY_' + self.run_id
        self.guard()
        self.vm.console("printf '%s\\n' " + shlex.quote(nonce), 'ordinary-console-before', seconds=10, max_bytes=16384)
        console = self.vm.out / 'ordinary-console-before.console'
        body, self.console_pin = read_file(console, 16384)
        if body.count(nonce.encode()) < 1: raise ValueError('ordinary independent console receipt missing')
        backup = self.command('configuration-backup', ['/bin/tar','-C','/','-czf','-','etc/config'], cap=8 << 20)
        checksum = verify_backup(backup, self.before)
        path = self.vm.out / 'ordinary-configuration-backup.tar.gz'
        with path.open('xb') as stream:
            stream.write(backup); stream.flush(); os.fsync(stream.fileno())
        self.backup_pin = read_file(path, 8 << 20)[1]
        if self.backup_pin['sha256'] != checksum: raise ValueError('ordinary local backup verification differs')

    def subscriber_census(self):
        """Read-only exact-owner graph sample; no guest staging or role grant."""
        from notify_subscriber_census import decode_census, LIMITS
        if self.created or self.prepare_attempted or self.collector is not None or self.actor_report is not None:
            raise ValueError('subscriber census requires no-actor preflight')
        if 'subscriberCensus' in self.row: raise ValueError('subscriber census reused')
        row=dict(complete=False,censusComplete=False,censored=True,readOnly=True,applied=False,
            acceptance=False,sourceComplete=False,peerSocketQualified=False,exclusiveWriterQualified=False,
            continuousGraphQualified=False,globalNotifyAccepted=False,globalBacklog=None,deliveryDrop=None,
            errors=[],rawPins={},limits=dict(LIMITS),physicalCommandSeconds=5)
        self.row['subscriberCensus']=row
        primary=None; first=None; capture=None; begin=len(self.row['commands'])
        try:
            self.vm.save()
            first=self.check('subscriber-before');row['beforeFence']=first.key()
            pid,start,exe=self.processes['ubusd'].key()
            broker=self.before['ubusd']; raw=self.raw_baseline['processes']['ubusd']
            if (pid,start,exe)!=(broker['pid'],broker['startTicks'],broker['binary']['sha256']) or (
                    pid,start,exe)!=(raw['pid'],raw['startTicks'],raw['exeSha256']):
                raise ValueError('subscriber current owner broker epoch differs')
            expected=dict(pid=pid,bootId=self.before['bootId'],startTicks=start,exeSha256=exe)
            row['expected']=expected
            body,pin=read_file(pathlib.Path(__file__).with_name('notify-subscriber-census.uc'),65536)
            self.evidence_pins=[*getattr(self,'evidence_pins',[]),pin]
            row['reader']=pin; self.guard(); self.vm.save()
            begin=len(self.row['commands'])
            try:
                capture=self.command('subscriber-census',['/usr/bin/ucode','--','-',str(pid)],body,
                    cap=LIMITS['bytes'],seconds=5,allow_failure=True)
            finally:
                records=self.row['commands'][begin:]
                row['commands']=records
                # Keep every available bounded failed prefix too. Its original
                # record carries truncation/exit/closure, so it cannot qualify.
                for index,record in enumerate(records):
                    for name,cap in [('stdout',LIMITS['bytes']+1),('stderr',16385)]:
                        if type(record.get(name)) is dict and record[name].get('path'):
                            try:
                                unused,raw_pin=read_file(record[name]['path'],cap)
                                row['rawPins'][str(index)+'-'+name]=raw_pin
                            except (Exception,KeyboardInterrupt) as error:
                                row['errors'].append('raw retention '+name+': '+str(error))
                self.vm.save()
            if len(records)!=1 or not isinstance(capture,actor.DriverCapture):
                raise ValueError('subscriber exact command capture unread')
            if row['errors']:
                raise ValueError('subscriber raw retention refused: '+'; '.join(row['errors']))
            record=records[0]
            stdout,stdout_pin=read_file(record['stdout']['path'],LIMITS['bytes'])
            stderr,stderr_pin=read_file(record['stderr']['path'],16384)
            marker=f'bm-decision-command rc={capture.exit_code}\n'.encode()
            if (type(capture.exit_code) is not int or capture.exit_code<0 or
                    record.get('state')!='finished' or type(record.get('exit')) is not int or record['exit']!=capture.exit_code or
                    stdout!=capture.stdout or stderr!=capture.stderr+marker or
                    record.get('remoteSystemReturns')!=[capture.exit_code] or
                    record.get('remoteDescendantsUnknown') is not False or
                    record.get('cleanup',{}).get('stopped') is not True or
                    any(record[name].get('truncated') is not False or
                        record[name].get('sha256')!=value['sha256'] or
                        record[name].get('bytes')!=value['bytes']
                        for name,value in [('stdout',stdout_pin),('stderr',stderr_pin)])):
                raise ValueError('subscriber physical raw/marker/closure differs')
            proof=decode_census(stdout,expected=expected,returncode=capture.exit_code,stderr=capture.stderr)
            row['decoded']=proof
            if proof['censusComplete'] is not True or proof['censored'] is not False:
                raise ValueError('subscriber paired reader refused: '+str(proof.get('error')))
            if proof['rawSha256']!=stdout_pin['sha256'] or proof['rawBytes']!=stdout_pin['bytes']:
                raise ValueError('subscriber decoded raw pin differs')
        except (Exception,KeyboardInterrupt) as error:
            primary=error;row['errors'].append(type(error).__name__+': '+str(error))
        finally:
            try:
                last=self.check('subscriber-after');row['afterFence']=last.key()
                if first is None or first.key()!=last.key():raise ValueError('subscriber before/after five-epoch fence differs')
                row['bookendsComplete']=True
            except (Exception,KeyboardInterrupt) as error:
                row['errors'].append('closing '+type(error).__name__+': '+str(error))
                if primary is None:primary=error
            row.update(complete=primary is None,censusComplete=primary is None,censored=primary is not None)
            try:self.guard();self.vm.save()
            except (Exception,KeyboardInterrupt) as error:
                row.update(complete=False,censusComplete=False,censored=True,publicationError=str(error));self.row['complete']=False
                try:self.vm.save()
                except (Exception,KeyboardInterrupt) as secondary:error.add_note('subscriber failed-publication retry: '+str(secondary))
                if primary is None:primary=error
            if primary is not None:raise primary
        return row

    def netifd_context(self, inputs, *, join=False):
        """Standalone readonly projection; no SourceCapture instance or staging."""
        import notify_netifd_context as context
        import notify_source_capture as source
        import notify_subscriber_census as subscriber
        from notify_ordinary_capture import discover
        if self.created or self.prepare_attempted or self.collector is not None or self.actor_report is not None:
            raise ValueError('netifd context requires no-actor preflight')
        if type(join) is not bool:raise ValueError('netifd context join boolean required')
        if 'netifdContext' in self.row:raise ValueError('netifd context reused')
        row=dict(complete=False,collectionComplete=False,contextComplete=False,censored=True,readOnly=True,
            applied=False,acceptance=False,sourceComplete=False,peerSocketQualified=False,
            exclusiveWriterQualified=False,continuousGraphQualified=False,globalNotifyAccepted=False,
            sampledProtocolIdentityQualified=False,deliveryDrop=None,globalBacklog=None,notifyToReceiveMs=None,
            notifyToApplyMs=None,limits=dict(context.LIMITS),physicalCommandSeconds=2,errors=[],rawPins={})
        actor.stamp_target(row,self)
        self.row['netifdContext']=row
        primary=None;first=None;capture=None;graph_stdout=None;begin=len(self.row['commands'])
        try:
            self.vm.save()
            pair=context_inputs(*inputs)
            body,reader=read_file(pathlib.Path(__file__).with_name('notify-netifd-context.uc'),65536)
            unused,decoder=read_file(context.__file__,1<<20)
            pins=[pair[0][1],pair[1][1],reader,decoder]
            self.evidence_pins=[*getattr(self,'evidence_pins',[]),*pins]
            row.update(inputs=[pair[0][1],pair[1][1]],reader=reader,decoder=decoder,
                sourceCensusSha256=actor.sha256(source.CENSUS.encode()))
            first=self.check('netifd-context-before');row['beforeFence']=first.key()
            graph=None
            if join:
                row['graphJoinRequested']=True
                graph_row=self.subscriber_census()
                if (type(graph_row) is not dict or graph_row is not self.row.get('subscriberCensus')
                        or graph_row.get('complete') is not True or graph_row.get('censusComplete') is not True
                        or graph_row.get('censored') is not False or graph_row.get('bookendsComplete') is not True
                        or graph_row.get('beforeFence')!=first.key() or graph_row.get('afterFence')!=first.key()):
                    raise ValueError('netifd context fresh graph closure/five-epoch fence differs')
                graph=graph_row.get('decoded')
                broker_pid,broker_start,broker_exe=self.processes['ubusd'].key()
                expected_broker=dict(pid=broker_pid,bootId=self.before['bootId'],startTicks=broker_start,exeSha256=broker_exe)
                if (type(graph) is not dict or graph.get('censusComplete') is not True or graph.get('censored') is not False
                        or type(graph.get('identity')) is not dict
                        or {key:graph['identity'].get(key) for key in expected_broker}!=expected_broker
                        or graph_row.get('expected')!=expected_broker):
                    raise ValueError('netifd context fresh graph broker epoch differs')
                records=graph_row.get('commands')
                if type(records) is not list or len(records)!=1:raise ValueError('netifd context graph command unread')
                graph_stdout=records[0]['stdout']['path']
                graph_raw,graph_pin=read_file(graph_stdout,subscriber.LIMITS['bytes'])
                if (graph_pin!=graph_row.get('rawPins',{}).get('0-stdout')
                        or graph_pin['sha256']!=graph.get('rawSha256') or graph_pin['bytes']!=graph.get('rawBytes')):
                    raise ValueError('netifd context graph raw pin differs')
                unused,graph_decoder=read_file(pathlib.Path(__file__).with_name('notify_subscriber_census.py'),1<<20)
                self.evidence_pins=[*getattr(self,'evidence_pins',[]),graph_decoder,*graph_row['rawPins'].values()]
                row['graphBinding']=dict(raw=graph_pin,decoder=graph_decoder,reader=graph_row['reader'],
                    identity=expected_broker,started=graph['started'],finished=graph['finished'],
                    atomicSnapshot=False,continuousGraphQualified=False,abaExcluded=False)
            discovery,endpoint=discover(self)
            row.update(discovery=discovery,endpoint=endpoint)
            epoch=source.owner_source_epoch(self)
            if epoch[3]!=context.NETIFD_SHA256 or endpoint['libubus_path']!=context.LIB_PATH:
                raise ValueError('netifd context exact installed source/library required')
            argv=['/usr/bin/ucode','--','-',self.vm.hostname,str(endpoint['pid']),str(endpoint['fd']),
                endpoint['libubus_path'],source.LIBUBUS_SHA256,'0']
            def census(label):
                value=source.census_value(self.command(label,argv,source.CENSUS.encode(),cap=524288,seconds=25),
                    pid=endpoint['pid'],fd=endpoint['fd'],libubus_path=endpoint['libubus_path'],tracer_pid=0,target_context=actor.owner_target(self))
                if ((value['bootId'],value['pid'],value['startTicks'],value['exe']['sha256'])!=epoch
                        or value['socketInode']!=endpoint['socketInode']):
                    raise ValueError('netifd context discovery/census epoch or socket drift')
                return value
            before=census('netifd-context-source-before');row['beforeSource']=before
            if join and not context.mono(graph['started'])<=context.mono(graph['finished'])<=context.mono(before['mono']):
                raise ValueError('netifd context graph/source clock order differs')
            expected=dict(schema=1,runId=self.run_id,checkpoint='ready',hostname=self.vm.hostname,
                bootId=before['bootId'],pid=before['pid'],startTicks=before['startTicks'],fd=before['fd'],
                socketInode=before['socketInode'],argvSha256=before['argvSha256'],tracerPid=0,libPath=context.LIB_PATH)
            request=context.encode_request(expected)
            if len(request)>1024:raise ValueError('canonical netifd request argument cap')
            row.update(expected=expected,requestBytes=len(request),requestSha256=actor.sha256(request))
            self.guard();self.vm.save();command_start=len(self.row['commands'])
            try:
                capture=self.command('netifd-context',['/usr/bin/ucode','--','-',request.decode('ascii')],body,
                    cap=context.LIMITS['bytes'],seconds=2,allow_failure=True)
            finally:
                records=self.row['commands'][command_start:];row['readerCommands']=records
                self.vm.save()
            if len(records)!=1 or not isinstance(capture,actor.DriverCapture):
                raise ValueError('netifd context exact command capture unread')
            record=records[0]
            stdout,stdout_pin=read_file(record['stdout']['path'],context.LIMITS['bytes'])
            stderr,stderr_pin=read_file(record['stderr']['path'],16384)
            marker=f'bm-decision-command rc={capture.exit_code}\n'.encode()
            if (type(capture.exit_code) is not int or capture.exit_code<0 or record.get('state')!='finished'
                    or type(record.get('exit')) is not int or record['exit']!=0 or stdout!=capture.stdout
                    or stderr!=capture.stderr+marker or record.get('remoteSystemReturns')!=[capture.exit_code]
                    or record.get('remoteDescendantsUnknown') is not False or record.get('cleanup',{}).get('stopped') is not True
                    or any(record[name].get('truncated') is not False or record[name].get('sha256')!=pin['sha256']
                        or record[name].get('bytes')!=pin['bytes'] for name,pin in [('stdout',stdout_pin),('stderr',stderr_pin)])):
                raise ValueError('netifd context raw/marker/child closure differs')
            proof=context.decode_context(stdout,expected=expected,executable=pair[0][0],library=pair[1][0],
                returncode=capture.exit_code,stderr=capture.stderr,**({'graph':graph} if join else {}))
            row['decoded']=proof
            if proof['contextComplete'] is not True or proof['censored'] is not False:
                raise ValueError('netifd context reader refused: '+str(proof.get('error')))
            if proof['rawSha256']!=stdout_pin['sha256'] or proof['rawBytes']!=stdout_pin['bytes']:
                raise ValueError('netifd context decoded raw pin differs')
            after=census('netifd-context-source-after');row['afterSource']=after
            if join:
                if (proof.get('brokerGraphMatched') is not True or proof.get('sampledProtocolIdentityQualified') is not True
                        or not context.mono(before['mono'])<=context.mono(proof['started'])<=context.mono(proof['finished'])<=context.mono(after['mono'])):
                    raise ValueError('netifd context sampled graph join or clock order differs')
                row['graphBinding']['gapBeforeProjectionNs']=context.mono(proof['started'])-context.mono(graph['finished'])
                row['graphBinding']['projectionFinished']=proof['finished']
            if source.stable_identity(before)!=source.stable_identity(after):
                raise ValueError('netifd context source census drift')
        except (Exception,KeyboardInterrupt) as error:
            primary=error;row['errors'].append(type(error).__name__+': '+str(error))
        finally:
            try:
                last=self.check('netifd-context-after');row['afterFence']=last.key()
                if first is None or first.key()!=last.key():raise ValueError('netifd context five-epoch fence differs')
                row['bookendsComplete']=True
            except (Exception,KeyboardInterrupt) as error:
                row['errors'].append('closing '+type(error).__name__+': '+str(error))
                if primary is None:primary=error
            row['commands']=self.row['commands'][begin:]
            for index,record in enumerate(row['commands']):
                for name in ('stdout','stderr'):
                    if type(record.get(name)) is dict and record[name].get('path'):
                        cap=(subscriber.LIMITS['bytes']+1 if record[name]['path']==graph_stdout else (2<<20)+1) if name=='stdout' else 16385
                        try:row['rawPins'][str(index)+'-'+name]=read_file(record[name]['path'],cap)[1]
                        except (Exception,KeyboardInterrupt) as error:
                            row['errors'].append('raw retention '+name+': '+str(error))
                            if primary is None:primary=error
            row.update(complete=primary is None,collectionComplete=primary is None,contextComplete=primary is None,censored=primary is not None,
                sampledProtocolIdentityQualified=primary is None and join and row.get('decoded',{}).get('sampledProtocolIdentityQualified') is True)
            if primary is not None and join:demote_context_join(self.row)
            try:self.guard();self.vm.save()
            except (Exception,KeyboardInterrupt) as error:
                row.update(complete=False,collectionComplete=False,contextComplete=False,censored=True,publicationError=str(error));self.row['complete']=False
                if join:demote_context_join(self.row)
                try:self.vm.save()
                except (Exception,KeyboardInterrupt) as secondary:error.add_note('context failed-publication retry: '+str(secondary))
                if primary is None:primary=error
            if primary is not None:raise primary
        return row

    def metadata(self, label):
        modes={row['name']:row['identity']['mode'] for row in self.staged['files']} if self.staged else {}
        code = r'''import * as fs from 'fs';let dir=ARGV[0],modes=json(ARGV[1]),d=fs.lstat(dir),names=fs.lsdir(dir);
if(!d||d.type!='directory'||d.uid!==0||d.mode!==448||type(names)!='array'||length(names)>6)die('ordinary owner directory');
function stamp(s){return {dev:s.dev,inode:s.inode,uid:s.uid,gid:s.gid,mode:s.mode};}
let files=[];for(let name in sort(names)){if(!(name in ['actor.uc','actor.ucb','observer.uc','observer.ucb','restore.uc','restore.ucb']))die('ordinary foreign helper');let p=dir+'/'+name,s=fs.lstat(p),wanted=(name in modes)?modes[name]:384;if(!s||s.type!='file'||s.uid!==0||s.nlink!==1||s.mode!==wanted||s.size>131072)die('ordinary helper metadata');let f=fs.popen('/usr/bin/sha256sum '+p,'r'),line=f?f.read(512):null,extra=f?f.read(1):null,rc=f?f.close():-1;if(extra||rc!==0||!line)die('ordinary helper hash');push(files,{name:name,identity:stamp(s),bytes:s.size,sha256:substr(line,0,64)});}printf('%J\n',{directory:stamp(d),files:files});'''
        value = decode(self.command(label, ['/usr/bin/ucode','--','-',self.vm.remote,json.dumps(modes,separators=(',',':'))], code.encode(), cap=16384))
        if type(value) is not dict or set(value) != {'directory','files'}: raise ValueError('ordinary helper metadata malformed')
        if self.directory is not None and value['directory'] != self.directory: raise ValueError('ordinary owner directory drift')
        for row in value['files']:
            actor.digest(row['sha256'])
        return value

    def stage(self):
        if self.audit is None: raise ValueError('ordinary reviewed exact-body hotplug audit required before staging/mutation')
        self.prepare_attempted = True
        self.command('prepare', ['/bin/sh','-c','set -eu; umask 077; mkdir ' + self.vm.remote])
        self.created = True; empty = self.metadata('empty-owner')
        if empty['files']: raise ValueError('ordinary owner directory was not empty')
        self.directory = empty['directory']
        self.staged = empty
        for name, source in (('actor','notify-ordinary-actor.uc'), ('observer','notify-observer.uc'), ('restore','notify-ordinary-restore.uc')):
            self.command('stage-' + name, ['/bin/sh','-c','set -eu; umask 077; test ! -e ' + self.vm.remote + '/' + name + '.uc; cat > ' + self.vm.remote + '/' + name + '.uc'], self.sources[source][0])
            meta = self.metadata('staged-' + name)
            self.staged = meta
            if next(row['sha256'] for row in meta['files'] if row['name'] == name + '.uc') != self.sources[source][1]['sha256']:
                raise ValueError('ordinary staged exact source differs')
            self.compile_helper(name)
        self.staged = self.metadata('all-staged'); self.row['stagedIdentity'] = self.staged; self.vm.save()
        actor.parse_driver_phase(self.run_driver('resources', timeout_seconds=10), 'resources', self.processes)

    def compile_helper(self, name):
        if name not in ('actor','observer','restore'): raise ValueError('ordinary compile helper name')
        self.check('compile-' + name + '-before')
        before=self.metadata('compile-' + name + '-source')
        if before != self.staged: raise ValueError('ordinary precompile staged identity drift')
        source=next(row for row in before['files'] if row['name']==name+'.uc')
        if any(row['name']==name+'.ucb' for row in before['files']): raise ValueError('ordinary compiled output preexists')
        expected=dict(directory=self.directory,source={key:source[key] for key in ('identity','bytes','sha256')})
        journal=dict(name=name,expected=expected,outputName=name+'.ucb',attempted=True,creationProved=False,normalized=False)
        self.row['compileJournal'].append(journal);self.vm.save()
        # The exact guest wrapper brackets absence/native return/current pin and
        # emits a successful-creation receipt even if later chmod fails.
        raw=self.command('compile-'+name,['/usr/bin/ucode','--','-',self.vm.remote,name,json.dumps(expected,separators=(',',':'))],
                         COMPILE.encode(),cap=48128,seconds=12,allow_failure=True)
        journal.update(stdoutSha256=actor.sha256(raw.stdout),stderrSha256=actor.sha256(raw.stderr),exit=raw.exit_code)
        rows=[decode(line) for line in raw.stdout.splitlines()]
        intent=dict(kind='compile-intent',name=name,directory=self.directory,source=expected['source'],outputAbsent=True)
        if not rows or rows[0] != intent: raise ValueError('ordinary native compile initial absence/source receipt unread')
        if len(rows) not in (2,3): raise ValueError('ordinary native successful compile creation receipt unread; partial retained')
        created=rows[1]
        if (type(created) is not dict or set(created)!={'kind','name','directory','source','compilerReturn','output'}
                or created['kind']!='compile-output' or created['name']!=name or created['directory']!=self.directory
                or created['source']!=expected['source'] or type(created['compilerReturn']) is not int or created['compilerReturn']!=0):
            raise ValueError('ordinary successful native creation receipt differs')
        output=created['output']; identity=output.get('identity') if type(output) is dict else None
        if (type(output) is not dict or set(output)!={'identity','bytes','sha256'} or type(identity) is not dict
                or set(identity)!={'dev','inode','uid','gid','mode'} or identity.get('uid')!=0
                or type(identity.get('mode')) is not int or identity['mode'] not in (0o600,0o644,0o700)
                or type(identity.get('inode')) is not int or identity['inode']<1
                or type(output.get('bytes')) is not int or not 0<output['bytes']<=131072):
            raise ValueError('ordinary successful compiler output identity unread')
        actor.digest(output['sha256'])
        self.check('compile-'+name+'-creation-fence')
        # Adopt only this exact new output, backed by the successful compiler
        # and absence receipt. Unknown or failed output is never path-adopted.
        self.staged=dict(directory=self.directory,files=sorted([*before['files'],dict(name=name+'.ucb',**output)],key=lambda row:row['name']))
        journal.update(creationProved=True,creationReceipt=created);self.vm.save()
        if len(rows)!=3 or raw.exit_code!=0 or raw.stderr:
            raise ValueError('ordinary native compile/mode normalization incomplete; known partial may be normally undone')
        completed=rows[2]; final=completed.get('output') if type(completed) is dict else None
        wanted={**output, 'identity':{**identity,'mode':0o600}}
        if completed != dict(kind='compile-complete',name=name,output=wanted):
            raise ValueError('ordinary compile normalization receipt differs')
        self.staged=dict(directory=self.directory,files=sorted([*before['files'],dict(name=name+'.ucb',**final)],key=lambda row:row['name']))
        journal['normalized']=True; journal['completedReceipt']=completed; self.vm.save()
        if self.metadata('compiled-'+name) != self.staged: raise ValueError('ordinary normalized compiler output changed')

    def inspect_kit(self, path):
        """Fixed read-only facts for a retained kit; never adopt old creation."""
        if not isinstance(path,str) or re.fullmatch(r'/tmp/bm-rig-transition-[0-9]+',path) is None:
            raise ValueError('ordinary inspection requires exact owned-kit path shape')
        self.check('inspect-kit-before')
        raw=self.command('inspect-retained-kit',['/usr/bin/ucode','--','-',path],self.sources['notify-ordinary-kit-inspect.uc'][0],cap=16384)
        value=decode(raw)
        if (type(value) is not dict or value.get('schema')!=1 or value.get('path')!=path
                or value.get('hostname')!=actor.owner_target(self).name or value.get('bootId')!=self.before['bootId']
                or value.get('adoptionsAllowed') is not False):
            raise ValueError('ordinary retained-kit read-only receipt differs')
        self.row['retainedKitInspection']=value; self.vm.save(); self.check('inspect-kit-after')
        return value

    def run_driver(self, phase, *, timeout_seconds):
        actor.phase_plan(phase)
        if self.metadata('driver-source-before') != self.staged: raise ValueError('ordinary staged actor changed')
        pids = {name: proc.pid for name, proc in self.processes.items()}
        result = self.command('driver-' + phase, ['/usr/bin/env','BM_NOTIFY_ACTOR_PHASE=' + phase,
            'BM_NOTIFY_ACTOR_PIDS=' + json.dumps(pids, separators=(',', ':')), '/usr/bin/ucode', self.vm.remote + '/actor.uc'],
            cap=actor.driver_phase_bytes(phase), seconds=timeout_seconds, allow_failure=True)
        if self.metadata('driver-source-after') != self.staged: raise ValueError('ordinary staged actor changed')
        return result

    def create_bridge(self):
        self.row['applied'] = True; self.vm.save()
        code = r'''import * as fs from 'fs';let p='/sys/devices/virtual/net/bm-n1g';if(fs.lstat('/sys/class/net/bm-n1g'))die('ordinary bridge preexists');
if(system(['/sbin/ip','link','add','name','bm-n1g','type','bridge'],2000)!==0)die('ordinary bridge creation');
let i=trim(fs.readfile(p+'/ifindex',32)||'');if(!match(i,/^[1-9][0-9]*$/)||fs.readlink('/sys/class/net/bm-n1g')!='../../devices/virtual/net/bm-n1g')die('ordinary new bridge identity');
// Only this newly owned bridge: prevent automatic IPv6 link-local addresses.
let ipv6='/proc/sys/net/ipv6/conf/bm-n1g/disable_ipv6',s=fs.lstat(ipv6);if(s&&(!fs.writefile(ipv6,'1\n')||trim(fs.readfile(ipv6,8)||'')!='1'))die('ordinary owned IPv6 setting');
if(trim(fs.readfile(p+'/ifindex',32)||'')!=i||system(['/sbin/ip','link','set','dev','bm-n1g','up'],2000)!==0)die('ordinary bridge up');printf('%J\n',{ifindex:int(i)});'''
        value = decode(self.command('bridge-create', ['/usr/bin/ucode','--','-'], code.encode(), cap=4096, seconds=10))
        if type(value) is not dict or set(value) != {'ifindex'}: raise ValueError('ordinary bridge creation receipt unread')
        actor.integer(value['ifindex'], 1)
        return actor.BridgeOwnership(self.run_id, value['ifindex'])

    def wait_absent(self, *, timeout_seconds):
        end = min(self.cleanup_deadline, time.monotonic() + timeout_seconds)
        while time.monotonic() < end:
            self.check('cleanup-wait-publisher'); state = self.state('cleanup-wait-state')
            if not any(name.startswith('network.interface.bmg') for name in state.objects): return state
            time.sleep(.1)
        raise TimeoutError('ordinary fixture removal absence deadline')

    def drain_hotplug(self, expected):
        end = min(self.cleanup_deadline, time.monotonic() + 30); stable = None
        keys = tuple(row.key() for row in expected)
        while time.monotonic() < end:
            self.check('cleanup-drain-publisher'); state = self.state('cleanup-drain-state')
            if not state.hotplug_running and tuple(row.key() for row in state.children) == keys:
                if stable is None: stable = time.monotonic()
                if time.monotonic() - stable >= 5: return actor.DrainProof(state.children, time.monotonic() - stable)
            else: stable = None
            time.sleep(.25)
        raise TimeoutError('ordinary existing hotplug drain deadline')

    def delete_bridge(self, ownership, expected):
        if ownership.run_id != self.run_id or ownership.ifindex != expected.ifindex: raise ValueError('ordinary bridge ownership differs')
        self.check('cleanup-before-bridge-delete'); state = self.state('cleanup-before-bridge-delete-state')
        if state.bridge != expected or any(name.startswith('network.interface.bmg') for name in state.objects) or state.hotplug_running:
            raise ValueError('ordinary bridge delete state changed')
        code = r'''import * as fs from 'fs';import {connect} from 'ubus';let b=connect(null,5);if(!b)die('ordinary publisher');let p=b.call('network.interface.loopback','status',{}),error=b.error(true);if(error!=null&&error!==0)die('ordinary publisher error');if(p?.up!==true||p?.l3_device!='lo')die('ordinary publisher unavailable');
let f=fs.popen("ubus -t 5 list 'network.interface.*'",'r'),v=f?f.read(32769):null,e=f?f.read(1):null,rc=f?f.close():-1;
if(e||rc!==0||type(v)!='string'||!length(v)||length(v)>32768||substr(v,-1)!='\n')die('ordinary interface list unread');
let lines=split(v,'\n');pop(lines);let seen={},loopback=0;
for(let line in lines){if(!match(line,/^network\.interface\.[A-Za-z0-9_.:-]+$/)||seen[line]||match(line,/^network\.interface\.bmg/))die('ordinary interface list/fixture differs');seen[line]=true;if(line=='network.interface.loopback')loopback++;}
if(loopback!==1)die('ordinary loopback registry absent');
let root='/sys/devices/virtual/net/bm-n1g',i=trim(fs.readfile(root+'/ifindex',32)||''),ports=fs.lsdir(root+'/brif');if(i!=ARGV[0]||fs.readlink('/sys/class/net/bm-n1g')!='../../devices/virtual/net/bm-n1g'||!fs.lstat(root+'/bridge')||type(ports)!='array'||length(ports)||fs.readlink(root+'/master'))die('ordinary bridge delete CAS');
if(system(['/sbin/ip','link','delete','dev','bm-n1g'],2000)!==0||fs.lstat('/sys/class/net/bm-n1g'))die('ordinary bridge delete failed');print('removed\n');'''
        if self.command('bridge-delete', ['/usr/bin/ucode','--','-',str(ownership.ifindex)], code.encode(), cap=4096, seconds=10) != b'removed\n':
            raise ValueError('ordinary bridge deletion receipt missing')

    def restore_volatile(self, original, expected):
        actor.owned_volatile_delta(original, expected)
        self.check('cleanup-before-volatile-CAS'); current = self.state('cleanup-before-volatile-CAS-state')
        if current.volatile != expected or current.bridge is not None or current.hotplug_running or current.fixtures:
            raise ValueError('ordinary volatile CAS state changed')
        body = dict(original=dict(exists=original.exists,body=original.body.decode(),mode=original.mode,uid=original.uid,gid=original.gid),
                    expected=dict(exists=expected.exists,body=expected.body.decode(),mode=expected.mode,uid=expected.uid,gid=expected.gid),
                    expectedIdentity=self.last_projection['volatile']['identity'])
        if self.metadata('restore-source-before') != self.staged: raise ValueError('ordinary staged restore source changed')
        # Fixed compiled-ahead helper; original/current data only enters bounded stdin.
        if self.command('volatile-restore', ['/usr/bin/ucode',self.vm.remote + '/restore.uc'],
                        json.dumps(body,separators=(',', ':'),ensure_ascii=False).encode(), cap=4096, seconds=10) != b'restored\n':
            raise ValueError('ordinary volatile restoration receipt missing')

    def close(self):
        self.cleanup_mode = True; failures = []
        if self.collector is not None:
            try: self.collector.close()
            except (Exception, KeyboardInterrupt) as error: failures.append(type(error).__name__ + ': ' + str(error))
        safe = self.actor_report is None or self.actor_report.get('restored') is True
        if self.prepare_attempted and not self.created: failures.append('ordinary directory creation receipt unread')
        if self.created and not safe: failures.append('ordinary fixture undo incomplete; owned helper kit retained')
        if self.created and safe and not failures:
            try:
                current = self.metadata('kit-closing')
                if self.staged is None or current != self.staged: raise ValueError('ordinary partial/changed kit retained')
                code = r'''import * as fs from 'fs';let dir=ARGV[0],expected=EXPECTED_KIT,d=fs.lstat(dir),names=sort(fs.lsdir(dir)||[]);
function stamp(s){return {dev:s.dev,inode:s.inode,uid:s.uid,gid:s.gid,mode:s.mode};}
if(!d||d.type!='directory'||sprintf('%J',stamp(d))!=sprintf('%J',expected.directory)||sprintf('%J',names)!=sprintf('%J',map(expected.files,x=>x.name)))die('ordinary cleanup ownership');
for(let row in expected.files){let p=dir+'/'+row.name,s=fs.lstat(p);if(!s||s.type!='file'||s.nlink!==1||s.size!==row.bytes||sprintf('%J',stamp(s))!=sprintf('%J',row.identity))die('ordinary cleanup file changed');let f=fs.popen('/usr/bin/sha256sum '+p,'r'),line=f?f.read(512):null,e=f?f.read(1):null,rc=f?f.close():-1;if(e||rc!==0||substr(line||'',0,64)!=row.sha256)die('ordinary cleanup hash changed');}
for(let row in expected.files)if(!fs.unlink(dir+'/'+row.name))die('ordinary cleanup unlink failed');if(!fs.rmdir(dir)||fs.lstat(dir))die('ordinary cleanup directory failed');print('closed\n');'''
                code = code.replace('EXPECTED_KIT',json.dumps(self.staged,separators=(',', ':'),ensure_ascii=True))
                if self.command('kit-remove', ['/usr/bin/ucode','--','-',self.vm.remote], code.encode(), cap=4096) != b'closed\n':
                    raise ValueError('ordinary kit cleanup receipt unread')
                self.created = False
            except (Exception, KeyboardInterrupt) as error: failures.append(type(error).__name__ + ': ' + str(error))
        try:
            census = self.census('owner-closing')
            if self.raw_baseline is not None:
                final, unused, raw = self.projection('owner-closing-state', census)
                before = self.baseline_state
                for key in ('hashes','objects','links','bridge','fixtures','volatile','children','hotplug_running'):
                    if getattr(final,key) != getattr(before,key): raise ValueError('ordinary closing baseline differs: ' + key)
                if raw['hotplug'] != self.raw_baseline['hotplug']: raise ValueError('ordinary closing hotplug metadata differs')
            self.guard()
            self.row['sourceInputsUnchanged'] = True
        except (Exception, KeyboardInterrupt) as error: failures.append(type(error).__name__ + ': ' + str(error))
        self.row['cleanup'] = dict(complete=not failures, errors=failures, temporaryDirectory=self.vm.remote,
                                   temporaryState='retained-or-unread' if failures else 'closed')
        probe=self.row.get('sourceSignalProbe')
        probe_complete=probe is None or (probe.get('complete') is True and probe.get('collectionComplete') is True
                                        and probe.get('trampolineQualified') is True)
        timeout_probe=self.row.get('sourceTimeoutProbe')
        probe_complete=probe_complete and (timeout_probe is None or (timeout_probe.get('complete') is True
            and timeout_probe.get('collectionComplete') is True and timeout_probe.get('launcherQualified') is True))
        self.row['complete'] = bool(self.row['preflightComplete'] and not failures and not self.row.get('error')
                                    and probe_complete and (self.actor_report is None or self.actor_report.get('complete') is True))
        self.row['restored'] = bool(not failures and (self.actor_report is None or self.actor_report.get('restored') is True))
        self.vm.save()
        if failures: raise ValueError('ordinary closing incomplete: ' + '; '.join(failures))


class OrdinaryCollector:
    """Existing diagnostic subscriber source/analyzer, with explicit upgrade target."""
    def __init__(self, owner):
        self.owner = owner; self.child = None; self.began = None; self.finished = False; self.row = dict(complete=False)
        self.run = uuid.uuid4().hex; self.stdout = owner.vm.out / 'ordinary-observer.stdout'; self.stderr = owner.vm.out / 'ordinary-observer.stderr'
        owner.row['collector'] = self.row

    def arm(self):
        owner = self.owner; owner.guard()
        if self.child is not None: raise ValueError('ordinary collector reused')
        sha = owner.sources['notify-observer.uc'][1]['sha256']
        argv = ['/usr/bin/env','BM_NOTIFY_RUN=' + self.run,'BM_NOTIFY_SHA=' + sha,'BM_NOTIFY_SECONDS=10',
                'BM_NOTIFY_TARGET='+actor.owner_target(owner).name,*(['BM_NOTIFY_ORDINARY_SCALE=1'] if actor.owner_target(owner) is actor.SCALE_TARGET else []),'/usr/bin/ucode',owner.vm.remote + '/observer.uc']
        command = 'ulimit -t 20 && ulimit -v 65536 && exec ' + ds.timed_command(argv, 15000)
        self.began = time.monotonic()
        with self.stdout.open('xb') as out, self.stderr.open('xb') as err:
            self.child = subprocess.Popen([sys.executable,'-B','-c',LIMITED_EXEC,str(MAX_BYTES),*owner.vm.ssh,command],
                stdin=subprocess.DEVNULL,stdout=out,stderr=err,start_new_session=True)
        self.row.update(childPid=self.child.pid, argv=argv); owner.vm.save()
        end = self.began + 2
        while time.monotonic() < end:
            with self.stdout.open('rb') as stream: prefix = stream.readline(MAX_RECORD + 1)
            if prefix.endswith(b'\n'):
                header = observer_header(prefix,self.run,sha,owner.before['bootId'],target_context=actor.owner_target(owner))
                self.header = header; self.row['startup'] = header; owner.guard(); owner.vm.save(); return
            if self.child.poll() is not None: break
            time.sleep(.01)
        raise TimeoutError('ordinary subscriber failed to arm within2s; no up permitted')

    def before_up(self):
        self.owner.guard()
        if (self.child is None or self.child.poll() is not None or not hasattr(self,'header')
                or time.monotonic() >= self.began + 10):
            raise ValueError('ordinary actual subscriber no longer recording before up')

    def finish(self):
        if self.finished:
            if self.row.get('complete') is not True: raise ValueError('ordinary collector previously failed')
            return self.row
        self.finished = True; primary = None
        try:
            if self.child is None: raise ValueError('ordinary collector never started')
            self.child.wait(timeout=max(.01, self.began + 15 - time.monotonic()))
            raw, pin = read_file(self.stdout, MAX_BYTES); errors, epin = read_file(self.stderr,16384)
            self.row.update(stdout=pin, stderr=epin)
            if self.child.returncode != 0 or errors != b'bm-decision-command rc=0\n':
                raise ValueError('ordinary subscriber direct child failed/stderr')
            proof = analyze_notify(raw,self.run,self.owner.sources['notify-observer.uc'][1]['sha256'],self.owner.before['bootId'])
            rows = [decode(line) for line in raw.splitlines()]
            if rows[0].get('target') != actor.owner_target(self.owner).name: raise ValueError('ordinary subscriber target receipt differs')
            counts = {name:0 for name in actor.NAMES}
            for row in rows[1:-1]:
                payload = row.get('payload',{}); data = payload.get('data')
                if (row.get('kind') == 'observer-receive' and payload.get('type') == 'interface.update'
                        and type(data) is dict and data.get('interface') in counts and data.get('up') is True):
                    counts[data['interface']] += 1
            if any(count == 0 for count in counts.values()): raise ValueError('ordinary fixture up cohort unread/quiet; no zero inferred')
            self.owner.guard()
            self.row.update(complete=True,clock='guest CLOCK_MONOTONIC',seconds=10,
                started=mono(rows[0]['mono'])/1000000000,finished=mono(rows[-1]['mono'])/1000000000,
                rawSha256=pin['sha256'],proof=proof,observedFixtureUpCounts=counts,deliveryDrop=None)
        except (Exception,KeyboardInterrupt) as error:
            primary = error; self.row.update(complete=False,error=type(error).__name__ + ': ' + str(error))
            raise
        finally:
            try: self.close()
            except (Exception,KeyboardInterrupt) as error:
                self.row.update(complete=False,cleanupError=type(error).__name__ + ': ' + str(error))
                if primary is None: raise
                primary.add_note('ordinary collector closure: ' + str(error))
            self.owner.vm.save()
        return self.row

    def close(self):
        if self.child is not None:
            if self.child.poll() is None: os.killpg(self.child.pid,signal.SIGKILL)
            self.child.wait(timeout=3)
            if self.child.poll() is None: raise ValueError('ordinary owned local collector child remains')
            if hasattr(self,'header'):
                gen = self.header['generation']
                code = r'''import * as fs from 'fs';let p='/proc/'+ARGV[0],s=fs.readfile(p+'/stat',8193);if(s!=null){let cut=rindex(s,') ');if(cut<0||split(substr(s,cut+2),' ')[19]==ARGV[1])die('ordinary guest collector still alive');}print('closed\n');'''
                if self.owner.command('observer-exited', ['/usr/bin/ucode','--','-',str(gen['pid']),gen['startTicks']], code.encode(), cap=4096, seconds=10) != b'closed\n':
                    raise ValueError('ordinary guest collector closure unread')
        self.row['ownedChildClosed'] = True


def demote_context_join(row):
    """A sampled join is qualified only through successful owner publication."""
    current=row.get('netifdContext',{})
    current['sampledProtocolIdentityQualified']=False
    if type(current.get('decoded')) is dict:
        current['decoded'].update(sampledProtocolIdentityQualified=False,brokerGraphMatched=False)
    if 'subscriberCensus' in row:
        row['subscriberCensus'].update(complete=False,censusComplete=False,censored=True)


def run_owner(vm, lease, *, audit=None, audit_pin=None, preflight_only=False, inspect_kit=None, normal_undo=None, collector_factory=None, subscriber_census=False, signal_probe=False, netifd_context=None, netifd_context_join=False, timeout_probe=False, ordinary_context=None, disconnect_probe=False, scale=None):
    if type(disconnect_probe) is not bool or (disconnect_probe and (timeout_probe is not True or preflight_only is not True)):
        raise ValueError('source disconnect probe requires explicit timeout standalone preflight')
    if normal_undo is not None:raise ValueError('normal_undo is unsupported by this owner')
    if type(timeout_probe) is not bool or (timeout_probe and
            (not preflight_only or inspect_kit is not None or normal_undo is not None or collector_factory is not None
             or signal_probe or subscriber_census or audit is not None or audit_pin is not None)):
        raise ValueError('source timeout probe requires standalone preflight without other actor overrides')
    if ordinary_context is not None and (type(ordinary_context) is not tuple or len(ordinary_context)!=2
            or not all(isinstance(p,(str,pathlib.Path)) for p in ordinary_context) or preflight_only
            or netifd_context is not None or netifd_context_join or inspect_kit is not None or normal_undo is not None
            or collector_factory is None or subscriber_census or signal_probe or timeout_probe or audit is None or audit_pin is None):
        raise ValueError('ordinary context requires explicit audited collector mutation and paired local ELF paths')
    if type(netifd_context_join) is not bool or netifd_context_join and netifd_context is None:
        raise ValueError('netifd context join requires standalone context opt-in')
    if netifd_context is not None and (type(netifd_context) is not tuple or len(netifd_context)!=2
            or not all(isinstance(p,(str,pathlib.Path)) for p in netifd_context) or not preflight_only
            or inspect_kit is not None or normal_undo is not None or collector_factory is not None
            or subscriber_census or signal_probe or timeout_probe or ordinary_context is not None or audit is not None or audit_pin is not None):
        raise ValueError('netifd context requires standalone read-only preflight and paired local ELF paths')
    if type(signal_probe) is not bool or (signal_probe and
            (not preflight_only or inspect_kit is not None or normal_undo is not None or collector_factory is not None
             or subscriber_census or audit is not None or audit_pin is not None)):
        raise ValueError('source signal probe requires standalone read-only preflight')
    if type(subscriber_census) is not bool or (subscriber_census and
            (not preflight_only or inspect_kit is not None or normal_undo is not None or collector_factory is not None)):
        raise ValueError('subscriber census requires standalone read-only preflight')
    owner = (OrdinaryOwner(vm, lease, audit, audit_pin) if scale is None else
             OrdinaryOwner(vm, lease, audit, audit_pin, scale=scale))
    try:
        owner.preflight()
        if netifd_context is not None:
            result=owner.netifd_context(netifd_context,**({'join':True} if netifd_context_join else {}))
            current=owner.row.get('netifdContext',{})
            if (type(result) is not dict or result.get('complete') is not True or current.get('complete') is not True
                    or current.get('collectionComplete') is not True or current.get('contextComplete') is not True
                    or current.get('censored') is not False):
                raise ValueError('netifd context incomplete; owner closure cannot supply component proof')
            if netifd_context_join and current.get('sampledProtocolIdentityQualified') is not True:
                raise ValueError('netifd context sampled graph join incomplete')
        if ordinary_context is not None:
            result=owner.netifd_context(ordinary_context,join=True)
            current=owner.row.get('netifdContext',{})
            if (type(result) is not dict or result is not current or current.get('complete') is not True
                    or current.get('collectionComplete') is not True or current.get('contextComplete') is not True
                    or current.get('censored') is not False or current.get('sampledProtocolIdentityQualified') is not True):
                raise ValueError('ordinary preparation context sampled join incomplete')
            current['ordinaryPreparation']=True
        if subscriber_census:owner.subscriber_census()
        if signal_probe:
            from notify_source_signal import run_probe
            result=run_probe(owner)
            current=owner.row.get('sourceSignalProbe',{})
            if result.get('complete') is not True or current.get('complete') is not True or current.get('collectionComplete') is not True or current.get('trampolineQualified') is not True:
                raise ValueError('source signal probe incomplete; retained diagnostic is not qualification')
        if timeout_probe:
            from notify_source_timeout_probe import run_timeout_probe
            result=run_timeout_probe(owner,disconnect=True) if disconnect_probe else run_timeout_probe(owner)
            current=owner.row.get('sourceTimeoutProbe',{})
            if result.get('complete') is not True or current.get('complete') is not True or current.get('collectionComplete') is not True or current.get('launcherQualified') is not True:
                raise ValueError('source timeout probe incomplete; retained diagnostic is not launcher qualification')
            if disconnect_probe and (result.get('disconnectQualified') is not True or current.get('disconnectQualified') is not True):
                raise ValueError('source disconnect proof incomplete')
        if inspect_kit is not None:
            if not preflight_only: raise ValueError('ordinary retained-kit inspection requires read-only preflight')
            owner.inspect_kit(inspect_kit)
        if not preflight_only:
            owner.stage()
            owner.collector = OrdinaryCollector(owner) if collector_factory is None else collector_factory(owner)
            if collector_factory is not None: owner.collector.prepare()
            result = actor.run_ordinary_actor(owner,owner.collector,actor_sha256=owner.sources['notify-ordinary-actor.uc'][1]['sha256'])
            owner.row['protocol'] = result
            if result.get('complete') is not True: raise ValueError('ordinary actor protocol remains incomplete')
    except (Exception,KeyboardInterrupt) as error:
        owner.row['error'] = type(error).__name__ + ': ' + str(error)
    finally:
        try: owner.close()
        except (Exception,KeyboardInterrupt) as error: owner.row['cleanupError'] = type(error).__name__ + ': ' + str(error)
        if owner.row.get('error') or owner.row.get('cleanupError'): owner.row['complete'] = False
        if netifd_context is not None and owner.row.get('complete') is not True:
            owner.row.setdefault('netifdContext',{}).update(complete=False,collectionComplete=False,contextComplete=False,censored=True)
        if netifd_context_join and owner.row.get('complete') is not True:demote_context_join(owner.row)
        if subscriber_census and owner.row.get('complete') is not True:
            owner.row.setdefault('subscriberCensus',{}).update(complete=False,censusComplete=False,censored=True)
        if timeout_probe and owner.row.get('complete') is not True:
            owner.row.setdefault('sourceTimeoutProbe',{}).update(complete=False,launcherQualified=False)
            if disconnect_probe:owner.row['sourceTimeoutProbe']['disconnectQualified']=False
            if owner.row.get('cleanupError'):owner.row['sourceTimeoutProbe']['collectionComplete']=False
        if ordinary_context is not None and owner.row.get('complete') is not True:
            owner.row.setdefault('netifdContext',{}).update(complete=False,collectionComplete=False,contextComplete=False,censored=True)
            demote_context_join(owner.row)
        if signal_probe and owner.row.get('complete') is not True:
            owner.row.setdefault('sourceSignalProbe',{}).update(complete=False,trampolineQualified=False)
            if owner.row.get('cleanupError'):owner.row['sourceSignalProbe']['collectionComplete']=False
        try:
            owner.guard(); vm.save()
        except (Exception,KeyboardInterrupt) as error:
            owner.row.update(complete=False,publicationError=type(error).__name__ + ': ' + str(error))
            if netifd_context is not None:
                owner.row.setdefault('netifdContext',{}).update(complete=False,collectionComplete=False,contextComplete=False,censored=True)
                try:vm.save()
                except (Exception,KeyboardInterrupt) as publication:owner.row['publicationRecoveryError']=str(publication)
            if netifd_context_join:demote_context_join(owner.row)
            if subscriber_census:owner.row.setdefault('subscriberCensus',{}).update(complete=False,censusComplete=False,censored=True)
            if timeout_probe:
                owner.row.setdefault('sourceTimeoutProbe',{}).update(complete=False,collectionComplete=False,launcherQualified=False)
                if disconnect_probe:owner.row['sourceTimeoutProbe']['disconnectQualified']=False
                try:vm.save()
                except (Exception,KeyboardInterrupt) as publication:owner.row['publicationRecoveryError']=str(publication)
            if ordinary_context is not None:
                owner.row.setdefault('netifdContext',{}).update(complete=False,collectionComplete=False,contextComplete=False,censored=True)
                demote_context_join(owner.row)
            if signal_probe:
                owner.row.setdefault('sourceSignalProbe',{}).update(complete=False,collectionComplete=False,trampolineQualified=False)
                try:vm.save()
                except (Exception,KeyboardInterrupt) as publication:owner.row['publicationRecoveryError']=str(publication)
            if owner.row.get('protocol'): owner.row['protocol']['complete'] = False
            raise
    return owner
