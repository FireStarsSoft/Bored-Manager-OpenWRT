"""Finite staging refusal and guard inverse beneath the existing idle owner.

No lease, watchdog, CLI, package installation or recovery policy is owned here.
The enclosing negative helper restores URL/key before the returned handle puts
back its explicitly qualified historical guard and proves the original state.
"""
import copy
import json
import pathlib
import re
import time
from dataclasses import dataclass

import package_signed_check as signed


SNAPSHOTS = '/etc/bm/snapshots'
STAGED = '/etc/bm/packages/staged'
GUARD_RECORD = '/etc/bm/state/guard.json'
OPERATIONS = frozenset(('hold-start', 'hold-move', 'hold-return', 'hold-close',
    'stage-create', 'stage-remove', 'snapshot-remove'))
CONTRACT = dict(api=1, entry='run_staging(session,idle,inputs,ledger,mirror)',
    arguments=dict(guard='arm', timeout=300), reasonMarker='staged',
    maxPostAddGuards=3, maxSnapshotBytes=2 << 20, twoPhaseCleanup=True)


def require(ok, why):
    if not ok:
        raise ValueError('signed staging: ' + why)


def census(rows):
    return dict(rows=copy.deepcopy(rows), entries=len(rows),
        bytes=sum(row.get('bytes', 0) for row in rows.values()))


def basic(row):
    identity = row.get('identity', row)
    return {key: identity[key] for key in ('type', 'dev', 'inode', 'uid', 'gid', 'mode')}


def moved_identity(row):
    """A rename may change ctime; it does not change this directory's contents."""
    identity = row['identity']
    return {**basic(row), **{key: identity[key] for key in ('nlink', 'size', 'mtime')}}


def subtree(rows, root):
    return {path: copy.deepcopy(row) for path, row in rows.items()
        if path == root or path.startswith(root + '/')}


def is_guard_id(value):
    # Exact intersection of snapshot_meta.validId and snapshot_meta.isGuard.
    # The guard regexp itself already excludes every otherwise legal dot/_ ID.
    return type(value) is str and 0 < len(value) <= 64 and bool(
        re.fullmatch(r'[0-9]+-guard(?:-[a-z0-9-]*)?', value))


def guard_id(value):
    require(is_guard_id(value), 'explicit product guard-class ID, at most64 characters')
    return value


def members_with_names(rows):
    """Recompute only directory membership; never invent file/native facts."""
    rows = copy.deepcopy(rows)
    for path, row in rows.items():
        if 'names' in row:
            row['names'] = sorted(pathlib.PurePosixPath(name).name for name, child in rows.items()
                if pathlib.PurePosixPath(name).parent.as_posix() == path and not child.get('absent'))
    return rows


def native_source():
    return pathlib.Path(__file__).with_suffix('.uc').read_text(encoding='utf-8')


def operation_program(request):
    require(type(request) is dict and request.get('operation') in OPERATIONS,
        'fixed native operation')
    data = json.dumps(request, separators=(',', ':'))
    require(len(data.encode()) <= 2 << 20, 'original operation request cap')
    source = native_source()
    marker = 'let input=fs.stdin.read(2097153);'
    require(source.count(marker) == 1, 'one fixed request seam')
    return source.replace(marker, 'let input=' + json.dumps(data) + ';').encode()


OBSERVE_IMPORTS = """import * as fs from 'fs';
import { connect } from 'ubus';
import { compatibility } from 'bm.ctl.meta';
import { plan as migrationPlan } from 'bm.agent.ctl.migrate';
import { list as snapshotsList, meta as snapshotMeta } from 'bm.agent.ctl.snapshot';
import { packages as snapshotPackages } from 'bm.agent.model.snapshot_meta';
import { exportPackage } from 'bm.api.uci_text';
import { allRules, routes } from 'bm.api.rtnl';
import { rulesText, routesText } from 'bm.agent.model.rtnl_text';
"""
OBSERVE = r'''
check(trim(text('/proc/sys/kernel/hostname',256))=='bm-upgrade-acceptance'&&trim(text('/proc/sys/kernel/random/boot_id',256))==req.boot,'original isolated guest');
let opening=scan(req.nonce),bus=connect(null,2);check(bus,'read-only original RPC transport');
function call(o,m,a){let v=bus.call(o,m,a),e=bus.error(true);check(e===null||e===0,'actual read RPC transport');check(type(v)=='object','actual read RPC body');return v;}
function record(p){let s=seen(p);if(!s)return null;check(s.type=='file'&&s.size<=1048576,'bounded durable record');let body=text(p,1048576),v=json(body);check(type(v)=='object','typed durable record');return {value:v,body:body};}
let exports={},total=0;
for(let name in snapshotPackages()){let v=exportPackage(name);check(v===null||type(v)=='string','complete real UCI export/refuse unread');if(v===null)check(!seen('/etc/config/'+name),'unread existing UCI export is never absence');
 if(v!==null){check(length(v)<=1048576,'bounded individual UCI export');total+=length(v);check(total<=1048576,'bounded complete UCI exports');exports[name]=v;}}
check(exists(exports,'bm_agent'),'actual bm_agent UCI export');
let snaps=snapshotsList(),metas={};for(let one in snaps){check(type(one.id)=='string'&&!exists(metas,one.id),'unique actual snapshots');metas[one.id]=snapshotMeta(one.id);}
let rules=rulesText(allRules()),rts=routesText(routes());check(type(rules)=='string'&&type(rts)=='string'&&length(rules)+length(rts)<=262144,'bounded actual snapshot diagnostics');
let status=call('bm.agent','update_status',{}),guard=call('bm.agent','guard_status',{}),service=call('service','list',{name:'bm-guard'});
let processes=fs.lsdir('/proc');check(type(processes)=='array','readable complete proc directory');
let timers=[];for(let name in processes)if(match(name,/^[0-9]+$/)){let raw=fs.readfile('/proc/'+name+'/cmdline',4097);if(type(raw)!='string'){check(seen('/proc/'+name)===null,'unread live proc argv is unknown');continue;}check(length(raw)<=4096,'bounded complete proc argv');if(index(raw,'/usr/libexec/bm/guard-timer.sh')>=0){push(timers,{pid:int(name),cmdline:raw});}}
let job=record('/etc/bm/state/update.json'),guardRecord=record('/etc/bm/state/guard.json'),compatible=compatibility(),migration=migrationPlan();
let ended=time(),closing=scan(req.nonce);check(same(opening,closing),'observation entire native/body closing');
printf('%J\n',{schema:1,complete:true,guestTime:ended,census:closing,job:job,guardRecord:guardRecord,status:status,guard:guard,guardService:service,guardTimers:timers,exports:exports,snapshots:snaps,snapshotMeta:metas,compatibility:compatible,migrationPlan:migration,diagnostics:{rules:rules,routes:rts},newSnapshotBytesUpper:total+length(rules)+length(rts)+32768});
'''


def observe_program(boot, nonce):
    require(type(boot) is str and re.fullmatch(r'[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}', boot)
        and type(nonce) is str and re.fullmatch('[a-f0-9]{32}', nonce), 'typed observer identity')
    source = native_source()
    begin = source.index('const ROOTS=')
    end = source.index('let input=fs.stdin.read(2097153);')
    request = json.dumps(dict(boot=boot, nonce=nonce), separators=(',', ':'))
    return (OBSERVE_IMPORTS + source[begin:end] + 'let req=' + request + ';\n' + OBSERVE).encode()


def guard_stopped(value):
    require(value['guard'].get('armed') is False and value['guardRecord'] is None and
        value['guardTimers'] == [], 'actual guard record absent and native timer stopped')
    service = value['guardService']
    require(type(service) is dict and set(service) <= {'bm-guard'}, 'fixed guard procd namespace')
    instances = service.get('bm-guard', {}).get('instances', {})
    require(type(instances) is dict and all(row.get('running') is False and not row.get('pid')
        for row in instances.values()), 'actual guard procd instances stopped')
    return True


def no_foreign_prune(value):
    """Original sufficient POST-ADD count and byte conditions, unchanged."""
    snaps, rows = value['snapshots'], value['census']['rows']
    require(type(snaps) is list and rows[SNAPSHOTS].get('names') == sorted(row['id'] for row in snaps),
        'full snapshot membership joins original list')
    require('baseline' in value['snapshotMeta'] and
        value['snapshotMeta']['baseline'].get('baseline') is True, 'preexisting actual valid baseline')
    ids = [row['id'] for row in snaps]
    require(len(ids) == len(set(ids)), 'unique actual snapshot names')
    guards = [row for row in snaps if is_guard_id(row['id'])]
    ordinary = [row for row in snaps if row['id'] != 'baseline' and row not in guards]
    size = sum(row['bytes'] for path, row in rows.items()
        if path.startswith(SNAPSHOTS + '/') and 'sha256' in row)
    upper = value['newSnapshotBytesUpper']
    require(type(upper) is int and 32768 <= upper <= 2 << 20,
        'measured exported UCI/diagnostic bounded upper')
    require(len(guards) + 1 <= 3 and len(ordinary) <= 10 and size + upper <= 2 << 20,
        'POST-ADD cannot prune any preexisting snapshot by count or byte budget')
    return dict(existingGuards=len(guards), ordinary=len(ordinary), existingBytes=size,
        newUpper=upper, postAddBytesUpper=size + upper, noUnownedPrune=True)


@dataclass(frozen=True)
class GuardWitness:
    """An explicitly selected known guard, never an oldest/current selector."""
    id: str
    authority: dict
    members: dict


def load_guard_witness(idle, ledger, guard, descriptor):
    guard_id(guard)
    require(type(descriptor) is dict and set(descriptor) == {'path', 'bytes', 'sha256'} and
        type(descriptor['path']) is str and pathlib.Path(descriptor['path']).is_absolute() and
        type(descriptor['bytes']) is int and 0 < descriptor['bytes'] <= 2 << 20 and
        type(descriptor['sha256']) is str and re.fullmatch('[a-f0-9]{64}', descriptor['sha256']),
        'exact qualified guard source descriptor')
    body, pin = idle.read_file(descriptor['path'], 2 << 20)
    require(len(body) == descriptor['bytes'] and signed.digest(body) == descriptor['sha256'],
        'guard source authority bytes')
    proof = signed.decode(body)
    source = proof.get('signedPreflight', {})
    require(proof.get('complete') is True and proof.get('readOnly') is True and
        source.get('complete') is True and source.get('readOnly') is True and
        source.get('hostname') == 'bm-upgrade-acceptance' and source.get('opening') == source.get('closing'),
        'qualified complete read-only historical source; not current authority')
    root = SNAPSHOTS + '/' + guard
    wanted = subtree(source['closing']['rows'], root)
    actual = subtree(ledger.known['rows'], root)
    require(wanted and set(actual) == set(wanted) and
        actual[root]['identity']['type'] == 'directory', 'full known historical guard membership')
    for path, row in wanted.items():
        if path == root:
            require(basic(actual[path]) == basic(row) and actual[path]['names'] == row['names'] and
                all(actual[path]['identity'][key] == row['identity'][key] for key in ('nlink', 'size', 'mtime')),
                'known moved top identity; only prior declared ctime may differ')
        else:
            require(actual[path] == row, 'every qualified guard leaf native/body unchanged')
    require(idle.read_file(descriptor['path'], 2 << 20)[1] == pin, 'qualified guard source closing')
    ledger.session.inputs.append(pin)
    return GuardWitness(guard, copy.deepcopy(pin), copy.deepcopy(actual))


def owned_snapshot(before, after, reply):
    require(type(reply.get('guard')) is dict and reply['guard'].get('ok') is True,
        'actual product guard arm reply')
    sid = guard_id(reply['guard'].get('snapshot'))
    require(sid not in before['snapshotMeta'] and
        set(after['snapshotMeta']) == set(before['snapshotMeta']) | {sid},
        'exact one returned fresh snapshot; no historical snapshot removed')
    status, record, meta = after['guard'], after['guardRecord'], after['snapshotMeta'][sid]
    require(status.get('armed') is True and status.get('snapshot') == sid and record is not None and
        record['value'].get('snapshot') == sid and record['value'].get('reason') == 'update-3.0.1',
        'returned guard/status/raw record identity')
    require(meta.get('id') == sid and meta.get('reason') == 'guard-update-3.0.1' and
        meta.get('baseline') is False and meta.get('schema') == 3 and
        meta.get('packages') == list(before['exports']), 'actual snapshot metadata/package list')
    root = SNAPSHOTS + '/' + sid
    wanted = {root, root + '/uci', root + '/meta.json', root + '/rules.txt', root + '/routes.txt'} | {
        root + '/uci/' + name + '.uci' for name in before['exports']}
    members = subtree(after['census']['rows'], root)
    require(set(members) == wanted, 'complete owned snapshot exact finite membership')
    require(sum(row['bytes'] for row in members.values() if 'sha256' in row) <=
        before['newSnapshotBytesUpper'], 'actual owned snapshot fits admitted original byte upper')
    for name, body in before['exports'].items():
        row, data = members[root + '/uci/' + name + '.uci'], body.encode()
        require(row.get('sha256') == signed.digest(data) and row.get('bytes') == len(data) and
            row['identity']['mode'] == 0o600 and row['identity']['uid'] == row['identity']['gid'] == 0,
            'snapshot exact pre-arm UCI body/mode/UID')
    for name, body in before['diagnostics'].items():
        row = members[root + ('/rules.txt' if name == 'rules' else '/routes.txt')]
        require(row.get('sha256') == signed.digest(body.encode()) and row.get('bytes') == len(body.encode()),
            'snapshot exact pre-arm diagnostics')
    prior = before['census']['rows']
    expected = set(prior) | wanted | {GUARD_RECORD}
    require(set(after['census']['rows']) == expected, 'only returned snapshot and guard record added')
    for path, row in prior.items():
        actual = after['census']['rows'][path]
        if path in (SNAPSHOTS, '/etc/bm/state'):
            names = sorted(row['names'] + ([sid] if path == SNAPSHOTS else ['guard.json']))
            require(basic(actual) == basic(row) and actual['names'] == names,
                'only known guard ancestors changed membership/timestamps')
        else:
            require(actual == row, 'all preexisting full native/body state immutable')
    return sid, members


class StagingHandle:
    """Finite known-state inverse; no postfailure observation/adoption."""
    def __init__(self, session, idle, inputs, ledger, mirror, witness=None):
        self.session, self.idle, self.inputs, self.ledger, self.mirror = session, idle, inputs, ledger, mirror
        self.witness = witness
        self.hold = '/etc/bm/signature-check-' + ledger.nonce
        self.held = self.hold_created = self.fault = False
        self.snapshot_id = None
        self.snapshot_members = None
        self.original_guard = None
        self.closed_operations = set()
        self.complete = False
        self.row = dict(complete=False, negative=False, guardActuallyArmedAndConfirmed=False,
            installedPayloadUnchanged=False, ownedFaultRemoved=False, ownedSnapshotRemoved=False,
            protectedGuardReturned=False, cleanupPending=True, stateJournal=[], proofs=[])

    def observe(self, label, *, expected=True):
        value = signed.decode(self.ledger.command('staging-' + label, ['/usr/bin/ucode', '--', '-'],
            observe_program(self.ledger.boot, self.ledger.nonce), cap=2 << 20, seconds=25))
        require(type(value) is dict and value.get('schema') == 1 and value.get('complete') is True and
            type(value.get('guestTime')) is int and type(value.get('census')) is dict,
            'complete original bounded observation')
        for name, path in (('job', '/etc/bm/state/update.json'), ('guardRecord', GUARD_RECORD)):
            record, row = value[name], value['census']['rows'].get(path)
            if record is None:
                require(row is None or row.get('absent') is True, 'record absence joins full census')
            else:
                body = record['body'].encode()
                require(signed.decode(body) == record['value'] and row is not None and
                    row.get('sha256') == signed.digest(body) and row.get('bytes') == len(body),
                    'raw durable record full native/body join')
        compatible, migration = value['compatibility'], value['migrationPlan']
        require(compatible.get('ok') is True and compatible.get('fresh') is False and
            type(compatible.get('schema')) is int and compatible['schema'] == 3 and compatible.get('pending') == 0 and
            migration.get('ok') is True and migration.get('fresh') is False and
            migration.get('from') == migration.get('to') == 3 and migration.get('steps') == [],
            'genuine nonfresh schema3/empty migration plan')
        if expected:
            require(value['census'] == self.ledger.known, 'entire current observation equals last receipt')
        self.row['proofs'].append(dict(label=label, observation=copy.deepcopy(value)))
        self.session.vm.save()
        return value

    def operation(self, kind, final, **fields):
        ledger = self.ledger
        require(kind in OPERATIONS and ledger.known is not None and not ledger.uncertain and
            not ledger.pending_child, 'only exact known child/CAS state authorizes inverse')
        if kind in ('hold-start', 'hold-move', 'hold-return'):
            require(self.witness is not None and fields.get('guardId') == self.witness.id,
                'only explicitly qualified historical guard')
        if kind == 'hold-start':
            require(not self.hold_created and not self.held, 'single exclusive hold creation')
        elif kind == 'hold-move':
            require(self.hold_created and not self.held, 'only own fresh hold move')
        elif kind == 'hold-return':
            require(self.hold_created and self.held, 'only own proved guard move inverse')
        elif kind == 'hold-close':
            require(self.hold_created and not self.held, 'only own empty hold inverse')
        elif kind == 'stage-create':
            require(not self.fault and self.snapshot_id is None, 'single fresh stage fault')
        elif kind == 'stage-remove':
            require(self.fault, 'only own proved stage fault inverse')
        elif kind == 'snapshot-remove':
            require(self.snapshot_id is not None and fields.get('snapshotId') == self.snapshot_id and
                fields.get('members') == self.snapshot_members, 'only actual returned owned snapshot inverse')
        self.session.metadata('staging-kit-before-' + kind)
        request = dict(schema=1, operation=kind, nonce=ledger.nonce, boot=ledger.boot,
            kit=dict(path=self.session.vm.remote, rows=copy.deepcopy(self.session.signed_additions)),
            expected=copy.deepcopy(ledger.known), final=copy.deepcopy(final), **fields)
        program = operation_program(request)
        intent = dict(operation=kind, attempted=True, closed=False)
        ledger.journal.append(intent)
        self.row['stateJournal'].append(intent)
        ledger.uncertain = True
        self.session.vm.save()
        reply = signed.decode(ledger.command('staging-' + kind, ['/usr/bin/ucode', '--', '-'],
            program, cap=2 << 20, seconds=25))
        require(type(reply) is dict and reply.get('schema') == 1 and reply.get('complete') is True and
            reply.get('operation') == kind and reply.get('nonce') == ledger.nonce and
            reply.get('opening') == ledger.known and type(reply.get('closing')) is dict,
            'matching full native operation receipt')
        ledger.known = copy.deepcopy(reply['closing'])
        if kind == 'hold-start': self.hold_created = True
        elif kind == 'hold-move': self.held = True
        elif kind == 'hold-return': self.held = False
        elif kind == 'hold-close': self.hold_created = False
        elif kind == 'stage-create': self.fault = True
        elif kind == 'stage-remove': self.fault = False
        elif kind == 'snapshot-remove': self.snapshot_id = None
        self.closed_operations.add(kind)
        ledger.uncertain = False
        intent.update(closed=True, receipt=copy.deepcopy(reply))
        self.session.vm.save()
        return reply

    def hold_guard(self, observed):
        witness = self.witness
        require(type(witness) is GuardWitness and not self.held and not self.hold_created,
            'fixed qualified witness before exclusive hold')
        root = SNAPSHOTS + '/' + guard_id(witness.id)
        require(subtree(self.ledger.known['rows'], root) == witness.members and
            self.ledger.known['rows'].get(self.hold) == {'absent': True},
            'fresh complete guard membership/hold absence')
        # Do not move a guard for an ordinary-count or byte deficit it cannot solve.
        projected = copy.deepcopy(observed)
        projected['snapshots'] = [row for row in projected['snapshots'] if row['id'] != witness.id]
        projected['snapshotMeta'].pop(witness.id, None)
        projected['census']['rows'] = {path: row for path, row in projected['census']['rows'].items()
            if path not in witness.members}
        projected['census']['rows'][SNAPSHOTS]['names'].remove(witness.id)
        no_foreign_prune(projected)
        self.original_guard = copy.deepcopy(witness.members)
        rows = copy.deepcopy(self.ledger.known['rows'])
        rows[self.hold] = dict(identity=dict(type='directory', uid=0, gid=0, mode=0o700), names=[])
        self.operation('hold-start', census(rows), guardId=witness.id, members=witness.members)
        self.hold_created = True
        rows = copy.deepcopy(self.ledger.known['rows'])
        for path in witness.members:
            del rows[path]
        for path, row in witness.members.items():
            rows[self.hold + '/guard' + path[len(root):]] = copy.deepcopy(row)
        self.operation('hold-move', census(members_with_names(rows)), guardId=witness.id,
            members=subtree(self.ledger.known['rows'], root))
        self.held = True

    def payload(self, label):
        raw = self.ledger.command('staging-' + label + '-payload', ['/usr/bin/ucode', '--', '-',
            self.session.vm.hostname, self.idle.UBUSD_SHA256], self.idle.CENSUS.encode(), cap=2 << 20)
        value = self.idle.census_value(raw, self.session.vm.hostname)
        self.session.correspondence('staging-' + label, self.session.old, value)
        return value

    def create_fault(self):
        rows = copy.deepcopy(self.ledger.known['rows'])
        require(STAGED not in rows or rows[STAGED].get('absent') is True, 'staged path absent')
        data = ('bm-rig-staging-refusal-' + self.ledger.nonce + '\n').encode()
        rows[STAGED] = dict(identity=dict(type='file', uid=0, gid=0, mode=0o600),
            bytes=len(data), sha256=signed.digest(data))
        self.operation('stage-create', census(members_with_names(rows)))
        self.fault = True

    def remove_fault_and_snapshot(self):
        require(not self.ledger.uncertain and not self.ledger.pending_child,
            'known product/confirm closure before normal inverse')
        current = self.observe('owned-inverse-before')
        guard_stopped(current)
        if self.fault:
            rows = copy.deepcopy(self.ledger.known['rows'])
            data = ('bm-rig-staging-refusal-' + self.ledger.nonce + '\n').encode()
            require(rows[STAGED].get('sha256') == signed.digest(data) and rows[STAGED].get('bytes') == len(data),
                'exact owned fault unchanged')
            del rows[STAGED]
            self.operation('stage-remove', census(members_with_names(rows)))
            self.fault = False
        self.row['ownedFaultRemoved'] = True
        if self.snapshot_id is not None:
            root = SNAPSHOTS + '/' + self.snapshot_id
            require(subtree(self.ledger.known['rows'], root) == self.snapshot_members,
                'full owned snapshot immutable until inverse')
            rows = copy.deepcopy(self.ledger.known['rows'])
            for path in self.snapshot_members:
                del rows[path]
            self.operation('snapshot-remove', census(members_with_names(rows)),
                guardId=self.witness.id if self.witness else '', snapshotId=self.snapshot_id,
                members=self.snapshot_members)
            self.snapshot_id = None
        self.row['ownedSnapshotRemoved'] = True

    def return_guard_after_inputs_restored(self):
        ledger = self.ledger
        require(not self.complete and not ledger.uncertain and not ledger.pending_child and
            not ledger.url_changed and not ledger.key_created and not self.fault and self.snapshot_id is None,
            'own URL/key/fault/new snapshot all closed before historical return')
        guard_stopped(self.observe('guard-return-before'))
        if self.held:
            root, held = SNAPSHOTS + '/' + self.witness.id, self.hold + '/guard'
            found = subtree(ledger.known['rows'], held)
            require(set(found) == {held + path[len(root):] for path in self.original_guard},
                'full known held membership before inverse')
            for path, row in self.original_guard.items():
                actual = found[held + path[len(root):]]
                require((moved_identity(actual) == moved_identity(row) and actual['names'] == row['names'])
                    if path == root else actual == row, 'every held original leaf native/body exact')
            rows = copy.deepcopy(ledger.known['rows'])
            for path in found:
                del rows[path]
            for path, row in found.items():
                rows[root + path[len(held):]] = copy.deepcopy(row)
            self.operation('hold-return', census(members_with_names(rows)), guardId=self.witness.id, members=found)
            self.held = False
        if self.hold_created:
            rows = copy.deepcopy(ledger.known['rows'])
            require(rows[self.hold]['names'] == [], 'whole own hold empty')
            rows[self.hold] = {'absent': True}
            self.operation('hold-close', census(rows))
            self.hold_created = False
        self.row['protectedGuardReturned'] = True
        self.prove_original()
        self.complete = True
        self.row.update(cleanupComplete=True, cleanupPending=False)
        self.row['complete'] = all(self.row[name] is True for name in (
            'negative', 'guardActuallyArmedAndConfirmed', 'installedPayloadUnchanged',
            'ownedFaultRemoved', 'ownedSnapshotRemoved', 'protectedGuardReturned', 'fullBaselineRestored'))
        self.session.vm.save()
        return self.row

    def prove_original(self):
        ledger = self.ledger
        current = self.observe('full-original-closing')
        guard_stopped(current)
        original, final = ledger.baseline['rows'], ledger.known['rows']
        require(set(original) == set(final), 'entire original native membership restored')
        moved = {SNAPSHOTS + '/' + self.witness.id} if 'hold-move' in self.closed_operations else set()
        parents = {'/usr/share/bm/keys'}
        if 'stage-create' in self.closed_operations: parents.add('/etc/bm/packages')
        if moved or self.row.get('returnedSnapshot'): parents.add(SNAPSHOTS)
        if self.row.get('returnedSnapshot'): parents.add('/etc/bm/state')
        for path, row in original.items():
            actual = final[path]
            if path == '/etc/config/bm_agent':
                require(signed.semantic(actual) == signed.semantic(row), 'original config body/mode/UID restored')
            elif path in moved:
                require(moved_identity(actual) == moved_identity(row) and actual['names'] == row['names'],
                    'moved top only declared ctime exception')
            elif path in parents and 'names' in row:
                require(basic(actual) == basic(row) and actual['names'] == row['names'],
                    'only known changed ancestor/moved-root timestamps projected')
            else:
                require(actual == row, 'every untouched native/body row exact original')
        require(not ledger.url_changed and not ledger.key_created and not self.held and not self.hold_created and
            not self.fault and self.snapshot_id is None, 'all finite owned mutations closed')
        self.row['fullBaselineRestored'] = True
        self.row['closing'] = copy.deepcopy(ledger.known)
        # The enclosing owner still owes its original full95/phase/KIT close.
        ledger.closed = True


def run_staging(session, idle, inputs, ledger, mirror, guard_witness=None):
    import package_signed_negative as negative
    negative.validate_baseline(session, idle, inputs)
    require(inputs['request']['part'] in negative.STAGING_PARTS and ledger.session is session and
        ledger.idle is idle and ledger.inputs is inputs and ledger.nonce == inputs['request']['nonce'] and
        mirror is ledger.mirror and ledger.key_created and ledger.url_changed and
        not ledger.pending_child and not ledger.uncertain, 'same prepared current17 negative owner/ledger')
    require(guard_witness is None or type(guard_witness) is GuardWitness, 'typed optional qualified witness')
    if guard_witness is not None:
        descriptor = {key: guard_witness.authority.get(key) for key in ('path', 'bytes', 'sha256')}
        fresh_witness = load_guard_witness(idle, ledger, guard_witness.id, descriptor)
        require(fresh_witness == guard_witness, 'fresh qualified guard witness revalidation; no constructed authority')
    require('signedStaging' not in session.row, 'one finite staging case; no retry/reset')
    positive = inputs['cases']['positive']
    manifest = negative.manifest_facts(positive['bm-packages.json'])
    require(manifest['release'] == '3.0.1' and manifest.get('minAgentVersion') == '3.0.0' and
        all(row['arch'] == 'all' and row['configSchema'] == 3 for row in manifest['packages']),
        'genuine newer private test feed reaches staging; never installed')
    signed.public_packet(inputs['bodies']['publicKey'], 42, inputs['request']['expectedKeyId'])
    signed.public_packet(positive['bm-packages.json.sig'], 74, inputs['request']['expectedKeyId'])
    for row in manifest['packages']:
        require(row['file'] in positive and type(positive[row['file']]) is bytes and
            len(positive[row['file']]) == row['size'] and signed.digest(positive[row['file']]) == row['sha256'],
            'actual complete private test APK input before any product call')
    handle = StagingHandle(session, idle, inputs, ledger, mirror, guard_witness)
    require(not hasattr(ledger, 'staging_handle'), 'single finite staging handle')
    ledger.staging_handle = handle
    session.row['signedStaging'] = handle.row
    session.vm.save()
    before = handle.observe('initial')
    guard_stopped(before)
    handle.payload('initial')
    try:
        handle.row['prunePostAdd'] = no_foreign_prune(before)
    except ValueError:
        require(guard_witness is not None, 'POSTADD full capacity requires explicit qualified fixed guard or refusal')
        handle.hold_guard(before)
        before = handle.observe('held-guard-closed')
        guard_stopped(before)
        handle.row['prunePostAdd'] = no_foreign_prune(before)
    mirror.set_files(positive)
    handle.create_fault()
    armed_before = handle.observe('preapply')
    guard_stopped(armed_before)
    handle.row['prunePostAddImmediatelyBeforeApply'] = no_foreign_prune(armed_before)
    handle.payload('preapply')
    require(time.monotonic() + 25 < session.deadline, 'original forward budget before product RPC')
    arm_intent = dict(operation='product-staging-arm', attempted=True, closed=False)
    ledger.journal.append(arm_intent)
    handle.row['stateJournal'].append(arm_intent)
    ledger.uncertain = True
    session.vm.save()
    reply = signed.decode(ledger.command('staging-product-refusal', ['/bin/ubus', 'call', 'bm.agent',
        'update_apply', '{"guard":"arm","timeout":300}'], cap=2 << 20, seconds=25))
    require(type(reply) is dict and reply.get('ok') is False and type(reply.get('reason')) is str and
        'staged' in reply['reason'], 'actual staged refusal before durable install')
    after = handle.observe('armed-proof', expected=False)
    require(after['job'] == armed_before['job'], 'no durable installation job written')
    sid, members = owned_snapshot(armed_before, after, reply)
    handle.payload('refused')
    ledger.known = copy.deepcopy(after['census'])
    handle.snapshot_id, handle.snapshot_members = sid, members
    ledger.uncertain = False
    arm_intent.update(closed=True, reply=copy.deepcopy(reply), returnedSnapshot=sid,
        closing=copy.deepcopy(ledger.known))
    confirm_intent = dict(operation='product-staging-confirm', attempted=True, closed=False,
        returnedSnapshot=sid)
    ledger.journal.append(confirm_intent)
    handle.row['stateJournal'].append(confirm_intent)
    ledger.uncertain = True
    session.vm.save()
    confirmed = signed.decode(ledger.command('staging-confirm', ['/bin/ubus', 'call', 'bm.agent',
        'guard_confirm', '{}'], cap=2 << 20, seconds=25))
    closing = handle.observe('confirmed-proof', expected=False)
    require(confirmed.get('ok') is True and confirmed.get('snapshot') == sid and guard_stopped(closing) and
        closing['job'] == after['job'] and subtree(closing['census']['rows'], SNAPSHOTS + '/' + sid) == members,
        'genuine returned guard confirmed/stopped and owned snapshot immutable')
    rows = copy.deepcopy(after['census']['rows'])
    rows.pop(GUARD_RECORD, None)
    rows = members_with_names(rows)
    require(set(rows) == set(closing['census']['rows']), 'confirm removes only owned guard record')
    for path, row in rows.items():
        actual = closing['census']['rows'][path]
        require((basic(actual) == basic(row) and actual['names'] == row['names'])
            if path == '/etc/bm/state' else actual == row, 'confirm full known native/body delta')
    ledger.known = copy.deepcopy(closing['census'])
    ledger.uncertain = False
    confirm_intent.update(closed=True, reply=copy.deepcopy(confirmed), closing=copy.deepcopy(ledger.known))
    handle.row.update(negative=True, guardActuallyArmedAndConfirmed=True, installedPayloadUnchanged=True,
        reply=reply, confirmReply=confirmed, returnedSnapshot=sid)
    handle.remove_fault_and_snapshot()
    # URL/key remain owned by the negative helper; historical guard returns last.
    session.vm.save()
    return handle
