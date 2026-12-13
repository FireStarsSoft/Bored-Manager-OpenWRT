"""Finite staging contracts. HOST fixtures do not prove product or native behavior.

StagingNativeTests separately require actual ucode/fs and run in an owned local
tree with explicit path/UID/hostname projection; they never call router RPCs.
"""
import copy
import base64
import json
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import time
import types
import unittest
from unittest.mock import patch

import package_signed_staging as staging


NONCE = '1' * 32
BOOT = '12345678-1234-1234-1234-123456789abc'
GUARD = '1234567890-guard-rollback'
# Product snapshot IDs slug the reason; metadata keeps update-3.0.1 verbatim.
NEW = '1234567891-guard-update-3-0-1'


def encoded(value):
    return json.dumps(value, separators=(',', ':')).encode()


def native(kind='directory', inode=1):
    return dict(type=kind, dev=[254, 2], inode=inode, uid=0, gid=0,
        mode=0o700 if kind == 'directory' else 0o600, nlink=2 if kind == 'directory' else 1,
        size=4096 if kind == 'directory' else 1, mtime=1, ctime=1)


def directory(names=(), inode=1):
    return dict(identity=native(inode=inode), names=sorted(names))


def file(body=b'x', inode=2):
    identity = native('file', inode)
    identity['size'] = len(body)
    return dict(identity=identity, bytes=len(body), sha256=staging.signed.digest(body))


def stopped():
    return dict(guard=dict(armed=False), guardRecord=None, guardTimers=[], guardService={})


def budget(guards=2, ordinary=0, size=0, upper=32768):
    ids = ['baseline'] + [str(1000+i) + '-guard-test' for i in range(guards)] + [
        str(2000+i) + '-manual' for i in range(ordinary)]
    rows = {staging.SNAPSHOTS: directory(ids)}
    if size:
        rows[staging.SNAPSHOTS + '/baseline/data'] = dict(bytes=size, sha256='a'*64)
    return dict(snapshots=[dict(id=value) for value in ids], census=staging.census(rows),
        snapshotMeta=dict(baseline=dict(baseline=True)), newSnapshotBytesUpper=upper)


def observation(rows):
    return {**stopped(), 'schema': 1, 'complete': True, 'guestTime': 1,
        'census': staging.census(rows), 'job': None,
        'compatibility': dict(ok=True, fresh=False, schema=3, pending=0),
        'migrationPlan': dict(ok=True, fresh=False, **{'from': 3, 'to': 3, 'steps': []})}


def handle(rows=None):
    rows = rows or {'/etc/config/bm_agent': file(), '/usr/share/bm/keys': directory(),
        '/etc/bm/packages': directory(), staging.SNAPSHOTS: directory(),
        '/etc/bm/state': directory(), '/etc/bm/signature-check-' + NONCE: dict(absent=True),
        '/usr/bin/usign': file(b'provider', 9)}
    session = types.SimpleNamespace(inputs=[], row={}, signed_additions={},
        vm=types.SimpleNamespace(remote='/tmp/bm-rig-transition-1234567890', save=lambda: None),
        metadata=lambda label: None)
    ledger = types.SimpleNamespace(nonce=NONCE, boot=BOOT, known=staging.census(rows),
        baseline=staging.census(rows), uncertain=False, pending_child=None, journal=[],
        key_created=False, url_changed=False, closed=False, session=session)
    result = staging.StagingHandle(session, None, {}, ledger, None)
    result.observe = lambda label, **options: observation(ledger.known['rows'])
    return result


def owned_fixture():
    before = budget()
    rows = before['census']['rows']
    rows['/etc/bm/state'] = directory()
    rows['/usr/bin/usign'] = file(b'provider')
    before['census'] = staging.census(rows)
    before.update(exports={'bm_agent': 'config agent\n'}, diagnostics=dict(rules='0: from all\n', routes=''))
    after = copy.deepcopy(before)
    root = staging.SNAPSHOTS + '/' + NEW
    meta = dict(id=NEW, reason='guard-update-3.0.1', baseline=False, schema=3, packages=['bm_agent'])
    after['snapshotMeta'][NEW] = meta
    rows = after['census']['rows']
    rows[staging.SNAPSHOTS]['names'].append(NEW)
    rows[staging.SNAPSHOTS]['names'].sort()
    rows['/etc/bm/state']['names'] = ['guard.json']
    rows[root] = directory(['uci', 'meta.json', 'rules.txt', 'routes.txt'], 10)
    rows[root + '/uci'] = directory(['bm_agent.uci'], 11)
    rows[root + '/uci/bm_agent.uci'] = file(before['exports']['bm_agent'].encode(), 12)
    rows[root + '/meta.json'] = file(encoded(meta), 13)
    rows[root + '/rules.txt'] = file(before['diagnostics']['rules'].encode(), 14)
    rows[root + '/routes.txt'] = file(b'', 15)
    record = dict(snapshot=NEW, reason='update-3.0.1')
    rows[staging.GUARD_RECORD] = file(encoded(record), 16)
    after['census'] = staging.census(rows)
    after.update(guard=dict(armed=True, snapshot=NEW), guardRecord=dict(value=record, body=encoded(record).decode()))
    return before, after, dict(ok=False, reason='staged', guard=dict(ok=True, snapshot=NEW))


class StagingHostTests(unittest.TestCase):
    def test_observer_uses_exact_qualified_fail_closed_collector(self):
        import package_signed_negative as negative
        generated = negative.guard_program(NONCE, BOOT).decode()
        start = "let processes=fs.lsdir('/proc');"
        original = generated[generated.index(start):generated.index('let guardRecord=')]
        adapter = staging.OBSERVE[staging.OBSERVE.index(start):staging.OBSERVE.index('let job=')]
        self.assertEqual(adapter, original)
        self.assertIn("check(type(processes)=='array'", adapter)
        self.assertLess(adapter.index('check(length(raw)<=4096'), adapter.index("index(raw,'/usr/libexec/bm/guard-timer.sh')"))
        self.assertIn("check(seen('/proc/'+name)===null", adapter)
        self.assertIn("check(type(v)=='object','actual read RPC body')", staging.OBSERVE)
        self.assertIn("check(e===null||e===0,'actual read RPC transport')", staging.OBSERVE)

    def test_guard_class_exact_product_intersection_and_native_cap(self):
        for value in ('1-guard', '1-guard-', '1-guard-update-3-0-1', '1-guard-'+'a'*56):
            self.assertEqual(staging.guard_id(value), value)
        for value in ('1-guard-foo_bar', '1-guard-update-3.0.1', '1-manual', 'baseline',
                '1-guard-'+'a'*57, '../1-guard', None, 1):
            with self.subTest(value=value), self.assertRaises(ValueError): staging.guard_id(value)
        source = staging.native_source()
        self.assertIn("length(value)<=64&&match(value,/^[0-9]+-guard(-[a-z0-9-]*)?$/)", source)

    def test_qualified_ordinary_or_long_witness_refuses_zero_operations(self):
        for bad in ('123-guard-foo_bar', '123-manual', '1-guard-'+'a'*57):
            observed = budget(guards=2, ordinary=11)
            observed['snapshots'][-1]['id'] = bad
            observed['census']['rows'][staging.SNAPSHOTS]['names'] = sorted(row['id'] for row in observed['snapshots'])
            root = staging.SNAPSHOTS+'/'+bad
            observed['census']['rows'][root] = directory(['meta.json'])
            observed['census']['rows'][root+'/meta.json'] = file(b'qualified ordinary source')
            observed['census']['rows']['/etc/bm/signature-check-'+NONCE] = dict(absent=True)
            obj = handle(observed['census']['rows'])
            obj.witness = staging.GuardWitness(bad, {}, staging.subtree(obj.ledger.known['rows'], root))
            obj.operation = lambda *a, **kw: self.fail('ordinary witness must refuse before any operation')
            with self.subTest(bad=bad), self.assertRaises(ValueError): obj.hold_guard(observed)
            self.assertEqual(obj.ledger.journal, [])
            self.assertFalse(obj.hold_created or obj.held)
            with self.assertRaises(ValueError): staging.load_guard_witness(None, obj.ledger, bad, {})

    def test_true_guard_hold_never_solves_ordinary_count_deficit(self):
        for ordinary, allowed in ((11, False), (10, True)):
            observed = budget(guards=3, ordinary=ordinary)
            guard = observed['snapshots'][1]['id']; root = staging.SNAPSHOTS+'/'+guard
            observed['census']['rows'][root] = directory(['meta.json'])
            observed['census']['rows'][root+'/meta.json'] = file(b'qualified guard source')
            observed['census']['rows']['/etc/bm/signature-check-'+NONCE] = dict(absent=True)
            obj = handle(observed['census']['rows'])
            obj.witness = staging.GuardWitness(guard, {}, staging.subtree(obj.ledger.known['rows'], root))
            operations = []
            def operate(kind, final, **fields):
                operations.append(kind); obj.ledger.known = copy.deepcopy(final)
            obj.operation = operate
            if allowed:
                obj.hold_guard(observed)
                self.assertEqual(operations, ['hold-start', 'hold-move'])
                self.assertTrue(obj.held)
            else:
                with self.assertRaises(ValueError): obj.hold_guard(observed)
                self.assertEqual(operations, [])

    def test_original_postadd_count_and_bytes_boundaries(self):
        self.assertEqual(staging.no_foreign_prune(budget(2, 10))['existingGuards'], 2)
        self.assertEqual(staging.no_foreign_prune(budget(size=(2 << 20)-32768))['postAddBytesUpper'], 2 << 20)
        for value in (budget(3), budget(ordinary=11), budget(size=(2 << 20)-32767),
                budget(upper=None), budget(upper=True), budget(upper=32767), budget(upper=(2 << 20)+1)):
            with self.subTest(value=value), self.assertRaises(ValueError):
                staging.no_foreign_prune(value)

    def test_complete_membership_baseline_and_duplicates_required(self):
        for change in ('membership', 'baseline', 'duplicate'):
            value = budget()
            if change == 'membership': value['census']['rows'][staging.SNAPSHOTS]['names'].pop()
            elif change == 'baseline': value['snapshotMeta']['baseline']['baseline'] = None
            else:
                value['snapshots'].append(value['snapshots'][0])
                value['census']['rows'][staging.SNAPSHOTS]['names'].append('baseline')
                value['census']['rows'][staging.SNAPSHOTS]['names'].sort()
            with self.subTest(change=change), self.assertRaises(ValueError): staging.no_foreign_prune(value)

    def test_quiet_ready_cannot_hide_procd_timer_or_record(self):
        self.assertTrue(staging.guard_stopped(stopped()))
        for key, value in (('guardRecord', {}), ('guardTimers', [dict(pid=123)]),
                ('guardService', {'bm-guard': dict(instances={'guard': dict(running=True, pid=123)})}),
                ('guardService', {'bm-guard': dict(instances={'guard': dict(running=False, pid=123)})}),
                ('guardService', {'unrelated': {}})):
            current = stopped(); current[key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError): staging.guard_stopped(current)

    def test_owned_snapshot_actual_join_and_complete_membership(self):
        before, after, reply = owned_fixture()
        sid, members = staging.owned_snapshot(before, after, reply)
        self.assertEqual(sid, NEW)
        self.assertEqual(len(members), 6)
        for change in ('old-provider', 'new-unrelated', 'uci-body', 'wrong-sid', 'pruned-old', 'oversized'):
            bad = copy.deepcopy(after); response = copy.deepcopy(reply)
            if change == 'old-provider': bad['census']['rows']['/usr/bin/usign']['identity']['inode'] += 1
            elif change == 'new-unrelated': bad['census']['rows']['/etc/bm/state/unowned'] = file()
            elif change == 'uci-body': bad['census']['rows'][staging.SNAPSHOTS+'/'+NEW+'/uci/bm_agent.uci']['sha256'] = 'f'*64
            elif change == 'wrong-sid': response['guard']['snapshot'] = GUARD
            elif change == 'pruned-old': del bad['snapshotMeta']['baseline']
            else: bad['census']['rows'][staging.SNAPSHOTS+'/'+NEW+'/meta.json']['bytes'] = 32769
            with self.subTest(change=change), self.assertRaises(ValueError): staging.owned_snapshot(before, bad, response)

    def test_guard_witness_exact_body_source_closing_and_fresh_subtree(self):
        root = staging.SNAPSHOTS + '/' + GUARD
        rows = {root: directory(['meta.json']), root+'/meta.json': file(b'owned')}
        authority = dict(complete=True, readOnly=True, signedPreflight=dict(complete=True,
            readOnly=True, hostname='bm-upgrade-acceptance', opening=staging.census(rows), closing=staging.census(rows)))
        body = encoded(authority)
        with tempfile.TemporaryDirectory() as temp:
            path = str(pathlib.Path(temp)/'authority.json')
            pin = dict(path=path, bytes=len(body), sha256=staging.signed.digest(body))
            idle = types.SimpleNamespace(read_file=lambda p, cap: (body, copy.deepcopy(pin)))
            obj = handle(rows)
            witness = staging.load_guard_witness(idle, obj.ledger, GUARD, pin)
            self.assertEqual(witness.members, rows)
            obj.ledger.known['rows'][root]['identity']['ctime'] += 1
            staging.load_guard_witness(idle, obj.ledger, GUARD, pin)
            for key in ('inode', 'size', 'mtime'):
                changed = copy.deepcopy(rows); changed[root]['identity'][key] += 1
                obj.ledger.known = staging.census(changed)
                with self.subTest(key=key), self.assertRaises(ValueError): staging.load_guard_witness(idle, obj.ledger, GUARD, pin)
            obj.ledger.known = staging.census(rows)
            obj.ledger.known['rows'][root+'/meta.json']['sha256'] = 'f'*64
            with self.assertRaises(ValueError): staging.load_guard_witness(idle, obj.ledger, GUARD, pin)

    def test_witness_refuses_unqualified_source_and_descriptor(self):
        obj = handle()
        with self.assertRaises(ValueError): staging.load_guard_witness(None, obj.ledger, '../current', {})
        with self.assertRaises(ValueError): staging.load_guard_witness(None, obj.ledger, GUARD,
            dict(path='relative', bytes=1, sha256='a'*64))
        with tempfile.TemporaryDirectory() as temp:
            body = encoded(dict(complete=False))
            pin = dict(path=str(pathlib.Path(temp)/'source'), bytes=len(body), sha256=staging.signed.digest(body))
            idle = types.SimpleNamespace(read_file=lambda p, cap: (body, pin))
            with self.assertRaises(ValueError): staging.load_guard_witness(idle, obj.ledger, GUARD, pin)

    def test_unknown_operation_outcome_retains_intent_and_blocks_cleanup(self):
        obj = handle(); ledger = obj.ledger
        original = copy.deepcopy(ledger.known)
        def lost_ack(*args, **kwargs):
            self.assertTrue(ledger.uncertain)
            self.assertEqual(ledger.journal[-1]['operation'], 'stage-create')
            self.assertFalse(ledger.journal[-1]['closed'])
            raise RuntimeError('controlled lost command receipt')
        ledger.command = lost_ack
        with self.assertRaises(RuntimeError): obj.create_fault()
        self.assertTrue(ledger.uncertain)
        self.assertEqual(ledger.known, original)
        self.assertFalse(obj.fault)
        with self.assertRaises(ValueError): obj.remove_fault_and_snapshot()
        with self.assertRaises(ValueError): obj.return_guard_after_inputs_restored()

    def test_reply_requires_matching_opening_nonce_and_full_receipt(self):
        for change in ('nonce', 'opening', 'complete'):
            obj = handle(); ledger = obj.ledger
            reply = dict(schema=1, complete=True, operation='stage-create', nonce=NONCE,
                opening=copy.deepcopy(ledger.known), closing=copy.deepcopy(ledger.known))
            reply[change] = False if change == 'complete' else {} if change == 'opening' else '2'*32
            ledger.command = lambda *a, **kw: encoded(reply)
            with self.subTest(change=change), self.assertRaises(ValueError): obj.create_fault()
            self.assertTrue(ledger.uncertain)
            self.assertFalse(obj.fault)

    def test_child_pending_and_partial_ownership_refuse_before_command(self):
        for key, value in (('pending_child', object()), ('uncertain', True)):
            obj = handle(); setattr(obj.ledger, key, value)
            with self.subTest(key=key), self.assertRaises(ValueError): obj.create_fault()
            self.assertEqual(obj.ledger.journal, [])
        obj = handle()
        with self.assertRaises(ValueError): obj.operation('snapshot-remove', obj.ledger.known,
            snapshotId=NEW, guardId=GUARD, members={})
        with self.assertRaises(ValueError): obj.operation('hold-return', obj.ledger.known,
            guardId=GUARD, members={})

    def test_two_phase_inputs_must_restore_before_guard_return(self):
        for field in ('url_changed', 'key_created'):
            obj = handle(); setattr(obj.ledger, field, True)
            obj.observe = lambda *a, **kw: self.fail('no observation before input closure')
            with self.subTest(field=field), self.assertRaises(ValueError): obj.return_guard_after_inputs_restored()

    def test_helper_input_inverse_preserves_held_rows_then_guard_returns_last(self):
        import package_signed_negative as negative
        root = staging.SNAPSHOTS+'/'+GUARD; hold_path = '/etc/bm/signature-check-'+NONCE
        rows = {root: directory(['meta.json'], 20), root+'/meta.json': file(b'protected', 21),
            staging.SNAPSHOTS: directory([GUARD]), '/etc/config/bm_agent': file(b'original config'),
            '/usr/share/bm/keys': directory(), '/etc/bm/packages': directory(),
            '/etc/bm/state': directory(), hold_path: dict(absent=True)}
        obj = handle(rows); ledger = obj.ledger; original = copy.deepcopy(ledger.baseline)
        obj.witness = staging.GuardWitness(GUARD, {}, staging.subtree(rows, root))
        obj.original_guard = copy.deepcopy(obj.witness.members)
        obj.hold_created = obj.held = True; obj.closed_operations.update(('hold-start', 'hold-move'))
        current = copy.deepcopy(rows); del current[root]; del current[root+'/meta.json']
        current[hold_path] = directory(['guard'], 30)
        for path, row in obj.original_guard.items(): current[hold_path+'/guard'+path[len(root):]] = row
        current['/etc/config/bm_agent'] = file(b'trial URL', 40)
        ledger.key = '/usr/share/bm/keys/trial-'+NONCE+'.pub'
        current[ledger.key] = file(b'public key', 41)
        ledger.known = staging.census(staging.members_with_names(current))
        ledger.key_created = ledger.url_changed = True
        order = []
        held_rows = staging.subtree(ledger.known['rows'], hold_path)
        def input_inverse(kind, **fields):
            order.append(kind)
            self.assertEqual(staging.subtree(fields['final']['rows'], hold_path), held_rows)
            self.assertEqual(fields['baseline'], original)
            ledger.known = copy.deepcopy(fields['final'])
            ledger.journal.append(dict(operation=kind, closed=True))
        ledger.operation = input_inverse
        ledger.read = lambda label: copy.deepcopy(ledger.known)
        result = negative.restore_owned_inputs_preserving(ledger)
        self.assertFalse(result['fullBaselineRestored'])
        self.assertFalse(ledger.closed)
        self.assertEqual(staging.subtree(ledger.known['rows'], hold_path), held_rows)
        def guard_inverse(kind, final, **fields):
            self.assertFalse(ledger.key_created or ledger.url_changed)
            order.append(kind)
            ledger.known = copy.deepcopy(final)
            obj.closed_operations.add(kind)
        obj.operation = guard_inverse
        receipt = obj.return_guard_after_inputs_restored()
        self.assertEqual(order, ['restore-url', 'restore', 'hold-return', 'hold-close'])
        self.assertTrue(receipt['fullBaselineRestored'])
        self.assertEqual(ledger.baseline, original)
        self.assertEqual(staging.subtree(ledger.known['rows'], root), obj.original_guard)
        self.assertFalse(receipt['complete'])  # No business RPCs were executed by this controlled fixture.

    def test_final_proof_keeps_original_baseline_and_unowned_native_exact(self):
        obj = handle(); original = copy.deepcopy(obj.ledger.baseline)
        obj.ledger.known['rows']['/etc/config/bm_agent']['identity']['inode'] += 5
        obj.ledger.known['rows']['/usr/share/bm/keys']['identity']['ctime'] += 5
        obj.prove_original()
        self.assertTrue(obj.ledger.closed)
        self.assertEqual(obj.ledger.baseline, original)
        obj = handle(); obj.ledger.known['rows']['/usr/bin/usign']['identity']['ctime'] += 1
        with self.assertRaises(ValueError): obj.prove_original()
        self.assertFalse(obj.ledger.closed)
        obj = handle(); obj.ledger.known['rows']['/etc/bm/packages']['identity']['ctime'] += 1
        with self.assertRaises(ValueError): obj.prove_original()

    def test_cleanup_complete_cannot_promote_unexecuted_business_case(self):
        obj = handle()
        receipt = obj.return_guard_after_inputs_restored()
        self.assertTrue(receipt['cleanupComplete'])
        self.assertTrue(receipt['fullBaselineRestored'])
        self.assertFalse(receipt['complete'])
        self.assertFalse(receipt['negative'])

    def test_fixed_capabilities_and_declared_request_order(self):
        for operation in ('apply', 'restore', 'current-move', 'prune', 'stagefault', 'guardhold'):
            with self.subTest(operation=operation), self.assertRaises(ValueError): staging.operation_program(dict(operation=operation))
        source = staging.native_source()
        self.assertEqual(source.count('let input=fs.stdin.read(2097153);'), 1)
        self.assertIn('function scan(nonce)', source)
        self.assertNotIn('scan(req.nonce)', source[:source.index('let req=json(input);')])
        self.assertNotIn('/etc/bm/packages/current', source)
        self.assertNotIn('/etc/bm/packages/previous', source)
        self.assertIn('MAX_ENTRIES=2048, MAX_LEAF=16777216, MAX_TOTAL=33554432, MAX_DEPTH=12', source)
        with self.assertRaises(ValueError): staging.observe_program(BOOT, '../unowned')
        with self.assertRaises(ValueError): staging.operation_program(dict(operation='stage-create', huge='x'*(2 << 20)))

    def test_private_or_malformed_inputs_refuse_before_any_command(self):
        import package_signed_negative as negative
        key_id = negative.TRUSTED_KEY_ID
        def packet(length):
            return b'untrusted comment: controlled fixture\n' + base64.b64encode(
                b'Ed'+bytes.fromhex(key_id)+b'x'*(length-10)) + b'\n'
        positive = {}; packages = []
        for name in sorted(negative.PORTABLE):
            filename = name+'-3.0.1-r1.apk'; data = name.encode(); positive[filename] = data
            packages.append(dict(name=name, version='3.0.1', file=filename, arch='all', configSchema=3,
                size=len(data), sha256=staging.signed.digest(data)))
        positive['bm-packages.json'] = encoded(dict(manifestSchema=2, apiVersion=4, release='3.0.1',
            minAgentVersion='3.0.0', packages=packages))
        positive['bm-packages.json.sig'] = packet(74)
        inputs = dict(request=dict(part='last4-staging', nonce=NONCE, expectedKeyId=key_id),
            bodies=dict(publicKey=packet(42)), cases=dict(positive=positive))
        for change in ('secret-key', 'secret-signature', 'truncated-signature', 'wrong-apk'):
            obj = handle(); ledger = obj.ledger; current = copy.deepcopy(inputs)
            if change == 'secret-key': current['bodies']['publicKey'] = packet(104)
            elif change == 'secret-signature': current['cases']['positive']['bm-packages.json.sig'] = packet(104)
            elif change == 'truncated-signature': current['cases']['positive']['bm-packages.json.sig'] = packet(42)
            else: current['cases']['positive'][packages[0]['file']] += b'changed'
            ledger.idle = obj.idle; ledger.inputs = current; ledger.mirror = obj.mirror
            ledger.key_created = ledger.url_changed = True
            ledger.command = lambda *a, **kw: self.fail('input refusal must precede any command')
            with self.subTest(change=change), patch.object(negative, 'validate_baseline'), self.assertRaises(ValueError):
                staging.run_staging(obj.session, obj.idle, current, ledger, obj.mirror)
            self.assertNotIn('signedStaging', obj.session.row)


class StagingNativeTests(unittest.TestCase):
    """Actual fs/CAS only; no imports or fakes of product RPC implementations."""
    def setUp(self):
        binary = os.environ.get('UCODE_BIN') or shutil.which('ucode')
        self.assertTrue(binary, 'actual qualified UCODE_BIN required; no silent native skip')
        self.runtime = [binary]
        if os.environ.get('UCODE_FS_DIR'): self.runtime += ['-L', os.environ['UCODE_FS_DIR']+'/*.so']
        self.temp = tempfile.TemporaryDirectory(prefix='bm-staging-native-')
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        self.kit = pathlib.Path('/tmp')/('bm-rig-transition-'+str(time.time_ns()))
        self.kit.mkdir(mode=0o700)
        self.addCleanup(shutil.rmtree, self.kit)
        for name in ('signed-state.tar.gz', 'trial.pub'):
            path = self.kit/name; path.write_bytes(b'controlled '+name.encode()); path.chmod(0o600)
        self.paths = ['/etc/config/bm_agent', '/usr/share/bm/keys', '/etc/bm/packages',
            '/etc/bm/state', staging.SNAPSHOTS, '/usr/bin/usign', '/usr/lib/ucode/bmfast.so']
        for name in self.paths:
            path = self.local(name); path.parent.mkdir(parents=True, exist_ok=True)
            if name in ('/etc/config/bm_agent', '/usr/bin/usign', '/usr/lib/ucode/bmfast.so'):
                path.write_bytes(b'controlled '+name.encode()); path.chmod(0o600)
            else: path.mkdir(mode=0o700)
        self.boot = pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        self.source = self.project(staging.native_source())
        self.core = self.source[:self.source.index('let input=fs.stdin.read(2097153);')]
        self.initial = self.scan()

    def local(self, path):
        return self.root/path.lstrip('/')

    def project(self, source):
        # Test-only namespace/identity projection; retain all CAS and resource checks.
        names = sorted(self.paths + ['/etc/bm/signature-check-', '/etc/bm/state/guard.json'], key=len, reverse=True)
        source = re.sub('|'.join(re.escape(name) for name in names),
            lambda match: self.local(match[0]).as_posix(), source)
        source = source.replace("trim(text('/proc/sys/kernel/hostname',256))=='bm-upgrade-acceptance'", 'true')
        source = source.replace('uid===0', 'uid==='+str(os.getuid())).replace('gid===0', 'gid==='+str(os.getgid()))
        return source

    def run_ucode(self, source):
        return subprocess.run([*self.runtime, '--', '-'], input=source.encode(), capture_output=True, timeout=20)

    def scan(self):
        code = self.core + 'printf("%J\\n",scan("'+NONCE+'"));'
        result = self.run_ucode(code)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return staging.signed.decode(result.stdout)

    def kit_rows(self):
        code = self.core + 'let rows={};for(let name in ["signed-state.tar.gz","trial.pub"]){let p='+json.dumps(self.kit.as_posix())+'+"/"+name;rows[name]={identity:stamp(seen(p)),sha256:hash(p)};}printf("%J\\n",rows);'
        result = self.run_ucode(code)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return staging.signed.decode(result.stdout)

    def operate(self, kind, current, final, kit_rows=None, **fields):
        request = dict(schema=1, operation=kind, nonce=NONCE, boot=self.boot,
            kit=dict(path=self.kit.as_posix(), rows=self.kit_rows() if kit_rows is None else kit_rows),
            expected=current, final=final, **fields)
        code = self.source.replace('let input=fs.stdin.read(2097153);', 'let input='+json.dumps(json.dumps(request))+';')
        return self.run_ucode(code)

    def test_actual_producer_ordered_kit_and_census_round_trip(self):
        # KIT metadata serializes type last; scan/stamp serializes it first.
        # Reverse nested census objects too, preserving ordered names arrays.
        def reordered(value):
            if isinstance(value, dict): return {key: reordered(value[key]) for key in reversed(value)}
            if isinstance(value, list): return [reordered(item) for item in value]
            return value
        kit = self.kit_rows()
        for row in kit.values():
            identity = row['identity']
            row['identity'] = {key: value for key, value in identity.items() if key != 'type'}
            row['identity']['type'] = identity['type']
        current = self.scan(); rows = copy.deepcopy(current['rows'])
        path = self.local(staging.STAGED).as_posix()
        data = ('bm-rig-staging-refusal-'+NONCE+'\n').encode()
        rows[path] = file(data); rows[path]['identity'].update(uid=os.getuid(), gid=os.getgid())
        final = staging.census(staging.members_with_names(rows))
        result = self.operate('stage-create', reordered(current), reordered(final), kit_rows=kit)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        created = staging.signed.decode(result.stdout)['closing']
        self.assertEqual(self.local(staging.STAGED).read_bytes(), data)
        rows = copy.deepcopy(created['rows']); del rows[path]
        result = self.operate('stage-remove', reordered(created),
            reordered(staging.census(staging.members_with_names(rows))), kit_rows=kit)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        self.assertFalse(self.local(staging.STAGED).exists())

    def test_actual_kit_refuses_every_native_field_missing_extra_and_type_drift(self):
        original = self.kit_rows()
        identity = original['trial.pub']['identity']
        changes = []
        for key, value in identity.items():
            for kind in ('changed', 'missing', 'type'):
                changed = copy.deepcopy(original); target = changed['trial.pub']['identity']
                if kind == 'missing': del target[key]
                elif kind == 'type': target[key] = str(value) if not isinstance(value, str) else 1
                elif key == 'dev': target[key]['minor'] += 1
                else: target[key] = value+'-changed' if isinstance(value, str) else value+1
                changes.append((key+'-'+kind, changed))
        for part in ('major', 'minor'):
            for kind in ('changed', 'missing', 'type'):
                changed = copy.deepcopy(original); target = changed['trial.pub']['identity']['dev']
                if kind == 'missing': del target[part]
                elif kind == 'type': target[part] = str(target[part])
                else: target[part] += 1
                changes.append(('dev-'+part+'-'+kind, changed))
        for nested in (False, True):
            changed = copy.deepcopy(original); target = changed['trial.pub']['identity']
            if nested: target = target['dev']
            target['unknown'] = None; changes.append(('unknown-'+str(nested), changed))
        changed = copy.deepcopy(original); changed['trial.pub']['sha256'] = 'f'*64
        changes.append(('body-hash', changed))
        for label, kit in changes:
            with self.subTest(label=label):
                result = self.operate('stage-create', self.initial, self.initial, kit_rows=kit)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b'immutable added kit native/body', result.stderr)
                self.assertFalse(self.local(staging.STAGED).exists())

    def test_actual_opening_refuses_body_membership_and_array_order_drift(self):
        current = self.scan(); file_path = self.local('/etc/config/bm_agent').as_posix()
        parent_path = self.local('/etc/bm/packages').as_posix()
        changes = []
        for key in ('bytes', 'sha256'):
            changed = copy.deepcopy(current); changed['rows'][file_path][key] = 0 if key == 'bytes' else 'f'*64
            changes.append((key, changed))
            changed = copy.deepcopy(current); del changed['rows'][file_path][key]
            changes.append(('missing-'+key, changed))
        changed = copy.deepcopy(current); changed['rows'][file_path]['unknown'] = None
        changes.append(('unknown-row-field', changed))
        changed = copy.deepcopy(current); changed['rows'][parent_path]['names'] = ['foreign']
        changes.append(('directory-membership', changed))
        for label, expected in changes:
            with self.subTest(label=label):
                result = self.operate('stage-create', expected, current)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b'entire known opening CAS', result.stderr)
                self.assertFalse(self.local(staging.STAGED).exists())
        result = self.run_ucode(self.core+"check(!same(['a','b'],['b','a']),'array order preserved');")
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))

    def test_actual_stage_create_remove_and_protected_census(self):
        current = self.scan(); rows = copy.deepcopy(current['rows'])
        path = self.local(staging.STAGED).as_posix()
        data = ('bm-rig-staging-refusal-'+NONCE+'\n').encode()
        rows[path] = file(data); rows[path]['identity'].update(uid=os.getuid(), gid=os.getgid())
        final = staging.census(staging.members_with_names(rows))
        result = self.operate('stage-create', current, final)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        created = staging.signed.decode(result.stdout)['closing']
        self.assertEqual(self.local(staging.STAGED).read_bytes(), data)
        rows = copy.deepcopy(created['rows']); del rows[path]
        result = self.operate('stage-remove', created, staging.census(staging.members_with_names(rows)))
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        self.assertFalse(self.local(staging.STAGED).exists())
        final = staging.signed.decode(result.stdout)['closing']['rows']
        for name, row in current['rows'].items():
            if name != self.local('/etc/bm/packages').as_posix(): self.assertEqual(final[name], row)

    def test_actual_guard_hold_move_return_close_preserves_native_leaves(self):
        root = self.local(staging.SNAPSHOTS+'/'+GUARD)
        root.mkdir(mode=0o700); (root/'meta.json').write_bytes(b'qualified test source'); (root/'meta.json').chmod(0o600)
        current = self.scan(); original = staging.subtree(current['rows'], root.as_posix())
        held = self.local('/etc/bm/signature-check-'+NONCE)
        rows = copy.deepcopy(current['rows']); rows[held.as_posix()] = directory()
        rows[held.as_posix()]['identity'].update(uid=os.getuid(), gid=os.getgid())
        result = self.operate('hold-start', current, staging.census(rows), guardId=GUARD, members=original)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        current = staging.signed.decode(result.stdout)['closing']
        for kind, source, destination in (('hold-move', root, held/'guard'), ('hold-return', held/'guard', root)):
            members = staging.subtree(current['rows'], source.as_posix()); rows = copy.deepcopy(current['rows'])
            for name in members: del rows[name]
            for name, row in members.items(): rows[destination.as_posix()+name[len(source.as_posix()):]] = row
            result = self.operate(kind, current, staging.census(staging.members_with_names(rows)), guardId=GUARD, members=members)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
            current = staging.signed.decode(result.stdout)['closing']
            for name, row in members.items():
                if name != source.as_posix(): self.assertEqual(current['rows'][destination.as_posix()+name[len(source.as_posix()):]], row)
        rows = copy.deepcopy(current['rows']); rows[held.as_posix()] = dict(absent=True)
        result = self.operate('hold-close', current, staging.census(rows))
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        self.assertFalse(held.exists())
        self.assertEqual(self.scan()['rows'][root.as_posix()+'/meta.json'], original[root.as_posix()+'/meta.json'])

    def test_actual_unknown_opening_and_symlink_refuse_without_write(self):
        current = self.scan(); bad = copy.deepcopy(current)
        provider = self.local('/usr/bin/usign').as_posix(); bad['rows'][provider]['sha256'] = '0'*64
        result = self.operate('stage-create', bad, bad)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.local(staging.STAGED).exists())
        self.local(staging.STAGED).symlink_to(self.local('/usr/bin/usign'))
        result = self.operate('stage-remove', current, current)
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(self.local(staging.STAGED).is_symlink())

    def test_actual_owned_snapshot_remove_refuses_foreign_members(self):
        root = self.local(staging.SNAPSHOTS+'/'+NEW)
        root.mkdir(mode=0o700); (root/'meta.json').write_bytes(b'owned returned fixture'); (root/'meta.json').chmod(0o600)
        current = self.scan(); members = staging.subtree(current['rows'], root.as_posix())
        rows = {name: row for name, row in current['rows'].items() if name not in members}
        final = staging.census(staging.members_with_names(rows))
        partial = copy.deepcopy(members); partial.pop(root.as_posix()+'/meta.json')
        result = self.operate('snapshot-remove', current, final, guardId=GUARD, snapshotId=NEW, members=partial)
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue((root/'meta.json').exists())
        result = self.operate('snapshot-remove', current, final, guardId=GUARD, snapshotId=NEW, members=members)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        self.assertFalse(root.exists())

    def test_ucode_collector_refuses_unknown_process_and_rpc_fixture(self):
        # Executes the exact production collector/call predicates in real ucode.
        # Only filesystem/RPC replies are controlled; this is no live guard proof.
        collector = staging.OBSERVE[staging.OBSERVE.index("let processes=fs.lsdir('/proc');"):
            staging.OBSERVE.index('let job=')]
        caller = staging.OBSERVE[staging.OBSERVE.index('function call('):staging.OBSERVE.index('function record(')]
        fixtures = [
            (dict(processes=['123'], raw=None, live=True, rpc={}), False),
            (dict(processes=['123'], raw='x'*4097, live=True, rpc={}), False),
            (dict(processes=None, raw='', live=True, rpc={}), False),
            (dict(processes={}, raw='', live=True, rpc={}), False),
            (dict(processes=['123'], raw=None, live=False, rpc={}), True),
            (dict(processes=['123'], raw='ordinary\0argv\0', live=True, rpc={}), True),
            (dict(processes=[], raw='', live=False, rpc=None), False),
            (dict(processes=[], raw='', live=False, rpc={}, error=7), False),
        ]
        for fixture, allowed in fixtures:
            code = 'let fixture='+json.dumps(fixture)+';\n'+r'''
function check(ok,why){if(!ok)die(why);}
let fs={lsdir:function(path){check(path=='/proc','fixed proc fixture');return fixture.processes;},
 readfile:function(path,cap){check(cap==4097,'exact argv reader bound');return fixture.raw;}};
function seen(path){return fixture.live?{type:'directory'}:null;}
let bus={call:function(o,m,a){return fixture.rpc;},error:function(clear){return fixture.error||0;}};
''' + caller + "let value=call('bm.agent','guard_status',{});\n" + collector + "printf('%J\\n',{timers:timers});"
            result = self.run_ucode(code)
            with self.subTest(fixture=fixture):
                self.assertEqual(result.returncode == 0, allowed, result.stderr.decode(errors='replace'))


if __name__ == '__main__':
    unittest.main()
