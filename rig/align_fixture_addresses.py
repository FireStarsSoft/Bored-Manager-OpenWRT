#!/usr/bin/env python3
"""Plan or explicitly align owned scale-client IPv4 addresses after fresh DHCP.

This is ordinary HOST fixture maintenance. It never retires a namespace,
changes a guest configuration, repairs an unknown object or accepts traffic.
An interrupted operation remains incomplete and is never automatically undone.
"""
import copy
import base64
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import stat
import sys
import time


def bootstrap_source():
    """CLI authority before any RIG import; only standard-library I/O here."""
    import argparse
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument('--source-manifest-sha256', required=True)
    args, _ = parser.parse_known_args()
    wanted = args.source_manifest_sha256
    if re.fullmatch('[0-9a-f]{64}', wanted) is None: raise ValueError('source manifest SHA256')
    root = pathlib.Path(__file__).absolute().parent.parent
    path = root.parent / 'source-hashes.json'
    stamp = lambda s: tuple(getattr(s, key) for key in ('st_dev', 'st_ino', 'st_mode',
        'st_nlink', 'st_uid', 'st_gid', 'st_size', 'st_mtime_ns', 'st_ctime_ns'))
    def read_checked(path, cap):
        if any(p.is_symlink() for p in (path, *path.parents)): raise ValueError('linked source path')
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > cap:
            raise ValueError('source regular/single-link/size')
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
            if stamp(os.fstat(f.fileno())) != stamp(before): raise ValueError('source opening FD')
            raw = f.read(cap+1)
            if len(raw) != before.st_size or stamp(os.fstat(f.fileno())) != stamp(before):
                raise ValueError('source full body/FD closing')
        if stamp(path.lstat()) != stamp(before): raise ValueError('source attachment closing')
        return raw
    raw = read_checked(path, 8 << 20)
    if hashlib.sha256(raw).hexdigest() != wanted: raise ValueError('source manifest hash')
    def pairs(rows):
        value = {}
        for name, digest in rows:
            if name in value: raise ValueError('duplicate source manifest member')
            value[name] = digest
        return value
    manifest = json.loads(raw, object_pairs_hook=pairs)
    if type(manifest) is not dict or not 0 < len(manifest) <= 4000: raise ValueError('full source manifest')
    for name, digest in manifest.items():
        rel = pathlib.PurePosixPath(name)
        if (not name or rel.is_absolute() or '..' in rel.parts or '\\' in name or
                type(digest) is not str or re.fullmatch('[0-9a-f]{64}', digest) is None):
            raise ValueError('source manifest member')
        if hashlib.sha256(read_checked(root/name, 32 << 20)).hexdigest() != digest:
            raise ValueError('source full hash: '+name)
    expected = {n for n in manifest if n.startswith('rig/')}; directories = {'rig'}
    for name in expected:
        directories.update(str(p) for p in pathlib.PurePosixPath(name).parents if str(p) not in ('.', ''))
    actual, actual_dirs = set(), set()
    def unread(error): raise error
    for parent, dirs, files in os.walk(root/'rig', followlinks=False, onerror=unread):
        base = pathlib.Path(parent); actual_dirs.add(base.relative_to(root).as_posix())
        if base.is_symlink() or any((base/n).is_symlink() for n in dirs): raise ValueError('linked source directory')
        actual.update((base/n).relative_to(root).as_posix() for n in files)
    if actual != expected or actual_dirs != directories: raise ValueError('full RIG membership/no extras')


# Tests import this module only after their original bounded runner has frozen
# and verified the candidate. The executable CLI verifies before ANY RIG import.
if __name__ == '__main__':
    bootstrap_source()
    # -I deliberately excludes the script directory. Add only the directory
    # whose complete contents were authenticated above, after verification.
    sys.path.insert(0, str(pathlib.Path(__file__).absolute().parent))

import transport_clients as original

LAN = ipaddress.ip_interface('10.10.0.1/21')
PLAN_PHASE = 'ready-address-alignment-plan'


def need(ok, why):
    if not ok:
        raise ValueError('fixture address alignment: ' + why)


def same(first, second):
    return original._retirement_equal(first, second)


def plain(value):
    return json.loads(json.dumps(value, allow_nan=False))


def historical_rows(recorded):
    """The old boot is historical identity evidence, never current authority."""
    from dhcp_wire import verified_clients
    boot = recorded.get('guestBootId')
    need(type(boot) is str and re.fullmatch(r'[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}', boot),
         'historical complete wire boot')
    rows = recorded.get('clients')
    need(type(rows) is list, 'historical wire rows')
    # This reuses all original ACK shape/uniqueness predicates. The supplied
    # pairs authenticate historical internal correspondence only, not leases.
    pairs = {(r.get('mac'), r.get('ip')) for r in rows if type(r) is dict}
    return verified_clients(recorded, LAN, boot, 1000, pairs)


def identities(markers, fresh, old_rows, expected_indices):
    result = original.retirement_identities(markers, fresh, LAN)
    historical = {original.client_identity(r, LAN)['index']: original.client_identity(r, LAN)
                  for r in old_rows}
    need(set(historical) == set(range(1, 1001)) and same(result['old'], historical),
         'full original marker-to-historical-ACK correspondence')
    need(type(expected_indices) is list and expected_indices == sorted(set(expected_indices))
         and expected_indices and all(type(i) is int and 1 <= i <= 1000 for i in expected_indices),
         'explicit sorted affected indices')
    need(result['affected'] == expected_indices, 'exact explicitly admitted IP-only affected set')
    need({result['old'][i]['ip'] for i in expected_indices} ==
         {result['fresh'][i]['ip'] for i in expected_indices}, 'closed IPv4 permutation only')
    return result


def route_rows(value, identity):
    """Only the ordinary default and kernel-derived IPv4 routes are admitted."""
    rows = value['routes']
    defaults = []
    for row in rows:
        need(type(row) is dict, 'typed IPv4 route')
        if row.get('dst') == 'default':
            need(row == dict(dst='default', gateway=identity['gateway'], dev='eth0', flags=[]),
                 'no explicit default source or unknown route attributes')
            need(row.get('gateway') == identity['gateway'] and row.get('dev') == 'eth0',
                 'declared default route')
            defaults.append(row)
        else:
            need(row.get('protocol') == 'kernel' and 'src' not in row and
                 set(row) <= {'type', 'dst', 'dev', 'protocol', 'scope', 'prefsrc', 'table', 'flags'}
                 and row.get('flags', []) == [],
                 'only exact ordinary kernel-derived routes')
    need(len(defaults) == 1, 'one original default route')
    return defaults[0]


def mapped_client(before, old, new):
    """Expected kernel IP-derived fields only; no route command is authorized."""
    value = copy.deepcopy(before)
    for row in value['addresses']:
        if row['ifname'] == 'eth0':
            inet = [a for a in row['addr_info'] if a.get('family') == 'inet']
            need(len(inet) == 1 and inet[0]['local'] == old['ip'], 'single original IPv4')
            inet[0]['local'] = new['ip']
            # The admitted change is an IP permutation within the same subnet;
            # broadcast/prefix/label/flags/lifetimes must remain unchanged.
    for row in value['routes']:
        if row.get('prefsrc') == old['ip']:
            row['prefsrc'] = new['ip']
        if row.get('dst') == old['ip']:
            row['dst'] = new['ip']
    return value


def absent_client(before, old):
    """Observed kernel effect: sole IPv4, derived routes AND default disappear."""
    value = copy.deepcopy(before)
    for row in value['addresses']:
        if row['ifname'] == 'eth0':
            row['addr_info'] = [a for a in row['addr_info'] if a.get('family') != 'inet']
    value['routes'] = [r for r in value['routes']
                       if not (r.get('dev') == 'eth0' and
                               (r.get('protocol') == 'kernel' or r.get('dst') == 'default'))]
    return value


def added_client(before, old, new):
    """Observed add regenerates IP-derived routes but not the static default."""
    value = mapped_client(before, old, new)
    value['routes'] = [r for r in value['routes'] if r.get('dst') != 'default']
    return value


def client_equal(first, second):
    return original.retirement_client_equal(first, second)


def plan(io):
    io.before_write()  # Fresh read-only authority; this performs no HOST write.
    markers, pins = io.markers()
    ids = identities(markers, io.fresh, io.old_rows, io.expected_indices)
    tree = io.tree(markers, ids['old'])
    clients = {}
    for index, identity in ids['old'].items():
        io.guard()
        value = io.client(identity, tree)
        route_rows(value, identity)
        clients[index] = value
    closing_markers, closing_pins = io.markers()
    need(same(markers, closing_markers) and same(pins, closing_pins), 'full marker census closing')
    original.retirement_protected_tree(io.tree(markers, ids['old']), tree, set())
    io.before_write()
    return plain(dict(schema=1, phase=PLAN_PHASE, complete=True, context=io.context,
                      identities=ids, markerPins=pins, tree=tree, clients=clients,
                      scope='ordinary address-only HOST fixture plan; no traffic or guest writes'))


def decode_plan(raw):
    need(type(raw) is bytes and 0 < len(raw) <= 8 << 20, 'bounded plan bytes')
    def pairs(rows):
        result = {}
        for k, v in rows:
            need(k not in result, 'duplicate plan key')
            result[k] = v
        return result
    def invalid(value):
        raise ValueError('nonfinite plan value: ' + value)
    wire = json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)
    need(type(wire) is dict and set(wire) == {'schema', 'format', 'payload'} and
         type(wire['schema']) is int and wire['schema'] == 1 and
         wire['format'] == 'address-alignment-original-context-codec-v1', 'address plan envelope')
    # The existing bounded context-pool codec is a storage representation,
    # not retirement authority. Its inner phase is changed only for that codec.
    packed = (json.dumps(wire['payload'], separators=(',', ':'), allow_nan=False)+'\n').encode()
    value = original.retirement_plan_decode(packed)
    value['phase'] = PLAN_PHASE
    need(type(value) is dict and set(value) == {'schema', 'phase', 'complete', 'context',
         'identities', 'markerPins', 'tree', 'clients', 'scope'} and type(value['schema']) is int
         and value['schema'] == 1 and value['phase'] == PLAN_PHASE and value['complete'] is True,
         'exact complete address plan domain')
    for table in (value['clients'], value['identities'].get('old'), value['identities'].get('fresh')):
        need(type(table) is dict and set(table) == {str(i) for i in range(1, 1001)},
             'full1000 numbered plan maps')
    return value


def encode_plan(value):
    need(value.get('phase') == PLAN_PHASE and value.get('complete') is True,
         'address plan encoding domain')
    inner = copy.deepcopy(value); inner['phase'] = 'ready-retirement-plan'
    encoded = original.retirement_plan_encode(inner)
    wire = dict(schema=1, format='address-alignment-original-context-codec-v1', payload=json.loads(encoded))
    raw = (json.dumps(wire, ensure_ascii=False, separators=(',', ':'), allow_nan=False)+'\n').encode()
    need(len(raw) <= 8 << 20, 'bounded encoded address plan')
    return raw


def plan_equal(first, second):
    a, b = copy.deepcopy(first), copy.deepcopy(second)
    for value in (a, b):
        value['clients'] = {str(k): original.retirement_client_projection(v)
                            for k, v in value['clients'].items()}
    return same(a, b)


def execute(io, prepared, journal):
    before = plan(io)
    need(plan_equal(before, prepared), 'fresh full plan differs from pinned plan')
    ids = before['identities']
    affected = ids['affected']
    report = dict(schema=1, phase='address-alignment', complete=False, before=before,
                  actions=[], removed=[], added=[], published=[], recoveryAttempted=False,
                  namespaceMutation=False, guestProductWrites=False, trafficAttempted=False)
    expected_pins = copy.deepcopy(before['markerPins'])
    journal(report)
    def fence(index):
        io.guard()
        old = ids['old'][str(index)]
        original.retirement_protected_tree(io.tree_remaining(before, set()), before['tree'], set())
        io.exact_old_tree(before, set(), old)
        io.marker(old, expected_pins[old['namespace']])
        return old
    try:
        io.before_write()
        # Archive the exact old bodies and publish durable non-ready markers
        # before removing any address. No namespace or veth is retired.
        for index in affected:
            old = fence(index)
            entry = dict(index=index, old=old, fresh=ids['fresh'][str(index)], state='archive-intent')
            report['actions'].append(entry); report['activeIndex'] = index; journal(report)
            entry['archivedMarker'] = io.archive_copy(old, expected_pins[old['namespace']])
            entry['state'] = 'mark-nonready-intent'; journal(report)
            pending = dict(identity=old, state='address-aligning', planSha256=io.plan_sha256)
            expected_pins[old['namespace']] = io.publish_marker(old, expected_pins[old['namespace']], pending)
            entry['pendingMarker'] = expected_pins[old['namespace']]
            entry['state'] = 'nonready'; journal(report)
        for index in affected:
            old = fence(index); entry = next(r for r in report['actions'] if r['index'] == index)
            report['activeIndex'] = index
            sample = io.client(old, before['tree'])
            need(client_equal(sample, before['clients'][str(index)]), 'old client changed before address removal')
            entry['state'] = 'remove-ip-intent'; journal(report)
            io.address('del', old)
            entry['state'] = 'remove-ip-returned'; journal(report)
            io.phase_client(old, before['tree'], absent_client(before['clients'][str(index)], old))
            report['removed'].append(index); entry['state'] = 'old-ip-absent'; journal(report)
        # Re-prove ALL absence immediately before the first add. No collision
        # can be resolved by one-at-a-time replacement of a permutation.
        for index in affected:
            old = fence(index)
            io.phase_client(old, before['tree'], absent_client(before['clients'][str(index)], old))
        need(report['removed'] == affected, 'all admitted old IPs removed before add')
        io.before_write()
        for index in affected:
            old = fence(index); new = ids['fresh'][str(index)]
            entry = next(r for r in report['actions'] if r['index'] == index)
            report['activeIndex'] = index
            entry['state'] = 'add-ip-intent'; journal(report)
            io.address('add', new)
            entry['state'] = 'add-ip-returned'; journal(report)
            io.phase_client(new, before['tree'], added_client(before['clients'][str(index)], old, new))
            entry['state'] = 'new-ip-without-default-verified'; journal(report)
            entry['state'] = 'restore-default-intent'; journal(report)
            io.restore_default(new, route_rows(before['clients'][str(index)], old))
            entry['state'] = 'restore-default-returned'; journal(report)
            actual = io.client(new, before['tree'])
            need(client_equal(actual, mapped_client(before['clients'][str(index)], old, new)),
                 'new client differs beyond admitted IP-derived fields')
            report['added'].append(index); entry['state'] = 'new-ip-verified'; journal(report)
        for index in affected:
            old = fence(index); new = ids['fresh'][str(index)]
            actual = io.client(new, before['tree'])
            need(client_equal(actual, mapped_client(before['clients'][str(index)], old, new)),
                 'new client changed before ready publication')
            entry = next(r for r in report['actions'] if r['index'] == index)
            report['activeIndex'] = index
            entry['state'] = 'ready-marker-intent'; journal(report)
            expected_pins[old['namespace']] = io.publish_marker(old, expected_pins[old['namespace']],
                                                              dict(identity=new, state='ready'))
            entry['readyMarker'] = expected_pins[old['namespace']]
            report['published'].append(index); entry['state'] = 'ready'; journal(report)
        report.update(after=final_snapshot(io, before, expected_pins), operationComplete=True)
        journal(report)
        return report
    except BaseException as error:
        report['error'] = type(error).__name__ + ': ' + str(error)
        try:
            journal(report)
        except BaseException as secondary:
            error.add_note('address alignment failure publication: ' + str(secondary))
        raise


def final_snapshot(io, before, expected_pins):
    """The original final full1000 predicates, shared by execute and read-only proof."""
    ids = before['identities']; affected = ids['affected']
    io.before_write()
    markers, after_pins = io.markers()
    closing_ids = original.retirement_identities(markers, io.fresh, LAN)
    need(closing_ids['affected'] == [], 'all fresh marker identities')
    original.retirement_protected_tree(io.tree(markers, closing_ids['old']), before['tree'], set())
    after_clients = {}
    for index in range(1, 1001):
        io.guard(); key = str(index)
        actual = io.client(closing_ids['old'][index], before['tree'])
        expected = (mapped_client(before['clients'][key], ids['old'][key], ids['fresh'][key])
                    if index in affected else before['clients'][key])
        need(client_equal(actual, expected), 'full1000 final client correspondence')
        after_clients[key] = actual
    need(same(after_pins, expected_pins), '997/leaf markers exact and published3 native pins')
    again, again_pins = io.markers()
    need(same(markers, again) and same(after_pins, again_pins), 'final marker closing census')
    io.before_write()
    return dict(schema=1, phase=PLAN_PHASE, complete=True, context=before['context'],
                identities=closing_ids, markerPins=after_pins, clients=after_clients,
                tree=before['tree'], scope=before['scope'])


def verify_completed(io, before, marker_proof, prior_result, previous_source_sha256):
    """Collect current completion evidence; never mutate a fixture or old journal."""
    affected = before['identities']['affected']
    need(type(prior_result) is dict and type(prior_result.get('schema')) is int
         and prior_result['schema'] == 1
         and prior_result.get('phase') == 'address-alignment'
         and prior_result.get('complete') is False
         and prior_result.get('operationComplete') is False
         and prior_result.get('error') == 'ValueError: artifact reserve exhausted before read'
         and all(prior_result.get(k) == affected for k in ('removed', 'added', 'published'))
         and prior_result.get('snapshots', {}).get('before', {}).get('sha256') == io.saved_plan_pin['sha256'],
         'retained exact failed execution/before lineage; all admitted actions published')
    need(type(marker_proof) is dict and type(marker_proof.get('schema')) is int
         and marker_proof['schema'] == 1, 'typed retained current marker proof')
    need(marker_proof.get('qemuEpoch') == io.qemu == before['context']['qemu'],
         'saved/current marker proof same QEMU epoch')
    saved_context, current_context = copy.deepcopy(before['context']), copy.deepcopy(io.context)
    previous_source = saved_context.pop('sourceManifestSha256', None)
    current_source = current_context.pop('sourceManifestSha256', None)
    need(previous_source == previous_source_sha256
         and type(previous_source) is str and re.fullmatch('[0-9a-f]{64}', previous_source)
         and type(current_source) is str and re.fullmatch('[0-9a-f]{64}', current_source),
         'explicit saved/current independently pinned source manifests')
    need(same(saved_context, current_context), 'saved/current full protected context')
    need(before['identities']['affected'] == io.expected_indices,
         'saved exact admitted affected indices')
    old = {str(original.client_identity(r, LAN)['index']): original.client_identity(r, LAN)
           for r in io.old_rows}
    fresh = {str(original.client_identity(r, LAN)['index']): original.client_identity(r, LAN)
             for r in io.fresh}
    need(same(old, before['identities']['old']) and same(fresh, before['identities']['fresh']),
         'saved historical/current full1000 identity correspondence')
    values, pins = marker_proof.get('values'), marker_proof.get('pins')
    need(type(values) is dict and type(pins) is dict
         and set(values) == set(pins) == set(before['markerPins']),
         'exact retained1003 marker membership')
    affected_names = {old[str(i)]['namespace'] for i in io.expected_indices}
    need(all(pins[name] == pin for name, pin in before['markerPins'].items()
             if name not in affected_names), '997 clients plus three bridge marker pins unchanged')
    for index in io.expected_indices:
        identity = fresh[str(index)]
        need(values[identity['namespace']] == dict(identity=identity, state='ready'),
             'three retained READY marker identities')
    actual_values, actual_pins = io.markers()
    need(same(actual_values, values) and same(actual_pins, pins),
         'current complete marker values/full native pins equal retained proof')
    after = final_snapshot(io, before, pins)
    after['context'] = plain(io.context)
    return dict(schema=1, phase='address-alignment-readonly-completion', complete=False,
        verificationComplete=True, after=after,
        sourceTransition=dict(savedManifestSHA256=previous_source, currentManifestSHA256=current_source),
        readOnly=True, namespaceMutation=False, fixtureMutations=False, guestProductWrites=False, trafficAttempted=False,
        oldFailureRewritten=False, finalClosingRequired=True)


class Journal:
    """Original artifact/aggregate limits; directory-fsynced durable phases."""
    def __init__(self, out):
        self.out = pathlib.Path(out); self.used = 0; self.snapshots = {}
        self.record_ledgers = []
        (self.out / 'actions').mkdir(mode=0o700)

    def write(self, path, value, cap):
        pooled = path.name in ('plan.json', 'before.json', 'after.json')
        raw = (encode_plan(value) if pooled else
               (json.dumps(value, ensure_ascii=False, separators=(',', ':'), allow_nan=False)+'\n').encode())
        need(len(raw) <= cap and self.used + len(raw) <= 32 << 20, 'artifact/aggregate journal budget')
        self.used += len(raw)
        durable_json(path, json.loads(raw))
        need(path.read_bytes() == raw, 'durable journal body correspondence')
        return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())

    @staticmethod
    def join_records(descriptor):
        """Strictly reassemble the original UTF-8 ledger, including split codepoints."""
        from host_underlay import read_file
        need(descriptor.get('complete') is True, 'complete retained command ledger')
        parts = []; offset = 0
        for index, row in enumerate(descriptor['chunks']):
            raw, pin = read_file(row['path'], 1 << 20)
            need(pin['sha256'] == row['sha256'] and pin['bytes'] == row['bytes'], 'command chunk full pin')
            value = json.loads(raw)
            need(set(value) == {'schema', 'encoding', 'offset', 'rawBytes', 'base64'} and
                 value['schema'] == 1 and value['encoding'] == 'base64' and
                 row['index'] == index and value['offset'] == row['offset'] == offset,
                 'ordered exact command chunk domain')
            block = base64.b64decode(value['base64'], validate=True)
            need(len(block) == value['rawBytes'] == row['rawBytes'] and
                 hashlib.sha256(block).hexdigest() == row['rawSha256'], 'command chunk exact bytes')
            parts.append(block); offset += len(block)
        joined = b''.join(parts)
        need(offset == descriptor['rawBytes'] and hashlib.sha256(joined).hexdigest() == descriptor['sha256'],
             'whole ordered command ledger bytes')
        rows = json.loads(joined.decode('utf-8'))
        need(type(rows) is list and len(rows) == descriptor['recordCount'], 'whole command record count')
        return joined

    def record_chunks(self, label, rows, *, allow_partial=False):
        """Storage only: preserve the exact original JSON ledger within existing caps.

        Byte fragmentation avoids inventing a per-record cap or splitting UTF-8
        by characters. Base64 is decoded only after exact ordered-byte joins.
        Identical success/failure ledgers reuse the same immutable chunk files.
        A failed write is retained as incomplete, never retried or called closed.
        """
        need(type(rows) is list and re.fullmatch('[a-z-]{1,32}', label), 'command ledger domain')
        raw = json.dumps(rows, ensure_ascii=False, separators=(',', ':'), allow_nan=False).encode('utf-8')
        need(len(raw) <= 32 << 20, 'original aggregate ledger byte bound')
        for cached_raw, descriptor in self.record_ledgers:
            if raw == cached_raw:
                if not descriptor['complete']:
                    if not allow_partial:
                        error = ValueError('previous command chunk retention incomplete')
                        error.retainedCommandLedger = copy.deepcopy(descriptor)
                        raise error
                    return copy.deepcopy(descriptor)
                try:
                    need(self.join_records(descriptor) == raw, 'cached full command ledger correspondence')
                except BaseException as error:
                    descriptor['complete'] = False
                    descriptor['error'] = type(error).__name__ + ': ' + str(error)
                    error.retainedCommandLedger = copy.deepcopy(descriptor)
                    raise
                return copy.deepcopy(descriptor)
        serial = len(self.record_ledgers)
        descriptor = dict(schema=1, representation='original-compact-UTF8-JSON-byte-stream-v1',
            recordCount=len(rows), rawBytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
            complete=False, retainedRawBytes=0, chunks=[])
        self.record_ledgers.append((raw, descriptor))
        try:
            # The JSON/base64 envelope stays under1MiB without introducing
            # an additional per-record limit. No record or field is dropped.
            size = (1 << 20)*3//4 - 1024
            for index, offset in enumerate(range(0, len(raw), size)):
                block = raw[offset:offset+size]
                value = dict(schema=1, encoding='base64', offset=offset, rawBytes=len(block),
                             base64=base64.b64encode(block).decode('ascii'))
                pin = self.write(self.out / ('%s-%02d-%04d.json' % (label, serial, index)), value, 1 << 20)
                descriptor['chunks'].append(dict(pin, index=index, offset=offset,
                    rawBytes=len(block), rawSha256=hashlib.sha256(block).hexdigest()))
                descriptor['retainedRawBytes'] += len(block)
            descriptor['complete'] = True
            need(self.join_records(descriptor) == raw, 'written full command ledger correspondence')
        except BaseException as error:
            descriptor['complete'] = False
            descriptor['error'] = type(error).__name__ + ': ' + str(error)
            error.retainedCommandLedger = copy.deepcopy(descriptor)
            raise
        return copy.deepcopy(descriptor)

    def publish_failure(self, payload):
        value = dict(payload)
        if type(value.get('hostCommands')) is list:
            try:
                value['hostCommands'] = self.record_chunks('host-commands', value['hostCommands'], allow_partial=True)
            except BaseException as error:
                # Do not retry failed chunks. Publish truthful partial storage
                # alongside the unchanged original failure, when still writable.
                attached = getattr(error, 'retainedCommandLedger', None)
                value['hostCommands'] = (copy.deepcopy(attached) if type(attached) is dict else dict(
                    complete=False, recordCount=len(value['hostCommands']), chunks=[], retainedRawBytes=0,
                    rawBytes=None, sha256=None, reason='current ledger serialization/retention UNRETAINED'))
                value['commandRetentionError'] = type(error).__name__ + ': ' + str(error)
        return self.write(self.out / 'failure.json', value, 8 << 20)

    def __call__(self, report):
        for key in ('before', 'after'):
            if key in report and key not in self.snapshots:
                self.snapshots[key] = self.write(self.out / (key + '.json'), report[key], 8 << 20)
        active = report.get('activeIndex')
        if active is not None:
            rows = [r for r in report['actions'] if r['index'] == active]
            need(type(active) is int and len(rows) == 1, 'one active action')
            self.write(self.out / 'actions' / ('%04d.json' % active), rows[0], 65536)
        head = {k: report[k] for k in ('schema', 'phase', 'complete', 'removed', 'added', 'published',
                 'recoveryAttempted', 'namespaceMutation', 'guestProductWrites', 'trafficAttempted')}
        head.update(snapshots=self.snapshots, activeIndex=active, journalBytes=self.used)
        head['operationComplete'] = report.get('operationComplete', False)
        head['finalClosingRequired'] = True
        if 'error' in report: head['error'] = report['error']
        self.write(self.out / 'result.json', head, 65536)


def fsync_directory(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)


def durable_json(path, value):
    from rig_runner import save_json
    save_json(path, value, compact=True)
    fsync_directory(path.parent)


HOST_RAW_BYTES = 48 << 20


def host_reader(out, seconds):
    """Original read code with a newtool-only finite aggregate evidence budget.

    The measured failed two-census projection is33,988,127 bytes before its
    tail and next-read reserve.48MiB leaves16,343,521 bytes of finite headroom.
    This does not guarantee fit for an unknown larger inventory. Shared32MiB,
    per-read/stdout/stderr/deadline/cleanup contracts remain unchanged.
    """
    from types import FunctionType, MethodType
    import host_underlay
    ReadCommands = host_underlay.ReadCommands
    need(host_underlay.MAX_BYTES == 32 << 20, 'unchanged shared HOST raw aggregate default')
    reader = ReadCommands(out, seconds=seconds)
    for name in ('read', 'proc_read'):
        original_function = getattr(ReadCommands, name)
        need(original_function.__module__ == host_underlay.__name__
             and original_function.__qualname__ == 'ReadCommands.' + name
             and original_function.__globals__ is vars(host_underlay)
             and original_function.__closure__ is None
             and pathlib.Path(original_function.__code__.co_filename).resolve() ==
                 pathlib.Path(host_underlay.__file__).resolve(), 'original HOST method owner/code/scope')
        scope = dict(original_function.__globals__, MAX_BYTES=HOST_RAW_BYTES)
        function = FunctionType(original_function.__code__, scope,
                                original_function.__name__, original_function.__defaults__,
                                original_function.__closure__)
        setattr(reader, name, MethodType(function, reader))
    return reader


class AlignmentIO:
    """New explicit owner; only the named original read surfaces are reused.

    ReadyRetirementIO.__init__, verify_backup, archive/delete/recreate are NEVER
    called. The ordinary fresh gzip backup contract is independent of its KIT.
    """
    root_stamp = original.ReadyRetirementIO.root_stamp
    markers = original.ReadyRetirementIO.markers
    marker_body = staticmethod(original.ReadyRetirementIO.marker_body)
    _host_tree = original.ReadyRetirementIO._host_tree
    tree = original.ReadyRetirementIO.tree
    tree_remaining = original.ReadyRetirementIO.tree_remaining
    exact_old_tree = original.ReadyRetirementIO.exact_old_tree
    marker = original.ReadyRetirementIO.marker
    client_sample = original.ReadyRetirementIO.client_sample
    client = original.ReadyRetirementIO.client
    host = original.ReadyRetirementIO.host
    remote = original.ReadyRetirementIO.remote
    call = original.ReadyRetirementIO.call
    current = original.ReadyRetirementIO.current
    current_wire = original.ReadyRetirementIO.current_wire
    reference_state = original.ReadyRetirementIO.reference_state
    ipv6_context = original.ReadyRetirementIO.ipv6_context
    refresh_ipv6_context = original.ReadyRetirementIO.refresh_ipv6_context

    def __init__(self, profile, out, lease, wire, wire_pin, old_wire, old_pin,
                 source_guard, deadline, expected_indices, plan_sha256=None):
        import importlib.util
        from host_underlay import ReadCommands, host_identity
        from sampled_ubusd_queue import qemu_epoch
        from lab_session import LabSession
        self.profile, self.out, self.lease = profile, pathlib.Path(out), lease
        self.lan, self.deadline, self.source_guard = LAN, deadline, source_guard
        self.directory = pathlib.Path(profile['rigRoot']) / 'work/transport-clients'
        self.reader = host_reader(self.out / 'host-raw', seconds=max(.01, deadline-time.monotonic()))
        self.reader.deadline = deadline; self.reader.out.mkdir(mode=0o700)
        self.report = dict(schema=1, complete=False, guestProductWrites=False, trafficAttempted=False)
        (self.out / 'guest').mkdir(mode=0o700)
        self.vm = LabSession(profile, self.out / 'guest', self.report)
        self.vm.compact_result = True
        self.counter = self.guest_bytes = 0
        self.wire, self.wire_pin, self.old_pin = wire, wire_pin, old_pin
        self.input_pins = [wire_pin, old_pin]
        self.old_rows = historical_rows(old_wire)
        self.expected_indices, self.plan_sha256 = expected_indices, plan_sha256
        self.host_identity_stamp, self.qemu = host_identity(), qemu_epoch(profile)
        self.context = dict(target={k: profile[k] for k in ('name', 'host', 'port', 'role')},
                            host=self.host_identity_stamp, qemu=self.qemu,
                            wire=wire_pin, historicalWire=old_pin, expectedIndices=expected_indices)
        for attribute, filename in (('bridge', 'host-bridge-firewall.py'), ('transport', 'transport-vm.py')):
            spec = importlib.util.spec_from_file_location('_address_alignment_' + attribute,
                    pathlib.Path(__file__).with_name(filename))
            module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
            setattr(self, attribute, module)
        self.guard(); self.vm.ownership()
        self.opening = self.current()
        self.context.update(bootId=self.opening['bootId'], configs=self.opening['configs'])
        self.fresh = self.current_wire()
        self.peer_opening = self.peer_state('opening')
        self.context['peer'] = self.peer_opening
        self.ra_context = self.ipv6_context(); self.context['ipv6'] = self.ra_context
        self.marker_root_stamp = self.root_stamp()
        self.archive_root = self.out / 'original-markers'; self.archive_root.mkdir(mode=0o700)
        self.console_backup()
        self.guard()

    def peer_state(self, stage):
        from peer_state import read_peer_state
        from host_underlay import read_file
        self.guard()
        need(stage in ('opening', 'closing') and self.deadline-time.monotonic() > 45,
             'finite original peer read and remaining budget')
        expected = [s['ip'] for s in self.reference_opening['inventory']['sessions']]
        evidence = dict(path=str(self.out / ('peer-'+stage+'.json')), stage=stage)
        self.report.setdefault('peerEvidence', {})[stage] = evidence
        value = read_peer_state(expected, pathlib.Path(self.profile['identity']).resolve().parent.parent/'work',
                                evidence=evidence)
        need(evidence.get('saved') is True and evidence.get('complete') is True
             and evidence.get('read') is True and not evidence.get('truncatedSections'),
             'complete original owned PPPoE peer evidence')
        _, pin = read_file(evidence['path'], 4 << 20)
        self.input_pins.append(pin)
        self.guard()
        return value

    def guard(self):
        from host_underlay import host_identity, read_file
        from sampled_ubusd_queue import qemu_epoch
        from rig_runner import verify_target_lock
        need(time.monotonic() < self.deadline, 'absolute1800-second operation deadline')
        verify_target_lock(self.profile, self.lease)
        self.source_guard()
        need(host_identity() == self.host_identity_stamp and qemu_epoch(self.profile) == self.qemu,
             'current HOST/QEMU epoch')
        for pin in self.input_pins:
            need(read_file(pin['path'], 8 << 20)[1] == pin, 'pinned input drift')
        if hasattr(self, 'marker_root_stamp'):
            need(self.root_stamp() == self.marker_root_stamp, 'marker directory native drift')

    def console_backup(self):
        import secrets
        from host_underlay import read_file
        from notify_ordinary_owner import verify_backup
        self.guard()
        nonce = 'BM_ADDRESS_ALIGN_' + secrets.token_hex(16)
        self.vm.console("printf '%s\\n' " + nonce, 'alignment-console',
                        seconds=min(10, max(.01, self.deadline-time.monotonic())), max_bytes=16384,
                        before_send=self.guard)
        console, console_pin = read_file(self.vm.out / 'alignment-console.console', 16384)
        need(console.count(nonce.encode()) >= 1, 'independent current console nonce')
        raw = self.remote('configuration-backup', ['/bin/tar', '-C', '/', '-czf', '-', 'etc/config'],
                          cap=8 << 20)
        digest = verify_backup(raw, self.opening)
        path = self.out / 'ordinary-configuration-backup.tar.gz'
        with path.open('xb') as f:
            os.fchmod(f.fileno(), 0o600); f.write(raw); f.flush(); os.fsync(f.fileno())
        fsync_directory(path.parent)
        _, pin = read_file(path, 8 << 20)
        need(pin['sha256'] == digest, 'verified local gzip backup')
        self.input_pins += [console_pin, pin]
        self.report['ordinaryBackup'] = dict(console=console_pin, configurationBackup=pin,
                                            verification='original ordinary verify_backup/current configs')
        durable_json(self.out / 'ordinary-backup-receipt.json', self.report['ordinaryBackup'])

    def before_write(self):
        self.guard()
        need(same(self.current(), self.opening), 'current target/jobs/configuration drift')
        need(same(self.current_wire(), self.fresh), 'fresh full DHCP/kernel mapping drift')
        self.refresh_ipv6_context()
        self.guard()

    def phase_client(self, old, tree, expected):
        raw = self.client_sample(old, tree)
        value = dict(namespace=raw['namespace'], links=raw['links'], addresses=raw['addresses'],
                     routes=raw['routes'], pids=raw['pids'], ipv6Routes=raw['ipv6_routes'],
                     ipv6Context=self.ra_context)
        need(client_equal(value, expected), 'address-removal phase differs beyond declared IPv4 kernel effects')
        return value

    def address(self, operation, identity):
        need(operation in ('del', 'add'), 'only address del/add command')
        self.host(['-n', identity['namespace'], '-4', 'addr', operation,
                   identity['ip'] + '/' + str(identity['prefix']), 'dev', 'eth0'], 16384)

    def restore_default(self, identity, captured):
        # The isolated real-kernel proof established this exact necessary
        # effect. No replace, arbitrary route arguments or inferred route.
        need(captured == dict(dst='default', gateway=identity['gateway'], dev='eth0', flags=[]),
             'only captured plain static default restoration')
        self.host(['-n', identity['namespace'], '-4', 'route', 'add', 'default',
                   'via', captured['gateway'], 'dev', 'eth0'], 16384)

    def archive_copy(self, old, expected):
        from host_underlay import read_file
        self.guard(); self.marker(old, expected)
        raw, pin = self.marker_body(self.directory / (old['namespace'] + '.json'))
        need(pin == expected, 'archive original marker CAS')
        path = self.archive_root / (old['namespace'] + '.json')
        with path.open('xb') as f:
            os.fchmod(f.fileno(), 0o600); f.write(raw); f.flush(); os.fsync(f.fileno())
        fsync_directory(path.parent)
        saved, saved_pin = read_file(path, 16384)
        need(saved == raw, 'full original marker archive body')
        self.marker(old, expected)
        return saved_pin

    def publish_marker(self, old, expected, value):
        """Fresh full preimage CAS + atomic publication under shared target lock."""
        import secrets
        self.guard(); self.marker(old, expected)
        path = self.directory / (old['namespace'] + '.json')
        temp = self.directory / ('.address-align-' + secrets.token_hex(16))
        raw = (json.dumps(value, separators=(',', ':'), allow_nan=False) + '\n').encode()
        need(len(raw) <= 16384, 'marker body cap')
        with temp.open('xb') as f:
            os.fchmod(f.fileno(), 0o600); f.write(raw); f.flush(); os.fsync(f.fileno())
        self.guard(); self.marker(old, expected)
        # No other fixture writer may hold this target lease. Retain temp on
        # any refusal; do not erase evidence or claim a kernel rename-CAS API.
        os.replace(temp, path); fsync_directory(path.parent)
        actual, pin = self.marker_body(path)
        need(actual == raw, 'published exact marker body')
        return pin


def main():
    import argparse
    import resource
    import signal
    from host_underlay import path_no_links, read_file, decode
    from rig_runner import target_lock, source_hashes
    from rig_cases import load_profile
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('profile', 'source-manifest-sha256', 'wire-clients', 'wire-clients-sha256',
                 'historical-wire', 'historical-wire-sha256', 'affected-indices', 'out'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--plan'); parser.add_argument('--plan-sha256')
    parser.add_argument('--execute', action='store_true')
    parser.add_argument('--verify-completed', action='store_true')
    for name in ('marker-proof', 'prior-result', 'previous-source-manifest'):
        parser.add_argument('--' + name); parser.add_argument('--' + name + '-sha256')
    parser.add_argument('--maintenance', action='store_true')
    parser.add_argument('--cpu-seconds', type=original.fixture_cpu_argument, default=75)
    args = parser.parse_args()
    need(os.name == 'posix' and os.getuid() == os.getgid() == 0 and args.maintenance,
         'Linux root and explicit owned TEST maintenance')
    need(not (args.execute and args.verify_completed), 'execute and read-only completion are exclusive')
    need(bool(args.plan) == bool(args.plan_sha256) == (args.execute or args.verify_completed), 'operation/hashed saved plan pair')
    for name in ('marker_proof', 'prior_result', 'previous_source_manifest'):
        need(bool(getattr(args, name)) == bool(getattr(args, name + '_sha256')) == args.verify_completed,
             'read-only completion/hashed lineage input pair: ' + name)
    for key in ('source_manifest_sha256', 'wire_clients_sha256', 'historical_wire_sha256'):
        need(re.fullmatch('[0-9a-f]{64}', getattr(args, key)), 'SHA256 argument')
    need(re.fullmatch('[1-9][0-9]{0,3}(,[1-9][0-9]{0,3})*', args.affected_indices), 'affected index syntax')
    indices = [int(v) for v in args.affected_indices.split(',')]
    need(indices == sorted(set(indices)) and indices[-1] <= 1000, 'sorted bounded admitted indices')
    cpu = original.fixture_cpu_limit(args.cpu_seconds)
    resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0)); os.umask(0o077)
    memory = re.search(r'^MemAvailable:\s+([0-9]+) kB$', pathlib.Path('/proc/meminfo').read_text(), re.M)
    need(memory and int(memory[1]) >= 2*1024*1024, 'original HOST two-GiB available floor')
    def expired(signum, frame): raise TimeoutError('address alignment original1800-second operation deadline')
    signal.signal(signal.SIGALRM, expired); signal.alarm(1800); deadline = time.monotonic() + 1800
    root = pathlib.Path(__file__).absolute().parent.parent
    manifest_path = root.parent / 'source-hashes.json'
    manifest_raw, manifest_pin = read_file(manifest_path, 8 << 20)
    need(manifest_pin['sha256'] == args.source_manifest_sha256, 'source manifest SHA')
    manifest = decode(manifest_raw); source = original._retirement_sources(root, manifest)
    tools = source_hashes(); profile = load_profile(args.profile)
    need(tuple(profile[k] for k in ('name', 'host', 'port', 'role')) ==
         ('bm-scale-s500', '127.0.0.1', 2222, 'scale') and type(profile['port']) is int,
         'fixed owned TEST VM profile')
    profile_pin = read_file(args.profile, 16384)[1]
    wire_raw, wire_pin = read_file(args.wire_clients, 8 << 20)
    old_raw, old_pin = read_file(args.historical_wire, 8 << 20)
    need(wire_pin['sha256'] == args.wire_clients_sha256 and old_pin['sha256'] == args.historical_wire_sha256,
         'full pinned current/historical wire inputs')
    plan_pin = None; prepared = None
    marker_proof = prior_result = None; completion_pins = []
    if args.verify_completed:
        values = {}
        for name in ('marker_proof', 'prior_result', 'previous_source_manifest'):
            raw, pin = read_file(getattr(args, name), 8 << 20)
            need(pin['sha256'] == getattr(args, name + '_sha256'), 'pinned completion lineage input: ' + name)
            values[name] = decode(raw); completion_pins.append(pin)
        marker_proof, prior_result = values['marker_proof'], values['prior_result']
        previous_manifest = values['previous_source_manifest']
        need(type(previous_manifest) is dict and set(previous_manifest) == set(manifest),
             'full prior/current source member correspondence')
        allowed_changes = {'rig/align_fixture_addresses.py', 'rig/test_align_fixture_addresses.py'}
        need(all(previous_manifest[n] == digest for n, digest in manifest.items() if n not in allowed_changes),
             'completion source transition only declared CLI/test bodies')
    if args.execute or args.verify_completed:
        raw, plan_pin = read_file(args.plan, 8 << 20)
        need(plan_pin['sha256'] == args.plan_sha256, 'pinned plan SHA')
        prepared = decode_plan(raw)
    def source_guard():
        need(read_file(manifest_path, 8 << 20)[1] == manifest_pin and source_hashes() == tools
             and read_file(args.profile, 16384)[1] == profile_pin, 'source/profile input guard')
    out = path_no_links(os.path.abspath(args.out))
    need(not out.exists() and not out.is_relative_to(root) and
         not out.is_relative_to(pathlib.Path(profile['rigRoot']) / 'work/transport-clients'),
         'fresh disjoint private output')
    out.mkdir(mode=0o700); journal = Journal(out); io = None; primary = None
    def source_close():
        need(time.monotonic() < deadline, 'source closing deadline')
        source_guard()
        need(original._retirement_sources(root, manifest) == source, 'full source native/body closing')
    try:
        with target_lock(profile) as lease:
            io = AlignmentIO.__new__(AlignmentIO)
            AlignmentIO.__init__(io, profile, out, lease, decode(wire_raw), wire_pin,
                                 decode(old_raw), old_pin, source_guard, deadline, indices, args.plan_sha256)
            io.input_pins.append(profile_pin)
            if plan_pin: io.input_pins.append(plan_pin)
            io.input_pins.extend(completion_pins)
            if args.verify_completed: io.saved_plan_pin = plan_pin
            io.context.update(sourceManifestSha256=args.source_manifest_sha256, profile=profile_pin)
            if args.execute:
                report = execute(io, prepared, journal)
            elif args.verify_completed:
                before_pin = journal.write(out / 'before.json', prepared, 8 << 20)
                report = verify_completed(io, prepared, marker_proof, prior_result, args.previous_source_manifest_sha256)
                after = report.pop('after')
                report['before'] = before_pin
                report['after'] = journal.write(out / 'after.json', after, 8 << 20)
                journal.write(out / 'result.json', report, 65536)
            else:
                report = plan(io)
                journal.write(out / 'plan.json', report, 8 << 20)
                journal.write(out / 'result.json', dict(schema=1, complete=False, phase=PLAN_PHASE,
                    affected=report['identities']['affected'], readOnly=True, namespaceMutation=False,
                    trafficAttempted=False, guestProductWrites=False, cpuPolicy=cpu,
                    planComplete=True, finalClosingRequired=True), 65536)
            need(same(io.peer_state('closing'), io.peer_opening), 'original full peer closing correspondence')
            io.guard(); source_close()
            journal.write(out / 'source-closing.json', dict(complete=True, sourceClosingEqual=True,
                fullSourceFiles=len(manifest), cpuPolicy=cpu,
                hostCommands=journal.record_chunks('host-commands', io.reader.records),
                hostProviders=io.reader.tools, boundedGuestCommands=io.report.get('boundedGuestCommands', [])), 8 << 20)
    except BaseException as error:
        primary = error
        raise
    finally:
        try:
            closing = original.retirement_closing(io, primary, source_close,
                journal.publish_failure)
            if primary is None: journal.write(out / 'final-closing.json', closing, 65536)
        finally: signal.alarm(0)
    if args.execute:
        report['complete'] = True
        journal(report)
    elif args.verify_completed:
        report.update(complete=True, finalClosingPassed=True)
        journal.write(out / 'result.json', report, 65536)
    else:
        journal.write(out / 'result.json', dict(schema=1, complete=True, phase=PLAN_PHASE,
            affected=report['identities']['affected'], readOnly=True, namespaceMutation=False,
            trafficAttempted=False, guestProductWrites=False, cpuPolicy=cpu,
            planComplete=True, finalClosingRequired=True, finalClosingPassed=True), 65536)
    print(json.dumps(dict(complete=True, phase=report['phase'], result=str(out/'result.json'),
                         forwardingAccepted=False, guestProductWrites=False)))


if __name__ == '__main__':
    main()
