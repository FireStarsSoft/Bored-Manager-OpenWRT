"""Bounded offline comparisons of captured reference states; never grant acceptance."""
import hashlib
import json
import os
import pathlib
import re
import stat
from collections import Counter

from cold_boot import restored_proof
from network_recovery import kernel_proof, reference_inventory
from reconnect_proof import selected_session

RIG = pathlib.Path(__file__).absolute().parent
MAX_BYTES = 4 * 1024**2
SOURCE_FILES = ('compare-state.py', 'compare_state.py', 'cold_boot.py', 'network_recovery.py',
                'reconnect_proof.py', 'measurement_quality.py', 'pass_totals.py', 'vm_boot.py')
STABLE = ('config', 'packages', 'firmware', 'module', 'luci', 'native', 'networkInit', 'nft', 'publishers')
CLIENT_FIELDS = ('ip', 'mac', 'host', 'wan', 'table', 'wanIp', 'pref', 'assignedAt')
WAN_FIELDS = ('section', 'pool', 'device', 'vlan', 'mac', 'table', 'status', 'ip', 'username', 'uptime', 'redials')


def no_links(path):
    path = pathlib.Path(path).absolute()
    if path.resolve() != path or any(p.is_symlink() or getattr(p, 'is_junction', lambda: False)()
                                    for p in (path, *path.parents)):
        raise ValueError('redirected input/output/source path refused')
    return path


def identity(row):
    return tuple(getattr(row, key) for key in ('st_dev', 'st_ino', 'st_size', 'st_mode',
                                              'st_uid', 'st_gid', 'st_nlink', 'st_mtime_ns', 'st_ctime_ns'))


def read_file(path, expected=None):
    path = no_links(path)
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or not 0 < before.st_size <= MAX_BYTES:
        raise ValueError('nonempty regular file within4MiB and without links required')
    with os.fdopen(os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)), 'rb') as stream:
        opened = os.fstat(stream.fileno())
        # NTFS can expose different path/fd creation-time readings. Keep each
        # complete stamp stable independently; cross-check every other field.
        if identity(opened)[:-1] != identity(before)[:-1]:
            raise ValueError('opened file differs from the checked path')
        body = stream.read(MAX_BYTES + 1)
        if (len(body) != before.st_size or identity(opened) != identity(os.fstat(stream.fileno()))
                or identity(before) != identity(path.lstat())):
            raise ValueError('file changed while reading')
    pin = dict(path=str(path), bytes=len(body), sha256=hashlib.sha256(body).hexdigest(),
               identity=list(identity(before)), openedIdentity=list(identity(opened)))
    if expected is not None and (not re.fullmatch(r'[0-9a-f]{64}', expected or '') or pin['sha256'] != expected):
        raise ValueError('input SHA-256 pin differs')
    return body, pin


def decode(body):
    def pairs(rows):
        result = {}
        for key, value in rows:
            if key in result: raise ValueError('duplicate JSON key')
            result[key] = value
        return result
    def nonfinite(value): raise ValueError('nonfinite JSON number')
    return json.loads(body.decode('utf-8'), object_pairs_hook=pairs, parse_constant=nonfinite)


def source_pins():
    return {name: read_file(RIG/name)[1] for name in SOURCE_FILES}


def recheck(pins):
    for pin in pins:
        if read_file(pin['path'], pin['sha256'])[1] != pin:
            raise ValueError('input/source identity changed at closing: '+pin['path'])


def validate_state(state, wan, lan):
    if not isinstance(state, dict) or not isinstance(state.get('snapshot'), dict) or not isinstance(state.get('inventory'), dict):
        raise ValueError('captured snapshot and inventory required')
    snapshot, inventory = state['snapshot'], state['inventory']
    if any(not isinstance(snapshot.get(key), str) or not snapshot[key].strip()
           for key in (*STABLE, 'boot', 'rules', 'routes', 'links', 'vlans')):
        raise ValueError('snapshot field unread or empty')
    if not re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', snapshot['boot'].strip()):
        raise ValueError('guest boot ID unread')
    if (not isinstance(inventory.get('sessions'), list) or len(inventory['sessions']) != wan
            or not isinstance(inventory.get('assignments'), list) or len(inventory['assignments']) != lan):
        raise ValueError('captured reference row count incomplete or different')
    if any(not isinstance(row, dict) for name in ('sessions', 'assignments') for row in inventory[name]):
        raise ValueError('captured reference row unread')
    for surface in (state, inventory):
        if any(key in surface and surface[key] is not value for key, value in
               (('read', True), ('complete', True), ('capped', False), ('truncated', False), ('auditing', None), ('blind', None))):
            raise ValueError('captured state explicitly incomplete/unread')
    if 'infos' in state:
        infos = state['infos']
        if not isinstance(infos, dict): raise ValueError('captured info unread')
        for name in ('pppoe', 'wanbind'):
            info = infos.get(name)
            if (not isinstance(info, dict) or info.get('read') is not True or info.get('complete') is not True
                    or info.get('auditing') is not None or info.get('blind') is not None):
                raise ValueError('captured '+name+' info incomplete/unread')
    mappings = reference_inventory(inventory)
    if any(not re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', row.get('mac', ''))
           for row in inventory['assignments']):
        raise ValueError('client MAC identity unread')
    if len({row['mac'] for row in inventory['sessions']}) != wan:
        raise ValueError('duplicate reference WAN MAC')
    # Validate each state's own kernel without requiring cross-state invariance.
    kernel_proof(snapshot, snapshot, inventory, inventory, require_recreated=False)
    return mappings


def policy(state):
    rows = state.get('infos', {}).get('wanbind', {}).get('configured')
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict): return None
    row = rows[0]
    if (row.get('id') != 'rig_clients' or row.get('sticky') is not True or type(row.get('remap')) is not bool
            or row.get('clientsPerWan') != 2 or type(row.get('wanErrorGrace')) is not int or row['wanErrorGrace'] < 0):
        return None
    return {key: row[key] for key in ('id', 'sticky', 'remap', 'clientsPerWan', 'wanErrorGrace')}


def field_changes(old, new, fields):
    common = set(old) & set(new)
    result = {}
    for key in fields:
        unknown = len(set(old) ^ set(new)) + sum(key not in old[k] or old[k][key] is None
                                                or key not in new[k] or new[k][key] is None for k in common)
        result[key] = dict(known=unknown == 0, unreadOrUnmatched=unknown,
                          changedCount=None if unknown else sum(old[k][key] != new[k][key] for k in common))
    return result


def ready_sessions(page, wan):
    if (not isinstance(page, dict) or not {'read', 'complete', 'capped', 'truncated', 'blind', 'auditing'} <= page.keys()
            or page.get('read') is not True or page.get('complete') is not True
            or page.get('capped') is not False or page.get('truncated') is not False
            or page.get('blind') is not None or page.get('auditing') is not None
            or type(page.get('offset')) is not int or page['offset'] != 0
            or type(page.get('total')) is not int or page['total'] != wan
            or type(page.get('filtered')) is not int or page['filtered'] != wan
            or type(page.get('limit')) is not int or not wan <= page['limit'] <= 500
            or not isinstance(page.get('sessions'), list) or len(page['sessions']) != wan):
        raise ValueError('readiness input requires one complete uncapped sessions page')
    rows = page['sessions']
    if any(not isinstance(row, dict) for row in rows): raise ValueError('readiness row unread')
    for row in rows:
        selected_session(rows, row['section'])
        if not re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', row.get('mac', '')):
            raise ValueError('readiness WAN MAC unread')
    if len({r['ip'] for r in rows}) != wan or len({r['mac'] for r in rows}) != wan:
        raise ValueError('duplicate readiness WAN address or MAC')
    return {row['section']: row for row in rows}


def compare(before, after, wan, lan, ready=None):
    old_map, new_map = validate_state(before, wan, lan), validate_state(after, wan, lan)
    old = {r['mac']: r for r in before['inventory']['assignments']}
    new = {r['mac']: r for r in after['inventory']['assignments']}
    old_wans = {r['section']: r for r in before['inventory']['sessions']}
    new_wans = {r['section']: r for r in after['inventory']['sessions']}
    common, common_wans = sorted(set(old) & set(new)), sorted(set(old_wans) & set(new_wans))
    result = dict(clientCountBefore=len(old), clientCountAfter=len(new), wanCountBefore=len(old_wans), wanCountAfter=len(new_wans),
        clientIdentitiesUnchanged=[r[:2] for r in old_map] == [r[:2] for r in new_map],
        clientFields=field_changes(old, new, CLIENT_FIELDS), wanFields=field_changes(old_wans, new_wans, WAN_FIELDS),
        removedClients=[old[k] for k in sorted(set(old)-set(new))], addedClients=[new[k] for k in sorted(set(new)-set(old))],
        removedWans=[old_wans[k] for k in sorted(set(old_wans)-set(new_wans))], addedWans=[new_wans[k] for k in sorted(set(new_wans)-set(old_wans))],
        clientChanges=[dict(mac=k, before=old[k], after=new[k]) for k in common if old[k] != new[k]],
        mappingChanges=[dict(mac=k, before=old[k], after=new[k]) for k in common
                        if (old[k]['wan'], old[k]['table']) != (new[k]['wan'], new[k]['table'])],
        wanAddressChanges=[dict(section=k, before=old_wans[k]['ip'], after=new_wans[k]['ip']) for k in common_wans
                           if old_wans[k]['ip'] != new_wans[k]['ip']],
        capacityBefore=dict(sorted(Counter(Counter(r['wan'] for r in old.values()).get(w, 0) for w in old_wans).items())),
        capacityAfter=dict(sorted(Counter(Counter(r['wan'] for r in new.values()).get(w, 0) for w in new_wans).items())),
        stableFields={key: before['snapshot'][key] == after['snapshot'][key] for key in STABLE},
        guestBootBefore=before['snapshot']['boot'].strip(), guestBootAfter=after['snapshot']['boot'].strip())
    try:
        result['strictColdRestoration'] = dict(restored=True, proof=restored_proof(before, after), error=None)
    except ValueError as error:
        result['strictColdRestoration'] = dict(restored=False, proof=None, error=str(error))
    left, right = policy(before), policy(after)
    diagnostic = result['configuredRemapKernel'] = dict(available=False, allowRemap=None, valid=None, proof=None,
        policyBefore=left, policyAfter=right, error='matching captured policy and unchanged configuration required')
    if left is not None and left == right and result['stableFields']['config']:
        diagnostic.update(available=True, allowRemap=left['remap'])
        try:
            diagnostic.update(valid=True, error=None, proof=kernel_proof(before['snapshot'], after['snapshot'],
                before['inventory'], after['inventory'], require_recreated=False, allow_remap=left['remap']))
        except ValueError as error:
            diagnostic.update(valid=False, error=str(error))
    result['readyToAfter'] = None
    if ready is not None:
        rows = ready_sessions(ready, wan)
        if set(rows) != set(new_wans): raise ValueError('readiness WAN scope differs from after state')
        fields = ('section', 'table', 'device', 'vlan', 'pool', 'mac')
        result['readyToAfter'] = dict(wanCount=len(rows),
            identitiesUnchanged=all(tuple(rows[k][f] for f in fields) == tuple(new_wans[k][f] for f in fields) for k in rows),
            addressChanges=[dict(section=k, readyIp=rows[k]['ip'], afterIp=new_wans[k]['ip'],
                readyUptime=rows[k].get('uptime'), afterUptime=new_wans[k].get('uptime'))
                for k in sorted(rows) if rows[k]['ip'] != new_wans[k]['ip']])
    result['assignmentTimes'] = [dict(unix=at, clients=count) for at, count in sorted(Counter(
        row['after']['assignedAt'] for row in result['mappingChanges'] if type(row['after'].get('assignedAt')) is int).items())]
    result['assignmentTimesUnread'] = sum(type(row['after'].get('assignedAt')) is not int for row in result['mappingChanges'])
    return result


def write_file(path, body):
    path = no_links(path)
    if len(body) > MAX_BYTES: raise ValueError('output exceeds4MiB')
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600), 'wb') as stream:
        stream.write(body); stream.flush(); os.fsync(stream.fileno())
