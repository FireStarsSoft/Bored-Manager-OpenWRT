"""Owned paired receiver receipts; not a general remote-command interface."""
import ast
import json
import re

from host_underlay import decode, read_file
from rig_cases import RIG

MAX_RECEIPT = 65536
ARM_NS = 2_000_000_000
WINDOW_NS = 10_000_000_000
PHASES = ('down-before', 'down-after', 'up-before', 'up-after')
TEMPLATE = 'notify-receiver-batch.uc.template'


def source_closure(tools):
    """Conservative static import/fixed-file closure, including runpy literals.

    Inspect Python source without importing it. All tool literals, including
    aliases and fixed subprocess scripts, extend the closure. Opening/closing
    full-tool inventories additionally refuse unrelated drift or new files.
    """
    names = {'notify_receiver_window.py', 'notify_receiver_batch.py', TEMPLATE,
             'measure-notify-receiver-vm.py', 'reconnect-window.py'}
    pending = list(names)
    while pending:
        name = pending.pop()
        if name not in tools:
            raise ValueError('critical executed source missing: '+name)
        body, pin = read_file(RIG/name, 4 << 20)
        if pin['sha256'] != tools[name]:
            raise ValueError('critical source changed during preparation')
        if not name.endswith('.py'):
            continue
        tree = ast.parse(body, filename=name)
        discovered = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                discovered.update(one.name.split('.')[0]+'.py' for one in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                discovered.add(node.module.split('.')[0]+'.py')
            elif isinstance(node, ast.Constant) and type(node.value) is str:
                # Literal RIG/script joins and helper aliases are included even
                # when the associated branch is not selected in this run.
                discovered.update(candidate for candidate in tools
                                  if candidate in node.value or
                                  candidate.endswith('.py') and node.value == candidate[:-3])
        for candidate in sorted(discovered & tools.keys()):
            if candidate not in names:
                names.add(candidate); pending.append(candidate)
    return {name: read_file(RIG/name, 4 << 20)[1] for name in sorted(names)}


def render(spec):
    keys={'schema', 'root', 'bootId', 'runId', 'pins', 'generations', 'files', 'section', 'sinks'}
    ordinary=set(spec)==keys|{'limits','fixedProcesses'}
    if ordinary:
        from notify_receiver_trace import PAIRED_LIMITS, capture_limits, _exact
        from notify_receiver_normal import fixed_processes
        if not _exact(capture_limits(spec['limits']),PAIRED_LIMITS):raise ValueError('ordinary paired receiver profile required')
        fixed_processes(spec['fixedProcesses'])
    if set(spec) != keys and not ordinary:
        raise ValueError('exact receiver batch specification required')
    if (type(spec['schema']) is not int or spec['schema'] != 1 or not re.fullmatch(r'/tmp/bm-rig-transition-[0-9]{10,20}/notify-receiver', spec['root'])
            or set(spec['generations']) != {'pppoe', 'wanbind'} or set(spec['sinks']) != {'pppoe','wanbind'} or not 7 <= len(spec['files']) <= 32
            or not re.fullmatch(r'r5[0-9]{3}',spec['section']) or not 101<=int(spec['section'][2:])<=600):
        raise ValueError('receiver batch ownership/scope')
    template = read_file(RIG/TEMPLATE, 1 << 20)[0]
    if template.count(b'@SPEC@') != 1:
        raise ValueError('receiver batch template substitution')
    if ordinary:
        changes={
            b'exact(status.limits,{records:8192,bytes:8388608,recordBytes:65536,seconds:10})':b'exact(status.limits,{records:4096,bytes:4194304,recordBytes:65536,seconds:10})',
            b'status.attempted<=8190 && status.bytes<=8388608':b'status.attempted<=4094 && status.bytes<=4194304',
            b'for(let pin in spec.files)fileRecord(pin);':b'for(let pin in spec.files)fileRecord(pin); for(let name,gen in spec.fixedProcesses)processRecord(gen,gen.uids);',
            b' let began=io.clock(),last=mono(began),':b" need(request.mode in ['arm','check','status'] && request.phase===null,'ordinary receiver forbids WAN mutation');\n let began=io.clock(),last=mono(began),",
        }
        for old,new in changes.items():
            if template.count(old)!=1:raise ValueError('ordinary batch exact template anchor differs')
            template=template.replace(old,new,1)
    body = template.replace(b'@SPEC@', json.dumps(spec, sort_keys=True, separators=(',', ':'), allow_nan=False).encode())
    if len(body) > 256*1024:
        raise ValueError('receiver batch staged body cap')
    return body


def receipt(raw, spec, mode, nonce, phase=None):
    # Reuse the exact existing Python schema/census validator as well as the
    # guest validator. Guest JSON is data, never a grant or executable source.
    from notify_receiver_window import mono, status_context, _exact
    if 'limits' in spec and (mode not in ('arm','check','status') or phase is not None):raise ValueError('ordinary receiver forbids WAN mutation')
    valid_phase=(phase in PHASES if mode=='boundary' else phase in ('down','up') if mode=='action' else phase is None)
    if mode not in ('arm','check','boundary','status','action') or not valid_phase or type(nonce) is not str or not re.fullmatch('[a-f0-9]{32}',nonce):
        raise ValueError('receiver batch expected fixed request')
    if not isinstance(raw, bytes) or not raw or len(raw) > MAX_RECEIPT:
        raise ValueError('receiver batch receipt unread/cap')
    row = decode(raw)
    keys = {'schema', 'mode', 'nonce', 'phase', 'runId', 'pins', 'clock', 'beganMono',
            'receiptMono', 'armWriteBeforeMono', 'armWriteAfterMono', 'statuses', 'files', 'generations',
            'actionBeforeMono', 'actionAfterMono', 'actionReply'}
    if (not isinstance(row, dict) or set(row) != keys or type(row['schema']) is not int or row['schema'] != 1
            or row['mode'] != mode or row['nonce'] != nonce or row['phase'] != phase
            or row['runId'] != spec['runId'] or not _exact(row['pins'], spec['pins'])
            or row['clock'] != 'CLOCK_MONOTONIC' or not _exact(row['files'], spec['files'])
            or not _exact(row['generations'], spec['generations']) or not isinstance(row['statuses'],dict) or set(row['statuses']) != {'pppoe', 'wanbind'}):
        raise ValueError('receiver batch receipt context differs')
    began, current = mono(row['beganMono']), mono(row['receiptMono'])
    if current < began:
        raise ValueError('receiver batch clock went backwards')
    if mode == 'arm':
        written = mono(row['armWriteBeforeMono']);write_end=mono(row['armWriteAfterMono'])
        if not began <= written <= write_end <= current or current-began >= ARM_NS:
            raise TimeoutError('both receivers did not arm within existing2s')
    elif row['armWriteBeforeMono'] is not None or row['armWriteAfterMono'] is not None:
        raise ValueError('receiver batch unexpected arm mutation')
    if mode=='action':
        from reconnect_proof import acknowledged
        before,after=mono(row['actionBeforeMono']),mono(row['actionAfterMono'])
        if phase not in ('down','up') or not began<=before<=after<=current:
            raise ValueError('receiver action boundary clock order')
        acknowledged(row['actionReply'],phase,spec['section'])
    elif any(row[key] is not None for key in ('actionBeforeMono','actionAfterMono','actionReply')):
        raise ValueError('receiver batch unexpected WAN mutation')
    records=total=0
    for role, status in row['statuses'].items():
        status_context(status, role, spec['bootId'], spec['runId'], spec['pins'], limits=spec.get('limits'))
        if not _exact(status['generation'], spec['generations'][role]):
            raise ValueError('receiver batch exact generation differs')
        records+=status['attempted']+2;total+=status['bytes']
        if mode != 'status':
            if status['state'] != 'active' or not began <= current or not mono(status['beganMono']) <= current:
                raise ValueError('both actual windows must still be active')
            if current-mono(status['beganMono']) >= WINDOW_NS:
                raise TimeoutError('receiver batch outside ten-second overlap')
            if mode=='arm' and mono(status['beganMono'])<written:
                raise ValueError('receiver status began before actual arm write')
            if mode=='action' and before<mono(status['beganMono']):
                raise ValueError('receiver action began outside overlap')
    if records>8192 or total>8388608:
        raise ValueError('combined receiver capture exceeds existing cap')
    return row
