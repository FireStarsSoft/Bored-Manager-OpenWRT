"""Bounded SIGCHLD ancestry diagnostic for an already leased ordinary owner.

No CLI, lease acquisition, guest staging, service, fixture, tracing or signal
mutation. Actual guest uloop execution is required; local syntax fakes cannot
qualify the trampoline. All acceptance metrics remain unknown.
"""
import hashlib
import json
from pathlib import Path
import re
from host_underlay import read_file

STDOUT_CAP = 65536
STDERR_CAP = 16384
OUTER_SECONDS = 18
ROLES = {'true': 0, 'exit7': 7}
SCRIPT = Path(__file__).with_name('notify-source-signal.uc')
TRAMPOLINE = 'exec /usr/bin/ucode -- - "$1" "$2"'
PID_MAX = 4194304


def need(ok, why):
    if not ok:
        raise ValueError('source signal probe ' + why)


def integer(v, low, high):
    need(type(v) is int and low <= v <= high, 'integer')
    return v


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def unique(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, 'duplicate JSON key')
        result[key] = value
    return result


def loads(raw):
    return json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda v: need(False, 'JSON constant'))


def nonce_value(nonce):
    need(type(nonce) is str and re.fullmatch(r'[a-f0-9]{32}', nonce), 'nonce')


def invocation(variant, nonce):
    nonce_value(nonce)
    need(variant in ('direct', 'trampoline'), 'variant')
    if variant == 'direct':
        return ['/usr/bin/ucode', '--', '-', nonce, variant]
    return ['/bin/sh', '-c', TRAMPOLINE, 'bm-source-signal-probe', nonce, variant]


def mono(value):
    need(type(value) is list and len(value) == 2, 'clock shape')
    return integer(value[0], 0, 1 << 53) * 1000000000 + integer(value[1], 0, 999999999)


def stat(value):
    need(type(value) is dict and set(value) == {'pid', 'parentPid', 'startTicks', 'raw'}, 'stat schema')
    integer(value['pid'], 1, PID_MAX)
    integer(value['parentPid'], 1, PID_MAX)
    ticks = value['startTicks']
    need(type(ticks) is str and re.fullmatch(r'[1-9][0-9]{0,19}', ticks), 'start ticks')
    raw = value['raw']
    need(type(raw) is str and len(raw.encode()) <= 1024, 'stat raw cap')
    match = re.fullmatch(r'([1-9][0-9]*) \(.*\) ([A-Z]) (.*)\n?', raw)
    need(match is not None, 'stat raw grammar')
    fields = (match[3] or '').split()
    need(len(fields) >= 19 and int(match[1]) == value['pid'] and
         fields[0] == str(value['parentPid']) and fields[18] == ticks, 'stat raw correspondence')
    return value['pid'], ticks


def snapshot(value):
    need(type(value) is dict and set(value) == {'mono', 'stat', 'status', 'exe', 'cwd'}, 'snapshot schema')
    stamp = mono(value['mono'])
    identity = stat(value['stat'])
    need(value['exe'] == '/usr/bin/ucode', 'loaded executable path')
    need(type(value['cwd']) is str and value['cwd'].startswith('/') and
         len(value['cwd']) <= 4096 and '\0' not in value['cwd'], 'cwd')
    status = value['status']
    need(type(status) is str and len(status.encode()) <= 8192, 'status cap')
    masks = {}
    for name in ('SigBlk', 'SigPnd', 'ShdPnd', 'SigCgt'):
        matches = re.findall(r'^' + name + r':[ \t]+([a-f0-9]{16})$', status, re.M)
        need(len(matches) == 1, 'mask ' + name)
        masks[name] = matches[0]
    for name, expected in (('Pid', str(identity[0])), ('PPid', str(value['stat']['parentPid']))):
        need(re.findall(r'^' + name + r':[ \t]+([0-9]+)$', status, re.M) == [expected], 'status identity')
    need(re.findall(r'^Uid:[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]+([0-9]+)$', status, re.M) == [('0',)*4], 'root uid')
    return stamp, identity, masks


def decode_probe(raw, *, variant, nonce, boot_id):
    """Strict physical probe transcript; callback absence is a RED result."""
    invocation(variant, nonce)
    need(type(raw) is bytes and 0 < len(raw) <= STDOUT_CAP and raw.endswith(b'\n'), 'stdout cap/termination')
    lines = raw.splitlines()
    need(len(lines) == 2 and all(len(line) <= 49152 for line in lines), 'two records')
    head, foot = [loads(line) for line in lines]
    need(type(head) is dict and set(head) == {'schema','kind','nonce','variant','hostname','bootId','kernelRelease','signalNumber','beforeInit'}, 'header schema')
    need(type(foot) is dict and set(foot) == {'schema','kind','nonce','variant','afterInit','afterLoop','children','callbacks','timerFired'}, 'footer schema')
    for row in (head, foot):
        need(type(row['schema']) is int and row['schema'] == 1 and row['nonce'] == nonce and row['variant'] == variant, 'record scope')
    need(head['kind'] == 'header' and foot['kind'] == 'footer' and head['hostname'] == 'bm-upgrade-acceptance', 'target/records')
    need(type(boot_id) is str and re.fullmatch(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', boot_id) and head['bootId'] == boot_id, 'boot')
    need(type(head['kernelRelease']) is str and re.fullmatch(r'[A-Za-z0-9._+-]{1,128}', head['kernelRelease']), 'kernel release')
    need(type(head['signalNumber']) is int and head['signalNumber'] == 17, 'Linux x86 SIGCHLD ABI')
    before, initialized, after = [snapshot(v) for v in (head['beforeInit'], foot['afterInit'], foot['afterLoop'])]
    need(before[1] == initialized[1] == after[1] and before[0] <= initialized[0] <= after[0], 'probe epoch/clock')
    need(head['beforeInit']['cwd'] == foot['afterInit']['cwd'] == foot['afterLoop']['cwd'], 'cwd drift')
    need(foot['timerFired'] is True and 1000000000 <= after[0]-initialized[0] <= 2000000000, 'actual timer budget')
    children = foot['children']
    need(type(children) is list and len(children) == 2, 'two children')
    epochs = [before[1]]
    for child in children:
        need(type(child) is dict and set(child) == {'role','pid','stat'} and type(child['role']) is str and child['role'] in ROLES, 'child schema')
        integer(child['pid'], 1, PID_MAX)
        identity = stat(child['stat'])
        need(child['pid'] == identity[0] and child['stat']['parentPid'] == before[1][0], 'child identity')
        epochs.append(identity)
    need({v['role'] for v in children} == set(ROLES) and len({v[0] for v in epochs}) == 3, 'distinct children')
    callbacks = foot['callbacks']
    need(type(callbacks) is list and len(callbacks) <= 2, 'callback cap')
    seen = set()
    for cb in callbacks:
        need(type(cb) is dict and set(cb) == {'role','return','mono'} and type(cb['role']) is str and cb['role'] in ROLES and cb['role'] not in seen, 'callback schema/duplicate')
        need(type(cb['return']) is int and cb['return'] == ROLES[cb['role']], 'callback return')
        need(initialized[0] <= mono(cb['mono']) <= after[0], 'callback clock')
        seen.add(cb['role'])
    blocked = [bool(int(v[2]['SigBlk'], 16) & (1 << 16)) for v in (before, initialized, after)]
    return {'probeComplete': True, 'variant': variant, 'nonce': nonce, 'bootId': boot_id,
            'kernelRelease': head['kernelRelease'], 'cwd': head['beforeInit']['cwd'],
            'pidEpochs': [{'pid': p, 'startTicks': s} for p, s in epochs],
            'sigchldBlocked': blocked, 'masks': [v[2] for v in (before, initialized, after)],
            'callbackRoles': sorted(seen), 'callbacksQualified': seen == set(ROLES) and blocked == [False]*3,
            'redReproduced': blocked == [True]*3 and not seen,
            'actualLoopNs': after[0]-initialized[0], 'rawSha256': sha(raw),
            'sourceComplete': False, 'globalNotifyAccepted': False, 'deliveryDrop': None}


CLOSURE = r'''
import * as fs from 'fs';
let e=json(ARGV[0]),names=fs.lsdir('/proc');
if(type(e)!='array'||length(e)!=3||type(names)!='array'||length(names)>8192)die('probe closure bounds');
let rows=[];for(let x in e){
 if(type(x.pid)!='int'||x.pid<1||x.pid>4194304||!match(x.startTicks||'',/^[1-9][0-9]{0,19}$/))die('probe closure epoch');
 if(index(names,''+x.pid)<0){push(rows,{pid:x.pid,startTicks:x.startTicks,gone:true});continue;}
 let s=fs.readfile('/proc/'+x.pid+'/stat',1025),c=rindex(s||'',') ');
 if(type(s)!='string'||length(s)>1024||c<0)die('probe closure unread');
 let t=split(substr(s,c+2),' ')[19];if(!match(t||'',/^[1-9][0-9]{0,19}$/)||t==x.startTicks)die('probe process still present');
 push(rows,{pid:x.pid,startTicks:x.startTicks,gone:true});
}printf('%J\n',{schema:1,closed:rows});
'''


def decode_closure(raw, epochs):
    need(type(raw) is bytes and 0 < len(raw) <= 8192 and raw.endswith(b'\n'), 'closure raw')
    value = loads(raw)
    need(type(value) is dict and set(value) == {'schema','closed'} and type(value['schema']) is int and value['schema'] == 1, 'closure schema')
    expected = [dict(v, gone=True) for v in epochs]
    need(type(value['closed']) is list and value['closed'] == expected, 'fresh process closure')
    for row in value['closed']:
        need(type(row) is dict and set(row) == {'pid','startTicks','gone'} and row['gone'] is True, 'closure row')
        integer(row['pid'], 1, PID_MAX)


def retained_command(owner, leg, label, argv, body, cap, seconds):
    """Retain every available failed prefix, then check physical successful raw."""
    begin = len(owner.row['commands'])
    capture = None
    try:
        capture = owner.command(label, argv, body, cap=cap, seconds=seconds, allow_failure=True)
    finally:
        records = owner.row['commands'][begin:]
        leg.setdefault('commands', []).extend(records)
        for index, record in enumerate(records):
            for name, limit in (('stdout', cap+1), ('stderr', STDERR_CAP+1)):
                if type(record.get(name)) is dict and record[name].get('path'):
                    try:
                        unused, pin = read_file(record[name]['path'], limit)
                        leg.setdefault('rawPins', {})[label+'-'+str(index)+'-'+name] = pin
                    except (Exception, KeyboardInterrupt) as error:
                        leg['errors'].append('raw retention '+name+': '+str(error))
        owner.vm.save()
    need(not leg['errors'], 'accumulated raw retention error')
    need(len(records) == 1 and capture is not None, 'exact command')
    record = records[0]
    stdout, out_pin = read_file(record['stdout']['path'], cap)
    stderr, err_pin = read_file(record['stderr']['path'], STDERR_CAP)
    need(type(capture.exit_code) is int and capture.exit_code == 0 and capture.stderr == b'', 'transport return/diagnostics')
    need(record.get('state') == 'finished' and type(record.get('exit')) is int and record['exit'] == 0 and
         record.get('remoteSystemReturns') == [0] and record.get('remoteDescendantsUnknown') is False and
         record.get('cleanup', {}).get('stopped') is True and stdout == capture.stdout and
         stderr == b'bm-decision-command rc=0\n', 'physical marker/closure')
    for name, pin in (('stdout', out_pin), ('stderr', err_pin)):
        need(record[name].get('truncated') is False and record[name].get('bytes') == pin['bytes'] and
             record[name].get('sha256') == pin['sha256'], 'physical raw pin')
    return capture


def run_probe(owner, nonce=None):
    """Root-owned invocation seam; requires the existing current leased owner.

    Each leg keeps the existing 18s timed system wrapper. A fresh full owner
    fence surrounds the pair and each leg; no source capture is started here.
    Physical command records (including the exact outer stderr marker) are
    already durably retained by owner.command. No decode failure discards them.
    """
    nonce = owner.run_id if nonce is None else nonce
    nonce_value(nonce)
    need(nonce == owner.run_id, 'nonce differs from current owner')
    need(owner.row.get('preflightComplete') is True and not owner.created and not owner.prepare_attempted and
         owner.collector is None and owner.actor_report is None and 'sourceSignalProbe' not in owner.row and
         'subscriberCensus' not in owner.row,
         'fresh no-actor preflight required')
    row = {'schema': 1, 'complete': False, 'collectionComplete': False, 'trampolineQualified': False,
           'readOnly': True, 'applied': False, 'ptrace': False, 'acceptance': False, 'errors': [], 'legs': [],
           'globalNotifyAccepted': False, 'sourceComplete': False, 'globalBacklog': None, 'deliveryDrop': None}
    owner.row['sourceSignalProbe'] = row
    owner.vm.save()
    script = None
    pins = None
    first = None
    try:
        script, script_pin = read_file(SCRIPT, 16384)
        unused, module_pin = read_file(Path(__file__), 32768)
        need(0 < len(script), 'script bound')
        pins = {Path(__file__).name: module_pin, SCRIPT.name: script_pin}
        owner.evidence_pins = [*getattr(owner, 'evidence_pins', []), script_pin, module_pin]
        row['sourcePins'] = pins
        first = owner.check('source-signal-opening').key()
        row['beforeFence'] = first
        boot = owner.before['bootId']
        for variant in ('direct', 'trampoline'):
            leg = {'variant': variant, 'complete': False, 'errors': [], 'commandStart': len(owner.row['commands'])}
            row['legs'].append(leg)
            try:
                need(owner.check('source-signal-' + variant + '-before').key() == first, 'opening fence differs')
                capture = retained_command(owner, leg, 'source-signal-' + variant, invocation(variant, nonce), script,
                                           STDOUT_CAP, OUTER_SECONDS)
                leg.update(stdoutSha256=sha(capture.stdout), stderrSha256=sha(capture.stderr),
                           exitCode=capture.exit_code)
                need(type(capture.exit_code) is int and capture.exit_code == 0 and capture.stderr == b'', 'transport return/diagnostics')
                proof = decode_probe(capture.stdout, variant=variant, nonce=nonce, boot_id=boot)
                leg['proof'] = proof
                close = retained_command(owner, leg, 'source-signal-' + variant + '-closure',
                                      ['/usr/bin/ucode', '--', '-', json.dumps(proof['pidEpochs'], separators=(',', ':'))],
                                      CLOSURE.encode(), 8192, 5)
                need(type(close.exit_code) is int and close.exit_code == 0 and close.stderr == b'', 'closure transport')
                decode_closure(close.stdout, proof['pidEpochs'])
                leg['processesClosed'] = True
                leg['complete'] = True
            except (Exception, KeyboardInterrupt) as error:
                leg['errors'].append(str(error))
                row['errors'].append(variant + ': ' + str(error))
            finally:
                leg['commandEnd'] = len(owner.row['commands'])
                try:
                    need(owner.check('source-signal-' + variant + '-after').key() == first, 'closing fence differs')
                except (Exception, KeyboardInterrupt) as error:
                    leg['complete'] = False
                    leg['errors'].append(str(error))
                    row['errors'].append(variant + ' closing: ' + str(error))
                owner.vm.save()
            if row['errors']:
                break
    except (Exception, KeyboardInterrupt) as error:
        row['errors'].append(str(error))
    finally:
        try:
            last = owner.check('source-signal-closing').key()
            row['afterFence'] = last
            need(first is not None and last == first, 'final fence differs')
            need(pins is not None and read_file(SCRIPT, 16384)[1] == pins[SCRIPT.name] and
                 read_file(Path(__file__), 32768)[1] == pins[Path(__file__).name], 'local source drift')
        except (Exception, KeyboardInterrupt) as error:
            row['errors'].append('closing: ' + str(error))
        row['collectionComplete'] = not row['errors'] and len(row['legs']) == 2 and all(v['complete'] for v in row['legs'])
        if row['collectionComplete']:
            red, green = [v['proof'] for v in row['legs']]
            row['trampolineQualified'] = (red['redReproduced'] and green['callbacksQualified'] and
                                         red['kernelRelease'] == green['kernelRelease'] and red['cwd'] == green['cwd'])
            if not row['trampolineQualified']:
                row['errors'].append('actual RED/GREEN signal-mask/callback ancestry pattern not qualified')
        row['complete'] = row['collectionComplete'] and row['trampolineQualified'] and not row['errors']
        try:
            owner.vm.save()
        except (Exception, KeyboardInterrupt):
            row['complete'] = row['collectionComplete'] = row['trampolineQualified'] = False
            owner.row['complete'] = False
            try:
                owner.vm.save()
            except (Exception, KeyboardInterrupt):
                pass
            raise
    return row

def owned_stream_records(raw, stderr, nonce, mode, *, parser, stdout_cap, total_cap, marker=False, prefix=False, source=False, seam=False):
    """Two physical streams, never a repaired or chronologically merged log.

    The watcher (and its synchronous kill child) owns stderr; the waited target,
    coordinator and cancel helper own stdout. Fixture sender owns stderr instead.
    Only the final shell marker and the exact hardwall wait diagnostic are control
    lines. Every other byte must be a complete, role-correct owned record.
    """
    need(mode in ('fixture','hardwall','timeout') and all(type(v) is bool for v in (marker,prefix,source,seam)), 'owned stream options')
    need(type(raw) is bytes and type(stderr) is bytes and len(raw)<=stdout_cap and
         len(stderr)<=total_cap and len(raw)+len(stderr)<=total_cap, 'owned shared output cap')
    physical_lines=raw.splitlines()+stderr.splitlines()
    need(len(physical_lines)<=32 and all(0<len(v)<=49152 for v in physical_lines),'owned combined physical record cap')
    need(not marker or not prefix, 'final marker on prefix')
    ending=b'bm-source-watchdog rc=0\n'
    if marker:
        need(stderr.endswith(ending) and stderr.count(ending)==1, 'owned final transport marker')
        stderr_records=stderr[:-len(ending)]
    else:stderr_records=stderr
    lines=stderr_records.splitlines(keepends=True)
    killed=[v for v in lines if v==b'Killed\n']
    need(not killed or (mode=='hardwall' and len(killed)==1 and not prefix), 'owned wait diagnostic')
    stderr_records=b''.join(v for v in lines if v!=b'Killed\n')
    out=parser(raw,nonce,cap=stdout_cap) if raw else []
    err=parser(stderr_records,nonce,cap=total_cap) if stderr_records else []
    need(prefix or (out and err), 'owned streams missing')
    out_kinds=({'fixtureReady','fixtureEnd','parent'} if mode=='fixture' else
               {'start','ready','targetGate','targetArmed','cancelDone','parent','killChild','signal'} |
               ({'source'} if source else {'header','footer'}) | ({'seam'} if seam else set()))
    err_kinds=({'fixtureSender','killChild','signal'} if mode=='fixture' else {'watchReady','watchEnd','killChild','signal'})
    for rows,kinds,stream in ((out,out_kinds,'stdout'),(err,err_kinds,'stderr')):
        need(all(v.get('kind') in kinds for v in rows),'owned unexpected '+stream+' role')
        for v in rows:
            if v.get('kind') in ('signal','killChild'):
                wanted=({'USR1','TERM'} if mode=='fixture' else {'TERM'} if stream=='stdout' else {'USR1','KILL'} if mode=='hardwall' else {'USR1'})
                need(v.get('signal') in wanted,'owned signal stream role')
                if v.get('kind')=='signal':
                    role='owned-signal-fixture' if mode=='fixture' else 'owned-watch-'+mode if stream=='stdout' else 'owned-target-'+mode
                    need(v.get('role')==role,'owned issuer stream role')
    need(len(out)+len(err)<=32,'owned combined record count')
    for rows,stream in ((out,'stdout'),(err,'stderr')):
        def phase(v):
            kind=v['kind']
            if mode=='fixture':
                return ({'fixtureReady':0,'fixtureEnd':1,'parent':2}[kind] if stream=='stdout' else
                        0 if kind=='fixtureSender' else 1+(0 if v['signal']=='USR1' else 2)+(kind=='signal'))
            if stream=='stderr':
                return 0 if kind=='watchReady' else 5 if kind=='watchEnd' else 1+(0 if v['signal']=='USR1' else 2)+(kind=='signal')
            return {'start':0,'ready':1,'targetGate':2,'targetArmed':3,'header':4,'source':4,'seam':4,'footer':5,'killChild':6,'signal':7,'cancelDone':8,'parent':9}[kind]
        positions=[phase(v) for v in rows]
        need(positions==sorted(positions),'owned physical '+stream+' order')
    return out,err

