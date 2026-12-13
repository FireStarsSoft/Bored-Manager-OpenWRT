"""Bounded standalone owned-process and signal diagnostic.

The ordinary owner brackets this seam with preflight and close. This helper
performs no guest staging. Local tests never qualify guest callbacks.
"""
import json
import os
from pathlib import Path
import re
import shlex
import signal as local_signal
import subprocess
import sys
import tempfile
import time

import decision_session as ds
from host_underlay import read_file
import notify_source_signal as signal
from notify_measurement import LIMITED_EXEC

SCRIPT = Path(__file__).with_name('notify-source-timeout-probe.uc')
STDOUT_CAP = 65536
STDERR_CAP = 16384
OWNED_TOTAL_CAP=STDOUT_CAP+STDERR_CAP
REMOTE_SECONDS = 18
LOCAL_SECONDS = 20
TOOL_PATHS = ('/usr/bin/timeout','/bin/timeout','/usr/bin/coreutils','/bin/busybox','/bin/sleep','/bin/kill')
need, integer, mono, sha, stat = signal.need, signal.integer, signal.mono, signal.sha, signal.stat


def loads(raw):
    def real(value):
        # No accepted field needs floats; rejecting them also closes 1e999.
        raise ValueError('source timeout probe JSON floating number')
    return json.loads(raw, object_pairs_hook=signal.unique, parse_float=real,
                      parse_constant=lambda v: need(False, 'JSON constant'))


def records(raw):
    need(type(raw) is bytes and 0 < len(raw) <= STDOUT_CAP and raw.endswith(b'\n'), 'timeout raw bound')
    rows = raw.splitlines()
    need(1 <= len(rows) <= 3 and all(len(v) <= 49152 for v in rows), 'timeout records')
    return [loads(v) for v in rows]


def owned_rows(rows, nonce):
    need(type(rows) is list and 1 <= len(rows) <= 16, 'owned process rows')
    epochs = []
    for row in rows:
        need(type(row) is dict and set(row) == {'stat','cmdline','exe','status'}, 'owned schema')
        epoch = stat(row['stat'])
        need(type(row['cmdline']) is str and 0 < len(row['cmdline'].encode()) <= 8192 and
             nonce in row['cmdline'] and row['cmdline'].endswith('\0'), 'owned nonce cmdline')
        need(type(row['exe']) is str and row['exe'] in ('/bin/busybox','/usr/bin/ucode'), 'owned executable')
        status = row['status']
        need(type(status) is str and len(status.encode()) <= 8192 and
             re.findall(r'^Uid:[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]+([0-9]+)$', status, re.M) == [('0',)*4] and
             re.findall(r'^Pid:[ \t]+([0-9]+)$', status, re.M) == [str(epoch[0])], 'owned status')
        need(epoch not in epochs and all(p != epoch[0] for p, unused in epochs), 'duplicate owned pid')
        epochs.append(epoch)
    return epochs


def observed_timeouts(rows, nonce, variant):
    """Require actual argv evidence, without guessing the applet's fork policy.

    The nonce census may contain SSH ash and ucode as well as timeout workers.
    A generic BusyBox pathname cannot identify a timeout/watchdog. Unknown argv
    policy refuses qualification and retains the census for root review.
    """
    wanted={18:['/bin/busybox','timeout','-s','KILL','18','/bin/sh','-s','--',nonce,variant]}
    if variant=='hardwall':wanted[1]=['/bin/busybox','timeout','-s','KILL','1','/usr/bin/ucode','--','-',nonce,variant]
    found=[]
    for seconds,argv in wanted.items():
        matches=[row for row in rows if row['exe']=='/bin/busybox' and row['cmdline'].split('\0')==argv+['']]
        need(len(matches)==1,'observed timeout argv/epoch '+str(seconds))
        pid,ticks=stat(matches[0]['stat']);found.append(dict(seconds=seconds,pid=pid,startTicks=ticks))
    return found


def header(value, nonce, boot, variant, owned_watchdog=False):
    need(type(value) is dict and set(value) == {'schema','kind','nonce','variant','hostname','bootId','kernelRelease','signalNumber','beforeInit','owned'}, 'timeout header')
    need(type(value['schema']) is int and value['schema'] == 1 and value['kind'] == 'header' and
         value['nonce'] == nonce and value['variant'] == variant and value['bootId'] == boot and
         value['hostname'] == 'bm-upgrade-acceptance' and type(value['signalNumber']) is int and value['signalNumber'] == 17 and
         type(value['kernelRelease']) is str and re.fullmatch(r'[A-Za-z0-9._+-]{1,128}', value['kernelRelease']), 'timeout scope')
    snapshot = signal.snapshot(value['beforeInit'])
    epochs = owned_rows(value['owned'], nonce)
    need(snapshot[1] in epochs and any(v['exe'] == '/bin/busybox' for v in value['owned']), 'child/watchdog census')
    if not owned_watchdog:observed_timeouts(value['owned'],nonce,variant)
    return snapshot, epochs


def decode_hardwall(raw, nonce, boot):
    signal.nonce_value(nonce)
    rows = records(raw)
    need(len(rows) == 2, 'hardwall must omit normal finish')
    before, epochs = header(rows[0], nonce, boot, 'hardwall')
    end = rows[1]
    need(type(end) is dict and set(end) == {'schema','kind','nonce','mono','innerReturn'} and
         type(end['schema']) is int and end['schema'] == 1 and end['kind'] == 'wallReceipt' and end['nonce'] == nonce, 'wall receipt')
    rc = integer(end['innerReturn'], 1, 255)
    elapsed = mono(end['mono']) - before[0]
    need(500000000 <= elapsed <= 2000000000, 'actual hardwall interval')
    # Do not claim a particular BusyBox exit/signal encoding. The actual nonzero
    # status, shortened wall, omitted normal-finish and fresh closure jointly
    # prove the fixed child did not survive its 3000ms sleep.
    return dict(hardWallObserved=True, actualWallNs=elapsed, innerReturn=rc,
                exitEncodingQualified=False,observedTimeouts=observed_timeouts(rows[0]['owned'],nonce,'hardwall'),
                pidEpochs=[dict(pid=p,startTicks=s) for p,s in epochs], rawSha256=sha(raw))


def decode_callbacks(raw, nonce, boot, owned_watchdog=False):
    signal.nonce_value(nonce)
    rows = records(raw)
    need(len(rows) == 2, 'callback records')
    before, epochs = header(rows[0], nonce, boot, 'timeout',owned_watchdog)
    foot = rows[1]
    need(type(foot) is dict and set(foot) == {'schema','kind','nonce','variant','afterInit','afterLoop','children','callbacks','timerFired','owned'}, 'callback footer')
    need(type(foot['schema']) is int and foot['schema'] == 1 and foot['kind'] == 'footer' and
         foot['nonce'] == nonce and foot['variant'] == 'timeout', 'callback footer scope')
    initialized, after = signal.snapshot(foot['afterInit']), signal.snapshot(foot['afterLoop'])
    need(before[1] == initialized[1] == after[1] and before[0] <= initialized[0] <= after[0], 'callback epoch/clock')
    need(rows[0]['beforeInit']['cwd'] == foot['afterInit']['cwd'] == foot['afterLoop']['cwd'], 'callback cwd')
    need(foot['timerFired'] is True and 1000000000 <= after[0]-initialized[0] <= 2000000000, 'actual loop interval')
    need(type(foot['children']) is list and len(foot['children']) == 2, 'callback children')
    roles = set()
    for child in foot['children']:
        need(type(child) is dict and set(child) == {'role','pid','stat'} and type(child['role']) is str and child['role'] in signal.ROLES and child['role'] not in roles, 'callback child schema')
        identity = stat(child['stat'])
        need(type(child['pid']) is int and child['pid'] == identity[0] and child['stat']['parentPid'] == before[1][0], 'callback child identity')
        need(identity[0] not in [p for p,s in epochs], 'distinct child pid')
        epochs.append(identity); roles.add(child['role'])
    need(type(foot['callbacks']) is list and len(foot['callbacks']) <= 2, 'callback count')
    seen = set()
    for cb in foot['callbacks']:
        need(type(cb) is dict and set(cb) == {'role','return','mono'} and type(cb['role']) is str and cb['role'] in roles and cb['role'] not in seen, 'callback schema')
        need(type(cb['return']) is int and cb['return'] == signal.ROLES[cb['role']] and initialized[0] <= mono(cb['mono']) <= after[0], 'callback value/time')
        seen.add(cb['role'])
    for epoch in owned_rows(foot['owned'], nonce):
        if epoch not in epochs:
            need(epoch[0] not in [p for p,s in epochs], 'owned pid epoch changed'); epochs.append(epoch)
    masks = [v[2] for v in (before,initialized,after)]
    blocked = [bool(int(v['SigBlk'],16) & (1 << 16)) for v in masks]
    return dict(probeComplete=True, callbacksQualified=seen == set(signal.ROLES) and blocked == [False]*3,
                observedTimeouts=[] if owned_watchdog else observed_timeouts(rows[0]['owned'],nonce,'timeout'),
                masks=masks,sigchldBlocked=blocked,callbackRoles=sorted(seen),actualLoopNs=after[0]-initialized[0],
                pidEpochs=[dict(pid=p,startTicks=s) for p,s in epochs],rawSha256=sha(raw))


POST_CLOCK = r'''let n=ARGV[0],r=int(ARGV[1]);if(!match(n||'',/^[a-f0-9]{32}$/)||!match(ARGV[1]||'',/^[0-9]{1,3}$/)||r<0||r>255)die('wall args');printf('%J\n',{schema:1,kind:'wallReceipt',nonce:n,mono:clock(true),innerReturn:r});'''


def launch(nonce, mode, script):
    signal.nonce_value(nonce)
    need(mode in ('hardwall','timeout') and type(script) is bytes and 0 < len(script) <= 16384 and b'\nBM_SOURCE_TIMEOUT_UC\n' not in script, 'launch inputs')
    command = ('umask 077; ulimit -t 20 && ulimit -v 65536 && ulimit -f 32768 && '
               '/bin/busybox timeout -s KILL 18 /bin/sh -s -- ' + nonce + ' ' + mode +
               '; r=$?; printf "bm-source-timeout rc=%s\\n" "$r" >&2; exit "$r"')
    # Shell stdin owns a here-document, so the child cannot consume the receipt
    # program or shell continuation as ucode. No argv passes a large -e body.
    prefix = '/bin/busybox timeout -s KILL 1 ' if mode == 'hardwall' else ''
    body = (prefix + '/usr/bin/ucode -- - "$1" "$2" <<\'BM_SOURCE_TIMEOUT_UC\'\n').encode() + script + b'\nBM_SOURCE_TIMEOUT_UC\n'
    if mode == 'hardwall':
        body += ('r=$?\n/usr/bin/ucode -e ' + shlex.quote(POST_CLOCK) + ' -- "$1" "$r"\n').encode()
    else:
        body += b'exit $?\n'
    need(len(body) <= 32768 and len(POST_CLOCK) < 1024 and len(command) < 1024, 'launch size')
    return command, body


def physical(record, leg, cap, *, stderr_cap=STDERR_CAP):
    bodies = {}
    for name, limit in (('stdout',cap),('stderr',stderr_cap)):
        pin = record.get(name)
        need(type(pin) is dict and type(pin.get('path')) is str, 'physical path')
        raw, actual = read_file(pin['path'], limit+1)
        leg.setdefault('rawPins',{})[record['label']+'-'+name] = actual
        need(pin.get('truncated') is False and len(raw) <= limit and pin.get('bytes') == len(raw) and pin.get('sha256') == actual['sha256'], 'physical pin/cap')
        bodies[name] = raw
    need(record.get('state') == 'finished' and type(record.get('exit')) is int and
         record.get('cleanup',{}).get('stopped') is True and not record.get('artifactError'), 'physical closure')
    return bodies


def direct_transport(owner, leg, mode, nonce, script):
    owner.guard(); owner.counter += 1
    label = 'ordinary-%03d-source-timeout-%s' % (owner.counter,mode)
    command, body = launch(nonce,mode,script)
    remaining = owner.deadline - time.monotonic()
    need(remaining >= LOCAL_SECONDS, 'owner budget for full bounded leg')
    record = dict(label=label,inputBytes=len(body),inputSha256=sha(body),launcher='busybox-timeout-18-original-ssh')
    owner.row['commands'].append(record);leg.setdefault('commands',[]).append(record);owner.vm.save()
    failure = None
    try:
        ds.bounded_command(owner.vm.ssh+[command], timeout=LOCAL_SECONDS, stdout_cap=STDOUT_CAP,
                           stderr_cap=STDERR_CAP,input_bytes=body,record=record,on_record=lambda unused:owner.vm.save(),
                           out_dir=owner.vm.out,label=label)
    except (Exception,KeyboardInterrupt) as error:
        failure = error
    finally:
        # Retain both available prefixes even if the first read fails.
        for name, cap in (('stdout',STDOUT_CAP+1),('stderr',STDERR_CAP+1)):
            try:
                if record.get(name,{}).get('path'):
                    unused,pin=read_file(record[name]['path'],cap);leg.setdefault('rawPins',{})[label+'-'+name]=pin
            except (Exception,KeyboardInterrupt) as error:leg['errors'].append('raw retention '+name+': '+str(error))
        owner.guard();owner.vm.save()
    need(failure is None and not leg['errors'], 'custom SSH transport/retention failed: '+str(failure))
    raw=physical(record,leg,STDOUT_CAP)
    need(record['exit']==0 and raw['stderr']==b'bm-source-timeout rc=0\n' and
         'remoteSystemReturns' not in record and 'remoteDescendantsUnknown' not in record,'exact independent marker/exit')
    return raw['stdout']


def standard(owner, leg, label, argv, body, cap=STDOUT_CAP):
    start=len(owner.row['commands']);capture=None
    try:
        capture=owner.command(label,argv,body,cap=cap,seconds=5,allow_failure=True)
    finally:
        recs=owner.row['commands'][start:];leg.setdefault('commands',[]).extend(recs)
        for record in recs:
            for name,limit in (('stdout',cap+1),('stderr',STDERR_CAP+1)):
                try:
                    if record.get(name,{}).get('path'):
                        unused,pin=read_file(record[name]['path'],limit);leg.setdefault('rawPins',{})[record['label']+'-'+name]=pin
                except (Exception,KeyboardInterrupt) as error:leg['errors'].append('raw retention '+name+': '+str(error))
        owner.vm.save()
    need(not leg['errors'] and len(recs)==1 and capture is not None,'standard retained command')
    raw=physical(recs[0],leg,cap)
    need(type(capture.exit_code) is int and 0 <= capture.exit_code <= 255 and
         recs[0].get('remoteSystemReturns')==[capture.exit_code] and recs[0].get('remoteDescendantsUnknown') is False and
         recs[0]['exit']==(0 if capture.exit_code==0 else 1) and capture.stdout==raw['stdout'] and
         raw['stderr']==capture.stderr+('bm-decision-command rc=%s\n'%capture.exit_code).encode(),'standard marker')
    return capture


def capability(capture):
    need(type(capture.exit_code) is int and 0<=capture.exit_code<=255,'help status')
    text=(capture.stdout+capture.stderr).decode('ascii')
    need(len(text)<=16384 and 'BusyBox v' in text and re.search(r'\btimeout\b',text) and
         re.search(r'-s\s+SIG',text) and re.search(r'\bPROG\b',text) and re.search(r'\bSECS\b',text),'BusyBox timeout syntax not established')
    return dict(helpReturn=capture.exit_code,helpSha256=sha(capture.stdout+capture.stderr),syntaxObserved=True)


def toolpath(value):
    need(type(value) is str and 0<len(value)<=512 and re.fullmatch(r'/[A-Za-z0-9_./-]+',value),'tool path')
    parts=[]
    for part in value.split('/'):
        if part in ('','.') :continue
        if part=='..':
            need(bool(parts),'tool parent');parts.pop()
        else:parts.append(part)
    return '/'+ '/'.join(parts)


def tool_identity(value, kind):
    need(type(value) is dict and set(value)=={'dev','inode','uid','gid','mode','nlink','size','mtime','ctime','type'},'tool identity')
    need(value['type']==kind and type(value['uid']) is int and value['uid']==0,'tool type/root')
    for field in ('inode','gid','mode','nlink','size','mtime','ctime'):integer(value[field],0,1<<53)
    need(type(value['dev']) is dict and set(value['dev'])=={'major','minor'},'tool device')
    for number in value['dev'].values():integer(number,0,1<<32)
    if kind=='file':
        need(value['nlink']==1 and 0<value['size']<=16777216,'tool regular bound')


def decode_tools(raw, nonce, boot):
    rows=records(raw);need(len(rows)==1,'tools record count');row=rows[0]
    need(type(row) is dict and set(row)=={'schema','kind','nonce','bootId','mono','tools'} and type(row['schema']) is int and row['schema']==1 and row['kind']=='tools' and row['nonce']==nonce and row['bootId']==boot,'tools scope')
    mono(row['mono']);values=row['tools']
    need(type(values) is list and len(values)==len(TOOL_PATHS),'fixed tools count')
    for value,wanted in zip(values,TOOL_PATHS):
        need(type(value) is dict and value.get('input')==wanted and type(value.get('chain')) is list and len(value['chain'])<=5,'tool schema')
        state=value.get('state');need(state in ('present','absent','unread'),'tool state')
        need(set(value)=={'input','state','chain',{'present':'pin','absent':'missing','unread':'error'}[state]},'tool state fields')
        expected=wanted;seen=set()
        for i,link in enumerate(value['chain']):
            need(type(link) is dict and set(link)=={'path','identity','target'} and link['path']==expected and expected not in seen,'tool chain path')
            seen.add(expected);target=link['target']
            if target is None:
                need(state=='present' and i==len(value['chain'])-1,'tool final chain');tool_identity(link['identity'],'file')
            else:
                need(i<4 and type(target) is str and 0<len(target)<=512 and re.fullmatch(r'[A-Za-z0-9_./-]+',target),'tool link')
                tool_identity(link['identity'],'link')
                expected=toolpath(target if target.startswith('/') else str(Path(expected).parent).replace('\\','/')+'/'+target)
        if state=='present':
            p=value['pin'];need(value['chain'] and value['chain'][-1]['target'] is None and type(p) is dict and set(p)=={'path','sha256','identity'} and p['path']==expected and p['identity']==value['chain'][-1]['identity'] and type(p['sha256']) is str and re.fullmatch(r'[a-f0-9]{64}',p['sha256']),'tool final pin')
        elif state=='absent':need(value['missing']==expected,'tool missing path')
        else:need(type(value['error']) is str and 0<len(value['error'].encode())<=512,'tool unread error')
    return values


def tool_inventory(owner, meta, nonce, boot, script):
    """Fixed metadata and pinned help only; no alternate launcher grant."""
    before=standard(owner,meta,'source-timeout-tools-before',['/usr/bin/ucode','--','-',nonce,'tools'],script)
    need(before.exit_code==0 and before.stderr==b'','tools command')
    values=decode_tools(before.stdout,nonce,boot);meta['toolsBefore']=values
    need(all(v['state']!='unread' for v in values),'fixed tool unread; no execution')
    bypath={v['input']:v for v in values};applets=[];helps=[]
    if bypath['/bin/busybox']['state']=='present':
        got=standard(owner,meta,'source-timeout-busybox-list',['/bin/busybox','--list'],b'',32768)
        need(got.exit_code==0 and got.stderr==b'' and got.stdout.endswith(b'\n'),'BusyBox list command')
        applets=got.stdout.decode('ascii').splitlines()
        need(0<len(applets)<=2048 and len(set(applets))==len(applets) and all(re.fullmatch(r'[A-Za-z0-9_.+-]{1,64}',v) for v in applets),'BusyBox list grammar/cap')
        meta['busyboxApplets']=applets
    # A retained alternative's --help is capability evidence only. Its argv,
    # wall policy and ownership have not been qualified by the existing route.
    for path in TOOL_PATHS[:3]:
        if bypath[path]['state']!='present':continue
        got=standard(owner,meta,'source-timeout-existing-help-'+Path(path).name,[path,'--help'],b'',16384)
        helps.append(dict(path=path,returnCode=got.exit_code,stdoutSha256=sha(got.stdout),stderrSha256=sha(got.stderr)))
    meta['alternativeHelp']=helps
    after=standard(owner,meta,'source-timeout-tools-after',['/usr/bin/ucode','--','-',nonce,'tools'],script)
    need(after.exit_code==0 and after.stderr==b'','closing tools command')
    last=decode_tools(after.stdout,nonce,boot);meta['toolsAfter']=last
    need(last==values,'fixed tool inventory drift')
    meta['inventoryComplete']=True
    need('timeout' in applets,'BusyBox timeout absent; alternative help retained; launcher design/qualification pending')
    return values


def runtime_value(raw, nonce, boot):
    rows=records(raw);need(len(rows)==1,'runtime record count');row=rows[0]
    need(type(row) is dict and set(row)=={'schema','kind','nonce','bootId','runtime'} and type(row['schema']) is int and row['schema']==1 and row['kind']=='runtime' and row['nonce']==nonce and row['bootId']==boot,'runtime schema')
    r=row['runtime'];need(type(r) is dict and set(r)=={'busybox','ucode','files','mappings','maps'},'runtime fields')
    need(type(r['files']) is dict and 1<=len(r['files'])<=16 and type(r['mappings']) is list and 1<=len(r['mappings'])<=128 and type(r['maps']) is str and len(r['maps'].encode())<=65536,'runtime bounds')
    files=[r['busybox'],r['ucode'],*r['files'].values()]
    for p in files:
        need(type(p) is dict and set(p)=={'path','sha256','identity'} and type(p['path']) is str and re.fullmatch(r'/[A-Za-z0-9_./-]+',p['path']) and re.fullmatch(r'[a-f0-9]{64}',p.get('sha256','')),'runtime pin')
        s=p['identity'];need(type(s) is dict and set(s)=={'dev','inode','uid','gid','mode','nlink','size','mtime','ctime','type'},'runtime identity')
        need(s['type']=='file' and type(s['uid']) is int and s['uid']==0 and type(s['nlink']) is int and s['nlink']==1,'runtime regular root')
        for field in ('inode','gid','mode','size','mtime','ctime'):integer(s[field],0,1<<53)
        integer(s['size'],1,16777216)
        need(type(s['dev']) is dict and set(s['dev'])=={'major','minor'},'runtime device')
        for v in s['dev'].values():integer(v,0,1<<32)
    need(r['busybox']['path']=='/bin/busybox' and r['ucode']['path']=='/usr/bin/ucode','runtime executables')
    for p,v in r['files'].items():need(p==v['path'],'runtime path key')
    paths=set(r['files'])
    need('/usr/bin/ucode' in paths and r['files']['/usr/bin/ucode']==r['ucode'] and
         sum(Path(p).name=='fs.so' for p in paths)==1 and sum(Path(p).name=='uloop.so' for p in paths)==1 and
         sum(bool(re.fullmatch(r'libubox\.so(?:\.[A-Za-z0-9_.-]+)?',Path(p).name)) for p in paths)==1,'actual runtime module set')
    for m in r['mappings']:
        need(type(m) is dict and set(m)=={'path','permissions','offset','sha256'} and m['path'] in paths and m['sha256']==r['files'][m['path']]['sha256'] and re.fullmatch(r'[rwxps-]{4}',m['permissions']) and re.fullmatch(r'[a-f0-9]+',m['offset']),'runtime mapping')
    need(set(m['path'] for m in r['mappings'])==paths,'runtime mapping coverage')
    parsed=[]
    lines=r['maps'].split('\n')
    need(lines[-1]=='' and len(lines)<=1025,'runtime map termination/count')
    previous=0
    for line in lines[:-1]:
        m=re.fullmatch(r'([a-f0-9]+)-([a-f0-9]+) ([rwxps-]{4}) ([a-f0-9]+) ([a-f0-9]+):([a-f0-9]+) ([0-9]+)(?: +(.*))?',line)
        need(m is not None,'runtime maps grammar')
        start,end=int(m[1],16),int(m[2],16)
        need(previous<=start<end<=1<<64,'runtime maps order');previous=end
        path=m[8] or None
        if path is None or not path.startswith('/'):continue
        need(path in paths,'runtime maps unpinned path')
        identity=r['files'][path]['identity']
        need(int(m[7])==identity['inode'] and int(m[5],16)==identity['dev']['major'] and int(m[6],16)==identity['dev']['minor'],'runtime map backing identity')
        parsed.append(dict(path=path,permissions=m[3],offset=m[4],sha256=r['files'][path]['sha256']))
    need(parsed==r['mappings'],'runtime raw map correspondence')
    # Addresses/heap nonce are retained diagnostics, not a process epoch.
    return {k:v for k,v in r.items() if k!='maps'}


def closure_body(nonce, epochs):
    signal.nonce_value(nonce);need(type(epochs) is list and 1<=len(epochs)<=32,'closure epochs')
    for e in epochs:
        need(type(e) is dict and set(e)=={'pid','startTicks'},'closure epoch');integer(e['pid'],1,signal.PID_MAX)
        need(type(e['startTicks']) is str and re.fullmatch(r'[1-9][0-9]{0,19}',e['startTicks']),'closure ticks')
    # Neither nonce nor epochs is in argv, so the closure census cannot match
    # itself or its outer timed command as a remaining diagnostic descendant.
    source=SCRIPT.read_bytes().split(b'// ENTRY:')[0]
    return source+('\nlet n='+json.dumps(nonce)+',e='+json.dumps(epochs,separators=(',',':'))+';\n').encode()+CLOSURE_TAIL.encode()


CLOSURE_TAIL = r'''
let survivors=owned(n),names=fs.lsdir('/proc'),closed=[];
check(length(survivors)==0 && type(names)=='array' && length(names)<=8192,'nonce process remains');
for(let x in e){if(index(names,''+x.pid)>=0){let s=stat(x.pid);check(s.startTicks!=x.startTicks,'owned process remains');}push(closed,{pid:x.pid,startTicks:x.startTicks,gone:true});}
emit({schema:1,kind:'closure',nonce:n,closed:closed,nonceMatches:0,mono:clock(true)});
'''


def decode_closure(raw, nonce, epochs):
    rows=records(raw);need(len(rows)==1,'closure count');v=rows[0]
    need(type(v) is dict and set(v)=={'schema','kind','nonce','closed','nonceMatches','mono'} and type(v['schema']) is int and v['schema']==1 and v['kind']=='closure' and v['nonce']==nonce and type(v['nonceMatches']) is int and v['nonceMatches']==0,'closure schema')
    need(v['closed']==[dict(e,gone=True) for e in epochs] and all(type(e.get('gone')) is bool for e in v['closed']),'closure exact epochs')
    mono(v['mono'])


def owned_program(script, role, execution=('/usr/bin/ucode','--','-'), *, target_program=None):
    """Exact fixed production functions; native tests vary only loader argv."""
    need(role in ('watch','ready','cancel','target','fixture','sender'),'owned role')
    need(type(script) is bytes and 0<len(script)<=16384,'owned script cap')
    common=script.split(b'// Fixed tool metadata only.')[0]
    shared=script.split(b'// OWNED SIGNAL COMMON\n')[1].split(b'// OWNED WATCHDOG\n')[0]
    watch=script.split(b'// OWNED WATCHDOG\n')[1].split(b'// OWNED TARGET\n')[0]
    target=script.split(b'// OWNED TARGET\n')[1].split(b'// OWNED PARTS END\n')[0]
    callbacks_=script.split(b'function header(')[1].split(b'// OWNED SIGNAL COMMON\n')[0]
    callbacks_=b'function header('+callbacks_
    argv=list(execution)
    need(3<=len(argv)<=5 and all(type(x) is str and 0<len(x)<1024 for x in argv) and argv[-2:]==['--','-'],'owned execution')
    body=common+shared+('\nownedExec='+json.dumps(argv,separators=(',',':'))+';\n').encode()
    if role=='watch':body+=watch+b"\nwatch(ARGV[0],substr(ARGV[1],12),int(ARGV[2]),[int(ARGV[3]),int(ARGV[4])]);\n"
    elif role=='target':
        need(target_program is None or (type(target_program) is bytes and 0<len(target_program)<=12000),'fixed target program')
        body+=(callbacks_ if target_program is None else target_program)+target+b"\ngated(ARGV[0],substr(ARGV[1],13));\n"
    elif role=='fixture':body+=target+b'\nfixture(ARGV[0]);\n'
    elif role=='ready':body+=b"\nlet v=await_handler(ARGV[2],ARGV[0],ARGV[1],int(ARGV[3]),null,16384);printf('bm-owned-ready %s %d %s %d %d %d %d\\n',ARGV[0],v.row.stat.pid,v.row.stat.startTicks,v.begin[0],v.begin[1],v.end[0],v.end[1]);\n"
    elif role=='cancel':body+=b"\nlet v=exact(ARGV[2],ARGV[0],ARGV[1],int(ARGV[4]),ARGV[3]);send(v,ARGV[0],ARGV[1],'TERM');emit({schema:2,kind:'cancelDone',nonce:ARGV[0],self:stat('self'),target:v.stat,mono:clock(true)});\n"
    else:body+=b"\nlet v=await_handler(ARGV[2],ARGV[0],'owned-signal-fixture',int(ARGV[3]),null,16896);emit({schema:2,kind:'fixtureSender',nonce:ARGV[0],self:stat('self'),target:v.row.stat,begin:v.begin,mono:v.end});send(v.row,ARGV[0],'owned-signal-fixture','USR1');sleep(50);send(v.row,ARGV[0],'owned-signal-fixture','TERM');\n"
    need(len(body)<=(24000 if target_program is not None else 12000),'fixed owned body cap');return body


def owned_launch(nonce, mode, script, execution=('/usr/bin/ucode','--','-'), *, target_program=None):
    signal.nonce_value(nonce);need(mode in ('fixture','hardwall','timeout'),'owned mode')
    need(target_program is None or mode=='timeout','source target only normal watchdog mode')
    exe=' '.join(shlex.quote(v) for v in execution)
    command=('umask 077; ulimit -t 20 && ulimit -v 65536 && ulimit -f 32768 && /bin/sh -s -- '+nonce+' '+mode+
             '; r=$?; printf "bm-source-watchdog rc=%s\\n" "$r" >&2; exit "$r"')
    def uc(role,args,opening=''):
        marker='BM_OWNED_'+role.upper()
        body=owned_program(script,role,execution,target_program=target_program if role=='target' else None)
        need(('\n'+marker+'\n').encode() not in body,'owned heredoc boundary')
        redirect=' 1>&2' if role in ('watch','sender') else ''
        return (opening+exe+' '+args+redirect+" <<'"+marker+"'\n").encode()+body+('\n'+marker+'\n').encode()
    body=b'trap "" HUP PIPE\nn=$1; m=$2\n'
    if mode=='fixture':
        body+=uc('fixture','"$n" owned-signal-fixture',opening='')
        # Background the complete heredoc command, not a detached sleep.
        body=body.replace(b" <<'BM_OWNED_FIXTURE'\n",b" <<'BM_OWNED_FIXTURE' &\n",1)
        body+=b'p=$!\n'+uc('sender','"$n" owned-signal-send "$p" "$$"')
        body+=b's=$?\nwait "$p"; t=$?\nprintf "bm-owned-parent %s fixture %s %s\\n" "$n" "$t" "$s"\n[ "$s" = 0 ] && [ "$t" = 0 ]\n'
    else:
        # EXIT handles failure before/after target wait. Never cancel the only
        # watchdog while an owned target is still running.
        body+=b'w=; wt=; p=; waited=0; closed=0; t=99; c=99; wr=99\ncleanup() {\n[ "$closed" = 0 ] || return\nclosed=1\nif [ -n "$p" ] && [ "$waited" = 0 ]; then wait "$p"; t=$?; waited=1; fi\nif [ -n "$w" ] && [ -n "$wt" ]; then\n'
        body+=uc('cancel','"$n" "owned-watch-$m" "$w" "$wt" "$$"')
        body+=b'c=$?\nfi\nif [ -n "$w" ]; then wait "$w"; wr=$?; fi\n}\ntrap cleanup EXIT\n'
        # Core clock only: no timed system in either diagnostic's ancestry.
        clock_code="let t=clock(true);printf('%d %d\\n',t[0],t[1]);"
        clock_exe=' '.join(shlex.quote(v) for v in execution[:-2])
        body+=('launch=$('+clock_exe+' -e '+shlex.quote(clock_code)+') || exit 1\nset -- $launch\nls=$1; ln=$2\nprintf "bm-owned-start %s %s %s %s %s\\n" "$n" "$m" "$$" "$ls" "$ln"\n').encode()
        body+=uc('watch','"$n" "owned-watch-$m" "$$" "$ls" "$ln"')
        body=body.replace(b" <<'BM_OWNED_WATCH'\n",b" <<'BM_OWNED_WATCH' &\n",1)
        body+=b'w=$!\nready=$(\n'+uc('ready','"$n" "owned-watch-$m" "$w" "$$"')+b') || exit 1\nprintf "%s\\n" "$ready"\nset -- $ready\nwt=$4\n'
        body+=uc('target','"$n" "owned-target-$m"')
        body=body.replace(b" <<'BM_OWNED_TARGET'\n",b" <<'BM_OWNED_TARGET' &\n",1)
        body+=b'p=$!\nwait "$p"; t=$?; waited=1\ncleanup\ntrap - EXIT\nprintf "bm-owned-parent %s %s %s %s %s\\n" "$n" "$m" "$t" "$c" "$wr"\n[ "$c" = 0 ] && [ "$wr" = 0 ] || exit 1\nif [ "$m" = hardwall ]; then [ "$t" != 0 ]; else [ "$t" = 0 ]; fi\n'
    need(len(command)<1024 and len(body)<=32768,'owned launch size');return command,body


def owned_stderr(raw,mode,marker=True):
    # Legacy marker-only helper; paired owned streams use owned_stream_records.
    ending=b'bm-source-watchdog rc=0\n' if marker else b''
    return raw==ending or (mode=='hardwall' and raw==b'Killed\n'+ending)


def owned_transport(owner,leg,mode,nonce,script):
    owner.guard();owner.counter+=1
    label='ordinary-%03d-source-watchdog-%s'%(owner.counter,mode)
    command,body=owned_launch(nonce,mode,script)
    need(owner.deadline-time.monotonic()>=LOCAL_SECONDS,'owner budget for owned leg')
    record=dict(label=label,inputBytes=len(body),inputSha256=sha(body),launcher='owned-watchdog-original-ssh')
    owner.row['commands'].append(record);leg.setdefault('commands',[]).append(record);owner.vm.save();failure=None
    try:
        ds.bounded_command(owner.vm.ssh+[command],timeout=LOCAL_SECONDS,stdout_cap=STDOUT_CAP,stderr_cap=OWNED_TOTAL_CAP,aggregate_cap=OWNED_TOTAL_CAP,
                           input_bytes=body,record=record,on_record=lambda unused:owner.vm.save(),out_dir=owner.vm.out,label=label)
    except (Exception,KeyboardInterrupt) as error:failure=error
    finally:
        for name,cap in (('stdout',STDOUT_CAP+1),('stderr',OWNED_TOTAL_CAP+1)):
            try:
                if record.get(name,{}).get('path'):
                    unused,pin=read_file(record[name]['path'],cap);leg.setdefault('rawPins',{})[label+'-'+name]=pin
            except (Exception,KeyboardInterrupt) as error:leg['errors'].append('raw retention '+name+': '+str(error))
        owner.guard();owner.vm.save()
    need(failure is None and not leg['errors'],'owned SSH/retention: '+str(failure))
    raw=physical(record,leg,STDOUT_CAP,stderr_cap=OWNED_TOTAL_CAP)
    need(record['exit']==0 and len(raw['stdout'])+len(raw['stderr'])<=OWNED_TOTAL_CAP and
         'remoteSystemReturns' not in record and 'remoteDescendantsUnknown' not in record,'owned marker/exit')
    owned_stream_records(raw['stdout'],raw['stderr'],nonce,mode,marker=True)
    return raw


def raw_stat(raw):
    m=re.fullmatch(r'([1-9][0-9]*) \(.*\) ([A-Z]) (.*)',raw)
    need(m is not None,'kill child stat grammar');fields=m[3].split()
    need(len(fields)>=19 and re.fullmatch(r'[0-9]+',fields[0]) and re.fullmatch(r'[1-9][0-9]{0,19}',fields[18]),'kill child stat fields')
    value=dict(pid=int(m[1]),parentPid=int(fields[0]),startTicks=fields[18],raw=raw+'\n');stat(value);return value


def owned_records(raw,nonce, *, cap=STDOUT_CAP):
    need(type(cap) is int and 0<cap<=OWNED_TOTAL_CAP and type(raw) is bytes and 0<len(raw)<=cap and raw.endswith(b'\n'),'owned raw cap/termination')
    lines=raw.splitlines();need(1<=len(lines)<=32 and all(0<len(x)<=49152 for x in lines),'owned row cap')
    out=[]
    for line in lines:
        text=line.decode('utf-8')
        if text.startswith('bm-owned-'):
            m=re.fullmatch(r'bm-owned-kill ([a-f0-9]{32}) (USR1|TERM|KILL) (.+)',text)
            if m:out.append(dict(kind='killChild',nonce=m[1],signal=m[2],stat=raw_stat(m[3])));continue
            m=re.fullmatch(r'bm-owned-start ([a-f0-9]{32}) (hardwall|timeout) ([1-9][0-9]{0,6}) ([0-9]+) ([0-9]+)',text)
            if m:out.append(dict(kind='start',nonce=m[1],mode=m[2],pid=int(m[3]),mono=[int(m[4]),int(m[5])])) ;continue
            m=re.fullmatch(r'bm-owned-ready ([a-f0-9]{32}) ([1-9][0-9]{0,6}) ([1-9][0-9]{0,19}) ([0-9]+) ([0-9]+) ([0-9]+) ([0-9]+)',text)
            if m:out.append(dict(kind='ready',nonce=m[1],pid=int(m[2]),startTicks=m[3],begin=[int(m[4]),int(m[5])],mono=[int(m[6]),int(m[7])])) ;continue
            m=re.fullmatch(r'bm-owned-parent ([a-f0-9]{32}) (fixture|hardwall|timeout) ([0-9]{1,3}) ([0-9]{1,3})(?: ([0-9]{1,3}))?',text)
            need(m is not None,'unknown owned marker')
            out.append(dict(kind='parent',nonce=m[1],mode=m[2],targetReturn=int(m[3]),helperReturn=int(m[4]),watchReturn=int(m[5]) if m[5] is not None else None));continue
        value=loads(line);need(type(value) is dict,'owned object');out.append(value)
    need(all(r.get('nonce')==nonce for r in out),'owned nonce');return out



def owned_stream_records(raw,stderr,nonce,mode, *, marker=False,prefix=False,source=False,seam=False):
    return signal.owned_stream_records(raw,stderr,nonce,mode,parser=owned_records,stdout_cap=STDOUT_CAP,total_cap=OWNED_TOTAL_CAP,marker=marker,prefix=prefix,source=source,seam=seam)

def decode_owned(raw,nonce,boot,mode, *, stderr=b'', marker=False, source=False):
    signal.nonce_value(nonce);need(mode in ('fixture','hardwall','timeout'),'owned decode mode')
    out_rows,err_rows=owned_stream_records(raw,stderr,nonce,mode,marker=marker,source=source)
    rows=out_rows+err_rows;epochs=[] # Kind lookup, not chronology.

    need(type(source) is bool and (not source or mode=='timeout'),'source owned mode')
    source_rows=[v for v in rows if v.get('kind')=='source'] if source else []
    def one(kind,keys=None):
        matches=[v for v in rows if v.get('kind')==kind];need(len(matches)==1,'owned count '+kind);v=matches[0]
        if keys is not None:need(set(v)=={'schema','kind','nonce',*keys} and type(v['schema']) is int and v['schema']==2,'owned schema '+kind)
        return v
    def keep(value):
        identity=stat(value)
        old=[v for v in epochs if v['pid']==identity[0]]
        need(not old or old==[dict(pid=identity[0],startTicks=identity[1])],'owned reused pid')
        if not old:epochs.append(dict(pid=identity[0],startTicks=identity[1]))
        return identity
    def proc_value(value,role,parent=None):
        owned_rows([value],nonce);identity=keep(value['stat']);need(value['exe']=='/usr/bin/ucode','owned ucode exe')
        expected='/usr/bin/ucode\0--\0-\0'+nonce+'\0'+role+'\0'
        need(value['cmdline'].startswith(expected) and value['cmdline'].endswith('\0'),'owned argv role')
        if parent is not None:need(value['stat']['parentPid']==parent,'owned parent')
        return identity
    def masks(value,wanted):
        for name in ('SigBlk','SigCgt','SigIgn'):
            found=re.findall(r'^'+name+r':[ \t]+([a-fA-F0-9]{16})$',value['status'],re.M);need(len(found)==1,'owned '+name)
            number=int(found[0],16)
            need((number&wanted)==(wanted if name=='SigCgt' else 0),'owned handler/mask '+name)
        need(not int(re.findall(r'^SigBlk:[ \t]+([a-fA-F0-9]{16})$',value['status'],re.M)[0],16)&(1<<16),'owned SIGCHLD blocked')
    parent=one('parent');need(parent['mode']==mode and parent['helperReturn']==0 and parent['watchReturn']==(None if mode=='fixture' else 0),'owned parent returns')
    integer(parent['targetReturn'],0,255)
    need((parent['targetReturn']!=0) if mode=='hardwall' else parent['targetReturn']==0,'owned target return')
    ordered=err_rows+out_rows if mode!='fixture' else err_rows
    signals=[r for r in ordered if r.get('kind')=='signal'];children=[r for r in ordered if r.get('kind')=='killChild']
    wanted_signals=['USR1','TERM'] if mode in ('fixture','timeout') else ['USR1','KILL','TERM']
    need([r.get('signal') for r in signals]==wanted_signals and [r.get('signal') for r in children]==wanted_signals,'owned ordered signals')
    for receipt,child in zip(signals,children):
        need(set(receipt)=={'schema','kind','nonce','role','signal','issuer','target','before','mono','return'} and type(receipt['schema']) is int and receipt['schema']==2 and type(receipt['return']) is int and receipt['return']==0,'owned signal receipt')
        keep(receipt['issuer']);keep(receipt['target']);keep(child['stat'])
        need(child['stat']['parentPid']==receipt['issuer']['pid'] and mono(receipt['before'])<=mono(receipt['mono']),'owned signal child/clock')
        stream=out_rows if receipt in out_rows else err_rows
        need(child in stream and stream.index(child)<stream.index(receipt),'owned signal raw order')
    need(all(mono(a['mono'])<=mono(b['before']) for a,b in zip(signals,signals[1:])),'owned cross-phase signal clock')
    if mode=='fixture':
        h=one('fixtureReady',{'self','parent','mono'});f=one('fixtureEnd',{'self','mono','flags'});s=one('fixtureSender',{'self','target','begin','mono'})
        target=proc_value(h['self'],'owned-signal-fixture');masks(h['self'],16896);keep(h['parent']['stat'])
        owned_rows([h['parent']],nonce);need(h['parent']['exe']=='/bin/busybox' and h['parent']['cmdline']=='/bin/sh\0-s\0--\0'+nonce+'\0fixture\0' and h['self']['stat']['parentPid']==h['parent']['stat']['pid'],'fixture coordinator')
        need(keep(f['self'])==target and f['flags']==['USR1','TERM'] and 1000000000<=mono(f['mono'])-mono(h['mono'])<=2000000000,'fixture actual flags/time')
        sender=keep(s['self']);need(s['self']['parentPid']==h['parent']['stat']['pid'] and keep(s['target'])==target and 0<=mono(s['mono'])-mono(s['begin'])<=1000000000,'fixture sender readiness')
        need(all(keep(r['target'])==target and keep(r['issuer'])==sender and r['role']=='owned-signal-fixture' and mono(h['mono'])<=mono(r['before'])<=mono(r['mono'])<=mono(f['mono']) for r in signals),'fixture signal join')
        allowed={'fixtureReady','fixtureEnd','fixtureSender','signal','killChild','parent'}
        proof=dict(killQualified=True,actualWallNs=mono(f['mono'])-mono(h['mono']))
    else:
        st=one('start');ready=one('ready');w=one('watchReady',{'mode','self','parent','launch','mono'});end=one('watchEnd',{'mode','self','mono','cancelled','forced','stopped','target','armed'});g=one('targetGate',{'mode','self','mono'});a=one('targetArmed',{'mode','self','mono'});c=one('cancelDone',{'self','target','mono'})
        need(all(v['mode']==mode for v in (st,w,end,g,a)),'owned modes')
        coordinator=keep(w['parent']['stat']);owned_rows([w['parent']],nonce)
        need(w['parent']['exe']=='/bin/busybox' and w['parent']['cmdline']=='/bin/sh\0-s\0--\0'+nonce+'\0'+mode+'\0' and st['pid']==coordinator[0],'owned coordinator')
        watch=proc_value(w['self'],'owned-watch-'+mode,coordinator[0]);masks(w['self'],16384)
        need(w['self']['cmdline']=='/usr/bin/ucode\0--\0-\0'+nonce+'\0owned-watch-'+mode+'\0'+str(coordinator[0])+'\0'+str(st['mono'][0])+'\0'+str(st['mono'][1])+'\0','watch exact argv')
        need(w['launch']==st['mono'] and 0<=mono(w['mono'])-mono(st['mono'])<=1000000000,'watch launch/ready bound')
        # These observers run independently after handler installation. Neither
        # emit must precede the other; both must be bounded before target entry.
        need((ready['pid'],ready['startTicks'])==watch and 0<=mono(ready['mono'])-mono(ready['begin'])<=1000000000 and mono(st['mono'])<=mono(ready['begin'])<=mono(ready['mono'])<=mono(st['mono'])+1000000000,'watch actual readiness')
        target=proc_value(g['self'],'owned-target-'+mode,coordinator[0]);masks(g['self'],512)
        need(g['self']['cmdline']=='/usr/bin/ucode\0--\0-\0'+nonce+'\0owned-target-'+mode+'\0','target exact argv')
        need(keep(a['self'])==target and max(mono(ready['mono']),mono(w['mono']))<=mono(g['mono'])<=mono(a['mono'])<=mono(g['mono'])+1000000000,'target gate bound/order')
        arm=signals[0];cancel=signals[-1]
        need(keep(arm['issuer'])==watch and keep(arm['target'])==target and arm['role']=='owned-target-'+mode and mono(g['mono'])<=mono(arm['before'])<=mono(a['mono'])<=mono(arm['mono'])+1000000000,'actual arm signal join')
        need(keep(cancel['target'])==watch and cancel['role']=='owned-watch-'+mode and cancel['issuer']['parentPid']==coordinator[0] and keep(c['self'])==keep(cancel['issuer']) and keep(c['target'])==watch and mono(cancel['mono'])<=mono(c['mono']),'cancel epoch/receipt')
        need(keep(end['self'])==watch and keep(end['target'])==target and end['cancelled'] is True and end['forced'] is False and end['stopped'] is (mode=='hardwall') and mono(arm['mono'])<=mono(end['armed'])<=mono(end['mono']) and mono(cancel['before'])<=mono(end['mono']) and 0<mono(end['mono'])-mono(st['mono'])<=18000000000,'watch final wall/closure')
        allowed={'start','ready','watchReady','watchEnd','targetGate','targetArmed','cancelDone','signal','killChild','parent'}
        if mode=='hardwall':
            stop=signals[1];need(stop['role']=='owned-target-'+mode and keep(stop['issuer'])==watch and keep(stop['target'])==target and 500000000<=mono(stop['before'])-mono(a['mono'])<=2000000000 and mono(stop['mono'])<=mono(cancel['before']),'actual short wall')
            proof=dict(hardWallObserved=True,actualWallNs=mono(stop['before'])-mono(a['mono']),exitEncodingQualified=False)
        elif source:
            need(len(source_rows)==2,'source record count')
            for v in source_rows:
                need(set(v)=={'schema','kind','nonce','self','status','record'} and type(v['schema']) is int and v['schema']==2 and keep(v['self'])==target and type(v['record']) is dict and v['record'].get('runId')==nonce,'source target record epoch')
                need(type(v['status']) is str and len(v['status'])<=8192,'source signal status cap');masks(v,512)
            h,f=[v['record'] for v in source_rows]
            need(h.get('kind')=='header' and f.get('kind')=='footer' and mono(a['mono'])<=mono(h.get('mono'))<=mono(f.get('mono'))<=mono(cancel['before']),'source recording join')
            allowed|={'source'};proof=dict(sourceRows=[h,f],sourceTargetEpoch=dict(pid=target[0],startTicks=target[1]),sourceLauncherComplete=True)
        else:
            h=one('header');f=one('footer');sub=decode_callbacks(encode_rows([h,f]),nonce,boot,True)
            need(stat(h['beforeInit']['stat'])==target and mono(a['mono'])<=mono(h['beforeInit']['mono']) and mono(f['afterLoop']['mono'])<=mono(cancel['before']),'callback target/window join')
            for epoch in sub['pidEpochs']:
                old=[v for v in epochs if v['pid']==epoch['pid']];need(not old or old==[epoch],'callback reused pid')
                if not old:epochs.append(epoch)
            allowed|={'header','footer'};proof=dict(callbacksQualified=sub['callbacksQualified'],actualLoopNs=sub['actualLoopNs'],sigchldBlocked=sub['sigchldBlocked'])
    need(all(v.get('kind') in allowed for v in rows),'unknown/normal-finish owned record')
    need(len(epochs)<=32,'owned epochs cap')
    return dict(proof,pidEpochs=epochs,rawSha256=sha(raw),stderrSha256=sha(stderr),launcher='owned-watchdog',sourceComplete=False,globalBacklog=None,deliveryDrop=None)


def encode_rows(rows):return b''.join(json.dumps(v,separators=(',',':')).encode()+b'\n' for v in rows)


def disconnect_prefix(raw,nonce,boot, *, stderr=b'', source=False):
    """A complete, bounded live prefix can authorize local SSH closure only."""
    out_rows,err_rows=owned_stream_records(raw,stderr,nonce,'timeout',prefix=True,source=source)
    rows=out_rows+err_rows
    need(type(source) is bool,'typed source prefix')
    allowed={'start','ready','watchReady','targetGate','targetArmed','killChild','signal',('source' if source else 'header')}
    need(all(r.get('kind') in allowed for r in rows),'disconnect unknown/finished prefix')
    by={kind:[r for r in rows if r.get('kind')==kind] for kind in allowed}
    need(all(len(v)<=1 for v in by.values()),'disconnect duplicate prefix')
    if not all(by.values()):return None
    def one(kind,keys=None):
        v=by[kind][0]
        if keys is not None:need(set(v)=={'schema','kind','nonce',*keys} and type(v['schema']) is int and v['schema']==2,'disconnect schema '+kind)
        return v
    epochs=[]
    def keep(value):
        pid,ticks=stat(value);old=[v for v in epochs if v['pid']==pid]
        need(not old or old==[dict(pid=pid,startTicks=ticks)],'disconnect reused PID')
        if not old:epochs.append(dict(pid=pid,startTicks=ticks))
        return pid,ticks
    def process(value,argv,parent,wanted):
        owned_rows([value],nonce);identity=keep(value['stat'])
        need(value['exe']=='/usr/bin/ucode' and value['cmdline']==argv and value['stat']['parentPid']==parent,'disconnect owned process')
        for name in ('SigBlk','SigCgt','SigIgn'):
            mask=re.findall(r'^'+name+r':[ \t]+([a-fA-F0-9]{16})$',value['status'],re.M);need(len(mask)==1,'disconnect mask '+name)
            number=int(mask[0],16);need((number&wanted)==(wanted if name=='SigCgt' else 0),'disconnect handler/mask '+name)
            if name=='SigBlk':need(not number&(1<<16),'disconnect SIGCHLD blocked')
        return identity
    st=one('start');ready=one('ready');w=one('watchReady',{'mode','self','parent','launch','mono'});g=one('targetGate',{'mode','self','mono'});a=one('targetArmed',{'mode','self','mono'})
    need(all(v['mode']=='timeout' for v in (st,w,g,a)),'disconnect mode')
    owned_rows([w['parent']],nonce);parent=keep(w['parent']['stat'])
    need(st['pid']==parent[0] and w['parent']['exe']=='/bin/busybox' and w['parent']['cmdline']=='/bin/sh\0-s\0--\0'+nonce+'\0timeout\0','disconnect coordinator')
    watch=process(w['self'],'/usr/bin/ucode\0--\0-\0'+nonce+'\0owned-watch-timeout\0'+str(parent[0])+'\0'+str(st['mono'][0])+'\0'+str(st['mono'][1])+'\0',parent[0],16384)
    target=process(g['self'],'/usr/bin/ucode\0--\0-\0'+nonce+'\0owned-target-timeout\0',parent[0],512)
    need(w['launch']==st['mono'] and 0<=mono(w['mono'])-mono(st['mono'])<=1000000000,'disconnect watch launch')
    need((ready['pid'],ready['startTicks'])==watch and mono(st['mono'])<=mono(ready['begin'])<=mono(ready['mono'])<=mono(st['mono'])+1000000000,'disconnect readiness')
    need(keep(a['self'])==target and max(mono(w['mono']),mono(ready['mono']))<=mono(g['mono'])<=mono(a['mono'])<=mono(g['mono'])+1000000000,'disconnect target gate')
    arm=one('signal',{'role','signal','issuer','target','before','mono','return'});child=one('killChild')
    need(arm['role']=='owned-target-timeout' and arm['signal']=='USR1' and type(arm['return']) is int and arm['return']==0 and child['signal']=='USR1','disconnect USR1 receipt')
    need(keep(arm['issuer'])==watch and keep(arm['target'])==target and child['stat']['parentPid']==watch[0] and child in err_rows and err_rows.index(child)<err_rows.index(arm),'disconnect signal epoch/order');keep(child['stat'])
    need(mono(g['mono'])<=mono(arm['before'])<=mono(a['mono'])<=mono(arm['mono'])+1000000000 and mono(arm['before'])<=mono(arm['mono']),'disconnect signal clock')
    if source:
        v=one('source',{'self','status','record'});h=v['record']
        need(keep(v['self'])==target and type(h) is dict and h.get('kind')=='header' and h.get('runId')==nonce and mono(a['mono'])<=mono(h.get('mono')),'source prefix target/header')
        need(type(v['status']) is str and len(v['status'])<=8192,'source prefix status');m=re.findall(r'^SigBlk:[ \t]+([a-fA-F0-9]{16})$',v['status'],re.M)
        need(len(m)==1 and not int(m[0],16)&(1<<16),'source prefix SIGCHLD blocked')
    else:
        h=one('header');snapshot,observed=header(h,nonce,boot,'timeout',True)
        need(snapshot[1]==target and mono(a['mono'])<=snapshot[0] and not int(snapshot[2]['SigBlk'],16)&(1<<16),'disconnect header scope/mask')
        for value in h['owned']:keep(value['stat'])
    need(len(epochs)<=32,'disconnect epoch cap')
    return dict(prefixQualified=True,nonce=nonce,pidEpochs=epochs,launchMono=st['mono'],targetArmedMono=a['mono'],rawSha256=sha(raw),stderrSha256=sha(stderr),sourceComplete=False,deliveryDrop=None,**({'sourceHeader':h} if source else {}))


def local_epoch(child):
    """Read only the child owned by this Popen, with its session/group epoch."""
    need(child.poll() is None,'owned local SSH already exited')
    raw=Path('/proc/%d/stat'%child.pid).read_text();value=raw_stat(raw.rstrip('\n'))
    need(value['pid']==child.pid and value['parentPid']==os.getpid() and os.getpgid(child.pid)==child.pid and os.getsid(child.pid)==child.pid,'owned local SSH session')
    return dict(pid=child.pid,startTicks=value['startTicks'],parentPid=value['parentPid'],pgid=child.pid,sid=child.pid)


def close_local_ssh(child,expected):
    need(local_epoch(child)==expected,'owned local SSH epoch drift')
    before=time.monotonic_ns();os.killpg(child.pid,local_signal.SIGKILL);rc=child.wait(timeout=3)
    need(type(rc) is int and rc<0,'owned local disconnect return')
    try:os.killpg(child.pid,0)
    except ProcessLookupError:gone=True
    else:gone=False
    need(gone,'owned local process group remains')
    return dict(**expected,signal='SIGKILL',beforeMonoNs=before,afterMonoNs=time.monotonic_ns(),returnCode=rc,groupGone=True)


def disconnect_transport(owner,leg,nonce,script):
    """Live paired files; signals only owned local SSH."""
    need(os.name=='posix','disconnect transport requires POSIX')
    owner.guard();owner.counter+=1;label='ordinary-%03d-source-watchdog-disconnect'%owner.counter
    command,body=owned_launch(nonce,'timeout',script);need(owner.deadline-time.monotonic()>=LOCAL_SECONDS+25,'owner budget for disconnect closure')
    record=dict(label=label,launcher='owned-watchdog-disconnect-original-ssh',inputBytes=len(body),inputSha256=sha(body),state='spawn-intent',timeout=LOCAL_SECONDS,intentionalDisconnect=True)
    owner.row['commands'].append(record);leg.setdefault('commands',[]).append(record);owner.vm.save()
    child=None;identity=None;proof=None;failure=None;cleanup=[];began=time.monotonic_ns();observed=None
    paths={name:owner.vm.out/(label+'.'+name) for name in ('stdout','stderr')}
    try:
        with tempfile.TemporaryFile() as incoming,paths['stdout'].open('x+b') as out,paths['stderr'].open('x+b') as err:
            incoming.write(body);incoming.seek(0)
            child=subprocess.Popen([sys.executable,'-B','-c',LIMITED_EXEC,str(OWNED_TOTAL_CAP),*owner.vm.ssh,command],stdin=incoming,stdout=out,stderr=err,start_new_session=True)
            identity=local_epoch(child);record.update(state='running',localEpoch=identity,startedMonoNs=began);owner.vm.save()
            while time.monotonic_ns()-began<2000000000:
                need(os.fstat(out.fileno()).st_size<=STDOUT_CAP and os.fstat(err.fileno()).st_size<=OWNED_TOTAL_CAP and os.fstat(out.fileno()).st_size+os.fstat(err.fileno()).st_size<=OWNED_TOTAL_CAP,'disconnect live output cap')
                data=os.pread(out.fileno(),STDOUT_CAP+1,0);errors=os.pread(err.fileno(),OWNED_TOTAL_CAP+1,0)
                need(len(data)<=STDOUT_CAP and len(errors)<=OWNED_TOTAL_CAP and len(data)+len(errors)<=OWNED_TOTAL_CAP,'disconnect live shared cap')
                end=data.rfind(b'\n')+1;error_end=errors.rfind(b'\n')+1
                if end:
                    prefix=data[:end];error_prefix=errors[:error_end];proof=disconnect_prefix(prefix,nonce,owner.before['bootId'],stderr=error_prefix)
                    if proof is not None:
                        observed=time.monotonic_ns();proof.update(observedLocalMonoNs=observed,localStartedMonoNs=began);leg['prefixProof']=proof
                        p=owner.vm.out/(label+'.prefix')
                        with p.open('xb') as saved:saved.write(prefix)
                        unused,pin=read_file(p,STDOUT_CAP);leg.setdefault('rawPins',{})[label+'-prefix']=pin;record['triggerPrefix']=pin
                        ep=owner.vm.out/(label+'.prefix-stderr')
                        with ep.open('xb') as saved:need(saved.write(error_prefix)==len(error_prefix),'disconnect stderr prefix short write')
                        unused,epin=read_file(ep,OWNED_TOTAL_CAP);leg['rawPins'][label+'-prefix-stderr']=epin;record['triggerStderrPrefix']=epin
                        record['disconnectReceipt']=close_local_ssh(child,identity);record['error']='IntentionalOwnedSSHDisconnect';break
                need(child.poll() is None,'disconnect SSH ended before qualified prefix');time.sleep(.01)
            need(proof is not None and observed is not None,'disconnect prefix readiness deadline')
    except (Exception,KeyboardInterrupt) as error:failure=error
    finally:
        if child is not None:
            try:
                if child.poll() is None:
                    need(identity is not None,'missing owned local epoch');record['failureCleanup']=close_local_ssh(child,identity)
                else:
                    child.wait(timeout=3)
                    try:os.killpg(child.pid,0)
                    except ProcessLookupError:pass
                    else:raise ValueError('owned local process group remains after child exit')
            except (Exception,KeyboardInterrupt) as error:cleanup.append(str(error))
        record.update(state='finished',exit=child.returncode if child is not None else None,finishedMonoNs=time.monotonic_ns(),cleanup=dict(stopped=not cleanup,errors=cleanup))
        for name,cap in (('stdout',STDOUT_CAP),('stderr',OWNED_TOTAL_CAP)):
            try:
                size=paths[name].stat().st_size
                with paths[name].open('rb') as stream:raw=stream.read(cap+1)
                if size>cap+1:
                    # Preserve a bounded failed prefix, explicitly truncated.
                    saved=owner.vm.out/(label+'.'+name+'.bounded')
                    with saved.open('xb') as bounded:bounded.write(raw)
                    # Retain failed oversized bytes without qualifying truncated output.
                    unused,oversized=read_file(paths[name],OWNED_TOTAL_CAP+1)
                    record.setdefault('overCapOriginals',{})[name]=oversized
                    leg.setdefault('rawPins',{})[label+'-'+name+'-overcap']=oversized
                else:saved=paths[name]
                unused,pin=read_file(saved,cap+1);record[name]=dict(path=str(saved),bytes=len(raw),sha256=pin['sha256'],truncated=len(raw)!=size)
                leg.setdefault('rawPins',{})[label+'-'+name]=pin
            except (Exception,KeyboardInterrupt) as error:record['artifactError']=str(error);leg['errors'].append('disconnect raw retention '+name+': '+str(error))
        record['localTransportFailure']=str(failure) if failure is not None else None
        owner.evidence_pins=[*getattr(owner,'evidence_pins',[]),*leg.get('rawPins',{}).values()]
        owner.guard();owner.vm.save()
    need(failure is None and not cleanup and not leg['errors'],'disconnect transport: '+str(failure))
    raw=physical(record,leg,STDOUT_CAP,stderr_cap=OWNED_TOTAL_CAP)
    prefix,prefix_pin=read_file(record['triggerPrefix']['path'],STDOUT_CAP)
    error_prefix,error_pin=read_file(record['triggerStderrPrefix']['path'],OWNED_TOTAL_CAP)
    need(prefix_pin==record['triggerPrefix'] and proof['rawSha256']==prefix_pin['sha256'] and error_pin==record['triggerStderrPrefix'] and proof['stderrSha256']==error_pin['sha256'],'disconnect trigger prefix changed')
    need(len(raw['stdout'])+len(raw['stderr'])<=OWNED_TOTAL_CAP,'disconnect retained shared cap')
    need(type(record['exit']) is int and record['exit']<0 and record.get('disconnectReceipt',{}).get('groupGone') is True and raw['stdout'].startswith(prefix) and raw['stderr'].startswith(error_prefix),'disconnect retained failed transport')
    need('remoteSystemReturns' not in record,'disconnect must not invent remote return')
    proof['observedLocalMonoNs']=observed;proof['localStartedMonoNs']=began;return proof


def disconnect_leg(owner,row,nonce,script,first):
    leg=dict(kind='disconnect',complete=False,errors=[]);row['legs'].append(leg);proof=None;failure=None;began=time.monotonic_ns()
    try:
        need(owner.check('source-timeout-disconnect-before').key()==first,'disconnect opening book differs')
        proof=disconnect_transport(owner,leg,nonce,script);leg['proof']=proof
    except (Exception,KeyboardInterrupt) as error:failure=error;proof=leg.get('prefixProof');leg['errors'].append(str(error))
    finally:
        # Guest launch precedes reception of its armed prefix. Waiting from
        # receipt is conservative and never subtracts different clocks.
        deadline=(proof['observedLocalMonoNs']+17000000000 if proof else began+20000000000)
        try:
            need(deadline<=began+LOCAL_SECONDS*1000000000 and owner.deadline-time.monotonic()>max(0,(deadline-time.monotonic_ns())/1000000000)+10,'disconnect wait budget')
            while time.monotonic_ns()<deadline:time.sleep(max(0,min(.05,(deadline-time.monotonic_ns())/1000000000)))
            leg['wait']=dict(deadlineLocalMonoNs=deadline,finishedLocalMonoNs=time.monotonic_ns(),guestDeadlineSeconds=17)
            epochs=proof['pidEpochs'] if proof else []
            code=closure_body(nonce,epochs) if epochs else SCRIPT.read_bytes().split(b'// ENTRY:')[0]+('\nlet n='+json.dumps(nonce)+',e=[];\n').encode()+CLOSURE_TAIL.encode()
            closed=standard(owner,leg,'source-timeout-disconnect-closure',['/usr/bin/ucode','--','-'],code)
            need(closed.exit_code==0 and closed.stderr==b'','disconnect closure command');decode_closure(closed.stdout,nonce,epochs);leg['processesClosed']=True
            need(owner.check('source-timeout-disconnect-after').key()==first,'disconnect closing book differs')
        except (Exception,KeyboardInterrupt) as error:leg['errors'].append(str(error))
    need(failure is None and not leg['errors'] and proof is not None and leg.get('processesClosed') is True,'disconnect prefix/closure failed')
    proof['disconnectQualified']=True;leg['complete']=True


def run_timeout_probe(owner, *, disconnect=False):
    """Standalone callable seam. Root alone invokes this on the upgrade VM."""
    nonce=owner.run_id;signal.nonce_value(nonce);need(type(disconnect) is bool,'typed disconnect option')
    need(owner.row.get('preflightComplete') is True and not owner.created and not owner.prepare_attempted and
         owner.collector is None and owner.actor_report is None and not any(k in owner.row for k in
         ('sourceSignalProbe','sourceTimeoutProbe','subscriberCensus','receiverCapture','netifdContext')),'fresh standalone preflight required')
    row=dict(schema=1,complete=False,collectionComplete=False,launcherQualified=False,readOnly=False,diagnosticOnly=True,applied=False,
             ptrace=False,acceptance=False,sourceComplete=False,globalNotifyAccepted=False,globalBacklog=None,deliveryDrop=None,errors=[],legs=[])
    if disconnect:row['disconnectQualified']=False
    owner.row['sourceTimeoutProbe']=row;first=None;pins=None;owner.vm.save()
    try:
        script,sp=read_file(SCRIPT,16384);unused,mp=read_file(Path(__file__),65536)
        unused,old=read_file(Path(signal.__file__),65536)
        pins={SCRIPT.name:sp,Path(__file__).name:mp,Path(signal.__file__).name:old};row['sourcePins']=pins
        owner.evidence_pins=[*getattr(owner,'evidence_pins',[]),*pins.values()]
        first=owner.check('source-timeout-opening').key();row['beforeFence']=first;boot=owner.before['bootId']
        meta=dict(kind='capability',errors=[]);row['legs'].append(meta)
        tools=standard(owner,meta,'source-watchdog-tools-before',['/usr/bin/ucode','--','-',nonce,'tools'],script)
        need(tools.exit_code==0 and tools.stderr==b'','watchdog tools command')
        fixed=decode_tools(tools.stdout,nonce,boot);meta['toolsBefore']=fixed
        need(all(v['state']!='unread' for v in fixed) and all(next(v for v in fixed if v['input']==p)['state']=='present' for p in ('/bin/kill','/bin/busybox')),'watchdog kill/busybox metadata')
        initial=standard(owner,meta,'source-timeout-runtime-before',['/usr/bin/ucode','--','-',nonce,'inventory'],script)
        need(initial.exit_code==0 and initial.stderr==b'','runtime command');runtime=runtime_value(initial.stdout,nonce,boot);meta['runtime']=runtime
        final_tools=standard(owner,meta,'source-watchdog-tools-after',['/usr/bin/ucode','--','-',nonce,'tools'],script)
        need(final_tools.exit_code==0 and final_tools.stderr==b'' and decode_tools(final_tools.stdout,nonce,boot)==fixed,'watchdog tool drift')
        meta['inventoryComplete']=True;meta['complete']=True
        for mode in ('fixture','hardwall','timeout'):
            leg=dict(kind=mode,complete=False,errors=[]);row['legs'].append(leg)
            need(owner.check('source-timeout-'+mode+'-before').key()==first,'opening book differs')
            raw=owned_transport(owner,leg,mode,nonce,script)
            proof=decode_owned(raw['stdout'],nonce,boot,mode,stderr=raw['stderr'],marker=True)
            leg['proof']=proof
            close=standard(owner,leg,'source-timeout-'+mode+'-closure',['/usr/bin/ucode','--','-'],closure_body(nonce,proof['pidEpochs']))
            need(close.exit_code==0 and close.stderr==b'','closure command');decode_closure(close.stdout,nonce,proof['pidEpochs']);leg['processesClosed']=True
            need(owner.check('source-timeout-'+mode+'-after').key()==first,'closing book differs');leg['complete']=True
            # Capability and wall proof are prerequisites, never continue after
            # a failed prefix, missing closure or rejected physical marker.
        if disconnect:
            need(row['legs'][1]['proof']['killQualified'] is True and row['legs'][2]['proof']['hardWallObserved'] is True and row['legs'][3]['proof']['callbacksQualified'] is True,'disconnect requires all prior positive proofs')
            disconnect_leg(owner,row,nonce,script,first)
        final=standard(owner,meta,'source-timeout-runtime-after',['/usr/bin/ucode','--','-',nonce,'inventory'],script)
        need(final.exit_code==0 and final.stderr==b'' and runtime_value(final.stdout,nonce,boot)==runtime,'runtime backing drift')
        row['collectionComplete']=True
        row['launcherQualified']=row['legs'][1]['proof']['killQualified'] and row['legs'][2]['proof']['hardWallObserved'] and row['legs'][3]['proof']['callbacksQualified']
        row['complete']=row['launcherQualified']
        if disconnect:
            row['disconnectQualified']=bool(row['complete'] and row['legs'][-1].get('kind')=='disconnect' and row['legs'][-1].get('complete') is True and row['legs'][-1].get('proof',{}).get('disconnectQualified') is True)
            row['complete']=row['launcherQualified']=row['disconnectQualified']
    except (Exception,KeyboardInterrupt) as error:row['errors'].append(str(error))
    finally:
        try:
            last=owner.check('source-timeout-closing').key();row['afterFence']=last
            need(first is not None and last==first,'final owner book differs')
            if pins:
                for p in pins.values():need(read_file(p['path'],65536)[1]==p,'consumed source changed')
            need(not row['errors'] and all(not l['errors'] for l in row['legs']),'accumulated failure')
        except (Exception,KeyboardInterrupt) as error:
            row['errors'].append(str(error));row.update(complete=False,collectionComplete=False,launcherQualified=False)
            if disconnect:row['disconnectQualified']=False
        try:owner.vm.save()
        except (Exception,KeyboardInterrupt) as error:
            row['errors'].append('publication: '+str(error));row.update(complete=False,collectionComplete=False,launcherQualified=False)
            if disconnect:row['disconnectQualified']=False
            owner.row['complete']=False
            try:owner.vm.save()
            except (Exception,KeyboardInterrupt) as retry:raise RuntimeError('timeout probe durable failed publication unavailable') from retry
    return row
