"""Finite follow-fork observations only; no FD history or writer grant.

This module reads closed bytes. Task tokens are kernel-birth observations,
never process ownership, start ticks, signal targets or cleanup instructions.
"""
import hashlib
import re

from wire_producer import CaptureBudget, Limits, _split

PROFILE = ('-f', '-q', '-I', '1', '-ttt', '-T', '-s', '65536', '-xx', '-v', '-e', 'trace=all')
CAPTURE_PROFILES = ('all', 'all-minus-epoll_pwait')


def profile_flags(capture_profile='all', *, socket_annotations=False):
    """Two exact capture protocols; no arbitrary selector or FD/PID filter."""
    if type(capture_profile) is not str or capture_profile not in CAPTURE_PROFILES:
        raise ValueError('fork unsupported capture profile')
    if type(socket_annotations) is not bool:raise ValueError('fork typed socket annotations')
    flags=tuple('trace=!epoll_pwait' if capture_profile=='all-minus-epoll_pwait' and x=='trace=all' else x for x in PROFILE)
    return (*flags,'-yy') if socket_annotations else flags

MAX_TASKS = 64
BIRTHS = ('fork', 'vfork', 'clone', 'clone3')
WRITES = ('write', 'writev', 'pwrite64', 'pwritev', 'pwritev2', 'sendto', 'sendmsg', 'sendmmsg',
          'sendfile', 'splice', 'vmsplice', 'tee', 'copy_file_range')
FD_CALLS = ('close', 'close_range', 'dup', 'dup2', 'dup3', 'fcntl', 'socket', 'socketpair',
            'connect', 'shutdown', 'setsockopt', 'ioctl', 'open', 'openat', 'openat2',
            'pipe', 'pipe2', 'accept', 'accept4', 'recvmsg', 'recvmmsg', 'pidfd_getfd')
ASYNC = ('io_uring_setup', 'io_uring_register', 'io_uring_enter', 'io_setup', 'io_submit',
         'io_cancel', 'io_getevents', 'io_destroy', 'io_pgetevents')


def sha(body): return hashlib.sha256(body).hexdigest()


def _result(text):
    # Preserve the complete result, even when it is not a numeric return.
    hit = re.match(r'^(-?[0-9]+)(?: |$)', text)
    return int(hit[1]) if hit else None


def replay(raw, *, root_pid, root_epoch, run_id, selected_fd=None, limits=None, socket_annotations=False, capture_profile='all'):
    """Parse physical records without granting complete descriptor semantics."""
    if type(raw) is not bytes or type(root_pid) is not int or not 1 <= root_pid <= 4194304:
        raise ValueError('fork raw/root PID')
    if type(root_epoch) is not dict or type(run_id) is not str or not re.fullmatch('[a-f0-9]{32}', run_id):
        raise ValueError('fork root epoch/run')
    if selected_fd is not None and (type(selected_fd) is not int or not 0 <= selected_fd <= 1048576):
        raise ValueError('fork selected descriptor')
    if type(socket_annotations) is not bool:raise ValueError('fork typed socket annotations')
    flags=profile_flags(capture_profile,socket_annotations=socket_annotations)
    limits = Limits() if limits is None else limits
    if type(limits) is not Limits: raise ValueError('fork exact limits')
    result = dict(schema=1, profile=list(flags), rawSha256=sha(raw), rawBytes=len(raw),
                  rootPid=root_pid, rootEpoch=root_epoch, runId=run_id,
                  parserComplete=False, taskLineageQualified=False, taskClosureQualified=False,
                  descriptorHistoryQualified=False, finiteDescendantNoninterferenceQualified=False,
                  selectedDescendantAttempts=None, descriptorHistory='unknown',
                  sourceComplete=False, exclusiveWriterQualified=False, peerSocketQualified=False,
                  acceptance=False, deliveryDrop=None, globalBacklog=None, censored=True,
                  tasks=[], records=[], writeAttempts=[], errors=[],
                  unknownReasons=['descriptor history and selected-socket alias identity are unqualified'],
                  physicalRecords=raw.count(b'\n'), pairedLogicalRecords=0, maxTasks=MAX_TASKS)
    if capture_profile!='all':result['captureProfile']=capture_profile
    budget = CaptureBudget(limits)
    kept, refusal = budget.consume('trace', raw)
    if refusal or kept != raw or budget.pending['trace']:
        result['errors'].append(refusal or 'pending physical record')
        return result
    pending = {}; calls = []; terminals = {}; birth_rows = []; seen = set(); birth_restarts = {}

    def error(why, ordinals):
        result['errors'].append(dict(reason=why, physicalOrdinals=ordinals))

    def complete(pid, text, refs, stamp):
        # Syscall duration may be absent on a terminal/nonreturning call.
        text = re.sub(r' <[0-9]+\.[0-9]+>$', '', text)
        hit = re.fullmatch(r'([a-z][a-z0-9_]*)\((.*)\)[ \t]+= (.+)', text)
        if not hit:
            error('unclassified syscall grammar', [r['ordinal'] for r in refs]); return
        name, args, returned = hit.groups()
        if capture_profile=='all-minus-epoll_pwait' and name=='epoll_pwait':
            error('excluded syscall present in declared capture profile',[r['ordinal'] for r in refs])
        row = dict(taskPid=pid, syscall=name, arguments=args, result=returned, returnValue=_result(returned),
                   physicalOrdinals=[r['ordinal'] for r in refs], physicalSha256=[r['sha256'] for r in refs],
                   timestamp=stamp, classification='unclassified', semantics='unknown')
        restart = name in BIRTHS and returned == '? ERESTARTNOINTR (To be restarted)'
        earlier = birth_restarts.pop(pid,None)
        if earlier:
            if restart or name!=earlier['syscall'] or args!=earlier['arguments'] or row['returnValue'] is None:
                error('missing or mismatched birth restart continuation',earlier['physicalOrdinals']+row['physicalOrdinals'])
            else:
                row['restartPhysicalOrdinals']=earlier['physicalOrdinals']
                row['restartPhysicalSha256']=earlier['physicalSha256']
                earlier['continuedByPhysicalOrdinals']=row['physicalOrdinals']
        if name in BIRTHS:
            row['classification']='birth'
            if restart:
                row['birthRestart']='observed-unqualified';birth_restarts[pid]=row
            elif row['returnValue'] is not None and row['returnValue'] > 0:
                if row['returnValue'] > 4194304: error('child PID bound', row['physicalOrdinals'])
                else: birth_rows.append(row)
            elif row['returnValue'] is None or row['returnValue'] < -1:
                error('unread birth result',row['physicalOrdinals'])
        elif name in WRITES: row['classification']='write-attempt'
        elif name in FD_CALLS: row['classification']='fd-operation'
        elif name in ASYNC: row['classification']='async-operation'
        elif name in ('execve','execveat','exit','exit_group'): row['classification']='task-operation'
        calls.append(row)

    for ordinal, line in enumerate(raw.splitlines(keepends=True), 1):
        physical = dict(ordinal=ordinal, sha256=sha(line), rawBytes=len(line), kind='unknown')
        result['records'].append(physical)
        try: text=line[:-1].decode('ascii','strict')
        except UnicodeError:
            error('non-ASCII physical record',[ordinal]);continue
        hit=re.fullmatch(r'([1-9][0-9]{0,6})[ \t]+(?:(\d+\.\d{6})[ \t]+)?(.*)',text)
        if not hit or int(hit[1])>4194304:
            error('numeric PID prefix required',[ordinal]);continue
        pid=int(hit[1]); stamp=hit[2]; text=hit[3]; seen.add(pid);physical['taskPid']=pid
        if pid in terminals:
            error('record after terminal or ambiguous PID reuse',[ordinal]);continue
        if text.startswith('--- ') and text.endswith(' ---'):
            physical['kind']='signal';continue
        terminal=re.fullmatch(r'\+\+\+ (?:exited with ([0-9]+)|killed by (SIG[A-Z0-9]+)(?: \(core dumped\))?) \+\+\+',text)
        if terminal:
            physical['kind']='terminal'
            if pid in terminals: error('duplicate terminal/PID reuse unsupported',[ordinal])
            terminals[pid]=dict(physicalOrdinal=ordinal,physicalSha256=physical['sha256'],
                                status=int(terminal[1]) if terminal[1] else None,signal=terminal[2])
            if pid in pending: error('terminal with unfinished syscall',[ordinal,pending[pid]['refs'][0]['ordinal']])
            continue
        if text.startswith('+++') or text.startswith('strace:') or 'detached' in text or 'attached' in text:
            error('unknown attach/detach/task transition',[ordinal]);continue
        resumed=re.fullmatch(r'<\.\.\. ([a-z][a-z0-9_]*) resumed>(.*)',text)
        if resumed:
            physical['kind']='resumed'
            first=pending.pop(pid,None)
            if not first or first['name']!=resumed[1]:
                error('missing or mismatched unfinished syscall',[ordinal]);continue
            complete(pid,first['text']+resumed[2],first['refs']+[physical],first['stamp'])
            result['pairedLogicalRecords']+=1;continue
        if text.endswith(' <unfinished ...>'):
            physical['kind']='unfinished'
            name=re.match(r'^([a-z][a-z0-9_]*)\(',text)
            if not name or pid in pending:
                error('duplicate or malformed unfinished syscall',[ordinal]);continue
            pending[pid]=dict(name=name[1],text=text[:-len(' <unfinished ...>')],refs=[physical],stamp=stamp)
            continue
        physical['kind']='syscall'
        if pid in pending: error('unpaired outstanding syscall',[ordinal])
        complete(pid,text,[physical],stamp)
    for pid, first in pending.items(): error('unresolved unfinished syscall',[r['ordinal'] for r in first['refs']])
    for pid, first in birth_restarts.items(): error('unresolved birth restart',first['physicalOrdinals'])
    if root_pid not in seen:error('root task record absent',[])
    births={}
    for ordinal,row in enumerate(birth_rows,1):
        pid=row['returnValue']
        if pid==root_pid or pid in births:
            error('duplicate birth or ambiguous PID reuse',row['physicalOrdinals']);continue
        births[pid]=dict(pid=pid,parentPid=row['taskPid'],birthOrdinal=ordinal,
                         physicalOrdinals=row['physicalOrdinals'],physicalSha256=row['physicalSha256'])
        if any(flag in row['arguments'] for flag in ('CLONE_UNTRACED','CLONE_PARENT','CLONE_THREAD')):
            error('unsupported child attach/parent/thread flags',row['physicalOrdinals'])
    if len(birth_rows)+1>MAX_TASKS:
        error('total task cap including root',[r['physicalOrdinals'][0] for r in birth_rows])
    root=dict(taskIdentity=run_id+':root',pid=root_pid,parentTaskIdentity=None,birthOrdinal=0,
              identityKind='actual-root-epoch',rootEpoch=root_epoch)
    task_map={root_pid:root}
    for unused in range(min(len(births),MAX_TASKS-1)+1):
        changed=False
        for pid,birth in list(births.items())[:MAX_TASKS-1]:
            if pid in task_map or birth['parentPid'] not in task_map:continue
            task_map[pid]={**birth, 'taskIdentity':run_id+':'+str(pid)+':'+str(birth['birthOrdinal']),
                           'parentTaskIdentity':task_map[birth['parentPid']]['taskIdentity'],
                           'identityKind':'run-local-kernel-birth', 'startTicks':None}
            changed=True
        if not changed:break
    for pid in seen|set(births):
        if pid not in task_map: error('missing birth or orphaned parent',[r['ordinal'] for r in result['records'] if r.get('taskPid')==pid])
    # A single birth can resolve child output preceding the parent's printed
    # fork return. Reused PIDs are deliberately censored in this first scope.
    for pid,task in task_map.items():
        task['terminal']=terminals.get(pid)
        result['tasks'].append(task)
    for row in calls:
        task=task_map.get(row['taskPid']);row['taskIdentity']=task['taskIdentity'] if task else None
        if row['classification']=='write-attempt':
            first=re.match(r'([0-9]+)(?:<[^\r\n]+>)?(?:,|$)' if socket_annotations else r'([0-9]+)(?:,|$)',row['arguments'])
            fd=int(first[1]) if first and int(first[1])<=1048576 else None
            requested=None
            if row['syscall'] in ('write','pwrite64','sendto'):
                try:
                    arguments=_split(row['arguments'])
                    if len(arguments)>=3 and re.fullmatch('[0-9]+',arguments[2]):requested=int(arguments[2])
                except ValueError:pass
            attempt=dict(taskIdentity=row['taskIdentity'],taskPid=row['taskPid'],syscall=row['syscall'],fd=fd,
                         rootTask=row['taskPid']==root_pid,selectedFdNumberEqual=fd==selected_fd if fd is not None and selected_fd is not None else None,
                         selectedSocketIdentityKnown=False,argumentsSha256=sha(row['arguments'].encode()),
                         result=row['result'],returnValue=row['returnValue'],requestedBytes=requested,
                         partial=(0<=row['returnValue']<requested) if row['returnValue'] is not None and requested is not None else None,
                         physicalOrdinals=row['physicalOrdinals'],physicalSha256=row['physicalSha256'])
            result['writeAttempts'].append(attempt)
    result['calls']=calls
    result['unknownOperations']=[dict(taskIdentity=r['taskIdentity'],syscall=r['syscall'],classification=r['classification'],
                                      physicalOrdinals=r['physicalOrdinals']) for r in calls if r['classification'] not in ('birth','task-operation','write-attempt')]
    result['parserComplete']=not result['errors']
    result['taskLineageQualified']=not result['errors'] and len(task_map)==len(seen|set(births)|{root_pid})
    missing=[t['taskIdentity'] for pid,t in task_map.items() if pid!=root_pid and pid not in terminals]
    result['liveOrUnclosedTasks']=missing
    result['taskClosureQualified']=result['taskLineageQualified'] and not missing
    if missing: result['unknownReasons'].append('descendant terminal record absent at tracer stop')
    return result
