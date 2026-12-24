"""Owned local exact-tracer qualification; no supplied PID, VM or acceptance."""
import os
import sys


def fixture(out, case):
    """Only this freshly launched fixture ancestry is owned by the runner."""
    import json
    import socket
    import time
    import pathlib
    import signal
    directory=pathlib.Path(out)
    stat=pathlib.Path('/proc/self/stat').read_text().rsplit(') ',1)[1].split()
    left,right=socket.socketpair();alias=os.dup(left.fileno());readfd,writefd=os.pipe()
    second_read,second_write=os.pipe();third_read,third_write=os.pipe()
    before=dict(rootPid=os.getpid(),rootEpoch=dict(pid=os.getpid(),startTicks=stat[19],parentPid=int(stat[1]),exe=os.readlink('/proc/self/exe')),
                selectedFd=left.fileno(),aliasFd=alias,case=case)
    if case=='selected':before.update(socketInode=os.fstat(left.fileno()).st_ino,selectedLink=os.readlink('/proc/self/fd/'+str(left.fileno())),aliasLink=os.readlink('/proc/self/fd/'+str(alias)))
    (directory/'fixture-start.json').write_text(json.dumps(before)+'\n')
    os.kill(os.getpid(),signal.SIGSTOP) # Warm imports precede this owned attach gate.
    if case=='selected':
        frame=bytes.fromhex('000a12340102030400000050030000080000004204000013696e746572666163652e646f776e000007000028830000140009696e746572666163650077616e008700000d0002757000000000000000000a00000501000000')
        first=left.sendmsg([frame[:8],frame[8:]])
        alias_socket=socket.socket(fileno=alias)
        second=alias_socket.sendmsg([frame[:8],frame[8:]])
        os.write(writefd,b'unrelated-pipe')
        received=b''
        while len(received)<len(frame)*2:
            chunk=right.recv(len(frame)*2-len(received))
            if not chunk:raise ValueError('owned selected fixture EOF')
            received+=chunk
        (directory/'fixture-finish.json').write_text(json.dumps(dict(**before,frameHex=frame.hex(),returns=[first,second],receivedHex=received.hex()))+'\n')
        os._exit(0) # No post-window mutation fixture is claimed as netifd history.
    if case=='overflow':
        for unused in range(8300):os.getpid()
        return
    pids=[]
    for index in range(5):
        pid=os.fork()
        if pid==0:
            if case=='timeout':time.sleep(.6);os._exit(0)
            if index==0:os._exit(0) # Too short to require proc sampling.
            if index==1:os.close(alias);left.close();os._exit(0)
            if index==2:
                os.write(alias,b'identical-child-frame');os.write(second_write,b'y');os._exit(0)
            if index==3:
                os.close(writefd);os.read(readfd,1);os.read(second_read,1)
                os.write(alias,b'paired-child-write');os.write(third_write,b'y');os._exit(0)
            try:os.write(1048575,b'failed-child-write')
            except OSError:pass
            os.read(third_read,1) # Both sibling writes finish before shared O_NONBLOCK.
            left.setsockopt(socket.SOL_SOCKET,socket.SO_SNDBUF,4096)
            left.setblocking(False)
            try:os.write(alias,b'x'*8192)
            except BlockingIOError:pass
            os._exit(0)
        pids.append(pid)
    os.close(readfd)
    if case!='timeout':time.sleep(.04);os.write(writefd,b'x')
    os.close(writefd)
    statuses=[os.waitpid(pid,0) for pid in pids]
    for fd in (second_read,second_write,third_read,third_write):os.close(fd)
    right.setblocking(False);received=0
    while True:
        try:chunk=right.recv(16384)
        except BlockingIOError:break
        if not chunk:break
        received+=len(chunk)
    os.close(alias);left.close();right.close()
    (directory/'fixture-finish.json').write_text(json.dumps(dict(**before,children=pids,statuses=statuses,receivedBytes=received))+'\n')


if __name__=='__main__' and len(sys.argv)==4 and sys.argv[1]=='--fixture':
    if sys.argv[3] not in ('five','timeout','overflow','selected'):raise SystemExit('fixed fixture case')
    fixture(sys.argv[2],sys.argv[3]);raise SystemExit(0)

import argparse
import hashlib
import json
import pathlib
import time
import uuid
import re
import signal
import subprocess

import notify_source_fork as fork
import wire_producer as producer
from decision_session import bounded_command
from host_underlay import path_no_links, read_file
from rig_runner import save_json
from vm_trace import BINARY_SHA256


def _epoch(pid):
    body=pathlib.Path('/proc/'+str(pid)+'/stat').read_text()
    words=body.rsplit(') ',1)[1].split()
    return dict(pid=pid,startTicks=words[19],parentPid=int(words[1]),exe=os.readlink('/proc/'+str(pid)+'/exe'))


def qualify(binary, out, *, source_manifest, source_manifest_sha256, loader, libgcc, selected_socket_ledger=False, capture_profile='all'):
    if type(selected_socket_ledger) is not bool:raise ValueError('typed selected profile')
    flags=fork.profile_flags(capture_profile,socket_annotations=selected_socket_ledger)
    if not selected_socket_ledger and capture_profile!='all':raise ValueError('complement requires selected formatter')
    started=time.monotonic_ns();deadline=started+17_000_000_000
    for name in list(os.environ):
        if name.startswith('LD_'):del os.environ[name] # Only this newly owned runner environment.
    inputs=producer._prepare_qualification(binary,BINARY_SHA256,source_manifest,source_manifest_sha256,
        loader,producer.LOADER_SHA256,libgcc,producer.LIBGCC_SHA256)
    module=path_no_links(__file__);module_body,module_pin=read_file(module,1<<20)
    out=path_no_links(out)
    if out.is_relative_to(module.parent.parent) or any(p.casefold()=='boredmanager-openwrt' for p in out.parts):
        raise ValueError('private evidence outside source required')
    out.mkdir(mode=0o700,exist_ok=False)
    report=dict(schema=1,complete=False,VMContacted=False,acceptance=False,sourceComplete=False,
        exclusiveWriterQualified=False,peerSocketQualified=False,deliveryDrop=None,globalBacklog=None,
        descriptorHistoryQualified=False,finiteDescendantNoninterferenceQualified=False,
        binary=inputs['binaryPin'],python=inputs['pythonPin'],module=module_pin,
        fixtureSha256=hashlib.sha256(module_body).hexdigest(),sourceProvenance=inputs['witness'].record(),
        profile=list(flags),limits=dict(sourceSeconds=7,tracerSeconds=10,ownedSeconds=17,remoteSeconds=18,localSeconds=20,
            maxBytes=8<<20,maxRecords=8192,maxTasks=64),runs=[],errors=[])
    if capture_profile!='all':report['captureProfile']=capture_profile
    save=lambda:save_json(out/'result.json',report)
    if selected_socket_ledger:
        import notify_selected_socket as selected
        report.update(profile=list(flags),selectedSocketFormatterRequested=True,selectedSocketLedgerQualified=False)
    save()
    try:
        producer._stage_runtime(inputs['runtime'],out,deadline)
        report['runtime']=producer._runtime_record(inputs['runtime']);save()
        for case in (('selected',) if selected_socket_ledger else ('five','timeout','overflow')):
            directory=out/case;directory.mkdir(mode=0o700)
            row=dict(case=case,complete=False,execution={});report['runs'].append(row);save()
            runtime=inputs['runtime']['directory']
            fixture_child=None;fixture_epoch=None
            try:
                fixture_errors=open(directory/'fixture.stderr','xb')
                fixture_child=subprocess.Popen([str(inputs['python']),'-B',str(module),'--fixture',str(directory),case],
                    stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=fixture_errors,start_new_session=True)
                gate_deadline=min(deadline,time.monotonic_ns()+2_000_000_000)
                before=None
                while time.monotonic_ns()<gate_deadline:
                    if (directory/'fixture-start.json').exists():
                        initial,initial_pin=read_file(directory/'fixture-start.json',16384);before=json.loads(initial)
                        fixture_epoch=_epoch(fixture_child.pid)
                        state=pathlib.Path('/proc/'+str(fixture_child.pid)+'/status').read_text()
                        if (before['rootPid']==fixture_child.pid and before['rootEpoch']==fixture_epoch
                                and fixture_epoch['parentPid']==os.getpid() and fixture_epoch['exe']==str(inputs['python'])
                                and re.search(r'^State:\s+T',state,re.M) and re.search(r'^TracerPid:\s+0$',state,re.M)):
                            break
                    if fixture_child.poll() is not None:raise ValueError('owned fixture exited before attach')
                    time.sleep(.01)
                else:raise TimeoutError('owned fixture stop gate')
                row['fixtureStart']=initial_pin;row['fixtureEpoch']=fixture_epoch
            except Exception:
                if fixture_child is not None:
                    try:os.killpg(fixture_child.pid,signal.SIGKILL)
                    except ProcessLookupError:pass
                    fixture_child.wait(timeout=2)
                raise
            argv=[str(pathlib.Path(runtime)/'libc.so'),'--library-path',runtime,str(inputs['binary']),
                *report['profile'],'-o','/dev/stdout','-p',str(fixture_child.pid)]
            def publish(record):
                if record.get('state')=='running' and 'tracerEpoch' not in row:
                    row['tracerEpoch']=_epoch(record['pid'])
                    attach_deadline=min(deadline,time.monotonic_ns()+2_000_000_000)
                    while time.monotonic_ns()<attach_deadline:
                        if _epoch(fixture_child.pid)!=fixture_epoch:raise ValueError('owned fixture epoch changed before continue')
                        state=pathlib.Path('/proc/'+str(fixture_child.pid)+'/status').read_text()
                        if re.search(r'^TracerPid:\s+'+str(record['pid'])+r'$',state,re.M):
                            if _epoch(record['pid'])!=row['tracerEpoch']:raise ValueError('tracer epoch changed before continue')
                            os.kill(fixture_child.pid,signal.SIGCONT);row['ownedContinue']=True;break
                        time.sleep(.01)
                    else:raise TimeoutError('owned fixture attach gate')
                save()
            try:
                remaining=(deadline-time.monotonic_ns())/1e9
                if remaining<=.1:raise TimeoutError('owned aggregate deadline')
                bounded_command(argv,timeout=min(remaining,.3 if case=='timeout' else 7),stdout_cap=8<<20,stderr_cap=16384,
                    out_dir=directory,label='capture',record=row['execution'],on_record=publish)
            except Exception as error:row['executionError']=type(error).__name__+': '+str(error)
            finally:
                try:fixture_child.wait(timeout=min(2,max(.01,(deadline-time.monotonic_ns())/1e9)))
                except subprocess.TimeoutExpired:
                    if _epoch(fixture_child.pid)!=fixture_epoch:raise ValueError('owned fixture epoch changed before cleanup')
                    os.killpg(fixture_child.pid,signal.SIGKILL);fixture_child.wait(timeout=2)
                    row['fixtureForced']=True
                fixture_errors.close()
                row['fixtureExit']=fixture_child.returncode
            raw,pin=read_file(directory/'capture.stdout',(8<<20)+1)
            diagnostic,diagnostic_pin=read_file(directory/'capture.stderr',16385)
            row.update(raw=pin,diagnostic=diagnostic_pin)
            ledger=fork.replay(raw,root_pid=before['rootPid'],root_epoch=before['rootEpoch'],run_id=uuid.uuid4().hex,selected_fd=before['selectedFd'],capture_profile=capture_profile,**({'socket_annotations':True} if selected_socket_ledger else {}))
            save_json(directory/'ledger.json',ledger);row['ledger']=read_file(directory/'ledger.json',16<<20)[1]
            row.update(parserComplete=ledger['parserComplete'],taskLineageQualified=ledger['taskLineageQualified'],
                taskClosureQualified=ledger['taskClosureQualified'],physicalRecords=ledger['physicalRecords'],pairedLogicalRecords=ledger['pairedLogicalRecords'])
            if case=='selected':
                finished,finish_pin=read_file(directory/'fixture-finish.json',16384);finished=json.loads(finished);row['fixtureFinish']=finish_pin
                found=[];attempts=[]
                for call in ledger['calls']:
                    if call['syscall'] not in fork.WRITES:continue
                    parts=producer._split(call['arguments']);ref=selected.fd_reference(parts[0]);attempts.append(dict(fd=ref['fd'],selfInode=ref['selfInode'],syscall=call['syscall'],physicalOrdinals=call['physicalOrdinals']))
                    if ref['selfInode']!=before['socketInode']:continue
                    if call['syscall']!='sendmsg':raise ValueError('native selected write shape')
                    buffers,sizes=producer._buffers('sendmsg',parts)
                    if len(buffers)!=2 or sizes[0]!=8 or any(len(b)!=n for b,n in zip(buffers,sizes)) or sum(sizes)!=call['returnValue']:raise ValueError('native whole two-iovec return')
                    found.append(dict(fd=ref['fd'],wireHex=b''.join(buffers).hex(),physicalOrdinals=call['physicalOrdinals']))
                row['selectedFormatterFrames']=found;row['allWriteAttempts']=attempts
                row['complete']=(not row.get('executionError') and not diagnostic and row['fixtureExit']==0 and not row.get('fixtureForced') and ledger['parserComplete'] and ledger['taskClosureQualified']
                    and before['selectedLink']==before['aliasLink']=='socket:['+str(before['socketInode'])+']'
                    and [v['fd'] for v in found]==[before['selectedFd'],before['aliasFd']] and all(v['wireHex']==finished['frameHex'] for v in found)
                    and finished['returns']==[len(bytes.fromhex(finished['frameHex']))]*2 and finished['receivedHex']==finished['frameHex']*2
                    and any(v['selfInode'] is None for v in attempts))
                row['selectedSocketFormatterQualified']=row['complete'];row['selectedSocketLedgerQualified']=False
            elif case=='five':
                finished,finish_pin=read_file(directory/'fixture-finish.json',16384);finished=json.loads(finished)
                row['fixtureFinish']=finish_pin
                child_writes=[w for w in ledger['writeAttempts'] if not w['rootTask']]
                row['childWriteAttempts']=child_writes
                row['complete']=(not row.get('executionError') and not diagnostic and row['fixtureExit']==0 and not row.get('fixtureForced') and ledger['parserComplete'] and ledger['taskClosureQualified']
                    and len(ledger['tasks'])==6 and set(finished['children'])=={t['pid'] for t in ledger['tasks'] if t['pid']!=before['rootPid']}
                    and all(status==0 for pid,status in finished['statuses']) and ledger['pairedLogicalRecords']>0
                    and any(w['fd']==before['aliasFd'] for w in child_writes)
                    and any(w['returnValue']==-1 for w in child_writes)
                    and any(w['partial'] is True and w['returnValue']>0 for w in child_writes))
                # A derived missing-exit negative never changes pinned raw.
                terminals={t['terminal']['physicalOrdinal'] for t in ledger['tasks'] if t['pid']!=before['rootPid'] and t['terminal']}
                derived=b''.join(line for n,line in enumerate(raw.splitlines(keepends=True),1) if n not in terminals)
                negative=fork.replay(derived,root_pid=before['rootPid'],root_epoch=before['rootEpoch'],run_id='e'*32)
                row['derivedLostExit']=dict(parentRawSha256=pin['sha256'],derivedRawSha256=hashlib.sha256(derived).hexdigest(),
                    rejected=not negative['taskClosureQualified'])
                row['complete']=row['complete'] and row['derivedLostExit']['rejected']
            elif case=='timeout':
                row['complete']=row.get('executionError','').startswith('TimeoutError:') and not ledger['taskClosureQualified'] and row['execution']['cleanup']['stopped']
            else:
                row['complete']=not ledger['parserComplete'] and ledger['physicalRecords']>8192
            # The runner owns only these freshly created fixture groups. Their
            # observation tokens are never sent to an application owner API.
            close_deadline=min(deadline,time.monotonic_ns()+500_000_000)
            row['ownedGroupGone']=False
            while time.monotonic_ns()<close_deadline:
                try:os.killpg(row['execution']['pid'],0)
                except ProcessLookupError:row['ownedGroupGone']=True;break
                time.sleep(.01)
            try:os.killpg(fixture_child.pid,0);row['ownedFixtureGroupGone']=False
            except ProcessLookupError:row['ownedFixtureGroupGone']=True
            row['complete']=row['complete'] and row['ownedGroupGone'] and row['ownedFixtureGroupGone'];save()
        inputs['witness'].verify();producer._verify_runtime(inputs['runtime'])
        producer._verify_pins([inputs['binaryPin'],inputs['pythonPin'],module_pin])
        for row in report['runs']:
            producer._verify_pins([row['raw'],row['diagnostic'],row['fixtureStart'],row['ledger']]+([row['fixtureFinish']] if 'fixtureFinish' in row else []))
        report['sourceUnchanged']=True;report['complete']=all(row['complete'] for row in report['runs'])
    except Exception as error:report['errors'].append(type(error).__name__+': '+str(error))
    report['machineElapsedSeconds']=(time.monotonic_ns()-started)/1e9
    report['nativeProfileQualified']=report['complete'];save()
    return report


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--selected-socket-ledger',action='store_true',help='Owned root-alias -yy formatter fixture only; no delivery grant')
    parser.add_argument('--capture-profile',choices=fork.CAPTURE_PROFILES,default='all')
    for name in ('strace-bin','out','source-manifest','source-manifest-sha256','loader','libgcc'):
        parser.add_argument('--'+name,required=True)
    args=parser.parse_args(argv)
    row=qualify(args.strace_bin,args.out,source_manifest=args.source_manifest,source_manifest_sha256=args.source_manifest_sha256,
        loader=args.loader,libgcc=args.libgcc,capture_profile=args.capture_profile,**({'selected_socket_ledger':True} if args.selected_socket_ledger else {}))
    print(json.dumps({k:row[k] for k in ('complete','nativeProfileQualified','machineElapsedSeconds','errors')}))
    return 0 if row['complete'] else 1


if __name__=='__main__':raise SystemExit(main())
