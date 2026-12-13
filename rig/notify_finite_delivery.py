"""Pinned offline finite notify candidates; no VM or live qualification writer.

assess(request, load) replays bytes. Metadata declares a finite cohort, not a
fresh owner/lease/writer proof. Even fifteen positive candidates leave general
deliveryDrop/global flags unknown until independently qualified integration.
"""
import argparse
from collections import defaultdict
import hashlib
import json
import pathlib
import re

import notify_ordinary_actor as actor
import notify_receiver_trace as receiver
import notify_wire_path as path
import ubus_wire as wire
import sampled_ubusd_queue as queue
import notify_netifd_context as context
import notify_subscriber_census as census

MAX_BYTES=8<<20
MAX_RECORDS=8192
MAX_RECORD=65536
ROLES=('agent','pppoe','wanbind')
ROLE_DAEMON={'agent':'bm-agent','pppoe':'bm-pppoe','wanbind':'bm-wanbind'}
P2_SHA256='4bf8ad1eef792fe563efbfcd8ec2d16ef7850931fae0bc64ff68e59f444320f0'


def need(ok,why):
    if not ok:raise ValueError(why)


def keys(value,wanted,why):
    need(type(value) is dict and set(value)==set(wanted),why+' schema')


def integer(v,lo,hi,why):
    need(type(v) is int and lo<=v<=hi,why+' integer')
    return v


def flag(v,why):
    """Pinned tracer JSON boolean, or explicit legacy numeric0/1 fixtures."""
    need(type(v) is bool or type(v) is int and v in (0,1),why+' boolean')
    return v


def digest(v):
    need(type(v) is str and re.fullmatch('[a-f0-9]{64}',v), 'SHA256')
    return v


def sha(v):return hashlib.sha256(v).hexdigest()


def typed_equal(a,b):
    return json.dumps(a,sort_keys=True,allow_nan=False,separators=(',',':'))==json.dumps(b,sort_keys=True,allow_nan=False,separators=(',',':'))


def demote_selected(result,reason):
    """A later fence failure cannot retain an optimistic finite decision."""
    from notify_named_metrics import refuse_delivery
    result.update(complete=False,censored=True,finiteCandidateComplete=False,candidateDeliveryDrop=None)
    if 'finiteRelationComplete' in result:result['finiteRelationComplete']=False
    refuse_delivery(result,reason)
    return result


def unique(items):
    out={}
    for k,v in items:
        need(k not in out,'duplicate JSON key');out[k]=v
    return out


def decode(raw):
    def bad(_):raise ValueError('JSON nonfinite')
    return json.loads(raw,object_pairs_hook=unique,parse_constant=bad)


def lines(raw,record_cap=MAX_RECORD):
    need(raw and raw.endswith(b'\n'),'raw missing/unterminated')
    rows=raw.splitlines()
    need(len(rows)<=MAX_RECORDS and all(0<len(r)+1<=record_cap for r in rows),'raw record cap')
    return [decode(r) for r in rows]


def mono(v):return context.mono(v)


def ns(v):
    # Existing actor timestamps are finite monotonic decimal seconds. Preserve
    # parser validation and use decimal spelling, never wall-time conversion.
    from decimal import Decimal
    actor.stamp(v)
    return int(Decimal(str(v))*10**9)


class Inputs:
    def __init__(self,load):self.load=load;self.rows={};self.bytes=0;self.records=0

    def read(self,spec,cap,*,binary=False):
        keys(spec,('path','bytes','sha256'),'raw pin')
        need(type(spec['path']) is str and 0<len(spec['path'])<=4096 and '\x00' not in spec['path'],'raw path')
        digest(spec['sha256']);integer(spec['bytes'],0,cap,'raw bytes')
        raw=self.load(spec,cap)
        need(type(raw) is bytes and len(raw)==spec['bytes']<=cap and sha(raw)==spec['sha256'],'raw pin mismatch/cap')
        previous=self.rows.get(spec['path'])
        if previous is not None:
            need(previous[0]==spec and previous[1]==raw,'same input path different body/pin')
            return raw
        records=0 if binary else len(raw.splitlines())
        self.bytes+=len(raw);self.records+=records
        need(self.bytes<=MAX_BYTES and self.records<=MAX_RECORDS,'joint raw byte/record cap')
        self.rows[spec['path']]=(dict(spec),raw,cap)
        return raw

    def close(self):
        for spec,body,cap in self.rows.values():
            raw=self.load(spec,cap)
            need(type(raw) is bytes and raw==body and sha(raw)==spec['sha256'],'closing raw drift')


def p2(raw,window):
    """Exact checked P2 JSON output, not a full DATA or absence oracle."""
    rows=lines(raw,2048)
    need(len(rows)>=2,'P2 start/end')
    h,f=rows[0],rows[-1]
    keys(h,('kind','guestMonotonicNs','client','seconds','pid','maxBytes'),'P2 start')
    keys(f,('kind','reason','complete','guestMonotonicNs','framesObserved','framesWritten','bytesObserved',
            'bytesBeforeFooter','gaps','duplicates','wraps','malformed','disconnected'),'P2 end')
    need(h['kind']=='start' and f['kind']=='end' and f['reason'] in ('deadline','owner_stop'),'P2 kind/reason')
    need(flag(f['complete'],'P2 complete')==1 and flag(f['disconnected'],'P2 disconnected')==0,'P2 closure')
    integer(h['client'],1,2**32-1,'P2 client');integer(h['pid'],1,4194304,'P2 PID')
    seconds=integer(h['seconds'],1,10,'P2 seconds');cap=integer(h['maxBytes'],4096,MAX_BYTES,'P2 cap')
    start=integer(h['guestMonotonicNs'],1,2**64-1,'P2 start clock')
    finish=integer(f['guestMonotonicNs'],start,2**64-1,'P2 end clock')
    need(start<=window[0]<=window[1]<=finish<=start+(seconds+2)*10**9 and len(raw)<=cap,'P2 declared window/budget')
    frames=rows[1:-1];last_time=start;last_seq=None;wraps=0;observed=0
    required={'kind','sequence','guestMonotonicNs','bytes','client','peer','messageSequence','type','send'}
    optional={'status','object','method','objectPath','payloadBytes','path','interface','action','up','eventObject','control'}
    for r in frames:
        need(type(r) is dict and required<=set(r)<=required|optional and r['kind']=='frame','P2 frame schema')
        seq=integer(r['sequence'],0,65535,'P2 monitor sequence')
        if last_seq is not None:
            need(seq==(last_seq+1)%65536,'P2 sequence gap/duplicate')
            wraps+=seq<last_seq
        last_seq=seq
        at=integer(r['guestMonotonicNs'],last_time,finish,'P2 frame clock');last_time=at
        observed+=integer(r['bytes'],4,2**24,'P2 blob bytes')
        for name in ('client','peer'):integer(r[name],0,2**32-1,'P2 '+name)
        integer(r['messageSequence'],0,65535,'P2 message sequence')
        integer(r['type'],0,len(wire.MESSAGE_TYPES)-1,'P2 message type');flag(r['send'],'P2 send')
        for name in ('status','object','payloadBytes','eventObject'):
            if name in r:integer(r[name],0,2**32-1,'P2 '+name)
        if 'up' in r:flag(r['up'],'P2 up')
        for name in ('method','objectPath','path','interface','action','control'):
            if name in r:need(type(r[name]) is str and len(r[name].encode())<=192,'P2 string')
    for name,value in [('framesObserved',len(frames)),('framesWritten',len(frames)),('bytesObserved',observed),
                       ('bytesBeforeFooter',sum(len(r)+1 for r in raw.splitlines()[:-1])),('wraps',wraps),
                       ('gaps',0),('duplicates',0),('malformed',0)]:
        need(type(f[name]) is int and f[name]==value,'P2 footer '+name)
    return frames


def sampled_identity(spec,inputs,epochs,boot,*,target_context=actor.IDLE_TARGET):
    """Optional exact existing raw decoders; matching samples are not continuity."""
    if spec is None:
        need(target_context is actor.IDLE_TARGET,'scale actual identity required')
        return None
    keys(spec,('census','censusStderr','context','contextStderr','request','executable','library')+target_keys(target_context),'identity')
    target_join(spec,target_context)
    broker=epochs['ubusd']
    expected=dict(pid=broker['pid'],startTicks=broker['startTicks'],exeSha256=broker['exeSha256'],bootId=boot)
    graph=census.decode_census(inputs.read(spec['census'],census.LIMITS['bytes']),expected=expected,
        returncode=0,stderr=inputs.read(spec['censusStderr'],16384))
    need(graph.get('censusComplete') is True and graph.get('censored') is False,'sampled graph refused')
    request=spec['request'];context.request(request)
    need(request['hostname']==target_context.name,'context target differs')
    need(request['bootId']==boot and request['pid']==epochs['netifd']['pid'] and request['startTicks']==epochs['netifd']['startTicks'],'context owner epoch')
    proof=context.decode_context(inputs.read(spec['context'],context.LIMITS['bytes']),expected=request,
        executable=inputs.read(spec['executable'],1<<20,binary=True),library=inputs.read(spec['library'],1<<20,binary=True),
        returncode=0,stderr=inputs.read(spec['contextStderr'],16384),graph=graph)
    need(proof.get('contextComplete') is True and proof.get('sampledProtocolIdentityQualified') is True,'sampled context join refused')
    need(mono(graph['started'])<=mono(graph['finished'])<=mono(proof['started']),'sampled graph/context clock order')
    return dict(context=proof,graph=graph)


def replay_selected_source(raw,spec,inputs,stream):
    import notify_source_capture as capture
    import notify_selected_socket as selected
    required=('opening','closing','status','diagnostic','watchdog','signal','transport','runId','nativeProfile')
    need(type(spec)is dict and set(required)<=set(spec)<=set(required)|{'watchdogContext','captureProfile'},'selected ledger exact keys')
    capture_profile=spec.get('captureProfile','all')
    selected.fork.profile_flags(capture_profile,socket_annotations=True)
    context=spec.get('watchdogContext')
    if 'watchdogContext'in spec:
        need(context is not None,'selected watchdog context cannot be null')
        from notify_p2_capture import watchdog_descriptor
        watchdog_descriptor(context)
    status=inputs.read(spec['status'],capture.STATUS_CAP)
    proof=capture.replay(raw,inputs.read(spec['diagnostic'],capture.DIAGNOSTIC_CAP),status,
        inputs.read(spec['watchdog'],capture.WATCHDOG_CAP),inputs.read(spec['transport'],capture.STATUS_PAIR_CAP),
        stream=stream,run_id=spec['runId'],signal_status=inputs.read(spec['signal'],capture.SIGNAL_CAP),
        owned_launcher=True,fork_diagnostic=True,selected_socket_ledger=True,capture_profile=capture_profile)
    need(proof['collectionComplete'] is True and proof['seconds']==7 and proof['footer'].get('intentionalTerm') is True,'selected source actual normal closure')
    ledger=selected.replay(raw,root_pid=stream['pid'],root_epoch={k:stream[k] for k in ('boot','pid','start_ticks')},
        run_id=spec['runId'],selected_fd=stream['fd'],socket_inode=stream['socket_inode'],
        opening_raw=inputs.read(spec['opening'],selected.holder_output_cap(context)),closing_raw=inputs.read(spec['closing'],selected.holder_output_cap(context)),
        interval=[proof['header']['mono'],proof['footer']['recordingFinished']],watchdog_context=context,capture_profile=capture_profile)
    need(ledger['selectedSocketLedgerQualified'] is True,'selected inode ledger refused: '+str(ledger['errors'])[:512])
    candidates=[dict(ordinal=r['ordinal'],sha256=r['wireSha256'],frameHex=r['wireHex'],messageType=r['type'],sequence=r['sequence'],physicalOrdinals=r['physicalOrdinals']) for r in ledger['frames']]
    return dict(complete=True,candidates=candidates),ledger


def full_prefix(spec,raw,inputs,window):
    """Decode every retained successful byte, including startup/control."""
    import notify_monitor_wire as monitor
    keys(spec,('raw','stream'),'full monitor input')
    key=wire.StreamKey(**spec['stream'])
    need(key.direction=='read','monitor read direction')
    need(key.pid==lines(raw,2048)[0]['pid'],'monitor input/P2 process PID differs')
    data=inputs.read(spec['raw'],MAX_BYTES,binary=True)
    decoder=monitor.MonitorReassembler(key,aligned=True)
    for offset in range(0,len(data),65536):decoder.feed(data[offset:offset+65536])
    decoded=decoder.finish(normal_close=True)
    inputs.records+=decoded.receipt['framesDecoded']
    need(inputs.records<=MAX_RECORDS,'joint raw/decoded monitor record cap')
    binding=monitor.bind_p2(decoded,raw,window)
    return binding


def correlate_source(ledger,matches,client):
    """All source frames/all client ingresses, injective and in order.

    An identical frame anywhere in the retained prefix is ambiguous. Ordering
    never chooses the first projected collision or disambiguates duplicates.
    """
    begin,end=ledger['sourceStartMonotonicNs'],ledger['sourceEndMonotonicNs']
    relevant=[m for m in matches if m.envelope.client==client and m.envelope.send==0 and begin<=m.guest_monotonic_ns<=end]
    paired=[];used=set()
    for row in ledger['frames']:
        body=bytes.fromhex(row['wireHex'])
        found=[m for m in matches if m.envelope.client==client and m.envelope.send==0 and m.envelope.message.raw==body]
        need(len(found)==1,'identical/missing full source ingress occurrence')
        match=found[0];need(begin<=match.guest_monotonic_ns<=end,'source ingress outside exact source interval')
        need(match.input_ordinal not in used,'source ingress not injective');used.add(match.input_ordinal)
        paired.append((row['ordinal'],match))
    need(len(paired)==len(relevant) and used=={m.input_ordinal for m in relevant},'unexplained selected-client ingress')
    need([m.input_ordinal for _,m in paired]==sorted(m.input_ordinal for _,m in paired),'source ingress order differs')
    return dict(paired),dict(complete=True,sourceFrames=len(paired),clientIngresses=len(relevant),
        inputOrdinals=[m.input_ordinal for _,m in paired],scope='finite selected socket source interval',continuousAbsenceQualified=False)


def full_route(match,*,source_frame,obj,method,payload):
    """Exact DATA bytes and typed payload, without projected-field selection."""
    e=match.envelope
    if e.message_type not in (5,10):return False
    target,name,data,unused=e.message.notification()
    return target==obj and name==method and data==payload and e.data_raw==source_frame.unique(7).payload


def native_formatter(report,read,*,capture_profile='all'):
    """Replay pinned owned fixture bytes, not a report's qualification bool."""
    import notify_selected_socket as selected
    import notify_source_fork as fork
    import wire_producer as producer
    need(report.get('schema')==1 and type(report.get('schema')) is int and report.get('errors')==[],'native report schema/errors')
    flags=fork.profile_flags(capture_profile,socket_annotations=True)
    need(report.get('captureProfile','all')==capture_profile and report.get('profile')==list(flags) and report.get('selectedSocketFormatterRequested') is True,'native exact source -yy profile')
    need(typed_equal(report.get('limits'),dict(sourceSeconds=7,tracerSeconds=10,ownedSeconds=17,remoteSeconds=18,localSeconds=20,maxBytes=8<<20,maxRecords=8192,maxTasks=64)),'native unchanged bounds')
    need(type(report.get('runs')) is list and len(report['runs'])==1,'native selected run count')
    row=report['runs'][0];need(row.get('case')=='selected' and not row.get('executionError') and row.get('fixtureForced',False) is False,'native selected run/fault')
    execution=row['execution'];need(execution.get('state')=='finished' and type(execution.get('exit')) is int and execution['exit']==0
        and typed_equal(execution.get('cleanup'),dict(stopped=True,errors=[],pendingPid=None)) and not execution.get('artifactError'),'native command closure')
    integer(execution['pid'],1,4194304,'native tracer command PID')
    need(type(execution.get('timeout')) in (int,float) and type(execution['timeout']) is not bool and 0<execution['timeout']<=7
        and row.get('ownedContinue') is True,'native bounded attached fixture')
    need(row.get('ownedGroupGone') is True and row.get('ownedFixtureGroupGone') is True and type(row.get('fixtureExit')) is int and row['fixtureExit']==0,'native owned closure')
    initial=decode(read(row['fixtureStart'],16384));finished=decode(read(row['fixtureFinish'],16384))
    epoch=row['fixtureEpoch'];need(typed_equal(initial['rootEpoch'],epoch) and typed_equal(finished['rootEpoch'],epoch) and type(initial['rootPid']) is int and initial['rootPid']==epoch['pid'],'native fixture kernel epoch')
    integer(epoch['pid'],1,4194304,'native root PID');integer(epoch['parentPid'],1,4194304,'native parent PID')
    need(type(epoch['startTicks']) is str and re.fullmatch('[1-9][0-9]{0,19}',epoch['startTicks']),'native root ticks')
    need(epoch['exe']==report['python']['path'] and row['tracerEpoch']['pid']==execution['pid'] and row['tracerEpoch']['parentPid']==epoch['parentPid'],'native exact process ancestry')
    inode=integer(initial['socketInode'],1,2**64-1,'native SELF inode')
    integer(initial['selectedFd'],0,1048576,'native selected FD');integer(initial['aliasFd'],0,1048576,'native alias FD')
    need(initial['selectedLink']==initial['aliasLink']=='socket:['+str(inode)+']' and initial['selectedFd']!=initial['aliasFd'],'native kernel socket/alias')
    raw=read(row['raw'],MAX_BYTES);diagnostic=read(row['diagnostic'],16384)
    need(diagnostic==b'' and execution['stdout'].get('truncated') is False and execution['stderr'].get('truncated') is False,'native diagnostic/truncation')
    need(read(execution['stdout'],MAX_BYTES)==raw and read(execution['stderr'],16384)==diagnostic,'native command/raw correspondence')
    need(type(execution.get('stdoutBytes')) is int and execution['stdoutBytes']==len(raw)
        and type(execution.get('stderrBytes')) is int and execution['stderrBytes']==len(diagnostic),'native command channel counts')
    stored=decode(read(row['ledger'],MAX_BYTES));ledger=fork.replay(raw,root_pid=epoch['pid'],root_epoch=epoch,run_id=stored['runId'],selected_fd=initial['selectedFd'],socket_annotations=True,capture_profile=capture_profile)
    need(json.dumps(stored,sort_keys=True,allow_nan=False)==json.dumps(ledger,sort_keys=True,allow_nan=False),'native stored ledger differs from replay')
    need(ledger['parserComplete'] is True and ledger['taskClosureQualified'] is True and len(ledger['tasks'])==1
        and ledger['tasks'][0]['terminal']['status']==0,'native raw task closure')
    argv=execution['argv'];need(type(argv) is list and len(argv)==8+len(flags) and argv[1]=='--library-path'
        and str(pathlib.Path(argv[2])/'libc.so')==argv[0]
        and any(p['path']==argv[0] and p['sha256']==producer.LOADER_SHA256 for p in report['runtime']['copyPins'])
        and argv[3]==report['binary']['path'] and argv[4:-4]==list(flags)
        and argv[-4:]==['-o','/dev/stdout','-p',str(epoch['pid'])],'native executed profile argv')
    need(row['tracerEpoch']['exe']==argv[0] and type(row['tracerEpoch']['pid']) is int
        and type(row['tracerEpoch']['startTicks']) is str and re.fullmatch('[1-9][0-9]{0,19}',row['tracerEpoch']['startTicks']),'native tracer kernel epoch/executable')
    frames=[];unrelated=[]
    for call in ledger['calls']:
        if call['syscall'] not in fork.WRITES:continue
        parts=producer._split(call['arguments']);ref=selected.fd_reference(parts[{'splice':2,'tee':1,'copy_file_range':2}.get(call['syscall'],0)])
        if ref['selfInode']!=inode:unrelated.append(call['physicalOrdinals']);continue
        need(call['taskPid']==epoch['pid'] and call['syscall']=='sendmsg','native root complete sendmsg')
        buffers,sizes=producer._buffers('sendmsg',parts)
        need(len(buffers)==2 and sizes[0]==8 and all(len(x)==n for x,n in zip(buffers,sizes)) and type(call['returnValue']) is int and call['returnValue']==sum(sizes),'native whole two-iovec return')
        body=b''.join(buffers);wire.decode_frame(body)
        frames.append(dict(fd=ref['fd'],wireHex=body.hex(),physicalOrdinals=call['physicalOrdinals']))
    need([r['fd'] for r in frames]==[initial['selectedFd'],initial['aliasFd']] and unrelated,'native root alias and unrelated writes')
    need(all(r['wireHex']==finished['frameHex'] for r in frames) and finished['receivedHex']==finished['frameHex']*2
        and typed_equal(finished['returns'],[len(bytes.fromhex(finished['frameHex']))]*2),'native exact kernel returned/received bytes')
    return dict(scope='owned host root-alias -yy formatter only; guest annotations independently replayed',frames=frames,
        nativeFormatterReplayed=True,rawSha256=sha(raw),guestKernelQualified=False,deliveryDrop=None)


def native_invocation(report,book,spec,read,*,capture_profile='all'):
    """Bind the successful namespace to this exact selected probe and output."""
    import notify_source_fork_probe as probe
    import wire_producer as producer
    from notify_source_fork import profile_flags
    profile_flags(capture_profile,socket_annotations=True)
    need(report.get('captureProfile','all')==capture_profile,'native invocation capture profile')
    start=book['namespaceStartup'];observed=start['observedExec']
    manifest=report['sourceProvenance']['manifest'];output=pathlib.Path(spec['report']['path'])
    need(output.is_absolute() and output.name=='result.json','native exact report output')
    need(report['module']['path']==str(pathlib.Path(probe.__file__).resolve()),'native invoked current probe path')
    originals=report['runtime']['originalPins']
    need(type(originals) is list and len(originals)==2,'native invocation runtime inputs')
    by_hash={pin['sha256']:pin['path'] for pin in originals}
    need(set(by_hash)=={producer.LOADER_SHA256,producer.LIBGCC_SHA256},'native invocation exact loader inputs')
    expected=[report['python']['path'],'-B',report['module']['path'],'--selected-socket-ledger',
        '--strace-bin',report['binary']['path'],'--out',str(output.parent),
        '--source-manifest',manifest['path'],'--source-manifest-sha256',manifest['sha256'],
        '--loader',by_hash[producer.LOADER_SHA256],'--libgcc',by_hash[producer.LIBGCC_SHA256]]
    if capture_profile!='all':expected.extend(['--capture-profile',capture_profile])
    need(typed_equal(observed['argv'],expected) and typed_equal(start['logicalArgv'],expected)
        and observed['executable']==start['executable']==report['python']['path'],'native exact selected probe invocation')
    recorded=book['nativeFormatterReport']
    need(type(recorded) is dict and all(recorded.get(key)==spec['report'][key] for key in ('path','bytes','sha256')),
        'native wrapper/report output correspondence')
    need(read(recorded,1<<20)==read(spec['report'],1<<20),'native wrapper/report bytes')
    need(type(start['pid']) is int and start['pid']==2
        and all(type(run[key]['parentPid']) is int and run[key]['parentPid']==start['pid']
            for run in report['runs'] for key in ('fixtureEpoch','tracerEpoch')),'native invocation fixture parent')
    final=book['namespaceClosing']['result']
    need(book.get('complete') is True and type(book.get('exit')) is int and book['exit']==0
        and type(final.get('innerExit')) is int and final['innerExit']==0
        and final.get('remainingNamespacePids')==[],'native invocation successful wrapper closure')
    return expected


def native_profile(spec):
    """Existing native report + bounded namespace bookends, current source pins.

    Native libraries/interpreter are qualification inputs, not guest capture
    traffic. They retain their existing per-file bounds and independent pins.
    No serialized report alone can publish a selected delivery metric.
    """
    from host_underlay import read_file
    import notify_source_capture as capture
    import notify_source_fork as fork
    import notify_source_fork_probe as probe
    import notify_selected_socket as selected
    import wire_producer as producer
    keys(spec,('report','bookends'),'native profile specification');pins={}
    posix_fields={'path','bytes','sha256','dev','ino','mode','uid','gid','links','mtimeNs','ctimeNs'}
    def posix_stamp(path):
        s=pathlib.Path(path).lstat()
        return dict(dev=s.st_dev,ino=s.st_ino,mode=s.st_mode,uid=s.st_uid,gid=s.st_gid,links=s.st_nlink,mtimeNs=s.st_mtime_ns,ctimeNs=s.st_ctime_ns)
    def read(pin,cap):
        need(type(pin) is dict and (set(pin) in ({'path','bytes','sha256'},{'path','bytes','sha256','identity'},{'path','bytes','sha256','truncated'},posix_fields)),'native physical pin')
        integer(pin['bytes'],0,cap,'native bytes');digest(pin['sha256'])
        need(pin.get('truncated',False) is False,'native truncation')
        if set(pin)==posix_fields:
            need(all(type(pin[k]) is int for k in posix_fields-{'path','sha256'}),'native namespace typed physical pin')
            need(typed_equal(posix_stamp(pin['path']),{k:pin[k] for k in posix_fields-{'path','bytes','sha256'}}),'native namespace opening physical pin')
        body,current=read_file(pin['path'],cap)
        need(all(current[k]==pin[k] for k in ('path','bytes','sha256')),'native body pin drift')
        if set(pin)==posix_fields:need(typed_equal(posix_stamp(pin['path']),{k:pin[k] for k in posix_fields-{'path','bytes','sha256'}}),'native namespace closing physical pin')
        if 'identity' in pin:need(current['identity']==pin['identity'],'native physical identity drift')
        if current['path'] in pins:need(current==pins[current['path']],'native repeated identity drift')
        pins[current['path']]=current;return body
    report=decode(read(spec['report'],1<<20));book=decode(read(spec['bookends'],1<<20))
    need(type(report) is dict and type(book) is dict,'native report/bookends')
    manifest_pin=report['sourceProvenance']['manifest'];manifest=decode(read(manifest_pin,1<<20))
    current_manifest=pathlib.Path(__file__).resolve().parents[2]/'source-hashes.json'
    current_body,current_pin=read_file(current_manifest,1<<20)
    need(current_pin['sha256']==manifest_pin['sha256'] and typed_equal(decode(current_body),manifest),'native exact final source manifest')
    if current_pin['path'] in pins:need(current_pin==pins[current_pin['path']],'native current manifest physical drift')
    pins[current_pin['path']]=current_pin
    module_pins={}
    for module in (capture,fork,probe,selected,producer):
        body,pin=read_file(module.__file__,1<<20)
        need(manifest.get('rig/'+pathlib.Path(module.__file__).name)==pin['sha256'],'native current consumed module hash')
        pins[pin['path']]=pin;module_pins[pathlib.Path(module.__file__).name]=pin
    named=report['sourceProvenance']['namedLoadedSourcePins']
    need(type(named) is list and named,'native source witness empty')
    for pin in named:
        need(manifest.get(pin['relativePath'])==pin['sha256'],'native named source manifest pin')
        body,current=read_file(current_manifest.parent/'source'/pin['relativePath'],1<<20)
        need(current['sha256']==pin['sha256'] and type(pin['bytes']) is int and current['bytes']==pin['bytes'],'native named source body')
        pins[current['path']]=current
    need(report['module']['sha256']==module_pins[pathlib.Path(probe.__file__).name]['sha256']==report['fixtureSha256'],'native current fixture module')
    read(report['module'],1<<20)
    need(report['binary']['sha256']==capture.BINARY_SHA256,'native exact retained strace');read(report['binary'],2<<20);read(report['python'],8<<20)
    runtime=report['runtime'];need(runtime.get('schema')==1 and runtime.get('mode')=='owned-musl' and runtime.get('copyCensusComplete') is True
        and runtime.get('unverifiedCopies')==[] and runtime.get('byteCap')==MAX_BYTES and runtime.get('runtimeBytesCountAsCapture') is False,'native bounded runtime')
    for label in ('originalPins','copyPins'):
        values=runtime[label];need(type(values) is list and len(values)==2 and {p['sha256'] for p in values}=={producer.LOADER_SHA256,producer.LIBGCC_SHA256},'native runtime exact two pins')
        for p in values:read(p,MAX_BYTES)
    need(book.get('complete') is True and type(book.get('exit')) is int and book['exit']==0 and book.get('sourceClosingEqual') is True
        and book.get('sourceManifest')==manifest_pin['sha256'] and type(book.get('sourceFiles')) is int and book['sourceFiles']==len(manifest),'native final source bookends')
    need(type(book.get('memoryBytes')) is int and book['memoryBytes']==1<<30 and type(book.get('wallSeconds')) is int and book['wallSeconds']==90
        and (typed_equal(book.get('cpuAffinity'),[26]) or typed_equal(book.get('cpuAffinity'),[27])),'native unchanged outer resource bounds')
    need(typed_equal(book.get('toolOpening'),book.get('toolClosing')) and type(book.get('toolOpening')) is list and len(book['toolOpening'])>=3,'native tool bookends')
    close=book['namespaceClosing'];need(typed_equal(close['toolOpening'],close['toolClosing']) and typed_equal(close['hostBefore'],close['hostAfter']),'native namespace tools/host closing')
    # Bound by the two existing proof scopes, never a filename or caller tag.
    qualification_pins=[(p,1<<20) for p in book['toolOpening']]+[(p,MAX_BYTES) for p in close['toolOpening']]
    for p,maximum in qualification_pins:
        if set(p)==posix_fields:read(p,maximum);continue
        keys(p,('path','sha256','stat'),'native wrapper tool pin')
        before=pathlib.Path(p['path']).lstat();stamp=lambda s:[s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
        need(typed_equal(stamp(before),p['stat']),'native wrapper opening tool identity')
        body,current=read_file(p['path'],1<<20);need(current['sha256']==p['sha256'] and typed_equal(stamp(pathlib.Path(p['path']).lstat()),p['stat']),'native bounded tool hash/closing identity')
        pins[current['path']]=current
    start=book['namespaceStartup'];host=close['hostBefore'];space=start['namespace']
    need(type(start['pid']) is int and start['pid']==2 and type(start['ppid']) is int and start['ppid']==1
        and space['pidNamespace']!=host['pidNamespace'] and space['mountNamespace']!=host['mountNamespace']
        and space['netNamespace']==host['netNamespace'] and space['bootId']==host['bootId'] and space['procMount'],'native private namespace startup')
    need(typed_equal(start['limits'],dict(addressSpace=[1<<30]*2,cpu=[1800]*2,core=[0,0]))
        and typed_equal(start['cpuAffinity'],book['cpuAffinity']) and type(start['nice']) is int and start['nice']==19,'native actual bounded namespace resources')
    observed=start['observedExec'];mapping=start['hostMapping']
    need(observed['argv']==start['logicalArgv'] and observed['executable']==start['executable'] and observed['hostPid']==mapping['2']['pid']
        and observed['startTicks']==mapping['2']['startTicks'],'native actual exec generation receipt')
    final=decode(read(close['resultPin'],16384));need(typed_equal(final,close['result']) and type(final.get('schema')) is int and final['schema']==1 and type(final.get('innerExit')) is int and final['innerExit']==0
        and final.get('remainingNamespacePids')==[] and type(final.get('initPid')) is int and final['initPid']==1,'native namespace/reaper raw closing')
    native_invocation(report,book,spec,read,capture_profile=selected.CAPTURE_PROFILE)
    proof=native_formatter(report,read,capture_profile=selected.CAPTURE_PROFILE)
    for pin in list(pins.values()):read(pin,MAX_BYTES)
    return dict(proof,report=spec['report'],bookends=spec['bookends'],evidencePins=list(pins.values()),
        sourceManifestSha256=manifest_pin['sha256'],sourceComplete=False,exclusiveWriterQualified=False,acceptance=False)


def target_keys(context):
    need(type(context) is actor.OrdinaryTarget,'typed target context')
    context.key()
    return ('targetContext',) if context is actor.SCALE_TARGET else ()


def target_join(value,context):
    if context is actor.SCALE_TARGET:
        need(type(value.get('targetContext')) is dict and value['targetContext']==context.document(),'scale target subleg differs')


def assess(request,load):
    result=dict(schema=1,scope='OFFLINE_FINITE_DELIVERY_CANDIDATES',complete=False,censored=True,
        metadataDeclaredOnly=True,finiteCandidateComplete=False,candidateDeliveryDrop=None,deliveryDrop=None,
        acceptance=False,measurementComplete=False,liveReady=False,sourceComplete=False,peerSocketQualified=False,
        exclusiveWriterQualified=False,continuousGraphQualified=False,globalNotifyAccepted=False,
        globalBacklog=None,queueObservation=None,events=[],errors=[],vmContact=False)
    inputs=Inputs(load)
    try:
        target_context=actor.SCALE_TARGET if type(request) is dict and request.get('target')==actor.SCALE_TARGET.wire() else actor.IDLE_TARGET
        keys(request,('schema','runId','bootId','target','epochs','window','publisher','actor','source',
                      'receiverPins','receivers','monitor','closure','identity','queue')+target_keys(target_context),'request')
        target_join(request,target_context)
        need(type(request['schema']) is int and request['schema'] in (1,2),'schema version')
        full=request['schema']==2;ledger=None;binding=None;source_matches={}
        need(request['target']==target_context.wire(),'target')
        need(type(request['runId']) is str and re.fullmatch('[a-f0-9]{32}',request['runId']),'run ID')
        boot=request['bootId'];need(type(boot) is str and re.fullmatch('[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}',boot),'boot UUID')
        keys(request['epochs'],actor.DAEMONS,'five epochs');epochs=request['epochs'];identities={}
        for name,e in epochs.items():
            keys(e,('pid','startTicks','exeSha256'),'epoch')
            integer(e['pid'],1,4194304,'epoch PID');digest(e['exeSha256'])
            need(type(e['startTicks']) is str and re.fullmatch('[1-9][0-9]{0,19}',e['startTicks']),'epoch ticks')
            identities[name]=actor.ProcessIdentity(e['pid'],e['startTicks'],e['exeSha256'])
        need(len({e['pid'] for e in epochs.values()})==5,'five distinct PIDs')
        keys(request['window'],('clock','started','finished'),'window')
        need(request['window']['clock']=='guest CLOCK_MONOTONIC','window clock')
        window=(mono(request['window']['started']),mono(request['window']['finished']))
        need(0<window[1]-window[0]<=7*10**9,'finite window7s')
        keys(request['closure'],('ownerClosed','sourceUnchanged','normalUndoComplete','publicationClosed'),'declared closure')
        need(all(v is True for v in request['closure'].values()),'declared closing failed')
        keys(request['publisher'],('clientId','aggregateObjectId')+target_keys(target_context),'publisher')
        target_join(request['publisher'],target_context)
        publisher=request['publisher'];client=integer(publisher['clientId'],1,2**32-1,'publisher client')
        obj=integer(publisher['aggregateObjectId'],1,2**32-1,'publisher object')
        sampled=sampled_identity(request['identity'],inputs,epochs,boot,target_context=target_context)
        if sampled:
            p=sampled['context']['projection']
            need((p['localClientId'],p['aggregateObjectId'])==(client,obj),'publisher sampled identity mismatch')
            need(mono(sampled['context']['finished'])<=window[0],'sampled identity/window order')
            result['sampledIdentityReplayed']=True
        else:result['sampledIdentityReplayed']=False
        keys(request['actor'],('stdout','stderr')+target_keys(target_context),'actor')
        target_join(request['actor'],target_context)
        up=actor.parse_driver_phase(actor.DriverCapture(inputs.read(request['actor']['stdout'],actor.driver_phase_bytes('up')),
            inputs.read(request['actor']['stderr'],16384),0),'up',identities)
        need(all(window[0]<=ns(r['started'])<=ns(r['finished'])<=window[1] for r in up.requests),'actor common window')
        keys(request['source'],(('raw','stream','ledger') if full else ('raw','stream'))+target_keys(target_context),'source')
        target_join(request['source'],target_context)
        stream=request['source']['stream'];wire.StreamKey(**stream)
        need(stream['boot']==boot and stream['pid']==epochs['netifd']['pid'] and str(stream['start_ticks'])==epochs['netifd']['startTicks'],'source netifd epoch')
        raw=inputs.read(request['source']['raw'],MAX_BYTES)
        if full:
            need(stream['direction']=='write','selected source write direction')
            source,ledger=replay_selected_source(raw,request['source']['ledger'],inputs,stream)
            need(ledger['sourceStartMonotonicNs']<=window[0]<window[1]<=ledger['sourceEndMonotonicNs'],'exact source/common interval')
        else:source=path.source_iov_candidates([dict(taskPid=stream['pid'],raw=r) for r in raw.splitlines(keepends=True)],stream=stream)
        need(source['complete'] is True,'source whole2IOV replay refused')
        selected=defaultdict(list)
        for row in source['candidates']:
            if row['messageType']!=10:continue
            frame=wire.decode_frame(bytes.fromhex(row['frameHex']));oid,method,payload,unused=frame.notification()
            value=dict(payload.value) if payload.kind=='table' else {}
            iface=value.get('interface');up_value=value.get('up')
            if oid!=obj or method!=b'interface.update' or iface is None or iface.kind!='string' or iface.value not in actor.NAMES:continue
            if up_value is None or up_value.kind!='boolean' or up_value.value is not True:continue
            row.update(_payload=payload,_frame=frame,_key=path.projection_key(payload));selected[iface.value].append(row)
        keys(request['receivers'],ROLES,'three receivers')
        captures={};generations={}
        for role,spec in request['receivers'].items():
            keys(spec,('raw','status','generation')+target_keys(target_context),'receiver')
            target_join(spec,target_context)
            e=epochs[ROLE_DAEMON[role]];g=spec['generation'];generations[role]=g
            need(type(g) is dict and g.get('bootId')==boot and g.get('pid')==e['pid'] and g.get('startTicks')==e['startTicks'] and g.get('role')==role,'receiver owner epoch')
            captures[role]=dict(raw=inputs.read(spec['raw'],2<<20),status=inputs.read(spec['status'],16384))
        proofs=receiver.analyze_all(captures,request['runId'],request['receiverPins'],generations)
        need(mono(proofs['recordingStarted'])<=window[0]<window[1]<=mono(proofs['recordingFinished']),'receiver common recording window')
        callbacks={};folds={}
        for role,cap in captures.items():
            rows=lines(cap['raw']);callbacks[role]=[]
            folds[role]={r['token']:r['callbackToExitNs'] for r in proofs['receivers'][role]['links'] if r['stage']=={'agent':'agent-fold','pppoe':'ppp-fold','wanbind':'wanbind-fold'}[role]}
            for r in rows[1:-1]:
                if r['stage']=='callback' and r['phase']=='enter':
                    p=r['payload'];data=p.get('data');info=p.get('info',{}).get('object',{})
                    if p.get('type')!='interface.update' or type(data) is not dict or data.get('interface') not in actor.NAMES:continue
                    need(type(info.get('id')) is int and 1<=info['id']<=2**32-1,'callback destination object')
                    callbacks[role].append(dict(token=r['token'],object=info['id'],at=mono(r['mono']),data=data,key=path.projection_key(path.callback_projection(data))))
        keys(request['monitor'],(('raw','binarySha256','fullInput') if full else ('raw','binarySha256'))+target_keys(target_context),'monitor')
        target_join(request['monitor'],target_context)
        need(request['monitor']['binarySha256']==P2_SHA256,'exact P2 binary')
        monitor_raw=inputs.read(request['monitor']['raw'],MAX_BYTES)
        if full:
            need(request['monitor']['fullInput']['stream']['boot']==boot,'monitor/source guest boot differs')
            binding=full_prefix(request['monitor']['fullInput'],monitor_raw,inputs,(ledger['sourceStartMonotonicNs'],ledger['sourceEndMonotonicNs']))
            source_matches,correspondence=correlate_source(ledger,binding['matches'],client)
            result.update(fullMonitorPrefixReplayed=True,finiteSourceIngressCorrespondence=correspondence,
                selectedSocketLedgerReplayed=True,sourceExactMonotonic=ledger['exactSourceMonotonic'],
                fullMonitorInputReceipt=binding['inputReceipt'],fullMonitorMatchReceipts=binding['matchReceipts'])
        frames=p2(monitor_raw,window)
        source_sequence=defaultdict(list)
        for name,rows in selected.items():
            for r in rows:source_sequence[r['sequence']].append(name)
        for name in actor.NAMES:
            rows=selected[name];event=dict(interface=name,sourceCandidates=len(rows),roles={},state='unknown')
            result['events'].append(event)
            if len(rows)!=1:
                event['reason']='missing-source' if not rows else 'ambiguous-source'
                for role in ROLES:event['roles'][role]=dict(state='unknown',reason=event['reason'])
                continue
            row=rows[0];seq=row['sequence'];event.update(sourceOrdinal=row['ordinal'],sequence=seq,sourceSha256=row['sha256'])
            if full:
                incoming_match=source_matches[row['ordinal']]
                incoming=[frames[incoming_match.p2_ordinal]]
                if incoming_match.guest_monotonic_ns<ns(up.requests[actor.NAMES.index(name)]['started']):
                    event['reason']='ingress-before-selected-up-request'
                    for role in ROLES:event['roles'][role]=dict(state='unknown',reason=event['reason'])
                    continue
            else:incoming=[f for f in frames if f['send']==0 and f['type']==10 and f['client']==client and f.get('object')==obj and f['messageSequence']==seq and f.get('method')=='interface.update' and f.get('interface')==name and f.get('up')==1]
            for role in ROLES:
                candidates=[c for c in callbacks[role] if c['data'].get('interface')==name and c['key']==row['_key']]
                one=dict(state='unknown',callbackCandidates=len(candidates));event['roles'][role]=one
                if (not full and len(source_sequence[seq])!=1) or len(incoming)!=1:one['reason']='ambiguous-source/P2';continue
                if len(candidates)!=1:one['reason']='missing-callback' if not candidates else 'ambiguous-callback';continue
                cb=candidates[0]
                if not window[0]<=cb['at']<window[1]:one['reason']='callback-outside-common-window';continue
                if cb['token'] not in folds[role]:one['reason']='fold-unfinished-or-filtered';continue
                fold_end=cb['at']+folds[role][cb['token']]
                if not cb['at']<=fold_end<window[1]:one['reason']='fold-after-deadline';continue
                if full:
                    candidates_out=[m for m in binding['matches'] if m.envelope.send==1 and m.envelope.message_type==5 and full_route(m,source_frame=row['_frame'],obj=cb['object'],method=b'interface.update',payload=row['_payload'])]
                    outs=[frames[m.p2_ordinal] for m in candidates_out if m.envelope.peer==client and m.envelope.message_sequence==seq]
                    projected_outs=candidates_out
                    competing=[m for m in binding['matches'] if m.envelope.send==0 and m.envelope.message_type==5 and full_route(m,source_frame=row['_frame'],obj=cb['object'],method=b'interface.update',payload=row['_payload'])]
                else:
                    outs=[f for f in frames if f['send']==1 and f['type']==5 and f['peer']==client and f.get('object')==cb['object'] and f['messageSequence']==seq and f.get('method')=='interface.update' and f.get('interface')==name and f.get('up')==1]
                    projected_outs=[f for f in frames if f['send']==1 and f['type']==5 and f.get('object')==cb['object'] and f.get('method')=='interface.update' and f.get('interface')==name and f.get('up')==1]
                    competing=[f for f in frames if f['send']==0 and f['type']==5 and f.get('object')==cb['object'] and f.get('method')=='interface.update' and f.get('interface')==name and f.get('up')==1]
                if len(outs)!=1 or len(projected_outs)!=1 or competing:one['reason']='missing/ambiguous-route-or-direct-invoke';continue
                if not window[0]<=incoming[0]['guestMonotonicNs']<=outs[0]['guestMonotonicNs']<=cb['at']:one['reason']='route/callback-clock-order';continue
                # One subscriber object cannot stand for multiple daemon roles.
                other_roles=[r for r in ROLES if r!=role and any(c['object']==cb['object'] for c in callbacks[r])]
                if other_roles:one['reason']='subscriber-object-role-collision';continue
                if sampled:
                    members=[m for m in sampled['graph']['sampledGraph']['memberships'] if m['subscriberObjectId']==cb['object'] and m['clientId']==outs[0]['client']]
                    if len(members)!=1:one['reason']='sampled-membership-missing/duplicate';continue
                one.update(state='delivered-candidate',token=cb['token'],subscriberObjectId=cb['object'],destinationClient=outs[0]['client'],callbackMonoNs=cb['at'],foldFinishedMonoNs=fold_end)
            event['state']='delivered-candidate' if all(r['state']=='delivered-candidate' for r in event['roles'].values()) else 'unknown'
        barrier=result['events'][-1]
        source_order=[rows[0]['ordinal'] for name in actor.NAMES if len(rows:=selected[name])==1]
        barrier_ok=(len(source_order)==5 and source_order==sorted(source_order) and barrier['state']=='delivered-candidate')
        if barrier_ok:
            for role in ROLES:
                prior=[e['roles'][role].get('token') for e in result['events'][:-1]]
                if any(type(t) is not int or t>=barrier['roles'][role]['token'] for t in prior):barrier_ok=False
        result['barrier']=dict(interface=actor.NAMES[-1],candidateComplete=barrier_ok,provesMissingDelivered=False)
        positive=sum(r['state']=='delivered-candidate' for e in result['events'] for r in e['roles'].values())
        finite=positive==15 and barrier_ok
        result.update(intendedEvents=5,intendedRoleObligations=15,deliveredCandidateObligations=positive,
            unknownObligations=15-positive,finiteCandidateComplete=finite,candidateDeliveryDrop=0 if finite else None,
            permanentLoss=None,missingByDeadlineIsPermanentLoss=False)
        if full:result.update(finiteRelationComplete=finite,selectedDeliveryMetricQualified=False,
            relationScope='five selected netifd events to three product receivers; finite retained full DATA relation',
            nativeProfileDeclared=request['source']['ledger']['nativeProfile'] is not None,nativeProfileReplayed=False)
        if request['queue'] is not None:
            q=request['queue']
            keys(q,('raw','samples','intervalMs'),'queue')
            b=inputs.read(q['raw'],queue.MAX_RAW)
            try:
                result['queueObservation']=queue.analyze(b,samples=q['samples'],interval_ms=q['intervalMs'],pid=epochs['ubusd']['pid'],start_ticks=int(epochs['ubusd']['startTicks']))
            except (ValueError,TypeError,KeyError) as error:result['queueObservation']=dict(measurementComplete=False,error=str(error),globalBacklog=None)
        inputs.close()
        result.update(complete=True,censored=not finite,rawBytes=inputs.bytes,rawRecords=inputs.records,
            rawPins=[v[0] for v in inputs.rows.values()],limitations=['All metadata is declared; live lease/source/writer/lifecycle grants require controller integration.',
                'P2 projects DATA and cannot exclude whole65536 monitor loss; unique candidates are not full wire attribution.',
                'Barrier cannot replace any missing callback or completed fold.','No strace wall timestamp is converted to monotonic latency.',
                'Optional queue evidence is independent sampled all-client bytes; no continuous peak/kernel claim.'])
        if full:result['limitations'][1]='Entire retained full monitor prefix is bound before selection; the relation is finite and grants no live owner or general all-traffic proof.'
    except (ValueError,TypeError,KeyError,IndexError,UnicodeError,RecursionError,OSError,wire.CodecError) as error:
        result.update(complete=False,censored=True,finiteCandidateComplete=False,candidateDeliveryDrop=None)
        if type(request) is dict and type(request.get('schema')) is int and request['schema']==2:demote_selected(result,'finite full-input replay failed: '+str(error))
        result['errors'].append(type(error).__name__+': '+str(error)[:2048])
    return result


def run(request_path,expected_sha,out):
    import host_underlay
    from host_underlay import path_no_links,read_file
    digest(expected_sha)
    body,request_pin=read_file(request_path,1<<20);need(sha(body)==expected_sha,'request SHA256')
    request=decode(body);out=path_no_links(pathlib.Path(out).absolute())
    need(not out.exists() and not out.is_relative_to(pathlib.Path(__file__).resolve().parents[1]),'fresh external output')
    modules=[__file__,actor.__file__,receiver.__file__,path.__file__,wire.__file__,queue.__file__,context.__file__,census.__file__,host_underlay.__file__]
    if type(request) is dict and type(request.get('schema')) is int and request['schema']==2:
        import notify_monitor_wire,notify_selected_socket,notify_source_capture,notify_source_fork,notify_named_metrics
        modules += [m.__file__ for m in (notify_monitor_wire,notify_selected_socket,notify_source_capture,notify_source_fork,notify_named_metrics)]
    tool_pins=[read_file(p,1<<20)[1] for p in modules]
    physical={}
    def load(spec,cap):
        raw,pin=read_file(spec['path'],cap)
        if spec['path'] in physical:need(pin==physical[spec['path']],'closing physical input drift')
        else:physical[spec['path']]=pin
        return raw
    result=assess(request,load)
    try:
        need(read_file(request_path,1<<20)[1]==request_pin,'closing request drift')
        need([read_file(p['path'],1<<20)[1] for p in tool_pins]==tool_pins,'closing decoder drift')
    except (ValueError,OSError) as error:
        result.update(complete=False,censored=True,finiteCandidateComplete=False,candidateDeliveryDrop=None);result['errors'].append(str(error))
        if request.get('schema')==2:demote_selected(result,'offline final fence: '+str(error))
    result.update(requestPin=request_pin,toolPins=tool_pins,physicalInputPins=list(physical.values()))
    out.mkdir(mode=0o700)
    published=(json.dumps(result,indent=2,allow_nan=False)+'\n').encode()
    need(len(published)<=1<<20,'result publication cap')
    with (out/'result.json').open('xb') as f:f.write(published)
    try:
        need(read_file(out/'result.json',1<<20)[0]==published,'publication result drift')
        need(read_file(request_path,1<<20)[1]==request_pin,'publication closing request drift')
        need([read_file(p['path'],1<<20)[1] for p in tool_pins]==tool_pins,'publication closing decoder drift')
        for pin in result.get('rawPins',[]):
            need(sha(load(pin,pin['bytes']))==pin['sha256'],'publication closing raw drift')
    except (ValueError,OSError) as error:
        (out/'result.json').rename(out/'unclosed-result.json')
        result.update(complete=False,censored=True,finiteCandidateComplete=False,candidateDeliveryDrop=None)
        if request.get('schema')==2:demote_selected(result,'offline publication fence: '+str(error))
        result['errors'].append(str(error))
        with (out/'result.json').open('x',encoding='utf8') as f:json.dump(result,f,indent=2,allow_nan=False);f.write('\n')
    return result


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--request',required=True);p.add_argument('--sha256',required=True);p.add_argument('--out',required=True)
    a=p.parse_args(argv);result=run(a.request,a.sha256,a.out)
    print(json.dumps({k:result[k] for k in ('complete','finiteCandidateComplete','candidateDeliveryDrop','deliveryDrop','globalNotifyAccepted')}))
    return 0 if result['complete'] else 1


if __name__=='__main__':raise SystemExit(main())
