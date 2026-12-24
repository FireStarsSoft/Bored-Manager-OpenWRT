"""Pinned projections into the existing offline finite assessor.

This adapter closes provenance after ordinary normal undo. A positive candidate
does not establish source completeness, global delivery or workload acceptance.
"""
import copy
import json
import os
from pathlib import Path

from host_underlay import read_file
import notify_finite_delivery as finite
import notify_source_capture as source
from notify_ordinary_receivers import joint_account
from notify_named_metrics import refuse_delivery


def pin_spec(pin):
    return {key:pin[key] for key in ('path','bytes','sha256')}


def pinned(pin,cap):
    finite.need(type(pin) is dict,'composition raw pin missing')
    body,current=read_file(pin['path'],cap)
    finite.need(all(current[key]==pin[key] for key in ('path','bytes','sha256')),'composition raw body differs')
    # Full retained pins include physical identity. Command channel receipts
    # have a narrower schema; their actual physical pin is retained below.
    for key,value in current.items():
        if key in pin:finite.need(pin[key]==value,'composition physical raw pin differs')
    return body,current


def command_channels(command):
    finite.need(type(command) is dict and command.get('state')=='finished' and command.get('exit')==0
        and command.get('remoteSystemReturns')==[0] and command.get('remoteDescendantsUnknown') is False
        and command.get('cleanup',{}).get('stopped') is True,'composition command closure')
    result={}
    for name,cap in (('stdout',finite.MAX_BYTES),('stderr',16384)):
        finite.need(command.get(name,{}).get('truncated') is False,'composition command truncated')
        result[name]=pinned(command[name],cap)
    marker=b'bm-decision-command rc=0\n'
    finite.need(result['stderr'][0].endswith(marker),'composition direct child marker')
    return result,result['stderr'][0][:-len(marker)]


def derived(owner,name,body,parents,rule,**details):
    """Keep a separately pinned projection plus its exact original raw pins."""
    path=owner.vm.out/('finite-'+name)
    with path.open('xb') as stream:
        finite.need(stream.write(body)==len(body),'composition derived short write')
        stream.flush();os.fsync(stream.fileno())
    current,pin=read_file(path,finite.MAX_BYTES)
    finite.need(current==body,'composition derived readback')
    owner.row.setdefault('finiteProvenance',{})[name]=dict(output=pin,parents=parents,rule=rule,**details)
    owner.evidence_pins=[*getattr(owner,'evidence_pins',[]),pin,*parents]
    return pin_spec(pin)


def logical_command(owner,command,name):
    channels,logical=command_channels(command)
    out,err=channels['stdout'],channels['stderr']
    spec=derived(owner,name,logical,[err[1]],'remove exactly one terminal bounded-child rc=0 marker',
        commandLabel=command['label'],remoteSystemReturns=[0],removedBytes=len(err[0])-len(logical))
    owner.evidence_pins=[*getattr(owner,'evidence_pins',[]),out[1]]
    return pin_spec(out[1]),spec


def selected_source(owner,row):
    before=row.get('before',{});pid,start,exe=owner.processes['netifd'].key()
    finite.need(row.get('complete') is True and row.get('collectionComplete') is True
        and row.get('cleanup',{}).get('complete') is True and before.get('bootId')==owner.before['bootId']
        and (before.get('pid'),before.get('startTicks'),before.get('exe',{}).get('sha256'))==(pid,start,exe)
        and before.get('tracerPid')==0,'composition source owner/closure')
    fd=finite.integer(before.get('fd'),0,1048576,'selected source FD')
    raw,parent=pinned(row.get('rawPins',{}).get('trace'),source.TRACE_CAP)
    stream=dict(boot=before['bootId'],pid=pid,start_ticks=int(start),fd_table_generation=1,fd=fd,
        socket_inode=int(before['socketInode']),socket_epoch=1,direction='write')
    if row.get('selectedSocketLedgerRequested') is True:
        import notify_selected_socket as selected_socket
        finite.need(row.get('forkDiagnosticRequested') is True,'composition selected source profile dependency')
        finite.need(row.get('captureProfile')==selected_socket.CAPTURE_PROFILE and row.get('profile')==dict(fullByteFlags=list(selected_socket.fork.profile_flags(selected_socket.CAPTURE_PROFILE,socket_annotations=True)),syscalls=selected_socket.CAPTURE_PROFILE,traceFdFilter=False),'composition exact selected source profile')
        fences=row.get('holderFences');finite.need(type(fences) is list and len(fences)==2 and [f.get('label') for f in fences]==['opening','closing'],'composition two actual holder fences')
        context=row.get('holderWatchdogContext');program=selected_socket.holder_program(context)
        ledger=dict(runId=row['runId'],nativeProfile=owner.row.get('selectedSocketNativeProfile'),captureProfile=row.get('captureProfile','all'))
        if context is not None:ledger['watchdogContext']=context
        parents=[parent]
        for label,fence in zip(('opening','closing'),fences):
            finite.need(fence.get('programSha256')==finite.sha(program.encode()),'composition holder program pin')
            body,pin=pinned(fence['raw'],selected_socket.holder_output_cap(context))
            selected_socket.holder_value(body,boot=before['bootId'],pid=pid,start_ticks=start,
                socket_inode=before['socketInode'],watchdog_context=context)
            ledger[label]=pin_spec(pin);parents.append(pin)
        for key,name,cap in (('status','status',source.STATUS_CAP),('transport','transportStderr',source.STATUS_PAIR_CAP),
            ('diagnostic','diagnostic',source.DIAGNOSTIC_CAP),('watchdog','watchdog-status',source.WATCHDOG_CAP),('signal','signal-status',source.SIGNAL_CAP)):
            body,pin=pinned(row['rawPins'][name],cap);ledger[key]=pin_spec(pin);parents.append(pin)
        finite.need(ledger['status']['bytes']+ledger['transport']['bytes']<=source.STATUS_PAIR_CAP,'composition source status pair cap')
        owner.evidence_pins=[*getattr(owner,'evidence_pins',[]),*parents]
        return dict(raw=pin_spec(parent),stream=stream,ledger=ledger)
    selected=[];positions=[];unrelated=[]
    for ordinal,line in enumerate(raw.splitlines(keepends=True),1):
        route,call,number=source.route_record(line,fd)
        finite.need(route in ('selected','unrelated'),'composition selected FD lifecycle/unknown record')
        record=dict(ordinal=ordinal,sha256=finite.sha(line),bytes=len(line),syscall=call,fd=number)
        if route=='selected':selected.append(line);positions.append(record)
        else:unrelated.append(record)
    finite.need(selected,'composition selected source empty')
    projected=b''.join(selected)
    # Execute the existing full IOV parser on the actual selected bytes before
    # handing them to the assessor. Preserve every other original syscall.
    proof=finite.path.source_iov_candidates([dict(taskPid=pid,raw=line) for line in selected],stream=stream)
    finite.need(proof.get('complete') is True,'composition whole2IOV source projection refused')
    return dict(raw=derived(owner,'source-selected.raw',projected,[parent],
        'existing strict route_record selects only completed sendmsg on the fenced FD; whole2IOV parser replays exact selected bytes',
        positions=positions,unrelated=unrelated,streamEpochsAreDeclarations=True),stream=stream)


def single_command(commands,suffix):
    rows=[row for row in commands if row.get('label','').endswith(suffix)]
    finite.need(len(rows)==1,'composition exact command '+suffix)
    return rows[0]


def current_selected_chain(owner):
    """Actual current collector instances; serialized booleans grant nothing."""
    from notify_ordinary_owner import OrdinaryOwner
    from notify_ordinary_receivers import ReceiverCollector
    from notify_p2_capture import OrdinaryP2Capture
    from notify_ordinary_capture import OrdinaryCapture
    finite.need(type(owner) is OrdinaryOwner,'selected publication actual owner')
    receivers=owner.collector;finite.need(type(receivers) is ReceiverCollector and receivers.owner is owner,'selected receiver owner')
    p2=receivers.inner;finite.need(type(p2) is OrdinaryP2Capture and p2.owner is owner,'selected P2 owner')
    inner=p2.inner;finite.need(type(inner) is OrdinaryCapture and inner.owner is owner,'selected compositor owner')
    witness=inner.source;finite.need(type(witness) is source.SourceCapture and witness.owner is owner and witness.selected_socket_ledger is True,'selected source actual opt-in')
    finite.need(owner.vm.report.get('ordinaryActor') is owner.row and owner.row.get('threeReceiverCapture') is receivers.row
        and owner.row.get('p2Capture') is p2.row and owner.row.get('ordinaryCapture') is inner.row
        and owner.row.get('sourceCapture') is witness.row and inner.row.get('source') is witness.row,'selected collector report identity')
    for item in (receivers,p2,inner,witness):
        finite.need(item.closed is True and item.finished is True,'selected collector not normally finished/closed')
        finite.need(item.row.get('complete') is True and item.row.get('collectionComplete') is True and item.row.get('censored') is not True,'selected collector censored/fault')
    finite.need(witness.child is not None and witness.child.poll() is not None and p2.child is not None and p2.child.poll() is not None,'selected local owned children live')
    finite.need(owner.row.get('complete') is True and owner.row.get('restored') is True and owner.row.get('sourceInputsUnchanged') is True
        and owner.row.get('cleanup',{}).get('complete') is True,'selected owner normal closure')
    owner.guard();witness.guard();p2.guard()
    return p2,witness


def monitor_input(owner,row):
    """Recompute chunks from the original closed -xx trace, never stored matches."""
    import notify_p2_capture as capture
    p2,witness=current_selected_chain(owner)
    finite.need(p2.tracer is not None and row is p2.row and row.get('fullMonitorInputComplete') is True
        and row.get('monitorInputCensored') is False and row.get('cleanup',{}).get('complete') is True
        and row.get('closingNamespace',{}).get('closed') is True,'selected full monitor normal close')
    raw,pin=pinned(row['monitorInputRaw'],finite.MAX_BYTES);guest=row['monitorInputGuestPin'];staged=row['staged']['trace']
    finite.need(type(guest['bytes']) is int and guest['bytes']==len(raw) and guest['sha256']==pin['sha256']
        and all(finite.typed_equal(guest[k],staged[k]) for k in ('dev','inode')),'selected monitor transfer/staged identity')
    proofs=row['processProofs'];finite.need(type(proofs) is list and len(proofs)>=2,'selected P2 startup/before-up process proofs')
    process=p2.process;finite.need(type(process) is dict and all(finite.typed_equal(item['process'],process) for item in proofs),'selected P2 current bound epoch')
    epoch=process['wire'];socket=epoch['socket']
    finite.need(epoch['bootId']==owner.before['bootId'],'selected monitor boot')
    stream=dict(boot=epoch['bootId'],pid=process['pid'],start_ticks=int(process['startTicks']),fd_table_generation=1,
        fd=socket['fd'],socket_inode=int(socket['socketInode']),socket_epoch=1,direction='read')
    chunks,receipt=capture.wire_chunks(raw,root=p2.remote,fd=socket['fd'])
    finite.need(receipt['alignedFromBirth'] is True and receipt['normalExitObserved'] is True,'selected monitor trace alignment/exit')
    spec=derived(owner,'monitor-input.bin',b''.join(chunks),[pin],
        'successful receive bytes from entire strict birth-aligned closed P2 trace; no syscall clock conversion',chunkReceipt=receipt)
    return dict(raw=spec,stream=stream),pin


class _SelectedPublication:
    __slots__=('owner','result','native','parents')
    def __init__(self,owner,result,native,parents):
        self.owner,self.result=owner,result
        self.native,self.parents=copy.deepcopy(native),copy.deepcopy(parents)


def demote_selected(result,reason):return finite.demote_selected(result,reason)


def verify_selected_publication(owner,result,*,saved=True):
    """CLI's final save fence. It cannot create a grant from a report flag."""
    try:
        token=getattr(owner,'_finite_selected_publication',None)
        finite.need(type(token) is _SelectedPublication and token.owner is owner and token.result is result
            and owner.row.get('finiteDelivery') is result and result.get('complete') is True
            and result.get('finiteRelationComplete') is True and result.get('sampledIdentityReplayed') is True,'selected nonserialized publication proof')
        current_selected_chain(owner)
        for pin in token.parents:pinned(pin,finite.MAX_BYTES)
        finite.need(finite.typed_equal(finite.native_profile(owner.row['selectedSocketNativeProfile']),token.native),'selected native closing drift')
        if saved:
            body,pin=read_file(owner.vm.out/'result.json',32<<20)
            published=finite.decode(body)
            finite.need(finite.typed_equal(published['ordinaryActor']['finiteDelivery'],result),'selected final publication body differs')
        owner.guard();return True
    except (Exception,KeyboardInterrupt) as error:
        demote_selected(result,'selected publication fence: '+str(error));raise


def attach_selected_publication(owner,result):
    """Attach after any generic backlog demotion; a live token is mandatory."""
    report=owner.vm.report
    verify_selected_publication(owner,result)
    finite.need(report.get('complete') is True,'selected outer normal close')
    finite.need(result.get('selectedDeliveryMetricQualified') is True and type(result.get('deliveryDrop')) is int and result['deliveryDrop']==0,
        'selected scoped metric not qualified')
    report.update(selectedDeliveryMetricQualified=True,deliveryDrop=0)
    report.setdefault('metrics',{})['deliveryDrop']=0
    report.setdefault('namedMetricEvidence',{})['deliveryDrop']=copy.deepcopy(result['namedMetricEvidence']['deliveryDrop'])
    from notify_named_metrics import GENERAL
    for key in GENERAL:report[key]=False


def verify_selected_report(owner,result):
    """Re-read the final outer publication as well as the scoped token."""
    try:
        verify_selected_publication(owner,result)
        report=owner.vm.report
        body,unused=read_file(Path(owner.vm.out)/'result.json',32<<20);saved=json.loads(body)
        finite.need(report.get('complete') is True and report.get('selectedDeliveryMetricQualified') is True
            and type(report.get('deliveryDrop')) is int and report['deliveryDrop']==0
            and type(report.get('metrics',{}).get('deliveryDrop')) is int and report['metrics']['deliveryDrop']==0,
            'selected outer publication scope/value')
        finite.need(finite.typed_equal(report['namedMetricEvidence']['deliveryDrop'],result['namedMetricEvidence']['deliveryDrop']),
            'selected outer evidence differs')
        for key in ('complete','selectedDeliveryMetricQualified','deliveryDrop','metrics','namedMetricEvidence'):
            finite.need(finite.typed_equal(saved.get(key),report.get(key)),'selected outer saved publication differs')
        from notify_named_metrics import GENERAL
        finite.need(all(report.get(key) is False and saved.get(key) is False for key in GENERAL),'selected general claim')
        owner.guard();return True
    except (Exception,KeyboardInterrupt) as error:
        demote_selected_report(owner,result,'selected outer publication fence: '+str(error));raise


def demote_selected_report(owner,result,reason):
    demote_selected(result,reason)
    refuse_delivery(owner.vm.report,reason)
    from notify_named_metrics import GENERAL
    for key in GENERAL:owner.vm.report[key]=False


def replay_closed(owner):
    """Re-read all retained bytes; only then emit offline finite candidates."""
    row=owner.row;report=owner.vm.report
    result=dict(complete=False,censored=True,finiteCandidateComplete=False,candidateDeliveryDrop=None,
        deliveryDrop=None,globalBacklog=None,sourceComplete=False,globalNotifyAccepted=False,acceptance=False,errors=[])
    refuse_delivery(result)
    target_context=finite.actor.owner_target(owner)
    finite.actor.stamp_target(result,owner)
    row['finiteDelivery']=result;publication_attempted=False
    try:
        owner.guard()
        lifecycle=report.get('ordinaryReceivers',{});receivers=row.get('threeReceiverCapture',{})
        p2=row.get('p2Capture',{});composite=row.get('ordinaryCapture',{});context=row.get('netifdContext',{})
        finite.need(row.get('complete') is True and row.get('restored') is True and row.get('sourceInputsUnchanged') is True
            and row.get('cleanup',{}).get('complete') is True and row.get('protocol',{}).get('complete') is True,'composition owner normal close')
        finite.need(all(lifecycle.get(k) is True for k in ('complete','restored','namespaceClosed','sourceInputsUnchanged'))
            and lifecycle.get('closingRaw',{}).get('complete') is True and lifecycle.get('watchdog',{}).get('stopped') is True
            and lifecycle.get('watchdog',{}).get('disarmed') is True,'composition receiver normal close')
        for name,value in (('receiver',receivers),('P2',p2),('source compositor',composite)):
            finite.need(value.get('complete') is True and value.get('collectionComplete') is True
                and value.get('jointRaw',{}).get('complete') is True,'composition closed '+name)
        finite.need(receivers.get('ownedChildClosed') is True and p2.get('cleanup',{}).get('complete') is True
            and composite.get('cleanup',{}).get('complete') is True,'composition owned children close')
        finite.need(context.get('ordinaryPreparation') is True and context.get('complete') is True
            and context.get('sampledProtocolIdentityQualified') is True and context.get('bookendsComplete') is True,'composition fresh sampled context')
        source_row=composite.get('source',{})
        if target_context is finite.actor.SCALE_TARGET:
            for leg in (row,lifecycle,receivers,p2,composite,context,source_row,row.get('protocol',{})):
                finite.target_join(leg,target_context)
            finite.need(lifecycle.get('scaleWorkloadRestored') is True and lifecycle.get('scaleWorkloadBefore') and lifecycle.get('scaleWorkloadAfter'),'scale full workload pre/post closure')
        before=source_row.get('before',{})
        if target_context is finite.actor.SCALE_TARGET:finite.need(before.get('hostname')==target_context.name,'composition source target differs')
        # Context and source refer to the same current diagnostic owner/FD.
        expected=context.get('expected',{})
        finite.need(all(expected.get(k)==before.get(k) for k in ('bootId','pid','startTicks','fd','socketInode','argvSha256')),
            'composition context/source socket epoch differs')
        source_spec=selected_source(owner,source_row)
        full='ledger' in source_spec;source_ledger=None;monitor_parent=None
        if full:
            source_inputs=finite.Inputs(lambda spec,cap:pinned(spec,cap)[0])
            unused,source_ledger=finite.replay_selected_source(source_inputs.read(source_spec['raw'],finite.MAX_BYTES),source_spec['ledger'],source_inputs,source_spec['stream'])
            source_inputs.close()
        actor_out,actor_err=logical_command(owner,single_command(row['commands'],'-driver-up'),'actor.stderr')
        graph=row.get('subscriberCensus',{})
        finite.need(graph.get('complete') is True and graph.get('censusComplete') is True and graph.get('censored') is False,
            'composition sampled graph incomplete')
        finite.need(type(graph.get('commands')) is list and len(graph['commands'])==1,'composition graph command')
        census_out,census_err=logical_command(owner,graph['commands'][0],'census.stderr')
        finite.need(type(context.get('readerCommands')) is list and len(context['readerCommands'])==1,'composition context command')
        context_out,context_err=logical_command(owner,context['readerCommands'][0],'context.stderr')
        exe,lib=context.get('inputs',(None,None));pinned(exe,1<<20);pinned(lib,1<<20)
        begin=max(finite.ns(receivers['recordingStarted']),p2['recordingStartedNs'])
        end=min(finite.ns(receivers['recordingFinished']),p2['recordingFinishedNs'],begin+7*10**9)
        if full:
            begin=max(begin,source_ledger['sourceStartMonotonicNs'])
            end=min(end,source_ledger['sourceEndMonotonicNs'])
        finite.need(begin<end,'composition finite common window')
        pairs=lambda value:[value//10**9,value%10**9]
        captures={}
        for role in finite.ROLES:
            raw=receivers.get('rawPins',{}).get(role+'-raw',{}).get('local')
            status=receivers.get('rawPins',{}).get(role+'-status',{}).get('local')
            raw_body,raw_pin=pinned(raw,2<<20);status_body,status_pin=pinned(status,16384)
            generation=finite.decode(raw_body.splitlines()[0])['generation']
            captures[role]=dict(raw=pin_spec(raw_pin),status=pin_spec(status_pin),generation=generation)
        monitor,p2_pin=pinned(p2.get('stdout'),1<<20)
        projection=context['decoded']['projection']
        header=finite.decode(pinned(receivers['rawPins']['agent-raw']['local'],2<<20)[0].splitlines()[0])
        finite.need(header['pins']==owner.collector.lifecycle.pins,'composition receiver source pins')
        monitor_spec=dict(raw=pin_spec(p2_pin),binarySha256=p2['binary']['sha256'])
        if full:monitor_spec['fullInput'],monitor_parent=monitor_input(owner,p2)
        request=dict(schema=2 if full else 1,runId=header['runId'],
            bootId=owner.before['bootId'],target=target_context.wire(),
            epochs={name:dict(pid=p.pid,startTicks=p.start_ticks,exeSha256=p.executable_sha256) for name,p in owner.processes.items()},
            window=dict(clock='guest CLOCK_MONOTONIC',started=pairs(begin),finished=pairs(end)),
            publisher=dict(clientId=projection['localClientId'],aggregateObjectId=projection['aggregateObjectId']),
            actor=dict(stdout=actor_out,stderr=actor_err),source=source_spec,receiverPins=header['pins'],receivers=captures,
            monitor=monitor_spec,
            closure=dict(ownerClosed=True,sourceUnchanged=True,normalUndoComplete=True,publicationClosed=True),
            identity=dict(census=census_out,censusStderr=census_err,context=context_out,contextStderr=context_err,
                request=expected,executable=pin_spec(exe),library=pin_spec(lib)),queue=None)
        if target_context is finite.actor.SCALE_TARGET:
            request['targetContext']=target_context.document()
            for leg in (request['publisher'],request['actor'],request['source'],request['monitor'],request['identity'],*request['receivers'].values()):
                leg['targetContext']=target_context.document()
        # Parent channels are the physical capture budget. Derived projections
        # are separately pinned provenance, not additional captured traffic.
        parents=[('capture-'+n,p) for n,p in receivers['jointRaw']['pins'].items()]
        parents.extend(('context-'+n,p) for n,p in context['rawPins'].items())
        result['jointParentRaw']=joint_account(parents)
        finite.need(result['jointParentRaw'].get('complete') is True,'composition physical parent budget')
        if full:
            required=[source_spec['raw'],monitor_parent,p2_pin]+[source_spec['ledger'][k] for k in ('opening','closing','status','diagnostic','watchdog','signal','transport')]
            accounted=result['jointParentRaw']['pins']
            for pin in required:
                physical=pinned(pin,finite.MAX_BYTES)[1]
                finite.need(any(finite.typed_equal(physical,value) for value in accounted.values()),'composition selected raw absent from actual joint parent budget')
        request_body=(json.dumps(request,separators=(',',':'),allow_nan=False)+'\n').encode()
        finite.need(len(request_body)<=1<<20,'composition finite request cap')
        request_pin=derived(owner,'request.json',request_body,[],'existing finite assessor schema; current closed owner and actual retained raw projections')
        owner.guard()
        proof=finite.assess(request,lambda spec,cap:pinned(spec,cap)[0])
        result.update(proof,request=request_pin,provenance=row['finiteProvenance'],jointParentRaw=result['jointParentRaw'])
        finite.need(proof.get('complete') is True,'composition finite replay failed: '+str(proof.get('errors')))
        if full and proof.get('finiteRelationComplete') is True and proof.get('sampledIdentityReplayed') is True:
            if row.get('selectedSocketNativeProfile') is None:refuse_delivery(result,'current pinned selected native formatter report/bookends absent')
            else:
                try:
                    native=finite.native_profile(row['selectedSocketNativeProfile'])
                    current_selected_chain(owner)
                    result.update(nativeProfileReplayed=True,selectedNativeEvidence=native)
                    owner.evidence_pins=[*getattr(owner,'evidence_pins',[]),*native['evidencePins']]
                    owner._finite_selected_publication=_SelectedPublication(owner,result,native,list(owner.evidence_pins))
                except (ValueError,TypeError,KeyError,IndexError,OSError,finite.wire.CodecError) as error:
                    result['nativeProfileError']=type(error).__name__+': '+str(error)
                    refuse_delivery(result,'current native formatter replay refused: '+str(error))
        owner.guard();publication_attempted=True;owner.vm.save();owner.guard()
        for item in row['finiteProvenance'].values():pinned(item['output'],finite.MAX_BYTES)
        if full and type(getattr(owner,'_finite_selected_publication',None)) is _SelectedPublication:
            verify_selected_publication(owner,result)
            result.update(selectedDeliveryMetricQualified=True,deliveryDrop=0)
            result.setdefault('namedMetricEvidence',{})['deliveryDrop']=dict(
                scope='five selected netifd DATA events to three product receivers in the current closed finite interval',
                intendedEvents=5,intendedObligations=15,value=0,selectedDeliveryMetricQualified=True,
                fullMonitorPrefixReplayed=True,selectedSocketLedgerReplayed=True,nativeProfileReplayed=True,
                normalUndoComplete=True,publicationClosed=True,continuousAbsenceQualified=False,
                generalAllTrafficQualified=False,sourceComplete=False,exclusiveWriterQualified=False,
                request=request_pin,sourceInterval=source_ledger['exactSourceMonotonic'],reasons=[])
            owner.vm.save();verify_selected_publication(owner,result)
    except (Exception,KeyboardInterrupt) as error:
        result.update(complete=False,censored=True,finiteCandidateComplete=False,candidateDeliveryDrop=None)
        if 'finiteRelationComplete' in result:demote_selected(result,'composition closing failure: '+str(error))
        row['complete']=False
        result.setdefault('errors',[]).append(type(error).__name__+': '+str(error))
        if publication_attempted:
            current=owner.vm.out/'result.json';unclosed=owner.vm.out/'unclosed-result.json'
            if current.exists():
                try:
                    finite.need(not unclosed.exists(),'composition unclosed publication path already exists')
                    os.replace(current,unclosed)
                except (Exception,KeyboardInterrupt) as secondary:
                    result['publicationRetentionError']=str(secondary)
                    error.add_note('finite optimistic publication retention: '+str(secondary))
        try:owner.vm.save()
        except (Exception,KeyboardInterrupt) as secondary:
            result['publicationRecoveryError']=str(secondary)
            error.add_note('finite demoted publication: '+str(secondary))
        raise
    return result
