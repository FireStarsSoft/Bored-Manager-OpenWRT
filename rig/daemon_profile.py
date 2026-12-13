"""Bounded phase instrumentation for temporary ucode diagnostics, never shipped."""
import re
import math

from context_profile import HELPERS, instrument


def replace_one(source, old, new):
    if source.count(old) != 1: raise ValueError('missing or ambiguous daemon profile anchor: '+old)
    return source.replace(old, new)


def helper(remote, kind):
    if not re.fullmatch(r'/tmp/bm-rig-transition-[0-9]+', remote) or kind not in ['context','instance','adopt']:
        raise ValueError('owned profile path and known phase required')
    return HELPERS + r'''
import { open as rigOpen, stat as rigStat, writefile as rigWrite } from 'fs';
let rigStartAt=0, rigPreviousAt=0, rigStartCPU=null, rigPreviousCPU=null, rigSequence=0;
function rigStart() {
    rigRows=[];rigStartCPU=rigCPU();rigPreviousCPU=rigStartCPU;
    rigStartAt=rigClock();rigPreviousAt=rigStartAt;rigSequence++;
}
function rigMark(name) {
    let end=rigClock(), cpu=rigCPU();
    push(rigRows,{phase:name,ms:end-rigPreviousAt,userTicks:cpu.user-rigPreviousCPU.user,systemTicks:cpu.system-rigPreviousCPU.system});
    rigPreviousCPU=cpu;rigPreviousAt=rigClock();
}
function rigStore(kind,row) {
    let file=null;
    try {
        let path='REMOTE/'+kind+'.jsonl', size=rigStat(path);
        if(size && size.size>=2097152) {rigWrite('REMOTE/profile-full','full');return;}
        file=rigOpen(path,'a');
        if(file==null)die('profile log cannot open');
        let body=sprintf('%J\n',row);
        if(file.write(body)!=length(body))die('profile log incomplete');
        file.close();file=null;
    } catch(e) {
        if(file!=null)file.close();
        rigWrite('REMOTE/profile-error',''+e);
    }
}
function rigFinish(read) {
    let end=rigClock(), cpu=rigCPU();
    rigStore('KIND',{schema:1,kind:'KIND',sequence:rigSequence,at:time(),startMs:rigStartAt,
        totalMs:end-rigStartAt,userTicks:cpu.user-rigStartCPU.user,systemTicks:cpu.system-rigStartCPU.system,read,phases:rigRows});
}
function rigPass(start,values) {
    rigStore('pass',{schema:1,kind:'pass',at:time(),startMs:start,totalMs:values.totalMs,timings:{...values}});
}
'''.replace('REMOTE',remote).replace('KIND',kind)


def context(source, remote, *, attribution=False, run_id=None):
    if attribution:return attributed_context(source,remote,run_id)
    value=instrument(source).replace(HELPERS,helper(remote,'context'))
    value=replace_one(value,'export function context(snap) {','export function context(snap) {\n\trigStart();')
    old="\tif (facts.complete !== true)\n\t\treturn { ok: false, read: false, facts: facts, ctx: null, dests: null,\n\t\t\treason: whyNotRead(facts) };"
    value=replace_one(value,old,"\tif (facts.complete !== true) {\n\t\trigFinish(false);\n"+old.split('\n',1)[1]+"\n\t}")
    value=replace_one(value,"\treturn { ok: true, read: true, facts: facts, ctx: ctx, dests: cut.dests, reason: '' };",
        "\trigFinish(true);\n\treturn { ok: true, read: true, facts: facts, ctx: ctx, dests: cut.dests, reason: '' };")
    return replace_one(value,'state.timings.totalMs = millis() - started;',
        'state.timings.totalMs = millis() - started;\n\trigPass(started,state.timings);')


def instance(source, remote, *, attribution=False, run_id=None):
    if attribution:return attributed_instance(source,remote,run_id)
    if 'rigStart' in source:raise ValueError('already instrumented instance')
    value=replace_one(source,'function objectOr(value) {',helper(remote,'instance')+'\nfunction objectOr(value) {')
    value=replace_one(value,'export function run(st, ctx) {','export function run(st, ctx) {\n\trigStart();')
    marks={
        'let pool = model.pool(list, st.instance, st.reservedWans);':('preflight','pool'),
        'refreshDevices(st, current, now);':(None,'refreshDevices'),
        'let released = adoptCtl.expire(st, current, now);':('reservedMacs','expire'),
        'let mine = null;':('reservedReleases',None),
        'let taken = adoptCtl.adopt(st, present, pool, mine, now, adoptionProof);':('narrowLeases','adopt'),
        'adoptCtl.errorTimers(st, pool, now);':(None,'errorTimers'),
        'let moved = adoptCtl.remap(st, pool, now);':(None,'remap'),
        'fillQueue(st, mine, now);':(None,'fillQueue'),
        'let handed = drain(st, pool, now, facts);':(None,'drain'),
        'engine.persist(st, now, false);':(None,'persist'),
    }
    for anchor,(before,after) in marks.items():
        value=replace_one(value,anchor,("rigMark('"+before+"');\n\t" if before else '')+anchor+
            ("\n\trigMark('"+after+"');" if after else ''))
    value=replace_one(value,'return { ok: false, read: false, deferred: true, reason: identity.reason };',
        "rigFinish(false);\n\t\treturn { ok: false, read: false, deferred: true, reason: identity.reason };")
    return replace_one(value,'st.lastPassMs = millis() - started;','rigFinish(true);\n\tst.lastPassMs = millis() - started;')


def adoption(source, remote, *, attribution=False, run_id=None):
    if attribution:return attributed_adoption(source,remote,run_id)
    """Measure blocks, not each row: preserve the original rule decisions."""
    if 'rigStart' in source:raise ValueError('already instrumented adoption')
    value=replace_one(source,'export function expire(st, current, now) {',
        helper(remote,'adopt')+'\nexport function expire(st, current, now) {')
    value=replace_one(value,'export function adopt(st, present, pool, current, now, proof) {',
        'export function adopt(st, present, pool, current, now, proof) {\n\trigStart();')
    value=replace_one(value,'if (identity.read !== true)\n\t\treturn { read: false, deferred: true, reason: identity.reason, adopted: 0, removed: 0 };',
        "if (identity.read !== true) {\n\t\trigFinish(false);\n"
        "\t\treturn { read: false, deferred: true, reason: identity.reason, adopted: 0, removed: 0 };\n\t}")
    for anchor,phase in [
        ("let named = (type(current) == 'object') ? current : null;",'tableIndex'),
        ('let owned = rules.ownedClientRules(present, st.instance, st.lanCidr);','deviceIndex'),
        ('sort(owned, (a, b) => a.pref - b.pref);','scopeRules'),
        ('let strays = [];','sortRules'),
        ('let removed = 0;','assignRules'),
        ('engine.prefRebuild(st, occupied);','removeStrays'),
    ]:
        value=replace_one(value,anchor,"rigMark('"+phase+"');\n\t"+anchor)
    return replace_one(value,'return { adopted: adopted, removed: removed };',
        "rigMark('rebuildPriorities');\n\trigFinish(true);\n\treturn { adopted: adopted, removed: removed };")


def validate_rows(rows, kind, allow_unread=False):
    previous=0;missing=0
    for row in rows:
        if (row.get('schema')!=1 or row.get('kind')!=kind or row.get('sequence',0)<=previous
            or type(row.get('read')) is not bool or (not allow_unread and row['read'] is not True)
            or not isinstance(row.get('phases'),list) or (row.get('read') is True and not row['phases'])):
            raise ValueError('incomplete or unread daemon profile')
        if previous and row['sequence']>previous+1:missing+=row['sequence']-previous-1
        previous=row['sequence']
        for part in [row]+row['phases']:
            keys=['userTicks','systemTicks','totalMs' if part is row else 'ms']
            if any(type(part.get(k)) not in [int,float] or not math.isfinite(part[k]) or part[k]<0 for k in keys):
                raise ValueError('invalid daemon profile counter')
    if not rows:raise ValueError('empty daemon profile')
    if missing and not allow_unread:raise ValueError('missing daemon profile calls within measurement window')
    return dict(samples=len(rows),unread=sum(r['read'] is False for r in rows),unrecordedCalls=missing,maxMs=max(r['totalMs'] for r in rows))


LOG_LIMIT=2*1024*1024
KINDS=('pass','context','instance','adopt')
PHASES={
    'pass':['config','dump','classify','local','instances','direct','remainder'],
    'context':[part for name in ('refreshFacts','rules4','routes4','cutRules','defaultRouteDevices','lanStatements','classify',
        'reservedAddresses','leaseMap','tableBase','tablePools','tableWindowsAndSecondRead','reservedWans') for part in ('before-'+name,name)]+['remainder'],
    'instance':[part for name in ('pool','tableIdentity','safetyWrites','leaseReservationPreparation','refreshDevices','reservedMacs','expire','adopt','errorTimers','remap','fillQueue','drain','persist')
        for part in ('before-'+name,name)]+['remainder'],
    'adopt':['before-tableIdentity','tableIdentity','tableIndex','deviceIndex','scopeRules','sortRules','assignRules','removeStrays','rebuildPriorities','remainder']}


def attribution_helper(remote,run_id):
    if not re.fullmatch(r'/tmp/bm-rig-transition-[0-9]+',remote) or not re.fullmatch('[a-f0-9]{32}',run_id or ''):
        raise ValueError('owned attribution path and run ID required')
    return r'''
import { millis as rigClock } from 'bm.lib.clock';
import { readfile as rigRead, open as rigOpen, stat as rigStat, writefile as rigWrite } from 'fs';
let rigCalls={}, rigRecords={}, rigReserved={};
function rigCPU() {
    let text=rigRead('/proc/self/stat') || '';
    let row=match(trim(text), /^([0-9]+) \(.*\) (.+)$/);
    if(!row)die('profile process stat unread');
    let fields=split(row[2], /\s+/),boot=trim(rigRead('/proc/sys/kernel/random/boot_id') || '');
    if(length(fields)<20 || !match(fields[19], /^[1-9][0-9]*$/) || !length(boot))die('profile epoch unread');
    return {pid:int(row[1]),startTicks:fields[19],bootId:boot,user:int(fields[11]),system:int(fields[12])};
}
function rigStore(kind,row) {
    let file=null;
    try {
        let path='REMOTE/'+kind+'.jsonl',size=rigStat(path),body=sprintf('%J\n',row);
        let reserve=rigReserved[kind] || 0;
        if(row.stage=='enter')reserve+=65536;
        if(row.stage=='exit')reserve=max(0,reserve-65536);
        if(length(body)>65536 || (size ? size.size : 0)+length(body)+reserve>2097152) {
            rigWrite('REMOTE/profile-full','full');return;
        }
        file=rigOpen(path,'a');if(file==null)die('profile log cannot open');
        if(file.write(body)!=length(body))die('profile log incomplete');
        file.close();file=null;rigReserved[kind]=reserve;
    } catch(e) {
        if(file!=null)file.close();
        rigWrite('REMOTE/profile-error','profile writer failed');
    }
}
function rigEmit(span,stage,read,outcome) {
    let cpu=rigCPU(),end=rigClock();
    rigRecords[span.kind]=(rigRecords[span.kind] || 0)+1;
    rigStore(span.kind,{schema:2,runId:'RUNID',kind:span.kind,stage,
        sequence:rigRecords[span.kind],callSequence:span.callSequence,id:span.id,
        parentPassId:span.parentPassId,parentSpanId:span.parentSpanId,
        ordinal:span.ordinal,instanceId:span.instanceId,
        bootId:cpu.bootId,pid:cpu.pid,startTicks:cpu.startTicks,
        startedMs:span.startedMs,finishedMs:end,totalMs:end-span.startedMs,
        userTicks:cpu.user-span.cpu.user,systemTicks:cpu.system-span.cpu.system,
        cpuUserTicks:cpu.user,cpuSystemTicks:cpu.system,startedUserTicks:span.cpu.user,startedSystemTicks:span.cpu.system,
        read,outcome,children:[...span.children],phases:[...span.phases],timings:span.timings || null,
        timingsComplete:span.kind=='pass' && stage=='exit' && outcome=='ok'});
}
function rigBegin(kind,parent,instanceId,ordinal) {
    rigCalls[kind]=(rigCalls[kind] || 0)+1;
    let linked=type(parent)=='object',id=linked ? parent.id : (kind=='pass' ? 'pass-' : 'orphan-'+kind+'-')+rigCalls[kind];
    let cpu=rigCPU(),at=rigClock();
    if(linked && (parent.runId!='RUNID' || parent.bootId!=cpu.bootId || parent.pid!=cpu.pid || parent.startTicks!=cpu.startTicks))
        die('diagnostic token epoch mismatch');
    let span={kind,id,callSequence:rigCalls[kind],parentPassId:linked ? parent.passId : null,
        parentSpanId:linked ? parent.spanId : null,instanceId:linked ? parent.instanceId : instanceId,
        ordinal:linked ? parent.ordinal : ordinal,cpu,startedMs:at,previousMs:at,previousCPU:cpu,children:[],phases:[]};
    rigEmit(span,'enter',null,'pending');return span;
}
function rigChild(span,kind,instanceId,ordinal) {
    let id=span.id+'-'+kind+'-'+ordinal;push(span.children,id);
    return {id,passId:span.kind=='pass' ? span.id : span.parentPassId,spanId:span.id,instanceId,ordinal,
        runId:'RUNID',bootId:span.cpu.bootId,pid:span.cpu.pid,startTicks:span.cpu.startTicks};
}
function rigMark(span,name) {
    let end=rigClock(),cpu=rigCPU();
    push(span.phases,{phase:name,startedMs:span.previousMs,finishedMs:end,
        userTicks:cpu.user-span.previousCPU.user,systemTicks:cpu.system-span.previousCPU.system});
    span.previousMs=rigClock();span.previousCPU=cpu;
}
function rigMeasure(span,name,fn) {
    rigMark(span,'before-'+name);let value=fn();rigMark(span,name);return value;
}
function rigEnd(span,read,outcome,timings) {
    span.timings=timings;
    rigMark(span,'remainder');rigEmit(span,'exit',read,outcome);
}
'''.replace('REMOTE',remote).replace('RUNID',run_id)


def attributed_context(source,remote,run_id):
    value=instrument(source).replace(HELPERS,attribution_helper(remote,run_id))
    # Only generated measurement calls are rewritten; no product ctx is changed.
    value=value.replace("rigMeasure('","rigMeasure(rigSpan,'")
    value=replace_one(value,'export function context(snap) {',
        "export function context(snap, rigParent) {\n\tlet rigSpan=rigBegin('context',rigParent,'',0);")
    old="\tif (facts.complete !== true)\n\t\treturn { ok: false, read: false, facts: facts, ctx: null, dests: null,\n\t\t\treason: whyNotRead(facts) };"
    value=replace_one(value,old,"\tif (facts.complete !== true) {\n\t\trigEnd(rigSpan,false,'unread');\n"+old.split('\n',1)[1]+"\n\t}")
    value=replace_one(value,"\treturn { ok: true, read: true, facts: facts, ctx: ctx, dests: cut.dests, reason: '' };",
        "\trigEnd(rigSpan,true,'ok');\n\treturn { ok: true, read: true, facts: facts, ctx: ctx, dests: cut.dests, reason: '' };")
    value=replace_one(value,'function runPass() {','function runPass(rigParent) {')
    start=value.index('function runPass(');end=value.index('export function pass()',start)
    body=value[start:end]
    body=replace_one(body,'let read = context(snap);',"let read = context(snap,rigChild(rigParent,'context','',1));")
    body=replace_one(body,'\t\tfor (let st in each())\n\t\t\tpush(out, reconcile.run(st, ctx));',
        "\t\tlet rigInstanceOrdinal=0;\n\t\tfor (let st in each()) {\n\t\t\trigInstanceOrdinal++;\n\t\t\tpush(out, reconcile.run(st, ctx,rigChild(rigParent,'instance',st.instance.id,rigInstanceOrdinal)));\n\t\t}")
    for phase in ('config','dump','classify','local','instances','direct'):
        anchor='state.timings.'+phase+'Ms = millis() - mark;'
        body=replace_one(body,anchor,anchor+"\n\trigMark(rigParent,'"+phase+"');")
    value=value[:start]+body+value[end:]
    value=replace_one(value,'export function pass() {',"export function pass() {\n\tlet rigParent=rigBegin('pass',null,'',0);")
    value=replace_one(value,'out = runPass();','out = runPass(rigParent);')
    value=replace_one(value,"totals.record(state.passTotals, started, millis(), 'error');",
        "totals.record(state.passTotals, started, millis(), 'error');\n\t\trigEnd(rigParent,null,'error',{...state.timings});")
    return replace_one(value,'totals.record(state.passTotals, started, millis(), state.passOutcome);',
        "totals.record(state.passTotals, started, millis(), state.passOutcome);\n\trigEnd(rigParent,state.passOutcome!='unread',state.passOutcome,{...state.timings});")


def attributed_instance(source,remote,run_id):
    if 'rigBegin' in source:raise ValueError('already instrumented instance')
    value=replace_one(source,'function objectOr(value) {',attribution_helper(remote,run_id)+'\nfunction objectOr(value) {')
    value=replace_one(value,'export function run(st, ctx) {',
        "export function run(st, ctx, rigParent) {\n\tlet rigSpan=rigBegin('instance',rigParent,st.instance.id,0);")
    start=value.index('export function run(');end=value.index('export function lease(',start)
    body=value[start:end]
    body=replace_one(body,"if (present === null)\n\t\treturn { ok: false, reason: 'the router\\'s ip rules could not be read, so nothing was changed' };",
        "if (present === null) {\n\t\treturn { ok: false, reason: 'the router\\'s ip rules could not be read, so nothing was changed' };\n\t}")
    # These exact return anchors cover all eight ordinary return paths.
    before=body.count('\n\t\treturn {')
    if before!=7:raise ValueError('instance early-return inventory changed')
    # A product read:false is unread; an absent read property stays unknown.
    body=re.sub(r'(\n\t\t)(return \{[^\n]+;)',lambda m:m[1]+"rigEnd(rigSpan,"+
        ("false,'unread'" if 'read: false' in m[2] else "null,'early-return'")+");"+m[1]+m[2],body)
    body=replace_one(body,'\n\treturn {\n\t\tok: true,',"\n\trigEnd(rigSpan,true,'ok');\n\treturn {\n\t\tok: true,")
    for anchor,phase in [
        ('let pool = model.pool(list, st.instance, st.reservedWans);','pool'),
        ('let identity = adoptCtl.tableIdentity(st, present, pool, adoptionProof);','tableIdentity'),
        ('let safe = rules.unreachableDefault(st.instance, lanCidr, wans.lanDevice(list, st.instance.lan)) &&\n\t\trules.installCatchAll(st.instance, scope, present);','safetyWrites'),
        ('refreshDevices(st, current, now);','refreshDevices'),
        ('let released = adoptCtl.expire(st, current, now);','expire'),
        ('let taken = adoptCtl.adopt(st, present, pool, mine, now, adoptionProof);','adopt'),
        ('adoptCtl.errorTimers(st, pool, now);','errorTimers'),
        ('let moved = adoptCtl.remap(st, pool, now);','remap'),
        ('fillQueue(st, mine, now);','fillQueue'),
        ('let handed = drain(st, pool, now, facts);','drain'),
        ('engine.persist(st, now, false);','persist')]:
        body=replace_one(body,anchor,"rigMark(rigSpan,'before-"+phase+"');\n\t"+anchor+"\n\trigMark(rigSpan,'"+phase+"');")
    body=replace_one(body,'adoptCtl.adopt(st, present, pool, mine, now, adoptionProof)',
        "adoptCtl.adopt(st, present, pool, mine, now, adoptionProof,rigChild(rigSpan,'adopt',st.instance.id,1))")
    body=replace_one(body,"let current = (exists(ctx, 'leases')) ? ctx.leases : lanCtl.leaseMap();",
        "rigMark(rigSpan,'before-leaseReservationPreparation');\n\tlet current = (exists(ctx, 'leases')) ? ctx.leases : lanCtl.leaseMap();")
    body=replace_one(body,'st.reserved = objectOr(ctx.reserved);',
        "st.reserved = objectOr(ctx.reserved);\n\trigMark(rigSpan,'leaseReservationPreparation');")
    body=replace_one(body,'st.reservedMacs = {};',"rigMark(rigSpan,'before-reservedMacs');\n\tst.reservedMacs = {};")
    body=replace_one(body,"rigMark(rigSpan,'before-expire');","rigMark(rigSpan,'reservedMacs');\n\trigMark(rigSpan,'before-expire');")
    return value[:start]+body+value[end:]


def attributed_adoption(source,remote,run_id):
    if 'rigBegin' in source:raise ValueError('already instrumented adoption')
    value=replace_one(source,'export function expire(st, current, now) {',attribution_helper(remote,run_id)+'\nexport function expire(st, current, now) {')
    value=replace_one(value,'export function adopt(st, present, pool, current, now, proof) {',
        "export function adopt(st, present, pool, current, now, proof, rigParent) {\n\tlet rigSpan=rigBegin('adopt',rigParent,st.instance.id,0);")
    value=replace_one(value,'let identity = tableIdentity(st, present, pool, proof);',
        "rigMark(rigSpan,'before-tableIdentity');\n\tlet identity = tableIdentity(st, present, pool, proof);\n\trigMark(rigSpan,'tableIdentity');")
    old="if (identity.read !== true)\n\t\treturn { read: false, deferred: true, reason: identity.reason, adopted: 0, removed: 0 };"
    value=replace_one(value,old,"if (identity.read !== true) {\n\t\trigEnd(rigSpan,false,'unread');\n\t\treturn { read: false, deferred: true, reason: identity.reason, adopted: 0, removed: 0 };\n\t}")
    for anchor,phase in [
        ("let named = (type(current) == 'object') ? current : null;",'tableIndex'),
        ('let owned = rules.ownedClientRules(present, st.instance, st.lanCidr);','deviceIndex'),
        ('sort(owned, (a, b) => a.pref - b.pref);','scopeRules'),
        ('let strays = [];','sortRules'),('let removed = 0;','assignRules'),
        ('engine.prefRebuild(st, occupied);','removeStrays')]:
        value=replace_one(value,anchor,"rigMark(rigSpan,'"+phase+"');\n\t"+anchor)
    return replace_one(value,'return { adopted: adopted, removed: removed };',
        "rigMark(rigSpan,'rebuildPriorities');\n\trigEnd(rigSpan,identity.read,'ok');\n\treturn { adopted: adopted, removed: removed };")


def validate_attribution(logs,*,run_id,epoch,window,expected_instances=None):
    """Join only explicit complete local spans; times never manufacture parents."""
    import json
    if set(logs)!=set(KINDS) or not re.fullmatch('[a-f0-9]{32}',run_id or ''):
        raise ValueError('exact attribution logs/run required')
    if type(epoch) is not dict or set(epoch)!={'bootId','pid','startTicks'} or type(epoch['pid']) is not int or epoch['pid']<=0 or type(epoch['bootId']) is not str or not re.fullmatch('[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}',epoch['bootId']):
        raise ValueError('attribution owner epoch unread')
    if type(epoch['startTicks']) is not str or not re.fullmatch('[1-9][0-9]*',epoch['startTicks']):
        raise ValueError('attribution owner start unread')
    def number(value):return type(value) in (int,float) and math.isfinite(value) and value>=0
    if type(window) not in (list,tuple) or len(window)!=2 or not all(number(n) for n in window) or window[0]>=window[1]:raise ValueError('attribution window')
    if expected_instances is not None and (type(expected_instances) not in (list,tuple) or not expected_instances
        or any(type(v) is not str or not v for v in expected_instances) or len(set(expected_instances))!=len(expected_instances)):
        raise ValueError('attribution expected instances')
    def pairs(items):
        out={}
        for key,value in items:
            if key in out:raise ValueError('duplicate attribution JSON key')
            out[key]=value
        return out
    spans={};records=0;last_calls={};ledger=[]
    required={'schema','runId','kind','stage','sequence','callSequence','id','parentPassId','parentSpanId','ordinal','instanceId',
        'bootId','pid','startTicks','startedMs','finishedMs','totalMs','userTicks','systemTicks','read','outcome','children','phases','timings','timingsComplete',
        'cpuUserTicks','cpuSystemTicks','startedUserTicks','startedSystemTicks'}
    for kind in KINDS:
        raw=logs[kind]
        if type(raw) is not bytes or len(raw)>LOG_LIMIT or (raw and not raw.endswith(b'\n')):raise ValueError('attribution log bytes/cap')
        previous=0;last_at=0;call=0;last_cpu=(0,0);active=None
        for line in raw.splitlines():
            if not line or len(line)>65536:raise ValueError('attribution record cap')
            row=json.loads(line,object_pairs_hook=pairs,parse_constant=lambda v:(_ for _ in ()).throw(ValueError('nonfinite attribution')))
            if type(row) is not dict or set(row)!=required or type(row['schema']) is not int or row['schema']!=2 or row['runId']!=run_id or row['kind']!=kind:
                raise ValueError('attribution row schema/run/kind')
            if any(row[k]!=v or type(row[k]) is not type(v) for k,v in epoch.items()):raise ValueError('attribution process restart/epoch')
            if type(row['sequence']) is not int or row['sequence']!=previous+1:raise ValueError('attribution record gap/reset')
            previous=row['sequence'];records+=1
            if type(row['callSequence']) is not int or row['callSequence']<1:raise ValueError('attribution call sequence')
            if not all(number(row[n]) for n in ('startedMs','finishedMs','totalMs','userTicks','systemTicks')) or row['finishedMs']<row['startedMs'] or row['finishedMs']<last_at or abs(row['finishedMs']-row['startedMs']-row['totalMs'])>1e-6:
                raise ValueError('attribution clock/CPU')
            last_at=row['finishedMs']
            for absolute,started,delta,last in [('cpuUserTicks','startedUserTicks','userTicks',last_cpu[0]),
                ('cpuSystemTicks','startedSystemTicks','systemTicks',last_cpu[1])]:
                if (type(row[absolute]) is not int or type(row[started]) is not int or type(row[delta]) is not int
                    or min(row[absolute],row[started],row[delta])<0 or row[absolute]<last
                    or row[absolute]-row[started]!=row[delta]):raise ValueError('attribution absolute CPU reset/delta')
            last_cpu=(row['cpuUserTicks'],row['cpuSystemTicks'])
            if type(row['id']) is not str or not re.fullmatch('[a-z0-9-]{1,160}',row['id']) or type(row['ordinal']) is not int or not 0<=row['ordinal']<=1000:
                raise ValueError('attribution span ID/ordinal')
            if type(row['instanceId']) is not str or len(row['instanceId'].encode())>192:raise ValueError('attribution instance')
            if any(value is not None and (type(value) is not str or not re.fullmatch('[a-z0-9-]{1,160}',value)) for value in (row['parentPassId'],row['parentSpanId'])):raise ValueError('attribution parent ID')
            if type(row['children']) is not list or len(row['children'])>1000 or any(type(c) is not str for c in row['children']) or len(set(row['children']))!=len(row['children']):raise ValueError('attribution children')
            if type(row['phases']) is not list or len(row['phases'])>64:raise ValueError('attribution phases')
            timing_names={'configMs','dumpMs','classifyMs','localMs','instancesMs','directMs','totalMs'}
            if type(row['timingsComplete']) is not bool or row['timingsComplete']!=(kind=='pass' and row['stage']=='exit' and row['outcome']=='ok'):
                raise ValueError('attribution timing completeness')
            if row['timings'] is not None and (kind!='pass' or row['stage']!='exit'
                or type(row['timings']) is not dict or set(row['timings'])!=timing_names
                or not all(number(v) for v in row['timings'].values())):raise ValueError('attribution product timings')
            at=row['startedMs']
            for phase in row['phases']:
                if type(phase) is not dict or set(phase)!={'phase','startedMs','finishedMs','userTicks','systemTicks'} or type(phase['phase']) is not str or not re.fullmatch('[A-Za-z0-9-]{1,64}',phase['phase']):raise ValueError('attribution phase schema')
                if not all(number(phase[n]) for n in ('startedMs','finishedMs','userTicks','systemTicks')) or not at<=phase['startedMs']<=phase['finishedMs']<=row['finishedMs']:raise ValueError('attribution phase ordering')
                at=phase['finishedMs']
            if any(sum(p[name] for p in row['phases'])>row[name] for name in ('userTicks','systemTicks')):
                raise ValueError('attribution phase CPU exceeds span')
            if row['stage']=='enter':
                if active is not None or row['id'] in spans or row['callSequence']!=call+1 or row['read'] is not None or row['outcome']!='pending' or row['children'] or row['phases']:raise ValueError('attribution duplicate/interleaved entry')
                call=row['callSequence'];active=row['id'];spans[row['id']]={'enter':row}
            elif row['stage']=='exit':
                span=spans.get(row['id'])
                if active!=row['id'] or span is None or 'exit' in span or row['read'] is not None and type(row['read']) is not bool or row['outcome'] not in ('ok','unread','error','early-return'):raise ValueError('attribution terminal')
                for name in ('kind','callSequence','parentPassId','parentSpanId','ordinal','instanceId','startedMs','startedUserTicks','startedSystemTicks'):
                    if row[name]!=span['enter'][name]:raise ValueError('attribution terminal ownership drift')
                if row['userTicks']<span['enter']['userTicks'] or row['systemTicks']<span['enter']['systemTicks']:
                    raise ValueError('attribution CPU reset')
                if (row['outcome']=='ok' and row['read'] is not True or row['outcome']=='unread' and row['read'] is not False
                    or row['outcome']=='early-return' and row['read'] is not None):raise ValueError('attribution outcome/read contradiction')
                span['exit']=row;active=None
            else:raise ValueError('attribution stage')
        last_calls[kind]=call
    if not spans:raise ValueError('empty attribution capture')
    # Every recorded begin must close, including startup/orphan attempts.
    if any('exit' not in span for span in spans.values()):raise ValueError('pending attribution span')
    selected=[]
    for ident,span in spans.items():
        enter,end=span['enter'],span['exit'];parent=enter['parentSpanId']
        if parent is not None:
            if parent not in spans:raise ValueError('missing attribution parent')
            p=spans[parent]['exit']
            if ident not in p['children'] or not p['startedMs']<=enter['startedMs']<=end['finishedMs']<=p['finishedMs']:raise ValueError('attribution child outside parent')
            expected_pass=p['id'] if p['kind']=='pass' else p['parentPassId']
            if enter['parentPassId']!=expected_pass or (enter['kind']=='context' and p['kind']!='pass') or (enter['kind']=='instance' and p['kind']!='pass') or (enter['kind']=='adopt' and p['kind']!='instance') or enter['kind']=='pass':raise ValueError('attribution parent kind/pass')
            if enter['kind']=='adopt' and enter['instanceId']!=p['instanceId']:raise ValueError('attribution adoption instance')
            if ident!=parent+'-'+enter['kind']+'-'+str(enter['ordinal']):raise ValueError('attribution child token ID')
        elif enter['kind']=='pass':
            if enter['parentPassId'] is not None or enter['ordinal']!=0:raise ValueError('attribution root parent')
            if ident!='pass-'+str(enter['callSequence']):raise ValueError('attribution parent token ID')
        elif enter['parentPassId'] is not None:raise ValueError('attribution orphan parent')
        if set(end['children'])!={key for key,s in spans.items() if s['enter']['parentSpanId']==ident}:raise ValueError('attribution missing/extra children')
        if enter['kind']=='pass':
            if window[0]<=enter['startedMs'] and end['finishedMs']<=window[1]:selected.append(end)
            else:ledger.append(dict(id=ident,reason='startup-or-crossing'))
        elif parent is None:ledger.append(dict(id=ident,reason='orphan'))
        if end['outcome']!='ok':ledger.append(dict(id=ident,reason=end['outcome'],read=end['read']))
        if end['outcome']=='error':raise ValueError('error attribution span retained')
    ordered=sorted((s['exit'] for s in spans.values() if s['enter']['kind']=='pass'),key=lambda r:r['startedMs'])
    if any(a['finishedMs']>b['startedMs'] for a,b in zip(ordered,ordered[1:])):raise ValueError('interleaved attribution passes')
    if not selected:raise ValueError('no wholly enclosed parent pass')
    for parent in selected:
        if any(s['enter']['parentSpanId'] is None and s['enter']['kind']!='pass'
            and s['enter']['startedMs']<parent['finishedMs'] and s['exit']['finishedMs']>parent['startedMs'] for s in spans.values()):
            raise ValueError('orphan interleaves selected parent pass')
        children=[spans[c]['exit'] for c in parent['children']]
        contexts=[c for c in children if c['kind']=='context'];instances=[c for c in children if c['kind']=='instance']
        if len(contexts)!=1 or contexts[0]['ordinal']!=1 or contexts[0]['instanceId']!='':raise ValueError('attribution context cardinality')
        if [c['ordinal'] for c in instances]!=list(range(1,len(instances)+1)) or len({c['instanceId'] for c in instances})!=len(instances):raise ValueError('attribution instance order/identity')
        if expected_instances is not None and {c['instanceId'] for c in instances}!=set(expected_instances):raise ValueError('attribution current instances differ')
        if any(c['startedMs']<contexts[0]['finishedMs'] for c in instances) or any(a['finishedMs']>b['startedMs'] for a,b in zip(instances,instances[1:])):raise ValueError('interleaved instance attribution')
        descendants=[parent,*children,*[spans[c]['exit'] for instance in instances for c in instance['children']]]
        if any(r['read'] is not True or r['outcome']!='ok' for r in descendants):raise ValueError('unread/error attributed pass')
        if parent['timings'] is None:raise ValueError('attribution product timings missing')
        if any([p['phase'] for p in row['phases']]!=PHASES[row['kind']] for row in descendants):
            raise ValueError('attribution precise phase inventory')
        for instance in instances:
            if len(instance['children'])!=1 or spans[instance['children'][0]]['exit']['kind']!='adopt':raise ValueError('attribution adoption cardinality')
    return dict(schema=2,complete=True,diagnosticOnly=True,acceptance=False,performanceAccepted=False,enduranceAccepted=False,
        samples=len(selected),records=records,epoch=dict(epoch),runId=run_id,passes=selected,spans=[s['exit'] for s in spans.values()],
        retainedLedger=ledger,budgetMs=3000,overBudget=[r for r in selected if r['totalMs']>3000],
        maxMs=max(r['totalMs'] for r in selected),unrecordedCalls=0)



PPP_PHASES=('configCarrier','meter','watchdog','traceTail','finalize')


def ppp_attribution_helper(remote,run_id):
    # Reuse the exact bounded writer, terminal reservation and actual proc reader.
    prefix=attribution_helper(remote,run_id).split('function rigEmit(',1)[0]
    return prefix+r"""
let pppStack=[],pppCalls=0,pppRecords=0;
function pppSameEpoch(a,b) {
    if(a.bootId!=b.bootId || a.pid!=b.pid || a.startTicks!=b.startTicks)die('PPP profile epoch changed');
}
function pppEmit(span,stage,outcome) {
    let cpu=rigCPU(),end=rigClock();pppSameEpoch(span.cpu,cpu);
    rigStore('ppp',{schema:3,runId:'RUNID',kind:'ppp',stage,sequence:++pppRecords,
        callSequence:span.callSequence,id:span.id,parentId:span.parentId,
        bootId:cpu.bootId,pid:cpu.pid,startTicks:cpu.startTicks,
        startedMs:span.startedMs,finishedMs:end,totalMs:end-span.startedMs,
        startedUserTicks:span.cpu.user,startedSystemTicks:span.cpu.system,
        cpuUserTicks:cpu.user,cpuSystemTicks:cpu.system,
        userTicks:cpu.user-span.cpu.user,systemTicks:cpu.system-span.cpu.system,
        outcome,errorMessage:stage=='exit' && outcome=='error' ? span.errorMessage : null,
        read:stage=='enter' ? null : (outcome=='error' ? null : outcome=='ok'),
        phases:[...span.phases],timingsComplete:stage=='exit' && outcome!='error',
        passSnapshot:stage=='exit' ? {...state.pass} : null,
        passTotals:totals.snapshot(state.passTotals),ticks:state.ticks,lastPassMs:state.lastPassMs});
}
function pppBegin() {
    let cpu=rigCPU(),at=rigClock(),parent=length(pppStack) ? pppStack[length(pppStack)-1] : null;
    if(parent!=null)pppSameEpoch(parent.cpu,cpu);
    let callSequence=++pppCalls,span={callSequence,id:'ppp-'+callSequence,parentId:parent ? parent.id : null,
        cpu,startedMs:at,previousMs:at,previousCPU:cpu,phase:'configCarrier',phases:[]};
    push(pppStack,span);pppEmit(span,'enter','pending');return span;
}
function pppMark(span,next) {
    let cpu=rigCPU(),end=rigClock();pppSameEpoch(span.cpu,cpu);
    push(span.phases,{phase:span.phase,startedMs:span.previousMs,finishedMs:end,
        userTicks:cpu.user-span.previousCPU.user,systemTicks:cpu.system-span.previousCPU.system});
    span.phase=next;span.previousMs=end;span.previousCPU=cpu;
}
function pppEnd(span,outcome,errorMessage) {
    if(!length(pppStack) || pppStack[length(pppStack)-1]!==span)die('PPP profile nesting changed');
    span.errorMessage=errorMessage;pppMark(span,'closed');pppEmit(span,'exit',outcome);pop(pppStack);
}
""".replace('RUNID',run_id)


def ppp_pass(source,remote,run_id):
    """Only the generated diagnostic copy changes; product call order is retained."""
    if 'pppBegin' in source:raise ValueError('already instrumented PPP source')
    begin='function runPass() {\n';end='export function pass() {\n'
    if source.count(begin)!=1 or source.count(end)!=1 or source.index(begin)>=source.index(end):
        raise ValueError('PPP runPass/pass boundary changed')
    body=source.split(begin,1)[1].split(end,1)[0]
    calls=('\tif (configStale()) {\n',
        '\t\t\tst.carrierMac = pools.carrierMacOf(st.pool.carrier, null);\n',
        '\tmeter(now);\n','\twatchdog(now);\n','\t\ttraceSessions(st);\n')
    if any(body.count(call)!=1 for call in calls):raise ValueError('PPP business call missing/duplicate')
    positions=[body.index(call) for call in calls]
    if positions!=sorted(positions):raise ValueError('PPP business call order changed')
    value=replace_one(source,'function runPass() {',ppp_attribution_helper(remote,run_id)+'\nfunction runPass(pppSpan) {')
    for anchor,next_phase in [
        ('state.pass.configMs = millis() - mark;','meter'),
        ('state.pass.counterMs = millis() - mark;','watchdog'),
        ('state.pass.watchdogMs = millis() - mark;','traceTail'),
        ('state.ticks = state.ticks + 1;','finalize')]:
        value=replace_one(value,anchor,anchor+"\n\tpppMark(pppSpan,'"+next_phase+"');")
    value=replace_one(value,'export function pass() {',"export function pass() {\n\tlet pppSpan=pppBegin();")
    value=replace_one(value,'\t\trunPass();','\t\trunPass(pppSpan);')
    value=replace_one(value,"totals.record(state.passTotals, started, millis(), 'error');",
        "totals.record(state.passTotals, started, millis(), 'error');\n\t\tpppEnd(pppSpan,'error',e.message);")
    anchor="totals.record(state.passTotals, started, millis(),\n\t\tstate.complete && configurationRead() ? 'ok' : 'unread');"
    # Reuse the outcome already recorded, rather than call configurationRead twice.
    value=replace_one(value,anchor,
        "let pppEnded=millis();\n\tlet pppOutcome=state.complete && configurationRead() ? 'ok' : 'unread';\n\t"
        "totals.record(state.passTotals, started, pppEnded, pppOutcome);\n\tpppEnd(pppSpan,pppOutcome);")
    return value


def validate_ppp_attribution(raw,*,run_id,epoch,window):
    """Strict complete ledger, including failed calls; no performance acceptance."""
    import json
    if (type(raw) is not bytes or not raw.endswith(b'\n') or len(raw)>LOG_LIMIT or not re.fullmatch('[a-f0-9]{32}',run_id or '')
            or not isinstance(epoch,dict) or set(epoch)!={'bootId','pid','startTicks'}
            or not isinstance(epoch['bootId'],str) or not re.fullmatch('[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}',epoch['bootId'])
            or type(epoch['pid']) is not int or epoch['pid']<=0
            or not re.fullmatch('[1-9][0-9]*',epoch['startTicks'] or '')
            or not isinstance(window,(tuple,list)) or len(window)!=2
            or any(type(v) not in (int,float) or not math.isfinite(v) or v<=0 for v in window)
            or window[1]<=window[0]):raise ValueError('PPP profile input/epoch/window unread')
    def unique(pairs):
        out={}
        for key,value in pairs:
            if key in out:raise ValueError('duplicate PPP profile key')
            out[key]=value
        return out
    def finite(value):raise ValueError('nonfinite PPP profile JSON')
    def number(v):return type(v) in (int,float) and math.isfinite(v) and v>=0
    fields={'schema','runId','kind','stage','sequence','callSequence','id','parentId','bootId','pid','startTicks',
        'startedMs','finishedMs','totalMs','startedUserTicks','startedSystemTicks','cpuUserTicks','cpuSystemTicks',
        'userTicks','systemTicks','outcome','errorMessage','read','phases','timingsComplete','passSnapshot','passTotals','ticks','lastPassMs'}
    timing_keys={'configMs','dumpMs','counterMs','watchdogMs','totalMs','dumpEntries','configReads'}
    total_keys={'generation','attempts','completed','unread','errors','clockErrors','samples','totalMs','maxMs',
        'overBudget','histogram','schema','clock','budgetMs','read'}
    stack=[];calls={};closed=[];sequence=0;call_sequence=0;last_time=0;last_cpu=(0,0);last_totals=None;last_ticks=0
    for line in raw.splitlines():
        if not line or len(line)+1>65536:raise ValueError('PPP profile record cap/empty row')
        row=json.loads(line,object_pairs_hook=unique,parse_constant=finite)
        if not isinstance(row,dict) or set(row)!=fields:raise ValueError('PPP profile schema fields')
        if (row['schema']!=3 or row['runId']!=run_id or row['kind']!='ppp'
                or any(row[k]!=epoch[k] for k in epoch)
                or type(row['sequence']) is not int or row['sequence']!=sequence+1
                or type(row['callSequence']) is not int or row['callSequence']<=0):raise ValueError('PPP profile epoch/sequence')
        sequence+=1
        numeric=('startedMs','finishedMs','totalMs','startedUserTicks','startedSystemTicks','cpuUserTicks',
            'cpuSystemTicks','userTicks','systemTicks','ticks','lastPassMs')
        if (any(not number(row[k]) for k in numeric) or row['finishedMs']<row['startedMs']
                or row['totalMs']!=row['finishedMs']-row['startedMs'] or row['finishedMs']<last_time
                or any(type(row[k]) is not int for k in numeric if k not in ('startedMs','finishedMs','totalMs','lastPassMs'))
                or row['userTicks']!=row['cpuUserTicks']-row['startedUserTicks']
                or row['systemTicks']!=row['cpuSystemTicks']-row['startedSystemTicks']
                or row['cpuUserTicks']<last_cpu[0] or row['cpuSystemTicks']<last_cpu[1]):raise ValueError('PPP profile clock/ticks')
        last_time=row['finishedMs'];last_cpu=(row['cpuUserTicks'],row['cpuSystemTicks'])
        totals=row['passTotals']
        if (not isinstance(totals,dict) or set(totals)!=total_keys or totals['schema']!=1 or totals['clock']!='monotonic'
                or totals['budgetMs']!=3000 or type(totals['read']) is not bool
                or any(type(totals[k]) is not int or totals[k]<0 for k in total_keys-{'maxMs','histogram','schema','clock','budgetMs','read'})
                or totals['maxMs'] is not None and not number(totals['maxMs'])
                or not isinstance(totals['histogram'],dict) or len(totals['histogram'])>3002
                or any(not re.fullmatch('0|[1-9][0-9]*',k) or int(k)>3001 or type(v) is not int or v<1 for k,v in totals['histogram'].items())
                or sum(totals['histogram'].values())!=totals['samples']
                or totals['attempts']!=totals['completed']+totals['unread']+totals['errors']
                or totals['samples']+totals['clockErrors']!=totals['attempts'] or totals['clockErrors']!=0
                or totals['read'] is not (totals['samples']>0 and totals['clockErrors']==0)
                or totals['overBudget']!=totals['histogram'].get('3001',0)):
            raise ValueError('PPP pass total snapshot unread')
        if last_totals is not None:
            if (totals['generation']!=last_totals['generation']
                    or any(totals[k]<last_totals[k] for k in ('attempts','completed','unread','errors','samples','totalMs','overBudget'))
                    or any(totals['histogram'].get(k,0)<v for k,v in last_totals['histogram'].items())
                    or row['ticks']<last_ticks):raise ValueError('PPP global counter generation/drift')
            if row['stage']=='enter':
                if totals!=last_totals:raise ValueError('PPP entry counter changed without recorded exit')
            elif row['stage']=='exit':
                outcome_counter={'ok':'completed','unread':'unread','error':'errors'}.get(row['outcome'])
                if (outcome_counter is None
                        or any(totals[k]-last_totals[k]!=(1 if k in ('attempts','samples',outcome_counter) else 0)
                            for k in ('attempts','samples','completed','unread','errors','clockErrors'))
                        or sum(totals['histogram'].get(k,0)-last_totals['histogram'].get(k,0)
                            for k in totals['histogram'].keys()|last_totals['histogram'].keys())!=1):
                    raise ValueError('PPP exit must record exactly one pass outcome/sample')
                elapsed=totals['totalMs']-last_totals['totalMs']
                bucket=str(min(elapsed,3001));histogram=dict(last_totals['histogram'])
                histogram[bucket]=histogram.get(bucket,0)+1
                maximum=max(last_totals['maxMs'] if last_totals['maxMs'] is not None else 0,elapsed)
                if (totals['histogram']!=histogram or totals['maxMs']!=maximum
                        or totals['overBudget']-last_totals['overBudget']!=int(elapsed>3000)):
                    raise ValueError('PPP exit duration/bucket/maximum/over-budget coupling')
        last_totals=totals;last_ticks=row['ticks']
        if row['stage']=='enter':
            call_sequence+=1
            if (type(row['callSequence']) is not int or row['callSequence']!=call_sequence or row['id']!='ppp-'+str(call_sequence)
                    or row['id'] in calls or row['parentId']!=(stack[-1]['id'] if stack else None)
                    or row['outcome']!='pending' or row['errorMessage'] is not None or row['read'] is not None or row['phases']!=[]
                    or row['passSnapshot'] is not None or row['timingsComplete'] is not False):raise ValueError('PPP entry/nesting')
            calls[row['id']]=row;stack.append(row)
        elif row['stage']=='exit':
            if not stack or stack[-1]['id']!=row['id']:raise ValueError('PPP terminal/nesting')
            entry=stack.pop()
            if (any(row[k]!=entry[k] for k in ('callSequence','parentId','startedMs','startedUserTicks','startedSystemTicks'))
                    or row['outcome'] not in ('ok','unread','error')
                    or (not isinstance(row['errorMessage'],str) or not row['errorMessage']) and row['outcome']=='error'
                    or row['errorMessage'] is not None and row['outcome']!='error'
                    or row['read'] is not (None if row['outcome']=='error' else row['outcome']=='ok')
                    or row['timingsComplete'] is not (row['outcome']!='error')):raise ValueError('PPP terminal identity/outcome')
            phases=row['phases']
            if not isinstance(phases,list) or not 1<=len(phases)<=len(PPP_PHASES):raise ValueError('PPP phase inventory')
            if [p.get('phase') for p in phases]!=list(PPP_PHASES[:len(phases)]):raise ValueError('PPP phase order')
            if row['outcome']!='error' and len(phases)!=len(PPP_PHASES):raise ValueError('PPP successful phase missing')
            previous=row['startedMs'];cpu=[0,0]
            for phase in phases:
                if (set(phase)!={'phase','startedMs','finishedMs','userTicks','systemTicks'}
                        or any(not number(phase[k]) for k in ('startedMs','finishedMs','userTicks','systemTicks'))
                        or phase['startedMs']!=previous or phase['finishedMs']<previous
                        or phase['finishedMs']>row['finishedMs']
                        or type(phase['userTicks']) is not int or type(phase['systemTicks']) is not int):raise ValueError('PPP phase clock/ticks')
                previous=phase['finishedMs'];cpu[0]+=phase['userTicks'];cpu[1]+=phase['systemTicks']
            if cpu[0]>row['userTicks'] or cpu[1]>row['systemTicks']:raise ValueError('PPP phase CPU exceeds call')
            snap=row['passSnapshot']
            if not isinstance(snap,dict) or set(snap)!=timing_keys or any(not number(v) for v in snap.values()):raise ValueError('PPP pass snapshot unread')
            before=entry['passTotals']
            outcome_counter={'ok':'completed','unread':'unread','error':'errors'}[row['outcome']]
            if (totals['generation']!=before['generation'] or totals['attempts']<=before['attempts']
                    or totals[outcome_counter]<=before[outcome_counter]
                    or any(totals[k]<before[k] for k in ('completed','unread','errors','clockErrors','samples','totalMs','overBudget'))
                    or any(totals['histogram'].get(k,0)<v for k,v in before['histogram'].items())
                    or row['ticks']<entry['ticks']):raise ValueError('PPP counter generation/drift')
            closed.append(row)
        else:raise ValueError('PPP stage unknown')
    if not closed or stack:raise ValueError('PPP incomplete/empty calls')
    selected=[r for r in closed if r['startedMs']>=window[0] and r['finishedMs']<=window[1]]
    if not selected:raise ValueError('no closed PPP call inside diagnostic window')
    return dict(schema=3,complete=True,diagnosticOnly=True,acceptance=False,performanceAccepted=False,enduranceAccepted=False,
        epoch=dict(epoch),runId=run_id,unrecordedCalls=0,
        cpuUnit='kernel ticks; CLK_TCK not inferred',nestedDurationsInclusive=True,allRows=sequence,
        allClosedCalls=len(closed),samples=len(selected),startupAndCrossingCalls=len(closed)-len(selected),
        failedCalls=[r for r in closed if r['outcome']=='error'],unreadCalls=[r for r in closed if r['outcome']=='unread'],
        budgetMs=3000,maxMs=max(r['totalMs'] for r in selected),overBudget=[r for r in closed if r['totalMs']>3000],
        productOverBudget=[r for r in closed if r['timingsComplete'] and r['passSnapshot']['totalMs']>3000],calls=closed)
