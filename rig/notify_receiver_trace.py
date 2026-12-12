"""Offline exact-source receiver variant and callback-to-fold parser; no installation."""
import hashlib
import json
import math
import os
import re
import stat
import time
from pathlib import Path

from sticky_trace import regular, apply_patch, manifest_path

LIMITS = dict(records=8192, bytes=8388608, recordBytes=65536, seconds=10)
PAIRED_LIMITS = dict(records=4096, bytes=4194304, recordBytes=65536, seconds=10)
ALL_RECEIVER_LIMITS = dict(records=2048, bytes=2097152, recordBytes=65536, seconds=10)
ALL_RECEIVER_TARGET = 'bm-upgrade-acceptance'
ALL_RECEIVER_ROOT = r'/tmp/bm-rig-transition-[0-9]{10,20}-receiver-witness/notify-receiver'


def capture_limits(value=None, *, all_receivers=False):
    if type(all_receivers) is not bool:raise ValueError('explicit all receiver boolean required')
    if all_receivers:
        if value is not None and not _exact(value,ALL_RECEIVER_LIMITS):raise ValueError('exact all receiver budget required')
        return dict(ALL_RECEIVER_LIMITS)
    chosen = LIMITS if value is None else value
    if not isinstance(chosen, dict) or not (_exact(chosen, LIMITS) or _exact(chosen, PAIRED_LIMITS)):
        raise ValueError('exact fixed receiver budget profile required')
    return dict(chosen)


PREFIX = 'packages/bm-agent/files/usr/share/ucode/'
HELPER = PREFIX + 'bm/notify_receiver_trace.uc'
HOOKS = {
    PREFIX+'bm/api/ubus.uc':'7bf657eff2773b912324c0b83b5f79a7ba73e901da5908ad821b1ddaee34b741',
    PREFIX+'bm/api/netifd.uc':'c1c0d19c01ebcea7ed82d81c48911e1675a9176b902fedbe794c2d59e1556bfb',
    'packages/bm-pppoe-pool/files/usr/share/ucode/bm/pppoe/ctl/live.uc':'d003c27ba58f6ec2cb7b60993181cfdbcd422a40864d804dc03d6a116ae1db2b',
    'packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/ctl/wans.uc':'3068b95d7bc04f2b96720df17344d6fe493186e26ff072fcbd5b05b3fe0486f4',
}
AGENT_HOOK = PREFIX+'bm/agent/ctl/iface_store.uc'
ALL_HOOKS = {**HOOKS, AGENT_HOOK:'441b9971d5ac2eef2b426477218004a9e5541b5e505b03c1475e3c1effc53602'}
ALL_ROLES = {'agent':'agentd','pppoe':'pppoed','wanbind':'wanbindd'}
IMPORT = "import * as receiverTrace from 'bm.notify_receiver_trace';\n"

def hook_sources(all_receivers=False):
    if type(all_receivers) is not bool:raise ValueError('explicit all receiver boolean required')
    return dict(ALL_HOOKS if all_receivers else HOOKS)

def sha(body): return hashlib.sha256(body).hexdigest()

def read_pin(path,limit=16*1024**2):
    path=Path(path).absolute();before=path.lstat();body=regular(path,limit);after=path.lstat()
    stamp=lambda s:[s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
    if stamp(before)!=stamp(after): raise ValueError('receiver input metadata drift')
    return body,dict(path=str(path),bytes=len(body),sha256=sha(body),identity=stamp(after))

def fragment(body, start, end):
    text=body.decode('utf-8') if isinstance(body,bytes) else body
    if text.count(start)!=1: raise ValueError('receiver unique function anchor')
    pos=text.index(start); stop=text.index(end,pos)+len(end)
    return text[pos:stop]

def changed_function(body, start, end, stage, replacements, tail=False):
    old=fragment(body,start,end)
    new=old.replace(start,start+'\n\tlet receiverTicket = receiverTrace.enter('+json.dumps(stage)+', '+('message' if stage in ('callback','normalize') else 'one' if stage=='ppp-observe' else 'event')+');',1)
    for before,after in replacements:
        if new.count(before)!=1: raise ValueError('receiver exact return/outcome anchor')
        new=new.replace(before,after,1)
    if tail:
        new=new[:-len(end)]+'\n\treceiverTrace.leave(receiverTicket);'+end
    return dict(old=old,new=new)

def transform(name,body, *, all_receivers=False):
    hooks=hook_sources(all_receivers)
    if name not in hooks or sha(body)!=hooks[name]: raise ValueError('receiver source is not exact supported original')
    steps=[]
    if name.endswith('/api/ubus.uc'):
        steps.append(changed_function(body,'\tlet notified = function(message) {','\n\t};','callback',[
            ('\t\t\treturn;','\t\t\t{ receiverTrace.leave(receiverTicket); return; }')],True))
        steps.append(dict(old='\tlet notified = function(message) {',new='\treceiverTrace.prepare();\n\tlet notified = function(message) {'))
    elif name.endswith('/api/netifd.uc'):
        steps.append(changed_function(body,'\tlet onNotify = function(message) {','\n\t};','normalize',[
            ("\t\tif (kind != 'interface.update' && kind != 'interface.down')\n\t\t\treturn;", "\t\tif (kind != 'interface.update' && kind != 'interface.down')\n\t\t\t{ receiverTrace.note(receiverTicket,'filtered',{kind:kind}); receiverTrace.leave(receiverTicket); return; }"),
            ("\t\t\treturn;", "\t\t\treceiverTrace.note(receiverTicket,'refused',{kind:kind}); receiverTrace.leave(receiverTicket); return;"),
            ('\t\tcounts.notifies++;',"\t\treceiverTrace.note(receiverTicket,'accepted',one);\n\t\tcounts.notifies++;")],True))
    elif name.endswith('/pppoe/ctl/live.uc'):
        steps.append(changed_function(body,'function foldOne(one, now) {','\n}','ppp-observe',[
            ('return false;','return receiverTrace.leave(receiverTicket, false);'),
            ('return sessionsModel.observe(st, {','return receiverTrace.leave(receiverTicket, sessionsModel.observe(st, {'),
            ('}, now);','}, now));')]))
        steps.append(changed_function(body,'export function fold(event) {','\n};','ppp-fold',[
            ('return false;','return receiverTrace.leave(receiverTicket, false);'),
            ('return foldOne(one, time());','return receiverTrace.leave(receiverTicket, foldOne(one, time()));')]))
    elif name==AGENT_HOOK:
        steps.append(changed_function(body,'export function fold(event) {','\n};','agent-fold',[
            ('return false;','return receiverTrace.leave(receiverTicket, false);'),
            ('return true;','return receiverTrace.leave(receiverTicket, true);')]))
    else:
        steps.append(changed_function(body,'export function fold(event) {','\n};','wanbind-fold',[
            ('return false;','return receiverTrace.leave(receiverTicket, false);'),
            ('return folded;','return receiverTrace.leave(receiverTicket, folded);')]))
    changed=IMPORT.encode()+apply_patch(body,steps)
    return changed,steps

def build(source, out, manifest_sha, *, receiver_root=None, paired=False, all_receivers=False, receiver_target=None):
    if type(paired) is not bool:raise ValueError('explicit paired receiver boolean required')
    hooks=hook_sources(all_receivers)
    if all_receivers:
        if paired or receiver_target not in (ALL_RECEIVER_TARGET,'bm-scale-s500') or not isinstance(receiver_root,str) or not re.fullmatch(ALL_RECEIVER_ROOT,receiver_root):raise ValueError('fixed all receiver target/root/profile required')
    elif receiver_target is not None:raise ValueError('target option requires all receivers')
    limits = capture_limits(PAIRED_LIMITS if paired else None,all_receivers=all_receivers)
    began=time.monotonic(); source=Path(source).absolute(); out=Path(out).absolute()
    if not all_receivers and receiver_root is not None and (not isinstance(receiver_root,str) or not re.fullmatch(r'/tmp/bm-rig-transition-[0-9]{10,20}/notify-receiver',receiver_root)):
        raise ValueError('canonical sealed receiver root required')
    if not re.fullmatch('[a-f0-9]{64}',manifest_sha): raise ValueError('manifest SHA64')
    repo=Path(__file__).absolute().parent.parent
    if source.name!='source' or out.exists() or source in out.parents or out in source.parents or out==repo or repo in out.parents:
        raise ValueError('new output outside source required')
    for parent in out.parents:
        st=parent.lstat()
        if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode) or getattr(st,'st_file_attributes',0)&0x400:
            raise ValueError('output link/reparse/non-directory parent')
    opening=[]
    manifest_file=source.parent/'source-hashes.json'; manifest_raw,record=read_pin(manifest_file,8*1024**2);opening.append(record)
    if sha(manifest_raw)!=manifest_sha: raise ValueError('base manifest pin')
    manifest=json.loads(manifest_raw); originals={}; variants={}; patches={}
    for name,expected in hooks.items():
        manifest_path(name); originals[name],record=read_pin(source/name);opening.append(record)
        if manifest.get(name)!=expected or sha(originals[name])!=expected: raise ValueError('base source/hash correspondence')
        variants[name],patches[name]=transform(name,originals[name],all_receivers=all_receivers)
    if HELPER in manifest or (source/HELPER).exists(): raise ValueError('diagnostic helper original collision')
    template_file=Path(__file__).with_name('notify-receiver-trace.uc.template')
    template,record=read_pin(template_file);opening.append(record);template_sha=sha(template)
    for tool in (Path(__file__),Path(__file__).with_name('build-notify-receiver-trace.py')):
        _,record=read_pin(tool);opening.append(record)
    variant_identity=dict(base=manifest_sha,template=template_sha,changes={k:sha(v) for k,v in variants.items()})
    if receiver_root is not None:variant_identity['receiverRoot']=receiver_root
    if paired:variant_identity['receiverLimits']=limits
    if all_receivers:variant_identity.update(allReceivers=True,receiverTarget=receiver_target,receiverRoles=ALL_ROLES,receiverLimits=limits)
    variant_sha=sha(json.dumps(variant_identity,sort_keys=True,separators=(',',':')).encode())
    helper=template.decode().replace('@BASE_SHA@',manifest_sha).replace('@VARIANT_SHA@',variant_sha).replace('@TEMPLATE_SHA@',template_sha).replace('@RECEIVER_ROOT@',json.dumps(receiver_root)).encode()
    if all_receivers:
        replacements={
            b"{pppoe:'pppoed.uc',wanbind:'wanbindd.uc'}":b"{agent:'agentd.uc',pppoe:'pppoed.uc',wanbind:'wanbindd.uc'}",
            b"!='bm-scale-s500'":("!='"+receiver_target+"'").encode(),
            b"if (!match(root,/^\\/tmp\\/bm-rig-transition-[0-9]+\\/notify-receiver$/))":b"if (!match(root,/^\\/tmp\\/bm-rig-transition-[0-9]{10,20}-receiver-witness\\/notify-receiver$/))",
            b'let arm=json(armRaw), who=arm.roles?.[role];':b'let arm=json(armRaw), who=arm.roles?.[role]; validateAllArm(arm.roles);',
            b'const LIMITS = { records: 8192, bytes: 8388608, recordBytes: 65536, seconds: 10 };':b'const LIMITS = { records: 2048, bytes: 2097152, recordBytes: 65536, seconds: 10 };',
        }
        for old,new in replacements.items():
            if helper.count(old)!=1:raise ValueError('all receiver exact helper anchor differs')
            helper=helper.replace(old,new,1)
    if paired:
        old=b'const LIMITS = { records: 8192, bytes: 8388608, recordBytes: 65536, seconds: 10 };'
        if helper.count(old)!=1:raise ValueError('receiver fixed helper budget anchor differs')
        helper=helper.replace(old,b'const LIMITS = { records: 4096, bytes: 4194304, recordBytes: 65536, seconds: 10 };',1)
    variants[HELPER]=helper
    restore=[]
    for name in hooks:
        installed='/'+name.split('/files/',1)[1]
        restore.append(dict(source=name,installed=installed,originalSha256=sha(originals[name]),diagnosticSha256=sha(variants[name]),action='restore exact original bytes and original metadata'))
    restore.append(dict(source=HELPER,installed='/usr/share/ucode/bm/notify_receiver_trace.uc',originalAbsent=True,diagnosticSha256=sha(helper),action='remove only exact owned helper'))
    result=dict(schema=1,complete=True,diagnostic=True,acceptance=False,liveReady=False,installed=False,
        baseManifestSha256=manifest_sha,variantSha256=variant_sha,templateSha256=template_sha,limits=limits,receiverRoot=receiver_root,
        outputs={k:dict(bytes=len(v),sha256=sha(v)) for k,v in variants.items()},restoreAllowlist=restore,
        lifecycle=dict(control='root-owned0700 /tmp/bm-rig-transition-<digits>/notify-receiver with root-owned0700 parent; exclusive control.json0600, schema1/runId32hex/bootId/baseSha256/variantSha256/templateSha256 before diagnostic receiver startup; exact declared constants, root/currentboot/argv guard',
            preparation=('sealed generated root constant in both actual receiver helpers; ' if receiver_root is not None else 'BM_NOTIFY_RECEIVER_ROOT in both actual receiver environments; ')+'subscribe.prepare produces current PID/start/role prepared metadata. No capture until arm.json.',
            arming='same-process leased owner validates two prepared metadata receipts/current source bytes then creates exact arm.json0600 with schema1/runId/bootId/variantSha256/seconds10 and roles.pppoe/wanbind PID integer/startTicks string. Source hashes must be checked by controller before arm, before WAN mutation, and at closing; internal producer declares sealed variant and guards control/inodes, not a cryptographic hash of installed modules.',
            cleanup='controller independent of sink; original WAN/host/source restoration in finally under same lease/watchdog and strict original500/1000 ACK/kernel/sticky/TCPUDP proof; this generator neither grants nor implements installation',
            exceptions='business never caught by hooks; outstanding enter without exit fails capture. Return expression evaluated once before safe leave, same result reference returned.',
            bounds='all actual callback occurrences, no cohort filter;8192 total records,8MiB,64KiB record,10s recording with bounded footer closing≤15s; overflow/sink/timer/identity failure terminal for capture only'),
        patch=patches,sourceUnchanged=False,fileOnlyElapsedSeconds=None)
    if paired:
        result['lifecycle']['bounds']='each receiver4096 records/4MiB; pair8192 total records/8MiB;64KiB record,10s recording and existing footer closing≤15s; overflow/sink/timer/identity failure terminal for capture only'
    if all_receivers:
        result.update(allReceivers=True,receiverTarget=receiver_target,receiverRoles=ALL_ROLES)
        result['lifecycle']['preparation']='Root installs hooks and restarts all three BM daemons before OrdinaryOwner.preflight fixes five daemon epochs; never restart during its window.'
        result['lifecycle']['arming']='Exact three prepared generations and arm.roles agent/pppoe/wanbind; current boot/PID/start/argv/source/control, same leased owner; 10s monotonic capture.'
        result['lifecycle']['cleanup']='Close capture sinks before owner cleanup; root restores original hooks and restarts only after OrdinaryOwner.close baseline proof; existing pinned source watchdog remains mandatory.'
        result['lifecycle']['bounds']='Each receiver2048 records/2MiB/64KiB/10s; three receiver component6144 records/6MiB. This does not establish joint source+receiver+observer+queue8192/8MiB budget; compositor must bound all raw and refuse overflow. No global grant.'
    def closing_fence():
        closing=[]
        for record in opening:
            _,current=read_pin(record['path']);closing.append(current)
            if current!=record: raise ValueError('closing source/tool body or metadata drift')
        if (source/HELPER).exists(): raise ValueError('closing helper-absence drift')
        return closing
    closing_fence()
    out.mkdir()
    result['inputPins']=opening
    try:
        for name,body in variants.items():
            target=out/'source'/name; target.parent.mkdir(parents=True,exist_ok=True)
            with target.open('xb') as f: f.write(body)
        result['inputPinsClosing']=closing_fence();result['sourceUnchanged']=True
        result['fileOnlyElapsedSeconds']=time.monotonic()-began
        with (out/'result.json').open('x',encoding='utf-8') as f: json.dump(result,f,indent=2);f.write('\n')
        # Include result publication itself in the source/tool closing bracket.
        closing_fence()
    except Exception as error:
        result.update(complete=False,sourceUnchanged=False,error=str(error),fileOnlyElapsedSeconds=time.monotonic()-began)
        try:
            if (out/'result.json').exists(): os.replace(out/'result.json',out/'unclosed-result.json')
            with (out/'result.json').open('x',encoding='utf-8') as f: json.dump(result,f,indent=2);f.write('\n')
        except Exception as publication_error:
            raise error from publication_error
        raise
    return result

def _json(raw):
    def pairs(items):
        out={}
        for key,value in items:
            if key in out: raise ValueError('receiver duplicate JSON key')
            out[key]=value
        return out
    value=json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda v:(_ for _ in ()).throw(ValueError('receiver nonfinite JSON')))
    nodes=0
    def walk(one,depth):
        nonlocal nodes
        nodes+=1
        if nodes>4096 or depth>8 or isinstance(one,float) and not math.isfinite(one): raise ValueError('receiver JSON structure/nonfinite cap')
        if isinstance(one,dict):
            for key,child in one.items():walk(key,depth+1);walk(child,depth+1)
        elif isinstance(one,list):
            for child in one:walk(child,depth+1)
    walk(value,0)
    return value

def _mono(value):
    if not isinstance(value,list) or len(value)!=2 or any(type(v)!=int for v in value) or value[0]<0 or not 0<=value[1]<10**9:
        raise ValueError('receiver monotonic pair')
    return value[0]*10**9+value[1]

def _exact(a,b):
    # Python container equality otherwise equates bool/int and int/float.
    return json.dumps(a,sort_keys=True,separators=(',',':'),allow_nan=False)==json.dumps(b,sort_keys=True,separators=(',',':'),allow_nan=False)

def analyze(raw, status_raw, run_id, pins, generation, *, limits=None, all_receivers=False):
    hooks=hook_sources(all_receivers)
    limits = capture_limits(limits,all_receivers=all_receivers)
    if not isinstance(run_id,str) or not re.fullmatch('[a-f0-9]{32}',run_id) or not isinstance(pins,dict) or set(pins)!={'base','variant','template'} or any(not isinstance(v,str) or not re.fullmatch('[a-f0-9]{64}',v) for v in pins.values()):
        raise ValueError('receiver expected source/run pins')
    roles=ALL_ROLES if all_receivers else {'pppoe':'pppoed','wanbind':'wanbindd'}
    if not isinstance(generation,dict) or set(generation)!={'bootId','pid','startTicks','role','argv'} or not isinstance(generation['bootId'],str) or not re.fullmatch('[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}',generation['bootId']) or type(generation['pid'])!=int or generation['pid']<1 or not isinstance(generation['startTicks'],str) or not re.fullmatch('[0-9]+',generation['startTicks']) or generation['role'] not in roles:
        raise ValueError('receiver expected generation')
    daemon=roles[generation['role']]+'.uc'
    if generation['argv']!=['/usr/bin/ucode','-R','-S','/usr/share/bm/'+daemon,'']:
        raise ValueError('receiver expected argv')
    if not isinstance(raw,bytes) or len(raw)>limits['bytes'] or not raw.endswith(b'\n') or not raw:
        raise ValueError('receiver raw cap/incomplete')
    if not isinstance(status_raw,bytes) or len(status_raw)>16384: raise ValueError('receiver status cap')
    lines=raw.splitlines()
    if len(lines)>limits['records'] or any(len(v)+1>limits['recordBytes'] for v in lines): raise ValueError('receiver line/count cap')
    rows=[_json(v.decode('utf-8')) for v in lines]; status=_json(status_raw.decode('utf-8'))
    if len(rows)<2 or any(not isinstance(v,dict) for v in rows): raise ValueError('receiver row schema')
    header,footer=rows[0],rows[-1]
    if not isinstance(status,dict) or set(header)!={'kind','schema','runId','pins','generation','clock','limits','mono','scope'} or set(footer)!={'kind','schema','runId','pins','generation','mono','attempted','stored','complete','outstanding','errors'} or set(status)!={'schema','diagnostic','acceptance','runId','pins','generation','clock','limits','state','complete','beganMono','endedMono','attempted','stored','bytes','errors','outstanding'}:
        raise ValueError('receiver closing fixed schema')
    for one in (header,footer,status):
        if type(one.get('schema'))!=int or one.get('schema')!=1 or one.get('runId')!=run_id or one.get('pins')!=pins or json.dumps(one.get('generation'),sort_keys=True)!=json.dumps(generation,sort_keys=True):
            raise ValueError('receiver run/source/generation')
    if header.get('kind')!='header' or footer.get('kind')!='footer' or header.get('clock')!='CLOCK_MONOTONIC' or not _exact(header.get('limits'),limits) or header['scope']!='all actual callbacks; callback-to-fold only' or status['diagnostic'] is not True or status['acceptance'] is not False:
        raise ValueError('receiver header/footer/limits')
    begin,end=_mono(header['mono']),_mono(footer['mono'])
    if not 10**10<=end-begin<=15*10**9 or _mono(status['beganMono'])!=begin or _mono(status['endedMono'])!=end:
        raise ValueError('receiver full window')
    if status.get('state')!='window-end' or status.get('complete') is not True or footer.get('complete') is not True or any(one.get('errors')!=[] or type(one.get('outstanding'))!=int or one['outstanding']!=0 for one in (footer,status)):
        raise ValueError('receiver terminal/cleanup error')
    stages=rows[1:-1]
    for one in (footer,status):
        if type(one.get('attempted'))!=int or type(one.get('stored'))!=int or one['attempted']!=len(stages) or one['stored']!=len(stages): raise ValueError('receiver census mismatch')
    if type(status.get('bytes'))!=int or status['bytes']!=len(raw) or not _exact(status.get('limits'),limits) or status.get('clock')!='CLOCK_MONOTONIC': raise ValueError('receiver closing bytes/limits')
    stack=[]; callbacks=0; last=begin; next_call=0; links=[]; accepted={}; origins={}; raw_callbacks={}
    kinds={'callback','normalize','ppp-fold','ppp-observe','wanbind-fold'}
    if all_receivers:kinds.add('agent-fold')
    for index,row in enumerate(stages,1):
        when=_mono(row.get('mono'))
        if row.get('kind')!='stage' or row.get('sequence')!=index or type(row.get('sequence'))!=int or not last<=when<begin+10**10:
            raise ValueError('receiver stage time/sequence')
        last=when; stage=row.get('stage'); phase=row.get('phase'); token=row.get('token'); call=row.get('call')
        if set(row)!={'kind','sequence','mono','stage','phase','token','call','parent','payload'} or stage not in kinds or type(token)!=int or token<1 or type(call)!=int or call<1 or row['parent'] is not None and type(row['parent'])!=int or not isinstance(row.get('payload'),dict): raise ValueError('receiver stage schema')
        if phase=='enter':
            next_call+=1
            if call!=next_call or row.get('parent')!=(stack[-1]['call'] if stack else None): raise ValueError('receiver stack/gap')
            if stage=='callback':
                callbacks+=1
                if stack or token!=callbacks: raise ValueError('receiver callback occurrence')
                origins[token]=when
                raw_callbacks[token]=row['payload']
            elif not stack or token!=callbacks: raise ValueError('receiver orphan fold')
            elif stage=='normalize' and (stack[-1]['stage']!='callback' or not _exact(row['payload'],raw_callbacks[token])): raise ValueError('receiver normalize parent/payload lineage')
            elif stage in ('ppp-fold','wanbind-fold','agent-fold'):
                if stack[-1]['stage']!='normalize' or accepted.get(stack[-1]['call'],{}).get('phase')!='accepted': raise ValueError('receiver fold without accepted normalization')
                expected_stage={'pppoe':'ppp-fold','wanbind':'wanbind-fold','agent':'agent-fold'}[generation['role']]
                source=raw_callbacks[token]; event=row['payload']
                if stage!=expected_stage or source.get('type') not in ('interface.update','interface.down') or not isinstance(source.get('data'),dict) or not isinstance(source.get('info'),dict) or not isinstance(source['info'].get('object'),dict) or type(source['info']['object'].get('id'))!=int or source['info']['object']['id']<1 or not _exact(event.get('iface'),accepted[stack[-1]['call']]['payload']) or event.get('event')!=('update' if source['type']=='interface.update' else 'down') or event['iface'].get('name')!=source['data'].get('interface'):
                    raise ValueError('receiver raw-normalized-fold lineage')
            elif stage=='ppp-observe' and (stack[-1]['stage']!='ppp-fold' or not _exact(row['payload'],stack[-1]['payload'].get('iface'))): raise ValueError('receiver observe parent/data')
            if len(stack)>=16: raise ValueError('receiver stack cap')
            stack.append(row)
        elif phase=='exit':
            if set(row['payload'])!={'value'}: raise ValueError('receiver exit value schema')
            if not stack or any(row.get(k)!=stack[-1].get(k) for k in ('stage','token','call','parent')): raise ValueError('receiver exit order')
            entered=stack.pop()
            if stage in ('ppp-fold','ppp-observe','wanbind-fold','agent-fold'):
                links.append(dict(token=token,stage=stage,callbackToEnterNs=entered['mono'][0]*10**9+entered['mono'][1]-origins[token],callbackToExitNs=when-origins[token],foldDurationNs=when-_mono(entered['mono'])))
        elif phase in ('accepted','filtered','refused'):
            if not stack or stage!='normalize' or any(row.get(k)!=stack[-1].get(k) for k in ('stage','token','call','parent')) or call in accepted: raise ValueError('receiver normalize outcome')
            accepted[call]=dict(phase=phase,payload=row['payload'])
        else: raise ValueError('receiver unknown phase')
    if stack: raise ValueError('receiver unclosed business call')
    return dict(schema=1,collectionComplete=True,acceptance=False,liveReady=False,measurementComplete=False,
        callbacks=callbacks,stageRecords=len(stages),linkedFoldExits=len(links),latencyScope='actual callback to actual fold only',
        links=links,metrics=dict(sourceToCallbackLatency=None,deliveryDrop=None,globalBacklog=None),generation=generation)


def analyze_all(captures, run_id, pins, generations):
    """Three closed captures only; source/broker/cohort joins remain external."""
    if not isinstance(captures,dict) or set(captures)!=set(ALL_ROLES) or not isinstance(generations,dict) or set(generations)!=set(ALL_ROLES):
        raise ValueError('exact three actual receiver captures/generations required')
    proofs={};begins=[];ends=[];pids=set();boots=set();raw_bytes=0;records=0
    for role in ALL_ROLES:
        row=captures[role];gen=generations[role]
        if not isinstance(row,dict) or set(row)!={'raw','status'} or not isinstance(gen,dict) or gen.get('role')!=role:
            raise ValueError('receiver role/capture correspondence required')
        proofs[role]=analyze(row['raw'],row['status'],run_id,pins,gen,all_receivers=True)
        if gen['pid'] in pids:raise ValueError('duplicate actual receiver PID')
        pids.add(gen['pid']);boots.add(gen['bootId'])
        status=_json(row['status'].decode('utf-8'));began=_mono(status['beganMono'])
        begins.append(began);ends.append(min(_mono(status['endedMono']),began+10**10))
        raw_bytes+=len(row['raw'])+len(row['status']);records+=len(row['raw'].splitlines())+len(row['status'].splitlines())
    if len(boots)!=1 or max(begins)>=min(ends):raise ValueError('three receiver boot/window intersection required')
    if raw_bytes>6*1024**2 or records>6144:raise ValueError('three receiver component raw budget exceeded')
    return dict(schema=1,collectionComplete=True,acceptance=False,liveReady=False,measurementComplete=False,
        clock='guest CLOCK_MONOTONIC',recordingStarted=[max(begins)//10**9,max(begins)%10**9],
        recordingFinished=[min(ends)//10**9,min(ends)%10**9],receivers=proofs,rawBytes=raw_bytes,rawRecords=records,
        metrics=dict(sourceToCallbackLatency=None,deliveryDrop=None,globalBacklog=None),
        scope='Three receiver component only; compositor must enforce joint source/observer/queue raw budget and cohort lineage')
