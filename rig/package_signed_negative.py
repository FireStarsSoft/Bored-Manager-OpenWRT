"""Fixed signed-feed refusals subordinate to the existing idle package owner.

The existing idle owner holds the lease, stages the fixed input KIT and arms
its original watchdog. Each invocation selects one fixed part. The staging
adapter owns only its nonce fault, returned snapshot and qualified guard move;
the enclosing owner performs normal cleanup. No successful apply is accepted.
"""
import copy
import json
import pathlib
import re

import package_signed_check as signed


CASES = (
    ('same-version', 'update_apply', 'already at 3.0.0'),
    ('missing-signature', 'update_check', 'bm-packages.json.sig'),
    ('untrusted-key', 'update_check', 'not signed by a key this router trusts'),
    ('manifest-tamper', 'update_check', 'not signed by a key this router trusts'),
    ('artifact-hash', 'update_apply', 'does not match the hash in the signed manifest'),
    ('missing-artifact', 'update_apply', 'bm-agent-3.0.1-r1.apk'),
    ('schema', 'update_apply', 'take the data backwards'),
    ('min-agent', 'update_apply', 'needs agent 99.0.0'),
    ('architecture', 'update_apply', 'lists no packages for this router architecture'),
)
PARTS = {'first5': tuple(row[0] for row in CASES[:5]),
    'last4-staging': tuple(row[0] for row in CASES[5:]) + ('staging-refusal',),
    'remaining-first2': tuple(row[0] for row in CASES[3:5]),
    'remaining-validation4': tuple(row[0] for row in CASES[5:]),
    'staging-only': ('staging-refusal',),
    'architecture-only': ('architecture',)}
STAGING_PARTS = frozenset(name for name, cases in PARTS.items() if 'staging-refusal' in cases)
HOST_CPU_SECONDS = 75
NORMAL_UNDO_CPU_RESERVE = 15
CASE_CPU_ALLOWANCE = 10


def cpu_checkpoint(session, label, allowance=CASE_CPU_ALLOWANCE):
    """Admit bounded work only at a known ledger boundary, never mid-write.

    This is a cooperative reserve, not a claim about the sender of an earlier
    SIGKILL or a replacement for the unchanged enclosing OS hard CPU limit.
    """
    import resource
    usage = resource.getrusage(resource.RUSAGE_SELF)
    used = usage.ru_utime + usage.ru_stime
    soft, hard = resource.getrlimit(resource.RLIMIT_CPU)
    limit = min(HOST_CPU_SECONDS, hard) if hard != resource.RLIM_INFINITY else HOST_CPU_SECONDS
    require(type(allowance) is int and 0 <= allowance <= 30 and 0 <= used < float('inf'),
        'finite CPU reserve accounting')
    ledger = getattr(session, 'check_inputs', None)
    require(ledger is None or not ledger.pending_child and not ledger.uncertain,
        'CPU admission only at known child/CAS boundary')
    row = dict(label=label, usedSeconds=used, hardSeconds=limit, inheritedHardSeconds=hard,
        workAllowanceSeconds=allowance, normalUndoReserveSeconds=NORMAL_UNDO_CPU_RESERVE,
        admitted=used + allowance + NORMAL_UNDO_CPU_RESERVE < limit)
    session.row.setdefault('signedCpuAdmission', []).append(row)
    session.vm.save()
    require(row['admitted'], 'controller CPU reserve insufficient; stop before next work and use normal undo')


def consumed_catalog_pins(inputs):
    """Keep each selected physical path; equal hashes never alias identities."""
    # setup initially serves the positive manifest before a case replaces it.
    selected = ['positive'] + list(PARTS[inputs['request']['part']])
    if 'staging-refusal' in selected:
        selected.remove('staging-refusal')
    return list(inputs['controlPins']) + [pin for name in selected for pin in inputs['casePins'][name]]
PORTABLE = frozenset(('bm-agent', 'bm-pppoe-pool', 'bm-ui', 'bm-wanbind', 'luci-app-bm'))
TRUSTED_KEY_ID = 'bb111a5dd1c30bd3'
UNTRUSTED_KEY_ID = 'a3d225fb16f8a9bb'
STAGING_CONTRACT = dict(api=1, entry='run_staging(session,idle,inputs,ledger,mirror)',
    arguments=dict(guard='arm', timeout=300), reasonMarker='staged',
    maxPostAddGuards=3, maxSnapshotBytes=2 << 20,
    required=('negative', 'guardActuallyArmedAndConfirmed', 'installedPayloadUnchanged',
        'ownedFaultRemoved', 'ownedSnapshotRemoved', 'protectedGuardReturned'),
    available=True)


def require(ok, why):
    if not ok:
        raise ValueError('signed negatives: ' + why)


def validate_options(args, idle):
    require(bool(args.signed_negative_inputs) and bool(args.signed_negative_inputs_sha256) and
        args.signed_negative_part in PARTS, 'paired input/hash and fixed part')
    require(args.idle_upgrade and not any((args.signature_check_inputs,
        args.signature_check_inputs_sha256, args.inventory_only, args.ui_phase,
        args.genuine241_manifest, args.genuine241_source_manifest, args.genuine241_functional,
        args.genuine241_startup, args.genuine241_startup_sha256, args.legacy_luci_apk,
        args.legacy_luci_sha256, args.ui_password_file)) and args.ui_http_port == 18081 and
        args.before_build_sha256 == args.after_build_sha256 and
        args.before_revision == args.after_revision == 17,
        'exclusive current17 negative-only idle workflow')
    return idle.validate_options(args)


def descriptor(value, cap):
    require(type(value) is dict and set(value) == {'path', 'bytes', 'sha256'} and
        type(value['path']) is str and pathlib.Path(value['path']).is_absolute() and
        type(value['bytes']) is int and 0 < value['bytes'] <= cap and
        type(value['sha256']) is str and re.fullmatch('[a-f0-9]{64}', value['sha256']),
        'fixed physical input descriptor')
    return value


def read_input(idle, value, cap):
    descriptor(value, cap)
    body, pin = idle.read_file(value['path'], cap)
    require(len(body) == value['bytes'] and signed.digest(body) == value['sha256'],
        'sealed input body')
    return body, pin


def manifest_facts(body):
    value = signed.decode(body)
    require(type(value) is dict and value.get('manifestSchema') == 2 and
        value.get('apiVersion') == 4 and type(value.get('packages')) is list and
        len(value['packages']) == 5 and all(type(row) is dict for row in value['packages']) and
        {row.get('name') for row in value['packages']} == PORTABLE,
        'fixed schema2 portable-five manifest')
    for row in value['packages']:
        require(row.get('version') == '3.0.1' and
            row.get('file') == row['name'] + '-3.0.1-r1.apk' and
            type(row.get('size')) is int and 0 < row['size'] <= 32 << 20 and
            type(row.get('sha256')) is str and re.fullmatch('[a-f0-9]{64}', row['sha256']) and
            type(row.get('configSchema')) is int and type(row.get('arch')) is str,
            'fixed newer test artifact row')
    return value


def validate_cases(cases):
    """Validate intended fault placement; cryptographic truth remains native."""
    require(type(cases) is dict and set(cases) == {'positive'} | {r[0] for r in CASES},
        'exact newer staging source and nine fixed faults')
    positive = cases['positive']
    original = manifest_facts(positive['bm-packages.json'])
    require(original.get('release') == '3.0.1' and original.get('minAgentVersion') == '3.0.0' and
        all(row['configSchema'] == 3 and row['arch'] == 'all' for row in original['packages']),
        'newer301 reaches intended staging branch on installed300/schema3')
    expected = {'owner-probe', 'bm-packages.json', 'bm-packages.json.sig'} | {
        row['file'] for row in original['packages']}
    for name, files in cases.items():
        absent = {'bm-packages.json.sig'} if name == 'missing-signature' else {
            'bm-agent-3.0.1-r1.apk'} if name == 'missing-artifact' else set()
        require(set(files) == expected - absent and all(type(b) is bytes for b in files.values()),
            'exact fault file membership ' + name)
        if 'bm-packages.json.sig' in files:
            signed.public_packet(files['bm-packages.json.sig'], 74,
                UNTRUSTED_KEY_ID if name == 'untrusted-key' else TRUSTED_KEY_ID)
        value = manifest_facts(files['bm-packages.json'])
        wanted = copy.deepcopy(original)
        if name == 'same-version':
            wanted['release'] = '3.0.0'
        elif name == 'schema':
            for row in wanted['packages']:
                row['configSchema'] = 2
        elif name == 'min-agent':
            wanted['minAgentVersion'] = '99.0.0'
        elif name == 'architecture':
            for row in wanted['packages']:
                row['arch'] = 'd293_incompatible_arch'
        elif name == 'artifact-hash':
            changed = [row for row in value['packages'] if row['sha256'] != next(
                old['sha256'] for old in original['packages'] if old['name'] == row['name'])]
            require(len(changed) == 1 and changed[0]['name'] == 'bm-agent',
                'one intended agent artifact hash fault')
            for row in wanted['packages']:
                if row['name'] == 'bm-agent':
                    row['sha256'] = changed[0]['sha256']
        require(value == wanted, 'only intended manifest fault ' + name)
        if name == 'manifest-tamper':
            require(files['bm-packages.json'] != positive['bm-packages.json'] and
                files['bm-packages.json.sig'] == positive['bm-packages.json.sig'],
                'tampered physical manifest retains original signature')
        if name == 'untrusted-key':
            require(files['bm-packages.json.sig'] != positive['bm-packages.json.sig'],
                'untrusted signing fixture differs')
        for filename in expected - absent - {'bm-packages.json', 'bm-packages.json.sig'}:
            require(files[filename] == positive[filename], 'unchanged fault payload ' + name)
    for row in original['packages']:
        require(len(positive[row['file']]) == row['size'] and
            signed.digest(positive[row['file']]) == row['sha256'], 'positive artifact full body')


def load_inputs(path, expected_sha256, idle):
    """Read an externally pinned fixed fault catalog without private keys."""
    body, request_pin = idle.read_file(path, 65536)
    require(request_pin['sha256'] == expected_sha256, 'request body pin')
    request = signed.decode(body)
    fields = {'schema', 'nonce', 'part', 'expectedKeyId', 'assets', 'baselineBuildSha256'}
    require(type(request) is dict and set(request) in (fields, fields | {'guardWitness'}),
        'exact negative-only request fields')
    require(type(request['schema']) is int and request['schema'] == 1 and
        type(request['nonce']) is str and re.fullmatch('[a-f0-9]{32}', request['nonce']) and
        type(request['part']) is str and request['part'] in PARTS and type(request['baselineBuildSha256']) is str and
        re.fullmatch('[a-f0-9]{64}', request['baselineBuildSha256']), 'typed request scope')
    raw, asset_pin = read_input(idle, request['assets'], 65536)
    assets = signed.decode(raw)
    require(type(assets) is dict and set(assets) == {
        'schema', 'publicKey', 'usign', 'providerPins', 'positive', 'negatives'} and
        type(assets['schema']) is int and assets['schema'] == 1 and
        type(assets['negatives']) is list and len(assets['negatives']) == 9,
        'fixed signed fault catalog')
    key, key_pin = read_input(idle, assets['publicKey'], 2048)
    require(request['expectedKeyId'] == TRUSTED_KEY_ID, 'fixed trusted public-key role')
    signed.public_packet(key, 42, request['expectedKeyId'])
    cases, pins, case_pins, total, count = {}, [request_pin, asset_pin, key_pin], {}, 0, 0
    control_pins = list(pins)
    for index, case in enumerate([assets['positive']] + assets['negatives']):
        name, method, marker = ('positive', 'update_check', '') if index == 0 else CASES[index - 1]
        require(type(case) is dict and set(case) == {'name', 'method', 'arguments', 'reasonMarker', 'files'} and
            case['name'] == name and case['method'] == method and case['arguments'] == {} and
            case['reasonMarker'] == marker and type(case['files']) is dict,
            'fixed case order/method/empty arguments/oracle')
        files, selected_pins = {}, []
        for filename, pin in case['files'].items():
            require(type(filename) is str and (filename in ('owner-probe', 'bm-packages.json',
                'bm-packages.json.sig') or filename in {n + '-3.0.1-r1.apk' for n in PORTABLE}),
                'fixed mirror basename')
            cap = 2048 if filename == 'bm-packages.json.sig' else 65536 if filename == 'bm-packages.json' else 64 if filename == 'owner-probe' else 32 << 20
            files[filename], sealed = read_input(idle, pin, cap)
            pins.append(sealed)
            selected_pins.append(sealed)
            total += len(files[filename])
            count += 1
            require(total <= 32 << 20 and count <= 78, 'original aggregate fault input bound')
        cases[name] = files
        case_pins[name] = selected_pins
    require(count == 78, 'complete fixed78 fault files')
    validate_cases(cases)
    provenance = load_guard_provenance(idle, request.get('guardWitness'))
    require(provenance is None or request['part'] in STAGING_PARTS, 'guard witness only for staging part')
    if provenance is not None:
        pins.append(provenance['pin'])
        control_pins.append(provenance['pin'])
    return dict(request=request, cases=cases, bodies=dict(publicKey=key,
        manifest=cases['positive']['bm-packages.json'], signature=cases['positive']['bm-packages.json.sig']),
        pins=pins, casePins=case_pins, controlPins=control_pins, guardProvenance=provenance)


def load_guard_provenance(idle, value):
    """Inspect a pinned historical witness offline; never call it current."""
    if value is None:
        return None
    import package_signed_staging as staging
    require(type(value) is dict and set(value) == {'id', 'source'}, 'fixed guard witness fields')
    staging.guard_id(value['id'])
    body, pin = read_input(idle, value['source'], 2 << 20)
    proof = signed.decode(body)
    require(type(proof) is dict, 'qualified guard witness object')
    source = proof.get('signedPreflight', {})
    require(proof.get('complete') is True and proof.get('readOnly') is True and
        type(source) is dict and source.get('complete') is True and source.get('readOnly') is True and
        source.get('hostname') == 'bm-upgrade-acceptance' and
        type(source.get('opening')) is dict and source['opening'] == source.get('closing') and
        type(source['closing'].get('rows')) is dict,
        'qualified complete read-only historical guard source')
    root = staging.SNAPSHOTS + '/' + value['id']
    members = staging.subtree(source['closing']['rows'], root)
    require(members and members[root].get('identity', {}).get('type') == 'directory',
        'explicit known historical guard subtree')
    require(idle.read_file(value['source']['path'], 2 << 20)[1] == pin, 'guard source closing')
    return dict(id=value['id'], source=copy.deepcopy(value['source']), pin=pin,
        historicalMembers=len(members), currentEligible=None)


def input_summary(inputs):
    return dict(request=copy.deepcopy(inputs['request']), pins=copy.deepcopy(inputs['pins']),
        planned=list(PARTS[inputs['request']['part']]), physicalFaultFiles=78,
        guardProvenance=copy.deepcopy(inputs.get('guardProvenance')))


def validate_baseline(session, idle, inputs, *, staged=True):
    request = inputs['request']
    require(session.args.before_revision == session.args.after_revision == 17 and
        session.args.wan == session.args.lan == 0 and
        session.old['report']['sha256'] == session.new['report']['sha256'] == request['baselineBuildSha256'] and
        session.old['packages'] == session.new['packages'] and
        set(session.old['packages']) == idle.NAMES and session.old['nativePresent'] is True and
        session.row.get('inventoryComplete') is True and session.applied is False,
        'genuine identical current17 six-package idle baseline')
    idle.readiness_context(session.old, 17)
    require(session.original is not None and (not staged or session.armed and session.stage_ready),
        'original backup and required KIT/watchdog owner must be ready')


def payload(session, idle, ledger, label):
    raw = ledger.command(label + '-payload', ['/usr/bin/ucode', '--', '-',
        session.vm.hostname, idle.UBUSD_SHA256], idle.CENSUS.encode(), cap=2 << 20)
    census = idle.census_value(raw, session.vm.hostname)
    session.correspondence(label, session.old, census)
    return census


def guard_program(nonce, boot):
    """Original stopped-guard service/process oracle with native bookends."""
    require(type(nonce) is str and re.fullmatch('[a-f0-9]{32}', nonce) and
        type(boot) is str and re.fullmatch('[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}', boot),
        'typed guard collector identity')
    marker = 'let input=fs.stdin.read(2097153);'
    source = signed.native_source()
    require(source.count(marker) == 1, 'exact existing native scanner seam')
    prefix = source.split(marker, 1)[0]
    request = json.dumps(dict(nonce=nonce, boot=boot), separators=(',', ':'))
    return ("import { connect } from 'ubus';\n" + prefix + 'let req=' + request + ';\n' + r'''
function identity(){check(trim(text('/proc/sys/kernel/hostname',256))=='bm-upgrade-acceptance'&&trim(text('/proc/sys/kernel/random/boot_id',256))==req.boot,'original isolated guest');}
identity();let opening=scan(req.nonce),bus=connect(null,2);check(bus,'read-only original RPC transport');
function call(o,m,a){let v=bus.call(o,m,a),e=bus.error(true);check(e===null||e===0,'actual read RPC transport');check(type(v)=='object','actual read RPC body');return v;}
function record(p){let s=seen(p);if(!s)return null;check(s.type=='file'&&s.size<=1048576,'bounded durable record');let body=text(p,1048576),v=json(body);check(type(v)=='object','typed durable record');return {value:v,body:body};}
let guard=call('bm.agent','guard_status',{}),service=call('service','list',{name:'bm-guard'});
let processes=fs.lsdir('/proc');check(type(processes)=='array','readable complete proc directory');
let timers=[];for(let name in processes)if(match(name,/^[0-9]+$/)){let raw=fs.readfile('/proc/'+name+'/cmdline',4097);if(type(raw)!='string'){check(seen('/proc/'+name)===null,'unread live proc argv is unknown');continue;}check(length(raw)<=4096,'bounded complete proc argv');if(index(raw,'/usr/libexec/bm/guard-timer.sh')>=0){push(timers,{pid:int(name),cmdline:raw});}}
let guardRecord=record('/etc/bm/state/guard.json');identity();let closing=scan(req.nonce);check(same(opening,closing),'observation entire native/body closing');
printf('%J\n',{schema:1,complete:true,census:closing,guard:guard,guardRecord:guardRecord,guardService:service,guardTimers:timers});
''').encode()


def guard_stopped(value):
    require(value['guard'].get('armed') is False and value['guardRecord'] is None and value['guardTimers'] == [],
        'actual guard record absent and native timer stopped')
    service = value['guardService']
    require(type(service) is dict and set(service) <= {'bm-guard'}, 'fixed guard procd namespace')
    instances = service.get('bm-guard', {}).get('instances', {})
    require(type(instances) is dict and all(v.get('running') is False and not v.get('pid') for v in instances.values()),
        'actual guard procd instances stopped')
    return True


def guard_observation(ledger, label):
    value = signed.decode(ledger.command(label + '-guard', ['/usr/bin/ucode', '--', '-'],
        guard_program(ledger.nonce, ledger.boot), cap=2 << 20, seconds=25))
    require(type(value) is dict and set(value) == {'schema', 'complete', 'census', 'guard',
        'guardRecord', 'guardService', 'guardTimers'} and type(value['schema']) is int and
        value['schema'] == 1 and value['complete'] is True and value['census'] == ledger.known,
        'genuine guard observation joins entire prior native receipt')
    guard_stopped(value)
    return value


def product_negative(session, idle, ledger, inputs, name):
    """Preserve the original rejection, full state and payload assertions."""
    fixed = next((row for row in CASES if row[0] == name), None)
    require(fixed is not None and not ledger.pending_child and not ledger.uncertain and
        ledger.key_created and ledger.url_changed and ledger.mirror is not None,
        'fixed negative and known completed input setup')
    _, method, reason = fixed
    guard_before = guard_observation(ledger, 'negative-' + name + '-before')
    before = ledger.read('negative-' + name + '-before')
    require(before == ledger.known, 'entire fresh native state equals prior receipt')
    session.ready('negative-' + name + '-before', 17, build=session.old)
    payload(session, idle, ledger, 'negative-' + name + '-before')
    ledger.mirror.set_files(inputs['cases'][name])
    ledger.uncertain = True
    session.vm.save()
    reply = signed.decode(ledger.command('negative-' + name,
        ['/bin/ubus', 'call', 'bm.agent', method, '{}'], cap=2 << 20, seconds=25))
    require(type(reply) is dict and reply.get('ok') is False and
        type(reply.get('reason')) is str and reason in reply['reason'], 'actual intended refusal ' + name)
    guard_after = guard_observation(ledger, 'negative-' + name + '-after')
    after = ledger.read('negative-' + name + '-after')
    require(after == before, 'negative full native package/config/guard/stash/state/snapshot unchanged')
    session.ready('negative-' + name + '-after', 17, build=session.old)
    payload(session, idle, ledger, 'negative-' + name + '-after')
    ledger.uncertain = False
    proof = dict(id=name, method=method, arguments={}, reply=reply, negative=True,
        installedPayloadUnchanged=True, guardStashStateUnchanged=True, opening=before, closing=after,
        guardBefore=guard_before, guardAfter=guard_after)
    session.row['signedNegatives']['executed'].append(proof)
    session.vm.save()
    return proof


def restore_owned_inputs_preserving(ledger):
    """Restore URL/key without projecting an outstanding guard hold away.

    A qualified staging adapter returns its guard after this operation. That
    adapter and the enclosing owner still owe the complete original-baseline
    proof; this function neither closes the ledger nor adopts a new baseline.
    """
    require(ledger.baseline is not None and ledger.known is not None and
        not ledger.uncertain and not ledger.pending_child,
        'known child and CAS outcome before input inverse')
    start = len(ledger.journal)
    if ledger.url_changed:
        final = copy.deepcopy(ledger.known)
        final['rows']['/etc/config/bm_agent'] = copy.deepcopy(
            ledger.baseline['rows']['/etc/config/bm_agent'])
        ledger.operation('restore-url', baseline=ledger.baseline, final=final,
            touched=['/etc/config/bm_agent'], originalDirectories=[])
        ledger.url_changed = False
    if ledger.key_created:
        parent = '/usr/share/bm/keys'
        final = copy.deepcopy(ledger.known)
        require(ledger.key in final['rows'] and
            ledger.key == '/usr/share/bm/keys/trial-' + ledger.nonce + '.pub' and
            ledger.key not in ledger.baseline['rows'], 'only own fresh trial key inverse')
        del final['rows'][ledger.key]
        absent = ledger.baseline['rows'][parent].get('absent') is True
        if absent:
            require(final['rows'][parent]['names'] == [ledger.key.rsplit('/', 1)[1]],
                'only own key in originally absent parent')
            final['rows'][parent] = {'absent': True}
        else:
            require(final['rows'][parent]['names'].count(ledger.key.rsplit('/', 1)[1]) == 1,
                'exact one owned key member')
            final['rows'][parent]['names'].remove(ledger.key.rsplit('/', 1)[1])
        ledger.operation('restore', baseline=ledger.baseline, final=final, restoreMembers=[],
            removeFiles=[ledger.key], removeDirectories=[parent] if absent else [],
            touched=[ledger.key, parent], originalDirectories=[] if absent else [parent])
        ledger.key_created = False
    require(ledger.read('negative-inputs-restored-known-closing') == ledger.known,
        'exact last input inverse receipt remains current')
    return dict(inputsRestored=True, fullBaselineRestored=False, ledgerClosed=False,
        journalStart=start, journalEnd=len(ledger.journal), closing=copy.deepcopy(ledger.known))


def run_part(session, idle, inputs, ledger, staging=None, guard_witness=None):
    """Run fixed oracles only; the enclosing original owner retains cleanup."""
    validate_baseline(session, idle, inputs)
    part = inputs['request']['part']
    require(part in PARTS, 'fixed part')
    import package_signed_staging as adapter
    require(staging is None or staging is adapter, 'only source-bound staging adapter')
    require(ledger.session is session and ledger.idle is idle and
        ledger.nonce == inputs['request']['nonce'] and ledger.inputs is inputs,
        'same original owner/input ledger')
    require('signedNegatives' not in session.row, 'single fresh part; no retry/reset')
    session.row['signedNegatives'] = dict(scope='standalone current17 signed refusals',
        part=part, planned=list(PARTS[part]), executed=[], casesComplete=False,
        complete=False, oldAggregateAccepted=False, stagingAvailable=True)
    session.vm.save()
    for name in PARTS[part]:
        cpu_checkpoint(session, 'before-case-' + name, 20 if name == 'staging-refusal' else CASE_CPU_ALLOWANCE)
        if name == 'staging-refusal':
            handle = adapter.run_staging(session, idle, inputs, ledger, ledger.mirror, guard_witness)
            require(all(handle.row.get(key) is True for key in (
                'negative', 'guardActuallyArmedAndConfirmed', 'installedPayloadUnchanged')),
                'genuine staging refusal and returned guard confirmation')
            session.row['signedNegatives']['executed'].append(dict(id=name, method='update_apply',
                arguments=dict(guard='arm', timeout=300), negative=True, proof=handle.row))
        else:
            product_negative(session, idle, ledger, inputs, name)
    result = session.row['signedNegatives']
    require([p['id'] for p in result['executed']] == list(PARTS[part]), 'all planned oracles completed')
    result['casesComplete'] = True
    session.vm.save()
    return result


def staging_readiness(session, idle, inputs, ledger):
    """Read-only admission before any KIT, temporary URL/key or guard move."""
    import package_signed_staging as staging
    validate_baseline(session, idle, inputs, staged=False)
    guard_observation(ledger, 'negative-pre-stage')
    if inputs['request']['part'] not in STAGING_PARTS:
        return None, dict(complete=True, part=inputs['request']['part'], guardMoveRequired=False,
            installedCurrent17Proved=True, opening=copy.deepcopy(ledger.known))
    observer = staging.StagingHandle(session, idle, inputs, ledger, None)
    value = observer.observe('read-only-owner-admission')
    staging.guard_stopped(value)
    provenance = inputs.get('guardProvenance')
    witness = None if provenance is None else staging.load_guard_witness(idle, ledger,
        provenance['id'], provenance['source'])
    held = False
    try:
        capacity = staging.no_foreign_prune(value)
    except ValueError:
        require(witness is not None, 'full guard capacity requires qualified fixed witness before writes')
        root = staging.SNAPSHOTS + '/' + witness.id
        projected = copy.deepcopy(value)
        projected['snapshots'] = [row for row in projected['snapshots'] if row['id'] != witness.id]
        projected['snapshotMeta'].pop(witness.id, None)
        projected['census']['rows'] = {p: row for p, row in projected['census']['rows'].items()
            if p != root and not p.startswith(root + '/')}
        projected['census']['rows'][staging.SNAPSHOTS]['names'].remove(witness.id)
        capacity = staging.no_foreign_prune(projected)
        held = True
    return witness, dict(complete=True, part=inputs['request']['part'], guardMoveRequired=held,
        capacity=capacity, projectedOnly=held, opening=copy.deepcopy(value),
        qualifiedWitness=None if witness is None else dict(id=witness.id, authority=witness.authority),
        installedCurrent17Proved=True)


def prove_inputs_restored(ledger):
    require(not ledger.uncertain and not ledger.pending_child and not ledger.url_changed and
        not ledger.key_created, 'known complete temporary input inverse')
    require(ledger.read('negative-full-input-closing') == ledger.known, 'exact final native receipt')
    before, after = ledger.baseline['rows'], ledger.known['rows']
    require(set(before) == set(after), 'entire original input membership restored')
    for path, original in before.items():
        current = after[path]
        if path == '/etc/config/bm_agent':
            require(signed.semantic(current) == signed.semantic(original), 'original agent config restored')
        elif path == '/usr/share/bm/keys' and 'names' in original:
            fields = ('type', 'dev', 'inode', 'uid', 'gid', 'mode')
            require(all(current['identity'][key] == original['identity'][key] for key in fields) and
                current['names'] == original['names'], 'only owned key parent timestamps changed')
        else:
            require(current == original, 'every untouched original native/body row unchanged')
    ledger.closed = True


def session_type(idle):
    """Extend the existing signed-input owner, retaining its original close."""
    class SignedNegativeSession(signed.session_type(idle)):
        def __init__(self, *args, negative_inputs, **kwargs):
            super().__init__(*args, signature_inputs=negative_inputs, **kwargs)
            self.negative_inputs = negative_inputs
            self.guard_witness = None
            self.row['signatureCheck'].pop('applyCalled', None)
            self.row['signatureCheck'].update(scope='temporary input ledger for standalone negatives',
                inputLedgerOnly=True, CHECKAccepted=False)
            # The full catalog is validated while loading and at both owner
            # bookends. Only selected physical dependencies can affect this
            # invocation; their fresh body/native guards remain per command.
            self.catalog_inputs = list(negative_inputs['pins'])
            require(self.inputs[-len(self.catalog_inputs):] == self.catalog_inputs,
                'exact appended signed catalog dependencies')
            self.inputs = self.inputs[:-len(self.catalog_inputs)] + consumed_catalog_pins(negative_inputs)
            self.vm.compact_result = True
            self.catalog_fence('opening')

        def catalog_fence(self, label):
            pins = getattr(self, 'catalog_inputs', None)
            if pins is None:
                return
            with idle.file_read_batch() as read:
                for pin in pins:
                    require(read(pin['path'], 32 << 20)[1] == pin,
                        'full catalog native/body ' + label + ' ' + pin['path'])
            self.row['signatureCheck'].setdefault('catalogBookends', []).append(
                dict(label=label, files=len(pins), bytes=sum(pin['bytes'] for pin in pins), complete=True))
            self.vm.save()

        def kit_namespace_mode(self):
            return 'signed-negatives'

        def inputs_closed(self):
            """Fence every destructive owner close, including direct calls."""
            ledger = self.check_inputs
            if ledger is None:
                return
            require(not ledger.uncertain and not ledger.pending_child and ledger.closed and
                not ledger.url_changed and not ledger.key_created and
                all(row.get('closed') is True for row in ledger.journal),
                'all input intents and known child outcomes closed before owner disarm/unlink')
            handle = getattr(ledger, 'staging_handle', None)
            if handle is not None:
                require(handle.complete and not handle.held and not handle.hold_created and
                    not handle.fault and handle.snapshot_id is None,
                    'all staging ownership inverses closed before owner disarm/unlink')
                handle.prove_original()
            elif ledger.baseline is not None:
                prove_inputs_restored(ledger)

        def disarm(self):
            self.inputs_closed()
            return super().disarm()

        def close_kit(self):
            self.inputs_closed()
            return super().close_kit()

        def add_signed_kit(self, name, body):
            require(name in ('signed-state.tar.gz', 'trial.pub') and name not in self.allowed and
                name not in self.staged and self.stage_ready and not self.arm_attempted and not self.armed,
                'only two explicit pre-arm negative input leaves')
            require(type(body) is bytes and 0 < len(body) <= 32 << 20 and len(self.allowed) + 1 <= 29,
                'fixed negative input file and namespace cap')
            opened = self.metadata('negative-add-' + name + '-opening')
            oldrows = {row['name']: row for row in opened['files']}
            require(len(oldrows) == len(opened['files']) and name not in oldrows and self.staged_metadata is not None,
                'fresh name and complete existing KIT baseline')
            intent = dict(name=name, bytes=len(body), sha256=signed.digest(body), attempted=True, closed=False)
            self.row['signatureCheck']['stateJournal'].append(intent)
            self.vm.save()
            require(self.namespace_spec is not None and self.namespace_spec['mode'] == 'signed-negatives',
                'explicit negative namespace')
            self.namespace_spec['extensions'].append(name)
            expected_names, limit = idle.kit_namespace(self.namespace_spec)
            require(limit == 29 and expected_names == set(self.allowed) | {name}, 'one declared negative extension')
            self.allowed[name] = True
            self.put(name, body)
            observed = idle.decode(self.command('negative-add-' + name + '-native', ['/usr/bin/ucode', '--', '-'],
                idle.kit_program(self.kit_expected()), cap=32768))
            require(type(observed) is dict and set(observed) == {'directory', 'files'} and
                idle.directory_identity(observed['directory']) == self.directory, 'original owned KIT directory')
            rows = {row['name']: row for row in observed['files']}
            require(len(rows) == len(observed['files']) and set(rows) == set(oldrows) | {name},
                'exact old membership plus intended input')
            for oldname, row in oldrows.items():
                require(rows[oldname] == row, 'every old KIT body/native row unchanged')
            row, receipt = rows[name], self.staged[name]
            identity = row['identity']
            require(set(row) == {'name', 'identity', 'bytes', 'sha256'} and row['name'] == name and
                (row['bytes'], row['sha256']) == (len(body), signed.digest(body)) and
                identity['type'] == 'file' and identity['nlink'] == 1 and identity['uid'] == identity['gid'] == 0 and
                identity['mode'] == 0o600 and idle.directory_identity(identity) == receipt['identity'],
                'new full input body/native row joins original exclusive put')
            self.staged_metadata[name] = copy.deepcopy(row)
            self.signed_additions[name] = copy.deepcopy(row)
            self.row['signatureCheck']['addedKitRows'][name] = copy.deepcopy(row)
            require(self.metadata('negative-add-' + name + '-closing') == observed, 'complete KIT closing')
            intent.update(closed=True, receipt=copy.deepcopy(row))
            self.vm.save()

        def close(self):
            primary = None
            try:
                return self.close_owner()
            except BaseException as error:
                primary = error
                raise
            finally:
                # An unused catalog drift must fail publication, but must not
                # prevent the existing known-owned URL/key inverse and undo.
                try:
                    self.catalog_fence('closing')
                except BaseException as error:
                    if primary is None:
                        raise
                    primary.add_note('catalog closing: ' + str(error))

        def close_owner(self):
            if self.row.get('cleanupComplete'):
                return
            self.cleanup_mode = True
            ledger = self.check_inputs
            if ledger is not None:
                try:
                    require(not ledger.pending_child and not ledger.uncertain,
                        'unknown child/CAS outcome retains original watchdog and KIT')
                    handle = getattr(ledger, 'staging_handle', None)
                    if handle is not None and not handle.complete:
                        if not (handle.row.get('ownedFaultRemoved') is True and handle.row.get('ownedSnapshotRemoved') is True):
                            handle.remove_fault_and_snapshot()
                        restore_owned_inputs_preserving(ledger)
                        handle.return_guard_after_inputs_restored()
                    elif not ledger.closed:
                        if ledger.baseline is not None:
                            restore_owned_inputs_preserving(ledger)
                            prove_inputs_restored(ledger)
                        else:
                            require(not ledger.url_changed and not ledger.key_created, 'no unowned input setup')
                            ledger.closed = True
                    require(ledger.closed, 'full original native state closed before owner normal undo')
                    self.row['signatureCheck'].update(inputsRestored=True, closing=copy.deepcopy(ledger.known))
                except BaseException:
                    try:
                        ledger.close_mirror()
                    except (Exception, KeyboardInterrupt) as error:
                        self.row['signatureCheck']['mirrorCloseError'] = type(error).__name__ + ': ' + str(error)
                    raise
                else:
                    ledger.close_mirror()
            self.inputs_closed()
            return idle.IdleSession.close(self)

        def transition(self):
            self.check_inputs = signed.CheckInputs(self, idle, self.negative_inputs)
            self.check_inputs.initialize()
            self.guard_witness, readiness = staging_readiness(self, idle, self.negative_inputs, self.check_inputs)
            self.row['signedNegativeReadiness'] = readiness
            self.vm.save()
            cpu_checkpoint(self, 'before-stage', 20)
            self.stage()
            cpu_checkpoint(self, 'before-arm-and-setup', 10)
            self.arm()
            self.check_inputs.setup()
            result = run_part(self, idle, self.negative_inputs, self.check_inputs, guard_witness=self.guard_witness)
            self.close()
            require(self.row.get('cleanupComplete') is True and result['casesComplete'] is True,
                'all fixed cases and original normal cleanup complete')
            if self.negative_inputs['request']['part'] in STAGING_PARTS:
                require(self.row['signedStaging']['complete'] is True, 'staging ownership and full original restoration')
            result.update(complete=True, originalOwnerCleanupComplete=True)
            self.row.update(complete=True, retainedCandidate=False, packageRollbackProved=False)
            self.vm.save()
    return SignedNegativeSession
