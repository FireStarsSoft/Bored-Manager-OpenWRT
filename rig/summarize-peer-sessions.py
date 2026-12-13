#!/usr/bin/env python3
"""Offline cohort observations from closed, bounded peer-session captures.

A cohort is a contiguous observation segment, not a verified PPP session.
Repeated MAC/interface/IP values do not establish session continuity or cause.
"""
import argparse
import ast
import base64
import collections
import datetime as dt
import hashlib
import json
import math
import os
import pathlib
import re
import runpy
import stat

import peer_sessions
from peer_sessions import decode_session_table

HELPER_FILE = pathlib.Path(__file__).with_name('summarize-peer.py')
HELPERS = runpy.run_path(str(HELPER_FILE))
no_links, read_file, decode = [HELPERS[key] for key in ['no_links','read_file','decode']]
integer, finite, errors = [HELPERS[key] for key in ['integer','finite','errors']]
MAX_BYTES = peer_sessions.MAX_BYTES
MAX_SAMPLES = 361
MAX_COHORTS = 10000
MAX_DECODED_TOTAL = MAX_BYTES
MAX_OBSERVATIONS = MAX_SAMPLES * peer_sessions.MAX_ROWS * 3
MAX_SOURCE_BYTES = 1024**2
KEY_FIELDS = ['calling-sid','ifname','ip']
OBSERVATION_FIELDS = ['rawRow','cohort','uptime','uptimeSeconds','type','state','username']
ERROR_KEYS = (*HELPERS['ERROR_KEYS'],'peerSessionsCaptureErrors')


def summary_bytes(result):
    """Bound serialization as it grows, before allocating an oversized output."""
    body = bytearray()
    for chunk in json.JSONEncoder(separators=(',',':'),allow_nan=False).iterencode(result):
        value = chunk.encode('utf-8')
        if len(body)+len(value)+1 > MAX_BYTES: raise ValueError('peer session summary exceeds bounded output')
        body.extend(value)
    body.extend(b'\n')
    return bytes(body)


def source_inputs():
    expected = pathlib.Path(__file__).with_name('peer_sessions.py').resolve()
    if pathlib.Path(peer_sessions.__file__).resolve() != expected:
        raise ValueError('session decoder imported outside reader source')
    result, bodies = {},{}
    for name,path in [('reader',pathlib.Path(__file__)),('decoder',expected),('peerReaderHelpers',HELPER_FILE)]:
        bodies[name],result[name] = read_source(path)
    return result,bodies


def read_source(path):
    path = no_links(path)
    with os.fdopen(os.open(path,os.O_RDONLY|getattr(os,'O_NOFOLLOW',0)),'rb') as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_SOURCE_BYTES:
            raise ValueError('regular decoder/reader source within 1 MiB required')
        body = stream.read(MAX_SOURCE_BYTES+1)
        if len(body) != before.st_size or HELPERS['stamp'](before) != HELPERS['stamp'](os.fstat(stream.fileno())):
            raise ValueError('source changed while reading')
    if HELPERS['stamp'](before) != HELPERS['stamp'](path.lstat()): raise ValueError('source path identity changed')
    return body,dict(path=str(path),bytes=len(body),sha256=hashlib.sha256(body).hexdigest(),identity=HELPERS['stamp'](before))


def decoder_signature(body):
    """Permit only the registered self/thread-self namespace literal change."""
    try: module = ast.parse(body.decode('utf-8'))
    except (SyntaxError,UnicodeError,RecursionError) as error: raise ValueError('decoder source AST malformed') from error
    signature = {}
    for name in ['checked_columns','decode_session_table']:
        definitions = [node for node in module.body if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)) and node.name == name]
        if len(definitions) != 1 or not isinstance(definitions[0],ast.FunctionDef): raise ValueError('decoder function definition missing/duplicated')
        signature[name] = ast.dump(definitions[0],include_attributes=False)
    functions = [node for node in module.body if isinstance(node,ast.FunctionDef) and node.name in signature]
    bounds = {node.id for function in functions for node in ast.walk(function) if isinstance(node,ast.Name) and node.id.startswith('MAX_')}
    for name in sorted(bounds):
        assignments = [node for node in module.body if isinstance(node,ast.Assign)
            and any(isinstance(target,ast.Name) and target.id == name for target in node.targets)]
        if len(assignments) != 1: raise ValueError('decoder literal bound missing/duplicated')
        if any(not isinstance(node,(ast.Assign,ast.Name,ast.Store,ast.Constant,ast.BinOp,ast.Mult,ast.Pow,ast.Add,ast.Sub,ast.Load))
                for node in ast.walk(assignments[0])): raise ValueError('decoder bound is not a literal expression')
        signature[name] = ast.dump(assignments[0],include_attributes=False)
    for name in ['base64','hashlib','json','re','zlib']:
        imports = [node for node in module.body if isinstance(node,ast.Import) and any(alias.name == name and alias.asname is None for alias in node.names)]
        if len(imports) != 1: raise ValueError('decoder standard import missing/duplicated')
        signature['import:'+name] = ast.dump(imports[0],include_attributes=False)
    classes = [node for node in module.body if isinstance(node,ast.ClassDef) and node.name == 'PeerSessionCapture']
    methods = [node for cls in classes for node in cls.body if isinstance(node,ast.FunctionDef) and node.name == 'listener_identity']
    if len(classes) != 1 or len(methods) != 1: raise ValueError('registered namespace identity method missing/duplicated')
    paths = []
    for call in ast.walk(methods[0]):
        if (not isinstance(call,ast.Call) or not isinstance(call.func,ast.Attribute) or call.func.attr != 'readlink'
                or not isinstance(call.func.value,ast.Name) or call.func.value.id != 'os' or len(call.args) != 1 or call.keywords): continue
        path = call.args[0]
        if (isinstance(path,ast.BinOp) and isinstance(path.op,ast.Div) and isinstance(path.left,ast.Attribute)
                and path.left.attr == 'proc' and isinstance(path.left.value,ast.Name) and path.left.value.id == 'self'
                and isinstance(path.right,ast.Constant) and path.right.value in ['self/ns/net','thread-self/ns/net']):
            paths.append(path.right)
    if len(paths) != 1: raise ValueError('registered collector namespace path literal missing/duplicated')
    paths[0].value = 'REGISTERED_COLLECTOR_NAMESPACE_PATH'
    # Every other statement must match, including rebinding/mutation through
    # AugAssign, AnnAssign, aliases, imports, function bodies or module calls.
    signature['moduleExceptRegisteredNamespacePath'] = ast.dump(module,include_attributes=False)
    return signature


def digest(value):
    return isinstance(value,str) and re.fullmatch(r'[0-9a-f]{64}',value) is not None


def pinned_identity(value):
    peer = HELPERS['peer_identity'](value)
    cli = value.get('cli')
    if not isinstance(cli,list) or len(cli) != 5 or any(not integer(item) for item in cli) or not digest(value.get('cliSha256')):
        raise ValueError('pinned CLI identity/hash malformed')
    listener = value.get('listener')
    if (not isinstance(listener,dict) or set(listener) != {'inode','networkNamespace','endpoint'}
            or listener['endpoint'] != '127.0.0.1:2001'
            or not isinstance(listener['inode'],str) or not re.fullmatch(r'[1-9][0-9]{0,19}',listener['inode'])
            or not isinstance(listener['networkNamespace'],str) or not re.fullmatch(r'net:\[[0-9]+\]',listener['networkNamespace'])):
        raise ValueError('pinned loopback listener identity malformed')
    peer.update(cliSha256=value['cliSha256'],listener=listener)
    return peer


def capture_record(capture, decoder_sha):
    limits = dict(schema=1,maxBytes=MAX_BYTES,intervalSeconds=peer_sessions.INTERVAL,
        maximumGapSeconds=peer_sessions.MAX_GAP,perReadTimeoutSeconds=peer_sessions.READ_TIMEOUT,
        maxStdoutBytes=peer_sessions.MAX_STDOUT,maxStderrBytes=peer_sessions.MAX_STDERR,
        maxRows=peer_sessions.MAX_ROWS,maxDecodedTableBytes=peer_sessions.MAX_TABLE_BYTES,
        maxTcpInventoryBytes=peer_sessions.MAX_TCP_BYTES,reservedSampleBytes=peer_sessions.MAX_SAMPLE_BYTES,
        tableEncoding='zlib-base64-json-rows')
    if (not isinstance(capture,dict) or any(capture.get(key) != value or type(capture.get(key)) is not type(value) for key,value in limits.items())
            or capture.get('acceptance') is not False or capture.get('diagnosticOnly') is not True
            or type(capture.get('complete')) is not bool or capture.get('stopped') is not True
            or capture.get('ownedChildCleaned') is not True or capture.get('pendingChildPid') is not None
            or not integer(capture.get('maxSeconds'),1,peer_sessions.MAX_SECONDS)
            or not integer(capture.get('samples'),0,MAX_SAMPLES) or not integer(capture.get('bytes'),0,MAX_BYTES)
            or not integer(capture.get('gaps'),0,MAX_SAMPLES+1) or not errors(capture.get('errors'))
            or len(capture['errors']) > 100 or not integer(capture.get('errorCount'),len(capture['errors']),1000000)
            or capture.get('clock') not in ['CLOCK_MONOTONIC_RAW','Windows performance counter']):
        raise ValueError('closed session capture limits/cleanup/state malformed')
    if capture.get('sourceSha256') != decoder_sha:
        raise ValueError('capture/decoder source correspondence differs; use its pinned source copy')
    for name in ['identityUnchanged','sourceUnchanged']:
        if capture.get(name) is not None and type(capture[name]) is not bool: raise ValueError('session capture provenance flag malformed')
    pinned = pinned_identity(capture.get('identity'))
    if capture.get('finalIdentity') is not None: pinned_identity(capture['finalIdentity'])
    same = capture.get('identity') == capture.get('finalIdentity')
    if capture.get('identityUnchanged') is not None and capture['identityUnchanged'] != same:
        raise ValueError('session final identity contradicts provenance flag')
    work = pathlib.PurePosixPath(capture['identity']['argv'][0]).parents[3]
    command = [str(work/'accel-ppp/build/accel-cmd/accel-cmd'),'-4','-n','-H','127.0.0.1','-p','2001','-t','1500ms','show','sessions']
    if capture.get('command') != command: raise ValueError('session command differs from fixed owned loopback read')
    if capture.get('phases') != dict(baseline='synchronous before controller poweroff',
            background='every five seconds through controller verification/recovery/cleanup'):
        raise ValueError('session observation phase definitions differ')
    for name in ['startedAtNs','finishedAtNs']:
        if not integer(capture.get(name),1): raise ValueError('session capture wall timestamp malformed')
    for name in ['startedElapsedSeconds','finishedElapsedSeconds']:
        if not finite(capture.get(name),high=2**53): raise ValueError('session capture elapsed timestamp malformed')
    if capture['complete'] and (not same or capture.get('identityUnchanged') is not True or capture.get('sourceUnchanged') is not True or not capture['samples']
            or capture.get('endReason') != 'controller-stop' or capture['errorCount'] or capture['gaps']):
        raise ValueError('session completion contradicts retained metadata')
    return pinned


def raw_base64(value, count, maximum):
    if not isinstance(value,str) or len(value) > 4*((maximum+2)//3): raise ValueError('CLI raw encoded bytes exceed bound')
    try: raw = base64.b64decode(value,validate=True)
    except ValueError as error: raise ValueError('CLI raw base64 malformed') from error
    if len(raw) != count or len(raw) > maximum: raise ValueError('CLI raw byte count differs')
    return raw


def cli_record(cli, read):
    required = {'exit','timedOut','outputLimit','stdoutBytes','stdoutSha256','stderrBytes','stderrBase64'}
    optional = {'pid','readError','cleanupError','cleanupErrors','childCleanupPending','stdoutBase64'}
    if (not isinstance(cli,dict) or not required <= cli.keys() or cli.keys()-required-optional
            or cli['exit'] is not None and not integer(cli['exit'],-255,255)
            or type(cli['timedOut']) is not bool or type(cli['outputLimit']) is not bool
            or not integer(cli['stdoutBytes'],0,peer_sessions.MAX_STDOUT) or not digest(cli['stdoutSha256'])
            or not integer(cli['stderrBytes'],0,peer_sessions.MAX_STDERR)):
        raise ValueError('session CLI evidence malformed')
    for name in ['readError','cleanupError']:
        if name in cli and (not isinstance(cli[name],str) or len(cli[name]) > 4096): raise ValueError('CLI error malformed')
    if 'cleanupErrors' in cli and (not errors(cli['cleanupErrors']) or len(cli['cleanupErrors']) > 8):
        raise ValueError('CLI cleanup error list malformed')
    if 'pid' in cli and not integer(cli['pid'],1): raise ValueError('CLI child PID malformed')
    if 'childCleanupPending' in cli and type(cli['childCleanupPending']) is not bool:
        raise ValueError('CLI cleanup flag malformed')
    stderr = raw_base64(cli['stderrBase64'],cli['stderrBytes'],peer_sessions.MAX_STDERR)
    if 'stdoutBase64' in cli:
        stdout = raw_base64(cli['stdoutBase64'],cli['stdoutBytes'],peer_sessions.MAX_STDOUT)
        if hashlib.sha256(stdout).hexdigest() != cli['stdoutSha256']: raise ValueError('CLI raw stdout hash differs')
    failed = cli['exit'] != 0 or cli['timedOut'] or cli['outputLimit'] or cli['stderrBytes'] or any(cli.get(key) for key in ['readError','cleanupError','childCleanupPending'])
    if read and (failed or 'pid' not in cli): raise ValueError('read session table contradicts CLI failure')
    value = {key:item for key,item in cli.items() if key not in ['stderrBase64','stdoutBase64']}
    value['stderrSha256'] = hashlib.sha256(stderr).hexdigest()
    value['rawStdoutPrefixRetained'] = 'stdoutBase64' in cli
    return value


def record(row,capture,index):
    required = {'observedAtNs','at','elapsedSeconds','clock','phase','errors','identityVerified','read',
                'finishedAtNs','finishedElapsedSeconds','observerMs'}
    if (not isinstance(row,dict) or not required <= row.keys() or row.keys()-required-{'intervalSeconds','cli','sessions'}
            or not integer(row['observedAtNs'],1) or not integer(row['finishedAtNs'],1)
            or not finite(row['at'],high=2**53) or not finite(row['finishedElapsedSeconds'],high=2**53)
            or not finite(row['elapsedSeconds'],high=peer_sessions.MAX_SECONDS+peer_sessions.READ_TIMEOUT+2)
            or row['clock'] != capture['clock'] or row['phase'] != ('baseline' if index == 0 else 'background')
            or type(row['read']) is not bool or type(row['identityVerified']) is not bool
            or not errors(row['errors']) or len(row['errors']) > 100
            or row['observerMs'] is not None and not finite(row['observerMs'],high=peer_sessions.MAX_SECONDS*1000)):
        raise ValueError('session sample fields/time/read state malformed')
    if 'intervalSeconds' in row and not finite(row['intervalSeconds'],low=-peer_sessions.MAX_SECONDS):
        raise ValueError('session recorded interval malformed')
    if row['read'] and (not row['identityVerified'] or 'cli' not in row or 'sessions' not in row):
        raise ValueError('read session table lacks verified identity/CLI/table')
    if 'cli' in row: cli_record(row['cli'],row['read'])
    return row


def uptime_seconds(value):
    match = re.fullmatch(r'([0-9]{1,12}):([0-5][0-9]):([0-5][0-9])',value)
    return int(match[1])*3600+int(match[2])*60+int(match[3]) if match else None


def summarize_rows(raw,capture,budget):
    timeline,cohorts,last_seen,previous = [],[],{},None
    baseline_keys = baseline_sids = None
    analysis_errors = []
    error_count = 0
    cursor = 0
    while cursor < len(raw):
        end = raw.find(b'\n',cursor)
        if end < 0: raise ValueError('truncated session JSONL final row')
        line = raw[cursor:end]; cursor = end+1
        if len(line) > peer_sessions.MAX_SAMPLE_BYTES: raise ValueError('session JSONL row exceeds source byte bound')
        number = len(timeline)
        if number >= MAX_SAMPLES: raise ValueError('session sample count exceeds bound')
        row = record(decode(line),capture,number)
        issues = list(row['errors'])
        interval = None if previous is None else row['at']-previous['at']
        gap = interval is not None and (interval <= 0 or interval > peer_sessions.MAX_GAP)
        if gap: issues.append('sample interval gap/clock invalid; no inferred continuity')
        if not math.isclose(row['elapsedSeconds'],row['at']-capture['startedElapsedSeconds'],abs_tol=1e-6):
            issues.append('elapsed timestamp differs from capture start')
        if interval is not None and (not finite(row.get('intervalSeconds'),low=-peer_sessions.MAX_SECONDS)
                or not math.isclose(interval,row['intervalSeconds'],abs_tol=1e-6)):
            issues.append('recorded sample interval differs from timeline')
        duration = (row['finishedElapsedSeconds']-row['at'])*1000
        if row['observerMs'] is None or duration < 0 or not math.isclose(duration,row['observerMs'],abs_tol=1e-3):
            issues.append('CLI observation elapsed clock unread/inconsistent')
        if row['finishedAtNs'] < row['observedAtNs']: issues.append('wall clock moved backwards during observation')
        if not row['read'] or not row['identityVerified']: issues.append('session listing unread/unverified; comparison unavailable')
        comparable = row['read'] and row['identityVerified']
        table = row.get('sessions'); sessions = None
        if table is not None:
            if not isinstance(table,dict) or set(table) != {'columns','rows','encoding','data','decodedBytes','decodedSha256'}:
                raise ValueError('session table metadata fields malformed')
            size = table.get('decodedBytes')
            if not integer(size,0,peer_sessions.MAX_TABLE_BYTES) or budget['decodedBytes']+size > MAX_DECODED_TOTAL:
                raise ValueError('aggregate decoded session bytes exceed bound')
            budget['decodedBytes'] += size
            sessions = decode_session_table(table)
            budget['observations'] += len(sessions)
            if budget['observations'] > MAX_OBSERVATIONS: raise ValueError('aggregate session observations exceed bound')
        if sessions is None:
            comparable = False; issues.append('session table not retained; no inferred empty inventory')
        if number == 0 and comparable:
            baseline_keys = {tuple(session[key] for key in KEY_FIELDS) for session in sessions}
            baseline_sids = {key[0] for key in baseline_keys}
        item = dict(sample=number,rawLine=number+1,observedAtNs=row['observedAtNs'],finishedAtNs=row['finishedAtNs'],
            at=row['at'],finishedElapsedSeconds=row['finishedElapsedSeconds'],elapsedSeconds=row['elapsedSeconds'],
            intervalSeconds=interval,phase=row['phase'],gap=gap,read=row['read'],identityVerified=row['identityVerified'],
            comparable=comparable,observerMs=row['observerMs'],errors=issues,
            cli=cli_record(row['cli'],row['read']) if 'cli' in row else None,
            table=None if table is None else {key:value for key,value in table.items() if key != 'data'},
            observations=[])
        keys = collections.Counter(tuple(session[key] for key in KEY_FIELDS) for session in sessions or [])
        by_sid = collections.defaultdict(set)
        for key in keys: by_sid[key[0]].add(key)
        duplicate_keys = sum(count-1 for count in keys.values())
        if duplicate_keys: issues.append('duplicate MAC/interface/IP keys; observations cannot be linked uniquely')
        unknown_uptime = 0
        for raw_row,session in enumerate(sessions or []):
            key = tuple(session[field] for field in KEY_FIELDS); uptime = uptime_seconds(session['uptime'])
            if uptime is None: unknown_uptime += 1
            before = last_seen.get(key)
            continuation = (comparable and previous is not None and previous['comparable'] and not gap
                and keys[key] == 1 and before is not None and before['sample'] == number-1
                and before['uptime'] is not None and uptime is not None
                and uptime >= before['uptime'] and abs(uptime-before['uptime']-interval) <= 2)
            if continuation: cohort = cohorts[before['cohort']]
            else:
                if len(cohorts) >= MAX_COHORTS: raise ValueError('session observation cohorts exceed bound')
                reason = 'first-observation'
                if not comparable: reason = 'unverified-observation'
                elif keys[key] > 1: reason = 'ambiguous-duplicate-key'
                elif before is not None:
                    if gap or previous is None or not previous['comparable']: reason = 'after-unread-or-gap'
                    elif before['sample'] != number-1: reason = 'key-reappeared-after-unobserved-sample'
                    elif uptime is None or before['uptime'] is None: reason = 'uptime-unread'
                    elif uptime < before['uptime']: reason = 'uptime-reset'
                    else: reason = 'uptime-progression-differs'
                cohort = dict(id=len(cohorts),key=list(key),reason=reason,
                    baselineKey=None if baseline_keys is None else key in baseline_keys,
                    callingSidObservedAtBaseline=None if baseline_sids is None else key[0] in baseline_sids,
                    firstSample=number,lastSample=number,observations=0,firstElapsedSeconds=row['elapsedSeconds'],
                    lastElapsedSeconds=row['elapsedSeconds'],firstObservedAtNs=row['observedAtNs'],lastObservedAtNs=row['observedAtNs'],
                    firstUptimeSeconds=uptime,lastUptimeSeconds=uptime)
                cohorts.append(cohort)
            cohort.update(lastSample=number,lastElapsedSeconds=row['elapsedSeconds'],lastObservedAtNs=row['observedAtNs'],
                          lastUptimeSeconds=uptime,observations=cohort['observations']+1)
            item['observations'].append([raw_row,cohort['id'],session['uptime'],uptime,session['type'],session['state'],session['username']])
            if comparable and keys[key] == 1: last_seen[key] = dict(sample=number,uptime=uptime,cohort=cohort['id'])
        if unknown_uptime: issues.append(str(unknown_uptime)+' uptime values unparsed; raw text retained, continuity unverified')
        item['counts'] = dict(rows=None if sessions is None else len(sessions),distinctKeys=None if sessions is None else len(keys),
            distinctCallingSids=None if sessions is None else len(by_sid),duplicateKeys=None if sessions is None else duplicate_keys,
            callingSidsWithMultipleKeys=None if sessions is None else sum(len(values)>1 for values in by_sid.values()),
            baselineKeysPresent=None if baseline_keys is None or not comparable else len(set(keys)&baseline_keys),
            baselineKeysNotObserved=None if baseline_keys is None or not comparable else len(baseline_keys-set(keys)),
            keysOutsideBaseline=None if baseline_keys is None or not comparable else len(set(keys)-baseline_keys),
            callingSidsWithBaselineAndLaterKeys=None if baseline_keys is None or not comparable else sum(
                bool(values&baseline_keys) and bool(values-baseline_keys) for values in by_sid.values()),
            unparsedUptimes=None if sessions is None else unknown_uptime)
        error_count += len(issues)
        for issue in issues:
            if len(analysis_errors) < 100: analysis_errors.append(dict(sample=number,elapsedSeconds=row['elapsedSeconds'],error=issue))
        timeline.append(item); previous = item
    if len(timeline) != capture['samples']: raise ValueError('session sample count differs from retained JSONL')
    if not timeline:
        error_count += 1; analysis_errors.append(dict(sample=None,elapsedSeconds=None,error='no retained session samples'))
    window_errors = []
    started,ended = capture['startedElapsedSeconds'],capture['finishedElapsedSeconds']
    duration = ended-started
    if duration < 0 or duration >= capture['maxSeconds']: window_errors.append('capture finish/start duration outside maximum window')
    if capture['finishedAtNs'] < capture['startedAtNs']: window_errors.append('capture wall finish precedes start')
    if any(item['observedAtNs'] < capture['startedAtNs'] for item in timeline): window_errors.append('sample wall observation precedes capture start')
    if any(item['finishedAtNs'] > capture['finishedAtNs'] for item in timeline): window_errors.append('capture wall finish precedes retained sample finish')
    if timeline and timeline[0]['at'] < started: window_errors.append('first sample precedes capture start')
    if any(item['finishedElapsedSeconds'] > ended for item in timeline): window_errors.append('capture finish precedes retained sample finish')
    tail = None if not timeline else ended-timeline[-1]['at']
    if tail is not None and (tail < 0 or tail > peer_sessions.MAX_GAP): window_errors.append('capture tail gap outside six-second bound')
    if timeline and timeline[0]['at']-started > peer_sessions.MAX_GAP: window_errors.append('capture baseline gap outside six-second bound')
    if capture['complete'] and (window_errors or any(item['gap'] or not item['read'] or not item['identityVerified'] for item in timeline)):
        raise ValueError('session completion contradicts retained window/read/gap metadata')
    error_count += len(window_errors)
    for issue in window_errors:
        if len(analysis_errors) < 100: analysis_errors.append(dict(sample=None,elapsedSeconds=None,error=issue))
    return dict(analysisComplete=not error_count,analysisErrorCount=error_count,analysisErrors=analysis_errors,
        captureWindow=dict(startedAtNs=capture['startedAtNs'],finishedAtNs=capture['finishedAtNs'],startedElapsedSeconds=started,
            finishedElapsedSeconds=ended,durationSeconds=duration,tailSinceLastSampleSeconds=tail,errors=window_errors),
        baselineReadable=baseline_keys is not None,baselineKeys=None if baseline_keys is None else [list(key) for key in sorted(baseline_keys)],
        baselineCallingSidCount=None if baseline_sids is None else len(baseline_sids),cohorts=cohorts,timeline=timeline)


def summarize(run,capture_source=None):
    sources,bodies = source_inputs()
    capture_body,sources['captureSource'] = read_source(capture_source) if capture_source is not None else (bodies['decoder'],sources['decoder'])
    signature = decoder_signature(bodies['decoder'])
    if decoder_signature(capture_body) != signature: raise ValueError('capture/current decoder AST semantics or literal bounds differ')
    correspondence = dict(basis='exact decoder/functions/bounds/imports and entire module AST except registered self/ns/net versus thread-self/ns/net collector readlink literal; old source is never executed',
        signatureSha256=hashlib.sha256(json.dumps(signature,sort_keys=True,separators=(',',':')).encode()).hexdigest(),
        currentDecoderSha256=sources['decoder']['sha256'],captureSourceSha256=sources['captureSource']['sha256'])
    run = no_links(run); body,report_input = read_file(run/'result.json'); report = decode(body)
    if not isinstance(report,dict) or not isinstance(report.get('finishedAt'),str): raise ValueError('closed cold report required')
    try: finished = dt.datetime.fromisoformat(report['finishedAt'])
    except ValueError: raise ValueError('closed cold timestamp malformed')
    if (finished.tzinfo is None or report.get('case') != 'cold-boots' or type(report.get('complete')) is not bool
            or report.get('diagnostic') is not True or report.get('peerCaptureRequested') is not True
            or report.get('peerSessionsCaptureRequested') is not True or report.get('captureMode') not in ['peer-only','log-only']):
        raise ValueError('closed diagnostic peer-session cold report required')
    if (report.get('target') != 'bm-scale-s500' or report.get('ssh') != '127.0.0.1:2222'
            or report.get('requestedLoad') != dict(wan=500,lan=1000)
            or any(type(report['requestedLoad'][name]) is not int for name in ['wan','lan'])):
        raise ValueError('isolated scale target and integer 500-WAN/1000-client load required')
    cycles = report.get('cycles')
    if not isinstance(cycles,list) or not 1 <= len(cycles) <= 3: raise ValueError('one to three closed cycles required')
    inputs,summaries = [report_input],[]
    budget = dict(decodedBytes=0,observations=0)
    for number,cycle in enumerate(cycles,1):
        capture = cycle.get('peerSessionsCapture') if isinstance(cycle,dict) else None
        pinned = capture_record(capture,sources['captureSource']['sha256'])
        proc_capture = cycle.get('peerCapture')
        if (not isinstance(proc_capture,dict) or proc_capture.get('stopped') is not True
                or proc_capture.get('identity') != {key:value for key,value in capture['identity'].items() if key not in ['cli','cliSha256','listener']}):
            raise ValueError('closed proc/session capture peer identity correspondence differs')
        artifact = capture.get('artifact'); name = artifact.get('file') if isinstance(artifact,dict) else None
        if (not isinstance(name,str) or name != 'cycle-'+str(number)+'-peer-sessions.jsonl'
                or not digest(artifact.get('sha256')) or not integer(artifact.get('bytes'),0,MAX_BYTES)):
            raise ValueError('session artifact path/hash malformed')
        raw,evidence = read_file(run/name); inputs.append(evidence)
        if evidence['sha256'] != artifact['sha256'] or evidence['bytes'] != artifact['bytes'] or evidence['bytes'] != capture['bytes']:
            raise ValueError('session artifact hash/bytes differ')
        summary = summarize_rows(raw,capture,budget)
        summaries.append(dict(cycle=number,captureComplete=capture['complete'],captureErrors=capture['errors'],
            captureErrorCount=capture['errorCount'],captureGaps=capture['gaps'],endReason=capture.get('endReason'),
            captureIdentityUnchanged=capture.get('identityUnchanged'),captureSourceUnchanged=capture.get('sourceUnchanged'),
            pinnedIdentity=pinned,finalIdentity=capture.get('finalIdentity'),captureSourceSha256=capture['sourceSha256'],
            input=dict(file=name,bytes=evidence['bytes'],sha256=evidence['sha256']),
            restrictions=[] if capture['complete'] else ['Incomplete capture; retained observations do not describe the whole window.'],**summary))
    for evidence in inputs:
        _,current = read_file(evidence['path'])
        if current != evidence: raise ValueError('evidence/source changed during analysis')
    for evidence in sources.values():
        _,current = read_source(evidence['path'])
        if current != evidence: raise ValueError('evidence/source changed during analysis')
    result = dict(schema=1,complete=False,acceptance=False,causalityProof=False,absenceProof=False,diagnosticOnly=True,
        inputsUnchanged=True,sourcesUnchanged=True,target=report['target'],ssh=report['ssh'],requestedLoad=report['requestedLoad'],
        coldComplete=report['complete'],coldRestored=report.get('restored'),coldFinishedAt=report['finishedAt'],
        coldErrors={key:report[key] for key in ERROR_KEYS if key in report},run=str(run),reportSha256=report_input['sha256'],
        sourceSha256=sources['reader']['sha256'],decoderSha256=sources['decoder']['sha256'],sourceInputs=sources,
        decoderCorrespondence=correspondence,
        limits=dict(maxBytesPerInput=MAX_BYTES,maxBytesOutput=MAX_BYTES,maxSamplesPerCapture=MAX_SAMPLES,
            maxRowsPerTable=peer_sessions.MAX_ROWS,maxDecodedBytesPerTable=peer_sessions.MAX_TABLE_BYTES,
            maxDecodedBytesTotal=MAX_DECODED_TOTAL,maxObservationsTotal=MAX_OBSERVATIONS,maxCohortsPerCycle=MAX_COHORTS,maxCycles=3),
        decodedBytesTotal=budget['decodedBytes'],observationsTotal=budget['observations'],keyFields=KEY_FIELDS,
        observationFields=OBSERVATION_FIELDS,
        rawReference='timeline.rawLine is one-based in cycle.input.file; observation.rawRow is zero-based in its decoded table. All extra cells remain in that checksum-pinned input.',
        cohortDefinition='Contiguous comparable observations with the same MAC/interface/IP key and advancing parsed uptime within two seconds of elapsed time. This is not verified PPP session identity.',
        limitations=['Reappearance of an IP, interface or MAC/IP tuple does not prove the same session returned.',
            'A gap, unread sample, duplicate key or uptime reset breaks inferred observational continuity.',
            'Only HH:MM:SS uptime text is parsed; other text is retained without inferred seconds.',
            'CLI listing counts are observations, not kernel/packet absence or packet processing proof.',
            'Wall and absolute elapsed-clock timestamps permit proc/guest correlation; they are not event timestamps.',
            'Pinned peer/config/CLI identities are recorded provenance; this reader never contacts the host or guest.',
            'Capture and analysis completeness remain separate and never grant cold-boot acceptance.'],cycles=summaries)
    summary_bytes(result)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run',required=True); parser.add_argument('--out',required=True)
    parser.add_argument('--capture-source',help='read-only original peer_sessions.py snapshot matching the capture source hash; decoder AST/bounds must be identical')
    args = parser.parse_args(argv); output,run = no_links(args.out),no_links(args.run)
    if output.exists() or output.is_relative_to(pathlib.Path(__file__).resolve().parent.parent) or output.is_relative_to(run):
        parser.error('new external output outside source and input run required')
    try: body = summary_bytes(summarize(run,args.capture_source))
    except (ValueError,OSError,UnicodeError,RecursionError) as error: parser.error(str(error))
    with os.fdopen(os.open(output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'wb') as stream: stream.write(body)
    print(json.dumps(dict(output=str(output),acceptance=False)))
    return 0


if __name__ == '__main__': raise SystemExit(main())
