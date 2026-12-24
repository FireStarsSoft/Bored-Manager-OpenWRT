#!/usr/bin/env python3
"""Offline timelines from finished, bounded private peer process captures.

Process CPU and thread CPU are separate overlapping views. Sampled kernel
waits and scheduling counters do not establish a cause or packet absence.
"""
import argparse
import datetime as dt
import hashlib
import json
import math
import os
import pathlib
import re
import stat

from peer_process import MAX_BYTES, MAX_SECONDS, MAX_THREADS, MAX_GAP, cpu_counters
from resource_observer import process_identity, process_cpu, cpu_intervals, softnet_delta, pressure_delta

MAX_ROWS = 1801
MAX_WAITS = 4096
ERROR_KEYS = ('error','recoveryError','watchdogError','provenanceError','logCaptureErrors','lcpCaptureErrors','peerCaptureErrors')
INTERVAL_DEFINITIONS = dict(
    processAndThreadCpuScope='one logical CPU; multithreaded process may exceed 100%; do not add parent and threads',
    hostCpuScope='cpu means all online CPUs; cpuN means logical CPU N',
    hostCpuTiming='mean over this sample interval, not an instantaneous peak')


def summary_bytes(result):
    body = (json.dumps(result,separators=(',',':'),allow_nan=False)+'\n').encode('utf-8')
    if len(body) > MAX_BYTES: raise ValueError('peer summary exceeds bounded output')
    return body


def compact_cpu_descriptions(item):
    # These descriptions depend only on the view/key, never measured counters.
    # Schema 2 records them once; all raw inputs and measured values remain.
    views = [item['process']['cpuInterval'],*[thread['cpuInterval'] for thread in item['threads']]]
    for view in views:
        if view is not None: view.pop('scope',None)
    for view in (item['host'].get('cpuInterval') or {}).values():
        view.pop('scope',None); view.pop('timing',None)


def integer(value, low=0, high=2**63-1):
    return type(value) is int and low <= value <= high


def finite(value, low=0, high=MAX_SECONDS):
    return type(value) in (int,float) and math.isfinite(value) and low <= value <= high


def no_links(path):
    path = pathlib.Path(os.path.abspath(path))
    if any(part.is_symlink() for part in (path,*path.parents)): raise ValueError('symlink evidence/output refused')
    return path


def stamp(value):
    return (value.st_dev,value.st_ino,value.st_size,value.st_mtime_ns,value.st_ctime_ns)


def read_file(path):
    path = no_links(path)
    with os.fdopen(os.open(path,os.O_RDONLY|getattr(os,'O_NOFOLLOW',0)),'rb') as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_BYTES:
            raise ValueError('regular evidence within 32 MiB required')
        body = stream.read(MAX_BYTES+1)
        if len(body) != before.st_size or stamp(before) != stamp(os.fstat(stream.fileno())):
            raise ValueError('evidence changed while reading')
    if stamp(before) != stamp(path.lstat()): raise ValueError('evidence path identity changed')
    return body,dict(path=str(path),bytes=len(body),sha256=hashlib.sha256(body).hexdigest(),identity=stamp(before))


def decode(body):
    def pairs(items):
        value = {}
        for key,item in items:
            if key in value: raise ValueError('duplicate JSON key')
            value[key] = item
        return value
    def invalid(value): raise ValueError('nonfinite JSON number')
    return json.loads(body.decode('utf-8'),object_pairs_hook=pairs,parse_constant=invalid)


def errors(value):
    return isinstance(value,list) and all(isinstance(item,str) and len(item) <= 4096 for item in value)


def peer_identity(value):
    if (not isinstance(value,dict) or not integer(value.get('pid'),1) or not integer(value.get('parent'))
            or not isinstance(value.get('start'),str) or not value['start'].isdigit()
            or not isinstance(value.get('bootId'),str) or not 1 <= len(value['bootId']) <= 128):
        raise ValueError('pinned peer identity malformed')
    argv = value.get('argv')
    if not isinstance(argv,list) or len(argv) != 6 or any(not isinstance(item,str) for item in argv):
        raise ValueError('pinned peer argv malformed')
    path = pathlib.PurePosixPath(argv[0])
    if len(path.parents) < 4: raise ValueError('pinned peer executable path malformed')
    work = path.parents[3]
    if (not path.is_absolute() or '..' in path.parts or work.name != 'work' or work.parent.name != 'bm-rig'
            or argv != [str(work/'accel-ppp/build/accel-pppd/accel-pppd'),'-d','-c',str(work/'accel-ppp.conf'),'-p',str(work/'accel-pppd.pid')]):
        raise ValueError('pinned peer is outside isolated bm-rig command')
    for name in ['executable','config','pidfile']:
        values = value.get(name)
        if not isinstance(values,list) or len(values) != 5 or any(not integer(item) for item in values):
            raise ValueError('pinned peer file identity malformed')
    for name in ['exeSha256','configSha256']:
        if not isinstance(value.get(name),str) or not re.fullmatch(r'[0-9a-f]{64}',value[name]):
            raise ValueError('pinned peer input hash malformed')
    return dict(pid=value['pid'],start=value['start'],bootId=value['bootId'],
        exeSha256=value['exeSha256'],configSha256=value['configSha256'])


def proc_stat(raw, expected_pid=None, expected_start=None):
    if raw is None: return None
    if not isinstance(raw,str): raise ValueError('proc stat must be raw text or unread null')
    pid,start = process_identity(raw)
    fields = raw.rsplit(')',1)[1].split()
    try: ticks = [int(fields[index]) for index in [11,12,21]]
    except (ValueError,IndexError): raise ValueError('proc CPU/RSS counters malformed')
    if min(ticks) < 0 or (expected_pid is not None and pid != expected_pid) or (expected_start is not None and start != int(expected_start)):
        raise ValueError('proc identity/counters differ from pinned peer')
    return dict(pid=pid,start=start,rssPages=ticks[2])


def sched(raw):
    if raw is None: return None
    if not isinstance(raw,str): raise ValueError('schedstat malformed')
    try: values = [int(value) for value in raw.split()]
    except ValueError: raise ValueError('schedstat malformed')
    if len(values) != 3 or min(values) < 0: raise ValueError('schedstat malformed')
    return values


def record(row,capture,pinned):
    required = {'observedAtNs','elapsedSeconds','errors','clock','ticksPerSecond','cpu','memory','softnet','pressure',
                'stat','limits','threads','fdCount','observerMs'}
    if not isinstance(row,dict) or not required <= row.keys() or row.keys()-required-{'intervalSeconds'}:
        raise ValueError('peer sample fields malformed; unexpected paths/payload refused')
    if (not integer(row['observedAtNs'],1) or not finite(row['elapsedSeconds'],high=capture['maxSeconds'])
            or not errors(row['errors']) or row['clock'] != capture['clock'] or not integer(row['ticksPerSecond'],1,1000000)
            or not integer(row['fdCount'],0,65536) or (row['observerMs'] is not None and not finite(row['observerMs'],high=MAX_SECONDS*1000))
            or not isinstance(row['threads'],list) or len(row['threads']) > MAX_THREADS):
        raise ValueError('peer sample time/limits malformed')
    if 'intervalSeconds' in row and not finite(row['intervalSeconds'],low=-MAX_SECONDS):
        raise ValueError('peer recorded interval malformed')
    for name in ['cpu','memory','softnet','stat','limits']:
        if row[name] is not None and not isinstance(row[name],str): raise ValueError('peer raw counter malformed')
    if not isinstance(row['pressure'],dict) or set(row['pressure']) != {'cpu','memory','io'}:
        raise ValueError('peer pressure fields malformed')
    if any(value is not None and not isinstance(value,str) for value in row['pressure'].values()):
        raise ValueError('peer pressure raw counters malformed')
    proc_stat(row['stat'],pinned['pid'],pinned['start'])
    if row['cpu'] is not None: cpu_counters(row['cpu'])
    if row['softnet'] is not None: softnet_delta(row['softnet'],row['softnet'])
    tids = set()
    for thread in row['threads']:
        if (not isinstance(thread,dict) or set(thread) != {'tid','stat','schedstat','wchan','stack'}
                or not integer(thread['tid'],1) or thread['tid'] in tids): raise ValueError('peer thread row malformed/duplicated')
        tids.add(thread['tid']); proc_stat(thread['stat'],thread['tid']); sched(thread['schedstat'])
        if any(thread[name] is not None and not isinstance(thread[name],str) for name in ['wchan','stack']):
            raise ValueError('peer kernel wait fields malformed')
    return row


def range_add(ranges,name,value):
    if value is None: return
    previous = ranges.get(name)
    ranges[name] = dict(min=min(previous['min'],value),max=max(previous['max'],value)) if previous else dict(min=value,max=value)


def summarize_rows(rows,pinned):
    timeline,waits,wait_ids,ranges,thread_ranges,all_errors = [],[],{}, {},{},[]
    if not rows: all_errors.append(dict(sample=None,elapsedSeconds=None,error='no retained peer samples'))
    previous = None
    for number,row in enumerate(rows):
        issues = list(row['errors'])
        interval = None if previous is None else row['elapsedSeconds']-previous['elapsedSeconds']
        item = dict(sample=number,rawLine=number+1,observedAtNs=row['observedAtNs'],elapsedSeconds=row['elapsedSeconds'],intervalSeconds=interval,
            gap=interval is not None and (interval <= 0 or interval > MAX_GAP),fdCount=row['fdCount'],
            process=dict(statRaw=row['stat'],rssPages=(proc_stat(row['stat']) or {}).get('rssPages'),cpuInterval=None),
            threads=[],host=dict(cpuRaw=row['cpu'],pressureRaw=row['pressure'],softnetRaw=row['softnet']),errors=issues)
        range_add(ranges,'fdCount',row['fdCount']); range_add(ranges,'rssPages',item['process']['rssPages'])
        if item['gap']: issues.append('sample interval gap/clock invalid; retained interval is an average only')
        if interval is not None and 'intervalSeconds' in row and not math.isclose(interval,row['intervalSeconds'],abs_tol=1e-6):
            issues.append('recorded sample interval differs from retained timeline')
        if not row['threads']: issues.append('no retained peer thread counters/waits')
        if row['observerMs'] is None or any(row[name] is None for name in ['cpu','memory','softnet','stat','limits']):
            issues.append('required host/process counter unread')
        limit = re.search(r'^Max open files\s+(\S+)\s+(\S+)\s+files\s*$',row['limits'] or '',re.M)
        item['fdLimits'] = dict(soft=limit[1],hard=limit[2]) if limit else None
        if not limit: issues.append('FD limits unread/unrecognized')

        def calculate(function,*args):
            try: return function(*args)
            except (ValueError,TypeError,AttributeError,IndexError,OverflowError) as error:
                issues.append(type(error).__name__+': '+str(error)); return None

        # PSI availability belongs to each retained row, including a singleton;
        # an interval delta below cannot establish that the first row was read.
        pressure_read = calculate(pressure_delta,row['pressure'],row['pressure'])
        if pressure_read is not None:
            for resource,value in pressure_read.items():
                if not value['read']: issues.append(resource+' pressure unread/unrecognized')
        if previous is not None:
            if row['ticksPerSecond'] != previous['ticksPerSecond']: issues.append('host tick frequency changed')
            else:
                item['process']['cpuInterval'] = calculate(process_cpu,previous['stat'],row['stat'],interval*1000,row['ticksPerSecond'])
            item['host'].update(cpuInterval=calculate(cpu_intervals,previous['cpu'],row['cpu']),
                softnetInterval=calculate(softnet_delta,previous['softnet'],row['softnet']),
                pressureInterval=calculate(pressure_delta,previous['pressure'],row['pressure']))
            pressure = item['host']['pressureInterval']
            if pressure is not None and any(not value['read'] for value in pressure.values()): issues.append('host pressure unread/reset')
            if {t['tid'] for t in row['threads']} != {t['tid'] for t in previous['threads']}:
                issues.append('thread set changed; no inferred continuity across missing samples')
        rate = item['process']['cpuInterval']
        range_add(ranges,'processPercentOfOneCpu',rate['percentOfOneCpu'] if rate else None)
        old = {thread['tid']:thread for thread in previous['threads']} if previous else {}
        for thread in sorted(row['threads'],key=lambda value:value['tid']):
            ident = proc_stat(thread['stat'],thread['tid'])
            key = (thread['tid'],ident['start'] if ident else None)
            waits_key = (*key,thread['wchan'],thread['stack'])
            if waits_key not in wait_ids:
                if len(waits) >= MAX_WAITS: raise ValueError('unique kernel wait summary exceeds bound')
                wait_ids[waits_key] = len(waits)
                waits.append(dict(id=len(waits),tid=key[0],start=key[1],wchan=thread['wchan'],stack=thread['stack'],samples=0,
                    firstElapsedSeconds=row['elapsedSeconds'],lastElapsedSeconds=row['elapsedSeconds']))
            wait = waits[wait_ids[waits_key]]; wait['samples'] += 1; wait['lastElapsedSeconds'] = row['elapsedSeconds']
            measured = dict(tid=key[0],start=key[1],statRaw=thread['stat'],schedstatRaw=thread['schedstat'],
                cpuInterval=None,schedInterval=None,waitState=wait['id'])
            if any(thread[name] is None for name in ['stat','schedstat','wchan','stack']): issues.append('thread '+str(key[0])+' required counter/wait unread')
            before = old.get(key[0])
            if before is not None:
                before_ident = proc_stat(before['stat'],key[0])
                if ident is None or before_ident is None or ident['start'] != before_ident['start']:
                    issues.append('thread '+str(key[0])+' identity changed/unread; interval not merged')
                else:
                    if row['ticksPerSecond'] == previous['ticksPerSecond']:
                        measured['cpuInterval'] = calculate(process_cpu,before['stat'],thread['stat'],interval*1000,row['ticksPerSecond'])
                    a,b = sched(before['schedstat']),sched(thread['schedstat'])
                    if a is not None and b is not None and all(y >= x for x,y in zip(a,b)):
                        measured['schedInterval'] = dict(runNs=b[0]-a[0],waitNs=b[1]-a[1],timeslices=b[2]-a[2])
                    else: issues.append('thread '+str(key[0])+' schedstat unread/reset')
            group = thread_ranges.setdefault(key,dict(tid=key[0],start=key[1],ranges={}))
            rate = measured['cpuInterval']
            range_add(group['ranges'],'percentOfOneCpu',rate['percentOfOneCpu'] if rate else None)
            item['threads'].append(measured)
        all_errors.extend(dict(sample=number,elapsedSeconds=row['elapsedSeconds'],error=error) for error in issues)
        compact_cpu_descriptions(item)
        timeline.append(item); previous = row
    return dict(analysisComplete=not all_errors,analysisErrorCount=len(all_errors),analysisErrors=all_errors[:100],
        ranges=ranges,threadRanges=[thread_ranges[key] for key in sorted(thread_ranges,key=lambda key:(key[0],key[1] or -1))],
        waitStates=waits,timeline=timeline)


def summarize(run):
    run = no_links(run); body,report_input = read_file(run/'result.json'); report = decode(body)
    if not isinstance(report,dict) or not isinstance(report.get('finishedAt'),str): raise ValueError('finished cold report required')
    try: finished = dt.datetime.fromisoformat(report['finishedAt'])
    except ValueError: raise ValueError('finished cold timestamp malformed')
    if finished.tzinfo is None or type(report.get('complete')) is not bool or report.get('case') != 'cold-boots':
        raise ValueError('finished cold report malformed')
    if (report.get('target') != 'bm-scale-s500' or report.get('ssh') != '127.0.0.1:2222'
            or report.get('requestedLoad') != dict(wan=500,lan=1000)): raise ValueError('scale target/address/500-WAN/1000-client load required')
    if any(type(report['requestedLoad'][name]) is not int for name in ['wan','lan']):
        raise ValueError('integer reference load required')
    cycles = report.get('cycles')
    if not isinstance(cycles,list) or not 1 <= len(cycles) <= 3: raise ValueError('one to three cycles required')
    inputs,summaries = [report_input],[]
    for number,cycle in enumerate(cycles,1):
        capture = cycle.get('peerCapture') if isinstance(cycle,dict) else None
        if (not isinstance(capture,dict) or type(capture.get('complete')) is not bool or capture.get('maxBytes') != MAX_BYTES
                or not integer(capture.get('maxSeconds'),1,MAX_SECONDS) or not integer(capture.get('samples'),0,MAX_ROWS)
                or not integer(capture.get('bytes'),0,MAX_BYTES) or capture.get('maxThreads') != MAX_THREADS
                or not integer(capture.get('intervalSeconds'),1,1) or capture.get('maximumGapSeconds') != MAX_GAP
                or capture.get('clock') not in ['CLOCK_MONOTONIC_RAW','Windows performance counter']
                or not integer(capture.get('gaps'),0,MAX_ROWS) or not errors(capture.get('errors'))
                or not integer(capture.get('errorCount'),len(capture['errors']),1000000)):
            raise ValueError('peer capture limits/state malformed')
        pinned = peer_identity(capture.get('identity'))
        for name in ['stopped','identityUnchanged']:
            if name in capture and type(capture[name]) is not bool: raise ValueError('peer completion flag malformed')
        if capture['complete'] and (not capture.get('stopped') or not capture.get('identityUnchanged')
                or capture.get('endReason') != 'controller-stop' or not capture['samples'] or capture['errorCount'] or capture['gaps']):
            raise ValueError('peer completion contradicts retained metadata')
        artifact = capture.get('artifact'); name = artifact.get('file') if isinstance(artifact,dict) else None
        if (not isinstance(name,str) or not re.fullmatch(r'[a-zA-Z0-9_.-]+',name) or name in ['.','..']
                or not isinstance(artifact.get('sha256'),str) or not re.fullmatch(r'[0-9a-f]{64}',artifact['sha256'])
                or not integer(artifact.get('bytes'),0,MAX_BYTES)): raise ValueError('peer artifact path/hash malformed')
        raw,evidence = read_file(run/name); inputs.append(evidence)
        if evidence['sha256'] != artifact['sha256'] or evidence['bytes'] != artifact['bytes'] or evidence['bytes'] != capture['bytes']:
            raise ValueError('peer artifact hash/bytes differ')
        if raw and not raw.endswith(b'\n'): raise ValueError('truncated peer JSONL final row')
        lines = raw.splitlines()
        if len(lines) > MAX_ROWS or len(lines) != capture['samples']: raise ValueError('peer row budget/count differs')
        rows = [record(decode(line),capture,pinned) for line in lines]
        summary = summarize_rows(rows,pinned)
        restrictions = [] if capture['complete'] else ['Incomplete capture: retained intervals/waits do not describe the whole window.']
        if not summary['analysisComplete']: restrictions.append('Unread/reset/gap intervals are explicit; no interpolation or inferred zero.')
        summaries.append(dict(cycle=number,captureComplete=capture['complete'],captureErrors=capture['errors'],
            captureErrorCount=capture['errorCount'],captureGaps=capture['gaps'],endReason=capture.get('endReason'),
            captureIdentityUnchanged=capture.get('identityUnchanged'),pinnedIdentity=pinned,restrictions=restrictions,
            input=dict(file=name,bytes=evidence['bytes'],sha256=evidence['sha256']),**summary))
    for evidence in inputs:
        _,current = read_file(evidence['path'])
        if current != evidence: raise ValueError('evidence changed during analysis')
    result = dict(schema=2,complete=False,acceptance=False,causalityProof=False,absenceProof=False,diagnosticOnly=True,
        inputsUnchanged=True,target=report['target'],ssh=report['ssh'],requestedLoad=report['requestedLoad'],
        coldComplete=report['complete'],coldRestored=report.get('restored'),coldFinishedAt=report['finishedAt'],
        coldErrors={key:report[key] for key in ERROR_KEYS if key in report},run=str(run),reportSha256=report_input['sha256'],
        sourceSha256=hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
        limits=dict(maxBytesPerInput=MAX_BYTES,maxBytesOutput=MAX_BYTES,maxRowsPerCapture=MAX_ROWS,maxCycles=3,maxThreads=MAX_THREADS,maxWaitStates=MAX_WAITS),
        intervalDefinitions=INTERVAL_DEFINITIONS,
        rawReference='timeline.rawLine is the one-based JSONL line in cycle.input.file, pinned by its bytes and sha256',
        limitations=['Process and thread CPU are overlapping separate views; never sum them.',
            'CPU percentages are interval means of one logical CPU; process CPU can exceed100%.',
            'RSS is pages; capture did not pin page size, so bytes are not inferred.',
            'schedstat run/wait are nanoseconds; wait means runnable scheduling delay, not time sleeping in a kernel wait.',
            'Kernel stack/wchan observations are sampled states, not a userspace stack or proof of a cleanup cause.',
            'Host read wall timestamps permit LCP/log correlation but are not kernel event timestamps.',
            'Pinned executable/config hashes are recorded provenance; offline analysis does not re-read the host.'],cycles=summaries)
    summary_bytes(result)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run',required=True); parser.add_argument('--out',required=True)
    args = parser.parse_args(argv); output,run = no_links(args.out),no_links(args.run)
    if output.exists() or output.is_relative_to(pathlib.Path(__file__).resolve().parent.parent) or output.is_relative_to(run):
        parser.error('new external output outside source and input run required')
    try:
        result = summarize(run)
        body = summary_bytes(result)
    except (ValueError,OSError,UnicodeError) as error: parser.error(str(error))
    with os.fdopen(os.open(output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'wb') as stream: stream.write(body)
    print(json.dumps(dict(output=str(output),cycles=len(result['cycles']),acceptance=False)))
    return 0


if __name__ == '__main__': raise SystemExit(main())
