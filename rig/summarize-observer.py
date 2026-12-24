#!/usr/bin/env python3
"""Correlate retained slow-pass observations with guest/host resource samples.

Read-only analysis. Resource windows include neighboring passes and observer
cost; they are context, never the CPU time of an individual slow pass.
"""
import argparse
import datetime as dt
import json
import math
import pathlib
import re

from pass_observer import analyze
from rig_cases import RIG
from rig_runner import fingerprint, save_json, source_hashes
from throughput import cpu_load
from resource_observer import cpu_intervals


def proc_stat(raw):
    if not isinstance(raw,str) or ')' not in raw:raise ValueError('process stat unread')
    pid=raw.split(' ',1)[0];parts=raw.rsplit(')',1)[1].split()
    if not pid.isdigit() or len(parts)<22:raise ValueError('process identity unread')
    try:return dict(pid=int(pid),start=int(parts[19]),user=int(parts[11]),system=int(parts[12]),
                    minorFaults=int(parts[7]),majorFaults=int(parts[9]))
    except ValueError:raise ValueError('process counters unread')


def proc_delta(before,after):
    a,b=proc_stat(before),proc_stat(after)
    if (a['pid'],a['start'])!=(b['pid'],b['start']):raise ValueError('process restarted')
    delta={key:b[key]-a[key] for key in ['user','system','minorFaults','majorFaults']}
    if min(delta.values())<0:raise ValueError('process counters reset')
    return dict(pid=a['pid'],start=a['start'],delta=delta,
                unit='CPU ticks as recorded; USER_HZ not assumed; not isolated pass CPU time')


def pressure_delta(before,after):
    if isinstance(before, dict): before = before.get('cpu')
    if isinstance(after, dict): after = after.get('cpu')
    def total(raw):
        hit=re.search(r'^some .*\btotal=([0-9]+)$',raw or '',re.M)
        return int(hit[1]) if hit else None
    a,b=total(before),total(after)
    if a is None or b is None:return dict(read=False,reason='CPU pressure not available in both observations')
    if b<a:raise ValueError('pressure counter reset')
    return dict(read=True,someStallMicroseconds=b-a,
                scope='time at least one task waited for CPU; not a per-process delay')


def context(guest,host):
    summary=analyze(guest);samples=guest[1:-1]
    if len(host)<2:raise ValueError('host observations missing')
    times=[dt.datetime.fromisoformat(row['at']).timestamp() for row in host]
    for left,right in zip(host,host[1:]):
        if right['monotonic']<=left['monotonic']:raise ValueError('host monotonic observations reordered')
    if any(b<=a for a,b in zip(times,times[1:])):raise ValueError('host wall observations reordered')
    clock_skew=max(abs((b-a)-(host[i+1]['monotonic']-host[i]['monotonic'])) for i,(a,b) in enumerate(zip(times,times[1:])))
    if clock_skew>1:raise ValueError('host wall/monotonic clock discontinuity')
    events=[]
    for event in summary['events']:
        index=event['index'];current=samples[index];duration=event.get('exactSinglePassMs')
        span=duration if isinstance(duration,(int,float)) and math.isfinite(duration) else 0
        start=current['monotonicMs']-span-2000
        end=current['monotonicMs']+current['observerMs']+1000
        left=next((row for row in reversed(samples[:index]) if row['monotonicMs']<=start),None)
        right=next((row for row in samples[index+1:] if row['monotonicMs']>=end),None)
        row=dict(event=event,complete=False,causalAttribution=False)
        events.append(row)
        if left is None or right is None:
            row['problem']='neighboring guest resource window is truncated';continue
        begin=float(left['at']);finish=float(right['at'])+float(right['observerMs'])/1000+1
        hleft=next((value for stamp,value in reversed(list(zip(times,host))) if stamp<=begin-1),None)
        hright=next((value for stamp,value in zip(times,host) if stamp>=finish),None)
        if hleft is None or hright is None:
            row['problem']='neighboring host window is truncated';continue
        row['guestWindow']=dict(firstIndex=left['index'],lastIndex=right['index'],
            cpuReadIntervalMs=right['monotonicMs']-left['monotonicMs'],
            processReadIntervalMs=right['monotonicMs']+right['observerMs']-left['monotonicMs']-left['observerMs'])
        row['guestCpu']=cpu_load(left['cpu'],right['cpu']);row['guestCpu']['scope']='neighboring CPU-read window, includes other processes and observer'
        try: row['guestCpuByCore']=dict(read=True,values=cpu_intervals(left['cpu'],right['cpu']))
        except ValueError as error: row['guestCpuByCore']=dict(read=False,reason=str(error))
        row['guestPressure']=pressure_delta(left.get('pressure'),right.get('pressure'))
        a={p['path']:p for p in left['processes']};b={p['path']:p for p in right['processes']}
        if set(a)!=set(b):raise ValueError('guest process scope changed')
        row['processes']=[]
        for path in sorted(a):
            rss=[]
            for value in [a[path],b[path]]:
                hit=re.search(r'^VmRSS:\s+(\d+)\s+kB$',value.get('status',''),re.M)
                rss.append(int(hit[1]) if hit else None)
            row['processes'].append(dict(path=path,**proc_delta(a[path]['stat'],b[path]['stat']),
                fdBefore=a[path]['fd'],fdAfter=b[path]['fd'],rssKiB=rss))
        row['hostWindow']=dict(firstAt=hleft['at'],lastAt=hright['at'],
            intervalMs=1000*(hright['monotonic']-hleft['monotonic']),
            alignment='approximate wall-clock context; guest epoch samples have one-second precision; cross-machine clock offset not independently measured')
        row['hostCpu']=cpu_load(hleft['cpu'],hright['cpu']);row['hostCpu']['scope']='neighboring host window, all host tasks'
        row['hostPressure']=pressure_delta(hleft.get('pressure'),hright.get('pressure'))
        row['qemu']=proc_delta(hleft['qemuStat'],hright['qemuStat'])
        row['complete']=True
    return dict(complete=summary['collectionComplete'] and all(row['complete'] for row in events),
        acceptance=False,analysis=summary,resourceContext=events,
        scope='correlation only; CPU/process samples are taken on opposite sides of RPC and use distinct window durations')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run',required=True);parser.add_argument('--out',required=True)
    args=parser.parse_args();run=pathlib.Path(args.run).resolve();out=pathlib.Path(args.out).resolve()
    if out.is_relative_to(RIG.parent) or out.exists():parser.error('new external output file required')
    files=[run/'guest.jsonl',run/'host.jsonl'];hashes={str(path):fingerprint(path) for path in files}
    rows=[[json.loads(line) for line in path.read_text().splitlines()] for path in files]
    report=context(*rows);report['inputs']=hashes;report['toolHashes']=source_hashes()
    report['inputsUnchanged']=all(fingerprint(path)==hashes[str(path)] for path in files)
    report['complete']=report['complete'] and report['inputsUnchanged'];save_json(out,report)
    print(json.dumps(dict(complete=report['complete'],events=len(report['resourceContext']),acceptance=False)))
    return 0 if report['complete'] else 1


if __name__=='__main__':raise SystemExit(main())
