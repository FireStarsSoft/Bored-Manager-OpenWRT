#!/usr/bin/env python3
"""Compare pinned captured states offline; a completed diff need not be restored."""
import argparse
import datetime as dt
import json
import time

from compare_state import RIG, compare, decode, no_links, read_file, recheck, source_pins, write_file


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('before', 'after'):
        parser.add_argument('--'+name, required=True)
        parser.add_argument('--'+name+'-sha256', required=True)
    parser.add_argument('--ready-sessions', help='optional complete uncapped one-page WAN readiness capture')
    parser.add_argument('--ready-sessions-sha256')
    parser.add_argument('--wan', type=int, default=500)
    parser.add_argument('--lan', type=int, default=1000)
    parser.add_argument('--out', required=True, help='NEW private evidence directory outside the source repository')
    args = parser.parse_args(argv)
    if not 1 <= args.wan <= 500 or not 1 <= args.lan <= 1000:
        parser.error('reference WAN1..500 and clients1..1000 required')
    if bool(args.ready_sessions) != bool(args.ready_sessions_sha256):
        parser.error('readiness input and exact SHA-256 must be paired')
    out = no_links(args.out)
    if out.is_relative_to(RIG.parent) or out.exists() or not out.parent.is_dir():
        parser.error('NEW private output directory with existing parent required')
    started = time.perf_counter()
    report = dict(schema=1, case='offline-reference-state-comparison', complete=False, acceptance=False,
        strictRestored=None, workloadVerified=False, guestBootQualified=False, liveReads=False,
        scope='captured state comparison only; no DHCP, persisted sticky, traffic or live recovery proof',
        requestedLoad=dict(wan=args.wan, lan=args.lan), inputs={}, toolSources={},
        inputsUnchanged=None, sourceUnchanged=None, comparisonValid=False, comparison=None,
        startedAt=dt.datetime.now(dt.timezone.utc).isoformat())
    out.mkdir(mode=0o700)
    try:
        report['toolSources'] = source_pins()
        raw, decoded = {}, {}
        names = ('before', 'after', 'ready-sessions') if args.ready_sessions else ('before', 'after')
        for name in names:
            body, pin = read_file(getattr(args, name.replace('-', '_')), getattr(args, name.replace('-', '_')+'_sha256'))
            report['inputs'][name] = pin; raw[name] = body; decoded[name] = decode(body)
        report['comparison'] = compare(decoded['before'], decoded['after'], args.wan, args.lan, decoded.get('ready-sessions'))
        report['strictRestored'] = report['comparison']['strictColdRestoration']['restored']
        for name, body in raw.items(): write_file(out/(name+'.json'), body)
        try:
            recheck(report['inputs'].values()); report['inputsUnchanged'] = True
        except (ValueError, OSError):
            report['inputsUnchanged'] = False
            raise
        try:
            recheck(report['toolSources'].values()); report['sourceUnchanged'] = True
        except (ValueError, OSError):
            report['sourceUnchanged'] = False
            raise
        report['complete'] = True
        report['comparisonValid'] = True
    except (ValueError, TypeError, KeyError, OSError, UnicodeError, RecursionError) as error:
        report['error'] = type(error).__name__+': '+str(error)
        report['strictRestored'] = None
    report['finishedAt'] = dt.datetime.now(dt.timezone.utc).isoformat()
    report['machineElapsedSeconds'] = time.perf_counter()-started
    try:
        write_file(out/'result.json', (json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False)+'\n').encode())
    except (ValueError, OSError) as error:
        print(json.dumps(dict(complete=False, acceptance=False, error=report.get('error'), saveError=str(error))))
        return 1
    print(json.dumps(dict(complete=report['complete'], strictRestored=report['strictRestored'], acceptance=False,
                         result=str(out/'result.json'), error=report.get('error'))))
    return 0 if report['complete'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
