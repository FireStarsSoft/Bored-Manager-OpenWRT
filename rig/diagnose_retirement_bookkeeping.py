"""Bounded HOST-only cost of frozen source guards and CLOSED plan bookkeeping.

This never prepares, executes or inspects a live client namespace. A result is
current diagnostic evidence, not an explanation of a historical termination.
"""
import argparse
import ast
import copy
import hashlib
import json
import math
import os
import pathlib
import re
import signal
import stat
import sys
import time
import types

PER_ARTIFACT = 8 << 20
TOTAL_ARTIFACTS = 32 << 20
COUNTS = (1, 10, 100)


def need(value, message):
    if not value:
        raise ValueError('retirement bookkeeping diagnosis: ' + message)


def selected(body, names, scope, filename):
    nodes = [n for n in ast.parse(body).body
             if isinstance(n, ast.FunctionDef) and n.name in names]
    need({n.name for n in nodes} == set(names), 'exact consumed function bodies')
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(filename), 'exec'), scope)


def source_bundle(source, manifest_file, manifest_sha):
    """Original captured-manifest preimport guard, then captured-byte modules."""
    source, manifest_file = pathlib.Path(source), pathlib.Path(manifest_file)
    need(manifest_file == source.parent/'source-hashes.json', 'co-located manifest')
    with manifest_file.open('rb') as stream:raw = stream.read(PER_ARTIFACT+1)
    need(len(raw) <= PER_ARTIFACT and hashlib.sha256(raw).hexdigest() == manifest_sha,
         'explicit immutable source manifest SHA')
    manifest = json.loads(raw)
    bodies = {}
    for name in ('transport_clients.py', 'host_underlay.py', 'vm_boot.py',
                 'decision_session.py', 'resource_observer.py', 'rig_runner.py'):
        with (source/'rig'/name).open('rb') as stream:body = stream.read((32 << 20)+1)
        need(len(body) <= 32 << 20, 'bounded consumed source body '+name)
        need(hashlib.sha256(body).hexdigest() == manifest['rig/'+name], 'consumed source body '+name)
        bodies[name] = body
    scope = dict(pathlib=pathlib, re=re, os=os, stat=stat, hashlib=hashlib, MAX_BYTES=32 << 20)
    selected(bodies['transport_clients.py'], {'_retirement_need', '_retirement_sources'},
             scope, source/'rig/transport_clients.py')
    opening = scope['_retirement_sources'](source, manifest)
    selected(bodies['vm_boot.py'], {'regular_file'}, scope, source/'rig/vm_boot.py')
    selected(bodies['host_underlay.py'], {'path_no_links', 'read_file'}, scope, source/'rig/host_underlay.py')
    read_file = scope['read_file']
    manifest_body, manifest_pin = read_file(manifest_file, PER_ARTIFACT)
    need(manifest_body == raw, 'captured manifest native/body correspondence')
    for name, body in bodies.items():
        need(read_file(source/'rig'/name, 32 << 20)[0] == body, 'consumed native/body opening '+name)
    codec = types.ModuleType('captured_retirement_codec')
    codec.__file__ = str(source/'rig/transport_clients.py')
    exec(compile(bodies['transport_clients.py'], codec.__file__, 'exec'), codec.__dict__)
    ds = types.ModuleType('captured_decision_session')
    ds.__file__ = str(source/'rig/decision_session.py')
    exec(compile(bodies['decision_session.py'], ds.__file__, 'exec'), ds.__dict__)
    observer = types.ModuleType('resource_observer');observer.math = math
    selected(bodies['resource_observer.py'], {'process_identity', 'process_cpu'},
             observer.__dict__, source/'rig/resource_observer.py')
    save_scope = dict(json=json, os=os)
    selected(bodies['rig_runner.py'], {'save_json'}, save_scope, source/'rig/rig_runner.py')
    def guard():
        need(read_file(manifest_file, PER_ARTIFACT)[1] == manifest_pin, 'manifest native/body drift')
        current = scope['_retirement_sources'](source, manifest)
        need(current == opening, 'full source native/body/membership drift')
        return current
    return dict(codec=codec, ds=ds, observer=observer, read_file=read_file,
                save_json=save_scope['save_json'], guard=guard, opening=opening,
                manifest=manifest_pin, source=source)


class Writer:
    """Fixed per-file cap and disjoint supervisor/worker aggregate reservations."""
    def __init__(self, root, bundle, aggregate):
        need(type(aggregate) is int and 0 < aggregate <= TOTAL_ARTIFACTS, 'finite artifact reservation')
        self.root, self.bundle, self.aggregate, self.used = pathlib.Path(root), bundle, aggregate, 0

    def write(self, name, value):
        need(re.fullmatch(r'[a-z][a-z0-9-]*\.json', name) is not None, 'fixed safe report name')
        body = self.bundle['codec']._retirement_json_bounded(value, PER_ARTIFACT)
        need(self.used+len(body) <= self.aggregate, 'aggregate retained artifact budget')
        path = self.root/name
        need(not path.is_symlink() and not path.with_suffix('.tmp').exists(), 'exclusive report attachment')
        self.used += len(body)  # Failed publication consumes its reservation too.
        self.bundle['save_json'](path, value, compact=True)
        actual, pin = self.bundle['read_file'](path, PER_ARTIFACT)
        need(len(actual) == len(body), 'actual serialized size matches preflight')
        return pin


def decode_full_plan(raw, expected_sha, codec):
    need(type(raw) is bytes and hashlib.sha256(raw).hexdigest() == expected_sha, 'exact CLOSED plan SHA')
    plan = codec.retirement_plan_decode(raw)  # Exactly one full decode per worker.
    need(codec._retirement_plan_domain(plan) == 1000, 'full original1000 plan, no prefix derivative')
    return plan


def measure(plan, counts, bundle, report, writer, clock=time.monotonic, cpu=time.process_time):
    need(type(counts) is list and counts and len(counts) <= 3 and
         counts == sorted(set(counts)) and all(type(n) is int and n in COUNTS for n in counts),
         'ordered unique1/10/100 diagnostic iteration counts')
    need(bundle['codec']._retirement_plan_domain(plan) == 1000, 'complete plan retained throughout')
    for count in counts:
        group = dict(iterations=count, completed=0, complete=False, samples=[])
        report['groups'].append(group)
        for index in range(count):
            report['active'] = dict(group=count, iteration=index+1, stage='source-guard')
            writer.write('progress.json', dict(groups=report['groups'], active=report['active']))
            start, begin_cpu = clock(), cpu()
            bundle['guard']()
            guard_end, guard_cpu = clock(), cpu()
            report['active']['stage'] = 'full-plan-copy-equality'
            cloned = copy.deepcopy(plan)
            need(bundle['codec']._retirement_equal(plan, cloned), 'full plain bookkeeping equality')
            need(bundle['codec']._retirement_plan_domain(cloned) == 1000, 'bookkeeping preserved all slots')
            end, end_cpu = clock(), cpu()
            group['samples'].append(dict(iteration=index+1, sourceGuardSeconds=guard_end-start,
                bookkeepingSeconds=end-guard_end, processCPUSeconds=end_cpu-begin_cpu,
                sourceGuardCPUSeconds=guard_cpu-begin_cpu))
            group['completed'] += 1
        group['complete'] = True
    report['active'] = None


def worker(args, bundle):
    report = dict(schema=1, complete=False, scope='HOST full source guard/full CLOSED plan bookkeeping only',
        groups=[], active=None, errors=[], closingErrors=[], fullPlanDecodes=0,
        VMContacted=False, namespaceInspected=False, mutationAttempted=False,
        historicalTerminationCause=None, sourceManifest=bundle['manifest'])
    writer = Writer(args.out, bundle, 24 << 20)
    primary, plan_pin = None, None
    try:
        raw, plan_pin = bundle['read_file'](args.plan, PER_ARTIFACT)
        plan = decode_full_plan(raw, args.plan_sha256, bundle['codec'])
        report.update(fullPlanDecodes=1, plan=plan_pin, planSlots=1000,
                      affected=len(plan['identities']['affected']))
        measure(plan, args.iterations, bundle, report, writer)
        report['complete'] = True
    except BaseException as error:
        primary = error;report['errors'].append(type(error).__name__+': '+str(error))
    finally:
        for name, check in [('source', bundle['guard']),
                            ('plan', lambda: need(bundle['read_file'](args.plan, PER_ARTIFACT)[1] == plan_pin, 'plan native/body closing drift'))]:
            if name == 'plan' and plan_pin is None:
                report['planClosingEqual'] = None
                report['planClosingUnavailable'] = 'opening plan identity unavailable'
                continue
            try:check();report[name+'ClosingEqual'] = True
            except BaseException as error:report['closingErrors'].append(name+': '+type(error).__name__+': '+str(error));report[name+'ClosingEqual'] = False
        report['complete'] = report['complete'] and not report['closingErrors']
        report['retainedBudgetUsed'] = writer.used
        try:writer.write('worker-result.json', report)
        except BaseException as error:
            if primary is not None:
                primary.add_note('worker final publication failed: '+type(error).__name__+': '+str(error))
                raise primary from error
            raise
    if primary is not None:raise primary
    need(report['complete'], 'worker closing refused')
    return report


def supervise(args, bundle, argv):
    record = {}
    report = dict(schema=1, complete=False, scope='HOST-only bounded bookkeeping diagnosis',
        command=record, worker=None, errors=[], closingErrors=[], VMContacted=False,
        namespaceInspected=False, mutationAttempted=False, historicalTerminationCause=None,
        bounds=dict(wallSeconds=100, commandSeconds=90, CPUSeconds=30, addressSpaceBytes=1 << 30,
                    perArtifactBytes=PER_ARTIFACT, aggregateBytes=TOTAL_ARTIFACTS,
                    supervisorReservationBytes=(8 << 20)-32768, workerReservationBytes=24 << 20,
                    rawStreamReservationBytes=32768))
    writer = Writer(args.out, bundle, (8 << 20)-32768)
    primary = None
    previous = sys.modules.get('resource_observer');sys.modules['resource_observer'] = bundle['observer']
    try:
        bundle['ds'].bounded_command(argv, timeout=90, stdout_cap=16384, stderr_cap=16384,
            record=record, on_record=lambda unused: writer.write('command.json', record),
            out_dir=pathlib.Path(args.out), label='bookkeeping', aggregate_cap=32768,
            resource_telemetry=True)
    except BaseException as error:
        primary = error
        report['errors'].append(type(error).__name__+': '+str(error))
    finally:
        if previous is None:sys.modules.pop('resource_observer', None)
        else:sys.modules['resource_observer'] = previous
        try:
            body, pin = bundle['read_file'](pathlib.Path(args.out)/'worker-result.json', PER_ARTIFACT)
            value = json.loads(body)
            need(value['fullPlanDecodes'] == 1 and value['planSlots'] == 1000 and
                 value['plan']['sha256'] == args.plan_sha256 and
                 [r['iterations'] for r in value['groups']] == args.iterations,
                 'worker retained full input/count correspondence')
            if value['complete']:
                need(not value['errors'] and not value['closingErrors'] and value['sourceClosingEqual'] and
                     value['planClosingEqual'] and all(r['complete'] and r['completed'] == r['iterations'] for r in value['groups']),
                     'complete worker requires all iteration/input/source closings')
            report['worker'] = dict(pin=pin, complete=value['complete'], fullPlanDecodes=value['fullPlanDecodes'],
                groups=[dict(iterations=r['iterations'], completed=r['completed'], complete=r['complete']) for r in value['groups']],
                errors=value['errors'], closingErrors=value['closingErrors'])
        except BaseException as error:report['closingErrors'].append('worker receipt unavailable: '+type(error).__name__+': '+str(error))
        try:bundle['guard']();report['sourceClosingEqual'] = True
        except BaseException as error:report['sourceClosingEqual'] = False;report['closingErrors'].append('source: '+type(error).__name__+': '+str(error))
        report['complete'] = not report['errors'] and not report['closingErrors'] and bool(report['worker']) and report['worker']['complete'] and record.get('cleanup') == dict(stopped=True, errors=[], pendingPid=None)
        try:writer.write('result.json', report)
        except BaseException as error:
            if primary is not None:
                primary.add_note('supervisor final publication failed: '+type(error).__name__+': '+str(error))
                raise primary from error
            raise
    return report


def parse(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source-root', 'manifest', 'manifest-sha256', 'plan', 'plan-sha256', 'out'):
        parser.add_argument('--'+name, required=True)
    parser.add_argument('--iterations', nargs='+', type=int, choices=COUNTS, default=list(COUNTS))
    parser.add_argument('--worker', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    for digest in (args.manifest_sha256, args.plan_sha256):
        need(re.fullmatch('[a-f0-9]{64}', digest) is not None, 'explicit immutable input SHA')
    need(args.iterations == sorted(set(args.iterations)), 'ordered unique diagnostic counts')
    return args


def main(argv=None):
    arguments = list(sys.argv[1:] if argv is None else argv)
    args = parse(arguments)
    need(sys.platform == 'linux' and sys.flags.isolated and sys.dont_write_bytecode, 'Linux isolated no-bytecode caller')
    import resource
    resource.setrlimit(resource.RLIMIT_CPU, (30, 30));resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30));resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    def expired(unused, frame):raise TimeoutError('original100-second bookkeeping fence')
    signal.signal(signal.SIGALRM, expired);signal.alarm(100);os.umask(0o077)
    source = pathlib.Path(args.source_root)
    need(pathlib.Path(__file__).resolve() == source/'rig/diagnose_retirement_bookkeeping.py', 'actual caller belongs to frozen source')
    bundle = source_bundle(source, pathlib.Path(args.manifest), args.manifest_sha256)
    out = bundle['read_file'].__globals__['path_no_links'](args.out)
    need(not out.is_relative_to(source) and not pathlib.Path(args.plan).is_relative_to(out), 'separate owned output')
    args.out = out
    if args.worker:
        need(out.is_dir() and stat.S_IMODE(out.stat().st_mode) == 0o700 and out.stat().st_uid == os.geteuid(), 'existing private supervisor output')
        need(not any((out/name).exists() for name in ('progress.json','worker-result.json','result.json')), 'worker starts with no prior diagnostic reports')
        report = worker(args, bundle)
    else:
        need(not out.exists(), 'fresh private output');out.mkdir(mode=0o700, parents=True)
        command = [sys.executable, '-I', '-B', str(pathlib.Path(__file__).resolve()), *arguments, '--worker']
        report = supervise(args, bundle, command)
    signal.alarm(0)
    print(json.dumps(dict(complete=report['complete'], output=str(out), VMContacted=False,
                         historicalTerminationCause=None)))
    return 0 if report['complete'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
