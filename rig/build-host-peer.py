#!/usr/bin/env python3
"""Build/test one pinned host-peer SID patch offline; no install, peer or VM access.

New private Linux work and external evidence are required. Only the pppoe CMake
target and its private vlan-mon dependency are built. Existing build/source trees
stay unchanged. The resulting module is a separately reviewed host-rig trial.
"""
import argparse
import datetime as dt
import io
import json
import os
from pathlib import Path
import re
import resource
import signal
import shutil
import subprocess
import tarfile
import tempfile
import time

from peer_build import (COMMIT, MODULE, MODULE_SHA256, PATCH_SHA256, SOURCE_FILE, SOURCE_SHA256,
                        compatible, digest, elf_summary, file_hash, harness, input_manifest,
                        patch_source, validate_proof)
from rig_runner import save_json

PATCH = Path(__file__).with_name('patches')/'accel-ppp-sid-mask.patch'
ENVIRONMENT = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'SOURCE_DATE_EPOCH': '1789909200',
               'TZ': 'UTC', 'GIT_OPTIONAL_LOCKS': '0'}


def own_hashes():
    return {str(p): file_hash(p) for p in [Path(__file__).resolve(),
            Path(__file__).with_name('peer_build.py').resolve(), PATCH.resolve()]}


def limits():
    resource.setrlimit(resource.RLIMIT_AS, (1536*1024**2, 1536*1024**2))
    resource.setrlimit(resource.RLIMIT_CPU, (300, 300))
    resource.setrlimit(resource.RLIMIT_FSIZE, (16*1024**2, 16*1024**2))


def stop_group(process):
    """Stop only the process group created by this invocation."""
    result = dict(attempted=True, signals=[], leaderStopped=False, errors=[])
    try:
        try:
            os.killpg(process.pid, signal.SIGTERM); result['signals'].append('SIGTERM')
        except ProcessLookupError: pass
        try: process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL); result['signals'].append('SIGKILL')
            except ProcessLookupError: pass
            process.wait(timeout=5)
        # A descendant may ignore TERM after its leader exits. Kill only this
        # invocation's remaining group; a dead leader alone is not cleanup.
        try:
            os.killpg(process.pid, signal.SIGKILL); result['signals'].append('SIGKILL')
        except ProcessLookupError: pass
        result['leaderStopped'] = process.poll() is not None
    except Exception as error:
        result['errors'].append(type(error).__name__+': '+str(error))
    return result


def execute(argv, stdout, stderr, *, cwd=None, timeout=15, record=None, save=lambda: None):
    """Durable attempt identity and failure finalization for offline children."""
    row = record if record is not None else {}
    started = time.monotonic(); process = None; primary = None
    row.update(argv=list(map(str, argv)), timeoutSeconds=timeout, state='intent', exit=None,
        pid=None, timedOut=False, interrupted=False, cleanup=None,
        startedAt=dt.datetime.now(dt.timezone.utc).isoformat())
    try:
        save()
        process = subprocess.Popen(row['argv'], cwd=cwd, env=ENVIRONMENT, stdin=subprocess.DEVNULL,
            stdout=stdout, stderr=stderr, preexec_fn=limits, start_new_session=True)
        row.update(pid=process.pid, state='running'); save()
        row['exit'] = process.wait(timeout=timeout)
        row['state'] = 'exited'
    except BaseException as error:
        primary = error
        row.update(state='failed', error=type(error).__name__+': '+str(error),
            timedOut=isinstance(error, subprocess.TimeoutExpired),
            interrupted=isinstance(error, (KeyboardInterrupt, SystemExit)))
        if process is not None: row['cleanup'] = stop_group(process)
    finally:
        row['seconds'] = time.monotonic()-started
        row['finishedAt'] = dt.datetime.now(dt.timezone.utc).isoformat()
        if process is not None: row['exit'] = process.poll()
        try: save()
        except BaseException as error:
            row['finalizeError'] = type(error).__name__+': '+str(error)
            if primary is None: primary = error
    if primary is not None: raise primary
    return row['exit']


def read_command(argv, *, timeout=15, stdout_limit=8*1024**2, stderr_limit=1024**2):
    # File-backed child output is bounded by RLIMIT_FSIZE. The parent reads no
    # more than cap+1 bytes, so communicate() cannot grow its heap unboundedly.
    if (type(stdout_limit) is not int or not 0 < stdout_limit <= 8*1024**2
            or type(stderr_limit) is not int or not 0 < stderr_limit <= 1024**2):
        raise ValueError('invalid offline read output limits')
    with tempfile.TemporaryDirectory(prefix='bm-peer-read-') as directory:
        output, errors = Path(directory)/'stdout', Path(directory)/'stderr'
        with output.open('xb') as stdout, errors.open('xb') as stderr:
            exit_code = execute(argv, stdout, stderr, timeout=timeout)
        with output.open('rb') as stream: body = stream.read(stdout_limit+1)
        with errors.open('rb') as stream: error_body = stream.read(stderr_limit+1)
        if len(body) > stdout_limit or len(error_body) > stderr_limit:
            raise ValueError('offline read command exceeded output bound')
        if exit_code != 0: raise subprocess.CalledProcessError(exit_code, list(map(str, argv)))
        return body


def logged_command(argv, log, *, cwd, timeout, row, save, accepted=(0,)):
    """Retain partial log pins and elapsed time even when execution fails."""
    started = time.monotonic()
    row.update(log=str(log), logBytes=None, sha256=None, logStable=False)
    row.update(argv=list(map(str, argv)), timeoutSeconds=timeout, state='intent', exit=None,
        pid=None, timedOut=False, interrupted=False, cleanup=None,
        startedAt=dt.datetime.now(dt.timezone.utc).isoformat())
    primary = None
    try:
        save()
        with log.open('xb') as stream:
            exit_code = execute(argv, stream, subprocess.STDOUT, cwd=cwd, timeout=timeout, record=row, save=save)
        if exit_code not in accepted:
            raise RuntimeError(row['label']+' failed with exit '+str(exit_code))
        return exit_code, log
    except BaseException as error:
        primary = error
        row.update(state='failed', error=type(error).__name__+': '+str(error))
        raise
    finally:
        row.update(seconds=time.monotonic()-started, finishedAt=dt.datetime.now(dt.timezone.utc).isoformat())
        try:
            if log.is_file():
                row.update(logBytes=log.stat().st_size, sha256=file_hash(log),
                    # A killed leader does not prove every descendant has
                    # exited. Retain a partial-log pin, not a stability claim.
                    logStable=row.get('cleanup') is None)
            save()
        except BaseException as error:
            row['logFinalizeError'] = type(error).__name__+': '+str(error)
            if primary is None: raise


def regular(path):
    path = Path(path)
    if not path.is_absolute() or path.is_symlink() or path.resolve() != path or not path.is_file():
        raise ValueError('absolute regular nonredirected file required: '+str(path))
    return path


def new_paths(source, original_build, work, out):
    paths = [Path(p) for p in [source, original_build, work, out]]
    for path in paths:
        if not path.is_absolute() or path.resolve() != path:
            raise ValueError('absolute nonredirected paths required')
    source, original_build, work, out = paths
    if (not source.is_dir() or not original_build.is_dir() or work.exists() or out.exists()
            or str(work).startswith('/mnt/') or str(work).startswith(os.path.expanduser('~/bm-rig/'))
            or not work.parent.is_dir() or not out.parent.is_dir()):
        raise ValueError('existing inputs, new private Linux work and separate external evidence required')
    public = Path(__file__).resolve().parent.parent
    for a, b in [(work, source), (work, original_build), (out, source), (out, original_build),
                 (work, out), (out, public), (work, public)]:
        if a.is_relative_to(b) or b.is_relative_to(a): raise ValueError('overlapping build/input/evidence paths')
    if original_build.as_posix() != os.path.expanduser('~/bm-rig/work/accel-ppp/build'):
        raise ValueError('exact isolated original host-peer build required')
    return paths


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['source', 'original-build', 'work', 'out']: parser.add_argument('--'+name, required=True)
    parser.add_argument('--jobs', type=int, choices=[1, 2], default=1)
    args = parser.parse_args()
    if os.name != 'posix' or os.uname().machine != 'x86_64': parser.error('x86_64 Linux build required')
    source, original_build, work, out = new_paths(args.source, args.original_build, args.work, args.out)
    available = re.search(r'^MemAvailable:\s+(\d+) kB$', Path('/proc/meminfo').read_text(), re.M)
    if not available or int(available[1]) < 2*1024*1024: parser.error('at least 2 GiB available RAM required')
    if shutil.disk_usage(work.parent).free < 1024**3: parser.error('at least 1 GiB private build disk required')
    git = ['git', '-C', str(source)]
    if read_command(git+['rev-parse', 'HEAD']).decode().strip() != COMMIT:
        parser.error('pinned source commit required')
    original = read_command(git+['show', COMMIT+':'+SOURCE_FILE])
    if file_hash(source/SOURCE_FILE) != SOURCE_SHA256: parser.error('original source tree changed')
    patched = patch_source(original)
    patch = regular(PATCH.resolve()).read_bytes()
    if digest(patch) != PATCH_SHA256: parser.error('exact approved one-line patch required')
    cache = regular(original_build/'CMakeCache.txt').read_bytes()
    for required in ['CMAKE_BUILD_TYPE:STRING=Release', 'RADIUS:UNINITIALIZED=FALSE',
                     'SHAPER:UNINITIALIZED=FALSE', 'CMAKE_C_COMPILER:FILEPATH=/usr/bin/cc']:
        if required not in cache.decode(): parser.error('original CMake configuration differs')
    inputs = input_manifest(original_build)
    archive = read_command(git+['archive', '--format=tar', COMMIT])
    compiler = Path('/usr/bin/cc').resolve()
    version = read_command([compiler, '-dumpfullversion']).decode().strip()
    if version != '13.3.0': parser.error('original GCC13.3.0 required')
    work.mkdir(mode=0o700); out.mkdir(mode=0o700)
    report = dict(schema=1, case='host-peer-sid-build', complete=False, trialOnly=True,
        peerAccess=False, vmAccess=False, installed=False, startedAt=dt.datetime.now(dt.timezone.utc).isoformat(),
        toolHashes=own_hashes(), source=dict(commit=COMMIT, archiveSha256=digest(archive),
            originalPppoeSha256=digest(original), patchedPppoeSha256=digest(patched),
            originalSourcePath=str(out/'original-pppoe.c'), patchedSourcePath=str(out/'patched-pppoe.c')),
        patch=dict(file=str(out/'accel-ppp-sid-mask.patch'), sha256=digest(patch)),
        peerInputs=dict(originalBuildRoot=str(original_build), moduleRelativePath=MODULE, files=inputs),
        buildConfig=dict(originalCacheSha256=digest(cache), compiler=dict(path=str(compiler), sha256=file_hash(compiler),
            version=version), tools={}, environment=ENVIRONMENT, jobs=args.jobs,
            processMemoryLimitMiB=1536, commands=[]), binaries={}, regression=dict(runs={},
            scope='actual source SID critical sections, real C arithmetic/ffsl/mutex; not full peer/kernel/VM acceptance'),
        work=str(work))
    save_json(out/'result.json', report)
    for name, data in [('source.tar', archive), ('original-pppoe.c', original), ('patched-pppoe.c', patched),
                       ('accel-ppp-sid-mask.patch', patch), ('original-CMakeCache.txt', cache)]:
        (out/name).write_bytes(data)

    def run(argv, label, timeout=120, *, accepted=(0,)):
        log = out/(label+'.log')
        row = dict(label=label)
        report['buildConfig']['commands'].append(row)
        save = lambda: save_json(out/'result.json', report)
        return logged_command(argv, log, cwd=work, timeout=timeout, row=row, save=save, accepted=accepted)

    def binary(path, name):
        path = regular(path)
        header = read_command(['readelf', '-h', path]).decode()
        dynamic = read_command(['readelf', '-d', path]).decode()
        symbols = read_command(['readelf', '--dyn-syms', '--wide', path]).decode()
        (out/(name+'-elf.txt')).write_text(header+dynamic+symbols)
        row = dict(path=str(path), bytes=path.stat().st_size, sha256=file_hash(path),
                   elf=elf_summary(header, dynamic, symbols))
        report['binaries'][name] = row
        return row

    try:
        for tool in ['cmake', 'make', 'ld', 'readelf', 'git']:
            path = Path(shutil.which(tool, path=ENVIRONMENT['PATH'])).resolve()
            report['buildConfig']['tools'][tool] = dict(path=str(path), sha256=file_hash(path),
                version=read_command([path, '--version']).decode().splitlines()[0])
        shutil.copyfile(regular(original_build/MODULE), out/'original-libpppoe.so')
        baseline = binary(out/'original-libpppoe.so', 'original')
        runpath = baseline['elf']['runpath']
        if runpath != str(original_build/'accel-pppd/vlan-mon')+':':
            raise ValueError('original private vlan-mon RUNPATH differs')
        requested = ['-DCMAKE_BUILD_TYPE=Release', '-DRADIUS=FALSE', '-DSHAPER=FALSE',
            '-DBUILD_IPOE_DRIVER=FALSE', '-DBUILD_VLAN_MON_DRIVER=FALSE', '-DCMAKE_SKIP_RPATH=TRUE',
            '-DCMAKE_C_COMPILER='+str(compiler), '-DCMAKE_SHARED_LINKER_FLAGS=-Wl,-rpath,'+runpath]
        report['buildConfig']['requested'] = requested
        for name, body in [('control', original), ('patched', patched), ('repeat', patched)]:
            src, build = work/(name+'-source'), work/(name+'-build'); src.mkdir()
            with tarfile.open(fileobj=io.BytesIO(archive)) as tree: tree.extractall(src, filter='data')
            original_src = src/SOURCE_FILE
            if original_src.read_bytes() != original: raise ValueError('archive source differs')
            if name != 'control':
                run(['git', '-C', src, 'apply', '--check', out/'accel-ppp-sid-mask.patch'], 'patch-check-'+name)
                run(['git', '-C', src, 'apply', out/'accel-ppp-sid-mask.patch'], 'patch-'+name)
                if original_src.read_bytes() != body: raise ValueError('patch changed unexpected source bytes')
            flags = '-ffile-prefix-map='+str(src)+'=/usr/src/bm-host-peer'
            run(['cmake', '-S', src, '-B', build, *requested, '-DCMAKE_C_FLAGS='+flags], 'configure-'+name)
            run(['cmake', '--build', build, '--target', 'pppoe', '-j', str(args.jobs)], 'build-'+name, timeout=300)
            if original_src.read_bytes() != body: raise ValueError('private build altered PPPoE source')
            target = out/(name+'-libpppoe.so'); shutil.copyfile(build/MODULE, target)
            row = binary(target, name); compatible(baseline['elf'], row['elf'])
            test = work/(name+'-allocator.c'); test.write_bytes(harness(body))
            executable = work/(name+'-allocator')
            run([compiler, '-O3', '-DNDEBUG', '-fno-strict-aliasing', '-D_GNU_SOURCE', '-pthread',
                 test, '-o', executable], 'regression-compile-'+name)
            exit_code, log = run([executable], 'regression-'+name, timeout=15, accepted=(0,1))
            result = json.loads(log.read_text())
            report['regression']['runs'][name] = dict(exit=exit_code, result=result, log=str(log),
                harnessSha256=file_hash(test), executableSha256=file_hash(executable))
            save_json(out/'result.json', report)
        tests = report['regression']['runs']
        report['regression'].update(originalRejected=tests['control']['exit']==1,
            patchedPassed=tests['patched']['exit']==0, repeatPassed=tests['repeat']['exit']==0)
        report['reproducible'] = report['binaries']['patched']['sha256'] == report['binaries']['repeat']['sha256']
        report['peerInputsUnchanged'] = input_manifest(original_build) == inputs
        report['sourceUnchanged'] = (own_hashes() == report['toolHashes']
            and file_hash(source/SOURCE_FILE) == SOURCE_SHA256
            and read_command(git+['rev-parse','HEAD']).decode().strip() == COMMIT
            and file_hash(compiler) == report['buildConfig']['compiler']['sha256'])
        report['finishedAt'] = dt.datetime.now(dt.timezone.utc).isoformat()
        report['complete'] = True
        validate_proof(report)
    except Exception as error:
        report['complete'] = False; report['error'] = type(error).__name__+': '+str(error)
    finally:
        report['finishedAt'] = dt.datetime.now(dt.timezone.utc).isoformat()
        report['machineSeconds'] = sum(row.get('seconds',0) for row in report['buildConfig']['commands'])
        save_json(out/'result.json', report)
    print(json.dumps({key: report.get(key) for key in ['complete','reproducible','error','machineSeconds']}))
    return 0 if report['complete'] else 1


if __name__ == '__main__': raise SystemExit(main())
