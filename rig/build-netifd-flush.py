#!/usr/bin/env python3
"""Build a pinned minimal netifd flush backport for isolated VM trials only.

Uses a private Linux build directory and the existing SDK without changing
SDK feeds. Builds an unmodified control, the patch and an independent repeat.
Does not install, sign, package, publish or contact a router.
"""
import argparse
import difflib
import io
import json
import os
import pathlib
import shutil
import subprocess
import tarfile

from netifd_flush import BASE_COMMIT, UPSTREAM_COMMIT, UDEBUG_SHA256, digest, prepare
from rig_runner import save_json, source_hashes

RIG = pathlib.Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ['reference', 'sdk', 'udebug-archive', 'upstream-patch', 'work', 'out']:
        parser.add_argument('--' + key, required=True)
    args = parser.parse_args()
    if os.geteuid() == 0:
        parser.error('run the private compiler as a non-root user')
    reference, sdk, dependency, patch, work, out = (pathlib.Path(x).resolve() for x in [
        args.reference, args.sdk, args.udebug_archive, args.upstream_patch, args.work, args.out])
    if (str(work).startswith('/mnt/') or work.exists() or out.exists()
            or out.is_relative_to(RIG.parent) or work.is_relative_to(sdk)
            or sdk.is_relative_to(work)):
        parser.error('new separate Linux work and external evidence directories are required')
    upstream = patch.read_bytes()
    if digest(dependency.read_bytes()) != UDEBUG_SHA256:
        parser.error('udebug source differs from the firmware dependency')
    git = ['git', '-c', 'safe.directory=' + str(reference), '-C', str(reference)]
    archive = subprocess.check_output(git + ['archive', '--format=tar', BASE_COMMIT], timeout=30)
    original = subprocess.check_output(git + ['show', BASE_COMMIT + ':system-linux.c'], timeout=15)
    patched = prepare(original, upstream)
    subprocess.run(['python3', str(RIG/'sdk-check.py'), str(sdk), '25.12.5', 'x86/64'], check=True)
    work.mkdir(mode=0o700); out.mkdir(mode=0o700)
    report = dict(schema=1, case='netifd-flush-build', complete=False, trialOnly=True,
        vmAccess=False, firmwareInstalled=False, baseCommit=BASE_COMMIT, upstreamCommit=UPSTREAM_COMMIT,
        sourceArchiveSha256=digest(archive), originalSourceSha256=digest(original),
        patchedSourceSha256=digest(patched), upstreamPatchSha256=digest(upstream),
        sdkConfigSha256=digest((sdk/'.config').read_bytes()), udebugSourceSha256=UDEBUG_SHA256,
        toolHashes=source_hashes(), commands=[], binaries={}, work=str(work))
    save_json(out/'result.json', report)
    (out/'upstream.patch').write_bytes(upstream)
    (out/'source.tar').write_bytes(archive)
    (out/'original-system-linux.c').write_bytes(original)
    (out/'patched-system-linux.c').write_bytes(patched)
    (out/'backport.patch').write_text(''.join(difflib.unified_diff(
        original.decode().splitlines(True), patched.decode().splitlines(True),
        fromfile='a/system-linux.c', tofile='b/system-linux.c')))
    cc = sdk/'staging_dir/toolchain-x86_64_gcc-14.3.0_musl/bin/x86_64-openwrt-linux-musl-gcc'
    strip = cc.with_name('x86_64-openwrt-linux-musl-strip')
    target = sdk/'staging_dir/target-x86_64_musl'
    report['compilerSha256'] = digest(cc.read_bytes())
    report['linkLibraries'] = {p.name: digest(p.read_bytes()) for p in sorted((target/'usr/lib').glob('*.so*')) if p.is_file()}
    env = {**os.environ, 'STAGING_DIR': str(sdk/'staging_dir'), 'SOURCE_DATE_EPOCH': '1772146800'}
    def run(argv, label, timeout=240):
        with (out/(label+'.log')).open('xb') as log:
            value = subprocess.run([str(x) for x in argv], cwd=work, env=env,
                stdout=log, stderr=subprocess.STDOUT, timeout=timeout)
        report['commands'].append(dict(label=label, argv=list(map(str, argv)), exit=value.returncode))
        save_json(out/'result.json', report)
        if value.returncode: raise RuntimeError(label + ' failed')
    try:
        debugsrc = work/'udebug'; debugsrc.mkdir()
        run(['tar', '--zstd', '-xf', dependency, '-C', debugsrc, '--strip-components=1'], 'extract-udebug')
        toolchain = work/'toolchain.cmake'
        toolchain.write_text(f'''set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR x86_64)
set(CMAKE_C_COMPILER "{cc}")
set(CMAKE_FIND_ROOT_PATH "{target}")
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_C_FLAGS_INIT "-I{target}/usr/include -I{target}/usr/include/libnl-tiny")
set(CMAKE_EXE_LINKER_FLAGS "-L{target}/usr/lib -Wl,-rpath-link,{target}/usr/lib")
set(CMAKE_SHARED_LINKER_FLAGS "-L{target}/usr/lib -Wl,-rpath-link,{target}/usr/lib")
''')
        run(['cmake', '-S', debugsrc, '-B', debugsrc/'build', '-DCMAKE_TOOLCHAIN_FILE='+str(toolchain),
             '-DCMAKE_SKIP_RPATH=TRUE'], 'configure-udebug')
        run(['cmake', '--build', debugsrc/'build', '-j', '2', '--target', 'udebug'], 'build-udebug')
        for name in ['control', 'patched', 'repeat']:
            src = work/name; src.mkdir()
            with tarfile.open(fileobj=io.BytesIO(archive)) as tree:
                tree.extractall(src, filter='data')
            if name != 'control': (src/'system-linux.c').write_bytes(patched)
            actual = {p.relative_to(src).as_posix(): digest(p.read_bytes()) for p in src.rglob('*') if p.is_file()}
            save_json(out/(name+'-source-hashes.json'), actual)
            if name != 'control':
                base = json.loads((out/'control-source-hashes.json').read_text())
                if set(actual) != set(base) or [p for p in actual if actual[p] != base[p]] != ['system-linux.c']:
                    raise ValueError('backport changes more than system-linux.c')
            flags = f'-I{target}/usr/include -I{target}/usr/include/libnl-tiny -I{debugsrc} -ffile-prefix-map={src}=/usr/src/netifd -ffile-prefix-map={debugsrc}=/usr/src/udebug'
            run(['cmake', '-S', src, '-B', src, '-DCMAKE_TOOLCHAIN_FILE='+str(toolchain), '-DCMAKE_SKIP_RPATH=TRUE',
                 '-DDEBUG=1', '-DLIBNL_LIBS='+str(target/'usr/lib/libnl-tiny.so'),
                 '-Dudebug='+str(debugsrc/'build/libudebug.so'), '-Dudebug_include_dir='+str(debugsrc),
                 '-DCMAKE_C_FLAGS='+flags], 'configure-'+name)
            run(['cmake', '--build', src, '-j', '2'], 'build-'+name)
            file = out/('netifd-'+name); shutil.copyfile(src/'netifd', file)
            run([strip, '--strip-all', file], 'strip-'+name)
            elf = subprocess.check_output(['readelf', '-h', '-d', str(file)], text=True)
            (out/(name+'-elf.txt')).write_text(elf)
            if 'RPATH' in elf or 'RUNPATH' in elf or '[libc.so]' not in elf or 'libc.so.6' in elf or 'X86-64' not in elf:
                raise ValueError('unexpected ELF ABI/linkage')
            report['binaries'][name] = dict(file=file.name, sha256=digest(file.read_bytes()), bytes=file.stat().st_size)
            save_json(out/'result.json', report)
        report['reproducible'] = report['binaries']['patched']['sha256'] == report['binaries']['repeat']['sha256']
        report['sourceUnchanged'] = report['toolHashes'] == source_hashes()
        report['sdkUnchanged'] = (report['sdkConfigSha256'] == digest((sdk/'.config').read_bytes())
            and report['linkLibraries'] == {p.name: digest(p.read_bytes()) for p in sorted((target/'usr/lib').glob('*.so*')) if p.is_file()})
        report['complete'] = all(report[k] for k in ['reproducible', 'sourceUnchanged', 'sdkUnchanged'])
    except Exception as error:
        report['error'] = type(error).__name__ + ': ' + str(error)
    finally:
        save_json(out/'result.json', report)
    print(json.dumps({k: report.get(k) for k in ['complete', 'reproducible', 'error']}))
    return 0 if report['complete'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
