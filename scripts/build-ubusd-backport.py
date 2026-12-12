"""Build a pinned ubusd compatibility APK in isolation; never install or restart."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
RECIPE = ROOT / 'packages/compat/ubusd/recipe.json'
BINARY = 'sbin/ubusd'
PAYLOAD = {BINARY, 'lib/apk/packages/ubusd.list', 'lib/apk/packages/ubusd.rusers'}


def digest(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def require_hash(path, expected):
    if Path(path).is_symlink() or not Path(path).is_file() or digest(path) != expected:
        raise ValueError('Checksum or file type differs: ' + str(path))


def apk_metadata(data, recipe, version):
    """Reject unsafe paths/identity before asking apk to extract anything."""
    info = data['info']
    if (info['name'], info['version'], info['arch']) != (
            'ubusd', version, recipe['firmware']['architecture']):
        raise ValueError('APK identity differs from the pinned profile')
    files = {}; seen_dirs = set()
    allowed_dirs = {'', 'sbin', 'lib', 'lib/apk', 'lib/apk/packages'}
    for directory in data.get('paths', []):
        parent = directory.get('name', '')
        if parent and (parent.startswith('/') or '\\' in parent or any(p in ('', '.', '..') for p in parent.split('/'))):
            raise ValueError('Unsafe APK directory')
        if parent not in allowed_dirs or parent in seen_dirs:
            raise ValueError('Unexpected or duplicate APK directory')
        seen_dirs.add(parent)
        if directory.get('acl') != dict(mode=0o755, user='root', group='root'):
            raise ValueError('Unexpected directory ownership/mode')
        for item in directory.get('files', []):
            name = item.get('name', '')
            path = parent + '/' + name if parent else name
            if not name or name in ('.', '..') or '/' in name or '\\' in name or path in files or 'target' in item:
                raise ValueError('Unsafe, linked or duplicate APK payload')
            expected = 0o755 if path == BINARY else 0o644
            if item.get('acl') != dict(mode=expected, user='root', group='root'):
                raise ValueError('Unexpected payload ownership/mode')
            if not re.fullmatch('[a-f0-9]{64}', item.get('hash', '')):
                raise ValueError('Missing payload digest')
            files[path] = item
    if set(files) != PAYLOAD:
        raise ValueError('Compatibility APK must contain only ubusd and its package records')
    return files


def read_apk(apk, path, recipe, version, env=None):
    data = json.loads(subprocess.check_output([str(apk), 'adbdump', '--format', 'json', str(path)], env=env, timeout=30))
    files = apk_metadata(data, recipe, version)
    with tempfile.TemporaryDirectory(prefix='bm-ubusd-apk-') as tmp:
        subprocess.run([str(apk), 'extract', '--allow-untrusted', '--no-chown', '--destination', tmp, str(path)],
                       env=env, check=True, capture_output=True, timeout=30)
        for name, entry in files.items():
            require_hash(Path(tmp) / name, entry['hash'])
    return data, files


def validate_source_names(names):
    roots = set()
    for name in names:
        p = PurePosixPath(name)
        if not name or p.is_absolute() or '..' in p.parts or '\\' in name or not p.parts:
            raise ValueError('Unsafe source archive path')
        roots.add(p.parts[0])
    if len(roots) != 1:
        raise ValueError('Expected one source archive root')


def run_owned(argv, *, timeout, **kwargs):
    """Allow the private driver to reap its child before killing our own group."""
    with subprocess.Popen(argv, start_new_session=True, **kwargs) as child:
        try:
            return child.wait(timeout=timeout)
        finally:
            # Finish cleanup even if another interrupt arrives during the grace.
            handlers = {sig: signal.signal(sig, signal.SIG_IGN) for sig in (signal.SIGINT, signal.SIGTERM)}
            try:
                if child.returncode is None:
                    # The driver owns and reaps the daemon it forked.
                    child.send_signal(signal.SIGINT)
                    try:
                        child.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        pass
                if child.returncode != 0:
                    try:
                        os.killpg(child.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                child.wait()
            finally:
                for sig, handler in handlers.items():
                    signal.signal(sig, handler)


def build(sdk, output, original, sdk_archive=None):
    recipe = json.loads(RECIPE.read_bytes())
    if output.is_symlink() or original.is_symlink():
        raise ValueError('Linked output or original APK is not accepted')
    sdk, output, original = sdk.resolve(), output.resolve(), original.resolve()
    if os.geteuid() == 0:
        raise ValueError('Build as the existing non-root SDK user')
    if output.exists() or output.is_symlink():
        raise ValueError('Refusing an existing output directory')
    if output.is_relative_to(ROOT):
        raise ValueError('Keep build output outside the source repository')
    for path in (sdk, output):
        if str(path).startswith('/mnt/') or not re.fullmatch(r'/[A-Za-z0-9_./+\-]+', str(path)):
            raise ValueError('Use plain paths on a case-sensitive Linux filesystem')
    if len(str(output).encode()) > 300:
        raise ValueError('Output path exceeds the private protocol driver path limit')
    assets = {k: RECIPE.parent / recipe[k]['file'] for k in ('patch', 'unit', 'probe')}
    for key, path in assets.items():
        require_hash(path, recipe[key]['sha256'])
    archive = sdk / 'dl' / recipe['source']['file']
    require_hash(archive, recipe['source']['sha256'])
    require_hash(original, recipe['original']['sha256'])
    if sdk_archive is not None:
        require_hash(sdk_archive, recipe['sdk']['sha256'])
    subprocess.run([sys.executable, str(ROOT / 'rig/sdk-check.py'), str(sdk),
                    recipe['firmware']['version'], recipe['firmware']['target']], check=True, timeout=60)
    env = {k: v for k, v in os.environ.items() if k not in ('LD_LIBRARY_PATH', 'LD_PRELOAD', 'CFLAGS', 'LDFLAGS', 'CMAKE_PREFIX_PATH')}
    env.update(STAGING_DIR=str(sdk / 'staging_dir'), STAGING_DIR_HOST=str(sdk / 'staging_dir/host'),
               SOURCE_DATE_EPOCH=str(recipe['source']['epoch']))
    apk = sdk / 'staging_dir/host/bin/apk'
    before, old_files = read_apk(apk, original, recipe, recipe['original']['version'], env)
    if old_files[BINARY]['hash'] != recipe['original']['binarySha256']:
        raise ValueError('Original ubusd differs from the firmware profile')
    output.mkdir(parents=True)
    started = time.monotonic()
    report = dict(schema=1, id=recipe['id'], complete=False, portable=False, firmware=recipe['firmware'],
                  automaticInstallation=False, automaticNativeQualified=False, installed=False,
                  isolatedBuild=True, sdkRecipeChanged=False, sdkArchiveVerified=sdk_archive is not None,
                  recipeSha256=digest(RECIPE), builderSha256=digest(Path(__file__)), commands=[], protocol=[])
    def save():
        (output / 'build-result.json').write_text(json.dumps(report, indent=2) + '\n')
    def run(label, argv, timeout=120, cwd=None, data=None):
        with (output / (label + '.log')).open('xb') as log:
            if label.startswith('protocol-'):
                exit_code = run_owned(list(map(str, argv)), cwd=cwd or output, env=env,
                                      stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, timeout=timeout)
            else:
                exit_code = subprocess.run(list(map(str, argv)), cwd=cwd or output, env=env, input=data,
                                          stdout=log, stderr=subprocess.STDOUT, timeout=timeout).returncode
        report['commands'].append(dict(label=label, argv=list(map(str, argv)), exit=exit_code))
        save()
        if exit_code:
            raise RuntimeError(label + ' failed; retain its log')
    try:
        listing = subprocess.check_output(['tar', '--zstd', '-tf', str(archive)], text=True, timeout=30)
        validate_source_names(listing.splitlines())
        source = output / 'source'; source.mkdir()
        run('extract-source', ['tar', '--zstd', '-xf', archive, '-C', source, '--strip-components=1'])
        run('patch', ['patch', '--batch', '--fuzz=0', '-p1'], cwd=source, data=assets['patch'].read_bytes())
        target = sdk / 'staging_dir' / recipe['sdk']['targetStaging']
        toolchain = sdk / 'staging_dir' / recipe['sdk']['toolchain']
        cc = toolchain / 'bin/x86_64-openwrt-linux-musl-gcc'
        loader = toolchain / 'lib/libc.so'
        libs = str(target / 'usr/lib') + ':' + str(loader.parent)
        cmake = output / 'toolchain.cmake'
        cmake.write_text(f'''set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR x86_64)
set(CMAKE_C_COMPILER "{cc}")
set(CMAKE_FIND_ROOT_PATH "{target}")
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_C_FLAGS_INIT "-Os -pipe -fPIC -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wformat -Werror=format-security -I{target}/usr/include")
set(CMAKE_EXE_LINKER_FLAGS "-L{target}/usr/lib -Wl,-rpath-link,{target}/usr/lib -Wl,-z,now -Wl,-z,relro -pie")
''')
        def compile_tree(label, src, dest):
            run(label + '-configure', ['cmake', '-S', src, '-B', dest, '-DCMAKE_TOOLCHAIN_FILE=' + str(cmake),
                '-DCMAKE_SKIP_RPATH=TRUE', '-DBUILD_LUA=OFF', '-DBUILD_EXAMPLES=OFF', '-DUNIT_TESTING=OFF',
                '-DABIVERSION=' + str(recipe['source']['abiVersion'])])
            run(label + '-build', ['cmake', '--build', dest, '--parallel', '2', '--target', 'ubusd'])
        build_dir = output / 'build'; compile_tree('target', source, build_dir)
        unit = output / 'message-memory-test.c'; shutil.copyfile(assets['unit'], unit)
        flags = (build_dir / 'CMakeFiles/ubusd.dir/flags.make').read_text()
        definitions = shlex.split(re.search(r'(?m)^C_DEFINES = (.*)$', flags)[1])
        if '-DUBUS_MAX_MSGLEN=' + str(recipe['maximumMessageBytes']) not in definitions:
            raise ValueError('Wire limit differs from the pinned recipe')
        run('unit-compile', [cc, *definitions, '-UNDEBUG', '-std=gnu11', '-Wall', '-Wextra', '-Werror', '-Wno-sign-compare',
            '-O2', '-ffunction-sections', '-fdata-sections', '-fno-builtin-calloc', '-fno-builtin-free',
            '-I' + str(source), '-I' + str(build_dir), '-I' + str(target / 'usr/include'), unit,
            '-Wl,--gc-sections', '-Wl,--wrap=mmap', '-Wl,--wrap=munmap', '-Wl,--wrap=calloc', '-Wl,--wrap=free', '-o', output / 'unit'])
        run('unit', [loader, '--library-path', libs, output / 'unit'])
        report['unit'] = json.loads((output / 'unit.log').read_text())
        if report['unit'].get('complete') is not True:
            raise ValueError('Message lifetime tests incomplete')
        # Only the local test copy has a private default socket directory.
        with tempfile.TemporaryDirectory(prefix='bm-ubusd-probe-') as temporary:
            private = Path(temporary); (private / 'acl').mkdir()
            local = output / 'local-source'; shutil.copytree(source, local)
            text = (local / 'CMakeLists.txt').read_text()
            default = 'SET(UBUS_UNIX_SOCKET "/var/run/ubus/ubus.sock")'
            if text.count(default) != 1:
                raise ValueError('Unexpected source default socket definition')
            (local / 'CMakeLists.txt').write_text(text.replace(default, 'SET(UBUS_UNIX_SOCKET "' + str(private / 'bus.sock') + '")'))
            local_build = output / 'local-build'; compile_tree('local', local, local_build)
            driver = output / 'private-probe'
            run('probe-compile', ['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2', assets['probe'], '-o', driver])
            wrapper = output / 'run-local.sh'
            wrapper.write_text('#!/bin/sh\nexec ' + shlex.join([str(loader), '--library-path', libs, str(local_build / 'ubusd')]) + ' "$@"\n')
            wrapper.chmod(0o755)
            for kind in ('full', 'medium', 'partial', 'drain', 'abort'):
                prefix = output / ('probe-' + kind)
                run('protocol-' + kind, [driver, wrapper, private / (kind + '.sock'), private / 'acl', kind, '64', prefix], timeout=110)
                row = json.loads(prefix.with_suffix('.json').read_text())
                if not (row['complete'] and row['childrenStopped'] and row['socketRemoved'] and not row['forcedKill']
                        and row['initialRead'] and row['verifiedPingEchoes'] > 0):
                    raise ValueError('Private protocol/cleanup proof incomplete')
                if kind in ('full', 'medium') and row['verifiedPingEchoes'] != row['completedRequests']:
                    raise ValueError('Incomplete PING echo verification')
                report['protocol'].append(row)
        binary = output / 'ubusd'; shutil.copyfile(build_dir / 'ubusd', binary); binary.chmod(0o755)
        run('strip', [cc.with_name('x86_64-openwrt-linux-musl-strip'), '--strip-all', binary])
        elf = subprocess.check_output(['readelf', '-h', '-l', '-d', str(binary)], text=True, timeout=30)
        (output / 'target-elf.txt').write_text(elf)
        needed = re.findall(r'\(NEEDED\).*?\[([^]]+)\]', elf)
        if set(needed) != set(recipe['needed']) or '/lib/ld-musl-x86_64.so.1' not in elf or re.search(r'\((RPATH|RUNPATH)\)', elf):
            raise ValueError('ELF dependencies/interpreter/runtime path differ')
        payload = output / 'payload'; payload.mkdir()
        run('extract-original', [apk, 'extract', '--allow-untrusted', '--no-chown', '--destination', payload, original])
        shutil.copyfile(binary, payload / BINARY); (payload / BINARY).chmod(0o755)
        scripts = output / 'scripts'; scripts.mkdir()
        args = [apk, 'mkpkg']
        for key in ('name', 'description', 'arch', 'license', 'origin', 'maintainer'):
            args += ['--info', key + ':' + before['info'][key]]
        args += ['--info', 'version:' + recipe['package']['version']]
        for key in ('depends', 'provides'):
            args += ['--info', key + ':' + ' '.join(before['info'][key])]
        for key, body in before['scripts'].items():
            path = scripts / key; path.write_text(body); args += ['--script', key + ':' + str(path)]
        candidate = output / ('ubusd-' + recipe['package']['version'] + '.apk')
        fakeroot = sdk / 'staging_dir/host/bin/fakeroot'
        if not fakeroot.is_file():
            raise ValueError('The existing SDK fakeroot is required')
        run('package', [fakeroot, *args, '--files', payload, '--output', candidate])
        after, files = read_apk(apk, candidate, recipe, recipe['package']['version'], env)
        if after['scripts'] != before['scripts'] or any(after['info'][k] != before['info'][k] for k in ('name', 'arch', 'depends', 'provides')):
            raise ValueError('Unexpected package script/dependency change')
        if files[BINARY]['hash'] != digest(binary) or any(files[k]['hash'] != old_files[k]['hash'] for k in PAYLOAD - {BINARY}):
            raise ValueError('Unexpected payload change')
        shutil.copyfile(original, output / recipe['original']['file'])
        report.update(complete=True, source=recipe['source'], patch=recipe['patch'], sdk=recipe['sdk'],
            mappedMessageThresholdBytes=recipe['mappedMessageThresholdBytes'],
            artifact=dict(file=candidate.name, sha256=digest(candidate), bytes=candidate.stat().st_size,
                version=recipe['package']['version'], architecture=recipe['firmware']['architecture'], binarySha256=digest(binary)),
            rollback=dict(file=recipe['original']['file'], sha256=digest(original), version=recipe['original']['version'],
                binarySha256=recipe['original']['binarySha256']))
        manifest_keys = ('schema', 'id', 'portable', 'firmware', 'automaticInstallation', 'automaticNativeQualified',
                         'recipeSha256', 'builderSha256', 'source', 'patch', 'sdk', 'mappedMessageThresholdBytes', 'artifact', 'rollback')
        (output / 'bm-ubusd-backport.json').write_text(json.dumps({k: report[k] for k in manifest_keys}, indent=2) + '\n')
    except (Exception, KeyboardInterrupt) as error:
        report.update(complete=False, error=type(error).__name__ + ': ' + str(error))
    finally:
        report['elapsedSeconds'] = time.monotonic() - started
        save()
    return report


if __name__ == '__main__':
    def interrupted(signum, frame):
        raise KeyboardInterrupt('Build signal ' + str(signum))
    signal.signal(signal.SIGTERM, interrupted)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sdk', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--rollback-apk', type=Path, required=True)
    parser.add_argument('--sdk-archive', type=Path)
    args = parser.parse_args()
    result = build(args.sdk, args.output, args.rollback_apk, args.sdk_archive)
    print(json.dumps({k: result.get(k) for k in ('complete', 'artifact', 'elapsedSeconds', 'error')}))
    raise SystemExit(0 if result['complete'] else 1)
