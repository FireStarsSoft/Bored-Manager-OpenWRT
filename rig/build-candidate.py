#!/usr/bin/env python3
"""Build sealed portable/native candidates with an existing pinned Linux SDK.

No SSH, package installation, release or external feed update. Source and SDK
paths replace per-run generated build scripts; the collector verifies payloads.
"""
import argparse
import datetime as dt
import hashlib
import json
import os
import pathlib
import re
import runpy
import shutil
import subprocess
import sys

from rig_runner import save_json, target_lock, execute
from elapsed_clock import now

NAMES = ['bm-agent', 'bm-wanbind', 'bm-pppoe-pool', 'bm-ui', 'luci-app-bm', 'bm-native']


def sha(file):
    return hashlib.sha256(pathlib.Path(file).read_bytes()).hexdigest()


def retained_native_input(report_file, hashes, target, firmware):
    """Retain a proven artifact only while its source and compatibility match."""
    report_file = pathlib.Path(report_file).resolve()
    report = json.loads(report_file.read_text())
    if (report.get('complete') is not True or report.get('sourceDrift') != []
            or report.get('manifestUnchanged') is not True or report.get('target') != target
            or report.get('firmware') != firmware):
        raise ValueError('retained native requires a complete unchanged build on the same target/firmware')
    manifest_file = pathlib.Path(report['source']).parent/'source-hashes.json'
    if sha(manifest_file) != report.get('sourceManifestSha256'):
        raise ValueError('retained native source manifest changed')
    previous = json.loads(manifest_file.read_text())
    def native_inputs(items):
        return {k: v for k, v in items.items() if k.startswith('packages/bm-native/') or k in [
            'packages/version.json', 'packages/bm-agent/files/usr/share/bm/native-compat.json']}
    inputs = native_inputs(hashes)
    if ('packages/bm-native/Makefile' not in inputs or len(inputs) < 4
            or inputs != native_inputs(previous)):
        raise ValueError('retained native source/version/compatibility differs')
    rows = [row for row in report['apks'] if row['file'].startswith('bm-native-')]
    if len(rows) != 1 or not re.fullmatch(r'[A-Za-z0-9_.+~-]+\.apk', rows[0]['file']):
        raise ValueError('retained build must name exactly one safe native APK')
    artifact = report_file.parent/'apks'/rows[0]['file']
    if artifact.is_symlink() or sha(artifact) != rows[0]['sha256']:
        raise ValueError('retained native APK changed')
    return artifact, {'buildReport': str(report_file), 'buildReportSha256': sha(report_file),
                      'sourceManifestSha256': sha(manifest_file), 'apkSha256': sha(artifact),
                      'sourceInputs': inputs}


def manifest_files(source, manifest):
    if not isinstance(manifest, dict) or not manifest:
        raise ValueError('expected a nonempty source hash manifest')
    found = {}
    for name, digest in manifest.items():
        parts = pathlib.PurePosixPath(name)
        if ('\\' in name or parts.is_absolute() or '..' in parts.parts or ':' in name
                or not isinstance(digest, str) or not re.fullmatch(r'[0-9a-f]{64}', digest)):
            raise ValueError('unsafe manifest path or checksum: ' + name)
        file = source / name
        if file.is_symlink() or not file.resolve().is_relative_to(source.resolve()) or not file.is_file():
            raise ValueError('missing or linked source: ' + name)
        found[name] = file
    for name in ['package.json', 'rig/collect-packages.py', 'rig/sdk-check.py', 'rig/sdk-config.py',
                 *['packages/' + name + '/Makefile' for name in NAMES]]:
        if name not in found:
            raise ValueError('manifest lacks build source: ' + name)
    return found


def source_drift(source, hashes):
    changed = [name for name, digest in hashes.items()
               if not (source / name).is_file() or sha(source / name) != digest]
    for folder in ['packages', 'rig']:
        for file in (source / folder).rglob('*'):
            if file.is_symlink():
                changed.append('unexpected link: ' + file.relative_to(source).as_posix())
            elif file.is_file() and '__pycache__' not in file.parts and file.suffix != '.pyc':
                name = file.relative_to(source).as_posix()
                if name not in hashes:
                    changed.append('unsealed build input: ' + name)
    return changed


def validate_layout(source, base, out):
    source, base, out = map(pathlib.Path, [source, base, out])
    if base.is_symlink() or base.resolve() == base.resolve().parent or str(base.resolve()).startswith('/mnt/'):
        raise ValueError('SDK base must be a dedicated Linux filesystem directory, not a link or mounted Windows drive')
    sdk, feed = base / 'sdk', base / 'packages'
    if not sdk.is_dir() or sdk.is_symlink() or feed.is_symlink() or feed.resolve() != base.resolve() / 'packages':
        raise ValueError('SDK/feed ownership layout differs from the dedicated base')
    if (source.resolve().is_relative_to(base.resolve()) or base.resolve().is_relative_to(source.resolve())
            or out.resolve().is_relative_to(base.resolve()) or out.resolve().is_relative_to(source.resolve())):
        raise ValueError('source, SDK base and evidence must be separate trees')
    for name in NAMES:
        if (sdk / 'package/feeds/bm' / name).resolve() != feed.resolve() / name:
            raise ValueError('preconfigured pinned feed required: ' + name)
    return sdk, feed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ['source', 'manifest', 'sdk-base', 'out', 'firmware']:
        parser.add_argument('--' + key, required=True)
    parser.add_argument('--target', choices=['x86/64', 'armsr/armv8'], required=True)
    parser.add_argument('--build-user', help='Required when invoked as root; SDK make never runs as root')
    parser.add_argument('--jobs', type=int, default=2)
    parser.add_argument('--retain-native-build', help='Complete prior build result.json; reuse its verified native APK without compiling C')
    args = parser.parse_args()
    if sys.platform != 'linux':
        parser.error('build inside Linux/WSL with the pinned SDK')
    if not 1 <= args.jobs <= 8:
        parser.error('--jobs must be 1..8; default 2 bounds build memory')
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', args.firmware):
        parser.error('firmware must be an explicit release')
    if os.getuid() == 0 and (not args.build_user or not re.fullmatch(r'[a-z_][a-z0-9_-]*', args.build_user)):
        parser.error('root invocation requires --build-user for SDK compilation')
    source, base, out = [pathlib.Path(p).resolve() for p in [args.source, args.sdk_base, args.out]]
    sdk, feed = validate_layout(source, pathlib.Path(args.sdk_base), out)
    hashes = json.loads(pathlib.Path(args.manifest).read_text())
    manifest_files(source, hashes)
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    result = {'schema': 1, 'complete': False, 'installed': False, 'target': args.target,
              'firmware': args.firmware, 'source': str(source), 'sdkBase': str(base),
              'sourceManifestSha256': sha(args.manifest), 'steps': [], 'jobs': args.jobs,
              'startedAt': dt.datetime.now(dt.timezone.utc).isoformat()}
    def save(): save_json(out / 'result.json', result)
    def drift(): return source_drift(source, hashes)
    def run(label, command, cwd=None, as_user=True):
        if os.getuid() == 0 and as_user:
            command = ['runuser', '-u', args.build_user, '--', *command]
        start = now()
        result['runningStep'] = label
        save()
        code = execute(command, out / (label + '.log'), out / (label + '.stderr.log'), 1800, 'observe', 'vm', cwd=cwd)
        result['steps'].append({'label': label, 'exit': code, 'elapsedSeconds': now()-start,
                                'logSha256': sha(out / (label + '.log')),
                                'stderrSha256': sha(out / (label + '.stderr.log'))})
        result['runningStep'] = None
        save()
        if code:
            raise RuntimeError(label + ' failed; see retained log')
    save()
    try:
        if drift(): raise ValueError('source differs from the sealed manifest before build')
        # Same root lock as VM cases: do not build over another rig operation.
        with target_lock({'rigRoot': str(base), 'name': 'candidate build ' + args.target, 'host': 'local SDK', 'port': 0}):
            run('sdk-check', ['python3', str(source / 'rig/sdk-check.py'), str(sdk), args.firmware, args.target])
            (out / 'config-before').write_bytes((sdk / '.config').read_bytes())
            # Validated feed is the dedicated SDK copy, never the source tree.
            run('feed-sync', ['rsync', '-a', '--delete', str(source / 'packages') + '/', str(feed) + '/'])
            run('sdk-config', ['python3', str(source / 'rig/sdk-config.py'), str(sdk), *NAMES])
            run('defconfig', ['make', 'defconfig'], cwd=sdk)
            retained = None
            build_names = NAMES
            if args.retain_native_build:
                retained, proof = retained_native_input(args.retain_native_build, hashes, args.target, args.firmware)
                verifier = runpy.run_path(str(source/'rig/collect-packages.py'))['verify_artifact']
                release = json.loads((source/'packages/version.json').read_text())['release']
                arch = verifier(sdk, source, retained, 'bm-native', release)
                if arch != {'x86/64': 'x86_64', 'armsr/armv8': 'aarch64_generic'}[args.target]:
                    raise ValueError('retained native APK architecture differs from target')
                result['nativeRetained'] = {**proof, 'arch': arch}
                build_names = [name for name in NAMES if name != 'bm-native']
            else:
                run('native-clean', ['make', 'package/bm-native/clean'], cwd=sdk)
            for name in build_names:
                run(name, ['make', 'package/' + name + '/compile', '-j' + str(args.jobs), 'V=s'], cwd=sdk)
            run('collect', ['python3', str(source / 'rig/collect-packages.py'), str(sdk), str(source), str(out / 'apks'), *build_names], as_user=False)
            if retained:
                again, proof = retained_native_input(args.retain_native_build, hashes, args.target, args.firmware)
                if again != retained or proof != {k: v for k, v in result['nativeRetained'].items() if k != 'arch'}:
                    raise ValueError('retained native inputs changed during build')
                shutil.copy2(retained, out/'apks'/retained.name)
                if sha(out/'apks'/retained.name) != proof['apkSha256']:
                    raise ValueError('retained native copy checksum mismatch')
                index = json.loads((out/'apks/apk-metadata.json').read_text())
                index.append({'file': retained.name, 'arch': result['nativeRetained']['arch']})
                save_json(out/'apks/apk-metadata.json', index)
                (out/'apks/sha256sums.txt').write_text(''.join(
                    sha(out/'apks'/row['file'])+'  ./'+row['file']+'\n' for row in sorted(index, key=lambda r: r['file'])))
            result['apks'] = [{'file': f.name, 'sha256': sha(f), 'bytes': f.stat().st_size}
                              for f in sorted((out / 'apks').glob('*.apk'))]
            if len(result['apks']) != len(NAMES): raise RuntimeError('expected six verified APKs')
            (out / 'config-after').write_bytes((sdk / '.config').read_bytes())
            result['complete'] = True
    except (Exception, KeyboardInterrupt) as error:
        result['error'] = f'{type(error).__name__}: {error}'
    finally:
        result['sourceDrift'] = drift()
        result['manifestUnchanged'] = result['sourceManifestSha256'] == sha(args.manifest)
        result['complete'] = result['complete'] and not result['sourceDrift'] and result['manifestUnchanged']
        result['finishedAt'] = dt.datetime.now(dt.timezone.utc).isoformat()
        save()
    print(json.dumps({k: result.get(k) for k in ['complete', 'target', 'installed', 'sourceDrift', 'error']}))
    print(str(out / 'result.json'))
    return 0 if result['complete'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
