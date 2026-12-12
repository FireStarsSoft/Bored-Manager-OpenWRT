"""Build the pinned rtnl compatibility artifact; never install it or publish it."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
RECIPE = ROOT / 'packages/compat/ucode-rtnl/recipe.json'
LIBRARY = 'usr/lib/ucode/rtnl.so'


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def require_hash(path, expected):
    if digest(path) != expected:
        raise ValueError('Checksum mismatch: ' + str(path))


def read_apk(apk, file, recipe, version):
    """Validate package identity and paths before extraction; no install scripts run."""
    data = json.loads(subprocess.check_output([str(apk), 'adbdump', '--format', 'json', str(file)]))
    info = data['info']
    if (info['name'], info['version'], info['arch']) != (
            recipe['package']['name'], version, recipe['firmware']['architecture']):
        raise ValueError('APK identity differs from the compatibility profile')
    files = {}
    for directory in data.get('paths', []):
        parent = directory.get('name', '')
        if parent and (parent.startswith('/') or '\\' in parent or any(p in ('', '.', '..') for p in parent.split('/'))):
            raise ValueError('Unsafe APK directory')
        for entry in directory.get('files', []):
            name = entry.get('name', '')
            path = parent + '/' + name if parent else name
            if not name or name in ('.', '..') or '/' in name or '\\' in name or path in files or 'target' in entry:
                raise ValueError('Unsafe or duplicate APK file')
            if not re.fullmatch('[0-9a-f]{64}', entry.get('hash', '')):
                raise ValueError('Missing APK payload digest')
            files[path] = entry
    if set(files) != {LIBRARY, 'lib/apk/packages/ucode-mod-rtnl.list'}:
        raise ValueError('Backport must replace only the rtnl library and package file list')
    if files[LIBRARY]['acl'] != {'mode': 0o755, 'user': 'root', 'group': 'root'}:
        raise ValueError('Unexpected rtnl library ownership/mode')
    with tempfile.TemporaryDirectory(prefix='bm-rtnl-check-') as tmp:
        subprocess.run([str(apk), 'extract', '--allow-untrusted', '--no-chown', '--destination', tmp, str(file)],
                       check=True, capture_output=True)
        for path, entry in files.items():
            actual = Path(tmp) / path
            if actual.is_symlink() or not actual.is_file() or digest(actual) != entry['hash']:
                raise ValueError('Extracted APK payload differs from metadata')
    return {'file': file.name, 'sha256': digest(file), 'bytes': file.stat().st_size,
            'version': version, 'architecture': info['arch'], 'librarySha256': files[LIBRARY]['hash']}


def build(sdk, output, original, sdk_archive=None):
    recipe = json.loads(RECIPE.read_bytes())
    sdk, output, original = sdk.resolve(), output.resolve(), original.resolve()
    if os.geteuid() == 0:
        raise ValueError('Build the SDK as a non-root user')
    if str(sdk).startswith('/mnt/'):
        raise ValueError('Use a case-sensitive Linux filesystem for the SDK')
    if output.exists():
        raise ValueError('Refusing to replace an existing build directory')
    patch = RECIPE.parent / recipe['patch']['file']
    package = sdk / 'feeds/base_root/package/utils/ucode'
    makefile = package / 'Makefile'
    private_patch = package / 'patches/999-bm-rule-ifnames.patch'
    require_hash(patch, recipe['patch']['sha256'])
    require_hash(sdk / 'dl' / recipe['source']['file'], recipe['source']['sha256'])
    require_hash(makefile, recipe['sdk']['ucodeMakefileSha256'])
    require_hash(original, recipe['original']['sha256'])
    if sdk_archive is not None:
        require_hash(sdk_archive, recipe['sdk']['sha256'])
    subprocess.run([sys.executable, str(ROOT / 'rig/sdk-check.py'), str(sdk),
                    recipe['firmware']['version'], recipe['firmware']['target']], check=True)
    before = makefile.read_bytes()
    if before.count(b'PKG_RELEASE:=1\n') != 1 or private_patch.exists():
        raise ValueError('SDK recipe is not in its expected clean state')
    apk = sdk / 'staging_dir/host/bin/apk'
    rollback = read_apk(apk, original, recipe, recipe['original']['version'])
    if rollback['librarySha256'] != recipe['original']['librarySha256']:
        raise ValueError('Rollback library differs from the pinned original')
    lock = sdk / '.bm-rtnl-backport.lock'
    # An interrupted build is reviewable through this lock and the saved recipe.
    # Never guess that a surviving lock belongs to a dead process and delete it.
    with lock.open('x') as stream:
        json.dump({'pid': os.getpid(), 'output': str(output)}, stream)
    output.mkdir(parents=True)
    (output / 'original.Makefile').write_bytes(before)
    report = {'schema': 1, 'id': recipe['id'], 'complete': False, 'portable': False,
              'firmware': recipe['firmware'], 'nativeAbi': recipe['nativeAbi'],
              'automaticNativeQualified': False, 'recipeSha256': digest(RECIPE),
              'builderSha256': digest(Path(__file__)), 'source': recipe['source'],
              'patch': recipe['patch'], 'sdk': recipe['sdk'],
              'sdkArchiveVerified': sdk_archive is not None,
              'sdkConfigSha256': digest(sdk / '.config')}
    def interrupted(signum, _frame):
        raise RuntimeError('Build interrupted by signal ' + str(signum))
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, interrupted)
    try:
        private_patch.parent.mkdir(exist_ok=True)
        shutil.copyfile(patch, private_patch)
        makefile.write_bytes(before.replace(b'PKG_RELEASE:=1\n',
            ('PKG_RELEASE:=' + str(recipe['package']['recipeRelease']) + '\n').encode()))
        with (output / 'build.log').open('wb') as log:
            subprocess.run(['make', 'package/ucode/clean', 'V=s'], cwd=sdk, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=180)
            subprocess.run(['make', 'package/ucode/compile', '-j2', 'V=s'], cwd=sdk, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=600)
        name = recipe['package']['name'] + '-' + recipe['package']['version'] + '.apk'
        artifacts = list((sdk / 'bin').rglob(name))
        if len(artifacts) != 1:
            raise ValueError('Expected exactly one newly built backport APK')
        shutil.copyfile(artifacts[0], output / name)
        report['artifact'] = read_apk(apk, output / name, recipe, recipe['package']['version'])
        shutil.copyfile(original, output / recipe['original']['file'])
        report['rollback'] = rollback
        report['complete'] = True
    except Exception as error:
        report['error'] = str(error)
    finally:
        makefile.write_bytes(before)
        private_patch.unlink(missing_ok=True)
        report['sdkRecipeRestored'] = digest(makefile) == recipe['sdk']['ucodeMakefileSha256'] and not private_patch.exists()
        report['complete'] = report['complete'] and report['sdkRecipeRestored']
        (output / 'build-result.json').write_text(json.dumps(report, indent=2) + '\n')
        if report['complete']:
            manifest = {key: report[key] for key in ('schema', 'id', 'portable', 'firmware', 'nativeAbi',
                'automaticNativeQualified', 'recipeSha256', 'builderSha256', 'source', 'patch', 'sdk', 'artifact', 'rollback')}
            (output / 'bm-rtnl-backport.json').write_text(json.dumps(manifest, indent=2) + '\n')
        lock.unlink()
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sdk', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--rollback-apk', type=Path, required=True)
    parser.add_argument('--sdk-archive', type=Path)
    args = parser.parse_args()
    result = build(args.sdk, args.output, args.rollback_apk, args.sdk_archive)
    print(json.dumps(result))
    raise SystemExit(0 if result['complete'] else 1)
