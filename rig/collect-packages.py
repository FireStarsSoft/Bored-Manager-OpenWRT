"""Collect current SDK APKs only after verifying payload, modes and metadata."""
import hashlib
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

PORTABLE = ['bm-agent', 'bm-wanbind', 'bm-pppoe-pool', 'bm-ui', 'luci-app-bm']


def digest(data):
    return hashlib.sha256(data).hexdigest()


def source_payload(repo, sdk, name):
    """Expected installed bytes, including the SDK's LuCI JS transform."""
    package = repo / 'packages' / name
    if name == 'bm-native':
        # Compiled/stripped by the target toolchain; integrity is checked below.
        return {'usr/lib/ucode/bmfast.so': None}
    if name not in PORTABLE:
        raise ValueError('Unsupported package: ' + name)
    roots = [('root', ''), ('htdocs', 'www/')] if name == 'luci-app-bm' else [('files', '')]
    expected = {}
    minify = name == 'luci-app-bm' and 'CONFIG_LUCI_JSMIN=y' in (sdk / '.config').read_text().splitlines()
    for folder, prefix in roots:
        for file in sorted((package / folder).rglob('*')):
            if file.is_symlink():
                raise ValueError('Unexpected source symlink: ' + str(file))
            # Same source-only exemptions as scripts/check-packages.mjs.
            if not file.is_file() or file.name in ('README.md', '.gitkeep'):
                continue
            data = file.read_bytes()
            if minify and folder == 'htdocs' and file.suffix == '.js':
                data = subprocess.run([str(sdk / 'staging_dir/hostpkg/bin/jsmin')],
                                      input=data, check=True, capture_output=True).stdout
            expected[prefix + file.relative_to(package / folder).as_posix()] = data
    if not expected:
        raise ValueError('Empty package source: ' + name)
    return expected


def file_mode(path):
    if path.startswith('etc/config/'):
        return 0o600
    if path.startswith(('etc/init.d/', 'usr/sbin/')) or path == 'usr/lib/ucode/bmfast.so':
        return 0o755
    return 0o644


def validate_payload(metadata, expected, name):
    """Reject stale files and unsafe archive paths before extracting anything."""
    files = {}
    directories = set()
    for directory in metadata.get('paths', []):
        parent = directory.get('name', '')
        if parent and (parent.startswith('/') or '\\' in parent or any(p in ('', '.', '..') for p in parent.split('/'))):
            raise ValueError('Unsafe APK directory: ' + parent)
        if parent in directories:
            raise ValueError('Duplicate APK directory: ' + parent)
        directories.add(parent)
        if directory.get('acl') != {'mode': 0o755, 'user': 'root', 'group': 'root'}:
            raise ValueError('Unexpected directory permissions: ' + parent)
        for file in directory.get('files', []):
            leaf = file.get('name', '')
            if not leaf or leaf in ('.', '..') or '/' in leaf or '\\' in leaf:
                raise ValueError('Unsafe APK filename: ' + leaf)
            path = parent + '/' + leaf if parent else leaf
            if path in files or not re.fullmatch(r'[0-9a-f]{64}', file.get('hash', '')) or 'target' in file:
                raise ValueError('Duplicate or non-regular APK file: ' + path)
            if file.get('acl') != {'mode': file_mode(path), 'user': 'root', 'group': 'root'}:
                raise ValueError('Unexpected file permissions: ' + path)
            files[path] = file
    listed = 'lib/apk/packages/' + name + '.list'
    contents = dict(expected)
    conffiles = sorted(path for path in expected if path.startswith('etc/config/'))
    if conffiles:
        base = 'lib/apk/packages/' + name
        contents[base + '.conffiles'] = ''.join('/' + path + '\n' for path in conffiles).encode()
        contents[base + '.conffiles_static'] = ''.join(
            '/' + path + ' ' + digest(expected[path]) + '\n' for path in conffiles).encode()
    wanted = set(contents) | {listed}
    if set(files) != wanted:
        raise ValueError('Payload differs: extra=' + str(sorted(set(files) - wanted)) +
                         ' missing=' + str(sorted(wanted - set(files))))
    wanted_dirs = {''} | {str(p) for file in wanted for p in pathlib.PurePosixPath(file).parents if str(p) != '.'}
    if name == 'bm-agent':
        # Reserved by its Makefile; optional feature packages populate it.
        wanted_dirs.add('usr/share/bm/features')
    if directories != wanted_dirs:
        raise ValueError('Payload directories differ from installed files')
    for path, data in contents.items():
        if data is not None and (files[path]['hash'] != digest(data) or files[path].get('size') != len(data)):
            raise ValueError('Payload bytes differ from source: ' + path)
    return files


def verify_native_profile(catalogue, arch, binary):
    """Pin the installed (stripped) payload, never a debug build-directory copy.

    A build on an architecture with no profile is useful packaging evidence;
    it does not add a profile or enable native on that architecture.
    """
    if not isinstance(catalogue, dict) or catalogue.get('schema') != 1 or not isinstance(catalogue.get('profiles'), list):
        raise ValueError('Malformed native compatibility catalogue')
    profiles = [p for p in catalogue['profiles'] if isinstance(p, dict) and
                isinstance(p.get('firmware'), dict) and p['firmware'].get('architecture') == arch]
    if not profiles:
        return
    hashes = [p.get('nativeSha256') for p in profiles]
    if any(not isinstance(h, str) or not re.fullmatch('[0-9a-f]{64}', h) for h in hashes):
        raise ValueError('Native profile has an invalid binary checksum')
    if digest(binary) not in hashes:
        raise ValueError('Installed native payload checksum differs from the compatibility profiles for ' + arch)


def verify_artifact(sdk, repo, artifact, name, release):
    apk = sdk / 'staging_dir/host/bin/apk'
    metadata = json.loads(subprocess.run([str(apk), 'adbdump', '--format', 'json', str(artifact)],
                                        check=True, capture_output=True, text=True).stdout)
    info = metadata['info']
    arch = info['arch']
    if info['name'] != name or not re.fullmatch(re.escape(release) + r'-r\d+', info['version']):
        raise ValueError('Artifact metadata does not match release: ' + str(artifact))
    if not re.fullmatch(r'[a-zA-Z0-9_+-]+', arch) or (name == 'bm-native') == (arch in ['all', 'noarch']):
        raise ValueError('Unexpected artifact architecture for ' + name + ': ' + arch)
    expected = source_payload(repo, sdk, name)
    files = validate_payload(metadata, expected, name)
    with tempfile.TemporaryDirectory(prefix='bm-apk-verify-') as temp:
        # Extract only: no installation, dependency changes or package scripts.
        subprocess.run([str(apk), 'extract', '--allow-untrusted', '--no-chown',
                        '--destination', temp, str(artifact)], check=True, capture_output=True)
        root = pathlib.Path(temp)
        for path, entry in files.items():
            file = root / path
            if file.is_symlink() or not file.is_file() or digest(file.read_bytes()) != entry['hash']:
                raise ValueError('Extracted payload integrity mismatch: ' + path)
        listing = (root / ('lib/apk/packages/' + name + '.list')).read_text().splitlines()
        if len(listing) != len(expected) or set(listing) != {'/' + path for path in expected}:
            raise ValueError('APK installed-file list differs from payload: ' + name)
        if name == 'bm-native':
            catalogue = json.loads((repo / 'packages/bm-agent/files/usr/share/bm/native-compat.json').read_text())
            verify_native_profile(catalogue, arch, (root / 'usr/lib/ucode/bmfast.so').read_bytes())
    return arch


def collect(sdk, repo, output, names):
    if not names or len(set(names)) != len(names):
        raise ValueError('Expected a nonempty, unique package selection')
    release = json.loads((repo / 'packages/version.json').read_text())['release']
    selected = []
    for name in names:
        if name not in PORTABLE + ['bm-native']:
            raise ValueError('Unsupported package: ' + name)
        candidates = list((sdk / 'bin').rglob(name + '-' + release + '-r*.apk'))
        if len(candidates) != 1:
            raise ValueError('Expected exactly one current artifact for ' + name + ': ' + str(candidates))
        artifact = candidates[0]
        selected.append((artifact, verify_artifact(sdk, repo, artifact, name, release)))
    # A bad last package must not leave a partially replaced output set.
    output.mkdir(parents=True, exist_ok=True)
    old_apks = list(output.glob('*.apk'))
    if any(not any(file.name.startswith(name + '-') for name in PORTABLE + ['bm-native']) for file in old_apks):
        raise ValueError('Output contains an unrelated APK; use a dedicated output directory')
    index = []
    for artifact, arch in selected:
        name = artifact.name if arch in ['all', 'noarch'] else artifact.stem + '_' + arch + '.apk'
        shutil.copy2(artifact, output / name)
        index.append({'file': name, 'arch': 'all' if arch == 'noarch' else arch})
    for file in old_apks:
        if file.name not in {row['file'] for row in index}:
            file.unlink()
    (output / 'apk-metadata.json').write_text(json.dumps(index, indent=2) + '\n')
    (output / 'sha256sums.txt').write_text(''.join(
        digest((output / row['file']).read_bytes()) + '  ./' + row['file'] + '\n'
        for row in sorted(index, key=lambda row: row['file'])))
    print('Verified and collected ' + str(len(selected)) + ' packages at ' + release)


if __name__ == '__main__':
    try:
        collect(*map(pathlib.Path, sys.argv[1:4]), sys.argv[4:] or PORTABLE)
    except (ValueError, KeyError, subprocess.CalledProcessError) as error:
        raise SystemExit(str(error))
