#!/usr/bin/env python3
"""Build a separate, firmware-pinned network.sh compatibility artifact."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
RECIPE = ROOT / 'packages/compat/network-shell/recipe.json'

def digest(data):
    return hashlib.sha256(data).hexdigest()

def require_hash(path, expected):
    if path.is_symlink() or not path.is_file() or digest(path.read_bytes()) != expected:
        raise ValueError('Missing, linked or mismatched input: ' + str(path))

def payload(original, patch, recipe):
    if digest(original) != recipe['originalSha256'] or digest(patch) != recipe['patch']['sha256']:
        raise ValueError('Source or patch checksum differs')
    with tempfile.TemporaryDirectory(prefix='bm-network-build-') as tmp:
        path = Path(tmp) / 'lib/functions/network.sh'
        path.parent.mkdir(parents=True)
        path.write_bytes(original)
        subprocess.run(['patch', '--batch', '--fuzz=0', '-p1'], cwd=tmp, input=patch,
                       check=True, capture_output=True)
        result = path.read_bytes()
    if digest(result) != recipe['patchedSha256']:
        raise ValueError('Patched network.sh checksum differs')
    subprocess.run(['sh', '-n'], input=result, check=True, capture_output=True)
    return result

def render_installer(recipe, template):
    values = {'ID': recipe['id'], 'OWNER': recipe['owner'],
              'ORIGINAL': recipe['originalSha256'], 'PATCHED': recipe['patchedSha256'],
              'KEYS': '/usr/share/bm/keys'}
    values.update({k.upper(): v for k,v in recipe['firmware'].items()})
    values['ARCH'] = values.pop('ARCHITECTURE')
    for key, value in values.items():
        if not re.fullmatch(r'[A-Za-z0-9_/~.+-]+', value):
            raise ValueError('Unsafe recipe substitution: ' + key)
        template = template.replace('@' + key + '@', value)
    if re.search(r'@[A-Z_]+@', template):
        raise ValueError('Unresolved installer field')
    result = template.encode()
    subprocess.run(['sh', '-n'], input=result, check=True, capture_output=True)
    return result

def build(sdk, output, sdk_archive=None):
    recipe = json.loads(RECIPE.read_bytes())
    if output.exists():
        raise ValueError('Output directory already exists')
    subprocess.run(['python3', str(ROOT / 'rig/sdk-check.py'), str(sdk),
                    recipe['firmware']['version'], recipe['firmware']['target']], check=True)
    if sdk_archive:
        require_hash(sdk_archive, recipe['sdk']['sha256'])
    original_path = sdk / recipe['source']
    require_hash(original_path, recipe['originalSha256'])
    patch_path = RECIPE.parent / recipe['patch']['file']
    require_hash(patch_path, recipe['patch']['sha256'])
    original = original_path.read_bytes()
    patched = payload(original, patch_path.read_bytes(), recipe)
    template = (RECIPE.parent / 'apply.sh.in').read_text()
    files = {'original.sh': original, 'patched.sh': patched,
             'apply-network-backport.sh': render_installer(recipe, template)}
    manifest = {k: recipe[k] for k in ['schema','id','portable','firmware','owner','path','originalSha256','patchedSha256']}
    manifest['files'] = {name: {'sha256': digest(data), 'bytes': len(data)} for name,data in files.items()}
    manifest['recipeSha256'] = digest(RECIPE.read_bytes())
    manifest['patch'] = recipe['patch']
    manifest['sdk'] = recipe['sdk']
    manifest['sdkArchiveVerified'] = sdk_archive is not None
    manifest['builderSha256'] = digest(Path(__file__).read_bytes())
    manifest['templateSha256'] = digest(template.encode())
    output.mkdir(mode=0o700)
    for name,data in files.items():
        (output / name).write_bytes(data)
    (output / 'bm-network-backport.json').write_text(json.dumps(manifest, indent=2) + '\n')
    return manifest

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sdk', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--sdk-archive', type=Path)
    args = parser.parse_args()
    manifest = build(args.sdk.resolve(), args.output.resolve(), args.sdk_archive)
    print(json.dumps({'complete': True, 'id': manifest['id'], 'output': str(args.output),
                      'sdkArchiveVerified': manifest['sdkArchiveVerified'], 'signed': False}))

if __name__ == '__main__':
    main()

