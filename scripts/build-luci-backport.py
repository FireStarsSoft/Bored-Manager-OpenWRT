#!/usr/bin/env python3
"""Build the separately signed, firmware-pinned LuCI IPv6 stats artifact."""
import argparse
import json
from pathlib import Path
import runpy
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
RECIPE = ROOT/'packages/compat/luci-stats/recipe.json'
COMMON = ROOT/'scripts/build-network-backport.py'
helpers = runpy.run_path(str(COMMON))
digest, require_hash, render_installer = (helpers[name] for name in ['digest', 'require_hash', 'render_installer'])


def payload(original, patch, recipe):
    if digest(original) != recipe['originalSha256'] or digest(patch) != recipe['patch']['sha256']:
        raise ValueError('Source or patch checksum differs')
    with tempfile.TemporaryDirectory(prefix='bm-luci-build-') as tmp:
        target = Path(tmp)/'modules/luci-base/root/usr/share/rpcd/ucode/luci'
        target.parent.mkdir(parents=True)
        target.write_bytes(original)
        subprocess.run(['patch', '--batch', '--fuzz=0', '-p1'], cwd=tmp, input=patch, check=True, capture_output=True)
        result = target.read_bytes()
    if digest(result) != recipe['patchedSha256']:
        raise ValueError('Patched LuCI checksum differs')
    return result


def build(sdk, output, sdk_archive=None):
    recipe_bytes = RECIPE.read_bytes()
    recipe = json.loads(recipe_bytes)
    if output.exists(): raise ValueError('Output directory already exists')
    subprocess.run(['python3', str(ROOT/'rig/sdk-check.py'), str(sdk),
                    recipe['firmware']['version'], recipe['firmware']['target']], check=True)
    if sdk_archive: require_hash(sdk_archive, recipe['sdk']['sha256'])
    feed = (sdk/'feeds/luci').resolve()
    commit = subprocess.check_output(['git', '-c', 'safe.directory='+str(feed), '-C', str(feed), 'rev-parse', 'HEAD'], text=True).strip()
    if commit != recipe['sourceCommit']: raise ValueError('LuCI feed commit differs from pinned source')
    original_path = sdk/recipe['source']
    patch_path = RECIPE.parent/recipe['patch']['file']
    require_hash(original_path, recipe['originalSha256'])
    require_hash(patch_path, recipe['patch']['sha256'])
    original = original_path.read_bytes()
    patched = payload(original, patch_path.read_bytes(), recipe)
    template = (RECIPE.parent/'apply.sh.in').read_text()
    files = {'luci-original.uc': original, 'luci-patched.uc': patched,
             'apply-luci-backport.sh': render_installer(recipe, template)}
    manifest = {key: recipe[key] for key in ['schema', 'id', 'portable', 'firmware', 'owner', 'path', 'originalSha256', 'patchedSha256']}
    manifest.update(files={name: {'sha256': digest(body), 'bytes': len(body)} for name, body in files.items()},
                    recipeSha256=digest(recipe_bytes), patch=recipe['patch'], sdk=recipe['sdk'],
                    sourceCommit=commit, sdkArchiveVerified=sdk_archive is not None,
                    builderSha256=digest(Path(__file__).read_bytes()), helperSha256=digest(COMMON.read_bytes()),
                    templateSha256=digest(template.encode()))
    require_hash(RECIPE, digest(recipe_bytes)); require_hash(original_path, recipe['originalSha256'])
    output.mkdir(mode=0o700)
    for name, body in files.items(): (output/name).write_bytes(body)
    (output/'bm-luci-backport.json').write_text(json.dumps(manifest, indent=2)+'\n')
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['sdk', 'output']: parser.add_argument('--'+name, type=Path, required=True)
    parser.add_argument('--sdk-archive', type=Path)
    args = parser.parse_args()
    manifest = build(args.sdk.resolve(), args.output.resolve(), args.sdk_archive)
    print(json.dumps({'complete': True, 'id': manifest['id'], 'output': str(args.output),
                      'sdkArchiveVerified': manifest['sdkArchiveVerified'], 'signed': False}))


if __name__ == '__main__': main()
