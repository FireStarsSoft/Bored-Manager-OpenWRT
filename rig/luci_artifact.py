"""Exercise the signed LuCI installer with temporary lab trust, never release keys."""
import copy
import json
import pathlib
import runpy
import subprocess
import tempfile

from lab_session import digest

ROOT = pathlib.Path(__file__).resolve().parent.parent
BUILDER = runpy.run_path(str(ROOT/'scripts/build-luci-backport.py'))
FILES = {'luci-original.uc', 'luci-patched.uc', 'apply-luci-backport.sh'}
MANIFEST = 'bm-luci-backport.json'


def verified_files(directory, original, patched):
    directory = pathlib.Path(directory).resolve()
    manifest_bytes = (directory/MANIFEST).read_bytes()
    manifest = json.loads(manifest_bytes)
    recipe = json.loads(BUILDER['RECIPE'].read_bytes())
    for key in ['schema', 'id', 'portable', 'firmware', 'owner', 'path', 'originalSha256', 'patchedSha256', 'sourceCommit', 'sdk', 'patch']:
        if manifest.get(key) != recipe[key]: raise ValueError('artifact recipe mismatch: '+key)
    if set(manifest.get('files', {})) != FILES: raise ValueError('unexpected artifact file set')
    template = (BUILDER['RECIPE'].parent/'apply.sh.in').read_text()
    expected = {'luci-original.uc': original, 'luci-patched.uc': patched,
                'apply-luci-backport.sh': BUILDER['render_installer'](recipe, template)}
    for name, body in expected.items():
        file = directory/name
        metadata = manifest['files'][name]
        if file.is_symlink() or file.read_bytes() != body or metadata != {'sha256': digest(body), 'bytes': len(body)}:
            raise ValueError('artifact payload mismatch: '+name)
    for key, body in [('builderSha256', pathlib.Path(BUILDER['__file__']).read_bytes()),
                      ('helperSha256', BUILDER['COMMON'].read_bytes()),
                      ('templateSha256', template.encode()), ('recipeSha256', BUILDER['RECIPE'].read_bytes())]:
        if manifest.get(key) != digest(body): raise ValueError('artifact build input mismatch: '+key)
    return {**expected, MANIFEST: manifest_bytes}


def stage_and_check(vm, directory, usign, original, patched):
    files = verified_files(directory, original, patched)
    usign = pathlib.Path(usign).resolve()
    if not usign.is_file(): raise ValueError('existing host usign executable required')
    target = '/usr/share/rpcd/ucode/luci'
    trust = vm.remote+'/luci-trust'
    command = 'sh '+vm.remote+'/apply-luci-backport.sh check '+trust
    report = {'path': str(pathlib.Path(directory).resolve()), 'manifestSha256': digest(files[MANIFEST]),
              'signatureKind': 'temporary lab trust only; not for production', 'negativeCases': []}
    vm.report['artifact'] = report
    temporary = None
    try:
        with tempfile.TemporaryDirectory(prefix='luci-sign-', dir=vm.root/'.secrets') as temporary:
            keydir = pathlib.Path(temporary)
            for stem in ['trusted', 'untrusted']:
                subprocess.run([str(usign), '-G', '-s', str(keydir/(stem+'.sec')), '-p', str(keydir/(stem+'.pub'))],
                               check=True, capture_output=True)

            def signature(body, key='trusted'):
                file, sig = keydir/'manifest', keydir/'manifest.sig'
                file.write_bytes(body)
                subprocess.run([str(usign), '-S', '-s', str(keydir/(key+'.sec')), '-m', str(file), '-x', str(sig)],
                               check=True, capture_output=True)
                return sig.read_bytes()

            genuine_signature = signature(files[MANIFEST])
            for name, body in files.items(): vm.upload(name, body)
            vm.upload(MANIFEST+'.sig', genuine_signature)
            public = (keydir/'trusted.pub').read_bytes()
            vm.upload('luci-lab.pub', public)
            vm.run('artifact-trust', 'mkdir '+trust+' && cp '+vm.remote+'/luci-lab.pub '+trust+'/bm-lab.pub')
            for name, body in [('lab-public.pub', public), ('lab-manifest.json', files[MANIFEST]),
                               ('lab-manifest.json.sig', genuine_signature)]:
                (vm.out/name).write_bytes(body)
            vm.run('artifact-valid-check', command)

            def denied(label):
                value = vm.run('artifact-reject-'+label, command, expected=None)
                unchanged = vm.read('artifact-live-'+label, 'sha256sum '+target).decode().split()[0] == digest(original)
                passed = value.returncode != 0 and unchanged
                report['negativeCases'].append({'name': label, 'exit': value.returncode, 'liveFileUnchanged': unchanged, 'passed': passed})
                vm.check('signed installer refuses '+label+' before mutation', passed)

            for name, body in [('missing-signature', b''), ('untrusted-signer', signature(files[MANIFEST], 'untrusted'))]:
                vm.upload(MANIFEST+'.sig', body); denied(name)
                vm.upload(MANIFEST+'.sig', genuine_signature)
            vm.upload(MANIFEST, files[MANIFEST]+b'\n'); denied('changed-manifest')
            vm.upload(MANIFEST, files[MANIFEST])
            for name, changes in [('schema', {'schema': 2}), ('identity', {'id': 'different'}),
                                  ('portable', {'portable': True}), ('owner', {'owner': 'luci-base-wrong'}),
                                  ('path', {'path': '/etc/config/network'}), ('hash', {'patchedSha256': '0'*64}),
                                  ('firmware', {'firmware': {**json.loads(files[MANIFEST])['firmware'], 'version': '0.0.0'}})]:
                changed = {**json.loads(files[MANIFEST]), **changes}
                body = (json.dumps(changed, indent=2)+'\n').encode()
                vm.upload(MANIFEST, body); vm.upload(MANIFEST+'.sig', signature(body)); denied('signed-wrong-'+name)
            vm.upload(MANIFEST, files[MANIFEST]); vm.upload(MANIFEST+'.sig', genuine_signature)
            for name in ['luci-original.uc', 'luci-patched.uc', 'apply-luci-backport.sh']:
                vm.upload(name, files[name]+b'\n# changed\n'); denied('changed-'+name)
                vm.upload(name, files[name])
            vm.run('artifact-link', 'mv '+vm.remote+'/luci-patched.uc '+vm.remote+'/luci-patched.saved && ln -s luci-patched.saved '+vm.remote+'/luci-patched.uc')
            try: denied('linked-payload')
            finally:
                vm.run('artifact-unlink', 'test -L '+vm.remote+'/luci-patched.uc && rm '+vm.remote+'/luci-patched.uc && mv '+vm.remote+'/luci-patched.saved '+vm.remote+'/luci-patched.uc')
            vm.run('artifact-valid-again', command)
            if files != verified_files(directory, original, patched): raise ValueError('artifact changed while checking')
            report['signatureChecksPassed'] = True
    finally:
        report['temporarySigningKeysRemoved'] = temporary is not None and not pathlib.Path(temporary).exists()
        vm.save()
    return 'sh '+vm.remote+'/apply-luci-backport.sh', trust
