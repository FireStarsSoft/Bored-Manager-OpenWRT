import copy
import json
import os
import pathlib
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import decision_session as ds


def inventories():
    original = {'schema': 1, 'reportSha256': 'a' * 64, 'sourceManifestSha256': '1' * 64, 'packages': {}, 'payload': {}}
    for name in sorted(ds.NAMES):
        paths = ds.MODIFIED if name == 'bm-wanbind' else {'usr/share/test/' + name}
        files = {p: {'sha256': ds.sha(('original:' + p).encode()), 'mode': 420, 'acl': {'mode': 420},
                     'size': len(('original:'+p).encode()), 'metadata': {'name': pathlib.PurePosixPath(p).name, 'mtime': 42}} for p in paths}
        original['packages'][name] = {'sha256': ds.sha(name.encode()), 'info': {
            'name': name, 'version': '3.0.0-r1', 'arch': 'x86_64' if name == 'bm-native' else 'all'}, 'payload': files,
            'metadata': {'scripts': {'post-upgrade': '#!/bin/sh\nexit 0\n'}}, 'directories': {'usr': {'name': 'usr', 'acl': {'mode': 493}}}}
        original['payload'].update(files)
    def registry(inventory):
        pkg = inventory['packages']['bm-wanbind']
        text = ''.join('/'+p+'\n' for p in sorted(pkg['payload']) if p != ds.REGISTRY)
        row = {'sha256': ds.sha(text.encode()), 'size': len(text), 'mode': 420, 'acl': {'mode': 420},
               'metadata': {'name': 'bm-wanbind.list', 'mtime': 42}}
        inventory['payload'][ds.REGISTRY] = pkg['payload'][ds.REGISTRY] = row
        pkg['registry'] = {'text': text, 'sha256': ds.sha(text.encode()), 'bytes': len(text)}
    registry(original)
    diagnostic = copy.deepcopy(original)
    diagnostic['reportSha256'] = 'b' * 64
    package = diagnostic['packages']['bm-wanbind']
    package['sha256'] = ds.sha(b'diagnostic-apk')
    for p in ds.MODIFIED | {ds.ADDED}:
        row = {'sha256': ds.sha(('diagnostic:' + p).encode()), 'mode': 420, 'acl': {'mode': 420},
               'size': len(('diagnostic:'+p).encode()), 'metadata': {'name': pathlib.PurePosixPath(p).name, 'mtime': 42}}
        package['payload'][p] = diagnostic['payload'][p] = row
    registry(diagnostic)
    return original, diagnostic


def pins():
    return {'target': 'bm-scale-s500', 'host': '127.0.0.1', 'port': 2222,
            'boot': '12345678-1234-1234-1234-123456789abc', 'taskId': '1791019999999999999',
            'config': {p: ds.sha(('config:' + p).encode()) for p in ds.CONFIGS},
            'firmware': {p: ds.sha(('firmware:' + p).encode()) for p in ds.FIRMWARE},
            'stickySha256': ds.sha(b'sticky')}


class CorrespondenceTests(unittest.TestCase):
    def test_exact_delta(self):
        a, b = inventories()
        result = ds.correspondence(a, b)
        self.assertEqual(result['modified'], sorted(ds.MODIFIED))
        self.assertFalse(result['acceptance'])
        self.assertEqual(result['derivedRegistry']['addedLine'], '/'+ds.ADDED+'\n')
        self.assertTrue(result['derivedRegistry']['orderPreserved'])

    def test_registry_cannot_hide_reorder_duplicate_or_size_drift(self):
        for kind in ('reorder', 'duplicate', 'size', 'missingproof'):
            a, b = inventories()
            pkg = b['packages']['bm-wanbind']
            if kind == 'missingproof':
                del pkg['registry']
            elif kind == 'size':
                pkg['registry']['bytes'] += 1
            else:
                lines = pkg['registry']['text'].splitlines(keepends=True)
                text = ''.join(reversed(lines)) if kind == 'reorder' else ''.join(lines+[lines[0]])
                pkg['registry'].update(text=text,sha256=ds.sha(text.encode()),bytes=len(text))
                pkg['payload'][ds.REGISTRY].update(sha256=ds.sha(text.encode()),size=len(text))
            with self.assertRaises(ValueError,msg=kind):
                ds.correspondence(a,b)

    def test_declared_extraction_caps_reject_before_child(self):
        a, _ = inventories()
        pkg = a['packages']['bm-wanbind']
        with patch.object(ds, 'bounded_dump') as runner:
            pkg['payload'][ds.REGISTRY]['size'] = 65537
            with self.assertRaisesRegex(ValueError, 'size bound'):
                ds.extract_registry(pkg, '/pinned/apk')
            runner.assert_not_called()

    def test_other_package_native_and_metadata_refused(self):
        for package in ds.NAMES - {'bm-wanbind'}:
            a, b = inventories()
            b['packages'][package]['sha256'] = 'd' * 64
            with self.assertRaisesRegex(ValueError, 'other package/native'):
                ds.correspondence(a, b)
        a, b = inventories()
        b['packages']['bm-wanbind']['info']['depends'] = ['foreign']
        with self.assertRaisesRegex(ValueError, 'metadata'):
            ds.correspondence(a, b)

    def test_maintainer_scripts_triggers_directory_and_file_metadata_refused(self):
        for kind in ('script', 'trigger', 'directory', 'mtime', 'fileunknown', 'helperowner'):
            a, b = inventories()
            pkg = b['packages']['bm-wanbind']
            if kind == 'script':
                pkg['metadata']['scripts']['post-upgrade'] = 'foreign maintainer hook'
            elif kind == 'trigger':
                pkg['metadata']['triggers'] = ['foreign']
            elif kind == 'directory':
                pkg['directories']['usr']['acl']['mode'] = 511
            elif kind == 'helperowner':
                b['payload'][ds.ADDED]['acl']['user'] = 'nobody'
            else:
                b['payload'][sorted(ds.MODIFIED)[0]]['metadata']['mtime' if kind == 'mtime' else 'unknown'] = 43
            with self.assertRaises(ValueError, msg=kind):
                ds.correspondence(a, b)

    def test_duplicate_directory_and_file_directory_collision_refused(self):
        file = {'name': 'x', 'hash': 'e'*64, 'size': 1, 'acl': {'mode': 420}}
        with self.assertRaisesRegex(ValueError, 'duplicate APK directory'):
            ds.payload_paths({'paths': [{'name': 'usr', 'files': [file]}, {'name': 'usr', 'files': []}]})
        with self.assertRaisesRegex(ValueError, 'collision'):
            ds.payload_paths({'paths': [{'files': [dict(file, name='usr')]}, {'name': 'usr/share', 'files': []}]})

    def test_four_paths_not_wildcard_or_mode_permission(self):
        for action in ('remove', 'extra', 'mode', 'nochange', 'helpermode'):
            a, b = inventories()
            p = sorted(ds.MODIFIED)[0]
            if action == 'remove':
                del b['payload'][p]
            elif action == 'extra':
                b['payload']['usr/share/foreign'] = b['payload'][p]
            elif action == 'mode':
                b['payload'][p]['acl']['mode'] = 493
            elif action == 'nochange':
                b['payload'][p] = a['payload'][p]
            else:
                b['payload'][ds.ADDED]['mode'] = 493
            with self.assertRaises(ValueError, msg=action):
                ds.correspondence(a, b)

    def test_explicit_build_metadata_delta_only(self):
        a, b = inventories()
        for key in ('build-time', 'installed-size'):
            a['packages']['bm-wanbind']['info'][key] = 100
            b['packages']['bm-wanbind']['info'][key] = 101
        self.assertEqual(set(ds.correspondence(a, b)['metadataDelta']), {'build-time', 'installed-size'})
        a['packages']['bm-wanbind']['info']['hashes'] = 'a' * 40
        b['packages']['bm-wanbind']['info']['hashes'] = 'b' * 40
        self.assertIn('hashes', ds.correspondence(a, b)['metadataDelta'])
        b['packages']['bm-wanbind']['info']['installed-size'] = True
        with self.assertRaises(ValueError):
            ds.correspondence(a, b)

    def test_malformed_json_and_payload(self):
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            ds.decode(b'{"a":1,"a":2}')
        with self.assertRaises(ValueError):
            ds.decode(b' ' * (ds.MAX_JSON + 1))
        valid = {'paths': [{'name': 'usr/share/test', 'files': [{'name': 'x', 'hash': 'e' * 64, 'size': 1, 'acl': {'mode': 420}}]}]}
        self.assertIn('usr/share/test/x', ds.payload_paths(valid))
        for parent, name, extra in [('../usr', 'x', {}), ('/usr', 'x', {}), ('usr', '../x', {}),
                                    ('usr', 'x', {'target': 'elsewhere'}), ('usr', 'x', {'hash': 'unread'}),
                                    ('usr', 'x', {'acl': {'mode': 0o4755}})]:
            bad = copy.deepcopy(valid)
            bad['paths'][0]['name'] = parent
            bad['paths'][0]['files'][0].update(name=name, **extra)
            with self.assertRaises(ValueError):
                ds.payload_paths(bad)
        valid['paths'][0]['files'] *= 2
        with self.assertRaises(ValueError):
            ds.payload_paths(valid)

    def test_file_bounds_and_symlink(self):
        with tempfile.TemporaryDirectory() as temp:
            p = pathlib.Path(temp) / 'input'
            p.write_bytes(b'12345')
            self.assertEqual(ds.read_regular(p, 5), b'12345')
            with self.assertRaises(ValueError):
                ds.read_regular(p, 4)
            q = pathlib.Path(temp) / 'link'
            q.symlink_to(p)
            with self.assertRaises(ValueError):
                ds.read_regular(q, 5)

    def test_variant_manifest_and_source_payload_pins(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            a, b = inventories()
            src = lambda p: 'packages/bm-wanbind/files/' + p
            base = {src(p): row['sha256'] for p, row in a['packages']['bm-wanbind']['payload'].items() if p != ds.REGISTRY}
            base['packages/ci/probes/unchanged.uc'] = ds.sha(b'probe')
            original = dict(base)
            original['rig/tool.py'] = ds.sha(b'old rig')
            base['rig/tool.py'] = ds.sha(b'reviewed rig')
            variant = dict(base)
            variant.update({src(p): row['sha256'] for p, row in b['packages']['bm-wanbind']['payload'].items() if p != ds.REGISTRY})
            for name, h in variant.items():
                target = root / 'source' / name
                target.parent.mkdir(parents=True, exist_ok=True)
                if name.startswith('packages/bm-wanbind/files/'):
                    target.write_bytes(('diagnostic:' + name.removeprefix('packages/bm-wanbind/files/')).encode())
                else:
                    target.write_bytes(b'probe' if name.startswith('packages/') else b'reviewed rig')
            paths = [root/'original.json', root/'base.json', root/'source-hashes.json']
            for path, body in zip(paths, (original, base, variant)):
                path.write_text(json.dumps(body))
            hashes = [ds.sha(p.read_bytes()) for p in paths]
            a['sourceManifestSha256'], b['sourceManifestSha256'] = hashes[0], hashes[2]
            report = dict(case='sticky-decision-trace-build', complete=True, sourceUnchanged=True,
                          diagnostic=True, acceptance=False, vmAccess=False, installed=False,
                          baseManifestSha256=hashes[1], manifestSha256=hashes[2], files=len(variant),
                          delta={src(p): {'before': base.get(src(p)), 'after': variant[src(p)]} for p in ds.MODIFIED | {ds.ADDED}})
            report_path = root/'result.json'

            def check():
                report_path.write_text(json.dumps(report))
                return ds.verify_variant(ds.correspondence(a, b), report_path, ds.sha(report_path.read_bytes()),
                                         paths[1], hashes[1], paths[0], hashes[0])

            self.assertEqual(check()['delta'], report['delta'])
            report['delta'][src(ds.ADDED)]['before'] = '0' * 64
            with self.assertRaisesRegex(ValueError, 'declaration'):
                check()
            report['delta'][src(ds.ADDED)]['before'] = None
            (root/'source'/src(sorted(ds.MODIFIED)[0])).write_bytes(b'tampered')
            with self.assertRaisesRegex(ValueError, 'source hash'):
                check()
            base['packages/ci/probes/unchanged.uc'] = '0' * 64
            paths[1].write_text(json.dumps(base))
            hashes[1] = ds.sha(paths[1].read_bytes())
            report['baseManifestSha256'] = hashes[1]
            with self.assertRaisesRegex(ValueError, 'product/probe'):
                check()

    def test_sealed_build_pins_and_archives(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            (root / 'apks').mkdir()
            tool = root / 'apk'
            tool.write_bytes(b'tool')
            rows, metas = [], {}
            for name in sorted(ds.NAMES):
                body = name.encode()
                (root / 'apks' / (name + '.apk')).write_bytes(body)
                rows.append({'file': name + '.apk', 'sha256': ds.sha(body)})
                metas[name + '.apk'] = {'info': {'name': name, 'version': '3.0.0-r1',
                    'arch': 'x86_64' if name == 'bm-native' else 'all'}, 'paths': [{'name': 'usr/test',
                    'files': [{'name': name, 'hash': 'f' * 64, 'size': 1, 'acl': {'mode': 420}}]}]}
                if name == 'bm-wanbind':
                    text = '/usr/test/bm-wanbind\n'
                    metas[name+'.apk']['paths'].append({'name': 'lib/apk/packages','files': [
                        {'name': 'bm-wanbind.list','hash': ds.sha(text.encode()),'size': len(text),'acl': {'mode': 420}}]})
            report = root / 'result.json'

            def inspect(overrides=None):
                report.write_text(json.dumps(dict(complete=True, installed=False, manifestUnchanged=True, sourceDrift=[], sourceManifestSha256='1'*64, target='x86/64', apks=rows, **(overrides or {}))))
                return ds.inspect_build(report, ds.sha(report.read_bytes()), tool, ds.sha(b'tool'))

            with patch.object(ds, 'bounded_dump', side_effect=lambda argv, **kw: json.dumps(metas[pathlib.Path(argv[-1]).name]).encode()), patch.object(ds,'extract_registry',return_value={'text': '/usr/test/bm-wanbind\n','sha256': ds.sha(b'/usr/test/bm-wanbind\n'),'bytes': 21}):
                self.assertEqual(set(inspect()['packages']), ds.NAMES)
                rows[0]['file'] = '../bad.apk'
                with self.assertRaises(ValueError):
                    inspect()
                rows[0]['file'] = sorted(ds.NAMES)[0] + '.apk'
                rows[0]['sha256'] = '0' * 64
                with self.assertRaises(ValueError):
                    inspect()
                rows[0]['sha256'] = ds.sha(sorted(ds.NAMES)[0].encode())
                metas[rows[0]['file']]['info']['arch'] = 'arm'
                with self.assertRaises(ValueError):
                    inspect()
                with self.assertRaises(ValueError):
                    ds.inspect_build(report, '0' * 64, tool, ds.sha(b'tool'))


@unittest.skipUnless(os.name == 'posix', 'POSIX owned-group process and shell checks')
class ProcessTests(unittest.TestCase):
    def test_installed_dependency_query_not_description_and_missing_wrong_version(self):
        with tempfile.TemporaryDirectory() as temp:
            root=pathlib.Path(temp)
            state=root/'installed.json';state.write_text(json.dumps(dict.fromkeys(ds.NAMES,'3.0.0-r1')))
            tool=root/'apk'
            tool.write_text('#!'+sys.executable+'\nimport sys,json,pathlib\n'
                'if sys.argv[1:3]==["info","-v"]: print("description\\nhomepage\\ninstalled size: 1 MiB");sys.exit(0)\n'
                'if len(sys.argv)!=5 or sys.argv[1:4]!=["info","--no-network","--exists"]:sys.exit(99)\n'
                'name,version=sys.argv[4].split("=")\n'
                'installed=json.loads(pathlib.Path('+repr(str(state))+').read_text())\n'
                'if installed.get(name)!=version:sys.exit(1)\n'
                'print(name)\n')
            tool.chmod(0o755)
            env=dict(os.environ,PATH=str(root)+':'+os.environ['PATH'])
            def run(name,version='3.0.0-r1'):
                return subprocess.run(['/bin/sh','-c',ds.installed_version_command(name,version)],env=env,capture_output=True,timeout=3)
            for name in sorted(ds.NAMES):
                value=run(name);self.assertEqual(value.returncode,0,value.stderr.decode());self.assertEqual(value.stdout,b'')
            descriptive=subprocess.run([str(tool),'info','-v','bm-agent'],capture_output=True,timeout=3)
            self.assertEqual(descriptive.returncode,0)
            self.assertNotEqual(descriptive.stdout.strip(),b'bm-agent-3.0.0-r1')
            wrong=run('bm-agent','0.0.0-r0')
            self.assertEqual(wrong.returncode,1);self.assertEqual(wrong.stdout,b'')
            self.assertIn(b'bm-agent=0.0.0-r0',wrong.stderr)
            installed=json.loads(state.read_text());del installed['bm-agent'];state.write_text(json.dumps(installed))
            missing=run('bm-agent')
            self.assertEqual(missing.returncode,1);self.assertIn(b'bm-agent=3.0.0-r1',missing.stderr)
            for name,version in [('foreign','3.0.0-r1'),('bm-agent',''),('bm-agent','3.0.0-r1; true'),('bm-agent','9'*33)]:
                with self.assertRaises(ValueError):ds.installed_version_command(name,version)

    @unittest.skipUnless(os.environ.get('UCODE_BIN'), 'real pinned UCODE_BIN required')
    def test_real_ucode_lstat_types_modes_links_and_identity(self):
        runtime = os.environ['UCODE_BIN']
        def run(path,fmt,kind='file'):
            args=shlex.split(ds.stat_command(str(path),fmt,kind))
            return subprocess.run([runtime,'-L',str(pathlib.Path(runtime).parent/'*.so'),*args[1:]],
                                  capture_output=True,timeout=3)
        with tempfile.TemporaryDirectory() as temp:
            root=pathlib.Path(temp);root.chmod(0o700)
            file=root/'regular';file.write_bytes(b'abc');file.chmod(0o640)
            symlink=root/'symlink';symlink.symlink_to(file)
            link=root/'hardlink';os.link(file,link)
            st=file.lstat()
            for fmt,wanted in [('%u:%a',f'{st.st_uid}:640\n'),('%u:%a:%h',f'{st.st_uid}:640:2\n'),
                               ('%a','640\n'),('%s','3\n'),('%d:%i:%u:%a',f'{st.st_dev}:{st.st_ino}:{st.st_uid}:640\n')]:
                value=run(file,fmt)
                self.assertEqual(value.returncode,0,value.stderr.decode())
                self.assertEqual(value.stdout,wanted.encode())
            value=run(root,'%u:%a',kind='directory')
            self.assertEqual(value.stdout,f'{root.stat().st_uid}:700\n'.encode())
            self.assertEqual(value.returncode,0)
            for path,kind in [(symlink,'file'),(root/'missing','file'),(root,'file'),(file,'directory')]:
                value=run(path,'%u:%a',kind)
                self.assertEqual(value.returncode,1)
                self.assertEqual(value.stdout,b'')
            for path in ('relative','/tmp/../foreign','$foreign','/tmp/x;rm','/tmp/'+'x'*1024):
                with self.assertRaises(ValueError):ds.stat_command(path,'%a')
            with self.assertRaises(ValueError):ds.stat_command('/tmp/x','%f')
            valid={'type':'file','mode':0o640,'uid':0,'nlink':1,'size':3,'inode':1,'dev':{'major':8,'minor':80}}
            module=root/'fs.uc'
            args=shlex.split(ds.stat_command(str(file),'%d:%i:%u:%a'))
            for field,bad in [('dev',None),('dev',{'major':True,'minor':1}),('dev',{'major':-1,'minor':1}),
                              ('dev',{'major':1<<32,'minor':1}),('dev',{'major':1,'minor':1<<32}),
                              ('dev',{'major':1<<31,'minor':1}),('inode',0),('mode',True)]:
                row=dict(valid);row[field]=bad
                module.write_text('export function lstat(p) { return '+json.dumps(row)+'; };\n')
                value=subprocess.run([runtime,'-L',str(root/'*.uc'),*args[1:]],capture_output=True,timeout=3)
                self.assertEqual(value.returncode,1,(field,bad,value.stderr))
                self.assertEqual(value.stdout,b'')
            valid['dev']={'major':4096,'minor':256}
            module.write_text('export function lstat(p) { return '+json.dumps(valid)+'; };\n')
            value=subprocess.run([runtime,'-L',str(root/'*.uc'),*args[1:]],capture_output=True,timeout=3)
            self.assertEqual(value.returncode,0,value.stderr.decode())
            self.assertEqual(value.stdout,f'{os.makedev(4096,256)}:1:0:640\n'.encode())

    @unittest.skipUnless(os.environ.get('UCODE_BIN') and os.getuid()==0, 'real root ucode preflight')
    def test_readonly_capability_inventory_and_missing_dependency(self):
        import shutil
        runtime=os.environ['UCODE_BIN']
        with tempfile.TemporaryDirectory() as temp:
            root=pathlib.Path(temp)
            tool=root/'ucode'
            tool.write_text('#!'+sys.executable+'\nimport os,sys\nos.execv('+repr(runtime)+
                ',["ucode","-L",'+repr(str(pathlib.Path(runtime).parent/'*.so'))+',*sys.argv[1:]])\n')
            tool.chmod(0o755)
            apk=root/'apk';apk.write_text('#!/bin/sh\n[ "$*" = "add --no-scripts --no-network --wait 10 --version" ] || exit 99\nprintf "apk-tools fake readonly version\\n"\n');apk.chmod(0o755)
            code=ds.capability_preflight().replace('/usr/bin/ucode',str(tool))
            env=dict(os.environ,PATH=str(root)+':'+os.environ['PATH'])
            value=subprocess.run(['/bin/sh'],input=code.encode(),env=env,capture_output=True,timeout=5)
            self.assertEqual(value.returncode,0,value.stderr.decode())
            self.assertEqual(value.stdout,b'')
            self.assertIn(b'metadata-fs-lstat-ok',value.stderr)
            self.assertIn(b'command wc ',value.stderr)
            self.assertNotIn(b'command stat ',value.stderr)
            self.assertNotIn(b'command nohup ',value.stderr)
            for name in ('id','cat','sha256sum','cut','sed','tr','head','sync','cp','mkdir','rm','sleep'):
                (root/name).symlink_to(shutil.which(name))
            missing=subprocess.run(['/bin/sh'],input=code.encode(),env=dict(env,PATH=str(root)),capture_output=True,timeout=3)
            self.assertNotEqual(missing.returncode,0)
            self.assertIn(b'missing command: flock',missing.stderr)
            self.assertEqual(missing.stdout,b'')

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux owned orphan reaping')
    def test_real_watchdog_launch_survives_parent_exit_and_hup(self):
        import ctypes
        import signal
        import time
        libc=ctypes.CDLL(None,use_errno=True)
        prior=ctypes.c_int()
        self.assertEqual(libc.prctl(37,ctypes.byref(prior),0,0,0),0)
        self.assertEqual(libc.prctl(36,1,0,0,0),0)
        pid=None;reaped=False
        try:
            with tempfile.TemporaryDirectory() as temp:
                root=pathlib.Path(temp)
                generated=ds.scripts(pins(),ds.correspondence(*inventories()))
                launch=next(line for line in generated['scripts']['arm-watchdog.sh'].splitlines() if line.startswith('(set -C; trap'))
                launch=launch.replace(generated['remote'],str(root))
                stop=root/'stop'
                (root/'watchdog.sh').write_text('#!/bin/sh\nset -eu\ni=0\nwhile [ ! -e '+shlex.quote(str(stop))+' ]; do\n sleep 1; i=$((i+1)); [ "$i" -lt 10 ] || exit 1\ndone\n')
                parent=subprocess.run(['/bin/sh','-c',launch+'\nprintf "%s\\n" "$!"'],capture_output=True,timeout=3)
                self.assertEqual(parent.returncode,0,parent.stderr.decode())
                pid=int(parent.stdout)
                proc=pathlib.Path(f'/proc/{pid}/stat')
                start=proc.read_text().split(') ')[1].split()[19]
                os.kill(pid,signal.SIGHUP)
                time.sleep(.1)
                self.assertEqual(os.waitpid(pid,os.WNOHANG),(0,0))
                self.assertEqual(proc.read_text().split(') ')[1].split()[19],start)
                stop.touch()  # owned cancellation seam; generated disarm tested below
                end=time.monotonic()+3
                while time.monotonic()<end:
                    done,status=os.waitpid(pid,os.WNOHANG)
                    if done:
                        reaped=True;self.assertEqual(os.waitstatus_to_exitcode(status),0);break
                    time.sleep(.02)
                self.assertTrue(reaped,'owned watchdog did not exit after cancellation')
                # The redirects must execute after set -C inside the child;
                # a log appearing between guard and spawn is never overwritten.
                log=root/'watchdog.log';log.write_bytes(b'foreign log')
                # This immediate refusal can be reaped by its launching shell
                # before parent exit; that shell owns the job's wait status.
                parent=subprocess.run(['/bin/sh','-c',launch+'\nchild=$!\nprintf "%s\\n" "$child"\nwait "$child"'],capture_output=True,timeout=3)
                self.assertGreater(int(parent.stdout),0)
                self.assertGreater(parent.returncode,0,parent.stderr.decode())
                self.assertEqual(log.read_bytes(),b'foreign log')
        finally:
            try:
                if pid and not reaped:
                    # ECHILD remains an error and cannot authorize a PID kill.
                    done,_=os.waitpid(pid,os.WNOHANG)
                    if not done:
                        try:os.kill(pid,signal.SIGKILL)
                        except ProcessLookupError:pass
                        os.waitpid(pid,0)
            finally:
                self.assertEqual(libc.prctl(36,prior.value,0,0,0),0)

    @unittest.skipUnless(os.environ.get('UCODE_BIN'), 'real pinned UCODE_BIN required')
    def test_real_ucode_direct_exit_and_timeout(self):
        with tempfile.TemporaryDirectory() as temp:
            for name, argv, ms, expected in [('ok', ['/bin/true'], 1000, 0),
                                           ('exit', ['/bin/sh','-c','exit 7'], 1000, 7),
                                           ('timeout', ['/bin/sleep','1'], 20, -9)]:
                code = shlex.split(ds.timed_command(argv, ms))[2]
                record = {}
                command = [os.environ['UCODE_BIN'], '-e', code]
                if expected == 0:
                    ds.bounded_command(command, stdout_cap=1024, record=record, out_dir=temp,label=name)
                else:
                    with self.assertRaises(ValueError):
                        ds.bounded_command(command, stdout_cap=1024,record=record,out_dir=temp,label=name)
                self.assertEqual(record['remoteSystemReturn'], expected)
                self.assertEqual(record['remoteSystemReturns'], [expected])
                self.assertEqual(record['remoteDescendantsUnknown'], expected < 0)
                self.assertEqual((pathlib.Path(temp)/(name+'.stdout')).read_bytes(), b'')
                self.assertEqual((pathlib.Path(temp)/(name+'.stderr')).read_bytes(),
                                 ('bm-decision-command rc='+str(expected)+'\n').encode())

    @unittest.skipUnless(os.environ.get('UCODE_BIN'), 'real pinned UCODE_BIN required')
    def test_real_ucode_nested_fixed_stdin_exact_argv(self):
        # A separator precedes the stdin source operand. A separator after '-'
        # can remain in script ARGV on libc implementations without permutation.
        # This exercises actual nested ucode processes, inherited fixed stdin,
        # and exactly two harmless arguments without fs/ubus modules or a VM.
        binary=os.environ['UCODE_BIN']
        source=b"printf('%J\\n', {marker:'fixed-stdin-v1', argv:ARGV});"
        argv=[binary,'--','-','wan','bm-upgrade-acceptance']
        code=shlex.split(ds.timed_command(argv,25000))[2]
        with tempfile.TemporaryDirectory() as temp:
            record={}
            result=ds.bounded_command([binary,'-e',code],timeout=30,
                stdout_cap=4096,stderr_cap=4096,input_bytes=source,
                record=record,out_dir=temp,label='nested-fixed-stdin')
            self.assertEqual(ds.decode(result['stdout']),dict(marker='fixed-stdin-v1',argv=['wan','bm-upgrade-acceptance']))
            self.assertEqual(result['stderr'],b'bm-decision-command rc=0\n')
            self.assertEqual(record['exit'],0);self.assertEqual(record['remoteSystemReturns'],[0])
            self.assertEqual(record['remoteSystemScope'],'reported-direct-children-only')
            self.assertFalse(record['remoteDescendantsUnknown']);self.assertTrue(record['cleanup']['stopped'])
            self.assertEqual((pathlib.Path(temp)/'nested-fixed-stdin.stdout').read_bytes(),result['stdout'])
            self.assertEqual((pathlib.Path(temp)/'nested-fixed-stdin.stderr').read_bytes(),result['stderr'])

    def test_generic_transport_context_and_all_stderr_markers(self):
        code = 'import sys;print("123 456");sys.stderr.write("bm-decision-command rc=0\\nbm-decision-command rc=-9\\nbm-decision-command rc=0\\n");sys.exit(1)'
        record = {}
        with self.assertRaisesRegex(ValueError, '^prepare-module failed: exit 1$'):
            ds.bounded_command([sys.executable, '-c', code], label='prepare-module', record=record)
        self.assertEqual(record['remoteSystemReturns'], [0,-9,0])
        self.assertEqual(record['remoteSystemReturn'], 0)
        self.assertTrue(record['remoteDescendantsUnknown'])
        self.assertEqual(record['remoteSystemScope'], 'reported-direct-children-only')
        # A preflight success marker is evidence only about that direct child;
        # stdout stays an unchanged protocol payload, not a command marker.
        value = ds.bounded_command([sys.executable, '-c', 'import sys;print("123 456");sys.stderr.write("bm-decision-command rc=0\\n")'])
        self.assertEqual(value['stdout'], b'123 456\n')
        self.assertEqual(value['stderr'], b'bm-decision-command rc=0\n')
        with self.assertRaisesRegex(ValueError, 'failed: exit 2') as caught:
            ds.bounded_dump([sys.executable, '-c', 'raise SystemExit(2)'])
        self.assertNotIn('adbdump', str(caught.exception))

    def test_real_nonblocking_flock_contention_and_finite_retry(self):
        import fcntl
        import shutil
        import time
        real_flock = shutil.which('flock')
        self.assertIsNotNone(real_flock)
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            lock = root/'lock'
            # Enforce the option subset demonstrated by the CLOSED guest's
            # BusyBox help; delegate only -n -x FD9 to real kernel flock.
            adapter = root/'flock'
            adapter.write_text('#!'+sys.executable+'\nimport os,sys\n'
                'if sys.argv[1:]!=["-n","-x","9"]: sys.exit(90)\n'
                'os.execv('+repr(real_flock)+',["flock",*sys.argv[1:]])\n')
            adapter.chmod(0o755)
            env = dict(os.environ, PATH=str(root)+':'+os.environ['PATH'])
            body = 'set -eu\nexec 9>'+shlex.quote(str(lock))+'\n'+ds.bounded_lock(1)+'printf "locked\\n"\nsleep 1\n'
            with lock.open('w') as holder:
                fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
                began = time.monotonic()
                blocked = subprocess.run(['/bin/sh'], input=body.encode(), env=env, capture_output=True, timeout=4)
                elapsed = time.monotonic()-began
                self.assertEqual(blocked.returncode, 1)
                self.assertEqual(blocked.stdout, b'')
                self.assertIn(b'lock acquisition failed within 1s', blocked.stderr)
                self.assertGreaterEqual(elapsed, 1)
                self.assertLess(elapsed, 3)
                fcntl.flock(holder, fcntl.LOCK_UN)
                child = subprocess.Popen(['/bin/sh'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
                try:
                    child.stdin.write(body.encode()); child.stdin.close()
                    self.assertEqual(child.stdout.readline(), b'locked\n')
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    self.assertEqual(child.wait(timeout=4), 0)
                    fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
                finally:
                    if child.poll() is None: child.kill(); child.wait(timeout=3)
                    child.stdout.close(); child.stderr.close()
            for seconds in (True,0,11,1.5):
                with self.assertRaises(ValueError): ds.bounded_lock(seconds)
    def test_failure_journal_and_bounded_artifact_retention(self):
        with tempfile.TemporaryDirectory() as temp:
            record, events = {}, []
            with self.assertRaisesRegex(ValueError, 'bound'):
                ds.bounded_command([sys.executable, '-c', 'print("x"*8192)'], stdout_cap=1024,
                    input_bytes=b'pinned input', record=record, on_record=lambda r: events.append(copy.deepcopy(r)),
                    out_dir=temp, label='overflow')
            self.assertEqual(events[0]['state'], 'spawn-intent')
            self.assertIn('pid', events[1])
            self.assertTrue(record['cleanup']['stopped'])
            self.assertIn('error', events[-1])
            self.assertEqual((pathlib.Path(temp)/'overflow.stdout').stat().st_size, 1025)
            self.assertTrue(record['stdout']['truncated'])
            self.assertEqual(record['stdout']['sha256'], ds.sha((pathlib.Path(temp)/'overflow.stdout').read_bytes()))
        value = ds.bounded_command([sys.executable, '-c', 'import sys;sys.stdout.buffer.write(sys.stdin.buffer.read())'], input_bytes=b'owned')
        self.assertEqual(value['stdout'], b'owned')
        record = {}
        with self.assertRaises(FileNotFoundError):
            ds.bounded_command(['/does/not/exist'], record=record)
        self.assertTrue(record['cleanup']['stopped'])
        self.assertIn('FileNotFoundError', record['error'])


    def test_optional_aggregate_output_cap_boundary_overflow_and_default(self):
        code='import os;os.write(1,b"o"*601);os.write(2,b"e"*423)'
        argv=[sys.executable,'-c',code]
        for cap in (None,1024):
            with self.subTest(cap=cap):
                got=ds.bounded_command(argv,stdout_cap=1024,stderr_cap=1024,aggregate_cap=cap,timeout=3)
                self.assertEqual((len(got['stdout']),len(got['stderr'])),(601,423))
        with tempfile.TemporaryDirectory() as root:
            record={}
            with self.assertRaisesRegex(ValueError,'aggregate output exceeds bound'):ds.bounded_command(argv,stdout_cap=1024,stderr_cap=1024,aggregate_cap=1023,timeout=3,record=record,out_dir=root,label='shared')
            self.assertTrue(record['cleanup']['stopped']);self.assertEqual(record['stdoutBytes']+record['stderrBytes'],1024)
            self.assertEqual((pathlib.Path(root)/'shared.stdout').read_bytes(),b'o'*601)
            self.assertEqual((pathlib.Path(root)/'shared.stderr').read_bytes(),b'e'*423)
        for cap in (True,0,-1,1.5,2049):
            with self.subTest(invalid=cap),self.assertRaisesRegex(ValueError,'invalid aggregate'):ds.bounded_command(argv,stdout_cap=1024,stderr_cap=1024,aggregate_cap=cap)

    def test_aggregate_cap_checked_after_wait_before_success_publication(self):
        # Simulate output arriving exactly between the polling size fence and
        # poll() observing completion. The final bounded reads must still fail.
        real=subprocess.Popen
        class Late:
            def __init__(self,*args,**kwargs):self.child=real(*args,**kwargs);self.pid=self.child.pid;self.returncode=None
            def poll(self):self.returncode=self.child.wait(timeout=3);return self.returncode
            def wait(self,**kwargs):self.returncode=self.child.wait(**kwargs);return self.returncode
        with patch.object(ds.subprocess,'Popen',Late),self.assertRaisesRegex(ValueError,'aggregate output exceeds bound'):
            ds.bounded_command([sys.executable,'-c','import time,os;time.sleep(.05);os.write(1,b"x"*10);os.write(2,b"y"*10)'],stdout_cap=32,stderr_cap=32,aggregate_cap=19,timeout=3)

    def test_real_output_caps_and_deadline(self):
        for stream in ('stdout', 'stderr'):
            argv = [sys.executable, '-c', f'import sys; sys.{stream}.write("x"*4097)']
            with self.assertRaisesRegex(ValueError, 'bound'):
                ds.bounded_dump(argv, stdout_cap=4096, stderr_cap=4096)
        self.assertEqual(ds.bounded_dump([sys.executable, '-c', 'print("x"*4095,end="")'], stdout_cap=4095), b'x' * 4095)
        with self.assertRaises(TimeoutError):
            ds.bounded_dump([sys.executable, '-c', 'import time;time.sleep(20)'], timeout=.05)

    def test_timeout_cleans_owned_descendant(self):
        with tempfile.TemporaryDirectory() as temp:
            pidfile = pathlib.Path(temp) / 'pid'
            code = 'import subprocess,time,pathlib; p=subprocess.Popen(["sleep","20"]);pathlib.Path(' + repr(str(pidfile)) + ').write_text(str(p.pid));time.sleep(20)'
            with self.assertRaises(TimeoutError):
                ds.bounded_dump([sys.executable, '-c', code], timeout=.2)
            child = int(pidfile.read_text())
            for _ in range(100):
                path = pathlib.Path(f'/proc/{child}/stat')
                if not path.exists() or path.read_text().split(') ')[1].startswith('Z'):
                    break
                import time
                time.sleep(.01)
            else:
                self.fail('owned descendant still running')



@unittest.skipUnless(os.name == 'posix', 'owned hard output requires POSIX')
class HardOutputTests(unittest.TestCase):
    def run_hard(self, directory, source, *, label='hard', **kwargs):
        return ds.bounded_command([sys.executable, '-c', source], timeout=2,
            out_dir=directory, label=label, hard_output=True, **kwargs)

    def test_default_and_explicit_false_keep_file_backend_and_success_schema(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(ds, '_hard_output_command') as hard:
            results = [ds.bounded_command([sys.executable, '-c', 'print("old")'],
                out_dir=directory, label=str(index), **options)
                for index, options in enumerate(({}, {'hard_output': False}))]
            hard.assert_not_called()
            self.assertEqual([row['stdout'] for row in results], [b'old\n', b'old\n'])
            self.assertEqual(set(results[0]), set(results[1]))
            self.assertEqual(set(results[0]['record']), set(results[1]['record']))
            self.assertEqual(set(results[0]['record']['stdout']), {'path', 'bytes', 'sha256', 'truncated'})

    def test_exact_stream_and_aggregate_caps_require_positive_eof(self):
        with tempfile.TemporaryDirectory() as directory:
            row = self.run_hard(directory,
                'import os;os.write(1,b"a"*32);os.write(2,b"b"*16)',
                stdout_cap=32, stderr_cap=16, aggregate_cap=48)
            self.assertEqual(row['stdout'], b'a'*32)
            self.assertEqual(row['stderr'], b'b'*16)
            self.assertNotIn('hardOutput', row['record'])
            self.assertTrue(row['record']['cleanup']['stopped'])
            for name, body in (('stdout', b'a'*32), ('stderr', b'b'*16)):
                self.assertEqual(pathlib.Path(row['record'][name]['path']).read_bytes(), body)
                self.assertEqual(row['record'][name]['sha256'], ds.sha(body))
                self.assertFalse(row['record'][name]['truncated'])

    def test_simultaneous_channels_share_aggregate_without_false_overflow(self):
        source = ('import os,threading;'
            't=threading.Thread(target=lambda:os.write(2,b"e"*4096));'
            't.start();os.write(1,b"o"*4096);t.join()')
        with tempfile.TemporaryDirectory() as directory:
            row = self.run_hard(directory, source,
                stdout_cap=4096, stderr_cap=4096, aggregate_cap=8192)
            self.assertEqual(row['stdout'], b'o'*4096)
            self.assertEqual(row['stderr'], b'e'*4096)

    def test_stream_overflow_retains_one_detector_and_leaves_tail_unknown(self):
        with tempfile.TemporaryDirectory() as directory:
            record = {}
            with self.assertRaisesRegex(ValueError, 'output exceeds bound'):
                self.run_hard(directory, 'import os;os.write(1,b"x"*65536)',
                    stdout_cap=31, stderr_cap=19, record=record)
            self.assertEqual(pathlib.Path(directory, 'hard.stdout').stat().st_size, 32)
            self.assertEqual(record['hardOutput']['readBytes']['stdout'], 32)
            self.assertEqual(record['hardOutput']['detectorStream'], 'stdout')
            self.assertEqual(record['hardOutput']['unreadTail'], 'UNKNOWN')
            self.assertTrue(record['stdout']['truncated'])
            self.assertTrue(record['cleanup']['stopped'])

    def test_aggregate_overflow_retains_only_one_shared_detector(self):
        source = ('import os,threading;'
            't=threading.Thread(target=lambda:os.write(2,b"e"*65536));'
            't.start();os.write(1,b"o"*65536);t.join()')
        with tempfile.TemporaryDirectory() as directory:
            record = {}
            with self.assertRaisesRegex(ValueError, 'aggregate output exceeds bound'):
                self.run_hard(directory, source, stdout_cap=31, stderr_cap=19,
                    aggregate_cap=23, record=record)
            self.assertEqual(sum(pathlib.Path(directory, 'hard.'+name).stat().st_size
                for name in ('stdout', 'stderr')), 24)
            self.assertEqual(sum(record['hardOutput']['readBytes'].values()), 24)
            self.assertIn(record['hardOutput']['detectorStream'], ('stdout', 'stderr'))
            self.assertEqual(record['hardOutput']['unreadTail'], 'UNKNOWN')

    def test_short_or_uncertain_write_is_poisoned_without_tail_retry(self):
        for uncertain in (False, True):
            with self.subTest(uncertain=uncertain), tempfile.TemporaryDirectory() as directory:
                record, writes = {}, []
                original = ds.os.write
                def write(fd, body):
                    writes.append(len(body))
                    returned = original(fd, body[:1])
                    if uncertain:
                        raise OSError('uncertain sink write')
                    return returned
                with patch.object(ds.os, 'write', write), self.assertRaises(OSError):
                    self.run_hard(directory, 'import os;os.write(1,b"body")', record=record)
                self.assertEqual(writes, [4])
                self.assertEqual(pathlib.Path(directory, 'hard.stdout').stat().st_size, 1)
                self.assertTrue(record['hardOutput']['writePoisoned'])
                self.assertEqual(record['hardOutput']['unexposedWriteBytes'], 'UNKNOWN')
                self.assertEqual(record['hardOutput']['writtenBytes']['stdout'], 0 if uncertain else 1)
                self.assertTrue(record['cleanup']['stopped'])

    def test_occupied_sink_refuses_before_spawn_without_adopting_or_overwriting(self):
        for occupied in ('stdout', 'stderr'):
            with self.subTest(occupied=occupied), tempfile.TemporaryDirectory() as directory:
                target = pathlib.Path(directory, 'hard.'+occupied)
                target.write_bytes(b'foreign')
                with patch.object(ds.subprocess, 'Popen') as spawn, self.assertRaises(FileExistsError):
                    self.run_hard(directory, 'pass')
                spawn.assert_not_called()
                self.assertEqual(target.read_bytes(), b'foreign')

    def test_timeout_and_known_nonzero_keep_distinct_failure_and_owned_cleanup(self):
        for source, timeout, expected in [('import time;time.sleep(5)', .05, TimeoutError),
                ('import os,sys;os.write(1,b"prefix");sys.exit(7)', 2, ValueError)]:
            with self.subTest(source=source), tempfile.TemporaryDirectory() as directory:
                record = {}
                with self.assertRaises(expected):
                    ds.bounded_command([sys.executable, '-c', source], timeout=timeout,
                        out_dir=directory, label='hard', hard_output=True, record=record)
                self.assertTrue(record['cleanup']['stopped'])
                self.assertIsNone(record['cleanup']['pendingPid'])
                if expected is ValueError:
                    self.assertEqual(record['exit'], 7)
                    self.assertEqual(pathlib.Path(record['stdout']['path']).read_bytes(), b'prefix')
                    self.assertFalse(record['stdout']['truncated'])
                else:
                    self.assertTrue(record['stdout']['truncated'])

    def test_pre_spawn_and_running_callback_failures_close_all_owned_handles(self):
        for stage in ('before-spawn', 'running'):
            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as directory:
                record = {}
                def reject():
                    raise RuntimeError('selected callback failure')
                def publish(row):
                    if stage == 'running' and row['state'] == 'running':
                        reject()
                with self.assertRaisesRegex(RuntimeError, 'selected callback failure'):
                    self.run_hard(directory, 'import time;time.sleep(5)', record=record,
                        on_record=publish, before_spawn=reject if stage == 'before-spawn' else None)
                attempts = record['hardOutput']['closingAttempts']
                self.assertIn('stdout-sink-close', attempts)
                self.assertIn('stderr-sink-close', attempts)
                self.assertIn('stdin-close', attempts)
                self.assertTrue(record['cleanup']['stopped'])
                self.assertEqual('pid' in record, stage == 'running')

    def test_final_callback_failure_cannot_leave_complete_retention_credit(self):
        with tempfile.TemporaryDirectory() as directory:
            record = {}
            def publish(row):
                if row['state'] == 'finished':
                    raise RuntimeError('final journal failure')
            with self.assertRaisesRegex(RuntimeError, 'final journal failure'):
                self.run_hard(directory, 'pass', record=record, on_record=publish)
            self.assertTrue(record['stdout']['truncated'])
            self.assertTrue(record['stderr']['truncated'])
            self.assertEqual(record['hardOutput']['closingAttempts'].count('record-publication'), 1)

    def test_short_write_primary_survives_both_independent_sink_close_failures(self):
        with tempfile.TemporaryDirectory() as directory:
            record, sinks, closed = {}, [], []
            original_open, original_close, original_write = ds.os.open, ds.os.close, ds.os.write
            def open_sink(path, flags, mode=0o777):
                fd = original_open(path, flags, mode)
                if str(path).endswith(('.stdout', '.stderr')):
                    sinks.append(fd)
                return fd
            def close(fd):
                if fd in sinks:
                    closed.append(fd)
                    original_close(fd)
                    raise OSError('uncertain close '+str(fd))
                return original_close(fd)
            def write(fd, body):
                return original_write(fd, body[:1])
            with patch.object(ds.os, 'open', open_sink), patch.object(ds.os, 'close', close), \
                    patch.object(ds.os, 'write', write), self.assertRaisesRegex(OSError, 'output short write') as caught:
                self.run_hard(directory, 'import os;os.write(1,b"body")', record=record)
            self.assertEqual(closed, sinks)
            self.assertEqual(len(closed), 2)
            secondaries = record['hardOutput']['secondaryErrors']
            self.assertEqual([row['operation'] for row in secondaries],
                ['stdout-sink-close', 'stderr-sink-close'])
            self.assertEqual(len(caught.exception.__notes__), 2)

    def test_late_data_read_refuses_before_overflow_or_any_sink_write(self):
        with tempfile.TemporaryDirectory() as directory:
            record, late = {}, [False]
            original_read, original_clock = ds.os.read, ds.time.monotonic
            def read(fd, size):
                body = original_read(fd, size)
                if body and ds.stat.S_ISFIFO(ds.os.fstat(fd).st_mode):
                    late[0] = True
                return body
            def clock():
                return original_clock() + (10 if late[0] else 0)
            with patch.object(ds.os, 'read', read), patch.object(ds.time, 'monotonic', clock), \
                    patch.object(ds.os, 'write') as write, self.assertRaisesRegex(TimeoutError, 'deadline'):
                self.run_hard(directory, 'import os;os.write(1,b"xy")',
                    stdout_cap=1, stderr_cap=1, aggregate_cap=1, record=record)
            write.assert_not_called()
            self.assertEqual(record['hardOutput']['readBytes']['stdout'], 2)
            self.assertEqual(record['hardOutput']['writtenBytes']['stdout'], 0)
            self.assertIsNone(record['hardOutput']['detectorStream'])
            self.assertEqual(record['hardOutput']['unreadTail'], 'UNKNOWN')
            self.assertEqual(pathlib.Path(directory, 'hard.stdout').stat().st_size, 0)
            self.assertEqual(pathlib.Path(directory, 'hard.stderr').stat().st_size, 0)
            self.assertTrue(record['cleanup']['stopped'])
            self.assertIsNone(record['cleanup']['pendingPid'])

    def test_hard_selection_requires_exact_bool_and_existing_directory_before_callback(self):
        for value in (0, 1, None, 'true'):
            with self.subTest(value=value), patch.object(ds.subprocess, 'Popen') as spawn:
                with self.assertRaisesRegex(ValueError, 'explicit bool'):
                    ds.bounded_command(['unused'], hard_output=value)
                spawn.assert_not_called()
        with tempfile.TemporaryDirectory() as directory, patch.object(ds.subprocess, 'Popen') as spawn:
            events = []
            with self.assertRaisesRegex(ValueError, 'existing output directory'):
                ds.bounded_command(['unused'], hard_output=True, out_dir=pathlib.Path(directory, 'missing'),
                    label='hard', on_record=lambda row:events.append(row))
            self.assertEqual(events, [])
            spawn.assert_not_called()


class ScriptTests(unittest.TestCase):
    def generate(self):
        return ds.scripts(pins(), ds.correspondence(*inventories()))

    def test_identity_pins_hashes_and_narrow_restore(self):
        result = self.generate()
        for name, body in result['scripts'].items():
            self.assertEqual(ds.sha(body.encode()), result['scriptSha256'][name])
            self.assertIn('bm-scale-s500', body)
            self.assertIn(pins()['boot'], body)
        restore = result['scripts']['restore.sh']
        self.assertEqual(restore.count('["apk", "add", "--no-scripts", "--no-network", "--wait", "10", "--allow-untrusted"'), 1)
        self.assertIn('["apk", "add", "--no-scripts"', result['scripts']['install.sh'])
        self.assertEqual(restore.count('["/etc/init.d/bm-wanbind", "restart"]'), 1)
        self.assertEqual(result['scripts']['install.sh'].count('["/etc/init.d/bm-wanbind", "restart"]'), 1)
        self.assertNotIn('timeout -', restore)
        self.assertNotIn('flock -w', restore)
        self.assertNotIn('stat -c',restore)
        self.assertNotIn('apk info -v',restore)
        self.assertIn('apk info --no-network --exists bm-agent=3.0.0-r1 >/dev/null',restore)
        self.assertNotIn('nohup ',result['scripts']['arm-watchdog.sh'])
        self.assertIn("trap '' HUP; exec /bin/sh",result['scripts']['arm-watchdog.sh'])
        self.assertIn('while ! flock -n -x 9', restore)
        self.assertIn('rm -- /'+ds.ADDED, restore)
        self.assertIn('"--force-reinstall", "' + result['remote'] + '/original.apk"', restore)
        self.assertNotIn('tar -', restore)
        self.assertNotRegex(restore, r'(?m)^cp ')
        self.assertIn('module-restored-workload-unverified', restore)
        self.assertLess(restore.index('flock '), restore.index('["apk", "add"'))
        self.assertLess(restore.index('restore-intent'), restore.index('["apk", "add", "--no-scripts", "--no-network", "--wait", "10", "--allow-untrusted"'))
        self.assertIn(result['scriptSha256']['arm-watchdog.sh'], result['watchdogCommand'])
        self.assertIn(result['scriptSha256']['restore.sh'], result['scripts']['watchdog.sh'])
        self.assertFalse(result['workloadRestored'])

    def test_scope_and_missing_checks_refused(self):
        for field, value in [('host', '192.0.2.1'), ('port', 2223), ('boot', 'old'),
                             ('taskId', '../foreign'), ('stickySha256', 'unread'), ('config', {}), ('firmware', {})]:
            p = pins()
            p[field] = value
            with self.assertRaises(ValueError, msg=field):
                ds.scripts(p, ds.correspondence(*inventories()))

    def test_trace_generations_and_failed_terminal_evidence(self):
        boot, pid, start = pins()['boot'], 123, '456'
        directory = ds.trace_commands(boot, pid, start)['directory']
        self.assertEqual(ds.trace_discovery(boot, (directory+'\n').encode())[0]['directory'], directory)
        for raw in ((directory+'\n'+directory+'\n').encode(), b'/tmp/foreign\n', b'x'*16385):
            with self.assertRaises(ValueError):
                ds.trace_discovery(boot, raw)
        source = dict(base='a'*64, patch='b'*64, template='c'*64)
        record = {'schema': 1, 'generation': f'{boot}:{pid}:{start}', 'sequence': 1, 'mono': [1,500000000], 'wall': 2}
        raw = (json.dumps(record)+'\n').encode()
        status = {'schema': 1, 'diagnostic': True, 'acceptance': False, 'generation': {
            'bootId': boot, 'pid': pid, 'startTicks': start, 'directory': directory, 'sourceClass': 'diagnostic-variant'},
            'pins': source, 'attempted': 1, 'stored': 1, 'bytes': len(raw), 'dropped': 0,
            'snapshotIncomplete': 0, 'oversize': 0, 'writeErrors': 0, 'metadataErrors': 0, 'cleanupErrors': 0,
            'state': 'sealed', 'complete': True, 'beganMono': [1,0], 'beganWall': 1,
            'clock': 'CLOCK_MONOTONIC', 'policyClock': 'caller ctx.now (wall seconds)', 'limits': dict(ds.TRACE_LIMITS),
            'endedMono': [2,0], 'endedWall': 3, 'lastError': None}
        summarize = lambda: ds.trace_summary(json.dumps(status).encode(), raw, boot, pid, start, source)
        self.assertTrue(summarize()['complete'])
        for key, bad in [('clock', 'wall'), ('limits', {}), ('beganMono', None), ('beganWall', None),
                         ('endedMono', [0,0]), ('endedMono', [2,1000000000]), ('endedMono', ['2',0]),
                         ('endedMono', [1802,0]), ('endedWall', 0), ('endedWall', float('nan'))]:
            old = status[key]
            status[key] = bad
            with self.assertRaises(ValueError, msg=key):
                summarize()
            status[key] = old
        original_record = dict(record)
        for key, bad in [('mono', [3,0]), ('mono', [0,0]), ('mono', ['1',0]), ('wall', 4), ('wall', True)]:
            record[key] = bad
            changed = (json.dumps(record)+'\n').encode()
            status['bytes'] = len(changed)
            with self.assertRaises(ValueError, msg=key):
                ds.trace_summary(json.dumps(status).encode(), changed, boot,pid,start,source)
            record = dict(original_record)
        status['bytes'] = len(raw)
        status.update(state='snapshot-error', complete=False, lastError='snapshot error')
        self.assertFalse(summarize()['complete'])
        for state in ('adoption-client-cap', 'adoption-rule-cap', 'adoption-context-missing', 'adoption-context-unfinished'):
            with self.subTest(state=state):
                status.update(state=state,complete=False,lastError=None)
                summary=summarize()
                self.assertFalse(summary['complete']);self.assertFalse(summary['acceptance'])
                self.assertEqual(summary['records'],1)
                self.assertEqual(summary['recordsSha256'],ds.sha(raw))
                status['complete']=True
                with self.assertRaisesRegex(ValueError,'verdict'):summarize()
        status.update(state='adoption-unknown',complete=False)
        with self.assertRaisesRegex(ValueError,'terminal'):summarize()
        status.update(state='snapshot-error',complete=False,lastError='snapshot error')
        status['complete'] = True
        with self.assertRaisesRegex(ValueError, 'verdict'):
            summarize()
        status.update(complete=False, bytes=len(raw)+1)
        with self.assertRaisesRegex(ValueError, 'correspondence'):
            summarize()
        status.update(bytes=len(raw), state='active')
        with self.assertRaisesRegex(ValueError, 'terminal'):
            summarize()

    @unittest.skipUnless(os.name == 'posix', 'shell syntax')
    def test_shell_syntax(self):
        for body in self.generate()['scripts'].values():
            subprocess.run(['/bin/sh', '-n'], input=body.encode(), check=True, timeout=3)
        subprocess.run(['/bin/sh', '-n'], input=self.generate()['watchdogCommand'].encode(), check=True, timeout=3)
        commands = ds.trace_commands(pins()['boot'], 123, '456')
        for name in ('status', 'records', 'stop', 'identity'):
            subprocess.run(['/bin/sh', '-n'], input=commands[name].encode(), check=True, timeout=3)
        self.assertIn('head -c 8388609', commands['records'])
        self.assertIn('/proc/123/stat', commands['stop'])
        with self.assertRaises(ValueError):
            ds.trace_commands(pins()['boot'], 123, '../foreign')

    @unittest.skipUnless(os.name == 'posix' and os.getuid() == 0, 'root POSIX synthetic filesystem')
    def test_real_script_refusal_before_install_and_sticky_preservation(self):
        # Execute generated shell logic against an isolated fake filesystem and APK
        # command. Absolute guest paths are redirected; no actual guest/tool install.
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            (root / 'tmp').mkdir()
            a, b = inventories()
            p = pins()
            result = ds.scripts(p, ds.correspondence(a, b))
            paths = set(p['config']) | set(p['firmware']) | {'/' + k for k in b['payload']} | {
                ds.STICKY, '/proc/sys/kernel/hostname', '/proc/sys/kernel/random/boot_id',
                '/etc/init.d/bm-wanbind', '/tmp/bm-sticky-decision.lock'}
            paths.add('/usr/bin/ucode')

            def local(path):
                return root / path.lstrip('/')

            def write(path, body, mode=0o644):
                file = local(path)
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_bytes(body)
                file.chmod(mode)

            for path in p['config']:
                write(path, ('config:' + path).encode())
            for path in p['firmware']:
                write(path, ('firmware:' + path).encode())
            for path in a['payload']:
                write('/' + path, a['packages']['bm-wanbind']['registry']['text'].encode() if path == ds.REGISTRY else ('original:' + path).encode())
            write(ds.STICKY, b'sticky')
            write('/proc/sys/kernel/hostname', b'bm-scale-s500\n')
            write('/proc/sys/kernel/random/boot_id', p['boot'].encode())
            write('/etc/init.d/bm-wanbind', b'#!/bin/sh\nexit 0\n', 0o755)
            bindir = root / 'bin'
            bindir.mkdir()
            write('/usr/bin/ucode', ('#!'+sys.executable+'\nimport sys,json,re,subprocess,os,stat\n'
                'if "lstat(ARGV[0])" in sys.argv[2]:\n'
                ' try: s=os.lstat(sys.argv[-1])\n'
                ' except OSError: sys.exit(1)\n'
                ' kind=re.search(r"s.type!=(\\\".*?\\\")",sys.argv[2])[1]\n'
                ' if (json.loads(kind)=="file" and not stat.S_ISREG(s.st_mode)) or (json.loads(kind)=="directory" and not stat.S_ISDIR(s.st_mode)): sys.exit(1)\n'
                ' fmt=json.loads(re.search(r"printf\\((\\\".*?\\\"),",sys.argv[2])[1])\n'
                ' values={"%d:%o\\n":(s.st_uid,s.st_mode&4095),"%d:%o:%d\\n":(s.st_uid,s.st_mode&4095,s.st_nlink),"%o\\n":(s.st_mode&4095,),"%d\\n":(s.st_size,),"%d:%d:%d:%o\\n":(s.st_dev,s.st_ino,s.st_uid,s.st_mode&4095)}\n'
                ' sys.stdout.write(fmt%values[fmt]);sys.exit(0)\n'
                'm=re.search(r"system\\((\\[.*?\\]), ([0-9]+)\\)",sys.argv[2])\n'
                'try: rc=subprocess.run(json.loads(m[1]),timeout=int(m[2])/1000).returncode\n'
                'except subprocess.TimeoutExpired: rc=-9\n'
                'print("bm-decision-command rc="+str(rc),file=sys.stderr);sys.exit(0 if rc==0 else 1)\n').encode(), 0o755)
            (bindir/'ucode').symlink_to(local('/usr/bin/ucode'))
            log = root / 'install.log'
            apk = bindir / 'apk'
            apk.write_text('#!' + sys.executable + '\nimport sys,pathlib\n'
                'if "--version" in sys.argv: print("fake readonly APK version");sys.exit(0)\n'
                'if sys.argv[1:3]==["info","-v"]: print("description\\nhomepage\\ninstalled size: 1 MiB");sys.exit(0)\n'
                'if sys.argv[1:4]==["info","--no-network","--exists"]:\n'
                ' name,version=sys.argv[4].split("=")\n'
                ' if name not in '+repr(sorted(ds.NAMES))+' or version!="3.0.0-r1":sys.exit(1)\n'
                ' print(name);sys.exit(0)\n'
                'pathlib.Path(' + repr(str(log)) + ').write_text(" ".join(sys.argv[1:]))\n'
                'if sys.argv[-1].endswith("diagnostic.apk"):\n'
                ' pathlib.Path(' + repr(str(local('/'+sorted(ds.MODIFIED)[0]))) + ').write_bytes(' + repr(('diagnostic:'+sorted(ds.MODIFIED)[0]).encode()) + ')\n'
                ' pathlib.Path(' + repr(str(local('/'+ds.ADDED))) + ').write_bytes(' + repr(('diagnostic:'+ds.ADDED).encode()) + ')\n'
                ' pathlib.Path(' + repr(str(local('/'+ds.ADDED))) + ').chmod(0o644)\n'
                ' pathlib.Path(' + repr(str(root/'unowned-helper')) + ').touch()\n'
                ' sys.exit(1)\n'
                + ''.join('pathlib.Path(' + repr(str(local('/' + k))) + ').write_bytes(' + repr(a['packages']['bm-wanbind']['registry']['text'].encode() if k == ds.REGISTRY else ('original:' + k).encode()) + ')\n' for k in a['payload'])
                + 'if not pathlib.Path(' + repr(str(root/'unowned-helper')) + ').exists(): pathlib.Path(' + repr(str(local('/' + ds.ADDED))) + ').unlink(missing_ok=True)\n')
            apk.chmod(0o755)
            env = dict(os.environ, PATH=str(bindir) + ':' + os.environ['PATH'])
            remote = local(result['remote'])

            def run(name):
                body = result['scripts'][name]
                for path in sorted(paths | {result['remote']}, key=len, reverse=True):
                    body = body.replace(path, str(local(path)))
                return subprocess.run(['/bin/sh'], input=body.encode(), env=env, capture_output=True, timeout=10)

            prepared = run('prepare.sh')
            self.assertEqual(prepared.returncode, 0, prepared.stderr.decode())
            self.assertNotEqual(run('prepare.sh').returncode, 0)  # exclusive owner, no overwrite
            (remote / 'original.apk').write_bytes(b'bm-wanbind')
            for path in b['payload']:
                write('/' + path, b['packages']['bm-wanbind']['registry']['text'].encode() if path == ds.REGISTRY else ('diagnostic:' + path).encode() if path in ds.MODIFIED | {ds.ADDED} else ('original:' + path).encode())
            self.assertEqual(run('verify-diagnostic.sh').returncode, 0)
            write(ds.STICKY, b'current changed sticky')
            write('/' + sorted(ds.MODIFIED)[0], b'foreign')
            self.assertNotEqual(run('restore.sh').returncode, 0)
            self.assertFalse(log.exists())  # a failing earlier hash cannot be masked by final APK info
            write('/' + sorted(ds.MODIFIED)[0], ('diagnostic:' + sorted(ds.MODIFIED)[0]).encode())
            config = sorted(p['config'])[0]
            write(config, b'foreign config')
            self.assertNotEqual(run('restore.sh').returncode, 0)
            self.assertFalse(log.exists())
            write(config, ('config:' + config).encode())
            self.assertEqual(run('restore.sh').returncode, 0)
            self.assertIn('--force-reinstall ' + str(remote / 'original.apk'), log.read_text())
            self.assertEqual(local(ds.STICKY).read_bytes(), b'current changed sticky')
            self.assertEqual((remote / 'sticky.before.json').read_bytes(), b'sticky')
            self.assertEqual(run('verify-original.sh').returncode, 0)
            # A mixture is not accepted without the exact owned install intent.
            write('/'+sorted(ds.MODIFIED)[0], ('diagnostic:'+sorted(ds.MODIFIED)[0]).encode())
            log.unlink()
            self.assertNotEqual(run('restore.sh').returncode, 0)
            self.assertFalse(log.exists())
            (remote/'install.intent').write_bytes(b'foreign-intent\n')
            self.assertNotEqual(run('restore.sh').returncode, 0)
            self.assertFalse(log.exists())
            (remote/'install.intent').write_text(result['owner']+':diagnostic-install\n')
            self.assertEqual(run('restore.sh').returncode, 0)
            (remote/'install.intent').unlink()
            # Execute the independent owned watchdog with actual PID/start/argv,
            # then disarm/reap it before it can reinstall/restart later.
            import threading
            watchdog_body = result['scripts']['watchdog.sh']
            for path in sorted(paths | {result['remote']}, key=len, reverse=True):
                watchdog_body = watchdog_body.replace(path, str(local(path)))
            watchdog_path = remote/'watchdog.sh'
            watchdog_path.write_text(watchdog_body)
            watcher = subprocess.Popen(['/bin/sh', str(watchdog_path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            waiter = threading.Thread(target=watcher.wait)
            waiter.start()
            import time
            for _ in range(100):
                if (remote/'watchdog.identity').exists():
                    break
                time.sleep(.01)
            try:
                # An actual failed diagnostic installer modifies only one known
                # file. Its synced own intent permits original-only rollback.
                (remote/'diagnostic.apk').write_bytes(b'diagnostic-apk')
                (remote/'restore.sh').write_text(result['scripts']['restore.sh'])
                self.assertNotEqual(run('install.sh').returncode, 0)
                self.assertEqual((remote/'install.intent').read_text(), result['owner']+':diagnostic-install\n')
                self.assertEqual(local('/'+sorted(ds.MODIFIED)[0]).read_bytes(), ('diagnostic:'+sorted(ds.MODIFIED)[0]).encode())
                self.assertTrue(local('/'+ds.ADDED).exists())  # APK DB still original
                # Unknown COW/ownership/mode metadata cannot authorize deletion.
                last_install = log.read_bytes()
                local('/'+ds.ADDED).chmod(0o600)
                self.assertNotEqual(run('restore.sh').returncode, 0)
                self.assertEqual(log.read_bytes(), last_install)
                self.assertTrue(local('/'+ds.ADDED).exists())
                local('/'+ds.ADDED).chmod(0o644)
                linked = root/'foreign-hardlink'
                os.link(local('/'+ds.ADDED), linked)
                self.assertNotEqual(run('restore.sh').returncode, 0)
                self.assertEqual(log.read_bytes(), last_install)
                linked.unlink()
                recovered = run('restore.sh')
                self.assertEqual(recovered.returncode, 0, recovered.stderr.decode())
                self.assertFalse(local('/'+ds.ADDED).exists())
                self.assertEqual(local(ds.STICKY).read_bytes(), b'current changed sticky')
                disarmed = run('disarm-watchdog.sh')
                self.assertEqual(disarmed.returncode, 0, disarmed.stderr.decode())
                waiter.join(timeout=3)
                self.assertFalse(waiter.is_alive())
                self.assertEqual(watcher.returncode, 0)
            finally:
                if watcher.poll() is None:
                    watcher.kill()
                watcher.wait(timeout=3)
                waiter.join(timeout=3)
            write('/proc/sys/kernel/random/boot_id', b'foreign-boot')
            self.assertNotEqual(run('restore.sh').returncode, 0)


if __name__ == '__main__':
    unittest.main()
