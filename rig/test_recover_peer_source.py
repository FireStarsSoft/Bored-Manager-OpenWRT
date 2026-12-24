"""Finite real-file/import recovery fences; no target or workload acceptance."""
import hashlib
import contextlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

import recover_peer as r


def digest(body):
    return hashlib.sha256(body).hexdigest()


@unittest.skipUnless(os.name == 'posix',
    'real controller source/import proofs require POSIX; Windows stat/fstat ctime can differ')
class SourceFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name).resolve()
        self.rig = self.root/'source'/'rig'
        self.rig.mkdir(parents=True)
        for name, body in {
                'host_peer.py': "import source_dep\nVALUE = source_dep.VALUE\n",
                'peer_profile.py': "VALUE = 'verified-profile'\n",
                'source_dep.py': "VALUE = 'verified-source'\n"}.items():
            (self.rig/name).write_text(body)
        self.manifest_path = self.root/'source-hashes.json'
        self.seal()

    def seal(self, extra=None):
        self.manifest = {'rig/'+p.name: digest(p.read_bytes()) for p in self.rig.glob('*.py')}
        self.manifest.update(extra or {})
        self.manifest_path.unlink(missing_ok=True)
        self.manifest_path.write_text(json.dumps(self.manifest))
        self.manifest_sha = digest(self.manifest_path.read_bytes())

    def child(self, code, *arguments):
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1')
        source = str(pathlib.Path(r.__file__).resolve().parent)
        return subprocess.run([sys.executable, '-B', '-c',
            'import sys;sys.path.insert(0,sys.argv.pop(1));\n'+code, source,
            str(self.manifest_path), self.manifest_sha, *map(str, arguments)],
            cwd=self.root, env=env, text=True, capture_output=True, timeout=15)

    def test_exact_manifest_files_are_verified(self):
        rig, manifest = r.controller_source(self.manifest_path, self.manifest_sha)
        self.assertEqual((rig, manifest), (self.rig, self.manifest))

    def test_manifest_checksum_file_hash_and_missing_file_refuse(self):
        with self.assertRaises(ValueError):
            r.controller_source(self.manifest_path, '0'*64)
        core = self.rig/'host_peer.py'
        core.write_text('VALUE = "changed"\n')
        with self.assertRaises(ValueError):
            r.controller_source(self.manifest_path, self.manifest_sha)
        core.unlink()
        with self.assertRaises(FileNotFoundError):
            r.controller_source(self.manifest_path, self.manifest_sha)

    def test_manifest_rejects_external_absolute_and_parent_paths(self):
        outside = self.root/'outside.py'
        outside.write_text('VALUE = "outside"\n')
        for name in (outside.as_posix(), '../outside.py', 'rig\\host_peer.py', 'X:/outside.py'):
            with self.subTest(name=name):
                self.manifest_path.write_text(json.dumps({name: digest(outside.read_bytes())}))
                with self.assertRaises(ValueError):
                    r.controller_source(self.manifest_path, digest(self.manifest_path.read_bytes()))

    def test_manifest_unread_and_invalid_digest_refuse(self):
        for manifest in ({}, [], {'rig/host_peer.py': 'bad-hash'}):
            with self.subTest(manifest=manifest):
                self.manifest_path.write_text(json.dumps(manifest))
                with self.assertRaises(ValueError):
                    r.controller_source(self.manifest_path, digest(self.manifest_path.read_bytes()))

    def test_foreign_same_name_module_is_refused_in_isolated_process(self):
        code = """import recover_peer as r, types, pathlib
rig, manifest = r.controller_source(sys.argv[1],sys.argv[2])
foreign = types.ModuleType('host_peer')
if sys.argv[3] == 'file': foreign.__file__ = str(pathlib.Path.cwd()/'foreign'/'host_peer.py')
if sys.argv[3] == 'same-origin': foreign.__file__ = str(rig/'host_peer.py')
sys.modules['host_peer'] = foreign
try: r.original_modules(rig,manifest)
except ValueError as error:
    assert 'already imported' in str(error)
else: raise AssertionError('foreign controller accepted')
"""
        for origin in ('file', 'no-file', 'same-origin'):
            with self.subTest(origin=origin):
                got = self.child(code, origin)
                self.assertEqual(got.returncode, 0, got.stderr)

    def test_real_original_controller_imports_only_verified_source_tree(self):
        actual_rig=pathlib.Path(r.__file__).resolve().parent
        for path in actual_rig.glob('*.py'):
            if path.name != 'recover-peer.py' and path.stem != 'recover_peer' and not path.stem.startswith('test_recover_peer'):
                (self.rig/path.name).unlink(missing_ok=True)
                shutil.copyfile(path,self.rig/path.name)
        # Production scale_state imports LuCI builders via runpy at import time.
        scripts=self.rig.parent/'scripts';scripts.mkdir()
        extra={}
        for name in ('build-luci-backport.py','build-network-backport.py'):
            target=scripts/name
            shutil.copyfile(actual_rig.parent/'scripts'/name,target)
            extra['scripts/'+name]=digest(target.read_bytes())
        self.seal(extra)
        code = """import recover_peer as r, pathlib
rig,manifest=r.controller_source(sys.argv[1],sys.argv[2])
h,p=r.original_modules(rig,manifest)
assert pathlib.Path(h.Trial.restore.__code__.co_filename).parent == rig
assert pathlib.Path(p._helper().__file__).parent == rig
for name in manifest:
    stem=pathlib.Path(name).stem
    if stem in sys.modules:
        assert pathlib.Path(sys.modules[stem].__file__).parent == rig,stem
"""
        got=self.child(code)
        self.assertEqual(got.returncode,0,got.stderr)

    def test_verified_source_loads_despite_declared_poisoned_cache_unchanged(self):
        code = """import recover_peer as r, pathlib, importlib.util, importlib.machinery, marshal, struct, hashlib, json
manifest_path = pathlib.Path(sys.argv[1]);rig=manifest_path.parent/'source'/'rig'
assert rig == rig.resolve() and sys.dont_write_bytecode
sys.pycache_prefix = str(rig/'__pycache__')
assert sys.pycache_prefix is not None
core = rig/'host_peer.py';original = core.read_bytes();stamp = core.stat()
poison = b'raise RuntimeError("poison executed")\\n'
assert len(poison) <= len(original)
cache=pathlib.Path(importlib.util.cache_from_source(str(core)));cache.parent.mkdir(parents=True)
assert cache == cache.resolve()
cache.relative_to((rig/'__pycache__').resolve())
header=importlib.util.MAGIC_NUMBER+struct.pack('<III',0,int(stamp.st_mtime),len(original))
cache.write_bytes(header+marshal.dumps(compile(poison+b' '*(len(original)-len(poison)),str(core),'exec')))
body=cache.read_bytes();before=cache.stat()
cache_files = sorted((rig/'__pycache__').rglob('*.pyc'))
assert cache_files == [cache]
# Prove this is an executable timestamp/size-valid cache for a normal loader.
cached=importlib.machinery.SourceFileLoader('host_peer',str(core)).get_code('host_peer')
try: exec(cached,{})
except RuntimeError as error: assert str(error)=='poison executed'
else: raise AssertionError('poisoned cache fixture did not execute')
manifest=json.loads(manifest_path.read_text())
manifest['rig/'+cache.relative_to(rig).as_posix()]=hashlib.sha256(body).hexdigest()
manifest_path.unlink()
manifest_path.write_text(json.dumps(manifest))
rig, manifest=r.controller_source(manifest_path,hashlib.sha256(manifest_path.read_bytes()).hexdigest())
h,p=r.original_modules(rig,manifest)
assert h.VALUE == 'verified-source' and p.VALUE == 'verified-profile'
for name in ('host_peer','peer_profile','source_dep'):
    assert pathlib.Path(sys.modules[name].__file__).parent == rig
assert sorted((rig/'__pycache__').rglob('*.pyc')) == cache_files
after=cache.stat()
assert cache.read_bytes()==body
for key in ('st_ino','st_size','st_mtime_ns','st_ctime_ns'):
    assert getattr(before,key)==getattr(after,key),key
"""
        parent_cache_prefix = sys.pycache_prefix
        got = self.child(code)
        self.assertEqual(sys.pycache_prefix, parent_cache_prefix)
        self.assertEqual(got.returncode, 0, got.stderr)

    def test_source_drift_after_manifest_verify_refuses_import(self):
        code = """import recover_peer as r
rig,manifest=r.controller_source(sys.argv[1],sys.argv[2])
(rig/'source_dep.py').write_text("VALUE = 'unverified'\\n")
try: r.original_modules(rig,manifest)
except ValueError: pass
else: raise AssertionError('changed dependency accepted')
"""
        got = self.child(code)
        self.assertEqual(got.returncode, 0, got.stderr)


class FileBytesTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name).resolve()
        self.path = self.root/'input.json'
        self.path.write_bytes(b'0123456789')

    def stat_proxy(self, row, **overrides):
        fields = ('st_dev','st_ino','st_size','st_mode','st_uid','st_gid',
                  'st_mtime_ns','st_ctime_ns','st_atime_ns')
        return types.SimpleNamespace(**(dict((k,getattr(row,k)) for k in fields)|overrides))

    def test_real_file_reads_ignore_only_atime_observation_drift(self):
        fstat = os.fstat
        with mock.patch.object(r.os, 'fstat', side_effect=lambda fd:
                self.stat_proxy(fstat(fd), st_atime_ns=fstat(fd).st_atime_ns+123456)):
            self.assertEqual(r.file_bytes(self.path), b'0123456789')

    def test_fd_identity_and_metadata_drift_refuse(self):
        fstat = os.fstat
        for field in ('st_dev','st_ino','st_size','st_mode','st_uid','st_gid','st_mtime_ns','st_ctime_ns'):
            with self.subTest(field=field), mock.patch.object(r.os,'fstat',side_effect=lambda fd:
                    self.stat_proxy(fstat(fd), **{field:getattr(fstat(fd),field)+1})):
                with self.assertRaises(ValueError):
                    r.file_bytes(self.path)

    def test_real_inode_replacement_between_stat_and_open_refuses(self):
        original_open = os.open
        replacement = self.root/'replacement.json'
        replacement.write_bytes(self.path.read_bytes())
        def replaced_open(path, flags):
            os.replace(replacement,self.path)
            return original_open(path,flags)
        with mock.patch.object(r.os,'open',side_effect=replaced_open):
            with self.assertRaises(ValueError):
                r.file_bytes(self.path)

    def test_real_body_or_size_change_between_stat_and_open_refuses(self):
        original_open = os.open
        for body in (b'abcdefghij', b'longer than original'):
            with self.subTest(body=body):
                self.path.write_bytes(b'0123456789')
                before = self.path.stat()
                def changed_open(path, flags):
                    self.path.write_bytes(body)
                    os.utime(self.path,ns=(before.st_atime_ns,before.st_mtime_ns+2_000_000_000))
                    return original_open(path,flags)
                with mock.patch.object(r.os,'open',side_effect=changed_open):
                    with self.assertRaises(ValueError):
                        r.file_bytes(self.path)

    def test_final_real_file_change_after_read_refuses(self):
        original_fdopen = os.fdopen
        @contextlib.contextmanager
        def opened(fd, mode):
            with original_fdopen(fd,mode) as stream:
                class ChangedAfterRead:
                    def fileno(self): return stream.fileno()
                    def read(self, maximum):
                        body=stream.read(maximum)
                        before=self_outer.path.stat()
                        os.utime(self_outer.path,ns=(before.st_atime_ns,before.st_mtime_ns+2_000_000_000))
                        return body
                yield ChangedAfterRead()
        self_outer=self
        with mock.patch.object(r.os,'fdopen',side_effect=opened):
            with self.assertRaises(ValueError):
                r.file_bytes(self.path)

    def test_bounds_and_nonregular_refuse(self):
        with self.assertRaises(ValueError):
            r.file_bytes(self.path,maximum=9)
        with self.assertRaises(ValueError):
            r.file_bytes(self.root)

    def test_real_symlink_refuses(self):
        link = self.root/'redirect.json'
        try: link.symlink_to(self.path)
        except (OSError,NotImplementedError) as error:
            self.skipTest('real symlink fixture unavailable: '+str(error))
        with self.assertRaises(ValueError):
            r.file_bytes(link)


class MaintenanceBoundaryTests(unittest.TestCase):
    def test_missing_maintenance_refuses_before_source_output_or_target(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory).resolve();out=root/'never-created'
            cli=pathlib.Path(r.__file__).with_name('recover-peer.py')
            argv=[sys.executable,'-B',str(cli)]
            for name in ('profile','activation','failed-topology','controller-manifest'):
                argv += ['--'+name,str(root/('missing-'+name))]
            for name in ('activation-sha256','failed-topology-sha256','controller-manifest-sha256'):
                argv += ['--'+name,'0'*64]
            got=subprocess.run([*argv,'--out',str(out)],cwd=root,
                env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1'),capture_output=True,text=True,timeout=15)
            self.assertEqual(got.returncode,2,got.stderr)
            self.assertIn('explicit --maintenance required',got.stderr)
            self.assertNotIn('Traceback',got.stderr)
            self.assertEqual(got.stdout,'')
            self.assertFalse(out.exists())
            self.assertEqual(list(root.iterdir()),[])


if __name__ == '__main__':
    unittest.main()
