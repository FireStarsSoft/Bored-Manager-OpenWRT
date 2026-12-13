"""Reject unsafe compatibility inputs before extraction or source/build actions."""
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('ubusd_backport', Path(__file__).resolve().parents[1] / 'scripts/build-ubusd-backport.py')
builder = importlib.util.module_from_spec(spec); spec.loader.exec_module(builder)
RECIPE = json.loads(builder.RECIPE.read_bytes())


class UbUsdArtifact(unittest.TestCase):
    def metadata(self):
        def item(name, mode):
            return dict(name=name, hash='1'*64, acl=dict(mode=mode, user='root', group='root'))
        return dict(info=dict(name='ubusd', version=RECIPE['package']['version'], arch='x86_64'), paths=[
            dict(name='sbin', acl=dict(mode=0o755, user='root', group='root'), files=[item('ubusd', 0o755)]),
            dict(name='lib/apk/packages', acl=dict(mode=0o755, user='root', group='root'),
                 files=[item('ubusd.list', 0o644), item('ubusd.rusers', 0o644)])])

    def refused_before_extraction(self, data):
        with patch.object(builder.subprocess, 'check_output', return_value=json.dumps(data).encode()), \
                patch.object(builder.subprocess, 'run') as extract:
            with self.assertRaises(ValueError):
                builder.read_apk(Path('/sdk/apk'), Path('/candidate.apk'), RECIPE, RECIPE['package']['version'])
            extract.assert_not_called()

    def test_identity_version_architecture(self):
        for key, value in [('name','ubus'), ('version',RECIPE['original']['version']), ('arch','all')]:
            with self.subTest(key=key):
                data=self.metadata(); data['info'][key]=value; self.refused_before_extraction(data)

    def test_traversal_and_absolute_paths(self):
        for value in ('../etc','/etc','sbin/../etc','sbin\\etc'):
            with self.subTest(value=value):
                data=self.metadata(); data['paths'][0]['name']=value; self.refused_before_extraction(data)

    def test_link_and_duplicate_payload(self):
        data=self.metadata(); data['paths'][0]['files'][0]['target']='/sbin/netifd'; self.refused_before_extraction(data)
        data=self.metadata(); data['paths'][0]['files']*=2; self.refused_before_extraction(data)

    def test_extra_file_or_directory(self):
        data=self.metadata(); data['paths'][0]['files'].append(dict(name='netifd',hash='2'*64,acl=dict(mode=0o755,user='root',group='root')))
        self.refused_before_extraction(data)
        data=self.metadata(); data['paths'].append(dict(name='etc',acl=dict(mode=0o755,user='root',group='root')))
        self.refused_before_extraction(data)
        data=self.metadata(); data['paths'].append(copy.deepcopy(data['paths'][0])); self.refused_before_extraction(data)

    def test_missing_or_wrong_package_records(self):
        data=self.metadata(); data['paths'][1]['files'].pop(); self.refused_before_extraction(data)
        data=self.metadata(); data['paths'][1]['files'][0]['name']='other.list'; self.refused_before_extraction(data)

    def test_modes_owners_and_digest(self):
        for field, value in [('mode',0o777), ('user','nobody'), ('group','nobody')]:
            data=self.metadata(); data['paths'][0]['files'][0]['acl'][field]=value; self.refused_before_extraction(data)
        data=self.metadata(); data['paths'][0]['files'][0]['hash']=''; self.refused_before_extraction(data)
        data=self.metadata(); data['paths'][0]['acl']['mode']=0o777; self.refused_before_extraction(data)

    def test_extraction_must_match_metadata_bytes(self):
        with patch.object(builder.subprocess, 'check_output', return_value=json.dumps(self.metadata()).encode()), \
                patch.object(builder.subprocess, 'run'):
            with self.assertRaises(ValueError):
                builder.read_apk(Path('/sdk/apk'),Path('/candidate.apk'),RECIPE,RECIPE['package']['version'])

    def test_pinned_assets_are_the_reviewed_inputs(self):
        for key in ('patch','unit','probe'):
            builder.require_hash(builder.RECIPE.parent/RECIPE[key]['file'],RECIPE[key]['sha256'])

    def test_source_archive_roots_and_traversal(self):
        builder.validate_source_names(['ubus/CMakeLists.txt','ubus/ubusd.c'])
        for names in ([], ['../escape'], ['/escape'], ['a/a.c','b/b.c'], ['ubus/../../escape']):
            with self.subTest(names=names), self.assertRaises(ValueError):builder.validate_source_names(names)

    def test_digest_mismatch_and_link_are_not_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'input'; p.write_bytes(b'wrong')
            with self.assertRaises(ValueError):builder.require_hash(p,hashlib.sha256(b'expected').hexdigest())
            p.write_bytes(b'expected'); builder.require_hash(p,hashlib.sha256(b'expected').hexdigest())
            link=Path(tmp)/'link'; link.symlink_to(p)
            with self.assertRaises(ValueError):builder.require_hash(link,hashlib.sha256(b'expected').hexdigest())


class PrivateProbeCleanup(unittest.TestCase):
    DRIVER = '''import json, pathlib, signal, subprocess, sys, time
root = pathlib.Path(sys.argv[1])
def stop(sig, frame):
    raise KeyboardInterrupt()
signal.signal(signal.SIGINT, stop)
child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])
try:
    (root/'child.json').write_text(json.dumps({'pid': child.pid}))
    time.sleep(60)
except KeyboardInterrupt:
    pass
finally:
    (root/'cleaning').touch()
    time.sleep(.2)
    child.terminate()
    child.wait(timeout=5)
    (root/'reaped').write_text(str(child.returncode))
'''

    def assert_reaped(self, root):
        self.assertTrue((root/'reaped').is_file(), 'driver did not finish its existing child cleanup')
        pid=json.loads((root/'child.json').read_text())['pid']
        with self.assertRaises(ProcessLookupError):os.kill(pid, 0)

    def test_timeout_allows_driver_to_reap_daemon(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); driver=root/'driver.py'; driver.write_text(self.DRIVER)
            with self.assertRaises(subprocess.TimeoutExpired):
                builder.run_owned([sys.executable,str(driver),str(root)],timeout=1)
            self.assert_reaped(root)

    def test_interrupt_is_forwarded_before_parent_exits(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); driver=root/'driver.py'; driver.write_text(self.DRIVER)
            wrapper=root/'wrapper.py'
            wrapper.write_text('import importlib.util, sys\n'
                + 's=importlib.util.spec_from_file_location("b",sys.argv[1]); b=importlib.util.module_from_spec(s); s.loader.exec_module(b)\n'
                + 'b.run_owned([sys.executable,sys.argv[2],sys.argv[3]],timeout=30)\n')
            with subprocess.Popen([sys.executable,str(wrapper),str(builder.ROOT/'scripts/build-ubusd-backport.py'),str(driver),str(root)],
                                  stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL) as parent:
                try:
                    deadline=time.monotonic()+5
                    while not (root/'child.json').is_file() and time.monotonic()<deadline:
                        time.sleep(.01)
                    self.assertTrue((root/'child.json').is_file())
                    parent.send_signal(signal.SIGINT)
                    deadline=time.monotonic()+5
                    while not (root/'cleaning').is_file() and time.monotonic()<deadline:
                        time.sleep(.01)
                    self.assertTrue((root/'cleaning').is_file())
                    parent.send_signal(signal.SIGTERM)
                    parent.send_signal(signal.SIGINT)
                    self.assertEqual(parent.wait(timeout=10), -signal.SIGINT)
                finally:
                    if parent.poll() is None:
                        parent.send_signal(signal.SIGINT); parent.wait(timeout=10)
            self.assert_reaped(root)


if __name__ == '__main__':
    unittest.main()
