import importlib.util
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location('host_pppoe_load',Path(__file__).with_name('host-pppoe.py'))
host=importlib.util.module_from_spec(spec);spec.loader.exec_module(host)


class HostPppoeLoadTests(unittest.TestCase):
    def test_identity_note_rejects_missing_duplicate_and_truncated_data(self):
        note=struct.pack('<III',4,20,3)+b'GNU\0'+bytes(range(20))
        self.assertEqual(host.note_build_id(note),bytes(range(20)).hex())
        for body in [b'',note[:-1],note+note,note.replace(b'GNU',b'BAD'),note+b'\0']:
            with self.subTest(body=body),self.assertRaises(ValueError): host.note_build_id(body)

    def test_removal_refuses_changed_identity_dependencies_or_live_references(self):
        state=dict(buildId='expected',refcount=0,holders=[],initstate='live')
        host.removable(state,'expected')
        for change in [dict(buildId='another'),dict(refcount=1),dict(holders=['pppoe']),dict(initstate='coming')]:
            with self.subTest(change=change),self.assertRaises(ValueError): host.removable({**state,**change},'expected')

    def test_deferred_reference_is_observed_until_idle_before_removal(self):
        busy=dict(buildId='expected',refcount=1,holders=[],initstate='live'); idle={**busy,'refcount':0}
        checks=[]
        with patch.object(host,'live_state',side_effect=[busy,idle]), \
                patch.object(host.time,'monotonic',side_effect=[0,0,0.1]),patch.object(host.time,'sleep') as sleep:
            self.assertEqual(host.wait_removable('pppoe','expected',checks.append),idle)
            sleep.assert_called_once_with(0.1)
        self.assertEqual([row['state']['refcount'] for row in checks],[1,0])

    def test_busy_wait_is_bounded_and_changed_identity_is_never_waited_out(self):
        busy=dict(buildId='expected',refcount=1,holders=[],initstate='live'); checks=[]
        with patch.object(host,'live_state',return_value=busy), \
                patch.object(host.time,'monotonic',side_effect=[0,0,0.2]),patch.object(host.time,'sleep'):
            with self.assertRaisesRegex(ValueError,'still in use'):
                host.wait_removable('pppoe','expected',checks.append,timeout=0.2)
        self.assertEqual(checks[-1]['elapsedSeconds'],0.2)
        with patch.object(host,'live_state',return_value={**busy,'buildId':'other'}), \
                patch.object(host.time,'sleep') as sleep:
            with self.assertRaisesRegex(ValueError,'identity/state changed'):
                host.wait_removable('pppoe','expected',lambda row:None)
            sleep.assert_not_called()

    def test_artifact_validation_requires_complete_unchanged_exact_host_and_content(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/'modules').mkdir()
            proof=dict(complete=True,sourceUnchanged=True,hostUnchanged=True,installed=False,loaded=False,
                       kernel='test-kernel',runningConfigSha256='config',modules={})
            for name in host.NAMES:
                path=root/'modules'/(name+'.ko');path.write_bytes(name.encode())
                proof['modules'][name]=dict(path=str(path),sha256=host.digest(path),vermagic='test-kernel SMP modversions ')
            self.assertEqual(len(host.validate_modules(proof,root,'test-kernel','config')),4)
            for change in [dict(complete=False),dict(sourceUnchanged=False),dict(kernel='other'),
                           dict(runningConfigSha256='other'),dict(installed=True)]:
                with self.subTest(change=change),self.assertRaises(ValueError):
                    host.validate_modules({**proof,**change},root,'test-kernel','config')
            (root/'modules/pppoe.ko').write_bytes(b'changed')
            with self.assertRaises(ValueError):host.validate_modules(proof,root,'test-kernel','config')


if __name__=='__main__':unittest.main()
