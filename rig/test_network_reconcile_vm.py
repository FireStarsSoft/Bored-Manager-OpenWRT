import pathlib
import runpy
import shutil
import subprocess
import time
import unittest

TOOL = runpy.run_path(str(pathlib.Path(__file__).parent/'check-network-reconcile-vm.py'))


class CleanupTests(unittest.TestCase):
    def test_rejects_unowned_or_injected_paths(self):
        for path in ['/etc', '/tmp/bm-rig-transition-1/../etc', '/tmp/bm-rig-transition-1;false']:
            with self.assertRaises(ValueError): TOOL['cleanup_script'](path, {})
        for name in ['../../network', 'bm/x;id.uc', 'bm/../x.uc']:
            with self.assertRaises(ValueError): TOOL['cleanup_script']('/tmp/bm-rig-transition-1', {name:'x'})

    def test_cleanup_preserves_unexpected_files_and_refuses_root_symlinks(self):
        root = pathlib.Path('/tmp/bm-rig-transition-'+str(time.time_ns()))
        root.mkdir(); modules = {'bm/pppoe/ctl/network.uc':'pinned'}
        try:
            for name in ['code/bm/pppoe/ctl','config','delta','override']:
                (root/name).mkdir(parents=True)
            (root/'code/bm/pppoe/ctl/network.uc').write_text('module')
            (root/'unexpected').write_text('keep')
            script = TOOL['cleanup_script'](str(root), modules)
            result = subprocess.run(['sh'], input=script, text=True, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual((root/'unexpected').read_text(), 'keep')
            self.assertFalse((root/'code/bm/pppoe/ctl/network.uc').exists())
            link = pathlib.Path(str(root)+'1'); link.symlink_to(root, target_is_directory=True)
            try:
                result = subprocess.run(['sh'], input=TOOL['cleanup_script'](str(link), modules), text=True, capture_output=True)
                self.assertNotEqual(result.returncode, 0); self.assertEqual((root/'unexpected').read_text(), 'keep')
            finally: link.unlink()
        finally: shutil.rmtree(root)


if __name__ == '__main__': unittest.main()
