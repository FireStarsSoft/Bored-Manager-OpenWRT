"""Reject changed firmware and untrusted installer inputs before producing files."""
import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('luci_backport', Path(__file__).resolve().parents[1]/'scripts/build-luci-backport.py')
builder = importlib.util.module_from_spec(spec); spec.loader.exec_module(builder)
RECIPE = json.loads(builder.RECIPE.read_bytes())


class LuCIBackport(unittest.TestCase):
    def test_unknown_source_or_patch_never_runs_patcher(self):
        for original, diff, recipe in [(b'unknown', b'unknown', RECIPE),
                (b'original', b'unknown', {**RECIPE, 'originalSha256': builder.digest(b'original')})]:
            with patch.object(builder.subprocess, 'run') as run:
                with self.assertRaises(ValueError): builder.payload(original, diff, recipe)
                run.assert_not_called()

    def test_changed_result_never_becomes_artifact(self):
        recipe = copy.deepcopy(RECIPE)
        recipe['originalSha256'] = builder.digest(b'original')
        recipe['patch']['sha256'] = builder.digest(b'diff')
        with patch.object(builder.subprocess, 'run'):
            with self.assertRaisesRegex(ValueError, 'Patched LuCI checksum differs'):
                builder.payload(b'original', b'diff', recipe)

    def test_no_overwrite_of_previous_evidence_or_build(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)/'keep'; output.mkdir()
            (output/'original').write_bytes(b'keep')
            with patch.object(builder.subprocess, 'run') as run:
                with self.assertRaisesRegex(ValueError, 'already exists'): builder.build(Path('/unused'), output)
                run.assert_not_called()
            self.assertEqual((output/'original').read_bytes(), b'keep')

    def test_exact_installer_is_shell_valid_and_has_no_automatic_restart(self):
        body = builder.render_installer(RECIPE, (builder.RECIPE.parent/'apply.sh.in').read_text())
        result = subprocess.run(['sh', '-n'], input=body, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(b'@OWNER@', body)
        self.assertIn(b'usign -V -p "$key"', body)
        self.assertIn(b'ucode -c -o /dev/null "$stage"', body)
        self.assertNotIn(b'/etc/init.d/', body)
        for value in ['bad; reboot', 'bad\n', "bad'", '$(reboot)']:
            with self.assertRaises(ValueError): builder.render_installer({**RECIPE, 'owner': value}, '@OWNER@')

    def test_patch_and_shared_hash_validator_are_strict(self):
        builder.require_hash(builder.RECIPE.parent/RECIPE['patch']['file'], RECIPE['patch']['sha256'])
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory)/'file'; file.write_bytes(b'data')
            link = Path(directory)/'link'; link.symlink_to(file)
            with self.assertRaises(ValueError): builder.require_hash(link, builder.digest(b'data'))
            with self.assertRaises(ValueError): builder.require_hash(file, '0'*64)


if __name__ == '__main__': unittest.main()
