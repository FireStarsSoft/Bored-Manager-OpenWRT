"""Fail closed before producing a firmware compatibility artifact."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location('network_backport',Path(__file__).resolve().parents[1]/'scripts/build-network-backport.py')
builder=importlib.util.module_from_spec(spec);spec.loader.exec_module(builder)
RECIPE=json.loads(builder.RECIPE.read_bytes())

class NetworkBackport(unittest.TestCase):
    def test_wrong_original_never_runs_patch(self):
        patch_bytes=(builder.RECIPE.parent/RECIPE['patch']['file']).read_bytes()
        with patch.object(builder.subprocess,'run') as run:
            with self.assertRaises(ValueError):builder.payload(b'unknown',patch_bytes,RECIPE)
            run.assert_not_called()

    def test_wrong_patch_never_runs_patch(self):
        recipe=copy.deepcopy(RECIPE);recipe['originalSha256']=builder.digest(b'original')
        with patch.object(builder.subprocess,'run') as run:
            with self.assertRaises(ValueError):builder.payload(b'original',b'wrong',recipe)
            run.assert_not_called()

    def test_mismatched_result_never_becomes_an_artifact(self):
        recipe=copy.deepcopy(RECIPE);recipe['originalSha256']=builder.digest(b'original');recipe['patch']['sha256']=builder.digest(b'patch')
        with patch.object(builder.subprocess,'run'):
            with self.assertRaisesRegex(ValueError,'Patched network.sh checksum differs'):
                builder.payload(b'original',b'patch',recipe)

    def test_missing_or_changed_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            file=Path(tmp)/'source';expected=hashlib.sha256(b'expected').hexdigest()
            with self.assertRaises(ValueError):builder.require_hash(file,expected)
            file.write_bytes(b'different')
            with self.assertRaises(ValueError):builder.require_hash(file,expected)
            file.write_bytes(b'expected');builder.require_hash(file,expected)

    def test_link_cannot_pass_by_matching_target_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            source=Path(tmp)/'source';link=Path(tmp)/'link';source.write_bytes(b'correct')
            link.symlink_to(source)
            with self.assertRaises(ValueError):builder.require_hash(link,builder.digest(b'correct'))

    def test_recipe_cannot_inject_shell(self):
        recipe=copy.deepcopy(RECIPE);recipe['owner']='base-files; touch /tmp/unsafe'
        with self.assertRaises(ValueError):builder.render_installer(recipe,'@OWNER@')

    def test_unknown_field_is_not_silently_left_in_installer(self):
        with self.assertRaises(ValueError):builder.render_installer(RECIPE,'@UNKNOWN_FIELD@')

    def test_existing_output_is_never_replaced(self):
        with tempfile.TemporaryDirectory() as tmp:
            output=Path(tmp)/'output';output.mkdir();marker=output/'keep';marker.write_bytes(b'retain')
            with patch.object(builder.subprocess,'run') as run:
                with self.assertRaises(ValueError):builder.build(Path('/unused'),output)
                run.assert_not_called()
            self.assertEqual(marker.read_bytes(),b'retain')

if __name__=='__main__':unittest.main()
