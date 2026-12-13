"""Reject mismatched or unsafe compatibility APKs before extracting them."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('rtnl_backport', Path(__file__).resolve().parents[1] / 'scripts/build-rtnl-backport.py')
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)
RECIPE = json.loads(builder.RECIPE.read_bytes())


class BackportArtifact(unittest.TestCase):
    def metadata(self):
        return {'info': {'name':'ucode-mod-rtnl','version':RECIPE['package']['version'],'arch':'x86_64'},
                'paths':[
                    {'name':'usr/lib/ucode','files':[{'name':'rtnl.so','hash':'0'*64,'acl':{'mode':0o755,'user':'root','group':'root'}}]},
                    {'name':'lib/apk/packages','files':[{'name':'ucode-mod-rtnl.list','hash':'1'*64}]}
                ]}

    def refused_without_extract(self, metadata):
        with patch.object(builder.subprocess, 'check_output', return_value=json.dumps(metadata).encode()), \
                patch.object(builder.subprocess, 'run') as extract:
            with self.assertRaises(ValueError):
                builder.read_apk(Path('/sdk/apk'), Path('/candidate.apk'), RECIPE, RECIPE['package']['version'])
            extract.assert_not_called()

    def test_wrong_version(self):
        data=self.metadata();data['info']['version']=RECIPE['original']['version'];self.refused_without_extract(data)

    def test_wrong_architecture(self):
        data=self.metadata();data['info']['arch']='all';self.refused_without_extract(data)

    def test_wrong_package(self):
        data=self.metadata();data['info']['name']='ucode';self.refused_without_extract(data)

    def test_traversal(self):
        data=self.metadata();data['paths'][0]['name']='usr/../../etc';self.refused_without_extract(data)

    def test_symlink(self):
        data=self.metadata();data['paths'][0]['files'][0]['target']='/etc/shadow';self.refused_without_extract(data)

    def test_duplicate(self):
        data=self.metadata();data['paths'].append(copy.deepcopy(data['paths'][0]));self.refused_without_extract(data)

    def test_extra_runtime_file(self):
        data=self.metadata();data['paths'][0]['files'].append({'name':'libucode.so','hash':'2'*64});self.refused_without_extract(data)

    def test_wrong_library_mode(self):
        data=self.metadata();data['paths'][0]['files'][0]['acl']['mode']=0o777;self.refused_without_extract(data)

    def test_missing_digest(self):
        data=self.metadata();data['paths'][0]['files'][0]['hash']='';self.refused_without_extract(data)

    def test_expected_bytes_are_required(self):
        with tempfile.TemporaryDirectory() as temp:
            file=Path(temp)/'patch';file.write_bytes(b'wrong')
            with self.assertRaises(ValueError):builder.require_hash(file,hashlib.sha256(b'expected').hexdigest())
            file.write_bytes(b'expected');builder.require_hash(file,hashlib.sha256(b'expected').hexdigest())


if __name__ == '__main__':
    unittest.main()
