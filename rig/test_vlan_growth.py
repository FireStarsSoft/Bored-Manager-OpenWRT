import pathlib
import runpy
import unittest
import subprocess
import os
import sys
import json

source = pathlib.Path(__file__).with_name('grow-vlan-vm.py')
helper = runpy.run_path(str(source))


class VlanGrowthTests(unittest.TestCase):
    def test_growth_cannot_replace_or_remove_prior_identities(self):
        expected, validate = helper['expected_record'], helper['validate_previous']
        for before, after in [(50, 250), (250, 500)]:
            validate(expected(before), before, after)
            self.assertEqual(expected(after)['slots'][:before], expected(before)['slots'])
        for key, wrong in [('id', 'different'), ('carrier', 'eth1'), ('carrierMode', 'direct'),
                           ('macMode', 'inherit'), ('credentialsMatch', False), ('slots', [101]), ('tableBase', 20000)]:
            with self.assertRaises(ValueError): validate({**expected(50), key: wrong}, 50, 250)
        for before, after in [(50, 50), (250, 50), (0, 250), (50, 501), (True, 50)]:
            with self.assertRaises(ValueError): validate(expected(50), before, after)

    def test_real_contract_source_path_and_guard(self):
        contract = json.loads((source.parent.parent / 'packages/contract/bm.pppoe.json').read_text())
        for method in ['pool_check', 'pool_set']:
            args = helper['payload_args'](method, 'rig500', '/tmp/bm-pool.Abc123')
            self.assertLessEqual(set(args), set(contract['methods'][method]['args']))
            self.assertLessEqual(set(contract['methods'][method]['required']), set(args))
            self.assertEqual(args.get('guard'), 'off' if method == 'pool_set' else None)

    def test_other_targets_and_observation_fail_before_io(self):
        for target, mode in [('router', 'maintenance'), ('vm', 'observe')]:
            result = subprocess.run([sys.executable, str(source), '--identity', 'unused', '--known-hosts', 'unused',
                                     '--output', 'unused', '--previous-count', '50', '--count', '250'],
                                    env={**os.environ, 'RIG_TARGET': target, 'RIG_MODE': mode}, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b'requires isolated VM maintenance', result.stderr)


if __name__ == '__main__': unittest.main()
