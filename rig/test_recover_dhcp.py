import copy
import json
import pathlib
import runpy
import tempfile
import unittest
from unittest.mock import patch

TOOLS = runpy.run_path(str(pathlib.Path(__file__).with_name('recover-dhcp-workload.py')))


class RecoveryGuardTests(unittest.TestCase):
    def test_host_recovery_requires_both_failed_reference_and_complete_acquisition(self):
        pin = 'a'*64
        failed = dict(complete=False, acceptance=False, target='bm-scale-s500', ssh='127.0.0.1:2222',
                      inputsUnchanged=True, baseline=dict(sha256=pin), error='ValueError: client identities changed')
        current = dict(complete=True, requested=1000, acknowledged=1000, ssh='127.0.0.1:2222')
        validate = TOOLS['validate_failure']
        validate(failed, current, pin, True)
        for change in [dict(complete=True), dict(acceptance=True), dict(inputsUnchanged=False),
                       dict(ssh='127.0.0.1:2223'), dict(baseline=dict(sha256='b'*64)), dict(error='other failure')]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate({**failed, **change}, current, pin, True)
        for change in [dict(complete=False), dict(requested=999), dict(acknowledged=999), dict(ssh='192.0.2.1:22')]:
            with self.assertRaises(ValueError): validate(failed, {**current, **change}, pin, True)
        with self.assertRaises(ValueError): validate(failed, None, pin, True)
        with self.assertRaises(ValueError): validate(current, None, pin, False)
        validate({**current, 'complete': False}, None, pin, False)

    def test_surviving_client_namespace_veth_or_record_prevents_reset(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            for namespace, interface in [('', 'bmr-tap0'), ('unrelated', 'eth0'),
                                         ('bmr-s5c0001', 'lo'), ('', 'bmr-s5v0001'), ('', 'bmr-t12v0001')]:
                def read(command, **kwargs):
                    return namespace if command[1] == 'netns' else json.dumps([dict(ifname=interface)])
                with patch('subprocess.check_output', side_effect=read):
                    if namespace.startswith('bmr-') or interface in ['bmr-s5v0001', 'bmr-t12v0001']:
                        with self.assertRaises(ValueError): TOOLS['require_absent_clients'](root)
                    else: TOOLS['require_absent_clients'](root)
            records = root/'work/transport-clients'; records.mkdir(parents=True)
            (records/'client.json').write_text('{}')
            with patch('subprocess.check_output') as read, self.assertRaises(ValueError):
                TOOLS['require_absent_clients'](root)
            read.assert_not_called()


if __name__ == '__main__': unittest.main()
