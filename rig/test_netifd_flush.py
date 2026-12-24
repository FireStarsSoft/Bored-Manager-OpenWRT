import copy
import hashlib
import os
import pathlib
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import netifd_flush

RIG = pathlib.Path(__file__).parent
ACCEPT = runpy.run_path(str(RIG/'netifd-flush-vm.py'))['accepted_child']


class NetifdFlushTests(unittest.TestCase):
    def test_kernel_outcome_and_restoration_cannot_be_replaced_by_complete(self):
        value = dict(complete=True, restored=True, inputsUnchanged=True, watchdogExited=True,
            watchdogFired=False, fixtureRuleCount=2500, reproduced=False,
            observedAfterRestart=dict(fixtureRemaining=0, defaults=dict(local=1, main=1, default=1),
                defaultMissing=[], defaultExcess=dict(local=0, main=0, default=0)))
        ACCEPT(value, 2500, False)
        for key, bad in [('restored', False), ('watchdogFired', True), ('inputsUnchanged', False),
                         ('fixtureRuleCount', 1000), ('reproduced', True), ('error', 'lost SSH')]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                ACCEPT({**value, key: bad}, 2500, False)
        for key, bad in [('fixtureRemaining', 1), ('defaults', dict(local=1, main=2, default=1)),
                         ('defaultMissing', ['local']), ('defaultExcess', dict(local=0, main=0, default=1))]:
            damaged = copy.deepcopy(value); damaged['observedAfterRestart'][key] = bad
            with self.subTest(key=key), self.assertRaises(ValueError): ACCEPT(damaged, 2500, False)
        damaged = copy.deepcopy(value); damaged['reproduced'] = True
        damaged['observedAfterRestart']['fixtureRemaining'] = 1060
        ACCEPT(damaged, 2500, True)

    def test_switch_shell_restores_exact_bytes_and_retries_failed_service_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory); remote = root/'remote'; remote.mkdir()
            binpath = root/'netifd'; bindir = root/'bin'; bindir.mkdir()
            boot = '11111111-2222-3333-4444-555555555555'
            (root/'boot').write_text(boot); (root/'hostname').write_text('bm-upgrade-acceptance')
            config = root/'config'; config.write_text('unchanged')
            sums = netifd_flush.digest(config.read_bytes())+'  '+str(config)+'\n'
            (remote/'config.sha256').write_text(sums)
            bodies = {k: ('fixture-'+k).encode() for k in ['original', 'control', 'patched']}
            hashes = {k: netifd_flush.digest(v) for k, v in bodies.items()}
            for kind, body in bodies.items(): (remote/('netifd-'+kind)).write_bytes(body)
            (remote/'netifd-original').chmod(0o755)
            (remote/'files.sha256').write_text(''.join(hashes[k]+'  netifd-'+k+'\n' for k in bodies))
            binpath.write_bytes(bodies['original']); binpath.chmod(0o755)
            (bindir/'uci').write_text('#!/bin/sh\nprintf %s "${PENDING:-}"\n'); (bindir/'uci').chmod(0o755)
            init = root/'network'
            init.write_text('#!/bin/sh\necho restart >> "$ACTION_LOG"\nexit "${RESTART_EXIT:-0}"\n'); init.chmod(0o755)
            with patch.object(netifd_flush, 'ORIGINAL_BINARY_SHA256', hashes['original']):
                script = netifd_flush.switch_script('/tmp/bm-rig-transition-123', 'bm-upgrade-acceptance', boot,
                    netifd_flush.digest(sums.encode()), hashes['control'], hashes['patched'])
            script = (script.replace('/tmp/bm-rig-transition-123', str(remote))
                .replace('/proc/sys/kernel/hostname', str(root/'hostname'))
                .replace('/proc/sys/kernel/random/boot_id', str(root/'boot'))
                .replace('/sbin/netifd', str(binpath)).replace('/etc/init.d/network', str(init)))
            file = root/'switch.sh'; file.write_text(script)
            log = root/'actions'
            env = {**os.environ, 'PATH': str(bindir)+':'+os.environ['PATH'], 'ACTION_LOG': str(log)}
            def run(mode, **extra):
                return subprocess.run(['sh', '-c', 'sh "$1" "$2" 9>"$3"', 'fixture', str(file), mode,
                    str(root/'lock')], capture_output=True, env={**env, **extra})
            self.assertEqual(run('verify').returncode, 0); self.assertFalse(log.exists())
            for mode in ['control', 'patched', 'original']:
                got = run(mode); self.assertEqual(got.returncode, 0, got.stderr)
                self.assertEqual(binpath.read_bytes(), bodies[mode]); self.assertEqual(binpath.stat().st_mode & 0o777, 0o755)
            self.assertEqual(run('original', RESTART_EXIT='23').returncode, 23)
            self.assertEqual(run('original').returncode, 0)
            self.assertEqual(len(log.read_text().splitlines()), 5)
            actions = log.read_bytes()
            for path, bad in [(root/'hostname', b'bm-scale-s500'), (root/'boot', b'other'),
                              (config, b'changed'), (remote/'netifd-patched', b'tampered'), (binpath, b'unknown')]:
                old = path.read_bytes(); path.write_bytes(bad)
                with self.subTest(path=path):
                    self.assertNotEqual(run('patched').returncode, 0)
                    self.assertEqual(log.read_bytes(), actions)
                path.write_bytes(old)
            self.assertNotEqual(run('patched', PENDING='uncommitted').returncode, 0)
            self.assertNotEqual(run('invalid').returncode, 0)
            binpath.unlink(); binpath.symlink_to(remote/'netifd-original')
            self.assertNotEqual(run('patched').returncode, 0)
            self.assertEqual(log.read_bytes(), actions)
            self.assertEqual((remote/'netifd-original').read_bytes(), bodies['original'])

    def test_switch_rejects_wrong_target_and_unreviewed_patch(self):
        with self.assertRaises(ValueError): netifd_flush.prepare(b'unknown', b'unknown')
        args = ['/tmp/bm-rig-transition-123', 'bm-upgrade-acceptance',
                '11111111-2222-3333-4444-555555555555', 'a'*64, 'b'*64, 'c'*64]
        for index, bad in [(0, '/sbin'), (1, 'production-router'), (2, 'changed'), (3, 'not-a-hash'),
                           (4, netifd_flush.ORIGINAL_BINARY_SHA256), (5, 'b'*64)]:
            values = args.copy(); values[index] = bad
            with self.subTest(index=index), self.assertRaises(ValueError): netifd_flush.switch_script(*values)

    def test_child_composition_verifies_parent_descriptor_before_any_vm_contact(self):
        import json
        probe = runpy.run_path(str(RIG/'network-default-probe.py'))
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory); profile = root/'profile.json'
            profile.write_text(json.dumps(dict(schema=1, name='bm-upgrade-acceptance', role='upgrade', host='127.0.0.1',
                port=2223, rigRoot=str(root))))
            with self.assertRaises(ValueError), patch.object(os, 'geteuid', return_value=0):
                probe['main'](['--profile', str(profile), '--out', str(root/'out'), '--rules', '1000',
                               '--maintenance'], lock_descriptor=2)
            result = json.loads((root/'out/result.json').read_text())
            self.assertEqual(result['runs'], []); self.assertFalse(result['complete'])


if __name__ == '__main__': unittest.main()
