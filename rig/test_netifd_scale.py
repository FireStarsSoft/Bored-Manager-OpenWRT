import json
import os
import pathlib
import runpy
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

import netifd_scale
from netifd_flush import digest
from rig_runner import fingerprint

RIG = pathlib.Path(__file__).parent
PROOF = runpy.run_path(str(RIG/'netifd-flush-scale.py'))['upgrade_proof']


class NetifdScaleTests(unittest.TestCase):
    def test_empty_vm_evidence_is_required_and_each_unchanged_child_is_checked(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory); build = root/'build.json'; build.write_text('verified build')
            report = dict(complete=True, restored=True, experimentComplete=True, inputsUnchanged=True,
                watchdogExited=True, watchdogFired=False, retainedPatch=False,
                case='netifd-flush-transition', target='bm-upgrade-acceptance', ssh='127.0.0.1:2223',
                buildSha256=fingerprint(build), children=[])
            phases = [('original-before', [0, 1000, 2500], 1, True), ('control', [1000, 2500], 1, True),
                      ('patched', [0], 1, False), ('patched', [1000, 2500], 3, False),
                      ('original-after', [0, 1000, 2500], 1, True)]
            for kind, counts, repeats, broken in phases:
                for repeat in range(1, repeats+1):
                    for count in counts:
                        label = f'{kind}-{count}-{repeat}'; child = root/label; child.mkdir()
                        value = dict(complete=True, restored=True, inputsUnchanged=True, watchdogExited=True,
                            watchdogFired=False, fixtureRuleCount=count, reproduced=broken and count > 0,
                            observedAfterRestart=dict(fixtureRemaining=280 if broken and count else 0,
                                defaults=dict(local=1, main=1, default=1), defaultMissing=[],
                                defaultExcess=dict(local=0, main=0, default=0)))
                        file = child/'result.json'; file.write_text(json.dumps(value))
                        report['children'].append(dict(label=label, complete=True, resultSha256=fingerprint(file)))
            file = root/'result.json'; file.write_text(json.dumps(report))
            self.assertEqual(PROOF(file, build)['checks'], 15)
            report['children'].pop(); file.write_text(json.dumps(report))
            with self.assertRaises(ValueError): PROOF(file, build)
            report['children'].append(dict(label='original-after-2500-1', complete=True, resultSha256='0'*64))
            file.write_text(json.dumps(report))
            with self.assertRaises(ValueError): PROOF(file, build)
            report['retainedPatch'] = True; file.write_text(json.dumps(report))
            with self.assertRaises(ValueError): PROOF(file, build)

    def test_file_transitions_do_not_restart_broken_original_and_emergency_requests_reboot(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory); remote = root/'kit'; remote.mkdir(); tools = root/'bin'; tools.mkdir()
            original, patched = b'original executable', b'patched executable'
            orig_hash, patch_hash = digest(original), digest(patched)
            binary = root/'netifd'; binary.write_bytes(original)
            (remote/'netifd-original').write_bytes(original); (remote/'netifd-original').chmod(0o755)
            (remote/'netifd-patched').write_bytes(patched)
            config = root/'config'; config.write_text('pinned')
            sums = digest(config.read_bytes())+'  '+str(config)+'\n'; (remote/'config.sha256').write_text(sums)
            hostname = root/'hostname'; hostname.write_text('bm-scale-s500')
            (tools/'uci').write_text('#!/bin/sh\ncase "$1" in changes) printf %s "${PENDING:-}";; get) echo "${NATIVE:-0}";; *) exit 1;; esac\n')
            (tools/'reboot').write_text('#!/bin/sh\necho reboot >> "$ACTION_LOG"\n')
            (tools/'sleep').write_text('#!/bin/sh\nexit 0\n')
            for file in tools.iterdir(): file.chmod(0o755)
            with patch.object(netifd_scale, 'ORIGINAL_BINARY_SHA256', orig_hash):
                script = netifd_scale.switch_script('/root/bm-rig-netifd-123', digest(sums.encode()), patch_hash)
            script = script.replace('/root/bm-rig-netifd-123', str(remote)).replace('/sbin/netifd', str(binary))
            script = script.replace('/proc/sys/kernel/hostname', str(hostname))
            file = root/'switch.sh'; file.write_text(script); log = root/'actions'
            env = {**os.environ, 'PATH': str(tools)+':'+os.environ['PATH'], 'ACTION_LOG': str(log)}
            def run(mode, **extra):
                return subprocess.run(['sh', str(file), mode], capture_output=True, env={**env, **extra})
            for mode, expected in [('verify', original), ('patched', patched), ('original', original)]:
                got = run(mode); self.assertEqual(got.returncode, 0, got.stderr)
                self.assertEqual(binary.read_bytes(), expected); self.assertFalse(log.exists())
            for path, bad in [(hostname, b'production-router'), (config, b'changed'), (binary, b'unknown')]:
                before = path.read_bytes(); path.write_bytes(bad)
                self.assertNotEqual(run('patched').returncode, 0); self.assertFalse(log.exists()); path.write_bytes(before)
            self.assertNotEqual(run('patched', NATIVE='1').returncode, 0)
            self.assertNotEqual(run('patched', PENDING='changes').returncode, 0)
            self.assertEqual(run('patched').returncode, 0); self.assertEqual(run('recover').returncode, 0)
            until = time.monotonic()+2
            while not log.exists() and time.monotonic() < until: time.sleep(.02)
            self.assertEqual(log.read_text(), 'reboot\n'); self.assertEqual(binary.read_bytes(), original)

    def test_recovery_kit_rejects_other_router_or_modified_command(self):
        kit = dict(schema=1, target='bm-scale-s500', ssh='127.0.0.1:2222',
            remote='/root/bm-rig-netifd-123', configSha256='a'*64, patchedSha256='b'*64)
        script = netifd_scale.switch_script(kit['remote'], kit['configSha256'], kit['patchedSha256'])
        kit['switchSha256'] = digest(script.encode()); self.assertEqual(netifd_scale.validate_kit(kit), script)
        for key, bad in [('remote', '/etc'), ('ssh', '192.0.2.1:22'), ('switchSha256', '0'*64), ('configSha256', 'c'*64)]:
            with self.subTest(key=key), self.assertRaises(ValueError): netifd_scale.validate_kit({**kit, key: bad})

    def test_missing_qemu_pidfile_waits_for_existing_resume_watchdog(self):
        tool = runpy.run_path(str(RIG/'netifd-flush-watchdog.py'))
        with patch.dict(tool['running_vm'].__globals__, {'vm_process': lambda _: (_ for _ in ()).throw(FileNotFoundError())}):
            self.assertIsNone(tool['running_vm']('/fixture'))
        with patch.dict(tool['running_vm'].__globals__, {'vm_process': lambda _: (_ for _ in ()).throw(ValueError('wrong VM'))}):
            with self.assertRaises(ValueError): tool['running_vm']('/fixture')


if __name__ == '__main__': unittest.main()
