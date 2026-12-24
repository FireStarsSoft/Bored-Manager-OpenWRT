import copy
import hashlib
import json
import os
import pathlib
import runpy
import shlex
import subprocess
import sys
import tempfile
import unittest

from daemon_recovery import identities, restarted, service_script

RIG = pathlib.Path(__file__).parent
WINDOW = runpy.run_path(str(RIG/'daemon-window.py'))
BOOT = '11111111-2222-3333-4444-555555555555'


def processes(start):
    return [dict(name=name, path='/proc/'+str(100+i), stat=f'{100+i} (ucode) '+' '.join(['S']+['0']*18+[str(start)]),
                 cmdline='/usr/bin/ucode -R -S /usr/share/bm/'+name+'.uc', fdCount=12,
                 limits='Max open files 1024 4096 files', status='VmRSS:\t2000 kB\n')
            for i, name in enumerate(['agentd', 'pppoed', 'wanbindd'])]


class DaemonWindowTests(unittest.TestCase):
    def test_identity_requires_all_actual_daemons_and_detects_same_pid_with_new_start_time(self):
        old, new = processes(10), processes(20)
        self.assertEqual(set(restarted(old, new)), {'agentd', 'pppoed', 'wanbindd'})
        for invalid in [[], old[:2], [old[0]]*3, [dict(old[0], name='other'), *old[1:]],
                        [dict(old[0], cmdline='some-other-process'), *old[1:]],
                        [dict(old[0], stat=None), *old[1:]], [dict(old[0], fdCount=1024), *old[1:]]]:
            with self.assertRaises(ValueError): identities(invalid)
        with self.assertRaisesRegex(ValueError, 'did not restart'): restarted(old, old)
        new[1] = old[1]
        with self.assertRaisesRegex(ValueError, 'did not restart'): restarted(old, new)

    def test_success_requires_each_cycle_recovery_and_all_forwarding_children(self):
        report = dict(requestedCycles=3, restored=True, inputsUnchanged=True,
                      cycles=[dict(complete=True, watchdogExited=True, watchdogFired=False, restarted=restarted(processes(10), processes(20))) for _ in range(3)],
                      children=[dict(complete=True) for _ in range(4)])
        self.assertTrue(WINDOW['completed'](report))
        for key in ['error', 'recoveryError', 'provenanceError']:
            self.assertFalse(WINDOW['completed']({**report, key: 'failed'}))
        for key in ['restored', 'inputsUnchanged']:
            self.assertFalse(WINDOW['completed']({**report, key: False}))
        for key in ['complete', 'watchdogExited']:
            invalid = copy.deepcopy(report); invalid['cycles'][1][key] = False
            self.assertFalse(WINDOW['completed'](invalid))
        invalid = copy.deepcopy(report); invalid['cycles'][1]['restarted'].pop('agentd')
        self.assertFalse(WINDOW['completed'](invalid))
        invalid = copy.deepcopy(report); invalid['cycles'][1]['watchdogFired'] = True
        self.assertFalse(WINDOW['completed'](invalid))
        self.assertFalse(WINDOW['completed']({**report, 'children': report['children'][:3]}))

    def test_production_upgrade_and_missing_maintenance_refused_plan_is_offline(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory); profile = root/'profile.json'; wire = root/'wire.json'; wire.write_text('{}')
            cmd = [sys.executable, str(RIG/'daemon-window.py'), '--profile', str(profile), '--wan', '500', '--lan', '1000',
                   '--wire-clients', str(wire), '--out', str(root/'out')]
            for role, host, port in [('router', '192.0.2.1', 22), ('upgrade', '127.0.0.1', 2223)]:
                profile.write_text(json.dumps(dict(schema=1, name='fixture', role=role, host=host, port=port, rigRoot=directory)))
                for flags in [[], ['--maintenance']]:
                    self.assertNotEqual(subprocess.run(cmd+flags, capture_output=True).returncode, 0)
                    self.assertFalse((root/'out').exists())
            profile.write_text(json.dumps(dict(schema=1, name='fixture', role='scale', host='127.0.0.1', port=2222, rigRoot=directory)))
            self.assertNotEqual(subprocess.run(cmd+['--maintenance', '--cycles', '4'], capture_output=True).returncode, 0)
            planned = subprocess.run(cmd+['--maintenance', '--plan'], capture_output=True)
            self.assertEqual(planned.returncode, 0, planned.stderr)
            self.assertTrue(json.loads((root/'out/result.json').read_text())['planReady'])
            self.assertFalse((root/'work').exists())

    def test_recovery_only_starts_missing_services_and_refuses_changed_identity_or_config(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory); remote = root/'remote'; remote.mkdir(); bindir = root/'bin'; bindir.mkdir()
            init = root/'init'; init.mkdir(); running = root/'running'; running.mkdir(); log = root/'actions'
            config = root/'config'; config.write_text('unchanged\n')
            sums = (hashlib.sha256(config.read_bytes()).hexdigest()+'  '+str(config)+'\n').encode()
            (remote/'config.sha256').write_bytes(sums); (root/'boot').write_text(BOOT+'\n'); (root/'hostname').write_text('bm-scale-s500\n')
            (bindir/'uci').write_text('#!/bin/sh\ncase "$*" in "-q get bm_agent.main.native") echo 0;; changes) exit 0;; *) exit 9;; esac\n')
            (bindir/'uci').chmod(0o755)
            for name in ['bm-agent', 'bm-pppoe', 'bm-wanbind']:
                file = init/name
                file.write_text('#!/bin/sh\ncase "$1" in running) test -f '+shlex.quote(str(running/name))+'; exit $?;; start|restart) echo "'+name+' $1" >> '+shlex.quote(str(log))+';; *) exit 9;; esac\n[ "${FAIL_SERVICE:-}" != "'+name+'" ]\n')
                file.chmod(0o755)
            (running/'bm-agent').touch()
            text = service_script('/tmp/bm-rig-transition-123', BOOT, hashlib.sha256(sums).hexdigest())
            for a, b in [('/tmp/bm-rig-transition-123', str(remote)), ('/proc/sys/kernel/hostname', str(root/'hostname')),
                         ('/proc/sys/kernel/random/boot_id', str(root/'boot')), ('/etc/init.d', str(init))]: text = text.replace(a, b)
            file = root/'run.sh'; file.write_text(text)
            def run(mode, **extra):
                return subprocess.run(['sh', '-c', 'sh "$1" "$2" 9>"$3"', 'test', str(file), mode, str(remote/'lock')],
                                      env={**os.environ, 'PATH': str(bindir)+':'+os.environ['PATH'], **extra}, capture_output=True, timeout=5)
            self.assertEqual(run('verify').returncode, 0); self.assertFalse(log.exists())
            self.assertEqual(run('recover').returncode, 0)
            self.assertEqual(log.read_text().splitlines(), ['bm-pppoe start', 'bm-wanbind start'])
            self.assertNotEqual(run('restart', FAIL_SERVICE='bm-agent').returncode, 0)
            self.assertEqual(log.read_text().splitlines()[-3:], ['bm-agent restart', 'bm-pppoe restart', 'bm-wanbind restart'])
            prior = log.read_bytes(); config.write_text('changed\n')
            self.assertNotEqual(run('restart').returncode, 0); self.assertEqual(log.read_bytes(), prior)
            config.write_text('unchanged\n'); (root/'hostname').write_text('other-router\n')
            self.assertNotEqual(run('recover').returncode, 0); self.assertEqual(log.read_bytes(), prior)


if __name__ == '__main__': unittest.main()
