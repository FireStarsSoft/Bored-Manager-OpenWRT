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

from reconnect_proof import acknowledged, kernel_proof, mappings, recovery_script, selected_session

RIG = pathlib.Path(__file__).parent
WINDOW = runpy.run_path(str(RIG/'reconnect-window.py'))
BOOT = '11111111-2222-3333-4444-555555555555'
OLD = dict(section='r5101', pool='rig500', device='eth2.101', vlan=101, table=10101,
           status='up', autostart=True, ip='10.64.1.1')
NEW = {**OLD, 'ip': '10.64.1.2'}
OTHER = {**OLD, 'section': 'r5102', 'table': 10102, 'vlan': 102, 'device': 'eth2.102', 'ip': '10.64.1.3'}
CLIENT = dict(ip='10.10.1.1', mac='02:42:39:00:00:01', wan='r5101', wanIp=OLD['ip'],
              table=10101, pref=20001, wanStatus='bound')


def kernel(row):
    ifindex = 42 if row == OLD else 43
    return dict(rules='\n'.join(['0: from all lookup local',
        f'10000: from {row["ip"]} lookup 10101', '10000: from 10.64.1.3 lookup 10102',
        f'20000: from all to {row["ip"]} lookup 10101', '20000: from all to 10.64.1.3 lookup 10102',
        '20001: from 10.10.1.1 lookup 10101', '32766: from all lookup main',
        f'{90000+ifindex}: from all iif lo lookup 10101']),
        links=f'{ifindex}: pppoe-r5101: <POINTOPOINT,UP> mtu 1492\n',
        routes='\n'.join(['default via 10.64.0.1 dev pppoe-r5101 table 10101 metric 10101',
            f'10.64.0.1 dev pppoe-r5101 scope link src {row["ip"]}',
            f'local {row["ip"]} dev pppoe-r5101 table local scope host src {row["ip"]}',
            '192.0.2.0/24 dev eth9 scope link']))


class ReconnectProofTests(unittest.TestCase):
    def test_selected_wan_and_reply_require_exact_owned_connected_member(self):
        self.assertEqual(selected_session([OLD, OTHER], 'r5101'), OLD)
        for rows, name in [([OLD], 'wan'), ([OLD], 'r5601'), ([], 'r5101'), ([OLD, OLD], 'r5101'),
                           ([{**OLD, 'pool': 'other'}], 'r5101'), ([{**OLD, 'status': 'down'}], 'r5101'),
                           ([{**OLD, 'autostart': False}], 'r5101'), ([{**OLD, 'device': 'eth1'}], 'r5101')]:
            with self.assertRaises(ValueError): selected_session(rows, name)
        reply = dict(ok=True, action='down', pool='rig500', sections=['r5101'], skipped=[])
        acknowledged(reply, 'down', 'r5101')
        for change in [dict(ok=False), dict(ok=1), dict(action='disable'), dict(pool='other'),
                       dict(sections=['r5101', 'r5102']), dict(skipped=['r5101'])]:
            with self.assertRaises(ValueError): acknowledged({**reply, **change}, 'down', 'r5101')

    def test_mapping_tracks_negotiated_ip_without_allowing_wrong_or_duplicate_clients(self):
        old = dict(sessions=[OLD, OTHER], assignments=[CLIENT])
        new = dict(sessions=[NEW, OTHER], assignments=[{**CLIENT, 'wanIp': NEW['ip']}])
        self.assertEqual(mappings(old), mappings(new))
        for invalid in [dict(sessions=[OLD, OLD], assignments=[CLIENT]),
                        dict(sessions=[OLD], assignments=[CLIENT, CLIENT]),
                        dict(sessions=[NEW], assignments=[CLIENT]),
                        dict(sessions=[OLD], assignments=[{**CLIENT, 'table': 999}]),
                        dict(sessions=[OLD], assignments=[{**CLIENT, 'wanStatus': 'waiting'}])]:
            with self.assertRaises(ValueError): mappings(invalid)

    def test_kernel_allows_only_selected_address_ifindex_and_disjoint_rule_reordering(self):
        before, after = kernel(OLD), kernel(NEW)
        lines = after['rules'].splitlines(); lines[1], lines[2] = lines[2], lines[1]
        after['rules'] = '\n'.join(lines)
        inv = dict(sessions=[OLD, OTHER], assignments=[CLIENT])
        new_inv = dict(sessions=[NEW, OTHER], assignments=[{**CLIENT, 'wanIp': NEW['ip']}])
        proof = kernel_proof(before, after, inv, new_inv, 'r5101')
        self.assertTrue(proof['foreignRuleOrderUnchanged'])
        self.assertTrue(proof['otherRouteEntriesUnchanged'])
        self.assertEqual(proof['selectedWanAddressAfter'], NEW['ip'])
        for key, altered in [
                ('rules', after['rules']+'\n10000: from 10.64.1.2 lookup 10101'),
                ('rules', after['rules']+'\n10000: from all fwmark 1 lookup 100'),
                ('rules', after['rules'].replace('20000: from all to 10.64.1.2', '20000: from all to 10.64.1.1')),
                ('rules', after['rules']+'\n20000: from all to 10.64.1.1 lookup 10101'),
                ('rules', after['rules'].replace('90043:', '90042:')),
                ('links', '42: pppoe-r5101: <UP>\n'),
                ('rules', after['rules'].replace('20001: from 10.10.1.1 lookup 10101', '20001: from 10.10.1.1 lookup 10102')),
                ('routes', after['routes'].replace('192.0.2.0/24 dev eth9', '192.0.2.0/24 dev eth8')),
                ('routes', after['routes']+'\nlocal 10.64.1.1 dev pppoe-r5101 table local scope host src 10.64.1.1'),
                ('routes', after['routes'].replace('table 10101 metric 10101', 'table 10101 metric 10102'))]:
            with self.subTest(key=key, altered=altered), self.assertRaises(ValueError):
                kernel_proof(before, {**after, key: altered}, inv, new_inv, 'r5101')

    def test_reusing_a_binding_hole_is_valid_but_priority_growth_is_not(self):
        before, after = kernel(OLD), kernel(NEW)
        inv = dict(sessions=[OLD, OTHER], assignments=[CLIENT])
        new_inv = dict(sessions=[NEW, OTHER], assignments=[{**CLIENT, 'wanIp': NEW['ip'], 'pref': 20000}])
        after['rules'] = after['rules'].replace('20001: from 10.10.1.1', '20000: from 10.10.1.1')
        self.assertEqual(kernel_proof(before, after, inv, new_inv, 'r5101')['bindingPriorityPeakAfter'], 20000)
        for pref in [20002, 21000, 29999]:
            wrong = copy.deepcopy(new_inv); wrong['assignments'][0]['pref'] = pref
            changed = {**after, 'rules': after['rules'].replace('20000: from 10.10.1.1', f'{pref}: from 10.10.1.1')}
            with self.assertRaisesRegex(ValueError, 'peak grew'):
                kernel_proof(before, changed, inv, wrong, 'r5101')
        with self.assertRaises(ValueError):
            kernel_proof(before, {**after, 'rules': after['rules']+'\n20001: from 10.10.1.1 lookup 10101'}, inv, new_inv, 'r5101')

    def test_completed_requires_down_evidence_every_cycle_forwarding_and_recovery(self):
        report = dict(requestedCycles=3, restored=True, inputsUnchanged=True,
                      cycles=[dict(downObserved=True, complete=True, watchdogExited=True) for _ in range(3)],
                      children=[dict(complete=True) for _ in range(4)])
        self.assertTrue(WINDOW['completed'](report))
        for key in ['restored', 'inputsUnchanged']:
            self.assertFalse(WINDOW['completed']({**report, key: False}))
        for key in ['error', 'recoveryError', 'provenanceError']:
            self.assertFalse(WINDOW['completed']({**report, key: 'failure'}))
        for key in ['downObserved', 'complete', 'watchdogExited']:
            changed = copy.deepcopy(report); changed['cycles'][1][key] = False
            self.assertFalse(WINDOW['completed'](changed))
        self.assertFalse(WINDOW['completed']({**report, 'children': report['children'][:3]}))
        self.assertFalse(WINDOW['completed'](dict(requestedCycles=0, cycles=[], children=[dict(complete=True)],
                                                restored=True, inputsUnchanged=True)))

    def test_production_upgrade_observe_and_unsafe_section_fail_before_creating_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory); profile = root/'profile.json'
            wire = root/'wire.json'; wire.write_text('{}')
            command = [sys.executable, str(RIG/'reconnect-window.py'), '--profile', str(profile),
                       '--out', str(root/'out'), '--wire-clients', str(wire), '--wan', '500', '--lan', '1000',
                       '--section', 'r5101']
            for role, host, port in [('router', '192.0.2.1', 22), ('upgrade', '127.0.0.1', 2223)]:
                profile.write_text(json.dumps(dict(schema=1, role=role, name='fixture', host=host, port=port, rigRoot=directory)))
                for flags in [[], ['--maintenance']]:
                    self.assertNotEqual(subprocess.run(command+flags, capture_output=True).returncode, 0)
                    self.assertFalse((root/'out').exists())
            profile.write_text(json.dumps(dict(schema=1, role='scale', name='fixture', host='127.0.0.1', port=2222, rigRoot=directory)))
            self.assertNotEqual(subprocess.run(command+['--maintenance', '--section', 'wan'], capture_output=True).returncode, 0)
            self.assertFalse((root/'out').exists())
            planned = subprocess.run(command+['--maintenance', '--plan'], capture_output=True)
            self.assertEqual(planned.returncode, 0, planned.stderr)
            self.assertTrue(json.loads((root/'out/result.json').read_text())['planReady'])
            self.assertFalse((root/'work').exists())  # offline plan takes no target lock or credentials

    def test_recovery_shell_ups_only_selected_wan_and_refuses_changed_config_or_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory); remote = root/'remote'; remote.mkdir()
            config = root/'network'; config.write_text('pinned test configuration\n')
            sums = (hashlib.sha256(config.read_bytes()).hexdigest()+'  '+str(config)+'\n').encode()
            (remote/'config.sha256').write_bytes(sums)
            (root/'hostname').write_text('bm-scale-s500\n'); (root/'boot').write_text(BOOT+'\n')
            bindir = root/'bin'; bindir.mkdir(); log = root/'actions'
            (bindir/'uci').write_text('#!/bin/sh\ncase "$*" in "-q get network.r5101.proto") echo pppoe;; "-q get network.r5101.auto") echo 1;; *) exit 9;; esac\n')
            (bindir/'ubus').write_text('#!/bin/sh\n[ "$*" = "-t 15 call network.interface.r5101 up {}" ] || exit 9\necho up >> '+shlex.quote(str(log))+'\n')
            for file in bindir.iterdir(): file.chmod(0o755)
            script = recovery_script('/tmp/bm-rig-transition-123', BOOT, hashlib.sha256(sums).hexdigest(), 'r5101')
            for a, b in [('/tmp/bm-rig-transition-123', str(remote)), ('/proc/sys/kernel/hostname', str(root/'hostname')),
                         ('/proc/sys/kernel/random/boot_id', str(root/'boot'))]: script = script.replace(a, b)
            file = root/'up.sh'; file.write_text(script)
            def run():
                return subprocess.run(['sh', '-c', 'sh "$1" 9>"$2"', 'test', str(file), str(remote/'lock')],
                                      env={**os.environ, 'PATH': str(bindir)+':'+os.environ['PATH']}, capture_output=True, timeout=5)
            for _ in range(2): self.assertEqual(run().returncode, 0)
            self.assertEqual(log.read_text().splitlines(), ['up', 'up'])
            config.write_text('unexpected external edit\n')
            self.assertNotEqual(run().returncode, 0)
            self.assertEqual(log.read_text().splitlines(), ['up', 'up'])
            config.write_text('pinned test configuration\n'); (root/'hostname').write_text('other-router\n')
            self.assertNotEqual(run().returncode, 0)
            self.assertEqual(log.read_text().splitlines(), ['up', 'up'])
        for remote, boot, checksum, section in [('/etc', BOOT, 'f'*64, 'r5101'),
                ('/tmp/bm-rig-transition-1', 'bad', 'f'*64, 'r5101'),
                ('/tmp/bm-rig-transition-1', BOOT, 'z'*64, 'r5101'),
                ('/tmp/bm-rig-transition-1', BOOT, 'f'*64, 'r5101; reboot')]:
            with self.assertRaises(ValueError): recovery_script(remote, boot, checksum, section)


if __name__ == '__main__': unittest.main()
