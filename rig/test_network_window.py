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

from network_recovery import allocation_policy, kernel_proof, netifd_restarted, network_script, platform_identities, vlan_rows, reference_inventory

RIG = pathlib.Path(__file__).parent
WINDOW = runpy.run_path(str(RIG/'network-window.py'))
BOOT = '11111111-2222-3333-4444-555555555555'


def workload(epoch=0, wan=2, lan=4):
    sessions, assignments = [], []
    links = ['1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 link/loopback',
             '4: eth2: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 link/ether 52:54:00:50:00:03']
    rules, routes = ['0: from all lookup local'], ['192.0.2.0/24 dev eth9 scope link']
    vlans = ['VLAN Dev name\t | VLAN ID', 'Name-Type: VLAN_NAME_TYPE_RAW_PLUS_VID_NO_PAD']
    for i in range(wan):
        vlan, table = 101+i, 10101+i
        section, device, mac = 'r5'+str(vlan), 'eth2.'+str(vlan), f'02:82:45:0a:{vlan//256:02x}:{vlan%256:02x}'
        ip = f'10.64.{1+epoch*3+i//250}.{i%250+1}'
        index = 2000+epoch*2000+i
        sessions.append(dict(section=section, device=device, mac=mac, vlan=vlan, table=table,
                             pool='rig500', status='up', autostart=True, ip=ip))
        links += [f'{10000+i+epoch*4000}: {device}@eth2: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 link/ether {mac}',
                  f'{index}: pppoe-{section}: <POINTOPOINT,UP,LOWER_UP> mtu 1492 link/ppp']
        vlans.append(f'{device} | {vlan} | eth2')
        rules += [f'10000: from {ip} lookup {table}', f'20000: from all to {ip} lookup {table}',
                  f'{90000+index}: from all iif lo lookup {table}']
        routes += [f'default via 10.64.0.1 dev pppoe-{section} table {table} metric {table}',
                   f'10.64.0.1 dev pppoe-{section} scope link src {ip}',
                   f'local {ip} dev pppoe-{section} table local scope host src {ip}']
    for i in range(lan):
        session = sessions[i%wan]; ip = f'10.10.{i//250}.{i%250+1}'
        assignments.append(dict(ip=ip, mac=f'02:42:39:00:{i//256:02x}:{i%256:02x}',
                                wan=session['section'], table=session['table'], wanStatus='bound',
                                wanIp=session['ip'], pref=20000+i))
        rules.append(f'{20000+i}: from {ip} lookup {session["table"]}')
    rules.append('32766: from all lookup main')
    return dict(rules='\n'.join(rules), routes='\n'.join(routes), links='\n'.join(links), vlans='\n'.join(vlans)), dict(sessions=sessions, assignments=assignments)


def processes(epoch=0, ubusd_epoch=0):
    rows = []
    for name, pid, start in [('netifd', 42+epoch, 20+epoch), ('ubusd', 10+ubusd_epoch, 5+ubusd_epoch)]:
        rows.append(dict(name=name, path='/proc/'+str(pid), cmdline='/sbin/'+name,
                         stat=f'{pid} ({name}) '+' '.join(['S']+['0']*18+[str(start)]),
                         limits='Max open files 1024 4096 files', fdCount=25, status='VmRSS:\t2000 kB\n'))
    return rows


class NetworkWindowTests(unittest.TestCase):
    def test_dialing_wans_with_empty_ips_are_not_reported_as_real_address_collisions(self):
        _, rows = workload()
        for row in rows['sessions']: row.update(status='dialing', ip='')
        with self.assertRaisesRegex(ValueError, 'not an enabled connected reference member'):
            reference_inventory(rows)
        _, rows = workload()
        rows['sessions'][1]['ip'] = rows['sessions'][0]['ip']
        with self.assertRaisesRegex(ValueError, 'duplicate WAN identity or address'):
            reference_inventory(rows)

    def test_vlan_kernel_table_is_independent_of_busybox_link_rendering(self):
        before, old = workload(); after, new = workload(1)
        self.assertEqual(vlan_rows(after['vlans']), {'eth2.101': (101, 'eth2'), 'eth2.102': (102, 'eth2')})
        for value in ['', after['vlans'].replace('eth2.101 | 101 | eth2', ''),
                      after['vlans'].replace('101 | eth2', '4095 | eth2'),
                      after['vlans'].replace('101 | eth2', '101 | eth1'),
                      after['vlans']+'\neth2.101 | 101 | eth2',
                      after['vlans'].replace('eth2.102 | 102 | eth2', 'eth2.102 | 102')]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                kernel_proof(before, dict(after, vlans=value), old, new)

    def test_allocation_policy_uses_filtered_manual_scope_and_global_derived_count(self):
        instance = dict(id='rig_clients', sticky=True, remap=True, clientsPerWan=2, lan='lan', carrier='eth2')
        page = dict(bindings=[], filtered=True, capped=False, total=0, filteredCount=0, offset=0, limit=1,
                    counts=dict(manual=0, derived=1000))
        self.assertTrue(allocation_policy({'instances': [instance]}, page, 1000)['remap'])
        self.assertFalse(allocation_policy({'instances': [{**instance, 'remap': False}]}, page, 1000)['remap'])
        for key, value in [('remap', None), ('sticky', False), ('clientsPerWan', 3), ('id', 'other'), ('carrier', 'eth1')]:
            with self.assertRaises(ValueError): allocation_policy({'instances': [{**instance, key: value}]}, page, 1000)
        for change in [dict(counts=dict(manual=1, derived=1000)), dict(counts=dict(manual=0, derived=999)),
                       dict(total=1000), dict(filtered=False), dict(bindings=[{}]), dict(ok=False), dict(total=False), dict(limit=500)]:
            with self.assertRaises(ValueError): allocation_policy({'instances': [instance]}, {**page, **change}, 1000)
        with self.assertRaises(ValueError): allocation_policy({'instances': [instance, instance]}, page, 1000)

    def test_all_wans_recreated_with_independently_validated_rules_routes_and_clients(self):
        before, old = workload(); after, new = workload(1)
        proof = kernel_proof(before, after, old, new)
        self.assertEqual((proof['wanCount'], proof['lanCount'], proof['recreatedPppLinks']), (2, 4, 2))
        self.assertTrue(proof['foreignRuleOrderUnchanged'])
        self.assertTrue(proof['nonPppLinksUnchanged'])
        # Owned selectors can be inserted in a different order, but foreign
        # policies keep their relative order. Each expected entry is unique.
        rows = after['rules'].splitlines()
        reordered = dict(after, rules='\n'.join([rows[0], *reversed(rows[1:-1]), rows[-1]]))
        kernel_proof(before, reordered, old, new)
        with self.assertRaisesRegex(ValueError, 'recreated'):
            kernel_proof(before, before, old, old)
        kernel_proof(before, before, old, old, require_recreated=False)

    def test_real_target_size_has_no_cutoff_and_detects_the_last_client(self):
        before, old = workload(wan=500, lan=1000); after, new = workload(1, wan=500, lan=1000)
        proof = kernel_proof(before, after, old, new)
        self.assertEqual((proof['wanCount'], proof['lanCount'], proof['recreatedPppLinks']), (500, 1000, 500))
        last = new['assignments'][-1]
        wrong = dict(after, rules=after['rules'].replace(f'{last["pref"]}: from {last["ip"]} lookup {last["table"]}', ''))
        with self.assertRaisesRegex(ValueError, 'rule missing'):
            kernel_proof(before, wrong, old, new)

    def test_rejects_stale_duplicate_missing_wrong_and_unrelated_kernel_entries(self):
        before, old = workload(); after, new = workload(1)
        cases = [
            ('rules', after['rules']+'\n10000: from 10.64.1.1 lookup 10101'),
            ('rules', after['rules']+'\n10000: from 10.64.4.1 lookup 10101'),
            ('rules', after['rules'].replace('20000: from all to 10.64.4.1 lookup 10101', '')),
            ('rules', after['rules'].replace('94000: from all iif lo lookup 10101', '92000: from all iif lo lookup 10101')),
            ('rules', after['rules'].replace('20000: from 10.10.0.1 lookup 10101', '20000: from 10.10.0.1 lookup 10102')),
            ('rules', after['rules'].replace('32766: from all lookup main', '32766: from all lookup default')),
            ('routes', after['routes']+'\nlocal 10.64.1.1 dev pppoe-r5101 table local scope host src 10.64.1.1'),
            ('routes', after['routes'].replace('table 10101 metric 10101', 'table 10101 metric 10102')),
            ('routes', after['routes'].replace('192.0.2.0/24 dev eth9', '192.0.2.0/24 dev eth8')),
            ('links', after['links'].replace('94000:', '92000:').replace('4000: pppoe', '2000: pppoe')),
            ('vlans', after['vlans'].replace('101 | eth2', '102 | eth2')),
            ('links', after['links'].replace('eth2.101@eth2', 'eth2.101@eth1')),
            ('links', after['links'].replace('02:82:45:0a:00:65', '02:82:45:0a:00:64')),
            ('links', after['links']+'\n9999: extra: <UP> mtu 1500 link/ether 00:00:00:00:00:01'),
            ('links', after['links']+'\n'+after['links'].splitlines()[-1]),
        ]
        for key, value in cases:
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                kernel_proof(before, {**after, key: value}, old, new)
        growth = copy.deepcopy(new); growth['assignments'][-1]['pref'] = 21000
        with self.assertRaisesRegex(ValueError, 'peak grew'):
            kernel_proof(before, after, old, growth)
        reassigned = copy.deepcopy(new); reassigned['assignments'][0].update(wan='r5102', table=10102, wanIp='10.64.4.2')
        with self.assertRaisesRegex(ValueError, 'identities/WANs/tables changed'):
            kernel_proof(before, after, old, reassigned)

    def test_actual_platform_processes_are_required_and_ubusd_cannot_restart(self):
        self.assertEqual(set(netifd_restarted(processes(), processes(1))), {'netifd', 'ubusd'})
        with self.assertRaisesRegex(ValueError, 'netifd did not'): netifd_restarted(processes(), processes())
        with self.assertRaisesRegex(ValueError, 'ubusd unexpectedly'): netifd_restarted(processes(), processes(1, 1))
        for invalid in [[], processes()[:1], [processes()[0]]*2,
                        [dict(processes()[0], cmdline='/bin/sh /sbin/netifd'), processes()[1]],
                        [dict(processes()[0], fdCount=1024), processes()[1]],
                        [dict(processes()[0], stat=None), processes()[1]]]:
            with self.assertRaises(ValueError): platform_identities(invalid)

    def test_configured_remap_records_moves_but_never_waives_identity_capacity_or_kernel_proof(self):
        before, old = workload(); after, new = workload(1)
        for row in new['assignments'][:2]:
            target = next(r for r in new['sessions'] if r['section'] != row['wan'])
            after['rules'] = after['rules'].replace(f'{row["pref"]}: from {row["ip"]} lookup {row["table"]}',
                                                   f'{row["pref"]}: from {row["ip"]} lookup {target["table"]}')
            row.update(wan=target['section'], table=target['table'], wanIp=target['ip'])
        with self.assertRaisesRegex(ValueError, 'WANs/tables changed'):
            kernel_proof(before, after, old, new)
        proof = kernel_proof(before, after, old, new, allow_remap=True)
        self.assertEqual(len(proof['movedClients']), 2)
        self.assertTrue(proof['clientIdentitiesUnchanged'])
        for kernel in [workload(1)[0], {**after, 'rules': after['rules']+'\n20000: from 10.10.0.1 lookup 10101'}]:
            with self.assertRaises(ValueError): kernel_proof(before, kernel, old, new, allow_remap=True)
        wrong = copy.deepcopy(new); wrong['assignments'][0]['ip'] = '10.10.0.99'
        with self.assertRaisesRegex(ValueError, 'identities changed'):
            kernel_proof(before, after, old, wrong, allow_remap=True)
        wrong = copy.deepcopy(new); target = new['sessions'][1]
        for row in wrong['assignments']:
            row.update(wan=target['section'], table=target['table'], wanIp=target['ip'])
        with self.assertRaisesRegex(ValueError, 'capacity exceeded'):
            kernel_proof(before, after, old, wrong, allow_remap=True)
        for policy in [dict(allow_remap=1), dict(allow_remap=True, clients_per_wan=0), dict(allow_remap=True, clients_per_wan=3)]:
            with self.assertRaisesRegex(ValueError, 'policy'):
                kernel_proof(before, after, old, new, **policy)

    def test_completion_requires_all_cycles_and_no_watchdog_or_recovery_assistance(self):
        report = dict(requestedCycles=3, requestedLoad=dict(wan=500, lan=1000), restored=True, inputsUnchanged=True,
                      cycles=[dict(complete=True, watchdogExited=True, watchdogFired=False, restartExit=0,
                                   kernelProof=dict(wanCount=500, lanCount=1000, recreatedPppLinks=500),
                                   platformProof=netifd_restarted(processes(), processes(1))) for _ in range(3)],
                      children=[dict(label=label, complete=True) for label in
                                ['forwarding-before', 'forwarding-cycle-1', 'forwarding-cycle-2', 'forwarding-cycle-3']])
        self.assertTrue(WINDOW['completed'](report))
        for key, value in [('complete', False), ('watchdogExited', False), ('watchdogFired', True),
                           ('restartExit', 1), ('restartExit', False), ('platformProof', {}), ('kernelProof', {})]:
            changed = copy.deepcopy(report); changed['cycles'][1][key] = value
            self.assertFalse(WINDOW['completed'](changed))
        for key in ['error', 'recoveryError', 'provenanceError']:
            self.assertFalse(WINDOW['completed']({**report, key: 'failure'}))
        for key in ['restored', 'inputsUnchanged']:
            self.assertFalse(WINDOW['completed']({**report, key: False}))
        for load in [{}, dict(wan=0, lan=0), dict(wan=True, lan=1000), dict(wan=500, lan=1001)]:
            self.assertFalse(WINDOW['completed']({**report, 'requestedLoad': load}))
        self.assertFalse(WINDOW['completed']({**report, 'children': report['children'][:3]}))

    def test_scope_and_mode_refused_before_output_and_plan_does_not_contact_vm(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory); profile = root/'profile.json'; wire = root/'wire.json'; wire.write_text('{}')
            cmd = [sys.executable, str(RIG/'network-window.py'), '--profile', str(profile), '--wan', '500', '--lan', '1000',
                   '--out', str(root/'out'), '--wire-clients', str(wire)]
            for role, host, port in [('router', '192.0.2.1', 22), ('upgrade', '127.0.0.1', 2223)]:
                profile.write_text(json.dumps(dict(schema=1, name='fixture', role=role, host=host, port=port, rigRoot=directory)))
                for flags in [[], ['--maintenance']]:
                    self.assertNotEqual(subprocess.run(cmd+flags, capture_output=True).returncode, 0)
                    self.assertFalse((root/'out').exists())
            profile.write_text(json.dumps(dict(schema=1, name='fixture', role='scale', host='127.0.0.1', port=2222, rigRoot=directory)))
            for flags in [[], ['--maintenance', '--wan', '501'], ['--maintenance', '--lan', '1001'], ['--maintenance', '--cycles', '4']]:
                self.assertNotEqual(subprocess.run(cmd+flags, capture_output=True).returncode, 0)
                self.assertFalse((root/'out').exists())
            result = subprocess.run(cmd+['--maintenance', '--plan'], capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(json.loads((root/'out/result.json').read_text())['planReady'])
            self.assertFalse((root/'work').exists())

    def test_shell_preserves_failure_starts_only_missing_daemons_and_fences_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory); remote = root/'remote'; remote.mkdir(); bindir = root/'bin'; bindir.mkdir()
            init = root/'init'; init.mkdir(); running = root/'running'; running.mkdir(); log = root/'actions'
            config = root/'config'; config.write_text('unchanged\n')
            sums = (hashlib.sha256(config.read_bytes()).hexdigest()+'  '+str(config)+'\n').encode()
            (remote/'config.sha256').write_bytes(sums); (root/'boot').write_text(BOOT+'\n'); (root/'hostname').write_text('bm-scale-s500\n')
            (bindir/'uci').write_text('#!/bin/sh\ncase "$*" in "-q get bm_agent.main.native") echo "${NATIVE:-0}";; changes) printf %s "${PENDING:-}";; *) exit 9;; esac\n')
            (bindir/'uci').chmod(0o755)
            (init/'network').write_text('#!/bin/sh\n[ "$1" = restart ] || exit 7\necho network-restart >> '+shlex.quote(str(log))+'\nexit "${NETWORK_CODE:-0}"\n')
            (init/'network').chmod(0o755)
            for name in ['bm-agent', 'bm-pppoe', 'bm-wanbind']:
                file = init/name
                file.write_text('#!/bin/sh\ncase "$1" in running) test -f '+shlex.quote(str(running/name))+'; exit $?;; start) echo "'+name+' start" >> '+shlex.quote(str(log))+';; *) exit 7;; esac\n')
                file.chmod(0o755)
            (running/'bm-agent').touch()
            script = network_script('/tmp/bm-rig-transition-123', BOOT, hashlib.sha256(sums).hexdigest())
            for old, new in [('/tmp/bm-rig-transition-123', str(remote)), ('/proc/sys/kernel/hostname', str(root/'hostname')),
                             ('/proc/sys/kernel/random/boot_id', str(root/'boot')), ('/etc/init.d', str(init))]: script = script.replace(old, new)
            file = root/'run.sh'; file.write_text(script)
            def run(mode, **extra):
                return subprocess.run(['sh', '-c', 'sh "$1" "$2" 9>"$3"', 'fixture', str(file), mode, str(remote/'lock')],
                                      env={**os.environ, 'PATH': str(bindir)+':'+os.environ['PATH'], **extra}, capture_output=True, timeout=5)
            self.assertEqual(run('verify').returncode, 0); self.assertFalse(log.exists())
            self.assertNotEqual(run('restart', NETWORK_CODE='3').returncode, 0)
            self.assertEqual(log.read_text().splitlines(), ['network-restart'])
            self.assertNotEqual(run('recover', NETWORK_CODE='3').returncode, 0)
            self.assertEqual(log.read_text().splitlines()[1:], ['network-restart', 'bm-pppoe start', 'bm-wanbind start'])
            prior = log.read_bytes()
            for extra in [dict(NATIVE='1'), dict(PENDING='pending configuration')]:
                self.assertNotEqual(run('restart', **extra).returncode, 0); self.assertEqual(log.read_bytes(), prior)
            for path, change in [(config, 'changed\n'), (root/'hostname', 'other-router\n'), (root/'boot', 'different\n')]:
                original = path.read_bytes(); path.write_text(change)
                self.assertNotEqual(run('recover').returncode, 0); self.assertEqual(log.read_bytes(), prior)
                path.write_bytes(original)


if __name__ == '__main__': unittest.main()
