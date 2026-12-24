import copy
import contextlib
import io
import json
import pathlib
import runpy
import socket
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import package_idle_upgrade as idle
from candidate_payload import payload_paths, NAMES
from rule_equivalence import prove

rig = pathlib.Path(__file__).parent
restore = runpy.run_path(str(rig / 'package-transition.py'))['restore_script']
dns_resources = runpy.run_path(str(rig / 'package-transition.py'))['dnsmasq_resources']
dns = runpy.run_path(str(rig / 'dns-client.py'))


class PackageTransitionTests(unittest.TestCase):
    def ui_main(self,extra):
        flags=['package-transition.py','--profile','p','--before-build','current','--after-build','current','--out','out',
            '--before-revision','16','--after-revision','16','--wan','0','--lan','0','--maintenance',*extra]
        with patch.object(sys,'argv',flags):return runpy.run_path(str(rig/'package-transition.py'))['main']()

    def test_ui_phase_is_explicitly_dispatched_with_unchanged_idle_entry_point(self):
        with patch.object(idle,'validate_ui_options',return_value={'role':'upgrade'}) as validate,\
                patch.object(idle,'run_ui',return_value=0) as run,patch.object(idle,'run_idle') as ordinary:
            self.assertEqual(self.ui_main(['--idle-upgrade','--ui-phase','reinstall','--ui-password-file','/private/password']),0)
        self.assertEqual(validate.call_args.args[0].ui_phase,'reinstall');self.assertEqual(run.call_args.args[1],{'role':'upgrade'})
        ordinary.assert_not_called()

    def test_ui_artifact_and_http_flags_never_enable_loaded_or_ordinary_idle_operations(self):
        for extra in (['--ui-phase','reinstall'],['--legacy-luci-apk','/private/old.apk'],['--ui-password-file','/private/password'],
                ['--ui-http-port','18082'],['--idle-upgrade','--legacy-luci-sha256','a'*64],
                ['--idle-upgrade','--ui-password-file','/private/password']):
            with self.subTest(extra=extra),contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit) as error:
                self.ui_main(extra)
            self.assertEqual(error.exception.code,2)

    def test_unbound_ui_port_refuses_before_ui_dispatch_or_any_live_observation(self):
        with patch.object(idle,'validate_options',return_value={'role':'upgrade'}) as ordinary_validation,\
                patch.object(idle,'run_ui') as run,contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit) as error:
            self.ui_main(['--idle-upgrade','--ui-phase','reinstall','--ui-password-file','/private/password','--ui-http-port','18082'])
        self.assertEqual(error.exception.code,2);ordinary_validation.assert_called_once();run.assert_not_called()

    def test_dnsmasq_fd_gate_rejects_unread_exhausted_and_unexpected_limits(self):
        main = dict(path='/proc/21421', cmdline='/usr/sbin/dnsmasq\0-C\0/var/etc/dnsmasq.conf.cfg01411c\0-k\0',
                    fdCount=25, limits='Max open files            1024                 524288               files')
        jail = dict(main, path='/proc/21345', cmdline='/sbin/ujail\0--\0'+main['cmdline'], fdCount=7)
        helper = dict(main, path='/proc/21433', fdCount=5)
        checked = dns_resources(json.dumps([jail, main, helper]))
        self.assertEqual(len(checked['processes']), 3)
        self.assertEqual(checked['fdLimits'], [1024, 524288])
        for invalid in [{}, [], [jail], [main, main], [dict(main, path='/proc/0')],
                        [dict(main, cmdline=None)], [dict(main, fdCount=None)],
                        [dict(main, fdCount=64)], [dict(main, fdCount=0)],
                        [dict(main, limits='unread')], [dict(main, limits=main['limits'].replace('1024', '4096'))],
                        [main, dict(helper, limits=main['limits'].replace('524288', '4096'))]]:
            with self.assertRaises(ValueError): dns_resources(json.dumps(invalid))

    def test_recovery_script_is_shell_valid_and_rejects_unverified_targets_and_package_sets(self):
        script = restore('/tmp/bm-rig-transition-1234', 'f'*8+'-'+'f'*4+'-'+'f'*4+'-'+'f'*4+'-'+'f'*12, NAMES)
        syntax = subprocess.run(['sh', '-n'], input=script, text=True, capture_output=True)
        self.assertEqual(syntax.returncode, 0, syntax.stderr)
        self.assertIn('PKG_UPGRADE=1', script)
        self.assertIn('sha256sum -c artifacts.sha256', script)
        for root, boot, names in [('/tmp/other', 'f'*36, NAMES), ('/tmp/bm-rig-transition-1', 'x;reboot', NAMES),
                                  ('/tmp/bm-rig-transition-1', 'f'*36, ['bm-agent'])]:
            with self.assertRaises(ValueError): restore(root, boot, names)

    def test_apk_payload_cannot_name_escaped_linked_duplicate_or_unhashed_files(self):
        good = {'paths': [{'name': 'usr/share/bm', 'files': [{'name': 'agentd.uc', 'hash': 'f'*64, 'acl': {'mode': 420}}]}]}
        self.assertEqual(set(payload_paths(good)), {'usr/share/bm/agentd.uc'})
        for parent in ['/etc', '../etc', 'etc/../etc', 'etc\nx', 'etc\\x']:
            value = copy.deepcopy(good); value['paths'][0]['name'] = parent
            with self.assertRaises(ValueError): payload_paths(value)
        for change in [{'name': '../x'}, {'target': '/private'}, {'hash': 'short'}]:
            value = copy.deepcopy(good); value['paths'][0]['files'][0].update(change)
            with self.assertRaises(ValueError): payload_paths(value)
        good['paths'].append(copy.deepcopy(good['paths'][0]))
        with self.assertRaisesRegex(ValueError, 'duplicate'): payload_paths(good)

    def test_rule_proof_keeps_priorities_foreign_order_routes_and_disjoint_selectors(self):
        local = '0: from all lookup local'
        a = '20000: from 10.10.0.101 lookup 10101'
        b = '20000: from 10.10.0.102 lookup 10102'
        f = '20000: from all to 10.64.0.101 lookup 10101'
        g = '20000: from all to 10.64.0.102 lookup 10102'
        routes = 'local 10.64.0.101 dev ppp1 table local\nlocal 10.64.0.102 dev ppp2 table local'
        before = '\n'.join([local, a, f, b, g])
        allowed = '\n'.join([local, f, b, g, a])
        result = prove(before, allowed, routes, routes, ['10.10.0.101', '10.10.0.102'])
        self.assertFalse(result['exactOrder'])
        for bad in [allowed.replace('20000: from 10.10.0.101', '20001: from 10.10.0.101'),
                    '\n'.join([local, g, b, f, a]), allowed+'\n'+a]:
            with self.assertRaises(ValueError):
                prove(before, bad, routes, routes, ['10.10.0.101', '10.10.0.102'])
        with self.assertRaisesRegex(ValueError, 'routes'):
            prove(before, before, routes, '', ['10.10.0.101', '10.10.0.102'])
        with self.assertRaisesRegex(ValueError, 'outside'):
            prove(before, allowed, routes, routes, ['10.10.0.101'])

    def test_dns_checks_actual_question_owner_type_transaction_and_ip_not_only_last_bytes(self):
        query = dns['question']('bmr-wire0001.lan')
        prefix = struct.pack('!HHHHHH', 7, 0x8180, 1, 1, 0, 0) + query
        rr = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, 4) + socket.inet_aton('10.10.0.101')
        dns['verify'](prefix+rr, 7, query, '10.10.0.101')
        for answer, ident, ip in [(prefix+rr, 8, '10.10.0.101'), (prefix+rr, 7, '10.10.0.102'),
                                  (prefix+b'\xc0\x10'+rr[2:], 7, '10.10.0.101'),
                                  (prefix+rr[:2]+struct.pack('!H', 16)+rr[4:], 7, '10.10.0.101')]:
            with self.assertRaises(ValueError): dns['verify'](answer, ident, query, ip)

    def test_read_only_and_production_profiles_fail_before_mutation(self):
        import json
        import sys
        with tempfile.TemporaryDirectory() as directory:
            profile = pathlib.Path(directory) / 'router.json'
            profile.write_text(json.dumps(dict(schema=1, name='Service router fixture', role='router', host='192.0.2.1',
                                                port=22, rigRoot=directory)))
            command = [sys.executable, str(rig/'package-transition.py'), '--profile', str(profile),
                       '--before-build', 'none', '--after-build', 'none', '--before-revision', '15',
                       '--after-revision', '16', '--wan', '500', '--lan', '1000', '--out', str(pathlib.Path(directory)/'out')]
            for flags in [[], ['--maintenance']]:
                answer = subprocess.run(command+flags, capture_output=True)
                self.assertNotEqual(answer.returncode, 0)
                self.assertFalse((pathlib.Path(directory)/'out').exists())


if __name__ == '__main__': unittest.main()
