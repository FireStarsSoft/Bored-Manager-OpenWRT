import copy
import ipaddress
import json
import os
import pathlib
import runpy
import shlex
import socket
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from support_boundary import APPLIED_LIMITS, APPLIED_READS, CLIENT, fixture, support_counts, recovery_script, accepted_warning, added_kernel, boundary_kernel, applied_command, applied_proved, applied_summary, cleanup_pool_args, observe_applied, reconnect_scope, unchanged_reference
from transport_clients import client_identity
from lab_session import ConsoleCaptureLimit, LabSession


def reply(wan, lan):
    return dict(ok=True, support=dict(profile='router-500-wan-1000-lan-ip', scope='router', policy='warning', read=True,
        state='exceeded' if wan > 500 or lan > 1000 else 'within', **{key: dict(limit=limit,
        configured=count, active=count, knownConfigured=count, knownActive=count, configuredRead=True, activeRead=True)
        for key,count,limit in [('wan',wan,500),('lan',lan,1000)]}))


BOOT = '11111111-2222-3333-4444-555555555555'
DIAGNOSTICS = runpy.run_path(str(pathlib.Path(__file__).with_name('diagnose-vm.py')))


def applied_blocks():
    rows = {
        'clock-start': '1791010000\n100.00 150.00\n'+BOOT+'\n',
        'clock-end': '1791010001\n101.00 151.00\n'+BOOT+'\n',
        'input': 'table inet fw4 {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n'
            '\t\tiifname "br-lan" jump input_lan comment "!fw4: LAN"\n'
            '\t\tiifname "eth1" jump input_wan comment "!fw4: WAN"\n\t}\n}\n',
        'lan': json.dumps(dict(up=True, pending=False, device='br-lan', l3_device='br-lan')),
        'wan': json.dumps(dict(up=True, pending=False, device='eth1', l3_device='eth1')),
        'management': '3: eth1: <UP>\n    inet 10.0.2.15/24 scope global eth1\n10.0.2.0/24 dev eth1\n',
    }
    return {key:dict(exit=0, raw=value) for key,value in rows.items()}


def reconnect_fixture(epoch=1):
    # Reuse the independently exercised reference kernel fixture, including
    # foreign policy, VLAN attributes and all 500/1000 owned rules/routes.
    from test_network_window import workload
    before, old = workload(wan=500,lan=1000)
    after, current = workload(epoch,wan=500,lan=1000)
    session = dict(section='rxb1',pool='rig_boundary',device='eth2',vlan=1,
        mac='52:54:00:50:00:03',table=15001,ip='10.64.8.1',status='up',autostart=True)
    current['sessions'].append(session)
    after['links'] += '\n9000: pppoe-rxb1: <POINTOPOINT,UP,LOWER_UP> mtu 1492 link/ppp'
    after['rules'] += '\n10000: from 10.64.8.1 lookup 15001\n20000: from all to 10.64.8.1 lookup 15001\n'+\
        '99000: from all iif lo lookup 15001\n19999: from 10.10.7.250 lookup 15001'
    after['routes'] += '\ndefault via 10.64.0.1 dev pppoe-rxb1 table 15001 metric 15001\n'+\
        '10.64.0.1 dev pppoe-rxb1 scope link src 10.64.8.1\nlocal 10.64.8.1 dev pppoe-rxb1 table local scope host src 10.64.8.1'
    return before, old, after, current


class AppliedVM:
    def __init__(self, out, blocks=None):
        self.out, self.report = pathlib.Path(out), dict(checks=[], error='primary failure')
        self.blocks = applied_blocks() if blocks is None else blocks
        self.calls, self.failures = [], {}

    def save(self): pass

    def check(self, name, passed):
        self.report['checks'].append(dict(name=name, passed=passed))
        if not passed: raise RuntimeError(name)

    def console(self, command, label, seconds, max_bytes=None):
        name = next(name for name in APPLIED_READS if label.endswith('-'+name))
        self.calls.append(dict(name=name, command=command, seconds=seconds, max_bytes=max_bytes))
        row = self.blocks[name]
        marker = APPLIED_READS[name]
        (self.out/(label+'.console')).write_text('root@bm-scale-s500:~#\nBM_READ_BEGIN:'+marker+'\n'+
            row['raw']+'\nBM_READ_END:'+marker+':'+str(row['exit'])+'\n')
        if name in self.failures: raise self.failures[name]


class SupportBoundaryTests(unittest.TestCase):
    def test_reconnect_scope_is_explicit_direct_inherit_maintenance_only(self):
        direct,_=fixture('direct');vlan,_=fixture('vlan')
        reconnect_scope(True,direct,True)
        reconnect_scope(False,vlan,True)
        for allow,spec,maintenance in [(True,vlan,True),(True,direct,False),
                (True,{**direct,'mac_mode':'auto'},True),(1,direct,True)]:
            with self.subTest(spec=spec),self.assertRaises(ValueError):reconnect_scope(allow,spec,maintenance)

    def test_current_ppp_addresses_and_indices_are_independently_proved_without_remapping(self):
        before,old,after,current=reconnect_fixture()
        original=copy.deepcopy((before,old,after,current))
        proof=boundary_kernel(before,after,old,current['sessions'],current['assignments'],allow_reconnect=True)
        self.assertEqual((proof['reference']['wanCount'],proof['reference']['lanCount'],
            proof['reference']['recreatedPppLinks']),(500,1000,500))
        self.assertFalse(proof['reference']['remapAllowed'])
        self.assertEqual(proof['reference']['movedClients'],[])
        self.assertTrue(proof['reference']['foreignRuleOrderUnchanged'])
        self.assertTrue(proof['reference']['unrelatedRoutesUnchanged'])
        self.assertTrue(proof['reference']['nonPppLinksUnchanged'])
        self.assertEqual((proof['added']['addedRules'],proof['added']['addedRoutes']),(4,3))
        self.assertNotIn('originalRulesPreserved',proof)
        self.assertEqual((before,old,after,current),original)
        # The default still refuses reconnects. An unchanged session set still
        # uses the original exact-addition kernel oracle and reply shape.
        with self.assertRaises(ValueError):boundary_kernel(before,after,old,current['sessions'],current['assignments'])
        before,old,after,current=reconnect_fixture(0)
        self.assertTrue(boundary_kernel(before,after,old,current['sessions'],current['assignments'])['originalRulesPreserved'])

    def test_reconnect_refuses_address_corruption_or_any_logical_identity_change(self):
        _,old,_,current=reconnect_fixture()
        changes=[('sessions',499,'ip',''),('sessions',499,'ip','2001:db8::1'),
            ('sessions',499,'ip',current['sessions'][0]['ip']),('sessions',500,'ip',current['sessions'][0]['ip']),
            ('sessions',499,'device','eth2.599'),('sessions',499,'mac','00:00:00:00:00:01'),
            ('sessions',499,'table',10599),('sessions',499,'pool','foreign'),
            ('sessions',499,'vlan',599),('sessions',499,'status','dialing'),
            ('assignments',999,'wanIp','10.64.99.1'),('assignments',999,'wan','r5101'),
            ('assignments',999,'table',10101),('assignments',999,'pref',29999),
            ('assignments',999,'mac','02:42:39:ff:ff:ff'),('assignments',999,'wanStatus','warning')]
        for field,index,key,value in changes:
            altered=copy.deepcopy(current);altered[field][index][key]=value
            with self.subTest(field=field,key=key),self.assertRaises(ValueError):
                unchanged_reference(old,altered['sessions'],altered['assignments'],allow_reconnect=True)
        for field in ['sessions','assignments']:
            altered=copy.deepcopy(current);altered[field].append(altered[field][0])
            with self.subTest(field=field),self.assertRaises(ValueError):
                unchanged_reference(old,altered['sessions'],altered['assignments'],allow_reconnect=True)
        altered=copy.deepcopy(current)
        altered['assignments'][0]['pref'],altered['assignments'][1]['pref']=altered['assignments'][1]['pref'],altered['assignments'][0]['pref']
        # Inventory eligibility alone permits exact priority reuse; acceptance
        # additionally requires the current kernel and precedence proof.
        unchanged_reference(old,altered['sessions'],altered['assignments'],allow_reconnect=True)

    def test_projection_refuses_missing_duplicate_stale_and_foreign_kernel_state(self):
        before,old,after,current=reconnect_fixture()
        changes=[('rules',after['rules'].replace('19999: from 10.10.7.250 lookup 15001','')),
            ('rules',after['rules']+'\n19999: from 10.10.7.250 lookup 15001'),
            ('rules',after['rules']+'\n10000: from 10.64.1.1 lookup 10101'),
            ('rules',after['rules'].replace('10000: from 10.64.4.1 lookup 10101','')),
            ('rules',after['rules'].replace('32766: from all lookup main','32766: from all lookup default')),
            ('rules','\n'.join(reversed(after['rules'].splitlines()))),
            ('routes',after['routes'].replace('local 10.64.8.1 dev pppoe-rxb1 table local scope host src 10.64.8.1','')),
            ('routes',after['routes']+'\nlocal 10.64.8.1 dev pppoe-rxb1 table local scope host src 10.64.8.1'),
            ('routes',after['routes'].replace('dev eth9','dev eth8')),
            ('links',after['links']+'\n9001: pppoe-rxb1: <UP> mtu 1492 link/ppp'),
            ('links',after['links'].replace('9000: pppoe-rxb1','9001: pppoe-rxb1')),
            ('links',after['links'].replace('4000: pppoe-r5101','6000: pppoe-r5101')),
            ('links',after['links'].replace('mtu 1500','mtu 1492')),
            ('links',after['links'].replace('eth2.101@eth2','eth2.101@eth1')),
            ('links',after['links']+'\n9998: foreign: <UP> mtu 1500 link/ether 00:00:00:00:00:01'),
            ('vlans',after['vlans'].replace('101 | eth2','101 | eth1'))]
        for key,value in changes:
            with self.subTest(key=key),self.assertRaises(ValueError):
                boundary_kernel(before,{**after,key:value},old,current['sessions'],current['assignments'],allow_reconnect=True)

    def test_reconnect_cleanup_still_requires_exact_unreferenced_fixture(self):
        _,old,_,current=reconnect_fixture()
        pool=dict(id='rig_boundary',mode='multi',prefix='rxb',carrier='eth2',carrier_mode='direct',mac_mode='inherit',
            username='rig',hasPassword=True,zone='bmwanpool',table_base=15000,members=1,memberList=[dict(vlan=1,username='')])
        manual=dict(total=0,bindings=[],capped=False)
        self.assertEqual(cleanup_pool_args(old,current['sessions'],current['assignments'],pool,manual,
            allow_reconnect=True),dict(id='rig_boundary',guard='off',force=True))
        for changed in [{**pool,'id':'rig500'},{**pool,'mac_mode':'auto'},{**pool,'members':2}]:
            with self.assertRaises(ValueError):cleanup_pool_args(old,current['sessions'],current['assignments'],changed,manual,allow_reconnect=True)
        with self.assertRaises(ValueError):cleanup_pool_args(old,current['sessions'],current['assignments'],pool,
            dict(total=1,bindings=[{}],capped=False),allow_reconnect=True)

    def test_warning_does_not_admit_a_technical_failure(self):
        warning=dict(level='warning',label='support',detail='beyond the supported count')
        accepted_warning(dict(ok=True,findings=[warning]))
        for bad in [dict(ok=False,findings=[warning]),dict(ok=True,findings=[]),
                    dict(ok=True,findings=[warning,dict(level='error',label='collision')])]:
            with self.assertRaises(ValueError):accepted_warning(bad)

    def test_force_removal_only_applies_to_exact_unused_fixture(self):
        session=dict(section='r5101',pool='rig500',device='eth2.101',table=10101,ip='10.64.1.1',status='up')
        assignment=dict(ip='10.10.1.2',mac='02:42:39:00:00:01',wan='r5101',wanIp='10.64.1.1',wanStatus='bound',table=10101,pref=20000)
        before=dict(sessions=[session],assignments=[assignment])
        pool=dict(id='rig_boundary',mode='multi',prefix='rxb',carrier='eth2',carrier_mode='direct',mac_mode='inherit',
                  username='rig',hasPassword=True,zone='bmwanpool',table_base=15000,members=1,
                  memberList=[dict(vlan=1,username='')])
        manual=dict(total=0,bindings=[],capped=False)
        self.assertEqual(cleanup_pool_args(before,[session],[assignment],pool,manual),dict(id='rig_boundary',guard='off',force=True))
        spec,binding=fixture('vlan')
        vlan_pool={**pool,'carrier_mode':'vlan','memberList':[dict(vlan=601,username='')]}
        self.assertEqual(cleanup_pool_args(before,[session],[assignment],vlan_pool,manual,spec,binding)['id'],'rig_boundary')
        with self.assertRaises(ValueError):cleanup_pool_args(before,[session],[assignment],pool,manual,spec,binding)
        with self.assertRaises(ValueError):cleanup_pool_args(before,[session],[assignment],vlan_pool,manual)
        for changed in [{**pool,'id':'rig500'},{**pool,'members':2},{**pool,'memberList':[dict(vlan=2,username='')]},
                        {**pool,'memberList':[dict(vlan=1,username='another')]},{**pool,'memberList':[1]},
                        {**pool,'carrier':'eth1'},{**pool,'mode':'single'},{**pool,'zone':'another'}]:
            with self.assertRaises(ValueError):cleanup_pool_args(before,[session],[assignment],changed,manual)
        with self.assertRaises(ValueError):cleanup_pool_args(before,[session],[assignment],pool,{**manual,'bindings':[{}]})
        with self.assertRaises(ValueError):cleanup_pool_args(before,[session],[{**assignment,'wan':'rxb1'}],pool,manual)

    def test_boundary_kernel_preserves_every_foreign_rule_and_only_adds_expected_selectors(self):
        before=dict(rules='0: from all lookup local\n32766: from all lookup main\n32767: from all lookup default\n',
                    routes='192.0.2.0/24 dev eth8 scope link\n')
        session=dict(section='rxb1',pool='rig_boundary',table=15001,status='up',ip='10.64.2.1')
        after=dict(links='900: pppoe-rxb1: <UP>\n',rules=before['rules']+
            '10000: from 10.64.2.1 lookup 15001\n20000: from all to 10.64.2.1 lookup 15001\n'+
            '90900: from all iif lo lookup 15001\n19999: from 10.10.7.250 lookup 15001\n',
            routes=before['routes']+'default via 10.64.0.1 dev pppoe-rxb1 table 15001 metric 15001\n'+
            '10.64.0.1 dev pppoe-rxb1 scope link src 10.64.2.1\nlocal 10.64.2.1 dev pppoe-rxb1 table local scope host src 10.64.2.1\n')
        self.assertEqual(added_kernel(before,after,session)['addedRules'],4)
        spec,binding=fixture('vlan')
        vlan_after={key:value.replace('rxb1','rxb601').replace('15001','15601') for key,value in after.items()}
        vlan_session={**session,'section':'rxb601','table':15601}
        self.assertEqual(added_kernel(before,vlan_after,vlan_session,binding)['addedRules'],4)
        with self.assertRaises(ValueError):added_kernel(before,after,vlan_session,binding)
        with self.assertRaises(ValueError):added_kernel(before,vlan_after,vlan_session)
        for field,bad in [('rules',after['rules']+'32766: from all lookup main\n'),
                          ('rules',after['rules'].replace('from 10.10.7.250','from 10.10.7.251')),
                          ('rules',after['rules'].replace('0: from all lookup local\n','')),
                          ('routes',after['routes'].replace('dev eth8','dev eth7')),
                          ('links','901: pppoe-rxb1: <UP>\n')]:
            with self.subTest(field=field),self.assertRaises(ValueError):added_kernel(before,{**after,field:bad},session)

    def test_original_client_cannot_move_or_be_duplicated_when_extra_wan_appears(self):
        session=dict(section='r5101',pool='rig500',device='eth2.101',table=10101,ip='10.64.1.1',status='up')
        assignment=dict(ip='10.10.1.2',mac='02:42:39:00:00:01',wan='r5101',wanIp='10.64.1.1',wanStatus='bound',table=10101,pref=20000)
        before=dict(sessions=[session],assignments=[assignment])
        unchanged_reference(before,[session,dict(section='rxb1')],[assignment])
        for sessions,assignments in [([session,session],[assignment]),([session],[{**assignment,'wan':'rxb1'}]),
                                    ([session],[assignment,assignment]),([{**session,'ip':'10.64.1.2'}],[assignment])]:
            with self.assertRaises(ValueError):unchanged_reference(before,sessions,assignments)

    def test_full_verdict_requires_both_flow_sweeps_static_client_and_exact_rollback(self):
        completed=runpy.run_path(str(pathlib.Path(__file__).with_name('support-boundary-window.py')))['completed']
        report=dict(boundaryProved=True,restored=True,staticClientRestored=True,watchdogExited=True,watchdogFired=False,
                    inputsUnchanged=True,emergencyUsed=False,staticForwarding=dict(complete=True),children=[dict(complete=True)]*2,
                    appliedFirewallProved=True,appliedFirewall=dict(schema=1,observations={phase:dict(complete=True,summary=dict(healthy=True))
                        for phase in ['before','settled','restored']}))
        self.assertTrue(completed(report))
        for key,value in [('restored',False),('staticClientRestored',False),('emergencyUsed',True),('inputsUnchanged',False),
                          ('staticForwarding',{}),('watchdogFired',None),('children',[dict(complete=True)]),('error','timeout'),
                          ('appliedFirewallProved',False),('appliedFirewall',{}),
                          ('appliedFirewall',dict(schema=1,observations={'before':dict(complete=True,summary=dict(healthy=True))}))]:
            self.assertFalse(completed({**report,key:value}))
    def test_real_counts_not_limits_or_unknown_zero_determine_boundary_verdict(self):
        for wan,lan in [(500,1000),(501,1000),(500,1001),(501,1001)]:
            raw=reply(wan,lan); support_counts(raw,wan,lan)
            for field in ['configured','active','knownConfigured','knownActive']:
                for wrong in [None,False,0,wan-1]:
                    bad=copy.deepcopy(raw);bad['support']['wan'][field]=wrong
                    with self.assertRaises(ValueError):support_counts(bad,wan,lan)
            bad=copy.deepcopy(raw);bad['support']['policy']='deny'
            with self.assertRaises(ValueError):support_counts(bad,wan,lan)
            bad=copy.deepcopy(raw);bad['support']['lan']['activeRead']=False
            with self.assertRaises(ValueError):support_counts(bad,wan,lan)

    def test_excess_client_requires_exact_explicit_boundary_identity(self):
        lan=ipaddress.ip_interface('10.10.0.1/21')
        with self.assertRaises(ValueError):client_identity(CLIENT,lan)
        row=client_identity(CLIENT,lan,boundary=True)
        self.assertEqual(row['index'],1001);self.assertEqual(row['namespace'],'bmr-s5c1001')
        for wrong in [{**CLIENT,'ip':'192.0.2.1'},{**CLIENT,'mac':'02:42:39:00:03:e8'}]:
            with self.assertRaises(ValueError):client_identity(wrong,lan,boundary=True)

    def test_emergency_recovery_is_pinned_and_shell_syntax_is_valid(self):
        body=recovery_script('/tmp/bm-rig-transition-123','11111111-2222-3333-4444-555555555555','a'*64)
        result=subprocess.run(['sh','-n'],input=body,text=True,capture_output=True)
        self.assertEqual(result.returncode,0,result.stderr)
        for remote,boot in [('/etc','11111111-2222-3333-4444-555555555555'),('/tmp/bm-rig-transition-1','bad')]:
            with self.assertRaises(ValueError):recovery_script(remote,boot,'a'*64)


class AppliedFirewallTests(unittest.TestCase):
    def summary(self, blocks):
        return applied_summary(blocks, BOOT, DIAGNOSTICS['input_branches'])

    def observe(self, vm, phase='before', require_healthy=True):
        return observe_applied(vm, phase, BOOT, DIAGNOSTICS['console_command'], DIAGNOSTICS['console_results'],
            DIAGNOSTICS['input_branches'], require_healthy)

    def test_healthy_applied_branches_and_same_boot_sequential_brackets(self):
        result = self.summary(applied_blocks())
        self.assertTrue(result['read']); self.assertTrue(result['healthy'])
        self.assertEqual(result['input']['counts'], dict(lan=1,wan=1))
        self.assertTrue(result['sameBoot']); self.assertTrue(result['uptimeOrdered'])
        self.assertEqual(result['clocks']['clock-start']['procUptimeSeconds'],100)
        # Wall-clock adjustments are retained; they are not an outage clock.
        blocks = applied_blocks(); blocks['clock-end']['raw'] = blocks['clock-end']['raw'].replace('1791010001','1791000000')
        self.assertTrue(self.summary(blocks)['healthy'])

    def test_missing_applied_branches_are_not_repaired_by_healthy_rendering(self):
        blocks = applied_blocks(); healthy_render = blocks['input']['raw']
        blocks['input']['raw'] = 'chain input {\n\tjump handle_reject\n}\n'
        blocks['fw4-print'] = dict(exit=0,raw=healthy_render)
        result = self.summary(blocks)
        self.assertTrue(result['read']); self.assertFalse(result['healthy'])
        self.assertEqual(result['input']['counts'],dict(lan=0,wan=0))
        for line in ['iifname "br-lan" jump input_lan','iifname "eth1" jump input_wan']:
            wrong = applied_blocks(); wrong['input']['raw'] = 'chain input {\n\t'+line+'\n}\n'
            self.assertFalse(self.summary(wrong)['healthy'])

    def test_unread_and_failed_commands_cannot_use_their_plausible_stdout(self):
        for name in APPLIED_READS:
            blocks = applied_blocks(); blocks[name]['exit'] = 1
            with self.subTest(name=name):
                result = self.summary(blocks)
                self.assertFalse(result['read']); self.assertFalse(result['healthy'])
                if name == 'input': self.assertIsNone(result['input']['counts'])
        for raw in ['', 'null', '{}', '{"up":true,"up":false}', '{"up":"true"}', '[1]', '{',
                    '{"up":true,"pending":1}', '{"up":true,"available":{}}']:
            blocks = applied_blocks(); blocks['wan']['raw'] = raw
            with self.subTest(raw=raw):
                result = self.summary(blocks)
                self.assertFalse(result['read']); self.assertFalse(result['network']['wan']['read'])
        blocks = applied_blocks(); blocks['input']['raw'] = 'chain input_wan {\n\taccept\n}\n'
        self.assertFalse(self.summary(blocks)['read']); self.assertIsNone(self.summary(blocks)['input']['counts'])

    def test_down_or_wrong_device_status_cannot_pass_settled_acceptance(self):
        for changes in [dict(up=False),dict(device='eth2'),dict(l3_device='pppoe-wan'),dict(l3_device=None)]:
            blocks = applied_blocks(); blocks['wan']['raw'] = json.dumps({**json.loads(blocks['wan']['raw']),**changes})
            result = self.summary(blocks)
            self.assertTrue(result['read']); self.assertFalse(result['healthy'])

    def test_changed_boot_invalid_or_reversed_uptime_refuses_identity(self):
        for raw in ['1791010001\n101 151\n22222222-2222-3333-4444-555555555555\n',
                    '1791010001\n99 151\n'+BOOT+'\n', '1791010001\nnan 151\n'+BOOT+'\n',
                    '1791010001\ninf 151\n'+BOOT+'\n', 'bad\n101 151\n'+BOOT+'\n']:
            blocks = applied_blocks(); blocks['clock-end']['raw'] = raw
            self.assertFalse(self.summary(blocks)['read']); self.assertFalse(self.summary(blocks)['healthy'])

    def test_capture_retains_exact_raw_provenance_exit_and_command_brackets(self):
        import hashlib
        with tempfile.TemporaryDirectory() as directory:
            vm = AppliedVM(directory); result = self.observe(vm)
            self.assertTrue(result['complete']); self.assertTrue(result['summary']['healthy'])
            self.assertEqual([row['name'] for row in vm.calls],list(APPLIED_READS))
            self.assertTrue(all(row['seconds']==15 for row in vm.calls))
            self.assertTrue(all(row['max_bytes']==APPLIED_LIMITS['consoleBytes'] for row in vm.calls))
            self.assertNotIn('fw4 print','\n'.join(row['command'] for row in vm.calls))
            for entry in result['commands'].values():
                raw = (vm.out/entry['file']).read_bytes()
                self.assertEqual(entry['sha256'],hashlib.sha256(raw).hexdigest())
                self.assertEqual(entry['bytes'],len(raw)); self.assertEqual(entry['exit'],0)
                self.assertLessEqual(entry['hostMonotonicStart'],entry['hostMonotonicEnd'])
                self.assertIn('T',entry['startedAt']); self.assertIn('T',entry['finishedAt'])
            self.assertLessEqual(result['hostMonotonicStart'],result['hostMonotonicEnd'])
            with self.assertRaises(ValueError): self.observe(vm)

    def test_caps_preserve_incomplete_metadata_and_never_accept_zero_from_unread(self):
        for size in [APPLIED_LIMITS['payloadBytes']+1, APPLIED_LIMITS['consoleBytes']+1]:
            with tempfile.TemporaryDirectory() as directory:
                blocks = applied_blocks(); blocks['input']['raw'] = 'x'*size
                vm = AppliedVM(directory,blocks)
                with self.assertRaises(RuntimeError): self.observe(vm)
                result = vm.report['appliedFirewall']['observations']['before']
                self.assertFalse(result['complete']); self.assertIsNone(result['summary']['input']['counts'])
                if size>APPLIED_LIMITS['consoleBytes']:
                    self.assertIsNone(result['commands']['input']['sha256'])
                    self.assertIn('bounded regular file',result['commands']['input']['captureError'])

    def test_failed_console_and_interrupt_keep_partial_artifacts_and_failure(self):
        for error in [RuntimeError('console transport failed'), ConsoleCaptureLimit(b'prefix'), KeyboardInterrupt()]:
            with tempfile.TemporaryDirectory() as directory:
                vm = AppliedVM(directory); vm.failures['input'] = error
                with self.assertRaises(KeyboardInterrupt if isinstance(error,KeyboardInterrupt) else RuntimeError): self.observe(vm)
                sample = vm.report['appliedFirewall']['observations']['before']
                self.assertFalse(sample['complete']); self.assertFalse(sample['summary']['healthy'])
                self.assertEqual(sample['commands']['input']['exit'],0)
                self.assertIsNotNone(sample['commands']['input']['sha256'])
                self.assertEqual(vm.report['error'],'primary failure')
                if isinstance(error,ConsoleCaptureLimit): self.assertTrue(sample['commands']['input']['truncated'])
                if isinstance(error,KeyboardInterrupt): self.assertEqual(len(vm.calls),2)

    def test_failure_snapshot_precedes_render_and_preserves_primary_exception(self):
        failure = runpy.run_path(str(pathlib.Path(__file__).with_name('support-boundary-window.py')))['failure_diagnostics']
        for error in [None, RuntimeError('read failed'), KeyboardInterrupt()]:
            with tempfile.TemporaryDirectory() as directory:
                vm = AppliedVM(directory); events = []
                def applied(*args, **kwargs):
                    events.append(('applied',args[1],kwargs['require_healthy']))
                    if error is not None: raise error
                def render(*args, **kwargs):
                    events.append(('render',kwargs['firmware_inputs'])); raise ValueError('render failed')
                with patch.dict(failure.__globals__,dict(applied_observation=applied,CONSOLE=render)):
                    failure(vm,BOOT)
                self.assertEqual(events,[('applied','failure',False),('render',True)])
                self.assertEqual(vm.report['error'],'primary failure')
                self.assertIn('render failed',vm.report['failureConsoleError'])
                self.assertEqual('failureAppliedError' in vm.report,error is not None)

    def test_all_acceptance_phases_must_be_healthy_and_scripts_parse_as_shell(self):
        report = dict(appliedFirewall=dict(schema=1,observations={}))
        for phase in ['before','settled','restored']:
            report['appliedFirewall']['observations'][phase]=dict(complete=True,summary=dict(healthy=True))
            self.assertEqual(applied_proved(report),phase=='restored')
        report['appliedFirewall']['observations']['settled']['summary']['healthy']=False
        self.assertFalse(applied_proved(report))
        for name in APPLIED_READS:
            result=subprocess.run(['sh','-n'],input=applied_command(name,DIAGNOSTICS['console_command']),text=True,capture_output=True,timeout=5)
            self.assertEqual(result.returncode,0,result.stderr)
        with self.assertRaises(ValueError): applied_command('fw4-print',DIAGNOSTICS['console_command'])
        with self.assertRaises(ValueError): applied_command('input',lambda names:'changed command')

    def test_real_shell_records_inner_failure_even_with_successful_transport(self):
        # Fake binaries produce only bounded fixture output, never contact the
        # kernel, ubus, firewall or a VM. Exercise the actual generated argv.
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            raw = applied_blocks()['input']['raw']
            (root/'nft').write_text('#!/bin/sh\nprintf %s '+shlex.quote(raw)+'\nexit 7\n')
            (root/'ip').write_text('#!/bin/sh\ncase "$2" in addr) exit 23;; *) echo route-ran;; esac\n')
            (root/'ubus').write_text('#!/bin/sh\necho \'{"up":true,"device":"eth1","l3_device":"eth1"}\'\nexit 4\n')
            for file in root.iterdir(): file.chmod(0o700)
            env = {**os.environ, 'PATH':str(root)+':'+os.environ['PATH']}
            for name, expected in [('input',7),('management',23),('wan',4)]:
                result = subprocess.run(['sh','-c',applied_command(name,DIAGNOSTICS['console_command'])],env=env,capture_output=True,text=True,timeout=5)
                self.assertEqual(result.returncode,0)
                marker = APPLIED_READS[name]
                block = DIAGNOSTICS['console_results'](result.stdout,[marker])[marker]
                self.assertEqual(block['exit'],expected)
                blocks = applied_blocks(); blocks[name] = block
                self.assertFalse(self.summary(blocks)['healthy'])
                if name=='management': self.assertNotIn('route-ran',block['raw'])

    def test_real_socket_receive_limits_chunk_before_accumulation(self):
        writer,reader=socket.socketpair()
        with writer,reader:
            writer.sendall(b'x'*4096)
            with self.assertRaises(ConsoleCaptureLimit) as caught:
                LabSession.receive(reader,1,max_bytes=64)
            self.assertEqual(caught.exception.body,b'x'*64)
        for bad in [-1,True,32*1024*1024+1]:
            with self.assertRaises(ValueError):LabSession.receive(None,1,max_bytes=bad)

    def test_console_cumulative_cap_retains_partial_raw_and_default_is_unchanged(self):
        class Serial:
            def __init__(self):
                self.data=b'';self.requests=[];self.closed=False
            def __enter__(self):return self
            def __exit__(self,*args):self.closed=True
            def settimeout(self,*args):pass
            def connect(self,*args):pass
            def sendall(self,body):
                self.data = b'root@bm-scale-s500:~# ' if body==b'\r' else b'a'*512+b'\nBM_123_sample:0\n'
            def recv(self,size):
                self.requests.append(size);body,self.data=self.data[:size],self.data[size:];return body
        for limit in [64,None]:
            with tempfile.TemporaryDirectory() as directory:
                vm=object.__new__(LabSession);vm.out=pathlib.Path(directory);vm.serial=vm.out/'serial'
                vm.hostname='bm-scale-s500';vm.stamp='123';vm.report=dict(checks=[])
                vm.save=lambda:None;vm.ownership=lambda:None
                stream=Serial()
                ready=lambda reads,*args: (reads,[],[]) if stream.data else ([],[],[])
                with patch('lab_session.socket.socket',return_value=stream),patch('lab_session.select.select',side_effect=ready):
                    if limit is None:vm.console('echo fixture','sample',seconds=1)
                    else:
                        with self.assertRaises(ConsoleCaptureLimit):vm.console('echo fixture','sample',seconds=1,max_bytes=limit)
                raw=(vm.out/'sample.console').read_bytes()
                self.assertTrue(stream.closed)
                if limit is None:
                    self.assertGreater(len(raw),512);self.assertTrue(vm.report['checks'][-1]['passed'])
                else:
                    self.assertEqual(len(raw),64);self.assertNotIn(b'BM_123_sample:0',raw)
                    self.assertLessEqual(max(stream.requests),limit+1)


if __name__=='__main__':unittest.main()
