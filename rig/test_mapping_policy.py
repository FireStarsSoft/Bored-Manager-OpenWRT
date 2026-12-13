"""Offline full-target policy and kernel oracles; no VM or host inventory."""
import copy
import hashlib
import json
import pathlib
import re
import unittest

from mapping_policy import (strict_context, validate_context, capture_witness, validate_witness,
                            state_context, kernel_transition)
from test_network_window import workload


def policy_inputs(remap=True):
    info = dict(read=True, complete=True, auditing=None, instances=[dict(id='rig_clients',
        lan='lan', carrier='eth2', sticky=True, remap=remap, clientsPerWan=2, bound=1000, waiting=0)])
    manual = dict(bindings=[], filtered=True, capped=False, total=0, filteredCount=0,
                  offset=0, limit=1, counts=dict(manual=0, derived=1000))
    return info, manual, 'fixed /etc/config hashes\n'


def policy_state(remap=True):
    info, manual, config = policy_inputs(remap)
    kernel, inventory = workload(wan=500, lan=1000)
    state = dict(snapshot={**kernel, 'config': config}, inventory=inventory, infos=dict(wanbind=info))
    state['mappingPolicyWitness'] = capture_witness(json.dumps(info), json.dumps(manual), config, config)
    return state


def swap_clients(state, first=0, second=1):
    one, two = state['inventory']['assignments'][first], state['inventory']['assignments'][second]
    original = [(row['pref'], row['ip'], row['table']) for row in (one, two)]
    left, right = ({key: row[key] for key in ('wan', 'table', 'wanIp')} for row in (one, two))
    one.update(right); two.update(left)
    for (pref, address, table), row in zip(original, (one, two)):
        state['snapshot']['rules'] = state['snapshot']['rules'].replace(
            f'{pref}: from {address} lookup {table}', f'{pref}: from {address} lookup {row["table"]}')


class MappingPolicyTests(unittest.TestCase):
    def test_canonical_public_bindings_reply_without_optional_status_captures_and_rebuilds(self):
        info,manual,config=policy_inputs()
        # Match the public bindings window, rather than treating it as an info reply.
        manual.update(counts=dict(manual=0,derived=1000,byState=dict(bound=1000)),
                      instances=[],band={},maintained=True,sort='')
        source=(pathlib.Path(__file__).resolve().parents[1]/
            'packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/ctl/bind.uc').read_text()
        windows=re.findall(r'let windowed = \{(.*?)\n\t\};',source,re.S)
        self.assertEqual(len(windows),1)
        fields=set(re.findall(r'^\t\t(\w+):',windows[0],re.M))
        self.assertEqual(fields,set(manual))
        self.assertTrue({'ok','read','complete','auditing'}.isdisjoint(fields))
        self.assertIn('return (refused !== null) ? refused : windowed;',source)
        witness=capture_witness(json.dumps(info),json.dumps(manual),config,config)
        self.assertEqual(validate_witness(witness),witness['context'])
        self.assertEqual(json.loads(witness['manualBindings']['raw']),manual)
        self.assertEqual(witness['context']['allocationPolicy']['manualBindings'],0)

    def test_optional_manual_status_requires_actual_true_and_never_coerces_unread(self):
        info,manual,config=policy_inputs()
        original=capture_witness(json.dumps(info),json.dumps(manual),config,config)
        for status in (None,False,0,1,'true','false',[],{}):
            with self.subTest(status=status):
                info,manual,config=policy_inputs();manual['ok']=status
                with self.assertRaises(ValueError):capture_witness(json.dumps(info),json.dumps(manual),config,config)
                changed=copy.deepcopy(original);raw=json.dumps(manual)
                changed['manualBindings']=dict(raw=raw,bytes=len(raw.encode()),sha256=hashlib.sha256(raw.encode()).hexdigest())
                with self.assertRaises(ValueError):validate_witness(changed)
        info,manual,config=policy_inputs();manual['ok']=True
        witness=capture_witness(json.dumps(info),json.dumps(manual),config,config)
        self.assertEqual(validate_witness(witness),witness['context'])

    def test_configured_context_rebuilds_from_exact_raw_and_configuration(self):
        state = policy_state(); witness = state['mappingPolicyWitness']
        context = state_context(state)
        self.assertEqual(context, validate_witness(witness))
        self.assertEqual(context['allocationPolicy']['remap'], True)
        self.assertEqual(context['allocationPolicy']['manualBindings'], 0)
        fresh = copy.deepcopy(state); fresh['infos']['wanbind']['uptime'] = 99
        info, manual, config = policy_inputs()
        info['uptime'] = 99
        fresh['mappingPolicyWitness'] = capture_witness(json.dumps(info), json.dumps(manual), config, config, context)
        self.assertEqual(state_context(fresh, context), context)

    def test_wrong_raw_types_missing_readability_and_partial_manual_scope_refuse(self):
        for field in ('float-clients', 'bool-limit', 'float-derived', 'missing-read', 'missing-complete',
                      'missing-audit', 'auditing', 'unread', 'manual', 'filtered', 'bool-total',
                      'manual-unread','manual-incomplete','manual-audit','manual-ok'):
            with self.subTest(field=field):
                info, manual, config = policy_inputs()
                if field == 'float-clients': info['instances'][0]['clientsPerWan'] = 2.0
                elif field == 'bool-limit': manual['limit'] = True
                elif field == 'float-derived': manual['counts']['derived'] = 1000.0
                elif field.startswith('missing-'): del info[field.removeprefix('missing-').replace('audit', 'auditing')]
                elif field == 'auditing': info['auditing'] = dict(done=250, total=505, sweep=0)
                elif field == 'unread': info['read'] = False
                elif field == 'manual': manual['bindings'] = [dict(ip='10.10.0.1')]
                elif field == 'filtered': manual['filtered'] = False
                elif field == 'bool-total': manual['total'] = False
                elif field == 'manual-unread': manual['read'] = False
                elif field == 'manual-incomplete': manual['complete'] = False
                elif field == 'manual-audit': manual['auditing'] = {}
                elif field == 'manual-ok': manual['ok'] = False
                with self.assertRaises(ValueError): capture_witness(json.dumps(info), json.dumps(manual), config, config)

    def test_raw_pins_context_and_config_tampering_never_adopt(self):
        witness = policy_state()['mappingPolicyWitness']
        for field in ('info-sha', 'manual-bytes', 'context-remap', 'config-after', 'schema', 'context-extra'):
            with self.subTest(field=field):
                changed = copy.deepcopy(witness)
                if field == 'info-sha': changed['info']['sha256'] = '0'*64
                elif field == 'manual-bytes': changed['manualBindings']['bytes'] = True
                elif field == 'context-remap': changed['context']['allocationPolicy']['remap'] = False
                elif field == 'config-after': changed['configAfter'] += '# drift\n'
                elif field == 'schema': changed['schema'] = True
                else: changed['context']['acceptance'] = True
                with self.assertRaises(ValueError): validate_witness(changed)
        with self.assertRaises(ValueError): validate_context(dict(schema=1, mode='configured'))
        info, manual, config = policy_inputs()
        with self.assertRaises(ValueError): capture_witness(json.dumps(info), json.dumps(manual), config, config+'x')
        with self.assertRaises(ValueError): capture_witness('{"read":true,"read":true}', json.dumps(manual), config, config)

    def test_strict_default_and_configured_remap_false_reject_actual_moves(self):
        before = policy_state(); after = copy.deepcopy(before); swap_clients(after)
        for row in (before, after): row.pop('mappingPolicyWitness')
        with self.assertRaisesRegex(ValueError, 'identities/WANs/tables changed'):
            kernel_transition(before, after, strict_context(), cross_outage=True)
        before = policy_state(False); after = copy.deepcopy(before); swap_clients(after)
        with self.assertRaisesRegex(ValueError, 'identities/WANs/tables changed'):
            kernel_transition(before, after, state_context(before), cross_outage=True)

    def test_configured_cross_outage_accepts_real_full_kernel_moves_only(self):
        before = policy_state(); after = copy.deepcopy(before); swap_clients(after)
        proof = kernel_transition(before, after, state_context(before), cross_outage=True)
        self.assertEqual((proof['wanCount'], proof['lanCount']), (500, 1000))
        self.assertEqual(len(proof['movedClients']), 2)
        self.assertTrue(proof['foreignRuleOrderUnchanged']); self.assertTrue(proof['unrelatedRoutesUnchanged'])
        self.assertTrue(proof['remapAllowed'])
        with self.assertRaisesRegex(ValueError, 'ready-phase'):
            kernel_transition(before, after, state_context(before))

    def test_configured_traffic_phase_rejects_pref_or_address_movement(self):
        before = policy_state(); context = state_context(before)
        for field in ('pref', 'wanIp', 'session-ip'):
            with self.subTest(field=field):
                after = copy.deepcopy(before)
                if field == 'pref':
                    one, two = after['inventory']['assignments'][:2]
                    one['pref'], two['pref'] = two['pref'], one['pref']
                elif field == 'wanIp': after['inventory']['assignments'][0]['wanIp'] = '192.0.2.1'
                else: after['inventory']['sessions'][0]['ip'] = '192.0.2.1'
                with self.assertRaisesRegex(ValueError, 'ready-phase'):
                    kernel_transition(before, after, context)

    def test_configured_capacity_foreign_state_and_stale_rules_cannot_pass(self):
        before = policy_state(); context = state_context(before)
        for field in ('capacity', 'foreign-route', 'stale-rule'):
            with self.subTest(field=field):
                after = copy.deepcopy(before); swap_clients(after)
                if field == 'capacity': after['inventory']['assignments'][2].update(
                    wan=after['inventory']['assignments'][0]['wan'], table=after['inventory']['assignments'][0]['table'],
                    wanIp=after['inventory']['assignments'][0]['wanIp'])
                elif field == 'foreign-route': after['snapshot']['routes'] += '\n203.0.113.0/24 dev eth9'
                else:
                    row = before['inventory']['assignments'][0]
                    after['snapshot']['rules'] += f'\n{row["pref"]}: from {row["ip"]} lookup {row["table"]}'
                with self.assertRaises(ValueError): kernel_transition(before, after, context, cross_outage=True)

    def test_initial_reference_is_strict_and_never_an_unsealed_cross_outage_grant(self):
        after = policy_state(); before = copy.deepcopy(after); before.pop('mappingPolicyWitness')
        context = state_context(after)
        self.assertEqual(kernel_transition(before, after, context, initial_reference=True)['movedClients'], [])
        with self.assertRaises(ValueError): kernel_transition(before, after, context, cross_outage=True)
        with self.assertRaises(ValueError): kernel_transition(before, after, context, cross_outage=True, initial_reference=True)
        changed = copy.deepcopy(after); swap_clients(changed)
        with self.assertRaises(ValueError): kernel_transition(before, changed, context, initial_reference=True)

    def test_state_policy_must_match_raw_info_and_full_target(self):
        before = policy_state(); context = state_context(before)
        for field in ('info', 'config', 'partial', 'missing-witness'):
            with self.subTest(field=field):
                after = copy.deepcopy(before)
                if field == 'info': after['infos']['wanbind']['instances'][0]['remap'] = False
                elif field == 'config': after['snapshot']['config'] += 'x'
                elif field == 'partial': after['inventory']['assignments'].pop()
                else: after.pop('mappingPolicyWitness')
                with self.assertRaises(ValueError): kernel_transition(before, after, context, cross_outage=True)
        for field in ('sessions','assignments'):
            with self.subTest(both_sides_partial=field):
                partial=copy.deepcopy(before);partial['inventory'][field].pop()
                with self.assertRaisesRegex(ValueError,'full 500/1000'):
                    kernel_transition(partial,copy.deepcopy(partial),context,cross_outage=True)


if __name__ == '__main__': unittest.main()
