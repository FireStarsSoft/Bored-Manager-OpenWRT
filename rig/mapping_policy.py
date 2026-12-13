"""Explicit rig allocation policy; a valid context never grants acceptance."""
import hashlib
import json
import re

from network_recovery import allocation_policy, kernel_proof

MAX_RAW = 2 * 1024**2
MANUAL_BINDINGS_COMMAND = 'ubus -t 10 call bm.wanbind bindings \'{"source":"manual","offset":0,"limit":1}\''


def strict_context():
    return dict(schema=1, mode='strict')


def validate_context(context):
    if not isinstance(context, dict) or type(context.get('schema')) is not int or context['schema'] != 1:
        raise ValueError('mapping policy context schema unread')
    if context.get('mode') == 'strict':
        if context != strict_context(): raise ValueError('strict mapping context changed')
        return dict(context)
    policy = context.get('allocationPolicy')
    if (set(context) != {'schema', 'mode', 'wan', 'lan', 'configSha256', 'allocationPolicy'}
            or context.get('mode') != 'configured' or type(context.get('wan')) is not int or context['wan'] != 500
            or type(context.get('lan')) is not int or context['lan'] != 1000
            or not isinstance(context.get('configSha256'), str)
            or not re.fullmatch('[0-9a-f]{64}', context['configSha256'])
            or not isinstance(policy, dict)
            or set(policy) != {'sticky', 'remap', 'clientsPerWan', 'manualBindings', 'source'}
            or policy.get('sticky') is not True or type(policy.get('remap')) is not bool
            or type(policy.get('clientsPerWan')) is not int or policy['clientsPerWan'] != 2
            or type(policy.get('manualBindings')) is not int or policy['manualBindings'] != 0
            or policy.get('source') != 'bm.wanbind info and source=manual bindings; configuration hashes fenced'):
        raise ValueError('configured mapping context unread or changed')
    return {**context, 'allocationPolicy': dict(policy)}


def _text(raw):
    if isinstance(raw, bytes): raw = raw.decode('utf-8')
    if not isinstance(raw, str) or not raw or len(raw.encode('utf-8')) > MAX_RAW:
        raise ValueError('mapping policy raw witness empty or over bound')
    return raw


def _sha(raw):
    return hashlib.sha256(raw.encode('utf-8')).hexdigest()


def _json(raw):
    def pairs(items):
        value = {}
        for key, one in items:
            if key in value: raise ValueError('mapping policy JSON duplicate key')
            value[key] = one
        return value
    def invalid(_): raise ValueError('mapping policy JSON nonfinite number')
    value = json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)
    if not isinstance(value, dict): raise ValueError('mapping policy JSON object required')
    return value


def _pin(raw):
    raw = _text(raw)
    return dict(raw=raw, bytes=len(raw.encode('utf-8')), sha256=_sha(raw))


def capture_witness(info_raw, manual_raw, config_before, config_after, expected_context=None):
    info, manual = _pin(info_raw), _pin(manual_raw)
    config_before, config_after = _text(config_before), _text(config_after)
    if config_before != config_after: raise ValueError('mapping policy configuration changed during read')
    facts = _json(info['raw'])
    instances = facts.get('instances')
    manual_facts = _json(manual['raw'])
    counts = manual_facts.get('counts')
    if (not {'read', 'complete', 'auditing'} <= facts.keys()
            or facts['read'] is not True or facts['complete'] is not True or facts['auditing'] is not None
            or not isinstance(instances, list) or len(instances) != 1 or not isinstance(instances[0], dict)
            or type(instances[0].get('clientsPerWan')) is not int or instances[0]['clientsPerWan'] != 2
            or 'ok' in manual_facts and manual_facts['ok'] is not True
            or any(manual_facts[key] is not True for key in ('read','complete') if key in manual_facts)
            or 'auditing' in manual_facts and manual_facts['auditing'] is not None
            or type(manual_facts.get('limit')) is not int or manual_facts['limit'] != 1
            or not isinstance(counts, dict) or type(counts.get('manual')) is not int or counts['manual'] != 0
            or type(counts.get('derived')) is not int or counts['derived'] != 1000):
        raise ValueError('mapping policy info unread or auditing')
    context = validate_context(dict(schema=1, mode='configured', wan=500, lan=1000,
        configSha256=_sha(config_before), allocationPolicy=allocation_policy(facts, manual_facts, 1000)))
    if expected_context is not None and context != validate_context(expected_context):
        raise ValueError('mapping policy differs from sealed context')
    return dict(schema=1, context=context, info=info, manualBindings=manual,
                configBefore=config_before, configAfter=config_after)


def validate_witness(witness, expected_context=None):
    if (not isinstance(witness, dict)
            or set(witness) != {'schema', 'context', 'info', 'manualBindings', 'configBefore', 'configAfter'}
            or type(witness.get('schema')) is not int or witness['schema'] != 1):
        raise ValueError('mapping policy witness schema unread')
    for key in ('info', 'manualBindings'):
        pin = witness[key]
        if (not isinstance(pin, dict) or set(pin) != {'raw', 'bytes', 'sha256'}
                or type(pin.get('bytes')) is not int or pin != _pin(pin.get('raw'))):
            raise ValueError('mapping policy raw pin changed')
    rebuilt = capture_witness(witness['info']['raw'], witness['manualBindings']['raw'],
        witness['configBefore'], witness['configAfter'], expected_context)
    if rebuilt != witness: raise ValueError('mapping policy witness differs from actual raw allocation/config')
    return validate_context(witness['context'])


def state_context(state, expected_context=None):
    witness = state.get('mappingPolicyWitness') if isinstance(state, dict) else None
    context = strict_context() if witness is None else validate_witness(witness, expected_context)
    if expected_context is not None and context != validate_context(expected_context):
        raise ValueError('state lacks the exact sealed mapping policy')
    if witness is not None:
        if not isinstance(state.get('infos'), dict) or not isinstance(state.get('snapshot'), dict):
            raise ValueError('mapping policy state info/config unread')
        actual_info = state['infos'].get('wanbind')
        if (json.dumps(actual_info, sort_keys=True, allow_nan=False)
                != json.dumps(_json(witness['info']['raw']), sort_keys=True, allow_nan=False)
                or state.get('snapshot', {}).get('config') != witness['configAfter']):
            raise ValueError('mapping witness differs from state info/config')
    return context


def _ready_mapping(inventory):
    clients = ('ip', 'mac', 'wan', 'table', 'pref', 'wanIp', 'instance', 'lan')
    wans = ('section', 'pool', 'device', 'vlan', 'mac', 'table', 'ip', 'status', 'autostart')
    return (sorted(tuple((type(row.get(key)).__name__, row.get(key)) for key in clients)
                   for row in inventory['assignments']),
            sorted(tuple((type(row.get(key)).__name__, row.get(key)) for key in wans)
                   for row in inventory['sessions']))


def kernel_transition(before, after, context, *, cross_outage=False, initial_reference=False,
                      require_recreated=False):
    context = validate_context(context)
    if type(cross_outage) is not bool or type(initial_reference) is not bool or cross_outage and initial_reference:
        raise ValueError('mapping transition scope invalid')
    if context['mode'] == 'configured':
        state_context(after, context)
        if initial_reference:
            if state_context(before)['mode'] != 'strict': raise ValueError('initial mapping reference must remain strict')
        else:
            state_context(before, context)
        for value in (before, after):
            inventory = value.get('inventory', {})
            if (not isinstance(inventory.get('sessions'), list) or len(inventory['sessions']) != 500
                    or not isinstance(inventory.get('assignments'), list) or len(inventory['assignments']) != 1000):
                raise ValueError('configured mapping transition requires full 500/1000 workload')
            config = _text(value.get('snapshot', {}).get('config'))
            if _sha(config) != context['configSha256']: raise ValueError('mapping transition configuration changed')
        if not cross_outage and _ready_mapping(before['inventory']) != _ready_mapping(after['inventory']):
            raise ValueError('ready-phase mapping/preferences/WAN identities changed')
    else:
        state_context(before, context); state_context(after, context)
    allow = context['mode'] == 'configured' and cross_outage and context['allocationPolicy']['remap']
    return kernel_proof(before['snapshot'], after['snapshot'], before['inventory'], after['inventory'],
                        require_recreated=require_recreated, allow_remap=bool(allow), clients_per_wan=2)
