"""Deterministic direct/inherit pools on the rig's private eth2 carrier."""


def payload_args(method, identity, source):
    if method not in ['pool_check', 'pool_create', 'pool_set']:
        raise ValueError('unsupported direct pool operation')
    args = {'id': identity, 'source': source}
    if method != 'pool_check':
        args['guard'] = 'off'
    return args


def pool_spec(group, count):
    if type(group) is not int or not 1 <= group <= 6 or type(count) is not int or not 1 <= count <= 500:
        raise ValueError('direct group 1..6, member count 1..500')
    first = (group - 1) * 500 + 1
    return {'id': f'rig_direct{group}', 'prefix': f'rd{group}', 'mode': 'multi',
            'carrier': 'eth2', 'carrier_mode': 'direct', 'mac_mode': 'inherit',
            'username': 'rig', 'password': 'rigpass', 'table_base': 14000,
            'zone': 'bmwanpool', 'guard': 'off',
            'members': [{'vlan': slot} for slot in range(first, first + count)]}


def validate_previous(previous, spec, count):
    if type(count) is not int or not 0 <= count < len(spec['members']):
        raise ValueError('previous count must be smaller; this helper only adds members')
    if count == 0:
        if previous is not None:
            raise ValueError('pool exists; inspect it instead of replaying creation')
        return
    expected = {'id': spec['id'], 'prefix': spec['prefix'], 'mode': 'multi', 'carrier': 'eth2',
                'carrierMode': 'direct', 'macMode': 'inherit', 'tableBase': 14000, 'zone': 'bmwanpool',
                'credentialsMatch': True, 'slots': [r['vlan'] for r in spec['members'][:count]]}
    if previous != expected:
        raise ValueError('existing pool differs from the exact earlier rig step')
