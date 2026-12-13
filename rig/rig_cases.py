"""Fixed, reviewable test cases. Planning never contacts a target."""
import json
import pathlib
import re
import runpy
import sys
from observe import router_endpoint

RIG = pathlib.Path(__file__).resolve().parent
TARGETS = {
    'scale': ('127.0.0.1', 2222, 'bm-scale-s500', 'isolated WAN/LAN load and latency'),
    'upgrade': ('127.0.0.1', 2223, 'bm-upgrade-acceptance', 'isolated package, ABI and rollback tests'),
    'router': (None, 22, 'Service router', 'private explicit target; observation only here'),
}
CASES = {
    'inventory': {'mode': 'observe', 'roles': list(TARGETS),
                  'effect': 'Read firmware, packages, memory and agent; no aggregate netifd dump.',
                  'proves': 'Reachability and readable inventory, not load or performance.'},
    'wan-create': {'mode': 'maintenance', 'roles': ['scale'],
                   'effect': 'Create NEW VLAN PPPoE pools on eth2; may enable flow offload.',
                   'proves': 'Creation only. Refuses an existing pool; does not prove connected WANs.'},
    'wan-grow': {'mode': 'maintenance', 'roles': ['scale'],
                 'effect': 'Grow the existing rig500 pool once, after verifying the exact previous count/config.',
                 'proves': 'Read-back of growth, not settled connectivity. Never shrinks or replays an uncertain write.'},
    'dhcp': {'mode': 'maintenance', 'roles': ['scale'],
                   'effect': 'Acquire real DHCP leases over the isolated bmr-lan bridge.',
                   'proves': 'DHCP ACKs, not independent client stacks or forwarding.'},
    'dhcp-renew': {'mode': 'maintenance', 'roles': ['scale'],
                   'effect': 'Unicast DHCPREQUEST from existing owned client namespaces; no configuration repair.',
                   'proves': 'Fresh renewal ACKs and extended server leases; not a 24-hour endurance pass.'},
    'forwarding': {'mode': 'maintenance', 'roles': ['scale'],
                   'effect': 'Create/reuse owned client namespaces and send TCP/UDP to the private PPP peer.',
                   'proves': 'Each client reaches its assigned WAN; small payloads do not measure bandwidth.'},
    'bindings-check': {'mode': 'maintenance', 'roles': ['scale'],
                       'effect': 'Verify current real DHCP leases and run the rig_clients instance preflight.',
                       'proves': 'Binding configuration preflight; no instance_set or forwarding claim.'},
    'bindings-apply': {'mode': 'maintenance', 'roles': ['scale'],
                       'effect': 'Verify real leases, check then set rig_clients with explicit clients per WAN.',
                       'proves': 'Accepted configuration; latency/forwarding separately verify settled assignments.'},
    'latency': {'mode': 'observe', 'roles': ['scale'],
                'effect': 'Read verified WAN/IP load, daemon passes, RPC, CPU, RSS and FD. Never switches backend.',
                'proves': 'One prepared PPPoE / rig_clients LAN workload. Not multi-LAN, recovery or endurance.'},
}


def upgrade_profile_root(profile):
    """Lexical isolated-upgrade identity; owning guards prove physical files/QEMU."""
    if ((profile.get('role'), profile.get('name'), profile.get('host')) !=
            ('upgrade', 'bm-upgrade-acceptance', '127.0.0.1') or
            type(profile.get('port')) is not int or profile['port'] != 2223):
        raise ValueError('exact named isolated upgrade 127.0.0.1:2223 required')
    raw = profile.get('rigRoot')
    if type(raw) is not str or not raw or '\x00' in raw:
        raise ValueError('upgrade dedicated root unread')
    root = pathlib.Path(raw)
    if not root.is_absolute() or root == root.parent or '..' in root.parts:
        raise ValueError('upgrade requires an absolute dedicated root without traversal')
    for key, name in (('identity', 'id_rig'), ('knownHosts', 'known_hosts')):
        raw = profile.get(key, str(root/'.secrets'/name))
        if type(raw) is not str or not raw or '\x00' in raw:
            raise ValueError('upgrade private credential path unread')
        path = pathlib.Path(raw)
        if (not path.is_absolute() or path == root or '..' in path.parts or
                not path.is_relative_to(root)):
            raise ValueError('upgrade credentials must stay inside its dedicated root')
    return root


def load_profile(path):
    supplied_path = pathlib.Path(path)
    path = supplied_path.resolve()
    value = json.loads(path.read_text(encoding='utf-8'))
    allowed = {'schema', 'role', 'name', 'host', 'port', 'rigRoot', 'identity', 'knownHosts', 'http', 'dataPlane'}
    if not isinstance(value, dict) or set(value) - allowed or value.get('schema') != 1:
        raise ValueError('profile schema must be 1 with documented fields only; never put a password in it')
    role = value.get('role')
    if role not in TARGETS:
        raise ValueError('profile role must be scale, upgrade or router')
    host, port, name, purpose = TARGETS[role]
    if 'dataPlane' in value:
        from upgrade_fixture import environment
        environment(value)  # The one explicit upgrade fixture; no generic endpoint override.
    if role == 'router':
        router_endpoint(value.get('host'), value.get('port'))
    elif value.get('host') != host or type(value.get('port')) is not int or value['port'] != port:
        raise ValueError(f'{role} requires {host}:{port}; endpoint cannot be substituted')
    if not isinstance(value.get('name'), str) or not value['name'].strip() or len(value['name']) > 120:
        raise ValueError('profile needs an explicit VM/router name')
    for key in ['rigRoot', 'identity', 'knownHosts']:
        if key in value and (not isinstance(value[key], str) or not pathlib.Path(value[key]).is_absolute()):
            raise ValueError(f'{key} must be an absolute path on the execution host')
    if 'rigRoot' not in value:
        raise ValueError('rigRoot is required for the shared target lock and private credentials')
    root = pathlib.Path(value['rigRoot'])
    if root == root.parent or root.resolve() == RIG.parent:
        raise ValueError('rigRoot must be a dedicated private rig directory')
    value.setdefault('identity', str(root / '.secrets' / 'id_rig'))
    value.setdefault('knownHosts', str(root / '.secrets' / 'known_hosts'))
    if role == 'upgrade':
        upgrade_profile_root(value)
        if (supplied_path.absolute() != path or root.resolve() != root or
                root.resolve().is_relative_to(RIG.parent) or
                any(pathlib.Path(value[key]).resolve() != pathlib.Path(value[key])
                    for key in ('identity', 'knownHosts'))):
            raise ValueError('upgrade root/profile/credentials must be physical dedicated paths')
    return {**value, 'purpose': purpose, 'profilePath': str(path)}


def checked_int(value, name, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f'{name} must be {low}..{high}')
    return value


def plan_case(case, profile, options, output):
    spec = CASES[case]
    prepare_only = options.get('prepare_only', False)
    if type(prepare_only) is not bool or (prepare_only and case != 'forwarding'):
        raise ValueError('--prepare-only applies only to forwarding')
    existing_only = options.get('existing_clients_only', False)
    if type(existing_only) is not bool or (existing_only and case != 'forwarding'):
        raise ValueError('--existing-clients-only applies only to forwarding and requires a boolean')
    if prepare_only:
        spec = {**spec, 'effect': 'Create/reuse the selected verified owned client fixtures without TCP/UDP traffic.',
                'proves': 'Closed current fixture creation only; no forwarding or shared-host firewall acceptance.'}
    if existing_only:
        spec = {**spec, 'effect': ('Validate matching ready owned fixtures without creation, repair or TCP/UDP traffic.'
                                 if prepare_only else 'Validate matching ready owned fixtures, then run TCP/UDP forwarding without fixture creation or repair.')}
        if prepare_only:
            spec = {**spec, 'proves': 'Closed current existing-fixture validation only; no forwarding or shared-host firewall acceptance.'}
    if profile['role'] not in spec['roles']:
        raise ValueError(f'{case} is not implemented for {profile["name"]} ({profile["host"]}:{profile["port"]})')
    if options.get('include_dump') and case != 'latency':
        raise ValueError('--include-dump only applies to latency')
    cached, pin = options.get('cached_addresses'), options.get('cached_addresses_sha256')
    if (cached or pin) and (case != 'dhcp' or not cached or not re.fullmatch(r'[0-9a-f]{64}', pin or '')):
        raise ValueError('--cached-addresses and its pinned SHA-256 apply only to fresh dhcp')
    reacquire, reacquire_pin = options.get('reacquire_addresses'), options.get('reacquire_addresses_sha256')
    wait_cached = options.get('wait_expected_cached_offer')
    if wait_cached and (case != 'dhcp' or not cached or not pin or reacquire or reacquire_pin
                        or options.get('wire_clients') or options.get('lan') != 1000):
        raise ValueError('--wait-expected-cached-offer requires pinned cached fresh dhcp for exactly 1000 clients')
    if (reacquire or reacquire_pin) and (case != 'dhcp' or not reacquire
            or not re.fullmatch(r'[0-9a-f]{64}', reacquire_pin or '') or cached or pin or options.get('wire_clients')):
        raise ValueError('--reacquire-addresses and its pinned SHA-256 apply only to fresh dhcp without other address inputs')
    expected, expected_pin = options.get('expected_addresses'), options.get('expected_addresses_sha256')
    if (expected is not None or expected_pin is not None) and (case != 'dhcp' or not isinstance(expected,str)
            or not expected or not isinstance(expected_pin,str) or not re.fullmatch('[0-9a-f]{64}',expected_pin)
            or options.get('lan') != 1000 or any((cached,pin,reacquire,reacquire_pin,wait_cached,options.get('wire_clients')))):
        raise ValueError('--expected-addresses requires pinned fresh dhcp1000 without other address modes')
    if expected:
        spec = {**spec, 'effect': 'Acquire1000 NEW ACKs for the same expected IPs; stop on matching NAK/alternative IP; no fixture repair.',
                'proves': 'New ACKs/current lease membership only; no independent stacks or forwarding.'}
    mode = 'maintenance' if options.get('include_dump') else spec['mode']
    if mode == 'maintenance' and not options.get('maintenance'):
        raise ValueError(f'{case} requires --maintenance on the isolated scale VM')
    wan, lan = options.get('wan'), options.get('lan')
    if case in ['wan-create', 'wan-grow', 'latency']:
        checked_int(wan, 'WAN count', 1, 5000)
    if case in ['dhcp', 'dhcp-renew', 'forwarding', 'bindings-check', 'bindings-apply', 'latency']:
        checked_int(lan, 'LAN client IP count', 1, 1000 if case in ['forwarding', 'dhcp-renew'] else 5000)
    credentials = ['--identity', profile['identity'], '--known-hosts', profile['knownHosts']]
    args = list(credentials)
    timeout = 1800
    if case == 'inventory':
        script = 'observe.py'
        args += ['--target', 'router' if profile['role'] == 'router' else 'vm', '--port', str(profile['port'])]
        if profile['role'] == 'router':
            args += ['--host', profile['host']]
        timeout = 300
    elif case == 'wan-create':
        # Share the primitive's VLAN/pool bounds; no second implementation.
        load = runpy.run_path(str(RIG / 'load-vm.py'))
        first = options.get('vlan_from', 101)
        load['pool_specs'](wan, first)
        script = 'load-vm.py'
        args += ['--count', str(wan), '--vlan-from', str(first)]
        timeout = 360 * ((wan + 499) // 500) + 300
    elif case == 'wan-grow':
        grow = runpy.run_path(str(RIG / 'grow-vlan-vm.py'))
        previous = options.get('previous_wan')
        grow['validate_previous'](grow['expected_record'](previous), previous, wan)
        script = 'grow-vlan-vm.py'
        args += ['--previous-count', str(previous), '--count', str(wan)]
    elif case == 'dhcp':
        script = 'dhcp-wire-vm.py'
        args += ['--clients', str(lan)]
        if options.get('wire_clients'):
            raise ValueError('dhcp acquires fresh ACKs; --wire-clients belongs to forwarding')
        if cached:
            checked_int(lan, 'cached LAN client count', 1, 1000)
            args += ['--cached-addresses', str(pathlib.Path(cached).resolve()), '--cached-addresses-sha256', pin]
            timeout = max(timeout, lan * 3 + 240)
            if wait_cached:
                args += ['--wait-expected-cached-offer']
        if reacquire:
            checked_int(lan, 'reacquisition LAN client count', 1000, 1000)
            args += ['--reacquire-addresses', str(pathlib.Path(reacquire).resolve()),
                     '--reacquire-addresses-sha256', reacquire_pin]
            timeout = max(timeout, lan * 3 + 240)
        if expected:
            args += ['--expected-addresses', str(pathlib.Path(expected).resolve()), '--expected-addresses-sha256', expected_pin]
            timeout = 900
    elif case in ['forwarding', 'dhcp-renew']:
        wire = options.get('wire_clients')
        if not wire:
            raise ValueError(case + ' requires --wire-clients from a real DHCP run')
        script = 'transport-vm.py' if case == 'forwarding' else 'dhcp-renew-vm.py'
        args += ['--clients', str(lan), '--wire-clients', str(pathlib.Path(wire).resolve())]
        if case == 'forwarding':
            order = options.get('client_order', 'forward')
            if order not in ['forward','reverse']: raise ValueError('forwarding client order must be forward or reverse')
            args += ['--client-order', order]
            if prepare_only:
                args += ['--prepare-only']
            if existing_only:
                args += ['--existing-clients-only']
    elif case in ['bindings-check', 'bindings-apply']:
        wire = options.get('wire_clients')
        if not wire:
            raise ValueError('bindings require --wire-clients from a real DHCP run')
        per_wan = checked_int(options.get('clients_per_wan'), 'clients per WAN (0 means unlimited)', 0, 5000)
        script = 'bind-load-vm.py'
        args += ['--clients', str(lan), '--clients-per-wan', str(per_wan),
                 '--wire-clients', str(pathlib.Path(wire).resolve())]
        if case == 'bindings-apply':
            args += ['--apply']
    else:
        script = 'measure-vm.py'
        if bool(options.get('peer_profile')) != bool(options.get('peer_profile_sha256')):
            raise ValueError('--peer-profile and --peer-profile-sha256 are required together')
        if options.get('peer_profile'):
            args += ['--profile', profile['profilePath'], '--peer-profile', str(options['peer_profile']),
                     '--peer-profile-sha256', str(options['peer_profile_sha256'])]
        samples = checked_int(options.get('samples', 20), 'samples', 20, 120)
        interval = checked_int(options.get('interval_seconds', 5), 'interval seconds', 1, 60)
        passes = checked_int(options.get('minimum_passes', 0), 'minimum passes', 0, samples - 1)
        backend = options.get('backend', 'ucode')
        if backend not in ['ucode', 'bmfast']:
            raise ValueError('backend must be ucode or bmfast')
        args += ['--sessions', str(wan), '--assignments', str(lan), '--backend', backend,
                 '--samples', str(samples), '--interval-seconds', str(interval),
                 '--minimum-passes', str(passes), '--peer-work', str(pathlib.Path(profile['rigRoot']) / 'work')]
        if options.get('include_dump'):
            args += ['--include-dump']
        timeout = max(240, samples * (interval + 3) + 30) + 600
    return {'case': case, 'mode': mode, 'target': {k: profile[k] for k in ['name', 'role', 'host', 'port', 'purpose']},
            'effect': spec['effect'], 'proves': spec['proves'],
            'requestedLoad': {'wanInterfaces': wan, 'lanClientIps': lan},
            'argv': [sys.executable, str(RIG / script), *args, '--output', str(output)],
            'timeoutSeconds': timeout}
