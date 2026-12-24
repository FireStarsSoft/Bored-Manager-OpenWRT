#!/usr/bin/env python3
"""Observe or journal four temporary IPv4 rules inside the owned scale bridges.

No policy/sysctl/Docker mutation, flush, traffic, process stop or persistence.
Observe is the default. Enable/restore require a pinned preceding receipt and
explicit shared-host authorization; failed/partial receipts remain evidence.
"""
import argparse
import datetime as dt
import hashlib
import ipaddress
import json
import math
import os
import pathlib
import re
import secrets
import shlex
import shutil
import stat
import time

from host_underlay import MAX_BYTES, MAX_STDERR, ReadCommands, decode, host_identity, read_file, save_report, scale_profile
from lab_session import LabSession
from rig_cases import RIG, load_profile
from rig_runner import source_hashes, target_lock, verify_target_lock
from sampled_ubusd_queue import qemu_epoch
from transport_clients import client_identity

BRIDGES = ('bmr-s5l1', 'bmr-s5l2', 'bmr-s5l3', 'bmr-lan')
COMMENT = r'bm-rig-bridge-[0-9a-f]{32}'
SYS = pathlib.Path('/sys/class/net')
PROC = pathlib.Path('/proc')
MAX_FILTER = 2 * 1024**2
SELECTED_READS = tuple((kind+'-'+bridge, 2*1024**2) for bridge in BRIDGES
                       for kind in ('link-dev', 'link-master', 'addr-dev'))
SNAPSHOT_READS = (*SELECTED_READS, ('nft', MAX_FILTER), ('filter', MAX_FILTER), ('forward-counters', 256*1024),
                  *((label+'-closing', cap) for label, cap in SELECTED_READS))


def rule(bridge, comment):
    if bridge not in BRIDGES or re.fullmatch(COMMENT, comment) is None:
        raise ValueError('exact bridge and nonce comment required')
    return ['-i', bridge, '-o', bridge, '-m', 'physdev', '--physdev-is-bridged',
            '-m', 'comment', '--comment', comment, '-j', 'ACCEPT']


NFT_WARNING = "# Table `filter' contains incompatible base-chains, use 'nft' tool to list them."


def nft_state(body):
    """Retain the complete ordered native graph; normalize typed rule counters only."""
    value = decode(body)
    if (type(value) is not dict or set(value) != {'nftables'}
            or type(value['nftables']) is not list or not 1 <= len(value['nftables']) <= 8192):
        raise ValueError('complete bounded native nft ruleset required')
    rows = value['nftables']; tables = set(); chains = set(); handles = set(); out = []
    for index, wrapper in enumerate(rows):
        if type(wrapper) is not dict or len(wrapper) != 1: raise ValueError('native nft object schema')
        kind, row = next(iter(wrapper.items()))
        if type(row) is not dict: raise ValueError('native nft object unread')
        if kind == 'metainfo':
            if (index != 0 or set(row) != {'version', 'release_name', 'json_schema_version'}
                    or type(row['version']) is not str or not row['version']
                    or type(row['release_name']) is not str
                    or type(row['json_schema_version']) is not int or row['json_schema_version'] != 1):
                raise ValueError('native nft complete JSON metainfo required')
        else:
            if index == 0 or kind not in ('table', 'chain', 'rule'):
                raise ValueError('native nft unrecognized object; never omit it')
            family = row.get('family'); handle = row.get('handle')
            if family not in ('ip', 'ip6', 'inet', 'arp', 'bridge', 'netdev') or type(handle) is not int or handle <= 0:
                raise ValueError('native nft typed family/handle required')
            if kind == 'table':
                if set(row) != {'family','name','handle'} or type(row['name']) is not str or not row['name']:
                    raise ValueError('native nft table schema')
                key = (family,row['name'])
                if key in tables: raise ValueError('native nft duplicate table')
                tables.add(key); identity = (family,None,handle)
            else:
                table = row.get('table')
                if (family,table) not in tables: raise ValueError('native nft table membership/order')
                identity = (family,table,handle)
                if kind == 'chain':
                    regular = {'family','table','name','handle'}
                    base = regular | {'type','hook','prio','policy'}
                    if (set(row) not in (regular,base) or type(row.get('name')) is not str or not row['name']
                            or (set(row) == base and (type(row['prio']) is not int
                                or row['policy'] not in ('accept','drop')
                                or type(row['type']) is not str or type(row['hook']) is not str))):
                        raise ValueError('native nft complete chain schema')
                    key = (family,table,row['name'])
                    if key in chains: raise ValueError('native nft duplicate chain')
                    chains.add(key)
                else:
                    if (set(row) not in ({'family','table','chain','handle','expr'},
                                        {'family','table','chain','handle','expr','comment'})
                            or (family,table,row.get('chain')) not in chains
                            or type(row.get('expr')) is not list or not 1 <= len(row['expr']) <= 256
                            or ('comment' in row and type(row['comment']) is not str)):
                        raise ValueError('native nft complete rule schema')
                    row = dict(row); expr = []
                    for statement in row['expr']:
                        if type(statement) is not dict or len(statement) != 1:
                            raise ValueError('native nft statement unread')
                        if 'counter' in statement:
                            counter = statement['counter']
                            if (type(counter) is not dict or set(counter) != {'packets','bytes'}
                                    or any(type(counter[k]) is not int or not 0 <= counter[k] < 2**64 for k in counter)):
                                raise ValueError('native nft typed counter required')
                            statement = {'counter': {'packets':0,'bytes':0}}
                        expr.append(statement)
                    row['expr'] = expr
            if identity in handles: raise ValueError('native nft duplicate object handle')
            handles.add(identity)
        out.append({kind:row})
    if not any(r.get('chain',{}).get('family') == 'ip' and r['chain'].get('table') == 'filter'
               and r['chain'].get('name') == 'FORWARD' for r in out):
        raise ValueError('native IPv4 filter FORWARD missing')
    return out


def nft_filter_coverage(lines, native):
    if type(native) is not list: raise ValueError('validated full native coverage required')
    chains = {r['chain']['name']:r['chain'] for r in native if 'chain' in r
              and r['chain']['family']=='ip' and r['chain']['table']=='filter'}
    for row in lines:
        if row[0] == 'chain':
            chain = chains.get(row[1])
            # iptables-save emits unused ACCEPT INPUT/OUTPUT declarations even
            # when those same-named native chains do not exist. This is no
            # statement about other native hook chains (all remain protected).
            if chain is None:
                if (row[1] not in ('INPUT','OUTPUT') or row[2] != 'ACCEPT'
                        or any(r[0]=='-A' and (r[1]==row[1] or
                            any(r[i] in ('-j','-g') and r[i+1]==row[1] for i in range(len(r)-1))) for r in lines)):
                    raise ValueError('missing native chain is not an empty synthetic ACCEPT declaration')
                continue
            if (row[2] != '-' and chain.get('policy') != row[2].lower()) or (row[2] == '-' and 'policy' in chain):
                raise ValueError('iptables/native filter chain crossview differs')
            if row[1] in ('INPUT','FORWARD','OUTPUT') and (chain.get('type')!='filter'
                    or chain.get('hook')!={'INPUT':'input','FORWARD':'forward','OUTPUT':'output'}[row[1]]
                    or chain.get('prio') != 0):
                raise ValueError('native same-named base chain hook/type/priority differs')


def nft_own_rows(native, lines, comment):
    """Exact joint view: opaque physdev flags come from the unique iptables row."""
    wanted = own_rows(lines,comment)
    found = []
    def mentions(value):
        if type(value) is str: return comment in value
        if type(value) is list: return any(mentions(x) for x in value)
        if type(value) is dict: return any(mentions(k) or mentions(v) for k,v in value.items())
        return False
    for wrapper in native:
        if not mentions(wrapper): continue
        row = wrapper.get('rule')
        if (row is None or set(row) != {'family','table','chain','handle','expr','comment'}
                or row['family'] != 'ip' or row['table'] != 'filter' or row['chain'] != 'FORWARD'
                or row['comment'] != comment or type(row['handle']) is not int or row['handle'] <= 0):
            raise ValueError('native nonce object/chain/handle differs')
        bridge = None
        for candidate in BRIDGES:
            expected = [
                {'match': {'op':'==','left':{'meta':{'key':'iifname'}},'right':candidate}},
                {'match': {'op':'==','left':{'meta':{'key':'oifname'}},'right':candidate}},
                {'xt': {'type':'match','name':'physdev'}},
                {'counter': {'packets':0,'bytes':0}}, {'accept':None}]
            if row['expr'] == expected: bridge = candidate
        if bridge is None or ['-A','FORWARD',*rule(bridge,comment)] not in wanted or any(b==bridge for b,r in found):
            raise ValueError('native own expression or unique iptables correspondence differs')
        found.append((bridge,row))
    # iptables-nft can expose the comment match as opaque XT data, without
    # rule.comment. Only the complete ordered FORWARD joint view can bind it.
    missing = [row for row in wanted if row[3] not in {b for b,r in found}]
    if missing:
        forward_native = [w['rule'] for w in native if 'rule' in w and
                          (w['rule']['family'],w['rule']['table'],w['rule']['chain']) == ('ip','filter','FORWARD')]
        forward_text = [row for row in lines if row[:2] == ['-A','FORWARD']]
        if len(forward_native) != len(forward_text):
            raise ValueError('opaque comment full FORWARD cardinality differs')
        for text in wanted:
            row = forward_native[forward_text.index(text)]
            bridge = text[3]
            explicit = dict(found).get(bridge)
            if explicit is not None:
                if explicit != row: raise ValueError('explicit/opaque joint FORWARD position differs')
                continue
            expected = [
                {'match': {'op':'==','left':{'meta':{'key':'iifname'}},'right':bridge}},
                {'match': {'op':'==','left':{'meta':{'key':'oifname'}},'right':bridge}},
                {'xt': {'type':'match','name':'physdev'}},
                {'xt': {'type':'match','name':'comment'}},
                {'counter': {'packets':0,'bytes':0}}, {'accept':None}]
            if (set(row) != {'family','table','chain','handle','expr'}
                    or type(row['handle']) is not int or row['handle'] <= 0 or row['expr'] != expected
                    or sum(r['expr'] == expected for r in forward_native) != 1):
                raise ValueError('opaque comment expression/unique positional ownership differs')
            found.append((bridge,row))
        found.sort(key=lambda pair: forward_native.index(pair[1]))
    # An opaque own-like expression with no unique current nonce mapping is
    # ambiguous. Refuse it even before the first insertion/observation.
    mapped = [row for bridge,row in found]
    for wrapper in native:
        row = wrapper.get('rule',{})
        for bridge in BRIDGES:
            expected = [
                {'match': {'op':'==','left':{'meta':{'key':'iifname'}},'right':bridge}},
                {'match': {'op':'==','left':{'meta':{'key':'oifname'}},'right':bridge}},
                {'xt': {'type':'match','name':'physdev'}},
                {'xt': {'type':'match','name':'comment'}},
                {'counter': {'packets':0,'bytes':0}}, {'accept':None}]
            if row.get('expr') == expected and row not in mapped:
                raise ValueError('unmapped opaque bridge comment expression is ambiguous')
    if len(found) != len(wanted): raise ValueError('native/iptables owned membership differs')
    if [b for b,r in found] != [r[3] for r in wanted]:
        raise ValueError('native/iptables owned order differs')
    return found


def nft_protected(native, lines, comment):
    rows = [r for b,r in nft_own_rows(native,lines,comment)]
    return [w for w in native if not ('rule' in w and w['rule'] in rows)]


def nft_mutation(current, after, comment, bridge, action):
    first = nft_own_rows(current['nft'],current['filter'],comment)
    last = nft_own_rows(after['nft'],after['filter'],comment)
    if nft_protected(current['nft'],current['filter'],comment) != nft_protected(after['nft'],after['filter'],comment):
        raise ValueError('protected full native nft ruleset changed')
    expected = [b for b,r in first if b != bridge]
    if action == 'insert': expected.insert(0,bridge)
    if [b for b,r in last] != expected: raise ValueError('native exact insertion/deletion order differs')
    for b,row in first:
        if b != bridge and dict(last).get(b) != row:
            raise ValueError('existing owned native handle/expression drift')



def filter_state(body, native=None):
    """Ignore counters/timestamps only; retain all policies and ordered rules."""
    lines = []; warning = False
    for line in body.decode('utf-8', 'strict').splitlines():
        if not line: continue
        if line == NFT_WARNING:
            if warning or lines or native is None: raise ValueError('full native coverage required for incompatible chains warning')
            warning = True; continue
        if re.fullmatch(r'# (?:Generated by iptables-save v[^\r\n]+|Completed on [^\r\n]+)', line): continue
        if line.startswith(':'):
            hit = re.fullmatch(r':([A-Za-z0-9_.:+-]+) (ACCEPT|DROP|-) \[[0-9]+:[0-9]+\]', line)
            if hit is None: raise ValueError('unread filter chain declaration')
            lines.append(['chain', hit[1], hit[2]])
        elif line.startswith('-A '):
            tokens = shlex.split(line)
            if len(tokens) < 4: raise ValueError('unread filter rule')
            lines.append(tokens)
        elif line in ('*filter', 'COMMIT'): lines.append([line])
        else: raise ValueError('unexpected filter save record')
    chain_names = [r[1] for r in lines if r[0] == 'chain']
    if (not lines or lines[0] != ['*filter'] or lines[-1] != ['COMMIT']
            or lines.count(['*filter']) != 1 or lines.count(['COMMIT']) != 1
            or len(chain_names) != len(set(chain_names))
            or not {'INPUT', 'FORWARD', 'OUTPUT'} <= set(chain_names)
            or any(r[1] not in chain_names for r in lines if r[0] == '-A')):
        raise ValueError('complete unique filter table required')
    if native is not None: nft_filter_coverage(lines,native)
    return lines


def own_rows(lines, comment):
    wanted = [['-A', 'FORWARD', *rule(b, comment)] for b in BRIDGES]
    found = []
    for row in lines:
        # Any use of this exact nonce must be exactly one of the four rules.
        if comment in row:
            if row not in wanted or row in found: raise ValueError('unknown or duplicate owned rule')
            found.append(row)
    return found


def protected(lines, comment):
    own_rows(lines, comment)
    return [r for r in lines if comment not in r]


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def filter_summary(lines):
    policies = {r[1]: r[2] for r in lines if r[0] == 'chain'}
    docker = [r for r in lines if (r[0] == 'chain' and r[1].startswith('DOCKER'))
              or (r[0] == '-A' and r[1].startswith('DOCKER'))]
    return dict(policies=policies, dockerScopeSha256=digest(docker), normalizedSha256=digest(lines))


def reader_projection(samples, used, snapshots, writes, *, byte_limit=MAX_BYTES):
    """Check original reserves using observed maxima, without promising future size."""
    if (type(byte_limit) is not int or not 1 <= byte_limit <= 96*1024**2
            or type(used) is not int or not 0 <= used <= byte_limit or type(snapshots) is not int
            or not 0 <= snapshots <= 2*len(BRIDGES)+1 or type(writes) is not int or not 0 <= writes <= len(BRIDGES)
            or type(samples) is not list or not 1 <= len(samples) <= 16):
        raise ValueError('bounded reader projection inputs required')
    maxima = {label: 0 for label, cap in SNAPSHOT_READS}
    for sample in samples:
        if type(sample) is not dict or set(sample) != set(maxima):
            raise ValueError('complete fixed snapshot byte sizes required')
        for label, cap in SNAPSHOT_READS:
            size = sample[label]
            if type(size) is not int or not 0 <= size <= cap: raise ValueError('snapshot size unread/over cap')
            maxima[label] = max(maxima[label], size)
    # Charge all possible write payloads before all later reads: conservative
    # relative to their actual interleaved placement. stderr must be empty on C0.
    projected = used+writes*4096
    peak = used+(4096+MAX_STDERR if writes else 0)
    for unused in range(snapshots):
        for label, cap in SNAPSHOT_READS:
            peak = max(peak, projected+cap+MAX_STDERR)
            projected += maxima[label]
    return dict(observedMaximumBytes=maxima, usedBytes=used, remainingSnapshots=snapshots,
                remainingWrites=writes, projectedFinalBytes=projected, projectedPeakReservedBytes=peak,
                capBytes=byte_limit, sufficient=peak <= byte_limit and projected <= byte_limit,
                futureGrowthGuaranteed=False)


class Commands(ReadCommands):
    """The existing bounded child/raw writer, with four fixed executables."""
    def tool(self, name):
        if name not in ('ip', 'iptables', 'iptables-save', 'nft'): raise ValueError('unsupported executable')
        logical = shutil.which(name, path='/usr/sbin:/usr/bin:/sbin:/bin')
        if logical is None: raise ValueError('executable missing: '+name)
        path = pathlib.Path(logical); actual = path.resolve(strict=True)
        body, pin = read_file(actual, 64 * 1024**2)
        if actual.stat().st_uid != 0 or actual.name not in (name, 'xtables-nft-multi', 'xtables-legacy-multi'):
            raise ValueError('unexpected executable provider')
        value = dict(path=str(path), resolved=str(actual), pin=pin)
        if name in self.tools and self.tools[name] != value: raise ValueError('executable provider changed')
        self.tools[name] = value
        # Keep argv[0]'s iptables name: xtables-multi dispatches on it.
        return str(path)


def link_stamp(row):
    if (not isinstance(row, dict) or type(row.get('ifindex')) is not int or row['ifindex'] <= 0
            or not re.fullmatch(r'[0-9a-f]{2}(?::[0-9a-f]{2}){5}', row.get('address', ''))
            or 'UP' not in row.get('flags', [])):
        raise ValueError('link identity/MAC/up state unread')
    return {k: row.get(k) for k in ('ifname', 'ifindex', 'address', 'master', 'link', 'link_index', 'link_netnsid')}


def owned_topology(links, addresses, ports, markers, selected):
    """Exact ready creation markers plus current typed physical link identities."""
    if not isinstance(links, list) or len(links) > 8192 or not isinstance(addresses, list):
        raise ValueError('bounded link/address inventory required')
    by_name = {r.get('ifname'): r for r in links if isinstance(r, dict)}
    if len(by_name) != len(links) or len({r.get('ifindex') for r in links}) != len(links):
        raise ValueError('duplicate or unread link inventory')
    if not isinstance(selected, list) or len(selected) != 1000:
        raise ValueError('complete 1000-client creation correspondence required')
    identities = {}
    for row in selected:
        ident = client_identity({'ip': row.get('ip'), 'mac': row.get('mac')}, ipaddress.ip_interface('10.10.0.1/21'))
        if any(row.get(k) != v for k, v in ident.items()) or ident['index'] in identities:
            raise ValueError('selected client creation identity differs')
        identities[ident['index']] = ident
        if markers.get(ident['namespace']) != dict(identity=ident, state='ready'):
            raise ValueError('client marker is not the exact ready creator')
    if set(identities) != set(range(1, 1001)): raise ValueError('client identity set incomplete')
    want = {'bmr-lan': {'bmr-tap0', 'bmr-s5u1', 'bmr-s5u2', 'bmr-s5u3'}}
    for group in (1, 2, 3):
        bridge = 'bmr-s5l'+str(group)
        want[bridge] = {'bmr-s5d'+str(group)} | {r['veth'] for r in identities.values() if r['bridge'] == bridge}
        if markers.get(bridge) != dict(identity=dict(bridge=bridge, uplink='bmr-s5u'+str(group),
                                                   downlink='bmr-s5d'+str(group)), state='ready'):
            raise ValueError('leaf marker is not the exact ready creator')
    if set(by_name) != set(want).union(*(names for names in want.values())):
        raise ValueError('fixed selectors must return the exact complete owned link set')
    kept = {}
    for bridge, expected in want.items():
        row = by_name.get(bridge, {})
        if row.get('linkinfo', {}).get('info_kind') != 'bridge' or set(ports.get(bridge, [])) != expected:
            raise ValueError('owned bridge type/complete port set differs')
        kept[bridge] = link_stamp(row)
        for name in sorted(expected):
            row = by_name.get(name, {})
            if row.get('master') != bridge or row.get('linkinfo', {}).get('info_kind') != ('tun' if name == 'bmr-tap0' else 'veth'):
                raise ValueError('owned bridge port kind/master differs')
            kept[name] = link_stamp(row)
    for group in (1, 2, 3):
        up, down = by_name['bmr-s5u'+str(group)], by_name['bmr-s5d'+str(group)]
        for endpoint, peer in ((up, down), (down, up)):
            if ('link_netnsid' in endpoint
                    or not any(key in endpoint for key in ('link', 'link_index'))
                    or ('link' in endpoint and (type(endpoint['link']) is not str
                                               or endpoint['link'] != peer['ifname']))
                    or ('link_index' in endpoint and (type(endpoint['link_index']) is not int
                                                     or endpoint['link_index'] != peer['ifindex']))):
                raise ValueError('uplink/downlink same-namespace reciprocal physical peer edge differs')
    for bridge in want:
        rows = [r for r in addresses if r.get('ifname') == bridge]
        if (len(rows) != 1 or rows[0].get('ifindex') != kept[bridge]['ifindex']
                or any(r.get('family') == 'inet' for r in rows[0].get('addr_info', []))):
            raise ValueError('bridge address inventory differs or has host IPv4')
    return dict(links=kept, ports={k: sorted(v) for k, v in want.items()})


def sysctls():
    paths = {'bridgeNF': PROC/'sys/net/bridge/bridge-nf-call-iptables'}
    paths.update({b: SYS/b/'bridge/nf_call_iptables' for b in ('bmr-lan', 'bmr-s5l1', 'bmr-s5l2', 'bmr-s5l3')})
    result = {k: p.read_text().strip() for k, p in paths.items()}
    if any(v not in ('0', '1') for v in result.values()): raise ValueError('bridge NF flags unread')
    return result


class Operation:
    def __init__(self, profile, out, report, forwarding, forwarding_pin, lease):
        self.profile, self.out, self.report = profile, pathlib.Path(out), report
        self.forwarding, self.forwarding_pin, self.lease = forwarding, forwarding_pin, lease
        self.reader = Commands(out)
        self.vm = LabSession(profile, out, report)
        self.sources = source_hashes()
        self.profile_pin = read_file(profile['profilePath'], 16384)[1]
        self.qemu = qemu_epoch(profile)
        self.host = host_identity()
        self.ordinal = 0
        self.samples = []

    def save(self): save_report(self.out/'result.json', self.report)

    def guard(self):
        verify_target_lock(self.profile, self.lease)
        if time.monotonic() >= self.reader.deadline: raise TimeoutError('host bridge operation deadline')
        if (source_hashes() != self.sources or read_file(self.profile['profilePath'], 16384)[1] != self.profile_pin
                or read_file(self.forwarding_pin['path'], 8*1024**2)[1] != self.forwarding_pin
                or host_identity() != self.host or qemu_epoch(self.profile) != self.qemu):
            raise ValueError('source/profile/forwarding/host/QEMU guard drift')
        self.vm.ownership()

    def command(self, label, name, args, cap=MAX_FILTER):
        self.ordinal += 1
        return self.reader.read(f'{self.ordinal:03d}-{label}', [self.reader.tool(name), *args], cap)

    def owned_links(self, closing=False):
        links, addresses = [], []
        suffix = '-closing' if closing else ''
        for bridge in BRIDGES:
            dev = decode(self.command('link-dev-'+bridge+suffix, 'ip', ['-d', '-j', 'link', 'show', 'dev', bridge], 2*1024**2))
            members = decode(self.command('link-master-'+bridge+suffix, 'ip', ['-d', '-j', 'link', 'show', 'master', bridge], 2*1024**2))
            addr = decode(self.command('addr-dev-'+bridge+suffix, 'ip', ['-j', 'addr', 'show', 'dev', bridge], 2*1024**2))
            if (type(dev) is not list or len(dev) != 1 or dev[0].get('ifname') != bridge
                    or type(members) is not list or any(r.get('master') != bridge for r in members)
                    or type(addr) is not list or len(addr) != 1 or addr[0].get('ifname') != bridge):
                raise ValueError('fixed owned selector output differs; no ignored master/dev filter')
            links.extend(dev); links.extend(members); addresses.extend(addr)
        return links, addresses

    def snapshot(self):
        self.guard()
        first_record = len(self.reader.records)
        before = host_identity()
        links, addresses = self.owned_links()
        ports = {b: sorted(p.name for p in (SYS/b/'brif').iterdir()) for b in ('bmr-lan', 'bmr-s5l1', 'bmr-s5l2', 'bmr-s5l3')}
        marker_root = pathlib.Path(self.profile['rigRoot'])/'work/transport-clients'
        markers, pins = {}, {}
        names = ['bmr-s5l'+str(i) for i in (1, 2, 3)] + ['bmr-s5c'+str(i).zfill(4) for i in range(1, 1001)]
        for name in names:
            if time.monotonic() >= self.reader.deadline: raise TimeoutError('marker census deadline')
            body, pin = read_file(marker_root/(name+'.json'), 16384)
            if pin['identity']['uid'] != 0 or (marker_root/(name+'.json')).lstat().st_nlink != 1:
                raise ValueError('creator marker owner/link count differs')
            markers[name] = decode(body); pins[name] = pin
        topology = owned_topology(links, addresses, ports, markers, self.forwarding['selected'])
        values = sysctls()
        native = nft_state(self.command('nft', 'nft', ['--json', '--handle', 'list', 'ruleset']))
        table = filter_state(self.command('filter', 'iptables-save', ['-t', 'filter']),native)
        counters = self.command('forward-counters', 'iptables', ['-w', '5', '-t', 'filter', '-nvL', 'FORWARD', '--line-numbers'], 256*1024).decode()
        closing_links, closing_addresses = self.owned_links(closing=True)
        closing_ports = {b: sorted(p.name for p in (SYS/b/'brif').iterdir()) for b in ports}
        if owned_topology(closing_links, closing_addresses, closing_ports, markers, self.forwarding['selected']) != topology:
            raise ValueError('physical topology closing drift')
        for name, pin in pins.items():
            if (read_file(pin['path'], 16384)[1] != pin or pathlib.Path(pin['path']).lstat().st_nlink != 1):
                raise ValueError('creator marker closing drift')
        if sysctls() != values: raise ValueError('bridge NF closing drift')
        self.guard()
        if host_identity() != before: raise ValueError('host changed during snapshot')
        records = self.reader.records[first_record:]
        if len(records) != len(SNAPSHOT_READS) or any(r['label'].split('-', 1)[1] != label
                for (label, cap), r in zip(SNAPSHOT_READS, records)):
            raise ValueError('fixed snapshot command correspondence differs')
        sizes = {label: r['stdout']['bytes'] for (label, cap), r in zip(SNAPSHOT_READS, records)}
        self.samples.append(sizes)
        return dict(host=before, qemu=self.qemu, topology=topology, markerPins=pins,
                    bridgeNetfilter=values, nft=native, nftSha256=digest(native), filter=table, filterSummary=filter_summary(table), forwardCounters=counters,
                    readLengths=sizes)

    def require_budget(self, snapshots, writes, samples=()):
        sizes = [*self.samples, *samples]
        plan = reader_projection(sizes, self.reader.bytes, snapshots, writes)
        self.report.setdefault('readerBudgetPlans', []).append(plan); self.save()
        if not plan['sufficient']: raise ValueError('observed snapshot/raw reserves insufficient before mutation')

    def write(self, action, bridge, comment, baseline):
        current = self.snapshot()
        same_context(current, baseline)
        rows = own_rows(current['filter'], comment)
        nft_own_rows(current['nft'],current['filter'],comment)
        wanted = ['-A', 'FORWARD', *rule(bridge, comment)]
        if action == 'insert':
            if (wanted in rows or protected(current['filter'], comment) != baseline['filter']
                    or nft_protected(current['nft'],current['filter'],comment) != baseline['nft']):
                raise ValueError('enable concurrent/protected firewall drift or existing owned rule')
            args = ['-w', '5', '-t', 'filter', '-I', 'FORWARD', '1', *rule(bridge, comment)]
        else:
            if wanted not in rows: return False
            args = ['-w', '5', '-t', 'filter', '-D', 'FORWARD', *rule(bridge, comment)]
        position = BRIDGES.index(bridge)
        remaining = len(BRIDGES)-position if action == 'insert' else position+1
        self.require_budget(2*remaining, remaining, [baseline['readLengths'], current['readLengths']])
        row = dict(action=action, bridge=bridge, argv=args, attempted=True, commandComplete=False)
        self.report['journal'].append(row); self.save()
        self.guard()
        self.command(action+'-'+bridge, 'iptables', args, 4096)
        row['commandComplete'] = True; self.save()
        after = self.snapshot(); same_context(after, baseline)
        if protected(after['filter'], comment) != protected(current['filter'], comment):
            raise ValueError('protected firewall changed during exact rule mutation')
        expected = [r for r in rows if r != wanted] + ([wanted] if action == 'insert' else [])
        if sorted(own_rows(after['filter'], comment)) != sorted(expected):
            raise ValueError('exact rule mutation not verified')
        nft_mutation(current,after,comment,bridge,action)
        row['verified'] = True; self.save()
        return True


def same_context(current, before):
    for key in ('host', 'qemu', 'topology', 'markerPins', 'bridgeNetfilter'):
        if current[key] != before[key]: raise ValueError('owned bridge/host context drift: '+key)


def restore_attempt(operation, proof, baseline, comment):
    journal = proof.get('journal')
    if (proof.get('phase') != 'enable' or type(journal) is not list or not 1 <= len(journal) <= len(BRIDGES)
            or [r.get('bridge') for r in journal] != list(BRIDGES[:len(journal)])
            or any(r.get('action') != 'insert'
                   or r.get('argv') != ['-w', '5', '-t', 'filter', '-I', 'FORWARD', '1', *rule(r['bridge'], comment)]
                   or r.get('attempted') is not True for r in journal)):
        raise ValueError('restore requires the exact bounded attempted insert prefix')
    attempted = {r['bridge'] for r in journal}
    if any(row[3] not in attempted for row in own_rows(baseline['filter'], comment)):
        raise ValueError('owned-looking rule has no insertion attempt')
    for bridge in reversed(BRIDGES):
        if bridge in attempted: operation.write('delete', bridge, comment, baseline)


def candidate_bridges(plan):
    """Names come only from the exact declared MULTI/MIXED plan."""
    from load_topology import topology
    if (type(plan) is not dict or plan.get('variant') not in ('multi', 'mixed')
            or plan != topology(plan['variant']) or plan['expected']['wan'] != 500
            or plan['expected']['lan'] != 1000):
        raise ValueError('candidate bridge exact MULTI/MIXED plan required')
    roots = [lan['bridge'] for lan in plan['lans']]
    leaves = []
    for lan in plan['lans']:
        for slot in range(0, len(lan['clients']), 300):
            leaves.append('bmr-t'+lan['name'][-1]+'l'+str(slot//300+1))
    result = tuple(roots+leaves)
    if len(result) != (6 if plan['variant'] == 'multi' else 7) or len(set(result)) != len(result):
        raise ValueError('candidate bridge set is not the exact six/seven')
    return result


def candidate_core(plan):
    """An unshared instance preserves the original tool's four-bridge globals."""
    import importlib.util
    spec = importlib.util.spec_from_file_location('_candidate_host_bridge_core', RIG/'host-bridge-firewall.py')
    core = importlib.util.module_from_spec(spec); spec.loader.exec_module(core)
    core.BRIDGES = candidate_bridges(plan)
    core.SELECTED_READS = tuple((kind+'-'+b, 2*1024**2) for b in core.BRIDGES
                               for kind in ('link-dev', 'link-master', 'addr-dev', 'addr-master')) + tuple(
                                   (kind+'-'+b, 16384) for b in ('bmr-lan', 'bmr-wan')
                                   for kind in ('parent-link', 'parent-addr')) + tuple(
                                       (kind+'-'+w['hostDevice'].replace('.','-'),16384) for w in plan['ordinaryWans']
                                       for kind in ('ordinary-link','ordinary-addr'))
    core.SNAPSHOT_READS = (*core.SELECTED_READS, ('nft', core.MAX_FILTER), ('filter', core.MAX_FILTER),
                          ('forward-counters', 256*1024),
                          *((label+'-closing', cap) for label, cap in core.SELECTED_READS))
    return core


def candidate_unambiguous(core, current, comment):
    """A foreign equivalent candidate rule is not an adoptable owned rule."""
    owned=core.own_rows(current['filter'], comment)
    native_owned=core.nft_own_rows(current['nft'], current['filter'], comment)
    forward=[r for r in current['filter'] if r[:2]==['-A','FORWARD']]
    native_forward=[w['rule'] for w in current['nft'] if w.get('rule',{}).get('family')=='ip'
                    and w['rule'].get('table')=='filter' and w['rule'].get('chain')=='FORWARD']
    if forward[:len(owned)]!=owned or native_forward[:len(native_owned)]!=[r for b,r in native_owned]:
        raise ValueError('candidate bridge exact leading owned rule order differs')
    for row in current['filter']:
        if row[:2] != ['-A','FORWARD']: continue
        for bridge in core.BRIDGES:
            wanted = ['-A','FORWARD',*core.rule(bridge,comment)]
            plain = wanted[:]
            at = plain.index('-m',plain.index('--physdev-is-bridged')+1)
            del plain[at:at+4]
            other = row[:]
            if '--comment' in other:
                index = other.index('--comment')
                if index < 2 or other[index-2:index] != ['-m','comment']:
                    raise ValueError('candidate bridge malformed foreign comment expression')
                del other[index-2:index+2]
            if other == plain and row != wanted:
                raise ValueError('candidate bridge foreign same-expression rule')


def candidate_before_link_cleanup(window):
    """No link teardown may hide an unclosed attempted firewall write."""
    if window is not None:
        window.restore()
        if window.report.get('restored') is not True:
            raise ValueError('candidate bridge restoration before link cleanup incomplete')


def candidate_ownership(plan, host, clients, state, links, addresses, ports, markers, namespaces):
    """Join real creator journals, full current state and exact physical selectors."""
    from topology_state import inventory_proof, kernel_proof
    bridges = candidate_bridges(plan)
    if (host.get('prepared') is not True or host.get('restored') is not False
            or host.get('namespace') is not None or host.get('variant') != plan['variant']
            or clients.get('prepared') is not True or clients.get('restored') is not False):
        raise ValueError('candidate bridge creator journals not ready')
    selected = state.get('clients')
    if (type(state.get('boot')) is not str or re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', state['boot']) is None
            or selected != inventory_proof(plan, state.get('infos', {}), state.get('sessions'),
                state.get('assignments', {}), state.get('bindings'), state.get('ordinary', {}), selected)
            or state.get('kernel') != kernel_proof(plan, state['sessions'], selected, state.get('state', {}))):
        raise ValueError('candidate bridge full current topology state differs')
    if (type(links) is not list or len(links) > 8192 or type(addresses) is not list
            or any(type(r) is not dict for r in links+addresses)):
        raise ValueError('candidate bridge physical inventory unread')
    by = {r.get('ifname'):r for r in links}
    if len(by) != len(links) or len({r.get('ifindex') for r in links}) != len(links):
        raise ValueError('candidate bridge duplicate link identity')
    rows = clients.get('clients')
    if (type(rows) is not list or len(rows) != 1000 or any(r.get('state') != 'ready' for r in rows)
            or [r.get('identity') for r in rows] != selected):
        raise ValueError('candidate bridge ready client journal differs')
    actions = host.get('actions')
    expected_actions = [x for l in plan['lans'] for x in ((l['bridge'],'bridge'),(l['hostVlan'],'vlan'))]
    if (type(actions) is not list or len(actions) != len(expected_actions)+len(plan['ordinaryWans'])
            or [(a.get('name'),a.get('linkKind')) for a in actions[:len(expected_actions)]] != expected_actions
            or any(a.get('kind') != 'link' or a.get('state') != 'created' for a in actions[:len(expected_actions)])):
        raise ValueError('candidate bridge created host prefix differs')
    for action, wan in zip(actions[len(expected_actions):],plan['ordinaryWans']):
        if (action.get('kind'),action.get('name'),action.get('state'),action.get('address'),action.get('prefix')) != (
                'address',wan['hostDevice'],'created',wan['gateway'],wan['prefix']):
            raise ValueError('candidate bridge ordinary host journal differs')
    aliases = {by.get(name,{}).get('ifalias') for name,kind in expected_actions}
    if len(aliases) != 1 or type(next(iter(aliases), None)) is not str or not next(iter(aliases)).startswith('bm-rig-topology:'):
        raise ValueError('candidate bridge host alias unread')
    # The exact tag is bound by the caller's HostTopology object and journal path.
    tag = host.get('candidateFirewallTag')
    if aliases != {tag}: raise ValueError('candidate bridge host alias differs')
    want = {lan['bridge']:{lan['hostVlan']} for lan in plan['lans']}
    leaves = {}
    identities = {}
    for entry in rows:
        row = entry['identity']; lan = next(l for l in plan['lans'] if l['name'] == row.get('lan'))
        ident = client_identity(row,ipaddress.ip_interface(lan['gateway']+'/'+str(lan['prefix'])),lan)
        if any(row.get(k) != v for k,v in ident.items()) or ident['namespace'] in identities:
            raise ValueError('candidate bridge client plan identity differs')
        identities[ident['namespace']] = ident
        want.setdefault(ident['bridge'],{ident['downlink']}).add(ident['veth'])
        want[ident['rootBridge']].add(ident['uplink'])
        leaf = {k:dict(name=ident[k],index=by.get(ident[k],{}).get('ifindex'))
                for k in ('bridge','uplink','downlink')}
        leaf['rootBridge'] = ident['rootBridge']; leaves[ident['bridge']] = leaf
        if markers.get(ident['namespace']) != dict(identity=ident,state='ready'):
            raise ValueError('candidate bridge exact client marker differs')
        if (by.get(ident['veth'],{}).get('ifindex') != entry.get('hostIndex')
                or type(entry.get('hostIndex')) is not int or entry['hostIndex'] <= 0
                or type(entry.get('clientIndex')) is not int or entry['clientIndex'] <= 0):
            raise ValueError('candidate bridge journal veth index differs')
        live = namespaces.get(ident['namespace'],{})
        live_links = live.get('links',[]); inside = {r.get('ifname'):r for r in live_links}
        addr = live.get('addresses',[]); routes = live.get('routes',[])
        if (len(inside) != len(live_links) or set(inside) != {'lo','eth0'} or live.get('pids') != ''
                or inside['eth0'].get('ifindex') != entry['clientIndex']
                or inside['eth0'].get('address') != ident['mac'] or 'UP' not in inside['eth0'].get('flags',[])
                or inside['eth0'].get('linkinfo',{}).get('info_kind') != 'veth'
                or inside['eth0'].get('link_index') != entry['hostIndex']
                or by[ident['veth']].get('link_index') != entry['clientIndex']
                or len(addr)!=1 or addr[0].get('ifname')!='eth0' or addr[0].get('ifindex')!=entry['clientIndex']
                or [(a.get('local'),a.get('prefixlen')) for r in addr for a in r.get('addr_info',[])
                    if a.get('family') == 'inet'] != [(ident['ip'],ident['prefix'])]
                or len(routes) != 1 or routes[0].get('dst')!='default'
                or routes[0].get('gateway') != ident['gateway'] or routes[0].get('dev') != 'eth0'):
            raise ValueError('candidate bridge namespace link/address/route/process differs')
    if clients.get('leaves') != leaves or set(namespaces) != set(identities) or set(markers)!=set(leaves)|set(identities):
        raise ValueError('candidate bridge full leaf/namespace membership differs')
    if set(want) != set(bridges) or set(ports) != set(bridges):
        raise ValueError('candidate bridge full bridge membership differs')
    expected_names = set(bridges) | {'bmr-lan','bmr-wan'} | set().union(*want.values()) | {w['hostDevice'] for w in plan['ordinaryWans']}
    if set(by) != expected_names: raise ValueError('candidate bridge exact selected link set differs')
    kept = {}
    for bridge, members in want.items():
        if by[bridge].get('linkinfo',{}).get('info_kind') != 'bridge' or sorted(ports[bridge]) != sorted(members):
            raise ValueError('candidate bridge complete port membership differs')
        for name in members:
            kind='vlan' if name in {l['hostVlan'] for l in plan['lans']} else 'veth'
            if by[name].get('master') != bridge or by[name].get('linkinfo',{}).get('info_kind') != kind:
                raise ValueError('candidate bridge port master differs')
    for parent in ('bmr-lan','bmr-wan'):
        old = host.get('parents',{}).get(parent,{})
        if (by[parent].get('ifindex') != old.get('ifindex') or by[parent].get('address') != old.get('address')
                or by[parent].get('linkinfo',{}).get('info_kind') != 'bridge'):
            raise ValueError('candidate bridge physical parent differs')
    for action in actions[:len(expected_actions)]:
        row = by[action['name']]
        if row.get('ifindex') != action.get('ifindex') or row.get('linkinfo',{}).get('info_kind') != action['linkKind']:
            raise ValueError('candidate bridge created alias/index/type differs')
    for lan in plan['lans']:
        row = by[lan['hostVlan']]
        if (row.get('link') != 'bmr-lan' or row.get('link_index',by['bmr-lan']['ifindex']) != by['bmr-lan']['ifindex']
                or row.get('linkinfo',{}).get('info_data',{}).get('id') != lan['vlan']):
            raise ValueError('candidate bridge VLAN parent/id differs')
    for bridge, leaf in leaves.items():
        if markers.get(bridge) != dict(identity={k:leaf[k]['name'] for k in ('bridge','uplink','downlink')} |
                                        {'rootBridge':leaf['rootBridge']},state='ready'):
            raise ValueError('candidate bridge exact leaf marker differs')
        up, down = by[leaf['uplink']['name']], by[leaf['downlink']['name']]
        if (up.get('linkinfo',{}).get('info_kind') != 'veth' or down.get('linkinfo',{}).get('info_kind') != 'veth'):
            raise ValueError('candidate bridge same-namespace reciprocal leaf differs')
        for endpoint, peer in ((up, down), (down, up)):
            if ('link_netnsid' in endpoint
                    or not any(key in endpoint for key in ('link', 'link_index'))
                    or ('link' in endpoint and (type(endpoint['link']) is not str
                                               or endpoint['link'] != peer['ifname']))
                    or ('link_index' in endpoint and (type(endpoint['link_index']) is not int
                                                     or endpoint['link_index'] != peer['ifindex']))):
                raise ValueError('candidate bridge same-namespace reciprocal leaf differs')
    for action,wan in zip(actions[len(expected_actions):],plan['ordinaryWans']):
        row=by[wan['hostDevice']]
        if (row.get('ifindex')!=action.get('ifindex') or row.get('link')!='bmr-wan'
                or row.get('link_index',by['bmr-wan']['ifindex'])!=by['bmr-wan']['ifindex']
                or row.get('linkinfo',{}).get('info_kind')!='vlan'
                or row.get('linkinfo',{}).get('info_data',{}).get('id')!=int(wan['hostDevice'].rsplit('.',1)[1])):
            raise ValueError('candidate bridge ordinary VLAN identity differs')
    by_addr = {r.get('ifname'):r for r in addresses}
    if len(by_addr) != len(addresses) or set(by_addr) != expected_names:
        raise ValueError('candidate bridge address selector membership differs')
    for name,row in by.items():
        kept[name] = link_stamp(row)
        expected=[(w['gateway'],w['prefix']) for w in plan['ordinaryWans'] if w['hostDevice']==name]
        if (by_addr[name].get('ifindex') != row['ifindex']
                or [(a.get('local'),a.get('prefixlen')) for a in by_addr[name].get('addr_info',[]) if a.get('family')=='inet']!=expected):
            raise ValueError('candidate bridge address-free identity differs')
    return dict(links=kept,ports={b:sorted(v) for b,v in want.items()},namespaces=namespaces)


class CandidateBridgeWindow:
    """Controller-held lease; two bounded transactions, no independent target lock."""
    def __init__(self, profile, plan, host, clients, state, lease, vm, directory, guard, state_reader, proof_paths,
                 *, lifecycle_budget=None, whole_deadline=None):
        scale_profile(profile)
        if os.geteuid() != 0: raise ValueError('candidate bridge root isolated host required')
        self.lifecycle_budget = None
        self.whole_deadline = None
        self.byte_limit = MAX_BYTES
        if lifecycle_budget is not None:
            from topology_phase_budget import validated_lifecycle_budget
            self.lifecycle_budget = validated_lifecycle_budget(lifecycle_budget)
            self.byte_limit = self.lifecycle_budget['toolEvidenceBytes']
            now = time.monotonic()
            if (type(whole_deadline) not in (int, float) or not math.isfinite(whole_deadline)
                    or not 0 < whole_deadline-now <= self.lifecycle_budget['wholeWindowSeconds']):
                raise ValueError('candidate bridge exact original whole deadline required')
            self.whole_deadline = whole_deadline
        elif whole_deadline is not None:
            raise ValueError('candidate bridge deadline requires explicit lifecycle budget')
        self.core = candidate_core(plan); self.bridges = self.core.BRIDGES
        self.profile,self.plan,self.host_owner,self.client_owner = profile,plan,host,clients
        self.state,self.lease,self.vm,self.external_guard,self.state_reader = state,lease,vm,guard,state_reader
        self.out = pathlib.Path(directory); self.out.mkdir(mode=0o700,parents=True,exist_ok=False)
        self.comment = 'bm-rig-bridge-'+secrets.token_hex(16)
        self.sources = source_hashes(); self.host = host_identity(); self.qemu = qemu_epoch(profile)
        self.profile_pin = read_file(profile['profilePath'],16384)[1]
        self.host_pin = read_file(host.path,2*1024**2)[1]
        self.clients_pin = read_file(clients.directory/'ownership.json',2*1024**2)[1]
        if any(pin['identity']['uid']!=0 or pathlib.Path(pin['path']).lstat().st_nlink!=1
               for pin in (self.host_pin,self.clients_pin)):
            raise ValueError('candidate bridge creator journal owner/link count')
        self.host_journal = dict(host.report,candidateFirewallTag=host.tag)
        self.clients_journal = clients.report
        if set(proof_paths)!={l['name'] for l in plan['lans'] if l['dhcpClients']}:
            raise ValueError('candidate bridge exact candidate ACK input membership')
        self.proof_pins={}
        for name,path in proof_paths.items():
            body,pin=read_file(path,8*1024**2)
            if decode(body)!=state_reader.proofs[name]:raise ValueError('candidate bridge ACK body correspondence')
            self.proof_pins[name]=pin
        self.proof_digest=digest(state_reader.proofs)
        self.marker_pins = {}; self.netns_pins = {}; self.namespaces = {}
        self.providers = None
        self.report = dict(schema=1,case='candidate-topology-host-firewall',bridges=list(self.bridges),comment=self.comment,
            applied=False,active=False,restored=False,complete=False,journal=[],opening=None,closing=None,
            persistent=False,globalPolicyMutationRequested=False,dockerChainMutationRequested=False,sysctlMutationRequested=False,
            sourceHashes=self.sources,hostJournal=self.host_pin,clientJournal=self.clients_pin,candidateACKInputs=self.proof_pins)
        self.save()

    def save(self): save_report(self.out/'result.json',self.report, maximum=getattr(self, 'byte_limit', MAX_BYTES))

    def netns_stamp(self, name):
        root = pathlib.Path('/var/run/netns').resolve(strict=True)
        if root.stat().st_uid != 0 or not root.is_dir(): raise ValueError('candidate bridge namespace directory owner/type')
        root_stat=root.lstat()
        root_stamp={k:getattr(root_stat,k) for k in ('st_dev','st_ino','st_mode','st_uid','st_gid')}
        if hasattr(self,'netns_root') and self.netns_root!=root_stamp:
            raise ValueError('candidate bridge namespace directory identity drift')
        self.netns_root=root_stamp
        path = root/name; s = path.lstat()
        if not stat.S_ISREG(s.st_mode) or s.st_uid != 0 or s.st_nlink != 1:
            raise ValueError('candidate bridge namespace handle owner/type')
        if {k:getattr(root.lstat(),k) for k in root_stamp}!=root_stamp:
            raise ValueError('candidate bridge namespace directory changed during handle read')
        return dict(path=str(path),dev=s.st_dev,ino=s.st_ino,mode=s.st_mode,uid=s.st_uid,gid=s.st_gid)

    def begin(self, phase):
        selected = None
        if getattr(self, 'lifecycle_budget', None) is not None:
            from topology_phase_budget import active_phase, validated_lifecycle_budget
            budget = validated_lifecycle_budget(self.lifecycle_budget)
            self.byte_limit = budget['toolEvidenceBytes']
            if phase not in ('opening', 'closing'):
                raise ValueError('candidate bridge exact transaction phase required')
            active = active_phase()
            expected = 'prepare' if phase == 'opening' else 'restore'
            if active is None or active.name != expected:
                raise ValueError('candidate bridge matching active phase required')
            seconds = budget['prepare']['candidateHOSTOpening'] if phase == 'opening' else budget['restore']['candidateHOSTClosing']
            active.admit(seconds)
            now = time.monotonic()
            if self.whole_deadline-now < seconds:
                raise TimeoutError('candidate bridge original whole transaction reserve unavailable')
            selected = dict(policySeconds=seconds, evidenceBytes=getattr(self, 'byte_limit', MAX_BYTES), phase=expected, phaseDeadlineMonotonic=active.deadline,
                            wholeDeadlineMonotonic=self.whole_deadline)
        directory = self.out/phase; directory.mkdir(mode=0o700)
        self.reader = self.core.Commands(directory) if selected is None else self.core.Commands(
            directory, seconds=selected['policySeconds'], byte_limit=getattr(self, 'byte_limit', MAX_BYTES))
        if selected is not None:
            self.reader.deadline = min(self.reader.deadline, selected['phaseDeadlineMonotonic'], self.whole_deadline)
            selected.update(startedMonotonic=self.reader.started, deadlineMonotonic=self.reader.deadline,
                            policyKind='selected bounded transaction refusal policy; no measured fit guarantee')
        self.ordinal = 0; self.samples = []
        self.guest_cost=0;self.guest_seconds=0;self.snapshot_seconds=0
        self.transaction = dict(phase=phase,complete=False,journal=[],budgetPlans=[],startedAt=dt.datetime.now(dt.timezone.utc).isoformat())
        if selected is not None: self.transaction['readerBudget'] = selected
        self.report[phase] = self.transaction; self.phase = phase; self.save()

    def command(self, label, tool, args, cap=MAX_FILTER):
        self.ordinal += 1
        return self.reader.read(f'{self.ordinal:05d}-{label}',[self.reader.tool(tool),*args],cap)

    def guard(self):
        verify_target_lock(self.profile,self.lease)
        if time.monotonic() >= self.reader.deadline: raise TimeoutError('candidate bridge transaction deadline')
        self.external_guard('candidate-host-'+self.phase+'-'+str(self.ordinal))
        if (source_hashes() != self.sources or host_identity() != self.host or qemu_epoch(self.profile) != self.qemu
                or read_file(self.profile['profilePath'],16384)[1] != self.profile_pin
                or read_file(self.host_pin['path'],2*1024**2)[1] != self.host_pin
                or read_file(self.clients_pin['path'],2*1024**2)[1] != self.clients_pin):
            raise ValueError('candidate bridge source/input/host/QEMU drift')
        if digest(self.state_reader.proofs)!=self.proof_digest or any(read_file(p['path'],8*1024**2)[1]!=p for p in self.proof_pins.values()):
            raise ValueError('candidate bridge candidate ACK input drift')
        for name,pin in self.marker_pins.items():
            if read_file(pin['path'],16384)[1] != pin or pathlib.Path(pin['path']).lstat().st_nlink != 1:
                raise ValueError('candidate bridge marker drift')
        for name,pin in self.netns_pins.items():
            if self.netns_stamp(name) != pin: raise ValueError('candidate bridge namespace handle drift')
        for name in ('ip','iptables','iptables-save','nft'): self.reader.tool(name)
        if self.providers is None:self.providers={k:dict(v) for k,v in self.reader.tools.items()}
        if self.reader.tools!=self.providers:raise ValueError('candidate bridge opening/closing provider drift')
        cap = 256*1024
        if self.reader.bytes+cap+MAX_STDERR > getattr(self, 'byte_limit', MAX_BYTES): raise ValueError('candidate bridge guest guard reserve')
        started=time.monotonic()
        label = 'candidate-fw-'+self.phase+'-'+str(self.ordinal)+'-'+str(len(self.vm.report.get('runs',[])))
        command = '/bin/cat /proc/sys/kernel/hostname /proc/sys/kernel/random/boot_id; date +%s'
        for lan in self.plan['lans']:
            if lan['dhcpClients']: command += '; printf "\\nBM_LAN_'+lan['name']+'\\n"; head -c 131073 '+shlex.quote(lan['leaseFile'])
        raw = self.vm.run(label,command,expected=None,timeout=min(25,max(.001,self.reader.deadline-time.monotonic())))
        self.reader.bytes += len(raw.stdout)+len(raw.stderr)
        self.guest_cost=max(self.guest_cost,len(raw.stdout)+len(raw.stderr))
        self.guest_seconds=max(self.guest_seconds,time.monotonic()-started)
        if raw.returncode or raw.stderr or len(raw.stdout)>cap: raise ValueError('candidate bridge guest identity/lease read incomplete')
        text = raw.stdout.decode('utf-8','strict'); first,*parts = text.split('\nBM_LAN_')
        values = first.splitlines()
        if len(values)!=3 or values[:2] != ['bm-scale-s500',self.state['boot']] or not values[2].isdigit():
            raise ValueError('candidate bridge guest identity/boot/time drift')
        from dhcp_wire import active_leases, verified_clients
        expected_lans = [l for l in self.plan['lans'] if l['dhcpClients']]
        if len(parts) != len(expected_lans): raise ValueError('candidate bridge full lease guard membership')
        for part,lan in zip(parts,expected_lans):
            name,body = part.split('\n',1)
            if name != lan['name'] or len(body.encode())>131072: raise ValueError('candidate bridge bounded lease guard differs')
            ready = verified_clients(self.state_reader.proofs[lan['name']],ipaddress.ip_interface(lan['gateway']+'/'+str(lan['prefix'])),
                                     self.state['boot'],lan['dhcpClients'],active_leases(body,int(values[2])))
            if {(r['mac'],r['ip']) for r in ready} != {(r['mac'],r['ip']) for r in self.state['clients'] if r['lan']==lan['name']}:
                raise ValueError('candidate bridge current DHCP client set differs')
        if time.monotonic() >= self.reader.deadline: raise TimeoutError('candidate bridge guest guard deadline')

    def current_state(self, closing=False):
        """The original complete reader is fresh at both transaction bookends."""
        import runpy
        scope=runpy.run_path(str(RIG/'backend-window.py'))['measurement_process_scope']
        self.guard();first=len(self.vm.report['runs']);started=time.monotonic()
        remaining=self.reader.deadline-started
        if remaining<=0:raise TimeoutError('candidate bridge current state deadline')
        if closing and self.reader.bytes+self.state_cost+8*1024**2+MAX_STDERR>getattr(self, 'byte_limit', MAX_BYTES):
            raise ValueError('candidate bridge closing full state reserve')
        try:
            with scope(remaining,'scale',cleanup_seconds=5):
                current=self.state_reader._read('candidate-host-'+self.phase+('-state-closing' if closing else '-state-opening'))
        finally:
            size=0
            for row in self.vm.report['runs'][first:]:
                for channel in ('stdout','stderr'):
                    body,pin=read_file(self.vm.out/(row['file']+'.'+channel),8*1024**2)
                    if row.get(channel+'Sha256')!=pin['sha256']:
                        raise ValueError('candidate bridge full state raw correspondence')
                    size+=len(body)
            self.reader.bytes+=size
            self.state_cost=max(getattr(self,'state_cost',0),size)
            self.state_seconds=max(getattr(self,'state_seconds',0),time.monotonic()-started)
            if self.reader.bytes>getattr(self, 'byte_limit', MAX_BYTES):raise ValueError('candidate bridge full state cumulative cap')
        if any(current[k]!=self.state[k] for k in ('boot','clients','kernel','state')):
            raise ValueError('candidate bridge full current topology drift')
        self.transaction.setdefault('currentStates',[]).append(dict(closing=closing,sha256=digest(current),rawBytes=size))
        self.guard()

    def census(self):
        self.guard(); started=time.monotonic(); sizes=[]; namespaces={}; markers={}
        names=[*self.client_owner.report['leaves'],*(r['identity']['namespace'] for r in self.clients_journal['clients'])]
        if sorted(p.name for p in self.client_owner.directory.iterdir())!=sorted(['ownership.json',*(n+'.json' for n in names)]):
            raise ValueError('candidate bridge full creator marker directory differs')
        for name in names:
            body,pin=read_file(self.client_owner.directory/(name+'.json'),16384)
            if pin['identity']['uid'] != 0 or pathlib.Path(pin['path']).lstat().st_nlink != 1:
                raise ValueError('candidate bridge marker owner/link count')
            markers[name]=decode(body)
            if name in self.marker_pins and self.marker_pins[name]!=pin: raise ValueError('candidate bridge marker census drift')
            self.marker_pins[name]=pin
        for entry in self.clients_journal['clients']:
            name=entry['identity']['namespace']; pin=self.netns_stamp(name)
            if name in self.netns_pins and self.netns_pins[name]!=pin: raise ValueError('candidate bridge namespace census drift')
            self.netns_pins[name]=pin; values={}
            for key,args in [('links',['-n',name,'-d','-j','link','show']),
                             ('addresses',['-n',name,'-j','-4','addr','show','dev','eth0']),
                             ('routes',['-n',name,'-j','-4','route','show','default']),
                             ('pids',['netns','pids',name])]:
                body=self.command('ns-'+key+'-'+name,'ip',args,16384);sizes.append(len(body))
                values[key]=body.decode().strip() if key=='pids' else decode(body)
            namespaces[name]=values
        self.namespaces=namespaces;self.markers=markers
        self.census_cost=max(getattr(self,'census_cost',0),sum(sizes))
        self.census_seconds=max(getattr(self,'census_seconds',0),time.monotonic()-started)
        self.transaction['namespaceCensusSha256']=digest(namespaces)
        self.transaction['namespaceCalls']=len(sizes);self.transaction['namespaceBytes']=self.census_cost
        self.guard()

    def links(self, closing=False):
        suffix='-closing' if closing else ''; links=[]; addresses=[]
        for bridge in self.bridges:
            for kind,args in [('link-dev',['-d','-j','link','show','dev',bridge]),
                              ('link-master',['-d','-j','link','show','master',bridge]),
                              ('addr-dev',['-j','addr','show','dev',bridge]),
                              ('addr-master',['-j','addr','show','master',bridge])]:
                rows=decode(self.command(kind+'-'+bridge+suffix,'ip',args,2*1024**2))
                if type(rows) is not list: raise ValueError('candidate bridge selector schema')
                if kind in ('link-master','addr-master'):
                    if any(r.get('master')!=bridge for r in rows): raise ValueError('candidate bridge master selector ignored')
                elif len(rows)!=1 or rows[0].get('ifname')!=bridge: raise ValueError('candidate bridge dev selector ignored')
                (addresses if kind.startswith('addr-') else links).extend(rows)
        for name in ('bmr-lan','bmr-wan'):
            for kind,args in [('parent-link',['-d','-j','link','show','dev',name]),('parent-addr',['-j','addr','show','dev',name])]:
                rows=decode(self.command(kind+'-'+name+suffix,'ip',args,16384))
                if type(rows) is not list or len(rows)!=1 or rows[0].get('ifname')!=name:
                    raise ValueError('candidate bridge exact parent selector differs')
                (links if kind=='parent-link' else addresses).extend(rows)
        for wan in self.plan['ordinaryWans']:
            name=wan['hostDevice']
            for kind,args in [('ordinary-link',['-d','-j','link','show','dev',name]),('ordinary-addr',['-j','addr','show','dev',name])]:
                rows=decode(self.command(kind+'-'+name.replace('.','-')+suffix,'ip',args,16384))
                if type(rows) is not list or len(rows)!=1 or rows[0].get('ifname')!=name:
                    raise ValueError('candidate bridge exact ordinary selector differs')
                (links if kind=='ordinary-link' else addresses).extend(rows)
        return links,addresses

    def snapshot(self):
        self.guard(); start=time.monotonic(); record_start=len(self.reader.records)
        links,addresses=self.links(); ports={b:sorted(p.name for p in (SYS/b/'brif').iterdir()) for b in self.bridges}
        topology=candidate_ownership(self.plan,self.host_journal,self.clients_journal,self.state,
                                     links,addresses,ports,self.markers,self.namespaces)
        flags={str(p):p.read_text().strip() for p in [PROC/'sys/net/bridge/bridge-nf-call-iptables',
                   *(SYS/b/'bridge/nf_call_iptables' for b in (*BRIDGES,*self.bridges))]}
        if any(v not in ('0','1') for v in flags.values()): raise ValueError('candidate bridge netfilter flags unread')
        native=self.core.nft_state(self.command('nft','nft',['--json','--handle','list','ruleset']))
        table=self.core.filter_state(self.command('filter','iptables-save',['-t','filter']),native)
        candidate_unambiguous(self.core,dict(filter=table,nft=native),self.comment)
        counters=self.command('forward-counters','iptables',['-w','5','-t','filter','-nvL','FORWARD','--line-numbers'],256*1024).decode()
        last_links,last_addresses=self.links(True)
        last_ports={b:sorted(p.name for p in (SYS/b/'brif').iterdir()) for b in self.bridges}
        if candidate_ownership(self.plan,self.host_journal,self.clients_journal,self.state,
                              last_links,last_addresses,last_ports,self.markers,self.namespaces)!=topology:
            raise ValueError('candidate bridge physical snapshot closing drift')
        if any(pathlib.Path(p).read_text().strip()!=v for p,v in flags.items()): raise ValueError('candidate bridge netfilter drift')
        records=self.reader.records[record_start:]
        if len(records)!=len(self.core.SNAPSHOT_READS) or any(r['label'].split('-',1)[1]!=label
                for r,(label,cap) in zip(records,self.core.SNAPSHOT_READS)):
            raise ValueError('candidate bridge exact snapshot record membership')
        sizes={label:r['stdout']['bytes'] for r,(label,cap) in zip(records,self.core.SNAPSHOT_READS)}
        self.samples.append(sizes);self.snapshot_seconds=max(getattr(self,'snapshot_seconds',0),time.monotonic()-start)
        self.guard()
        return dict(host=self.host,qemu=self.qemu,topology=topology,markerPins=self.marker_pins.copy(),bridgeNetfilter=flags,
                    nft=native,filter=table,filterSummary=self.core.filter_summary(table),forwardCounters=counters,readLengths=sizes)

    def require_budget(self, snapshots, writes):
        from host_underlay import READ_SECONDS
        plan=self.core.reader_projection(self.samples,self.reader.bytes,snapshots,writes, byte_limit=getattr(self, 'byte_limit', MAX_BYTES))
        # One full closing namespace census and all future guest guards are
        # additionally reserved; none is hidden in the original four projection.
        guest_guards=4*snapshots+2*writes+2
        extra=self.census_cost+self.state_cost+guest_guards*self.guest_cost
        plan['projectedFinalBytes']+=extra
        plan['projectedPeakReservedBytes']+=extra+max(8*1024**2,256*1024,16384)+MAX_STDERR
        plan['closingNamespaceCalls']=4000;plan['closingNamespaceBytes']=self.census_cost
        plan['guestGuardsReserved']=guest_guards
        plan['guestGuardObservedMaxBytes']=self.guest_cost;plan['closingStateBytes']=self.state_cost
        plan['projectedObservedReadSeconds']=snapshots*self.snapshot_seconds+self.census_seconds+self.state_seconds+guest_guards*self.guest_seconds
        # Each remaining write uses the unchanged read-command deadline and
        # its existing bounded owned-child wait, not merely iptables -w 5.
        plan['writeCommandSeconds']=READ_SECONDS;plan['writeChildWaitSeconds']=1
        plan['writeSecondsReserved']=writes*(READ_SECONDS+1)
        plan['projectedSeconds']=plan['projectedObservedReadSeconds']+plan['writeSecondsReserved']
        plan['remainingSeconds']=self.reader.deadline-time.monotonic()
        plan['sufficient']=(plan['sufficient'] and plan['projectedFinalBytes']<=getattr(self, 'byte_limit', MAX_BYTES)
            and plan['projectedPeakReservedBytes']<=getattr(self, 'byte_limit', MAX_BYTES) and plan['projectedSeconds']<plan['remainingSeconds'])
        self.transaction['budgetPlans'].append(plan);self.save()
        if not plan['sufficient']: raise ValueError('candidate bridge observed read/time reserves insufficient before mutation')

    def write(self, action, bridge):
        if action not in ('insert','delete') or bridge not in self.bridges:
            raise ValueError('candidate bridge exact mutation selector required')
        h=self.core;current=self.snapshot();h.same_context(current,self.baseline)
        if (h.protected(current['filter'],self.comment)!=self.baseline['filter']
                or h.nft_protected(current['nft'],current['filter'],self.comment)!=self.baseline['nft']):
            raise ValueError('candidate bridge protected full native/filter drift')
        rows=h.own_rows(current['filter'],self.comment);h.nft_own_rows(current['nft'],current['filter'],self.comment)
        wanted=['-A','FORWARD',*h.rule(bridge,self.comment)]
        if action=='delete' and wanted not in rows:return False
        if action=='insert' and wanted in rows:raise ValueError('candidate bridge nonce rule already present')
        position=self.bridges.index(bridge);remaining=len(self.bridges)-position if action=='insert' else position+1
        self.require_budget(2*remaining,remaining)
        argv=['-w','5','-t','filter',*(['-I','FORWARD','1'] if action=='insert' else ['-D','FORWARD']),*h.rule(bridge,self.comment)]
        row=dict(action=action,bridge=bridge,argv=argv,attempted=True,commandComplete=False)
        self.transaction['journal'].append(row)
        if action=='insert':self.report['journal'].append(row)
        self.save();self.guard();self.command(action+'-'+bridge,'iptables',argv,4096)
        row['commandComplete']=True;self.save();after=self.snapshot();h.same_context(after,self.baseline)
        h.nft_mutation(current,after,self.comment,bridge,action)
        expected=[r for r in rows if r!=wanted]+([wanted] if action=='insert' else [])
        if sorted(h.own_rows(after['filter'],self.comment))!=sorted(expected):raise ValueError('candidate bridge exact mutation differs')
        row['verified']=True;self.save();return True

    def finish(self):
        try:
            for name in tuple(self.reader.tools):self.reader.tool(name)
            self.transaction['executableProvidersUnchanged']=True
        except (Exception,KeyboardInterrupt) as error:
            self.transaction['executableProvidersUnchanged']=False;self.transaction['providerError']=str(error)
        self.transaction['commands']=self.reader.records;self.transaction['executables']=self.reader.tools
        self.transaction['ownedChildClosure']=self.reader.close()
        try:self.transaction['sourceUnchanged']=source_hashes()==self.sources
        except (Exception,KeyboardInterrupt) as error:
            self.transaction['sourceUnchanged']=False;self.transaction['sourceError']=str(error)
        self.transaction['complete']=(self.transaction['complete'] and self.transaction['sourceUnchanged']
            and self.transaction['executableProvidersUnchanged'] and self.transaction['ownedChildClosure']['stopped'])
        self.transaction['finishedAt']=dt.datetime.now(dt.timezone.utc).isoformat();self.save()

    def enable(self):
        self.begin('opening')
        try:
            self.current_state();self.census();self.baseline=self.snapshot()
            self.core.own_rows(self.baseline['filter'],self.comment)
            if self.core.nft_own_rows(self.baseline['nft'],self.baseline['filter'],self.comment):
                raise ValueError('candidate bridge fresh nonce already present')
            self.report['precommit']=dict(baseline=self.baseline,host=self.host,qemu=self.qemu,guestBoot=self.state['boot'],
                bridges=list(self.bridges),insertOrder=list(self.bridges),restoreOrder=list(reversed(self.bridges)),
                exactRules=[self.core.rule(b,self.comment) for b in self.bridges],markerPins=self.marker_pins,namespacePins=self.netns_pins)
            self.save();self.require_budget(2*len(self.bridges)+1,len(self.bridges))
            for bridge in self.bridges:self.write('insert',bridge)
            self.current_state(True);self.census()
            after=self.snapshot();self.core.same_context(after,self.baseline)
            if len(self.core.own_rows(after['filter'],self.comment))!=len(self.bridges):raise ValueError('candidate bridge complete active set missing')
            self.transaction.update(after=after,complete=True);self.report.update(applied=True,active=True)
        except (Exception,KeyboardInterrupt) as error:
            self.transaction['error']=type(error).__name__+': '+str(error);raise
        finally:self.finish()
        if not self.transaction['complete']:raise ValueError('candidate bridge opening/owned child closure incomplete')

    def restore(self):
        if self.report.get('opening',{}).get('ownedChildClosure',{}).get('stopped') is not True:
            raise ValueError('candidate bridge opening child closure not proved')
        if not self.report['journal']:
            if self.report.get('opening',{}).get('ownedChildClosure',{}).get('stopped') is not True:
                raise ValueError('candidate bridge opening child closure not proved')
            self.report.update(restored=True,active=False,restoreUnnecessaryNoWriteAttempted=True);self.save();return
        journal=self.report['journal']
        if ([r.get('bridge') for r in journal]!=list(self.bridges[:len(journal)])
                or any(r.get('action')!='insert' or r.get('attempted') is not True or r.get('argv')!=
                    ['-w','5','-t','filter','-I','FORWARD','1',*self.core.rule(r['bridge'],self.comment)] for r in journal)):
            raise ValueError('candidate bridge exact attempted insert prefix required')
        self.begin('closing')
        try:
            self.current_state();self.census();current=self.snapshot();self.core.same_context(current,self.baseline)
            if any(r[3] not in {j['bridge'] for j in journal} for r in self.core.own_rows(current['filter'],self.comment)):
                raise ValueError('candidate bridge own row lacks an insertion attempt')
            self.require_budget(2*len(self.bridges)+1,len(self.bridges))
            for row in reversed(journal):self.write('delete',row['bridge'])
            self.current_state(True);self.census();after=self.snapshot();self.core.same_context(after,self.baseline)
            if after['filter']!=self.baseline['filter'] or after['nft']!=self.baseline['nft']:
                raise ValueError('candidate bridge original full firewall not restored')
            self.transaction.update(after=after,complete=True)
        except (Exception,KeyboardInterrupt) as error:
            self.transaction['error']=type(error).__name__+': '+str(error);raise
        finally:self.finish()
        if not self.transaction['complete']:raise ValueError('candidate bridge closing/owned child closure incomplete')
        self.report.update(restored=True,active=False,protectedFirewallUnchanged=True,
                           protectedNativeFirewallUnchanged=True,complete=self.report['opening']['complete']);self.save()




def validate_forwarding(value, profile, host):
    preparation = value.get('task') == 'TCP/UDP fixture preparation'
    if preparation and (value.get('prepared') is not True or value.get('complete') is not True
            or value.get('trafficAttempted') is not False or value.get('sourceClosingEqual') is not True
            or type(value.get('preparedClients')) is not int or value['preparedClients'] != 1000
            or value.get('results') != [] or value.get('observed') != [] or value.get('errors') != []
            or value.get('closingErrors', []) != []
            or 'listeners' in value
            or type(value.get('selected')) is not list or len(value['selected']) != 1000):
        raise ValueError('closed traffic-free fixture preparation required')
    if (value.get('task') not in ('TCP/UDP functional forwarding', 'TCP/UDP fixture preparation') or value.get('vm') != 'bm-scale-s500'
            or value.get('ssh') != '127.0.0.1:2222' or value.get('clients') != 1000
            or value.get('namespaceInventory') != str(pathlib.Path(profile['rigRoot'])/'work/transport-clients')
            or value.get('hostNeighbors', {}).get('complete') is not True
            or value['hostNeighbors']['before'].get('boot') != host['bootId']
            or value['hostNeighbors']['after'].get('boot') != host['bootId']
            or re.fullmatch(r'[0-9a-f-]{36}', value.get('guestBootId', '')) is None):
        raise ValueError('closed current-boot forwarding creation evidence differs')
    for name, sha in value.get('sourceSha256', {}).items():
        if name not in ('transport-vm.py', 'transport_clients.py', 'transport_client.py', 'dhcp_wire.py',
                        'peer_state.py', 'resource_limits.py', 'observe.py', 'elapsed_clock.py', 'host_neighbors.py'):
            raise ValueError('unexpected forwarding source provider')
        if hashlib.sha256((RIG/name).read_bytes()).hexdigest() != sha:
            raise ValueError('forwarding source provider differs')
    if len(value.get('sourceSha256', {})) != 9: raise ValueError('forwarding source providers incomplete')
    # Failed traffic is deliberately permitted only as creation evidence.
    # It is never promoted into a successful forwarding or ownership lifecycle.


REFERENCE_SECONDS = 2365
REFERENCE_HOST_SECONDS = 180
REFERENCE_ORACLE_SECONDS = 1800
REFERENCE_INVERSE_SECONDS = 185
REFERENCE_CLOSING_SECONDS = 20


def reference_deadline(whole_deadline, *, lifecycle_budget=None):
    """Use the original caller's absolute monotonic fence, never restart it."""
    maximum = 7200
    if lifecycle_budget is not None:
        from topology_phase_budget import validated_lifecycle_budget
        maximum = validated_lifecycle_budget(lifecycle_budget)['wholeWindowSeconds']
    now = time.monotonic()
    if (type(whole_deadline) not in (int, float) or not math.isfinite(whole_deadline)
            or not REFERENCE_SECONDS <= whole_deadline-now <= maximum):
        raise ValueError('reference permit requires sufficient original absolute whole-window deadline')
    return min(now+REFERENCE_SECONDS, whole_deadline)


class ReferenceBridgeWindow:
    """Four reference bridges under the topology owner's existing lease.

    This does not admit candidate creator journals or issue approval receipts.
    The owner supplies a fresh traffic-free full1000 proof for this guest boot.
    Both transactions retain the original Operation guards and attempted CAS.
    """
    def __init__(self, profile, directory, forwarding_path, lease, guard, *,
                 approved, deadline, whole_deadline, lifecycle_budget=None):
        maximum = 7200
        if lifecycle_budget is not None:
            from topology_phase_budget import validated_lifecycle_budget
            maximum = validated_lifecycle_budget(lifecycle_budget)['wholeWindowSeconds']
        now = time.monotonic()
        if (approved is not True or type(deadline) not in (int, float)
                or type(whole_deadline) not in (int, float)
                or not math.isfinite(deadline) or not math.isfinite(whole_deadline)
                or not 0 < deadline-now <= REFERENCE_SECONDS or deadline > whole_deadline
                or not 0 < whole_deadline-now <= maximum):
            raise ValueError('explicit reference permit scope and original finite deadlines required')
        scale_profile(profile)
        if os.geteuid() != 0: raise ValueError('root isolated host required')
        verify_target_lock(profile, lease); guard('reference-permit-opening')
        raw, self.forwarding_pin = read_file(forwarding_path, 8*1024**2)
        self.forwarding = decode(raw)
        if (self.forwarding.get('task') != 'TCP/UDP fixture preparation'
                or self.forwarding.get('existingClientsOnly') is not True):
            raise ValueError('fresh traffic-free full1000 reference preparation required')
        self.profile, self.lease, self.external_guard = profile, lease, guard
        self.deadline, self.whole_deadline = deadline, whole_deadline
        self.directory = pathlib.Path(directory)
        self.directory.mkdir(mode=0o700)
        self.report = dict(schema=1, scope='four owned reference bridges only', bridges=list(BRIDGES),
            complete=False, restored=False, active=False, enable=None, restore=None,
            forwardingProof=self.forwarding_pin, wholeDeadlineMonotonic=whole_deadline,
            deadlineMonotonic=deadline, trafficAcceptance=False, deathCleanupGuaranteed=False)
        self.opening = None
        self.operation = None
        self.save()

    def save(self): save_report(self.directory/'result.json', self.report)

    def remaining(self, needed):
        remaining = min(self.deadline, self.whole_deadline)-time.monotonic()
        if remaining < needed: raise TimeoutError('reference permit inverse/closing reserve unavailable')
        return remaining

    def _begin(self, phase):
        self.operation = None
        self.external_guard('reference-permit-'+phase)
        verify_target_lock(self.profile, self.lease)
        self.remaining(REFERENCE_HOST_SECONDS+REFERENCE_CLOSING_SECONDS)
        out = self.directory/phase; out.mkdir(mode=0o700)
        report = dict(schema=1, phase=phase, complete=False, active=False, applied=False,
            restored=False, journal=[], sourceUnchanged=False, forwardingProof=self.forwarding_pin)
        self.report[phase] = report; self.save()
        op = Operation(self.profile, out, report, self.forwarding, self.forwarding_pin, self.lease)
        self.operation = op
        reserve = REFERENCE_CLOSING_SECONDS
        if phase == 'enable': reserve += REFERENCE_ORACLE_SECONDS+REFERENCE_INVERSE_SECONDS
        op.reader.deadline = min(op.reader.deadline, self.deadline-reserve, self.whole_deadline-reserve)
        identity = (op.sources, op.profile_pin, op.host, op.qemu)
        if self.opening is None: self.opening = identity
        elif identity != self.opening: raise ValueError('reference source/provider/host/QEMU phase drift')
        report['toolHashes'] = op.sources
        validate_forwarding(self.forwarding, self.profile, op.host)
        self._guest(op)
        return op

    def _guest(self, op):
        remaining = min(60, op.reader.deadline-time.monotonic())
        if remaining <= 0: raise TimeoutError('reference guest identity phase deadline')
        values = op.vm.run('reference-host-guest-identity',
            '/bin/cat /proc/sys/kernel/hostname /proc/sys/kernel/random/boot_id',
            timeout=remaining).stdout.decode().splitlines()
        if (len(values) != 2 or values[0] != 'bm-scale-s500'
                or re.fullmatch(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', values[1]) is None
                or values[1] != self.forwarding['guestBootId']):
            raise ValueError('reference proof is not for the current guest boot')

    def _finish(self, op):
        report = op.report
        try:
            for name in tuple(op.reader.tools): op.reader.tool(name)
            report['executableProvidersUnchanged'] = True
        except BaseException as error:
            report.update(complete=False, executableProvidersUnchanged=False,
                          providerClosingError=type(error).__name__+': '+str(error))
        report['commands'] = op.reader.records
        report['executables'] = op.reader.tools
        report['ownedChildClosure'] = op.reader.close()
        report['sourceUnchanged'] = source_hashes() == op.sources
        report['writeAttempted'] = bool(report['journal'])
        report['finishedAt'] = dt.datetime.now(dt.timezone.utc).isoformat()
        report['complete'] = (report['complete'] and report['sourceUnchanged']
            and report['executableProvidersUnchanged'] and report['ownedChildClosure']['stopped'])
        op.save(); self.save()

    def enable(self):
        self.remaining(REFERENCE_HOST_SECONDS+REFERENCE_ORACLE_SECONDS+
                       REFERENCE_INVERSE_SECONDS+REFERENCE_CLOSING_SECONDS)
        op = None
        self.operation = None
        try:
            op = self._begin('enable')
            before = op.snapshot()
            comment = 'bm-rig-bridge-'+secrets.token_hex(16)
            rule(BRIDGES[0], comment)
            if own_rows(before['filter'], comment): raise ValueError('fresh reference nonce already present')
            nft_own_rows(before['nft'], before['filter'], comment)
            observed = op.snapshot(); same_context(observed, before)
            if observed['filter'] != before['filter'] or observed['nft'] != before['nft']:
                raise ValueError('reference observation firewall drift before enable')
            op.report.update(comment=comment, before=before,
                observation=dict(before=before, after=observed))
            self.save(); op.save()
            effective = all(before['bridgeNetfilter']['bridgeNF'] == '1'
                or before['bridgeNetfilter'][bridge] == '1' for bridge in BRIDGES)
            needed = before['filterSummary']['policies']['FORWARD'] == 'DROP' and effective
            op.report['needsTemporaryRules'] = needed
            if needed:
                op.require_budget(2*len(BRIDGES)+1, len(BRIDGES),
                    [before['readLengths'], observed['readLengths']])
                for bridge in BRIDGES:
                    self.remaining(REFERENCE_ORACLE_SECONDS+REFERENCE_INVERSE_SECONDS+REFERENCE_CLOSING_SECONDS)
                    op.write('insert', bridge, comment, before)
            after = op.snapshot(); same_context(after, before)
            if len(own_rows(after['filter'], comment)) != (len(BRIDGES) if needed else 0):
                raise ValueError('reference permit exact active rule count differs')
            if (protected(after['filter'], comment) != before['filter']
                    or nft_protected(after['nft'], after['filter'], comment) != before['nft']):
                raise ValueError('reference permit protected firewall drift')
            self._guest(op)
            op.report.update(after=after, complete=True, applied=needed, active=needed)
            self.report['active'] = needed
        except BaseException as error:
            op = op or self.operation
            if op is not None:
                op.report.update(complete=False, error=type(error).__name__+': '+str(error))
                if op.report['journal']: op.report['active'] = self.report['active'] = None
            raise
        finally:
            op = op or self.operation
            if op is not None: self._finish(op)
        if not op.report['complete']: raise ValueError('reference enable source/provider/child closure incomplete')

    def oracle_timeout(self):
        self.external_guard('reference-permit-before-oracle')
        self.remaining(REFERENCE_ORACLE_SECONDS+REFERENCE_INVERSE_SECONDS+REFERENCE_CLOSING_SECONDS)
        return REFERENCE_ORACLE_SECONDS

    def restore(self, *, oracle_closed):
        if type(oracle_closed) is not bool: raise ValueError('reference oracle closure must be explicit')
        enable = self.report['enable']
        if not oracle_closed or (enable is not None
                and enable.get('ownedChildClosure', {}).get('stopped') is not True):
            self.report.update(restored=False, active=None, cleanupPending=True,
                error='reference owned child closure unknown; do not race inverse')
            self.save(); raise ValueError(self.report['error'])
        if enable is None or (not enable['journal'] and not enable['complete']):
            self.report.update(restored=True, active=False, complete=bool(enable and enable['complete']),
                restoreUnnecessaryNoWriteAttempted=True)
            self.save(); return
        op = None
        self.operation = None
        try:
            self.remaining(REFERENCE_INVERSE_SECONDS+REFERENCE_CLOSING_SECONDS)
            op = self._begin('restore')
            before = op.snapshot(); same_context(before, enable['before'])
            comment = enable['comment']; op.report.update(comment=comment, before=before)
            if (protected(before['filter'], comment) != enable['before']['filter']
                    or nft_protected(before['nft'], before['filter'], comment) != enable['before']['nft']):
                raise ValueError('reference inverse protected baseline changed')
            if enable['journal']:
                op.require_budget(2*len(BRIDGES)+1, len(BRIDGES))
                restore_attempt(op, enable, before, comment)
            elif own_rows(before['filter'], comment):
                raise ValueError('reference unattempted owned rule appeared')
            after = op.snapshot(); same_context(after, before)
            if (own_rows(after['filter'], comment) or after['filter'] != enable['before']['filter']
                    or after['nft'] != enable['before']['nft']):
                raise ValueError('reference original full firewall not restored')
            self._guest(op)
            op.report.update(after=after, complete=True, restored=True, active=False,
                protectedFirewallUnchanged=True, protectedNativeFirewallUnchanged=True)
        except BaseException as error:
            op = op or self.operation
            self.report.update(restored=False, active=None, cleanupPending=True,
                error=type(error).__name__+': '+str(error))
            if op is not None: op.report.update(complete=False, error=self.report['error'])
            raise
        finally:
            op = op or self.operation
            if op is not None: self._finish(op)
        if not op.report['complete']: raise ValueError('reference inverse source/provider/child closure incomplete')
        self.report.update(restored=True, active=False, complete=enable['complete'], cleanupPending=False)
        self.save()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--phase', choices=('observe', 'enable', 'restore'), default='observe')
    for name in ('profile', 'out', 'forwarding-proof', 'forwarding-proof-sha256'):
        parser.add_argument('--'+name, required=True)
    parser.add_argument('--proof'); parser.add_argument('--proof-sha256')
    parser.add_argument('--shared-host-approved', action='store_true')
    args = parser.parse_args(); profile = load_profile(args.profile); scale_profile(profile)
    if os.geteuid() != 0: parser.error('root isolated WSL host required')
    if args.phase != 'observe' and (not args.shared_host_approved or not args.proof or not args.proof_sha256):
        parser.error('enable/restore require explicit shared-host approval and pinned preceding receipt')
    body, forwarding_pin = read_file(args.forwarding_proof, 8*1024**2)
    if forwarding_pin['sha256'] != args.forwarding_proof_sha256: parser.error('forwarding proof SHA differs')
    forwarding = decode(body)
    out = pathlib.Path(args.out).absolute()
    if out.is_relative_to(RIG.parent): parser.error('external evidence directory required')
    if any(p.is_symlink() for p in (out, *out.parents)): parser.error('output path alias')
    out.mkdir(parents=True, exist_ok=False, mode=0o700)
    report = dict(schema=1, phase=args.phase, complete=False, active=False, restored=False,
        applied=False, journal=[], persistent=False, rig='bm-scale-s500 — 127.0.0.1:2222',
        startedAt=dt.datetime.now(dt.timezone.utc).isoformat(), forwardingProof=forwarding_pin,
        trafficAcceptance=False, globalPolicyMutationRequested=False, dockerChainMutationRequested=False,
        sysctlMutationRequested=False, protectedFirewallUnchanged=None, sourceUnchanged=False)
    operation = None
    with target_lock(profile) as lease:
        try:
            operation = Operation(profile, out, report, forwarding, forwarding_pin, lease)
            report['toolHashes'] = operation.sources
            validate_forwarding(forwarding, profile, operation.host)
            current_boot = operation.vm.read('host-firewall-guest-identity', '/bin/cat /proc/sys/kernel/hostname /proc/sys/kernel/random/boot_id').decode().splitlines()
            if (len(current_boot) != 2 or current_boot[0] != 'bm-scale-s500'
                    or re.fullmatch(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', current_boot[1]) is None
                    or (args.phase != 'restore' and current_boot[1] != forwarding['guestBootId'])):
                raise ValueError('guest identity/boot differs')
            report['forwardingGuestBootId'] = forwarding['guestBootId']
            report['operationGuestBootId'] = current_boot[1]
            report['before'] = before = operation.snapshot()
            if args.phase == 'observe':
                report['comment'] = 'bm-rig-bridge-'+secrets.token_hex(16)
                if own_rows(before['filter'], report['comment']): raise ValueError('fresh nonce already present')
                nft_own_rows(before['nft'],before['filter'],report['comment'])
                effective = all(before['bridgeNetfilter']['bridgeNF'] == '1' or before['bridgeNetfilter'][b] == '1' for b in BRIDGES)
                report.update(requiresApproval=True, requiresBlockedPathReview=True,
                    needsTemporaryRules=before['filterSummary']['policies']['FORWARD'] == 'DROP' and effective,
                    complete=True)
            else:
                raw, proof_pin = read_file(args.proof, 32*1024**2)
                if proof_pin['sha256'] != args.proof_sha256: raise ValueError('preceding receipt SHA differs')
                proof = decode(raw); report['proof'] = proof_pin
                if proof.get('toolHashes') != operation.sources or proof.get('forwardingProof') != forwarding_pin:
                    raise ValueError('preceding source/creation proof differs')
                comment = proof.get('comment'); rule(BRIDGES[0], comment)
                report['comment'] = comment
                same_context(before, proof['before'])
                if args.phase == 'enable':
                    if (proof.get('phase') != 'observe' or proof.get('complete') is not True
                            or proof.get('sourceUnchanged') is not True or proof.get('applied') is not False
                            or proof.get('needsTemporaryRules') is not True
                            or before['filter'] != proof['before']['filter'] or before['nft'] != proof['before']['nft']
                            or own_rows(before['filter'], comment)):
                        raise ValueError('enable requires exact unapplied current observation')
                    operation.require_budget(2*len(BRIDGES)+1, len(BRIDGES), [proof['before']['readLengths'], proof['after']['readLengths']])
                    for bridge in BRIDGES: operation.write('insert', bridge, comment, before)
                    report.update(applied=True, active=True, complete=True)
                else:
                    operation.require_budget(2*len(BRIDGES)+1, len(BRIDGES))
                    restore_attempt(operation, proof, before, comment)
                    report.update(applied=bool(report['journal']), restored=True, complete=True)
            report['after'] = after = operation.snapshot(); same_context(after, before)
            comment = report['comment']; current_rows = own_rows(after['filter'], comment)
            if args.phase == 'enable' and len(current_rows) != len(BRIDGES): raise ValueError('four exact active rules required')
            if args.phase in ('observe', 'restore') and current_rows: raise ValueError('unexpected active owned rule')
            if protected(after['filter'], comment) != protected(before['filter'], comment):
                raise ValueError('protected firewall closing drift')
            if nft_protected(after['nft'],after['filter'],comment) != nft_protected(before['nft'],before['filter'],comment):
                raise ValueError('protected full native nft closing drift')
            report['protectedFirewallUnchanged'] = True
            report['protectedNativeFirewallUnchanged'] = True
            if operation.vm.read('host-firewall-guest-closing', '/bin/cat /proc/sys/kernel/hostname /proc/sys/kernel/random/boot_id').decode().splitlines() != current_boot:
                raise ValueError('guest identity/boot closing drift')
        except (Exception, KeyboardInterrupt) as error:
            report.update(complete=False, error=type(error).__name__+': '+str(error))
            if report['journal']: report['active'] = None  # An attempted command can have an uncertain outcome.
        finally:
            if operation is not None:
                try:
                    for name in tuple(operation.reader.tools): operation.reader.tool(name)
                    report['executableProvidersUnchanged'] = True
                except Exception as error:
                    report['executableProvidersUnchanged'] = False
                    report['providerClosingError'] = type(error).__name__+': '+str(error)
                report['commands'] = operation.reader.records
                report['executables'] = operation.reader.tools
                report['ownedChildClosure'] = operation.reader.close()
                report['sourceUnchanged'] = source_hashes() == operation.sources
                report['complete'] = (report['complete'] and report['sourceUnchanged']
                    and report['executableProvidersUnchanged'] and report['ownedChildClosure']['stopped'])
            report['finishedAt'] = dt.datetime.now(dt.timezone.utc).isoformat()
            report['writeAttempted'] = bool(report['journal'])
            save_report(out/'result.json', report)
    print(json.dumps({k: report.get(k) for k in ('complete', 'phase', 'active', 'restored', 'error')}))
    return 0 if report['complete'] else 1


if __name__ == '__main__': raise SystemExit(main())
