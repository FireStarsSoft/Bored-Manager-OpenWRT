"""Prove only harmless ordering of disjoint selectors at priority 20000.

Every rule, priority and the relative order of foreign rules must survive.
This is specific to the reference rig; unknown selectors fail closed.
"""
from collections import Counter
from ipaddress import IPv4Network
import re


def lines(text):
    return [' '.join(line.split()) for line in text.splitlines() if line.strip()]


def host(value):
    parsed = IPv4Network(value, strict=True)
    if parsed.prefixlen != 32:
        raise ValueError('only exact host selectors are eligible')
    return str(parsed.network_address)


def prove(before, after, routes_before, routes_after, client_ips):
    left, right = lines(before), lines(after)
    if Counter(left) != Counter(right):
        raise ValueError('rule multiset changed')
    if lines(routes_before) != lines(routes_after):
        raise ValueError('routes changed')
    if left == right:
        return {'exactOrder': True, 'ruleCount': len(left)}
    if not left or left[0] != '0: from all lookup local' or right[0] != left[0]:
        raise ValueError('priority-zero local lookup not first')
    selected = lambda values: [x for x in values if x.startswith('20000: ')]
    outside = lambda values: [x for x in values if not x.startswith('20000: ')]
    if outside(left) != outside(right) or lines(routes_before) != lines(routes_after):
        raise ValueError('other rule order or routes changed')
    def locals_in(text):
        result = set()
        for line in lines(text):
            words = line.split()
            if words[0] == 'local' and 'table' in words and words[words.index('table')+1] == 'local':
                route = IPv4Network(words[1], strict=True)
                if route.prefixlen == 32:
                    result.add(str(route.network_address))
        return result
    local_before, local_after = locals_in(routes_before), locals_in(routes_after)
    if local_before != local_after:
        raise ValueError('local host routes changed')
    clients = {host(x) for x in client_ips}
    sources, destinations = [], []
    for line in selected(left):
        source = re.fullmatch(r'20000: from ([0-9./]+) lookup ([0-9]+)', line)
        destination = re.fullmatch(r'20000: from all to ([0-9./]+) lookup ([0-9]+)', line)
        if source:
            ip = host(source[1])
            if ip not in clients:
                raise ValueError('source outside proved client set')
            sources.append(ip)
        elif destination:
            ip = host(destination[1])
            if ip not in local_before:
                raise ValueError('destination not shadowed by local table')
            destinations.append(ip)
        else:
            raise ValueError('unknown or overlapping selector shape')
    if len(sources) != len(set(sources)) or len(destinations) != len(set(destinations)):
        raise ValueError('ambiguous duplicate selectors')
    foreign = lambda values: [x for x in selected(values) if ' from all to ' in x]
    if foreign(left) != foreign(right):
        raise ValueError('foreign rule relative order changed')
    return {'exactOrder': False, 'ruleCount': len(left), 'priority': 20000,
            'distinctClientSources': len(sources), 'localShadowedDestinations': len(destinations),
            'foreignOrderUnchanged': True, 'otherPrioritiesUnchanged': True}
