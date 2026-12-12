"""Kernel capacity conditions shared by load preflight and measurement review."""
LIMIT_PATHS = {
    'conntrack_max': '/proc/sys/net/netfilter/nf_conntrack_max',
    **{'gc_thresh'+str(i): '/proc/sys/net/ipv4/neigh/default/gc_thresh'+str(i) for i in (1, 2, 3)},
}


def validate_limits(values, clients=None):
    if not isinstance(values, dict) or any(type(values.get(key)) is not int or values[key] <= 0 for key in LIMIT_PATHS):
        raise ValueError('kernel table limits were not completely read')
    if not values['gc_thresh1'] <= values['gc_thresh2'] <= values['gc_thresh3']:
        raise ValueError('neighbor thresholds are not ordered')
    # Minimum condition for this bounded functional test. Capacity advice may
    # recommend more headroom; this does not certify throughput or production.
    if clients is not None and (values['gc_thresh2'] < clients or values['gc_thresh3'] <= clients):
        raise ValueError('neighbor thresholds cannot hold all wire clients; review bmctl tune before load')
    return values


def read_limits(remote):
    raw = remote('cat ' + ' '.join(LIMIT_PATHS.values())).splitlines()
    if len(raw) != len(LIMIT_PATHS):
        raise ValueError('kernel table limits were not completely read')
    return validate_limits(dict(zip(LIMIT_PATHS, (int(value) for value in raw))))


def arp_overflows(text):
    """Sum the kernel's per-CPU table_fulls counter, never infer from log rate."""
    lines = text.splitlines()
    if not lines or 'table_fulls' not in lines[0].split():
        raise ValueError('ARP overflow counter was not read')
    header = lines[0].split()
    rows = [row.split() for row in lines[1:] if row.strip()]
    if not rows or any(len(row) != len(header) for row in rows):
        raise ValueError('ARP overflow counter is incomplete')
    return sum(int(row[header.index('table_fulls')], 16) for row in rows)
