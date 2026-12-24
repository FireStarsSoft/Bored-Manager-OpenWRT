"""Shared Linux IPv4 neighbor-table conditions for namespace-based test loads."""
import pathlib
import platform

KEYS = ('gc_thresh1','gc_thresh2','gc_thresh3')
SYS = pathlib.Path('/proc/sys/net/ipv4/neigh/default')
TARGET = dict(zip(KEYS, (2048,4096,8192)))


def values(): return {key:int((SYS/key).read_text()) for key in KEYS}


def ordered(value):
    if (set(value)!=set(KEYS) or any(type(v) is not int or v<=0 for v in value.values())
            or not value[KEYS[0]]<=value[KEYS[1]]<=value[KEYS[2]]):
        raise ValueError('unread or unordered host neighbor thresholds')
    return value


def counters(text):
    rows=[line.split() for line in text.splitlines() if line.strip()]
    names=('entries','forced_gc_runs','table_fulls','unresolved_discards')
    if len(rows)<2 or any(name not in rows[0] for name in names) or any(len(row)!=len(rows[0]) for row in rows[1:]):
        raise ValueError('incomplete host neighbor counters')
    columns={key:[int(row[rows[0].index(key)],16) for row in rows[1:]] for key in names}
    # entries is the same global gauge repeated per CPU, read at slightly
    # different instants. Never sum it as though it were a per-CPU counter.
    return dict(entriesMin=min(columns['entries']),entriesMax=max(columns['entries']),
                **{key:sum(columns[key]) for key in names if key!='entries'})


def snapshot():
    own=pathlib.Path('/proc/self/ns/net').stat().st_ino
    initial=pathlib.Path('/proc/1/ns/net').stat().st_ino
    if own!=initial: raise ValueError('host neighbor inspection requires the initial network namespace')
    return dict(boot=pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
        kernel=platform.release(),netNamespace=own,limits=ordered(values()),
        counters=counters(pathlib.Path('/proc/net/stat/arp_cache').read_text()))


def proposed(before):
    ordered(before)
    return ordered({key:max(before[key],TARGET[key]) for key in KEYS})


def compare(before, after):
    if any(before[key]!=after[key] for key in ['boot','kernel','netNamespace','limits']):
        raise ValueError('host boot/namespace/neighbor limits changed during observation')
    result={key:after['counters'][key]-before['counters'][key]
            for key in ['table_fulls','forced_gc_runs','unresolved_discards']}
    if any(value<0 for value in result.values()): raise ValueError('host neighbor counters decreased')
    return result


def preflight(state, clients):
    """Reserve a possible gateway neighbor per client plus 64 host entries.

    Existing client entries can be counted twice deliberately: this is a
    conservative lab prerequisite, not a router capacity estimate. The shared
    table must remain below the soft GC threshold with that reserve.
    """
    if type(clients) is not int or not 0<=clients<=1001:
        raise ValueError('host neighbor prerequisite requires 0..1001 clients')
    limits=ordered(state['limits']); entries=state['counters']['entriesMax']
    if type(entries) is not int or entries<0:
        raise ValueError('unread host neighbor entry count')
    required=entries+clients+64
    result=dict(observedEntries=entries,possibleClientEntries=clients,
                hostReserveEntries=64,requiredBelowGcThreshold2=required)
    if limits['gc_thresh2']<=required:
        raise ValueError(f'host neighbor headroom insufficient: gc_thresh2={limits["gc_thresh2"]}, '
                         f'need > {required} ({entries} observed + {clients} clients + 64 reserve); '
                         'review shared-host limits explicitly; no automatic changes')
    return result


class NeighborWatch:
    """Retain host conditions on successful and failed traffic runs, read-only."""
    def __init__(self, report, clients, save):
        self.row=dict(complete=False,clients=clients,
                      scope='shared host across namespaces; not attribution to the router')
        report['hostNeighbors']=self.row
        self.report=report
        self.clients,self.save=clients,save

    def start(self):
        try:
            self.row['before']=snapshot()
            self.row['preflight']=preflight(self.row['before'],self.clients)
        except Exception as error:
            self.row['error']=f'{type(error).__name__}: {error}'
            raise
        finally:self.save()

    def finish(self):
        try:
            self.row['after']=snapshot()
            if 'before' not in self.row:raise ValueError('host neighbor preflight did not read a baseline')
            self.row['delta']=compare(self.row['before'],self.row['after'])
            if any(self.row['delta'][key] for key in ['table_fulls','unresolved_discards']):
                raise ValueError('shared host neighbor table overflowed or discarded unresolved packets')
            self.row['complete']='preflight' in self.row and 'error' not in self.row
        except Exception as error:
            self.row['afterError']=f'{type(error).__name__}: {error}'
            self.row['complete']=False
        finally:
            if not self.row['complete']:
                self.report['complete']=False
                self.report.setdefault('error',self.row.get('error') or self.row.get('afterError')
                                       or 'host neighbor prerequisite incomplete')
            self.save()
        return self.row['complete']


def replace(expected, wanted, journal, save):
    ordered(expected); ordered(wanted)
    if values()!=expected: raise ValueError('host neighbor limits changed; refuse overwrite')
    increasing=all(wanted[key]>=expected[key] for key in KEYS)
    decreasing=all(wanted[key]<=expected[key] for key in KEYS)
    if not increasing and not decreasing: raise ValueError('mixed threshold transition is not supported')
    for key in reversed(KEYS) if increasing else KEYS:
        if wanted[key]==expected[key]: continue
        if values()!=expected: raise ValueError('concurrent neighbor limit change; stop')
        row=dict(key=key,before=expected[key],after=wanted[key],written=False)
        journal.append(row); save()
        (SYS/key).write_text(str(wanted[key])+'\n')
        expected={**expected,key:wanted[key]}
        if values()!=expected: raise ValueError('neighbor limit write not verified')
        row['written']=True; save()
    return expected


def restore_allowed(current, activation):
    before=activation['before']
    ordered(current['limits']); ordered(before['limits'])
    if (activation['proposed']!=proposed(before['limits'])
            or any(current[key]!=before[key] for key in ['boot','kernel','netNamespace'])
            or any(current['limits'][key] not in [before['limits'][key],activation['proposed'][key]] for key in KEYS)):
        raise ValueError('host identity or limits differ from the owned transition')
    if current['counters']['entriesMax']>=before['limits']['gc_thresh2']:
        raise ValueError('neighbor table is still busy; stop owned traffic and retry restoration')
