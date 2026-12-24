"""Explicit ordinary test undo of archived OLD ready fixtures, never a resume.

The default only plans. An execution needs a pinned plan and restores OLD IPs;
it does not qualify those IPs against current DHCP or accept forwarding.
"""
import argparse
import copy
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import signal
import stat
import sys
import time

import transport_clients as tc

need = tc._retirement_need
equal = tc._retirement_equal
LAN = ipaddress.ip_interface('10.10.0.1/21')


def indices_argument(raw):
    if not isinstance(raw, str) or not re.fullmatch('[1-9][0-9]{0,3}(,[1-9][0-9]{0,3})*', raw):
        raise argparse.ArgumentTypeError('explicit sorted retired fixture indices required')
    values = [int(v) for v in raw.split(',')]
    if values != sorted(set(values)) or not all(1 <= v <= 1000 for v in values):
        raise argparse.ArgumentTypeError('unique sorted fixture indices in 1..1000 required')
    return values


def numbered_before(value):
    """Use the original complete before snapshot; no shortened plan domain."""
    need(type(value) is dict and value.get('complete') is True
         and value.get('phase') == 'ready-retirement-plan', 'complete original before snapshot')
    value = copy.deepcopy(value)
    for parent, key in ((value['identities'], 'old'), (value['identities'], 'fresh'), (value, 'clients')):
        rows = parent[key]
        need(type(rows) is dict and len(rows) == 1000
             and (all(type(k) is str for k in rows) or all(type(k) is int for k in rows))
             and set(map(str, rows)) == set(map(str, range(1, 1001))), 'full numbered before domain')
        parent[key] = {int(k): v for k, v in rows.items()}
    markers = {v['namespace']: dict(identity=v, state='ready') for v in value['identities']['old'].values()}
    for group in (1, 2, 3):
        name = 'bmr-s5l%d' % group
        markers[name] = dict(state='ready', identity=dict(bridge=name, uplink='bmr-s5u%d' % group,
                                                        downlink='bmr-s5d%d' % group))
    derived = tc.retirement_identities(markers, list(value['identities']['fresh'].values()), LAN)
    need(equal(derived, value['identities']), 'before full identity correspondence')
    need(set(value['markerPins']) == set(markers), 'full before marker pins')
    return value


def retained_evidence(directory, before, retired):
    """Bind every action and archive, not merely the possibly lagging head."""
    from host_underlay import path_no_links, read_file, decode
    directory = pathlib.Path(directory)
    path_no_links(directory)
    need(type(retired) is list and retired and all(type(i) is int for i in retired)
         and retired == sorted(set(retired)) and set(retired) <= set(before['identities']['affected']),
         'exact explicit known retired subset')
    head_raw, head_pin = tc.ReadyRetirementIO.marker_body(directory/'result.json')
    head = decode(head_raw)
    need(head.get('phase') == 'ready-retirement' and head.get('complete') is False
         and head.get('recreatedCount') == 0 and head.get('actionCount') == head.get('retiredCount') == len(retired),
         'retirement stopped only after complete OLD retire actions and before recreation')
    wanted_actions = ['%04d.json' % i for i in retired]
    wanted_archives = ['bmr-s5c%04d.json' % i for i in retired]
    actions, archives = directory/'actions', directory/'retired-markers'
    path_no_links(actions); path_no_links(archives)
    directory_pins = {}
    for path in (directory, actions, archives):
        s = path.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid == s.st_gid == 0 and not s.st_mode & 0o022,
             'owned retained evidence directory')
        directory_pins[str(path)] = [s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_mtime_ns,s.st_ctime_ns]
    need(sorted(p.name for p in actions.iterdir()) == wanted_actions
         and sorted(p.name for p in archives.iterdir()) == wanted_archives, 'complete exact action/archive membership')
    pins = {str(directory/'result.json'): head_pin}
    for index in retired:
        old = before['identities']['old'][index]
        action_path = actions/('%04d.json' % index)
        raw, pin = tc.ReadyRetirementIO.marker_body(action_path); action = decode(raw)
        need(action.get('state') == 'retired' and action.get('index') == index
             and equal(action.get('old'), old) and equal(action.get('fresh'), before['identities']['fresh'][index])
             and equal(action.get('namespace'), before['clients'][index]['namespace']), 'exact completed retired action')
        archive_path = archives/(old['namespace']+'.json')
        body, actual = tc.ReadyRetirementIO.marker_body(archive_path)
        expected = before['markerPins'][old['namespace']]
        need(equal(decode(body), dict(identity=old, state='ready')) and equal(actual, action.get('archivedMarker'))
             and actual['sha256'] == expected['sha256'] and actual['bytes'] == expected['bytes']
             and actual['identity'] == expected['identity'] and actual['native'][:8] == expected['native'][:8],
             'exact original archived marker body/native; controlled archive ctime only')
        pins[str(action_path)] = pin; pins[str(archive_path)] = actual
    for path in (directory, actions, archives):
        s = path.lstat()
        need(directory_pins[str(path)] == [s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_mtime_ns,s.st_ctime_ns],
             'retained evidence directory closing drift')
    return dict(pins=pins, directories=directory_pins, actions=wanted_actions, archives=wanted_archives)


def prepare_undo(io, before, retired):
    """One full survivor census and absence proof; no creation in plan mode."""
    io.guard()
    evidence = io.evidence(before, retired)
    opening = io.capture(before, retired, {})
    io.guard()
    need(equal(io.evidence(before, retired), evidence), 'retained undo evidence drift')
    return dict(schema=1, phase='ordinary-old-fixture-undo-plan', complete=True, retired=retired,
                context=copy.deepcopy(io.context), evidence=evidence, opening=opening,
                scope='restore known OLD test fixture identities only; not current ACK or forwarding acceptance')


def execute_undo(io, before, retired, prepared, save):
    need(type(prepared) is dict and prepared.get('complete') is True
         and prepared.get('phase') == 'ordinary-old-fixture-undo-plan', 'explicit complete pinned undo plan')
    opening = prepare_undo(io, before, retired)
    need(equal(opening, prepared), 'fresh full partial-state undo CAS differs from pinned plan')
    completed = {}
    report = dict(schema=1, phase='ordinary-old-fixture-undo', complete=False, restored=[], actions=[],
                  currentACKAccepted=False, trafficAttempted=False, namespaceDeletion=False)
    save(report)
    try:
        io.before_write()
        for index in retired:
            io.guard()
            need(equal(io.evidence(before, retired), opening['evidence']), 'undo action/archive drift')
            io.native_guard(before, retired, completed, opening['opening'])
            old = before['identities']['old'][index]
            io.absent(old)
            action = dict(index=index, old=old, state='create-old-intent')
            report['actions'].append(action); save(report)
            # This is the unchanged creation helper, never a new recovery path.
            own = io.create_old(old, before, completed, opening['opening'])
            completed[index] = own
            action.update(state='old-restored', native=own)
            report['restored'].append(index); save(report)
        closing = io.capture(before, retired, completed)
        io.native_guard(before, retired, completed, opening['opening'])
        need(equal(io.evidence(before, retired), opening['evidence']), 'undo archives changed')
        io.before_write()
        report.update(complete=True, closing=closing, newPlanRequired=True)
    except BaseException as error:
        report['error'] = type(error).__name__+': '+str(error)
        try: save(report)
        except BaseException as secondary: error.add_note('undo failure publication: '+str(secondary))
        raise
    save(report)
    return report


class OldFixtureUndoIO(tc.ReadyRetirementIO):
    """Original leased readers, current target/ACK/backup guards, and helper."""
    def evidence(self, before, retired):
        return retained_evidence(self.retirement_directory, before, retired)

    def absent(self, old):
        self.absent_native(old)
        need(tc.link(old['veth']) is None, 'typed OLD undo veth absence; never adopt')

    def absent_native(self, old):
        need(not os.path.lexists(self.directory/(old['namespace']+'.json'))
             and not os.path.lexists(pathlib.Path('/run/netns')/old['namespace'])
             and not os.path.lexists(pathlib.Path('/sys/class/net')/old['veth']),
             'OLD undo target must have no marker/namespace/veth; never adopt')

    def partial_markers(self, before, retired, completed):
        absent = set(retired)-set(completed)
        wanted = set(before['markerPins'])-{before['identities']['old'][i]['namespace'] for i in absent}
        self.root_stamp()
        need({p.stem for p in self.directory.iterdir() if p.suffix == '.json'} == wanted
             and {p.name for p in self.directory.iterdir()} == {n+'.json' for n in wanted}, 'exact partial marker membership')
        pins = {}
        for name in sorted(wanted):
            body, pin = self.marker_body(self.directory/(name+'.json'))
            if name.startswith('bmr-s5c'):
                index = int(name[-4:]); old = before['identities']['old'][index]
                need(equal(json.loads(body), dict(identity=old, state='ready')), 'ready OLD marker identity')
                expected = completed[index]['marker'] if index in completed else before['markerPins'][name]
            else:
                expected = before['markerPins'][name]
            need(equal(pin, expected), 'preserved or completed-own marker native/body drift')
            pins[name] = pin
        return pins

    @staticmethod
    def process_stat(path):
        with path.open('rb') as stream:
            body = stream.read(16385)
        need(len(body) <= 16384, 'bounded process stat')
        return body

    @staticmethod
    def namespace_native(name):
        from host_underlay import path_no_links
        path = pathlib.Path('/run/netns')/name; path_no_links(path)
        a = path.lstat(); fd = os.open(path, os.O_RDONLY|os.O_NOFOLLOW)
        def stamp(s): return dict(dev=s.st_dev, ino=s.st_ino, uid=s.st_uid, gid=s.st_gid, mode=s.st_mode)
        try:
            need(stat.S_ISREG(a.st_mode) and a.st_uid == a.st_gid == 0
                 and stamp(a) == stamp(os.fstat(fd)) == stamp(path.lstat()), 'owned namespace native/FD bookends')
            return stamp(a)
        finally: os.close(fd)

    def empty_process_sets(self, namespaces):
        """One bounded /proc generation census, not one ip child per survivor."""
        from resource_observer import process_identity
        inodes = {(v['dev'],v['ino']) for v in namespaces.values()}
        rows = list(pathlib.Path('/proc').iterdir())
        pids = [p for p in rows if p.name.isdigit()]
        need(len(pids) <= 10000, 'bounded process membership census')
        for path in pids:
            first = None
            try:
                first = self.process_stat(path/'stat')
                native = (path/'ns/net').stat()
                last = self.process_stat(path/'stat')
                closing = (path/'ns/net').stat()
            except FileNotFoundError:
                if not path.exists(): continue
                # Linux releases a zombie's network namespace before its PID
                # is reaped. Missing namespace data for a live or uncertain
                # generation still refuses; require stable terminal stat reads.
                need(first is not None, 'unread live process namespace')
                last = self.process_stat(path/'stat')
                need(process_identity(first.decode()) == process_identity(last.decode()),
                     'process generation drift in namespace PID census')
                need(process_identity(last.decode())[0] == int(path.name)
                     and first.rsplit(b')',1)[1].split()[0] == last.rsplit(b')',1)[1].split()[0] == b'Z',
                     'unread live process namespace')
                try: (path/'ns/net').stat()
                except FileNotFoundError:
                    closing = self.process_stat(path/'stat')
                    need(process_identity(last.decode()) == process_identity(closing.decode())
                         and closing.rsplit(b')',1)[1].split()[0] == b'Z',
                         'process generation drift in namespace PID census')
                    continue
                need(False, 'unread live process namespace')
                continue
            need(len(last) <= 16384 and process_identity(first.decode()) == process_identity(last.decode()),
                 'process generation drift in namespace PID census')
            need((native.st_dev,native.st_ino) == (closing.st_dev,closing.st_ino), 'process network namespace drift')
            need((native.st_dev,native.st_ino) not in inodes, 'protected or completed-own namespace contains a process')

    def expected_tree(self, before, retired, completed):
        absent = {before['identities']['old'][i]['veth'] for i in set(retired)-set(completed)}
        tree = dict(links={n:v for n,v in before['tree']['links'].items() if n not in absent},
                    ports={n:[v for v in values if v not in absent] for n,values in before['tree']['ports'].items()})
        for index, own in completed.items(): tree['links'][before['identities']['old'][index]['veth']] = own['hostLink']
        return tree

    def native_guard(self, before, retired, completed, opening):
        self.guard(); self.partial_markers(before, retired, completed)
        need(equal(self.root_stamp(), opening['markerRoot']), 'preserved marker directory native identity')
        absent = set(retired)-set(completed)
        expected_names = {before['identities']['old'][i]['namespace'] for i in range(1,1001) if i not in absent}
        actual_names = {p.name for p in pathlib.Path('/run/netns').iterdir() if p.name.startswith('bmr-s5c')}
        need(actual_names == expected_names, 'complete owned namespace membership')
        natives = {}
        for index in range(1,1001):
            old = before['identities']['old'][index]
            if index in absent:
                self.absent_native(old); continue
            native = self.namespace_native(old['namespace'])
            expected = completed[index]['namespace'] if index in completed else opening['namespaces'][str(index)]
            need(equal(native, expected), 'survivor/completed-own namespace native drift')
            natives[index] = native
        self.empty_process_sets(natives)
        expected = self.expected_tree(before, retired, completed)
        # Existing exact tree guard reads every port/ifindex and only dumps
        # protected non-client links, rather than 940 address/route/PID sets.
        self.exact_old_tree(dict(tree=expected), set(), dict(veth='__no_client_selected__'))
        self.guard()

    def capture(self, before, retired, completed):
        self.guard(); self.refresh_ipv6_context()
        marker_root = self.root_stamp()
        pins = self.partial_markers(before, retired, completed)
        expected_tree = self.expected_tree(before, retired, completed)
        tree = self.tree_remaining(dict(tree=expected_tree), set())
        tc.retirement_protected_tree(tree, expected_tree, set())
        namespaces = {}
        for index in range(1,1001):
            old = before['identities']['old'][index]
            if index in retired and index not in completed:
                self.absent(old); continue
            self.guard(); actual = self.client(old, tree)
            if index not in completed:
                need(tc.retirement_client_equal(actual, before['clients'][index]), 'full survivor client correspondence')
            else:
                need(equal(actual['namespace'], completed[index]['namespace']), 'completed-own full closing namespace')
            namespaces[str(index)] = actual['namespace']
        self.empty_process_sets(namespaces)
        need(equal(self.partial_markers(before, retired, completed), pins), 'full marker census closing')
        need(equal(self.root_stamp(), marker_root), 'full marker directory native closing')
        self.guard()
        return dict(markerRoot=marker_root, markerPins=pins, namespaces=namespaces, tree=tree)

    def create_old(self, old, before, completed, opening):
        from host_underlay import decode
        # Leaf markers/native topology have already been fenced; this cannot
        # legitimately create a new leaf or adopt an existing client object.
        self.absent(old)
        identity = tc.ensure_client(dict(mac=old['mac'], ip=old['ip']), self.lan, self.directory)
        need(equal(identity, old), 'unchanged helper returned exact OLD identity')
        body, marker = self.marker_body(self.directory/(old['namespace']+'.json'))
        need(equal(json.loads(body), dict(identity=old, state='ready'))
             and marker['native'][1] != before['markerPins'][old['namespace']]['native'][1], 'new ready marker native identity')
        rows = decode(self.host(['-d','-j','link','show','dev',old['veth']],16384))
        need(type(rows) is list and len(rows) == 1, 'new host veth read')
        stamp = self.bridge.link_stamp(rows[0])
        need(stamp['ifindex'] != before['tree']['links'][old['veth']]['ifindex'], 'new veth native identity')
        own = dict(marker=marker, hostLink=stamp)
        provisional = dict(completed); provisional[old['index']] = own
        tree = self.expected_tree(before, self.retired, provisional)
        actual = self.settled_created_client(old, tree, marker)
        need(not equal(actual['namespace'], before['clients'][old['index']]['namespace']), 'new namespace native identity')
        own['namespace'] = actual['namespace']
        return own


class UndoJournal:
    def __init__(self, out):
        self.journal = tc.RetirementJournal(out)
        self.out = pathlib.Path(out)
        self.sealed = False
        self.closing_pin = None

    def __call__(self, report):
        for row in report['actions'][-1:]: self.journal.write(self.out/'actions'/('%04d.json'%row['index']), row, 65536)
        head = {k:v for k,v in report.items() if k not in ('actions','closing')}
        head['businessComplete'] = report['complete']
        head['complete'] = report['complete'] and self.sealed
        head['actionCount'] = len(report['actions'])
        if 'closing' in report:
            if self.closing_pin is None:
                self.closing_pin = self.journal.write(self.out/'undo-closing.json', report['closing'], 8<<20)
            head['closing'] = self.closing_pin
        self.journal.write(self.out/'result.json', head, 65536)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('profile','source-manifest-sha256','wire-clients','wire-clients-sha256','backup-report',
                 'backup-report-sha256','before','before-sha256','retirement-directory','out'):
        parser.add_argument('--'+name, required=True)
    parser.add_argument('--retired-indices', type=indices_argument, required=True)
    parser.add_argument('--maintenance', action='store_true')
    parser.add_argument('--execute', action='store_true')
    parser.add_argument('--undo-plan'); parser.add_argument('--undo-plan-sha256')
    parser.add_argument('--cpu-seconds', type=tc.fixture_cpu_argument, default=75)
    args = parser.parse_args(argv)
    need(sys.platform == 'linux' and os.geteuid() == os.getegid() == 0 and args.maintenance, 'explicit isolated root maintenance')
    need(bool(args.undo_plan) == bool(args.undo_plan_sha256) == args.execute, 'explicit pinned undo execution pair')
    for digest in (args.source_manifest_sha256,args.wire_clients_sha256,args.backup_report_sha256,args.before_sha256):
        need(re.fullmatch('[a-f0-9]{64}',digest) is not None, 'input SHA256')
    if args.execute: need(re.fullmatch('[a-f0-9]{64}',args.undo_plan_sha256) is not None, 'undo plan SHA256')
    import resource
    from host_underlay import read_file, path_no_links, decode
    from rig_cases import load_profile
    from rig_runner import target_lock, source_hashes, save_json
    cpu = tc.fixture_cpu_limit(args.cpu_seconds)
    resource.setrlimit(resource.RLIMIT_AS,(1<<30,1<<30)); resource.setrlimit(resource.RLIMIT_CORE,(0,0)); os.umask(0o077)
    def expired(*unused): raise TimeoutError('ordinary OLD fixture undo original1800-second deadline')
    signal.signal(signal.SIGALRM,expired); signal.alarm(1800); deadline=time.monotonic()+1800
    memory=re.search(r'^MemAvailable:\s+([0-9]+) kB$',pathlib.Path('/proc/meminfo').read_text(),re.M)
    need(memory is not None and int(memory[1]) >= 2*1024*1024,'original two-GiB available memory floor')
    need(pathlib.Path('/var/run').resolve() == pathlib.Path('/run'),'known namespace alias only')
    root = pathlib.Path(__file__).absolute().parent.parent
    manifest_raw, manifest_pin = read_file(root.parent/'source-hashes.json',8<<20)
    need(manifest_pin['sha256'] == args.source_manifest_sha256, 'immutable source manifest')
    manifest = decode(manifest_raw); source_opening = tc._retirement_sources(root,manifest); tools = source_hashes()
    profile = load_profile(args.profile)
    need((profile['name'],profile['role'],profile['host'],profile['port']) == ('bm-scale-s500','scale','127.0.0.1',2222), 'fixed scale target')
    pins = {}
    pins[args.profile]=read_file(args.profile,16384)[1]
    def load(path,digest):
        raw,pin=read_file(path,8<<20);need(pin['sha256']==digest,'pinned input body');pins[path]=pin;return raw
    wire=decode(load(args.wire_clients,args.wire_clients_sha256));backup=decode(load(args.backup_report,args.backup_report_sha256))
    before=numbered_before(tc.retirement_plan_decode(load(args.before,args.before_sha256)))
    need(pathlib.Path(args.before).parent == pathlib.Path(args.retirement_directory), 'before co-located with retained actions')
    need(pathlib.Path(args.retirement_directory).is_relative_to(pathlib.Path(profile['rigRoot']))
         and not pathlib.Path(args.retirement_directory).is_relative_to(pathlib.Path(profile['rigRoot'])/'work'),
         'retained private retirement evidence root')
    need(pathlib.Path(pins[args.backup_report]['path']).is_relative_to(pathlib.Path(profile['rigRoot'])/'recovery'), 'private verified backup root')
    out=path_no_links(os.path.abspath(args.out))
    need(not out.exists() and out.is_relative_to(pathlib.Path(profile['rigRoot']))
         and not out.is_relative_to(root) and not out.is_relative_to(pathlib.Path(profile['rigRoot'])/'work')
         and not out.is_relative_to(pathlib.Path(profile['rigRoot'])/'recovery'), 'fresh separate undo evidence')
    out.mkdir(mode=0o700); journal=UndoJournal(out); io=None; primary=None
    def guard():
        need(time.monotonic()<deadline and source_hashes()==tools
             and read_file(root.parent/'source-hashes.json',8<<20)[1]==manifest_pin,'deadline/source manifest/body drift')
        for path,pin in pins.items(): need(read_file(path,8<<20)[1]==pin,'undo input native/body drift')
    def close_source():
        guard();need(tc._retirement_sources(root,manifest)==source_opening,'full source closing')
    try:
        with target_lock(profile) as lease:
            io=OldFixtureUndoIO.__new__(OldFixtureUndoIO)
            OldFixtureUndoIO.__init__(io,profile,out,lease,wire,pins[args.wire_clients],backup,pins[args.backup_report],guard)
            io.deadline=deadline;io.reader.deadline=deadline
            io.retirement_directory=pathlib.Path(args.retirement_directory);io.retired=args.retired_indices
            io.context.update(sourceManifestSha256=args.source_manifest_sha256)
            if args.execute:
                prepared=decode(load(args.undo_plan,args.undo_plan_sha256))
                report=execute_undo(io,before,args.retired_indices,prepared,journal)
            else:
                report=prepare_undo(io,before,args.retired_indices)
                journal.journal.write(out/'undo-plan.json',report,8<<20)
                save_json(out/'result.json',dict(complete=False,businessComplete=True,phase=report['phase'],
                    readOnly=True,namespaceMutation=False,cpuPolicy=cpu),compact=True)
            close_source()
            save_json(out/'source-closing.json',dict(complete=True,cpuPolicy=cpu,sourceClosingEqual=True,
                fullSourceFiles=len(manifest),hostCommands=io.reader.records,boundedGuestCommands=io.report.get('boundedGuestCommands',[])),compact=True)
    except BaseException as error: primary=error;raise
    finally:
        try:
            closing=tc.retirement_closing(io,primary,close_source,lambda v:journal.journal.write(out/'failure.json',v,8<<20))
            if primary is None: journal.journal.write(out/'final-closing.json',closing,65536)
        finally: signal.alarm(0)
    # A business result cannot become the durable final verdict before source
    # and owned-reader cleanup succeed. Failure keeps complete=False on disk.
    if args.execute:
        journal.sealed=True;journal(report)
    else:
        save_json(out/'result.json',dict(complete=True,businessComplete=True,phase=report['phase'],
            readOnly=True,namespaceMutation=False,cpuPolicy=cpu),compact=True)
    print(json.dumps(dict(complete=report['complete'],phase=report['phase'],restoredOld=True if args.execute else False,
                          currentACKAccepted=False,newPlanRequired=bool(args.execute))))


if __name__ == '__main__': main()
