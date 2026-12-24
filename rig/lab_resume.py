"""Recover the two existing private lab images after a host reboot.

Resume operations never stop a process, edit an image, refresh keys or silently
repair a partial startup. upgrade_graceful_handoff is an explicit, separately
authorized normal-fixture preparation boundary, not a resume or recovery path.
"""
import contextlib
import errno
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import time

from observe import ssh_args
from rig_runner import save_json, target_lock
from vm_boot import file_hash, image_openers, reference_argv, regular_file


def run(argv, timeout=30):
    return subprocess.run(argv, input=b'', capture_output=True, check=True, timeout=timeout).stdout


def require_pppoe(module_root=Path('/sys/module')):
    module=module_root/'pppoe'; state=module/'initstate'
    loaded=state.is_file()
    try:
        if not loaded: run(['modprobe','pppoe'])
        if state.is_file() and state.read_text().strip()!='live':
            raise ValueError('host PPPoE module is not live')
        with socket.socket(24,socket.SOCK_DGRAM,0): pass # AF_PPPOX/PX_PROTO_OE; no connect or traffic.
    except subprocess.CalledProcessError as error:
        detail=(error.stderr or b'').decode(errors='replace').strip()[:1024]
        raise ValueError('host PPPoE prerequisite unavailable on '+os.uname().release+': '+detail) from error
    except OSError as error:
        raise ValueError('host PPPoE socket unavailable on '+os.uname().release+': '+str(error)) from error
    note=module/'notes/.note.gnu.build-id'
    return dict(kernel=os.uname().release,pppoeAvailable=True,alreadyLoaded=loaded,
                pppoeBuildIdNoteSha256=file_hash(note) if note.is_file() else None)


def profile_pair(profiles):
    if len(profiles) != 2 or {p['role'] for p in profiles} != {'scale', 'upgrade'}:
        raise ValueError('exactly the scale and upgrade VM profiles are required')
    values = sorted(profiles, key=lambda p: p['port'])
    for p, name, port, root_name in zip(values, ['bm-scale-s500', 'bm-upgrade-acceptance'],
                                      [2222, 2223], ['bm-rig', 'bm-upgrade-acceptance']):
        root = Path(p['rigRoot'])
        if (p['name'] != name or p['host'] != '127.0.0.1' or p['port'] != port
                or root.name != root_name or root.resolve() != root
                or not re.fullmatch(r'/[A-Za-z0-9_./-]+', str(root))):
            raise ValueError('unexpected lab endpoint or root')
        for key in ['identity', 'knownHosts']: regular_file(Path(p[key]))
    if values[0]['rigRoot'] == values[1]['rigRoot']: raise ValueError('distinct VM roots required')
    return values


def underlay_vlans(rows, peer_text):
    vlans = sorted(int(row['ifname'].split('.')[1]) for row in rows
                   if re.fullmatch(r'bmr-wan\.[0-9]+', row.get('ifname', '')))
    lines = [line.strip() for line in peer_text.splitlines() if line.strip().startswith('interface=')]
    if (not lines or any(not re.fullmatch(r'interface=bmr-wan\.[0-9]+', s) for s in lines)
            or len(vlans) != len(set(vlans)) or not vlans or len(vlans) > 2000
            or any(not 101 <= v <= 2100 for v in vlans)
            or not {int(s.rsplit('.', 1)[1]) for s in lines} <= set(vlans)):
        raise ValueError('private underlay must cover the pinned explicit peer listeners')
    return vlans


def client_inventory(work):
    directory = work/'transport-clients'
    if not directory.exists(): return {}
    if directory.is_symlink() or not directory.is_dir(): raise ValueError('invalid client inventory path')
    result = {}
    for path in directory.iterdir():
        if not re.fullmatch(r'bmr-s5(?:c[0-9]{4}|l[123])\.json', path.name):
            raise ValueError('unexpected client ownership record')
        regular_file(path)
        record = json.loads(path.read_bytes())
        if record.get('state') != 'ready' or not isinstance(record.get('identity'), dict):
            raise ValueError('unfinished client creation requires inspection')
        result[path.name] = file_hash(path)
    return result


def assert_stopped(profiles):
    links = json.loads(run(['ip', '-j', 'link', 'show']))
    if any(p.get('ifname', '').startswith('bmr-') for p in links):
        raise ValueError('task links still exist; this is not an empty host recovery')
    if any(p.name.startswith('bmr-') for p in Path('/var/run/netns').glob('*')):
        raise ValueError('task namespaces still exist')
    for port in [2222, 2223, 18080, 18081, 2001]:
        with socket.socket() as guard: guard.bind(('127.0.0.1', port))
    for p in profiles:
        image = Path(p['rigRoot'])/'work/openwrt.img'
        regular_file(image)
        if image_openers(image) or run(['losetup', '-j', str(image)]).strip():
            raise ValueError('image is open or mounted: '+str(image))
    # Check peer command lines too; no port listener does not prove absence.
    peer_config = str(Path(profiles[0]['rigRoot'])/'work/accel-ppp.conf').encode()
    for directory in Path('/proc').iterdir():
        if not directory.name.isdigit(): continue
        try: argv = (directory/'cmdline').read_bytes().split(b'\0')
        except (FileNotFoundError, ProcessLookupError): continue
        if peer_config in argv: raise ValueError('the pinned peer is already running')


def peer_files(work, proof):
    if proof.get('complete') is not True or not isinstance(proof.get('binaryInputs'), dict):
        raise ValueError('complete peer build evidence required')
    binaries = proof['binaryInputs']
    if not {'accel-pppd/accel-pppd', 'accel-cmd/accel-cmd'} <= binaries.keys():
        raise ValueError('peer executable pins missing')
    expected = {work/'accel-ppp.conf': proof['configSha256']}
    build = work/'accel-ppp/build'
    for name, digest in binaries.items():
        rel = Path(name)
        if rel.is_absolute() or '..' in rel.parts: raise ValueError('peer pin escapes build directory')
        expected[build/rel] = digest
    for path, digest in expected.items():
        regular_file(path)
        if not re.fullmatch(r'[0-9a-f]{64}', digest) or file_hash(path) != digest:
            raise ValueError('pinned peer input changed: '+str(path))
    return {str(p): h for p, h in expected.items()}


def checkpoint(profiles, peer_proof, underlay, out, report, save):
    assert_stopped(profiles)
    work = Path(profiles[0]['rigRoot'])/'work'
    report['peerFiles'] = peer_files(work, json.loads(peer_proof.read_bytes()))
    report['vlans'] = underlay_vlans(json.loads(underlay.read_bytes()), (work/'accel-ppp.conf').read_text())
    report['inputs'] = {str(p): file_hash(p) for p in [peer_proof, underlay]}
    report['oldClients'] = client_inventory(work)
    qemu = Path(shutil.which('qemu-system-x86_64')).resolve(strict=True)
    report['qemu'] = dict(path=str(qemu), sha256=file_hash(qemu))
    report['images'] = []
    for p in profiles:
        image = Path(p['rigRoot'])/'work/openwrt.img'
        backup_root = Path(p['rigRoot'])/'backups'
        if backup_root.is_symlink(): raise ValueError('backup root is symlinked')
        backup_root.mkdir(mode=0o700, exist_ok=True)
        backup_dir = backup_root/('host-resume-'+str(time.time_ns()))
        backup_dir.mkdir(mode=0o700)
        backup = backup_dir/'openwrt.img'
        identity = regular_file(image); digest = file_hash(image)
        row = dict(vm=p['name'], image=str(image), identity=identity, sha256=digest, backup=str(backup))
        report['images'].append(row); save()
        # Sparse copy, no loop attachment, filesystem repair or guest write.
        run(['cp', '--sparse=always', '--reflink=auto', '--', str(image), str(backup)], timeout=180)
        backup.chmod(0o600)
        if regular_file(image) != identity or file_hash(image) != digest or file_hash(backup) != digest:
            raise ValueError('image changed or backup differs')
        row['backupVerified'] = True; save()
    assert_stopped(profiles)


def retire_control(work, filename, destination):
    path = work/filename
    if path.is_symlink(): raise ValueError('symlinked control file')
    if not path.exists(): return
    if path.is_socket():
        with socket.socket(socket.AF_UNIX) as probe:
            probe.settimeout(1)
            code = probe.connect_ex(str(path))
        if code != errno.ECONNREFUSED: raise ValueError('control socket is not demonstrably stale')
    elif path.is_file():
        regular_file(path)
    else: raise ValueError('unexpected control file type')
    if destination.exists(): raise ValueError('control archive already exists')
    path.rename(destination)


def upgrade_argv(root):
    work = Path(root)/'work'
    return ['qemu-system-x86_64', '-name', 'bm-upgrade-acceptance', '-enable-kvm', '-cpu', 'host',
            '-smp', '2', '-m', '1024', '-drive', f'file={work}/openwrt.img,if=virtio,format=raw',
            '-netdev', 'user,id=management,hostfwd=tcp:127.0.0.1:2223-:22,hostfwd=tcp:127.0.0.1:18081-:80',
            '-device', 'virtio-net-pci,netdev=management,mac=52:54:00:42:19:03', '-display', 'none',
            '-chardev', f'socket,id=console,path={work}/console.sock,server=on,wait=off,logfile={work}/console.log,logappend=on',
            '-serial', 'chardev:console', '-monitor', f'unix:{work}/qemu.sock,server,nowait',
            '-pidfile', str(work/'qemu.pid'), '-daemonize']


def expected_upgrade_argv(profile):
    """The default remains management-only; a complete named opt-in adds NICs."""
    original = upgrade_argv(profile['rigRoot'])
    if 'dataPlane' not in profile:
        return original
    from upgrade_fixture import environment, qemu_argv
    return qemu_argv(original, environment(profile))


def _handoff_require(ok, why):
    if not ok: raise ValueError('upgrade handoff: '+why)


def _handoff_stamp(row):
    return {k: getattr(row, 'st_'+k) for k in
            ('dev','ino','mode','uid','gid','nlink','size','mtime_ns','ctime_ns')}


def _handoff_native(path, *, directory=False):
    """Physical, exclusively owned paths; no live image body read here."""
    import stat
    from host_underlay import path_no_links
    path = path_no_links(path)
    row = path.lstat()
    _handoff_require((stat.S_ISDIR(row.st_mode) if directory else stat.S_ISREG(row.st_mode))
        and row.st_uid == os.getuid() and not row.st_mode & 0o022
        and (directory or row.st_nlink == 1), 'unsafe path/type/owner/link '+str(path))
    return _handoff_stamp(row)


def _handoff_idle_owner(owner):
    from package_idle_upgrade import IdleSession
    _handoff_require(type(owner) is IdleSession, 'original IdleSession required; no subclass adapter')
    p = owner.profile
    _handoff_require(type(p.get('port')) is int and
        tuple(p.get(k) for k in ('role','name','host','port')) ==
        ('upgrade','bm-upgrade-acceptance','127.0.0.1',2223) and 'dataPlane' not in p,
        'explicit management upgrade target')
    _handoff_require(owner.original is not None and owner.foreign is not None and
        owner.console_pin is not None and owner.backup_pin is not None and
        owner.row.get('inventoryComplete') is True and owner.old == owner.new,
        'successful console/backup/current-package preflight required')
    _handoff_require(all(getattr(owner,k) is False for k in
        ('created','stage_ready','arm_attempted','armed','applied','normal_undo_attempted')) and
        all(getattr(owner,k) is None for k in ('directory','watchdog','staged_metadata','payload_backup_pin','namespace_spec')) and
        all(getattr(owner,k) == {} for k in ('staged','bodies','dynamic_intents','allowed')) and
        type(owner.row.get('stagingJournal')) is list and owner.row['stagingJournal'] == [] and
        type(owner.row.get('errors')) is list and owner.row['errors'] == [],
        'only an unstaged, unarmed, unapplied read-only owner can stop')


def _handoff_local_guard(owner):
    """Stopped phase of the SAME lease; deliberately no SSH/QEMU-live guard.

    This repeats the local portion of IdleSession.guard, without altering its
    live guard/close state machine. The caller separately proves expected exit.
    """
    from package_idle_upgrade import RIG, source_hashes, tool_pins
    from host_underlay import host_identity, read_file, file_read_batch, path_no_links
    from rig_runner import verify_target_lock
    _handoff_idle_owner(owner)
    verify_target_lock(owner.profile, owner.lease)
    _handoff_require(owner.vm.profile == owner.profile and source_hashes() == owner.sources and
        host_identity() == owner.host and tool_pins(owner.profile) == owner.tools, 'local frame drift')
    _handoff_require(read_file(owner.manifest_pin['path'],8 << 20)[1] == owner.manifest_pin,
        'manifest pin drift')
    with file_read_batch() as read:
        for name, wanted in owner.manifest.items():
            _handoff_require(read(RIG.parent/name,32 << 20)[1]['sha256'] == wanted, 'source body '+name)
        for pin in [*owner.inputs,owner.console_pin,owner.backup_pin]:
            _handoff_require(read(pin['path'],32 << 20)[1] == pin, 'local input/backup/console drift')
    pin=owner.qemu['executable']
    _handoff_require(read_file(pin['path'],64 << 20)[1] == pin, 'QEMU provider drift')
    pin=owner.qemu['pidFile'];path=path_no_links(pin['path'])
    try: current=read_file(path,32)[1]
    except FileNotFoundError:
        # QEMU may unlink its own pidfile at exit. This is not an adopted PID:
        # the enclosing stopped guard also requires the old PID absent, free
        # listeners and no image descriptor/mapping/loop on EVERY invocation.
        _handoff_require(not path.exists() and not path.is_symlink(),'ambiguous PID-file absence')
        return 'absent-after-expected-exit'
    _handoff_require(current==pin,'QEMU PID-file changed/reused')
    return 'original-pin-unchanged'


def _handoff_no_openers(image, pid, proc_root, remaining):
    """Fail closed on unread /proc, mapped images, listeners or loop devices."""
    image = Path(image); proc_root = Path(proc_root)
    remaining()
    _handoff_require(not (proc_root/str(pid)).exists(), 'original PID present or reused')
    _handoff_require(not image_openers(image,proc_root), 'image has an open descriptor')
    native = image.stat(); wanted = (native.st_dev,native.st_ino)
    for base in proc_root.iterdir():
        remaining()
        if not base.name.isdigit(): continue
        if not (base/'fd').is_dir():
            _handoff_require(not base.exists(), 'live descriptor census unread')
            continue
        try: body = (base/'maps').read_text()
        except (FileNotFoundError, ProcessLookupError):
            _handoff_require(not base.exists(), 'live process maps unread')
            continue
        for line in body.splitlines():
            fields = line.split(None,5)
            _handoff_require(len(fields) >= 5, 'unread mapping row')
            major,minor = (int(v,16) for v in fields[3].split(':'))
            _handoff_require((os.makedev(major,minor),int(fields[4])) != wanted, 'image remains mapped')
    for name in ('tcp','tcp6'):
        rows = (proc_root/'net'/name).read_text().splitlines()
        _handoff_require(rows and 'local_address' in rows[0], 'unread TCP table')
        for line in rows[1:]:
            fields=line.split(); _handoff_require(len(fields)>=4, 'unread TCP row')
            _handoff_require(not (fields[3]=='0A' and int(fields[1].rsplit(':',1)[1],16)
                in (2223,18081)), 'upgrade listener still present')
    _handoff_require(not run(['losetup','-j',str(image)],timeout=min(5,remaining())).strip(),
        'image has a loop attachment')
    remaining()


def _handoff_copy(source, destination, guard, remaining):
    """Bounded offline copy, retained on failure; never hash a live image."""
    import hashlib
    source,destination=Path(source),Path(destination)
    guard(); source_before=_handoff_native(source)
    parent_before=_handoff_native(destination.parent,directory=True)
    disk=os.statvfs(destination.parent)
    _handoff_require(source_before['size']>0 and disk.f_bavail*disk.f_frsize >=
        source_before['size']+64*1024*1024, 'insufficient space or empty source')
    remaining()
    # Hold the destination directory itself: no path-only exclusive-create race.
    with contextlib.ExitStack() as stack:
        parent=os.open(destination.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        stack.callback(os.close,parent)
        src=os.open(source,os.O_RDONLY|os.O_NOFOLLOW);stack.callback(os.close,src)
        _handoff_require(_handoff_native(source)==source_before and
            _handoff_stamp(os.fstat(src))==source_before, 'source replaced before copy')
        _handoff_require(_handoff_stamp(os.fstat(parent))==parent_before and
            _handoff_native(destination.parent,directory=True)==parent_before,
            'destination parent FD changed before exclusive create')
        dst=os.open(destination.name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=parent)
        stack.callback(os.close,dst)
        digest=hashlib.sha256();size=0
        while True:
            remaining();body=os.read(src,1 << 20)
            if not body: break
            digest.update(body);size+=len(body);view=memoryview(body)
            while view:
                remaining();n=os.write(dst,view)
                _handoff_require(n>0,'copy write made no progress');view=view[n:]
        os.fsync(dst);os.fsync(parent);remaining()
        _handoff_require(_handoff_native(source)==source_before and
            _handoff_stamp(os.fstat(src))==source_before, 'source native changed during copy')
        dest_before=_handoff_native(destination)
        _handoff_require(_handoff_stamp(os.fstat(dst))==dest_before and dest_before['size']==size and
            size==source_before['size'], 'destination replaced/short copy')
        # Reread both physical bodies; the streaming digest alone is not a seal.
        def hashed(path):
            result=hashlib.sha256();before=_handoff_native(path)
            fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
            with os.fdopen(fd,'rb') as stream:
                _handoff_require(_handoff_stamp(os.fstat(stream.fileno()))==before,'reread FD drift')
                while True:
                    remaining();block=stream.read(1 << 20)
                    if not block:break
                    result.update(block)
                _handoff_require(_handoff_stamp(os.fstat(stream.fileno()))==before and
                    _handoff_native(path)==before,'reread native drift')
            return result.hexdigest()
        _handoff_require(hashed(source)==hashed(destination)==digest.hexdigest() and
            _handoff_native(source)==source_before and _handoff_native(destination)==dest_before,
            'source/destination body or native drift')
        _handoff_require(all(_handoff_native(destination.parent,directory=True)[k]==parent_before[k]
            for k in ('dev','ino','mode','uid','gid')), 'destination directory replaced')
    guard();remaining()
    return dict(path=str(destination),bytes=size,sha256=digest.hexdigest(),sourceNative=source_before,
        destinationNative=dest_before,sourceUnchanged=True,exclusive=True,fsynced=True)


def upgrade_graceful_handoff(owner, destination_profile, report, save, *,
        proc_root=Path('/proc'), clock=time.monotonic, pause=time.sleep):
    """Explicit normal fixture STOP/offline copy, under a live origin lease.

    Caller must NOT put owner.close() in a finally after stop intent: this helper
    closes the read-only phase first and thereafter has no guest work to undo.
    The origin lease does not transfer to destination. checkpoint/start still
    require their own canonical target lock, free ports and stopped-image proof.
    No automatic retry, restart, force kill, control-file removal or teardown.
    """
    from cold_boot import upgrade_poweroff_command
    from flow_process import identity
    from upgrade_fixture import environment
    import hashlib
    _handoff_require('upgradeHandoff' not in report,'handoff is single-attempt; retain prior result')
    _handoff_idle_owner(owner);owner.guard()
    origin=Path(owner.profile['rigRoot']);env=environment(destination_profile)
    dest=Path(env['image']);root=Path(env['rigRoot']);source=origin/'work/openwrt.img'
    _handoff_require(origin.is_absolute() and origin!=root and not origin.is_relative_to(root) and
        not root.is_relative_to(origin), 'origin and canonical destination must be disjoint')
    for path in (origin,origin/'work',root,dest.parent):_handoff_native(path,directory=True)
    _handoff_require(not any(part.lower() in ('docker','containers') for path in (origin,root)
        for part in path.parts), 'shared container storage is not a rig fixture')
    _handoff_native(source)
    _handoff_require(not list(dest.parent.iterdir()), 'fresh empty canonical work directory required')
    source_identity=regular_file(source)
    _handoff_require(source_identity==owner.qemu['imageIdentity'], 'original image identity changed')
    destination_parents={str(p):_handoff_native(p,directory=True) for p in (root,dest.parent)}
    row=dict(complete=False,readOnly=False,kind='upgrade-normal-fixture-handoff-v1',
        origin=owner.profile,destination=destination_profile,qemu=owner.qemu,
        readonlyClosedBeforeStop=False,stopIntent=False,scheduledAcknowledged=False,qemuStopped=False,
        offlineImageCopied=False,originRetained=True,destinationStartRequiresSeparateLease=True,
        stopSeconds=180,copySeconds=180,errors=[])
    report['upgradeHandoff']=row;save()
    try:
        owner.provenance('fixture-handoff-opening');owner.close_readonly()
        _handoff_require(owner.row.get('restored') is True and owner.row.get('cleanupComplete') is True,
            'live read-only closure incomplete')
        row['readonlyClosedBeforeStop']=True;save()
        # Captured while the full original config membership/native guard lives.
        config=owner.command('fixture-config-manifest',['/bin/sh','-c','sha256sum /etc/config/*'],cap=1 << 20)
        _handoff_require(config and all(re.fullmatch(rb'[0-9a-f]{64}  /etc/config/[^/\n]+',line)
            for line in config.splitlines()),'unread config manifest')
        command=upgrade_poweroff_command(owner.profile,owner.original[0]['bootId'],hashlib.sha256(config).hexdigest())
        until=clock()+180
        def remaining():
            left=until-clock();_handoff_require(left>0,'deadline expired; no force kill or retry')
            return left
        def before_send():
            remaining();_handoff_idle_owner(owner);owner.snapshot('fixture-before-stop');owner.guard()
            _handoff_require(owner.command('fixture-config-recheck',['/bin/sh','-c',
                'sha256sum /etc/config/*'],cap=1 << 20)==config,'config manifest changed before send')
            owner.guard();remaining()
        row['stopIntent']=True;save()
        owner.vm.console(command,'upgrade-fixture-stop',seconds=min(25,remaining()),max_bytes=65536,
            before_send=before_send)
        row['scheduledAcknowledged']=True;save()
        expected=owner.qemu;proc=Path(proc_root)/str(expected['pid'])
        while proc.exists():
            remaining()
            try: current=identity(proc_root,expected['pid'])
            except (FileNotFoundError,ProcessLookupError):
                _handoff_require(not proc.exists(),'partly unread live QEMU');break
            _handoff_require(str(current['start'])==str(expected['startTicks']) and
                current['argv']==expected['argv'],'QEMU PID reused or argv changed')
            pause(min(0.25,remaining()))
        def stopped():
            remaining();row['pidFileDisposition']=_handoff_local_guard(owner)
            _handoff_require(regular_file(source)==source_identity,'original image replaced/resized')
            for p,native in destination_parents.items():
                actual=_handoff_native(Path(p),directory=True)
                _handoff_require(all(actual[k]==native[k] for k in ('dev','ino','mode','uid','gid')),
                    'destination parent drift')
            _handoff_no_openers(source,expected['pid'],proc_root,remaining)
        stopped();row['qemuStopped']=True;save()
        until=clock()+180
        row['image']=_handoff_copy(source,dest,stopped,remaining)
        row.update(complete=True,offlineImageCopied=True,localFrameClosed=True,originLeaseHeldAtClosure=True)
        save();return row
    except BaseException as error:
        row['complete']=False
        row['errors'].append(type(error).__name__+': '+str(error));save();raise


def upgrade_profile(profiles):
    from upgrade_fixture import environment
    if len(profiles)!=1:
        raise ValueError('upgrade data plane requires one upgrade profile; never pair start')
    profile=profiles[0];environment(profile)
    for key in ('identity','knownHosts'):regular_file(Path(profile[key]))
    if Path(profile['rigRoot']).resolve()!=Path(profile['rigRoot']):
        raise ValueError('upgrade root is redirected')
    return [profile]


def assert_upgrade_stopped(profile):
    """Check only the explicit upgrade fixture; never stop or adopt anything."""
    from upgrade_fixture import environment,host_prefixes_free
    value=environment(profile)
    rows=json.loads(run(['ip','-j','link','show']))
    if type(rows) is not list or any(type(r) is not dict or type(r.get('ifname')) is not str for r in rows):
        raise ValueError('complete host link inventory required')
    if any(r['ifname'].startswith('bmr241') for r in rows):
        raise ValueError('upgrade fixture links already exist')
    if any(p.name.startswith('bmr241') for p in Path('/var/run/netns').iterdir()):
        raise ValueError('upgrade fixture namespaces already exist')
    host_prefixes_free(json.loads(run(['ip','-j','-4','addr','show'])),
                       json.loads(run(['ip','-j','-4','route','show','table','all'])),value)
    for port in (2223,18081,value['peerCliPort']):
        with socket.socket() as guard:guard.bind(('127.0.0.1',port))
    image=Path(value['image']);regular_file(image)
    if image_openers(image) or run(['losetup','-j',str(image)]).strip():
        raise ValueError('upgrade image is open or mounted')
    config=(value['work']+'/accel-ppp.conf').encode()
    for directory in Path('/proc').iterdir():
        if not directory.name.isdigit():continue
        try:argv=(directory/'cmdline').read_bytes().split(b'\0')
        except (FileNotFoundError,ProcessLookupError):continue
        if config in argv:raise ValueError('the dedicated upgrade peer is already running')


def upgrade_checkpoint(profiles,peer_proof,out,report,save):
    """Reuse the original stopped-image backup and pinned-peer checkpoint."""
    from upgrade_fixture import environment,environment_sha
    profile=upgrade_profile(profiles)[0];value=environment(profile)
    assert_upgrade_stopped(profile)
    donor=json.loads(peer_proof.read_bytes())
    proof=prepare_upgrade_peer(profile,donor,report,save)
    report['environment']=value;report['peerFiles']=peer_files(Path(value['work']),proof)
    chap=Path(value['work'])/'chap-secrets';regular_file(chap)
    if file_hash(chap)!=proof['chapSha256']:raise ValueError('dedicated chap body changed')
    report['peerFiles'][str(chap)]=proof['chapSha256']
    report['inputs']={str(peer_proof):file_hash(peer_proof)}
    qemu=Path(shutil.which('qemu-system-x86_64')).resolve(strict=True)
    report['qemu']=dict(path=str(qemu),sha256=file_hash(qemu))
    image=Path(value['image']);identity=regular_file(image);digest=file_hash(image)
    backup_root=Path(profile['rigRoot'])/'backups'
    if backup_root.is_symlink():raise ValueError('backup root is symlinked')
    backup_root.mkdir(mode=0o700,exist_ok=True)
    backup_dir=backup_root/('upgrade241-start-'+str(time.time_ns()));backup_dir.mkdir(mode=0o700)
    backup=backup_dir/'openwrt.img'
    row=dict(vm=profile['name'],image=str(image),identity=identity,sha256=digest,backup=str(backup))
    report['images']=[row];save()
    run(['cp','--sparse=always','--reflink=auto','--',str(image),str(backup)],timeout=180)
    backup.chmod(0o600)
    if regular_file(image)!=identity or file_hash(image)!=digest or file_hash(backup)!=digest:
        raise ValueError('upgrade image changed or backup differs')
    row['backupVerified']=True;save();assert_upgrade_stopped(profile)


def prepare_upgrade_peer(profile,proof,report,save):
    """Copy only existing pinned peer artifacts into a fresh disjoint workdir."""
    from upgrade_fixture import environment,environment_sha,peer_config
    value=environment(profile);donor=Path(profile['rigRoot']).parent/'bm-rig'/'work'
    opening=peer_files(donor,proof);target=Path(value['work'])
    if target.exists() or target.is_symlink():raise ValueError('fresh dedicated peer workspace required; inspect any partial preparation')
    binaries=proof['binaryInputs']
    if not 2<=len(binaries)<=256:raise ValueError('bounded declared peer binary inputs required')
    source_rows={};total=0
    for name,digest in binaries.items():
        path=donor/'accel-ppp/build'/name;identity=regular_file(path);total+=identity['size']
        if identity['size']>32<<20 or total>128<<20:raise ValueError('peer copy body budget exceeded')
        source_rows[name]=(identity,digest)
    target.mkdir(mode=0o700)
    report['peerPreparation']=dict(complete=False,environmentSha256=environment_sha(value),sourceFiles=opening,files={});save()
    for name,(identity,digest) in source_rows.items():
        source=donor/'accel-ppp/build'/name;dest=target/'accel-ppp/build'/name
        dest.parent.mkdir(mode=0o700,parents=True,exist_ok=True);shutil.copy2(source,dest)
        if regular_file(source)!=identity or file_hash(source)!=digest or file_hash(dest)!=digest:
            raise ValueError('byte-exact peer staging or native source closing drift')
        report['peerPreparation']['files'][name]=dict(sha256=digest,identity=regular_file(dest));save()
    config=peer_config(Path(__file__).with_name('accel-ppp.conf.tmpl').read_text(),value).encode()
    with (target/'accel-ppp.conf').open('xb') as stream:stream.write(config)
    (target/'accel-ppp.conf').chmod(0o600)
    with (target/'chap-secrets').open('xb') as stream:stream.write(b'rig * rigpass *\n')
    (target/'chap-secrets').chmod(0o600)
    if peer_files(donor,proof)!=opening:raise ValueError('original peer source closing drift')
    result=dict(complete=True,environmentSha256=environment_sha(value),binaryInputs=copy_binary_pins(binaries),
                configSha256=file_hash(target/'accel-ppp.conf'),chapSha256=file_hash(target/'chap-secrets'))
    report['peerPreparation'].update(result);save();return result


def copy_binary_pins(binaries):
    # Reuse peer_files validation; detach the mutable report from its donor.
    return {name:digest for name,digest in binaries.items()}


def upgrade_host_epoch(value,*,clients=False):
    from upgrade_fixture import validate_environment,host_link_plan
    value=validate_environment(value);result={}
    for entry in host_link_plan(value):
        name=entry['name'];root=Path('/sys/class/net')/name
        if not root.is_dir():raise ValueError('dedicated host link disappeared')
        def text(key):
            raw=(root/key).read_text()
            if len(raw)>128:raise ValueError('bounded link attribute')
            return raw.strip()
        index=int(text('ifindex'));parent=int(text('iflink'));flags=int(text('flags'),16)
        if index<=0 or parent<=0 or not flags&1:raise ValueError('dedicated host link identity/down state')
        master=(root/'master').resolve().name if (root/'master').is_symlink() else None
        row=dict(ifindex=index,iflink=parent,address=text('address'),type=int(text('type')),master=master)
        if name in value['bridges'].values():
            side=next(k for k,v in value['bridges'].items() if v==name)
            expected=[value['taps'][side]]+(['bmr241u1'] if side=='lan' and clients else [])
            if sorted(p.name for p in (root/'brif').iterdir())!=sorted(expected) or row['address']!=value['bridgeMacs'][side]:
                raise ValueError('complete dedicated bridge membership/MAC differs')
        result[name]=row
    return result


def upgrade_peer_epoch(value):
    from upgrade_fixture import validate_environment
    from flow_process import identity
    value=validate_environment(value);work=Path(value['work']);pidfile=work/'accel-pppd.pid';regular_file(pidfile)
    raw=pidfile.read_text().strip()
    if not re.fullmatch('[1-9][0-9]{0,9}',raw):raise ValueError('dedicated peer PID unread')
    pid=int(raw);expected=[str(work/'accel-ppp/build/accel-pppd/accel-pppd'),'-d','-c',str(work/'accel-ppp.conf'),'-p',str(pidfile)]
    before=identity('/proc',pid);exe=Path('/proc',raw,'exe').resolve(strict=True)
    status=Path('/proc',raw,'status').read_text();uid=re.search(r'^Uid:\s+0\s+0\s+0\s+0$',status,re.M)
    if before['argv']!=expected or str(exe)!=expected[0] or uid is None:
        raise ValueError('dedicated peer argv/executable/root owner differs')
    result=dict(identity=before,executable=regular_file(exe),sha256=file_hash(exe))
    if identity('/proc',pid)!=before:raise ValueError('dedicated peer epoch changed')
    return result


def upgrade_start(profiles,previous,report,save):
    """Add only the reviewed upgrade NIC/peer graph to one stopped VM."""
    from upgrade_fixture import environment,host_link_plan
    profile=upgrade_profile(profiles)[0];value=environment(profile)
    if (previous.get('complete') is not True or previous.get('phase')!='checkpoint' or
            previous.get('hostBoot')!=report['hostBoot'] or previous.get('profiles')!=report['profiles'] or
            previous.get('environment')!=value):
        raise ValueError('complete same-boot upgrade-only checkpoint required')
    assert_upgrade_stopped(profile)
    images=previous.get('images',[])
    if len(images)!=1 or images[0].get('image')!=value['image']:
        raise ValueError('exact single upgrade image checkpoint required')
    image=images[0]
    if (image.get('backupVerified') is not True or regular_file(image['image'])!=image['identity'] or
            file_hash(image['image'])!=image['sha256'] or file_hash(image['backup'])!=image['sha256']):
        raise ValueError('upgrade image or verified backup changed')
    for path,digest in previous['peerFiles'].items():
        regular_file(path)
        if file_hash(path)!=digest:raise ValueError('dedicated peer input changed')
    qemu=previous['qemu']
    if file_hash(qemu['path'])!=qemu['sha256']:raise ValueError('QEMU executable changed')
    report['hostRuntime']=require_pppoe();assert_upgrade_stopped(profile)
    report.update(environment=value,createdLinks=[],linkJournal=[],retainedControls=[],vms=[],
                  peerFiles=dict(previous['peerFiles']),qemu=dict(qemu));save()
    stamp=str(time.time_ns());work=Path(profile['rigRoot'])/'work';peer_work=Path(value['work'])
    for base,names in ((work,('qemu.pid','qemu.sock','console.sock')),(peer_work,('accel-pppd.pid',))):
        for name in names:
            dest=base/(name+'.before-upgrade241-'+stamp);retire_control(base,name,dest)
            if dest.exists():report['retainedControls'].append(str(dest));save()
    for row in host_link_plan(value):
        create_link(row['name'],row['create'],report,save)
        for argv in row['setup']:run(argv)
    report['hostLinkEpoch']=upgrade_host_epoch(value);save()
    peer=[str(peer_work/'accel-ppp/build/accel-pppd/accel-pppd'),'-d','-c',str(peer_work/'accel-ppp.conf'),
          '-p',str(peer_work/'accel-pppd.pid')]
    report['peerIntent']=dict(argv=peer,attempted=True,closed=False);save();run(peer)
    pid=int((peer_work/'accel-pppd.pid').read_text())
    if Path('/proc',str(pid),'cmdline').read_bytes().rstrip(b'\0').decode().split('\0')!=peer:
        raise ValueError('dedicated peer process identity differs')
    report['peerIntent'].update(pid=pid,closed=True);report['peerEpoch']=upgrade_peer_epoch(value);save()
    argv=expected_upgrade_argv(profile);argv[0]=qemu['path']
    row=dict(vm=profile['name'],ssh='127.0.0.1:2223',argv=argv);report['vms'].append(row);save()
    subprocess.run(argv,cwd='/',input=b'',capture_output=True,check=True,timeout=45)
    row['pid']=int((work/'qemu.pid').read_text());save()
    if Path('/proc',str(row['pid']),'cmdline').read_bytes().rstrip(b'\0').decode().split('\0')!=argv:
        raise ValueError('upgrade QEMU command differs')
    ssh=ssh_args('vm','127.0.0.1',2223,profile['identity'],profile['knownHosts'])
    deadline=time.monotonic()+240;row['readiness']=[]
    while time.monotonic()<deadline:
        got=subprocess.run(ssh+['ubus -t 8 call system board'],input=b'',capture_output=True,timeout=15)
        row['readiness'].append(dict(at=time.time(),exit=got.returncode,stderr=got.stderr.decode(errors='replace')));save()
        if got.returncode==0:
            board=json.loads(got.stdout)
            if board.get('hostname')!=profile['name'] or board.get('release',{}).get('target')!='x86/64' or 'QEMU' not in board.get('model',''):
                raise ValueError('upgrade guest identity differs')
            row.update(board=board,boot=run(ssh+['cat /proc/sys/kernel/random/boot_id']).decode().strip());save();return
        time.sleep(3)
    raise RuntimeError('pinned upgrade SSH not ready; inspect console, never replay startup')


def create_link(name, argv, report, save):
    # Persist intent first: the command can take effect even if the controller
    # dies before it receives the exit code. Recovery never adopts/removes it.
    entry = dict(name=name, state='intent', argv=argv)
    report.setdefault('linkJournal', []).append(entry); save()
    run(argv)
    entry['state'] = 'created'
    report['createdLinks'].append(name); save()


def start(profiles, previous, report, save):
    if (previous.get('complete') is not True or previous.get('phase') != 'checkpoint'
            or previous.get('hostBoot') != report['hostBoot'] or previous.get('profiles') != report['profiles']):
        raise ValueError('complete checkpoint on this host boot with these profiles required')
    assert_stopped(profiles)
    for row in previous['images']:
        if (not row.get('backupVerified') or regular_file(row['image']) != row['identity']
                or file_hash(row['image']) != row['sha256'] or file_hash(row['backup']) != row['sha256']):
            raise ValueError('image or verified backup changed')
    for path, digest in previous['peerFiles'].items():
        regular_file(path)
        if file_hash(path) != digest: raise ValueError('peer input changed')
    qemu = previous['qemu']
    if file_hash(qemu['path']) != qemu['sha256']: raise ValueError('QEMU executable changed')
    work = Path(profiles[0]['rigRoot'])/'work'
    if client_inventory(work) != previous['oldClients']: raise ValueError('old inventory changed')
    assert_stopped(profiles)
    # A kernel change can remove PPP support. Fail before retiring ownership
    # records or creating any network objects, rather than leaving a partial lab.
    report['hostRuntime'] = require_pppoe()
    stamp = str(time.time_ns())
    report['retainedControls'] = []; report['createdLinks'] = []; report['vms'] = []; save()
    # Preserve stale control objects; never kill a reused PID.
    for p in profiles:
        w = Path(p['rigRoot'])/'work'
        for name in ['qemu.pid', 'qemu.sock', 'console-control.sock' if p['role']=='scale' else 'console.sock'] + (['accel-pppd.pid'] if p['role']=='scale' else []):
            dest = w/(name+'.before-resume-'+stamp)
            retire_control(w, name, dest)
            if dest.exists(): report['retainedControls'].append(str(dest)); save()
    if (work/'transport-clients').exists():
        dest = work/('transport-clients.before-resume-'+stamp)
        (work/'transport-clients').rename(dest)
        report['retainedClients'] = str(dest); save()
    for name in ['bmr-lan', 'bmr-wan']:
        create_link(name, ['ip','link','add',name,'type','bridge'], report, save)
        run(['ip','link','set',name,'up'])
    for name, bridge in [('bmr-tap0','bmr-lan'), ('bmr-tap1','bmr-wan')]:
        create_link(name, ['ip','tuntap','add','dev',name,'mode','tap','user','root'], report, save)
        run(['ip','link','set',name,'master',bridge]); run(['ip','link','set',name,'up'])
    for vlan in previous['vlans']:
        name = 'bmr-wan.'+str(vlan)
        create_link(name, ['ip','link','add','link','bmr-wan','name',name,'type','vlan','id',str(vlan)], report, save)
        run(['ip','link','set',name,'up'])
    save()
    peer = [str(work/'accel-ppp/build/accel-pppd/accel-pppd'), '-d','-c',str(work/'accel-ppp.conf'),'-p',str(work/'accel-pppd.pid')]
    run(peer); report['peerPid'] = int((work/'accel-pppd.pid').read_text()); save()
    if str(work/'accel-ppp.conf').encode() not in Path('/proc',str(report['peerPid']),'cmdline').read_bytes().split(b'\0'):
        raise ValueError('peer process identity differs')
    for p in reversed(profiles):
        argv = reference_argv(p['rigRoot']) if p['role']=='scale' else upgrade_argv(p['rigRoot'])
        argv[0] = qemu['path']
        row = dict(vm=p['name'],ssh=f"127.0.0.1:{p['port']}",argv=argv)
        report['vms'].append(row); save()
        subprocess.run(argv, cwd='/', input=b'', capture_output=True, check=True, timeout=45)
        row['pid'] = int((Path(p['rigRoot'])/'work/qemu.pid').read_text()); save()
        actual = Path('/proc',str(row['pid']),'cmdline').read_bytes().rstrip(b'\0').decode().split('\0')
        if actual != argv: raise ValueError('QEMU command differs')
        ssh = ssh_args('vm','127.0.0.1',p['port'],p['identity'],p['knownHosts'])
        deadline = time.monotonic()+240
        row['readiness'] = []
        while time.monotonic()<deadline:
            got = subprocess.run(ssh+['ubus -t 8 call system board'], input=b'', capture_output=True, timeout=15)
            row['readiness'].append(dict(at=time.time(),exit=got.returncode,stderr=got.stderr.decode(errors='replace')))
            if got.returncode == 0:
                board = json.loads(got.stdout)
                if board.get('hostname') != p['name'] or board.get('release',{}).get('target') != 'x86/64' or 'QEMU' not in board.get('model',''):
                    raise ValueError('guest identity differs')
                row['board'] = board
                row['boot'] = run(ssh+['cat /proc/sys/kernel/random/boot_id']).decode().strip()
                break
            time.sleep(3)
        else: raise RuntimeError('pinned SSH did not become ready; inspect console, do not replay startup')
        save()


@contextlib.contextmanager
def lab_locks(profiles):
    with contextlib.ExitStack() as stack:
        for p in profiles: stack.enter_context(target_lock(p))
        yield
