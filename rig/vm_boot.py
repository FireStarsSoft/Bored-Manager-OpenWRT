"""Pinned, idempotent resume of the existing scale VM; never stop or repair it."""
import hashlib
import contextlib
import os
import pathlib
import re
import stat
import subprocess
import time

from measurement_quality import process_identity


def file_hash(path):
    with pathlib.Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def reference_argv(root):
    root = pathlib.Path(root)
    if (not root.is_absolute() or root.name != 'bm-rig' or '..' in root.parts
            or not re.fullmatch(r'/[A-Za-z0-9_./-]+', str(root))):
        raise ValueError('invalid reference rig root')
    work = root/'work'
    return ['qemu-system-x86_64', '-name', 'bm-scale-s500', '-enable-kvm', '-cpu', 'host', '-smp', '2', '-m', '2048',
            '-drive', f'file={work}/openwrt.img,if=virtio,format=raw',
            '-netdev', 'tap,id=lan,ifname=bmr-tap0,script=no,downscript=no',
            '-device', 'virtio-net-pci,netdev=lan,mac=52:54:00:50:00:01',
            '-netdev', 'user,id=management,hostfwd=tcp:127.0.0.1:2222-:22,hostfwd=tcp:127.0.0.1:18080-:80',
            '-device', 'virtio-net-pci,netdev=management,mac=52:54:00:50:00:02',
            '-netdev', 'tap,id=carrier,ifname=bmr-tap1,script=no,downscript=no',
            '-device', 'virtio-net-pci,netdev=carrier,mac=52:54:00:50:00:03', '-display', 'none',
            '-chardev', f'socket,id=console,path={work}/console-control.sock,server=on,wait=off,logfile={work}/console.log,logappend=on',
            '-serial', 'chardev:console', '-monitor', f'unix:{work}/qemu.sock,server,nowait',
            '-pidfile', str(work/'qemu.pid'), '-daemonize']


def regular_file(path):
    path = pathlib.Path(path)
    if path.resolve() != path or not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError('file is symlinked or not a regular file: '+str(path))
    row = path.stat()
    return {'device': row.st_dev, 'inode': row.st_ino, 'size': row.st_size, 'uid': row.st_uid}


def process(root, proc_root=pathlib.Path('/proc')):
    root, proc_root = pathlib.Path(root), pathlib.Path(proc_root)
    expected = reference_argv(root)
    pid_file = root/'work/qemu.pid'
    regular_file(pid_file)
    text = pid_file.read_text().strip()
    if not re.fullmatch(r'[1-9][0-9]*', text): raise ValueError('invalid QEMU pidfile')
    directory = proc_root/text
    if not directory.exists(): return None
    raw_stat = (directory/'stat').read_text()
    argv = (directory/'cmdline').read_bytes().rstrip(b'\0').decode().split('\0')
    executable = (directory/'exe').resolve(strict=True)
    if executable.name != 'qemu-system-x86_64' or argv not in [expected, [str(executable), *expected[1:]]]:
        raise ValueError('saved PID is not the exact reference QEMU command')
    uid = re.search(r'^Uid:\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)$', (directory/'status').read_text(), re.M)
    if uid is None or any(int(value) != os.getuid() for value in uid.groups()):
        raise ValueError('QEMU is not owned by the calling user')
    if (directory/'stat').read_text() != raw_stat:
        # CPU counters change while running; only PID/start identity must stay.
        if process_identity({'path': text, 'stat': raw_stat}) != process_identity({'path': text, 'stat': (directory/'stat').read_text()}):
            raise ValueError('QEMU changed while capturing identity')
    return {'pid': int(text), 'startTime': process_identity({'path': text, 'stat': raw_stat})[1],
            'argv': argv, 'cwd': str((directory/'cwd').resolve(strict=True)),
            'executable': str(executable), 'executableSha256': file_hash(executable)}


def validate(spec):
    if (type(spec.get('schema')) is not int or spec['schema'] != 1 or spec.get('vm') != 'bm-scale-s500'
            or spec.get('ssh') != '127.0.0.1:2222' or spec.get('http') != 'http://127.0.0.1:18080'
            or type(spec.get('pid')) is not int or spec['pid'] <= 0
            or type(spec.get('startTime')) is not int or spec['startTime'] < 0):
        raise ValueError('not the reference scale VM descriptor')
    root = pathlib.Path(spec['rigRoot']); expected = reference_argv(root)
    executable = pathlib.Path(spec['executable'])
    if (not executable.is_absolute() or executable.name != 'qemu-system-x86_64'
            or executable.resolve() != executable or spec.get('argv') not in [expected, [str(executable), *expected[1:]]]
            or spec.get('cwd') != '/' or spec.get('uid') != os.getuid()
            or file_hash(executable) != spec.get('executableSha256')):
        raise ValueError('executable, arguments, cwd or owner changed')
    if root.resolve() != root or regular_file(root/'work/openwrt.img') != spec.get('imageIdentity'):
        raise ValueError('image path/inode/size/owner changed; inspect before resuming')
    for file, kind in [('console-control.sock', 'socket'), ('qemu.sock', 'socket'), ('console.log', 'file'), ('qemu.pid', 'file')]:
        path = root/'work'/file
        if path.is_symlink() or path.resolve() != path:
            raise ValueError('symlinked VM control path')
        if path.exists() and not ((kind == 'file' and path.is_file()) or (kind == 'socket' and stat.S_ISSOCK(path.stat().st_mode))):
            raise ValueError('unexpected VM control path type')
    return root


def capture(root, proc_root=pathlib.Path('/proc')):
    root = pathlib.Path(root)
    current = process(root, proc_root)
    if current is None: raise ValueError('capture requires a running reference VM')
    spec = dict(schema=1, vm='bm-scale-s500', ssh='127.0.0.1:2222', http='http://127.0.0.1:18080',
                rigRoot=str(root), uid=os.getuid(), imageIdentity=regular_file(root/'work/openwrt.img'), **current)
    validate(spec)
    return spec


def image_openers(image, proc_root=pathlib.Path('/proc')):
    identity = pathlib.Path(image).stat()
    found = set()
    for directory in pathlib.Path(proc_root).iterdir():
        if not directory.name.isdigit(): continue
        try:
            for path in (directory/'fd').iterdir():
                try:
                    opened = path.stat()
                    if (opened.st_dev, opened.st_ino) == (identity.st_dev, identity.st_ino): found.add(int(directory.name))
                except (FileNotFoundError, ProcessLookupError):
                    continue
        except (FileNotFoundError, ProcessLookupError):
            continue
        except PermissionError as error:
            raise ValueError('cannot rule out another image opener') from error
    return sorted(found)


def resume(spec, proc_root=pathlib.Path('/proc'), *, launch_guard=contextlib.nullcontext):
    """Start only this stopped VM. A running matching VM is a no-op.

    Refuse another image opener (including an in-progress backup), altered
    executable/argv or foreign PID. Never kill, remove a pidfile, edit an image,
    recreate bridges, or refresh an SSH host key to make startup succeed.
    """
    root = validate(spec); proc_root = pathlib.Path(proc_root)
    pid_file = root/'work/qemu.pid'
    current = process(root, proc_root) if pid_file.exists() else None
    if current:
        if current['executable'] != spec['executable'] or current['executableSha256'] != spec['executableSha256']:
            raise ValueError('running QEMU executable differs')
        return {'alreadyRunning': True, 'launched': False, 'process': current}
    # The CLI supplies the shared target lock here. A controller already
    # holding that lock can use the primitive without reacquiring it.
    with launch_guard():
        validate(spec)
        current = process(root, proc_root) if pid_file.exists() else None
        if current:
            if current['executable'] != spec['executable'] or current['executableSha256'] != spec['executableSha256']:
                raise ValueError('running QEMU executable differs')
            return {'alreadyRunning': True, 'launched': False, 'process': current}
        if image_openers(root/'work/openwrt.img', proc_root):
            raise ValueError('image is open; refuse concurrent startup or interrupted backup')
        result = subprocess.run([spec['executable'], *spec['argv'][1:]], cwd=spec['cwd'],
                                env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C'},
                                capture_output=True, timeout=45)
        if result.returncode != 0:
            raise RuntimeError('QEMU resume failed: '+result.stderr.decode(errors='replace'))
        deadline = time.monotonic()+10
        while time.monotonic() < deadline:
            current = process(root, proc_root) if pid_file.exists() else None
            if current:
                if current['pid'] == spec['pid'] and current['startTime'] == spec['startTime']:
                    raise ValueError('resume did not create a new process identity')
                return {'alreadyRunning': False, 'launched': True, 'process': current}
            time.sleep(.25)
        raise RuntimeError('QEMU command returned without a verified new process')
