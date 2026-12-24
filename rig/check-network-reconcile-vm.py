#!/usr/bin/env python3
"""Check real libuci network reconciliation in isolated temporary VM directories.

No bus attachment, network reload, service restart or live config write. The
input is a pinned saved network file; reports contain section names, not secrets.
"""
import argparse
import io
import json
import pathlib
import re
import tarfile

from lab_session import LabSession, digest
from rig_cases import RIG, load_profile
from rig_runner import fingerprint, save_json, source_hashes, target_lock
from support_boundary import POOL


def module_bundle():
    files = {}
    for path in sorted((RIG.parent / 'packages').glob('*/files/usr/share/ucode/**/*.uc')):
        name = path.relative_to(next(p for p in path.parents if p.name == 'ucode')).as_posix()
        if name in files or path.is_symlink() or not re.fullmatch(r'[A-Za-z0-9_/.-]+\.uc', name):
            raise ValueError('duplicate or unsafe source module')
        files[name] = path.read_bytes()
    if 'bm/pppoe/ctl/network.uc' not in files: raise ValueError('network reconciler missing')
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode='w') as archive:
        for name, body in files.items():
            info = tarfile.TarInfo(name); info.size = len(body); info.mode = 0o600
            archive.addfile(info, io.BytesIO(body))
    return output.getvalue(), {name: digest(body) for name, body in files.items()}


def cleanup_script(remote, modules, extra_files=()):
    if not re.fullmatch(r'/tmp/bm-rig-transition-[0-9]+', remote): raise ValueError('invalid owned directory')
    if any(not re.fullmatch(r'bm/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+\.uc', name) for name in modules):
        raise ValueError('invalid module cleanup path')
    if any(not re.fullmatch(r'(?:(?:config|delta)/)?[a-z][a-z0-9_.-]*', name) for name in extra_files):
        raise ValueError('invalid extra cleanup file')
    names = ['code/'+name for name in modules] + ['code.tar','network.input','pool.json','probe.uc','cleanup.sh','cleanup-previous.sh','config/network','delta/network'] + list(extra_files)
    dirs = {'code','config','delta','override'}
    for name in modules:
        dirs.update('code/'+p.as_posix() for p in pathlib.PurePosixPath(name).parents if str(p) != '.')
    # Feed this through a checked file. Dropbear has a much smaller remote
    # command limit than the shell's argv limit at this module count.
    return ('#!/bin/sh\nset -eu\n[ ! -L '+remote+' ]\ncd '+remote+'\n[ "$(pwd -P)" = '+remote+' ]\nrm -f '+
        ' '.join(names)+'\nrmdir '+' '.join(sorted(dirs, key=lambda p:(p.count('/'),p), reverse=True))+
        '\ncd /\nrmdir '+remote+'\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['profile', 'network', 'network-sha256', 'out']: parser.add_argument('--'+name, required=True)
    parser.add_argument('--cleanup-from', help='previous failed cleanup receipt on this exact VM; original result stays unchanged')
    args = parser.parse_args(); profile = load_profile(args.profile)
    if profile['role'] not in ['scale', 'upgrade']: parser.error('isolated lab VM required')
    source, out = pathlib.Path(args.network).resolve(), pathlib.Path(args.out).resolve()
    if out.is_relative_to(RIG.parent) or fingerprint(source) != args.network_sha256:
        parser.error('external output and exact input SHA-256 required')
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    bundle, modules = module_bundle()
    report = dict(schema=1, complete=False, acceptance=False, target=profile['name'],
        ssh=f'{profile["host"]}:{profile["port"]}', inputSha256=args.network_sha256,
        sourceSha256=source_hashes(), modules=modules, bundleSha256=digest(bundle),
        profileSha256=fingerprint(args.profile), scope='isolated real libuci write; no netifd/fw4 execution')
    vm = LabSession(profile, out, report); created = False
    command = r'cat /proc/sys/kernel/random/boot_id; find /etc/config -type f -exec sha256sum {} \; | sort; pidof netifd ubusd bm-agent bm-pppoe-pool bm-wan-bind; sha256sum /usr/lib/ucode/uci.so'
    before = None
    with target_lock(profile):
        try:
            vm.ownership(); board = vm.call('board', 'system', 'board')
            vm.check('expected VM', board.get('hostname') == vm.hostname and board.get('release', {}).get('target') == 'x86/64')
            before = vm.read('live-before', command)
            vm.run('stage', 'umask 077; mkdir '+vm.remote); created = True
            if args.cleanup_from:
                receipt_path = pathlib.Path(args.cleanup_from).resolve()
                receipt = json.loads(receipt_path.read_text())
                if (receipt.get('modules') != modules or receipt.get('profileSha256') != report['profileSha256']
                    or receipt.get('target') != profile['name'] or not receipt.get('cleanupError')
                    or receipt.get('inputSha256') != args.network_sha256): raise ValueError('cleanup receipt does not match this source, input and VM')
                old = receipt['remote']; script = cleanup_script(old, modules)
                vm.check('saved cleanup bundle identity', vm.read('saved-bundle', 'sha256sum '+old+'/code.tar').decode().split()[0] == receipt['bundleSha256'])
                vm.upload('cleanup-previous.sh', script.encode())
                vm.run('cleanup-previous', 'sh -n '+vm.remote+'/cleanup-previous.sh && sh '+vm.remote+'/cleanup-previous.sh')
                report['cleanupOf'] = dict(path=str(receipt_path), sha256=fingerprint(receipt_path), complete=True)
            vm.run('directories', 'mkdir '+ ' '.join(vm.remote+'/'+p for p in ['code','config','delta','override']))
            vm.upload('code.tar', bundle)
            vm.upload('network.input', source.read_bytes())
            vm.upload('pool.json', json.dumps(POOL).encode())
            vm.upload('probe.uc', (RIG/'network-reconcile-probe.uc').read_bytes())
            vm.run('prepare', 'tar -C '+vm.remote+'/code -xf '+vm.remote+'/code.tar && cp '+vm.remote+'/network.input '+vm.remote+'/config/network')
            result = vm.read('probe', "ucode -L '"+vm.remote+"/code/*.uc' "+vm.remote+'/probe.uc '+vm.remote)
            report['probe'] = json.loads(result)
            vm.check('reconcile preserves every prior section and is idempotent', report['probe'].get('complete') is True)
            report['complete'] = True
        except Exception as error: report['error'] = f'{type(error).__name__}: {error}'
        finally:
            try:
                if created:
                    vm.upload('cleanup.sh', cleanup_script(vm.remote, modules).encode())
                    vm.run('cleanup-files', 'sh -n '+vm.remote+'/cleanup.sh && sh '+vm.remote+'/cleanup.sh')
                    report['temporaryFilesRemoved'] = True
            except Exception as error:
                report['cleanupError'] = f'{type(error).__name__}: {error}'; report['complete'] = False
            try:
                if before is not None: vm.check('live configuration boot and service identities unchanged', before == vm.read('live-after', command))
            except Exception as error:
                report['liveStateError'] = f'{type(error).__name__}: {error}'; report['complete'] = False
            report['inputsUnchanged'] = (report['sourceSha256'] == source_hashes() and report['modules'] == module_bundle()[1]
                and fingerprint(source) == args.network_sha256 and fingerprint(args.profile) == report['profileSha256'])
            report['complete'] = report['complete'] and report['inputsUnchanged']; vm.save()
    print(json.dumps({k: report.get(k) for k in ['complete','error','cleanupError','inputsUnchanged']}))
    return 0 if report['complete'] else 1


if __name__ == '__main__': raise SystemExit(main())
