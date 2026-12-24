#!/usr/bin/env python3
"""Trial, enable or roll back verified host PPPoE modules, without installation.

The shared WSL kernel is affected. Review this operation separately from VM
maintenance. Enable proves load/probe/unload before leaving modules active.
No kernel replacement, force flags, autoload rules or service restart is used.
"""
import argparse
import datetime as dt
import fcntl
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import time

from rig_runner import save_json, source_hashes

NAMES = ('slhc', 'ppp_generic', 'pppox', 'pppoe')


def digest(path):
    with Path(path).open('rb') as stream: return hashlib.file_digest(stream, 'sha256').hexdigest()


def boot(): return Path('/proc/sys/kernel/random/boot_id').read_text().strip()


def pinned_json(path, pin):
    if not re.fullmatch(r'[0-9a-f]{64}', pin) or digest(path) != pin:
        raise ValueError('report checksum mismatch')
    return json.loads(Path(path).read_bytes())


def note_build_id(body):
    offset=0; found=[]
    while offset<len(body):
        if offset+12>len(body): raise ValueError('truncated ELF note')
        namesz,descsz,kind=struct.unpack_from('<III',body,offset); offset+=12
        name_end=offset+namesz; desc_start=offset+((namesz+3)&~3)
        desc_end=desc_start+descsz; end=desc_start+((descsz+3)&~3)
        if end>len(body): raise ValueError('truncated ELF note payload')
        if body[offset:name_end]==b'GNU\0' and kind==3: found.append(body[desc_start:desc_end].hex())
        offset=end
    if len(found)!=1 or not re.fullmatch(r'[0-9a-f]{40}',found[0]):
        raise ValueError('one SHA-1 build ID note required')
    return found[0]


def validate_modules(proof, root, release, config_sha):
    if (any(proof.get(key) is not True for key in ['complete','sourceUnchanged','hostUnchanged'])
            or proof.get('installed') is not False or proof.get('loaded') is not False
            or proof.get('kernel')!=release or proof.get('runningConfigSha256')!=config_sha
            or set(proof.get('modules',{}))!=set(NAMES)):
        raise ValueError('incomplete build or different host kernel/configuration')
    files={}
    for name in NAMES:
        item=proof['modules'][name]; path=root/'modules'/(name+'.ko')
        if (path.is_symlink() or path.parent.is_symlink() or not path.is_file()
                or Path(item.get('path','')).resolve()!=path.resolve()
                or digest(path)!=item.get('sha256')
                or not item.get('vermagic','').startswith(release+' ')
                or ' modversions ' not in item.get('vermagic','')+' '):
            raise ValueError('invalid module artifact: '+name)
        files[name]=path.resolve()
    return files


def live_state(name):
    root=Path('/sys/module')/name
    if not root.exists(): return None
    return dict(buildId=note_build_id((root/'notes/.note.gnu.build-id').read_bytes()),
                refcount=int((root/'refcnt').read_text()),
                holders=sorted(p.name for p in (root/'holders').iterdir()),
                initstate=(root/'initstate').read_text().strip())


def removable(state, expected):
    if (state['buildId']!=expected or state['refcount']!=0 or state['holders']
            or state['initstate']!='live'):
        raise ValueError('module identity changed or module is in use; refusing removal')


def wait_removable(name, expected, record, timeout=5):
    started=time.monotonic(); previous=object()
    while True:
        state=live_state(name); elapsed=time.monotonic()-started
        if state!=previous or elapsed>=timeout:
            record(dict(name=name,elapsedSeconds=round(elapsed,3),state=state)); previous=state
        if state is None: return None
        if state['buildId']!=expected or state['initstate']!='live':
            raise ValueError('module identity/state changed before removal: '+name)
        if state['refcount']==0 and not state['holders']:
            removable(state,expected); return state
        if elapsed>=timeout:
            raise ValueError('module still in use after bounded wait: '+name+' '+json.dumps(state))
        time.sleep(min(0.1,timeout-elapsed))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--phase',choices=['trial','enable','rollback'],required=True)
    for key in ['build-proof','build-sha256','out']: parser.add_argument('--'+key,required=True)
    parser.add_argument('--activation-proof'); parser.add_argument('--activation-sha256')
    parser.add_argument('--maintenance',action='store_true')
    args=parser.parse_args()
    if os.geteuid()!=0 or not args.maintenance: parser.error('explicit host maintenance and root required')
    if (args.phase=='rollback') != bool(args.activation_proof and args.activation_sha256):
        parser.error('rollback requires the original activation report and checksum')
    out=Path(args.out).resolve(); proof_path=Path(args.build_proof).resolve(strict=True)
    if out.exists() or out.is_relative_to(Path(__file__).resolve().parent.parent):
        parser.error('new external evidence directory required')
    release=os.uname().release; host_boot=boot()
    config_sha=hashlib.sha256(gzip.decompress(Path('/proc/config.gz').read_bytes())).hexdigest()
    proof=pinned_json(proof_path,args.build_sha256)
    files=validate_modules(proof,proof_path.parent,release,config_sha)
    activation=pinned_json(args.activation_proof,args.activation_sha256) if args.phase=='rollback' else None
    if activation and (activation.get('phase') not in ['enable','trial'] or activation.get('hostBoot')!=host_boot
                       or activation.get('buildSha256')!=args.build_sha256
                       or activation.get('ownershipAcquired') is not True or activation.get('restored') is True):
        parser.error('activation does not establish ownership on this host boot')
    out.mkdir(mode=0o700)
    report=dict(schema=1,phase=args.phase,complete=False,restored=False,active=False,installed=False,
                hostBoot=host_boot,kernel=release,buildSha256=args.build_sha256,buildProof=str(proof_path),
                sourceHashes=source_hashes(),commands=[],modules={},ownershipAcquired=False,
                startedAt=dt.datetime.now(dt.timezone.utc).isoformat())
    def save(): save_json(out/'result.json',report)
    def run(label,argv):
        entry=dict(label=label,argv=argv); report['commands'].append(entry); save()
        with (out/(str(len(report['commands']))+'-'+label+'.log')).open('xb') as log:
            got=subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=log,timeout=30,
                               env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
            log.write(got.stdout)
        entry['exit']=got.returncode; save()
        if got.returncode: raise RuntimeError(label+' failed; inspect the retained log')
        return got.stdout.decode()
    def check_boot():
        if boot()!=host_boot: raise ValueError('host boot changed')
    def unload():
        check_boot()
        def record(row): report.setdefault('removalChecks',[]).append(row); save()
        for name in reversed(NAMES):
            state=wait_removable(name,report['modules'][name]['buildId'],record)
            if state is None: continue
            run('unload-'+name,['rmmod',name])
            if live_state(name) is not None: raise ValueError('module still loaded: '+name)
        report['restored']=True; report['active']=False; save()
    def load_and_probe(label):
        check_boot(); report['restored']=False; save()
        for name,file in files.items():
            if digest(file)!=proof['modules'][name]['sha256']: raise ValueError('artifact changed before load')
            run(label+'-'+name,['insmod',str(file)])
            state=live_state(name)
            if not state or state['buildId']!=report['modules'][name]['buildId'] or state['initstate']!='live':
                raise ValueError('loaded module differs: '+name)
        with socket.socket(24,socket.SOCK_DGRAM,0): pass # AF_PPPOX, PX_PROTO_OE; no connection or traffic.
        report[label+'SocketProbe']=True; report['active']=True; save()
    save()
    with open('/run/lock/bm-host-pppoe.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        try:
            for name,file in files.items():
                ids=re.findall(r'Build ID: ([0-9a-f]{40})\b',run('identity-'+name,['readelf','-n',str(file)]))
                if len(ids)!=1: raise ValueError('module build ID missing or ambiguous')
                report['modules'][name]=dict(sha256=proof['modules'][name]['sha256'],buildId=ids[0])
            report['before']={name:live_state(name) for name in NAMES}; save()
            if activation:
                if report['modules']!=activation.get('modules'): raise ValueError('activation artifact identities differ')
            elif any(report['before'].values()):
                raise ValueError('module already loaded; do not claim ownership')
            report['ownershipAcquired']=True; save()
            if activation: unload()
            else:
                load_and_probe('trial'); unload(); report['rollbackProved']=True; save()
                if args.phase=='enable': load_and_probe('enabled')
            report['complete']=True
        except (Exception,KeyboardInterrupt) as error:
            report['error']=type(error).__name__+': '+str(error)
            if report['ownershipAcquired']:
                try: unload()
                except Exception as rollback_error: report['rollbackError']=str(rollback_error)
        finally:
            report['sourceUnchanged']=report['sourceHashes']==source_hashes()
            report['complete']=report['complete'] and report['sourceUnchanged']
            report['finishedAt']=dt.datetime.now(dt.timezone.utc).isoformat(); save()
    print(json.dumps({key:report.get(key) for key in ['complete','active','restored','rollbackProved','error','rollbackError']}))
    return 0 if report['complete'] else 1


if __name__=='__main__': raise SystemExit(main())
