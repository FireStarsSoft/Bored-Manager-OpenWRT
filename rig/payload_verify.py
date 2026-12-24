"""Read-only source correspondence for the three portable backend packages.

UI/LuCI SDK transformations and compiled native payloads are outside this
source-only proof. Modified conffiles need one of the two closed rig witnesses;
neither a package version nor a standalone state file grants an exception.
"""
import hashlib
import json
import os
import pathlib
import re
import runpy
import shlex
import stat
import time

from decision_session import bounded_command, decode, read_regular
from lab_session import LabSession
from measurement_quality import process_identity
from rig_runner import save_json
from vm_boot import file_hash, reference_argv, regular_file
from lab_resume import upgrade_argv, expected_upgrade_argv

PACKAGES = ('bm-agent', 'bm-pppoe-pool', 'bm-wanbind')
CONFIGS = tuple('/etc/config/'+n for n in ('network', 'firewall', 'dhcp', 'bm_agent', 'bm_pppoe', 'bm_wanbind'))
CONFFILES = frozenset('/etc/config/'+n for n in ('bm_agent', 'bm_pppoe', 'bm_wanbind'))
MAX_FILES, MAX_FILE, MAX_INPUT, MAX_BYTES = 1024, 4 << 20, 8 << 20, 32 << 20
MAX_SECONDS, READ_SECONDS, BATCH = 180, 15, 16
BOOT = r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}'
RIG = pathlib.Path(__file__).resolve().parent
COLLECTOR = runpy.run_path(str(RIG/'collect-packages.py'))
TOOLS = ('verify-payload-vm.py', 'payload_verify.py', 'collect-packages.py', 'decision_session.py',
         'lab_session.py', 'rig_runner.py', 'rig_cases.py', 'observe.py', 'vm_boot.py',
         'lab_resume.py', 'measurement_quality.py', 'elapsed_clock.py', 'pass_totals.py')


def local_path_text(value, host):
    """Translate only explicit drive-absolute Windows paths and WSL /mnt drives."""
    try: text = os.fspath(value)
    except TypeError: raise ValueError('unsafe local path type') from None
    if (not isinstance(text,str) or not text or len(text)>4096 or host not in ('nt','posix')
            or any(ord(c)<32 for c in text) or '..' in re.split(r'[/\\]',text)
            or text.startswith(('//','\\'))):
        raise ValueError('unsafe local path')
    drive = re.fullmatch(r'([A-Za-z]):[/\\](.*)',text)
    if drive:
        suffix=drive[2].replace('\\','/')
        if ':' in suffix: raise ValueError('unsafe local drive path')
        return (drive[1].upper()+':/' if host=='nt' else '/mnt/'+drive[1].lower()+'/')+suffix
    if re.match(r'^[A-Za-z]:',text): raise ValueError('drive-relative local path')
    if host=='nt':
        mount=re.fullmatch(r'/mnt/([a-z])(?:/(.*))?',text)
        if mount:
            suffix=mount[2] or ''
            if ':' in suffix: raise ValueError('unsafe local drive path')
            return mount[1].upper()+':/'+suffix
        if text.startswith('/') or ':' in text: raise ValueError('unmapped foreign local path')
    elif '\\' in text: raise ValueError('unsafe POSIX local path')
    return text


def local_path(value):
    return pathlib.Path(os.path.abspath(local_path_text(value,os.name)))


def checked_path(value):
    path = local_path(value)
    for p in (path, *path.parents):
        if p.is_symlink() or getattr(p.lstat(), 'st_file_attributes', 0) & 0x400:
            raise ValueError('redirected input/output path')
    return path


def record(path, maximum=MAX_INPUT):
    path = checked_path(path)
    body = read_regular(path, maximum)
    return body, dict(path=str(path), bytes=len(body), sha256=hashlib.sha256(body).hexdigest())


def pinned(path, expected, maximum=MAX_INPUT):
    if not re.fullmatch('[0-9a-f]{64}', expected or ''):
        raise ValueError('exact SHA256 pin required')
    raw, pin = record(path, maximum)
    if pin['sha256'] != expected:
        raise ValueError('input hash differs: '+pin['path'])
    return decode(raw), pin


def safe_guest_path(value):
    if (not isinstance(value, str) or len(value) > 240 or not value.startswith('/')
            or not all(re.fullmatch('[A-Za-z0-9_+.@~-]+', p) and p not in ('.', '..') for p in value[1:].split('/'))):
        raise ValueError('unsafe guest payload path')
    return value


def profile_check(profile):
    names = {'scale': (2222, 'bm-scale-s500'), 'upgrade': (2223, 'bm-upgrade-acceptance')}
    if (profile.get('role') not in names or profile.get('host') != '127.0.0.1'
            or (profile.get('port'), profile.get('name')) != names[profile['role']]):
        raise ValueError('only exact isolated scale/upgrade profiles are supported')


def hash_rows(raw):
    if not isinstance(raw, str) or len(raw.encode()) > 65536:
        raise ValueError('configuration hash rows unread or oversized')
    result = {}
    for line in raw.splitlines():
        match = re.fullmatch(r'([0-9a-f]{64})  (/[^\s]+)', line)
        if not match or match[2] in result:
            raise ValueError('malformed or duplicate hash row')
        safe_guest_path(match[2]); result[match[2]] = match[1]
    if not result:
        raise ValueError('empty hash rows are not a readable answer')
    return result


def source_plan(manifest_path, manifest_sha, report_path, report_sha):
    manifest, mp = pinned(manifest_path, manifest_sha)
    seal, rp = pinned(report_path, report_sha)
    directory = pathlib.Path(mp['path']).parent
    if (pathlib.Path(rp['path']).parent != directory or pathlib.Path(mp['path']).name != 'source-hashes.json'
            or pathlib.Path(rp['path']).name != 'result.json' or seal.get('schema') != 1
            or type(seal.get('schema')) is not int or seal.get('complete') is not True or not seal.get('finishedAt') or seal.get('error')
            or seal.get('manifestSha256') != mp['sha256'] or not isinstance(manifest, dict)
            or not 1 <= len(manifest) <= 10000 or type(seal.get('files')) is not int or seal['files'] != len(manifest)):
        raise ValueError('complete pinned source freeze required')
    source = checked_path(directory/'source')
    if local_path(seal.get('sourceTree', '')) != source:
        raise ValueError('source tree differs from sealed snapshot')
    for name, sha in manifest.items():
        if (not isinstance(name, str) or name.startswith('/') or '\\' in name
                or any(p in ('', '.', '..') for p in name.split('/'))
                or not isinstance(sha,str) or not re.fullmatch('[0-9a-f]{64}', sha)):
            raise ValueError('unsafe source manifest row')
    files, pins, excluded, count = {}, [mp, rp], [], 0
    collector_body, collector_pin = record(source/'rig/collect-packages.py', MAX_FILE)
    if (collector_pin['sha256'] != manifest.get('rig/collect-packages.py')
            or collector_body != (RIG/'collect-packages.py').read_bytes()):
        raise ValueError('collector contract differs from sealed source')
    pins.append(collector_pin)
    for package in PACKAGES:
        prefix = 'packages/'+package+'/files/'
        wanted = {p for p in manifest if p.startswith(prefix)}
        observed = set()
        entries = 0
        for p in (source/prefix).rglob('*'):
            entries += 1
            if entries > 10000: raise ValueError('source directory entry bound')
            if p.is_symlink() or getattr(p.lstat(), 'st_file_attributes', 0) & 0x400:
                raise ValueError('source links are unsupported by the sealed collector')
            if p.is_file(): observed.add(p.relative_to(source).as_posix())
        if observed != wanted:
            raise ValueError('source payload file set differs from seal: '+package)
        for name in sorted(wanted | {'packages/'+package+'/Makefile'}):
            body, pin = record(source/name, MAX_FILE)
            if pin['sha256'] != manifest.get(name): raise ValueError('source payload drift: '+name)
            pins.append(pin); count += len(body)
            if count > MAX_BYTES or len(pins) > MAX_FILES: raise ValueError('source payload exceeds bounds')
            if pathlib.PurePosixPath(name).name in ('README.md', '.gitkeep'):
                excluded.append(dict(source=name, reason='collector source-only exemption'))
        expected = COLLECTOR['source_payload'](source, None, package)
        config = sorted(p for p in expected if p.startswith('etc/config/'))
        if {'/'+p for p in config} != CONFFILES.intersection('/'+p for p in expected):
            raise ValueError('unexpected source conffile')
        makefile = (source/'packages'/package/'Makefile').read_text()
        declarations = re.findall(r'define Package/[^\n]+/conffiles\n(.*?)\nendef', makefile, re.S)
        if declarations != ['\n'.join('/'+p for p in config)]:
            raise ValueError('source conffile declaration differs from collector')
        for name, body in expected.items():
            target = safe_guest_path('/'+name)
            if target in files: raise ValueError('overlapping package payload')
            if hashlib.sha256(body).hexdigest() != manifest.get(prefix+name):
                raise ValueError('collector source bytes differ from seal')
            files[target] = dict(package=package, kind='file', mode=COLLECTOR['file_mode'](name), uid=0, gid=0,
                bytes=len(body), sha256=hashlib.sha256(body).hexdigest(), conffile=target in CONFFILES,
                basis='sealed source bytes')
        registry = '/lib/apk/packages/'+package
        for suffix, body in (('.conffiles', ''.join('/'+p+'\n' for p in config).encode()),
                             ('.conffiles_static', ''.join('/'+p+' '+hashlib.sha256(expected[p]).hexdigest()+'\n' for p in config).encode())):
            files[registry+suffix] = dict(package=package, kind='file', mode=0o644, uid=0, gid=0,
                bytes=len(body), sha256=hashlib.sha256(body).hexdigest(), conffile=False, basis='collector-generated metadata')
        files[registry+'.list'] = dict(package=package, kind='file', mode=0o644, uid=0, gid=0,
            paths=sorted('/'+p for p in expected), conffile=False, basis='collector installed-file-list correspondence; raw bytes fenced')
    if len(files) > MAX_FILES: raise ValueError('too many payload paths')
    return dict(source=str(source), manifest=manifest, files=files, inputs=pins,
        coverage=dict(packages=list(PACKAGES), sourceRuntimePaths=len(files)-9+len(excluded),
                      expectedInstalledPaths=len(files), sourceOnlyExcluded=excluded,
                      outsideScope=['bm-ui', 'luci-app-bm', 'bm-native', 'firmware', 'workload acceptance']))


def baseline(plan, profile, report_path, report_sha, state_path, state_sha, profile_sha):
    parent, pp = pinned(report_path, report_sha)
    state, sp = pinned(state_path, state_sha)
    directory = pathlib.Path(pp['path']).parent
    if (profile['role'] != 'scale' or pathlib.Path(sp['path']).parent != directory
            or parent.get('schema') != 1 or parent.get('complete') is not True
            or parent.get('inputsUnchanged') is not True or parent.get('error') or parent.get('recoveryError')
            or parent.get('recoveryPending') or not parent.get('finishedAt')
            or parent.get('target') != profile['name'] or parent.get('ssh') != '127.0.0.1:2222'):
        raise ValueError('closed same-target functional baseline required')
    case = parent.get('case'); filename = pathlib.Path(sp['path']).name
    if case == 'support-boundary':
        if (parent.get('restored') is not True or parent.get('boundaryProved') is not True
                or parent.get('staticClientRestored') is not True or parent.get('emergencyUsed') is not False
                or filename != 'exact-restored-0-state.json'):
            raise ValueError('normal closed boundary restoration required')
        if parent.get('profileSha256') != profile_sha: raise ValueError('baseline profile hash differs')
        writers = ('support-boundary-window.py', 'scale_state.py', 'lab_session.py', 'rig_runner.py')
        rows = parent.get('runs'); prefix = 'exact-restored-0'
    elif case == 'host-peer-config-controller':
        phase = parent.get('phase')
        if (parent.get('state') != 'closed' or parent.get('sourceUnchanged') is not True
                or parent.get('workloadVerified') is not True):
            raise ValueError('closed peer workload baseline required')
        if parent.get('inputs',{}).get('profile',{}).get('sha256') != profile_sha:
            raise ValueError('baseline profile hash differs')
        if phase == 'activate' and parent.get('managedActive') is True:
            stage = 'patched-after-flows'
        elif (phase == 'rollback' and parent.get('originalFileRestored') is True
                and parent.get('originalServerReady') is True and parent.get('originalConfigRestored') is True):
            stage = 'original-after-flows'
        else: raise ValueError('unsupported closed peer phase')
        witness = parent.get('workload', {}).get(stage, {})
        linked = witness.get('state', {})
        if (witness.get('complete') is not True or local_path(linked.get('path', '')) != pathlib.Path(sp['path'])
                or linked.get('sha256') != sp['sha256'] or linked.get('bytes') != sp['bytes']
                or not re.fullmatch(stage+r'-[0-9]+-state.json', filename)):
            raise ValueError('peer state artifact linkage differs')
        writers = ('host-peer.py', 'host_peer.py', 'scale_state.py', 'rig_runner.py')
        rows = parent.get('workloadReads'); prefix = filename.removesuffix('-state.json')
    else: raise ValueError('unsupported closed baseline case')
    pins = [pp, sp]; writer_pins = {}
    for name in writers:
        body, pin = record(pathlib.Path(plan['source'])/'rig'/name, MAX_FILE)
        if pin['sha256'] != plan['manifest'].get('rig/'+name) or pin['sha256'] != parent.get('toolHashes', {}).get(name):
            raise ValueError('baseline writer contract differs: '+name)
        writer_pins[name] = pin['sha256']; pins.append(pin)
    if not isinstance(rows, list) or len(rows) > 4096: raise ValueError('baseline raw records unread')
    snapshot = state.get('snapshot', {})
    for field in ('boot', 'config'):
        matching = [r for r in rows if isinstance(r, dict) and r.get('label') == prefix+'-'+field]
        if len(matching) != 1 or matching[0].get('exit') != 0 or matching[0].get('error'):
            raise ValueError('baseline raw record missing/failed')
        row = matching[0]
        if case == 'support-boundary':
            if not re.fullmatch('[0-9]{4}-'+prefix+'-'+field, row.get('file', '')): raise ValueError('unsafe baseline raw filename')
            path = directory/(row['file']+'.stdout'); expected = row.get('stdoutSha256')
        else:
            output = row.get('stdout', {}); path = local_path(output.get('path', '')); expected = output.get('sha256')
            if path.parent != directory or not re.fullmatch(r'workload-[0-9]+\.stdout', path.name):
                raise ValueError('baseline raw path escaped directory')
            if row.get('read') is not True or row.get('cleanup',{}).get('stopped') is not True:
                raise ValueError('baseline raw read/child cleanup incomplete')
        raw, pin = record(path, 65536)
        if pin['sha256'] != expected or raw.decode('ascii') != snapshot.get(field):
            raise ValueError('baseline state/raw bytes differ')
        if case != 'support-boundary' and row['stdout'].get('bytes') != pin['bytes']:
            raise ValueError('baseline raw byte count differs')
        pins.append(pin)
    boot = snapshot['boot'].strip(); configs = hash_rows(snapshot['config'])
    if not re.fullmatch(BOOT, boot) or not set(CONFIGS).issubset(configs):
        raise ValueError('baseline boot/six configs incomplete')
    return dict(guestBootId=boot, configs={p:configs[p] for p in CONFIGS}, inputs=pins,
                writerContracts=writer_pins, scope='only three exact conffile hash overrides; historical functional evidence remains separate')


META_CODE = """import { lstat, readlink } from 'fs';
for (let p in ARGV) {
 let parents = true; let parts = split(p, '/'); let dir = '';
 for (let i = 1; i < length(parts)-1; i++) { dir += '/' + parts[i]; let d = lstat(dir); if (d?.type != 'directory') parents = false; }
 let s = lstat(p);
 printf('%J\\n', {path:p,parents:parents,kind:s?.type,mode:s?.mode,uid:s?.uid,gid:s?.gid,
  bytes:s?.size,inode:s?.inode,nlink:s?.nlink,mtime:s?.mtime,ctime:s?.ctime,
  target:s?.type == 'link' ? readlink(p) : null});
}
"""


def metadata_command(paths):
    if not 1 <= len(paths) <= BATCH: raise ValueError('metadata batch bound')
    return '/usr/bin/ucode -e '+shlex.quote(META_CODE)+' -- '+' '.join(shlex.quote(safe_guest_path(p)) for p in paths)


def metadata_rows(raw, paths):
    if len(raw) > 65536: raise ValueError('metadata read cap')
    rows = [decode(line) for line in raw.splitlines()]
    if len(rows) != len(paths) or any(not isinstance(r, dict) for r in rows) or [r.get('path') for r in rows] != paths:
        raise ValueError('metadata rows missing/duplicate/unordered')
    keys={'path','parents','kind','mode','uid','gid','bytes','inode','nlink','mtime','ctime','target'}
    for row in rows:
        if set(row)!=keys or type(row['parents']) is not bool:
            raise ValueError('metadata schema unread')
        if row['kind'] is not None:
            if (not isinstance(row['kind'],str) or not row['kind'] or len(row['kind'])>32
                    or any(type(row[k]) is not int or row[k]<0 for k in ('mode','uid','gid','bytes','inode','nlink','mtime','ctime'))
                    or row['mode']>0o7777 or row['inode']<=0 or row['nlink']<1
                    or (row['kind']=='link' and (not isinstance(row['target'],str) or len(row['target'])>1024))
                    or (row['kind']!='link' and row['target'] is not None)):
                raise ValueError('metadata types/identity unread')
    return {r['path']:r for r in rows}


def compare(expected, before, after, hashes, listings, overrides):
    errors, modified = [], []
    for path, want in expected.items():
        got = before.get(path, {})
        if got != after.get(path): errors.append(dict(path=path, reason='file metadata changed during hash read'))
        for key in ('kind', 'mode', 'uid', 'gid'):
            if got.get(key) != want[key]: errors.append(dict(path=path, reason='wrong/unread '+key, expected=want[key], observed=got.get(key)))
        if got.get('parents') is not True: errors.append(dict(path=path, reason='redirected/unread parent'))
        if type(got.get('nlink')) is not int or got.get('nlink') != 1:
            errors.append(dict(path=path, reason='unread or nonunique regular inode'))
        if 'paths' in want:
            body = listings.get(path)
            if (body is None or len(body) > 65536 or got.get('bytes') != len(body)
                    or hashlib.sha256(body).hexdigest() != hashes.get(path)):
                errors.append(dict(path=path, reason='installed-file-list bytes unread or inconsistent'))
            else:
                try:
                    text=body.decode('ascii')
                    values=text[:-1].split('\n') if text.endswith('\n') and '\r' not in text else []
                except UnicodeError: values = []
                if len(values) != len(want['paths']) or set(values) != set(want['paths']):
                    errors.append(dict(path=path, reason='installed-file-list differs from source'))
        else:
            target = overrides.get(path, want['sha256']) if want['conffile'] else want['sha256']
            if hashes.get(path) != target: errors.append(dict(path=path, reason='wrong/unread bytes', expected=target, observed=hashes.get(path)))
            if target == want['sha256'] and got.get('bytes') != want['bytes']:
                errors.append(dict(path=path, reason='wrong/unread byte count', expected=want['bytes'], observed=got.get('bytes')))
            if target != want['sha256']:
                modified.append(dict(path=path, sourceDefaultSha256=want['sha256'], baselineSha256=target,
                    observedSha256=hashes.get(path), observedBytes=got.get('bytes')))
    if set(hashes) != set(expected): errors.append(dict(reason='hash path set missing or unexpected'))
    return dict(readComplete=len(hashes)==len(expected), matched=not errors, errors=errors,
                modifiedConffiles=modified, observedFiles=len(hashes), expectedFiles=len(expected))


def qemu_identity(vm):
    vm.ownership()
    root = checked_path(vm.root); pidraw = record(root/'work/qemu.pid', 32)[0].decode('ascii').strip()
    if not re.fullmatch('[1-9][0-9]*', pidraw): raise ValueError('QEMU PID unread')
    proc = pathlib.Path('/proc')/pidraw
    raw = (proc/'stat').read_text(); argv = (proc/'cmdline').read_bytes().rstrip(b'\0').decode().split('\0')
    exe = (proc/'exe').resolve(strict=True)
    expected = reference_argv(root) if vm.profile['role']=='scale' else expected_upgrade_argv(vm.profile)
    uid = re.search(r'^Uid:\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)$', (proc/'status').read_text(), re.M)
    if (exe.name != 'qemu-system-x86_64' or argv not in (expected, [str(exe), *expected[1:]])
            or uid is None or any(int(n)!=os.getuid() for n in uid.groups()) or (proc/'cwd').resolve()!=pathlib.Path('/')
            or process_identity({'path':pidraw,'stat':raw}) != process_identity({'path':pidraw,'stat':(proc/'stat').read_text()})):
        raise ValueError('QEMU arguments/owner/generation differ')
    return dict(pid=int(pidraw), startTime=process_identity({'path':pidraw,'stat':raw})[1], argv=argv,
                exe=str(exe), exeSha256=file_hash(exe), image=regular_file(root/'work/openwrt.img'))


class PayloadSession(LabSession):
    def __init__(self, profile, out, report):
        super().__init__(profile,out,report)
        self.deadline=time.monotonic()+MAX_SECONDS
    def run(self,label,command,data=b'',timeout=READ_SECONDS,expected=0):
        remaining=self.deadline-time.monotonic()
        if remaining<=0: raise TimeoutError('payload verification deadline')
        row=dict(label=label); self.report['runs'].append(row)
        result=bounded_command(self.ssh+[command],input_bytes=data,timeout=min(timeout,remaining),
            stdout_cap=65536,stderr_cap=16384,record=row,on_record=lambda _:self.save(),out_dir=self.out,label=label)
        size=sum(r.get('stdoutBytes',0)+r.get('stderrBytes',0) for r in self.report['runs'])
        if size>MAX_BYTES: raise ValueError('payload evidence exceeds 32 MiB')
        return type('ReadResult',(),dict(stdout=result['stdout'],stderr=result['stderr'],returncode=0))()
    def save(self):
        save_report(self.out/'result.json',self.report)


def verify(vm, plan, config_baseline=None, identity=qemu_identity):
    report=vm.report; initial=identity(vm); report['vmIdentityBefore']=initial
    host_boot=pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    if not re.fullmatch(BOOT,host_boot): raise ValueError('host boot unread')
    report['hostBootBefore']=host_boot
    config_command='sha256sum '+' '.join(CONFIGS)
    def fence(label):
        values={}; errors=[]
        for field,command in [('boot','cat /proc/sys/kernel/random/boot_id'),('config',config_command)]:
            try: values[field]=vm.read(label+'-'+field,command).decode('ascii')
            except (Exception,KeyboardInterrupt) as error: errors.append(field+': '+type(error).__name__+': '+str(error))
        if errors:
            report[label+'FenceErrors']=errors
            raise ValueError('; '.join(errors))
        boot=values['boot'].strip(); config=hash_rows(values['config'])
        if not re.fullmatch(BOOT,boot) or set(config)!=set(CONFIGS): raise ValueError('boot/config read incomplete')
        return dict(boot=boot,config=config)
    primary=None
    try:
        board=json.loads(vm.read('board','ubus -t 10 call system board'))
        if board.get('hostname')!=vm.hostname or 'QEMU' not in board.get('model','') or board.get('release',{}).get('target')!='x86/64':
            raise ValueError('wrong/unread isolated guest identity')
        report['board']=board; report['before']=fence('before'); vm.save()
        if config_baseline and (report['before']['boot']!=config_baseline['guestBootId'] or report['before']['config']!=config_baseline['configs']):
            raise ValueError('baseline boot/config differs; no adoption')
        expected=plan['files']; before={}; after={}; hashes={}; listings={}; paths=sorted(expected)
        for start in range(0,len(paths),BATCH):
            batch=paths[start:start+BATCH]; label='batch-'+str(start//BATCH)
            first=metadata_rows(vm.read(label+'-metadata-before',metadata_command(batch)),batch); before.update(first)
            regular=[p for p in batch if first[p].get('kind')=='file' and first[p].get('parents') is True]
            if any(type(first[p].get('bytes')) is not int or not 0 <= first[p]['bytes'] <= MAX_FILE for p in regular):
                raise ValueError('live payload file exceeds read bound')
            if regular:
                result=hash_rows(vm.read(label+'-hashes','sha256sum '+' '.join(shlex.quote(p) for p in regular)).decode('ascii'))
                if set(result)!=set(regular): raise ValueError('payload checksum row set differs')
                hashes.update(result)
            for p in batch:
                if 'paths' in expected[p] and p in regular:
                    if type(first[p].get('bytes')) is not int or first[p]['bytes']>65536: raise ValueError('installed-file-list byte limit')
                    listings[p]=vm.read('list-'+expected[p]['package'],'cat '+shlex.quote(p))
            after.update(metadata_rows(vm.read(label+'-metadata-after',metadata_command(batch)),batch))
        report['fileMetadataBefore']=before; report['fileMetadataAfter']=after; report['observedHashes']=hashes
        report['observedFileLists']={p:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest()) for p,b in listings.items()}
        report['payload']=compare(expected,before,after,hashes,listings,config_baseline['configs'] if config_baseline else {})
        closing={}; closing_after={}; closing_hashes={}; closing_lists={}
        report['fileMetadataClosing']=closing; report['fileMetadataClosingAfter']=closing_after
        report['closingHashes']=closing_hashes; report['closingFileLists']={}
        report['payload']['closingReadComplete']=False
        report['payload']['matched']=False
        for start in range(0,len(paths),BATCH):
            batch=paths[start:start+BATCH]; label='closing-'+str(start//BATCH)
            first=metadata_rows(vm.read(label+'-metadata-before',metadata_command(batch)),batch); closing.update(first)
            regular=[p for p in batch if first[p].get('kind')=='file' and first[p].get('parents') is True]
            if any(type(first[p].get('bytes')) is not int or not 0 <= first[p]['bytes'] <= MAX_FILE for p in regular):
                raise ValueError('closing payload file exceeds read bound')
            if regular:
                result=hash_rows(vm.read(label+'-hashes','sha256sum '+' '.join(shlex.quote(p) for p in regular)).decode('ascii'))
                if set(result)!=set(regular): raise ValueError('closing checksum row set differs')
                closing_hashes.update(result)
            for p in batch:
                if 'paths' in expected[p] and p in regular:
                    if first[p]['bytes']>65536: raise ValueError('closing installed-file-list byte limit')
                    body=vm.read('closing-list-'+expected[p]['package'],'cat '+shlex.quote(p)); closing_lists[p]=body
                    report['closingFileLists'][p]=dict(bytes=len(body),sha256=hashlib.sha256(body).hexdigest())
            closing_after.update(metadata_rows(vm.read(label+'-metadata-after',metadata_command(batch)),batch))
        report['payload']['closingReadComplete']=True
        closing_proof=compare(expected,closing,closing_after,closing_hashes,closing_lists,config_baseline['configs'] if config_baseline else {})
        report['payload']['errors'].extend(dict(e,stage='closing') for e in closing_proof['errors'])
        for path in paths:
            if before[path] != closing[path]:
                report['payload']['errors'].append(dict(path=path,reason='file metadata changed before closing sweep'))
            if hashes.get(path) != closing_hashes.get(path):
                report['payload']['errors'].append(dict(path=path,reason='file checksum changed before closing sweep'))
            if 'paths' in expected[path] and listings.get(path) != closing_lists.get(path):
                report['payload']['errors'].append(dict(path=path,reason='installed-file-list bytes changed before closing sweep'))
        report['payload']['matched']=not report['payload']['errors']
        vm.save()
        if not report['payload']['matched']: raise ValueError('installed payload differs from source/baseline')
    except BaseException as error:
        primary=error; report['complete']=False; raise
    finally:
        failures=[]
        for name,fn in [('after',lambda:fence('after')),('vmIdentityAfter',lambda:identity(vm)),
                        ('hostBootAfter',lambda:pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip())]:
            try: report[name]=fn()
            except BaseException as error: failures.append(name+': '+type(error).__name__+': '+str(error))
        if report.get('after')!=report.get('before') or report.get('vmIdentityAfter')!=initial or report.get('hostBootAfter')!=host_boot:
            failures.append('guest boot/config or host/QEMU identity changed/unread')
        report['identityErrors']=failures
        if failures: report['complete']=False
        cleanup_error=primary if primary is not None else (ValueError('; '.join(failures)) if failures else None)
        try: vm.save()
        except BaseException as error:
            report['complete']=False
            message='cleanup: '+type(error).__name__+': '+str(error)
            report.setdefault('evidenceSaveErrors',[]).append(message)
            if cleanup_error is None: cleanup_error=error
            else: cleanup_error.add_note('secondary evidence save failure: '+message)
        if primary is None and cleanup_error is not None: raise cleanup_error


def tool_pins():
    return {name:record(RIG/name,MAX_FILE)[1]['sha256'] for name in TOOLS}


def inputs_unchanged(inputs):
    return all(record(p['path'],MAX_INPUT)[1]==p for p in inputs)


def save_report(path, value):
    count=1
    for part in json.JSONEncoder(indent=2,ensure_ascii=False,allow_nan=False).iterencode(value):
        count+=len(part.encode())
        if count>MAX_BYTES: raise ValueError('payload report exceeds 32 MiB')
    save_json(path,value)
