"""Fixed idle upgrade APK transition, composed by package-transition.py.

No image restore, new recovery policy, native qualification or workload verdict.
Five old packages are allowed only with proved current native absence.
"""
import base64
import contextlib
import copy
import hashlib
import html
import http.cookiejar
import io
import json
import math
import os
import pathlib
import re
import shlex
import tarfile
import time
import uuid
import urllib.error
import urllib.parse
import urllib.request

import candidate_payload
import decision_session as ds
from host_underlay import decode, host_identity, read_file, file_read_batch
from lab_session import LabSession
from lab_resume import upgrade_argv
from notify_ordinary_owner import exact_target, state_value, verify_backup
from payload_verify import local_path
from rig_cases import RIG, load_profile
from rig_runner import save_json, source_hashes, target_lock, verify_target_lock
from sampled_ubusd_queue import CENSUS, UBUSD_SHA256, census_value, qemu_epoch
from notify_ordinary_receivers import PUT_CODE
from owned_namespace_scan import TRANSITION_SCANNER as OWNED_PROCESS_CLOSURE

NAMES = candidate_payload.NAMES
FIVE = NAMES - {'bm-native'}
DB = '/lib/apk/db/installed'
LIMITS = dict(seconds=600, cleanupSeconds=240, watchdogSeconds=900, commandSeconds=25,
    installSeconds=60, readinessSeconds=30, serialSeconds=210, stdoutBytes=8 << 20, stderrBytes=16384,
    files=2048, fileBytes=16 << 20, payloadBytes=128 << 20, apkBytes=32 << 20)
TOOL_REL = ('bin/apk', 'bin/.apk.bin', 'lib/ld-linux-x86-64.so.2', 'lib/runas.so')
TOOL_SHA = ('4081b87131cf08cd7203ff81a3793d22e24ab84e8c714b5cd2fb4edf5a7fa9c3',
    '333ac1a66c2d616bedbb3bdf8d1d80fdf4e19f8512e0f4241bf8e865dd710930',
    'fcbc378375d37c0bbdc3472768a83c5174f25bf2bb7006703d68edb1dfd2f52e',
    'd27b088a36df3c32b8674e4e902ea8ba149cbfb1da7a1c184adf349d00681c20')
TRANSLATION = 'luci-i18n-bm-vi'
TRANSLATION_DEFAULTS = 'etc/uci-defaults/luci-i18n-bm-vi'
SERVICES = ('bm-agent','bm-pppoe','bm-wanbind')
GENUINE_OLD_REPORT_SHA='1d55ca96ae7a4d3e7d39cab64bb1297108b9d35a0fb5a3dc7c2519c893943d66'
CONTRACT_PATH='usr/share/bm/contract/bm.agent.json'
FAST_PATH='usr/share/ucode/bm/api/fast.uc'
OLD_CONTRACT_SHA='057db810ea91e079b891442025cbb590f30f3f87cf8ce442d586ec6402e779f5'
OLD_FAST_SHA='d766460c12c4c1a039cf4f714ccc6cd2a328804c71986f20939f691138721488'
NATIVE_OFF_REASON='bm_agent.main.native is off, so the ucode path is used'
UI_NAMES={'bm-ui','luci-app-bm'}
CORE_NAMES=NAMES-UI_NAMES
LUCI260_SHA='fcf1a034e6ee1239de0e3638e6786b00d74fca254417716803250ed138c30dc5'
LUCI260_FILES={
    'lib/apk/packages/luci-app-bm.list',
    'usr/share/bm/features/luci-app-bm.json','usr/share/luci/menu.d/luci-app-bm.json',
    'usr/share/rpcd/acl.d/luci-app-bm.json','usr/share/rpcd/ucode/bm_status.uc',
    *('www/luci-static/resources/bm/'+n for n in ('api.js','api_gen.js','rpc.js','ui.css','ui.js','vocab_gen.js')),
    *('www/luci-static/resources/view/bm/'+n+'.js' for n in ('maintenance','overview','pppoe','wanbind'))}
UI_DIRECTORIES=('www/bm','www/bm/assets','www/luci-static/resources/view/bm')


def require(ok, why):
    if not ok: raise ValueError('idle package ' + why)


def sha(body): return hashlib.sha256(body).hexdigest()


def hash_value(value):
    require(isinstance(value, str) and re.fullmatch('[a-f0-9]{64}', value), 'SHA256 pin')
    return value


def path_value(value):
    require(isinstance(value, str) and len(value) <= 512 and not value.startswith('/') and
        all(re.fullmatch('[A-Za-z0-9_+.@~-]+', p) and p not in ('.','..') for p in value.split('/')), 'payload path')
    return value


def content_id(value):
    if isinstance(value, str) and re.fullmatch('[a-f0-9]{40}', value): return value
    if isinstance(value, str) and value.startswith('Q1'):
        try: body = base64.b64decode(value[2:], validate=True)
        except (ValueError, TypeError): body = b''
        require(len(body) == 20, 'package content ID')
        return body.hex()
    if isinstance(value, str) and re.fullmatch('X1[a-f0-9]{40}', value): return value[2:]
    raise ValueError('idle package unsupported content ID')


def installed_db(raw):
    require(isinstance(raw, bytes) and 0 < len(raw) <= 8 << 20 and b'\0' not in raw and raw.endswith(b'\n'), 'installed DB bytes')
    result = {}
    blocks = raw.split(b'\n\n')
    for index, block in enumerate(blocks):
        if not block.strip(): continue
        fields = {}; files = []; parent = None
        for line in block.decode('utf-8').removesuffix('\n').split('\n'):
            require(len(line) >= 2 and line[1] == ':' and len(line) <= 8192, 'DB line')
            key, value = line[0], line[2:]
            if key in ('P','V','A','C'):
                require(key not in fields, 'duplicate DB identity field'); fields[key] = value
            elif key == 'F':
                parent = value
                if parent: path_value(parent)
            elif key == 'R':
                # APK's DB records BusyBox's two test applets literally. Only
                # these basenames bypass the narrower source/payload alphabet;
                # the F parent was already checked above and remains mandatory.
                bracket = value in ('[','[[')
                require(parent is not None and (bracket or re.fullmatch('[A-Za-z0-9_+.@~-]+',value)) and value not in ('.','..'), 'DB file path')
                name = parent+'/'+value if parent else value
                files.append(name if bracket else path_value(name))
        require(set(fields) == {'P','V','A','C'} and re.fullmatch('[A-Za-z0-9_+.-]+',fields['P']) and
            fields['P'] not in result and len(files) == len(set(files)), 'DB identity/membership')
        result[fields['P']] = dict(name=fields['P'],version=fields['V'],arch=fields['A'],
            contentId=content_id(fields['C']),raw=block+(b'\n\n' if index < len(blocks)-1 else b''),files=sorted(files))
    require(0 < len(result) <= 2048, 'DB record count')
    return result


def db_correspondence(db, build, foreign=None):
    intended = set(build['packages'])
    require(set(db) & NAMES == intended, 'current known package membership/native absence')
    for name, package in build['packages'].items():
        row = db[name]; info = package['info']
        require((row['version'],row['arch'],row['contentId']) ==
            (info['version'],info['arch'],content_id(info['hashes'])), 'installed content ID/version/architecture '+name)
    rest = {name:row['raw'] for name,row in db.items() if name not in NAMES}
    if foreign is not None: require(rest == foreign, 'foreign installed DB records changed')
    return rest


def tool_pins(profile):
    root = pathlib.Path(profile['rigRoot']).parent/'bm-rig/sdk/staging_dir/host'
    rows = []
    for rel, expected in zip(TOOL_REL,TOOL_SHA):
        unused,pin = read_file(root/rel,32 << 20)
        require(pin['sha256'] == expected, 'retained SDK tool drift '+rel); rows.append(pin)
    return rows


@contextlib.contextmanager
def startup_source_reader(source, manifest):
    # Select before reading bodies. Larger legacy graphs keep the original
    # reader; a batch drift/refusal must never trigger a second reading path.
    paths = [pathlib.Path(os.path.abspath(source/path_value(name))) for name in manifest]
    ancestors = {str(parent) for path in paths for parent in path.parents}
    eligible = (len(paths) <= 2048 and len(ancestors) <= 512 and
        all(len(path.parts) <= 128 and len(str(path)) <= 4096 for path in paths))
    if eligible:
        eligible = sum(path.lstat().st_size for path in paths) <= 256 << 20
    if eligible:
        with file_read_batch() as read:
            yield read
    else:
        yield read_file


def frozen_source(wanted):
    source = RIG.parent
    require(source.name == 'source', 'physical frozen source required')
    raw,pin = read_file(source.parent/'source-hashes.json',8 << 20)
    require(pin['sha256'] == hash_value(wanted), 'frozen manifest pin')
    manifest = decode(raw)
    require(type(manifest) is dict and 0 < len(manifest) <= 4000, 'manifest graph')
    with startup_source_reader(source, manifest) as read:
        for name, expected in manifest.items():
            path_value(name)
            require(read(source/name,32 << 20)[1]['sha256'] == hash_value(expected), 'frozen source drift '+name)
    return pin,manifest


def artifact_rows(report, before):
    if (before and report.get('task') == 'T97-R6-APK' and report.get('complete') is True and
            report.get('sourceOverlay') is False and report.get('sourceDrift') == []):
        require(type(report.get('apks')) is dict, 'genuine old report')
        selected = {n:report['apks'].get('old-'+n) for n in FIVE}
        require(all(type(v) is dict for v in selected.values()), 'genuine old five rows')
        return [(n,v,False) for n,v in sorted(selected.items())]
    require(report.get('complete') is True and report.get('sourceDrift') == [] and
        report.get('target') in ('x86','x86/64') and type(report.get('apks')) is list, 'sealed canonical build')
    return [(None,v,True) for v in report['apks']]


def directory_acl(directory, before, report_sha, package):
    historical={'bm-ui':('www/bm','www/bm/assets'),
        'luci-app-bm':('usr','usr/share','usr/share/bm','usr/share/bm/features','usr/share/luci',
            'usr/share/luci/menu.d','www/luci-static','www/luci-static/resources',
            'www/luci-static/resources/view','www/luci-static/resources/view/bm')}
    legacy=(before is True and report_sha==GENUINE_OLD_REPORT_SHA and
        directory.get('name') in historical.get(package,()))
    require(directory.get('acl')==dict(mode=511 if legacy else 493,user='root',group='root'),'APK directory ACL')


def inspect_artifacts(report_path, wanted, tools, out, *, before=False):
    path = local_path(report_path); raw,pin = read_file(path,8 << 20)
    require(pin['sha256'] == hash_value(wanted), 'build report pin')
    report = decode(raw); packages = {}; payload = {}; inputs = [pin]; metadata = []; expanded = 0
    end = time.monotonic()+90
    for declared,row,subdir in artifact_rows(report,before):
        require(type(row) is dict and re.fullmatch(r'[A-Za-z0-9_.+~-]+\.apk',row.get('file','')), 'APK filename')
        file = path.parent/('apks' if subdir else '')/row['file']; body,file_pin = read_file(file,LIMITS['apkBytes'])
        require(file_pin['sha256'] == hash_value(row.get('sha256')), 'APK body pin')
        record = {}; label = ('old' if before else 'new')+'-metadata-'+str(len(packages))
        result = ds.bounded_command(['/usr/bin/env','-u','LD_PRELOAD','-u','LD_LIBRARY_PATH',tools[0]['path'],'adbdump','--format','json',str(file)],
            timeout=min(30,max(.01,end-time.monotonic())),stdout_cap=2 << 20,stderr_cap=16384,
            record=record,out_dir=out,label=label)
        require(not result['stderr'], 'APK inspector stderr')
        meta = decode(result['stdout']); info = meta.get('info',{}); name = info.get('name')
        require(name in NAMES and name not in packages and (declared is None or name == declared) and
            info.get('version') == '3.0.0-r1' and info.get('arch') in (['x86_64'] if name == 'bm-native' else ['all','noarch']), 'APK membership/version/arch')
        content_id(info.get('hashes'))
        if declared: require(all(row.get('info',{}).get(k)==info.get(k) for k in ('name','version','arch','hashes')), 'recorded old metadata correspondence')
        files = candidate_payload.payload_paths(meta)
        for directory in meta.get('paths',[]):
            directory_acl(directory,before,pin['sha256'],name)
            for item in directory.get('files',[]):
                require(item.get('acl',{}).get('user') == item.get('acl',{}).get('group') == 'root' and
                    type(item.get('size')) is int and 0 <= item['size'] <= LIMITS['fileBytes'], 'APK file ACL/size')
                name_path = '/'.join(filter(None,(directory.get('name',''),item['name'])))
                files[name_path]['size'] = item['size']; expanded += item['size']
                require(expanded <= LIMITS['payloadBytes'], 'APK expanded aggregate bytes')
        require(not set(files) & set(payload) and len(files)+len(payload) <= LIMITS['files'], 'APK payload overlap/count')
        for p,v in files.items():
            path_value(p);require(type(v['mode']) is int and 0 <= v['mode'] <= 511, 'payload mode')
            v.update(uid=0,gid=0)
        payload.update(files); packages[name] = dict(file=str(file),sha256=file_pin['sha256'],info=info,payload=files)
        inputs.append(file_pin);metadata.append(record)
        require(read_file(file,LIMITS['apkBytes'])[1] == file_pin, 'APK changed during metadata')
    require(set(packages) == NAMES or (before and set(packages)==FIVE), 'complete old five/six or new six set')
    require(read_file(path,8 << 20)[1] == pin, 'build report changed')
    provenance = None
    if not before:
        source = local_path(report.get('source',''))
        require(source.name == 'source', 'after-build frozen source context')
        manifest_body, manifest_pin = read_file(source.parent/'source-hashes.json',8 << 20)
        require(manifest_pin['sha256'] == hash_value(report.get('sourceManifestSha256')), 'after-build manifest pin')
        source_manifest = decode(manifest_body)
        require(type(source_manifest) is dict and 0 < len(source_manifest) <= 4000, 'after-build manifest count')
        with startup_source_reader(source, source_manifest) as read:
            for name, expected in source_manifest.items():
                path_value(name)
                require(read(source/name,32 << 20)[1]['sha256'] == hash_value(expected), 'after-build source body '+name)
        inputs.append(manifest_pin)
        provenance = dict(manifest=manifest_pin,files=len(source_manifest),bodiesVerified=True)
    source_root=path.parent/'old-payload' if before and pin['sha256']==GENUINE_OLD_REPORT_SHA else local_path(report.get('source',''))/'packages/bm-agent/files'
    context,context_inputs=artifact_readiness(packages,pin,source_root)
    inputs.extend(context_inputs)
    return dict(report=pin,packages=packages,payload=payload,inputs=inputs,metadata=metadata,
        sourceManifestSha256=report.get('sourceManifestSha256'),sourceProvenance=provenance,nativePresent='bm-native' in packages,
        readinessContext=context)


def artifact_readiness(packages, report_pin, source_root):
    """Derive the runtime contract from source bytes matched to APK metadata."""
    agent=packages.get('bm-agent',{});payload=agent.get('payload',{});pins=[];bodies=[]
    for name in (CONTRACT_PATH,FAST_PATH):
        body,pin=read_file(pathlib.Path(source_root)/name,1 << 20);expected=payload.get(name,{})
        require((pin['sha256'],pin['bytes'],expected.get('mode'),expected.get('uid'),expected.get('gid'))==
            (expected.get('sha256'),expected.get('size'),420,0,0),'readiness source/APK body '+name)
        pins.append(pin);bodies.append(body)
    contract=decode(bodies[0])
    require(type(contract) is dict and contract.get('object')=='bm.agent' and contract.get('feature')=='bm-agent'
        and type(contract.get('contractRev')) is int,'APK contract schema/revision')
    context=dict(contractRevision=contract['contractRev'],contract=pins[0],nativeSource=pins[1])
    build=dict(packages=packages,report=report_pin,nativePresent='bm-native' in packages,readinessContext=context)
    readiness_context(build,contract['contractRev'])
    return context,pins


def readiness_context(build, revision):
    require(type(revision) is int,'readiness requested revision')
    if build is None:
        require(revision==14,'legacy readiness requires explicit APK build context')
        return dict(kind='current-v14',contractRevision=14,rulesSafe=True,autoQualified=False)
    require(type(build) is dict and type(build.get('readinessContext')) is dict,'verified APK readiness context')
    context=build['readinessContext'];packages=build.get('packages',{})
    require(set(context)=={'contractRevision','contract','nativeSource'} and type(context['contractRevision']) is int
        and context['contractRevision']==revision,'requested revision differs from APK contract')
    for name,key in ((CONTRACT_PATH,'contract'),(FAST_PATH,'nativeSource')):
        pin=context[key];expected=packages.get('bm-agent',{}).get('payload',{}).get(name,{})
        require(type(pin) is dict and (pin.get('sha256'),pin.get('bytes'),expected.get('mode'),expected.get('uid'),expected.get('gid'))==
            (expected.get('sha256'),expected.get('size'),420,0,0),'readiness pinned source/APK context '+name)
        hash_value(pin.get('sha256'))
    if revision==12:
        require(build.get('report',{}).get('sha256')==GENUINE_OLD_REPORT_SHA and set(packages)==FIVE
            and build.get('nativePresent') is False and context['contract']['sha256']==OLD_CONTRACT_SHA
            and context['contract']['bytes']==68913 and context['nativeSource']['sha256']==OLD_FAST_SHA
            and context['nativeSource']['bytes']==17996,'exact genuine old-five revision12/no-native context')
        return dict(kind='genuine-old-five-v12',contractRevision=12,rulesSafe=None,autoQualified=None,
            nativeSafetyKnown=False,contract=context['contract'],nativeSource=context['nativeSource'])
    require(revision in (14,16,17) and set(packages)==NAMES and build.get('nativePresent') is True,'supported current six-package contract context')
    return dict(kind='current-v'+str(revision),contractRevision=revision,rulesSafe=True,autoQualified=False,
        contract=context['contract'],nativeSource=context['nativeSource'])


def validate_options(args):
    require(args.maintenance and args.wan == args.lan == 0, 'explicit maintenance and zero WAN/client counts')
    require(args.before_revision >= 0 and args.after_revision >= 0, 'contract revisions')
    require(args.plan or os.geteuid() == 0, 'root live execution')
    for name in ('before_build_sha256','after_build_sha256','source_manifest_sha256'): hash_value(getattr(args,name,None))
    profile = load_profile(args.profile); exact_target(profile)
    require(not pathlib.Path(args.out).resolve().is_relative_to(RIG.parent), 'private evidence required')
    return profile


FILES = r'''import * as fs from 'fs';
function check(ok,why){if(!ok)die('idle files '+why);}function same(a,b){return sprintf('%J',a)==sprintf('%J',b);}
function stamp(s){return s?{type:s.type,dev:s.dev,inode:s.inode,uid:s.uid,gid:s.gid,mode:s.mode,nlink:s.nlink,size:s.size,mtime:s.mtime,ctime:s.ctime}:null;}
let wanted=WANTED;check(type(wanted)=='array'&&length(wanted)<=2048,'path count');let result=[],bytes=0;
for(let name in wanted){check(match(name,/^[A-Za-z0-9_+.@~\/-]+$/)&&index('/'+name+'/', '/../')<0&&substr(name,0,1)!='/'&&index(name,'//')<0,'path');let path='/'+name,parts=split(name,'/'),prefix='';
 let parents=[],missing=null;for(let i=0;i<length(parts)-1;i++){prefix+='/'+parts[i];let d=stamp(fs.lstat(prefix));if(!d){missing=prefix;break;}check(d.type=='directory','parent no links');push(parents,{path:prefix,identity:d});}
 if(missing){check(fs.lstat(missing)===null,'absent parent closing');for(let p in parents)check(same(p.identity,stamp(fs.lstat(p.path))),'parent closing');push(result,{path:name,absent:true,missingParent:missing});continue;}
 let first=stamp(fs.lstat(path));if(!first){check(fs.lstat(path)===null,'absent closing');for(let p in parents)check(same(p.identity,stamp(fs.lstat(p.path))),'parent closing');push(result,{path:name,absent:true});continue;}
 check(first.type=='file'&&first.nlink===1&&first.size<=16777216,'regular file');bytes+=first.size;check(bytes<=134217728,'aggregate bytes');
 let f=fs.popen('/usr/bin/sha256sum '+path,'r'),line=f?f.read(512):null,extra=f?f.read(1):null,rc=f?f.close():-1;
 check(!extra&&rc===0&&match(line||'',/^[a-f0-9]{64}  /)&&same(first,stamp(fs.lstat(path))),'file hash/stamp');for(let p in parents)check(same(p.identity,stamp(fs.lstat(p.path))),'parent closing');push(result,{path:name,identity:first,sha256:substr(line,0,64)});}
printf('%J\n',result);'''
NAMESPACE = r'''import * as fs from 'fs';let names=fs.lsdir('/tmp');if(type(names)!='array'||length(names)>4096)die('idle tmp census');
for(let name in names)if(match(name,/^bm-rig-transition-[0-9]+(-(source|receiver)-witness)?$/)&&'/tmp/'+name!=ARGV[0]){
 let path='/tmp/'+name,s=fs.lstat(path),identity=s?{type:s.type,dev:s.dev,inode:s.inode,uid:s.uid,gid:s.gid,mode:s.mode,nlink:s.nlink,size:s.size,mtime:s.mtime,ctime:s.ctime}:null;
 let diagnostic=sprintf('%J\n',{kind:'idleRetainedDiagnosticNamespace',basename:name,path,identity});
 if(length(diagnostic)>2048)die('idle namespace diagnostic cap');print(diagnostic);die('idle retained diagnostic namespace');}print('empty\n');'''


def file_program(paths):
    for p in paths: path_value(p)
    return FILES.replace('WANTED',json.dumps(sorted(set(paths)),separators=(',',':'))).encode()


def semantic_file(row):
    if row.get('absent') is True: return dict(absent=True)
    s=row['identity'];return dict(sha256=row['sha256'],mode=s['mode'],uid=s['uid'],gid=s['gid'],size=s['size'],type=s['type'],nlink=s['nlink'])


def payload_correspondence(rows, build, absent=()):
    by={r['path']:r for r in rows}; expected={p:v for p,v in build['payload'].items() if not p.startswith('etc/config/')}
    require(len(by)==len(rows) and set(by)==set(expected)|set(absent),'complete payload read set')
    for name,v in expected.items():
        row=by[name];s=row.get('identity',{})
        require(row.get('sha256')==v['sha256'] and s.get('mode')==v['mode'] and s.get('uid')==s.get('gid')==0 and
            s.get('type')=='file' and s.get('nlink')==1 and s.get('size')==v['size'],'installed payload body/mode/owner '+name)
    for name in absent: require(by[name].get('absent') is True,'unexpected installed extra/native '+name)
    return by


def translation_correspondence(rows, paths, previous=None):
    require(type(rows) is list and all(type(r) is dict and type(r.get('path')) is str for r in rows) and
        len(rows)==len(set(paths)) and {r.get('path') for r in rows}==set(paths), 'foreign translation complete rows')
    for row in rows:
        name=path_value(row['path'])
        if row.get('absent') is True:
            require(name==TRANSLATION_DEFAULTS and set(row) in ({'path','absent'},{'path','absent','missingParent'}),
                'foreign translation file absent')
            if 'missingParent' in row:
                parent=row['missingParent']
                require(type(parent) is str and parent.startswith('/') and
                    name.startswith(path_value(parent[1:])+'/'), 'foreign translation absent parent')
        else:
            s=row.get('identity',{})
            require(set(row)=={'path','identity','sha256'} and type(s) is dict and
                s.get('type')=='file' and s.get('uid')==s.get('gid')==0 and s.get('nlink')==1 and
                type(s.get('mode')) is int and 0<=s['mode']<=511 and
                type(s.get('size')) is int and 0<=s['size']<=LIMITS['fileBytes'], 'foreign translation full file')
            hash_value(row.get('sha256'))
    if previous is not None:
        require(rows==previous, 'foreign translation full metadata/body/absence changed')
    return rows


def config_semantics(census):
    return {r['path']:semantic_file(r) for r in census['configs']}


def verify_config_backup(body, census):
    verify_backup(body,census)
    expected={r['path'].lstrip('/'):r for r in census['configs']}
    found=set()
    with tarfile.open(fileobj=io.BytesIO(body),mode='r:gz') as archive:
        for entry in archive:
            if entry.isdir() and entry.name.rstrip('/')=='etc/config':
                require(entry.uid==entry.gid==0,'configuration directory backup ownership');continue
            require(entry.name in expected and entry.name not in found and entry.isfile(), 'configuration backup exact members')
            stamp=expected[entry.name]['identity']
            require((entry.mode,entry.uid,entry.gid,entry.size)==(stamp['mode'],stamp['uid'],stamp['gid'],stamp['size']),
                'configuration backup mode/UID/GID/size')
            found.add(entry.name)
    require(found==set(expected),'configuration backup full set')
    return sha(body)


def verify_payload_backup(body, rows):
    require(type(body) is bytes and 0 < len(body) <= 32 << 20,'payload backup byte cap')
    expected={r['path']:r for r in rows};found=set();total=0
    with tarfile.open(fileobj=io.BytesIO(body),mode='r:gz') as archive:
        for entry in archive:
            require(entry.isfile() and entry.name in expected and entry.name not in found and entry.size<=LIMITS['fileBytes'],'payload backup exact regular members')
            row=expected[entry.name];stamp=row['identity'];data=archive.extractfile(entry).read(LIMITS['fileBytes']+1);total+=len(data)
            require(total<=LIMITS['payloadBytes'] and len(data)==entry.size and sha(data)==row['sha256'] and
                (entry.mode,entry.uid,entry.gid,entry.size)==(stamp['mode'],stamp['uid'],stamp['gid'],stamp['size']),'payload backup body/mode/owner')
            found.add(entry.name)
    require(found==set(expected),'payload backup full member set')
    return sha(body)


def source_program(expected, body):
    return ('let expected=json('+json.dumps(json.dumps(expected,separators=(',',':')))+');\n'+body).encode()


def directory_identity(stamp, *, typed=False):
    fields=('type','dev','inode','uid','gid','mode') if typed else ('dev','inode','uid','gid','mode')
    return {k:stamp[k] for k in fields}


def artifact_choices(old,new):
    result={}
    for build in (old,new):
        for name,row in build['packages'].items():
            info=row['info'];cid=content_id(info['hashes'])
            value=dict(version=info['version'],arch=info['arch'],ids=[cid,'X1'+cid,
                'Q1'+base64.b64encode(bytes.fromhex(cid)).decode()],payload=row['payload'])
            if value not in result.setdefault(name,[]):result[name].append(value)
    return result


def phase_payload_paths(old,new):
    return sorted(p for p in set(old['payload'])|set(new['payload']) if not p.startswith('etc/config/'))


def verify_source_provenance(build):
    provenance=build.get('sourceProvenance')
    if not provenance:return
    pin=provenance['manifest'];body,current=read_file(pin['path'],8 << 20)
    require(current==pin,'after-build manifest drift')
    manifest=decode(body);source=pathlib.Path(pin['path']).parent/'source'
    require(type(manifest) is dict and len(manifest)==provenance['files'],'after-build manifest graph')
    with file_read_batch() as read:
        for name,wanted in manifest.items():
            path_value(name);require(read(source/name,32 << 20)[1]['sha256']==hash_value(wanted),'after-build source drift '+name)
    require(read_file(pin['path'],8 << 20)[1]==pin,'after-build manifest closing drift')
    return dict(manifest=pin,files=len(manifest),bodiesVerified=True)


def config_expectation(original,old,new,remote,backup_sha,directory):
    originals={r['path'].removeprefix('/etc/config/'):semantic_file(r) for r in original['configs']}
    allowed={n:[v] for n,v in originals.items()}
    for build in (old,new):
        for path,row in build['payload'].items():
            if not path.startswith('etc/config/'):continue
            name=path.removeprefix('etc/config/');require('/' not in name,'flat configuration package path')
            for candidate in (name,name+'.apk-new'):
                if row not in allowed.setdefault(candidate,[]):allowed[candidate].append(row)
    return dict(original=originals,allowed=allowed,backup=remote+'/config.tar.gz',backupSha256=backup_sha,
        directory=directory_identity(directory,typed=True))


def process_program(expected):
    fixed="match(wanted,/^\\/tmp\\/bm-rig-transition-[0-9]{10,20}$/)"
    require(OWNED_PROCESS_CLOSURE.count(fixed)==1,'reviewed process scanner shape')
    return source_program(expected,OWNED_PROCESS_CLOSURE)


def scanner_source():
    fixed="match(wanted,/^\\/tmp\\/bm-rig-transition-[0-9]{10,20}$/)"
    require(OWNED_PROCESS_CLOSURE.count(fixed)==1,'reviewed process scanner shape')
    return OWNED_PROCESS_CLOSURE.split('fence();let receipt=namespace();',1)[0]


def fence_program(expected, tail):
    prefix=OWNED_PROCESS_CLOSURE.split('function namespace(){',1)[0]
    require('function fence(){' in prefix,'reviewed five-epoch fence shape')
    return source_program(expected,prefix+'\nfence();\n'+tail+'\nfence();\n')


KIT_BASE_NAMES=frozenset(('owner','config.tar.gz','state.uc','config.uc','phase.lock'))
KIT_UCODE_NAMES=frozenset(('ready.uc','guard.uc'))
KIT_SCRIPT_NAMES=frozenset(('apply.sh','finalize.sh','restore.sh','restore-body.sh','watchdog.sh','arm.sh','disarm.sh'))
KIT_DYNAMIC_NAMES=frozenset(('watchdog.identity','watchdog.log','watchdog.disarm','new-first.log','new-final.log','old-rollback.log','old-undo.log'))
KIT_SIGNATURE_NAMES=frozenset(('signed-state.tar.gz','trial.pub'))


def kit_namespace(spec):
    """Derive each explicit mode from fixed roles before any dict merge."""
    require(type(spec) is dict and set(spec)=={'mode','artifacts','extensions'},'fixed kit namespace schema')
    mode,artifacts,extensions=spec['mode'],spec['artifacts'],spec['extensions']
    require(mode in ('ordinary','signature-check','signed-negatives') and type(artifacts) is list and type(extensions) is list,
        'fixed qualified kit modes')
    roles=[];apk_names=[]
    for item in artifacts:
        require(type(item) is list and len(item)==2 and type(item[0]) is str and type(item[1]) is list,
            'explicit artifact role and package names')
        stem,names=item
        require(stem not in roles and all(type(n) is str for n in names) and len(names)==len(set(names)),
            'unique artifact stems/packages before merging')
        roles.append(stem)
        wanted=(FIVE if set(names)==FIVE else NAMES) if stem=='old' else NAMES
        require(stem in ('old','new') and set(names)==wanted,'exact known package membership for artifact role')
        apk_names.extend(stem+'-'+name+'.apk' for name in names)
    require(roles==(['old','new'] if mode=='ordinary' else ['old']) and
        (mode=='ordinary' or set(artifacts[0][1])==NAMES),'exact mode-specific artifact roles')
    require(mode!='signed-negatives' or artifacts==[['old',sorted(NAMES)]],
        'canonical negative old-six artifact role order')
    require(all(type(n) is str for n in extensions) and len(extensions)==len(set(extensions)) and set(extensions)<=KIT_SIGNATURE_NAMES and
        (mode in ('signature-check','signed-negatives') or not extensions),'only explicit signed input additions')
    groups=[KIT_BASE_NAMES,set(apk_names),KIT_UCODE_NAMES,KIT_SCRIPT_NAMES,KIT_DYNAMIC_NAMES,set(extensions)]
    names=set()
    for group in groups:
        require(not names&group,'pairwise disjoint fixed kit names before merging')
        names.update(group)
    count=33 if mode=='ordinary' and set(artifacts[0][1])==NAMES else 32 if mode=='ordinary' else 29
    require(len(names)==(count if mode=='ordinary' else 27+len(extensions)),'exact known mode namespace cardinality')
    return names,count


def merge_kit_bodies(bodies, additions):
    require(type(bodies) is dict and type(additions) is dict and not set(bodies)&set(additions),
        'no duplicate/colliding kit body names')
    bodies.update(additions)


KIT = r'''import * as fs from 'fs';
function check(ok,why){if(!ok)die('idle kit '+why);}function same(a,b){return sprintf('%J',a)==sprintf('%J',b);}
function stamp(s){return s?{type:s.type,dev:s.dev,inode:s.inode,uid:s.uid,gid:s.gid,mode:s.mode,nlink:s.nlink,size:s.size,mtime:s.mtime,ctime:s.ctime}:null;}
function basic(s){return s?{type:s.type,dev:s.dev,inode:s.inode,uid:s.uid,gid:s.gid,mode:s.mode}:null;}
function hash(p){let f=fs.popen('/usr/bin/sha256sum '+p,'r'),line=f?f.read(512):null,e=f?f.read(1):null,rc=f?f.close():-1;check(!e&&rc===0&&match(line||'',/^[a-f0-9]{64}  /),'hash');return substr(line,0,64);}
let p=expected.path,d=stamp(fs.lstat(p));check(d&&d.type=='directory'&&d.uid===0&&d.gid===0&&d.mode===448&&same(basic(d),expected.directory),'owned directory');
let names=fs.lsdir(p);check(type(names)=='array'&&length(names)<=expected.namespaceLimit,'complete names');let files=[];
for(let name in sort(names)){check(name in expected.allowed,'unknown name');let path=p+'/'+name,s=stamp(fs.lstat(path));check(s&&s.type=='file'&&s.uid===0&&s.gid===0&&s.mode===384&&s.nlink===1&&s.size<=33554432,'regular file');let h=hash(path);check(same(s,stamp(fs.lstat(path))),'hash closing');push(files,{name:name,identity:s,sha256:h,bytes:s.size});}
check(same(d,stamp(fs.lstat(p))),'directory closing');let result={directory:d,files:files};
'''


def kit_program(expected, current=None):
    expected=copy.deepcopy(expected)
    spec=expected.get('namespaceSpec')
    if spec is not None:
        names,limit=kit_namespace(spec)
        require(type(expected.get('allowed')) is dict and set(expected['allowed'])==names and
            all(value is True for value in expected['allowed'].values()),'exact fixed kit whitelist')
    else:
        # Retain the original <=32 API for existing UI/historical helpers and
        # pre-stage empty-KIT cleanup. Only the explicit ordinary mode gets33.
        require(type(expected.get('allowed')) is dict and len(expected['allowed'])<=32,'original kit namespace bound')
        for name in expected['allowed']:
            path_value(name);require('/' not in name,'plain original kit member')
        limit=32
    expected['namespaceLimit']=limit
    # Use the same stamp ordering and five-epoch fence as the admitted scanner.
    code=scanner_source()+"\nfence();\n"+KIT[KIT.index('let p=expected.path'):]
    if spec is not None and spec['mode']=='signed-negatives':
        fixed=sorted(KIT_BASE_NAMES|{'old-'+name+'.apk' for name in NAMES}|KIT_UCODE_NAMES|KIT_SCRIPT_NAMES|KIT_DYNAMIC_NAMES)
        code+=("let negativeSpec=expected.namespaceSpec;check(negativeSpec.mode=='signed-negatives'&&same(negativeSpec.artifacts,"+
            json.dumps([['old',sorted(NAMES)]],separators=(',',':'))+
            "),'exact negative old-six roles');let extensions=negativeSpec.extensions;check(type(extensions)=='array'&&length(extensions)<=2,'finite negative extensions');let known="+
            json.dumps(fixed,separators=(',',':'))+
            ";for(let name in extensions){check(name in ['signed-state.tar.gz','trial.pub']&&!(name in known),'unique exact negative input leaf');push(known,name);}check(expected.namespaceLimit===29&&same(sort(keys(expected.allowed)),sort(known)),'exact negative29 whitelist');for(let name in keys(expected.allowed))check(expected.allowed[name]===true,'typed negative whitelist');\n")
    if current is None:code+="printf('%J\\n',result);"
    else:
        code+='check(same(result,expected.current),\'full CAS\');\n'
        # Hash subprocesses have closed before checking every full file stamp.
        code+="fence();namespace();for(let row in result.files){fence();namespace();let path=p+'/'+row.name;check(same(stamp(fs.lstat(path)),row.identity)&&hash(path)==row.sha256&&same(stamp(fs.lstat(path)),row.identity),'file CAS');check(fs.unlink(path),'exact unlink');}check(same(basic(fs.lstat(p)),expected.directory)&&same(fs.lsdir(p),[])&&fs.rmdir(p)&&!fs.lstat(p),'empty owned rmdir');fence();namespace();print('closed\\n');"
        expected={**expected,'current':current}
    return source_program(expected,code)


GUARD = r'''import * as fs from 'fs';
function check(ok,why){if(!ok)die('idle phase '+why);}function same(a,b){return sprintf('%J',a)==sprintf('%J',b);}
function text(p,n){let v=fs.readfile(p,n+1);check(type(v)=='string'&&length(v)<=n,'read '+p);return v;}
function stamp(s){return s?{type:s.type,dev:s.dev,inode:s.inode,uid:s.uid,gid:s.gid,mode:s.mode,nlink:s.nlink,size:s.size,mtime:s.mtime,ctime:s.ctime}:null;}
function basic(s){return s?{type:s.type,dev:s.dev,inode:s.inode,uid:s.uid,gid:s.gid,mode:s.mode}:null;}
function hash(p){let f=fs.popen('/usr/bin/sha256sum '+p,'r'),line=f?f.read(512):null,e=f?f.read(1):null,rc=f?f.close():-1;check(!e&&rc===0&&match(line||'',/^[a-f0-9]{64}  /),'hash');return substr(line,0,64);}
function parents(p){let parts=split(p,'/'),prefix='';for(let i=1;i<length(parts)-1;i++){prefix+='/'+parts[i];let s=fs.lstat(prefix);if(!s)return false;check(s.type=='directory','linked parent');}return true;}
function file(p,row){check(parents(p),'file parent');let s=stamp(fs.lstat(p));check(s&&s.type=='file'&&s.uid===0&&s.gid===0&&s.nlink===1&&s.mode===row.mode&&s.size===row.size&&hash(p)==row.sha256&&same(s,stamp(fs.lstat(p))),'file body/mode '+p);}
function absent(p){if(parents(p))check(!fs.lstat(p),'extra path '+p);}
function foreignMissing(name){let parts=split(name,'/'),prefix='';for(let i=0;i<length(parts)-1;i++){prefix+='/'+parts[i];let s=fs.lstat(prefix);if(!s)return prefix;check(s.type=='directory','foreign absent linked parent');}return null;}
function foreign(row){let p='/'+row.path;if(row.absent===true){check(row.path=='etc/uci-defaults/luci-i18n-bm-vi','foreign absent path');let missing=row.missingParent||null;
 check(foreignMissing(row.path)==missing&&!fs.lstat(p)&&foreignMissing(row.path)==missing&&!fs.lstat(p),'foreign original absence');
 }else check(same(stamp(fs.lstat(p)),row.identity)&&hash(p)==row.sha256&&same(stamp(fs.lstat(p)),row.identity),'foreign translation full file');}
function fence(){check(trim(text('/proc/sys/kernel/hostname',128))=='bm-upgrade-acceptance'&&trim(text('/proc/sys/kernel/random/boot_id',128))==expected.boot,'hostname/boot');check(same(basic(fs.lstat(expected.path)),expected.directory),'owned directory');
 for(let name,row in expected.publishers){let p='/proc/'+row.pid,s=text(p+'/stat',8192),c=rindex(s,') '),uids=match(text(p+'/status',8192),/\nUid:[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]+([0-9]+)\n/);check(c>=0&&split(substr(s,c+2),' ')[19]==row.startTicks&&fs.readlink(p+'/exe')==row.exe&&hash(p+'/exe')==row.exeSha256&&hash(p+'/cmdline')==row.argvSha256&&uids&&same([int(uids[1]),int(uids[2]),int(uids[3]),int(uids[4])],row.uids),'publisher epoch');}
 for(let row in expected.firmware){check(same(stamp(fs.lstat(row.path)),row.identity)&&hash(row.path)==row.sha256,'firmware runtime');}
 for(let row in expected.hotplug){check(same(stamp(fs.lstat(row.path)),row.identity)&&hash(row.path)==row.sha256,'hotplug source');}
 for(let name,row in expected.artifacts)file(expected.path+'/'+name,row);
 let f=fs.popen('/usr/bin/ucode '+expected.path+'/state.uc bm-upgrade-acceptance '+expected.path,'r'),body=f?f.read(2097153):null,extra=f?f.read(1):null,rc=f?f.close():-1;check(!extra&&type(body)=='string'&&length(body)<=2097152&&rc===0,'complete state read');let state=json(body);check(state.bootId==expected.boot&&state.hostname=='bm-upgrade-acceptance','state epoch');
 for(let k in ['planes','hotplug','volatile','interfaces','links','bridge','statuses','children','activeJobs','backend','guardArmed','wanCount','lanCount'])check(same(state[k],expected.baseline[k]),'full baseline '+k);
 for(let name,row in state.processes){let old=expected.baseline.processes[name];check(old!=null,'unknown role');if(name in ['netifd','ubusd'])check(same(row,old),'publisher full state');else for(let k in ['exe','exeSha256','argvSha256','uids','hotplug'])check(same(row[k],old[k]),'BM fixed runtime '+name);}
 for(let row in expected.foreignFiles)foreign(row);}
function packages(){let first=stamp(fs.lstat('/lib/apk/db/installed')),body=text('/lib/apk/db/installed',8388608),blocks=split(body,'\n\n'),rows={};check(first&&first.type=='file'&&first.uid===0&&first.nlink===1&&same(first,stamp(fs.lstat('/lib/apk/db/installed'))),'DB stamp');for(let k in ['type','dev','uid','gid','mode','nlink'])check(same(first[k],expected.dbIdentity[k]),'DB immutable metadata');
 for(let i=0;i<length(blocks);i++){let block=blocks[i];if(!length(trim(block)))continue;let one={};for(let line in split(block,'\n')){if(!length(line))continue;check(length(line)>=2&&substr(line,1,1)==':','DB syntax');let k=substr(line,0,1);if(k in ['P','V','A','C']){check(!(k in one),'duplicate DB field');one[k]=substr(line,2);}}
 check(length(keys(one))==4&&!(one.P in rows),'DB identity/count');one.raw=block+(i<length(blocks)-1?'\n\n':'');rows[one.P]=one;check(length(keys(rows))<=2048,'DB cap');}
 let selected={},foreign={};for(let name,row in rows){if(name in expected.known){let choices=expected.known[name],choice=null;for(let one in choices)if(row.V==one.version&&row.A==one.arch&&(row.C in one.ids))choice=one;check(choice!=null,'unknown installed package '+name);selected[name]=choice;}else foreign[name]=row.raw;}
 check(same(sort(keys(foreign)),sort(keys(expected.foreign))),'foreign DB record set');for(let name,raw in foreign)check(raw==expected.foreign[name],'foreign DB record bytes');for(let name in expected.required)check(name in selected,'missing known package');let files={};for(let name,row in selected)for(let p,v in row.payload)if(substr(p,0,11)!='etc/config/')files[p]=v;
 for(let p in expected.paths){if(p in files)file('/'+p,files[p]);else absent('/'+p);}check(same(first,stamp(fs.lstat('/lib/apk/db/installed'))),'DB closing');return selected;}
fence();let selected=packages();fence();if(ARGV[0]=='native')printf('%d\n','bm-native' in selected?1:0);else printf('%J\n',{nativePresent:'bm-native' in selected,packages:keys(selected)});
'''


CONFIG_RESTORE = r'''import * as fs from 'fs';
function check(ok,why){if(!ok)die('idle config restore '+why);}function same(a,b){return sprintf('%J',a)==sprintf('%J',b);}
function stamp(s){return s?{type:s.type,dev:s.dev,inode:s.inode,uid:s.uid,gid:s.gid,mode:s.mode,nlink:s.nlink,size:s.size,mtime:s.mtime,ctime:s.ctime}:null;}
function hash(p){let f=fs.popen('/usr/bin/sha256sum '+p,'r'),line=f?f.read(512):null,e=f?f.read(1):null,rc=f?f.close():-1;check(!e&&rc===0&&match(line||'',/^[a-f0-9]{64}  /),'hash');return substr(line,0,64);}
let d=stamp(fs.lstat('/etc/config'));check(d&&d.type=='directory'&&d.uid===0&&d.gid===0&&d.dev.major===expected.directory.dev.major&&d.dev.minor===expected.directory.dev.minor&&d.inode===expected.directory.inode&&d.mode===expected.directory.mode,'config parent');let names=fs.lsdir('/etc/config');check(type(names)=='array'&&length(names)<=256,'config names');let current=[],extras=[];
for(let name in sort(names)){check(name in expected.allowed,'unknown config name');let p='/etc/config/'+name,s=stamp(fs.lstat(p));check(s&&s.type=='file'&&s.uid===0&&s.gid===0&&s.nlink===1&&s.size<=1048576,'current config regular');let h=hash(p),ok=false;for(let one in expected.allowed[name])if(h==one.sha256&&s.mode===one.mode&&s.size===one.size)ok=true;check(ok&&same(s,stamp(fs.lstat(p))),'current config content/mode');let row={name:name,identity:s,sha256:h};push(current,row);if(!(name in expected.original))push(extras,row);}
for(let name in expected.original)check(name in names,'original config disappeared');check(hash(expected.backup)==expected.backupSha256,'original backup hash');
for(let row in current){let p='/etc/config/'+row.name;check(same(stamp(fs.lstat(p)),row.identity)&&hash(p)==row.sha256,'current config CAS');}check(same(stamp(fs.lstat('/etc/config')),d)&&same(sort(fs.lsdir('/etc/config')),sort(names)),'config directory closing CAS');
for(let row in extras){let p='/etc/config/'+row.name;check(same(stamp(fs.lstat(p)),row.identity)&&hash(p)==row.sha256&&fs.unlink(p),'only known package extra CAS');}
let f=fs.popen('/bin/tar -C / -xzf '+expected.backup,'r'),out=f?f.read(4097):null,extra=f?f.read(1):null,rc=f?f.close():-1;check(!extra&&out==''&&rc===0,'restore tar bounded return');check(same(sort(fs.lsdir('/etc/config')),sort(keys(expected.original))),'full restored names');
for(let name,row in expected.original){let p='/etc/config/'+name,s=stamp(fs.lstat(p));check(s&&s.type=='file'&&s.nlink===1&&s.uid===row.uid&&s.gid===row.gid&&s.mode===row.mode&&s.size===row.size&&hash(p)==row.sha256,'restored full config body/mode');}print('configuration-restored\n');
'''

READY = r'''import { connect } from 'ubus';let bus=connect(null,2);
function call(o,m,a){if(!bus)die('idle readiness bus transport');let value=bus.call(o,m,a),error=bus.error(true);
 if(error!==null&&error!==0&&error!==4)die('idle readiness RPC transport');if(error===4){if(value!==null)die('idle readiness unregistered shape');return null;}
 if(value!==null&&type(value)!='object')die('idle readiness RPC schema');return value;}
printf('%J\n',{agent:call('bm.agent','info',{}),pppoe:call('bm.pppoe','sessions',{offset:0,limit:1}),binding:call('bm.wanbind','info',{})});'''


class ReadinessPending(ValueError):
    """Only absent RPCs or explicit typed startup read/complete states."""


def ready_value(raw, revision, *, build=None, allow_pending=False):
    context=readiness_context(build,revision)
    value=decode(raw);require(type(value) is dict and set(value)=={'agent','pppoe','binding'},'readiness schema')
    agent,ppp,binding=value['agent'],value['pppoe'],value['binding']
    require(type(allow_pending) is bool and all(v is None or type(v) is dict for v in (agent,ppp,binding)),'readiness RPC schema')
    pending=any(v is None for v in (agent,ppp,binding))
    if agent is not None:
        require(type(agent.get('contractRev')) is int and agent['contractRev']==revision and agent.get('backend')=='ucode'
            and type(agent.get('native')) is dict and type(agent.get('guard')) is dict
            and agent['guard'].get('armed') is False,'actual contract revision/backend/native/guard')
        native=agent['native']
        if context['kind']=='genuine-old-five-v12':
            require(native==dict(available=False,abi=0,features=[],reason=NATIVE_OFF_REASON) and native['available'] is False
                and type(native['abi']) is int,'exact legacy native-off schema; safety unknown')
        else:
            require(native.get('rulesSafe') is True and native.get('autoQualified') is False,
                'actual contract revision/backend/native/guard')
    if ppp is not None:
        require(type(ppp.get('read')) is bool and type(ppp.get('complete')) is bool and
            type(ppp.get('total')) is int and ppp['total']==0 and ppp.get('sessions')==[],'complete zero PPP inventory')
        pending=pending or ppp['read'] is False or ppp['complete'] is False
    if binding is not None:
        require(type(binding.get('read')) is bool and type(binding.get('complete')) is bool and binding.get('instances')==[]
            and binding.get('configured')==[] and type(binding.get('core')) is dict
            and type(binding['core'].get('bindings')) is int and binding['core']['bindings']==0,'complete zero binding inventory')
        pending=pending or binding['read'] is False or binding['complete'] is False
    if pending:
        if allow_pending:raise ReadinessPending('idle package RPC/startup readiness pending')
        raise ValueError('idle package readiness RPC/startup unread')
    return value


RESTART_READY = r'''import { connect } from 'ubus';
function now(){let t=clock(true);check(type(t)=='array'&&length(t)==2&&type(t[0])=='int'&&type(t[1])=='int','monotonic clock');return t[0]*1000+t[1]/1000000;}
function readiness(value,context){
 check(type(value)=='object'&&same(sort(keys(value)),['agent','binding','pppoe']),'readiness schema');
 let agent=value.agent,ppp=value.pppoe,binding=value.binding,pending=false;
 for(let v in [agent,ppp,binding]){check(v===null||type(v)=='object','readiness RPC schema');if(v===null)pending=true;}
 if(agent!==null){check(type(agent.contractRev)=='int'&&agent.contractRev===context.contractRevision&&agent.backend==='ucode'&&type(agent.native)=='object'&&type(agent.guard)=='object'&&agent.guard.armed===false,'contract/backend/native/guard');
  if(context.kind=='genuine-old-five-v12')check(same(agent.native,{available:false,abi:0,features:[],reason:'bm_agent.main.native is off, so the ucode path is used'})&&agent.native.available===false&&type(agent.native.abi)=='int','legacy native-off shape');
  else check(agent.native.rulesSafe===true&&agent.native.autoQualified===false,'modern native safety');}
 if(ppp!==null){check(type(ppp.read)=='bool'&&type(ppp.complete)=='bool'&&type(ppp.total)=='int'&&ppp.total===0&&same(ppp.sessions,[]),'zero PPP inventory');if(ppp.read===false||ppp.complete===false)pending=true;}
 if(binding!==null){check(type(binding.read)=='bool'&&type(binding.complete)=='bool'&&same(binding.instances,[])&&same(binding.configured,[])&&type(binding.core)=='object'&&type(binding.core.bindings)=='int'&&binding.core.bindings===0,'zero binding inventory');if(binding.read===false||binding.complete===false)pending=true;}
 return !pending;
}
let phase=ARGV[0],selfSha=ARGV[1];check(length(ARGV)==2&&(phase=='old'||phase=='new')&&match(selfSha||'',/^[a-f0-9]{64}$/),'fixed phase/self pin');
let context=expected.phases[phase];check(type(context)=='object'&&context.contractRevision in [12,14,16,17],'pinned build context');
let began=now(),deadline=began+30000;
function deadlineCheck(){check(now()<deadline,'readiness monotonic deadline');}
function sourceFence(){deadlineCheck();fence();
 let self=expected.path+'/ready.uc',s=stamp(fs.lstat(self));check(s&&s.type=='file'&&s.uid===0&&s.gid===0&&s.nlink===1&&s.mode===384&&s.size<=262144&&hash(self)==selfSha&&same(s,stamp(fs.lstat(self))),'ready source pin');
 for(let one in [{path:'/usr/share/bm/contract/bm.agent.json',pin:context.contract},{path:'/usr/share/ucode/bm/api/fast.uc',pin:context.nativeSource}])file(one.path,{sha256:one.pin.sha256,size:one.pin.bytes,mode:420});
 deadlineCheck();}
sourceFence();let bus=connect(null,2);check(bus,'readiness bus transport');
function call(o,m,a){sourceFence();let value=bus.call(o,m,a),error=bus.error(true);sourceFence();
 check(error===null||error===0||error===4,'readiness RPC transport');if(error===4){check(value===null,'unregistered RPC shape');return null;}
 check(value===null||type(value)=='object','readiness RPC shape');return value;}
for(let attempt=0;attempt<15;attempt++){
 let value={agent:call('bm.agent','info',{}),pppoe:call('bm.pppoe','sessions',{offset:0,limit:1}),binding:call('bm.wanbind','info',{})};
 let raw=sprintf('%J',value);check(length(raw)<=1048576,'readiness snapshot cap');let complete=readiness(value,context);sourceFence();
 if(complete){printf('post-restart-ready %s\n',phase);exit(0);}
 check(attempt<14,'readiness attempts exhausted');let left=deadline-now();check(left>0,'readiness monotonic deadline');sleep(min(1000,left));
}
die('readiness attempts exhausted');
'''


def restart_readiness_program(expected, old, new):
    """Generate the strict waiter before guard.uc embeds its immutable body pin."""
    fields={'path','boot','directory','publishers','firmware','hotplug','artifacts'}
    require(type(expected) is dict and fields<=set(expected),'waiter required static fence keys')
    require(type(expected['boot']) is str and bool(expected['boot']),'waiter boot shape')
    directory=expected['directory']
    require(type(directory) is dict and {'type','dev','inode','uid','gid','mode'}<=set(directory)
        and type(directory['dev']) is dict and {'major','minor'}<=set(directory['dev']),'waiter directory shape')
    require(type(expected['publishers']) is dict and set(expected['publishers'])=={'netifd','ubusd'},'waiter exact publisher roles')
    for row in expected['publishers'].values():
        require(type(row) is dict and {'pid','startTicks','exe','exeSha256','argvSha256','uids'}<=set(row)
            and type(row['uids']) is list and len(row['uids'])==4,'waiter publisher dependency shape')
    for name in ('firmware','hotplug'):
        require(type(expected[name]) is list,'waiter '+name+' collection shape')
        for row in expected[name]:
            require(type(row) is dict and {'path','identity','sha256'}<=set(row) and type(row['identity']) is dict
                and {'type','dev','inode','uid','gid','mode','nlink','size','mtime','ctime'}<=set(row['identity']),
                'waiter '+name+' dependency shape')
    require(type(expected['artifacts']) is dict,'waiter artifacts collection shape')
    for name,row in expected['artifacts'].items():
        require(type(name) is str and type(row) is dict and {'sha256','size','mode'}<=set(row),'waiter artifact dependency shape')
    require(type(expected['path']) is str and re.fullmatch('/tmp/bm-rig-transition-[0-9]{10,20}',expected['path']),'waiter owned path')
    contexts={}
    for phase,build in (('old',old),('new',new)):
        context=build.get('readinessContext',{})
        contexts[phase]=readiness_context(build,context.get('contractRevision'))
    prefix,tail=GUARD.split('function fence(){',1)
    static,unused=tail.split(" let f=fs.popen('/usr/bin/ucode '+expected.path+'/state.uc",1)
    require('for(let name,row in expected.artifacts)' in static and 'full baseline' not in static,'static source fence shape')
    require('ready.uc' not in expected.get('artifacts',{}),'waiter no circular self pin')
    body=prefix+'function fence(){'+static+'}\n'+RESTART_READY
    # Every expected access must be a reviewed direct dependency. Keep complete
    # consumed rows and phase contexts; full-guard package/state data stays in
    # guard.uc and must not inflate this bounded readiness-only program.
    require(not re.search(r'\bexpected\b(?!\.[A-Za-z_]\w*)',body)
        and set(re.findall(r'\bexpected\.([A-Za-z_]\w*)',body))==fields|{'phases'},
        'waiter emitted dependency shape')
    return source_program({**{name:expected[name] for name in sorted(fields)},'phases':contexts},body)


def phase_log_proof(body, name, old):
    require(type(body) is bytes and len(body)<=LIMITS['stdoutBytes'],'phase log cap')
    require(name in ('new-first.log','new-final.log','old-rollback.log','old-undo.log'),'exact phase log name')
    phase='old' if name.startswith('old-') else 'new'
    returns=re.findall(rb'^bm-decision-command rc=(-?[0-9]+)$',body,re.M)
    expected=8
    removals=re.findall(rb'^native-removal-required=([01])$',body,re.M)
    if phase=='old' and old['nativePresent'] is False:
        require(len(removals)==1,'exact old native-removal decision');expected+=int(removals[0])
    else:require(not removals,'unexpected native-removal decision')
    require(len(returns)==expected and all(v==b'0' for v in returns) and body.count(b'configuration-restored\n')==1
        and body.count(b'post-restart-ready '+phase.encode()+b'\n')==1,'exact phase direct child returns/config/readiness')
    return dict(phase=phase,expectedDirectReturns=expected,actualDirectReturns=len(returns),nativeRemoved=bool(removals and removals[0]==b'1'),complete=True)


def shell_checks(remote, bodies):
    result=''
    for name,body in sorted(bodies.items()):
        path=remote+'/'+name;path_value(name)
        result+='[ "$('+ds.stat_command(path,'%u:%a:%h')+')" = 0:600:1 ]\n'
        result+='[ "$(sha256sum '+shlex.quote(path)+' | cut -d " " -f1)" = '+sha(body)+' ]\n'
    return result


def package_scripts(remote, boot, token, old, new, guard_body, config_body, ready_body, *, ui_only=False, legacy=None, fixed_owned_cleanup=False):
    require(re.fullmatch('/tmp/bm-rig-transition-[0-9]{10,20}',remote) and re.fullmatch('[a-f0-9-]{36}',boot)
        and re.fullmatch('[a-f0-9]{32}',token),'fixed package kit identity')
    require(type(ready_body) is bytes and 0<len(ready_body)<=256 << 10,'generated readiness body cap')
    core=shell_checks(remote,{'guard.uc':guard_body,'config.uc':config_body,'ready.uc':ready_body,'phase.lock':b''})
    common='#!/bin/sh\nset -eu\numask 077\nulimit -f 8192\n[ "$(id -u)" = 0 ]\n[ "$(cat /proc/sys/kernel/hostname)" = bm-upgrade-acceptance ]\n'
    common+='[ "$(cat /proc/sys/kernel/random/boot_id)" = '+shlex.quote(boot)+' ]\n'+core
    common+='[ ! -L '+remote+'/phase.lock ]\nexec 9>'+remote+'/phase.lock\n'+ds.bounded_lock()
    guard=ds.timed_command(['/usr/bin/ucode',remote+'/guard.uc'],15000)+' >/dev/null\n'
    restart=''.join('PKG_UPGRADE=1 '+ds.timed_command(['/etc/init.d/'+name,'restart'],20000)+'\n' for name in SERVICES)
    config=ds.timed_command(['/usr/bin/ucode',remote+'/config.uc'],15000)+'\n'
    if ui_only:
        require(set(old['packages'])==set(new['packages'])==UI_NAMES and old['nativePresent'] is True,
            'exact current two-UI script ownership')
        require(legacy is None or set(legacy['packages'])=={'luci-app-bm'},'exact LuCI-only script ownership')
        restart=config=''
    def wait_ready(phase):
        return ds.timed_command(['/usr/bin/ucode',remote+'/ready.uc',phase,sha(ready_body)],LIMITS['readinessSeconds']*1000)+'\n'
    def phase(build, stem, serial=False):
        apks=[remote+'/'+stem+'-'+name+'.apk' for name in sorted(build['packages'])]
        body=common
        if serial:
            body+='case "${1-}" in '+('undo' if ui_only else 'rollback|undo')+') log='+remote+'/old-"$1".log;; *) exit 1;; esac\n'
        elif stem=='legacy':
            body+='[ "${1-}" = legacy ]\nlog='+remote+'/legacy.log\n'
        else:
            body+='case "${1-}" in first|final) log='+remote+'/new-"$1".log;; *) exit 1;; esac\n'
        body+='[ ! -e "$log" ] && [ ! -L "$log" ]\n(set -C; : > "$log")\n{\n'
        if serial and fixed_owned_cleanup:
            require(not ui_only and legacy is None,'explicit whole-runtime functional cleanup only')
            body+='printf "%s\\n" functional-cleanup-begin\n'
            body+='case "${2-}" in "") [ "$#" = 1 ];; watchdog) [ "$#" = 2 ]; [ "$1" = undo ]; '
            witness=ds.timed_command(['/usr/bin/ucode',remote+'/guard.uc','functional-watchdog-owner','__WATCHDOG_PID__'],15000)
            require(witness.count('"__WATCHDOG_PID__"')==1,'one bounded original command PID argument')
            body+=witness.replace('"__WATCHDOG_PID__"','ARGV[0]')+' -- "$$" >/dev/null;; *) exit 1;; esac\n'
            body+=ds.timed_command(['/usr/bin/ucode',remote+'/guard.uc','functional-cleanup'],120000)+'\n'
            body+='printf "%s\\n" functional-cleanup-end\n'
        if stem=='old' and not old['nativePresent']:
            # guard.uc has already proved exact old/new package/body identities.
            # Delete native only when it is the exact candidate package. Its
            # full path absence is independently checked after old install.
            body+='native=$('+ds.timed_command(['/usr/bin/ucode',remote+'/guard.uc','native'],15000)+')\ncase "$native" in 0|1) ;; *) exit 1;; esac\nprintf "native-removal-required=%s\\n" "$native"\nif [ "$native" = 1 ]; then\n'
            body+=ds.timed_command(['apk','del','--no-network','--wait','10','bm-native'],20000)+'\nfi\n'
        else:body+=guard
        if stem=='legacy':
            # The exact old LuCI owns bm_status.uc. Remove both current UI
            # owners in one transaction before installing it; never overwrite
            # a foreign owner's file or remove a core package.
            body+=ds.timed_command(['apk','del','--no-network','--wait','10',*sorted(UI_NAMES)],20000)+'\n'
        body+=ds.timed_command(['apk','add','--no-network','--wait','10','--allow-untrusted','--force-reinstall',*apks],LIMITS['installSeconds']*1000)+'\n'
        body+='sleep 5\n'+config
        if serial:body+=restart+wait_ready('old')+guard
        elif stem=='legacy':body+=guard
        body+='} >>"$log" 2>&1\n'
        if serial and fixed_owned_cleanup:
            body+='if [ "${2-}" = watchdog ]; then printf "%s\\n" old-install-complete >>"$log"; else printf "%s\\n" old-install-complete; fi\n'
        else:body+='printf "%s\\n" '+stem+'-install-complete\n'
        return body
    restore_body=phase(old,'old',True);apply=phase(new,'new')
    restore='#!/bin/sh\nset -eu\numask 077\n'+shell_checks(remote,{'restore-body.sh':restore_body.encode(),'guard.uc':guard_body,'config.uc':config_body,'ready.uc':ready_body})
    restore+='if [ "${1-}" = verify ]; then\n'+guard+'printf "%s\\n" restore-verified\nexit 0\nfi\nexec /bin/sh '+remote+'/restore-body.sh "$@"\n'
    finalize=common+'case "${1-}" in first|final) log='+remote+'/new-"$1".log;; *) exit 1;; esac\n'
    finalize+='[ "$('+ds.stat_command('$lock','%u:%a:%h').replace('"$lock"','"$log"')+')" = 0:600:1 ]\n{\n'+restart+wait_ready('new')+guard+'} >>"$log" 2>&1\nprintf "%s\\n" new-phase-complete\n'
    # Reuse the existing same-boot watchdog/ACK/disarm protocol, with the
    # registered idle package 900-second bound and exact normal old footprint.
    restore_pins=shell_checks(remote,{'restore.sh':restore.encode(),'restore-body.sh':restore_body.encode(),
        'guard.uc':guard_body,'config.uc':config_body,'ready.uc':ready_body})
    watchdog='#!/bin/sh\nset -eu\numask 077\nulimit -f 8192\nexec 9>&-\n'+restore_pins
    watchdog+='[ "$(cat /proc/sys/kernel/random/boot_id)" = '+shlex.quote(boot)+' ]\n'
    watchdog+='start=$(sed "s/.*) //" /proc/$$/stat | cut -d " " -f20)\n'
    watchdog+='(set -C; printf "%s %s %s\\n" "$$" "$start" '+token+' > '+remote+'/watchdog.identity)\n'
    watchdog+='i=0\nwhile [ "$i" -lt 900 ]; do\nif [ -f '+remote+'/watchdog.disarm ] && [ ! -L '+remote+'/watchdog.disarm ]; then\n'
    watchdog+='[ "$(cat '+remote+'/watchdog.disarm)" = '+token+' ]; exit 0\nfi\nsleep 1\ni=$((i+1))\ndone\nexec /bin/sh '+remote+'/restore.sh undo'+(' watchdog' if fixed_owned_cleanup else '')+'\n'
    ack='read pid start token < '+remote+'/watchdog.identity\ncase "$pid:$start" in *[!0-9:]*|:*) exit 1;; esac\n'
    ack+='[ "$token" = '+token+' ]\n[ "$(sed "s/.*) //" /proc/$pid/stat | cut -d " " -f20)" = "$start" ]\n'
    ack+='[ "$(tr "\\000" "\\n" < /proc/$pid/cmdline)" = "$(printf "/bin/sh\\n%s" '+remote+'/watchdog.sh)" ]\n'
    arm=common+shell_checks(remote,{'watchdog.sh':watchdog.encode(),'restore.sh':restore.encode(),'restore-body.sh':restore_body.encode()})
    arm+='[ ! -e '+remote+'/watchdog.identity ] && [ ! -L '+remote+'/watchdog.identity ]\n'
    arm+='[ ! -e '+remote+'/watchdog.log ] && [ ! -L '+remote+'/watchdog.log ]\n(set -C; : > '+remote+'/watchdog.log)\n'
    arm+='(trap "" HUP; exec /bin/sh '+remote+'/watchdog.sh </dev/null >>'+remote+'/watchdog.log 2>&1) &\nchild=$!\ni=0\nwhile [ "$i" -lt 3 ]; do\n'
    arm+='if [ -f '+remote+'/watchdog.identity ]; then\n'+ack+'[ "$pid" = "$child" ]; printf "%s %s\\n" "$pid" "$start"; exit 0\nfi\nsleep 1\ni=$((i+1))\ndone\nexit 1\n'
    disarm=common+ack+'(set -C; printf "%s\\n" '+token+' > '+remote+'/watchdog.disarm)\ni=0\nwhile [ "$i" -lt 5 ]; do\n'
    disarm+='[ -e /proc/$pid/stat ] || exit 0\n'+ack+'sleep 1\ni=$((i+1))\ndone\nexit 1\n'
    result={'apply.sh':apply,'finalize.sh':finalize,'restore.sh':restore,'restore-body.sh':restore_body,'watchdog.sh':watchdog,'arm.sh':arm,'disarm.sh':disarm}
    if ui_only and legacy is not None:result['legacy.sh']=phase(legacy,'legacy')
    require(all(len(code.encode())<=256 << 10 for code in result.values()),'fixed script byte bound')
    return result
def phase_equal(original,census,state,*,previous=None,restarted=False,config_restored=False,packages_changed=False,
        normal_undo_config=None):
    old_c,old_s=original
    require(census['bootId']==old_c['bootId'] and census['hostname']==old_c['hostname'] and
        census['kernel']==old_c['kernel'] and census['architecture']==old_c['architecture'] and
        census['ubusd']==old_c['ubusd'],'same boot/broker/runtime')
    require([r for r in census['firmware'] if r['path']!=DB]==[r for r in old_c['firmware'] if r['path']!=DB], 'firmware/runtime identity')
    if normal_undo_config is None:require(config_semantics(census)==config_semantics(old_c),'full config semantics/name set')
    else:
        require(restarted is None and config_restored and packages_changed,'explicit incomplete package phase only')
        current={r['path'].removeprefix('/etc/config/'):semantic_file(r) for r in census['configs']}
        require(set(normal_undo_config['original'])<=set(current)<=set(normal_undo_config['allowed']),'normal undo recognized config names')
        for name,row in current.items():
            require(row['type']=='file' and row['nlink']==1 and row['uid']==row['gid']==0 and any(
                all(row[k]==one[k] for k in ('sha256','mode','size')) for one in normal_undo_config['allowed'][name]),
                'normal undo recognized config body/mode '+name)
    if not config_restored: require(census['configs']==old_c['configs'],'unchanged full config metadata')
    if not packages_changed: require(census['firmware']==old_c['firmware'],'unchanged full package DB metadata')
    else:
        old_db=next(r['identity'] for r in old_c['firmware'] if r['path']==DB)
        current_db=next(r['identity'] for r in census['firmware'] if r['path']==DB)
        require(all(current_db[k]==old_db[k] for k in ('type','dev','uid','gid','mode','nlink')),'package DB immutable metadata')
    for name in ('planes','interfaces','links','bridge','statuses','volatile','hotplug','backend','guardArmed','wanCount','lanCount'):
        require(state[name]==old_s[name], 'full baseline '+name)
    require(not state['activeJobs'] and not state['children'], 'job/hotplug children')
    prior=old_s if previous is None else previous
    for role,row in state['processes'].items():
        before=prior['processes'][role]
        if role in ('netifd','ubusd'): require(row==old_s['processes'][role],'publisher epoch '+role)
        else:
            require(all(row[k]==before[k] for k in ('exe','exeSha256','argvSha256','uids','hotplug')), 'BM executable/argv/UID '+role)
            if restarted is not None:
                require(((row['pid'],row['startTicks'])!=(before['pid'],before['startTicks'])) is restarted,'expected BM generation '+role)
    return True


@contextlib.contextmanager
def scalar_timing(table,phase):
    """Fixed caller-selected scalar phases; published by existing saves only."""
    row=table.setdefault('phases',{}).setdefault(phase,dict(count=0,seconds=0.0,maxSeconds=0.0,failures=0))
    row['count']+=1
    if phase!='total':table['lastPhase']=phase
    start=time.monotonic()
    try:yield
    except BaseException:
        row['failures']+=1
        raise
    finally:
        elapsed=max(0.0,time.monotonic()-start)
        row['seconds']+=elapsed;row['maxSeconds']=max(row['maxSeconds'],elapsed)


class IdleSession:
    """Same-lease finite reads with explicit package phase fences."""
    def __init__(self,vm,lease,args,old,new,tools,manifest_pin,manifest):
        self.vm=vm;self.profile=dict(vm.profile);self.lease=lease;self.args=args;self.old=old;self.new=new
        self.tools=tools;self.manifest_pin=manifest_pin;self.manifest=manifest
        self.inputs=[read_file(self.profile[k],1 << 20)[1] for k in ('profilePath','identity','knownHosts')]
        self.inputs += old['inputs']+new['inputs'];self.host=host_identity();self.qemu=qemu_epoch(self.profile)
        self.sources=source_hashes();self.original=None;self.last=None;self.foreign=None;self.foreign_files=None
        self.console_pin=None;self.backup_pin=None;self.directory=None;self.staged={};self.created=False
        self.payload_backup_pin=None;self.stage_ready=False;self.arm_attempted=False;self.watchdog=None
        self.normal_undo_attempted=False;self.accepted_build=None;self.last_census=None
        self.bodies={};self.allowed={};self.dynamic_intents={};self.staged_metadata=None;self.token=uuid.uuid4().hex
        self.namespace_spec=None
        self.counter=0;self.cleanup_mode=False;self.deadline=time.monotonic()+LIMITS['seconds']
        self.cleanup_deadline=self.deadline+LIMITS['cleanupSeconds'];self.armed=False;self.applied=False
        self.row=dict(complete=False,readOnly=bool(args.inventory_only),applied=False,restored=False,
            inventoryComplete=False,packageRollbackProved=False,nativeAbsenceRestored=False,
            foreignPackagesPreserved=False,retainedCandidate=False,acceptance=False,
            imageRestoreProved=False,limits=dict(LIMITS),commands=[],errors=[],stagingJournal=[],
            sourceBodyFenceSchedule='pre-stage/each APK phase/final publication',
            oldPackageCount=len(old['packages']),newPackageCount=len(new['packages']),oldNativePresent=old['nativePresent'])
        vm.report['idlePackage']=self.row;vm.save()

    def guard(self):
        timing=self.row.setdefault('guardTiming',dict(schema=1,publication='existing vm.save only; last in-progress phase may be retained'))
        with scalar_timing(timing,'total'):
            with scalar_timing(timing,'targetLock'):
                verify_target_lock(self.profile,self.lease)
            with scalar_timing(timing,'profileRigSources'):
                require(self.vm.profile==self.profile and source_hashes()==self.sources,'profile/rig source drift')
            with scalar_timing(timing,'hostQemu'):
                require(host_identity()==self.host and qemu_epoch(self.profile)==self.qemu,'host/QEMU epoch drift')
            with scalar_timing(timing,'sdkTools'):
                require(tool_pins(self.profile)==self.tools,'SDK tool bookend')
            with scalar_timing(timing,'manifestPin'):
                require(read_file(self.manifest_pin['path'],8 << 20)[1]==self.manifest_pin,'source manifest changed')
            with scalar_timing(timing,'manifestBodies'):
                with file_read_batch() as read:
                    for name,wanted in self.manifest.items():
                        require(read(RIG.parent/name,32 << 20)[1]['sha256']==wanted,'frozen source drift '+name)
            with scalar_timing(timing,'localInputs'):
                with file_read_batch() as read:
                    checked={}
                    for pin in [*self.inputs,self.console_pin,self.backup_pin,self.payload_backup_pin]:
                        if pin:
                            path=pin['path']
                            if path not in checked:checked[path]=read(path,32 << 20)[1]
                            require(checked[path]==pin,'local input/console/backup drift')
            with scalar_timing(timing,'ownership'):
                self.vm.ownership()
    def provenance(self,label):
        self.guard();value=verify_source_provenance(self.new);self.guard()
        require(value is not None,'after-build source provenance required')
        self.row.setdefault('sourceBodyBookends',[]).append(dict(label=label,**value))
        self.vm.save()

    def command(self,label,argv,data=b'',*,cap=2 << 20,seconds=25,max_timeout_ms=120000,before_spawn=None):
        self.guard();self.counter+=1;label=f'idle-{self.counter:03d}-'+label
        left=(self.cleanup_deadline if self.cleanup_mode else self.deadline)-time.monotonic()
        require(left>0,'overall deadline')
        require(type(data) is bytes and len(data)<=32 << 20,'stdin cap')
        require(type(seconds) in (int,float) and math.isfinite(seconds) and seconds>0,'finite command deadline')
        cmd='umask 077; ulimit -t 130 && ulimit -v 131072 && ulimit -f 65536 && exec '+ds.timed_command(argv,int(seconds*1000),max_timeout_ms=max_timeout_ms)
        record=dict(label=label,inputBytes=len(data),inputSha256=sha(data));self.row['commands'].append(record);self.vm.save()
        value=ds.bounded_command(self.vm.ssh+[cmd],timeout=min(seconds+3,left),stdout_cap=cap,stderr_cap=16384,
            input_bytes=data,record=record,on_record=lambda unused:self.vm.save(),out_dir=self.vm.out,label=label,before_spawn=before_spawn)
        self.guard();returns=record.get('remoteSystemReturns')
        require(type(returns) is list and returns==[0] and record.get('remoteDescendantsUnknown') is False and
            record.get('cleanup',{}).get('stopped') is True and
            all(record.get(k,{}).get('truncated') is False for k in ('stdout','stderr')),
            'bounded child/remote closure')
        require(value['stderr']==b'bm-decision-command rc=0\n','strict command stderr/return')
        return value['stdout']

    def snapshot(self,label,*,restarted=False,config_restored=False,packages_changed=False):
        census=census_value(self.command(label+'-census',['/usr/bin/ucode','--','-',self.vm.hostname,UBUSD_SHA256],CENSUS.encode()),self.vm.hostname)
        state_source=self.state_program()
        state,unused,raw=state_value(self.command(label+'-state',['/usr/bin/ucode','--','-',self.vm.hostname,self.vm.remote],state_source),census)
        require(state.bridge is None and not state.fixtures and not state.children and not state.active_jobs and
            not state.hotplug_running and state.backend=='ucode' and not state.guard_armed and
            state.wan_count==state.lan_count==0 and not any(n.startswith('network.interface.bmg') for n in state.objects) and
            'bm-n1g' not in state.links,'complete idle/no-fixture state')
        require(self.command(label+'-native-off',['/bin/sh','-c','test "$(uci -q get bm_agent.main.native)" = 0'])==b'','native off')
        if self.original is not None: phase_equal(self.phase_original(),census,raw,previous=self.last,
            restarted=restarted,config_restored=config_restored,packages_changed=packages_changed)
        self.last_census=census
        return census,raw

    def phase_original(self):
        return self.original

    def file_rows(self,label,paths):
        rows=decode(self.command(label,['/usr/bin/ucode','--','-'],file_program(paths),cap=2 << 20))
        require(type(rows) is list and len(rows)==len(set(paths)) and {r.get('path') for r in rows}==set(paths),'file reader completeness')
        return rows

    def database(self,label,census):
        body=self.command(label,['/bin/cat',DB],cap=8 << 20)
        expected=next(r for r in census['firmware'] if r['path']==DB)
        require(sha(body)==expected['sha256'],'DB differs from census')
        self.database_bytes=body
        return installed_db(body),dict(bytes=len(body),sha256=sha(body))

    def correspondence(self,label,build,census):
        db,pin=self.database(label+'-db',census);foreign=db_correspondence(db,build,self.foreign)
        absent=sorted((set(self.old['payload'])|set(self.new['payload']))-set(build['payload']))
        # Configs are preserved separately and are never inferred from APK defaults.
        absent=[p for p in absent if p not in build['payload'] and not p.startswith('etc/config/')]
        paths=[p for p in build['payload'] if not p.startswith('etc/config/')]+absent
        rows=self.file_rows(label+'-payload',paths);payload_correspondence(rows,build,absent)
        translation=db.get(TRANSLATION)
        translation_paths=translation['files'] if translation else []
        require(not set(translation_paths)&(set(self.old['payload'])|set(self.new['payload'])),'foreign translation payload overlap')
        trows=self.file_rows(label+'-translation',translation_paths) if translation_paths else []
        translation_correspondence(trows,translation_paths,self.foreign_files)
        report=dict(installedDB=pin,packages={n:{k:v for k,v in row.items() if k not in ('raw','files')} for n,row in db.items()},
            foreignRecordHashes={n:sha(v) for n,v in foreign.items()},translationFiles=trows,
            payload=rows,nativePresent='bm-native' in db,complete=True)
        self.row[label]=report;self.vm.save()
        return foreign,trows

    def preflight(self):
        self.command('namespaces',['/usr/bin/ucode','--','-'],NAMESPACE.encode(),cap=4096)
        census,raw=self.snapshot('before');self.original=(census,raw);self.last=raw
        self.row['original']=dict(census=census,state=raw)
        self.foreign,self.foreign_files=self.correspondence('before',self.old,census)
        nonce='BM_IDLE_'+self.vm.stamp
        self.guard();self.vm.console("printf '%s\\n' "+shlex.quote(nonce),'idle-console-before',seconds=10,max_bytes=16384,before_send=self.guard)
        body,self.console_pin=read_file(self.vm.out/'idle-console-before.console',16384)
        require(nonce.encode() in body,'independent console nonce')
        backup=self.command('config-backup',['/bin/tar','-C','/','-czf','-','etc/config'],cap=8 << 20)
        verify_config_backup(backup,census)
        file=self.vm.out/'idle-config.tar.gz'
        with file.open('xb') as out:out.write(backup);out.flush();os.fsync(out.fileno())
        self.backup_pin=read_file(file,8 << 20)[1];self.config_backup=backup
        closing=self.snapshot('before-closing');phase_equal(self.original,*closing)
        self.row.update(inventoryComplete=True,foreignPackagesPreserved=True,console=self.console_pin,
            configurationBackup=self.backup_pin,sourceInputsUnchanged=True);self.vm.save()

    def five_expected(self):
        require(self.original is not None and self.last is not None,'current five phase epoch required')
        return dict(path=self.vm.remote,ownerPath=self.vm.remote,boot=self.original[0]['bootId'],
            processes=self.last['processes'],helpers=[self.watchdog] if self.watchdog else [])

    def kit_expected(self):
        require(self.directory is not None,'proved fresh directory required')
        return {**self.five_expected(),'directory':self.directory,'allowed':self.allowed,
            'namespaceSpec':copy.deepcopy(getattr(self,'namespace_spec',None))}

    def metadata(self,label):
        value=decode(self.command(label,['/usr/bin/ucode','--','-'],kit_program(self.kit_expected()),cap=32768))
        require(type(value) is dict and set(value)=={'directory','files'} and
            directory_identity(value['directory'])==self.directory,'current kit directory')
        by={r['name']:r for r in value['files']}
        require(len(by)==len(value['files']) and set(by)<=set(self.allowed) and set(self.staged)<=set(by),'complete owned kit names')
        for name,pin in self.staged.items():
            row=by[name]
            require((row['bytes'],row['sha256'])==(pin['bytes'],pin['sha256']) and
                directory_identity(row['identity'])==pin['identity'],'immutable staged file '+name)
            if self.staged_metadata is not None and name!='phase.lock':
                require(row==self.staged_metadata[name],'immutable full staged stamp '+name)
        for name in set(by)-set(self.staged):
            require(name in self.dynamic_intents and self.dynamic_intents[name]['attempted'] is True,'owned dynamic creation intent '+name)
        self.row[label]=value;self.vm.save();return value

    def put(self,name,body):
        path_value(name);require('/' not in name and name in self.allowed and type(body) is bytes and len(body)<=32 << 20,'fixed kit staging body')
        intent=dict(name=name,bytes=len(body),sha256=sha(body),attempted=True,closed=False)
        self.row['stagingJournal'].append(intent);self.vm.save()
        code=PUT_CODE.replace('262145','33554433').replace('262144','33554432')
        value=decode(self.command('stage-'+name,['/usr/bin/ucode','-e',code,'--',self.vm.remote+'/'+name,self.vm.remote,sha(body)],body,cap=4096))
        require(type(value) is dict and set(value)=={'identity','bytes','sha256','nlink'} and
            value['bytes']==len(body) and value['sha256']==sha(body) and value['nlink']==1 and
            value['identity']['uid']==value['identity']['gid']==0 and value['identity']['mode']==384 and
            value['identity']['dev']==self.directory['dev'],'complete staging receipt')
        self.staged[name]=value;intent.update(closed=True,receipt=value);self.row['stagedPins']=self.staged;self.vm.save()

    def backup_payload(self):
        rows=[r for r in self.row['before']['payload']+self.foreign_files if not r.get('absent')]
        require(len({r['path'] for r in rows})==len(rows),'old payload/foreign backup overlap')
        body=self.command('old-payload-backup',['/bin/tar','-C','/','-czf','-','-T','-'],
            ('\n'.join(sorted(r['path'] for r in rows))+'\n').encode(),cap=32 << 20)
        verify_payload_backup(body,rows)
        path=self.vm.out/'idle-old-payload.tar.gz'
        with path.open('xb') as out:out.write(body);out.flush();os.fsync(out.fileno())
        self.payload_backup_pin=read_file(path,32 << 20)[1];self.row['oldPayloadBackup']=self.payload_backup_pin
        path=self.vm.out/'idle-old-installed-db.raw'
        with path.open('xb') as out:out.write(self.database_bytes);out.flush();os.fsync(out.fileno())
        self.inputs.append(read_file(path,8 << 20)[1]);self.row['oldInstalledDBBackup']=self.inputs[-1];self.vm.save()

    def state_program(self):
        return (RIG/'notify-ordinary-state.uc').read_bytes()

    def configuration_expected(self,directory):
        return config_expectation(self.original[0],self.old,self.new,self.vm.remote,self.backup_pin['sha256'],directory)

    def readiness_program(self,expected):
        return restart_readiness_program(expected,self.old,self.new)

    def artifact_builds(self):
        return [('old',self.old),('new',self.new)]

    def kit_namespace_mode(self):
        return 'ordinary'

    def phase_guard(self, expected):
        return source_program(expected,GUARD)

    def script_bodies(self, guard_body, config_body, ready_body):
        return package_scripts(self.vm.remote,self.original[0]['bootId'],self.token,
            self.old,self.new,guard_body,config_body,ready_body)

    def log_proof(self, body, name):
        return phase_log_proof(body,name,self.old)

    def stage(self):
        artifacts=self.artifact_builds();mode=self.kit_namespace_mode()
        spec=None;fixed_names=None
        if mode is not None:
            spec=dict(mode=mode,artifacts=[[stem,sorted(build['packages'])] for stem,build in artifacts],extensions=[])
            fixed_names,unused=kit_namespace(spec)
        self.provenance('pre-stage')
        self.ready('before-contract',self.args.before_revision,build=self.old)
        self.backup_payload();self.snapshot('before-staging')
        expected=self.five_expected();self.row['creationIntent']=dict(path=self.vm.remote,exclusive=True,attempted=True,closed=False);self.vm.save()
        tail="let p=expected.path;check(match(p,/^\\/tmp\\/bm-rig-transition-[0-9]{10,20}$/)&&!fs.lstat(p),'fresh namespace absence');let parent=fs.lstat('/tmp');check(parent&&parent.type=='directory'&&!fs.lstat(p),'tmp parent/absence');check(fs.mkdir(p,0o700),'exclusive mkdir');let d=fs.lstat(p);check(d&&d.type=='directory'&&d.uid===0&&d.gid===0&&d.mode===448,'new root0700');printf('%J\\n',basic(d));"
        self.created=True
        self.directory=decode(self.command('exclusive-kit',['/usr/bin/ucode','--','-'],fence_program(expected,tail),cap=4096))
        require(type(self.directory) is dict and set(self.directory)=={'dev','inode','uid','gid','mode'} and
            self.directory['uid']==self.directory['gid']==0 and self.directory['mode']==448,'fresh directory receipt')
        self.row['creationIntent'].update(closed=True,directory=self.directory);self.vm.save()
        config_directory=decode(self.command('config-directory',['/usr/bin/ucode','--','-'],
            b"import * as fs from 'fs';let s=fs.lstat('/etc/config');if(!s||s.type!='directory'||s.uid!==0||s.gid!==0)die('config directory');printf('%J\\n',{type:s.type,dev:s.dev,inode:s.inode,uid:s.uid,gid:s.gid,mode:s.mode});",cap=4096))
        self.config_expected=self.configuration_expected(config_directory)
        config_body=source_program(self.config_expected,CONFIG_RESTORE)
        bodies={'owner':(self.vm.stamp+' '+self.token+'\n').encode(),'config.tar.gz':self.config_backup,
            'state.uc':self.state_program(),'config.uc':config_body,'phase.lock':b''}
        for stem,build in artifacts:
            for name,row in build['packages'].items():
                body,pin=read_file(row['file'],LIMITS['apkBytes']);require(pin['sha256']==row['sha256'],'staging APK input drift')
                merge_kit_bodies(bodies,{stem+'-'+name+'.apk':body})
        guard_expected=dict(path=self.vm.remote,boot=self.original[0]['bootId'],
            directory=dict(type='directory',**self.directory),baseline=self.original[1],
            publishers={n:self.last['processes'][n] for n in ('netifd','ubusd')},
            firmware=[r for r in self.original[0]['firmware'] if r['path']!=DB],hotplug=self.original[1]['hotplug'],
            dbIdentity=next(r['identity'] for r in self.original[0]['firmware'] if r['path']==DB),
            foreign={n:v.decode() for n,v in self.foreign.items()},foreignFiles=self.foreign_files,
            known=artifact_choices(self.old,self.new),required=sorted(self.old['packages']),
            paths=phase_payload_paths(self.old,self.new),
            artifacts={n:dict(sha256=sha(b),mode=384,size=len(b)) for n,b in bodies.items() if n!='phase.lock'})
        ready_body=self.readiness_program(guard_expected);merge_kit_bodies(bodies,{'ready.uc':ready_body})
        guard_expected['artifacts']['ready.uc']=dict(sha256=sha(ready_body),mode=384,size=len(ready_body))
        guard_body=self.phase_guard(guard_expected);merge_kit_bodies(bodies,{'guard.uc':guard_body})
        scripts=self.script_bodies(guard_body,config_body,ready_body)
        if spec is not None:require(set(scripts)==KIT_SCRIPT_NAMES,'exact seven known fixed scripts')
        merge_kit_bodies(bodies,{n:v.encode() for n,v in scripts.items()})
        self.bodies=bodies
        self.dynamic_intents={n:dict(creator='fixed phase/watchdog scripts',attempted=False) for n in
            ('watchdog.identity','watchdog.log','watchdog.disarm','new-first.log','new-final.log','old-rollback.log','old-undo.log')}
        if 'legacy.sh' in bodies:self.dynamic_intents['legacy.log']=dict(creator='fixed UI phase script',attempted=False)
        require(not set(bodies)&set(self.dynamic_intents),'no staged/dynamic name collisions before merging')
        if spec is not None:
            require(set(self.dynamic_intents)==KIT_DYNAMIC_NAMES and
                set(bodies)|set(self.dynamic_intents)==fixed_names,'complete fixed mode-specific namespace')
            self.namespace_spec=spec
        else:require(len(bodies)+len(self.dynamic_intents)<=32,'original UI/historical namespace bound')
        self.allowed={n:True for n in (*bodies,*self.dynamic_intents)}
        self.row['dynamicCreationIntents']=self.dynamic_intents
        private=self.vm.out/'idle-kit';private.mkdir(mode=0o700)
        for name,body in bodies.items():
            if len(body)<=256 << 10:
                path=private/name
                with path.open('xb') as out:out.write(body);out.flush();os.fsync(out.fileno())
                self.inputs.append(read_file(path,256 << 10)[1])
            self.put(name,body)
        self.staged_metadata={r['name']:r for r in self.metadata('staged-kit')['files']}
        compile_body='set -eu\n'+shell_checks(self.vm.remote,bodies)
        for name in ('state.uc','ready.uc','guard.uc','config.uc'):
            compile_body+='/usr/bin/ucode -c -o /dev/null '+self.vm.remote+'/'+name+'\n'
        for name in bodies:
            if name.endswith('.sh'):compile_body+='/bin/sh -n '+self.vm.remote+'/'+name+'\n'
        require(self.command('native-compile-before-mutation',['/bin/sh','-s'],compile_body.encode(),cap=4096)==b'','native compile/shell syntax stdout')
        self.serial('restore-verify','verify',seconds=30)
        self.snapshot('staging-closing');self.stage_ready=True;self.row['stagingComplete']=True;self.vm.save()

    def ready(self,label,revision,*,build=None):
        context=readiness_context(build,revision)
        end=min(time.monotonic()+LIMITS['readinessSeconds'],self.cleanup_deadline if self.cleanup_mode else self.deadline)
        failures=[]
        for attempt in range(15):
            require(time.monotonic()<end,'readiness deadline')
            # Only absent RPCs/typed startup readiness are retried; mismatches and
            # transport/cap/source failures
            # escape immediately with their bounded raw evidence intact.
            body=self.command(label+'-'+str(attempt),['/usr/bin/ucode','--','-'],READY.encode(),cap=1 << 20)
            try:value=ready_value(body,revision,build=build,allow_pending=True)
            except ReadinessPending as error:
                failures.append(str(error));self.row[label+'ReadinessRefusals']=failures;self.vm.save()
                if attempt==14:raise
                time.sleep(min(1,max(0,end-time.monotonic())));continue
            self.row[label+'Readiness']=value;self.row[label+'ReadinessContext']=context;self.vm.save();return value
        raise ValueError('idle package readiness attempts exhausted')

    def serial(self,label,mode,*,seconds=None):
        require(mode in ('verify','rollback','undo') and self.directory is not None,'fixed serial mode/staged root')
        self.guard();self.metadata(label+'-kit')
        command='/bin/sh '+self.vm.remote+'/restore.sh '+mode
        left=(self.cleanup_deadline if self.cleanup_mode else self.deadline)-time.monotonic()
        require(left>0,'serial overall deadline')
        self.vm.console(command,'idle-'+label,seconds=min(seconds or LIMITS['serialSeconds'],left),max_bytes=LIMITS['stdoutBytes'],before_send=self.guard)
        body,pin=read_file(self.vm.out/('idle-'+label+'.console'),LIMITS['stdoutBytes'])
        expected=b'restore-verified' if mode=='verify' else b'old-install-complete'
        require(re.search(rb'(?:^|\n)'+expected+rb'\r?\n',body) is not None,'serial phase completion marker')
        self.inputs.append(pin);self.row[label+'Console']=pin;self.guard();self.vm.save()

    def retain_logs(self,label,names,*,qualify=False):
        metadata=self.metadata(label+'-raw-metadata');rows={r['name']:r for r in metadata['files']};pins=[]
        for name in names:
            if name not in rows:continue
            row=rows[name];require(row['bytes']<=LIMITS['stdoutBytes'],'phase/watchdog raw byte cap')
            body=self.command(label+'-'+name,['/bin/cat',self.vm.remote+'/'+name],cap=LIMITS['stdoutBytes'])
            require((len(body),sha(body))==(row['bytes'],row['sha256']),'raw retained body/pin')
            path=self.vm.out/(label+'-'+name+'.raw')
            with path.open('xb') as out:out.write(body);out.flush();os.fsync(out.fileno())
            pin=read_file(path,LIMITS['stdoutBytes'])[1];self.inputs.append(pin);pins.append(pin)
            if qualify and name.endswith('.log') and name!='watchdog.log':
                proof=self.log_proof(body,name)
                self.row.setdefault(label+'LogProofs',{})[name]=proof
        require(self.metadata(label+'-raw-closing')==metadata,'raw metadata closing CAS');self.row[label+'RawPins']=pins;self.vm.save()

    def arm(self):
        require(self.stage_ready and not self.armed and not self.arm_attempted,'staged one-time arm')
        for name in ('watchdog.identity','watchdog.log'):self.dynamic_intents[name]['attempted']=True
        self.arm_attempted=True;self.row['armAttempted']=True;self.vm.save()
        body=self.command('watchdog-arm',['/bin/sh',self.vm.remote+'/arm.sh'],cap=4096,seconds=25)
        require(re.fullmatch(rb'[1-9][0-9]* [0-9]+\n',body),'watchdog PID/start ACK')
        pid,start=body.decode().strip().split();self.watchdog=dict(pid=int(pid),startTicks=start)
        self.armed=True;self.row['watchdog']=dict(self.watchdog,token=self.token,seconds=LIMITS['watchdogSeconds'],alive=True)
        self.watchdog_check('watchdog-armed');self.vm.save()

    def watchdog_check(self,label):
        require(self.watchdog is not None,'known watchdog ACK required')
        code="let p='/proc/'+expected.watchdog.pid,s=text(p+'/stat',8192),c=rindex(s,') ');check(c>=0&&split(substr(s,c+2),' ')[19]==expected.watchdog.startTicks,'watchdog epoch');let cmd=text(p+'/cmdline',8192),status=text(p+'/status',8192),exe=fs.readlink(p+'/exe');check(cmd=='/bin/sh\\x00'+expected.path+'/watchdog.sh\\x00'&&exe!=null&&match(status,/\\nUid:[ \\t]+0[ \\t]+0[ \\t]+0[ \\t]+0\\n/),'watchdog argv/UID');printf('%J\\n',{pid:expected.watchdog.pid,startTicks:expected.watchdog.startTicks,exe:exe,exeSha256:hash(p+'/exe'),argvSha256:hash(p+'/cmdline')});"
        expected={**self.five_expected(),'watchdog':self.watchdog}
        value=decode(self.command(label,['/usr/bin/ucode','--','-'],fence_program(expected,code),cap=4096))
        if hasattr(self,'watchdog_full'):require(value==self.watchdog_full,'watchdog full epoch drift')
        else:self.watchdog_full=value;self.row['watchdog']['identity']=value
        self.metadata(label+'-kit');return value

    def prove_phase(self,label,build,revision):
        self.ready(label,revision,build=build)
        census,raw=self.snapshot(label,restarted=True,config_restored=True,packages_changed=True)
        self.correspondence(label,build,census)
        self.last=raw;self.accepted_build=build
        self.row[label+'Phase']=dict(census=census,state=raw,complete=True,
            configurationMetadataChanged=census['configs']!=self.original[0]['configs'],
            installedDBMetadataChanged=census['firmware'][-1]!=self.original[0]['firmware'][-1])
        self.watchdog_check(label+'-watchdog');self.vm.save()

    def apply_candidate(self,label):
        require(label in ('first','final') and self.stage_ready and self.armed,'fixed candidate phase owner')
        self.provenance('before-new-'+label)
        self.watchdog_check('before-new-'+label);self.dynamic_intents['new-'+label+'.log']['attempted']=True
        self.applied=True;self.row['applied']=True;self.vm.save()
        require(self.command('new-'+label+'-install',['/bin/sh',self.vm.remote+'/apply.sh',label],cap=4096,seconds=120)==b'new-install-complete\n','candidate installer completion')
        require(self.command('new-'+label+'-finalize',['/bin/sh',self.vm.remote+'/finalize.sh',label],cap=4096,seconds=120)==b'new-phase-complete\n','candidate restart completion')
        self.prove_phase('candidate-'+label,self.new,self.args.after_revision)
        self.retain_logs('candidate-'+label,['new-'+label+'.log'],qualify=True)

    def rollback_serial(self,mode):
        require(mode in ('rollback','undo') and self.armed,'known serial old phase')
        self.provenance('before-old-'+mode)
        self.watchdog_check('before-old-'+mode);self.dynamic_intents['old-'+mode+'.log']['attempted']=True;self.vm.save()
        self.serial('old-'+mode,mode)
        self.prove_phase('old-'+mode,self.old,self.args.before_revision)
        self.retain_logs('old-'+mode,['old-'+mode+'.log'],qualify=True)
        self.row.update(nativeAbsenceRestored=not self.old['nativePresent'],foreignPackagesPreserved=True)

    def disarm(self):
        require(self.armed and self.watchdog is not None and self.accepted_build is not None,'proved phase before disarm')
        self.watchdog_check('before-disarm');self.dynamic_intents['watchdog.disarm']['attempted']=True;self.vm.save()
        require(self.command('watchdog-disarm',['/bin/sh',self.vm.remote+'/disarm.sh'],cap=4096)==b'','watchdog disarm stdout')
        self.armed=False;self.row['watchdog'].update(alive=False,closed=True)
        value=decode(self.command('owned-process-closure',['/usr/bin/ucode','--','-'],process_program(self.five_expected()),cap=1 << 20))
        require(type(value) is dict and value.get('processes') and type(value.get('fdCount')) is int,'complete owned process closure')
        self.row['processClosure']=value;self.vm.save()

    def close_kit(self):
        require(not self.armed and self.directory is not None,'known closed helper/root required')
        self.retain_logs('kit-closing',[n for n in self.dynamic_intents if n!='watchdog.disarm'])
        current=self.metadata('kit-final-census')
        require(self.command('kit-exact-unlink',['/usr/bin/ucode','--','-'],kit_program(self.kit_expected(),current),cap=4096)==b'closed\n','owned exact kit close')
        self.created=False;self.row['kitClosed']=True
        self.command('namespaces-closed',['/usr/bin/ucode','--','-'],NAMESPACE.encode(),cap=4096)

    def transition(self):
        self.stage();self.arm();self.apply_candidate('first');self.rollback_serial('rollback')
        self.row['packageRollbackProved']=True;self.vm.save()
        self.apply_candidate('final');self.disarm();self.close_kit()
        census,raw=self.snapshot('candidate-final-closing',config_restored=True,packages_changed=True)
        self.correspondence('candidate-final-closing',self.new,census);self.guard()
        self.row.update(complete=True,cleanupComplete=True,retainedCandidate=True,sourceInputsUnchanged=True,
            foreignPackagesPreserved=True,restored=False,normalUndoComplete=False)

    def close_readonly(self):
        self.cleanup_mode=True
        census,raw=self.snapshot('readonly-closing');phase_equal(self.original,census,raw)
        self.correspondence('closing',self.old,census)
        self.command('namespaces-closing',['/usr/bin/ucode','--','-'],NAMESPACE.encode(),cap=4096)
        self.guard();self.row.update(restored=True,cleanupComplete=True,sourceInputsUnchanged=True)

    def close(self):
        self.cleanup_mode=True
        if self.created:
            require(self.directory is not None,'ambiguous creation retained; no directory adoption')
            if self.arm_attempted:
                require(self.armed and self.watchdog is not None,'unknown arm outcome retained; no PID adoption')
                if self.applied:
                    require(not self.normal_undo_attempted,'single finite normal undo already attempted')
                    self.normal_undo_attempted=True;self.row['normalUndoAttempted']=True;self.vm.save()
                    self.normal_undo_epoch()
                    self.rollback_serial('undo')
                else:
                    census,raw=self.snapshot('unapplied-armed-closing');self.correspondence('unapplied-armed-closing',self.old,census)
                    self.last=raw;self.accepted_build=self.old
                self.disarm()
            else:
                require(not self.applied,'unarmed mutation refused')
                census,raw=self.snapshot('staging-only-closing');self.correspondence('staging-only-closing',self.old,census);self.last=raw
            self.close_kit()
            census,raw=self.snapshot('normal-undo-closing',config_restored=self.applied,packages_changed=self.applied)
            self.correspondence('normal-undo-closing',self.old,census);self.guard()
            self.row.update(complete=False,retainedCandidate=False,restored=True,normalUndoComplete=True,
                cleanupComplete=True,nativeAbsenceRestored=not self.old['nativePresent'],foreignPackagesPreserved=True,sourceInputsUnchanged=True)
            return
        require(not self.applied and not self.armed,'mutation without known kit retained')
        if self.original is not None and self.foreign is not None:
            self.close_readonly()
        else:
            # A refusal during initial reads never licenses cleanup or writes.
            self.cleanup_mode=True;self.guard()
            self.command('failed-preflight-namespaces',['/usr/bin/ucode','--','-'],NAMESPACE.encode(),cap=4096)
            self.row.update(cleanupComplete=True,sourceInputsUnchanged=True,restored=True)

    def normal_undo_epoch(self):
        # Only the owner of this freshly journaled, finite package phase may
        # refresh three BM generations before its one normal old reinstall.
        # Publishers, source, firmware, foreign payload and all kernel planes
        # remain fixed; configuration bodies must be recognized originals/APK
        # defaults before the existing full configuration restore can run.
        require(self.stage_ready and self.applied and self.watchdog is not None and
            self.row.get('stagingComplete') is True,'known finite package phase required')
        for command in self.row['commands']:
            if command.get('label','').endswith(('-install','-finalize')):
                require(command.get('state')=='finished' and type(command.get('exit')) is int and
                    command.get('remoteDescendantsUnknown') is False and command.get('cleanup',{}).get('stopped') is True and
                    type(command.get('remoteSystemReturns')) is list and command['remoteSystemReturns'] and
                    all(rc>=0 for rc in command['remoteSystemReturns']),'incomplete direct child closure retained')
        census=census_value(self.command('normal-undo-current-census',['/usr/bin/ucode','--','-',self.vm.hostname,UBUSD_SHA256],CENSUS.encode()),self.vm.hostname)
        unused,processes,raw=state_value(self.command('normal-undo-current-state',['/usr/bin/ucode','--','-',self.vm.hostname,self.vm.remote],self.state_program()),census)
        phase_equal(self.phase_original(),census,raw,previous=self.last,restarted=None,config_restored=True,
            packages_changed=True,normal_undo_config=self.config_expected)
        self.last=raw;self.last_census=census
        self.row['normalUndoCurrentEpoch']=dict(census=census,state=raw)
        self.retain_logs('failed-phase-retained',[n for n in self.dynamic_intents if n.endswith('.log')])
        for pin in self.row['failed-phase-retainedRawPins']:
            body=read_file(pin['path'],LIMITS['stdoutBytes'])[0]
            require(not any(int(v)<0 for v in re.findall(rb'^bm-decision-command rc=(-?[0-9]+)$',body,re.M)),
                'unknown timed descendants retained')
        self.guard();self.vm.save()


def validate_ui_options(args):
    profile=validate_options(args)
    require(args.ui_phase in ('reinstall','luci260') and not args.inventory_only,'explicit UI phase, not idle inventory')
    require(type(args.before_revision) is type(args.after_revision) is int and args.before_revision==args.after_revision
        and args.after_revision in (16,17),'UI phase unchanged supported current contract core')
    require(args.before_build_sha256==args.after_build_sha256,'UI phase identical original/current build reports')
    if args.ui_phase=='luci260':
        require(args.legacy_luci_apk is not None and args.legacy_luci_sha256==LUCI260_SHA,'exact retained LuCI2.6 artifact pin')
    else:require(args.legacy_luci_apk is None and args.legacy_luci_sha256 is None,'no legacy inputs for identical reinstall')
    require(type(args.ui_http_port) is int and args.ui_http_port==18081,'pinned upgrade HTTP forward port18081')
    require(args.plan or args.ui_password_file is not None,'private HTTP password input for live UI observation')
    return profile


def ui_http_binding(profile,qemu,port):
    """Bind credentials to the observed, epoch-pinned upgrade QEMU forward."""
    require(profile.get('role')=='upgrade' and type(port) is int and port==18081,'pinned upgrade HTTP forward')
    expected=upgrade_argv(profile['rigRoot']);argv=qemu.get('argv')
    require(type(argv) is list and argv in (expected,[qemu.get('executable',{}).get('path'),*expected[1:]]),
        'observed pinned upgrade QEMU argv for HTTP')
    require(argv.count('-netdev')==1,'one pinned QEMU management netdev')
    forward='hostfwd=tcp:127.0.0.1:18081-:80'
    require(argv[argv.index('-netdev')+1].split(',').count(forward)==1,'observed QEMU loopback HTTP forward')
    return dict(origin='http://127.0.0.1:18081',forward=forward,qemuPID=qemu['pid'],
        qemuStartTicks=qemu['startTicks'],pinnedQEMUForward=True)


def inspect_legacy_luci(apk_path, wanted, tools, out):
    """One exact historical UI APK, never a generic legacy artifact adapter."""
    path=local_path(apk_path);body,pin=read_file(path,LIMITS['apkBytes'])
    require(path.name=='luci-app-bm-2.6.0-r1.apk' and wanted==LUCI260_SHA and
        pin['sha256']==LUCI260_SHA and pin['bytes']==44132,'exact retained LuCI2.6 filename/body/size')
    record={}
    value=ds.bounded_command(['/usr/bin/env','-u','LD_PRELOAD','-u','LD_LIBRARY_PATH',tools[0]['path'],
        'adbdump','--format','json',str(path)],timeout=30,stdout_cap=2 << 20,stderr_cap=16384,
        record=record,out_dir=out,label='legacy-luci-metadata')
    require(not value['stderr'],'legacy APK inspector stderr')
    meta=decode(value['stdout']);info=meta.get('info',{})
    require(info.get('name')=='luci-app-bm' and info.get('version')=='2.6.0-r1' and
        info.get('arch') in ('all','noarch'),'exact LuCI-only2.6 metadata')
    content_id(info.get('hashes'));files=candidate_payload.payload_paths(meta)
    require(set(files)==LUCI260_FILES,'exact LuCI2.6 ownership set')
    for directory in meta.get('paths',[]):
        acl=directory.get('acl',{})
        require(acl.get('user')==acl.get('group')=='root' and type(acl.get('mode')) is int and
            0<=acl['mode']<=511,'pinned LuCI2.6 directory metadata')
        for item in directory.get('files',[]):
            acl=item.get('acl',{});name='/'.join(filter(None,(directory.get('name',''),item['name'])))
            require(acl.get('user')==acl.get('group')=='root' and type(item.get('size')) is int and
                0<=item['size']<=LIMITS['fileBytes'],'pinned LuCI2.6 file metadata')
            files[name].update(size=item['size'],uid=0,gid=0)
    require(sum(v['size'] for v in files.values())<=LIMITS['payloadBytes'] and
        read_file(path,LIMITS['apkBytes'])[1]==pin,'legacy APK closing identity/expanded cap')
    package=dict(file=str(path),sha256=pin['sha256'],info=info,payload=files)
    return dict(packages={'luci-app-bm':package},payload=files,inputs=[pin],metadata=[record],nativePresent=True)


def verify_ui_builds(old,new,revision):
    require(set(old['packages'])==set(new['packages'])==NAMES and old['nativePresent'] is new['nativePresent'] is True,
        'original current-six UI baseline')
    require(old['report']['sha256']==new['report']['sha256'],'identical original/current build report')
    for name in NAMES:
        for key in ('sha256','info','payload'):
            require(old['packages'][name][key]==new['packages'][name][key],'unchanged original/current artifact '+name)
    require(old['payload']==new['payload'] and readiness_context(old,revision)==readiness_context(new,revision)
        and type(revision) is int and revision in (16,17),'unchanged current payload/readiness context')
    require(not any(p.startswith('etc/config/') for n in UI_NAMES for p in new['packages'][n]['payload']),
        'UI owners must not own configuration')
    ui=set(p for n in UI_NAMES for p in new['packages'][n]['payload'])
    core=set(p for n in CORE_NAMES for p in new['packages'][n]['payload'])
    require(not ui&core,'exact UI/core payload separation')


def ui_view(build, names):
    packages={n:build['packages'][n] for n in names}
    return dict(packages=packages,payload={p:v for row in packages.values() for p,v in row['payload'].items()},nativePresent=True)


def ui_log_proof(body,name):
    require(type(body) is bytes and len(body)<=LIMITS['stdoutBytes'] and
        name in ('new-first.log','new-final.log','legacy.log','old-undo.log'),'exact UI phase log/cap')
    returns=re.findall(rb'^bm-decision-command rc=(-?[0-9]+)$',body,re.M)
    require(returns==[b'0']*4 and b'configuration-restored' not in body and b'native-removal-required' not in body,
        'UI four direct child returns without core/config mutation')
    marker=b'post-restart-ready old\n' if name=='old-undo.log' else b'post-restart-ready new\n'
    require(body.count(marker)==(0 if name=='legacy.log' else 1),'UI pinned core readiness marker')
    return dict(complete=True,actualDirectReturns=4,manualBMRestart=False,configRestored=False)


class UiSession(IdleSession):
    def kit_namespace_mode(self):return None
    """Exact two-UI ownership phases; the original current-six always wins undo."""
    def __init__(self,*args,legacy=None,**kwargs):
        super().__init__(*args,**kwargs)
        verify_ui_builds(self.old,self.new,self.args.after_revision)
        self.http_binding=ui_http_binding(self.profile,self.qemu,self.args.ui_http_port)
        self.legacy=legacy;self.core_files=None;self.original_ui_directories=None;self.original_ui_records=None
        self.hybrid=None
        if legacy is not None:
            require(set(legacy['packages'])=={'luci-app-bm'} and not set(legacy['payload'])&set(ui_view(self.old,CORE_NAMES)['payload']),
                'legacy UI/core ownership collision')
            self.inputs+=legacy['inputs']
            core=ui_view(self.old,CORE_NAMES)
            self.hybrid={**self.old,'packages':{**core['packages'],**legacy['packages']},
                'payload':{**core['payload'],**legacy['payload']}}
        self.row.update(scope='UI-only on unchanged current core',uiPhase=self.args.ui_phase,
            runtimeRelease='3.0.0',historicalClientRelease='2.6.0' if legacy else None,
            manualBMRestart=False,originalPackageCount=6,uiOwners=sorted(UI_NAMES))

    def snapshot(self,label,**kwargs):
        require(kwargs.get('restarted',False) is False,'UI phase cannot refresh core generations')
        census,raw=super().snapshot(label,restarted=False,config_restored=False,
            packages_changed=kwargs.get('packages_changed',False))
        if self.original is not None:
            require(raw['processes']==self.original[1]['processes'],'all five original core epochs unchanged')
        return census,raw

    def correspondence(self,label,build,census):
        db,pin=self.database(label+'-db',census);db_correspondence(db,build)
        for name in UI_NAMES&set(build['packages']):
            require(set(db[name]['files'])==set(build['packages'][name]['payload']),'exact installed UI file ownership '+name)
        if set(build['packages'])==NAMES:
            current_ui={n:db[n]['raw'] for n in UI_NAMES}
            if self.original_ui_records is not None:require(current_ui==self.original_ui_records,'original current UI installed records changed')
            else:self.original_ui_records=current_ui
        foreign={n:r['raw'] for n,r in db.items() if n not in UI_NAMES}
        if self.foreign is not None:require(foreign==self.foreign,'core/foreign exact installed records changed')
        all_paths=set(self.old['payload'])|(set(self.legacy['payload']) if self.legacy else set())
        ui_paths=set(ui_view(self.old,UI_NAMES)['payload'])|(set(self.legacy['payload']) if self.legacy else set())
        require(all(not set(row['files'])&ui_paths for n,row in db.items() if n not in UI_NAMES),
            'foreign/core installed ownership collision with UI')
        absent=sorted(p for p in all_paths-set(build['payload']) if not p.startswith('etc/config/'))
        rows=self.file_rows(label+'-payload',[p for p in build['payload'] if not p.startswith('etc/config/')]+absent)
        payload_correspondence(rows,build,absent)
        core_paths=set(ui_view(self.old,CORE_NAMES)['payload'])
        core_rows=[r for r in rows if r['path'] in core_paths]
        if self.core_files is not None:require(core_rows==self.core_files,'core full file metadata/body changed')
        else:self.core_files=core_rows
        paths=db.get(TRANSLATION,{}).get('files',[])
        require(not set(paths)&all_paths,'foreign translation/UI/core collision')
        trows=self.file_rows(label+'-translation',paths) if paths else []
        translation_correspondence(trows,paths,self.foreign_files)
        self.row[label]=dict(installedDB=pin,payload=rows,translationFiles=trows,
            foreignRecordHashes={n:sha(v) for n,v in foreign.items()},nativePresent=True,complete=True)
        self.vm.save();return foreign,trows

    def preflight(self):
        super().preflight()
        self.original_ui_directories=self.directories('original-ui-directories',493)
        self.observe('before',legacy=False)

    def artifact_builds(self):
        builds=[('old',ui_view(self.old,UI_NAMES)),('new',ui_view(self.new,UI_NAMES))]
        return builds+([('legacy',self.legacy)] if self.legacy else [])

    def phase_guard(self,expected):
        original_db=installed_db(self.database_bytes)
        require({n:r['raw'] for n,r in original_db.items() if n not in UI_NAMES}==self.foreign,
            'original fixed core/foreign DB guard')
        choices=artifact_choices(ui_view(self.old,UI_NAMES),self.legacy or ui_view(self.new,UI_NAMES))
        expected={**expected,'foreign':{n:v.decode() for n,v in self.foreign.items()},'known':choices,'required':[],
            'paths':sorted(set(ui_view(self.old,UI_NAMES)['payload'])|(set(self.legacy['payload']) if self.legacy else set())),
            'fixedPayload':ui_view(self.old,CORE_NAMES)['payload']}
        code=GUARD.replace("for(let row in expected.foreignFiles)foreign(row);}",
            "for(let row in expected.foreignFiles)foreign(row);for(let p,row in expected.fixedPayload)if(substr(p,0,11)!='etc/config/')file('/'+p,row);}")
        needle="let files={};for(let name,row in selected)"
        require(code.count(needle)==1,'UI guard reviewed package selection seam')
        code=code.replace(needle,"check(same(sort(keys(selected)),[])||same(sort(keys(selected)),['bm-ui'])||same(sort(keys(selected)),['luci-app-bm'])||same(sort(keys(selected)),['bm-ui','luci-app-bm']),'exact UI phase membership');"+needle)
        needle="if(substr(p,0,11)!='etc/config/')files[p]=v;"
        require(code.count(needle)==1,'UI guard reviewed ownership seam')
        code=code.replace(needle,"if(substr(p,0,11)!='etc/config/'){check(!(p in files),'UI ownership overlap');files[p]=v;}")
        # Both netifd/ubusd and all three BM processes stay at their original
        # epochs during UI work. rpcd is observed separately, outside this set.
        needle="else for(let k in ['exe','exeSha256','argvSha256','uids','hotplug'])check(same(row[k],old[k]),'BM fixed runtime '+name);"
        require(code.count(needle)==1,'UI guard reviewed epoch seam')
        code=code.replace(needle,"else check(same(row,old),'UI fixed BM epoch '+name);")
        needle="if(ARGV[0]=='native')printf('%d\\n','bm-native' in selected?1:0);else printf('%J\\n',{nativePresent:'bm-native' in selected,packages:keys(selected)});"
        require(code.count(needle)==1,'UI guard reviewed result seam')
        code=code.replace(needle,"check(length(ARGV)==0,'UI guard no native-removal mode');printf('%J\\n',{nativePresent:true,uiPackages:keys(selected)});")
        return source_program(expected,code)

    def script_bodies(self,guard_body,config_body,ready_body):
        return package_scripts(self.vm.remote,self.original[0]['bootId'],self.token,
            ui_view(self.old,UI_NAMES),ui_view(self.new,UI_NAMES),guard_body,config_body,ready_body,
            ui_only=True,legacy=self.legacy)

    def log_proof(self,body,name):return ui_log_proof(body,name)

    def directories(self,label,mode,*,prepare=False):
        require(mode in (493,511) and (not prepare or mode==493),'fixed directory mode operation')
        expected={**self.five_expected(),'directories':list(UI_DIRECTORIES),'mode':mode,'prepare':prepare}
        code="let rows=[];for(let name in expected.directories){let p='/'+name,s=fs.lstat(p);check(s&&s.type=='directory'&&s.uid===0&&s.gid===0&&s.mode===expected.mode,'UI directory body/mode');push(rows,{path:name,identity:basic(s)});}fence();for(let row in rows){let p='/'+row.path;check(same(basic(fs.lstat(p)),row.identity),'UI directory CAS');if(expected.prepare)check(fs.chmod(p,0o777),'owned UI mode preparation');}printf('%J\\n',rows);"
        rows=decode(self.command(label,['/usr/bin/ucode','--','-'],fence_program(expected,code),cap=8192))
        require(type(rows) is list and [r.get('path') for r in rows]==list(UI_DIRECTORIES),'complete owned UI directories')
        self.row[label]=rows;self.vm.save();return rows

    def rpcd(self,label):
        code="let f=fs.popen('/bin/pidof rpcd','r'),v=f?f.read(128):null,e=f?f.read(1):null,rc=f?f.close():-1;check(!e&&rc===0&&match(v||'',/^[1-9][0-9]*\\n$/),'one rpcd PID');let pid=int(trim(v)),p='/proc/'+pid,s=text(p+'/stat',8192),c=rindex(s,') '),uids=match(text(p+'/status',8192),/\\nUid:[ \\t]+0[ \\t]+0[ \\t]+0[ \\t]+0\\n/),exe=fs.readlink(p+'/exe');check(c>=0&&uids&&exe=='/sbin/rpcd','rpcd process');let ticks=split(substr(s,c+2),' ')[19],binary=hash(p+'/exe'),argv=hash(p+'/cmdline'),last=text(p+'/stat',8192),cut=rindex(last,') ');check(cut>=0&&split(substr(last,cut+2),' ')[19]==ticks&&fs.readlink(p+'/exe')==exe&&hash(p+'/cmdline')==argv&&hash(p+'/exe')==binary&&match(text(p+'/status',8192),/\\nUid:[ \\t]+0[ \\t]+0[ \\t]+0[ \\t]+0\\n/),'rpcd closing epoch');printf('%J\\n',{pid:pid,startTicks:ticks,exe:exe,exeSha256:binary,argvSha256:argv,uids:[0,0,0,0]});"
        value=decode(self.command(label+'-rpcd',['/usr/bin/ucode','--','-'],fence_program(self.five_expected(),code),cap=4096))
        previous=self.row.get('beforeRPCD')
        if previous:require(all(value[k]==previous[k] for k in ('exe','exeSha256','argvSha256','uids')),'rpcd fixed executable/argv/UID')
        self.row[label+'RPCD']=value;self.vm.save();return value

    def observe(self,label,*,legacy=False):
        """Bounded real HTTP/status/ACL observations; no manual service restart."""
        binding=ui_http_binding(self.profile,self.qemu,self.args.ui_http_port)
        require(binding==self.http_binding,'HTTP endpoint remains bound before credential-input guards')
        self.guard()
        require(ui_http_binding(self.profile,self.qemu,self.args.ui_http_port)==binding,
            'HTTP endpoint remains bound to pinned QEMU before credentials')
        self.rpcd(label)
        require(not self.cleanup_mode,'measured HTTP observation belongs to active budget')
        password,pin=read_file(local_path(self.args.ui_password_file),4096)
        if not hasattr(self,'password_pin'):self.password_pin=pin;self.inputs.append(pin)
        require(pin==self.password_pin and password.strip(),'private HTTP credential input changed/empty')
        end=min(self.deadline,time.monotonic()+120)
        owner=self
        class PinnedRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self,req,fp,code,msg,headers,newurl):
                # Owned logout is one dispatch; retain its redirect acknowledgement.
                if owner.cleanup_mode or urllib.parse.urlsplit(req.full_url).path=='/cgi-bin/luci/admin/logout':return None
                target=urllib.parse.urlsplit(newurl)
                require(target.scheme=='http' and target.netloc=='127.0.0.1:18081','HTTP redirect outside pinned QEMU origin')
                owner.guard();left=end-time.monotonic();require(left>0,'shared HTTP redirect deadline')
                req.timeout=min(15,left)
                return super().redirect_request(req,fp,code,msg,headers,newurl)
        jar=http.cookiejar.CookieJar();opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),PinnedRedirect(),urllib.request.HTTPCookieProcessor(jar))
        base=self.http_binding['origin'];checks=[];sid=None;logout_attempted=False;observation_error=None
        evidence=dict(complete=False,manualBMRestart=False,checks=checks,httpBinding=dict(self.http_binding),
            client='LuCI2.6.0' if legacy else 'current UI',runtime='3.0.0')
        self.row[label+'HTTP']=evidence;self.vm.save()
        def check(name,ok):
            checks.append(dict(name=name,passed=bool(ok)));self.vm.save();require(ok,'HTTP '+name)
        def request(path,data=None,*,cleanup_logout=False):
            require(not cleanup_logout or (self.cleanup_mode is True and path=='/cgi-bin/luci/admin/logout' and data is None),
                'cleanup HTTP is sole owned logout only')
            request_end=min(self.cleanup_deadline,time.monotonic()+15) if cleanup_logout else end
            if cleanup_logout:evidence['sessionCleanup']['absoluteDeadline']=request_end
            timing=evidence.setdefault('timing',dict(schema=1))
            with scalar_timing(timing,'opening'):
                self.guard();left=request_end-time.monotonic();require(left>0,'existing cleanup logout deadline' if cleanup_logout else 'shared HTTP transaction deadline')
            with scalar_timing(timing,'body'):
                headers={'Content-Type':'application/json' if path=='/ubus/' else 'application/x-www-form-urlencoded'} if data else {}
                req=urllib.request.Request(base+path,data=data,headers=headers)
                if path=='/cgi-bin/luci/admin/logout':evidence['sessionCleanup']['dispatches']+=1;self.vm.save()
                try:response=opener.open(req,timeout=min(15,left))
                except urllib.error.HTTPError as error:response=error
                with response:
                    status=response.status;headers=dict(response.headers)
                    if path=='/cgi-bin/luci/admin/logout':
                        values=response.headers.get_all('Set-Cookie',[]) if callable(getattr(response.headers,'get_all',None)) else [headers.get('Set-Cookie','')]
                        evidence['sessionCleanup'].update(status=status,
                            emptyCookieAcknowledged=any(re.search(r'(?:^|,\s*)sysauth_http=;',value) is not None for value in values),
                            cookieNonempty=any(c.name=='sysauth_http' and bool(c.value) for c in jar));self.vm.save()
                    stream=response.fp if isinstance(response,urllib.error.HTTPError) else response
                    sock=getattr(getattr(getattr(stream,'fp',None),'raw',None),'_sock',None)
                    require(sock is not None and callable(getattr(stream,'read1',None)),'bounded HTTP socket/read interface')
                    chunks=[];size=0
                    while True:
                        if cleanup_logout:self.guard()
                        left=request_end-time.monotonic();require(left>0,'existing cleanup logout body deadline' if cleanup_logout else 'shared HTTP body deadline')
                        with scalar_timing(timing,'bodyRead'):
                            sock.settimeout(min(15,left))
                            chunk=stream.read1(min(65536,(2 << 20)+1-size))
                        if not chunk:
                            require(getattr(stream,'length',None) in (None,0),'HTTP truncated fixed-length reply');break
                        chunks.append(chunk);size+=len(chunk);require(size<=2 << 20,'HTTP aggregate body cap')
                        if stream.fp is None:
                            require(getattr(stream,'length',None) in (None,0),'HTTP truncated fixed-length reply');break
                    body=b''.join(chunks)
                require(len(body)<=2 << 20 and time.monotonic()<request_end,'bounded complete HTTP reply/deadline')
            with scalar_timing(timing,'closing'):
                self.guard()
                require(time.monotonic()<request_end,'bounded HTTP closing fence deadline')
            return status,body,headers
        def rpc(session,obj,method,body):
            status,raw,unused=request('/ubus/',json.dumps(dict(jsonrpc='2.0',id=1,method='call',params=[session,obj,method,body])).encode())
            check(obj+'.'+method+' HTTP200',status==200);return decode(raw)
        def logout(*,cleanup=False):
            nonlocal logout_attempted
            require(not logout_attempted,'single owned HTTP logout attempt');logout_attempted=True
            receipt=dict(attempted=True,cleanupAllowance=cleanup,dispatches=0,complete=False,
                maxSeconds=15 if cleanup else None,ownerDeadlinesUnchanged=True,automaticRedirects=False,
                status=None,emptyCookieAcknowledged=None,cookieNonempty=any(c.name=='sysauth_http' and bool(c.value) for c in jar))
            evidence['sessionCleanup']=receipt;evidence['sessionCleanupComplete']=False;self.vm.save()
            previous_mode=self.cleanup_mode;logout_error=None
            if cleanup:self.cleanup_mode=True
            try:
                status,unused,headers=request('/cgi-bin/luci/admin/logout',cleanup_logout=cleanup)
                receipt['cookieNonempty']=any(c.name=='sysauth_http' and bool(c.value) for c in jar)
                location=headers.get('Location',headers.get('location'))
                if location:
                    target=urllib.parse.urlsplit(urllib.parse.urljoin(base+'/cgi-bin/luci/admin/logout',location))
                    require(target.scheme=='http' and target.netloc=='127.0.0.1:18081','HTTP logout redirect outside pinned QEMU origin')
                require(status in ((200,302,303) if cleanup else (302,)) and receipt['emptyCookieAcknowledged'] is True
                    and not receipt['cookieNonempty'],'owned logout clears cookie')
                receipt['complete']=True;evidence['sessionCleanupComplete']=True
            except (Exception,KeyboardInterrupt) as error:
                logout_error=error;receipt['error']=type(error).__name__;evidence['sessionCleanupError']=type(error).__name__;raise
            finally:
                try:
                    if cleanup:
                        self.guard();require(time.monotonic()<receipt['absoluteDeadline'],'existing cleanup logout closing deadline')
                except (Exception,KeyboardInterrupt) as error:
                    receipt['closingGuardError']=type(error).__name__;receipt['complete']=False;evidence['sessionCleanupComplete']=False
                    evidence['sessionCleanupError']=type(error).__name__
                    if logout_error is None:raise
                finally:self.cleanup_mode=previous_mode;self.vm.save()
        try:
            status,page,unused=request('/cgi-bin/luci/admin/services/bm')
            check('Services requires LuCI login',status in (200,403) and b'name="luci_password"' in page)
            denied=rpc('0'*32,'bm.agent','info',{})
            check('anonymous RPC denied',denied.get('error',{}).get('code')==-32002)
            data=urllib.parse.urlencode({'luci_username':'root','luci_password':password.decode().strip()}).encode();password=None
            status,page,unused=request('/cgi-bin/luci/admin/services/bm',data);data=None
            sid=next((c.value for c in jar if c.name=='sysauth_http'),None)
            check('Services authenticated',status==200 and bool(sid) and b'name="luci_password"' not in page)
            board=rpc(sid,'system','board',{}).get('result',[])
            check('HTTP board labels match pinned upgrade profile',len(board)==2 and board[0]==0 and board[1].get('hostname')=='bm-upgrade-acceptance'
                and board[1].get('release',{}).get('version')=='25.12.5' and board[1].get('release',{}).get('target')=='x86/64')
            result=rpc(sid,'bm.agent','info',{}).get('result',[])
            check('HTTP current core release/contract',len(result)==2 and result[0]==0 and result[1].get('release')=='3.0.0'
                and result[1].get('contractRev')==self.args.after_revision and result[1].get('backend')=='ucode')
            if legacy:
                # Genuine LuCI2.6 uses/grants the three daemon APIs, not bm.status.
                for obj,name,version in (('bm.wanbind','bm-wanbind',4),('bm.pppoe','bm-pppoe-pool',6)):
                    result=rpc(sid,obj,'info',{}).get('result',[])
                    check('legacy '+obj+' info/API/session ACL',len(result)==2 and result[0]==0 and type(result[1]) is dict
                        and result[1].get('name')==name and result[1].get('release')=='3.0.0'
                        and type(result[1].get('apiVersion')) is int and result[1]['apiVersion']==version
                        and 'error' not in result[1] and result[1].get('ok') is not False)
            else:
                result=rpc(sid,'bm.status','info',{}).get('result',[])
                check('rpcd status published and session ACL permits it',len(result)==2 and result[0]==0 and result[1].get('apiVersion')==1
                    and result[1].get('featuresRead') is True and set(result[1].get('methods',[]))=={'info','config'})
                result=rpc(sid,'bm.status','config',{'package':'bm_agent','type':'agent'}).get('result',[])
                check('status config is a real readable reply',len(result)==2 and result[0]==0 and result[1].get('read') is True
                    and result[1].get('package')=='bm_agent' and result[1].get('type')=='agent' and type(result[1].get('sections')) is list)
            build=self.hybrid if legacy else self.new
            evidence['served']=[]
            for name,row in sorted(build['payload'].items()):
                if not name.startswith('www/'):continue
                status,body,headers=request('/'+name[4:])
                check('served '+name,status==200 and len(body)==row['size'] and sha(body)==row['sha256'])
                if name=='www/bm/index.html':
                    csp=html.unescape(body.decode())
                    check('same-origin embedded SPA',headers.get('X-Frame-Options','').upper()!='DENY' and 'default-src' in csp and "'self'" in csp)
                evidence['served'].append(dict(path=name,sha256=sha(body),bytes=len(body)))
            if self.legacy and not legacy:
                for name in sorted(set(self.legacy['payload'])-set(self.new['payload'])):
                    if name.startswith('www/'):
                        status,unused,headers=request('/'+name[4:]);check('obsolete legacy asset removed '+name,status==404)
            check('Services loads expected view',bool(re.search(rb'"path"\s*:\s*"bm/'+(b'overview' if legacy else b'open')+rb'"',page.replace(b'\\/',b'/'))))
            logout();check('logout clears cookie',not any(c.name=='sysauth_http' and bool(c.value) for c in jar))
            expired=rpc(sid,'bm.agent','info',{});check('expired session denied',expired.get('error',{}).get('code')==-32002)
            status,page,unused=request('/cgi-bin/luci/admin/services/bm')
            check('expired Services returns to login',status in (200,403) and b'name="luci_password"' in page)
            sid=None;evidence['complete']=True
        except (Exception,KeyboardInterrupt) as error:
            observation_error=error;evidence['observationError']=type(error).__name__;raise
        finally:
            password=None
            issued_session=bool(sid) or any(c.name=='sysauth_http' and bool(c.value) for c in jar)
            if issued_session and not logout_attempted:
                try:logout(cleanup=True)
                except (Exception,KeyboardInterrupt):
                    if observation_error is None:raise
            self.vm.save()
        self.rpcd(label+'-closing');self.guard()

    def prove_phase(self,label,build,revision):
        self.ready(label,revision,build=self.old)
        census,raw=self.snapshot(label,packages_changed=True);self.correspondence(label,build,census)
        self.last=raw;self.accepted_build=build
        self.row[label+'Phase']=dict(census=census,state=raw,complete=True,allFiveCoreEpochsUnchanged=True)
        self.watchdog_check(label+'-watchdog');self.vm.save()

    def apply_candidate(self,label):
        require(label in ('first','final') and self.stage_ready and self.armed,'owned UI candidate phase')
        self.provenance('before-ui-'+label);self.watchdog_check('before-ui-'+label)
        self.dynamic_intents['new-'+label+'.log']['attempted']=True;self.applied=True;self.row['applied']=True;self.vm.save()
        require(self.command('new-'+label+'-install',['/bin/sh',self.vm.remote+'/apply.sh',label],cap=4096,seconds=120)==b'new-install-complete\n','UI installer complete')
        require(self.command('new-'+label+'-finalize',['/bin/sh',self.vm.remote+'/finalize.sh',label],cap=4096,seconds=120)==b'new-phase-complete\n','UI core waiter complete')
        self.prove_phase('candidate-'+label,self.new,self.args.after_revision)
        self.directories('candidate-'+label+'-repaired-directories',493)
        self.observe('candidate-'+label)
        self.retain_logs('candidate-'+label,['new-'+label+'.log'],qualify=True)

    def rollback_serial(self,mode):
        require(mode=='undo' and self.armed,'UI restores original-current only')
        self.provenance('before-original-ui-undo');self.watchdog_check('before-original-ui-undo')
        self.dynamic_intents['old-undo.log']['attempted']=True;self.vm.save();self.serial('old-undo','undo')
        self.prove_phase('original-ui-undo',self.old,self.args.before_revision)
        self.directories('original-ui-undo-directories',493)
        self.retain_logs('original-ui-undo',['old-undo.log'],qualify=True)
        self.row.update(foreignPackagesPreserved=True,nativeAbsenceRestored=False)

    def normal_undo_epoch(self):
        require(self.stage_ready and self.applied and self.watchdog is not None,'known UI phase for normal undo')
        for row in self.row['commands']:
            if row.get('label','').endswith(('-install','-finalize')):
                require(row.get('state')=='finished' and type(row.get('exit')) is int and
                    row.get('remoteDescendantsUnknown') is False and row.get('cleanup',{}).get('stopped') is True and
                    type(row.get('remoteSystemReturns')) is list and row['remoteSystemReturns'] and
                    all(rc>=0 for rc in row['remoteSystemReturns']),'incomplete UI child closure retained')
        census,raw=self.snapshot('ui-normal-undo-current',packages_changed=True)
        # This strict guard recognizes only exact current/legacy UI identities
        # or their explicitly removed footprint, while pinning all core rows.
        require(self.command('ui-normal-undo-owned-layout',['/usr/bin/ucode',self.vm.remote+'/guard.uc'],cap=4096),'recognized UI layout')
        self.last=raw;self.last_census=census
        self.retain_logs('failed-ui-phase-retained',[n for n in self.dynamic_intents if n.endswith('.log')])
        for pin in self.row['failed-ui-phase-retainedRawPins']:
            require(not any(int(v)<0 for v in re.findall(rb'^bm-decision-command rc=(-?[0-9]+)$',read_file(pin['path'],LIMITS['stdoutBytes'])[0],re.M)),
                'unknown timed UI descendants retained')
        self.guard()

    def transition(self):
        self.stage();self.arm();self.applied=True;self.row['applied']=True;self.vm.save()
        self.directories('ui-mode-repair-preparation',493,prepare=True)
        self.apply_candidate('first')
        if self.legacy:
            self.provenance('before-legacy-ui');self.watchdog_check('before-legacy-ui')
            self.dynamic_intents['legacy.log']['attempted']=True;self.vm.save()
            require(self.command('legacy-ui-install',['/bin/sh',self.vm.remote+'/legacy.sh','legacy'],cap=4096,seconds=120)==b'legacy-install-complete\n','legacy UI installer complete')
            self.prove_phase('legacy-ui',self.hybrid,self.args.after_revision)
            self.observe('legacy-ui',legacy=True);self.retain_logs('legacy-ui',['legacy.log'],qualify=True)
            self.apply_candidate('final')
        self.normal_undo_attempted=True;self.row['normalUndoAttempted']=True;self.vm.save()
        self.rollback_serial('undo');self.disarm();self.close_kit()
        census,raw=self.snapshot('original-current-closing',packages_changed=True)
        self.correspondence('original-current-closing',self.old,census);self.guard()
        self.row.update(complete=True,restored=True,normalUndoComplete=True,cleanupComplete=True,
            retainedCandidate=False,sourceInputsUnchanged=True,foreignPackagesPreserved=True,
            allFiveCoreEpochsUnchanged=True,uiHookObservationsComplete=True,originalCurrentDBRecordsRestored=True,
            packageRollbackProved=False)


# Genuine2.4.1 is a separate pinned API, not the revision12 3.0 build.
GENUINE241_MANIFEST='7feff9ae11a324359b4c4008ab3dddfe904ed3ded35736da3e14178a6182f450'
GENUINE241_TAG_MANIFEST='ec0b5252761dba7a644acfacfda13457c03fff7e07fd9870a4de4f83ed147316'
GENUINE241_NAMES={'bm-agent','bm-pppoe-pool','bm-wanbind','luci-app-bm',TRANSLATION}
GENUINE241_RUNTIME=GENUINE241_NAMES-{TRANSLATION}
GENUINE241_SOURCES={
 'bm-agent':('usr/share/ucode/bm/version.uc','usr/share/ucode/bm/agent.uc','usr/share/ucode/bm/meta.uc','usr/share/ucode/bm/migrate.uc','etc/init.d/bm-agent'),
 'bm-pppoe-pool':('usr/share/ucode/bm/pppoe/service.uc','usr/share/bm/pppoed.uc','etc/init.d/bm-pppoe'),
 'bm-wanbind':('usr/share/ucode/bm/wanbind/service.uc','usr/share/bm/wanbindd.uc','etc/init.d/bm-wanbind','etc/hotplug.d/iface/20-bm-wanbind')}


def genuine241_context(build):
    require(type(build) is dict and build.get('kind')=='genuine-runtime241' and
        build.get('report',{}).get('sha256')==GENUINE241_MANIFEST and
        set(build.get('packages',{}))==GENUINE241_NAMES and build.get('nativePresent') is False,
        'exact genuine2.4.1 five-package context')
    provenance=build.get('sourceProvenance',{})
    require(provenance.get('manifest',{}).get('sha256')==GENUINE241_TAG_MANIFEST and
        provenance.get('files')==80,'genuine2.4.1 frozen tag context')
    pins=[]
    for name,paths in GENUINE241_SOURCES.items():
        for path in paths:
            row=build['packages'][name]['payload'].get(path)
            require(type(row) is dict and set(('sha256','size','mode','uid','gid'))<=set(row)
                and row['uid']==row['gid']==0 and type(row['size']) is int and 0<row['size']<=LIMITS['fileBytes']
                and row['mode']==(493 if path.startswith('etc/init.d/') else 420),
                'genuine2.4.1 readiness source/payload')
            pins.append(dict(path='/'+path,sha256=hash_value(row['sha256']),bytes=row['size'],mode=row['mode']))
    require(build.get('readinessContext',{}).get('sourcePins')==pins,'genuine2.4.1 exact source pins')
    return dict(kind='genuine-runtime241',release='2.4.1',apiVersion=3,schema=3,
        contractRevision=None,backendAPI=None,native=None,rulesSafe=None,autoQualified=None,sourcePins=pins)


def genuine241_ready_value(raw,*,build,allow_pending=False):
    genuine241_context(build)
    value=decode(raw);require(type(value) is dict and set(value)=={'agent','pppoe','binding'},'genuine2.4.1 RPC schema')
    require(type(allow_pending) is bool and all(v is None or type(v) is dict for v in value.values()),'genuine2.4.1 RPC types')
    agent,ppp,binding=value['agent'],value['pppoe'],value['binding']
    if agent is not None:require(agent.get('name')=='bm-agent' and agent.get('release')=='2.4.1' and
        type(agent.get('apiVersion')) is int and agent['apiVersion']==3 and
        type(agent.get('schema')) is int and agent['schema']==3 and
        type(agent.get('dataSchema')) is int and agent['dataSchema']==3 and
        agent.get('guard')=={'armed':False} and type(agent['guard']['armed']) is bool and
        not set(agent)&{'backend','native','contractRev'},'genuine2.4.1 real version/schema/guard')
    if ppp is not None:require(type(ppp.get('sessions')) is int and ppp['sessions']==0 and
        type(ppp.get('queueDepth')) is int and ppp['queueDepth']==0,'genuine2.4.1 zero PPP inventory')
    if binding is not None:require(binding.get('name')=='bm-wanbind' and binding.get('release')=='2.4.1' and
        type(binding.get('apiVersion')) is int and binding['apiVersion']==2 and
        binding.get('instances')==[] and type(binding.get('instances')) is list and
        binding.get('configured')==[] and type(binding.get('configured')) is list and
        type(binding.get('core')) is dict and type(binding['core'].get('bindings')) is int and binding['core']['bindings']==0,
        'genuine2.4.1 actual zero inventories')
    if any(v is None for v in value.values()):
        if allow_pending:raise ReadinessPending('genuine2.4.1 unregistered RPC pending')
        raise ValueError('idle package genuine2.4.1 unregistered RPC')
    return value


LEGACY241_READY_CHECK=r"""function legacy241(value){
 check(type(value)=='object'&&same(sort(keys(value)),['agent','binding','pppoe']),'genuine2.4.1 RPC schema');
 let a=value.agent,p=value.pppoe,b=value.binding;
 for(let v in [a,p,b])check(v===null||type(v)=='object','genuine2.4.1 RPC type');
 if(a!==null)check(a.name==='bm-agent'&&a.release==='2.4.1'&&type(a.apiVersion)=='int'&&a.apiVersion===3&&type(a.schema)=='int'&&a.schema===3&&type(a.dataSchema)=='int'&&a.dataSchema===3&&same(a.guard,{armed:false})&&type(a.guard.armed)=='bool'&&!('backend' in a)&&!('native' in a)&&!('contractRev' in a),'genuine2.4.1 actual version/schema/guard');
 if(p!==null)check(type(p.sessions)=='int'&&p.sessions===0&&type(p.queueDepth)=='int'&&p.queueDepth===0,'genuine2.4.1 zero PPP inventory');
 if(b!==null)check(b.name==='bm-wanbind'&&b.release==='2.4.1'&&type(b.apiVersion)=='int'&&b.apiVersion===2&&type(b.instances)=='array'&&same(b.instances,[])&&type(b.configured)=='array'&&same(b.configured,[])&&type(b.core)=='object'&&type(b.core.bindings)=='int'&&b.core.bindings===0,'genuine2.4.1 zero binding inventory');
 return a!==null&&p!==null&&b!==null;
}
"""


GENUINE241_HOOK='etc/hotplug.d/iface/20-bm-wanbind'


def genuine241_hook_context(current,legacy):
    genuine241_context(legacy)
    require(set(current['packages'])==NAMES and GENUINE241_HOOK not in current['payload'] and
        GENUINE241_HOOK not in current['packages']['bm-wanbind']['payload'],'current hook absence context')
    hook=legacy['packages']['bm-wanbind']['payload'][GENUINE241_HOOK]
    require(hook['mode']==420 and hook['uid']==hook['gid']==0 and 0<hook['size']<=65536,
        'genuine2.4.1 owned hook payload')
    choices={}
    for phase,build in (('current',current),('legacy',legacy)):
        package=build['packages']['bm-wanbind'];info=package['info'];cid=content_id(info['hashes'])
        choices[phase]=dict(version=info['version'],arch=info['arch'],
            ids=[cid,'X1'+cid,'Q1'+base64.b64encode(bytes.fromhex(cid)).decode()],files=sorted(package['payload']))
    require(choices['current']['version']=='3.0.0-r1' and choices['legacy']['version']=='2.4.1-r1' and
        GENUINE241_HOOK in choices['legacy']['files'],'exact current/legacy hook ownership choices')
    return dict(path='/'+GENUINE241_HOOK,payload=hook,choices=choices)


# This is a package-owned payload projection only for Genuine241. The ordinary
# infrastructure reader/parser and all baseline comparisons remain unchanged.
GENUINE241_HOOK_CHECK=r'''function genuine241HookPath(p){check(type(p)=='string'&&match(p,/^[A-Za-z0-9_+.@~\/-]+$/)&&substr(p,0,1)!='/'&&index(p,'//')<0&&index('/'+p+'/', '/../')<0,'owned hook DB path');return p;}
function genuine241HookParents(path){let parts=split(path,'/'),p='',rows=[];for(let i=1;i<length(parts)-1;i++){p+='/'+parts[i];let s=metadata(fs.lstat(p));check(s&&s.type=='directory','owned hook physical parent');push(rows,{path:p,identity:s});}return rows;}
function genuine241HookFence(proof){
 for(let row in proof.parents)check(same(metadata(fs.lstat(row.path)),row.identity),'owned hook parent closing');
 check(same(sort(fs.lsdir('/etc/hotplug.d/iface')||[]),proof.consumers),'owned hook consumer closing');
 if(proof.hook){let one=pin(genuineHook.path,65536,true);check(same(one,proof.hook),'owned hook full closing');}
 else check(fs.lstat(genuineHook.path)===null,'current owned hook absent closing');
 let db=pin('/lib/apk/db/installed',8388608,false);check(same(db.identity,proof.installedDB.identity)&&db.sha256==proof.installedDB.sha256,'owned hook DB closing');
}
function genuine241HookProof(){
 let parents=genuine241HookParents(genuineHook.path);for(let row in genuine241HookParents('/lib/apk/db/installed'))push(parents,row);
 let db=pin('/lib/apk/db/installed',8388608,true),body=db.body;
 check(db.identity.gid===0&&length(body)>0&&index(body,'\u0000')<0&&substr(body,length(body)-1)=='\n','owned hook DB body');
 let rows={},owners=[],blocks=split(body,'\n\n');
 for(let block in blocks){if(!length(trim(block)))continue;let one={},files=[],parent=null;
  for(let line in split(block,'\n')){if(!length(line))continue;check(length(line)>=2&&length(line)<=8192&&substr(line,1,1)==':','owned hook DB line');let k=substr(line,0,1),v=substr(line,2);
   if(k in ['P','V','A','C']){check(!(k in one),'owned hook duplicate DB identity');one[k]=v;}
   else if(k=='F'){parent=v;if(length(parent))genuine241HookPath(parent);}
   else if(k=='R'){check(parent!==null&&type(v)=='string'&&v!='.'&&v!='..'&&(v=='['||v=='[['||match(v,/^[A-Za-z0-9_+.@~-]+$/)),'owned hook DB file');let p=length(parent)?parent+'/'+v:v;check(!(p in files),'owned hook duplicate DB file');push(files,p);}}
  check(same(sort(keys(one)),['A','C','P','V'])&&match(one.P,/^[A-Za-z0-9_+.-]+$/)&&!(one.P in rows),'owned hook DB package identity');one.files=sort(files);rows[one.P]=one;check(length(keys(rows))<=2048,'owned hook DB package count');
  if(substr(genuineHook.path,1) in files)push(owners,one.P);
 }
 let selected=rows['bm-wanbind'],phase=null;check(selected,'owned hook package missing');
 for(let name,choice in genuineHook.choices)if(selected.V===choice.version&&selected.A===choice.arch&&(selected.C in choice.ids)){check(phase===null,'owned hook ambiguous package');phase=name;check(same(selected.files,choice.files),'owned hook package payload ownership');}
 check(phase!==null,'owned hook unreviewed package');
 let consumers=sort(fs.lsdir('/etc/hotplug.d/iface')||[]),hook=null;
 if(phase=='legacy'){
  check(same(owners,['bm-wanbind'])&&same(consumers,['00-netstate','20-bm-wanbind','20-firewall']),'owned hook exact legacy consumer/owner');
  hook=pin(genuineHook.path,65536,true);let s=hook.identity,w=genuineHook.payload;
  check(hook.sha256===w.sha256&&s.gid===0&&s.mode===w.mode&&s.size===w.size,'owned hook authenticated APK body/metadata');
 }else check(same(owners,[])&&same(consumers,['00-netstate','20-firewall'])&&fs.lstat(genuineHook.path)===null,'owned hook current absence');
 let result={kind:'genuine241OwnedHotplug',phase:phase,package:{name:'bm-wanbind',version:selected.V,arch:selected.A,contentId:selected.C},
  installedDB:{identity:db.identity,sha256:db.sha256},parents:parents,consumers:consumers,hook:hook};genuine241HookFence(result);return result;
}
'''


def genuine241_hook_value(raw,current,legacy):
    context=genuine241_hook_context(current,legacy);value=decode(raw)
    require(type(value) is dict and set(value)=={'kind','phase','package','installedDB','parents','consumers','hook'} and
        value['kind']=='genuine241OwnedHotplug' and value['phase'] in context['choices'],'owned hook proof schema')
    choice=context['choices'][value['phase']];package=value['package']
    require(type(package) is dict and set(package)=={'name','version','arch','contentId'} and
        package['name']=='bm-wanbind' and package['version']==choice['version'] and package['arch']==choice['arch'] and
        package['contentId'] in choice['ids'],'owned hook proof package')
    require(type(value['installedDB']) is dict and set(value['installedDB'])=={'identity','sha256'},'owned hook DB proof')
    hash_value(value['installedDB']['sha256']);s=value['installedDB']['identity']
    require(type(s) is dict and s.get('type')=='file' and s.get('uid')==s.get('gid')==0 and
        s.get('nlink')==1 and type(s.get('size')) is int and 0<s['size']<=8<<20,'owned hook DB identity')
    require(type(value['parents']) is list and len(value['parents'])==6 and
        [r.get('path') for r in value['parents']]==['/etc','/etc/hotplug.d','/etc/hotplug.d/iface','/lib','/lib/apk','/lib/apk/db'] and
        all(type(r.get('identity')) is dict and r['identity'].get('type')=='directory' for r in value['parents']),
        'owned hook physical ancestry proof')
    if value['phase']=='legacy':
        row=value['hook'];wanted=context['payload']
        require(value['consumers']==['00-netstate','20-bm-wanbind','20-firewall'] and type(row) is dict and
            set(row)=={'path','identity','sha256','body'} and row['path']==context['path'] and
            type(row['body']) is str and sha(row['body'].encode())==row['sha256']==wanted['sha256'] and
            len(row['body'].encode())==wanted['size'],'owned hook retained body')
        s=row['identity'];require(type(s) is dict and s.get('type')=='file' and s.get('nlink')==1 and
            all(s.get(k)==wanted[k] for k in ('size','uid','gid','mode')),'owned hook retained metadata')
    else:require(value['hook'] is None and value['consumers']==['00-netstate','20-firewall'],'current retained hook absence')
    return value


def genuine241_state_program(current,legacy):
    revision=current['readinessContext']['contractRevision']
    require(type(revision) is int and revision in (16,17),'genuine2.4.1 supported current restore revision')
    readiness_context(current,revision)
    # The ActorState backend is an interpreter projection from all three
    # pinned /proc exe identities. It is never inserted into a legacy RPC.
    source=(RIG/'notify-ordinary-state.uc').read_text()
    first="let agent=call('bm.agent','info',{}),guard=call('bm.agent','guard_status',{}),pool=call('bm.pppoe','stats',{}),binding=call('bm.wanbind','info',{});"
    require(source.count(first)==1,'genuine2.4.1 reviewed state RPC seam')
    source=source.replace(first,LEGACY241_READY_CHECK+'\n'+first+"\nlet legacy=agent.release==='2.4.1';if(legacy)check(legacy241({agent:agent,pppoe:pool,binding:binding}),'legacy runtime ready');else check(agent.release==='3.0.0'&&agent.apiVersion===4&&agent.contractRev==="+str(revision)+"&&agent.backend==='ucode'&&type(agent.native)=='object'&&agent.native.rulesSafe===true&&agent.native.autoQualified===false,'current runtime contract/safety');\nfor(let name in ['bm-agent','bm-pppoe','bm-wanbind'])check(processes[name].exe==='/usr/bin/ucode','actual ucode interpreter');")
    idle_guard="check(agent.backend=='ucode'&&guard.armed===false&&pool.sessions===0"
    require(source.count(idle_guard)==1 and source.count('backend:agent.backend')==1,'genuine2.4.1 state projection shape')
    source=source.replace(idle_guard,"check((legacy||agent.backend=='ucode')&&guard.armed===false&&pool.sessions===0").replace('backend:agent.backend',"backend:'ucode'")
    target="check((host in ['bm-upgrade-acceptance','bm-scale-s500'])&&host==ARGV[0]"
    require(source.count(target)==1,'genuine2.4.1 exact idle target seam')
    source=source.replace(target,"check(host=='bm-upgrade-acceptance'&&host==ARGV[0]")
    context=genuine241_hook_context(current,legacy)
    needle="let host=trim(text('/proc/sys/kernel/hostname',128)),boot=trim(text('/proc/sys/kernel/random/boot_id',128));"
    require(source.count(needle)==1,'owned hook state helper seam')
    source=source.replace(needle,'let genuineHook=json('+json.dumps(json.dumps(context,separators=(',',':')))+');\n'+GENUINE241_HOOK_CHECK+needle)
    needle="let bus=connect(null,5);check(bus,'bus');"
    require(source.count(needle)==1,'owned hook proof mode seam')
    source=source.replace(needle,"let genuineProof=genuine241HookProof();if(ARGV[2]=='genuine241-hook-proof'){genuine241HookFence(genuineProof);check(boot==trim(text('/proc/sys/kernel/random/boot_id',128))&&host==trim(text('/proc/sys/kernel/hostname',128)),'owned hook target closing');printf('%J\\n',genuineProof);exit(0);}\n"+needle)
    needle="check(same(consumers,['00-netstate','20-firewall']),'unreviewed hotplug consumer');"
    require(source.count(needle)==1,'owned hook infrastructure projection seam')
    source=source.replace(needle,"check(same(consumers,genuineProof.consumers),'owned hook consumer drift');")
    needle="bus.disconnect();let value="
    require(source.count(needle)==1,'owned hook state closing seam')
    source=source.replace(needle,"genuine241HookFence(genuineProof);"+needle)
    return source.encode()


def genuine241_readiness_program(expected,current,legacy):
    code=restart_readiness_program(expected,current,current).decode()
    prefix,body=code.split('\n',1);context=json.loads(json.loads(prefix.removeprefix('let expected=json(').removesuffix(');')))
    context['phases']['legacy']=genuine241_context(legacy)
    body=body.replace('function readiness(value,context){','function readiness(value,context){if(context.kind===\'genuine-runtime241\')return legacy241(value);',1)
    body=body.replace('function readiness(value,context){',LEGACY241_READY_CHECK+'function readiness(value,context){',1)
    body=body.replace("(phase=='old'||phase=='new')","(phase=='old'||phase=='new'||phase=='legacy')",1)
    needle="context.contractRevision in [12,14,16,17]"
    require(body.count(needle)==1,'genuine2.4.1 reviewed waiter revision seam')
    body=body.replace(needle,"(context.kind==='genuine-runtime241'||context.contractRevision in [12,14,16,17])",1)
    needle="for(let one in [{path:'/usr/share/bm/contract/bm.agent.json',pin:context.contract},{path:'/usr/share/ucode/bm/api/fast.uc',pin:context.nativeSource}])file(one.path,{sha256:one.pin.sha256,size:one.pin.bytes,mode:420});"
    require(body.count(needle)==1,'genuine2.4.1 reviewed waiter source fence seam')
    body=body.replace(needle,"if(context.kind==='genuine-runtime241'){for(let one in context.sourcePins)file(one.path,{sha256:one.sha256,size:one.bytes,mode:one.mode});}else {"+needle+'}')
    needle="pppoe:call('bm.pppoe','sessions',{offset:0,limit:1})"
    require(body.count(needle)==1,'genuine2.4.1 reviewed waiter RPC seam')
    body=body.replace(needle,"pppoe:context.kind==='genuine-runtime241'?call('bm.pppoe','stats',{}):call('bm.pppoe','sessions',{offset:0,limit:1})")
    return source_program(context,body)


def inspect_genuine241(manifest_path,tag_manifest_path,tools,out):
    manifest_path=local_path(manifest_path);raw,pin=read_file(manifest_path,1 << 20)
    require(pin['sha256']==GENUINE241_MANIFEST,'exact signed genuine2.4.1 manifest')
    document=decode(raw);require(document.get('manifestSchema')==1 and document.get('release')=='2.4.1'
        and type(document.get('apiVersion')) is int and document['apiVersion']==3 and
        type(document.get('packages')) is list and len(document['packages'])==5,'genuine2.4.1 signed descriptor')
    inputs=[pin]
    for name,wanted in (('bm-packages.json.sig','a1da04ab8640b6ffc04b8e1e38518839fed7bb19da4468056322d3720cf07b5d'),
        ('router-installed-release.pub','91c68f8833d9efd05d32981ecb5dbf4055c5106f58647e92c84df33fb20e2553'),
        ('signature-verification.json','0becd0b61788a78bba1810198260c93794856ba1bd5f999f7433a7d560bc6b7f')):
        body,one=read_file(manifest_path.parent/name,16384);require(one['sha256']==wanted,'retained signature/key/verification pin');inputs.append(one)
        if name=='signature-verification.json':
            receipt=decode(body);require(receipt.get('verified') is True and receipt.get('manifestSha256')==GENUINE241_MANIFEST,'retained signature verification correspondence')
    tag_manifest_path=local_path(tag_manifest_path);body,tagpin=read_file(tag_manifest_path,1 << 20)
    require(tagpin['sha256']==GENUINE241_TAG_MANIFEST,'exact genuine2.4.1 tag source manifest')
    manifest=decode(body);require(type(manifest) is dict and len(manifest)==80,'exact tag source count')
    source=tag_manifest_path.parent/'source'
    for name,wanted in manifest.items():
        path_value(name);require(read_file(source/name,LIMITS['fileBytes'])[1]['sha256']==hash_value(wanted),'retained tag source drift '+name)
    inputs.append(tagpin);packages={};payload={};metadata=[];expanded=0;end=time.monotonic()+90
    for declared in document['packages']:
        name=declared['name'];require(name in GENUINE241_NAMES and name not in packages and declared['configSchema']==3,'exact genuine2.4.1 package membership')
        filename=name+'-2.4.1'+('.apk' if name==TRANSLATION else '-r1.apk')
        require(declared['file']==filename,'genuine2.4.1 exact filename')
        file=manifest_path.parent/filename;apk,apkpin=read_file(file,LIMITS['apkBytes'])
        require((apkpin['sha256'],len(apk))==(declared['sha256'],declared['size']),'genuine2.4.1 APK signed digest/size')
        record={};result=ds.bounded_command(['/usr/bin/env','-u','LD_PRELOAD','-u','LD_LIBRARY_PATH',tools[0]['path'],
            'adbdump','--format','json',str(file)],timeout=min(30,max(.01,end-time.monotonic())),
            stdout_cap=2 << 20,stderr_cap=16384,record=record,out_dir=out,label='genuine241-metadata-'+str(len(packages)))
        require(not result['stderr'],'genuine2.4.1 inspector stderr');meta=decode(result['stdout']);info=meta.get('info',{})
        require(info.get('name')==name and info.get('version')==('2.4.1' if name==TRANSLATION else '2.4.1-r1')
            and info.get('arch') in ('all','noarch'),'genuine2.4.1 actual package version/architecture');content_id(info.get('hashes'))
        files=candidate_payload.payload_paths(meta)
        for directory in meta.get('paths',[]):
            acl=directory.get('acl',{});require(acl.get('user')==acl.get('group')=='root' and type(acl.get('mode')) is int and 0<=acl['mode']<=511,'genuine2.4.1 pinned directory ACL')
            for item in directory.get('files',[]):
                acl=item.get('acl',{});require(acl.get('user')==acl.get('group')=='root' and type(item.get('size')) is int
                    and 0<=item['size']<=LIMITS['fileBytes'],'genuine2.4.1 file ownership/cap')
                path='/'.join(filter(None,(directory.get('name',''),item['name'])));path_value(path)
                files[path].update(size=item['size'],uid=0,gid=0);expanded+=item['size']
                require(expanded<=LIMITS['payloadBytes'],'genuine2.4.1 aggregate payload cap')
        require(not set(files)&set(payload) and len(files)+len(payload)<=LIMITS['files'],'genuine2.4.1 payload overlap/count')
        for path,row in files.items():
            path_value(path);require(type(row['mode']) is int and 0<=row['mode']<=511,'genuine2.4.1 mode')
            if path.endswith('.uc') or path.startswith('etc/init.d/') or path==GENUINE241_HOOK:
                src=source/'packages'/name/'files'/path;old,oldpin=read_file(src,LIMITS['fileBytes'])
                require((oldpin['sha256'],len(old))==(row['sha256'],row['size']),'genuine2.4.1 actual payload/tag source '+path)
        packages[name]=dict(file=str(file),sha256=apkpin['sha256'],info=info,payload=files,rawMetadata=meta)
        payload.update(files);inputs.append(apkpin);metadata.append(record)
        require(read_file(file,LIMITS['apkBytes'])[1]==apkpin,'genuine2.4.1 APK closing pin')
    require(set(packages)==GENUINE241_NAMES,'genuine2.4.1 complete five')
    pins=[dict(path='/'+path,sha256=packages[name]['payload'][path]['sha256'],bytes=packages[name]['payload'][path]['size'],mode=packages[name]['payload'][path]['mode'])
        for name,paths in GENUINE241_SOURCES.items() for path in paths]
    build=dict(kind='genuine-runtime241',report=pin,packages=packages,payload=payload,inputs=inputs,metadata=metadata,
        sourceManifestSha256=tagpin['sha256'],sourceProvenance=dict(manifest=tagpin,files=80,bodiesVerified=True),nativePresent=False,
        readinessContext=dict(sourcePins=pins),signatureProof=dict(kind='retained-exact-detached-signature-verification',freshVerification=False,verifiedManifestSha256=GENUINE241_MANIFEST))
    genuine241_context(build);verify_source_provenance(build)
    require(read_file(manifest_path,1 << 20)[1]==pin,'genuine2.4.1 manifest closing pin')
    return build


def genuine241_runtime_view(build):
    require(set(build['packages'])==GENUINE241_NAMES,'genuine2.4.1 five descriptor')
    packages={n:build['packages'][n] for n in sorted(GENUINE241_RUNTIME)}
    return dict(packages=packages,payload={p:v for row in packages.values() for p,v in row['payload'].items()},nativePresent=False)


def genuine241_restore_revision(args):
    require(type(args.before_revision) is type(args.after_revision) is int
        and args.before_revision==args.after_revision and args.after_revision in (16,17)
        and args.before_build_sha256==args.after_build_sha256,
        'genuine2.4.1 identical supported current-six revision16/17 restore target')
    return args.after_revision


def validate_genuine241_options(args):
    profile=validate_options(args)
    require(args.genuine241_manifest and args.genuine241_source_manifest and not args.ui_phase and not args.inventory_only,
        'explicit genuine2.4.1 phase, independent of UI/inventory')
    genuine241_restore_revision(args)
    require(not any((args.legacy_luci_apk,args.legacy_luci_sha256,args.ui_password_file)) and args.ui_http_port==18081,
        'genuine2.4.1 runtime route does not imply UI/browser execution')
    functional=getattr(args,'genuine241_functional',False)
    require(type(functional) is bool,'explicit functional opt-in')
    if functional:
        from upgrade_fixture import environment
        environment(profile)
        require(getattr(args,'genuine241_startup',None) and
            re.fullmatch('[a-f0-9]{64}',getattr(args,'genuine241_startup_sha256','') or ''),
            'pinned upgrade-only startup receipt required')
    else:
        require('dataPlane' not in profile and not getattr(args,'genuine241_startup',None) and
            not getattr(args,'genuine241_startup_sha256',None),'default genuine241 remains idle management-only')
    return profile


class Genuine241Session(IdleSession):
    def kit_namespace_mode(self):return None
    """Same owner; current -> exact2.4.1 -> current -> identical current -> undo."""
    def __init__(self,*args,legacy,**kwargs):
        self.functional=None
        super().__init__(*args,**kwargs);verify_ui_builds(self.old,self.new,genuine241_restore_revision(self.args))
        self.legacy=legacy;genuine241_context(legacy);self.inputs+=legacy['inputs']
        self.legacy_runtime=genuine241_runtime_view(legacy);self.original_current_records=None
        require(not set(legacy['packages']['luci-app-bm']['payload'])&set(self.old['packages']['bm-ui']['payload']),
            'genuine2.4.1 LuCI must not collide with current bm-ui before dependency removal')
        self.row.update(scope='genuine2.4.1 runtime upgrade and identical current reinstall',
            originalCurrentRestoreRequired=True,legacyRuntimeRelease='2.4.1',runtime26Available=False,
            measuredManualBMRestart=False,browserAcceptance=None,guardPolicyWrites=None,
            signedLocalUpdateJob=None,fullHistoricalAcceptance=False)
        if getattr(self.args,'genuine241_functional',False):
            from upgrade_fixture import environment
            body,pin=read_file(self.args.genuine241_startup,8<<20)
            require(pin['sha256']==self.args.genuine241_startup_sha256,'complete startup receipt body pin')
            startup=decode(body);value=environment(self.profile)
            require(startup.get('complete') is True and startup.get('sourceUnchanged') is True and
                startup.get('phase')=='start' and startup.get('environment')==value and
                startup.get('profiles')==[self.profile] and startup.get('hostBoot')==self.host['bootId'] and
                type(startup.get('vms')) is list and len(startup['vms'])==1 and
                startup['vms'][0].get('pid')==self.qemu['pid'],'same named live upgrade fixture startup')
            self.inputs.append(pin);self.functional_startup=startup
            self.row['functionalStartup']=pin

    def provenance(self,label):
        super().provenance(label);self.guard();value=verify_source_provenance(self.legacy);self.guard()
        require(value is not None,'genuine2.4.1 tag provenance required')
        self.row.setdefault('legacySourceBookends',[]).append(dict(label=label,**value));self.vm.save()

    def state_program(self):return genuine241_state_program(self.old,self.legacy)

    def retain_owned_hook(self,label,census):
        # Separate raw command evidence keeps the package hook visible; the
        # ordinary hotplug field still means exactly the original infrastructure.
        raw=self.command(label+'-owned-hotplug',['/usr/bin/ucode','--','-',self.vm.hostname,self.vm.remote,
            'genuine241-hook-proof'],self.state_program())
        proof=genuine241_hook_value(raw,self.old,self.legacy)
        db=next(r for r in census['firmware'] if r['path']==DB)
        require(proof['installedDB']==dict(identity=db['identity'],sha256=db['sha256']),
            'owned hook proof/census DB bookend')
        self.row.setdefault('genuine241OwnedHotplugProofs',[]).append(dict(label=label,proof=proof))
        self.vm.save();return proof

    def snapshot(self,label,**kwargs):
        result=super().snapshot(label,**kwargs);self.retain_owned_hook(label,result[0]);return result

    def normal_undo_epoch(self):
        super().normal_undo_epoch();self.retain_owned_hook('normal-undo-current',self.last_census)

    def configuration_expected(self,directory):
        return config_expectation(self.original[0],self.old,self.legacy_runtime,self.vm.remote,self.backup_pin['sha256'],directory)

    def readiness_program(self,expected):
        return genuine241_readiness_program(expected,self.old,self.legacy)

    def artifact_builds(self):
        # The current APKs serve both measured installs and original undo.
        # The fifth legacy APK is pinned/staged; its original foreign install
        # must already match exactly and is never needlessly reinstalled.
        return [('old',self.old),('legacy',self.legacy)]

    def correspondence(self,label,build,census):
        is_legacy=build.get('kind')=='genuine-runtime241'
        active=self.legacy_runtime if is_legacy else build
        db,pin=self.database(label+'-db',census);foreign=db_correspondence(db,active,self.foreign)
        translation=self.legacy['packages'][TRANSLATION];installed=db.get(TRANSLATION)
        require(installed is not None and (installed['version'],installed['arch'],installed['contentId'])==
            (translation['info']['version'],translation['info']['arch'],content_id(translation['info']['hashes'])) and
            set(installed['files'])==set(translation['payload']),'original foreign translation exact genuine2.4.1 content ID/ownership')
        paths=set(self.old['payload'])|set(self.legacy_runtime['payload'])
        require(not set(installed['files'])&paths,'genuine2.4.1 translation/runtime ownership collision')
        trows=self.file_rows(label+'-translation',installed['files'])
        translation_correspondence(trows,installed['files'],self.foreign_files)
        for row in trows:
            if row.get('absent'):require(row['path']==TRANSLATION_DEFAULTS,'only consumed translation default may be absent')
            else:
                expected=translation['payload'][row['path']]
                require(row['sha256']==expected['sha256'] and all(row['identity'][k]==expected[k] for k in ('size','mode','uid','gid')),
                    'original translation exact retained payload')
        absent=sorted(p for p in paths-set(active['payload']) if not p.startswith('etc/config/'))
        rows=self.file_rows(label+'-payload',[p for p in active['payload'] if not p.startswith('etc/config/')]+absent)
        payload_correspondence(rows,active,absent)
        if not is_legacy:
            current={n:db[n]['raw'] for n in NAMES}
            if self.original_current_records is None:self.original_current_records=current
            else:require(current==self.original_current_records,'original current-six installed record bytes')
        self.row[label]=dict(installedDB=pin,complete=True,release='2.4.1' if is_legacy else '3.0.0',payload=rows,
            translationFiles=trows,translationReinstalled=False,foreignRecordHashes={n:sha(v) for n,v in foreign.items()},nativePresent='bm-native' in db)
        self.vm.save();return foreign,trows

    def phase_guard(self,expected):
        choices=artifact_choices(self.old,self.legacy_runtime)
        expected={**expected,'known':choices,'required':sorted(GENUINE241_RUNTIME),
            'paths':phase_payload_paths(self.old,self.legacy_runtime)}
        # Every known package/version/content-ID/payload remains validated;
        # only exact current UI/native removal is a declared transitional set.
        if getattr(self.args,'genuine241_functional',False):
            from upgrade_volatile import guard_program,policy_value
            return guard_program(expected,GUARD,policy_value(self))
        return source_program(expected,GUARD)

    def script_bodies(self,guard_body,config_body,ready_body):
        result=package_scripts(self.vm.remote,self.original[0]['bootId'],self.token,
            self.old,self.new,guard_body,config_body,ready_body,
            fixed_owned_cleanup=getattr(self.args,'genuine241_functional',False))
        current=result['apply.sh']
        for name in sorted(NAMES):current=current.replace(self.vm.remote+'/new-'+name+'.apk',self.vm.remote+'/old-'+name+'.apk')
        needle='} >>"$log" 2>&1\nprintf "%s\\n" new-install-complete\n'
        require(current.count(needle)==1,'genuine2.4.1 measured hook script seam')
        guard=ds.timed_command(['/usr/bin/ucode',self.vm.remote+'/guard.uc'],15000)+' >/dev/null\n'
        def wait(phase):return ds.timed_command(['/usr/bin/ucode',self.vm.remote+'/ready.uc',phase,sha(ready_body)],30000)+'\n'
        result['apply.sh']=current.replace(needle,wait('new')+guard+needle)
        legacy=current.replace('case "${1-}" in first|final) log='+self.vm.remote+'/new-"$1".log;; *) exit 1;; esac\n',
            '[ "${1-}" = legacy ]\nlog='+self.vm.remote+'/old-rollback.log\n')
        old_argv=['apk','add','--no-network','--wait','10','--allow-untrusted','--force-reinstall',
            *(self.vm.remote+'/old-'+name+'.apk' for name in sorted(NAMES))]
        new_argv=['apk','add','--no-network','--wait','10','--allow-untrusted','--force-reinstall',
            *(self.vm.remote+'/legacy-'+name+'.apk' for name in sorted(GENUINE241_RUNTIME-{'luci-app-bm'}))]
        install=ds.timed_command(old_argv,LIMITS['installSeconds']*1000)
        require(legacy.count(install)==1,'genuine2.4.1 exact declared installer argv seam')
        legacy=legacy.replace(install,ds.timed_command(['apk','add','--no-network','--wait','10','--allow-untrusted','--force-reinstall',self.vm.remote+'/legacy-luci-app-bm.apk'],LIMITS['installSeconds']*1000)+'\n'+guard+ds.timed_command(['apk','del','--no-network','--wait','10','bm-native','bm-ui'],20000)+'\n'+ds.timed_command(new_argv,LIMITS['installSeconds']*1000))
        legacy=legacy.replace(needle,wait('legacy')+guard+needle).replace('new-install-complete','legacy-install-complete')
        # Reuse the existing finalize slot; no additional kit name or log.
        result['finalize.sh']=legacy
        require(not any('/etc/init.d/'+name+' restart' in result[key] for key in ('apply.sh','finalize.sh') for name in SERVICES),
            'measured genuine phase cannot manually restart BM')
        require(all(len(code.encode())<=256 << 10 for code in result.values()),'genuine2.4.1 generated script cap')
        return result

    def ready(self,label,revision,*,build=None):
        if build is not self.legacy:return super().ready(label,revision,build=build)
        context=genuine241_context(build);end=min(time.monotonic()+LIMITS['readinessSeconds'],self.cleanup_deadline if self.cleanup_mode else self.deadline)
        body_source=READY.replace("pppoe:call('bm.pppoe','sessions',{offset:0,limit:1})","pppoe:call('bm.pppoe','stats',{})")
        for attempt in range(15):
            require(time.monotonic()<end,'genuine2.4.1 readiness shared deadline')
            body=self.command(label+'-'+str(attempt),['/usr/bin/ucode','--','-'],body_source.encode(),cap=1 << 20)
            try:value=genuine241_ready_value(body,build=build,allow_pending=True)
            except ReadinessPending as error:
                self.row.setdefault(label+'ReadinessRefusals',[]).append(str(error));self.vm.save()
                if attempt==14:raise
                time.sleep(min(1,max(0,end-time.monotonic())));continue
            self.row[label+'Readiness']=value;self.row[label+'ReadinessContext']=context;self.vm.save();return value
        raise ValueError('idle package genuine2.4.1 readiness attempts exhausted')

    def log_proof(self,body,name):
        if name=='old-undo.log':
            if getattr(self.args,'genuine241_functional',False):
                from upgrade_volatile import strip_cleanup_proof
                body=strip_cleanup_proof(body)
            return phase_log_proof(body,name,self.old)
        require(type(body) is bytes and len(body)<=LIMITS['stdoutBytes'] and name in ('new-first.log','new-final.log','old-rollback.log'),'genuine2.4.1 measured log/cap')
        phase='legacy' if name=='old-rollback.log' else 'new';count=8 if phase=='legacy' else 5
        require(re.findall(rb'^bm-decision-command rc=(-?[0-9]+)$',body,re.M)==[b'0']*count and
            body.count(b'configuration-restored\n')==1 and body.count(b'post-restart-ready '+phase.encode()+b'\n')==1 and
            b'migration did not finish' not in body,'genuine2.4.1 exact measured child/hook/readiness proof')
        return dict(complete=True,phase=phase,actualDirectReturns=count,manualBMRestart=False)

    def preflight(self):
        super().preflight();self.observe_common_replies('original-current',legacy=False)
        if getattr(self.args,'genuine241_functional',False):
            from upgrade_functional import view_program,DEVICE_VIEW
            from upgrade_fixture import empty_owned_configuration,environment
            view=decode(self.command('functional-baseline-view',['/usr/bin/ucode','--','-'],view_program()))
            empty_owned_configuration(view['sections'])
            rows={r['path']:r for r in self.original[0]['configs']}
            require(all(rows['/etc/config/'+name]==row for name,row in view['pins'].items()),
                'original full semantic/native configuration join before immutable stage')
            devices=decode(self.command('functional-baseline-devices',['/usr/bin/ucode','--','-'],DEVICE_VIEW.encode(),cap=4096))
            env=environment(self.profile)
            require(set(devices)=={'eth1','eth2'} and all(
                devices[name]['mac']==env['macs'][side] and devices[name]['master'] is None and not devices[name]['flags']&1
                for side,name in (('lan','eth1'),('wan','eth2'))),'original dedicated NICs down/unattached')
            self.functional_baseline_view=view;self.functional_device_baseline=devices
            shell=self.file_rows('functional-shell-runtime',['bin/busybox'])
            require(len(shell)==1 and shell[0]['path']=='bin/busybox' and
                shell[0]['identity']['type']=='file' and shell[0]['identity']['uid']==shell[0]['identity']['gid']==0 and
                shell[0]['identity']['nlink']==1,'physical original shell runtime before any fixture write')
            # The payload reader accepts only safe root-relative names. Runtime
            # exe/lstat consumers require the canonical absolute pathname.
            self.functional_shell_runtime={**copy.deepcopy(shell[0]),'path':'/bin/busybox'}
            self.row['functionalBaseline']=dict(view=view,devices=devices);self.vm.save()

    def phase_original(self):
        original=super().phase_original()
        window=self.functional
        if window is not None and getattr(window,'volatile_context',None) is not None:
            require(window.row.get('guestCleanupClosed') is True,'closed staged cleanup before expected epoch context')
            original=copy.deepcopy(original)
            original[1]['volatile']=copy.deepcopy(window.volatile_context['after'])
        return original

    def prove_phase(self,label,build,revision):
        super().prove_phase(label,build,revision)
        self.observe_common_replies(label,legacy=build is self.legacy)

    def observe_common_replies(self,label,*,legacy):
        methods=[('bm.agent','info',{}),('bm.agent','stats',{}),('bm.pppoe','info',{}),('bm.pppoe','stats',{}),
            ('bm.pppoe','sessions',{'offset':0}),('bm.wanbind','info',{}),('bm.wanbind','stats',{}),('bm.wanbind','bindings',{})]
        code=r"""import { connect } from 'ubus';let bus=connect(null,2);if(!bus)die('historical common bus');let rows=[];
for(let one in METHODS){let value=bus.call(one[0],one[1],one[2]),error=bus.error(true);if(error!==null&&error!==0&&error!==4)die('historical common transport');
if(error===4){if(value!==null)die('historical unavailable reply');push(rows,{object:one[0],method:one[1],available:false,error:4,value:null});}
else {if(type(value)!='object')die('historical common schema');push(rows,{object:one[0],method:one[1],available:true,error:0,value:value});}}
bus.disconnect();let raw=sprintf('%J\n',rows);if(length(raw)>1048576)die('historical common cap');print(raw);
""".replace('METHODS',json.dumps(methods,separators=(',',':')))
        rows=decode(self.command(label+'-common-replies',['/usr/bin/ucode','--','-'],code.encode(),cap=1 << 20))
        require(type(rows) is list and len(rows)==len(methods),'historical complete common reply set')
        replies={}
        for expected,row in zip(methods,rows):
            require(type(row) is dict and set(row)=={'object','method','available','error','value'} and
                (row['object'],row['method'])==tuple(expected[:2]) and type(row['available']) is bool and
                type(row['error']) is int and ((row['available'] is True and row['error']==0 and type(row['value']) is dict) or
                    (row['available'] is False and row['error']==4 and row['value'] is None)),'historical typed raw reply/unavailable')
            key=row['object']+'.'+row['method'];replies[key]=row['value']
            # Methods actually published in the retained source are required.
            # A missing method is retained as unavailable, never as an empty
            # success; it fails this selected common-method acceptance scope.
            require(row['available'] is True,'published common method unavailable '+key)
        if legacy:self.legacy_common_replies=replies
        elif hasattr(self,'legacy_common_replies'):
            def common(old,new,path):
                if old is None:return
                require(type(new) is type(old),'common reply semantic type '+path)
                if type(old) is dict:
                    require(set(old)<=set(new),'promised common reply keys '+path)
                    for key,value in old.items():common(value,new[key],path+'.'+key)
            for key,value in self.legacy_common_replies.items():common(value,replies[key],key)
        definitions=decode(self.command(label+'-procd-definitions',['/usr/bin/ucode','--','-'],
            b"import { connect } from 'ubus';let b=connect(null,2);if(!b)die('procd bus');let v=b.call('service','list',{}),e=b.error(true);if((e!==null&&e!==0)||type(v)!='object')die('procd read');b.disconnect();printf('%J\\n',v);",cap=1 << 20))
        require(type(definitions) is dict and all(type(definitions.get(name)) is dict for name in SERVICES),'three actual procd definitions')
        self.row[label+'CommonAPI']=dict(replies=replies,procdDefinitions=definitions,legacyRuntime=legacy,
            oldUnavailableFields={'backend':None,'native':None,'contractRevision':None} if legacy else None,
            semanticComparison='promised present object keys and exact scalar/container types; values such as release/time/counters vary',
            fullCurrentContractAcceptance=False,browserAcceptance=False,guardPolicyWrites=False,continuousRestartCount=None)
        self.vm.save()

    def schema_observation(self,label):
        values={}
        for name,argv in (('schema',['/usr/sbin/bmctl','schema','--json']),('migrationPlan',['/usr/sbin/bmctl','migrate','--json','--dry-run']),
            ('version',['/usr/sbin/bmctl','version','--json'])):
            values[name]=decode(self.command(label+'-'+name,argv,cap=16384))
        schema=values['schema'];plan=values['migrationPlan'];version=values['version']
        require(type(schema) is dict and schema.get('ok') is True and schema.get('build')==schema.get('data')==3 and schema.get('fresh') is False,
            'genuine2.4.1 existing schema3; no schema stamp mutation')
        require(type(plan) is dict and plan.get('ok') is True and plan.get('from')==plan.get('to')==3 and plan.get('steps')==[],
            'genuine2.4.1 actual no-op migration plan')
        legacy=label=='genuine241'
        require(type(version) is dict and version.get('release')==('2.4.1' if legacy else '3.0.0') and
            type(version.get('apiVersion')) is int and version['apiVersion']==(3 if legacy else 4),
            'actual phase CLI release/API version')
        self.row[label+'Schema']=values;self.vm.save()

    def apply_candidate(self,label):
        self.functional_closed()
        require(label in ('first','final') and self.stage_ready and self.armed,'known current measured phase')
        self.provenance('before-new-'+label);self.watchdog_check('before-new-'+label)
        self.dynamic_intents['new-'+label+'.log']['attempted']=True;self.applied=True;self.row['applied']=True;self.vm.save()
        require(self.command('new-'+label+'-install',['/bin/sh',self.vm.remote+'/apply.sh',label],cap=4096,seconds=120)==b'new-install-complete\n','current shipped-hook installer completion')
        self.prove_phase('candidate-'+label,self.new,genuine241_restore_revision(self.args));self.schema_observation('candidate-'+label)
        self.retain_logs('candidate-'+label,['new-'+label+'.log'],qualify=True)

    def functional_closed(self):
        require(self.functional is None or self.functional.row.get('restored') is True and
            self.functional.row.get('zeroLoadRestored') is True,
            'unproved functional cleanup retains KIT; no next phase/disarm/destructive close')

    def disarm(self):
        self.functional_closed();return super().disarm()

    def close_kit(self):
        self.functional_closed();return super().close_kit()

    def close(self):
        self.functional_closed();return super().close()

    def transition(self):
        self.schema_observation('original-current');self.stage();self.arm()
        self.provenance('before-genuine241');self.watchdog_check('before-genuine241')
        self.dynamic_intents['old-rollback.log']['attempted']=True;self.applied=True;self.row['applied']=True;self.vm.save()
        require(self.command('genuine241-install',['/bin/sh',self.vm.remote+'/finalize.sh','legacy'],cap=4096,seconds=120)==b'legacy-install-complete\n','genuine2.4.1 shipped-hook installer completion')
        self.prove_phase('genuine241',self.legacy,0);self.schema_observation('genuine241')
        self.retain_logs('genuine241',['old-rollback.log'],qualify=True)
        if getattr(self.args,'genuine241_functional',False):
            from upgrade_functional import UpgradeFunctionalWindow
            self.functional=UpgradeFunctionalWindow(self)
            self.functional.run()
            self.functional_closed()
            self.row['selectedWorkflow']='genuine241-functional-and-original-current-undo'
        else:
            self.apply_candidate('first');self.apply_candidate('final')
        self.normal_undo_attempted=True;self.row['normalUndoAttempted']=True;self.vm.save()
        self.normal_undo_epoch();self.rollback_serial('undo');self.disarm();self.close_kit()
        census,raw=self.snapshot('original-current-restored',config_restored=True,packages_changed=True)
        self.correspondence('original-current-restored',self.old,census);self.guard()
        self.row.update(complete=True,cleanupComplete=True,normalUndoComplete=True,packageRollbackProved=True,
            restored=True,retainedCandidate=False,originalCurrentDBRecordsRestored=True,sourceInputsUnchanged=True,
            foreignPackagesPreserved=True,fullHistoricalAcceptance=False)


def run_ui(args,profile):return run_idle(args,profile,ui=True)


def run_idle(args,profile,*,ui=False,genuine241=False,signature_check=False,signature_negative=False,ordinary_guard=False,ordinary_uninstall=False):
    require(not ordinary_uninstall or not any((ui,genuine241,signature_check,signature_negative,ordinary_guard,args.inventory_only)),
        'exclusive ordinary uninstall owner')
    require(not ordinary_guard or not any((ui,genuine241,signature_check,signature_negative,args.inventory_only)),
        'exclusive ordinary guard owner')
    require(not signature_negative or not any((ui,genuine241,signature_check,args.inventory_only)),
        'exclusive standalone signed-negative owner')
    manifest_pin,manifest=frozen_source(args.source_manifest_sha256);tools=tool_pins(profile)
    out=pathlib.Path(args.out).resolve();out.mkdir(parents=True,exist_ok=False,mode=0o700)
    report=dict(schema=1,case='idle-upgrade-package-transition',complete=False,acceptance=False,
        target=profile['name'],ssh='127.0.0.1:2223',readOnly=bool(args.inventory_only),inventoryOnly=bool(args.inventory_only),
        sourceManifest=manifest_pin,toolPins=tools,packageRollbackProved=False,imageRestoreProved=False,
        retainedCandidate=False,requestedLoad=dict(wan=0,lan=0),errors=[])
    if ui:report.update(case='idle-ui-package-phase',uiPhase=args.ui_phase,runtimeRelease='3.0.0')
    if genuine241:report.update(case='genuine241-current-package-transition',originalCurrentRestoreRequired=True,legacyRuntimeRelease='2.4.1',fullHistoricalAcceptance=False)
    if signature_check:report.update(case='same-version300-signature-check',originalCurrentRestoreRequired=True)
    if signature_negative:report.update(case='current17-standalone-signed-negatives',originalCurrentRestoreRequired=True,
        signedNegativePart=args.signed_negative_part,oldAggregateAccepted=False)
    if ordinary_guard:report.update(case='ordinary-default-auto-guard',originalCurrentRestoreRequired=True,
        ordinaryGuardComplete=False,retainedCandidate=False,packageRollbackProved=False)
    if ordinary_uninstall:report.update(case='ordinary-app-uninstall',originalCurrentRestoreRequired=True,
        ordinaryUninstallComplete=False,retainedCandidate=False,packageRollbackProved=False)
    vm=None;session=None
    try:
        old=inspect_artifacts(args.before_build,args.before_build_sha256,tools,out,before=True)
        new=inspect_artifacts(args.after_build,args.after_build_sha256,tools,out)
        signed_inputs=None
        if signature_check:
            from package_signed_check import load_inputs, session_type
            require(not ui and not genuine241 and not args.inventory_only,'exclusive signature CHECK dispatch')
            require(old['report']['sha256']==new['report']['sha256'] and args.before_revision==args.after_revision and
                args.before_revision in (16,17) and set(old['packages'])==NAMES,'same current-six package set/revision')
            signed_inputs=load_inputs(args,__import__(__name__))
            for row in signed_inputs['manifest']['packages']:
                package=old['packages'][row['name']]
                require(row['sha256']==package['sha256'] and
                    row['size']==next(pin['bytes'] for pin in old['inputs'] if pin['path']==package['file']),
                    'signed manifest joins exact installed current-six APK '+row['name'])
            report['signatureCheckInputs']={k:v for k,v in signed_inputs.items() if k!='bodies'}
        if signature_negative:
            import package_signed_negative as negatives
            require(old['report']['sha256']==new['report']['sha256'] and args.before_revision==args.after_revision==17
                and set(old['packages'])==set(new['packages'])==NAMES,'identical current17 negative baseline')
            signed_inputs=negatives.load_inputs(args.signed_negative_inputs,args.signed_negative_inputs_sha256,__import__(__name__))
            require(signed_inputs['request']['part']==args.signed_negative_part and
                signed_inputs['request']['baselineBuildSha256']==old['report']['sha256'],'request/CLI/current build binding')
            report['signedNegativeInputs']=negatives.input_summary(signed_inputs)
        legacy=None
        if ordinary_uninstall:
            legacy=inspect_genuine241(args.uninstall_translation_manifest,args.uninstall_translation_source_manifest,tools,out)
            report['uninstallTranslationRestore']=legacy
        if ui:
            verify_ui_builds(old,new,args.after_revision)
            if args.ui_phase=='luci260':legacy=inspect_legacy_luci(args.legacy_luci_apk,args.legacy_luci_sha256,tools,out)
            report['legacyLuCI']=legacy
        if genuine241:
            verify_ui_builds(old,new,genuine241_restore_revision(args))
            legacy=inspect_genuine241(args.genuine241_manifest,args.genuine241_source_manifest,tools,out)
            report['genuineLegacy']=legacy
        report['builds']=dict(before=old,after=new)
        report['readinessContexts']=dict(before=readiness_context(old,args.before_revision),
            after=readiness_context(new,args.after_revision))
        # A sealed build source is retained provenance; the running rig candidate
        # independently pins every current source file above.
        require(new['sourceManifestSha256'] is not None,'after-build source manifest')
        hash_value(new['sourceManifestSha256'])
        require(tool_pins(profile)==tools,'SDK tool closing pin')
        if args.plan:
            report.update(planReady=True,state='offline artifacts only; current DB/payload/console/backup unknown',
                oldPackageCount=len(old['packages']),newPackageCount=len(new['packages']))
            if signature_negative:report['signedNegativeReadiness']=dict(current17Installed=None,
                currentGuardCapacity=None,currentWitnessEligibility=None,guestMutationAttempted=False,
                witnessProvided=signed_inputs.get('guardProvenance') is not None,
                missingRuntimePrerequisites=['fresh original current17/full95/phase/nativeOFF/idle/console/backup',
                    'actual guard capacity; exact qualified witness if full', 'original bounded owner/watchdog/normal undo'])
            save_json(out/'result.json',report);return 0
        vm=LabSession(profile,out,report)
        with target_lock(profile) as lease:
            try:
                session=(__import__('ordinary_uninstall').session_type(__import__(__name__))(
                    vm,lease,args,old,new,tools,manifest_pin,manifest,legacy=legacy) if ordinary_uninstall else
                    __import__('ordinary_guard_policy').session_type(__import__(__name__))(
                    vm,lease,args,old,new,tools,manifest_pin,manifest) if ordinary_guard else
                    UiSession(vm,lease,args,old,new,tools,manifest_pin,manifest,legacy=legacy) if ui else
                    Genuine241Session(vm,lease,args,old,new,tools,manifest_pin,manifest,legacy=legacy) if genuine241 else
                    session_type(__import__(__name__))(vm,lease,args,old,new,tools,manifest_pin,manifest,
                        signature_inputs=signed_inputs) if signature_check else
                    negatives.session_type(__import__(__name__))(vm,lease,args,old,new,tools,manifest_pin,manifest,
                        negative_inputs=signed_inputs) if signature_negative else
                    IdleSession(vm,lease,args,old,new,tools,manifest_pin,manifest))
                session.preflight()
                if args.inventory_only:
                    session.close_readonly();session.row['complete']=True;report['complete']=True
                else:
                    session.transition()
                    report.update(complete=True,packageRollbackProved=session.row['packageRollbackProved'],
                        retainedCandidate=False if ui or genuine241 or signature_check or signature_negative or ordinary_guard or ordinary_uninstall else True)
                    if ordinary_uninstall:report.update(restored=True,normalUndoComplete=True,ordinaryUninstallComplete=True)
                    if ordinary_guard:report.update(restored=True,normalUndoComplete=True,ordinaryGuardComplete=True)
                    if signature_check:report.update(restored=True,normalUndoComplete=True,signatureCheckComplete=True)
                    if signature_negative:report.update(restored=True,normalUndoComplete=True,
                        standaloneNegativePartComplete=True,oldAggregateAccepted=False)
                    if genuine241:report.update(restored=True,normalUndoComplete=True,originalCurrentDBRecordsRestored=True,fullHistoricalAcceptance=False)
                    if ui:report.update(restored=True,normalUndoComplete=True,uiHookObservationsComplete=True,
                        originalCurrentDBRecordsRestored=True)
            except (Exception,KeyboardInterrupt) as error:
                report['errors'].append(type(error).__name__+': '+str(error))
                if session:session.row['errors'].append(report['errors'][-1])
            finally:
                if session and not session.row.get('cleanupComplete'):
                    try:session.close()
                    except (Exception,KeyboardInterrupt) as error:
                        report['errors'].append('closing '+type(error).__name__+': '+str(error))
                try:
                    if session:session.provenance('final-publication')
                    report['complete']=bool(report['complete'] and not report['errors'] and session and
                        session.row.get('complete') is True and session.row.get('cleanupComplete') is True)
                    vm.save()
                    if session:session.guard()
                except (Exception,KeyboardInterrupt) as error:
                    report['complete']=False;report['retainedCandidate']=False
                    if session:session.row.update(complete=False,retainedCandidate=False,publicationError=str(error))
                    report['errors'].append('publication '+str(error));vm.save()
    except (Exception,KeyboardInterrupt) as error:
        report['errors'].append(type(error).__name__+': '+str(error));report['complete']=False
        save_json(out/'result.json',report)
    return 0 if report.get('planReady') or report['complete'] else 1
