"""Ordinary app uninstall inside the existing idle owner; no recovery policy.

Only the fixed compiled module's exec pipe is transported. The separate
removed epoch admits the complete declared removal set, never partial/foreign
package absence. Existing serial restore, console, watchdog and cleanup remain.
"""
import copy
import hashlib
import json
import math
import os
import pathlib
import re
import selectors
import shlex
import signal
import subprocess
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
TRANSLATION = 'luci-i18n-bm-vi'
ORDER = ('bm-wanbind', 'bm-pppoe-pool', TRANSLATION, 'luci-app-bm', 'bm-ui', 'bm-native', 'bm-agent')
DYNAMIC = ('uninstall-exec.stderr', 'uninstall-observe.log', 'uninstall-observe.stop')
BOOTSTRAP = "; ".join(("echo '===REL==='; cat /etc/openwrt_release 2>/dev/null",
    "echo '===PKG==='; if [ -f /usr/lib/opkg/status ]; then echo opkgdb; fi; if [ -f /lib/apk/db/installed ] || [ -f /usr/lib/apk/db/installed ]; then echo apkdb; fi; if [ -f /etc/apk/world ]; then echo apkworld; fi",
    "echo '===IDU==='; id -u 2>/dev/null",
    "echo '===AGENT==='; ubus -S call bm.agent info 2>/dev/null || { [ -x /usr/sbin/bmctl ] && bmctl info --json 2>/dev/null; } || true",
    "echo '===DONE==='"))
NATIVE_QUERY = "apk info --no-network --exists 'bm-native' >/dev/null"
TRANSLATION_QUERY = "apk info --no-network --exists '" + TRANSLATION + "' >/dev/null"


def require(ok, why):
    if not ok:
        raise ValueError('ordinary uninstall: ' + why)


def temporal_assessment(value, baseline, transcript, hook):
    require(type(value) is dict and value.get('complete') is True and value.get('closed') is True and
        type(value.get('records')) is list and 2 <= len(value['records']) <= 1802,
        'complete actual temporal observer closure')
    records = value['records']
    require(records[0].get('kind') == 'ready' and records[-1].get('kind') == 'closed', 'pre/post actual temporal rows')
    previous = None
    for record in records:
        sample = record.get('sample')
        require(type(sample) is dict and type(sample.get('mono')) in (int, float) and math.isfinite(sample['mono']) and
            (previous is None or sample['mono'] >= previous), 'actual monotonic temporal rows')
        previous = sample['mono']
        for name, key in (('rules4', 'rules4'), ('rules6', 'rules6'), ('routes4', 'routes4'),
                ('routes6', 'routes6'), ('links', 'linkDetails'), ('nft', 'nft')):
            require(type(sample.get(name)) is str and sample[name] == baseline['planes'][key],
                'ordinary idle kernel preserved during uninstall ' + name)
        require(sample.get('publishers') == {n: baseline['processes'][n] for n in ('netifd', 'ubusd')},
            'same sampled publishers throughout uninstall')
    def pids(sample):
        result = {}
        services = sample.get('services')
        require(type(services) is dict, 'typed actual procd sample')
        for role in ('bm-agent', 'bm-pppoe', 'bm-wanbind'):
            name = 'bm-pppoe-pool' if role == 'bm-pppoe' and role not in services else role
            instances = services.get(name, {}).get('instances', {})
            require(type(instances) is dict, 'typed BM procd instance census')
            require(all(type(v) is dict and type(v.get('running')) is bool and
                (v['running'] is False or type(v.get('pid')) is int and v['pid'] > 0)
                for v in instances.values()), 'complete typed BM instance state')
            result[role] = [v['pid'] for v in instances.values() if v['running'] is True or
                type(v.get('pid')) is int and v['pid'] > 0]
        return result
    require(pids(records[0]['sample']) == {n: [baseline['processes'][n]['pid']] for n in ('bm-agent', 'bm-pppoe', 'bm-wanbind')} and
        all(not rows for rows in pids(records[-1]['sample']).values()), 'actual running-to-absent BM service transition')
    initial = records[0]['sample'].get('hook')
    require(type(initial) is dict and initial.get('type') == 'file' and initial.get('mode') == hook['mode'] and
        initial.get('size') == hook['size'] and records[-1]['sample'].get('hook') is None,
        'actual original package hook-to-absence transition')
    require(type(transcript) is str, 'actual package transcript')
    trace = {name: re.search(re.escape(name) + r'[^\n]*pre-deinstall', transcript) is not None
        for name in ('bm-wanbind', 'bm-pppoe-pool', 'bm-agent')}
    return dict(complete=True, sampledKernelUnchanged=True, serviceTransitionObserved=True,
        hookTransitionObserved=True, prermTrace=trace, packagePrermInvocationsObserved=all(trace.values()),
        continuousAbsenceProved=False, samples=len(records), openingMono=records[0]['sample']['mono'],
        closingMono=records[-1]['sample']['mono'])


def validate_options(args, idle):
    require(args.idle_upgrade and not any((args.inventory_only, args.ordinary_guard_policy,
        args.ui_phase, args.signature_check_inputs, args.signed_negative_inputs,
        args.genuine241_manifest, args.genuine241_functional, args.legacy_luci_apk,
        getattr(args,'genuine241_source_manifest',None),getattr(args,'genuine241_startup',None),
        getattr(args,'genuine241_startup_sha256',None),getattr(args,'ui_password_file',None),
        getattr(args,'signature_check_inputs_sha256',None),getattr(args,'signed_negative_inputs_sha256',None),
        getattr(args,'signed_negative_part',None),getattr(args,'legacy_luci_sha256',None))) and
        getattr(args,'ui_http_port',18081)==18081,
        'exclusive ordinary app uninstall')
    require(args.before_build_sha256 == args.after_build_sha256 and
        args.before_revision == args.after_revision == 17, 'same exact current17 baseline')
    require(all(getattr(args, name, None) for name in ('uninstall_translation_manifest',
        'uninstall_translation_source_manifest', 'uninstall_node', 'uninstall_node_sha256',
        'uninstall_node_providers', 'uninstall_node_providers_sha256', 'uninstall_runtime','uninstall_runtime_sha256')),
        'exact retained translation artifact and local Node provider required')
    idle.hash_value(args.uninstall_node_sha256)
    idle.hash_value(args.uninstall_node_providers_sha256)
    idle.hash_value(args.uninstall_runtime_sha256)
    history=getattr(args,'uninstall_history_baseline',None)
    history_sha=getattr(args,'uninstall_history_baseline_sha256',None)
    require(bool(history)==bool(history_sha),'paired pinned history baseline FILE/SHA')
    if history_sha: idle.hash_value(history_sha)
    return idle.validate_options(args)


def history_baseline(args, idle):
    """One explicit read-only census, pinned like all original owner inputs."""
    path=getattr(args,'uninstall_history_baseline',None)
    if path is None:return None,None
    body,pin=idle.read_file(path,4 << 20)
    require(pin['sha256']==args.uninstall_history_baseline_sha256,'history baseline exact SHA')
    def unique(pairs):
        value={}
        for key,item in pairs:
            require(key not in value,'duplicate history JSON member')
            value[key]=item
        return value
    value=json.loads(body.decode('utf-8'),object_pairs_hook=unique,
        parse_constant=lambda unused:require(False,'finite history JSON'))
    root='/etc/bm/snapshots' 
    require(type(value) is dict and value.get('schema')==1 and value.get('complete') is True and
        value.get('operation')=='inventory' and type(value.get('guestBoot')) is str and
        re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',value['guestBoot']) is not None,
        'complete actual history inventory and guest boot')
    rows=value.get('rows');require(type(rows) is dict and 1<=len(rows)<=128 and root in rows,
        'finite full history rows')
    names=rows[root].get('names');require(type(names) is list and names==sorted(set(names)) and
        'baseline' in names and len(names)<=16 and all(type(n) is str and
        re.fullmatch(r'[A-Za-z0-9_.-]+',n) and n not in ('.','..') for n in names),'exact safe history names')
    total=0
    for path,row in rows.items():
        require(type(path) is str and (path==root or path.startswith(root+'/')),'history path confinement')
        if path!=root:require(not any(n in ('.','..','') for n in path[len(root)+1:].split('/')),'history member confinement')
        require(type(row) is dict and type(row.get('identity')) is dict,'history native row')
        ident=row['identity'];fields={'type','dev','inode','uid','gid','mode','nlink','size','mtime','ctime'}
        require(set(ident)==fields and ident['type'] in ('file','directory') and
            type(ident['dev']) is dict and set(ident['dev'])=={'major','minor'} and
            all(type(n) is int and n>=0 for n in ident['dev'].values()) and
            all(type(ident[k]) is int and ident[k]>=0 for k in fields-{'type','dev'}) and
            ident['uid']==ident['gid']==0,'exact physical root-owned history identity')
        if ident['type']=='file':
            body=row.get('body');require(set(row)=={'identity','body','sha256'} and type(body) is str and
                ident['mode']==0o600 and ident['nlink']==1 and len(body.encode())==ident['size'] and
                len(body.encode())<=262144 and hashlib.sha256(body.encode()).hexdigest()==row['sha256'],
                'full history body/native pin')
            total+=len(body.encode())
        else:
            children=row.get('names');require(set(row)=={'identity','names'} and ident['mode']==0o700 and
                type(children) is list and all(type(n) is str and re.fullmatch(r'[A-Za-z0-9_.-]+',n) and
                n not in ('.','..') for n in children) and children==sorted(set(children)),
                'protected complete history directory')
            actual={p[len(path)+1:] for p in rows if p.startswith(path+'/') and '/' not in p[len(path)+1:]}
            require(actual==set(children),'full history membership including every child')
    require(total<=1 << 20 and root+'/baseline/meta.json' in rows,'full protected baseline')
    meta=idle.decode(rows[root+'/baseline/meta.json']['body'].encode())
    require(meta.get('id')=='baseline' and meta.get('baseline') is True,'known protected baseline')
    return value,pin


def command_kind(command, options, removed_names):
    """Fixed source-backed commands, not a configurable RPC executor."""
    require(type(command) is str and len(command.encode()) <= 65536 and type(options) is dict and
        set(options) <= {'timeoutMs'} and type(options.get('timeoutMs')) is int,
        'fixed exec options, no stdin or extra transport operations')
    if command == BOOTSTRAP:
        require(options['timeoutMs'] == 10000, 'original bootstrap timeout')
        return 'read'
    if command in (NATIVE_QUERY, TRANSLATION_QUERY):
        require(options['timeoutMs'] == 10000, 'original optional package inventory timeout')
        return 'read'
    if command == 'apk del ' + ' '.join(shlex.quote(name) if re.fullmatch('[A-Za-z0-9_-]+', name) is None
            else "'" + name + "'" for name in ORDER if name in removed_names):
        require(options['timeoutMs'] == 180000, 'original removal timeout')
        return 'remove'
    words = shlex.split(command)
    require(len(words) == 6 and words[:3] == ['ubus', '-S', 'call'], 'only fixed app ubus reads/snapshot')
    obj, method = words[3:5]
    args = json.loads(words[5])
    require(type(args) is dict, 'exact object app arguments')
    # The canonical SDK omits the first-page default. Admit only its existing
    # zero-load shapes; explicit offset must still be exactly integer zero.
    if (obj, method) in (('bm.wanbind', 'assignments'), ('bm.wanbind', 'bindings')) and 'offset' not in args:
        args = {**args, 'offset': 0}
    allowed = {('bm.agent', 'readiness'): {}, ('bm.pppoe', 'info'): {},
        ('bm.wanbind', 'info'): {},
        ('bm.wanbind', 'assignments'): {'instance': '', 'offset': 0, 'limit': 500},
        ('bm.wanbind', 'bindings'): {'id': '', 'source': '', 'offset': 0, 'limit': 500},
        ('bm.agent', 'config_snapshot'): {'reason': 'before-uninstall'}}
    require((obj, method) in allowed and args == allowed[(obj, method)] and
        all(type(args[k]) is type(v) for k, v in allowed[(obj, method)].items()) and
        options['timeoutMs'] == 30000, 'exact finite app command/arguments/timeout')
    return 'snapshot' if method == 'config_snapshot' else 'read'


def state_source(idle):
    """Retain every original kernel/native read; explicit nulls name absent BM."""
    source = (idle.RIG / 'notify-ordinary-state.uc').read_text()
    start = source.index("for(let role in ['bm-agent','bm-pppoe','bm-wanbind'])")
    end = source.index("let agent=call('bm.agent'", start)
    loop = source[start:end]
    declaration = "let agent=call('bm.agent','info',{}),guard=call('bm.agent','guard_status',{}),pool=call('bm.pppoe','stats',{}),binding=call('bm.wanbind','info',{});"
    require(source.count(declaration) == 1, 'original state declaration seam')
    admission = """let bmPresent=true,bmAbsent=true;
for(let role in ['bm-agent','bm-pppoe','bm-wanbind']){
 let name=role;if(role=='bm-pppoe'&&service[name]==null)name='bm-pppoe-pool';
 let rows=service[name]?.instances;check(rows==null||type(rows)=='object','typed BM service census');
 let running=0;for(let unused,row in rows||{})if(row.running===true||(type(row.pid)=='int'&&row.pid>0))running++;
 bmPresent=bmPresent&&running===1;bmAbsent=bmAbsent&&running===0;
}
check(bmPresent||bmAbsent,'partial BM removal is unknown, never an accepted epoch');
if(bmPresent){
""" + loop + "}\n"
    source = source[:start] + admission + source[end:]
    source = source.replace(declaration, "let agent=null,guard=null,pool=null,binding=null;if(bmPresent){" + declaration.replace('let ', '') + '}')
    source = source.replace("if(!scale){\ncheck(agent.backend", "if(bmPresent){if(!scale){\ncheck(agent.backend", 1)
    needle = "let interfaces=command(\"ubus -t 5 list 'network.interface.*'\""
    require(source.count(needle) == 1, 'original state workload boundary')
    source = source.replace(needle, "}else check(!scale,'removed epoch is idle only');\n" + needle, 1)
    needle = "check(length(cmd)<=2048,'process argv capped');"
    require(source.count(needle) == 1, 'original process census seam')
    source = source.replace(needle, needle + "if(bmAbsent)for(let marker in ['/usr/share/bm/agentd.uc','/usr/share/bm/pppoed.uc','/usr/share/bm/wanbindd.uc','/usr/libexec/bm/guard-timer.sh'])check(index(cmd,marker)<0,'removed BM process still exists');", 1)
    for old, new in (('backend:agent.backend', 'backend:agent?agent.backend:null'),
        ('guardArmed:guard.armed', 'guardArmed:guard?guard.armed:null'),
        ('wanCount:pool.sessions', 'wanCount:pool?pool.sessions:null'),
        ('lanCount:lanCount', 'lanCount:bmPresent?lanCount:null')):
        require(source.count(old) == 1, 'original explicit absent field seam ' + old)
        source = source.replace(old, new)
    return source.encode()


def phase_guard(idle, expected, translation, config):
    context = copy.deepcopy(expected)
    name = TRANSLATION
    row = translation['packages'][name]
    cid = idle.content_id(row['info']['hashes'])
    context['known'][name] = [dict(version=row['info']['version'], arch=row['info']['arch'],
        ids=[cid, 'X1' + cid, 'Q1' + idle.base64.b64encode(bytes.fromhex(cid)).decode()], payload=row['payload'])]
    require(name in context['foreign'], 'exact original translation record declared')
    del context['foreign'][name]
    context['foreignFiles'] = []  # This exact translation is now a declared owned restore asset.
    context['paths'] = sorted(set(context['paths']) | set(row['payload']))
    context['required'] = sorted([*context['required'], name])
    context['uninstallConfig'] = copy.deepcopy(config)
    context['uninstallConfig']['mayBeAbsent'] = removable_default_configs(expected['known'], config['original'])
    code = idle.GUARD
    old = "for(let k in ['planes','hotplug','volatile','interfaces','links','bridge','statuses','children','activeJobs','backend','guardArmed','wanCount','lanCount'])check(same(state[k],expected.baseline[k]),'full baseline '+k);"
    new = """let removed=state.backend===null;
 if(removed)check(state.guardArmed===null&&state.wanCount===null&&state.lanCount===null&&same(sort(keys(state.processes)),['netifd','ubusd']),'explicit completely absent BM epoch');
 for(let k in ['planes','hotplug','volatile','interfaces','links','bridge','statuses','children','activeJobs'])check(same(state[k],expected.baseline[k]),'full uninstall baseline '+k);
 if(!removed)for(let k in ['backend','guardArmed','wanCount','lanCount'])check(same(state[k],expected.baseline[k]),'full installed baseline '+k);"""
    require(code.count(old) == 1, 'original full state guard seam')
    code = code.replace(old, new)
    old = "for(let row in expected.foreignFiles)foreign(row);"
    require(code.count(old) == 1, 'original foreign fence boundary')
    code = code.replace(old, """if(admitted!==null)check(removed===(length(keys(admitted))===0),'package absence and service absence must describe the same epoch');
 let d=stamp(fs.lstat('/etc/config')),names=fs.lsdir('/etc/config');check(type(names)==='array','complete actual config names');names=sort(names);
 let originals=sort(keys(expected.uninstallConfig.original));
 check(d&&same(basic(d),expected.uninstallConfig.directory),'full original config parent');
 for(let name in names)check(name in expected.uninstallConfig.original,'no foreign config membership');
 for(let name,row in expected.uninstallConfig.original){
  if(!(name in names)){check(removed&&(name in expected.uninstallConfig.mayBeAbsent),'only proved unmodified owned conffile absence');continue;}
  file('/etc/config/'+name,row);
 }
 check(same(d,stamp(fs.lstat('/etc/config')))&&same(names,sort(fs.lsdir('/etc/config')||[])),'full config closing');
 """ + old)
    old = "for(let name in expected.required)check(name in selected,'missing known package');"
    require(code.count(old) == 1, 'original package required seam')
    code = code.replace(old, "check(length(keys(selected))===0||same(sort(keys(selected)),sort(expected.required)),'only complete original or complete declared removal; never partial');")
    # Consumed translation defaults may be absent both before and after restore.
    old = "for(let p in expected.paths){if(p in files)file('/'+p,files[p]);else absent('/'+p);}"
    require(code.count(old) == 1, 'original payload complete fence seam')
    code = code.replace(old, "for(let p in expected.paths){if(p in files){if(p==='etc/uci-defaults/luci-i18n-bm-vi'&&!fs.lstat('/'+p))continue;file('/'+p,files[p]);}else absent('/'+p);}")
    require(code.count('function fence(){')==1 and code.count('fence();let selected=packages();fence();')==1,
        'original package read/fence dataflow')
    code=code.replace('function fence(){','function fence(admitted){',1).replace(
        'fence();let selected=packages();fence();','fence(null);let selected=packages();fence(selected);',1)
    return idle.source_program(context, code)


def removable_default_configs(known, originals):
    """Witness only exact package defaults, including their fixed pending names."""
    eligible=[]
    for package,name in (('bm-agent','bm_agent'),('bm-pppoe-pool','bm_pppoe'),('bm-wanbind','bm_wanbind')):
        choices=known.get(package,[])
        for candidate in (name,name+'.apk-new'):
            original=originals.get(candidate)
            if original is None:
                continue
            # Pending names refer to the package's MAIN config payload.  They
            # are not an arbitrary suffix allowlist, and need a native witness.
            if candidate!=name and (original.get('type')!='file' or any(
                    type(original.get(k)) is not int or original[k]!=value
                    for k,value in (('nlink',1),('uid',0),('gid',0)))):
                continue
            if choices and all('etc/config/'+name in choice['payload'] and all(
                    type(choice['payload']['etc/config/'+name].get(k)) is type(original.get(k)) and
                    choice['payload']['etc/config/'+name].get(k)==original.get(k)
                    for k in ('sha256','size','mode','uid','gid')) for choice in choices):
                eligible.append(candidate)
    return sorted(eligible)


def module_pipe(owner, argv, output, seconds):
    """One fixed interactive child; original owner records every actual exec."""
    require(os.name == 'posix' and 0 < seconds <= 390, 'POSIX bounded module pipe')
    output.mkdir(mode=0o700)
    raw = output / 'module.frames.jsonl'
    record = dict(argv=argv, complete=False, deadlineSeconds=seconds, pending=None, frames=0)
    owner.row['ordinaryUninstall']['module'] = record
    owner.vm.save()
    child = None; selector = None
    end = min(time.monotonic() + seconds, owner.deadline)
    try:
        with raw.open('xb') as journal, (output / 'module.stderr').open('xb') as errors:
            child = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors,
                start_new_session=True, cwd=HERE.parent,
                env={**os.environ, 'NODE_OPTIONS': '--max-old-space-size=512'})
            record['pid'] = child.pid
            selector = selectors.DefaultSelector()
            selector.register(child.stdout, selectors.EVENT_READ)
            buffered = b''; total = 0; ready = False; expected_id = 1; result = None
            while True:
                require(time.monotonic() < end, 'original bridge deadline')
                require(os.fstat(errors.fileno()).st_size <= 16384, 'bridge stderr cap')
                events = selector.select(min(.1, max(0, end - time.monotonic())))
                for key, unused in events:
                    body = os.read(key.fileobj.fileno(), 65536)
                    if not body:
                        selector.unregister(key.fileobj)
                        require(not buffered, 'partial final transport frame')
                        require(result is not None, 'child exited before known result')
                        break
                    total += len(body); buffered += body
                    require(total <= 8 << 20 and len(buffered) <= 1 << 20, 'fixed bridge byte/frame cap')
                    while b'\n' in buffered:
                        line, buffered = buffered.split(b'\n', 1)
                        frame = json.loads(line); record['frames'] += 1
                        require(record['frames'] <= 256 and type(frame) is dict, 'fixed frame census')
                        journal.write(line + b'\n'); journal.flush(); os.fsync(journal.fileno())
                        kind = frame.get('kind')
                        if kind == 'ready':
                            require(not ready and set(frame) == {'kind', 'moduleSha256', 'hostSha256', 'runtimeSha256', 'nativeMapsOpening'}, 'one compiled activation')
                            require((frame['moduleSha256'],frame['hostSha256'],frame['runtimeSha256']) ==
                                owner.runtime_hashes, 'exact prepared actual module and fixed host')
                            ready = True
                            owner.runtime_maps(frame['nativeMapsOpening'])
                            child.stdin.write(b'{"kind":"begin"}\n'); child.stdin.flush()
                        elif kind == 'receipt':
                            require(ready and set(frame) == {'kind', 'value'}, 'fixed module receipt')
                        elif kind == 'exec':
                            require(ready and set(frame) == {'kind', 'id', 'command', 'options'} and
                                type(frame['id']) is int and frame['id'] == expected_id and expected_id <= 40,
                                'ordered exact exec identity')
                            expected_id += 1
                            command_kind(frame['command'], frame['options'], owner.removal_names)
                            record['pending'] = frame['id']; owner.vm.save()
                            reply = owner.module_exec(frame['command'], frame['options'])
                            child.stdin.write((json.dumps(dict(id=frame['id'], result=reply), separators=(',', ':')) + '\n').encode())
                            child.stdin.flush(); record['pending'] = None; owner.vm.save()
                        elif kind == 'result':
                            require(ready and result is None and set(frame) == {'kind', 'value', 'nativeMapsClosing'} and
                                frame['value'].get('complete') is True, 'one known actual module result')
                            owner.runtime_maps(frame['nativeMapsClosing'])
                            result = frame['value']
                        else:
                            raise ValueError('ordinary uninstall: failed or unknown module frame retained')
                if child.poll() is not None and not selector.get_map():
                    require(child.returncode == 0 and result is not None and not buffered and record['pending'] is None,
                        'known closed module child/result')
                    record.update(complete=True, result=result)
                    return result
    finally:
        cleanup = []
        if selector is not None:
            selector.close()
        if child is not None:
            try: os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError: pass
            except OSError as error: cleanup.append(str(error))
            try: child.wait(timeout=3)
            except subprocess.TimeoutExpired: cleanup.append('owned module child pending')
            for stream in (child.stdin, child.stdout):
                if stream is not None:
                    stream.close()
        record.update(exit=child.returncode if child else None,
            cleanup=dict(stopped=not cleanup, errors=cleanup, pendingPid=child.pid if child and cleanup else None))
        owner.vm.save()
        require(not cleanup, 'owned module cleanup incomplete')


def session_type(idle):
    class OrdinaryUninstallSession(idle.IdleSession):
        def __init__(self, *args, legacy, **kwargs):
            super().__init__(*args, **kwargs)
            self.idle = idle
            self.translation = legacy
            self.uninstall_removed = False
            self.uninstall_pending = False
            self.uninstall_attempted = False
            self.extra_declared = False
            self.history_opening = None
            self.history_foreign,self.history_foreign_pin=history_baseline(self.args,idle)
            if self.history_foreign_pin:self.inputs.append(self.history_foreign_pin)
            self.history_owned = None
            self.snapshot_id = None
            self.removal_names = set(idle.NAMES) | {TRANSLATION}
            self.restore_build = copy.deepcopy(self.old)
            self.restore_build['packages'][TRANSLATION] = copy.deepcopy(legacy['packages'][TRANSLATION])
            self.restore_build['payload'].update(copy.deepcopy(legacy['packages'][TRANSLATION]['payload']))
            self.row['ordinaryUninstall'] = dict(complete=False, guestAcceptance=False,
                moduleActivation=False, purge=False, removedEpoch=False, temporalAcceptance=False,
                restoreAsset=copy.deepcopy(legacy['packages'][TRANSLATION]), journal=[])
            for path in (__file__, HERE / 'ordinary_uninstall_module.ts', HERE / 'ordinary-uninstall-module.mjs',
                    HERE / 'ordinary_uninstall_exec.uc', HERE / 'ordinary_uninstall_history.uc',
                    HERE / 'ordinary_uninstall_observer.uc'):
                self.inputs.append(idle.read_file(path, 256 << 10)[1])
            self.inputs.extend(legacy['inputs'])
            body, pin = idle.read_file(self.args.uninstall_runtime, 2 << 20)
            require(pin['sha256'] == self.args.uninstall_runtime_sha256, 'exact offline preparation receipt')
            prepared = idle.decode(body)
            require(prepared.get('complete') is True and prepared.get('schema') == 1 and prepared.get('hostTarget') == 'node22' and
                prepared.get('sourceManifestSha256') == self.manifest_pin['sha256'] and
                prepared.get('opening') == prepared.get('closing') and
                prepared.get('providerOpening') == prepared.get('providerClosing') and
                set(prepared.get('outputs',{})) == {'module.mjs','host.mjs'}, 'same frozen source and compiler/output preparation closure')
            self.inputs.append(pin)
            for name, wanted in prepared['outputs'].items():
                current = idle.read_file(pathlib.Path(pin['path']).parent / name, 4 << 20)[1]
                require(current['bytes'] == wanted['bytes'] and current['sha256'] == wanted['sha256'], 'exact prepared JS output')
                self.inputs.append(current)
            self.runtime_hashes = (prepared['outputs']['module.mjs']['sha256'],prepared['outputs']['host.mjs']['sha256'],pin['sha256'])
            node = idle.read_file(self.args.uninstall_node, 128 << 20)[1]
            require(node['sha256'] == self.args.uninstall_node_sha256, 'explicit local Node body pin')
            self.node_pin = node
            body, pin = idle.read_file(self.args.uninstall_node_providers, 256 << 10)
            require(pin['sha256'] == self.args.uninstall_node_providers_sha256, 'explicit Node provider receipt pin')
            providers = idle.decode(body)
            require(providers.get('complete') is True and providers.get('providerOpening') == providers.get('providerClosing') and
                type(providers.get('providerOpening')) is list and len(providers['providerOpening']) == 8,
                'qualified complete eight-provider Node receipt')
            self.inputs.append(pin); self.bridge_runtime = []
            for wanted in providers['providerOpening']:
                current = idle.read_file(wanted['path'], 128 << 20)[1]
                require(current['sha256'] == wanted['sha256'] and current['bytes'] == wanted['bytes'], 'current exact Node ABI provider')
                self.bridge_runtime.append(current)
            require(any(row['path'] == node['path'] and row['sha256'] == node['sha256'] for row in self.bridge_runtime),
                'Node executable in qualified ABI set')

        def guard(self):
            super().guard()
            if hasattr(self, 'node_pin'):
                require(idle.read_file(self.node_pin['path'], 128 << 20)[1] == self.node_pin,
                    'local Node provider body/native bookend')
            for pin in getattr(self, 'bridge_runtime', []):
                require(idle.read_file(pin['path'], 128 << 20)[1] == pin, 'Node mapped ABI native/body bookend')

        def runtime_maps(self, value):
            require(type(value) is str and len(value.encode()) <= 65536, 'bounded actual Node mappings')
            paths = {line.split(maxsplit=5)[5] for line in value.splitlines()
                if len(line.split(maxsplit=5)) == 6 and line.split(maxsplit=5)[5].startswith('/')}
            require(paths == {pin['path'] for pin in self.bridge_runtime}, 'actual Node mapped providers equal qualified eight')
            self.row['ordinaryUninstall'].setdefault('nodeMaps', []).append(value)
            self.guard()

        def artifact_builds(self):
            return [('old', self.restore_build)]

        def kit_namespace_mode(self):
            return None

        def state_program(self):
            return state_source(idle)

        def phase_guard(self, expected):
            return phase_guard(idle, expected, self.translation, self.config_expected)

        def script_bodies(self, guard_body, config_body, ready_body):
            scripts = idle.package_scripts(self.vm.remote, self.original[0]['bootId'], self.token,
                self.restore_build, self.new, guard_body, config_body, ready_body)
            observer = idle.source_program(dict(path=self.vm.remote, nonce=self.token,
                boot=self.original[0]['bootId'], publishers={n: self.original[1]['processes'][n] for n in ('netifd', 'ubusd')}),
                (HERE / 'ordinary_uninstall_observer.uc').read_text())
            scripts['uninstall-observer.uc'] = observer.decode()
            return scripts

        def metadata(self, label):
            # The exact three creators are declared before the first staged KIT
            # census, not learned from arbitrary files observed after a write.
            if not self.extra_declared and 'uninstall-observer.uc' in self.allowed:
                require(not set(DYNAMIC) & set(self.allowed), 'disjoint fixed uninstall dynamic names')
                self.dynamic_intents.update({n: dict(creator='fixed uninstall exec/observer', attempted=False) for n in DYNAMIC})
                self.allowed.update({n: True for n in DYNAMIC})
                require(len(self.allowed) == 32, 'exact original bounded uninstall KIT32')
                self.extra_declared = True
            if not self.uninstall_removed:
                return super().metadata(label)
            expected = self.kit_expected()
            expected['uninstallGuard'] = self.staged_metadata['guard.uc']
            code = idle.kit_program(expected).decode()
            start = code.index('function fence(){')
            end = code.index('function namespace(){', start)
            fence = """function fence(){let p=expected.path+'/guard.uc',r=expected.uninstallGuard;
check(same(stamp(fs.lstat(p)),r.identity)&&hash(p)===r.sha256&&same(stamp(fs.lstat(p)),r.identity),'exact uninstall guard source');
let f=fs.popen('/usr/bin/ucode '+p,'r'),b=f?f.read(4097):null,e=f?f.read(1):null,rc=f?f.close():-1;
check(type(b)=='string'&&length(b)<=4096&&!e&&rc===0,'strict complete removed-package epoch');}
"""
            value = idle.decode(self.command(label, ['/usr/bin/ucode', '--', '-'],
                (code[:start] + fence + code[end:]).encode(), cap=32768))
            by = {r['name']: r for r in value['files']}
            require(idle.directory_identity(value['directory']) == self.directory and
                len(by) == len(value['files']) and set(by) <= set(self.allowed) and
                set(self.staged) <= set(by), 'complete removed epoch KIT membership')
            for name, pin in self.staged.items():
                require((by[name]['bytes'], by[name]['sha256']) == (pin['bytes'], pin['sha256']) and
                    idle.directory_identity(by[name]['identity']) == pin['identity'],
                    'staged uninstall KIT identity/body ' + name)
                if name != 'phase.lock':
                    require(by[name] == self.staged_metadata[name], 'immutable staged uninstall KIT ' + name)
            for name in set(by) - set(self.staged):
                require(self.dynamic_intents[name]['attempted'] is True, 'known dynamic creation intent')
            return value

        def preflight(self):
            super().preflight()
            db = idle.installed_db(self.database_bytes)
            translation = db.get(TRANSLATION)
            asset = self.translation['packages'][TRANSLATION]
            require(translation is not None and
                (translation['version'], translation['arch'], translation['contentId']) ==
                (asset['info']['version'], asset['info']['arch'], idle.content_id(asset['info']['hashes'])) and
                translation['version'] == '2.4.1' and translation['contentId'] == '93c87c853ebe65d632ea71f285b3e29936092916' and
                set(translation['files']) == set(asset['payload']), 'exact retained original translation restore asset')
            require(set(self.old['packages']) == set(idle.NAMES) and self.old['nativePresent'] is True,
                'explicit current-six installed baseline, including disabled native package')
            require(not set(asset['payload']) & set(self.old['payload']), 'disjoint translation ownership')
            self.row['ordinaryUninstall']['translationOriginalRows'] = copy.deepcopy(self.foreign_files)
            self.row['ordinaryUninstall']['foreignUnchangedNames'] = sorted(set(self.foreign) - {TRANSLATION})
            self.vm.save()

        def history(self, operation, snapshot=None):
            expected = dict(path=self.vm.remote, nonce=self.token, operation=operation,
                baseline=self.history_opening, owned=self.history_owned, snapshot=snapshot,
                foreign=self.history_foreign)
            value = idle.decode(self.command('uninstall-history-' + operation, ['/usr/bin/ucode', '--', '-'],
                idle.source_program(expected, (HERE / 'ordinary_uninstall_history.uc').read_text()), cap=4 << 20))
            require(value.get('complete') is True and value.get('nonce') == self.token, 'exact history receipt')
            self.row['ordinaryUninstall']['journal'].append(dict(history=operation, receipt=value))
            self.vm.save()
            return value

        def module_exec(self, command, options):
            kind = command_kind(command, options, self.removal_names)
            require(not self.uninstall_pending, 'known previous exec closure')
            if kind == 'remove':
                require(not self.uninstall_attempted and self.snapshot_id is not None and
                    self.history_owned is not None, 'one actual removal after owned pre-write snapshot')
                require(time.monotonic() + 180 + 210 < self.deadline, 'original removal plus normal restore reserve')
            expected = dict(path=self.vm.remote, directory=self.directory, nonce=self.token,
                command=command, removal=kind == 'remove', guard=self.staged_metadata['guard.uc'],
                observer=self.staged_metadata['uninstall-observer.uc'])
            program = idle.source_program(expected, (HERE / 'ordinary_uninstall_exec.uc').read_text())
            intent = dict(kind=kind, command=command, options=options, attempted=True, closed=False)
            def before_spawn():
                if kind == 'remove':
                    self.uninstall_attempted = True
                    self.applied = True; self.row['applied'] = True
                    for name in DYNAMIC:
                        self.dynamic_intents[name]['attempted'] = True
                else:
                    self.dynamic_intents[DYNAMIC[0]]['attempted'] = True
                self.metadata('uninstall-before-exec')
                if kind == 'snapshot':
                    latest=self.history('opening')
                    require(all(latest[k]==self.history_opening[k] for k in ('rows','guestBoot','exports')),
                        'immutable pre-write history/boot/exports baseline')
                    require(latest['prospective']['maximumSnapshotBytes']<=self.history_opening['prospective']['maximumSnapshotBytes'],
                        'original prospective snapshot byte bound retained')
                self.uninstall_pending = True
                self.row['ordinaryUninstall']['journal'].append(intent); self.vm.save()
            value = idle.decode(self.command('uninstall-app-exec', ['/usr/bin/ucode', '--', '-'],
                program, cap=8 << 20, seconds=options['timeoutMs'] / 1000,
                max_timeout_ms=180000 if kind == 'remove' else 120000,before_spawn=before_spawn))
            require(value.get('complete') is True and value.get('nonce') == self.token and
                type(value.get('code')) is int and type(value.get('stdout')) is str and
                type(value.get('stderr')) is str, 'actual exec closure and unmodified result')
            intent.update(closed=True, receipt=value); self.vm.save()
            if kind == 'snapshot':
                reply = json.loads(value['stdout'])
                require(value['code'] == 0 and type(reply) is dict and reply.get('ok') is True and type(reply.get('id')) is str,
                    'actual uninstall pre-write snapshot succeeded')
                self.snapshot_id = reply['id']
                self.history_owned = self.history('owned', self.snapshot_id)
            # A native exec ACK alone cannot identify a snapshot write. Its
            # actual reply and full owned-history join must close first.
            self.uninstall_pending = False
            self.vm.save()
            if kind == 'remove':
                require(value['code'] == 0, 'ordinary product package removal success')
                self.uninstall_removed = True
                assessed = temporal_assessment(value['temporal'], self.original[1], value['stdout'],
                    self.old['payload']['etc/hotplug.d/dhcp/30-bm-wanbind'])
                self.row['ordinaryUninstall'].update(removedEpoch=True, temporal=value['temporal'], temporalAssessment=assessed,
                    temporalAcceptance=assessed['packagePrermInvocationsObserved'])
                self.vm.save()
                require(assessed['packagePrermInvocationsObserved'], 'actual prerm invocation transcript remains unproved')
            return {name: value[name] for name in ('code', 'stdout', 'stderr')}

        def normal_undo_epoch(self):
            if not self.uninstall_removed:
                return super().normal_undo_epoch()
            require(not self.uninstall_pending and self.uninstall_attempted, 'acknowledged complete removal only')
            self.metadata('uninstall-normal-undo-known-epoch')
            value = idle.decode(self.command('uninstall-normal-undo-guard',
                ['/usr/bin/ucode', self.vm.remote + '/guard.uc'], cap=4096))
            require(value.get('packages') == [] and value.get('nativePresent') is False,
                'exact complete declared package absence before normal restore')
            self.row['ordinaryUninstall']['normalUndoRemovedEpoch'] = value
            self.vm.save()

        def correspondence(self, label, build, census):
            if not self.uninstall_attempted:
                return super().correspondence(label, build, census)
            db, pin = self.database(label + '-db', census)
            foreign = {n: v for n, v in self.foreign.items() if n != TRANSLATION}
            idle.db_correspondence({n: row for n, row in db.items() if n != TRANSLATION}, build, foreign)
            asset = self.translation['packages'][TRANSLATION]
            row = db.get(TRANSLATION)
            require(row is not None and (row['version'], row['arch'], row['contentId']) ==
                (asset['info']['version'], asset['info']['arch'], idle.content_id(asset['info']['hashes'])) and
                set(row['files']) == set(asset['payload']), 'exact original translation package restored')
            rows = self.file_rows(label + '-translation', row['files'])
            for value in rows:
                if value.get('absent'):
                    require(value['path'] == idle.TRANSLATION_DEFAULTS, 'only original consumed default absent')
                else:
                    wanted = asset['payload'][value['path']]
                    require(value['sha256'] == wanted['sha256'] and
                        all(value['identity'][k] == wanted[k] for k in ('size', 'mode', 'uid', 'gid')),
                        'exact original translation body/mode/owner restored')
            paths = [p for p in build['payload'] if not p.startswith('etc/config/')]
            payload = self.file_rows(label + '-payload', paths)
            idle.payload_correspondence(payload, build, [])
            self.row[label] = dict(complete=True, installedDB=pin, payload=payload, translationFiles=rows,
                translationReinstalled=True, translationNativeMetadataMayChange=True,
                foreignRecordHashes={n: idle.sha(v) for n, v in foreign.items()}, nativePresent='bm-native' in db)
            self.vm.save()
            return foreign, rows

        def prove_phase(self, label, build, revision):
            super().prove_phase(label, build, revision)
            if label == 'old-undo':
                self.uninstall_removed = False
                if self.snapshot_id is not None:
                    self.history('delete', self.snapshot_id)
                    self.snapshot_id = None

        def close(self):
            require(not self.uninstall_pending, 'unknown app exec outcome retains original KIT')
            if self.snapshot_id is not None and not self.applied:
                self.history('delete', self.snapshot_id); self.snapshot_id = None
            return super().close()

        def transition(self):
            self.stage(); self.arm()
            self.history_opening = self.history('opening')
            seconds = min(390, int(self.deadline - time.monotonic() - 210))
            require(seconds > 180, 'finite module plus original serial normal-undo reserve')
            out = self.vm.out / 'uninstall-module'
            argv = [self.args.uninstall_node, '--max-old-space-size=512', str(HERE / 'ordinary-uninstall-module.mjs'),
                '--runtime',self.args.uninstall_runtime,'--runtime-sha256',self.args.uninstall_runtime_sha256,'--seconds', str(seconds)]
            result = module_pipe(self, argv, out, seconds)
            require(result.get('complete') is True and self.uninstall_removed and not self.uninstall_pending,
                'actual app uninstall and exact removal closed')
            self.close()
            self.row['ordinaryUninstall'].update(complete=True, guestAcceptance=True, moduleActivation=True)
            self.row.update(complete=True, retainedCandidate=False, packageRollbackProved=False)
            self.vm.report.update(restored=True, retainedCandidate=False, ordinaryUninstallComplete=True)
    return OrdinaryUninstallSession
