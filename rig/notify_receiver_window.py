"""Temporary two-receiver window; no wire latency/loss or acceptance grant."""
import copy
import contextlib
import hashlib
import json
import math
import os
import pathlib
import re
import shlex
import time
import uuid
from types import SimpleNamespace

import decision_session as ds
import host_peer as hp
from host_underlay import decode, read_file
from lab_session import LabSession
from notify_receiver_trace import HOOKS, HELPER, LIMITS, analyze, build, _exact, read_pin, capture_limits, hook_sources, ALL_RECEIVER_ROOT, ALL_RECEIVER_TARGET, ALL_RECEIVER_LIMITS, ALL_ROLES
from notify_measurement import runtime
from rig_cases import RIG
from rig_runner import source_hashes, verify_target_lock
from peer_profile import PeerProfileGuard
from daemon_recovery import identities
from cold_boot import forwarding_proof, traffic_proof

OUTER_SECONDS = 1800
INNER_SECONDS = 900
RESTORE_RESERVE = 480
MAX_ARTIFACT = 128 << 20
ROLES = {'pppoe': 'pppoed', 'wanbind': 'wanbindd'}
ROOT = r'/tmp/bm-rig-transition-[0-9]{10,20}/notify-receiver'


def mono(value):
    if not isinstance(value, list) or len(value) != 2 or any(type(n) is not int for n in value) or value[0] < 0 or not 0 <= value[1] < 10**9:
        raise ValueError('receiver clock must be exact monotonic pair')
    return value[0] * 10**9 + value[1]


def root_path(value):
    if not isinstance(value, str) or re.fullmatch(ROOT, value) is None:
        raise ValueError('canonical receiver root required')
    return value


def generation(row, role, boot):
    expected = ['/usr/bin/ucode', '-R', '-S', '/usr/share/bm/' + ROLES[role] + '.uc', '']
    if (not isinstance(row, dict) or set(row) != {'bootId', 'pid', 'startTicks', 'role', 'argv'}
            or row['bootId'] != boot or type(row['pid']) is not int or row['pid'] < 1
            or not isinstance(row['startTicks'], str) or not re.fullmatch('[0-9]+', row['startTicks'])
            or row['role'] != role or not _exact(row['argv'], expected)):
        raise ValueError('receiver generation/argv unread')
    return row


def status_context(status, role, boot, run, pins, *, limits=None):
    limits = capture_limits(limits)
    keys={'schema','diagnostic','acceptance','runId','pins','generation','clock','limits','state','complete','beganMono','endedMono','attempted','stored','bytes','errors','outstanding'}
    if (not isinstance(status,dict) or set(status)!=keys or type(status['schema']) is not int or status['schema']!=1
            or status['diagnostic'] is not True or status['acceptance'] is not False or status['runId']!=run
            or status['clock']!='CLOCK_MONOTONIC' or not _exact(status['limits'],limits) or not _exact(status['pins'],pins)
            or status['errors']!=[] or status['state'] not in ('prepared','active','window-end')
            or type(status['complete']) is not bool or status['complete']!=(status['state']=='window-end')
            or any(type(status[k]) is not int or status[k]<0 for k in ('attempted','stored','bytes','outstanding'))
            or status['attempted']!=status['stored'] or status['bytes']>limits['bytes'] or status['attempted']>limits['records']-2):
        raise ValueError('receiver status source/schema/census unread')
    generation(status['generation'],role,boot)
    if status['state']=='prepared':
        if status['beganMono'] is not None or status['endedMono'] is not None or any(status[k] for k in ('attempted','stored','bytes','outstanding')):raise ValueError('prepared receiver already recorded')
    else:
        mono(status['beganMono'])
        if status['state']=='active' and status['endedMono'] is not None:raise ValueError('active receiver already ended')
        if status['state']=='window-end' and (mono(status['endedMono'])-mono(status['beganMono'])<10**10 or status['outstanding']!=0):raise ValueError('receiver ended early/incomplete')
    return status


def two_restarted(before, after):
    old, new = identities(before), identities(after)
    if old['agentd'] != new['agentd'] or any(old[name] == new[name] for name in ROLES.values()):
        raise ValueError('only both requested receivers may restart; agent must stay fixed')
    return {name: {'before': old[name], 'after': new[name]} for name in ROLES.values()}


def projected_reference(original, variant):
    value = copy.deepcopy(original)
    rows = {}
    for line in original['snapshot']['module'].splitlines():
        hit = re.fullmatch(r'([a-f0-9]{64})  (/[^\s]+)', line)
        if hit is None or hit[2] in rows:
            raise ValueError('original module inventory unread')
        rows[hit[2]] = hit[1]
    allow = variant['restoreAllowlist']
    if len(allow) != 5 or {r['source'] for r in allow} != set(HOOKS) | {HELPER}:
        raise ValueError('exact five owned paths required')
    for row in allow:
        path = '/' + row['source'].split('/files/', 1)[1]
        if path != row['installed']:
            raise ValueError('installed/source correspondence differs')
        if row.get('originalAbsent') is True:
            if path in rows:
                raise ValueError('original helper must be absent')
        elif rows.get(path) != row['originalSha256'] or HOOKS[row['source']] != row['originalSha256']:
            raise ValueError('installed original differs from supported source')
        rows[path] = row['diagnosticSha256']
    value['snapshot']['module'] = ''.join(sorted(h + '  ' + p + '\n' for p, h in rows.items()))
    return value


def coverage(proofs, leg):
    if set(proofs) != set(ROLES) or set(leg) != {'down-before', 'down-after', 'up-before', 'up-after'}:
        raise ValueError('two receivers and complete actual WAN leg required')
    times = [mono(leg[k]) for k in ('down-before', 'down-after', 'up-before', 'up-after')]
    if times != sorted(times):
        raise ValueError('WAN leg clock order differs')
    starts, ends = [], []
    for row in proofs.values():
        if row['proof'].get('collectionComplete') is not True:
            raise ValueError('receiver capture incomplete')
        starts.append(mono(row['status']['beganMono']))
        ends.append(mono(row['status']['endedMono']))
    if max(starts) > times[0] or times[-1] > min(ends):
        raise ValueError('actual WAN down/up not inside both ten-second windows')
    return dict(beginNs=max(starts), endNs=min(ends), legBeginNs=times[0], legEndNs=times[-1], bothWindowsCoverLeg=True)


def controlled_folds(raw,role,section):
    # Called only AFTER the strict parser verified this exact complete raw body.
    stage='ppp-fold' if role=='pppoe' else 'wanbind-fold'
    rows=[decode(line) for line in raw.splitlines()]
    calls=[row['call'] for row in rows if row.get('stage')==stage and row.get('phase')=='enter'
        and row['payload'].get('iface',{}).get('name')==section]
    closed={row['call'] for row in rows if row.get('stage')==stage and row.get('phase')=='exit'}
    if not calls or any(call not in closed for call in calls):raise ValueError('selected WAN lacks actual completed fold in both receivers')
    return dict(section=section,stage=stage,completedCalls=len(calls),callIds=calls)


def metadata_command(path):
    q = shlex.quote(path)
    code = "import { lstat } from 'fs'; let parts=split(ARGV[0],'/'), parent=''; for(let i=1;i<length(parts)-1;i++){parent+='/'+parts[i];let d=lstat(parent);if(!d || d.type!='directory' || d.uid!==0)exit(1);} let s=lstat(ARGV[0]); if(!s || s.type!='file' || s.uid!==0 || s.gid!==0 || s.nlink!==1 || type(s.mode)!='int' || !(s.mode in [0o600,0o644,0o755]) || type(s.size)!='int' || s.size<0 || type(s.inode)!='int' || s.inode<1 || type(s.dev?.major)!='int' || type(s.dev?.minor)!='int' || s.dev.major<0 || s.dev.minor<0 || s.dev.major>0xffffffff || s.dev.minor>0xffffffff)exit(1); printf('%d:%d:%d:%d:%o:%d:%d\\n',s.dev.major,s.dev.minor,s.inode,s.uid,s.mode,s.nlink,s.size);"
    return '/usr/bin/ucode -e ' + shlex.quote(code) + ' -- ' + q


def scripts(remote, boot, owner, originals, variant, config, firmware, *, all_receivers=False):
    """Direct-file specialization of the existing decision-session recovery kit."""
    hooks=hook_sources(all_receivers)
    hostname='bm-scale-s500';services=('bm-pppoe','bm-wanbind')
    if all_receivers:
        if (not isinstance(remote,str) or not re.fullmatch(ALL_RECEIVER_ROOT,remote+'/notify-receiver') or
                variant.get('allReceivers') is not True or variant.get('receiverTarget') not in (ALL_RECEIVER_TARGET,'bm-scale-s500') or
                variant.get('receiverRoot')!=remote+'/notify-receiver' or not _exact(variant.get('receiverRoles'),ALL_ROLES) or
                not _exact(variant.get('limits'),ALL_RECEIVER_LIMITS) or set(variant.get('outputs',{}))!=set(hooks)|{HELPER}):
            raise ValueError('exact sealed all receiver scripts profile required')
        identity=dict(base=variant.get('baseManifestSha256'),template=variant.get('templateSha256'),
            changes={name:variant['outputs'][name]['sha256'] for name in hooks},
            receiverRoot=variant['receiverRoot'],allReceivers=True,receiverTarget=variant['receiverTarget'],
            receiverRoles=ALL_ROLES,receiverLimits=ALL_RECEIVER_LIMITS)
        if hashlib.sha256(json.dumps(identity,sort_keys=True,separators=(',',':')).encode()).hexdigest()!=variant.get('variantSha256'):
            raise ValueError('all receiver sealed target/source identity drift')
        hostname=variant['receiverTarget'];services=('bm-agent','bm-pppoe','bm-wanbind')
    else:root_path(remote + '/notify-receiver')
    if not re.fullmatch(hp.BOOT_PATTERN, boot) or not re.fullmatch('[a-f0-9]{32}', owner):
        raise ValueError('sealed boot/run identity required')
    if (set(originals) != set(hooks) or not isinstance(config,dict)
            or any(type(path) is not str or type(sha) is not str for path,sha in config.items())
            or set(firmware) != ds.FIRMWARE):
        raise ValueError('exact original/config/firmware scope required')
    config_text=''.join(sorted(sha+'  '+path+'\n' for path,sha in config.items()))
    config_hashes(config_text)
    q = shlex.quote
    def checks(items):
        body = ''
        for p, h in sorted(items.items()):
            if not re.fullmatch('[a-f0-9]{64}', h): raise ValueError('SHA64 required')
            body += '[ -f '+q(p)+' ] && [ ! -L '+q(p)+' ]\n'
            body += '[ "$(sha256sum '+q(p)+' | cut -d " " -f1)" = '+q(h)+' ]\n'
        return body
    common = '#!/bin/sh\nset -eu\numask 077\n[ "$(id -u)" = 0 ]\n'
    common += '[ "$(cat /proc/sys/kernel/hostname)" = '+hostname+' ]\n[ "$(cat /proc/sys/kernel/random/boot_id)" = '+q(boot)+' ]\n'
    common += '[ -d '+q(remote)+' ] && [ ! -L '+q(remote)+' ]\n[ "$('+ds.stat_command(remote,'%u:%a',kind='directory')+')" = 0:700 ]\n'
    common += checks({remote+'/owner': hashlib.sha256((owner+'\n').encode()).hexdigest()})
    common += '[ "$('+ds.stat_command(remote+'/owner','%u:%a:%h')+')" = 0:600:1 ]\n'
    # The reference producer hashes the full directory, not only managed core.
    # Reject extra symlinks/directories which its find -type f would omit.
    census='[ -d /etc/config ] && [ ! -L /etc/config ]\n'
    census+='[ -z "$(find /etc/config -mindepth 1 -maxdepth 1 ! -type f -print)" ]\n'
    census+='[ "$('+hp.SNAPSHOTS['config']+')" = '+q(config_text.rstrip('\n'))+' ]\n'
    common += census + checks({**config, **firmware}) + census
    common += 'lock='+q(remote+'/source.lock')+'\n[ ! -L "$lock" ]\nexec 9>"$lock"\n'+ds.bounded_lock()
    apply = common
    restore = common
    verify_original, verify_diagnostic = common, common
    # Pins are recorded BEFORE rename, so interruption after rename cannot leave
    # an unowned candidate that the independent watchdog is unable to restore.
    for index, name in enumerate(sorted(hooks)):
        row = originals[name]; path = '/'+name.split('/files/',1)[1]
        if row['sha256'] != hooks[name] or not re.fullmatch(r'[0-9]+:[0-9]+:[0-9]+:0:(644|755):1:[0-9]+', row['metadata']):
            raise ValueError('original metadata/hash unread')
        diag = variant['outputs'][name]['sha256']; old = remote+'/original-'+str(index)+'.uc'; new = remote+'/diagnostic-'+str(index)+'.uc'
        tmp = path+'.bm-receiver-'+owner; newpin = remote+'/candidate-'+str(index)+'.identity'; restoredpin=remote+'/restored-'+str(index)+'.identity'
        original_identity = ':'.join(row['metadata'].split(':')[:-1])
        # metadata identity omits file size only; body SHA and full size are checked separately.
        current = 'current="$('+metadata_command(path)+')"; current=${current%:*}\n'
        mixture = checks({old:row['sha256'],new:diag}) + current
        mixture += 'hash=$(sha256sum '+q(path)+' | cut -d " " -f1)\n'
        mixture += 'if [ "$hash" = '+q(row['sha256'])+' ]; then [ "$current" = '+q(original_identity)+' ] || { [ -f '+q(restoredpin)+' ] && [ ! -L '+q(restoredpin)+' ] && [ "$('+ds.stat_command(restoredpin,'%u:%a:%h')+')" = 0:600:1 ] && [ "$current" = "$(cat '+q(restoredpin)+')" ]; };\n'
        mixture += 'elif [ "$hash" = '+q(diag)+' ]; then [ -f '+q(newpin)+' ] && [ ! -L '+q(newpin)+' ] && [ "$('+ds.stat_command(newpin,'%u:%a:%h')+')" = 0:600:1 ] && [ "$current" = "$(cat '+q(newpin)+')" ]; else exit 1; fi\n'
        apply += checks({path:row['sha256'],old:row['sha256'],new:diag}) + current + '[ "$current" = '+q(original_identity)+' ]\n'
        apply += '[ ! -e '+q(tmp)+' ] && [ ! -L '+q(tmp)+' ]\n(set -C; cat '+q(new)+' > '+q(tmp)+')\nchmod '+row['metadata'].split(':')[4]+' '+q(tmp)+'\n'
        apply += 'identity="$('+metadata_command(tmp)+')"; identity=${identity%:*}\n(set -C; printf "%s\\n" "$identity" > '+q(newpin)+')\nsync\n'+checks({tmp:diag})+current+'[ "$current" = '+q(original_identity)+' ]\nmv '+q(tmp)+' '+q(path)+'\n'
        restore += mixture
        # Restore via an owned sibling and update its recorded identity before
        # rename; an idempotent subsequent restore can recognize this exact inode.
        restore_tmp=path+'.bm-receiver-restore-'+owner
        restore += 'if [ "$hash" != '+q(row['sha256'])+' ]; then\n[ ! -e '+q(restore_tmp)+' ] && [ ! -L '+q(restore_tmp)+' ]\n(set -C; cat '+q(old)+' > '+q(restore_tmp)+')\nchmod '+row['metadata'].split(':')[4]+' '+q(restore_tmp)+'\n'
        restore += 'identity="$('+metadata_command(restore_tmp)+')"; identity=${identity%:*}\n(set -C; printf "%s\\n" "$identity" > '+q(restoredpin)+')\nsync\nmv '+q(restore_tmp)+' '+q(path)+'\nfi\n'
        verify_original += checks({path:row['sha256']}) + current
        verify_original += '[ "$current" = '+q(original_identity)+' ] || { [ -f '+q(restoredpin)+' ] && [ ! -L '+q(restoredpin)+' ] && [ "$('+ds.stat_command(restoredpin,'%u:%a:%h')+')" = 0:600:1 ] && [ "$current" = "$(cat '+q(restoredpin)+')" ]; }\n'
        verify_diagnostic += checks({path:diag}) + current + '[ "$current" = "$(cat '+q(newpin)+')" ]\n'
    helper='/usr/share/ucode/bm/notify_receiver_trace.uc'; staged=remote+'/helper.uc'; helper_sha=variant['outputs'][HELPER]['sha256']; helperpin=remote+'/helper.identity'
    verify_original += '[ ! -e '+q(helper)+' ] && [ ! -L '+q(helper)+' ]\n'
    verify_diagnostic += checks({helper:helper_sha})+'[ "$('+metadata_command(helper)+')" = "$(cat '+q(helperpin)+')" ]\n'
    apply += checks({staged:helper_sha})+'[ ! -e '+q(helper)+' ] && [ ! -L '+q(helper)+' ]\n'
    helper_tmp=helper+'.bm-receiver-'+owner
    apply += '[ ! -e '+q(helper_tmp)+' ] && [ ! -L '+q(helper_tmp)+' ]\n(set -C; cat '+q(staged)+' > '+q(helper_tmp)+')\nchmod 644 '+q(helper_tmp)+'\n(set -C; '+metadata_command(helper_tmp)+' > '+q(helperpin)+')\nsync\nmv '+q(helper_tmp)+' '+q(helper)+'\n'
    restore += 'if [ -e '+q(helper)+' ] || [ -L '+q(helper)+' ]; then\n'+checks({helper:helper_sha})+'[ -f '+q(helperpin)+' ] && [ ! -L '+q(helperpin)+' ]\n[ "$('+metadata_command(helper)+')" = "$(cat '+q(helperpin)+')" ]\nrm '+q(helper)+'\nfi\n'
    restart = ''.join('PKG_UPGRADE=1 '+ds.timed_command(['/etc/init.d/'+s,'restart'],20000)+'\n' for s in services)
    apply += restart; restore += restart+'printf "%s\\n" module-restored-workload-unverified > '+q(remote+'/restore.state')+'\nsync\n'
    # Existing decision-session 1800-second source watchdog, no new cap.
    watchdog = '#!/bin/sh\nset -eu\numask 077\nexec 9>&-\n'+checks({remote+'/restore.sh':hashlib.sha256(restore.encode()).hexdigest()})
    watchdog += '[ "$(cat /proc/sys/kernel/random/boot_id)" = '+q(boot)+' ]\nstart=$(sed "s/.*) //" /proc/$$/stat | cut -d " " -f20)\n'
    watchdog += '(set -C; printf "%s %s %s\\n" "$$" "$start" '+q(owner)+' > '+q(remote+'/watchdog.identity')+')\ni=0\nwhile [ "$i" -lt 1800 ]; do\n'
    watchdog += 'if [ -f '+q(remote+'/watchdog.disarm')+' ] && [ ! -L '+q(remote+'/watchdog.disarm')+' ]; then [ "$(cat '+q(remote+'/watchdog.disarm')+')" = '+q(owner)+' ]; exit 0; fi\nsleep 1\ni=$((i+1))\ndone\nexec /bin/sh '+q(remote+'/restore.sh')+'\n'
    parts={'apply.sh':apply,'restore.sh':restore,'verify-original.sh':verify_original,'verify-diagnostic.sh':verify_diagnostic,'watchdog.sh':watchdog}
    ack = 'read pid start token < '+q(remote+'/watchdog.identity')+'\ncase "$pid:$start" in *[!0-9:]*|:*) exit 1;; esac\n[ "$token" = '+q(owner)+' ]\n'
    ack += '[ "$(sed "s/.*) //" /proc/$pid/stat | cut -d " " -f20)" = "$start" ]\n[ "$(tr "\\000" "\\n" < /proc/$pid/cmdline)" = "$(printf "/bin/sh\\n%s" '+q(remote+'/watchdog.sh')+')" ]\n'
    arm=common+checks({remote+'/watchdog.sh':hashlib.sha256(watchdog.encode()).hexdigest(),remote+'/restore.sh':hashlib.sha256(restore.encode()).hexdigest()})
    arm+='[ ! -e '+q(remote+'/watchdog.identity')+' ] && [ ! -L '+q(remote+'/watchdog.identity')+' ]\n(trap "" HUP; exec /bin/sh '+q(remote+'/watchdog.sh')+' </dev/null >'+q(remote+'/watchdog.log')+' 2>&1) &\nchild=$!\ni=0\nwhile [ "$i" -lt 3 ]; do\nif [ -f '+q(remote+'/watchdog.identity')+' ]; then\n'+ack+'[ "$pid" = "$child" ]\nprintf "%s %s\\n" "$pid" "$start"\nexit 0\nfi\nsleep 1\ni=$((i+1))\ndone\nexit 1\n'
    disarm=common+ack+'(set -C; printf "%s\\n" '+q(owner)+' > '+q(remote+'/watchdog.disarm')+')\ni=0\nwhile [ "$i" -lt 5 ]; do\n[ -e /proc/$pid/stat ] || exit 0\n'+ack+'sleep 1\ni=$((i+1))\ndone\nexit 1\n'
    parts.update({'arm.sh':arm,'disarm.sh':disarm})
    if any(len(v.encode()) > 256*1024 for v in parts.values()): raise ValueError('receiver scripts exceed bound')
    return parts


class ReceiverCapture:
    """Exact same-process collector admitted only by the explicit reconnect seam."""
    def __init__(self, session, *, passive=False):
        from notify_receiver_normal import OriginalReceiverWindow
        if type(session) not in (ReceiverWindow,OriginalReceiverWindow): raise ValueError('exact receiver owner required')
        if type(session) is OriginalReceiverWindow and passive is not True:raise ValueError('original receiver owner is passive only')
        if type(passive) is not bool:raise ValueError('explicit passive mode boolean required')
        self.passive=passive
        self.session=session; self.profile=session.profile; self.lease=session.lease
        self.deadline=min(session.deadline-RESTORE_RESERVE,time.monotonic()+INNER_SECONDS)
        self.row=None; self.leg={}; self.began=None

    def check(self, vm, label):
        if vm.profile != self.profile: raise ValueError('receiver leased profile differs')
        if time.monotonic() >= self.deadline: raise TimeoutError('receiver shared inner deadline')
        if getattr(self.session, 'critical_active', False):
            self.session.critical_guard(label)
            if time.monotonic() >= self.deadline: raise TimeoutError('receiver closing inner deadline')
            return
        self.session.guard(label); self.session.verify_modules('diagnostic')
        if time.monotonic() >= self.deadline: raise TimeoutError('receiver shared inner deadline')
        self.session.current_receivers()
        if time.monotonic() >= self.deadline: raise TimeoutError('receiver closing inner deadline')

    def bind(self, vm):
        if type(vm) is not LabSession or vm.profile != self.profile: raise ValueError('exact reconnect VM required')
        original_console=vm.console
        def run(label,command,data=b'',timeout=60,expected=0):
            if getattr(self.session,'critical_active',False) and label in ('down-1','up-1'):
                action=label.split('-')[0]
                canonical='ubus -t 15 call bm.pppoe action '+shlex.quote(json.dumps(dict(id='rig500',sections=[self.session.section],action=action)))
                if command!=canonical or data or getattr(self,'pending_action',None)!=action:raise ValueError('receiver exact typed WAN action envelope required')
                row=self.session.batch('action',phase=action,deadline=self.deadline)
                self.row.setdefault('actionReceipts',{})[action]=row
                self.leg[action+'-before']=row['actionBeforeMono']
                self.action_after=(action,row['actionAfterMono']);self.pending_action=None
                return SimpleNamespace(returncode=0,stdout=json.dumps(row['actionReply'],separators=(',',':')).encode(),stderr=b'')
            recovery=label.startswith(('recover','disarm','watchdog-exited','watchdog-pid'))
            value=self.session.command('leg-'+label,command,data=data,seconds=min(timeout,20),recovery=recovery,deadline=None if recovery else self.deadline)
            return SimpleNamespace(returncode=0,stdout=value,stderr=b'')
        def console(command,label,seconds=180,max_bytes=None,*,before_send=None):
            recovery=label.startswith('recover')
            remaining=min(seconds,self.session.remaining(recovery),float('inf') if recovery else self.deadline-time.monotonic())
            if remaining<=0: raise TimeoutError('receiver console deadline')
            def fence():
                self.session.guard('leg-console-final')
                if before_send is not None: before_send()
            return original_console(command,label,seconds=remaining,max_bytes=1024**2,before_send=fence)
        def save():
            # Every transport still retains bounded stdout/stderr immediately.
            # Only JSON publication is deferred until the critical span closes.
            if not getattr(self.session,'critical_active',False):self.session.publish(vm.out/'result.json',vm.report)
        vm.run=run;vm.console=console;vm.save=save

    def forwarding(self,argv,stdout,stderr,timeout,label):
        recovery=label.startswith('forwarding-recovered')
        self.session.guard('leg-forwarding-before')
        limit=min(timeout,self.session.remaining(recovery),float('inf') if recovery else self.deadline-time.monotonic())
        if limit<=0:raise TimeoutError('receiver forwarding shared deadline')
        # The existing owned workload runner supplies RIG_TARGET/RIG_MODE and
        # brackets the live raw directory as well as bounded pipes and children.
        host=hp.ReadCommands(stdout.parent,seconds=limit)
        io=hp.WorkloadIO(stdout.parent,self.session.report,self.session.save,host)
        io.deadline=min(io.deadline,time.monotonic()+limit);io.phase_deadline=io.deadline
        self.session.leg_children.append((io,host))
        result=io.execute(label,argv,seconds=limit,mode='maintenance',directory=stdout.parent)
        for dest,body in ((stdout,result.stdout),(stderr,result.stderr)):
            with dest.open('xb') as f:f.write(body);f.flush();os.fsync(f.fileno())
        self.session.artifact_budget();self.session.guard('leg-forwarding-after');return result.returncode

    def arm(self, vm, label):
        self.check(vm,label+'-arm')
        self.session.prepare_batch()
        self.began=time.monotonic()
        limit=min(self.deadline,self.began+2)
        row=self.session.batch('arm',deadline=limit)
        if time.monotonic()>=limit:raise TimeoutError('both receivers did not arm within existing2s')
        self.row=dict(complete=False,prepared=self.session.receivers,active=row['statuses'],armReceipt=row,leg=self.leg)
        self.session.report['receiverCapture']=self.row;self.session.save()

    def before_mutation(self,vm,label):
        if not getattr(self.session,'critical_active',False):self.check(vm,label+'-before-mutation')
        elif vm.profile!=self.profile:raise ValueError('receiver leased profile differs')
        statuses=(self.session.batch('check',deadline=self.deadline)['statuses']
                  if getattr(self.session,'critical_active',False) else self.session.statuses())
        if self.row is None or any(v.get('state')!='active' for v in statuses.values()): raise ValueError('both actual windows must still be active before down')

    def boundary(self,vm,phase):
        if phase not in ('down-before','down-after','up-before','up-after') or phase in self.leg: raise ValueError('WAN leg boundary duplicate/unknown')
        if getattr(self.session,'critical_active',False):
            ordered=('down-before','down-after','up-before','up-after')
            if len(self.leg)>=4 or ordered[len(self.leg)]!=phase or phase in self.row.get('preActionReceipts',{}):raise ValueError('receiver WAN boundary order/duplicate')
            if vm.profile!=self.profile:raise ValueError('receiver leased profile differs')
            if phase.endswith('before'):
                row=self.session.batch('boundary',phase=phase,deadline=self.deadline)
                self.row.setdefault('preActionReceipts',{})[phase]=row
                self.pending_action=phase.split('-')[0];return
            action=phase.split('-')[0]
            if getattr(self,'action_after',None) is None or self.action_after[0]!=action:raise ValueError('receiver action closing boundary missing')
            stamp=self.action_after[1];self.action_after=None
        else:
            self.check(vm,'leg-'+phase)
            raw=self.session.command('mono-'+phase,"/usr/bin/ucode -e 'printf(\"%J\\n\",clock(true));'",deadline=self.deadline)
            stamp=decode(raw)
            if phase.endswith('before') and any(v.get('state')!='active' for v in self.session.statuses().values()): raise ValueError('WAN mutation outside receiver window')
        mono(stamp)
        if self.leg and mono(stamp)<max(mono(one) for one in self.leg.values()):raise ValueError('WAN leg boundary clock went backwards')
        self.leg[phase]=stamp

    def finish(self,vm,label):
        primary=None
        try:
            if self.began is None: raise ValueError('receiver never armed')
            end=min(self.deadline,self.began+15)
            while time.monotonic()<end:
                statuses=(self.session.batch('status',deadline=end)['statuses']
                          if getattr(self.session,'critical_active',False) else self.session.statuses())
                if all(v.get('state')=='window-end' for v in statuses.values()): break
                if any(v.get('state') not in ('prepared','active','window-end') for v in statuses.values()): raise ValueError('actual receiver capture failed')
                time.sleep(.1)
            else: raise TimeoutError('receiver footer deadline')
            if getattr(self.session,'critical_active',False):self.session.close_critical()
            self.check(vm,label+'-closing');proofs={};total=records=0
            for role,gen in self.session.receivers.items():
                stem=self.session.stem(role,gen)
                raw,pin=self.session.remote_file(stem+'.jsonl',getattr(self.session,'capture_limits',LIMITS)['bytes'])
                self.check(vm,label+'-raw-transfer-final')
                status_raw,status_pin=self.session.remote_file(stem+'.status.json',16384)
                self.check(vm,label+'-status-transfer-final')
                proof=analyze(raw,status_raw,self.session.owner,self.session.pins,gen,**({'limits':self.session.capture_limits} if hasattr(self.session,'capture_limits') else {}))
                if not self.passive:proof['selectedLegFolds']=controlled_folds(raw,role,self.session.section)
                self.check(vm,label+'-parsed-proof-final')
                status=decode(status_raw);total+=len(raw);records+=status['attempted']+2
                proofs[role]=dict(proof=proof,status=status,raw=pin,statusRaw=status_pin)
            if total>LIMITS['bytes'] or records>LIMITS['records']: raise ValueError('combined receiver capture exceeds existing cap')
            overlap=coverage(proofs,self.leg) if not self.passive else dict(passive=True,beginNs=max(mono(v['status']['beganMono']) for v in proofs.values()),endNs=min(mono(v['status']['endedMono']) for v in proofs.values()),bothWindowsCoverLeg=False)
            if self.passive and (self.leg or overlap['endNs']<=overlap['beginNs']):raise ValueError('actual passive receiver windows/leg differ')
            self.check(vm,label+'-proof-final')
            self.row.update(proofs=proofs,overlap=overlap,complete=True)
            self.session.save();self.check(vm,label+'-publication-final');return self.row
        except (Exception,KeyboardInterrupt) as error:
            primary=error
            if getattr(self.session,'critical_active',False):
                try:self.session.close_critical()
                except (Exception,KeyboardInterrupt) as closure:primary.add_note('receiver critical closure: '+str(closure))
            if self.row is None: self.row=dict(complete=False,leg=self.leg)
            self.row.update(complete=False,error=type(error).__name__+': '+str(error))
            self.session.report['receiverCapture']=self.row
            try:self.session.save()
            except Exception as publication:primary.add_note('receiver publication: '+str(publication))
            raise


class ReadOnlyTrial:
    def __init__(self,window,report):
        self.window=window;self.descriptor=window.loaded['descriptor'];self.capture=hp.peer_capture(pathlib.Path(window.profile['rigRoot']))
        report['activePeer']=window.loaded['report']['activePeer']
    def guard(self):self.window.guard('functional-guard')


class ReceiverWindow:
    def __init__(self,profile,loaded,wire_pin,source,manifest_sha,out,report,lease):
        self.profile,self.loaded,self.wire_pin,self.out,self.report,self.lease=profile,loaded,wire_pin,pathlib.Path(out),report,lease
        self.vm=LabSession(profile,self.out,report);self.guard_peer=PeerProfileGuard(self.vm,loaded,lease)
        self.deadline=time.monotonic()+OUTER_SECONDS;self.owner=uuid.uuid4().hex;self.boot=loaded['descriptor']['guestBootId'];self.tools=source_hashes()
        self.source=pathlib.Path(source);self.manifest_sha=manifest_sha;self.manifest_pin=read_file(self.source.parent/'source-hashes.json',8<<20)[1]
        if self.manifest_pin['sha256']!=manifest_sha:raise ValueError('source manifest differs')
        self.root=root_path(self.vm.remote+'/notify-receiver');self.originals={};self.receivers={};self.functions=[];self.leg_children=[];self.commands=[];self.counter=0;self.armed=False;self.restore_needed=False
        self.variant=build(source,self.out/'variant',manifest_sha,receiver_root=self.root)
        self.generated_pins={name:read_file(self.out/'variant/source'/name,1<<20)[1] for name in self.variant['outputs']}
        self.pins=dict(base=manifest_sha,variant=self.variant['variantSha256'],template=self.variant['templateSha256'])
        self.report.update(mappingPolicy=copy.deepcopy(loaded['descriptor'].get('mappingPolicy',hp.strict_context())),mappingPolicyWitness=copy.deepcopy(loaded['descriptor'].get('mappingPolicyWitness')),tools=self.tools,variant=self.variant,generatedPins=self.generated_pins,receiverCommands=self.commands,receiverRoot=self.root,runId=self.owner,acceptance=False,liveReady=False,measurementComplete=False,metrics=dict(sourcePublished=None,brokerForwarded=None,deliveryDrop=None,globalBacklog=None,sourceToCallbackLatency=None))

    @contextlib.contextmanager
    def timing(self,label):
        rows=self.report.setdefault('hostMonotonicCheckpoints',[])
        if len(rows)>=8192:raise ValueError('receiver host checkpoint cap')
        row=dict(label=label,beganMonoNs=time.monotonic_ns(),endedMonoNs=None,elapsedNs=None,error=None)
        rows.append(row)
        primary=None
        try:yield
        except BaseException as error:
            primary=error
            row['error']=type(error).__name__+': '+str(error)[:256];raise
        finally:
            try:
                row['endedMonoNs']=time.monotonic_ns()
                elapsed=row['endedMonoNs']-row['beganMonoNs']
                if elapsed<0:raise ValueError('receiver host checkpoint clock backwards')
                row['elapsedNs']=elapsed
            except BaseException as clock_error:
                row['elapsedNs']=None
                row['clockError']=type(clock_error).__name__+': '+str(clock_error)[:256]
                if primary is not None:primary.add_note('receiver host checkpoint clock: '+row['clockError'])
                else:
                    row['error']=row['clockError'];raise

    def save(self):
        self.publish(self.out/'result.json',self.report)

    def publish(self,path,value):
        with self.timing('save'):
            if getattr(self,'critical_active',False):return
            # Bound encoded expansion and the atomic temporary file BEFORE
            # publication; no incomplete size is converted into zero.
            encoded=len(json.dumps(value,indent=2,ensure_ascii=False,allow_nan=False).encode())+1
            if encoded*2>MAX_ARTIFACT:raise ValueError('receiver report encoded artifact cap')
            inventory=self.artifact_budget()
            # Existing result plus temporary replacement remain charged; the
            # conservative double body reservation also covers encoding growth
            # from this save/inventory pair's bounded checkpoint fields.
            if inventory['files']+2>8192 or inventory['bytes']+2*(encoded+4096)>MAX_ARTIFACT:raise ValueError('receiver report combined artifact cap')
            hp.save_report(path,value)
    def remaining(self,recovery=False):
        value=self.deadline-time.monotonic()-(0 if recovery else RESTORE_RESERVE)
        if value<=0:raise TimeoutError('receiver outer deadline/restore reserve')
        return value

    def guard(self,label):
        with self.timing('guard-'+label):
            if getattr(self,'recovery_guard_active',False):self.recovery_guard(label)
            else:self._full_guard(label)

    def _full_guard(self,label):
        verify_target_lock(self.profile,self.lease)
        if source_hashes()!=self.tools or read_file(self.manifest_pin['path'],8<<20)[1]!=self.manifest_pin or read_file(self.wire_pin['path'],hp.WORKLOAD_BYTES)[1]!=self.wire_pin:raise ValueError('receiver tools/source/ACK changed')
        self.guard_peer.verify(label)
        for pin in self.variant['inputPins']:
            if read_pin(pin['path'])[1]!=pin:raise ValueError('receiver variant inputs changed')
        # All generated bodies, including the run-root helper, remain immutable.
        for name,pin in self.generated_pins.items():
            if read_file(pin['path'],1<<20)[1]!=pin or pin['sha256']!=self.variant['outputs'][name]['sha256']:raise ValueError('receiver generated source changed')

    def artifact_budget(self):
        with self.timing('inventory'):return self._artifact_inventory()

    def _artifact_inventory(self):
        count=total=0
        for p in self.out.rglob('*'):
            count+=1
            if count>8192 or p.is_symlink():raise ValueError('receiver artifact inventory redirected/overbound')
            if p.is_file():total+=p.stat().st_size
            elif not p.is_dir():raise ValueError('receiver artifact not regular')
            if total>MAX_ARTIFACT:raise ValueError('existing diagnostic artifact ceiling')
        return dict(files=count,bytes=total)

    def prepare_batch(self):
        """Full source/workload/module preparation is outside the 2s arm span."""
        from notify_receiver_batch import render, source_closure
        if getattr(self,'critical_active',False):raise ValueError('receiver critical span already active')
        self.guard('batch-prepare');self.verify_modules('diagnostic');self.current_receivers()
        files=[]
        for path in [self.vm.remote+'/owner',self.root+'/control.json',
                     *('/'+name.split('/files/',1)[1] for name in self.variant['outputs']),
                     *self.report['installedRuntimeBefore']]:
            pin=self.remote_record(path)
            if path==self.vm.remote+'/owner' and pin['sha256']!=hp.sha_bytes((self.owner+'\n').encode()):raise ValueError('receiver batch owner token changed')
            if path==self.root+'/control.json':
                control=dict(schema=1,runId=self.owner,bootId=self.boot,baseSha256=self.manifest_sha,variantSha256=self.variant['variantSha256'],templateSha256=self.variant['templateSha256'])
                if pin['sha256']!=hp.sha_bytes(json.dumps(control,separators=(',',':')).encode()):raise ValueError('receiver batch control source/run changed')
            for name,output in self.variant['outputs'].items():
                if path=='/'+name.split('/files/',1)[1] and pin['sha256']!=output['sha256']:raise ValueError('receiver batch diagnostic module hash changed')
            if path in self.report['installedRuntimeBefore'] and pin['sha256']!=self.report['installedRuntimeBefore'][path]:raise ValueError('receiver runtime changed before batch')
            files.append(pin)
        sinks={role:self.remote_record(self.stem(role,gen)+'.jsonl') for role,gen in self.receivers.items()}
        self.batch_spec=copy.deepcopy(dict(schema=1,root=self.root,bootId=self.boot,runId=self.owner,pins=self.pins,generations=self.receivers,files=files,section=self.section,sinks=sinks))
        if hasattr(self,'fixed_processes'):
            self.batch_spec.update(limits=self.capture_limits,fixedProcesses=self.fixed_processes)
        script=render(self.batch_spec);self.batch_path=self.vm.remote+'/receiver-batch.uc'
        self.put(self.batch_path,script);self.batch_pin=self.remote_record(self.batch_path)
        if self.batch_pin['sha256']!=hp.sha_bytes(script):raise ValueError('receiver batch script changed')
        self.critical_sources=source_closure(self.tools)
        if any(pin['sha256']!=self.tools[name] for name,pin in self.critical_sources.items()):raise ValueError('receiver critical source changed')
        self.guard('batch-prepared');self.artifact_budget();self.save()
        self.critical_budget=self.artifact_budget()
        self.critical_paths={str(p) for p in self.out.rglob('*')}
        self.critical_new_files=set()
        self.report['criticalSourceScope']=dict(names=sorted(self.critical_sources),
            scope='Conservative static executed/import/runpy/fixed-subprocess source closure; full tool/source/artifact opening/closing/final checks remain separate sequential brackets, not atomic filesystem proof')
        self.critical_active=True

    def critical_guard(self,label):
        with self.timing('critical-guard-'+label):
            verify_target_lock(self.profile,self.lease)
            for name,pin in self.critical_sources.items():
                if read_file(pin['path'],4<<20)[1]!=pin:raise ValueError('receiver critical executed source changed: '+name)
            if read_file(self.manifest_pin['path'],8<<20)[1]!=self.manifest_pin or read_file(self.wire_pin['path'],hp.WORKLOAD_BYTES)[1]!=self.wire_pin:raise ValueError('receiver critical source/ACK changed')
            for pin in self.variant['inputPins']:
                if read_pin(pin['path'])[1]!=pin:raise ValueError('receiver critical variant inputs changed')
            for name,pin in self.generated_pins.items():
                if read_file(pin['path'],1<<20)[1]!=pin or pin['sha256']!=self.variant['outputs'][name]['sha256']:raise ValueError('receiver critical generated source changed')
            # Existing exact host/QEMU/peer/config/module/slot/backup/lease
            # guard remains; the guest boot and receivers are checked together
            # by the owned batch instead of another independent SSH roundtrip.
            self.guard_peer.verify_host(label)

    def batch(self,mode,*,phase=None,deadline):
        from notify_receiver_batch import receipt, PHASES, MAX_RECEIPT
        valid_phase=(phase in PHASES if mode=='boundary' else phase in ('down','up') if mode=='action' else phase is None)
        if not getattr(self,'critical_active',False) or mode not in ('arm','check','boundary','status','action') or not valid_phase:raise ValueError('exact owned receiver batch mode required')
        self.critical_guard('batch-'+mode)
        nonce=uuid.uuid4().hex
        request=json.dumps(dict(mode=mode,nonce=nonce,phase=phase),separators=(',',':')).encode()
        # The only executable is the hash/identity-pinned staged batch. Request
        # fields cannot contain commands, paths, PID or source overrides.
        command='set -eu; [ "$('+metadata_command(self.batch_path)+')" = '+shlex.quote(self.batch_pin['metadata'])+' ]; [ "$(sha256sum '+shlex.quote(self.batch_path)+' | cut -d " " -f1)" = '+self.batch_pin['sha256']+' ]; /usr/bin/ucode '+shlex.quote(self.batch_path)
        with self.timing('batched-SSH-'+mode):
            raw=self.command('receiver-batch-'+mode,command,data=request,seconds=2 if mode=='arm' else 20,deadline=deadline,stdout_cap=MAX_RECEIPT)
        row=receipt(raw,self.batch_spec,mode,nonce,phase)
        if time.monotonic()>=deadline:raise TimeoutError('receiver batch host shared deadline')
        return row

    def close_critical(self):
        # Turn off deferral even if the final inventory/source fence fails;
        # callers retain the first failure and run the original finally restore.
        self.critical_active=False
        closing=None
        try:
            from topology_owned_boot import OriginalPeerIdentityGuard
            if isinstance(self.guard_peer,OriginalPeerIdentityGuard):
                if self.guard_peer.vm is not self.vm or self.vm.out!=self.out:
                    raise ValueError('receiver closing boot producer differs')
                body=(self.guard_peer.initial_boot+'\n').encode('ascii')
                if len(body)!=37 or re.fullmatch(rb'[0-9a-f-]{36}\n',body) is None:
                    raise ValueError('receiver closing boot expected identity unread')
                paths=self.vm.evidence_paths('critical-closing-boot')
                if any(p.exists() or p.is_symlink() for p in paths.values()):
                    raise ValueError('receiver closing boot artifact already exists')
                self.critical_budget['files']+=2;self.critical_budget['bytes']+=len(body)
                if self.critical_budget['files']>8192 or self.critical_budget['bytes']>MAX_ARTIFACT:
                    raise ValueError('receiver critical artifact reservation exceeds existing cap')
                self.critical_new_files.update(str(p) for p in paths.values())
                closing=(paths,body,len(self.vm.report['runs']))
            self.guard('critical-closing')
            if closing is not None:
                paths,body,index=closing
                if len(self.vm.report['runs'])!=index+1:
                    raise ValueError('receiver closing boot producer run count changed')
                row=self.vm.report['runs'][index]
                if (row.get('label')!='critical-closing-boot' or row.get('file')!=paths['stdout'].name.removesuffix('.stdout')
                        or type(row.get('exit')) is not int or row['exit']!=0):
                    raise ValueError('receiver closing boot producer receipt changed')
                closing_pins={}
                for channel,expected in (('stdout',body),('stderr',b'')):
                    actual,pin=read_file(paths[channel],max(1,len(expected)))
                    if actual!=expected or row.get(channel+'Sha256')!=pin['sha256']:
                        raise ValueError('receiver closing boot artifact changed')
                    closing_pins[channel]=pin
        except (Exception,KeyboardInterrupt) as primary:
            self.report['criticalClosingError']=type(primary).__name__+': '+str(primary)
            try:
                # Only unrelated full-tool inventory drift can enter the narrow
                # recovery route. Rehash every executed/import/fixed-script pin
                # first; source/identity/ACK drift here refuses foreground use.
                if source_hashes()==self.tools:raise ValueError('closing failure is not unrelated full-tool source drift')
                self.critical_guard('critical-closing-executed-source')
                self.report['criticalUnrelatedSourceDrift']=True
            except (Exception,KeyboardInterrupt) as refusal:
                self.report['criticalRecoveryRefused']=type(refusal).__name__+': '+str(refusal)
                self.report['criticalIndependentRecoveryScope']='Foreground source/identity fence refused; independent pinned source watchdog remains responsible; original workload is not claimed restored'
                primary.add_note('receiver prepared recovery refused: '+str(refusal))
            raise
        actual={str(p) for p in self.out.rglob('*')}
        if actual-(self.critical_paths|self.critical_new_files):raise ValueError('receiver critical artifact untracked new path')
        if self.critical_paths-actual:raise ValueError('receiver critical artifact disappeared')
        self.artifact_budget()
        if closing is not None:
            for channel,pin in closing_pins.items():
                if read_file(pin['path'],max(1,pin['bytes']))[1]!=pin:
                    raise ValueError('receiver closing boot artifact identity changed')
        self.save()

    def recovery_guard(self,label):
        """Prepared closure may restore after unrelated census drift; never pass."""
        if self.report.get('criticalUnrelatedSourceDrift') is not True or self.report.get('criticalRecoveryRefused'):
            raise ValueError('receiver prepared recovery unavailable')
        self.critical_guard(label+'-prepared-closure')
        self.guard_peer.verify(label+'-recovery-boot')
        # The control, owner and runtime pins must still match; five owned
        # module identities are checked by the original restore/verify scripts.
        self.prepared_remote_guard(label)

    def prepared_remote_guard(self,label):
        paths={self.vm.remote+'/owner',self.root+'/control.json',*self.report['installedRuntimeBefore']}
        for pin in self.batch_spec['files']:
            if pin['path'] in paths and self.remote_record(pin['path'],recovery=True)!=pin:
                raise ValueError('receiver prepared recovery control/runtime changed')
        if label in ('source-restore-before','source-restore-final'):
            self.current_receivers(recovery=True)

    def command(self,label,command,*,data=None,seconds=20,recovery=False,deadline=None,stdout_cap=2<<20):
        timeout=min(seconds,self.remaining(recovery),float('inf') if deadline is None else deadline-time.monotonic())
        if not math.isfinite(timeout) or timeout<=0:raise TimeoutError('receiver command shared deadline')
        if type(stdout_cap) is not int or not 0<stdout_cap<=2<<20:raise ValueError('receiver stdout cap')
        critical=getattr(self,'critical_active',False)
        if critical:
            # Charge both channels including cap+1 retained failure prefixes
            # before the child writes; unknown/partial output keeps this charge.
            self.critical_budget['files']+=2
            self.critical_budget['bytes']+=stdout_cap+16384+2
            if self.critical_budget['files']>8192 or self.critical_budget['bytes']>MAX_ARTIFACT:raise ValueError('receiver critical artifact reservation exceeds existing cap')
            stem=str(self.counter+1)+'-'+label[:70]
            self.critical_new_files.update(str(self.out/(stem+'.'+channel)) for channel in ('stdout','stderr'))
        else:self.artifact_budget()
        self.counter+=1;row={};self.commands.append(row)
        value=ds.bounded_command([*self.vm.ssh,command],timeout=timeout,stdout_cap=stdout_cap,stderr_cap=16384,input_bytes=data,record=row,out_dir=self.out,label=str(self.counter)+'-'+label[:70])
        self.report['receiverCommands']=self.commands
        if value['stderr'] and re.fullmatch(rb'(bm-decision-command rc=0\n)+',value['stderr']) is None:raise ValueError('receiver transport stderr unread')
        if row.get('remoteDescendantsUnknown'):raise ValueError('receiver remote child closure unknown')
        if not critical:self.artifact_budget()
        self.save();return value['stdout']

    def put(self,path,body):
        with self.timing('put'):return self._put(path,body)

    def _put(self,path,body):
        if (not path.startswith(self.vm.remote+'/') or '..' in path.split('/')
                or re.fullmatch(r'[a-zA-Z0-9_./-]+',path) is None):
            raise ValueError('owned staging path required')
        if len(body)>256*1024:raise ValueError('staging body cap')
        parents=[self.vm.remote];parts=path[len(self.vm.remote)+1:].split('/')[:-1]
        for part in parts:parents.append(parents[-1]+'/'+part)
        guard='set -eu; umask 077;\n'
        for parent in parents:
            guard+='[ -d '+shlex.quote(parent)+' ] && [ ! -L '+shlex.quote(parent)+' ]\n[ "$('+ds.stat_command(parent,'%u:%a',kind='directory')+')" = 0:700 ]\n'
        self.command('put',guard+'(set -C; cat > '+shlex.quote(path)+'); test "$(sha256sum '+shlex.quote(path)+' | cut -d " " -f1)" = '+hp.sha_bytes(body),data=body)

    def remote_record(self,path,recovery=False):
        raw=self.command('record',metadata_command(path)+' && sha256sum '+shlex.quote(path),recovery=recovery)
        lines=raw.decode('ascii').splitlines()
        if len(lines)!=2 or not re.fullmatch(r'[0-9]+:[0-9]+:[0-9]+:0:(600|644|755):1:[0-9]+',lines[0]) or lines[1]!=lines[1][:64]+'  '+path or not re.fullmatch('[a-f0-9]{64}',lines[1][:64]):raise ValueError('remote file pin unread')
        return dict(path=path,sha256=lines[1][:64],metadata=lines[0],bytes=int(lines[0].split(':')[-1]))

    def remote_file(self,path,cap,recovery=False):
        pin=self.remote_record(path,recovery)
        if pin['bytes']>cap:raise ValueError('remote raw file cap')
        body=bytearray()
        for offset in range(0,pin['bytes'],65536):
            block=self.command('chunk','dd if='+shlex.quote(path)+' bs=65536 skip='+str(offset//65536)+' count=1 2>/dev/null',recovery=recovery)
            if len(block)!=min(65536,pin['bytes']-offset):raise ValueError('raw file short/growing transfer')
            body.extend(block)
        if self.remote_record(path,recovery)!=pin or hp.sha_bytes(body)!=pin['sha256']:raise ValueError('raw file closing identity/body drift')
        dest=self.out/('retained-'+str(self.counter)+'.raw')
        with dest.open('xb') as f:f.write(body);f.flush();os.fsync(f.fileno())
        return bytes(body),dict(remote=pin,local=read_file(dest,cap)[1])

    def stem(self,role,gen):
        generation(gen,role,self.boot)
        return self.root+'/'+role+'-'+str(gen['pid'])+'-'+gen['startTicks']

    def statuses(self):
        with self.timing('status'):
            return {role:status_context(decode(self.remote_file(self.stem(role,gen)+'.status.json',16384)[0]),role,self.boot,self.owner,self.pins,limits=getattr(self,'capture_limits',None)) for role,gen in self.receivers.items()}

    def current_receivers(self,recovery=False):
        for role,gen in self.receivers.items():
            generation(gen,role,self.boot)
            pid=str(gen['pid']);expected=' '.join(gen['argv'][:-1])
            self.command('generation','set -eu; test "$(sed "s/.*) //" /proc/'+pid+'/stat | cut -d " " -f20)" = '+shlex.quote(gen['startTicks'])+'; test "$(tr "\\000" " " < /proc/'+pid+'/cmdline)" = '+shlex.quote(expected+' '),**({'recovery':True} if recovery else {}))

    def receiver_census(self,state):
        actual=identities(state['daemons'])
        for role,gen in self.receivers.items():
            expected=actual[ROLES[role]]
            if expected!=('/proc/'+str(gen['pid']),int(gen['startTicks'])):
                raise ValueError('prepared receiver differs from full current daemon census')
        self.current_receivers()

    def verify_modules(self,which,recovery=False):
        self.run_script('verify-'+which+'.sh',recovery=recovery)

    def script_fence(self):
        parts=['set -eu']
        for name,sha in self.script_pins.items():
            path=self.vm.remote+'/'+name
            parts.extend(['[ "$('+ds.stat_command(path,'%u:%a:%h')+')" = 0:600:1 ]','[ "$(sha256sum '+shlex.quote(path)+' | cut -d " " -f1)" = '+sha+' ]'])
        return '\n'.join(parts)+'\n'

    def run_script(self,name,*,recovery=False,seconds=20):
        if name not in self.script_pins:raise ValueError('exact staged script required')
        return self.command('script-'+name,self.script_fence()+'/bin/sh '+self.vm.remote+'/'+name,recovery=recovery,seconds=seconds)

    def functional(self,label,reference,recovery=False):
        directory=self.out/label;directory.mkdir(mode=0o700);report=dict(mappingPolicy=self.report['mappingPolicy'],mappingPolicyWitness=self.report['mappingPolicyWitness'])
        save=lambda:self.publish(directory/'result.json',report)
        vm=hp.BoundedConsole(self.profile,directory,report);host=hp.ReadCommands(directory,seconds=min(900,self.remaining(recovery)))
        workload=hp.FunctionalWorkload(self.profile,vm,report,save,host,self.lease,reference,self.wire_pin)
        workload.io.deadline=min(workload.io.deadline,self.deadline-(0 if recovery else RESTORE_RESERVE));workload.trial=ReadOnlyTrial(self,report)
        self.functions.append((workload,host,report));self.guard(label+'-before')
        state=workload.state('before',reference,60,reserve=0);workload.baseline=state;workload.flows('before',reserve=0)
        self.guard(label+'-after');save();self.report[label]=read_file(directory/'result.json',hp.WORKLOAD_BYTES)[1]
        # Consumer reads only a full actual AFTER-flow state, never a projected observation.
        after=hp.pinned_workload_json(report['workload']['before-after-flows']['state']['path'],report['workload']['before-after-flows']['state']['sha256'])[0]
        flow=report['workload']['beforeForwarding']['raw'];raw=hp.pinned_workload_json(flow['path'],flow['sha256'])[0]
        report['receiverTrafficClosure']=dict(forwarding=forwarding_proof(raw,state,dict(path=self.wire_pin['path'],sha256=self.wire_pin['sha256'])),
            afterTraffic=traffic_proof(state,after,mapping_policy=self.report['mappingPolicy']))
        save();self.report[label]=read_file(directory/'result.json',hp.WORKLOAD_BYTES)[1]
        self.artifact_budget();return after

    def stage(self,original):
        # Validate both complete inventories before any staging side effect.
        config_text=original['snapshot']['config']
        configs=config_hashes(config_text)
        firmware=snapshot_hashes(original['snapshot']['firmware'],ds.FIRMWARE)
        self.report['sourceConfigSnapshot']=dict(bytes=len(config_text.encode('ascii')),
            sha256=hp.sha_bytes(config_text.encode('ascii')),hashes=copy.deepcopy(configs))
        self.guard('source-stage');q=shlex.quote
        self.command('mkdir','set -eu; umask 077; mkdir '+q(self.vm.remote)+'; mkdir '+q(self.root))
        self.put(self.vm.remote+'/owner',(self.owner+'\n').encode())
        for i,name in enumerate(sorted(HOOKS)):
            path='/'+name.split('/files/',1)[1];body,pin=self.remote_file(path,1<<20)
            if pin['remote']['sha256']!=HOOKS[name]:raise ValueError('installed original source mismatch')
            self.originals[name]=pin['remote'];self.put(self.vm.remote+'/original-'+str(i)+'.uc',body)
            self.put(self.vm.remote+'/diagnostic-'+str(i)+'.uc',read_file(self.out/'variant/source'/name,1<<20)[0])
        helper='/usr/share/ucode/bm/notify_receiver_trace.uc'
        self.command('helper-absent','test ! -e '+helper+' && test ! -L '+helper)
        self.put(self.vm.remote+'/helper.uc',read_file(self.out/'variant/source'/HELPER,1<<20)[0])
        control=dict(schema=1,runId=self.owner,bootId=self.boot,baseSha256=self.manifest_sha,variantSha256=self.variant['variantSha256'],templateSha256=self.variant['templateSha256'])
        self.put(self.root+'/control.json',json.dumps(control,separators=(',',':')).encode())
        self.parts=scripts(self.vm.remote,self.boot,self.owner,self.originals,self.variant,configs,firmware)
        self.script_pins={n:hp.sha_bytes(v.encode()) for n,v in self.parts.items()}
        for name,body in self.parts.items():self.put(self.vm.remote+'/'+name,body.encode())
        self.command('syntax',' && '.join('sh -n '+q(self.vm.remote+'/'+n) for n in self.parts))
        # Exported libraries must be imported by a compile-only entrypoint.
        # Compile their complete staged bodies without executing module code.
        self.command('compile-library','umask 077; mkdir '+q(self.vm.remote+'/compile-libs')+' && mkdir '+q(self.vm.remote+'/compile-libs/bm'))
        self.put(self.vm.remote+'/compile-libs/bm/notify_receiver_trace.uc',read_file(self.out/'variant/source'/HELPER,1<<20)[0])
        compiler='/usr/bin/ucode -L '+q(self.vm.remote+'/compile-libs/*.uc')+' -c -o '
        for i,name in enumerate(sorted(HOOKS)):
            entry=self.vm.remote+'/compile-entry-'+str(i)+'.uc'
            self.put(entry,("import * as diagnostic from "+json.dumps(self.vm.remote+'/diagnostic-'+str(i)+'.uc')+";\n").encode())
            self.command('ucode-syntax-'+str(i),compiler+q(self.vm.remote+'/compile-'+str(i)+'.ucb')+' '+q(entry))
        entry=self.vm.remote+'/compile-entry-helper.uc'
        self.put(entry,("import * as diagnostic from "+json.dumps(self.vm.remote+'/helper.uc')+";\n").encode())
        self.command('ucode-helper-syntax',compiler+q(self.vm.remote+'/compile-helper.ucb')+' '+q(entry))
        self.verify_modules('original');self.guard('watchdog-before')
        self.armed=True;self.report['sourceWatchdog']=dict(armed=True,ack=None,seconds=1800,scriptHashes=self.script_pins,stopped=False)
        raw=self.run_script('arm.sh')
        if not re.fullmatch(rb'[1-9][0-9]* [0-9]+\n',raw):raise ValueError('exact source watchdog ACK unread')
        self.report['sourceWatchdog']['ack']=raw.decode().strip()
        self.guard('diagnostic-final');self.restore_needed=True;self.run_script('apply.sh',seconds=60)
        self.verify_modules('diagnostic')

    def prepared(self):
        # Source-derived exact filenames are read from finite ls output. No glob
        # selection by newest PID or accepting a receiver from another run.
        end=min(self.deadline-RESTORE_RESERVE,time.monotonic()+60)
        while time.monotonic()<end:
            raw=self.command('prepared-list','find '+shlex.quote(self.root)+' -maxdepth 1 -type f -name "*.status.json" -print')
            paths=raw.decode('ascii').splitlines()
            if len(paths)>2:raise ValueError('extra receiver generation/census')
            found={}
            for path in paths:
                if not re.fullmatch(re.escape(self.root)+r'/(pppoe|wanbind)-[1-9][0-9]*-[0-9]+\.status\.json',path):raise ValueError('receiver status path differs')
                status=decode(self.remote_file(path,16384)[0]);gen=status.get('generation');role=gen.get('role') if isinstance(gen,dict) else None
                if role not in ROLES or role in found:raise ValueError('duplicate/unknown receiver role')
                status_context(status,role,self.boot,self.owner,self.pins,limits=getattr(self,'capture_limits',None))
                if self.stem(role,gen)+'.status.json'!=path or status.get('state')!='prepared' or not _exact(status.get('pins'),self.pins) or status.get('runId')!=self.owner:raise ValueError('receiver prepared source/run/generation differs')
                found[role]=gen
            if set(found)==set(ROLES):self.receivers=found;self.current_receivers();return
            time.sleep(.1)
        raise TimeoutError('both actual receivers were not prepared')

    def close(self,original):
        self.critical_active=False
        self.recovery_guard_active=self.report.get('criticalUnrelatedSourceDrift') is True and not self.report.get('criticalRecoveryRefused')
        try:return self._close_original(original)
        finally:self.recovery_guard_active=False

    def restore_guard(self,label):
        self.guard(label)
        if not hasattr(self,'batch_spec') or getattr(self,'recovery_guard_active',False):return
        try:self.prepared_remote_guard(label)
        except (Exception,KeyboardInterrupt) as refusal:
            self.report['criticalRecoveryRefused']=type(refusal).__name__+': '+str(refusal)
            self.report['criticalIndependentRecoveryScope']='Prepared generation/control/runtime fence refused; independent pinned source watchdog remains responsible; original workload is not claimed restored'
            raise

    def _close_original(self,original):
        failures=[]
        if self.armed and not self.restore_needed:
            try:self.verify_modules('original',recovery=True);self.report['moduleRestored']=True
            except (Exception,KeyboardInterrupt) as error:failures.append('unmodified source closure: '+str(error))
        if self.restore_needed:
            try:
                self.restore_guard('source-restore-before')
                command='echo '+shlex.quote(self.script_pins['restore.sh']+'  '+self.vm.remote+'/restore.sh')+' | sha256sum -c - >/dev/null &&\n/bin/sh '+self.vm.remote+'/restore.sh'
                self.vm.console(command,'receiver-original-restore',seconds=min(60,self.remaining(True)),max_bytes=1<<20,before_send=lambda:self.restore_guard('source-restore-final'))
                self.verify_modules('original',recovery=True);self.report['moduleRestored']=True
                after=self.functional('original-after',original,recovery=True)
                self.report['restoredReceiverGenerations']=two_restarted(self.diagnostic_state['daemons'],after['daemons']) if hasattr(self,'diagnostic_state') else dict(unproved=True)
                if not hasattr(self,'diagnostic_state'):raise ValueError('post-install receiver generation was not proved')
                self.report['originalWorkloadRestored']=True
            except (Exception,KeyboardInterrupt) as error:failures.append('restore: '+str(error))
        if self.armed and self.report.get('moduleRestored') is True:
            try:self.run_script('disarm.sh',recovery=True);self.report['sourceWatchdog'].update(stopped=True,disarmed=True)
            except (Exception,KeyboardInterrupt) as error:failures.append('source watchdog: '+str(error))
        for workload,host,report in self.functions:
            try:
                cleaned=workload.io.cleanup();closed=host.close()
                if cleaned.get('stopped') is not True or cleaned.get('errors') or closed.get('stopped') is not True:raise ValueError('owned workload child closure failed')
            except (Exception,KeyboardInterrupt) as error:failures.append('child cleanup: '+str(error))
        for io,host in self.leg_children:
            try:
                cleaned=io.cleanup();closed=host.close()
                if cleaned.get('stopped') is not True or cleaned.get('errors') or closed.get('stopped') is not True:raise ValueError('owned leg child closure failed')
            except (Exception,KeyboardInterrupt) as error:failures.append('leg child cleanup: '+str(error))
        self.report['cleanupErrors']=failures;self.report['recoveryPending']=bool(failures or self.restore_needed and self.report.get('originalWorkloadRestored') is not True or self.armed and self.report.get('sourceWatchdog',{}).get('stopped') is not True)
        return failures


def config_hashes(text):
    """Complete canonical producer census; core six are required, never a filter."""
    if type(text) is not str:raise ValueError('full config hash inventory unread')
    try:body=text.encode('ascii')
    except UnicodeEncodeError as error:raise ValueError('full config hash inventory unread') from error
    if not body or len(body)>256*1024:raise ValueError('full config hash inventory unread or overbound')
    rows={}
    for line in text.splitlines():
        hit=re.fullmatch(r'([a-f0-9]{64})  (/etc/config/[A-Za-z0-9_.-]{1,128})',line)
        if hit is None or hit[2].rsplit('/',1)[1] in ('.','..') or hit[2] in rows:
            raise ValueError('full config hash inventory path/hash/duplicate unread')
        rows[hit[2]]=hit[1]
    if not ds.CONFIGS.issubset(rows):raise ValueError('full config hash inventory missing managed core')
    canonical=''.join(sorted(sha+'  '+path+'\n' for path,sha in rows.items()))
    if text!=canonical:raise ValueError('full config hash inventory not canonical producer bytes')
    return rows


def snapshot_hashes(text,expected):
    rows={}
    for line in text.splitlines():
        hit=re.fullmatch(r'([a-f0-9]{64})  (/[^\s]+)',line)
        if hit is None or hit[2] in rows:raise ValueError('config/firmware hash inventory unread')
        rows[hit[2]]=hit[1]
    if set(rows)!=expected:raise ValueError('exact config/firmware set required')
    return rows
