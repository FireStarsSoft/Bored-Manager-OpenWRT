"""Apply/restore diagnostic ucode with a guest watchdog on isolated scale VM."""
import pathlib
import json
import uuid
import shlex
import time

from daemon_profile import context, instance, adoption, ppp_pass
from lab_session import digest
from luci_window import watchdog_script
from rig_cases import RIG
from rig_runner import save_json
from daemon_recovery import identities

SOURCES={name:RIG.parent/('packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/ctl/'+file)
         for name,file in [('context','pass.uc'),('instance','reconcile.uc'),('adopt','reconcile_adopt.uc')]}
TARGETS={name:'/usr/share/ucode/bm/wanbind/ctl/'+path.name for name,path in SOURCES.items()}

PPP_SOURCES={'ppp':RIG.parent/'packages/bm-pppoe-pool/files/usr/share/ucode/bm/pppoe/ctl/live.uc'}
PPP_TARGETS={'ppp':'/usr/share/ucode/bm/pppoe/ctl/live.uc'}


def metadata_command(path):
    if path not in (*TARGETS.values(),*PPP_TARGETS.values()):raise ValueError('known diagnostic module required')
    return 'ucode -e '+shlex.quote("import { lstat } from 'fs'; let s=lstat('"+path+
        "'); if(!s || s.type!='file')exit(1); printf('%o:%d:%d\\n',s.mode,s.uid,s.gid);")


class DaemonProfileWindow:
    def __init__(self,vm,*,attribution=False,run_id=None,ppp=False):
        if vm.hostname!='bm-scale-s500':raise ValueError('only isolated scale VM')
        if type(attribution) is not bool:raise ValueError('explicit attribution mode required')
        if type(ppp) is not bool or ppp and not attribution:raise ValueError('PPP phases require explicit pass attribution')
        self.ppp=ppp;self.sources=PPP_SOURCES if ppp else SOURCES;self.targets=PPP_TARGETS if ppp else TARGETS
        self.daemon='pppoed' if ppp else 'wanbindd';self.other_daemons=('agentd','wanbindd') if ppp else ('agentd','pppoed')
        self.service='bm-pppoe' if ppp else 'bm-wanbind'
        self.attribution=attribution;self.run_id=run_id or uuid.uuid4().hex
        self.vm=vm;self.armed=False;self.state=dict(applied=False,restored=False,watchdogExited=False)
        self.original={};self.candidate={};self.metadata={};vm.report['profileWindow']=self.state
        self.bound_epoch=None
        if attribution:self.state.update(attribution=True,runId=self.run_id,epochs={})
        if ppp:self.state.update(pppPhaseDiagnostic=True,diagnosticOnly=True,acceptance=False)

    def epoch(self,label):
        if not self.attribution:raise ValueError('attribution epoch requires opt-in')
        vm=self.vm;vm.ownership()
        raw=vm.run(label+'-daemons','ucode -',(RIG/'daemon-processes.uc').read_bytes())
        if raw.stderr:raise ValueError('attribution daemon census stderr')
        found=identities(json.loads(raw.stdout));path,start=found[self.daemon]
        boot=vm.read(label+'-boot','cat /proc/sys/kernel/random/boot_id').decode().strip()
        executable=vm.read(label+'-executable','readlink '+path+'/exe').decode().strip()
        executable_hash=vm.read(label+'-executable-sha256','sha256sum '+path+'/exe').decode().split()[0]
        if executable!='/usr/bin/ucode' or len(executable_hash)!=64 or any(c not in '0123456789abcdef' for c in executable_hash):
            raise ValueError('attribution executable identity unread')
        closing=vm.run(label+'-daemons-closing','ucode -',(RIG/'daemon-processes.uc').read_bytes())
        if closing.stderr or identities(json.loads(closing.stdout))!=found or vm.read(label+'-boot-closing','cat /proc/sys/kernel/random/boot_id').decode().strip()!=boot:
            raise ValueError('attribution census changed while reading executable')
        value=dict(epoch=dict(bootId=boot,pid=int(path.rsplit('/',1)[1]),startTicks=str(start)),identities=found,
            executable=dict(path=executable,sha256=executable_hash))
        self.state['epochs'][label]=value;vm.save();return value

    def bind_epoch(self):
        if self.bound_epoch is not None:raise ValueError('instrumented daemon epoch already bound')
        value=self.epoch('instrumented');original=self.state['epochs']['original']
        if value['epoch']['bootId']!=original['epoch']['bootId'] or value['epoch']==original['epoch'] or value['executable']!=original['executable']:
            raise ValueError('fresh post-apply daemon epoch required')
        if any(value['identities'][kind]!=original['identities'][kind] for kind in self.other_daemons):
            raise ValueError('other daemon changed during diagnostic restart')
        self.bound_epoch=value['epoch'];return self.bound_epoch

    def verify_epoch(self,label):
        if self.bound_epoch is None:raise ValueError('instrumented daemon epoch unbound')
        value=self.epoch(label)
        if value['epoch']!=self.bound_epoch or value['executable']!=self.state['epochs']['instrumented']['executable']:
            raise ValueError('instrumented daemon restarted during diagnostic')
        if any(value['identities'][kind]!=self.state['epochs']['instrumented']['identities'][kind] for kind in self.other_daemons):
            raise ValueError('other daemon restarted during diagnostic')
        return value

    def apply(self,boot):
        vm=self.vm;vm.console('true','profile-console',seconds=10)
        if self.attribution:self.epoch('original')
        for name,path in self.targets.items():
            self.original[name]=vm.read('original-'+name,'cat '+path)
            self.metadata[name]=vm.read('metadata-'+name,metadata_command(path)).decode().strip()
            vm.check('root-owned regular ucode '+name,self.metadata[name] in ['644:0:0','755:0:0'] and
                vm.run('regular-'+name,'test -f '+path+' && test ! -L '+path).returncode==0)
            source=self.sources[name].read_text()
            vm.check('matching installed source '+name,self.original[name].decode().replace('\r\n','\n')==source)
            if self.ppp:self.candidate[name]=ppp_pass(source,vm.remote,self.run_id).encode()
            else:
                build={'context':context,'instance':instance,'adopt':adoption}[name]
                self.candidate[name]=(build(source,vm.remote,attribution=True,run_id=self.run_id) if self.attribution else build(source,vm.remote)).encode()
        private=vm.root/'recovery'/vm.stamp;private.mkdir(mode=0o700,parents=True,exist_ok=False)
        vm.run('profile-stage','umask 077; mkdir '+vm.remote)
        if self.attribution:
            vm.run('profile-empty-logs','umask 077; '+ '; '.join(': > '+vm.remote+'/'+name+'.jsonl' for name in (('ppp',) if self.ppp else ('pass','context','instance','adopt'))))
        lines=['#!/bin/sh','set -eu','[ "$(cat /proc/sys/kernel/hostname)" = bm-scale-s500 ]',
            '[ "$(cat /proc/sys/kernel/random/boot_id)" = '+boot.strip()+' ]','cd '+vm.remote,
            'case "${1:-verify}" in verify) exit 0;; diagnostic) variant=diagnostic;; original) variant=original;; *) exit 1;; esac']
        for name,path in self.targets.items():
            for variant,body in [('original',self.original[name]),('diagnostic',self.candidate[name])]:
                (private/(name+'-'+variant+'.uc')).write_bytes(body)
                vm.upload(name+'-'+variant+'.uc',body)
                lines.insert(5,"echo '"+digest(body)+'  '+name+'-'+variant+".uc' | sha256sum -c -")
            lines.extend(['current=$(sha256sum '+path+'); current=${current%% *}',
                '[ "$current" = '+digest(self.original[name])+' ] || [ "$current" = '+digest(self.candidate[name])+' ]'])
        for name,path in self.targets.items():
            lines.extend(['cp '+name+'-"$variant".uc '+path+'.rig-'+vm.stamp,
                'chmod '+self.metadata[name].split(':')[0]+' '+path+'.rig-'+vm.stamp,
                'mv '+path+'.rig-'+vm.stamp+' '+path])
        lines.append('PKG_UPGRADE=1 /etc/init.d/'+self.service+' restart')
        vm.upload('switch.sh',('\n'.join(lines)+'\n').encode())
        vm.upload('watchdog.sh',watchdog_script(vm.remote,1500).encode())
        vm.upload('compile.uc','\n'.join("import * as "+name+" from '"+vm.remote+'/'+name+"-diagnostic.uc';" for name in self.targets).encode())
        vm.run('profile-syntax','sh -n '+vm.remote+'/switch.sh && sh -n '+vm.remote+'/watchdog.sh && '+
            'ucode -c -o /dev/null '+vm.remote+'/compile.uc')
        vm.run('profile-verify','sh '+vm.remote+'/switch.sh verify')
        self.state['backup']={name:dict(path=str(private/(name+'-original.uc')),sha256=digest(body)) for name,body in self.original.items()}
        self.state['candidateSha256']={name:digest(body) for name,body in self.candidate.items()};vm.save()
        vm.run('profile-watchdog','sh '+vm.remote+'/watchdog.sh >'+vm.remote+'/watchdog.log 2>&1 </dev/null &')
        self.armed=True;time.sleep(1);vm.run('profile-watchdog-alive','kill -0 $(cat '+vm.remote+'/watchdog.pid)')
        vm.run('profile-apply','sh '+vm.remote+'/switch.sh diagnostic')
        self.state['applied']=True;vm.save()

    def restore(self):
        vm=self.vm
        if not self.armed:return
        epoch_error=None
        if self.attribution and self.bound_epoch is not None:
            try:self.verify_epoch('instrumented-closing')
            except Exception as error:epoch_error=error;self.state['epochError']=str(error)
        vm.console('sh '+vm.remote+'/switch.sh original','profile-restore',seconds=45)
        for name,path in self.targets.items():
            vm.check('original ucode restored '+name,vm.read('restored-'+name,'sha256sum '+path).decode().split()[0]==digest(self.original[name]))
            vm.check('original metadata restored '+name,vm.read('restored-metadata-'+name,metadata_command(path)).decode().strip()==self.metadata[name])
        self.state['restored']=True
        vm.run('profile-disarm','touch '+vm.remote+'/disarm');time.sleep(3)
        pid=vm.read('profile-watchdog-pid','cat '+vm.remote+'/watchdog.pid').decode().strip()
        vm.check('numeric watchdog PID',pid.isdigit());vm.run('profile-watchdog-exited','test ! -d /proc/'+pid)
        self.state['watchdogExited']=True;vm.save()
        collector_error=None
        try:
            vm.run('profile-no-collector-error','test ! -e '+vm.remote+'/profile-error && test ! -e '+vm.remote+'/profile-full')
            vm.run('profile-watchdog-untouched','test ! -e '+vm.remote+'/watchdog-fired')
        except Exception as error:
            if not self.attribution:raise
            collector_error=error;self.state['collectorError']=str(error);vm.save()
        if self.attribution:
            value=self.epoch('restored');original=self.state['epochs']['original']
            vm.check('profile restored boot',value['epoch']['bootId']==original['epoch']['bootId'])
            vm.check('profile restored executable',value['executable']==original['executable'])
            for name in self.other_daemons:
                vm.check('profile unchanged other daemon '+name,value['identities'][name]==original['identities'][name])
            if self.bound_epoch is not None:
                vm.check('profile binding daemon normal restart',value['epoch']!=self.bound_epoch)
        if epoch_error is not None:raise ValueError(str(epoch_error))
        if collector_error is not None:raise ValueError(str(collector_error))
