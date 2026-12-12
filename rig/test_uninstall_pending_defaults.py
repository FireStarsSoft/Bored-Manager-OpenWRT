"""Exact pending-default witnesses; native fixtures never contact a VM."""
import copy
import hashlib
import json
from pathlib import Path
import shlex
import tempfile
import unittest

import ordinary_uninstall as uninstall
import package_idle_upgrade as idle
import test_ordinary_uninstall as prior

PAIRS=(('bm-agent','bm_agent'),('bm-pppoe-pool','bm_pppoe'),('bm-wanbind','bm_wanbind'))


def defaults():
    known={n:[dict(version='3.0.0-r1',arch='noarch',ids=['X1'+'1'*40],payload={})] for n in idle.NAMES}
    originals={}
    for package,name in PAIRS:
        row=dict(sha256=hashlib.sha256(b'default').hexdigest(),size=7,mode=384,uid=0,gid=0)
        known[package][0]['payload']['etc/config/'+name]=row
        originals[name]=dict(row,sha256=hashlib.sha256(b'modified').hexdigest(),size=8,type='file',nlink=1)
        originals[name+'.apk-new']=dict(row,type='file',nlink=1)
    return known,originals


class PendingDefaultPolicyTests(unittest.TestCase):
    def test_only_fixed_pending_defaults_and_existing_main_defaults(self):
        known,originals=defaults()
        originals['foreign.apk-new']=copy.deepcopy(originals['bm_agent.apk-new'])
        originals['bm_agent.apk-new.apk-new']=copy.deepcopy(originals['bm_agent.apk-new'])
        self.assertEqual(uninstall.removable_default_configs(known,originals),sorted(n+'.apk-new' for _,n in PAIRS))
        originals['bm_agent']=copy.deepcopy(originals['bm_agent.apk-new'])
        self.assertIn('bm_agent',uninstall.removable_default_configs(known,originals))

    def test_pending_metadata_requires_exact_regular_root_single_link(self):
        for key,value in (('type','link'),('nlink',2),('nlink',True),('uid',1),('uid',False),('gid',1),
                ('gid',False),('sha256','0'*64),('size',8),('size',True),('mode',420),('mode',384.0)):
            with self.subTest(key=key,value=value):
                known,originals=defaults();originals['bm_agent.apk-new'][key]=value
                self.assertNotIn('bm_agent.apk-new',uninstall.removable_default_configs(known,originals))

    def test_every_known_payload_must_agree_and_missing_payload_is_not_default(self):
        for missing in (False,True):
            with self.subTest(missing=missing):
                known,originals=defaults();other=copy.deepcopy(known['bm-agent'][0])
                if missing:other['payload']={}
                else:other['payload']['etc/config/bm_agent']['sha256']='0'*64
                known['bm-agent'].append(other)
                self.assertNotIn('bm_agent.apk-new',uninstall.removable_default_configs(known,originals))


class PendingDefaultNativeTests(unittest.TestCase):
    setUp=prior.UninstallNativeTests.setUp
    tearDown=prior.UninstallNativeTests.tearDown
    runtime=prior.UninstallNativeTests.runtime
    run_code=prior.UninstallNativeTests.run_code
    fixture=prior.UninstallNativeTests.fixture
    scanner_row=prior.UninstallNativeTests.scanner_row

    def test_real_guard_only_accepts_proven_removed_pending_defaults(self):
        for fault in ('','installed-epoch','modified-main-absent','changed-pending-absent',
                'unknown-pending-absent','pending-symlink','pending-changed','foreign-config'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory(prefix='bm-pending-default-',dir='/tmp') as d:
                kit,modules,_=self.fixture(d);root=Path(d);config=root/'config';config.mkdir(mode=0o700)
                known,originals=defaults()
                originals['network']=dict(sha256=hashlib.sha256(b'foreign').hexdigest(),size=7,mode=384,uid=0,gid=0,type='file',nlink=1)
                originals['foreign.apk-new']=copy.deepcopy(originals['network'])
                for name in originals:prior.write(config/name,'default' if name.endswith('.apk-new') and name.startswith('bm_') else ('modified' if name.startswith('bm_') else 'foreign'))
                for _,name in PAIRS:(config/(name+'.apk-new')).unlink()
                if fault=='modified-main-absent':(config/'bm_agent').unlink()
                if fault=='changed-pending-absent':originals['bm_agent.apk-new']['sha256']='0'*64
                if fault=='unknown-pending-absent':(config/'foreign.apk-new').unlink()
                if fault=='pending-symlink':(config/'bm_agent.apk-new').symlink_to(config/'bm_agent')
                if fault=='pending-changed':prior.write(config/'bm_agent.apk-new','changed')
                if fault=='foreign-config':prior.write(config/'network','changed')
                foreign='P:foreign\nV:1\nA:noarch\nC:X1'+'f'*40+'\n\n'
                translation='P:'+uninstall.TRANSLATION+'\nV:2.4.1\nA:noarch\nC:X1'+'2'*40+'\n\n'
                db=root/'installed';prior.write(db,foreign)
                baseline={n:{} for n in ('planes','hotplug','volatile','interfaces','links','bridge','statuses','children','activeJobs')}
                baseline.update(processes=dict(netifd={},ubusd={}),backend='ucode',guardArmed=False,wanCount=0,lanCount=0)
                state=copy.deepcopy(baseline);state.update(bootId='b'*36,hostname='bm-upgrade-acceptance',backend=None,guardArmed=None,wanCount=None,lanCount=None)
                if fault=='installed-epoch':state.update(backend='ucode',guardArmed=False,wanCount=0,lanCount=0)
                prior.write(kit/'state.uc','printf(\'%s\','+json.dumps(json.dumps(state))+');')
                prior.write(root/'proc/sys/kernel/hostname','bm-upgrade-acceptance');prior.write(root/'proc/sys/kernel/random/boot_id','b'*36)
                stamp=prior.native_stamp
                expected=dict(path=str(kit),boot='b'*36,directory={k:stamp(kit)[k] for k in ('type','dev','inode','uid','gid','mode')},known=known,
                    foreign={uninstall.TRANSLATION:translation,'foreign':foreign},foreignFiles=[],paths=[],required=sorted(idle.NAMES),baseline=baseline,
                    publishers={},firmware=[],hotplug=[],artifacts={},dbIdentity=stamp(db))
                asset=dict(packages={uninstall.TRANSLATION:dict(info=dict(version='2.4.1',arch='noarch',hashes='2'*40),payload={})})
                context=dict(original=originals,directory={k:stamp(config)[k] for k in ('type','dev','inode','uid','gid','mode')})
                source=uninstall.phase_guard(idle,expected,asset,context).decode()
                for old,new in (("'/etc/config'",str(config)),("'/etc/config/'",str(config)+'/'),("'/lib/apk/db/installed'",str(db)),
                    ("'/proc/sys/kernel/hostname'",str(root/'proc/sys/kernel/hostname')),("'/proc/sys/kernel/random/boot_id'",str(root/'proc/sys/kernel/random/boot_id'))):
                    source=source.replace(old,json.dumps(new))
                source=source.replace("'/usr/bin/ucode '+",json.dumps(' '.join(shlex.quote(p) for p in self.runtime())+' ')+'+')
                got=self.run_code(source.encode(),modules)
                if fault:self.assertNotEqual(got.returncode,0,fault)
                else:self.assertEqual(got.returncode,0,got.stderr.decode())
