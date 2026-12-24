"""Idle package correspondence and finite controller regressions; no VM verdict."""
import base64
import contextlib
import copy
import io
import json
import os
import pathlib
import re
import runpy
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import package_idle_upgrade as idle
from test_sampled_ubusd_queue import census
from test_notify_ordinary_owner import raw_state

RIG=pathlib.Path(__file__).parent


def build(native=False):
    names=idle.NAMES if native else idle.FIVE
    packages={n:dict(info=dict(name=n,version='3.0.0-r1',arch='x86_64' if n=='bm-native' else 'noarch',hashes='1'*40),
        file='/unexecuted/'+n+'.apk',sha256='2'*64,payload={}) for n in names}
    contract=dict(sha256='4'*64 if native else idle.OLD_CONTRACT_SHA,bytes=71854 if native else 68913,path='/unexecuted/contract')
    fast=dict(sha256='5'*64 if native else idle.OLD_FAST_SHA,bytes=15891 if native else 17996,path='/unexecuted/fast')
    packages['bm-agent']['payload']={name:dict(sha256=pin['sha256'],size=pin['bytes'],mode=420,uid=0,gid=0)
        for name,pin in ((idle.CONTRACT_PATH,contract),(idle.FAST_PATH,fast))}
    return dict(packages=packages,payload={},inputs=[],nativePresent=native,sourceManifestSha256='3'*64,
        report=dict(sha256='6'*64 if native else idle.GENUINE_OLD_REPORT_SHA),
        readinessContext=dict(contractRevision=16 if native else 12,contract=contract,nativeSource=fast))


def db_bytes(native=False,foreign=True):
    rows=[]
    for name,p in sorted(build(native)['packages'].items()):
        rows.append(('P:'+name+'\nV:3.0.0-r1\nA:'+p['info']['arch']+'\nC:Q1'+base64.b64encode(bytes.fromhex('1'*40)).decode()+'\n').encode())
    if foreign: rows.append(b'P:luci-i18n-bm-vi\nV:2.4.1\nA:noarch\nC:X1'+b'2'*40+b'\nF:usr/lib/lua/luci/i18n\nR:bm.vi.lmo\n')
    return b'\n'.join(rows)+b'\n'


def args(out):
    return SimpleNamespace(before_build='old',after_build='new',before_build_sha256='a'*64,
        after_build_sha256='b'*64,source_manifest_sha256='c'*64,profile='profile',out=str(out),
        maintenance=True,wan=0,lan=0,before_revision=12,after_revision=16,plan=False,idle_upgrade=True,inventory_only=True)


def pin_row(name='usr/lib/ucode/bmfast.so',body=b'x',mode=493):
    return dict(path=name,sha256=idle.sha(body),identity=dict(type='file',dev=dict(major=1,minor=1),inode=5,
        uid=0,gid=0,mode=mode,nlink=1,size=len(body),mtime=1,ctime=1))


class IdleKitNamespaceTests(unittest.TestCase):
    def spec(self,mode='ordinary',extensions=()):
        owner=object.__new__(idle.IdleSession);owner.old=build(True);owner.new=build(True)
        artifacts=owner.artifact_builds() if mode=='ordinary' else [('old',owner.old)]
        return dict(mode=mode,artifacts=[[stem,sorted(value['packages'])] for stem,value in artifacts],extensions=list(extensions))

    def test_actual_current_six_six_scripts_and_artifact_roles_have_exact33_names(self):
        spec=self.spec();names,limit=idle.kit_namespace(spec)
        scripts=idle.package_scripts('/tmp/bm-rig-transition-1234567890123','1'*36,'a'*32,
            build(True),build(True),b'guard',b'config',b'ready')
        actual=set(idle.KIT_BASE_NAMES)|set(idle.KIT_UCODE_NAMES)|set(scripts)|set(idle.KIT_DYNAMIC_NAMES)
        for stem,packages in spec['artifacts']:actual.update(stem+'-'+name+'.apk' for name in packages)
        self.assertEqual(names,actual);self.assertEqual((len(names),limit),(33,33))
        self.assertIn('phase.lock',names);self.assertIn('old-bm-native.apk',names);self.assertIn('new-bm-native.apk',names)

    def test_check_old_six_plus_two_exact_extensions_has_fixed29_bound(self):
        for extensions in ((),('signed-state.tar.gz',),('signed-state.tar.gz','trial.pub')):
            names,limit=idle.kit_namespace(self.spec('signature-check',extensions))
            self.assertEqual((len(names),limit),(27+len(extensions),29))
        with self.assertRaises(ValueError):idle.kit_namespace(self.spec('signature-check',('trial.pub','foreign')))

    def test_duplicate_stems_packages_traversal_unknown_and34th_name_refuse_before_merge(self):
        changes=[]
        one=self.spec();one['artifacts'].append(copy.deepcopy(one['artifacts'][0]));changes.append(one)
        one=self.spec();one['artifacts'][0][1].append(one['artifacts'][0][1][0]);changes.append(one)
        for name in ('../escape','foreign','bm-native/extra'):
            one=self.spec();one['artifacts'][0][1][0]=name;changes.append(one)
        for spec in changes:
            with self.subTest(spec=spec),self.assertRaises(ValueError):idle.kit_namespace(spec)
        spec=self.spec();names,unused=idle.kit_namespace(spec)
        expected=dict(allowed={n:True for n in names},namespaceSpec=spec)
        expected['allowed']['foreign']=True
        with self.assertRaises(ValueError):idle.kit_program(expected)
        bodies={'phase.lock':b''}
        with self.assertRaises(ValueError):idle.merge_kit_bodies(bodies,{'phase.lock':b'collision'})
        self.assertEqual(bodies,{'phase.lock':b''})


class IdleReadinessSchemaTests(unittest.TestCase):
    def ready(self,revision=12):
        native=dict(available=False,abi=0,features=[],reason=idle.NATIVE_OFF_REASON) if revision==12 else dict(rulesSafe=True,autoQualified=False)
        return dict(agent=dict(contractRev=revision,backend='ucode',native=native,guard=dict(armed=False)),
            pppoe=dict(read=True,complete=True,total=0,sessions=[]),
            binding=dict(read=True,complete=True,instances=[],configured=[],core=dict(bindings=0)))

    def test_genuine_old_revision12_requires_explicit_context_and_keeps_safety_unknown(self):
        old=build();value=self.ready();raw=json.dumps(value).encode()
        self.assertEqual(idle.ready_value(raw,12,build=old),value)
        context=idle.readiness_context(old,12)
        self.assertEqual(context['kind'],'genuine-old-five-v12');self.assertFalse(context['nativeSafetyKnown'])
        self.assertIsNone(context['rulesSafe']);self.assertIsNone(context['autoQualified'])
        self.assertNotIn('rulesSafe',value['agent']['native']);self.assertNotIn('autoQualified',value['agent']['native'])
        with self.assertRaisesRegex(ValueError,'explicit APK'):idle.ready_value(raw,12)
        with self.assertRaises(ValueError):idle.ready_value(raw,14,build=old)

    def test_legacy_context_refuses_wrong_report_membership_native_and_each_source_pin(self):
        old=build();changes=[lambda b:b['report'].__setitem__('sha256','0'*64),
            lambda b:b['packages'].pop('bm-ui'),lambda b:b['packages'].__setitem__('bm-native',{}),
            lambda b:b.__setitem__('nativePresent',True),lambda b:b['readinessContext'].__setitem__('contractRevision',True),
            lambda b:b['readinessContext'].__setitem__('contractRevision',14)]
        for key in ('contract','nativeSource'):
            changes.extend([lambda b,key=key:b['readinessContext'][key].__setitem__('sha256','0'*64),
                lambda b,key=key:b['readinessContext'][key].__setitem__('bytes',1)])
        for name in (idle.CONTRACT_PATH,idle.FAST_PATH):
            for key,value in (('sha256','0'*64),('size',1),('mode',493),('uid',1),('gid',1)):
                changes.append(lambda b,name=name,key=key,value=value:b['packages']['bm-agent']['payload'][name].__setitem__(key,value))
        for change in changes:
            changed=copy.deepcopy(old);change(changed)
            with self.subTest(change=change),self.assertRaises(ValueError):idle.ready_value(json.dumps(self.ready()).encode(),12,build=changed)

    def test_legacy_exact_off_shape_refuses_missing_extra_and_malformed_native_or_guard(self):
        value=self.ready();changes=[lambda v:v['agent'].__setitem__('contractRev',14),lambda v:v['agent'].__setitem__('backend','native'),
            lambda v:v['agent']['guard'].__setitem__('armed',True),lambda v:v['agent'].__setitem__('native',None)]
        for key in value['agent']['native']:changes.append(lambda v,key=key:v['agent']['native'].pop(key))
        for key,other in (('available',True),('available',0),('abi',True),('abi',1),('features',['native']),
                ('reason','different'),('rulesSafe',True),('autoQualified',False)):
            changes.append(lambda v,key=key,other=other:v['agent']['native'].__setitem__(key,other))
        for change in changes:
            changed=copy.deepcopy(value);change(changed)
            with self.subTest(change=change),self.assertRaises(ValueError):idle.ready_value(json.dumps(changed).encode(),12,build=build())

    def test_both_revisions_keep_complete_zero_inventories_and_candidate_safety_required(self):
        for revision in (12,16):
            value=self.ready(revision);wanted=build(revision!=12)
            self.assertEqual(idle.ready_value(json.dumps(value).encode(),revision,build=wanted),value)
            changes=[lambda v:v['pppoe'].__setitem__('read',False),lambda v:v['pppoe'].__setitem__('complete',False),
                lambda v:v['pppoe'].__setitem__('total',True),lambda v:v['pppoe'].__setitem__('total',1),
                lambda v:v['pppoe'].__setitem__('sessions',[{}]),lambda v:v['binding'].__setitem__('read',False),
                lambda v:v['binding'].__setitem__('complete',False),lambda v:v['binding'].__setitem__('instances',[{}]),
                lambda v:v['binding'].__setitem__('configured',[{}]),lambda v:v['binding']['core'].__setitem__('bindings',True)]
            if revision!=12:
                changes.extend([lambda v:v['agent']['native'].pop('rulesSafe'),lambda v:v['agent']['native'].pop('autoQualified'),
                    lambda v:v['agent']['native'].__setitem__('rulesSafe',False),lambda v:v['agent']['native'].__setitem__('autoQualified',True)])
            for change in changes:
                changed=copy.deepcopy(value);change(changed)
                with self.subTest(revision=revision,change=change),self.assertRaises(ValueError):idle.ready_value(json.dumps(changed).encode(),revision,build=wanted)

    def test_artifact_context_derives_json_revision_from_real_source_matched_to_apk_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);wanted=build(True);bodies={idle.CONTRACT_PATH:json.dumps(dict(object='bm.agent',feature='bm-agent',contractRev=16)).encode(),idle.FAST_PATH:b'current fast source'}
            for name,body in bodies.items():
                file=root/name;file.parent.mkdir(parents=True,exist_ok=True);file.write_bytes(body)
                wanted['packages']['bm-agent']['payload'][name]=dict(sha256=idle.sha(body),size=len(body),mode=420,uid=0,gid=0)
            context,pins=idle.artifact_readiness(wanted['packages'],wanted['report'],root)
            self.assertEqual(context['contractRevision'],16);self.assertEqual(len(pins),2)
            for pin in pins:self.assertEqual(pathlib.Path(pin['path']).read_bytes(),bodies[idle.CONTRACT_PATH if pin==pins[0] else idle.FAST_PATH])
            for body in (b'{}',json.dumps(dict(object='bm.agent',feature='bm-agent',contractRev=12)).encode(),
                    json.dumps(dict(object='bm.agent',feature='bm-agent',contractRev=True)).encode()):
                (root/idle.CONTRACT_PATH).write_bytes(body);wanted['packages']['bm-agent']['payload'][idle.CONTRACT_PATH].update(sha256=idle.sha(body),size=len(body))
                with self.subTest(body=body),self.assertRaises(ValueError):idle.artifact_readiness(wanted['packages'],wanted['report'],root)
            (root/idle.CONTRACT_PATH).write_bytes(bodies[idle.CONTRACT_PATH])
            with self.assertRaisesRegex(ValueError,'source/APK'):idle.artifact_readiness(wanted['packages'],wanted['report'],root)

    def test_requested_revision_mismatch_refuses_before_vm_or_target_lock(self):
        with tempfile.TemporaryDirectory() as directory:
            out=pathlib.Path(directory)/'out';a=args(out);a.before_revision=14
            with patch.object(idle,'frozen_source',return_value=({},{})),patch.object(idle,'tool_pins',return_value=[]),\
                    patch.object(idle,'inspect_artifacts',side_effect=[build(),build(True)]),patch.object(idle,'LabSession') as vm,patch.object(idle,'target_lock') as lock:
                self.assertEqual(idle.run_idle(a,dict(name='bm-upgrade-acceptance')),1)
            vm.assert_not_called();lock.assert_not_called();report=json.loads((out/'result.json').read_bytes())
            self.assertFalse(report['complete']);self.assertIn('requested revision differs',report['errors'][0])

    def test_ready_and_prove_phase_use_applicable_build_explicitly_without_label_inference(self):
        owner=object.__new__(idle.IdleSession);owner.cleanup_mode=False;owner.deadline=time.monotonic()+10;owner.row={}
        owner.vm=SimpleNamespace(save=lambda:None);owner.command=lambda *a,**kw:json.dumps(self.ready()).encode()
        value=owner.ready('arbitrary-label',12,build=build());self.assertEqual(value,self.ready())
        self.assertIsNone(owner.row['arbitrary-labelReadinessContext']['rulesSafe'])
        calls=[];wanted=build();owner.ready=lambda *a,**kw:calls.append((a,kw));owner.snapshot=lambda *a,**kw:({'configs':[],'firmware':[{}]},{})
        owner.original=({'configs':[],'firmware':[{}]},{});owner.correspondence=lambda *a:None;owner.watchdog_check=lambda *a:None
        owner.prove_phase('candidate-looking-label',wanted,12)
        self.assertIs(calls[0][1]['build'],wanted);self.assertEqual(calls[0][0][1],12)


class IdleTranslationTests(unittest.TestCase):
    def rows(self,absent=True):
        first=dict(path=idle.TRANSLATION_DEFAULTS,absent=True) if absent else pin_row(idle.TRANSLATION_DEFAULTS,b'script',420)
        return [first,pin_row('lib/apk/packages/luci-i18n-bm-vi.list',b'list',420),
            pin_row('usr/lib/lua/luci/i18n/bm.vi.lmo',b'lmo',420)]

    def test_exact_defaults_baseline_absence_or_presence_is_retained_and_both_transitions_refuse(self):
        for absent in (False,True):
            rows=self.rows(absent);paths=[r['path'] for r in rows]
            with self.subTest(absent=absent):
                self.assertEqual(idle.translation_correspondence(rows,paths),rows)
                self.assertEqual(idle.translation_correspondence(copy.deepcopy(rows),paths,rows),rows)
                with self.assertRaisesRegex(ValueError,'absence changed'):
                    idle.translation_correspondence(self.rows(not absent),paths,rows)

    def test_missing_list_lmo_unknown_member_duplicate_or_incomplete_rows_refuse(self):
        rows=self.rows();paths=[r['path'] for r in rows]
        for index in (1,2):
            changed=copy.deepcopy(rows);changed[index]=dict(path=rows[index]['path'],absent=True)
            with self.subTest(index=index),self.assertRaisesRegex(ValueError,'file absent'):
                idle.translation_correspondence(changed,paths)
        for changed,wanted in ((rows[:-1],paths),(rows+[rows[0]],paths),
                (rows+[dict(path='etc/uci-defaults/other',absent=True)],paths+['etc/uci-defaults/other'])):
            with self.subTest(changed=changed),self.assertRaises(ValueError):idle.translation_correspondence(changed,wanted)

    def test_absence_receipt_requires_exact_shape_and_valid_missing_parent(self):
        rows=self.rows();paths=[r['path'] for r in rows]
        valid=copy.deepcopy(rows);valid[0]['missingParent']='/etc/uci-defaults'
        idle.translation_correspondence(valid,paths)
        for first in ({'path':idle.TRANSLATION_DEFAULTS,'absent':False},
                {'path':idle.TRANSLATION_DEFAULTS,'absent':'true'},
                {**rows[0],'identity':None},{**rows[0],'sha256':'0'*64},
                *({**rows[0],'missingParent':p} for p in ('/other','/etc/../uci-defaults','etc/uci-defaults','/',None)),
                {'path':None,'absent':True}):
            changed=copy.deepcopy(rows);changed[0]=first
            with self.subTest(first=first),self.assertRaises(ValueError):idle.translation_correspondence(changed,paths)

    def test_present_translation_full_metadata_and_body_are_fixed(self):
        rows=self.rows(False);paths=[r['path'] for r in rows]
        for index in range(3):
            for key,value in (('inode',6),('mode',384),('uid',1),('gid',1),('size',900),('mtime',2),('ctime',2)):
                changed=copy.deepcopy(rows);changed[index]['identity'][key]=value
                with self.subTest(index=index,key=key),self.assertRaises(ValueError):
                    idle.translation_correspondence(changed,paths,rows)
            changed=copy.deepcopy(rows);changed[index]['sha256']='0'*64
            with self.subTest(index=index,key='sha256'),self.assertRaises(ValueError):idle.translation_correspondence(changed,paths,rows)

    def test_real_owner_correspondence_retains_absent_row_and_checks_later_reads(self):
        raw=db_bytes().replace(b'F:usr/lib/lua/luci/i18n\n',
            b'F:etc/uci-defaults\nR:luci-i18n-bm-vi\nF:lib/apk/packages\nR:luci-i18n-bm-vi.list\nF:usr/lib/lua/luci/i18n\n')
        owner=object.__new__(idle.IdleSession);owner.old=build();owner.new=build(True)
        owner.foreign=owner.foreign_files=None;owner.row={};owner.vm=SimpleNamespace(save=lambda:None)
        owner.database=lambda *unused:(idle.installed_db(raw),dict(bytes=len(raw),sha256=idle.sha(raw)))
        current=self.rows();owner.file_rows=lambda label,paths:copy.deepcopy(current) if label.endswith('-translation') else []
        foreign,baseline=owner.correspondence('before',owner.old,{})
        self.assertEqual(owner.row['before']['translationFiles'],current)
        owner.foreign=foreign;owner.foreign_files=baseline
        owner.correspondence('closing',owner.old,{})
        current[0]=pin_row(idle.TRANSLATION_DEFAULTS,b'appeared',420)
        with self.assertRaisesRegex(ValueError,'absence changed'):owner.correspondence('changed',owner.old,{})

    def test_payload_backup_omits_only_absent_row_and_keeps_present_defaults(self):
        for absent in (False,True):
            with self.subTest(absent=absent),tempfile.TemporaryDirectory() as directory:
                owner=object.__new__(idle.IdleSession);owner.foreign_files=self.rows(absent)
                owner.row={'before':{'payload':[]}};owner.inputs=[];owner.database_bytes=db_bytes()
                owner.vm=SimpleNamespace(out=pathlib.Path(directory),save=lambda:None);members=[]
                bodies={idle.TRANSLATION_DEFAULTS:b'script','lib/apk/packages/luci-i18n-bm-vi.list':b'list',
                    'usr/lib/lua/luci/i18n/bm.vi.lmo':b'lmo'}
                def command(label,argv,data,**unused):
                    idle.ds.timed_command(argv,25000);members.extend(data.decode().splitlines())
                    stream=io.BytesIO()
                    with tarfile.open(fileobj=stream,mode='w:gz') as tar:
                        for name in members:
                            info=tarfile.TarInfo(name);info.mode=420;info.size=len(bodies[name]);tar.addfile(info,io.BytesIO(bodies[name]))
                    return stream.getvalue()
                owner.command=command;owner.backup_payload()
                self.assertEqual(set(members),{r['path'] for r in owner.foreign_files if not r.get('absent')})
                self.assertEqual(idle.TRANSLATION_DEFAULTS in members,not absent)
                self.assertEqual((owner.vm.out/'idle-old-installed-db.raw').read_bytes(),owner.database_bytes)


class IdleDatabaseTests(unittest.TestCase):
    def bracket_db(self, basename='[', parent='usr/bin', *, native=False):
        record=b'P:busybox\nV:1.36.1-r2\nA:x86_64\nC:X1'+b'4'*40+b'\n'
        if parent is not None:record+=('F:'+parent+'\n').encode()
        return db_bytes(native)+record+('R:'+basename+'\n\n').encode()

    def test_db_literal_busybox_brackets_retain_foreign_identity_raw_and_members(self):
        raw=self.bracket_db().replace(b'R:[\n\n',b'R:[\nZ:unchanged-first\nR:[[\nZ:unchanged-second\n\n')
        value=idle.installed_db(raw);row=value['busybox']
        self.assertEqual(row['files'],['usr/bin/[','usr/bin/[['])
        self.assertEqual((row['version'],row['arch'],row['contentId']),('1.36.1-r2','x86_64','4'*40))
        self.assertEqual(row['raw'],raw[raw.index(b'P:busybox'):])
        foreign=idle.db_correspondence(value,build())
        self.assertEqual(foreign['busybox'],row['raw']);self.assertEqual(set(foreign),{'busybox',idle.TRANSLATION})
        self.assertEqual(b''.join(r['raw'] for r in value.values()),raw)

    def test_db_bracket_names_do_not_relax_source_or_payload_paths(self):
        for name in ('[','[[','usr/bin/[','usr/bin/[['):
            with self.subTest(name=name),self.assertRaises(ValueError):idle.path_value(name)
            with self.subTest(file=name),self.assertRaises(ValueError):idle.file_program([name])
        for parent in ('usr/bin','bin',''):
            with self.subTest(parent=parent):
                value=idle.installed_db(self.bracket_db('[[',parent))
                self.assertEqual(value['busybox']['files'],[parent+'/[[' if parent else '[['])

    def test_db_bracket_basename_refuses_other_punctuation_traversal_and_controls(self):
        for name in ('[/x','[[/x','../[','[../','[x',']','[]','[[[','.','..','/[','',
                     ' [','[ ','[\t','[\r','[\v','[\f','[\x01','[\x7f','[\u0085','[\u2028','[\nx',
                     '\\[','a:[','[;id','[&id','[|id','["','[\''):
            with self.subTest(name=repr(name)),self.assertRaises(ValueError):idle.installed_db(self.bracket_db(name))

    def test_db_brackets_require_preceding_parent_and_validated_parent_components(self):
        with self.assertRaises(ValueError):idle.installed_db(self.bracket_db(parent=None))
        for parent in ('../usr/bin','usr//bin','usr/./bin','/usr/bin','usr/bin/..','usr/bin/[',
                       'usr/\tbin','usr/bin\x01','usr\\bin'):
            with self.subTest(parent=repr(parent)),self.assertRaises(ValueError):idle.installed_db(self.bracket_db(parent=parent))

    def test_db_bracket_duplicate_member_record_and_identity_fields_refuse(self):
        raw=self.bracket_db();record=raw[raw.index(b'P:busybox'):]
        for changed in (raw.replace(b'R:[\n',b'R:[\nR:[\n'),raw.replace(b'R:[\n',b'R:[\nF:usr/bin\nR:[\n'),
                        raw+record,raw.replace(b'P:busybox\n',b'P:busybox\nP:busybox\n')):
            with self.subTest(changed=changed[-100:]),self.assertRaises(ValueError):idle.installed_db(changed)

    def test_db_bracket_compatibility_keeps_native_absence_and_foreign_drift_strict(self):
        raw=self.bracket_db();original=idle.installed_db(raw);foreign=idle.db_correspondence(original,build())
        for before,expected in ((self.bracket_db(native=True),build()),(raw,build(True))):
            with self.subTest(native=expected['nativePresent']),self.assertRaises(ValueError):
                idle.db_correspondence(idle.installed_db(before),expected)
        for old,new in ((b'V:1.36.1-r2',b'V:1.36.1-r3'),(b'A:x86_64',b'A:noarch'),
                        (b'C:X1'+b'4'*40,b'C:X1'+b'5'*40),(b'R:[\n',b'R:[[\n')):
            with self.subTest(field=old),self.assertRaisesRegex(ValueError,'foreign'):
                idle.db_correspondence(idle.installed_db(raw.replace(old,new)),build(),foreign)

    def test_all_retained_old_luci_directory_acl_paths_are_exact_and_candidate_remains_strict(self):
        paths=('usr','usr/share','usr/share/bm','usr/share/bm/features','usr/share/luci','usr/share/luci/menu.d',
            'www/luci-static','www/luci-static/resources','www/luci-static/resources/view','www/luci-static/resources/view/bm')
        for name in paths:
            row=dict(name=name,acl=dict(mode=511,user='root',group='root'))
            with self.subTest(name=name):idle.directory_acl(row,True,idle.GENUINE_OLD_REPORT_SHA,'luci-app-bm')
            for before,report,package in ((False,idle.GENUINE_OLD_REPORT_SHA,'luci-app-bm'),
                    (True,'0'*64,'luci-app-bm'),(True,idle.GENUINE_OLD_REPORT_SHA,'bm-ui')):
                with self.subTest(name=name,before=before,report=report,package=package),self.assertRaises(ValueError):
                    idle.directory_acl(row,before,report,package)
        for name in ('usr/share/luci/other','www/luci-static/resources/view/bm/other'):
            with self.subTest(name=name),self.assertRaises(ValueError):
                idle.directory_acl(dict(name=name,acl=dict(mode=511,user='root',group='root')),True,idle.GENUINE_OLD_REPORT_SHA,'luci-app-bm')

    def test_actual_genuine_old_ui_directory_acl_only_exact_named_report_exception(self):
        for name in ('www/bm','www/bm/assets'):
            row=dict(name=name,acl=dict(mode=511,user='root',group='root'))
            idle.directory_acl(row,True,idle.GENUINE_OLD_REPORT_SHA,'bm-ui')
            for before,report,package in ((False,idle.GENUINE_OLD_REPORT_SHA,'bm-ui'),(True,'0'*64,'bm-ui'),(True,idle.GENUINE_OLD_REPORT_SHA,'bm-agent')):
                with self.subTest(name=name,before=before,report=report,package=package),self.assertRaises(ValueError):idle.directory_acl(row,before,report,package)
            for change in ({'mode':493},{'user':'other'},{'group':'other'}):
                with self.subTest(change=change),self.assertRaises(ValueError):idle.directory_acl({**row,'acl':{**row['acl'],**change}},True,idle.GENUINE_OLD_REPORT_SHA,'bm-ui')
        with self.assertRaises(ValueError):idle.directory_acl(dict(name='www/other',acl=dict(mode=511,user='root',group='root')),True,idle.GENUINE_OLD_REPORT_SHA,'bm-ui')
        idle.directory_acl(dict(name='www/bm',acl=dict(mode=493,user='root',group='root')),False,'0'*64,'bm-ui')

    def test_genuine_five_correspondence_retains_foreign_record_and_translation_members(self):
        raw=db_bytes();value=idle.installed_db(raw);foreign=idle.db_correspondence(value,build())
        self.assertEqual(set(value)&idle.NAMES,idle.FIVE)
        self.assertEqual(value[idle.TRANSLATION]['files'],['usr/lib/lua/luci/i18n/bm.vi.lmo'])
        self.assertEqual(foreign[idle.TRANSLATION],raw[raw.index(b'P:luci-i18n-bm-vi'):])

    def test_native_present_requires_exact_six_old_artifacts(self):
        current=idle.installed_db(db_bytes(True));self.assertEqual(idle.db_correspondence(current,build(True)).keys(),{idle.TRANSLATION})
        with self.assertRaisesRegex(ValueError,'membership/native absence'):idle.db_correspondence(current,build())
        with self.assertRaisesRegex(ValueError,'membership/native absence'):idle.db_correspondence(idle.installed_db(db_bytes()),build(True))

    def test_full_foreign_raw_record_changes_refuse(self):
        original=idle.installed_db(db_bytes());foreign=idle.db_correspondence(original,build())
        for replacement in (b'V:2.4.2',b'V:2.4.1\nT:changed'):
            with self.subTest(replacement=replacement),self.assertRaisesRegex(ValueError,'foreign'):
                idle.db_correspondence(idle.installed_db(db_bytes().replace(b'V:2.4.1',replacement)),build(),foreign)

    def test_installed_identity_each_component_must_match_apk(self):
        for old,new in ((b'V:3.0.0-r1',b'V:3.0.0-r2'),(b'A:noarch',b'A:all'),(b'C:Q1ERER',b'C:Q1EhER')):
            with self.subTest(field=old),self.assertRaises(ValueError):idle.db_correspondence(idle.installed_db(db_bytes().replace(old,new,1)),build())

    def test_duplicate_record_field_and_member_refuse(self):
        raw=db_bytes()
        cases=[raw+raw[:raw.index(b'\n\n')+2],raw.replace(b'V:3.0.0-r1',b'V:3.0.0-r1\nV:3.0.0-r1',1),
            raw.replace(b'R:bm.vi.lmo',b'R:bm.vi.lmo\nR:bm.vi.lmo'),raw.replace(b'F:usr/lib',b'F:../lib'),
            raw.replace(b'R:bm.vi.lmo',b'R:../bm.vi.lmo'),raw.rstrip(b'\n'),raw+b'\0']
        for body in cases:
            with self.subTest(body=body[-40:]),self.assertRaises(ValueError):idle.installed_db(body)

    def test_supported_content_ids_and_unsupported_ids(self):
        for value in ('1'*40,'X1'+'1'*40,'Q1'+base64.b64encode(bytes.fromhex('1'*40)).decode()):
            with self.subTest(value=value):self.assertEqual(idle.content_id(value),'1'*40)
        for value in (None,'Q1!','X2'+'1'*40,'g'*40,'Q1'+base64.b64encode(b'x').decode()):
            with self.subTest(value=value),self.assertRaises(ValueError):idle.content_id(value)

    def test_five_requires_all_candidate_native_paths_absent(self):
        wanted=build();native='usr/lib/ucode/bmfast.so'
        self.assertEqual(idle.payload_correspondence([dict(path=native,absent=True)],wanted,[native])[native]['absent'],True)
        for row in (pin_row(native),dict(path=native,absent=False),dict(path=native,absent='true')):
            with self.subTest(row=row),self.assertRaises(ValueError):idle.payload_correspondence([row],wanted,[native])

    def test_installed_payload_requires_full_body_mode_owner_size_and_regular_file(self):
        row=pin_row();wanted=build(True);wanted['payload'][row['path']]=dict(sha256=row['sha256'],mode=493,size=1)
        idle.payload_correspondence([row],wanted)
        for field,value in (('mode',420),('mode',511),('uid',1),('gid',1),('size',2),('nlink',2),('type','link')):
            with self.subTest(field=field),self.assertRaises(ValueError):
                changed=copy.deepcopy(row);changed['identity'][field]=value;idle.payload_correspondence([changed],wanted)
        for rows in ([],[row,row],[{**row,'sha256':'0'*64}]):
            with self.subTest(rows=rows),self.assertRaises(ValueError):idle.payload_correspondence(rows,wanted)


class IdleBaselineTests(unittest.TestCase):
    def test_readonly_requires_exact_full_baseline_and_all_five_epochs(self):
        c,s=census(),raw_state();idle.phase_equal((c,s),copy.deepcopy(c),copy.deepcopy(s))
        changes=[lambda c,s:s['planes'].__setitem__('routes4','changed'),lambda c,s:s['processes']['netifd'].__setitem__('startTicks','124'),
            lambda c,s:s['processes']['bm-agent'].__setitem__('pid',999),lambda c,s:s['volatile'].__setitem__('body','changed'),
            lambda c,s:c['firmware'][0].__setitem__('sha256','0'*64),lambda c,s:c.__setitem__('bootId','foreign'),
            lambda c,s:s['hotplug'].pop(),lambda c,s:s.__setitem__('activeJobs',[{'pid':1}])]
        for change in changes:
            with self.subTest(change=change),self.assertRaises(ValueError):
                new_c,new_s=copy.deepcopy(c),copy.deepcopy(s);change(new_c,new_s);idle.phase_equal((c,s),new_c,new_s)

    def test_phase_db_change_is_checked_separately_and_three_restarts_are_explicit(self):
        c,s=census(),raw_state();new_c,new_s=copy.deepcopy(c),copy.deepcopy(s)
        new_c['firmware'][-1]['sha256']='0'*64
        for name in idle.FIVE&{'bm-agent','bm-pppoe-pool','bm-wanbind'}:
            role='bm-pppoe' if name=='bm-pppoe-pool' else name
            new_s['processes'][role]['pid']+=1000
        idle.phase_equal((c,s),new_c,new_s,restarted=True,packages_changed=True)
        with self.assertRaises(ValueError):idle.phase_equal((c,s),new_c,new_s)
        new_s['processes']['bm-agent']['argvSha256']='0'*64
        with self.assertRaises(ValueError):idle.phase_equal((c,s),new_c,new_s,restarted=True)

    def test_config_semantics_allow_only_metadata_changes_expected_from_restore(self):
        c,s=census(),raw_state();new=copy.deepcopy(c)
        for field in ('inode','mtime','ctime'):new['configs'][0]['identity'][field]+=1
        idle.phase_equal((c,s),new,copy.deepcopy(s),config_restored=True)
        with self.assertRaises(ValueError):idle.phase_equal((c,s),new,copy.deepcopy(s))
        for field,value in (('mode',420),('uid',1),('gid',1),('size',1)):
            with self.subTest(field=field),self.assertRaises(ValueError):
                changed=copy.deepcopy(new);changed['configs'][0]['identity'][field]=value;idle.phase_equal((c,s),changed,s,config_restored=True)
        with self.assertRaises(ValueError):
            changed=copy.deepcopy(new);changed['configs'][0]['sha256']='0'*64;idle.phase_equal((c,s),changed,s)

    def test_config_backup_checks_exact_names_bodies_permissions_and_owners(self):
        body=b'config interface loopback\n';c=census();c['configs'][0]=pin_row('/etc/config/network',body,420)
        def archive(mode=420,uid=0,name='etc/config/network',data=body):
            result=io.BytesIO()
            with tarfile.open(fileobj=result,mode='w:gz') as stream:
                entry=tarfile.TarInfo(name);entry.mode=mode;entry.uid=uid;entry.size=len(data);stream.addfile(entry,io.BytesIO(data))
            return result.getvalue()
        self.assertEqual(idle.verify_config_backup(archive(),c),idle.sha(archive()))
        for kwargs in ({'mode':493},{'uid':1},{'name':'etc/config/extra'},{'data':b'changed'}):
            with self.subTest(kwargs=kwargs),self.assertRaises(ValueError):idle.verify_config_backup(archive(**kwargs),c)

    def test_read_set_paths_reject_traversal_links_and_shell_metacharacters(self):
        for name in ('../x','/etc/x','a//b','a/./b','a b','a;id','a$(id)','a`id`'):
            with self.subTest(name=name),self.assertRaises(ValueError):idle.file_program([name])


class IdleControllerTests(unittest.TestCase):
    def test_real_bounded_builder_accepts_all_namespace_entry_points_without_empty_argv(self):
        owner=object.__new__(idle.IdleSession);owner.created=owner.applied=owner.armed=False
        owner.original=owner.foreign=None;owner.old={};owner.row={};owner.guard=lambda:None
        calls=[]
        def command(label,argv,data=b'',**unused):
            idle.ds.timed_command(argv,25000)
            self.assertNotIn('',argv);calls.append(label)
            return b'empty\n'
        owner.command=command
        owner.snapshot=lambda label:(_ for _ in ()).throw(RuntimeError('after namespace'))
        with self.assertRaisesRegex(RuntimeError,'after namespace'):owner.preflight()
        owner.close()
        owner.original=({},{});owner.foreign={}
        owner.snapshot=lambda label:({},{});owner.correspondence=lambda *unused:None
        with patch.object(idle,'phase_equal',return_value=True):owner.close_readonly()
        self.assertEqual(calls,['namespaces','failed-preflight-namespaces','namespaces-closing'])

    def test_live_inventory_owns_lease_and_closes_before_publication(self):
        self.run_case()

    def test_preflight_failure_is_retained_and_normal_readonly_close_still_runs(self):
        self.run_case('preflight')

    def test_close_failure_demotes_top_and_row(self):
        self.run_case('close')

    def test_final_publication_failure_demotes_and_republishes(self):
        self.run_case('publication')

    def test_plan_never_constructs_vm_and_explicitly_reports_current_unknown(self):
        self.run_case(plan=True)

    def test_explicit_transition_dispatches_after_preflight_and_closes_before_publication(self):
        self.run_case(transition=True)

    def test_transition_final_publication_failure_demotes_row_and_top(self):
        self.run_case('publication',transition=True)

    def test_transition_preflight_failure_runs_normal_close_without_install(self):
        self.run_case('preflight',transition=True)

    def test_transition_final_source_body_failure_demotes_publication(self):
        self.run_case('source-provenance',transition=True)

    def run_case(self,fault=None,plan=False,transition=False):
        with tempfile.TemporaryDirectory() as directory:
            out=pathlib.Path(directory)/'out';a=args(out);a.plan=plan;a.inventory_only=not transition
            events=[];saved=[];report_ref={}
            class VM:
                def __init__(self,profile,out,report):
                    events.append('vm');self.report=report;self.out=out;report_ref['row']=report
                def save(self):
                    events.append('save')
                    if fault=='publication' and self.report.get('complete') and not saved:
                        saved.append('failed');raise OSError('publish')
                    idle.save_json(self.out/'result.json',self.report)
            class Session:
                def __init__(self,vm,*unused):
                    events.append('session');self.row=dict(complete=False,cleanupComplete=False,errors=[]);vm.report['idlePackage']=self.row
                def preflight(self):
                    events.append('preflight')
                    if fault=='preflight':raise ValueError('preflight refusal')
                def close_readonly(self):
                    events.append('close_readonly')
                    if fault=='close':raise ValueError('close refusal')
                    self.row.update(cleanupComplete=True,restored=True)
                def close(self):self.close_readonly()
                def transition(self):
                    events.append('transition');self.row.update(complete=True,cleanupComplete=True,
                        packageRollbackProved=True,retainedCandidate=True)
                def guard(self):events.append('guard')
                def provenance(self,label):
                    events.append('provenance-'+label)
                    if fault=='source-provenance':raise ValueError('after-build source drift')
            @contextlib.contextmanager
            def lease(profile):events.append('lease');yield 'owned';events.append('released')
            with patch.object(idle,'frozen_source',return_value=({'path':'manifest'},{})),patch.object(idle,'tool_pins',return_value=[]),\
                    patch.object(idle,'inspect_artifacts',side_effect=[build(),build(True)]),patch.object(idle,'LabSession',VM),\
                    patch.object(idle,'IdleSession',Session),patch.object(idle,'target_lock',lease):
                code=idle.run_idle(a,dict(name='bm-upgrade-acceptance'))
            report=json.loads((out/'result.json').read_text())
            self.assertEqual(report['packageRollbackProved'],transition and not plan and fault!='preflight');self.assertFalse(report['acceptance'])
            if plan:
                self.assertNotIn('vm',events);self.assertEqual(code,0)
                if plan:self.assertIn('unknown',report['state']);self.assertFalse(report['complete'])
            elif transition:
                self.assertEqual(code,1 if fault else 0);self.assertEqual(report['complete'],not bool(fault))
                if fault=='preflight':self.assertNotIn('transition',events);self.assertIn('close_readonly',events)
                else:self.assertLess(events.index('preflight'),events.index('transition'))
                if fault in ('publication','source-provenance'):
                    self.assertFalse(report['retainedCandidate']);self.assertFalse(report['idlePackage']['complete'])
                    self.assertFalse(report['idlePackage']['retainedCandidate']);self.assertIn('publicationError',report['idlePackage'])
            else:
                self.assertLess(events.index('lease'),events.index('session'));self.assertIn('close_readonly',events)
                self.assertEqual(code,1 if fault else 0);self.assertEqual(report['complete'],not bool(fault))
                if fault=='publication':self.assertFalse(report['idlePackage']['complete']);self.assertIn('publicationError',report['idlePackage'])


class IdleCliTests(unittest.TestCase):
    def main(self,extra):
        flags=['package-transition.py','--profile','p','--before-build','old','--after-build','new','--out','out',
            '--before-revision','14','--after-revision','14','--wan','0','--lan','0','--maintenance',*extra]
        with patch.object(sys,'argv',flags):return runpy.run_path(str(RIG/'package-transition.py'))['main']()

    def test_explicit_idle_inventory_dispatches_to_reusable_helper(self):
        with patch.object(idle,'validate_options',return_value={'role':'upgrade'}) as validate,patch.object(idle,'run_idle',return_value=0) as run:
            self.assertEqual(self.main(['--idle-upgrade','--inventory-only']),0)
        self.assertTrue(validate.call_args.args[0].inventory_only);self.assertEqual(run.call_args.args[1],{'role':'upgrade'})

    def test_idle_flags_without_idle_and_default_zero_load_refuse(self):
        for flags in ([],['--inventory-only'],['--before-build-sha256','a'*64],['--source-manifest-sha256','a'*64]):
            with self.subTest(flags=flags),contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit) as raised:
                self.main(flags)
            self.assertEqual(raised.exception.code,2)

    def test_wrong_target_nonzero_load_missing_pin_or_maintenance_refuse(self):
        a=args('/private/out');profile=dict(schema=1,name='bm-upgrade-acceptance',role='upgrade',host='127.0.0.1',port=2223,rigRoot='/private/bm-upgrade-acceptance')
        with patch.object(idle,'load_profile',return_value=profile),patch.object(idle.os,'geteuid',return_value=0,create=True):
            self.assertEqual(idle.validate_options(a),profile)
            for key,value in (('wan',1),('lan',1),('maintenance',False),('after_build_sha256',None),('before_revision',-1)):
                with self.subTest(key=key),self.assertRaises(ValueError):
                    changed=copy.copy(a);setattr(changed,key,value);idle.validate_options(changed)
            for key,value in (('port',2222),('host','192.0.2.1'),('role','scale'),('name','other')):
                with self.subTest(key=key),patch.object(idle,'load_profile',return_value={**profile,key:value}),self.assertRaises(ValueError):idle.validate_options(a)


class IdleTransitionTests(unittest.TestCase):
    def test_after_build_source_body_bookends_refuse_drift_before_an_apk_phase(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);source=root/'source';source.mkdir();file=source/'body.uc';file.write_bytes(b'original')
            manifest=root/'source-hashes.json';manifest.write_text(json.dumps({'body.uc':idle.sha(b'original')}))
            current=build(True);current['sourceProvenance']=dict(manifest=idle.read_file(manifest,1 << 20)[1],files=1)
            self.assertTrue(idle.verify_source_provenance(current)['bodiesVerified'])
            file.write_bytes(b'drift')
            with self.assertRaisesRegex(ValueError,'after-build source drift'):idle.verify_source_provenance(current)
            owner=object.__new__(idle.IdleSession);owner.old=build(True);owner.new=current;owner.stage_ready=owner.armed=True;owner.row={}
            calls=[];owner.guard=lambda:calls.append('guard');owner.vm=SimpleNamespace(save=lambda:calls.append('save'))
            owner.watchdog_check=lambda unused:calls.append('watchdog');owner.command=lambda *unused,**kw:calls.append('install')
            with patch.object(owner,'artifact_builds',wraps=owner.artifact_builds) as artifacts,patch.object(idle,'verify_source_provenance',wraps=idle.verify_source_provenance) as provenance:
                with self.assertRaisesRegex(ValueError,'after-build source drift'):owner.apply_candidate('first')
                with self.assertRaisesRegex(ValueError,'after-build source drift'):owner.rollback_serial('rollback')
                with self.assertRaisesRegex(ValueError,'after-build source drift'):owner.stage()
            artifacts.assert_called_once_with();self.assertEqual(provenance.call_count,3)
            self.assertTrue(all(call.args==(current,) for call in provenance.call_args_list))
            self.assertEqual(calls,['guard','guard','guard'])
            self.assertNotIn('watchdog',calls);self.assertNotIn('install',calls)
            file.write_bytes(b'original');manifest.write_text('{}')
            with self.assertRaisesRegex(ValueError,'after-build manifest drift'):idle.verify_source_provenance(current)

    def test_actual_contract_revision_and_full_readiness_are_required(self):
        value=dict(agent=dict(contractRev=14,backend='ucode',native=dict(rulesSafe=True,autoQualified=False),guard=dict(armed=False)),
            pppoe=dict(read=True,complete=True,total=0,sessions=[]),binding=dict(read=True,complete=True,instances=[],configured=[],core=dict(bindings=0)))
        self.assertEqual(idle.ready_value(json.dumps(value).encode(),14),value)
        changes=[lambda v:v['agent'].__setitem__('contractRev',13),lambda v:v['agent'].__setitem__('contractRev',True),
            lambda v:v['agent'].__setitem__('backend','native'),lambda v:v['agent']['native'].__setitem__('autoQualified',True),
            lambda v:v['agent']['guard'].__setitem__('armed',True),lambda v:v['pppoe'].__setitem__('read',False),
            lambda v:v['pppoe'].__setitem__('complete',False),lambda v:v['pppoe'].__setitem__('total',1),
            lambda v:v['binding'].__setitem__('complete',False),lambda v:v['binding']['core'].__setitem__('bindings',1),
            lambda v:v.__setitem__('agent',None)]
        for change in changes:
            with self.subTest(change=change),self.assertRaises(ValueError):
                altered=copy.deepcopy(value);change(altered);idle.ready_value(json.dumps(altered).encode(),14)

    def test_exact_package_phase_order_and_finite_return_proofs(self):
        owner=object.__new__(idle.IdleSession);events=[];owner.row={};owner.vm=SimpleNamespace(save=lambda:None)
        for name in ('stage','arm','disarm','close_kit','guard'):
            setattr(owner,name,lambda name=name:events.append(name))
        owner.apply_candidate=lambda label:events.append('candidate-'+label)
        owner.rollback_serial=lambda mode:events.append('old-'+mode)
        owner.snapshot=lambda *a,**k:({},{});owner.correspondence=lambda *a:events.append('correspondence')
        owner.new=build(True);owner.transition()
        self.assertEqual(events,['stage','arm','candidate-first','old-rollback','candidate-final','disarm','close_kit','correspondence','guard'])
        self.assertTrue(owner.row['complete']);self.assertTrue(owner.row['packageRollbackProved']);self.assertTrue(owner.row['cleanupComplete'])
        self.assertFalse(owner.row['restored']);self.assertTrue(owner.row['retainedCandidate'])

    def test_single_normal_old_restore_never_repeats_candidate_or_serial_remove(self):
        owner=object.__new__(idle.IdleSession);events=[]
        owner.created=owner.armed=owner.arm_attempted=owner.applied=True;owner.directory={};owner.watchdog={}
        owner.normal_undo_attempted=False;owner.old=build();owner.row={};owner.vm=SimpleNamespace(save=lambda:None)
        owner.normal_undo_epoch=lambda:events.append('current-epoch')
        owner.rollback_serial=lambda mode:events.append('old-'+mode)
        owner.disarm=lambda:events.append('disarm');owner.close_kit=lambda:events.append('exact-kit-close')
        owner.snapshot=lambda *a,**k:({},{});owner.correspondence=lambda *a:events.append('old-proof');owner.guard=lambda:None
        owner.close();self.assertEqual(events,['current-epoch','old-undo','disarm','exact-kit-close','old-proof'])
        self.assertTrue(owner.row['restored']);self.assertFalse(owner.row['complete']);self.assertTrue(owner.row['nativeAbsenceRestored'])
        with self.assertRaisesRegex(ValueError,'single finite'):owner.close()
        self.assertEqual(events.count('old-undo'),1)

    def test_unknown_creation_or_arm_refuses_adoption_and_cleanup(self):
        for directory,arm,watchdog in ((None,False,None),({},True,None)):
            with self.subTest(directory=directory,arm=arm):
                owner=object.__new__(idle.IdleSession);owner.created=True;owner.directory=directory
                owner.arm_attempted=arm;owner.armed=False;owner.watchdog=watchdog
                with self.assertRaises(ValueError):owner.close()

    def test_normal_undo_config_is_explicit_and_recognized_not_generic_baseline_relaxation(self):
        c,s=census(),raw_state();body=idle.semantic_file(c['configs'][0]);name=c['configs'][0]['path'].removeprefix('/etc/config/')
        defaults={**body,'sha256':'0'*64};allowed=dict(original={name:body},allowed={name:[body,defaults]})
        changed=copy.deepcopy(c);changed['configs'][0]['sha256']='0'*64
        idle.phase_equal((c,s),changed,s,restarted=None,config_restored=True,packages_changed=True,normal_undo_config=allowed)
        with self.assertRaises(ValueError):idle.phase_equal((c,s),changed,s,config_restored=True,packages_changed=True)
        for field,value in (('sha256','f'*64),('mode',511),('uid',1),('nlink',2)):
            with self.subTest(field=field),self.assertRaises(ValueError):
                invalid=copy.deepcopy(changed)
                (invalid['configs'][0] if field=='sha256' else invalid['configs'][0]['identity'])[field]=value
                idle.phase_equal((c,s),invalid,s,restarted=None,config_restored=True,packages_changed=True,normal_undo_config=allowed)

    def test_real_direct_builder_renders_every_remote_family_and_scripts(self):
        owner=object.__new__(idle.IdleSession);owner.counter=0;owner.cleanup_mode=False;owner.deadline=time.monotonic()+60
        owner.cleanup_deadline=owner.deadline;owner.row={'commands':[]};owner.guard=lambda:None
        owner.vm=SimpleNamespace(ssh=['unexecuted-ssh'],out=pathlib.Path('/unexecuted'),save=lambda:None)
        calls=[]
        def bounded(argv,**kwargs):
            calls.append(argv);kwargs['record'].update(remoteSystemReturns=[0],remoteDescendantsUnknown=False,
                cleanup={'stopped':True},stdout={'truncated':False},stderr={'truncated':False})
            return dict(stdout=b'',stderr=b'bm-decision-command rc=0\n')
        remote='/tmp/bm-rig-transition-1791585813850468921'
        families=[['/usr/bin/ucode','--','-'],['/usr/bin/ucode','--','-','bm-upgrade-acceptance',idle.UBUSD_SHA256],
            ['/usr/bin/ucode','--','-','bm-upgrade-acceptance',remote],['/bin/sh','-c','test "$(uci -q get bm_agent.main.native)" = 0'],
            ['/bin/cat',idle.DB],['/bin/tar','-C','/','-czf','-','etc/config'],['/bin/tar','-C','/','-czf','-','-T','-'],
            ['/usr/bin/ucode','-e',idle.PUT_CODE.replace('262145','33554433').replace('262144','33554432'),'--',remote+'/owner',remote,'0'*64],
            ['/bin/sh','-s'],*([ '/bin/sh',remote+'/'+name,*extra] for name,extra in
                (('apply.sh',['first']),('apply.sh',['final']),('finalize.sh',['first']),('finalize.sh',['final']),('arm.sh',[]),('disarm.sh',[]))),
            ['/bin/cat',remote+'/new-first.log']]
        with patch.object(idle.ds,'bounded_command',side_effect=bounded):
            for index,argv in enumerate(families):
                with self.subTest(argv=argv):owner.command(str(index),argv,b'input',seconds=120 if 'apply.sh' in ' '.join(argv) else 25)
        self.assertEqual(len(calls),len(families));self.assertTrue(all('bm-decision-command' in row[-1] for row in calls))
        real=idle.ds.timed_command;renders=[]
        def render(argv,ms):renders.append((argv,ms));return real(argv,ms)
        with patch.object(idle.ds,'timed_command',side_effect=render):
            scripts=idle.package_scripts(remote,census()['bootId'],'a'*32,build(),build(True),b'guard',b'config',b'ready')
        self.assertEqual(set(scripts),{'apply.sh','finalize.sh','restore.sh','restore-body.sh','watchdog.sh','arm.sh','disarm.sh'})
        self.assertTrue(renders);self.assertTrue(any(argv[:2]==['apk','del'] for argv,ms in renders))
        self.assertTrue(any(argv[:2]==['apk','add'] for argv,ms in renders))
        self.assertEqual({argv[0] for argv,ms in renders if argv[0].startswith('/etc/init.d/')},
            {'/etc/init.d/'+n for n in idle.SERVICES})
        self.assertTrue(all('' not in argv and 0<ms<=120000 for argv,ms in renders))

    def test_full_original_payload_backup_rejects_body_member_mode_owner_and_duplicate(self):
        rows=[pin_row('usr/share/old.uc',b'old',420)]
        def archive(name='usr/share/old.uc',data=b'old',mode=420,uid=0,duplicate=False):
            stream=io.BytesIO()
            with tarfile.open(fileobj=stream,mode='w:gz') as tar:
                info=tarfile.TarInfo(name);info.size=len(data);info.mode=mode;info.uid=uid
                tar.addfile(info,io.BytesIO(data))
                if duplicate:tar.addfile(info,io.BytesIO(data))
            return stream.getvalue()
        idle.verify_payload_backup(archive(),rows)
        for change in ({'name':'../other'},{'data':b'bad'},{'mode':511},{'uid':1},{'duplicate':True}):
            with self.subTest(change=change),self.assertRaises(ValueError):idle.verify_payload_backup(archive(**change),rows)


class IdleNativeTests(unittest.TestCase):
    def test_exact_foreign_guard_executes_absence_presence_and_parent_fences(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);defaults=root/'etc/uci-defaults/luci-i18n-bm-vi'
            defaults.parent.mkdir(parents=True);other=root/'lib/apk/packages/luci-i18n-bm-vi.list'
            other.parent.mkdir(parents=True);other.write_bytes(b'list');other.chmod(0o644)
            literal=str(defaults).lstrip('/')
            prefix=idle.GUARD.split('function fence(){',1)[0].replace(idle.TRANSLATION_DEFAULTS,literal)
            def read(paths):
                got=self.execute([str(p).lstrip('/') for p in paths]);self.assertEqual(got.returncode,0,got.stderr)
                return json.loads(got.stdout)
            def run(rows):return self.native((prefix+'\nfor(let row in '+json.dumps(rows)+")foreign(row);print('checked\\n');").encode())
            baseline=read([defaults,other]);self.assertEqual(run(baseline).returncode,0)
            defaults.write_bytes(b'script');defaults.chmod(0o644)
            self.assertNotEqual(run(baseline).returncode,0)
            present=read([defaults,other]);self.assertEqual(run(present).returncode,0)
            defaults.unlink();self.assertNotEqual(run(present).returncode,0)
            self.assertEqual(run(baseline).returncode,0)
            for fault in ('missing-other','other-absent','linked-parent','missing-parent','changed-other'):
                with self.subTest(fault=fault):
                    changed=copy.deepcopy(baseline)
                    if fault=='missing-other':other.unlink()
                    if fault=='other-absent':changed[1]=dict(path=str(other).lstrip('/'),absent=True)
                    if fault=='linked-parent':defaults.parent.rmdir();defaults.parent.symlink_to(root/'lib',target_is_directory=True)
                    if fault=='missing-parent':defaults.parent.rmdir()
                    if fault=='changed-other':other.write_bytes(b'changed')
                    self.assertNotEqual(run(changed).returncode,0)
                    if fault=='linked-parent':defaults.parent.unlink();defaults.parent.mkdir()
                    if fault=='missing-parent':defaults.parent.mkdir()
                    if fault in ('missing-other','changed-other'):other.write_bytes(b'list');other.chmod(0o644)
                    baseline=read([defaults,other])
            defaults.parent.rmdir();missing=read([defaults,other]);self.assertIn('missingParent',missing[0])
            self.assertEqual(run(missing).returncode,0)
            defaults.parent.mkdir();self.assertNotEqual(run(missing).returncode,0)

    def runtime(self):
        binary=os.environ.get('UCODE_BIN') or shutil.which('ucode');self.assertTrue(binary,'actual pinned UCODE_BIN required')
        return [binary,*(['-L',os.environ['UCODE_FS_DIR']+'/*.so'] if os.environ.get('UCODE_FS_DIR') else [])]

    def execute(self,paths):
        return subprocess.run([*self.runtime(),'--','-'],input=idle.file_program(paths),capture_output=True,timeout=10)

    def native(self,code):
        return subprocess.run([*self.runtime(),'--','-'],input=code,capture_output=True,timeout=15)

    def directory(self,path):
        s=path.stat();return dict(dev=dict(major=os.major(s.st_dev),minor=os.minor(s.st_dev)),inode=s.st_ino,
            uid=s.st_uid,gid=s.st_gid,mode=s.st_mode&0o777)

    def process(self):
        p=pathlib.Path('/proc')/str(os.getpid());text=(p/'stat').read_text();start=text[text.rindex(') ')+2:].split(' ')[19]
        return dict(pid=os.getpid(),startTicks=start,exe=os.readlink(p/'exe'),exeSha256=idle.sha((p/'exe').read_bytes()),
            argvSha256=idle.sha((p/'cmdline').read_bytes()),uids=[os.getuid()]*4)

    def local_target(self,code):
        return code.replace(b"'bm-upgrade-acceptance'",json.dumps(pathlib.Path('/proc/sys/kernel/hostname').read_text().strip()).encode())

    def test_exact_fresh_kit_metadata_and_cas_execute_real_fs_process_scan_and_five_fence(self):
        root=pathlib.Path('/tmp')/('bm-rig-transition-'+str(time.time_ns()));root.mkdir(mode=0o700)
        try:
            for name in ('owner','state.uc'):(root/name).write_bytes(b'owned body');(root/name).chmod(0o600)
            proc=self.process();expected=dict(path=str(root),ownerPath=str(root),helpers=[],
                boot=pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                processes={n:proc for n in ('bm-agent','bm-pppoe','bm-wanbind','netifd','ubusd')},
                directory=self.directory(root),allowed={'owner':True,'state.uc':True})
            got=self.native(self.local_target(idle.kit_program(expected)));self.assertEqual(got.returncode,0,got.stderr)
            current=json.loads(got.stdout);self.assertEqual(len(current['files']),2)
            for fault in ('unknown','changed-mode','changed-body','held-owned-fd','known-helper-alive','epoch'):
                with self.subTest(fault=fault):
                    changed=copy.deepcopy(expected);handle=None
                    if fault=='unknown':(root/'foreign').write_text('x')
                    if fault=='changed-mode':(root/'owner').chmod(0o644)
                    if fault=='changed-body':(root/'owner').write_bytes(b'changed')
                    if fault=='held-owned-fd':handle=(root/'owner').open('rb')
                    if fault=='known-helper-alive':changed['helpers']=[dict(pid=proc['pid'],startTicks=proc['startTicks'])]
                    if fault=='epoch':changed['processes']['netifd']['startTicks']='0'
                    refused=self.native(self.local_target(idle.kit_program(changed,current)))
                    self.assertNotEqual(refused.returncode,0,refused.stderr);self.assertTrue((root/'owner').exists())
                    if handle:handle.close()
                    if fault=='unknown':(root/'foreign').unlink()
                    if fault=='changed-mode':(root/'owner').chmod(0o600)
                    if fault=='changed-body':(root/'owner').write_bytes(b'owned body')
                    # A legitimate test edit changes full timestamps; refresh
                    # only the fixture's current receipt before the next fault.
                    got=self.native(self.local_target(idle.kit_program(expected)));self.assertEqual(got.returncode,0,got.stderr);current=json.loads(got.stdout)
            closed=self.native(self.local_target(idle.kit_program(expected,current)))
            self.assertEqual(closed.returncode,0,closed.stderr);self.assertEqual(closed.stdout,b'closed\n');self.assertFalse(root.exists())
        finally:
            if root.exists():shutil.rmtree(root)

    def test_exact_config_restore_executes_original_apknew_and_known_extra_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);config=root/'etc/config';config.mkdir(parents=True,mode=0o755);kit=root/'kit';kit.mkdir()
            original={'bm_agent':b'original config\n','bm_agent.apk-new':b'original apk-new\n'}
            for name,body in original.items():(config/name).write_bytes(body);(config/name).chmod(0o600)
            tar=io.BytesIO()
            with tarfile.open(fileobj=tar,mode='w:gz') as archive:
                for name,body in original.items():
                    entry=tarfile.TarInfo('etc/config/'+name);entry.mode=0o600;entry.size=len(body);archive.addfile(entry,io.BytesIO(body))
            backup=kit/'config.tar.gz';backup.write_bytes(tar.getvalue())
            originals={n:dict(sha256=idle.sha(b),mode=384,size=len(b),uid=0,gid=0) for n,b in original.items()}
            default=dict(sha256=idle.sha(b'package default\n'),mode=420,size=16)
            expected=dict(backup=str(backup),backupSha256=idle.sha(tar.getvalue()),original=originals,
                allowed={**{n:[v] for n,v in originals.items()},'new_config.apk-new':[default]},directory=dict(type='directory',**self.directory(config)))
            code=idle.source_program(expected,idle.CONFIG_RESTORE.replace('/etc/config',str(config)).replace('/bin/tar -C / -xzf','/bin/tar -C '+str(root)+' -xzf'))
            for fault in ('unknown-extra','wrong-body','wrong-mode','link','missing-original','wrong-backup','wrong-directory',None):
                with self.subTest(fault=fault):
                    for name in list(config.iterdir()):name.unlink()
                    for name,body in original.items():(config/name).write_bytes(body);(config/name).chmod(0o600)
                    extra=config/'new_config.apk-new';extra.write_bytes(b'package default\n');extra.chmod(0o644)
                    variant=expected
                    if fault=='unknown-extra':(config/'foreign').write_text('unowned')
                    if fault=='wrong-body':extra.write_bytes(b'wrong')
                    if fault=='wrong-mode':extra.chmod(0o777)
                    if fault=='link':extra.unlink();extra.symlink_to(config/'bm_agent')
                    if fault=='missing-original':(config/'bm_agent').unlink()
                    if fault=='wrong-backup':variant={**expected,'backupSha256':'0'*64}
                    if fault=='wrong-directory':variant={**expected,'directory':{**expected['directory'],'inode':0}}
                    actual=idle.source_program(variant,idle.CONFIG_RESTORE.replace('/etc/config',str(config)).replace('/bin/tar -C / -xzf','/bin/tar -C '+str(root)+' -xzf'))
                    got=self.native(actual);self.assertEqual(got.returncode==0,fault is None,got.stderr)
                    if fault is None:
                        self.assertEqual(got.stdout,b'configuration-restored\n');self.assertEqual({p.name:p.read_bytes() for p in config.iterdir()},original)

    def test_exact_guest_package_db_and_payload_guard_executes_regex_and_native_absence(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);database=root/'installed';path=root/'usr/lib/ucode/bmfast.so';path.parent.mkdir(parents=True)
            database.write_bytes(db_bytes());dbstamp=database.stat()
            old,new=build(),build(True);native=dict(sha256=idle.sha(b'native'),mode=493,size=6,uid=0,gid=0)
            new['packages']['bm-native']['payload']={'usr/lib/ucode/bmfast.so':native}
            original_config=root/'etc/config/bm_agent';original_config.parent.mkdir(parents=True);original_config.write_bytes(b'preserved original, not package default')
            default=dict(sha256=idle.sha(b'package default'),mode=420,size=15,uid=0,gid=0)
            for artifact in (old,new):
                artifact['payload']['etc/config/bm_agent']=default
                artifact['packages']['bm-agent']['payload']['etc/config/bm_agent']=default
            new['payload']['usr/lib/ucode/bmfast.so']=native
            expected=dict(known=idle.artifact_choices(old,new),required=sorted(idle.FIVE),paths=idle.phase_payload_paths(old,new),
                dbIdentity=dict(type='file',dev=dict(major=os.major(dbstamp.st_dev),minor=os.minor(dbstamp.st_dev)),uid=0,gid=0,mode=dbstamp.st_mode&0o777,nlink=1),
                foreign={n:v.decode() for n,v in idle.db_correspondence(idle.installed_db(db_bytes()),old).items()})
            code=idle.GUARD.split('fence();let selected=packages();',1)[0]+"printf('%J\\n',packages());"
            code=code.replace('/lib/apk/db/installed',str(database)).replace("file('/'+p,files[p])","file("+json.dumps(str(root)+'/')+"+p,files[p])").replace("absent('/'+p)","absent("+json.dumps(str(root)+'/')+"+p)")
            for fault in (None,'native-present-valid','missing-native','untracked-native','foreign-DB','wrong-CID','file-mode','file-body'):
                with self.subTest(fault=fault):
                    if path.exists():path.unlink()
                    raw=db_bytes(fault in ('native-present-valid','missing-native','file-mode','file-body'))
                    if fault not in (None,'missing-native','foreign-DB','wrong-CID'):path.write_bytes(b'native');path.chmod(0o755)
                    if fault=='foreign-DB':raw=raw.replace(b'V:2.4.1',b'V:2.4.2')
                    if fault=='wrong-CID':raw=raw.replace(b'Q1ERER',b'Q1EhER',1)
                    if fault=='file-mode':path.chmod(0o777)
                    if fault=='file-body':path.write_bytes(b'changed')
                    database.write_bytes(raw);got=self.native(idle.source_program(expected,code))
                    self.assertEqual(got.returncode==0,fault in (None,'native-present-valid'),got.stderr)
                    self.assertEqual(original_config.read_bytes(),b'preserved original, not package default')

    def test_all_exact_guest_helpers_compile_and_generated_shells_pass_real_parser(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);(root/'ubus.uc').write_text("export function connect(){die('explicit nonexecuting import fixture');};\n")
            expected=dict(path='/tmp/bm-rig-transition-1791585813850468921',ownerPath='/tmp/bm-rig-transition-1791585813850468921',helpers=[],processes={},boot=census()['bootId'],directory={},allowed={})
            helpers={'guard':idle.source_program({},idle.GUARD),'config':idle.source_program({},idle.CONFIG_RESTORE),
                'ready':idle.READY.encode(),'state':(RIG/'notify-ordinary-state.uc').read_bytes(),
                'kit':idle.kit_program(expected),'kit-cas':idle.kit_program(expected,{}),'closure':idle.process_program(expected),
                'exclusive-mkdir-fence':idle.fence_program(expected,"print('nonexecuting tail\\n');")}
            for name,body in helpers.items():
                with self.subTest(helper=name):
                    source=root/(name+'.uc');source.write_bytes(body)
                    got=subprocess.run([*self.runtime(),'-L',str(root)+'/*.uc','-c','-o','/dev/null',str(source)],capture_output=True,timeout=10)
                    self.assertEqual(got.returncode,0,got.stderr)
            for name,body in idle.package_scripts(expected['path'],expected['boot'],'a'*32,build(),build(True),b'guard',b'config',b'ready').items():
                with self.subTest(script=name):
                    got=subprocess.run(['/bin/sh','-n'],input=body.encode(),capture_output=True,timeout=5)
                    self.assertEqual(got.returncode,0,got.stderr)

    def test_exact_file_reader_executes_body_metadata_existing_and_missing_parent(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);file=root/'body';file.write_bytes(b'body\0\xff');file.chmod(0o600)
            paths=[str(file).lstrip('/'),str(root/'absent').lstrip('/'),str(root/'missing'/'native.so').lstrip('/')]
            got=self.execute(paths);self.assertEqual(got.returncode,0,got.stderr);rows={r['path']:r for r in json.loads(got.stdout)}
            self.assertEqual(rows[paths[0]]['sha256'],idle.sha(file.read_bytes()));self.assertEqual(rows[paths[0]]['identity']['mode'],384)
            self.assertTrue(rows[paths[1]]['absent']);self.assertEqual(rows[paths[2]]['missingParent'],str(root/'missing'))

    def test_exact_file_reader_refuses_linked_parents_and_hardlinked_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);file=root/'body';file.write_bytes(b'body');(root/'alias').symlink_to(root,target_is_directory=True)
            (root/'hard').hardlink_to(file)
            for path in (root/'alias'/'body',file):
                with self.subTest(path=path):self.assertNotEqual(self.execute([str(path).lstrip('/')]).returncode,0)

    def test_exact_namespace_posix_expression_executes_and_refuses_retained_cases(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory)
            program=idle.NAMESPACE.replace("fs.lsdir('/tmp')","fs.lsdir("+json.dumps(str(root))+")").replace("fs.lstat(path)","fs.lstat("+json.dumps(str(root)+'/')+"+name)").encode()
            def run(allowed=None):return subprocess.run([*self.runtime(),'--','-',*([allowed] if allowed is not None else [])],input=program,capture_output=True,timeout=5)
            self.assertEqual(run().returncode,0)
            for name in ('bm-rig-transition-123','bm-rig-transition-123-source-witness','bm-rig-transition-123-receiver-witness'):
                with self.subTest(name=name):
                    file=root/name;file.mkdir(mode=0o700);before=file.lstat()
                    got=run();self.assertNotEqual(got.returncode,0);self.assertIn(b'idle retained diagnostic namespace',got.stderr)
                    row=json.loads(got.stdout);self.assertEqual(row['kind'],'idleRetainedDiagnosticNamespace')
                    self.assertEqual((row['basename'],row['path']),(name,'/tmp/'+name));identity=row['identity']
                    self.assertEqual(identity,dict(type='directory',dev=dict(major=os.major(before.st_dev),minor=os.minor(before.st_dev)),
                        inode=before.st_ino,uid=before.st_uid,gid=before.st_gid,mode=before.st_mode&0o777,
                        nlink=before.st_nlink,size=before.st_size,mtime=int(before.st_mtime),ctime=int(before.st_ctime)))
                    self.assertLessEqual(len(got.stdout),2048);self.assertTrue(file.is_dir())
                    wrong=run('/tmp/bm-rig-transition-999');self.assertNotEqual(wrong.returncode,0)
                    self.assertEqual(json.loads(wrong.stdout)['basename'],name);self.assertTrue(file.is_dir())
                    self.assertEqual(run('/tmp/'+name).returncode,0);file.rmdir()

    def test_exact_namespace_native_census_cap_refuses_without_misleading_empty_or_partial_diagnostic(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory)
            for i in range(4097):(root/('entry-'+str(i))).touch()
            program=idle.NAMESPACE.replace("fs.lsdir('/tmp')","fs.lsdir("+json.dumps(str(root))+")").encode()
            got=subprocess.run([*self.runtime(),'--','-'],input=program,capture_output=True,timeout=5)
            self.assertNotEqual(got.returncode,0);self.assertEqual(got.stdout,b'');self.assertIn(b'idle tmp census',got.stderr)
            self.assertEqual(len(list(root.iterdir())),4097)


class IdleKitCardinalityNativeTests(unittest.TestCase):
    runtime=IdleNativeTests.runtime
    native=IdleNativeTests.native
    directory=IdleNativeTests.directory
    process=IdleNativeTests.process
    local_target=IdleNativeTests.local_target

    def test_fixed33_ordinary_and29_check_native_metadata_and_close(self):
        for mode,extensions,count in (('ordinary',(),33),('signature-check',('signed-state.tar.gz','trial.pub'),29),('signed-negatives',('signed-state.tar.gz','trial.pub'),29)):
            spec=IdleKitNamespaceTests().spec(mode,extensions);names,limit=idle.kit_namespace(spec)
            root=pathlib.Path('/tmp')/('bm-rig-transition-'+str(time.time_ns()));root.mkdir(mode=0o700)
            try:
                for name in names:(root/name).write_bytes(b'owned body');(root/name).chmod(0o600)
                proc=self.process();expected=dict(path=str(root),ownerPath=str(root),helpers=[],
                    boot=pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                    processes={n:proc for n in ('bm-agent','bm-pppoe','bm-wanbind','netifd','ubusd')},
                    directory=self.directory(root),allowed={n:True for n in names},namespaceSpec=spec)
                got=self.native(self.local_target(idle.kit_program(expected)))
                self.assertEqual(got.returncode,0,got.stderr);current=json.loads(got.stdout)
                self.assertEqual(len(current['files']),count)
                (root/'unexpected').write_bytes(b'x');(root/'unexpected').chmod(0o600)
                bad=self.native(self.local_target(idle.kit_program(expected)))
                self.assertNotEqual(bad.returncode,0);(root/'unexpected').unlink()
                got=self.native(self.local_target(idle.kit_program(expected)));self.assertEqual(got.returncode,0,got.stderr)
                closed=self.native(self.local_target(idle.kit_program(expected,json.loads(got.stdout))))
                self.assertEqual(closed.returncode,0,closed.stderr);self.assertFalse(root.exists())
            finally:
                if root.exists():shutil.rmtree(root)


class OwnedNamespaceExtractionTests(unittest.TestCase):
    def test_specialized_literal_and_existing_emitters_keep_exact_output_hashes(self):
        self.assertEqual(idle.sha(idle.OWNED_PROCESS_CLOSURE.encode()),'0f0b1948f320a35dff6a5a83bbe4b68f017710021b304dc9af3f344b57a7f276')
        self.assertNotIn('1791585813850468921',idle.OWNED_PROCESS_CLOSURE)
        fixtures=[({},'85f7f79240a50fba986b874f111bc4c3017beffeddde293e822bd115cb189480','921210254c8c505251ccc4a3f5c813f5fe465b2087a8eca6739580f262b5d7cf'),
            (dict(path='/tmp/bm-rig-transition-1234567890123456789',boot='f'*36,processes={}),
             '171772bb23c6a09fb349f470d959e766f5e457c90d9681bbdf51707a66be3185','22c83cb10e589b50365d57da857c90efaf0fe9079c19d9b99d804809c5f91881')]
        for expected,process,fence in fixtures:
            with self.subTest(expected=expected):
                self.assertEqual(idle.sha(idle.process_program(expected)),process)
                self.assertEqual(idle.sha(idle.fence_program(expected,"print('fixture\\n');")),fence)
        self.assertEqual(idle.sha(idle.scanner_source().encode()),'a767833b44ecc619979a48412d602b1121986e2974825f7e1f4de580639e3f93')

    def test_missing_duplicate_namespace_or_fence_shape_refuses_before_emission(self):
        fixed="match(wanted,/^\\/tmp\\/bm-rig-transition-[0-9]{10,20}$/)"
        original=idle.OWNED_PROCESS_CLOSURE
        self.assertEqual(original.count(fixed),1)
        for changed in (original.replace(fixed,'true'),original+fixed):
            for name in ('process_program','scanner_source'):
                with self.subTest(name=name,changed=changed[-100:]),patch.object(idle,'OWNED_PROCESS_CLOSURE',changed),self.assertRaises(ValueError):
                    getattr(idle,name)(*([{}] if name=='process_program' else []))
        with patch.object(idle,'OWNED_PROCESS_CLOSURE',original.replace('function fence(){','function other(){')),self.assertRaises(ValueError):
            idle.fence_program({},'')


class OwnedNamespaceNativeTests(unittest.TestCase):
    runtime=IdleNativeTests.runtime
    native=IdleNativeTests.native
    process=IdleNativeTests.process
    local_target=IdleNativeTests.local_target
    def test_extracted_full_scanner_executes_owned_fd_cwd_and_epoch_refusals(self):
        root=pathlib.Path('/tmp')/('bm-rig-transition-'+str(time.time_ns()));root.mkdir(mode=0o700)
        prior=pathlib.Path.cwd()
        try:
            file=root/'owned';file.write_bytes(b'owned bytes')
            proc=self.process();expected=dict(path=str(root),ownerPath=str(root),helpers=[],
                boot=pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                processes={n:copy.deepcopy(proc) for n in ('bm-agent','bm-pppoe','bm-wanbind','netifd','ubusd')})
            def run(value):return self.native(self.local_target(idle.process_program(value)))
            got=run(expected);self.assertEqual(got.returncode,0,got.stderr)
            receipt=json.loads(got.stdout);self.assertGreater(len(receipt['processes']),0)
            self.assertTrue(all(row['directoryHandleClosed'] for row in receipt['processes']))
            for fault in ('held-fd','held-cwd','epoch','roles','owner-path','foreign-path','known-helper'):
                with self.subTest(fault=fault):
                    changed=copy.deepcopy(expected);handle=None
                    if fault=='held-fd':handle=file.open('rb')
                    if fault=='held-cwd':os.chdir(root)
                    if fault=='epoch':changed['processes']['netifd']['startTicks']='0'
                    if fault=='roles':changed['processes'].pop('ubusd')
                    if fault=='owner-path':changed['ownerPath']+='-foreign'
                    if fault=='foreign-path':changed['path']='/tmp/foreign';changed['ownerPath']=changed['path']
                    if fault=='known-helper':changed['helpers']=[dict(pid=proc['pid'],startTicks=proc['startTicks'])]
                    refused=run(changed);self.assertNotEqual(refused.returncode,0,refused.stderr)
                    self.assertTrue(file.exists())
                    if handle:handle.close()
                    os.chdir(prior)
            self.assertEqual(run(expected).returncode,0)
        finally:
            os.chdir(prior);shutil.rmtree(root)


class IdleReadinessProjectionTests(unittest.TestCase):
    @staticmethod
    def production_inputs():
        old,new=build(),build(True)
        for phase,one in (('old',old),('new',new)):
            for name,package in one['packages'].items():
                package['payload'].update({f'usr/share/bm/{name}/{index:04d}.uc':dict(
                    sha256=idle.sha((phase+name+str(index)).encode()),size=1024+index,mode=420,uid=0,gid=0)
                    for index in range(256)})
                one['payload'].update(package['payload'])
        publisher=dict(pid=1,startTicks='1',exe='/bin/busybox',exeSha256='a'*64,argvSha256='b'*64,uids=[0]*4)
        expected=dict(path='/tmp/bm-rig-transition-1234567890123456789',boot='1'*36,
            directory=dict(type='directory',dev=dict(major=1,minor=1),inode=7,uid=0,gid=0,mode=448),
            publishers={n:copy.deepcopy(publisher) for n in ('netifd','ubusd')},
            firmware=[pin_row('usr/bin/ucode')],hotplug=[pin_row('etc/hotplug.d/iface/90-bm')],
            artifacts={'owner':dict(sha256='c'*64,size=53,mode=384)},
            baseline=dict(planes=[dict(name=f'plane{n}',body='baseline-only'*128) for n in range(80)]),
            known=idle.artifact_choices(old,new),required=sorted(old['packages']),paths=idle.phase_payload_paths(old,new),
            foreign={f'foreign-{n}':f'P:foreign-{n}\nV:1\nA:noarch\nC:X1'+('d'*40)+'\n' for n in range(200)},
            foreignFiles=[pin_row('usr/lib/lua/luci/i18n/bm.vi.lmo')],dbIdentity=pin_row()['identity'])
        return expected,old,new

    def test_production_sized_payload_projects_only_consumed_static_fence_and_phase_contexts(self):
        expected,old,new=self.production_inputs();original=copy.deepcopy(expected)
        body=idle.restart_readiness_program(expected,old,new)
        line,code=body.split(b'\n',1);projected=json.loads(json.loads(line[len(b'let expected=json('):-2]))
        keys={'path','boot','directory','publishers','firmware','hotplug','artifacts','phases'}
        self.assertEqual(set(projected),keys);self.assertEqual(expected,original)
        for name in keys-{'phases'}:self.assertEqual(projected[name],expected[name])
        contexts={phase:idle.readiness_context(one,one['readinessContext']['contractRevision']) for phase,one in (('old',old),('new',new))}
        self.assertEqual(projected['phases'],contexts)
        legacy=idle.source_program({**expected,'phases':contexts},code.decode())
        self.assertGreater(len(legacy),256<<10);self.assertLess(len(body),256<<10)
        self.assertNotIn(b'baseline-only',body)
        # Full guard still receives the full independent proof graph.
        self.assertIn(b'baseline-only',idle.source_program(expected,idle.GUARD))
        with self.assertRaisesRegex(ValueError,'generated readiness body cap'):
            idle.package_scripts(expected['path'],expected['boot'],'a'*32,old,new,b'guard',b'config',legacy)
        self.assertTrue(idle.package_scripts(expected['path'],expected['boot'],'a'*32,old,new,b'guard',b'config',body))

    def test_projection_refuses_missing_keys_nested_dependencies_and_future_unreviewed_access(self):
        expected,old,new=self.production_inputs()
        for key in ('path','boot','directory','publishers','firmware','hotplug','artifacts'):
            value=copy.deepcopy(expected);del value[key]
            with self.subTest(missing=key),self.assertRaisesRegex(ValueError,'waiter required static fence keys'):
                idle.restart_readiness_program(value,old,new)
        changes=[lambda v:v.__setitem__('publishers',[]),lambda v:v['directory'].pop('inode'),
            lambda v:v['directory'].__setitem__('dev',{}),lambda v:v['publishers']['netifd'].pop('startTicks'),
            lambda v:v['publishers']['ubusd'].__setitem__('uids',[]),lambda v:v.__setitem__('firmware',{}),
            lambda v:v['firmware'][0]['identity'].pop('inode'),lambda v:v['hotplug'][0].pop('sha256'),
            lambda v:v['artifacts']['owner'].pop('size'),lambda v:v.__setitem__('artifacts',[])]
        for index,change in enumerate(changes):
            value=copy.deepcopy(expected);change(value)
            with self.subTest(shape=index),self.assertRaisesRegex(ValueError,'waiter'):
                idle.restart_readiness_program(value,old,new)
        for access in ('expected.baseline','expected["baseline"]','expected'):
            with self.subTest(access=access),patch.object(idle,'RESTART_READY',idle.RESTART_READY+'\nprint('+access+');'),self.assertRaisesRegex(ValueError,'emitted dependency shape'):
                idle.restart_readiness_program(expected,old,new)


class IdleRestartReadinessTests(unittest.TestCase):
    runtime=IdleNativeTests.runtime
    native=IdleNativeTests.native
    directory=IdleNativeTests.directory
    process=IdleNativeTests.process
    local_target=IdleNativeTests.local_target
    ready=IdleReadinessSchemaTests.ready

    def test_production_sized_readiness_and_full_generated_modules_compile_actual_ucode(self):
        expected,old,new=IdleReadinessProjectionTests.production_inputs()
        ready=idle.restart_readiness_program(expected,old,new)
        bodies={'ready.uc':ready,'guard.uc':idle.source_program(expected,idle.GUARD),
            'config.uc':idle.source_program({},idle.CONFIG_RESTORE),'collector.uc':idle.READY.encode()}
        bodies.update({name:body.encode() for name,body in idle.package_scripts(expected['path'],expected['boot'],
            'a'*32,old,new,bodies['guard.uc'],bodies['config.uc'],ready).items()})
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);(root/'ubus.uc').write_text('export function connect(a,b){return null;};\n')
            for name,body in bodies.items():
                file=root/name;file.write_bytes(body)
                command=['/bin/sh','-n',str(file)] if name.endswith('.sh') else [*self.runtime(),'-L',str(root/'*.uc'),'-c','-o','/dev/null',str(file)]
                with self.subTest(module=name):
                    got=subprocess.run(command,capture_output=True,timeout=10)
                    self.assertEqual(got.returncode,0,got.stderr)

    @contextlib.contextmanager
    def fixture(self,frames,*,fault=None,revision=16):
        root=pathlib.Path('/tmp')/('bm-rig-transition-'+str(time.time_ns()));root.mkdir(mode=0o700)
        try:
            owner=root/'owner';owner.write_bytes(b'fixed owner');owner.chmod(0o600)
            wanted=build(True);wanted['readinessContext']['contractRevision']=revision
            for key,name in (('contract','contract.json'),('nativeSource','fast.uc')):
                source=idle.CONTRACT_PATH if key=='contract' else idle.FAST_PATH
                body=(RIG.parent/'packages/bm-agent/files'/source).read_bytes() if revision==17 else b'pinned '+key.encode()
                file=root/name;file.write_bytes(body);file.chmod(0o644)
                wanted['readinessContext'][key].update(sha256=idle.sha(body),bytes=len(body))
                payload=idle.CONTRACT_PATH if key=='contract' else idle.FAST_PATH
                wanted['packages']['bm-agent']['payload'][payload].update(sha256=idle.sha(body),size=len(body))
            proc=self.process();expected=dict(path=str(root),boot=pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                directory=dict(type='directory',**self.directory(root)),publishers={n:copy.deepcopy(proc) for n in ('netifd','ubusd')},
                firmware=[],hotplug=[],artifacts={'owner':dict(sha256=idle.sha(owner.read_bytes()),size=owner.stat().st_size,mode=384)})
            if fault=='boot':expected['boot']='0'*36
            if fault=='publisher':expected['publishers']['netifd']['startTicks']='0'
            body=self.local_target(idle.restart_readiness_program(expected,wanted,wanted))
            body=body.replace(b"'/usr/share/bm/contract/bm.agent.json'",json.dumps(str(root/'contract.json')).encode())
            body=body.replace(b"'/usr/share/ucode/bm/api/fast.uc'",json.dumps(str(root/'fast.uc')).encode())
            file=root/'ready.uc';file.write_bytes(body);file.chmod(0o600)
            # Local module projects only RPC responses; all generated source,
            # process, filesystem, deadline and schema checks execute in ucode.
            module="""import * as fs from 'fs';
let frames=FRAME,calls=0,last=null;
export function connect(path,timeout){if(CONNECTFAIL)return null;return {
 call:function(o,m,a){let frame=frames[min(int(calls/3),length(frames)-1)],key=o=='bm.agent'?'agent':o=='bm.pppoe'?'pppoe':'binding';calls++;fs.writefile(COUNTER,''+calls);last=frame.error||null;MUTATE return frame.value[key];},
 error:function(clear){return last;}
};};
""".replace('FRAME',json.dumps(frames)).replace('CONNECTFAIL','true' if fault=='connect' else 'false')
            module=module.replace('COUNTER',json.dumps(str(root/'calls'))).replace('MUTATE',
                'if(calls==1)fs.writefile('+json.dumps(str(owner))+",'drift');" if fault=='drift' else '')
            (root/'ubus.uc').write_text(module)
            if fault=='source':(root/'fast.uc').write_bytes(b'changed')
            pin='0'*64 if fault=='self' else idle.sha(body)
            def run():
                got=subprocess.run([*self.runtime(),'-L',str(root/'*.uc'),str(file),'new',pin],capture_output=True,timeout=35)
                self.assertNotIn(b'Syntax error',got.stderr);return got
            yield run,root
        finally:shutil.rmtree(root)

    def frame(self,value=None,error=None):
        return dict(value=self.ready(16) if value is None else value,error=error)

    def test_delayed_null_and_typed_warming_then_ready_execute_actual_ucode(self):
        absent=dict(agent=None,pppoe=None,binding=None);warming=self.ready(16)
        warming['pppoe']['read']=False;warming['binding']['complete']=False
        with self.fixture([self.frame(absent,4),self.frame(warming),self.frame()]) as (run,root):
            got=run();self.assertEqual(got.returncode,0,got.stderr);self.assertEqual(got.stdout,b'post-restart-ready new\n')
            self.assertEqual((root/'calls').read_text(),'9')

    def test_never_ready_exhausts_fifteen_snapshots_within_monotonic_thirty_seconds(self):
        absent=dict(agent=None,pppoe=None,binding=None)
        with self.fixture([self.frame(absent)]) as (run,root):
            began=time.monotonic();got=run();elapsed=time.monotonic()-began
            self.assertNotEqual(got.returncode,0);self.assertIn(b'attempts exhausted',got.stderr)
            self.assertEqual((root/'calls').read_text(),'45');self.assertLess(elapsed,30)

    def test_revision_native_guard_schema_inventory_fail_without_retry_actual_ucode(self):
        changes=[lambda v:v['agent'].__setitem__('contractRev',14),lambda v:v['agent'].__setitem__('backend','native'),
            lambda v:v['agent']['native'].pop('rulesSafe'),lambda v:v['agent']['native'].__setitem__('autoQualified',True),
            lambda v:v['agent']['guard'].__setitem__('armed',True),lambda v:v.__setitem__('agent',[]),
            lambda v:v['pppoe'].__setitem__('total',1),lambda v:v['pppoe'].__setitem__('read',0),
            lambda v:v['binding']['core'].__setitem__('bindings',True),lambda v:v['binding'].__setitem__('configured',[{}])]
        for index,change in enumerate(changes):
            value=self.ready(16);change(value)
            # A separate absent RPC must never hide an unsafe non-null result.
            if index<5:value['binding']=None
            with self.subTest(index=index),self.fixture([self.frame(value),self.frame()]) as (run,root):
                got=run();self.assertNotEqual(got.returncode,0);self.assertEqual(got.stdout,b'')
                self.assertLessEqual(int((root/'calls').read_text()),3)

    def test_transport_unregistered_shape_source_identity_and_self_pin_fail_immediately(self):
        for fault in ('transport','unregistered-shape','connect','drift','source','self','boot','publisher'):
            frame=self.frame(error=7 if fault=='transport' else 4 if fault=='unregistered-shape' else None)
            with self.subTest(fault=fault),self.fixture([frame,self.frame()],fault=fault) as (run,root):
                got=run();self.assertNotEqual(got.returncode,0);self.assertEqual(got.stdout,b'')
                self.assertLessEqual(int((root/'calls').read_text()) if (root/'calls').exists() else 0,1)

    def test_snapshot_cap_failure_does_not_retry_actual_ucode(self):
        value=self.ready(16);value['agent']['oversize']='x'*(1048576+1)
        with self.fixture([self.frame(value),self.frame()]) as (run,root):
            got=run();self.assertNotEqual(got.returncode,0);self.assertIn(b'snapshot cap',got.stderr)
            self.assertEqual((root/'calls').read_text(),'3')

    def test_generated_validator_executes_genuine_legacy_and_strict_modern_shapes(self):
        prefix=idle.GUARD.split('function fence(){',1)[0]
        validator=idle.RESTART_READY.split('let phase=ARGV[0]',1)[0].replace("import { connect } from 'ubus';",'')
        for revision in (12,16):
            value=self.ready(revision);context=idle.readiness_context(build(revision!=12),revision)
            def run(v):return self.native((prefix+validator+'check(readiness('+json.dumps(v)+','+json.dumps(context)+"),'ready');print('checked\\n');").encode())
            got=run(value);self.assertEqual(got.returncode,0,got.stderr)
            changes=[lambda v:v['agent'].__setitem__('contractRev',True),lambda v:v['agent']['guard'].__setitem__('armed',0)]
            if revision==12:changes.extend([lambda v:v['agent']['native'].__setitem__('available',0),lambda v:v['agent']['native'].__setitem__('rulesSafe',True)])
            else:changes.extend([lambda v:v['agent']['native'].pop('autoQualified'),lambda v:v['agent']['native'].__setitem__('rulesSafe',1)])
            for index,change in enumerate(changes):
                altered=copy.deepcopy(value);change(altered)
                with self.subTest(revision=revision,index=index):self.assertNotEqual(run(altered).returncode,0)

    def test_python_pending_only_for_absent_or_typed_warming_with_other_safety_checked(self):
        for value in (dict(agent=None,pppoe=None,binding=None),self.ready(16)):
            if value['pppoe'] is not None:value['pppoe']['read']=False
            with self.assertRaises(idle.ReadinessPending):idle.ready_value(json.dumps(value).encode(),16,build=build(True),allow_pending=True)
        for change in (lambda v:v['agent']['native'].pop('rulesSafe'),lambda v:v['pppoe'].__setitem__('total',1),lambda v:v['pppoe'].__setitem__('read',0)):
            value=self.ready(16);value['binding']=None;change(value)
            try:idle.ready_value(json.dumps(value).encode(),16,build=build(True),allow_pending=True)
            except ValueError as error:self.assertNotIsInstance(error,idle.ReadinessPending)
            else:self.fail('unsafe result accepted')

    def test_python_owner_retries_pending_but_revision_transport_and_cap_escape_first_call(self):
        pending=json.dumps(dict(agent=None,pppoe=None,binding=None)).encode();valid=json.dumps(self.ready(16)).encode()
        wrong=self.ready(16);wrong['agent']['contractRev']=14
        def owner(outputs):
            instance=object.__new__(idle.IdleSession);instance.deadline=time.monotonic()+30;instance.cleanup_mode=False
            instance.row={};instance.vm=SimpleNamespace(save=lambda:None);calls=[]
            def command(*a,**kw):
                calls.append(a);result=outputs[min(len(calls)-1,len(outputs)-1)]
                if isinstance(result,Exception):raise result
                return result
            instance.command=command;return instance,calls
        instance,calls=owner([pending,valid])
        with patch.object(idle.time,'sleep'):
            self.assertEqual(instance.ready('fixture',16,build=build(True)),self.ready(16))
        self.assertEqual(len(calls),2)
        for output in (json.dumps(wrong).encode(),b'{}',ValueError('cap'),OSError('transport')):
            instance,calls=owner([output,valid])
            with self.subTest(output=str(output)[:50]),patch.object(idle.time,'sleep'),self.assertRaises((ValueError,OSError)):
                instance.ready('fixture',16,build=build(True))
            self.assertEqual(len(calls),1)

    def test_raw_rpc_collector_retries_only_null_or_unregistered_and_refuses_transport_schema(self):
        cases=[(self.frame(dict(agent=None,pppoe=None,binding=None),4),0),
            (self.frame(error=7),254),(self.frame(error=4),254),
            (self.frame(dict(agent=[],pppoe=None,binding=None)),254)]
        for frame,expected in cases:
            with self.subTest(error=frame['error'],expected=expected),self.fixture([frame]) as (_,root):
                got=subprocess.run([*self.runtime(),'-L',str(root/'*.uc'),'--','-'],input=idle.READY.encode(),capture_output=True,timeout=5)
                self.assertNotIn(b'Syntax error',got.stderr);self.assertEqual(got.returncode,expected,got.stderr)

    def test_exact_phase_returns_require_readiness_and_native_removal_decision(self):
        def log(count,phase='new',marker=b''):
            return marker+b'bm-decision-command rc=0\n'*count+b'configuration-restored\npost-restart-ready '+phase.encode()+b'\n'
        for name in ('new-first.log','new-final.log','old-rollback.log','old-undo.log'):
            phase='old' if name.startswith('old') else 'new'
            for native in (False,True):
                for removed in ((0,1) if phase=='old' and not native else (None,)):
                    marker=b'' if removed is None else ('native-removal-required='+str(removed)+'\n').encode()
                    count=8+(removed or 0);body=log(count,phase,marker)
                    with self.subTest(name=name,native=native,removed=removed):
                        self.assertEqual(idle.phase_log_proof(body,name,build(native))['expectedDirectReturns'],count)
                        for bad in (log(count-1,phase,marker),log(count+1,phase,marker),body.replace(b'rc=0',b'rc=1',1),body.replace(b'post-restart-ready',b'not-ready'),body+marker if marker else body+b'native-removal-required=0\n'):
                            with self.assertRaises(ValueError):idle.phase_log_proof(bad,name,build(native))

    def test_scripts_pin_ready_and_order_restarts_wait_then_single_unchanged_guard(self):
        remote='/tmp/bm-rig-transition-1234567890123456789';ready=b'ready source'
        scripts=idle.package_scripts(remote,'f'*36,'a'*32,build(),build(True),b'guard',b'config',ready)
        for name in ('finalize.sh','restore-body.sh'):
            body=scripts[name];start=body.index('PKG_UPGRADE=1');tail=body[start:]
            positions=[tail.index('/etc/init.d/'+service) for service in idle.SERVICES]
            wait=tail.index(remote+'/ready.uc');guard=tail.index(remote+'/guard.uc')
            self.assertEqual(positions,sorted(positions));self.assertLess(max(positions),wait);self.assertLess(wait,guard)
            self.assertIn(idle.sha(ready),body);self.assertEqual(tail.count(remote+'/guard.uc'),1)
            self.assertIn('30000',tail)
        self.assertIn('ready.uc',scripts['watchdog.sh']);self.assertIn('ready.uc',scripts['restore.sh'])
        self.assertEqual(idle.LIMITS['readinessSeconds'],30);self.assertEqual(idle.LIMITS['seconds'],600)
        self.assertEqual(idle.LIMITS['cleanupSeconds'],240);self.assertEqual(idle.LIMITS['watchdogSeconds'],900)


class UiPhaseTests(unittest.TestCase):
    def current(self):
        value=build(True)
        for owner,name in (('bm-ui','www/bm/index.html'),('luci-app-bm','www/luci-static/resources/view/bm/open.js')):
            value['packages'][owner]['payload'][name]=dict(sha256='a'*64,size=5,mode=420,uid=0,gid=0)
        value['payload']={p:v for row in value['packages'].values() for p,v in row['payload'].items()}
        return value

    def legacy(self):
        files={p:dict(sha256='b'*64,size=5,mode=511,uid=0,gid=0) for p in idle.LUCI260_FILES}
        return dict(packages={'luci-app-bm':dict(file='/unexecuted/luci-app-bm-2.6.0-r1.apk',sha256=idle.LUCI260_SHA,
            info=dict(name='luci-app-bm',version='2.6.0-r1',arch='noarch',hashes='2'*40),payload=files)},
            payload=files,inputs=[],nativePresent=True)

    def ui_args(self):
        a=args('/private/evidence');a.ui_phase='reinstall';a.inventory_only=False
        a.before_revision=a.after_revision=16;a.before_build_sha256=a.after_build_sha256='a'*64
        a.legacy_luci_apk=a.legacy_luci_sha256=None;a.ui_http_port=18081;a.ui_password_file='/private/password'
        return a

    def test_ui_options_require_current_six_same_revision_exact_legacy_and_existing_guards(self):
        a=self.ui_args();profile=dict(schema=1,name='bm-upgrade-acceptance',role='upgrade',host='127.0.0.1',port=2223,rigRoot='/private/bm-upgrade-acceptance')
        with patch.object(idle,'load_profile',return_value=profile),patch.object(idle.os,'geteuid',return_value=0,create=True):
            self.assertEqual(idle.validate_ui_options(a),profile)
            for key,value in (('inventory_only',True),('before_revision',12),('after_revision',14),('before_build_sha256','b'*64),
                    ('ui_phase','whole24'),('legacy_luci_apk','unexpected'),('ui_password_file',None),('ui_http_port',True),
                    ('ui_http_port',0),('ui_http_port',18082),('ui_http_port',2223),('wan',1)):
                changed=copy.copy(a);setattr(changed,key,value)
                with self.subTest(key=key),self.assertRaises(ValueError):idle.validate_ui_options(changed)
            a.ui_phase='luci260';a.legacy_luci_apk='/private/luci-app-bm-2.6.0-r1.apk';a.legacy_luci_sha256=idle.LUCI260_SHA
            self.assertEqual(idle.validate_ui_options(a),profile)
            for digest in (None,'0'*64,idle.GENUINE_OLD_REPORT_SHA):
                a.legacy_luci_sha256=digest
                with self.subTest(digest=digest),self.assertRaises(ValueError):idle.validate_ui_options(a)

    def test_ui_baseline_never_changes_a_current_core_or_adopts_a_five_package_build(self):
        current=self.current();idle.verify_ui_builds(current,copy.deepcopy(current),16)
        changes=[lambda b:b['packages'].pop('bm-native'),lambda b:b.__setitem__('nativePresent',False),
            lambda b:b['report'].__setitem__('sha256','0'*64),lambda b:b['packages']['bm-agent'].__setitem__('sha256','0'*64),
            lambda b:b['packages']['luci-app-bm']['info'].__setitem__('version','2.6.0-r1'),
            lambda b:b['packages']['bm-ui']['payload'].__setitem__('etc/config/network',{}),
            lambda b:b['readinessContext'].__setitem__('contractRevision',14)]
        for change in changes:
            changed=copy.deepcopy(current);change(changed)
            with self.subTest(change=change),self.assertRaises(ValueError):idle.verify_ui_builds(current,changed,16)

    def test_legacy_inspector_checks_exact_hash_filename_size_version_arch_and_ownership(self):
        # Exact CLOSED adbdump of genuine T90 APK fcf1a034 (origin path set to a placeholder); independent of the production set.
        meta_body=r'''{
  "info": {
    "name": "luci-app-bm",
    "version": "2.6.0-r1",
    "hashes": "75f6ba4e2c0c4216ec009d3f45d96ed814650096",
    "description": "The Bored Manager pages, served by the router itself. Four tabs under Services: an overview of the three daemons, the PPPoE Dialer, the one-to-one WAN bindings, and Maintenance (snapshots, updates, scaling). They read the same ubus API the app drives, so what they show is what the router thinks rather than a second opinion assembled somewhere else. Every tab carries the commit-confirm countdown at the top. A change that cuts the connection is exactly when a person needs to see it, and by then the app is not the thing they are looking at.",
    "arch": "noarch",
    "license": "Apache-2.0",
    "origin": "/home/<user>/bm-rig/packages/luci-app-bm",
    "maintainer": "OpenWrt LuCI community",
    "url": "https://github.com/openwrt/luci",
    "installed-size": 154241,
    "depends": [
      "bm-agent",
      "libc",
      "luci-base"
    ],
    "provides": [
      "luci-app-bm-any"
    ]
  },
  "paths": [
    {
      "acl": {
        "mode": 493,
        "user": "root",
        "group": "root"
      }
    }, {
      "name": "lib",
      "acl": {
        "mode": 493,
        "user": "root",
        "group": "root"
      }
    }, {
      "name": "lib/apk",
      "acl": {
        "mode": 493,
        "user": "root",
        "group": "root"
      }
    }, {
      "name": "lib/apk/packages",
      "acl": {
        "mode": 493,
        "user": "root",
        "group": "root"
      },
      "files": [
        {
          "name": "luci-app-bm.list",
          "acl": {
            "mode": 420,
            "user": "root",
            "group": "root"
          },
          "size": 572,
          "mtime": 1789791458,
          "hash": "27c4dff372fb48a17b82f46984564baaf123cdd1528532127e4370a24062166e"
        }
      ]
    }, {
      "name": "usr",
      "acl": {
        "mode": 511,
        "user": "root",
        "group": "root"
      }
    }, {
      "name": "usr/share",
      "acl": {
        "mode": 511,
        "user": "root",
        "group": "root"
      }
    }, {
      "name": "usr/share/bm",
      "acl": {
        "mode": 511,
        "user": "root",
        "group": "root"
      }
    }, {
      "name": "usr/share/bm/features",
      "acl": {
        "mode": 511,
        "user": "root",
        "group": "root"
      },
      "files": [
        {
          "name": "luci-app-bm.json",
          "acl": {
            "mode": 511,
            "user": "root",
            "group": "root"
          },
          "size": 176,
          "mtime": 1789791458,
          "hash": "70ed8c4d459a433d402f2c3e7219d00d0b412115013fe86743544480160d76b0"
        }
      ]
    }, {
      "name": "usr/share/luci",
      "acl": {
        "mode": 511,
        "user": "root",
        "group": "root"
      }
    }, {
      "name": "usr/share/luci/menu.d",
      "acl": {
        "mode": 511,
        "user": "root",
        "group": "root"
      },
      "files": [
        {
          "name": "luci-app-bm.json",
          "acl": {
            "mode": 511,
            "user": "root",
            "group": "root"
          },
          "size": 682,
          "mtime": 1789791458,
          "hash": "fc8297c2881d465b521e1c1c96d11d0c927d2e00946cb92daf1de8642fe28bc5"
        }
      ]
    }, {
      "name": "usr/share/rpcd",
      "acl": {
        "mode": 511,
        "user": "root",
        "group": "root"
      }
    }, {
      "name": "usr/share/rpcd/acl.d",
      "acl": {
        "mode": 511,
        "user": "root",
        "group": "root"
      },
      "files": [
        {
          "name": "luci-app-bm.json",
          "acl": {
            "mode": 511,
            "user": "root",
            "group": "root"
          },
          "size": 1646,
          "mtime": 1789791458,
          "hash": "ef0e294fa59631da03b7f992b9b33d74f9d670e03f716c26517b6b711d149811"
        }
      ]
    }, {
      "name": "usr/share/rpcd/ucode",
      "acl": {
        "mode": 511,
        "user": "root",
        "group": "root"
      },
      "files": [
        {
          "name": "bm_status.uc",
          "acl": {
            "mode": 511,
            "user": "root",
            "group": "root"
          },
          "size": 2827,
          "mtime": 1789791458,
          "hash": "708b4155db9b06d5762e0864866371686369ef7f8e4c3529b681b6f08780c036"
        }
      ]
    }, {
      "name": "www",
      "acl": {
        "mode": 493,
        "user": "root",
        "group": "root"
      }
    }, {
      "name": "www/luci-static",
      "acl": {
        "mode": 511,
        "user": "root",
        "group": "root"
      }
    }, {
      "name": "www/luci-static/resources",
      "acl": {
        "mode": 511,
        "user": "root",
        "group": "root"
      }
    }, {
      "name": "www/luci-static/resources/bm",
      "acl": {
        "mode": 511,
        "user": "root",
        "group": "root"
      },
      "files": [
        {
          "name": "api.js",
          "acl": {
            "mode": 420,
            "user": "root",
            "group": "root"
          },
          "size": 9556,
          "mtime": 1789791458,
          "hash": "199b74bfcfd92d5d57af07984379808c771df665524a4a3940c49b6c71970897"
        }, {
          "name": "api_gen.js",
          "acl": {
            "mode": 420,
            "user": "root",
            "group": "root"
          },
          "size": 6419,
          "mtime": 1789791458,
          "hash": "60120e76c6a24132db05c9bd73db4e78f6815f4cd67ad8cd98b42842abf3a686"
        }, {
          "name": "rpc.js",
          "acl": {
            "mode": 420,
            "user": "root",
            "group": "root"
          },
          "size": 3040,
          "mtime": 1789791458,
          "hash": "82053a36d35555534f4c14bd903f06032a54be1549e1804eab480eb6f340319a"
        }, {
          "name": "ui.css",
          "acl": {
            "mode": 420,
            "user": "root",
            "group": "root"
          },
          "size": 3480,
          "mtime": 1789791458,
          "hash": "9e2e87b78046fb0c21f2a4f4610d9be6520a4207efc2defbcc49909255c86a06"
        }, {
          "name": "ui.js",
          "acl": {
            "mode": 420,
            "user": "root",
            "group": "root"
          },
          "size": 3986,
          "mtime": 1789791458,
          "hash": "b50790c03a5bae4acfddbdbda7f57fbc89492d2a0162c69392876a5fb54cd1d2"
        }, {
          "name": "vocab_gen.js",
          "acl": {
            "mode": 420,
            "user": "root",
            "group": "root"
          },
          "size": 2561,
          "mtime": 1789791458,
          "hash": "1c99b600092604dc05120e4ad6feeadde46b30fb6ee7fef9a685cda85063b970"
        }
      ]
    }, {
      "name": "www/luci-static/resources/bm2",
      "acl": {
        "mode": 511,
        "user": "root",
        "group": "root"
      }
    }, {
      "name": "www/luci-static/resources/view",
      "acl": {
        "mode": 511,
        "user": "root",
        "group": "root"
      }
    }, {
      "name": "www/luci-static/resources/view/bm",
      "acl": {
        "mode": 511,
        "user": "root",
        "group": "root"
      },
      "files": [
        {
          "name": "maintenance.js",
          "acl": {
            "mode": 420,
            "user": "root",
            "group": "root"
          },
          "size": 18807,
          "mtime": 1789791458,
          "hash": "ccf8a468e807445082fa4d7048ccf2db757bd6d2ad03ad83e56cbb537051e2da"
        }, {
          "name": "overview.js",
          "acl": {
            "mode": 420,
            "user": "root",
            "group": "root"
          },
          "size": 17504,
          "mtime": 1789791458,
          "hash": "e6377f21b899ab46f46a2a0000ef973bf947470532d6709b61be9f29f5af65e5"
        }, {
          "name": "pppoe.js",
          "acl": {
            "mode": 420,
            "user": "root",
            "group": "root"
          },
          "size": 30172,
          "mtime": 1789791458,
          "hash": "cf311c4dffe4e43bf145321aa89da298920f48a24f1e7a4f7ebb03e64d9c8f9a"
        }, {
          "name": "wanbind.js",
          "acl": {
            "mode": 420,
            "user": "root",
            "group": "root"
          },
          "size": 52813,
          "mtime": 1789791458,
          "hash": "66ada2b18ab9c2309d439c17480ddf31d5db001c97bdf36b636c74c4018d1183"
        }
      ]
    }
  ],
  "scripts": {
    "post-install": "#!/bin/sh\n[ \"${IPKG_NO_SCRIPT}\" = \"1\" ] && exit 0\n[ -s ${IPKG_INSTROOT}/lib/functions.sh ] || exit 0\n. ${IPKG_INSTROOT}/lib/functions.sh\nexport root=\"${IPKG_INSTROOT}\"\nexport pkgname=\"luci-app-bm\"\nadd_group_and_user\ndefault_postinst\n[ -n \"${IPKG_INSTROOT}\" ] || { rm -f /tmp/luci-indexcache.*\n\trm -rf /tmp/luci-modulecache/\n\t/etc/init.d/rpcd reload 2>/dev/null\n\texit 0\n}\n",
    "pre-deinstall": "#!/bin/sh\n[ -s ${IPKG_INSTROOT}/lib/functions.sh ] || exit 0\n. ${IPKG_INSTROOT}/lib/functions.sh\nexport root=\"${IPKG_INSTROOT}\"\nexport pkgname=\"luci-app-bm\"\ndefault_prerm\n[ -n \"$IPKG_INSTROOT\" ] && exit 0\nrm -f /tmp/luci-indexcache.*\nrm -rf /tmp/luci-modulecache/\nexit 0\n",
    "post-deinstall": "#!/bin/sh\n[ -n \"$IPKG_INSTROOT\" ] && exit 0\nrm -f /tmp/luci-indexcache.*\nrm -rf /tmp/luci-modulecache/\n/etc/init.d/rpcd reload >/dev/null 2>&1 || true\nexit 0\n",
    "post-upgrade": "#!/bin/sh\nexport PKG_UPGRADE=1\n[ \"${IPKG_NO_SCRIPT}\" = \"1\" ] && exit 0\n[ -s ${IPKG_INSTROOT}/lib/functions.sh ] || exit 0\n. ${IPKG_INSTROOT}/lib/functions.sh\nexport root=\"${IPKG_INSTROOT}\"\nexport pkgname=\"luci-app-bm\"\nadd_group_and_user\ndefault_postinst\n[ -n \"${IPKG_INSTROOT}\" ] || { rm -f /tmp/luci-indexcache.*\n\trm -rf /tmp/luci-modulecache/\n\t/etc/init.d/rpcd reload 2>/dev/null\n\texit 0\n}\n"
  }
}
'''.encode('utf-8')
        self.assertEqual(idle.hashlib.sha256(meta_body).hexdigest(),'5d6c8d745d4fb6b915362d1f9ae1c0abbea26ae0d2d0bca02580ef9418f664cf')
        meta=json.loads(meta_body)
        expected={'lib/apk/packages/luci-app-bm.list','usr/share/bm/features/luci-app-bm.json','usr/share/luci/menu.d/luci-app-bm.json','usr/share/rpcd/acl.d/luci-app-bm.json','usr/share/rpcd/ucode/bm_status.uc','www/luci-static/resources/bm/api.js','www/luci-static/resources/bm/api_gen.js','www/luci-static/resources/bm/rpc.js','www/luci-static/resources/bm/ui.css','www/luci-static/resources/bm/ui.js','www/luci-static/resources/bm/vocab_gen.js','www/luci-static/resources/view/bm/maintenance.js','www/luci-static/resources/view/bm/overview.js','www/luci-static/resources/view/bm/pppoe.js','www/luci-static/resources/view/bm/wanbind.js'}
        self.assertEqual(len(expected),15)
        pin=dict(path='/private/luci-app-bm-2.6.0-r1.apk',sha256=idle.LUCI260_SHA,bytes=44132)
        def inspect(value=meta,receipt=pin,path=pin['path'],digest=idle.LUCI260_SHA):
            with patch.object(idle,'read_file',return_value=(b'not executed',receipt)),patch.object(idle.ds,'bounded_command',
                    return_value=dict(stdout=json.dumps(value).encode(),stderr=b'')):
                return idle.inspect_legacy_luci(path,digest,[{'path':'/unexecuted/apk'}],pathlib.Path('/private/out'))
        payload=inspect()['payload']
        self.assertEqual(set(payload),expected)
        self.assertEqual(idle.LUCI260_FILES,expected)
        self.assertEqual(payload['lib/apk/packages/luci-app-bm.list'],dict(sha256='27c4dff372fb48a17b82f46984564baaf123cdd1528532127e4370a24062166e',mode=420,size=572,uid=0,gid=0))
        self.assertEqual(sum(row['size'] for row in payload.values()),154241)
        self.assertEqual(meta['info']['installed-size'],154241)
        def list_directory(value):
            return next(row for row in value['paths'] if row.get('name')=='lib/apk/packages')
        def missing_list(value):
            list_directory(value)['files'].clear()
        def unknown_extra(value):
            extra=copy.deepcopy(list_directory(value)['files'][0]);extra['name']='unexpected-owned-file'
            list_directory(value)['files'].append(extra)
        changes=[('version',lambda m:m['info'].__setitem__('version','2.4.1-r1')),
            ('name',lambda m:m['info'].__setitem__('name','bm-agent')),
            ('arch',lambda m:m['info'].__setitem__('arch','x86_64')),
            ('missing-original-ui-files',lambda m:m['paths'].pop()),
            ('renamed',lambda m:list_directory(m)['files'][0].__setitem__('name','renamed')),
            ('foreign-file-owner',lambda m:list_directory(m)['files'][0]['acl'].__setitem__('user','nobody')),
            ('missing-generated-list',missing_list),('unknown-extra-owned-file',unknown_extra),
            ('foreign-directory-owner',lambda m:list_directory(m)['acl'].__setitem__('user','nobody')),
            ('directory-mode-type',lambda m:list_directory(m)['acl'].__setitem__('mode',True)),
            ('directory-mode-range',lambda m:list_directory(m)['acl'].__setitem__('mode',512)),
            ('foreign-file-group',lambda m:list_directory(m)['files'][0]['acl'].__setitem__('group','nobody')),
            ('file-size-type',lambda m:list_directory(m)['files'][0].__setitem__('size',True)),
            ('file-size-range',lambda m:list_directory(m)['files'][0].__setitem__('size',idle.LIMITS['fileBytes']+1)),
            ('unread-hash',lambda m:list_directory(m)['files'][0].__setitem__('hash','unread')),
            ('link',lambda m:list_directory(m)['files'][0].__setitem__('target','foreign'))]
        for name,change in changes:
            value=copy.deepcopy(meta);change(value)
            self.assertNotEqual(value,meta)
            with self.subTest(change=name),self.assertRaises(ValueError):inspect(value)
        for kwargs in (dict(path='/private/renamed.apk'),dict(digest='0'*64),dict(receipt={**pin,'sha256':'0'*64}),dict(receipt={**pin,'bytes':44131})):
            with self.subTest(kwargs=kwargs),self.assertRaises(ValueError):inspect(**kwargs)
        with patch.object(idle,'read_file',side_effect=FileNotFoundError),self.assertRaises(FileNotFoundError):
            idle.inspect_legacy_luci(pin['path'],idle.LUCI260_SHA,[{'path':'unexecuted'}],pathlib.Path('/private/out'))

    def test_ui_scripts_keep_original_current_undo_and_never_restart_or_rewrite_configs(self):
        current=self.current();ui=idle.ui_view(current,idle.UI_NAMES);remote='/tmp/bm-rig-transition-1234567890123456789'
        scripts=idle.package_scripts(remote,'f'*36,'a'*32,ui,ui,b'guard',b'config',b'ready',ui_only=True,legacy=self.legacy())
        for name,body in scripts.items():
            with self.subTest(script=name):
                syntax=subprocess.run(['sh','-n'],input=body,text=True,capture_output=True,timeout=10)
                self.assertEqual(syntax.returncode,0,syntax.stderr)
                self.assertNotIn('PKG_UPGRADE=1',body);self.assertNotIn('/etc/init.d/bm-',body)
                self.assertNotIn('--force-overwrite',body);self.assertNotIn('configuration-restored',body)
        legacy=scripts['legacy.sh']
        self.assertLess(legacy.index('"apk", "del"'),legacy.index('"apk", "add"'))
        self.assertIn('"bm-ui", "luci-app-bm"',legacy)
        self.assertIn(remote+'/legacy-luci-app-bm.apk',legacy)
        for name in ('apply.sh','restore-body.sh'):
            self.assertIn(remote+'/old-bm-ui.apk' if name=='restore-body.sh' else remote+'/new-bm-ui.apk',scripts[name])
            self.assertNotIn(remote+'/old-bm-agent.apk',scripts[name]);self.assertNotIn('"apk", "del"',scripts[name])
        self.assertIn('in undo)',scripts['restore-body.sh']);self.assertIn('while [ "$i" -lt 900 ]',scripts['watchdog.sh'])
        self.assertEqual((idle.LIMITS['seconds'],idle.LIMITS['cleanupSeconds'],idle.LIMITS['readinessSeconds']),(600,240,30))

    def test_ui_phase_log_cannot_hide_failed_hook_waiter_or_missing_returns(self):
        for name in ('new-first.log','new-final.log','old-undo.log','legacy.log'):
            marker=b'' if name=='legacy.log' else b'post-restart-ready '+(b'old' if name=='old-undo.log' else b'new')+b'\n'
            body=b'bm-decision-command rc=0\n'*4+marker
            self.assertTrue(idle.ui_log_proof(body,name)['complete'])
            faults=[body.replace(b'rc=0',b'rc=1',1),body.replace(b'rc=0',b'rc=-1',1),body+b'bm-decision-command rc=0\n',
                body+b'configuration-restored\n',body+b'native-removal-required=0\n']
            if marker:faults.append(body.replace(marker,b''))
            for fault in faults:
                with self.subTest(name=name),self.assertRaises(ValueError):idle.ui_log_proof(fault,name)

    def test_ui_snapshot_never_refreshes_any_of_five_core_epochs(self):
        owner=object.__new__(idle.UiSession);c,s=census(),raw_state();owner.original=(c,s)
        with patch.object(idle.IdleSession,'snapshot',return_value=(c,copy.deepcopy(s))):
            owner.snapshot('same',packages_changed=True)
            with self.assertRaises(ValueError):owner.snapshot('restart',restarted=True)
        for role in s['processes']:
            changed=copy.deepcopy(s);changed['processes'][role]['startTicks']='unexpected'
            with self.subTest(role=role),patch.object(idle.IdleSession,'snapshot',return_value=(c,changed)),self.assertRaises(ValueError):
                owner.snapshot('changed',packages_changed=True)

    def test_ui_exact_guard_fixes_core_records_payload_epochs_and_rejects_owner_overlap(self):
        owner=object.__new__(idle.UiSession);owner.old=owner.new=self.current();owner.legacy=self.legacy()
        owner.database_bytes=db_bytes(True);db=idle.installed_db(owner.database_bytes)
        owner.foreign={n:r['raw'] for n,r in db.items() if n not in idle.UI_NAMES}
        expected,unused,unused=IdleReadinessProjectionTests.production_inputs()
        body=owner.phase_guard(expected);line,code=body.split(b'\n',1)
        projected=json.loads(json.loads(line[len(b'let expected=json('):-2]))
        self.assertEqual(set(projected['known']),idle.UI_NAMES);self.assertEqual(projected['required'],[])
        self.assertEqual(set(projected['foreign']),set(db)-idle.UI_NAMES)
        self.assertEqual(projected['fixedPayload'],idle.ui_view(owner.old,idle.CORE_NAMES)['payload'])
        self.assertIn(b'UI ownership overlap',code);self.assertIn(b'UI fixed BM epoch',code)
        self.assertIn(b"['bm-ui']",code);self.assertIn(b"['luci-app-bm']",code)
        owner.foreign['bm-agent']=b'wrong'
        with self.assertRaises(ValueError):owner.phase_guard(expected)

    def test_ui_correspondence_rejects_core_translation_and_original_ui_record_drift(self):
        owner=object.__new__(idle.UiSession);owner.old=owner.new=self.current();owner.legacy=None
        owner.core_files=owner.original_ui_records=owner.foreign=owner.foreign_files=None;owner.row={}
        owner.vm=SimpleNamespace(save=lambda:None);db=idle.installed_db(db_bytes(True))
        for name in idle.UI_NAMES:db[name]['files']=sorted(owner.old['packages'][name]['payload'])
        owner.database=lambda *a:(copy.deepcopy(db),{})
        payload=[]
        for name,row in sorted(owner.old['payload'].items()):
            value=pin_row(name);value['sha256']=row['sha256'];value['identity'].update(size=row['size'],mode=row['mode']);payload.append(value)
        translation=[pin_row('usr/lib/lua/luci/i18n/bm.vi.lmo',b'lmo',420)]
        owner.file_rows=lambda label,paths:copy.deepcopy(translation if label.endswith('-translation') else payload)
        owner.foreign,owner.foreign_files=owner.correspondence('before',owner.old,{})
        original=copy.deepcopy(payload)
        core=next(r for r in payload if r['path']==idle.CONTRACT_PATH);core['identity']['ctime']+=1
        with self.assertRaisesRegex(ValueError,'core full file'):owner.correspondence('core-drift',owner.old,{})
        payload[:]=original;translation[0]['identity']['ctime']+=1
        with self.assertRaisesRegex(ValueError,'translation full'):owner.correspondence('translation-drift',owner.old,{})
        translation[0]['identity']['ctime']-=1;db['bm-ui']['raw']+=b't:changed\n'
        with self.assertRaisesRegex(ValueError,'UI installed records'):owner.correspondence('ui-record-drift',owner.old,{})

    def test_partial_ui_undo_refuses_unknown_or_unclosed_transactions_before_any_adoption(self):
        owner=object.__new__(idle.UiSession);owner.stage_ready=owner.applied=True;owner.watchdog={}
        owner.row={'commands':[]};owner.command=lambda *a,**k:(_ for _ in ()).throw(AssertionError('unexpected command'))
        base=dict(label='idle-1-legacy-ui-install',state='finished',exit=1,remoteDescendantsUnknown=False,
            cleanup=dict(stopped=True),remoteSystemReturns=[1])
        for key,value in (('state','running'),('exit',None),('remoteDescendantsUnknown',True),
                ('cleanup',dict(stopped=False)),('remoteSystemReturns',[-1])):
            owner.row['commands']=[{**base,key:value}]
            with self.subTest(key=key),self.assertRaisesRegex(ValueError,'child closure retained'):owner.normal_undo_epoch()

    def test_ui_transition_observes_hooks_before_original_current_undo_and_does_not_retain(self):
        for legacy in (None,self.legacy()):
            owner=object.__new__(idle.UiSession);events=[];owner.legacy=legacy;owner.row={};owner.old=self.current()
            owner.args=self.ui_args();owner.vm=SimpleNamespace(save=lambda:None,remote='/tmp/unexecuted')
            owner.dynamic_intents={'legacy.log':{}};owner.hybrid={}
            for method in ('stage','arm','disarm','close_kit','guard'):
                setattr(owner,method,lambda method=method:events.append(method))
            owner.directories=lambda *a,**k:events.append('mode-preparation')
            owner.apply_candidate=lambda label:events.append('current-'+label+'-hook-observation')
            owner.rollback_serial=lambda mode:events.append('original-current-'+mode)
            owner.provenance=lambda *a:None;owner.watchdog_check=lambda *a:None
            owner.command=lambda *a,**k:b'legacy-install-complete\n';owner.prove_phase=lambda *a:events.append('legacy-proof')
            owner.observe=lambda *a,**k:events.append('legacy-observation');owner.retain_logs=lambda *a,**k:None
            owner.snapshot=lambda *a,**k:({},{});owner.correspondence=lambda *a:events.append('original-record-proof')
            owner.transition()
            self.assertLess(events.index('current-first-hook-observation'),events.index('original-current-undo'))
            if legacy:self.assertLess(events.index('legacy-observation'),events.index('current-final-hook-observation'))
            self.assertTrue(owner.row['restored']);self.assertTrue(owner.row['complete']);self.assertFalse(owner.row['retainedCandidate'])

    def test_failed_ui_phase_uses_one_existing_normal_original_restore_without_deadline_reset(self):
        owner=object.__new__(idle.UiSession);events=[];owner.created=owner.armed=owner.arm_attempted=owner.applied=True
        owner.directory={};owner.watchdog={};owner.normal_undo_attempted=False;owner.old=self.current();owner.row={}
        owner.deadline=12;owner.cleanup_deadline=34;owner.vm=SimpleNamespace(save=lambda:None)
        owner.normal_undo_epoch=lambda:events.append('strict-original-five-and-layout')
        owner.rollback_serial=lambda mode:events.append('original-current-'+mode)
        owner.disarm=lambda:events.append('disarm');owner.close_kit=lambda:events.append('exact-kit-close')
        owner.snapshot=lambda *a,**k:({},{});owner.correspondence=lambda *a:events.append('original-proof');owner.guard=lambda:None
        owner.close();self.assertEqual(events,['strict-original-five-and-layout','original-current-undo','disarm','exact-kit-close','original-proof'])
        self.assertEqual((owner.deadline,owner.cleanup_deadline),(12,34));self.assertTrue(owner.row['normalUndoComplete'])
        with self.assertRaises(ValueError):owner.close()


class UiHookObservationTests(unittest.TestCase):
    def owner(self):
        owner=object.__new__(idle.UiSession);owner.guard=lambda:None;owner.rpcd=lambda *a:None
        owner.args=SimpleNamespace(ui_password_file='/private/password',ui_http_port=18081,after_revision=16)
        owner.profile=dict(role='upgrade',rigRoot='/private/bm-upgrade-acceptance')
        owner.qemu=dict(pid=4321,startTicks='1234',argv=idle.upgrade_argv(owner.profile['rigRoot']),
            executable=dict(path='/usr/bin/qemu-system-x86_64'))
        owner.http_binding=idle.ui_http_binding(owner.profile,owner.qemu,18081)
        owner.cleanup_mode=False;owner.deadline=time.monotonic()+30;owner.cleanup_deadline=owner.deadline+240
        owner.row={};owner.inputs=[];owner.legacy=None
        owner.vm=SimpleNamespace(save=lambda:None)
        self.index=b'<meta content="default-src &#39;self&#39;">'
        owner.new=dict(payload={'www/bm/index.html':dict(sha256=idle.sha(self.index),size=len(self.index))})
        return owner

    def observe(self,owner,fault=None,clock=None):
        jar=[];outer=self;self.http_events=[];self.last_jar=jar;self.read_fences=[]
        class Response:
            status=200;headers={}
            def __init__(self,body,*,logout=False):
                self.body=body;self.logout=logout
                def timeout(value):
                    if logout:outer.read_fences.append(dict(cleanupMode=owner.cleanup_mode,timeout=value))
                self.fp=SimpleNamespace(raw=SimpleNamespace(_sock=SimpleNamespace(settimeout=timeout)))
            def __enter__(self):return self
            def __exit__(self,*a):pass
            def read1(self,size):
                if self.logout and fault=='cleanup-body-expiry':clock[0]=owner.row['after-hookHTTP']['sessionCleanup']['absoluteDeadline']+0.01
                value=self.body[:size];self.body=self.body[size:];return value
        class Opener:
            def open(self,req,timeout):
                path=idle.urllib.parse.urlsplit(req.full_url).path
                outer.http_events.append(dict(path=path,cleanupMode=owner.cleanup_mode,timeout=timeout))
                if path.endswith('/logout'):
                    if fault in ('primary-and-logout-fail','normal-logout-fail'):raise OSError('logout transport fixture')
                    jar.clear();response=Response(b'logout',logout=True);response.status=302
                    response.headers={'Set-Cookie':'sysauth_http=; Path=/','Location':'/cgi-bin/luci/'};return response
                if path.endswith('/services/bm'):
                    if req.data:
                        jar.append(SimpleNamespace(name='sysauth_http',value='' if fault=='login-empty-cookie-expiry' else 'private-session'))
                        if fault in ('login-body-expiry','login-empty-cookie-expiry'):clock[0]=owner.deadline+1
                    return Response(b'"path":"bm/open"' if jar else b'name="luci_password"')
                if path=='/bm/index.html':return Response(b'stale asset' if fault=='asset' else outer.index)
                if path=='/ubus/':
                    data=json.loads(req.data);sid,obj,method,body=data['params']
                    if sid=='0'*32 or not jar:return Response(json.dumps(dict(error=dict(code=-32002))).encode())
                    if obj=='bm.agent' and fault in ('primary-and-logout-fail','cleanup-body-expiry'):
                        raise ValueError('primary observation fixture')
                    if obj=='bm.agent' and fault in ('http-expiry','owner-expiry','cleanup-expiry'):
                        clock[0]=(owner.cleanup_deadline+1 if fault=='cleanup-expiry' else
                            owner.deadline+1 if fault=='owner-expiry' else clock[0]+121)
                    if obj=='system':value=dict(hostname='bm-upgrade-acceptance',release=dict(version='25.12.5',target='x86/64'))
                    elif obj=='bm.agent':value=dict(release='3.0.0',contractRev=getattr(outer,'http_revision',16),backend='ucode')
                    elif method=='info':value=dict(apiVersion=1,featuresRead=fault!='status',methods=['info','config'])
                    else:
                        # Exact current agent/ctl/status.uc success schema: no invented ok field.
                        value=dict(package='bm_agent',type='agent',read=fault!='config',sections=[])
                        if fault=='config-package':value['package']='bm_wanbind'
                        if fault=='config-type':value['type']='wanbind'
                        if fault=='config-sections':value['sections']={}
                        if fault=='config-read-integer':value['read']=1
                        if fault=='config-refusal':value=dict(error='type-not-allowed')
                    return Response(json.dumps(dict(result=[4] if fault=='acl' and obj=='bm.status' else [0,value])).encode())
                raise AssertionError(path)
        with patch.object(idle,'read_file',return_value=(b'private-password\n',dict(path='/private/password',sha256='a'*64))),\
                patch.object(idle.http.cookiejar,'CookieJar',return_value=jar),patch.object(idle.urllib.request,'HTTPCookieProcessor'),\
                patch.object(idle.urllib.request,'build_opener',return_value=Opener()) as factory:
            try:owner.observe('after-hook')
            finally:self.opener_handlers=factory.call_args.args if factory.call_args else ()
        return jar

    def test_actual_status_acl_served_bytes_and_expiry_are_required_even_after_zero_exit(self):
        owner=self.owner();self.assertEqual(self.observe(owner),[])
        self.assertTrue(owner.row['after-hookHTTP']['complete']);self.assertFalse(owner.row['after-hookHTTP']['manualBMRestart'])
        serialized=json.dumps(owner.row);self.assertNotIn('private-password',serialized);self.assertNotIn('private-session',serialized)
        for fault in ('status','config','config-package','config-type','config-sections','config-read-integer','config-refusal','acl','asset'):
            owner=self.owner()
            with self.subTest(fault=fault),self.assertRaises(ValueError):self.observe(owner,fault)
            self.assertFalse(owner.row['after-hookHTTP']['complete'])

    def test_exact_observed_qemu_forward_is_required_before_any_credential_read(self):
        for drift in ('port','argv','missing-forward'):
            owner=self.owner()
            if drift=='port':owner.args.ui_http_port=18082
            else:
                index=owner.qemu['argv'].index('-netdev')+1
                owner.qemu['argv'][index]=owner.qemu['argv'][index].replace('18081-:80','18082-:80') if drift=='argv' else 'user,id=management'
            with self.subTest(drift=drift),patch.object(idle,'read_file') as password,patch.object(idle.urllib.request,'build_opener') as opener,\
                    patch.object(owner,'rpcd') as rpcd,self.assertRaises(ValueError):owner.observe('after-hook')
            password.assert_not_called();opener.assert_not_called();rpcd.assert_not_called()

    def test_pinned_loopback_endpoint_uses_no_environment_proxy(self):
        owner=self.owner();handlers=[]
        def proxy(value):handlers.append(value);return SimpleNamespace(proxies=value)
        with patch.object(idle.urllib.request,'ProxyHandler',side_effect=proxy):self.observe(owner)
        self.assertIn({},handlers);self.assertTrue(owner.row['after-hookHTTP']['httpBinding']['pinnedQEMUForward'])
        self.assertEqual(owner.row['after-hookHTTP']['httpBinding']['origin'],'http://127.0.0.1:18081')

    def test_http_redirects_cannot_escape_pinned_origin_or_multiply_cleanup_logout_dispatches(self):
        owner=self.owner();self.observe(owner)
        redirect=next(h for h in self.opener_handlers if isinstance(h,idle.urllib.request.HTTPRedirectHandler))
        request=idle.urllib.request.Request('http://127.0.0.1:18081/cgi-bin/luci/admin/services/bm');request.timeout=15
        for url in ('http://127.0.0.1:18082/','http://localhost:18081/','http://example.test/','https://127.0.0.1:18081/'):
            with self.subTest(url=url),self.assertRaisesRegex(ValueError,'outside pinned QEMU origin'):
                redirect.redirect_request(request,None,302,'Found',{},url)
        accepted=redirect.redirect_request(request,None,302,'Found',{},'http://127.0.0.1:18081/cgi-bin/luci/admin/services/bm')
        self.assertEqual(accepted.full_url,'http://127.0.0.1:18081/cgi-bin/luci/admin/services/bm')
        with patch.object(idle.time,'monotonic',return_value=owner.deadline+1):
            with self.assertRaisesRegex(ValueError,'shared HTTP redirect deadline'):
                redirect.redirect_request(request,None,302,'Found',{},accepted.full_url)
            owner.cleanup_mode=True
            self.assertIsNone(redirect.redirect_request(request,None,302,'Found',{},accepted.full_url))
            owner.cleanup_mode=False

    def test_login_body_failure_cleans_only_a_nonempty_issued_session_cookie(self):
        for fault,issued in (('login-body-expiry',True),('login-empty-cookie-expiry',False)):
            clock=[1000.0]
            with self.subTest(fault=fault),patch.object(idle.time,'monotonic',side_effect=lambda:clock[0]):
                owner=self.owner()
                with self.assertRaisesRegex(ValueError,'shared HTTP body deadline'):self.observe(owner,fault,clock)
                self.assertEqual('sessionCleanup' in owner.row['after-hookHTTP'],issued)
                self.assertEqual(sum(e['path'].endswith('/logout') for e in self.http_events),int(issued))
                if issued:self.assertTrue(owner.row['after-hookHTTP']['sessionCleanup']['complete'])
                self.assertFalse(owner.cleanup_mode);self.assertFalse(owner.row['after-hookHTTP']['complete'])

    def test_http_or_owner_active_expiry_gets_one_logout_in_existing_cleanup_mode(self):
        for fault in ('http-expiry','owner-expiry'):
            clock=[1000.0]
            with self.subTest(fault=fault),patch.object(idle.time,'monotonic',side_effect=lambda:clock[0]):
                owner=self.owner()
                if fault=='http-expiry':owner.deadline=clock[0]+300;owner.cleanup_deadline=owner.deadline+240
                deadlines=(owner.deadline,owner.cleanup_deadline);guards=[]
                def guard():
                    guards.append(owner.cleanup_mode)
                    self.assertLess(clock[0],owner.cleanup_deadline if owner.cleanup_mode else owner.deadline)
                owner.guard=guard
                with self.assertRaisesRegex(ValueError,'shared HTTP body deadline'):self.observe(owner,fault,clock)
                receipt=owner.row['after-hookHTTP']['sessionCleanup']
                self.assertTrue(receipt['complete']);self.assertTrue(receipt['cleanupAllowance']);self.assertEqual(receipt['dispatches'],1)
                self.assertEqual(receipt['maxSeconds'],15);self.assertLessEqual(receipt['absoluteDeadline'],owner.cleanup_deadline)
                self.assertFalse(owner.row['after-hookHTTP']['complete']);self.assertFalse(owner.cleanup_mode)
                self.assertEqual((owner.deadline,owner.cleanup_deadline),deadlines);self.assertIn(True,guards)
                self.assertEqual([e['cleanupMode'] for e in self.http_events if e['path'].endswith('/logout')],[True])
                self.assertTrue(self.read_fences);self.assertTrue(all(e['cleanupMode'] and e['timeout']<=15 for e in self.read_fences))

    def test_exhausted_cleanup_deadline_refuses_logout_dispatch_and_preserves_primary_failure(self):
        clock=[1000.0]
        with patch.object(idle.time,'monotonic',side_effect=lambda:clock[0]):
            owner=self.owner();deadlines=(owner.deadline,owner.cleanup_deadline)
            with self.assertRaisesRegex(ValueError,'shared HTTP body deadline'):self.observe(owner,'cleanup-expiry',clock)
            receipt=owner.row['after-hookHTTP']['sessionCleanup']
            self.assertTrue(receipt['attempted']);self.assertFalse(receipt['complete']);self.assertEqual(receipt['dispatches'],0)
            self.assertEqual(owner.row['after-hookHTTP']['sessionCleanupError'],'ValueError')
            self.assertFalse(any(e['path'].endswith('/logout') for e in self.http_events));self.assertFalse(owner.cleanup_mode)
            self.assertEqual((owner.deadline,owner.cleanup_deadline),deadlines)

    def test_failed_cleanup_logout_retains_primary_cause_without_retry_or_observation_resume(self):
        owner=self.owner();deadlines=(owner.deadline,owner.cleanup_deadline)
        with self.assertRaisesRegex(ValueError,'primary observation fixture'):self.observe(owner,'primary-and-logout-fail')
        receipt=owner.row['after-hookHTTP']['sessionCleanup']
        self.assertEqual(receipt['dispatches'],1);self.assertFalse(receipt['complete']);self.assertTrue(receipt['cleanupAllowance'])
        self.assertEqual(owner.row['after-hookHTTP']['sessionCleanupError'],'OSError')
        self.assertTrue(self.http_events[-1]['path'].endswith('/logout'));self.assertFalse(owner.cleanup_mode)
        self.assertEqual((owner.deadline,owner.cleanup_deadline),deadlines);self.assertFalse(owner.row['after-hookHTTP']['complete'])

    def test_cleanup_logout_body_deadline_stays_fifteen_seconds_and_restores_owner_mode(self):
        clock=[1000.0]
        with patch.object(idle.time,'monotonic',side_effect=lambda:clock[0]):
            owner=self.owner();deadlines=(owner.deadline,owner.cleanup_deadline)
            with self.assertRaisesRegex(ValueError,'primary observation fixture'):self.observe(owner,'cleanup-body-expiry',clock)
            receipt=owner.row['after-hookHTTP']['sessionCleanup']
            self.assertEqual(receipt['absoluteDeadline'],1015);self.assertEqual(receipt['dispatches'],1);self.assertFalse(receipt['complete'])
            self.assertEqual(owner.row['after-hookHTTP']['sessionCleanupError'],'ValueError')
            self.assertTrue(all(e['cleanupMode'] for e in self.read_fences));self.assertFalse(owner.cleanup_mode)
            self.assertEqual((owner.deadline,owner.cleanup_deadline),deadlines)

    def test_failed_measured_logout_is_never_retried_as_cleanup(self):
        owner=self.owner()
        with self.assertRaisesRegex(OSError,'logout transport fixture'):self.observe(owner,'normal-logout-fail')
        receipt=owner.row['after-hookHTTP']['sessionCleanup']
        self.assertEqual(receipt['dispatches'],1);self.assertFalse(receipt['cleanupAllowance']);self.assertFalse(receipt['complete'])
        self.assertEqual([e['cleanupMode'] for e in self.http_events if e['path'].endswith('/logout')],[False])
        self.assertFalse(owner.cleanup_mode);self.assertFalse(owner.row['after-hookHTTP']['complete'])

    def test_expired_shared_active_budget_is_not_renewed_for_http_or_cleanup(self):
        owner=self.owner();owner.deadline=time.monotonic()-1
        with self.assertRaises(ValueError):self.observe(owner)
        owner=self.owner();owner.cleanup_mode=True
        with self.assertRaises(ValueError):self.observe(owner)


class UiPhaseNativeTests(unittest.TestCase):
    runtime=IdleNativeTests.runtime

    def test_full_ui_guard_and_scripts_compile_with_real_ucode_and_shell(self):
        fixtures=UiPhaseTests();owner=object.__new__(idle.UiSession);owner.old=owner.new=fixtures.current();owner.legacy=fixtures.legacy()
        owner.database_bytes=db_bytes(True);owner.foreign={n:r['raw'] for n,r in idle.installed_db(owner.database_bytes).items() if n not in idle.UI_NAMES}
        expected,unused,unused=IdleReadinessProjectionTests.production_inputs()
        guard=owner.phase_guard(expected);ready=idle.restart_readiness_program(expected,owner.old,owner.new)
        ui=idle.ui_view(owner.old,idle.UI_NAMES)
        bodies={'guard.uc':guard,'ready.uc':ready}
        bodies.update({n:b.encode() for n,b in idle.package_scripts(expected['path'],expected['boot'],'a'*32,ui,ui,
            guard,b'config',ready,ui_only=True,legacy=owner.legacy).items()})
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);(root/'ubus.uc').write_text('export function connect(a,b){return null;};\n')
            for name,body in bodies.items():
                path=root/name;path.write_bytes(body)
                argv=['/bin/sh','-n',str(path)] if name.endswith('.sh') else [*self.runtime(),'-L',str(root/'*.uc'),'-c','-o','/dev/null',str(path)]
                with self.subTest(module=name):
                    value=subprocess.run(argv,capture_output=True,timeout=10);self.assertEqual(value.returncode,0,value.stderr)




def genuine241_build():
    packages={name:dict(info=dict(name=name,version='2.4.1' if name==idle.TRANSLATION else '2.4.1-r1',arch='noarch',hashes='2'*40),
        file='/unexecuted/'+name+'.apk',sha256='7'*64,payload={}) for name in idle.GENUINE241_NAMES}
    pins=[]
    for name,paths in idle.GENUINE241_SOURCES.items():
        for path in paths:
            body=('fixture legacy source '+path).encode();mode=493 if path.startswith('etc/init.d/') else 420
            row=dict(sha256=idle.sha(body),size=len(body),mode=mode,uid=0,gid=0);packages[name]['payload'][path]=row
            pins.append(dict(path='/'+path,sha256=row['sha256'],bytes=row['size'],mode=mode))
    return dict(kind='genuine-runtime241',report=dict(sha256=idle.GENUINE241_MANIFEST),packages=packages,
        payload={p:v for row in packages.values() for p,v in row['payload'].items()},nativePresent=False,inputs=[],
        sourceProvenance=dict(manifest=dict(sha256=idle.GENUINE241_TAG_MANIFEST),files=80),readinessContext=dict(sourcePins=pins))


# These declaration/publication excerpts come from the frozen pkg-v2.4.1
# sources matching the actual APK payloads. The FILE-only freeze authenticates
# their full source hashes and exact excerpt membership; no current API is used.
GENUINE241_RETAINED_API_SOURCES = {'agentDeclaration': {'path': 'packages/bm-agent/files/usr/share/ucode/bm/version.uc', 'sha256': '4c0e2d4751ab3ca28cab6adb0b5569034fd4e82880e3bda24fd5feed72004cd4', 'excerpts': ['export const API_VERSION = 3;']}, 'agentPublication': {'path': 'packages/bm-agent/files/usr/share/ucode/bm/agent.uc', 'sha256': 'cd4e5f864fa4a1d441db456172d3fcf9923cba8b15de40c7018e10b788f1c58f', 'excerpts': ['\t\tapiVersion: API_VERSION,']}, 'pppoe': {'path': 'packages/bm-pppoe-pool/files/usr/share/ucode/bm/pppoe/service.uc', 'sha256': '5af577410795f9034c628ff3023a6aa35e333d625ad857604fa09d028f2981bc', 'excerpts': ['export const API_VERSION = 4;', '\t\tapiVersion: API_VERSION,']}, 'binding': {'path': 'packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/service.uc', 'sha256': '54135a91d9bde701738df39be875d7d7391eaef148705745e92ca3f4a923be69', 'excerpts': ['export const API_VERSION = 2;', '\t\tapiVersion: API_VERSION,']}}


def genuine241_provider_contract():
    versions={}
    for provider,source in (('agent','agentDeclaration'),('pppoe','pppoe'),('binding','binding')):
        declaration=GENUINE241_RETAINED_API_SOURCES[source]['excerpts'][0]
        match=re.fullmatch(r'export const API_VERSION = ([0-9]+);',declaration)
        if match is None:raise ValueError('retained API declaration')
        versions[provider]=int(match.group(1))
    for source in ('agentPublication','pppoe','binding'):
        if GENUINE241_RETAINED_API_SOURCES[source]['excerpts'][-1].strip()!='apiVersion: API_VERSION,':
            raise ValueError('retained API publication')
    return versions


def genuine241_reply():
    versions=genuine241_provider_contract()
    return dict(agent=dict(name='bm-agent',release='2.4.1',apiVersion=versions['agent'],schema=3,dataSchema=3,guard=dict(armed=False)),
        pppoe=dict(sessions=0,queueDepth=0),binding=dict(name='bm-wanbind',release='2.4.1',apiVersion=versions['binding'],instances=[],configured=[],core=dict(bindings=0)))


class Genuine241ContractTests(unittest.TestCase):
    def test_retained_provider_declarations_keep_agent3_pool4_and_binding2_distinct(self):
        versions=genuine241_provider_contract()
        self.assertEqual(versions,dict(agent=3,pppoe=4,binding=2))
        actual=genuine241_reply()
        self.assertNotIn('apiVersion',actual['pppoe']) # readiness calls stats, not info
        self.assertEqual(idle.genuine241_ready_value(json.dumps(actual).encode(),build=genuine241_build()),actual)
        for wrong in (versions['agent'],versions['pppoe'],True,2.0):
            with self.subTest(bindingAPI=wrong),self.assertRaises(ValueError):
                changed=copy.deepcopy(actual);changed['binding']['apiVersion']=wrong
                idle.genuine241_ready_value(json.dumps(changed).encode(),build=genuine241_build())

    def test_exact_actual_legacy_api_keeps_unavailable_modern_fields_unknown(self):
        old=genuine241_build();value=genuine241_reply()
        self.assertEqual(idle.genuine241_ready_value(json.dumps(value).encode(),build=old),value)
        context=idle.genuine241_context(old)
        for key in ('contractRevision','backendAPI','native','rulesSafe','autoQualified'):self.assertIsNone(context[key])
        self.assertNotIn('backend',value['agent']);self.assertNotIn('native',value['agent'])

    def test_renamed_revision12_current_build_and_each_legacy_input_context_pin_refuse(self):
        for change in (lambda b:b.__setitem__('report',{'sha256':idle.GENUINE_OLD_REPORT_SHA}),
            lambda b:b['sourceProvenance']['manifest'].__setitem__('sha256','0'*64),
            lambda b:b['packages'].pop(idle.TRANSLATION),lambda b:b.__setitem__('nativePresent',True),
            lambda b:b['readinessContext']['sourcePins'].pop()):
            with self.subTest(change=change),self.assertRaises(ValueError):
                bad=genuine241_build();change(bad);idle.genuine241_context(bad)
        with self.assertRaises(ValueError):idle.genuine241_context(build())

    def test_wrong_version_schema_guard_counts_and_typed_values_refuse(self):
        changes=[lambda v:v['agent'].__setitem__('release','3.0.0'),lambda v:v['agent'].__setitem__('apiVersion',True),
            lambda v:v['agent'].__setitem__('dataSchema',None),lambda v:v['agent'].__setitem__('dataSchema',4),
            lambda v:v['agent'].__setitem__('dataSchema',2),lambda v:v['agent']['guard'].__setitem__('armed',0),
            lambda v:v['agent'].__setitem__('backend','ucode'),lambda v:v['agent'].__setitem__('contractRev',12),
            lambda v:v['pppoe'].__setitem__('sessions',False),lambda v:v['pppoe'].__setitem__('queueDepth',1),
            lambda v:v['binding']['core'].__setitem__('bindings',True),lambda v:v['binding'].__setitem__('configured',[{}])]
        for change in changes:
            with self.subTest(change=change),self.assertRaises(ValueError):
                value=genuine241_reply();change(value);idle.genuine241_ready_value(json.dumps(value).encode(),build=genuine241_build())

    def test_missing_rpc_cannot_hide_unsafe_other_reply_or_turn_unknown_into_zero(self):
        for change in (lambda v:v['agent'].__setitem__('apiVersion',4),lambda v:v['pppoe'].__setitem__('sessions',1)):
            value=genuine241_reply();value['binding']=None;change(value)
            with self.assertRaises(ValueError) as caught:idle.genuine241_ready_value(json.dumps(value).encode(),build=genuine241_build(),allow_pending=True)
            self.assertNotIsInstance(caught.exception,idle.ReadinessPending)
        with self.assertRaises(idle.ReadinessPending):
            idle.genuine241_ready_value(json.dumps(dict(agent=None,pppoe=None,binding=None)).encode(),build=genuine241_build(),allow_pending=True)

    def test_modern_revision16_native_safety_remains_strict_and_separate(self):
        value=IdleReadinessSchemaTests.ready(self,16)
        self.assertEqual(idle.ready_value(json.dumps(value).encode(),16,build=build(True)),value)
        for change in (lambda v:v['agent']['native'].pop('rulesSafe'),lambda v:v['agent']['native'].__setitem__('autoQualified',True)):
            changed=copy.deepcopy(value);change(changed)
            with self.assertRaises(ValueError):idle.ready_value(json.dumps(changed).encode(),16,build=build(True))
        with self.assertRaises(ValueError):idle.genuine241_ready_value(json.dumps(value).encode(),build=genuine241_build())

    def owner(self):
        owner=object.__new__(idle.Genuine241Session);owner.old=build(True);owner.new=build(True);owner.legacy=genuine241_build()
        owner.args=SimpleNamespace(genuine241_functional=False,before_revision=16,after_revision=16,
            before_build_sha256='a'*64,after_build_sha256='a'*64)
        owner.functional=None
        owner.legacy_runtime=idle.genuine241_runtime_view(owner.legacy)
        owner.original=(dict(bootId='f'*36),{});owner.token='a'*32
        owner.vm=SimpleNamespace(remote='/tmp/bm-rig-transition-1234567890123456789',save=lambda:None)
        return owner

    def test_exact_eleven_apk_dedup_and_original_thirtytwo_name_namespace(self):
        owner=self.owner();builds=owner.artifact_builds()
        names=[stem+'-'+name+'.apk' for stem,one in builds for name in one['packages']]
        self.assertEqual(len(names),11);self.assertEqual(len(set(names)),11)
        self.assertEqual({stem for stem,unused in builds},{'old','legacy'})
        scripts=owner.script_bodies(b'guard',b'config',b'ready')
        self.assertEqual(len(scripts),7);self.assertEqual(5+len(names)+2+len(scripts)+7,32)
        self.assertNotIn('legacy.sh',scripts)

    def test_legacy_ui_dependency_replacement_precedes_removal_and_three_core_install(self):
        owner=self.owner();body=owner.script_bodies(b'guard',b'config',b'ready')['finalize.sh']
        ui=body.index(owner.vm.remote+'/legacy-luci-app-bm.apk');remove=body.index('"bm-native", "bm-ui"')
        core=body.index(owner.vm.remote+'/legacy-bm-agent.apk')
        self.assertLess(ui,remove);self.assertLess(remove,core)
        self.assertIn(owner.vm.remote+'/guard.uc',body[ui:remove])
        self.assertNotIn('/legacy-'+idle.TRANSLATION+'.apk',body)
        self.assertIn('/old-rollback.log',body)

    def test_measured_scripts_do_not_restart_services_and_undo_retains_original_restart_path(self):
        owner=self.owner();scripts=owner.script_bodies(b'guard',b'config',b'ready')
        for name in ('apply.sh','finalize.sh'):
            for service in idle.SERVICES:self.assertNotIn('/etc/init.d/'+service,scripts[name])
            self.assertIn('/ready.uc',scripts[name]);self.assertNotIn('/new-bm-agent.apk',scripts[name])
        for service in idle.SERVICES:self.assertIn('/etc/init.d/'+service,scripts['restore-body.sh'])
        self.assertIn('/old-bm-agent.apk',scripts['restore-body.sh'])
        self.assertNotIn('/legacy-bm-agent.apk',scripts['restore-body.sh'])

    def test_exact_measured_direct_returns_and_readiness_no_migration_warning(self):
        owner=self.owner()
        for name,count,phase in (('old-rollback.log',8,'legacy'),('new-first.log',5,'new'),('new-final.log',5,'new')):
            body=b'bm-decision-command rc=0\n'*count+b'configuration-restored\npost-restart-ready '+phase.encode()+b'\n'
            self.assertEqual(owner.log_proof(body,name)['actualDirectReturns'],count)
            for bad in (body.replace(b'rc=0',b'rc=-9',1),body.replace(b'rc=0',b'rc=254',1),body+b'bm-decision-command rc=0\n',
                body.replace(b'post-restart-ready',b'not-ready'),body+b'migration did not finish\n'):
                with self.subTest(name=name,bad=bad[:30]),self.assertRaises(ValueError):owner.log_proof(bad,name)

    def test_failure_closure_uses_original_current_once_and_preserves_unknown_refusal(self):
        owner=self.owner();owner.created=owner.armed=owner.arm_attempted=owner.applied=True;owner.directory={};owner.watchdog={}
        owner.normal_undo_attempted=False;owner.row={};events=[];owner.deadline=123;owner.cleanup_deadline=456
        owner.normal_undo_epoch=lambda:events.append('current-epoch')
        owner.rollback_serial=lambda mode:events.append(('restore',mode,owner.old))
        owner.disarm=lambda:events.append('disarm');owner.close_kit=lambda:events.append('close-kit')
        owner.snapshot=lambda *a,**k:({},{});owner.correspondence=lambda label,wanted,census:events.append(('proof',wanted));owner.guard=lambda:None
        owner.close();self.assertIs(events[1][2],owner.old);self.assertNotIn(owner.legacy,[x[1] for x in events if isinstance(x,tuple) and x[0]=='proof'])
        self.assertEqual((owner.deadline,owner.cleanup_deadline),(123,456));self.assertTrue(owner.row['normalUndoComplete'])
        with self.assertRaises(ValueError):owner.close()
        owner.normal_undo_attempted=False;owner.normal_undo_epoch=lambda:(_ for _ in ()).throw(ValueError('unknown direct closure'))
        before=len(events)
        with self.assertRaisesRegex(ValueError,'unknown direct closure'):owner.close()
        self.assertEqual(len(events),before)

    def test_legacy_readiness_never_resets_original_owner_deadline(self):
        owner=self.owner();owner.cleanup_mode=False;owner.deadline=time.monotonic()-1;owner.cleanup_deadline=owner.deadline+240;owner.row={}
        owner.command=lambda *a,**k:self.fail('expired owner issued RPC');before=owner.deadline
        with self.assertRaisesRegex(ValueError,'shared deadline'):owner.ready('expired',0,build=owner.legacy)
        self.assertEqual(owner.deadline,before)

    def test_foreign_translation_requires_exact_retained_id_payload_and_preserved_metadata(self):
        def fixture():
            owner=self.owner();owner.foreign=owner.foreign_files=None;owner.original_current_records=None;owner.row={}
            db=idle.installed_db(db_bytes(True));translation=db[idle.TRANSLATION]
            paths=[idle.TRANSLATION_DEFAULTS,'usr/lib/lua/luci/i18n/bm.vi.lmo']
            translation['files']=paths
            rows=[dict(path=idle.TRANSLATION_DEFAULTS,absent=True),pin_row(paths[1],b'translation',420)]
            owner.legacy['packages'][idle.TRANSLATION]['payload']={
                paths[0]:dict(sha256='9'*64,size=73,mode=493,uid=0,gid=0),
                paths[1]:dict(sha256=idle.sha(b'translation'),size=11,mode=420,uid=0,gid=0)}
            owner.database=lambda *a:(db,dict(bytes=1,sha256='a'*64))
            owner.file_rows=lambda label,wanted:copy.deepcopy(rows) if label.endswith('-translation') else [dict(path=p,absent=True) for p in wanted]
            return owner,db,rows
        owner,db,rows=fixture();owner.correspondence('current',owner.old,{})
        self.assertFalse(owner.row['current']['translationReinstalled'])
        changes=(lambda o,d,r:d[idle.TRANSLATION].__setitem__('contentId','3'*40),
            lambda o,d,r:d[idle.TRANSLATION]['files'].pop(),lambda o,d,r:r[1].__setitem__('sha256','0'*64),
            lambda o,d,r:r[1]['identity'].__setitem__('mode',493),lambda o,d,r:r[1].__setitem__('absent',True),
            lambda o,d,r:setattr(o,'foreign_files',[{**r[0]},dict(r[1],identity={**r[1]['identity'],'inode':99})]))
        for change in changes:
            owner,db,rows=fixture();change(owner,db,rows)
            with self.subTest(change=change),self.assertRaises(ValueError):owner.correspondence('changed',owner.old,{})

    def test_schema_plan_and_cli_observation_require_actual_phase_without_stamp_changes(self):
        for legacy in (False,True):
            owner=self.owner();owner.row={};calls=[]
            values=dict(schema=dict(ok=True,build=3,data=3,fresh=False),
                migrationPlan=dict(ok=True,fresh=False,**{'from':3,'to':3,'steps':[]}),
                version=dict(release='2.4.1' if legacy else '3.0.0',apiVersion=3 if legacy else 4))
            def command(label,argv,**kwargs):
                calls.append(argv);return json.dumps(values['migrationPlan' if 'migrate' in argv else 'schema' if 'schema' in argv else 'version']).encode()
            owner.command=command;label='genuine241' if legacy else 'candidate-first'
            owner.schema_observation(label)
            self.assertEqual(calls[1],['/usr/sbin/bmctl','migrate','--json','--dry-run'])
            for field,value in (('data',None),('data',4),('fresh',True)):
                changed=copy.deepcopy(values);values['schema'][field]=value
                with self.subTest(legacy=legacy,field=field),self.assertRaises(ValueError):owner.schema_observation(label)
                values.clear();values.update(changed)
            values['version']['apiVersion']=True
            with self.assertRaises(ValueError):owner.schema_observation(label)


    def test_common_reply_comparison_retains_raw_unavailability_and_refuses_removed_keys_or_types(self):
        owner=self.owner();owner.row={};reply={'field':{'counter':1,'unknown':None},'rows':[]};fault=None
        methods=[('bm.agent','info'),('bm.agent','stats'),('bm.pppoe','info'),('bm.pppoe','stats'),
            ('bm.pppoe','sessions'),('bm.wanbind','info'),('bm.wanbind','stats'),('bm.wanbind','bindings')]
        def command(label,argv,data,**kwargs):
            if label.endswith('-procd-definitions'):return json.dumps({n:{'instances':{}} for n in idle.SERVICES}).encode()
            rows=[dict(object=o,method=m,available=True,error=0,value=copy.deepcopy(reply)) for o,m in methods]
            if fault=='missing-key':rows[0]['value'].pop('rows')
            if fault=='type':rows[0]['value']['field']['counter']=True
            if fault=='unavailable':rows[0].update(available=False,error=4,value=None)
            if fault=='bad-unavailable':rows[0].update(available=False,error=4,value={})
            return json.dumps(rows).encode()
        owner.command=command;owner.observe_common_replies('legacy',legacy=True)
        owner.observe_common_replies('current',legacy=False)
        self.assertFalse(owner.row['legacyCommonAPI']['fullCurrentContractAcceptance'])
        self.assertIsNone(owner.row['legacyCommonAPI']['oldUnavailableFields']['backend'])
        for fault in ('missing-key','type','unavailable','bad-unavailable'):
            with self.subTest(fault=fault),self.assertRaises(ValueError):owner.observe_common_replies('changed',legacy=False)


class Genuine241NativeTests(unittest.TestCase):
    runtime=IdleNativeTests.runtime
    native=IdleNativeTests.native
    directory=IdleNativeTests.directory
    process=IdleNativeTests.process
    local_target=IdleNativeTests.local_target

    def test_real_ucode_executes_old_api_validator_and_refuses_unsafe_partial_values(self):
        prefix=idle.GUARD.split('function fence(){',1)[0]+idle.LEGACY241_READY_CHECK
        def run(value):return self.native((prefix+'check(legacy241('+json.dumps(value)+"),'ready');print('checked\\n');").encode())
        got=run(genuine241_reply());self.assertEqual(got.returncode,0,got.stderr);self.assertEqual(got.stdout,b'checked\n')
        for change in (lambda v:v['agent'].__setitem__('apiVersion',True),lambda v:v['agent'].__setitem__('dataSchema',None),
            lambda v:v['agent'].__setitem__('backend','ucode'),lambda v:v['binding'].__setitem__('apiVersion',3),
            lambda v:v['binding'].__setitem__('apiVersion',True),lambda v:v['binding'].__setitem__('apiVersion',2.0),
            lambda v:v['binding']['core'].__setitem__('bindings',True),
            lambda v:v.__setitem__('binding',None)):
            value=genuine241_reply();change(value)
            with self.subTest(change=change):self.assertEqual(run(value).returncode,254)

    @contextlib.contextmanager
    def fixture(self,*,fault=None):
        root=pathlib.Path('/tmp')/('bm-rig-transition-'+str(time.time_ns()));root.mkdir(mode=0o700)
        try:
            owner=root/'owner';owner.write_bytes(b'owner');owner.chmod(0o600)
            proc=self.process();expected=dict(path=str(root),boot=pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                directory=dict(type='directory',**self.directory(root)),publishers={n:copy.deepcopy(proc) for n in ('netifd','ubusd')},
                firmware=[],hotplug=[],artifacts={'owner':dict(sha256=idle.sha(b'owner'),size=5,mode=384)})
            body=idle.genuine241_readiness_program(expected,build(True),genuine241_build()).decode()
            prefix,tail=body.split('\n',1);context=json.loads(json.loads(prefix.removeprefix('let expected=json(').removesuffix(');')))
            files=[]
            for index,row in enumerate(context['phases']['legacy']['sourcePins']):
                file=root/('legacy-'+str(index));raw=('fixture legacy source '+row['path'].lstrip('/')).encode()
                file.write_bytes(raw);file.chmod(row['mode']);self.assertEqual(idle.sha(raw),row['sha256'])
                row['path']=str(file);files.append(file)
            body=self.local_target(idle.source_program(context,tail));ready=root/'ready.uc';ready.write_bytes(body);ready.chmod(0o600)
            mutation='fs.writefile('+json.dumps(str(files[0]))+",'drift');" if fault=='source-drift' else ''
            value=genuine241_reply()
            if fault=='schema':value['agent']['dataSchema']=None
            module="import * as fs from 'fs';let value="+json.dumps(value)+",calls=0;export function connect(a,b){return {call:function(o,m,a){calls++;if(calls===1){"+mutation+"}return o==='bm.agent'?value.agent:o==='bm.pppoe'?value.pppoe:value.binding;},error:function(clear){return null;}};};\n"
            (root/'ubus.uc').write_text(module)
            def run():return subprocess.run([*self.runtime(),'-L',str(root/'*.uc'),str(ready),'legacy','0'*64 if fault=='self' else idle.sha(body)],capture_output=True,timeout=35)
            yield run,root
        finally:shutil.rmtree(root)

    def test_real_waiter_checks_all_legacy_source_pins_and_self_fence_before_accepting(self):
        with self.fixture() as (run,root):
            emitted=(root/'ready.uc').read_text()
            self.assertEqual(emitted.count('function legacy241(value){'),1)
            self.assertLess(emitted.index('function same(a,b)'),emitted.index('function legacy241(value){'))
            self.assertLess(emitted.index('function legacy241(value){'),emitted.index('function readiness(value,context){'))
            got=run();self.assertEqual(got.returncode,0,got.stderr);self.assertEqual(got.stdout,b'post-restart-ready legacy\n')
        for fault in ('source-drift','schema','self'):
            with self.subTest(fault=fault),self.fixture(fault=fault) as (run,root):
                got=run();self.assertEqual(got.returncode,254,got.stderr);self.assertEqual(got.stdout,b'')

    def test_production_generated_historical_modules_and_all_scripts_compile(self):
        owner=Genuine241ContractTests.owner(self);expected,old,new=IdleReadinessProjectionTests.production_inputs()
        ready=idle.genuine241_readiness_program(expected,new,owner.legacy)
        bodies={'ready.uc':ready,'guard.uc':owner.phase_guard(expected),'state.uc':owner.state_program(),
            'config.uc':idle.source_program({},idle.CONFIG_RESTORE)}
        bodies.update({n:v.encode() for n,v in owner.script_bodies(bodies['guard.uc'],bodies['config.uc'],ready).items()})
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);(root/'ubus.uc').write_text('export function connect(a,b){return null;};\n')
            for name,body in bodies.items():
                file=root/name;file.write_bytes(body)
                argv=['/bin/sh','-n',str(file)] if name.endswith('.sh') else [*self.runtime(),'-L',str(root/'*.uc'),'-c','-o','/dev/null',str(file)]
                with self.subTest(name=name):
                    got=subprocess.run(argv,capture_output=True,timeout=10);self.assertEqual(got.returncode,0,got.stderr)

class Genuine241OwnedHookContractTests(unittest.TestCase):
    def test_context_derives_hook_and_package_choices_only_from_verified_legacy_payload(self):
        old=genuine241_build();current=build(True);before=copy.deepcopy((current,old))
        value=idle.genuine241_hook_context(current,old)
        self.assertEqual((current,old),before)
        self.assertEqual(value['path'],'/'+idle.GENUINE241_HOOK)
        self.assertEqual(value['payload'],old['packages']['bm-wanbind']['payload'][idle.GENUINE241_HOOK])
        self.assertEqual(value['choices']['legacy']['files'],sorted(old['packages']['bm-wanbind']['payload']))
        self.assertNotIn(idle.GENUINE241_HOOK,value['choices']['current']['files'])
        for change in (lambda b:b['packages']['bm-wanbind']['payload'][idle.GENUINE241_HOOK].__setitem__('mode',493),
            lambda b:b['sourceProvenance']['manifest'].__setitem__('sha256','0'*64),
            lambda b:b['readinessContext']['sourcePins'].pop()):
            with self.subTest(change=change),self.assertRaises(ValueError):
                bad=copy.deepcopy(old);change(bad);idle.genuine241_hook_context(current,bad)
        current['packages']['bm-wanbind']['payload'][idle.GENUINE241_HOOK]=value['payload']
        with self.assertRaises(ValueError):idle.genuine241_hook_context(current,old)

    def test_generated_reader_separates_authenticated_package_hook_from_original_infrastructure(self):
        owner=Genuine241ContractTests.owner(self);code=owner.state_program().decode()
        ordinary=(RIG/'notify-ordinary-state.uc').read_text()
        self.assertIn("check(same(consumers,['00-netstate','20-firewall']),'unreviewed hotplug consumer');",ordinary)
        self.assertIn("let hotplug=[];for(let path in ['/etc/hotplug.d/iface/00-netstate','/etc/hotplug.d/iface/20-firewall','/etc/hotplug.json'])",code)
        self.assertIn("check(same(consumers,genuineProof.consumers),'owned hook consumer drift');",code)
        self.assertIn("if(ARGV[2]=='genuine241-hook-proof')",code)
        self.assertLess(code.index('let genuineProof=genuine241HookProof();'),code.index('let bus=connect(null,5)'))
        self.assertIn("genuine241HookFence(genuineProof);bus.disconnect();",code)
        self.assertIn("'full baseline '+k",idle.GUARD)
        self.assertIn("'hotplug'",idle.GUARD)

    def test_snapshot_and_normal_undo_retain_separate_proof_after_unchanged_parent_checks(self):
        owner=Genuine241ContractTests.owner(self);events=[]
        owner.retain_owned_hook=lambda label,census:events.append(('proof',label,census))
        with patch.object(idle.IdleSession,'snapshot',side_effect=lambda *a,**k:events.append(('snapshot',a,k)) or ('census','state')):
            self.assertEqual(owner.snapshot('legacy',restarted=True),('census','state'))
        self.assertEqual(events[0],('snapshot',('legacy',),{'restarted':True}));self.assertEqual(events[1],('proof','legacy','census'))
        events=[]
        owner.last_census='undo-census'
        with patch.object(idle.IdleSession,'normal_undo_epoch',side_effect=lambda:events.append(('parent-undo',))):
            owner.normal_undo_epoch()
        self.assertEqual(events,[('parent-undo',),('proof','normal-undo-current','undo-census')])
        events=[]
        with patch.object(idle.IdleSession,'normal_undo_epoch',side_effect=ValueError('epoch refused')),self.assertRaises(ValueError):
            owner.normal_undo_epoch()
        self.assertEqual(events,[])


class Genuine241ProjectionShapeTests(unittest.TestCase):
    def test_generated_idle_only_projection_preserves_scale_guard_and_fences_publication(self):
        current=build(True);legacy=genuine241_build()
        code=idle.genuine241_state_program(current,legacy).decode()
        self.assertIn("check(host=='bm-upgrade-acceptance'&&host==ARGV[0]",code)
        self.assertIn("agent.contractRev===16",code)
        self.assertEqual(code.count("check((legacy||agent.backend=='ucode')&&guard.armed===false&&pool.sessions===0"),1)
        self.assertEqual(code.count("check(agent.backend=='ucode'&&guard.armed===false&&pool.sessions===500"),1)
        self.assertEqual(code.count("genuine241HookFence(genuineProof);bus.disconnect();let value="),1)
        self.assertIn("check(processes[name].exe==='/usr/bin/ucode'",code)
        self.assertIn("backend:'ucode'",code)
        with patch.object(idle,'RIG') as root:
            path=root.__truediv__.return_value
            source=(RIG/'notify-ordinary-state.uc').read_text()
            for change in (source.replace("&&pool.sessions===0","&&pool.sessions===1",1),
                           source+"\ncheck(agent.backend=='ucode'&&guard.armed===false&&pool.sessions===0",
                           source.replace("bus.disconnect();let value=","bus.disconnect();let other=")):
                path.read_text.return_value=change
                with self.subTest(change=change[-90:]),self.assertRaises(ValueError):
                    idle.genuine241_state_program(current,legacy)


class Genuine241OwnedHookNativeTests(unittest.TestCase):
    native=IdleNativeTests.native

    def runtime(self):
        # Real pinned fs provider plus an explicit trap-only compile provider.
        # No bus/RPC result can be fabricated by this hook-only fixture.
        return [*IdleNativeTests.runtime(self),'-L',str(self._hook_module_root/'*.uc')]

    @contextlib.contextmanager
    def hook_fixture(self,phase='legacy',fault=None):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);hook=root/idle.GENUINE241_HOOK;hook.parent.mkdir(parents=True)
            self._hook_module_root=root
            (root/'ubus.uc').write_text("export function connect(a,b){die('fixture forbidden ubus connect');};\n")
            db=root/'lib/apk/db/installed';db.parent.mkdir(parents=True)
            for name in ('00-netstate','20-firewall'):(hook.parent/name).write_bytes(b'infrastructure')
            current=build(True);legacy=genuine241_build();context=idle.genuine241_hook_context(current,legacy)
            raw=('fixture legacy source '+idle.GENUINE241_HOOK).encode()
            if phase=='legacy':hook.write_bytes(raw);hook.chmod(0o644)
            chosen=legacy if phase=='legacy' else current
            def block(name,package):
                info=package['info'];out=['P:'+name,'V:'+info['version'],'A:'+info['arch'],'C:X1'+info['hashes']]
                for path in sorted(package['payload']):
                    parent,leaf=path.rsplit('/',1);out+=['F:'+parent,'R:'+leaf]
                return '\n'.join(out)+'\n'
            # Other packages deliberately may be a recognized mixed phase;
            # hook ownership is selected from bm-wanbind, never agent RPC.
            body=block('bm-wanbind',chosen['packages']['bm-wanbind'])+\
                '\nP:bm-agent\nV:3.0.0-r1\nA:noarch\nC:X1'+'1'*40+'\n'
            if fault=='owner':body+='\nP:foreign\nV:1\nA:noarch\nC:X1'+'3'*40+'\nF:etc/hotplug.d/iface\nR:20-bm-wanbind\n'
            if fault=='version':body=body.replace('V:2.4.1-r1','V:2.4.2-r1',1)
            if fault=='content-id':body=body.replace('C:X1'+'2'*40,'C:X1'+'4'*40,1)
            if fault=='files':body=body.replace('R:20-bm-wanbind','R:other-hook',1)
            if fault=='duplicate-package':body+='\n'+block('bm-wanbind',chosen['packages']['bm-wanbind'])
            if fault=='duplicate-field':body=body.replace('P:bm-wanbind','P:bm-wanbind\nP:bm-wanbind',1)
            db.write_text(body);db.chmod(0o644)
            if fault=='body':hook.write_bytes(b'x'+raw[1:])
            if fault=='mode':hook.chmod(0o755)
            if fault=='missing':hook.unlink()
            if fault=='extra':(hook.parent/'90-foreign').write_bytes(b'unknown')
            if fault=='link':hook.unlink();hook.symlink_to(hook.parent/'00-netstate')
            if fault=='hardlink':os.link(hook,root/'other-link')
            if fault=='current-present':hook.write_bytes(raw)
            if fault=='parent-link':
                actual=root/'actual-iface';hook.parent.rename(actual);hook.parent.symlink_to(actual,target_is_directory=True)
            code=idle.genuine241_state_program(current,legacy).decode()
            # Physical fixture roots must not become APK-relative ownership keys.
            owner_key="substr(genuineHook.path,1) in files"
            self.assertEqual(code.count(owner_key),1)
            code=code.replace(owner_key,json.dumps(idle.GENUINE241_HOOK)+" in files")
            # Keep the complete generated reader; only the fixed fixture target
            # hostname and physical paths differ from the isolated VM.
            hostname=pathlib.Path('/proc/sys/kernel/hostname').read_text().strip()
            code=code.replace("'bm-upgrade-acceptance'",json.dumps(hostname))
            # Remap only physical fixture roots, not DB-relative ownership.
            for old in ('/etc/hotplug.d/iface','/lib/apk/db/installed'):
                code=code.replace(old,str(root/old.lstrip('/')))
            yield root,current,legacy,code

    def hook_run(self,code):
        hostname=pathlib.Path('/proc/sys/kernel/hostname').read_text().strip()
        return subprocess.run([*self.runtime(),'--','-',hostname,'fixture','genuine241-hook-proof'],
            input=code.encode(),capture_output=True,timeout=15)

    def logical_proof(self,value,root):
        result=copy.deepcopy(value)
        result['parents']=[r for r in result['parents'] if r['path'].startswith(str(root)+'/')]
        for row in result['parents']:row['path']=row['path'].removeprefix(str(root))
        if result['hook']:result['hook']['path']=result['hook']['path'].removeprefix(str(root))
        return result

    def test_real_generated_hook_authentication_accepts_legacy_and_current_and_known_mixed_owner(self):
        for phase in ('legacy','current'):
            with self.subTest(phase=phase),self.hook_fixture(phase) as (root,current,legacy,code):
                got=self.hook_run(code);self.assertEqual(got.returncode,0,got.stderr)
                proof=self.logical_proof(json.loads(got.stdout),root)
                self.assertEqual(idle.genuine241_hook_value(json.dumps(proof).encode(),current,legacy),proof)
                self.assertEqual(proof['phase'],phase)
                self.assertEqual(proof['package']['version'],'2.4.1-r1' if phase=='legacy' else '3.0.0-r1')
                self.assertEqual(proof['hook'] is not None,phase=='legacy')

    def test_real_generated_hook_refuses_pristine_body_metadata_ownership_and_namespace_negatives(self):
        for fault in ('body','mode','missing','extra','link','hardlink','parent-link','owner','version','content-id','files','duplicate-package','duplicate-field'):
            with self.subTest(fault=fault),self.hook_fixture(fault=fault) as (root,current,legacy,code):
                got=self.hook_run(code);self.assertEqual(got.returncode,254,got.stderr)
                self.assertEqual(got.stdout,b'')
        with self.hook_fixture('current','current-present') as (root,current,legacy,code):
            got=self.hook_run(code);self.assertEqual(got.returncode,254,got.stderr);self.assertEqual(got.stdout,b'')

    def test_real_hook_full_closing_fence_refuses_late_body_and_db_changes(self):
        for fault in ('body','db','extra','late-current-hook'):
            phase='current' if fault=='late-current-hook' else 'legacy'
            with self.subTest(fault=fault),self.hook_fixture(phase) as (root,current,legacy,code):
                hook=root/idle.GENUINE241_HOOK;db=root/'lib/apk/db/installed'
                if fault=='body':mutation="fs.writefile("+json.dumps(str(hook))+",'changed');"
                elif fault=='db':mutation="fs.writefile("+json.dumps(str(db))+",'changed');"
                elif fault=='extra':mutation="fs.writefile("+json.dumps(str(hook.parent/'90-foreign'))+",'changed');"
                else:mutation="fs.writefile("+json.dumps(str(hook))+",'unexpected');"
                got=self.native((code.split('let host=',1)[0]+'let proof=genuine241HookProof();'+mutation+"genuine241HookFence(proof);print('wrong\\n');").encode())
                self.assertEqual(got.returncode,254,got.stderr);self.assertEqual(got.stdout,b'')

    def test_real_proof_reaches_actual_owner_writer_without_replacing_infrastructure_or_undo_checks(self):
        with self.hook_fixture() as (root,current,legacy,code):
            got=self.hook_run(code);self.assertEqual(got.returncode,0,got.stderr)
            proof=self.logical_proof(json.loads(got.stdout),root);raw=json.dumps(proof).encode()
            owner=Genuine241ContractTests.owner(self);owner.row={};owner.vm.hostname='bm-upgrade-acceptance';calls=[]
            census=dict(firmware=[dict(path=idle.DB,**proof['installedDB'])])
            output=root/'host-result.json';owner.vm.save=lambda:idle.save_json(output,dict(idlePackage=owner.row))
            def command(label,argv,data):
                calls.append((label,argv,data));return raw
            owner.command=command
            self.assertEqual(owner.retain_owned_hook('before-undo',census),proof)
            self.assertEqual(owner.row['genuine241OwnedHotplugProofs'],[dict(label='before-undo',proof=proof)])
            self.assertEqual(json.loads(output.read_bytes())['idlePackage'],owner.row)
            self.assertEqual(calls[0][1],['/usr/bin/ucode','--','-','bm-upgrade-acceptance',owner.vm.remote,'genuine241-hook-proof'])
            self.assertEqual(calls[0][2],owner.state_program())
            bad=copy.deepcopy(proof);bad['package']['contentId']='X1'+'4'*40
            owner.command=lambda *a,**k:json.dumps(bad).encode()
            with self.assertRaises(ValueError):owner.retain_owned_hook('bad',census)
            self.assertEqual(len(owner.row['genuine241OwnedHotplugProofs']),1)
            owner.command=lambda *a,**k:raw
            wrong=copy.deepcopy(census);wrong['firmware'][0]['sha256']='0'*64
            with self.assertRaises(ValueError):owner.retain_owned_hook('different-db',wrong)
            self.assertEqual(json.loads(output.read_bytes())['idlePackage'],owner.row)

    def test_real_staged_guard_keeps_full_package_and_baseline_fences_after_hook_projection(self):
        with self.hook_fixture() as (root,current,legacy,code):
            # Exercise the unchanged actual GUARD, with its physical package
            # DB/files, against a fixture state publisher using the exact
            # generated hook validator. Network/RPC acquisition is not faked
            # into a VM acceptance claim by this local composition regression.
            db=root/'lib/apk/db/installed';blocks=[]
            for name,package in sorted(idle.genuine241_runtime_view(legacy)['packages'].items()):
                info=package['info'];lines=['P:'+name,'V:'+info['version'],'A:'+info['arch'],'C:X1'+info['hashes']]
                for path,row in sorted(package['payload'].items()):
                    file=root/path;file.parent.mkdir(parents=True,exist_ok=True)
                    file.write_bytes(('fixture legacy source '+path).encode());file.chmod(row['mode'])
                    parent,leaf=path.rsplit('/',1);lines+=['F:'+parent,'R:'+leaf]
                blocks.append('\n'.join(lines)+'\n')
            db.write_text('\n'.join(blocks)+'\n')
            kit=root/'kit';kit.mkdir(mode=0o700)
            baseline={k:[] for k in ('planes','hotplug','volatile','interfaces','links','bridge','statuses','children','activeJobs','backend','guardArmed','wanCount','lanCount')}
            baseline.update(processes={},bootId=pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                hostname=pathlib.Path('/proc/sys/kernel/hostname').read_text().strip())
            state=(code.split('let host=',1)[0]+'let proof=genuine241HookProof();genuine241HookFence(proof);printf(\'%J\\n\','+json.dumps(baseline)+');').encode()
            state_path=kit/'state.uc';state_path.write_bytes(state);state_path.chmod(0o600)
            # Native pin helper supplies actual DB metadata for the unchanged
            # package validator rather than synthetic filesystem identities.
            got=IdleNativeTests.execute(self,[str(db).lstrip('/')]);self.assertEqual(got.returncode,0,got.stderr)
            dbrow=json.loads(got.stdout)[0]
            expected=dict(path=str(kit),boot=baseline['bootId'],directory=dict(type='directory',**IdleNativeTests.directory(self,kit)),
                publishers={},firmware=[],hotplug=[],artifacts={'state.uc':dict(sha256=idle.sha(state),size=len(state),mode=384)},
                baseline=baseline,foreignFiles=[],foreign={},dbIdentity=dbrow['identity'])
            owner=Genuine241ContractTests.owner(self)
            def render(context):
                guard=owner.phase_guard(context).decode()
                guard=guard.replace("'bm-upgrade-acceptance'",json.dumps(baseline['hostname']))
                import shlex
                command=shlex.join(self.runtime()).replace(chr(92),chr(92)*2).replace(chr(39),chr(92)+chr(39))
                guard=guard.replace('/usr/bin/ucode ', command+' ')
                guard=guard.replace("'/lib/apk/db/installed'",json.dumps(str(db)))
                guard=guard.replace("file('/'+p,files[p])","file("+json.dumps(str(root)+'/')+"+p,files[p])")
                return guard.replace("absent('/'+p)","absent("+json.dumps(str(root)+'/')+"+p)")
            guard=render(expected)
            got=self.native(guard.encode());self.assertEqual(got.returncode,0,got.stderr)
            self.assertEqual(set(json.loads(got.stdout)['packages']),idle.GENUINE241_RUNTIME)
            # A genuine non-hook payload corruption still reaches and fails
            # packages(), and a full baseline mismatch remains independently
            # fatal. Each negative starts with its own complete positive proof.
            target=root/'usr/share/bm/wanbindd.uc';before=target.read_bytes();target.write_bytes(b'x'+before[1:])
            got=self.native(guard.encode());self.assertEqual(got.returncode,254,got.stderr)
            self.assertIn(b'file body/mode',got.stderr);target.write_bytes(before)
            state_bad=state.replace(b'"wanCount": []',b'"wanCount": [1]');self.assertNotEqual(state_bad,state)
            state_path.write_bytes(state_bad);changed=copy.deepcopy(expected)
            changed['artifacts']['state.uc'].update(sha256=idle.sha(state_bad),size=len(state_bad))
            bad_guard=render(changed)
            got=self.native(bad_guard.encode());self.assertEqual(got.returncode,254,got.stderr)
            self.assertIn(b'full baseline wanCount',got.stderr)



class UiRealHTTPFramingTests(unittest.TestCase):
    @contextlib.contextmanager
    def response(self,body,*,framing='length',advertised=None):
        import http.client
        import http.server
        import threading
        outer=self
        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version='HTTP/1.1'
            def log_message(self,*args):pass
            def do_GET(self):
                self.send_response(200);self.send_header('Connection','close')
                if framing=='length':self.send_header('Content-Length',str(len(body) if advertised is None else advertised))
                elif framing=='chunked':self.send_header('Transfer-Encoding','chunked')
                self.end_headers()
                try:
                    if framing=='chunked':
                        for part in (body[:3],body[3:]):
                            if part:self.wfile.write(('%x\r\n'%len(part)).encode()+part+b'\r\n')
                        self.wfile.write(b'0\r\n\r\n')
                    else:self.wfile.write(body)
                    self.wfile.flush()
                except (BrokenPipeError,ConnectionResetError):pass
                self.close_connection=True
        server=http.server.HTTPServer(('127.0.0.1',0),Handler);server.timeout=2
        thread=threading.Thread(target=server.handle_request,daemon=True);thread.start()
        connection=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=2);response=None
        try:
            connection.request('GET','/');response=connection.getresponse();yield response
        finally:
            if response:response.close()
            connection.close();server.server_close();thread.join(3)
            outer.assertFalse(thread.is_alive(),'owned local HTTP server thread closed')

    def request(self,response,*,clock=None):
        # Execute the real nested request body, including its original guards,
        # per-read timeout, cap and closing deadline. Only transport is local.
        import ast
        import inspect
        import textwrap
        tree=ast.parse(textwrap.dedent(inspect.getsource(idle.UiSession.observe)))
        node=next(n for n in tree.body[0].body if isinstance(n,ast.FunctionDef) and n.name=='request')
        calls=[];now=idle.time.monotonic()
        owner=SimpleNamespace(cleanup_mode=False,cleanup_deadline=now+240,guard=lambda:calls.append('guard'))
        scope=dict(vars(idle),self=owner,end=(clock[0]+10 if clock else now+10),base='http://127.0.0.1:18081',
            evidence={},opener=SimpleNamespace(open=lambda request,timeout:response))
        exec(compile(ast.Module(body=[node],type_ignores=[]),'<actual UiSession.observe.request>','exec'),scope)
        if clock:
            with patch.object(idle.time,'monotonic',side_effect=lambda:clock[0]):result=scope['request']('/fixture')
        else:result=scope['request']('/fixture')
        self.assertEqual(calls,['guard','guard']);return result

    def test_fixed_content_length_completes_before_closed_fd_and_original_sequence_fails(self):
        import errno
        payload=b'actual bounded HTTP body'
        with self.response(payload) as response:
            sock=response.fp.raw._sock;sock.settimeout(2)
            self.assertEqual(response.read1(65536),payload)
            self.assertIsNone(response.fp);self.assertEqual(sock.fileno(),-1)
            with self.assertRaises(OSError) as error:sock.settimeout(2)
            self.assertEqual(error.exception.errno,errno.EBADF)
        with self.response(payload) as response:
            status,body,headers=self.request(response)
            self.assertEqual((status,body),(200,payload));self.assertEqual(headers['Content-Length'],str(len(payload)))

    def test_zero_content_length_completes_with_actual_empty_response(self):
        with self.response(b'') as response:self.assertEqual(self.request(response)[:2],(200,b''))

    def test_real_chunked_and_eof_framing_keep_complete_body(self):
        for framing in ('chunked','eof'):
            with self.subTest(framing=framing),self.response(b'chunked-or-eof-body',framing=framing) as response:
                self.assertEqual(self.request(response)[:2],(200,b'chunked-or-eof-body'))

    def test_real_fixed_length_truncation_refuses_instead_of_accepting_partial_body(self):
        with self.response(b'short',advertised=64) as response:
            with self.assertRaisesRegex(ValueError,'HTTP truncated fixed-length reply'):self.request(response)

    def test_real_reply_over_existing_two_mib_cap_refuses(self):
        with self.response(b'x'*((2<<20)+1)) as response:
            with self.assertRaisesRegex(ValueError,'HTTP aggregate body cap'):self.request(response)

    def test_real_partial_reply_keeps_absolute_body_deadline_and_read_timeout(self):
        with self.response(b'x'*131072) as response:
            clock=[100.0];read=response.read1;timeouts=[];sock=response.fp.raw._sock
            def partial(size):
                timeouts.append(sock.gettimeout());chunk=read(min(size,1024));clock[0]=111.0;return chunk
            response.read1=partial
            with self.assertRaisesRegex(ValueError,'shared HTTP body deadline'):self.request(response,clock=clock)
            self.assertEqual(timeouts,[10.0])

class UiRealHTTPLogoutTests(unittest.TestCase):
    @contextlib.contextmanager
    def fixture(self,*,fault=None,login_status=403,clock=None):
        # Real urllib redirect/cookie handling and sockets; only the connection
        # endpoint is mapped to an owned ephemeral local HTTP server.
        import http.client
        import http.server
        import threading
        fixture=UiHookObservationTests();owner=fixture.owner();index=fixture.index
        if clock is not None:owner.deadline=clock[0]+30;owner.cleanup_deadline=owner.deadline+240
        state=dict(events=[],destroyed=False,jar=None,serverErrors=[]);sid='a'*32
        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version='HTTP/1.1'
            def log_message(self,*args):pass
            def reply(self,status,body,headers=()):
                self.send_response(status);self.send_header('Content-Length',str(len(body)));self.send_header('Connection','close')
                for name,value in headers:self.send_header(name,value)
                self.end_headers()
                try:self.wfile.write(body);self.wfile.flush()
                except (BrokenPipeError,ConnectionResetError):pass
                self.close_connection=True
            def handle_case(self):
                path=idle.urllib.parse.urlsplit(self.path).path
                state['events'].append(dict(method=self.command,path=path,ownedCookieSent=self.headers.get('Cookie')=='sysauth_http='+sid))
                if path=='/cgi-bin/luci/admin/services/bm':
                    if self.command=='POST':
                        self.rfile.read(int(self.headers.get('Content-Length','0')))
                        return self.reply(302,b'login redirect',[('Location',path),('Set-Cookie','sysauth_http='+sid+'; Path=/')])
                    authenticated=self.headers.get('Cookie')=='sysauth_http='+sid and not state['destroyed']
                    return self.reply(200 if authenticated or fault=='services-still-open' and state['destroyed'] else login_status,
                        b'"path":"bm/open"' if authenticated or fault=='services-still-open' and state['destroyed'] else b'name="luci_password"')
                if path=='/cgi-bin/luci/admin/logout':
                    state['destroyed']=fault!='old-sid-valid'
                    if clock is not None and fault=='active-expiry':clock[0]=owner.deadline+0.01
                    if clock is not None and fault=='cleanup-expiry':clock[0]=owner.row['realHTTP']['sessionCleanup']['absoluteDeadline']+0.01
                    headers=[('Location','http://example.test/escape' if fault=='wrong-origin' else '/cgi-bin/luci/')]
                    if fault!='missing-ack':headers.append(('Set-Cookie','sysauth_http='+('b'*32 if fault=='nonempty-cookie' else '')+'; Path=/'))
                    return self.reply(302,b'owned logout redirect',headers)
                if path=='/bm/index.html':return self.reply(200,index)
                if path=='/ubus/':
                    req=json.loads(self.rfile.read(int(self.headers.get('Content-Length','0'))));session,obj,method,args=req['params']
                    if session=='0'*32 or state['destroyed']:value=dict(error=dict(code=-32002))
                    elif obj=='bm.agent' and fault in ('primary-invalid-json','cleanup-expiry'):return self.reply(200,b'not-json')
                    else:
                        if obj=='system':row=dict(hostname='bm-upgrade-acceptance',release=dict(version='25.12.5',target='x86/64'))
                        elif obj=='bm.agent':row=dict(release='3.0.0',contractRev=16,backend='ucode')
                        elif method=='info':row=dict(apiVersion=1,featuresRead=True,methods=['info','config'])
                        else:row=dict(package='bm_agent',type='agent',read=True,sections=[])
                        value=dict(result=[0,row])
                    return self.reply(200,json.dumps(value).encode())
                raise AssertionError('unexpected local HTTP path '+path)
            def do_GET(self):
                try:self.handle_case()
                except Exception as error:state['serverErrors'].append(type(error).__name__);raise
            do_POST=do_GET
        server=http.server.HTTPServer(('127.0.0.1',0),Handler)
        thread=threading.Thread(target=lambda:server.serve_forever(poll_interval=0.01),daemon=True);thread.start()
        real_build=idle.urllib.request.build_opener
        class LocalHTTP(idle.urllib.request.HTTPHandler):
            def http_open(self,request):
                return self.do_open(lambda host,timeout=15,**kwargs:http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=timeout),request)
        def build(*handlers):
            state['jar']=next(h.cookiejar for h in handlers if isinstance(h,idle.urllib.request.HTTPCookieProcessor))
            return real_build(LocalHTTP(),*handlers)
        try:
            with patch.object(idle,'read_file',return_value=(b'fixture-password\n',dict(path='/private/password',sha256='a'*64))),\
                    patch.object(idle.urllib.request,'build_opener',side_effect=build):
                yield owner,state
        finally:
            server.shutdown();server.server_close();thread.join(3)
            self.assertFalse(thread.is_alive(),'owned real HTTP server thread closed');self.assertEqual(state['serverErrors'],[])
    def logout_receipt(self,owner,state):
        receipt=owner.row['realHTTP']['sessionCleanup']
        self.assertEqual(receipt['dispatches'],1);self.assertFalse(receipt['automaticRedirects'])
        self.assertEqual(sum(e['path'].endswith('/logout') for e in state['events']),1)
        self.assertFalse(any(e['path']=='/cgi-bin/luci/' for e in state['events']),'logout redirect was not dispatched')
        serialized=json.dumps(owner.row);self.assertNotIn('a'*32,serialized);self.assertNotIn('b'*32,serialized)
        self.assertNotIn('fixture-password',serialized);self.assertNotIn('Set-Cookie',serialized)
        return receipt
    def test_real_302_empty_cookie_ack_keeps_cookiejar_entry_and_denies_old_sid_and_services(self):
        for status in (200,403):
            with self.subTest(loginStatus=status),self.fixture(login_status=status) as (owner,state):
                owner.observe('real');receipt=self.logout_receipt(owner,state)
                self.assertTrue(owner.row['realHTTP']['complete']);self.assertTrue(receipt['complete'])
                self.assertEqual(receipt['status'],302);self.assertTrue(receipt['emptyCookieAcknowledged']);self.assertFalse(receipt['cookieNonempty'])
                cookies=[c for c in state['jar'] if c.name=='sysauth_http'];self.assertEqual(len(cookies),1);self.assertEqual(cookies[0].value,'')
                self.assertFalse(not any(c.name=='sysauth_http' for c in state['jar']),'original cookie-presence oracle rejects this real empty representation')
                checks={x['name']:x['passed'] for x in owner.row['realHTTP']['checks']}
                self.assertTrue(checks['expired session denied']);self.assertTrue(checks['expired Services returns to login'])
    def test_real_missing_ack_and_nonempty_cookie_refuse_without_second_logout(self):
        for fault in ('missing-ack','nonempty-cookie'):
            with self.subTest(fault=fault),self.fixture(fault=fault) as (owner,state):
                with self.assertRaisesRegex(ValueError,'owned logout clears cookie'):owner.observe('real')
                r=self.logout_receipt(owner,state);self.assertFalse(r['complete']);self.assertEqual(r['status'],302)
                self.assertFalse(r['emptyCookieAcknowledged']);self.assertTrue(r['cookieNonempty']);self.assertFalse(owner.row['realHTTP']['complete'])
    def test_real_old_sid_valid_or_services_without_login_remain_refused_after_ack(self):
        for fault,message in [('old-sid-valid','expired session denied'),('services-still-open','expired Services returns to login')]:
            with self.subTest(fault=fault),self.fixture(fault=fault) as (owner,state):
                with self.assertRaisesRegex(ValueError,message):owner.observe('real')
                r=self.logout_receipt(owner,state);self.assertTrue(r['complete']);self.assertTrue(r['emptyCookieAcknowledged'])
                self.assertFalse(r['cookieNonempty']);self.assertFalse(owner.row['realHTTP']['complete'])
    def test_real_logout_wrong_origin_is_not_followed_or_accepted(self):
        with self.fixture(fault='wrong-origin') as (owner,state):
            with self.assertRaisesRegex(ValueError,'logout redirect outside pinned QEMU origin'):owner.observe('real')
            r=self.logout_receipt(owner,state);self.assertFalse(r['complete']);self.assertTrue(r['emptyCookieAcknowledged']);self.assertFalse(r['cookieNonempty'])
    def test_real_logout_active_deadline_keeps_failed_status_and_one_attempt(self):
        clock=[1000.0]
        with patch.object(idle.time,'monotonic',side_effect=lambda:clock[0]),self.fixture(fault='active-expiry',clock=clock) as (owner,state):
            deadlines=(owner.deadline,owner.cleanup_deadline)
            with self.assertRaisesRegex(ValueError,'shared HTTP body deadline'):owner.observe('real')
            r=self.logout_receipt(owner,state);self.assertFalse(r['complete']);self.assertEqual(r['status'],302);self.assertTrue(r['emptyCookieAcknowledged'])
            self.assertFalse(r['cleanupAllowance']);self.assertEqual((owner.deadline,owner.cleanup_deadline),deadlines)
    def test_real_failure_logout_uses_original_fifteen_seconds_without_retry_or_extra_rpc(self):
        for fault in ('primary-invalid-json','cleanup-expiry'):
            clock=[1000.0]
            with self.subTest(fault=fault),patch.object(idle.time,'monotonic',side_effect=lambda:clock[0]),self.fixture(fault=fault,clock=clock) as (owner,state):
                deadlines=(owner.deadline,owner.cleanup_deadline)
                with self.assertRaises(json.JSONDecodeError):owner.observe('real')
                r=self.logout_receipt(owner,state);self.assertTrue(r['cleanupAllowance']);self.assertEqual(r['absoluteDeadline'],1015)
                self.assertEqual(r['maxSeconds'],15);self.assertEqual(r['complete'],fault=='primary-invalid-json')
                self.assertEqual(state['events'][-1]['path'],'/cgi-bin/luci/admin/logout');self.assertFalse(owner.cleanup_mode)
                self.assertFalse(owner.row['realHTTP']['complete']);self.assertEqual((owner.deadline,owner.cleanup_deadline),deadlines)


class UiGuardScalarTimingTests(unittest.TestCase):
    def owner(self,clock,events,*,fail=None):
        owner=object.__new__(idle.IdleSession);owner.row={};owner.profile={};owner.lease=9
        owner.sources={'one.py':'source'};owner.host={};owner.qemu={};owner.tools=[]
        owner.manifest={'rig/one.py':'body'};owner.manifest_pin={'path':'manifest','sha256':'manifest'}
        owner.inputs=[{'path':'input','sha256':'input'}]
        owner.console_pin=owner.backup_pin=owner.payload_backup_pin=None
        owner.deadline=600.0;owner.cleanup_deadline=840.0
        def operation(name,value=None):
            events.append(name);clock[0]+=1
            if name==fail:raise ValueError('original guard failure')
            return value
        owner.vm=SimpleNamespace(profile={},ownership=lambda:operation('ownership'),
            save=lambda:(_ for _ in ()).throw(AssertionError('new save forbidden')))
        def read(path,cap):
            name='manifest' if str(path)=='manifest' else 'input' if str(path)=='input' else 'body'
            return operation(name,(b'',owner.manifest_pin if name=='manifest' else
                owner.inputs[0] if name=='input' else {'sha256':'body'}))
        return owner,contextlib.ExitStack(),operation,read

    @contextlib.contextmanager
    def guard_fixture(self,clock,events,*,fail=None):
        owner,stack,op,read=self.owner(clock,events,fail=fail)
        with stack:
            for name,fn in dict(verify_target_lock=lambda *a:op('lock'),source_hashes=lambda:op('source',owner.sources),
                    host_identity=lambda:op('host',{}),qemu_epoch=lambda *a:op('qemu',{}),
                    tool_pins=lambda *a:op('sdk',[]),read_file=read).items():
                stack.enter_context(patch.object(idle,name,side_effect=fn))
            stack.enter_context(patch.object(idle.time,'monotonic',side_effect=lambda:clock[0]))
            stack.enter_context(patch.object(idle,'file_read_batch',side_effect=lambda:contextlib.nullcontext(read)))
            yield owner

    def test_guard_attributes_every_original_phase_without_new_save_or_deadline_change(self):
        clock=[0.0];events=[]
        with self.guard_fixture(clock,events) as owner:
            owner.guard();owner.guard()
            self.assertEqual((owner.deadline,owner.cleanup_deadline),(600.0,840.0))
        self.assertEqual(events,['lock','source','host','qemu','sdk','manifest','body','input','ownership']*2)
        timing=owner.row['guardTiming'];self.assertEqual(timing['lastPhase'],'ownership')
        self.assertEqual(set(timing['phases']),{'total','targetLock','profileRigSources','hostQemu',
            'sdkTools','manifestPin','manifestBodies','localInputs','ownership'})
        for name,row in timing['phases'].items():
            self.assertEqual(row['count'],2);self.assertEqual(row['failures'],0)
            per=9 if name=='total' else 2 if name=='hostQemu' else 1
            self.assertEqual((row['seconds'],row['maxSeconds']),(per*2,per))

    def test_failed_guard_records_exact_phase_and_rethrows_without_later_operations(self):
        clock=[0.0];events=[]
        with self.guard_fixture(clock,events,fail='input') as owner:
            with self.assertRaisesRegex(ValueError,'original guard failure'):owner.guard()
        timing=owner.row['guardTiming'];self.assertEqual(timing['lastPhase'],'localInputs')
        self.assertEqual(timing['phases']['localInputs']['failures'],1)
        self.assertEqual(timing['phases']['total']['failures'],1)
        self.assertNotIn('ownership',events);self.assertNotIn('ownership',timing['phases'])

    def request_fixture(self,clock,*,closing_cost=0,broken=False):
        import ast,inspect,textwrap
        node=next(n for n in ast.parse(textwrap.dedent(inspect.getsource(idle.UiSession.observe))).body[0].body
            if isinstance(n,ast.FunctionDef) and n.name=='request')
        calls=[];chunks=[b'body',b''];evidence={}
        sock=SimpleNamespace(settimeout=lambda value:calls.append(('timeout',value)))
        def read(size):
            clock[0]+=1
            if broken:raise OSError('original transport failure')
            return chunks.pop(0)
        class Response:
            status=200;headers={};length=None
            fp=SimpleNamespace(raw=SimpleNamespace(_sock=sock))
            def read1(self,size):return read(size)
            def __enter__(self):return self
            def __exit__(self,*args):return False
        guards=[]
        def guard():
            guards.append(True);clock[0]+=closing_cost if len(guards)==2 else 1
        owner=SimpleNamespace(cleanup_mode=False,cleanup_deadline=240.0,guard=guard)
        scope=dict(vars(idle),self=owner,end=10.0,base='http://127.0.0.1:18081',evidence=evidence,
            opener=SimpleNamespace(open=lambda *args,**kwargs:Response()))
        exec(compile(ast.Module(body=[node],type_ignores=[]),'<actual instrumented HTTP request>','exec'),scope)
        return scope['request'],evidence,guards,calls

    def test_http_open_body_close_attribution_and_original_closing_deadline_remain_strict(self):
        for closing_cost in (1,10):
            with self.subTest(closing_cost=closing_cost):
                clock=[0.0];request,evidence,guards,calls=self.request_fixture(clock,closing_cost=closing_cost)
                with patch.object(idle.time,'monotonic',side_effect=lambda:clock[0]):
                    if closing_cost==10:
                        with self.assertRaisesRegex(ValueError,'bounded HTTP closing fence deadline'):request('/fixture')
                    else:self.assertEqual(request('/fixture')[:2],(200,b'body'))
                rows=evidence['timing']['phases'];self.assertEqual(len(guards),2)
                self.assertEqual(rows['opening']['seconds'],1);self.assertEqual(rows['body']['seconds'],2)
                self.assertEqual(rows['bodyRead']['count'],2)
                self.assertEqual(rows['closing']['seconds'],closing_cost)
                self.assertEqual(rows['closing']['failures'],int(closing_cost==10))
                self.assertEqual(calls,[('timeout',9.0),('timeout',8.0)])

    def test_http_transport_failure_keeps_body_failure_and_never_claims_closing(self):
        clock=[0.0];request,evidence,guards,calls=self.request_fixture(clock,broken=True)
        with patch.object(idle.time,'monotonic',side_effect=lambda:clock[0]):
            with self.assertRaisesRegex(OSError,'original transport failure'):request('/fixture')
        rows=evidence['timing']['phases'];self.assertEqual(rows['body']['failures'],1)
        self.assertEqual(rows['bodyRead']['failures'],1);self.assertNotIn('closing',rows)
        self.assertEqual(len(guards),1)




class IdleLocalInputGuardTests(unittest.TestCase):
    @contextlib.contextmanager
    def actual_guard(self,root,pins):
        # Only unrelated VM/source context is isolated; every file read is original.
        reader=idle.read_file;manifest=root/'manifest.json';manifest.write_bytes(b'{}')
        owner=object.__new__(idle.IdleSession);owner.profile={};owner.lease={};owner.row={}
        owner.sources={};owner.host={};owner.qemu={};owner.tools=[];owner.manifest={}
        owner.manifest_pin=reader(manifest,8 << 20)[1];owner.inputs=list(pins)
        owner.console_pin=owner.backup_pin=owner.payload_backup_pin=None
        owner.deadline=600.0;owner.cleanup_deadline=840.0
        calls=[];ownership=[]
        owner.vm=SimpleNamespace(profile={},ownership=lambda:ownership.append(True))
        def observed(path,maximum):
            calls.append((str(path),maximum))
            return reader(path,maximum)
        with contextlib.ExitStack() as stack:
            for name,value in dict(verify_target_lock=None,source_hashes=owner.sources,
                    host_identity=owner.host,qemu_epoch=owner.qemu,tool_pins=owner.tools).items():
                stack.enter_context(patch.object(idle,name,return_value=value))
            stack.enter_context(patch.object(idle,'read_file',side_effect=observed))
            batch=idle.file_read_batch
            @contextlib.contextmanager
            def observed_batch():
                with batch() as actual_read:
                    def read(path,maximum):
                        calls.append((str(path),maximum))
                        return actual_read(path,maximum)
                    yield read
            stack.enter_context(patch.object(idle,'file_read_batch',side_effect=observed_batch))
            yield owner,calls,ownership

    def test_exact_duplicate_is_read_once_each_guard_and_new_inputs_are_fresh(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory).resolve();file=root/'input';file.write_bytes(b'original input')
            pin=idle.read_file(file,32 << 20)[1]
            with self.actual_guard(root,[pin,copy.deepcopy(pin)]) as (owner,calls,ownership):
                owner.console_pin=copy.deepcopy(pin);owner.backup_pin=copy.deepcopy(pin)
                owner.guard();self.assertEqual(calls.count((str(file),32 << 20)),1)
                later=root/'later';later.write_bytes(b'newly declared input')
                # Obtain a real descriptor without going through the counting wrapper.
                from host_underlay import read_file
                later_pin=read_file(later,32 << 20)[1];owner.inputs.append(later_pin)
                owner.guard()
                self.assertEqual(calls.count((str(file),32 << 20)),2)
                self.assertEqual(calls.count((str(later),32 << 20)),1)
                self.assertEqual(calls.count((str(root/'manifest.json'),8 << 20)),2)
                self.assertEqual(len(ownership),2)
                self.assertEqual((owner.deadline,owner.cleanup_deadline),(600.0,840.0))
                self.assertEqual(owner.row['guardTiming']['phases']['localInputs']['count'],2)

    def test_conflicting_same_path_full_descriptors_refuse_without_overwrite(self):
        changes=[('sha256',lambda p:p.__setitem__('sha256','0'*64)),
            ('bytes',lambda p:p.__setitem__('bytes',p['bytes']+1)),
            ('identity',lambda p:p['identity'].__setitem__('inode',p['identity']['inode']+1)),
            ('missing-hash',lambda p:p.pop('sha256')),('missing-identity',lambda p:p.pop('identity')),
            ('extra-field',lambda p:p.__setitem__('unexpected',True))]
        for label,change in changes:
            with self.subTest(label=label),tempfile.TemporaryDirectory() as directory:
                root=pathlib.Path(directory).resolve();file=root/'input';file.write_bytes(b'original input')
                pin=idle.read_file(file,32 << 20)[1];conflict=copy.deepcopy(pin);change(conflict)
                self.assertNotEqual(conflict,pin)
                with self.actual_guard(root,[pin,conflict]) as (owner,calls,ownership):
                    with self.assertRaisesRegex(ValueError,'local input/console/backup drift'):owner.guard()
                    self.assertEqual(calls.count((str(file),32 << 20)),1)
                    self.assertEqual(ownership,[])
                    self.assertEqual(owner.row['guardTiming']['phases']['localInputs']['failures'],1)

    def test_distinct_canonical_paths_with_equal_contents_are_both_read(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory).resolve();first=root/'first';second=root/'second'
            for file in (first,second):file.write_bytes(b'equal content')
            pins=[idle.read_file(file,32 << 20)[1] for file in (first,second)]
            self.assertEqual(pins[0]['sha256'],pins[1]['sha256']);self.assertNotEqual(pins[0]['path'],pins[1]['path'])
            with self.actual_guard(root,pins) as (owner,calls,ownership):
                owner.guard()
                for file in (first,second):self.assertEqual(calls.count((str(file),32 << 20)),1)
                self.assertEqual(len(ownership),1)

    def test_next_guard_rechecks_same_size_content_and_native_identity(self):
        for mutation in ('same-size-body','replacement-identity'):
            with self.subTest(mutation=mutation),tempfile.TemporaryDirectory() as directory:
                root=pathlib.Path(directory).resolve();file=root/'input';file.write_bytes(b'original input')
                pin=idle.read_file(file,32 << 20)[1];before=file.stat()
                with self.actual_guard(root,[pin,pin]) as (owner,calls,ownership):
                    owner.guard()
                    if mutation=='same-size-body':
                        file.write_bytes(b'changed! input');os.utime(file,ns=(before.st_atime_ns,before.st_mtime_ns))
                        self.assertEqual(file.stat().st_size,before.st_size)
                        self.assertEqual(file.stat().st_mtime_ns,before.st_mtime_ns)
                    else:
                        file.rename(root/'retained-original');file.write_bytes(b'original input')
                        self.assertNotEqual(file.stat().st_ino,before.st_ino)
                    with self.assertRaisesRegex(ValueError,'local input/console/backup drift'):owner.guard()
                    self.assertEqual(calls.count((str(file),32 << 20)),2)
                    self.assertEqual(len(ownership),1)

    def test_next_guard_refuses_missing_leaf_and_leaf_or_ancestor_symlinks(self):
        for mutation in ('missing','leaf-link','ancestor-link'):
            with self.subTest(mutation=mutation),tempfile.TemporaryDirectory() as directory:
                root=pathlib.Path(directory).resolve();parent=root/'owned';parent.mkdir()
                file=parent/'input';file.write_bytes(b'original input');pin=idle.read_file(file,32 << 20)[1]
                with self.actual_guard(root,[pin,pin]) as (owner,calls,ownership):
                    owner.guard()
                    if mutation=='missing':
                        file.unlink()
                        with self.assertRaises(FileNotFoundError):owner.guard()
                    else:
                        if mutation=='leaf-link':
                            held=parent/'retained-original';file.rename(held);file.symlink_to(held)
                        else:
                            held=root/'retained-owned';parent.rename(held);parent.symlink_to(held,target_is_directory=True)
                        with self.assertRaisesRegex(ValueError,'redirected input/output path'):owner.guard()
                    self.assertEqual(calls.count((str(file),32 << 20)),2)
                    self.assertEqual(len(ownership),1)

    def test_original_read_cap_and_malformed_first_declarations_still_refuse(self):
        for mutation in ('oversized','missing-path','unhashable-path','missing-hash','bad-identity'):
            with self.subTest(mutation=mutation),tempfile.TemporaryDirectory() as directory:
                root=pathlib.Path(directory).resolve();file=root/'input';file.write_bytes(b'original input')
                pin=idle.read_file(file,32 << 20)[1]
                if mutation=='oversized':
                    with file.open('wb') as stream:stream.truncate((32 << 20)+1)
                    error=ValueError;message='input exceeds byte limit'
                elif mutation=='missing-path':pin.pop('path');error=KeyError;message='path'
                elif mutation=='unhashable-path':pin['path']=[];error=TypeError;message='unhashable'
                elif mutation=='missing-hash':pin.pop('sha256');error=ValueError;message='local input/console/backup drift'
                else:pin['identity']=None;error=ValueError;message='local input/console/backup drift'
                with self.actual_guard(root,[pin]) as (owner,calls,ownership):
                    with self.assertRaisesRegex(error,message):owner.guard()
                    self.assertEqual(ownership,[])



class UiLegacyHTTPOracleTests(unittest.TestCase):
    @contextlib.contextmanager
    def fixture(self,*,legacy=True,fault=None,target=None):
        # Original observe and HTTP client/CookieJar run against a real local
        # server. VM ownership/source context is isolated; this is not VM proof.
        import http.client
        import http.server
        import threading
        original=UiHookObservationTests();owner=original.owner();index=original.index
        if legacy:owner.legacy={'payload':{}};owner.hybrid=owner.new
        deadlines=(owner.deadline,owner.cleanup_deadline)
        state=dict(rpc=[],events=[],destroyed=False,serverErrors=[],guardCalls=0,jar=None)
        def guard():state['guardCalls']+=1
        owner.guard=guard;sid='a'*32
        # Independent literal LuCI2.6 ACL read objects. No production oracle
        # constants generate these success/denial fixtures.
        legacy_objects={'bm.agent','bm.wanbind','bm.pppoe'}
        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version='HTTP/1.1'
            def log_message(self,*args):pass
            def reply(self,status,body,headers=()):
                self.send_response(status);self.send_header('Content-Length',str(len(body)));self.send_header('Connection','close')
                for name,value in headers:self.send_header(name,value)
                self.end_headers();self.wfile.write(body);self.wfile.flush();self.close_connection=True
            def handle_case(self):
                path=idle.urllib.parse.urlsplit(self.path).path;state['events'].append(path)
                if path=='/cgi-bin/luci/admin/services/bm':
                    if self.command=='POST':
                        self.rfile.read(int(self.headers.get('Content-Length','0')))
                        return self.reply(302,b'login redirect',[('Location',path),('Set-Cookie','sysauth_http='+sid+'; Path=/')])
                    authenticated=self.headers.get('Cookie')=='sysauth_http='+sid and not state['destroyed']
                    opened=authenticated or fault=='services-open' and state['destroyed']
                    view=b'overview' if legacy else b'open'
                    return self.reply(200,b'"path":"bm/'+view+b'"' if opened else b'name="luci_password"')
                if path=='/cgi-bin/luci/admin/logout':
                    state['destroyed']=fault!='old-sid-valid'
                    return self.reply(302,b'owned logout',[('Location','/cgi-bin/luci/'),('Set-Cookie','sysauth_http=; Path=/')])
                if path=='/bm/index.html':return self.reply(200,b'wrong asset' if fault=='asset' else index)
                if path=='/ubus/':
                    value=json.loads(self.rfile.read(int(self.headers.get('Content-Length','0'))));session,obj,method,args=value['params']
                    state['rpc'].append((obj,method,session=='0'*32,state['destroyed']))
                    if session=='0'*32 or state['destroyed']:return self.reply(200,json.dumps(dict(error=dict(code=-32002))).encode())
                    if legacy and obj!='system' and obj not in legacy_objects:
                        return self.reply(200,json.dumps(dict(result=[4])).encode())
                    if (obj,method)==target and fault=='acl':return self.reply(200,json.dumps(dict(result=[4])).encode())
                    if (obj,method)==target and fault=='malformed-json':return self.reply(200,b'not-json')
                    if obj=='system':row=dict(hostname='bm-upgrade-acceptance',release=dict(version='25.12.5',target='x86/64'))
                    elif obj=='bm.agent':row=dict(release='3.0.0',contractRev=16,backend='ucode')
                    elif obj=='bm.wanbind':row=dict(name='bm-wanbind',release='3.0.0',apiVersion=4)
                    elif obj=='bm.pppoe':row=dict(name='bm-pppoe-pool',release='3.0.0',apiVersion=6)
                    elif (obj,method)==('bm.status','info'):row=dict(apiVersion=1,featuresRead=True,methods=['info','config'])
                    else:row=dict(package='bm_agent',type='agent',read=True,sections=[])
                    if (obj,method)==target:
                        if fault=='name':row['name']='wrong-daemon'
                        if fault=='release':row['release']='2.4.1'
                        if fault=='api':row['apiVersion']=99
                        if fault=='api-bool':row['apiVersion']=True
                        if fault=='payload-error':row['error']='refused'
                        if fault=='payload-refusal':row['ok']=False
                        if fault=='status-info':row['featuresRead']=False
                        if fault=='status-config':row['read']=False
                        if fault=='not-object':row=[]
                    return self.reply(200,json.dumps(dict(result=[0,row])).encode())
                raise AssertionError('unexpected fixture HTTP path '+path)
            def do_GET(self):
                try:self.handle_case()
                except Exception as error:state['serverErrors'].append(type(error).__name__);raise
            do_POST=do_GET
        server=http.server.HTTPServer(('127.0.0.1',0),Handler)
        thread=threading.Thread(target=lambda:server.serve_forever(poll_interval=0.01),daemon=True);thread.start()
        real_build=idle.urllib.request.build_opener
        class LocalHTTP(idle.urllib.request.HTTPHandler):
            def http_open(self,request):
                return self.do_open(lambda host,timeout=15,**kwargs:http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=timeout),request)
        def build(*handlers):
            state['jar']=next(h.cookiejar for h in handlers if isinstance(h,idle.urllib.request.HTTPCookieProcessor))
            return real_build(LocalHTTP(),*handlers)
        try:
            with patch.object(idle,'read_file',return_value=(b'fixture-password\n',dict(path='/private/password',sha256='a'*64))),\
                    patch.object(idle.urllib.request,'build_opener',side_effect=build):
                yield owner,state
        finally:
            server.shutdown();server.server_close();thread.join(3)
            self.assertFalse(thread.is_alive());self.assertEqual(state['serverErrors'],[])
            self.assertEqual((owner.deadline,owner.cleanup_deadline),deadlines)
    def session_closed(self,owner,state):
        receipt=owner.row['oracleHTTP']['sessionCleanup']
        self.assertTrue(receipt['complete']);self.assertEqual(receipt['dispatches'],1)
        self.assertEqual(state['events'].count('/cgi-bin/luci/admin/logout'),1)
        self.assertTrue(receipt['emptyCookieAcknowledged']);self.assertFalse(receipt['cookieNonempty'])
        self.assertGreater(state['guardCalls'],0)
        encoded=json.dumps(owner.row);self.assertNotIn('fixture-password',encoded);self.assertNotIn('a'*32,encoded)
    def test_genuine_legacy_acl_three_daemon_reads_succeed_without_status_grant(self):
        with self.fixture() as (owner,state):
            owner.observe('oracle',legacy=True);self.session_closed(owner,state)
            self.assertTrue(owner.row['oracleHTTP']['complete']);self.assertEqual(owner.row['oracleHTTP']['client'],'LuCI2.6.0')
            authenticated=[(obj,method) for obj,method,anonymous,expired in state['rpc'] if not anonymous and not expired]
            self.assertEqual(authenticated,[('system','board'),('bm.agent','info'),('bm.wanbind','info'),('bm.pppoe','info')])
            self.assertFalse(any(obj=='bm.status' for obj,method,anonymous,expired in state['rpc']))
            checks={x['name']:x['passed'] for x in owner.row['oracleHTTP']['checks']}
            for name in ('anonymous RPC denied','HTTP current core release/contract','expired session denied','expired Services returns to login'):
                self.assertIs(checks[name],True)
    def test_legacy_real_daemon_acl_errors_and_invalid_api_payloads_still_refuse(self):
        for obj in ('bm.wanbind','bm.pppoe'):
            for fault in ('acl','malformed-json','name','release','api','api-bool','payload-error','payload-refusal','not-object'):
                with self.subTest(obj=obj,fault=fault),self.fixture(fault=fault,target=(obj,'info')) as (owner,state):
                    with self.assertRaises(ValueError):owner.observe('oracle',legacy=True)
                    self.assertFalse(owner.row['oracleHTTP']['complete']);self.session_closed(owner,state)
                    self.assertIn((obj,'info',False,False),state['rpc'])
    def test_legacy_core_assets_and_expired_session_checks_are_not_skipped(self):
        for fault,target,message in [('acl',('bm.agent','info'),'HTTP current core release/contract'),('release',('bm.agent','info'),'HTTP current core release/contract'),('asset',None,'served www/bm/index.html'),('old-sid-valid',None,'expired session denied'),('services-open',None,'expired Services returns to login')]:
            with self.subTest(fault=fault),self.fixture(fault=fault,target=target) as (owner,state):
                with self.assertRaisesRegex(ValueError,message):owner.observe('oracle',legacy=True)
                self.assertFalse(owner.row['oracleHTTP']['complete']);self.session_closed(owner,state)
    def test_current_real_status_acl_info_and_config_remain_mandatory(self):
        with self.fixture(legacy=False) as (owner,state):
            owner.observe('oracle');self.session_closed(owner,state);self.assertTrue(owner.row['oracleHTTP']['complete'])
            self.assertIn(('bm.status','info',False,False),state['rpc']);self.assertIn(('bm.status','config',False,False),state['rpc'])
        for fault,method in [('acl','info'),('status-info','info'),('acl','config'),('status-config','config')]:
            with self.subTest(fault=fault,method=method),self.fixture(legacy=False,fault=fault,target=('bm.status',method)) as (owner,state):
                with self.assertRaises(ValueError):owner.observe('oracle')
                self.assertFalse(owner.row['oracleHTTP']['complete']);self.session_closed(owner,state)



class UiBatchReaderIntegrationTests(unittest.TestCase):
    def test_actual_guard_full_manifest_and_local_pins_recheck_on_next_call(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory).resolve();file=root/'source';file.write_bytes(b'original')
            input=root/'input';input.write_bytes(b'pinned');pin=idle.read_file(input)[1]
            source_sha=idle.read_file(file,32 << 20)[1]['sha256']
            fixture=IdleLocalInputGuardTests()
            with fixture.actual_guard(root,[pin]) as (owner,calls,ownership),patch.object(idle,'RIG',root/'rig'):
                owner.manifest={'source':source_sha}
                owner.guard();self.assertEqual(len(ownership),1)
                self.assertEqual(calls.count((str(file),32 << 20)),1)
                file.write_bytes(b'mutated!')
                with self.assertRaisesRegex(ValueError,'frozen source drift'):owner.guard()
                self.assertEqual(calls.count((str(file),32 << 20)),2)
                self.assertEqual(len(ownership),1)
                self.assertEqual((owner.deadline,owner.cleanup_deadline),(600.0,840.0))

    def test_build_source_provenance_fresh_full_bodies_and_manifest_bookends(self):
        for fault in ('body','manifest'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                root=pathlib.Path(directory).resolve();source=root/'source';source.mkdir();file=source/'one';file.write_bytes(b'original')
                manifest=root/'source-hashes.json';manifest.write_text(json.dumps({'one':idle.read_file(file)[1]['sha256']}))
                pin=idle.read_file(manifest)[1];build=dict(sourceProvenance=dict(manifest=pin,files=1))
                self.assertTrue(idle.verify_source_provenance(build)['bodiesVerified'])
                if fault=='body':
                    file.write_bytes(b'mutated!')
                    with self.assertRaisesRegex(ValueError,'after-build source drift'):idle.verify_source_provenance(build)
                else:
                    original=idle.file_read_batch
                    @contextlib.contextmanager
                    def tampered():
                        with original() as read:yield read
                        manifest.write_bytes(b'{}')
                    with patch.object(idle,'file_read_batch',side_effect=tampered):
                        with self.assertRaisesRegex(ValueError,'after-build manifest closing drift'):idle.verify_source_provenance(build)

if __name__=='__main__':unittest.main()



class SupportedCurrentRev17Tests(unittest.TestCase):
    """Current source-to-metadata and original HTTP guards; no VM/APK inspector claim."""
    @staticmethod
    def current():
        value=UiPhaseTests().current();value['readinessContext']['contractRevision']=17
        for key,name in (('contract',idle.CONTRACT_PATH),('nativeSource',idle.FAST_PATH)):
            source=RIG.parent/'packages/bm-agent/files'/name;body=source.read_bytes()
            value['readinessContext'][key]=dict(path=str(source),sha256=idle.sha(body),bytes=len(body))
            value['packages']['bm-agent']['payload'][name]=dict(sha256=idle.sha(body),size=len(body),mode=420,uid=0,gid=0)
        value['payload']={p:v for row in value['packages'].values() for p,v in row['payload'].items()}
        return value

    def test_current17_physical_source_metadata_and_exact_native_six_refuse_bad_context(self):
        value=self.current();root=RIG.parent/'packages/bm-agent/files'
        context,pins=idle.artifact_readiness(value['packages'],value['report'],root)
        self.assertEqual(context['contractRevision'],17);self.assertEqual(len(pins),2)
        value['readinessContext']=context;self.assertEqual(idle.readiness_context(value,17)['kind'],'current-v17')
        for revision in (18,True,16):
            with self.subTest(revision=revision),self.assertRaises(ValueError):idle.readiness_context(value,revision)
        changes=[lambda v:v['packages'].pop('bm-native'),lambda v:v.__setitem__('nativePresent',False),
            lambda v:v['readinessContext'].__setitem__('contractRevision',18),
            lambda v:v['readinessContext'].__setitem__('contractRevision',True)]
        for name in (idle.CONTRACT_PATH,idle.FAST_PATH):
            for key,wrong in (('sha256','0'*64),('size',1),('mode',493),('uid',1),('gid',1)):
                changes.append(lambda v,name=name,key=key,wrong=wrong:v['packages']['bm-agent']['payload'][name].__setitem__(key,wrong))
        for change in changes:
            changed=copy.deepcopy(value);change(changed)
            with self.subTest(change=change),self.assertRaises(ValueError):idle.readiness_context(changed,17)
        self.assertEqual(idle.readiness_context(None,14)['kind'],'current-v14')
        with self.assertRaises(ValueError):idle.readiness_context(None,17)
        self.assertEqual(idle.readiness_context(build(),12)['kind'],'genuine-old-five-v12')

    def test_current17_ui_options_and_build_equality_keep_exact_revision_and_payload_guards(self):
        fixture=UiPhaseTests();args=fixture.ui_args();args.before_revision=args.after_revision=17
        profile=dict(schema=1,name='bm-upgrade-acceptance',role='upgrade',host='127.0.0.1',port=2223,rigRoot='/private/bm-upgrade-acceptance')
        with patch.object(idle,'load_profile',return_value=profile),patch.object(idle.os,'geteuid',return_value=0,create=True):
            self.assertEqual(idle.validate_ui_options(args),profile)
            for before,after in ((18,18),(True,True),(16,17),(17,16)):
                changed=copy.copy(args);changed.before_revision=before;changed.after_revision=after
                with self.subTest(before=before,after=after),self.assertRaises(ValueError):idle.validate_ui_options(changed)
        value=self.current();idle.verify_ui_builds(value,copy.deepcopy(value),17)
        for revision in (18,True,16):
            with self.subTest(revision=revision),self.assertRaises(ValueError):idle.verify_ui_builds(value,copy.deepcopy(value),revision)
        for change in (lambda v:v['report'].__setitem__('sha256','0'*64),lambda v:v['packages'].pop('bm-native'),
                lambda v:v['packages']['bm-ui']['payload'].__setitem__('etc/config/network',{})):
            altered=copy.deepcopy(value);change(altered)
            with self.subTest(change=change),self.assertRaises(ValueError):idle.verify_ui_builds(value,altered,17)

    def test_current17_http_observation_requires_validated_revision_and_preserves_auth_asset_checks(self):
        fixture=UiHookObservationTests();fixture.http_revision=17
        owner=fixture.owner();owner.args.after_revision=17
        self.assertEqual(fixture.observe(owner),[]);self.assertTrue(owner.row['after-hookHTTP']['complete'])
        for revision in (16,18,True):
            fixture.http_revision=revision;owner=fixture.owner();owner.args.after_revision=17
            with self.subTest(revision=revision),self.assertRaises(ValueError):fixture.observe(owner)
            self.assertFalse(owner.row['after-hookHTTP']['complete'])
        fixture.http_revision=17
        for fault in ('status','config','config-package','config-type','config-sections','config-read-integer','config-refusal','acl','asset','normal-logout-fail'):
            owner=fixture.owner();owner.args.after_revision=17
            with self.subTest(fault=fault),self.assertRaises((ValueError,OSError)):fixture.observe(owner,fault)
            self.assertFalse(owner.row['after-hookHTTP']['complete'])


class SupportedCurrentRev17NativeTests(unittest.TestCase):
    runtime=IdleNativeTests.runtime
    native=IdleNativeTests.native
    directory=IdleNativeTests.directory
    process=IdleNativeTests.process
    local_target=IdleNativeTests.local_target
    fixture=IdleRestartReadinessTests.fixture
    ready=IdleReadinessSchemaTests.ready

    def test_real_generated17_waiter_uses_current_source_pins_and_preserves_all_refusals(self):
        value=self.ready(17)
        with self.fixture([dict(value=value,error=None)],revision=17) as (run,root):
            got=run();self.assertEqual(got.returncode,0,got.stderr);self.assertEqual(got.stdout,b'post-restart-ready new\n')
            self.assertEqual((root/'calls').read_text(),'3')
            self.assertEqual((root/'contract.json').read_bytes(),(RIG.parent/'packages/bm-agent/files'/idle.CONTRACT_PATH).read_bytes())
        changes=[lambda v:v['agent'].__setitem__('contractRev',18),lambda v:v['agent'].__setitem__('contractRev',True),
            lambda v:v['agent'].__setitem__('backend','native'),lambda v:v['agent']['guard'].__setitem__('armed',True),
            lambda v:v['agent']['native'].pop('rulesSafe'),lambda v:v['agent']['native'].__setitem__('autoQualified',True),
            lambda v:v['pppoe'].__setitem__('total',1),lambda v:v['binding']['core'].__setitem__('bindings',True)]
        for change in changes:
            changed=copy.deepcopy(value);change(changed)
            with self.subTest(change=change),self.fixture([dict(value=changed,error=None)],revision=17) as (run,root):
                got=run();self.assertNotEqual(got.returncode,0);self.assertEqual(got.stdout,b'')
                self.assertLessEqual(int((root/'calls').read_text()),3)
        with self.fixture([dict(value=value,error=None)],revision=17,fault='source') as (run,root):
            self.assertNotEqual(run().returncode,0);self.assertFalse((root/'calls').exists())

    def test_genuine241_generator_exact_current17_seam_compiles_and_restore_target_supports17(self):
        expected,unused,unused=IdleReadinessProjectionTests.production_inputs()
        body=idle.genuine241_readiness_program(expected,SupportedCurrentRev17Tests.current(),genuine241_build())
        self.assertEqual(body.count(b"context.kind==='genuine-runtime241'||context.contractRevision in [12,14,16,17]"),1)
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);(root/'ubus.uc').write_text('export function connect(a,b){return null;};\n')
            got=subprocess.run([*self.runtime(),'-L',str(root/'*.uc'),'-c','-o','/dev/null','-'],input=body,capture_output=True,timeout=10)
            self.assertEqual(got.returncode,0,got.stderr)
        with patch.object(idle,'RESTART_READY',idle.RESTART_READY.replace('context.contractRevision in [12,14,16,17]','false')):
            with self.assertRaisesRegex(ValueError,'revision seam'):idle.genuine241_readiness_program(expected,SupportedCurrentRev17Tests.current(),genuine241_build())
        args=UiPhaseTests().ui_args();args.ui_phase=None;args.ui_password_file=None
        args.genuine241_manifest=args.genuine241_source_manifest='/private/pinned'
        with patch.object(idle,'load_profile',return_value=dict(role='upgrade',name='bm-upgrade-acceptance',host='127.0.0.1',port=2223,rigRoot='/private/bm-upgrade-acceptance')),patch.object(idle.os,'geteuid',return_value=0,create=True):
            self.assertEqual(idle.validate_genuine241_options(args)['role'],'upgrade')
            args.before_revision=args.after_revision=17
            self.assertEqual(idle.validate_genuine241_options(args)['role'],'upgrade')
