"""Closed context and actual staged-entry generation; no kernel or VM claims."""
import copy
import contextlib
import hashlib
import json
import os
import pathlib
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest.mock import patch

from package_idle_upgrade import GUARD,CONFIG_RESTORE,Genuine241Session,IdleSession,package_scripts
from upgrade_volatile import (volatile_value,owned_delta,restored_epoch,journal_records,
    PREFIX,guard_program,strip_cleanup_proof)
import package_idle_upgrade as idle
import upgrade_volatile as uv


def volatile(body="network.lan.up='1'\n",inode=84,clock=10):
    return dict(exists=True,body=body,mode=384,uid=0,gid=0,
        identity=dict(type='file',dev=dict(major=0,minor=20),inode=inode,uid=0,gid=0,
            mode=384,nlink=1,size=len(body.encode()),mtime=clock,ctime=clock))


class UpgradeVolatileTests(unittest.TestCase):
    def test_owned_delta_preserves_every_unrelated_byte_and_exact_interface_values(self):
        old=volatile();now=volatile(old['body']+"network.rig241_lan.up='1'\nnetwork.rig241_lan.ifname='eth1'\n")
        proof=owned_delta(old,now,['rig241_lan'])
        self.assertEqual(proof['ownedRows'],[['rig241_lan','ifname','eth1'],['rig241_lan','up','1']])
        for body,allowed in ((now['body'],[]),(now['body'].replace("'eth1'","'eth0'"),['rig241_lan']),
            (now['body']+"network.rig241_lan.up='1'\n",['rig241_lan']),
            (now['body'].replace("network.lan.up='1'","network.lan.up='0'"),['rig241_lan']),
            (now['body']+"network.foreign.up='1'\n",['rig241_lan'])):
            with self.subTest(body=body,allowed=allowed),self.assertRaises(ValueError):
                owned_delta(old,volatile(body),allowed)
        self.assertEqual(old,volatile())

    def test_closed_epoch_never_fabricates_original_inode_or_timestamps(self):
        old=volatile();before=volatile(old['body']+"network.r241101.up='1'\n",inode=90,clock=11)
        after=volatile(inode=90,clock=13)
        proof=restored_epoch(old,before,after,['r241101'],intent_time=12)
        self.assertEqual(proof['after']['identity']['inode'],90)
        self.assertEqual(proof['original']['identity']['inode'],84)
        for key,value in (('inode',91),('mtime',11),('uid',1),('nlink',2)):
            bad=copy.deepcopy(after);bad['identity'][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):
                restored_epoch(old,before,bad,['r241101'],intent_time=12)
        bad=copy.deepcopy(after);bad['body']+=' ';bad['identity']['size']+=1
        with self.assertRaises(ValueError):restored_epoch(old,before,bad,['r241101'],intent_time=12)
        with self.assertRaises(ValueError):restored_epoch(old,before,after,['r241101'],intent_time=True)

    def test_full_native_schema_rejects_omissions_extra_fields_and_boolean_numbers(self):
        for key in volatile()['identity']:
            value=volatile();del value['identity'][key]
            with self.subTest(key=key),self.assertRaises(ValueError):volatile_value(value)
        for mutate in (lambda v:v.update(extra=0),lambda v:v['identity'].update(inode=True),
            lambda v:v['identity']['dev'].update(major=False),lambda v:v['identity'].update(size=999)):
            value=volatile();mutate(value)
            with self.assertRaises(ValueError):volatile_value(value)

    def journal(self):
        raw=b''
        for event in ('declare','intent','cleanup-intent','volatile-intent','volatile-restored'):
            row=dict(schema=1,seq=raw.count(b'\n'),nonce='n',boot='b',policySha256='a'*64,
                previousBytes=len(raw),event=event,value={})
            raw+=(PREFIX+json.dumps(row,separators=(',',':'))+'\n').encode()
        return raw

    def test_durable_journal_requires_complete_same_owner_ordered_records(self):
        raw=self.journal();rows=journal_records(raw,nonce='n',boot='b',policy_sha='a'*64)
        self.assertEqual(len(rows),5)
        for bad in (raw[:-1],b'foreign\n'+raw,raw.replace(b'"nonce":"n"',b'"nonce":"x"',1),
            raw.replace(b'"seq":1',b'"seq":8',1),raw.replace(b'"previousBytes":0',b'"previousBytes":1',1),
            raw.replace(b'"event":"declare"',b'"event":"intent"',1),
            raw.replace(b'"schema":1',b'"schema":1,"schema":1',1),
            raw.replace(b'"schema":1',b'"schema":true',1),b'x'*(8*1024*1024+1)):
            with self.subTest(bytes=len(bad)),self.assertRaises((ValueError,json.JSONDecodeError)):
                journal_records(bad,nonce='n',boot='b',policy_sha='a'*64)

    def test_actual_generator_preserves_default_guard_and_original_restore_source(self):
        before=hashlib.sha256(GUARD.encode()).hexdigest()
        generated=guard_program(dict(path='/tmp/known'),GUARD,dict(schema=1)).decode()
        self.assertIn('functional-declare',generated);self.assertIn('functional-cleanup',generated)
        self.assertEqual(generated.count('fence();let selected=packages();fence();'),1)
        self.assertLess(generated.index('function fixedLog'),generated.index('fence();let selected=packages();fence();'))
        self.assertEqual(hashlib.sha256(GUARD.encode()).hexdigest(),before)
        with self.assertRaises(ValueError):guard_program({},GUARD.replace('fence();let selected=packages();fence();',''),dict(schema=1))
        self.assertTrue(CONFIG_RESTORE.startswith("import * as fs from 'fs';"))

    def test_actual_script_route_precedes_idle_guard_and_wrapper_seals_final_body(self):
        args=('/tmp/bm-rig-transition-1234567890123','a'*8+'-'+'a'*4+'-'+'a'*4+'-'+'a'*4+'-'+'a'*12,
              'b'*32,dict(packages={},nativePresent=True),dict(packages={},nativePresent=True),b'guard',b'config',b'ready')
        default=package_scripts(*args);opt=package_scripts(*args,fixed_owned_cleanup=True)
        self.assertEqual(default,package_scripts(*args,fixed_owned_cleanup=False))
        self.assertNotIn('functional-cleanup',default['restore-body.sh'])
        script=opt['restore-body.sh']
        self.assertLess(script.index('functional-cleanup-begin'),script.index('guard.uc 15000') if 'guard.uc 15000' in script else script.index(' >/dev/null'))
        self.assertLess(script.index('exec 9>'),script.index('functional-cleanup-begin'))
        self.assertIn(hashlib.sha256(script.encode()).hexdigest(),opt['restore.sh'])
        self.assertEqual(set(default),set(opt))
        for name in set(default)-{'restore-body.sh','restore.sh','watchdog.sh','arm.sh'}:
            self.assertEqual(default[name],opt[name])

    def test_original_log_oracle_receives_only_one_fully_acknowledged_cleanup_frame(self):
        tail=b'original serial evidence\n';frame=b'functional-cleanup-begin\nfunctional-cleanup-complete\nbm-decision-command rc=0\nfunctional-cleanup-end\n'
        self.assertEqual(strip_cleanup_proof(frame+tail),tail)
        self.assertEqual(strip_cleanup_proof(frame.replace(b'functional-cleanup-complete',b'configuration-restored\nfunctional-cleanup-complete')+tail),tail)
        for bad in (tail,frame[:-1]+tail,frame.replace(b'rc=0',b'rc=254')+tail,frame+frame+tail,
            frame.replace(b'functional-cleanup-complete\n',b'unknown\n')+tail):
            with self.assertRaises(ValueError):strip_cleanup_proof(bad)

    def test_actual_shell_redirection_keeps_watchdog_journal_separate_from_serial_output(self):
        """Generated brace/case/terminal routing, with controlled work leaves."""
        import decision_session as ds
        shell=shutil.which('sh')
        if not shell:self.skipTest('a real local POSIX shell is required')
        root='/tmp/bm-rig-transition-1234567890123'
        args=(root,'a'*8+'-'+'a'*4+'-'+'a'*4+'-'+'a'*4+'-'+'a'*12,'b'*32,
              dict(packages={},nativePresent=True),dict(packages={},nativePresent=True),b'guard',b'config',b'ready')
        scripts=package_scripts(*args,fixed_owned_cleanup=True)
        self.assertTrue(scripts['watchdog.sh'].endswith('/restore.sh undo watchdog\n'))
        body=scripts['restore-body.sh'];start=body.index('(set -C; : > "$log")\n{\n')+len('(set -C; : > "$log")\n')
        end=body.index('printf "%s\\n" functional-cleanup-end\n',start)+len('printf "%s\\n" functional-cleanup-end\n')
        prelude=body[start:end];close=body[body.index('} >>"$log" 2>&1\n',end):]
        witness=ds.timed_command(['/usr/bin/ucode',root+'/guard.uc','functional-watchdog-owner','__WATCHDOG_PID__'],15000)
        witness=witness.replace('"__WATCHDOG_PID__"','ARGV[0]')+' -- "$$"'
        self.assertEqual(prelude.count(witness),1)
        prelude=prelude.replace(witness,"printf 'bm-decision-command rc=0\\n' >&2")
        operation=ds.timed_command(['/usr/bin/ucode',root+'/guard.uc','functional-cleanup'],120000)
        self.assertEqual(prelude.count(operation),1)
        seed=self.journal()
        with tempfile.TemporaryDirectory(prefix='bm-upgrade-redirect-') as temp:
            folder=pathlib.Path(temp);journal=folder/'watchdog.log';serial=folder/'old-undo.log';out=folder/'owner.stdout'
            leaf=folder/'cleanup.py'
            leaf.write_text("import pathlib,sys\np=pathlib.Path(sys.argv[1]);assert p.read_bytes()==bytes.fromhex(sys.argv[2])\n"
                "print('functional-cleanup-complete',flush=True)\nprint('bm-decision-command rc=0',file=sys.stderr,flush=True)\n",
                encoding='utf-8')
            call=shlex.join([sys.executable,leaf.as_posix(),journal.as_posix(),seed.hex()])
            selected=prelude.replace(operation,call)
            for argv,code in ((['undo','watchdog'],0),(['undo'],0),(['rollback','watchdog'],1),
                              (['undo','unknown'],1),(['undo','watchdog','extra'],1)):
                journal.write_bytes(seed);serial.write_bytes(b'');out.write_bytes(b'')
                script='set -eu\nlog='+shlex.quote(serial.as_posix())+'\n'+selected+close
                destination=journal if len(argv)>1 else out
                with destination.open('ab') as output:
                    result=subprocess.run([shell,'-c',script,'restore-body',*argv],stdout=output,stderr=output,timeout=5)
                self.assertEqual(result.returncode,code,argv)
                self.assertEqual(journal.read_bytes(),seed,argv)
                text=serial.read_bytes()
                self.assertTrue(text.startswith(b'functional-cleanup-begin\n'))
                if code==0:
                    self.assertIn(b'functional-cleanup-end\n',text)
                    if len(argv)>1:self.assertTrue(text.endswith(b'old-install-complete\n'))
                    else:
                        self.assertNotIn(b'old-install-complete\n',text)
                        self.assertEqual(out.read_bytes(),b'old-install-complete\n')
                else:self.assertNotIn(b'old-install-complete\n',text)
            journal.write_bytes(seed)
            with journal.open('ab') as output:
                refused=subprocess.run([shell,'-c',"printf 'source-refusal\\n' >&2; exit 17"],stdout=output,stderr=output,timeout=5)
            self.assertEqual(refused.returncode,17)
            self.assertTrue(journal.read_bytes().endswith(b'source-refusal\n'))
            with self.assertRaises(ValueError):journal_records(journal.read_bytes(),nonce='n',boot='b',policy_sha='a'*64)

    def test_expected_only_epoch_context_requires_closed_guest_receipt_and_leaves_raw_baseline(self):
        owner=Genuine241Session.__new__(Genuine241Session)
        owner.original=({},dict(volatile=volatile(),other='strict'))
        owner.functional=None
        self.assertIs(owner.phase_original(),owner.original)
        owner.functional=types.SimpleNamespace(row={},volatile_context={'after':volatile(clock=20)})
        with self.assertRaises(ValueError):owner.phase_original()
        owner.functional.row['guestCleanupClosed']=True
        expected=owner.phase_original()
        self.assertEqual(expected[1]['volatile']['identity']['ctime'],20)
        self.assertEqual(owner.original[1]['volatile']['identity']['ctime'],10)
        self.assertEqual(expected[1]['other'],'strict')


class UpgradeDeclarationViewTests(unittest.TestCase):
    """Actual ucode comparison: observation time advances, file authority does not."""
    from test_package_idle_upgrade import IdleNativeTests as _Native
    runtime=_Native.runtime
    native=_Native.native

    def views(self):
        before=dict(sections={'network':{'lan':{'up':'0'}}},pins={'network':dict(
            path='/etc/config/network',sha256='a'*64,identity=dict(type='file',uid=0,gid=0,
            dev=dict(major=254,minor=2),inode=42,mode=384,nlink=1,size=100,mtime=900,ctime=900))},time=1000)
        current=copy.deepcopy(before);current['time']+=3
        return before,current,1001

    def evaluate(self,cases):
        functions=uv.SAFETY_CORE.split('function fixedClone',1)[0]
        code=functions+'\nlet cases=json('+json.dumps(json.dumps(cases,separators=(',',':')))+');let out=[];'
        code+="for(let c in cases)push(out,{old:fixedSame(c[0],c[1]),current:fixedDeclarationView(c[0],c[1],c[2])});printf('%J\\n',out);"
        got=self.native(code.encode());self.assertEqual(got.returncode,0,got.stderr)
        return json.loads(got.stdout)

    def test_observation_clock_advances_without_adopting_native_or_configuration_drift(self):
        before,current,projected=self.views()
        self.assertEqual(self.evaluate([[before,current,projected],[before,before,before['time']]]),
            [dict(old=False,current=True),dict(old=True,current=True)])

    def test_full_native_section_shape_and_clock_negatives_remain_refused(self):
        before,current,projected=self.views();cases=[]
        def changed(edit):
            value=copy.deepcopy(current);edit(value);cases.append([before,value,projected])
        package=next(iter(current['sections']));pin=next(iter(current['pins']))
        changed(lambda v:v['sections'][package].update(foreign={'value':'drift'}))
        for field in ('inode','uid','gid','mode','nlink','size','mtime','ctime'):
            changed(lambda v,f=field:v['pins'][pin]['identity'].update({f:current['pins'][pin]['identity'][f]+1}))
        changed(lambda v:v['pins'][pin].update(sha256='b'*64))
        changed(lambda v:v.update(sections=[]))
        changed(lambda v:v.update(pins=[]))
        changed(lambda v:v.update(extra='unknown'))
        changed(lambda v:v.pop('time'))
        for value in (True,1003.0,'1003',-1,before['time']-1):changed(lambda v,x=value:v.update(time=x))
        for value in (True,1001.0,'1001',before['time']-1,current['time']+1):cases.append([before,current,value])
        bad=copy.deepcopy(before);bad['time']=True;cases.append([bad,current,projected])
        self.assertTrue(cases);self.assertTrue(all(not row['current'] for row in self.evaluate(cases)))


class UpgradeNetworkCommandNativeTests(unittest.TestCase):
    """Real UC/system and POSIX fixtures; no HOST or guest network operation."""
    from test_package_idle_upgrade import IdleNativeTests as _Native
    runtime=_Native.runtime
    native=_Native.native

    def test_existing_device_preflight_requires_available_root_executable_ip(self):
        from upgrade_functional import DEVICE_VIEW
        from test_upgrade_fixture import profile
        from upgrade_fixture import environment
        env=environment(profile())
        with tempfile.TemporaryDirectory(prefix='bm-g241-ip-check-') as tmp:
            root=pathlib.Path(tmp);ip=root/'sbin/ip';ip.parent.mkdir()
            ip.write_text('#!/bin/sh\n[ "$*" = "-o link show dev eth1" ] || exit 19\nprintf "10: eth1: <BROADCAST>\\n"\n');ip.chmod(0o755)
            for i,(name,side) in enumerate((('eth1','lan'),('eth2','wan'))):
                folder=root/'sys/class/net'/name;folder.mkdir(parents=True)
                for key,value in dict(ifindex=i+10,iflink=i+10,flags='0x1002',address=env['macs'][side],type=1).items():
                    (folder/key).write_text(str(value)+'\n')
            shim="import * as realfs from 'fs';let fixtureRoot="+json.dumps(str(root))+";"
            shim+="let fs={stat:(p)=>realfs.stat(fixtureRoot+p),readfile:(p,n)=>realfs.readfile(fixtureRoot+p,n),readlink:(p)=>realfs.readlink(fixtureRoot+p),popen:(c,m)=>realfs.popen(fixtureRoot+c,m)};"
            self.assertEqual(DEVICE_VIEW.count("import * as fs from 'fs';"),1)
            code=DEVICE_VIEW.replace("import * as fs from 'fs';",shim,1).encode()
            got=self.native(code);self.assertEqual(got.returncode,0,got.stderr)
            self.assertEqual(set(json.loads(got.stdout)),{'eth1','eth2'})
            ip.write_text('#!/bin/sh\nexit 17\n');got=self.native(code)
            self.assertNotEqual(got.returncode,0);self.assertIn(b'working bounded /sbin/ip read',got.stderr)
            for mode in (0o644,0o000):
                ip.chmod(mode);got=self.native(code)
                self.assertNotEqual(got.returncode,0);self.assertIn(b'root-owned executable /sbin/ip',got.stderr)
            ip.unlink();got=self.native(code)
            self.assertNotEqual(got.returncode,0);self.assertIn(b'root-owned executable /sbin/ip',got.stderr)

    def test_actual_cleanup_loop_runs_all_commands_with_sbin_ip_and_refuses_failures(self):
        import re
        match=re.search(r"  for\(let command in \[[^\n]+\]\)check\(system\(command\)===0,'fixed original network restoration'\);",uv.SAFETY_ENTRY)
        self.assertIsNotNone(match);loop=match[0]
        self.assertEqual(loop.count('/sbin/ip '),2);self.assertNotIn('/bin/ip ',loop)
        with tempfile.TemporaryDirectory(prefix='bm-g241-command-chain-') as tmp:
            root=pathlib.Path(tmp);log=root/'calls.log'
            scripts={
                '/bin/ubus':('call network reload','ubus'),
                '/etc/init.d/dnsmasq':('reload','dnsmasq'),
                '/etc/init.d/firewall':('reload','firewall'),
                '/sbin/ip':('','ip'),
            }
            for relative,(args,name) in scripts.items():
                p=root/relative.lstrip('/');p.parent.mkdir(parents=True,exist_ok=True)
                guard='case "$*" in "link set dev eth1 down"|"link set dev eth2 down") ;; *) exit 19;; esac\n' if name=='ip' else '[ "$*" = '+shlex.quote(args)+' ] || exit 19\n'
                body='#!/bin/sh\nset -eu\n'+guard+'printf "%s\\n" '+shlex.quote(name)+'" $*" >> '+shlex.quote(str(log))+'\n'
                p.write_text(body);p.chmod(0o755)
                syntax=subprocess.run(['/bin/sh','-n',str(p)],capture_output=True,timeout=5)
                self.assertEqual(syntax.returncode,0,syntax.stderr)
            prefix="function check(ok,why){if(!ok)die('idle phase '+why);}\nlet fixtureRoot="+json.dumps(str(root))+";"
            prefix+="function fixtureSystem(command){let argv=split(command,' ');argv[0]=fixtureRoot+argv[0];return system(argv,2000);}\n"
            def execute(selected):
                return self.native((prefix+selected.replace('system(command)','fixtureSystem(command)')+"print('network-restoration-complete');").encode())
            # The only provider change is mapping exact fixed absolute paths
            # into this owned root. The original missing/bin/ip stays absent.
            old=execute(loop.replace('/sbin/ip ','/bin/ip '))
            self.assertNotEqual(old.returncode,0);self.assertIn(b'fixed original network restoration',old.stderr)
            self.assertEqual(log.read_text().splitlines(),['ubus call network reload','dnsmasq reload','firewall reload'])
            log.unlink();got=execute(loop)
            self.assertEqual(got.returncode,0,got.stderr);self.assertEqual(got.stdout,b'network-restoration-complete')
            self.assertEqual(log.read_text().splitlines(),['ubus call network reload','dnsmasq reload','firewall reload',
                'ip link set dev eth1 down','ip link set dev eth2 down'])
            (root/'sbin/ip').write_text('#!/bin/sh\nexit 17\n');log.unlink()
            refused=execute(loop);self.assertNotEqual(refused.returncode,0)
            self.assertIn(b'fixed original network restoration',refused.stderr)
            self.assertNotIn(b'network-restoration-complete',refused.stdout)


class UpgradePlaneDiagnosticNativeTests(unittest.TestCase):
    from test_package_idle_upgrade import IdleNativeTests as _Native
    runtime=_Native.runtime
    native=_Native.native

    def states(self):
        original=dict(planes={name:'original-'+name for name in
            ('rules4','rules6','routes4','routes6','addresses','nft','linkDetails','firewall')},
            interfaces=[],links=[],bridge=None,statuses={},backend='ucode',guardArmed=False,wanCount=0,lanCount=0)
        current=copy.deepcopy(original);current['planes']['routes4']='PRIVATE-VALUE-NOT-FOR-LOGS'
        return original,current

    def code(self,original,current):
        source=uv.SAFETY_ENTRY;core=uv.SAFETY_CORE
        same=core[core.index('function fixedSame('):core.index('\nfunction ',core.index('function fixedSame(')+1)]
        diagnostic=core[core.index('function fixedDiagnosticMeta('):core.index('function fixedRestored(')]
        start=source.index("  for(let k in ['planes','interfaces','links','bridge','statuses','backend','guardArmed','wanCount','lanCount']){")
        end=source.index('  check(fixedSame(state.processes',start)
        # Execute the exact production comparison and its diagnostic, not a
        # weaker test predicate or a fabricated restoration receipt.
        return ("function check(ok,why){if(!ok)die('idle phase '+why);}\n"+same+'\n'+diagnostic+
            '\nlet expected={baseline:json('+json.dumps(json.dumps(original))+')};\n'+
            'let state=json('+json.dumps(json.dumps(current))+');\n'+source[start:end]+
            "print('cleanup-check-complete\\n');\n").encode()

    def test_actual_plane_comparison_reports_only_bounded_typed_leaf_metadata(self):
        original,current=self.states();got=self.native(self.code(original,current))
        self.assertNotEqual(got.returncode,0);self.assertEqual(got.stdout,b'')
        self.assertIn(b'full idle plane before volatile CAS planes',got.stderr)
        marker=b'bm-g241-restore-plane-mismatch '
        rows=[json.loads(line[len(marker):]) for line in got.stderr.splitlines() if line.startswith(marker)]
        self.assertEqual(len(rows),1);row=rows[0]
        self.assertEqual(row['field'],'planes');self.assertFalse(row['truncated'])
        self.assertEqual([r['key'] for r in row['leaves']],['routes4'])
        leaf=row['leaves'][0];self.assertTrue(leaf['expectedPresent']);self.assertTrue(leaf['actualPresent'])
        self.assertEqual(leaf['actual']['type'],'string');self.assertGreater(leaf['actual']['encodedBytes'],0)
        self.assertRegex(leaf['actual']['fingerprintFNV1a32'],r'^[0-9a-f]{8}$')
        self.assertNotEqual(leaf['actual']['fingerprintFNV1a32'],leaf['expected']['fingerprintFNV1a32'])
        self.assertNotIn(b'PRIVATE-VALUE-NOT-FOR-LOGS',got.stderr)
        self.assertLessEqual(len(json.dumps(row).encode()),8192)
        for edit in (lambda v:v['planes'].update(routes4=1),lambda v:v['planes'].pop('routes4'),
            lambda v:v['planes'].update(foreign=False),lambda v:v.update(wanCount=False)):
            changed=copy.deepcopy(original);edit(changed)
            refused=self.native(self.code(original,changed));self.assertNotEqual(refused.returncode,0)
            self.assertIn(marker,refused.stderr);self.assertNotIn(b'cleanup-check-complete',refused.stdout)
        got=self.native(self.code(original,original));self.assertEqual(got.returncode,0,got.stderr)
        self.assertEqual(got.stdout,b'cleanup-check-complete\n');self.assertEqual(got.stderr,b'')

    def test_real_timed_reader_keeps_diagnostic_failure_known_closed_and_unqualified(self):
        original,current=self.states();binary=self.runtime()[0]
        current['planes']['linkDetails']='captured native link after-value\n'
        # Only map the original wrapper's interpreter provider into this
        # qualified HOST runtime; timed argv/deadline/marker code is unchanged.
        remote=idle.ds.timed_command([binary,'--','-'],2000)
        self.assertEqual(remote.count('/usr/bin/ucode -e '),1)
        remote=remote.replace('/usr/bin/ucode -e ',shlex.quote(binary)+' -e ',1)
        with tempfile.TemporaryDirectory(prefix='bm-g241-diagnostic-reader-') as tmp:
            root=pathlib.Path(tmp);out=root/'failure';out.mkdir(mode=0o700)
            label='idle-125-functional-safety-functional-cleanup';record=dict(label=label)
            with self.assertRaises(ValueError):
                idle.ds.bounded_command(['/bin/sh','-c',remote],input_bytes=self.code(original,current),
                    timeout=5,stdout_cap=65536,stderr_cap=16384,aggregate_cap=81920,
                    out_dir=out,label=label,record=record)
            self.assertEqual(record['exit'],1);self.assertEqual(record['remoteSystemReturns'],[254])
            self.assertIs(record['remoteDescendantsUnknown'],False)
            self.assertEqual(record['cleanup'],dict(stopped=True,errors=[],pendingPid=None))

            stderr=pathlib.Path(record['stderr']['path']).read_bytes()
            self.assertIn(b'bm-g241-restore-plane-mismatch ',stderr)
            self.assertIn(b'full idle plane before volatile CAS planes',stderr)
            self.assertIn(b'bm-decision-command rc=254',stderr)
            self.assertIn(b'bm-g241-restore-link-details-capture ',stderr)
            from upgrade_functional import save_cleanup_link_details
            capture=save_cleanup_link_details(record,out)
            self.assertEqual(json.loads(pathlib.Path(capture['artifact']['path']).read_bytes()),
                dict(field='linkDetails',actual=current['planes']['linkDetails']))
            self.assertFalse(capture['restorationProved'])
            out=root/'success';out.mkdir();record={}
            got=idle.ds.bounded_command(['/bin/sh','-c',remote],input_bytes=self.code(original,original),
                timeout=5,stdout_cap=65536,stderr_cap=16384,aggregate_cap=81920,
                out_dir=out,label='plane-success',record=record)
            self.assertEqual(got['stdout'],b'cleanup-check-complete\n')
            self.assertEqual(got['stderr'],b'bm-decision-command rc=0\n')
            self.assertEqual(record['exit'],0);self.assertEqual(record['remoteSystemReturns'],[0])
            self.assertEqual(record['cleanup'],dict(stopped=True,errors=[],pendingPid=None))

    def test_exact_link_after_value_is_bounded_fail_only_and_excludes_other_plane_values(self):
        original,current=self.states();current['planes']['linkDetails']='4: eth2: <BROADCAST,MULTICAST> mtu 1500 state DOWN\n'
        got=self.native(self.code(original,current));self.assertNotEqual(got.returncode,0)
        marker=b'bm-g241-restore-link-details-capture '
        rows=[json.loads(line[len(marker):]) for line in got.stderr.splitlines() if line.startswith(marker)]
        self.assertEqual(rows,[dict(field='linkDetails',actual=current['planes']['linkDetails'])])
        self.assertNotIn(b'PRIVATE-VALUE-NOT-FOR-LOGS',got.stderr)
        self.assertIn(b'full idle plane before volatile CAS planes',got.stderr)
        for value in ('x'*4097,1,None):
            changed=copy.deepcopy(original);changed['planes']['linkDetails']=value
            refused=self.native(self.code(original,changed));self.assertNotEqual(refused.returncode,0)
            self.assertNotIn(marker,refused.stderr)
        same=self.native(self.code(original,original));self.assertEqual(same.returncode,0)
        self.assertEqual(same.stderr,b'')


class UpgradePassiveWANProjectionNativeTests(unittest.TestCase):
    from test_package_idle_upgrade import IdleNativeTests as _Native
    runtime=_Native.runtime
    native=_Native.native

    def test_actual_first_action_declares_only_a_passive_wan_and_refuses_foreign_use(self):
        from upgrade_functional import action_projection_program
        source=action_projection_program({},{}).decode()
        start=source.index('function section(name,kind,values)')
        end=source.index("push(actions,{id:'lan-dhcp'",start)
        body=source[start:end]
        def code(rows):
            return ("function viewCheck(ok,why){if(!ok)die(why);}\nlet actions=[],view={sections:{network:json("+
                json.dumps(json.dumps(rows))+')}};\n'+body+"printf('%J\\n',actions);\n").encode()
        got=self.native(code({}));self.assertEqual(got.returncode,0,got.stderr)
        action=json.loads(got.stdout)[0]
        self.assertEqual(action['additions']['rig241_wan_device'],
            {'.name':'rig241_wan_device','.type':'device','.anonymous':False,'name':'eth2'})
        self.assertEqual(set(action['additions']),{'rig241_lan','rig241_wan_device'})
        for row in ({'.type':'device','name':'eth2'}, {'.type':'interface','device':'eth2'},
                    {'.type':'interface','device':['eth2']}):
            refused=self.native(code({'foreign':row}));self.assertNotEqual(refused.returncode,0)
            self.assertIn(b'must not adopt',refused.stderr)
            self.assertEqual(refused.stdout,b'')


class UpgradeFunctionalNativeChainTests(unittest.TestCase):
    """Real ucode consumers over private physical files, never a guest oracle.

    Only external UCI/product projection and guest /proc paths are fixture
    providers. The generated guard, native file/hash readers, journal parser,
    static/watchdog checks and cleanup/status entry are the production code.
    """
    from test_package_idle_upgrade import IdleNativeTests as _Native
    runtime=_Native.runtime
    native=_Native.native
    directory=_Native.directory

    def fixture_sections(self):
        from test_upgrade_config_context import sections
        return sections()

    def fixture_actions(self):
        from test_upgrade_config_context import actions
        return actions()

    @contextlib.contextmanager
    def chain(self):
        from test_upgrade_fixture import profile
        from upgrade_fixture import environment,canonical
        from upgrade_config_context import ConfigContext
        from upgrade_volatile import policy_value,declaration_value
        with tempfile.TemporaryDirectory(prefix='bm-functional-chain-') as tmp,contextlib.ExitStack() as cleanup:
            root=pathlib.Path(tmp);kit=pathlib.Path('/tmp')/('bm-rig-transition-'+str(time.time_ns()))
            kit.mkdir(mode=0o700);cleanup.callback(shutil.rmtree,kit)
            def put(name,body,mode=0o600):
                p=root/name.lstrip('/');p.parent.mkdir(parents=True,exist_ok=True)
                p.write_bytes(body);p.chmod(mode);return p
            def identity(p):
                s=p.stat();return dict(type='file',dev=dict(major=os.major(s.st_dev),minor=os.minor(s.st_dev)),
                    inode=s.st_ino,uid=s.st_uid,gid=s.st_gid,mode=s.st_mode&0o7777,nlink=s.st_nlink,
                    size=s.st_size,mtime=int(s.st_mtime),ctime=int(s.st_ctime))
            def pin(name):
                p=root/name.lstrip('/');return dict(path=name,identity=identity(p),sha256=idle.sha(p.read_bytes()))
            names=sorted([*uv.PACKAGES,*('other%d'%i for i in range(10))])
            for name in names:put('/etc/config/'+name,('original '+name+'\n').encode())
            config_rows=[pin('/etc/config/'+name) for name in names]
            view=dict(sections=self.fixture_sections(),pins={name:pin('/etc/config/'+name) for name in uv.PACKAGES},time=int(time.time()))
            put('/bin/busybox',b'physical private shell fixture\n',0o755)
            put('/usr/bin/ucode',pathlib.Path(self.runtime()[0]).read_bytes(),0o755)
            put('/lib/apk/db/installed',b'')
            put('/var/state/network',b"network.lan.up='1'\n")
            volatile_row=dict(exists=True,body="network.lan.up='1'\n",mode=384,uid=0,gid=0,
                identity=identity(root/'var/state/network'))
            boot=pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()
            put('/proc/sys/kernel/hostname',b'bm-upgrade-acceptance\n')
            put('/proc/sys/kernel/random/boot_id',(boot+'\n').encode())
            env=environment(profile());devices={}
            for i,(name,side) in enumerate((('eth1','lan'),('eth2','wan'))):
                devices[name]=dict(ifindex=i+10,iflink=i+10,flags=4098,mac=env['macs'][side],master=None)
                for field,value in (('ifindex',i+10),('iflink',i+10),('flags','0x1002'),('address',env['macs'][side]),('type',1)):
                    put('/sys/class/net/'+name+'/'+field,(str(value)+'\n').encode())
            state=dict(bootId=boot,hostname='bm-upgrade-acceptance',hotplug=[],children=[],activeJobs=[],processes={},
                planes={},interfaces=[],links=[],bridge=None,statuses={},backend='ucode',guardArmed=False,
                wanCount=0,lanCount=0,volatile=volatile_row)
            owner=Genuine241Session.__new__(Genuine241Session)
            owner.args=types.SimpleNamespace(genuine241_functional=True);owner.profile=profile();owner.row={}
            owner.vm=types.SimpleNamespace(save=lambda:None,remote=str(kit));owner.token='b'*32
            owner.original=(dict(configs=config_rows,bootId=boot,hostname='bm-upgrade-acceptance',kernel='fixture',
                architecture='fixture',ubusd={},firmware=[]),copy.deepcopy(state))
            owner.observe_common_replies=lambda *a,**k:None
            owner.legacy_runtime={'packages':{}}
            owner.config_expected=dict(original={name:idle.semantic_file(pin('/etc/config/'+name)) for name in names},
                allowed={},directory={},backup=str(kit/'unused'),backupSha256='a'*64)
            # Map guest absolute I/O to owned native files; canonical metadata
            # comparisons remain /bin/busybox and are not rewritten.
            runtime=shlex.join(self.runtime())
            shim="import * as nfs from 'fs';\nlet fixtureRoot="+json.dumps(str(root))+";\n"
            shim+=r'''function mapped(p){for(let prefix in ['/bin','/usr/bin/ucode','/etc/config','/lib/apk','/var/state','/sys/class/net','/proc'])if(p===prefix||substr(p,0,length(prefix)+1)===prefix+'/')return fixtureRoot+p;return p;}
function mappedCommand(c){if(substr(c,0,15)==='/usr/bin/ucode ')return FIXTURE_RUNTIME+' '+substr(c,15);for(let prefix in ['/bin/busybox','/usr/bin/ucode','/etc/config','/lib/apk','/var/state','/sys/class/net','/proc/'])c=replace(c,prefix,fixtureRoot+prefix);return c;}
let fs={lstat:(p)=>nfs.lstat(mapped(p)),stat:(p)=>nfs.stat(p==='/proc/12345/exe'?mapped('/bin/busybox'):mapped(p)),
 readfile:(p,limit)=>nfs.readfile(mapped(p),limit),lsdir:(p)=>nfs.lsdir(mapped(p)),readlink:(p)=>{let v=nfs.readlink(mapped(p));return v===fixtureRoot+'/usr/bin/ucode'?'/usr/bin/ucode':v===fixtureRoot+'/bin/busybox'?'/bin/busybox':v;},
 open:(p,mode)=>nfs.open(mapped(p),mode),writefile:(p,v)=>nfs.writefile(mapped(p),v),
 popen:(c,mode)=>nfs.popen(mappedCommand(c),mode)};
'''.replace('FIXTURE_RUNTIME',json.dumps(runtime))
            serial=[0]
            def execute(code,*argv,stdin=b''):
                needle="import * as fs from 'fs';"
                # The policy also contains CONFIG_RESTORE as JSON data. Bind
                # only the top-level provider, never imports in embedded code.
                lines=code.splitlines(keepends=True)
                self.assertEqual(sum(line.startswith(needle) for line in lines),1)
                serial[0]+=1;source=root/('probe-%03d.uc'%serial[0])
                source.write_text(''.join(line.replace(needle,shim,1) if line.startswith(needle) else line for line in lines))
                return subprocess.run([*self.runtime(),str(source),*argv],input=stdin,capture_output=True,timeout=15)
            def command(label,argv,data=b'',**limits):
                idle.ds.timed_command(argv,int(limits.get('seconds',25)*1000))
                if label=='functional-baseline-view':return json.dumps(view).encode()
                if label=='functional-baseline-devices':return json.dumps(devices).encode()
                self.assertEqual(label,'functional-shell-runtime')
                got=execute(data.decode());self.assertEqual(got.returncode,0,got.stderr);return got.stdout
            owner.command=command
            with patch.object(IdleSession,'preflight',autospec=True):owner.preflight()
            self.assertEqual(owner.functional_shell_runtime,{**pin('/bin/busybox'),'path':'/bin/busybox'})
            policy=policy_value(owner)
            self.assertEqual(policy['shellRuntime'],owner.functional_shell_runtime)
            # These providers isolate installed product/UCI constructors only;
            # all safety consumers below retain their complete original bodies.
            policy['viewProgram']='return json('+json.dumps(json.dumps(view,separators=(',',':')))+');'
            plan=self.fixture_actions();plan[3]['additions']['rig241']['created']=str(view['time'])
            projection=dict(actions=plan,carrierMac=env['macs']['wan'],projectedAt=view['time'])
            policy['projectionProgram']='return json('+json.dumps(json.dumps(projection,separators=(',',':')))+');'
            policy['policySha256']=hashlib.sha256(canonical({k:v for k,v in policy.items() if k!='policySha256'})).hexdigest()
            context=ConfigContext(env,owner.original[0],view['sections'],plan,owner.config_expected,created_after=view['time'])
            declare=declaration_value(context,view,projection,volatile_row,owner.original[0],state)
            expected=dict(path=str(kit),boot=boot,directory=dict(type='directory',**self.directory(kit)),baseline=state,
                publishers={},firmware=[],hotplug=[],artifacts={},foreignFiles=[],dbIdentity=identity(root/'lib/apk/db/installed'),
                known={},foreign={},required=[],paths=[])
            (kit/'state.uc').write_text("printf('%J\\n',json("+json.dumps(json.dumps(state,separators=(',',':')))+"));")
            (kit/'watchdog.log').write_bytes(b'');(kit/'watchdog.log').chmod(0o600)
            owner.bodies={'guard.uc':guard_program(expected,GUARD,policy)}
            (kit/'guard.uc').write_bytes(owner.bodies['guard.uc']);(kit/'guard.uc').chmod(0o600)
            (kit/'phase.lock').write_bytes(b'');(kit/'phase.lock').chmod(0o600)
            def run(mode,data=b'',changed=None):
                code=guard_program(expected,GUARD,policy if changed is None else changed).decode()
                return execute(code,mode,*(['12345'] if mode=='functional-watchdog-owner' else []),stdin=data)
            yield types.SimpleNamespace(root=root,kit=kit,owner=owner,policy=policy,declare=declare,
                run=run,put=put,pin=pin,view=view,state=state,expected=expected,execute=execute,context=context)

    def test_real_declaration_guard_accepts_later_observation_only(self):
        with self.chain() as f:
            from upgrade_fixture import canonical
            current=copy.deepcopy(f.view);current['time']+=3
            policy=copy.deepcopy(f.policy)
            policy['viewProgram']='return json('+json.dumps(json.dumps(current,separators=(',',':')))+');'
            policy['policySha256']=hashlib.sha256(canonical({k:v for k,v in policy.items() if k!='policySha256'})).hexdigest()
            code=guard_program(f.expected,GUARD,policy).decode()
            call='fixedDeclarationView(input.baselineView,view,input.projectedAt)'
            self.assertEqual(code.count(call),1)
            old=f.execute(code.replace(call,'fixedSame(input.baselineView,view)',1),'functional-declare',stdin=canonical(f.declare))
            self.assertNotEqual(old.returncode,0);self.assertIn(b'declaration current full native view',old.stderr)
            got=f.execute(code,'functional-declare',stdin=canonical(f.declare))
            self.assertEqual(got.returncode,0,got.stderr);self.assertEqual(got.stdout,b'functional-declared\n')

    def test_real_preflight_policy_guard_no_write_cleanup_and_status_chain(self):
        with self.chain() as f:
            from upgrade_functional import owned_action_script
            script=owned_action_script(str(f.kit),f.owner.bodies['guard.uc'],['/usr/bin/ucode','--','-'])
            idle.ds.timed_command(['/bin/sh','-c',script],40000)
            runtime=shlex.join(self.runtime())
            def wrapper():return subprocess.run(['/bin/sh','-c',script.replace('/usr/bin/ucode',runtime)],
                input=b"print('preserved-stdin');",capture_output=True,timeout=15)
            got=wrapper();self.assertEqual(got.returncode,0,got.stderr);self.assertEqual(got.stdout,b'preserved-stdin')
            for leaf,mutation in (('guard.uc','mode'),('guard.uc','hash'),('phase.lock','mode'),('phase.lock','hash')):
                p=f.kit/leaf;before=p.read_bytes();mode=p.stat().st_mode&0o777
                if mutation=='mode':p.chmod(0o644)
                else:p.write_bytes(before+b'drift')
                got=wrapper();self.assertNotEqual(got.returncode,0)
                p.write_bytes(before);p.chmod(mode)
            before=(f.kit/'watchdog.log').read_bytes()
            got=f.run('functional-cleanup');self.assertEqual(got.returncode,0,got.stderr)
            self.assertEqual(got.stdout,b'functional-cleanup-complete\n')
            got=f.run('functional-status');self.assertEqual(got.returncode,0,got.stderr)
            proof=json.loads(got.stdout)
            self.assertEqual(set(proof),{'noDeclarationNoWrite','original','configRows'})
            self.assertIs(proof['noDeclarationNoWrite'],True)
            self.assertEqual(proof['configRows'],f.owner.original[0]['configs'])
            self.assertEqual(proof['original'],f.owner.original[1]['volatile'])
            self.assertEqual((f.kit/'watchdog.log').read_bytes(),before)
            self.assertNotIn('intentTime',proof)
            from upgrade_functional import UpgradeFunctionalWindow
            def close(status,*,intent=False,clients=None):
                window=UpgradeFunctionalWindow.__new__(UpgradeFunctionalWindow)
                window.owner=f.owner;window.context=f.context;window.write_intent=intent;window.clients=clients
                window.row=dict(restored=False,complete=False,actions=[]);window.volatile_context=None
                window.original=copy.deepcopy(f.owner.original);window.guest_original=f.owner.functional_device_baseline
                window.installed=dict(installedDB={},payload=[],translationFiles=[],foreignRecordHashes={})
                window.guard=lambda:None;window.census=lambda label:copy.deepcopy(f.owner.original[0])
                window.view=lambda:copy.deepcopy(f.view);window.guest_devices=lambda:copy.deepcopy(window.guest_original)
                f.owner.legacy=object();f.owner.metadata=lambda label:None
                f.owner.ready=lambda *a,**k:None
                f.owner.snapshot=lambda *a,**k:copy.deepcopy(f.owner.original)
                f.owner.correspondence=lambda label,*a:f.owner.row.update({label:copy.deepcopy(window.installed)})
                def command(label,argv,data=b'',**limits):
                    # Real owned wrapper and real original direct admission,
                    # followed by the real generated UC entry, no SSH.
                    idle.ds.timed_command(argv,int(limits.get('seconds',25)*1000))
                    if label.endswith('functional-cleanup'):
                        got=f.run('functional-cleanup');self.assertEqual(got.returncode,0,got.stderr);return got.stdout
                    self.assertTrue(label.endswith('functional-status'))
                    return json.dumps(status,separators=(',',':')).encode()
                f.owner.command=command;window.restore()
                f.owner.functional=window;f.owner.functional_closed()
                self.assertTrue(window.row['restored']);self.assertTrue(window.row['zeroLoadRestored'])
                if 'noDeclarationNoWrite' in status:
                    self.assertTrue(window.row['noDeclarationNoWrite']);self.assertIsNone(window.volatile_context)
                else:self.assertIsNotNone(window.volatile_context)
                self.assertFalse(window.row['complete'])
            close(proof)
            for changed in (dict(proof,noDeclarationNoWrite=1),dict(proof,intentTime=0),
                {**proof,'configRows':proof['configRows'][:-1]},dict(proof,original=volatile())):
                with self.subTest(status=changed),self.assertRaises(ValueError):close(changed)
            with self.assertRaises(ValueError):close(proof,intent=True)
            with self.assertRaises(ValueError):close(proof,clients=types.SimpleNamespace(report={'clients':[]}))
            for change in (lambda p:p['shellRuntime'].update(path='bin/busybox'),
                lambda p:p['shellRuntime'].update(sha256='a'*64),
                lambda p:p['shellRuntime']['identity'].update(inode=1),
                lambda p:p['sections']['network'].update(foreign={'.name':'foreign','.type':'interface','.anonymous':False})):
                policy=copy.deepcopy(f.policy);change(policy)
                refused=f.run('functional-cleanup',changed=policy)
                self.assertNotEqual(refused.returncode,0,refused.stderr)
            got=f.run('functional-declare',json.dumps(f.declare,separators=(',',':')).encode())
            self.assertEqual(got.returncode,0,got.stderr);self.assertEqual(got.stdout,b'functional-declared\n')
            self.assertEqual(len(journal_records((f.kit/'watchdog.log').read_bytes(),nonce=f.owner.token,
                boot=f.expected['boot'],policy_sha=f.policy['policySha256'])),1)
            refused=f.run('functional-status');self.assertNotEqual(refused.returncode,0)
            self.assertIn(b'closed restored context required',refused.stderr)
            def append(event,value):
                # Use the actual durable UC writer, including its exact JSON
                # representation, rather than synthesizing records in Python.
                code=guard_program(f.expected,GUARD,f.policy).decode()
                marker="\nlet fixedMode=ARGV[0]||''"
                self.assertEqual(code.count(marker),1)
                code=code.split(marker,1)[0]+'\nfixedAppend('+json.dumps(event)+',json('+json.dumps(json.dumps(value))+'));'
                got=f.execute(code);self.assertEqual(got.returncode,0,got.stderr)
            for group in ('instance','pool','lan','config'):
                append('cleanup-intent',dict(group=group,**({'before':proof['configRows']} if group=='config' else {})))
            restored=dict(original=proof['original'],before=proof['original'],after=proof['original'],
                intentTime=proof['original']['identity']['mtime'],configRows=proof['configRows'])
            append('volatile-intent',{k:restored[k] for k in ('before','original','intentTime')})
            append('volatile-restored',restored);raw=(f.kit/'watchdog.log').read_bytes()
            got=f.run('functional-status');self.assertEqual(got.returncode,0,got.stderr)
            self.assertEqual(json.loads(got.stdout),restored)
            got=f.run('functional-cleanup');self.assertEqual(got.returncode,0,got.stderr)
            self.assertEqual((f.kit/'watchdog.log').read_bytes(),raw)
            close(restored)
            (f.kit/'watchdog.log').write_bytes(b'foreign\n')
            self.assertNotEqual(f.run('functional-cleanup').returncode,0)

    def test_real_watchdog_consumer_keeps_absolute_exe_full_identity_and_ancestry(self):
        with self.chain() as f:
            pid='12345';parent='2468'
            stat=(pid+' (fixture) '+' '.join(['S']+['0']*18+['99','0'])+'\n').encode()
            f.put('/proc/'+pid+'/stat',stat)
            f.put('/proc/'+pid+'/status',b'Name:\tfixture\nUid:\t0\t0\t0\t0\n')
            f.put('/proc/'+pid+'/cmdline',b'/bin/sh\0'+str(f.kit).encode()+b'/restore-body.sh\0undo\0watchdog\0')
            f.put('/proc/self/status',b'Name:\tfixture\nPPid:\t2468\n')
            f.put('/proc/'+parent+'/status',b'Name:\tfixture\nPPid:\t12345\n')
            (f.root/'proc'/pid/'exe').symlink_to(f.root/'bin/busybox')
            (f.root/'proc'/parent/'exe').symlink_to(f.root/'usr/bin/ucode')
            # readlink must expose the original guest executable pathname.
            code=guard_program(f.expected,GUARD,f.policy).decode()
            identity=f.kit/'watchdog.identity';identity.write_text(pid+' 99 '+f.owner.token+'\n');identity.chmod(0o600)
            got=f.execute(code,'functional-watchdog-owner',pid);self.assertEqual(got.returncode,0,got.stderr)
            for name,body in (('/proc/'+pid+'/status',b'Name:\tfixture\nUid:\t0\t1\t0\t0\n'),
                ('/proc/'+pid+'/cmdline',b'/bin/sh\0foreign\0'),('/proc/'+pid+'/stat',stat.replace(b'99 0\n',b'100 0\n'))):
                old=(f.root/name.lstrip('/')).read_bytes();f.put(name,body)
                self.assertNotEqual(f.execute(code,'functional-watchdog-owner',pid).returncode,0)
                f.put(name,old)


if __name__=='__main__':unittest.main()
