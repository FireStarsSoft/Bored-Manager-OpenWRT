import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

from default_rules import fixture_script, inventory

RIG=pathlib.Path(__file__).parent
BASE=[['0','all','local'],['32766','all','main'],['32767','all','default']]


class DefaultRuleTests(unittest.TestCase):
    def test_independent_rule_inventory_retains_duplicates_missing_defaults_and_survivors(self):
        text='0: from all lookup local\n32766: from all lookup main\n32767: from all lookup default\n'
        self.assertEqual(inventory(text,0)['defaults'],dict(local=1,main=1,default=1))
        damaged=text+'32766: from all lookup main\n20001: from 192.0.2.42 lookup 200\n'
        result=inventory(damaged,1000)
        self.assertEqual(result['fixtureRemaining'],1);self.assertEqual(result['defaultExcess']['main'],1)
        self.assertEqual(inventory('',0)['defaultMissing'],['local','main','default'])
        for suffix in ['20001: from 198.51.100.1 lookup 200','20001: from 192.0.2.42 lookup 201',
                       '22500: from 192.0.2.42 lookup 200','32766: from all iif eth0 lookup main',
                       '20001: from 192.0.2.42 lookup 200\n20001: from 192.0.2.42 lookup 200']:
            with self.subTest(suffix=suffix),self.assertRaises(ValueError):inventory(text+suffix,2500)

    def test_shell_cleans_only_fixture_and_test_default_changes_and_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);remote=root/'remote';remote.mkdir();bindir=root/'bin';bindir.mkdir()
            state=root/'rules.json';actions=root/'actions';config=root/'config';config.write_text('unchanged\n')
            sums=(hashlib.sha256(config.read_bytes()).hexdigest()+'  '+str(config)+'\n').encode()
            (remote/'config.sha256').write_bytes(sums)
            boot='11111111-2222-3333-4444-555555555555';(root/'boot').write_text(boot);(root/'hostname').write_text('bm-upgrade-acceptance')
            body=fixture_script('/tmp/bm-rig-transition-123',boot,hashlib.sha256(sums).hexdigest(),1000)
            body=body.replace('/tmp/bm-rig-transition-123',str(remote)).replace('/proc/sys/kernel/hostname',str(root/'hostname')).replace('/proc/sys/kernel/random/boot_id',str(root/'boot'))
            script=root/'fixture.sh';script.write_text(body)
            fake='''#!/usr/bin/env python3
import json,os,pathlib,sys
p=pathlib.Path(os.environ['RULE_STATE']);rows=json.loads(p.read_text());a=sys.argv[1:]
assert a[:2]==['-4','rule']
if a[2]=='show':
 for pref,src,table in sorted(rows,key=lambda r:int(r[0])):print(f'{pref}: from {src} lookup {table}')
 sys.exit(0)
assert a[3]=='pref' and a[5]=='from' and a[7]=='lookup' and len(a)==9
row=[a[4],a[6].removesuffix('/32'),a[8]]
if row[2].isdigit() and int(row[2])>255:sys.exit('BusyBox table ID outside supported range')
if a[2]=='add':
 if row[0]=='20002':sys.exit(7)
 rows.append(row)
elif a[2]=='del':rows.remove(row)
else:raise AssertionError(a)
with pathlib.Path(os.environ['ACTION_LOG']).open('a') as f:f.write(json.dumps(a)+'\\n')
p.write_text(json.dumps(rows))
'''
            (bindir/'ip').write_text(fake);(bindir/'ip').chmod(0o700)
            (bindir/'uci').write_text('#!/bin/sh\nprintf %s "${PENDING:-}"\n');(bindir/'uci').chmod(0o700)
            env={**os.environ,'PATH':str(bindir)+':'+os.environ['PATH'],'RULE_STATE':str(state),'ACTION_LOG':str(actions)}
            def run(mode,**extra):
                with (root/'lock').open('a') as lock:
                    return subprocess.run(['sh','-c','sh "$1" "$2" 9>"$3"','fixture',str(script),mode,str(root/'lock')],capture_output=True,env={**env,**extra})
            state.write_text(json.dumps(BASE))
            self.assertEqual(run('verify').returncode,0);self.assertFalse(actions.exists())
            self.assertNotEqual(run('add').returncode,0)
            self.assertEqual(len(json.loads(state.read_text())),5)
            state.write_text(json.dumps(json.loads(state.read_text())+[BASE[1],BASE[2]]))
            result=run('cleanup');self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(json.loads(state.read_text()),BASE)
            recorded=actions.read_bytes()
            state.write_text(json.dumps(BASE+[['20003','198.51.100.42','200']]))
            self.assertNotEqual(run('cleanup').returncode,0);self.assertEqual(actions.read_bytes(),recorded)
            state.write_text(json.dumps(BASE))
            self.assertNotEqual(run('cleanup',PENDING='changes').returncode,0);self.assertEqual(actions.read_bytes(),recorded)
            for path,value in [(root/'boot','wrong'),(root/'hostname','bm-scale-s500'),(config,'changed')]:
                before=path.read_bytes();path.write_text(value)
                self.assertNotEqual(run('cleanup').returncode,0);self.assertEqual(actions.read_bytes(),recorded)
                path.write_bytes(before)

    def test_scope_and_unsupported_sizes_are_refused_and_plan_has_no_vm_effects(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);profile=root/'profile.json'
            cmd=[sys.executable,str(RIG/'network-default-probe.py'),'--profile',str(profile),'--out',str(root/'out'),'--rules','1000','--plan']
            for role,host,port in [('router','192.0.2.1',22),('scale','127.0.0.1',2222)]:
                profile.write_text(json.dumps(dict(schema=1,name='fixture',role=role,host=host,port=port,rigRoot=directory)))
                self.assertNotEqual(subprocess.run(cmd+['--maintenance'],capture_output=True).returncode,0)
                self.assertFalse((root/'out').exists())
            profile.write_text(json.dumps(dict(schema=1,name='bm-upgrade-acceptance',role='upgrade',host='127.0.0.1',port=2223,rigRoot=directory)))
            self.assertNotEqual(subprocess.run(cmd,capture_output=True).returncode,0)
            result=subprocess.run(cmd+['--maintenance'],capture_output=True)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertTrue(json.loads((root/'out/result.json').read_text())['planReady']);self.assertFalse((root/'work').exists())
            for count in [True,-1,1,999,2501]:
                with self.assertRaises(ValueError):fixture_script('/tmp/bm-rig-transition-123','11111111-2222-3333-4444-555555555555','a'*64,count)


if __name__=='__main__':unittest.main()
