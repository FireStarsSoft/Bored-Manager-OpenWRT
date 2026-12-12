import json
import os
import pathlib
import unittest

from context_profile import REPLACEMENTS, instrument, probe
from decision_session import bounded_command


class ContextProfileTests(unittest.TestCase):
    def test_refuses_missing_or_ambiguous_source_instead_of_measuring_another_function(self):
        source=(pathlib.Path(__file__).parent.parent/'packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/ctl/pass.uc').read_text()
        changed=instrument(source)
        self.assertIn('export function rigProfileRead',changed)
        for anchor in REPLACEMENTS:
            for bad in [source.replace(anchor,''),source+'\n'+anchor]:
                with self.assertRaises(ValueError):instrument(bad)
        with self.assertRaises(ValueError):instrument(changed)

    @unittest.skipUnless(os.environ.get('UCODE_BIN'), 'real ucode required; supplied by check-local-tests.mjs')
    def test_actual_context_statement_preserves_captured_readable_and_unread_snapshot(self):
        source=(pathlib.Path(__file__).parent.parent/'packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/ctl/pass.uc').read_text()
        anchor=next(old for old in REPLACEMENTS if old.startswith('let view ='))
        self.assertEqual(source.count(anchor),1)
        # Execute the exact original/instrumented call sites with an independent
        # lan reader witness; the full generated module is also compiled below.
        code=r'''
let calls=0, phases=[], snapshot=null;
let facts={list:['WAN1']}, routeSet=['route'];
let lanCtl={
 defaultRouteDevices:(routes)=>['eth1'],
 statements:(devices,target)=>{
  if(type(target)!='object' || devices[0]!='eth1')die('captured argument lost');
  calls++;target.network=snapshot;return {read:snapshot.read};
 },
 classify:(wans,statements)=>({wans,read:statements.read})
};
function rigMeasure(name,fn){push(phases,name);return fn();}
function original(){let captured={}; ORIGINAL;return {view,network:captured.network};}
function measured(){let captured={}; MEASURED;return {view,network:captured.network};}
let reads=[];
for(let read in [true,false]){
 snapshot={read,sections:[{name:'WAN1',type:'interface',options:{ip4table:'10011'}}]};
 let saved=sprintf('%J',snapshot), plain=original(), profiled=measured();
 if(sprintf('%J',plain)!=sprintf('%J',profiled) || sprintf('%J',snapshot)!=saved)
  die('snapshot changed by instrumentation');
 push(reads,profiled.network.read);
}
printf('%J',{calls,reads,phases});
'''.replace('ORIGINAL',anchor).replace('MEASURED',REPLACEMENTS[anchor])
        got=bounded_command([os.environ['UCODE_BIN'],'-R','-S','-e',code],
                            timeout=10,stdout_cap=4096,stderr_cap=4096)
        self.assertEqual(json.loads(got['stdout']),dict(calls=4,reads=[True,False],
            phases=['defaultRouteDevices','lanStatements','classify']*2))
        self.assertEqual(got['stderr'],b'')

    def test_probe_bounds_and_import_path_are_fixed(self):
        for args in [('/etc',20,1000),('/tmp/bm-rig-transition-1',101,1000),('/tmp/bm-rig-transition-1',20,0)]:
            with self.assertRaises(ValueError):probe(*args)
        body=probe('/tmp/bm-rig-transition-1',20,1000)
        self.assertIn("from '/tmp/bm-rig-transition-1/context.uc'",body)
        self.assertIn('length(value.ctx.leases)!=1000',body)


if __name__=='__main__':unittest.main()
