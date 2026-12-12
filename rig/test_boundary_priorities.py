"""Direct reconnect's automatic priorities require actual kernel proof."""
import copy
import hashlib
import json
import os
import pathlib
import runpy
import shlex
import sys
import tempfile
import unittest
from unittest.mock import patch

import transition_readiness as tr
from scale_state import ReferenceState
from support_boundary import BINDING, POOL, boundary_kernel, reference_reconnect_kernel, unchanged_reference
from test_boundary_cleanup import nft_fixture
from test_scale_state import ReadOnlyVM
from test_support_boundary import reconnect_fixture
from test_transition_readiness import FakePeer, VM

WINDOW=runpy.run_path(str(pathlib.Path(__file__).with_name('support-boundary-window.py')))


def permute(snapshot,inventory,indices=(210,998)):
    rows=inventory['assignments'];old=[rows[index]['pref'] for index in indices]
    replacements={}
    for index,pref in zip(indices,reversed(old)):
        row=rows[index]
        replacements[f'{row["pref"]}: from {row["ip"]} lookup {row["table"]}']=f'{pref}: from {row["ip"]} lookup {row["table"]}'
        row['pref']=pref
    snapshot['rules']='\n'.join(replacements.get(line,line) for line in snapshot['rules'].splitlines())


def fixture_states():
    before,old,after,current=reconnect_fixture()
    permute(after,current)
    return before,old,after,current


class PriorityKernelTests(unittest.TestCase):
    def test_same_priority_set_is_semantic_only_with_exact_kernel(self):
        before,old,after,current=fixture_states()
        original=copy.deepcopy((before,old,after,current))
        proof=boundary_kernel(before,after,old,current['sessions'],current['assignments'],allow_reconnect=True)
        self.assertEqual(proof['reference']['changedClientPriorities'],2)
        self.assertTrue(proof['reference']['clientPrioritySetUnchanged'])
        self.assertTrue(proof['reference']['nonClientPrecedenceUnchanged'])
        self.assertEqual((before,old,after,current),original)
        with self.assertRaises(ValueError):boundary_kernel(before,after,old,current['sessions'],current['assignments'])
        # Default refusal remains even without PPP address/index changes.
        before,old,after,current=reconnect_fixture(0);permute(after,current)
        with self.assertRaises(ValueError):unchanged_reference(old,current['sessions'],current['assignments'])

    def test_foreign_interleaving_ties_unknown_rules_and_owned_anchor_crossing_fail(self):
        for rule in ['20300: from all lookup main','20210: from 192.0.2.0/24 lookup main',
                     '20001: from all lookup main','25000: fwmark 0x1 lookup main',
                     '25000: from all goto 20300','25000: from 999.0.0.1 lookup main']:
            before,old,after,current=fixture_states()
            before['rules']+='\n'+rule;after['rules']+='\n'+rule
            with self.subTest(rule=rule),self.assertRaises(ValueError):
                boundary_kernel(before,after,old,current['sessions'],current['assignments'],allow_reconnect=True)
        before,old,after,current=fixture_states()
        rule='25000: from 192.0.2.0/24 lookup main'
        before['rules']+='\n'+rule;after['rules']+='\n'+rule
        self.assertTrue(boundary_kernel(before,after,old,current['sessions'],current['assignments'],allow_reconnect=True)
            ['reference']['nonClientPrecedenceUnchanged'])
        before,old,after,current=reconnect_fixture();permute(after,current,(0,1))
        with self.assertRaisesRegex(ValueError,'crosses or ties'):
            boundary_kernel(before,after,old,current['sessions'],current['assignments'],allow_reconnect=True)

    def test_wrong_priority_set_and_missing_duplicate_or_changed_rules_are_terminal(self):
        for change in [lambda s,i:i['assignments'][210].update(pref=True),
                       lambda s,i:i['assignments'][210].update(pref=29999),
                       lambda s,i:i['assignments'][210].update(pref=i['assignments'][211]['pref']),
                       lambda s,i:s.update(rules=s['rules'].replace('20998: from 10.10.0.211 lookup 10311','')),
                       lambda s,i:s.update(rules=s['rules']+'\n20998: from 10.10.0.211 lookup 10311'),
                       lambda s,i:s.update(rules=s['rules'].replace('20998: from 10.10.0.211 lookup 10311','20998: from 10.10.0.211 lookup 10312')),
                       lambda s,i:s.update(rules=s['rules']+'\n20999: from 10.10.0.211 lookup 10311')]:
            before,old,after,current=fixture_states();change(after,current)
            with self.subTest(change=change),self.assertRaises(ValueError):
                boundary_kernel(before,after,old,current['sessions'],current['assignments'],allow_reconnect=True)

    def test_cleanup_has_three_extra_wan_rules_and_no_manual_rule(self):
        before,old,after,current=fixture_states()
        with self.assertRaisesRegex(ValueError,'static fixture kernel rule remains'):
            boundary_kernel(before,after,old,current['sessions'],current['assignments'],allow_reconnect=True,binding_present=False)
        after['rules']=after['rules'].replace('19999: from 10.10.7.250 lookup 15001','')
        proof=boundary_kernel(before,after,old,current['sessions'],current['assignments'],allow_reconnect=True,binding_present=False)
        self.assertEqual(proof['added']['addedRules'],3)
        self.assertEqual(proof['reference']['changedClientPriorities'],2)


@unittest.skipUnless(os.name=='posix','real bounded reader requires POSIX')
class PriorityReadPathTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=pathlib.Path(self.temp.name);self.cases=0
        self.addCleanup(self.temp.cleanup)

    def case(self,*,cleanup=False,mutate=None):
        self.cases+=1;root=self.root/str(self.cases);root.mkdir()
        model=ReadOnlyVM(root);model.info['agent']['interfaces']['auditing']=None
        model.kernel['nft']=nft_fixture()
        before=ReferenceState(model,500,1000,compact=True).read('baseline')
        _,_,snapshot,inventory=fixture_states()
        inventory['sessions'][-1]['mac']='' # real direct/inherit RPC contract
        if cleanup:snapshot['rules']=snapshot['rules'].replace('19999: from 10.10.7.250 lookup 15001','')
        pool=dict(id='rig_boundary',mode='multi',prefix='rxb',carrier='eth2',carrier_mode='direct',mac_mode='inherit',
            username='rig',hasPassword=True,zone='bmwanpool',table_base=15000,members=1,memberList=[dict(vlan=1,username='')])
        bindings=[dict(id='client'+str(index),ip=row['ip'],wan=row['wan'],table=row['table'],pref=row['pref'],state='bound',verified=True)
            for index,row in enumerate(inventory['assignments'])]+[dict(BINDING,state='bound',verified=True)]
        if mutate:mutate(before,snapshot,inventory,bindings)
        responses={}
        def key(command,data=b''):return json.dumps([command,hashlib.sha256(data).hexdigest()])
        def call(obj,method,query,body):
            command='ubus -t 15 call '+obj+' '+method+' '+shlex.quote(json.dumps(query))
            responses[key(command)]=json.dumps(body)
        for obj,method,field,rows,extra in [('bm.pppoe','sessions','sessions',inventory['sessions'],{}),
                ('bm.wanbind','assignments','assignments',inventory['assignments'],dict(instance='rig_clients')),
                ('bm.wanbind','bindings','bindings',bindings,{})]:
            for offset in range(0,len(rows),500):
                query={**extra,'offset':offset,'limit':500}
                call(obj,method,query,dict(total=len(rows),offset=offset,limit=500,capped=offset+500<len(rows),
                    read=True,complete=True,**{field:rows[offset:offset+500],
                    'filtered' if field=='sessions' else 'filteredCount':len(rows)}))
        call('bm.pppoe','info',{},dict(pools=[pool]))
        call('bm.wanbind','bindings',dict(source='manual',offset=0,limit=50),dict(total=0,bindings=[],capped=False))
        for command,field in [('ip -o link show','links'),('ip -4 rule show','rules'),
                ('ip -4 route show table all','routes'),('cat /proc/net/vlan/config','vlans')]:responses[key(command)]=snapshot[field]
        file=root/'responses.json';file.write_text(json.dumps(responses))
        child=root/'reader.py';child.write_text('import hashlib,json,pathlib,sys\n'
            'command=sys.argv[2]\n'
            'data=sys.stdin.buffer.read() if command=="ucode -" else b""\n'
            'key=json.dumps([command,hashlib.sha256(data).hexdigest()])\n'
            'sys.stdout.write(json.loads(pathlib.Path(sys.argv[1]).read_text())[key])\n')
        vm=VM(root);vm.ssh=[sys.executable,str(child),str(file)]
        with patch.object(tr,'PeerSessionCapture',FakePeer):waiter=tr.TransitionReadiness(vm,'priority-contract')
        self.addCleanup(waiter.close)
        read=lambda reads,label:WINDOW['read_boundary_state'](reads,label,before,POOL,BINDING,allow_reconnect=True,cleanup=cleanup)
        prove=lambda value:WINDOW['boundary_state_proof'](before,value,POOL,BINDING,allow_reconnect=True,cleanup=cleanup)
        return waiter,before,snapshot,inventory,responses,file,key,read,prove,model

    def test_actual_reader_boundary_cleanup_and_restoration_round_trip(self):
        for cleanup in [False,True]:
            waiter,before,snapshot,inventory,responses,file,key,read,prove,model=self.case(cleanup=cleanup)
            with patch.object(waiter,'pause',side_effect=AssertionError('priority reuse became pending')):
                value=waiter.wait(read,prove,peer=False)
            self.assertEqual(waiter.reader.deadline,waiter.wait_started+180)
            self.assertEqual([r['guestLabel'].rsplit('-',1)[-1] for r in waiter.reader.records[-3:]],['rules','routes','vlans'])
            self.assertEqual(len(waiter.reader.records),10 if cleanup else 11)
            if cleanup:self.assertEqual(prove(value),dict(id='rig_boundary',guard='off',force=True))
            else:self.assertEqual(prove(value)['reference']['changedClientPriorities'],2)
            # The actual ReferenceState + ReadVM snapshot path after fixture
            # deletion, using these public synthetic response bodies only.
            restored,reference=__import__('test_network_window').workload(1,wan=500,lan=1000)
            permute(restored,reference);model.kernel.update(restored);model.inventory=reference
            original=model.run
            def capture(label,command,data=b'',**kwargs):
                result=original(label,command,data,**kwargs);responses[key(command,data)]=result.stdout.decode();return result
            model.run=capture;ReferenceState(model,500,1000,compact=True).read('restored-fixture')
            semantics='set -eu; for p in '+' '.join(WINDOW['CONFIGS'])+'; do uci export "$p" | sha256sum; done'
            responses[key(semantics)]='same-semantics';file.write_text(json.dumps(responses))
            def restored_read(reads,label):
                got=ReferenceState(reads,500,1000,compact=True,interface_audit_total=505).read(label)
                got['configSemantics']=reads.read(label+'-config-semantics',semantics).decode();return got
            with patch.object(waiter,'pause',side_effect=AssertionError('priority reuse became pending')):
                got=waiter.wait(restored_read,lambda v:WINDOW['restored_firewall_proof'](before,v,'same-semantics',allow_reconnect=True),peer=False)
            self.assertEqual(WINDOW['restored_kernel_proof'](before,got,allow_reconnect=True)['changedClientPriorities'],2)
            with self.assertRaises(ValueError):WINDOW['restored_firewall_proof'](before,got,'same-semantics')

    def test_actual_reader_bad_rows_kernel_and_manual_binding_never_retry(self):
        def client_rule(snapshot):return next(line for line in snapshot['rules'].splitlines() if line.startswith('20998: from 10.10.0.211 '))
        mutations=[
            lambda b,s,i,d:i['assignments'][210].update(pref=True),
            lambda b,s,i,d:i['assignments'][210].update(pref=29999),
            lambda b,s,i,d:i['assignments'][210].update(pref=i['assignments'][211]['pref']),
            lambda b,s,i,d:i['assignments'][210].update(table=10101),
            lambda b,s,i,d:i['assignments'][210].update(mac='02:42:39:ff:ff:ff'),
            lambda b,s,i,d:i['assignments'][210].update(wanStatus='unknown'),
            lambda b,s,i,d:i['assignments'].__setitem__(211,dict(i['assignments'][210])),
            lambda b,s,i,d:s.update(rules=s['rules'].replace(client_rule(s),'')),
            lambda b,s,i,d:s.update(rules=s['rules']+'\n'+client_rule(s)),
            lambda b,s,i,d:s.update(rules=s['rules'].replace(client_rule(s),client_rule(s).replace('10311','10312'))),
            lambda b,s,i,d:s.update(rules=s['rules']+'\n20300: from all lookup main'),
            lambda b,s,i,d:d[-1].update(pref=19998),
        ]
        for mutate in mutations:
            waiter,_,_,_,_,_,_,read,prove,_=self.case(mutate=mutate)
            with self.subTest(mutate=mutate),patch.object(waiter,'pause',side_effect=AssertionError('bad state retried')):
                with self.assertRaises(ValueError):waiter.wait(read,prove,peer=False)
            self.assertFalse(waiter.report['ready'])
        def cross(before,snapshot,inventory,bindings):
            rule='20300: from all lookup main';before['snapshot']['rules']+='\n'+rule;snapshot['rules']+='\n'+rule
        waiter,_,_,_,_,_,_,read,prove,_=self.case(cleanup=True,mutate=cross)
        with patch.object(waiter,'pause',side_effect=AssertionError('cleanup mismatch retried')):
            with self.assertRaisesRegex(ValueError,'crosses or ties'):waiter.wait(read,prove,peer=False)
        self.assertFalse(waiter.report['ready']);self.assertEqual(len(waiter.reader.records),10)


if __name__=='__main__':unittest.main()
