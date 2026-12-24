"""A temporary direct cohort is fully read but never used as a ready workload."""
import copy
import json
import pathlib
import runpy
import tempfile
import unittest
from unittest.mock import patch

import transition_readiness as tr
from support_boundary import BINDING, POOL, fixture
from test_support_boundary import reconnect_fixture
from test_transition_readiness import Clock, FakePeer, FakeReader, VM, peer_rows, table

WINDOW = runpy.run_path(str(pathlib.Path(__file__).with_name('support-boundary-window.py')))


class CohortReads:
    def __init__(self, assignments=978):
        before,old,self.snapshot,self.inventory=reconnect_fixture()
        self.before=dict(snapshot=before,inventory=old)
        self.inventory['sessions'][-1]['mac']=''
        self.full=copy.deepcopy(self.inventory['assignments'])
        self.inventory['assignments']=copy.deepcopy(self.full[:assignments])
        self.held={k:POOL[k] for k in ['id','mode','prefix','carrier','carrier_mode','mac_mode','username','zone','table_base']}
        self.held.update(hasPassword=True,members=1,memberList=[dict(vlan=1,username='')])
        self.manual=dict(total=0,bindings=[],capped=False)
        self.calls=[];self.adjust=lambda field,offset,page:page
    def call(self,label,obj,method,query=None):
        query=query or {};self.calls.append((method,dict(query)))
        if method=='info':return dict(pools=[copy.deepcopy(self.held)])
        if method=='bindings' and query.get('source')=='manual':return copy.deepcopy(self.manual)
        rows=(self.inventory[method] if method in self.inventory else
            [dict(id='client'+str(i),state='bound',verified=True,**r) for i,r in enumerate(self.full)]
            +[dict(BINDING,state='bound',verified=True)])
        offset,limit=query['offset'],query['limit']
        page=dict(total=len(rows),offset=offset,limit=limit,capped=offset+min(limit,len(rows)-offset)<len(rows),
            **{method:copy.deepcopy(rows[offset:offset+limit]),'filtered' if method=='sessions' else 'filteredCount':len(rows)})
        if method=='sessions':page.update(read=True,complete=True)
        return self.adjust(method,offset,page)
    def read(self,label,command):
        return self.snapshot[dict([('ip -o link show','links'),('ip -4 rule show','rules'),
            ('ip -4 route show table all','routes'),('cat /proc/net/vlan/config','vlans')])[command]].encode()
    def state(self,allow=True,cleanup=False):
        return WINDOW['read_boundary_state'](self,'fixture',self.before,POOL,BINDING,allow_reconnect=allow,cleanup=cleanup)


class BoundaryPendingTests(unittest.TestCase):
    def test_actual_total_is_fully_paged_and_exact_missing_ids_are_journaled(self):
        reads=CohortReads();raw=copy.deepcopy(reads.inventory)
        for cleanup in (False,True):
            with self.subTest(cleanup=cleanup),self.assertRaises(tr.PendingBoundaryCohort) as got:
                reads.state(cleanup=cleanup)
            self.assertEqual(got.exception.evidence['observed'],978)
            self.assertEqual({r['ip'] for r in got.exception.evidence['missing']},{r['ip'] for r in reads.full[978:]})
        self.assertEqual(reads.inventory,raw)
        self.assertEqual([q['offset'] for method,q in reads.calls if method=='assignments'],[0,500,0,500])
        self.assertFalse(any(method=='bindings' and q.get('limit')==500 for method,q in reads.calls))

    def test_partial_default_vlan_zero_excess_and_bad_paging_never_become_pending(self):
        with self.assertRaises(RuntimeError):CohortReads().state(allow=False)
        reads=CohortReads()
        with self.assertRaises(ValueError):WINDOW['read_boundary_state'](reads,'vlan',reads.before,*fixture('vlan'),allow_reconnect=True)
        for offset,key,bad in [(0,'total',0),(0,'total',1001),(0,'total',True),(0,'filteredCount',977),
                (0,'offset',1),(0,'limit',499),(0,'capped',False),(500,'total',977),
                (500,'filteredCount',999),(500,'offset',0),(500,'capped',True),(500,'assignments',[])]:
            reads=CohortReads()
            reads.adjust=lambda field,got,page,o=offset,k=key,v=bad: {**page,k:v} if field=='assignments' and got==o else page
            with self.subTest(offset=offset,key=key),self.assertRaises((ValueError,RuntimeError)) as got:reads.state()
            self.assertNotIsInstance(got.exception,tr.PendingBoundaryCohort)

    def test_corrupt_present_subset_or_current_wan_fails_even_in_last_page(self):
        changes=[lambda r:r.inventory['assignments'][-1].update(mac='02:42:39:ff:ff:ff'),
            lambda r:r.inventory['assignments'][-1].update(ip='10.10.7.249'),
            lambda r:r.inventory['assignments'][-1].update(wan='r5101'),
            lambda r:r.inventory['assignments'][-1].update(table=10101),
            lambda r:r.inventory['assignments'][-1].update(wanIp='10.64.99.1'),
            lambda r:r.inventory['assignments'][-1].update(wanStatus='unknown'),
            lambda r:r.inventory['assignments'][-1].update(wanStatus='dialing'),
            lambda r:r.inventory['assignments'][-1].update(pref=True),
            lambda r:r.inventory['assignments'][-1].update(pref=29999),
            lambda r:r.inventory['assignments'][-1].update(pref=r.inventory['assignments'][0]['pref']),
            lambda r:r.inventory['assignments'].__setitem__(-1,copy.deepcopy(r.inventory['assignments'][0])),
            lambda r:r.inventory['sessions'][499].update(table=10599),
            lambda r:r.inventory['sessions'][499].update(device='eth2.599'),
            lambda r:r.inventory['sessions'][499].update(status='dialing'),
            lambda r:r.inventory['sessions'][-1].update(mac='00:00:00:00:00:01')]
        for change in changes:
            reads=CohortReads();change(reads)
            with self.subTest(change=change),self.assertRaises(ValueError) as got:reads.state()
            self.assertNotIsInstance(got.exception,tr.PendingBoundaryCohort)

    def test_partial_cleanup_cannot_hide_changed_pool_or_manual_bindings(self):
        changes=[lambda r:r.held.update(prefix='foreign'),lambda r:r.held.update(carrier='eth9'),
            lambda r:r.held.update(mac_mode='auto'),lambda r:r.held.update(table_base=16000),
            lambda r:r.held.update(hasPassword=False),lambda r:r.held.update(members=2),
            lambda r:r.held.update(memberList=[dict(vlan=2,username='')]),lambda r:r.held.pop('zone'),
            lambda r:r.manual.update(total=1),lambda r:r.manual.update(total=False),
            lambda r:r.manual.update(bindings=[dict(BINDING)]),lambda r:r.manual.update(capped=True)]
        for change in changes:
            reads=CohortReads();change(reads)
            with self.subTest(change=change),self.assertRaises(ValueError) as got:reads.state(cleanup=True)
            self.assertNotIsInstance(got.exception,tr.PendingBoundaryCohort)

    def loop(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        root=pathlib.Path(temp.name);clock=Clock();FakePeer.generation=1;FakeReader.tables=[]
        for item in [patch.object(tr,'PeerSessionCapture',FakePeer),patch.object(tr,'ReadCommands',FakeReader),
                patch.object(tr.time,'monotonic',clock.monotonic),patch.object(tr.time,'sleep',clock.sleep)]:
            item.start();self.addCleanup(item.stop)
        reads=CohortReads();waiter=tr.TransitionReadiness(VM(root),'cohort');self.addCleanup(waiter.close)
        before_peer=peer_rows(reads.before);FakeReader.tables=[table(before_peer)]
        waiter.pin_baseline(reads.before['inventory'])
        effective=tr.boundary_effective_mac(POOL,reads.before['snapshot']['links'],reads.snapshot['links'])
        current_peer=peer_rows(dict(inventory=reads.inventory),offset=1000)
        current_peer[-1]['calling-sid']=tr.inherited_identity(effective)
        FakeReader.tables=[table(current_peer),table(current_peer)]
        return reads,waiter,clock

    def test_pending_does_not_prove_or_query_peer_until_full_kernel_then_fresh_dut(self):
        reads,waiter,clock=self.loop();proofs=[];read_count=[]
        def read(*args):read_count.append(1);return reads.state()
        def prove(value):
            proofs.append(len(value['inventory']['assignments']))
            return WINDOW['boundary_state_proof'](reads.before,value,POOL,BINDING,allow_reconnect=True)
        def settle():
            self.assertFalse(waiter.report['ready']);self.assertFalse(proofs)
            self.assertEqual(len(waiter.report['observations'][-1]['pendingCohort']['missing']),22)
            self.assertEqual(len(waiter.reader.records),1) # only pinned baseline peer
            reads.inventory['assignments']=copy.deepcopy(reads.full);clock.sleep(5)
        with patch.object(waiter,'pause',side_effect=settle):result=waiter.wait(read,prove)
        self.assertEqual(len(result['inventory']['assignments']),1000)
        self.assertEqual(proofs,[1000,1000]);self.assertEqual(len(read_count),3)
        self.assertTrue(waiter.report['ready']);self.assertEqual(waiter.reader.deadline,180)
        self.assertEqual(waiter.report['elapsedSeconds'],5)

    def test_permanent_subset_times_out_and_budget_is_unchanged(self):
        reads,waiter,clock=self.loop()
        with self.assertRaises(TimeoutError):waiter.wait(lambda *args:reads.state(),lambda value:self.fail('partial accepted'))
        self.assertEqual(clock.now,180);self.assertEqual(waiter.reader.deadline,180)
        self.assertFalse(waiter.report['ready']);self.assertEqual(len(waiter.report['observations']),36)
        other=tr.TransitionReadiness(waiter.vm,'budget',previous=waiter)
        other.reader.bytes=tr.MAX_BYTES-tr.MAX_METADATA
        with self.assertRaisesRegex(ValueError,'reserve exhausted'):
            other.wait(lambda *args:self.fail('read past budget'),lambda value:self.fail('accepted'))
        other.close();self.assertEqual(tr.MAX_BYTES,32*1024**2)

    def test_full_cohort_with_bad_kernel_does_not_turn_partial_retry_into_acceptance(self):
        reads,waiter,clock=self.loop()
        def settle():
            reads.inventory['assignments']=copy.deepcopy(reads.full)
            reads.snapshot['rules']+='\n20300: from all lookup main';clock.sleep(5)
        with patch.object(waiter,'pause',side_effect=settle),self.assertRaises(ValueError):
            waiter.wait(lambda *args:reads.state(),lambda value:WINDOW['boundary_state_proof'](
                reads.before,value,POOL,BINDING,allow_reconnect=True))
        self.assertFalse(waiter.report['ready'])


if __name__=='__main__':unittest.main()
