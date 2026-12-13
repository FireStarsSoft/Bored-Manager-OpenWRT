"""Synthetic, bounded host-underlay preparation tests; no VM or host inventory."""
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import pathlib
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import host_underlay as h

spec = importlib.util.spec_from_file_location('host_underlay_cli', pathlib.Path(__file__).with_name('host-underlay.py'))
cli = importlib.util.module_from_spec(spec); spec.loader.exec_module(cli)
BOOT = '4e1c245c-1d5d-48b3-b56a-f7145fec69c4'


def fixture(root='/tmp/fixture/bm-rig'):
    profile = dict(schema=1, role='scale', name='bm-scale-s500', host='127.0.0.1', port=2222,
        rigRoot=root, http='http://127.0.0.1:18080', identity=root+'/.secrets/id_rig', knownHosts=root+'/.secrets/known_hosts')
    upgrade = dict(role='upgrade', name='bm-upgrade-acceptance', host='127.0.0.1', port=2223,
        rigRoot='/tmp/fixture/bm-upgrade-acceptance')
    journal = [dict(name=n, state='created', argv=['ip','link','add',n,'type','bridge']) for n in h.BASE[:2]]
    journal += [dict(name=n, state='created', argv=['ip','tuntap','add','dev',n,'mode','tap','user','root']) for n in h.BASE[2:]]
    journal += [dict(name='bmr-wan.'+str(n), state='created', argv=['ip','link','add','link','bmr-wan',
        'name','bmr-wan.'+str(n),'type','vlan','id',str(n)]) for n in sorted(h.ALL_IDS)]
    proof = dict(schema=1, phase='start', complete=True, sourceUnchanged=True, hostBoot=BOOT,
        profiles=[profile, upgrade], createdLinks=[r['name'] for r in journal], linkJournal=journal)
    plan = h.creation_plan(proof, profile)
    links = [dict(ifname=n, ifindex=i+1, linkinfo=dict(info_kind='bridge')) for i,n in enumerate(h.BASE[:2])]
    links += [dict(ifname=n, ifindex=i+3, master=p, linkinfo=dict(info_kind='tun')) for i,(n,p) in enumerate(zip(h.BASE[2:], h.BASE[:2]))]
    links += [dict(ifname='bmr-wan.'+str(n), ifindex=n+10, link='bmr-wan', link_index=2,
        flags=['BROADCAST','MULTICAST','UP','LOWER_UP'], mtu=1500, qdisc='noqueue', operstate='UP',
        linkmode='DEFAULT', group='default', txqlen=1000, link_type='ether',
        address='02:00:00:00:00:01', broadcast='ff:ff:ff:ff:ff:ff',
        linkinfo=dict(info_kind='vlan', info_data=dict(id=n, protocol='802.1Q', flags=['REORDER_HDR']))) for n in sorted(h.ALL_IDS)]
    links += [dict(ifname='unrelated-link', ifindex=10000), dict(ifname='bm-client0', ifindex=10001)]
    inv = dict(links=links, addresses=[dict(ifname=r['ifname'],ifindex=r['ifindex'],addr_info=[]) for r in links],
        routes4=[], routes6=[], rules4=[], rules6=[], qdiscs=[], nexthops=[], pppoe=[], sessions=[],
        listeners={n:dict(connections=1,state='active') for n in h.LISTENER_NAMES})
    return profile, proof, plan, inv, {n:[] for n in plan['targets']}


class PlanTests(unittest.TestCase):
    def test_exact_union_journal_and_all_other_links_preserved(self):
        _, _, plan, inv, upper = fixture()
        self.assertEqual((plan['surplusCount'],plan['keepVlanCount'],plan['preservedUnderlayCount']), (1479,521,525))
        self.assertFalse(plan['historicalIfindexPins'])
        for n in (101,600,601,1801,1820): self.assertNotIn('bmr-wan.'+str(n),plan['targets'])
        for n in (602,1800,1821,2100): self.assertIn('bmr-wan.'+str(n),plan['targets'])
        result = h.assess(plan, inv, upper)
        self.assertEqual(result['blockedCount'],0)
        self.assertTrue(result['narrowLinkPrerequisites'])
        self.assertFalse(result['mutationEligible'])
        self.assertIn('unrelated-link',result['protectedLinkNames']); self.assertIn('bm-client0',result['protectedLinkNames'])
        self.assertEqual(len(result['manifest']),2004)

    def test_creation_refuses_unclosed_wrong_command_duplicate_or_foreign_profile(self):
        profile, proof, _, _, _ = fixture()
        variants = []
        p=copy.deepcopy(proof);p['complete']=False;variants.append(p)
        p=copy.deepcopy(proof);p['linkJournal'][4]['argv'][-1]='602';variants.append(p)
        p=copy.deepcopy(proof);p['linkJournal'][5]=p['linkJournal'][4];variants.append(p)
        p=copy.deepcopy(proof);p['profiles'][0]['rigRoot']='/tmp/foreign/bm-rig';variants.append(p)
        p=copy.deepcopy(proof);p['createdLinks'][4]='bmr-wan.9999';variants.append(p)
        for p in variants:
            with self.subTest(p=p.get('complete')), self.assertRaises(ValueError): h.creation_plan(p,profile)

    def test_vlan_parent_kind_id_missing_or_extra_refused(self):
        _, _, plan, inv, upper = fixture()
        for change in ('parent','id','kind','missing','extra','index'):
            v=copy.deepcopy(inv)
            if change=='parent':v['links'][4]['link']='unrelated-link'
            elif change=='id':v['links'][4]['linkinfo']['info_data']['id']=102
            elif change=='kind':v['links'][4]['linkinfo']['info_kind']='macvlan'
            elif change=='missing':v['links'].pop(4)
            elif change=='index':v['links'][4]['ifindex']=v['links'][5]['ifindex']
            else:v['links'].append(dict(ifname='bmr-wan.2101',ifindex=12000))
            with self.subTest(change=change),self.assertRaises(ValueError):h.assess(plan,v,upper)

    def test_ipv6_routes_rules_dependents_and_kernel_pppoe_are_explicit_blockers(self):
        _, _, plan, inv, upper = fixture(); name='bmr-wan.602'; row=next(r for r in inv['links'] if r['ifname']==name)
        next(r for r in inv['addresses'] if r['ifname']==name)['addr_info']=[dict(family='inet6',local='fe80::1',prefixlen=64)]
        inv['routes6']=[dict(dst='fe80::/64',dev=name)]
        inv['rules4']=[dict(priority=1,iif=name,table=100)]
        inv['links'].append(dict(ifname='foreign-upper',ifindex=13000,link_index=row['ifindex']))
        inv['addresses'].append(dict(ifname='foreign-upper',ifindex=13000,addr_info=[]))
        inv['pppoe']=[dict(id='0001',address='02:00:00:00:00:02',device=name)]
        upper[name]=['foreign-upper'];inv['qdiscs']=[dict(kind='clsact',dev=name)]
        result=h.assess(plan,inv,upper); affected=next(r for r in result['targets'] if r['name']==name)
        self.assertEqual(result['blockedCount'],1)
        for key in ('addresses','routes6','rules4','dependents','upperLinks','pppoe','qdiscs'):
            self.assertIn('active-use:'+key,affected['blockers']);self.assertTrue(affected['use'][key])

    def test_unread_is_not_zero_and_nondefault_attributes_require_review(self):
        _, _, plan, inv, upper=fixture()
        for field in ('addresses','routes4','rules6'):
            bad=copy.deepcopy(inv);bad[field]=None
            with self.subTest(field=field),self.assertRaises(ValueError):h.assess(plan,bad,upper)
        bad=copy.deepcopy(inv);bad['addresses'][0].pop('addr_info')
        with self.assertRaises(ValueError):h.assess(plan,bad,upper)
        unknown=copy.deepcopy(upper);unknown['bmr-wan.602']=None
        with self.assertRaises(ValueError):h.assess(plan,inv,unknown)
        row=next(r for r in inv['links'] if r['ifname']=='bmr-wan.602')
        row['linkinfo']['info_data']['protocol']='802.1ad';row['master']='unrelated-link';row['gso_max_size']=1234
        affected=next(r for r in h.assess(plan,inv,upper)['targets'] if r['name']==row['ifname'])
        self.assertFalse(affected['attributesRestorable'])
        self.assertTrue(any('unsupported-link-fields' in b for b in affected['blockers']))
        self.assertTrue(any('VLAN-protocol' in b for b in affected['blockers']))

    def test_listener_and_carrier_parser_bounds(self):
        _, _, plan, inv, upper=fixture()
        inv['listeners']['bmr-wan.602']=dict(connections=0,state='active')
        with self.assertRaises(ValueError):h.assess(plan,inv,upper)
        rows=h.pppoe_rows('Id Address Device\n00000001 02:00:00:00:00:02 bmr-wan.101\n')
        self.assertEqual(rows[0]['device'],'bmr-wan.101')
        for text in ('', 'bad header\n', 'Id Address Device\nFFFF0001 02:00:00:00:00:02 bmr-wan.101',
                     'Id Address Device\n0001 bad bmr-wan.101'):
            with self.subTest(text=text),self.assertRaises(ValueError):h.pppoe_rows(text)
        with mock.patch.object(h,'MAX_PPPOE',0),self.assertRaises(ValueError):h.pppoe_rows('Id Address Device\n0001 02:00:00:00:00:02 bmr-wan.101')

    def test_persistent_manifest_pins_index_and_ignores_only_observed_carrier_state(self):
        _,_,plan,inv,_=fixture(); manifest=h.fixed_manifest(inv['links'],plan); other=copy.deepcopy(manifest)
        other['bmr-wan.602']['flags'].remove('LOWER_UP');other['bmr-wan.602']['operstate']='DOWN'
        self.assertEqual(h.persistent_manifest(manifest),h.persistent_manifest(other))
        other['bmr-wan.602']['ifindex']+=10000
        self.assertNotEqual(h.persistent_manifest(manifest),h.persistent_manifest(other))

    def test_bridge_gc_countdown_is_observation_not_configuration(self):
        _,_,plan,inv,_=fixture(); manifest=h.fixed_manifest(inv['links'],plan)
        manifest['bmr-lan']['linkinfo']['info_data'] = dict(gc_timer=97.06, ageing_time=30000)
        other=copy.deepcopy(manifest)
        other['bmr-lan']['linkinfo']['info_data']['gc_timer']=75.32
        self.assertEqual(h.persistent_manifest(manifest),h.persistent_manifest(other))
        self.assertEqual(manifest['bmr-lan']['linkinfo']['info_data']['gc_timer'],97.06)
        self.assertEqual(other['bmr-lan']['linkinfo']['info_data']['gc_timer'],75.32)
        for changed in ('configuration','missing','vlan-field'):
            altered=copy.deepcopy(other)
            if changed=='configuration':altered['bmr-lan']['linkinfo']['info_data']['ageing_time']=20000
            elif changed=='missing':del altered['bmr-lan']['linkinfo']['info_data']['gc_timer']
            else:altered['bmr-wan.602']['linkinfo']['info_data']['gc_timer']=3
            with self.subTest(changed=changed):
                self.assertNotEqual(h.persistent_manifest(manifest),h.persistent_manifest(altered))
        for invalid in (None,True,'97.06',-1,float('nan'),float('inf')):
            altered=copy.deepcopy(other);altered['bmr-lan']['linkinfo']['info_data']['gc_timer']=invalid
            with self.subTest(invalid=invalid),self.assertRaises(ValueError):h.persistent_manifest(altered)


class BoundsTests(unittest.TestCase):
    def test_input_hash_regular_path_duplicate_keys_and_output_caps(self):
        with tempfile.TemporaryDirectory() as d:
            path=pathlib.Path(d)/'input';path.write_bytes(b'{"a":1}')
            digest=hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertEqual(h.pinned_json(path,digest)[0],dict(a=1))
            with self.assertRaises(ValueError):h.pinned_json(path,'0'*64)
            with self.assertRaises(ValueError):h.read_file(path,2)
            for body in (b'{"a":1,"a":2}',b'{"n":NaN}'):
                with self.assertRaises(ValueError):h.decode(body)
            link=path.with_name('link');link.symlink_to(path)
            with self.assertRaises(ValueError):h.read_file(link)
            with mock.patch.object(h,'MAX_BYTES',16),self.assertRaises(ValueError):h.save_report(path.with_name('out'),dict(x='x'*100))
            self.assertFalse(path.with_name('out').exists())

    def test_row_bounds_no_truncation(self):
        _,_,plan,inv,upper=fixture()
        with mock.patch.object(h,'MAX_LINKS',1),self.assertRaises(ValueError):h.assess(plan,inv,upper)
        with mock.patch.object(h,'MAX_ROUTES',0):
            inv['routes4']=[dict(dev='unrelated-link')]
            with self.assertRaises(ValueError):h.assess(plan,inv,upper)

    def test_initial_thread_namespace_and_boot_checks_use_no_host_reads(self):
        with mock.patch.object(h.os,'readlink',side_effect=['net:[1]','net:[2]']),self.assertRaises(ValueError):h.host_identity('/fake/proc')
        with mock.patch.object(h.os,'readlink',return_value='net:[1]'),mock.patch.object(h,'read_text',side_effect=[BOOT,'6.18-microsoft-wsl']):
            self.assertEqual(h.host_identity('/fake/proc')['bootId'],BOOT)

    def test_bounded_local_child_success_stderr_timeout_and_stdout_limit(self):
        for case,code,changes in (
            ('ok','print("[]")',{}),
            ('stderr','import sys;sys.stderr.write("error")',{}),
            ('timeout','import time;time.sleep(30)',dict(READ_SECONDS=.05)),
            ('eof-timeout','import os,time;os.close(1);os.close(2);time.sleep(30)',dict(READ_SECONDS=.05)),
            ('nonzero','raise SystemExit(7)',{}),
            ('limit','import sys;sys.stdout.buffer.write(b"x"*100000)',{})):
            with self.subTest(case=case),tempfile.TemporaryDirectory() as d,contextlib.ExitStack() as stack:
                for key,value in changes.items():stack.enter_context(mock.patch.object(h,key,value))
                reader=h.ReadCommands(d)
                if case=='ok':self.assertEqual(reader.read(case,[sys.executable,'-c',code],32),b'[]\n')
                else:
                    with self.assertRaises(ValueError):reader.read(case,[sys.executable,'-c',code],32)
                self.assertTrue(reader.close()['stopped']);self.assertIsNone(reader.child)
                record=reader.records[0]
                self.assertLessEqual(record['stdout']['bytes'],32)
                self.assertIsNotNone(record['exit'])
                if case in ('timeout','eof-timeout'):self.assertTrue(record['timedOut'])
                if case=='nonzero':self.assertEqual(record['exit'],7)
                if case=='limit':self.assertTrue(record['outputLimit'])

    def test_real_eof_waits_same_owned_child_without_empty_selector_sleep(self):
        native_selector=h.selectors.DefaultSelector; native_popen=h.subprocess.Popen
        seen=dict(selector=None,children=[],eofWaits=[])
        class Selector:
            def __init__(self):self.actual=native_selector();seen['selector']=self
            def register(self,*args):return self.actual.register(*args)
            def unregister(self,*args):return self.actual.unregister(*args)
            def get_map(self):return self.actual.get_map()
            def close(self):return self.actual.close()
            def select(self,timeout):
                if not self.get_map():raise AssertionError('empty selector slept after both EOFs')
                return self.actual.select(timeout)
        def spawn(*args,**kwargs):
            child=native_popen(*args,**kwargs);seen['children'].append(child);native_wait=child.wait
            def wait(timeout=None):
                current=seen['selector'].get_map() if seen['selector'] is not None else None
                if current is not None and not current:
                    seen['eofWaits'].append(dict(pid=child.pid,timeout=timeout))
                return native_wait(timeout=timeout)
            child.wait=wait
            return child
        with tempfile.TemporaryDirectory() as d, mock.patch.object(h.selectors,'DefaultSelector',Selector), \
                mock.patch.object(h.subprocess,'Popen',side_effect=spawn):
            reader=h.ReadCommands(d)
            try:
                body=reader.read('eof-owned',[sys.executable,'-I','-B','-c',
                    "import os,time;os.write(1,b'owned\\n');os.close(1);os.close(2);time.sleep(.1)"],32)
                self.assertEqual(body,b'owned\n');self.assertEqual(len(seen['children']),1)
                self.assertTrue(seen['eofWaits'],'native EOF wait was not exercised')
                self.assertTrue(all(row['pid']==seen['children'][0].pid and 0<row['timeout']<=h.READ_SECONDS
                                    for row in seen['eofWaits']))
            finally:self.assertTrue(reader.close()['stopped'])
            self.assertIsNone(reader.child);self.assertEqual(reader.records[0]['exit'],0)

    def test_reserve_deadline_and_retained_cleanup_retry(self):
        with tempfile.TemporaryDirectory() as d:
            reader=h.ReadCommands(d);reader.bytes=h.MAX_BYTES
            with mock.patch.object(h.subprocess,'Popen') as popen,self.assertRaises(ValueError):reader.read('no-room',['forbidden'],16)
            popen.assert_not_called();reader.bytes=0;reader.deadline=0
            with mock.patch.object(h.subprocess,'Popen') as popen,self.assertRaises(ValueError):reader.read('expired',['forbidden'],16)
            popen.assert_not_called()
            child=mock.Mock(pid=99);child.poll.return_value=None;child.wait.side_effect=[subprocess.TimeoutExpired('owned',1),-9]
            reader.child=child
            first=reader.close();self.assertFalse(first['stopped']);self.assertEqual(first['pendingChildPid'],99)
            second=reader.close();self.assertTrue(second['stopped']);self.assertIsNone(reader.child)

    def test_valid_link_inventory_above_two_mib_and_eight_mib_ceiling(self):
        _,_,plan,inv,_=fixture()
        extra=[dict(ifindex=30000+n,ifname='fixture-client'+str(n),flags=['BROADCAST','MULTICAST','UP'],
            mtu=1500,qdisc='noqueue',operstate='UP',linkmode='DEFAULT',group='default',txqlen=1000,
            link_type='ether',address='02:00:00:00:00:01',broadcast='ff:ff:ff:ff:ff:ff',
            linkinfo=dict(info_kind='veth'),ifalias='fixture-'+('x'*230)) for n in range(3000)]
        payload=json.dumps(inv['links']+extra).encode()
        self.assertGreater(len(payload),2*1024**2);self.assertLess(len(payload),h.MAX_READ)
        with tempfile.TemporaryDirectory() as d:
            source=pathlib.Path(d)/'fixture.json';source.write_bytes(payload);reader=h.ReadCommands(d)
            body=reader.read('links-large',[sys.executable,'-c',
                'import sys;sys.stdout.buffer.write(open(sys.argv[1],"rb").read())',str(source)],h.MAX_READ)
            self.assertEqual(body,payload)
            parsed=h.decode(body);self.assertEqual(len(h.link_index(parsed)),5006)
            self.assertEqual(len(h.fixed_manifest(parsed,plan)),2004)
            with self.assertRaises(ValueError):reader.read('links-over',[sys.executable,'-c',
                'import sys;sys.stdout.buffer.write(b"x"*(8*1024**2+1))'],h.MAX_READ)
            over=reader.records[-1]
            self.assertTrue(over['outputLimit']);self.assertEqual(over['stdout']['bytes'],h.MAX_READ)
            self.assertTrue(reader.close()['stopped']);self.assertIsNone(reader.child)


class ControllerTests(unittest.TestCase):
    def files(self, directory):
        directory=pathlib.Path(directory);profile,proof,_,_,_=fixture(str(directory/'bm-rig'))
        p=directory/'profile.json';p.write_text(json.dumps(profile))
        q=directory/'start.json';q.write_text(json.dumps(proof))
        argv=['--phase','plan','--profile',str(p),'--creation-proof',str(q),
            '--creation-sha256',hashlib.sha256(q.read_bytes()).hexdigest(),'--out',str(directory/'evidence')]
        return argv,p,q

    def test_plan_offline_no_lock_no_child_or_vm_and_recovery_not_assumed(self):
        with tempfile.TemporaryDirectory() as d:
            argv,_,_=self.files(d)
            with (mock.patch.object(cli,'target_lock') as lock,mock.patch.object(cli,'prepare') as prep,
                  mock.patch.object(cli,'ReadCommands') as reader,contextlib.redirect_stdout(io.StringIO())):
                self.assertEqual(cli.main(argv),0)
            lock.assert_not_called();prep.assert_not_called();reader.assert_not_called()
            report=json.loads((pathlib.Path(d)/'evidence/result.json').read_text())
            self.assertTrue(report['complete']);self.assertFalse(report['writeAttempted'])
            self.assertEqual(report['state'],'closed');self.assertFalse(report['mutationEligible'])
            self.assertFalse(report['recoveryReference']['currentRecoveryVerified'])

    def test_prepare_keeps_original_failure_cleanup_runs_before_unlock(self):
        with tempfile.TemporaryDirectory() as d:
            argv,_,_=self.files(d);argv[1]='prepare';events=[]
            @contextlib.contextmanager
            def lock(_):
                events.append('lock')
                try:yield
                finally:events.append('unlock')
            reader=mock.Mock(records=[],tools={},bytes=0)
            reader.close.side_effect=lambda:events.append('close') or dict(stopped=True)
            with (mock.patch.object(cli,'target_lock',side_effect=lock),mock.patch.object(cli,'verify_target_lock'),
                  mock.patch.object(cli,'ReadCommands',return_value=reader),
                  mock.patch.object(cli,'prepare',side_effect=ValueError('original unread route')),contextlib.redirect_stdout(io.StringIO())):
                self.assertEqual(cli.main(argv),1)
            self.assertLess(events.index('close'),events.index('unlock'))
            report=json.loads((pathlib.Path(d)/'evidence/result.json').read_text())
            self.assertIn('original unread route',report['error']);self.assertFalse(report['complete'])

    def test_cleanup_error_does_not_replace_original_inventory_error(self):
        with tempfile.TemporaryDirectory() as d:
            argv,_,_=self.files(d);argv[1]='prepare'
            reader=mock.Mock(records=[],tools={},bytes=0)
            reader.close.side_effect=[RuntimeError('cleanup failed'),dict(stopped=True)]
            with (mock.patch.object(cli,'target_lock',return_value=contextlib.nullcontext()),
                  mock.patch.object(cli,'verify_target_lock'),
                  mock.patch.object(cli,'ReadCommands',return_value=reader),
                  mock.patch.object(cli,'prepare',side_effect=ValueError('original missing address inventory')),
                  contextlib.redirect_stdout(io.StringIO())):
                self.assertEqual(cli.main(argv),1)
            report=json.loads((pathlib.Path(d)/'evidence/result.json').read_text())
            self.assertIn('original missing address inventory',report['error'])
            self.assertIn('cleanup failed',report['cleanupErrorBeforeUnlock'])
            self.assertTrue(report['childCleanup']['stopped']);self.assertFalse(report['complete'])

    def test_lock_exit_error_clears_successful_preparation_completion(self):
        for error_type in (RuntimeError,KeyboardInterrupt):
            with self.subTest(error_type=error_type),tempfile.TemporaryDirectory() as d:
                argv,_,_=self.files(d);argv[1]='prepare'
                @contextlib.contextmanager
                def lock(_):
                    yield
                    raise error_type('lock exit failed after preparation')
                reader=mock.Mock(records=[],tools={},bytes=0)
                reader.close.return_value=dict(stopped=True)
                with (mock.patch.object(cli,'target_lock',side_effect=lock),mock.patch.object(cli,'verify_target_lock'),
                      mock.patch.object(cli,'ReadCommands',return_value=reader),
                      mock.patch.object(cli,'prepare',return_value=dict(inventoriesRead=True)),
                      contextlib.redirect_stdout(io.StringIO())):
                    self.assertEqual(cli.main(argv),1)
                report=json.loads((pathlib.Path(d)/'evidence/result.json').read_text())
                self.assertTrue(report['preparation']['inventoriesRead'])
                self.assertTrue(report['inputsUnchanged']);self.assertTrue(report['sourceUnchanged'])
                self.assertTrue(report['childCleanup']['stopped']);self.assertFalse(report['complete'])
                self.assertIn('lock exit failed after preparation',report['error'])
                self.assertEqual(report['state'],'closed')

    def test_input_and_source_drift_fail_completion(self):
        for drift in ('source','input'):
            with self.subTest(drift=drift),tempfile.TemporaryDirectory() as d:
                argv,_,q=self.files(d);pins=cli.source_pins()
                original=cli.creation_plan
                def plan(proof,profile):
                    result=original(proof,profile)
                    if drift=='input':q.write_text('{}')
                    return result
                with (mock.patch.object(cli,'source_pins',side_effect=[pins,{'changed':'hash'}] if drift=='source' else [pins,pins]),
                      mock.patch.object(cli,'creation_plan',side_effect=plan),contextlib.redirect_stdout(io.StringIO())):
                    self.assertEqual(cli.main(argv),1)
                    report=json.loads((pathlib.Path(d)/'evidence/result.json').read_text())
                    self.assertFalse(report['sourceUnchanged'] if drift=='source' else report['inputsUnchanged'])

    def test_apply_and_restore_are_not_exposed(self):
        for phase in ('apply','restore'):
            with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):cli.main(['--phase',phase])


class PrepareTests(unittest.TestCase):
    def orchestration(self, change=None):
        profile,_,plan,inv,upper=fixture()
        reader=mock.Mock(out=pathlib.Path('/fake/output'),deadline=time.monotonic()+180)
        reader.tool.side_effect=lambda name:'/fixed/'+name
        reads=[]
        def read(label,argv,maximum):
            reads.append((label,argv))
            if label in ('links','links-after'):self.assertEqual(maximum,h.MAX_READ)
            elif label not in ('listeners','listeners-after','sessions'):self.assertEqual(maximum,2*1024**2)
            if label.startswith('listeners'):
                return ('interface: connections: state:\n-----------------------\n'+
                    '\n'.join(n+' 0 active' for n in sorted(h.LISTENER_NAMES))).encode()
            if label=='sessions':return b'ifname | username | calling-sid | ip | type | state | uptime\n'
            key=label.removesuffix('-after');value=copy.deepcopy(inv[key])
            if change=='link' and label=='links-after':value[4]['ifindex']+=20000
            if change=='address' and label=='addresses-after':
                next(r for r in value if r['ifname']=='bmr-wan.602')['addr_info']=[dict(family='inet6',local='fe80::1',prefixlen=64)]
            return json.dumps(value).encode()
        reader.read.side_effect=read;reader.proc_read.return_value=b'Id Address Device\n'
        host=dict(bootId=BOOT,kernel='fixture-microsoft-wsl',networkNamespace='net:[1]')
        peer=mock.Mock(argv=['/fixed/accel-cmd','-4','-n','-H','127.0.0.1','-p','2001','-t','1500ms','show','sessions'])
        pinned=dict(bootId=BOOT,pid=15538,start='fixture')
        peer.identity.side_effect=[pinned,pinned if change!='peer' else dict(pinned,pid=15539)]
        vm=dict(pid=101,startTime=100)
        with (mock.patch.object(h,'host_identity',return_value=host),mock.patch('vm_boot.capture',return_value=vm) as vm_capture,
              mock.patch.object(h,'PeerSessionCapture',return_value=peer),
              mock.patch.object(h,'read_configured_listeners',return_value=sorted(h.LISTENER_NAMES)),
              mock.patch.object(h,'upper_inventory',return_value=upper)):
            result=h.prepare(plan,profile,reader,proc='/fake/proc',sys='/fake/sys')
        return result,reads,peer,vm_capture

    def test_complete_prepare_uses_only_fixed_read_commands_and_pins_end_identity(self):
        result,reads,peer,vm=self.orchestration()
        self.assertTrue(result['inventoriesRead']);self.assertTrue(result['surplusUseUnchanged'])
        self.assertFalse(result['inventoryAtomic']);self.assertFalse(result['mutationEligible'])
        self.assertEqual(result['blockedCount'],0);self.assertEqual(peer.identity.call_count,2);self.assertEqual(vm.call_count,2)
        for _,argv in reads:
            self.assertFalse(set(argv)&{'add','delete','del','set','reload','terminate','restart'})
            self.assertTrue('show' in argv or argv[-2:]==['show','sessions'])
        self.assertIn('addresses-after',[label for label,_ in reads])
        self.assertIn('nexthops-after',[label for label,_ in reads])

    def test_manifest_active_use_or_peer_changes_refuse_preparation(self):
        for change in ('link','address','peer'):
            with self.subTest(change=change),self.assertRaises(ValueError):self.orchestration(change)

    def test_old_boot_refused_before_vm_or_inventory_reads(self):
        profile,_,plan,_,_=fixture();reader=mock.Mock()
        with (mock.patch.object(h,'host_identity',return_value=dict(bootId='another-boot')),
              mock.patch('vm_boot.capture') as capture,self.assertRaises(ValueError)):
            h.prepare(plan,profile,reader,proc='/fake/proc')
        capture.assert_not_called();reader.read.assert_not_called()



class FileReadBatchTests(unittest.TestCase):
    def context(self):
        return tempfile.TemporaryDirectory()

    def test_original_reader_equivalence_modes_empty_short_and_hardlinked_files(self):
        import os
        with self.context() as directory:
            root=pathlib.Path(directory).resolve(); paths=[]
            for number,body in enumerate((b'',b'x',b'full body'*20000)):
                path=root/str(number);path.write_bytes(body);path.chmod(0o640);paths.append(path)
            linked=root/'hardlink';os.link(paths[-1],linked);paths.append(linked)
            expected=[h.read_file(path) for path in paths]
            with h.file_read_batch() as read:
                self.assertEqual([read(path) for path in paths],expected)

    def test_short_reads_fill_full_body_and_premature_eof_refuses(self):
        import os
        with self.context() as directory:
            path=pathlib.Path(directory).resolve()/'input';path.write_bytes(b'original'*100)
            original=os.read
            with mock.patch.object(os,'read',side_effect=lambda fd,n:original(fd,min(n,3))):
                with h.file_read_batch() as read:self.assertEqual(read(path),h.read_file(path))
            with mock.patch.object(os,'read',return_value=b''):
                with self.assertRaisesRegex(ValueError,'input changed while reading'):
                    with h.file_read_batch() as read:read(path)

    def test_every_transaction_rechecks_body_and_native_identity(self):
        with self.context() as directory:
            root=pathlib.Path(directory).resolve();path=root/'input';path.write_bytes(b'original')
            with h.file_read_batch() as read:first=read(path)
            path.write_bytes(b'mutated!')
            with h.file_read_batch() as read:second=read(path)
            self.assertNotEqual(first[1]['sha256'],second[1]['sha256'])
            path.rename(root/'retained');path.write_bytes(b'original')
            with h.file_read_batch() as read:third=read(path)
            self.assertEqual(first[0],third[0]);self.assertNotEqual(first[1]['identity']['inode'],third[1]['identity']['inode'])

    def test_leaf_and_ancestor_symlinks_missing_and_nonregular_inputs_refuse(self):
        for fault in ('leaf','ancestor','missing','directory'):
            with self.subTest(fault=fault),self.context() as directory:
                root=pathlib.Path(directory).resolve();parent=root/'parent';parent.mkdir();path=parent/'input';path.write_bytes(b'body')
                if fault=='leaf':path.rename(parent/'held');path.symlink_to(parent/'held')
                elif fault=='ancestor':parent.rename(root/'held');parent.symlink_to(root/'held',target_is_directory=True)
                elif fault=='missing':path.unlink()
                else:path.unlink();path.mkdir()
                with self.assertRaises((ValueError,OSError)):
                    with h.file_read_batch() as read:read(path)

    def test_body_mode_and_link_count_changes_during_read_refuse(self):
        import os
        for fault in ('body','mode','link'):
            with self.subTest(fault=fault),self.context() as directory:
                root=pathlib.Path(directory).resolve();path=root/'input';path.write_bytes(b'original');path.chmod(0o600);original=os.read;changed=[]
                def mutate(fd,n):
                    data=original(fd,n)
                    if data and not changed:
                        changed.append(True)
                        if fault=='body':path.write_bytes(b'mutated!')
                        elif fault=='mode':path.chmod(0o640)
                        else:os.link(path,root/'added-link')
                    return data
                with mock.patch.object(os,'read',side_effect=mutate):
                    with self.assertRaisesRegex(ValueError,'input changed'):
                        with h.file_read_batch() as read:read(path)

    def test_final_bookend_rejects_previously_read_leaf_replacement(self):
        with self.context() as directory:
            root=pathlib.Path(directory).resolve();path=root/'input';path.write_bytes(b'original')
            with self.assertRaisesRegex(ValueError,'final leaf identity drift'):
                with h.file_read_batch() as read:
                    read(path);path.rename(root/'retained');path.write_bytes(b'original')

    def test_final_bookend_rejects_ancestor_detachment_with_leaf_still_openable(self):
        with self.context() as directory:
            root=pathlib.Path(directory).resolve();parent=root/'parent';parent.mkdir();path=parent/'input';path.write_bytes(b'original')
            with self.assertRaisesRegex(ValueError,'ancestor attachment drift'):
                with h.file_read_batch() as read:
                    read(path);parent.rename(root/'retained');parent.mkdir();(parent/'input').write_bytes(b'original')

    def test_read_failure_and_close_failure_attempt_every_owned_descriptor_close(self):
        import os
        for fault in ('read','permission','close'):
            with self.subTest(fault=fault),self.context() as directory:
                path=pathlib.Path(directory).resolve()/'input';path.write_bytes(b'original');opened=[];closed=[];open_fn=os.open;close_fn=os.close
                def opening(*args,**kwargs):
                    fd=open_fn(*args,**kwargs);opened.append(fd);return fd
                def closing(fd):
                    closed.append(fd);close_fn(fd)
                    if fault=='close' and len(closed)==1:raise OSError('injected close failure')
                with mock.patch.object(os,'open',side_effect=opening),mock.patch.object(os,'close',side_effect=closing):
                    with self.assertRaisesRegex(OSError,'injected'):
                        with h.file_read_batch() as read:
                            if fault in ('read','permission'):
                                error=PermissionError('injected permission failure') if fault=='permission' else OSError('injected read failure')
                                with mock.patch.object(os,'read',side_effect=error):read(path)
                            else:read(path)
                self.assertEqual(sorted(opened),sorted(closed));self.assertEqual(len(closed),len(set(closed)))

    def test_original_byte_cap_and_finite_leaf_count_still_refuse(self):
        with self.context() as directory:
            path=pathlib.Path(directory).resolve()/'input';path.write_bytes(b'original')
            with self.assertRaisesRegex(ValueError,'input exceeds byte limit'):
                with h.file_read_batch() as read:read(path,7)
            with self.assertRaisesRegex(ValueError,'leaf count bound'):
                with h.file_read_batch() as read:
                    for unused in range(2049):read(path)

    def test_ancestor_descriptor_bound_refuses_and_closes_all_handles(self):
        import os
        with self.context() as directory:
            root=pathlib.Path(directory).resolve();opened=[];closed=[];open_fn=os.open;close_fn=os.close
            def opening(*args,**kwargs):
                fd=open_fn(*args,**kwargs);opened.append(fd);return fd
            def closing(fd):closed.append(fd);return close_fn(fd)
            with mock.patch.object(os,'open',side_effect=opening),mock.patch.object(os,'close',side_effect=closing):
                with self.assertRaisesRegex(ValueError,'ancestor descriptor bound'):
                    with h.file_read_batch() as read:
                        for n in range(513):
                            parent=root/str(n);parent.mkdir();path=parent/'input';path.write_bytes(b'x');read(path)
            self.assertEqual(sorted(opened),sorted(closed))

if __name__=='__main__':unittest.main()
