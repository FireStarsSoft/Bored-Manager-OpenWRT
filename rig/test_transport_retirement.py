"""Ordinary fixture retirement predicates and lifecycle; models are not live VM proof."""
import copy
import ipaddress
import json
import unittest
import inspect
import pathlib
import time
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import patch
import transport_clients as clients

LAN = ipaddress.ip_interface('10.10.0.1/21')


class FixtureCPUBudgetTests(unittest.TestCase):
    def test_default_and_only_explicit_supported_values(self):
        self.assertEqual(clients.fixture_cpu_argument('75'), 75)
        self.assertEqual(clients.fixture_cpu_argument('300'), 300)
        for value in ('0', '74', '301', '-1', '075', '300.0', '75 ', True, None):
            with self.subTest(value=value), self.assertRaises(Exception):
                clients.fixture_cpu_argument(value)
        source = inspect.getsource(clients.main)
        self.assertIn("type=fixture_cpu_argument, default=75", source)

    def test_native_applied_limits_and_tighter_inherited_hard_refusal(self):
        # Only this controlled local leaf changes its own CPU limit. It never
        # contacts a VM or creates namespaces. The enclosing test runner must
        # explicitly permit 300; missing native coverage is a failure, not skip.
        for seconds, hard, rejected in ((75, 300, False), (300, 300, False), (300, 75, True)):
            program = ("import sys,json,resource;sys.path.insert(0,sys.argv[1]);"
                       "import transport_clients as t;resource.setrlimit(resource.RLIMIT_CPU,(int(sys.argv[3]),)*2);"
                       "\ntry:\n p=t.fixture_cpu_limit(int(sys.argv[2]));print(json.dumps(dict(policy=p,actual=resource.getrlimit(resource.RLIMIT_CPU))))"
                       "\nexcept ValueError as e: print(json.dumps(dict(rejected=True,error=str(e),actual=resource.getrlimit(resource.RLIMIT_CPU))))")
            got = subprocess.run([sys.executable, '-I', '-B', '-c', program,
                                  str(pathlib.Path(clients.__file__).parent), str(seconds), str(hard)],
                                 input=b'', capture_output=True, timeout=5, check=True)
            value = json.loads(got.stdout)
            with self.subTest(seconds=seconds, inherited=hard):
                self.assertEqual(value.get('rejected', False), rejected)
                self.assertEqual(value['actual'], [hard, hard] if rejected else [seconds, seconds])
                if not rejected:
                    self.assertEqual(value['policy']['inherited'], [hard, hard])
                    self.assertEqual(value['policy']['applied'], [seconds, seconds])

    def test_invalid_programmatic_cpu_values_fail_before_limit_change(self):
        for value in (True, 0, 74, 301, '300', None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                clients.fixture_cpu_limit(value)


class OwnedCreateSettlingTests(unittest.TestCase):
    def setUp(self):
        self.identity=clients.client_identity(dict(mac='02:42:39:00:00:01',ip='10.10.0.100'),LAN)
        values=native_rows(self.identity)
        self.stable=dict(zip(('namespace','links','addresses','routes','pids','ipv6_routes'),copy.deepcopy(values)))
        self.context=dict(prefix='fd12:3456:789a::/64')
        self.ll=dict(family='inet6',local=clients.retirement_eui64(self.identity['mac'],'fe80::/64'),
                     prefixlen=64,scope='link',valid_life_time=0xffffffff,preferred_life_time=0xffffffff)
        self.stable['addresses'][1]['addr_info'].append(copy.deepcopy(self.ll))
        self.stable['ipv6_routes']=[dict(dst='fe80::/64',dev='eth0',protocol='kernel'),
                                  dict(dst='ff00::/8',dev='eth0',protocol='kernel',type='multicast',table='local')]
        self.ula=dict(family='inet6',local=clients.retirement_eui64(self.identity['mac'],self.context['prefix']),
                      prefixlen=64,scope='global',dynamic=True,mngtmpaddr=True,valid_life_time=100,preferred_life_time=80)

    def with_ula(self, tentative=False):
        value=copy.deepcopy(self.stable);address=copy.deepcopy(self.ula)
        if tentative:address['tentative']=True
        value['addresses'][1]['addr_info'].append(address)
        value['ipv6_routes'].append(dict(dst=self.context['prefix'],dev='eth0',protocol='kernel',expires=80))
        return value

    def run_samples(self, values, *, deadline=100, frozen=False, on_read=None, guard=None):
        self.now=0.;self.sleeps=[];self.reads=0;self.record={}
        def read():
            self.reads+=1
            if on_read:on_read(self)
            return copy.deepcopy(values[min(self.reads-1,len(values)-1)])
        def sleep(seconds):
            self.sleeps.append(seconds)
            if not frozen:self.now+=seconds
        return clients.retirement_settle_created(self.identity,read,guard or (lambda:None),deadline,self.context,
            clock=lambda:self.now,sleep=sleep,record=self.record)

    def test_expected_linklocal_boolean_and_flag_list_then_strict_raw_stable(self):
        for flags in ({'tentative':True},{'flags':['tentative']}):
            pending=copy.deepcopy(self.stable);pending['addresses'][1]['addr_info'][-1].update(flags)
            original=copy.deepcopy(pending)
            with self.subTest(flags=flags):
                value=self.run_samples([pending,self.stable])
                self.assertEqual(value['addresses'],self.stable['addresses'])
                self.assertEqual(pending,original);self.assertEqual(self.reads,2)
                self.assertEqual(self.record['samples'][0]['pending'],True)
                self.assertTrue(self.record['complete'])

    def test_linklocal_then_expected_slaac_tentative_then_both_stable(self):
        ll=copy.deepcopy(self.stable);ll['addresses'][1]['addr_info'][-1]['tentative']=True
        final=self.with_ula()
        value=self.run_samples([ll,self.with_ula(True),final])
        self.assertEqual(self.reads,3);self.assertEqual(value['addresses'],final['addresses'])
        self.assertFalse(any(a.get('tentative') for r in value['addresses'] for a in r['addr_info']))

    def test_zero_ula_stable_does_not_require_arbitrary_ula_arrival(self):
        value=self.run_samples([self.stable]);self.assertEqual(self.reads,1)
        self.assertEqual(value['addresses'],self.stable['addresses'])

    def test_permanent_or_foreign_bad_flags_never_wait(self):
        for fault in ('temporary','dadfailed','deprecated','secondary','foreign-ll','foreign-ula','bad-life','bad-flags-type','bad-tentative-type'):
            value=self.with_ula(True);address=value['addresses'][1]['addr_info'][-1]
            if fault in ('temporary','dadfailed','deprecated','secondary'):address[fault]=True
            elif fault=='foreign-ll':address.update(local='fe80::1234',scope='link')
            elif fault=='foreign-ula':address['local']='fd12:3456:789a::1234'
            elif fault=='bad-life':address['preferred_life_time']=101
            elif fault=='bad-flags-type':address['flags']='tentative'
            else:address['tentative']='true'
            with self.subTest(fault=fault),self.assertRaises(ValueError):self.run_samples([value,self.stable])
            self.assertEqual(self.reads,1);self.assertEqual(self.sleeps,[])

    def test_pending_does_not_mask_other_mac_ipv4_route_or_pid_failure(self):
        for fault in ('mac','ip','route','pid'):
            value=copy.deepcopy(self.stable);value['addresses'][1]['addr_info'][-1]['tentative']=True
            if fault=='mac':value['links'][1]['address']='02:42:39:00:00:02'
            elif fault=='ip':value['addresses'][1]['addr_info'][0]['local']='10.10.0.101'
            elif fault=='route':value['routes'][0]['gateway']='10.10.0.2'
            else:value['pids']=[123]
            with self.subTest(fault=fault),self.assertRaises(ValueError):self.run_samples([value,self.stable])
            self.assertEqual(self.reads,1);self.assertEqual(self.sleeps,[])

    def test_pending_then_permanent_bad_stops_at_second_sample(self):
        pending=copy.deepcopy(self.stable);pending['addresses'][1]['addr_info'][-1]['tentative']=True
        bad=copy.deepcopy(pending);bad['addresses'][1]['addr_info'][-1]['dadfailed']=True
        with self.assertRaises(ValueError):self.run_samples([pending,bad,self.stable])
        self.assertEqual(self.reads,2)

    def test_namespace_replacement_after_pending_never_accepts(self):
        pending=copy.deepcopy(self.stable);pending['addresses'][1]['addr_info'][-1]['tentative']=True
        changed=copy.deepcopy(self.stable);changed['namespace']['ino']+=1
        with self.assertRaisesRegex(ValueError,'namespace changed'):self.run_samples([pending,changed])

    def test_window_sample_bound_and_overrun_during_read_are_explicit(self):
        pending=copy.deepcopy(self.stable);pending['addresses'][1]['addr_info'][-1]['tentative']=True
        with self.assertRaises(TimeoutError):self.run_samples([pending],deadline=.3)
        self.assertLessEqual(self.reads,2)
        with self.assertRaisesRegex(TimeoutError,'sample bound'):self.run_samples([pending],frozen=True)
        self.assertEqual(self.reads,51)
        with self.assertRaisesRegex(TimeoutError,'after sample'):
            self.run_samples([self.stable],deadline=1,on_read=lambda obj:setattr(obj,'now',2))
        self.assertFalse(self.record['complete'])

    def test_marker_guard_failure_and_reader_deadline_restoration(self):
        obj=clients.ReadyRetirementIO.__new__(clients.ReadyRetirementIO)
        obj.deadline=100.;obj.reader=SimpleNamespace(deadline=100.);obj.ra_context=self.context;obj.report={}
        obj.guard=lambda:None;calls=[]
        def marker(identity,pin):
            calls.append(pin);self.assertLessEqual(obj.reader.deadline,10.)
            if len(calls)==2:raise ValueError('owned marker replaced')
        obj.marker=marker;obj.client_sample=lambda *unused:copy.deepcopy(self.stable)
        with patch('time.monotonic',return_value=0),self.assertRaisesRegex(ValueError,'marker replaced'):
            obj.settled_created_client(self.identity,{},dict(pin='same'))
        self.assertEqual(obj.reader.deadline,100.);self.assertFalse(obj.report['ownedClientSettling'][0]['complete'])

    def test_normal_recreation_consumes_shared_post_owned_create_helper(self):
        obj=clients.ReadyRetirementIO.__new__(clients.ReadyRetirementIO)
        obj.directory=pathlib.Path('/unused/private-fixture-model');obj.lan=LAN
        obj.marker_body=lambda p:(json.dumps(dict(identity=self.identity,state='ready')).encode(),dict(pin=1))
        obj.host=lambda *a:json.dumps([dict(ifindex=3)]).encode()
        obj.bridge=SimpleNamespace(link_stamp=lambda row:row);calls=[]
        obj.settled_created_client=lambda *args:calls.append(args)
        with patch('os.path.lexists',return_value=False),patch.object(clients,'link',return_value=None),patch.object(clients,'ensure_client',return_value=self.identity) as create:
            obj.recreate(self.identity)
        create.assert_called_once();self.assertEqual(calls,[(self.identity,dict(links={self.identity['veth']:dict(ifindex=3)}),dict(pin=1))])


def fixture():
    rows = [{'mac':'02:42:39:00:%02x:%02x' % (i//256,i%256),
             'ip':str(ipaddress.IPv4Address('10.10.0.100')+i-1)} for i in range(1,1001)]
    markers = {}
    for row in rows:
        identity = clients.client_identity(row, LAN)
        markers[identity['namespace']] = dict(identity=identity, state='ready')
    for i in (1,2,3):
        markers['bmr-s5l%d' % i] = dict(identity=dict(bridge='bmr-s5l%d' % i,
            uplink='bmr-s5u%d' % i,downlink='bmr-s5d%d' % i),state='ready')
    fresh = copy.deepcopy(rows)
    fresh[0]['ip'],fresh[1]['ip'] = fresh[1]['ip'],fresh[0]['ip']
    return markers,fresh


def native_rows(identity,index=2):
    namespace=dict(dev=1,ino=100+identity['index'],uid=0,gid=0,mode=0o100444)
    links=[dict(ifname='lo',ifindex=1,flags=['UP']),
           dict(ifname='eth0',ifindex=index,link_index=10000+identity['index'],address=identity['mac'],
                flags=['UP'],linkinfo=dict(info_kind='veth'))]
    addresses=[dict(ifname='lo',addr_info=[dict(family='inet',local='127.0.0.1',prefixlen=8)]),
               dict(ifname='eth0',addr_info=[dict(family='inet',local=identity['ip'],prefixlen=21)])]
    network=str(ipaddress.ip_interface(identity['ip']+'/21').network)
    routes=[dict(dst='default',gateway=identity['gateway'],dev='eth0'),
            dict(dst=network,dev='eth0',protocol='kernel',prefsrc=identity['ip'])]
    return namespace,links,addresses,routes,[],[]


class ModelIO:
    """In-memory HOST lifecycle only, no syscall/network/guest acceptance."""
    def __init__(self):
        self.lan=LAN;self.context=dict(target='bm-scale-s500:127.0.0.1:2222',source='sealed-model')
        self.values,self.fresh=fixture();self.events=[];self.fault=None
        self.identities={i:self.values['bmr-s5c%04d' % i]['identity'] for i in range(1,1001)}
        self.live={i:native_rows(v) for i,v in self.identities.items()}
        self.pins={n:dict(sha256=str(i),inode=30000+i) for i,n in enumerate(sorted(self.values))}
        self.links={};self.ports={'bmr-lan':['bmr-tap0','bmr-s5u1','bmr-s5u2','bmr-s5u3']}
        for i in (1,2,3):
            bridge='bmr-s5l%d' % i;self.ports[bridge]=['bmr-s5d%d' % i]
            for name in (bridge,'bmr-s5u%d' % i,'bmr-s5d%d' % i):
                self.links[name]=dict(ifindex=len(self.links)+1)
        self.links['bmr-lan']=dict(ifindex=90);self.links['bmr-tap0']=dict(ifindex=91)
        for i,v in self.identities.items():
            self.links[v['veth']]=dict(ifindex=10000+i)
            self.ports[v['bridge']].append(v['veth'])
        self.ports={k:sorted(v) for k,v in self.ports.items()}

    def guard(self):
        if self.fault=='guard':raise ValueError('source/lease drift')
    def before_write(self):
        self.guard();self.events.append('pre-write')
    def markers(self):return copy.deepcopy(self.values),copy.deepcopy(self.pins)
    def tree(self,markers,old):return copy.deepcopy(dict(links=self.links,ports=self.ports))
    def tree_remaining(self,before,absent):
        value=self.tree(None,None)
        if self.fault=='leaf':value['links']['bmr-s5l1']['ifindex']=999
        return value
    def exact_old_tree(self,before,absent,old):
        clients.retirement_protected_tree(self.tree_remaining(before,absent),before['tree'],absent)
    def marker(self,old,pin):
        clients._retirement_need(self.pins.get(old['namespace'])==pin and
            self.values.get(old['namespace'])==dict(identity=old,state='ready'),'model marker drift')
    def client(self,old,tree):
        return clients.retirement_client_value(old,*copy.deepcopy(self.live[old['index']]))
    def delete(self,old):
        self.events.append(('delete',old['index']))
        del self.live[old['index']];del self.links[old['veth']]
        self.ports[old['bridge']].remove(old['veth'])
        if self.fault=='after-delete':raise OSError('owned delete return uncertain')
    def wait_removed(self,old,host_index):
        self.events.append(('wait',old['index'],host_index))
        if self.fault=='wait':raise ValueError('client removal did not finish within bounded wait')
        if self.fault=='marker-race':self.pins[old['namespace']]['inode']+=1
    def archive(self,old,pin):
        self.marker(old,pin)
        clients._retirement_need(old['index'] not in self.live,'archive requires absence')
        self.events.append(('archive',old['index']))
        del self.values[old['namespace']];del self.pins[old['namespace']]
        return dict(preserved=True,oldBody=dict(identity=old,state='ready'))
    def recreate(self,new):
        # A one-by-one retire/recreate implementation fails this independent
        # address collision oracle for the two-client DHCP permutation.
        clients._retirement_need(all(r[2][1]['addr_info'][0]['local']!=new['ip'] for r in self.live.values()),
                                 'old namespace still owns fresh IP')
        self.events.append(('recreate',new['index']))
        self.values[new['namespace']]=dict(identity=new,state='ready')
        self.pins[new['namespace']]=dict(sha256='fresh',inode=40000+new['index'])
        self.live[new['index']]=native_rows(new)
        self.links[new['veth']]=dict(ifindex=20000+new['index'])
        self.ports[new['bridge']].append(new['veth']);self.ports[new['bridge']].sort()


class RetirementIdentityTests(unittest.TestCase):
    def test_full_scope_and_exact_ip_only_delta(self):
        markers,fresh=fixture();p=clients.retirement_identities(markers,fresh,LAN)
        self.assertEqual(p['affected'],[1,2]);self.assertEqual(len(p['old']),1000)
        self.assertEqual(p['old'][1]['ip'],p['fresh'][2]['ip'])

    def test_missing_extra_and_boundary_marker_are_preserved_and_refused(self):
        markers,fresh=fixture()
        for fault in ('missing','extra','boundary'):
            value=copy.deepcopy(markers)
            if fault=='missing':value.pop('bmr-s5c0883')
            elif fault=='extra':value['foreign.json']={}
            else:value['bmr-s5c1001']=dict(identity={'foreign':'boundary'},state='ready')
            original=copy.deepcopy(value)
            with self.subTest(fault=fault),self.assertRaises(ValueError):clients.retirement_identities(value,fresh,LAN)
            self.assertEqual(value,original)

    def test_unknown_incomplete_schema_type_and_original_identity_refuse(self):
        markers,fresh=fixture()
        for key,value in [('schema',True),('index',2),('mac','02:42:39:00:00:02'),
                          ('namespace','other'),('prefix',True),('gateway','10.10.0.2')]:
            changed=copy.deepcopy(markers);changed['bmr-s5c0001']['identity'][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):clients.retirement_identities(changed,fresh,LAN)
        for state in ('creating','deleting',None):
            changed=copy.deepcopy(markers);changed['bmr-s5c0001']['state']=state
            with self.subTest(state=state),self.assertRaises(ValueError):clients.retirement_identities(changed,fresh,LAN)

    def test_duplicate_old_or_fresh_ip_mac_and_wrong_leaf_refuse(self):
        markers,fresh=fixture()
        for fault in ('old-ip','fresh-ip','fresh-mac','leaf'):
            m,f=copy.deepcopy(markers),copy.deepcopy(fresh)
            if fault=='old-ip':m['bmr-s5c0002']['identity']['ip']=m['bmr-s5c0001']['identity']['ip']
            elif fault=='fresh-ip':f[1]['ip']=f[0]['ip']
            elif fault=='fresh-mac':f[1]['mac']=f[0]['mac']
            else:m['bmr-s5l1']['identity']['uplink']='foreign'
            with self.subTest(fault=fault),self.assertRaises(ValueError):clients.retirement_identities(m,f,LAN)


class RetirementKernelPredicateTests(unittest.TestCase):
    def setUp(self):
        self.identity=clients.client_identity(dict(mac='02:42:39:00:03:73',ip='10.10.2.56'),LAN)
        self.rows=native_rows(self.identity)
    def test_complete_old_native_tuple_is_retained(self):
        value=clients.retirement_client_value(self.identity,*self.rows)
        self.assertEqual(value['addresses'],self.rows[2]);self.assertEqual(value['routes'],self.rows[3])
        self.assertEqual(value['namespace']['ino'],983)

    def test_owner_namespace_type_extra_link_mac_and_up_refuse(self):
        for fault in ('uid','inode','type','extra','mac','down'):
            rows=copy.deepcopy(self.rows)
            if fault=='uid':rows[0]['uid']=1000
            elif fault=='inode':rows[0]['ino']=True
            elif fault=='type':rows[0]['mode']='regular'
            elif fault=='extra':rows[1].append(dict(ifname='foreign',ifindex=3))
            elif fault=='mac':rows[1][1]['address']='02:42:39:00:03:74'
            else:rows[1][1]['flags']=[]
            with self.subTest(fault=fault),self.assertRaises(ValueError):clients.retirement_client_value(self.identity,*rows)

    def test_full_original_ip_route_and_no_process_requirements(self):
        for fault in ('ip','extra-ip','default','extra-route','pid'):
            rows=copy.deepcopy(self.rows)
            if fault=='ip':rows[2][1]['addr_info'][0]['local']='10.10.3.138'
            elif fault=='extra-ip':rows[2][1]['addr_info'].append(dict(family='inet',local='10.10.0.200',prefixlen=21))
            elif fault=='default':rows[3][0]['gateway']='10.10.0.2'
            elif fault=='extra-route':rows[3].append(dict(dst='1.1.1.0/24',dev='eth0',protocol='static'))
            else:rows[4].append(123)
            with self.subTest(fault=fault),self.assertRaises(ValueError):clients.retirement_client_value(self.identity,*rows)

    def test_duplicate_routes_or_unknown_forwarding_extension_refuse(self):
        for fault in ('duplicate','multipath'):
            rows=copy.deepcopy(self.rows)
            if fault=='duplicate':rows[3].append(copy.deepcopy(rows[3][0]))
            else:rows[3][0]['nexthops']=[dict(gateway='10.10.0.2')]
            with self.subTest(fault=fault),self.assertRaises(ValueError):clients.retirement_client_value(self.identity,*rows)

    def test_full_leaf_membership_and_ifindex_drift_refuse(self):
        baseline=dict(links={'leaf':{'ifindex':1},'owned':{'ifindex':2}},ports={'leaf':['owned']})
        clients.retirement_protected_tree(dict(links={'leaf':{'ifindex':1}},ports={'leaf':[]}),baseline,{'owned'})
        for current in (dict(links={'leaf':{'ifindex':3}},ports={'leaf':[]}),
                        dict(links={'leaf':{'ifindex':1},'foreign':{}},ports={'leaf':['foreign']})):
            with self.subTest(current=current),self.assertRaises(ValueError):clients.retirement_protected_tree(current,baseline,{'owned'})

    def test_complete_ipv6_kernel_routes_and_foreign_routing_refusal(self):
        rows=copy.deepcopy(self.rows)
        rows[2][0]['addr_info'].append(dict(family='inet6',local='::1',prefixlen=128))
        rows[2][1]['addr_info'].append(dict(family='inet6',local='fe80::42:39ff:fe00:373',prefixlen=64))
        valid=[dict(dst='::1',dev='lo',protocol='kernel'),
               dict(dst='fe80::/64',dev='eth0',protocol='kernel'),
               dict(dst='fe80::42:39ff:fe00:373',dev='eth0',protocol='kernel',type='local',table='local'),
               dict(dst='ff00::/8',dev='eth0',protocol='kernel',type='multicast',table='local')]
        rows[5].extend(valid)
        value=clients.retirement_client_value(self.identity,*rows)
        self.assertEqual(value['ipv6Routes'],valid)
        for fault in ('default','static','foreign','duplicate','gateway'):
            changed=copy.deepcopy(rows)
            if fault=='default':changed[5].append(dict(dst='default',dev='eth0',protocol='kernel'))
            elif fault=='static':changed[5][0]['protocol']='static'
            elif fault=='foreign':changed[5].append(dict(dst='2001:db8::/64',dev='eth0',protocol='kernel'))
            elif fault=='duplicate':changed[5].append(copy.deepcopy(changed[5][0]))
            else:changed[5][0]['gateway']='fe80::1'
            with self.subTest(fault=fault),self.assertRaises(ValueError):
                clients.retirement_client_value(self.identity,*changed)

    def test_production_remote_binds_real_decision_api_and_preserves_refusals(self):
        import decision_session as ds
        signature=inspect.signature(ds.bounded_command)
        calls=[]
        def invoke(argv,**kwargs):
            signature.bind(argv,**kwargs)  # real consumed API, not a permissive fake
            self.assertNotIn('stdout_path',kwargs);self.assertNotIn('stderr_path',kwargs)
            self.assertEqual(kwargs['label'],'guest-0001-probe')
            self.assertEqual(kwargs['out_dir'],pathlib.Path('owned-fixture-out'))
            self.assertTrue(argv[-1].startswith('umask 077; ulimit -t 20 && ulimit -v 65536 && exec '))
            calls.append(kwargs)
            record=kwargs['record']
            record.update(state='finished',exit=0,cleanup=dict(stopped=True,errors=[],pendingPid=None),
                remoteSystemReturns=[0],remoteDescendantsUnknown=False,
                stdout=dict(truncated=False),stderr=dict(truncated=False))
            if fault=='cleanup':record['cleanup']['errors']=['unclosed']
            if fault=='truncated':record['stdout']['truncated']=True
            return dict(stdout=b'actual fixture body',stderr=b'wrong marker\n' if fault=='marker' else b'bm-decision-command rc=0\n',record=record)
        for fault in ('none','cleanup','truncated','marker'):
            io=clients.ReadyRetirementIO.__new__(clients.ReadyRetirementIO)
            io.guard=lambda:None;io.counter=0;io.out=pathlib.Path('owned-fixture-out')
            io.report={};io.guest_bytes=0;io.deadline=time.monotonic()+30;io.vm=SimpleNamespace(ssh=['fixture-ssh'])
            with self.subTest(fault=fault),patch.object(ds,'bounded_command',side_effect=invoke):
                if fault=='none':self.assertEqual(io.remote('probe',['/bin/echo','fixture']),b'actual fixture body')
                else:
                    with self.assertRaises(ValueError):io.remote('probe',['/bin/echo','fixture'])
        self.assertEqual(len(calls),4)


class RetirementLifecycleTests(unittest.TestCase):
    def prepare(self):
        io=ModelIO();return io,clients.prepare_ready_retirement(io,io.fresh)
    def test_failure_first_command_preserves_actual_records_and_final_cleanup(self):
        command=dict(label='census',state='finished',exit=None,
            error='OSError: external SSH leaf refused',cleanup=dict(stopped=True,errors=[],pendingPid=None))
        reader=SimpleNamespace(records=[],tools={'ip':{'sha256':'retained'}},child=None,
                               cleanup_child=lambda:dict(exit=None))
        io=SimpleNamespace(reader=reader,report={'boundedGuestCommands':[command]})
        original=OSError('first command failed');saved=[]
        value=clients.retirement_closing(io,original,lambda:None,lambda payload:saved.append(copy.deepcopy(payload)))
        self.assertEqual(saved[0]['boundedGuestCommands'],[command]);self.assertEqual(saved[0]['hostCommands'],[])
        self.assertEqual(value['cleanup'],dict(attempted=True,outcome=dict(exit=None),ownedChildRemaining=False))
        self.assertEqual(saved[0]['actualSourceClosing'],dict(attempted=True,equal=True))
        self.assertFalse(saved[0]['complete']);self.assertIn('first command failed',saved[0]['error'])

    def test_partial_action_cleanup_source_and_publication_failures_keep_primary(self):
        native=dict(label='retire-0001',exit=None,timedOut=True,childCleanupPending=True)
        reader=SimpleNamespace(records=[native],tools={},child=object(),
            cleanup_child=lambda:dict(pid=123,exit=None,childCleanupPending=True,cleanupErrors=['wait failed']))
        io=SimpleNamespace(reader=reader,report={'boundedGuestCommands':[]})
        original=RuntimeError('owned delete uncertain');saved=[]
        def source():raise ValueError('closing source body changed')
        def publish(payload):saved.append(copy.deepcopy(payload));raise OSError('secondary receipt publication')
        clients.retirement_closing(io,original,source,publish)
        self.assertEqual(saved[0]['hostCommands'],[native])
        self.assertTrue(saved[0]['actualFinalHostCleanup']['ownedChildRemaining'])
        self.assertIsNone(saved[0]['actualSourceClosing']['equal'])
        self.assertIn('closing source body changed',saved[0]['actualSourceClosing']['error'])
        self.assertEqual(str(original),'owned delete uncertain')
        self.assertTrue(any('closing uncertainty' in note for note in original.__notes__))
        self.assertTrue(any('publication' in note for note in original.__notes__))
    def test_actual_json_plan_roundtrip_and_malformed_key_domains(self):
        io,plan=self.prepare()
        loaded=json.loads(json.dumps(plan))
        report=clients.execute_ready_retirement(io,io.fresh,loaded,lambda r:None)
        self.assertTrue(report['complete']);self.assertEqual(report['retired'],[1,2])
        for fault in ('missing','mixed','bool','extra'):
            io,plan=self.prepare();loaded=json.loads(json.dumps(plan))
            table=loaded['identities']['old']
            if fault=='missing':table.pop('883')
            elif fault=='mixed':table[883]=table.pop('883')
            elif fault=='bool':table[True]=table.pop('1')
            else:table['1001']=copy.deepcopy(table['1000'])
            with self.subTest(fault=fault),self.assertRaises(ValueError):
                clients.execute_ready_retirement(io,io.fresh,loaded,lambda r:None)
            self.assertFalse(any(isinstance(e,tuple) and e[0]=='delete' for e in io.events))
    def test_cross_client_ip_swap_retires_all_before_any_fresh_create(self):
        io,plan=self.prepare();saved=[]
        report=clients.execute_ready_retirement(io,io.fresh,plan,lambda r:saved.append(copy.deepcopy(r)))
        self.assertTrue(report['complete']);self.assertEqual(report['retired'],[1,2]);self.assertEqual(report['recreated'],[1,2])
        events=[e for e in io.events if isinstance(e,tuple)]
        self.assertLess(max(i for i,e in enumerate(events) if e[0]=='archive'),
                        min(i for i,e in enumerate(events) if e[0]=='recreate'))
        self.assertEqual(report['after']['identities']['affected'],[])

    def test_unaffected_clients_and_leaf_native_pins_survive(self):
        io,plan=self.prepare();before=copy.deepcopy(io.values);pins=copy.deepcopy(io.pins)
        report=clients.execute_ready_retirement(io,io.fresh,plan,lambda r:None)
        for name in before:
            if name not in ('bmr-s5c0001','bmr-s5c0002'):
                self.assertEqual(io.values[name],before[name]);self.assertEqual(io.pins[name],pins[name])
        self.assertFalse(report['guestProductWrites']);self.assertFalse(report['recoveryAttempted'])

    def test_pinned_plan_current_marker_and_target_context_drift_stop_zero_writes(self):
        for fault in ('context','pin','body'):
            io,plan=self.prepare()
            if fault=='context':io.context['target']='bm-upgrade-acceptance:127.0.0.1:2223'
            elif fault=='pin':io.pins['bmr-s5c0883']['inode']+=1
            else:io.values['bmr-s5c0883']['state']='creating'
            with self.subTest(fault=fault),self.assertRaises(ValueError):
                clients.execute_ready_retirement(io,io.fresh,plan,lambda r:None)
            self.assertFalse(any(isinstance(e,tuple) and e[0]=='delete' for e in io.events))

    def test_current_leaf_or_source_guard_drift_stop_before_first_delete(self):
        for fault in ('leaf','guard'):
            io,plan=self.prepare();io.fault=fault
            with self.subTest(fault=fault),self.assertRaises(ValueError):
                clients.execute_ready_retirement(io,io.fresh,plan,lambda r:None)
            self.assertFalse(any(isinstance(e,tuple) and e[0]=='delete' for e in io.events))

    def test_delete_uncertainty_keeps_intent_no_archive_or_recreate(self):
        io,plan=self.prepare();io.fault='after-delete';saved=[]
        with self.assertRaisesRegex(OSError,'uncertain'):
            clients.execute_ready_retirement(io,io.fresh,plan,lambda r:saved.append(copy.deepcopy(r)))
        self.assertEqual(saved[-1]['actions'][0]['state'],'delete-intent')
        self.assertFalse(saved[-1]['complete']);self.assertIn('OSError',saved[-1]['error'])
        self.assertFalse(any(isinstance(e,tuple) and e[0] in ('archive','recreate') for e in io.events))

    def test_bounded_absence_failure_preserves_old_marker_without_adoption(self):
        io,plan=self.prepare();io.fault='wait';saved=[]
        with self.assertRaisesRegex(ValueError,'bounded wait'):
            clients.execute_ready_retirement(io,io.fresh,plan,lambda r:saved.append(copy.deepcopy(r)))
        self.assertEqual(saved[-1]['actions'][0]['state'],'delete-returned')
        self.assertIn('bmr-s5c0001',io.values)
        self.assertFalse(any(isinstance(e,tuple) and e[0]=='recreate' for e in io.events))

    def test_marker_race_after_absence_does_not_archive_or_overwrite(self):
        io,plan=self.prepare();io.fault='marker-race';saved=[]
        with self.assertRaisesRegex(ValueError,'marker drift'):
            clients.execute_ready_retirement(io,io.fresh,plan,lambda r:saved.append(copy.deepcopy(r)))
        self.assertEqual(saved[-1]['actions'][0]['state'],'absence-proved')
        self.assertIn('bmr-s5c0001',io.values);self.assertEqual(io.values['bmr-s5c0001']['identity']['ip'],plan['identities']['old'][1]['ip'])

    def test_first_exception_survives_failed_error_publication(self):
        io,plan=self.prepare();io.fault='after-delete';calls=[0]
        def save(report):
            calls[0]+=1
            if 'error' in report:raise OSError('secondary publication failure')
        with self.assertRaisesRegex(OSError,'owned delete return uncertain') as caught:
            clients.execute_ready_retirement(io,io.fresh,plan,save)
        self.assertTrue(any('publication' in n for n in caught.exception.__notes__))

    def test_no_drift_plan_has_no_namespace_mutation(self):
        io=ModelIO();io.fresh=[dict(mac=r['identity']['mac'],ip=r['identity']['ip'])
            for name,r in sorted(io.values.items()) if name.startswith('bmr-s5c')]
        plan=clients.prepare_ready_retirement(io,io.fresh)
        report=clients.execute_ready_retirement(io,io.fresh,plan,lambda r:None)
        self.assertTrue(report['complete']);self.assertEqual(report['retired'],[])
        self.assertFalse(any(isinstance(e,tuple) for e in io.events))



def ra_fixture():
    status=dict(up=True,pending=False,available=True,device='br-lan',l3_device='br-lan',proto='static',
        **{'ipv4-address':[{'address':'10.10.0.1','mask':21}], 'ipv6-address':[], 'ipv6-prefix':[],
           'ipv6-prefix-assignment':[{'address':'fd42:1234:5678::','mask':60,
                                    'local-address':{'address':'fd42:1234:5678::1','mask':60}}]})
    config=dict(ulaPrefix='fd42:1234:5678::/48',lanDevice='br-lan',lanAddress='10.10.0.1',
        lanNetmask='255.255.248.0',ip6assign='60',ip6hint=None,ip6class=None,dhcpInterface='lan',
        ra='server',raSlaac='1',dhcpv6='server',raFlags=['managed-config','other-config'])
    routes=('fd42:1234:5678::/64 dev br-lan  metric 1024 \n'
            'fe80::/64 dev br-lan  metric 256 \n'
            'anycast fd42:1234:5678:: dev br-lan table local  metric 0 \n'
            'local fd42:1234:5678::1 dev br-lan table local  metric 0 \n'
            'anycast fe80:: dev br-lan table local  metric 0 \n'
            'local fe80::5054:ff:fe50:1 dev br-lan table local  metric 0 \n'
            'multicast ff00::/8 dev br-lan table local  metric 256 \n')
    return status,config,routes,'owned-same-boot',[{'path':'etc/config/network','sha256':'n'},
                                               {'path':'etc/config/dhcp','sha256':'d'}]


def ula_rows(identity, context):
    rows=list(copy.deepcopy(native_rows(identity)))
    address=clients.retirement_eui64(identity['mac'],context['prefix'])
    rows[2][1]['addr_info'].append(dict(family='inet6',local=address,prefixlen=64,scope='global',
        dynamic=True,mngtmpaddr=True,valid_life_time=5328,preferred_life_time=2628))
    rows[5].extend([dict(dst=context['prefix'],dev='eth0',protocol='kernel',metric=256,flags=[],expires=5327,pref='medium'),
        dict(type='local',dst=address,dev='eth0',table='local',protocol='kernel',metric=0,flags=[],pref='medium')])
    return rows


class RetirementIPv6CompatibilityTests(unittest.TestCase):
    def setUp(self):
        self.context=clients.retirement_ra_context(*ra_fixture())
        self.identity=clients.client_identity(dict(mac='02:42:39:00:00:01',ip='10.10.1.46'),LAN)
        self.rows=ula_rows(self.identity,self.context)

    def value(self,rows=None):
        return clients.retirement_client_value(self.identity,*(rows or self.rows),ipv6_context=self.context)

    def test_assigned60_requires_exact_observed64_current_ra_route(self):
        self.assertEqual(self.context['assignedPrefix'],'fd42:1234:5678::/60')
        self.assertEqual(self.context['prefix'],'fd42:1234:5678::/64')
        for fault in ('no-route','other64','route60','duplicate','default','no-LF','wrong-LAN','mask-bool','ra-off','SLAAC-off'):
            args=list(copy.deepcopy(ra_fixture()))
            if fault=='no-route':args[2]='\n'.join(args[2].splitlines()[1:])+'\n'
            elif fault=='other64':args[2]=args[2].replace('fd42:1234:5678::/64','fd42:1234:5678:1::/64')
            elif fault=='route60':args[2]=args[2].replace('fd42:1234:5678::/64','fd42:1234:5678::/60')
            elif fault=='duplicate':args[2]+=args[2].splitlines()[0]+'\n'
            elif fault=='default':args[2]+='default dev br-lan metric 1024\n'
            elif fault=='no-LF':args[2]=args[2][:-1]
            elif fault=='wrong-LAN':args[0]['l3_device']='foreign'
            elif fault=='mask-bool':args[0]['ipv6-prefix-assignment'][0]['mask']=True
            elif fault=='ra-off':args[1]['ra']='disabled'
            else:args[1]['raSlaac']='0'
            with self.subTest(fault=fault),self.assertRaises(ValueError):clients.retirement_ra_context(*args)

    def test_dynamic_eui64_positive_raw_retained_and_zero_global_is_valid(self):
        value=self.value()
        self.assertEqual(value['addresses'],self.rows[2]);self.assertEqual(value['ipv6Routes'],self.rows[5])
        self.assertEqual(value['addresses'][1]['addr_info'][1]['local'],'fd42:1234:5678:0:42:39ff:fe00:1')
        empty=clients.retirement_client_value(self.identity,*native_rows(self.identity),ipv6_context=self.context)
        self.assertEqual(empty['ipv6Routes'],[])
        with self.assertRaises(ValueError):clients.retirement_client_value(self.identity,*self.rows)

    def test_foreign_static_duplicate_flags_lifetimes_and_routing_refuse(self):
        for fault in ('foreign','wrong-eui64','static','scope','temporary','tentative','dadfailed','deprecated','duplicate',
                      'valid-bool','valid-zero','preferred-too-long','forever','no-connected','expiry-bool','expiry-zero',
                      'default','static-route','gateway','foreign-route'):
            rows=copy.deepcopy(self.rows);a=rows[2][1]['addr_info'][1]
            if fault=='foreign':a['local']='fd42:1234:5678:1:42:39ff:fe00:1'
            elif fault=='wrong-eui64':a['local']='fd42:1234:5678::2'
            elif fault=='static':a['dynamic']=False
            elif fault=='scope':a['scope']='link'
            elif fault in ('temporary','tentative','dadfailed','deprecated'):a[fault]=True
            elif fault=='duplicate':rows[2][1]['addr_info'].append(copy.deepcopy(a))
            elif fault=='valid-bool':a['valid_life_time']=True
            elif fault=='valid-zero':a['valid_life_time']=0
            elif fault=='preferred-too-long':a['preferred_life_time']=6000
            elif fault=='forever':a['valid_life_time']=0xffffffff
            elif fault=='no-connected':rows[5].pop(0)
            elif fault=='expiry-bool':rows[5][0]['expires']=True
            elif fault=='expiry-zero':rows[5][0]['expires']=0
            elif fault=='default':rows[5].append(dict(dst='default',dev='eth0',protocol='kernel'))
            elif fault=='static-route':rows[5][0]['protocol']='static'
            elif fault=='gateway':rows[5][0]['gateway']='fe80::1'
            else:rows[5].append(dict(dst='fd99::/64',dev='eth0',protocol='kernel'))
            with self.subTest(fault=fault),self.assertRaises(ValueError):self.value(rows)

    def test_only_validated_countdowns_project_identity_and_membership_do_not(self):
        first=self.value();saved=copy.deepcopy(first)
        for delta in (-20,100):
            rows=copy.deepcopy(self.rows)
            for key in ('valid_life_time','preferred_life_time'):rows[2][1]['addr_info'][1][key]+=delta
            rows[5][0]['expires']+=delta
            self.assertTrue(clients.retirement_client_equal(first,self.value(rows)))
        self.assertEqual(first,saved)
        for fault in ('inode','extra-field','ULA-disappeared','route-order','context'):
            changed=copy.deepcopy(first)
            if fault=='inode':changed['namespace']['ino']+=1
            elif fault=='extra-field':changed['addresses'][1]['addr_info'][1]['foreign']=True
            elif fault=='ULA-disappeared':changed['addresses'][1]['addr_info'].pop();changed['ipv6Routes']=[]
            elif fault=='route-order':changed['ipv6Routes'].reverse()
            else:changed['ipv6Context']['routerAddress']='fd42:1234:5678::2'
            with self.subTest(fault=fault):self.assertFalse(clients.retirement_client_equal(first,changed))
        invalid=copy.deepcopy(first);invalid['ipv6Routes'][0]['expires']=True
        with self.assertRaises(ValueError):clients.retirement_client_equal(first,invalid)

    def test_full_plan_uses_client_projection_only_and_keeps_raw_snapshots(self):
        io=ModelIO();plan=clients.prepare_ready_retirement(io,io.fresh)
        plan['clients'][1]=self.value();later=copy.deepcopy(plan)
        later['clients'][1]['addresses'][1]['addr_info'][1]['valid_life_time']-=1
        later['clients'][1]['addresses'][1]['addr_info'][1]['preferred_life_time']-=1
        later['clients'][1]['ipv6Routes'][0]['expires']-=1
        self.assertTrue(clients.retirement_plan_equal(plan,later))
        self.assertNotEqual(plan['clients'][1],later['clients'][1])
        for key in ('context','markerPins','tree'):
            wrong=copy.deepcopy(later);wrong[key]['foreign']='changed'
            with self.subTest(key=key):self.assertFalse(clients.retirement_plan_equal(plan,wrong))

    def test_production_ra_context_calls_real_census_parser_and_fresh_fences(self):
        import sampled_ubusd_queue as queue
        import test_sampled_ubusd_queue as queue_fixtures
        status,config,routes,_,_=ra_fixture()
        original=queue_fixtures.census();original['hostname']='bm-scale-s500'
        self.assertEqual(queue.census_value(json.dumps(original).encode(),'bm-scale-s500'),original)
        for fault in ('none','opening-boot','closing-boot','closing-config','closing-daemon'):
            events=[];io=clients.ReadyRetirementIO.__new__(clients.ReadyRetirementIO)
            io.profile={'name':'bm-scale-s500'}
            io.opening={'bootId':original['bootId'],'configs':copy.deepcopy(original['configs'])}
            def remote(label,argv,data=b'',**kwargs):
                inspect.signature(clients.ReadyRetirementIO.remote).bind(io,label,argv,data,**kwargs)
                events.append(label)
                if label in ('LAN-RA-census-opening','LAN-RA-census-closing'):
                    self.assertEqual(argv,['/usr/bin/ucode','--','-','bm-scale-s500',queue.UBUSD_SHA256])
                    self.assertEqual(data,queue.CENSUS.encode())
                    value=copy.deepcopy(original)
                    if fault=='opening-boot' and label.endswith('opening'):value['bootId']='99999999-2222-3333-4444-555555555555'
                    if label.endswith('closing'):
                        if fault=='closing-boot':value['bootId']='99999999-2222-3333-4444-555555555555'
                        elif fault=='closing-config':value['configs'][0]['sha256']='f'*64
                        elif fault=='closing-daemon':value['ubusd']['startTicks']='12345'
                    return json.dumps(value).encode()
                if label=='LAN-RA-configuration':
                    self.assertEqual(argv,['/usr/bin/ucode','--','-'])
                    self.assertEqual(data,clients.RETIREMENT_RA_CONFIG.encode())
                    return json.dumps(config).encode()
                self.assertEqual(label,'LAN-RA-full-IPv6-routes')
                self.assertEqual(argv,['/bin/sh','-c','ip -6 route show table all'])
                return routes.encode()
            def call(label,obj,method='info',args=None):
                inspect.signature(clients.ReadyRetirementIO.call).bind(io,label,obj,method,args)
                self.assertEqual((label,obj,method),('LAN-RA-runtime','network.interface.lan','status'))
                return copy.deepcopy(status)
            io.remote=remote;io.call=call
            with self.subTest(fault=fault):
                if fault=='none':
                    value=io.ipv6_context();self.assertEqual(value['bootId'],original['bootId'])
                    self.assertEqual(events,['LAN-RA-census-opening','LAN-RA-configuration','LAN-RA-full-IPv6-routes','LAN-RA-census-closing'])
                else:
                    with self.assertRaises(ValueError):io.ipv6_context()


class RetirementContextWireTests(unittest.TestCase):
    """Disk codec stress models; no current guest/capacity acceptance."""
    @staticmethod
    def plan(count=1000):
        io=ModelIO();plan=clients.prepare_ready_retirement(io,io.fresh)
        context=clients.retirement_ra_context(*ra_fixture())
        # Large escaped provenance exercises lossless representation, not a
        # claimed live namespace/configuration shape or capacity result.
        context['configuration']['serializerStress']='\\"\n\u03bb'*1200
        plan['context']['ipv6']=context
        for value in plan['clients'].values():value['ipv6Context']=context
        if count==1001:
            for table in (plan['clients'],plan['identities']['old'],plan['identities']['fresh']):
                table[1001]=copy.deepcopy(table[1000])
        return plan

    def test_full_1000_and_1001_representation_roundtrip_and_original_mutation_refusal(self):
        for count in (1000,1001):
            with self.subTest(count=count):
                plan=self.plan(count);before=copy.deepcopy(plan)
                raw=clients.retirement_plan_encode(plan)
                self.assertLessEqual(len(raw),8<<20)
                self.assertGreater(len(json.dumps(plan,ensure_ascii=False,separators=(',',':')).encode())+1,8<<20)
                decoded=clients.retirement_plan_decode(raw)
                self.assertEqual(decoded,json.loads(json.dumps(plan)))
                self.assertEqual(len(decoded['clients']),count);self.assertEqual(plan,before)
                if count==1001:
                    io=ModelIO();saved=[]
                    with self.assertRaisesRegex(ValueError,'exact JSON numbered plan domain'):
                        clients.execute_ready_retirement(io,io.fresh,decoded,saved.append)
                    self.assertEqual(saved,[]);self.assertEqual(io.events,[])

    def test_decoded_contexts_are_independent_and_full_equality_is_not_weakened(self):
        plan=self.plan();decoded=clients.retirement_plan_decode(clients.retirement_plan_encode(plan))
        expected=copy.deepcopy(decoded);decoded['clients']['1']['ipv6Context']['prefix']='fd99::/64'
        self.assertEqual(decoded['context'],expected['context'])
        self.assertEqual(decoded['clients']['2'],expected['clients']['2'])
        self.assertFalse(clients.retirement_plan_equal(decoded,expected))

    def test_legacy_plain_bytes_and_existing_journal_writer_paths_are_compatible(self):
        import tempfile
        io=ModelIO();plain=clients.prepare_ready_retirement(io,io.fresh)
        expected=(json.dumps(plain,ensure_ascii=False,separators=(',',':'),allow_nan=False)+'\n').encode()
        self.assertEqual(clients.retirement_plan_encode(plain),expected)
        self.assertEqual(clients.retirement_plan_decode(expected),json.loads(expected))
        # Exercise the actual atomic save_json writer, including flush/fsync/
        # replace. Force its POSIX text newline when this fixture runs on HOST.
        original_open=pathlib.Path.open
        def posix_text(path,*args,**kwargs):
            if 'b' not in (args[0] if args else kwargs.get('mode','r')):kwargs['newline']='\n'
            return original_open(path,*args,**kwargs)
        with tempfile.TemporaryDirectory() as directory,patch.object(pathlib.Path,'open',posix_text):
            journal=clients.RetirementJournal(directory)
            pin=journal.write(pathlib.Path(directory)/'plan.json',plain,8<<20)
            self.assertEqual(pathlib.Path(pin['path']).read_bytes(),expected)
            pooled=self.plan();report=dict(schema=1,phase='ready-retirement',complete=False,before=pooled,
                                          after=copy.deepcopy(pooled),actions=[])
            journal(report)
            for name in ('before','after'):
                raw=(pathlib.Path(directory)/(name+'.json')).read_bytes()
                self.assertLessEqual(len(raw),8<<20)
                self.assertEqual(clients.retirement_plan_decode(raw),json.loads(json.dumps(pooled)))
            self.assertLessEqual(journal.used,32<<20)
            self.assertEqual(set(journal.snapshots),{'before','after'})
            before=journal.used;journal.used=32<<20
            with self.assertRaisesRegex(ValueError,'bounded cumulative journal bytes'):
                journal.write(pathlib.Path(directory)/'blocked.json',{'x':1},65536)
            self.assertFalse((pathlib.Path(directory)/'blocked.json').exists())
            self.assertGreater(before,0)

    def test_exact_encoded_limit_overflow_and_expansion_bomb_before_deepcopy(self):
        plan=self.plan();base=len(clients.retirement_plan_encode(plan))
        plan['scope']+='x'*((8<<20)-base)
        raw=clients.retirement_plan_encode(plan);self.assertEqual(len(raw),8<<20)
        self.assertEqual(clients.retirement_plan_decode(raw)['scope'],plan['scope'])
        plan['scope']+='x'
        with self.assertRaisesRegex(ValueError,'bounded retirement JSON bytes'):clients.retirement_plan_encode(plan)
        bomb=self.plan();bomb['context']['ipv6']['configuration']['serializerStress']='x'*40000
        # Obtain a physically small correctly hashed wire bomb independently;
        # production encoder refuses it, so do not use the encoder as oracle.
        import hashlib
        shared=bomb['context'].pop('ipv6')
        reference=hashlib.sha256(json.dumps(shared,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()).hexdigest()
        bomb['context']['ipv6ContextRef']=reference
        for value in bomb['clients'].values():value.pop('ipv6Context');value['ipv6ContextRef']=reference
        wire=dict(schema=1,format='ready-retirement-context-pool-v1',plan=bomb,ipv6Contexts={reference:shared})
        raw=json.dumps(wire,ensure_ascii=False,separators=(',',':')).encode()+b'\n'
        self.assertLess(len(raw),8<<20)
        with patch('copy.deepcopy',side_effect=AssertionError('copy before expansion bound')) as copier:
            with self.assertRaisesRegex(ValueError,'bounded expanded retirement plan bytes'):
                clients.retirement_plan_decode(raw)
            copier.assert_not_called()

    def test_reference_pool_slot_and_duplicate_json_refusals(self):
        wire=json.loads(clients.retirement_plan_encode(self.plan()));reference=next(iter(wire['ipv6Contexts']))
        for fault in ('missing','unknown','unused','tampered','mixed','slot','pool-slot','missing-client','extra-envelope','domain'):
            value=copy.deepcopy(wire)
            if fault=='missing':value['ipv6Contexts'].clear()
            elif fault=='unknown':value['plan']['clients']['1']['ipv6ContextRef']='f'*64
            elif fault=='unused':value['ipv6Contexts']['f'*64]=copy.deepcopy(value['ipv6Contexts'][reference])
            elif fault=='tampered':value['ipv6Contexts'][reference]['prefix']='fd99::/64'
            elif fault=='mixed':value['plan']['clients']['1']['ipv6Context']=copy.deepcopy(value['ipv6Contexts'][reference])
            elif fault=='slot':value['plan']['tree']['ipv6ContextRef']=reference
            elif fault=='pool-slot':value['plan']['tree']['ipv6Contexts']={}
            elif fault=='missing-client':value['plan']['clients']['1'].pop('ipv6ContextRef')
            elif fault=='extra-envelope':value['ignored']=True
            else:value['plan']['clients']['01']=value['plan']['clients'].pop('1')
            with self.subTest(fault=fault),self.assertRaises(ValueError):
                clients.retirement_plan_decode(json.dumps(value).encode())
        raw=json.dumps(wire).encode()
        for repeated in (b'"schema":1,"schema":1,',b'"schema":1,"schema":NaN,'):
            with self.assertRaises(ValueError):clients.retirement_plan_decode(b'{'+repeated+raw[1:])

    def test_plain_mixed_and_full_context_drift_refuse_without_changing_input(self):
        for fault in ('missing','mixed','different','root-reference','foreign-pool'):
            plan=self.plan()
            if fault=='missing':plan['clients'][1].pop('ipv6Context')
            elif fault=='mixed':plan['clients'][1]['ipv6ContextRef']='f'*64
            elif fault=='different':
                plan['clients'][1]['ipv6Context']=copy.deepcopy(plan['clients'][1]['ipv6Context'])
                plan['clients'][1]['ipv6Context']['configs'][0]['sha256']='f'*64
            elif fault=='root-reference':plan['context']['ipv6ContextRef']='f'*64
            else:plan['tree']['ipv6Contexts']={}
            before=copy.deepcopy(plan)
            with self.subTest(fault=fault),self.assertRaises(ValueError):clients.retirement_plan_encode(plan)
            self.assertEqual(plan,before)
