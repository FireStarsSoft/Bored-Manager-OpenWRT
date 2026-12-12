"""Actual entry and close paths; external work is isolated at its boundary."""
import copy
import json
import types
import unittest
import time
from unittest.mock import patch
from pathlib import Path

from upgrade_functional import UpgradeFunctionalWindow
import upgrade_functional
from package_idle_upgrade import Genuine241Session,IdleSession
from upgrade_fixture import (environment,legacy_identity,stable_sessions,legacy_source_authority,
    empty_owned_configuration,LEGACY_SOURCE_PINS,host_prefixes_free)
from test_upgrade_fixture import profile
import lab_resume
import decision_session as ds


class UpgradeFunctionalEntryTests(unittest.TestCase):
    def preparation_projection(self):
        from test_upgrade_config_context import actions,baseline,sections
        plan=actions();plan[2]['additions']['rig241lan'].update({'.type':'zone','name':'rig241lan'})
        plan[0]['additions']['rig241_wan_device']={'.name':'rig241_wan_device','.type':'device',
            '.anonymous':False,'name':'eth2'}
        plan[2]['additions']['rig241forward'].update({'.type':'forwarding','src':'rig241lan','dest':'rig241wan'})
        plan[3]['additions']['rig241'].update({'.type':'pool','created':'100'})
        plan[5]['additions']['rig241wan'].update({'.type':'zone','name':'rig241wan'})
        return baseline(),sections(),plan,100

    def preparation(self,*,old_reload_order=False,pool_prefix=6,pool_ok=True,wrong_zone=False,carrier_map=None):
        """Real prepare/context methods; external UCI/RPC effects stop at a model.

        The independent boundary refuses a forwarding whose named zones do
        not exist. It does not treat fw4's zero exit as valid configuration.
        """
        import hashlib,inspect,textwrap
        from test_upgrade_config_context import config_rows,restore_expected
        from test_upgrade_volatile import volatile
        census,sections,plan,clock=self.preparation_projection()
        plan=copy.deepcopy(plan)
        if wrong_zone:plan[5]['additions']['rig241wan']['name']='foreign'
        selected=profile();env=environment(selected);window,_=self.window();committed=[0];events=[]
        window.row['actions']=[]
        window.profile=selected;window.environment=env;window.guard=lambda:None
        payload={};observed=[]
        for relative,digest in LEGACY_SOURCE_PINS.items():
            name='usr/share/ucode/'+relative;payload[name]=dict(sha256=digest,size=100,mode=420)
            observed.append(dict(path=name,sha256=digest,identity=dict(type='file',uid=0,gid=0,nlink=1,size=100,mode=420)))
        owner=window.owner;owner.row={};owner.legacy=object();owner.legacy_runtime=dict(payload=payload)
        owner.config_expected=restore_expected();state=dict(volatile=volatile(),processes={})
        owner.original=(copy.deepcopy(census),copy.deepcopy(state))
        owner.snapshot=lambda *a,**k:(copy.deepcopy(census),copy.deepcopy(state))
        owner.correspondence=lambda label,*a:owner.row.update({label:dict(payload=observed)})
        window.guest_devices=lambda:{n:dict(mac=env['macs'][side],master=None,flags=0,ifindex=i,iflink=i)
            for i,(side,n) in enumerate((('lan','eth1'),('wan','eth2')),3)}
        def view():
            index=committed[0];native=copy.deepcopy(census)
            for row in native['configs']:
                name=row['path'].removeprefix('/etc/config/')
                if name in window.context.touched:
                    row['identity'].update(inode=row['identity']['inode']+100,size=123,mtime=clock+1,ctime=clock+1)
                    row['sha256']=hashlib.sha256((name+str(index)).encode()).hexdigest()
            return native,dict(sections=copy.deepcopy(window.context.states[index]),
                pins={k:v for k,v in config_rows(native).items() if k in upgrade_functional.PACKAGES},time=clock+1)
        initial=dict(sections=copy.deepcopy(sections),pins={k:v for k,v in config_rows(census).items()
            if k in upgrade_functional.PACKAGES},time=clock)
        def command(label,argv,data,**limits):
            if label=='functional-wan-carrier-view':
                events.append(('carrier-view',committed[0]))
                native=window.guest_devices()['eth2']
                return json.dumps(dict(deviceMap=carrier_map if carrier_map is not None else
                    {'eth2':dict(present=True,up=False,macaddr=env['macs']['wan'])},
                    physicalBefore=native,physicalAfter=native)).encode()
            return json.dumps(dict(view=initial,actions=plan,projectedAt=clock,carrierMac=env['macs']['wan'])).encode()
        owner.command=command
        window.census=lambda label:view()[0];window.view=lambda:view()[1]
        window.safety_call=lambda mode,value:events.append((mode,copy.deepcopy(value)))
        def owned(label,argv,data=b'',**limits):
            ds.timed_command(argv,int(limits.get('seconds',25)*1000))
            if label in ('functional-'+a['id'] for a in plan[:3]):committed[0]+=1
            if label=='functional-firewall-reload':
                firewall=view()[1]['sections']['firewall']
                zones={r.get('name') for r in firewall.values() if r.get('.type')=='zone'}
                for row in firewall.values():
                    if row.get('.type')=='forwarding' and not {row.get('src'),row.get('dest')}<=zones:
                        raise ValueError('invalid forwarding zone dependency')
            events.append((label,committed[0]));return b''
        def call(obj,method,args):
            events.append((method,committed[0]))
            if method=='pool_check':return dict(ok=True)
            self.assertEqual((obj,method),('bm.pppoe','pool_add'));committed[0]=pool_prefix
            return dict(ok=pool_ok,id='rig241',created=2)
        window.owned_command=owned;window.call=call
        method=UpgradeFunctionalWindow.prepare
        if old_reload_order:
            source=inspect.getsource(method)
            reload="        self.owned_command('functional-firewall-reload',['/etc/init.d/firewall','reload'],seconds=40)\n"
            self.assertEqual(source.count(reload),1)
            source=source.replace(reload,'',1).replace("        gate=self.call('bm.pppoe','pool_check',self.pool)\n",
                reload+"        gate=self.call('bm.pppoe','pool_check',self.pool)\n",1)
            namespace={};exec(textwrap.dedent(source),upgrade_functional.__dict__,namespace);method=namespace['prepare']
        return lambda:method(window),events,window

    def test_passive_wan_is_declared_reloaded_and_checked_before_the_legacy_gate(self):
        run,events,window=self.preparation();run()
        device=window.actions[0]['additions']['rig241_wan_device']
        self.assertEqual(device,{'.name':'rig241_wan_device','.type':'device','.anonymous':False,'name':'eth2'})
        self.assertEqual(len(window.actions),8)
        self.assertLess(events.index(('functional-network-reload',3)),events.index(('carrier-view',3)))
        self.assertLess(events.index(('carrier-view',3)),events.index(('pool_check',3)))
        self.assertFalse(window.row['wanCarrierView']['eth2']['up'])
        missing,seen,pending=self.preparation(carrier_map={'eth2':dict(present=True,up=False)})
        missing();self.assertIn(('pool_check',3),seen)
        self.assertNotIn('macaddr',pending.row['wanCarrierView']['eth2'])
        self.assertEqual(pending.row['wanCarrierPhysical']['physicalBefore'],pending.guest_original['eth2'])
        for bad in ({'lo':dict(up=True)}, {'eth2':dict(present=True,up=True,macaddr=window.environment['macs']['wan'])},
                    {'eth2':dict(present=True,up=False,macaddr=window.environment['macs']['lan'])},
                    {'eth2':dict(present=True,up=False,macaddr=None)},
                    {'eth2':dict(present=True,up=False,macaddr=42)},
                    {'eth2':dict(present=1,up=False,macaddr=window.environment['macs']['wan'])}):
            failed,seen,pending=self.preparation(carrier_map=bad)
            with self.subTest(bad=bad),self.assertRaises(ValueError):failed()
            self.assertNotIn('pool_check',[name for name,_ in seen])
            self.assertEqual(pending.context.intent_count,3)
            self.assertTrue(pending.write_intent)

    def test_passive_wan_missing_map_mac_requires_exact_complete_native_window(self):
        native=dict(ifindex=4,iflink=4,flags=4098,mac='52:54:00:42:24:02',master=None)
        value=dict(deviceMap={'eth2':dict(present=True,up=False,carrier=False)},
            physicalBefore=copy.deepcopy(native),physicalAfter=copy.deepcopy(native))
        result=upgrade_functional.passive_wan_view(value,native['mac'],native)
        self.assertEqual(result,value['deviceMap']);self.assertNotIn('macaddr',result['eth2'])
        for change in (lambda v:v.update(physicalBefore=None),lambda v:v.pop('physicalAfter'),
            lambda v:v['physicalAfter'].update(mac='52:54:00:42:24:01'),
            lambda v:v['physicalAfter'].update(ifindex=True),lambda v:v['physicalAfter'].update(flags=4099),
            lambda v:v['physicalAfter'].update(master='br-lan'),lambda v:v['physicalAfter'].update(iflink=5),
            lambda v:v['physicalAfter'].pop('mac'),lambda v:v['deviceMap']['eth2'].update(macaddr=None),
            lambda v:v['deviceMap']['eth2'].update(macaddr=[native['mac']])):
            bad=copy.deepcopy(value);change(bad)
            with self.subTest(change=change),self.assertRaises(ValueError):
                upgrade_functional.passive_wan_view(bad,native['mac'],native)

    def test_owned_reload_surface_does_not_admit_arbitrary_ubus_mutation(self):
        code=upgrade_functional.owned_action_script('/tmp/bm-rig-transition-1234567890',b'guard',
            ['/bin/ubus','call','network','reload'])
        ds.timed_command(['/bin/sh','-c',code],40000)
        for argv in (['/bin/ubus','call','network','restart'],['/bin/ubus','call','network','reload','{}']):
            with self.subTest(argv=argv),self.assertRaises(ValueError):
                upgrade_functional.owned_action_script('/tmp/bm-rig-transition-1234567890',b'guard',argv)

    def test_cleanup_capture_is_private_and_never_replaces_the_primary_exception(self):
        import hashlib,tempfile,os
        marker=b'bm-g241-restore-link-details-capture '
        link='4: eth2: <BROADCAST,MULTICAST> mtu 1500 state DOWN\\n'
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);raw=marker+json.dumps(dict(field='linkDetails',actual=link)).encode()+b'\n'
            path=root/'cleanup.stderr';path.write_bytes(raw)
            record=dict(label='idle-125-functional-safety-functional-cleanup',exit=1,
                cleanup=dict(stopped=True,errors=[],pendingPid=None),remoteDescendantsUnknown=False,
                stderr=dict(path=str(path),sha256=hashlib.sha256(raw).hexdigest(),bytes=len(raw),truncated=False))
            window,_=self.window();window.guard=lambda:None;window.owner.vm.out=root
            window.owner.vm.remote='/tmp/bm-rig-transition-1234567890';window.owner.row={'commands':[record]}
            primary=ValueError('original plane mismatch')
            def failed(*args,**kwargs):raise primary
            window.owned_command=failed
            with self.assertRaises(ValueError) as got:window.safety_call('functional-cleanup')
            self.assertIs(got.exception,primary)
            pin=window.row['cleanupLinkDetailsCapture']['artifact'];saved=Path(pin['path'])
            self.assertEqual(json.loads(saved.read_bytes()),dict(field='linkDetails',actual=link))
            self.assertEqual(saved.parent.stat().st_mode&0o777,0o700)
            self.assertEqual(saved.stat().st_mode&0o777,0o600)
            self.assertFalse(window.row['restored']);self.assertNotIn('guestCleanupClosed',window.row)
            record['remoteDescendantsUnknown']=True
            with self.assertRaises(ValueError) as got:window.safety_call('functional-cleanup')
            self.assertIs(got.exception,primary);self.assertIn('cleanupLinkDetailsCaptureError',window.row)

    def test_cleanup_diagnostic_save_failure_preserves_primary_and_unread_state(self):
        import hashlib,tempfile
        for unread in (False,True):
            with self.subTest(unread=unread),tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp);path=root/'cleanup.stderr';raw=b'original full-plane mismatch\n'
                path.write_bytes(raw)
                record=dict(label='idle-125-functional-safety-functional-cleanup',exit=1,
                    cleanup=dict(stopped=True,errors=[],pendingPid=None),remoteDescendantsUnknown=unread,
                    stderr=dict(path=str(path),sha256=hashlib.sha256(raw).hexdigest(),bytes=len(raw),truncated=False))
                window,_=self.window();window.guard=lambda:None;window.owner.vm.out=root
                window.owner.vm.remote='/tmp/bm-rig-transition-1234567890';window.owner.row={'commands':[record]}
                primary=ValueError('original cleanup primary')
                def failed(*args,**kwargs):raise primary
                def save_failed():raise OSError('disk full')
                window.owned_command=failed;window.owner.vm.save=save_failed
                with self.assertRaises(ValueError) as got:window.safety_call('functional-cleanup')
                self.assertIs(got.exception,primary)
                self.assertIn('OSError: disk full',window.row['cleanupLinkDetailsPublicationError'])
                self.assertEqual('cleanupLinkDetailsCaptureError' in window.row,unread)
                self.assertNotIn('cleanupLinkDetailsCapture',window.row)
                self.assertFalse(window.row['restored']);self.assertNotIn('guestCleanupClosed',window.row)
                self.assertFalse((root/'g241-link-details-mismatch').exists())

    def test_real_prepare_waits_for_acknowledged_complete_zone_prefix_before_fw4_reload(self):
        old,events,_=self.preparation(old_reload_order=True)
        with self.assertRaisesRegex(ValueError,'invalid forwarding zone'):old()
        self.assertNotIn('pool_add',[event[0] for event in events])
        current,events,window=self.preparation();current()
        self.assertIn(('functional-firewall-reload',6),events)
        self.assertLess(events.index(('pool_add',3)),events.index(('functional-firewall-reload',6)))
        self.assertEqual(window.row['actions'][-1]['state'],'closed')
        for kwargs in (dict(pool_prefix=5),dict(pool_ok=False),dict(wrong_zone=True)):
            run,events,_=self.preparation(**kwargs)
            with self.subTest(kwargs=kwargs),self.assertRaises(ValueError):run()
            self.assertNotIn('functional-firewall-reload',[event[0] for event in events])

    def test_real_kernel_reader_uses_the_same_available_openwrt_ip_path(self):
        window,_=self.window();calls=[]
        window.owner.command=lambda label,argv:(calls.append((label,argv)),b'complete')[1]
        self.assertEqual(set(window.kernel('proof')),{'links','rules','routes','vlans'})
        self.assertEqual([argv[0] for _,argv in calls],['/sbin/ip']*3+['/bin/cat'])
        self.assertNotIn('/bin/ip',str(calls))

    def test_legacy_rpc_requests_keep_registered_keys_types_and_unread_refusal(self):
        import pathlib,re,runpy
        factory=runpy.run_path(str(pathlib.Path(__file__).with_name('load-vm.py')))['pool_spec']
        env=environment(profile());pool=upgrade_functional.pool_spec(factory,env)
        instance=upgrade_functional.instance_spec(env);window,_=self.window();window.guard=lambda:None
        seen=[]
        def command(label,argv,data=b'',**limits):
            ds.timed_command(argv,25000)
            encoded=re.search(rb'let request=json\((.*?)\);let bus=',data).group(1)
            seen.append(json.loads(json.loads(encoded)))
            self.assertIn(b"(error!==null&&error!==0)||type(value)!='object'",data)
            self.assertIn(b"die('upgrade241 RPC unread')",data)
            return b'{}'
        window.owner.command=command;window.owned_command=command
        requests=[('bm.pppoe','pool_check',pool),('bm.pppoe','pool_add',pool),
            ('bm.wanbind','instance_check',instance),('bm.wanbind','instance_set',instance),
            ('bm.pppoe','sessions',{'offset':0}),('bm.pppoe','stats',{}),
            ('bm.wanbind','assignments',{'instance':'rig241_clients'}),
            ('bm.pppoe','pool_delete',{'id':'rig241','force':False}),
            ('bm.wanbind','instance_delete',{'id':'rig241_clients'})]
        for obj,method,args in requests:window.call(obj,method,args)
        self.assertEqual(seen,[dict(object=o,method=m,args=a) for o,m,a in requests])
        self.assertNotIn('guard',seen[0]['args']);self.assertEqual(seen[0]['args'],seen[1]['args'])
        self.assertIs(seen[-2]['args']['force'],False)
        self.assertEqual(seen[4]['args'],{'offset':0})
        self.assertEqual(seen[6]['args'],{'instance':'rig241_clients'})
        self.assertIs(type(instance['clients_per_wan']),int)
        self.assertIs(type(instance['sticky']),bool)
        self.assertEqual(factory(2,101)['guard'],'off')

    def test_genuine_shell_preflight_uses_relative_payload_reader_contract(self):
        owner=Genuine241Session.__new__(Genuine241Session)
        owner.args=types.SimpleNamespace(genuine241_functional=True)
        owner.profile=profile();owner.row={};owner.vm=types.SimpleNamespace(save=lambda:None)
        owner.observe_common_replies=lambda *a,**k:None
        pins={name:dict(path='/etc/config/'+name) for name in ('network','dhcp','firewall','bm_pppoe','bm_wanbind')}
        owner.original=({'configs':list(pins.values())},None)
        view=dict(sections={name:{} for name in pins},pins=pins)
        env=environment(owner.profile)
        devices={device:dict(mac=env['macs'][side],master=None,flags=0)
                 for side,device in (('lan','eth1'),('wan','eth2'))}
        shell=dict(path='bin/busybox',identity=dict(type='file',uid=0,gid=0,nlink=1))
        calls=[]
        def command(label,argv,data=None,**limits):
            calls.append((label,argv,data))
            if label=='functional-baseline-view':return json.dumps(view).encode()
            if label=='functional-baseline-devices':return json.dumps(devices).encode()
            self.assertEqual(label,'functional-shell-runtime')
            self.assertEqual(argv,['/usr/bin/ucode','--','-'])
            self.assertIn(b'let wanted=["bin/busybox"]',data)
            return json.dumps([shell]).encode()
        owner.command=command
        with patch.object(IdleSession,'preflight',autospec=True):owner.preflight()
        self.assertEqual(owner.functional_shell_runtime,{**shell,'path':'/bin/busybox'})
        self.assertEqual(shell['path'],'bin/busybox')
        self.assertIsNot(owner.functional_shell_runtime['identity'],shell['identity'])
        self.assertEqual([row[0] for row in calls],['functional-baseline-view','functional-baseline-devices','functional-shell-runtime'])

    def test_payload_reader_keeps_absolute_and_traversal_refusal(self):
        owner=Genuine241Session.__new__(Genuine241Session)
        owner.command=lambda *a,**k:self.fail('invalid path reached command dispatch')
        for path in ('/bin/busybox','../bin/busybox','bin/../busybox','bin//busybox'):
            with self.subTest(path=path),self.assertRaisesRegex(ValueError,'payload path'):
                owner.file_rows('invalid-shell-runtime',[path])

    def window(self):
        window=UpgradeFunctionalWindow.__new__(UpgradeFunctionalWindow)
        saved=[]
        deadline=time.monotonic()+600
        window.owner=types.SimpleNamespace(vm=types.SimpleNamespace(save=lambda:saved.append(copy.deepcopy(window.row))),
            cleanup_mode=False,deadline=deadline,cleanup_deadline=deadline+240)
        window.row=dict(complete=False,restored=False,errors=[])
        return window,saved

    def test_real_mutation_entry_uses_original_phase_lock_and_preserves_stdin(self):
        window,_=self.window();calls=[]
        window.guard=lambda:calls.append('guard')
        window.owner.vm.remote='/tmp/bm-rig-transition-1234567890123'
        window.owner.bodies={'guard.uc':b'immutable staged guard'}
        window.owner.metadata=lambda label:calls.append(('metadata',label))
        window.owner.command=lambda label,argv,data,**kw:(calls.append((label,argv,data,kw)),b'closed')[1]
        raw=window.owned_command('owned-api',['/usr/bin/ucode','--','-'],b'secret source body')
        self.assertEqual(raw,b'closed')
        label,argv,data,limits=calls[-1]
        self.assertEqual(argv[:2],['/bin/sh','-c']);self.assertEqual(data,b'secret source body')
        self.assertIn('kit=/tmp/bm-rig-transition-1234567890123\n',argv[2])
        self.assertIn('exec 9>"$kit/phase.lock"',argv[2])
        self.assertIn('flock -n -x 9',argv[2]);self.assertIn('immutable',window.owner.bodies['guard.uc'].decode())
        self.assertNotIn('secret',str(argv));self.assertEqual(limits,dict(cap=2<<20,seconds=40))
        self.assertLess(argv[2].index('flock -n -x 9'),argv[2].index('exec /usr/bin/ucode'))
        self.assertEqual(calls[:2],['guard',('metadata','owned-api-owned-kit')])
        with self.assertRaises(ValueError):window.owned_command('foreign',['/bin/rm','-rf','/'])

    def test_every_functional_command_uses_real_direct_argv_admission(self):
        from upgrade_functional import (owned_action_script,write_sections_program,view_program,
            action_projection_program,DEVICE_VIEW)
        from test_upgrade_config_context import actions,sections
        from package_idle_upgrade import shell_checks,CENSUS
        path='/tmp/bm-rig-transition-'+'9'*20
        guard=b'immutable physical guard'
        old='set -eu\numask 077\n'+shell_checks(path,{'guard.uc':guard,'phase.lock':b''})
        old+='exec 9>'+path+'/phase.lock\n'+ds.bounded_lock()
        old+='exec '+__import__('shlex').join(['/usr/bin/ucode',path+'/guard.uc','functional-declare'])
        self.assertGreater(len(old),1024)
        with self.assertRaisesRegex(ValueError,'bounded direct argv/deadline'):
            ds.timed_command(['/bin/sh','-c',old],40000)
        matrix=[]
        def admit(label,argv,data=b'',seconds=40,owned=False):
            if owned:argv=['/bin/sh','-c',owned_action_script(path,guard,argv)]
            matrix.append((label,argv,data,seconds))
            ds.timed_command(argv,int(seconds*1000))
            self.assertLessEqual(max(map(len,argv)),1024,label)
        for mode in ('functional-declare','functional-intent','functional-status','functional-cleanup','functional-watchdog-owner'):
            argv=['/usr/bin/ucode',path+'/guard.uc',mode]
            if mode=='functional-watchdog-owner':argv.append('12345')
            admit(mode,argv,b'{}',120 if mode=='functional-cleanup' else 40,True)
        for action in actions():
            admit(action['id'],['/usr/bin/ucode','--','-'],write_sections_program(action,{'sections':sections(),'pins':{}}),owned=True)
        for argv in (['/sbin/ifup','rig241_lan'],['/etc/init.d/dnsmasq','reload'],['/etc/init.d/firewall','reload']):
            admit(argv[0],argv,owned=True)
        for label,argv,data in (('view',['/usr/bin/ucode','--','-'],view_program()),
            ('devices',['/usr/bin/ucode','--','-'],DEVICE_VIEW.encode()),
            ('census',['/usr/bin/ucode','--','-','bm-upgrade-acceptance','a'*64],CENSUS.encode()),
            ('leases',['/bin/sh','-c','cat /tmp/dhcp.leases'],b''),('clock',['/bin/sh','-c','date +%s'],b''),
            ('links',['/sbin/ip','-o','link','show'],b''),('rules',['/sbin/ip','-4','rule','show'],b''),
            ('routes',['/sbin/ip','-4','route','show','table','all'],b''),('vlans',['/bin/cat','/proc/net/vlan/config'],b'')):
            admit(label,argv,data)
        window,_=self.window();window.guard=lambda:None
        window.owner.vm.remote=path;window.owner.bodies={'guard.uc':guard}
        window.owner.metadata=lambda label:None
        def command(label,argv,data=b'',**limits):
            admit(label,argv,data,limits.get('seconds',25));return b'{}'
        window.owner.command=command
        for obj,method,args in (('bm.agent','info',{}),('bm.pppoe','info',{}),('bm.pppoe','sessions',{'offset':0}),
            ('bm.pppoe','stats',{}),('bm.pppoe','pool_check',{'id':'rig241'}),('bm.pppoe','pool_add',{'id':'rig241'}),
            ('bm.pppoe','pool_delete',{'id':'rig241','force':False}),('bm.wanbind','info',{}),
            ('bm.wanbind','assignments',{'instance':'rig241_clients'}),('bm.wanbind','instance_check',{'id':'rig241_clients'}),
            ('bm.wanbind','instance_set',{'id':'rig241_clients'}),('bm.wanbind','instance_delete',{'id':'rig241_clients'})):
            window.call(obj,method,args)
        for argv,timeout in ((['x'*1025],40000),(['/bin/true'],True),(['/bin/true'],120001)):
            with self.subTest(argv=argv,timeout=timeout),self.assertRaises(ValueError):ds.timed_command(argv,timeout)
        self.assertGreaterEqual(len(matrix),37)

    def test_real_staged_safety_entry_has_complete_bytes_stdin_and_no_extra_modes(self):
        window,_=self.window();window.guard=lambda:None
        window.owner.vm.remote='/tmp/bm-rig-transition-1234567890123';calls=[]
        def owned(label,argv,data,**limits):
            calls.append((argv,data,limits))
            return b'functional-cleanup-complete\n'
        window.owned_command=owned
        self.assertEqual(window.safety_call('functional-cleanup'),b'functional-cleanup-complete\n')
        self.assertEqual(calls[0][1],b'')
        self.assertEqual(calls[0][2],dict(cap=32<<10,seconds=120))
        with self.assertRaises(ValueError):window.safety_call('functional-adopt',{})
        window.owned_command=lambda *a,**k:b'functional-cleanup-complete\nunproved\n'
        with self.assertRaises(ValueError):window.safety_call('functional-cleanup')

    def test_actual_run_preserves_primary_when_known_cleanup_also_refuses(self):
        window,saved=self.window();first=ValueError('foreign semantic change')
        calls=[]
        def prepare():calls.append('prepare');raise first
        def restore():calls.append('restore');raise RuntimeError('retain original KIT')
        window.prepare=prepare;window.exercise=lambda:calls.append('traffic');window.restore=restore
        with self.assertRaises(ValueError) as raised:window.run()
        self.assertIs(raised.exception,first);self.assertEqual(calls,['prepare','restore'])
        self.assertEqual(window.row['cleanupError'],'RuntimeError: retain original KIT')
        self.assertFalse(window.row['complete']);self.assertFalse(window.row['restored']);self.assertTrue(saved)

    def test_actual_run_requires_traffic_and_cleanup_before_completion(self):
        for traffic,restored in ((False,True),(True,False),(False,False)):
            with self.subTest(traffic=traffic,restored=restored):
                window,_=self.window();window.prepare=lambda:None
                window.exercise=lambda:window.row.update(forwardingComplete=traffic)
                window.restore=lambda:window.row.update(restored=restored)
                with self.assertRaises(ValueError):window.run()
                self.assertFalse(window.row['complete'])
        window,_=self.window();calls=[];window.prepare=lambda:calls.append('prepare')
        window.exercise=lambda:(calls.append('traffic'),window.row.update(forwardingComplete=True))
        window.restore=lambda:(calls.append('restore'),window.row.update(restored=True,zeroLoadRestored=True))
        result=window.run();self.assertTrue(result['complete']);self.assertEqual(calls,['prepare','traffic','restore'])

    def test_actual_run_does_not_turn_cleanup_failure_into_forwarding_credit(self):
        window,_=self.window();failure=RuntimeError('native closing refused')
        window.prepare=lambda:None;window.exercise=lambda:window.row.update(forwardingComplete=True)
        def restore():raise failure
        window.restore=restore
        with self.assertRaises(RuntimeError) as raised:window.run()
        self.assertIs(raised.exception,failure);self.assertFalse(window.row['complete'])
        self.assertFalse(window.row['restored'])

    def test_actual_no_write_restore_requires_original_snapshot_before_zero_load_credit(self):
        window,_=self.window();window.context=None;window.write_intent=False;calls=[]
        window.owner.snapshot=lambda *a,**k:calls.append((a,k))
        window.restore()
        self.assertEqual(calls,[(('functional-no-write-closing',),dict(config_restored=True,packages_changed=True))])
        self.assertTrue(window.row['restored']);self.assertTrue(window.row['zeroLoadRestored'])
        window,_=self.window();window.context=None;window.write_intent=True
        window.owner.snapshot=lambda *a,**k:self.fail('unknown writes must not be closed as idle')
        with self.assertRaises(ValueError):window.restore()
        self.assertFalse(window.row['restored'])

    def test_actual_no_write_snapshot_failure_retains_unrestored_state(self):
        window,_=self.window();window.context=None;window.write_intent=False
        def refuse(*a,**k):raise RuntimeError('source/kernel/idle closing refused')
        window.owner.snapshot=refuse
        with self.assertRaises(RuntimeError):window.restore()
        self.assertFalse(window.row['restored']);self.assertNotIn('zeroLoadRestored',window.row)

    def test_actual_close_entry_fences_every_destructive_parent_method(self):
        for method in ('close','disarm','close_kit'):
            for state in ({},{'restored':True},{'zeroLoadRestored':True},
                          {'restored':False,'zeroLoadRestored':True}):
                with self.subTest(method=method,state=state):
                    owner=Genuine241Session.__new__(Genuine241Session)
                    owner.functional=types.SimpleNamespace(row=state)
                    with patch.object(IdleSession,method,autospec=True) as parent:
                        with self.assertRaises(ValueError):getattr(owner,method)()
                        parent.assert_not_called()
            for functional in (None,types.SimpleNamespace(row=dict(restored=True,zeroLoadRestored=True))):
                owner=Genuine241Session.__new__(Genuine241Session);owner.functional=functional
                with patch.object(IdleSession,method,autospec=True,return_value='parent-closed') as parent:
                    self.assertEqual(getattr(owner,method)(),'parent-closed');parent.assert_called_once_with(owner)

    def test_actual_next_package_phase_is_fenced_before_any_provenance_or_command(self):
        owner=Genuine241Session.__new__(Genuine241Session)
        owner.functional=types.SimpleNamespace(row=dict(restored=False))
        with self.assertRaisesRegex(ValueError,'functional cleanup'):owner.apply_candidate('first')

    def test_initial_owner_guards_fail_before_any_window_publication(self):
        class NoSave:
            def save(self):raise AssertionError('unqualified owner published a functional window')
        for stage,armed,accepted,phase in ((False,True,True,True),(True,False,True,True),
                                          (True,True,False,True),(True,True,True,False)):
            legacy=object()
            owner=types.SimpleNamespace(profile=profile(),stage_ready=stage,armed=armed,
                legacy=legacy,accepted_build=legacy if accepted else object(),
                row={'genuine241Phase':{'complete':phase}},vm=NoSave(),cleanup_mode=False)
            with self.assertRaises(ValueError):UpgradeFunctionalWindow(owner)

    def test_legacy_session_telemetry_can_advance_but_wan_identity_cannot(self):
        before=[dict(section='r241101',pool='rig241',device='eth2.101',vlan=101,table=10101,
            status='up',autostart=True,mac='02:42:24:00:00:01',ip='10.241.64.2',
            uptime=12,rxBps=0,txBps=0)]
        after=copy.deepcopy(before);after[0].update(uptime=13,rxBps=3.5,txBps=8)
        self.assertTrue(stable_sessions(before,after));self.assertEqual(before[0]['uptime'],12)
        for key,value in (('uptime',11),('ip','10.241.64.3'),('rxBps',float('nan')),('txBps',True)):
            bad=copy.deepcopy(after);bad[0][key]=value
            with self.assertRaises(ValueError):stable_sessions(before,bad)

    def test_installed_source_authority_requires_each_actual_constructor_body(self):
        build={'payload':{}};rows=[]
        for i,(relative,digest) in enumerate(LEGACY_SOURCE_PINS.items()):
            path='usr/share/ucode/'+relative
            build['payload'][path]=dict(sha256=digest,size=100+i,mode=420)
            rows.append(dict(path=path,sha256=digest,identity=dict(type='file',uid=0,gid=0,nlink=1,
                size=100+i,mode=420,inode=10+i)))
        result=legacy_source_authority(build,rows)
        self.assertEqual(len(result),len(LEGACY_SOURCE_PINS))
        for mutate in (lambda r:r.pop(),lambda r:r.append(copy.deepcopy(r[0])),
                       lambda r:r[0].update(sha256='f'*64),
                       lambda r:r[0]['identity'].update(mode=384),
                       lambda r:r[0]['identity'].update(uid=False)):
            bad=copy.deepcopy(rows);mutate(bad)
            with self.assertRaises(ValueError):legacy_source_authority(build,bad)
        result[next(iter(result))]['identity']['inode']+=1
        self.assertNotEqual(result[next(iter(result))],rows[0])

    def test_prior_pool_binding_and_global_forwarding_are_not_adopted(self):
        from test_upgrade_config_context import sections
        baseline=sections();self.assertTrue(empty_owned_configuration(baseline))
        for package,name,kind in (('bm_pppoe','foreign','pool'),('bm_pppoe','foreign','member'),
                                  ('bm_wanbind','foreign','instance'),
                                  ('firewall','bmfwd','forwarding'),('firewall','bmfwd_other','forwarding')):
            bad=copy.deepcopy(baseline);bad[package][name]={'.name':name,'.type':kind,'.anonymous':False}
            with self.assertRaises(ValueError):empty_owned_configuration(bad)

    def test_legacy_schema_numeric_types_remain_exact(self):
        agent=dict(name='bm-agent',release='2.4.1',apiVersion=3,schema=3,dataSchema=3,guard={'armed':False})
        ppp=dict(name='bm-pppoe-pool',release='2.4.1',apiVersion=4)
        binder=dict(name='bm-wanbind',release='2.4.1',apiVersion=2)
        legacy_identity(agent,ppp,binder)
        for key in ('schema','dataSchema','apiVersion'):
            bad=copy.deepcopy(agent);bad[key]=3.0
            with self.assertRaises(ValueError):legacy_identity(bad,ppp,binder)

    def test_actual_launcher_rejects_unknown_checkpoint_before_host_commands(self):
        selected=profile();value=environment(selected)
        good=dict(complete=True,phase='checkpoint',hostBoot='fixed',profiles=[selected],environment=value)
        for mutate in (lambda p:p.update(complete=False),lambda p:p.update(hostBoot='old'),
                       lambda p:p.update(phase='start'),lambda p:p.update(environment={})):
            previous=copy.deepcopy(good);mutate(previous)
            with patch.object(lab_resume,'upgrade_profile',return_value=[selected]), \
                 patch.object(lab_resume,'run',side_effect=AssertionError('host command before qualified checkpoint')):
                with self.assertRaises(ValueError):
                    lab_resume.upgrade_start([selected],previous,dict(hostBoot='fixed',profiles=[selected]),lambda:None)

    def test_actual_launcher_requires_exact_image_backup_and_ppp_before_first_mutation(self):
        selected=profile();value=environment(selected)
        previous=dict(complete=True,phase='checkpoint',hostBoot='fixed',profiles=[selected],environment=value,
            images=[dict(image=value['image'],backupVerified=True,identity={'native':'fixed'},sha256='a'*64,backup='/owned/backup')],
            peerFiles={},qemu=dict(path='/owned/qemu',sha256='a'*64))
        report=dict(hostBoot='fixed',profiles=[selected])
        for bad_native,bad_hash,ppp_failure in ((True,False,False),(False,True,False),(False,False,True)):
            with self.subTest(native=bad_native,hash=bad_hash,ppp=ppp_failure):
                with patch.object(lab_resume,'upgrade_profile',return_value=[selected]), \
                     patch.object(lab_resume,'assert_upgrade_stopped'), \
                     patch.object(lab_resume,'regular_file',return_value={'native':'foreign' if bad_native else 'fixed'}), \
                     patch.object(lab_resume,'file_hash',return_value=('b' if bad_hash else 'a')*64), \
                     patch.object(lab_resume,'require_pppoe',side_effect=RuntimeError('PPP unavailable') if ppp_failure else None), \
                     patch.object(lab_resume,'create_link',side_effect=AssertionError('link mutation preceded complete preflight')), \
                     patch.object(lab_resume,'retire_control',side_effect=AssertionError('control mutation preceded complete preflight')):
                    with self.assertRaises((ValueError,RuntimeError)):
                        lab_resume.upgrade_start([selected],copy.deepcopy(previous),copy.deepcopy(report),lambda:None)

    def test_actual_link_creator_persists_intent_before_failed_child_without_adoption(self):
        report=dict(createdLinks=[],linkJournal=[]);saved=[];failure=RuntimeError('owned command uncertain')
        def save():saved.append(copy.deepcopy(report))
        def refused(argv):
            self.assertEqual(saved[-1]['linkJournal'][0]['state'],'intent')
            self.assertEqual(saved[-1]['createdLinks'],[])
            raise failure
        with patch.object(lab_resume,'run',side_effect=refused):
            with self.assertRaises(RuntimeError) as raised:
                lab_resume.create_link('bmr241-lan',['ip','link','add','bmr241-lan','type','bridge'],report,save)
        self.assertIs(raised.exception,failure);self.assertEqual(report['createdLinks'],[])
        self.assertEqual(report['linkJournal'][0]['state'],'intent')
        report=dict(createdLinks=[],linkJournal=[]);saved=[]
        with patch.object(lab_resume,'run',return_value=b''):
            lab_resume.create_link('bmr241-lan',['ip','link','add','bmr241-lan','type','bridge'],report,save)
        self.assertEqual(report['createdLinks'],['bmr241-lan']);self.assertEqual(report['linkJournal'][0]['state'],'created')

    def test_actual_peer_observation_requires_successful_full_raw_publication(self):
        window,_=self.window();window.environment=environment(profile())
        window.owner.vm.out=Path('/private/fresh-evidence')
        value=dict(read=True,pid=123,sessions=2,kernelPeers=[['ppp0','10.241.64.2','02:42:39:00:00:01']])
        for missing in (None,'saved','complete','read'):
            def observe(ips,work,*,evidence,upgrade_fixture):
                self.assertEqual(ips,['10.241.64.2'])
                self.assertEqual(work,window.environment['work'])
                self.assertEqual(upgrade_fixture,window.environment)
                evidence.update(saved=True,complete=True,read=True)
                if missing:evidence[missing]=False
                return value
            with patch.object(upgrade_functional,'read_peer_state',side_effect=observe):
                if missing:
                    with self.assertRaises(ValueError):window.peer_observation('before',[{'ip':'10.241.64.2'}])
                else:
                    result,evidence=window.peer_observation('before',[{'ip':'10.241.64.2'}])
                    self.assertIs(result,value);self.assertTrue(evidence['saved'])

    def test_primary_failure_enters_only_original_anchored_cleanup_and_never_accepts(self):
        window,_=self.window();deadline=window.owner.deadline;cleanup=window.owner.cleanup_deadline
        failure=ValueError('traffic failed');calls=[]
        window.prepare=lambda:None
        def exercise():raise failure
        window.exercise=exercise
        def restore():
            calls.append('restore')
            self.assertIs(window.owner.cleanup_mode,True)
            self.assertEqual((window.owner.deadline,window.owner.cleanup_deadline),(deadline,cleanup))
            window.row.update(restored=True,zeroLoadRestored=True)
        window.restore=restore
        with self.assertRaises(ValueError) as raised:window.run()
        self.assertIs(raised.exception,failure);self.assertEqual(calls,['restore'])
        self.assertFalse(window.row['complete'])
        self.assertTrue(window.row['restored'])

    def test_success_cannot_acquire_acceptance_from_cleanup_or_expired_forward_clock(self):
        for cleanup_mode,expired in ((True,False),(False,True)):
            window,_=self.window();deadline=window.owner.deadline
            window.owner.cleanup_mode=cleanup_mode
            window.prepare=lambda:None
            window.exercise=lambda:window.row.update(forwardingComplete=True)
            window.restore=lambda:window.row.update(restored=True,zeroLoadRestored=True)
            with patch.object(upgrade_functional.time,'monotonic',return_value=deadline+1 if expired else deadline-1):
                with self.assertRaises(ValueError):window.run()
            self.assertFalse(window.row['complete'])

    def test_actual_exercise_refuses_cleanup_before_any_host_or_guest_guard(self):
        window,_=self.window();window.owner.cleanup_mode=True
        window.guard=lambda:self.fail('cleanup cannot launch traffic')
        with self.assertRaises(ValueError):window.exercise()

    def transition_owner(self,functional):
        owner=Genuine241Session.__new__(Genuine241Session);events=[]
        owner.args=types.SimpleNamespace(genuine241_functional=functional)
        owner.row={};owner.functional=None;owner.legacy=object();owner.old=object()
        owner.dynamic_intents={'old-rollback.log':{'attempted':False}}
        owner.vm=types.SimpleNamespace(remote='/tmp/owned-known-kit',save=lambda:None)
        owner.schema_observation=lambda label:events.append(('schema',label))
        owner.stage=lambda:events.append(('stage',))
        owner.arm=lambda:events.append(('arm',))
        owner.provenance=lambda label:events.append(('provenance',label))
        owner.watchdog_check=lambda label:events.append(('watchdog',label))
        owner.command=lambda *a,**k:b'legacy-install-complete\n'
        owner.prove_phase=lambda label,build,rev:events.append(('prove',label,rev))
        owner.retain_logs=lambda label,names,**k:events.append(('logs',label))
        owner.apply_candidate=lambda label:events.append(('apply',label))
        owner.normal_undo_epoch=lambda:events.append(('normal-undo-epoch',))
        owner.rollback_serial=lambda mode:events.append(('rollback-serial',mode))
        owner.disarm=lambda:events.append(('disarm',))
        owner.close_kit=lambda:events.append(('close-kit',))
        owner.snapshot=lambda *a,**k:({}, {})
        owner.correspondence=lambda label,*a:events.append(('correspondence',label))
        owner.guard=lambda:events.append(('guard',))
        return owner,events

    def test_real_transition_keeps_default_cycles_and_selects_narrow_opt_in(self):
        for selected in (False,True):
            owner,events=self.transition_owner(selected)
            class Window:
                def __init__(self,actual):
                    self.row=dict(restored=False,zeroLoadRestored=False)
                    self.actual=actual
                def run(self):
                    events.append(('functional',))
                    self.row.update(restored=True,zeroLoadRestored=True)
            with patch.object(upgrade_functional,'UpgradeFunctionalWindow',Window):
                owner.transition()
            applies=[event for event in events if event[0]=='apply']
            self.assertEqual(applies,[] if selected else [('apply','first'),('apply','final')])
            self.assertEqual(events.count(('prove','genuine241',0)),1)
            self.assertEqual(events.count(('rollback-serial','undo')),1)
            if selected:
                self.assertLess(events.index(('functional',)),events.index(('normal-undo-epoch',)))
                self.assertEqual(owner.row['selectedWorkflow'],'genuine241-functional-and-original-current-undo')
            self.assertTrue(owner.row['normalUndoComplete'])
            self.assertFalse(owner.row['fullHistoricalAcceptance'])

    def test_real_transition_stops_unproved_functional_cleanup_before_current_undo(self):
        owner,events=self.transition_owner(True)
        class Window:
            def __init__(self,actual):self.row=dict(restored=False,zeroLoadRestored=False)
            def run(self):events.append(('functional-unproved',))
        with patch.object(upgrade_functional,'UpgradeFunctionalWindow',Window):
            with self.assertRaises(ValueError):owner.transition()
        self.assertNotIn(('normal-undo-epoch',),events)
        self.assertNotIn(('rollback-serial','undo'),events)
        self.assertNotIn(('disarm',),events);self.assertNotIn(('close-kit',),events)
        self.assertNotIn('complete',owner.row)

    def test_exact_fixture_ipv4_networks_must_be_unused_before_host_start(self):
        env=environment(profile())
        addresses=[dict(ifname='eth0',addr_info=[dict(family='inet',local='192.0.2.20',prefixlen=24)])]
        routes=[dict(dst='default',gateway='192.0.2.1'),dict(dst='192.0.2.0/24',dev='eth0')]
        self.assertTrue(host_prefixes_free(addresses,routes,env))
        for addr,route in (([dict(ifname='old',addr_info=[dict(family='inet',local='10.241.0.2',prefixlen=24)])],routes),
                           ([dict(ifname='old',addr_info=[dict(family='inet',local='10.0.0.2',prefixlen=8)])],routes),
                           (addresses,[dict(dst='10.241.64.3/32',dev='foreign')]),
                           (addresses,[dict(dst='default',gateway='10.241.64.1')]),
                           (addresses,[dict(dst='default',prefsrc='10.241.0.1')]),
                           (addresses,[dict(dev='unread')]),(addresses+addresses,routes)):
            with self.subTest(addresses=addr,routes=route),self.assertRaises(ValueError):
                host_prefixes_free(addr,route,env)

    def test_actual_startup_guard_checks_prefixes_before_image_or_process_mutations(self):
        selected=profile()
        replies=[b'[]',b'[{"ifname":"foreign","addr_info":[{"family":"inet","local":"10.241.0.4","prefixlen":24}]}]',b'[]']
        with patch.object(lab_resume,'Path') as paths, \
             patch.object(lab_resume,'run',side_effect=replies) as run, \
             patch.object(lab_resume,'regular_file',side_effect=AssertionError('image reached before collision guard')):
            paths.return_value.iterdir.return_value=[]
            with self.assertRaisesRegex(ValueError,'overlaps'):lab_resume.assert_upgrade_stopped(selected)
            self.assertEqual(run.call_args_list[-1].args[0],['ip','-j','-4','route','show','table','all'])


class UpgradePassiveWANNativeReadTests(unittest.TestCase):
    """Production carrier program over real private files; only ubus is a fixture."""
    from test_package_idle_upgrade import IdleNativeTests as _Native
    runtime=_Native.runtime
    native=_Native.native

    def capture(self,device_map,*,missing=None,drift=False,master_fault=None):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            fields=dict(ifindex='4\n',iflink='4\n',flags='0x1002\n',type='1\n',address='52:54:00:42:24:02\n')
            for name,value in fields.items():
                if name!=missing:(root/name).write_text(value)
            if master_fault=='regular':(root/'master').write_text('not a symlink')
            elif master_fault=='stat-error':(root/'loop').symlink_to('loop')
            elif master_fault=='readlink-error':(root/'master').symlink_to('bridge')
            program=upgrade_functional.WAN_CARRIER_VIEW
            imports="import * as fs from 'fs';import {connect} from 'ubus';"
            self.assertEqual(program.count(imports),1)
            shim="import * as nativefs from 'fs';let fixtureRoot="+json.dumps(str(root))+";\n"
            stat_path="if(p==='/sys/class/net/eth2/master')return fixtureRoot+'/loop/master';" if master_fault=='stat-error' else ''
            shim+="function mapped(p){"+stat_path+"return fixtureRoot+substr(p,length('/sys/class/net/eth2'));}\n"
            unlink="if(p==='/sys/class/net/eth2/master'&&s!==null)nativefs.unlink(mapped(p));" if master_fault=='readlink-error' else ''
            shim+="let fs={error:()=>nativefs.error(),lstat:(p)=>{let s=nativefs.lstat(mapped(p));"+unlink+"return s;},readfile:(p,n)=>nativefs.readfile(mapped(p),n),readlink:(p)=>nativefs.readlink(mapped(p))};\n"
            mutation="nativefs.writefile(fixtureRoot+'/address','52:54:00:42:24:01\\n');" if drift else ''
            shim+="function connect(a,b){return {call:(o,m,args)=>{"+mutation+"return json("+json.dumps(json.dumps(device_map))+ ");},error:(clear)=>0,disconnect:()=>null};}\n"
            return self.native(program.replace(imports,shim,1).encode())

    def test_real_native_read_preserves_missing_map_mac_and_requires_exact_identity(self):
        device_map={'eth2':dict(present=True,up=False,carrier=False)}
        got=self.capture(device_map);self.assertEqual(got.returncode,0,got.stderr)
        value=json.loads(got.stdout);self.assertEqual(value['deviceMap'],device_map)
        native=dict(ifindex=4,iflink=4,flags=4098,mac='52:54:00:42:24:02',master=None)
        self.assertEqual(value['physicalBefore'],native);self.assertEqual(value['physicalAfter'],native)
        self.assertEqual(upgrade_functional.passive_wan_view(value,native['mac'],native),device_map)
        # The old map-only predicate rejects this captured down-row shape.
        self.assertNotEqual(device_map['eth2'].get('macaddr'),native['mac'])
        for mac in (None,False,42,'52:54:00:42:24:01'):
            bad=copy.deepcopy(value);bad['deviceMap']['eth2']['macaddr']=mac
            with self.subTest(mac=mac),self.assertRaises(ValueError):
                upgrade_functional.passive_wan_view(bad,native['mac'],native)

    def test_real_native_read_refuses_unread_sysfs_and_drift_during_map_read(self):
        device_map={'eth2':dict(present=True,up=False)}
        for fault in ({'missing':'address'},{'missing':'ifindex'},{'drift':True}):
            got=self.capture(device_map,**fault)
            with self.subTest(fault=fault):
                self.assertNotEqual(got.returncode,0);self.assertEqual(got.stdout,b'')

    def test_real_native_read_refuses_regular_master_instead_of_claiming_absence(self):
        got=self.capture({'eth2':dict(present=True,up=False)},master_fault='regular')
        self.assertNotEqual(got.returncode,0);self.assertEqual(got.stdout,b'')
        self.assertIn(b'native master symlink',got.stderr)

    def test_real_native_read_refuses_native_stat_and_readlink_errors(self):
        for fault,reason in (('stat-error',b'readable master or genuine absence'),
                             ('readlink-error',b'readable master symlink')):
            got=self.capture({'eth2':dict(present=True,up=False)},master_fault=fault)
            with self.subTest(fault=fault):
                self.assertNotEqual(got.returncode,0);self.assertEqual(got.stdout,b'')
                self.assertIn(reason,got.stderr)


if __name__=='__main__':unittest.main()
