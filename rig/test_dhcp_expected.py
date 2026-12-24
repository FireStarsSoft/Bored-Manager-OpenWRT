"""Expected-IP initial acquisition guards; controlled socket/RPC, no packets."""
import copy
import hashlib
import importlib.util
import ipaddress
import io
import json
import os
import pathlib
import runpy
import struct
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from dhcp_boot import expected_address_hints
from dhcp_wire import options
from test_dhcp_reacquire import proof, BOOT, LAN, SERVER, CONFIG, NOW
import transport_clients


def hints():
    saved=proof()
    saved.update(kind='DHCP wire emulation; not independent network stacks',vm='QEMU scale rig',newAcknowledged=1000)
    saved['sourceSha256']={n:'2'*64 for n in ['dhcp-wire-vm.py','dhcp_wire.py','dhcp_boot.py','dhcp_renew.py',
        'elapsed_clock.py','load_topology.py','transport_clients.py','observe.py','bm-test.py','rig_cases.py','rig_runner.py']}
    for row in saved['clients']:row.pop('previousXid')
    for name in ['leaseBefore','leaseAfter','configBefore','namespaceRestored']:saved.pop(name)
    return saved


class ExpectedHintTests(unittest.TestCase):
    def test_hints_are_copied_without_claiming_active_leases_or_expiry(self):
        saved=hints();original=copy.deepcopy(saved)
        rows,xids=expected_address_hints(saved,LAN,BOOT,1000,SERVER)
        self.assertEqual(len(rows),1000);self.assertEqual(len(xids),1000)
        rows[0]['state']='pending';xids.clear();self.assertEqual(saved,original)

    def test_foreign_missing_duplicate_or_malformed_hints_refuse(self):
        saved=hints()
        for field,value in [('complete',False),('error',''),('kind','other'),('vm','other'),
                ('ssh','127.0.0.1:2223'),('guestBootId','other'),('lan','10.10.0.1/20'),
                ('requested',True),('acknowledged',999),('newAcknowledged',999),('reusedAcknowledged',True),
                ('clients',[]),('sourceSha256',{})]:
            with self.subTest(field=field),self.assertRaises(ValueError):
                expected_address_hints({**saved,field:value},LAN,BOOT,1000,SERVER)
        for change in [dict(mac=saved['clients'][1]['mac']),dict(ip=saved['clients'][1]['ip']),dict(ip={}),
                dict(xid=2),dict(xid=True),dict(mac='foreign'),dict(hostname='other'),dict(serverMac='other'),dict(state='request')]:
            bad=copy.deepcopy(saved);bad['clients'][0].update(change)
            with self.subTest(change=change),self.assertRaises(ValueError):expected_address_hints(bad,LAN,BOOT,1000,SERVER)
        for count,boot,server in [(999,BOOT,SERVER),(True,BOOT,SERVER),(1000,'other',SERVER),(1000,BOOT,'ff:ff:ff:ff:ff:ff')]:
            with self.subTest(count=count,boot=boot,server=server),self.assertRaises(ValueError):
                expected_address_hints(saved,LAN,boot,count,server)


class ExpectedControllerTests(unittest.TestCase):
    def exercise(self,fault=None,*,real_sync=False):
        spec=importlib.util.spec_from_file_location('dhcp_expected_controller',pathlib.Path(__file__).with_name('dhcp-wire-vm.py'))
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        saved=hints();by_mac={bytes.fromhex(r['mac'].replace(':','')):r for r in saved['clients']}
        pending=[];sent=[];clock=0;native_calls=0;fixture_calls=0;lease_reads=0;config_reads=0;boot_reads=0;time_reads=0;generated_reads=0
        marker_pins={str(i):i for i in range(1003)}
        with tempfile.TemporaryDirectory() as temp:
            root=pathlib.Path(temp);old=root/'old.json';out=root/'new.json'
            old.write_text(json.dumps(saved));pin=hashlib.sha256(old.read_bytes()).hexdigest()
            journal=out.with_suffix('.journal.jsonl')
            real_fsync=os.fsync;syncs=[]
            def sync(fd):
                s=os.fstat(fd);syncs.append((s.st_dev,s.st_ino,s.st_size))
                if real_sync:real_fsync(fd)
            def tick():
                nonlocal clock
                clock+=10000 if fault=='deadline' else .01
                return clock
            def retained(row,lan,directory):
                nonlocal fixture_calls
                fixture_calls+=1
                if fault=='fixture-before' and fixture_calls==1000:raise RuntimeError('fixture index1000 unread')
                return transport_clients.client_identity(row,lan)
            original_lstat=pathlib.Path.lstat
            def lstat(path,*args,**kwargs):
                nonlocal native_calls
                if path.parent==pathlib.Path('/var/run/netns'):
                    native_calls+=1
                    return SimpleNamespace(st_dev=1,st_ino=42+(fault=='namespace-drift' and native_calls>1000),
                        st_mode=0o100444,st_uid=0,st_gid=0)
                return original_lstat(path,*args,**kwargs)
            class Wire:
                closed=False
                def __enter__(self):return self
                def __exit__(self,*args):self.closed=True
                def fileno(self):return -1 if self.closed else 91
                def bind(self,*args):self_test.assertEqual(fixture_calls,1000)
                def setsockopt(self,*args):pass
                def setblocking(self,*args):pass
                def send(self,frame):
                    bootp=frame[42:];opt=options(bootp[240:]);mac=bootp[28:34];xid=struct.unpack_from('!I',bootp,4)[0]
                    row=by_mac[mac];kind=2 if opt[53]==b'\x01' else 5
                    sent.append((mac,xid,kind))
                    durable=json.loads(journal.read_text().splitlines()[-1])
                    self_test.assertEqual((durable['phase'],durable['mac'],durable['xid']),('send-intent',mac.hex(':'),xid))
                    native=journal.stat()
                    self_test.assertEqual(syncs[-1],(native.st_dev,native.st_ino,native.st_size))
                    self_test.assertEqual(opt[50],ipaddress.IPv4Address(row['ip']).packed)
                    self_test.assertNotIn(xid,{r['xid'] for r in saved['clients']})
                    response=dict(mac=mac,xid=xid,kind=kind,server=str(LAN.ip),ip=row['ip'],sourceMac=SERVER,
                        options={1:LAN.network.netmask.packed,51:struct.pack('!I',43200)})
                    if fault in ('foreign-nak','stale-nak','foreign-server-nak') and kind==5:
                        pending.append({**response,'kind':6,**({'mac':b'foreign'} if fault=='foreign-nak' else
                            {'xid':99999999} if fault=='stale-nak' else {'server':'10.10.0.2'})})
                    if fault=='nak' and kind==5:response.update(kind=6,ip='0.0.0.0')
                    if (fault=='offer' and kind==2 or fault=='ack' and kind==5
                            or fault=='partial' and kind==2 and row['hostname']=='bmr-wire0002'):
                        response['ip']='10.10.7.1'
                    pending.append(response)
                    return len(frame)
                def recv(self,*args):return pending.pop(0)
            self_test=self
            lease_text='\n'.join(f"{NOW+43200} {r['mac']} {r['ip']} {r['hostname']} *" for r in saved['clients'])
            def remote(argv,**kwargs):
                nonlocal lease_reads,config_reads,boot_reads,time_reads,generated_reads
                cmd=argv[-1]
                if cmd=='ubus call system board':value=json.dumps(dict(hostname='bm-scale-s500',model='QEMU fixture',release=dict(target='x86/64')))
                elif cmd=='ubus call network.interface.lan status':value=json.dumps(dict(up=True,l3_device='br-lan',**{'ipv4-address':[dict(address='10.10.0.1',mask=21)]}))
                elif cmd=='cat /proc/sys/kernel/random/boot_id':
                    boot_reads+=1;value='other' if fault=='boot' and boot_reads>1 else BOOT
                elif cmd.startswith('find /etc/config'):
                    config_reads+=1;value='changed' if fault=='config' and config_reads>1 else CONFIG
                elif cmd=='date +%s':
                    time_reads+=1;value=str(NOW-1 if fault=='time' and time_reads>1 else NOW)
                elif cmd=='cat /sys/class/net/br-lan/address':value=SERVER
                elif cmd.startswith('ubus -t 5 call service list '):value=json.dumps(dict(dnsmasq=dict(instances=dict(cfg=dict(running=True,pid=42,command=['/usr/sbin/dnsmasq','-C','/var/etc/dnsmasq.conf.cfg'])))))
                elif cmd=='cat /var/etc/dnsmasq.conf.cfg':
                    generated_reads+=1;value='dhcp-leasefile='+('/other' if fault=='source-path' or fault=='source-path-drift' and generated_reads>1 else '/tmp/dhcp.leases')+'\n'
                elif cmd=='cat /tmp/dhcp.leases':
                    lease_reads+=1;value='' if lease_reads==1 or fault=='lease' else lease_text
                    if fault=='input' and lease_reads==2:old.write_text('{}')
                else:raise AssertionError('unexpected read '+cmd)
                return subprocess.CompletedProcess(argv,0,stdout=value.encode(),stderr=b'')
            real_dir=pathlib.Path.is_dir;real_iter=pathlib.Path.iterdir
            def is_dir(p):return True if str(p)=='/sys/class/net/bmr-lan/bridge' else real_dir(p)
            def iterdir(p):return iter([pathlib.Path('bmr-tap')]) if str(p)=='/sys/class/net/bmr-lan/brif' else real_iter(p)
            wire=Wire()
            with patch.dict(os.environ,RIG_TARGET='vm',RIG_MODE='maintenance'),patch.object(module,'ssh_args',return_value=[]), \
                    patch.object(module.subprocess,'run',side_effect=remote),patch.object(module.subprocess,'check_output',return_value=b'[]'), \
                    patch.object(pathlib.Path,'is_dir',is_dir),patch.object(pathlib.Path,'iterdir',iterdir),patch.object(pathlib.Path,'lstat',lstat), \
                    patch.object(module,'elapsed_now',side_effect=tick),patch.object(module.socket,'socket',return_value=wire), \
                    patch.object(module.select,'select',side_effect=lambda *a:([wire],[],[]) if pending else ([],[],[])), \
                    patch.object(module,'reply',side_effect=lambda a:a),patch.object(module.secrets,'randbits',return_value=20000), \
                    patch.object(transport_clients,'existing_client',side_effect=retained), \
                    patch.object(transport_clients.ReadyRetirementIO,'root_stamp',return_value=[1,2,3]), \
                    patch.object(transport_clients.ReadyRetirementIO,'markers',return_value=({},marker_pins)), \
                    patch.object(module.os,'fsync',side_effect=sync),patch('builtins.print'):
                code=module.main(['--identity',str(root/'.secrets/id'),'--known-hosts','unused','--output',str(out),
                    '--clients','1000','--expected-addresses',str(old),'--expected-addresses-sha256',pin])
            report=json.loads(out.read_text());events=[json.loads(l) for l in journal.read_text().splitlines()]
            self.assertTrue(report['journal']['closed']);self.assertTrue(report['rawSocketClosed'])
            self.assertEqual(report['journal']['sha256'],hashlib.sha256(journal.read_bytes()).hexdigest())
            return code,report,sent,events,fixture_calls

    def test_new1000_ack_active_lease_and_fixture_closing(self):
        # Keep one complete1000 path on actual fsync. Repeated protocol fault
        # matrices use the counted FD/inode/size boundary above, avoiding tens
        # of thousands of redundant physical disk syncs in the local budget.
        code,report,sent,events,calls=self.exercise(real_sync=True)
        self.assertEqual(code,0);self.assertTrue(report['complete']);self.assertEqual(calls,2000)
        self.assertEqual(report['newAcknowledged'],1000);self.assertEqual(report['reusedAcknowledged'],0)
        self.assertEqual(report['expectedAddresses']['newlyAcquired'],1000)
        for flag in ['configUnchanged','bootUnchanged','inputUnchanged','sourceUnchanged','fixtureUnchanged','leaseSourceUnchanged']:
            self.assertIs(report[flag],True)
        self.assertEqual(sum(e['phase']=='new-ACK' for e in events),1000)

    def test_matching_nak_alternative_offer_ack_stop_without_fallback(self):
        for fault,kind in [('offer',2),('ack',5),('nak',5)]:
            with self.subTest(fault=fault):
                code,report,sent,events,_=self.exercise(fault,real_sync=fault=='nak')
                self.assertEqual(code,1);self.assertFalse(report['complete']);self.assertEqual(report['acknowledged'],0)
                self.assertEqual(sent[-1][2],kind);self.assertEqual(len(sent),1 if fault=='offer' else 2)
                self.assertIn(events[-2]['reason'],('alternate-IP','matching-NAK'));self.assertEqual(events[-1]['phase'],'stopped')

    def test_unrelated_naks_do_not_stop_the_matching_transaction(self):
        for fault in ('foreign-nak','stale-nak','foreign-server-nak'):
            with self.subTest(fault=fault):
                code,report,_,_,_=self.exercise(fault)
                self.assertEqual(code,0);self.assertEqual(report['acknowledged'],1000);self.assertEqual(report['nakCount'],0)

    def test_prepacket_and_full_closing_refusals(self):
        for fault in ('fixture-before','source-path','namespace-drift','source-path-drift','lease','boot','config','input','time','deadline'):
            with self.subTest(fault=fault):
                code,report,sent,_,_=self.exercise(fault)
                self.assertEqual(code,1);self.assertFalse(report['complete']);self.assertIn('error',report)
                if fault in ('fixture-before','source-path','deadline'):self.assertEqual(sent,[])

    def test_partial_acks_and_first_refusal_are_durable_and_not_promoted(self):
        code,report,_,events,_=self.exercise('partial')
        self.assertEqual(code,1);self.assertEqual(report['acknowledged'],1);self.assertFalse(report['complete'])
        self.assertEqual(sum(e['phase']=='new-ACK' for e in events),1)
        self.assertEqual(events[-2]['reason'],'alternate-IP');self.assertTrue(report['leaseStopObservationComplete'])


class ExpectedPlanTests(unittest.TestCase):
    def test_plan_pair_count_scope_and_default_equivalence(self):
        from rig_cases import plan_case,load_profile
        with tempfile.TemporaryDirectory() as temp:
            root=pathlib.Path(temp);profile=root/'profile.json'
            profile.write_text(json.dumps(dict(schema=1,role='scale',name='bm-scale-s500',host='127.0.0.1',port=2222,rigRoot=str(root/'rig'))))
            p=load_profile(profile);base=dict(maintenance=True,lan=1000)
            default=plan_case('dhcp',p,base,root/'raw.json')
            self.assertEqual(default,plan_case('dhcp',p,{**base,'expected_addresses':None,'expected_addresses_sha256':None},root/'raw.json'))
            options={**base,'expected_addresses':str(root/'hints.json'),'expected_addresses_sha256':'a'*64}
            planned=plan_case('dhcp',p,options,root/'raw.json')
            self.assertEqual(planned['argv'].count('--expected-addresses'),1)
            self.assertEqual(planned['argv'].count('--expected-addresses-sha256'),1)
            self.assertEqual(planned['timeoutSeconds'],900);self.assertEqual(default['timeoutSeconds'],1800)
            for change in [dict(lan=999),dict(expected_addresses=''),dict(expected_addresses=False),dict(expected_addresses_sha256=''),
                    dict(expected_addresses_sha256='Z'*64),dict(wire_clients='other'),dict(cached_addresses='other',cached_addresses_sha256='a'*64),
                    dict(reacquire_addresses='other',reacquire_addresses_sha256='a'*64),dict(wait_expected_cached_offer=True)]:
                with self.subTest(change=change),self.assertRaises(ValueError):plan_case('dhcp',p,{**options,**change},root/'raw.json')
            with self.assertRaises(ValueError):plan_case('forwarding',p,options,root/'raw.json')

    def test_real_cli_parser_forwards_expected_pair_and_bad_modes_make_no_output(self):
        with tempfile.TemporaryDirectory() as temp:
            root=pathlib.Path(temp);profile=root/'profile.json';out=root/'evidence'
            profile.write_text(json.dumps(dict(schema=1,role='scale',name='bm-scale-s500',host='127.0.0.1',port=2222,rigRoot=str(root/'rig'))))
            main=runpy.run_path(str(pathlib.Path(__file__).with_name('bm-test.py')))['main']
            argv=['bm-test.py','plan','dhcp','--profile',str(profile),'--out',str(out),'--lan','1000','--maintenance',
                '--expected-addresses',str(root/'hints'),'--expected-addresses-sha256','a'*64]
            with patch.object(sys,'argv',argv),patch('builtins.print') as output:
                self.assertEqual(main(),0)
            planned=json.loads(output.call_args[0][0]);self.assertIn('--expected-addresses',planned['argv']);self.assertFalse(out.exists())
            cli=pathlib.Path(__file__).with_name('dhcp-wire-vm.py')
            prefix=['--identity','unused','--known-hosts','unused','--output',str(root/'raw.json')]
            code=runpy.run_path(str(cli))['main']
            for flags in [[],['--expected-addresses-sha256','a'*64],['--expected-addresses-sha256','a'*64,'--clients','999'],
                    ['--expected-addresses-sha256','a'*64,'--clients','1000','--resume','other'],
                    ['--expected-addresses-sha256','a'*64,'--clients','1000','--topology','other','--lan-name','lan']]:
                with patch.dict(os.environ,RIG_TARGET='vm',RIG_MODE='maintenance'),patch.object(sys,'stderr',io.StringIO()),self.subTest(flags=flags),self.assertRaises(SystemExit):
                    code(prefix+['--expected-addresses','unused']+flags)
                self.assertFalse((root/'raw.json').exists())


if __name__=='__main__':unittest.main()
