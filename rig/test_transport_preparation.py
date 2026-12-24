import copy
import hashlib
import ipaddress
import io
import json
import pathlib
import runpy
import shlex
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack, redirect_stdout
from unittest.mock import Mock, patch

from rig_cases import load_profile, plan_case
from transport_clients import client_identity

RIG = pathlib.Path(__file__).resolve().parent
transport = runpy.run_path(str(RIG/'transport-vm.py'))
firewall = runpy.run_path(str(RIG/'host-bridge-firewall.py'))
case_cli = runpy.run_path(str(RIG/'bm-test.py'))
BOOT = 'e288d09b-8f3f-48f4-8040-d164cf79ea6a'


class TransportPreparationTests(unittest.TestCase):
    def exercise(self, count=1000, *, prepare=True, failure=None, existing=False, forwarding_argv=None):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp); work = root/'work'; work.mkdir()
            (work/'qemu.pid').write_text('741')
            wire = root/'wire.json'; wire.write_text('{}')
            output = root/'raw.json'
            rows = [dict(ip=str(ipaddress.IPv4Address('10.10.0.1')+i),
                         mac='02:42:39:'+':'.join(f'{b:02x}' for b in i.to_bytes(3, 'big')))
                    for i in range(1, count+1)]
            sessions = [dict(section=f'r{i}', ip=f'10.64.{i//250}.{i%250+1}', status='up')
                        for i in range(1, (count+1)//2+1)]
            assignments = [dict(row, wan=sessions[i//2]['section'], wanIp=sessions[i//2]['ip'],
                                wanStatus='bound', table=10000+i//2) for i, row in enumerate(rows)]
            calls = []; finished = [False]
            def run(argv, **kwargs):
                self.assertEqual(argv[0], 'fake-ssh', 'no real subprocess may run in this unit fixture')
                command = argv[1]; calls.append(command)
                if command.startswith('ubus '):
                    tokens = shlex.split(command); obj, method = tokens[4:6]
                    body = json.loads(tokens[6])
                    if obj == 'system': value = dict(hostname='bm-scale-s500', release=dict(target='x86/64'))
                    elif obj == 'network.interface.lan': value = dict(up=True, **{'ipv4-address':[dict(address='10.10.0.1',mask=21)]})
                    elif method == 'info': value = dict(read=True,complete=True)
                    else:
                        data = sessions if method == 'sessions' else assignments
                        if failure == 'binding' and method == 'assignments' and sum('assignments' in c for c in calls)>2:
                            data = [dict(r, wan='changed') for r in data]
                        offset=body['offset']; value={method:data[offset:offset+500], 'offset':offset,
                            'limit':500,'total':len(data),'capped':offset+500<len(data),'read':True,'complete':True}
                        value['filtered' if method=='sessions' else 'filteredCount']=len(data)
                    return subprocess.CompletedProcess(argv, 0, json.dumps(value).encode(), b'')
                value = BOOT if 'boot_id' in command else '1792169185' if command == 'date +%s' else ''
                return subprocess.CompletedProcess(argv, 0, value.encode(), b'')
            original_read_bytes = pathlib.Path.read_bytes
            original_read_text = pathlib.Path.read_text
            original_iterdir = pathlib.Path.iterdir
            def read_bytes(p):
                if str(p).replace('\\','/') == '/proc/741/cmdline':
                    return f'qemu\0file={work}/openwrt.img,if=virtio,format=raw\0hostfwd=tcp:127.0.0.1:2222-:22\0'.encode()
                value = original_read_bytes(p)
                if failure in ('source-read','lease-source-read') and finished[0] and p.name == 'transport_client.py':
                    raise OSError('closing source unreadable')
                if failure == 'source' and finished[0] and p.name == 'transport_client.py': return value+b'changed'
                return value
            def read_text(p, *args, **kwargs):
                if str(p).replace('\\','/') == '/proc/meminfo': return 'MemAvailable: 4000000 kB\n'
                return original_read_text(p,*args,**kwargs)
            def iterdir(p):
                if str(p).replace('\\','/') == '/sys/class/net/bmr-lan/brif': return iter([pathlib.Path('bmr-tap0')])
                return original_iterdir(p)
            case=self
            class Neighbors:
                def __init__(self, report, clients, save): self.report=report;self.save=save
                def start(self): self.report['hostNeighbors']=dict(before=dict(boot='host-boot'))
                def finish(self):
                    finished[0]=True
                    self.report['hostNeighbors'].update(after=dict(boot='host-boot'),complete=failure!='neighbor')
                    if prepare:
                        case.assertFalse(self.report['complete']);case.assertFalse(self.report['prepared'])
                        self.save()
                        saved=json.loads(output.read_bytes())
                        case.assertFalse(saved['complete']);case.assertFalse(saved['prepared'])
                    return failure!='neighbor'
            ensured = Mock(side_effect=(RuntimeError('ownership differs') if failure=='ownership' else
                                        lambda row,lan,directory:client_identity(row,lan)))
            retained = Mock(side_effect=(RuntimeError('existing-clients-only refuses fixture') if failure=='existing' else
                                         lambda row,lan,directory:client_identity(row,lan)))
            verified = Mock(side_effect=ValueError('stale ACK') if failure in ('lease','lease-source-read') else None,
                            return_value=rows)
            argv=['transport-vm.py','--identity',str(root/'.secrets/id_rig'),'--known-hosts',str(root/'.secrets/known_hosts'),
                  '--wire-clients',str(wire),'--output',str(output),'--clients',str(count)]
            if prepare: argv+=['--prepare-only']
            if existing: argv+=['--existing-clients-only']
            if forwarding_argv is not None:
                # Preserve the real notify plan's mode/count/flags. Only fixture
                # file paths are redirected to this isolated local fake plane.
                planned = list(forwarding_argv)
                start = next(i for i, value in enumerate(planned) if value.endswith('/transport-vm.py'))
                planned = ['transport-vm.py'] + planned[start+1:]
                for option in ('--identity','--known-hosts','--wire-clients','--output'):
                    planned[planned.index(option)+1] = argv[argv.index(option)+1]
                self.assertEqual(planned[planned.index('--clients')+1],str(count))
                argv = planned
            g=transport['main'].__globals__
            with ExitStack() as stack:
                stack.enter_context(patch.dict(g,dict(ssh_args=lambda *a:['fake-ssh'],NeighborWatch=Neighbors,
                    read_limits=lambda remote:{},validate_limits=lambda value,count:value,arp_overflows=lambda raw:0,
                    verified_clients=verified,active_leases=lambda *a:{},ensure_client=ensured,existing_client=retained,
                    read_peer_state=lambda *a,**k:dict(complete=True))))
                stack.enter_context(patch.object(pathlib.Path,'read_bytes',read_bytes))
                stack.enter_context(patch.object(pathlib.Path,'read_text',read_text))
                stack.enter_context(patch.object(pathlib.Path,'iterdir',iterdir))
                stack.enter_context(patch.object(g['os'],'geteuid',return_value=0,create=True))
                stack.enter_context(patch.dict(g['os'].environ,dict(RIG_TARGET='vm',RIG_MODE='maintenance')))
                stack.enter_context(patch.object(g['subprocess'],'run',side_effect=run))
                sockets=stack.enter_context(patch.object(g['socket'],'socket',side_effect=RuntimeError('traffic boundary')))
                stack.enter_context(patch.object(sys,'argv',argv))
                rc=transport['main']()
                if existing:
                    ensured.assert_not_called()
                    self.assertEqual(retained.call_count,1 if failure=='existing' else count)
            return rc,json.loads(output.read_bytes()),ensured.call_count,sockets.call_count

    def test_existing_only_cli_validates_without_creation_in_both_modes(self):
        for prepare in (True,False):
            with self.subTest(prepare=prepare):
                rc,row,created,sockets=self.exercise(1,prepare=prepare,existing=True)
                self.assertEqual(created,0);self.assertTrue(row['existingClientsOnly'])
                self.assertEqual((rc,sockets),(0,0) if prepare else (1,1))
                if prepare:
                    self.assertTrue(row['prepared']);self.assertFalse(row['trafficAttempted'])
                    self.assertIn('validated only',row['limitations'][0])
                else:self.assertEqual(row['error'],'traffic boundary')

    def test_existing_only_cli_failure_never_creates_or_starts_traffic(self):
        for prepare in (True,False):
            with self.subTest(prepare=prepare):
                rc,row,created,sockets=self.exercise(1,prepare=prepare,existing=True,failure='existing')
                self.assertEqual((rc,created,sockets),(1,0,0))
                self.assertFalse(row['complete']);self.assertIn('existing-clients-only refuses',row['error'])

    def test_preparation_checks_all_selected_clients_without_starting_traffic(self):
        for count in (1,1000):
            with self.subTest(count=count):
                rc,row,created,sockets=self.exercise(count)
                self.assertEqual((rc,created,sockets),(0,count,0))
                self.assertEqual(row['task'],'TCP/UDP fixture preparation')
                self.assertTrue(row['prepared']);self.assertTrue(row['sourceClosingEqual'])
                self.assertEqual(row['preparedClients'],count);self.assertEqual(len(row['selected']),count)
                self.assertFalse(row['trafficAttempted']);self.assertEqual(row['observed'],[])
                self.assertEqual(row['results'],[]);self.assertNotIn('listeners',row)

    def test_existing_lease_and_ownership_refusals_precede_traffic(self):
        for failure in ('lease','ownership'):
            with self.subTest(failure=failure):
                rc,row,created,sockets=self.exercise(failure=failure)
                self.assertEqual(rc,1);self.assertFalse(row['complete']);self.assertFalse(row['prepared'])
                self.assertEqual(sockets,0);self.assertEqual(created,0 if failure=='lease' else 1)

    def test_binding_and_closing_failures_never_qualify_preparation(self):
        for failure in ('binding','neighbor','source'):
            with self.subTest(failure=failure):
                rc,row,created,sockets=self.exercise(failure=failure)
                self.assertEqual((rc,created,sockets),(1,1000,0));self.assertFalse(row['complete'])
                if failure=='source': self.assertFalse(row['sourceClosingEqual'])

    def test_unreadable_source_closing_publishes_failed_result_and_preserves_primary(self):
        for failure in ('source-read','lease-source-read'):
            with self.subTest(failure=failure):
                rc,row,created,sockets=self.exercise(failure=failure)
                self.assertEqual(rc,1);self.assertFalse(row['complete']);self.assertFalse(row['prepared'])
                self.assertFalse(row['sourceClosingEqual']);self.assertEqual(sockets,0)
                self.assertIn('closing source unreadable',row['closingErrors'][0])
                if failure=='lease-source-read': self.assertEqual(row['error'],'stale ACK')

    def test_default_mode_still_reaches_original_traffic_branch(self):
        rc,row,created,sockets=self.exercise(1,prepare=False)
        self.assertEqual((rc,created,sockets),(1,1,1))
        self.assertEqual(row['task'],'TCP/UDP functional forwarding')
        self.assertNotIn('prepared',row);self.assertNotIn('sourceClosingEqual',row)
        self.assertEqual(row['error'],'traffic boundary')

    def test_case_plan_propagates_only_explicit_forwarding_preparation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);p=root/'profile.json';p.write_text(json.dumps(dict(schema=1,role='scale',name='bm-scale-s500',host='127.0.0.1',port=2222,rigRoot=str(root/'rig'))))
            profile=load_profile(p)
            for count in (1,1000):
                options=dict(maintenance=True,lan=count,wire_clients=str(root/'wire.json'))
                default=plan_case('forwarding',profile,options,root/'raw.json')
                prepared=plan_case('forwarding',profile,{**options,'prepare_only':True},root/'raw.json')
                self.assertNotIn('--prepare-only',default['argv']);self.assertIn('--prepare-only',prepared['argv'])
                self.assertEqual(default['timeoutSeconds'],prepared['timeoutSeconds'])
                self.assertIn('no forwarding',prepared['proves'])
            for case in ('dhcp','dhcp-renew','inventory'):
                with self.assertRaisesRegex(ValueError,'only to forwarding'):
                    plan_case(case,profile,dict(maintenance=True,lan=1000,prepare_only=True),root/'raw.json')

    def test_existing_only_forwarding_plan_is_explicit_and_strict_boolean(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);p=root/'profile.json'
            p.write_text(json.dumps(dict(schema=1,role='scale',name='bm-scale-s500',host='127.0.0.1',port=2222,rigRoot=str(root/'rig'))))
            profile=load_profile(p);options=dict(maintenance=True,lan=1000,wire_clients=str(root/'wire.json'))
            legacy=plan_case('forwarding',profile,options,root/'raw.json')
            explicit_false=plan_case('forwarding',profile,{**options,'existing_clients_only':False},root/'raw.json')
            self.assertEqual(legacy,explicit_false)
            for prepare in (False,True):
                got=plan_case('forwarding',profile,{**options,'prepare_only':prepare,'existing_clients_only':True},root/'raw.json')
                self.assertEqual(got['argv'].count('--existing-clients-only'),1)
                self.assertEqual('--prepare-only' in got['argv'],prepare)
                self.assertEqual(got['timeoutSeconds'],legacy['timeoutSeconds'])
            for value in (None,0,1,'true',[]):
                with self.subTest(value=value),self.assertRaisesRegex(ValueError,'requires a boolean'):
                    plan_case('forwarding',profile,{**options,'existing_clients_only':value},root/'raw.json')
            for case in ('dhcp','dhcp-renew','inventory'):
                with self.subTest(case=case),self.assertRaisesRegex(ValueError,'only to forwarding'):
                    plan_case(case,profile,{**options,'existing_clients_only':True},root/'raw.json')

    def test_existing_only_public_cli_plan_and_run_preserve_same_forwarding_entry(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);p=root/'profile.json'
            p.write_text(json.dumps(dict(schema=1,role='scale',name='bm-scale-s500',host='127.0.0.1',port=2222,rigRoot=str(root/'rig'))))
            g=case_cli['main'].__globals__
            for command in ('plan','run'):
                argv=['bm-test.py',command,'forwarding','--profile',str(p),'--out',str(root/'out'),
                      '--lan','1000','--wire-clients',str(root/'wire.json'),'--maintenance','--existing-clients-only']
                runner=Mock(return_value=dict(state='passed',complete=True))
                with patch.dict(g,run_case=runner),patch.object(sys,'argv',argv), \
                        patch.object(sys,'platform','linux'),redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(case_cli['main'](),0)
                if command=='plan':
                    runner.assert_not_called();plan=json.loads(output.getvalue())
                else:
                    runner.assert_called_once();plan=runner.call_args.args[0]
                    self.assertIs(runner.call_args.args[3]['existing_clients_only'],True)
                self.assertIn('--existing-clients-only',plan['argv'])
                self.assertTrue(any(str(value).endswith('transport-vm.py') for value in plan['argv']))

    def test_firewall_requires_complete_current_full_count_preparation(self):
        _,row,_,_=self.exercise()
        profile=dict(rigRoot=str(pathlib.Path(row['namespaceInventory']).parent.parent))
        validate=firewall['validate_forwarding'];host=dict(bootId='host-boot')
        validate(row,profile,host)
        for field,value in [('complete',False),('prepared',False),('trafficAttempted',True),
                            ('sourceClosingEqual',False),('preparedClients',1),('results',[{}]),
                            ('observed',[{}]),('errors',['failed']),('selected',[]),('listeners',{}),('closingErrors',['failed'])]:
            with self.subTest(field=field),self.assertRaises(ValueError):validate({**row,field:value},profile,host)
        for name in row['sourceSha256']:
            changed=copy.deepcopy(row);changed['sourceSha256'][name]='0'*64
            with self.subTest(name=name),self.assertRaisesRegex(ValueError,'source provider differs'):validate(changed,profile,host)
        changed=copy.deepcopy(row);changed['sourceSha256'].pop(next(iter(changed['sourceSha256'])))
        with self.assertRaisesRegex(ValueError,'incomplete'):validate(changed,profile,host)
        legacy={**row,'task':'TCP/UDP functional forwarding','complete':False,'results':[dict(exit=1)]}
        validate(legacy,profile,host)  # Historical failed traffic remains creation evidence only.


if __name__=='__main__':unittest.main()
