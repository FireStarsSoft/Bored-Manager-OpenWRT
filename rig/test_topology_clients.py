import ipaddress
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from unittest.mock import patch

from flow_batch import run_batch
from host_topology import HostTopology
from load_topology import topology
from topology_clients import TopologyClients, legacy_deleted_client, wait_removed
from transport_clients import client_identity, run


def initial_neighbor_snapshot():
    """Read real shared-host counters while the flow test stays isolated.

    Only this read-only child enters the initial network namespace. The flow
    engine and all test interfaces remain in the private test namespaces.
    """
    code=('import json,sys; sys.path.insert(0,sys.argv[1]); '
          'from host_neighbors import snapshot; print(json.dumps(snapshot()))')
    return json.loads(run(['nsenter','--net=/proc/1/ns/net',sys.executable,'-c',code,
                          str(pathlib.Path(__file__).resolve().parent)]))


def kernel_child():
    """Run inside a newly created, empty Linux network namespace only."""
    if {r['ifname'] for r in json.loads(run(['ip','-j','link','show']))}!={'lo'}:
        raise ValueError('kernel test requires an empty enclosing namespace')
    if os.stat('/proc/self/ns/mnt').st_ino == int(os.environ['BM_TOPOLOGY_PARENT_MOUNT_NS']):
        raise ValueError('kernel test requires a private mount namespace')
    # Named client netns entries are otherwise global even inside the outer
    # test network namespace, colliding with a live multi-LAN test.
    run(['mount','-t','tmpfs','-o','mode=755','bm-topology-test','/run/netns'])
    run(['ip','link','set','lo','up'])
    for name in ['bmr-lan','bmr-wan']:
        run(['ip','link','add',name,'type','bridge']);run(['ip','link','set',name,'up'])
    plan=topology('multi');lan=plan['lans'][0];subnet=ipaddress.ip_interface(lan['gateway']+'/22')
    planned=lan['clients'][0];row=dict(ip=planned['address'],mac=planned['mac'])
    selected={**client_identity(row,subnet,lan),'lan':lan['name'],'wan':'fixture-peer','wanIp':row['ip'],'table':10001,'pref':20000}
    with tempfile.TemporaryDirectory(prefix='bm-topology-client-') as temporary:
        host=HostTopology(plan,pathlib.Path(temporary)/'host');host.prepare()
        clients=TopologyClients(plan,pathlib.Path(temporary)/'clients');process=None
        try:
            run(['ip','addr','add',lan['gateway']+'/22','dev',lan['bridge']])
            run(['ip','addr','add','10.64.0.1/32','dev','lo'])
            clients.prepare([selected])
            with patch('host_neighbors.snapshot',side_effect=initial_neighbor_snapshot):
                good=run_batch([selected],{},lambda:None)
                if good['complete'] is not True or len(good['observed'])!=2:raise AssertionError(good)
                bad=run_batch([{**selected,'wanIp':'10.31.0.101'}],{},lambda:None)
            for value in [good,bad]:
                if value['hostNeighbors']['complete'] is not True:
                    raise AssertionError('real shared-host counter guard did not complete')
            if bad['complete'] is not False or len(bad['observed'])!=2 or 'actual WAN source' not in bad.get('error',''):
                raise AssertionError('wrong actual source was accepted')
            process=subprocess.Popen(['ip','netns','exec',selected['namespace'],'sleep','2'])
            deadline=time.monotonic()+1
            while not run(['ip','netns','pids',selected['namespace']]).strip():
                if time.monotonic()>=deadline:raise AssertionError('test process did not enter namespace')
                time.sleep(.01)
            try:clients.restore()
            except ValueError as error:
                if 'process remains' not in str(error):raise
            else:raise AssertionError('client containing a process was removed')
            process.wait(timeout=5);process=None
            with patch('topology_clients.wait_removed', side_effect=ValueError('fixture removal interrupted')):
                try: clients.restore()
                except ValueError as error:
                    if str(error) != 'fixture removal interrupted': raise
                else: raise AssertionError('fixture did not interrupt cleanup')
            if clients.report['clients'][0]['state'] != 'deleting':
                raise AssertionError('deletion intent was not journaled')
            wait_removed(selected['namespace'], selected['veth'], clients.report['clients'][0]['hostIndex'])
            # Inject the observed RTM_GETLINK race, then use the real kernel
            # dump as the absence oracle inside this isolated namespace.
            actual_run = subprocess.run
            wanted = ['ip', '-j', 'link', 'show', 'dev', selected['veth']]
            checked = {'injected': False, 'dumped': False}
            def raced_read(argv, *args, **kwargs):
                if argv == wanted and not checked['injected']:
                    checked['injected'] = True
                    return subprocess.CompletedProcess(argv, 2, b'', b'RTNETLINK answers: No such device\n')
                if checked['injected'] and argv == wanted[:-2]:
                    checked['dumped'] = True
                return actual_run(argv, *args, **kwargs)
            with patch('transport_clients.subprocess.run', side_effect=raced_read):
                clients.restore()
            if checked != {'injected': True, 'dumped': True}:
                raise AssertionError('removed-link race did not consult real kernel inventory')
            if clients.report['restored'] is not True:raise AssertionError('client cleanup was not proved')
        finally:
            if process is not None:process.wait(timeout=5)
            if not clients.report['restored']:clients.restore()
            run(['ip','addr','del',lan['gateway']+'/22','dev',lan['bridge']])
            run(['ip','addr','del','10.64.0.1/32','dev','lo'])
            host.restore()
        if any(pathlib.Path('/var/run/netns',r['identity']['namespace']).exists() for r in clients.report['clients']):
            raise AssertionError('owned client namespace remains')


@unittest.skipUnless(sys.platform=='linux' and os.environ.get('BM_TOPOLOGY_NETNS_TEST')=='1',
                     'explicit isolated Linux topology namespace test')
class TopologyClientsKernelTests(unittest.TestCase):
    def test_real_tcp_udp_wrong_source_process_refusal_and_owned_cleanup(self):
        name='bmr-toptest-'+uuid.uuid4().hex[:8]
        subprocess.run(['ip','netns','add',name],check=True,capture_output=True)
        try:
            got=subprocess.run(['ip','netns','exec',name,'unshare','--mount','--propagation','private',
                                sys.executable,str(pathlib.Path(__file__).resolve()),'--kernel-child'],
                               capture_output=True,timeout=90,
                               env={**os.environ,'BM_TOPOLOGY_PARENT_MOUNT_NS':str(os.stat('/proc/self/ns/mnt').st_ino)})
            self.assertEqual(got.returncode,0,got.stderr.decode())
        finally:subprocess.run(['ip','netns','delete',name],check=True,capture_output=True)


class TopologyRemovalTests(unittest.TestCase):
    def test_waits_for_delayed_veth_without_deleting_or_accepting_another_identity(self):
        with patch('topology_clients.pathlib.Path.exists', return_value=False), \
                patch('topology_clients.link', side_effect=[{'ifindex':42},{'ifindex':42},None]), \
                patch('topology_clients.time.sleep') as sleep:
            wait_removed('fixture', 'veth', 42)
            self.assertEqual(sleep.call_count, 2)
        with patch('topology_clients.pathlib.Path.exists', return_value=False), \
                patch('topology_clients.link', return_value={'ifindex':43}), self.assertRaisesRegex(ValueError, 'identity changed'):
            wait_removed('fixture', 'veth', 42)

    def test_timeout_keeps_incomplete_removal_failed(self):
        with patch('topology_clients.pathlib.Path.exists', return_value=False), \
                patch('topology_clients.link', return_value={'ifindex':42}), self.assertRaisesRegex(ValueError, 'bounded wait'):
            wait_removed('fixture', 'veth', 42, timeout=0)
        with patch('topology_clients.pathlib.Path.exists', return_value=True), \
                patch('topology_clients.link', return_value=None), self.assertRaisesRegex(ValueError, 'bounded wait'):
            wait_removed('fixture', 'veth', 42, timeout=0)

    def test_legacy_failure_identifies_only_last_attempted_deletion_and_exact_journal(self):
        value = dict(clients=[dict(state='ready',identity={'namespace':'first'}),
                              dict(state='ready',identity={'namespace':'second'}),
                              dict(state='restored',identity={'namespace':'third'})])
        failed = dict(hostRecoveryError='ValueError: client namespace did not disappear', clientOwnership=value)
        self.assertEqual(legacy_deleted_client(failed, value), 'second')
        with self.assertRaises(ValueError): legacy_deleted_client({**failed,'hostRecoveryError':'another error'},value)
        with self.assertRaises(ValueError): legacy_deleted_client(failed,{'clients':[]})
        wrong = dict(clients=[value['clients'][0],value['clients'][2],value['clients'][1]])
        with self.assertRaises(ValueError): legacy_deleted_client({**failed,'clientOwnership':wrong},wrong)


if __name__=='__main__':
    if sys.argv[1:]==['--kernel-child']:kernel_child()
    else:unittest.main()
