import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
import uuid

from host_topology import HostTopology
from load_topology import topology


@unittest.skipUnless(sys.platform == 'linux' and os.environ.get('BM_TOPOLOGY_NETNS_TEST') == '1',
                     'explicit isolated Linux topology namespace test')
class HostTopologyKernelTests(unittest.TestCase):
    def test_real_vlans_peers_restore_and_foreign_object_refusal(self):
        namespace = 'bmr-toptest-'+uuid.uuid4().hex[:8]
        def ip(*args):
            return subprocess.run(['ip', '-n', namespace, *args], check=True, capture_output=True).stdout
        subprocess.run(['ip', 'netns', 'add', namespace], check=True, capture_output=True)
        try:
            for name in ['bmr-lan', 'bmr-wan']:
                ip('link','add',name,'type','bridge'); ip('link','set',name,'up')
            for i in range(1801, 1821):
                ip('link','add','link','bmr-wan','name',f'bmr-wan.{i}','type','vlan','id',str(i))
                ip('link','set',f'bmr-wan.{i}','up')
            baseline = json.loads(ip('-j','-4','address','show'))
            with tempfile.TemporaryDirectory(prefix='bm-topology-') as temporary:
                for variant in ['multi','mixed','over-support']:
                    host = HostTopology(topology(variant), pathlib.Path(temporary)/variant, namespace=namespace)
                    host.prepare()
                    for lan in host.plan['lans']:
                        vlan = host.links()[lan['hostVlan']]
                        self.assertEqual(vlan['linkinfo']['info_data']['id'], lan['vlan'])
                        self.assertEqual(vlan['master'], lan['bridge'])
                    for wan in host.plan['ordinaryWans']:
                        self.assertEqual(host.addresses(wan['hostDevice']), [(wan['gateway'], wan['prefix'])])
                    host.restore()
                    self.assertEqual(json.loads(ip('-j','-4','address','show')), baseline)
                    self.assertTrue(host.report['restored'])
                host = HostTopology(topology('multi'), pathlib.Path(temporary)/'foreign', namespace=namespace)
                ip('link','add','bmr-tlan1','type','bridge')
                with self.assertRaisesRegex(ValueError, 'pre-existing'): host.prepare()
                host.restore()
                self.assertIn('bmr-tlan1', host.links())
                ip('link','delete','bmr-tlan1')
                host = HostTopology(topology('multi'), pathlib.Path(temporary)/'changed', namespace=namespace)
                host.prepare()
                ip('link','set','bmr-lan.32','alias','foreign')
                with self.assertRaisesRegex(ValueError, 'changed'): host.restore()
                self.assertIn('bmr-lan.32', host.links())
                ip('link','set','bmr-lan.32','alias',host.tag)
                host.restore()
                self.assertEqual(json.loads(ip('-j','-4','address','show')), baseline)
        finally:
            subprocess.run(['ip','netns','delete',namespace], check=True, capture_output=True)


if __name__ == '__main__': unittest.main()
