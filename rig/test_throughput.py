import copy
import json
import os
import pathlib
import runpy
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest

from throughput import pair,aggregate,cpu_load,client_argv

RIG=pathlib.Path(__file__).parent
TOOL=runpy.run_path(str(RIG/'throughput-vm.py'))


def fixture(protocol='tcp'):
    test={'protocol':protocol.upper(),'num_streams':1,'reverse':0,'omit':0,'duration':10}
    sample={'bytes':1000000,'bits_per_second':800000,'seconds':10,'retransmits':2,'lost_packets':0,'packets':1000,'lost_percent':0}
    client={'start':{'test_start':test,'connected':[{'socket':5,'local_host':'10.10.0.2','remote_host':'10.64.0.1','remote_port':5201}]},
            'end':{'sum_sent':sample}}
    server={'start':{'test_start':test,'connected':[{'socket':6,'local_host':'10.64.0.1','local_port':5201,'remote_host':'10.64.0.2'}]},
            'end':{'sum_received':sample,'sum':{**sample,'bytes':0,'bits_per_second':0}}}
    return copy.deepcopy(client),copy.deepcopy(server)


class ThroughputTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform=='linux','POSIX file-size limit needed')
    def test_diagnostic_child_cannot_write_past_its_log_budget(self):
        with tempfile.TemporaryDirectory() as directory:
            target=pathlib.Path(directory)/'log'
            with target.open('wb') as stream:
                result=subprocess.run([sys.executable,'-c',"import os; [os.write(1,b'x'*1048576) for _ in range(17)]"],
                    stdout=stream,stderr=subprocess.PIPE,timeout=10,preexec_fn=TOOL['log_file_limit'])
            self.assertNotEqual(result.returncode,0)
            self.assertEqual(target.stat().st_size,16*1024**2)

    def parse(self,client,server,protocol='tcp'):
        return pair(client,server,client_ip='10.10.0.2',wan_ip='10.64.0.2',peer='10.64.0.1',port=5201,protocol=protocol,streams=1,seconds=10)

    def test_wan_identity_protocol_duration_and_missing_traffic_are_required(self):
        a,b=fixture();self.assertEqual(self.parse(a,b)['receivedBitsPerSecond'],800000)
        for mutate in [lambda c:c['start']['connected'][0].update(remote_host='wrong-WAN'),
                       lambda c:c['start']['test_start'].update(duration=1),
                       lambda c:c['start'].update(connected=[]),
                       lambda c:c['end']['sum_received'].update(bytes=0),
                       lambda c:c['end']['sum_received'].update(bits_per_second=None),
                       lambda c:c.update(error='connection lost')]:
            bad=copy.deepcopy(b);mutate(bad)
            with self.assertRaises(ValueError):self.parse(a,bad)

    def test_udp_loss_and_round_skew_are_reported_without_inventing_a_pass_rate(self):
        a,b=fixture('udp');b['end']['sum_received'].update(lost_packets=20,lost_percent=2)
        measured=self.parse(a,b,'udp');self.assertEqual(measured['lossPercent'],2)
        report=aggregate([measured],12)
        self.assertLess(report['roundGoodputBitsPerSecond'],report['sumReceiverBitsPerSecond'])
        with self.assertRaises(ValueError):aggregate([measured,measured],12)

    def test_cpu_excludes_guest_double_count_and_rejects_resets(self):
        result=cpu_load('cpu 1 0 1 50 0 0 0 0 100 0','cpu 11 0 11 120 0 0 10 0 10000 0')
        self.assertEqual(result['percentBusyOfAllCpus'],30)
        self.assertEqual(result['percentSoftirqOfAllCpus'],10)
        with self.assertRaises(ValueError):cpu_load('cpu 1 0 0 0 0 0 0 0','cpu 0 0 0 0 0 0 0 0')

    def test_offline_plan_never_installs_or_contacts_a_vm(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory);profile=root/'profile.json';wire=root/'wire.json';wire.write_text('{}')
            command=[sys.executable,str(RIG/'throughput-vm.py'),'--profile',str(profile),'--out',str(root/'out'),
                     '--wire-clients',str(wire),'--wan','500','--lan','1000','--clients','16','--protocol','tcp','--maintenance','--plan']
            for role,host,port in [('router','192.0.2.1',22),('upgrade','127.0.0.1',2223)]:
                profile.write_text(json.dumps(dict(schema=1,role=role,host=host,port=port,name='fixture',rigRoot=str(root))))
                self.assertNotEqual(subprocess.run(command,capture_output=True).returncode,0)
                self.assertFalse((root/'out').exists())
            profile.write_text(json.dumps(dict(schema=1,role='scale',host='127.0.0.1',port=2222,name='fixture',rigRoot=str(root))))
            result=subprocess.run(command,capture_output=True);self.assertEqual(result.returncode,0,result.stderr)
            self.assertFalse((root/'work').exists());self.assertTrue(json.loads((root/'out/result.json').read_text())['planReady'])

    @unittest.skipUnless(sys.platform=='linux' and shutil.which('iperf3'),'real iperf3 on Linux needed')
    def test_real_loopback_tcp_udp_json_and_owned_listener_process(self):
        binary=shutil.which('iperf3')
        for protocol,tcp_mbps in [('tcp',None),('tcp',1),('udp',None)]:
            with self.subTest(protocol=protocol,tcp_mbps=tcp_mbps),tempfile.TemporaryDirectory() as directory:
                root=pathlib.Path(directory)
                with socket.socket() as reservation:reservation.bind(('127.0.0.1',0));port=reservation.getsockname()[1]
                with (root/'server.json').open('wb') as out,(root/'server.err').open('wb') as err:
                    server=subprocess.Popen([binary,'-s','-1','-4','-B','127.0.0.1','-p',str(port),'-J'],stdout=out,stderr=err,start_new_session=True)
                    try:
                        end=time.monotonic()+5
                        while not TOOL['listening'](server,'127.0.0.1',port):
                            if time.monotonic()>end:self.fail('loopback server did not listen')
                            time.sleep(.01)
                        command=client_argv(binary,peer='127.0.0.1',address='127.0.0.1',port=port,
                            streams=1,seconds=1,protocol=protocol,udp_mbps=1,tcp_mbps=tcp_mbps)
                        client=subprocess.run(command,capture_output=True,timeout=10);server.wait(timeout=5)
                        self.assertEqual(client.returncode,0,client.stderr);self.assertEqual(server.returncode,0)
                        a,b=json.loads(client.stdout),json.loads((root/'server.json').read_text())
                        if os.environ.get('BM_IPERF_FIXTURE_OUT'):
                            saved=pathlib.Path(os.environ['BM_IPERF_FIXTURE_OUT'])/(protocol+('-paced' if tcp_mbps else ''))
                            saved.mkdir(parents=True,exist_ok=False)
                            (saved/'client.json').write_bytes(client.stdout)
                            (saved/'server.json').write_bytes((root/'server.json').read_bytes())
                        result=pair(a,b,client_ip='127.0.0.1',wan_ip='127.0.0.1',peer='127.0.0.1',port=port,protocol=protocol,streams=1,seconds=1)
                        self.assertGreater(result['receivedBytes'],0)
                        self.assertFalse(TOOL['listening'](server,'127.0.0.1',port))
                    finally:TOOL['stop_owned'](server)


if __name__=='__main__':unittest.main()
