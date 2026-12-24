import copy
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import lab_resume


class LabResumeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.work = self.base/'work'; self.work.mkdir()

    def test_underlay_rejects_foreign_regex_duplicate_missing_and_unbounded_listeners(self):
        rows = [{'ifname':'bmr-wan.101'},{'ifname':'bmr-wan.102'}]
        self.assertEqual(lab_resume.underlay_vlans(rows,'[pppoe]\ninterface=bmr-wan.101\n'),[101,102])
        for value in ['interface=eth0','interface=re:bmr-wan.*','interface=bmr-wan.103','']:
            with self.subTest(value=value), self.assertRaises(ValueError): lab_resume.underlay_vlans(rows,value)
        for values in [rows+rows, [{'ifname':'bmr-wan.100'}], [{'ifname':'bmr-wan.2101'}]]:
            with self.assertRaises(ValueError): lab_resume.underlay_vlans(values,'interface=bmr-wan.101')

    def test_stale_pid_is_retained_without_killing_any_process(self):
        pid = self.work/'qemu.pid'; pid.write_text(str(os.getpid()))
        dest = self.work/'qemu.pid.before-test'
        with patch('os.kill') as kill:
            lab_resume.retire_control(self.work,'qemu.pid',dest)
            kill.assert_not_called()
        self.assertFalse(pid.exists()); self.assertEqual(dest.read_text(),str(os.getpid()))
        with self.assertRaises(ValueError):
            pid.write_text('123'); lab_resume.retire_control(self.work,'qemu.pid',dest)

    @unittest.skipUnless(hasattr(socket,'AF_UNIX') and os.name=='posix','real Linux sockets required')
    def test_live_socket_is_refused_and_dead_socket_is_retained(self):
        path = self.work/'qemu.sock'; dest = self.work/'old.sock'
        server = socket.socket(socket.AF_UNIX); self.addCleanup(server.close)
        server.bind(str(path)); server.listen(1)
        with self.assertRaises(ValueError): lab_resume.retire_control(self.work,'qemu.sock',dest)
        self.assertTrue(path.exists()); self.assertFalse(dest.exists())
        server.close()
        lab_resume.retire_control(self.work,'qemu.sock',dest)
        self.assertFalse(path.exists()); self.assertTrue(dest.is_socket())

    @unittest.skipUnless(os.name=='posix','symlink validation on Linux')
    def test_control_symlink_is_never_followed(self):
        target = self.work/'real'; target.write_text('kept')
        (self.work/'qemu.pid').symlink_to(target)
        with self.assertRaises(ValueError): lab_resume.retire_control(self.work,'qemu.pid',self.work/'old')
        self.assertEqual(target.read_text(),'kept')

    def test_partial_or_unknown_namespace_inventory_is_not_adopted(self):
        folder = self.work/'transport-clients'; folder.mkdir()
        path = folder/'bmr-s5c0001.json'; path.write_text(json.dumps({'identity':{'namespace':'bmr-s5c0001'},'state':'ready'}))
        before = lab_resume.client_inventory(self.work)
        self.assertEqual(list(before),[path.name])
        path.write_text(json.dumps({'identity':{},'state':'creating'}))
        with self.assertRaises(ValueError): lab_resume.client_inventory(self.work)
        path.unlink(); (folder/'unrelated.json').write_text('{}')
        with self.assertRaises(ValueError): lab_resume.client_inventory(self.work)

    def test_peer_hashes_and_relative_paths_are_enforced(self):
        binaries = {}
        for name in ['accel-pppd/accel-pppd','accel-cmd/accel-cmd']:
            path = self.work/'accel-ppp/build'/name; path.parent.mkdir(parents=True)
            path.write_bytes(b'cached'); binaries[name] = lab_resume.file_hash(path)
        config = self.work/'accel-ppp.conf'; config.write_text('interface=bmr-wan.101')
        proof = dict(complete=True,binaryInputs=binaries,configSha256=lab_resume.file_hash(config))
        self.assertEqual(len(lab_resume.peer_files(self.work,proof)),3)
        changed = copy.deepcopy(proof); changed['binaryInputs']['../outside']='0'*64
        with self.assertRaises(ValueError): lab_resume.peer_files(self.work,changed)
        config.write_text('interface=eth0')
        with self.assertRaises(ValueError): lab_resume.peer_files(self.work,proof)

    def test_start_requires_this_boot_and_profiles_before_host_changes(self):
        previous = dict(complete=True,phase='checkpoint',hostBoot='before',profiles=[])
        with patch.object(lab_resume,'assert_stopped') as inspect, patch.object(lab_resume,'run') as run:
            with self.assertRaises(ValueError): lab_resume.start([],previous,dict(hostBoot='after',profiles=[]),lambda:None)
            inspect.assert_not_called(); run.assert_not_called()

    def test_existing_task_link_blocks_checkpoint_before_image_copy(self):
        with patch.object(lab_resume,'run',return_value=b'[{"ifname":"bmr-tap0"}]') as run:
            with self.assertRaises(ValueError): lab_resume.assert_stopped([])
            self.assertEqual(run.call_count,1)

    def test_missing_pppoe_fails_before_controls_links_or_processes_change(self):
        profiles = [dict(role='scale',rigRoot=str(self.base/'bm-rig')),
                    dict(role='upgrade',rigRoot=str(self.base/'bm-upgrade-acceptance'))]
        previous = dict(complete=True,phase='checkpoint',hostBoot='same',profiles=profiles,
                        images=[],peerFiles={},qemu=dict(path='/usr/bin/qemu',sha256='pin'),
                        oldClients={},vlans=[101])
        report = dict(hostBoot='same',profiles=profiles)
        calls = []
        require=lab_resume.require_pppoe
        def command(argv, **kwargs):
            calls.append(argv)
            if argv == ['modprobe','pppoe']:
                raise subprocess.CalledProcessError(1,argv,stderr=b'modprobe: FATAL: Module pppoe not found\n')
            return b''
        with patch.object(lab_resume,'assert_stopped'), patch.object(lab_resume,'file_hash',return_value='pin'), \
                patch.object(lab_resume,'require_pppoe',side_effect=lambda:require(self.base/'modules')), \
                patch.object(lab_resume,'client_inventory',return_value={}), \
                patch.object(lab_resume,'retire_control') as retire, \
                patch.object(lab_resume,'create_link') as create, patch.object(lab_resume,'run',side_effect=command):
            with self.assertRaisesRegex(ValueError,'PPP.*Module pppoe not found'):
                lab_resume.start(profiles,previous,report,lambda:None)
            retire.assert_not_called(); create.assert_not_called()
        self.assertEqual(calls,[['modprobe','pppoe']])
        self.assertNotIn('retainedControls',report)
        self.assertNotIn('peerPid',report)
        self.assertNotIn('vms',report)

    def test_loaded_temporary_pppoe_needs_a_real_socket_but_not_an_installed_module(self):
        modules=self.base/'modules';state=modules/'pppoe/initstate';state.parent.mkdir(parents=True)
        state.write_text('live\n')
        with patch.object(lab_resume,'run') as command,patch.object(lab_resume.socket,'socket') as probe:
            result=lab_resume.require_pppoe(modules)
            command.assert_not_called();probe.assert_called_once_with(24,socket.SOCK_DGRAM,0)
            self.assertTrue(result['alreadyLoaded']);self.assertTrue(result['pppoeAvailable'])
            self.assertIsNone(result['pppoeBuildIdNoteSha256'])
        for value in ['coming','going']:
            state.write_text(value)
            with patch.object(lab_resume,'run') as command,patch.object(lab_resume.socket,'socket') as probe:
                with self.assertRaisesRegex(ValueError,'not live'):lab_resume.require_pppoe(modules)
                command.assert_not_called();probe.assert_not_called()

    def test_successful_modprobe_without_working_pppoe_socket_is_not_ready(self):
        with patch.object(lab_resume,'run') as command, \
                patch.object(lab_resume.socket,'socket',side_effect=OSError('protocol unavailable')):
            with self.assertRaisesRegex(ValueError,'PPPoE socket unavailable'):
                lab_resume.require_pppoe(self.base/'modules')
            command.assert_called_once_with(['modprobe','pppoe'])

    def test_interrupted_link_creation_keeps_persisted_intent_without_claiming_completion(self):
        report = {'createdLinks': []}; stored = []
        def save(): stored.append(copy.deepcopy(report))
        with patch.object(lab_resume,'run',side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                lab_resume.create_link('bmr-lan',['ip','link','add','bmr-lan','type','bridge'],report,save)
        self.assertEqual(stored[-1]['linkJournal'][0]['state'],'intent')
        self.assertEqual(stored[-1]['createdLinks'],[])
        with patch.object(lab_resume,'run'):
            lab_resume.create_link('bmr-wan',['ip','link','add','bmr-wan','type','bridge'],report,save)
        self.assertEqual(stored[-1]['linkJournal'][-1]['state'],'created')
        self.assertEqual(stored[-1]['createdLinks'],['bmr-wan'])

    def test_router_profile_rejected_and_upgrade_has_only_loopback_management(self):
        with self.assertRaises(ValueError): lab_resume.profile_pair([{'role':'router'},{'role':'scale'}])
        argv = lab_resume.upgrade_argv(self.base/'bm-upgrade-acceptance')
        self.assertEqual(argv.count('-netdev'),1)
        self.assertEqual(argv[argv.index('-netdev')+1],
                         'user,id=management,hostfwd=tcp:127.0.0.1:2223-:22,hostfwd=tcp:127.0.0.1:18081-:80')


if __name__=='__main__': unittest.main()
