"""Normal fixture lifecycle contracts; no real poweroff, signal or VM image.

Only small temporary blobs and virtual /proc are used. Guest transport and
source/provider collectors are controlled at their external boundaries.
"""
import copy
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import cold_boot
import lab_resume as handoff
from package_idle_upgrade import IdleSession


BOOT='11111111-2222-3333-4444-555555555555'


@unittest.skipUnless(os.name=='posix','physical nofollow/dir-fd/proc fixture requires POSIX')
class UpgradeHandoffTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='g241-');self.addCleanup(self.temp.cleanup)
        self.base=Path(self.temp.name);self.origin=self.base/'management';self.dest=self.base/'bm-upgrade-acceptance'
        for root in (self.origin,self.dest):
            root.mkdir(mode=0o700);(root/'work').mkdir(mode=0o700)
        self.source=self.origin/'work/openwrt.img';self.source.write_bytes(b'not a VM image\n'*512)
        self.source.chmod(0o600)
        self.proc=self.base/'proc';self.proc.mkdir();(self.proc/'net').mkdir()
        for name in ('tcp','tcp6'):(self.proc/'net'/name).write_text('sl local_address rem_address st\n')
        self.now=0
        self.owner=object.__new__(IdleSession)
        p=dict(role='upgrade',name='bm-upgrade-acceptance',host='127.0.0.1',port=2223,rigRoot=str(self.origin))
        self.owner.profile=p;self.owner.vm=Mock(profile=p)
        self.owner.row=dict(inventoryComplete=True,stagingJournal=[],errors=[])
        self.owner.original=({'bootId':BOOT},{'complete':'controlled original state'})
        self.owner.foreign={};self.owner.old=self.owner.new={'current':'controlled equal build'}
        self.owner.console_pin={'console':'controlled'};self.owner.backup_pin={'backup':'controlled'}
        for key in ('created','stage_ready','arm_attempted','armed','applied','normal_undo_attempted'):
            setattr(self.owner,key,False)
        for key in ('directory','watchdog','staged_metadata','payload_backup_pin','namespace_spec'):
            setattr(self.owner,key,None)
        for key in ('staged','bodies','dynamic_intents','allowed'):setattr(self.owner,key,{})
        self.owner.qemu=dict(pid=4242,startTicks=100,argv=['controlled-qemu'],
            imageIdentity=handoff.regular_file(self.source))
        self.owner.guard=Mock();self.owner.provenance=Mock();self.owner.snapshot=Mock()
        self.owner.command=Mock(return_value=(b'a'*64+b'  /etc/config/bm_agent\n'))
        self.owner.close=Mock(side_effect=AssertionError('generic owner close after stop forbidden'))
        self.owner.close_readonly=Mock(side_effect=lambda:self.owner.row.update(restored=True,cleanupComplete=True))
        self.destination={**p,'rigRoot':str(self.dest),'dataPlane':'upgrade241-small-v1'}
        self.saved=[];self.report={}
        self.run_patch=patch.object(handoff,'run',return_value=b'');self.run= self.run_patch.start()
        self.addCleanup(self.run_patch.stop)
        self.local_patch=patch.object(handoff,'_handoff_local_guard',return_value='original-pin-unchanged');self.local=self.local_patch.start()
        self.addCleanup(self.local_patch.stop)
        self.owner.vm.console.side_effect=lambda *a,**kw:kw['before_send']()

    def clock(self):return self.now

    def pause(self,seconds):self.now+=seconds

    def invoke(self):
        return handoff.upgrade_graceful_handoff(self.owner,self.destination,self.report,
            lambda:self.saved.append(copy.deepcopy(self.report)),proc_root=self.proc,clock=self.clock,pause=self.pause)

    def process(self,start=100,argv=('controlled-qemu',)):
        base=self.proc/'4242';base.mkdir(exist_ok=True);(base/'fd').mkdir(exist_ok=True)
        (base/'stat').write_text('4242 (controlled) '+' '.join(['S','1']+['0']*17+[str(start)]+['0']*5))
        (base/'cmdline').write_bytes(b'\0'.join(s.encode() for s in argv)+b'\0')
        (base/'maps').write_text('')
        return base

    def test_success_closes_guest_before_stop_then_only_local_frame_and_retains_origin(self):
        original=self.source.read_bytes();base=self.process()
        def console(*args,**kwargs):
            kwargs['before_send']()
            self.assertTrue(self.owner.row['cleanupComplete'])
            shutil.rmtree(base)  # Virtual process only; no signal/real process.
        self.owner.vm.console.side_effect=console
        result=self.invoke()
        self.assertTrue(result['complete']);self.assertTrue(result['readonlyClosedBeforeStop'])
        self.assertTrue(result['qemuStopped']);self.assertTrue(result['destinationStartRequiresSeparateLease'])
        self.assertEqual(self.source.read_bytes(),original)
        self.assertEqual((self.dest/'work/openwrt.img').read_bytes(),original)
        self.assertEqual(result['image']['sha256'],hashlib.sha256(original).hexdigest())
        self.owner.close.assert_not_called();self.assertGreaterEqual(self.local.call_count,3)
        self.assertEqual(self.owner.vm.console.call_count,1)
        with self.assertRaisesRegex(ValueError,'fresh empty|single-attempt'):self.invoke()

    def test_wrong_target_port_and_unsafe_owner_refuse_before_console(self):
        for key,value in [('role','scale'),('name','other'),('port',2222),('port',True),('dataPlane','upgrade241-small-v1')]:
            with self.subTest(key=key):
                old=self.owner.profile.copy();self.owner.profile[key]=value
                with self.assertRaises(ValueError):self.invoke()
                self.owner.profile.clear();self.owner.profile.update(old)
        for key,value in [('armed',True),('arm_attempted',True),('applied',True),('created',True),
                ('staged',{'guard':1}),('bodies',{'guard':'x'}),('directory',{}),('namespace_spec',{}),
                ('stage_ready',True),('dynamic_intents',{'pending':1}),('allowed',{'x':[]})]:
            old=getattr(self.owner,key);setattr(self.owner,key,value)
            with self.subTest(key=key),self.assertRaises(ValueError):self.invoke()
            setattr(self.owner,key,old)
        self.owner.vm.console.assert_not_called()

    def test_preflight_backup_errors_pending_or_different_build_refuse(self):
        for key in ('backup_pin','console_pin','original','foreign'):
            old=getattr(self.owner,key);setattr(self.owner,key,None)
            with self.subTest(key=key),self.assertRaises(ValueError):self.invoke()
            setattr(self.owner,key,old)
        for key,value in [('errors',None),('errors',['failed']),('stagingJournal',None),('stagingJournal',[{}]),('inventoryComplete',1)]:
            old=self.owner.row[key];self.owner.row[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):self.invoke()
            self.owner.row[key]=old
        self.owner.new={'other':'build'}
        with self.assertRaises(ValueError):self.invoke()
        self.owner.vm.console.assert_not_called()

    def test_wrong_boot_config_drift_or_live_guard_refuses_dispatch(self):
        self.owner.original[0]['bootId']='not-a-boot'
        with self.assertRaises(ValueError):self.invoke()
        self.owner.vm.console.assert_not_called()
        self.owner.original[0]['bootId']=BOOT;self.report={}
        self.owner.command.side_effect=[b'a'*64+b'  /etc/config/bm_agent\n',b'b'*64+b'  /etc/config/bm_agent\n']
        with self.assertRaisesRegex(ValueError,'manifest changed'):self.invoke()
        self.assertFalse((self.dest/'work/openwrt.img').exists())

    def test_pid_reuse_and_exact_argv_mismatch_never_copy_or_force_kill(self):
        for start,argv in [(101,('controlled-qemu',)),(100,('foreign-qemu',))]:
            self.report={};self.process(start,argv)
            with patch('os.kill') as kill,self.assertRaisesRegex(ValueError,'PID reused|argv changed'):
                self.invoke()
            kill.assert_not_called();self.assertFalse((self.dest/'work/openwrt.img').exists())

    def test_scheduled_ack_is_not_shutdown_and_timeout_never_copies(self):
        self.process()
        with patch('os.kill') as kill,self.assertRaisesRegex(ValueError,'deadline expired'):
            self.invoke()
        kill.assert_not_called();self.assertLessEqual(self.now,180)
        self.assertTrue(self.report['upgradeHandoff']['scheduledAcknowledged'])
        self.assertFalse(self.report['upgradeHandoff']['qemuStopped'])
        self.assertFalse((self.dest/'work/openwrt.img').exists())

    def test_lost_console_marker_keeps_unknown_intent_no_copy_or_retry(self):
        self.owner.vm.console.side_effect=TimeoutError('controlled lost marker')
        with self.assertRaises(TimeoutError):self.invoke()
        self.assertTrue(self.report['upgradeHandoff']['stopIntent'])
        self.assertFalse(self.report['upgradeHandoff']['scheduledAcknowledged'])
        self.assertFalse((self.dest/'work/openwrt.img').exists())
        with self.assertRaisesRegex(ValueError,'single-attempt'):self.invoke()
        self.assertEqual(self.owner.vm.console.call_count,1)

    def test_open_descriptor_mapping_loop_listener_and_unread_census_refuse(self):
        base=self.proc/'777';base.mkdir();(base/'fd').mkdir();(base/'maps').write_text('')
        with self.source.open('rb') as actual:
            (base/'fd/3').symlink_to('/proc/self/fd/'+str(actual.fileno()))
            with self.assertRaisesRegex(ValueError,'descriptor'):self.invoke()
        (base/'fd/3').unlink();self.report={}
        st=self.source.stat();(base/'maps').write_text(f'1-2 r--p 0000 {os.major(st.st_dev):x}:{os.minor(st.st_dev):x} {st.st_ino} blob\n')
        with self.assertRaisesRegex(ValueError,'mapped'):self.invoke()
        (base/'maps').write_text('');self.report={};self.run.return_value=b'/dev/loop7\n'
        with self.assertRaisesRegex(ValueError,'loop'):self.invoke()
        self.run.return_value=b'';self.report={}
        (self.proc/'net/tcp').write_text('sl local_address rem_address st\n0: 0100007F:08AF 00000000:0000 0A\n')
        with self.assertRaisesRegex(ValueError,'listener'):self.invoke()
        (self.proc/'net/tcp').unlink();self.report={}
        with self.assertRaises(FileNotFoundError):self.invoke()
        self.assertFalse((self.dest/'work/openwrt.img').exists())

    def test_real_proc_opener_pair_is_nonimage_owned_blob_open_then_closed(self):
        # This is the native capability check only. The full handoff remains a
        # virtual process/transport fixture and never touches a VM or listener.
        blob=self.base/'native-opener-proof.blob';blob.write_bytes(b'owned local opener proof\n')
        blob.chmod(0o600);before=handoff._handoff_native(blob)
        with blob.open('rb'):
            self.assertEqual(handoff.image_openers(blob,Path('/proc')),[os.getpid()])
        self.assertEqual(handoff.image_openers(blob,Path('/proc')),[])
        self.assertEqual(handoff._handoff_native(blob),before)

    def test_existing_destination_symlink_hardlink_and_parent_alias_refuse(self):
        destination=self.dest/'work/openwrt.img';destination.write_bytes(b'protected')
        with self.assertRaises(ValueError):self.invoke()
        self.assertEqual(destination.read_bytes(),b'protected');destination.unlink()
        other=self.base/'other';other.mkdir();(self.dest/'work').rmdir();(self.dest/'work').symlink_to(other,target_is_directory=True)
        with self.assertRaises(ValueError):self.invoke()
        (self.dest/'work').unlink();(self.dest/'work').mkdir(mode=0o700)
        os.link(self.source,self.base/'alias')
        with self.assertRaises(ValueError):self.invoke()
        self.owner.vm.console.assert_not_called()

    def test_source_drift_copy_collision_and_deadline_preserve_failure(self):
        dest=self.dest/'work/openwrt.img';calls=0
        def mutate():
            nonlocal calls
            calls+=1
            if calls==2:self.source.write_bytes(b'changed after copy')
        with self.assertRaisesRegex(ValueError,'body|native'):
            handoff._handoff_copy(self.source,dest,lambda:None,lambda:mutate() or 5)
        self.assertTrue(dest.exists())  # No speculative delete/repair on failure.
        with self.assertRaises(FileExistsError):
            handoff._handoff_copy(self.source,dest,lambda:None,lambda:5)
        dest.unlink()
        def expired():raise ValueError('deadline expired')
        with self.assertRaisesRegex(ValueError,'deadline'):
            handoff._handoff_copy(self.source,dest,lambda:None,expired)
        self.assertFalse(dest.exists())

    def test_stopped_source_or_provider_guard_failure_prevents_copy(self):
        self.local.side_effect=ValueError('controlled source/provider/lease drift')
        with self.assertRaisesRegex(ValueError,'provider/lease'):self.invoke()
        self.assertFalse((self.dest/'work/openwrt.img').exists())
        self.owner.close.assert_not_called()

    def test_parent_fd_swap_and_nofollow_reread_refuse_without_writing_an_alias(self):
        dest=self.dest/'work/openwrt.img';real_open=os.open;parent=dest.parent;held=self.dest/'held'
        def swapped(path,*args,**kwargs):
            fd=real_open(path,*args,**kwargs)
            if Path(path)==parent:
                parent.rename(held);parent.mkdir(mode=0o700)
            return fd
        with patch.object(handoff.os,'open',side_effect=swapped),\
                self.assertRaisesRegex(ValueError,'parent FD'):
            handoff._handoff_copy(self.source,dest,lambda:None,lambda:5)
        self.assertFalse((held/'openwrt.img').exists());self.assertFalse(dest.exists())
        kept=parent/'kept'
        def aliased(path,*args,**kwargs):
            if Path(path)==dest:
                dest.rename(kept);dest.symlink_to(kept)
            return real_open(path,*args,**kwargs)
        with patch.object(handoff.os,'open',side_effect=aliased),self.assertRaises(OSError):
            handoff._handoff_copy(self.source,dest,lambda:None,lambda:5)
        self.assertTrue(dest.is_symlink());self.assertEqual(kept.read_bytes(),self.source.read_bytes())

    def test_final_publication_failure_demotes_complete_but_retains_physical_facts(self):
        failed=False
        def save():
            nonlocal failed
            if self.report['upgradeHandoff']['complete'] and not failed:
                failed=True;raise OSError('controlled final save failure')
            self.saved.append(copy.deepcopy(self.report))
        with self.assertRaisesRegex(OSError,'final save'):
            handoff.upgrade_graceful_handoff(self.owner,self.destination,self.report,save,
                proc_root=self.proc,clock=self.clock,pause=self.pause)
        row=self.report['upgradeHandoff']
        self.assertFalse(row['complete']);self.assertTrue(row['qemuStopped']);self.assertTrue(row['offlineImageCopied'])
        self.assertFalse(self.saved[-1]['upgradeHandoff']['complete'])
        self.assertTrue((self.dest/'work/openwrt.img').exists())

    def test_missing_live_fd_census_or_unread_loop_result_is_not_empty(self):
        base=self.proc/'888';base.mkdir();(base/'maps').write_text('')
        with self.assertRaisesRegex(ValueError,'descriptor census unread'):self.invoke()
        shutil.rmtree(base);self.report={};self.run.side_effect=subprocess.TimeoutExpired('controlled losetup',5)
        with self.assertRaises(subprocess.TimeoutExpired):self.invoke()
        self.assertFalse((self.dest/'work/openwrt.img').exists())

    def test_stopped_guard_keeps_real_origin_lease_and_checks_each_local_pin(self):
        from contextlib import contextmanager
        from rig_runner import target_lock
        self.local_patch.stop()
        self.owner.sources={'one.py':'expected'};self.owner.host={'boot':'host'};self.owner.tools={'sdk':'expected'}
        pin=lambda name:dict(path=str(self.base/name),sha256=name)
        self.owner.manifest_pin=pin('manifest');self.owner.manifest={}
        self.owner.inputs=[pin('input')]
        self.owner.console_pin=pin('console');self.owner.backup_pin=pin('backup')
        self.owner.qemu.update(pidFile=pin('pid'),executable=pin('exe'))
        pidpath=Path(self.owner.qemu['pidFile']['path']);pidpath.write_bytes(b'4242\n')
        pins={p['path']:p for p in [self.owner.manifest_pin,*self.owner.inputs,self.owner.console_pin,
            self.owner.backup_pin,self.owner.qemu['pidFile'],self.owner.qemu['executable']]}
        def read(path,cap):
            if Path(path)==pidpath and not pidpath.exists():raise FileNotFoundError(str(path))
            return b'',pins[str(path)]
        @contextmanager
        def batch():yield lambda path,cap:(b'',pins[str(path)])
        with target_lock(self.owner.profile) as lease:
            self.owner.lease=lease
            with patch('package_idle_upgrade.source_hashes',return_value=self.owner.sources),\
                    patch('package_idle_upgrade.tool_pins',return_value=self.owner.tools),\
                    patch('host_underlay.host_identity',return_value=self.owner.host),\
                    patch('host_underlay.file_read_batch',batch),\
                    patch('host_underlay.read_file',side_effect=read):
                self.assertEqual(handoff._handoff_local_guard(self.owner),'original-pin-unchanged')
                pidpath.unlink()
                self.assertEqual(handoff._handoff_local_guard(self.owner),'absent-after-expected-exit')
                pidpath.write_bytes(b'4242\n');pins[str(pidpath)]={**pins[str(pidpath)],'sha256':'reused'}
                with self.assertRaisesRegex(ValueError,'changed/reused'):handoff._handoff_local_guard(self.owner)
                pins[str(pidpath)]=self.owner.qemu['pidFile']
                pins[str(self.base/'backup')]={'path':str(self.base/'backup'),'sha256':'changed'}
                with self.assertRaisesRegex(ValueError,'backup/console drift'):handoff._handoff_local_guard(self.owner)
        self.owner.guard.assert_not_called();self.owner.vm.ownership.assert_not_called()


class UpgradePoweroffCommandTests(unittest.TestCase):
    def test_upgrade_only_command_has_no_staging_and_scale_protocol_is_unchanged(self):
        p=dict(role='upgrade',name='bm-upgrade-acceptance',host='127.0.0.1',port=2223)
        text=cold_boot.upgrade_poweroff_command(p,BOOT,'a'*64)
        for value in ('sleep 2','bm-upgrade-acceptance',BOOT,'sha256sum /etc/config/*','uci changes','sync','poweroff'):
            self.assertIn(value,text)
        self.assertNotIn('/tmp/',text);self.assertNotIn('kill',text)
        for bad in [{**p,'role':'scale'},{**p,'port':2222},{**p,'port':True},{**p,'dataPlane':'upgrade241-small-v1'}]:
            with self.assertRaises(ValueError):cold_boot.upgrade_poweroff_command(bad,BOOT,'a'*64)
        with self.assertRaises(ValueError):cold_boot.upgrade_poweroff_command(p,'bad','a'*64)
        scale=cold_boot.poweroff_script('/tmp/bm-rig-transition-123',BOOT,'a'*64)
        self.assertIn('bm-scale-s500',scale);self.assertNotIn('bm-upgrade-acceptance',scale)

    @unittest.skipUnless(os.name=='posix','POSIX shell parse only')
    def test_generated_upgrade_command_is_shell_syntax_only_never_executed(self):
        p=dict(role='upgrade',name='bm-upgrade-acceptance',host='127.0.0.1',port=2223)
        value=cold_boot.upgrade_poweroff_command(p,BOOT,'a'*64)
        subprocess.run(['/bin/sh','-n'],input=value.encode(),capture_output=True,check=True,timeout=5)


if __name__=='__main__':unittest.main()
