"""Isolated upgrade profiles: real local CLI admission only, never guest execution."""
import copy,json,os,pathlib,runpy,subprocess,sys,tempfile,unittest
from unittest.mock import patch
import rig_cases
import sampled_ubusd_queue as queue
import package_idle_upgrade as idle

class UpgradeProfileRootTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.base=pathlib.Path(self.temp.name).resolve();self.root=self.base/'isolated-package-fixture'
        (self.root/'.secrets').mkdir(parents=True)
        for name in ('id_rig','known_hosts'):(self.root/'.secrets'/name).write_text('local fixture only')
        self.profile=dict(schema=1,role='upgrade',name='bm-upgrade-acceptance',host='127.0.0.1',port=2223,
            http='http://127.0.0.1:18081',rigRoot=str(self.root),identity=str(self.root/'.secrets/id_rig'),knownHosts=str(self.root/'.secrets/known_hosts'))
        self.file=self.base/'profile.json';self.file.write_text(json.dumps(self.profile))
    def loaded(self,value=None,path=None):
        if value is not None:self.file.write_text(json.dumps(value))
        return rig_cases.load_profile(path or self.file)
    def test_dedicated_upgrade_root_and_canonical_basename_both_validate(self):
        self.assertEqual(queue.target(self.loaded()),'bm-upgrade-acceptance')
        row={**self.profile,'rigRoot':str(self.base/'bm-upgrade-acceptance')};row.pop('identity');row.pop('knownHosts')
        self.assertEqual(queue.target(self.loaded(row)),'bm-upgrade-acceptance')
    def test_wrong_semantic_identity_and_boolean_ports_refuse(self):
        for key,value in [('name','other'),('role','scale'),('role','router'),('host','192.0.2.1'),('host','localhost'),('port',2222),('port',True),('port','2223')]:
            with self.subTest(key=key,value=value),self.assertRaises(ValueError):queue.target(self.loaded({**self.profile,key:value}))
    def test_relative_parent_root_and_source_directory_refuse(self):
        for root in ('relative','/',str(self.base/'..'/'escape'),str(rig_cases.RIG.parent)):
            row={**self.profile,'rigRoot':root};row.pop('identity');row.pop('knownHosts')
            with self.subTest(root=root),self.assertRaises(ValueError):self.loaded(row)
    def test_credentials_outside_root_or_parent_traversal_refuse(self):
        for key in ('identity','knownHosts'):
            for path in (str(self.base/'foreign'),str(self.root/'..'/'foreign')):
                with self.subTest(key=key,path=path),self.assertRaises(ValueError):self.loaded({**self.profile,key:path})
    def test_scale_basename_and_exact_endpoint_remain(self):
        scale=dict(role='scale',name='bm-scale-s500',host='127.0.0.1',port=2222,rigRoot=str(self.base/'bm-rig'))
        self.assertEqual(queue.target(scale),'bm-scale-s500')
        for key,value in [('rigRoot',str(self.base/'other')),('port',2223),('port',True),('host','192.0.2.1')]:
            with self.subTest(key=key),self.assertRaises(ValueError):queue.target({**scale,key:value})
    def test_physical_root_profile_and_credential_symlink_aliases_refuse(self):
        alias=self.base/'alias';alias.symlink_to(self.root,target_is_directory=True)
        row={**self.profile,'rigRoot':str(alias)};row.pop('identity');row.pop('knownHosts')
        with self.assertRaises(ValueError):self.loaded(row)
        self.file.write_text(json.dumps(self.profile));link=self.base/'profile-link.json';link.symlink_to(self.file)
        with self.assertRaises(ValueError):self.loaded(path=link)
        for field,name in (('identity','id_rig'),('knownHosts','known_hosts')):
            key=self.root/('.secrets/alias-'+field);key.symlink_to(self.root/'.secrets'/name)
            with self.subTest(field=field),self.assertRaises(ValueError):self.loaded({**self.profile,field:str(key)})
    def test_original_qemu_ownership_keeps_cpu_ram_image_and_console_refusals(self):
        from lab_session import LabSession
        out=self.base/'ownership-evidence';out.mkdir();(self.root/'work').mkdir()
        (self.root/'work/qemu.pid').write_text('7')
        vm=LabSession(self.loaded(),out,{})
        argv=[b'/usr/bin/qemu-system-x86_64',b'-m',b'1024',b'-smp',b'2',b'-drive',('file='+str(self.root/'work/openwrt.img')).encode(),b'-chardev',('path='+str(vm.serial)).encode()]
        with patch.object(pathlib.Path,'read_bytes',return_value=b'\0'.join(argv)+b'\0'):vm.ownership()
        for index,value in ((2,b'2048'),(4,b'1'),(6,b'file=/foreign/image'),(8,b'path=/foreign/console')):
            wrong=list(argv);wrong[index]=value
            with self.subTest(index=index),patch.object(pathlib.Path,'read_bytes',return_value=b'\0'.join(wrong)+b'\0'),self.assertRaises(RuntimeError):vm.ownership()
    def check_actor(self,actor,argv,profile=None):
        self.file.write_text(json.dumps(profile or self.profile));argv=list(argv)
        argv[argv.index('--profile')+1]=str(self.file)
        cli=runpy.run_path(str(rig_cases.RIG/'package-transition.py'),run_name='profile_fixture_import')
        calls=[]
        class BoundaryReached(Exception):pass
        def stop(args,loaded,**mode):
            calls.append((loaded,mode));raise BoundaryReached()
        with patch.object(idle,'run_idle',side_effect=stop),patch.object(os,'geteuid',return_value=0),patch.object(sys,'argv',['package-transition.py',*argv]),patch.object(subprocess,'Popen',side_effect=AssertionError('no child/guest')),patch.object(subprocess,'run',side_effect=AssertionError('no child/guest')):
            with self.assertRaises(BoundaryReached):cli['main']()
        self.assertEqual(len(calls),1);self.assertEqual(calls[0][1],{'ordinary_guard':True} if actor=='guard' else {'ordinary_uninstall':True})
    def actor_args(self,actor):
        argv=['--idle-upgrade','--profile',str(self.file),'--maintenance','--wan','0','--lan','0','--before-build','before','--before-build-sha256','a'*64,'--after-build','after','--after-build-sha256','a'*64,'--source-manifest-sha256','b'*64,'--before-revision','17','--after-revision','17','--out',str(self.base/'out')]
        if actor=='guard':return argv+['--ordinary-guard-policy']
        return argv+['--ordinary-uninstall','--uninstall-translation-manifest','translation','--uninstall-translation-source-manifest','source','--uninstall-node','node','--uninstall-node-sha256','c'*64,'--uninstall-node-providers','providers','--uninstall-node-providers-sha256','d'*64,'--uninstall-runtime','runtime','--uninstall-runtime-sha256','e'*64]
    def test_guard_real_parser_and_all_options_reach_pre_io_sentinel(self):self.check_actor('guard',self.actor_args('guard'))
    def test_uninstall_real_parser_and_all_options_reach_pre_io_sentinel(self):self.check_actor('uninstall',self.actor_args('uninstall'))

if __name__=='__main__':unittest.main()
