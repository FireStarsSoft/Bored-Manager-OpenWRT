import pathlib
import contextlib
import copy
import hashlib
import json
import os
import tempfile
import unittest
from unittest.mock import Mock, patch

from peer_listener import PeerListener, listeners, recovery_state, main

HEADER='interface:   connections:    state:\n-----------------------------------\n'


class PeerListenerTests(unittest.TestCase):
    def saved(self,root,mode='direct'):
        work=pathlib.Path(root)/'work'
        return dict(interface='bmr-wan' if mode=='direct' else 'bmr-wan.601',complete=True,created=True,
            restored=False,addIntent=True,identity=dict(pid=123,start='987',argv=[str(work/'accel-ppp/build/accel-pppd/accel-pppd'),
                '-d','-c',str(work/'accel-ppp.conf'),'-p',str(work/'accel-pppd.pid'),''],configSha256='a'*64,cliSha256='b'*64),
            link=dict(ifindex=2 if mode=='direct' else 3,parentIndex=2,address='02:00:00:00:00:01'),
            before={'bmr-wan.101':dict(connections=1,state='active')})

    def test_saved_state_rejects_foreign_or_ambiguous_ownership_before_cli(self):
        for mode in ['direct','vlan']:
            base=self.saved('/tmp/owned',mode);self.assertEqual(recovery_state(base,'/tmp/owned'),mode)
            pending=copy.deepcopy(base);pending.update(created=False,complete=False)
            self.assertEqual(recovery_state(pending,'/tmp/owned'),mode)
            changes=[('interface','eth0'),('addIntent',False),('restored',True),('created',False),('reused',True),
                ('identity',dict(base['identity'],argv=['/bin/sh','-c','evil'])),
                ('identity',dict(base['identity'],pid=True)),('identity',dict(base['identity'],start='0')),
                ('identity',dict(base['identity'],cliSha256='bad')),('link',dict(base['link'],ifindex=0)),
                ('before',{base['interface']:dict(connections=0,state='active')}),
                ('before',{'eth0':dict(connections=0,state='active')}),
                ('before',{'bmr-wan.101':dict(connections=True,state='active')}),('after',{}),('extra','value')]
            for key,value in changes:
                bad=copy.deepcopy(base);bad[key]=value
                with self.subTest(mode=mode,key=key),self.assertRaises(ValueError):recovery_state(bad,'/tmp/owned')

    def recovery_cli(self,tmp,*,sessions=0,changed_table=False,lock_exit=False,bad_hash=False,changed_input=False,changed_qemu=False):
        from host_underlay import path_no_links
        from rig_runner import target_lock,verify_target_lock
        root=pathlib.Path(tmp);state=self.saved(root);input_file=root/'failed-listener.json'
        body=json.dumps(state).encode();input_file.write_bytes(body);out=root/'new-recovery'
        profile=dict(role='scale',name='bm-scale-s500',host='127.0.0.1',port=2222,rigRoot=os.path.expanduser('~/bm-rig'))
        local={**profile,'rigRoot':str(root)};held=[];calls=[];deleted=[]
        @contextlib.contextmanager
        def lease(_):
            with target_lock(local) as fd:
                held.append(fd);yield fd
            if lock_exit:raise RuntimeError('lock exit failed')
        def checked(_,fd):verify_target_lock(local,fd)
        def qemu(_):return {'pid':456,'startTime':2 if changed_qemu and calls else 1}
        def paths(p):return root if str(p)==os.path.expanduser('~/bm-rig') else path_no_links(p)
        def command(_,*args):
            verify_target_lock(local,held[-1]);calls.append(args)
            if args==('pppoe','interface','del','bmr-wan'):deleted.append(True);return 'ok'
            self.assertEqual(args,('pppoe','interface','show'))
            if changed_input and len(calls)==1:input_file.write_bytes(body+b'\n')
            return HEADER+('bmr-wan.101 2 active\n' if changed_table else 'bmr-wan.101 1 active\n')+(
                '' if deleted else f'bmr-wan {sessions} active\n')
        argv=['--profile',str(root/'profile.json'),'--state',str(input_file),'--state-sha256',
              'c'*64 if bad_hash else hashlib.sha256(body).hexdigest(),'--out',str(out),'--maintenance']
        (root/'profile.json').write_text('{}')
        with patch('rig_cases.load_profile',return_value=profile),patch('host_underlay.path_no_links',side_effect=paths),\
             patch('rig_runner.target_lock',side_effect=lease),patch('rig_runner.verify_target_lock',side_effect=checked),\
             patch('vm_boot.process',side_effect=qemu),\
             patch.object(PeerListener,'identity',return_value=state['identity']),patch.object(PeerListener,'link',return_value=state['link']),\
             patch.object(PeerListener,'command',autospec=True,side_effect=command),patch('peer_listener.time.monotonic',side_effect=[0,31]):
            if bad_hash:
                with self.assertRaises(SystemExit):main(argv)
                self.assertFalse(calls);self.assertFalse(out.exists());return
            rc=main(argv)
        self.assertEqual(input_file.read_bytes(),body+(b'\n' if changed_input else b''))
        self.assertEqual(sum(x[:3]==('pppoe','interface','del') for x in calls),len(deleted))
        report=json.loads((out/'result.json').read_text());self.assertEqual(report['inputsUnchanged'],not changed_input)
        # Acquiring again proves the CLI released its own lease after success/failure.
        with target_lock(local) as fd:verify_target_lock(local,fd)
        return rc,report,deleted

    def test_cli_recovers_only_owned_zero_connection_listener_and_retains_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc,report,deleted=self.recovery_cli(tmp)
            self.assertEqual(rc,0);self.assertTrue(report['complete']);self.assertTrue(report['listenerRestored'])
            self.assertEqual(deleted,[True]);self.assertFalse(report['acceptance'])

    def test_cli_active_sessions_or_foreign_table_refuse_delete(self):
        for kwargs in [dict(sessions=1),dict(changed_table=True)]:
            with self.subTest(kwargs=kwargs),tempfile.TemporaryDirectory() as tmp:
                rc,report,deleted=self.recovery_cli(tmp,**kwargs)
                self.assertEqual(rc,1);self.assertFalse(report['complete']);self.assertFalse(deleted)

    def test_cli_hash_refuses_before_lock_or_commands(self):
        with tempfile.TemporaryDirectory() as tmp:self.recovery_cli(tmp,bad_hash=True)

    def test_cli_changed_pinned_input_refuses_delete(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc,report,deleted=self.recovery_cli(tmp,changed_input=True)
            self.assertEqual(rc,1);self.assertFalse(report['complete']);self.assertFalse(deleted)
            self.assertIn('inputs changed',report['error'])

    def test_cli_changed_current_qemu_refuses_delete(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc,report,deleted=self.recovery_cli(tmp,changed_qemu=True)
            self.assertEqual(rc,1);self.assertFalse(report['complete']);self.assertFalse(deleted)
            self.assertIn('QEMU changed',report['error'])

    def test_cli_lock_exit_failure_is_not_complete(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc,report,deleted=self.recovery_cli(tmp,lock_exit=True)
            self.assertEqual(rc,1);self.assertFalse(report['complete']);self.assertTrue(report['listenerRestored'])
            self.assertIn('lock exit failed',report['error'])

    def test_missing_duplicate_or_partial_listener_data_is_not_empty(self):
        self.assertEqual(listeners(HEADER+'bmr-wan.101 1 active\n')['bmr-wan.101']['connections'],1)
        for body in ['', 'error', HEADER+'bmr-wan.101 x active', HEADER+'bmr-wan.101 1 active\nbmr-wan.101 2 active',
                     HEADER+'bmr-wan.101 0', HEADER+'bmr-wan.101 -1 active']:
            with self.assertRaises(ValueError): listeners(body)

    def test_preexisting_listener_is_reused_and_never_deleted(self):
        with tempfile.TemporaryDirectory() as tmp:
            item=PeerListener(tmp,'vlan',tmp);item.identity=Mock(return_value={'pid':1});item.link=Mock(return_value={'ifindex':2})
            item.command=Mock(return_value=HEADER+'bmr-wan.601 0 active\n')
            item.prepare();item.restore()
            self.assertTrue(item.state['restored']);self.assertFalse(item.state['created'])
            self.assertTrue(all(call.args==('pppoe','interface','show') for call in item.command.call_args_list))

    def test_cleanup_refuses_changed_owner_and_does_not_drop_active_sessions(self):
        with tempfile.TemporaryDirectory() as tmp:
            item=PeerListener(tmp,'vlan',tmp)
            item.state.update(identity={'pid':1},link={'ifindex':2},addIntent=True,before={})
            item.identity=Mock(return_value={'pid':2});item.link=Mock(return_value={'ifindex':2});item.command=Mock()
            with self.assertRaises(ValueError):item.restore()
            item.command.assert_not_called()
            item.identity.return_value={'pid':1};item.command.return_value=HEADER+'bmr-wan.601 1 active\n'
            with patch('peer_listener.time.monotonic',side_effect=[0,31]):
                with self.assertRaises(ValueError):item.restore()
            self.assertNotIn(('pppoe','interface','del','bmr-wan.601'),[call.args for call in item.command.call_args_list])


if __name__=='__main__':unittest.main()
