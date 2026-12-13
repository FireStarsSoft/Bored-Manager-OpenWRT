"""Existing-only fixture validation; no real network commands or namespaces."""
import copy
import ipaddress
import json
import os
import pathlib
import stat
import subprocess
import tempfile
import unittest
from contextlib import ExitStack
from types import SimpleNamespace
from unittest.mock import patch

import transport_clients as clients


LAN = ipaddress.ip_interface('10.10.0.1/21')


class ExistingClientsTests(unittest.TestCase):
    def exercise(self, fault=None, *, index=1):
        row = dict(mac='02:42:39:00:'+':'.join(f'{b:02x}' for b in index.to_bytes(2,'big')),
                   ip='10.10.0.100' if index==1 else '10.10.3.171')
        identity = clients.client_identity(row,LAN)
        names = {k:identity[k] for k in ('bridge','uplink','downlink')}
        with tempfile.TemporaryDirectory() as tmp:
            directory = pathlib.Path(tmp)/'transport-clients';directory.mkdir()
            records = {identity['namespace']:dict(identity=identity,state='ready'),
                       identity['bridge']:dict(identity=names,state='ready')}
            if fault=='marker-identity': records[identity['namespace']]['identity']={**identity,'ip':'10.10.0.101'}
            if fault=='marker-state': records[identity['namespace']]['state']='creating'
            for name,value in records.items(): (directory/(name+'.json')).write_text(json.dumps(value))
            if fault=='missing-marker': (directory/(identity['namespace']+'.json')).unlink()
            before={p.name:p.read_bytes() for p in directory.iterdir()}
            ns=pathlib.Path('/var/run/netns')/identity['namespace']
            native=dict(st_dev=1,st_ino=42,st_mode=stat.S_IFREG|0o444,st_uid=0,st_gid=0)
            native_ns=SimpleNamespace(**native)
            actual_lstat=pathlib.Path.lstat
            native_reads={'namespace':0,'directory':0}
            def lstat(path,*args,**kwargs):
                if path==ns:
                    native_reads['namespace']+=1
                    if fault=='missing-namespace':raise FileNotFoundError('missing namespace')
                    if fault=='namespace-closing-drift' and native_reads['namespace']>1:
                        return SimpleNamespace(**{**native,'st_ino':43})
                    return SimpleNamespace(**{**native,**({'st_uid':1000} if fault=='namespace-owner' else {}),
                                               **({'st_mode':stat.S_IFLNK|0o777} if fault=='namespace-link' else {})})
                value=actual_lstat(path,*args,**kwargs)
                fields={k:getattr(value,k) for k in ('st_dev','st_ino','st_mode','st_nlink','st_uid','st_gid',
                                                   'st_size','st_mtime_ns','st_ctime_ns')}
                if path==directory:
                    native_reads['directory']+=1
                    fields.update(st_mode=stat.S_IFDIR|0o700,st_uid=0,st_gid=0)
                    if fault=='directory-drift' and reads:fields['st_ino']+=1
                if path.parent==directory:
                    fields.update(st_uid=0,st_gid=0,st_mode=stat.S_IFREG|0o644)
                    if fault=='marker-owner':fields['st_uid']=1000
                    if fault=='marker-hardlink':fields['st_nlink']=2
                    if fault=='marker-writable':fields['st_mode']|=0o020
                return SimpleNamespace(**fields)
            pins={}
            def read_file(path,maximum):
                body=path.read_bytes();self.assertLessEqual(len(body),maximum)
                pin=dict(bytes=len(body),body=body.hex())
                if fault=='marker-drift' and path.name in pins:pin['changed']=True
                pins[path.name]=pin
                return body,pin
            links={identity['uplink']:dict(master='bmr-lan'),identity['downlink']:dict(master=identity['bridge']),
                   identity['veth']:dict(master=identity['bridge'],ifindex=10,link_index=20),
                   'eth0':dict(address=identity['mac'],flags=['UP'],ifindex=20,link_index=10)}
            if fault=='missing-veth':links[identity['veth']]=None
            if fault=='bridge':links[identity['uplink']]['master']='unowned'
            if fault=='veth-bridge':links[identity['veth']]['master']='unowned'
            if fault=='mac':links['eth0']['address']='02:42:39:00:00:ff'
            if fault=='peer':links['eth0']['link_index']=99
            if fault=='down':links['eth0']['flags']=[]
            reads=[]
            def run(argv):
                reads.append(argv)
                if argv==['ip','netns','pids',identity['namespace']]:return b'123\n' if fault=='pids' else b''
                if argv==['ip','-n',identity['namespace'],'-j','-4','addr','show','dev','eth0']:
                    if fault=='unread':raise OSError('fixture unreadable')
                    return json.dumps([dict(addr_info=[dict(local='10.10.0.101' if fault=='ip' else identity['ip'],
                                                           prefixlen=identity['prefix'])])]).encode()
                if argv==['ip','-n',identity['namespace'],'-j','-4','route','show','default']:
                    return json.dumps([dict(gateway='10.10.0.2' if fault=='route' else identity['gateway'],dev='eth0')]).encode()
                self.fail('a mutating or unexpected command reached the fixture: '+repr(argv))
            def open_namespace(path, flags):
                self.assertEqual(path,ns)
                self.assertEqual(flags,os.O_RDONLY|getattr(os,'O_NOFOLLOW',0))
                return 91
            with ExitStack() as stack:
                # Every creator/write boundary is fatal, including mkdir on an existing directory.
                for name in ('ensure_client','ensure_leaf','marker','ready'):
                    stack.enter_context(patch.object(clients,name,side_effect=AssertionError('fixture mutation: '+name)))
                stack.enter_context(patch.object(pathlib.Path,'mkdir',side_effect=AssertionError('fixture mkdir')))
                stack.enter_context(patch.object(pathlib.Path,'write_text',side_effect=AssertionError('fixture write')))
                stack.enter_context(patch.object(clients,'run',side_effect=run))
                stack.enter_context(patch.object(clients,'_existing_read',side_effect=run))
                stack.enter_context(patch.object(clients,'link',side_effect=lambda name,namespace=None,**kw:copy.deepcopy(links[name])))
                stack.enter_context(patch.object(pathlib.Path,'lstat',lstat))
                stack.enter_context(patch.object(pathlib.Path,'is_dir',return_value=fault!='missing-bridge'))
                stack.enter_context(patch.object(pathlib.Path,'iterdir',return_value=iter([
                    pathlib.Path(identity['downlink']),pathlib.Path('unrelated' if fault=='port' else identity['veth'])])))
                stack.enter_context(patch('host_underlay.read_file',side_effect=read_file))
                stack.enter_context(patch.object(os,'open',side_effect=open_namespace))
                stack.enter_context(patch.object(os,'fstat',return_value=(SimpleNamespace(**{**native,'st_ino':43}) if fault=='namespace-opening-drift' else native_ns)))
                stack.enter_context(patch.object(os,'close'))
                stack.enter_context(patch.object(os,'O_NOFOLLOW',getattr(os,'O_NOFOLLOW',0),create=True))
                if fault:
                    with self.assertRaisesRegex(RuntimeError,'existing-clients-only refuses .*inspect retained fixture'):
                        clients.existing_client(row,LAN,directory)
                else:self.assertEqual(clients.existing_client(row,LAN,directory),identity)
            self.assertEqual({p.name:p.read_bytes() for p in directory.iterdir()},before)
            return reads

    def test_matching_ready_fixture_at_both_workload_edges(self):
        for index in (1,1000):
            with self.subTest(index=index):self.assertEqual(len(self.exercise(index=index)),3)

    def test_missing_drift_ownership_and_unread_fail_without_mutation(self):
        for fault in ('missing-marker','marker-identity','marker-state','marker-owner','marker-hardlink',
                      'marker-writable','marker-drift','missing-namespace','namespace-owner','namespace-link',
                      'missing-veth','missing-bridge','bridge','veth-bridge','mac','peer','down','ip','route','port','pids','unread',
                      'namespace-opening-drift','namespace-closing-drift','directory-drift'):
            with self.subTest(fault=fault):self.exercise(fault)

    def test_real_safe_marker_reader_refuses_link_before_open(self):
        # No symlink privilege is needed: the production reader sees a linked input.
        with tempfile.TemporaryDirectory() as tmp:
            path=pathlib.Path(tmp)/'marker.json';path.write_text('{}')
            original=pathlib.Path.is_symlink
            with patch.object(pathlib.Path,'is_symlink',lambda p:p==path or original(p)), \
                    patch.object(os,'open',side_effect=AssertionError('unsafe marker opened')), \
                    self.assertRaisesRegex(ValueError,'redirected'):
                clients.ReadyRetirementIO.marker_body(path)

    def test_successful_command_with_stderr_is_unread_in_existing_mode(self):
        result=subprocess.CompletedProcess([],0,b'[]',b'Dump was interrupted')
        with patch.object(clients.subprocess,'run',return_value=result):
            with self.assertRaisesRegex(RuntimeError,'unread'):clients.link('bmr-s5v0001',strict=True)
            with self.assertRaisesRegex(RuntimeError,'unread'):clients._existing_read(['ip','netns','pids','bmr-s5c0001'])


if __name__=='__main__':unittest.main()
