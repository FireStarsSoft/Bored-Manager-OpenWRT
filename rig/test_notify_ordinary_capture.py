"""Local physical raw and lifecycle composition tests; no guest qualification."""
import copy
import json
import pathlib
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import notify_ordinary_capture as capture
from test_notify_source_capture import census, LIB

EPOCH=('12345678-1234-1234-1234-123456789abc',101,'1010','b'*64)


def encode(row):return (json.dumps(row,separators=(',',':'))+'\n').encode()


def discovery():
    return dict(schema=1,hostname='bm-upgrade-acceptance',bootId=EPOCH[0],pid=101,startTicks='1010',exe='/sbin/netifd',exeSha256='b'*64,
        tasks=['101'],fds=[dict(fd=0,link='/dev/null'),dict(fd=5,link='socket:[10100]'),dict(fd=9,link='socket:[10200]')],
        maps='1000-2000 r-xp 00000000 00:1e 799 '+LIB+'\n',
        unix='Num       RefCount Protocol Flags    Type St Inode Path\n00000000: 00000002 00000000 00000000 0001 03 10100\n',mono=[40,0])


def requests():
    return [dict(interface=name,object='network.interface.'+name,method='up',accepted=True,started=52+i*.1,finished=52.01+i*.1) for i,name in enumerate(capture.actor.NAMES)]


def legs():
    observer=dict(complete=True,clock='guest CLOCK_MONOTONIC',seconds=10,started=50,finished=60.1,rawSha256='c'*64,observedFixtureUpCounts=dict.fromkeys(capture.actor.NAMES,1))
    witness=dict(complete=True,clock='guest CLOCK_MONOTONIC',seconds=7,started=51,finished=58.01,rawSha256='d'*64,sourceComplete=False,deliveryDrop=None)
    return observer,witness


class DiscoveryTests(unittest.TestCase):
    def test_complete_fd_inventory_selects_unique_connected_unix_without_peer_grant(self):
        raw=discovery();value,endpoint=capture.discovery_value(encode(raw),EPOCH)
        self.assertEqual(value,raw);self.assertEqual(endpoint,dict(pid=101,fd=5,socketInode='10100',libubus_path=LIB,peerSocketQualified=False))

    def test_ambiguous_duplicate_fd_and_missing_connected_stream_refuse(self):
        for kind in ('second','duplicate','sameinode','absent','datagram','listening'):
            row=discovery()
            if kind=='second':row['unix']+='00000000: 00000002 00000000 00000000 0001 03 10200\n'
            elif kind=='duplicate':row['fds'].append(copy.deepcopy(row['fds'][1]))
            elif kind=='sameinode':row['fds'].append(dict(fd=7,link='socket:[10100]'))
            elif kind=='absent':row['fds']=row['fds'][:1]
            elif kind=='datagram':row['unix']=row['unix'].replace('0001 03','0002 03')
            else:row['unix']=row['unix'].replace('0001 03','0001 01')
            with self.subTest(kind=kind),self.assertRaises(ValueError):capture.discovery_value(encode(row),EPOCH)

    def test_unread_owner_epoch_bool_caps_and_library_ambiguity_refuse(self):
        for key,value in (('pid',True),('bootId','another'),('startTicks','1011'),('exeSha256','e'*64),('tasks',['101','102']),('fds',[]),('mono',[True,0]),('unix','bad\n'),('maps','')):
            row=discovery();row[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):capture.discovery_value(encode(row),EPOCH)
        for suffix in (' (deleted)','\n2000-3000 r-xp 00000000 00:1e 800 /lib/libubus-other.so'):
            row=discovery();row['maps']=row['maps'].rstrip()+suffix+'\n'
            with self.subTest(suffix=suffix),self.assertRaises(ValueError):capture.discovery_value(encode(row),EPOCH)
        row=discovery();row['fds'][1]['fd']=True
        with self.assertRaises(ValueError):capture.discovery_value(encode(row),EPOCH)
        with self.assertRaises(ValueError):capture.discovery_value(b'x'*524289,EPOCH)

    def test_owner_epoch_change_after_saved_read_refuses(self):
        process=SimpleNamespace(key=lambda:EPOCH[1:])
        owner=SimpleNamespace(before={'bootId':EPOCH[0]},processes={'netifd':process},guard=lambda:None)
        def command(*a,**kw):owner.before['bootId']='22345678-1234-1234-1234-123456789abc';return encode(discovery())
        owner.command=command
        with self.assertRaisesRegex(ValueError,'epoch drift'):capture.discover(owner)


class IntersectionTests(unittest.TestCase):
    def test_actual_intersection_covers_positive_ordered_five_rpc_brackets(self):
        observer,witness=legs();self.assertEqual(capture.intersection(observer,witness,requests()),(51,58))

    def test_late_boundary_quiet_missing_duplicate_or_unordered_rpc_refuse(self):
        for kind in ('exactend','early','missing','duplicate','order','quiet','bool','failed','disjoint','declared'):
            observer,witness=legs();cohort=requests()
            if kind=='exactend':cohort[-1]['finished']=58
            elif kind=='early':cohort[0]['started']=50.9
            elif kind=='missing':cohort.pop()
            elif kind=='duplicate':cohort[-1]=cohort[0]
            elif kind=='order':cohort.reverse()
            elif kind=='quiet':observer['observedFixtureUpCounts'][capture.actor.NAMES[0]]=0
            elif kind=='bool':witness['seconds']=True
            elif kind=='failed':witness['complete']=False
            elif kind=='disjoint':witness.update(started=61,finished=70)
            else:cohort[-1]['accepted']=1
            with self.subTest(kind=kind),self.assertRaises(ValueError):capture.intersection(observer,witness,cohort)


class CompositionTests(unittest.TestCase):
    def test_selected_ledger_requires_explicit_boolean_fork_profile(self):
        for fork,selected in ((False,True),(True,1),(True,'true')):
            with self.subTest(fork=fork,selected=selected),tempfile.TemporaryDirectory() as directory:
                owner=self.owner(directory)
                with self.assertRaisesRegex(ValueError,'selected ordinary ledger'):
                    capture.OrdinaryCapture(owner,'tracer',fork_diagnostic=fork,selected_socket_ledger=selected)
                self.assertIsNone(owner.collector)

    def test_selected_profile_is_forwarded_to_real_source_constructor_boundary(self):
        with tempfile.TemporaryDirectory() as directory:
            item=capture.OrdinaryCapture(self.owner(directory),'tracer',fork_diagnostic=True,selected_socket_ledger=True)
            fake=SimpleNamespace(before=census(),row={},prepare=lambda:None,close=lambda:None)
            fake.before['socketInode']='10100'
            observer=SimpleNamespace(row={})
            with patch.object(capture,'discover',return_value=(discovery(),dict(pid=101,fd=5,socketInode='10100',libubus_path=LIB))), \
                    patch.object(capture.source,'SourceCapture',return_value=fake) as make, \
                    patch('notify_ordinary_owner.OrdinaryCollector',return_value=observer):
                item.prepare()
            self.assertEqual(make.call_args.kwargs,dict(pid=101,fd=5,libubus_path=LIB,fork_diagnostic=True,selected_socket_ledger=True))
            self.assertTrue(item.row['selectedSocketLedgerRequested']);self.assertFalse(item.row['selectedSocketLedgerQualified'])

    def holder_raw(self,item):
        item.selected_socket_ledger=True;item.row['selectedSocketLedgerRequested']=True
        item.source.row.update(selectedSocketLedgerRequested=True,holderFences=[])
        for label in ('opening','closing'):
            path=item.owner.vm.out/('holders-'+label+'.json');path.write_bytes(encode(dict(label=label)))
            item.source.row['holderFences'].append(dict(label=label,raw=capture.read_file(path,65536)[1]))

    def test_selected_holder_raws_are_included_in_unchanged_joint_budget(self):
        with tempfile.TemporaryDirectory() as directory:
            item=self.collector(directory);self.raw(item);self.holder_raw(item)
            row=item.finish();joint=row['jointRaw']
            self.assertTrue(joint['complete']);self.assertEqual(len(joint['pins']),10)
            self.assertEqual(joint['retainedBytes'],sum(pin['bytes'] for pin in joint['pins'].values()))
            self.assertEqual(joint['accountedBytes'],joint['retainedBytes']);self.assertEqual(joint['maxBytes'],8<<20)
            for fence in item.source.row['holderFences']:
                self.assertEqual(joint['pins']['source-holders-'+fence['label']],fence['raw'])
            self.assertIsNone(row['deliveryDrop']);self.assertFalse(row['sourceComplete'])

    def test_selected_missing_changed_duplicate_or_overbudget_holder_refuses(self):
        for fault in ('missing','changed','duplicate','overbudget'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                item=self.collector(directory);self.raw(item);self.holder_raw(item)
                fences=item.source.row['holderFences']
                if fault=='missing':fences.pop()
                elif fault=='changed':pathlib.Path(fences[1]['raw']['path']).write_bytes(b'changed\n')
                elif fault=='duplicate':fences[1]['label']='opening'
                else:
                    self.raw(item,b'x'*((8<<20)-16)+b'\n')
                with self.assertRaises(ValueError):item.finish()
                self.assertFalse(item.row['complete']);self.assertTrue(item.row['censored'])
                self.assertTrue(pathlib.Path(fences[0]['raw']['path']).exists())

    def test_opt_in_ledger_stays_separate_from_raw_collection_and_default(self):
        with tempfile.TemporaryDirectory() as directory:
            item=self.collector(directory);item.fork_diagnostic=True;self.raw(item)
            item.source.row['forkDiagnostic']=dict(taskLineageQualified=True,taskClosureQualified=False,descriptorHistoryQualified=False)
            row=item.finish();self.assertTrue(row['collectionComplete']);self.assertEqual(row['forkDiagnostic'],item.source.row['forkDiagnostic'])
            self.assertFalse(row['sourceComplete']);self.assertIsNone(row['deliveryDrop'])

    def owner(self,directory):
        return SimpleNamespace(collector=None,row={},guard=lambda:None,actor_report={'phases':[dict(phase='up',complete=True,requests=requests())]},
            vm=SimpleNamespace(out=pathlib.Path(directory),save=lambda:None))

    def collector(self,directory):
        owner=self.owner(directory);item=capture.OrdinaryCapture(owner,'retained-tracer');observer,witness=legs()
        item.source=SimpleNamespace(row=witness,status=pathlib.Path(directory)/'status',stderr=pathlib.Path(directory)/'transport',close=lambda:None)
        item.observer=SimpleNamespace(row=observer,stdout=pathlib.Path(directory)/'observer',stderr=pathlib.Path(directory)/'observer-errors',close=lambda:None)
        item.source.finish=lambda:witness;item.observer.finish=lambda:observer
        item.row.update(source=witness,observer=observer);return item

    def raw(self,item,observer=b'observed\n'):
        item.source.row['rawPins']={}
        rows=[(item.source.status,b'status\n','status'),(item.source.stderr,b'transport\n','transportStderr')]
        for name in ('trace','diagnostic','watchdog-status','signal-status'):
            rows.append((item.owner.vm.out/('source-'+name+'.raw'),b'' if name=='diagnostic' else b'raw\n',name))
        for path,body,key in rows:
            path.write_bytes(body);item.source.row['rawPins'][key]=capture.read_file(path,8<<20)[1]
        for path,body,key in ((item.observer.stdout,observer,'stdout'),(item.observer.stderr,b'transport\n','stderr')):
            path.write_bytes(body);item.observer.row[key]=capture.read_file(path,8<<20)[1]

    def test_owner_registration_precedes_first_save_and_prepare_failure_can_close(self):
        with tempfile.TemporaryDirectory() as directory:
            owner=self.owner(directory);seen=[]
            owner.vm.save=lambda:seen.append(owner.collector)
            item=capture.OrdinaryCapture(owner,'tracer');self.assertIs(seen[0],item)
            with patch.object(capture,'discover',side_effect=ValueError('unread endpoint')),self.assertRaises(ValueError):item.prepare()
            item.close();self.assertTrue(item.row['cleanup']['complete'])

    def test_prepare_checks_discovered_endpoint_against_actual_loaded_source_census(self):
        with tempfile.TemporaryDirectory() as directory:
            item=capture.OrdinaryCapture(self.owner(directory),'tracer')
            fake=SimpleNamespace(before=census(),row={},prepare=lambda:None,close=lambda:None)
            fake.before['socketInode']='999'
            with patch.object(capture,'discover',return_value=(discovery(),dict(pid=101,fd=5,socketInode='10100',libubus_path=LIB))),patch.object(capture.source,'SourceCapture',return_value=fake),self.assertRaisesRegex(ValueError,'socket changed'):item.prepare()
            self.assertIs(item.source,fake);item.close()

    def test_partial_arm_failure_still_finishes_and_closes_both_legs(self):
        with tempfile.TemporaryDirectory() as directory:
            item=self.collector(directory);item.prepared=True;seen=[]
            item.observer.arm=lambda:seen.append('observer-arm')
            def fail():seen.append('source-arm');raise ValueError('attach failed')
            item.source.arm=fail
            with self.assertRaises(ValueError):item.arm()
            self.raw(item)
            def failed():seen.append('source-finish');raise ValueError('failed trace')
            item.source.finish=failed;item.source.row['complete']=False
            item.observer.finish=lambda:seen.append('observer-finish') or item.observer.row
            item.source.close=lambda:seen.append('source-close');item.observer.close=lambda:seen.append('observer-close')
            with self.assertRaises(ValueError):item.finish()
            self.assertEqual(seen,['observer-arm','source-arm','source-finish','observer-finish','source-close','observer-close'])
            self.assertTrue(item.row['censored']);self.assertFalse(item.row['complete']);self.assertEqual(len(item.row['jointRaw']['pins']),8)

    def test_arm_keeps_source_readiness_and_rechecks_observer_without_recursive_boundary(self):
        with tempfile.TemporaryDirectory() as directory:
            item=self.collector(directory);item.prepared=True;seen=[]
            item.observer.arm=lambda:seen.append('observer-arm')
            def source_arm():
                seen.extend(('source-arm','source-ready-census','source-before-up'))
            item.source.arm=source_arm
            item.source.before_up=lambda:seen.append('source-final')
            item.observer.before_up=lambda:seen.append('observer-live')
            item.arm()
            self.assertTrue(item.arm_attempted)
            self.assertEqual(seen,['observer-arm','source-arm','source-ready-census','source-before-up','observer-live'])
            item.before_up()
            self.assertEqual(seen[-3:],['observer-live','source-final','observer-live'])
            with self.assertRaisesRegex(ValueError,'reused arm'):item.arm()

    def test_arm_observer_drift_and_save_failure_remain_failed_and_closeable(self):
        for fault in ('observer','save'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                item=self.collector(directory);item.prepared=True;seen=[]
                item.observer.arm=lambda:seen.append('observer-arm')
                item.source.arm=lambda:seen.append('source-arm')
                def observer():
                    if fault=='observer':raise ValueError('observer drift after source arm')
                item.observer.before_up=observer
                if fault=='save':item.owner.vm.save=lambda:(_ for _ in ()).throw(OSError('arm publication failed'))
                with self.assertRaises((ValueError,OSError)):item.arm()
                self.assertTrue(item.arm_attempted);self.assertFalse(item.row['complete'])
                item.owner.vm.save=lambda:None
                item.source.close=lambda:seen.append('source-close');item.observer.close=lambda:seen.append('observer-close')
                item.close();self.assertEqual(seen[-2:],['source-close','observer-close'])

    def test_both_before_up_guards_remain_and_observer_is_rechecked_after_source(self):
        with tempfile.TemporaryDirectory() as directory:
            item=self.collector(directory);item.arm_attempted=True;seen=[]
            item.source.before_up=lambda:seen.append('source');item.observer.before_up=lambda:seen.append('observer')
            item.before_up();self.assertEqual(seen,['observer','source','observer'])

    def test_physical_joint_raw_and_actual_intersection_complete_without_delivery_grant(self):
        with tempfile.TemporaryDirectory() as directory:
            item=self.collector(directory);self.raw(item);row=item.finish()
            self.assertTrue(row['complete']);self.assertTrue(row['cleanup']['complete']);self.assertFalse(row['sourceComplete']);self.assertIsNone(row['deliveryDrop'])
            self.assertEqual((row['recordingStarted'],row['recordingFinished']),(51,58));self.assertEqual(len(row['jointRaw']['pins']),8)
            self.assertFalse(row['physicalJoint8MiBCap']);self.assertEqual(row['independentDeclaredChannelBytes'],(16<<20)+16384)

    def test_real_paired_source_accounting_accepts_large_watch_and_refuses_shared_overflow(self):
        from test_notify_finite_delivery import owned_source_replay_fixture
        f,spec,unused,stream=owned_source_replay_fixture(large_watch=True)
        self.assertGreater(spec['transport']['bytes'],capture.source.TRANSPORT_CAP)
        total=spec['status']['bytes']+spec['transport']['bytes']
        for overflow in (False,True):
            with self.subTest(overflow=overflow),tempfile.TemporaryDirectory() as directory:
                item=self.collector(directory);self.raw(item)
                for path,key,label in ((item.source.status,'status','status'),(item.source.stderr,'transportStderr','transport')):
                    path.write_bytes(f.raw[spec[label]['path']]);item.source.row['rawPins'][key]=capture.read_file(path,capture.source.STATUS_PAIR_CAP)[1]
                with patch.object(capture.source,'STATUS_PAIR_CAP',total-int(overflow)):
                    if overflow:
                        with self.assertRaisesRegex(ValueError,'pair cap'):item.account_raw()
                        self.assertFalse(item.row['jointRaw']['complete'])
                    else:
                        item.account_raw();self.assertTrue(item.row['jointRaw']['complete'])
                    self.assertEqual(item.row['jointRaw']['pins']['source-transport'],item.source.row['rawPins']['transportStderr'])
                    self.assertEqual(len(item.row['jointRaw']['pins']),8)

    def test_complete_raw_source_with_semantic_fork_censor_stays_explicit_in_composite(self):
        with tempfile.TemporaryDirectory() as directory:
            item=self.collector(directory);self.raw(item)
            item.source.row.update(collectionComplete=True,sourceCandidateReplayComplete=False,candidateReplayCensored=True)
            row=item.finish();self.assertTrue(row['collectionComplete']);self.assertFalse(row['censored'])
            self.assertTrue(row['candidateReplayCensored']);self.assertFalse(row['sourceCandidateReplayComplete'])
            self.assertFalse(row['sourceComplete']);self.assertIsNone(row['deliveryDrop'])

    def test_aggregate_byte_or_record_over_cap_retains_all_files_and_refuses(self):
        for body in ((b'x'*65535+b'\n')*128,b'x\n'*8192):
            with self.subTest(size=len(body)),tempfile.TemporaryDirectory() as directory:
                item=self.collector(directory);self.raw(item,body)
                with self.assertRaises(ValueError):item.finish()
                self.assertEqual(item.observer.stdout.read_bytes(),body);self.assertEqual(len(item.row['jointRaw']['pins']),8)
                self.assertFalse(item.row['complete']);self.assertTrue(item.row['censored']);self.assertGreater(item.row['jointRaw']['retainedBytes'],len(body))

    def test_changed_or_missing_raw_pin_cannot_qualify_and_remaining_pins_survive(self):
        for missing in (False,True):
            with self.subTest(missing=missing),tempfile.TemporaryDirectory() as directory:
                item=self.collector(directory);self.raw(item)
                if missing:item.source.status.unlink()
                else:item.source.status.write_bytes(b'changed\n')
                with self.assertRaises(ValueError):item.finish()
                self.assertFalse(item.row['complete']);self.assertGreaterEqual(len(item.row['jointRaw']['pins']),6)

    def test_closing_first_leg_failure_cannot_skip_second_or_become_complete(self):
        with tempfile.TemporaryDirectory() as directory:
            item=self.collector(directory);seen=[]
            def fail():seen.append('source');raise ValueError('detach unread')
            item.source.close=fail;item.observer.close=lambda:seen.append('observer')
            with self.assertRaises(ValueError):item.close()
            self.assertEqual(seen,['source','observer']);self.assertFalse(item.row['cleanup']['complete'])

    def test_publication_after_replace_demotes_outer_report_and_retries_failed(self):
        with tempfile.TemporaryDirectory() as directory:
            item=self.collector(directory);seen=[];item.row['complete']=True;item.owner.actor_report['complete']=True
            def save():
                seen.append(copy.deepcopy(item.row))
                if len(seen)==1:raise OSError('after replace')
            item.owner.vm.save=save
            with self.assertRaises(OSError):item.save()
            self.assertFalse(seen[-1]['complete']);self.assertFalse(item.owner.actor_report['complete']);self.assertEqual(len(seen),2)


if __name__=='__main__':unittest.main()



class SupportedCapacityOrdinaryTests(unittest.TestCase):
    def test_actual_ordinary_parent_accounts_generated_full_wd_receipts(self):
        from test_notify_ordinary_receivers import SupportedCapacityParentTests
        with tempfile.TemporaryDirectory() as directory:
            item,middle=SupportedCapacityParentTests().nested(pathlib.Path(directory))
            joint=item.row['jointRaw'];self.assertTrue(joint['complete'])
            self.assertEqual(len(joint['holderSemanticReceipts']),2)
            self.assertEqual(joint['accountedBytes'],sum(p['bytes'] for p in joint['pins'].values()))

