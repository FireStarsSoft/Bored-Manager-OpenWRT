"""Independent finite fixtures and collisions; no synthetic live acceptance."""
import copy
import hashlib
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

import notify_finite_delivery as h
from test_notify_ordinary_actor import phase_rows, PROCESSES, BOOT
from test_source_iov_witness import syscall

RUN='a'*32
PINS=dict(base='b'*64,variant='c'*64,template='d'*64)


def encoded(row):return (json.dumps(row,separators=(',',':'),allow_nan=False)+'\n').encode()
def encode(rows):return b''.join(map(encoded,rows))
def pair(ns):return [ns//10**9,ns%10**9]


def attr(kind,body,extended=False):
    raw=struct.pack('!I',(0x80000000 if extended else 0)|(kind<<24)|(len(body)+4))+body
    return raw+b'\0'*((-len(raw))%4)


def field(name,value):
    label=name.encode();header=struct.pack('!H',len(label))+label+b'\0'
    header+=b'\0'*((-len(header))%4)
    if type(value) is bool:kind,body=7,bytes([value])
    elif type(value) is str:kind,body=3,value.encode()+b'\0'
    elif type(value) is dict:kind,body=2,b''.join(field(k,v) for k,v in value.items())
    else:raise AssertionError('literal fixture type')
    return attr(kind,header+body,True)


def frame(name,index,extra='one',obj=1000):
    data=dict(interface=name,up=True,details=dict(marker=extra))
    body=attr(3,struct.pack('!I',obj))+attr(4,b'interface.update\0')+attr(7,b''.join(field(k,v) for k,v in data.items()))+attr(10,b'\1')
    return struct.pack('!BBHI',0,10,100+index,900)+attr(0,body),data


class Fixture:
    def __init__(self):
        self.raw={}
        self.request=dict(schema=1,runId=RUN,bootId=BOOT,target='bm-upgrade-acceptance:127.0.0.1:2223',
            epochs={name:dict(pid=p.pid,startTicks=p.start_ticks,exeSha256=p.executable_sha256) for name,p in PROCESSES.items()},
            window=dict(clock='guest CLOCK_MONOTONIC',started=[10,0],finished=[17,0]),publisher=dict(clientId=900,aggregateObjectId=1000),
            actor={},source={},receiverPins=PINS,receivers={},monitor={},identity=None,queue=None,
            closure=dict(ownerClosed=True,sourceUnchanged=True,normalUndoComplete=True,publicationClosed=True))
        self.request['actor']=dict(stdout=self.put('up',encode(phase_rows('up'))),stderr=self.put('up.err',b''))
        source=[];payloads=[]
        for i,name in enumerate(h.actor.NAMES):
            body,data=frame(name,i);source.append(syscall(body));payloads.append(data)
        p=PROCESSES['netifd']
        self.request['source']=dict(raw=self.put('source',b''.join(source)),stream=dict(boot=BOOT,pid=p.pid,start_ticks=int(p.start_ticks),fd_table_generation=1,fd=5,socket_inode=10100,socket_epoch=1,direction='write'))
        self.receiver_rows={};self.receiver_status={};self.frames=[]
        for r,role in enumerate(h.ROLES):
            p=PROCESSES[h.ROLE_DAEMON[role]]
            g=dict(bootId=BOOT,pid=p.pid,startTicks=p.start_ticks,role=role,argv=['/usr/bin/ucode','-R','-S','/usr/share/bm/'+{'agent':'agentd','pppoe':'pppoed','wanbind':'wanbindd'}[role]+'.uc',''])
            rows=[dict(kind='header',schema=1,runId=RUN,pins=PINS,generation=g,clock='CLOCK_MONOTONIC',limits=h.receiver.ALL_RECEIVER_LIMITS,mono=[10,0],scope='all actual callbacks; callback-to-fold only')]
            for i,data in enumerate(payloads):
                token=i+1;call=i*3+1;at=(11+i)*10**9+10+r
                source=dict(type='interface.update',data=data,info=dict(object=dict(id=2000+r)))
                normalized=dict(name=data['interface'],up=True)
                def row(stage,phase,c,parent,payload):
                    rows.append(dict(kind='stage',sequence=len(rows),mono=pair(at+len(rows)%7),stage=stage,phase=phase,token=token,call=c,parent=parent,payload=copy.deepcopy(payload)))
                row('callback','enter',call,None,source);row('normalize','enter',call+1,call,source)
                row('normalize','accepted',call+1,call,normalized)
                row({'agent':'agent-fold','pppoe':'ppp-fold','wanbind':'wanbind-fold'}[role],'enter',call+2,call+1,dict(event='update',iface=normalized))
                row({'agent':'agent-fold','pppoe':'ppp-fold','wanbind':'wanbind-fold'}[role],'exit',call+2,call+1,dict(value=False))
                row('normalize','exit',call+1,call,dict(value=None));row('callback','exit',call,None,dict(value=None))
            # Assign genuinely increasing per-callback times independently of sequence.
            for i,row in enumerate(rows[1:]):row['mono']=pair((11+i//7)*10**9+10+r+i%7)
            rows.append(dict(kind='footer',schema=1,runId=RUN,pins=PINS,generation=g,mono=[20,0],complete=True,attempted=35,stored=35,outstanding=0,errors=[]))
            self.receiver_rows[role]=rows
            self.receiver_status[role]=dict(schema=1,diagnostic=True,acceptance=False,runId=RUN,pins=PINS,generation=g,clock='CLOCK_MONOTONIC',limits=h.receiver.ALL_RECEIVER_LIMITS,state='window-end',complete=True,beganMono=[10,0],endedMono=[20,0],attempted=35,stored=35,bytes=0,outstanding=0,errors=[])
            self.request['receivers'][role]=dict(raw={},status={},generation=g)
        for i,name in enumerate(h.actor.NAMES):
            common=dict(kind='frame',bytes=100,peer=0,messageSequence=100+i,method='interface.update',interface=name,up=1)
            self.frames.append(dict(common,guestMonotonicNs=(11+i)*10**9,client=900,object=1000,type=10,send=0))
            for r in range(3):self.frames.append(dict(common,guestMonotonicNs=(11+i)*10**9+1+r,client=3000+r,peer=900,object=2000+r,type=5,send=1))
        self.refresh()

    def put(self,name,raw):
        self.raw[name]=raw
        return dict(path=name,bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())

    def refresh(self):
        for role,rows in self.receiver_rows.items():
            for n,row in enumerate(rows[1:-1],1):row['sequence']=n
            size=len(rows)-2;rows[-1].update(attempted=size,stored=size)
            self.receiver_status[role].update(attempted=size,stored=size,bytes=len(encode(rows)))
            self.request['receivers'][role].update(raw=self.put(role,encode(rows)),status=self.put(role+'.status',encoded(self.receiver_status[role])))
        rows=[dict(kind='start',guestMonotonicNs=9*10**9,client=999,seconds=8,pid=999,maxBytes=65536)]
        for i,f in enumerate(self.frames):rows.append(dict(f,sequence=i%65536))
        rows.append(dict(kind='end',reason='deadline',complete=1,guestMonotonicNs=17*10**9,framesObserved=len(self.frames),framesWritten=len(self.frames),bytesObserved=sum(f['bytes'] for f in self.frames),bytesBeforeFooter=len(encode(rows)),gaps=0,duplicates=0,wraps=0,malformed=0,disconnected=0))
        self.request['monitor']=dict(raw=self.put('monitor',encode(rows)),binarySha256=h.P2_SHA256)

    def assess(self):return h.assess(copy.deepcopy(self.request),lambda spec,cap:self.raw[spec['path']])

    def omit(self,role,index,filtered=False):
        rows=self.receiver_rows[role];start=1+index*7
        if filtered:
            rows[start+2].update(phase='filtered',payload={'reason':'fixture-filter'})
            del rows[start+3:start+5]
        else:del rows[start:start+7]
        # Rebuild independent token/call identities after deleting an occurrence.
        token=0;calls={};counter=0
        for row in rows[1:-1]:
            if row['stage']=='callback' and row['phase']=='enter':token+=1
            if row['phase']=='enter':counter+=1;calls[row['call']]=counter
            row['token']=token;row['call']=calls[row['call']]
            if row['parent'] is not None:row['parent']=calls[row['parent']]
        self.refresh()


class FiniteDeliveryTests(unittest.TestCase):
    def test_finite_assessor_replays_two_loaded_resource_frames(self):
        from test_notify_ordinary_actor import DriverResourceBudgetTests
        f=Fixture();body=encode(DriverResourceBudgetTests().loaded('up'))
        self.assertGreater(len(body),128*1024)
        f.request['actor']['stdout']=f.put('up',body)
        self.candidate(f)
        rows=DriverResourceBudgetTests().loaded('up');rows[-2]['processes']['netifd']['pid']+=1
        f.request['actor']['stdout']=f.put('up',encode(rows))
        self.assertFalse(f.assess()['complete'])

    def candidate(self,f=None):
        result=(f or Fixture()).assess()
        self.assertTrue(result['complete'],result['errors'])
        self.assertIsNone(result['deliveryDrop']);self.assertFalse(result['globalNotifyAccepted'])
        self.assertFalse(result['sourceComplete']);self.assertFalse(result['acceptance'])
        return result

    def test_fifteen_full_data_positive_candidates_and_last_barrier_never_live_grant(self):
        f=Fixture();before=copy.deepcopy(f.request);r=self.candidate(f)
        self.assertTrue(r['finiteCandidateComplete']);self.assertEqual(r['candidateDeliveryDrop'],0)
        self.assertEqual(r['deliveredCandidateObligations'],15);self.assertTrue(r['barrier']['candidateComplete'])
        self.assertIsNone(r['globalBacklog']);self.assertEqual(before,f.request)
        self.assertTrue(all(x['foldFinishedMonoNs']>x['callbackMonoNs'] for e in r['events'] for x in e['roles'].values()))

    def test_later_barrier_cannot_replace_missing_or_filtered_callback(self):
        for filtered in (False,True):
            with self.subTest(filtered=filtered):
                f=Fixture();f.omit('agent',1,filtered);r=self.candidate(f)
                self.assertFalse(r['finiteCandidateComplete']);self.assertIsNone(r['candidateDeliveryDrop'])
                self.assertEqual(r['deliveredCandidateObligations'],14);self.assertIsNone(r['permanentLoss'])

    def test_unclosed_fold_is_raw_failure(self):
        f=Fixture();f.receiver_rows['agent'][5]['phase']='enter';f.refresh()
        r=f.assess();self.assertFalse(r['complete']);self.assertIsNone(r['candidateDeliveryDrop'])

    def test_full_data_drift_censors_only_affected_obligation(self):
        f=Fixture()
        for n in (1,2):f.receiver_rows['agent'][n]['payload']['data']['details']['marker']='different'
        f.refresh();r=self.candidate(f)
        self.assertEqual(r['deliveredCandidateObligations'],14);self.assertIsNone(r['candidateDeliveryDrop'])

    def test_repeated_identical_source_is_ambiguous_not_greedy(self):
        f=Fixture();raw=f.raw['source'];first=raw.splitlines(keepends=True)[0]
        f.request['source']['raw']=f.put('source',first+raw);r=self.candidate(f)
        self.assertEqual(r['events'][0]['reason'],'ambiguous-source');self.assertEqual(r['deliveredCandidateObligations'],12)

    def test_repeated_identical_full_callback_is_ambiguous_not_greedy(self):
        f=Fixture();rows=f.receiver_rows['agent'];extra=copy.deepcopy(rows[1:8])
        for row in extra:
            row['token']=6;row['call']+=15
            if row['parent'] is not None:row['parent']+=15
            row['mono'][0]=16
        rows[-1:-1]=extra;f.refresh();r=self.candidate(f)
        self.assertEqual(r['events'][0]['roles']['agent']['reason'],'ambiguous-callback')
        self.assertEqual(r['deliveredCandidateObligations'],14)

    def test_sequence_collision_between_distinct_full_events_censors_both(self):
        f=Fixture();parts=f.raw['source'].splitlines(keepends=True)
        body,_=frame(h.actor.NAMES[1],0);parts[1]=syscall(body)
        f.request['source']['raw']=f.put('source',b''.join(parts));r=self.candidate(f)
        self.assertEqual(r['deliveredCandidateObligations'],9)

    def test_duplicate_p2_route_and_competing_direct_invoke_affect_selected_role(self):
        for direct in (False,True):
            with self.subTest(direct=direct):
                f=Fixture();extra=dict(f.frames[1]);extra['guestMonotonicNs']+=1
                if direct:extra.update(send=0,peer=0,client=1234)
                f.frames.insert(2,extra);f.refresh();r=self.candidate(f)
                self.assertEqual(r['deliveredCandidateObligations'],14)

    def test_subscriber_target_is_not_source_aggregate(self):
        f=Fixture()
        for n in (1,2):f.receiver_rows['agent'][n]['payload']['info']['object']['id']=1000
        f.refresh();r=self.candidate(f);self.assertEqual(r['deliveredCandidateObligations'],14)

    def test_callback_without_peer_sequence_cannot_choose_one_projected_competitor(self):
        for key,value in (('peer',901),('messageSequence',999)):
            with self.subTest(key=key):
                f=Fixture();extra=dict(f.frames[1]);extra[key]=value;extra['guestMonotonicNs']+=1
                f.frames.insert(2,extra);f.refresh();r=self.candidate(f)
                self.assertEqual(r['deliveredCandidateObligations'],14);self.assertIsNone(r['candidateDeliveryDrop'])

    def test_distinct_daemon_callbacks_cannot_share_subscriber_object(self):
        f=Fixture()
        for row in f.receiver_rows['agent'][1:-1]:
            if row['stage'] in ('callback','normalize') and row['phase']=='enter':row['payload']['info']['object']['id']=2001
        f.refresh();r=self.candidate(f);self.assertEqual(r['deliveredCandidateObligations'],5)

    def test_fold_past_finite_cut_is_unknown_even_with_valid_ten_second_capture(self):
        f=Fixture()
        for row in f.receiver_rows['agent'][-5:-1]:row['mono']=[17,1]
        f.refresh();r=self.candidate(f);self.assertEqual(r['deliveredCandidateObligations'],14)

    def test_p2_source_before_window_cannot_qualify(self):
        f=Fixture();f.frames[0]['guestMonotonicNs']=9*10**9+1;f.refresh()
        r=self.candidate(f);self.assertEqual(r['deliveredCandidateObligations'],12)

    def test_unrelated_p2_traffic_does_not_require_unrelated_callback_proof(self):
        f=Fixture();f.frames.append(dict(f.frames[-1],guestMonotonicNs=16*10**9,object=9999,interface='unrelated',messageSequence=123))
        f.refresh();self.assertTrue(self.candidate(f)['finiteCandidateComplete'])

    def test_queue_parser_failure_is_independent_but_pin_and_joint_caps_are_not(self):
        f=Fixture();f.request['queue']=dict(raw=f.put('queue',b'{}\n'),samples=1,intervalMs=10)
        r=self.candidate(f);self.assertTrue(r['finiteCandidateComplete']);self.assertFalse(r['queueObservation']['measurementComplete'])
        f.request['queue']['raw']['sha256']='f'*64;self.assertFalse(f.assess()['complete'])
        f=Fixture()
        with patch.object(h,'MAX_BYTES',100):self.assertFalse(f.assess()['complete'])
        with patch.object(h,'MAX_RECORDS',5):self.assertFalse(f.assess()['complete'])

    def test_raw_and_declared_epoch_clock_closure_types_refuse(self):
        changes=[lambda f:f.request['epochs']['netifd'].update(pid=True),lambda f:f.request['window'].update(clock='wall'),
            lambda f:f.request['window'].update(finished=[18,0]),lambda f:f.request['closure'].update(ownerClosed=1),
            lambda f:f.request['receivers']['agent']['generation'].update(bootId='f'*36),
            lambda f:f.request['monitor'].update(binarySha256='f'*64),lambda f:f.request['source']['stream'].update(pid=999),
            lambda f:f.request['actor']['stdout'].update(bytes=True),lambda f:f.raw.update(source=b'unknown\n')]
        for change in changes:
            with self.subTest(change=change):
                f=Fixture();change(f);r=f.assess();self.assertFalse(r['complete']);self.assertIsNone(r['candidateDeliveryDrop'])

    def test_missing_input_or_closing_raw_drift_censors(self):
        f=Fixture();calls={}
        def load(spec,cap):
            name=spec['path'];calls[name]=calls.get(name,0)+1
            return f.raw[name]+(b'!' if calls[name]>1 and name=='source' else b'')
        self.assertFalse(h.assess(f.request,load)['complete'])
        def missing(spec,cap):raise FileNotFoundError('missing')
        self.assertFalse(h.assess(f.request,missing)['complete'])

    def test_p2_gap_malformed_footer_duplicates_disconnect_and_nonfinite_refuse(self):
        for change in ('gap','footer','duplicate','disconnect','nan'):
            with self.subTest(change=change):
                f=Fixture();rows=[json.loads(r) for r in f.raw['monitor'].splitlines()]
                if change=='gap':rows[2]['sequence']=99
                if change=='footer':rows[-1]['framesObserved']+=1
                if change=='disconnect':rows[-1]['disconnected']=1
                raw=encode(rows)
                if change=='duplicate':raw=raw.replace(b'"kind":"frame"',b'"kind":"frame","kind":"frame"',1)
                if change=='nan':raw=raw.replace(b'"bytes":100',b'"bytes":NaN',1)
                f.request['monitor']['raw']=f.put('monitor',raw);self.assertFalse(f.assess()['complete'])

    def test_p2_single_sequence_wrap_is_explicit_not_claimed_complete_absence(self):
        f=Fixture();rows=[json.loads(r) for r in f.raw['monitor'].splitlines()]
        for i,row in enumerate(rows[1:-1]):row['sequence']=(65530+i)%65536
        rows[-1].update(wraps=1,bytesBeforeFooter=len(encode(rows[:-1])))
        f.request['monitor']['raw']=f.put('monitor',encode(rows));r=self.candidate(f)
        self.assertTrue(r['finiteCandidateComplete']);self.assertIn('whole65536',' '.join(r['limitations']))

    def test_exact_boolean_flags_preserve_numeric_contract_and_candidate_only(self):
        for value in (False,True,0,1):self.assertIs(h.flag(value,'fixture'),value)
        for value in (None,0.0,1.0,2,-1,'false','0',[],{}):
            with self.subTest(value=value),self.assertRaises(ValueError):h.flag(value,'fixture')
        f=Fixture();rows=[json.loads(r) for r in f.raw['monitor'].splitlines()]
        for row in rows[1:-1]:
            row['send']=bool(row['send'])
            if 'up' in row:row['up']=bool(row['up'])
        rows[-1].update(complete=True,disconnected=False,bytesBeforeFooter=len(encode(rows[:-1])))
        f.request['monitor']['raw']=f.put('monitor',encode(rows));r=self.candidate(f)
        self.assertTrue(r['finiteCandidateComplete']);self.assertEqual(r['candidateDeliveryDrop'],0)
        self.assertIsNone(r['deliveryDrop']);self.assertIsNone(r['globalBacklog'])
        decoded=h.p2(f.raw['monitor'],(10*10**9,16*10**9));self.assertIs(decoded[0]['send'],False);self.assertIs(decoded[0]['up'],True)
        for field in ('complete','disconnected'):
            for bad in (None,'false',0.0,2):
                broken=copy.deepcopy(rows);broken[-1][field]=bad
                with self.subTest(field=field,bad=bad),self.assertRaises(ValueError):h.p2(encode(broken),(10*10**9,16*10**9))
        for field in ('send','up'):
            for bad in (None,'false',0.0,2):
                broken=copy.deepcopy(rows);broken[1][field]=bad;broken[-1]['bytesBeforeFooter']=len(encode(broken[:-1]))
                with self.subTest(field=field,bad=bad),self.assertRaises(ValueError):h.p2(encode(broken),(10*10**9,16*10**9))
        for where,field in [(0,k) for k in ('client','seconds','pid','maxBytes','guestMonotonicNs')]+[(1,k) for k in ('sequence','guestMonotonicNs','bytes','client','peer','messageSequence','type','object')]+[(-1,k) for k in ('guestMonotonicNs','framesObserved','framesWritten','bytesObserved','bytesBeforeFooter','gaps','duplicates','wraps','malformed')]:
            broken=copy.deepcopy(rows);broken[where][field]=True
            with self.subTest(where=where,field=field),self.assertRaises(ValueError):h.p2(encode(broken),(10*10**9,16*10**9))
        for field in ('complete','disconnected'):
            broken=copy.deepcopy(rows);del broken[-1][field]
            with self.assertRaises(ValueError):h.p2(encode(broken),(10*10**9,16*10**9))
        broken=copy.deepcopy(rows);del broken[1]['send'];broken[-1]['bytesBeforeFooter']=len(encode(broken[:-1]))
        with self.assertRaises(ValueError):h.p2(encode(broken),(10*10**9,16*10**9))

    def test_positive_barrier_must_be_last_source_and_each_actual_role_token(self):
        f=Fixture();parts=f.raw['source'].splitlines(keepends=True);parts[-1],parts[-2]=parts[-2],parts[-1]
        f.request['source']['raw']=f.put('source',b''.join(parts));r=self.candidate(f)
        self.assertEqual(r['deliveredCandidateObligations'],15);self.assertFalse(r['finiteCandidateComplete'])

    def test_optional_identity_reuses_actual_decoders_and_rejects_changed_projection(self):
        import test_notify_netifd_context as ctx
        import test_notify_subscriber_census as sub
        f=Fixture();sf=sub.Fixture();exe,lib,rows=ctx.fixture()
        request=copy.deepcopy(rows[0]['request']);request['bootId']=BOOT
        rows[0]['request']=request
        for row in (rows[0],rows[-1]):row['identity']['bootId']=BOOT
        for row in rows[1:-1]:
            if row['address']=='0x500090':row['rawHex']=struct.pack('<I',100).hex()
            if row['address']==f'0x{h.context.OBJECT+0x40:x}':row['rawHex']=struct.pack('<I',1000).hex()
        spec=dict(census=f.put('census',sf.raw()),censusStderr=f.put('census.err',b''),
            context=f.put('context',ctx.render(rows)),contextStderr=f.put('context.err',b''),request=request,
            executable=f.put('netifd.elf',exe),library=f.put('libubus.elf',lib))
        epochs=dict(ubusd=dict(pid=81,startTicks='12345',exeSha256=sf.sha),netifd=dict(pid=1784,startTicks='612'))
        def invoke():return h.sampled_identity(spec,h.Inputs(lambda s,c:f.raw[s['path']]),epochs,BOOT)
        with patch.object(h.census,'UBUSD_SHA256',sf.sha),patch.object(h.context,'UBUSD_SHA256',sf.sha),patch.object(h.context,'NETIFD_SHA256',h.sha(exe)),patch.object(h.context,'LIBUBUS_SHA256',h.sha(lib)):
            proof=invoke();self.assertTrue(proof['context']['sampledProtocolIdentityQualified'])
            self.assertEqual(len(proof['graph']['sampledGraph']['memberships']),2)
            for row in rows[1:-1]:
                if row['address']=='0x500090':row['rawHex']=struct.pack('<I',999).hex()
            spec['context']=f.put('context',ctx.render(rows))
            with self.assertRaisesRegex(ValueError,'sampled context join refused'):invoke()

    def test_byteexact_full_v10_p2_boolean_contract_and_censor(self):
        import base64
        raw=base64.b64decode('eyJraW5kIjoic3RhcnQiLCJndWVzdE1vbm90b25pY05zIjo4NTI0MTUyMTA2MzAwMywiY2xpZW50IjozMzc4MjI2NTkzLCJzZWNvbmRzIjo5LCJwaWQiOjIyMDkxLCJtYXhCeXRlcyI6MTA0ODU3Nn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDE1MjEyMzQ2NDksImJ5dGVzIjo1NiwiY2xpZW50IjozMzc4MjI2NTkzLCJwZWVyIjozLCJtZXNzYWdlU2VxdWVuY2UiOjEsInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MiwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDIxNTQyMDczOTQsImJ5dGVzIjo2MCwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM1OCwidHlwZSI6NCwic2VuZCI6ZmFsc2UsIm9iamVjdFBhdGgiOiJuZXR3b3JrIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MywiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDIxNTQyODk0NzgsImJ5dGVzIjozMjgsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozNTgsInR5cGUiOjIsInNlbmQiOnRydWUsIm9iamVjdCI6MTQxMDM2NzQ2Mywib2JqZWN0UGF0aCI6Im5ldHdvcmsifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjo0LCJndWVzdE1vbm90b25pY05zIjo4NTI0MjE1NDMxNTI3NSwiYnl0ZXMiOjU2LCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6MzU4LCJ0eXBlIjoxLCJzZW5kIjp0cnVlLCJzdGF0dXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjUsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQyMTU0MzI0NTc1LCJieXRlcyI6NzYsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozNTksInR5cGUiOjQsInNlbmQiOmZhbHNlLCJvYmplY3RQYXRoIjoibmV0d29yay5pbnRlcmZhY2UubGFuIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6NiwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDIxNTQzMjk3OTgsImJ5dGVzIjozNzIsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozNTksInR5cGUiOjIsInNlbmQiOnRydWUsIm9iamVjdCI6MzI1OTc0MzczMywib2JqZWN0UGF0aCI6Im5ldHdvcmsuaW50ZXJmYWNlLmxhbiJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjcsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQyMTU0MzM5NTI2LCJieXRlcyI6NTYsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozNTksInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6OCwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDIxNTQzNDQzMDIsImJ5dGVzIjo3MiwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjozMjU5NzQzNzMzLCJtZXNzYWdlU2VxdWVuY2UiOjM2MCwidHlwZSI6NSwic2VuZCI6ZmFsc2UsIm9iamVjdCI6MzI1OTc0MzczMywibWV0aG9kIjoic3RhdHVzIiwicGF5bG9hZEJ5dGVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjo5LCJndWVzdE1vbm90b25pY05zIjo4NTI0MjE1NDM0OTcxOSwiYnl0ZXMiOjk2LCJjbGllbnQiOjQyMjAxMDQxNzEsInBlZXIiOjEzMTgxMDA5NDksIm1lc3NhZ2VTZXF1ZW5jZSI6MzYwLCJ0eXBlIjo1LCJzZW5kIjp0cnVlLCJvYmplY3QiOjMyNTk3NDM3MzMsIm1ldGhvZCI6InN0YXR1cyIsInBheWxvYWRCeXRlcyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTAsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQyMTU0MzU1MDE2LCJieXRlcyI6OTY4LCJjbGllbnQiOjQyMjAxMDQxNzEsInBlZXIiOjEzMTgxMDA5NDksIm1lc3NhZ2VTZXF1ZW5jZSI6MzYwLCJ0eXBlIjoyLCJzZW5kIjpmYWxzZSwib2JqZWN0IjozMjU5NzQzNzMzLCJwYXlsb2FkQnl0ZXMiOjkwOH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTEsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQyMTU0MzYwMjQxLCJieXRlcyI6OTY4LCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjMyNTk3NDM3MzMsIm1lc3NhZ2VTZXF1ZW5jZSI6MzYwLCJ0eXBlIjoyLCJzZW5kIjp0cnVlLCJvYmplY3QiOjMyNTk3NDM3MzMsInBheWxvYWRCeXRlcyI6OTA4fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoxMiwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDIxNTQzNjUwMjksImJ5dGVzIjo2NCwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjoxMzE4MTAwOTQ5LCJtZXNzYWdlU2VxdWVuY2UiOjM2MCwidHlwZSI6MSwic2VuZCI6ZmFsc2UsInN0YXR1cyI6MCwib2JqZWN0IjozMjU5NzQzNzMzfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoxMywiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDIxNTQzNjk2NTQsImJ5dGVzIjo2NCwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjozMjU5NzQzNzMzLCJtZXNzYWdlU2VxdWVuY2UiOjM2MCwidHlwZSI6MSwic2VuZCI6dHJ1ZSwic3RhdHVzIjowLCJvYmplY3QiOjMyNTk3NDM3MzN9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjE0LCJndWVzdE1vbm90b25pY05zIjo4NTI0MjE1NDY0NjQwMywiYnl0ZXMiOjgwLCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6MzYxLCJ0eXBlIjo0LCJzZW5kIjpmYWxzZSwib2JqZWN0UGF0aCI6Im5ldHdvcmsuaW50ZXJmYWNlLmxvb3BiYWNrIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTUsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQyMTU0NjU1MzI4LCJieXRlcyI6Mzc2LCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6MzYxLCJ0eXBlIjoyLCJzZW5kIjp0cnVlLCJvYmplY3QiOjEzMTM1ODM4OTQsIm9iamVjdFBhdGgiOiJuZXR3b3JrLmludGVyZmFjZS5sb29wYmFjayJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjE2LCJndWVzdE1vbm90b25pY05zIjo4NTI0MjE1NDY1OTU5NSwiYnl0ZXMiOjU2LCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6MzYxLCJ0eXBlIjoxLCJzZW5kIjp0cnVlLCJzdGF0dXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjE3LCJndWVzdE1vbm90b25pY05zIjo4NTI0MjE1NDY2MzQwMiwiYnl0ZXMiOjcyLCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjEzMTM1ODM4OTQsIm1lc3NhZ2VTZXF1ZW5jZSI6MzYyLCJ0eXBlIjo1LCJzZW5kIjpmYWxzZSwib2JqZWN0IjoxMzEzNTgzODk0LCJtZXRob2QiOiJzdGF0dXMiLCJwYXlsb2FkQnl0ZXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjE4LCJndWVzdE1vbm90b25pY05zIjo4NTI0MjE1NDY2NzYxNiwiYnl0ZXMiOjk2LCJjbGllbnQiOjQyMjAxMDQxNzEsInBlZXIiOjEzMTgxMDA5NDksIm1lc3NhZ2VTZXF1ZW5jZSI6MzYyLCJ0eXBlIjo1LCJzZW5kIjp0cnVlLCJvYmplY3QiOjEzMTM1ODM4OTQsIm1ldGhvZCI6InN0YXR1cyIsInBheWxvYWRCeXRlcyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTksImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQyMTU0NjcxMzg1LCJieXRlcyI6Njg4LCJjbGllbnQiOjQyMjAxMDQxNzEsInBlZXIiOjEzMTgxMDA5NDksIm1lc3NhZ2VTZXF1ZW5jZSI6MzYyLCJ0eXBlIjoyLCJzZW5kIjpmYWxzZSwib2JqZWN0IjoxMzEzNTgzODk0LCJwYXlsb2FkQnl0ZXMiOjYyOH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MjAsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQyMTU0Njc1MDk4LCJieXRlcyI6Njg4LCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjEzMTM1ODM4OTQsIm1lc3NhZ2VTZXF1ZW5jZSI6MzYyLCJ0eXBlIjoyLCJzZW5kIjp0cnVlLCJvYmplY3QiOjEzMTM1ODM4OTQsInBheWxvYWRCeXRlcyI6NjI4fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoyMSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDIxNTQ2Nzg1ODEsImJ5dGVzIjo2NCwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjoxMzE4MTAwOTQ5LCJtZXNzYWdlU2VxdWVuY2UiOjM2MiwidHlwZSI6MSwic2VuZCI6ZmFsc2UsInN0YXR1cyI6MCwib2JqZWN0IjoxMzEzNTgzODk0fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoyMiwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDIxNTQ2ODIzMTksImJ5dGVzIjo2NCwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjoxMzEzNTgzODk0LCJtZXNzYWdlU2VxdWVuY2UiOjM2MiwidHlwZSI6MSwic2VuZCI6dHJ1ZSwic3RhdHVzIjowLCJvYmplY3QiOjEzMTM1ODM4OTR9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjIzLCJndWVzdE1vbm90b25pY05zIjo4NTI0MjI0Mzk4NTgzOCwiYnl0ZXMiOjYwLCJjbGllbnQiOjQxODY1MTIzOTksInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6ODQsInR5cGUiOjQsInNlbmQiOmZhbHNlLCJvYmplY3RQYXRoIjoibmV0d29yayJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjI0LCJndWVzdE1vbm90b25pY05zIjo4NTI0MjI0NDAyMTMyMywiYnl0ZXMiOjMyOCwiY2xpZW50Ijo0MTg2NTEyMzk5LCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjg0LCJ0eXBlIjoyLCJzZW5kIjp0cnVlLCJvYmplY3QiOjE0MTAzNjc0NjMsIm9iamVjdFBhdGgiOiJuZXR3b3JrIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MjUsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQyMjQ0MDI2NDI3LCJieXRlcyI6NTYsImNsaWVudCI6NDE4NjUxMjM5OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjo4NCwidHlwZSI6MSwic2VuZCI6dHJ1ZSwic3RhdHVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoyNiwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDI1MTg3NjI0OTUsImJ5dGVzIjo2MCwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6MzY3LCJ0eXBlIjo0LCJzZW5kIjpmYWxzZSwib2JqZWN0UGF0aCI6Im5ldHdvcmsifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoyNywiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDI1MTg3OTMxODIsImJ5dGVzIjozMjgsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM2NywidHlwZSI6Miwic2VuZCI6dHJ1ZSwib2JqZWN0IjoxNDEwMzY3NDYzLCJvYmplY3RQYXRoIjoibmV0d29yayJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjI4LCJndWVzdE1vbm90b25pY05zIjo4NTI0MjUxODgwMDcxNywiYnl0ZXMiOjU2LCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozNjcsInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MjksImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQyNTE4ODE0NDk3LCJieXRlcyI6NzYsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM2OCwidHlwZSI6NCwic2VuZCI6ZmFsc2UsIm9iamVjdFBhdGgiOiJuZXR3b3JrLmludGVyZmFjZS5sYW4ifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozMCwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDI1MTg4MjAzMzcsImJ5dGVzIjozNzIsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM2OCwidHlwZSI6Miwic2VuZCI6dHJ1ZSwib2JqZWN0IjozMjU5NzQzNzMzLCJvYmplY3RQYXRoIjoibmV0d29yay5pbnRlcmZhY2UubGFuIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MzEsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQyNTE4ODI0NjE3LCJieXRlcyI6NTYsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM2OCwidHlwZSI6MSwic2VuZCI6dHJ1ZSwic3RhdHVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozMiwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDI1MTg4Mjg1NDEsImJ5dGVzIjo3MiwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjMyNTk3NDM3MzMsIm1lc3NhZ2VTZXF1ZW5jZSI6MzY5LCJ0eXBlIjo1LCJzZW5kIjpmYWxzZSwib2JqZWN0IjozMjU5NzQzNzMzLCJtZXRob2QiOiJzdGF0dXMiLCJwYXlsb2FkQnl0ZXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjMzLCJndWVzdE1vbm90b25pY05zIjo4NTI0MjUxODgzMzE4OSwiYnl0ZXMiOjk2LCJjbGllbnQiOjQyMjAxMDQxNzEsInBlZXIiOjQ0MzU1NjI5MywibWVzc2FnZVNlcXVlbmNlIjozNjksInR5cGUiOjUsInNlbmQiOnRydWUsIm9iamVjdCI6MzI1OTc0MzczMywibWV0aG9kIjoic3RhdHVzIiwicGF5bG9hZEJ5dGVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozNCwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDI1MTkwNzg4MTIsImJ5dGVzIjo5NjgsImNsaWVudCI6NDIyMDEwNDE3MSwicGVlciI6NDQzNTU2MjkzLCJtZXNzYWdlU2VxdWVuY2UiOjM2OSwidHlwZSI6Miwic2VuZCI6ZmFsc2UsIm9iamVjdCI6MzI1OTc0MzczMywicGF5bG9hZEJ5dGVzIjo5MDh9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjM1LCJndWVzdE1vbm90b25pY05zIjo4NTI0MjUxOTA4NDkxNSwiYnl0ZXMiOjk2OCwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjMyNTk3NDM3MzMsIm1lc3NhZ2VTZXF1ZW5jZSI6MzY5LCJ0eXBlIjoyLCJzZW5kIjp0cnVlLCJvYmplY3QiOjMyNTk3NDM3MzMsInBheWxvYWRCeXRlcyI6OTA4fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozNiwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDI1MTkwODkxMjEsImJ5dGVzIjo2NCwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjo0NDM1NTYyOTMsIm1lc3NhZ2VTZXF1ZW5jZSI6MzY5LCJ0eXBlIjoxLCJzZW5kIjpmYWxzZSwic3RhdHVzIjowLCJvYmplY3QiOjMyNTk3NDM3MzN9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjM3LCJndWVzdE1vbm90b25pY05zIjo4NTI0MjUxOTA5MzE3MywiYnl0ZXMiOjY0LCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MzI1OTc0MzczMywibWVzc2FnZVNlcXVlbmNlIjozNjksInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MCwib2JqZWN0IjozMjU5NzQzNzMzfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozOCwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDI1MTkwOTY5ODEsImJ5dGVzIjo4MCwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6MzcwLCJ0eXBlIjo0LCJzZW5kIjpmYWxzZSwib2JqZWN0UGF0aCI6Im5ldHdvcmsuaW50ZXJmYWNlLmxvb3BiYWNrIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MzksImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQyNTE5MTAwNzQ1LCJieXRlcyI6Mzc2LCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozNzAsInR5cGUiOjIsInNlbmQiOnRydWUsIm9iamVjdCI6MTMxMzU4Mzg5NCwib2JqZWN0UGF0aCI6Im5ldHdvcmsuaW50ZXJmYWNlLmxvb3BiYWNrIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6NDAsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQyNTE5MTA0NTU4LCJieXRlcyI6NTYsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM3MCwidHlwZSI6MSwic2VuZCI6dHJ1ZSwic3RhdHVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjo0MSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDI1MTkxMDg1MzQsImJ5dGVzIjo3MiwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjEzMTM1ODM4OTQsIm1lc3NhZ2VTZXF1ZW5jZSI6MzcxLCJ0eXBlIjo1LCJzZW5kIjpmYWxzZSwib2JqZWN0IjoxMzEzNTgzODk0LCJtZXRob2QiOiJzdGF0dXMiLCJwYXlsb2FkQnl0ZXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjQyLCJndWVzdE1vbm90b25pY05zIjo4NTI0MjUxOTExMjcwMiwiYnl0ZXMiOjk2LCJjbGllbnQiOjQyMjAxMDQxNzEsInBlZXIiOjQ0MzU1NjI5MywibWVzc2FnZVNlcXVlbmNlIjozNzEsInR5cGUiOjUsInNlbmQiOnRydWUsIm9iamVjdCI6MTMxMzU4Mzg5NCwibWV0aG9kIjoic3RhdHVzIiwicGF5bG9hZEJ5dGVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjo0MywiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDI1MTkxMTY2NjIsImJ5dGVzIjo2ODgsImNsaWVudCI6NDIyMDEwNDE3MSwicGVlciI6NDQzNTU2MjkzLCJtZXNzYWdlU2VxdWVuY2UiOjM3MSwidHlwZSI6Miwic2VuZCI6ZmFsc2UsIm9iamVjdCI6MTMxMzU4Mzg5NCwicGF5bG9hZEJ5dGVzIjo2Mjh9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjQ0LCJndWVzdE1vbm90b25pY05zIjo4NTI0MjUxOTEyMDQ4NCwiYnl0ZXMiOjY4OCwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjEzMTM1ODM4OTQsIm1lc3NhZ2VTZXF1ZW5jZSI6MzcxLCJ0eXBlIjoyLCJzZW5kIjp0cnVlLCJvYmplY3QiOjEzMTM1ODM4OTQsInBheWxvYWRCeXRlcyI6NjI4fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjo0NSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDI1MTkxMjQyMzMsImJ5dGVzIjo2NCwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjo0NDM1NTYyOTMsIm1lc3NhZ2VTZXF1ZW5jZSI6MzcxLCJ0eXBlIjoxLCJzZW5kIjpmYWxzZSwic3RhdHVzIjowLCJvYmplY3QiOjEzMTM1ODM4OTR9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjQ2LCJndWVzdE1vbm90b25pY05zIjo4NTI0MjUxOTEyODEwNCwiYnl0ZXMiOjY0LCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MTMxMzU4Mzg5NCwibWVzc2FnZVNlcXVlbmNlIjozNzEsInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MCwib2JqZWN0IjoxMzEzNTgzODk0fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjo0NywiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDI4MTkwNjM0MzUsImJ5dGVzIjo0OCwiY2xpZW50IjoyODgyNDM2NDIzLCJwZWVyIjoyODgyNDM2NDIzLCJtZXNzYWdlU2VxdWVuY2UiOjAsInR5cGUiOjAsInNlbmQiOnRydWV9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjQ4LCJndWVzdE1vbm90b25pY05zIjo4NTI0MjgxOTIzMTQwMSwiYnl0ZXMiOjgwLCJjbGllbnQiOjI4ODI0MzY0MjMsInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6MSwidHlwZSI6NCwic2VuZCI6ZmFsc2UsIm9iamVjdFBhdGgiOiJuZXR3b3JrLmludGVyZmFjZS5ibWcwMV8wMDEifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjo0OSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDI4MTkyMzc2ODgsImJ5dGVzIjozNzYsImNsaWVudCI6Mjg4MjQzNjQyMywicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjoxLCJ0eXBlIjoyLCJzZW5kIjp0cnVlLCJvYmplY3QiOjEyMDQyNzM2NDQsIm9iamVjdFBhdGgiOiJuZXR3b3JrLmludGVyZmFjZS5ibWcwMV8wMDEifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjo1MCwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDI4MTkyNDE4MzQsImJ5dGVzIjo1NiwiY2xpZW50IjoyODgyNDM2NDIzLCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjEsInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6NTEsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQyODE5MjQ1NzQ2LCJieXRlcyI6MTQwLCJjbGllbnQiOjI4ODI0MzY0MjMsInBlZXIiOjEyMDQyNzM2NDQsIm1lc3NhZ2VTZXF1ZW5jZSI6MiwidHlwZSI6NSwic2VuZCI6ZmFsc2UsIm9iamVjdCI6MTIwNDI3MzY0NCwibWV0aG9kIjoic3RhdHVzIiwicGF5bG9hZEJ5dGVzIjo2OCwiY29udHJvbCI6ImJtX24xZ29fZjZmNjNmMzE2MjIzNGMyN2E4OGQ2ZDAzYmIwZGU3OWEifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjo1MiwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDI4MTkyNTA1ODQsImJ5dGVzIjoxNjQsImNsaWVudCI6NDIyMDEwNDE3MSwicGVlciI6Mjg4MjQzNjQyMywibWVzc2FnZVNlcXVlbmNlIjoyLCJ0eXBlIjo1LCJzZW5kIjp0cnVlLCJvYmplY3QiOjEyMDQyNzM2NDQsIm1ldGhvZCI6InN0YXR1cyIsInBheWxvYWRCeXRlcyI6NjgsImNvbnRyb2wiOiJibV9uMWdvX2Y2ZjYzZjMxNjIyMzRjMjdhODhkNmQwM2JiMGRlNzlhIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6NTMsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQyODE5MjU0NTc4LCJieXRlcyI6MjEyLCJjbGllbnQiOjQyMjAxMDQxNzEsInBlZXIiOjI4ODI0MzY0MjMsIm1lc3NhZ2VTZXF1ZW5jZSI6MiwidHlwZSI6Miwic2VuZCI6ZmFsc2UsIm9iamVjdCI6MTIwNDI3MzY0NCwicGF5bG9hZEJ5dGVzIjoxNTJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjU0LCJndWVzdE1vbm90b25pY05zIjo4NTI0MjgxOTI1ODMzNiwiYnl0ZXMiOjIxMiwiY2xpZW50IjoyODgyNDM2NDIzLCJwZWVyIjoxMjA0MjczNjQ0LCJtZXNzYWdlU2VxdWVuY2UiOjIsInR5cGUiOjIsInNlbmQiOnRydWUsIm9iamVjdCI6MTIwNDI3MzY0NCwicGF5bG9hZEJ5dGVzIjoxNTJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjU1LCJndWVzdE1vbm90b25pY05zIjo4NTI0MjgxOTI2MjAyMCwiYnl0ZXMiOjY0LCJjbGllbnQiOjQyMjAxMDQxNzEsInBlZXIiOjI4ODI0MzY0MjMsIm1lc3NhZ2VTZXF1ZW5jZSI6MiwidHlwZSI6MSwic2VuZCI6ZmFsc2UsInN0YXR1cyI6MCwib2JqZWN0IjoxMjA0MjczNjQ0fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjo1NiwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDI4MTkyNjU0ODcsImJ5dGVzIjo2NCwiY2xpZW50IjoyODgyNDM2NDIzLCJwZWVyIjoxMjA0MjczNjQ0LCJtZXNzYWdlU2VxdWVuY2UiOjIsInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MCwib2JqZWN0IjoxMjA0MjczNjQ0fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjo1NywiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDMxNTQ4NTY4NzYsImJ5dGVzIjo2MCwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM2MywidHlwZSI6NCwic2VuZCI6ZmFsc2UsIm9iamVjdFBhdGgiOiJuZXR3b3JrIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6NTgsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQzMTU0ODgyNjY5LCJieXRlcyI6MzI4LCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6MzYzLCJ0eXBlIjoyLCJzZW5kIjp0cnVlLCJvYmplY3QiOjE0MTAzNjc0NjMsIm9iamVjdFBhdGgiOiJuZXR3b3JrIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6NTksImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQzMTU0OTA3MzE3LCJieXRlcyI6NTYsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozNjMsInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6NjAsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQzMTU1MDI0MzQxLCJieXRlcyI6NzYsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozNjQsInR5cGUiOjQsInNlbmQiOmZhbHNlLCJvYmplY3RQYXRoIjoibmV0d29yay5pbnRlcmZhY2UubGFuIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6NjEsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQzMTU1MDMwMzc1LCJieXRlcyI6MzcyLCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6MzY0LCJ0eXBlIjoyLCJzZW5kIjp0cnVlLCJvYmplY3QiOjMyNTk3NDM3MzMsIm9iamVjdFBhdGgiOiJuZXR3b3JrLmludGVyZmFjZS5sYW4ifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjo2MiwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDMxNTUwNDUyNjMsImJ5dGVzIjo1NiwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM2NCwidHlwZSI6MSwic2VuZCI6dHJ1ZSwic3RhdHVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjo2MywiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDMxNTUwNDg5OTQsImJ5dGVzIjo3MiwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjozMjU5NzQzNzMzLCJtZXNzYWdlU2VxdWVuY2UiOjM2NSwidHlwZSI6NSwic2VuZCI6ZmFsc2UsIm9iamVjdCI6MzI1OTc0MzczMywibWV0aG9kIjoic3RhdHVzIiwicGF5bG9hZEJ5dGVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjo2NCwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDMxNTUwNTMyOTgsImJ5dGVzIjo5NiwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjoxMzE4MTAwOTQ5LCJtZXNzYWdlU2VxdWVuY2UiOjM2NSwidHlwZSI6NSwic2VuZCI6dHJ1ZSwib2JqZWN0IjozMjU5NzQzNzMzLCJtZXRob2QiOiJzdGF0dXMiLCJwYXlsb2FkQnl0ZXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjY1LCJndWVzdE1vbm90b25pY05zIjo4NTI0MzE1NTE1NjQ3MSwiYnl0ZXMiOjk2OCwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjoxMzE4MTAwOTQ5LCJtZXNzYWdlU2VxdWVuY2UiOjM2NSwidHlwZSI6Miwic2VuZCI6ZmFsc2UsIm9iamVjdCI6MzI1OTc0MzczMywicGF5bG9hZEJ5dGVzIjo5MDh9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjY2LCJndWVzdE1vbm90b25pY05zIjo4NTI0MzE1NTE2MjQxNywiYnl0ZXMiOjk2OCwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjozMjU5NzQzNzMzLCJtZXNzYWdlU2VxdWVuY2UiOjM2NSwidHlwZSI6Miwic2VuZCI6dHJ1ZSwib2JqZWN0IjozMjU5NzQzNzMzLCJwYXlsb2FkQnl0ZXMiOjkwOH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6NjcsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQzMTU1MTY2Njg5LCJieXRlcyI6NjQsImNsaWVudCI6NDIyMDEwNDE3MSwicGVlciI6MTMxODEwMDk0OSwibWVzc2FnZVNlcXVlbmNlIjozNjUsInR5cGUiOjEsInNlbmQiOmZhbHNlLCJzdGF0dXMiOjAsIm9iamVjdCI6MzI1OTc0MzczM30KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6NjgsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQzMTU1MTcwOTQ5LCJieXRlcyI6NjQsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MzI1OTc0MzczMywibWVzc2FnZVNlcXVlbmNlIjozNjUsInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MCwib2JqZWN0IjozMjU5NzQzNzMzfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjo2OSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDMxNTUzMTM4MjQsImJ5dGVzIjo4MCwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM2NiwidHlwZSI6NCwic2VuZCI6ZmFsc2UsIm9iamVjdFBhdGgiOiJuZXR3b3JrLmludGVyZmFjZS5sb29wYmFjayJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjcwLCJndWVzdE1vbm90b25pY05zIjo4NTI0MzE1NTMxODg4MCwiYnl0ZXMiOjM3NiwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM2NiwidHlwZSI6Miwic2VuZCI6dHJ1ZSwib2JqZWN0IjoxMzEzNTgzODk0LCJvYmplY3RQYXRoIjoibmV0d29yay5pbnRlcmZhY2UubG9vcGJhY2sifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjo3MSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDMxNTUzMjMwODAsImJ5dGVzIjo1NiwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM2NiwidHlwZSI6MSwic2VuZCI6dHJ1ZSwic3RhdHVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjo3MiwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDMxNTUzMjY5NjksImJ5dGVzIjo3MiwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjoxMzEzNTgzODk0LCJtZXNzYWdlU2VxdWVuY2UiOjM2NywidHlwZSI6NSwic2VuZCI6ZmFsc2UsIm9iamVjdCI6MTMxMzU4Mzg5NCwibWV0aG9kIjoic3RhdHVzIiwicGF5bG9hZEJ5dGVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjo3MywiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDMxNTUzMzEyOTcsImJ5dGVzIjo5NiwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjoxMzE4MTAwOTQ5LCJtZXNzYWdlU2VxdWVuY2UiOjM2NywidHlwZSI6NSwic2VuZCI6dHJ1ZSwib2JqZWN0IjoxMzEzNTgzODk0LCJtZXRob2QiOiJzdGF0dXMiLCJwYXlsb2FkQnl0ZXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjc0LCJndWVzdE1vbm90b25pY05zIjo4NTI0MzE1NTMzNTU2MSwiYnl0ZXMiOjY4OCwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjoxMzE4MTAwOTQ5LCJtZXNzYWdlU2VxdWVuY2UiOjM2NywidHlwZSI6Miwic2VuZCI6ZmFsc2UsIm9iamVjdCI6MTMxMzU4Mzg5NCwicGF5bG9hZEJ5dGVzIjo2Mjh9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjc1LCJndWVzdE1vbm90b25pY05zIjo4NTI0MzE1NTMzOTYwMiwiYnl0ZXMiOjY4OCwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjoxMzEzNTgzODk0LCJtZXNzYWdlU2VxdWVuY2UiOjM2NywidHlwZSI6Miwic2VuZCI6dHJ1ZSwib2JqZWN0IjoxMzEzNTgzODk0LCJwYXlsb2FkQnl0ZXMiOjYyOH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6NzYsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQzMTU1MzQzNDUyLCJieXRlcyI6NjQsImNsaWVudCI6NDIyMDEwNDE3MSwicGVlciI6MTMxODEwMDk0OSwibWVzc2FnZVNlcXVlbmNlIjozNjcsInR5cGUiOjEsInNlbmQiOmZhbHNlLCJzdGF0dXMiOjAsIm9iamVjdCI6MTMxMzU4Mzg5NH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6NzcsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQzMTU1MzQ3Mjc3LCJieXRlcyI6NjQsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MTMxMzU4Mzg5NCwibWVzc2FnZVNlcXVlbmNlIjozNjcsInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MCwib2JqZWN0IjoxMzEzNTgzODk0fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjo3OCwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDMyNDQyMzA5ODgsImJ5dGVzIjo2MCwiY2xpZW50Ijo0MTg2NTEyMzk5LCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjg1LCJ0eXBlIjo0LCJzZW5kIjpmYWxzZSwib2JqZWN0UGF0aCI6Im5ldHdvcmsifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjo3OSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDMyNDQyNDQzMzUsImJ5dGVzIjozMjgsImNsaWVudCI6NDE4NjUxMjM5OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjo4NSwidHlwZSI6Miwic2VuZCI6dHJ1ZSwib2JqZWN0IjoxNDEwMzY3NDYzLCJvYmplY3RQYXRoIjoibmV0d29yayJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjgwLCJndWVzdE1vbm90b25pY05zIjo4NTI0MzI0NDI0OTYxNSwiYnl0ZXMiOjU2LCJjbGllbnQiOjQxODY1MTIzOTksInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6ODUsInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6ODEsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQzNTIwMjQ5MjMxLCJieXRlcyI6NjAsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM3MiwidHlwZSI6NCwic2VuZCI6ZmFsc2UsIm9iamVjdFBhdGgiOiJuZXR3b3JrIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6ODIsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQzNTIwMjk3NDk4LCJieXRlcyI6MzI4LCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozNzIsInR5cGUiOjIsInNlbmQiOnRydWUsIm9iamVjdCI6MTQxMDM2NzQ2Mywib2JqZWN0UGF0aCI6Im5ldHdvcmsifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjo4MywiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDM1MjAzMDUxODcsImJ5dGVzIjo1NiwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6MzcyLCJ0eXBlIjoxLCJzZW5kIjp0cnVlLCJzdGF0dXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjg0LCJndWVzdE1vbm90b25pY05zIjo4NTI0MzUyMDMwOTMxOSwiYnl0ZXMiOjc2LCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozNzMsInR5cGUiOjQsInNlbmQiOmZhbHNlLCJvYmplY3RQYXRoIjoibmV0d29yay5pbnRlcmZhY2UubGFuIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6ODUsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQzNTIwMzE0ODAzLCJieXRlcyI6MzcyLCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozNzMsInR5cGUiOjIsInNlbmQiOnRydWUsIm9iamVjdCI6MzI1OTc0MzczMywib2JqZWN0UGF0aCI6Im5ldHdvcmsuaW50ZXJmYWNlLmxhbiJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjg2LCJndWVzdE1vbm90b25pY05zIjo4NTI0MzUyMDMyMDQzMywiYnl0ZXMiOjU2LCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozNzMsInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6ODcsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQzNTIwMzI0MDM0LCJieXRlcyI6NzIsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjozMjU5NzQzNzMzLCJtZXNzYWdlU2VxdWVuY2UiOjM3NCwidHlwZSI6NSwic2VuZCI6ZmFsc2UsIm9iamVjdCI6MzI1OTc0MzczMywibWV0aG9kIjoic3RhdHVzIiwicGF5bG9hZEJ5dGVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjo4OCwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDM1MjAzMjgyNjcsImJ5dGVzIjo5NiwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjo0NDM1NTYyOTMsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzc0LCJ0eXBlIjo1LCJzZW5kIjp0cnVlLCJvYmplY3QiOjMyNTk3NDM3MzMsIm1ldGhvZCI6InN0YXR1cyIsInBheWxvYWRCeXRlcyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6ODksImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQzNTIwNTMwNDgzLCJieXRlcyI6OTY4LCJjbGllbnQiOjQyMjAxMDQxNzEsInBlZXIiOjQ0MzU1NjI5MywibWVzc2FnZVNlcXVlbmNlIjozNzQsInR5cGUiOjIsInNlbmQiOmZhbHNlLCJvYmplY3QiOjMyNTk3NDM3MzMsInBheWxvYWRCeXRlcyI6OTA4fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjo5MCwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDM1MjA1Mzg2ODksImJ5dGVzIjo5NjgsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjozMjU5NzQzNzMzLCJtZXNzYWdlU2VxdWVuY2UiOjM3NCwidHlwZSI6Miwic2VuZCI6dHJ1ZSwib2JqZWN0IjozMjU5NzQzNzMzLCJwYXlsb2FkQnl0ZXMiOjkwOH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6OTEsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQzNTIwNTQzODk1LCJieXRlcyI6NjQsImNsaWVudCI6NDIyMDEwNDE3MSwicGVlciI6NDQzNTU2MjkzLCJtZXNzYWdlU2VxdWVuY2UiOjM3NCwidHlwZSI6MSwic2VuZCI6ZmFsc2UsInN0YXR1cyI6MCwib2JqZWN0IjozMjU5NzQzNzMzfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjo5MiwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDM1MjA1NDkxNjgsImJ5dGVzIjo2NCwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjMyNTk3NDM3MzMsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzc0LCJ0eXBlIjoxLCJzZW5kIjp0cnVlLCJzdGF0dXMiOjAsIm9iamVjdCI6MzI1OTc0MzczM30KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6OTMsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQzNTIwNTU0NTUyLCJieXRlcyI6ODAsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM3NSwidHlwZSI6NCwic2VuZCI6ZmFsc2UsIm9iamVjdFBhdGgiOiJuZXR3b3JrLmludGVyZmFjZS5sb29wYmFjayJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjk0LCJndWVzdE1vbm90b25pY05zIjo4NTI0MzUyMDU1ODQ1NCwiYnl0ZXMiOjM3NiwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzc1LCJ0eXBlIjoyLCJzZW5kIjp0cnVlLCJvYmplY3QiOjEzMTM1ODM4OTQsIm9iamVjdFBhdGgiOiJuZXR3b3JrLmludGVyZmFjZS5sb29wYmFjayJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjk1LCJndWVzdE1vbm90b25pY05zIjo4NTI0MzUyMDU2MjEyNiwiYnl0ZXMiOjU2LCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozNzUsInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6OTYsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQzNTIwNTY2MDIyLCJieXRlcyI6NzIsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjoxMzEzNTgzODk0LCJtZXNzYWdlU2VxdWVuY2UiOjM3NiwidHlwZSI6NSwic2VuZCI6ZmFsc2UsIm9iamVjdCI6MTMxMzU4Mzg5NCwibWV0aG9kIjoic3RhdHVzIiwicGF5bG9hZEJ5dGVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjo5NywiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDM1MjA1NzAwOTAsImJ5dGVzIjo5NiwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjo0NDM1NTYyOTMsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzc2LCJ0eXBlIjo1LCJzZW5kIjp0cnVlLCJvYmplY3QiOjEzMTM1ODM4OTQsIm1ldGhvZCI6InN0YXR1cyIsInBheWxvYWRCeXRlcyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6OTgsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQzNTIwNTczOTc0LCJieXRlcyI6Njg4LCJjbGllbnQiOjQyMjAxMDQxNzEsInBlZXIiOjQ0MzU1NjI5MywibWVzc2FnZVNlcXVlbmNlIjozNzYsInR5cGUiOjIsInNlbmQiOmZhbHNlLCJvYmplY3QiOjEzMTM1ODM4OTQsInBheWxvYWRCeXRlcyI6NjI4fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjo5OSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDM1MjA1Nzc3MjgsImJ5dGVzIjo2ODgsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjoxMzEzNTgzODk0LCJtZXNzYWdlU2VxdWVuY2UiOjM3NiwidHlwZSI6Miwic2VuZCI6dHJ1ZSwib2JqZWN0IjoxMzEzNTgzODk0LCJwYXlsb2FkQnl0ZXMiOjYyOH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTAwLCJndWVzdE1vbm90b25pY05zIjo4NTI0MzUyMDU4MTMwNiwiYnl0ZXMiOjY0LCJjbGllbnQiOjQyMjAxMDQxNzEsInBlZXIiOjQ0MzU1NjI5MywibWVzc2FnZVNlcXVlbmNlIjozNzYsInR5cGUiOjEsInNlbmQiOmZhbHNlLCJzdGF0dXMiOjAsIm9iamVjdCI6MTMxMzU4Mzg5NH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTAxLCJndWVzdE1vbm90b25pY05zIjo4NTI0MzUyMDU4NDkwOCwiYnl0ZXMiOjY0LCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MTMxMzU4Mzg5NCwibWVzc2FnZVNlcXVlbmNlIjozNzYsInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MCwib2JqZWN0IjoxMzEzNTgzODk0fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoxMDIsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ0MTU1NjA0NjQ3LCJieXRlcyI6NjAsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozNjgsInR5cGUiOjQsInNlbmQiOmZhbHNlLCJvYmplY3RQYXRoIjoibmV0d29yayJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjEwMywiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDQxNTU2MTc3NzYsImJ5dGVzIjozMjgsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozNjgsInR5cGUiOjIsInNlbmQiOnRydWUsIm9iamVjdCI6MTQxMDM2NzQ2Mywib2JqZWN0UGF0aCI6Im5ldHdvcmsifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoxMDQsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ0MTU1NjMyNzA5LCJieXRlcyI6NTYsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozNjgsInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTA1LCJndWVzdE1vbm90b25pY05zIjo4NTI0NDE1NTcxMzIwMSwiYnl0ZXMiOjc2LCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6MzY5LCJ0eXBlIjo0LCJzZW5kIjpmYWxzZSwib2JqZWN0UGF0aCI6Im5ldHdvcmsuaW50ZXJmYWNlLmxhbiJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjEwNiwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDQxNTU3MTgzOTEsImJ5dGVzIjozNzIsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozNjksInR5cGUiOjIsInNlbmQiOnRydWUsIm9iamVjdCI6MzI1OTc0MzczMywib2JqZWN0UGF0aCI6Im5ldHdvcmsuaW50ZXJmYWNlLmxhbiJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjEwNywiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDQxNTU3MjI4NDQsImJ5dGVzIjo1NiwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM2OSwidHlwZSI6MSwic2VuZCI6dHJ1ZSwic3RhdHVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoxMDgsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ0MTU1NzI2MzM2LCJieXRlcyI6NzIsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MzI1OTc0MzczMywibWVzc2FnZVNlcXVlbmNlIjozNzAsInR5cGUiOjUsInNlbmQiOmZhbHNlLCJvYmplY3QiOjMyNTk3NDM3MzMsIm1ldGhvZCI6InN0YXR1cyIsInBheWxvYWRCeXRlcyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTA5LCJndWVzdE1vbm90b25pY05zIjo4NTI0NDE1NTczMDUwOCwiYnl0ZXMiOjk2LCJjbGllbnQiOjQyMjAxMDQxNzEsInBlZXIiOjEzMTgxMDA5NDksIm1lc3NhZ2VTZXF1ZW5jZSI6MzcwLCJ0eXBlIjo1LCJzZW5kIjp0cnVlLCJvYmplY3QiOjMyNTk3NDM3MzMsIm1ldGhvZCI6InN0YXR1cyIsInBheWxvYWRCeXRlcyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTEwLCJndWVzdE1vbm90b25pY05zIjo4NTI0NDE1NTg1NDUzMSwiYnl0ZXMiOjk2OCwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjoxMzE4MTAwOTQ5LCJtZXNzYWdlU2VxdWVuY2UiOjM3MCwidHlwZSI6Miwic2VuZCI6ZmFsc2UsIm9iamVjdCI6MzI1OTc0MzczMywicGF5bG9hZEJ5dGVzIjo5MDh9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjExMSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDQxNTU4Nzg4ODQsImJ5dGVzIjo5NjgsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MzI1OTc0MzczMywibWVzc2FnZVNlcXVlbmNlIjozNzAsInR5cGUiOjIsInNlbmQiOnRydWUsIm9iamVjdCI6MzI1OTc0MzczMywicGF5bG9hZEJ5dGVzIjo5MDh9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjExMiwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDQxNTU4ODI5MTAsImJ5dGVzIjo2NCwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjoxMzE4MTAwOTQ5LCJtZXNzYWdlU2VxdWVuY2UiOjM3MCwidHlwZSI6MSwic2VuZCI6ZmFsc2UsInN0YXR1cyI6MCwib2JqZWN0IjozMjU5NzQzNzMzfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoxMTMsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ0MTU1ODg2ODMwLCJieXRlcyI6NjQsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MzI1OTc0MzczMywibWVzc2FnZVNlcXVlbmNlIjozNzAsInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MCwib2JqZWN0IjozMjU5NzQzNzMzfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoxMTQsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ0MTU2MDE5NjQyLCJieXRlcyI6ODAsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozNzEsInR5cGUiOjQsInNlbmQiOmZhbHNlLCJvYmplY3RQYXRoIjoibmV0d29yay5pbnRlcmZhY2UubG9vcGJhY2sifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoxMTUsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ0MTU2MDI1NTMyLCJieXRlcyI6Mzc2LCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6MzcxLCJ0eXBlIjoyLCJzZW5kIjp0cnVlLCJvYmplY3QiOjEzMTM1ODM4OTQsIm9iamVjdFBhdGgiOiJuZXR3b3JrLmludGVyZmFjZS5sb29wYmFjayJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjExNiwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDQxNTYwMjk0MDAsImJ5dGVzIjo1NiwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM3MSwidHlwZSI6MSwic2VuZCI6dHJ1ZSwic3RhdHVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoxMTcsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ0MTU2MDMyODQ3LCJieXRlcyI6NzIsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MTMxMzU4Mzg5NCwibWVzc2FnZVNlcXVlbmNlIjozNzIsInR5cGUiOjUsInNlbmQiOmZhbHNlLCJvYmplY3QiOjEzMTM1ODM4OTQsIm1ldGhvZCI6InN0YXR1cyIsInBheWxvYWRCeXRlcyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTE4LCJndWVzdE1vbm90b25pY05zIjo4NTI0NDE1NjAzNjc5MSwiYnl0ZXMiOjk2LCJjbGllbnQiOjQyMjAxMDQxNzEsInBlZXIiOjEzMTgxMDA5NDksIm1lc3NhZ2VTZXF1ZW5jZSI6MzcyLCJ0eXBlIjo1LCJzZW5kIjp0cnVlLCJvYmplY3QiOjEzMTM1ODM4OTQsIm1ldGhvZCI6InN0YXR1cyIsInBheWxvYWRCeXRlcyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTE5LCJndWVzdE1vbm90b25pY05zIjo4NTI0NDE1NjA5NDYxMiwiYnl0ZXMiOjY4OCwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjoxMzE4MTAwOTQ5LCJtZXNzYWdlU2VxdWVuY2UiOjM3MiwidHlwZSI6Miwic2VuZCI6ZmFsc2UsIm9iamVjdCI6MTMxMzU4Mzg5NCwicGF5bG9hZEJ5dGVzIjo2Mjh9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjEyMCwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDQxNTYwOTk4MTYsImJ5dGVzIjo2ODgsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MTMxMzU4Mzg5NCwibWVzc2FnZVNlcXVlbmNlIjozNzIsInR5cGUiOjIsInNlbmQiOnRydWUsIm9iamVjdCI6MTMxMzU4Mzg5NCwicGF5bG9hZEJ5dGVzIjo2Mjh9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjEyMSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDQxNTYxMDM1OTgsImJ5dGVzIjo2NCwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjoxMzE4MTAwOTQ5LCJtZXNzYWdlU2VxdWVuY2UiOjM3MiwidHlwZSI6MSwic2VuZCI6ZmFsc2UsInN0YXR1cyI6MCwib2JqZWN0IjoxMzEzNTgzODk0fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoxMjIsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ0MTU2MTA3MzM2LCJieXRlcyI6NjQsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MTMxMzU4Mzg5NCwibWVzc2FnZVNlcXVlbmNlIjozNzIsInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MCwib2JqZWN0IjoxMzEzNTgzODk0fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoxMjMsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ0MjQ0MzA0NDAyLCJieXRlcyI6NjAsImNsaWVudCI6NDE4NjUxMjM5OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjo4NiwidHlwZSI6NCwic2VuZCI6ZmFsc2UsIm9iamVjdFBhdGgiOiJuZXR3b3JrIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTI0LCJndWVzdE1vbm90b25pY05zIjo4NTI0NDI0NDMxODQ5MywiYnl0ZXMiOjMyOCwiY2xpZW50Ijo0MTg2NTEyMzk5LCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjg2LCJ0eXBlIjoyLCJzZW5kIjp0cnVlLCJvYmplY3QiOjE0MTAzNjc0NjMsIm9iamVjdFBhdGgiOiJuZXR3b3JrIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTI1LCJndWVzdE1vbm90b25pY05zIjo4NTI0NDI0NDMyNDg0NiwiYnl0ZXMiOjU2LCJjbGllbnQiOjQxODY1MTIzOTksInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6ODYsInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTI2LCJndWVzdE1vbm90b25pY05zIjo4NTI0NDUyMTQ4NTU3NSwiYnl0ZXMiOjYwLCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozNzcsInR5cGUiOjQsInNlbmQiOmZhbHNlLCJvYmplY3RQYXRoIjoibmV0d29yayJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjEyNywiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDQ1MjE1Mjg5NjUsImJ5dGVzIjozMjgsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM3NywidHlwZSI6Miwic2VuZCI6dHJ1ZSwib2JqZWN0IjoxNDEwMzY3NDYzLCJvYmplY3RQYXRoIjoibmV0d29yayJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjEyOCwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDQ1MjE1MzUzMTgsImJ5dGVzIjo1NiwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzc3LCJ0eXBlIjoxLCJzZW5kIjp0cnVlLCJzdGF0dXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjEyOSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDQ1MjE1Mzg3OTcsImJ5dGVzIjo3NiwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzc4LCJ0eXBlIjo0LCJzZW5kIjpmYWxzZSwib2JqZWN0UGF0aCI6Im5ldHdvcmsuaW50ZXJmYWNlLmxhbiJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjEzMCwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDQ1MjE1NDI0NzMsImJ5dGVzIjozNzIsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM3OCwidHlwZSI6Miwic2VuZCI6dHJ1ZSwib2JqZWN0IjozMjU5NzQzNzMzLCJvYmplY3RQYXRoIjoibmV0d29yay5pbnRlcmZhY2UubGFuIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTMxLCJndWVzdE1vbm90b25pY05zIjo4NTI0NDUyMTU0ODY0NiwiYnl0ZXMiOjU2LCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozNzgsInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTMyLCJndWVzdE1vbm90b25pY05zIjo4NTI0NDUyMTU1MjMzNiwiYnl0ZXMiOjcyLCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MzI1OTc0MzczMywibWVzc2FnZVNlcXVlbmNlIjozNzksInR5cGUiOjUsInNlbmQiOmZhbHNlLCJvYmplY3QiOjMyNTk3NDM3MzMsIm1ldGhvZCI6InN0YXR1cyIsInBheWxvYWRCeXRlcyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTMzLCJndWVzdE1vbm90b25pY05zIjo4NTI0NDUyMTU1NjM0MCwiYnl0ZXMiOjk2LCJjbGllbnQiOjQyMjAxMDQxNzEsInBlZXIiOjQ0MzU1NjI5MywibWVzc2FnZVNlcXVlbmNlIjozNzksInR5cGUiOjUsInNlbmQiOnRydWUsIm9iamVjdCI6MzI1OTc0MzczMywibWV0aG9kIjoic3RhdHVzIiwicGF5bG9hZEJ5dGVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoxMzQsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ0NTIxOTEzMDE1LCJieXRlcyI6OTY4LCJjbGllbnQiOjQyMjAxMDQxNzEsInBlZXIiOjQ0MzU1NjI5MywibWVzc2FnZVNlcXVlbmNlIjozNzksInR5cGUiOjIsInNlbmQiOmZhbHNlLCJvYmplY3QiOjMyNTk3NDM3MzMsInBheWxvYWRCeXRlcyI6OTA4fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoxMzUsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ0NTIxOTE5MjQ5LCJieXRlcyI6OTY4LCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MzI1OTc0MzczMywibWVzc2FnZVNlcXVlbmNlIjozNzksInR5cGUiOjIsInNlbmQiOnRydWUsIm9iamVjdCI6MzI1OTc0MzczMywicGF5bG9hZEJ5dGVzIjo5MDh9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjEzNiwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDQ1MjE5MjMwNzEsImJ5dGVzIjo2NCwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjo0NDM1NTYyOTMsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzc5LCJ0eXBlIjoxLCJzZW5kIjpmYWxzZSwic3RhdHVzIjowLCJvYmplY3QiOjMyNTk3NDM3MzN9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjEzNywiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDQ1MjE5MjY4MTcsImJ5dGVzIjo2NCwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjMyNTk3NDM3MzMsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzc5LCJ0eXBlIjoxLCJzZW5kIjp0cnVlLCJzdGF0dXMiOjAsIm9iamVjdCI6MzI1OTc0MzczM30KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTM4LCJndWVzdE1vbm90b25pY05zIjo4NTI0NDUyMjA5NjE0MywiYnl0ZXMiOjgwLCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozODAsInR5cGUiOjQsInNlbmQiOmZhbHNlLCJvYmplY3RQYXRoIjoibmV0d29yay5pbnRlcmZhY2UubG9vcGJhY2sifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoxMzksImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ0NTIyMTA1MTgxLCJieXRlcyI6Mzc2LCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozODAsInR5cGUiOjIsInNlbmQiOnRydWUsIm9iamVjdCI6MTMxMzU4Mzg5NCwib2JqZWN0UGF0aCI6Im5ldHdvcmsuaW50ZXJmYWNlLmxvb3BiYWNrIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTQwLCJndWVzdE1vbm90b25pY05zIjo4NTI0NDUyMjEwOTMxNCwiYnl0ZXMiOjU2LCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozODAsInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTQxLCJndWVzdE1vbm90b25pY05zIjo4NTI0NDUyMjExMjc3OCwiYnl0ZXMiOjcyLCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MTMxMzU4Mzg5NCwibWVzc2FnZVNlcXVlbmNlIjozODEsInR5cGUiOjUsInNlbmQiOmZhbHNlLCJvYmplY3QiOjEzMTM1ODM4OTQsIm1ldGhvZCI6InN0YXR1cyIsInBheWxvYWRCeXRlcyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTQyLCJndWVzdE1vbm90b25pY05zIjo4NTI0NDUyMjExNjcwNywiYnl0ZXMiOjk2LCJjbGllbnQiOjQyMjAxMDQxNzEsInBlZXIiOjQ0MzU1NjI5MywibWVzc2FnZVNlcXVlbmNlIjozODEsInR5cGUiOjUsInNlbmQiOnRydWUsIm9iamVjdCI6MTMxMzU4Mzg5NCwibWV0aG9kIjoic3RhdHVzIiwicGF5bG9hZEJ5dGVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoxNDMsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ0NTIyMTIwNTI4LCJieXRlcyI6Njg4LCJjbGllbnQiOjQyMjAxMDQxNzEsInBlZXIiOjQ0MzU1NjI5MywibWVzc2FnZVNlcXVlbmNlIjozODEsInR5cGUiOjIsInNlbmQiOmZhbHNlLCJvYmplY3QiOjEzMTM1ODM4OTQsInBheWxvYWRCeXRlcyI6NjI4fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoxNDQsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ0NTIyMTI0MTc5LCJieXRlcyI6Njg4LCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MTMxMzU4Mzg5NCwibWVzc2FnZVNlcXVlbmNlIjozODEsInR5cGUiOjIsInNlbmQiOnRydWUsIm9iamVjdCI6MTMxMzU4Mzg5NCwicGF5bG9hZEJ5dGVzIjo2Mjh9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjE0NSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDQ1MjIxMjc2NTgsImJ5dGVzIjo2NCwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjo0NDM1NTYyOTMsIm1lc3NhZ2VTZXF1ZW5jZSI6MzgxLCJ0eXBlIjoxLCJzZW5kIjpmYWxzZSwic3RhdHVzIjowLCJvYmplY3QiOjEzMTM1ODM4OTR9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjE0NiwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDQ1MjIxMzEwODQsImJ5dGVzIjo2NCwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjEzMTM1ODM4OTQsIm1lc3NhZ2VTZXF1ZW5jZSI6MzgxLCJ0eXBlIjoxLCJzZW5kIjp0cnVlLCJzdGF0dXMiOjAsIm9iamVjdCI6MTMxMzU4Mzg5NH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTQ3LCJndWVzdE1vbm90b25pY05zIjo4NTI0NTE1NjQ4MzUzOSwiYnl0ZXMiOjYwLCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6MzczLCJ0eXBlIjo0LCJzZW5kIjpmYWxzZSwib2JqZWN0UGF0aCI6Im5ldHdvcmsifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoxNDgsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ1MTU2NDk2NDA3LCJieXRlcyI6MzI4LCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6MzczLCJ0eXBlIjoyLCJzZW5kIjp0cnVlLCJvYmplY3QiOjE0MTAzNjc0NjMsIm9iamVjdFBhdGgiOiJuZXR3b3JrIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTQ5LCJndWVzdE1vbm90b25pY05zIjo4NTI0NTE1NjUxMDk5OSwiYnl0ZXMiOjU2LCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6MzczLCJ0eXBlIjoxLCJzZW5kIjp0cnVlLCJzdGF0dXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjE1MCwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDUxNTY2MTY0NjksImJ5dGVzIjo3NiwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM3NCwidHlwZSI6NCwic2VuZCI6ZmFsc2UsIm9iamVjdFBhdGgiOiJuZXR3b3JrLmludGVyZmFjZS5sYW4ifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoxNTEsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ1MTU2NjIxNTc5LCJieXRlcyI6MzcyLCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzc0LCJ0eXBlIjoyLCJzZW5kIjp0cnVlLCJvYmplY3QiOjMyNTk3NDM3MzMsIm9iamVjdFBhdGgiOiJuZXR3b3JrLmludGVyZmFjZS5sYW4ifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoxNTIsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ1MTU2NjI1Nzg5LCJieXRlcyI6NTYsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozNzQsInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTUzLCJndWVzdE1vbm90b25pY05zIjo4NTI0NTE1NjYyOTA2MCwiYnl0ZXMiOjcyLCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjMyNTk3NDM3MzMsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzc1LCJ0eXBlIjo1LCJzZW5kIjpmYWxzZSwib2JqZWN0IjozMjU5NzQzNzMzLCJtZXRob2QiOiJzdGF0dXMiLCJwYXlsb2FkQnl0ZXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjE1NCwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDUxNTY2MzI4NzQsImJ5dGVzIjo5NiwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjoxMzE4MTAwOTQ5LCJtZXNzYWdlU2VxdWVuY2UiOjM3NSwidHlwZSI6NSwic2VuZCI6dHJ1ZSwib2JqZWN0IjozMjU5NzQzNzMzLCJtZXRob2QiOiJzdGF0dXMiLCJwYXlsb2FkQnl0ZXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjE1NSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDUxNTY2MzY3MjUsImJ5dGVzIjo5NjgsImNsaWVudCI6NDIyMDEwNDE3MSwicGVlciI6MTMxODEwMDk0OSwibWVzc2FnZVNlcXVlbmNlIjozNzUsInR5cGUiOjIsInNlbmQiOmZhbHNlLCJvYmplY3QiOjMyNTk3NDM3MzMsInBheWxvYWRCeXRlcyI6OTA4fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoxNTYsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ1MTU2NjQwMjgzLCJieXRlcyI6OTY4LCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjMyNTk3NDM3MzMsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzc1LCJ0eXBlIjoyLCJzZW5kIjp0cnVlLCJvYmplY3QiOjMyNTk3NDM3MzMsInBheWxvYWRCeXRlcyI6OTA4fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoxNTcsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ1MTU2NjQzNjg5LCJieXRlcyI6NjQsImNsaWVudCI6NDIyMDEwNDE3MSwicGVlciI6MTMxODEwMDk0OSwibWVzc2FnZVNlcXVlbmNlIjozNzUsInR5cGUiOjEsInNlbmQiOmZhbHNlLCJzdGF0dXMiOjAsIm9iamVjdCI6MzI1OTc0MzczM30KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTU4LCJndWVzdE1vbm90b25pY05zIjo4NTI0NTE1NjY0NzIwNiwiYnl0ZXMiOjY0LCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjMyNTk3NDM3MzMsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzc1LCJ0eXBlIjoxLCJzZW5kIjp0cnVlLCJzdGF0dXMiOjAsIm9iamVjdCI6MzI1OTc0MzczM30KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTU5LCJndWVzdE1vbm90b25pY05zIjo4NTI0NTE1NjY1MDYzNywiYnl0ZXMiOjgwLCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzc2LCJ0eXBlIjo0LCJzZW5kIjpmYWxzZSwib2JqZWN0UGF0aCI6Im5ldHdvcmsuaW50ZXJmYWNlLmxvb3BiYWNrIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTYwLCJndWVzdE1vbm90b25pY05zIjo4NTI0NTE1NjY1Mzk4MiwiYnl0ZXMiOjM3NiwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM3NiwidHlwZSI6Miwic2VuZCI6dHJ1ZSwib2JqZWN0IjoxMzEzNTgzODk0LCJvYmplY3RQYXRoIjoibmV0d29yay5pbnRlcmZhY2UubG9vcGJhY2sifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoxNjEsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ1MTU2NjU3NDU1LCJieXRlcyI6NTYsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozNzYsInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTYyLCJndWVzdE1vbm90b25pY05zIjo4NTI0NTE1NjY2MDc3MiwiYnl0ZXMiOjcyLCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjEzMTM1ODM4OTQsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzc3LCJ0eXBlIjo1LCJzZW5kIjpmYWxzZSwib2JqZWN0IjoxMzEzNTgzODk0LCJtZXRob2QiOiJzdGF0dXMiLCJwYXlsb2FkQnl0ZXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjE2MywiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDUxNTY2NjQ1MjgsImJ5dGVzIjo5NiwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjoxMzE4MTAwOTQ5LCJtZXNzYWdlU2VxdWVuY2UiOjM3NywidHlwZSI6NSwic2VuZCI6dHJ1ZSwib2JqZWN0IjoxMzEzNTgzODk0LCJtZXRob2QiOiJzdGF0dXMiLCJwYXlsb2FkQnl0ZXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjE2NCwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDUxNTY2NjgyMDYsImJ5dGVzIjo2ODgsImNsaWVudCI6NDIyMDEwNDE3MSwicGVlciI6MTMxODEwMDk0OSwibWVzc2FnZVNlcXVlbmNlIjozNzcsInR5cGUiOjIsInNlbmQiOmZhbHNlLCJvYmplY3QiOjEzMTM1ODM4OTQsInBheWxvYWRCeXRlcyI6NjI4fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoxNjUsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ1MTU2NjcxNjExLCJieXRlcyI6Njg4LCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjEzMTM1ODM4OTQsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzc3LCJ0eXBlIjoyLCJzZW5kIjp0cnVlLCJvYmplY3QiOjEzMTM1ODM4OTQsInBheWxvYWRCeXRlcyI6NjI4fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoxNjYsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ1MTU2Njc1MDA5LCJieXRlcyI6NjQsImNsaWVudCI6NDIyMDEwNDE3MSwicGVlciI6MTMxODEwMDk0OSwibWVzc2FnZVNlcXVlbmNlIjozNzcsInR5cGUiOjEsInNlbmQiOmZhbHNlLCJzdGF0dXMiOjAsIm9iamVjdCI6MTMxMzU4Mzg5NH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTY3LCJndWVzdE1vbm90b25pY05zIjo4NTI0NTE1NjY3ODM3MywiYnl0ZXMiOjY0LCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjEzMTM1ODM4OTQsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzc3LCJ0eXBlIjoxLCJzZW5kIjp0cnVlLCJzdGF0dXMiOjAsIm9iamVjdCI6MTMxMzU4Mzg5NH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTY4LCJndWVzdE1vbm90b25pY05zIjo4NTI0NTI0Mzc4MDQ3NSwiYnl0ZXMiOjYwLCJjbGllbnQiOjQxODY1MTIzOTksInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6ODcsInR5cGUiOjQsInNlbmQiOmZhbHNlLCJvYmplY3RQYXRoIjoibmV0d29yayJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjE2OSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDUyNDM3OTM0NDUsImJ5dGVzIjozMjgsImNsaWVudCI6NDE4NjUxMjM5OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjo4NywidHlwZSI6Miwic2VuZCI6dHJ1ZSwib2JqZWN0IjoxNDEwMzY3NDYzLCJvYmplY3RQYXRoIjoibmV0d29yayJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjE3MCwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDUyNDM3OTg0NTIsImJ5dGVzIjo1NiwiY2xpZW50Ijo0MTg2NTEyMzk5LCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjg3LCJ0eXBlIjoxLCJzZW5kIjp0cnVlLCJzdGF0dXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjE3MSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDU1MjIzODM0MDYsImJ5dGVzIjo2MCwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6MzgyLCJ0eXBlIjo0LCJzZW5kIjpmYWxzZSwib2JqZWN0UGF0aCI6Im5ldHdvcmsifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoxNzIsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ1NTIyMzk2MDQyLCJieXRlcyI6MzI4LCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozODIsInR5cGUiOjIsInNlbmQiOnRydWUsIm9iamVjdCI6MTQxMDM2NzQ2Mywib2JqZWN0UGF0aCI6Im5ldHdvcmsifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoxNzMsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ1NTIyNDAxNDE3LCJieXRlcyI6NTYsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM4MiwidHlwZSI6MSwic2VuZCI6dHJ1ZSwic3RhdHVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoxNzQsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ1NTIyNDk2Mjg2LCJieXRlcyI6NzYsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM4MywidHlwZSI6NCwic2VuZCI6ZmFsc2UsIm9iamVjdFBhdGgiOiJuZXR3b3JrLmludGVyZmFjZS5sYW4ifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoxNzUsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ1NTIyNTAxMDM0LCJieXRlcyI6MzcyLCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozODMsInR5cGUiOjIsInNlbmQiOnRydWUsIm9iamVjdCI6MzI1OTc0MzczMywib2JqZWN0UGF0aCI6Im5ldHdvcmsuaW50ZXJmYWNlLmxhbiJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjE3NiwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDU1MjI1MDU0NjksImJ5dGVzIjo1NiwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6MzgzLCJ0eXBlIjoxLCJzZW5kIjp0cnVlLCJzdGF0dXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjE3NywiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDU1MjI1MDg4ODMsImJ5dGVzIjo3MiwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjMyNTk3NDM3MzMsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzg0LCJ0eXBlIjo1LCJzZW5kIjpmYWxzZSwib2JqZWN0IjozMjU5NzQzNzMzLCJtZXRob2QiOiJzdGF0dXMiLCJwYXlsb2FkQnl0ZXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjE3OCwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDU1MjI1MTI3ODQsImJ5dGVzIjo5NiwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjo0NDM1NTYyOTMsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzg0LCJ0eXBlIjo1LCJzZW5kIjp0cnVlLCJvYmplY3QiOjMyNTk3NDM3MzMsIm1ldGhvZCI6InN0YXR1cyIsInBheWxvYWRCeXRlcyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTc5LCJndWVzdE1vbm90b25pY05zIjo4NTI0NTUyMjUxNjc3OSwiYnl0ZXMiOjk2OCwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjo0NDM1NTYyOTMsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzg0LCJ0eXBlIjoyLCJzZW5kIjpmYWxzZSwib2JqZWN0IjozMjU5NzQzNzMzLCJwYXlsb2FkQnl0ZXMiOjkwOH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTgwLCJndWVzdE1vbm90b25pY05zIjo4NTI0NTUyMjUyMDQxNCwiYnl0ZXMiOjk2OCwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjMyNTk3NDM3MzMsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzg0LCJ0eXBlIjoyLCJzZW5kIjp0cnVlLCJvYmplY3QiOjMyNTk3NDM3MzMsInBheWxvYWRCeXRlcyI6OTA4fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoxODEsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ1NTIyNTIzOTA2LCJieXRlcyI6NjQsImNsaWVudCI6NDIyMDEwNDE3MSwicGVlciI6NDQzNTU2MjkzLCJtZXNzYWdlU2VxdWVuY2UiOjM4NCwidHlwZSI6MSwic2VuZCI6ZmFsc2UsInN0YXR1cyI6MCwib2JqZWN0IjozMjU5NzQzNzMzfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoxODIsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ1NTIyNTI3MzgzLCJieXRlcyI6NjQsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjozMjU5NzQzNzMzLCJtZXNzYWdlU2VxdWVuY2UiOjM4NCwidHlwZSI6MSwic2VuZCI6dHJ1ZSwic3RhdHVzIjowLCJvYmplY3QiOjMyNTk3NDM3MzN9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjE4MywiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDU1MjI1NDc2MzcsImJ5dGVzIjo4MCwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzg1LCJ0eXBlIjo0LCJzZW5kIjpmYWxzZSwib2JqZWN0UGF0aCI6Im5ldHdvcmsuaW50ZXJmYWNlLmxvb3BiYWNrIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTg0LCJndWVzdE1vbm90b25pY05zIjo4NTI0NTUyMjU1NjU2MCwiYnl0ZXMiOjM3NiwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzg1LCJ0eXBlIjoyLCJzZW5kIjp0cnVlLCJvYmplY3QiOjEzMTM1ODM4OTQsIm9iamVjdFBhdGgiOiJuZXR3b3JrLmludGVyZmFjZS5sb29wYmFjayJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjE4NSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDU1MjI1NjQyNzksImJ5dGVzIjo1NiwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzg1LCJ0eXBlIjoxLCJzZW5kIjp0cnVlLCJzdGF0dXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjE4NiwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDU1MjI1NzE1MjksImJ5dGVzIjo3MiwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjEzMTM1ODM4OTQsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzg2LCJ0eXBlIjo1LCJzZW5kIjpmYWxzZSwib2JqZWN0IjoxMzEzNTgzODk0LCJtZXRob2QiOiJzdGF0dXMiLCJwYXlsb2FkQnl0ZXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjE4NywiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDU1MjI1NzkzNDAsImJ5dGVzIjo5NiwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjo0NDM1NTYyOTMsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzg2LCJ0eXBlIjo1LCJzZW5kIjp0cnVlLCJvYmplY3QiOjEzMTM1ODM4OTQsIm1ldGhvZCI6InN0YXR1cyIsInBheWxvYWRCeXRlcyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTg4LCJndWVzdE1vbm90b25pY05zIjo4NTI0NTUyMjU4NzExMCwiYnl0ZXMiOjY4OCwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjo0NDM1NTYyOTMsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzg2LCJ0eXBlIjoyLCJzZW5kIjpmYWxzZSwib2JqZWN0IjoxMzEzNTgzODk0LCJwYXlsb2FkQnl0ZXMiOjYyOH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTg5LCJndWVzdE1vbm90b25pY05zIjo4NTI0NTUyMjU5NDU3NSwiYnl0ZXMiOjY4OCwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjEzMTM1ODM4OTQsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzg2LCJ0eXBlIjoyLCJzZW5kIjp0cnVlLCJvYmplY3QiOjEzMTM1ODM4OTQsInBheWxvYWRCeXRlcyI6NjI4fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoxOTAsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ1NTIyNjAxOTM3LCJieXRlcyI6NjQsImNsaWVudCI6NDIyMDEwNDE3MSwicGVlciI6NDQzNTU2MjkzLCJtZXNzYWdlU2VxdWVuY2UiOjM4NiwidHlwZSI6MSwic2VuZCI6ZmFsc2UsInN0YXR1cyI6MCwib2JqZWN0IjoxMzEzNTgzODk0fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoxOTEsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ1NTIyNjA5MzcxLCJieXRlcyI6NjQsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjoxMzEzNTgzODk0LCJtZXNzYWdlU2VxdWVuY2UiOjM4NiwidHlwZSI6MSwic2VuZCI6dHJ1ZSwic3RhdHVzIjowLCJvYmplY3QiOjEzMTM1ODM4OTR9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjE5MiwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDYxNTc5OTg1NDIsImJ5dGVzIjo2MCwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM3OCwidHlwZSI6NCwic2VuZCI6ZmFsc2UsIm9iamVjdFBhdGgiOiJuZXR3b3JrIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTkzLCJndWVzdE1vbm90b25pY05zIjo4NTI0NjE1ODI4MTkzMCwiYnl0ZXMiOjMyOCwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM3OCwidHlwZSI6Miwic2VuZCI6dHJ1ZSwib2JqZWN0IjoxNDEwMzY3NDYzLCJvYmplY3RQYXRoIjoibmV0d29yayJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjE5NCwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDYxNTgyODk4ODMsImJ5dGVzIjo1NiwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM3OCwidHlwZSI6MSwic2VuZCI6dHJ1ZSwic3RhdHVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoxOTUsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ2MTU4MjkzNzExLCJieXRlcyI6NzYsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozNzksInR5cGUiOjQsInNlbmQiOmZhbHNlLCJvYmplY3RQYXRoIjoibmV0d29yay5pbnRlcmZhY2UubGFuIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTk2LCJndWVzdE1vbm90b25pY05zIjo4NTI0NjE1ODI5NzQzOSwiYnl0ZXMiOjM3MiwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM3OSwidHlwZSI6Miwic2VuZCI6dHJ1ZSwib2JqZWN0IjozMjU5NzQzNzMzLCJvYmplY3RQYXRoIjoibmV0d29yay5pbnRlcmZhY2UubGFuIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MTk3LCJndWVzdE1vbm90b25pY05zIjo4NTI0NjE1ODMwMjU2NiwiYnl0ZXMiOjU2LCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzc5LCJ0eXBlIjoxLCJzZW5kIjp0cnVlLCJzdGF0dXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjE5OCwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDYxNTgzMDYyMjMsImJ5dGVzIjo3MiwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjozMjU5NzQzNzMzLCJtZXNzYWdlU2VxdWVuY2UiOjM4MCwidHlwZSI6NSwic2VuZCI6ZmFsc2UsIm9iamVjdCI6MzI1OTc0MzczMywibWV0aG9kIjoic3RhdHVzIiwicGF5bG9hZEJ5dGVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoxOTksImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ2MTU4MzEwMjI1LCJieXRlcyI6OTYsImNsaWVudCI6NDIyMDEwNDE3MSwicGVlciI6MTMxODEwMDk0OSwibWVzc2FnZVNlcXVlbmNlIjozODAsInR5cGUiOjUsInNlbmQiOnRydWUsIm9iamVjdCI6MzI1OTc0MzczMywibWV0aG9kIjoic3RhdHVzIiwicGF5bG9hZEJ5dGVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoyMDAsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ2MTU4MzE0MTk2LCJieXRlcyI6OTY4LCJjbGllbnQiOjQyMjAxMDQxNzEsInBlZXIiOjEzMTgxMDA5NDksIm1lc3NhZ2VTZXF1ZW5jZSI6MzgwLCJ0eXBlIjoyLCJzZW5kIjpmYWxzZSwib2JqZWN0IjozMjU5NzQzNzMzLCJwYXlsb2FkQnl0ZXMiOjkwOH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MjAxLCJndWVzdE1vbm90b25pY05zIjo4NTI0NjE1ODMxNzkwMSwiYnl0ZXMiOjk2OCwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjozMjU5NzQzNzMzLCJtZXNzYWdlU2VxdWVuY2UiOjM4MCwidHlwZSI6Miwic2VuZCI6dHJ1ZSwib2JqZWN0IjozMjU5NzQzNzMzLCJwYXlsb2FkQnl0ZXMiOjkwOH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MjAyLCJndWVzdE1vbm90b25pY05zIjo4NTI0NjE1ODMyMTM4NiwiYnl0ZXMiOjY0LCJjbGllbnQiOjQyMjAxMDQxNzEsInBlZXIiOjEzMTgxMDA5NDksIm1lc3NhZ2VTZXF1ZW5jZSI6MzgwLCJ0eXBlIjoxLCJzZW5kIjpmYWxzZSwic3RhdHVzIjowLCJvYmplY3QiOjMyNTk3NDM3MzN9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjIwMywiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDYxNTgzMjQ4MTEsImJ5dGVzIjo2NCwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjozMjU5NzQzNzMzLCJtZXNzYWdlU2VxdWVuY2UiOjM4MCwidHlwZSI6MSwic2VuZCI6dHJ1ZSwic3RhdHVzIjowLCJvYmplY3QiOjMyNTk3NDM3MzN9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjIwNCwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDYxNTgzMjgyNTcsImJ5dGVzIjo4MCwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM4MSwidHlwZSI6NCwic2VuZCI6ZmFsc2UsIm9iamVjdFBhdGgiOiJuZXR3b3JrLmludGVyZmFjZS5sb29wYmFjayJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjIwNSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDYxNTgzMzE0NzQsImJ5dGVzIjozNzYsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozODEsInR5cGUiOjIsInNlbmQiOnRydWUsIm9iamVjdCI6MTMxMzU4Mzg5NCwib2JqZWN0UGF0aCI6Im5ldHdvcmsuaW50ZXJmYWNlLmxvb3BiYWNrIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MjA2LCJndWVzdE1vbm90b25pY05zIjo4NTI0NjE1ODM3MTU2OCwiYnl0ZXMiOjU2LCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6MzgxLCJ0eXBlIjoxLCJzZW5kIjp0cnVlLCJzdGF0dXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjIwNywiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDYxNTgzNzQ5NTMsImJ5dGVzIjo3MiwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjoxMzEzNTgzODk0LCJtZXNzYWdlU2VxdWVuY2UiOjM4MiwidHlwZSI6NSwic2VuZCI6ZmFsc2UsIm9iamVjdCI6MTMxMzU4Mzg5NCwibWV0aG9kIjoic3RhdHVzIiwicGF5bG9hZEJ5dGVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoyMDgsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ2MTU4Mzc4NjM2LCJieXRlcyI6OTYsImNsaWVudCI6NDIyMDEwNDE3MSwicGVlciI6MTMxODEwMDk0OSwibWVzc2FnZVNlcXVlbmNlIjozODIsInR5cGUiOjUsInNlbmQiOnRydWUsIm9iamVjdCI6MTMxMzU4Mzg5NCwibWV0aG9kIjoic3RhdHVzIiwicGF5bG9hZEJ5dGVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoyMDksImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ2MTU4MzgyMzIzLCJieXRlcyI6Njg4LCJjbGllbnQiOjQyMjAxMDQxNzEsInBlZXIiOjEzMTgxMDA5NDksIm1lc3NhZ2VTZXF1ZW5jZSI6MzgyLCJ0eXBlIjoyLCJzZW5kIjpmYWxzZSwib2JqZWN0IjoxMzEzNTgzODk0LCJwYXlsb2FkQnl0ZXMiOjYyOH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MjEwLCJndWVzdE1vbm90b25pY05zIjo4NTI0NjE1ODM4NTgzMywiYnl0ZXMiOjY4OCwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjoxMzEzNTgzODk0LCJtZXNzYWdlU2VxdWVuY2UiOjM4MiwidHlwZSI6Miwic2VuZCI6dHJ1ZSwib2JqZWN0IjoxMzEzNTgzODk0LCJwYXlsb2FkQnl0ZXMiOjYyOH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MjExLCJndWVzdE1vbm90b25pY05zIjo4NTI0NjE1ODM4OTI0NSwiYnl0ZXMiOjY0LCJjbGllbnQiOjQyMjAxMDQxNzEsInBlZXIiOjEzMTgxMDA5NDksIm1lc3NhZ2VTZXF1ZW5jZSI6MzgyLCJ0eXBlIjoxLCJzZW5kIjpmYWxzZSwic3RhdHVzIjowLCJvYmplY3QiOjEzMTM1ODM4OTR9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjIxMiwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDYxNTgzOTI2NTQsImJ5dGVzIjo2NCwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjoxMzEzNTgzODk0LCJtZXNzYWdlU2VxdWVuY2UiOjM4MiwidHlwZSI6MSwic2VuZCI6dHJ1ZSwic3RhdHVzIjowLCJvYmplY3QiOjEzMTM1ODM4OTR9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjIxMywiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDYyNDQ1NDc4NTksImJ5dGVzIjo2MCwiY2xpZW50Ijo0MTg2NTEyMzk5LCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjg4LCJ0eXBlIjo0LCJzZW5kIjpmYWxzZSwib2JqZWN0UGF0aCI6Im5ldHdvcmsifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoyMTQsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ2MjQ0NTk0NzE4LCJieXRlcyI6MzI4LCJjbGllbnQiOjQxODY1MTIzOTksInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6ODgsInR5cGUiOjIsInNlbmQiOnRydWUsIm9iamVjdCI6MTQxMDM2NzQ2Mywib2JqZWN0UGF0aCI6Im5ldHdvcmsifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoyMTUsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ2MjQ0NjAyMjQzLCJieXRlcyI6NTYsImNsaWVudCI6NDE4NjUxMjM5OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjo4OCwidHlwZSI6MSwic2VuZCI6dHJ1ZSwic3RhdHVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoyMTYsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ2NTIyODEwMDM5LCJieXRlcyI6NjAsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM4NywidHlwZSI6NCwic2VuZCI6ZmFsc2UsIm9iamVjdFBhdGgiOiJuZXR3b3JrIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MjE3LCJndWVzdE1vbm90b25pY05zIjo4NTI0NjUyMjgyMzEwMiwiYnl0ZXMiOjMyOCwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzg3LCJ0eXBlIjoyLCJzZW5kIjp0cnVlLCJvYmplY3QiOjE0MTAzNjc0NjMsIm9iamVjdFBhdGgiOiJuZXR3b3JrIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MjE4LCJndWVzdE1vbm90b25pY05zIjo4NTI0NjUyMjgyODA4OCwiYnl0ZXMiOjU2LCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozODcsInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MjE5LCJndWVzdE1vbm90b25pY05zIjo4NTI0NjUyMjkzNzgzOCwiYnl0ZXMiOjc2LCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozODgsInR5cGUiOjQsInNlbmQiOmZhbHNlLCJvYmplY3RQYXRoIjoibmV0d29yay5pbnRlcmZhY2UubGFuIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MjIwLCJndWVzdE1vbm90b25pY05zIjo4NTI0NjUyMjk0MjgxMCwiYnl0ZXMiOjM3MiwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzg4LCJ0eXBlIjoyLCJzZW5kIjp0cnVlLCJvYmplY3QiOjMyNTk3NDM3MzMsIm9iamVjdFBhdGgiOiJuZXR3b3JrLmludGVyZmFjZS5sYW4ifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoyMjEsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ2NTIyOTQ3MDg1LCJieXRlcyI6NTYsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM4OCwidHlwZSI6MSwic2VuZCI6dHJ1ZSwic3RhdHVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoyMjIsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ2NTIyOTUwNjYwLCJieXRlcyI6NzIsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjozMjU5NzQzNzMzLCJtZXNzYWdlU2VxdWVuY2UiOjM4OSwidHlwZSI6NSwic2VuZCI6ZmFsc2UsIm9iamVjdCI6MzI1OTc0MzczMywibWV0aG9kIjoic3RhdHVzIiwicGF5bG9hZEJ5dGVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoyMjMsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ2NTIyOTU0NjUzLCJieXRlcyI6OTYsImNsaWVudCI6NDIyMDEwNDE3MSwicGVlciI6NDQzNTU2MjkzLCJtZXNzYWdlU2VxdWVuY2UiOjM4OSwidHlwZSI6NSwic2VuZCI6dHJ1ZSwib2JqZWN0IjozMjU5NzQzNzMzLCJtZXRob2QiOiJzdGF0dXMiLCJwYXlsb2FkQnl0ZXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjIyNCwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDY1MjI5NTg1NDAsImJ5dGVzIjo5NjgsImNsaWVudCI6NDIyMDEwNDE3MSwicGVlciI6NDQzNTU2MjkzLCJtZXNzYWdlU2VxdWVuY2UiOjM4OSwidHlwZSI6Miwic2VuZCI6ZmFsc2UsIm9iamVjdCI6MzI1OTc0MzczMywicGF5bG9hZEJ5dGVzIjo5MDh9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjIyNSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDY1MjI5NjIwMzMsImJ5dGVzIjo5NjgsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjozMjU5NzQzNzMzLCJtZXNzYWdlU2VxdWVuY2UiOjM4OSwidHlwZSI6Miwic2VuZCI6dHJ1ZSwib2JqZWN0IjozMjU5NzQzNzMzLCJwYXlsb2FkQnl0ZXMiOjkwOH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MjI2LCJndWVzdE1vbm90b25pY05zIjo4NTI0NjUyMjk2NTMwNCwiYnl0ZXMiOjY0LCJjbGllbnQiOjQyMjAxMDQxNzEsInBlZXIiOjQ0MzU1NjI5MywibWVzc2FnZVNlcXVlbmNlIjozODksInR5cGUiOjEsInNlbmQiOmZhbHNlLCJzdGF0dXMiOjAsIm9iamVjdCI6MzI1OTc0MzczM30KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MjI3LCJndWVzdE1vbm90b25pY05zIjo4NTI0NjUyMjk2ODYyNCwiYnl0ZXMiOjY0LCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MzI1OTc0MzczMywibWVzc2FnZVNlcXVlbmNlIjozODksInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MCwib2JqZWN0IjozMjU5NzQzNzMzfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoyMjgsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ2NTIyOTg3OTUyLCJieXRlcyI6ODAsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM5MCwidHlwZSI6NCwic2VuZCI6ZmFsc2UsIm9iamVjdFBhdGgiOiJuZXR3b3JrLmludGVyZmFjZS5sb29wYmFjayJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjIyOSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDY1MjMwMDI4NzksImJ5dGVzIjozNzYsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM5MCwidHlwZSI6Miwic2VuZCI6dHJ1ZSwib2JqZWN0IjoxMzEzNTgzODk0LCJvYmplY3RQYXRoIjoibmV0d29yay5pbnRlcmZhY2UubG9vcGJhY2sifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoyMzAsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ2NTIzMDA3MDEwLCJieXRlcyI6NTYsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM5MCwidHlwZSI6MSwic2VuZCI6dHJ1ZSwic3RhdHVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoyMzEsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ2NTIzMjAxNDMwLCJieXRlcyI6NzIsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjoxMzEzNTgzODk0LCJtZXNzYWdlU2VxdWVuY2UiOjM5MSwidHlwZSI6NSwic2VuZCI6ZmFsc2UsIm9iamVjdCI6MTMxMzU4Mzg5NCwibWV0aG9kIjoic3RhdHVzIiwicGF5bG9hZEJ5dGVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoyMzIsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ2NTIzMjA5MTg5LCJieXRlcyI6OTYsImNsaWVudCI6NDIyMDEwNDE3MSwicGVlciI6NDQzNTU2MjkzLCJtZXNzYWdlU2VxdWVuY2UiOjM5MSwidHlwZSI6NSwic2VuZCI6dHJ1ZSwib2JqZWN0IjoxMzEzNTgzODk0LCJtZXRob2QiOiJzdGF0dXMiLCJwYXlsb2FkQnl0ZXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjIzMywiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDY1MjMyNDk0MDEsImJ5dGVzIjo2ODgsImNsaWVudCI6NDIyMDEwNDE3MSwicGVlciI6NDQzNTU2MjkzLCJtZXNzYWdlU2VxdWVuY2UiOjM5MSwidHlwZSI6Miwic2VuZCI6ZmFsc2UsIm9iamVjdCI6MTMxMzU4Mzg5NCwicGF5bG9hZEJ5dGVzIjo2Mjh9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjIzNCwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDY1MjMyNTQ2MTEsImJ5dGVzIjo2ODgsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjoxMzEzNTgzODk0LCJtZXNzYWdlU2VxdWVuY2UiOjM5MSwidHlwZSI6Miwic2VuZCI6dHJ1ZSwib2JqZWN0IjoxMzEzNTgzODk0LCJwYXlsb2FkQnl0ZXMiOjYyOH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MjM1LCJndWVzdE1vbm90b25pY05zIjo4NTI0NjUyMzI1ODI5NywiYnl0ZXMiOjY0LCJjbGllbnQiOjQyMjAxMDQxNzEsInBlZXIiOjQ0MzU1NjI5MywibWVzc2FnZVNlcXVlbmNlIjozOTEsInR5cGUiOjEsInNlbmQiOmZhbHNlLCJzdGF0dXMiOjAsIm9iamVjdCI6MTMxMzU4Mzg5NH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MjM2LCJndWVzdE1vbm90b25pY05zIjo4NTI0NjUyMzI2MTY2NiwiYnl0ZXMiOjY0LCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MTMxMzU4Mzg5NCwibWVzc2FnZVNlcXVlbmNlIjozOTEsInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MCwib2JqZWN0IjoxMzEzNTgzODk0fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoyMzcsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ3MTU4NjcyODE4LCJieXRlcyI6NjAsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozODMsInR5cGUiOjQsInNlbmQiOmZhbHNlLCJvYmplY3RQYXRoIjoibmV0d29yayJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjIzOCwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDcxNTkwMDIwNTYsImJ5dGVzIjozMjgsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozODMsInR5cGUiOjIsInNlbmQiOnRydWUsIm9iamVjdCI6MTQxMDM2NzQ2Mywib2JqZWN0UGF0aCI6Im5ldHdvcmsifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoyMzksImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ3MTU5MDYxNDIwLCJieXRlcyI6NTYsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozODMsInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MjQwLCJndWVzdE1vbm90b25pY05zIjo4NTI0NzE1OTA3MDYzNiwiYnl0ZXMiOjc2LCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzg0LCJ0eXBlIjo0LCJzZW5kIjpmYWxzZSwib2JqZWN0UGF0aCI6Im5ldHdvcmsuaW50ZXJmYWNlLmxhbiJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjI0MSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDcxNTkwODAyMzQsImJ5dGVzIjozNzIsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozODQsInR5cGUiOjIsInNlbmQiOnRydWUsIm9iamVjdCI6MzI1OTc0MzczMywib2JqZWN0UGF0aCI6Im5ldHdvcmsuaW50ZXJmYWNlLmxhbiJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjI0MiwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDcxNTkwODg1OTksImJ5dGVzIjo1NiwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM4NCwidHlwZSI6MSwic2VuZCI6dHJ1ZSwic3RhdHVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoyNDMsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ3MTU5MDk1NjI2LCJieXRlcyI6NzIsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MzI1OTc0MzczMywibWVzc2FnZVNlcXVlbmNlIjozODUsInR5cGUiOjUsInNlbmQiOmZhbHNlLCJvYmplY3QiOjMyNTk3NDM3MzMsIm1ldGhvZCI6InN0YXR1cyIsInBheWxvYWRCeXRlcyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MjQ0LCJndWVzdE1vbm90b25pY05zIjo4NTI0NzE1OTEwMzcwOSwiYnl0ZXMiOjk2LCJjbGllbnQiOjQyMjAxMDQxNzEsInBlZXIiOjEzMTgxMDA5NDksIm1lc3NhZ2VTZXF1ZW5jZSI6Mzg1LCJ0eXBlIjo1LCJzZW5kIjp0cnVlLCJvYmplY3QiOjMyNTk3NDM3MzMsIm1ldGhvZCI6InN0YXR1cyIsInBheWxvYWRCeXRlcyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MjQ1LCJndWVzdE1vbm90b25pY05zIjo4NTI0NzE1OTExMTI4MCwiYnl0ZXMiOjk2OCwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjoxMzE4MTAwOTQ5LCJtZXNzYWdlU2VxdWVuY2UiOjM4NSwidHlwZSI6Miwic2VuZCI6ZmFsc2UsIm9iamVjdCI6MzI1OTc0MzczMywicGF5bG9hZEJ5dGVzIjo5MDh9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjI0NiwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDcxNTkxMTg3NTMsImJ5dGVzIjo5NjgsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MzI1OTc0MzczMywibWVzc2FnZVNlcXVlbmNlIjozODUsInR5cGUiOjIsInNlbmQiOnRydWUsIm9iamVjdCI6MzI1OTc0MzczMywicGF5bG9hZEJ5dGVzIjo5MDh9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjI0NywiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDcxNTkxMjU4MzgsImJ5dGVzIjo2NCwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjoxMzE4MTAwOTQ5LCJtZXNzYWdlU2VxdWVuY2UiOjM4NSwidHlwZSI6MSwic2VuZCI6ZmFsc2UsInN0YXR1cyI6MCwib2JqZWN0IjozMjU5NzQzNzMzfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoyNDgsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ3MTU5MTcyOTY0LCJieXRlcyI6NjQsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MzI1OTc0MzczMywibWVzc2FnZVNlcXVlbmNlIjozODUsInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MCwib2JqZWN0IjozMjU5NzQzNzMzfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoyNDksImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ3MTU5MjQ3NDk2LCJieXRlcyI6ODAsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozODYsInR5cGUiOjQsInNlbmQiOmZhbHNlLCJvYmplY3RQYXRoIjoibmV0d29yay5pbnRlcmZhY2UubG9vcGJhY2sifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoyNTAsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ3MTU5MjUxODU4LCJieXRlcyI6Mzc2LCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzg2LCJ0eXBlIjoyLCJzZW5kIjp0cnVlLCJvYmplY3QiOjEzMTM1ODM4OTQsIm9iamVjdFBhdGgiOiJuZXR3b3JrLmludGVyZmFjZS5sb29wYmFjayJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjI1MSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDcxNTkyNTU4NzUsImJ5dGVzIjo1NiwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM4NiwidHlwZSI6MSwic2VuZCI6dHJ1ZSwic3RhdHVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoyNTIsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ3MTU5MjU5NjY2LCJieXRlcyI6NzIsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MTMxMzU4Mzg5NCwibWVzc2FnZVNlcXVlbmNlIjozODcsInR5cGUiOjUsInNlbmQiOmZhbHNlLCJvYmplY3QiOjEzMTM1ODM4OTQsIm1ldGhvZCI6InN0YXR1cyIsInBheWxvYWRCeXRlcyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MjUzLCJndWVzdE1vbm90b25pY05zIjo4NTI0NzE1OTI2MzU5MCwiYnl0ZXMiOjk2LCJjbGllbnQiOjQyMjAxMDQxNzEsInBlZXIiOjEzMTgxMDA5NDksIm1lc3NhZ2VTZXF1ZW5jZSI6Mzg3LCJ0eXBlIjo1LCJzZW5kIjp0cnVlLCJvYmplY3QiOjEzMTM1ODM4OTQsIm1ldGhvZCI6InN0YXR1cyIsInBheWxvYWRCeXRlcyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MjU0LCJndWVzdE1vbm90b25pY05zIjo4NTI0NzE1OTI2NzI3NSwiYnl0ZXMiOjY4OCwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjoxMzE4MTAwOTQ5LCJtZXNzYWdlU2VxdWVuY2UiOjM4NywidHlwZSI6Miwic2VuZCI6ZmFsc2UsIm9iamVjdCI6MTMxMzU4Mzg5NCwicGF5bG9hZEJ5dGVzIjo2Mjh9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjI1NSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDcxNTkyNzA4MzgsImJ5dGVzIjo2ODgsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MTMxMzU4Mzg5NCwibWVzc2FnZVNlcXVlbmNlIjozODcsInR5cGUiOjIsInNlbmQiOnRydWUsIm9iamVjdCI6MTMxMzU4Mzg5NCwicGF5bG9hZEJ5dGVzIjo2Mjh9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjI1NiwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDcxNTkyNzQyNzMsImJ5dGVzIjo2NCwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjoxMzE4MTAwOTQ5LCJtZXNzYWdlU2VxdWVuY2UiOjM4NywidHlwZSI6MSwic2VuZCI6ZmFsc2UsInN0YXR1cyI6MCwib2JqZWN0IjoxMzEzNTgzODk0fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoyNTcsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ3MTU5Mjc3Njg2LCJieXRlcyI6NjQsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MTMxMzU4Mzg5NCwibWVzc2FnZVNlcXVlbmNlIjozODcsInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MCwib2JqZWN0IjoxMzEzNTgzODk0fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoyNTgsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ3MjQzOTMyMDY3LCJieXRlcyI6NjAsImNsaWVudCI6NDE4NjUxMjM5OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjo4OSwidHlwZSI6NCwic2VuZCI6ZmFsc2UsIm9iamVjdFBhdGgiOiJuZXR3b3JrIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MjU5LCJndWVzdE1vbm90b25pY05zIjo4NTI0NzI0Mzk1MTY0OSwiYnl0ZXMiOjMyOCwiY2xpZW50Ijo0MTg2NTEyMzk5LCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjg5LCJ0eXBlIjoyLCJzZW5kIjp0cnVlLCJvYmplY3QiOjE0MTAzNjc0NjMsIm9iamVjdFBhdGgiOiJuZXR3b3JrIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MjYwLCJndWVzdE1vbm90b25pY05zIjo4NTI0NzI0Mzk1ODA0MCwiYnl0ZXMiOjU2LCJjbGllbnQiOjQxODY1MTIzOTksInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6ODksInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MjYxLCJndWVzdE1vbm90b25pY05zIjo4NTI0NzUyMzkxNzI3NiwiYnl0ZXMiOjYwLCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozOTIsInR5cGUiOjQsInNlbmQiOmZhbHNlLCJvYmplY3RQYXRoIjoibmV0d29yayJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjI2MiwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDc1MjM5Mjk0ODcsImJ5dGVzIjozMjgsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM5MiwidHlwZSI6Miwic2VuZCI6dHJ1ZSwib2JqZWN0IjoxNDEwMzY3NDYzLCJvYmplY3RQYXRoIjoibmV0d29yayJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjI2MywiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDc1MjM5MzQ2MjEsImJ5dGVzIjo1NiwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6MzkyLCJ0eXBlIjoxLCJzZW5kIjp0cnVlLCJzdGF0dXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjI2NCwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDc1MjQwMzc2MjIsImJ5dGVzIjo3NiwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6MzkzLCJ0eXBlIjo0LCJzZW5kIjpmYWxzZSwib2JqZWN0UGF0aCI6Im5ldHdvcmsuaW50ZXJmYWNlLmxhbiJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjI2NSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDc1MjQwNDIzMTEsImJ5dGVzIjozNzIsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM5MywidHlwZSI6Miwic2VuZCI6dHJ1ZSwib2JqZWN0IjozMjU5NzQzNzMzLCJvYmplY3RQYXRoIjoibmV0d29yay5pbnRlcmZhY2UubGFuIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MjY2LCJndWVzdE1vbm90b25pY05zIjo4NTI0NzUyNDA0NjUyNSwiYnl0ZXMiOjU2LCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozOTMsInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MjY3LCJndWVzdE1vbm90b25pY05zIjo4NTI0NzUyNDA0OTgzNSwiYnl0ZXMiOjcyLCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MzI1OTc0MzczMywibWVzc2FnZVNlcXVlbmNlIjozOTQsInR5cGUiOjUsInNlbmQiOmZhbHNlLCJvYmplY3QiOjMyNTk3NDM3MzMsIm1ldGhvZCI6InN0YXR1cyIsInBheWxvYWRCeXRlcyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MjY4LCJndWVzdE1vbm90b25pY05zIjo4NTI0NzUyNDA1MzY4NywiYnl0ZXMiOjk2LCJjbGllbnQiOjQyMjAxMDQxNzEsInBlZXIiOjQ0MzU1NjI5MywibWVzc2FnZVNlcXVlbmNlIjozOTQsInR5cGUiOjUsInNlbmQiOnRydWUsIm9iamVjdCI6MzI1OTc0MzczMywibWV0aG9kIjoic3RhdHVzIiwicGF5bG9hZEJ5dGVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoyNjksImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ3NTI0MDU3Njk5LCJieXRlcyI6OTY4LCJjbGllbnQiOjQyMjAxMDQxNzEsInBlZXIiOjQ0MzU1NjI5MywibWVzc2FnZVNlcXVlbmNlIjozOTQsInR5cGUiOjIsInNlbmQiOmZhbHNlLCJvYmplY3QiOjMyNTk3NDM3MzMsInBheWxvYWRCeXRlcyI6OTA4fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoyNzAsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ3NTI0MDYxMzc3LCJieXRlcyI6OTY4LCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MzI1OTc0MzczMywibWVzc2FnZVNlcXVlbmNlIjozOTQsInR5cGUiOjIsInNlbmQiOnRydWUsIm9iamVjdCI6MzI1OTc0MzczMywicGF5bG9hZEJ5dGVzIjo5MDh9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjI3MSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDc1MjQwNjQ2NDAsImJ5dGVzIjo2NCwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjo0NDM1NTYyOTMsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzk0LCJ0eXBlIjoxLCJzZW5kIjpmYWxzZSwic3RhdHVzIjowLCJvYmplY3QiOjMyNTk3NDM3MzN9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjI3MiwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDc1MjQwNjc5NjMsImJ5dGVzIjo2NCwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjMyNTk3NDM3MzMsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzk0LCJ0eXBlIjoxLCJzZW5kIjp0cnVlLCJzdGF0dXMiOjAsIm9iamVjdCI6MzI1OTc0MzczM30KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MjczLCJndWVzdE1vbm90b25pY05zIjo4NTI0NzUyNDM3ODgyNSwiYnl0ZXMiOjgwLCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozOTUsInR5cGUiOjQsInNlbmQiOmZhbHNlLCJvYmplY3RQYXRoIjoibmV0d29yay5pbnRlcmZhY2UubG9vcGJhY2sifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoyNzQsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ3NTI0NDA3OTc1LCJieXRlcyI6Mzc2LCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozOTUsInR5cGUiOjIsInNlbmQiOnRydWUsIm9iamVjdCI6MTMxMzU4Mzg5NCwib2JqZWN0UGF0aCI6Im5ldHdvcmsuaW50ZXJmYWNlLmxvb3BiYWNrIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6Mjc1LCJndWVzdE1vbm90b25pY05zIjo4NTI0NzUyNDQxMjYxMCwiYnl0ZXMiOjU2LCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozOTUsInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6Mjc2LCJndWVzdE1vbm90b25pY05zIjo4NTI0NzUyNDQxNjMyNiwiYnl0ZXMiOjcyLCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MTMxMzU4Mzg5NCwibWVzc2FnZVNlcXVlbmNlIjozOTYsInR5cGUiOjUsInNlbmQiOmZhbHNlLCJvYmplY3QiOjEzMTM1ODM4OTQsIm1ldGhvZCI6InN0YXR1cyIsInBheWxvYWRCeXRlcyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6Mjc3LCJndWVzdE1vbm90b25pY05zIjo4NTI0NzUyNDQyMDc4MSwiYnl0ZXMiOjk2LCJjbGllbnQiOjQyMjAxMDQxNzEsInBlZXIiOjQ0MzU1NjI5MywibWVzc2FnZVNlcXVlbmNlIjozOTYsInR5cGUiOjUsInNlbmQiOnRydWUsIm9iamVjdCI6MTMxMzU4Mzg5NCwibWV0aG9kIjoic3RhdHVzIiwicGF5bG9hZEJ5dGVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoyNzgsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ3NTI0NDYwMzU4LCJieXRlcyI6Njg4LCJjbGllbnQiOjQyMjAxMDQxNzEsInBlZXIiOjQ0MzU1NjI5MywibWVzc2FnZVNlcXVlbmNlIjozOTYsInR5cGUiOjIsInNlbmQiOmZhbHNlLCJvYmplY3QiOjEzMTM1ODM4OTQsInBheWxvYWRCeXRlcyI6NjI4fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoyNzksImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ3NTI0NDY0NDIxLCJieXRlcyI6Njg4LCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MTMxMzU4Mzg5NCwibWVzc2FnZVNlcXVlbmNlIjozOTYsInR5cGUiOjIsInNlbmQiOnRydWUsIm9iamVjdCI6MTMxMzU4Mzg5NCwicGF5bG9hZEJ5dGVzIjo2Mjh9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjI4MCwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDc1MjQ0Njc3NTksImJ5dGVzIjo2NCwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjo0NDM1NTYyOTMsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzk2LCJ0eXBlIjoxLCJzZW5kIjpmYWxzZSwic3RhdHVzIjowLCJvYmplY3QiOjEzMTM1ODM4OTR9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjI4MSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDc1MjQ0NzEwMDQsImJ5dGVzIjo2NCwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjEzMTM1ODM4OTQsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzk2LCJ0eXBlIjoxLCJzZW5kIjp0cnVlLCJzdGF0dXMiOjAsIm9iamVjdCI6MTMxMzU4Mzg5NH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MjgyLCJndWVzdE1vbm90b25pY05zIjo4NTI0ODE2MDI0NTcyNywiYnl0ZXMiOjYwLCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzg4LCJ0eXBlIjo0LCJzZW5kIjpmYWxzZSwib2JqZWN0UGF0aCI6Im5ldHdvcmsifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoyODMsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ4MTYwMjYxMDg4LCJieXRlcyI6MzI4LCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzg4LCJ0eXBlIjoyLCJzZW5kIjp0cnVlLCJvYmplY3QiOjE0MTAzNjc0NjMsIm9iamVjdFBhdGgiOiJuZXR3b3JrIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6Mjg0LCJndWVzdE1vbm90b25pY05zIjo4NTI0ODE2MDI4MzA4OCwiYnl0ZXMiOjU2LCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzg4LCJ0eXBlIjoxLCJzZW5kIjp0cnVlLCJzdGF0dXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjI4NSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDgxNjA0MjEwNTUsImJ5dGVzIjo3NiwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM4OSwidHlwZSI6NCwic2VuZCI6ZmFsc2UsIm9iamVjdFBhdGgiOiJuZXR3b3JrLmludGVyZmFjZS5sYW4ifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoyODYsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ4MTYwNDMwMTIzLCJieXRlcyI6MzcyLCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzg5LCJ0eXBlIjoyLCJzZW5kIjp0cnVlLCJvYmplY3QiOjMyNTk3NDM3MzMsIm9iamVjdFBhdGgiOiJuZXR3b3JrLmludGVyZmFjZS5sYW4ifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoyODcsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ4MTYwNDM0OTI2LCJieXRlcyI6NTYsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozODksInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6Mjg4LCJndWVzdE1vbm90b25pY05zIjo4NTI0ODE2MDQzODU1OSwiYnl0ZXMiOjcyLCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjMyNTk3NDM3MzMsIm1lc3NhZ2VTZXF1ZW5jZSI6MzkwLCJ0eXBlIjo1LCJzZW5kIjpmYWxzZSwib2JqZWN0IjozMjU5NzQzNzMzLCJtZXRob2QiOiJzdGF0dXMiLCJwYXlsb2FkQnl0ZXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjI4OSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDgxNjA1MDEyMTYsImJ5dGVzIjo5NiwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjoxMzE4MTAwOTQ5LCJtZXNzYWdlU2VxdWVuY2UiOjM5MCwidHlwZSI6NSwic2VuZCI6dHJ1ZSwib2JqZWN0IjozMjU5NzQzNzMzLCJtZXRob2QiOiJzdGF0dXMiLCJwYXlsb2FkQnl0ZXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjI5MCwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDgxNjA1MDU3MzUsImJ5dGVzIjo5NjgsImNsaWVudCI6NDIyMDEwNDE3MSwicGVlciI6MTMxODEwMDk0OSwibWVzc2FnZVNlcXVlbmNlIjozOTAsInR5cGUiOjIsInNlbmQiOmZhbHNlLCJvYmplY3QiOjMyNTk3NDM3MzMsInBheWxvYWRCeXRlcyI6OTA4fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoyOTEsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ4MTYwNTE0Njk4LCJieXRlcyI6OTY4LCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjMyNTk3NDM3MzMsIm1lc3NhZ2VTZXF1ZW5jZSI6MzkwLCJ0eXBlIjoyLCJzZW5kIjp0cnVlLCJvYmplY3QiOjMyNTk3NDM3MzMsInBheWxvYWRCeXRlcyI6OTA4fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoyOTIsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ4MTYwNTE4MzA2LCJieXRlcyI6NjQsImNsaWVudCI6NDIyMDEwNDE3MSwicGVlciI6MTMxODEwMDk0OSwibWVzc2FnZVNlcXVlbmNlIjozOTAsInR5cGUiOjEsInNlbmQiOmZhbHNlLCJzdGF0dXMiOjAsIm9iamVjdCI6MzI1OTc0MzczM30KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MjkzLCJndWVzdE1vbm90b25pY05zIjo4NTI0ODE2MDUyMTczNCwiYnl0ZXMiOjY0LCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjMyNTk3NDM3MzMsIm1lc3NhZ2VTZXF1ZW5jZSI6MzkwLCJ0eXBlIjoxLCJzZW5kIjp0cnVlLCJzdGF0dXMiOjAsIm9iamVjdCI6MzI1OTc0MzczM30KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6Mjk0LCJndWVzdE1vbm90b25pY05zIjo4NTI0ODE2MDYzNzYwNywiYnl0ZXMiOjgwLCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6MzkxLCJ0eXBlIjo0LCJzZW5kIjpmYWxzZSwib2JqZWN0UGF0aCI6Im5ldHdvcmsuaW50ZXJmYWNlLmxvb3BiYWNrIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6Mjk1LCJndWVzdE1vbm90b25pY05zIjo4NTI0ODE2MDY0NTc1MCwiYnl0ZXMiOjM3NiwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM5MSwidHlwZSI6Miwic2VuZCI6dHJ1ZSwib2JqZWN0IjoxMzEzNTgzODk0LCJvYmplY3RQYXRoIjoibmV0d29yay5pbnRlcmZhY2UubG9vcGJhY2sifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjoyOTYsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ4MTYwNjQ5Mzk2LCJieXRlcyI6NTYsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozOTEsInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6Mjk3LCJndWVzdE1vbm90b25pY05zIjo4NTI0ODE2MDY5NDYwOCwiYnl0ZXMiOjcyLCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjEzMTM1ODM4OTQsIm1lc3NhZ2VTZXF1ZW5jZSI6MzkyLCJ0eXBlIjo1LCJzZW5kIjpmYWxzZSwib2JqZWN0IjoxMzEzNTgzODk0LCJtZXRob2QiOiJzdGF0dXMiLCJwYXlsb2FkQnl0ZXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjI5OCwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDgxNjA4MzM0MzAsImJ5dGVzIjo5NiwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjoxMzE4MTAwOTQ5LCJtZXNzYWdlU2VxdWVuY2UiOjM5MiwidHlwZSI6NSwic2VuZCI6dHJ1ZSwib2JqZWN0IjoxMzEzNTgzODk0LCJtZXRob2QiOiJzdGF0dXMiLCJwYXlsb2FkQnl0ZXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjI5OSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDgxNjA4NTIzOTIsImJ5dGVzIjo2ODgsImNsaWVudCI6NDIyMDEwNDE3MSwicGVlciI6MTMxODEwMDk0OSwibWVzc2FnZVNlcXVlbmNlIjozOTIsInR5cGUiOjIsInNlbmQiOmZhbHNlLCJvYmplY3QiOjEzMTM1ODM4OTQsInBheWxvYWRCeXRlcyI6NjI4fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozMDAsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ4MTYwODU2NjM4LCJieXRlcyI6Njg4LCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjEzMTM1ODM4OTQsIm1lc3NhZ2VTZXF1ZW5jZSI6MzkyLCJ0eXBlIjoyLCJzZW5kIjp0cnVlLCJvYmplY3QiOjEzMTM1ODM4OTQsInBheWxvYWRCeXRlcyI6NjI4fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozMDEsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ4MTYwODYwMDkxLCJieXRlcyI6NjQsImNsaWVudCI6NDIyMDEwNDE3MSwicGVlciI6MTMxODEwMDk0OSwibWVzc2FnZVNlcXVlbmNlIjozOTIsInR5cGUiOjEsInNlbmQiOmZhbHNlLCJzdGF0dXMiOjAsIm9iamVjdCI6MTMxMzU4Mzg5NH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MzAyLCJndWVzdE1vbm90b25pY05zIjo4NTI0ODE2MDg2MzUzOCwiYnl0ZXMiOjY0LCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjEzMTM1ODM4OTQsIm1lc3NhZ2VTZXF1ZW5jZSI6MzkyLCJ0eXBlIjoxLCJzZW5kIjp0cnVlLCJzdGF0dXMiOjAsIm9iamVjdCI6MTMxMzU4Mzg5NH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MzAzLCJndWVzdE1vbm90b25pY05zIjo4NTI0ODI0MzcwMDg4NSwiYnl0ZXMiOjYwLCJjbGllbnQiOjQxODY1MTIzOTksInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6OTAsInR5cGUiOjQsInNlbmQiOmZhbHNlLCJvYmplY3RQYXRoIjoibmV0d29yayJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjMwNCwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDgyNDM3MTI1MjksImJ5dGVzIjozMjgsImNsaWVudCI6NDE4NjUxMjM5OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjo5MCwidHlwZSI6Miwic2VuZCI6dHJ1ZSwib2JqZWN0IjoxNDEwMzY3NDYzLCJvYmplY3RQYXRoIjoibmV0d29yayJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjMwNSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDgyNDM3MTc2MzgsImJ5dGVzIjo1NiwiY2xpZW50Ijo0MTg2NTEyMzk5LCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjkwLCJ0eXBlIjoxLCJzZW5kIjp0cnVlLCJzdGF0dXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjMwNiwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDg1MjUxMzU5NDcsImJ5dGVzIjo2MCwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzk3LCJ0eXBlIjo0LCJzZW5kIjpmYWxzZSwib2JqZWN0UGF0aCI6Im5ldHdvcmsifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozMDcsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ4NTI1MTQ5NjY4LCJieXRlcyI6MzI4LCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozOTcsInR5cGUiOjIsInNlbmQiOnRydWUsIm9iamVjdCI6MTQxMDM2NzQ2Mywib2JqZWN0UGF0aCI6Im5ldHdvcmsifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozMDgsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ4NTI1MTU0NzA2LCJieXRlcyI6NTYsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM5NywidHlwZSI6MSwic2VuZCI6dHJ1ZSwic3RhdHVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozMDksImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ4NTI1MjQ2Mjc4LCJieXRlcyI6NzYsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM5OCwidHlwZSI6NCwic2VuZCI6ZmFsc2UsIm9iamVjdFBhdGgiOiJuZXR3b3JrLmludGVyZmFjZS5sYW4ifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozMTAsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ4NTI1MjUxMzI4LCJieXRlcyI6MzcyLCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozOTgsInR5cGUiOjIsInNlbmQiOnRydWUsIm9iamVjdCI6MzI1OTc0MzczMywib2JqZWN0UGF0aCI6Im5ldHdvcmsuaW50ZXJmYWNlLmxhbiJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjMxMSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDg1MjUyNTU2NTEsImJ5dGVzIjo1NiwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzk4LCJ0eXBlIjoxLCJzZW5kIjp0cnVlLCJzdGF0dXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjMxMiwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDg1MjUyNTkxMzksImJ5dGVzIjo3MiwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjMyNTk3NDM3MzMsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzk5LCJ0eXBlIjo1LCJzZW5kIjpmYWxzZSwib2JqZWN0IjozMjU5NzQzNzMzLCJtZXRob2QiOiJzdGF0dXMiLCJwYXlsb2FkQnl0ZXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjMxMywiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDg1MjUyNjMxODUsImJ5dGVzIjo5NiwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjo0NDM1NTYyOTMsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzk5LCJ0eXBlIjo1LCJzZW5kIjp0cnVlLCJvYmplY3QiOjMyNTk3NDM3MzMsIm1ldGhvZCI6InN0YXR1cyIsInBheWxvYWRCeXRlcyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MzE0LCJndWVzdE1vbm90b25pY05zIjo4NTI0ODUyNTI2NzAxMCwiYnl0ZXMiOjk2OCwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjo0NDM1NTYyOTMsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzk5LCJ0eXBlIjoyLCJzZW5kIjpmYWxzZSwib2JqZWN0IjozMjU5NzQzNzMzLCJwYXlsb2FkQnl0ZXMiOjkwOH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MzE1LCJndWVzdE1vbm90b25pY05zIjo4NTI0ODUyNTI3MDUxOSwiYnl0ZXMiOjk2OCwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjMyNTk3NDM3MzMsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzk5LCJ0eXBlIjoyLCJzZW5kIjp0cnVlLCJvYmplY3QiOjMyNTk3NDM3MzMsInBheWxvYWRCeXRlcyI6OTA4fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozMTYsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ4NTI1MjczODEzLCJieXRlcyI6NjQsImNsaWVudCI6NDIyMDEwNDE3MSwicGVlciI6NDQzNTU2MjkzLCJtZXNzYWdlU2VxdWVuY2UiOjM5OSwidHlwZSI6MSwic2VuZCI6ZmFsc2UsInN0YXR1cyI6MCwib2JqZWN0IjozMjU5NzQzNzMzfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozMTcsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ4NTI1Mjc3MDkyLCJieXRlcyI6NjQsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjozMjU5NzQzNzMzLCJtZXNzYWdlU2VxdWVuY2UiOjM5OSwidHlwZSI6MSwic2VuZCI6dHJ1ZSwic3RhdHVzIjowLCJvYmplY3QiOjMyNTk3NDM3MzN9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjMxOCwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDg1MjUyODA1NzksImJ5dGVzIjo4MCwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6NDAwLCJ0eXBlIjo0LCJzZW5kIjpmYWxzZSwib2JqZWN0UGF0aCI6Im5ldHdvcmsuaW50ZXJmYWNlLmxvb3BiYWNrIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MzE5LCJndWVzdE1vbm90b25pY05zIjo4NTI0ODUyNTI4Mzk1NSwiYnl0ZXMiOjM3NiwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6NDAwLCJ0eXBlIjoyLCJzZW5kIjp0cnVlLCJvYmplY3QiOjEzMTM1ODM4OTQsIm9iamVjdFBhdGgiOiJuZXR3b3JrLmludGVyZmFjZS5sb29wYmFjayJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjMyMCwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDg1MjUyODc2NTMsImJ5dGVzIjo1NiwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6NDAwLCJ0eXBlIjoxLCJzZW5kIjp0cnVlLCJzdGF0dXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjMyMSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDg1MjUyOTA5NDcsImJ5dGVzIjo3MiwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjEzMTM1ODM4OTQsIm1lc3NhZ2VTZXF1ZW5jZSI6NDAxLCJ0eXBlIjo1LCJzZW5kIjpmYWxzZSwib2JqZWN0IjoxMzEzNTgzODk0LCJtZXRob2QiOiJzdGF0dXMiLCJwYXlsb2FkQnl0ZXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjMyMiwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDg1MjUyOTQzNzgsImJ5dGVzIjo5NiwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjo0NDM1NTYyOTMsIm1lc3NhZ2VTZXF1ZW5jZSI6NDAxLCJ0eXBlIjo1LCJzZW5kIjp0cnVlLCJvYmplY3QiOjEzMTM1ODM4OTQsIm1ldGhvZCI6InN0YXR1cyIsInBheWxvYWRCeXRlcyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MzIzLCJndWVzdE1vbm90b25pY05zIjo4NTI0ODUyNTI5ODAzNCwiYnl0ZXMiOjY4OCwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjo0NDM1NTYyOTMsIm1lc3NhZ2VTZXF1ZW5jZSI6NDAxLCJ0eXBlIjoyLCJzZW5kIjpmYWxzZSwib2JqZWN0IjoxMzEzNTgzODk0LCJwYXlsb2FkQnl0ZXMiOjYyOH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MzI0LCJndWVzdE1vbm90b25pY05zIjo4NTI0ODUyNTMwMTgzMiwiYnl0ZXMiOjY4OCwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjEzMTM1ODM4OTQsIm1lc3NhZ2VTZXF1ZW5jZSI6NDAxLCJ0eXBlIjoyLCJzZW5kIjp0cnVlLCJvYmplY3QiOjEzMTM1ODM4OTQsInBheWxvYWRCeXRlcyI6NjI4fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozMjUsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ4NTI1MzA1MjQ1LCJieXRlcyI6NjQsImNsaWVudCI6NDIyMDEwNDE3MSwicGVlciI6NDQzNTU2MjkzLCJtZXNzYWdlU2VxdWVuY2UiOjQwMSwidHlwZSI6MSwic2VuZCI6ZmFsc2UsInN0YXR1cyI6MCwib2JqZWN0IjoxMzEzNTgzODk0fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozMjYsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ4NTI1MzA4NjE3LCJieXRlcyI6NjQsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjoxMzEzNTgzODk0LCJtZXNzYWdlU2VxdWVuY2UiOjQwMSwidHlwZSI6MSwic2VuZCI6dHJ1ZSwic3RhdHVzIjowLCJvYmplY3QiOjEzMTM1ODM4OTR9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjMyNywiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDkxNjA5Mzg5NDksImJ5dGVzIjo2MCwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM5MywidHlwZSI6NCwic2VuZCI6ZmFsc2UsIm9iamVjdFBhdGgiOiJuZXR3b3JrIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MzI4LCJndWVzdE1vbm90b25pY05zIjo4NTI0OTE2MDk3NTEwMiwiYnl0ZXMiOjMyOCwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM5MywidHlwZSI6Miwic2VuZCI6dHJ1ZSwib2JqZWN0IjoxNDEwMzY3NDYzLCJvYmplY3RQYXRoIjoibmV0d29yayJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjMyOSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDkxNjA5ODkxMjIsImJ5dGVzIjo1NiwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM5MywidHlwZSI6MSwic2VuZCI6dHJ1ZSwic3RhdHVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozMzAsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ5MTYxMTcwNjk3LCJieXRlcyI6NzYsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozOTQsInR5cGUiOjQsInNlbmQiOmZhbHNlLCJvYmplY3RQYXRoIjoibmV0d29yay5pbnRlcmZhY2UubGFuIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MzMxLCJndWVzdE1vbm90b25pY05zIjo4NTI0OTE2MTE3OTUyMCwiYnl0ZXMiOjM3MiwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM5NCwidHlwZSI6Miwic2VuZCI6dHJ1ZSwib2JqZWN0IjozMjU5NzQzNzMzLCJvYmplY3RQYXRoIjoibmV0d29yay5pbnRlcmZhY2UubGFuIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MzMyLCJndWVzdE1vbm90b25pY05zIjo4NTI0OTE2MTE4NDI3MSwiYnl0ZXMiOjU2LCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzk0LCJ0eXBlIjoxLCJzZW5kIjp0cnVlLCJzdGF0dXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjMzMywiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDkxNjEyMTczNTAsImJ5dGVzIjo3MiwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjozMjU5NzQzNzMzLCJtZXNzYWdlU2VxdWVuY2UiOjM5NSwidHlwZSI6NSwic2VuZCI6ZmFsc2UsIm9iamVjdCI6MzI1OTc0MzczMywibWV0aG9kIjoic3RhdHVzIiwicGF5bG9hZEJ5dGVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozMzQsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ5MTYxMjIxMjc3LCJieXRlcyI6OTYsImNsaWVudCI6NDIyMDEwNDE3MSwicGVlciI6MTMxODEwMDk0OSwibWVzc2FnZVNlcXVlbmNlIjozOTUsInR5cGUiOjUsInNlbmQiOnRydWUsIm9iamVjdCI6MzI1OTc0MzczMywibWV0aG9kIjoic3RhdHVzIiwicGF5bG9hZEJ5dGVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozMzUsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ5MTYxMzI2NzkxLCJieXRlcyI6OTY4LCJjbGllbnQiOjQyMjAxMDQxNzEsInBlZXIiOjEzMTgxMDA5NDksIm1lc3NhZ2VTZXF1ZW5jZSI6Mzk1LCJ0eXBlIjoyLCJzZW5kIjpmYWxzZSwib2JqZWN0IjozMjU5NzQzNzMzLCJwYXlsb2FkQnl0ZXMiOjkwOH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MzM2LCJndWVzdE1vbm90b25pY05zIjo4NTI0OTE2MTMzMjM1NiwiYnl0ZXMiOjk2OCwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjozMjU5NzQzNzMzLCJtZXNzYWdlU2VxdWVuY2UiOjM5NSwidHlwZSI6Miwic2VuZCI6dHJ1ZSwib2JqZWN0IjozMjU5NzQzNzMzLCJwYXlsb2FkQnl0ZXMiOjkwOH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MzM3LCJndWVzdE1vbm90b25pY05zIjo4NTI0OTE2MTMzNjI5NCwiYnl0ZXMiOjY0LCJjbGllbnQiOjQyMjAxMDQxNzEsInBlZXIiOjEzMTgxMDA5NDksIm1lc3NhZ2VTZXF1ZW5jZSI6Mzk1LCJ0eXBlIjoxLCJzZW5kIjpmYWxzZSwic3RhdHVzIjowLCJvYmplY3QiOjMyNTk3NDM3MzN9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjMzOCwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDkxNjEzMzk4MzAsImJ5dGVzIjo2NCwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjozMjU5NzQzNzMzLCJtZXNzYWdlU2VxdWVuY2UiOjM5NSwidHlwZSI6MSwic2VuZCI6dHJ1ZSwic3RhdHVzIjowLCJvYmplY3QiOjMyNTk3NDM3MzN9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjMzOSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDkxNjE0NTMxNzIsImJ5dGVzIjo4MCwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM5NiwidHlwZSI6NCwic2VuZCI6ZmFsc2UsIm9iamVjdFBhdGgiOiJuZXR3b3JrLmludGVyZmFjZS5sb29wYmFjayJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjM0MCwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDkxNjE0NjAzMjgsImJ5dGVzIjozNzYsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozOTYsInR5cGUiOjIsInNlbmQiOnRydWUsIm9iamVjdCI6MTMxMzU4Mzg5NCwib2JqZWN0UGF0aCI6Im5ldHdvcmsuaW50ZXJmYWNlLmxvb3BiYWNrIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MzQxLCJndWVzdE1vbm90b25pY05zIjo4NTI0OTE2MTQ2NDUzOSwiYnl0ZXMiOjU2LCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzk2LCJ0eXBlIjoxLCJzZW5kIjp0cnVlLCJzdGF0dXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjM0MiwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDkxNjE1MDI5OTAsImJ5dGVzIjo3MiwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjoxMzEzNTgzODk0LCJtZXNzYWdlU2VxdWVuY2UiOjM5NywidHlwZSI6NSwic2VuZCI6ZmFsc2UsIm9iamVjdCI6MTMxMzU4Mzg5NCwibWV0aG9kIjoic3RhdHVzIiwicGF5bG9hZEJ5dGVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozNDMsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ5MTYxNTA4MTkxLCJieXRlcyI6OTYsImNsaWVudCI6NDIyMDEwNDE3MSwicGVlciI6MTMxODEwMDk0OSwibWVzc2FnZVNlcXVlbmNlIjozOTcsInR5cGUiOjUsInNlbmQiOnRydWUsIm9iamVjdCI6MTMxMzU4Mzg5NCwibWV0aG9kIjoic3RhdHVzIiwicGF5bG9hZEJ5dGVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozNDQsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ5MTYxNTEyMjcyLCJieXRlcyI6Njg4LCJjbGllbnQiOjQyMjAxMDQxNzEsInBlZXIiOjEzMTgxMDA5NDksIm1lc3NhZ2VTZXF1ZW5jZSI6Mzk3LCJ0eXBlIjoyLCJzZW5kIjpmYWxzZSwib2JqZWN0IjoxMzEzNTgzODk0LCJwYXlsb2FkQnl0ZXMiOjYyOH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MzQ1LCJndWVzdE1vbm90b25pY05zIjo4NTI0OTE2MTUzNDM4NiwiYnl0ZXMiOjY4OCwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjoxMzEzNTgzODk0LCJtZXNzYWdlU2VxdWVuY2UiOjM5NywidHlwZSI6Miwic2VuZCI6dHJ1ZSwib2JqZWN0IjoxMzEzNTgzODk0LCJwYXlsb2FkQnl0ZXMiOjYyOH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MzQ2LCJndWVzdE1vbm90b25pY05zIjo4NTI0OTE2MTUzNzg4NSwiYnl0ZXMiOjY0LCJjbGllbnQiOjQyMjAxMDQxNzEsInBlZXIiOjEzMTgxMDA5NDksIm1lc3NhZ2VTZXF1ZW5jZSI6Mzk3LCJ0eXBlIjoxLCJzZW5kIjpmYWxzZSwic3RhdHVzIjowLCJvYmplY3QiOjEzMTM1ODM4OTR9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjM0NywiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDkxNjE1NDEzOTcsImJ5dGVzIjo2NCwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjoxMzEzNTgzODk0LCJtZXNzYWdlU2VxdWVuY2UiOjM5NywidHlwZSI6MSwic2VuZCI6dHJ1ZSwic3RhdHVzIjowLCJvYmplY3QiOjEzMTM1ODM4OTR9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjM0OCwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDkyNDM0NTMyMjEsImJ5dGVzIjo2MCwiY2xpZW50Ijo0MTg2NTEyMzk5LCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjkxLCJ0eXBlIjo0LCJzZW5kIjpmYWxzZSwib2JqZWN0UGF0aCI6Im5ldHdvcmsifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozNDksImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ5MjQzNDY4MTYzLCJieXRlcyI6MzI4LCJjbGllbnQiOjQxODY1MTIzOTksInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6OTEsInR5cGUiOjIsInNlbmQiOnRydWUsIm9iamVjdCI6MTQxMDM2NzQ2Mywib2JqZWN0UGF0aCI6Im5ldHdvcmsifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozNTAsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ5MjQzNDczODk5LCJieXRlcyI6NTYsImNsaWVudCI6NDE4NjUxMjM5OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjo5MSwidHlwZSI6MSwic2VuZCI6dHJ1ZSwic3RhdHVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozNTEsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ5NTI1MjcwNDQ3LCJieXRlcyI6NjAsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjQwMiwidHlwZSI6NCwic2VuZCI6ZmFsc2UsIm9iamVjdFBhdGgiOiJuZXR3b3JrIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MzUyLCJndWVzdE1vbm90b25pY05zIjo4NTI0OTUyNTI4Mzk1OCwiYnl0ZXMiOjMyOCwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6NDAyLCJ0eXBlIjoyLCJzZW5kIjp0cnVlLCJvYmplY3QiOjE0MTAzNjc0NjMsIm9iamVjdFBhdGgiOiJuZXR3b3JrIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MzUzLCJndWVzdE1vbm90b25pY05zIjo4NTI0OTUyNTI4OTAwMiwiYnl0ZXMiOjU2LCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjo0MDIsInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MzU0LCJndWVzdE1vbm90b25pY05zIjo4NTI0OTUyNTM2MTc2NCwiYnl0ZXMiOjc2LCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjo0MDMsInR5cGUiOjQsInNlbmQiOmZhbHNlLCJvYmplY3RQYXRoIjoibmV0d29yay5pbnRlcmZhY2UubGFuIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MzU1LCJndWVzdE1vbm90b25pY05zIjo4NTI0OTUyNTM2NjYwMSwiYnl0ZXMiOjM3MiwiY2xpZW50Ijo0NDM1NTYyOTMsInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6NDAzLCJ0eXBlIjoyLCJzZW5kIjp0cnVlLCJvYmplY3QiOjMyNTk3NDM3MzMsIm9iamVjdFBhdGgiOiJuZXR3b3JrLmludGVyZmFjZS5sYW4ifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozNTYsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ5NTI1MzcwNjg0LCJieXRlcyI6NTYsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjQwMywidHlwZSI6MSwic2VuZCI6dHJ1ZSwic3RhdHVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozNTcsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ5NTI1Mzc0MDA2LCJieXRlcyI6NzIsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjozMjU5NzQzNzMzLCJtZXNzYWdlU2VxdWVuY2UiOjQwNCwidHlwZSI6NSwic2VuZCI6ZmFsc2UsIm9iamVjdCI6MzI1OTc0MzczMywibWV0aG9kIjoic3RhdHVzIiwicGF5bG9hZEJ5dGVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozNTgsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ5NTI1Mzc3ODQ1LCJieXRlcyI6OTYsImNsaWVudCI6NDIyMDEwNDE3MSwicGVlciI6NDQzNTU2MjkzLCJtZXNzYWdlU2VxdWVuY2UiOjQwNCwidHlwZSI6NSwic2VuZCI6dHJ1ZSwib2JqZWN0IjozMjU5NzQzNzMzLCJtZXRob2QiOiJzdGF0dXMiLCJwYXlsb2FkQnl0ZXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjM1OSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDk1MjUzODE5NzQsImJ5dGVzIjo5NjgsImNsaWVudCI6NDIyMDEwNDE3MSwicGVlciI6NDQzNTU2MjkzLCJtZXNzYWdlU2VxdWVuY2UiOjQwNCwidHlwZSI6Miwic2VuZCI6ZmFsc2UsIm9iamVjdCI6MzI1OTc0MzczMywicGF5bG9hZEJ5dGVzIjo5MDh9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjM2MCwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDk1MjUzODU1MDksImJ5dGVzIjo5NjgsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjozMjU5NzQzNzMzLCJtZXNzYWdlU2VxdWVuY2UiOjQwNCwidHlwZSI6Miwic2VuZCI6dHJ1ZSwib2JqZWN0IjozMjU5NzQzNzMzLCJwYXlsb2FkQnl0ZXMiOjkwOH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MzYxLCJndWVzdE1vbm90b25pY05zIjo4NTI0OTUyNTM4ODc0NSwiYnl0ZXMiOjY0LCJjbGllbnQiOjQyMjAxMDQxNzEsInBlZXIiOjQ0MzU1NjI5MywibWVzc2FnZVNlcXVlbmNlIjo0MDQsInR5cGUiOjEsInNlbmQiOmZhbHNlLCJzdGF0dXMiOjAsIm9iamVjdCI6MzI1OTc0MzczM30KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MzYyLCJndWVzdE1vbm90b25pY05zIjo4NTI0OTUyNTM5MjAzNiwiYnl0ZXMiOjY0LCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MzI1OTc0MzczMywibWVzc2FnZVNlcXVlbmNlIjo0MDQsInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MCwib2JqZWN0IjozMjU5NzQzNzMzfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozNjMsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ5NTI1NDEwNDAxLCJieXRlcyI6ODAsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjQwNSwidHlwZSI6NCwic2VuZCI6ZmFsc2UsIm9iamVjdFBhdGgiOiJuZXR3b3JrLmludGVyZmFjZS5sb29wYmFjayJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjM2NCwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDk1MjU0NTg5MTIsImJ5dGVzIjozNzYsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjQwNSwidHlwZSI6Miwic2VuZCI6dHJ1ZSwib2JqZWN0IjoxMzEzNTgzODk0LCJvYmplY3RQYXRoIjoibmV0d29yay5pbnRlcmZhY2UubG9vcGJhY2sifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozNjUsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ5NTI1NDc1NDg2LCJieXRlcyI6NTYsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjQwNSwidHlwZSI6MSwic2VuZCI6dHJ1ZSwic3RhdHVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozNjYsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ5NTI1NTEzMzA3LCJieXRlcyI6NzIsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjoxMzEzNTgzODk0LCJtZXNzYWdlU2VxdWVuY2UiOjQwNiwidHlwZSI6NSwic2VuZCI6ZmFsc2UsIm9iamVjdCI6MTMxMzU4Mzg5NCwibWV0aG9kIjoic3RhdHVzIiwicGF5bG9hZEJ5dGVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozNjcsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjQ5NTI1NTE4NDkwLCJieXRlcyI6OTYsImNsaWVudCI6NDIyMDEwNDE3MSwicGVlciI6NDQzNTU2MjkzLCJtZXNzYWdlU2VxdWVuY2UiOjQwNiwidHlwZSI6NSwic2VuZCI6dHJ1ZSwib2JqZWN0IjoxMzEzNTgzODk0LCJtZXRob2QiOiJzdGF0dXMiLCJwYXlsb2FkQnl0ZXMiOjB9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjM2OCwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDk1MjU1MjIzNDQsImJ5dGVzIjo2ODgsImNsaWVudCI6NDIyMDEwNDE3MSwicGVlciI6NDQzNTU2MjkzLCJtZXNzYWdlU2VxdWVuY2UiOjQwNiwidHlwZSI6Miwic2VuZCI6ZmFsc2UsIm9iamVjdCI6MTMxMzU4Mzg5NCwicGF5bG9hZEJ5dGVzIjo2Mjh9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjM2OSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNDk1MjU1MjU4MDMsImJ5dGVzIjo2ODgsImNsaWVudCI6NDQzNTU2MjkzLCJwZWVyIjoxMzEzNTgzODk0LCJtZXNzYWdlU2VxdWVuY2UiOjQwNiwidHlwZSI6Miwic2VuZCI6dHJ1ZSwib2JqZWN0IjoxMzEzNTgzODk0LCJwYXlsb2FkQnl0ZXMiOjYyOH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MzcwLCJndWVzdE1vbm90b25pY05zIjo4NTI0OTUyNTUyOTI5MywiYnl0ZXMiOjY0LCJjbGllbnQiOjQyMjAxMDQxNzEsInBlZXIiOjQ0MzU1NjI5MywibWVzc2FnZVNlcXVlbmNlIjo0MDYsInR5cGUiOjEsInNlbmQiOmZhbHNlLCJzdGF0dXMiOjAsIm9iamVjdCI6MTMxMzU4Mzg5NH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MzcxLCJndWVzdE1vbm90b25pY05zIjo4NTI0OTUyNTUzMjY2MCwiYnl0ZXMiOjY0LCJjbGllbnQiOjQ0MzU1NjI5MywicGVlciI6MTMxMzU4Mzg5NCwibWVzc2FnZVNlcXVlbmNlIjo0MDYsInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MCwib2JqZWN0IjoxMzEzNTgzODk0fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozNzIsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjUwMTYxNTgzMTUxLCJieXRlcyI6NjAsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozOTgsInR5cGUiOjQsInNlbmQiOmZhbHNlLCJvYmplY3RQYXRoIjoibmV0d29yayJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjM3MywiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNTAxNjE2NTM0MDEsImJ5dGVzIjozMjgsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozOTgsInR5cGUiOjIsInNlbmQiOnRydWUsIm9iamVjdCI6MTQxMDM2NzQ2Mywib2JqZWN0UGF0aCI6Im5ldHdvcmsifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozNzQsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjUwMTYxNjYxODk5LCJieXRlcyI6NTYsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozOTgsInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6Mzc1LCJndWVzdE1vbm90b25pY05zIjo4NTI1MDE2MjA2NjQ0NCwiYnl0ZXMiOjc2LCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6Mzk5LCJ0eXBlIjo0LCJzZW5kIjpmYWxzZSwib2JqZWN0UGF0aCI6Im5ldHdvcmsuaW50ZXJmYWNlLmxhbiJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjM3NiwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNTAxNjIwNzUxMDksImJ5dGVzIjozNzIsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjozOTksInR5cGUiOjIsInNlbmQiOnRydWUsIm9iamVjdCI6MzI1OTc0MzczMywib2JqZWN0UGF0aCI6Im5ldHdvcmsuaW50ZXJmYWNlLmxhbiJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjM3NywiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNTAxNjIwODE3NjMsImJ5dGVzIjo1NiwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjM5OSwidHlwZSI6MSwic2VuZCI6dHJ1ZSwic3RhdHVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozNzgsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjUwMTYyMDk0OTE0LCJieXRlcyI6NzIsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MzI1OTc0MzczMywibWVzc2FnZVNlcXVlbmNlIjo0MDAsInR5cGUiOjUsInNlbmQiOmZhbHNlLCJvYmplY3QiOjMyNTk3NDM3MzMsIm1ldGhvZCI6InN0YXR1cyIsInBheWxvYWRCeXRlcyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6Mzc5LCJndWVzdE1vbm90b25pY05zIjo4NTI1MDE2MjEyNjUxMywiYnl0ZXMiOjk2LCJjbGllbnQiOjQyMjAxMDQxNzEsInBlZXIiOjEzMTgxMDA5NDksIm1lc3NhZ2VTZXF1ZW5jZSI6NDAwLCJ0eXBlIjo1LCJzZW5kIjp0cnVlLCJvYmplY3QiOjMyNTk3NDM3MzMsIm1ldGhvZCI6InN0YXR1cyIsInBheWxvYWRCeXRlcyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6MzgwLCJndWVzdE1vbm90b25pY05zIjo4NTI1MDE2MjI3ODQ4MiwiYnl0ZXMiOjk2OCwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjoxMzE4MTAwOTQ5LCJtZXNzYWdlU2VxdWVuY2UiOjQwMCwidHlwZSI6Miwic2VuZCI6ZmFsc2UsIm9iamVjdCI6MzI1OTc0MzczMywicGF5bG9hZEJ5dGVzIjo5MDh9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjM4MSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNTAxNjIyOTE3MjIsImJ5dGVzIjo5NjgsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MzI1OTc0MzczMywibWVzc2FnZVNlcXVlbmNlIjo0MDAsInR5cGUiOjIsInNlbmQiOnRydWUsIm9iamVjdCI6MzI1OTc0MzczMywicGF5bG9hZEJ5dGVzIjo5MDh9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjM4MiwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNTAxNjIzMDc0MzcsImJ5dGVzIjo2NCwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjoxMzE4MTAwOTQ5LCJtZXNzYWdlU2VxdWVuY2UiOjQwMCwidHlwZSI6MSwic2VuZCI6ZmFsc2UsInN0YXR1cyI6MCwib2JqZWN0IjozMjU5NzQzNzMzfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozODMsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjUwMTYyMzExMTk3LCJieXRlcyI6NjQsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MzI1OTc0MzczMywibWVzc2FnZVNlcXVlbmNlIjo0MDAsInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MCwib2JqZWN0IjozMjU5NzQzNzMzfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozODQsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjUwMTYyNDczNTU3LCJieXRlcyI6ODAsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjo0MDEsInR5cGUiOjQsInNlbmQiOmZhbHNlLCJvYmplY3RQYXRoIjoibmV0d29yay5pbnRlcmZhY2UubG9vcGJhY2sifQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozODUsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjUwMTYyNDgzNDczLCJieXRlcyI6Mzc2LCJjbGllbnQiOjEzMTgxMDA5NDksInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6NDAxLCJ0eXBlIjoyLCJzZW5kIjp0cnVlLCJvYmplY3QiOjEzMTM1ODM4OTQsIm9iamVjdFBhdGgiOiJuZXR3b3JrLmludGVyZmFjZS5sb29wYmFjayJ9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjM4NiwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNTAxNjI0ODczNzAsImJ5dGVzIjo1NiwiY2xpZW50IjoxMzE4MTAwOTQ5LCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjQwMSwidHlwZSI6MSwic2VuZCI6dHJ1ZSwic3RhdHVzIjowfQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozODcsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjUwMTYyNTM2MzUwLCJieXRlcyI6NzIsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MTMxMzU4Mzg5NCwibWVzc2FnZVNlcXVlbmNlIjo0MDIsInR5cGUiOjUsInNlbmQiOmZhbHNlLCJvYmplY3QiOjEzMTM1ODM4OTQsIm1ldGhvZCI6InN0YXR1cyIsInBheWxvYWRCeXRlcyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6Mzg4LCJndWVzdE1vbm90b25pY05zIjo4NTI1MDE2MjU0MTM3MCwiYnl0ZXMiOjk2LCJjbGllbnQiOjQyMjAxMDQxNzEsInBlZXIiOjEzMTgxMDA5NDksIm1lc3NhZ2VTZXF1ZW5jZSI6NDAyLCJ0eXBlIjo1LCJzZW5kIjp0cnVlLCJvYmplY3QiOjEzMTM1ODM4OTQsIm1ldGhvZCI6InN0YXR1cyIsInBheWxvYWRCeXRlcyI6MH0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6Mzg5LCJndWVzdE1vbm90b25pY05zIjo4NTI1MDE2MjYxMDU4OCwiYnl0ZXMiOjY4OCwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjoxMzE4MTAwOTQ5LCJtZXNzYWdlU2VxdWVuY2UiOjQwMiwidHlwZSI6Miwic2VuZCI6ZmFsc2UsIm9iamVjdCI6MTMxMzU4Mzg5NCwicGF5bG9hZEJ5dGVzIjo2Mjh9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjM5MCwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNTAxNjI2MTc1OTUsImJ5dGVzIjo2ODgsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MTMxMzU4Mzg5NCwibWVzc2FnZVNlcXVlbmNlIjo0MDIsInR5cGUiOjIsInNlbmQiOnRydWUsIm9iamVjdCI6MTMxMzU4Mzg5NCwicGF5bG9hZEJ5dGVzIjo2Mjh9Cnsia2luZCI6ImZyYW1lIiwic2VxdWVuY2UiOjM5MSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNTAxNjI2NDkwMzQsImJ5dGVzIjo2NCwiY2xpZW50Ijo0MjIwMTA0MTcxLCJwZWVyIjoxMzE4MTAwOTQ5LCJtZXNzYWdlU2VxdWVuY2UiOjQwMiwidHlwZSI6MSwic2VuZCI6ZmFsc2UsInN0YXR1cyI6MCwib2JqZWN0IjoxMzEzNTgzODk0fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozOTIsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjUwMTYyNjUzODg3LCJieXRlcyI6NjQsImNsaWVudCI6MTMxODEwMDk0OSwicGVlciI6MTMxMzU4Mzg5NCwibWVzc2FnZVNlcXVlbmNlIjo0MDIsInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MCwib2JqZWN0IjoxMzEzNTgzODk0fQp7ImtpbmQiOiJmcmFtZSIsInNlcXVlbmNlIjozOTMsImd1ZXN0TW9ub3RvbmljTnMiOjg1MjUwMjQzNDY5NTA3LCJieXRlcyI6NjAsImNsaWVudCI6NDE4NjUxMjM5OSwicGVlciI6MCwibWVzc2FnZVNlcXVlbmNlIjo5MiwidHlwZSI6NCwic2VuZCI6ZmFsc2UsIm9iamVjdFBhdGgiOiJuZXR3b3JrIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6Mzk0LCJndWVzdE1vbm90b25pY05zIjo4NTI1MDI0MzQ4MzA2NCwiYnl0ZXMiOjMyOCwiY2xpZW50Ijo0MTg2NTEyMzk5LCJwZWVyIjowLCJtZXNzYWdlU2VxdWVuY2UiOjkyLCJ0eXBlIjoyLCJzZW5kIjp0cnVlLCJvYmplY3QiOjE0MTAzNjc0NjMsIm9iamVjdFBhdGgiOiJuZXR3b3JrIn0KeyJraW5kIjoiZnJhbWUiLCJzZXF1ZW5jZSI6Mzk1LCJndWVzdE1vbm90b25pY05zIjo4NTI1MDI0MzQ4ODI4NCwiYnl0ZXMiOjU2LCJjbGllbnQiOjQxODY1MTIzOTksInBlZXIiOjAsIm1lc3NhZ2VTZXF1ZW5jZSI6OTIsInR5cGUiOjEsInNlbmQiOnRydWUsInN0YXR1cyI6MH0KeyJraW5kIjoiZW5kIiwicmVhc29uIjoiZGVhZGxpbmUiLCJjb21wbGV0ZSI6dHJ1ZSwiZ3Vlc3RNb25vdG9uaWNOcyI6ODUyNTA1MjYxMTExMjAsImZyYW1lc09ic2VydmVkIjozOTUsImZyYW1lc1dyaXR0ZW4iOjM5NSwiYnl0ZXNPYnNlcnZlZCI6OTY2NTYsImJ5dGVzQmVmb3JlRm9vdGVyIjo3NTU3MCwiZ2FwcyI6MCwiZHVwbGljYXRlcyI6MCwid3JhcHMiOjAsIm1hbGZvcm1lZCI6MCwiZGlzY29ubmVjdGVkIjpmYWxzZX0K')
        self.assertEqual(h.sha(raw),'a17b8fa570ad51e60df166efd5d0aae79283504d7edb5d525564010966493b91')
        self.assertEqual(len(raw),75813)
        rows=[json.loads(r) for r in raw.splitlines()];window=(rows[0]['guestMonotonicNs'],rows[-1]['guestMonotonicNs'])
        frames=h.p2(raw,window);self.assertEqual(len(frames),395)
        self.assertIs(rows[-1]['complete'],True);self.assertIs(rows[-1]['disconnected'],False)
        self.assertTrue(all(type(f['send']) is bool for f in frames))
        self.assertIs(frames[50]['send'],False);self.assertIs(frames[51]['send'],True)
        # Full raw is decoded unchanged; no candidate/delivery/source grant.
        for fault in ('truncated','incomplete','disconnect','footer-count','cap','window','integer-identity'):
            broken=copy.deepcopy(rows)
            if fault=='truncated':bad=b'\n'.join(raw.splitlines()[:-1])+b'\n'
            else:
                if fault=='incomplete':broken[-1]['complete']=False
                elif fault=='disconnect':broken[-1]['disconnected']=True
                elif fault=='footer-count':broken[-1]['framesWritten']-=1
                elif fault=='cap':broken[0]['maxBytes']=4096
                elif fault=='integer-identity':broken[1]['client']=True
                bad=encode(broken)
                if fault not in ('footer-count','incomplete','disconnect'):
                    broken[-1]['bytesBeforeFooter']=len(encode(broken[:-1]));bad=encode(broken)
            with self.subTest(fault=fault),self.assertRaises(ValueError):h.p2(bad,(window[0]-1,window[1]) if fault=='window' else window)


class FiniteCliTests(unittest.TestCase):
    def files(self,root):
        f=Fixture();mapping={}
        for name,raw in f.raw.items():
            p=root/name;p.write_bytes(raw);mapping[name]=str(p)
        def convert(v):
            if type(v) is dict:
                if set(v)=={'path','bytes','sha256'}:v['path']=mapping[v['path']]
                else:
                    for x in v.values():convert(x)
            elif type(v) is list:
                for x in v:convert(x)
        convert(f.request);request=root/'request.json';request.write_bytes(encoded(f.request))
        return request,h.sha(request.read_bytes()),root/'result'

    def test_file_entrypoint_pins_closes_and_refuses_output_reuse_wrong_pin(self):
        with tempfile.TemporaryDirectory() as directory:
            request,pin,out=self.files(Path(directory));r=h.run(request,pin,out)
            self.assertTrue(r['finiteCandidateComplete']);self.assertEqual(json.loads((out/'result.json').read_bytes()),r)
            with self.assertRaises(ValueError):h.run(request,pin,out)
            with self.assertRaises(ValueError):h.run(request,'f'*64,out.with_name('bad'))

    def test_publication_raw_and_request_drift_demotes_retains_unclosed_verdict(self):
        for kind in ('request','raw'):
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as directory:
                root=Path(directory);request,pin,out=self.files(root);target=request if kind=='request' else root/'source'
                real_open=Path.open
                class Changed:
                    def __init__(self,file):self.file=file
                    def __enter__(self):return self.file.__enter__()
                    def __exit__(self,*args):
                        r=self.file.__exit__(*args)
                        with real_open(target,'ab') as f:f.write(b'!')
                        return r
                def opened(p,*args,**kwargs):
                    f=real_open(p,*args,**kwargs)
                    return Changed(f) if p==out/'result.json' and not (out/'unclosed-result.json').exists() else f
                with patch.object(Path,'open',opened):r=h.run(request,pin,out)
                self.assertFalse(r['complete']);self.assertIsNone(r['candidateDeliveryDrop']);self.assertTrue((out/'unclosed-result.json').exists())


class FullFixture(Fixture):
    """Literal full monitor traffic + real ledger; fake source-owner metadata.

    The only stub is the outer launcher receipt decoder. All source TERM,
    epoch, holder, syscall, monitor, route and receiver bytes are replayed.
    This fixture cannot grant a live metric.
    """
    def __init__(self):
        super().__init__()
        from test_notify_source_capture import term_status
        from test_notify_selected_socket import holder,send
        p=PROCESSES['netifd'];self.request['schema']=2
        self.sources=[frame(name,i)[0] for i,name in enumerate(h.actor.NAMES)]
        self.request['source']['raw']=self.put('source',b''.join(send(pid=p.pid,body=body) for body in self.sources))
        rows,receipt=term_status();rows[0].update(pid=p.pid,startTicks=p.start_ticks,mono=[10,0]);rows[1].update(mono=[17,50000000],recordingFinished=[17,0],launchedMono=[9,900000000])
        self.source_rows=rows
        def holders(closing):
            value=holder(closing=closing);value.update(bootId=BOOT,pid=p.pid,startTicks=p.start_ticks,
                identities=[[p.pid,1,p.start_ticks,[[p.pid,1,p.start_ticks]]]],
                holders=[dict(pid=p.pid,tid=p.pid,startTicks=p.start_ticks,taskStartTicks=p.start_ticks,fds=[5])],
                monoBefore=[18,0] if closing else [9,0],monoAfter=[18,1000] if closing else [9,1000])
            return value
        self.request['source']['ledger']=dict(opening=self.put('opening',encoded(holders(False))),closing=self.put('closing',encoded(holders(True))),
            status=self.put('source.status',encode(rows)),diagnostic=self.put('source.err',b''),watchdog=self.put('watchdog',b'{"directTracerReturn":-15}\n'),
            signal=self.put('signal',encoded(receipt)),transport=self.put('transport',b'bm-source-watchdog rc=0\n'),runId=RUN,nativeProfile=None)
        self.messages=[]
        for i,body in enumerate(self.sources):
            self.messages.append((body,900,0,(11+i)*10**9))
            for r in range(3):
                # Full forwarded INVOKE has subscriber OBJID, source peer and
                # exact original DATA bytes. Independent literal wire layout.
                routed=bytearray(body);routed[1]=5
                routed[16:20]=struct.pack('!I',2000+r)
                self.messages.append((bytes(routed),3000+r,1,(11+i)*10**9+1+r))
        self.full_refresh()

    def full_refresh(self):
        import notify_monitor_wire as monitor
        from test_notify_monitor_wire import envelope,frame as monitor_frame
        blobs=[];rows=[]
        for n,(body,client,send,at) in enumerate(self.messages,1):
            kind,seq,peer=body[1],int.from_bytes(body[2:4],'big'),int.from_bytes(body[4:8],'big')
            raw=envelope(sequence=n,message_sequence=seq,client=client,peer=peer,send=send,kind=kind,original=body[12:])
            blobs.append(raw);rows.append(dict(monitor.p2_projection(monitor.decode_monitor(raw)),guestMonotonicNs=at))
        prefix=[dict(kind='start',guestMonotonicNs=9*10**9,client=999,seconds=8,pid=999,maxBytes=65536),*rows]
        footer=dict(kind='end',reason='deadline',complete=True,guestMonotonicNs=17*10**9,framesObserved=len(rows),framesWritten=len(rows),bytesObserved=sum(r['bytes'] for r in rows),bytesBeforeFooter=len(encode(prefix)),gaps=0,duplicates=0,wraps=0,malformed=0,disconnected=False)
        stream=dict(boot=BOOT,pid=999,start_ticks=100,fd_table_generation=1,fd=4,socket_inode=20200,socket_epoch=1,direction='read')
        self.request['monitor']=dict(raw=self.put('monitor',encode(prefix+[footer])),binarySha256=h.P2_SHA256,
            fullInput=dict(raw=self.put('full-input',monitor_frame(b'',kind=0,sequence=0,peer=999)+b''.join(blobs)),stream=stream))

    def assess(self,load=None):
        import notify_source_capture as capture
        with patch.object(capture,'source_status',return_value=dict(sourceRows=self.source_rows)):
            return h.assess(copy.deepcopy(self.request),load or (lambda spec,cap:self.raw[spec['path']]))


def owned_source_replay_fixture(*,large_watch=False):
    """Real paired decoder input; synthetic epochs never grant live acceptance."""
    from test_notify_source_capture import source_owned_fixture
    from test_notify_source_timeout_probe import NONCE,owned_encode,fixture_streams
    from test_notify_selected_socket import holder,send,STREAM
    values,status,receipt=source_owned_fixture();f=Fixture()
    if large_watch:
        watch=next(row for row in values if isinstance(row,dict) and row.get('kind')=='watchReady')
        for role in ('self','parent'):
            original=watch[role]['status'];padding=8000-len(original.encode())-len('D201:\t\n')
            assert padding>0
            watch[role]['status']=original+'D201:\t'+'x'*padding+'\n'
            assert len(watch[role]['status'].encode())==8000
        status=owned_encode(values)
    status,transport=fixture_streams(status,marker=True)
    opening=holder();closing=holder(closing=True);closing.update(monoBefore=[108,0],monoAfter=[108,1000])
    spec=dict(opening=f.put('opening',encoded(opening)),closing=f.put('closing',encoded(closing)),status=f.put('source-status',status),
        diagnostic=f.put('diag',b''),watchdog=f.put('watch',b'{"directTracerReturn":-15}\n'),signal=f.put('sig',encoded(receipt)),
        transport=f.put('transport',transport),runId=NONCE,nativeProfile=None)
    return f,spec,send(),STREAM


class FullMonitorJoinTests(unittest.TestCase):
    def positive(self,f=None):
        result=(f or FullFixture()).assess()
        self.assertTrue(result['complete'],result['errors']);self.assertTrue(result['finiteRelationComplete'])
        self.assertEqual(result['deliveredCandidateObligations'],15);self.assertEqual(result['candidateDeliveryDrop'],0)
        self.assertIsNone(result['deliveryDrop']);self.assertFalse(result['selectedDeliveryMetricQualified'])
        self.assertFalse(result['sourceComplete']);self.assertFalse(result['exclusiveWriterQualified']);self.assertFalse(result['acceptance'])
        return result

    def test_full_prefix_fifteen_relation_and_barrier_are_candidate_only(self):
        r=self.positive();self.assertTrue(r['fullMonitorPrefixReplayed']);self.assertTrue(r['selectedSocketLedgerReplayed'])
        self.assertEqual(r['finiteSourceIngressCorrespondence']['clientIngresses'],5)
        self.assertEqual(len(r['fullMonitorMatchReceipts']),20);self.assertFalse(r['nativeProfileReplayed'])

    def test_same_projected_fields_distinct_full_data_do_not_steal_selected_route(self):
        f=FullFixture();body,_=frame(h.actor.NAMES[0],0,extra='two')
        # An unrelated client may send a projected collision; full DATA decides.
        f.messages.insert(2,(body,777,0,11*10**9+2));f.full_refresh();self.positive(f)

    def test_identical_duplicate_anywhere_in_prefix_refuses_not_first_match(self):
        f=FullFixture();f.messages.append((f.sources[0],900,0,16*10**9));f.full_refresh()
        r=f.assess();self.assertFalse(r['complete']);self.assertIsNone(r['candidateDeliveryDrop']);self.assertIsNone(r['deliveryDrop'])
        self.assertIn('identical/missing',str(r['errors']))

    def test_all_unselected_client_ingresses_must_have_source_writes(self):
        f=FullFixture();body,_=frame('unselected',55);f.messages.append((body,900,0,16*10**9));f.full_refresh()
        r=f.assess();self.assertFalse(r['complete']);self.assertIn('unexplained',str(r['errors']))

    def test_source_write_without_ingress_and_whole_source_order_refuse(self):
        for fault in ('missing','order'):
            with self.subTest(fault=fault):
                f=FullFixture()
                if fault=='missing':del f.messages[0]
                else:
                    source=f.raw['source'].splitlines(keepends=True);source[0],source[1]=source[1],source[0]
                    f.request['source']['raw']=f.put('source',b''.join(source))
                f.full_refresh();r=f.assess();self.assertFalse(r['complete']);self.assertIsNone(r['deliveryDrop'])

    def test_complete_unselected_source_write_and_ingress_preserve_finite_scope(self):
        from test_notify_selected_socket import send
        f=FullFixture();body,_=frame('unselected',55)
        f.request['source']['raw']=f.put('source',f.raw['source']+send(pid=PROCESSES['netifd'].pid,body=body))
        f.messages.append((body,900,0,16*10**9));f.full_refresh();r=self.positive(f)
        self.assertEqual(r['finiteSourceIngressCorrespondence']['sourceFrames'],6)

    def test_same_source_sequence_distinct_full_data_is_not_projected_collision(self):
        f=FullFixture();body=bytearray(f.sources[1]);body[2:4]=f.sources[0][2:4]
        from test_notify_selected_socket import send
        f.sources[1]=bytes(body);f.request['source']['raw']=f.put('source',b''.join(send(pid=PROCESSES['netifd'].pid,body=b) for b in f.sources))
        for index in range(4,8):
            raw,client,direction,at=f.messages[index];changed=bytearray(raw);changed[2:4]=body[2:4];f.messages[index]=(bytes(changed),client,direction,at)
        f.full_refresh();self.positive(f)

    def test_full_data_duplicate_route_and_competing_direct_invoke_remain_unknown(self):
        for direct in (False,True):
            with self.subTest(direct=direct):
                f=FullFixture();body,client,direction,at=f.messages[1]
                f.messages.insert(2,(body,777 if direct else client,0 if direct else direction,at+1));f.full_refresh()
                r=f.assess();self.assertTrue(r['complete'],r['errors']);self.assertFalse(r['finiteRelationComplete'])
                self.assertEqual(r['deliveredCandidateObligations'],14);self.assertIsNone(r['deliveryDrop'])

    def test_full_relation_preserves_each_callback_fold_and_last_barrier_obligation(self):
        for index in (0,4):
            with self.subTest(index=index):
                f=FullFixture();f.omit('agent',index);f.full_refresh();r=f.assess()
                self.assertTrue(r['complete'],r['errors']);self.assertFalse(r['finiteRelationComplete'])
                self.assertEqual(r['deliveredCandidateObligations'],14);self.assertIsNone(r['deliveryDrop'])

    def test_source_interval_crossing_or_before_up_is_not_wallclock_mapped(self):
        for at in (9*10**9+1,10*10**9+1):
            with self.subTest(at=at):
                f=FullFixture();raw,client,direction,unused=f.messages[0];f.messages[0]=(raw,client,direction,at);f.full_refresh()
                r=f.assess();self.assertIsNone(r['candidateDeliveryDrop']);self.assertIsNone(r['deliveryDrop'])
                self.assertFalse(r.get('finiteRelationComplete',False))

    def test_entire_monitor_prefix_count_projection_hash_and_boot_refuse(self):
        for fault in ('missing','hash','boot','pid','direction','projection','partial'):
            with self.subTest(fault=fault):
                f=FullFixture()
                if fault=='missing':f.request['monitor']['fullInput']['raw']=f.put('full-input',f.raw['full-input'][12:])
                elif fault=='hash':f.request['monitor']['fullInput']['raw']['sha256']='f'*64
                elif fault=='boot':f.request['monitor']['fullInput']['stream']['boot']='12345678-1234-1234-1234-123456789abc'
                elif fault=='pid':f.request['monitor']['fullInput']['stream']['pid']=998
                elif fault=='direction':f.request['source']['stream']['direction']='read'
                elif fault=='partial':f.request['monitor']['fullInput']['raw']=f.put('full-input',f.raw['full-input'][:-1])
                else:
                    rows=[h.decode(line) for line in f.raw['monitor'].splitlines()];rows[1]['object']=999
                    rows[-1]['bytesBeforeFooter']=len(encode(rows[:-1]));f.request['monitor']['raw']=f.put('monitor',encode(rows))
                r=f.assess();self.assertFalse(r['complete']);self.assertIsNone(r['deliveryDrop'])

    def test_holder_and_term_receipt_drift_and_joint_caps_refuse(self):
        for fault in ('holder','term','bytes','records'):
            with self.subTest(fault=fault):
                f=FullFixture()
                if fault=='holder':
                    value=h.decode(f.raw['closing']);value['holders'][0]['fds']=[5,17];f.request['source']['ledger']['closing']=f.put('closing',encoded(value))
                elif fault=='term':f.source_rows[-1]['complete']=False
                if fault in ('bytes','records'):
                    with patch.object(h,'MAX_BYTES' if fault=='bytes' else 'MAX_RECORDS',100):r=f.assess()
                else:r=f.assess()
                self.assertFalse(r['complete']);self.assertIsNone(r['deliveryDrop'])

    def test_closing_raw_drift_demotes_previously_positive_relation(self):
        f=FullFixture();seen={}
        def load(spec,cap):
            name=spec['path'];seen[name]=seen.get(name,0)+1
            return f.raw[name]+(b'!' if name=='source' and seen[name]>1 else b'')
        r=f.assess(load);self.assertFalse(r['complete']);self.assertFalse(r['finiteRelationComplete'])
        self.assertIsNone(r['candidateDeliveryDrop']);self.assertIsNone(r['deliveryDrop'])

    def test_actual_owned_source_status_replay_uses_all_retained_channels(self):
        f,spec,raw,STREAM=owned_source_replay_fixture()
        inputs=h.Inputs(lambda pin,cap:f.raw[pin['path']]);source,ledger=h.replay_selected_source(raw,spec,inputs,STREAM)
        self.assertTrue(source['complete']);self.assertEqual(ledger['sourceStartMonotonicNs'],100100000000)
        inputs.close()
        spec['transport']=f.put('transport',b'unknown error\n')
        with self.assertRaises(ValueError):h.replay_selected_source(raw,spec,h.Inputs(lambda pin,cap:f.raw[pin['path']]),STREAM)

    def test_real_owned_consumer_accepts_large_watch_stderr_and_rechecks_both_pins(self):
        import notify_source_capture as capture
        f,spec,raw,stream=owned_source_replay_fixture(large_watch=True);seen=[]
        self.assertGreater(spec['transport']['bytes'],capture.TRANSPORT_CAP)
        self.assertLessEqual(spec['status']['bytes']+spec['transport']['bytes'],capture.STATUS_PAIR_CAP)
        def load(pin,cap):seen.append((pin['path'],cap));return f.raw[pin['path']]
        inputs=h.Inputs(load);source,ledger=h.replay_selected_source(raw,spec,inputs,stream);inputs.close()
        self.assertTrue(source['complete']);self.assertTrue(ledger['selectedSocketLedgerQualified'])
        self.assertEqual([cap for name,cap in seen if name=='transport'],[capture.STATUS_PAIR_CAP]*2)
        self.assertEqual([cap for name,cap in seen if name=='source-status'],[capture.STATUS_CAP]*2)

    def test_real_owned_consumer_pair_boundary_and_missing_truncated_error_streams_refuse(self):
        import notify_source_capture as capture
        f,spec,raw,stream=owned_source_replay_fixture(large_watch=True)
        total=spec['status']['bytes']+spec['transport']['bytes']
        with patch.object(capture,'STATUS_PAIR_CAP',total):
            proof,_=h.replay_selected_source(raw,spec,h.Inputs(lambda pin,cap:f.raw[pin['path']]),stream)
            self.assertTrue(proof['complete'])
        with patch.object(capture,'STATUS_PAIR_CAP',total-1),self.assertRaisesRegex(ValueError,'cap'):
            h.replay_selected_source(raw,spec,h.Inputs(lambda pin,cap:f.raw[pin['path']]),stream)
        for fault in ('missing','truncated','error'):
            with self.subTest(fault=fault):
                f,spec,raw,stream=owned_source_replay_fixture();original=f.raw['transport']
                changed=b'bm-source-watchdog rc=0\n' if fault=='missing' else original[:-1] if fault=='truncated' else b'unknown error\n'+original
                self.assertNotEqual(changed,original);spec['transport']=f.put('transport',changed)
                with self.assertRaises(ValueError):h.replay_selected_source(raw,spec,h.Inputs(lambda pin,cap:f.raw[pin['path']]),stream)

    def test_late_demoter_clears_relation_and_named_metric_without_general_grant(self):
        result=self.positive();result.update(selectedDeliveryMetricQualified=True,deliveryDrop=0)
        h.demote_selected(result,'late save failure');self.assertFalse(result['finiteRelationComplete'])
        self.assertFalse(result['selectedDeliveryMetricQualified']);self.assertIsNone(result['deliveryDrop'])
        self.assertIsNone(result['namedMetricEvidence']['deliveryDrop']['value'])


class SelectedNativeReplayTests(unittest.TestCase):
    """Formatter raw replay fixtures; fake kernel metadata grants no delivery."""
    def fixture(self):
        import notify_selected_socket as selected
        import notify_source_fork as fork
        import wire_producer as producer
        from test_notify_selected_socket import send
        from test_notify_source_fork import line
        body,_=frame(h.actor.NAMES[0],0)
        epoch=dict(pid=101,startTicks='1010',parentPid=2,exe='/usr/bin/python3')
        initial=dict(rootPid=101,rootEpoch=epoch,selectedFd=5,aliasFd=17,socketInode=10100,selectedLink='socket:[10100]',aliasLink='socket:[10100]',case='selected')
        raw=send(body=body)+send(fd=17,body=body)+line(101,'write(9<pipe:[900]>, "\\x61", 1) = 1 <0.000001>')+line(101,'+++ exited with 0 +++')
        ledger=fork.replay(raw,root_pid=101,root_epoch=epoch,run_id=RUN,selected_fd=5,socket_annotations=True)
        values={}
        def put(name,value):
            value=value if type(value) is bytes else encoded(value);values[name]=value
            return dict(path=name,bytes=len(value),sha256=h.sha(value))
        stdout=put('trace',raw);stderr=put('stderr',b'')
        run=dict(case='selected',ownedContinue=True,fixtureEpoch=epoch,tracerEpoch=dict(pid=202,startTicks='2020',parentPid=2,exe='/runtime/libc.so'),
            ownedGroupGone=True,ownedFixtureGroupGone=True,fixtureExit=0,
            fixtureStart=put('initial',initial),fixtureFinish=put('finish',dict(initial,frameHex=body.hex(),returns=[len(body)]*2,receivedHex=body.hex()*2)),
            raw=stdout,diagnostic=stderr,ledger=put('ledger',ledger),
            execution=dict(state='finished',pid=202,exit=0,timeout=7,stdoutBytes=len(raw),stderrBytes=0,cleanup=dict(stopped=True,errors=[],pendingPid=None),
                argv=['/runtime/libc.so','--library-path','/runtime','/bin/strace',*selected.PROFILE,'-o','/dev/stdout','-p','101'],
                stdout=dict(stdout,truncated=False),stderr=dict(stderr,truncated=False)))
        report=dict(schema=1,errors=[],profile=list(selected.PROFILE),selectedSocketFormatterRequested=True,selectedSocketFormatterQualified=False,
            limits=dict(sourceSeconds=7,tracerSeconds=10,ownedSeconds=17,remoteSeconds=18,localSeconds=20,maxBytes=8<<20,maxRecords=8192,maxTasks=64),
            python=dict(path='/usr/bin/python3'),binary=dict(path='/bin/strace'),runtime=dict(copyPins=[dict(path='/runtime/libc.so',sha256=producer.LOADER_SHA256)]),runs=[run])
        return report,values,put

    def test_formatter_recomputes_raw_alias_and_kernel_fixture_not_stored_bool(self):
        report,values,put=self.fixture();proof=h.native_formatter(report,lambda pin,cap:values[pin['path']])
        self.assertTrue(proof['nativeFormatterReplayed']);self.assertFalse(proof['guestKernelQualified']);self.assertIsNone(proof['deliveryDrop'])
        self.assertEqual([r['fd'] for r in proof['frames']],[5,17])

    def test_native_profile_shape_bounds_epoch_closure_and_raw_drift_refuse(self):
        for fault in ('bool','profile','timeout','cleanup','epoch','truncated','artifact','ledger','inode','received','loader','bounds'):
            with self.subTest(fault=fault):
                report,values,put=self.fixture();run=report['runs'][0]
                if fault=='bool':run['execution']['exit']=False
                elif fault=='profile':report['profile'].remove('-yy')
                elif fault=='timeout':run['execution']['timeout']=8
                elif fault=='cleanup':run['execution']['cleanup']['pendingPid']=202
                elif fault=='epoch':run['tracerEpoch']['parentPid']=3
                elif fault=='truncated':run['execution']['stdout']['truncated']=True
                elif fault=='artifact':run['execution']['artifactError']='read failed'
                elif fault=='ledger':
                    value=h.decode(values['ledger']);value['parserComplete']=True;value['calls'][0]['returnValue']=0;run['ledger']=put('ledger',value)
                elif fault=='inode':
                    value=h.decode(values['initial']);value['socketInode']=True;run['fixtureStart']=put('initial',value)
                elif fault=='received':
                    value=h.decode(values['finish']);value['receivedHex']='00';run['fixtureFinish']=put('finish',value)
                elif fault=='loader':run['execution']['argv'][0]='/wrong/libc.so'
                elif fault=='bounds':report['limits']['sourceSeconds']=True
                with self.assertRaises((ValueError,KeyError)):h.native_formatter(report,lambda pin,cap:values[pin['path']])

    def test_native_physical_spec_rejects_bare_bool_unknown_key_and_changed_report(self):
        for spec in (True,dict(report={},bookends={},qualified=True),dict(report={},bookends={})):
            with self.subTest(spec=spec),self.assertRaises((ValueError,KeyError)):h.native_profile(spec)
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);report=root/'report.json';book=root/'book.json';report.write_bytes(b'{}\n');book.write_bytes(b'{}\n')
            def pin(p):return dict(path=str(p),bytes=p.stat().st_size,sha256=h.sha(p.read_bytes()))
            spec=dict(report=pin(report),bookends=pin(book));report.write_bytes(b'{"drift":1}\n')
            with self.assertRaisesRegex(ValueError,'native body pin drift'):h.native_profile(spec)


    def namespace_pin_fixture(self, root, fault=None):
        """Exercise the physical reader with the retained Ubuntu libc byte size.

        Contents are an ordinary test blob: this tests cap/identity semantics,
        not ELF execution, native qualification or a guest delivery grant.
        """
        import host_underlay as underlay
        import notify_source_capture as capture
        import notify_source_fork as fork
        import notify_source_fork_probe as probe
        import notify_selected_socket as selected
        import wire_producer as producer
        original_read=underlay.read_file
        blob=root/'not-a-library-name';blob.write_bytes(b'x'*2129424)
        def physical(path):
            raw=path.read_bytes();v=path.lstat()
            return dict(path=str(path),bytes=len(raw),sha256=h.sha(raw),dev=v.st_dev,ino=v.st_ino,
                mode=v.st_mode,uid=v.st_uid,gid=v.st_gid,links=v.st_nlink,mtimeNs=v.st_mtime_ns,ctimeNs=v.st_ctime_ns)
        large=physical(blob);tools=[]
        for index in range(3):
            path=root/('tool-'+str(index));path.write_bytes(b'tool');tools.append(physical(path))
        manifest={}
        for module in (capture,fork,probe,selected,producer):
            manifest['rig/'+Path(module.__file__).name]=h.sha(Path(module.__file__).read_bytes())
        manifest_raw=encoded(manifest);manifest_path=str(Path(h.__file__).resolve().parents[2]/'source-hashes.json')
        def pin(name, raw):return dict(path=name,bytes=len(raw),sha256=h.sha(raw))
        manifest_pin=pin(manifest_path,manifest_raw)
        report=dict(sourceProvenance=dict(manifest=manifest_pin,namedLoadedSourcePins=[dict(relativePath='rig/'+Path(probe.__file__).name,
                bytes=len(Path(probe.__file__).read_bytes()),sha256=manifest['rig/'+Path(probe.__file__).name])]),
            module=pin(str(Path(probe.__file__)),Path(probe.__file__).read_bytes()),fixtureSha256=manifest['rig/'+Path(probe.__file__).name],
            binary=dict(path='/virtual/exact-strace',bytes=1,sha256=capture.BINARY_SHA256),python=pin(str(root/'virtual-python'),b'p'),
            runtime=dict(schema=1,mode='owned-musl',copyCensusComplete=True,unverifiedCopies=[],byteCap=h.MAX_BYTES,runtimeBytesCountAsCapture=False,
                originalPins=[dict(path='/virtual/original-loader',bytes=1,sha256=producer.LOADER_SHA256),dict(path='/virtual/original-gcc',bytes=1,sha256=producer.LIBGCC_SHA256)],
                copyPins=[dict(path='/virtual/copy-loader',bytes=1,sha256=producer.LOADER_SHA256),dict(path='/virtual/copy-gcc',bytes=1,sha256=producer.LIBGCC_SHA256)]))
        graph=[copy.deepcopy(large)]
        if fault=='oversized':graph[0]['bytes']=h.MAX_BYTES+1
        elif fault=='malformed':graph[0]['extra']=True
        elif fault=='wrongtype':graph[0]['ino']=str(graph[0]['ino'])
        elif fault=='hash':graph[0]['sha256']='f'*64
        if fault=='wrapper':tools[0]=copy.deepcopy(large)
        book=dict(complete=True,exit=0,sourceClosingEqual=True,sourceManifest=manifest_pin['sha256'],sourceFiles=len(manifest),
            memoryBytes=1<<30,wallSeconds=90,cpuAffinity=[27],toolOpening=tools,toolClosing=copy.deepcopy(tools),
            namespaceClosing=dict(toolOpening=graph,toolClosing=copy.deepcopy(graph),hostBefore={},hostAfter={}))
        virtual={manifest_path:(manifest_raw,manifest_pin),report['python']['path']:(b'p',report['python']),
                 report['binary']['path']:(b'b',report['binary'])}
        for row in report['runtime']['originalPins']+report['runtime']['copyPins']:virtual[row['path']]=(b'l',row)
        report_raw=encoded(report);book_raw=encoded(book);rp=pin(str(root/'report'),report_raw);bp=pin(str(root/'book'),book_raw)
        virtual[rp['path']]=(report_raw,rp);virtual[bp['path']]=(book_raw,bp);caps=[]
        def read(path, cap):
            name=str(path)
            if name in virtual:
                raw,current=virtual[name];self.assertLessEqual(len(raw),cap);return raw,copy.deepcopy(current)
            raw,current=original_read(path,cap)
            if name==str(blob):
                caps.append(cap)
                if fault=='drift':blob.write_bytes(raw+b'!')
            return raw,current
        return dict(report=rp,bookends=bp),read,caps

    def test_namespace_graph_accepts_actual_ubuntu_libc_size_at_existing_runtime_cap(self):
        with tempfile.TemporaryDirectory() as directory:
            spec,read,caps=self.namespace_pin_fixture(Path(directory))
            # Reaching the next unrelated startup guard proves both physical
            # graph reads passed; this fixture deliberately grants no profile.
            with patch('host_underlay.read_file',side_effect=read),self.assertRaisesRegex(KeyError,'namespaceStartup'):
                h.native_profile(spec)
            self.assertEqual(caps,[h.MAX_BYTES])

    def test_wrapper_tool_keeps_one_mib_cap_even_for_same_physical_graph_input(self):
        with tempfile.TemporaryDirectory() as directory:
            spec,read,caps=self.namespace_pin_fixture(Path(directory),'wrapper')
            with patch('host_underlay.read_file',side_effect=read),self.assertRaisesRegex(ValueError,'native bytes integer'):
                h.native_profile(spec)
            self.assertEqual(caps,[])

    def test_namespace_graph_existing_eight_mib_bound_refuses_oversized_pin(self):
        with tempfile.TemporaryDirectory() as directory:
            spec,read,caps=self.namespace_pin_fixture(Path(directory),'oversized')
            with patch('host_underlay.read_file',side_effect=read),self.assertRaisesRegex(ValueError,'native bytes integer'):
                h.native_profile(spec)
            self.assertEqual(caps,[])

    def test_namespace_graph_full_typed_pin_and_hash_checks_remain_strict(self):
        for fault in ('malformed','wrongtype','hash'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                spec,read,caps=self.namespace_pin_fixture(Path(directory),fault)
                with patch('host_underlay.read_file',side_effect=read),self.assertRaises(ValueError):h.native_profile(spec)

    def test_namespace_graph_current_physical_closing_drift_refuses(self):
        with tempfile.TemporaryDirectory() as directory:
            spec,read,caps=self.namespace_pin_fixture(Path(directory),'drift')
            with patch('host_underlay.read_file',side_effect=read),self.assertRaisesRegex(ValueError,'native namespace closing physical pin'):
                h.native_profile(spec)
            self.assertEqual(caps,[h.MAX_BYTES])

    def invocation(self,root):
        import notify_source_fork_probe as probe
        import wire_producer as producer
        report,values,put=self.fixture();report['module']={'path':str(Path(probe.__file__).resolve())}
        report['sourceProvenance']={'manifest':dict(path=str(root/'source-hashes.json'),sha256='f'*64)}
        report['runtime']['originalPins']=[dict(path='/original/libc.so',sha256=producer.LOADER_SHA256),dict(path='/original/libgcc_s.so.1',sha256=producer.LIBGCC_SHA256)]
        pin=put(str(root/'result.json'),encoded(report));spec={'report':pin}
        argv=[report['python']['path'],'-B',report['module']['path'],'--selected-socket-ledger',
            '--strace-bin',report['binary']['path'],'--out',str(root),'--source-manifest',report['sourceProvenance']['manifest']['path'],
            '--source-manifest-sha256','f'*64,'--loader','/original/libc.so','--libgcc','/original/libgcc_s.so.1']
        start=dict(pid=2,executable=report['python']['path'],logicalArgv=argv,
            observedExec=dict(executable=report['python']['path'],argv=argv.copy()))
        book=dict(complete=True,exit=0,namespaceStartup=start,nativeFormatterReport=pin,
            namespaceClosing=dict(result=dict(innerExit=0,remainingNamespacePids=[])))
        return report,book,spec,values,argv

    def test_native_invocation_binds_current_selected_probe_inputs_output_and_raw_report(self):
        with tempfile.TemporaryDirectory() as directory:
            report,book,spec,values,argv=self.invocation(Path(directory))
            self.assertEqual(h.native_invocation(report,book,spec,lambda pin,cap:values[pin['path']]),argv)

    def test_unrelated_book_report_pair_unknown_invocation_and_late_failed_wrapper_refuse(self):
        for fault in ('focused','report-swap','selected-flag','manifest','input','out','duplicate','python','parent','failed','pending','missing-report'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as directory:
                report,book,spec,values,argv=self.invocation(Path(directory));start=book['namespaceStartup']
                if fault=='focused':argv[:]=['/usr/bin/python3','-m','unittest','test_notify_selected_socket']
                elif fault=='report-swap':book['nativeFormatterReport']=dict(spec['report'],sha256='a'*64)
                elif fault=='selected-flag':argv.remove('--selected-socket-ledger')
                elif fault=='manifest':argv[argv.index('--source-manifest-sha256')+1]='a'*64
                elif fault=='input':argv[argv.index('--strace-bin')+1]='/other/strace'
                elif fault=='out':argv[argv.index('--out')+1]='/other/out'
                elif fault=='duplicate':argv.extend(['--selected-socket-ledger'])
                elif fault=='python':start['observedExec']['executable']='/other/python'
                elif fault=='parent':report['runs'][0]['fixtureEpoch']['parentPid']=3
                elif fault=='failed':book['namespaceClosing']['result']['innerExit']=1
                elif fault=='pending':book['namespaceClosing']['result']['remainingNamespacePids']=[101]
                else:book.pop('nativeFormatterReport')
                # Even an internally self-consistent unrelated successful book is refused.
                if fault in ('focused','selected-flag','manifest','input','out','duplicate'):start['observedExec']['argv']=argv.copy()
                with self.assertRaises((ValueError,KeyError)):h.native_invocation(report,book,spec,lambda pin,cap:values[pin['path']])


if __name__=='__main__':unittest.main()



class SupportedCapacityFiniteTests(unittest.TestCase):
    def test_real_replay_reads_large_full_wd_fences_and_rejects_context_drift(self):
        from test_notify_selected_socket import capacity_holder_fixture
        f,spec,raw,stream=owned_source_replay_fixture()
        for phase in ('opening','closing'):
            body,context=capacity_holder_fixture(closing=phase=='closing')
            spec[phase]=f.put(phase,body)
        spec['watchdogContext']=context
        seen=[]
        def load(pin,cap):seen.append((pin['path'],cap));return f.raw[pin['path']]
        inputs=h.Inputs(load);proof,ledger=h.replay_selected_source(raw,spec,inputs,stream);inputs.close()
        self.assertTrue(proof['complete']);self.assertTrue(ledger['selectedSocketLedgerQualified'])
        self.assertEqual([cap for name,cap in seen if name in ('opening','closing')][:2],[512<<10,512<<10])
        spec.pop('watchdogContext')
        with self.assertRaises(ValueError):h.replay_selected_source(raw,spec,h.Inputs(load),stream)

