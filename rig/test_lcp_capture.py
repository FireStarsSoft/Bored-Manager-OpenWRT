import copy
import io
import json
import pathlib
import socket
import struct
import tempfile
import unittest
from unittest.mock import Mock, patch

from lcp_capture import (DEFAULT_SECTIONS, DEVICES, LCPCapture, LIMIT, SNAPLEN, VLAN_PRESENT, VLAN_TCI,
                         attach_header_filter, auxiliary, header_filter, interface_identity,
                         pppoe_header, qualified, selected_wans)


def sessions():
    return [dict(pool='rig500', section=f'r5{vlan:03d}', vlan=vlan, device=f'eth2.{vlan}',
                 table=10000+vlan, status='up', autostart=True, ip=f'10.64.{(vlan-100)//256}.{(vlan-100)%256}',
                 mac=f'02:aa:00:00:{vlan >> 8:02x}:{vlan & 255:02x}') for vlan in range(101, 601)]


ROWS = sessions()
SELECTED = selected_wans(ROWS)
CLIENT = bytes.fromhex(ROWS[0]['mac'].replace(':', ''))
PEER = bytes.fromhex('525400123456')


def frame(*, code=9, discovery=False, reverse=False, vlan=101, tpid=0x8100,
          protocol=0xc021, payload=b'', sid=71, magic=0x12345678, mac=CLIENT):
    destination, source = (mac, PEER) if reverse else (PEER, mac)
    ether = 0x8863 if discovery else 0x8864
    link = destination+source+struct.pack('!H', tpid if vlan is not None else ether)
    if vlan is not None: link += struct.pack('!HH', vlan, ether)
    body = payload if discovery else struct.pack('!HBBH', protocol, code, 17, 4+(4 if code in [9, 10] else 0)+len(payload))
    if not discovery and code in [9, 10]: body += struct.pack('!I', magic)
    if not discovery: body += payload
    return link+struct.pack('!BBHH', 0x11, code if discovery else 0, sid, len(body))+body


def run_filter(program, body, *, aux=None):
    """Independent cBPF interpreter; actual packet fixtures use network order."""
    a = x = index = 0; memory = [0]*16
    for _ in range(len(program)+1):
        code, yes, no, value = program[index]
        if code in [0x20, 0x28, 0x30, 0x48, 0x50]:
            if code == 0x20 and value in [VLAN_PRESENT, VLAN_TCI]:
                a = int(aux is not None) if value == VLAN_PRESENT else (aux or 0)
            else:
                size = {0x20:4, 0x28:2, 0x30:1, 0x48:2, 0x50:1}[code]
                offset = value + (x if code in [0x48, 0x50] else 0)
                if offset+size > len(body): return 0
                a = int.from_bytes(body[offset:offset+size], 'big')
        elif code == 0x01: x = value
        elif code == 0x02: memory[value] = a
        elif code == 0x60: a = memory[value]
        elif code == 0x87: a = x
        elif code == 0x04: a += value
        elif code == 0x54: a &= value
        elif code == 0x15: index += yes if a == value else no
        elif code == 0x35: index += yes if a >= value else no
        elif code == 0x25: index += yes if a > value else no
        elif code == 0x05: index += value
        elif code == 0x06: return value
        elif code == 0x16: return a
        else: raise AssertionError('unknown independent BPF opcode')
        index += 1
        if not 0 <= index < len(program): raise AssertionError('BPF escaped program')
    raise AssertionError('BPF failed to terminate')


IDENTITY = {'bmr-wan': {'ifindex':'1'}, 'bmr-tap1': {'ifindex':'2'}, 'bridgePorts':['bmr-tap1'], 'tunFlags':0x1002}


class Receiver:
    def __init__(self, frames=(), drops=0): self.frames=list(frames); self.closed=False; self.drops=drops; self.calls=[]
    def recvmsg(self, size, ancsize):
        self.calls.append((size, ancsize))
        if not self.frames: raise BlockingIOError()
        return self.frames.pop(0)
    def getsockopt(self, *args): self.calls.append(('statistics', args)); return struct.pack('=II', 2, self.drops)
    def setsockopt(self, *args): self.calls.append(args)
    def bind(self, address): self.calls.append(('bind', address))
    def setblocking(self, value): self.calls.append(('blocking', value))
    def close(self): self.closed=True


class LCPCaptureTests(unittest.TestCase):
    def test_inventory_requires_all_verified_owned_wans_and_unicast_macs(self):
        self.assertEqual(len(SELECTED), 500)
        for changed in [ROWS[:-1], ROWS+[ROWS[0]], [ROWS[0]]*500]:
            with self.assertRaises(ValueError): selected_wans(changed)
        for update in [dict(mac=''), dict(mac='ff:ff:ff:ff:ff:ff'), dict(mac='00:00:00:00:00:00'),
                       dict(device='eth0'), dict(pool='foreign'), dict(status='down'), dict(table=0), dict(autostart=False)]:
            changed=copy.deepcopy(ROWS); changed[0].update(update)
            with self.subTest(update=update), self.assertRaises(ValueError): selected_wans(changed)
        for seconds in [0, 1801, True, 1.5]:
            with self.assertRaises(ValueError): LCPCapture('unused', ROWS, seconds)

    def test_subset_requires1_to8_exact_unique_available_sections_after_full_inventory_proof(self):
        capture=LCPCapture('unused',ROWS)
        self.assertEqual(capture.report['inventoryWans'],500); self.assertEqual(capture.report['selectedWans'],3)
        self.assertEqual(capture.report['selectedSections'],list(DEFAULT_SECTIONS))
        chosen=('r5101','r5111','r5236','r5250','r5301','r5401','r5501','r5600')
        capture=LCPCapture('unused',ROWS,sections=chosen)
        self.assertEqual(capture.report['selectedSections'],list(chosen)); self.assertEqual(capture.report['selectedWans'],8)
        self.assertEqual(len(capture.inventory),500)
        for invalid in [[], 'r5101', ['r5101']*2, ['r5100'], ['r5601'], ['r5999'], [True],
                        [f'r5{v:03d}' for v in range(101,110)]]:
            with self.subTest(sections=invalid), self.assertRaises(ValueError): LCPCapture('unused',ROWS,sections=invalid)
        changed=copy.deepcopy(ROWS); changed[-1]['status']='down'
        with self.assertRaises(ValueError): LCPCapture('unused',changed,sections=['r5101'])  # unselected inventory still verified
        for row in capture.selected:
            raw=frame(mac=bytes.fromhex(row['mac'].replace(':','')),vlan=row['vlan'])
            self.assertEqual(run_filter(capture.program,raw),34)
            self.assertEqual(pppoe_header(raw[:34],capture.selectors)['section'],row['section'])
        self.assertEqual(run_filter(capture.program,frame(vlan=102)),0)
        self.assertEqual(run_filter(capture.program,frame(vlan=None),aux=102),0)
        self.assertIsNone(pppoe_header(frame(vlan=111)[:34],capture.selectors))  # selected MAC belongs to VLAN101
        unselected=ROWS[1]
        self.assertEqual(run_filter(capture.program,frame(mac=bytes.fromhex(unselected['mac'].replace(':','')),vlan=101)),0)

    def test_subset_vlan_filter_bounds_queue_even_when_all500_wans_share_one_mac(self):
        shared=copy.deepcopy(ROWS)
        for row in shared: row['mac']=ROWS[0]['mac']
        capture=LCPCapture('unused',shared)
        self.assertEqual(capture.report['selectedMacs'],1)
        for vlan,section in [(101,'r5101'),(111,'r5111'),(236,'r5236')]:
            raw=frame(vlan=vlan)
            self.assertEqual(run_filter(capture.program,raw),34)
            self.assertEqual(pppoe_header(raw[:34],capture.selectors)['section'],section)
        self.assertEqual(run_filter(capture.program,frame(vlan=102)),0)
        self.assertEqual(run_filter(capture.program,frame(vlan=None),aux=102),0)
        for invalid in [[], [100], [601], [True], list(range(101,110))]:
            with self.assertRaises(ValueError): header_filter({ROWS[0]['mac']},invalid)

    def test_max8_nominal_echo_budget_has_margin_but_caps_remain_authoritative(self):
        chosen=('r5101','r5111','r5236','r5250','r5301','r5401','r5501','r5600')
        capture=LCPCapture('unused',ROWS,sections=chosen)
        header=pppoe_header(frame(magic=0xffffffff)[:34],capture.selectors); header['identifier']=255
        body=(json.dumps(dict(observedAtNs=1791112000123456789,elapsedSeconds=1799.123456789,
                              device='bmr-tap1',packetType=4,**header),separators=(',',':'))+'\n').encode()
        # Caller-supplied diagnostic assumptions: guest20s/peer30s, req+reply at both points.
        rate=8*4/20+8*4/30
        self.assertLess(rate*len(body)*1800,LIMIT/4)
        self.assertEqual(capture.report['maxBytes'],16*1024*1024); self.assertEqual(capture.report['maxSeconds'],1800)
        self.assertIn('no payload, full500 absence claim',capture.report['scope'])

    def test_filter_accepts_all500_both_directions_and_clips_each_header_exactly(self):
        program=header_filter({row['mac'] for row in ROWS})
        self.assertLess(len(program), 4096)
        for row in ROWS:
            mac=bytes.fromhex(row['mac'].replace(':', ''))
            for reverse in [False, True]:
                raw=frame(mac=mac, vlan=row['vlan'], reverse=reverse, payload=b'PRIVATE')
                self.assertEqual(run_filter(program, raw), 34)
        for code, discovery, expected in [(9,False,34),(10,False,34),(5,False,30),(6,False,30),
                                           (0x65,True,24),(0xa7,True,24)]:
            raw=frame(code=code, discovery=discovery, payload=b'SECRET TAG/DATA')
            size=run_filter(program, raw)
            self.assertEqual(size, expected)
            header=pppoe_header(raw[:size], SELECTED)
            self.assertIsNotNone(header)
            self.assertNotIn('SECRET', json.dumps(header))

    def test_auth_ip_discovery_other_lcp_and_unowned_frames_never_enter_queue(self):
        program=header_filter({row['mac'] for row in ROWS})
        cases=[frame(protocol=proto, payload=b'PASSWORD') for proto in [0xc023,0xc223,0x0021,0x8021]]
        cases += [frame(code=code, payload=b'OTHER') for code in [1,2,7,8,11]]
        cases += [frame(code=code, discovery=True, payload=b'SERVICE') for code in [9,7,0x19]]
        cases += [frame(vlan=100),frame(vlan=601),frame(vlan=None),frame(mac=bytes.fromhex('020000ffffff')),
                  b'',frame()[:13],frame(sid=0),frame(sid=65535),frame(discovery=True,code=0xa7,sid=0)]
        for raw in cases:
            with self.subTest(prefix=raw[:14]): self.assertEqual(run_filter(program, raw), 0)

    def test_vlan_inline_ad_priority_and_stripped_auxdata_preserve_identity(self):
        program=header_filter({row['mac'] for row in ROWS})
        for tpid in [0x8100,0x88a8]:
            raw=frame(vlan=0xa000|101,tpid=tpid)
            self.assertEqual(run_filter(program,raw),34)
            header=pppoe_header(raw[:34],SELECTED)
            self.assertEqual(header['vlan'],dict(source='inline',id=101,tci=0xa065,tpid=tpid))
            raw=frame(vlan=None,reverse=True)
            aux=struct.pack('=IIIHHHH',(1<<4)|(1<<6),len(raw),len(raw),0,14,0xa065,tpid)
            metadata=auxiliary([(263,8,aux)])
            self.assertEqual(run_filter(program,raw,aux=0xa065),30)
            header=pppoe_header(raw[:30],SELECTED,metadata['vlan'])
            self.assertEqual(header['direction'],'to-client'); self.assertEqual(header['vlan']['id'],101)
        self.assertEqual(run_filter(program,frame(),aux=101),0)  # stacked/ambiguous tags refused
        self.assertEqual(run_filter(program,frame(vlan=None),aux=6000),0)
        self.assertIsNone(pppoe_header(frame(vlan=102),SELECTED))  # client belongs to VLAN101
        with self.assertRaises(ValueError): auxiliary([(263,8,b'short')])
        with self.assertRaises(ValueError): auxiliary([(263,8,aux),(263,8,aux)])

    def test_selected_malformed_headers_are_visible_and_magic_is_echo_only(self):
        raw=frame(payload=b'NEVER SAVED')
        for truncated in [raw[:17],raw[:22],raw[:25],raw[:28],raw[:33]]:
            with self.subTest(length=len(truncated)), self.assertRaises(ValueError): pppoe_header(truncated,SELECTED)
        for offset, replacement in [(18,b'\x12'),(20,b'\0\0'),(22,b'\0\x01'),(28,b'\0\x04')]:
            changed=raw[:offset]+replacement+raw[offset+len(replacement):]
            with self.assertRaises(ValueError): pppoe_header(changed,SELECTED)
        for code in [5,6]:
            row=pppoe_header(frame(code=code,payload=b'MAGIC IS DATA')[:30],SELECTED)
            self.assertNotIn('magic',row); self.assertNotIn('DATA',json.dumps(row))
        row=pppoe_header(raw[:34],SELECTED)
        self.assertEqual(row['identifier'],17); self.assertEqual(row['magic'],0x12345678)
        self.assertEqual(pppoe_header(frame(code=0x65,discovery=True,sid=0)[:24],SELECTED)['sid'],0)

    def test_filter_structure_is_copied_locked_and_has_no_shared_membership(self):
        sock=Receiver()
        self.assertGreater(attach_header_filter(sock,{ROWS[0]['mac']}),0)
        self.assertEqual([call[:2] for call in sock.calls],[(socket.SOL_SOCKET,26),(socket.SOL_SOCKET,44)])
        with self.assertRaises(ValueError): header_filter([])

    def test_identity_requires_exact_virtual_tap_bridge_master_and_admin_up(self):
        with tempfile.TemporaryDirectory() as directory:
            root=pathlib.Path(directory)/'virtual/net'; root.mkdir(parents=True)
            for index,name in enumerate(DEVICES,1):
                link=root/name; link.mkdir()
                for key,value in dict(ifindex=str(index),iflink=str(index),type='1',address='52:54:00:12:34:56',flags='0x1003').items():
                    (link/key).write_text(value)
            bridge=root/'bmr-wan'; tap=root/'bmr-tap1'; (bridge/'bridge').mkdir(); (bridge/'brif').mkdir()
            (bridge/'brif/bmr-tap1').mkdir(); (tap/'tun_flags').write_text('0x1002')
            with patch('lcp_capture.pathlib.Path.resolve', autospec=True, side_effect=lambda p,strict=False: bridge if p.name=='master' else p):
                self.assertEqual(interface_identity(root)['bridgePorts'],['bmr-tap1'])
                (bridge/'brif/eth0').mkdir()
                with self.assertRaises(ValueError): interface_identity(root)
                (bridge/'brif/eth0').rmdir(); (tap/'tun_flags').write_text('0x1001')
                with self.assertRaises(ValueError): interface_identity(root)
                (tap/'tun_flags').write_text('0x1002'); (tap/'flags').write_text('0x0')
                with self.assertRaises(ValueError): interface_identity(root)

    def test_reader_bounds_bytes_expiry_metadata_and_saves_no_payload(self):
        capture=LCPCapture('unused',ROWS,seconds=1); capture.started=0; capture.identities=IDENTITY; capture.stream=io.BytesIO()
        sock=Receiver([(frame()[:34],[],0,('bmr-tap1',0x8100,4,1,b''))]); capture.sockets={sock:'bmr-tap1'}
        with patch('lcp_capture.now',return_value=.5), patch('lcp_capture.interface_identity',return_value=IDENTITY), \
             patch('lcp_capture.select.select',side_effect=lambda *a: ([sock],[],[]) if sock.frames else (capture.stop.set() or ([],[],[]))), \
             patch('lcp_capture.time.time_ns',return_value=123): capture._read()
        row=json.loads(capture.stream.getvalue())
        self.assertEqual(row['observedAtNs'],123); self.assertEqual(capture.report['endReason'],'controller-stop')
        self.assertEqual(capture.report['records'],1)
        capture=LCPCapture('unused',ROWS); capture.started=0; capture.identities=IDENTITY; capture.stream=io.BytesIO()
        sock=Receiver([(frame()[:34],[],0,('bmr-tap1',0x8100,0,1,b''))]); capture.sockets={sock:'bmr-tap1'}
        with patch('lcp_capture.now',return_value=1), patch('lcp_capture.interface_identity',return_value=IDENTITY), \
             patch('lcp_capture.select.select',return_value=([sock],[],[])), patch('lcp_capture.LIMIT',1): capture._read()
        self.assertEqual(capture.report['endReason'],'byte-limit'); self.assertEqual(capture.stream.getvalue(),b'')
        capture=LCPCapture('unused',ROWS,seconds=1); capture.started=0
        with patch('lcp_capture.now',return_value=1): capture._read()
        self.assertEqual(capture.report['endReason'],'time-limit')

    def test_identity_loss_truncation_and_kernel_loss_never_qualify(self):
        good=dict(stopped=True,identityUnchanged=True,endReason='controller-stop',errors=[],truncated=False,
                  lossFlagSeen=False,incompleteClose=False,interfaceRecords={name:1 for name in DEVICES},
                  socketStatistics={name:dict(packets=1,drops=0) for name in DEVICES})
        self.assertTrue(qualified(good))
        for update in [dict(stopped=False),dict(identityUnchanged=False),dict(endReason='time-limit'),dict(endReason='byte-limit'),
                       dict(truncated=True),dict(lossFlagSeen=True),dict(incompleteClose=True),dict(errors=['read']),
                       dict(interfaceRecords={'bmr-wan':1}),dict(socketStatistics={}),
                       dict(socketStatistics={name:dict(packets=1,drops=1) for name in DEVICES})]:
            self.assertFalse(qualified({**good,**update}))
        self.assertTrue(auxiliary([(263,8,struct.pack('=IIIHHHH',1<<2,34,34,0,18,0,0))])['loss'])
        capture=LCPCapture('unused',ROWS); capture.started=0; capture.identities=IDENTITY
        with patch('lcp_capture.now',return_value=1), patch('lcp_capture.interface_identity',return_value={'replaced':True}): capture._read()
        self.assertIn('identity/isolation changed',capture.report['errors'][0])
        capture=LCPCapture('unused',ROWS); capture.started=0; capture.identities=IDENTITY
        sock=Receiver([(frame()[:34],[],socket.MSG_TRUNC,('bmr-wan',0,0,1,b''))]); capture.sockets={sock:'bmr-wan'}
        with patch('lcp_capture.now',return_value=1), patch('lcp_capture.interface_identity',return_value=IDENTITY), \
             patch('lcp_capture.select.select',return_value=([sock],[],[])): capture._read()
        self.assertTrue(capture.report['truncated']); self.assertEqual(capture.report['records'],0)

    def test_start_filters_before_bind_and_failure_closes_every_owned_handle(self):
        created=[]
        def create(*args):
            sock=Receiver(); created.append(sock)
            if len(created)==2: sock.bind=Mock(side_effect=OSError('controlled bind failure'))
            return sock
        with tempfile.TemporaryDirectory() as directory:
            capture=LCPCapture(pathlib.Path(directory)/'headers.jsonl',ROWS)
            with patch('lcp_capture.interface_identity',return_value=IDENTITY), patch('lcp_capture.socket.socket',side_effect=create), \
                 patch('lcp_capture.socket.AF_PACKET',17,create=True), \
                 self.assertRaisesRegex(OSError,'controlled bind failure'): capture.start()
            self.assertTrue(all(sock.closed for sock in created)); self.assertTrue(capture.stream.closed)
            first=created[0].calls
            filter_at=next(i for i,c in enumerate(first) if c[:2]==(socket.SOL_SOCKET,26))
            bind_at=next(i for i,c in enumerate(first) if c[0]=='bind')
            self.assertLess(filter_at,bind_at)
            self.assertFalse(capture.finish()['complete'])

    def test_start_cleanup_failure_or_second_interrupt_keeps_original_error_and_closes_remaining_handles(self):
        for cleanup in [OSError('controlled close failure'), KeyboardInterrupt('second interrupt')]:
            with self.subTest(cleanup=type(cleanup).__name__), tempfile.TemporaryDirectory() as directory:
                original=OSError('original bind failure'); created=[]
                def create(*args):
                    sock=Receiver(); created.append(sock)
                    if len(created)==1: sock.close=Mock(side_effect=cleanup)
                    else: sock.bind=Mock(side_effect=original); sock.close=Mock(wraps=sock.close)
                    return sock
                capture=LCPCapture(pathlib.Path(directory)/'headers.jsonl',ROWS)
                with patch('lcp_capture.interface_identity',return_value=IDENTITY), patch('lcp_capture.socket.socket',side_effect=create), \
                     patch('lcp_capture.socket.AF_PACKET',17,create=True), self.assertRaises(OSError) as caught:
                    capture.start()
                self.assertIs(caught.exception,original)
                self.assertEqual(len(created),2); self.assertTrue(created[1].closed); self.assertTrue(capture.stream.closed)
                self.assertEqual(created[0].close.call_count,1); self.assertEqual(created[1].close.call_count,1)
                self.assertTrue(capture.stop.is_set()); self.assertTrue(capture.finished)
                report=capture.finish()
                self.assertFalse(report['complete']); self.assertTrue(report['incompleteClose'])
                self.assertEqual(report['endReason'],'start-error')
                self.assertEqual(report['errors'][0],'OSError: original bind failure')
                self.assertTrue(any('startup-close: '+type(cleanup).__name__ in error for error in report['errors']))
                self.assertIs(capture.finish(),report)
                self.assertEqual(created[0].close.call_count,1); self.assertEqual(created[1].close.call_count,1)

    def test_successful_async_start_drains_both_points_and_closes_with_owned_hash(self):
        made=[]
        def create(*args):
            self.assertEqual(args,(17,socket.SOCK_RAW,0))
            name=DEVICES[len(made)]
            raw=frame(reverse=name=='bmr-wan',payload=b'SECRET THAT IS NOT CAPTURED')[:34]
            sock=Receiver([(raw,[],0,(name,0x8100,4 if name=='bmr-tap1' else 0,1,b''))])
            made.append(sock); return sock
        def ready(socks,*args):
            available=[sock for sock in socks if sock.frames]
            if not available: capture.stop.set()
            return available,[],[]
        with tempfile.TemporaryDirectory() as directory:
            output=pathlib.Path(directory)/'headers.jsonl'; capture=LCPCapture(output,ROWS)
            with patch('lcp_capture.interface_identity',return_value=IDENTITY), patch('lcp_capture.socket.socket',side_effect=create), \
                 patch('lcp_capture.socket.AF_PACKET',17,create=True), patch('lcp_capture.select.select',side_effect=ready):
                self.assertIs(capture.start(),capture)
                report=capture.finish()
            self.assertTrue(report['complete']); self.assertTrue(report['stopped'])
            self.assertEqual(report['interfaceRecords'],{name:1 for name in DEVICES})
            self.assertEqual(report['records'],2); self.assertEqual(report['artifact']['bytes'],output.stat().st_size)
            self.assertEqual(len(report['artifact']['sha256']),64)
            self.assertNotIn('SECRET',output.read_text()); self.assertTrue(all(sock.closed for sock in made))
            self.assertTrue(capture.stream.closed); self.assertIs(capture.finish(),report)
            for sock in made:
                self.assertEqual(sock.calls.count(('blocking',False)),1)
                self.assertTrue(all(call[:2]!=(263,1) for call in sock.calls))
            with self.assertRaises(ValueError): capture.start()

    def test_stop_drain_ceiling_is_visible_and_cannot_hide_an_incomplete_close(self):
        capture=LCPCapture('unused',ROWS); capture.started=0; capture.identities=IDENTITY; capture.stream=io.BytesIO(); capture.stop.set()
        sock=Receiver([(frame()[:34],[],0,('bmr-tap1',0x8100,0,1,b''))]); capture.sockets={sock:'bmr-tap1'}
        with patch('lcp_capture.now',side_effect=[1,1,1.3]), patch('lcp_capture.interface_identity',return_value=IDENTITY), \
             patch('lcp_capture.select.select',return_value=([sock],[],[])): capture._read()
        self.assertEqual(capture.report['endReason'],'controller-stop'); self.assertTrue(capture.report['incompleteClose'])
        self.assertEqual(capture.report['records'],1)

    def test_finish_is_idempotent_and_interrupt_during_join_still_closes_all(self):
        capture=LCPCapture('unused',ROWS); capture.identities=IDENTITY; capture.stream=io.BytesIO()
        capture.thread=Mock(); capture.thread.join.side_effect=KeyboardInterrupt(); capture.thread.is_alive.return_value=False
        socks=[Receiver(drops=1),Receiver()]; capture.sockets=dict(zip(socks,DEVICES))
        with patch('lcp_capture.interface_identity',return_value=IDENTITY): report=capture.finish()
        self.assertTrue(all(sock.closed for sock in socks)); self.assertTrue(capture.stream.closed)
        self.assertFalse(report['complete']); self.assertTrue(any('KeyboardInterrupt' in e for e in report['errors']))
        calls=[len(sock.calls) for sock in socks]
        self.assertIs(capture.finish(),report)
        self.assertEqual([len(sock.calls) for sock in socks],calls)


if __name__ == '__main__': unittest.main()
