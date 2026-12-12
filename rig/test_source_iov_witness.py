"""Literal syscall/frame evidence; no live lifecycle or correspondence grant."""
import copy
import unittest
from unittest.mock import patch

import notify_wire_path as witness

FRAME = bytes.fromhex(
    '000a123401020304 00000050'
    '03000008 00000042'
    '04000013 696e746572666163652e646f776e00 00'
    '07000028'
    '83000014 0009 696e74657266616365 00 77616e00'
    '8700000d 0002 757000000000 00 000000'
    '0a000005 01 000000')
STREAM = dict(boot='12345678-1234-1234-1234-123456789abc', pid=101,
    start_ticks=1010, fd_table_generation=1, fd=5, socket_inode=10100,
    socket_epoch=1, direction='write')


def syscall(body=FRAME, *, fd=5, lengths=None, returned=None, call='sendmsg'):
    lengths = [8, len(body)-8] if lengths is None else lengths
    spans = []; offset = 0
    for length in lengths:
        data = body[offset:offset+length]; offset += length
        spans.append('{iov_base="'+''.join('\\x%02x' % b for b in data)+'", iov_len='+str(length)+'}')
    args = ('{msg_name=NULL, msg_namelen=0, msg_iov=['+ ', '.join(spans)+'], msg_iovlen='+str(len(spans))+
        ', msg_controllen=0, msg_flags=0}, 0')
    result = len(body) if returned is None else returned
    tail = '-1 EAGAIN (Resource temporarily unavailable)' if result == -1 else str(result)
    return ('1.000001 '+call+'('+str(fd)+', '+args+') = '+tail+' <0.000002>\n').encode()


def record(raw=None, pid=101): return dict(taskPid=pid, raw=syscall() if raw is None else raw)
def run(records, stream=None):
    return witness.source_iov_candidates(records, stream=copy.deepcopy(STREAM if stream is None else stream))


class SourceIovWitnessTests(unittest.TestCase):
    def test_literal_whole_send_is_boundary_candidate_without_stream_alignment_claim(self):
        result=run([record()]); self.assertTrue(result['complete'])
        self.assertEqual(result['candidateCount'],1)
        one=result['candidates'][0]
        self.assertEqual(bytes.fromhex(one['frameHex']),FRAME)
        self.assertEqual((one['sequence'],one['peer'],one['notification']['objectId']),(0x1234,0x01020304,66))
        self.assertEqual(one['notification']['methodHex'],b'interface.down'.hex())
        self.assertFalse(one['boundaryQualified']); self.assertTrue(result['censored'])
        self.assertFalse(result['candidateReplayCensored'])
        for key in ('acceptance','liveReady','measurementComplete','sourceComplete','fdEpochQualified',
                    'taskQualified','sourceCorrespondenceQualified','lifecycleQualified','budgetQualified','clockQualified'):
            self.assertIs(result[key],False,key)
        for key in ('sourcePublished','deliveryDrop','globalBacklog'): self.assertIsNone(result[key])

    def test_repeated_identical_frames_and_sequence_decrease_remain_ordered_occurrences(self):
        frames=[]
        for seq in (65535,65535,0,1): frames.append(FRAME[:2]+seq.to_bytes(2,'big')+FRAME[4:])
        result=run([record(syscall(body)) for body in frames]); self.assertTrue(result['complete'])
        self.assertEqual([x['occurrence'] for x in result['candidates']],[1,2,3,4])
        self.assertEqual([x['sequence'] for x in result['candidates']],[65535,65535,0,1])
        self.assertEqual([x['sequenceDecreaseGenerationCandidate'] for x in result['candidates']],[0,0,1,1])
        self.assertEqual(result['candidates'][0]['sha256'],result['candidates'][1]['sha256'])
        self.assertIsNone(result['sourcePublished'])

    def test_partial_retry_shapes_zero_and_failed_send_are_unknown_not_zero(self):
        bodies=[syscall(returned=0),syscall(returned=3),syscall(returned=-1),
                syscall(FRAME[3:],lengths=[5,len(FRAME)-8]),
                syscall(FRAME[8:],lengths=[len(FRAME)-8])]
        for raw in bodies:
            with self.subTest(raw=raw[:40]):
                result=run([record(raw)])
                self.assertFalse(result['complete']); self.assertTrue(result['candidateReplayCensored'])
                self.assertEqual(result['candidateCount'],0); self.assertIsNone(result['sourcePublished'])
                self.assertIsNone(result['deliveryDrop']); self.assertTrue(result['errors'])

    def test_other_fd_task_read_direction_and_writev_cannot_adopt_source_identity(self):
        for row in (record(syscall(fd=6)),record(pid=102),record(syscall(call='writev'))):
            with self.subTest(row=row):
                result=run([row]); self.assertFalse(result['complete']); self.assertEqual(result['candidateCount'],0)
        result=run([record()],{**STREAM,'direction':'read'}); self.assertFalse(result['complete'])

    def test_malformed_blob_extra_frame_truncation_ellipsis_and_ancillary_refused(self):
        bad=[syscall(FRAME[:-1]),syscall(FRAME+FRAME),syscall(b'\x01'+FRAME[1:]),
             syscall().replace(b'msg_controllen=0',b'msg_controllen=1'),
             syscall().replace(b'iov_len=8',b'iov_len=8...'),syscall()[:-1],b'unknown\n']
        for raw in bad:
            with self.subTest(raw=raw[:30]):
                result=run([record(raw)]); self.assertFalse(result['complete'])
                self.assertEqual(result['candidateCount'],0); self.assertIsNone(result['sourcePublished'])

    def test_invalid_typed_declarations_and_caps_never_grant_empty_zero(self):
        for key,value in (('pid',True),('pid',4194305),('fd',True),('start_ticks',0),
                          ('socket_inode',-1),('boot','bad'),('socket_epoch',2**64)):
            with self.subTest(key=key):
                result=run([record()],{**STREAM,key:value}); self.assertFalse(result['complete'])
        for rows in ([],[record(pid=True)],[dict(taskPid=101,raw='text')],
                     [record(b'x'*(witness.MAX_RECORD_BYTES+1))],[record()]*(witness.MAX_RECORDS+1)):
            result=run(rows); self.assertFalse(result['complete']); self.assertIsNone(result['sourcePublished'])

    def test_bad_attempt_retained_then_independent_whole_frame_does_not_clear_censoring(self):
        rows=[record(syscall(returned=3)),record()]; before=copy.deepcopy(rows)
        result=run(rows); self.assertFalse(result['complete']); self.assertEqual(result['candidateCount'],1)
        self.assertEqual(result['candidates'][0]['ordinal'],2)
        self.assertEqual(len(result['records']),2); self.assertIn('error',result['records'][0])
        self.assertFalse(result['sourceComplete']); self.assertIsNone(result['sourcePublished'])
        self.assertEqual(rows,before)

    def test_shared_encoded_byte_cap_refuses_batch_before_adopting_partial_prefix(self):
        raw=syscall()
        with patch.object(witness,'MAX_BYTES',len(raw)*2-1):
            result=run([record(raw),record(raw)])
        self.assertFalse(result['complete']); self.assertEqual(result['candidateCount'],0)
        self.assertIn('shared source byte cap',result['firstError']['error'])
        self.assertIsNone(result['sourcePublished']); self.assertTrue(result['censored'])

    def test_other_valid_message_type_cannot_become_notify_by_projection(self):
        other=FRAME[:1]+bytes([0])+FRAME[2:]
        result=run([record(syscall(other))]); self.assertTrue(result['complete'])
        self.assertEqual(result['candidateCount'],1)
        self.assertEqual(result['candidates'][0]['messageType'],0)
        self.assertIsNone(result['candidates'][0]['notification'])
        self.assertFalse(result['sourceComplete']); self.assertIsNone(result['deliveryDrop'])
