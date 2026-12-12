"""Bounded tracing with the already verified musl strace, isolated VMs only.

The caller owns the target lock. Stage while SSH works; capture and retrieve
through serial even when ubus or SSH subsequently becomes unavailable.
"""
import base64
import pathlib
import re

from lab_session import digest
from rig_cases import RIG
from rig_runner import fingerprint


# strace 6.17 from the pinned OpenWrt SDK build, previously exercised with
# SIGTERM detach. This helper neither downloads nor builds a diagnostic tool.
BINARY_SHA256 = '2f9e2f25b6849ebb1ef8189a9685b34b1277e34d47ef8e6c69076f7e495088ee'
ROLES = ('netifd', 'ubusd')
CAPTURE_BYTES = 65536


def verified_binary(path):
    path = pathlib.Path(path).resolve()
    if not path.is_file() or fingerprint(path) != BINARY_SHA256:
        raise ValueError('requires the previously verified strace 6.17 musl binary')
    return path


def serial_file(body, name):
    """A truncated trace stays explicitly partial; malformed transfer fails."""
    body = body.replace('\r', '')
    hits = re.findall(r'(?:^|\n)BM_TRACE_FILE_BEGIN\n(.*?)\nBM_TRACE_FILE_END\n', body, re.S)
    if len(hits) != 1:
        raise ValueError('missing or duplicate trace transfer')
    lines = hits[0].splitlines()
    if len(lines) < 2 or not re.fullmatch(r'[0-9a-f]{64}', lines[0]) or not lines[1].isdigit():
        raise ValueError('trace transfer metadata unread')
    data = base64.b64decode(''.join(lines[2:]), validate=True)
    size = int(lines[1])
    if len(data) != min(size, CAPTURE_BYTES) or (size <= CAPTURE_BYTES and digest(data) != lines[0]):
        raise ValueError('trace transfer length or checksum differs')
    return data, dict(name=name, originalSha256=lines[0], originalBytes=size,
                     capturedBytes=len(data), capturedSha256=digest(data), truncated=size > CAPTURE_BYTES)


class TraceSession:
    def __init__(self, vm, binary):
        self.vm, self.binary = vm, verified_binary(binary)
        self.staged = False

    def stage(self):
        vm = self.vm
        vm.check('trace hostname and architecture', vm.read('trace-host',
            'cat /proc/sys/kernel/hostname; uname -m').decode().splitlines() == [vm.hostname, 'x86_64'])
        vm.upload('diagnostic-strace', self.binary.read_bytes())
        vm.run('trace-executable', 'chmod 700 '+vm.remote+'/diagnostic-strace')
        vm.upload('diagnostic-trace.sh', (RIG/'vm-trace.sh').read_bytes())
        vm.upload('diagnostic-file.sh', (RIG/'vm-trace-transfer.sh').read_bytes())
        vm.run('trace-shell-syntax', 'sh -n '+vm.remote+'/diagnostic-trace.sh')
        # Exercise the actual transfer before attaching to any process.
        raw = vm.read('trace-transfer-preflight', 'sh '+vm.remote+'/diagnostic-file.sh '+vm.remote+' diagnostic-file.sh').decode()
        data, meta = serial_file(raw, 'diagnostic-file.sh')
        vm.check('trace transfer matches the staged helper', data == (RIG/'vm-trace-transfer.sh').read_bytes() and not meta['truncated'])
        self.staged = True
        vm.report['diagnosticTracer'] = dict(binarySha256=BINARY_SHA256, source='previously verified SDK build',
            maxSecondsPerProcess=10, capturedBytesPerFile=CAPTURE_BYTES, acceptance=False)
        vm.save()

    def capture(self, role, label):
        if not self.staged or role not in ROLES or not re.fullmatch(r'[a-z0-9-]+', label):
            raise ValueError('unstaged or invalid diagnostic capture')
        vm = self.vm
        # The shell has its own lifetime/output bounds even if the host exits.
        vm.console('sh '+vm.remote+'/diagnostic-trace.sh '+vm.remote+' '+role+
            '; bm_trace_rc=$?; echo BM_TRACE_EXIT:$bm_trace_rc; true', label, seconds=25)
        body = (vm.out/(label+'.console')).read_text(errors='replace').replace('\r', '')
        exits = re.findall(r'(?:^|\n)BM_TRACE_EXIT:([0-9]+)\n', body)
        if len(exits) != 1:
            raise ValueError('trace helper exit unread')
        report = dict(role=role, helperExit=int(exits[0]), files=[])
        vm.report.setdefault('syscallDiagnostics', {})[label] = report; vm.save()
        for suffix in ['trace', 'meta', 'stderr']:
            name = role+'.'+suffix; remote = vm.remote+'/'+name
            command = 'sh '+vm.remote+'/diagnostic-file.sh '+vm.remote+' '+name
            vm.console(command, label+'-'+suffix, seconds=45)
            data, meta = serial_file((vm.out/(label+'-'+suffix+'.console')).read_text(errors='replace'), name)
            (vm.out/(label+'.'+suffix)).write_bytes(data); report['files'].append(meta); vm.save()
        report['complete'] = report['helperExit'] == 0 and not any(row['truncated'] for row in report['files'])
        vm.save()
        return report
