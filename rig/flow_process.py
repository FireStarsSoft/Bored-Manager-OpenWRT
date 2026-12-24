"""Bounded /proc observation of the forwarding child created by this runner.

Diagnostic only: no ptrace, signals, socket options or shared-host tracing.
Kernel stacks and TCP queues help separate a peer process stall from routing.
"""
import json
import pathlib
import threading

from elapsed_clock import now

MAX_BYTES = 4 * 1024 * 1024


def identity(root, pid):
    base = pathlib.Path(root)/str(pid)
    stat = (base/'stat').read_text().rsplit(')', 1)[1].split()
    return dict(pid=pid, parent=int(stat[1]), start=stat[19],
                argv=[p.decode() for p in (base/'cmdline').read_bytes().split(b'\0') if p])


def tcp_rows(text, port):
    # /proc/net/tcp represents these IPv4 addresses as little-endian words.
    endpoint = '0100400A:'+format(port, '04X')
    matched = [line.strip() for line in text.splitlines()[1:]
               if len(line.split()) >= 10 and line.split()[1] == endpoint]
    return dict(timeWait=sum(line.split()[3] == '06' for line in matched),
                live=[line for line in matched if line.split()[3] != '06'])


def task_rows(base):
    rows = []
    tids = sorted((base/'task').iterdir(), key=lambda path: int(path.name))
    if len(tids) > 64: raise ValueError('forwarding thread observation exceeds 64')
    for task in tids:
        try:
            rows.append(dict(tid=int(task.name), stat=(task/'stat').read_text(),
                wchan=(task/'wchan').read_text(), stack=(task/'stack').read_text(),
                children=(task/'children').read_text().split()))
        except (FileNotFoundError, ProcessLookupError): continue  # Thread exited during the read.
    return rows


class FlowProcessCapture:
    def __init__(self, output, raw, rig, process, argv, *, proc='/proc'):
        self.output, self.raw, self.rig = pathlib.Path(output), pathlib.Path(raw), pathlib.Path(rig)
        self.proc = pathlib.Path(proc); self.expected = identity(self.proc, process.pid)
        if (self.expected['argv'] != [str(arg) for arg in argv]
                or str(self.rig/'transport-vm.py') not in argv
                or argv[-2:] != ['--output', str(self.raw)]):
            raise ValueError('observer child differs from the owned forwarding command')
        self.process = process; self.stop = threading.Event(); self.thread = None
        self.report = dict(complete=False, diagnosticOnly=True, identity=self.expected,
            samples=0, bytes=0, maxBytes=MAX_BYTES, maxSeconds=900, errors=[])

    def sample(self):
        if identity(self.proc, self.process.pid) != self.expected:
            raise ValueError('forwarding PID/start/argv changed')
        base = self.proc/str(self.process.pid)
        rows = task_rows(base)
        children = sorted({int(pid) for row in rows for pid in row['children']})
        if len(children) > 16: raise ValueError('forwarding child count exceeds 16')
        clients = []
        for pid in children:
            try:
                child = identity(self.proc, pid)
                if child['parent'] != self.process.pid: raise ValueError('child parent changed')
                # Owned children also include SSH/ip inventory and fork/exec
                # transitions; parent/start checks exclude unrelated processes.
                tasks = task_rows(self.proc/str(pid))
                if identity(self.proc, pid) != child: continue
                clients.append(dict(identity=child, tasks=tasks))
            except (FileNotFoundError, ProcessLookupError): continue
        port = None
        try:
            value = json.loads(self.raw.read_text())
            port = value.get('listeners', {}).get('tcpPort')
        except (FileNotFoundError, json.JSONDecodeError): pass  # Initial report is not yet published.
        sockets = tcp_rows((base/'net/tcp').read_text(), port) if type(port) is int else None
        return dict(at=now(), tasks=rows, clients=clients, tcpPort=port, sockets=sockets)

    def start(self):
        self.stream = self.output.open('x'); self.started = now()
        self.thread = threading.Thread(target=self._read, daemon=True); self.thread.start()

    def _read(self):
        try:
            while not self.stop.is_set():
                if self.process.poll() is not None:
                    self.report['endReason'] = 'child-exited'; return
                if now()-self.started >= 900:
                    self.report['endReason'] = 'time-limit'; return
                try: row = self.sample()
                except (FileNotFoundError, ProcessLookupError):
                    if self.process.poll() is not None:
                        self.report['endReason'] = 'child-exited'; return
                    raise
                line = json.dumps(row)+'\n'; size = len(line.encode())
                if self.report['bytes']+size > MAX_BYTES:
                    self.report['endReason'] = 'byte-limit'; return
                self.stream.write(line); self.stream.flush()
                self.report['samples'] += 1; self.report['bytes'] += size
                self.stop.wait(.25)
            self.report['endReason'] = 'controller-stop'
        except Exception as error:
            self.report['errors'].append(type(error).__name__+': '+str(error))

    def finish(self):
        self.stop.set(); self.thread.join(timeout=5)
        self.report['stopped'] = not self.thread.is_alive()
        if self.thread.is_alive():
            self.report['errors'].append('process observer did not stop')
        else: self.stream.close()
        self.report['complete'] = (self.report['stopped'] and self.report['samples'] > 0
            and self.report.get('endReason') in ['child-exited', 'controller-stop'] and not self.report['errors'])
        return self.report
