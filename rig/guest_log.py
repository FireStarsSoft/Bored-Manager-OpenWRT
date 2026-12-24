"""Bounded read-only logread capture for an owned VM diagnostic window."""
import contextlib
import hashlib
import json
import pathlib
import runpy
import subprocess
import sys

from rig_runner import fingerprint, save_json

MAX_BYTES = 16 * 1024**2


def binding_view(vm, label):
    """Record allocator readiness; do not wait, flush or trigger a pass.

    PPP inventory and the binding daemon have separate caches. Keep the
    allocator's actual view beside a cold-boot test's PPP-ready observation.
    Every raw reply is retained by LabSession, including incomplete pages.
    """
    page_next = runpy.run_path(str(pathlib.Path(__file__).with_name('diagnose-vm.py')))['page_next']
    info = vm.call(label+'-info', 'bm.wanbind', 'info')
    stats = vm.call(label+'-stats', 'bm.wanbind', 'stats')
    result = dict(acceptance=False, complete=False, info=info, stats=stats, pages=[], problems=[])
    offset = 0
    for _ in range(12):
        page = vm.call(label+'-wans-'+str(offset), 'bm.wanbind', 'wans', dict(offset=offset, limit=500))
        result['pages'].append(page)
        offset, problem = page_next(page, 'wans', offset)
        if problem:
            result['problems'].append(problem)
        if offset is None:
            break
    else:
        result['problems'].append('binding WAN view exceeded diagnostic cap of 6000 rows')
    for name, value in [('info', info), ('stats', stats)]:
        if not isinstance(value, dict) or value.get('ok') is False or value.get('read') is False or value.get('complete') is False:
            result['problems'].append(name+' unread or incomplete')
    if not isinstance(info, dict) or info.get('read') is not True or info.get('complete') is not True or not isinstance(info.get('instances'), list):
        result['problems'].append('binding readiness fields missing')
    if not isinstance(stats, dict) or any(not isinstance(stats.get(key), dict) for key in ['passTotals', 'netifd']):
        result['problems'].append('binding counter fields missing')
    result['complete'] = not result['problems']
    save_json(vm.out/(label+'.json'), result)
    return dict(complete=result['complete'], acceptance=False, file=label+'.json',
                sha256=fingerprint(vm.out/(label+'.json')), problems=result['problems'])


LIMITED_EXEC = (
    "import os,resource,sys; limit=int(sys.argv[1]); "
    "resource.setrlimit(resource.RLIMIT_FSIZE,(limit,limit)); "
    "os.execvp(sys.argv[2],sys.argv[2:])"
)


class GuestLog:
    def __init__(self, ssh, directory, label):
        self.stdout = pathlib.Path(directory)/(label+'-live.log')
        self.stderr = pathlib.Path(directory)/(label+'-live.stderr')
        self.result = None
        self.sticky_captures = []
        with self.stdout.open('xb') as output, self.stderr.open('xb') as errors:
            # A cold window may already have a packet-reader thread. Apply the
            # file limit in a fresh interpreter, then exec the same owned SSH
            # process; never run a Python preexec callback in that parent.
            self.child = subprocess.Popen([sys.executable, '-c', LIMITED_EXEC, str(MAX_BYTES), *ssh, 'logread -f'],
                stdin=subprocess.DEVNULL, stdout=output, stderr=errors, start_new_session=True)

    def sticky(self, vm, label):
        """Retain a persisted state read, keeping diagnostic errors separate."""
        result = dict(label=label, complete=False, acceptance=False)
        try:
            answer = vm.run(label, 'cat /etc/bm/state/wanbind-rig_clients.json', expected=None)
            if answer.returncode != 0 or answer.stderr:
                raise ValueError('persisted sticky read failed or returned stderr')
            raw = answer.stdout
            value = json.loads(raw)
            if (not isinstance(value, dict) or type(value.get('schema')) is not int or value['schema'] != 1
                    or any(not isinstance(value.get(key), dict) for key in ['sticky', 'assignedAt', 'held'])):
                raise ValueError('persisted sticky state unread or unsupported')
            result.update(complete=True, bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                          storedChoices=len(value['sticky']))
        except (Exception, KeyboardInterrupt) as error:
            result['error'] = type(error).__name__+': '+str(error)
        self.sticky_captures.append(result)
        return result

    @contextlib.contextmanager
    def recovery(self, vm, label):
        """Keep the owned child through recovery and always reap it on exit."""
        try:
            yield
        finally:
            try:
                self.sticky(vm, label+'-sticky-after-recovery')
            finally:
                self.finish()

    def finish(self):
        if self.result is not None:
            return self.result
        early = self.child.poll() is not None
        forced = False
        if not early:
            self.child.terminate()
            try:
                self.child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                forced = True
                self.child.kill()
                self.child.wait(timeout=5)
            except KeyboardInterrupt:
                forced = True
                self.child.kill()
                self.child.wait(timeout=5)
        sizes = [p.stat().st_size for p in [self.stdout, self.stderr]]
        self.result = dict(complete=not early and not forced and 0 < sizes[0] < MAX_BYTES and sizes[1] == 0
                          and all(row['complete'] for row in self.sticky_captures),
            acceptance=False, exitedBeforeStop=early, forcedKill=forced,
            exitCode=self.child.returncode, maximumBytesPerFile=MAX_BYTES,
            stdout=dict(file=self.stdout.name, bytes=sizes[0], sha256=fingerprint(self.stdout)),
            stderr=dict(file=self.stderr.name, bytes=sizes[1], sha256=fingerprint(self.stderr)),
            stickyCaptures=self.sticky_captures,
            scope='logread history and live output after SSH became available, including recovery; earlier events may have left the guest ring')
        return self.result
