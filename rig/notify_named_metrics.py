"""Closed sampled backlog publication; selected delivery remains unqualified.

Replay is deterministic evidence, never a live-origin grant. Only the existing
controller's actual QueueWindow, after collect/close and under its lease guard,
can prepare publication. No serialized request or qualification boolean is used.
"""
import copy
import json
import os
from pathlib import Path
import stat

from host_underlay import read_file
import sampled_ubusd_queue as queue
from sampled_ubusd_queue import QueueWindow as _QueueWindow

GENERAL = ('sourceComplete', 'peerSocketQualified', 'exclusiveWriterQualified',
           'descriptorHistoryQualified', 'finiteDescendantNoninterferenceQualified',
           'continuousGraphQualified', 'globalNotifyAccepted', 'acceptance',
           'current500Wan1000LanAccepted')
PROOF_KEYS = ('collectionComplete', 'measurementComplete', 'measurementScope',
              'metric', 'samples', 'intervalMs', 'maxReadNs', 'actualCaptureNs',
              'pid', 'startTicks', 'memoryMethod', 'kernelQueues', 'raw')


class _Publication:
    """In-process result of the guarded closed owner; never a request schema."""
    __slots__ = ('evidence', 'parents', 'window')

    def __init__(self, evidence, parents, window):
        self.evidence, self.parents, self.window = evidence, parents, window


def need(value, why):
    if not value:
        raise ValueError('named backlog '+why)


def refuse_delivery(result, reason='selected source/ingress causal oracle unresolved'):
    result.update(selectedDeliveryMetricQualified=False, deliveryDrop=None)
    result.setdefault('namedMetricEvidence', {})['deliveryDrop'] = dict(
        scope='five selected netifd events to three product receivers',
        intendedEvents=5, intendedObligations=15, value=None,
        selectedDeliveryMetricQualified=False, reasons=[reason])
    if 'metrics' in result:
        result['metrics']['deliveryDrop'] = None
    return result


def demote(result, reason='closed sampled backlog origin absent'):
    refuse_delivery(result)
    result.update(sampledGlobalBacklogMetricQualified=False, globalBacklog=None)
    for key in GENERAL:
        result[key] = False
    if 'metrics' in result:
        result['metrics']['globalBacklog'] = None
    result.setdefault('namedMetricEvidence', {})['globalBacklog'] = dict(
        scope='independent sampled sum of all ubusd client txq_len bytes',
        unit='bytes', value=None, publicationClosed=False, reasons=[reason],
        continuousPeak=False, atomicSnapshot=False,
        kernelQueues=dict(state='unread', unit=None, value=None))


def replay_backlog(raw, *, samples, interval_ms, pid, start_ticks):
    """Pure replay deliberately cannot qualify or publish a live metric."""
    return dict(sampledGlobalBacklogMetricQualified=False, globalBacklog=None,
                observation=queue.analyze(raw, samples=samples,
                    interval_ms=interval_ms, pid=pid, start_ticks=start_ticks))


def real_window(window):
    return type(window) is _QueueWindow


def retained(pin, cap, out):
    need(type(pin) is dict and {'path', 'bytes', 'sha256'} <= set(pin), 'raw pin schema')
    need(type(pin['path']) is str and type(pin['bytes']) is int and
         0 <= pin['bytes'] <= cap and type(pin['sha256']) is str, 'raw pin types/cap')
    need(Path(pin['path']).is_absolute() and Path(pin['path']).parent == Path(out),
         'raw outside owner output')
    body, current = read_file(pin['path'], cap)
    need(all(current[k] == pin[k] for k in ('path', 'bytes', 'sha256')), 'raw pin mismatch')
    for key, value in current.items():
        if key in pin:
            need(pin[key] == value, 'raw physical identity mismatch')
    return body, current


def prepare_backlog(window):
    """Called only by the existing collect/close/guard publication path."""
    need(real_window(window), 'actual QueueWindow required; metadata cannot grant origin')
    window.guard()
    row, vm = window.row, window.vm
    need(vm.report.get('queueMeasurement') is row and vm.profile == window.profile,
         'controller row/profile identity')
    target = queue.target(window.profile)
    need(vm.report.get('target') == target and vm.report.get('ssh') ==
         window.profile['host']+':'+str(window.profile['port']), 'target labeling')
    need(vm.report.get('toolHashes') == window.tools, 'source hashes')
    need(all(row.get(k) is True for k in ('complete', 'collectionComplete',
         'measurementComplete', 'sourceInputsUnchanged')), 'closed collection required')
    cleanup = row.get('cleanup', {})
    need(cleanup.get('complete') is True and cleanup.get('errors') == [] and
         cleanup.get('temporaryState') == 'closed' and
         cleanup.get('directoryOwnershipVerified') is True and
         cleanup.get('helperOwnershipVerified') is True and
         cleanup.get('temporaryDirectory') == vm.remote, 'owned namespace not closed')
    need(window.created is True and window.prepare_attempted is True and
         window.directory is not None and window.staged is not None, 'lifecycle incomplete')
    before = row.get('guestBefore')
    need(before == window.before == row.get('guestAfter') == row.get('guestClosing')
         and type(before) is dict, 'guest epoch/runtime closing')
    need(queue.census_value(json.dumps(before).encode(), vm.hostname) == before,
         'guest census schema')
    need(row.get('probe') == window.probe_pin and
         row.get('probeSourceSha256') == queue.PROBE_SOURCE_SHA256 and
         row.get('exactUbusdSha256') == queue.UBUSD_SHA256 and
         row.get('layout') == queue.LAYOUT and
         all(type(v) is int for v in row.get('layout', {}).values()), 'probe/runtime correspondence')
    commands = row.get('commands')
    need(type(commands) is list and 1 <= len(commands) <= 64, 'command count')
    need(len({c.get('label') for c in commands if type(c) is dict}) == len(commands),
         'command labels')
    parents, samples_raw = [], None
    for command in commands:
        need(type(command) is dict and command.get('state') == 'finished' and
             type(command.get('exit')) is int and command['exit'] == 0 and
             command.get('remoteSystemReturns') == [0] and
             type(command['remoteSystemReturns'][0]) is int and
             command.get('remoteDescendantsUnknown') is False and
             command.get('cleanup', {}).get('stopped') is True and
             command.get('cleanup', {}).get('errors') == [] and
             not command.get('artifactError'), 'command closure')
        stdout_cap = queue.MAX_RAW if command['label'] == 'queue-samples' else 131072
        for channel, cap in (('stdout', stdout_cap), ('stderr', 16384)):
            need(command.get(channel, {}).get('truncated') is False, 'truncated channel')
            body, physical = retained(command[channel], cap, vm.out)
            parents.append(dict(pin=physical, cap=cap))
            if channel == 'stderr':
                need(body == b'bm-decision-command rc=0\n', 'strict child marker')
            elif command['label'] == 'queue-samples':
                need(samples_raw is None, 'duplicate sample command')
                samples_raw = body
    need(samples_raw is not None, 'sample raw absent')
    daemon = before['ubusd']
    proof = replay_backlog(samples_raw, samples=window.samples,
        interval_ms=window.interval_ms, pid=daemon['pid'],
        start_ticks=int(daemon['startTicks']))['observation']
    need(all(row.get(k) == proof[k] for k in PROOF_KEYS), 'collected/replayed proof differs')
    window.guard()
    evidence = dict(scope=proof['measurementScope'], unit='bytes',
        aggregation='maximum observed sum of all ubusd client txq_len bytes at valid samples',
        value=proof['metric']['maximumObservedBytes'], samples=copy.deepcopy(proof['samples']),
        intervalMs=proof['intervalMs'], maxReadNs=proof['maxReadNs'],
        actualCaptureNs=proof['actualCaptureNs'], target=target,
        ssh=vm.report['ssh'], runId=vm.stamp, bootId=before['bootId'],
        ubusdEpoch=copy.deepcopy(daemon), sourceHashes=copy.deepcopy(window.tools),
        probe=copy.deepcopy(window.probe_pin), host=copy.deepcopy(window.host),
        qemu=copy.deepcopy(window.qemu), rawPins=copy.deepcopy(parents),
        sampleWindow=dict(startedNs=proof['samples'][0]['atMonotonicNs'],
            finishedNs=str(int(proof['samples'][-1]['atMonotonicNs'])+proof['samples'][-1]['readNs'])),
        publicationClosed=False, continuousPeak=False, atomicSnapshot=False,
        kernelQueues=copy.deepcopy(proof['kernelQueues']))
    return _Publication(evidence, parents, window)


def attach_backlog(report, publication):
    need(type(publication) is _Publication and real_window(publication.window) and
         report is publication.window.vm.report, 'nonserialized controller publication required')
    verify_backlog(publication)
    demote(report)
    evidence = copy.deepcopy(publication.evidence)
    evidence['publicationClosed'] = True
    report['globalBacklog'] = evidence['value']
    report['metrics']['globalBacklog'] = evidence['value']
    report['sampledGlobalBacklogMetricQualified'] = True
    report['namedMetricEvidence']['globalBacklog'] = evidence


def verify_backlog(publication):
    need(type(publication) is _Publication, 'nonserialized publication required')
    window = publication.window
    need(real_window(window), 'publication owner')
    window.guard()
    for parent in publication.parents:
        need(retained(parent['pin'], parent['cap'], window.vm.out)[1] == parent['pin'],
             'publication raw drift')
    return True


def publication_save_attempt(report, out):
    """Fresh controller-owned save attempt; no preexisting temporary adoption."""
    out = Path(out)
    need(not os.path.lexists(out/'result.tmp'), 'preexisting publication temporary')
    need(not os.path.lexists(out/'unclosed-temp.prefix'), 'temporary retention collision')
    need(not os.path.lexists(out/'unclosed-result.json'), 'final retention collision')
    body = (json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False)+'\n').encode('utf-8')
    need(len(body) <= 32 << 20, 'publication byte cap')
    return body


def _regular_owner(path):
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
         (not hasattr(os, 'getuid') or info.st_uid == os.getuid()), 'publication regular owner')


class publication_saves:
    """Instance-local capture of every save, including ownership/check saves.

    The branch owns a fresh output directory. No generic session method or
    serialized request grants ownership; only calls through this bound instance
    supply an attempted body or a successfully written physical final pin.
    """
    def __init__(self, vm):
        self.vm, self.expected, self.final = vm, None, None
        self.original = vm.save
        self.had_override = 'save' in vm.__dict__
        self.override = vm.__dict__.get('save')
        self.active = False
        self.pending = False

    def __enter__(self):
        need(not os.path.lexists(self.vm.out/'result.json'), 'fresh publication final required')
        publication_save_attempt(self.vm.report, self.vm.out)
        self.vm.save = self.save
        self.active = True
        return self

    def save(self):
        need(not self.pending, 'prior publication save incomplete')
        self.expected = None
        self.expected = publication_save_attempt(self.vm.report, self.vm.out)
        self.pending = True
        self.original()
        path = self.vm.out/'result.json'
        _regular_owner(path)
        body, pin = read_file(path, 32 << 20)
        need(body == self.expected, 'saved final differs from actual attempt')
        self.final = (body, pin)
        self.pending = False

    def restore(self):
        if self.active:
            if self.had_override: self.vm.save = self.override
            else: del self.vm.save
            self.active = False

    def __exit__(self, *unused):
        self.restore()

    def quarantine_final(self):
        """Move our exact final out of the latest-result path before tmp checks.

        A raised post-replace save is recognized by its exact dispatched body;
        otherwise the final must retain the last successful physical pin.
        Refusals and OS errors propagate, retaining original failure evidence.
        This uses the fresh exclusive owner directory, not adversarial atomic CAS.
        """
        out = self.vm.out; source = out/'result.json'; destination = out/'unclosed-result.json'
        if not os.path.lexists(source): return None
        need(not os.path.lexists(destination), 'final retention collision')
        _regular_owner(source)
        body, opening = read_file(source, 32 << 20)
        known = self.final is not None and (body, opening) == self.final
        need(known or (self.expected is not None and body == self.expected), 'foreign publication final')
        with destination.open('xb') as stream:
            stream.write(body); stream.flush(); os.fsync(stream.fileno())
        saved, pin = read_file(destination, 32 << 20)
        need(saved == body and read_file(source, 32 << 20)[1] == opening,
             'final retention identity drift')
        source.unlink()
        return dict(**pin, original=opening)


def preserve_failed_temporary(out, expected=None):
    """Retain a failed save's exact prefix before any demoted re-save.

    The output belongs to the fresh controller and result.tmp was absent at
    dispatch. A prefix must match that attempt, with a physical regular inode.
    Exclusive destination creation never overwrites a retained failure.
    """
    out = Path(out); source = out/'result.tmp'; destination = out/'unclosed-temp.prefix'
    if not os.path.lexists(source): return None
    need(type(expected) is bytes, 'foreign publication temporary; no owned attempt')
    need(not os.path.lexists(destination), 'temporary retention collision')
    info = source.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
         (not hasattr(os, 'getuid') or info.st_uid == os.getuid()), 'temporary regular owner')
    body, opening = read_file(source, 32 << 20)
    need(expected.startswith(body), 'foreign publication temporary prefix')
    with destination.open('xb') as stream:
        stream.write(body); stream.flush(); os.fsync(stream.fileno())
    saved, pin = read_file(destination, 32 << 20)
    need(saved == body and read_file(source, 32 << 20)[1] == opening,
         'temporary retention identity drift')
    source.unlink()
    return dict(**pin, original=opening, expectedBytes=len(expected),
                fullExpectedReport=len(body) == len(expected), partialPrefix=len(body) < len(expected))
