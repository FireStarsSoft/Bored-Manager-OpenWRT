"""Run one pinned argv through the rig's bounded native command API.

The command owns its business checks. This launcher retains raw output,
sampled resources and independent input/source closing evidence.
"""
import argparse
import hashlib
import json
import os
import pathlib
import re
import signal
import stat
import sys
import time
import types

PER_FILE = 8 << 20
TOTAL = 32 << 20
STDERR = 16384
SPEC_BYTES = 65536
DEFAULT_CPU_SECONDS = 75
MAX_CPU_SECONDS = 300
NATIVE_KEYS = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_uid', 'st_gid',
               'st_size', 'st_mtime_ns', 'st_ctime_ns')


def need(value, message):
    if not value:
        raise ValueError('bounded command: '+message)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, 'duplicate command-spec key')
        result[key] = value
    return result


def command_spec(body):
    return _command_spec_value(json.loads(body, object_pairs_hook=unique_object))


def _command_spec_value(value):
    fields = {'schema', 'argv', 'timeout', 'stdout_cap', 'stderr_cap',
              'aggregate_cap', 'resource_telemetry'}
    need(type(value) is dict, 'exact command-spec fields')
    hard = value.get('hard_output', False)
    need(type(hard) is bool, 'explicit hard_output bool')
    optional = {'cpu_seconds', 'hard_output'}
    required = fields | ({'python_script', 'controller_output_caps'} if hard else set())
    need(required <= set(value) <= required | optional, 'exact command-spec fields')
    need(type(value['schema']) is int and value['schema'] == 1, 'command-spec schema')
    argv = value['argv']
    need(type(argv) is list and 0 < len(argv) <= 256 and
         all(type(arg) is str and arg and '\0' not in arg and len(arg.encode()) <= 8192 for arg in argv)
         and sum(len(arg.encode()) for arg in argv) <= SPEC_BYTES and pathlib.PurePosixPath(argv[0]).is_absolute(),
         'bounded explicit argv; no shell string')
    for key, maximum in [('timeout', 1800), ('stdout_cap', PER_FILE), ('stderr_cap', STDERR)]:
        need(type(value[key]) is int and 0 < value[key] <= maximum, 'finite '+key)
    need(type(value['aggregate_cap']) is int and
         0 < value['aggregate_cap'] <= value['stdout_cap']+value['stderr_cap'], 'finite aggregate cap')
    need(type(value['resource_telemetry']) is bool, 'explicit telemetry bool')
    if 'cpu_seconds' in value:
        need(type(value['cpu_seconds']) is int and 1 <= value['cpu_seconds'] <= MAX_CPU_SECONDS,
             'finite cpu_seconds')
    if hard:
        name = value['python_script']
        need(type(name) is str and len(name.encode('utf-8')) <= 8192, 'bounded Python manifest member')
        rel = pathlib.PurePosixPath(name)
        need(not rel.is_absolute() and rel.suffix == '.py' and str(rel) == name and
             all(part not in ('', '.', '..') for part in rel.parts), 'canonical Python manifest member')
        caps = value['controller_output_caps']
        need(type(caps) is dict and set(caps) == {'command', 'result', 'aggregate'},
             'exact controller output caps')
        need(all(type(caps[key]) is int and 0 < caps[key] <= PER_FILE
                 for key in ('command', 'result')), 'finite controller role caps')
        need(type(caps['aggregate']) is int and
             3*caps['command']+caps['result'] <= caps['aggregate'] <= TOTAL-PER_FILE-STDERR-2,
             'finite controller allocation 3C+R<=B')
    return value


def _hard_python_argv(spec, bundle, python):
    """Bind the direct Python entry; this does not attest its import closure."""
    root = pathlib.Path(bundle['source'])
    need(root.is_absolute() and root.resolve(strict=True) == root, 'canonical frozen source root')
    member = spec['python_script']
    need(member in bundle['opening'], 'Python script is a frozen manifest member')
    target = root/member
    need(target.resolve(strict=True) == target and not target.is_symlink(), 'exact frozen Python script')
    argv = spec['argv']
    need(len(argv) >= 2 and argv[0] == str(python) and argv[1] == str(target),
         'direct qualified Python/script argv; no interpreter flags or modes')
    body, opening = observe_file(bundle, target, PER_FILE)
    frozen = bundle['opening'][member]
    need(opening['pin']['sha256'] == frozen['sha256'] and len(body) == frozen['bytes'] and
         opening['native'] == frozen['native'], 'frozen Python script correspondence')
    return target, opening


class _HardOutputWriter:
    """Local fixed-role publisher; no generic Writer or temporary-file fallback."""
    COMMAND_FILES = {'spawn-intent': 'command-spawn-intent.json',
                     'running': 'command-running.json', 'finished': 'command.json'}

    DIRECTORY_KEYS = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid')

    @classmethod
    def directory_identity(cls, stamp):
        need(stat.S_ISDIR(stamp.st_mode), 'owned controller root directory')
        return tuple(getattr(stamp, key) for key in cls.DIRECTORY_KEYS)

    def __init__(self, root, bundle, caps, *, root_identity):
        need(type(caps) is dict and set(caps) == {'command', 'result', 'aggregate'},
             'exact controller output caps')
        need(all(type(caps[key]) is int and 0 < caps[key] <= PER_FILE
                 for key in ('command', 'result')), 'finite controller role caps')
        need(type(caps['aggregate']) is int and
             3*caps['command']+caps['result'] <= caps['aggregate'] <= TOTAL-PER_FILE-STDERR-2,
             'finite controller allocation 3C+R<=B')
        need(type(root_identity) is tuple and len(root_identity) == 5 and
             all(type(value) is int for value in root_identity) and stat.S_ISDIR(root_identity[2]),
             'explicit owned controller root identity')
        self.root, self.bundle, self.caps = pathlib.Path(root), bundle, dict(caps)
        self.root_identity = root_identity
        need(self.directory_identity(self.root.lstat()) == root_identity,
             'controller root replaced before writer binding')
        self.used, self.poisoned = 0, False
        self.roles, self.pins, self.attempts, self.raw_errors = set(), {}, [], []

    @staticmethod
    def _native(stamp):
        return tuple(getattr(stamp, key) for key in NATIVE_KEYS)

    def verify(self):
        need(self.directory_identity(self.root.lstat()) == self.root_identity, 'controller root replacement')
        for pin in self.pins.values():
            path = pathlib.Path(pin['path'])
            need(self._native(path.lstat()) == tuple(pin['native']), 'controller attachment replacement')
            body, actual = self.bundle['read_file'](path, pin['bytes']+1)
            need(len(body) == pin['bytes'] and actual['sha256'] == pin['sha256'] and
                 self._native(path.lstat()) == tuple(pin['native']), 'controller attachment/body drift')

    def publish(self, record):
        state = record.get('state')
        need(state in self.COMMAND_FILES, 'fixed command publication state')
        if state != 'spawn-intent':
            need('command-spawn-intent.json' in self.roles, 'publication follows spawn intent')
        if state == 'running':
            need('command.json' not in self.roles, 'running precedes finished')
        return self.write(self.COMMAND_FILES[state], record)

    def write(self, name, value):
        need(name in (*self.COMMAND_FILES.values(), 'result.json'), 'fixed controller publication role')
        need(name not in self.roles and not self.poisoned, 'controller role repeated or writer poisoned')
        cap = self.caps['result' if name == 'result.json' else 'command']
        need(self.used+cap <= self.caps['aggregate'], 'controller allocation exceeded')
        self.roles.add(name)
        self.used += cap  # Reserve the full failed/partial role slot before encoding or birth.
        attempt = dict(name=name, cap=cap, bytes=None, written=0, writeCountKnown=True,
                       born=False, fileCloseAttempted=False, fileClosed=None,
                       directoryCloseAttempted=False, directoryClosed=None, errors=[])
        self.attempts.append(attempt)
        fd = directory = None
        primary = None
        pin = None
        def failed(operation, error):
            nonlocal primary
            self.raw_errors.append((operation, error))
            attempt['errors'].append(dict(operation=operation, type=type(error).__name__))
            self.poisoned = True
            if primary is None:
                primary = error
            else:
                primary.add_note('controller '+operation+' failed: '+type(error).__name__)
        try:
            self.verify()
            body = self.bundle['codec']._retirement_json_bounded(value, cap)
            need(type(body) is bytes and len(body) <= cap and body.endswith(b'\n'),
                 'bounded UTF8-LF controller bytes')
            body.decode('utf-8', errors='strict')
            attempt['bytes'] = len(body)
            directory = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
            directory_opening = os.fstat(directory)
            need(self.directory_identity(directory_opening) == self.root_identity and
                 self._native(directory_opening) == self._native(self.root.lstat()),
                 'owned controller directory attachment')
            target = self.root/name
            fd = os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW,
                         0o600, dir_fd=directory)
            attempt['born'] = True
            opened = os.fstat(fd)
            need(stat.S_ISREG(opened.st_mode) and opened.st_nlink == 1 and opened.st_size == 0 and
                 self._native(opened) == self._native(target.lstat()), 'exclusive controller FD attachment')
            try:
                count = os.write(fd, body)
            except BaseException:
                attempt['writeCountKnown'] = False
                attempt['written'] = None
                raise
            if type(count) is not int or not 0 <= count <= len(body):
                attempt['writeCountKnown'] = False
                attempt['written'] = None
                raise OSError('controller write count unknown')
            attempt['written'] = count
            need(count == len(body), 'controller short write; no tail retry')
            os.fsync(fd)
            sealed = os.fstat(fd)
            need(stat.S_ISREG(sealed.st_mode) and sealed.st_nlink == 1 and sealed.st_size == len(body),
                 'controller seal size/type')
            os.lseek(fd, 0, os.SEEK_SET)
            actual = os.read(fd, len(body)+1)
            need(actual == body and os.read(fd, 1) == b'', 'full controller readback/EOF')
            need(self._native(sealed) == self._native(os.fstat(fd)) ==
                 self._native(target.lstat()), 'controller seal native identity')
            pin = dict(path=str(target), bytes=len(body), sha256=hashlib.sha256(actual).hexdigest(),
                       native=list(self._native(sealed)))
            os.fsync(directory)
            directory_final = os.fstat(directory)
            need(self.directory_identity(directory_final) == self.root_identity and
                 self._native(directory_final) == self._native(self.root.lstat()),
                 'controller directory attachment changed')
        except BaseException as error:
            failed('publication', error)
        finally:
            for kind, owned in (('file', fd), ('directory', directory)):
                if owned is not None:
                    attempt[kind+'CloseAttempted'] = True
                    try:
                        os.close(owned)
                        attempt[kind+'Closed'] = True
                    except BaseException as error:
                        failed(kind+'-close', error)
        if primary is not None:
            raise primary
        try:
            need(self.directory_identity(self.root.lstat()) == self.root_identity and
                 self._native(pathlib.Path(pin['path']).lstat()) == tuple(pin['native']),
                 'controller attachment changed after closing')
        except BaseException as error:
            failed('attachment-after-close', error)
            raise
        self.pins[name] = pin
        return pin

def cpu_seconds_argument(value):
    if re.fullmatch('[1-9][0-9]{0,2}', value) is None or int(value) > MAX_CPU_SECONDS:
        raise argparse.ArgumentTypeError('CPU seconds must be an integer from 1 to '+str(MAX_CPU_SECONDS))
    return int(value)


def controller_cpu_limit(seconds):
    """Lower the inherited hard limit, never bypass a tighter enclosing budget."""
    import resource
    need(type(seconds) is int and 1 <= seconds <= MAX_CPU_SECONDS, 'finite controller CPU seconds')
    inherited = resource.getrlimit(resource.RLIMIT_CPU)
    need(inherited[1] == resource.RLIM_INFINITY or seconds <= inherited[1],
         'requested CPU seconds exceed inherited hard limit')
    resource.setrlimit(resource.RLIMIT_CPU, (seconds, seconds))
    applied = resource.getrlimit(resource.RLIMIT_CPU)
    need(applied == (seconds, seconds), 'applied controller CPU limit mismatch')
    return dict(requestedSeconds=seconds, inherited=list(inherited), applied=list(applied),
                scope='supervisor process; children initially inherit it and payload may change its own limits')


def source_bundle(source, manifest_sha):
    """Execute the existing captured-byte bootstrap, then its full guard."""
    source = pathlib.Path(source)
    manifest = source.parent/'source-hashes.json'
    with manifest.open('rb') as stream:
        raw = stream.read(PER_FILE+1)
    need(len(raw) <= PER_FILE and hashlib.sha256(raw).hexdigest() == manifest_sha, 'source manifest SHA')
    hashes = json.loads(raw, object_pairs_hook=unique_object)
    path = source/'rig/diagnose_retirement_bookkeeping.py'
    with path.open('rb') as stream:
        body = stream.read(PER_FILE+1)
    need(len(body) <= PER_FILE and hashlib.sha256(body).hexdigest() == hashes['rig/'+path.name],
         'captured source bootstrap SHA')
    bootstrap = types.ModuleType('captured_bounded_command_bootstrap')
    bootstrap.__file__ = str(path)
    exec(compile(body, str(path), 'exec'), bootstrap.__dict__)
    return bootstrap.source_bundle(source, manifest, manifest_sha), bootstrap.Writer


def observe_file(bundle, path, maximum):
    """Join full metadata to the unchanged FD/body reader's bookends."""
    path = pathlib.Path(path)
    def native():
        stamp = path.lstat()
        return [getattr(stamp, key) for key in NATIVE_KEYS]
    before = native()
    body, pin = bundle['read_file'](path, maximum)
    need(native() == before, 'input native metadata changed')
    return body, dict(pin=pin, native=before)


def run(args, bundle, Writer, deadline):
    path_no_links = bundle['read_file'].__globals__['path_no_links']
    out = path_no_links(args.out)
    need(not out.exists() and not out.is_relative_to(bundle['source']) and
         not pathlib.Path(args.command_spec).is_relative_to(out), 'fresh separate output')
    out.mkdir(mode=0o700, parents=True)
    out_birth = out.lstat()
    writer = None
    hard_requested = False
    script = None
    report = dict(schema=1, complete=False, scope='one bounded command; business outcome is not interpreted',
                  command={}, commandInvoked=False, sourceManifest=bundle['manifest'],
                  specOpening=None, runtimeOpening=None, sourceClosingEqual=None,
                  specClosingEqual=None, runtimeClosingEqual=None, artifactsClosingEqual=None,
                  telemetryRequested=None, telemetryComplete=None,
                  controllerCpuLimit=getattr(args, 'controller_cpu_limit', None),
                  errors=[], primaryNotes=[], closingErrors=[])
    primary = None
    python = pathlib.Path(sys.executable)
    previous = sys.modules.get('resource_observer')
    sys.modules['resource_observer'] = bundle['observer']
    try:
        body, report['specOpening'] = observe_file(bundle, args.command_spec, SPEC_BYTES)
        need(hashlib.sha256(body).hexdigest() == args.command_spec_sha256, 'command-spec SHA')
        value = json.loads(body, object_pairs_hook=unique_object)
        hard_requested = type(value) is dict and value.get('hard_output') is True
        spec = _command_spec_value(value)
        need(spec.get('cpu_seconds', DEFAULT_CPU_SECONDS) == getattr(args, 'cpu_seconds', DEFAULT_CPU_SECONDS),
             'command-spec CPU seconds mismatch')
        report['telemetryRequested'] = spec['resource_telemetry']
        python = pathlib.Path(sys.executable).resolve(strict=True)
        unused, report['runtimeOpening'] = observe_file(bundle, python, PER_FILE)
        need(report['runtimeOpening']['pin']['sha256'] == args.runtime_sha256, 'runtime SHA')
        if hard_requested:
            bundle['guard']()
            script, report['pythonScriptOpening'] = _hard_python_argv(spec, bundle, python)
            writer = _HardOutputWriter(out, bundle, spec['controller_output_caps'],
                root_identity=_HardOutputWriter.directory_identity(out_birth))
            report['controllerRootIdentity'] = list(writer.root_identity)
            report['controllerOutputCaps'] = dict(spec['controller_output_caps'])
        else:
            writer = Writer(out, bundle, TOTAL-PER_FILE-STDERR-2)
        remaining = min(spec['timeout'], deadline-time.monotonic())
        need(remaining > 0, 'operation deadline before command')
        report['commandInvoked'] = True
        hard_kwargs = {'hard_output': True} if hard_requested else {}
        bundle['ds'].bounded_command(spec['argv'], timeout=remaining,
            stdout_cap=spec['stdout_cap'], stderr_cap=spec['stderr_cap'],
            aggregate_cap=spec['aggregate_cap'], resource_telemetry=spec['resource_telemetry'],
            record=report['command'], on_record=(writer.publish if hard_requested else
                lambda record: writer.write('command.json', record)),
            out_dir=out, label='command', **hard_kwargs)
    except BaseException as error:
        primary = error
        report['errors'].append(type(error).__name__+': '+str(error))
        report['primaryNotes'] = list(getattr(error, '__notes__', []))
    finally:
        if previous is None:
            sys.modules.pop('resource_observer', None)
        else:
            sys.modules['resource_observer'] = previous
        try:
            bundle['guard']()
            report['sourceClosingEqual'] = True
        except BaseException as error:
            report['sourceClosingEqual'] = False
            report['closingErrors'].append('source: '+type(error).__name__+': '+str(error))
        for name, opening, path, cap in (
                ('spec', report['specOpening'], args.command_spec, SPEC_BYTES),
                ('runtime', report['runtimeOpening'], python, PER_FILE),
                *([('pythonScript', report.get('pythonScriptOpening'), script, PER_FILE)]
                  if hard_requested else [])):
            if opening is None:
                report[name+'ClosingUnavailable'] = 'opening identity unavailable'
                continue
            try:
                need(observe_file(bundle, path, cap)[1] == opening, name+' closing drift')
                report[name+'ClosingEqual'] = True
            except BaseException as error:
                report[name+'ClosingEqual'] = False
                report['closingErrors'].append(name+': '+type(error).__name__+': '+str(error))
        artifacts = [report['command'].get(name) for name in ('stdout', 'stderr')]
        if all(artifacts):
            try:
                for artifact in artifacts:
                    body, pin = bundle['read_file'](artifact['path'], PER_FILE+1)
                    need(len(body) == artifact['bytes'] and pin['sha256'] == artifact['sha256'], 'raw output closing drift')
                report['artifactsClosingEqual'] = True
            except BaseException as error:
                report['artifactsClosingEqual'] = False
                report['closingErrors'].append('artifacts: '+type(error).__name__+': '+str(error))
        else:
            report['artifactsClosingUnavailable'] = 'both native output records unavailable'
        command = report['command']
        report['telemetryComplete'] = command.get('resourceTelemetry', {}).get('complete')
        report['complete'] = (not report['errors'] and not report['closingErrors'] and
            report['commandInvoked'] and command.get('state') == 'finished' and command.get('exit') == 0 and
            command.get('cleanup') == dict(stopped=True, errors=[], pendingPid=None) and
            all(report[key] is True for key in ('sourceClosingEqual', 'specClosingEqual',
                                               'runtimeClosingEqual', 'artifactsClosingEqual')) and
            (report['telemetryRequested'] is False or report['telemetryComplete'] is True) and
            all(not artifact['truncated'] for artifact in artifacts))
        try:
            if writer is None and not hard_requested:
                writer = Writer(out, bundle, TOTAL-PER_FILE-STDERR-2)
            if writer is not None:
                if hard_requested:
                    writer.verify()
                    report['controllerPublications'] = dict(writer.pins)
                writer.write('result.json', report)
        except BaseException as error:
            if primary is not None:
                primary.add_note('final publication failed: '+type(error).__name__+': '+str(error))
                raise primary from error
            raise
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source-root', 'source-manifest-sha256', 'command-spec',
                 'command-spec-sha256', 'runtime-sha256', 'out'):
        parser.add_argument('--'+name, required=True)
    parser.add_argument('--cpu-seconds', type=cpu_seconds_argument, default=DEFAULT_CPU_SECONDS,
                        help='Finite host controller CPU limit (default 75, maximum 300); must match the hashed spec')
    args = parser.parse_args(argv)
    for value in (args.source_manifest_sha256, args.command_spec_sha256, args.runtime_sha256):
        need(re.fullmatch('[a-f0-9]{64}', value) is not None, 'explicit SHA256')
    need(sys.platform == 'linux' and sys.flags.isolated and sys.dont_write_bytecode,
         'Linux isolated no-bytecode caller')
    source = pathlib.Path(args.source_root)
    need(pathlib.Path(__file__).resolve() == source/'rig/bounded-command.py', 'caller belongs to source')
    import resource
    args.controller_cpu_limit = controller_cpu_limit(args.cpu_seconds)
    resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    def expired(unused, frame):
        raise TimeoutError('bounded caller original1830-second outer fence')
    signal.signal(signal.SIGALRM, expired)
    signal.alarm(1830)
    deadline = time.monotonic()+1800
    os.umask(0o077)
    try:
        bundle, Writer = source_bundle(source, args.source_manifest_sha256)
        report = run(args, bundle, Writer, deadline)
    finally:
        signal.alarm(0)
    print(json.dumps(dict(complete=report['complete'], output=args.out,
                         nativeReturnCode=report['command'].get('exit'), businessOutcomeInterpreted=False)))
    return 0 if report['complete'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
