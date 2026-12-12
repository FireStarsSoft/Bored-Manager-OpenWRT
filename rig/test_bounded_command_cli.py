"""One real command, original API cleanup and independently retained closings."""
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).parent
TOOL_PATH = ROOT/'bounded-command.py'
tool = types.ModuleType('bounded_command_cli_tests')
tool.__file__ = str(TOOL_PATH)
exec(compile(TOOL_PATH.read_bytes(), str(TOOL_PATH), 'exec'), tool.__dict__)


def spec(argv, timeout=5):
    return dict(schema=1, argv=argv, timeout=timeout, stdout_cap=8192,
                stderr_cap=4096, aggregate_cap=12288, resource_telemetry=True)


class BoundedCommandSpecTests(unittest.TestCase):
    def test_exact_spec_and_duplicate_unknown_nonfinite_or_shell_domain_refusal(self):
        value = spec(['/usr/bin/python3', '-I', '-B', '-c', 'print(1)'])
        self.assertEqual(tool.command_spec(json.dumps(value)), value)
        self.assertEqual(tool.command_spec(json.dumps(dict(value, cpu_seconds=300)))['cpu_seconds'], 300)
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            tool.command_spec('{"schema":1,"schema":1}')
        for changed in (dict(value, extra=True), dict(value, timeout=True),
                        dict(value, timeout=float('inf')), dict(value, argv='echo hi'),
                        dict(value, argv=['relative']), dict(value, argv=['/bin/x', '\0']),
                        dict(value, resource_telemetry=1), dict(value, stdout_cap=tool.PER_FILE+1),
                        dict(value, aggregate_cap=12289)):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                tool.command_spec(json.dumps(changed))

    def test_cpu_seconds_requires_finite_integer_and_cli_domain(self):
        value = spec(['/usr/bin/python3', '-I', '-B', '-c', 'print(1)'])
        for cpu in (True, False, 0, -1, 301, 75.0, '300', None, float('inf')):
            with self.subTest(cpu=cpu), self.assertRaisesRegex(ValueError, 'finite cpu_seconds'):
                tool.command_spec(json.dumps(dict(value, cpu_seconds=cpu)))
        for raw in ('0', '-1', '301', '75.0', 'inf', 'True', '075', ''):
            with self.subTest(raw=raw), self.assertRaises(tool.argparse.ArgumentTypeError):
                tool.cpu_seconds_argument(raw)
        self.assertEqual(tool.cpu_seconds_argument('75'), 75)
        self.assertEqual(tool.cpu_seconds_argument('300'), 300)

@unittest.skipUnless(os.name == 'posix', 'real POSIX reader/process test; no native proof on other platforms')
class BoundedCommandPOSIXTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = pathlib.Path(self.temp.name)
        self.source = self.base/'source'
        (self.source/'rig').mkdir(parents=True)
        names = ('transport_clients.py', 'host_underlay.py', 'vm_boot.py',
                 'decision_session.py', 'resource_observer.py', 'rig_runner.py',
                 'diagnose_retirement_bookkeeping.py', 'bounded-command.py')
        hashes = {}
        for name in names:
            body = (ROOT/name).read_bytes()
            (self.source/'rig'/name).write_bytes(body)
            hashes['rig/'+name] = hashlib.sha256(body).hexdigest()
        raw = json.dumps(hashes).encode()
        (self.base/'source-hashes.json').write_bytes(raw)
        self.manifest_sha = hashlib.sha256(raw).hexdigest()
        self.bundle, self.Writer = tool.source_bundle(self.source, self.manifest_sha)
        self.python = pathlib.Path(sys.executable).resolve()
        self.runtime_sha = hashlib.sha256(self.python.read_bytes()).hexdigest()
        self.spec_path = self.base/'command-spec.json'
        self.out = self.base/'out'

    def args(self, code='import time;print("ok");time.sleep(.05)', timeout=5):
        raw = json.dumps(spec([str(self.python), '-I', '-B', '-c', code], timeout)).encode()
        self.spec_path.write_bytes(raw)
        return types.SimpleNamespace(out=self.out, command_spec=self.spec_path,
            command_spec_sha256=hashlib.sha256(raw).hexdigest(), runtime_sha256=self.runtime_sha)

    def execute(self, args, Writer=None):
        return tool.run(args, self.bundle, Writer or self.Writer, time.monotonic()+15)

    def main_argv(self, args, out):
        return [str(self.python), '-I', '-B', str(self.source/'rig/bounded-command.py'),
            '--source-root', str(self.source), '--source-manifest-sha256', self.manifest_sha,
            '--command-spec', str(self.spec_path), '--command-spec-sha256', args.command_spec_sha256,
            '--runtime-sha256', self.runtime_sha, '--out', str(out)]

    def assert_closed(self, result, code):
        self.assertEqual(result['command']['exit'], code)
        self.assertEqual(result['command']['cleanup'], dict(stopped=True, errors=[], pendingPid=None))
        self.assertTrue(result['runtimeClosingEqual'])
        self.assertTrue(result['artifactsClosingEqual'])
        self.assertEqual(json.loads((self.out/'result.json').read_bytes()), result)

    def test_real_success_raw_bytes_and_actual_main_entry(self):
        args = self.args('import sys,time;sys.stdout.buffer.write(b"raw\\x00body");sys.stderr.write("diagnostic");time.sleep(.05)')
        result = self.execute(args)
        self.assertTrue(result['complete']);self.assert_closed(result, 0)
        self.assertEqual((self.out/'command.stdout').read_bytes(), b'raw\0body')
        self.assertEqual((self.out/'command.stderr').read_bytes(), b'diagnostic')
        # Actual isolated entry exercises captured bootstrap and original API,
        # with a second fresh output rather than calling a mirrored dispatcher.
        fresh = self.base/'main-out'
        argv = self.main_argv(args, fresh)
        got = subprocess.run(argv, capture_output=True, timeout=15)
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertTrue(json.loads(got.stdout)['complete'])
        self.assertTrue(json.loads((fresh/'result.json').read_bytes())['specClosingEqual'])

    def test_actual_main_default_and_explicit_cpu_caps_reach_real_child(self):
        for cpu in (75, 300):
            with self.subTest(cpu=cpu):
                args = self.args('import json,resource,time;print(json.dumps(list(resource.getrlimit(resource.RLIMIT_CPU))));time.sleep(.05)')
                extra = []
                if cpu == 300:
                    value = json.loads(self.spec_path.read_bytes())
                    self.spec_path.write_text(json.dumps(dict(value, cpu_seconds=cpu)))
                    args.command_spec_sha256 = hashlib.sha256(self.spec_path.read_bytes()).hexdigest()
                    extra = ['--cpu-seconds', str(cpu)]
                out = self.base/('cpu-'+str(cpu))
                got = subprocess.run(self.main_argv(args, out)+extra, capture_output=True, timeout=15)
                self.assertEqual(got.returncode, 0, got.stderr)
                result = json.loads((out/'result.json').read_bytes())
                self.assertTrue(result['complete'])
                self.assertEqual(result['controllerCpuLimit']['requestedSeconds'], cpu)
                self.assertEqual(result['controllerCpuLimit']['applied'], [cpu, cpu])
                self.assertEqual(json.loads((out/'command.stdout').read_bytes()), [cpu, cpu])
                self.assert_closed_at(out, result)

    def assert_closed_at(self, out, result):
        self.assertEqual(result['command']['cleanup'], dict(stopped=True, errors=[], pendingPid=None))
        for field in ('sourceClosingEqual', 'specClosingEqual', 'runtimeClosingEqual', 'artifactsClosingEqual'):
            self.assertTrue(result[field])
        self.assertEqual(json.loads((out/'result.json').read_bytes()), result)

    def test_actual_main_cpu_mismatch_and_invalid_cli_never_invoke_payload(self):
        marker = self.base/'payload-was-invoked'
        code = 'from pathlib import Path;Path('+repr(str(marker))+').write_text("unexpected")'
        for index, (cli, spec_cpu) in enumerate((('300', None), ('75', 300), ('301', None), ('NaN', None))):
            with self.subTest(cli=cli, spec_cpu=spec_cpu):
                args = self.args(code)
                if spec_cpu is not None:
                    value = json.loads(self.spec_path.read_bytes())
                    self.spec_path.write_text(json.dumps(dict(value, cpu_seconds=spec_cpu)))
                    args.command_spec_sha256 = hashlib.sha256(self.spec_path.read_bytes()).hexdigest()
                out = self.base/('refused-'+str(index))
                got = subprocess.run(self.main_argv(args, out)+['--cpu-seconds', cli], capture_output=True, timeout=15)
                self.assertNotEqual(got.returncode, 0)
                self.assertFalse(marker.exists())
                if (out/'result.json').exists():
                    result = json.loads((out/'result.json').read_bytes())
                    self.assertFalse(result['commandInvoked'])
                    self.assertEqual(result['command'], {})
                    self.assertIn('command-spec CPU seconds mismatch', result['errors'][0])

    def test_actual_main_refuses_tighter_inherited_hard_cap_before_payload(self):
        import resource
        marker = self.base/'payload-was-invoked'
        for inherited, requested in ((74, 75), (75, 300)):
            with self.subTest(inherited=inherited, requested=requested):
                args = self.args('from pathlib import Path;Path('+repr(str(marker))+').write_text("unexpected")')
                value = json.loads(self.spec_path.read_bytes())
                self.spec_path.write_text(json.dumps(dict(value, cpu_seconds=requested)))
                args.command_spec_sha256 = hashlib.sha256(self.spec_path.read_bytes()).hexdigest()
                def inherit_tighter_limit():
                    resource.setrlimit(resource.RLIMIT_CPU, (inherited, inherited))
                got = subprocess.run(self.main_argv(args, self.out)+['--cpu-seconds', str(requested)],
                                     capture_output=True, timeout=15, preexec_fn=inherit_tighter_limit)
                self.assertNotEqual(got.returncode, 0)
                self.assertIn(b'requested CPU seconds exceed inherited hard limit', got.stderr)
                self.assertFalse(marker.exists());self.assertFalse(self.out.exists())

    def test_actual_low_cpu_limit_stops_child_and_closes_owned_group(self):
        args = self.args('import json,resource;resource.setrlimit(resource.RLIMIT_CPU,(1,1));print(json.dumps(list(resource.getrlimit(resource.RLIMIT_CPU))),flush=True);\nwhile True: pass', timeout=5)
        got = subprocess.run(self.main_argv(args, self.out), capture_output=True, timeout=15)
        self.assertNotEqual(got.returncode, 0)
        result = json.loads((self.out/'result.json').read_bytes())
        self.assertFalse(result['complete'])
        self.assertEqual(result['command']['exit'], -9)
        self.assertIn('failed: exit -9', result['errors'][0])
        self.assertEqual(json.loads((self.out/'command.stdout').read_bytes()), [1, 1])
        self.assert_closed_at(self.out, result)

    def test_real_nonzero_primary_and_all_available_closings(self):
        result = self.execute(self.args('import sys,time;time.sleep(.05);sys.exit(7)'))
        self.assertFalse(result['complete']);self.assert_closed(result, 7)
        self.assertIn('exit 7', result['errors'][0])
        self.assertTrue(result['sourceClosingEqual']);self.assertTrue(result['specClosingEqual'])

    def test_real_timeout_kills_and_reaps_only_owned_group(self):
        result = self.execute(self.args('import time;time.sleep(20)', timeout=1))
        self.assertFalse(result['complete']);self.assert_closed(result, -9)
        self.assertIn('TimeoutError', result['errors'][0])
        self.assertEqual(result['command']['resourceTelemetry']['termination']['signal'], 9)

    def test_real_child_spec_drift_refuses_without_losing_source_runtime_closings(self):
        code = 'import time;from pathlib import Path;Path('+repr(str(self.spec_path))+').write_text("changed");time.sleep(.05)'
        result = self.execute(self.args(code))
        self.assertFalse(result['complete']);self.assert_closed(result, 0)
        self.assertFalse(result['specClosingEqual']);self.assertTrue(result['sourceClosingEqual'])
        self.assertTrue(any('spec closing drift' in error for error in result['closingErrors']))

    def test_real_child_source_drift_does_not_suppress_spec_runtime_or_child_closing(self):
        path = self.source/'rig/rig_runner.py'
        code = 'import time;from pathlib import Path;p=Path('+repr(str(path))+');p.write_bytes(p.read_bytes()+b"\\n#changed\\n");time.sleep(.05)'
        result = self.execute(self.args(code))
        self.assertFalse(result['complete']);self.assert_closed(result, 0)
        self.assertFalse(result['sourceClosingEqual']);self.assertTrue(result['specClosingEqual'])

    def test_missing_opening_spec_keeps_unknown_and_no_command_attempt(self):
        args = self.args();self.spec_path.unlink()
        result = self.execute(args)
        self.assertFalse(result['complete']);self.assertFalse(result['commandInvoked'])
        self.assertIsNone(result['specClosingEqual']);self.assertIsNone(result['runtimeClosingEqual'])
        self.assertTrue(result['sourceClosingEqual']);self.assertEqual(result['command'], {})

    def test_primary_survives_final_publication_failure_after_real_nonzero_cleanup(self):
        original = self.Writer
        class FailResult(original):
            def write(self, name, value):
                if name == 'result.json':raise OSError('controlled publication failure')
                return super().write(name, value)
        with self.assertRaisesRegex(ValueError, 'exit 7') as caught:
            self.execute(self.args('import sys,time;time.sleep(.05);sys.exit(7)'), FailResult)
        self.assertTrue(any('publication failure' in note for note in caught.exception.__notes__))
        command = json.loads((self.out/'command.json').read_bytes())
        self.assertEqual(command['cleanup'], dict(stopped=True, errors=[], pendingPid=None))

    def test_original_api_secondary_journal_note_is_retained_with_real_primary(self):
        original = self.Writer
        class FailFinalCommand(original):
            def write(self, name, value):
                if name == 'command.json' and value.get('state') == 'finished':
                    raise OSError('controlled final command journal failure')
                return super().write(name, value)
        result = self.execute(self.args('import sys,time;time.sleep(.05);sys.exit(7)'), FailFinalCommand)
        self.assertFalse(result['complete']);self.assert_closed(result, 7)
        self.assertIn('exit 7', result['errors'][0])
        self.assertTrue(any('journal finalization failed' in note and 'controlled final command' in note
                            for note in result['primaryNotes']))
        self.assertTrue(result['sourceClosingEqual']);self.assertTrue(result['specClosingEqual'])


CAPS = dict(command=64, result=128, aggregate=320)


def hard_spec(**changed):
    value = spec(['/qualified/python', '/frozen/rig/task.py'])
    value.update(hard_output=True, python_script='rig/task.py',
                 controller_output_caps=dict(CAPS))
    value.update(changed)
    return value


class HardOutputSpecTests(unittest.TestCase):
    def reject(self, value):
        with self.assertRaises(ValueError):tool.command_spec(json.dumps(value))

    def test_bool_cpu_combinations_and_false_compatibility(self):
        for hard in (None, False, True):
            for cpu in (None, 1, 75, 300):
                value = hard_spec() if hard is True else spec(['/qualified/python'])
                if hard is False:value['hard_output'] = False
                if cpu is not None:value['cpu_seconds'] = cpu
                with self.subTest(hard=hard, cpu=cpu):
                    self.assertEqual(tool.command_spec(json.dumps(value)), value)
        self.reject(hard_spec(hard_output=False))

    def test_exact_field_types_members_and_caps(self):
        invalid = {
            'hard_output': (0, 1, None, 'true', [], {}),
            'cpu_seconds': (False, True, 0, 301, 1.0, '75'),
            'python_script': (None, '/rig/task.py', '../task.py', './rig/task.py',
                              'rig//task.py', 'rig/task.txt', 'rig/task.py/', ''),
            'controller_output_caps': (None, {}, dict(CAPS, aggregate=319),
                dict(CAPS, command=True), dict(CAPS, result=False), dict(CAPS, aggregate=True),
                dict(CAPS, command=64.0), dict(CAPS, command=0), dict(CAPS, extra=1),
                dict(CAPS, command=tool.PER_FILE+1, aggregate=tool.TOTAL),
                dict(CAPS, aggregate=tool.TOTAL))}
        for field, values in invalid.items():
            for value in values:
                with self.subTest(field=field, value=value):
                    self.reject(hard_spec(**{field: value}))
        for field in ('python_script', 'controller_output_caps'):
            value = hard_spec();del value[field];self.reject(value)

    def test_literal_python_script_argv_and_full_frozen_correspondence(self):
        # Controlled dependency unit: these resolve results are not native-path proof.
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp).absolute()/'source';(root/'rig').mkdir(parents=True)
            script = root/'rig/task.py';body = b'# inert fixture\n';script.write_bytes(body)
            interpreter = pathlib.Path(sys.executable).absolute()
            native = [getattr(script.lstat(), key) for key in tool.NATIVE_KEYS]
            frozen = dict(bytes=len(body), sha256=hashlib.sha256(body).hexdigest(), native=native)
            reader = mock.Mock(return_value=(body, dict(sha256=frozen['sha256'])))
            bundle = dict(source=root, opening={'rig/task.py': frozen}, read_file=reader)
            def exact_resolve(path, strict=False):
                self.assertIs(strict, True, 'unit must exercise strict resolution')
                self.assertIn(path, (root, script, interpreter), 'unexpected resolve operand')
                return path
            with mock.patch.object(type(root), 'resolve', autospec=True,
                                   side_effect=exact_resolve) as resolve:
                python = interpreter.resolve(strict=True)
                resolve.assert_called_once_with(interpreter, strict=True)
                value = hard_spec(argv=[str(python), str(script), '--selector'])
                def checked(value, bundle, operands, rejected=False):
                    resolve.reset_mock()
                    if rejected:
                        with self.assertRaises(ValueError):
                            tool._hard_python_argv(value, bundle, python)
                        result = None
                    else:
                        result = tool._hard_python_argv(value, bundle, python)
                    self.assertEqual(resolve.call_args_list,
                                     [mock.call(path, strict=True) for path in operands])
                    return result
                target, opening = checked(value, bundle, (root, script))
                self.assertEqual((target, opening['native'], opening['pin']['sha256']),
                                 (script, native, frozen['sha256']))
                reader.assert_called_once_with(script, tool.PER_FILE)
                tails = (['-I', str(script)], ['-m', 'rig.task'], ['-c', 'pass'], [],
                         [str(root/'rig/other.py')])
                bad = [[str(python)]+tail for tail in tails]+[[str(python)+'-other', str(script)]]
                for argv in bad:
                    with self.subTest(argv=argv):
                        checked(dict(value, argv=argv), bundle, (root, script), rejected=True)
                for members in ({}, {'rig/task.py': dict(frozen, bytes=len(body)+1)},
                                {'rig/task.py': dict(frozen, sha256='0'*64)},
                                {'rig/task.py': dict(frozen, native=[-1]*len(native))}):
                    with self.subTest(members=members):
                        operands = (root, script) if members else (root,)
                        checked(value, dict(bundle, opening=members), operands, rejected=True)


class _MemoryControllerFiles:
    """Unit-only FD model, without native directory or OS qualification."""
    class Path(str):
        def __new__(cls, files, value):
            path = str.__new__(cls, str(value));path.files = files;return path
        def __truediv__(self, name):return type(self)(self.files, str(self)+'/'+name)
        def lstat(self):return self.files.stamp(self.files.nodes[str(self)])

    def __init__(self):
        self.nodes = {'/owned': dict(ino=1, directory=True, body=bytearray())}
        self.fds, self.open_calls, self.write_calls, self.close_calls = {}, [], [], []
        self.next_fd, self.count_override, self.write_error = 10, 'FULL', None
        self.close_errors, self.on_close = {}, None
        self.corrupt_readback, self.replace_after_close = False, False
        self.os = types.SimpleNamespace(O_RDONLY=0, O_RDWR=2, O_CREAT=64, O_EXCL=128,
            O_DIRECTORY=65536, O_CLOEXEC=524288, O_NOFOLLOW=131072, SEEK_SET=0,
            open=self.open, fstat=self.fstat, write=self.write, read=self.read,
            lseek=self.lseek, fsync=lambda fd: None, close=self.close)

    def path(self, value):return self.Path(self, value)

    def stamp(self, node):
        return types.SimpleNamespace(st_dev=1, st_ino=node['ino'],
            st_mode=(tool.stat.S_IFDIR if node['directory'] else tool.stat.S_IFREG)|0o600,
            st_nlink=1, st_uid=0, st_gid=0, st_size=len(node['body']),
            st_mtime_ns=1, st_ctime_ns=1)

    def open(self, path, flags, mode=None, *, dir_fd=None):
        name = str(path);self.open_calls.append((name, flags, dir_fd))
        if dir_fd is not None:
            if not flags & self.os.O_EXCL:raise AssertionError('missing exclusive birth')
            name = '/owned/'+name
            if name in self.nodes:raise FileExistsError(name)
            self.nodes[name] = dict(ino=self.next_fd, directory=False, body=bytearray())
        fd = self.next_fd;self.next_fd += 1
        self.fds[fd] = dict(name=name, node=self.nodes[name], position=0)
        return fd

    def fstat(self, fd):return self.stamp(self.fds[fd]['node'])

    def write(self, fd, body):
        self.write_calls.append((fd, body));node = self.fds[fd]['node']
        if self.write_error is not None:
            node['body'][:] = body[:1];raise self.write_error
        count = len(body) if self.count_override == 'FULL' else self.count_override
        if type(count) is int and count >= 0:node['body'][:] = body[:min(count, len(body))]
        return count

    def read(self, fd, count):
        item = self.fds[fd];at = item['position']
        body = bytes(item['node']['body'][at:at+count]);item['position'] += len(body)
        return b'?' if self.corrupt_readback and at == 0 else body

    def lseek(self, fd, offset, whence):self.fds[fd]['position'] = offset;return offset

    def replace(self, name):
        old = self.nodes[name]
        self.nodes[name] = dict(old, ino=old['ino']+100, body=bytearray(old['body']))

    def close(self, fd):
        item = self.fds[fd];kind = 'directory' if item['node']['directory'] else 'file'
        self.close_calls.append(kind)
        if self.on_close:self.on_close(kind)
        if kind in self.close_errors:raise self.close_errors[kind]
        if kind == 'file' and self.replace_after_close:self.replace(item['name'])
        del self.fds[fd]

    def read_file(self, path, cap):
        body = bytes(self.nodes[str(path)]['body'])
        return body, dict(bytes=len(body), sha256=hashlib.sha256(body).hexdigest())


class HardOutputWriterTests(unittest.TestCase):
    def setUp(self):
        for key in ('os', 'pathlib'):
            patch = mock.patch.object(tool, key);patch.start();self.addCleanup(patch.stop)
        self.reset()

    def reset(self, **faults):
        files = _MemoryControllerFiles()
        for key, value in faults.items():setattr(files, key, value)
        self.files, self.body = files, b'{"kept":1}\n'
        self.codec = mock.Mock(return_value=self.body)
        self.bundle = dict(codec=types.SimpleNamespace(_retirement_json_bounded=self.codec),
                           read_file=files.read_file)
        tool.os, tool.pathlib = files.os, types.SimpleNamespace(Path=files.path)
        identity = tuple(getattr(files.path('/owned').lstat(), key)
                         for key in ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid'))
        self.writer = tool._HardOutputWriter('/owned', self.bundle, CAPS, root_identity=identity)
        return self.writer, files

    def failed(self, writer, files, writes=1, closes=('file', 'directory')):
        self.assertTrue(writer.poisoned);self.assertEqual(writer.pins, {})
        self.assertEqual(len(files.write_calls), writes)
        self.assertEqual(files.close_calls, list(closes))

    def test_fixed_roles_exact_codec_bytes_and_external_pins(self):
        w, f = self.writer, self.files
        for state in ('unknown', 'running', 'finished'):
            with self.assertRaises(ValueError):w.publish(dict(state=state))
        self.assertEqual(f.open_calls, [])
        for state in ('spawn-intent', 'running', 'finished'):w.publish(dict(state=state))
        w.write('result.json', {})
        self.assertEqual(w.used, 320)
        self.assertEqual(set(w.pins), set(w.COMMAND_FILES.values())|{'result.json'})
        for name, pin in w.pins.items():
            self.assertEqual(bytes(f.nodes['/owned/'+name]['body']), self.body)
            self.assertEqual((pin['bytes'], pin['sha256'], len(pin['native'])),
                (len(self.body), hashlib.sha256(self.body).hexdigest(), len(tool.NATIVE_KEYS)))
        self.assertEqual([c.args[1] for c in self.codec.call_args_list], [64,64,64,128])
        births = len(f.open_calls)
        for state in ('spawn-intent', 'running', 'finished'):
            with self.assertRaises(ValueError):w.publish(dict(state=state))
        self.assertEqual(len(f.open_calls), births)
        self.assertEqual(f.close_calls, ['file', 'directory']*4)

    def test_overcap_and_occupied_file_refuse_before_write(self):
        w, f = self.writer, self.files;self.codec.return_value = b'x'*65+b'\n'
        with self.assertRaises(ValueError):w.write('command.json', {})
        self.assertEqual((w.used, f.open_calls), (64, []));self.failed(w, f, 0, ())
        w, f = self.reset();old = dict(ino=99, directory=False, body=bytearray(b'preserve'))
        f.nodes['/owned/result.json'] = old
        with self.assertRaises(FileExistsError):w.write('result.json', {})
        self.assertIs(f.nodes['/owned/result.json'], old)
        self.assertEqual(bytes(old['body']), b'preserve')
        self.assertFalse(w.attempts[0]['born']);self.failed(w, f, 0, ('directory',))

    def test_short_and_unknown_write_counts_poison_without_retry(self):
        for count in (1, None, True, -1, len(self.body)+1):
            with self.subTest(count=count):
                w, f = self.reset(count_override=count)
                with self.assertRaises((ValueError, OSError)):w.write('command.json', {})
                self.failed(w, f);self.assertEqual(w.used, 64)
                known = type(count) is int and 0 <= count <= len(self.body)
                self.assertEqual((w.attempts[0]['writeCountKnown'], w.attempts[0]['written']),
                                 (known, count if known else None))
                with self.assertRaises(ValueError):w.write('result.json', {})
                self.assertEqual(len(f.write_calls), 1)

    def test_primary_survives_both_once_only_close_failures(self):
        primary, close = OSError('uncertain write'), OSError('same close object')
        w, f = self.reset(write_error=primary, close_errors=dict(file=close, directory=close))
        f.on_close = lambda kind: self.assertTrue(w.attempts[0][kind+'CloseAttempted'])
        with self.assertRaises(OSError) as caught:w.write('command.json', {})
        self.assertIs(caught.exception, primary);self.failed(w, f)
        self.assertEqual(w.raw_errors, [('publication', primary), ('file-close', close),
                                        ('directory-close', close)])
        self.assertEqual((w.attempts[0]['writeCountKnown'], w.attempts[0]['written']), (False, None))
        self.assertEqual(len(primary.__notes__), 2)

    def test_same_body_replacement_and_body_hash_drift_refuse(self):
        w, f = self.writer, self.files;pin = w.write('command-spawn-intent.json', {})
        path = pin['path'];f.replace(path)
        with self.assertRaises(ValueError):w.verify()
        opened = len(f.open_calls)
        with self.assertRaises(ValueError):w.write('command-running.json', {})
        self.assertEqual(len(f.open_calls), opened)
        self.assertIs(w.pins['command-spawn-intent.json'], pin)
        f.nodes[path]['ino'] = pin['native'][1];f.nodes[path]['body'][0] ^= 1
        with self.assertRaises(ValueError):w.verify()

    def test_postclose_replacement_and_bad_readback_have_no_pin(self):
        for faults in (dict(replace_after_close=True), dict(corrupt_readback=True)):
            with self.subTest(faults=faults):
                w, f = self.reset(**faults)
                with self.assertRaises(ValueError):w.write('command.json', {})
                self.failed(w, f)
                self.assertTrue(w.attempts[0]['fileClosed'])
                self.assertTrue(w.attempts[0]['directoryClosed'])
                if faults.get('replace_after_close'):
                    self.assertEqual(w.raw_errors[-1][0], 'attachment-after-close')

    def test_required_root_pin_and_first_or_later_replacement(self):
        with self.assertRaises(TypeError):tool._HardOutputWriter('/owned', {}, CAPS)
        for between in (False, True):
            with self.subTest(between=between):
                w, f = self.reset()
                if between:w.publish(dict(state='spawn-intent'))
                f.replace('/owned');births = len(f.open_calls);paths = set(f.nodes)
                if not between:
                    with self.assertRaises(ValueError):
                        tool._HardOutputWriter('/owned', self.bundle, CAPS,
                                               root_identity=w.root_identity)
                with self.assertRaises(ValueError):
                    w.publish(dict(state='running' if between else 'spawn-intent'))
                self.assertEqual((len(f.open_calls), set(f.nodes)), (births, paths))

class HardOutputForwardingTests(unittest.TestCase):
    def mocked_run(self, hard=None, fault=None):
        tmp = tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        base = pathlib.Path(tmp.name);script = base/'source/rig/task.py'
        value = hard_spec() if hard is True else spec(['/qualified/python'])
        if hard is False:value['hard_output'] = False
        if fault == 'caps':value['controller_output_caps']['aggregate'] = 319
        raw = json.dumps(value).encode();sha = lambda b: hashlib.sha256(b).hexdigest()
        args = types.SimpleNamespace(out=base/'out', command_spec=base/'spec',
            command_spec_sha256=sha(raw), runtime_sha256=sha(b'runtime'))
        observed = lambda body: (body, dict(pin=dict(sha256=sha(body))))
        runtime, frozen = observed(b'runtime'), observed(b'script')
        closing = [OSError('spec closing'), runtime, frozen] if isinstance(fault, BaseException) else [observed(raw), runtime, frozen]
        self.observe = mock.Mock(side_effect=[observed(raw), runtime]+closing)
        self.calls, self.report = [], None
        def command(argv, **kwargs):
            self.calls.append(kwargs)
            if isinstance(fault, BaseException):raise fault
            kwargs['record'].update(state='finished', exit=0)
            kwargs['on_record'](kwargs['record'])
        def write(name, report):
            if name == 'result.json':
                self.report = report
                if isinstance(fault, BaseException):raise OSError('final publication')
        self.generic, self.private = mock.Mock(), mock.Mock(pins={})
        self.generic.write.side_effect = self.private.write.side_effect = write
        generic, private = mock.Mock(return_value=self.generic), mock.Mock()
        private.directory_identity = tool._HardOutputWriter.directory_identity
        def bind(root, bundle, caps, *, root_identity):
            self.private.root_identity = root_identity;return self.private
        private.side_effect = bind;self.factories = (generic, private)
        self.guard = mock.Mock(side_effect=[None, OSError('source closing')]
                               if isinstance(fault, BaseException) else None)
        bundle = dict(source=base/'source', manifest={}, observer=types.ModuleType('observer'),
            read_file=types.SimpleNamespace(__globals__={'path_no_links': pathlib.Path}),
            guard=self.guard, ds=types.SimpleNamespace(bounded_command=command))
        self.helper = mock.Mock(return_value=(script, frozen[1]),
                               side_effect=ValueError('script mismatch') if fault == 'script' else None)
        # This unit controls native canonicalization only for the selected runtime.
        # Root/script/interpreter resolution is covered separately by the direct
        # binding unit; these mocks do not qualify any native filesystem identity.
        runtime_operand = pathlib.Path(sys.executable)
        self.assertTrue(runtime_operand.is_absolute())
        def exact_runtime_resolve(path, strict=False):
            self.assertEqual(path, runtime_operand)
            self.assertIs(strict, True)
            return runtime_operand
        expected_resolves = [] if fault == 'caps' else [mock.call(runtime_operand, strict=True)]
        with mock.patch.object(type(runtime_operand), 'resolve', autospec=True,
                               side_effect=exact_runtime_resolve) as self.resolve, \
             mock.patch.multiple(tool, observe_file=self.observe, _hard_python_argv=self.helper,
                                 _HardOutputWriter=private):
            try:
                return tool.run(args, bundle, generic, time.monotonic()+10)
            finally:
                self.assertEqual(self.resolve.call_args_list, expected_resolves, self.diagnostic())

    def diagnostic(self, report=None):
        report = report if report is not None else self.report
        report = report if report is not None else {}
        keys = ('errors', 'primaryNotes', 'commandInvoked', 'specOpening', 'runtimeOpening',
                'pythonScriptOpening', 'sourceClosingEqual', 'specClosingEqual',
                'runtimeClosingEqual', 'pythonScriptClosingEqual', 'closingErrors',
                'specClosingUnavailable', 'runtimeClosingUnavailable', 'pythonScriptClosingUnavailable')
        return dict(report={key: report.get(key) for key in keys},
            observeCalls=[(str(call.args[1]), call.args[2]) for call in self.observe.call_args_list],
            resolveCalls=[(str(call.args[0]), call.kwargs) for call in self.resolve.call_args_list],
            helperCalls=self.helper.call_count, businessCalls=len(self.calls),
            factoryCalls=tuple(factory.call_count for factory in self.factories),
            guardCalls=self.guard.call_count, privateVerifyCalls=self.private.verify.call_count,
            writes=[[call.args[0] for call in writer.write.call_args_list]
                    for writer in (self.generic, self.private)])

    def test_true_only_forwarding_and_default_callback(self):
        for hard in (None, False, True):
            with self.subTest(hard=hard):
                result = self.mocked_run(hard);detail = self.diagnostic(result)
                self.assertEqual(result['errors'], [], detail)
                self.assertTrue(result['commandInvoked'], detail)
                self.assertEqual(len(self.calls), 1, detail)
                kwargs = self.calls[0]
                self.assertEqual(self.helper.call_count, int(hard is True), detail)
                self.assertIn('artifactsClosingUnavailable', result)
                self.assertEqual(tuple(f.call_count for f in self.factories),
                                 (0,1) if hard is True else (1,0), detail)
                if hard is True:
                    self.assertIs(kwargs['hard_output'], True)
                    self.assertIs(kwargs['on_record'], self.private.publish)
                    identity = self.factories[1].call_args.kwargs['root_identity']
                    self.assertEqual((type(identity), len(identity)), (tuple, 5))
                    self.assertEqual(result['controllerRootIdentity'], list(identity))
                    self.assertEqual(result['controllerOutputCaps'], CAPS)
                else:
                    self.assertNotIn('hard_output', kwargs)
                    self.generic.write.assert_any_call('command.json', result['command'])
                    self.assertNotIn('pythonScriptOpening', result)

    def test_invalid_true_has_no_generic_fallback(self):
        for fault in ('caps', 'script'):
            with self.subTest(fault=fault):
                result = self.mocked_run(True, fault);detail = self.diagnostic(result)
                expected = 'finite controller allocation' if fault == 'caps' else 'script mismatch'
                self.assertTrue(any(expected in error for error in result['errors']), detail)
                self.assertEqual(self.helper.call_count, int(fault == 'script'), detail)
                if fault == 'script':
                    self.assertIsNotNone(result['runtimeOpening'], detail)
                else:
                    self.assertIsNone(result['runtimeOpening'], detail)
                self.assertFalse(result['commandInvoked'], detail)
                self.assertEqual(tuple(f.call_count for f in self.factories), (0,0), detail)
                self.assertEqual(self.calls, [], detail)

    def test_primary_and_closing_errors_preserve_other_closings(self):
        primary = OSError('callback primary')
        try:
            result = self.mocked_run(True, primary)
        except Exception as caught:
            detail = self.diagnostic()
            self.assertEqual(self.helper.call_count, 1, detail)
            self.assertEqual(len(self.calls), 1, detail)
            self.assertEqual(self.factories[1].call_count, 1, detail)
            self.assertIs(caught, primary, detail)
        else:
            self.fail('intended callback/primary exception not reached: '+repr(self.diagnostic(result)))
        detail = self.diagnostic()
        self.assertTrue(self.report['commandInvoked'], detail)
        self.assertEqual(self.guard.call_count, 2, detail)
        self.assertEqual(self.observe.call_count, 5, detail)
        self.assertEqual([self.report[k+'ClosingEqual']
                          for k in ('source','spec','runtime','pythonScript')], [False,False,True,True], detail)
        self.assertIn('callback primary', self.report['errors'][0], detail)
        self.assertTrue(any('final publication failed' in note for note in primary.__notes__), detail)


if __name__ == '__main__':
    unittest.main()
