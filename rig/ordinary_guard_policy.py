"""Ordinary off/auto/absent settings trials inside the existing idle owner.

No package change, manual product arm, fault injection or new recovery policy.
The native preview closes before staging; only its exact two-file bodies extend
the original CONFIG_RESTORE allowlist. All RPCs use the original bounded command.
"""
import copy
import hashlib
import io
import json
import pathlib
import time
import tarfile

HERE = pathlib.Path(__file__).resolve().parent
POLICIES = ('off', 'auto', 'absent')
MUTABLE = ('bm_agent', 'bm_pppoe')
PHASE_SECONDS = 90
RESTORE_SECONDS = 30
STAGE_RESERVE = 90


def require(ok, why):
    if not ok:
        raise ValueError('ordinary guard: ' + why)


def sha(body):
    return hashlib.sha256(body).hexdigest()


def validate_options(args, idle):
    require(args.idle_upgrade and not any((args.inventory_only, args.ui_phase,
        args.signature_check_inputs, args.signature_check_inputs_sha256,
        args.signed_negative_inputs, args.signed_negative_inputs_sha256, args.signed_negative_part,
        args.genuine241_manifest, args.genuine241_source_manifest, args.genuine241_functional,
        args.genuine241_startup, args.genuine241_startup_sha256, args.legacy_luci_apk,
        args.legacy_luci_sha256, args.ui_password_file)) and args.ui_http_port == 18081,
        'ordinary settings is an exclusive idle workflow')
    require(args.before_build_sha256 == args.after_build_sha256 and
        type(args.before_revision) is int and args.before_revision == args.after_revision and
        args.before_revision in (16, 17), 'identical exact current16/17 inputs')
    return idle.validate_options(args)


def backup_bodies(owner):
    """Reuse the verified complete original backup; never read a guessed file."""
    rows = {r['path']: r for r in owner.original[0]['configs']}
    result = {}
    with tarfile.open(fileobj=io.BytesIO(owner.config_backup), mode='r:gz') as archive:
        for name in MUTABLE:
            path = 'etc/config/' + name
            entry = archive.getmember(path)
            body = archive.extractfile(entry).read((1 << 20) + 1)
            row = rows['/' + path]
            require(entry.isfile() and len(body) <= 65536 and
                    len(body) == row['identity']['size'] and sha(body) == row['sha256'],
                    'verified original config backup body ' + name)
            result[name] = body.decode('utf-8')
    return result


def declared_bridge(original, preview):
    """Only real serializer receipts with an exact semantic delta may add hashes."""
    require(type(preview) is dict and preview.get('complete') is True and
            preview.get('closed') is True and set(preview.get('bodies', {})) == set(MUTABLE) and
            set(preview.get('originalUci', {})) == set(MUTABLE), 'complete closed native preview')
    wanted = preview.get('wanted')
    require(type(wanted) is int and 1 <= wanted <= 300 and
            type(preview.get('beforeSettings')) is dict and
            type(preview['beforeSettings'].get('counter_interval')) is int and
            wanted != preview['beforeSettings']['counter_interval'], 'bounded actual different setting')
    result = copy.deepcopy(original)
    for name in MUTABLE:
        baseline = preview['originalUci'][name]
        require(type(baseline) is dict and type(baseline.get('main')) is dict, 'existing named main section')
        variants = preview['bodies'][name]
        roles = set(POLICIES) if name == 'bm_agent' else {'changed'}
        require(type(variants) is dict and set(variants) == roles, 'fixed preview variants')
        for role, row in variants.items():
            expected = copy.deepcopy(baseline)
            if name == 'bm_agent':
                if role == 'absent':
                    expected['main'].pop('guard', None)
                else:
                    expected['main']['guard'] = role
            else:
                expected['main']['counter_interval'] = str(wanted)
            require(type(row) is dict and set(row) == {'body', 'sha256', 'size', 'mode', 'uci'} and
                    type(row['body']) is str and type(row['size']) is int and
                    0 < row['size'] <= 1 << 20 and len(row['body'].encode()) == row['size'] and
                    sha(row['body'].encode()) == row['sha256'] and row['uci'] == expected and
                    type(row['mode']) is int and row['mode'] == original['original'][name]['mode'],
                    'exact preview body/hash/semantic delta ' + name + '/' + role)
            candidate = {k: row[k] for k in ('sha256', 'size', 'mode')}
            # Body, not an arbitrary newly observed config, is the authority.
            if candidate not in result['allowed'][name]:
                result['allowed'][name].append(candidate)
    require(all(result['allowed'][n] == rows for n, rows in original['allowed'].items()
                if n not in MUTABLE), 'every other original config fence unchanged')
    return result


def reserve(owner, seconds):
    require(time.monotonic() + seconds < owner.deadline and
            owner.deadline + 240 <= owner.cleanup_deadline + 0.001,
            'finite action and original cleanup reserves before writes')


def history_baseline(history):
    """Keep every history row; only owned membership changes age the root."""
    result = copy.deepcopy(history)
    root = result['rows']['/etc/bm/snapshots']
    root['identity'] = {k: root['identity'][k]
                        for k in ('type', 'dev', 'inode', 'uid', 'gid', 'mode')}
    return result


def session_type(idle):
    class OrdinaryGuardSession(idle.IdleSession):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            require(self.args.before_build_sha256 == self.args.after_build_sha256 and
                    type(self.args.before_revision) is int and
                    self.args.before_revision == self.args.after_revision and
                    self.args.before_revision in (16, 17) and not self.args.inventory_only,
                    'identical current16/17 artifact and revision; not inventory')
            self.preview = None
            self.guard_pending = False
            self.guard_closed = False
            self.guard_known = None
            self.guard_history = None
            self.guard_changed = False
            for file in (__file__, idle.__file__, HERE / 'package-transition.py',
                         HERE / 'ordinary_guard_preview.uc', HERE / 'ordinary_guard_operation.uc'):
                self.inputs.append(idle.read_file(file, 256 << 10)[1])
            self.row['ordinaryGuard'] = dict(complete=False, phases=[], journal=[],
                guestAcceptance=False, manualArmCalled=False, policyDomain='bm_agent.main.guard',
                nativeQualification=False, supportingTwelveCaseMatrixLive=False)

        def artifact_builds(self):
            return [('old', self.old)]

        def kit_namespace_mode(self):
            # Original bounded <=32 namespace, old six only; no new KIT members.
            return None

        def configuration_expected(self, directory):
            original = super().configuration_expected(directory)
            reserve(self, STAGE_RESERVE + 3 * PHASE_SECONDS + RESTORE_SECONDS)
            intent = dict(operation='preview', attempted=True, closed=False)
            self.row['ordinaryGuard']['journal'].append(intent)
            self.vm.save()
            expected = {**self.five_expected(), 'directory': self.directory,
                'originalBodies': backup_bodies(self), 'original': original['original'],
                'originalRows': {r['path'].removeprefix('/etc/config/'): r for r in self.original[0]['configs']},
                'nonce': self.token}
            self.guard_pending = True
            value = idle.decode(self.command('guard-native-preview', ['/usr/bin/ucode', '--', '-'],
                idle.fence_program(expected, (HERE / 'ordinary_guard_preview.uc').read_text()),
                cap=4 << 20, seconds=30))
            require(value.get('nonce') == self.token, 'preview same-owner nonce')
            result = declared_bridge(original, value)
            self.preview = value
            self.guard_pending = False
            intent.update(closed=True, receipt=copy.deepcopy(value))
            self.vm.save()
            return result

        def guard_operation(self, operation, policy=None):
            require(not self.guard_pending and self.preview is not None and
                    operation in ('inspect', 'phase', 'restore'), 'known original command closure')
            require((operation == 'inspect' and self.guard_history is None and self.guard_known is None) or
                    (operation != 'inspect' and self.guard_history is not None and self.guard_known is not None),
                    'one initial history inspection before any ordinary mutation')
            if operation == 'phase':
                require(policy in POLICIES and self.armed and self.stage_ready,
                        'fixed ordinary policy under staged watchdog')
                reserve(self, PHASE_SECONDS + RESTORE_SECONDS)
            seconds = PHASE_SECONDS if operation == 'phase' else RESTORE_SECONDS
            expected = {**self.five_expected(), 'nonce': self.token, 'operation': operation,
                'policy': policy, 'preview': self.preview, 'config': self.config_expected,
                'known': self.guard_known, 'history': self.guard_history, 'directory': self.directory,
                'originalRows': {r['path'].removeprefix('/etc/config/'): r for r in self.original[0]['configs']},
                'kitRows': {name: self.staged_metadata[name] for name in ('config.tar.gz', 'config.uc')}}
            intent = dict(operation=operation, policy=policy, attempted=True, closed=False)
            self.row['ordinaryGuard']['journal'].append(intent)
            # The raw transport is durable through the original command recorder.
            # A lost acknowledgement never adopts a fresh observation as authority.
            self.guard_pending = True
            if operation == 'phase':
                self.guard_changed = True
            self.vm.save()
            value = idle.decode(self.command('guard-' + operation + ('-' + policy if policy else ''),
                ['/usr/bin/ucode', '--', '-'], idle.fence_program(expected,
                    (HERE / 'ordinary_guard_operation.uc').read_text()), cap=4 << 20, seconds=seconds))
            require(type(value) is dict and value.get('complete') is True and
                    value.get('nonce') == self.token and value.get('operation') == operation,
                    'matching complete native operation')
            if self.guard_known is not None:
                require(value['opening'] == self.guard_known, 'exact last native config/history CAS')
            baseline = self.guard_history if self.guard_history is not None else value['opening']['history']
            require(history_baseline(value['opening']['history']) == history_baseline(baseline) and
                    history_baseline(value['closing']['history']) == history_baseline(baseline),
                    'immutable initial snapshot history baseline')
            if self.guard_history is None:
                require(value['opening'] == value['closing'], 'read-only initial history inspection')
                self.guard_history = copy.deepcopy(baseline)
                self.row['ordinaryGuard']['historyBaseline'] = copy.deepcopy(baseline)
            self.guard_known = copy.deepcopy(value['closing'])
            self.guard_pending = False
            intent.update(closed=True, receipt=copy.deepcopy(value))
            if operation == 'phase':
                self.row['ordinaryGuard']['phases'].append(value)
            if operation == 'restore':
                require(value.get('restored') is True, 'genuine original full-config restoration')
                self.guard_changed = False
                self.guard_closed = True
            self.vm.save()
            return value

        def snapshot(self, label, **kwargs):
            if self.guard_closed and label in ('unapplied-armed-closing', 'normal-undo-closing'):
                kwargs.update(config_restored=True, packages_changed=False)
            return super().snapshot(label, **kwargs)

        def close(self):
            require(not self.guard_pending, 'unknown preview/product/restore child retains KIT')
            if self.guard_changed:
                self.cleanup_mode = True
                self.guard_operation('restore')
            return super().close()

        def transition(self):
            self.stage()
            self.arm()
            self.guard_operation('inspect')
            for policy in POLICIES:
                self.guard_operation('phase', policy)
            self.guard_operation('restore')
            self.close()
            self.row['ordinaryGuard'].update(complete=True, guestAcceptance=True)
            self.row.update(complete=True, retainedCandidate=False, packageRollbackProved=False)
            self.vm.report.update(case='ordinary-default-auto-guard', retainedCandidate=False,
                restored=True, ordinaryGuardComplete=True)
    return OrdinaryGuardSession
