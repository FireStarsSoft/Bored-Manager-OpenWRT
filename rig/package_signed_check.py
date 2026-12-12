"""Same-release signed feed CHECK inside the existing idle package owner.

Only a temporary public trust key and the agent update URL are changed. No
apply, dry-run apply, package-state seeding or historical snapshot moves.
"""
import copy
import base64
import hashlib
import http.server
import json
import pathlib
import re
import socket
import threading
import time
from types import MappingProxyType
from urllib.parse import urlsplit


def require(ok, why):
    if not ok:
        raise ValueError('signature CHECK: '+why)


def digest(body):
    return hashlib.sha256(body).hexdigest()


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate JSON key')
        result[key] = value
    return result


def decode(body):
    return json.loads(body, object_pairs_hook=unique_object)


def public_packet(body, length, key_id):
    lines = body.splitlines()
    require(len(lines) == 2 and lines[0].startswith(b'untrusted comment: ') and
        type(key_id) is str and re.fullmatch('[a-f0-9]{16}', key_id), 'public usign envelope/key ID')
    try:
        value = base64.b64decode(lines[1], validate=True)
    except (ValueError, base64.binascii.Error):
        raise ValueError('signature CHECK: invalid public packet encoding') from None
    require(len(value) == length and value[:2] == b'Ed' and value[2:10].hex() == key_id and
        base64.b64encode(value) == lines[1], 'exact public packet type/length/key ID; secret keys refused')
    return value


def validate_signature_options(args, idle):
    require(bool(args.signature_check_inputs) and bool(args.signature_check_inputs_sha256), 'paired input path/hash')
    require(args.idle_upgrade and not any((args.inventory_only, args.ui_phase,
        args.genuine241_manifest, args.genuine241_source_manifest, args.genuine241_functional,
        args.genuine241_startup, args.genuine241_startup_sha256, args.legacy_luci_apk,
        args.legacy_luci_sha256, args.ui_password_file)) and args.ui_http_port == 18081,
        'CHECK is an exclusive idle workflow')
    require(args.before_build_sha256 == args.after_build_sha256 and
        args.before_revision == args.after_revision and args.before_revision in (16, 17),
        'identical current-six inputs/revision16 or17')
    return idle.validate_options(args)


def load_inputs(args, idle):
    body, pin = idle.read_file(args.signature_check_inputs, 65536)
    require(pin['sha256'] == args.signature_check_inputs_sha256, 'request body pin')
    request = decode(body)
    require(type(request) is dict and set(request) == {'schema', 'nonce', 'expectedKeyId', 'manifest', 'signature', 'publicKey'},
        'fixed request fields')
    require(type(request['schema']) is int and request['schema'] == 1 and
        type(request['nonce']) is str and re.fullmatch('[a-f0-9]{32}', request['nonce']), 'schema/nonce')
    bodies, pins = {}, [pin]
    for name, cap in (('manifest', 65536), ('signature', 2048), ('publicKey', 2048)):
        descriptor = request[name]
        require(type(descriptor) is dict and set(descriptor) == {'path', 'bytes', 'sha256'} and
            type(descriptor['path']) is str and pathlib.Path(descriptor['path']).is_absolute() and
            type(descriptor['bytes']) is int and 0 < descriptor['bytes'] <= cap and
            type(descriptor['sha256']) is str and re.fullmatch('[a-f0-9]{64}', descriptor['sha256']), 'descriptor '+name)
        value, sealed = idle.read_file(descriptor['path'], cap)
        require(len(value) == descriptor['bytes'] and digest(value) == descriptor['sha256'], 'sealed '+name)
        bodies[name] = value
        pins.append(sealed)
    manifest = decode(bodies['manifest'])
    require(type(manifest) is dict and manifest.get('manifestSchema') == 2 and manifest.get('release') == '3.0.0' and
        manifest.get('apiVersion') == 4 and manifest.get('minAgentVersion') == '3.0.0', 'current300 manifest')
    rows = manifest.get('packages')
    require(type(rows) is list and len(rows) == 5 and {r.get('name') for r in rows if type(r) is dict} == idle.FIVE,
        'exact five portable package rows')
    for row in rows:
        require(type(row) is dict and row.get('version') == '3.0.0' and row.get('arch') == 'all' and
            row.get('configSchema') == 3 and type(row.get('size')) is int and 0 < row['size'] <= 32 << 20 and
            type(row.get('sha256')) is str and re.fullmatch('[a-f0-9]{64}', row['sha256']) and
            row.get('file') == row['name']+'-3.0.0-r1.apk', 'portable manifest row')
    public_packet(bodies['publicKey'], 42, request['expectedKeyId'])
    public_packet(bodies['signature'], 74, request['expectedKeyId'])
    return dict(request=request, bodies=bodies, manifest=manifest, pins=pins)


def validate_reply(value, inputs, url, key):
    manifest = inputs['manifest']
    require(type(value) is dict and value.get('ok') is True and value.get('current') == '3.0.0' and
        value.get('latest') == '3.0.0' and value.get('newer') is False and value.get('comparable') is True and
        value.get('key') == key and value.get('url') == url and
        value.get('packages') == manifest['packages'] and value.get('minAgentVersion') == '3.0.0' and
        type(value.get('configSchema')) is int and value['configSchema'] == 3 and
        value.get('notes') == manifest.get('notes', ''), 'complete genuine same-version CHECK reply')
    path = value.get('manifestPath')
    require(type(path) is str and re.fullmatch(r'/tmp/bm-update\.[A-Za-z0-9]+/bm-packages\.json', path),
        'product-owned fetched manifest path')
    return path


def semantic(row):
    if row.get('absent') is True:
        return dict(absent=True)
    identity = row['identity']
    value = {k: identity[k] for k in ('type', 'uid', 'gid', 'mode')}
    if 'sha256' in row:
        value.update(bytes=row['bytes'], sha256=row['sha256'])
    else:
        value['names'] = row['names']
    return value


def restored_semantics(before, after):
    require(set(before['rows']) == set(after['rows']) and all(
        semantic(row) == semantic(after['rows'][path]) for path, row in before['rows'].items()),
        'complete original signed state semantic restoration')


LIMITS = dict(httpRequests=128, httpBytes=64 << 20)


class SignedMirror:
    """One owned loopback-only mirror of immutable test bytes; no guest access."""
    def __init__(self,files):
        self._lock=threading.Lock();self._files=self._validated(files);self.requests=[];self.bytes=0
        self.server=None;self.thread=None;self.closed=False;self.rejected=0
        self._stopping=threading.Event();self._connection=None
    @staticmethod
    def _validated(files):
        require(type(files) is dict and 1<=len(files)<=8,'finite signed mirror files')
        clean={}
        for name,body in files.items():
            require(type(name) is str and (name in ('bm-packages.json','bm-packages.json.sig','owner-probe') or re.fullmatch('[A-Za-z0-9][A-Za-z0-9._+-]*[.]apk',name)),'fixed mirror plain basename')
            require(type(body) is bytes and len(body)<=32<<20,'immutable bounded mirror body');clean['/'+name]=body
        require(sum(map(len,clean.values()))<=32<<20,'bounded complete mirror bytes')
        return MappingProxyType(clean)
    def set_files(self,files):
        updated=self._validated(files)
        with self._lock:self._files=updated
    def start(self):
        require(self.server is None and not self.closed,'single fresh mirror start');owner=self
        class Server(http.server.HTTPServer):
            def get_request(self):
                connection,address=super().get_request()
                connection.settimeout(2)
                with owner._lock:
                    if owner._stopping.is_set():
                        connection.close()
                        raise OSError('owned mirror is closing')
                    owner._connection=connection
                return connection,address
            def shutdown_request(self,request):
                try:super().shutdown_request(request)
                finally:
                    with owner._lock:
                        if owner._connection is request:owner._connection=None
            def handle_error(self,*unused):pass
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self,*unused):pass
            def do_GET(self):
                with owner._lock:
                    valid=type(self.path) is str and len(self.path)<=512 and urlsplit(self.path).path==self.path and '..' not in self.path and '\\' not in self.path
                    body=owner._files.get(self.path) if valid else None
                    if len(owner.requests)>=LIMITS['httpRequests'] or (body is not None and owner.bytes+len(body)>LIMITS['httpBytes']):body=None
                    status=200 if body is not None else 404
                    if len(owner.requests)<LIMITS['httpRequests']:owner.requests.append(dict(path=self.path[:512],status=status,bytes=len(body) if body is not None else 0,atMonotonic=time.monotonic()))
                    else:owner.rejected+=1
                    if body is not None:owner.bytes+=len(body)
                self.send_response(status);self.send_header('Content-Length',str(len(body) if body is not None else 0));self.end_headers()
                if body is not None:
                    try:self.wfile.write(body)
                    except (OSError,TimeoutError):pass
        self.server=Server(('127.0.0.1',0),Handler);self.server.timeout=0.1
        def serve():
            while not self._stopping.is_set():self.server.handle_request()
        self.thread=threading.Thread(target=serve,name='signature-check-owned-loopback-mirror',daemon=False)
        self.thread.start();return self.server.server_address[1]
    def close(self):
        if self.closed:return
        if self.server is not None:
            self._stopping.set()
            with self._lock:connection=self._connection
            if connection is not None:
                try:connection.shutdown(socket.SHUT_RDWR)
                except OSError:pass
                connection.close()
            self.thread.join(5)
            require(not self.thread.is_alive(),'owned mirror thread fully closed')
            self.server.server_close()
        self.closed=True
    def report(self):
        return dict(loopbackOnly=True,closed=self.closed,requests=copy.deepcopy(self.requests),rejectedAfterCap=self.rejected,bytes=self.bytes,VMContacted=False)
    def __enter__(self):self.start();return self
    def __exit__(self,*unused):self.close()


def native_source():
    return pathlib.Path(__file__).with_suffix('.uc').read_text(encoding='utf-8')


def scanner_program(nonce, boot):
    source = native_source().split('let input=fs.stdin.read(2097153);', 1)[0]
    request = json.dumps(dict(nonce=nonce, boot=boot), separators=(',', ':'))
    return (source+'let req='+request+";\nfunction identity(){check(trim(text('/proc/sys/kernel/hostname',256))=='bm-upgrade-acceptance'&&trim(text('/proc/sys/kernel/random/boot_id',256))==req.boot,'original isolated guest identity');}\nidentity();let opening=scan(req.nonce);identity();let closing=scan(req.nonce);check(same(opening,closing),'full initial native closing');printf('%J\\n',closing);\n").encode()


def operation_program(request):
    value = json.dumps(request, separators=(',', ':'))
    require(len(value.encode()) <= 2 << 20, 'operation request cap')
    source = native_source()
    marker = 'let input=fs.stdin.read(2097153);'
    require(source.count(marker) == 1, 'fixed native request seam')
    return source.replace(marker, 'let input='+json.dumps(value)+';').encode()


class CheckInputs:
    """Known-state CAS ledger; an ambiguous write never advances this ledger."""
    def __init__(self, session, idle, inputs):
        self.session, self.idle, self.inputs = session, idle, inputs
        self.nonce = inputs['request']['nonce']
        self.key = '/usr/share/bm/keys/trial-'+self.nonce+'.pub'
        self.boot = session.original[0]['bootId']
        self.baseline = self.known = None
        self.uci = None
        self.mirror = None
        self.url = None
        self.url_changed = self.key_created = self.closed = False
        self.uncertain = False
        self.pending_child = False
        self.journal = session.row['signatureCheck']['stateJournal']

    def read(self, label):
        return self.idle.decode(self.command(label, ['/usr/bin/ucode', '--', '-'],
            scanner_program(self.nonce, self.boot), cap=2 << 20))

    def command(self, *args, **kwargs):
        require(not self.pending_child, 'previous child closure is unknown')
        self.pending_child = True
        result = self.session.command(*args, **kwargs)
        self.pending_child = False
        return result

    def operation(self, kind, **fields):
        require(not self.uncertain and self.known is not None, 'only a genuine prior native receipt may authorize CAS')
        request = dict(operation=kind, nonce=self.nonce, boot=self.boot, expected=copy.deepcopy(self.known),
            kit=dict(path=self.session.vm.remote, rows=copy.deepcopy(self.session.signed_additions)), **fields)
        intent = dict(operation=kind, attempted=True, closed=False)
        self.journal.append(intent)
        # Write intent is durable before the remote invocation. Failure/lost ack
        # cannot be repaired by observing and adopting whatever happens to exist.
        self.uncertain = kind != 'inspect'
        self.session.vm.save()
        result = self.idle.decode(self.command('signature-'+kind, ['/usr/bin/ucode', '--', '-'],
            operation_program(request), cap=2 << 20))
        require(type(result) is dict and result.get('complete') is True and result.get('schema') == 1 and
            result.get('operation') == kind and result.get('nonce') == self.nonce and
            result.get('opening') == self.known and type(result.get('closing')) is dict,
            'complete matching native operation receipt')
        if kind == 'inspect':
            require(result['closing'] == self.known, 'inspect leaves all signed-state native rows unchanged')
        self.known = copy.deepcopy(result['closing'])
        self.uncertain = False
        intent.update(closed=True, receipt=copy.deepcopy(result))
        self.session.vm.save()
        return result

    def initialize(self):
        require(self.baseline is None, 'one fresh opening')
        self.baseline = self.known = self.read('signature-opening')
        rows = self.baseline['rows']
        require(self.key not in rows and rows['/etc/bm/signature-check-'+self.nonce] == {'absent': True},
            'fresh owned namespace/key absent')
        original = next(row for row in self.session.original[0]['configs'] if row['path'] == '/etc/config/bm_agent')
        require(rows['/etc/config/bm_agent']['sha256'] == original['sha256'] and
            rows['/usr/bin/usign'].get('identity', {}).get('type') == 'file', 'original backed-up agent config and real usign')
        receipt = self.operation('inspect')
        self.uci = receipt['detail']['uci']
        require(self.uci.get('main', {}).get('native') == '0', 'actual native explicitly OFF')
        self.session.row['signatureCheck']['opening'] = copy.deepcopy(self.baseline)

    def setup(self):
        require(self.baseline is not None and self.session.armed, 'fresh baseline and inherited watchdog before setup')
        bodies = self.inputs['bodies']
        self.mirror = SignedMirror({'bm-packages.json': bodies['manifest'],
            'bm-packages.json.sig': bodies['signature'], 'owner-probe': self.nonce.encode()})
        port = self.mirror.start()
        self.url = 'http://10.0.2.2:'+str(port)+'/bm-packages.json'
        require(self.command('signature-mirror-route', ['/bin/uclient-fetch', '-q', '-O', '-',
            'http://10.0.2.2:'+str(port)+'/owner-probe'], cap=64) == self.nonce.encode(), 'exact owned loopback mirror route')
        self.operation('url', url=self.url, uci=self.uci)
        self.url_changed = True
        final = copy.deepcopy(self.known)
        parent = '/usr/share/bm/keys'
        absent = self.baseline['rows'][parent].get('absent') is True
        if absent:
            final['rows'][parent] = dict(identity=dict(type='directory', uid=0, gid=0, mode=0o700),
                names=[self.key.rsplit('/', 1)[1]])
        else:
            final['rows'][parent]['names'] = sorted(final['rows'][parent]['names']+[self.key.rsplit('/', 1)[1]])
        final['rows'][self.key] = dict(identity=dict(type='file', uid=0, gid=0, mode=0o600),
            bytes=len(bodies['publicKey']), sha256=digest(bodies['publicKey']))
        self.operation('copy', directories=[dict(path=parent, mode=0o700)] if absent else [],
            files=[dict(path=self.key, source=self.session.vm.remote+'/trial.pub',
                sourceRow=self.session.signed_additions['trial.pub'])],
            baseline=self.baseline, final=final, touched=[self.key, parent], originalDirectories=[] if absent else [parent])
        self.key_created = True

    def check(self):
        require(self.key_created and self.url_changed and self.read('signature-before-cli') == self.known,
            'entire current known state before genuine CLI')
        reply = decode(self.command('signature-product-cli', ['/usr/sbin/bmctl', 'check-update', '--json'], cap=65536))
        path = validate_reply(reply, self.inputs, self.url, self.key)
        for name, file in (('manifest', path), ('signature', path+'.sig')):
            actual = self.command('signature-fetched-'+name, ['/bin/cat', file], cap=65536 if name == 'manifest' else 2048)
            require(actual == self.inputs['bodies'][name], 'actual product fetched full '+name+' matches frozen bytes')
        requests = self.mirror.report()['requests']
        require(requests == requests[:3] and len(requests) == 3 and
            [(row['path'], row['status'], row['bytes']) for row in requests] == [
                ('/owner-probe', 200, len(self.nonce)),
                ('/bm-packages.json', 200, len(self.inputs['bodies']['manifest'])),
                ('/bm-packages.json.sig', 200, len(self.inputs['bodies']['signature']))],
            'exact product manifest/signature HTTP receipts; no APK requests')
        require(self.read('signature-after-cli') == self.known, 'CHECK did not change durable package/key/config/snapshot native state')
        self.session.row['signatureCheck'].update(reply=reply, fetchedManifestSha256=digest(self.inputs['bodies']['manifest']),
            fetchedSignatureSha256=digest(self.inputs['bodies']['signature']), checked=True, applyCalled=False)

    def restore(self):
        require(not self.uncertain and not self.pending_child, 'unresolved child/setup/restore outcome retains original KIT and failure')
        if self.url_changed:
            final = copy.deepcopy(self.known)
            final['rows']['/etc/config/bm_agent'] = copy.deepcopy(self.baseline['rows']['/etc/config/bm_agent'])
            self.operation('restore-url', baseline=self.baseline, final=final,
                touched=['/etc/config/bm_agent'], originalDirectories=[])
            self.url_changed = False
        if self.key_created:
            parent = '/usr/share/bm/keys'
            absent = self.baseline['rows'][parent].get('absent') is True
            self.operation('restore', baseline=self.baseline, final=self.baseline, restoreMembers=[],
                removeFiles=[self.key], removeDirectories=[parent] if absent else [],
                touched=['/etc/config/bm_agent', self.key, parent], originalDirectories=[] if absent else [parent])
            self.key_created = False
        if self.baseline is not None:
            require(self.read('signature-restored-closing') == self.known, 'exact last genuine restored native receipt still current')
            restored_semantics(self.baseline, self.known)
            self.session.row['signatureCheck'].update(inputsRestored=True, closing=copy.deepcopy(self.known))
        self.closed = True

    def close_mirror(self):
        if self.mirror:
            self.mirror.close()
            self.session.row['signatureCheck']['mirror'] = self.mirror.report()


def session_type(idle):
    class SignatureCheckSession(idle.IdleSession):
        def __init__(self, *args, signature_inputs, **kwargs):
            super().__init__(*args, **kwargs)
            self.signature_inputs = signature_inputs
            self.inputs += copy.deepcopy(signature_inputs['pins'])
            self.signed_additions = {}
            self.check_inputs = None
            self.row['signatureCheck'] = dict(complete=False, checked=False, inputsRestored=False,
                stateJournal=[], addedKitRows={}, applyCalled=False, scope='same-version300 signature CHECK only')

        def add_signed_kit(self,name,body):
            require(name in ('signed-state.tar.gz','trial.pub') and name not in self.allowed and name not in self.staged
                and self.stage_ready and not self.arm_attempted and not self.armed,'only two explicit pre-arm kit additions')
            require(type(body) is bytes and 0<len(body)<=32<<20 and len(self.allowed)+1<=32,'original kit file and byte caps')
            opened=self.metadata('signed-add-'+name+'-opening');oldrows={r['name']:r for r in opened['files']}
            require(name not in oldrows and self.staged_metadata is not None,'fresh name and original full baseline')
            intent=dict(name=name,bytes=len(body),sha256=digest(body),attempted=True,closed=False)
            self.row['signatureCheck']['stateJournal'].append(intent);self.vm.save()
            require(self.namespace_spec is not None and self.namespace_spec['mode']=='signature-check',
                'explicit qualified CHECK namespace')
            self.namespace_spec['extensions'].append(name)
            expected_names,unused=idle.kit_namespace(self.namespace_spec)
            require(expected_names==set(self.allowed)|{name},'only one declared CHECK extension')
            self.allowed[name]=True
            self.put(name,body) # Existing exclusive put; ambiguous outcome stays C1.
            observed=idle.decode(self.command('signed-add-'+name+'-native',['/usr/bin/ucode','--','-'],idle.kit_program(self.kit_expected()),cap=32768))
            require(type(observed) is dict and set(observed)=={'directory','files'}
                and idle.directory_identity(observed['directory'])==self.directory,'original owned kit directory')
            rows={r['name']:r for r in observed['files']}
            require(len(rows)==len(observed['files']) and set(rows)==set(oldrows)|{name},'exact old membership plus one intended new file')
            for oldname,row in oldrows.items():require(rows[oldname]==row,'every old staged/dynamic native/body row unchanged')
            row=rows[name];identity=row['identity'];receipt=self.staged[name]
            require(set(row)=={'name','identity','bytes','sha256'} and row['name']==name
                and (row['bytes'],row['sha256'])==(len(body),digest(body)) and identity['type']=='file' and identity['nlink']==1
                and identity['uid']==identity['gid']==0 and identity['mode']==0o600
                and idle.directory_identity(identity)==receipt['identity'],'new exact full native/body row joins original put receipt')
            self.staged_metadata[name]=copy.deepcopy(row)
            self.signed_additions[name]=copy.deepcopy(row)
            self.row['signatureCheck']['addedKitRows'][name]=copy.deepcopy(row)
            closing=self.metadata('signed-add-'+name+'-closing')
            require(closing==observed,'full original kit closing after one-row baseline extension')
            intent.update(closed=True,receipt=copy.deepcopy(row));self.vm.save()

        def artifact_builds(self):
            return [('old', self.old)]

        def kit_namespace_mode(self):
            return 'signature-check'

        def stage(self):
            super().stage()
            self.add_signed_kit('signed-state.tar.gz', self.config_backup)
            self.add_signed_kit('trial.pub', self.signature_inputs['bodies']['publicKey'])
            self.metadata('signature-additions-before-arm')

        def snapshot(self, label, **kwargs):
            if self.cleanup_mode and self.check_inputs is not None and self.check_inputs.closed and label in (
                    'unapplied-armed-closing', 'normal-undo-closing'):
                kwargs.update(config_restored=True, packages_changed=False)
            return super().snapshot(label, **kwargs)

        def close(self):
            if self.check_inputs is not None:
                try:
                    self.check_inputs.restore()
                finally:
                    self.check_inputs.close_mirror()
            return super().close()

        def transition(self):
            self.check_inputs = CheckInputs(self, idle, self.signature_inputs)
            self.check_inputs.initialize()
            self.stage()
            self.arm()
            self.check_inputs.setup()
            self.check_inputs.check()
            self.close()
            self.row['signatureCheck']['complete'] = True
            self.row.update(complete=True, retainedCandidate=False, packageRollbackProved=False)
    return SignatureCheckSession

