"""Exact, offline diagnostic variant; never edits its input or installs anything."""
import hashlib
import json
import re
from pathlib import Path, PurePosixPath
import stat
import time

CTL = 'packages/bm-wanbind/files/usr/share/ucode/bm/wanbind/ctl/'
HOOK_HASHES = {
    CTL + 'engine.uc': '1d58c1694caf284b5408f48df0409c2decac67a62701d302f7e386c7a07d2fc7',
    CTL + 'reconcile_adopt.uc': '13b919e77b59e11857ba6052de9aa30228baeb9b669afd7171170768df426e62',
    CTL + 'reconcile.uc': 'f90dd743a9edb16ec5b0d70c251d2396592f12358500d1a54a5603d04d94a7b8',
}
HELPER = CTL + 'decision_trace.uc'
LIMITS = {'records': 8192, 'bytes': 8 * 1024 * 1024, 'recordBytes': 65536,
          'seconds': 1800, 'holders': 128, 'textBytes': 128, 'snapshotWans': 4,
          'clients': 1000, 'wanTimers': 1000, 'metadataBytes': 16384}
MAX_FILE = 16 * 1024 * 1024
MAX_TOTAL = 128 * 1024 * 1024
MAX_FILES = 2000


def sha(data):
    return hashlib.sha256(data).hexdigest()


def regular(path, limit=MAX_FILE):
    path = Path(path).absolute()
    for one in (path, *path.parents):
        st = one.lstat()
        if stat.S_ISLNK(st.st_mode) or getattr(st, 'st_file_attributes', 0) & 0x400:
            raise ValueError('link/reparse input refused: ' + str(one))
    st = path.stat()
    if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
        raise ValueError('input type/byte cap: ' + str(path))
    with path.open('rb') as stream:
        value = stream.read(limit + 1)
    after = path.stat()
    if len(value) > limit or (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) != (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns):
        raise ValueError('input grew/byte cap')
    return value


def manifest_path(name):
    if not isinstance(name, str) or len(name) > 512 or '\\' in name:
        raise ValueError('unsafe manifest path')
    p = PurePosixPath(name)
    if p.is_absolute() or str(p) != name or any(x in ('..', '.', 'node_modules', '.git') for x in p.parts):
        raise ValueError('unsafe/dependency manifest path')
    return name


def apply_patch(data, steps):
    value = data.decode('utf-8')
    for step in steps:
        if set(step) != {'old', 'new'} or not isinstance(step['old'], str) or not step['old']:
            raise ValueError('malformed exact patch')
        if value.count(step['old']) != 1:
            raise ValueError('exact patch anchor mismatch')
        value = value.replace(step['old'], step['new'], 1)
    return value.encode('utf-8')


def build(base, out, manifest_sha, result_sha):
    start = time.monotonic()
    base, out = Path(base).absolute(), Path(out).absolute()
    if any(not isinstance(pin, str) or not re.fullmatch('[a-f0-9]{64}', pin) for pin in (manifest_sha, result_sha)):
        raise ValueError('explicit manifest/result SHA256 pins required')
    if out.exists() or out == base or base in out.parents or out == Path(__file__).parent.parent or Path(__file__).parent.parent in out.parents:
        raise ValueError('new output must be outside base and public repository')
    for parent in (out.parent, *out.parent.parents):
        st = parent.lstat()
        if stat.S_ISLNK(st.st_mode) or getattr(st, 'st_file_attributes', 0) & 0x400 or not stat.S_ISDIR(st.st_mode):
            raise ValueError('output parent link/reparse/type')
    manifest_bytes = regular(base / 'source-hashes.json', 512 * 1024)
    result_bytes = regular(base / 'result.json', 8192)
    if sha(manifest_bytes) != manifest_sha or sha(result_bytes) != result_sha:
        raise ValueError('base evidence checksum mismatch')
    manifest, result = json.loads(manifest_bytes), json.loads(result_bytes)
    if not isinstance(manifest, dict) or not 0 < len(manifest) <= MAX_FILES or result.get('schema') != 1 or result.get('complete') is not True or result.get('manifestSha256') != manifest_sha or result.get('files') != len(manifest):
        raise ValueError('base incomplete/file count')
    for name, digest in manifest.items():
        manifest_path(name)
        if not isinstance(digest, str) or len(digest) != 64 or any(c not in '0123456789abcdef' for c in digest):
            raise ValueError('malformed manifest hash')
    if any(manifest.get(k) != v for k, v in HOOK_HASHES.items()) or HELPER in manifest:
        raise ValueError('hook source drift/helper already present')
    rig = Path(__file__).parent
    patch_bytes = regular(rig / 'sticky-decision-trace.patch.json', 32768)
    template = regular(rig / 'sticky-trace.uc.template', 32768)
    tool_inputs = {name: sha(regular(rig / name)) for name in
                   ['build-sticky-trace.py', 'sticky_trace.py', 'sticky-decision-trace.patch.json',
                    'sticky-trace.uc.template', 'test_sticky_trace.py']}
    patch = json.loads(patch_bytes)
    if set(patch) != set(HOOK_HASHES):
        raise ValueError('patch file allowlist differs')
    substitutions = {'@BASE_SHA@': manifest_sha, '@PATCH_SHA@': sha(patch_bytes), '@TEMPLATE_SHA@': sha(template)}
    helper = template.decode('utf-8')
    for token, value in substitutions.items():
        if helper.count(token) != 1:
            raise ValueError('template pin missing/duplicate')
        helper = helper.replace(token, value)
    out.mkdir(mode=0o700)
    report = {'schema': 1, 'case': 'sticky-decision-trace-build', 'complete': False,
              'diagnostic': True, 'acceptance': False, 'vmAccess': False, 'installed': False,
              'baseManifestSha256': manifest_sha, 'baseResultSha256': result_sha,
              'patchSha256': sha(patch_bytes), 'templateSha256': sha(template),
              'builderSha256': tool_inputs['sticky_trace.py'], 'toolHashes': tool_inputs, 'limits': LIMITS,
              'sourceTree': str(out / 'source'), 'startedAt': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}
    hashes, total, changed = {}, 0, {}
    try:
        for name, digest in sorted(manifest.items()):
            if time.monotonic() - start > 60:
                raise ValueError('copy deadline')
            data = regular(base / 'source' / name)
            total += len(data)
            if total > MAX_TOTAL or sha(data) != digest:
                raise ValueError('base source checksum/total cap: ' + name)
            if name in patch:
                data = apply_patch(data, patch[name])
                changed[name] = {'before': digest, 'after': sha(data)}
            target = out / 'source' / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            hashes[name] = sha(data)
        target = out / 'source' / HELPER
        target.write_text(helper, encoding='utf-8', newline='')
        hashes[HELPER] = sha(target.read_bytes())
        changed[HELPER] = {'before': None, 'after': hashes[HELPER]}
        for name, digest in manifest.items():
            if time.monotonic() - start > 90 or sha(regular(base / 'source' / name)) != digest:
                raise ValueError('base changed/recheck deadline')
        if regular(base / 'source-hashes.json', 512 * 1024) != manifest_bytes or regular(base / 'result.json', 8192) != result_bytes:
            raise ValueError('base evidence changed')
        if any(sha(regular(rig / name)) != digest for name, digest in tool_inputs.items()):
            raise ValueError('builder inputs changed')
        if any(sha(regular(out / 'source' / name)) != digest for name, digest in hashes.items()):
            raise ValueError('variant output changed')
        raw = (json.dumps(hashes, indent=2) + '\n').encode()
        (out / 'source-hashes.json').write_bytes(raw)
        report.update(complete=True, sourceUnchanged=True, files=len(hashes),
                      manifestSha256=sha(raw), delta=changed)
    except (Exception, KeyboardInterrupt) as error:
        report['error'] = type(error).__name__ + ': ' + str(error)[:1024]
    finally:
        report['finishedAt'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        (out / 'result.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    return report
