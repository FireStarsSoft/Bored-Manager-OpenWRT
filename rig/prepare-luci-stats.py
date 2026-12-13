#!/usr/bin/env python3
"""Prepare and locally test a pinned LuCI IPv6-stats fix; never contact a VM."""
import argparse
import difflib
import hashlib
import json
import pathlib
import subprocess

RIG = pathlib.Path(__file__).resolve().parent
ORIGINAL_SHA256 = '6f9d972958d9cfb8a7ba421f38f0a5b03718ffeb0e30d460b64c9faf725fc54e'
METHOD = '''\tgetOdhcp6cStats: {
\t\tcall: function() {
\t\t\tconst ubus = connect();
\t\t\tconst objects = ubus ? ubus.list() : null;

\t\t\tif (type(objects) != 'array')
\t\t\t\treturn false;

\t\t\tconst dev_stats = {};

\t\t\tfor (let object in objects) {
\t\t\t\tif (type(object) != 'string' || !match(object, /^odhcp6c\\..+$/))
\t\t\t\t\tcontinue;

\t\t\t\tconst m = ubus.call(object, 'get_statistics');

\t\t\t\t// A publisher can disappear after the object list was read.
\t\t\t\tif (!m)
\t\t\t\t\tcontinue;

\t\t\t\tdev_stats[substr(object, 8)] = m;
\t\t\t}

\t\t\treturn { result: dev_stats };
\t\t}
\t}'''


def digest(body):
    return hashlib.sha256(body).hexdigest()


def prepare(original):
    if digest(original) != ORIGINAL_SHA256:
        raise ValueError('unreviewed LuCI source checksum; do not patch another firmware silently')
    text = original.decode('utf-8')
    start = text.index('\tgetOdhcp6cStats: {\n')
    end = text.index('\n\t}\n};', start) + len('\n\t}')
    before = text[start:end]
    return text[:start] + METHOD + text[end:], before


def function(method):
    return method.split('call: ', 1)[1].removesuffix('\n\t}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', required=True, help='Original SDK or saved firmware /usr/share/rpcd/ucode/luci')
    parser.add_argument('--ucode', required=True, help='Pinned local ucode executable')
    parser.add_argument('--out', required=True, help='New private directory outside the public repo')
    args = parser.parse_args()
    source, runtime, out = (pathlib.Path(p).resolve() for p in [args.source, args.ucode, args.out])
    if out.is_relative_to(RIG.parent): parser.error('evidence must be outside the public repo')
    out.mkdir(parents=True, exist_ok=False, mode=0o700)
    report = {'schema': 1, 'case': 'prepare-luci-ipv6-stats', 'complete': False, 'applied': False,
              'sourcePath': str(source), 'ucodePath': str(runtime), 'runs': [], 'qualification': 'local fixtures only; VM review and approval required'}
    try:
        original = source.read_bytes()
        report['originalSha256'] = digest(original)
        patched, before = prepare(original)
        report['patchedSha256'] = digest(patched.encode())
        report['ucodeSha256'] = digest(runtime.read_bytes())
        report['toolSha256'] = digest(pathlib.Path(__file__).read_bytes())
        fixture = RIG / 'fixtures/luci-stats.uc'
        template = fixture.read_text()
        report['fixtureSha256'] = digest(fixture.read_bytes())
        (out/'original.uc').write_bytes(original)
        (out/'patched.uc').write_text(patched)
        (out/'luci-ipv6-stats.patch').write_text(''.join(difflib.unified_diff(
            original.decode().splitlines(keepends=True), patched.splitlines(keepends=True),
            fromfile='a/modules/luci-base/root/usr/share/rpcd/ucode/luci',
            tofile='b/modules/luci-base/root/usr/share/rpcd/ucode/luci')))
        cases = [('original', before, 'aggregate read forbidden'), ('patched', METHOD, None)]
        mutations = [
            ('aggregate', 'ubus.list()', "ubus.call('network.device', 'status')", 'aggregate read forbidden'),
            ('unread', "if (type(objects) != 'array')\n\t\t\t\treturn false;",
             "if (type(objects) != 'array')\n\t\t\t\treturn { result: {} };", 'failed lookup is not empty'),
            ('key', 'dev_stats[substr(object, 8)] = m;', 'dev_stats[object] = m;', 'published stats mapped'),
            ('publisher', "ubus.call(object, 'get_statistics')", "ubus.call('odhcp6c.wrong', 'get_statistics')", 'published stats mapped'),
            ('filter', "type(object) != 'string' || !match(object, /^odhcp6c\\..+$/)", 'false', 'unexpected object'),
        ]
        for name, old, new, expected in mutations:
            if METHOD.count(old) != 1: raise ValueError('mutation anchor changed: ' + name)
            for repeat in range(3):
                cases.append((name + '-' + str(repeat), METHOD.replace(old, new), expected))
        probes = out / 'fixtures'
        probes.mkdir()
        for name, method, failure in cases:
            probe = probes / (name + '.uc')
            probe.write_text(template.replace('@@FUNCTION@@', function(method)))
            value = subprocess.run([str(runtime), str(probe)], capture_output=True, timeout=10)
            (out/(name+'.stdout')).write_bytes(value.stdout)
            (out/(name+'.stderr')).write_bytes(value.stderr)
            ok = value.returncode == 0 if failure is None else value.returncode != 0 and failure in value.stderr.decode()
            report['runs'].append({'name': name, 'exit': value.returncode, 'expectedFailure': failure, 'passed': ok})
            if not ok: raise RuntimeError('unexpected fixture outcome: ' + name)
        if source.read_bytes() != original: raise ValueError('source changed during preparation')
        if ((out/'original.uc').read_bytes() != original
                or (out/'patched.uc').read_bytes() != patched.encode()):
            raise ValueError('prepared firmware artifacts changed during fixture tests')
        report['artifactsUnchanged'] = True
        report['complete'] = True
    except Exception as error:
        report['error'] = f'{type(error).__name__}: {error}'
    finally:
        (out/'result.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps({key: report.get(key) for key in ['complete', 'applied', 'originalSha256', 'patchedSha256', 'error']}))
    return 0 if report['complete'] else 1


if __name__ == '__main__': raise SystemExit(main())
