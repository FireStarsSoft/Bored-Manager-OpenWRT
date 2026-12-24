"""Pinned, VM-only backport of upstream netifd's deferred kernel-entry deletion.

No pagination, neighbor-flush feature or native-module implementation is added.
The existing address/route/rule filters and default-rule policy stay intact.
"""
import hashlib
import json
import pathlib
import re

BASE_COMMIT = 'cbb83a1857407a28a63dc09412a1f209195914ef'
UPSTREAM_COMMIT = '6c0a837f10fc37132110c146c70c0e14cfad1df3'
UPSTREAM_PATCH_SHA256 = '4cd0c4472b0d28cf1b2dcfadee85c7875eeb8579f528a61510f3a08d93e84b33'
SYSTEM_SHA256 = 'a3d94025b4ce24cf317bcccfbe0b47f2753e521f1ac807fae186818ef30c55fb'
ORIGINAL_BINARY_SHA256 = '295bf6bf57d55738287af7b619951bd96d8c957319cb6b7fe9505e9a9e1bcb08'
UDEBUG_SHA256 = '3e311a05ddc9f2641d3bda4b83a3c70a80a03b4de5cae663d1b8be336fe8c878'


def digest(body):
    return hashlib.sha256(body).hexdigest()


def prepare(original, upstream):
    """Adapt only the reviewed upstream change to the older pinned source."""
    if digest(original) != SYSTEM_SHA256 or digest(upstream) != UPSTREAM_PATCH_SHA256:
        raise ValueError('unreviewed netifd source or upstream patch')
    text = original.decode()
    start = text.index('struct clear_data {')
    end = text.index('\n/*\n * Clear bridge', start)
    region = text[start:end]
    def replace(old, new):
        nonlocal region
        if region.count(old) != 1:
            raise ValueError('backport context changed')
        region = region.replace(old, new, 1)
    replace('\tint af;\n};', '\tint af;\n\tstruct nl_msg **del;\n\tint n_del;\n};')
    replace('\tint type, ret;', '\tstruct nl_msg **tmp, *del;\n\tint type;')
    a = region.index('\tmemcpy(nlmsg_hdr(clr->msg)')
    b = region.index('\n\treturn NL_SKIP;', a)
    # These statements are the upstream patch's additions. Only surrounding
    # context differs: this firmware does not have the later neighbor support.
    upstream_lines = upstream.decode().splitlines()
    added = [line[1:] for line in upstream_lines if line.startswith('+') and not line.startswith('+++')]
    begin = added.index('\t/*')
    finish = added.index('\tclr->del[clr->n_del++] = del;') + 1
    replacement = '\n'.join(added[begin:finish])
    # Unchanged context is not included among diff additions.
    replacement = replacement.replace('\thdr = nlmsg_hdr(del);',
        '\thdr = nlmsg_hdr(del);\n\thdr->nlmsg_type = type;\n\thdr->nlmsg_flags = NLM_F_REQUEST;')
    replacement = replacement.replace('\n\tclr->del = tmp;', '\n\t}\n\n\tclr->del = tmp;')
    # The closing brace in the realloc failure branch is unchanged in upstream.
    if '\tif (!tmp) {\n\t\tnlmsg_free(del);\n\t\treturn NL_SKIP;\n\t}' not in replacement:
        raise ValueError('upstream allocation-failure context missing')
    region = region[:a] + replacement + '\n' + region[b:]
    replace('\tclr.type = type;', '\tclr.type = type;\n\tclr.del = NULL;\n\tclr.n_del = 0;')
    queued = '\n'.join(added[added.index('\tfor (int i = 0; i < clr.n_del; i++) {'):])
    replace('out:\n\tnl_cb_put(cb);', 'out:\n' + queued + '\n\tnl_cb_put(cb);')
    return (text[:start] + region + text[end:]).encode()


def build_inputs(file):
    file = pathlib.Path(file).resolve()
    report = json.loads(file.read_text())
    if not (report.get('complete') is True and report.get('trialOnly') is True
            and report.get('sourceUnchanged') is True and report.get('sdkUnchanged') is True
            and report.get('reproducible') is True and report.get('baseCommit') == BASE_COMMIT
            and report.get('upstreamCommit') == UPSTREAM_COMMIT):
        raise ValueError('complete unchanged repeatable trial build required')
    original = (file.parent/'original-system-linux.c').read_bytes()
    patched = (file.parent/'patched-system-linux.c').read_bytes()
    if (prepare(original, (file.parent/'upstream.patch').read_bytes()) != patched
            or report.get('patchedSourceSha256') != digest(patched)):
        raise ValueError('build no longer contains the exact reviewed backport')
    result = {}
    for kind in ['control', 'patched', 'repeat']:
        row = report['binaries'][kind]
        if row.get('file') != 'netifd-'+kind:
            raise ValueError('unexpected binary path')
        binary = file.parent/row['file']
        body = binary.read_bytes()
        if binary.is_symlink() or not body.startswith(b'\x7fELF') or digest(body) != row['sha256'] or len(body) != row['bytes']:
            raise ValueError('binary differs from build result')
        result[kind] = body
    if result['patched'] != result['repeat'] or result['patched'] == result['control']:
        raise ValueError('independent repeated build or control differs')
    return result


def switch_script(remote, hostname, boot, config_hash, control, patched):
    if (not re.fullmatch(r'/tmp/bm-rig-transition-[0-9]+', remote)
            or hostname not in ['bm-upgrade-acceptance', 'bm-scale-s500']
            or not re.fullmatch(r'[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}', boot)
            or not all(re.fullmatch(r'[0-9a-f]{64}', x) for x in [config_hash, control, patched])
            or len({ORIGINAL_BINARY_SHA256, control, patched}) != 3):
        raise ValueError('unverified switch target, boot or hashes')
    return f'''#!/bin/sh
set -eu
cd '{remote}'
[ "$(cat /proc/sys/kernel/hostname)" = '{hostname}' ]
[ "$(cat /proc/sys/kernel/random/boot_id)" = '{boot}' ]
flock -x 9
echo '{config_hash}  config.sha256' | sha256sum -c -
sha256sum -c config.sha256
sha256sum -c files.sha256
pending=$(uci changes)
[ -z "$pending" ]
[ -f /sbin/netifd ] && [ ! -L /sbin/netifd ]
current=$(sha256sum /sbin/netifd); current=${{current%% *}}
case "$current" in '{ORIGINAL_BINARY_SHA256}'|'{control}'|'{patched}') ;; *) exit 1;; esac
mode=${{1:-verify}}
case "$mode" in
verify) exit 0;;
original) expected='{ORIGINAL_BINARY_SHA256}'; file=netifd-original;;
control) expected='{control}'; file=netifd-control;;
patched) expected='{patched}'; file=netifd-patched;;
*) exit 1;;
esac
if [ "$current" != "$expected" ]; then
 temp='/sbin/netifd.bm-{remote.rsplit('-', 1)[1]}'
 [ ! -e "$temp" ] && [ ! -L "$temp" ]
 trap 'rm -f "$temp"' EXIT
 cp -p netifd-original "$temp"
 cat "$file" > "$temp"
 echo "$expected  $temp" | sha256sum -c -
 mv -f "$temp" /sbin/netifd
fi
/etc/init.d/network restart
echo "$mode" > last-switch
'''
