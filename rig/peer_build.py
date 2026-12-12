"""Offline pinned host-peer build validation; no peer or VM operations."""
import hashlib
import pathlib
import re
import stat

COMMIT = '048d31cb446879e0d1a1471b4ab99135a92bf289'
SOURCE_FILE = 'accel-pppd/ctrl/pppoe/pppoe.c'
SOURCE_SHA256 = '3cdba5d4f3de1b9fcc652468d98c96f707659394f4c87cded20f3f79ec5610a3'
MODULE = 'accel-pppd/ctrl/pppoe/libpppoe.so'
MODULE_SHA256 = '800b4cbfd2575578c111831ccaebf60b5f6380465908c13e1e4d6af41b19435b'
PATCH_SHA256 = '97552e2d648f6634827db92f772d728cfd11d5f4ff9e9d4709856bae61d7e17c'
OLD_MASK = 'sid_map[conn->sid/(8*sizeof(long))] |= 1 << (conn->sid % (8*sizeof(long)));'
NEW_MASK = OLD_MASK.replace('1 <<', '1lu <<')


def digest(value):
    return hashlib.sha256(value).hexdigest()


def file_hash(path):
    with pathlib.Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def patch_source(original):
    if digest(original) != SOURCE_SHA256 or original.count(OLD_MASK.encode()) != 1:
        raise ValueError('exact pinned original PPPoE source required')
    return original.replace(OLD_MASK.encode(), NEW_MASK.encode())


def critical_sections(body):
    """Compile source statements, not a Python reimplementation of the masks.

    These exact SID-lock regions are inside allocate_channel and disconnect.
    The harness isolates their allocator behavior, not the surrounding peer.
    """
    text = body.decode('utf-8')
    result = []
    for function in ['allocate_channel', 'disconnect']:
        match = re.search(r'^static (?:struct pppoe_conn_t \*|void )'+function+r'\(', text, re.M)
        if match is None: raise ValueError('pinned allocator function missing')
        start = text.index('\tpthread_mutex_lock(&sid_lock);', match.start())
        end = text.index('\tpthread_mutex_unlock(&sid_lock);', start)
        result.append(text[start:end+len('\tpthread_mutex_unlock(&sid_lock);')])
    if ('int bit = ffsl(*sid_ptr) - 1;' not in result[0]
            or '*sid_ptr &= ~(1lu << bit);' not in result[0]
            or not any(mask in result[1] for mask in [OLD_MASK, NEW_MASK])):
        raise ValueError('unexpected SID allocator statements')
    return result


def input_manifest(root):
    root = pathlib.Path(root)
    if root.is_symlink() or not root.is_dir(): raise ValueError('regular build directory required')
    entries = {}
    for path in sorted(root.rglob('*')):
        relative = path.relative_to(root).as_posix()
        if path.is_symlink():
            # Never silently follow a link out of the pinned build tree.
            target = path.resolve(strict=True)
            if not target.is_relative_to(root.resolve()) or not target.is_file():
                raise ValueError('external/dangling build symlink: '+relative)
            entries[relative] = dict(kind='symlink', target=path.readlink().as_posix(),
                bytes=target.stat().st_size, sha256=file_hash(target))
        elif path.is_file():
            row = path.stat()
            entries[relative] = dict(kind='file', bytes=row.st_size, sha256=file_hash(path),
                mode=stat.S_IMODE(row.st_mode), uid=row.st_uid, gid=row.st_gid)
        elif not path.is_dir(): raise ValueError('special file in build tree: '+relative)
    if MODULE not in entries or entries[MODULE]['sha256'] != MODULE_SHA256:
        raise ValueError('original module checksum differs')
    return entries


def elf_summary(header, dynamic, symbols):
    def field(name):
        match = re.search(r'^\s*'+name+r':\s*(.+)$', header, re.M)
        if match is None: raise ValueError('unread ELF '+name)
        return match[1].strip()
    data = dict(elfClass=field('Class'), machine=field('Machine'), elfType=field('Type'),
                needed=[], soname=None, runpath=None, exports=[], undefined=[])
    for key, name in [('NEEDED', 'needed'), ('SONAME', 'soname'), ('RUNPATH', 'runpath')]:
        values = re.findall(r'\('+key+r'\).*?\[([^\]]*)\]', dynamic)
        if name == 'needed': data[name] = sorted(values)
        elif len(values) == 1: data[name] = values[0]
        elif values: raise ValueError('duplicate ELF '+key)
    if '(RPATH)' in dynamic: raise ValueError('unexpected legacy ELF RPATH')
    for line in symbols.splitlines():
        match = re.match(r'\s*\d+:\s+\S+\s+\d+\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)(?:\s+\(\d+\))?\s*$', line)
        if not match: continue
        kind, bind, visibility, section, name = match.groups()
        if bind not in ['GLOBAL', 'WEAK']: continue
        signature = [name, kind, bind, visibility]
        data['undefined' if section == 'UND' else 'exports'].append(signature)
    for name in ['exports', 'undefined']: data[name].sort()
    if (data['elfClass'] != 'ELF64' or data['machine'] != 'Advanced Micro Devices X86-64'
            or not data['elfType'].startswith('DYN') or data['soname'] != 'libpppoe.so'
            or not data['needed'] or not data['undefined']):
        raise ValueError('unexpected/unread host module ELF contract')
    return data


def compatible(original, candidate):
    if candidate != original: raise ValueError('candidate ELF ABI/dependency contract differs')


def validate_proof(value):
    """Pure proof contract; callers must separately rehash regular artifacts."""
    if (value.get('schema') != 1 or value.get('case') != 'host-peer-sid-build'
            or not value.get('finishedAt') or value.get('error')
            or any(value.get(k) is not True for k in ['complete', 'trialOnly', 'sourceUnchanged',
                                                     'peerInputsUnchanged', 'reproducible'])
            or any(value.get(k) is not False for k in ['peerAccess', 'vmAccess', 'installed'])):
        raise ValueError('closed complete offline host-peer build proof required')
    source, patch, inputs = value['source'], value['patch'], value['peerInputs']
    if (source.get('commit') != COMMIT or source.get('originalPppoeSha256') != SOURCE_SHA256
            or patch.get('sha256') != PATCH_SHA256 or inputs.get('moduleRelativePath') != MODULE
            or not str(inputs.get('originalBuildRoot', '')).endswith('/work/accel-ppp/build')):
        raise ValueError('pinned source/patch/original build identity differs')
    for key in ['archiveSha256', 'patchedPppoeSha256']:
        if not re.fullmatch(r'[0-9a-f]{64}', source.get(key, '')):
            raise ValueError('unread source digest')
    if source['patchedPppoeSha256'] == SOURCE_SHA256: raise ValueError('patch did not change source')
    binaries = value['binaries']
    for name in ['original', 'control', 'patched', 'repeat']:
        row = binaries[name]
        if (not pathlib.PurePosixPath(row.get('path', '')).is_absolute()
                or type(row.get('bytes')) is not int or row['bytes'] <= 0
                or not re.fullmatch(r'[0-9a-f]{64}', row.get('sha256', ''))):
            raise ValueError('unread binary artifact')
        compatible(binaries['original']['elf'], row['elf'])
    if (binaries['original']['sha256'] != MODULE_SHA256
            or inputs['files'][MODULE]['sha256'] != MODULE_SHA256
            or binaries['patched']['sha256'] != binaries['repeat']['sha256']
            or binaries['control']['sha256'] == binaries['patched']['sha256']):
        raise ValueError('original/candidate/repeat binary proof differs')
    regression = value['regression']
    if any(regression.get(k) is not True for k in ['originalRejected', 'patchedPassed', 'repeatPassed']):
        raise ValueError('both original rejection and patched allocator success required')
    for name in ['control', 'patched', 'repeat']:
        row = regression['runs'][name]
        if (row['result']['exactReleaseCases'] != 64 or row['result']['boundaryCases'] != 15
                or row['result']['seed'] != 0x51494431):
            raise ValueError('allocator regression coverage differs')
        if name == 'control':
            if row['exit'] != 1 or row['result']['failures'] <= 0 or row['result']['duplicateLiveSids'] <= 0:
                raise ValueError('original allocator defect was not reproduced')
        elif (row['exit'] != 0 or row['result']['failures'] != 0
                or row['result']['duplicateLiveSids'] != 0 or row['result']['stressIterations'] != 20000):
            raise ValueError('patched allocator regression failed/incomplete')
    return value


HARNESS = r'''
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <pthread.h>
#define SID_MAX 65536
struct pppoe_conn_t { uint16_t sid; };
static unsigned long map[SID_MAX/(8*sizeof(long))];
static unsigned long *sid_map=map, *sid_ptr;
static int sid_idx;
static pthread_mutex_t sid_lock=PTHREAD_MUTEX_INITIALIZER;
static unsigned char live[SID_MAX];
static unsigned failures, duplicate_live, exact_release, boundary, stress;
static uint32_t seed=0x51494431u;
static uint32_t random32(void) { seed^=seed<<13; seed^=seed>>17; seed^=seed<<5; return seed; }
static void reset(void) {
 memset(map,0xff,sizeof(map)); memset(live,0,sizeof(live));
 ((unsigned char*)map)[0]=0xfe; ((unsigned char*)map)[sizeof(map)-1]=0x7f;
 sid_idx=0; sid_ptr=map;
}
static uint16_t allocate(void) {
 struct pppoe_conn_t object={0}, *conn=&object;
 unsigned long *old_sid_ptr;
@ALLOCATE@
 if(conn->sid) {
  if(live[conn->sid]) { failures++; duplicate_live++; }
  live[conn->sid]=1;
 }
 return conn->sid;
}
static void release(uint16_t sid) {
 struct pppoe_conn_t object={sid}, *conn=&object;
@RELEASE@
 live[sid]=0;
}
int main(void) {
 if(sizeof(long)!=8) return 3;
 /* Every residue, including signed bit31 and shifts32..63. */
 for(unsigned bit=0;bit<64;bit++) {
  reset(); memset(map,0,sizeof(map));
  uint16_t sid=64+bit; live[sid]=1; release(sid); exact_release++;
  for(unsigned word=0;word<SID_MAX/64;word++) {
   unsigned long expected=word==1 ? (1UL<<bit) : 0;
   if(map[word]!=expected) { failures++; break; }
  }
 }
 /* Minimum/maximum valid SID and bitmap-word boundaries. */
 unsigned edges[]={1,31,32,63,64,65,95,96,127,128,32767,32768,65503,65504,65534};
 for(unsigned i=0;i<sizeof(edges)/sizeof(edges[0]);i++) {
  reset(); memset(map,0,sizeof(map)); uint16_t sid=edges[i];
  live[sid]=1; release(sid); boundary++;
  sid_idx=sid/64; sid_ptr=map+sid_idx;
  if(allocate()!=sid) failures++;
 }
 reset();
 /* Fill complete wire-SID space, then perform deterministic churn. */
 for(unsigned i=0;i<65534;i++) { if(!allocate()) failures++; }
 if(allocate()!=0) failures++;
 for(unsigned i=0;i<20000;i++) {
  uint16_t sid=(uint16_t)(1+random32()%65534);
  if(!live[sid]) { failures++; break; }
  release(sid); stress++;
  if(allocate()!=sid) failures++;
 }
 printf("{\"failures\":%u,\"duplicateLiveSids\":%u,\"exactReleaseCases\":%u,\"boundaryCases\":%u,\"stressIterations\":%u,\"seed\":%u}\n",
  failures,duplicate_live,exact_release,boundary,stress,0x51494431u);
 return failures ? 1 : 0;
}
'''


def harness(body):
    allocate, release = critical_sections(body)
    return HARNESS.replace('@ALLOCATE@', allocate).replace('@RELEASE@', release).encode()
