#!/usr/bin/env python3
"""Prepare PPPoE modules for the pinned WSL host; never install or load them.

Uses an out-of-tree kbuild output directory and a full vmlinux build for
MODVERSIONS. The running kernel and the public source checkout stay unchanged.
"""
import argparse
import datetime as dt
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess

from rig_runner import save_json, source_hashes

COMMIT = '14794180686c2fb6307fbe359c359bec765249f3'
RELEASE = '6.18.40.1-microsoft-standard-WSL2'
MODULES = {'slhc': 'drivers/net/slip/slhc.ko',
           'ppp_generic': 'drivers/net/ppp/ppp_generic.ko',
           'pppox': 'drivers/net/ppp/pppox.ko', 'pppoe': 'drivers/net/ppp/pppoe.ko'}
TOOLS = {'CONFIG_CC_VERSION_TEXT', 'CONFIG_GCC_VERSION', 'CONFIG_AS_VERSION',
         'CONFIG_LD_VERSION', 'CONFIG_PAHOLE_VERSION'}
FEATURES = {'CONFIG_PPP', 'CONFIG_PPPOE', 'CONFIG_SLHC'}
PPP_DEFAULTS = {'CONFIG_PPPOE_HASH_BITS': '4', 'CONFIG_PPPOE_HASH_BITS_4': 'y'}


def digest(path):
    with Path(path).open('rb') as stream: return hashlib.file_digest(stream, 'sha256').hexdigest()


def config_values(body):
    result = {}
    for line in body.splitlines():
        if match := re.fullmatch(r'(CONFIG_[A-Z0-9_]+)=(.*)', line):
            if match[1] in result: raise ValueError('duplicate config key')
            result[match[1]] = match[2]
        elif match := re.fullmatch(r'# (CONFIG_[A-Z0-9_]+) is not set', line):
            if match[1] in result: raise ValueError('duplicate config key')
            result[match[1]] = 'n'
    return result


def check_config(before, after):
    a, b = config_values(before), config_values(after)
    if a.get('CONFIG_MODVERSIONS') != 'y' or b.get('CONFIG_MODVERSIONS') != 'y':
        raise ValueError('MODVERSIONS must stay enabled')
    changed = {key: [a.get(key, 'n'), b.get(key, 'n')] for key in sorted(a.keys() | b.keys())
               if a.get(key, 'n') != b.get(key, 'n')}
    if any(key not in FEATURES | TOOLS | PPP_DEFAULTS.keys() for key in changed):
        raise ValueError('unexpected kernel configuration changes: '+json.dumps(changed))
    if any(b.get(key) != 'm' for key in FEATURES): raise ValueError('exact PPP module set required')
    if any(b.get(key) != value for key,value in PPP_DEFAULTS.items()): raise ValueError('default PPPoE hash configuration required')
    if any(a.get(key, 'n') not in ['n','m'] for key in FEATURES):
        raise ValueError('do not replace built-in PPP support')
    return changed


def compiler_prefix(value):
    if value and (not re.fullmatch(r'/[A-Za-z0-9_./+-]+-',value) or '..' in Path(value).parts):
        raise ValueError('cross-compile must be an absolute toolchain prefix without shell syntax')
    return value


def build_environment(native_libc):
    # Do not inherit compiler/search-path/preload overrides from the caller.
    env = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'LOCALVERSION': '',
           'KBUILD_BUILD_TIMESTAMP': 'Fri Jul 31 22:12:15 UTC 2026',
           'KBUILD_BUILD_USER': 'bm-rig', 'KBUILD_BUILD_HOST': 'host-pppoe',
           'KBUILD_BUILD_VERSION': '1'}
    if native_libc:
        # Kconfig's CC_CAN_LINK probe links a userspace program. Kernel compile
        # commands retain -nostdinc and do not use these libc include paths.
        env.update(C_INCLUDE_PATH='/usr/include:/usr/include/x86_64-linux-gnu',
                   LIBRARY_PATH='/usr/lib/x86_64-linux-gnu:/lib/x86_64-linux-gnu')
    return env


def versions(body):
    result = {}
    for line in body.splitlines():
        match = re.fullmatch(r'(0x[0-9a-fA-F]{8})\s+([A-Za-z_][A-Za-z0-9_]*)', line)
        if not match or match[2] in result: raise ValueError('invalid or duplicate symbol version')
        result[match[2]] = match[1].lower()
    if not result: raise ValueError('missing module symbol versions')
    return result


def merge_versions(target, values):
    for symbol, crc in values.items():
        if symbol in target and target[symbol] != crc: raise ValueError('conflicting stock CRC: '+symbol)
        target[symbol] = crc


def compare_versions(required, stock, cohort):
    matched, internal, unknown = [], [], []
    for symbol, crc in required.items():
        reference = stock.get(symbol, cohort.get(symbol))
        if reference is None: unknown.append(symbol)
        elif reference != crc: raise ValueError('symbol CRC mismatch: '+symbol)
        elif symbol in stock: matched.append(symbol)
        else: internal.append(symbol)
    return dict(stockMatched=sorted(matched), cohortMatched=sorted(internal), unverified=sorted(unknown))


def check_vermagic(value, anchor):
    if value.strip() != anchor.strip() or not value.startswith(RELEASE+' ') or ' modversions ' not in value+' ':
        raise ValueError('module vermagic differs from the running kernel module set')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ['source', 'work', 'out']: parser.add_argument('--'+key, required=True)
    parser.add_argument('--jobs', type=int, default=4, choices=range(1,9))
    parser.add_argument('--cross-compile',default='',help='absolute prefix for the kernel-matching GCC 13.2.0 toolchain')
    parser.add_argument('--native-libc',action='store_true',help='use x86_64 host libc for the nolibc toolchain Kconfig link probe')
    args = parser.parse_args()
    if os.name != 'posix' or os.geteuid() == 0: parser.error('build as a non-root Linux user')
    source, work, out = (Path(value).resolve() for value in [args.source,args.work,args.out])
    if (work.exists() or out.exists() or str(work).startswith('/mnt/') or work.is_relative_to(source)
            or source.is_relative_to(work) or out.is_relative_to(Path(__file__).resolve().parent.parent)):
        parser.error('new Linux work directory separate from source and external evidence required')
    if os.uname().release != RELEASE or os.uname().machine != 'x86_64': parser.error('wrong host kernel/architecture')
    if int(re.search(r'MemAvailable:\s+(\d+)',Path('/proc/meminfo').read_text())[1]) < 8*1024*1024:
        parser.error('less than 8 GiB available; do not overlap heavy jobs')
    if shutil.disk_usage(work.parent).free < 20*1024**3: parser.error('less than 20 GiB free in Linux build filesystem')
    git = ['git','-C',str(source)]
    if subprocess.check_output(git+['rev-parse','HEAD'],text=True).strip() != COMMIT:
        parser.error('source is not the pinned Microsoft WSL kernel')
    if subprocess.check_output(git+['status','--porcelain','--untracked-files=all']): parser.error('kernel source is not clean')
    original = gzip.decompress(Path('/proc/config.gz').read_bytes()).decode()
    prefix=compiler_prefix(args.cross_compile); compiler=prefix+'gcc'
    env=build_environment(args.native_libc)
    if subprocess.check_output([compiler,'-dumpfullversion'],text=True,env=env).strip()!='13.2.0':
        parser.error('GCC 13.2.0 is required to match this kernel; supply --cross-compile when needed')
    work.mkdir(mode=0o700); out.mkdir(mode=0o700)
    (work/'.config').write_text(original); (out/'running.config').write_text(original)
    report = dict(schema=1,complete=False,installed=False,loaded=False,routerAccess=False,
        sourceCommit=COMMIT,kernel=RELEASE,hostBoot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
        source=str(source),work=str(work),toolHashes=source_hashes(),commands=[],modules={},buildEnvironment=env,
        startedAt=dt.datetime.now(dt.timezone.utc).isoformat(),
        scope='Host PPPoE preparation only. No kernel replacement or module loading. Load-time ABI checks remain required.')
    def save(): save_json(out/'result.json',report)
    def run(label, argv, capture=False, timeout=3600):
        entry=dict(label=label,argv=argv); report['commands'].append(entry); save()
        with (out/(label+'.log')).open('xb') as log:
            got=subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE if capture else log,
                               stderr=log,timeout=timeout,env=env)
            if capture: log.write(got.stdout)
        entry['exit']=got.returncode; entry['logSha256']=digest(out/(label+'.log')); save()
        if got.returncode: raise RuntimeError(label+' failed; retain its log')
        return got.stdout.decode() if capture else None
    save()
    try:
        report['runningConfigSha256']=digest(out/'running.config')
        report['compiler']=subprocess.check_output([compiler,'--version'],text=True,env=env).splitlines()[0]
        report['hostCompiler']=subprocess.check_output(['gcc','--version'],text=True,env=env).splitlines()[0]
        report['compilerSha256']=digest(Path(shutil.which(compiler)).resolve())
        report['compilerPrograms']={}
        for name in ['cc1','as','ld']:
            program=subprocess.check_output([compiler,'-print-prog-name='+name],text=True,env=env).strip()
            path=Path(shutil.which(program) or program).resolve(strict=True)
            report['compilerPrograms'][name]=dict(path=str(path),sha256=digest(path))
        if args.native_libc:
            report['nativeLibc']={}
            for name in ['crt1.o','libc.so']:
                path=Path(subprocess.check_output([compiler,'-print-file-name='+name],text=True,env=env).strip())
                if not path.is_absolute(): raise ValueError('native libc probe file not found: '+name)
                path=path.resolve(strict=True)
                report['nativeLibc'][name]=dict(path=str(path),sha256=digest(path))
            report['nativeLibc']['stdio.h']=dict(path='/usr/include/stdio.h',sha256=digest('/usr/include/stdio.h'))
        run('cc-can-link',['sh',str(source/'scripts/cc-can-link.sh'),compiler])
        run('select-ppp',[str(source/'scripts/config'),'--file',str(work/'.config'),'--module','PPP','--module','PPPOE'])
        base=['make','-C',str(source),'O='+str(work)]
        if prefix: base.append('CROSS_COMPILE='+prefix)
        run('olddefconfig',base+['olddefconfig'])
        report['configChanges']=check_config(original,(work/'.config').read_text())
        release=run('kernelrelease',base+['-s','kernelrelease'],True).strip()
        if release != RELEASE: raise ValueError('built kernel release differs')
        report['configSha256']=digest(work/'.config'); save()
        run('compile',base+['-j'+str(args.jobs),'vmlinux','modules'])
        if digest(work/'.config')!=report['configSha256']: raise ValueError('configuration changed while compiling')
        report['symversSha256']=digest(work/'Module.symvers')
        stock={}; stock_files={}
        for file in sorted((Path('/lib/modules')/RELEASE/'kernel').rglob('*.ko*')):
            if not file.is_file(): continue
            body=subprocess.check_output(['modprobe','--show-modversions',str(file)],text=True,timeout=20)
            merge_versions(stock,versions(body)); stock_files[str(file)]=digest(file)
        if not stock_files or 'module_layout' not in stock: raise ValueError('stock kernel module CRC evidence missing')
        save_json(out/'stock-symbols.json',dict(files=stock_files,symbols=stock))
        report['stockEvidenceSha256']=digest(out/'stock-symbols.json')
        anchor=subprocess.check_output(['modinfo','-F','vermagic',next(iter(stock_files))],text=True).strip()
        cohort={}
        for line in (work/'Module.symvers').read_text().splitlines():
            parts=line.split()
            if len(parts)>=4 and parts[2]+'.ko' in MODULES.values(): cohort[parts[1]]=parts[0].lower()
        artifact=out/'modules'; artifact.mkdir(mode=0o700)
        for name, relative in MODULES.items():
            file=work/relative
            vermagic=subprocess.check_output(['modinfo','-F','vermagic',str(file)],text=True).strip()
            check_vermagic(vermagic,anchor)
            body=subprocess.check_output(['modprobe','--show-modversions',str(file)],text=True)
            evidence=compare_versions(versions(body),stock,cohort)
            dest=artifact/(name+'.ko'); shutil.copyfile(file,dest)
            report['modules'][name]=dict(path=str(dest),sha256=digest(dest),vermagic=vermagic,
                dependencies=subprocess.check_output(['modinfo','-F','depends',str(file)],text=True).strip(),symbols=evidence)
            save()
        report['allImportedSymbolsCompared']=all(not item['symbols']['unverified'] for item in report['modules'].values())
        report['sourceUnchanged']=(not subprocess.check_output(git+['status','--porcelain','--untracked-files=all'])
            and subprocess.check_output(git+['rev-parse','HEAD'],text=True).strip()==COMMIT
            and report['toolHashes']==source_hashes())
        report['hostUnchanged']=(os.uname().release==RELEASE and gzip.decompress(Path('/proc/config.gz').read_bytes()).decode()==original
            and all(digest(Path(file))==pin for file,pin in stock_files.items()))
        report['complete']=report['sourceUnchanged'] and report['hostUnchanged']
    except (Exception,KeyboardInterrupt) as error: report['error']=type(error).__name__+': '+str(error)
    finally:
        report['finishedAt']=dt.datetime.now(dt.timezone.utc).isoformat(); save()
    print(json.dumps({key:report.get(key) for key in ['complete','allImportedSymbolsCompared','installed','loaded','error']}))
    return 0 if report['complete'] else 1


if __name__=='__main__': raise SystemExit(main())
