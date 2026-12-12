#!/usr/bin/env python3
"""Assemble sealed diagnostic bm-wanbind with five byte-identical original APKs.

Offline artifact selection only: no compilation, SDK, installation or VM access.
Discarded-parent differences are explicit numeric file/directory mtime metadata
and its recorded 40-hex package hash consequence. The assembled set still passes
the unchanged strict validator.
"""
import argparse
import copy
import datetime as dt
import json
import pathlib
import re
import sys
import time

import decision_session as ds
from rig_cases import RIG
from rig_runner import save_json, source_hashes

INPUTS=('original-build','diagnostic-build','apk-tool','variant-report','base-manifest','original-manifest')
MAX_SECONDS=180


def compare_package(original,diagnostic):
    """Report exact mtime-only differences; reject content/ACL/script/shape drift."""
    changes=[]
    a,b=(copy.deepcopy({k:v for k,v in row.items() if k not in ('file','sha256')}) for row in (original,diagnostic))
    hash_change=None
    if a.get('info',{}).get('hashes')!=b.get('info',{}).get('hashes'):
        before,after=a.get('info',{}).get('hashes'),b.get('info',{}).get('hashes')
        if not all(isinstance(h,str) and re.fullmatch('[a-f0-9]{40}',h) for h in (before,after)):
            raise ValueError('discarded package hashes metadata unread')
        hash_change=dict(path=['info','hashes'],before=before,after=after,consequence='mtime metadata')
        del a['info']['hashes'];del b['info']['hashes']
    def compare(a,b,path):
        if type(a) is not type(b):raise ValueError('discarded package metadata type changed: '+str(path))
        if isinstance(a,dict):
            if set(a)!=set(b):raise ValueError('discarded package metadata shape changed: '+str(path))
            for key in sorted(a):compare(a[key],b[key],path+[key])
        elif isinstance(a,list):
            if len(a)!=len(b):raise ValueError('discarded package metadata list changed: '+str(path))
            for i,(x,y) in enumerate(zip(a,b)):compare(x,y,path+[i])
        elif a!=b:
            mtime=(len(path)==4 and path[0]=='payload' and path[2:]==['metadata','mtime']) or (
                len(path)==3 and path[0]=='directories' and path[-1]=='mtime')
            if not mtime or type(a) is not int or not 0<=a<=1<<53 or not 0<=b<=1<<53:
                raise ValueError('discarded package differs beyond mtime: '+str(path))
            changes.append(dict(path=path,before=a,after=b))
    compare(a,b,[])
    if hash_change:
        if not changes:raise ValueError('package hashes changed without recorded mtime difference')
        changes.append(hash_change)
    if original['sha256']==diagnostic['sha256'] and changes:
        raise ValueError('identical APK has contradictory metadata')
    if original['sha256']!=diagnostic['sha256'] and not changes:
        raise ValueError('unexplained discarded APK byte difference')
    return changes


def selection(original,diagnostic):
    if set(original['packages'])!=ds.NAMES or set(diagnostic['packages'])!=ds.NAMES:
        raise ValueError('exact six sealed packages required')
    value=copy.deepcopy(diagnostic);value['packages']={};value['payload']={};differences={}
    for name in sorted(ds.NAMES):
        if name!='bm-wanbind':differences[name]=compare_package(original['packages'][name],diagnostic['packages'][name])
        row=copy.deepcopy((diagnostic if name=='bm-wanbind' else original)['packages'][name])
        if set(value['payload'])&set(row['payload']):raise ValueError('assembled payload overlap')
        value['packages'][name]=row;value['payload'].update(row['payload'])
    checked=ds.correspondence(original,value)
    return value,checked,differences


def input_pin(path,digest,cap):
    body=ds.read_regular(path,cap)
    if ds.sha(body)!=ds.pin(digest):raise ValueError('assembly input pin mismatch')
    return dict(path=str(pathlib.Path(path).absolute()),sha256=digest,bytes=len(body))


def unchanged(pins):
    return all(ds.sha(ds.read_regular(row['path'],32 << 20))==row['sha256'] for row in pins.values())


def copy_selection(inventory,out):
    """Exclusive regular outputs, pinned input recheck before and after each copy."""
    directory=out/'apks';directory.mkdir(mode=0o700)
    rows=[];names=set();total=0
    for name,package in sorted(inventory['packages'].items()):
        src=pathlib.Path(package['file']);file=src.name
        if file in names:raise ValueError('assembled APK filename collision')
        names.add(file);body=ds.read_regular(src,ds.MAX_APK);total+=len(body)
        if total>128 << 20 or ds.sha(body)!=package['sha256']:raise ValueError('selected APK pin/byte cap')
        target=directory/file
        with target.open('xb') as stream:
            stream.write(body);stream.flush()
            import os
            os.fsync(stream.fileno())
        if ds.sha(ds.read_regular(src,ds.MAX_APK))!=package['sha256'] or ds.sha(ds.read_regular(target,ds.MAX_APK))!=package['sha256']:
            raise ValueError('selected APK changed during copy')
        rows.append(dict(package=name,file=file,sha256=package['sha256'],bytes=len(body),parent=package['file']))
    return rows


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    for name in INPUTS:
        parser.add_argument('--'+name,required=True);parser.add_argument('--'+name+'-sha256',required=True)
    parser.add_argument('--out',required=True);args=parser.parse_args(argv)
    out=pathlib.Path(args.out).absolute()
    if any(p.is_symlink() or (p.exists() and getattr(p.lstat(),'st_file_attributes',0)&0x400)
            for p in (out,*out.parents)) or out.is_relative_to(RIG.parent):
        parser.error('new regular private output outside public source required')
    out.mkdir(parents=True,mode=0o700,exist_ok=False)
    started=time.monotonic();deadline=started+MAX_SECONDS;tools=source_hashes();pins={};inventory=None;parents=[]
    report=dict(schema=1,case='sticky-decision-artifact-assembly',artifactAssembly=True,compiled=False,
        diagnostic=True,acceptance=False,vmAccess=False,installed=False,complete=False,
        sourceDrift=None,manifestUnchanged=False,variantVerified=False,startedAt=dt.datetime.now(dt.timezone.utc).isoformat(),
        parents=pins,toolHashes=tools,apks=[],maxSeconds=MAX_SECONDS,state='running')
    def save():
        if len(json.dumps(report,ensure_ascii=False,allow_nan=False).encode())>1 << 20:raise ValueError('assembly report exceeds bound')
        save_json(out/'result.json',report)
    save()
    def remaining():
        value=deadline-time.monotonic()
        if value<=0:raise TimeoutError('assembly overall deadline')
        return value
    try:
        for name in INPUTS:
            key=name.replace('-','_');cap=32 << 20 if name=='apk-tool' else 1 << 20
            pins[name]=input_pin(getattr(args,key),getattr(args,key+'_sha256'),cap)
        inspect=lambda name:ds.inspect_build(pins[name]['path'],pins[name]['sha256'],pins['apk-tool']['path'],pins['apk-tool']['sha256'],timeout_seconds=remaining())
        original,diagnostic=inspect('original-build'),inspect('diagnostic-build')
        parents=[original,diagnostic]
        inventory,checked,diffs=selection(original,diagnostic)
        report['discardedParentMtimeDifferences']=diffs
        report['payloadChanges']=dict(modified=checked['modified'],added=checked['added'],
            derivedRegistry=checked['derivedRegistry'],metadataDelta=checked['metadataDelta'])
        variant=ds.verify_variant(checked,pins['variant-report']['path'],pins['variant-report']['sha256'],
            pins['base-manifest']['path'],pins['base-manifest']['sha256'],pins['original-manifest']['path'],pins['original-manifest']['sha256'],timeout_seconds=min(90,remaining()))
        report['variant']=variant
        diagnostic_report=ds.decode(ds.read_regular(pins['diagnostic-build']['path'],1 << 20))
        original_report=ds.decode(ds.read_regular(pins['original-build']['path'],1 << 20))
        if any(diagnostic_report.get(k)!=original_report.get(k) for k in ('target','firmware')):
            raise ValueError('parent target/firmware differs')
        report.update(target=diagnostic_report['target'],firmware=diagnostic_report.get('firmware'),
            source=diagnostic_report.get('source'),sourceManifestSha256=diagnostic['sourceManifestSha256'])
        report['apks']=copy_selection(inventory,out)
        if not unchanged(pins):raise ValueError('assembly inputs changed after copy')
        for parent in (original,diagnostic):
            if any(ds.sha(ds.read_regular(p['file'],ds.MAX_APK))!=p['sha256'] for p in parent['packages'].values()):
                raise ValueError('parent APK changed after assembly')
        if ds.verify_variant(checked,pins['variant-report']['path'],pins['variant-report']['sha256'],
                pins['base-manifest']['path'],pins['base-manifest']['sha256'],pins['original-manifest']['path'],
                pins['original-manifest']['sha256'],timeout_seconds=min(90,remaining()))!=variant:
            raise ValueError('variant source changed after copy')
        report.update(variantVerified=True,sourceDrift=[])
        report.update(complete=True,manifestUnchanged=True,inputsUnchanged=True,sourceUnchanged=source_hashes()==tools)
        if not report['sourceUnchanged']:raise ValueError('assembly tool source changed')
        # Reuse metadata only because emitted bytes equal their exact sealed input.
        assembled=copy.deepcopy(inventory)
        for row in report['apks']:
            if ds.sha(ds.read_regular(out/'apks'/row['file'],ds.MAX_APK))!=row['sha256']:
                raise ValueError('emitted assembly APK changed')
            assembled['packages'][row['package']]['file']=str(out/'apks'/row['file'])
        ds.correspondence(original,assembled)
        if assembled['payload']!=inventory['payload']:raise ValueError('emitted assembly payload mismatch')
    except (Exception,KeyboardInterrupt) as error:
        report.update(complete=False,error=type(error).__name__+': '+str(error)[:2048])
    finally:
        try:report['inputsUnchanged']=len(pins)==len(INPUTS) and unchanged(pins)
        except Exception as error:report['inputsUnchanged']=False;report['inputError']=str(error)[:512]
        try:
            report['parentApksUnchanged']=len(parents)==2 and all(ds.sha(ds.read_regular(p['file'],ds.MAX_APK))==p['sha256']
                for parent in parents for p in parent['packages'].values())
        except Exception as error:report['parentApksUnchanged']=False;report['parentApkError']=str(error)[:512]
        report['toolSourcesUnchanged']=source_hashes()==tools
        report['sourceUnchanged']=report['toolSourcesUnchanged'] and report['variantVerified']
        report['withinDeadline']=time.monotonic()<=deadline
        report['complete']=report['complete'] and report['inputsUnchanged'] and report['sourceUnchanged'] and report['withinDeadline'] and report['parentApksUnchanged']
        report.update(state='closed',finishedAt=dt.datetime.now(dt.timezone.utc).isoformat(),elapsedSeconds=time.monotonic()-started)
        save()
    print(json.dumps({k:report.get(k) for k in ('complete','artifactAssembly','compiled','error')}))
    return 0 if report['complete'] else 1


if __name__=='__main__':raise SystemExit(main())
