#!/usr/bin/env python3
"""Read-only installed payload proof on bm-scale-s500 :2222 or upgrade :2223.

--plan validates pinned inputs offline. Live mode reads three backend package
payloads only; it installs/uploads nothing and proves no workload acceptance.
Modified conffiles require a pinned closed boundary/peer functional baseline.
"""
import argparse
import datetime as dt
import json
import os
import pathlib
import sys

from payload_verify import (MAX_BYTES, MAX_SECONDS, PACKAGES, PayloadSession, baseline,
    checked_path, inputs_unchanged, local_path, pinned, profile_check, source_plan, tool_pins, verify, save_report)
from rig_cases import RIG, load_profile
from rig_runner import save_json, target_lock


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('profile','profile-sha256','source-manifest','source-manifest-sha256','source-report','source-report-sha256','out'):
        parser.add_argument('--'+name,required=True)
    for name in ('config-baseline','config-baseline-sha256','config-report','config-report-sha256'):
        parser.add_argument('--'+name)
    parser.add_argument('--plan',action='store_true')
    args=parser.parse_args(argv)
    config_args=(args.config_baseline,args.config_baseline_sha256,args.config_report,args.config_report_sha256)
    if any(config_args) and not all(config_args): parser.error('all four config baseline/report path and SHA flags are required')
    try:
        _, profile_pin=pinned(args.profile,args.profile_sha256,65536)
        profile=load_profile(profile_pin['path']); profile_check(profile)
        plan=source_plan(args.source_manifest,args.source_manifest_sha256,args.source_report,args.source_report_sha256)
        config=baseline(plan,profile,args.config_report,args.config_report_sha256,
                        args.config_baseline,args.config_baseline_sha256,profile_pin['sha256']) if all(config_args) else None
        # Resolve only after rejecting dot-dot; do not allow an output alias into the repository.
        output=local_path(args.out)
        if '..' in pathlib.Path(args.out).parts or output.is_relative_to(RIG.parent):
            raise ValueError('new evidence directory outside the public repository required')
        checked_path(output.parent)
        if output.exists() or output.is_symlink(): raise ValueError('evidence directory must be new')
        tools=tool_pins()
    except (ValueError,OSError,KeyError) as error: parser.error(str(error))
    report=dict(schema=1,case='read-only-installed-backend-payload',complete=False,acceptance=False,
        planReady=False,payloadVerified=False,target=profile['name'],ssh=profile['host']+':'+str(profile['port']),
        startedAt=dt.datetime.now(dt.timezone.utc).isoformat(),toolHashes=tools,
        inputs=[profile_pin,*plan['inputs'],*(config['inputs'] if config else [])],
        coverage=plan['coverage'],expectedFiles=plan['files'],
        configBaseline={k:v for k,v in config.items() if k!='inputs'} if config else None,
        limits=dict(files=1024,fileBytes=4<<20,totalBytes=MAX_BYTES,seconds=MAX_SECONDS,readSeconds=15,readStdoutBytes=65536),
        effects=dict(install=False,upload=False,guestWrites=False,restart=False,load=False,dropCaches=False),
        scope='installed bytes/type/mode/owner and source/file-list correspondence only; no workload/native/firmware acceptance')
    output.mkdir(parents=True,exist_ok=False,mode=0o700)
    def publish(stage):
        try: save_report(output/'result.json',report)
        except (Exception,KeyboardInterrupt) as error:
            report['complete']=False
            report.setdefault('evidenceSaveErrors',[]).append(stage+': '+type(error).__name__+': '+str(error))
            return False
        return True
    def provenance(stage):
        # Every boundary uses fresh answers; a previous successful read is not a fallback.
        report['inputsUnchanged']=False; report['toolSourcesUnchanged']=False
        failures=[]
        for field,check in [('inputsUnchanged',lambda:inputs_unchanged(report['inputs'])),
                            ('toolSourcesUnchanged',lambda:tool_pins()==tools)]:
            try:
                report[field]=check() is True
                if report[field] is not True: failures.append(stage+': '+field+' differs/unread')
            except (Exception,KeyboardInterrupt) as error:
                failures.append(stage+': '+field+': '+type(error).__name__+': '+str(error))
        if failures:
            report['complete']=False
            report['inputsUnchanged']=False; report['toolSourcesUnchanged']=False
            report.setdefault('provenanceError',failures[0])
            report.setdefault('provenanceErrors',[]).extend(failures)
    initial_saved=publish('initial')
    try:
        if not initial_saved:
            report['state']='initial evidence publication failed; verification not started'
        elif args.plan:
            report['planReady']=True
            report['state']='planned; no VM or host identity contact'
            report['complete']=True
        else:
            if os.name!='posix' or os.geteuid()!=0: raise ValueError('live mode requires the owned POSIX root rig host')
            with target_lock(profile):
                vm=PayloadSession(profile,output,report)
                try:
                    verify(vm,plan,config)
                    report['payloadVerified']=True
                    report['complete']=True
                except (Exception,KeyboardInterrupt) as error:
                    report['error']=type(error).__name__+': '+str(error)
                finally:
                    # Input/source checks belong to the same shared lease as the reads.
                    provenance('leased')
                    publish('leased')
    except (Exception,KeyboardInterrupt) as error:
        if not report.get('error'): report['error']=type(error).__name__+': '+str(error)
        else: report['cleanupError']=type(error).__name__+': '+str(error)
        report['complete']=False
    finally:
        provenance('final')
        report['childrenStopped']=all(r.get('cleanup',{}).get('stopped') is True for r in report.get('runs',[]))
        report['complete']=bool(report['complete'] is True and report.get('inputsUnchanged') is True
            and report.get('toolSourcesUnchanged') is True and report['childrenStopped'] is True
            and not any(report.get(k) for k in ('error','provenanceError','provenanceErrors','cleanupError','evidenceSaveErrors','identityErrors')))
        report['finishedAt']=dt.datetime.now(dt.timezone.utc).isoformat(); publish('final')
    print(json.dumps({k:report.get(k) for k in ('complete','planReady','payloadVerified','acceptance','target','error',
        'provenanceError','provenanceErrors','cleanupError','evidenceSaveErrors','inputsUnchanged','toolSourcesUnchanged','childrenStopped')}))
    return 0 if report['complete'] else 1


if __name__=='__main__': sys.exit(main())
