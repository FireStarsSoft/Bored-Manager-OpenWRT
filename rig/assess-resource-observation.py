#!/usr/bin/env python3
"""Assess a sealed closed diagnostic capsule offline; never read a live job."""
import argparse
import json
import os
import pathlib
import resource
import signal
import sys
from resource_assessment import assess, decode, pinned_read, physical_identity, MAX_MANIFEST


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--request',required=True);parser.add_argument('--request-sha256',required=True)
    parser.add_argument('--out',required=True)
    args=parser.parse_args(argv)
    out=pathlib.Path(args.out).absolute()
    if out.exists() or out.is_relative_to(pathlib.Path(__file__).resolve().parents[1]):parser.error('fresh external output required')
    try:config=decode(pinned_read(pathlib.Path(args.request),args.request_sha256,MAX_MANIFEST))
    except Exception as error:parser.error(str(error))
    if any(out.is_relative_to(pathlib.Path(config[key]).absolute()) for key in ('capsuleRoot','sourceRoot') if key in config):
        parser.error('assessment output must be separate from readonly source/capsule')
    # Require an existing physical parent; do not create/traverse unknown parents.
    try:
        parent_identity=physical_identity(out.parent,directory_only=True)
        parent_fd=os.open(out.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        info=os.fstat(parent_fd)
        if (info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid)!=parent_identity[-1]:raise ValueError('output parent fd differs')
        if physical_identity(out.parent,directory_only=True)!=parent_identity:raise ValueError('output parent changed')
        os.mkdir(out.name,mode=0o700,dir_fd=parent_fd)
        output_fd=os.open(out.name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent_fd)
        output_identity=physical_identity(out,directory_only=True)
        info=os.fstat(output_fd)
        if (info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid)!=output_identity[-1]:raise ValueError('output fd differs')
    except Exception as error:parser.error(str(error))
    finally:
        if 'parent_fd' in locals():os.close(parent_fd)
    resource.setrlimit(resource.RLIMIT_AS,(1<<30,1<<30));resource.setrlimit(resource.RLIMIT_CPU,(1800,1800));resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    signal.signal(signal.SIGALRM,lambda *_:(_ for _ in ()).throw(TimeoutError('offline assessment2400s wall cap')));signal.alarm(2400)
    result=dict(schema=1,complete=False,resourceStabilityQualified=False,enduranceAccepted=False,performanceAccepted=False,
        calibrated=False,afterFaultAcceptance=False,scope='offline resource-only evidence assessment; no original report modification')
    try:result=assess(args.request,args.request_sha256)
    except (Exception,KeyboardInterrupt) as error:result['error']=type(error).__name__+': '+str(error)
    result['requestedAssessorSourcePins']=config.get('assessorSourcePins')
    try:
        if physical_identity(out,directory_only=True)!=output_identity:raise ValueError('output directory identity changed')
        data=(json.dumps(result,indent=2,allow_nan=False)+'\n').encode()
        if len(data)>64<<20:raise ValueError('assessment output over cap')
        fd=os.open('result.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=output_fd)
        try:
            with os.fdopen(fd,'wb') as handle:handle.write(data);handle.flush();os.fsync(handle.fileno())
        except BaseException:
            raise
    finally:os.close(output_fd)
    print(json.dumps({key:result.get(key) for key in ('complete','resourceStabilityQualified','enduranceAccepted','performanceAccepted','error')}))
    return 0 if result['resourceStabilityQualified'] is True else 1


if __name__=='__main__':sys.exit(main())
