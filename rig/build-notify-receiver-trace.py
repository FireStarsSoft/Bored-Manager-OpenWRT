#!/usr/bin/env python3
"""Offline receiver-only diagnostic generator. No target installation or grant."""
import argparse
import json
from notify_receiver_trace import build

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source',required=True,help='frozen source directory')
    parser.add_argument('--manifest-sha256',required=True)
    parser.add_argument('--out',required=True,help='new private generated variant directory')
    parser.add_argument('--all-receivers',action='store_true',help='opt-in agent/pppoe/wanbind diagnostic profile')
    parser.add_argument('--receiver-root',help='sealed receiver root; all-receivers requires dedicated owned sibling')
    parser.add_argument('--receiver-target',help='all-receivers requires exact bm-upgrade-acceptance target')
    args=parser.parse_args()
    try: result=build(args.source,args.out,args.manifest_sha256,receiver_root=args.receiver_root,
        all_receivers=args.all_receivers,receiver_target=args.receiver_target)
    except (Exception,KeyboardInterrupt) as error:
        print(json.dumps(dict(complete=False,installed=False,error=type(error).__name__+': '+str(error)[:512])));return 1
    print(json.dumps(dict(complete=result['complete'],installed=False,acceptance=False,result=args.out+'/result.json')))
    return 0

if __name__=='__main__':raise SystemExit(main())
