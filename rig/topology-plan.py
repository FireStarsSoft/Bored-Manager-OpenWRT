#!/usr/bin/env python3
"""Save explicit private load identities; planning never touches a target."""
import argparse
import json
import pathlib

from load_topology import VARIANTS, topology
from rig_cases import RIG
from rig_runner import fingerprint, save_json


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--variant',choices=VARIANTS,required=True)
    parser.add_argument('--out',required=True)
    args=parser.parse_args();out=pathlib.Path(args.out).resolve()
    if out.is_relative_to(RIG.parent):parser.error('private evidence outside repository required')
    value=topology(args.variant);out.mkdir(parents=True,exist_ok=False,mode=0o700)
    save_json(out/'topology.json',value)
    report=dict(schema=1,planReady=True,applied=False,acceptance=False,target=value['target'],ssh=value['ssh'],
        expected=value['expected'],topologySha256=fingerprint(out/'topology.json'),
        toolHashes={name:fingerprint(RIG/name) for name in ['load_topology.py','topology-plan.py']},
        requirements=['owned VM image/config/peer backup and console rollback',
            'separate VLAN LAN bridges and client namespace identities',
            'actual DHCP ACKs and static interface configuration; kernel and TCP/UDP oracle',
            'full pagination/support warning/latency/resource/recovery verification'])
    save_json(out/'result.json',report);print(json.dumps(report))


if __name__=='__main__':main()
