#!/usr/bin/env python3
"""Reusable rig cases. Run on Linux/WSL; plan and catalog need no network."""
import argparse
import json
import pathlib
import sys

from rig_cases import CASES, load_profile, plan_case
from rig_runner import run_case


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('cases', help='List implemented cases, effects and evidence limits')
    summary = sub.add_parser('summary', help='Summarize a latency raw.json, including failed samples')
    summary.add_argument('input')
    for name in ['plan', 'run']:
        case = sub.add_parser(name, help='Print commands only' if name == 'plan' else 'Execute and save a new private evidence directory')
        case.add_argument('case', choices=CASES)
        case.add_argument('--profile', required=True)
        case.add_argument('--out', required=True, help='New directory outside the public repository; never overwritten')
        case.add_argument('--wan', type=int, help='Expected logical PPPoE WAN count, not underlying VLAN/device count')
        case.add_argument('--lan', type=int, help='LAN client IP count, not the number of netifd interfaces')
        case.add_argument('--backend', choices=['ucode', 'bmfast'], default='ucode', help='Verify current backend; does not select it')
        case.add_argument('--samples', type=int, default=20)
        case.add_argument('--interval-seconds', type=int, default=5)
        case.add_argument('--minimum-passes', type=int, default=0, help='Distinct observed passes per daemon; use 100 for an A/B leg')
        case.add_argument('--vlan-from', type=int, default=101)
        case.add_argument('--previous-wan', type=int, help='Exact smaller previous rig500 count for wan-grow')
        case.add_argument('--clients-per-wan', type=int, help='Explicit binding setting; 2 for the 500/1000 reference workload')
        case.add_argument('--wire-clients', help='Verified real DHCP report for forwarding, bindings or renewal')
        case.add_argument('--prepare-only', action='store_true', help='Forwarding only: prepare the selected owned fixtures without TCP/UDP traffic')
        case.add_argument('--existing-clients-only', action='store_true', help='Forwarding only: require matching ready fixtures without creation or repair')
        case.add_argument('--cached-addresses', help='Historical before-boot capture supplying IP hints for fresh DHCP acquisition')
        case.add_argument('--cached-addresses-sha256', help='Pinned digest required with --cached-addresses')
        case.add_argument('--wait-expected-cached-offer', action='store_true', help='Explicit 1000-client cached recovery: ignore only usable alternative OFFERs within existing retry/deadline bounds')
        case.add_argument('--reacquire-addresses', help='Closed same-boot renewal proof supplying expired IP hints for 1000 fresh DHCP handshakes')
        case.add_argument('--reacquire-addresses-sha256', help='Pinned digest required with --reacquire-addresses')
        case.add_argument('--expected-addresses', help='Genuine old same-boot1000 ACK identities as IP hints only; acquire new ACKs without changing fixtures')
        case.add_argument('--expected-addresses-sha256', help='Pinned digest required with --expected-addresses')
        case.add_argument('--maintenance', action='store_true', help='Allow this case to modify the isolated scale VM/client rig')
        case.add_argument('--include-dump', action='store_true', help='Potentially disruptive netifd dump, separate from normal latency')
    args = parser.parse_args()
    try:
        if args.command == 'cases':
            print(json.dumps(CASES, indent=2))
            return 0
        if args.command == 'summary':
            from latency_summary import summarize
            result = summarize(json.loads(pathlib.Path(args.input).read_text(encoding='utf-8')))
            print(json.dumps(result, indent=2, allow_nan=False))
            return 0 if result['passed'] else 1
        profile = load_profile(args.profile)
        out = pathlib.Path(args.out).resolve()
        plan = plan_case(args.case, profile, vars(args), out / 'raw.json')
        if args.command == 'plan':
            print(json.dumps(plan, indent=2))
            return 0
        if sys.platform != 'linux':
            raise ValueError('run cases inside Linux/WSL; use plan on Windows to inspect arguments')
        target = plan['target']
        print(f"{args.case}: {target['name']} — {target['host']}:{target['port']} ({plan['mode']})", flush=True)
        result = run_case(plan, profile, out, vars(args))
        print(json.dumps({'state': result['state'], 'complete': result['complete'], 'target': target,
                          'result': str(out / 'result.json'), 'error': result.get('error')}, ensure_ascii=False))
        return 0 if result['complete'] else 1
    except (OSError, ValueError, KeyError) as error:
        parser.error(str(error))


if __name__ == '__main__':
    raise SystemExit(main())
