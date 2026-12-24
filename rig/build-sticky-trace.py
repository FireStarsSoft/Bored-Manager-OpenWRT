#!/usr/bin/env python3
"""Build an offline, exact-source diagnostic tree (no packaging or installation)."""
import argparse
import json
from sticky_trace import build


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base', required=True, help='closed frozen source evidence directory')
    parser.add_argument('--out', required=True, help='new private output outside input/public repository')
    parser.add_argument('--manifest-sha256', required=True)
    parser.add_argument('--result-sha256', required=True)
    args = parser.parse_args()
    try:
        result = build(args.base, args.out, args.manifest_sha256, args.result_sha256)
    except (Exception, KeyboardInterrupt) as error:
        print(json.dumps({'complete': False, 'error': type(error).__name__ + ': ' + str(error)[:1024]}))
        return 1
    print(json.dumps({'complete': result['complete'], 'result': args.out + '/result.json', 'error': result.get('error')}))
    return 0 if result['complete'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
