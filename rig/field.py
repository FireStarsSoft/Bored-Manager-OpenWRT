"""Extract a JSON field from stdin. Missing/invalid input is not zero."""
import json
import sys


def extract(value, dotted):
    for key in dotted.split('.'):
        value = value[int(key)] if isinstance(value, list) else value[key]
    return value


if __name__ == '__main__':
    try:
        value = extract(json.load(sys.stdin), sys.argv[1])
        if value is None:
            raise ValueError('unread field')
        print(json.dumps(value) if isinstance(value, (dict, list)) else value)
    except (ValueError, KeyError, IndexError, TypeError) as error:
        print('unread JSON field: ' + str(error), file=sys.stderr)
        sys.exit(1)
