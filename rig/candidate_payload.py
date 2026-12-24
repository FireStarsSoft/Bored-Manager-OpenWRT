"""Read sealed build APKs and their installed-file checksums without installing."""
import json
import pathlib
import re
import subprocess
from lab_session import digest

NAMES = {'bm-agent', 'bm-wanbind', 'bm-pppoe-pool', 'bm-ui', 'luci-app-bm', 'bm-native'}


def payload_paths(meta):
    result = {}
    for directory in meta['paths']:
        parent = directory.get('name', '')
        if parent and any(not re.fullmatch(r'[A-Za-z0-9_+.@~-]+', part) or part in ['.', '..'] for part in parent.split('/')):
            raise ValueError('APK path outside root')
        for item in directory.get('files', []):
            name = item['name']
            if not re.fullmatch(r'[A-Za-z0-9_+.@~-]+', name) or name in ['.', '..'] or 'target' in item:
                raise ValueError('APK links or unsafe names are unsupported')
            path = parent + '/' + name if parent else name
            if path in result or not re.fullmatch(r'[a-f0-9]{64}', item['hash']):
                raise ValueError('duplicate APK path or unread checksum')
            result[path] = {'sha256': item['hash'], 'mode': item['acl']['mode']}
    return result


def build_set(report_path, apk_tool):
    report_path = pathlib.Path(report_path).resolve()
    raw = report_path.read_bytes()
    report = json.loads(raw)
    if report.get('complete') is not True or report.get('sourceDrift') != [] or report.get('target') not in ['x86', 'x86/64']:
        raise ValueError('a complete unchanged x86 build report is required')
    packages, payload = {}, {}
    for row in report['apks']:
        if pathlib.Path(row['file']).name != row['file'] or not re.fullmatch(r'[A-Za-z0-9_.+~-]+\.apk', row['file']):
            raise ValueError('unsafe APK filename in build report')
        file = report_path.parent / 'apks' / row['file']
        body = file.read_bytes()
        if digest(body) != row['sha256']:
            raise ValueError('APK differs from build report: ' + row['file'])
        meta = json.loads(subprocess.check_output([str(apk_tool), 'adbdump', '--format', 'json', str(file)], timeout=30))
        info = meta['info']
        name = info['name']
        if name not in NAMES or name in packages or info['version'] != '3.0.0-r1':
            raise ValueError('unexpected/duplicate package or version')
        if info['arch'] not in (['x86_64'] if name == 'bm-native' else ['all', 'noarch']):
            raise ValueError('wrong candidate architecture')
        files = payload_paths(meta)
        if set(files) & set(payload):
            raise ValueError('package payloads overlap')
        payload.update(files)
        packages[name] = {'file': file, 'sha256': row['sha256'], 'info': info}
    if set(packages) != NAMES:
        raise ValueError('expected all six packages including native; other transition cases are separate')
    return {'report': str(report_path), 'sha256': digest(raw), 'packages': packages, 'payload': payload}
