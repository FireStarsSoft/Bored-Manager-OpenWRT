#!/usr/bin/env python3
"""Check real LuCI login, served assets and ubus authorization on the rig VM.

Credentials and session tokens stay in memory; evidence contains only results.
This does not replace browser navigation/keyboard or physical-router checks.
"""
import argparse
import hashlib
import html
import http.cookiejar
import json
import os
import pathlib
import re
import subprocess
import urllib.error
import urllib.parse
import urllib.request

from observe import ssh_args

VM_ENDPOINTS = {
    'scale-test': (2222, 8080),
    'bm-upgrade-acceptance': (2223, 18081),
}


def endpoints(vm_name, http_port=None):
    ssh, default_http = VM_ENDPOINTS[vm_name]
    http = default_http if http_port is None else http_port
    if not isinstance(http, int) or isinstance(http, bool) or not 1 <= http <= 65535:
        raise ValueError('HTTP port must be 1..65535 on loopback')
    return ssh, http


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--vm-name', choices=VM_ENDPOINTS, default='scale-test')
    parser.add_argument('--http-port', type=int, help='actual loopback HTTP forward; SSH target stays fixed')
    for name in ['identity', 'known-hosts', 'password-file', 'sdk-jsmin', 'output']:
        parser.add_argument('--' + name, required=True)
    args = parser.parse_args()
    try:
        ssh_port, http_port = endpoints(args.vm_name, args.http_port)
    except ValueError as error:
        parser.error(str(error))
    ssh = ssh_args('vm', '127.0.0.1', ssh_port, args.identity, args.known_hosts)
    board = json.loads(subprocess.run(ssh + ['ubus call system board'], capture_output=True,
                                     check=True, timeout=20).stdout)
    if board.get('release', {}).get('target') != 'x86/64' or 'QEMU' not in board.get('model', ''):
        raise RuntimeError('not the isolated QEMU VM')
    if args.vm_name == 'bm-upgrade-acceptance' and board.get('hostname') != args.vm_name:
        raise RuntimeError('unexpected upgrade VM hostname')
    output = os.open(args.output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    result = {'target': 'vm', 'vmName': args.vm_name, 'sshEndpoint': f'127.0.0.1:{ssh_port}',
              'httpEndpoint': f'http://127.0.0.1:{http_port}', 'board': board, 'checks': [], 'complete': False,
              'scope': 'HTTP authentication, assets and RPC; not browser interactions'}
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    base = result['httpEndpoint']
    sid = None

    def request(path, data=None, content_type=None):
        req = urllib.request.Request(base + path, data=data,
                                     headers={'Content-Type': content_type} if content_type else {})
        try:
            response = opener.open(req, timeout=30)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            return response.status, response.read(), dict(response.headers)

    def check(name, condition):
        result['checks'].append({'name': name, 'pass': bool(condition)})
        if not condition:
            raise RuntimeError(name + ' failed')

    def rpc(session, obj, method, payload):
        status, raw, _ = request('/ubus/', json.dumps({
            'jsonrpc': '2.0', 'id': 1, 'method': 'call', 'params': [session, obj, method, payload]
        }).encode(), 'application/json')
        check(obj + '.' + method + ' HTTP response', status == 200)
        return json.loads(raw)

    try:
        status, body, _ = request('/cgi-bin/luci/admin/services/bm')
        check('Services requires LuCI login', status in [200, 403] and b'name="luci_password"' in body)
        denied = rpc('0' * 32, 'bm.agent', 'info', {})
        check('anonymous RPC denied', denied.get('error', {}).get('code') == -32002)
        password = pathlib.Path(args.password_file).read_text().strip()
        data = urllib.parse.urlencode({'luci_username': 'root', 'luci_password': password}).encode()
        status, body, _ = request('/cgi-bin/luci/admin/services/bm', data, 'application/x-www-form-urlencoded')
        password = data = None
        sid = next((cookie.value for cookie in jar if cookie.name == 'sysauth_http'), None)
        check('LuCI login succeeds in Services', status == 200 and sid and b'name="luci_password"' not in body)
        http_board = rpc(sid, 'system', 'board', {})
        check('HTTP and SSH identify the same VM board',
              http_board.get('result', [None])[0] == 0 and http_board['result'][1] == board)
        check('Services loads the embedded view', re.search(rb'"path"\s*:\s*"bm/open"', body.replace(b'\\/', b'/')))
        status, body, headers = request('/luci-static/resources/view/bm/open.js')
        source = pathlib.Path(__file__).resolve().parent.parent / 'packages/luci-app-bm/htdocs/luci-static/resources/view/bm/open.js'
        minified = subprocess.run([args.sdk_jsmin], input=source.read_bytes(), capture_output=True, check=True, timeout=15).stdout
        check('served Services bridge matches SDK-minified candidate', status == 200 and body == minified)
        result['bridgeSha256'] = hashlib.sha256(body).hexdigest()
        status, body, headers = request('/bm/')
        check('SPA allows same-origin embedding', status == 200 and headers.get('X-Frame-Options', '').upper() != 'DENY')
        check('SPA has a restrictive local CSP', 'default-src' in html.unescape(body.decode()) and "'self'" in html.unescape(body.decode()))
        assets = re.findall(rb'(?:src|href)="(/bm/assets/[^" ]+)"', body)
        check('production entry assets are present', bool(assets))
        result['assets'] = []
        for asset in assets:
            path = asset.decode()
            status, payload, _ = request(path)
            check('asset ' + path, status == 200 and len(payload) > 0)
            result['assets'].append({'path': path, 'bytes': len(payload), 'sha256': hashlib.sha256(payload).hexdigest()})
        info = rpc(sid, 'bm.agent', 'info', {})
        check('LuCI session can read bm.agent', info.get('result', [None])[0] == 0 and info['result'][1].get('release') == '3.0.0')
        # LuCI owns logout; its HTTP route destroys the session through the
        # local bus. Its login ACL need not grant session.destroy over HTTP.
        request('/cgi-bin/luci/admin/logout')
        check('LuCI logout clears its cookie', not any(cookie.name == 'sysauth_http' for cookie in jar))
        expired = rpc(sid, 'bm.agent', 'info', {})
        check('expired session denied', expired.get('error', {}).get('code') == -32002)
        status, body, _ = request('/cgi-bin/luci/admin/services/bm')
        check('expired Services returns to LuCI login', status in [200, 403] and b'name="luci_password"' in body)
        sid = None
        result['complete'] = True
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        result['error'] = str(error)
    finally:
        if sid:
            try:
                request('/cgi-bin/luci/admin/logout')
            except Exception:
                result['cleanupError'] = 'could not destroy test session'
        with os.fdopen(output, 'w') as stream:
            json.dump(result, stream, indent=2)
            stream.write('\n')
    print(json.dumps({'complete': result['complete'], 'checks': len(result['checks']), 'error': result.get('error')}))
    return 0 if result['complete'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
