"""Refuse to reuse a cached SDK for a different firmware or target."""
import pathlib
import re
import sys

sdk, release, target = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3]
config = (sdk / '.config').read_text()
version = (sdk / 'include/version.mk').read_text()
def value(key):
    found = re.search(r'^CONFIG_' + key + r'="([^"]*)"$', config, re.M)
    return found[1] if found else None
actual = (value('TARGET_BOARD') or '') + '/' + (value('TARGET_SUBTARGET') or '')
if actual != target or (value('VERSION_NUMBER') or re.search(r'^VERSION_NUMBER:=\$\(if \$\(VERSION_NUMBER\),\$\(VERSION_NUMBER\),([^)]*)\)', version, re.M)[1]) != release:
    raise SystemExit('SDK firmware/target mismatch; use a separate Linux build directory')
if not value('TARGET_ARCH_PACKAGES') or not list((sdk / 'staging_dir').glob('toolchain-*')):
    raise SystemExit('SDK architecture/toolchain is missing')
print('SDK verified: ' + release + ' ' + actual + ' ' + value('TARGET_ARCH_PACKAGES'))
