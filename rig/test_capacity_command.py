"""Execute the actual capacity argv with controlled df/nft commands on Linux.

No bus, firewall or mounted filesystem is changed. This checks shell routing
and output markers, separately from the controller's synthetic capture data.
Build the pinned ucode first with scripts/check-ucode.sh.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


@unittest.skipUnless(os.name == 'posix', 'Requires a POSIX shell and pinned ucode')
class CapacityCommandTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(__file__).resolve().parents[1]
        binary = os.environ.get('UCODE_BIN', str(Path(os.environ.get('UCODE_WORK', '/tmp/bm-ucode')) / 'build/ucode'))
        got = subprocess.run([binary, '-R', '-S', '-L', str(root / 'packages/bm-agent/files/usr/share/ucode/*.uc'),
                              '-e', "import { capacityFacts } from 'bm.api.shell_argv'; printf('%J\\n', capacityFacts());"],
                             check=True, capture_output=True, text=True, timeout=10)
        cls.argv = json.loads(got.stdout)
        if not isinstance(cls.argv, list) or not all(isinstance(value, str) for value in cls.argv):
            raise AssertionError('capacityFacts did not return an argv')

    def execute(self, mode='overlay', installed=True, tables='table inet fw4\n'):
        with tempfile.TemporaryDirectory(prefix='bm-capacity-command-') as directory:
            root = Path(directory)
            def program(name, source):
                file = root / name
                file.write_text('#!/bin/sh\nset -eu\n' + source)
                file.chmod(0o700)
            program('df', '''printf 'df %s %s\n' "$1" "$2" >> "$BM_COMMAND_LOG"
[ "$1" = '-k' ] || exit 2
case "$BM_DF_MODE:$2" in
 overlay:/overlay) printf '/dev/overlay 8000 2000 6000 25%% /overlay\n';;
 fallback:/) printf '/dev/root 16000 4000 12000 25%% /\n';;
 *) exit 1;;
esac
''')
            program('nft', '''printf 'nft %s %s %s\n' "$1" "$2" "$3" >> "$BM_COMMAND_LOG"
[ "$1 $2 $3" = 'list tables inet' ] || exit 2
printf '%s' "$BM_NFT_TABLES"
''')
            if installed:
                program('fw4', 'exit 0\n')
            grep = shutil.which('grep')
            self.assertIsNotNone(grep)
            (root / 'grep').symlink_to(grep)
            log = root / 'calls'
            run = subprocess.run(self.argv, capture_output=True, text=True, timeout=10,
                                 env={**os.environ, 'PATH': str(root), 'BM_COMMAND_LOG': str(log),
                                      'BM_DF_MODE': mode, 'BM_NFT_TABLES': tables})
            self.assertEqual(run.stderr, '')
            self.assertEqual(run.stdout.splitlines().count('bm-df-end'), 1)
            return run.stdout.splitlines(), log.read_text().splitlines()

    def test_overlay_is_read_without_unnecessary_root_fallback(self):
        output, calls = self.execute()
        self.assertEqual(output, ['/dev/overlay 8000 2000 6000 25% /overlay', 'bm-df-end', 'fw4here', 'fw4run'])
        self.assertEqual(calls, ['df -k /overlay', 'nft list tables inet'])

    def test_unavailable_overlay_falls_back_to_root(self):
        output, calls = self.execute(mode='fallback')
        self.assertEqual(output[0], '/dev/root 16000 4000 12000 25% /')
        self.assertEqual(calls, ['df -k /overlay', 'df -k /', 'nft list tables inet'])

    def test_unreadable_capacity_preserves_marker_without_fabricating_data(self):
        output, calls = self.execute(mode='unreadable')
        self.assertEqual(output, ['bm-df-end', 'fw4here', 'fw4run'])
        self.assertEqual(calls[:2], ['df -k /overlay', 'df -k /'])

    def test_absent_firewall_is_reported_without_false_markers(self):
        output, _ = self.execute(installed=False, tables='')
        self.assertEqual(output, ['/dev/overlay 8000 2000 6000 25% /overlay', 'bm-df-end'])

    def test_similarly_named_table_does_not_prove_fw4_is_running(self):
        for tables in ['table inet fw4_shadow\ntable inet other\n', 'table inet other_fw4\n',
                       'table ip fw4\n', 'table inet fw4 extra\n']:
            with self.subTest(tables=tables):
                output, _ = self.execute(tables=tables)
                self.assertEqual(output, ['/dev/overlay 8000 2000 6000 25% /overlay', 'bm-df-end', 'fw4here'])

    def test_complete_table_name_accepts_whitespace(self):
        output, _ = self.execute(tables='table inet other\n\t table\tinet  fw4 \t\n')
        self.assertEqual(output, ['/dev/overlay 8000 2000 6000 25% /overlay', 'bm-df-end', 'fw4here', 'fw4run'])


if __name__ == '__main__':
    unittest.main()
