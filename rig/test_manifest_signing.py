"""Exercise the release gate with real, disposable Ed25519 signing keys."""
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest


@unittest.skipUnless(shutil.which('signify-openbsd'), 'signify-openbsd is required')
class ManifestSigningTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        self.public = self.root / 'public'
        self.public.mkdir()
        self.manifest = self.root / 'manifest.json'
        self.manifest.write_text('{"release":"test"}\n')
        self.script = pathlib.Path(__file__).parents[1] / 'scripts/sign-package-manifest.sh'
        self.environment = {k: v for k, v in os.environ.items() if k != 'SECKEY'}

    def key(self, name):
        secret = self.root / (name + '.sec')
        subprocess.run(['signify-openbsd', '-G', '-n', '-s', str(secret),
                        '-p', str(self.public / (name + '.pub'))], check=True, capture_output=True)
        return secret.read_text()

    def sign(self, secret=None):
        environment = dict(self.environment)
        if secret is not None:
            environment['SECKEY'] = secret
        return subprocess.run(['bash', str(self.script), str(self.manifest), str(self.public)],
                              env=environment, capture_output=True, text=True)

    def test_missing_secret_or_shipped_public_key_blocks_release(self):
        secret = self.key('current')
        self.assertNotEqual(self.sign().returncode, 0)
        (self.public / 'current.pub').unlink()
        self.assertNotEqual(self.sign(secret).returncode, 0)
        self.assertFalse(pathlib.Path(str(self.manifest) + '.sig').exists())

    def test_mismatched_key_blocks_release(self):
        self.key('trusted')
        secret = self.key('untrusted')
        (self.public / 'untrusted.pub').unlink()
        result = self.sign(secret)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('does not match', result.stderr)
        self.assertNotIn(secret, result.stdout + result.stderr)

    def test_any_shipped_key_can_verify_and_modified_manifest_is_rejected(self):
        self.key('a-old')
        secret = self.key('z-current')
        result = self.sign(secret)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('z-current.pub', result.stdout)
        self.assertNotIn(secret, result.stdout + result.stderr)
        self.manifest.write_text('{"release":"tampered"}\n')
        verify = subprocess.run(['signify-openbsd', '-V', '-p', str(self.public / 'z-current.pub'),
                                 '-m', str(self.manifest), '-x', str(self.manifest) + '.sig'], capture_output=True)
        self.assertNotEqual(verify.returncode, 0)


if __name__ == '__main__':
    unittest.main()
