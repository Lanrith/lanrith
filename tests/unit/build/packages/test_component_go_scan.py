"""Portable component admission must use complete, immutable, shared policy source."""

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from urllib.error import HTTPError

from automation.common import run
from lanrith.build.packages import component_go_scan as gate
from tests.support.go_scanner import output

ROOT = Path(__file__).resolve().parents[4]
SOURCE = {'schema': 2, 'repository': 'Lanrith/lanrith', 'source_commit': 'a' * 40}


class PortableGoAdmissionTests(unittest.TestCase):
    """Check source authentication, compatibility and the real isolated admission entry point."""

    def setUp(self) -> None:
        """Use a fresh component checkout without platform modules on its import path."""
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.manifest = json.loads((ROOT / gate.MANIFEST).read_bytes())

    def read(self, url: str) -> bytes:
        """Allow only the reviewed commit, and supply exact local source as a feed fixture."""
        prefix = gate.ORIGIN + '/Lanrith/lanrith/' + SOURCE['source_commit'] + '/'
        self.assertTrue(url.startswith(prefix))
        name = url.removeprefix(prefix)
        if name == gate.MANIFEST:
            return json.dumps(self.manifest).encode()
        return (ROOT / name).read_bytes()

    def test_manifest_tracks_all_executable_policy_source(self) -> None:
        """Any policy edit must update the manifest used by component CI."""
        receipt = gate.load_policy(SOURCE, self.directory, read=self.read)

        self.assertEqual(set(receipt['files']), gate.FILES)
        for name in gate.FILES:
            self.assertEqual(
                receipt['files'][name], hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
            )
            self.assertEqual((self.directory / name).read_bytes(), (ROOT / name).read_bytes())

    def test_only_missing_manifest_keeps_legacy_admission(self) -> None:
        """Outages and partially missing policy must block instead of changing admission."""
        for code in (404, 403, 500):

            def missing(url: str, code: int = code) -> bytes:
                error = HTTPError(url, code, 'fixture', {}, None)
                self.addCleanup(error.close)
                raise error

            with self.subTest(code=code):
                if code == gate.NOT_FOUND:
                    self.assertIsNone(gate.load_policy(SOURCE, self.directory, read=missing))
                else:
                    with self.assertRaises(HTTPError):
                        gate.load_policy(SOURCE, self.directory, read=missing)

        def partial(url: str) -> bytes:
            if url.endswith(gate.MANIFEST):
                return self.read(url)
            error = HTTPError(url, gate.NOT_FOUND, 'missing file', {}, None)
            self.addCleanup(error.close)
            raise error

        with self.assertRaises(HTTPError):
            gate.load_policy(SOURCE, self.directory, read=partial)

    def test_malformed_paths_digests_and_identity_block(self) -> None:
        """PR-controlled identities cannot select a branch, foreign repo, or substituted module."""
        for update in ({'schema': 1}, {'repository': 'other/repo'}, {'source_commit': 'main'}):
            with self.subTest(update=update), self.assertRaises(ValueError):
                gate.load_policy(SOURCE | update, self.directory, read=self.read)
        name = next(iter(gate.FILES))
        original = json.dumps(self.manifest)
        for invalid in ('../escape.py', 'lanrith/build/extra.py'):
            self.manifest = json.loads(original)
            self.manifest['files'][invalid] = self.manifest['files'].pop(name)
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                gate.load_policy(SOURCE, self.directory, read=self.read)
        self.manifest = json.loads(original)
        self.manifest['files'][name] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'differs'):
            gate.load_policy(SOURCE, self.directory, read=self.read)
        with self.assertRaisesRegex(ValueError, 'Duplicate'):
            gate.load_policy(SOURCE, self.directory, read=lambda _: b'{"schema":1,"schema":1}')

    def test_redirect_checks_apply_before_dispatch(self) -> None:
        """A valid GitHub URL cannot redirect to plaintext, credentials, or another host."""
        gate.SameOrigin().default_open(SimpleNamespace(full_url=gate.ORIGIN + '/Lanrith/lanrith/x'))
        for url in (
            'http://raw.githubusercontent.com/a',
            'https://evil.example/a',
            'https://user@raw.githubusercontent.com/a',
            'file:///etc/passwd',
        ):
            with self.subTest(url=url), self.assertRaises(ValueError):
                gate.SameOrigin().default_open(SimpleNamespace(full_url=url))

    def execute(self, raw: bytes, *, status: int = 0, legacy: bool = False) -> dict:
        """Run the actual portable program with only its qualified policy inventory available."""
        (self.directory / 'security').mkdir(exist_ok=True)
        (self.directory / 'security/maintenance-source.json').write_text(json.dumps(SOURCE))
        (self.directory / '.go-version').write_text('1.27.4\n')
        shutil.copyfile(
            ROOT / 'lanrith/build/packages/component_go_scan.py', self.directory / 'gate.py'
        )
        (self.directory / 'scan.jsonl').write_bytes(raw)
        try:
            run(
                sys.executable,
                '-I',
                ROOT / 'tests/support/component_admission_runner.py',
                self.directory / 'gate.py',
                ROOT,
                self.directory / 'scan.jsonl',
                str(status),
                'yes' if legacy else 'no',
                cwd=self.directory,
                capture_output=True,
            )
        except subprocess.CalledProcessError:
            success = False
        else:
            success = True
        result = json.loads((self.directory / 'result.json').read_bytes())
        self.assertEqual(success, result['admission_result'] == 'pass')
        self.assertEqual((self.directory / 'result.stdout').read_bytes(), raw)
        self.assertEqual((self.directory / 'result.stderr').read_bytes(), b'diagnostic')
        return result

    def test_isolated_gate_preserves_unfixed_and_blocks_newly_available_patch(self) -> None:
        """The same scan passes before a patch exists and fails once upstream publishes it."""
        for fixed in (None, '1.27.5'):
            advisory = {
                'id': 'GO-2026-9999',
                'affected': [
                    {
                        'package': {'ecosystem': 'Go', 'name': 'stdlib'},
                        'ranges': [
                            {
                                'type': 'SEMVER',
                                'events': [{'introduced': '0'}]
                                + ([{'fixed': fixed}] if fixed else []),
                            }
                        ],
                    }
                ],
            }
            finding = {
                'osv': advisory['id'],
                'trace': [{'module': 'stdlib', 'package': 'encoding/json', 'function': 'Decode'}],
            }

            result = self.execute(output(findings=(finding,), advisories=(advisory,)))

            self.assertEqual(result['admission_result'], 'fail' if fixed else 'pass')
            self.assertEqual(result['policy_source']['source_commit'], SOURCE['source_commit'])
            self.assertEqual(len(result['awaiting_upstream_fixes']), 0 if fixed else 1)

    def test_scanner_errors_and_incomplete_json_block(self) -> None:
        """Exit zero alone cannot admit a failed or truncated scan."""
        for raw, status in ((b'', 0), (b'{}', 0), (output(), 1)):
            with self.subTest(raw=raw, status=status):
                self.assertEqual(self.execute(raw, status=status)['admission_result'], 'fail')

    def test_older_controller_retains_strict_text_exit_semantics(self) -> None:
        """Bootstrap support never changes a legacy finding into an allowed exception."""
        self.assertEqual(
            self.execute(b'No vulnerabilities found.', legacy=True)['admission_policy'],
            'legacy-strict',
        )
        self.assertEqual(
            self.execute(b'Finding', status=3, legacy=True)['admission_result'], 'fail'
        )
