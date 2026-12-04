"""APT fixes are authenticated before first use and cannot be silently bypassed."""

import hashlib
import importlib.util
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid
from collections.abc import Callable, Sequence
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch

from lanrith.build.executables import build_tool
from lanrith.build.packages import apt_security as security
from lanrith.contracts.release.release import ReleaseError

ROOT = Path(__file__).resolve().parents[4]


class AptSecurityTests(unittest.TestCase):
    """Authorize APT downloads with verified package hashes and signed metadata."""

    def setUp(self) -> None:
        """Build a locked package record and capture attempts to retrieve its synthetic payload."""
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.body = b'authenticated package fixture'
        self.item = {
            'filename': 'apt_3.0.4_amd64.deb',
            'locator': 'a' * 40,
            'sha256': hashlib.sha256(self.body).hexdigest(),
            'size': len(self.body),
        }
        self.calls = []

    def runner(self, replies: list[tuple[int, str, bytes]]) -> Callable[..., CompletedProcess]:
        """Record curl requests and return each fixture response in order."""

        def run(argv: Sequence[str | Path], **_kwargs: object) -> CompletedProcess:
            self.calls.append(argv)
            self.assertTrue(Path(argv[0]).is_absolute())
            self.assertEqual((Path(argv[0]).name, argv[1]), ('curl', '--disable'))
            self.assertNotIn('--location', argv)
            self.assertNotIn('--insecure', argv)
            code, status, body = replies.pop(0)
            Path(argv[argv.index('--output') + 1]).write_bytes(body)
            return subprocess.CompletedProcess(argv, code, status, 'private-upstream-canary')

        return run

    def test_package_hash_not_legacy_content_locator_authorizes_download(self) -> None:
        """Authenticate downloads with the package hash even when a legacy locator is present."""
        with patch.object(
            security.subprocess, 'run', side_effect=self.runner([(0, '200', self.body)])
        ):
            security.download(self.item, self.root / 'package')

        self.assertEqual((self.root / 'package').read_bytes(), self.body)
        self.assertEqual(len(self.calls), 1)

        self.assertEqual(
            self.calls[0][-1], 'https://snapshot.debian.org/file/' + self.item['locator']
        )

    def test_transient_outage_can_use_only_the_official_alternate(self) -> None:
        """Transient outage can use only the official alternate."""
        with patch.object(
            security.subprocess,
            'run',
            side_effect=self.runner([(22, '504', b'error'), (0, '200', self.body)]),
        ):
            security.download(self.item, self.root / 'package')

        self.assertTrue(
            self.calls[1][-1].startswith('https://snapshot-cloudflare.debian.org/file/')
        )

    def test_altered_or_oversized_success_never_uses_fallback(self) -> None:
        """Altered or oversized success never uses fallback."""
        for body in (b'x' * len(self.body), self.body + b'x'):
            with (
                self.subTest(body=body),
                patch.object(
                    security.subprocess, 'run', side_effect=self.runner([(0, '200', body)])
                ),
            ):
                with self.assertRaisesRegex(ReleaseError, 'SHA-256'):
                    security.download(self.item, self.root / 'package')
                self.assertFalse((self.root / 'package').exists())

    def test_interrupted_http2_body_is_discarded_before_trying_the_other_mirror(self) -> None:
        """Verify a complete second response when an HTTP/2 stream resets after its headers."""
        replies = [(92, '200', self.body[:5]), (0, '200', self.body)]
        with patch.object(security.subprocess, 'run', side_effect=self.runner(replies)):
            security.download(self.item, self.root / 'package')

        self.assertEqual((self.root / 'package').read_bytes(), self.body)
        self.assertEqual(
            self.calls[1][-1], 'https://snapshot-cloudflare.debian.org/file/' + self.item['locator']
        )

    def test_both_origins_unavailable_and_symlink_destination_fail_closed(self) -> None:
        """Both origins unavailable and symlink destination fail closed."""
        with (
            patch.object(
                security.subprocess, 'run', side_effect=self.runner([(22, '503', b'')] * 2)
            ),
            self.assertRaisesRegex(ReleaseError, 'unpatched'),
        ):
            security.download(self.item, self.root / 'package')
        self.assertFalse((self.root / 'package').exists())
        target = self.root / 'target'
        target.write_bytes(b'keep')
        (self.root / 'package').symlink_to(target)
        with patch.object(security.subprocess, 'run') as command:
            with self.assertRaises(ReleaseError):
                security.download(self.item, self.root / 'package')
            command.assert_not_called()

        self.assertEqual(target.read_bytes(), b'keep')

    def test_reviewed_lock_binds_distribution_version_names_and_package_sizes(self) -> None:
        """Reviewed lock binds distribution version names and package sizes."""
        (self.root / 'builders').mkdir()
        original = json.loads((ROOT / 'builders/apt-security.json').read_bytes())
        lock = self.root / 'builders/apt-security.json'
        for change in (
            lambda v: v['distributions']['trixie']['packages']['apt'].update(
                filename='../unreviewed'
            ),
            lambda v: v['distributions']['trixie']['packages']['apt'].update(size=True),
            lambda v: v['distributions']['trixie']['packages'].pop('libapt-pkg7.0'),
            lambda v: v['distributions']['trixie'].update(version='3.0.4;unexpected'),
        ):
            value = json.loads(json.dumps(original))
            change(value)
            lock.write_text(json.dumps(value))

            with self.subTest(change=change), self.assertRaises(ReleaseError):
                security.selected(self.root, 'trixie')
        lock.write_text(json.dumps(original))

        self.assertEqual(security.selected(self.root, 'trixie')['version'], '3.0.4')
        with self.assertRaises(ReleaseError):
            security.selected(self.root, 'untrusted')

    def test_stage_identity_covers_patch_binaries_script_and_lock_version(self) -> None:
        """Stage identity covers patch binaries script and lock version."""
        context = self.root / 'context'
        context.mkdir()

        def download(item: dict, destination: Path) -> None:
            destination.write_bytes(item['sha256'].encode())

        with (
            patch.object(security, 'download', side_effect=download),
            patch.object(
                security.frozen_apt,
                'repository',
                return_value=(b'signed fixture', b'index fixture', {}),
            ),
        ):
            identity = security.stage(ROOT, context, 'trixie')

            self.assertEqual(len(identity), 64)
            names = {p.name for p in (context / 'lanrith-apt-bootstrap').iterdir()}

            self.assertTrue(
                {'install.sh', 'version', 'distribution', 'SHA256SUMS', 'apt-utils_3.0.4_amd64.deb'}
                <= names
            )

            mirrors = (context / 'lanrith-apt-bootstrap/debian.mirrors').read_text()

            self.assertEqual(len(mirrors.splitlines()), 4)
            self.assertIn(
                'file:/etc/apt/lanrith-repositories/debian/\tpriority:1 type:index', mirrors
            )
            self.assertIn('https://deb.debian.org/debian/\tpriority:2 type:deb', mirrors)
            stamp = dict(
                line.split('=', 1)
                for line in (ROOT / 'builders/build-inputs.lock').read_text().splitlines()
                if line and not line.startswith('#')
            )['DEBIAN_SNAPSHOT']

            self.assertIn(
                'https://snapshot.debian.org/archive/debian/' + stamp + '/\tpriority:3 type:deb',
                mirrors,
            )
            self.assertIn(
                'https://snapshot-cloudflare.debian.org/archive/debian/'
                + stamp
                + '/\tpriority:4 type:deb',
                mirrors,
            )
            self.assertIn(
                'mirror+file:', (context / 'lanrith-apt-bootstrap/sources.list').read_text()
            )
            self.assertIn(
                'Pin: release o=Debian',
                (context / 'lanrith-apt-bootstrap/snapshot.pref').read_text(),
            )
            with self.assertRaises(ReleaseError):
                security.stage(ROOT, context, 'trixie')

    def test_snapshot_refresh_uses_each_locked_date_and_release_digest(self) -> None:
        """Snapshot refresh uses each locked date and release digest."""
        project = self.root / 'project'
        (project / 'builders').mkdir(parents=True)
        for name in (
            'apt-security.json',
            'install-apt-security.sh',
            'configure-apt-snapshots.sh',
            'verify-apt-snapshots.sh',
            'build-inputs.lock',
        ):
            shutil.copyfile(ROOT / 'builders' / name, project / 'builders' / name)
        lock = project / 'builders/build-inputs.lock'
        text = lock.read_text()
        stamps = {
            'DEBIAN': '20261202T060000Z',
            'DEBIAN_SECURITY': '20261203T070000Z',
            'DEBIAN_BOOKWORM': '20261204T080000Z',
            'DEBIAN_BOOKWORM_SECURITY': '20261205T090000Z',
        }
        for prefix, stamp in stamps.items():
            text = re.sub(
                r'^' + prefix + r'_SNAPSHOT=.+$',
                prefix + '_SNAPSHOT=' + stamp,
                text,
                flags=re.MULTILINE,
            )
        lock.write_text(text)
        values = dict(
            line.split('=', 1) for line in text.splitlines() if line and not line.startswith('#')
        )
        with (
            patch.object(
                security, 'download', side_effect=lambda _item, path: path.write_bytes(b'fixture')
            ),
            patch.object(
                security.frozen_apt,
                'repository',
                return_value=(b'signed fixture', b'index fixture', {}),
            ) as repository,
        ):
            for distribution, prefix in (('trixie', 'DEBIAN'), ('bookworm', 'DEBIAN_BOOKWORM')):
                context = self.root / distribution
                context.mkdir()
                security.stage(project, context, distribution)
                for archive, suffix in (('debian', ''), ('debian-security', '_SECURITY')):
                    stamp = stamps[prefix + suffix]
                    mirrors = (
                        context / 'lanrith-apt-bootstrap' / (archive + '.mirrors')
                    ).read_text()

                    self.assertIn('/archive/' + archive + '/' + stamp + '/', mirrors)
                    repository.assert_any_call(
                        str(project),
                        archive,
                        stamp,
                        distribution + ('-security' if suffix else ''),
                        values[prefix + suffix + '_RELEASE_SHA256'],
                    )

    def test_each_debian_build_stage_is_patched_before_its_first_apt_call(self) -> None:
        """Each debian build stage is patched before its first APT call."""
        count = 0
        for component in ('mkosi', 'alloy', 'pam', 'vpp', 'unbound', 'tayga'):
            text = (ROOT / 'builders' / component / 'Containerfile').read_text()
            for stage in text.split('\nFROM ')[1:]:
                if 'apt-get' in stage:
                    count += 1

                    self.assertLess(
                        stage.index('/bin/sh /opt/lanrith-apt-bootstrap/install.sh'),
                        stage.index('apt-get'),
                    )
        self.assertEqual(count, 9)

        script = (ROOT / 'builders/install-apt-security.sh').read_text()

        self.assertIn('sha256sum --check --strict', script)
        self.assertIn('dpkg --compare-versions "$current" ge "$version"', script)
        self.assertIn('Pin-Priority: 1002', script)
        self.assertNotIn('apt-get', script)

    def test_tls_redirect_and_oversized_package_fail_without_fallback(self) -> None:
        """Stop on certificate failures, redirects and oversized responses."""
        for code, status in ((60, '000'), (0, '302'), (63, '200')):
            self.calls = []
            with (
                self.subTest(code=code),
                patch.object(
                    security.subprocess, 'run', side_effect=self.runner([(code, status, b'')])
                ),
            ):
                with self.assertRaisesRegex(ReleaseError, 'permanent'):
                    security.download(self.item, self.root / 'package')
                self.assertEqual(len(self.calls), 1)

    def test_unavailable_snapshot_can_use_only_the_same_locked_alternate(self) -> None:
        """Use another approved mirror for an unavailable locked snapshot."""
        for status in ('403', '404', '410'):
            self.calls = []
            destination = self.root / status
            with (
                self.subTest(status=status),
                patch.object(
                    security.subprocess,
                    'run',
                    side_effect=self.runner([(22, status, b''), (0, '200', self.body)]),
                ),
            ):
                security.download(self.item, destination)
                self.assertEqual(destination.read_bytes(), self.body)
                self.assertEqual(
                    self.calls[1][-1],
                    'https://snapshot-cloudflare.debian.org/file/' + self.item['locator'],
                )

    def test_authenticated_pool_precedes_snapshots_and_missing_live_package_falls_back(
        self,
    ) -> None:
        """Prefer the authenticated pool and fall back when its package is missing."""
        path = 'pool/main/a/apt/' + self.item['filename']
        with patch.object(
            security.subprocess,
            'run',
            side_effect=self.runner([(22, '404', b''), (0, '200', self.body)]),
        ):
            security.download(self.item, self.root / 'package', debian_pool_path=path)
        self.assertEqual(self.calls[0][-1], 'https://deb.debian.org/debian/' + path)
        self.assertEqual(
            self.calls[1][-1],
            'https://snapshot.debian.org/file/' + self.item['locator'],
        )
        self.assertEqual((self.root / 'package').read_bytes(), self.body)

    def test_pool_cannot_substitute_content_or_redirect_to_unapproved_sources(self) -> None:
        """Reject incorrect pool content and paths outside the Debian archive."""
        path = 'pool/main/a/apt/' + self.item['filename']
        with (
            patch.object(
                security.subprocess,
                'run',
                side_effect=self.runner([(0, '200', b'x' * len(self.body))]),
            ),
            self.assertRaisesRegex(ReleaseError, 'SHA-256'),
        ):
            security.download(self.item, self.root / 'package', debian_pool_path=path)
        self.assertEqual(len(self.calls), 1)
        for altered in (
            'https://example.com/' + path,
            '../' + path,
            path + '?unreviewed',
            path.replace('/apt/', '/../'),
            path.replace('3.0.4', '3.0.5'),
        ):
            with self.subTest(path=altered), patch.object(security.subprocess, 'run') as command:
                with self.assertRaisesRegex(ReleaseError, 'pool path'):
                    security.download(self.item, self.root / 'package', debian_pool_path=altered)
                command.assert_not_called()

    def test_timeout_uses_alternate_and_diagnostics_never_include_upstream_output(self) -> None:
        """Retry transport timeouts and report only bounded diagnostics."""
        first = True
        runner = self.runner([(0, '200', self.body)])

        def timeout_then_success(argv: list[str], **kwargs: object) -> CompletedProcess:
            nonlocal first
            if first:
                first = False
                raise subprocess.TimeoutExpired(argv, 70, stderr='private-upstream-canary')
            return runner(argv, **kwargs)

        with patch.object(security.subprocess, 'run', side_effect=timeout_then_success):
            security.download(self.item, self.root / 'package')
        for code, status, message in ((60, '000', 'permanent'), (22, '404', 'unavailable')):
            with (
                self.subTest(code=code),
                patch.object(
                    security.subprocess, 'run', side_effect=self.runner([(code, status, b'')] * 2)
                ),
            ):
                with self.assertRaisesRegex(ReleaseError, message) as failure:
                    security.download(self.item, self.root / 'missing')
                self.assertIn(
                    'snapshot.debian.org: curl=' + str(code) + ', HTTP=' + status,
                    str(failure.exception),
                )
                self.assertNotIn('private-upstream-canary', str(failure.exception))

    def test_malformed_transport_status_is_rejected_without_echoing_it(self) -> None:
        """Reject malformed HTTP status output without including it in diagnostics."""
        with (
            patch.object(
                security.subprocess,
                'run',
                side_effect=self.runner([(22, 'private-upstream-canary', b'')]),
            ),
            self.assertRaisesRegex(ReleaseError, 'Malformed') as failure,
        ):
            security.download(self.item, self.root / 'package')
        self.assertNotIn('private-upstream-canary', str(failure.exception))


@unittest.skipUnless(
    os.environ.get('GITHUB_ACTIONS') == 'true'
    and os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted'
    and os.environ.get('RUNNER_OS') == 'Linux',
    'Requires the disposable hosted Linux Docker worker',
)
class HostedAptSecurityTests(unittest.TestCase):
    """Run APT security and retry checks in the pinned builder containers."""

    def test_exact_pinned_builder_images_use_fixed_apt_before_network_and_pass_retry_tests(
        self,
    ) -> None:
        """Exact pinned builder images use fixed APT before network and pass retry tests."""
        spec = importlib.util.spec_from_file_location(
            'apt_security_test_base', ROOT / 'scripts/build/build_base.py'
        )
        base = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(base)
        inputs = base.locks(ROOT / 'builders/build-inputs.lock')
        docker = build_tool('docker')
        for distribution, image in [
            ('trixie', inputs['MKOSI_BUILDER_OCI']),
            ('bookworm', inputs['PAM_RSSH_BUILDER_OCI']),
        ]:
            with (
                self.subTest(distribution=distribution),
                tempfile.TemporaryDirectory(prefix='lanrith-apt-probe.') as temporary,
            ):
                context = Path(temporary)
                snapshot_key = 'DEBIAN_BOOKWORM' if distribution == 'bookworm' else 'DEBIAN'
                configure = shlex.join(
                    [
                        '/bin/sh',
                        '/opt/lanrith-apt-bootstrap/configure-snapshots.sh',
                        inputs[snapshot_key + '_SNAPSHOT'],
                        inputs[snapshot_key + '_SECURITY_SNAPSHOT'],
                    ]
                )
                security.stage(ROOT, context, distribution)
                tag = 'lanrith-apt-security-probe:' + uuid.uuid4().hex
                try:
                    (context / 'Dockerfile').write_text(
                        'FROM '
                        + image
                        + '\nCOPY lanrith-apt-bootstrap /opt/lanrith-apt-bootstrap\nRUN '
                        '/bin/sh /opt/lanrith-apt-bootstrap/install.sh\nRUN apt-get update '
                        '&& apt-get install --yes --no-install-recommends python3 '
                        'ca-certificates && rm -rf /var/lib/apt/lists/*\n'
                    )
                    subprocess.run(
                        [docker, 'build', '--memory', '2g', '--tag', tag, str(context)],
                        check=True,
                        timeout=300,
                    )
                    subprocess.run(
                        [
                            docker,
                            'run',
                            '--rm',
                            '--network',
                            'none',
                            tag,
                            'sh',
                            '-c',
                            configure + ' && apt-get update',
                        ],
                        check=True,
                        timeout=120,
                    )
                    # Corrupt only the signature in a fresh isolated container.
                    # Controller payload hashing must never replace APT's PGP gate.
                    corrupt = (
                        'import hashlib;from pathlib import '
                        "Path;p=Path('/etc/apt/lanrith-repositories/debian/dists/"
                        + distribution
                        + "/InRelease');p.write_bytes(p.read_bytes().replace(b'-----BEGIN "
                        "PGP SIGNATURE-----',b'-----BEGIN PGP "
                        "SIGNATURE-----\\n\\nAAAA',1));Path('/etc/apt/lanrith-repositories/debian/inrelease.sha256').write_text(hashlib.sha256(p.read_bytes()).hexdigest()+'\\n')"
                    )
                    negative = subprocess.run(
                        [
                            docker,
                            'run',
                            '--rm',
                            '--network',
                            'none',
                            tag,
                            'sh',
                            '-c',
                            configure
                            + ' && python3 -c '
                            + shlex.quote(corrupt)
                            + ' && apt-get update',
                        ],
                        check=False,
                        capture_output=True,
                        text=True,
                        timeout=120,
                    )

                    self.assertNotEqual(
                        negative.returncode, 0, 'APT accepted corrupted archive signature metadata.'
                    )
                    self.assertTrue(
                        any(
                            word in (negative.stdout + negative.stderr).lower()
                            for word in ('gpg', 'signature', 'not signed', 'sqv')
                        ),
                        'Rejection did not exercise the archive signature gate.',
                    )
                    substitute = (
                        'from pathlib import '
                        "Path;p=next(Path('/var/lib/apt/lists').glob('*debian.mirrors_dists_"
                        + distribution
                        + "_InRelease'));p.write_bytes(Path('/etc/apt/"
                        'lanrith-repositories/debian-security/dists/'
                        + distribution
                        + "-security/InRelease').read_bytes());"
                        "print('SIGNED-REPOSITORY-SUBSTITUTED',flush=True)"
                    )
                    changed = subprocess.run(
                        [
                            docker,
                            'run',
                            '--rm',
                            '--network',
                            'none',
                            tag,
                            'sh',
                            '-c',
                            configure
                            + ' && apt-get update && python3 -c '
                            + shlex.quote(substitute)
                            + ' && /bin/sh /etc/apt/verify-lanrith-snapshots',
                        ],
                        check=False,
                        capture_output=True,
                        text=True,
                        timeout=120,
                    )

                    self.assertIn(
                        'SIGNED-REPOSITORY-SUBSTITUTED',
                        changed.stdout,
                        'The replacement fixture did not reach the metadata verification hook.',
                    )
                    self.assertEqual(
                        changed.returncode,
                        1,
                        'A different signed repository replaced the reviewed package universe.',
                    )
                    subprocess.run(
                        [
                            docker,
                            'run',
                            '--rm',
                            '--network',
                            'none',
                            '--memory',
                            '512m',
                            '--pids-limit',
                            '256',
                            '--user',
                            '1000:1000',
                            '--cap-drop',
                            'ALL',
                            '--security-opt',
                            'no-new-privileges',
                            '--env',
                            'LANRITH_APT_SECURITY_TEST=true',
                            '--volume',
                            str(ROOT) + ':/source:ro',
                            '--workdir',
                            '/source',
                            tag,
                            'python3',
                            '-m',
                            'unittest',
                            'discover',
                            '-s',
                            'tests',
                            '-p',
                            'test_apt_transport.py',
                            '-v',
                        ],
                        check=True,
                        timeout=180,
                    )
                    sys.stdout.write(
                        (
                            'APT security probe: '
                            + distribution
                            + ' authenticated fixed APT installed before network; bounded retry, '
                            'corruption and delayed-item tests passed.'
                        )
                        + '\n'
                    )
                    sys.stdout.flush()
                finally:
                    subprocess.run(
                        [docker, 'image', 'rm', tag],
                        check=False,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=30,
                    )
