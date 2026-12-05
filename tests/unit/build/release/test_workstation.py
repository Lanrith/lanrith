"""Exercise the source-only workstation release tool with disposable signed downloads."""

import hashlib
import importlib
import json
import os
import secrets
import shutil
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from pathlib import Path

from lanrith.build.media import downloads, media
from lanrith.contracts.release import release
from scripts.release import lanrith_release as workstation


def record(path: Path) -> dict:
    """Describe a small fixture using portable operations on all three workstation systems."""
    data = path.read_bytes()
    return {'name': path.name, 'size': len(data), 'sha256': hashlib.sha256(data).hexdigest()}


class WorkstationTests(unittest.TestCase):
    """Verify genuine OpenSSL signatures, split download ordering and failure cleanup."""

    def setUp(self) -> None:
        """Make a signed update and two-part installer using only public CLI dependencies."""
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.cert = self.root / 'owner.crt'
        self.key = self.root / 'owner.key'
        self.openssl = shutil.which('openssl')
        self.assertIsNotNone(self.openssl, 'The workstation requires OpenSSL.')
        media.command(
            self.openssl,
            'req',
            '-x509',
            '-newkey',
            'rsa:2048',
            '-nodes',
            '-days',
            '1',
            '-subj',
            '/CN=workstation fixture',
            '-keyout',
            self.key,
            '-out',
            self.cert,
        )
        self.source = self.root / 'source'
        self.source.mkdir()
        parts = []
        for role in sorted(release.ROLES['update']):
            path = self.source / ('fixture.' + role)
            path.write_bytes(role.encode())
            parts.append({'role': role, **record(path)})
        manifest = {
            'schema': release.IMAGE_SCHEMA,
            'purpose': 'update',
            'image_id': 'lanrith',
            'architecture': 'x86-64',
            'platform_version': '1.0.0',
            'deployment_sequence': 7,
            'configuration_sha256': '0' * 64,
            'artifacts': parts,
        }
        self.sign(self.source / 'release.json', manifest)
        self.assets = self.root / 'download'
        self.assets.mkdir()
        bundle = self.assets / 'update.tar.gz'
        self.pack(bundle)
        product = record(bundle)
        image = self.root / 'installer.img'
        image.write_bytes(b'firstsecond')
        fragments = []
        for i, data in enumerate((b'first', b'second'), 1):
            path = self.assets / f'installer.img.part{i:04d}'
            path.write_bytes(data)
            fragments.append(record(path))
        self.index = {
            'schema': 'lanrith-distribution-v1',
            'protected': False,
            'image_id': 'lanrith',
            'deployment_sequence': 7,
            'products': {
                'installer': record(image) | {'parts': fragments},
                'update': product | {'parts': [product]},
            },
        }
        self.sign(self.assets / 'distribution.json', self.index)

    def sign(self, path: Path, value: dict) -> None:
        """Sign the exact JSON bytes that will be downloaded."""
        path.write_bytes(release.canonical(value))
        media.command(
            self.openssl, 'dgst', '-sha256', '-sign', self.key, '-out', str(path) + '.sig', path
        )

    def pack(self, path: Path) -> None:
        """Put the fixture's updater files at the root of the archive."""
        with tarfile.open(path, 'w:gz') as archive:
            for member in sorted(self.source.iterdir()):
                archive.add(member, arcname=member.name)

    def test_prepares_both_products_from_signed_download(self) -> None:
        """Join installer parts and prepare exactly the signed files for A/B staging."""
        image, upload = self.root / 'to-flash.img', self.root / 'upload'
        workstation.installer(self.assets, self.cert, image)
        workstation.prepare(self.assets, self.cert, upload, 'lanrith')

        self.assertEqual(image.read_bytes(), b'firstsecond')
        self.assertEqual(
            sorted(map(record, upload.iterdir()), key=lambda item: item['name']),
            sorted(map(record, self.source.iterdir()), key=lambda item: item['name']),
        )

    def test_rejects_modified_manifest_archive_and_split_part(self) -> None:
        """Reject corruption at each trust boundary and leave no published output."""
        output = self.root / 'output'
        (self.assets / 'installer.img.part0002').write_bytes(b'swapped')
        with self.assertRaises(release.ReleaseError):
            workstation.installer(self.assets, self.cert, output)
        self.assertFalse(output.exists())

        (self.source / 'fixture.root').write_bytes(b'changed after signing')
        self.pack(self.assets / 'update.tar.gz')
        with self.assertRaisesRegex(release.ReleaseError, 'signed release'):
            workstation.prepare(self.assets / 'update.tar.gz', self.cert, output, 'lanrith')
        self.assertFalse(output.exists())

        self.index['protected'] = True
        (self.assets / 'distribution.json').write_text(json.dumps(self.index))
        with self.assertRaisesRegex(release.ReleaseError, 'signature'):
            downloads.verified_index(self.assets, self.cert)

    def console(self, arguments: list[str], prompts: list[str], answer: str) -> int:
        """Answer the upstream age prompts on a real, private workstation terminal."""
        driver = (
            importlib.import_module('winpty').PtyProcess
            if os.name == 'nt'
            else importlib.import_module('ptyprocess').PtyProcessUnicode
        )
        child = driver.spawn(arguments)
        timer = threading.Timer(60, child.terminate, kwargs={'force': True})
        timer.start()
        try:
            transcript = ''
            position = 0
            while True:
                try:
                    transcript += child.read()
                except EOFError:
                    break
                if prompts and prompts[0] in transcript[position:]:
                    position = len(transcript)
                    prompts.pop(0)
                    # age writes its prompt just before disabling console echo.
                    time.sleep(0.1)
                    child.write(answer + '\r')
            self.assertFalse(prompts, 'The native terminal missed an age prompt.')
            self.assertFalse(answer in transcript, 'The terminal echoed a private answer.')
            return child.wait()
        finally:
            timer.cancel()
            child.close(force=True)

    @unittest.skipUnless(
        os.getenv('LANRITH_WORKSTATION_PTY_TESTS'),
        'Requires a native age and terminal test driver.',
    )
    def test_protected_update_through_the_native_terminal(self) -> None:
        """Reject an incorrect passphrase and retry without publishing partial output."""
        password = secrets.token_hex(24)
        bundle = self.assets / 'update.tar.gz.age'
        status = self.console(
            [shutil.which('age'), '-p', '-o', str(bundle), str(self.assets / 'update.tar.gz')],
            ['Enter passphrase (', 'Confirm passphrase:'],
            password,
        )
        self.assertEqual(status, 0)
        self.index['protected'] = True
        product = record(bundle)
        self.index['products']['update'] = product | {'parts': [product]}
        self.sign(self.assets / 'distribution.json', self.index)

        output = self.root / 'upload'
        command = [
            sys.executable,
            workstation.__file__,
            'prepare-update',
            str(self.assets),
            '--certificate',
            str(self.cert),
            '--output',
            str(output),
        ]
        self.assertNotEqual(self.console(command, ['Enter passphrase:'], secrets.token_hex(24)), 0)
        self.assertFalse(output.exists())
        self.assertEqual(self.console(command, ['Enter passphrase:'], password), 0)
        self.assertEqual((output / 'fixture.root').read_bytes(), b'root')
