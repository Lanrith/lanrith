#!/usr/bin/env python3
"""Offline media custody rehearsal with disposable files and recovery keyrings."""

from __future__ import annotations

import hashlib
import io
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.build import local
from tests.support.checks import check_fixture

if TYPE_CHECKING:
    from typing import Unpack

    from lanrith.contracts.process import RunOptions


PRIVATE_DIRECTORY_MODE = 0o700
PRIVATE_FILE_MODE = 0o600


def run(*args: str | bytes | Path, **kwargs: Unpack[RunOptions]) -> str | bytes:
    """Run a credential custody check and return the captured output."""
    return subprocess.run(args, check=True, capture_output=True, timeout=30, **kwargs).stdout


def main() -> None:
    """Rehearse private credential and recovery-key custody on disposable media."""
    with tempfile.TemporaryDirectory(prefix='synthetic-custody.') as temp:
        root = Path(temp)
        # Make traversal possible so the file-level denial is measured independently.
        root.chmod(0o755)
        release = root / 'release'
        release.mkdir()
        media = release / 'synthetic.root.raw'
        media.write_bytes(os.urandom(4096))
        expected = hashlib.sha256(media.read_bytes()).digest()
        local.restrict_release(release)
        check_fixture(release.stat().st_mode & 511 == PRIVATE_DIRECTORY_MODE)
        check_fixture(media.stat().st_mode & 511 == PRIVATE_FILE_MODE)
        if os.geteuid() == 0:
            isolated = root / media.name
            shutil.copy2(media, isolated)
            denied = subprocess.run(
                [
                    '/usr/bin/setpriv',
                    '--reuid=65534',
                    '--regid=65534',
                    '--clear-groups',
                    'python3',
                    '-c',
                    'import sys; open(sys.argv[1], "rb")',
                    str(isolated),
                ],
                check=False,
                capture_output=True,
            )
            check_fixture(denied.returncode and b'PermissionError' in denied.stderr)
        homes = [root / name for name in ('recovery', 'backup', 'unrelated')]
        for home in homes:
            home.mkdir(mode=0o700)
        recovery, backup, unrelated = homes

        def gpg(home: Path, *args: str | Path) -> list:
            return ['gpg', '--no-options', '--homedir', str(home), '--batch', *args]

        try:
            run(
                *gpg(
                    recovery,
                    '--pinentry-mode',
                    'loopback',
                    '--passphrase',
                    '',
                    '--quick-generate-key',
                    'Disposable media restore',
                    'rsa2048',
                    'encrypt',
                    '1d',
                )
            )
            recipient = root / 'recipient.gpg'
            recipient.write_bytes(run(*gpg(recovery, '--export', 'Disposable media restore')))
            archive = root / 'release.tar.gpg'
            with archive.open('xb') as out:
                os.fchmod(out.fileno(), 0o600)
                # The backup role holds only the public recipient certificate.
                with subprocess.Popen(
                    ['/usr/bin/tar', '-C', str(release), '-cf', '-', '.'], stdout=subprocess.PIPE
                ) as tar:
                    subprocess.run(
                        gpg(backup, '--recipient-file', str(recipient), '--encrypt'),
                        stdin=tar.stdout,
                        stdout=out,
                        stderr=subprocess.PIPE,
                        check=True,
                        timeout=30,
                    )
                    tar.stdout.close()
                    check_fixture(tar.wait(timeout=30) == 0)
            for home in (backup, unrelated):
                result = subprocess.run(
                    gpg(home, '--decrypt', str(archive)),
                    check=False,
                    capture_output=True,
                    timeout=30,
                )
                check_fixture(result.returncode and not result.stdout)
            restored = run(*gpg(recovery, '--decrypt', str(archive)))
            with tarfile.open(fileobj=io.BytesIO(restored)) as tar:
                check_fixture(
                    hashlib.sha256(tar.extractfile('./' + media.name).read()).digest() == expected
                )
            sys.stdout.write(
                'Separate recovery key restored the synthetic release. Archive-only readers '
                'could not decrypt.\n'
            )
            if os.geteuid() == 0:
                sys.stdout.write(
                    'The unrelated UID could not open the copied individual artifact.\n'
                )
        finally:
            for home in homes:
                subprocess.run(
                    ['/usr/bin/gpgconf', '--homedir', str(home), '--kill', 'all'],
                    check=False,
                    capture_output=True,
                    timeout=10,
                )


if __name__ == '__main__':
    main()
