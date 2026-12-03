"""Create disposable signing authorities for release and image tests."""

from __future__ import annotations

import subprocess
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path


def self_signed_rsa(key: Path, certificate: Path, *, common_name: str) -> None:
    """Issue a one-day test certificate and write its RSA key to the fixture directory."""
    subprocess.run(
        [
            '/usr/bin/openssl',
            'req',
            '-x509',
            '-newkey',
            'rsa:2048',
            '-nodes',
            '-days',
            '1',
            '-subj',
            '/CN=' + common_name,
            '-keyout',
            str(key),
            '-out',
            str(certificate),
        ],
        check=True,
        capture_output=True,
    )
