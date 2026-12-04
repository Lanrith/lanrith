"""Authorize offline writes only from an explicitly admitted recovery initrd."""

import json
import os
from pathlib import Path

from lanrith.contracts.release import release
from lanrith.runtime.factory import factory
from lanrith.runtime.recovery import recovery_console


def permits(operation: str, binding: dict | None = None) -> bool:
    """Check whether the installed recovery policy authorizes the requested operation."""
    if (
        operation not in ('backup', 'restore', 'repair', 'reenroll-tpm')
        or os.geteuid() != 0
        or not Path('/etc/initrd-release').is_file()
    ):
        return False

    path = Path('/usr/share/lanrith/recovery-console.json')
    if not path.is_file():
        return False
    try:
        data = recovery_console.protected_file(path, 4096, private=False)
    except OSError:
        return False
    value = recovery_console.policy(json.loads(data, object_pairs_hook=release.unique))
    if operation not in value.get('operations', []):
        return False
    release.require(
        binding is None
        or binding
        == (value if operation in ('repair', 'reenroll-tpm') else value['offline_backup']),
        'Offline write binding differs from the signed recovery policy.',
    )
    factory.secure_boot()
    factory.verified_root('/sysroot')
    return True
