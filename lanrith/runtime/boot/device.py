"""Identify the verified boot disk and firmware state before external media operations."""

import re
from pathlib import Path

from lanrith.contracts.release.release import require
from lanrith.runtime.update.update import command, mounted_root_device, root_disk

VAR_GUID = '4d21b016-b534-45c2-a9fb-5c16e091fd2d'
DM_VERITY_STATUS_FIELDS = 4
EFI_FLAG_BYTES = 5


def verified_root(mountpoint: str = '/') -> tuple:
    """Resolve the disk and active partitions backing the verified root filesystem."""
    options = (
        command(['findmnt', '--noheadings', '--output', 'OPTIONS', mountpoint]).strip().split(',')
    )
    require('ro' in options, 'Factory and boot checks require a read-only root.')
    source, name = mounted_root_device(mountpoint)
    require(re.fullmatch(r'dm-[0-9]+', name), 'Root is not a device-mapper verified filesystem.')
    status = command(['dmsetup', 'status', source]).strip().splitlines()
    require(
        len(status) == 1
        and len(status[0].split()) == DM_VERITY_STATUS_FIELDS
        and status[0].split()[2:] == ['verity', 'V'],
        'dm-verity root status is not valid.',
    )
    return root_disk(mountpoint)


def secure_boot(*, required: bool = True) -> None:
    """Check the firmware Secure Boot variable when the installed profile requires it."""
    if required:
        path = Path('/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c')
        data = path.read_bytes()
        require(len(data) == EFI_FLAG_BYTES and data[4] == 1, 'UEFI Secure Boot is not enabled.')
        setup = path.with_name('SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c').read_bytes()
        require(len(setup) == EFI_FLAG_BYTES and setup[4] == 0, 'UEFI remains in setup mode.')
