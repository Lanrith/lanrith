"""Reconcile a systemd-boot default left behind by a confirmed reinstall."""

import json
import os
import re
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import NamedTuple

from lanrith.contracts.release.partitions import GUIDS
from lanrith.contracts.release.release import file_record, require
from lanrith.runtime.update.update import DEFAULT_VARIABLE, command, default_entry, geometry

ESP = 'c12a7328-f81f-11d2-ba4b-00a0c93ec93b'
BOOTCTL = '/sysroot/usr/bin/bootctl'


class Reinstall(NamedTuple):
    """Bind the operator's choice to one disk generation and exact old entry."""

    boot: str
    disk: str
    generation: tuple[str, int]
    previous: str
    replacement: str

    def message(self) -> str:
        """Explain the separate firmware change before any destructive operation."""
        return (
            f'The firmware default {self.previous} is on {self.disk}. '
            f'Clear this preference after verifying {self.replacement} on that disk? '
            'The first successful health check will select the new default.'
        )


def _variable(name: str) -> Path:
    return DEFAULT_VARIABLE.with_name(DEFAULT_VARIABLE.name.replace('LoaderEntryDefault', name))


def _selection() -> str | None:
    for name in ('LoaderEntryOneShot', 'LoaderBootCountPath'):
        require(
            not os.path.lexists(_variable(name)),
            'Resolve the pending boot operation before reinstalling.',
        )

    try:
        return default_entry(DEFAULT_VARIABLE)
    except FileNotFoundError:
        return None


def _generation(boot: str, disk: str) -> tuple[str, int]:
    # A persistent loader preference is machine-wide. Never infer ownership
    # from an entry name when another installation disk may be present.
    inventory = json.loads(
        command(
            [
                'lsblk',
                '--json',
                '--nodeps',
                '--paths',
                '--output',
                'NAME,TYPE,MAJ:MIN,DISK-SEQ',
            ]
        )
    )
    disks = [
        row for row in inventory['blockdevices'] if row['type'] == 'disk' and row['name'] != boot
    ]
    require(
        len(disks) == 1 and disks[0]['name'] == disk and disks[0].get('disk-seq'),
        'Boot default ownership is ambiguous. Disconnect other installation disks and retry.',
    )
    return disks[0]['maj:min'], int(disks[0]['disk-seq'])


@contextmanager
def _linux_entries(plan: Reinstall) -> Iterator[Path]:
    require(_generation(plan.boot, plan.disk) == plan.generation, 'Installation disk changed.')
    rows = geometry(plan.disk)
    esps = [row for row in rows if row['type'] == ESP]
    require(
        len(esps) == 1
        and esps[0]['disk'] == plan.disk
        and not esps[0]['mounted']
        and any(row['type'] == GUIDS['root'] for row in rows)
        and any(row['type'] == GUIDS['verity'] for row in rows),
        'Cannot identify the installation disk and its EFI partition. Check the boot default.',
    )

    with tempfile.TemporaryDirectory(prefix='lanrith-esp.', dir='/run') as directory:
        command(
            ['mount', '-t', 'vfat', '-o', 'ro,nodev,nosuid,noexec', esps[0]['device'], directory]
        )
        try:
            yield Path(directory) / 'EFI/Linux'
        finally:
            command(['umount', directory])


def review(boot: str, disk: str, installed: dict) -> Reinstall | None:
    """Offer a reset only for a previous deployment on the selected disk."""
    previous = _selection()
    if previous is None or previous == installed.get('uki_name'):
        return None

    require(
        re.fullmatch(r'[a-z][a-z0-9-]{0,47}_[1-9][0-9]{0,8}\.efi', previous),
        'Unrelated systemd-boot default. Review it from the current OS before installing.',
    )
    # Direct kernel boot cannot run bootctl set-default. Detect this before
    # the disk write, while the operator can still boot the original system.
    loader = _variable('LoaderInfo')
    require(
        loader.is_file()
        and default_entry(loader).startswith('systemd-boot ')
        and os.access(BOOTCTL, os.X_OK),
        'Boot the factory medium through systemd-boot to replace its previous default.',
    )
    plan = Reinstall(boot, disk, _generation(boot, disk), previous, installed['uki_name'])
    with _linux_entries(plan) as entries:
        require(
            (entries / previous).is_file(),
            'Default absent on chosen disk. Review the systemd-boot default before installing.',
        )
    return plan


def reconcile(plan: Reinstall, digest: str) -> None:
    """Clear only the confirmed stale selector, after durable installation."""
    command(['sync'])
    with _linux_entries(plan) as entries:
        require(
            not (entries / plan.previous).exists()
            and file_record(entries / plan.replacement)['sha256'] == digest,
            'Installed EFI entry differs from the signed replacement. Default preserved.',
        )
        require(_generation(plan.boot, plan.disk) == plan.generation, 'Installation disk changed.')
        require(_selection() == plan.previous, 'Boot preference changed. Default preserved.')
        command([BOOTCTL, 'set-default', ''], esp=entries.parent.parent)
        require(_selection() is None, 'Firmware retained the stale boot default.')
