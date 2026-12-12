"""Return a failed counted trial only to the verified default on its own ESP."""

import json
import os
import re
import tempfile
from pathlib import Path
from typing import NamedTuple

from lanrith.contracts.release import image_contract, release
from lanrith.contracts.release.partitions import UUID
from lanrith.contracts.release.release import require
from lanrith.runtime.boot import device
from lanrith.runtime.update import slot_evidence, update

VARIABLES = Path('/sys/firmware/efi/efivars')
VENDOR = '-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f'
IDENTITY = Path('/usr/share/lanrith/initrd-failure.json')
REPORT = Path('/run/lanrith-verified-default.json')


class Trial(NamedTuple):
    """Firmware observations about the trial and its persistent default."""

    esp_uuid: str
    selected: str
    previous: int


def selection(installed: dict) -> Trial:
    """Refuse normal boots, outstanding overrides and unrelated loader entries."""

    def variable(name: str) -> str:
        return update.default_entry(VARIABLES / (name + VENDOR))

    require(
        not os.path.lexists(VARIABLES / ('LoaderEntryOneShot' + VENDOR)),
        'A one-shot boot choice is already pending.',
    )
    current = installed['uki_name']
    counted = variable('LoaderBootCountPath').replace('\\', '/')
    require(
        re.fullmatch(
            r'/EFI/Linux/' + re.escape(current[:-4]) + r'\+[0-9]+(?:-[0-9]+)?\.efi', counted
        )
        and variable('LoaderEntrySelected') in (current, Path(counted).name),
        'Not the selected counted trial.',
    )
    default = variable('LoaderEntryDefault')
    match = re.fullmatch(re.escape(installed['image_id']) + r'_([1-9][0-9]{0,8})\.efi', default)
    require(
        match and int(match[1]) < installed['deployment_sequence'], 'No earlier default deployment.'
    )
    uuid = variable('LoaderDevicePartUUID').lower()
    require(re.fullmatch(UUID, uuid), 'Malformed loader partition identity.')
    return Trial(uuid, Path(counted).name, int(match[1]))


def observe(installed: dict, trial: Trial, disk: str, esp: Path) -> dict:
    """Check both release signatures before reading the prior slot's block devices."""
    rows = update.geometry(disk)
    facts = slot_evidence.disk_identity(rows, installed)
    require(facts['esp_uuid'] == trial.esp_uuid, 'Loader disk identity changed.')
    update.boot_esp({'esp': str(esp)}, disk=disk)
    current = slot_evidence.inspect(
        esp, rows, installed, installed['deployment_sequence'], counted=trial.selected
    )
    require(
        current.identity() == image_contract.installed_identity(installed)
        and current.manifest['image_contract'] == installed['image_contract'],
        'Trial identity differs from signed boot policy.',
    )
    previous = slot_evidence.inspect(esp, rows, installed, trial.previous)
    slot_evidence.check_partitions(previous, rows)
    require(
        update.geometry(disk) == rows
        and selection(installed) == trial
        and slot_evidence.inspect(esp, rows, installed, trial.previous) == previous,
        'Fallback changed during verification.',
    )
    return previous.slot


def main() -> int:
    """Inspect the boot ESP in a private mount namespace without unlocking shared state."""
    REPORT.unlink(missing_ok=True)
    device.secure_boot()
    installed = json.loads(
        release.read(IDENTITY, release.MAX_MANIFEST_BYTES), object_pairs_hook=release.unique
    )
    installed['certificate'] = '/etc/verity.d/owner.crt'
    trial = selection(installed)
    partition = (Path('/dev/disk/by-partuuid') / trial.esp_uuid).resolve(strict=True)
    parent = update.command(['lsblk', '-ndo', 'PKNAME', partition]).strip()
    require(re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9._-]*', parent), 'Ambiguous loader disk.')
    disk = '/dev/' + parent
    with tempfile.TemporaryDirectory(dir='/run') as private:
        esp = Path(private)
        update.command(
            ['mount', '-t', 'vfat', '-o', 'ro,nodev,nosuid,noexec,umask=0077', partition, esp]
        )
        try:
            previous = observe(installed, trial, disk, esp)
        finally:
            update.command(['umount', esp])
    with REPORT.open('xb') as stream:
        stream.write(release.canonical(previous))
    return 0
