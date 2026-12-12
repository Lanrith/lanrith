"""Authenticate installed A/B slots independently of the release being built."""

import hashlib
import os
import tempfile
from pathlib import Path
from typing import NamedTuple

from lanrith.contracts.release import fallback, image_contract, release
from lanrith.contracts.release.release import require
from lanrith.runtime.update import update

ESP_TYPE = 'c12a7328-f81f-11d2-ba4b-00a0c93ec93b'
STATE_TYPE = '4d21b016-b534-45c2-a9fb-5c16e091fd2d'
LIMITS = {
    'release.json': release.MAX_MANIFEST_BYTES,
    'release.json.sig': release.MAX_SIGNATURE_BYTES,
}


class Evidence(NamedTuple):
    """One authenticated signed release, indexed by its root partition number."""

    manifest: dict
    digest: str
    slot: dict

    def identity(self) -> dict:
        """Identify exactly the deployment represented by this receipt."""
        return image_contract.installed_identity(
            {**self.manifest, 'uki_name': self.slot['uki_name']}
        )


def disk_identity(rows: list, installed: dict) -> dict:
    """Associate the state partition and ESP with the same GPT."""
    esps = [r for r in rows if r['type'] == ESP_TYPE]
    state = [
        r for r in rows if r['type'] == STATE_TYPE and r['uuid'] == installed['state_partuuid']
    ]
    require(
        len(esps) == len(state) == 1
        and esps[0]['disk_uuid'] == state[0]['disk_uuid']
        and len({r['uuid'] for r in rows}) == len(rows),
        'Recovery disk identity is ambiguous.',
    )
    return {
        'disk_uuid': esps[0]['disk_uuid'],
        'esp_uuid': esps[0]['uuid'],
        'state_uuid': state[0]['uuid'],
    }


def store(esp: Path, directory: Path, number: int) -> None:
    """Publish the inactive slot's proof while the accepted slot stays untouched."""
    parent = esp / 'EFI'
    for name, filename in fallback.slot_files(number).items():
        data = release.read(directory / name, LIMITS[name])
        with tempfile.NamedTemporaryFile(dir=parent, delete=False) as stream:
            temp = Path(stream.name)
            try:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
                temp.replace(parent / filename)
            finally:
                temp.unlink(missing_ok=True)
    update.sync_directory(parent)


def read_slot(esp: Path, number: int, installed: dict) -> Evidence:
    """Read signed metadata from untrusted FAT using only the installed trust anchor."""
    names = fallback.slot_files(number)
    data = release.read(esp / 'EFI' / names['release.json'], release.MAX_MANIFEST_BYTES)
    signature = release.read(esp / 'EFI' / names['release.json.sig'], release.MAX_SIGNATURE_BYTES)
    manifest = release.authenticated_manifest(
        data,
        signature,
        installed['certificate'],
        policy=release.ReleasePolicy(purpose='update', image_id=installed['image_id']),
    )
    require('image_contract' in manifest, 'Missing slot compatibility contract.')
    image_contract.compatible(installed['image_contract'], manifest['image_contract'])
    return Evidence(manifest, hashlib.sha256(data).hexdigest(), fallback.slot_identity(manifest))


def inspect(
    esp: Path, rows: list, installed: dict, sequence: int, *, counted: str | None = None
) -> Evidence:
    """Resolve a slot by label, then verify the signed UKI and every partition identity."""
    roots = [
        r for r in rows if r['type'] == update.GUIDS['root'] and r['label'] == f'l_{sequence}_root'
    ]
    require(len(roots) == 1, 'Recovery root slot is ambiguous.')
    evidence = read_slot(esp, roots[0]['number'], installed)
    require(evidence.slot['sequence'] == sequence, 'Signed slot sequence differs.')
    uki = esp / 'EFI/Linux' / (counted or evidence.slot['uki_name'])
    require(
        release.file_record(uki)['sha256'] == evidence.slot['uki_sha256'],
        'Signed slot UKI differs.',
    )
    return evidence


def check_partitions(evidence: Evidence, rows: list, *, running: set[int] | None = None) -> None:
    """Hash only the unique partition extents declared by authenticated metadata."""
    for role, item in evidence.slot['partitions'].items():
        matches = [
            row
            for row in rows
            if row['type'] == update.GUIDS[role]
            and row['label'] == item['label']
            and row['uuid'] == item['uuid']
            and row['size'] >= item['size']
        ]
        require(len(matches) == 1, 'Signed slot partition differs.')
        row = matches[0]
        if running is not None:
            require(
                role == 'verity-sig' or row['number'] in running, 'Recovery slot is not active.'
            )
        else:
            require(not row['mounted'], 'Fallback partition is busy.')
        require(
            update.partition_digest(row['device'], item['size']) == item['sha256'],
            'Signed slot partition checksum differs.',
        )


def receipt(installed: dict, record: dict, rows: list, prior: Evidence) -> None:
    """Check signed evidence against the durable operation and local disk observation."""
    path = Path(installed['state_directory']) / 'slot-fallback.json'
    info = path.lstat()
    require(info.st_uid == 0 and not info.st_mode & 0o077, 'Unsafe local fallback receipt.')
    expected = {
        'schema': 1,
        **disk_identity(rows, installed),
        'candidate_sha256': record['digest'],
        'fallback_sha256': prior.digest,
    }
    require(
        release.read(path, 4096) == release.canonical(expected)
        and record['candidate'] == image_contract.installed_identity(installed)
        and record['fallback'] == prior.identity()
        and prior.slot['sequence'] < installed['deployment_sequence'],
        'Local fallback differs from the admitted operation.',
    )
