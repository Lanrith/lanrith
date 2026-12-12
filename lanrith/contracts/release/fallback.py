"""Validate signed fallback bindings."""

import re

from lanrith.contracts.release.partitions import GUIDS, PARTITION_ROLES, UUID
from lanrith.contracts.release.release import require


def slot_files(number: int) -> dict[str, str]:
    """Reserve two short FAT names per root partition, reused only with its slot."""
    require(
        type(number) is int and 1 <= number <= MAX_SLOT_NUMBER, 'Invalid root partition number.'
    )
    prefix = f'lr{number:03d}'
    return {'release.json': prefix + '.jsn', 'release.json.sig': prefix + '.sig'}


MAX_SLOT_NUMBER = 128


def slot_identity(manifest: dict) -> dict:
    """Project an authenticated update manifest onto its UKI and GPT artifacts."""
    image_id = manifest['image_id']
    require(manifest['architecture'] == 'x86-64', 'Unsupported recovery architecture.')
    sequence = manifest['deployment_sequence']
    prefix = f'{image_id}_{sequence}'
    artifacts = {item['role']: item for item in manifest['artifacts']}
    uki = artifacts['uki']
    require(uki['name'] == prefix + '.efi', 'Recovery UKI identity differs.')
    partitions = {}
    uuids = set()
    for role in PARTITION_ROLES:
        item = artifacts[role]
        match = re.fullmatch(
            re.escape(prefix) + r'_(' + UUID + r')\.' + re.escape(role) + r'\.raw',
            item['name'],
        )
        require(match is not None and match[1] not in uuids, 'Recovery artifact identity differs.')
        uuids.add(match[1])
        partitions[role] = {
            'label': f'l_{sequence}_{role.replace("-", "_")}',
            'uuid': match[1],
            'size': item['size'],
            'sha256': item['sha256'],
        }
    return {
        'sequence': sequence,
        'uki_name': uki['name'],
        'uki_sha256': uki['sha256'],
        'partitions': partitions,
    }


def validate_fallback_binding(value: dict, *, image: str, current_sequence: int) -> dict:
    """Validate a signed initrd binding without authorizing its use."""
    require(
        isinstance(value, dict)
        and set(value) == {'disk_by_id', 'esp_uuid', 'release'}
        and isinstance(value['disk_by_id'], str)
        and re.fullmatch(r'/dev/disk/by-id/[A-Za-z0-9_.:+-]{1,180}', value['disk_by_id'])
        and value['disk_by_id'].rsplit('/', 1)[-1] not in ('.', '..')
        and not re.search(r'-part[0-9]+$', value['disk_by_id'])
        and isinstance(value['esp_uuid'], str)
        and re.fullmatch(UUID, value['esp_uuid']),
        'Invalid fallback disk binding.',
    )
    fallback = value['release']
    require(
        isinstance(fallback, dict)
        and set(fallback) == {'sequence', 'uki_name', 'uki_sha256', 'partitions'}
        and type(fallback['sequence']) is int
        and 1 <= fallback['sequence'] < current_sequence
        and isinstance(fallback['uki_name'], str)
        and re.fullmatch(re.escape(image) + r'_[A-Za-z0-9._-]{1,160}\.efi', fallback['uki_name'])
        and isinstance(fallback['uki_sha256'], str)
        and re.fullmatch(r'[0-9a-f]{64}', fallback['uki_sha256'])
        and isinstance(fallback['partitions'], dict)
        and set(fallback['partitions']) == set(GUIDS),
        'Invalid fallback release binding.',
    )
    version = fallback['uki_name'][len(image) + 1 : -4]
    suffix = re.search(r'([1-9][0-9]{0,8})$', version)
    require(
        suffix is not None and int(suffix[1]) == fallback['sequence'],
        'Invalid fallback release identity.',
    )
    uuids = {value['esp_uuid']}
    families = set()
    for role, item in fallback['partitions'].items():
        require(
            isinstance(item, dict)
            and set(item) == {'label', 'uuid', 'size', 'sha256'}
            and item['label']
            in (
                f'l_{fallback["sequence"]}_{role.replace("-", "_")}',
                f'r_{version}_{role.replace("-", "_")}',
            )
            and isinstance(item['uuid'], str)
            and re.fullmatch(UUID, item['uuid'])
            and item['uuid'] not in uuids
            and type(item['size']) is int
            and 0 < item['size'] <= 2**40
            and isinstance(item['sha256'], str)
            and re.fullmatch(r'[0-9a-f]{64}', item['sha256']),
            'Invalid fallback partition binding.',
        )
        uuids.add(item['uuid'])
        families.add(item['label'][0])
    require(
        len(families) == 1 and (families != {'l'} or version == str(fallback['sequence'])),
        'Mixed or inconsistent fallback partition labels.',
    )
    return value
