"""Admission distinguishes authenticated inputs from production qualification."""

import datetime as dt
import json
from pathlib import Path

from lanrith.build.qualification import dns_qualification, firewall_qualification, ids_qualification
from lanrith.contracts.release.release import ReleaseError, file_record, read, require, unique

REQUIRED_SLSA_BUILD_LEVEL = 3


def assess(directory: Path, selection: dict, now: dt.datetime | None = None) -> dict:
    """Validate the selected platform bundle and its component qualification reports."""
    now = now or dt.datetime.now(dt.UTC)
    value = json.loads(read(directory / 'security.json', 4 * 1024 * 1024), object_pairs_hook=unique)
    require(
        value.get('schema') == 1
        and value.get('inventory_sha256') == selection['files'].get('inventory.json')
        and file_record(directory / 'inventory.json')['sha256'] == value['inventory_sha256'],
        'Security assessment does not describe the admitted inventory.',
    )
    fresh = value
    if (directory / 'security-assessment.json').exists():
        fresh = json.loads(
            read(directory / 'security-assessment.json', 4 * 1024 * 1024), object_pairs_hook=unique
        )
        require(
            fresh.get('schema') == 1
            and fresh.get('inventory_sha256') == value['inventory_sha256']
            and fresh.get('result') == 'pass',
            'The retained platform failed its current security assessment.',
        )
        require(
            not set(selection['files'].values()) & set(fresh.get('revoked_sha256', [])),
            'A selected platform artifact has been revoked.',
        )
    assessed = dt.datetime.fromisoformat(fresh['assessed_at'])
    require(
        assessed.tzinfo is not None and dt.timedelta(0) <= now - assessed <= dt.timedelta(hours=24),
        'Platform security assessment is stale or future-dated.',
    )
    require(
        value.get('production_qualified') is True,
        'Platform is a qualification build, not a supported production release.',
    )
    require(
        value.get('debian_feed', {}).get('mode', 'current') == 'current',
        'PR advisory snapshots cannot authorize a production release.',
    )
    require(
        value.get('slsa_build_level') == REQUIRED_SLSA_BUILD_LEVEL
        and value.get('slsa_spec') == '1.2'
        and value.get('qualification', {}).get('result') == 'pass',
        'Platform lacks the required SLSA and native qualification assessment.',
    )
    record = json.loads(
        read(directory / 'qualification.json', 4 * 1024 * 1024), object_pairs_hook=unique
    )
    require(
        record.get('schema') == 1
        and record.get('result') == 'pass'
        and record.get('specification') == 'SLSA v1.2'
        and record.get('build_level') == REQUIRED_SLSA_BUILD_LEVEL
        and record.get('source_commit') == selection['source_commit']
        and record.get('workflow') == 'Lanrith/lanrith/.github/workflows/build-base.yml'
        and record.get('runner_environment') == 'github-hosted'
        and file_record(directory / 'qualification.json')['sha256']
        == value['qualification'].get('record_sha256')
        == selection['files'].get('qualification.json'),
        'Platform qualification is not bound to its authenticated source and build platform.',
    )
    for field, name in (
        ('native_sha256', 'native-qualification.json'),
        ('storage_sha256', 'storage-qualification.json'),
        ('logs_sha256', 'logs-qualification.json'),
        ('directory_sha256', 'directory-qualification.json'),
        ('credentials_sha256', 'credential-qualification.json'),
        ('ids_sha256', 'ids-qualification.json'),
        ('dns_sha256', 'dns-qualification.json'),
        ('firewall_sha256', 'firewall-qualification.json'),
        ('filesystem_sha256', 'lanrith-base.tar.gz'),
        ('initrd_sha256', 'lanrith-initrd-base.tar.gz'),
    ):
        require(
            record.get(field)
            == selection['files'].get(name)
            == file_record(directory / name)['sha256'],
            'Qualification describes different artifacts or native evidence.',
        )
    native = json.loads(
        read(directory / 'native-qualification.json', 4 * 1024 * 1024), object_pairs_hook=unique
    )
    require(
        native.get('result') == 'pass'
        and native.get('filesystem_sha256') == record['filesystem_sha256']
        and native.get('initrd_sha256') == record['initrd_sha256'],
        'Native evidence does not describe this base.',
    )
    try:
        qualified_at = dt.datetime.fromisoformat(record['assessed_at'])
    except (KeyError, TypeError, ValueError):
        message = 'Platform qualification timestamp is invalid.'
        raise ReleaseError(message) from None
    require(
        qualified_at.tzinfo is not None and qualified_at <= now,
        'Platform qualification is future-dated.',
    )
    # Native evidence must have been fresh when the authenticated base was
    # qualified. A current security reassessment can retain that exact base;
    # historical native tests are not required to be rerun every six hours.
    ids_qualification.validate(
        json.loads(read(directory / 'ids-qualification.json', 262144), object_pairs_hook=unique),
        record['filesystem_sha256'],
        now=qualified_at,
    )

    dns_qualification.validate(
        json.loads(read(directory / 'dns-qualification.json', 262144), object_pairs_hook=unique),
        record['filesystem_sha256'],
        now=qualified_at,
    )

    firewall_qualification.validate(
        json.loads(
            read(directory / 'firewall-qualification.json', 262144), object_pairs_hook=unique
        ),
        record['filesystem_sha256'],
        now=qualified_at,
    )
    return value
