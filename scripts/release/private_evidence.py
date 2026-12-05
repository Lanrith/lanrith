#!/usr/bin/env python3
"""Sign private provenance on a fresh runner without executing build outputs."""

import argparse
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lanrith.build import build_inputs, owner_inputs
from lanrith.build.release import archive as handoff
from lanrith.build.release import evidence, trust
from lanrith.compiler import render as config
from lanrith.contracts.release import release
from scripts.build.consumer import integration_pins, signing_profile

UPDATE_ARCHIVE_MEMBERS = 6
FACTORY_ARCHIVE_MEMBERS = len(release.ROLES['factory']) + 2


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--owner', type=Path, required=True)
parser.add_argument('--artifacts', type=Path, required=True)
args = parser.parse_args()
owner, artifacts = args.owner.resolve(), args.artifacts.resolve()
release.require(
    {p.name for p in artifacts.iterdir()} == {'update.tar.gz', 'factory.tar.gz', 'deployment.json'},
    'Unexpected signing-job output set.',
)
value = config.load(owner / 'config.yaml')
owner_options, owner_records = owner_inputs.load(owner, value)
selection = trust.lock(owner / 'platform.lock')
deployment = json.loads(
    release.read(artifacts / 'deployment.json', 65536), object_pairs_hook=release.unique
)
release.require(
    deployment.get('owner_inputs', {}) == owner_records,
    'Owner build inputs differ from reviewed evidence inputs.',
)
integrations = {name: pin[1] for name, pin in integration_pins(owner, value).items()}
boot = deployment.get('boot_inputs', {})
release.require(
    isinstance(boot, dict)
    and set(boot)
    <= {'image_id', 'pcr_certificate_sha256', 'pcr_public_key_sha256', 'recovery_credential_sha256'}
    and (not boot or boot.get('image_id') == value.get('release', {}).get('image_id', 'lanrith')),
    'Invalid hosted boot inputs.',
)
if value['hardware']['boot'].get('tpm', 'required') == 'required':
    certificate = owner / 'trust' / ('pcr.crt' if 'pcr_certificate_sha256' in boot else 'boot.crt')
    release.require(
        boot.get('pcr_public_key_sha256')
        == hashlib.sha256(release.public_key(certificate)).hexdigest(),
        'PCR authority differs from reviewed owner trust.',
    )
    if 'pcr_certificate_sha256' in boot:
        release.require(
            boot['pcr_certificate_sha256'] == release.file_record(certificate)['sha256'],
            'PCR certificate differs from reviewed owner trust.',
        )
else:
    release.require(
        not {'pcr_certificate_sha256', 'pcr_public_key_sha256'} & boot.keys(),
        'Manual-unlock evidence cannot declare a PCR signer.',
    )
effective_digest = config.effective_digest(
    value,
    integrations,
    deployment['serial_provisioning_sha256'],
    binding=config.BuildIdentityInputs(
        credential_digest=deployment.get('credential_digest'),
        boot_inputs=build_inputs.digest_fields(boot),
        **owner_options,
    ),
)
expected = {
    'configuration_sha256': hashlib.sha256(release.canonical(value)).hexdigest(),
    'effective_configuration_sha256': effective_digest,
    'integration_digests': integrations,
    'platform_lock_sha256': release.file_record(owner / 'platform.lock')['sha256'],
    'boot_certificate_sha256': release.file_record(owner / 'trust/boot.crt')['sha256'],
    'evidence_certificate_sha256': release.file_record(owner / 'trust/evidence.crt')['sha256'],
    'repository': os.environ['GITHUB_REPOSITORY'],
    'source_commit': os.environ['GITHUB_SHA'],
    'workflow_commit': os.environ['LANRITH_WORKFLOW_COMMIT'],
    'signing_profile': signing_profile(),
}
release.require(
    all(deployment.get(key) == value for key, value in expected.items()),
    'Build output differs from the immutable workflow inputs.',
)
# Authenticity is checked against owner-reviewed certificates, never one from the artifact.
with tempfile.TemporaryDirectory(prefix='lanrith-subject-check.') as temporary:
    root = Path(temporary)
    members = handoff.extract(
        artifacts / 'update.tar.gz',
        root,
        limits=handoff.ArchiveLimits(
            entries=UPDATE_ARCHIVE_MEMBERS,
            maximum_file=3 * 1024 * 1024 * 1024,
            maximum_size=4 * 1024 * 1024 * 1024,
        ),
    )
    release.require(len(members) == UPDATE_ARCHIVE_MEMBERS, 'Incomplete update evidence archive.')
    manifest = release.verify(
        root,
        owner / 'trust/boot.crt',
        policy=release.ReleasePolicy(
            purpose='update',
            image_id=value.get('release', {}).get('image_id', 'lanrith'),
            expected_version=selection['version'][1:],
            expected_configuration=effective_digest,
        ),
    )
    release.require(
        manifest == deployment['release']
        and manifest['deployment_sequence']
        == value.get('release', {}).get('sequence_floor', 0) + int(os.environ['GITHUB_RUN_NUMBER']),
        'Signed deployment identity differs from the qualified workflow.',
    )
with tempfile.TemporaryDirectory(prefix='lanrith-factory-check.') as temporary:
    root = Path(temporary)
    storage = value['hardware']['storage']
    budget = (storage['esp_mib'] + 3 * storage['root_mib'] + 1024) * 1024 * 1024
    members = handoff.extract(
        artifacts / 'factory.tar.gz',
        root,
        limits=handoff.ArchiveLimits(
            entries=FACTORY_ARCHIVE_MEMBERS, maximum_file=budget, maximum_size=2 * budget
        ),
    )
    release.require(len(members) == FACTORY_ARCHIVE_MEMBERS, 'Incomplete factory evidence archive.')
    factory = release.verify(
        root,
        owner / 'trust/boot.crt',
        policy=release.ReleasePolicy(
            purpose='factory',
            image_id=manifest['image_id'],
            expected_version=manifest['platform_version'],
            expected_configuration=effective_digest,
        ),
    )
    release.require(
        factory == deployment['factory']
        and factory['deployment_sequence'] == manifest['deployment_sequence'],
        'Factory identity differs from the signed update.',
    )
    common = {a['role']: a for a in factory['artifacts'] if a['role'] in release.ROLES['update']}
    release.require(
        common == {a['role']: a for a in manifest['artifacts']},
        'Factory and update do not contain the same verified-root triplet and UKI.',
    )
workflow = evidence.WorkflowIdentity(
    repository=expected['repository'],
    source_commit=expected['source_commit'],
    workflow_commit=expected['workflow_commit'],
)
statement = evidence.predicate(
    artifacts,
    workflow=workflow,
    invocation=os.environ['GITHUB_RUN_ID'],
    inputs={
        'platform': selection,
        'configuration_sha256': expected['configuration_sha256'],
        'effective_configuration_sha256': effective_digest,
        'integration_digests': integrations,
        'serial_provisioning_sha256': deployment['serial_provisioning_sha256'],
        'boot_inputs': boot,
        **({'owner_inputs': owner_records} if owner_records else {}),
        'signing_profile': expected['signing_profile'],
        'protected_signing': expected['signing_profile'] == 'protected',
    },
)
with tempfile.TemporaryDirectory(prefix='lanrith-evidence.', dir='/dev/shm') as temporary:
    private = Path(temporary)
    private.chmod(0o700)
    for name, variable in (
        ('key', 'LANRITH_EVIDENCE_KEY'),
        ('certificate', 'LANRITH_EVIDENCE_CERTIFICATE'),
    ):
        data = os.environ.pop(variable, '')
        release.require(data, 'Private evidence material is missing.')
        (private / name).write_text(data)
        (private / name).chmod(0o600)
    release.require(
        release.public_key(private / 'certificate')
        == release.public_key(owner / 'trust/evidence.crt'),
        'Evidence authority differs from owner trust.',
    )
    evidence.sign(
        statement, private / 'key', private / 'certificate', artifacts / 'provenance.dsse.json'
    )
    evidence.verify(
        artifacts / 'provenance.dsse.json',
        artifacts,
        owner / 'trust/evidence.crt',
        workflow=workflow,
    )
sys.stdout.write('Private artifact provenance signed and verified.\n')
