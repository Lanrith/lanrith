"""Admit only image operations with a compatible target, state and trust contract.

Opaque native formats are conservatively tied to their admitted base. Changing
that base needs a separately qualified compatibility/bridge implementation; a
version string or a successful signature alone is not a migration guarantee.
"""

import re

from lanrith.contracts.release.fallback import validate_fallback_binding
from lanrith.contracts.release.release import MAX_DEPLOYMENT_SEQUENCE, require

HEX = re.compile(r'[0-9a-f]{64}\Z')
FORMAT = re.compile(r'[a-z0-9][a-z0-9._:-]{0,159}\Z')
POLICY_HISTORY = 'lanrith-policy-v3-history-v1'
POLICY_INERT = 'lanrith-policy-inert-v1'
SSH_V1 = 'openssh-host-keys-v1'
SSH_V2 = 'openssh-host-keys-v2.'
AUTHORITIES = {'manifest', 'secure_boot', 'verity', 'pcr_policy'}


MAX_STATE_CONSUMERS = 64
MAX_READER_FORMATS = 8
MAX_GENERATION = 999_999_999
MAX_RELEASE_SEQUENCE = 999_999_999


IMAGE_IDENTITY_FIELDS = {'image_id', 'deployment_sequence', 'configuration_sha256', 'uki_name'}


def installed_identity(value: dict) -> dict:
    """Validate and extract the installed image identity used to bind update operations."""
    require(
        isinstance(value.get('image_id'), str)
        and re.fullmatch(r'[a-z][a-z0-9-]{0,47}', value['image_id'])
        and type(value.get('deployment_sequence')) is int
        and 1 <= value['deployment_sequence'] <= MAX_DEPLOYMENT_SEQUENCE
        and isinstance(value.get('configuration_sha256'), str)
        and re.fullmatch(r'[0-9a-f]{64}', value['configuration_sha256'])
        and value.get('uki_name') == f'{value["image_id"]}_{value["deployment_sequence"]}.efi',
        'Invalid image operation identity.',
    )
    return {key: value[key] for key in IMAGE_IDENTITY_FIELDS}


def local_recovery(contract: dict) -> bool:
    """Identify images which discover their verified fallback at staging time."""
    return contract.get('recovery') == {'mode': 'local-v1'}


def _consumer_fields(name: str) -> set[str]:
    base = {'reads', 'writes'}
    if name == 'ssh_identity':
        return base | {'generation', 'fingerprint'}
    if name == 'router_policy':
        return base | {'previous_image'}
    return base


def _policy_contract(item: dict) -> None:
    formats = {POLICY_INERT, POLICY_HISTORY}
    require(
        item['writes'] in formats
        and set(item['reads']) == formats
        and (
            (
                item['writes'] == POLICY_HISTORY
                and isinstance(item.get('previous_image'), str)
                and HEX.fullmatch(item['previous_image'])
            )
            or (item['writes'] == POLICY_INERT and 'previous_image' not in item)
        ),
        'Invalid rollback and emergency disable contract.',
    )


def check_policy_reader(writer: dict, reader: dict) -> None:
    """Require inert or compatible fallback code for enforcing slots."""
    if writer['state'].get('router_policy', {}).get('writes') == POLICY_HISTORY:
        require(
            POLICY_HISTORY in reader['state'].get('router_policy', {}).get('reads', []),
            'Fallback lacks the shared policy history and emergency disable contract.',
        )


def check_policy_predecessor(candidate: dict, manifest_sha256: str) -> None:
    """Compare the reviewed predecessor with the authenticated fallback manifest."""
    policy = candidate['state'].get('router_policy', {})
    if policy.get('writes') == POLICY_HISTORY:
        require(
            manifest_sha256 == policy['previous_image'],
            'Fallback differs from the policy migration preview.',
        )


def validate(value: dict) -> dict:
    """Check the image target, state consumers, authorities and optional fallback binding."""
    fields = {'schema', 'machine_id', 'state', 'trust'}
    require(
        isinstance(value, dict) and fields <= set(value) <= fields | {'recovery'},
        'Image contract fields differ.',
    )
    require(
        type(value['schema']) is int
        and value['schema'] == 1
        and isinstance(value['machine_id'], str)
        and re.fullmatch(r'[0-9a-f]{32}', value['machine_id']),
        'Invalid image contract target.',
    )

    state = value['state']
    require(
        isinstance(state, dict) and 1 <= len(state) <= MAX_STATE_CONSUMERS,
        'Invalid state consumer inventory.',
    )
    for name, item in state.items():
        require(
            isinstance(name, str)
            and re.fullmatch(r'[a-z][a-z0-9_-]{0,63}', name)
            and isinstance(item, dict)
            and {'writes', 'reads'} <= set(item) <= _consumer_fields(name)
            and isinstance(item['writes'], str)
            and FORMAT.fullmatch(item['writes'])
            and isinstance(item['reads'], list)
            and 1 <= len(item['reads']) <= MAX_READER_FORMATS
            and all(isinstance(fmt, str) and FORMAT.fullmatch(fmt) for fmt in item['reads'])
            and len(set(item['reads'])) == len(item['reads'])
            and item['writes'] in item['reads'],
            'Invalid state reader/writer contract.',
        )
        if name == 'router_policy':
            _policy_contract(item)
        if name == 'ssh_identity' and ('generation' in item or 'fingerprint' in item):
            require(
                item['writes'].startswith(SSH_V2)
                and isinstance(item.get('generation'), str)
                and (
                    re.fullmatch(r'[a-f0-9]{32}', item['generation'])
                    or (item['generation'] == 'retain' and 'fingerprint' in item)
                )
                and (
                    'fingerprint' not in item
                    or (
                        isinstance(item['fingerprint'], str)
                        and re.fullmatch(
                            r'SHA256:[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]', item['fingerprint']
                        )
                    )
                ),
                'Invalid signed SSH host-key rotation policy.',
            )

    trust = value['trust']
    require(
        isinstance(trust, dict)
        and set(trust) == {'generation', 'authorities', 'transition'}
        and type(trust['generation']) is int
        and 1 <= trust['generation'] <= MAX_GENERATION
        and trust['transition'] == 'steady'
        and isinstance(trust['authorities'], dict)
        and set(trust['authorities']) == AUTHORITIES
        and all(
            item is None or (isinstance(item, str) and HEX.fullmatch(item))
            for item in trust['authorities'].values()
        ),
        'Unsupported image trust contract.',
    )

    recovery = value.get('recovery')
    if recovery is not None and not local_recovery(value):
        require(
            isinstance(recovery, dict)
            and set(recovery) == {'image_id', 'sequence', 'binding'}
            and isinstance(recovery['image_id'], str)
            and re.fullmatch(r'[a-z][a-z0-9-]{0,47}', recovery['image_id'])
            and type(recovery['sequence']) is int
            and 1 <= recovery['sequence'] <= MAX_RELEASE_SEQUENCE,
            'Invalid image recovery contract.',
        )
        validate_fallback_binding(
            recovery['binding'], image=recovery['image_id'], current_sequence=recovery['sequence']
        )
    return value


def core(value: dict) -> dict:
    """Exclude per-image recovery bindings when comparing persistent state."""
    validate(value)
    return {key: value[key] for key in ('schema', 'machine_id', 'state', 'trust')}


def check_ssh_reader(writer: dict, reader: dict) -> None:
    """Ensure the reader can retain the signing image's selected SSH host identity."""
    source = writer['state'].get('ssh_identity', {})
    if not source.get('writes', '').startswith(SSH_V2):
        return
    target = reader['state'].get('ssh_identity', {})
    require(
        source['writes'] in target.get('reads', []),
        'SSH rotation requires a transactional reader for the same persistent directory.',
    )
    if 'fingerprint' in target and 'generation' in source:
        require(
            source['generation'] == target['generation']
            and source.get('fingerprint', target['fingerprint']) == target['fingerprint'],
            "SSH rotation conflicts with the other image's pinned host identity.",
        )


def compatible(current: dict, candidate: dict) -> None:
    """Check that both images can boot against the same trust and retained state."""
    validate(current)
    validate(candidate)
    require(
        current['machine_id'] == candidate['machine_id'],
        'Image belongs to another machine identity.',
    )
    require(
        current['trust'] == candidate['trust'],
        'Trust changes require a qualified transition image; steady updates cannot rotate '
        'authority.',
    )

    check_policy_reader(current, candidate)
    check_policy_reader(candidate, current)
    check_ssh_reader(current, candidate)
    check_ssh_reader(candidate, current)

    for name in current['state'].keys() & candidate['state'].keys():
        before, after = current['state'][name], candidate['state'][name]
        require(before['writes'] in after['reads'], 'Candidate cannot read retained state.')
        require(
            after['writes'] in before['reads'], 'Accepted fallback cannot read candidate state.'
        )
