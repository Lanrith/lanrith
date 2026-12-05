"""Admit fixed read-only observation endpoints, never mutation or journal access."""

import re

from lanrith.contracts.release.release import require

MIN_OBSERVER_ID = 100
MAX_OBSERVER_ID = 59_999
SUPPORTED_SERVICES = ('policy', 'logs', 'dns', 'firewall')


def validate_observer(observer: dict) -> None:
    """Validate the reader identity before writing its unit and observation manifest."""
    require(
        isinstance(observer, dict)
        and set(observer) == {'user', 'uid', 'gid'}
        and isinstance(observer['user'], str)
        and re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', observer['user'])
        and all(
            type(observer[key]) is int and MIN_OBSERVER_ID <= observer[key] <= MAX_OBSERVER_ID
            for key in ('uid', 'gid')
        ),
        'Invalid observation reader identity.',
    )


def declarations(value: list, identities: dict) -> list:
    """Validate the identities requesting extension observations."""
    require(
        isinstance(value, list) and len(value) <= len(SUPPORTED_SERVICES),
        'Integration observations must select at most four supported endpoints.',
    )
    users = {entry['name']: entry for entry in identities['users']}
    groups = {entry['gid'] for entry in identities['groups']}
    result = []
    for entry in value:
        require(
            isinstance(entry, dict)
            and set(entry) == {'service', 'user'}
            and entry['service'] in SUPPORTED_SERVICES
            and isinstance(entry['user'], str)
            and entry['user'] in users,
            'Invalid integration observation declaration.',
        )
        user = users[entry['user']]
        require(user['gid'] in groups, 'Observation reader needs an extension-owned primary group.')
        require(
            not any(item['service'] == entry['service'] for item in result),
            'An observation endpoint may be selected only once.',
        )
        result.append(
            {'service': entry['service'], **{key: user[key] for key in ('name', 'uid', 'gid')}}
        )
    return result


def resolve(
    configuration: dict, declarations: list[list[dict]], *, service: str = 'policy'
) -> dict | None:
    """Select the extension account authorized to read the service observations."""
    require(service in SUPPORTED_SERVICES, 'Unsupported observation endpoint.')
    readers = [
        entry
        for declaration in declarations
        for entry in declaration
        if entry['service'] == service
    ]
    require(len(readers) <= 1, 'Only one admitted reader per observation endpoint is supported.')
    if not readers:
        return None
    selected = (
        {'enabled': True}
        if service == 'firewall'
        else configuration.get('identity', {}).get('policy', {})
        if service == 'policy'
        else configuration.get('services', {}).get('dns', {})
        if service == 'dns'
        else configuration.get('observability', {}).get('logs', {})
    )
    require(selected.get('enabled', False), 'Observations require the selected component.')
    reader = readers[0]
    return {'user': reader['name'], 'uid': reader['uid'], 'gid': reader['gid']}
