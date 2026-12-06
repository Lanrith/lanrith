"""Validate owner credential source declarations."""

import re
from pathlib import Path

from lanrith.contracts.release.release import require

MAX_CREDENTIALS = 512
ENV_SOURCE = re.compile(r'\$\{(LANRITH_SERVICE_[A-Z0-9_]+)\}')


def sources(value: dict[str, object]) -> dict[str, dict[str, str]]:
    """Validate the names and absolute paths of build-host credential files."""
    selected = value.get('credentials', {})
    require(
        isinstance(selected, dict) and len(selected) <= MAX_CREDENTIALS,
        'Invalid build credential sources.',
    )
    result = {}
    for name, item in selected.items():
        require(
            isinstance(name, str)
            and re.fullmatch(r'(?:[a-z][a-z0-9-]{0,47}/)?[a-z][a-z0-9_-]{0,63}', name),
            'Invalid build credential reference.',
        )
        if isinstance(item, str):
            match = ENV_SOURCE.fullmatch(item)
            require(
                match and match[1] != 'LANRITH_SERVICE_CREDENTIALS',
                'Expected a service environment reference for ' + name + '.',
            )
            result[name] = {'env': match[1]}
            continue

        require(
            isinstance(item, dict) and set(item) == {'file'} and isinstance(item['file'], str),
            'Credential sources require a reference and a file path; '
            'inline values are not supported.',
        )
        path = Path(item['file'])
        require(
            path.is_absolute()
            and str(path) == item['file']
            and '..' not in path.parts
            and re.fullmatch(r'/[A-Za-z0-9_./+-]{1,2047}', item['file']),
            'Build credential source paths must be absolute and canonical.',
        )
        result[name] = item
    return result
