"""Synthetic extensions declarations shared by unit and qualification tests."""

import hashlib
from pathlib import Path

from lanrith.contracts.release.release import canonical, file_record

IDENTITIES = {
    'users': [{'name': 'example-agent', 'uid': 1801, 'gid': 1801}],
    'groups': [{'name': 'example-agent', 'gid': 1801}],
}


def manifest(root: Path, *, network: dict | None = None, **extra: object) -> str:
    """Write the fixture extension and return the digest of its manifest."""
    name = 'usr/lib/systemd/system/example-agent.service'
    path = root / 'root' / name
    path.parent.mkdir(parents=True)
    path.write_text(
        '[Unit]\nAfter=network.target nftables.service\n'
        '[Service]\nUser=example-agent\nExecStart=/usr/bin/false\n'
    )
    path.chmod(0o644)
    record = file_record(path)
    record.pop('name')
    value = {
        'schema': 1,
        'id': 'example-observer',
        'features': [],
        'health_units': [],
        'start_units': ['example-agent.service'],
        'identities': IDENTITIES,
        'files': {name: {**record, 'mode': 0o644}},
        'network': network or {},
        **extra,
    }
    encoded = canonical(value)
    (root / 'extension.json').write_bytes(encoded)
    return hashlib.sha256(encoded).hexdigest()
