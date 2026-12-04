"""Synthetic credentials declarations shared by unit and qualification tests."""

import base64
from pathlib import Path

from lanrith.compiler import render as config
from lanrith.compiler.credentials import credential_config
from lanrith.contracts.snmp import credentials as snmp_credentials
from tests.support.credentials.catalog import declaration


def fixture(root: Path, value: dict | None = None) -> dict:
    """Write synthetic credential sources and return the normalized image configuration."""
    value = config.normalize(declaration() if value is None else value)
    native = {
        'tsig-base64': base64.b64encode(b'fake-test-key-for-image-only-00000') + b'\n',
        'bgp-token': b'synthetic-bgp-secret\n',
        'radius-secret': b'A' * 32 + b'\n',
        'directory-password': b'synthetic-directory-password\n',
        'log-password': b'synthetic-log-password\n',
    }
    value['credentials'] = {}
    for item in credential_config.catalog(value)['credentials']:
        raw = native.get(item['format'])
        if item['format'] == 'snmp-user':
            raw = snmp_credentials.configuration(
                {
                    'username': 'synthetic-monitor',
                    'auth_protocol': 'SHA-256',
                    'priv_protocol': 'AES',
                    'auth_password': 'synthetic-auth-password',
                    'priv_password': 'synthetic-priv-password',
                },
                item['parameters']['header'],
            )
        path = root / item['reference']
        path.write_bytes(raw)
        path.chmod(0o600)
        value['credentials'][item['reference']] = {'file': str(path)}
    return value
