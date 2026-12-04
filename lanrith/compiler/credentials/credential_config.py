"""Project active credential consumers into an image-owned provisioning catalog."""

from pathlib import PurePosixPath

from lanrith.compiler.credentials import bindings
from lanrith.compiler.credentials.units import image_gate
from lanrith.compiler.dns import authoritative
from lanrith.contracts.credentials.credential_values import (
    FORMAT_UNITS,
    FORMATS,
    STARTUP_UNITS,
    UNITS,
    consumer_units,
    validate_catalog,
)
from lanrith.contracts.release.release import canonical, require

__all__ = ['FORMATS', 'UNITS', 'catalog', 'encoded', 'image_gate', 'render']


def _bgp_credentials(value: dict) -> list[str]:
    bgp = value.get('routing', {}).get('bgp', {})
    if not bgp.get('enabled', False):
        return []
    return [group['credential'] for group in bgp['peer_groups'].values() if 'credential' in group]


def catalog(value: dict) -> dict:
    """Build the ordered catalog of credentials admitted to the image."""
    credentials, units = {}, set()

    def add(reference: str, kind: str, parameters: dict | None = None) -> None:
        item = {
            'reference': reference,
            'path': bindings.credential_path(value, reference),
            'format': kind,
            'parameters': parameters or {},
        }
        require(
            reference not in credentials or credentials[reference] == item,
            'One credential reference cannot have different provisioning grammars.',
        )
        credentials[reference] = item
        units.update(FORMAT_UNITS[kind])

    for writer in authoritative.writers(value).values():
        add(writer['credential'], 'tsig-base64')
    for reference in _bgp_credentials(value):
        add(reference, 'bgp-token')

    identity = value.get('identity', {})
    policy = identity.get('policy', {})
    if policy.get('enabled', False):
        directory = identity['directories'][policy['directory']]
        add(directory['credential'], 'directory-password')
    radius = identity.get('radius', {})
    if radius.get('enabled', False):
        for consumer in [*radius['clients'].values(), radius['proxy']]:
            add(consumer['credential'], 'radius-secret')
    logs = value.get('observability', {}).get('logs', {})
    if logs.get('enabled', False) and 'credential' in logs:
        add(logs['credential'], 'log-password')
    snmp = value.get('observability', {}).get('snmp', {})
    if snmp.get('enabled', False):
        add(
            snmp['credential'],
            'snmp-user',
            {
                'username': snmp['username'],
                'header': bindings.credential_header(value, snmp['credential']),
            },
        )
    return validate_catalog(
        {
            'schema': 1,
            'credentials': [credentials[name] for name in sorted(credentials)],
            'units': sorted(units),
        }
    )


def encoded(value: dict) -> bytes:
    """No values, source YAML, inactive consumers or controller inputs are emitted."""
    return canonical(catalog(value))


def render(value: dict) -> dict:
    """Generate credential metadata and the corresponding image files."""
    result = catalog(value)
    if not result['credentials']:
        return {}
    if 'credentials' in value:
        files = {
            'usr/share/lanrith/credentials.json': canonical(result).decode(),
            'usr/lib/systemd/system/lanrith-credential-ready.service': image_gate(
                '/usr/bin/lanrith-credentials gate'
            ),
        }
        for kind in sorted({item['format'] for item in result['credentials']}):
            gate = 'lanrith-credential-' + kind + '.service'
            files['usr/lib/systemd/system/' + gate] = image_gate(
                '/usr/bin/lanrith-credentials gate ' + kind
            )
            for unit in STARTUP_UNITS[kind]:
                files['etc/systemd/system/' + unit + '.d/50-lanrith-credentials.conf'] = (
                    '[Unit]\nRequires=' + gate + '\nAfter=' + gate + '\n'
                )
        return files
    control = '/var/lib/lanrith/credential-provisioning'
    directories = sorted({str(PurePosixPath(i['path']).parent) for i in result['credentials']})
    hardening = (
        'UMask=0077\nNoNewPrivileges=yes\nCapabilityBoundingSet=\nAmbientCapabilities=\n'
        'ProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\nPrivateDevices=yes\n'
        'PrivateNetwork=yes\n'
        'ProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectKernelLogs=yes\n'
        'ProtectControlGroups=yes\n'
        'RestrictAddressFamilies=AF_UNIX\nRestrictNamespaces=yes\nRestrictRealtime=yes\n'
        'RestrictSUIDSGID=yes\nLockPersonality=yes\nMemoryDenyWriteExecute=yes\n'
        'SystemCallArchitectures=native\nTasksMax=16\nMemoryMax=128M\nMemorySwapMax=0\n'
        'LimitNOFILE=128\nLimitCORE=0\n'
    )
    files = {
        'usr/share/lanrith/credentials.json': canonical(result).decode(),
        'usr/lib/systemd/system/lanrith-credential-setup.service': (
            '[Unit]\nDescription=Prepare protected credential state\nDefaultDependencies=no\n'
            'Requires=local-fs.target\nAfter=local-fs.target\n'
            'Before=lanrith-credentials.socket lanrith-credential-ready.service shutdown.target\n'
            'Conflicts=shutdown.target\n\n[Service]\nType=oneshot\nRemainAfterExit=yes\n'
            'ExecStart=/usr/bin/lanrith-credentials setup\nTimeoutStartSec=60s\n'
            'ReadWritePaths=/var/lib /var/cache\n' + hardening
        ),
        'usr/lib/systemd/system/lanrith-credential-ready.service': (
            '[Unit]\nDescription=Wait for a complete credential set\nDefaultDependencies=no\n'
            'Requires=lanrith-credential-setup.service\nAfter=lanrith-credential-setup.service\n'
            'Before=shutdown.target\nConflicts=shutdown.target\n'
            '\n[Service]\nType=oneshot\nRemainAfterExit=yes\n'
            'ExecStart=/usr/bin/lanrith-credentials gate\nTimeoutStartSec=610s\n'
            'ReadWritePaths=' + control + '\n' + hardening
        ),
        'usr/lib/systemd/system/lanrith-credentials.socket': (
            '[Unit]\nDescription=Operator credential provisioning socket\n'
            'Requires=lanrith-credential-setup.service\nAfter=lanrith-credential-setup.service\n'
            '\n[Socket]\nListenStream=/run/lanrith-credentials.sock\n'
            f'SocketUser={value["administration"]["username"]}\nSocketMode=0600\n'
            'Accept=yes\nMaxConnections=4\nBacklog=4\nRemoveOnStop=yes\n'
            '\n[Install]\nWantedBy=sockets.target\n'
        ),
        'usr/lib/systemd/system/lanrith-credentials@.service': (
            '[Unit]\nDescription=Bounded operator credential provisioning\n'
            'CollectMode=inactive-or-failed\n'
            'Requires=lanrith-credential-setup.service\nAfter=lanrith-credential-setup.service\n'
            '\n[Service]\nType=exec\nExecStart=/usr/bin/lanrith-credentials serve\n'
            'StandardInput=socket\nStandardOutput=journal\nStandardError=journal\n'
            'RuntimeMaxSec=300s\nTimeoutStopSec=15s\nKillMode=control-group\n'
            'ReadWritePaths=' + control + ' ' + ' '.join(directories) + '\n' + hardening
        ),
    }
    for unit in consumer_units(result):
        files['etc/systemd/system/' + unit + '.d/50-lanrith-credentials.conf'] = (
            '[Unit]\nRequires=lanrith-credential-ready.service\n'
            'After=lanrith-credential-ready.service\n'
        )
    return files
