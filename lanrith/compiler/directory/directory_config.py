"""Compile exact directory-reader connectivity and credential-free TLS probes."""

import ipaddress as ip
import re
from urllib.parse import urlsplit

from lanrith.compiler import intent
from lanrith.compiler.credentials import bindings
from lanrith.compiler.firewall.sets import values
from lanrith.compiler.network import service_plane
from lanrith.compiler.validation import enabled, integer, text
from lanrith.contracts.directory import directory_settings
from lanrith.contracts.release.release import ReleaseError, canonical, require

MAX_ENDPOINT_ADDRESSES = 8
HOST = re.compile(
    r'(?=.{1,253}\Z)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
    r'(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\Z'
)


def validate(identity: dict) -> None:
    """Validate declared directory readers and their TLS endpoints."""
    directories = intent.named(identity.get('directories', {}), 16)
    for name, directory in directories.items():
        intent.fields(
            directory,
            {
                'enabled',
                'url',
                'addresses',
                'base_dn',
                'bind_dn',
                'credential',
                'ca_file',
                'source_service',
                'search_mode',
                'mapping',
            },
            {'url', 'base_dn', 'bind_dn', 'credential', 'ca_file'},
        )
        if 'source_service' in directory:
            radius = identity.get('radius', {})
            policy = identity.get('additive', {})
            reader = (
                isinstance(policy, dict)
                and policy.get('mode') in ('shadow', 'enforce')
                and policy.get('directory') == name
            )
            require(
                directory['source_service'] == 'radius'
                and isinstance(radius, dict)
                and radius.get('enabled') is True
                and isinstance(radius.get('admission'), dict)
                and (
                    radius['admission'].get('directory') == name
                    or (reader and 'scopes' in radius['admission'])
                ),
                'A directory source service requires enabled RADIUS and the selected directory.',
            )
        enabled(directory)
        url = urlsplit(text(directory['url']))
        require(
            url.scheme in ('ldap+starttls', 'ldaps')
            and url.hostname
            and not url.username
            and not url.password
            and not url.query
            and not url.fragment
            and url.path in ('', '/'),
            'Directory requires verified StartTLS or LDAPS without embedded credentials.',
        )
        integer(
            url.port if url.port is not None else (636 if url.scheme == 'ldaps' else 389), 1, 65535
        )
        endpoint(directory)
        try:
            directory_settings.reader_options(directory)
        except ValueError as error:
            raise ReleaseError(str(error)) from error
        text(directory['base_dn'])
        text(directory['bind_dn'])
        bindings.validate_reference(directory['credential'])
        require(
            re.fullmatch(r'trust/[a-zA-Z0-9_.-]+\.pem', text(directory['ca_file'])),
            'CA must reference a protected trust file.',
        )


def require_enabled(directories: dict, key: str) -> None:
    """Require the named directory to be available to its consumer."""
    require(
        isinstance(key, str) and key in directories and enabled(directories[key]),
        'Integration references an unknown or disabled directory.',
    )


def selected(value: dict) -> dict | None:
    """Look up the directory used by the firewall policy reader or VLAN placement."""
    identity = value.get('identity', {})
    additive = identity.get('additive', {})
    if additive.get('mode') in ('shadow', 'enforce'):
        return identity['directories'][additive['directory']]
    policy = identity.get('policy', {})
    if policy.get('enabled', False):
        return identity['directories'][policy['directory']]
    radius = identity.get('radius', {})
    if radius.get('enabled') and 'vlan_groups' in radius['admission']:
        return identity['directories'][radius['admission']['directory']]
    return None


def endpoint(settings: dict) -> dict:
    """Resolve the TLS mode, port and pinned unicast addresses of a directory reader."""
    url = urlsplit(settings['url'])
    host = url.hostname
    require(
        isinstance(host, str) and '%' not in host, 'Directory endpoint cannot use a scoped address.'
    )
    try:
        literal = ip.ip_address(host)
    except ValueError:
        literal = None
        require(
            HOST.fullmatch(host) and not host.replace('.', '').isdigit(),
            'Directory hostname differs.',
        )

    raw = settings.get('addresses', [str(literal)] if literal is not None else [])
    require(
        isinstance(raw, list)
        and 1 <= len(raw) <= MAX_ENDPOINT_ADDRESSES
        and all(isinstance(a, str) and '%' not in a for a in raw),
        'A named directory endpoint needs one to eight pinned IP addresses.',
    )
    try:
        addresses = [ip.ip_address(a) for a in raw]
    except ValueError as error:
        msg = 'Directory address pins must be IP addresses.'
        raise ReleaseError(msg) from error
    require(
        len(set(addresses)) == len(addresses) and (literal is None or addresses == [literal]),
        'Directory address pins differ from the endpoint.',
    )

    for address in addresses:
        forbidden = (
            ('0.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16', '224.0.0.0/3')
            if isinstance(address, ip.IPv4Address)
            else ('::/128', '::1/128', '::ffff:0:0/96', 'fe80::/10', 'ff00::/8')
        )
        require(
            not any(address in ip.ip_network(prefix) for prefix in forbidden),
            'Directory address needs an ordinary unicast endpoint.',
        )
    return {
        'host': str(literal) if literal is not None else host,
        'port': url.port if url.port is not None else (636 if url.scheme == 'ldaps' else 389),
        'mode': 'ldaps' if url.scheme == 'ldaps' else 'starttls',
        'addresses': sorted(str(a) for a in addresses),
    }


def paths(value: dict) -> list:
    """Find the host attachment and allowed source addresses for every pinned endpoint."""
    settings = selected(value)
    if settings is None:
        return []
    target = endpoint(settings)
    local = {
        ip.ip_interface(a).ip
        for network in value['networks'].values()
        for a in intent.gateway_addresses(network)
    }
    local.update(ip.ip_interface(a).ip for a in value['uplink'].get('addresses', []))
    protected = intent.service_networks(value)
    protected += [
        ip.ip_network(component[key])
        for component in intent.translations(value).values()
        for key in ('prefix', 'pool')
    ]

    result = []
    for address in target['addresses']:
        destination = ip.ip_address(address)
        require(
            destination not in local
            and not any(destination.version == p.version and destination in p for p in protected),
            'Directory endpoint cannot claim a router, managed service or translator identity.',
        )
        network = value['networks'][service_plane.destination_network(value, address)]
        require(
            network.get('forwarding', True) and 'namespace' not in network,
            'Directory endpoint needs an ordinary host attachment.',
        )
        sources = sorted(
            {
                str(ip.ip_interface(a).ip)
                for a in intent.gateway_addresses(network)
                if ip.ip_interface(a).version == destination.version
            }
        )
        require(sources, 'Directory attachment needs an address in the endpoint family.')
        result.append(
            {
                'interface': network['name'],
                'address': address,
                'sources': sources,
                'port': target['port'],
            }
        )
    return result


def firewall_rules(value: dict) -> tuple:
    """Admit host clients first and optionally select their on-wire service address."""
    identities = (
        '{ "router-policy-reader", "lanrith-directory-health" }'
        if value.get('observability', {}).get('metrics', {}).get('enabled', False)
        and value.get('identity', {}).get('policy', {}).get('enabled', False)
        else '"router-policy-reader"'
    )
    output, translations = [], []
    for path in paths(value):
        destination = ip.ip_address(path['address'])
        spelling = 'ip6' if isinstance(destination, ip.IPv6Address) else 'ip'
        match = (
            f'meta skuid {identities} oifname "{path["interface"]}" '
            f'{spelling} saddr {values(path["sources"])} {spelling} daddr {path["address"]} '
            f'tcp dport {path["port"]}'
        )
        output.append(f'  {match} accept')
        service = selected(value).get('source_service')
        if service:
            # Managed IPv6 identities use their stable private address for internal dependencies.
            source = next(
                a
                for a in intent.service_addresses(value, service)
                if ip.ip_address(a).version == destination.version
            )
            translations.append(f'  meta iif 0 {match} snat {spelling} to {source}')

    if translations:
        translations = [
            ' chain directory_source { type nat hook postrouting priority srcnat; policy accept;',
            *translations,
            ' }',
        ]
    return output, translations


def hosts(value: dict) -> str:
    """Render static host entries for a directory named in its TLS certificate."""
    settings = selected(value)
    if settings is None:
        return ''
    target = endpoint(settings)
    if target['host'] in target['addresses']:
        return ''
    require(
        target['host'] not in {'localhost', 'ip6-localhost', 'ip6-loopback', value['hostname']},
        'Directory hostname conflicts with a local host identity.',
    )
    return ''.join(address + ' ' + target['host'] + '\n' for address in target['addresses'])


def render(value: dict) -> dict:
    """Install the credential-free directory probe when metrics and a reader are enabled."""
    settings = selected(value)
    if settings is None:
        return {}
    paths(value)
    if not (
        value.get('observability', {}).get('metrics', {}).get('enabled', False)
        and value['identity'].get('policy', {}).get('enabled', False)
    ):
        return {}
    policy = {
        'schema': 1,
        **endpoint(settings),
        'ca_file': '/usr/share/lanrith/' + settings['ca_file'],
    }
    return {
        'usr/share/lanrith/directory-health.json': canonical(policy).decode(),
        'usr/lib/sysusers.d/80-lanrith-directory-health.conf': (
            'u lanrith-directory-health - "Directory TLS observer" /\n'
        ),
        'usr/lib/systemd/system/lanrith-directory-health.service': (
            '[Unit]\nDescription=Observe verified directory TLS without credentials\n'
            'Requires=nftables.service\nBindsTo=nftables.service\nAfter=nftables.service '
            'systemd-networkd.service\n'
            '[Service]\nType=oneshot\nUser=lanrith-directory-health\n'
            'Group=lanrith-directory-health\n'
            'ExecStart=/usr/lib/lanrith/directory-health\n'
            'RuntimeDirectory=lanrith-directory-health\nRuntimeDirectoryMode=0750\n'
            'RuntimeDirectoryPreserve=yes\nUMask=0027\nTimeoutStartSec=20s\n'
            'NoNewPrivileges=yes\nCapabilityBoundingSet=\nProtectSystem=strict\nProtectHome=yes\n'
            'PrivateTmp=yes\nPrivateDevices=yes\nProtectKernelTunables=yes\n'
            'ProtectKernelModules=yes\n'
            'ProtectKernelLogs=yes\nProtectControlGroups=yes\n'
            'InaccessiblePaths=-/run/router-policy-reader -/run/router-policy-ipc '
            '-/var/lib/lanrith\n'
            'ReadWritePaths=/run/lanrith-directory-health\n'
            'RestrictAddressFamilies=AF_INET AF_INET6\nRestrictNamespaces=yes\n'
            'RestrictRealtime=yes\nRestrictSUIDSGID=yes\nLockPersonality=yes\n'
            'MemoryMax=64M\nMemorySwapMax=0\nTasksMax=8\nLimitNOFILE=64\n'
        ),
        'usr/lib/systemd/system/lanrith-directory-health.timer': (
            '[Unit]\nDescription=Refresh verified directory TLS observations\n'
            '[Timer]\nOnBootSec=10s\nOnUnitActiveSec=30s\nRandomizedDelaySec=5s\nAccuracySec=1s\n'
            'Unit=lanrith-directory-health.service\n[Install]\nWantedBy=timers.target\n'
        ),
    }
