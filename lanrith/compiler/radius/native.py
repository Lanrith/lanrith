"""Render native client and upstream configuration from admitted RADIUS credentials."""


def clients_configuration(policy: dict, secrets: dict[str, str]) -> str:
    """Render the admitted NAS clients and their selected shared secrets."""
    lines = []
    for client in policy['clients']:
        lines += [
            'client ' + client['name'] + ' {',
            '    ipaddr = ' + client['address'],
            '    proto = udp',
            '    secret = "' + secrets[client['credential_name']] + '"',
            '    require_message_authenticator = yes',
            '    shortname = ' + client['name'],
            '}',
        ]
    return '\n'.join(lines) + '\n'


def proxy_configuration(policy: dict, secrets: dict[str, str]) -> str:
    """Render the upstream RADIUS pool and its realm configuration."""
    if 'proxy' not in policy:
        return 'proxy server {\n    default_fallback = no\n}\n'
    proxy = policy['proxy']
    address_field = 'ipv6addr' if ':' in proxy['address'] else 'ipaddr'
    lines = [
        'proxy server {',
        '    default_fallback = no',
        *(['    wake_all_if_all_dead = yes'] if policy['fallback_clients'] else []),
        '}',
        'home_server lanrith_upstream {',
        '    type = auth',
        '    ' + address_field + ' = ' + proxy['address'],
        '    port = 1812',
        '    proto = udp',
        '    secret = "' + secrets[proxy['credential_name']] + '"',
        '    src_ipaddr = ' + proxy['source'],
        '    require_message_authenticator = yes',
        *(
            ['    response_window = ' + str(proxy['response_window']), '    status_check = none']
            if policy['fallback_clients'] or 'scopes' in policy
            else []
        ),
        '}',
        'home_server_pool lanrith_pool {',
        '    type = fail-over',
        '    home_server = lanrith_upstream',
    ]
    lines += [
        '}',
        'realm lanrith {',
        '    auth_pool = lanrith_pool',
        '    nostrip',
        '}',
        'realm NULL {',
        '    auth_pool = lanrith_pool',
        '}',
        'realm DEFAULT {',
        '    auth_pool = lanrith_pool',
        '}',
    ]
    return '\n'.join(lines) + '\n'
