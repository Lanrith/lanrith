"""Generate a MAC-only FreeRADIUS virtual server with scoped placement."""

import re

from lanrith.compiler.radius import observation, scopes
from lanrith.contracts.release.release import canonical

PREFIX = 'etc/freeradius/3.0/'
EXEC = '/usr/lib/lanrith/radius-admission'
ACCT_FIELDS = (
    '%{client:shortname}',
    '%{request:Acct-Status-Type}',
    '%l',
    '%{control:Tmp-String-5}',
    '%{hex:&request:Acct-Session-Id}',
    '%{control:Tmp-String-2}',
    '%{hex:&request:Calling-Station-Id}',
    '%{hex:&request:Tunnel-Private-Group-Id}',
    '%{integer:&request:Event-Timestamp}',
    '%{request:Acct-Delay-Time}',
    '%{request:Acct-Session-Time}',
    '%{request:Framed-IP-Address}',
    '%{request:Framed-IPv6-Address[*]}',
)


def _condition(scope: dict) -> str:
    conditions = ['"%{client:shortname}" == "' + scope['nas'] + '"']
    conditions.append('!&request:NAS-Port-Type[1]')
    if scope['kind'] == 'wired_mab':
        conditions.extend(
            [
                '!&request:NAS-Port[1]',
                '(!&request:NAS-Port-Type || &request:NAS-Port-Type == Ethernet)',
            ]
        )
        if 'port' in scope:
            conditions.append(f'&request:NAS-Port == {scope["port"]}')
    else:
        conditions.extend(
            [
                '!&request:Called-Station-Id[1]',
                (
                    '(!&request:NAS-Port-Type || &request:NAS-Port-Type == Wireless-802.11 || '
                    '&request:NAS-Port-Type == Wireless-Other)'
                ),
            ]
        )
        if 'ssid' in scope:
            # Only the constant BSSID grammar is a pattern. Compare the
            # owner-provided SSID as exact bytes, including punctuation.
            ssid = scope['ssid'].encode().hex()
            called = '"%{hex:&request:Called-Station-Id}"'
            conditions.extend(
                [
                    '&request:Called-Station-Id',
                    (
                        f'({called} =~ /^{ssid}$/i || '
                        f'(&request:Called-Station-Id =~ /^{scopes.BSSID}:/ && '
                        f'{called} =~ /^[0-9a-f]{{34}}3a{ssid}$/i))'
                    ),
                ]
            )
    return ' && '.join(conditions)


def _select(policy: dict) -> str:
    lines = []
    # A Stop can omit the attachment. Select the echo format by authenticated
    # sender, independently of the SSID or port needed by Start and Interim.
    for client in policy['clients']:
        if client.get('accounting_correlation') == 'reply_username':
            lines.extend(
                [
                    f'        if ("%{{client:shortname}}" == "{client["name"]}") {{',
                    '            update control {',
                    '                Tmp-Integer-9 := 1',
                    '            }',
                    '        }',
                ]
            )

    for index, (name, scope) in enumerate(policy['scopes'].items()):
        keyword = 'elsif' if index else 'if'
        lines.extend(
            [
                f'        {keyword} ({_condition(scope)}) {{',
                '            update control {',
                f'                Tmp-String-2 := "{name}"',
                *(['                Tmp-Integer-8 := 1'] if scope['outage_cache'] else []),
                '            }',
                '        }',
            ]
        )
    return '\n'.join(lines)


def _listeners(policy: dict) -> str:
    lines = []
    for address in policy['listeners']:
        field = 'ipv6addr' if ':' in address else 'ipaddr'
        for kind, port in [('auth', 1812), ('acct', 1813)]:
            lines.extend(
                [
                    '    listen {',
                    f'        type = {kind}',
                    f'        {field} = {address}',
                    f'        port = {port}',
                    '    }',
                ]
            )
    return '\n'.join(lines)


def _accounting(policy: dict) -> str:
    # RFC 2865 sections 5.1 and 5.25. Decode the selected echo only. Matching
    # the hex expansion checks the entire User-Name, including embedded NULs.
    # The journal also validates the 48 lowercase hex characters of the token.
    return (
        """    accounting {
"""
        + _select(policy)
        + """
        if (&control:Tmp-Integer-9 == 1) {
            if (!&request:User-Name[1] &&
                "%{hex:&request:User-Name}" =~ /^6c72312d([0-9a-f]{96})$/) {
                update control {
                    Tmp-String-5 := "%{1}"
                }
            }
        }
        else {
            update control {
                Tmp-String-5 := "%{hex:&request:Class}"
            }
        }
        if (!&request:Acct-Status-Type[1] &&
            (&request:Acct-Status-Type == Accounting-On ||
            &request:Acct-Status-Type == Accounting-Off ||
            (&control:Tmp-String-5 && !&request:Class[1] && !&request:Acct-Session-Id[1] &&
            (!&request:Class || &control:Tmp-String-5 == "%{hex:&request:Class}") &&
            (&request:Acct-Status-Type == Stop ||
            (!&request:Calling-Station-Id[1] && !&request:Event-Timestamp[1] &&
            !&request:Acct-Delay-Time[1] && !&request:Acct-Session-Time[1] &&
            !&request:Tunnel-Private-Group-Id[1] && !&request:Framed-IP-Address[1] &&
            !&request:Framed-IPv6-Address[16]))))) {
            lanrith_receipt {
                fail = 1
                reject = 1
                invalid = 1
            }
        }
        ok
    }"""
    )


def _authentication(policy: dict, validation: str) -> str:
    return (
        """    authorize {
"""
        + validation
        + _select(policy)
        + """
        if (!&control:Tmp-String-2) {
            reject
        }
        update control {
            Proxy-To-Realm := "lanrith"
        }
    }
    pre-proxy {
        if (&control:Tmp-Integer-8 == 1) {
            lanrith_window {
                fail = 1
                reject = 1
                invalid = 1
            }
        }
        lanrith_request_filter
    }"""
    )


def _result() -> str:
    return """        if (&control:Tmp-Integer-3 != 1 || !&control:Tmp-String-4) {
            reject
        }
        update control {
            Response-Packet-Type := Access-Accept
        }
        update reply {
            Class := "%{control:Tmp-String-4}"
        }
        if (&control:Tmp-Integer-9 == 1) {
            update reply {
                User-Name := "lr1-%{control:Tmp-String-4}"
            }
        }
        if (&control:Tmp-Integer-2 > 0) {
            update reply {
                Tunnel-Type := VLAN
                Tunnel-Medium-Type := IEEE-802
                Tunnel-Private-Group-Id := "%{control:Tmp-Integer-2}"
            }
        }
        if (&control:Tmp-Integer-4) {
            update reply {
                Session-Timeout := &control:Tmp-Integer-4
            }
        }"""


def _tunnel_set() -> str:
    """Require the three attributes to share a tag, including the unused tag zero."""
    # RFC 3580 section 3.31 and RFC 2868. The enclosing checks count
    # occurrences across all tags, before selecting the coherent triple.
    return ' ||\n              '.join(
        f'(&proxy-reply:Tunnel-Type:{tag} && '
        f'&proxy-reply:Tunnel-Medium-Type:{tag} && '
        f'&proxy-reply:Tunnel-Private-Group-Id:{tag})'
        for tag in range(32)
    )


def _post_proxy() -> str:
    return (
        """    post-proxy {
        Post-Proxy-Type Fail-Authentication {
            update control {
                Tmp-String-3 := "timeout"
            }
            lanrith_decide
"""
        + _result()
        + """
        }
        if ("%{proxy-reply:Packet-Type}" == "Access-Reject") {
            update control {
                Tmp-String-3 := "reject"
            }
        }
        elsif ("%{proxy-reply:Packet-Type}" == "Access-Challenge") {
            update control {
                Tmp-String-3 := "challenge"
            }
        }
        elsif ("%{proxy-reply:Packet-Type}" == "Access-Accept" &&
            !&proxy-reply:Session-Timeout[1] &&
            ((!&proxy-reply:Tunnel-Type && !&proxy-reply:Tunnel-Medium-Type &&
              !&proxy-reply:Tunnel-Private-Group-Id) ||
             (&proxy-reply:Tunnel-Type && &proxy-reply:Tunnel-Type == VLAN &&
              &proxy-reply:Tunnel-Medium-Type && &proxy-reply:Tunnel-Medium-Type == IEEE-802 &&
              !&proxy-reply:Tunnel-Type[1] && !&proxy-reply:Tunnel-Medium-Type[1] &&
              !&proxy-reply:Tunnel-Private-Group-Id[1] &&
              ("""
        + _tunnel_set()
        + """)))) {
            update control {
                Tmp-String-3 := "accept"
            }
        }
        else {
            update control {
                Tmp-String-3 := "invalid"
            }
        }
        lanrith_decide
        lanrith_reply_filter
        if (&control:Tmp-Integer-3 != 1 || !&control:Tmp-String-4) {
            reject
        }
        update control {
            Response-Packet-Type := Access-Accept
        }
    }
    post-auth {
        Post-Auth-Type Challenge {
            update control {
                Response-Packet-Type := Access-Reject
            }
            reject
        }
"""
        + _result()
        + """
    }"""
    )


def _modules() -> str:
    login = (
        '%{control:Tmp-String-2} %{control:Tmp-String-0} %{control:Tmp-String-3} '
        'v%{hex:&proxy-reply:Tunnel-Private-Group-Id} t%{proxy-reply:Session-Timeout} '
        'w%{control:Tmp-String-7}'
    )
    arguments = ' '.join('x' + value for value in ACCT_FIELDS)
    return f'''exec lanrith_receipt {{
    wait = yes
    timeout = 2
    program = "{EXEC} account {arguments}"
}}
exec lanrith_window {{
    wait = yes
    timeout = 2
    program = "{EXEC} observe"
    output_pairs = control
}}
exec lanrith_decide {{
    wait = yes
    timeout = 2
    program = "{EXEC} login {login}"
    output_pairs = control
}}
attr_filter lanrith_request_filter {{
    key = "lanrith"
    filename = ${{modconfdir}}/attr_filter/lanrith_request
}}
attr_filter lanrith_reply_filter {{
    key = "lanrith"
    filename = ${{modconfdir}}/attr_filter/lanrith_reply
}}
'''


def render(policy: dict, validation: str) -> dict[str, str]:
    """Render independent local accounting and scoped authentication."""
    site = '\n'.join(
        [
            'server default {',
            _listeners(policy),
            _accounting(policy),
            _authentication(policy, validation),
            _post_proxy(),
            '}',
            '',
        ]
    )
    site = re.sub(r'(\&\&|\|\|)\n +', r'\1 ', site)
    # RFC 2865 section 2.3 permits a separate upstream transaction. The
    # FreeRADIUS core echoes the original Proxy-State list to the NAS. Keep
    # that list and the optional proxy marker out of the upstream request.
    attributes = [
        'User-Name',
        'User-Password',
        'Calling-Station-Id',
        'Called-Station-Id',
        'NAS-Port',
        'NAS-Port-Type',
        'NAS-Identifier',
        'NAS-IP-Address',
        'Service-Type',
        'Message-Authenticator',
    ]
    allowed = ',\n'.join('    ' + name + ' =* ANY' for name in attributes)
    cache = bool(policy['fallback_clients'])
    return {
        **observation.units(cache=cache),
        'usr/share/lanrith/radius.json': canonical(policy).decode(),
        'usr/lib/sysusers.d/lanrith-evidence.conf': (
            'g lanrith-evidence -\ng lanrith-records -\nm freerad lanrith-evidence\n'
        ),
        'etc/systemd/system/freeradius.service.d/65-lanrith-scopes.conf': (
            observation.dependency(cache=cache) + '[Service]\nRuntimeDirectory=lanrith-radius\n'
            f'ExecStartPre=+{EXEC} bootstrap\nReadWritePaths=/run/lanrith-radius\n'
        ),
        PREFIX + 'mods-enabled/lanrith_accounting': _modules(),
        PREFIX + 'mods-config/attr_filter/lanrith_request': 'DEFAULT\n' + allowed + '\n',
        PREFIX
        + 'mods-config/attr_filter/lanrith_reply': 'DEFAULT\n    Message-Authenticator =* ANY\n',
        PREFIX + 'sites-enabled/default': site,
    }
