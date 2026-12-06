"""Configure MAC placement from exact Authentik group names."""

import ipaddress

from lanrith.compiler.credentials import bindings
from lanrith.compiler.directory import directory_config
from lanrith.compiler.network import selectors
from lanrith.compiler.validation import text
from lanrith.contracts.release.release import canonical, require

MAX_GROUPS = 128
MAX_VLAN = 4094


def tagged_vlan(value: dict, network: str) -> int:
    """Resolve a placement target to an ordinary, tagged forwarding LAN."""
    lan = selectors.selected_network(value, network)
    vlan = lan.get('vlan', 0)
    require(
        1 <= vlan <= MAX_VLAN and lan.get('role') != 'management' and 'namespace' not in lan,
        'A VLAN placement target must be a tagged forwarding LAN.',
    )
    return vlan


def groups(value: dict, admission: dict) -> dict[str, int]:
    """Resolve owner-selected group names to VLANs declared on tagged LANs."""
    names = admission['vlan_groups']
    require(
        isinstance(names, dict) and 0 < len(names) <= MAX_GROUPS, 'Expected exact VLAN group names.'
    )
    result = {}
    for name, network in names.items():
        text(name, 150)
        require('*' not in name and name == name.strip(), 'VLAN group names must be literal names.')
        result[name] = tagged_vlan(value, network)
    require(len({name.casefold() for name in result}) == len(result), 'Ambiguous LDAP group names.')
    return result


def render(value: dict, admission: dict) -> dict[str, str]:
    """Connect FreeRADIUS to the existing host-side directory trust and network boundary."""
    directory = value['identity']['directories'][admission['directory']]
    endpoint = directory_config.endpoint(directory)
    manifest = {
        'base_dn': directory['base_dn'],
        'bind_dn': directory['bind_dn'],
        'url': directory['url'],
        'ca_file': '/usr/share/lanrith/' + directory['ca_file'],
        'default_vlan': tagged_vlan(value, admission['network']),
        'groups': groups(value, admission),
    }
    credential = bindings.credential_path(value, directory['credential'])
    allows = ''.join(
        'IPAddressAllow=' + str(ipaddress.ip_network(a)) + '\n' for a in endpoint['addresses']
    )
    return {
        'usr/share/lanrith/radius-placement.json': canonical(manifest).decode(),
        'etc/freeradius/3.0/mods-enabled/lanrith_placement': (
            'exec lanrith_placement {\n    wait = yes\n    timeout = 8\n'
            '    program = "/usr/lib/lanrith/radius-placement query %{control:Tmp-String-0}"\n'
            '    output_pairs = control\n}\n'
        ),
        'usr/lib/systemd/system/lanrith-radius-placement.socket': (
            '[Unit]\nDescription=Look up a RADIUS device VLAN\nBefore=freeradius.service\n'
            '[Socket]\nListenStream=/run/lanrith-radius-placement.sock\n'
            'Accept=yes\nSocketUser=root\nSocketGroup=freerad\nSocketMode=0660\n'
            'MaxConnections=32\nRemoveOnStop=yes\n'
        ),
        'usr/lib/systemd/system/lanrith-radius-placement@.service': (
            '[Unit]\nDescription=Look up one device in the configured directory\n'
            'After=nftables.service\n'
            '[Service]\nUser=router-policy-reader\nGroup=router-policy-reader\n'
            'ExecStart=/usr/lib/lanrith/radius-placement serve\n'
            'StandardInput=socket\nStandardOutput=socket\nStandardError=journal\n'
            f'LoadCredential=directory-password:{credential}\n'
            'IPAddressDeny=any\n'
            + allows
            + 'RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\nNoNewPrivileges=yes\n'
            'PrivateTmp=yes\nPrivateDevices=yes\nProtectSystem=strict\nProtectHome=yes\n'
            'CapabilityBoundingSet=\nRestrictNamespaces=yes\nRestrictSUIDSGID=yes\n'
            'ProtectKernelTunables=yes\nProtectControlGroups=yes\n'
            'InaccessiblePaths=-/run/router-policy-ipc -/etc/router-policy-agent/reader\n'
            'UMask=0077\nWorkingDirectory=/\nRuntimeMaxSec=6s\nMemoryMax=64M\nTasksMax=4\n'
            'LimitFSIZE=256K\nLimitCORE=0\n'
        ),
        'etc/systemd/system/freeradius.service.d/65-lanrith-placement.conf': (
            '[Unit]\nRequires=lanrith-radius-placement.socket\nAfter=lanrith-radius-placement.socket\n'
        ),
    }


def authorize(policy: dict) -> list[str]:
    """Use the selected VLAN and allow only a recent baseline decision during a wired outage."""
    baseline = str(policy['admission_vlan'])
    lines = [
        '        lanrith_placement',
        '        if (!&control:Tmp-String-2) {',
        '            reject',
        '        }',
    ]
    if policy['fallback_clients']:
        lines += [
            '        if (&control:Tmp-Integer-0) {',
            '            if (&control:Tmp-String-2 == "offline") {',
            '                update control {',
            '                    Cache-Read-Only := yes',
            '                }',
            '                lanrith_mab_cache',
            f'                if (!ok || &control:Tunnel-Private-Group-Id != "{baseline}") {{',
            '                    reject',
            '                }',
            '                update control {',
            f'                    Tmp-String-2 := "{baseline}"',
            '                }',
            '            }',
            f'            elsif (&control:Tmp-String-2 == "{baseline}") {{',
            '                update control {',
            '                    Cache-TTL := -300',
            '                }',
            '                lanrith_mab_cache',
            '            }',
            '            else {',
            '                update control {',
            '                    Cache-Read-Only := yes',
            '                    Cache-TTL := 0',
            '                }',
            '                lanrith_mab_cache',
            '            }',
            '        }',
        ]
    return [
        *lines,
        '        if (&control:Tmp-String-2 !~ /^[1-9][0-9]{0,3}$/) {',
        '            reject',
        '        }',
        '        update reply {',
        '            Tunnel-Type := VLAN',
        '            Tunnel-Medium-Type := IEEE-802',
        '            Tunnel-Private-Group-Id := &control:Tmp-String-2',
        '        }',
        '        update control {',
        '            Auth-Type := Accept',
        '        }',
        '    }',
        '}',
    ]
