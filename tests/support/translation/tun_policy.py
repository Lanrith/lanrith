"""Prepare the compiled policy and runtime files used by the offline TUN fixtures."""

import json
import sys
from collections.abc import Callable
from pathlib import Path

from lanrith.build.runtime_files import install_commands, install_modules
from lanrith.compiler import render as config
from lanrith.compiler.firewall import firewall
from lanrith.compiler.policy import policy_agent
from lanrith.compiler.translation import translation, tun_policy
from tests.support.checks import check_fixture
from tests.support.network.intent import minimal
from tests.support.translation.translation_reference import FOUR, SERVERS, SIX, UPPER, WAN


def _access_rules(owner_callback_port: int | None) -> list[dict]:
    rules = [{'action': 'deny', 'from': {'network': 'six', 'addresses': SIX + '90'}, 'to': 'any'}]
    for source, destination in (
        (SIX + '2', 'uplink'),
        (SIX + '/65', 'uplink'),
        (UPPER + '/65', 'four'),
    ):
        for protocols, ports in ((['tcp', 'udp'], {'ports': [11111]}), ('icmp', {})):
            rules.append(
                {
                    'action': 'allow',
                    'from': {'network': 'six', 'addresses': source},
                    'to': destination,
                    'protocol': protocols,
                    'authorization': 'owner',
                    **ports,
                }
            )
    for protocols, ports in ((['tcp', 'udp'], {'ports': [11111]}), ('icmp', {})):
        rules.append(
            {
                'action': 'allow',
                'from': {'network': 'four', 'addresses': FOUR},
                'to': {'translation': 'nat46'},
                'protocol': protocols,
                'authorization': 'owner',
                **ports,
            }
        )
    if owner_callback_port is not None:
        rules.append(
            {
                'action': 'allow',
                'from': 'servers',
                'to': {'network': 'four', 'addresses': FOUR},
                'protocol': 'udp',
                'ports': [owner_callback_port],
                'authorization': 'owner',
            }
        )
    for source, destination in (
        ('any', {'network': 'six', 'addresses': SIX + '2'}),
        ('servers', {'network': 'four', 'addresses': FOUR}),
    ):
        # A later broader owner permit deliberately tests terminal directory
        # matching. Missing/expired grants must not fall through to it.
        rules += [
            {'action': 'allow', 'from': source, 'to': destination, 'authorization': mode}
            for mode in ('directory', 'owner')
        ]
    return rules


def _declaration(owner_callback_port: int | None) -> dict:
    raw = minimal()
    raw['hardware']['interfaces']['wan']['name'] = 'p4'
    raw['hardware']['interfaces']['lan']['name'] = 'c6'
    for key, name, mac in (
        ('four', 'c4', '02:00:00:00:02:01'),
        ('servers', 'p6', '02:00:00:00:03:01'),
    ):
        raw['hardware']['interfaces'][key] = {'name': name, 'match': {'mac': mac}}
    raw['uplink'] = {
        'interface': 'wan',
        'ipv4': {'address': '93.184.216.1/24', 'gateway': WAN},
        'ipv6': 'disabled',
    }
    raw['networks'] = {
        'six': {'interface': 'lan', 'ipv6': {'subnet_id': 16, 'ra': False, 'gua': False}},
        'four': {'interface': 'four', 'ipv4': '10.240.40.0/24'},
        'servers': {'interface': 'servers', 'ipv6': {'subnet_id': 32, 'ra': False, 'gua': False}},
    }
    raw['services'] = {name: {'enabled': False} for name in ('dns', 'ntp', 'dhcp4')}
    raw['administration']['networks'] = ['four']
    raw['translation'] = {
        'nat64': {
            'enabled': True,
            'internet_pool': '10.249.0.0/24',
            'private_pool': '10.250.0.0/24',
        },
        'nat46': {
            'enabled': True,
            'pool': '10.251.0.0/24',
            'mappings': {
                'service' + str(i): {
                    'ipv4': '10.251.0.' + str(i + 2),
                    'ipv6': SERVERS + str(i + 10),
                }
                for i in range(6)
            },
        },
    }
    raw['identity'] = {
        'directories': {
            'devices': {
                'enabled': True,
                'url': 'ldaps://[' + SERVERS + '30]:636',
                'base_dn': 'dc=example,dc=test',
                'bind_dn': 'cn=router,dc=example,dc=test',
                'credential': 'directory_bind',
                'ca_file': 'trust/directory.pem',
            }
        },
        'policy': {'enabled': True, 'directory': 'devices', 'networks': ['four']},
    }
    raw['access'] = {'default': 'deny', 'rules': _access_rules(owner_callback_port)}
    raw['routing'] = {
        'asymmetric_replies': [
            {
                'mode': mode,
                'from': {'network': 'servers', 'addresses': SERVERS + '14'},
                'to': {'network': 'six', 'addresses': SIX + '3'},
            }
            for mode in ('tcp_dsr', 'icmp_echo_reply')
        ]
    }
    return raw


def prepare(
    output: Path,
    *,
    owner_callback_port: int | None = None,
    configure: Callable[[dict], None] | None = None,
    retained: dict | None = None,
) -> None:
    """Render the translation policies and manifests for the requested fixture variants."""
    raw = _declaration(owner_callback_port)
    if configure is not None:
        configure(raw)
    value = config.normalize(raw)

    output.mkdir(mode=0o700)
    (output / 'accounts.passwd').write_text(
        'root:x:0:0:root:/root:/bin/sh\n'
        'nobody:x:65534:65534:nobody:/:/usr/sbin/nologin\n'
        'router-policy-reader:x:61000:61000:synthetic reader:/:/usr/sbin/nologin\n'
    )
    (output / 'connlabel.conf').write_text(
        policy_agent.render(value, access_backend='tun')['etc/xtables/connlabel.conf']
    )
    if retained is None:
        retained = {SIX + '2': '10.250.0.200'}
    (output / 'policy.nft').write_text(
        firewall.render(value, access_backend='tun', retained_allocations=retained)
    )
    (output / 'identity-egress.nft').write_text(tun_policy.identity_egress(value))
    (output / 'baseline.json').write_text(
        json.dumps(policy_agent.baseline(value, retained), sort_keys=True) + '\n'
    )

    runtime = output / 'runtime/lanrith'
    runtime.mkdir(parents=True)
    selected = ('runtime/translation/translation_runtime.py',)
    install_modules(runtime, ('contracts/release/release.py', *selected))
    install_commands(runtime, selected)
    for relative, text in translation.render_native(value, retained).items():
        path = output / 'native-extra' / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    manifests = translation.manifests(value, retained)
    (output / 'lab.json').write_text(
        json.dumps(
            {'components': manifests, 'policy': tun_policy.compile_policy(value, retained)},
            sort_keys=True,
            indent=2,
        )
        + '\n'
    )
    for manifest in manifests:
        (output / (manifest['interface'] + '.conf')).write_text(manifest['text'])
    sys.stdout.write(
        (
            json.dumps(
                {
                    k: v
                    for k, v in tun_policy.compile_policy(value, retained).items()
                    if k not in ('declarations', 'rules')
                }
            )
        )
        + '\n'
    )


def prepare_enablement(output: Path) -> None:
    """Render the independent NAT46 and NAT64 enablement combinations for staging."""
    for nat64 in (False, True):
        for nat46 in (False, True):
            raw = minimal()
            raw['hardware']['interfaces']['wan']['name'] = 'p4'
            raw['hardware']['interfaces']['lan']['name'] = 'c6'
            for key, name, mac in (
                ('four', 'c4', '02:00:00:00:02:01'),
                ('servers', 'p6', '02:00:00:00:03:01'),
            ):
                raw['hardware']['interfaces'][key] = {'name': name, 'match': {'mac': mac}}
            raw['uplink'] = {
                'interface': 'wan',
                'ipv4': {'address': '93.184.216.1/24', 'gateway': WAN},
                'ipv6': 'disabled',
            }
            raw['networks'] = {
                'six': {'interface': 'lan', 'ipv6': {'subnet_id': 16, 'ra': False, 'gua': False}},
                'four': {'interface': 'four', 'ipv4': '10.240.40.0/24'},
                'servers': {
                    'interface': 'servers',
                    'ipv6': {'subnet_id': 32, 'ra': False, 'gua': False},
                },
            }
            raw['administration']['networks'] = ['four']
            raw['services'] = {name: {'enabled': False} for name in ('dns', 'ntp', 'dhcp4')}
            raw['translation'] = {
                'nat64': {
                    'enabled': nat64,
                    'internet_pool': '10.249.0.0/24',
                    'private_pool': '10.250.0.0/24',
                },
                'nat46': {
                    'enabled': nat46,
                    'pool': '10.251.0.0/24',
                    'mappings': {
                        'service' + str(i): {
                            'ipv4': '10.251.0.' + str(i + 2),
                            'ipv6': SERVERS + str(i + 10),
                        }
                        for i in range(6)
                    },
                },
            }
            raw['access'] = {
                'default': 'deny',
                'rules': [
                    {
                        'action': 'deny',
                        'from': {'network': 'six', 'addresses': SIX + '90'},
                        'to': 'any',
                    },
                    *[
                        {
                            'action': 'allow',
                            'authorization': 'owner',
                            'from': source,
                            'to': destination,
                            'protocol': ['tcp', 'udp', 'icmp'],
                        }
                        for source, destination in (
                            ('six', 'uplink'),
                            ('six', 'servers'),
                            ('four', 'uplink'),
                            ('four', 'servers'),
                        )
                    ],
                ],
            }
            value = config.normalize(raw)
            files = config.render(value, access_backend='tun')
            root = output / (str(int(nat64)) + str(int(nat46)))
            root.mkdir(parents=True)
            (root / 'policy.nft').write_text(files['etc/nftables.conf'])
            (root / 'lab.json').write_text(
                json.dumps(
                    {
                        'nat64': nat64,
                        'nat46': nat46,
                        'components': translation.manifests(value),
                        'prefixes': ['64:ff9b::/96', 'fd42:1234:5678:fd65::/96'],
                    },
                    sort_keys=True,
                )
                + '\n'
            )
            check_fixture(
                not any('policy-helper' in name or 'policy-runtime' in name for name in files)
            )
