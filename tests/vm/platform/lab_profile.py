"""Prepare one private lab identity from a hardware-reserved owner YAML."""

import argparse
import base64
import json
import os
import secrets
import sys
import uuid
from copy import deepcopy
from pathlib import Path

import yaml

from lanrith.build import credential_image
from lanrith.build.media.media import command
from lanrith.compiler import loader, render
from lanrith.contracts.release.release import require
from lanrith.contracts.snmp import credentials as snmp
from tests.support.credentials.certificates import self_signed_rsa

PROTECTED = (
    'etc/kea/kea-dhcp4.conf',
    'etc/nftables.conf',
    'etc/lanrith/services.nft',
    'usr/lib/lanrith-build/policy-baseline.json',
    'usr/lib/lanrith-build/policy-egress.nft',
)
OWNERSHIP = 'lanrith-hardware-ownership.service'


def profile(owner: dict, *, ntp: str, reservation: str, public_key: str) -> dict:
    """Remove one PCI reservation and keep all software service obligations."""
    value = deepcopy(owner)
    hardware = value['hardware']
    facts = hardware['facts']['interfaces']
    port = hardware['interfaces'][reservation]
    require(
        port.get('owner') == 'vpp'
        and port.get('state') == 'down'
        and len(facts) == 1
        and facts[0]['name'] == port['name']
        and facts[0]['mac'] == port['match']['mac'],
        'Expected exactly one matching physical port reservation.',
    )
    del hardware['facts']
    del hardware['interfaces'][reservation]
    hardware['machine_id'] = uuid.uuid4().hex
    value['release']['image_id'] = 'lab-' + hardware['machine_id'][:12]
    value['administration']['authorized_keys'] = [public_key]
    value['services']['ntp']['upstreams'] = [{'type': 'server', 'address': ntp, 'family': 'ipv4'}]
    for name in value['credentials']:
        value['credentials'][name] = '$' + '{LANRITH_SERVICE_LAB_' + name.upper() + '}'
    return value


def compare(owner: dict, lab: dict) -> list[str]:
    """Reject unintended changes to network policy and boot readiness."""
    before = render.render(owner)
    after = render.render(lab)
    health = 'usr/share/lanrith/health.json'
    required = set(json.loads(before[health])['units'])
    remaining = set(json.loads(after[health])['units'])
    require(
        required - remaining == {OWNERSHIP} and remaining < required,
        'Lab profile changed software readiness.',
    )
    for path in PROTECTED:
        require(
            before.get(path) == after.get(path), 'Lab profile changed a protected network policy.'
        )
    return sorted(remaining)


def synthetic(item: dict) -> bytes:
    """Generate disposable service material without reading owner credentials."""
    if item['format'] == 'tsig-base64':
        return base64.b64encode(secrets.token_bytes(32))
    if item['format'] == 'snmp-user':
        return snmp.configuration(
            {
                'username': item['parameters']['username'],
                'auth_protocol': 'SHA-256',
                'priv_protocol': 'AES',
                'auth_password': secrets.token_hex(24),
                'priv_password': secrets.token_hex(24),
            },
            item['parameters']['header'],
        )
    return secrets.token_hex(24).encode()


def prepare(source: Path, output: Path, reservation: str, ntp: str) -> dict:
    """Create a private fixture once and reuse its authorities across deployments."""
    owner = loader.load(source)
    output.mkdir(mode=0o700)
    admin = output / 'operator'
    command('/usr/bin/ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', admin, input_text='')
    lab = profile(
        owner,
        ntp=ntp,
        reservation=reservation,
        public_key=admin.with_suffix('.pub').read_text().strip(),
    )
    required = compare(owner, lab)
    path = output / 'config.yaml'
    path.write_text(yaml.safe_dump(lab, sort_keys=False))
    value = render.load(path)
    require(compare(owner, loader.load(path)) == required, 'Serialized lab profile differs.')
    supplied = {
        name: synthetic(item) for name, (item, _) in credential_image.inventory(value, {}).items()
    }
    credential_image.validate(value, {}, supplied)
    for role in ('boot', 'pcr'):
        self_signed_rsa(
            output / (role + '.key'), output / (role + '.crt'), common_name='lab-' + role
        )
    directory = output / 'credentials'
    directory.mkdir(mode=0o700)
    for name, raw in supplied.items():
        (directory / value['credentials'][name][2:-1]).write_bytes(raw)
    return {'required_units': len(required), 'synthetic_credentials': len(supplied)}


def main() -> None:
    """Write private lab inputs into a new directory chosen by the operator."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--reservation', required=True)
    parser.add_argument('--ntp', required=True)
    args = parser.parse_args()
    os.umask(0o077)
    report = prepare(args.source, args.output, args.reservation, args.ntp)
    sys.stdout.write(json.dumps(report) + '\n')


if __name__ == '__main__':
    main()
