"""Authenticated reads and engine continuity for the disposable SNMP slot fixture."""

import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import NamedTuple

INITIAL_SEQUENCE = 9
MAX_ENGINE_BOOTS = 2_147_483_647


def profile(sequence: int) -> dict:
    """Return the synthetic SNMPv3 credentials for the requested slot generation."""
    if sequence not in (9, 10):
        raise AssertionError
    return {
        'username': 'fixture-monitor',
        'auth_protocol': 'SHA-256',
        'priv_protocol': 'AES',
        'auth_password': f'Public-Fixture-Authentication-{sequence}',
        'priv_password': f'Public-Fixture-Encryption-{sequence}',
    }


class SnmpClient(NamedTuple):
    """Source network namespace, address and expected access for an SNMP query."""

    source: str | None = None
    namespace: str | None = None
    expected: str = 'read'


_SNMP_CLIENT_DEFAULTS = SnmpClient()


def get(
    server: str, sequence: int, interface: str, *, client: SnmpClient = _SNMP_CLIENT_DEFAULTS
) -> int | None:
    """Query the selected interface through SNMP using the slot's fixture credentials."""
    index = int((Path('/sys/class/net') / interface / 'ifindex').read_text())
    selected = profile(sequence)
    with tempfile.TemporaryDirectory(dir='/run') as private:
        config_file = Path(private) / 'snmp.conf'
        config_file.write_text(
            'defSecurityLevel authPriv\ndefSecurityName '
            + selected['username']
            + '\ndefAuthType SHA-256\ndefPrivType AES\ndefAuthPassphrase "'
            + selected['auth_password']
            + '"\ndefPrivPassphrase "'
            + selected['priv_password']
            + '"\n'
            + ('clientaddr ' + client.source + '\n' if client.source else '')
        )
        config_file.chmod(0o600)
        command = [
            'snmpget',
            '-v3',
            '-r0',
            '-t2',
            '-Oqv',
            'udp6:[' + server + ']:161',
            f'.1.3.6.1.2.1.31.1.1.1.1.{index}',
            f'.1.3.6.1.2.1.31.1.1.1.6.{index}',
        ]
        if client.namespace:
            command = ['nsenter', '--net=/run/netns/' + client.namespace, '--', *command]
        result = subprocess.run(
            command,
            check=False,
            capture_output=True,
            timeout=10,
            text=True,
            env={
                **os.environ,
                'LC_ALL': 'C',
                'MIBS': '',
                'SNMPCONFPATH': private,
                'SNMP_PERSISTENT_DIR': private,
            },
        )
    if client.expected == 'denied':
        if not (result.returncode and 'Authentication failure' in result.stderr):
            msg = 'Inactive profile did not receive an explicit authentication failure.'
            raise AssertionError(msg)
    elif client.expected == 'withdrawn':
        if not (result.returncode and 'timeout' in result.stderr.lower()):
            msg = 'Expected withdrawn poller timeout.'
            raise AssertionError(msg)
    else:
        if not (client.expected == 'read' and result.returncode == 0):
            msg = 'Active profile failed the host IF-MIB GET.'
            raise AssertionError(msg)
        name, counter = result.stdout.strip().splitlines()
        if not (name.strip('"') == interface and counter.isdecimal() and 0 <= int(counter) < 2**64):
            raise AssertionError
        return int(counter)

    return None


def qualify(sequence: int, interface: str) -> dict:
    """Check the installed slot's SNMP access and persistent engine state."""
    installed = json.loads(Path('/usr/share/lanrith/installed.json').read_bytes())
    policy = json.loads(Path('/etc/lanrith/integrations/snmp-runtime-policy.json').read_bytes())
    if not (
        installed['deployment_sequence'] == sequence and installed['credential_delivery'] == 'image'
    ):
        raise AssertionError
    if not (
        policy['credential_delivery'] == 'image'
        and policy['username'] == profile(sequence)['username']
    ):
        raise AssertionError
    for unit in ('snmpd.service', 'lanrith-credential-snmp-user.service'):
        subprocess.run(['/usr/bin/systemctl', 'is-active', '--quiet', unit], check=True, timeout=10)
    inactive = 10 if sequence == INITIAL_SEQUENCE else 9
    attempt = subprocess.run(
        ['/usr/lib/lanrith/snmp-runtime', 'apply'],
        check=False,
        input=json.dumps(profile(inactive)),
        capture_output=True,
        text=True,
        timeout=10,
    )
    if not (attempt.returncode and 'only through a new image' in attempt.stderr):
        raise AssertionError
    get(policy['server'], inactive, interface, client=SnmpClient(expected='denied'))
    counter = get(policy['server'], sequence, interface)
    # The manager's read-only MIB excludes the SNMP-FRAMEWORK-MIB. Extract
    # just these two public values from the privileged persistent configuration.
    state = Path('/var/lib/snmp/snmpd.conf').read_text()
    (engine,) = re.findall(r'^oldEngineID (0x[0-9a-fA-F]+)$', state, re.MULTILINE)
    (boots,) = re.findall(r'^engineBoots ([0-9]+)$', state, re.MULTILINE)
    if not 0 < int(boots) < MAX_ENGINE_BOOTS:
        raise AssertionError
    return {
        'sequence': sequence,
        'engine_id': engine,
        'engine_boots': int(boots),
        'if_name': interface,
        'if_hc_in_octets': counter,
        'inactive_profile': 'authentication failure',
    }


if __name__ == '__main__':
    sys.stdout.write(json.dumps(qualify(int(sys.argv[1]), sys.argv[2])) + '\n')
