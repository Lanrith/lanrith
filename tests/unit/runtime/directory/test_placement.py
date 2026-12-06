"""Account state and exact VLAN group decisions from Authentik LDAP responses."""

import base64
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lanrith.runtime.directory import placement
from lanrith.runtime.metrics.query import CommandExitError, QueryTimeoutError

MAC = '02abcdef0001'
BASE = 'dc=example,dc=test'
POLICY = {
    'base_dn': BASE,
    'groups': {'vlan-untrusted': 22, 'Workshop, east': 71},
    'default_vlan': 22,
    'bind_dn': 'cn=reader,ou=users,' + BASE,
    'url': 'ldap+starttls://directory.example.test',
    'ca_file': '/usr/share/lanrith/trust/directory.pem',
}


def entry(*group_names: str, active: str = 'TRUE', name: str = MAC) -> str:
    """Build an Authentik user with the requested direct memberships."""
    dn = f'cn={name},ou=users,{BASE}'
    memberships = [f'memberOf: cn={group},ou=groups,{BASE}' for group in group_names]
    return '\n'.join([f'dn: {dn}', f'cn: {name}', f'ak-active: {active}', *memberships, ''])


class DirectoryPlacementTests(unittest.TestCase):
    """Distinguish absent, enrolled, ambiguous and unavailable accounts."""

    def test_enrollment_and_exact_group_names(self) -> None:
        """An unrelated group never selects a VLAN, even if its name starts with vlan-."""
        other = entry('vlan-untrusted').replace('ou=groups', 'ou=virtual-groups')
        for record, expected in (
            ('', '22'),
            (entry('vlan-untrusted', 'untrusted-internet'), '22'),
            (entry(r'Workshop\, east', 'arbitrary', name='02:AB:CD:EF:00:01'), '71'),
            (entry('vlan-untrusted', active='FALSE'), 'deny'),
            (entry('untrusted-internet', 'vlan-71'), 'deny'),
            (entry('VLAN-UNTRUSTED'), 'deny'),
            (entry('vlan-untrusted', r'Workshop\, east'), 'deny'),
            (entry('vlan-untrusted') * 2, 'deny'),
            (entry('vlan-untrusted', name='02abcdef0002'), 'deny'),
            (other, 'deny'),
        ):
            with self.subTest(expected=expected, record=record):
                self.assertEqual(placement.decision(record, MAC, POLICY), expected)

    def test_ldif_base64_group_name(self) -> None:
        """Decode an LDIF attribute before matching the literal LDAP common name."""
        group = base64.b64encode(('cn=Workshop\\2c east,ou=groups,' + BASE).encode()).decode()
        self.assertEqual(placement.decision(entry() + 'memberOf:: ' + group, MAC, POLICY), '71')

    def test_directory_errors_are_distinct_from_absence(self) -> None:
        """Only a completed search can admit a new device to the default network."""
        with tempfile.TemporaryDirectory() as tmp:
            credential = Path(tmp) / 'reader'
            credential.write_bytes(b'synthetic\n')
            for error, expected in (
                (CommandExitError(32), 'deny'),
                (CommandExitError(49), 'deny'),
                (CommandExitError(50), 'deny'),
                (CommandExitError(52), 'offline'),
                (QueryTimeoutError(), 'offline'),
            ):
                with (
                    self.subTest(error=error),
                    patch.object(placement, 'run_bounded', side_effect=error),
                ):
                    self.assertEqual(placement.lookup(MAC, POLICY, credential), expected)
