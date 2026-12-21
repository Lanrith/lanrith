"""Explicit runtime references and account assertions, never a state overlay."""

from __future__ import annotations

import re
import ssl
from pathlib import PurePosixPath
from typing import TYPE_CHECKING

from lanrith.compiler import intent
from lanrith.contracts.release.release import CERTIFICATE, ReleaseError, require

if TYPE_CHECKING:
    from pathlib import Path


MAX_PATH_LENGTH = 256
MAX_SERVICE_IDENTITIES = 256
MAX_TRUST_FILES = 16
MAX_CERTIFICATES_PER_FILE = 16
MAX_TRUST_FILE_BYTES = 64 * 1024
MAX_TOTAL_TRUST_BYTES = 256 * 1024
MAX_ACCOUNT_ID_DIGITS = 10

ACCOUNT = re.compile(r'[A-Za-z_][A-Za-z0-9_-]{0,31}\Z')
PATH = re.compile(r'/[A-Za-z0-9_./-]+\Z')


def validate_reference(value: str) -> None:
    """Validate a credential name in an owner declaration."""
    require(
        isinstance(value, str) and intent.NAME.fullmatch(value), 'Invalid credential reference.'
    )


def credential_references(value: dict) -> set:
    """Only the typed integration fields may declare a runtime secret."""
    groups = value.get('routing', {}).get('bgp', {}).get('peer_groups', {})
    writers = value['services']['dns'].get('authoritative', {}).get('writers', {})
    identity = value.get('identity', {})
    radius = identity.get('radius', {})
    entries = [
        *groups.values(),
        *writers.values(),
        *identity.get('directories', {}).values(),
        *radius.get('clients', {}).values(),
        radius.get('proxy', {}),
        value.get('observability', {}).get('logs', {}),
        value.get('observability', {}).get('snmp', {}),
    ]
    references = {entry['credential'] for entry in entries if 'credential' in entry}
    return references | set(value.get('uplink', {}).get('pppoe', {}).values())


def path(value: str) -> str:
    """Validate a canonical absolute runtime path."""
    require(
        isinstance(value, str)
        and len(value) <= MAX_PATH_LENGTH
        and PATH.fullmatch(value)
        and str(PurePosixPath(value)) == value
        and '..' not in PurePosixPath(value).parts,
        'Runtime path must be canonical and contain no substitutions.',
    )
    return value


def credential_path(value: dict, reference: str) -> str:
    """Resolve the file that supplies the named service credential."""
    snmp = value.get('observability', {}).get('snmp', {})
    if 'credentials' in value:
        return (
            '/usr/lib/lanrith/credentials/core/'
            + reference
            + ('/snmpd.conf' if snmp.get('credential') == reference else '')
        )
    default = (
        '/var/lib/lanrith/snmp/snmpd.conf'
        if snmp.get('credential') == reference
        else '/var/lib/lanrith/credentials/' + reference
    )
    return value.get('runtime', {}).get('credentials', {}).get(reference, default)


def credential_header(value: dict, reference: str) -> str:
    """Return the configured SNMP credential header or its default."""
    return (
        value.get('runtime', {})
        .get('credential_headers', {})
        .get(reference, '# Managed by the Lanrith owner runtime.\n')
    )


def validate(value: dict) -> None:
    """Check credential bindings, service account assertions and public trust material."""
    settings = value.get('runtime', {})
    intent.fields(settings, {'credentials', 'credential_headers', 'service_identities', 'trust'})
    require(
        'credentials' not in value or not settings.get('credentials'),
        'Image credentials cannot also select mutable runtime credential paths.',
    )
    references = credential_references(value)
    credentials = intent.named(settings.get('credentials', {}), 256)
    require(
        credentials.keys() <= references, 'Runtime binding references an undeclared credential.'
    )
    for source in credentials.values():
        path(source)
        require(
            source.startswith(('/var/lib/', '/var/cache/')) and not source.endswith('/'),
            'Runtime credential must reference protected persistent state.',
        )
    require(
        len({credential_path(value, name) for name in references}) == len(references),
        'Distinct credentials cannot share a runtime file.',
    )
    headers = intent.named(settings.get('credential_headers', {}), 1)
    snmp_reference = value.get('observability', {}).get('snmp', {}).get('credential')
    require(
        headers.keys() <= ({snmp_reference} if snmp_reference else set()),
        'Credential headers require a declared SNMP credential reference.',
    )
    for header in headers.values():
        require(
            isinstance(header, str) and re.fullmatch(r'#[ -~]{1,125}\n', header),
            'Credential header must be one bounded ASCII comment line.',
        )
    identities = settings.get('service_identities', {})
    require(
        isinstance(identities, dict) and len(identities) <= MAX_SERVICE_IDENTITIES,
        'Too many service identity assertions.',
    )
    for name, assertion in identities.items():
        require(isinstance(name, str) and ACCOUNT.fullmatch(name), 'Invalid asserted account name.')
        intent.fields(assertion, {'uid', 'gid', 'home', 'shell'}, {'uid', 'gid'})
        for key in ('uid', 'gid'):
            require(
                type(assertion[key]) is int and 0 <= assertion[key] <= 2**31 - 2,
                'Invalid asserted account number.',
            )
        require(assertion['uid'] != 0 or name == 'root', 'Only root may assert UID zero.')
        for key in ('home', 'shell'):
            if key in assertion:
                path(assertion[key])
    trust = settings.get('trust', {})
    expected = {
        entry['ca_file'] for entry in value.get('identity', {}).get('directories', {}).values()
    }
    require(
        isinstance(trust, dict) and len(trust) <= MAX_TRUST_FILES and trust.keys() <= expected,
        'Trust binding must reference a declared directory CA.',
    )
    total = 0
    for name, content in trust.items():
        require(
            re.fullmatch(r'trust/[A-Za-z0-9_.-]+\.pem', name)
            and isinstance(content, str)
            and 0 < len(content) <= MAX_TRUST_FILE_BYTES
            and content.isascii(),
            'Invalid public certificate binding.',
        )
        blocks = CERTIFICATE.findall(content)
        require(
            1 <= len(blocks) <= MAX_CERTIFICATES_PER_FILE and ''.join(blocks) == content,
            'Trust accepts only PEM certificates, without keys or other data.',
        )
        total += len(content)
        require(total <= MAX_TOTAL_TRUST_BYTES, 'Public trust material exceeds its size bound.')
        try:
            ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=content)
        except (ssl.SSLError, ValueError):
            msg = 'Public trust material is not a valid X.509 certificate chain.'
            raise ReleaseError(msg) from None


def render(value: dict) -> dict:
    """Map declared public trust files to their image paths."""
    return {
        'usr/share/lanrith/' + name: content
        for name, content in value.get('runtime', {}).get('trust', {}).items()
    }


def account_registry(content: bytes, kind: str) -> list[list[str]]:
    """Parse bounded admitted passwd/group bytes without resolving host users."""
    require(
        kind in ('passwd', 'group')
        and isinstance(content, bytes)
        and 0 < len(content) <= 1024 * 1024
        and b'\x00' not in content,
        'Admitted account registry exceeds its boundary.',
    )
    try:
        rows = [line.split(':') for line in content.decode('ascii').splitlines()]
    except UnicodeError:
        msg = 'Admitted account registry is not ASCII.'
        raise ReleaseError(msg) from None
    columns = 7 if kind == 'passwd' else 4
    require(
        rows
        and all(
            len(row) == columns
            and ACCOUNT.fullmatch(row[0])
            and row[2].isascii()
            and row[2].isdecimal()
            and len(row[2]) <= MAX_ACCOUNT_ID_DIGITS
            and (
                kind != 'passwd'
                or (
                    row[3].isascii() and row[3].isdecimal() and len(row[3]) <= MAX_ACCOUNT_ID_DIGITS
                )
            )
            for row in rows
        ),
        'Malformed admitted account registry.',
    )
    require(len({row[0] for row in rows}) == len(rows), 'Ambiguous admitted account registry.')
    return rows


def verify_accounts(value: dict, accounts: dict[str, bytes], overlay: Path) -> None:
    """Assert the effective admitted registry without remapping IDs or state."""
    assertions = value.get('runtime', {}).get('service_identities', {})
    if not assertions:
        return
    require(set(accounts) == {'passwd', 'group'}, 'Admitted account registry is missing.')
    registries = {}
    for kind in ('passwd', 'group'):
        target = overlay / 'etc' / kind
        require(not target.is_symlink(), 'Account assertion cannot follow an overlay symlink.')
        content = target.read_bytes() if target.is_file() else accounts[kind]
        registries[kind] = account_registry(content, kind)
    for name, assertion in assertions.items():
        matches = [row for row in registries['passwd'] if row[0] == name]
        require(
            len(matches) == 1, 'An asserted service account is missing from the admitted image.'
        )
        row = matches[0]
        actual = {'uid': int(row[2]), 'gid': int(row[3]), 'home': row[5], 'shell': row[6]}
        require(
            all(actual[key] == expected for key, expected in assertion.items())
            and sum(int(other[2]) == actual['uid'] for other in registries['passwd']) == 1
            and sum(int(group[2]) == actual['gid'] for group in registries['group']) == 1,
            'Admitted service identity differs from retained ownership; explicit migration is '
            'required.',
        )
