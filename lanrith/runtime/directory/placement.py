"""Look up one verified NAS device using the Authentik directory reader identity."""

import base64
import json
import os
import re
import socket
import sys
import tempfile
import time
from pathlib import Path

from lanrith.runtime.metrics.query import (
    CommandExitError,
    CommandIO,
    QueryError,
    QueryTimeoutError,
    run_bounded,
)

MANIFEST = Path('/usr/share/lanrith/radius-placement.json')
SOCKET = '/run/lanrith-radius-placement.sock'
MAC = re.compile(r'[0-9a-fA-F][02468aAcCeE][0-9a-fA-F]{10}')
MAX_OUTPUT = 256 * 1024
MAX_PASSWORD_BYTES = 4096
MAX_VLAN = 4094
WIRE_LIMIT = 16
LDAP_UNAVAILABLE = {51, 52, 81, 85, 91, 255}
RDN_PART = re.compile(r'\\([0-9a-fA-F]{2})|\\([ ,+"\\<>;=#])|([^,+\\]+)')


def _mac(value: str) -> str:
    mac = value.lower()
    if not MAC.fullmatch(mac) or mac == '000000000000':
        raise ValueError
    return mac


def _group(dn: str, group_base: str) -> str | None:
    """Decode the group's common name only inside this provider's groups OU."""
    if not dn.casefold().endswith(group_base.casefold()) or dn[:3].lower() != 'cn=':
        return None
    name = dn[3 : -len(group_base)]
    decoded = bytearray()
    pos = 0
    while pos < len(name):
        match = RDN_PART.match(name, pos)
        if match is None:
            return None
        hex_pair, escaped, literal = match.groups()
        decoded.extend(bytes.fromhex(hex_pair) if hex_pair else (escaped or literal).encode())
        pos = match.end()
    return decoded.decode()


def _record(output: str) -> dict[str, list[str]]:
    record: dict[str, list[str]] = {}
    for line in output.split('\n'):
        if not line:
            continue
        key, separator, data = line.partition(':')
        if not separator or key.lower() not in ('dn', 'cn', 'ak-active', 'memberof'):
            raise ValueError
        if data.startswith('<'):
            raise ValueError
        value = (
            base64.b64decode(data[1:].lstrip(' '), validate=True).decode()
            if data.startswith(':')
            else data.removeprefix(' ')
        )
        record.setdefault(key.lower(), []).append(value)
    return record


def decision(output: str, mac: str, policy: dict) -> str:
    """Interpret a completed search. An empty result identifies an unregistered MAC."""
    record = _record(output)
    if not record:
        return str(policy['default_vlan'])

    names = record.get('cn', [])
    user_dns = record.get('dn', [])
    if (
        len(names) != 1
        or len(user_dns) != 1
        or names[0].replace(':', '').replace('-', '').lower() != mac
        or user_dns[0].casefold() != f'cn={names[0]},ou=users,{policy["base_dn"]}'.casefold()
        or [state.lower() for state in record.get('ak-active', [])] != ['true']
    ):
        return 'deny'
    base = ',ou=groups,' + policy['base_dn']
    memberships = {_group(dn, base) for dn in record.get('memberof', [])}
    selected = memberships.intersection(policy['groups'])
    if len(selected) != 1:
        return 'deny'
    return str(policy['groups'][selected.pop()])


def lookup(mac: str, policy: dict, credential: Path) -> str:
    """Perform one bounded, read-only TLS search. A directory error is never an empty result."""
    mac = _mac(mac)
    octets = [mac[i : i + 2] for i in range(0, len(mac), 2)]
    spellings = sorted(
        {form for sep in ('', ':', '-') for form in (sep.join(octets), sep.join(octets).upper())}
    )
    query = '(|' + ''.join('(cn=' + form + ')' for form in spellings) + ')'
    url = policy['url']
    environment = {
        'LC_ALL': 'C',
        'LDAPTLS_CACERT': policy['ca_file'],
        'LDAPTLS_REQCERT': 'demand',
        'LDAPTLS_REQSAN': 'demand',
        'LDAPTLS_PROTOCOL_MIN': '3.3',
    }
    # The native directory-password grammar treats a single final LF as a file terminator.
    with credential.open('rb') as source:
        password = source.read(MAX_PASSWORD_BYTES + 2).removesuffix(b'\n')
    if not 1 <= len(password) <= MAX_PASSWORD_BYTES or b'\0' in password:
        return 'deny'

    with tempfile.TemporaryFile() as secret, tempfile.TemporaryFile() as errors:
        secret.write(password)
        secret.seek(0)
        argv = [
            '/usr/bin/ldapsearch',
            '-LLL',
            '-x',
            '-o',
            'ldif-wrap=no',
            '-o',
            'nettimeout=2',
            '-H',
            url.replace('ldap+starttls:', 'ldap:', 1),
            *(['-ZZ'] if url.startswith('ldap+starttls:') else []),
            '-D',
            policy['bind_dn'],
            '-y',
            f'/proc/self/fd/{secret.fileno()}',
            '-b',
            'ou=users,' + policy['base_dn'],
            '-s',
            'one',
            '-z',
            '2',
            '-l',
            '3',
            query,
            'cn',
            'ak-active',
            'memberOf',
        ]
        try:
            output = run_bounded(
                argv,
                time.monotonic() + 4,
                MAX_OUTPUT,
                environment=environment,
                io=CommandIO((secret.fileno(),), errors.fileno()),
            )
        except QueryTimeoutError:
            return 'offline'
        except CommandExitError as error:
            # OpenLDAP exits 1 on a failed StartTLS connection as well as an LDAP
            # operations error. Only its local transport diagnostic permits fallback.
            errors.seek(0)
            transport = errors.readline(256) == b"ldap_start_tls: Can't contact LDAP server (-1)\n"
            return (
                'offline'
                if error.status in LDAP_UNAVAILABLE or (error.status == 1 and transport)
                else 'deny'
            )
        except QueryError:
            return 'deny'
    return decision(output, mac, policy)


def _query(mac: str) -> str:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(6)
        connection.connect(SOCKET)
        connection.sendall((_mac(mac) + '\n').encode('ascii'))
        connection.shutdown(socket.SHUT_WR)
        with connection.makefile('rb') as stream:
            answer = stream.readline(WIRE_LIMIT)
    if not answer.endswith(b'\n'):
        return 'deny'
    result = answer[:-1].decode('ascii')
    if result in ('offline', 'deny') or (
        re.fullmatch(r'[1-9][0-9]{0,3}', result) and int(result) <= MAX_VLAN
    ):
        return result
    return 'deny'


def main() -> int:
    """Serve a socket activation or return one control attribute to the RADIUS daemon."""
    match sys.argv[1:]:
        case ['serve']:
            request = sys.stdin.buffer.readline(WIRE_LIMIT)
            result = 'deny'
            if request.endswith(b'\n'):
                try:
                    result = lookup(
                        request[:-1].decode('ascii'),
                        json.loads(MANIFEST.read_bytes()),
                        Path(os.environ['CREDENTIALS_DIRECTORY']) / 'directory-password',
                    )
                except (OSError, ValueError, KeyError, TypeError):
                    result = 'deny'
            sys.stdout.write(result + '\n')
        case ['query', mac]:
            try:
                result = _query(mac)
            except (OSError, ValueError):
                result = 'deny'
            sys.stdout.write(f'Tmp-String-2 := "{result}"\n')
        case _:
            return 1
    return 0
