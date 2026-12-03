"""SNMP credential grammar shared by Ansible and image activation."""

import argparse
import ipaddress
import os
import re
import stat
import sys
from pathlib import Path


class SNMPError(ValueError):
    """An invalid credential or listener, with the exit status reported by the audit CLI."""

    def __init__(self, message: str, code: int = 65) -> None:
        """Keep the diagnostic and its command exit status together."""
        super().__init__(message)
        self.code = code


AUTH = {'SHA', 'SHA-256', 'SHA-384', 'SHA-512'}
PRIV = {'AES', 'AES-128', 'AES-192', 'AES-256'}
HEADER = '# Managed by the Lanrith owner runtime.\n'


MAX_CREDENTIAL_BYTES = 4097
SOCKET_COLUMNS = 5
SHARED_DIRECTORY_MODE = 0o750
PRIVATE_DIRECTORY_MODE = 0o700
PRIVATE_FILE_MODE = 0o600


def validate(value: dict) -> dict[str, str]:
    """Check the SNMPv3 algorithms, user name and passphrases accepted by Net-SNMP."""
    if (
        not isinstance(value, dict)
        or set(value)
        != {'username', 'auth_protocol', 'priv_protocol', 'auth_password', 'priv_password'}
        or not isinstance(value['username'], str)
        or re.fullmatch(r'[A-Za-z][A-Za-z0-9_.-]{2,31}', value['username']) is None
        or not isinstance(value['auth_protocol'], str)
        or value['auth_protocol'] not in AUTH
        or not isinstance(value['priv_protocol'], str)
        or value['priv_protocol'] not in PRIV
    ):
        msg = 'SNMP credential fields or algorithms are invalid.'
        raise SNMPError(msg)
    for name in ('auth_password', 'priv_password'):
        password = value[name]
        # Net-SNMP's token parser consumes backslash escapes even inside
        # quotes. Bound the token and reject characters it could reinterpret.
        if (
            not isinstance(password, str)
            or re.fullmatch(r'[!-~]{16,255}', password) is None
            or any(character in password for character in '"\'\\')
        ):
            msg = (
                'SNMP passphrases require 16-255 printable ASCII characters without quotes or '
                'backslashes.'
            )
            raise SNMPError(msg)
    return value


def validate_header(header: str) -> str:
    """Check that the owner header occupies exactly one ASCII comment line."""
    if not isinstance(header, str) or re.fullmatch(r'#[ -~]{1,125}\n', header) is None:
        msg = 'SNMP credential header must be one bounded ASCII comment line.'
        raise SNMPError(msg)
    return header


def configuration(value: dict, header: str = HEADER) -> bytes:
    """Render the managed createUser directive for the validated SNMPv3 user."""
    value = validate(value)
    return (
        validate_header(header) + f'createUser {value["username"]} {value["auth_protocol"]} '
        f'"{value["auth_password"]}" {value["priv_protocol"]} "{value["priv_password"]}"\n'
    ).encode('ascii')


def parse(raw: bytes, header: str = HEADER) -> dict[str, str]:
    """Recover the managed SNMPv3 credential from its exact configuration format."""
    try:
        text = raw.decode('ascii')
    except (AttributeError, UnicodeError) as error:
        msg = 'SNMP credential file is not supported ASCII configuration.'
        raise SNMPError(msg) from error
    pattern = (
        re.escape(validate_header(header))
        + r'createUser ([A-Za-z][A-Za-z0-9_.-]{2,31}) ([A-Z0-9-]+) '
        r'"([^"\n]+)" ([A-Z0-9-]+) "([^"\n]+)"\n'
    )
    match = re.fullmatch(pattern, text)
    if match is None:
        msg = 'SNMP credential file does not have the managed format.'
        raise SNMPError(msg)
    return validate(
        dict(
            zip(
                ('username', 'auth_protocol', 'auth_password', 'priv_protocol', 'priv_password'),
                match.groups(),
                strict=True,
            )
        )
    )


def listener_address(value: str) -> str:
    """Return the canonical IPv6 address allowed on the SNMP listener."""
    message = 'SNMP listener must be a concrete unscoped IPv6 address.'
    if not isinstance(value, str) or '%' in value:
        raise SNMPError(message)

    try:
        address = ipaddress.IPv6Address(value)
    except ValueError as error:
        raise SNMPError(message) from error

    if address.is_unspecified or address.is_multicast or address.is_link_local:
        raise SNMPError(message)
    return str(address)


def listeners(ipv6: bytes, ipv4: bytes, address: str) -> None:
    """Require exactly the intended local UDP/161 endpoint and no IPv4 one."""
    wanted = f'[{listener_address(address)}]:161'
    endpoints = []
    for raw, is_ipv4 in ((ipv6, False), (ipv4, True)):
        try:
            text = raw.decode('ascii')
        except (AttributeError, UnicodeError) as error:
            msg = 'SNMP socket inventory is malformed.'
            raise SNMPError(msg, 69) from error
        for line in text.splitlines():
            fields = line.split()
            if (
                len(fields) != SOCKET_COLUMNS
                or fields[0] != 'UNCONN'
                or not all(item.isascii() and item.isdigit() for item in fields[1:3])
            ):
                msg = 'SNMP socket inventory is malformed.'
                raise SNMPError(msg, 69)
            endpoint = fields[3]
            if not endpoint.endswith(':161'):
                msg = 'SNMP socket filter returned an unexpected endpoint.'
                raise SNMPError(msg, 69)
            if is_ipv4:
                msg = 'SNMP has a forbidden IPv4 listener.'
                raise SNMPError(msg, 69)
            match = re.fullmatch(r'\[([^\]]+)\]:161', endpoint)
            if match is None:
                msg = 'SNMP IPv6 listener is wildcard or malformed.'
                raise SNMPError(msg, 69)
            endpoints.append(f'[{listener_address(match[1])}]:161')
    if endpoints != [wanted]:
        msg = 'SNMP is not bound exclusively to the required IPv6 endpoint.'
        raise SNMPError(msg, 69)


def audit(path: str | Path) -> None:
    """Check ownership, permissions and contents for a legacy or current credential file."""
    path = Path(path)
    if not path.is_absolute() or path.resolve(strict=True) != path:
        msg = 'SNMP credential path contains a symlink.'
        raise SNMPError(msg)
    parent = path.parent.stat()
    if parent.st_uid != 0 or not (
        stat.S_IMODE(parent.st_mode) == SHARED_DIRECTORY_MODE
        or (parent.st_gid == 0 and stat.S_IMODE(parent.st_mode) == PRIVATE_DIRECTORY_MODE)
    ):
        msg = 'SNMP credential directory has unsafe ownership or mode.'
        raise SNMPError(msg)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_uid != 0
            or stat.S_IMODE(info.st_mode) != PRIVATE_FILE_MODE
            or info.st_size > MAX_CREDENTIAL_BYTES
        ):
            msg = 'SNMP credential file has unsafe metadata.'
            raise SNMPError(msg)
        parse(stream.read(MAX_CREDENTIAL_BYTES + 1))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Read-only SNMP credential validation.')
    parser.add_argument('--file', required=True)
    args = parser.parse_args()
    try:
        audit(args.file)
    except (OSError, ValueError, KeyError):
        sys.stderr.write(
            'SNMP credential audit failed; encoding, grammar, or metadata is invalid.\n'
        )
        raise SystemExit(65) from None
