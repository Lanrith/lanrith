"""Bounded native credential grammars; no paths, transport or persistence."""

import base64
import binascii
import json
import re
from pathlib import PurePosixPath

from lanrith.contracts.release.release import require, unique
from lanrith.contracts.snmp.credentials import parse as parse_snmp_credential

FORMAT_UNITS = {
    'pppoe-username': {'lanrith-pppoe.service'},
    'pppoe-password': {'lanrith-pppoe.service'},
    'tsig-base64': {'named.service', 'lanrith-dns-state.service'},
    'bgp-token': {'frr.service', 'lanrith-routing-credentials.service'},
    'radius-secret': {'freeradius.service', 'lanrith-radius-runtime.service'},
    'directory-password': {
        'lanrith-policy-bootstrap.service',
        'lanrith-policy-bindings.service',
        'lanrith-policy-helper.service',
        'lanrith-policy-reader.service',
        'lanrith-policy-helper-requests.socket',
        'lanrith-policy-helper-status.socket',
    },
    'log-password': {'alloy.service'},
    'snmp-user': {'snmpd.service'},
}
FORMATS = set(FORMAT_UNITS)
UNITS = set().union(*FORMAT_UNITS.values())


def consumer_units(catalog: dict) -> list[str]:
    """Resolve the v1 credential catalog to this image's service layout."""
    # Pending transactions embed the signed catalog. Preserve its v1 unit
    # names and hash so either A/B slot can validate the other slot's journal.
    return sorted(
        'lanrith-policy-reader-setup.service'
        if unit == 'lanrith-policy-bootstrap.service'
        else unit
        for unit in catalog['units']
    )


# Runtime file readers and the daemons that use their prepared files.
# The six historical policy units remain in FORMAT_UNITS for wire compatibility.
STARTUP_UNITS = {
    **FORMAT_UNITS,
    'directory-password': {'lanrith-policy-reader-setup.service', 'lanrith-policy-reader.service'},
}


MAX_CREDENTIALS = 256
MAX_CUSTODY_PATH_LENGTH = 256
MAX_NATIVE_REFERENCE_LENGTH = 48
MAX_PASSWORD_BYTES = 4096
MAX_CREDENTIAL_BYTES = MAX_PASSWORD_BYTES + 1
MAX_TSIG_BYTES = 256
MIN_TSIG_KEY_BYTES = 16
MAX_TSIG_KEY_BYTES = 128
MAX_BGP_TOKEN_BYTES = 81
MAX_PPP_WORD_BYTES = 255


def validate_catalog(value: dict) -> dict:
    """Check that each credential has an exclusive path and exactly its native consumers."""
    require(
        isinstance(value, dict)
        and set(value) == {'schema', 'credentials', 'units'}
        and type(value['schema']) is int
        and value['schema'] == 1
        and isinstance(value['credentials'], list)
        and len(value['credentials']) <= MAX_CREDENTIALS
        and isinstance(value['units'], list),
        'Credential catalog differs.',
    )
    names, paths, units = [], [], set()
    for item in value['credentials']:
        require(
            isinstance(item, dict)
            and set(item) == {'reference', 'path', 'format', 'parameters'}
            and isinstance(item['reference'], str)
            and re.fullmatch(r'[a-z][a-z0-9_-]{0,63}', item['reference'])
            and isinstance(item['format'], str)
            and item['format'] in FORMATS
            and isinstance(item['parameters'], dict)
            and isinstance(item['path'], str)
            and len(item['path']) <= MAX_CUSTODY_PATH_LENGTH
            and re.fullmatch(r'/[A-Za-z0-9_./-]+', item['path']),
            'Credential descriptor differs.',
        )
        path = PurePosixPath(item['path'])
        require(
            str(path) == item['path']
            and '..' not in path.parts
            and (
                str(path).startswith(('/var/lib/', '/var/cache/'))
                or str(path)
                == '/usr/lib/lanrith/credentials/core/'
                + item['reference']
                + ('/snmpd.conf' if item['format'] == 'snmp-user' else '')
            )
            and str(path.parent) not in ('/var/lib', '/var/cache', '/var/lib/lanrith')
            and not path.is_relative_to('/var/lib/lanrith/credential-provisioning')
            and not path.is_relative_to('/var/lib/lanrith/extension-credentials')
            and not path.is_relative_to('/var/lib/lanrith/extension-credential-provisioning')
            and not path.name.startswith(('.provisioning-', '.activation'))
            and path.name != '.lock',
            'Credential needs a dedicated directory outside provisioning control state.',
        )
        if item['format'] in ('tsig-base64', 'bgp-token'):
            require(
                len(item['reference']) <= MAX_NATIVE_REFERENCE_LENGTH,
                'Credential reference exceeds its native consumer limit.',
            )
        if item['format'] == 'snmp-user':
            parameters = item['parameters']
            require(
                path.name == 'snmpd.conf'
                and set(parameters) == {'username', 'header'}
                and isinstance(parameters['username'], str)
                and re.fullmatch(r'[A-Za-z][A-Za-z0-9_.-]{2,31}', parameters['username'])
                and isinstance(parameters['header'], str)
                and re.fullmatch(r'#[ -~]{1,125}\n', parameters['header']),
                'SNMP provisioning identity differs.',
            )
        else:
            require(item['parameters'] == {}, 'Unexpected credential parameters.')
        names.append(item['reference'])
        paths.append(path)
        units.update(FORMAT_UNITS[item['format']])
    require(
        names == sorted(set(names))
        and len(paths) == len(set(paths))
        and sum(item['format'] == 'snmp-user' for item in value['credentials']) <= 1
        and not any(a != b and a in b.parents for a in paths for b in paths)
        and value['units'] == sorted(units),
        'Credential inventory is ambiguous or has unexpected service control.',
    )
    return value


class CredentialValueError(ValueError):
    """A credential differs from its compiled native consumer grammar."""


def validate(item: dict, raw: bytes) -> bytes:
    """Return the native secret bytes and redact errors from the underlying parsers."""
    if not isinstance(raw, bytes) or not 1 <= len(raw) <= MAX_CREDENTIAL_BYTES:
        msg = 'Credential size or type differs.'
        raise CredentialValueError(msg)

    kind = item['format']
    try:
        return _native_secret(kind, item, raw)
    except (ValueError, UnicodeError, TypeError, KeyError, binascii.Error, RecursionError):
        msg = 'Credential does not match its native grammar.'
        raise CredentialValueError(msg) from None


def _native_secret(kind: str, item: dict, raw: bytes) -> bytes:
    body = raw.removesuffix(b'\n')
    if kind == 'tsig-base64':
        decoded = base64.b64decode(body, validate=True)
        if (
            len(raw) > MAX_TSIG_BYTES
            or not MIN_TSIG_KEY_BYTES <= len(decoded) <= MAX_TSIG_KEY_BYTES
            or base64.b64encode(decoded) != body
        ):
            raise ValueError
    elif kind == 'bgp-token':
        if len(raw) > MAX_BGP_TOKEN_BYTES or not re.fullmatch(rb'[a-zA-Z0-9_+=./:-]{1,80}', body):
            raise ValueError
    elif kind in ('pppoe-username', 'pppoe-password'):
        _validate_ppp_word(body)
    elif kind == 'radius-secret':
        body = _radius_secret(raw, body)
    elif kind in ('directory-password', 'log-password'):
        _validate_password(kind, body)
    elif kind == 'snmp-user':
        # This pure native grammar is installed beside the package. Its
        # fields and header are selected by the image, never by the caller.
        value = parse_snmp_credential(raw, header=item['parameters']['header'])
        if value['username'] != item['parameters']['username']:
            raise ValueError
        body = raw
    else:
        raise ValueError
    return body


def _validate_ppp_word(body: bytes) -> None:
    if not 1 <= len(body) <= MAX_PPP_WORD_BYTES or not body.decode('utf-8').isprintable():
        raise ValueError


def _validate_password(kind: str, body: bytes) -> None:
    if not 1 <= len(body) <= MAX_PASSWORD_BYTES or b'\x00' in body:
        raise ValueError
    if kind == 'directory-password':
        body.decode('utf-8')
    elif b'\r' in body or b'\n' in body:
        raise ValueError


def _radius_secret(raw: bytes, body: bytes) -> bytes:
    if len(raw) > MAX_PASSWORD_BYTES:
        raise ValueError

    if body.startswith(b'{'):
        value = json.loads(body, object_pairs_hook=unique)
        if (
            not isinstance(value, dict)
            or set(value) != {'shared_secret'}
            or not isinstance(value['shared_secret'], str)
        ):
            raise ValueError
        body = value['shared_secret'].encode('ascii')
    if not re.fullmatch(rb'[A-Za-z0-9+/_=-]{32,256}', body):
        raise ValueError
    return body
