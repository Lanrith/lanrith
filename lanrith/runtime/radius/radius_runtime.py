"""Stage only credential-bearing FreeRADIUS fragments from compiled JSON."""

import argparse
import errno
import fcntl
import grp
import ipaddress as ip
import os
import re
import stat
import time
from collections.abc import Sequence
from pathlib import Path

from lanrith.runtime.policy.policy_runtime import decode, exact, read

INITIAL_RETRY_DELAY = 0.25


MAX_PORT = 65_535
MAX_LISTENERS = 3
MAX_VLAN_ID = 4094
RADIUS_AUTH_PORT = 1812
RADIUS_ACCOUNTING_PORT = 1813
MAX_RADIUS_CLIENTS = 64
MIN_RESPONSE_WINDOW_SECONDS = 2
MAX_RESPONSE_WINDOW_SECONDS = 27


MANIFEST = Path('/usr/share/lanrith/radius.json')
RUNTIME = Path('/run/lanrith-radius')
# Leave time within the unit's 30s hard limit for setup and error reporting.
RETRY_SECONDS = 10
RETRYABLE = {
    errno.EAGAIN,
    errno.EBUSY,
    errno.EDQUOT,
    errno.EINTR,
    errno.EIO,
    errno.ENOSPC,
    errno.ESTALE,
}
NAME = re.compile(r'[a-z][a-z0-9_-]{0,63}\Z')
SECRET = re.compile(r'[A-Za-z0-9+/_=-]{32,256}\Z', re.ASCII)


class RadiusRuntimeError(ValueError):
    """The compiled RADIUS boundary or a protected credential differs."""


def _client_credentials(clients: list[dict]) -> tuple[set[str], set[str]]:
    names = set()
    references = set()
    for client in clients:
        required = {'name', 'address', 'kind', 'credential_name'}
        optional = {'port'}
        if (
            not isinstance(client, dict)
            or not required <= set(client)
            or not set(client) <= required | optional
        ):
            msg = 'RADIUS client structure differs.'
            raise RadiusRuntimeError(msg)
        try:
            scope = ip.ip_network(client['address'])
        except (TypeError, ValueError) as error:
            msg = 'RADIUS client address differs.'
            raise RadiusRuntimeError(msg) from error
        if (
            not NAME.fullmatch(client['name'])
            or client['name'] in names
            or str(scope) != client['address']
            or client['kind'] not in ('wired_mab', 'wireless_mac')
            or not NAME.fullmatch(client['credential_name'])
            or (
                'port' in client
                and (type(client['port']) is not int or not 1 <= client['port'] <= MAX_PORT)
            )
        ):
            msg = 'RADIUS client value differs.'
            raise RadiusRuntimeError(msg)
        names.add(client['name'])
        references.add(client['credential_name'])
    return names, references


def _proxy_credential(value: dict) -> str:
    proxy_keys = {'address', 'port', 'source', 'credential_name'}
    if value['fallback_clients']:
        proxy_keys.add('response_window')
    proxy = exact(value['proxy'], proxy_keys, 'RADIUS proxy')
    if 'response_window' in proxy and (
        type(proxy['response_window']) is not int
        or not MIN_RESPONSE_WINDOW_SECONDS
        <= proxy['response_window']
        <= MAX_RESPONSE_WINDOW_SECONDS
    ):
        msg = 'RADIUS fallback response window differs.'
        raise RadiusRuntimeError(msg)
    try:
        target, source = ip.ip_address(proxy['address']), ip.ip_address(proxy['source'])
    except (TypeError, ValueError) as error:
        msg = 'RADIUS proxy address differs.'
        raise RadiusRuntimeError(msg) from error
    if (
        proxy['port'] != RADIUS_AUTH_PORT
        or target.version != source.version
        or str(source) not in value['listeners']
        or not NAME.fullmatch(proxy['credential_name'])
    ):
        msg = 'RADIUS proxy value differs.'
        raise RadiusRuntimeError(msg)
    return proxy['credential_name']


def _validate_fallback_clients(value: dict, names: set[str]) -> None:
    if value['fallback_clients'] != sorted(set(value['fallback_clients'])) or any(
        name not in names for name in value['fallback_clients']
    ):
        msg = 'RADIUS fallback inventory differs.'
        raise RadiusRuntimeError(msg)
    by_name = {client['name']: client for client in value['clients']}
    if any(
        by_name[name]['kind'] != 'wired_mab'
        or 'port' not in by_name[name]
        or ip.ip_network(by_name[name]['address']).num_addresses != 1
        for name in value['fallback_clients']
    ):
        msg = 'RADIUS fallback scope differs.'
        raise RadiusRuntimeError(msg)


def load(path: Path = MANIFEST) -> tuple:
    """Read and validate the compiled RADIUS listener, client and proxy manifest."""
    value = exact(
        decode(read(path, 256 * 1024), 256 * 1024),
        {
            'schema_version',
            'listeners',
            'authentication_port',
            'accounting_port',
            'admission_vlan',
            'clients',
            'proxy',
            'fallback_clients',
        },
        'RADIUS runtime',
    )
    if (
        value['schema_version'] != 1
        or value['authentication_port'] != RADIUS_AUTH_PORT
        or value['accounting_port'] != RADIUS_ACCOUNTING_PORT
        or type(value['admission_vlan']) is not int
        or not 1 <= value['admission_vlan'] <= MAX_VLAN_ID
        or not isinstance(value['listeners'], list)
        or not 1 <= len(value['listeners']) <= MAX_LISTENERS
        or not isinstance(value['clients'], list)
        or not 1 <= len(value['clients']) <= MAX_RADIUS_CLIENTS
        or not isinstance(value['fallback_clients'], list)
    ):
        msg = 'RADIUS runtime structure differs.'
        raise RadiusRuntimeError(msg)
    try:
        listeners = [ip.ip_address(item) for item in value['listeners']]
    except (TypeError, ValueError) as error:
        msg = 'RADIUS listener differs.'
        raise RadiusRuntimeError(msg) from error
    if value['listeners'] != list(dict.fromkeys(map(str, listeners))):
        msg = 'RADIUS listener inventory differs.'
        raise RadiusRuntimeError(msg)
    names, references = _client_credentials(value['clients'])
    references.add(_proxy_credential(value))
    _validate_fallback_clients(value, names)
    return value, references


def credential(name: str) -> str:
    """Read the named credential from the systemd credential directory and check its grammar."""
    root = os.environ.get('CREDENTIALS_DIRECTORY')
    if not root or not NAME.fullmatch(name):
        msg = 'RADIUS credential transport differs.'
        raise RadiusRuntimeError(msg)
    raw = read(Path(root) / name, 4096, private=True)
    if raw.endswith(b'\n'):
        raw = raw[:-1]
    try:
        text = raw.decode('ascii')
    except UnicodeError as error:
        msg = 'RADIUS credential encoding differs.'
        raise RadiusRuntimeError(msg) from error
    if text.startswith('{'):
        value = exact(decode(raw, 4096), {'shared_secret'}, 'RADIUS credential')
        text = value['shared_secret']
    if not isinstance(text, str) or not SECRET.fullmatch(text):
        msg = 'RADIUS credential value differs.'
        raise RadiusRuntimeError(msg)
    return text


def publish(policy: dict, secrets: dict[str, str], gid: int) -> None:
    """Publish the runtime RADIUS configuration with ownership for the service group."""
    # The package includes proxy.conf at top level. Both sections share one
    # inode, which remains readable via any daemon's existing read-only bind.
    pending = RUNTIME / '.pending'
    try:
        with pending.open('xb') as stream:
            stream.write(clients_configuration(policy, secrets).encode('ascii'))
            stream.write(proxy_configuration(policy, secrets).encode('ascii'))
            stream.flush()
            os.fchown(stream.fileno(), 0, gid)
            os.fchmod(stream.fileno(), 0o640)
            os.fsync(stream.fileno())
        pending.replace(RUNTIME / 'radius.conf')
    finally:
        pending.unlink(missing_ok=True)


def clients_configuration(policy: dict, secrets: dict[str, str]) -> str:
    """Render the admitted NAS clients and their selected shared secrets."""
    lines = []
    for client in policy['clients']:
        lines += [
            'client ' + client['name'] + ' {',
            '    ipaddr = ' + client['address'],
            '    proto = udp',
            '    secret = "' + secrets[client['credential_name']] + '"',
            '    require_message_authenticator = yes',
            '    shortname = ' + client['name'],
            '}',
        ]
    return '\n'.join(lines) + '\n'


def proxy_configuration(policy: dict, secrets: dict[str, str]) -> str:
    """Render the upstream RADIUS pool and its realm configuration."""
    proxy = policy['proxy']
    address_field = 'ipv6addr' if ':' in proxy['address'] else 'ipaddr'
    lines = [
        'proxy server {',
        '    default_fallback = no',
        *(['    wake_all_if_all_dead = yes'] if policy['fallback_clients'] else []),
        '}',
        'home_server lanrith_upstream {',
        '    type = auth',
        '    ' + address_field + ' = ' + proxy['address'],
        '    port = 1812',
        '    proto = udp',
        '    secret = "' + secrets[proxy['credential_name']] + '"',
        '    src_ipaddr = ' + proxy['source'],
        '    require_message_authenticator = yes',
        *(
            ['    response_window = ' + str(proxy['response_window']), '    status_check = none']
            if policy['fallback_clients']
            else []
        ),
        '}',
        'home_server_pool lanrith_pool {',
        '    type = fail-over',
        '    home_server = lanrith_upstream',
    ]
    lines += [
        '}',
        'realm lanrith {',
        '    auth_pool = lanrith_pool',
        '    nostrip',
        '}',
        'realm NULL {',
        '    auth_pool = lanrith_pool',
        '}',
        'realm DEFAULT {',
        '    auth_pool = lanrith_pool',
        '}',
    ]
    return '\n'.join(lines) + '\n'


def stage_once(path: Path) -> None:
    """Stage one configuration under the runtime directory lock."""
    group = grp.getgrnam('freerad').gr_gid
    descriptor = os.open(RUNTIME, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (0, group, 0o700):
            msg = 'RADIUS runtime directory differs.'
            raise RadiusRuntimeError(msg)
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # A previous process may have been killed before the commit.
        (RUNTIME / '.pending').unlink(missing_ok=True)
        policy, references = load(path)
        secrets = {name: credential(name) for name in references}
        publish(policy, secrets, group)
    finally:
        os.close(descriptor)


def stage(path: Path = MANIFEST) -> None:
    """Stage RADIUS credentials and service configuration during privileged startup."""
    if os.getuid() != 0 or os.geteuid() != 0:
        msg = 'RADIUS staging requires root.'
        raise RadiusRuntimeError(msg)
    deadline = time.monotonic() + RETRY_SECONDS
    delay = INITIAL_RETRY_DELAY
    while True:
        try:
            stage_once(path)
        except OSError as error:
            remaining = deadline - time.monotonic()
            if error.errno not in RETRYABLE or remaining <= 0:
                raise
            if delay == INITIAL_RETRY_DELAY:
                print(
                    'radius-runtime: retrying staging after ' + errno.errorcode[error.errno],
                    file=os.sys.stderr,
                )
            time.sleep(min(delay, remaining))
            if time.monotonic() >= deadline:
                raise
            delay = min(delay * 2, 2)
        else:
            return


def main(arguments: Sequence[str] | None = None) -> int:
    """Prepare the private credentials and configuration used by the RADIUS daemon."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation', choices=('stage',))
    args = parser.parse_args(arguments)
    try:
        if args.operation == 'stage':
            stage()
    except (OSError, KeyError, TypeError, ValueError) as error:
        reason = (
            errno.errorcode.get(error.errno, 'I/O error')
            if isinstance(error, OSError)
            else type(error).__name__
        )
        print('radius-runtime: ' + reason + '; service remains closed', file=os.sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
