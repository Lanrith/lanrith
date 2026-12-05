"""Prepare synthetic policy profiles and inspect live guard hooks in qualification."""

import hashlib
import json
import os
import pwd
import tempfile
import time
from pathlib import Path

from lanrith.build.finalize_image import verify_reader
from lanrith.runtime.policy.policy_runtime import (
    CONFIG,
    CONTRACT,
    GENERATION,
    HASH,
    MAX_CREDENTIAL_BYTES,
    MAX_NFT_LISTING_BYTES,
    OBSERVATIONS,
    READER,
    FilePermissions,
    PolicyRuntimeError,
    atomic,
    command,
    decode,
    exact,
    load_contract,
    private_directory,
    read,
)
from tests.vm.platform.vm import run


class GuardReadinessError(PolicyRuntimeError):
    """Contains only fixed messages and validated guard interface names."""


def metadata(contract: dict) -> dict:
    """Read and validate the compiled profile metadata for the installed contract."""
    value = exact(
        decode(read(Path(contract['profile_metadata']), 4096), 4096),
        {'schema_version', 'profile_sha256', 'floor_sha256', 'guards_sha256'},
        'Policy profile metadata',
    )
    if value['schema_version'] != 1 or any(
        not isinstance(value[key], str) or not HASH.fullmatch(value[key])
        for key in ('profile_sha256', 'floor_sha256', 'guards_sha256')
    ):
        msg = 'Policy profile metadata value differs.'
        raise PolicyRuntimeError(msg)
    profile = read(
        Path(contract['profile_directory']) / 'profile.json', 8 * 1024 * 1024, private=True
    )
    guards = read(Path(contract['profile_directory']) / 'guards.nft', 8 * 1024 * 1024, private=True)
    if (
        hashlib.sha256(profile).hexdigest() != value['profile_sha256']
        or hashlib.sha256(guards).hexdigest() != value['guards_sha256']
    ):
        msg = 'Policy profile artifact differs from its image pin.'
        raise PolicyRuntimeError(msg)
    return value


def wait_interfaces(contract: dict) -> None:
    """Wait for the network interfaces required by the compiled policy."""
    deadline = time.monotonic() + 45
    while missing := [
        name
        for name in contract['guard_interfaces']
        if not (Path('/sys/class/net') / name).exists()
    ]:
        if time.monotonic() >= deadline:
            raise GuardReadinessError('Missing policy guard interfaces: ' + ', '.join(missing))
        time.sleep(0.2)


def credential(contract: dict) -> str | None:
    """Read the selected service credential within its declared size limit."""
    directory = os.environ.get('CREDENTIALS_DIRECTORY')
    if not directory:
        msg = 'Directory credential transport is unavailable.'
        raise PolicyRuntimeError(msg)
    root = Path(directory)
    value = read(root / contract['directory']['credential_name'], 4097, private=True)
    if value.endswith(b'\n'):
        value = value[:-1]
    if not value or len(value) > MAX_CREDENTIAL_BYTES or b'\x00' in value:
        msg = 'Directory credential value differs.'
        raise PolicyRuntimeError(msg)
    try:
        return value.decode('utf-8')
    except UnicodeError as error:
        msg = 'Directory credential encoding differs.'
        raise PolicyRuntimeError(msg) from error


def reader_configuration(directory: dict) -> dict:
    """Derive the directory reader configuration for the installed policy."""
    return {
        'schema_version': 1,
        'directory_url': directory['url'],
        'base_dn': directory['base_dn'],
        'helper_socket': '/run/router-policy-ipc/requests.sock',
        'custom_ca': True,
        **{key: directory[key] for key in ('search_mode', 'mapping') if key in directory},
    }


def check_reader_configuration(directory: dict) -> None:
    """Check custom LDAP settings with the image's reader before the image is signed."""
    if 'mapping' in directory or 'search_mode' in directory:
        verify_reader(directory, json.dumps(reader_configuration(directory)).encode())


def prepare_reader(contract: dict, password: str) -> None:
    """Prepare the unprivileged policy reader and its configuration files."""
    account = pwd.getpwnam('router-policy-reader')
    if account.pw_uid == 0:
        msg = 'Directory reader identity is not isolated.'
        raise PolicyRuntimeError(msg)
    try:
        READER.lstat()
    except FileNotFoundError:
        # Only publish the final name once the directory has its intended identity.
        # A killed process may leave an empty private staging directory in /run.
        with tempfile.TemporaryDirectory(prefix='.policy-reader-', dir=READER.parent) as work:
            staged = Path(work) / 'private'
            staged.mkdir(mode=0o700)
            os.chown(staged, account.pw_uid, account.pw_gid)
            staged.rename(READER)
    private_directory(READER, owner=account.pw_uid, group=account.pw_gid)
    source = Path(contract['directory']['ca_file'])
    ca = read(source, 64 * 1024)
    reader = reader_configuration(contract['directory'])
    permissions = FilePermissions(owner=account.pw_uid, group=account.pw_gid)
    atomic(READER / 'reader.json', reader, permissions=permissions)
    atomic(
        READER / 'credentials.json',
        {'bind_dn': contract['directory']['bind_dn'], 'password': password},
        permissions=permissions,
    )
    atomic(READER / 'ca.pem', ca, permissions=permissions)


def publish_runtime(contract: dict, profile: dict, mapping: str) -> None:
    """Publish the generated policy runtime configuration for the reader."""
    reader = pwd.getpwnam('router-policy-reader').pw_uid
    operator = pwd.getpwnam('router-policy-operator').pw_uid
    if not reader or not operator or reader == operator:
        msg = 'Policy runtime identities are not isolated.'
        raise PolicyRuntimeError(msg)
    generation = {
        'schema_version': 1,
        'sequence': 1,
        'floor_hash': profile['floor_sha256'],
        'mapping_hash': mapping,
        'ready': True,
    }
    helper = {
        'schema_version': 1,
        'mode': 'enforce',
        'profile': {
            'directory': contract['profile_directory'],
            'sha256': profile['profile_sha256'],
        },
        'generation_directory': contract['generation_directory'],
        'state_directory': contract['state_directory'],
        'nft_executable': contract['nft_executable'],
        'reader_uid': reader,
        'operator_uid': operator,
        # Translation adds independently checked native and wire paths.
        # Select the helper's existing supported cap from this narrow
        # image contract; evidence and grant expiry anchors are unchanged.
        'request_timeout_ms': 10000 if contract['translation_manifests'] else 5000,
        'request_socket': '/run/router-policy-ipc/requests.sock',
        'status_socket': '/run/router-policy-ipc/status.sock',
        'expected_generation': generation,
    }
    observer = contract.get('observer')
    if observer is not None and observer['uid'] not in (0, reader, operator):
        try:
            account = pwd.getpwnam(observer['user'])
        except KeyError:
            account = None
        if account is not None and (account.pw_uid, account.pw_gid) == (
            observer['uid'],
            observer['gid'],
        ):
            helper.update(observer_uid=observer['uid'], observations_socket=str(OBSERVATIONS))
    helper.update(backend='tun', conntrack_executable='/usr/sbin/conntrack')
    atomic(CONFIG / 'helper.json', helper)
    atomic(GENERATION / 'generation.json', generation)


def guard_device_matches(nft: str, hook: dict, name: str, interface: str) -> bool:
    """Verify that the nftables guard hook applies to the selected interface."""
    if 'dev' in hook or 'devs' in hook:
        return hook.get('dev') == interface and 'devs' not in hook
    # nft 1.0.9 can omit the device in JSON even for a single-device hook.
    # Its numeric text listing identifies the interface. Match the entire chain
    # so multiple devices, extra rules or a different policy cannot qualify.
    listing = run(
        nft,
        '-n',
        'list',
        'chain',
        'netdev',
        'lanrith_identity',
        name,
        timeout=5,
    )
    expected = (
        f'table netdev lanrith_identity {{ chain {name} {{ type filter hook egress '
        f'device "{interface}" priority 0; policy accept; jump tp_identity }} }}'
    )
    return len(listing) <= MAX_NFT_LISTING_BYTES and listing.split() == expected.encode().split()


def verify_guard_hooks(contract: dict) -> None:
    """Verify the installed guard chains and their hook identities."""
    listing = run(
        contract['nft_executable'],
        '-j',
        '-n',
        '-t',
        'list',
        'table',
        'netdev',
        'lanrith_identity',
        timeout=5,
    )
    # Match the pinned helper's complete nft program listing limit.
    rows = decode(listing, 16 * 1024 * 1024)['nftables']
    tables = [row['table'] for row in rows if 'table' in row]
    hooks = {row['chain']['name']: row['chain'] for row in rows if 'hook' in row.get('chain', {})}
    expected = {
        f'tp_egress_{index}': name for index, name in enumerate(contract['guard_interfaces'])
    }
    if len(tables) != 1 or tables[0].get('flags') or hooks.keys() != expected.keys():
        msg = 'Live policy guard table or hook inventory differs.'
        raise GuardReadinessError(msg)
    rules = {name: [] for name in expected}
    for row in rows:
        rule = row.get('rule', {})
        if rule.get('chain') in rules:
            rules[rule['chain']].append(rule['expr'])
    for name, interface in expected.items():
        hook = hooks[name]
        if (
            (hook.get('type'), hook.get('hook'), hook.get('prio'), hook.get('policy'))
            != ('filter', 'egress', 0, 'accept')
            or rules[name] != [[{'jump': {'target': 'tp_identity'}}]]
            or not guard_device_matches(contract['nft_executable'], hook, name, interface)
        ):
            raise GuardReadinessError('Live policy guard differs for interface ' + interface + '.')


def install_guards(contract_path: Path = CONTRACT) -> None:
    """Install the guards selected by the compiled policy contract."""
    if os.geteuid() != 0:
        msg = 'Policy guard installation requires root.'
        raise PolicyRuntimeError(msg)
    contract = load_contract(contract_path)
    pins = metadata(contract)
    wait_interfaces(contract)
    guards = read(Path(contract['profile_directory']) / 'guards.nft', 8 * 1024 * 1024, private=True)
    if hashlib.sha256(guards).hexdigest() != pins['guards_sha256']:
        msg = 'Policy guards changed after image verification.'
        raise PolicyRuntimeError(msg)
    # Re-declaring a table appends its rules. Replace this fixed guard table's
    # rules in one atomic batch, retaining set elements and their expiry times.
    # The main access table and its startup barrier remain untouched.
    batch = b'add table netdev lanrith_identity\nflush table netdev lanrith_identity\n' + guards
    command([contract['nft_executable'], '-f', '-'], data=batch)
    verify_guard_hooks(contract)
