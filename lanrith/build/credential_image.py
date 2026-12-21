"""Build-time secret inputs for private images; never installed on the router."""

import base64
import hashlib
import json
import os
import re
import stat
import subprocess
from collections.abc import Collection
from pathlib import Path

from lanrith.build import extensions
from lanrith.compiler.credentials import credential_config
from lanrith.compiler.credentials.sources import sources
from lanrith.compiler.dns import authoritative
from lanrith.compiler.radius import native as radius_native
from lanrith.compiler.radius import radius
from lanrith.compiler.routing import routing
from lanrith.contracts.credentials import credential_values, extension_credential_values
from lanrith.contracts.release.release import ReleaseError, canonical, require, unique
from lanrith.contracts.snmp import credentials as snmp_credentials

MAX_NATIVE_CREDENTIAL_BYTES = 4097


LIMIT = 8 * 1024 * 1024


def inventory(value: dict, integrations: dict) -> dict:
    """Collect the credential references and validators required by all active consumers."""
    result = {
        item['reference']: (item, validate_native)
        for item in credential_config.catalog(value)['credentials']
    }
    require(
        set(integrations) == set(value['extensions']), 'Credential extension selections differ.'
    )
    admin = value['administration']
    if 'host_key_credential' in admin:
        name = admin['host_key_credential']
        require(name not in result, 'SSH host key must have a dedicated credential reference.')
        result[name] = (admin, validate_ssh_key)
    for name, (directory, digest) in integrations.items():
        declaration = extensions.admit(directory, digest)
        require(declaration['id'] == name, 'Credential extension identity differs.')
        if reference := declaration.get('frr_password_credential'):
            result[name + '/' + reference] = ({}, validate_headscale_password)
        active = any(
            settings.get('enabled') and settings.get('configuration') == name
            for settings in value['services'].values()
        )
        if active or not declaration['features']:
            catalog = extension_credential_values.declarations(
                name, declaration.get('credentials', []), declaration['files']
            )
            require(
                not any(
                    name + '/' + item['reference'] in result for item in catalog['credentials']
                ),
                'Extension build credential must have a dedicated reference.',
            )
            result.update(
                {
                    name + '/' + item['reference']: (item, extension_credential_values.validate)
                    for item in catalog['credentials']
                }
            )
    return result


def validate_headscale_password(_item: dict, raw: bytes) -> bytes:
    """Check the password before embedding it in the extension's FRR file."""
    body = raw.removesuffix(b'\n')
    require(re.fullmatch(rb'[0-9a-f]{64}', body), 'Invalid Headscale BGP password.')
    return body


def validate_ssh_key(admin: dict, raw: bytes) -> bytes:
    """Have OpenSSH decode the private key and match its optional public fingerprint."""
    result = subprocess.run(
        ['/usr/bin/ssh-keygen', '-y', '-P', '', '-f', '/dev/stdin'],
        input=raw,
        capture_output=True,
        timeout=10,
        check=False,
    )
    key = result.stdout.split()
    require(
        result.returncode == 0 and bool(key[1:]) and key[0] == b'ssh-ed25519',
        'Build SSH host key must be an unencrypted Ed25519 private key.',
    )
    fingerprint = (
        base64.b64encode(hashlib.sha256(base64.b64decode(key[1], validate=True)).digest())
        .decode()
        .rstrip('=')
    )
    if 'host_key_pin' in admin:
        require(
            admin['host_key_pin']['fingerprint'] == 'SHA256:' + fingerprint,
            'Build SSH host key does not match its configured pin.',
        )
    return raw


def private_read(path: Path, maximum: int) -> bytes:
    """No links, devices, shared permissions, oversized input or unstable reads."""
    require(path.resolve() == path, 'Build credential source cannot contain a symlink.')
    parent = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            os.close(parent)
            parent = child
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    finally:
        os.close(parent)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        require(
            stat.S_ISREG(before.st_mode)
            and (before.st_uid == os.getuid() or os.getuid() == 0)
            and before.st_nlink == 1
            and stat.S_IMODE(before.st_mode) in (0o400, 0o600)
            and 0 < before.st_size <= maximum,
            'Build credential source must be a private caller-owned regular file.',
        )
        raw = stream.read(maximum + 1)
        after = os.fstat(stream.fileno())
        require(
            len(raw) == before.st_size
            and len(raw) <= maximum
            and (
                before.st_dev,
                before.st_ino,
                before.st_size,
                before.st_mode,
                before.st_uid,
                before.st_mtime_ns,
                before.st_ctime_ns,
            )
            == (
                after.st_dev,
                after.st_ino,
                after.st_size,
                after.st_mode,
                after.st_uid,
                after.st_mtime_ns,
                after.st_ctime_ns,
            ),
            'Build credential input changed while reading.',
        )
        return raw


def validate(value: dict, integrations: dict, supplied: dict) -> dict:
    """Check that the supplied credentials exactly cover the required references and formats."""
    expected = inventory(value, integrations)
    selected_sources(value, expected)
    require(
        isinstance(supplied, dict) and set(supplied) == set(expected),
        'Build credential set is incomplete.',
    )
    for name, (item, check) in expected.items():
        check(item, supplied[name])
    return supplied


def selected_sources(value: dict[str, object], expected: Collection[str]) -> dict:
    """Dormant references may remain in intent; only active consumers read files."""
    declared = sources(value)
    require(
        set(expected) <= declared.keys(),
        'Build credentials must cover the active service and extension references.',
    )
    return {name: declared[name] for name in expected}


def resolve(value: dict, integrations: dict, *, environment_only: bool = False) -> dict:
    """Resolve active credential files and validate their contents before image assembly."""
    # Check the entire reference set before opening the first private input.
    expected = inventory(value, integrations)
    selected = selected_sources(value, expected)
    result = {}
    try:
        for name, (item, check) in expected.items():
            maximum = 65536 if '/' in name else MAX_NATIVE_CREDENTIAL_BYTES
            source = selected[name]
            if 'env' in source:
                raw = os.environb.get(source['env'].encode(), b'')
                require(0 < len(raw) <= maximum, 'Missing or oversized service credential.')
            else:
                require(not environment_only, 'Hosted builds require supplied service values.')
                raw = private_read(Path(source['file']), maximum)
            check(item, raw)
            result[name] = raw
    except (OSError, ValueError, TypeError):
        raise ReleaseError(
            'Build credential ' + name + ' is unavailable, unsafe or invalid.'
        ) from None
    return result


def encode(supplied: dict) -> bytes:
    """Encode the credential bytes in a bounded canonical JSON bundle."""
    raw = canonical(
        {name: base64.b64encode(body).decode('ascii') for name, body in sorted(supplied.items())}
    )
    require(len(raw) <= LIMIT, 'Build credential set exceeds its size bound.')
    return raw


def digest(supplied: dict) -> str | None:
    """Return the bundle's digest when the build supplies credentials."""
    return hashlib.sha256(encode(supplied)).hexdigest() if supplied else None


def load(path: Path, value: dict, integrations: dict) -> dict:
    """Decode a private credential bundle and validate it against the active consumers."""
    data = json.loads(private_read(path, LIMIT), object_pairs_hook=unique)
    require(isinstance(data, dict), 'Private build credential bundle differs.')
    result = {}
    for name, text in data.items():
        require(isinstance(text, str), 'Private build credential encoding differs.')
        raw = base64.b64decode(text, validate=True)
        require(
            base64.b64encode(raw).decode('ascii') == text,
            'Private build credential encoding differs.',
        )
        result[name] = raw
    return validate(value, integrations, result)


def install(
    overlay: Path,
    value: dict,
    supplied: dict[str, bytes],
    extension_catalogs: dict,
    *,
    frr_password: str | None = None,
) -> None:
    """Install native and extension credential bytes at their declared image paths."""
    core = credential_config.catalog(value)
    native = {
        item['reference']: validate_native(item, supplied[item['reference']])
        for item in core['credentials']
    }
    if 'host_key_credential' in value['administration']:
        target = overlay / 'etc/ssh/ssh_host_ed25519_key'
        with target.open('xb') as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(supplied[value['administration']['host_key_credential']])
    _install_native_configs(overlay, value, native, supplied.get(frr_password))

    catalogs = [(None, core)]
    for name in extension_catalogs:
        path = overlay / 'usr/share/lanrith/extension-credentials' / (name + '.json')
        catalogs.append((name, json.loads(path.read_bytes(), object_pairs_hook=unique)))
    for extension, catalog in catalogs:
        for item in catalog['credentials']:
            name = (extension + '/' if extension else '') + item['reference']
            target = overlay / item['path'].lstrip('/')
            require(
                str(item['path']).startswith('/usr/lib/lanrith/credentials/'),
                'Image credentials cannot be written to mutable state.',
            )
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            target.parent.chmod(0o700)
            with target.open('xb') as stream:
                target.chmod(0o600)
                stream.write(supplied[name])


def validate_native(item: dict, raw: bytes) -> bytes:
    """Validate a native credential against its declared format and consumer identity."""
    if item['format'] != 'snmp-user':
        return credential_values.validate(item, raw)
    require(
        isinstance(raw, bytes) and 0 < len(raw) <= MAX_NATIVE_CREDENTIAL_BYTES,
        'SNMP credential size differs.',
    )
    parsed = snmp_credentials.parse(raw, item['parameters']['header'])
    require(
        parsed['username'] == item['parameters']['username'], 'SNMP credential username differs.'
    )
    return raw


def _install_native_configs(
    overlay: Path, value: dict, secrets: dict[str, bytes], headscale: bytes | None
) -> None:
    """Finish daemon inputs inside the private workspace, before signing either slot."""
    if ppp := value['uplink'].get('pppoe'):
        _install_pppoe(overlay, ppp, secrets)

    configs = {}
    frr = overlay / 'etc/frr/frr.conf'
    if frr.is_file():
        content = frr.read_text()
        markers = routing.frr_config(value)[1] if routing.groups(value) else {}
        password = validate_headscale_password({}, headscale) if headscale is not None else None
        content = routing.resolve_passwords(content, markers, secrets, password)
        if markers or headscale is not None:
            configs['etc/frr/frr.conf'] = content

    writers = authoritative.writers(value)
    if writers:
        configs['etc/bind/lanrith-keys.conf'] = authoritative.key_configuration(value, secrets)

    logs = value.get('observability', {}).get('logs', {})
    if logs.get('enabled') and 'credential' in logs:
        private = overlay / 'usr/lib/lanrith/credentials/native'
        private.mkdir(mode=0o700, parents=True, exist_ok=True)
        with (private / 'alloy-password').open('xb') as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(secrets[logs['credential']])

    _install_directory_reader(overlay, value, secrets)

    if radius.active(value):
        policy = radius.manifest(value)
        names = {c['credential_name'] for c in policy['clients']}
        if 'proxy' in policy:
            names.add(policy['proxy']['credential_name'])
        selected = {name: secrets[name].decode('ascii') for name in names}
        configs['etc/freeradius/3.0/proxy.conf'] = radius_native.clients_configuration(
            policy, selected
        ) + radius_native.proxy_configuration(policy, selected)

    for relative, content in configs.items():
        target = overlay / relative
        require(
            target.resolve() == target and target.is_file(),
            'Missing native configuration destination.',
        )
        target.chmod(0o600)
        target.write_text(content, encoding='ascii')


def _install_directory_reader(overlay: Path, value: dict, secrets: dict[str, bytes]) -> None:
    """Compile private reader configuration using the selected directory and image credential."""
    policy = value.get('identity', {}).get('policy', {})
    if policy.get('enabled'):
        directory = json.loads(
            (overlay / 'etc/router-policy-agent/runtime/runtime.json').read_bytes()
        )['directory']
        reader = overlay / 'etc/router-policy-agent/reader'
        reader.mkdir(mode=0o700)
        configuration = {
            'schema_version': 1,
            'directory_url': directory['url'],
            'base_dn': directory['base_dn'],
            'helper_socket': '/run/router-policy-ipc/requests.sock',
            'custom_ca': True,
            **{key: directory[key] for key in ('search_mode', 'mapping') if key in directory},
        }
        reference = value['identity']['directories'][policy['directory']]['credential']
        password = {'bind_dn': directory['bind_dn'], 'password': secrets[reference].decode('utf-8')}
        for name, data in (('reader.json', configuration), ('credentials.json', password)):
            with (reader / name).open('xb') as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(canonical(data))


def _install_pppoe(overlay: Path, ppp: dict, secrets: dict[str, bytes]) -> None:
    """Encode pppd words inside the private slot, never in the public unit or argv."""
    private = overlay / 'usr/lib/lanrith/credentials/native'
    private.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (private / 'pppoe-options').open('xb') as stream:
        os.fchmod(stream.fileno(), 0o600)
        for option, field in (
            (b'user', 'username_credential'),
            (b'password', 'password_credential'),
        ):
            word = secrets[ppp[field]].replace(b'\\', b'\\\\').replace(b'"', b'\\"')
            stream.write(option + b' "' + word + b'"\n')
