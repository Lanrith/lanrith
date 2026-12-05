"""Validate the immutable policy contract at image generation."""

import ipaddress
import re

from lanrith.compiler.extensions.extension_observations import validate_observer
from lanrith.contracts.directory.directory_settings import reader_options
from lanrith.contracts.release.release import ReleaseError, require

IPV4 = 4
MAX_INTERFACES = 64
MAX_LINK_GUARDS = 128
MAX_DIRECTORY_FIELD_LENGTH = 2048
MAX_TRANSLATION_MANIFESTS = 3
MAX_RADIUS_CLIENTS = 64
MAX_VLAN_ID = 4094
MAX_BINDING_DEVICES = 256
NAME = re.compile(r'[a-z][a-z0-9_-]{0,63}\Z')
IFNAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}\Z')


def exact(value: object, keys: set[str], label: str) -> None:
    """Check that the compiled mapping contains precisely the selected fields."""
    require(isinstance(value, dict) and set(value) == keys, label + ' structure differs.')


def _validate_directory(value: dict) -> None:
    directory = value['directory']
    fields = {'url', 'base_dn', 'bind_dn', 'credential_name', 'ca_file'}
    if not isinstance(directory, dict) or set(directory) - {'search_mode', 'mapping'} != fields:
        msg = 'Directory runtime structure differs.'
        raise ReleaseError(msg)
    if (
        not all(
            isinstance(directory[key], str)
            and 0 < len(directory[key]) <= MAX_DIRECTORY_FIELD_LENGTH
            for key in fields
        )
        or not NAME.fullmatch(directory['credential_name'])
        or not directory['url'].startswith(('ldaps://', 'ldap+starttls://'))
        or not directory['ca_file'].startswith('/usr/share/lanrith/trust/')
        or not directory['ca_file'].endswith('.pem')
    ):
        msg = 'Directory runtime value differs.'
        raise ReleaseError(msg)
    if 'search_mode' in directory or 'mapping' in directory:
        try:
            reader_options(directory)
        except ValueError as error:
            raise ReleaseError(str(error)) from error


def _validate_translations(value: dict) -> None:
    translations = value['translation_manifests']
    if not isinstance(translations, list) or len(translations) > MAX_TRANSLATION_MANIFESTS:
        msg = 'Translation runtime inventory differs.'
        raise ReleaseError(msg)
    expected_paths = {
        'nat46': {'/usr/share/lanrith/nat46.json'},
        'nat64': {'/usr/share/lanrith/nat64.json', '/usr/share/lanrith/nat64-internal.json'},
    }
    seen = set()
    for entry in translations:
        exact(entry, {'kind', 'manifest'}, 'Translation runtime')
        pair = (entry['kind'], entry['manifest'])
        if (
            entry['kind'] not in expected_paths
            or entry['manifest'] not in expected_paths[entry['kind']]
            or pair in seen
        ):
            msg = 'Translation runtime reference differs.'
            raise ReleaseError(msg)
        seen.add(pair)
    if translations != sorted(translations, key=lambda item: (item['kind'], item['manifest'])):
        msg = 'Translation runtime inventory is not canonical.'
        raise ReleaseError(msg)


def _validate_collector(collector: dict) -> None:
    exact(
        collector,
        {
            'radius_user',
            'nas_prefixes',
            'kea_user',
            'kea_socket',
            'subnet_id',
            'ipv4_prefix',
            'vlan',
            'maximum_devices',
            'interface',
            'parent',
        },
        'Policy binding collector',
    )

    try:
        prefix = ipaddress.ip_network(collector['ipv4_prefix'])
        nas = [ipaddress.ip_network(item) for item in collector['nas_prefixes']]
    except (TypeError, ValueError) as error:
        msg = 'Policy binding collector address differs.'
        raise ReleaseError(msg) from error
    if (
        collector['radius_user'] != 'freerad'
        or collector['kea_user'] != '_kea'
        or collector['kea_socket'] != '/run/lanrith-kea-leases/leases.sock'
        or prefix.version != IPV4
        or str(prefix) != collector['ipv4_prefix']
        or not isinstance(collector['nas_prefixes'], list)
        or not 1 <= len(nas) <= MAX_RADIUS_CLIENTS
        or collector['nas_prefixes'] != sorted(set(map(str, nas)))
        or type(collector['subnet_id']) is not int
        or not 1 <= collector['subnet_id'] <= 2**32 - 2
        or type(collector['vlan']) is not int
        or not 1 <= collector['vlan'] <= MAX_VLAN_ID
        or type(collector['maximum_devices']) is not int
        or not 1 <= collector['maximum_devices'] <= MAX_BINDING_DEVICES
        or any(
            not isinstance(collector[key], str) or not IFNAME.fullmatch(collector[key])
            for key in ('interface', 'parent')
        )
        or collector['interface'] == collector['parent']
    ):
        msg = 'Policy binding collector value differs.'
        raise ReleaseError(msg)


def validate(value: dict) -> None:
    """Check the final image-owned TUN policy before writing its JSON file."""
    observer = value.get('observer') if isinstance(value, dict) else None
    backend = value.get('backend') if isinstance(value, dict) else None
    if backend != 'tun':
        msg = 'Policy runtime requires the supported TUN backend.'
        raise ReleaseError(msg)
    exact(
        value,
        {
            'schema_version',
            'profile_directory',
            'profile_metadata',
            'generation_directory',
            'state_directory',
            'binding_directory',
            'nft_executable',
            'helper_executable',
            'recover_executable',
            'collector_executable',
            'managed_interfaces',
            'directory',
            'binding_collector',
            'translation_manifests',
        }
        | ({'observer'} if observer is not None else set())
        | ({'backend', 'guard_interfaces'} if backend is not None else set()),
        'Policy runtime',
    )
    if observer is not None:
        validate_observer(observer)
    fixed = {
        'schema_version': 1,
        'profile_directory': '/etc/router-policy-agent/profile',
        'profile_metadata': '/usr/share/lanrith/policy-profile-metadata.json',
        'generation_directory': '/run/lanrith-policy/generation',
        'state_directory': '/var/lib/lanrith/policy-agent',
        'binding_directory': '/run/lanrith-policy/bindings',
        'nft_executable': '/usr/sbin/nft',
        'helper_executable': '/usr/bin/router-policy-helper',
        'recover_executable': '/usr/bin/router-policy-recover',
        'collector_executable': '/usr/bin/router-policy-collector',
    }
    if any(value[key] != expected for key, expected in fixed.items()):
        msg = 'Policy runtime fixed resources differ.'
        raise ReleaseError(msg)
    interfaces = value['managed_interfaces']
    if (
        not isinstance(interfaces, list)
        or not interfaces
        or interfaces != sorted(set(interfaces))
        or len(interfaces) > MAX_INTERFACES
        or any(not isinstance(name, str) or not IFNAME.fullmatch(name) for name in interfaces)
    ):
        msg = 'Policy managed-interface inventory differs.'
        raise ReleaseError(msg)
    if backend == 'tun':
        guards = value['guard_interfaces']
        if (
            not isinstance(guards, list)
            or not guards
            or guards != sorted(set(guards))
            or len(guards) > MAX_LINK_GUARDS
            or any(not isinstance(name, str) or not IFNAME.fullmatch(name) for name in guards)
        ):
            msg = 'TUN guard interface inventory differs.'
            raise ReleaseError(msg)
    _validate_directory(value)
    _validate_translations(value)
    collector = value['binding_collector']
    if collector is not None:
        _validate_collector(collector)
