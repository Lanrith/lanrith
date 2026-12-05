"""Validate the router hardware declaration and apply its installation defaults."""

import re

from lanrith.compiler.fancontrol import fancontrol_config
from lanrith.compiler.validation import IDENTIFIER, IFNAME, fields
from lanrith.contracts.release.release import require

MIN_WATCHDOG_SECONDS = 10
MAX_WATCHDOG_SECONDS = 3600
MAX_FALLBACK_TIMEOUT_SECONDS = 86_400
MAX_STORAGE_TIMEOUT_SECONDS = 3600
MIN_VOLUME_MIB = 128
MIN_HUGEPAGE_MEMORY_MIB = 2
MIN_HARDWARE_INTERFACES = 2
MAX_HARDWARE_INTERFACES = 64
MAX_INTERFACE_SELECTOR_LENGTH = 128
MIN_IPV6_MTU = 1280
MAX_INTERFACE_MTU = 9216


def _normalize_watchdog(hardware: dict) -> None:
    watchdog = hardware.setdefault('watchdog', {})
    fields(watchdog, {'mode', 'device', 'timeout_seconds'})
    watchdog.setdefault('mode', 'auto')
    watchdog.setdefault('device', '/dev/watchdog0')
    watchdog.setdefault('timeout_seconds', 60)
    require(
        watchdog['mode'] in ('auto', 'required', 'disabled')
        and isinstance(watchdog['device'], str)
        and re.fullmatch(r'/dev/watchdog(?:[0-9]|[12][0-9]|3[01])', watchdog['device'])
        and type(watchdog['timeout_seconds']) is int
        and MIN_WATCHDOG_SECONDS <= watchdog['timeout_seconds'] <= MAX_WATCHDOG_SECONDS,
        'Invalid hardware watchdog policy.',
    )


def _normalize_boot(hardware: dict) -> None:
    boot = hardware.setdefault('boot', {'secure_boot': True, 'tpm': 'required'})
    fields(
        boot,
        {
            'secure_boot',
            'tpm',
            'console',
            'recovery_console',
            'removable_shim_sha256',
            'fallback_timeout_seconds',
        },
    )
    if 'removable_shim_sha256' in boot:
        require(
            boot.get('secure_boot', True) is True
            and isinstance(boot['removable_shim_sha256'], str)
            and re.fullmatch(r'[0-9a-f]{64}', boot['removable_shim_sha256']),
            'Vendor shim requires Secure Boot and its approved SHA-256 digest.',
        )
    require(
        type(boot.get('secure_boot', True)) is bool
        and boot.get('tpm', 'required') in ('required', 'disabled'),
        'Invalid boot protection profile.',
    )
    require(
        isinstance(boot.get('console', 'tty0'), str)
        and re.fullmatch(r'(tty0|ttyS[0-9]+(?:,[0-9]+n8)?|hvc[0-9]+)', boot.get('console', 'tty0')),
        'Invalid boot console.',
    )
    if 'fallback_timeout_seconds' in boot:
        require(
            type(boot['fallback_timeout_seconds']) is int
            and 1 <= boot['fallback_timeout_seconds'] <= MAX_FALLBACK_TIMEOUT_SECONDS,
            'hardware.boot.fallback_timeout_seconds must be between 1 and 86400 seconds.',
        )
    recovery = boot.setdefault('recovery_console', boot.get('console', 'tty0').split(',')[0])
    require(
        isinstance(recovery, str)
        and re.fullmatch(r'(tty0|ttyS[0-9]+|ttyUSB[0-9]+|ttyAMA[0-9]+|hvc[0-9]+)', recovery),
        'Invalid recovery console.',
    )


def _normalize_storage(hardware: dict) -> None:
    storage = hardware.setdefault('storage', {})
    fields(
        storage, {'target', 'root_mib', 'state_mib', 'esp_mib', 'initialization_timeout_seconds'}
    )
    if 'initialization_timeout_seconds' in storage:
        seconds = storage['initialization_timeout_seconds']
        require(
            type(seconds) is int and 1 <= seconds <= MAX_STORAGE_TIMEOUT_SECONDS,
            'hardware.storage.initialization_timeout_seconds must be between 1 and 3600 seconds.',
        )
    if 'target' in storage:
        require(
            isinstance(storage['target'], str)
            and re.fullmatch(r'/dev/disk/by-id/[A-Za-z0-9_.:+-]+', storage['target']),
            'Factory storage must use an explicit stable device identity.',
        )
    for key, default in (('root_mib', 4096), ('state_mib', 65536), ('esp_mib', 1024)):
        storage.setdefault(key, default)
        require(
            type(storage[key]) is int and MIN_VOLUME_MIB <= storage[key] <= 1024 * 1024,
            'Invalid storage capacity.',
        )


def _validate_acceleration(acceleration: dict) -> None:
    fields(acceleration, {'pci', 'hugepages_mib'}, {'pci', 'hugepages_mib'})
    require(
        isinstance(acceleration['pci'], list)
        and acceleration['pci']
        and all(
            isinstance(pci, str)
            and re.fullmatch(r'[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]', pci)
            for pci in acceleration['pci']
        )
        and len(set(acceleration['pci'])) == len(acceleration['pci']),
        'Invalid or duplicate acceleration device selection.',
    )
    require(
        type(acceleration['hugepages_mib']) is int
        and MIN_HUGEPAGE_MEMORY_MIB <= acceleration['hugepages_mib'] <= 1024 * 1024
        and acceleration['hugepages_mib'] % 2 == 0,
        'Invalid hugepage allocation.',
    )


def _normalize_interfaces(interfaces: dict) -> set[str]:
    require(
        isinstance(interfaces, dict)
        and MIN_HARDWARE_INTERFACES <= len(interfaces) <= MAX_HARDWARE_INTERFACES,
        'Declare the physical/virtual interfaces.',
    )
    selectors, interface_names = set(), set()
    for key, interface in interfaces.items():
        require(IDENTIFIER.fullmatch(key), 'Invalid interface key.')
        fields(interface, {'match', 'name', 'mtu', 'owner', 'state'}, {'match'})
        name = interface.setdefault('name', key)
        require(
            isinstance(name, str) and IFNAME.fullmatch(name) and name not in interface_names,
            'Invalid or duplicate Linux interface name.',
        )
        interface_names.add(name)
        fields(interface['match'], {'mac', 'path', 'driver'})
        require(len(interface['match']) == 1, 'Each interface needs one stable hardware selector.')
        kind, selector = next(iter(interface['match'].items()))
        require(
            isinstance(selector, str) and len(selector) <= MAX_INTERFACE_SELECTOR_LENGTH,
            'Invalid interface selector.',
        )
        require(
            (kind == 'mac' and re.fullmatch(r'[0-9a-f]{2}(?::[0-9a-f]{2}){5}', selector))
            or (kind in ('path', 'driver') and re.fullmatch(r'[A-Za-z0-9_.:*?-]+', selector)),
            'Invalid hardware selector.',
        )
        require((kind, selector) not in selectors, 'Duplicate interface selectors.')
        selectors.add((kind, selector))
        require(
            type(interface.get('mtu', 1500)) is int
            and MIN_IPV6_MTU <= interface.get('mtu', 1500) <= MAX_INTERFACE_MTU,
            'Unsupported interface MTU.',
        )

    return interface_names


def normalize(hardware: dict) -> set[str]:
    """Apply hardware defaults and collect the Linux names assigned to physical interfaces."""
    fields(
        hardware,
        {
            'facts',
            'architecture',
            'interfaces',
            'boot',
            'storage',
            'acceleration',
            'machine_id',
            'watchdog',
            'fancontrol',
            'diagnostics',
        },
        {'interfaces'},
    )
    if 'diagnostics' in hardware:
        require(type(hardware['diagnostics']) is bool, 'Hardware diagnostics requires a boolean.')
    if 'machine_id' in hardware:
        require(
            isinstance(hardware['machine_id'], str)
            and re.fullmatch(r'[0-9a-f]{32}', hardware['machine_id'])
            and hardware['machine_id'] != '0' * 32,
            'Machine identity must be a nonzero 32-digit lowercase hexadecimal ID.',
        )
    require(
        hardware.get('architecture', 'x86-64') == 'x86-64',
        'This release qualifies x86-64; additional architectures require a supported build '
        'profile.',
    )

    _normalize_watchdog(hardware)
    _normalize_boot(hardware)
    _normalize_storage(hardware)
    if 'acceleration' in hardware:
        _validate_acceleration(hardware['acceleration'])

    names = _normalize_interfaces(hardware['interfaces'])
    fancontrol_config.normalize(hardware)
    return names
