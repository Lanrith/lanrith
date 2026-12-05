"""Sample the configured ports and VFIO character devices during privileged maintenance."""

import argparse
import hashlib
import json
import os
import stat
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import ParamSpec, TypedDict, TypeVar, Unpack

from lanrith.contracts.release.release import ReleaseError, canonical, read, require
from lanrith.runtime.hardware import hardware

_Params = ParamSpec('_Params')
_Result = TypeVar('_Result')


def sample(
    operation: Callable[_Params, _Result], /, *args: _Params.args, **kwargs: _Params.kwargs
) -> _Result | None:
    """Read one diagnostic value and mark it unavailable if the kernel cannot supply it."""
    try:
        return operation(*args, **kwargs)
    except (OSError, ValueError):
        return None


def _read_integer(path: Path) -> int:
    return int(path.read_text())


def _driver(device: Path) -> str | None:
    return (hardware.driver_name(device) or 'unbound') if device.is_dir() else None


def _netdevs(device: Path) -> list[str] | None:
    return hardware.netdevs(device) if device.is_dir() else None


def _iommu_members(group: Path) -> list[str]:
    return sorted(path.name for path in (group / 'devices').iterdir())


def page_counts(pool: dict, sysfs: Path) -> dict:
    """Read the kernel counters for the selected hugepage size."""
    directory = sysfs / f'kernel/mm/hugepages/hugepages-{pool["page_size_mib"] * 1024}kB'
    return {
        **pool,
        **{
            key: sample(_read_integer, directory / key)
            for key in ('nr_hugepages', 'free_hugepages', 'resv_hugepages')
        },
    }


def pre_bind(
    bdf: str, item: dict | None, digest: str | None, state: Path, sysfs: Path
) -> dict | None:
    """Read the recorded interface identity from before its PCI driver changed."""
    if item is None:
        # The explicit VPP profile passes its selectors directly to the bind CLI.
        record = hardware.read_record(state / (bdf + '.json'))
        if record is None:
            return None
        identity = record.get('identity')
        item = identity.get('binding') if isinstance(identity, dict) else None
        require(
            isinstance(item, dict)
            and set(item) == {'pci', 'iommu_group', 'name', 'mac', 'driver'}
            and item['pci'] == bdf,
            'Explicit VPP binding has no matching observation.',
        )
        digest = hashlib.sha256(canonical(item)).hexdigest()
    reservation = hardware.Reservation(item, digest, state, sysfs)
    record = reservation.record()
    if record:
        return {
            'name': reservation.interface,
            'mac': reservation.mac,
            'driver': reservation.driver,
            'boot_id': record['identity']['boot_id'],
            'observed_at': record['observed_at'],
            'phase': record['phase'],
        }

    return None


def character_devices(device: Path, group: str, devfs: Path) -> set[int]:
    """Identify VFIO character devices belonging to the selected group or device."""
    numbers = set()
    try:
        legacy = (devfs / 'vfio' / group).stat()
    except FileNotFoundError:
        pass
    else:
        require(stat.S_ISCHR(legacy.st_mode), 'Invalid VFIO group character device.')
        numbers.add(legacy.st_rdev)
    cdevs = device / 'vfio-dev'
    if cdevs.is_dir():
        for child in cdevs.iterdir():
            try:
                major, minor = (child / 'dev').read_text().split(':')
            except FileNotFoundError:
                continue  # The kernel can expose a vfio-dev entry without cdev support.
            numbers.add(os.makedev(int(major), int(minor)))
    return numbers


def process_devices(
    directory: Path,
    by_number: dict[int, str],
    matches: dict[str, set[int]],
    pid: int,
    deadline: float,
) -> bool:
    """Record each selected character device held by this process before the scan deadline."""
    complete = True
    with os.scandir(directory) as descriptors:
        for fd in descriptors:
            if time.monotonic() >= deadline:
                raise TimeoutError
            try:
                info = fd.stat()
            except FileNotFoundError:
                continue  # The process exited or closed this FD.
            except PermissionError:
                complete = False
                continue
            if stat.S_ISCHR(info.st_mode) and info.st_rdev in by_number:
                matches[by_number[info.st_rdev]].add(pid)
    return complete


def holders(selections: dict[str, set[int]], proc: Path) -> dict:
    """Sample open group and device cdev FDs in the caller's PID namespace."""
    by_number = {number: bdf for bdf, numbers in selections.items() for number in numbers}
    matches = {bdf: set() for bdf in selections}
    complete = True
    deadline = time.monotonic() + 3
    if by_number:
        try:
            with os.scandir(proc) as processes:
                for process in processes:
                    if time.monotonic() >= deadline:
                        raise TimeoutError
                    if process.name.isdecimal():
                        try:
                            if not process_devices(
                                Path(process.path) / 'fd',
                                by_number,
                                matches,
                                int(process.name),
                                deadline,
                            ):
                                complete = False
                        except FileNotFoundError:
                            continue
                        except PermissionError:
                            complete = False
        except OSError:
            complete = False
    when = hardware.timestamp()
    return {
        bdf: {
            'sampled_at': when,
            'scan': 'complete' if complete and numbers else 'unknown',
            'observed_pids': sorted(matches[bdf]),
        }
        for bdf, numbers in selections.items()
    }


class DiagnosticPaths(TypedDict, total=False):
    """Filesystem roots sampled by the hardware diagnostic command."""

    sysfs: Path
    proc: Path
    devfs: Path
    state: Path


def collect(value: dict, manifest: dict | None, **paths: Unpack[DiagnosticPaths]) -> dict:
    """Sample Linux ports, PCI bindings, hugepages and observable VFIO users."""
    if unknown := paths.keys() - DiagnosticPaths.__optional_keys__:
        msg = f'Unknown diagnostic paths: {sorted(unknown)}'
        raise TypeError(msg)
    sysfs = paths.get('sysfs', Path('/sys'))
    proc = paths.get('proc', Path('/proc'))
    devfs = paths.get('devfs', Path('/dev'))
    state = paths.get('state', hardware.STATE)

    require(os.geteuid() == 0, 'Detailed hardware diagnostics require root.')
    result = {'sampled_at': hardware.timestamp(), 'linux_ports': [], 'pci': [], 'hugepages': None}
    for interface in value['interfaces']:
        if interface.get('owner') == 'vpp':
            continue
        port = sysfs / 'class/net' / interface['name']
        driver = sample((port / 'device/driver').resolve, strict=True)
        result['linux_ports'].append(
            {
                'name': interface['name'],
                'driver': driver.name if driver else None,
                'mtu': sample(_read_integer, port / 'mtu'),
            }
        )

    bindings = {}
    acceleration = value.get('acceleration')
    selected = []
    digest = None
    if manifest is not None:
        ownership = manifest['ownership']
        bindings = {item['pci']: item for item in ownership['bindings']}
        digest = manifest['manifest_sha256']
        selected = list(bindings)
        result['mode'] = 'dormant-reservation'
        result['hugepages'] = page_counts(ownership['hugepages'], sysfs)
    elif acceleration:
        result['mode'] = 'active-vpp' if value['vpp_enabled'] else 'page-reservation'
        selected = acceleration['pci'] if value['vpp_enabled'] else []
        result['hugepages'] = page_counts(
            {'page_size_mib': 2, 'pages': acceleration['hugepages_mib'] // 2}, sysfs
        )
    else:
        result['mode'] = 'linux'

    selections = {}
    for bdf in selected:
        device = sysfs / 'bus/pci/devices' / bdf
        group = sample((device / 'iommu_group').resolve, strict=True)
        row = {
            'pci': bdf,
            'driver': sample(_driver, device),
            'netdevs': sample(_netdevs, device),
            'iommu_group': group.name if group else None,
            'iommu_members': sample(_iommu_members, group) if group else None,
            'pre_bind': sample(pre_bind, bdf, bindings.get(bdf), digest, state, sysfs),
        }
        result['pci'].append(row)
        if row['driver'] == 'vfio-pci':
            # A group FD cannot attribute a consumer to one function in a changed/shared group.
            expected = bindings[bdf]['iommu_group'] if bdf in bindings else None
            isolated = sample(hardware.pci_device, bdf, expected, sysfs=sysfs)
            selections[bdf] = set()
            if group and isolated is not None:
                selections[bdf] = sample(character_devices, isolated, group.name, devfs) or set()

    consumers = holders(selections, proc)
    for row in result['pci']:
        row['vfio_descriptors'] = consumers.get(row['pci'])
    return result


def main() -> int:
    """Report declared hardware status on routers with privileged administration."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--details', action='store_true')
    args = parser.parse_args()
    try:
        value = json.loads(read(Path('/usr/share/lanrith/hardware.json'), 1024 * 1024))
        path = Path('/usr/share/lanrith/ownership.json')
        manifest = json.loads(read(path, 1024 * 1024)) if path.exists() else None
        if args.details:
            sys.stdout.write(json.dumps(collect(value, manifest), sort_keys=True) + '\n')
        hardware.network_status(value)
        if manifest is not None:
            hardware.ownership_status(manifest)
        if not args.details:
            sys.stdout.write('Declared router hardware verified.\n')
    except ReleaseError as error:
        sys.stderr.write(str(error) + '\n')
        return 1
    except (OSError, ValueError, subprocess.SubprocessError):
        sys.stderr.write('Declared router hardware verification failed.\n')
        return 1
    return 0
