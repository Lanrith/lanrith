"""Plan an A/B update from authenticated artifacts and observed partition geometry."""

from __future__ import annotations

import errno
import fcntl
import itertools
import json
import os
import re
import stat
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple

from lanrith.contracts.release.partitions import GUIDS, UUID
from lanrith.contracts.release.release import (
    ReleaseError,
    document,
    read,
    require,
)

if TYPE_CHECKING:
    from collections.abc import Iterator, Sequence
    from os import PathLike


MIN_EFI_STRING_BYTES = 6
MIN_ACTIVE_PARTITIONS = 2
SLOTS_PER_PARTITION_TYPE = 2


PRIVATE_FILE_MODE = 0o600
MAX_PARTITIONS = 128
MAX_BLOCK_ANCESTORS = 128
MAX_INBOX_ENTRIES = 128
MAX_RELEASE_FILES = 6


IMAGE_LOCK_DIR = Path('/run/lanrith-image-locks')
OPERATION_LOCK_NAME = 'lanrith-image-operation.lock'
PARTITION_ROLES = ('verity-sig', 'verity', 'root')


def upload_directory(installed: dict) -> Path:
    """Resolve the configured upload location for the installed image."""
    return Path(installed.get('upload_directory', '/var/tmp/lanrith-update'))


def command(arguments: Sequence[str | PathLike[str]], timeout: int = 30) -> str:
    """Run a bounded update command and report a failure using the tool name."""
    try:
        result = subprocess.run(
            arguments,
            check=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            env={'PATH': '/usr/sbin:/usr/bin', 'LC_ALL': 'C'},
        )
    except subprocess.TimeoutExpired as error:
        raise ReleaseError('Update command timed out: ' + Path(arguments[0]).name) from error
    except OSError as error:
        raise ReleaseError('Update command could not start: ' + Path(arguments[0]).name) from error
    require(result.returncode == 0, 'Update command failed: ' + Path(arguments[0]).name)
    return result.stdout


def layout_limits(storage: dict) -> dict:
    """Compute the artifact size limits from the declared disk layout."""
    return {
        'root': storage['root_mib'] * 1024**2,
        'verity': max(64, storage['root_mib'] // 16) * 1024**2,
        'verity-sig': 16384,
        'uki': (storage['esp_mib'] - 32) * 1024**2,
    }


class DeploymentTarget(NamedTuple):
    """Installed disk, active partitions and available ESP space for update admission."""

    disk: str
    active_partitions: set
    esp_available: int


def plan(
    manifest: dict, installed: dict, partitions: Sequence[dict], *, target: DeploymentTarget
) -> dict:
    """Select only inactive partitions; never infer a storage device from its name."""
    require(
        manifest['purpose'] == 'update' and manifest['architecture'] == 'x86-64',
        'Unsupported update purpose or hardware architecture.',
    )
    sequence = manifest['deployment_sequence']
    require(
        type(installed.get('deployment_sequence')) is int
        and sequence > installed['deployment_sequence'],
        'Update deployment sequence is not newer.',
    )
    require(installed.get('layout') == 'ab-verity-v1', 'Unsupported installed layout.')
    require(
        isinstance(target.disk, str) and re.fullmatch(r'/dev/[A-Za-z0-9_.-]+', target.disk),
        'Unsafe target disk.',
    )
    require(
        isinstance(target.active_partitions, set)
        and len(target.active_partitions) >= MIN_ACTIVE_PARTITIONS
        and all(
            type(number) is int and 1 <= number <= MAX_PARTITIONS
            for number in target.active_partitions
        ),
        'Verified root dependencies are missing.',
    )
    image = manifest['image_id']
    artifacts = {artifact['role']: artifact for artifact in manifest['artifacts']}
    require(set(artifacts) == {'uki', *PARTITION_ROLES}, 'Update artifact set is incomplete.')
    uki = artifacts['uki']
    require(
        uki['name'] == f'{image}_{sequence}.efi',
        'UKI filename differs from the signed deployment identity.',
    )
    require(
        type(target.esp_available) is int
        and target.esp_available >= uki['size'] + 32 * 1024 * 1024,
        'EFI filesystem lacks candidate and recovery reserves.',
    )
    policy = installed.get('payload_limits')
    if policy is None and 'storage' in installed:
        policy = layout_limits(installed['storage'])
    selected = {}
    used_numbers = set()
    used_uuids = set()
    active_labels = installed.get('active_labels')
    require(
        isinstance(active_labels, dict) and set(active_labels) == set(PARTITION_ROLES),
        'Installed image does not declare its active slot labels.',
    )
    for role in PARTITION_ROLES:
        candidates = [
            partition
            for partition in partitions
            if partition.get('type', '').lower() == GUIDS[role]
        ]
        require(
            len(candidates) == SLOTS_PER_PARTITION_TYPE,
            'Expected exactly two slots for each verified-root partition type.',
        )
        require(
            all(
                isinstance(p.get('uuid'), str) and re.fullmatch(UUID, p['uuid'].lower())
                for p in candidates
            ),
            'Verified-root slot UUIDs are missing or invalid.',
        )
        active = [
            partition for partition in candidates if partition.get('label') == active_labels[role]
        ]
        require(len(active) == 1, 'Cannot identify exactly one active partition for each role.')
        if role in ('root', 'verity'):
            require(
                active[0].get('number') in target.active_partitions,
                'Installed labels do not match the mounted verified root dependencies.',
            )
        inactive = [partition for partition in candidates if partition is not active[0]]
        require(
            len(inactive) == 1 and not inactive[0].get('mounted'),
            'Inactive slot is ambiguous or mounted.',
        )
        partition = inactive[0]
        number = partition.get('number')
        require(
            type(number) is int and 1 <= number <= MAX_PARTITIONS and number not in used_numbers,
            'Invalid or reused target partition number.',
        )
        require(
            number not in target.active_partitions, 'A target is part of the mounted verified root.'
        )
        require(
            partition.get('disk') == target.disk and active[0].get('disk') == target.disk,
            'Slots do not belong to the observed root disk.',
        )
        require(
            type(partition.get('size')) is int and partition['size'] >= artifacts[role]['size'],
            'Update exceeds an inactive partition capacity.',
        )
        if policy is not None:
            require(
                isinstance(policy, dict)
                and type(policy.get(role)) is int
                and policy[role] > 0
                and artifacts[role]['size'] <= policy[role] <= partition['size'],
                'Inactive partition or payload differs from the signed capacity budget.',
            )
        match = re.fullmatch(
            rf'{re.escape(image)}_{sequence}_({UUID})\.{re.escape(role)}\.raw',
            artifacts[role]['name'],
        )
        require(
            match is not None,
            'Partition artifact filename differs from the signed deployment identity.',
        )
        require(
            match[1] != '00000000-0000-0000-0000-000000000000'
            and match[1] not in used_uuids
            and not any(
                str(partition.get('uuid') or '').lower() == match[1]
                and partition.get('number') != number
                for partition in partitions
            ),
            'Candidate UUID collides with another disk partition.',
        )
        used_numbers.add(number)
        used_uuids.add(match[1])
        selected[role] = {
            'number': number,
            'uuid': match[1],
            'label': f'l_{sequence}_{role.replace("-", "_")}',
            'type': GUIDS[role],
        }
    return {
        'schema': 1,
        'disk': target.disk,
        'sequence': sequence,
        'image_id': image,
        'partitions': selected,
        'uki': f'{image}_{sequence}.efi',
        'protected_sequence': installed['deployment_sequence'],
    }


def transfers(value: dict, root: Path, esp: Path) -> dict:
    """Generate sysupdate transfer definitions for the admitted artifacts and target slots."""
    require(
        root.is_absolute()
        and esp.is_absolute()
        and re.fullmatch(r'/[A-Za-z0-9_./-]+', str(root))
        and re.fullmatch(r'/[A-Za-z0-9_./-]+', str(esp)),
        'Unsafe update transfer directory.',
    )
    image, result = value['image_id'], {}
    for index, role in enumerate(PARTITION_ROLES, 51):
        target = value['partitions'][role]
        result[f'{index}-{role}.transfer'] = (
            f'[Transfer]\nProtectVersion={value["protected_sequence"]}\n\n'
            f'[Source]\nType=regular-file\nPath={root}\nPathRelativeTo=root\n'
            f'MatchPattern={image}_@v_@u.{role}.raw\n'
            f'\n[Target]\nType=partition\nPath={value["disk"]}\n'
            f'MatchPattern=l_@v_{role.replace("-", "_")}\n'
            f'MatchPartitionType={target["type"]}\nReadOnly=yes\n'
        )
    result['59-uki.transfer'] = (
        f'[Transfer]\nProtectVersion={value["protected_sequence"]}\n\n'
        f'[Source]\nType=regular-file\nPath={root}\nPathRelativeTo=root\n'
        f'MatchPattern={image}_@v.efi\n'
        f'\n[Target]\nType=regular-file\nPath={esp}/EFI/Linux\nPathRelativeTo=root\n'
        f'MatchPattern={image}_@v+@l-@d.efi {image}_@v+@l.efi {image}_@v.efi\n'
        'TriesLeft=3\nTriesDone=0\nInstancesMax=2\n'
    )
    return result


def mounted_root_device(mountpoint: str | Path) -> tuple:
    """Resolve the device supplying the verified root or initrd mount."""
    require(mountpoint in ('/', '/sysroot'), 'Unsupported verified-root mountpoint.')
    source = command(['findmnt', '--noheadings', '--output', 'SOURCE', mountpoint]).strip()
    require(source.startswith('/dev/'), 'Root is not backed by a known block device.')
    info = Path(source).stat()
    require(
        stat.S_ISBLK(info.st_mode) and info.st_rdev == Path(mountpoint).stat().st_dev,
        'Block source differs from the mounted root filesystem.',
    )
    # A /dev/mapper alias can itself be a block node when udev is unavailable.
    # Bind its device number to sysfs rather than interpreting the alias basename.
    sysdev = Path('/sys/dev/block') / f'{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}'
    return source, sysdev.resolve(strict=True).name


def root_disk(mountpoint: str = '/') -> tuple:
    """Identify the disk and active partitions backing the verified root filesystem."""
    _, name = mounted_root_device(mountpoint)
    pending, seen, disks, numbers = [name], set(), set(), set()
    while pending:
        name = pending.pop()
        require(
            re.fullmatch(r'[A-Za-z0-9_.-]+', name) and len(seen) <= MAX_BLOCK_ANCESTORS,
            'Invalid root device dependency graph.',
        )
        if name in seen:
            continue
        seen.add(name)
        device = Path('/sys/class/block') / name
        if (device / 'partition').is_file():
            disks.add('/dev/' + device.resolve().parent.name)
            number = (device / 'partition').read_text().strip()
            require(number.isdecimal(), 'Invalid root partition number.')
            numbers.add(int(number))
        slaves = device / 'slaves'
        if slaves.is_dir():
            pending.extend(path.name for path in slaves.iterdir())
    require(len(disks) == 1, 'Verified root does not identify one physical/virtual disk.')
    return disks.pop(), numbers


def claimed(device: str) -> bool:
    """Hold an exclusive claim on the selected device while inspecting or changing it."""
    # A filesystem mounted in another mount namespace can be absent from lsblk.
    # Linux rejects an exclusive read-only open while the block device is claimed.
    try:
        descriptor = os.open(device, os.O_RDONLY | os.O_EXCL | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as error:
        if error.errno == errno.EBUSY:
            return True
        raise
    os.close(descriptor)
    return False


GEOMETRY_ATTEMPTS = 3


class StaleExtentError(ReleaseError):
    """The observed partition extent changed while reading the device layout."""


def geometry(disk: str, *, sysfs: Path = Path('/sys/class/block')) -> list[dict]:
    """Read the disk geometry and retry transiently stale kernel partition extents."""
    for _ in range(GEOMETRY_ATTEMPTS - 1):
        try:
            return _geometry(disk, sysfs=sysfs)
        except StaleExtentError:
            time.sleep(0.25)

    return _geometry(disk, sysfs=sysfs)


def _geometry(disk: str, *, sysfs: Path = Path('/sys/class/block')) -> list[dict]:
    # Partition GUIDs and labels in udev can still describe the pre-repartition
    # disk after its kernel devices are ready. Read identity from the GPT itself;
    # use the kernel view for device numbers, capacity and in-use detection.
    table = json.loads(command(['sfdisk', '--json', disk]))['partitiontable']
    require(
        table.get('label') == 'gpt'
        and table.get('device') == disk
        and isinstance(table.get('id'), str)
        and re.fullmatch(UUID, table['id'].lower())
        and table.get('unit') == 'sectors'
        and table.get('sectorsize') in (512, 4096),
        'Cannot bind GPT geometry to the observed disk.',
    )
    entries = table.get('partitions', [])
    require(
        isinstance(entries, list)
        and 1 <= len(entries) <= MAX_PARTITIONS
        and all(isinstance(part, dict) and isinstance(part.get('node'), str) for part in entries),
        'GPT partition geometry is malformed.',
    )
    partitions = {part['node']: part for part in entries}
    require(len(partitions) == len(entries), 'GPT contains duplicate partition devices.')
    data = json.loads(
        command(
            [
                'lsblk',
                '--json',
                '--bytes',
                '--paths',
                '--output',
                'NAME,TYPE,PKNAME,SIZE,MOUNTPOINTS',
                disk,
            ]
        )
    )
    result, pending = [], list(data.get('blockdevices', []))
    seen = set()
    numbers = set()
    while pending:
        device = pending.pop()
        pending.extend(device.get('children', []))
        if device.get('type') != 'part':
            continue
        name = device.get('name')
        require(
            name in partitions and name not in seen and device.get('pkname') == disk,
            'Kernel partition devices differ from the selected GPT.',
        )
        seen.add(name)
        part = partitions[name]
        kernel_device = sysfs / Path(name).name
        number = (kernel_device / 'partition').read_text().strip()
        require(
            number.isdecimal()
            and 1 <= int(number) <= MAX_PARTITIONS
            and int(number) not in numbers,
            'Kernel partition numbers are invalid or duplicated.',
        )
        number = int(number)
        numbers.add(number)
        start = (kernel_device / 'start').read_text().strip()
        require(
            type(part.get('start')) is int
            and part['start'] > 0
            and start.isdecimal()
            and type(part.get('size')) is int
            and part['size'] > 0
            and type(device.get('size')) is int,
            'Partition extent is malformed.',
        )
        offset = part['start'] * table['sectorsize']
        if (
            name != disk + ('p' if disk[-1].isdigit() else '') + str(number)
            or int(start) * 512 != offset
            or device['size'] != part['size'] * table['sectorsize']
        ):
            msg = 'Kernel partition extent differs from the selected GPT.'
            raise StaleExtentError(msg)
        require(
            all(
                isinstance(part.get(key), str) and re.fullmatch(UUID, part[key].lower())
                for key in ('type', 'uuid')
            ),
            'GPT partition identities are malformed.',
        )
        descendants, busy = [device], False
        while descendants:
            child = descendants.pop()
            busy = busy or any(child.get('mountpoints') or [])
            descendants.extend(child.get('children', []))
        holders = kernel_device / 'holders'
        busy = busy or any(holders.iterdir()) or claimed(name)
        result.append(
            {
                'disk': device.get('pkname'),
                'device': name,
                'number': number,
                'type': part['type'].lower(),
                'label': part.get('name'),
                'uuid': part['uuid'].lower(),
                'disk_uuid': table['id'].lower(),
                'start_bytes': offset,
                'size': device.get('size'),
                'mounted': bool(busy),
            }
        )
    require(seen == set(partitions), 'A GPT partition has no matching kernel device.')
    extents = sorted((row['start_bytes'], row['start_bytes'] + row['size']) for row in result)
    require(
        all(end <= following for (_, end), (following, _) in itertools.pairwise(extents)),
        'GPT partition extents overlap.',
    )
    return result


def accepted_boot(current: Path, expected: str, esp: Path) -> Path:
    """Check that the selected boot entry matches the expected accepted EFI artifact."""
    require(
        current.is_absolute()
        and current.parent == esp / 'EFI/Linux'
        and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.+-]{0,191}\.efi', expected),
        'Invalid current boot identity.',
    )
    stable = current.with_name(expected)
    require(stable.is_file() and not stable.is_symlink(), 'Accepted boot entry is absent.')
    if current.name == expected:
        return stable
    require(
        re.fullmatch(re.escape(expected[:-4]) + r'\+[0-9]+(?:-[0-9]+)?\.efi', current.name)
        and not current.exists()
        and not current.is_symlink(),
        'Current boot is pending or differs from installed policy.',
    )
    return stable


def _mounted_esp(installed: dict, *, disk: str, allow_writable: bool) -> tuple:
    """Resolve the mounted ESP and bind it to the observed verified-root disk."""
    selected = installed.get('esp', 'auto')
    esp = Path(command(['bootctl', '--print-esp-path']).strip() if selected == 'auto' else selected)
    require(
        esp.is_absolute()
        and esp.resolve() == esp
        and esp.is_dir()
        and esp.stat().st_uid == 0
        and not esp.stat().st_mode & 0o022,
        'EFI mount path is unsafe.',
    )
    # Crossing the automount first ensures findmnt observes vfat, not autofs.
    require((esp / 'EFI').is_dir() and esp.is_mount(), 'EFI filesystem must be mounted.')
    # util-linux 2.41 can report both the autofs trigger and its mounted
    # filesystem for --target. --uniq selects the visible filesystem.
    mount = json.loads(
        command(
            [
                'findmnt',
                '--uniq',
                '--json',
                '--target',
                str(esp / 'EFI'),
                '--output',
                'SOURCE,FSTYPE,TARGET,OPTIONS',
            ]
        )
    )
    rows = mount.get('filesystems', [])
    require(
        len(rows) == 1
        and rows[0].get('target') == str(esp)
        and rows[0].get('fstype') == 'vfat'
        and isinstance(rows[0].get('source'), str)
        and rows[0]['source'].startswith('/dev/'),
        'EFI filesystem is not a mounted FAT block partition.',
    )
    options = set((rows[0].get('options') or '').split(','))
    mode = options & {'ro', 'rw'}
    require(
        {'nodev', 'nosuid', 'noexec'} <= options
        and (mode == {'ro'} or (allow_writable and mode == {'rw'})),
        'EFI filesystem is not protected read-only at rest.',
    )
    device = str(Path(rows[0]['source']).resolve())
    if disk is None:
        disk, _ = root_disk()
    # The initrd failure path may run after udev's database is cleaned up.
    # Bind the mounted device to the disk's GPT and kernel geometry directly;
    # lsblk PARTTYPE is udev metadata and may be absent at that point.
    esp_type = 'c12a7328-f81f-11d2-ba4b-00a0c93ec93b'
    devices = geometry(disk)
    if allow_writable:
        require(
            sum(row['type'] == esp_type for row in devices) == 1,
            'Interrupted EFI partition is ambiguous.',
        )
    partitions = [row for row in devices if row.get('device') == device]
    require(
        len(partitions) == 1
        and partitions[0].get('disk') == disk
        and partitions[0].get('type') == esp_type,
        'EFI partition differs from the verified root disk.',
    )
    return esp, partitions[0], mode == {'rw'}


def boot_esp(installed: dict, *, disk: str | None = None) -> Path:
    """Identify the mounted EFI system partition for the installed image."""
    esp, _, _ = _mounted_esp(installed, disk=disk, allow_writable=False)
    return esp


def restore_esp(installed: dict) -> Path:
    """Close a stopped worker's verified write window and read back the mount."""
    disk, _ = root_disk()
    esp, partition, writable = _mounted_esp(installed, disk=disk, allow_writable=True)
    if writable:
        command(['mount', '--options', 'remount,ro,nodev,nosuid,noexec', '--', str(esp)])
        observed, current, _ = _mounted_esp(installed, disk=disk, allow_writable=False)
        require(
            observed == esp and current == partition, 'EFI partition changed during restoration.'
        )
    return esp


@contextmanager
def writable_esp(installed: dict, *, esp: Path | None = None) -> Iterator[Path]:
    """Open the verified ESP for one bounded mutation and restore it read-only."""
    esp = boot_esp(installed) if esp is None else esp
    require(esp.is_absolute() and esp.is_mount(), 'EFI filesystem must be mounted.')
    command(['mount', '--options', 'remount,rw,nodev,nosuid,noexec', '--', str(esp)])
    try:
        yield esp
        descriptor = os.open(esp, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    finally:
        # A failed close is an update failure: never report success while the
        # normal read-only-at-rest boundary has not been restored.
        command(['mount', '--options', 'remount,ro,nodev,nosuid,noexec', '--', str(esp)])


DEFAULT_VARIABLE = Path(
    '/sys/firmware/efi/efivars/LoaderEntryDefault-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f'
)


def default_entry(variable: str | Path = DEFAULT_VARIABLE) -> str:
    """Read the persistent EFI selection. Only a missing variable means unset."""
    data = read(variable, 4096)
    require(
        len(data) >= MIN_EFI_STRING_BYTES and (len(data) - 4) % 2 == 0,
        'Boot-default EFI variable is malformed.',
    )
    try:
        entry = data[4:].decode('utf-16-le').rstrip('\x00')
    except UnicodeError as error:
        msg = 'Boot-default EFI variable is malformed.'
        raise ReleaseError(msg) from error
    require(entry and '\x00' not in entry, 'Boot-default EFI variable is malformed.')
    return entry


def require_default(accepted: Path, variable: str | Path = DEFAULT_VARIABLE) -> None:
    """Do not overwrite the last accepted fallback from an unaccepted running slot."""
    require(
        default_entry(variable) == accepted.name,
        'Accept the running boot as default before staging another update.',
    )


def select_boot_once(
    entry: Path,
    *,
    variable: Path = Path(
        '/sys/firmware/efi/efivars/LoaderEntryOneShot-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f'
    ),
) -> None:
    """Make the admitted pending UKI durable before publishing its boot choice."""
    descriptor = os.open(entry, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    descriptor = os.open(entry.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    # Resolve the installed bootloader's ID for this exact admitted file.
    # Debian's loader normalizes boot counters out of the entry ID.
    entries = json.loads(command(['bootctl', '--json=short', 'list']))
    require(isinstance(entries, list), 'Boot loader entry inventory is malformed.')
    matches = [
        item
        for item in entries
        if isinstance(item, dict)
        and item.get('type') == 'type2'
        and item.get('source') == 'esp'
        and item.get('path') == str(entry)
    ]
    stable = re.sub(r'[+][0-9]+(?:-[0-9]+)?(?=[.]efi$)', '', entry.name)
    require(
        len(matches) == 1 and matches[0].get('id') in (entry.name, stable),
        'Boot loader does not identify exactly the admitted pending image.',
    )
    identifier = matches[0]['id']
    command(['bootctl', 'set-oneshot', identifier])
    data = read(variable, 4096)
    require(
        len(data) >= MIN_EFI_STRING_BYTES
        and data[4:].decode('utf-16-le').rstrip('\x00') == identifier,
        'Boot loader did not retain the requested one-shot entry.',
    )


@contextmanager
def image_lock(name: str | Path, *, wait: bool = False) -> Iterator[None]:
    """Keep all admission and transfer locks in a boot-lifetime, root-only directory."""
    directory = os.open(IMAGE_LOCK_DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory)
        require(
            info.st_uid == info.st_gid == 0 and stat.S_IMODE(info.st_mode) == stat.S_IRWXU,
            'Image lock directory is unsafe.',
        )
        descriptor = os.open(
            name, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=directory
        )
        try:
            info = os.fstat(descriptor)
            require(
                stat.S_ISREG(info.st_mode)
                and info.st_uid == info.st_gid == 0
                and info.st_nlink == 1
                and stat.S_IMODE(info.st_mode) == PRIVATE_FILE_MODE,
                'Image lock file is unsafe.',
            )
            try:
                flags = fcntl.LOCK_EX if wait else fcntl.LOCK_EX | fcntl.LOCK_NB
                fcntl.flock(descriptor, flags)
            except BlockingIOError as error:
                msg = 'An image operation is already running.'
                raise ReleaseError(msg) from error
            yield
        finally:
            os.close(descriptor)
    finally:
        os.close(directory)


def copy_member(source_fd: int, root: Path, name: str, limit: int) -> None:
    """Copy a bounded upload member through the opened source directory descriptor."""
    descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=source_fd)
    with os.fdopen(descriptor, 'rb') as input_stream, (root / name).open('xb') as output:
        before = os.fstat(input_stream.fileno())
        require(
            stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 < before.st_size <= limit,
            'Unsafe upload file.',
        )
        size = 0
        while block := input_stream.read(1024 * 1024):
            size += len(block)
            require(size <= limit, 'Upload grew while being copied.')
            output.write(block)
        after = os.fstat(input_stream.fileno())
        require(
            (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
            == (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
            and size == before.st_size,
            'Upload changed during promotion.',
        )
        output.flush()
        os.fchmod(output.fileno(), 0o600)
        os.fsync(output.fileno())


def sync_directory(directory: Path) -> None:
    """Synchronize the directory after publishing its new contents."""
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def upload_limits(
    manifest: dict, installed: dict, partitions: Sequence[dict], *, target: DeploymentTarget
) -> dict:
    """Bound upload copies to actual inactive slots and explicit owner policy."""
    value = plan(
        manifest,
        installed,
        partitions,
        target=target,
    )
    limits = {
        role: next(part['size'] for part in partitions if part['number'] == selected['number'])
        for role, selected in value['partitions'].items()
    }
    limits['uki'] = target.esp_available - 32 * 1024 * 1024
    policy = installed.get('payload_limits')
    if policy is not None:
        require(
            isinstance(policy, dict)
            and set(policy) == set(limits)
            and all(type(size) is int and size > 0 for size in policy.values()),
            'Installed upload capacity policy is malformed.',
        )
        limits = {role: min(limit, policy[role]) for role, limit in limits.items()}
    require(
        all(artifact['size'] <= limits[artifact['role']] for artifact in manifest['artifacts']),
        'Upload exceeds installed payload capacity.',
    )
    return limits


def _inbox_members(path: Path) -> set[str]:
    members = {member.name for member in path.iterdir()}
    require(len(members) <= MAX_RELEASE_FILES, 'Unexpected update inbox contents.')
    for name in members:
        info = (path / name).lstat()
        require(
            stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1,
            'Unsafe update inbox member.',
        )
    return members


def prune_inbox(installed: dict) -> None:
    """Discard only closed-operation copies; fallback data lives in its A/B slot."""
    require(os.geteuid() == 0, 'Inbox retention requires system service authority.')
    inbox = Path(installed['state_directory']) / 'update-inbox'
    if not inbox.exists():
        require(not inbox.is_symlink(), 'Update inbox is unsafe.')
        return
    require(
        inbox.resolve() == inbox
        and inbox.stat().st_uid == 0
        and stat.S_IMODE(inbox.stat().st_mode) == stat.S_IRWXU,
        'Update inbox is unsafe.',
    )
    entries = list(inbox.iterdir())
    require(len(entries) <= MAX_INBOX_ENTRIES, 'Update inbox requires recovery inspection.')
    names = {path.name for path in entries}
    cleanup = []
    for path in entries:
        unpublished = re.fullmatch(r'\.upload-[a-z0-9_]{8}', path.name)
        numbered = re.fullmatch(r'[1-9][0-9]{0,8}', path.name)
        retired = re.fullmatch(r'\.retiring-([1-9][0-9]{0,8})', path.name)
        info = path.lstat()
        require(
            (unpublished or numbered or retired)
            and stat.S_ISDIR(info.st_mode)
            and info.st_uid == 0
            and stat.S_IMODE(info.st_mode) == stat.S_IRWXU,
            'Unexpected update inbox directory.',
        )
        members = _inbox_members(path)
        if unpublished:
            cleanup.append((path, None, members))
            continue
        sequence = path.name if numbered else retired[1]
        target = inbox / ('.retiring-' + sequence)
        require(not numbered or target.name not in names, 'Ambiguous update retirement.')
        if numbered or members:
            require('release.json' in members, 'Missing update retirement manifest.')
            manifest = document(read(path / 'release.json', 65536))
            expected = {'release.json', 'release.json.sig'} | {
                a['name'] for a in manifest['artifacts']
            }
            require(
                manifest['purpose'] == 'update'
                and manifest['image_id'] == installed['update_image_id']
                and manifest['deployment_sequence'] == int(sequence)
                and (members == expected if numbered else members <= expected),
                'Unexpected update inbox contents.',
            )
        cleanup.append((path, target, members))

    for source, target, members in cleanup:
        path = source if target is None else target
        if target is not None:
            if source != target:
                source.rename(target)
            # A prior invocation can stop immediately after rename.
            sync_directory(inbox)

        for name in sorted(members - {'release.json'}):
            (path / name).unlink()
        if 'release.json' in members:
            # The protected manifest identifies every resumable deletion. Once
            # it is gone the only admissible retirement state is an empty directory.
            sync_directory(path)
            (path / 'release.json').unlink()
        path.rmdir()
    sync_directory(inbox)
