#!/usr/bin/env python3
"""Run translator packet fixtures with a cached base, no disks or external NICs.

This is a disposable kernel/runtime test. It is not signed image, upgrade or
rollback qualification. The caller supplies the separately admitted base archive.
"""

import argparse
import gzip
import hashlib
import json
import shutil
import stat
import subprocess
import sys
import tarfile
from pathlib import Path, PurePosixPath
from typing import BinaryIO, NamedTuple

import yaml

INIT = b"""#!/usr/bin/python3
import ctypes
import os
import pathlib
import subprocess
import traceback

os.environ['PATH'] = '/usr/sbin:/usr/bin:/sbin:/bin'


def run(*args):
    subprocess.run(args, check=True)


try:
    for name in ('proc', 'sys', 'dev', 'run', 'tmp'):
        pathlib.Path('/' + name).mkdir(exist_ok=True)

    run('mount', '-t', 'proc', 'proc', '/proc')
    run('mount', '-t', 'sysfs', 'sysfs', '/sys')
    run('mount', '-t', 'devtmpfs', 'devtmpfs', '/dev')
    run('mount', '-t', 'tmpfs', 'tmpfs', '/run')
    run('mount', '-t', 'tmpfs', 'tmpfs', '/tmp')

    pathlib.Path('/dev/net').mkdir(exist_ok=True)
    if not pathlib.Path('/dev/net/tun').exists():
        os.mknod('/dev/net/tun', 0o20666, os.makedev(10, 200))
    # This minimal PID 1 has no udev. Match the standard net/tun device mode;
    # the kernel still enforces the owner of each persistent TUN.
    os.chmod('/dev/net/tun', 0o666)

    run('modprobe', 'tun')
    run('modprobe', 'veth')
    run('python3', FIXTURE_ARGUMENTS)
    print('LANRITH_TRANSLATION_VM_PASS', flush=True)
except BaseException:
    traceback.print_exc()
    print('LANRITH_TRANSLATION_VM_FAIL', flush=True)

os.sync()
ctypes.CDLL(None).reboot(0x4321FEDC)
"""


class SnmpOptions(NamedTuple):
    """SNMP provider, core service and credential variants used by the guest."""

    gua: bool = False
    core: bool = False
    legacy: bool = False


_DEFAULT_SNMP = SnmpOptions()


class _Entry(NamedTuple):
    mode: int
    data: bytes = b''
    uid: int = 0
    gid: int = 0


def _guest_init(fixture: str, snmp: SnmpOptions) -> bytes:
    if fixture not in ('nat46', 'nat64', 'combined', 'snmp'):
        raise AssertionError
    if fixture != 'snmp' and any(snmp):
        raise AssertionError

    if fixture == 'snmp':
        arguments = ['/work/tests/native/snmp/snmp_native.py']
        arguments.extend(
            flag
            for enabled, flag in (
                (snmp.gua, '--gua'),
                (snmp.core, '--with-core-services'),
                (snmp.legacy, '--legacy-custody'),
            )
            if enabled
        )
    elif fixture == 'combined':
        arguments = ['/work/tests/native/translation/nat64_native.py', '--with-nat46']
    else:
        arguments = [f'/work/tests/native/translation/{fixture}_native.py']
    return INIT.replace(b'FIXTURE_ARGUMENTS', ', '.join(map(repr, arguments)).encode())


def _record(
    stream: BinaryIO, number: int, name: str, entry: _Entry, device: tuple[int, int] = (0, 0)
) -> None:
    encoded_name = name.encode() + b'\0'
    fields = [
        number,
        entry.mode,
        entry.uid,
        entry.gid,
        1,
        0,
        len(entry.data),
        0,
        0,
        *device,
        len(encoded_name),
        0,
    ]
    header = b'070701' + b''.join(f'{item:08x}'.encode() for item in fields)
    stream.write(header + encoded_name + b'\0' * ((-(len(header) + len(encoded_name))) % 4))
    stream.write(entry.data + b'\0' * ((-len(entry.data)) % 4))


def _base_commands(fixture: str) -> set[str]:
    commands = {
        'python3',
        'python3.13',
        'bash',
        'sh',
        'env',
        'mount',
        'umount',
        'ip',
        'nft',
        'nsenter',
        'ping',
        'sysctl',
        'modprobe',
        'kmod',
        'tayga',
    }
    if fixture == 'snmp':
        commands.update({'snmpd', 'snmpget', 'snmpset', 'ss', 'systemd-analyze'})
    return commands


def _wanted(name: str, path: PurePosixPath, commands: set[str], fixture: str) -> bool:
    wanted = (
        name
        in (
            'lib',
            'lib64',
            'bin',
            'sbin',
            'usr/lib64',
            'etc/passwd',
            'etc/group',
            'etc/nsswitch.conf',
            'etc/protocols',
            'etc/services',
            'usr/lib/lanrith/tayga-internal',
        )
        or name.startswith(
            (
                'usr/lib/modules/',
                'usr/lib/x86_64-linux-gnu/',
                'usr/lib/python3.13/',
                'usr/lib64/',
            )
        )
        or (str(path.parent) in ('usr/bin', 'usr/sbin') and path.name in commands)
    )
    return wanted or (fixture == 'snmp' and name.startswith('usr/lib/systemd/'))


def _base_entries(base: Path, destination: Path, fixture: str) -> dict[str, _Entry]:
    commands = _base_commands(fixture)
    entries = {}

    with tarfile.open(base) as archive:
        for member in archive:
            name = member.name.removeprefix('./')
            path = PurePosixPath(name)
            if path.is_absolute() or '..' in path.parts:
                raise AssertionError

            if name.startswith('boot/vmlinuz-') and member.isfile():
                (destination / 'vmlinuz').write_bytes(archive.extractfile(member).read())
            if member.isdir() or not _wanted(name, path, commands, fixture):
                continue

            if member.issym():
                entries[name] = _Entry(
                    stat.S_IFLNK | 0o777, member.linkname.encode(), member.uid, member.gid
                )
            elif member.islnk() and (target := member.linkname.removeprefix('./')) in entries:
                entries[name] = entries[target]
            elif member.isfile() or member.islnk():
                entries[name] = _Entry(
                    stat.S_IFREG | member.mode,
                    archive.extractfile(member).read(),
                    member.uid,
                    member.gid,
                )
    return entries


def _stage_sources(source: Path, entries: dict[str, _Entry]) -> None:
    # PyYAML is a compiler dependency. Include its pure Python implementation
    # only; never copy host credentials, accounts or network configuration.
    yaml_root = Path(yaml.__file__).parent
    for path in yaml_root.glob('*.py'):
        entries['usr/lib/python3.13/yaml/' + path.name] = _Entry(
            stat.S_IFREG | 0o644,
            path.read_bytes(),
        )

    for directory, suffix in (('lanrith', '*.py'), ('examples', '*.yaml'), ('tests', '*.py')):
        for path in (source / directory).rglob(suffix):
            entries['work/' + path.relative_to(source).as_posix()] = _Entry(
                stat.S_IFREG | 0o644,
                path.read_bytes(),
            )


def _snmp_runtime(source: Path, entries: dict[str, _Entry]) -> dict[str, str]:
    runtime_sources = {}
    launcher = source / 'mkosi/base/mkosi.extra/usr/lib/lanrith/snmp-runtime'
    sources = {'usr/lib/lanrith/snmp-runtime': launcher}
    for relative in (
        'runtime/snmp/command.py',
        'runtime/snmp/service.py',
        'contracts/snmp/credentials.py',
        'runtime/credentials/activation.py',
        'runtime/network/systemd_service.py',
        'runtime/credentials/systemd_credential.py',
        'contracts/release/release.py',
    ):
        for item in (Path(relative), *(p / '__init__.py' for p in Path(relative).parents)):
            sources['usr/lib/lanrith/lanrith/' + item.as_posix()] = source / 'lanrith' / item
    for target, path in sources.items():
        data = path.read_bytes()
        entries[target] = _Entry(stat.S_IFREG | (0o755 if path == launcher else 0o644), data)
        runtime_sources[target] = hashlib.sha256(data).hexdigest()
    return runtime_sources


def _write_initrd(destination: Path, entries: dict[str, _Entry]) -> None:
    directories = {'dev', 'proc', 'sys', 'tmp', 'run', 'var', 'etc'}
    for name in entries:
        directories.update(
            str(parent) for parent in PurePosixPath(name).parents if str(parent) != '.'
        )
    with gzip.open(destination / 'initrd.cpio.gz', 'wb', compresslevel=1) as stream:
        number = 1
        for name in sorted(directories, key=lambda name: (name.count('/'), name)):
            if name not in entries:
                _record(stream, number, name, _Entry(stat.S_IFDIR | 0o755))
                number += 1
        _record(stream, number, 'dev/console', _Entry(stat.S_IFCHR | 0o600), (5, 1))
        number += 1
        for name, entry in sorted(entries.items()):
            _record(stream, number, name, entry)
            number += 1
        _record(stream, number, 'TRAILER!!!', _Entry(0))


def prepare(
    base: Path, destination: Path, fixture: str = 'nat46', *, snmp: SnmpOptions = _DEFAULT_SNMP
) -> None:
    """Stage the selected translation or SNMP fixture in the guest initrd."""
    init = _guest_init(fixture, snmp)
    entries = _base_entries(base, destination, fixture)
    if not (destination / 'vmlinuz').is_file():
        raise AssertionError

    source = Path(__file__).resolve().parents[3]
    _stage_sources(source, entries)
    runtime_sources = _snmp_runtime(source, entries) if fixture == 'snmp' else {}
    entries['init'] = _Entry(stat.S_IFREG | 0o755, init)
    _write_initrd(destination, entries)

    with base.open('rb') as stream:
        base_digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    inputs = {
        'schema': 1,
        'base_archive_sha256': base_digest,
        'sources': {
            name.removeprefix('work/'): hashlib.sha256(entry.data).hexdigest()
            for name, entry in entries.items()
            if name.startswith('work/')
        },
        'init_sha256': hashlib.sha256(init).hexdigest(),
        'fixture': fixture,
    }
    if runtime_sources:
        inputs['runtime_sources'] = runtime_sources
        inputs['snmp_options'] = {
            'provider_gua': snmp.gua,
            'dns_ntp_configured': snmp.core,
            'retained_credential_format': snmp.legacy,
        }
    for name in ('vmlinuz', 'initrd.cpio.gz'):
        with (destination / name).open('rb') as stream:
            inputs[name + '_sha256'] = hashlib.file_digest(stream, 'sha256').hexdigest()
    (destination / 'inputs.json').write_text(json.dumps(inputs, indent=2, sort_keys=True) + '\n')


def main() -> None:
    """Boot the cached base and run the selected offline translation fixture."""
    parser = argparse.ArgumentParser()
    parser.add_argument('--base', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument(
        '--fixture', choices=('nat46', 'nat64', 'combined', 'snmp'), default='nat46'
    )
    parser.add_argument('--gua', action='store_true')
    parser.add_argument('--with-core-services', action='store_true')
    parser.add_argument('--legacy-custody', action='store_true')
    args = parser.parse_args()
    if args.work.exists():
        msg = 'Choose a new disposable work directory.'
        raise AssertionError(msg)
    qemu = shutil.which('qemu-system-x86_64')
    if not (args.base.is_file() and qemu and Path(qemu).is_absolute()):
        raise AssertionError
    args.work.mkdir(mode=0o700, parents=True)
    prepare(
        args.base,
        args.work,
        args.fixture,
        snmp=SnmpOptions(gua=args.gua, core=args.with_core_services, legacy=args.legacy_custody),
    )
    with (args.work / 'console.log').open('wb') as log:
        result = subprocess.run(
            [
                qemu,
                '-machine',
                'q35,accel=tcg',
                '-cpu',
                'max',
                '-smp',
                '2',
                '-m',
                '2048',
                '-nodefaults',
                '-nic',
                'none',
                '-display',
                'none',
                '-monitor',
                'none',
                '-serial',
                'stdio',
                '-no-reboot',
                '-kernel',
                str(args.work / 'vmlinuz'),
                '-initrd',
                str(args.work / 'initrd.cpio.gz'),
                '-append',
                'console=ttyS0 rdinit=/init panic=1 loglevel=4',
            ],
            check=False,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
            timeout=240,
        )
    data = (args.work / 'console.log').read_text(errors='replace')
    if not (
        result.returncode == 0
        and 'LANRITH_TRANSLATION_VM_PASS' in data
        and 'LANRITH_TRANSLATION_VM_FAIL' not in data
    ):
        raise AssertionError(data[-10000:])
    records = [json.loads(line) for line in data.splitlines() if line.startswith('{"result":')]
    if not (len(records) == 1 and records[0]['result'] == 'pass'):
        raise AssertionError
    evidence = {
        **records[0],
        'schema': 1,
        'signed_image_qualified': False,
        'external_network': False,
        'persistent_state_migration_qualified': False,
        'console_sha256': hashlib.sha256((args.work / 'console.log').read_bytes()).hexdigest(),
        'inputs_sha256': hashlib.sha256((args.work / 'inputs.json').read_bytes()).hexdigest(),
    }
    (args.work / 'qualification.json').write_text(
        json.dumps(evidence, indent=2, sort_keys=True) + '\n'
    )
    sys.stdout.write(
        str('Offline ' + args.fixture + ' VM passed; this does not qualify a private image.') + '\n'
    )


if __name__ == '__main__':
    main()
