#!/usr/bin/env python3
"""Check post-acceptance optional startup in a disposable offline systemd guest."""

import argparse
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
import ctypes

from lanrith.build import assembly as build
from lanrith.compiler import render as config
from lanrith.contracts.release.release import canonical, file_record, require
from lanrith.runtime.update import image_operation
from lanrith.runtime.update import operations as runtime
from tests.native.policy.policy_observer_native import qualify as qualify_policy_observer

ROOT = Path(__file__).resolve().parents[3]
UNIT = 'example-optional.service'
STARTER = 'lanrith-extension-start.service'
OBSERVER = 'lanrith-observation.service'
TARGET = 'boot-complete.target'
GATE = 'systemd-boot-check-no-failures.service'
CORE = 'example-core-failure.service'


def command(*args: str | bytes | Path, check: bool = True) -> subprocess.CompletedProcess:
    """Run an extension fixture command under the specified success expectation."""
    result = subprocess.run(
        args, check=False, stdin=subprocess.DEVNULL, capture_output=True, timeout=20
    )
    require(
        not check or result.returncode == 0,
        'Synthetic extension native command failed: '
        + result.stderr.decode(errors='replace')[-2048:],
    )
    return result


def _started(name: str) -> int:
    return int(
        command(
            'systemctl',
            'show',
            '--property=ExecMainStartTimestampMonotonic',
            '--value',
            name,
        ).stdout
    )


def _check_guest_conditions(*, fixture_clock: bool) -> set[str]:
    require(
        os.geteuid() == 0
        and Path('/run/systemd/system').is_dir()
        and (
            Path('/run/.containerenv').exists()
            or Path('/.dockerenv').exists()
            or 'rdinit=/fixture-init' in Path('/proc/cmdline').read_text().split()
        )
        and b'systemd' in Path('/proc/1/cmdline').read_bytes()
        and not Path('/usr/share/lanrith/installed.json').exists(),
        'Extension fixture requires an uninitialized disposable systemd guest.',
    )
    require(
        {entry['ifname'] for entry in json.loads(command('ip', '-json', 'link').stdout)} == {'lo'},
        'Extension fixture must have no external network.',
    )
    if fixture_clock:
        require(
            'rdinit=/fixture-init' in Path('/proc/cmdline').read_text().split()
            and command('systemd-detect-virt', '--container', check=False).returncode != 0
            and command('systemd-detect-virt', '--vm').stdout.strip() in (b'qemu', b'kvm'),
            'Synthetic clock discipline requires the dedicated QEMU test kernel.',
        )
        # The offline guest has no time server. Clear its kernel error bounds
        # and UNSYNC status for the real policy helper clock prerequisite.
        # Linux struct timex starts with a modes bitmask and zeroes elsewhere.
        timex = (ctypes.c_long * 64)()
        ctypes.c_uint.from_buffer(timex).value = (
            0x0004 | 0x0008 | 0x0010
        )  # MAXERROR, ESTERROR, STATUS
        require(
            ctypes.CDLL(None).adjtimex(ctypes.byref(timex)) == 0,
            'Fixture kernel clock is unavailable.',
        )
    failed = {
        line.split()[0]
        for line in command('systemctl', '--failed', '--no-legend', '--plain')
        .stdout.decode()
        .splitlines()
    }
    container_mounts = {
        'proc-sys-fs-binfmt_misc.automount',
        'sys-kernel-config.mount',
        'sys-kernel-debug.mount',
        'sys-kernel-tracing.mount',
    }
    require(failed <= container_mounts, 'Extension fixture already has unexpected failed units.')
    if failed:
        # An offline container cannot mount these host-owned kernel surfaces.
        # Clear only their fixture startup failures, never arbitrary failures.
        command('systemctl', 'reset-failed', *sorted(failed))
    return failed


def _assemble_test_extension(work: Path) -> Path:
    extension = work / 'extension'
    unit = extension / 'root/usr/lib/systemd/system' / UNIT
    unit.parent.mkdir(parents=True)
    unit.write_text(
        '[Unit]\nDescription=Synthetic optional failure\n'
        '[Service]\nType=oneshot\nUser=nobody\nExecStart=/usr/bin/false\n'
    )
    unit.chmod(0o644)
    record = file_record(unit)
    record.pop('name')
    metadata = {
        'schema': 1,
        'id': 'example-extension',
        'features': [],
        'health_units': [],
        'start_units': [UNIT],
        'files': {'usr/lib/systemd/system/' + UNIT: {**record, 'mode': 0o644}},
    }
    encoded = canonical(metadata)
    (extension / 'extension.json').write_bytes(encoded)
    base = work / 'base.tar'
    with tarfile.open(base, 'w') as archive:
        for name, data in {
            'etc/passwd': b'root:*:0:0:root:/root:/bin/sh\n',
            'etc/group': b'root:x:0:\n',
        }.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    value = config.load(ROOT / 'examples/minimal.yaml')
    value['extensions'] = ['example-extension']
    build.assembly(
        value,
        base,
        work / 'assembly',
        version='0.1.0',
        sequence=9,
        integrations={'example-extension': (extension, hashlib.sha256(encoded).hexdigest())},
    )
    return unit


def _install_gate_units(directory: Path, generated: Path) -> None:
    (directory / TARGET).write_text(
        '[Unit]\nDescription=Synthetic core acceptance boundary\n'
        'Requires=' + GATE + '\nAfter=' + GATE + '\n'
    )
    # Keep the actual observer's oneshot lifecycle and dependencies;
    # replace only its platform/hardware-dependent observation command.
    (directory / OBSERVER).write_text(
        (generated / OBSERVER)
        .read_text()
        .replace('ExecStart=/usr/bin/lanrith-runtime publish', 'ExecStart=/usr/bin/true')
    )
    (directory / CORE).write_text(
        '[Unit]\nDescription=Synthetic mandatory core failure\n'
        '[Service]\nType=oneshot\nExecStart=/usr/bin/false\n'
    )
    command('systemctl', 'daemon-reload')
    command(
        'systemd-analyze',
        'verify',
        str(directory / STARTER),
        str(directory / UNIT),
        str(directory / OBSERVER),
        str(directory / TARGET),
    )


def _check_extension_startup(installed: dict) -> None:
    command('systemctl', 'start', OBSERVER, STARTER)
    runtime.publish_boot(installed, Path(installed['uki_name']))
    time.sleep(0.5)
    require(
        command(
            'systemctl',
            'show',
            '--property=ExecMainStartTimestampMonotonic',
            '--value',
            UNIT,
        ).stdout.strip()
        == b'0',
        'Optional unit started on pending health.',
    )
    publication = time.monotonic_ns() // 1000
    image_operation.save_accepted(installed)
    runtime.publish_boot(installed, Path(installed['uki_name']), accepted=True)
    deadline = time.monotonic() + 5
    while command('systemctl', 'is-failed', '--quiet', UNIT, check=False).returncode != 0:
        require(time.monotonic() < deadline, 'Optional failure was not observed.')
        time.sleep(0.05)
    for name in (GATE, TARGET, STARTER):
        command('systemctl', 'is-active', '--quiet', name)
    require(
        command('systemctl', 'show', '--property=Result', '--value', OBSERVER).stdout.strip()
        == b'success',
        'Accepted-observation fixture did not complete.',
    )

    require(
        publication <= _started(STARTER) <= _started(UNIT),
        'Optional startup preceded acceptance.',
    )


def qualify(result: Path, *, fixture_clock: bool = False) -> None:
    """Run the extension qualification in its disposable systemd environment."""
    failed = _check_guest_conditions(fixture_clock=fixture_clock)
    require(not result.exists() and result.parent.is_dir(), 'Extension result must be new.')
    directory = Path('/etc/systemd/system')
    names = (UNIT, STARTER, 'lanrith-extension-start.path', OBSERVER, TARGET, CORE)
    require(
        all(
            not (directory / name).exists() and not (directory / name).is_symlink()
            for name in names
        ),
        'Extension fixture unit override already exists.',
    )

    policy_observer = qualify_policy_observer()
    with tempfile.TemporaryDirectory(prefix='lanrith-extension-systemd.') as temporary:
        work = Path(temporary)
        unit = _assemble_test_extension(work)
        generated = work / 'assembly/mkosi.extra/usr/lib/systemd/system'
        try:
            shutil.copyfile(generated / STARTER, directory / STARTER)
            shutil.copyfile(
                generated / 'lanrith-extension-start.path',
                directory / 'lanrith-extension-start.path',
            )
            tree = work / 'assembly/mkosi.extra'
            shutil.copytree(tree / 'usr/lib/lanrith', '/usr/lib/lanrith', dirs_exist_ok=True)
            shutil.copytree(tree / 'usr/share/lanrith', '/usr/share/lanrith', dirs_exist_ok=True)
            shutil.copy2(tree / 'usr/bin/lanrith-runtime', '/usr/bin/lanrith-runtime')
            installed = runtime.installed()
            state = Path(installed['state_directory'])
            state.mkdir(exist_ok=True, mode=0o700)
            state.chmod(0o700)  # Appliance initialization owns this directory.
            shutil.copyfile(unit, directory / UNIT)
            _install_gate_units(directory, generated)
            _check_extension_startup(installed)
            command(
                'systemctl', 'stop', 'lanrith-extension-start.path', STARTER, OBSERVER, TARGET, GATE
            )
            command('systemctl', 'reset-failed', UNIT)
            require(
                command('systemctl', 'start', CORE, check=False).returncode != 0,
                'Synthetic core failure unexpectedly passed.',
            )
            require(
                command('systemctl', 'start', TARGET, check=False).returncode != 0,
                'The native global failure gate admitted a core failure.',
            )
            require(
                command('systemctl', 'is-active', '--quiet', TARGET, check=False).returncode != 0,
                'Core acceptance remained active after the required check failed.',
            )
        finally:
            command('systemctl', 'stop', *names, GATE, check=False)
            command('systemctl', 'reset-failed', *names, GATE, check=False)
            for name in names:
                (directory / name).unlink(missing_ok=True)
            command('systemctl', 'daemon-reload')
    report = {
        'schema': 1,
        'test': 'offline-systemd-optional-extension',
        'result': 'pass',
        'policy_observer': policy_observer,
        'assessed_at': datetime.now(UTC).isoformat(),
        'private_image_qualified': False,
        'container_only_mount_failures_reset': sorted(failed),
        'synthetic_vm_clock': fixture_clock,
        'checks': [
            'generated-unit-verification',
            'optional-failure-after-core-acceptance',
            'accepted-observation-precedes-startup',
            'core-failure-still-blocks-acceptance',
        ],
        'source_sha256': {
            name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
            for name in (
                'lanrith/build/assembly.py',
                'lanrith/build/executables.py',
                'lanrith/build/runtime_files.py',
                'lanrith/build/runtime_boundary.py',
                'lanrith/build/root_access.py',
                'lanrith/build/extensions.py',
                'lanrith/compiler/extensions/extension_network.py',
                'tests/native/extensions/extensions_native.py',
                'tests/unit/compiler/extensions/test_extension_network.py',
                'tests/support/extensions/extension_network.py',
            )
        },
    }
    with result.open('xb') as stream:
        stream.write(canonical(report))
    sys.stdout.write('Native optional extension startup and mandatory failure gate passed.\n')


def main() -> None:
    """Exercise startup and withdrawal of optional extensions after boot acceptance."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--result', required=True, type=Path)
    parser.add_argument(
        '--fixture-clock',
        action='store_true',
        help='Set synthetic clock discipline on the dedicated offline QEMU kernel',
    )
    args = parser.parse_args()
    qualify(args.result, fixture_clock=args.fixture_clock)


if __name__ == '__main__':
    main()
