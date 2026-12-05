"""Test initrd verification deadlines using systemd services in a disposable guest."""

import hashlib
import json
import os
import select
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.contracts.release import release
from lanrith.runtime.factory import installer
from lanrith.runtime.recovery import recovery_console, recovery_failure_console
from lanrith.runtime.update import repair
from tests.support.checks import check_fixture
from tests.support.legacy import early_failure, factory, tpm_migration

PRIVATE_FILE_MODE = 0o600
MAX_EMERGENCY_RESPONSE_SECONDS = 3


def child(directory: Path, action: str) -> int:
    """Run the selected initrd failure action with state and observations under the fixture root."""
    factory.ATTEMPT_DIRECTORY = directory
    factory.FAILURE_IDENTITY = directory / 'identity.json'
    early_failure.EFI_VARIABLES = directory
    if action == 'media':
        recovery_console.POLICY = directory / 'media-policy'
        recovery_console.CREDENTIAL = directory / 'media-hash'
        with patch.object(factory, 'secure_boot'), patch.object(factory, 'verified_root'):
            return recovery_console.main()
    mode = (directory / 'mode').read_text()

    def inspect(_: object) -> dict:
        with (directory / 'inspections').open('a') as stream:
            stream.write(f'{os.getpid()}\n')
        # Model slow interruptible storage at the first expensive read.
        if mode in ('timeout', 'killed'):
            time.sleep(30)
        return {'sequence': 1, 'authorized_to_boot': False}

    def reboot(args: list[str]) -> None:
        check_fixture(args == ['systemctl', '--force', 'reboot'])
        (directory / 'request').touch(exist_ok=False)

    def check_state(_: object) -> dict:
        if mode == 'denied':
            msg = 'Synthetic incompatible state.'
            raise release.ReleaseError(msg)
        return {'authorized_to_boot': False}

    with (
        patch.object(early_failure, 'inspect_bound_fallback', side_effect=inspect),
        patch.object(early_failure, 'observe_rollback_compatibility', side_effect=check_state),
        patch.object(early_failure, 'command', side_effect=reboot),
    ):
        if action == 'failed':
            return installer.main(['failed'])
        start = time.monotonic()
        completed = recovery_failure_console.automatic_fallback()
        (directory / 'serial-result').write_text(json.dumps([completed, time.monotonic() - start]))
    return 0


def setup(directory: Path, mode: str) -> None:
    """Write the fallback policy and boot state for the requested failure scenario."""
    (directory / 'mode').write_text(mode)
    for variable, value in (
        ('LoaderEntrySelected', 'lanrith_2.efi'),
        ('LoaderEntryDefault', 'lanrith_1.efi'),
    ):
        (directory / (variable + early_failure.LOADER_VENDOR)).write_bytes(
            bytes(4) + (value + '\0').encode('utf-16-le')
        )
    contract = {
        'schema': 1,
        'machine_id': 'a' * 32,
        'state': {'service': {'writes': 'v1', 'reads': ['v1']}},
        'trust': {
            'generation': 1,
            'transition': 'steady',
            'authorities': {
                'secure_boot': '1' * 64,
                'manifest': '1' * 64,
                'verity': '1' * 64,
                'pcr_policy': None,
            },
        },
    }
    partitions = {
        role: {
            'label': 'l_1_' + role.replace('-', '_'),
            'uuid': f'12345678-1234-1234-1234-{index:012d}',
            'size': 512,
            'sha256': 'b' * 64,
        }
        for index, role in enumerate(('root', 'verity', 'verity-sig'), 1)
    }
    value = {
        'image_id': 'lanrith',
        'deployment_sequence': 2,
        'uki_name': 'lanrith_2.efi',
        'fallback_timeout_seconds': 1 if mode == 'timeout' else 20,
        'steady_state': {
            'image_contract': contract,
            'fallback_contract': contract,
            'tpm_policy': None,
            'state_directory': '/var/lib/lanrith',
        },
        'fallback_binding': {
            'disk_by_id': '/dev/disk/by-id/synthetic',
            'esp_uuid': 'abcdefab-1234-1234-1234-123456789abc',
            'release': {
                'sequence': 1,
                'uki_name': 'lanrith_1.efi',
                'uki_sha256': 'a' * 64,
                'partitions': partitions,
            },
        },
    }
    (directory / 'identity.json').write_bytes(
        release.canonical(early_failure.failure_identity(value))
    )


def exercise(directory: Path, mode: str) -> None:
    """Exercise the emergency unit's handling of the selected initrd failure."""
    setup(directory, mode)
    serial = 'lanrith-test-serial-' + directory.name + '.service'
    unit = Path('/run/systemd/system') / serial
    script = Path(__file__).resolve()
    bind = 'BindReadOnlyPaths=/etc/os-release:/etc/initrd-release'
    unit.write_text(
        '[Unit]\nDescription=Fixture emergency entry\n[Service]\nType=oneshot\n' + bind + '\n'
        'Environment=PYTHONPATH=/source\nExecStart=/usr/bin/python3 '
        + str(script)
        + ' '
        + str(directory)
        + ' serial\n'
    )
    try:
        subprocess.run(['/usr/bin/systemctl', 'daemon-reload'], check=True)
        if mode == 'direct':
            subprocess.run(['/usr/bin/systemctl', 'start', serial], check=True)
        else:
            failure = 'lanrith-test-failed-' + directory.name + '.service'
            args = [
                'systemd-run',
                '--quiet',
                '--wait',
                '--collect',
                '--unit=' + failure,
                '--service-type=oneshot',
                '--property=' + bind,
                '--property=OnFailure=' + serial,
                '--property=TimeoutStartSec=40',
                '--setenv=PYTHONPATH=/source',
                '/usr/bin/python3',
                str(script),
                str(directory),
                'failed',
            ]
            with subprocess.Popen(args) as process:
                if mode == 'killed':
                    deadline = time.monotonic() + 10
                    while not (directory / 'inspections').exists() and time.monotonic() < deadline:
                        time.sleep(0.1)
                    check_fixture((directory / 'inspections').exists())
                    # A concurrent emergency request must also honor the active reservation.
                    subprocess.run(['/usr/bin/systemctl', 'start', serial], check=True)
                    check_fixture(json.loads((directory / 'serial-result').read_text())[0] is False)
                    (directory / 'serial-result').unlink()
                    subprocess.run(
                        ['/usr/bin/systemctl', 'kill', '--signal=KILL', failure], check=True
                    )
                check_fixture(process.wait(timeout=45) != 0)
        deadline = time.monotonic() + 15
        while not (directory / 'serial-result').exists() and time.monotonic() < deadline:
            time.sleep(0.1)
        completed, duration = json.loads((directory / 'serial-result').read_text())
        check_fixture(completed == (mode == 'direct'))
        check_fixture((directory / 'request').exists() == completed)
        check_fixture(
            len((directory / 'inspections').read_text().splitlines()) == (2 if completed else 1)
        )
        marks = list(directory.glob('lanrith-fallback-*'))
        check_fixture(len(marks) == 1 and marks[0].stat().st_mode & 0o777 == PRIVATE_FILE_MODE)
        if not (duration < MAX_EMERGENCY_RESPONSE_SECONDS):
            msg = f'{mode}: emergency entry took {duration}s'
            raise AssertionError(msg)
        sys.stdout.write(
            f'{mode} emergency entry {duration:.3f}s, reboot requests {int(completed)}\n'
        )
        sys.stdout.flush()
    finally:
        unit.unlink()
        subprocess.run(['/usr/bin/systemctl', 'daemon-reload'], check=True)


def media_terminal(directory: Path) -> None:
    """Verify the factory media terminal using the staged policy and credential."""
    (directory / 'media-policy').write_text(
        json.dumps(
            {
                'schema': 1,
                'tty': 'ttyS0',
                'image_id': 'lanrith',
                'disk_by_id': '/dev/disk/by-id/fixture',
            }
        )
    )
    secret = b'synthetic-test-passphrase'
    salt = bytes(16)
    digest = hashlib.scrypt(secret, salt=salt, n=32768, r=8, p=1, dklen=32, maxmem=64 * 1024 * 1024)
    credential = directory / 'media-hash'
    credential.write_text('scrypt:32768:8:1:' + salt.hex() + ':' + digest.hex())
    credential.chmod(0o600)
    with ExitStack() as resources:
        master, tty = os.openpty()
        wrong_master, wrong_tty = os.openpty()
        for fd in (master, tty, wrong_master, wrong_tty):
            resources.callback(os.close, fd)
        args = [
            'systemd-run',
            '--quiet',
            '--wait',
            '--collect',
            '--service-type=exec',
            '--property=RuntimeMaxSec=40',
            '--property=BindReadOnlyPaths=/etc/os-release:/etc/initrd-release',
            '--property=BindPaths=' + os.ttyname(tty) + ':/dev/ttyS0',
            '--property=StandardInput=tty-force',
            '--property=StandardOutput=tty',
            '--property=StandardError=journal',
            '--setenv=PYTHONPATH=/source',
        ]

        def launch(terminal: int) -> subprocess.Popen:
            return subprocess.Popen(
                [
                    *args,
                    '--property=TTYPath=' + os.ttyname(terminal),
                    '/usr/bin/python3',
                    str(Path(__file__).resolve()),
                    str(directory),
                    'media',
                ]
            )

        with launch(wrong_tty) as process:
            check_fixture(process.wait(timeout=15) != 0)
            check_fixture(not select.select([wrong_master], [], [], 0)[0])

        def expect(pattern: bytes) -> None:
            data = b''
            deadline = time.monotonic() + 20
            while pattern not in data:
                wait = deadline - time.monotonic()
                check_fixture(
                    wait > 0 and select.select([master], [], [], wait)[0],
                    'Synthetic terminal prompt timed out',
                )
                data += os.read(master, 1024)
            check_fixture(secret not in data)

        with launch(tty) as process:
            expect(b'Recovery passphrase: ')
            os.write(master, secret + b'\n')
            expect(b'recovery> ')
            os.write(master, b'exit\n')
            check_fixture(process.wait(timeout=15) == 0)
        sys.stdout.write(
            'Dedicated media authenticated on the bound terminal. The other terminal '
            'received no prompt.\n'
        )
        sys.stdout.flush()


def measure_reads() -> None:
    """Measure repeated digest reads from the disposable guest's virtual disk."""
    # Measure the three digest passes on part of the immutable fixture image.
    check_fixture('rdinit=/fixture-init' in Path('/proc/cmdline').read_text().split())
    source = subprocess.check_output(
        [
            '/usr/bin/findmnt',
            '--noheadings',
            '--output',
            'SOURCE',
            '--mountpoint',
            '/opt/fixture-platform',
        ],
        text=True,
    ).strip()
    check_fixture(
        source == '/dev/vdb' and Path('/sys/class/block/vdb/ro').read_text().strip() == '1'
    )
    started = time.monotonic()
    size = 128 * 1024 * 1024
    digests = [
        digest(source, size)
        for digest in (
            repair.partition_digest,
            tpm_migration.partition_digest,
            repair.partition_digest,
        )
    ]
    check_fixture(len(set(digests)) == 1)
    sys.stdout.write(
        '128 MiB read-only virtual disk sample, three '
        f'digest passes in {time.monotonic() - started:.2f}s\n'
    )
    sys.stdout.flush()


if __name__ == '__main__':
    match sys.argv[1:]:
        case [workspace, ('failed' | 'serial' | 'media') as mode]:
            sys.exit(child(Path(workspace), mode))
    if (
        sys.argv[1:] != ['--systemd']
        or not Path('/opt/fixture-platform/usr/lib/os-release').is_file()
    ):
        msg = 'Run with --systemd in the disposable fixture guest.'
        raise SystemExit(msg)
    for scenario in ('timeout', 'killed', 'denied', 'direct'):
        with tempfile.TemporaryDirectory(dir='/run', prefix='initrd-budget-') as scratch:
            exercise(Path(scratch), scenario)
    with tempfile.TemporaryDirectory(dir='/run', prefix='initrd-media-') as scratch:
        media_terminal(Path(scratch))
    measure_reads()
