#!/usr/bin/python3
"""Run in a disposable no-NIC fixture VM. With --reboot re-enter on the same disk."""

import io
import json
import os
import secrets
import shutil
import socket
import sys
import tarfile
import tempfile
import time
from pathlib import Path
from subprocess import CompletedProcess

sys.path.insert(0, str(ROOT := Path(__file__).resolve().parents[3]))
from lanrith.build import assembly as build
from lanrith.compiler import render as config
from lanrith.compiler.journal import journal
from tests.native.dns.unbound_native import run, write
from tests.support.checks import check_fixture

UNITS = Path('/etc/systemd/system')
STATE = Path('/journal-fixture')
DISK = STATE / 'state.img'
KEY = STATE / 'ephemeral'
RECEIVER = 'fixture-log-sink.service'
FLUSH = journal.FLUSH
POLICY = 'etc/systemd/journald.conf.d/syslog.conf'
RECEIVER_CONTENT = (
    '[Unit]\nDescription=Fixture local syslog sink\n[Service]\nType=exec\n'
    'ExecStart=/usr/bin/python3 /source/tests/native/journal/journal_systemd.py --receive\n'
)


def receive() -> None:
    """Receive forwarded journal messages on the socket supplied by systemd."""
    check_fixture(
        int(os.environ['LISTEN_PID']) == os.getpid() and int(os.environ['LISTEN_FDS']) == 1
    )
    with socket.socket(fileno=3) as sock:
        while True:
            data = sock.recv(65536)
            if b'journal-fixture-' in data:
                with Path('/run/fixture-syslog.log').open('ab') as stream:
                    stream.write(data + b'\n')


def systemctl(*args: str | Path, check: bool = True) -> CompletedProcess[str]:
    """Run a systemctl command with the requested exit-status handling."""
    return run('systemctl', *args, check=check)


def prop(unit: str, name: str) -> str:
    """Read one systemd property for the selected journal unit."""
    return systemctl('show', unit, '-p', name, '--value').stdout.strip()


def require_flush(*, success: bool = True) -> None:
    """Restart the flush service and check its exit status and final state."""
    result = systemctl('restart', FLUSH, check=False)
    status = prop(FLUSH, 'ActiveState')
    if (result.returncode == 0, status) != ((True, 'active') if success else (False, 'failed')):
        raise AssertionError(run('journalctl', '-b', '-u', FLUSH, '-n', '14', '-o', 'cat').stdout)


def stage(policy: dict) -> None:
    """Stage the journal configuration generated for the selected policy."""
    value = config.load(ROOT / 'examples/minimal.yaml')
    value.setdefault('observability', {})['journal'] = policy
    with tempfile.TemporaryDirectory(dir='/run') as tmp:
        temp = Path(tmp)
        base = temp / 'base.tar'
        with tarfile.open(base, 'w') as tar:
            if policy.get('syslog_receiver_unit'):
                unit = tarfile.TarInfo('usr/lib/systemd/system/' + RECEIVER)
                unit.size = len(RECEIVER_CONTENT)
                tar.addfile(unit, io.BytesIO(RECEIVER_CONTENT.encode()))
                write('/usr/lib/systemd/system/' + RECEIVER, RECEIVER_CONTENT)
        build.assembly(value, base, temp / 'image', version='0.1.0', sequence=1)
        overlay = temp / 'image/mkosi.extra'
        policy_files = journal.render(value).keys()
        for name in [*policy_files, 'usr/lib/lanrith/verify-journal-flush']:
            dest = Path('/') / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(overlay / name, dest)
        plan = json.loads((overlay / 'usr/share/lanrith/health.json').read_bytes())
        check_fixture(
            FLUSH in plan['units']
            and (RECEIVER in plan['units']) == bool(policy.get('syslog_receiver_unit'))
        )
    systemctl('daemon-reload')


def setup_volume() -> None:
    """Prepare and mount the fixture's encrypted journal volume."""
    STATE.mkdir()
    KEY.write_bytes(secrets.token_bytes(32))
    KEY.chmod(0o600)
    with DISK.open('wb') as image:
        image.truncate(12 * 1024**3)
    for module in ('dm_crypt', 'loop'):
        run('modprobe', module)
    run(
        'cryptsetup',
        'luksFormat',
        '--batch-mode',
        '--type=luks2',
        '--pbkdf=pbkdf2',
        '--pbkdf-force-iterations=1000',
        '--key-file',
        KEY,
        DISK,
    )
    unlock = ('/usr/sbin/cryptsetup', 'open', '--key-file', str(KEY), str(DISK), 'journalfixture')
    run(*unlock)
    run(
        'mkfs.ext4',
        '-q',
        '-E',
        'nodiscard,lazy_itable_init=1,lazy_journal_init=1',
        '/dev/mapper/journalfixture',
    )
    write(
        UNITS / 'fixture-journal-unlock.service',
        '[Unit]\nDefaultDependencies=no\nBefore=var.mount\n'
        '[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/sbin/modprobe dm_crypt\n'
        'ExecStart=/usr/sbin/modprobe loop\nExecStart=' + ' '.join(unlock) + '\n',
    )
    write(
        UNITS / 'var.mount',
        '[Unit]\nRequires=fixture-journal-unlock.service\nAfter=fixture-journal-unlock.service\n'
        '[Mount]\nWhat=/dev/mapper/journalfixture\nWhere=/var\nType=ext4\n'
        'Options=nodev,nosuid,noexec\n',
    )
    # Re-open under the manager's ownership. No mounted filesystem yet uses it.
    run('cryptsetup', 'close', 'journalfixture')
    systemctl('daemon-reload')
    systemctl('start', 'var.mount')
    check_fixture(
        run('findmnt', '-nro', 'SOURCE', '/var').stdout.strip() == '/dev/mapper/journalfixture'
    )
    run('cryptsetup', 'status', 'journalfixture')


def records(directory: Path, boot: str, *fields: str) -> list:
    """Read records for the given boot and journal matches from the selected directory."""
    result = run(
        'journalctl',
        '--quiet',
        '--directory',
        directory,
        '-o',
        'json',
        '_BOOT_ID=' + boot,
        *fields,
        check=False,
    )
    return [json.loads(row) for row in result.stdout.splitlines()]


def marker_rows(directory: Path, boot: str) -> list:
    """Read the root-owned flush markers for the selected boot."""
    return records(
        directory, boot, 'SYSLOG_IDENTIFIER=lanrith-journal-flush', '_TRANSPORT=syslog', '_UID=0'
    )


def write_marker(name: str) -> None:
    """Write a named journal entry and wait for it to be synchronized."""
    run('logger', '--socket-errors=on', '--socket=/dev/log', '-t', 'fixture-input', '--', name)
    run('journalctl', '--sync')


def effective_forward() -> str:
    """Check the effective journald forwarding settings after configuration merging."""
    text = run('systemd-analyze', 'cat-config', 'systemd/journald.conf').stdout
    result = dict(
        row.split('=', 1)
        for row in text.splitlines()
        if row and not row.startswith(('#', ';', '[')) and '=' in row
    )
    check_fixture(result['MaxRetentionSec'] == '14day' and result['SystemMaxFileSize'] == '64M')
    check_fixture(result['RuntimeMaxUse'] == '256M' and result['RuntimeMaxFileSize'] == '32M')
    return result['ForwardToSyslog']


def _check_previous_boot(boot: str, directory: Path) -> None:
    old_boot, original = (STATE / 'prior').read_text().split()
    check_fixture(
        boot != old_boot and original in [r['MESSAGE'] for r in marker_rows(directory, old_boot)]
    )
    check_fixture(prop(FLUSH, 'ActiveState') == 'active' and marker_rows(directory, boot))
    check_fixture(effective_forward() == 'no' and not Path('/run/systemd/journal/syslog').exists())
    check_fixture(
        run('findmnt', '-nro', 'SOURCE', '/var').stdout.strip() == '/dev/mapper/journalfixture'
    )
    check_fixture(
        int(prop('var.mount', 'ActiveEnterTimestampMonotonic'))
        <= int(prop(FLUSH, 'ExecMainStartTimestampMonotonic'))
    )
    sys.stdout.write(
        'Previous-boot marker survived rotation, reboot, LUKS reopen and mount; current '
        'boot flush passed.\n'
    )
    sys.stdout.flush()


def _check_obstructed_flush(boot: str, directory: Path, run_directory: Path) -> str:
    base_conf = 'etc/systemd/journald.conf.d/20-lanrith.conf'
    write('/' + base_conf, (ROOT / 'mkosi/base/mkosi.extra' / base_conf).read_text())
    stage({})
    systemctl('stop', FLUSH)
    run('journalctl', '--relinquish-var')
    setup_volume()
    systemctl('restart', 'systemd-journald.service')
    # This regular file models an unavailable journal destination on the disposable ext4 volume.
    Path('/var/log').mkdir(exist_ok=True)
    Path('/var/log/journal').touch()
    check_fixture(
        'var.mount' in prop(FLUSH, 'Requires').split()
        and 'var.mount' in prop(FLUSH, 'After').split()
    )
    require_flush(success=False)
    check_fixture(run('journalctl', '--flush').returncode == 0)
    runtime = marker_rows(run_directory, boot)
    check_fixture(runtime and not marker_rows(directory, boot))
    original = runtime[-1]['MESSAGE']
    pending = Path('/run/lanrith-journal-flush/pending')
    check_fixture(original == 'lanrith-journal-flush-' + pending.read_text())
    Path('/var/log/journal').rename('/var/log/journal.fixture-obstruction')
    run('journalctl', '--flush')
    run('journalctl', '--sync')
    run('journalctl', '--rotate')
    run('journalctl', '--sync')
    archived = [
        path
        for path in directory.glob('system@*.journal')
        if original
        == run(
            'journalctl', '--quiet', '--file', path, '-n1', '-ocat', 'MESSAGE=' + original
        ).stdout.strip()
    ]
    check_fixture(len(archived) == 1)
    saved = archived[0].rename(directory.parent / archived[0].name)
    require_flush(success=False)
    check_fixture(original not in [row['MESSAGE'] for row in marker_rows(directory, boot)])
    check_fixture(marker_rows(directory, boot) and pending.exists())
    saved.rename(archived[0])
    require_flush()
    check_fixture(not pending.exists())
    check_fixture(original in [row['MESSAGE'] for row in marker_rows(directory, boot)])
    return original


def _journal_usage(directory: Path, boot: str) -> dict:
    return records(directory, boot, '_TRANSPORT=driver', 'JOURNAL_PATH=' + str(directory))[-1]


def _check_local_journal(boot: str, directory: Path) -> None:
    check_fixture(effective_forward() == 'no')
    check_fixture(not Path('/run/systemd/journal/syslog').exists())
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as listener:
        listener.bind('/run/systemd/journal/syslog')
        listener.settimeout(0.4)
        write_marker('journal-fixture-local')
        check_fixture(
            records(directory, boot, 'MESSAGE=journal-fixture-local', '_TRANSPORT=syslog')
        )
        try:
            listener.recv(65536)
        except TimeoutError:
            pass
        else:
            msg = 'Undeclared receiver got forwarded output.'
            raise AssertionError(msg)
    Path('/run/systemd/journal/syslog').unlink()


def _check_forwarded_journal(boot: str, directory: Path) -> None:
    settings = {
        'system_keep_free_mib': 8192,
        'system_max_use_mib': 1024,
        'syslog_receiver_unit': RECEIVER,
    }
    stage(settings)
    check_fixture(effective_forward() == 'yes')
    systemctl('restart', 'systemd-journald.service')
    require_flush()
    check_fixture(
        int(_journal_usage(directory, boot)['DISK_KEEP_FREE']) == 8192 * 1024**2
        and int(_journal_usage(directory, boot)['MAX_USE']) == 1024**3
    )
    write_marker('journal-fixture-delivered')
    check_fixture(records(directory, boot, 'MESSAGE=journal-fixture-delivered'))
    for _ in range(40):
        path = Path('/run/fixture-syslog.log')
        if path.is_file() and b'journal-fixture-delivered' in path.read_bytes():
            break
        time.sleep(0.1)
    else:
        raise AssertionError(systemctl('status', RECEIVER, 'syslog.socket', check=False).stdout)
    check_fixture(prop(RECEIVER, 'ActiveState') == 'active')
    sys.stdout.write(
        '8 GiB reserve, 1 GiB maximum, 12 GiB LUKS device. Same input stored locally and '
        'delivered to named socket peer.\n'
    )
    sys.stdout.flush()


def qualify(*, reboot: bool) -> None:
    """Exercise persistent journal flushing and its optional reboot checks."""
    check_fixture(os.geteuid() == 0 and Path('/proc/1/comm').read_text().strip() == 'systemd')
    check_fixture(
        run('systemd-detect-virt', '--vm').stdout.strip()
        and not Path('/usr/share/lanrith/installed.json').exists()
    )
    check_fixture({row['ifname'] for row in json.loads(run('ip', '-j', 'link').stdout)} == {'lo'})
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip().replace('-', '')
    machine = Path('/etc/machine-id').read_text().strip()
    directory = Path('/var/log/journal', machine)
    run_directory = Path('/run/log/journal', machine)
    sys.stdout.write(
        f'systemd {run("systemctl", "--version").stdout.splitlines()[0]!s} boot {boot!s}\n'
    )
    sys.stdout.flush()
    if (STATE / 'prior').exists():
        _check_previous_boot(boot, directory)
        return

    original = _check_obstructed_flush(boot, directory, run_directory)

    disk = os.statvfs(directory)
    page = os.sysconf('SC_PAGESIZE')
    reserve = min(((disk.f_blocks * disk.f_frsize // 20 + page - 1) // page) * page, 4 * 1024**3)
    check_fixture(
        int(_journal_usage(directory, boot)['DISK_KEEP_FREE']) == reserve
        and int(_journal_usage(directory, boot)['MAX_USE']) == 1024**3
    )
    sys.stdout.write(
        'Obstructed flush exited 0, its unit failed, and retry '
        f'recovered the original marker. Package reserve {reserve!s}\n'
    )
    sys.stdout.flush()

    _check_local_journal(boot, directory)

    # An existing retained volume may be smaller than today's signed layout.
    stage({'system_keep_free_mib': 16384})
    systemctl('restart', 'systemd-journald.service')
    require_flush(success=False)
    check_fixture(
        'exceeds usable state capacity'
        in run('journalctl', '-b', '-u', FLUSH, '-n', '12', '-o', 'cat').stdout
    )

    _check_forwarded_journal(boot, directory)

    # Test the effective daemon, including mismatches from later-sorting settings.
    override = Path('/etc/systemd/journald.conf.d/z-fixture.conf')
    for mismatch in ('SystemKeepFree=1M', 'SystemMaxUse=512M'):
        write(override, '[Journal]\n' + mismatch + '\n')
        systemctl('restart', 'systemd-journald.service')
        require_flush(success=False)
    override.unlink()
    systemctl('restart', 'systemd-journald.service')
    require_flush()
    run('journalctl', '--rotate')
    run('journalctl', '--sync')
    check_fixture(original in [row['MESSAGE'] for row in marker_rows(directory, boot)])
    systemctl('stop', 'syslog.socket', RECEIVER)
    (Path('/usr/lib/systemd/system') / RECEIVER).unlink()
    systemctl('daemon-reload')
    check_fixture(
        systemctl('start', RECEIVER, check=False).returncode
        and prop(RECEIVER, 'ActiveState') != 'active'
    )
    # Switch /etc fixtures to the next slot's default template before restarting.
    for name in (
        'syslog.socket.d/60-lanrith-receiver.conf',
        RECEIVER + '.d/60-lanrith-syslog.conf',
        'systemd-journald.service.d/60-lanrith-syslog.conf',
    ):
        (UNITS / name).unlink()
    stage({})
    if reboot:
        (STATE / 'prior').write_text(boot + ' ' + original + '\n')
        run('sync')
        sys.stdout.write('Restarting the disposable guest for prior-boot readback.\n')
        sys.stdout.flush()
        systemctl('--no-block', 'reboot')
        time.sleep(90)
        msg = 'Requested reboot did not occur.'
        raise AssertionError(msg)


if __name__ == '__main__':
    if sys.argv[1:] == ['--receive']:
        receive()
    else:
        check_fixture(sys.argv[1:] in ([], ['--reboot']))
        qualify(reboot='--reboot' in sys.argv)
