#!/usr/bin/env python3
"""Verify the encrypted-state SSH provisioning contract on a disposable guest."""

import json
import os
import runpy
import shutil
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from tests.native.host_access.ssh_listeners_systemd import (
    PORT,
    ROOT,
    UNIT,
    V4,
    V6,
    check_banner,
    config,
    run,
    stage,
    write,
)
from tests.support.checks import check_fixture

PRIVATE_FILE_MODE = 0o600


STATE = Path('/var/lib/lanrith/ssh-host-keys')
HELPER = Path('/usr/lib/lanrith/ensure-ssh-host-key')
POLICY = Path('/usr/share/lanrith/administration.json')
SERVICE = 'lanrith-ssh-host-key.service'
KEY = STATE / 'ssh_host_ed25519_key'
PUB = KEY.with_suffix('.pub')
CURRENT = STATE / '.host-key-identity'
PENDING = STATE / '.host-key-pending'
GEN1 = '1' * 32
GEN2 = '2' * 32
RECORD = Path('/root/ssh-fixture-record.json')


def policy(rotation: str = 'retain', pin: str | None = None) -> dict:
    """Install a compiled host key rotation policy with an optional pinned identity."""
    value = config.load(ROOT / 'examples/minimal.yaml')
    value['administration'].update(
        ssh_port=PORT, root_access='disabled', host_key_rotation=rotation
    )
    if pin is not None:
        value['administration']['host_key_pin'] = pin
    files = config.render(value)
    write(POLICY, files[str(POLICY)[1:]])
    return files


def stage_guest() -> None:
    """Stage the generated SSH files and prepare the guest's listener network."""
    files = policy()
    stage(files, provision_key=False)
    image = Path('/opt/fixture-platform')
    shutil.copy2(image / 'usr/bin/ssh-keyscan', '/usr/bin/ssh-keyscan')
    shutil.copy2(ROOT / 'mkosi/base/mkosi.extra' / str(HELPER)[1:], HELPER)
    shutil.copy2(
        ROOT / 'mkosi/base/mkosi.extra/usr/lib/systemd/system' / SERVICE,
        Path('/run/systemd/system') / SERVICE,
    )
    for unit in ('nftables.service', 'lanrith-firewall-floor.service'):
        write(
            '/run/systemd/system/' + unit,
            '[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/true\n',
        )
    prepare_network()


def prepare_network() -> None:
    """Configure the test LAN and reset the SSH listener services."""
    run('systemctl', 'stop', 'ssh.socket', check=False)
    run('systemctl', 'mask', '--runtime', 'ssh.socket')
    run('ip', 'link', 'set', 'lo', 'up')
    run('ip', 'link', 'add', 'lan', 'type', 'dummy')
    run('ip', 'link', 'set', 'lan', 'up')
    run('ip', 'addr', 'add', V4 + '/24', 'dev', 'lan')
    run('ip', '-6', 'addr', 'add', V6 + '/64', 'dev', 'lan', 'nodad')
    run('systemctl', 'daemon-reload')


def fingerprint(path: Path) -> str:
    """Read the SHA-256 fingerprint reported by ssh-keygen for the selected key."""
    return run('ssh-keygen', '-l', '-E', 'sha256', '-f', path).stdout.split()[1]


def start(*, expected: str | bool | None = None) -> str | None:
    """Start the listener and compare its wire identity with the stored public key."""
    run('systemctl', 'stop', UNIT, check=False)
    run('systemctl', 'reset-failed', SERVICE, UNIT, check=False)
    result = run('systemctl', 'start', UNIT, check=False)
    if expected is False:
        if not (result.returncode and run('systemctl', 'is-active', UNIT, check=False).returncode):
            raise AssertionError(result)
        if run('systemctl', 'show', '-P', 'Result', SERVICE).stdout.strip() != 'exit-code':
            raise AssertionError(
                (
                    result,
                    run('journalctl', '-b', '-u', UNIT, '-u', SERVICE).stdout,
                )
            )
        keys = run('ssh-keyscan', '-T', '2', '-p', str(PORT), V4, check=False)
        check_fixture(not keys.stdout.strip())
        return None
    if result.returncode:
        raise AssertionError(run('journalctl', '-b', '-u', UNIT, '-u', SERVICE).stdout)
    check_banner(V4)
    keys = run('ssh-keyscan', '-T', '5', '-p', str(PORT), '-t', 'ed25519', V4).stdout
    if not (
        len([line for line in keys.splitlines() if line and not line.startswith('#')]) == 1
        and ' ssh-ed25519 ' in keys
    ):
        raise AssertionError(keys)
    wire = subprocess.run(
        ['/usr/bin/ssh-keygen', '-l', '-E', 'sha256', '-f', '-'],
        input=keys,
        text=True,
        capture_output=True,
        check=True,
    ).stdout.split()[1]
    if not (wire == fingerprint(PUB) and (expected is None or wire == expected)):
        raise AssertionError((wire, expected))
    return wire


def full_state(fp: str) -> None:
    """Exercise host key startup with exhausted space and inodes in the state directory."""
    for options, inode_limited in [
        ('size=128k,nr_inodes=16', False),
        (f'size=1m,nr_inodes={1 + len(list(STATE.iterdir()))}', True),
    ]:
        # Mount a disposable full state at the production pathname. Both a
        # historical pair and a committed pair must pass without an allocation.
        backup = [(p.name, p.read_bytes(), p.stat().st_mode & 0o777) for p in STATE.iterdir()]
        run('mount', '-t', 'tmpfs', '-o', options + ',mode=0700', 'tmpfs', STATE)
        try:
            for name, data, mode in backup:
                target = STATE / name
                target.write_bytes(data)
                target.chmod(mode)
            if inode_limited:
                check_fixture(os.statvfs(STATE).f_favail == 0)
            else:
                (STATE / 'fill').write_bytes(
                    bytes(os.statvfs(STATE).f_bavail * os.statvfs(STATE).f_frsize)
                )
                check_fixture(os.statvfs(STATE).f_bavail == 0)

            def snapshot() -> list:
                return [
                    (p.stat().st_ino, p.stat().st_mtime_ns, p.stat().st_ctime_ns)
                    for p in (STATE, KEY, PUB)
                ]

            before = snapshot()
            start(expected=fp)
            run('mount', '-o', 'remount,ro', STATE)
            start(expected=fp)
            check_fixture(snapshot() == before)
        finally:
            run('umount', STATE)


def interrupted(name: str) -> None:
    """Interrupt host key processing at a named transition."""
    helper = runpy.run_path(str(HELPER))
    original = helper['publish']

    def cut(fd: int, path: Path, data: bytes, mode: int) -> None:
        original(fd, path, data, mode)
        if path.name == name:
            msg = 'fixture stopped after durable publish'
            raise InterruptedError(msg)

    with patch.dict(helper['main'].__globals__, publish=cut):
        try:
            helper['main']()
        except InterruptedError:
            return
    msg = f'missing interruption point {name}'
    raise AssertionError(msg)


def _check_partial_restores(fp: str, old: bytes, old_pub: bytes) -> None:
    KEY.unlink()
    start(expected=False)
    check_fixture(PUB.read_bytes() == old_pub)
    PUB.unlink()
    start(expected=False)
    KEY.write_bytes(old)
    KEY.chmod(0o600)
    start(expected=fp)
    PUB.write_text('stale\n')
    start(expected=fp)
    saved = Path('/root/ssh-fixture-sidecar')
    saved.write_text('untouched')
    PUB.unlink()
    PUB.symlink_to(saved)
    start(expected=fp)
    check_fixture(saved.read_text() == 'untouched' and not PUB.is_symlink())
    KEY.chmod(0o644)
    start(expected=False)
    KEY.chmod(0o600)
    KEY.rename(STATE / 'backup')
    KEY.symlink_to(STATE / 'backup')
    start(expected=False)
    KEY.unlink()
    (STATE / 'backup').rename(KEY)
    CURRENT.unlink()  # An ordinary pre-upgrade retained pair has no receipt.
    start(expected=fp)
    KEY.unlink()
    start(expected=False)
    check_fixture(PUB.read_bytes() == old_pub)
    KEY.write_bytes(old)
    KEY.chmod(0o600)
    start(expected=fp)
    sys.stdout.write(
        'Partial restores blocked the listener. Restoring the original key and repairing '
        'sidecars recovered its fingerprint.\n'
    )
    sys.stdout.flush()


def _check_interrupted_rotations(fp: str, old: bytes) -> tuple[str, bytes]:
    for i, cut in enumerate((PENDING.name, KEY.name, PUB.name, 'receipt', CURRENT.name), 1):
        gen = f'{i:032x}'
        policy(gen)
        interrupted('.rotation-' + gen if cut == 'receipt' else cut)
        transaction = json.loads(PENDING.read_bytes())
        pin = transaction['record']['identity']
        check_fixture(PENDING.stat().st_mode & 511 == PRIVATE_FILE_MODE)
        policy()
        start(expected=False)
        policy(gen)
        start(expected=pin['fingerprint'])
        check_fixture(not (PENDING.exists() or (STATE / '.host-key-write').exists()))
        start(expected=pin['fingerprint'])
    fp_new = pin['fingerprint']
    check_fixture(fp_new != fp)
    policy(f'{1:032x}')
    start(expected=fp_new)  # Previously consumed generation on the other release.
    policy()
    start(expected=fp_new)
    new = KEY.read_bytes()
    KEY.write_bytes(old)
    start(expected=False)
    KEY.write_bytes(new)
    start(expected=fp_new)
    sys.stdout.write(
        'All five durable rotation boundaries converged. Superseded generation and retain '
        'slots served the newest committed key.\n'
    )
    sys.stdout.flush()
    return fp_new, new


def _check_legacy_adoption(fp: str, fp_new: str, new: bytes) -> None:
    # Represent a consistent backup created by a historical rotation helper.
    for path in STATE.glob('.rotation-*'):
        path.unlink()
    CURRENT.unlink()
    marker = STATE / ('.rotation-' + GEN1)
    marker.write_text(GEN1 + '\n')
    marker.chmod(0o600)
    policy(GEN1)
    start(expected=False)
    policy()
    start(expected=False)
    legacy = marker.read_bytes()
    wrong = {'generation': GEN1, 'fingerprint': fp}
    policy(GEN1, wrong)
    start(expected=False)
    check_fixture(marker.read_bytes() == legacy and KEY.read_bytes() == new)
    right = {'generation': GEN1, 'fingerprint': fp_new}
    policy('retain', right)
    interrupted(PENDING.name)
    start(expected=fp_new)
    check_fixture(json.loads(marker.read_bytes()) == right)
    policy(GEN2)
    rotated = start()
    check_fixture(rotated != fp_new)
    # An independently authorized current generation rejects a complete rollback.
    pin2 = {'generation': GEN2, 'fingerprint': rotated}
    policy('retain', pin2)
    start(expected=rotated)
    for path in STATE.iterdir():
        path.unlink()
    KEY.write_bytes(new)
    KEY.chmod(0o600)
    marker.write_bytes(legacy)
    marker.chmod(0o600)
    start(expected=False)
    sys.stdout.write(
        'Legacy adoption required the signed external pin. An older complete restore failed '
        'under the current pin.\n'
    )
    sys.stdout.flush()


def qualification() -> None:
    """Check initial provisioning, rotation, adoption and rollback of the guest host key."""
    stage_guest()
    fp = start()
    old = KEY.read_bytes()
    old_pub = PUB.read_bytes()
    full_state(fp)
    sys.stdout.write(
        'First boot, full blocks/inodes and read-only PID1 startup served the original wire '
        'identity.\n'
    )
    sys.stdout.flush()
    _check_partial_restores(fp, old, old_pub)
    fp_new, new = _check_interrupted_rotations(fp, old)

    _check_legacy_adoption(fp, fp_new, new)


def historical() -> None:
    """Exercise the historical key and receipt formats against storage and integrity failures."""
    stage_guest()
    original = Path('/opt/fixture-platform/usr/lib/lanrith/ensure-ssh-host-key')
    run(original)
    check_fixture(not CURRENT.exists())
    fp = fingerprint(PUB)
    # The historical contract admitted any group for the root-owned 0600
    # private file. Exercise that exact migration on state with no space.
    os.chown(KEY, 0, 1)
    full_state(fp)
    start(expected=fp)
    old = KEY.read_bytes()
    retained = PUB.read_bytes()
    PUB.unlink()
    PUB.symlink_to('/dev/null')
    start(expected=fp)
    check_fixture(PUB.read_bytes() == retained)
    os.link(KEY, STATE / 'extra-link')
    start(expected=False)
    (STATE / 'extra-link').unlink()
    policy(GEN1)
    interrupted(PENDING.name)
    transaction = PENDING.read_bytes()
    PENDING.chmod(0o644)
    start(expected=False)
    PENDING.chmod(0o600)
    recorded = json.loads(transaction)
    recorded['private'] = old.decode('ascii')
    PENDING.write_text(json.dumps(recorded))
    start(expected=False)
    check_fixture(KEY.read_bytes() == old)
    PENDING.write_bytes(transaction)
    fp1 = json.loads(transaction)['record']['identity']['fingerprint']
    start(expected=fp1)
    snapshot = {p.name: (p.read_bytes(), p.stat().st_mode & 0o777) for p in STATE.iterdir()}
    policy(GEN2)
    # Two callers must land on the same key and remove all private staging.
    jobs = [subprocess.Popen([HELPER]) for _ in range(2)]
    check_fixture(all(p.wait(timeout=30) == 0 for p in jobs))
    fp2 = start()
    check_fixture(fp1 != fp2 and not PENDING.exists())
    for name, (data, mode) in snapshot.items():
        (STATE / name).write_bytes(data)
        (STATE / name).chmod(mode)
    policy()
    start(expected=False)  # The newer receipt survives a partial older-state restore.
    sys.stdout.write(
        'Historical image pair survived read-only/full state. Unsafe staging, hardlinks and '
        'mixed receipt histories blocked SSH. Concurrent rotation converged.\n'
    )
    sys.stdout.flush()


def powercycle() -> None:
    """Verify that the SSH host identity survives the guest's interrupted boot sequence."""
    # The driver must retain its disposable guest disk across abrupt reboots.
    if not RECORD.exists():
        stage_guest()
        start()
        policy(GEN1)
        run('systemctl', 'stop', UNIT)
        # Finish installing the test OS and disable its AF_UNIX SSH generator
        # across reboot before cutting power during the identity transaction.
        generator = Path('/etc/systemd/system-generators/systemd-ssh-generator')
        generator.parent.mkdir(exist_ok=True)
        generator.symlink_to('/dev/null')
        os.sync()
        interrupted(KEY.name)
        identity = json.loads(PENDING.read_bytes())['record']['identity']
        write(RECORD, json.dumps({'phase': 1, 'pin': identity}))
        with RECORD.open() as stream:
            os.fsync(stream.fileno())
        parent = os.open(RECORD.parent, os.O_DIRECTORY)
        os.fsync(parent)
        os.close(parent)
        sys.stdout.write('POWER_CUT after durable active private-key replacement\n')
        sys.stdout.flush()
        Path('/proc/sysrq-trigger').write_text('b')
        msg = 'reboot did not occur'
        raise AssertionError(msg)
    record = json.loads(RECORD.read_text())
    # /run is fresh on each boot, while the guest keeps the key on ext4.
    shutil.copy2(
        ROOT / 'mkosi/base/mkosi.extra/usr/lib/systemd/system' / SERVICE,
        Path('/run/systemd/system') / SERVICE,
    )
    write(
        '/run/systemd/system/nftables.service',
        '[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/true\n',
    )
    Path('/run/sshd').mkdir(exist_ok=True)
    prepare_network()
    pin = record['pin']
    if record['phase'] == 1:
        policy()
        start(expected=False)
        policy(GEN1)
        start(expected=pin['fingerprint'])
        check_fixture(not PENDING.exists())
        write(RECORD, json.dumps({'phase': 2, 'pin': pin}))
        os.sync()
        sys.stdout.write(
            'Second boot blocked the retain profile during recovery and committed the staged '
            'wire key on the rotation profile.\n'
        )
        sys.stdout.flush()
        Path('/proc/sysrq-trigger').write_text('b')
        msg = 'reboot did not occur'
        raise AssertionError(msg)
    policy()
    start(expected=pin['fingerprint'])
    sys.stdout.write('Third boot served the committed rotation from the fallback retain profile.\n')
    sys.stdout.flush()


if __name__ == '__main__':
    check_fixture(os.geteuid() == 0 and 'rdinit=/fixture-init' in Path('/proc/cmdline').read_text())
    check_fixture({row['ifname'] for row in json.loads(run('ip', '-j', 'link').stdout)} == {'lo'})
    if sys.argv[1:] == ['--powercycle']:
        powercycle()
    elif sys.argv[1:] == ['--historical']:
        historical()
    else:
        check_fixture(sys.argv[1:] == ['--disposable-systemd'])
        qualification()
