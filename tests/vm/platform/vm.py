#!/usr/bin/env python3
"""Qualify real UEFI boots and A/B updates using disposable regular-file disks."""

from __future__ import annotations

import argparse
import ast
import csv
import datetime as dt
import hashlib
import inspect
import ipaddress
import json
import os
import re
import secrets
import select
import shlex
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from contextlib import ExitStack, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple, TypedDict

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from lanrith.build import assembly as build
from lanrith.build.executables import build_tool
from lanrith.build.media.distribution import update_archive
from lanrith.build.release.signing import sign
from lanrith.compiler import render as config
from lanrith.contracts.release import release
from lanrith.runtime.update import update
from scripts.release import lanrith_release
from tests.vm.recovery.qualify_factory_consoles_vm import (
    prepare as prepare_consoles,
)
from tests.vm.recovery.qualify_factory_consoles_vm import (
    run_profile as console_profile,
)

if TYPE_CHECKING:
    from collections.abc import Sequence
    from typing import Unpack

    from lanrith.contracts.process import RunOptions


EXPANDED_PARTITIONS = 8
SECTOR_BYTES = 512
INITIAL_SEQUENCE = 9
UPDATED_SEQUENCE = 10
EARLY_SEQUENCE = 7
FAILED_SEQUENCE = 14
MAX_STAGING_SECONDS = 900
EXPECTED_MATCHING_ENTRIES = 2
MAX_DIAGNOSTIC_BYTES = 65_536
MAX_PROPERTY_VALUE = 65_535
EMERGENCY_EVENT = 2


PROJECT = Path(__file__).resolve().parents[3]
OWNER = '4d953754-9f66-43ac-b649-e576c951c8cb'
FIREWALL_LISTENERS = (
    'ssh.service',
    'unbound.service',
    'kea-dhcp4-server.service',
    'chrony.service',
)
INACTIVE_OPTIONAL_UNITS = (
    'frr.service',
    'freeradius.service',
    'suricata.service',
    'snmpd.service',
    'alloy.service',
    'chronyd-restricted.service',
    'chrony-wait.service',
    'discovery-bridge.service',
    'discovery-bridge-collector.service',
    'discovery-bridge-publisher.service',
    'discovery-bridge-dns.service',
    'dpdk.service',
    'lanrith-policy-reader.service',
    'lanrith-policy-helper.service',
    'systemd-sysupdate.service',
    'systemd-sysupdate.timer',
    'systemd-sysupdate-reboot.service',
    'systemd-sysupdate-reboot.timer',
    'lanrith-policy-helper-requests.socket',
    'lanrith-policy-helper-status.socket',
    'lanrith-radius-runtime.service',
    'lanrith-vpp-service-attachment.service',
    'lanrith-nat64.service',
    'lanrith-nat64-internal.service',
    'lanrith-nat46.service',
)


def tpm_diagnostic(buffer: bytes) -> dict:
    """Classify upstream TPM setup errors without retaining private console text."""
    markers = {
        'runtime-srk-mismatch': b'Saved runtime SRK differs from TPM SRK, refusing.',
        'srk-read': b"Failed to read '/run/systemd/tpm2-srk-public-key.pem'",
        'persistent-srk-read': b"Failed to read '/var/lib/systemd/tpm2-srk-public-key.pem'",
        'srk-parse': b'Failed to parse SRK public key file',
        'srk-fingerprint': b'Failed to calculate fingerprint of public key:',
        'srk-get-or-create': b'Failed to get or create SRK:',
        'srk-convert': b'Failed to convert TPM2 SRK public key to OpenSSL public key:',
        'srk-open': b'Failed to open SRK public key file',
        'srk-write': b'Failed to write SRK public key file',
        'srk-permissions': b'Failed to adjust access mode of SRK public key file',
        'srk-sync': b'Failed to sync SRK key to disk:',
        'srk-publish': b'Failed to move SRK public key file',
        'tpm-context': b'Failed to create TPM2 context:',
        'tpm-unusable': b'TPM device not usable as it does not support the required functionality',
        'tpm-driver': b'TPM TCTI driver not available.',
        'tpm-missing': b'TPM device not found.',
    }
    codes = re.findall(
        rb'Esys_[A-Za-z0-9_]{1,64}\(\) Esys Finish ErrorCode \((0x[0-9a-fA-F]{8})\)', buffer
    )
    return {
        'errors': sorted(name for name, marker in markers.items() if marker in buffer),
        'tss2_codes': sorted({code.decode().lower() for code in codes})[:16],
    }


def run(
    *arguments: str | bytes | Path,
    timeout: int = 180,
    check: bool = False,
    **kwargs: Unpack[RunOptions],
) -> str | bytes:
    """Run a platform VM fixture command and collect the output for inspection."""
    result = subprocess.run(
        arguments,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=timeout,
        check=check,
        **kwargs,
    )
    release.require(
        result.returncode == 0,
        Path(arguments[0]).name + ' failed: ' + result.stderr[-2048:].decode(errors='replace'),
    )
    return result.stdout


def stop(process: subprocess.Popen | None) -> None:
    """Stop and reap the child process, escalating to a kill when it times out."""
    if process is not None and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=15)


class StagingFaultError(release.ReleaseError):
    """Retain bounded transaction metadata without guest output or credentials."""

    def __init__(self, diagnostic: dict) -> None:
        """Retain the guest diagnostics captured when interrupting inactive-slot staging."""
        self.diagnostic = diagnostic
        super().__init__(
            'Inactive-slot interruption failed: ' + json.dumps(diagnostic, sort_keys=True)
        )


def qualification_parser(description: str) -> argparse.ArgumentParser:
    """Declare the base images, private workspace and result path of a VM qualification."""
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument('--base', type=Path, required=True)
    parser.add_argument('--initrd-base', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--result', type=Path, required=True)
    return parser


def require_matching_base(base: Path) -> int:
    """Reject a base whose branch-owned runtime files differ from this source.

    This is a synthetic-fixture preflight, not package approval or release
    admission. It prevents testing one branch with another branch's helpers.
    """
    source = PROJECT / 'mkosi/base/mkosi.extra'
    expected = {
        str(path.relative_to(source)): hashlib.sha256(path.read_bytes()).digest()
        for path in source.rglob('*')
        if path.is_file() and not path.is_symlink()
    }
    release.require(expected, 'Synthetic base overlay is empty.')
    seen = set()
    with tarfile.open(base, 'r|*') as archive:
        for item in archive:
            name = item.name.removeprefix('./')
            if name not in expected:
                continue
            release.require(
                name not in seen
                and item.isfile()
                and item.uid == item.gid == 0
                and item.size <= 16 * 1024 * 1024,
                'Synthetic base overlay is ambiguous.',
            )
            seen.add(name)
            release.require(
                hashlib.sha256(archive.extractfile(item).read()).digest() == expected[name],
                'Synthetic base differs from branch runtime files.',
            )
    release.require(seen == set(expected), 'Synthetic base omits branch runtime files.')
    return len(seen)


def qualification_workspace(args: argparse.Namespace) -> tuple[Path, Path, Path, int]:
    """Validate the base artifacts and create a private workspace for a recovery probe."""
    base, initrd = regular(args.base), regular(args.initrd_base)
    matched = require_matching_base(base)

    work = args.work
    release.require(
        work.is_absolute() and work.parent.resolve() == work.parent and not work.exists(),
        'Qualification requires a new disposable workspace.',
    )
    work.mkdir(mode=0o700)
    return base, initrd, work, matched


def install_recovery_probe(root: Path, name: str, program: str) -> None:
    """Install the fixture command as the recovery unit's only start command."""
    binary = root / 'usr/bin' / name
    binary.write_text(program)
    binary.chmod(0o755)

    unit = root / 'usr/lib/systemd/system/lanrith-recovery.service'
    original = unit.read_text()
    expected = 'ExecStart=/usr/bin/lanrith-recovery\n'
    release.require(original.count(expected) == 1, 'Synthetic recovery unit differs.')
    unit.write_text(original.replace(expected, f'ExecStart=/usr/bin/{name}\n'))


def create_test_authority(secret: Path, subject: str) -> None:
    """Generate a disposable certificate and private signing key in the fixture directory."""
    key = secret / 'test.key'
    run(
        'openssl',
        'req',
        '-x509',
        '-newkey',
        'rsa:2048',
        '-nodes',
        '-days',
        '1',
        '-subj',
        subject,
        '-keyout',
        str(key),
        '-out',
        str(secret / 'test.crt'),
    )
    key.chmod(0o600)


def write_passphrase_hash(path: Path, passphrase: bytes) -> None:
    """Write a fixture passphrase using the installed recovery console's hash format."""
    salt = os.urandom(16)
    digest = hashlib.scrypt(
        passphrase, salt=salt, n=32768, r=8, p=1, dklen=32, maxmem=64 * 1024 * 1024
    )
    path.write_text('scrypt:32768:8:1:' + salt.hex() + ':' + digest.hex() + '\n')
    path.chmod(0o600)


def recovery_configuration(
    target: str, *, root_mib: int = 6144, state_mib: int = 16384, tpm: str | None = None
) -> dict:
    """Bind the minimal profile to the synthetic disk and serial recovery console."""
    value = config.load(PROJECT / 'examples/minimal.yaml')
    value['hardware']['storage'] = {
        'root_mib': root_mib,
        'state_mib': state_mib,
        'esp_mib': 512,
        'target': target,
    }
    boot_policy = {'secure_boot': True, 'console': 'ttyS0,115200n8', 'recovery_console': 'ttyS0'}
    if tpm is not None:
        boot_policy['tpm'] = tpm
    value['hardware']['boot'] = boot_policy
    return value


def start_ssh_agent(resources: ExitStack, directory: Path) -> None:
    """Start an agent for this guest, load its key and register it for cleanup."""
    socket_path = directory / 'agent.sock'
    agent = subprocess.Popen(
        [build_tool('ssh-agent'), '-D', '-a', str(socket_path)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    resources.callback(stop, agent)

    deadline = time.monotonic() + 15
    while not socket_path.exists() and time.monotonic() < deadline:
        time.sleep(0.1)
    run(
        build_tool('ssh-add'),
        str(directory / 'ssh'),
        env={**os.environ, 'SSH_AUTH_SOCK': str(socket_path)},
    )


class StagingSequences(NamedTuple):
    """Candidate and accepted deployment sequences used in the power-cut test."""

    sequence: int
    accepted: int


def interrupt_staging(
    guest: Guest, disk: Path, sequences: StagingSequences, upload_path: str, *, timeout: float = 900
) -> dict:
    """Cut guest power only after a real inactive-slot GPT write is visible."""
    regular(disk)
    release.require(
        type(sequences.sequence) is int
        and type(sequences.accepted) is int
        and sequences.sequence > sequences.accepted > 0,
        'Fault qualification requires increasing deployment sequences.',
    )
    release.require(
        0 < timeout <= MAX_STAGING_SECONDS, 'Fault observation exceeds the normal staging budget.'
    )

    def table() -> dict:
        return json.loads(run('sfdisk', '--json', str(disk), timeout=5))['partitiontable']

    before = table()
    partitions = {part['node']: part for part in before['partitions']}
    release.require(
        len(partitions) == len(before['partitions'])
        and not any(part.get('name') == '_empty' for part in partitions.values()),
        'The fault fixture must begin with populated, unique slots.',
    )
    inactive = set()
    for role, guid in update.GUIDS.items():
        matching = [part for part in partitions.values() if part['type'].lower() == guid]
        active_label = f'l_{sequences.accepted}_{role.replace("-", "_")}'
        active = [part for part in matching if part.get('name') == active_label]
        release.require(
            len(matching) == EXPECTED_MATCHING_ENTRIES and len(active) == 1,
            'Fault fixture lacks an unambiguous accepted slot.',
        )
        inactive.update(part['node'] for part in matching if part != active[0])
    diagnostic = {
        'sequence': sequences.sequence,
        'accepted_sequence': sequences.accepted,
        'observations': 0,
        'inactive_write_observed': False,
        'power_cut': False,
    }
    started = time.monotonic()
    deadline = started + timeout
    # A normal staging command can authenticate multiple full images before
    # its first write. Use its existing budget, and inspect the disposable raw
    # disk locally so polling does not create competing SSH/PAM work in TCG.
    # Files drain both streams even if the child emits more than a pipe holds.
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
        process = subprocess.Popen(
            guest.ssh_arguments('sudo lanrith-runtime promote ' + shlex.quote(upload_path)),
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=errors,
            env=guest.environment,
        )
        try:
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    diagnostic.update(
                        reason='staging-exited-before-fault', exit_code=process.returncode
                    )
                    raise StagingFaultError(diagnostic)
                observed = table()
                diagnostic['observations'] += 1
                rows = {part['node']: part for part in observed['partitions']}
                if (
                    len(rows) != len(observed['partitions'])
                    or rows.keys() != partitions.keys()
                    or {k: v for k, v in observed.items() if k != 'partitions'}
                    != {k: v for k, v in before.items() if k != 'partitions'}
                    or any(
                        rows[node] != part
                        for node, part in partitions.items()
                        if node not in inactive
                    )
                    or any(
                        any(
                            rows[node].get(key) != partitions[node].get(key)
                            for key in ('start', 'size', 'type')
                        )
                        for node in inactive
                    )
                ):
                    diagnostic['reason'] = 'accepted-slot-or-geometry-changed'
                    raise StagingFaultError(diagnostic)
                if any(rows[node].get('name') == '_empty' for node in inactive):
                    if process.poll() is not None:
                        diagnostic.update(
                            reason='staging-exited-before-fault', exit_code=process.returncode
                        )
                        raise StagingFaultError(diagnostic)
                    diagnostic.update(
                        inactive_write_observed=True,
                        elapsed_seconds=round(time.monotonic() - started, 3),
                    )
                    guest.close()
                    diagnostic['power_cut'] = True
                    sys.stdout.write(
                        'Native VM: interrupted a real inactive-slot write; accepted GPT '
                        'unchanged.\n'
                    )
                    sys.stdout.flush()
                    return diagnostic
                time.sleep(0.1)
            diagnostic.update(
                reason='staging-deadline-without-inactive-write',
                elapsed_seconds=round(time.monotonic() - started, 3),
            )
            raise StagingFaultError(diagnostic)
        finally:
            stop(process)


def regular(path: Path) -> Path:
    """Require an absolute regular fixture file with no symbolic links in its path."""
    release.require(
        path.is_absolute() and path.is_file() and not path.is_symlink() and path.resolve() == path,
        'VM disks and firmware must be canonical regular files.',
    )
    return path


def connect(path: Path, process: subprocess.Popen) -> socket.socket:
    """Connect to the guest control socket while the emulator is running."""
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        release.require(
            process.poll() is None, 'Qualification subprocess exited before its socket was ready.'
        )
        client = socket.socket(socket.AF_UNIX)
        try:
            client.connect(str(path))
            client.settimeout(1)
        except (FileNotFoundError, ConnectionRefusedError):
            client.close()
            time.sleep(0.1)
        else:
            return client
    msg = 'Qualification socket did not become ready.'
    raise release.ReleaseError(msg)


class SerialReader:
    """Drain console output while SSH, image assembly or staging is blocked."""

    LIMIT = 4 * 1024 * 1024

    def __init__(self, stream: socket.socket) -> None:
        """Start a background reader for the guest's serial stream."""
        self.stream = stream
        self.data = b''
        self.closed = False
        self.condition = threading.Condition()
        self.stopping = threading.Event()
        self.thread = threading.Thread(target=self.receive, daemon=True)
        self.thread.start()

    def receive(self) -> None:
        """Drain console output and wake callers waiting for a prompt or disconnect."""
        while not self.stopping.is_set():
            try:
                data = self.stream.recv(65536)
            except TimeoutError:
                continue
            except OSError:
                data = b''
            with self.condition:
                if not data:
                    self.closed = True
                    self.condition.notify_all()
                    return
                self.data = (self.data + data)[-self.LIMIT :]
                self.condition.notify_all()

    def close(self) -> None:
        """Stop the console reader and notify callers that the stream has closed."""
        self.stopping.set()
        with suppress(OSError):
            self.stream.shutdown(socket.SHUT_RDWR)
        self.thread.join(timeout=5)
        self.stream.close()
        release.require(not self.thread.is_alive(), 'Qualification console reader did not stop.')
        with self.condition:
            self.closed = True
            self.data = b''


def _console_flags(buffer: bytes) -> dict[str, bool]:
    folded = buffer.lower()
    flags = {
        name: marker.lower() in folded
        for name, marker in (
            ('secure-boot-rejection', b'Security Violation'),
            ('kernel-started', b'Linux version'),
            ('emergency-mode', b'emergency mode'),
            ('recovery-prompt', b'Offline recovery key: '),
            ('bootloader-menu', b'Linux Boot Manager'),
            ('kernel-panic', b'Kernel panic'),
            ('guest-reboot', b'Rebooting'),
            ('guest-shutdown', b'systemd-shutdown'),
            ('pid1-freeze', b'Freezing execution'),
        )
    }
    for category in (
        'no-hostkey',
        'hostkey-load',
        'permission',
        'operation',
        'bad-config',
        'privsep',
        'missing-file',
        'status-203',
        'status-226',
        'namespace',
        'status-255',
        'core-dump',
        'upload-path',
        'hostkey-path',
        'sshd-path',
        'sshd-runtime-path',
        'config-path',
        'sshd-session',
        'library',
        'fatal',
        'sandbox',
        'seccomp',
        'chroot',
        'rexec',
        'exec-error',
        'error',
        'failed',
        'closed',
        'signal',
        'not-found',
        'exit',
        'refused',
        'bad',
        'uids',
        'key-exchange',
        'maxstartups',
        'broken-pipe',
        'invalid',
        'connection',
        'preauth',
        'ssh-auth',
        'signal-31',
        'signal-11',
        'signal-6',
        'signal-4',
        'signal-9',
        'bad-syscall',
        'sigsys',
        'monitor',
        'authenticated',
        'killed',
        'recv-error',
    ):
        flags['qa-ssh-' + category] = ('LANRITH_QA_SSH_' + category).encode().lower() in folded
    return flags


def _fixed_error_literals(buffer: bytes) -> set[str]:
    literals = set()
    for message in (
        'Factory installation failed closed.',
        'Runtime operation failed.',
        'Automatic fallback unavailable; holding for recovery.',
        'Entering emergency mode. Boot verified signed recovery media.',
        'This image has no bound previous release.',
        'The signed recovery policy is unqualified for fallback.',
        'Automatic fallback verification failed.',
        'Automatic fallback was already attempted during this boot.',
        'A one-shot boot choice is already pending.',
    ):
        if message.encode() in buffer:
            literals.add(message)
    for executable in (
        'bootctl',
        'cryptsetup',
        'dd',
        'dmsetup',
        'findmnt',
        'ip',
        'lsblk',
        'mount',
        'sfdisk',
        'sync',
        'systemctl',
        'systemd-repart',
        'systemd-sysupdate',
        'udevadm',
        'umount',
    ):
        for prefix in ('Update command failed: ', 'Update command could not start: '):
            message = prefix + executable
            if message.encode() in buffer:
                literals.add(message)
    return literals


def _contract_error_literals(buffer: bytes) -> set[str]:
    literals = set()
    for module in (
        'lanrith/runtime/factory/installer.py',
        'lanrith/runtime/factory/boot_default.py',
        'lanrith/runtime/factory/wizard.py',
        'lanrith/runtime/factory/payload.py',
        'lanrith/runtime/update/update.py',
        'lanrith/runtime/boot/trial.py',
        'lanrith/runtime/update/slot_evidence.py',
        'lanrith/runtime/update/staging.py',
        'lanrith/runtime/update/state_contract.py',
        'lanrith/contracts/release/partitions.py',
        'lanrith/contracts/release/release.py',
        'lanrith/build/release/signing.py',
        'lanrith/runtime/update/operations.py',
        'lanrith/runtime/update/steady_recovery.py',
        'tests/support/legacy/early_failure.py',
        'lanrith/contracts/release/fallback.py',
        'lanrith/runtime/update/repair.py',
    ):
        tree = ast.parse((PROJECT / module).read_text())
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and len(node.args) > 1
                and (
                    (isinstance(node.func, ast.Name) and node.func.id == 'require')
                    or (
                        isinstance(node.func, ast.Attribute)
                        and node.func.attr == 'require'
                        and isinstance(node.func.value, ast.Name)
                        and node.func.value.id == 'release'
                    )
                )
            ):
                message = node.args[1]
                if (
                    isinstance(message, ast.Constant)
                    and isinstance(message.value, str)
                    and message.value.encode() in buffer
                ):
                    literals.add(message.value)
    return literals


def _error_location(modules: bytes) -> bytes:
    return rb'(?:unknown|(?:' + modules + rb')\.py:[A-Za-z_][A-Za-z0-9_]{0,63}:[0-9]{1,6})'


_DIAGNOSTIC_PATTERNS = (
    (
        rb'Automatic fallback diagnostic: (?:verification|os|value|key|'
        rb'subprocess|other) ' + _error_location(rb'early_failure|repair|update|release|factory')
    ),
    (
        rb'Synthetic device backup diagnostic: (?:binding|credential|'
        rb'wrong-image|wrong-key|publish|verify) (?:release|os|other) '
        + _error_location(
            rb'recovery_backup_device|recovery_backup_preflight|'
            rb'recovery_backup_files|recovery_backup_verity|recovery_backup_auth|'
            rb'recovery_restore_layout|recovery_inputs|factory|update'
        )
        + (rb'(?: errno=[0-9]{1,4})?')
    ),
    (
        rb'Synthetic offline restore diagnostic: (?:binding|credential|'
        rb'wrong-key|restore) (?:release|os|other) '
        + _error_location(
            rb'recovery_restore|recovery_restore_target|'
            rb'recovery_restore_transaction|recovery_restore_layout|'
            rb'recovery_backup_preflight|recovery_backup_files|'
            rb'recovery_backup_verity|recovery_backup_auth|recovery_inputs|'
            rb'factory|update'
        )
        + (rb' errno=[0-9]{1,4}')
    ),
    (
        rb'Synthetic target claim stage: (?:entry|import-failed|binding|'
        rb'readonly|gate|claim)'
    ),
    (
        rb'Synthetic target claim diagnostic: (?:binding|readonly|gate|claim) '
        rb'(?:release|os|other) '
        + _error_location(
            rb'recovery_restore_target|recovery_restore_transaction|'
            rb'recovery_inputs|recovery_backup_preflight|factory|update'
        )
        + (rb' errno=[0-9]{1,4}')
    ),
    (rb'Synthetic target readonly observation: disk=[01] partition=[01]'),
    (
        rb'Synthetic serial selection diagnostic: (?:release|os|other) '
        + _error_location(
            rb'recovery_select|early_failure|recovery_inputs|repair|factory|'
            rb'update|release'
        )
        + (
            rb' errno=[0-9]{1,4}(?: command=(?:unknown|bootctl|cryptsetup|dd|'
            rb'dmsetup|findmnt|lsblk|mount|sfdisk|sync|systemctl|udevadm|umount))'
            rb'?'
        )
    ),
    (rb'Synthetic fsverity errno: [0-9]{1,4}'),
)


def _failed_console_units(buffer: bytes) -> set[str]:
    clean = re.sub(rb'\x1b\[[0-9;?]*[ -/]*[@-~]', b'', buffer)
    units = set()
    for line in clean.splitlines():
        if b'fail' in line.lower() or b'timed out' in line.lower():
            units.update(
                match.decode()
                for match in re.findall(
                    rb'[A-Za-z0-9_@.\\-]+\.(?:service|mount|target|device|socket)', line
                )
            )
    return units


class GuestHardware(NamedTuple):
    """Firmware, virtual disks and TPM configuration for a disposable guest."""

    medium: Path | None = None
    tpm: bool = True
    hotplug_port: bool = False
    disk_readonly: bool = False
    extra_disk: Path | None = None
    extra_disk_readonly: bool = False
    secure_boot: bool = True
    backup_disk: Path | None = None
    backup_disk_readonly: bool = True


_GUEST_HARDWARE_DEFAULTS = GuestHardware()


def _record_unit_properties(
    properties: subprocess.CompletedProcess, services: list, report: dict
) -> None:
    results = {
        'success',
        'resources',
        'timeout',
        'exit-code',
        'signal',
        'core-dump',
        'watchdog',
        'start-limit-hit',
        'protocol',
        'exec-condition',
        'oom-kill',
    }
    for block in properties.stdout.decode(errors='replace').strip().split('\n\n'):
        fields = {}
        for line in block.splitlines():
            key, separator, value = line.partition('=')
            if not separator or key in fields:
                fields = {}
                break
            fields[key] = value
        if (
            set(fields) != {'Id', 'Result', 'ExecMainCode', 'ExecMainStatus', 'StatusErrno'}
            or fields['Id'] not in services
            or fields['Result'] not in results
        ):
            continue
        numeric = {key: fields[key] for key in ('ExecMainCode', 'ExecMainStatus', 'StatusErrno')}
        if any(
            not re.fullmatch(r'[0-9]{1,5}', value) or int(value) > MAX_PROPERTY_VALUE
            for value in numeric.values()
        ):
            continue
        report['unit_status'][fields['Id']] = {
            'Result': fields['Result'],
            **{key: int(value) for key, value in numeric.items()},
        }


class Guest:
    """Manage the disposable UEFI guest, its serial console and its SSH connection."""

    def __init__(
        self,
        work: Path,
        secret: Path,
        disk: Path,
        *,
        hardware: GuestHardware = _GUEST_HARDWARE_DEFAULTS,
    ) -> None:
        """Configure the guest's disks, test credentials and emulated hardware."""
        self.work, self.secret = work, secret
        self.state_passphrase = secrets.token_hex(24)
        self.process = self.tpm = self.serial = self.qmp = None
        self.console = None
        self.buffer = b''
        self.last_diagnostic = None
        self.service_state = None
        self.qmp_events = []
        self.observed_diagnostics = {}
        self.environment = {
            key: value
            for key, value in os.environ.items()
            if key not in ('SSH_AUTH_SOCK', 'SSH_AGENT_PID')
        }
        self.environment['SSH_AUTH_SOCK'] = str(secret / 'agent.sock')
        work.mkdir(mode=0o700)
        self.firmware = regular(Path('/usr/share/OVMF/OVMF_CODE_4M.secboot.fd'))
        variables = regular(Path('/usr/share/OVMF/OVMF_VARS_4M.fd'))
        firmware = [
            'virt-fw-vars',
            '--input',
            str(variables),
            '--output',
            str(work / 'vars.fd'),
            '--enroll-cert',
            str(secret / 'test.crt'),
            '--add-db',
            OWNER,
            str(secret / 'test.crt'),
            '--add-mok',
            OWNER,
            str(secret / 'test.crt'),
        ]
        firmware += (
            ['--secure-boot']
            if hardware.secure_boot
            else ['--set-false', 'SecureBootEnable', '--set-fallback-no-reboot']
        )
        run(*firmware)
        self.disk, self.medium, self.tpm_enabled = (
            regular(disk),
            regular(hardware.medium) if hardware.medium else None,
            hardware.tpm,
        )
        self.hotplug_port = hardware.hotplug_port
        self.disk_readonly = hardware.disk_readonly
        self.secure_boot = hardware.secure_boot
        self.extra_disk = regular(hardware.extra_disk) if hardware.extra_disk else None
        self.extra_disk_readonly = hardware.extra_disk_readonly
        self.backup_disk = regular(hardware.backup_disk) if hardware.backup_disk else None
        self.backup_disk_readonly = hardware.backup_disk_readonly

    @property
    def buffer(self) -> bytes:
        """Return the console bytes currently retained by the reader."""
        if self.console is None:
            return b''
        with self.console.condition:
            return self.console.data

    @buffer.setter
    def buffer(self, data: bytes) -> None:
        if self.console is not None:
            with self.console.condition:
                self.console.data = data

    def start(self) -> None:
        """Start the emulator and establish its serial and QMP control connections."""
        release.require(
            self.process is None or self.process.poll() is not None, 'Guest is already running.'
        )
        self.qmp_events = []
        self.observed_diagnostics = {}
        self.service_state = None
        for name in ('qmp.sock', 'serial.sock', 'tpm.sock'):
            (self.work / name).unlink(missing_ok=True)
        arguments = [
            'qemu-system-x86_64',
            '-machine',
            'q35,smm=on,accel=kvm:tcg',
            '-cpu',
            'max',
            '-smp',
            '2',
            '-m',
            '4096',
            '-nodefaults',
            '-display',
            'none',
            '-global',
            'driver=cfi.pflash01,property=secure,value=on',
            '-drive',
            'if=pflash,format=raw,unit=0,readonly=on,file=' + str(self.firmware),
            '-drive',
            'if=pflash,format=raw,unit=1,file=' + str(self.work / 'vars.fd'),
            '-drive',
            'if=none,id=installed,format=raw,file='
            + str(self.disk)
            + (',readonly=on' if self.disk_readonly else ''),
            '-device',
            'virtio-blk-pci,drive=installed,serial=lanrith-qa-disk,bootindex=2',
            '-chardev',
            'socket,id=serial,path=' + str(self.work / 'serial.sock') + ',server=on,wait=off',
            '-serial',
            'chardev:serial',
            '-qmp',
            'unix:' + str(self.work / 'qmp.sock') + ',server=on,wait=off',
            '-S',
        ]
        if self.secure_boot:
            arguments.append('-no-reboot')
        if self.hotplug_port:
            arguments += ['-device', 'pcie-root-port,id=lanrith-hotplug-port,chassis=1']
        if self.extra_disk:
            arguments += [
                '-drive',
                'if=none,id=recovery-target,format=raw,file='
                + str(self.extra_disk)
                + (',readonly=on' if self.extra_disk_readonly else ''),
                '-device',
                'virtio-blk-pci,drive=recovery-target,serial=lanrith-state-test,bootindex=3',
            ]
        if self.backup_disk:
            arguments += [
                '-drive',
                'if=none,id=backup-target,format=raw,file='
                + str(self.backup_disk)
                + (',readonly=on' if self.backup_disk_readonly else ''),
                '-device',
                'virtio-blk-pci,drive=backup-target,serial=lanrith-backup-test,bootindex=4',
            ]
        if self.medium:
            arguments += [
                '-device',
                'qemu-xhci',
                '-drive',
                'if=none,id=medium,format=raw,file=' + str(self.medium),
                '-device',
                'usb-storage,drive=medium,serial=lanrith-test-medium,bootindex=1',
            ]
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            self.port = listener.getsockname()[1]
        # Restricted Slirp and loopback forwarding only: no bridge, tap, host
        # device, physical NIC, or connection to another network.
        arguments += [
            '-netdev',
            'user,id=wan,restrict=on',
            '-device',
            'virtio-net-pci,netdev=wan,mac=02:00:00:00:01:01',
            '-netdev',
            'user,id=lan,restrict=on,net=192.168.10.0/24,host=192.168.10.2,'
            'hostfwd=tcp:127.0.0.1:' + str(self.port) + '-192.168.10.1:22',
            '-device',
            'virtio-net-pci,netdev=lan,mac=02:00:00:00:01:02',
        ]
        if self.tpm_enabled:
            state = self.work / 'tpm-state'
            state.mkdir(mode=0o700, exist_ok=True)
            self.tpm = subprocess.Popen(
                [
                    build_tool('swtpm'),
                    'socket',
                    '--tpm2',
                    '--tpmstate',
                    'dir=' + str(state) + ',mode=0600',
                    '--ctrl',
                    'type=unixio,path=' + str(self.work / 'tpm.sock') + ',mode=0600',
                    '--flags',
                    'not-need-init',
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            deadline = time.monotonic() + 30
            while not (self.work / 'tpm.sock').exists() and time.monotonic() < deadline:
                release.require(self.tpm.poll() is None, 'Disposable TPM failed to start.')
                time.sleep(0.1)
            arguments += [
                '-chardev',
                'socket,id=chrtpm,path=' + str(self.work / 'tpm.sock'),
                '-tpmdev',
                'emulator,id=tpm0,chardev=chrtpm',
                '-device',
                'tpm-tis,tpmdev=tpm0',
            ]
        with (self.work / 'qemu.stderr').open('ab') as errors:
            self.process = subprocess.Popen(
                arguments, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=errors
            )
        self.serial, self.qmp = (
            connect(self.work / 'serial.sock', self.process),
            connect(self.work / 'qmp.sock', self.process),
        )
        self.console = SerialReader(self.serial)
        self.qmp.recv(65536)
        self.control('qmp_capabilities')
        self.control('cont')

    def control(self, command: str, arguments: dict | None = None) -> None:
        """Send a QMP command and wait for its corresponding response."""
        request = {'execute': command}
        if arguments is not None:
            request['arguments'] = arguments
        self.qmp.sendall(json.dumps(request).encode() + b'\n')
        data, deadline = b'', time.monotonic() + 15
        while time.monotonic() < deadline:
            try:
                data += self.qmp.recv(65536)
            except TimeoutError:
                continue
            for line in data.splitlines():
                value = json.loads(line)
                release.require('error' not in value, 'QEMU rejected a qualification command.')
                if 'return' in value:
                    return
        msg = 'QEMU control response timed out.'
        raise release.ReleaseError(msg)

    def expect(self, pattern: bytes, answer: str | None = None, timeout: int = 600) -> None:
        """Wait for a serial prompt and optionally send the requested answer."""
        self.expect_any([pattern], timeout=timeout)
        if answer is not None:
            self.serial.sendall(answer.encode() + b'\r')

    def verify_disposable_copy(self, timeout: int = 600, *, manual: bool = False) -> None:
        """Verify that the offline recovery prompt concerns the disposable disk copy."""
        # The generated key and prompt can arrive in different serial reads. Only this
        # private fixture consumes both; diagnostics never receive captured key text.
        prompt = b'I saved the key'
        failures = (
            b'Private provisioning failed',
            b'Installation stopped',
            b'Installation interrupted',
        )
        with self.console.condition:
            self.console.condition.wait_for(
                lambda: (
                    prompt in self.console.data
                    or any(failure in self.console.data for failure in failures)
                    or self.console.closed
                ),
                timeout=timeout,
            )
            before, found, after = self.console.data.partition(prompt)
            matches = set(
                re.findall(rb'(?:[cbdefghijklnrtuv]{8}-){7}[cbdefghijklnrtuv]{8}', before)
            )
            release.require(
                found and len(matches) == 1, 'Disposable recovery copy could not be verified.'
            )
            copy = bytearray(matches.pop())
            self.console.data = after
        try:
            self.serial.sendall(b'\r')
            if manual:
                self.state_passphrase = copy.decode('ascii')
            if getattr(self, 'retain_recovery_copy', False):
                self.recovery_key = copy.copy()
        finally:
            copy[:] = bytes(len(copy))

    def expect_any(self, patterns: Sequence[bytes], timeout: int = 600) -> int:
        """Wait for any listed serial pattern and return the index of the match."""
        deadline = time.monotonic() + timeout
        expressions = [re.compile(pattern, re.IGNORECASE) for pattern in patterns]
        while time.monotonic() < deadline:
            with self.console.condition:
                for index, expression in enumerate(expressions):
                    match = expression.search(self.console.data)
                    if match:
                        self.last_diagnostic = self.diagnostic()
                        self.console.data = self.console.data[match.end() :]
                        return index
                release.require(
                    self.process.poll() is None, 'Guest stopped before the expected console event.'
                )
                release.require(
                    not self.console.closed, 'Guest console closed before the expected event.'
                )
                self.console.condition.wait(timeout=min(1, max(0, deadline - time.monotonic())))
        raise release.ReleaseError('Guest console event timed out: ' + self.diagnostic())

    def _collect_qmp_events(self) -> None:
        if self.qmp and self.qmp.fileno() >= 0:
            while select.select([self.qmp], [], [], 0)[0]:
                data = self.qmp.recv(65536)
                if not data:
                    break
                for line in data.splitlines():
                    try:
                        event = json.loads(line)
                    except (ValueError, UnicodeError):
                        continue
                    if event.get('event') in ('SHUTDOWN', 'RESET', 'STOP', 'GUEST_PANICKED'):
                        reason = event.get('data', {}).get('reason', '')
                        self.qmp_events.append(
                            {
                                'event': event['event'],
                                'reason': reason
                                if re.fullmatch(r'[a-z-]{0,64}', reason)
                                else 'unknown',
                            }
                        )

    def diagnostic(self) -> str:
        """Collect bounded console and service diagnostics for the failed guest."""
        # Emit only fixed public error literals and identifiers, never console
        # lines: the buffer can contain a disposable recovery key.
        buffer = self.buffer
        flags = _console_flags(buffer)
        self._collect_qmp_events()

        literals = _fixed_error_literals(buffer) | _contract_error_literals(buffer)
        for pattern in _DIAGNOSTIC_PATTERNS:
            literals.update(match.decode() for match in re.findall(pattern, buffer))
        units = _failed_console_units(buffer)

        # Prompts consume the raw buffer, including initrd messages preceding
        # recovery enrollment. Keep only bounded, public diagnostic categories
        # across those prompts so a later failure retains its original cause.
        previous = self.observed_diagnostics
        flags = {
            name: present or previous.get('flags', {}).get(name, False)
            for name, present in flags.items()
        }
        literals.update(previous.get('literal_errors', []))
        units.update(previous.get('failed_units', []))
        tpm = tpm_diagnostic(buffer)
        for field in tpm:
            tpm[field] = sorted(set(tpm[field]) | set(previous.get('tpm', {}).get(field, [])))[:16]
        self.observed_diagnostics = {
            'flags': flags,
            'literal_errors': sorted(literals)[:32],
            'failed_units': sorted(units)[:32],
            'tpm': tpm,
        }
        return json.dumps(
            {
                'flags': flags,
                'qmp_events': self.qmp_events[-16:],
                'literal_errors': sorted(literals)[:32],
                'service_state': getattr(self, 'service_state', None),
                'tpm': tpm,
                'failed_units': sorted(units)[:32],
                'console_sha256': hashlib.sha256(buffer).hexdigest(),
            },
            sort_keys=True,
        )

    def service_diagnostic(self) -> dict:
        """Keep complete public unit identifiers, never SSH stderr or journal text."""
        try:
            result = self.ssh(
                'systemctl list-units --failed --all --full --plain --no-legend --no-pager',
                success=False,
                timeout=10,
                agent=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return {'query_succeeded': False, 'failed_units': []}
        names = set()
        if result.returncode == 0 and len(result.stdout) <= MAX_DIAGNOSTIC_BYTES:
            for line in result.stdout.decode(errors='replace').splitlines():
                fields = line.split()
                if fields and re.fullmatch(
                    r'[A-Za-z0-9_@.\\-]+\.(?:service|mount|target|device|socket)', fields[0]
                ):
                    names.add(fields[0])
        report = {'query_succeeded': result.returncode == 0, 'failed_units': sorted(names)[:32]}
        services = [name for name in report['failed_units'] if name.endswith('.service')]
        if not services:
            return report
        # These properties are readable without elevation. Never retain free-form
        # status text, command lines, SSH stderr or journal messages in CI evidence.
        report['unit_status'] = {}
        try:
            properties = self.ssh(
                'systemctl show --property=Id,Result,ExecMainCode,ExecMainStatus,StatusErrno -- '
                + ' '.join(shlex.quote(name) for name in services),
                success=False,
                timeout=10,
                agent=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return report
        if properties.returncode != 0 or len(properties.stdout) > MAX_DIAGNOSTIC_BYTES:
            return report
        _record_unit_properties(properties, services, report)
        return report

    def ssh_arguments(self, command: str, *, agent: bool = True, user: str = 'admin') -> list:
        """Build the SSH argument vector for the selected user and agent forwarding policy."""
        return (
            ['ssh', '-F', '/dev/null']
            + (['-A'] if agent else [])
            + [
                '-i',
                str(self.secret / 'ssh'),
                '-o',
                'IdentitiesOnly=yes',
                '-o',
                'BatchMode=yes',
                '-o',
                'ConnectTimeout=5',
                '-o',
                'StrictHostKeyChecking=accept-new',
                '-o',
                'HostKeyAlias=lanrith-qualification',
                '-o',
                'UserKnownHostsFile=' + str(self.work / 'known-hosts'),
                '-p',
                str(self.port),
                user + '@127.0.0.1',
                command,
            ]
        )

    def wait_shutdown(self, timeout: int = 180) -> None:
        """Wait for the emulator to exit before the shutdown deadline."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and self.process.poll() is None:
            time.sleep(0.1)
        release.require(
            self.process.poll() is not None, 'Guest did not power off: ' + self.diagnostic()
        )

    def poweroff(self) -> None:
        """Request a guest shutdown and release the emulator resources."""
        request = self.ssh('sudo systemctl poweroff --no-block', success=False)
        release.require(
            request.returncode in (0, 255), 'Guest refused the orderly shutdown request.'
        )
        self.wait_shutdown()
        self.close()

    def ssh(
        self,
        command: str,
        *,
        success: bool = True,
        timeout: int = 180,
        agent: bool = True,
        user: str = 'admin',
    ) -> subprocess.CompletedProcess:
        """Run the requested command over the fixture's SSH connection."""
        result = subprocess.run(
            self.ssh_arguments(command, agent=agent, user=user),
            check=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env=self.environment,
            timeout=timeout,
        )
        if success:
            release.require(
                result.returncode == 0,
                'Guest SSH operation failed: ' + result.stderr[-2048:].decode(errors='replace'),
            )
        return result

    def ready(self, *, healthy: bool = True, root_access: bool = True) -> None:
        """Wait for guest SSH readiness and check the requested health and access conditions."""
        deadline = time.monotonic() + 600
        while time.monotonic() < deadline:
            release.require(
                self.process.poll() is None,
                'Guest exited before SSH became ready (status '
                + str(self.process.returncode)
                + '): '
                + self.diagnostic(),
            )
            release.require(
                not re.search(
                    rb'(?:You are in|Entering) emergency mode', self.buffer, re.IGNORECASE
                ),
                'Installed boot entered emergency mode: ' + self.diagnostic(),
            )
            if not root_access and b'LANRITH_QA_SSH_' in self.buffer:
                raise release.ReleaseError(
                    'Synthetic SSH diagnostic reported a failure: ' + self.diagnostic()
                )
            command = (
                (
                    'sudo sh -c '
                    + shlex.quote(
                        'test -s /run/lanrith/boot.json && lanrith-runtime health >/dev/null'
                    )
                    if healthy
                    else 'sudo id -u'
                )
                if root_access
                else (
                    "lanrith-image status | python3 -c 'import json,sys; "
                    'assert isinstance(json.load(sys.stdin).get("accepted"), dict)\''
                    if healthy
                    else 'id -u'
                )
            )
            try:
                if (
                    self.ssh(
                        command,
                        success=False,
                        timeout=min(120, max(1, deadline - time.monotonic())),
                    ).returncode
                    == 0
                ):
                    return
            except subprocess.TimeoutExpired:
                # A first boot can finish recovery enrollment before sshd and
                # PAM are ready. Retry within the overall bounded boot window.
                pass
            time.sleep(2)
        self.service_state = self.service_diagnostic()
        raise release.ReleaseError(
            'Guest did not pass its native health check over SSH: ' + self.diagnostic()
        )

    def close(self) -> None:
        """Stop the guest and its TPM emulator and release their open connections."""
        stop(self.process)
        self.process = None
        if self.console:
            self.console.close()
        for client in (self.serial, self.qmp):
            if client:
                client.close()
        stop(self.tpm)
        self.tpm = None
        self.buffer = b''


@dataclass(frozen=True)
class ImageBuild:
    """Configuration, base images and private workspace for a VM image build."""

    configuration: dict
    base: Path
    initrd: Path | None
    workspace: Path
    signing_directory: Path


def image(inputs: ImageBuild, sequence: int, *, failed_oneshot: bool = False) -> tuple:
    """Assemble and verify the signed guest image for the selected deployment sequence."""
    assembly = inputs.workspace / ('image-' + str(sequence))
    identity = build.assembly(
        inputs.configuration,
        inputs.base,
        assembly,
        version='0.1.0',
        sequence=sequence,
        certificate=inputs.signing_directory / 'test.crt',
        private_key=inputs.signing_directory / 'test.key',
        serial_hash=inputs.signing_directory / 'serial.hash'
        if inputs.configuration['administration'].get('serial', {}).get('enabled')
        else None,
        initrd_base=inputs.initrd,
    )
    # Synthetic VM images only: retain TPM setup errors on the already private
    # serial stream, including when the profile deliberately has no root access.
    # diagnostic() publishes fixed categories and numeric codes, never raw text.
    diagnostic = (
        assembly
        / 'mkosi.extra/etc/systemd/system/systemd-tpm2-setup.service.d/90-qualification.conf'
    )
    diagnostic.parent.mkdir(parents=True, exist_ok=True)
    diagnostic.write_text(
        '[Service]\nEnvironment=SYSTEMD_LOG_TARGET=console\n'
        'StandardOutput=journal+console\nStandardError=inherit\n'
    )
    if failed_oneshot:
        units = assembly / 'mkosi.extra/etc/systemd/system'
        name = 'lanrith-qualification-failed.service'
        (units / name).write_text(
            '[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/bin/false\n'
        )
        gate = units / 'lanrith-health.service.d/90-failed-qualification.conf'
        gate.parent.mkdir(parents=True, exist_ok=True)
        gate.write_text(f'[Unit]\nRequisite={name}\nAfter={name}\n')
        wants = units / 'multi-user.target.wants'
        wants.mkdir(exist_ok=True)
        (wants / name).symlink_to('../' + name)
    build.run(assembly)
    update = inputs.workspace / ('update-' + str(sequence))
    build.update_payload(assembly, identity, update)
    sign(update, inputs.signing_directory / 'test.key')
    release.verify(
        update,
        inputs.signing_directory / 'test.crt',
        policy=release.ReleasePolicy(purpose='update', image_id='lanrith'),
    )
    return assembly, identity, update


def _confirm_factory_wizard(guest: Guest, *, manual: bool = False) -> None:
    if manual:
        guest.expect(rb'Enter the release passphrase', 'incorrect disposable passphrase')
        guest.expect(rb'Could not unlock this installer', '')
        release.require(guest.disk.stat().st_blocks == 0, 'Unlock failure wrote the test disk.')
        guest.expect(
            rb'Enter the release passphrase', (guest.secret / 'factory.passphrase').read_text()
        )
    guest.expect(rb'All configured network ports matched', '')
    guest.expect(rb'Select the disk to erase', '')
    # The review screen defaults to Back. Verify it returns to the menu.
    guest.expect(rb'Erase and install', '')
    guest.expect(rb'Select the disk to erase', '')
    guest.expect(rb'Erase and install')
    release.require(guest.disk.stat().st_blocks == 0, 'Backing out of review wrote the test disk.')
    guest.serial.sendall(b'\t\r')


def install_factory_guest(guest: Guest) -> None:
    """Install the signed factory medium on the disposable VM disk and detach it."""
    guest.start()
    _confirm_factory_wizard(guest)
    guest.verify_disposable_copy()
    guest.expect(rb'Installation read-back passed')
    guest.wait_shutdown()
    guest.close()
    guest.medium = None


def factory_medium(assembly: Path, identity: dict, update: Path, work: Path, secret: Path) -> Path:
    """Create and verify the disposable factory media from the assembled image."""
    output = work / 'factory'
    phrase = secret / 'factory.passphrase'
    manifest = build.factory_payload(
        assembly,
        identity,
        update,
        output,
        export=build.FactoryExport(password=phrase.read_text() if phrase.exists() else None),
    )
    sign(output, secret / 'test.key')
    release.verify(
        output,
        secret / 'test.crt',
        policy=release.ReleasePolicy(purpose='factory', image_id='lanrith'),
    )
    return output / next(
        item['name'] for item in manifest['artifacts'] if item['role'] == 'provisioner'
    )


def upload(guest: Guest, directory: Path, *, operator: bool = False) -> str:
    """Transfer the signed update directory into the guest's upload staging area."""
    name = release.file_record(directory / 'release.json')['sha256'] if operator else directory.name
    target = '/var/tmp/lanrith-update/' + name
    guest.ssh('mkdir -m 0700 ' + shlex.quote(target))
    with tempfile.TemporaryFile() as stream:
        with tarfile.open(fileobj=stream, mode='w') as archive:
            for path in sorted(directory.iterdir()):
                archive.add(path, arcname=path.name, recursive=False)
        stream.seek(0)
        result = subprocess.run(
            guest.ssh_arguments('tar -xf - -C ' + shlex.quote(target), agent=False),
            check=False,
            stdin=stream,
            capture_output=True,
            env=guest.environment,
            timeout=600,
        )
        release.require(result.returncode == 0, 'Qualification upload failed.')
    return target


SEED_KEA_LEASE = (
    "printf 'address,hwaddr,client_id,valid_lifetime,expire,subnet_id,"
    'fqdn_fwd,fqdn_rev,hostname,state,user_context\\n'
    "192.168.10.123,02:00:00:00:02:01,,3600,4102444800,1,0,0,synthetic,0,\\n'"
    ' > /var/lib/kea/kea-leases4.csv'
)


def _lease_fingerprint(paths: tuple[Path, ...]) -> list:
    result = []
    for item in paths:
        if item.is_symlink():
            msg = 'Lease snapshot contains a linked file.'
            raise ValueError(msg)
        try:
            info = item.stat()
        except FileNotFoundError:
            continue
        result.append((item.name, info.st_ino, info.st_size, info.st_mtime_ns))
    return result


def _read_lease_rows(item: Path, required: set, numeric: tuple, leases: dict) -> None:
    with item.open(newline='') as stream:
        rows = csv.DictReader(stream)
        fields = rows.fieldnames or []
        if (
            len(fields) != len(set(fields))
            or not required <= set(fields)
            or set(fields) - required - {'pool_id'}
        ):
            msg = 'Lease snapshot has an unsupported CSV header.'
            raise ValueError(msg)
        for row in rows:
            if None in row or any(value is None for value in row.values()):
                msg = 'Lease snapshot has an incomplete row.'
                raise ValueError(msg)
            row.setdefault('pool_id', '0')
            row['address'] = str(ipaddress.IPv4Address(row['address']))
            for field in numeric:
                number = int(row[field])
                if not 0 <= number <= 2**32 - 1:
                    msg = 'Lease snapshot has an invalid numeric field.'
                    raise ValueError(msg)
                row[field] = str(number)
            if row['valid_lifetime'] == '0':
                leases.pop(row['address'], None)
            else:
                leases[row['address']] = row


def lease_snapshot(filename: Path) -> dict:
    """Read logical IPv4 leases in Kea's completed/previous/input/current order."""
    path = Path(filename)
    completed, previous, pending = [
        Path(str(path) + suffix) for suffix in ('.completed', '.2', '.1')
    ]
    paths = (completed, previous, pending, path)
    required = {
        'address',
        'hwaddr',
        'client_id',
        'valid_lifetime',
        'expire',
        'subnet_id',
        'fqdn_fwd',
        'fqdn_rev',
        'hostname',
        'state',
        'user_context',
    }
    numeric = ('valid_lifetime', 'expire', 'subnet_id', 'fqdn_fwd', 'fqdn_rev', 'state', 'pool_id')

    # Cleanup atomically rotates these files. Compare only a stable generation.
    for _attempt in range(20):
        before = _lease_fingerprint(paths)
        leases = {}
        selected = [completed] if completed.exists() else [previous, pending]
        try:
            for item in [*selected, path]:
                if item != path and not item.exists():
                    continue
                _read_lease_rows(item, required, numeric, leases)
        except FileNotFoundError:
            pass
        else:
            if before == _lease_fingerprint(paths):
                return leases
        time.sleep(0.1)
    msg = 'Lease files did not stabilize for persistence verification.'
    raise ValueError(msg)


STATE = (
    """set -eu
test "$(cat /etc/machine-id)" = 0123456789abcdef0123456789abcdef
test "$(findmnt -n -o FSTYPE /)" = erofs
findmnt -n -o OPTIONS / | tr , '\\n' | grep -qx ro
cryptsetup status "$(findmnt -n -o SOURCE /var)" | grep -q 'type:.*LUKS2'
for option in nodev nosuid noexec; do
  findmnt -n -o OPTIONS /var | tr , '\n' | grep -qx "$option"
done
sha256sum /var/lib/lanrith/ssh-host-keys/ssh_host_ed25519_key.pub \
  /var/lib/lanrith/qualification-state/credentials /var/lib/lanrith/qualification-state/enrollment
"""
    "python3 - <<'PY'\n"
    'import csv\nimport ipaddress\nimport time\nfrom pathlib import Path\n'
    + inspect.getsource(_lease_fingerprint)
    + inspect.getsource(_read_lease_rows)
    + inspect.getsource(lease_snapshot)
    + """
import json
leases = lease_snapshot('/var/lib/kea/kea-leases4.csv')
print(json.dumps(leases, sort_keys=True, separators=(',', ':')))
PY
dir=/var/log/journal/$(cat /etc/machine-id)
first_boot=$(cat /var/lib/lanrith/qualification-state/journal-boot)
journalctl --directory="$dir" --quiet --no-pager "_BOOT_ID=$first_boot" -t lanrith-qualification |
  grep -q synthetic-persistent-state
"""
)


class _SSHOptions(TypedDict, total=False):
    success: bool
    timeout: int
    agent: bool
    user: str


def root(
    guest: Guest, script: str, **options: Unpack[_SSHOptions]
) -> subprocess.CompletedProcess[bytes]:
    """Run a quoted shell command as root inside the disposable guest."""
    return guest.ssh('sudo sh -c ' + shlex.quote(script), **options)


UNPRIVILEGED_PROBE = """set -eu
deny() {
    if "$@" >/dev/null 2>&1; then
        exit 77
    fi
}
test "$(id -u)" -ne 0
awk '$1 == "CapEff:" && $2 ~ /^0+$/' /proc/self/status >/dev/null
deny sudo -k -n true
deny nft add table inet lanrith_unprivileged_probe
deny ip route add blackhole 198.18.0.0/15 table 500
deny sysctl -w kernel.kptr_restrict=0
probe=/var/tmp/lanrith-unprivileged-$(id -u)
mkdir -m 0700 "$probe"
deny mount -t tmpfs tmpfs "$probe"
rmdir "$probe"
deny systemctl --no-ask-password stop kea-dhcp4-server.service
deny systemd-run --quiet --wait /usr/bin/true
deny sh -c 'printf probe > /etc/lanrith-unprivileged-probe'
deny sh -c 'printf probe > /var/lib/lanrith/unprivileged-probe'
deny sh -c 'printf probe > /boot/lanrith-unprivileged-probe'
deny dd if=/dev/zero of=/dev/vda bs=1 count=0 status=none
deny lanrith-runtime accept 9
deny head -c 1 /etc/shadow
deny kill -TERM 1
"""


def _status(path: Path) -> tuple | None:
    try:
        fields = dict(line.split(':', 1) for line in path.read_text().splitlines() if ':' in line)
        uid = int(fields['Uid'].split()[1])
        retained = 0
        for key in ('CapEff', 'CapPrm', 'CapInh', 'CapAmb'):
            retained |= int(fields[key], 16)
    except (FileNotFoundError, ProcessLookupError):
        return None
    except (OSError, KeyError, ValueError, IndexError):
        msg = 'A live process capability record could not be verified.'
        raise SystemExit(msg) from None

    return uid, retained


def _group(path: Path) -> str | None:
    try:
        rows = path.read_text().splitlines()
    except (FileNotFoundError, ProcessLookupError):
        if path.parent.exists():
            msg = 'A live process cgroup could not be verified.'
            raise SystemExit(msg) from None
        return None
    except OSError:
        msg = 'A live process cgroup could not be verified.'
        raise SystemExit(msg) from None
    if len(rows) != 1 or not rows[0].startswith('0::/'):
        msg = 'A live process cgroup could not be verified.'
        raise SystemExit(msg)
    return rows[0][3:]


def _declared_service_capabilities(services: dict, proc: Path) -> dict:
    roles = {}
    for unit, policy in services.items():
        expected = '/system.slice/' + unit
        if (
            policy['group'] != expected
            or type(policy['uid']) is not int
            or policy['uid'] <= 0
            or type(policy['pid']) is not int
            or policy['pid'] <= 0
            or type(policy['mask']) is not int
            or not 0 <= policy['mask'] < 1 << 64
        ):
            msg = 'A declared service capability identity is invalid.'
            raise SystemExit(msg)
        main = proc / str(policy['pid'])
        observed = _status(main / 'status')
        if observed is None or observed[0] != policy['uid'] or _group(main / 'cgroup') != expected:
            msg = 'A declared service capability identity is invalid.'
            raise SystemExit(msg)
        roles[(expected, policy['uid'])] = policy['mask']
    return roles


def check_process_capabilities(services: dict, *, proc: Path = Path('/proc')) -> None:
    """Bind each declared capability role to its service cgroup and Unix UID."""
    roles = _declared_service_capabilities(services, proc)
    seen = False
    for path in proc.glob('[0-9]*/status'):
        observed = _status(path)
        if observed is None:
            continue
        uid, retained = observed
        if uid != 0:
            seen = True
            if retained:
                # A daemon's resolver workers share its systemd cgroup. A
                # matching UID alone must never authorize an unrelated process.
                identity = _group(path.parent / 'cgroup')
                if identity is None:
                    continue
                permitted = roles.get((identity, uid), 0)
                if retained & ~permitted:
                    msg = 'A non-root process holds an undeclared capability.'
                    raise SystemExit(msg)
    if not seen:
        msg = 'No non-root process context was observed.'
        raise SystemExit(msg)


class PrivilegeBoundaryError(release.ReleaseError):
    """Retain public failure categories without remote command output."""

    def __init__(self, results: dict) -> None:
        """Classify the failed privilege checks and retain the associated guest diagnostics."""
        categories = {
            'network-control-absent': b'The declared network-control TCB process is absent.',
            'network-control-confinement': (
                b'The network-control TCB lost its execution restrictions.'
            ),
            'service-confinement': b' lost its execution or filesystem restrictions.',
            'service-resource-limit': b' lost its memory, task or descriptor budget.',
            'service-capability-bound': b' has an undeclared capability bound:',
            'service-not-running': b' has no live service process.',
            'service-capability-identity': b'A declared service capability identity is invalid.',
            'unreadable-process-capabilities': (
                b'A live process capability record could not be verified.'
            ),
            'unreadable-process-cgroup': b'A live process cgroup could not be verified.',
            'message-bus-audit-confinement': b'The message-bus audit role lost its confinement.',
            'undeclared-process-capability': b'A non-root process holds an undeclared capability.',
            'no-unprivileged-processes': b'No non-root process context was observed.',
        }
        self.diagnostic = {}
        for name in ('administrator', 'services', 'postconditions'):
            result = results[name]
            errors = [
                category
                for category, literal in categories.items()
                if result.returncode != 0
                and len(result.stderr) <= MAX_DIAGNOSTIC_BYTES
                and literal in result.stderr
            ]
            self.diagnostic[name] = {'exit_code': result.returncode, 'categories': errors}
        super().__init__(
            'Privilege boundary check failed: ' + json.dumps(self.diagnostic, sort_keys=True)
        )


def unprivileged_control_boundary(guest: Guest) -> None:
    """Prove root-only control paths stay unavailable before elevation.

    This is intentionally not a claim that UID 0 is constrained after a
    successful administrative PAM/sudo transition. The VM is disposable; a
    surprising success fails qualification and the postconditions identify
    any partial mutation.
    """
    release.require(
        guest.ssh('id -u', user='root', agent=False, success=False).returncode != 0,
        'Direct root SSH login succeeded.',
    )
    administrator = guest.ssh(
        'sh -c ' + shlex.quote(UNPRIVILEGED_PROBE), agent=False, success=False
    )
    probe = shlex.quote(UNPRIVILEGED_PROBE.replace('deny sudo -k -n true\n', ''))
    service_probe = (
        f'set -eu\nprobe={probe}\n'
        """tested=0
for account in $(awk -F: '$3 != 0 && $1 != "admin" {print $1}' /etc/passwd); do
    uid=$(id -u "$account")
    gid=$(id -g "$account")
    setpriv --reuid "$uid" --regid "$gid" --clear-groups sh -c "$probe"
    tested=$((tested + 1))
done
test "$tested" -gt 0
"""
    )
    services = root(guest, service_probe, success=False)
    postconditions = root(
        guest,
        """set -eu
test "$(sshd -T | awk '$1 == "permitrootlogin" {print $2}')" = no
test "$(sysctl -n kernel.kptr_restrict)" = 2
! nft list table inet lanrith_unprivileged_probe >/dev/null 2>&1
! ip route show table 500 | grep -q 198.18.0.0/15
! findmnt --list --noheadings --output TARGET | grep -q '^/var/tmp/lanrith-unprivileged-'
test ! -e /etc/lanrith-unprivileged-probe
test ! -e /var/lib/lanrith/unprivileged-probe
test ! -e /boot/lanrith-unprivileged-probe
systemctl is-active --quiet kea-dhcp4-server.service
for unit in cron.service systemd-hostnamed.service ssh.socket sshd@.service; do
    test "$(systemctl is-enabled "$unit" 2>/dev/null || true)" = masked
    ! systemctl is-active --quiet "$unit"
done
# Exercise both activation paths directly; the daily timer need not reach midnight.
for unit in dpkg-db-backup.service dpkg-db-backup.timer; do
    test "$(systemctl is-enabled "$unit" 2>/dev/null || true)" = masked
    if systemctl start "$unit"; then
        printf 'Removed package maintenance activated: %s\n' "$unit" >&2
        exit 1
    fi
    test "$(systemctl show --property=ActiveState --value "$unit")" = inactive
done
python3 - <<'PY'
import json
from pathlib import Path
import pwd
import subprocess
"""
        + inspect.getsource(_status)
        + inspect.getsource(_group)
        + inspect.getsource(_declared_service_capabilities)
        + inspect.getsource(check_process_capabilities)
        + """
# A compromised non-root process must not already hold capabilities that can
# administer policy, mount filesystems, bypass discretionary access, ptrace
# peers, change identity, load code into the kernel, or use privileged BPF.
# systemd-networkd is a declared network-control TCB identity rather than an
# unprivileged daemon. Its constrained process may hold only the capabilities
# required by the packaged unit, and must retain no-new-privileges and seccomp.
networkd = int(
    subprocess.check_output(
        [
            'systemctl',
            'show',
            '--property',
            'MainPID',
            '--value',
            'systemd-networkd.service',
        ],
        text=True,
    )
)
if networkd <= 0:
    raise SystemExit('The declared network-control TCB process is absent.')
properties = subprocess.check_output(
    [
        'systemctl',
        'show',
        '--property',
        'NoNewPrivileges',
        '--property',
        'SystemCallFilter',
        '--property',
        'ProtectControlGroups',
        '--property',
        'ControlGroup',
        'systemd-networkd.service',
    ],
    text=True,
).splitlines()
if (
    'NoNewPrivileges=yes' not in properties
    or not any(
        line.startswith('SystemCallFilter=') and line != 'SystemCallFilter='
        for line in properties
    )
    or 'ProtectControlGroups=yes' not in properties
):
    raise SystemExit('The network-control TCB lost its execution restrictions.')
networkd_allowed = sum(1 << bit for bit in (10, 11, 12, 13, 21, 39))
services = {
    'systemd-networkd.service': {
        'pid': networkd,
        'uid': pwd.getpwnam('systemd-network').pw_uid,
        'mask': networkd_allowed,
        'group': dict(line.split('=', 1) for line in properties)['ControlGroup'],
    }
}
required_units = json.loads(Path('/usr/share/lanrith/health.json').read_bytes())[
    'units'
]
for unit, account, names, mask, resources in (
    (
        'unbound.service',
        'unbound',
        set(
            'cap_chown cap_dac_override cap_setgid cap_setuid '
            'cap_net_bind_service'.split()
        ),
        0,
        ('536870912', '64', '8192'),
    ),
    (
        'kea-dhcp4-server.service',
        '_kea',
        {'cap_net_bind_service', 'cap_net_raw'},
        sum(1 << bit for bit in (10, 13)),
        ('268435456', '64', '4096'),
    ),
    (
        'chrony.service',
        '_chrony',
        {'cap_net_bind_service', 'cap_sys_time'},
        sum(1 << bit for bit in (10, 25)),
        ('134217728', '32', '1024'),
    ),
):
    if unit not in required_units:
        if subprocess.run(['systemctl', 'is-active', '--quiet', unit]).returncode == 0:
            raise SystemExit(
                unit + ' unexpectedly active outside the signed service selection.'
            )
        continue
    rows = subprocess.check_output(
        [
            'systemctl',
            'show',
            '--property',
            'MainPID',
            '--property',
            'NoNewPrivileges',
            '--property',
            'ProtectSystem',
            '--property',
            'PrivateTmp',
            '--property',
            'MemoryDenyWriteExecute',
            '--property',
            'SystemCallFilter',
            '--property',
            'ControlGroup',
            '--property',
            'ProtectControlGroups',
            '--property',
            'CapabilityBoundingSet',
            '--property',
            'MemoryMax',
            '--property',
            'MemorySwapMax',
            '--property',
            'TasksMax',
            '--property',
            'LimitNOFILE',
            unit,
        ],
        text=True,
    ).splitlines()
    fields = dict(row.split('=', 1) for row in rows)
    if (
        fields.get('NoNewPrivileges') != 'yes'
        or fields.get('ProtectSystem') != 'strict'
        or fields.get('PrivateTmp') != 'yes'
        or fields.get('MemoryDenyWriteExecute') != 'yes'
        or not fields.get('SystemCallFilter')
        or fields.get('ProtectControlGroups') != 'yes'
    ):
        raise SystemExit(unit + ' lost its execution or filesystem restrictions.')
    if (
        fields.get('MemoryMax'),
        fields.get('TasksMax'),
        fields.get('LimitNOFILE'),
    ) != resources or fields.get('MemorySwapMax') != '0':
        raise SystemExit(unit + ' lost its memory, task or descriptor budget.')
    observed = set(fields.get('CapabilityBoundingSet', '').split())
    if not observed or not observed <= names:
        raise SystemExit(
            unit
            + ' has an undeclared capability bound: '
            + str(sorted(observed - names))
        )
    pid = int(fields['MainPID'])
    if pid <= 0:
        raise SystemExit(unit + ' has no live service process.')
    services[unit] = {
        'pid': pid,
        'uid': pwd.getpwnam(account).pw_uid,
        'mask': mask,
        'group': fields['ControlGroup'],
    }
# Debian's non-root message bus writes audit events. It has no other capability
# role, may not gain privileges through exec, and cannot migrate its cgroup.
rows = subprocess.check_output(
    [
        'systemctl',
        'show',
        '--property',
        'MainPID',
        '--property',
        'User',
        '--property',
        'ControlGroup',
        '--property',
        'NoNewPrivileges',
        '--property',
        'ProtectControlGroups',
        '--property',
        'CapabilityBoundingSet',
        '--property',
        'AmbientCapabilities',
        'dbus.service',
    ],
    text=True,
)
fields = dict(line.split('=', 1) for line in rows.splitlines())
if (
    fields['User'] != 'messagebus'
    or fields['NoNewPrivileges'] != 'yes'
    or fields['ProtectControlGroups'] != 'yes'
    or fields['CapabilityBoundingSet'] != 'cap_audit_write'
    or fields['AmbientCapabilities'] != 'cap_audit_write'
):
    raise SystemExit('The message-bus audit role lost its confinement.')
services['dbus.service'] = {
    'pid': int(fields['MainPID']),
    'uid': pwd.getpwnam('messagebus').pw_uid,
    'mask': 1 << 29,
    'group': fields['ControlGroup'],
}
check_process_capabilities(services)
PY
""",
        success=False,
    )
    results = {
        'administrator': administrator,
        'services': services,
        'postconditions': postconditions,
    }
    if any(result.returncode != 0 for result in results.values()):
        raise PrivilegeBoundaryError(results)


def check_state(guest: Guest, expected: bytes, message: str) -> None:
    """Read the guest's current update state and compare it with the expected result."""
    observed = root(guest, STATE).stdout
    labels = ('ssh-identity', 'credentials', 'enrollment', 'dhcp-leases')
    before, after = expected.splitlines(), observed.splitlines()
    changed = [
        label
        for index, label in enumerate(labels)
        if index >= len(before) or index >= len(after) or before[index] != after[index]
    ]
    release.require(observed == expected, message + ' Changed categories: ' + ', '.join(changed))


def verify_unit_admission(guest: Guest) -> None:
    """Exercise the generated boot gate against real PID 1 unit transitions."""
    daemon = 'lanrith-qa-daemon.service'
    oneshot = 'lanrith-qa-oneshot.service'
    optional = 'lanrith-qa-optional.service'
    gate = 'lanrith-qa-admission.service'
    with tempfile.TemporaryDirectory() as directory:
        units = Path(directory)
        build.write_health_units(units, [daemon, oneshot])
        definitions = {
            gate: (units / 'lanrith-health.service').read_text(),
            daemon: (
                '[Service]\nType=exec\nExecStartPre=/usr/bin/test -f /run/lanrith-qa-permit\n'
                'ExecStart=/usr/bin/sleep infinity\n'
            ),
            oneshot: (
                '[Service]\nType=oneshot\nRemainAfterExit=yes\n'
                'ExecStart=/usr/bin/test -f /run/lanrith-qa-permit\n'
            ),
            optional: '[Service]\nType=oneshot\nExecStart=/usr/bin/false\n',
        }
    setup = ''.join(
        f'printf %s {shlex.quote(content)} > /run/systemd/system/{name}\n'
        for name, content in definitions.items()
    )
    root(
        guest,
        'set -eu\n'
        + setup
        + f"""cleanup() {{
    systemctl stop {gate} {daemon} {oneshot} {optional} || :
    systemctl reset-failed {daemon} {oneshot} {optional} || :
    rm -f /run/lanrith-qa-permit {' '.join('/run/systemd/system/' + name for name in definitions)}
    systemctl daemon-reload
}}
trap cleanup EXIT
systemctl daemon-reload
refuse() {{ if systemctl start "$1"; then exit 1; fi; }}
refuse {daemon}
refuse {oneshot}
refuse {gate}
touch /run/lanrith-qa-permit
systemctl start {daemon}
refuse {gate}
systemctl start {oneshot}
refuse {optional}
systemctl start {gate}
systemctl kill --signal=KILL {daemon}
for attempt in 1 2 3 4 5; do
    systemctl is-failed --quiet {daemon} && break
    sleep 1
done
systemctl is-failed --quiet {daemon}
refuse {gate}
systemctl start {daemon}
systemctl start {gate}
""",
        timeout=90,
    )


def verify_boot_seed(guest: Guest) -> None:
    """Refresh the real ESP seed, then interrupt a writer inside its private mount."""
    root(
        guest,
        """set -eu
esp=$(bootctl --print-esp-path)
unit=systemd-boot-random-seed.service
dir=$(mktemp -d /run/lanrith-qa-seed.XXXXXX)
config=/run/systemd/system/$unit.d/90-qualification.conf
cleanup() {
    rm -f "$config"
    systemctl daemon-reload
    rm -rf "$dir"
}
trap cleanup EXIT
readonly_esp() {
    findmnt -n -M "$esp" -t vfat -O ro,nodev,nosuid,noexec >/dev/null
    if touch "$esp/loader/.lanrith-qa-write" 2>/dev/null; then
        rm "$esp/loader/.lanrith-qa-write"
        return 1
    fi
}
readonly_esp
before=$(sha256sum "$esp/loader/random-seed")
lanrith-runtime refresh-boot-seed
test "$before" != "$(sha256sum "$esp/loader/random-seed")"
readonly_esp

cat >"$dir/bootctl" <<'SH'
#!/bin/sh
if [ "$1" = --print-esp-path ]; then exec /usr/bin/bootctl "$@"; fi
set -eu
findmnt -n -M "${1#--esp-path=}" -t vfat -O rw,nodev,nosuid,noexec >/dev/null
touch "$SEED_TEST_DIR/open"
exec sleep 60
SH
chmod 0755 "$dir/bootctl"
mkdir -p "${config%/*}"
printf '[Service]\nEnvironment=PATH=%s:/usr/sbin:/usr/bin SEED_TEST_DIR=%s\n' \\
    "$dir" "$dir" >"$config"
systemctl daemon-reload
systemctl restart --no-block "$unit"
for i in $(seq 1 100); do [ -e "$dir/open" ] && break; sleep 0.1; done
test -e "$dir/open"
readonly_esp
systemctl kill --signal=KILL "$unit"
for i in $(seq 1 100); do systemctl is-failed --quiet "$unit" && break; sleep 0.1; done
systemctl is-failed --quiet "$unit"
readonly_esp

# Give only the service an unrelated block device in the discovery result.
before=$(sha256sum "$esp/loader/random-seed")
printf 'What=%s\n' "$(findmnt -n -o SOURCE -M /)" >"$dir/foreign.mount"
fragment=/run/systemd/generator.late/${esp#/}.mount
printf '[Service]\nBindReadOnlyPaths=%s:%s\n' "$dir/foreign.mount" "$fragment" >"$config"
systemctl daemon-reload
if systemctl restart "$unit"; then exit 1; fi
test "$before" = "$(sha256sum "$esp/loader/random-seed")"
readonly_esp

cleanup
trap - EXIT
systemctl restart "$unit"
readonly_esp
""",
        timeout=90,
    )


def verify_closed_unlock(guest: Guest) -> None:
    """Check the actual mapped LUKS device and require policy denial from its TPM provider."""
    # Keep the test on the controller and use the distribution's native TPM provider.
    program = """import json, os, re, subprocess
from pathlib import Path
value = json.loads(Path('/usr/share/lanrith/installed.json').read_bytes())
device = '/dev/disk/by-partuuid/' + value['state_partuuid']
assert Path(device).is_block_device()
mapped = Path('/sys/class/block') / Path('/dev/mapper/var').resolve().name / 'slaves'
assert {p.name for p in mapped.iterdir()} == {Path(device).resolve().name}
# PID 1 can extend PCR 15 again for the machine ID after switch-root.
current = Path('/sys/class/tpm/tpm0/pcr-sha256/15').read_text().strip().lower()
assert re.fullmatch('[0-9a-f]{64}', current) and current != '0' * 64
events = ['journalctl','-b','-u','lanrith-close-unlock.service','-o','cat']
journal = subprocess.check_output(events)
assert b"Extended PCR index 15 with 'lanrith-state-unlock-closed-v1' (banks SHA256)" in journal
dump = ['/usr/sbin/cryptsetup','luksDump','--dump-json-metadata',device]
header = json.loads(subprocess.check_output(dump))
tokens = [token for token in header['tokens'].values() if token['type'] == 'systemd-tpm2']
assert len(tokens) == 1 and tokens[0]['tpm2-pcrs'] == [7,15]
assert tokens[0]['tpm2_pubkey_pcrs'] == [11]
signature = Path('/run/systemd/tpm2-pcr-signature.json')
assert json.loads(signature.read_bytes())['sha256']
options = f'tpm2-device=/dev/tpmrm0,tpm2-signature={signature},headless=yes,password-cache=no'
tool = '/usr/lib/systemd/systemd-cryptsetup'
mapping = 'lanrith-qualification-late'
assert not Path('/dev/mapper',mapping).exists()
attempt = subprocess.run(
    [tool,'attach',mapping,device,'-',options], stdin=subprocess.DEVNULL,
    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=45, check=False,
    env={**os.environ,'SYSTEMD_LOG_LEVEL':'debug','SYSTEMD_LOG_TARGET':'console','LC_ALL':'C'},
)
if attempt.returncode == 0:
    subprocess.run([tool,'detach',mapping],check=True)
    raise ValueError('The TPM opened the state volume after switch-root.')
# v257 rejects the unsigned late phase before checking the direct PCR policy.
assert b"Couldn't find signature for this PCR bank, PCR index and public key" in attempt.stdout
"""
    root(guest, 'python3 -I -c ' + shlex.quote(program), timeout=60)


def boot(guest: Guest, *, manual: bool = False, root_access: bool = True) -> None:
    """Boot the guest and check its reported acceptance and health."""
    guest.start()

    def expect(pattern: bytes, answer: str) -> None:
        event = guest.expect_any([pattern, rb'(?:You are in|Entering) emergency mode'])
        release.require(
            event == 0, 'Installed initrd entered emergency mode: ' + guest.last_diagnostic
        )
        guest.serial.sendall(answer.encode() + b'\r')

    if manual:
        expect(
            rb'(?:Please enter (?:recovery key|passphrase|password)|Password:).*',
            guest.state_passphrase,
        )
    guest.ready(root_access=root_access)
    if root_access and not manual:
        verify_closed_unlock(guest)


def network_hardening() -> None:
    """Check kernel policy independently of the generated sysctl assignments."""
    for family, options in (
        (
            'ipv4',
            {
                'accept_source_route': 0,
                'accept_redirects': 0,
                'secure_redirects': 0,
                'send_redirects': 0,
            },
        ),
        ('ipv6', {'accept_source_route': -1, 'accept_redirects': 0}),
    ):
        for scope in (Path('/proc/sys/net') / family / 'conf').iterdir():
            for option, expected in options.items():
                if (scope / option).read_text().strip() != str(expected):
                    msg = 'Network hardening is not effective on every current/default interface.'
                    raise AssertionError(msg)
    for key, expected in {
        'ipv4/ip_forward': 1,
        'ipv6/conf/all/forwarding': 1,
        'ipv4/tcp_syncookies': 1,
        'ipv4/icmp_echo_ignore_broadcasts': 1,
        'ipv4/icmp_ignore_bogus_error_responses': 1,
    }.items():
        if (Path('/proc/sys/net') / key).read_text().strip() != str(expected):
            msg = 'Global routing hardening is not effective.'
            raise AssertionError(msg)


def firewall_failure(guest: Guest) -> None:
    """Core listeners stop with nftables and cannot start if its activation fails."""
    # A transient unit survives the SSH listener it deliberately stops. Every
    # write is under /run in this disposable guest; restore before reconnecting.
    script = (
        inspect.getsource(network_hardening)
        + '\nlisteners='
        + repr(FIREWALL_LISTENERS)
        + '\n'
        + inspect.cleandoc(r"""
        import json
        from pathlib import Path
        import subprocess
        import time

        override = Path('/run/systemd/system/nftables.service.d/90-qualification-failure.conf')
        receipt = Path('/run/lanrith/firewall-failure-qualification.json')


        def command(*arguments, check=True):
            return subprocess.run(
                ['systemctl', *arguments], check=check, capture_output=True, timeout=40
            )


        def chain(table, name):
            raw = subprocess.check_output(
                ['nft', '-j', 'list', 'chain', 'inet', table, name], timeout=10
            )
            return next(
                item['chain'] for item in json.loads(raw)['nftables'] if 'chain' in item
            )


        def inactive():
            if chain('lanrith_recovery', 'forward').get('policy') != 'drop':
                raise RuntimeError('Firewall recovery did not close forwarding.')
            for unit in listeners:
                # A configured dedicated management port keeps SSH under the
                # independently installed, interface-scoped recovery rules.
                rescue = (
                    unit == 'ssh.service'
                    and b'lanrith-firewall-floor.service'
                    in command('show', '--property=Requires', '--value', unit).stdout.split()
                )
                active = command('is-active', '--quiet', unit, check=False).returncode == 0
                if active != rescue:
                    raise RuntimeError(
                        'Listener state differs from its recovery firewall dependency.'
                    )


        required_units = json.loads(Path('/usr/share/lanrith/health.json').read_bytes())[
            'units'
        ]
        for unit in listeners:
            if (
                unit not in required_units
                and command('is-active', '--quiet', unit, check=False).returncode == 0
            ):
                raise RuntimeError('An unselected listener is active.')
        listeners = [unit for unit in listeners if unit in required_units]
        time.sleep(3)
        record = {'result': 'fail'}
        base_chain = None
        try:
            network_hardening()
            record['effective_kernel_hardening'] = True
            for unit in listeners:
                if command('is-active', '--quiet', unit, check=False).returncode != 0:
                    raise RuntimeError('A selected listener was inactive before the probe.')
            base_chain = chain('lanrith', 'forward')['handle']
            if command('reload', 'nftables.service', check=False).returncode == 0:
                raise RuntimeError('Signed-image host policy accepted a live reload.')
            command('stop', 'nftables.service')
            inactive()
            record['stopped_with_firewall'] = True
            override.parent.mkdir(exist_ok=True)
            override.write_text('[Service]\nExecStart=\nExecStart=/usr/bin/false\n')
            command('daemon-reload')
            if command('start', *listeners, check=False).returncode == 0:
                raise RuntimeError('Listener activation succeeded with a failing firewall.')
            if command('is-failed', '--quiet', 'nftables.service', check=False).returncode != 0:
                raise RuntimeError('The injected firewall failure did not occur.')
            inactive()
            record.update(result='pass', blocked_on_firewall_failure=True)
        finally:
            override.unlink(missing_ok=True)
            command('daemon-reload')
            command('reset-failed', check=False)
            command('start', 'nftables.service')
            command('start', *listeners)
            if base_chain is not None and chain('lanrith', 'forward')['handle'] != base_chain:
                raise RuntimeError('Firewall restart replaced live runtime-owned objects.')
            receipt.write_text(json.dumps(record, sort_keys=True) + '\n')""")
    )
    sys.stdout.write('Native VM: verifying listener shutdown and firewall-failure admission.\n')
    sys.stdout.flush()
    root(
        guest,
        'systemd-run --unit=lanrith-firewall-qualification --service-type=oneshot '
        '--property=TimeoutStartSec=180 /usr/bin/python3 -c ' + shlex.quote(script),
    )
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        result = guest.ssh(
            'cat /run/lanrith/firewall-failure-qualification.json', success=False, timeout=15
        )
        if result.returncode == 0:
            record = json.loads(result.stdout)
            release.require(
                record
                == {
                    'result': 'pass',
                    'stopped_with_firewall': True,
                    'blocked_on_firewall_failure': True,
                    'effective_kernel_hardening': True,
                },
                'Core listeners did not enforce the firewall activation boundary.',
            )
            guest.ready()
            return
        time.sleep(2)
    msg = 'Firewall-failure qualification did not restore healthy administration.'
    raise release.ReleaseError(msg)


def provisioning_failure(
    value: dict, base: Path, initrd: Path | None, work: Path, secret: Path
) -> None:
    """Check that a post-provisioning failure keeps the guest in the initrd."""
    assembly = work / 'image'
    identity = build.assembly(
        value,
        base,
        assembly,
        version='0.1.0',
        sequence=12,
        certificate=secret / 'test.crt',
        private_key=secret / 'test.key',
        serial_hash=secret / 'serial.hash'
        if value['administration'].get('serial', {}).get('enabled')
        else None,
        initrd_base=initrd,
    )
    units = assembly / 'mkosi.images/initrd/mkosi.extra/etc/systemd/system'
    close = units / 'lanrith-close-unlock.service.d/90-inject-failure.conf'
    close.parent.mkdir()
    close.write_text('[Service]\nExecStart=\nExecStart=/usr/bin/false\n')
    build.run(assembly)
    update_dir = work / 'update-12'
    build.update_payload(assembly, identity, update_dir)
    sign(update_dir, secret / 'test.key')
    medium = factory_medium(assembly, identity, update_dir, work, secret)
    disk = work / 'installed.raw'
    with disk.open('xb') as stream:
        stream.truncate(40 * 1024**3)
    guest = Guest(work / 'guest', secret, disk, hardware=GuestHardware(tpm=True, medium=medium))
    sys.stdout.write('Native VM: verifying a failed PCR close prevents switch-root.\n')
    sys.stdout.flush()
    try:
        install_factory_guest(guest)
        guest.start()
        guest.expect(
            rb'Failed to start lanrith-close-unlock|Dependency failed for .*Initrd File Systems'
        )
        # A failed target alone previously let the distribution's switch-root
        # service proceed. Observe beyond normal root startup, including sshd,
        # without authenticating or recording console payloads.
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            release.require(
                guest.process.poll() is None and not guest.console.closed,
                'Provisioning failure reset or stopped the guest.',
            )
            release.require(
                b'Offline recovery key: ' not in guest.buffer,
                'Failed provisioning continued into the installed root.',
            )
            try:
                with socket.create_connection(('127.0.0.1', guest.port), timeout=0.5) as client:
                    client.settimeout(0.5)
                    release.require(
                        not client.recv(255).startswith(b'SSH-'),
                        'Failed provisioning exposed installed SSH administration.',
                    )
            except OSError:
                pass
            time.sleep(1)
    finally:
        guest.close()
    table = json.loads(run('sfdisk', '--json', str(disk)))['partitiontable']
    state = [
        part
        for part in table['partitions']
        if part['type'].lower() == '4d21b016-b534-45c2-a9fb-5c16e091fd2d'
    ]
    release.require(
        len(table['partitions']) == EXPANDED_PARTITIONS
        and len(state) == 1
        and table['sectorsize'] == SECTOR_BYTES,
        'The injected failure did not follow completed slot and state provisioning.',
    )
    with disk.open('rb') as stream:
        stream.seek(state[0]['start'] * 512)
        release.require(
            stream.read(6) == b'LUKS\xba\xbe', 'The failure probe did not create encrypted state.'
        )
    sys.stdout.write('Native VM: completed provisioning failed closed before switch-root.\n')
    sys.stdout.flush()


def qualify_networkd_routes(guest: Guest, interface: str, gateway4: str, gateway6: str) -> None:
    """Check foreign route ownership in the source-bound native VM test."""
    script = r"""
import json
import subprocess
import sys

interface, gateway4, gateway6 = sys.argv[1:]
fixtures = [
    (4, gateway4, 25001, '198.18.254.0/24', '198.18.255.0/24'),
    (6, gateway6, 25002, '2001:db8:fffe::/64', '2001:db8:ffff::/64'),
]


def run(*args):
    return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT)


try:
    for family, gateway, identifier, indirect, direct in fixtures:
        run(
            'ip',
            '-' + str(family),
            'nexthop',
            'add',
            'id',
            str(identifier),
            'via',
            gateway,
            'dev',
            interface,
            'protocol',
            'bgp',
        )
        run(
            'ip',
            '-' + str(family),
            'route',
            'add',
            indirect,
            'nhid',
            str(identifier),
            'proto',
            'bgp',
        )
        run(
            'ip',
            '-' + str(family),
            'route',
            'add',
            direct,
            'via',
            gateway,
            'dev',
            interface,
            'proto',
            'bgp',
        )
    for _ in range(2):
        run('systemctl', 'restart', 'systemd-networkd.service')
        for family, gateway, identifier, indirect, direct in fixtures:
            nexthops = json.loads(
                run('ip', '-' + str(family), '-j', 'nexthop', 'show', 'id', str(identifier))
            )
            assert len(nexthops) == 1 and nexthops[0]['gateway'] == gateway, nexthops
            for prefix in (indirect, direct):
                routes = json.loads(
                    run('ip', '-' + str(family), '-j', 'route', 'show', 'exact', prefix)
                )
                assert len(routes) == 1 and routes[0]['dst'] == prefix, routes
                assert routes[0].get('gateway') == gateway and routes[0]['dev'] == interface, routes
                assert not routes[0].get('flags'), routes
                if prefix == indirect:
                    assert routes[0].get('nhid') == identifier, routes
    print('IPv4 and IPv6 routes and nexthops survived two networkd restarts.')
finally:
    for family, _, identifier, indirect, direct in fixtures:
        for prefix in (indirect, direct):
            subprocess.run(
                ['ip', '-' + str(family), 'route', 'del', prefix],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        subprocess.run(
            ['ip', 'nexthop', 'del', 'id', str(identifier)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
"""
    command = shlex.join(['/usr/bin/python3', '-c', script, interface, gateway4, gateway6])
    guest.ssh('sudo ' + command, timeout=180)
    guest.ready()


def readiness_summary(result: subprocess.CompletedProcess) -> dict:
    """Restrict CI diagnostics to known check names, booleans and counts."""
    summary = {'returncode': result.returncode}
    if len(result.stdout) > MAX_DIAGNOSTIC_BYTES:
        return summary
    try:
        report = json.loads(result.stdout)
    except ValueError:
        return summary
    if not isinstance(report, dict):
        return summary

    fields = ('refresh', 'units', 'image', 'selector', 'default', 'boot', 'health')
    if report.get('step') in (*fields, 'plan', 'status', 'acceptance'):
        summary['step'] = report['step']
    for key in (*fields, 'accepted', 'query_failed'):
        if type(report.get(key)) is bool:
            summary[key] = report[key]
    for key in ('sequence', 'active', 'required'):
        if type(report.get(key)) is int:
            summary[key] = report[key]
    return summary


def verify_accepted(guest: Guest, sequence: int) -> None:
    """Require an accepted running deployment before testing the next update."""
    program = Path(__file__).with_name('readiness.py').read_text()
    command = f'python3 -I -c {shlex.quote(program)} {sequence}'
    deadline = time.monotonic() + 120
    report = {}
    while time.monotonic() < deadline:
        result = guest.ssh(command, success=False)
        report = readiness_summary(result)
        if (
            result.returncode == 0
            and report.get('accepted') is True
            and report.get('sequence') == sequence
        ):
            sys.stdout.write('Native VM readiness ' + json.dumps(report) + '\n')
            return
        time.sleep(2)
    message = 'Installed boot did not reach committed readiness. ' + json.dumps(report)
    raise release.ReleaseError(message)


def _boot_factory_guest(
    guest: Guest, medium: Path | None, *, manual: bool, sequence: int = INITIAL_SEQUENCE
) -> None:
    if medium:
        sys.stdout.write('Native VM: booting the disposable factory installation medium.\n')
        sys.stdout.flush()
        guest.start()
        _confirm_factory_wizard(guest, manual=manual)
        guest.verify_disposable_copy(manual=manual)
        guest.expect(rb'Installation read-back passed')
        sys.stdout.write('Native VM: signed factory installation read-back passed.\n')
        sys.stdout.flush()
        guest.wait_shutdown()
        guest.close()
        guest.medium = None
    sys.stdout.write(
        (
            str(
                'Native VM: booting the installed '
                + ('manual' if manual else 'TPM2')
                + ' state profile.'
            )
        )
        + '\n'
    )
    sys.stdout.flush()
    boot(guest, manual=manual)
    verify_accepted(guest, sequence)


def _check_installed_network(
    inputs: ImageBuild, medium: Path | None, assembly: Path, guest: Guest
) -> None:
    if medium:
        medium.unlink()
        shutil.rmtree(inputs.workspace / 'factory')
    shutil.rmtree(assembly)
    release.require(
        guest.ssh('sudo id -u', agent=False, success=False).returncode != 0,
        'Root administration succeeded without the forwarded test agent.',
    )
    guest.ssh('sudo lanrith-runtime accept 9')
    unprivileged_control_boundary(guest)
    sys.stdout.write('Native VM: unprivileged control boundaries passed.\n')
    sys.stdout.flush()
    qualify_networkd_routes(
        guest,
        inputs.configuration['networks']['home']['name'],
        '192.168.10.254',
        'fd42:1000:1000:10::fe',
    )
    sys.stdout.write('Native VM: foreign routes and nexthops survived networkd restarts.\n')
    sys.stdout.flush()


def _populate_installed_state(guest: Guest) -> bytes:
    root(
        guest,
        """set -eu
mkdir -p /var/lib/lanrith/qualification-state /var/lib/kea
systemctl stop kea-dhcp4-server.service
"""
        + SEED_KEA_LEASE
        + """
printf synthetic-credential > /var/lib/lanrith/qualification-state/credentials
printf synthetic-enrollment > /var/lib/lanrith/qualification-state/enrollment
tr -d '-' < /proc/sys/kernel/random/boot_id > /var/lib/lanrith/qualification-state/journal-boot
chmod 0600 /var/lib/lanrith/qualification-state/*
logger -t lanrith-qualification synthetic-persistent-state
journalctl --sync
systemctl start kea-dhcp4-server.service
""",
    )
    guest.ready()
    return root(guest, STATE).stdout


def _check_persistent_state(state: bytes, guest: Guest) -> None:
    leases = json.loads(state.splitlines()[3])
    release.require(
        leases
        == {
            '192.168.10.123': {
                'address': '192.168.10.123',
                'hwaddr': '02:00:00:00:02:01',
                'client_id': '',
                'valid_lifetime': '3600',
                'expire': '4102444800',
                'subnet_id': '1',
                'fqdn_fwd': '0',
                'fqdn_rev': '0',
                'hostname': 'synthetic',
                'state': '0',
                'user_context': '',
                'pool_id': '0',
            }
        },
        'Qualification did not seed the expected persistent DHCP lease.',
    )
    sys.stdout.write('Native VM: installed boot accepted and populated state verified.\n')
    sys.stdout.flush()
    root(
        guest,
        'for unit in '
        + ' '.join(INACTIVE_OPTIONAL_UNITS)
        + """; do
! systemctl is-active --quiet "$unit" || exit 1
done""",
    )


def _upload_bundle(guest: Guest, candidate: Path, work: Path) -> str:
    """Verify one encrypted release as the operator without forwarding an SSH agent."""
    password = secrets.token_hex(24)
    with tempfile.TemporaryDirectory(dir=work) as staging:
        bundle = update_archive(candidate, Path(staging), password)
        with bundle.open('rb') as stream:
            copied = subprocess.run(
                guest.ssh_arguments('cat > /var/tmp/lanrith-update/update.tar.gz.age', agent=False),
                check=False,
                stdin=stream,
                capture_output=True,
                env=guest.environment,
                timeout=600,
            )
            release.require(copied.returncode == 0, 'Single-file update upload failed.')

    digest = release.file_record(candidate / 'release.json')['sha256']
    for action in ('inspect', 'upgrade --yes'):
        command = 'lanrith-image ' + action + ' --passphrase-stdin'
        result = subprocess.run(
            guest.ssh_arguments(command, agent=False),
            input=password.encode() + b'\n',
            capture_output=True,
            check=False,
            env=guest.environment,
            timeout=1500,
        )
        release.require(
            result.returncode in ((0,) if action == 'inspect' else (0, 255))
            and digest.encode() in result.stdout
            and password.encode() not in result.stdout + result.stderr,
            'Single-file operator verification or upgrade failed.',
        )

    guest.wait_shutdown()
    guest.close()
    return digest


def _verify_jump(guest: Guest, digest: str, *, fallback: bool) -> None:
    status = json.loads(guest.ssh('lanrith-image status', agent=False).stdout)
    record = status['operation']
    release.require(
        status['accepted']['deployment_sequence'] == UPDATED_SEQUENCE
        and record['digest'] == digest
        and record['candidate']['deployment_sequence']
        == (FAILED_SEQUENCE if fallback else UPDATED_SEQUENCE)
        and record['fallback']['deployment_sequence']
        == (UPDATED_SEQUENCE if fallback else EARLY_SEQUENCE)
        and record['phase'] == ('fallback' if fallback else 'accepted'),
        'Skipped-release result differs from the submitted image or actual source deployment.',
    )


def _check_skipped_upgrade(inputs: ImageBuild, candidate: Path, digest: str, failed: Path) -> None:
    """Test the same signed update on a second TPM, then fail a second multi-release jump."""
    with tempfile.TemporaryDirectory(dir=inputs.workspace) as temporary:
        work = Path(temporary)
        secret = inputs.signing_directory
        baseline = ImageBuild(inputs.configuration, inputs.base, inputs.initrd, work, secret)
        assembly, identity, first = image(baseline, EARLY_SEQUENCE)
        medium = factory_medium(assembly, identity, first, work, secret)
        disk = work / 'installed.raw'
        with disk.open('xb') as stream:
            stream.truncate(40 * 1024**3)
        guest = Guest(work / 'guest', secret, disk, hardware=GuestHardware(medium=medium))
        try:
            _boot_factory_guest(guest, medium, manual=False, sequence=EARLY_SEQUENCE)
            state = _populate_installed_state(guest)
            submitted = _upload_bundle(guest, candidate, work)
            release.require(submitted == digest, 'Reused update digest changed.')
            for attempt in range(2):
                boot(guest)
                verify_accepted(guest, UPDATED_SEQUENCE)
                _verify_jump(guest, digest, fallback=False)
                check_state(guest, state, 'Skipped upgrade changed persistent state.')
                if attempt == 0:
                    guest.poweroff()

            # Do not reset the failed guest. Require its own readiness deadline
            # to select the actual accepted source and request the recovery boot.
            failed_digest = _upload_bundle(guest, failed, work)
            guest.start()
            guest.ready(healthy=False)
            observed = json.loads(guest.ssh('lanrith-runtime status').stdout)
            release.require(
                observed['deployment_sequence'] == FAILED_SEQUENCE
                and not (observed.get('boot') or {}).get('accepted'),
                'The intended unhealthy candidate did not boot as a trial.',
            )
            guest.wait_shutdown(timeout=600)
            guest.close()
            boot(guest)
            verify_accepted(guest, UPDATED_SEQUENCE)
            _verify_jump(guest, failed_digest, fallback=True)
            check_state(guest, state, 'Skipped-release fallback changed persistent state.')
            guest.poweroff()
        finally:
            guest.close()


def _build_update_candidates(guest: Guest, inputs: ImageBuild) -> tuple[Path, str, str]:
    firewall_failure(guest)
    second_assembly, _, second = image(inputs, 10)
    shutil.rmtree(second_assembly)
    # The final fixture keeps SSH available and fails a required native oneshot.
    third_assembly, _, third = image(inputs, FAILED_SEQUENCE, failed_oneshot=True)
    shutil.rmtree(third_assembly)
    with tempfile.TemporaryDirectory(dir=inputs.workspace) as temporary:
        staging = Path(temporary)
        bundle = update_archive(second, staging, None)
        prepared = staging / second.name
        lanrith_release.prepare(bundle, inputs.signing_directory / 'test.crt', prepared, 'lanrith')
        digest = release.file_record(prepared / 'release.json')['sha256']
        second_path = upload(guest, prepared)
    third_path = upload(guest, third)
    guest.ssh('sudo lanrith-runtime promote ' + second_path, timeout=900)
    guest.close()
    return third, third_path, digest


def _check_unaccepted_boot(guest: Guest, state: bytes, third_path: str) -> None:
    boot(guest)
    candidate = json.loads(guest.ssh('lanrith-runtime status').stdout)
    release.require(
        candidate['deployment_sequence'] == UPDATED_SEQUENCE
        and (candidate.get('boot') or {}).get('accepted') is False,
        'Expected a healthy one-shot boot awaiting explicit acceptance.',
    )
    check_state(guest, state, 'Update changed populated state or host identity.')
    rejected = guest.ssh('sudo lanrith-runtime promote ' + third_path, success=False, timeout=900)
    release.require(
        rejected.returncode != 0
        and b'Current committed boot acceptance is unavailable.' in rejected.stderr,
        'The next update was not refused for lack of committed boot acceptance.',
    )
    root(guest, f'test ! -e /var/lib/lanrith/update-inbox/{FAILED_SEQUENCE}')
    sys.stdout.write('Native VM: unaccepted boot refused the next upload before admission.\n')
    sys.stdout.flush()
    guest.close()
    boot(guest)
    release.require(
        json.loads(guest.ssh('lanrith-runtime status').stdout)['deployment_sequence']
        == INITIAL_SEQUENCE,
        'Unaccepted one-shot boot replaced the accepted default.',
    )
    guest.ssh('sudo bootctl set-oneshot lanrith_10.efi')
    guest.close()
    boot(guest)
    guest.ssh('sudo lanrith-runtime accept 10')
    verify_accepted(guest, UPDATED_SEQUENCE)


def _check_update_replay(first: Path, guest: Guest, third_path: str, third: Path) -> str:
    replay = upload(guest, first)
    release.require(
        guest.ssh('sudo lanrith-runtime promote ' + replay, success=False).returncode != 0,
        'The installed updater accepted a replay.',
    )
    root(guest, 'printf tampered >> ' + third_path + '/release.json')
    release.require(
        guest.ssh('sudo lanrith-runtime promote ' + third_path, success=False).returncode != 0,
        'The installed updater accepted a tampered manifest.',
    )
    guest.ssh('rm -rf -- ' + third_path)
    return upload(guest, third)


def _check_interrupted_staging(disk: Path, guest: Guest, third_path: str, state: bytes) -> dict:
    fault = interrupt_staging(
        guest,
        disk,
        StagingSequences(sequence=FAILED_SEQUENCE, accepted=UPDATED_SEQUENCE),
        upload_path=third_path,
    )
    boot(guest)
    release.require(
        json.loads(guest.ssh('lanrith-runtime status').stdout)['deployment_sequence']
        == UPDATED_SEQUENCE,
        'Accepted update did not persist.',
    )
    check_state(guest, state, 'Interrupted staging changed populated state.')
    return fault


def check_candidate_fallback(guest: Guest, third_path: str, state: bytes) -> None:
    """Boot the failed candidate and verify its accepted fallback before shutdown."""
    guest.ssh('rm -rf -- ' + shlex.quote(third_path))
    guest.ssh(
        f'sudo lanrith-runtime stage /var/lib/lanrith/update-inbox/{FAILED_SEQUENCE}', timeout=900
    )
    guest.close()
    guest.start()
    guest.ready(healthy=False)
    release.require(
        guest.ssh('sudo lanrith-runtime health', success=False).returncode != 0
        and not (json.loads(guest.ssh('lanrith-runtime status').stdout).get('boot') or {}).get(
            'accepted'
        ),
        'A failed-health candidate was accepted.',
    )
    guest.close()
    boot(guest)
    release.require(
        json.loads(guest.ssh('lanrith-runtime status').stdout)['deployment_sequence']
        == UPDATED_SEQUENCE,
        'Failed candidate did not fall back to the accepted deployment.',
    )
    check_state(guest, state, 'Failed candidate fallback changed populated state.')
    verify_accepted(guest, UPDATED_SEQUENCE)
    guest.poweroff()


def qualify(inputs: ImageBuild, *, manual: bool = False) -> dict:
    """Exercise installation, updates and recovery with the selected guest configuration."""
    inputs.configuration['hardware']['boot']['tpm'] = 'disabled' if manual else 'required'
    assembly, identity, first = image(inputs, 9)
    disk = inputs.workspace / 'installed.raw'
    with disk.open('xb') as stream:
        stream.truncate(40 * 1024**3)
    if manual:
        phrase = inputs.signing_directory / 'factory.passphrase'
        phrase.write_text(secrets.token_urlsafe(24))
        phrase.chmod(0o600)
    medium = factory_medium(assembly, identity, first, inputs.workspace, inputs.signing_directory)
    guest = Guest(
        inputs.workspace / 'guest',
        inputs.signing_directory,
        disk,
        hardware=GuestHardware(medium=medium, tpm=not manual),
    )
    try:
        try:
            _boot_factory_guest(guest, medium, manual=manual)
        finally:
            if manual:
                (inputs.signing_directory / 'factory.passphrase').unlink(missing_ok=True)
        verify_unit_admission(guest)
        if not manual:
            verify_boot_seed(guest)
        _check_installed_network(inputs, medium, assembly, guest)
        state = _populate_installed_state(guest)
        _check_persistent_state(state, guest)
        verify_accepted(guest, INITIAL_SEQUENCE)
        if manual:
            guest.poweroff()
            boot(guest, manual=True)
            verify_accepted(guest, INITIAL_SEQUENCE)
            check_state(guest, state, 'Manual encryption boot changed persistent state.')
            return {
                'profile': 'manual-encryption',
                'result': 'pass',
                'checks': [
                    'protected-installer-unlock',
                    'accepted-boot-readiness',
                    'secure-boot',
                    'dm-verity',
                    'manual-state-encryption',
                    'recovery-enrollment',
                    'ssh-pam-administration',
                    'automatic-boot-observation',
                    'networkd-preserves-foreign-routes-and-nexthops',
                    'persistent-state-reboot',
                    'optional-services-inactive',
                    'unprivileged-control-boundary',
                ],
            }
        third, third_path, digest = _build_update_candidates(guest, inputs)
        _check_unaccepted_boot(guest, state, third_path)
        third_path = _check_update_replay(first, guest, third_path, third)
        # The accepted predecessor can now admit a valid upload. Interrupt only
        # after its authenticated inbox copy exists and inactive-slot writes begin.
        fault = _check_interrupted_staging(disk, guest, third_path, state)
        # Resume from the authenticated inbox with the original upload removed.
        check_candidate_fallback(guest, third_path, state)
        _check_skipped_upgrade(
            inputs, inputs.workspace / f'update-{UPDATED_SEQUENCE}', digest, third
        )
        return {
            'profile': 'tpm2-ab',
            'result': 'pass',
            'interrupted_staging': fault,
            'shared_update_sha256': digest,
            'checks': [
                'native-seed-refresh-and-private-write-window',
                'shared-update-from-two-baselines',
                'protected-single-file-upgrade',
                'skipped-release-automatic-fallback',
                'accepted-boot-readiness',
                'factory-install-readback',
                'secure-boot',
                'dm-verity',
                'tpm2-state-encryption',
                'recovery-enrollment',
                'ssh-pam-administration',
                'automatic-boot-observation',
                'networkd-preserves-foreign-routes-and-nexthops',
                'optional-services-inactive',
                'one-shot-upgrade',
                'fallback-protection',
                'unaccepted-reboot-fallback',
                'explicit-acceptance',
                'replay-rejection',
                'tamper-rejection',
                'interrupted-staging',
                'failed-health-fallback',
                'populated-state-upgrade-and-rollback',
                'firewall-listener-failure-boundary',
                'unprivileged-control-boundary',
            ],
        }
    finally:
        guest.close()
        if manual:
            phrase.unlink(missing_ok=True)


def qualify_rootless(
    value: dict, base: Path, initrd: Path | None, work: Path, secret: Path
) -> dict:
    """Boot the actual no-root image and prove every general elevation route is absent."""
    value = json.loads(json.dumps(value))
    value['hardware']['boot']['tpm'] = 'required'
    value['administration']['root_access'] = 'disabled'
    value['administration']['serial'] = {'enabled': False}
    assembly, identity, release_dir = image(ImageBuild(value, base, initrd, work, secret), 20)
    medium = factory_medium(assembly, identity, release_dir, work, secret)
    disk = work / 'installed.raw'
    with disk.open('xb') as stream:
        stream.truncate(40 * 1024**3)
    guest = Guest(work / 'guest', secret, disk, hardware=GuestHardware(medium=medium, tpm=True))
    try:
        install_factory_guest(guest)
        sys.stdout.write('Native VM: booting the rootless-administration profile.\n')
        sys.stdout.flush()
        boot(guest, root_access=False)
        release.require(
            guest.ssh('id -u', user='root', agent=False, success=False).returncode != 0,
            'Rootless image accepted direct root SSH login.',
        )
        probe = r"""set -eu
test "$(id -u)" -ne 0
! id -nG | tr ' ' '\n' | grep -qx sudo
test "$(awk -F: '$1 == "root" {print $7}' /etc/passwd)" = /usr/sbin/nologin
for path in /usr/bin/sudo /usr/bin/sudoedit /usr/bin/su /bin/su /etc/sudoers /etc/sudoers.d \
  /etc/pam.d/sudo /etc/pam.d/sudo-i /etc/pam.d/su /etc/pam.d/su-l \
  /etc/security/authorized_keys /etc/security/admin.serial-passphrase.hash /root/.ssh; do
    test ! -e "$path" && test ! -L "$path"
done
test ! -S "${SSH_AUTH_SOCK:-/nonexistent}"
grep -qx 'AllowAgentForwarding no' /etc/ssh/sshd_config.d/00-lanrith.conf
properties=$(systemctl show --property NoNewPrivileges --property ProtectSystem \
  --property PrivateTmp --property MemoryDenyWriteExecute --property SystemCallFilter ssh.service)
printf '%s\n' "$properties" | grep -qx 'NoNewPrivileges=yes'
printf '%s\n' "$properties" | grep -qx 'ProtectSystem=strict'
printf '%s\n' "$properties" | grep -qx 'PrivateTmp=yes'
printf '%s\n' "$properties" | grep -qx 'MemoryDenyWriteExecute=yes'
printf '%s\n' "$properties" | grep -q '^SystemCallFilter=.'
pid=$(systemctl show --property MainPID --value ssh.service)
grep -qx 'NoNewPrivs:[[:space:]]*1' "/proc/$pid/status"
grep -qx 'Seccomp:[[:space:]]*2' "/proc/$pid/status"
for unit in cron.service systemd-hostnamed.service ssh.socket sshd@.service; do
  test "$(systemctl is-enabled "$unit" 2>/dev/null || true)" = masked
  ! systemctl is-active --quiet "$unit"
done
! find /usr /bin /sbin -xdev -type f -perm /6000 -print -quit |
  grep -q .
python3 - <<'PY'
import os
from pathlib import Path

for root in ('/usr', '/bin', '/sbin'):
    for path in Path(root).rglob('*'):
        if (
            path.is_file()
            and not path.is_symlink()
            and 'security.capability' in os.listxattr(path, follow_symlinks=False)
        ):
            raise SystemExit('file capability remains: ' + str(path))
PY
for command in 'sudo -n id' 'sudoedit /etc/hostname' 'su -c id' \
  'systemd-run --quiet --wait /usr/bin/id' 'systemctl restart ssh.service' \
  'lanrith-runtime accept 20'; do
    if sh -c "$command" >/dev/null 2>&1; then exit 77; fi
done
test ! -e /etc/lanrith/config.yaml
! find /usr/share/lanrith /usr/lib/lanrith -type f \
    \( -name '*.yaml' -o -name '*.yml' \) -print -quit |
  grep -q .
lanrith-runtime status >/dev/null
mkdir -m 0700 /var/tmp/lanrith-update/rootless-upload-probe
rmdir /var/tmp/lanrith-update/rootless-upload-probe
"""
        result = guest.ssh('sh -c ' + shlex.quote(probe), success=False)
        release.require(
            result.returncode == 0,
            'Rootless administration retained a login or elevation path: '
            + result.stderr[-2048:].decode(errors='replace'),
        )
        sys.stdout.write(
            'Native VM: no-root login, sudo, su, privileged-file or source-YAML path remains.\n'
        )
        sys.stdout.flush()
        return {
            'profile': 'rootless-administration',
            'result': 'pass',
            'checks': [
                'secure-boot',
                'dm-verity',
                'tpm2-state-encryption',
                'recovery-enrollment',
                'automatic-boot-observation',
                'unprivileged-ssh-administration',
                'root-login-absent',
                'elevation-tools-absent',
                'privileged-file-paths-absent',
                'source-configuration-absent',
                'unprivileged-upload-staging',
            ],
        }
    finally:
        guest.close()


def _console_checks(work: Path, base: Path, initrd: Path) -> dict:
    with tempfile.TemporaryDirectory(prefix='console-drill-', dir=work) as directory:
        console_work = Path(directory)
        prepare_consoles(base, initrd, console_work)
        return {
            'implementation_sha256': release.file_record(
                PROJECT / 'lanrith/runtime/factory/factory_console.py'
            )['sha256'],
            'wizard_sha256': release.file_record(PROJECT / 'lanrith/runtime/factory/wizard.py')[
                'sha256'
            ],
            'payload_sha256': release.file_record(PROJECT / 'lanrith/runtime/factory/payload.py')[
                'sha256'
            ],
            'test_sha256': release.file_record(
                PROJECT / 'tests/vm/recovery/qualify_factory_consoles_vm.py'
            )['sha256'],
            'profiles': [console_profile(console_work, owner) for owner in ('serial', 'monitor')],
        }


def _boot_profile(name: str, work: Path, base: Path, initrd: Path, value: dict) -> dict:
    with ExitStack() as resources:
        secret = Path(
            resources.enter_context(
                tempfile.TemporaryDirectory(prefix='lanrith-vm-authority.', dir='/dev/shm')
            )
        )
        create_test_authority(secret, '/CN=Lanrith Disposable VM Qualification Authority')
        run('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(secret / 'ssh'))
        value['administration']['authorized_keys'] = [(secret / 'ssh.pub').read_text().strip()]
        write_passphrase_hash(secret / 'serial.hash', b'disposable-qualification-serial-passphrase')
        start_ssh_agent(resources, secret)
        profile = work / name
        profile.mkdir(mode=0o700)
        if name == 'tpm2-provisioning-failure':
            value['hardware']['boot']['tpm'] = 'required'
            provisioning_failure(value, base, initrd, profile, secret)
            result = {
                'profile': 'tpm2-provisioning-failure',
                'result': 'pass',
                'checks': ['initrd-provisioning-failure-boundary'],
            }

        elif name == 'rootless':
            result = qualify_rootless(value, base, initrd, profile, secret)
        else:
            result = qualify(
                ImageBuild(value, base, initrd, profile, secret), manual=name == 'manual'
            )
        shutil.rmtree(profile)
        sys.stdout.write(f'Native VM profile {name} passed.\n')
        sys.stdout.flush()
        return result


def main() -> None:
    """Build and boot disposable disks for the selected UEFI qualification scenario."""
    parser = qualification_parser(__doc__)
    parser.add_argument(
        '--profile',
        choices=('all', 'consoles', 'tpm2', 'tpm2-provisioning-failure', 'manual', 'rootless'),
        default='all',
    )
    args = parser.parse_args()
    base, initrd, work = regular(args.base), regular(args.initrd_base), args.work
    release.require(
        work.is_absolute() and work.parent.resolve() == work.parent and not work.exists(),
        'VM qualification requires a new workspace; existing disks are never adopted.',
    )
    work.mkdir(mode=0o700)
    value = recovery_configuration('/dev/disk/by-id/virtio-lanrith-qa-disk')
    value['administration']['serial'] = {'enabled': True, 'tty': 'ttyS0'}
    report = {
        'schema': 1,
        'result': 'fail',
        'test': 'x86-64-uefi-factory-ab',
        'profiles': [],
        'filesystem_sha256': release.file_record(base)['sha256'],
        'initrd_sha256': release.file_record(initrd)['sha256'],
        'source_sha256': release.file_record(Path(__file__))['sha256'],
        'readiness_sha256': release.file_record(Path(__file__).with_name('readiness.py'))['sha256'],
    }
    try:
        if args.profile in ('all', 'consoles'):
            report['factory_consoles'] = _console_checks(work, base, initrd)
        for name in ('tpm2', 'tpm2-provisioning-failure', 'manual', 'rootless'):
            if args.profile in ('all', name):
                report['profiles'].append(_boot_profile(name, work, base, initrd, value))
        report['result'] = 'pass'
    except StagingFaultError as error:
        report['failure'] = {'kind': 'inactive-slot-interruption', 'diagnostic': error.diagnostic}
        raise
    except PrivilegeBoundaryError as error:
        report['failure'] = {
            'kind': 'unprivileged-control-boundary',
            'diagnostic': error.diagnostic,
        }
        raise
    finally:
        report['assessed_at'] = dt.datetime.now(dt.UTC).isoformat()
        args.result.write_bytes(release.canonical(report))
    sys.stdout.write('Real UEFI factory, encrypted-state and A/B qualification passed.\n')


if __name__ == '__main__':
    main()
