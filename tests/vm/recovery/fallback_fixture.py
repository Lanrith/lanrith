"""Shared factory installation and signed fallback fixtures for disposable recovery guests."""

from __future__ import annotations

import ast
import json
import os
import re
import shlex
import sys
import time
from typing import TYPE_CHECKING

from lanrith.build import assembly as build
from lanrith.build.release.signing import sign
from lanrith.contracts.release import release
from tests.vm.platform.vm import (
    INITIAL_SEQUENCE,
    PROJECT,
    SECTOR_BYTES,
    SEED_KEA_LEASE,
    STATE,
    boot,
    check_state,
    recovery_configuration,
    root,
    run,
    start_ssh_agent,
    upload,
    write_passphrase_hash,
)

if TYPE_CHECKING:
    from contextlib import ExitStack
    from pathlib import Path

    from tests.vm.platform.vm import Guest, ImageBuild

MIN_ROOT_SECTORS = 2


def serial_configuration(resources: ExitStack, secret: Path) -> dict:
    """Create SSH and serial credentials for a disposable recovery guest."""
    run('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(secret / 'ssh'))
    write_passphrase_hash(secret / 'serial.hash', b'disposable-passphrase')
    start_ssh_agent(resources, secret)
    value = recovery_configuration('/dev/disk/by-id/virtio-lanrith-qa-disk')
    value['administration']['serial'] = {'enabled': True, 'tty': 'ttyS0'}
    value['administration']['authorized_keys'] = [(secret / 'ssh.pub').read_text().strip()]
    return value


def accept_factory_install(guest: Guest) -> str:
    """Accept the first installed image and read its active ESP identity."""
    boot(guest, first=True)
    guest.ssh('sudo lanrith-runtime accept 9')
    program = (
        'import json,sys;sys.path.insert(0,"/usr/lib/lanrith");'
        'from lanrith.runtime.update import '
        'update;print(json.dumps(update.geometry("/dev/vda")))'
    )
    rows = json.loads(root(guest, 'python3 -I -c ' + shlex.quote(program)).stdout)
    esps = [r for r in rows if r.get('type') == 'c12a7328-f81f-11d2-ba4b-00a0c93ec93b']
    release.require(
        len(esps) == 1 and isinstance(esps[0].get('uuid'), str),
        'Synthetic installed ESP is ambiguous.',
    )
    return esps[0]['uuid']


def prepare_candidate(inputs: ImageBuild, first: Path, esp_uuid: str) -> tuple[Path, dict, Path]:
    """Bind the next signed deployment to the previous release and its observed ESP."""
    sys.stdout.write('Bound VM: building signed candidate with fallback binding.\n')
    sys.stdout.flush()
    second = inputs.workspace / 'image-10'
    candidate = build.assembly(
        inputs.configuration,
        inputs.base,
        second,
        version='0.1.0',
        sequence=10,
        certificate=inputs.signing_directory / 'test.crt',
        private_key=inputs.signing_directory / 'test.key',
        serial_hash=inputs.signing_directory / 'serial.hash',
        initrd_base=inputs.initrd,
        fallback_release=first,
        fallback_disk_by_id='/dev/disk/by-id/virtio-lanrith-qa-disk',
        fallback_esp_uuid=esp_uuid,
    )
    overlay = second / 'mkosi.images/initrd/mkosi.extra'
    return second, candidate, overlay


def stage_candidate(guest: Guest, inputs: ImageBuild, second: Path, candidate: dict) -> Path:
    """Sign the candidate, upload it and power off the guest after promotion."""
    build.run(second)
    update = inputs.workspace / 'update-10'
    build.update_payload(second, candidate, update)
    sign(update, inputs.signing_directory / 'test.key')
    release.verify(
        update,
        inputs.signing_directory / 'test.crt',
        policy=release.ReleasePolicy(purpose='update', image_id='lanrith'),
    )
    uploaded = upload(guest, update)
    guest.ssh('sudo lanrith-runtime promote ' + uploaded, timeout=900)
    guest.poweroff()
    return update


def damage_fallback_root(disk: Path, work: Path, first: Path, secret: Path) -> None:
    """Change one byte of the verified fallback root on the stopped disposable disk."""
    release.require(
        disk == work / 'installed.raw' and disk.is_file() and not disk.is_symlink(),
        'Synthetic target disk is unsafe.',
    )
    table = json.loads(run('sfdisk', '--json', str(disk)))['partitiontable']
    roots = [part for part in table['partitions'] if part.get('name') == 'l_9_root']
    release.require(
        table.get('sectorsize') == SECTOR_BYTES
        and len(roots) == 1
        and type(roots[0].get('start')) is int
        and roots[0]['start'] > 0
        and type(roots[0].get('size')) is int
        and roots[0]['size'] > MIN_ROOT_SECTORS,
        'Synthetic fallback partition is ambiguous.',
    )
    manifest = release.verify(
        first,
        secret / 'test.crt',
        policy=release.ReleasePolicy(purpose='update', image_id='lanrith'),
    )
    artifact = next(item for item in manifest['artifacts'] if item['role'] == 'root')
    expected_uuid = artifact['name'].removeprefix('lanrith_9_').removesuffix('.root.raw')
    release.require(
        roots[0].get('type', '').lower() == '4f68bce3-e8cd-4db1-96e7-fbcaf984b709'
        and roots[0].get('uuid', '').lower() == expected_uuid,
        'Synthetic fallback root differs from its signed identity.',
    )
    with (first / artifact['name']).open('rb') as signed:
        signed.seek(1024)
        expected = signed.read(1)
    with disk.open('r+b') as raw:
        offset = roots[0]['start'] * 512 + 1024
        raw.seek(offset)
        actual = raw.read(1)
        release.require(
            len(actual) == 1 and actual == expected,
            'Synthetic fallback byte differs before fault injection.',
        )
        raw.seek(offset)
        raw.write(bytes([actual[0] ^ 1]))
        raw.flush()
        os.fsync(raw.fileno())


def seed_fallback_state(guest: Guest) -> tuple[bytes, bytes]:
    """Seed the live lease and state markers and capture their identities before fallback."""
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
chmod 0600 /var/lib/lanrith/qualification-state/*
logger -t lanrith-qualification synthetic-persistent-state
journalctl --sync
systemctl start kea-dhcp4-server.service
""",
    )
    guest.ready()
    state_before = root(guest, STATE).stdout
    lease = json.loads(state_before.splitlines()[3])
    release.require('192.168.10.123' in lease, 'Synthetic DHCP lease was not seeded.')
    root(guest, 'printf synthetic-bound-state > /var/lib/lanrith/bound-probe')
    before = root(guest, 'sha256sum /var/lib/lanrith/bound-probe; cat /etc/machine-id').stdout
    return state_before, before


def expect_stalled_verifier(guest: Guest, report: dict) -> None:
    """Verify that an expired fallback verifier leaves the disposable guest in recovery."""
    guest.expect(rb'Automatic fallback diagnostic: os factory\.py:expired:[0-9]+')
    guest.expect(rb'Automatic fallback unavailable; holding for recovery\.')
    time.sleep(10)
    release.require(
        guest.process.poll() is None,
        'Synthetic timeout did not remain in recovery hold.',
    )
    report.update(
        result='pass',
        checks=[
            'test-only-gate-override',
            'signed-factory-install',
            'signed-bound-candidate',
            'test-only-stalled-verifier',
            'test-only-short-deadline',
            'emergency-fallback-deadline',
            'recovery-hold-observed',
        ],
    )


def expect_rejected_root(guest: Guest, report: dict) -> None:
    """Verify the diagnostic and recovery hold after corruption of the fallback root."""
    tree = ast.parse((PROJECT / 'lanrith/runtime/boot/early_failure.py').read_text())
    locations = [
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == 'require'
        and len(node.args) > 1
        and isinstance(node.args[1], ast.Constant)
        and node.args[1].value == 'Fallback partition differs from binding.'
    ]
    release.require(len(locations) == 1, 'Synthetic integrity check is ambiguous.')
    location = (
        'Automatic fallback diagnostic: verification early_failure.py:'
        'observe_bound_fallback:' + str(locations[0])
    ).encode()
    guest.expect_any([rb'Fallback partition differs from binding\.', re.escape(location)])
    guest.expect(rb'Automatic fallback unavailable; holding for recovery\.')
    time.sleep(10)
    release.require(
        guest.process.poll() is None,
        'Synthetic rejection did not remain in recovery hold.',
    )
    report.update(
        result='pass',
        checks=[
            'test-only-gate-override',
            'signed-factory-install',
            'signed-bound-candidate',
            'confirmed-fallback-byte-corruption',
            'actual-failure-handler-rejected-corruption',
            'recovery-hold-observed',
        ],
    )


def boot_accepted_fallback(guest: Guest, report: dict, before: bytes, state_before: bytes) -> None:
    """Wait for the reset and check the accepted deployment and its persistent state."""
    deadline = time.monotonic() + 600
    while guest.process.poll() is None and time.monotonic() < deadline:
        if b'Automatic fallback unavailable; holding for recovery.' in guest.buffer:
            report['diagnostic'] = json.loads(guest.diagnostic())
            msg = 'Synthetic fallback entered recovery hold.'
            raise release.ReleaseError(msg)
        time.sleep(0.2)
    if guest.process.poll() is None:
        report['diagnostic'] = json.loads(guest.diagnostic())
        msg = 'Synthetic fallback did not reboot.'
        raise release.ReleaseError(msg)
    diagnostic = json.loads(guest.diagnostic())
    release.require(
        any(
            event.get('event') == 'SHUTDOWN' and event.get('reason') == 'guest-reset'
            for event in diagnostic['qmp_events']
        ),
        'Synthetic failed candidate did not request a reboot: ' + json.dumps(diagnostic),
    )
    guest.close()
    sys.stdout.write('Fallback VM: booting the accepted prior image.\n')
    sys.stdout.flush()
    boot(guest)
    current = json.loads(guest.ssh('sudo lanrith-runtime status').stdout)
    release.require(
        current['deployment_sequence'] == INITIAL_SEQUENCE,
        'Synthetic fallback did not boot prior image.',
    )
    after = root(guest, 'sha256sum /var/lib/lanrith/bound-probe; cat /etc/machine-id').stdout
    release.require(before == after, 'Synthetic persistent state or identity changed.')
    check_state(guest, state_before, 'Fallback changed synthetic persistent state.')
    guest.poweroff()
