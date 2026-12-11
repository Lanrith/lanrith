#!/usr/bin/env python3
"""Test real VGA keyboard and UART provisioning without disks, networking or keys.

This direct-kernel drill qualifies terminal behavior, not Secure Boot or storage.
The signed factory/A/B profiles in vm.py cover those separate boundaries.
"""

import argparse
import copy
import json
import os
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from tarfile import TarInfo
from typing import BinaryIO

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
import select

from lanrith.build.executables import build_tool
from lanrith.build.recovery import media_policy
from lanrith.build.runtime_files import FACTORY_MODULES, install_modules
from lanrith.contracts.release.release import canonical, file_record, require

PROJECT = Path(__file__).resolve().parents[3]
PROBE = r"""
import getpass, json, os, sys, termios
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

sys.path.insert(0, '/usr/lib/lanrith')
from lanrith.runtime.factory.factory_console import Consoles, require_physical_input

from lanrith.runtime.factory.wizard import Wizard

installed = json.loads(Path('/usr/share/lanrith/installed.json').read_bytes())
report = open('/dev/ttyS1', 'w', buffering=1)


def note(**value):
    report.write('LANRITH-CONSOLE-QA ' + json.dumps(value) + '\n')


def private():
    require_physical_input(installed)
    print('SYNTHETIC-PRIVATE-MATERIAL', flush=True)
    assert getpass.getpass('Private input: ') == 'synthetic-passphrase'


try:
    with Consoles(installed) as console:
        console.write('VM-DISK-CHOICES synthetic-disk\n')
        assert b'VM-DISK-CHOICES' in Path('/dev/vcs1').read_bytes()
        note(stage='choices', monitor_visible=True)
        with console.screens() as terminals:
            ui = Wizard(terminals)
            note(stage='password')
            assert ui.password('Unlock synthetic media') == 'synthetic-unlock'
            note(stage='review')
            assert ui.dialog('Review', '--defaultno', '--no-button','Back','--yes-button',
                             'Erase and install', '--yesno', 'Confirm synthetic disk',
                             '10', '68') is None
            (console.owner,) = ui.terminals
        note(stage='back')
        console.private(private)
        owner = console.devices[console.owner][0]
        visible = b'SYNTHETIC-PRIVATE-MATERIAL' in Path('/dev/vcs1').read_bytes()
        assert visible == (owner == '/dev/tty1')
        console.write('VM-PUBLIC-COMPLETE\n')
        note(result='pass', owner=owner, private_monitor_visible=visible)
except BaseException as error:
    trace = error.__traceback__
    while trace.tb_next:
        trace = trace.tb_next
    note(
        result='fail',
        category=type(error).__name__,
        file=Path(trace.tb_frame.f_code.co_filename).name,
        line=trace.tb_lineno,
    )
"""


def prepare(base: Path, initrd: Path, work: Path) -> None:
    """Stage the factory console kernel and initrd for the selected guest."""
    root = work / 'root'
    root.mkdir()

    # Convert the admitted base's absolute symlinks to equivalent in-tree
    # relative links before using Python's traversal-safe extraction filter.
    def relative_link(member: TarInfo) -> TarInfo:
        if member.issym() and member.linkname.startswith('/'):
            member = copy.copy(member)
            parent = root / Path(member.name).parent
            member.linkname = os.path.relpath(root / member.linkname.lstrip('/'), parent)
        return member

    with tarfile.open(initrd) as archive:
        archive.extractall(root, members=map(relative_link, archive), filter='data')
    with tarfile.open(base) as archive:
        kernels = [
            item
            for item in archive.getmembers()
            if item.isfile()
            and item.name.startswith('./usr/lib/modules/')
            and item.name.endswith('/vmlinuz')
        ]
        require(len(kernels) == 1, 'Expected one kernel in the admitted base.')
        (work / 'vmlinuz').write_bytes(archive.extractfile(kernels[0]).read())
        modules = [
            item for item in archive.getmembers() if item.name.startswith('./usr/lib/modules/')
        ]
        archive.extractall(root, members=map(relative_link, modules), filter='data')
    library = root / 'usr/lib/lanrith/lanrith'
    library.mkdir(parents=True)
    install_modules(library, FACTORY_MODULES)
    installed = root / 'usr/share/lanrith/installed.json'
    installed.parent.mkdir(parents=True, exist_ok=True)
    consoles = media_policy.specifications({'console': 'tty0', 'recovery_console': 'ttyS0'})
    installed.write_bytes(canonical({'factory_consoles': consoles}))

    (root / 'probe.py').write_text(PROBE)
    (root / 'qa-init').write_text(
        '#!/bin/sh\n'
        'mount -t proc proc /proc\nmount -t sysfs sysfs /sys\nmount -t devtmpfs devtmpfs /dev\n'
        'mkdir -p /dev/pts /run\nmount -t devpts devpts /dev/pts\n'
        'modprobe atkbd\nmodprobe i8042\n'
        'python3 /probe.py\npoweroff -f\n'
    )
    (root / 'qa-init').chmod(0o755)
    names = [b'.'] + [os.fsencode(str(path.relative_to(root))) for path in root.rglob('*')]
    with (work / 'initrd').open('wb') as output:
        subprocess.run(
            [build_tool('cpio'), '--null', '-o', '--format=newc', '--quiet', '--owner=0:0'],
            cwd=root,
            input=b'\0'.join(names) + b'\0',
            stdout=output,
            check=True,
        )
    shutil.rmtree(root)


def connect(path: Path, process: subprocess.Popen) -> socket.socket:
    """Connect to a fixture console while checking the emulator has not exited."""
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        client = socket.socket(socket.AF_UNIX)
        try:
            client.connect(os.path.relpath(path))
            client.settimeout(0.5)
        except OSError:
            client.close()
            require(process.poll() is None, 'Console VM stopped during startup.')
            time.sleep(0.1)
        else:
            return client
    msg = 'Console VM socket did not appear.'
    raise RuntimeError(msg)


def _factory_qemu_arguments(owner: str, work: Path) -> tuple[list, Path]:
    profile = work / owner
    profile.mkdir()
    args = [
        build_tool('qemu-system-x86_64'),
        '-accel',
        'kvm',
        '-accel',
        'tcg',
        '-m',
        '1024',
        '-smp',
        '2',
        '-display',
        'none',
        '-nic',
        'none',
        '-no-reboot',
        '-kernel',
        str((work / 'vmlinuz').resolve()),
        '-initrd',
        str((work / 'initrd').resolve()),
        '-append',
        'rdinit=/qa-init console=tty0 quiet panic=-1',
        '-qmp',
        'unix:qmp,server=on,wait=off',
        '-serial',
        'unix:serial,server=on,wait=off',
        '-serial',
        'unix:report,server=on,wait=off',
    ]
    return args, profile


def _check_console_ownership(
    owner: str, expect: Callable, report: socket.socket, buffers: dict, serial: socket.socket
) -> None:
    expected = '/dev/ttyS0' if owner == 'serial' else '/dev/tty1'
    expect(
        report,
        json.dumps(
            {'result': 'pass', 'owner': expected, 'private_monitor_visible': owner == 'monitor'}
        ).encode(),
    )
    require(
        json.dumps(expected).encode() in buffers[report],
        'The wrong physical console owned provisioning.',
    )
    require(
        (b'SYNTHETIC-PRIVATE-MATERIAL' in buffers[serial]) == (owner == 'serial'),
        'Private output crossed physical consoles.',
    )
    require(
        all(
            secret not in buffers[serial]
            for secret in (b'synthetic-passphrase', b'synthetic-unlock')
        ),
        'Secret input was echoed.',
    )


@dataclass
class _ConsoleOutput:
    """Buffer serial and monitor output until an expected message arrives."""

    buffers: dict
    readers: set
    process: subprocess.Popen
    report: socket.socket

    def expect(self, client: socket.socket, marker: bytes, timeout: int = 120) -> None:
        deadline = time.monotonic() + timeout
        while marker not in self.buffers[client] and time.monotonic() < deadline:
            for source in select.select(list(self.readers), [], [], 0.2)[0]:
                data = source.recv(65536)
                if data:
                    self.buffers[source] += data
                else:
                    self.readers.remove(source)
            if marker in self.buffers[client]:
                return
            require(
                self.readers and self.process.poll() is None,
                'Console VM exited before the expected event. Report: '
                + self.buffers[self.report].decode(errors='replace'),
            )
        require(marker in self.buffers[client], 'Console VM event timed out: ' + marker.decode())


def _qmp_command(
    qmp: socket.socket, qmp_file: BinaryIO, command: str, arguments: dict | None = None
) -> None:
    qmp.sendall(json.dumps({'execute': command, 'arguments': arguments or {}}).encode() + b'\n')
    while True:
        result = json.loads(qmp_file.readline())
        require('error' not in result, 'QEMU console control failed.')
        if 'return' in result:
            return


def _exercise_widgets(
    output: _ConsoleOutput, owner: str, serial: socket.socket, enter: Callable[[str], None]
) -> None:
    """Unlock a private field and accept the review dialog's safe default."""
    report = output.report
    output.expect(report, b'"monitor_visible": true')
    output.expect(report, b'"stage": "password"')
    if owner == 'serial':
        output.expect(serial, b'Unlock synthetic media')
    else:
        time.sleep(1)
    enter('synthetic-unlock')
    output.expect(report, b'"stage": "review"')
    if owner == 'serial':
        output.expect(serial, b'Erase and install')
    else:
        time.sleep(1)
    enter('')
    output.expect(report, b'"stage": "back"')
    output.expect(serial, b'Private provisioning continues only')
    if owner == 'serial':
        output.expect(serial, b'Private input: ')
    else:
        # The VGA private prompt is deliberately absent from serial output.
        time.sleep(1)
    enter('synthetic-passphrase')


def run_profile(work: Path, owner: str) -> dict:
    """Boot the factory profile and verify its serial ownership and console behavior."""
    args, profile = _factory_qemu_arguments(owner, work)
    with (profile / 'qemu.stderr').open('wb') as errors:
        process = subprocess.Popen(
            args, cwd=profile, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=errors
        )
    sockets = []
    qmp_file = None
    try:
        qmp, serial, report = [
            connect(profile / name, process) for name in ('qmp', 'serial', 'report')
        ]
        sockets += [qmp, serial, report]
        qmp_file = qmp.makefile('rb')
        qmp.settimeout(10)
        json.loads(qmp_file.readline())

        _qmp_command(qmp, qmp_file, 'qmp_capabilities')
        buffers = {serial: b'', report: b''}
        readers = set(buffers)

        output = _ConsoleOutput(buffers, readers, process, report)

        def enter(text: str) -> None:
            if owner == 'serial':
                serial.sendall(text.encode() + b'\r')
            else:
                for character in text + '\n':
                    key = {'-': 'minus', '\n': 'ret'}.get(character, character)
                    _qmp_command(
                        qmp,
                        qmp_file,
                        'human-monitor-command',
                        {'command-line': 'sendkey ' + key + ' 10'},
                    )
                    time.sleep(0.025)

        _exercise_widgets(output, owner, serial, enter)
        _check_console_ownership(owner, output.expect, report, buffers, serial)
        qmp_file.close()
        return {
            'owner': owner,
            'result': 'pass',
            'choices_visible_on_monitor_and_serial': True,
            'private_output_on_selected_console_only': True,
        }
    finally:
        if qmp_file is not None:
            qmp_file.close()
        for client in sockets:
            client.close()
        if process.poll() is None:
            process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def main() -> None:
    """Exercise factory provisioning prompts through the guest keyboard and serial console."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base', type=Path, required=True)
    parser.add_argument('--initrd-base', type=Path, required=True)
    parser.add_argument('--work-parent', type=Path, required=True)
    parser.add_argument('--result', type=Path, required=True)
    args = parser.parse_args()
    record = {
        'schema': 1,
        'scope': 'physical-console-drivers-only',
        'result': 'fail',
        'profiles': [],
        'source_sha256': file_record(PROJECT / 'lanrith/runtime/factory/factory_console.py')[
            'sha256'
        ],
    }
    try:
        with tempfile.TemporaryDirectory(prefix='console-vm-', dir=args.work_parent) as directory:
            work = Path(directory)
            prepare(args.base, args.initrd_base, work)
            for owner in ('serial', 'monitor'):
                record['profiles'].append(run_profile(work, owner))
                sys.stdout.write(
                    str('Real VGA/UART ' + owner + ' console qualification passed.') + '\n'
                )
                sys.stdout.flush()
        record['result'] = 'pass'
    finally:
        args.result.write_bytes(canonical(record))


if __name__ == '__main__':
    main()
