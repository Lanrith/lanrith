"""Drive Newt dialogs on the physical console selected for installation."""

import hashlib
import os
import select
import subprocess
import termios
from collections import Counter
from collections.abc import Callable, Iterator, Sequence
from contextlib import ExitStack, contextmanager
from fnmatch import fnmatchcase
from pathlib import Path
from typing import BinaryIO

from lanrith.contracts.release.release import require
from lanrith.runtime.factory.deadline import OPERATOR_SECONDS, extend_startup, input_deadline
from lanrith.runtime.update.update import command

BLOCK_BYTES = 1024 * 1024
MAX_RESPONSE_BYTES = 65536


def label(value: object) -> str:
    """Render a hardware-provided name as a single printable line."""
    return ''.join(c if c.isprintable() else '?' for c in str(value or ''))


class Wizard:
    """Show menus, private entry fields and progress on the active TTY."""

    def __init__(self, terminals: dict[int, BinaryIO]) -> None:
        """Open the first screen on every authorized console until one responds."""
        self.terminals = terminals

    @staticmethod
    def environment(terminal: BinaryIO) -> dict[str, str]:
        """Select the terminfo entry for the monitor or serial port."""
        return {
            'TERM': 'linux' if os.ttyname(terminal.fileno()) == '/dev/tty1' else 'vt100',
            'LC_ALL': 'C.UTF-8',
        }

    def dialog(self, title: str, *options: str, pass_fds: tuple[int, ...] = ()) -> str | None:
        """Keep the first responding console for subsequent screens and secrets."""
        extend_startup(OPERATOR_SECONDS)
        args = [
            '/usr/bin/whiptail',
            '--clear',
            '--backtitle',
            'Lanrith installer',
            '--title',
            title,
            '--output-fd',
            '2',
            *options,
        ]
        with input_deadline(), ExitStack() as stack:
            dialogs = {}
            for fd, terminal in self.terminals.items():
                response = stack.enter_context(os.fdopen(os.memfd_create('lanrith-dialog'), 'w+b'))
                termios.tcflush(fd, termios.TCIFLUSH)
                stack.callback(termios.tcsetattr, fd, termios.TCSANOW, termios.tcgetattr(fd))
                process = stack.enter_context(
                    subprocess.Popen(
                        args,
                        stdin=terminal,
                        stdout=terminal,
                        stderr=response,
                        env=self.environment(terminal),
                        pass_fds=pass_fds,
                    )
                )
                stack.callback(process.kill)
                ready = os.pidfd_open(process.pid)
                stack.callback(os.close, ready)
                dialogs[ready] = fd, process, response

            ready = select.select(list(dialogs), [], [])[0][0]
            owner, process, response = dialogs[ready]
            status = process.wait()
            response.seek(0)
            answer = response.read(MAX_RESPONSE_BYTES + 1)
            require(len(answer) <= MAX_RESPONSE_BYTES, 'Installation input is too long.')

        for fd, terminal in self.terminals.items():
            if fd != owner:
                terminal.write(
                    b'\x1b[0m\x1b[2J\x1b[HInstallation continues on another console.\r\n'
                )
        self.terminals = {owner: self.terminals[owner]}
        if status in (1, 255):
            return None
        require(status == 0, 'The installation dialog could not run.')
        return answer.decode()

    def recovery_key(self, key: str, *, boot_key: bool) -> None:
        """Display the tested key privately until the operator confirms storage."""
        with os.fdopen(os.memfd_create('lanrith-recovery-key'), 'w+b') as note:
            message = (
                'Enter this key to unlock encrypted state at every boot.'
                if boot_key
                else 'Use this key to unlock encrypted state during recovery.'
            )
            note.write(
                f'{message}\n\n{key}\n\nSave a copy somewhere you can access offline.'.encode()
            )
            note.flush()
            while (
                self.dialog(
                    'Offline recovery key',
                    '--ok-button',
                    'I saved the key',
                    '--textbox',
                    f'/proc/self/fd/{note.fileno()}',
                    '14',
                    '78',
                    pass_fds=(note.fileno(),),
                )
                is None
            ):
                pass

    def password(self, message: str) -> str:
        """Read a hidden field without passing its value in command arguments."""
        answer = self.dialog('Unlock', '--passwordbox', message, '10', '68')
        require(answer is not None, 'Installation cancelled before writing.')
        return answer

    def rescan(self, message: str) -> None:
        """Explain a failed check and let the operator retry or cancel."""
        require(
            self.dialog(
                'Hardware check',
                '--scrolltext',
                '--yes-button',
                'Rescan',
                '--no-button',
                'Cancel',
                '--yesno',
                message,
                '18',
                '72',
            )
            is not None,
            'Installation cancelled before writing.',
        )

    @contextmanager
    def progress(self, phase: str) -> Iterator[Callable[[int], None]]:
        """Show measured byte progress on the active screen."""
        with ExitStack() as stack:
            gauges = []
            for terminal in self.terminals.values():
                # whiptail reads percentages from stdin and opens /dev/tty for Newt.
                # Give it a private controlling PTY without taking over the operator's UART.
                master, slave = os.openpty()
                stack.callback(os.close, master)
                stack.callback(os.close, slave)
                termios.tcsetwinsize(slave, termios.tcgetwinsize(terminal))
                reader, writer = os.pipe()
                stack.callback(os.close, reader)
                feed = stack.enter_context(os.fdopen(writer, 'wb', buffering=0))
                gauge = stack.enter_context(
                    subprocess.Popen(
                        [
                            '/usr/bin/setsid',
                            '--ctty',
                            '/bin/sh',
                            '-c',
                            'exec "$@" <"/proc/self/fd/$0"',
                            str(reader),
                            '/usr/bin/whiptail',
                            '--clear',
                            '--backtitle',
                            'Lanrith installer',
                            '--title',
                            phase,
                            '--gauge',
                            '',
                            '8',
                            '68',
                            '0',
                        ],
                        stdin=slave,
                        stdout=terminal,
                        stderr=subprocess.DEVNULL,
                        pass_fds=(reader,),
                        env=self.environment(terminal),
                    )
                )
                stack.callback(gauge.kill)
                gauges.append((gauge, feed))

            def update(percent: int) -> None:
                for _, feed in gauges:
                    feed.write(f'{percent}\n'.encode())

            yield update
            for gauge, feed in gauges:
                feed.close()
                require(
                    gauge.wait(timeout=10) == 0, 'Installation progress could not be displayed.'
                )


def network_checks(interfaces: Sequence[dict], sysfs: Path = Path('/sys/class/net')) -> list[str]:
    """Match selectors before renaming or binding any physical device."""
    devices = {}
    for device in sorted(sysfs.iterdir()):
        if device.name == 'lo':
            continue
        driver = device / 'device/driver'
        properties = command(['udevadm', 'info', '--query=property', '--path', str(device)])
        observed = dict(line.split('=', 1) for line in properties.splitlines() if '=' in line)
        devices[device.name] = {
            'mac': (device / 'address').read_text().strip().lower(),
            'path': observed.get('ID_PATH', ''),
            'driver': driver.resolve().name if driver.exists() else '',
        }
    matches = {}
    for interface in interfaces:
        kind, selector = next(iter(interface['match'].items()))
        matches[interface['name']] = [
            name
            for name, facts in devices.items()
            if facts[kind] and fnmatchcase(facts[kind], selector)
        ]
    counts = Counter(name for group in matches.values() for name in group)
    issues = [
        f'{item["name"]} expects {item["match"]}, matched: '
        f'{", ".join(matches[item["name"]]) or "none"}'
        for item in interfaces
        if len(matches[item['name']]) != 1 or counts[matches[item['name']][0]] != 1
    ]
    if issues:
        issues.append('Detected network ports:')
        issues.extend(
            '  '.join(
                label(field) for field in (name, facts['mac'], facts['driver'], facts['path'])
            )
            for name, facts in devices.items()
        )
        if not devices:
            issues.append('none')
    return issues


def transfer(
    source: BinaryIO, size: int, update: Callable[[int], None], destination: BinaryIO | None = None
) -> str:
    """Hash exactly the signed length and report progress in whole percentages."""
    digest = hashlib.sha256()
    copied, previous = 0, -1
    while copied < size:
        block = source.read(min(size - copied, BLOCK_BYTES))
        require(block, 'Installation image is truncated.')
        if destination is not None:
            require(destination.write(block) == len(block), 'Incomplete target disk write.')
        digest.update(block)
        copied += len(block)
        percent = copied * 100 // size
        if percent != previous:
            update(percent)
            previous = percent
    return digest.hexdigest()
