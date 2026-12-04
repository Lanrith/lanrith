"""Bounded systemd control for the image's credential activation adapters."""

import subprocess
from collections.abc import Callable, Mapping, Sequence
from os import PathLike
from pathlib import Path


class Service:
    """Control a systemd unit and verify its state during activation."""

    def __init__(
        self, unit: str, error: Callable[[str, int], Exception], start_timeout: int = 40
    ) -> None:
        """Bind the unit name, error type and start deadline used for service operations."""
        self.unit, self.Error, self.start_timeout = unit, error, start_timeout

    @staticmethod
    def run(
        argv: Sequence[str | PathLike[str]],
        timeout: float,
        payload: bytes | None = None,
        *,
        capture: bool = False,
        env: Mapping[str, str] | None = None,
    ) -> subprocess.CompletedProcess:
        """Run the selected service management command with its timeout and optional input."""
        return subprocess.run(
            argv,
            input=payload,
            stdin=subprocess.DEVNULL if payload is None else None,
            stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
            env=env,
        )

    def _parse_status(self, raw: bytes) -> dict[str, str]:
        pairs = [line.split('=', 1) for line in raw.decode('ascii').splitlines()]
        values = dict(pairs)
        properties = {'ActiveState', 'SubState', 'MainPID', 'ControlGroup'}
        if (
            len(pairs) != len(properties)
            or set(values) != properties
            or not values['MainPID'].isascii()
            or not values['MainPID'].isdigit()
            or values['ControlGroup'] not in {'', '/system.slice/' + self.unit}
        ):
            raise ValueError
        return values

    def status(self) -> dict:
        """Read the unit state, main process and control group from systemd."""
        result = self.run(
            [
                '/usr/bin/systemctl',
                'show',
                self.unit,
                '--no-pager',
                '--property=ActiveState,SubState,MainPID,ControlGroup',
            ],
            10,
            capture=True,
        )
        if result.returncode:
            msg = 'Service state could not be inspected.'
            raise self.Error(msg, 70)
        try:
            return self._parse_status(result.stdout)
        except (ValueError, UnicodeError) as error:
            msg = 'Service state was malformed or unsupported.'
            raise self.Error(msg, 70) from error

    def stop(self) -> None:
        """Stop the consuming unit before changing its credential files."""
        if self.run(['/usr/bin/systemctl', 'stop', self.unit], 40).returncode:
            msg = 'Service could not be stopped; credentials were preserved.'
            raise self.Error(msg, 70)
        state = self.status()
        if (
            state['ActiveState'] not in {'inactive', 'failed'}
            or state['MainPID'] != '0'
            or state['SubState'] not in {'dead', 'failed'}
        ):
            msg = 'Service is not stopped; credentials were preserved.'
            raise self.Error(msg, 70)
        if state['ControlGroup']:
            path = Path('/sys/fs/cgroup') / state['ControlGroup'].lstrip('/') / 'cgroup.events'
            try:
                fields = dict(line.split() for line in path.read_text().splitlines())
                if fields.get('populated') != '0':
                    msg = 'Service workers remain; credentials were preserved.'
                    raise self.Error(msg, 70)
            except FileNotFoundError:
                pass

    def start(self) -> None:
        """Start the consuming unit within its configured deadline."""
        if self.run(['/usr/bin/systemctl', 'start', self.unit], self.start_timeout).returncode:
            msg = 'Service did not start successfully.'
            raise self.Error(msg, 69)
