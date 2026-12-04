"""Control selected hwmon PWM outputs without network or compiler dependencies.

Only a short bootstrap runs as root. The loop owns pre-opened PWM descriptors
and drops to an otherwise unprivileged, dedicated account before controlling fans.
"""

import argparse
import grp
import json
import os
import pwd
import re
import signal
import socket
import stat
import sys
import threading
from collections.abc import Sequence
from contextlib import suppress
from pathlib import Path

from lanrith.contracts.fancontrol.settings import PWM, TACH, TEMP, integer, validate
from lanrith.contracts.release.release import canonical, read, require, unique

MAX_SYSFS_VALUE_BYTES = 256
MAX_SENSOR_CHIPS = 256
MAX_TEMPERATURE_INPUTS = 256


MANIFEST = Path('/usr/share/lanrith/fancontrol.json')


def load(path: Path = MANIFEST, *, owner: int = 0) -> dict:
    """Load the owner-protected fan control manifest and validate its compiled form."""
    info = path.lstat()
    require(
        stat.S_ISREG(info.st_mode) and info.st_uid == owner and not info.st_mode & 0o022,
        'Fan control manifest is not protected.',
    )
    raw = read(path, 65536)
    value = json.loads(raw, object_pairs_hook=unique)
    require(canonical(value) == raw, 'Fan control manifest is not canonical JSON.')
    validated = validate(value)
    require(validated == value, 'Fan control manifest is not fully compiled.')
    return validated


def text(path: Path) -> str:
    """Read a bounded ASCII value from a sysfs attribute."""
    with path.open('rb') as stream:
        raw = stream.read(257)
    require(0 < len(raw) <= MAX_SYSFS_VALUE_BYTES, 'Invalid hwmon reading length.')
    return raw.decode('ascii').strip()


def number(path: Path, lower: int, upper: int) -> int:
    """Read a decimal sysfs value and check its allowed range."""
    raw = text(path)
    require(re.fullmatch(r'-?[0-9]{1,9}', raw), 'Invalid hwmon numeric reading.')
    result = int(raw)
    integer(result, lower, upper)
    return result


class Hwmon:
    """Locate hardware monitors and their channels within the selected sysfs tree."""

    def __init__(self, sysfs: Path = Path('/sys')) -> None:
        """Select the sysfs tree used for chip and channel discovery."""
        self.root = sysfs.resolve(strict=True)
        self.devices = self.root / 'devices'

    def confined(self, path: Path) -> Path:
        """Resolve a hwmon path within the configured sysfs device tree."""
        resolved = path.resolve(strict=True)
        require(
            resolved.is_relative_to(self.devices), 'Hwmon device escapes the kernel device tree.'
        )
        return resolved

    def chips(self) -> list:
        """Enumerate hwmon chips and their stable device identities."""
        result = []
        for path in sorted((self.root / 'class/hwmon').glob('hwmon[0-9]*')):
            if not re.fullmatch(r'hwmon[0-9]+', path.name):
                continue
            chip = self.confined(path)
            # name and every attribute are files on this device, never arbitrary
            # filesystem links supplied by a writable configuration location.
            name = text(self.attribute(chip, 'name'))
            device = (
                self.confined(chip / 'device') if (chip / 'device').exists() else chip.parent.parent
            )
            require(device.is_relative_to(self.devices), 'Invalid hwmon parent device.')
            result.append((chip, name, device))
            require(len(result) <= MAX_SENSOR_CHIPS, 'Too many hwmon devices.')
        return result

    def match(self, selected: dict) -> list:
        """Select the hwmon chips matching the sensor or interface declaration."""
        if 'interface' in selected:
            device = self.confined(self.root / 'class/net' / selected['interface'] / 'device')
            return [
                chip
                for chip, _, parent in self.chips()
                if parent == device or parent.is_relative_to(device)
            ]
        match = selected['hwmon']
        device = self.devices / match['device'] if 'device' in match else None
        return [
            chip
            for chip, name, parent in self.chips()
            if name == match['name'] and (device is None or parent == device)
        ]

    def attribute(self, chip: Path, name: str) -> Path:
        """Resolve a chip attribute within that device's sysfs directory."""
        path = chip / name
        require(
            not path.is_symlink() and self.confined(path) == path and path.is_file(),
            'Invalid hwmon attribute.',
        )
        return path

    def temperatures(self, selected: dict) -> list:
        """Resolve the temperature input paths selected by a sensor declaration."""
        chips = self.match(selected)
        require(chips, 'A configured temperature device is missing.')
        result = []
        for chip in chips:
            names = selected['inputs']
            if names == 'all':
                names = [p.name for p in sorted(chip.glob('temp*_input')) if TEMP.fullmatch(p.name)]
            require(names, 'A configured device has no temperature inputs.')
            result.extend(self.attribute(chip, name) for name in names)
        require(len(result) <= MAX_TEMPERATURE_INPUTS, 'Too many temperature channels.')
        return result

    def inspect(self) -> list:
        """Read-only inventory for selecting build-time mappings; never probes PWM."""
        return [
            {
                'name': name,
                'device': device.relative_to(self.devices).as_posix(),
                'temperatures': [
                    {
                        'input': p.name,
                        'millidegrees_c': number(self.attribute(chip, p.name), -40000, 150000),
                        **(
                            {
                                'label': text(
                                    self.attribute(chip, p.name.replace('_input', '_label'))
                                )
                            }
                            if (chip / p.name.replace('_input', '_label')).exists()
                            else {}
                        ),
                    }
                    for p in sorted(chip.glob('temp*_input'))
                    if TEMP.fullmatch(p.name)
                ],
                'pwm': [p.name for p in sorted(chip.glob('pwm*')) if PWM.fullmatch(p.name)],
                'tachometers': [
                    p.name for p in sorted(chip.glob('fan*_input')) if TACH.fullmatch(p.name)
                ],
            }
            for chip, name, device in self.chips()
        ]


def reading(path: Path) -> int:
    """Read a temperature after checking the chip's fault and alarm indicators."""
    stem = path.name.removesuffix('_input')
    for suffix in ('_fault', '_alarm', '_crit_alarm', '_emergency_alarm'):
        flag = path.with_name(stem + suffix)
        if flag.exists():
            require(
                not flag.is_symlink() and number(flag, 0, 1) == 0,
                'Hwmon reports a sensor fault or alarm.',
            )
    return number(path, -40000, 150000)


class Output:
    """Control a fan PWM channel and monitor the tachometer when configured."""

    def __init__(self, hwmon: Hwmon, selected: dict) -> None:
        """Bind the selected fan to its hardware monitor."""
        self.descriptors = []
        self.pwm = self.enable = None
        chips = hwmon.match({'hwmon': selected['hwmon']})
        require(len(chips) == 1, 'Fan output device is missing or ambiguous.')
        chip = chips[0]
        self.path = hwmon.attribute(chip, selected['pwm'])
        # A missing tachometer must not prevent the usable PWM from being
        # opened and driven to its safe duty. Read validation happens later.
        self.tachometer = chip / selected['tachometer'] if 'tachometer' in selected else None
        try:
            self.pwm = self.open(self.path)
            enable = chip / (selected['pwm'] + '_enable')
            if enable.exists():
                self.enable = self.open(hwmon.attribute(chip, enable.name))
        except BaseException:
            self.close()
            raise

    def open(self, path: Path) -> int:
        """Open the PWM output and keep the descriptor for subsequent writes."""
        descriptor = os.open(path, os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
        self.descriptors.append(descriptor)
        return descriptor

    @staticmethod
    def write(descriptor: int, value: int) -> None:
        """Write a numeric setting to the preopened PWM attribute."""
        data = (str(value) + '\n').encode('ascii')
        os.lseek(descriptor, 0, os.SEEK_SET)
        require(os.write(descriptor, data) == len(data), 'Incomplete PWM write.')

    def full(self) -> None:
        """Set this fan to its full-speed fallback setting."""
        # Try preloading full duty before selecting manual mode, then verify it
        # after the switch. Never change polarity or PWM frequency.
        # Some drivers reject duty writes until manual mode is selected.
        with suppress(OSError):
            self.write(self.pwm, 255)
        if self.enable is not None:
            self.write(self.enable, 1)
        self.drive(255)

    def drive(self, value: int) -> None:
        """Apply the requested PWM duty cycle through the preopened outputs."""
        self.write(self.pwm, value)
        require(number(self.path, 0, 255) == value, 'PWM output did not accept its requested duty.')
        if self.enable is not None:
            os.lseek(self.enable, 0, os.SEEK_SET)
            require(
                os.read(self.enable, 32).strip() == b'1', 'PWM manual mode changed unexpectedly.'
            )

    def close(self) -> None:
        """Close the descriptors held for this fan output."""
        for descriptor in self.descriptors:
            os.close(descriptor)
        self.descriptors.clear()


def demand(temperature: int, selected: dict, minimum: int) -> int:
    """Interpolate the PWM duty between the declared temperature thresholds."""
    lower, upper = selected['minimum_c'] * 1000, selected['maximum_c'] * 1000
    if temperature <= lower:
        return minimum
    if temperature >= upper:
        return 255
    # Round up: a fractional cooling demand must never select a lower duty.
    return minimum + ((temperature - lower) * (255 - minimum) + (upper - lower) - 1) // (
        upper - lower
    )


class Controller:
    """Drive configured fan outputs from temperature readings and the thermal policy."""

    def __init__(self, policy: dict, hwmon: Hwmon) -> None:
        """Keep the policy and hardware monitor used by the control loop."""
        self.policy = validate(policy)
        self.hwmon = hwmon
        self.outputs = {}
        self.inputs = {}
        self.previous = {}

    def open(self) -> None:
        """Acquire the configured fan outputs and establish their startup settings."""
        errors = []
        for key, selected in self.policy['fans'].items():
            try:
                self.outputs[key] = Output(self.hwmon, selected)
            except (OSError, ValueError) as error:
                errors.append(error)
        paths = [output.path for output in self.outputs.values()]
        require(len(set(paths)) == len(paths), 'Two fan mappings resolve to the same PWM output.')
        # Set every output we could resolve safely to full speed even when a
        # different mapping is absent. Never guess among ambiguous candidates.
        self.full()
        require(not errors, 'A configured fan cannot be opened safely.')

    def prepare_inputs(self) -> None:
        """Resolve the sensor input paths needed by each declared fan."""
        self.inputs = {
            key: self.hwmon.temperatures(selected)
            for key, selected in self.policy['sensors'].items()
        }
        require(
            sum(map(len, self.inputs.values())) <= MAX_TEMPERATURE_INPUTS,
            'Too many monitored temperature channels.',
        )
        self.temperatures()

    def temperatures(self) -> dict:
        """Read the hottest selected temperature for each sensor."""
        result = {}
        for key, paths in self.inputs.items():
            current = max(reading(p) for p in paths)
            previous = self.previous.get(key, current)
            if current < previous and previous - current < self.policy['hysteresis_c'] * 1000:
                current = previous
            self.previous[key] = result[key] = current
        return result

    def tick(self) -> None:
        """Read sensors and tachometers and apply the resulting PWM settings."""
        try:
            temperatures = self.temperatures()
            for key, output in self.outputs.items():
                selected = self.policy['fans'][key]
                if output.tachometer is not None:
                    require(
                        reading(output.tachometer) >= selected['minimum_rpm'],
                        'A configured fan has stalled.',
                    )
                output.drive(
                    max(
                        demand(temperatures[s], self.policy['sensors'][s], selected['minimum_pwm'])
                        for s in selected['sensors']
                    )
                )
        except (OSError, ValueError):
            self.full()
            raise

    def full(self) -> None:
        """Apply the full-speed fallback to every acquired fan output."""
        errors = []
        for output in self.outputs.values():
            try:
                output.full()
            except (OSError, ValueError) as error:
                errors.append(error)
        require(not errors, 'Unable to set every configured fan to full speed.')

    def close(self) -> None:
        """Release each fan output held by the controller."""
        try:
            self.full()
        finally:
            for output in self.outputs.values():
                output.close()
            self.outputs.clear()


def drop_privileges() -> None:
    """Drop privileges after opening the required hardware attributes."""
    require(os.getuid() == os.geteuid() == 0, 'Fan control bootstrap requires root.')
    account = pwd.getpwnam('lanrith-fancontrol')
    group = grp.getgrnam('lanrith-fancontrol')
    require(
        account.pw_uid != 0
        and account.pw_gid != 0
        and account.pw_shell in ('/usr/sbin/nologin', '/sbin/nologin', '/bin/false')
        and group.gr_gid == account.pw_gid
        and not group.gr_mem
        and sum(entry.pw_uid == account.pw_uid for entry in pwd.getpwall()) == 1,
        'Fan control account is not isolated.',
    )
    os.setgroups([])
    os.setresgid(account.pw_gid, account.pw_gid, account.pw_gid)
    os.setresuid(account.pw_uid, account.pw_uid, account.pw_uid)
    require(
        os.getresuid() == (account.pw_uid,) * 3
        and os.getresgid() == (account.pw_gid,) * 3
        and not os.getgroups(),
        'Fan control failed to discard privileges.',
    )
    for line in Path('/proc/self/status').read_text().splitlines():
        if line.startswith(('CapInh:', 'CapPrm:', 'CapEff:', 'CapAmb:')):
            require(int(line.split()[1], 16) == 0, 'Fan control retained a process capability.')


def notify(message: str) -> None:
    """Send a status notification to the configured systemd socket."""
    destination = os.environ.get('NOTIFY_SOCKET')
    if destination:
        if destination.startswith('@'):
            destination = '\x00' + destination[1:]
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as stream:
            stream.sendto(message.encode('ascii'), destination)


def run(policy: dict, *, failsafe: bool = False) -> None:
    """Supervise the fan control loop and apply full speed during shutdown."""
    require(os.getuid() == os.geteuid() == 0, 'Fan control bootstrap requires root.')
    stop = threading.Event()
    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, lambda *_: stop.set())
    controller = Controller(policy, Hwmon())
    try:
        controller.open()
        drop_privileges()
        if failsafe:
            return
        controller.prepare_inputs()
        if stop.wait(policy['startup_seconds']):
            return
        controller.tick()
        notify('READY=1\nSTATUS=Monitoring configured temperature sources\nWATCHDOG=1')
        while not stop.wait(policy['interval_seconds']):
            controller.tick()
            notify('WATCHDOG=1')
    finally:
        controller.close()


def main(argv: Sequence[str] | None = None) -> int:
    """Dispatch sensor inspection, thermal control or the full-speed failsafe action."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('run', 'failsafe', 'inspect'))
    args = parser.parse_args(argv)
    try:
        if args.action == 'inspect':
            sys.stdout.write(json.dumps(Hwmon().inspect(), sort_keys=True, indent=2) + '\n')
        else:
            require(os.getuid() == os.geteuid() == 0, 'Fan control bootstrap requires root.')
            run(load(), failsafe=args.action == 'failsafe')
    except (OSError, ValueError, KeyError):
        # Kernel paths and arbitrary sensor contents never become log records.
        sys.stderr.write('Fan control fault; configured outputs require full-speed fallback.\n')
        return 1

    return 0


if __name__ == '__main__':
    sys.exit(main())
