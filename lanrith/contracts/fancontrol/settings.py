"""Validate the thermal control manifest at compile time and on the router."""

import copy
import re
from collections.abc import Collection
from pathlib import PurePosixPath

from lanrith.contracts.release.release import canonical, require

NAME = re.compile(r'[a-z][a-z0-9_-]{0,47}\Z')
CHIP = re.compile(r'[A-Za-z0-9_-]{1,64}\Z')
TEMP = re.compile(r'temp[1-9][0-9]{0,2}_input\Z')
PWM = re.compile(r'pwm[1-9][0-9]?\Z')
TACH = re.compile(r'fan[1-9][0-9]?_input\Z')

MAX_DEVICE_PATH_LENGTH = 256
MAX_DEVICES_PER_KIND = 32
MAX_TEMPERATURE_CHANNELS = 128
MAX_MANIFEST_BYTES = 64 * 1024


def exact(value: dict, allowed: Collection[str], required: Collection[str] = ()) -> None:
    """Check that the manifest section has all its required fields and only recognized keys."""
    require(
        isinstance(value, dict) and set(required) <= set(value) <= set(allowed),
        'Invalid fan control fields.',
    )


def integer(value: object, minimum: int, maximum: int) -> None:
    """Check an inclusive manifest bound and reject JSON booleans."""
    require(
        type(value) is int and minimum <= value <= maximum, 'Invalid fan control numeric range.'
    )


def selector(value: dict) -> None:
    """Validate a stable sysfs selector for a hardware monitor."""
    exact(value, {'name', 'device'}, {'name'})
    require(
        isinstance(value['name'], str) and CHIP.fullmatch(value['name']), 'Invalid hwmon chip name.'
    )
    if 'device' in value:
        device = value['device']
        require(
            isinstance(device, str)
            and 1 <= len(device) <= MAX_DEVICE_PATH_LENGTH
            and re.fullmatch(r'[A-Za-z0-9_.:/+-]+', device)
            and not device.startswith('/')
            and str(PurePosixPath(device)) == device
            and not any(
                p in ('.', '..') or re.fullmatch(r'hwmon[0-9]+', p) for p in device.split('/')
            ),
            'Use a stable device path relative to /sys/devices.',
        )


def _validate_sensor(sensor: dict) -> None:
    exact(
        sensor,
        {'hwmon', 'interface', 'inputs', 'minimum_c', 'maximum_c'},
        {'minimum_c', 'maximum_c'},
    )
    require(('hwmon' in sensor) != ('interface' in sensor), 'Select one temperature device source.')
    if 'hwmon' in sensor:
        selector(sensor['hwmon'])
    else:
        require(
            isinstance(sensor['interface'], str)
            and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}', sensor['interface']),
            'Invalid NIC temperature interface.',
        )
    inputs = sensor.setdefault('inputs', 'all')
    require(
        inputs == 'all'
        or (
            isinstance(inputs, list)
            and 1 <= len(inputs) <= MAX_TEMPERATURE_CHANNELS
            and all(isinstance(i, str) and TEMP.fullmatch(i) for i in inputs)
            and len(set(inputs)) == len(inputs)
        ),
        'Invalid hwmon temperature channels.',
    )
    integer(sensor['minimum_c'], -20, 149)
    integer(sensor['maximum_c'], -19, 150)
    require(sensor['minimum_c'] < sensor['maximum_c'], 'Temperature thresholds must increase.')


def _validate_fan(fan: dict, sensors: dict) -> list[str]:
    exact(
        fan,
        {'hwmon', 'pwm', 'sensors', 'minimum_pwm', 'tachometer', 'minimum_rpm'},
        {'hwmon', 'pwm', 'sensors'},
    )
    selector(fan['hwmon'])
    require(isinstance(fan['pwm'], str) and PWM.fullmatch(fan['pwm']), 'Invalid PWM output.')
    integer(fan.setdefault('minimum_pwm', 128), 1, 254)
    selected = fan['sensors']
    require(
        isinstance(selected, list)
        and 1 <= len(selected) <= len(sensors)
        and all(isinstance(s, str) and s in sensors for s in selected)
        and len(set(selected)) == len(selected),
        'Fan references an unknown or duplicate temperature source.',
    )
    if 'tachometer' in fan:
        require(
            isinstance(fan['tachometer'], str) and TACH.fullmatch(fan['tachometer']),
            'Invalid fan tachometer channel.',
        )
        integer(fan.setdefault('minimum_rpm', 1), 1, 100000)
    else:
        require('minimum_rpm' not in fan, 'Minimum RPM requires a tachometer.')
    return selected


def validate(value: dict) -> dict:
    """Return a validated copy with defaults for the router fan controller."""
    value = copy.deepcopy(value)
    exact(
        value,
        {'schema', 'interval_seconds', 'startup_seconds', 'hysteresis_c', 'sensors', 'fans'},
        {'schema', 'sensors', 'fans'},
    )
    require(type(value['schema']) is int and value['schema'] == 1, 'Invalid fan control schema.')
    for key, default, lower, upper in (
        ('interval_seconds', 5, 1, 10),
        ('startup_seconds', 3, 1, 30),
        ('hysteresis_c', 3, 0, 20),
    ):
        integer(value.setdefault(key, default), lower, upper)
    sensors, fans = value['sensors'], value['fans']
    for entries in (sensors, fans):
        require(
            isinstance(entries, dict)
            and 1 <= len(entries) <= MAX_DEVICES_PER_KIND
            and all(isinstance(k, str) and NAME.fullmatch(k) for k in entries),
            'Fan control requires named sensors and fans.',
        )
    for sensor in sensors.values():
        _validate_sensor(sensor)

    used = set()
    for fan in fans.values():
        used.update(_validate_fan(fan, sensors))

    require(used == set(sensors), 'Every configured temperature source must affect a fan.')
    require(
        len(canonical(value)) <= MAX_MANIFEST_BYTES, 'Fan control contract exceeds its size bound.'
    )
    return value
