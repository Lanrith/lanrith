"""Run the boot observer against the fixture health plan inside its systemd unit."""

import os
import sys
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import TypeVar

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
    sys.path.insert(0, '/usr/lib/lanrith')

from lanrith.runtime.update import operations as runtime
from lanrith.runtime.update import update
from tests.native.boot import unit_readiness

_Result = TypeVar('_Result')
WORK = Path('/run/observation-fixture')
REQUIRED = ['fixture-required.service', 'fixture-core.service', 'fixture-network.service']
PLAN = {
    'schema': 1,
    'units': REQUIRED,
    'interfaces': [{'name': 'lo', 'addresses': ['127.0.0.1']}],
    'probes': [],
}


def until(call: Callable[[], _Result | None], timeout: int = 20) -> _Result:
    """Wait for the boot observer until its result becomes available or the deadline expires."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = call()
        if value:
            return value
        time.sleep(0.1)
    msg = 'Fixture deadline expired'
    raise AssertionError(msg)


def fixture_cli(arguments: Sequence[str]) -> int:
    """Record health check invocations while serving the guest command line."""

    def check(_value: dict) -> None:
        # Native tools guest has no signed root, ESP or TPM. Exercise actual
        # mandatory unit and interface checks inside the normal health attempt.
        with (WORK / 'invocations').open('a') as stream:
            stream.write(str(os.getpid()) + '\n')
        unit_readiness.check(REQUIRED)
        hold = os.environ.get('FIXTURE_HOLD') or ('service' if (WORK / 'delay').exists() else None)
        if hold:
            (WORK / ('entered-' + hold)).touch()
            until((WORK / ('release-' + hold)).exists, timeout=25)

    runtime.check_health = check
    runtime.boot_esp = lambda _value: WORK / 'esp'
    default_entry = update.default_entry
    update.default_entry = lambda *_args: default_entry(WORK / 'default')
    return runtime.main(arguments)


if __name__ == '__main__':
    sys.exit(fixture_cli(sys.argv[1:]))
