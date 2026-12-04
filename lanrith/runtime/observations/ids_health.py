"""Read bounded Suricata counter snapshots for metrics."""

import json
import pwd
import stat
import time
from pathlib import Path

from lanrith.contracts.release.release import read

OBSERVATION_DIRECTORY_MODE = 0o755

OUTPUT = Path('/run/lanrith-ids-observer/stats.json')

FIELDS = {
    'capture_packets': ('capture', 'kernel_packets'),
    'kernel_drops': ('capture', 'kernel_drops'),
    'capture_errors': ('capture', 'errors'),
    'tcp_reassembly_gaps': ('tcp', 'reassembly_gap'),
    'tcp_session_memcap_drops': ('tcp', 'ssn_memcap_drop'),
    'tcp_segment_memcap_drops': ('tcp', 'segment_memcap_drop'),
    'flow_emergencies': ('flow', 'emerg_mode_entered'),
}

MAX_AGE = 75

MAX_CLOCK_SKEW_SECONDS = 5


def integer(value: object) -> bool:
    """Check that an IDS counter fits the nonnegative signed 64-bit range."""
    return type(value) is int and 0 <= value < 2**63


def counters(record: dict) -> bool:
    """Validate the field names and integer values in the IDS counter record."""
    return (
        isinstance(record, dict)
        and set(record) == FIELDS.keys()
        and all(integer(value) for value in record.values())
    )


def read_observation(path: Path = OUTPUT) -> dict:
    """Read the published observation and verify its fields and freshness."""
    user = pwd.getpwnam('lanrith-ids-observer')
    parent = path.parent.lstat()
    if (
        parent.st_uid != user.pw_uid
        or not stat.S_ISDIR(parent.st_mode)
        or stat.S_IMODE(parent.st_mode) != OBSERVATION_DIRECTORY_MODE
    ):
        msg = 'Invalid sensor observation directory'
        raise ValueError(msg)
    state = json.loads(read(path, 4096))
    if (
        set(state) != {'monotonic_ns', 'timestamp', 'totals', 'delta'}
        or not integer(state['monotonic_ns'])
        or not integer(state['timestamp'])
        or not -MAX_CLOCK_SKEW_SECONDS <= time.time() - state['timestamp'] <= MAX_AGE
        or not 0 <= time.monotonic_ns() - state['monotonic_ns'] <= MAX_AGE * 10**9
        or not counters(state['totals'])
        or (state['delta'] is not None and not counters(state['delta']))
    ):
        msg = 'Invalid or stale sensor observation'
        raise ValueError(msg)
    return state
