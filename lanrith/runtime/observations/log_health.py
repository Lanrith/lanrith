"""Read Alloy delivery and pipeline health records."""

import pwd
import re
import time
from pathlib import Path

from lanrith.runtime.records import decode, exact, read

QUEUE_CAPACITY_BYTES = 67_108_864

RUNTIME = Path('/run/lanrith-logs')

OBSERVATION = RUNTIME / 'health.json'

COUNTERS = {
    'queue_capacity_bytes': 'otelcol_exporter_queue_capacity',
    'queue_size_bytes': 'otelcol_exporter_queue_size',
    'enqueue_failed_records': 'otelcol_exporter_enqueue_failed_log_records_total',
    'send_failed_records': 'otelcol_exporter_send_failed_log_records_total',
}

LOCAL_COUNTERS = {
    'local_sent_records': 'otelcol_exporter_sent_log_records_total',
    'local_failed_records': 'otelcol_exporter_send_failed_log_records_total',
}


class LogsRuntimeError(ValueError):
    """The compiled delivery contract or protected credential differs."""


def read_observation(
    path: Path = OBSERVATION,
    *,
    owner: int | None = None,
    now: int | None = None,
    boot_id: str | None = None,
) -> dict:
    """Read a published log health record and validate its bounds."""
    owner = pwd.getpwnam('alloy').pw_uid if owner is None else owner
    boot_id = (
        Path('/proc/sys/kernel/random/boot_id').read_text().strip() if boot_id is None else boot_id
    )
    value = decode(read(path, 4096, owner=owner), 4096)
    fields = (
        set(LOCAL_COUNTERS)
        if isinstance(value, dict) and set(value) & LOCAL_COUNTERS.keys()
        else set()
    )
    epoch = {'producer_epoch'} if isinstance(value, dict) and 'producer_epoch' in value else set()
    value = exact(
        value,
        {'schema', 'boot_id', 'observed_monotonic_ns', *COUNTERS, *fields, *epoch},
        'Log observation',
    )
    if epoch and (
        not fields
        or not isinstance(value['producer_epoch'], str)
        or re.fullmatch(r'[a-f0-9]{32}', value['producer_epoch']) is None
    ):
        msg = 'Local log producer epoch differs.'
        raise LogsRuntimeError(msg)
    # A concurrent atomic publication can be newer than a clock sampled before
    # opening the file. Compare against the time after this snapshot was read.
    now = time.monotonic_ns() if now is None else now
    if (
        type(value['schema']) is not int
        or value['schema'] != 1
        or value['boot_id'] != boot_id
        or type(value['observed_monotonic_ns']) is not int
        or value['observed_monotonic_ns'] < 0
        or not 0 <= now - value['observed_monotonic_ns'] <= 15 * 10**9
        or not all(
            type(value[key]) is int and 0 <= value[key] < 2**63 for key in {*COUNTERS, *fields}
        )
        or value['queue_capacity_bytes'] != QUEUE_CAPACITY_BYTES
        or value['queue_size_bytes'] > value['queue_capacity_bytes']
    ):
        msg = 'Log observation is stale or differs from the compiled queue.'
        raise LogsRuntimeError(msg)
    return value
