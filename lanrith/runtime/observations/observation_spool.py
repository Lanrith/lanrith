"""Bounded temporary metadata spool shared by optional core observers."""

import json
import os
import re
import stat
import tempfile
import time
import uuid
from collections.abc import Iterable
from pathlib import Path

SPOOL_FILE_MODE = 0o640
SPOOL_DIRECTORY_MODE = 0o750
MAX_SPOOL_FILES = 8
MAX_SPOOL_ENTRIES = 12


LIMIT = 1024 * 1024
LINE = 16384
MAX = 2**63 - 1


def regular(path: Path, *, maximum: int = LIMIT) -> bytes:
    """Read a bounded regular observation file through a descriptor that rejects symlinks."""
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_gid != os.getegid()
            or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != SPOOL_FILE_MODE
            or info.st_size > maximum
        ):
            msg = 'Observation file custody differs.'
            raise ValueError(msg)
        return os.read(descriptor, maximum + 1)
    finally:
        os.close(descriptor)


def _verify_directory(path: Path) -> None:
    for parent in path.parents:
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            msg = 'Observation ancestor differs.'
            raise ValueError(msg)
    info = path.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_gid != os.getegid()
        or stat.S_IMODE(info.st_mode) != SPOOL_DIRECTORY_MODE
    ):
        msg = 'Observation directory custody differs.'
        raise ValueError(msg)


def _write_record(descriptor: int, data: bytes) -> None:
    if os.write(descriptor, data) != len(data):
        msg = 'Incomplete Observation metadata write.'
        raise OSError(msg)


class Spool:
    """Append bounded observation records and publish spool health for the current boot."""

    def _recover_entries(self) -> None:
        entries = list(self.path.iterdir())
        if len(entries) > MAX_SPOOL_FILES:
            msg = 'Observation inventory bound.'
            raise ValueError(msg)
        for entry in entries:
            if re.fullmatch(r'\.health\.[a-z0-9_]{8}', entry.name):
                regular(entry, maximum=4096)
                entry.unlink()
            elif entry.name in ('events.jsonl', 'events.jsonl.1', 'events.jsonl.2'):
                data = regular(entry, maximum=self.limit)
                self.counts[entry.name] = data.count(b'\n')
                # A killed writer may have left one incomplete final line. Keep
                # complete records; readers already reject incomplete lines.
                if data and not data.endswith(b'\n'):
                    boundary = data.rfind(b'\n') + 1
                    descriptor = os.open(entry, os.O_WRONLY | os.O_NOFOLLOW)
                    try:
                        os.ftruncate(descriptor, boundary)
                    finally:
                        os.close(descriptor)
            elif entry.name == 'health.json':
                regular(entry, maximum=4096)
            else:
                msg = 'Unexpected Observation file.'
                raise ValueError(msg)

    def __init__(
        self,
        path: Path,
        *,
        boot: Path,
        counters: Iterable[str] | None = None,
        limit: int = LIMIT,
        line: int = LINE,
    ) -> None:
        """Configure the spool directory, boot identifier, counters and record size limits."""
        if (
            type(limit) is not int
            or type(line) is not int
            or not 1 <= line <= min(limit, LINE)
            or not limit <= LIMIT
        ):
            msg = 'Observation spool capacity differs.'
            raise ValueError(msg)
        self.limit, self.line = limit, line
        _verify_directory(path)
        self.path, self.counts = path, {}
        self._recover_entries()
        names = (
            ('emitted', 'rejected', 'write_failed', 'overwritten', 'disconnects')
            if counters is None
            else counters
        )
        if (
            not isinstance(names, tuple)
            or len(names) > MAX_SPOOL_ENTRIES
            or any(
                not isinstance(name, str) or re.fullmatch(r'[a-z_]{1,32}', name) is None
                for name in names
            )
            or len(names) != len(set(names))
            or not {'emitted', 'rejected', 'write_failed', 'overwritten'} <= set(names)
        ):
            msg = 'Observation counter contract differs.'
            raise ValueError(msg)
        self.counters = dict.fromkeys(names, 0)
        self.epoch = uuid.uuid4().hex
        self.boot = boot.read_text().strip()
        if re.fullmatch(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', self.boot) is None:
            msg = 'Observation boot identity differs.'
            raise ValueError(msg)

    def bump(self, name: str, count: int = 1) -> None:
        """Increment a spool counter up to its representable maximum."""
        self.counters[name] = min(MAX, self.counters[name] + count)

    def _rotate(self) -> None:
        oldest = self.path / 'events.jsonl.2'
        self.bump('overwritten', self.counts.pop(oldest.name, 0))
        oldest.unlink(missing_ok=True)
        for src, dst in (
            ('events.jsonl.1', 'events.jsonl.2'),
            ('events.jsonl', 'events.jsonl.1'),
        ):
            if (self.path / src).exists():
                (self.path / src).replace(self.path / dst)
                self.counts[dst] = self.counts.pop(src, 0)

    def append(self, value: dict) -> None:
        """Append an observation and update the spool's sequence and retention counters."""
        if self.counters['emitted'] == MAX:
            msg = 'Observation sequence exhausted.'
            raise ValueError(msg)
        value = {
            **value,
            'producer_epoch': self.epoch,
            'boot_id': self.boot,
            'sequence': self.counters['emitted'] + 1,
        }
        data = (
            json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()
            + b'\n'
        )
        if len(data) > self.line:
            self.bump('rejected')
            return
        path = self.path / 'events.jsonl'
        if path.exists() and path.stat().st_size + len(data) > self.limit:
            self._rotate()
        descriptor = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o640)
        try:
            info = os.fstat(descriptor)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid()
                or info.st_gid != os.getegid()
                or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != SPOOL_FILE_MODE
                or info.st_size + len(data) > self.limit
            ):
                msg = 'Observation output file custody differs.'
                raise ValueError(msg)
            try:
                _write_record(descriptor, data)
            except OSError:
                os.ftruncate(descriptor, info.st_size)
                raise
        finally:
            os.close(descriptor)
        self.counts[path.name] = self.counts.get(path.name, 0) + 1
        self.bump('emitted')

    def health(self) -> None:
        """Report the current spool health and counters."""
        value = {
            'schema': 1,
            'producer_epoch': self.epoch,
            'boot_id': self.boot,
            'observed_monotonic_ns': time.monotonic_ns(),
            **self.counters,
        }
        descriptor, temporary = tempfile.mkstemp(prefix='.health.', dir=self.path)
        try:
            os.fchmod(descriptor, 0o640)
            with os.fdopen(descriptor, 'wb') as stream:
                stream.write(json.dumps(value, sort_keys=True).encode() + b'\n')
            Path(temporary).replace(self.path / 'health.json')
        finally:
            Path(temporary).unlink(missing_ok=True)
