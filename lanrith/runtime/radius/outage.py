"""Keep the wired admission cache independent of both the journal and the agent."""

import hashlib
import json
import os
import stat
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import BinaryIO

from lanrith.runtime.radius import journal, links
from lanrith.runtime.radius.decision import (
    CACHE_SECONDS,
    Cached,
    Decision,
    PortProof,
    Response,
    decide,
    remember,
)

PORTS = Path('/run/lanrith-radius-ports.json')
CACHE_LIMIT = 256
MAX_FILE = 256 * 1024
ERRORS = (OSError, ValueError, KeyError, TypeError, RecursionError)


def _clock() -> int:
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000_000


def _unique(fields: list[tuple[str, object]]) -> dict:
    result = dict(fields)
    if len(result) != len(fields):
        raise ValueError
    return result


def _load(stream: BinaryIO) -> dict:
    raw = stream.read(MAX_FILE + 1)
    if len(raw) > MAX_FILE:
        raise ValueError
    values = json.loads(raw, object_pairs_hook=_unique)
    if not isinstance(values, dict):
        raise TypeError
    return values


def _proof(name: str) -> PortProof | None:
    try:
        fd = os.open(PORTS, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(fd)
            if (
                info.st_uid
                or info.st_mode & 0o022
                or info.st_nlink != 1
                or not stat.S_ISREG(info.st_mode)
            ):
                return None
            proof = PortProof(**_load(stream)[name])

        if (
            type(proof.valid_until_ms) is not int
            or not isinstance(proof.network, str)
            or not isinstance(proof.incarnation, str)
            or not proof.incarnation.strip()
        ):
            return None
    except ERRORS:
        return None
    else:
        return proof


def _entries(stream: BinaryIO) -> dict:
    journal.lock(stream)
    with (journal.ROOT / 'cache-ready').open('rb') as flag:
        if flag.read(len(journal.READY) + 1) != journal.READY:
            raise ValueError

    entries = _load(stream)
    now = _clock()
    if len(entries) > CACHE_LIMIT:
        raise ValueError
    for record in entries.values():
        end = record['end_ms']
        if type(end) is not int or end > now + CACHE_SECONDS * 1000:
            raise ValueError
    return {name: entry for name, entry in entries.items() if entry['end_ms'] > now}


@dataclass(frozen=True)
class Hit:
    """A proposed cache hit which must still qualify when the NAS reply is sent."""

    scope: dict
    name: str
    key: str
    cached: Cached

    def valid(self) -> bool:
        """Recheck expiry, concurrent changes and current port proof after recording."""
        try:
            with (journal.ROOT / 'cache').open('rb', buffering=0) as stream:
                entry = _entries(stream).get(self.key)
                if entry != asdict(self.cached):
                    return False
                proof = _proof(self.name) if self.scope['placement'] == 'fixed' else None
                return decide(
                    links.current(self.scope), Response('timeout'), self.cached, proof, _clock()
                ).accepted
        except ERRORS:
            return False


def _update(
    stream: BinaryIO, scope: dict, name: str, key: str, reply: Response
) -> tuple[Decision, Hit | None]:
    entries = _entries(stream)
    previous = Cached(**entries.pop(key)) if key in entries else None
    proof = _proof(name) if scope['placement'] == 'fixed' else None
    now = _clock()
    current = links.current(scope)
    decision = decide(current, reply, previous, proof, now)
    hit = None
    if decision.source == 'outage_cache' and previous:
        candidate = previous
        hit = Hit(scope, name, key, previous)
    else:
        candidate = remember(current, reply, decision, proof, now)

    if candidate and len(entries) < CACHE_LIMIT:
        entries[key] = asdict(candidate)
    payload = json.dumps(entries, separators=(',', ':')).encode()
    stream.seek(0)
    stream.truncate()
    if len(payload) > MAX_FILE or stream.write(payload) != len(payload):
        raise OSError
    return decision, hit


def resolve(scope: dict, name: str, mac: str, reply: Response) -> tuple[Decision, Hit | None]:
    """Clear a prior result on every miss, rejection or change of evidence."""
    if scope['outage_cache']:
        key = hashlib.sha256(json.dumps([scope, name, mac], sort_keys=True).encode()).hexdigest()
        try:
            with (journal.ROOT / 'cache').open('r+b', buffering=0) as stream:
                return _update(stream, scope, name, key, reply)
        except ERRORS:
            # A rejection that cannot evict an entry makes the contents ambiguous.
            journal.invalidate('cache-ready')

    return decide(links.current(scope), reply, None, None, _clock()), None
