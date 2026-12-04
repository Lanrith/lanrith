"""Fixed-destination, bounded HTTP metrics proxy; never collect host metrics here."""

import asyncio
import ipaddress as ip
import json
import re
import socket
import sys
import tempfile
from collections.abc import AsyncIterator, Callable
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path

from lanrith.contracts.metrics.ports import BACKEND_PORT

MAX_PROXY_CONFIG_BYTES = 16_384


MAX_LISTENERS = 3
IPV6 = 6
IPV4 = 4
MAX_REQUEST_HEADER_BYTES = 16_384


MAXIMUM_CLIENTS = 32
MAXIMUM_RESPONSE = 16 * 1024 * 1024
REQUEST_SECONDS = 15
BLOCK_BYTES = 16384
FIELD_NAME = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")


def validate(settings: dict) -> dict:
    """Check listener addresses and the metrics proxy configuration."""
    if (
        not isinstance(settings, dict)
        or set(settings) != {'schema', 'listeners', 'backend', 'source'}
        or settings['schema'] != 1
    ):
        msg = 'Invalid metrics manifest.'
        raise ValueError(msg)
    if (
        not isinstance(settings['listeners'], list)
        or not 1 <= len(settings['listeners']) <= MAX_LISTENERS
    ):
        msg = 'Invalid metrics listeners.'
        raise ValueError(msg)
    addresses = settings['listeners'] + [settings['backend'], settings['source']]
    if any(not isinstance(a, str) for a in addresses):
        msg = 'Invalid metrics address.'
        raise ValueError(msg)
    addresses = [ip.ip_address(a) for a in addresses]
    if any(
        str(address) != raw or (address.version == IPV6 and address.scope_id)
        for address, raw in zip(
            addresses,
            settings['listeners'] + [settings['backend'], settings['source']],
            strict=True,
        )
    ):
        msg = 'Metrics addresses must be canonical and unscoped.'
        raise ValueError(msg)
    if any(
        (not a.is_global and not a.is_private)
        or a.is_reserved
        or a.is_multicast
        or a.is_loopback
        or a.is_link_local
        or a.is_unspecified
        or (a.version == IPV6 and a.ipv4_mapped)
        for a in addresses
    ):
        msg = 'Invalid metrics address scope.'
        raise ValueError(msg)
    if (
        len(set(settings['listeners'])) != len(settings['listeners'])
        or settings['source'] not in settings['listeners']
        or addresses[-1].version != IPV4
        or addresses[-2].version != IPV4
        or settings['backend'] == settings['source']
    ):
        msg = 'Invalid metrics backend source.'
        raise ValueError(msg)
    return dict(settings, listeners=list(settings['listeners']))


def valid_request(header: bytes) -> bool:
    """Check whether the header describes an allowed metrics request."""
    if len(header) > MAX_REQUEST_HEADER_BYTES:
        return False
    lines = header.split(b'\r\n')
    if lines[0] not in (b'GET /metrics HTTP/1.0', b'GET /metrics HTTP/1.1') or lines[-2:] != [
        b'',
        b'',
    ]:
        return False
    for line in lines[1:-2]:
        name, colon, value = line.partition(b':')
        if (
            not colon
            or not FIELD_NAME.fullmatch(name)
            or name.lower() in (b'content-length', b'transfer-encoding')
            or any((byte < ord(' ') and byte != ord('\t')) or byte == ord('\x7f') for byte in value)
        ):
            return False
    return True


async def close(writer: asyncio.StreamWriter) -> None:
    """Close the stream writer and wait for its transport to shut down."""
    if writer is not None:
        writer.close()
        with suppress(OSError, ConnectionError, TimeoutError):
            await asyncio.wait_for(writer.wait_closed(), 1)


class ResponseTooLargeError(Exception):
    """The upstream metrics body exceeded the permitted response size."""


class ClientClosedError(Exception):
    """The metrics client disconnected before receiving the full response."""


def _response_fields(lines: list[bytes]) -> dict[bytes, bytes]:
    fields = {}
    for line in lines:
        name, colon, value = line.partition(b':')
        if (
            not colon
            or not FIELD_NAME.fullmatch(name)
            or any((c < ord(' ') and c != ord('\t')) or c == ord('\x7f') for c in value)
        ):
            msg = 'Invalid exporter header'
            raise ValueError(msg)
        name = name.lower()
        if name in (
            b'content-type',
            b'content-length',
            b'transfer-encoding',
            b'content-encoding',
            b'trailer',
        ):
            if name in fields:
                msg = 'Duplicate exporter header'
                raise ValueError(msg)
            fields[name] = value.strip(b' \t')
    return fields


def response_framing(header: bytes) -> tuple:
    """Accept the two HTTP/1.1 response forms used by the fixed Go exporter."""
    if len(header) > BLOCK_BYTES:
        msg = 'Oversized exporter header'
        raise ValueError(msg)
    status, *lines = header[:-4].split(b'\r\n')
    if not re.fullmatch(rb'HTTP/1\.1 200 [\x20-\x7e]*', status):
        msg = 'Exporter unavailable'
        raise ValueError(msg)
    fields = _response_fields(lines)
    content_type = fields.get(b'content-type', b'')
    if (
        content_type.partition(b';')[0].lower() != b'text/plain'
        or b'content-encoding' in fields
        or b'trailer' in fields
    ):
        msg = 'Unsupported exporter representation'
        raise ValueError(msg)
    length = fields.get(b'content-length')
    encoding = fields.get(b'transfer-encoding')
    if encoding is not None and encoding.lower() == b'chunked' and length is None:
        return content_type, None
    if encoding is not None or length is None or not re.fullmatch(rb'[0-9]{1,16}', length):
        msg = 'Missing or ambiguous exporter framing'
        raise ValueError(msg)
    if int(length) + len(header) > MAXIMUM_RESPONSE:
        raise ResponseTooLargeError
    return content_type, int(length)


async def body_blocks(
    reader: asyncio.StreamReader, length: int | None, header_size: int
) -> AsyncIterator[bytes]:
    """Yield bounded blocks from the backend response body."""
    total = header_size
    while True:
        if length is None:
            # Go sends plain hexadecimal sizes and an empty trailer section.
            line = await reader.readuntil(b'\r\n')
            if not re.fullmatch(rb'[0-9a-fA-F]{1,16}\r\n', line):
                msg = 'Invalid exporter chunk size'
                raise ValueError(msg)
            size = int(line, 16)
            total += len(line) + 2  # Count the chunk line and trailing CRLF.
        else:
            size = length
        total += size
        if total > MAXIMUM_RESPONSE:
            raise ResponseTooLargeError
        remaining = size
        while remaining:
            block = await reader.readexactly(min(remaining, BLOCK_BYTES))
            remaining -= len(block)
            yield block
        if length is not None:
            return
        if await reader.readexactly(2) != b'\r\n':
            msg = 'Incomplete exporter chunk'
            raise ValueError(msg)
        if size == 0:
            return


async def send(writer: asyncio.StreamWriter, data: bytes) -> None:
    """Write a block to the client and enforce the proxy's backpressure deadline."""
    try:
        writer.write(data)
        await writer.drain()
    except OSError as error:
        raise ClientClosedError from error


@dataclass
class _StagingBudget:
    used: int = 0

    def reserve(self, size: int) -> None:
        if self.used + size > MAXIMUM_RESPONSE:
            raise ResponseTooLargeError
        self.used += size


@dataclass
class _Scrape:
    writer: asyncio.StreamWriter
    settings: dict
    budget: _StagingBudget
    backend: asyncio.StreamWriter | None = None
    accepted: bool = False
    started: bool = False
    reserved: int = 0

    async def _send_legacy(self, prefix: bytes, blocks: AsyncIterator[bytes]) -> None:
        # PrivateTmp; cap staged bytes across all legacy clients, including slow
        # readers.
        with tempfile.TemporaryFile() as spool:
            async for block in blocks:
                self.budget.reserve(len(block))
                self.reserved += len(block)
                spool.write(block)
            spool.seek(0)
            self.started = True
            await send(
                self.writer,
                prefix + b'Content-Length: ' + str(self.reserved).encode() + b'\r\n\r\n',
            )
            while block := spool.read(BLOCK_BYTES):
                await send(self.writer, block)

    async def _stream(
        self, prefix: bytes, length: int | None, blocks: AsyncIterator[bytes]
    ) -> None:
        framing = (
            b'Transfer-Encoding: chunked'
            if length is None
            else b'Content-Length: ' + str(length).encode()
        )
        self.started = True
        await send(self.writer, prefix + framing + b'\r\n\r\n')
        async for block in blocks:
            if length is None:
                await send(self.writer, b'%x\r\n' % len(block) + block + b'\r\n')
            else:
                await send(self.writer, block)
        if length is None:
            await send(self.writer, b'0\r\n\r\n')

    async def _forward(self, reader: asyncio.StreamReader) -> None:
        try:
            header = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), 5)
        except (
            asyncio.IncompleteReadError,
            OSError,
            TimeoutError,
            asyncio.LimitOverrunError,
        ):
            # An independent TCP connect/close probe stops here.
            return
        if not valid_request(header):
            await send(
                self.writer,
                b'HTTP/1.0 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n',
            )
            return
        self.accepted = True
        version = header.split(b'\r\n', 1)[0][-8:]
        response, self.backend = await asyncio.open_connection(
            self.settings['backend'],
            BACKEND_PORT,
            local_addr=(self.settings['source'], 0),
            limit=BLOCK_BYTES,
        )
        self.backend.write(
            b'GET /metrics HTTP/1.1\r\nHost: localhost\r\nAccept: text/plain; '
            b'version=0.0.4\r\n'
            b'Accept-Encoding: identity\r\nConnection: close\r\n\r\n'
        )
        await self.backend.drain()
        response_header = await response.readuntil(b'\r\n\r\n')
        content_type, length = response_framing(response_header)
        prefix = (
            version + b' 200 OK\r\nConnection: close\r\nContent-Type: ' + content_type + b'\r\n'
        )
        blocks = body_blocks(response, length, len(response_header))
        if version == b'HTTP/1.0' and length is None:
            await self._send_legacy(prefix, blocks)
        else:
            await self._stream(prefix, length, blocks)

    async def process(self, reader: asyncio.StreamReader, failed: Callable[[str], None]) -> None:
        try:
            async with asyncio.timeout(REQUEST_SECONDS):
                await self._forward(reader)
        except ClientClosedError:
            return
        except ResponseTooLargeError:
            failed('size')
        except TimeoutError:
            failed('timeout')
        except (OSError, ValueError, asyncio.LimitOverrunError, asyncio.IncompleteReadError):
            failed('backend')
        else:
            return
        finally:
            self.budget.used -= self.reserved
            # After committing headers, closing short of the advertised length or
            # final chunk makes the whole scrape fail. Never append an HTTP error.
            if self.accepted and not self.started and not self.writer.is_closing():
                with suppress(OSError):
                    self.writer.write(
                        b'HTTP/1.0 502 Bad Gateway\r\nConnection: close\r\nContent-Length: '
                        b'0\r\n\r\n'
                    )
            await close(self.backend)
            await close(self.writer)


async def serve(settings: dict) -> None:
    """Start the metrics listeners and serve their connections."""
    settings = validate(settings)
    clients = set()
    budget = _StagingBudget()
    failures = dict.fromkeys(('size', 'timeout', 'backend'), 0)
    report_timer = None

    def report() -> None:
        nonlocal report_timer
        sys.stderr.write(
            ('Metrics proxy failures: ' + ' '.join(f'{k}={v}' for k, v in failures.items())) + '\n'
        )
        sys.stderr.flush()
        failures.update(dict.fromkeys(failures, 0))
        report_timer = None

    def failed(reason: str) -> None:
        nonlocal report_timer
        failures[reason] += 1
        if report_timer is None:
            report_timer = asyncio.get_running_loop().call_later(30, report)

    async def proxy(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        if len(clients) >= MAXIMUM_CLIENTS:
            await close(writer)
            return
        clients.add(task)
        try:
            await _Scrape(writer, settings, budget).process(reader, failed)
        finally:
            clients.discard(task)

    servers = []
    try:
        for listener in settings['listeners']:
            # Separate family sockets prevent IPv4-mapped IPv6 ambiguity.
            family = (
                socket.AF_INET
                if isinstance(ip.ip_address(listener), ip.IPv4Address)
                else socket.AF_INET6
            )
            servers.append(
                await asyncio.start_server(
                    proxy, listener, 9100, family=family, limit=16384, backlog=32
                )
            )
        await asyncio.gather(*(server.serve_forever() for server in servers))
    finally:
        for server in servers:
            server.close()
        await asyncio.gather(*(server.wait_closed() for server in servers))
        for task in tuple(clients):
            task.cancel()
        await asyncio.gather(*clients, return_exceptions=True)
        if report_timer is not None:
            report_timer.cancel()
            report()


if __name__ == '__main__':
    path = Path('/usr/share/lanrith/metrics.json')
    if path.stat().st_size > MAX_PROXY_CONFIG_BYTES:
        msg = 'Metrics manifest exceeds its bound.'
        raise ValueError(msg)
    asyncio.run(serve(json.loads(path.read_text())))
