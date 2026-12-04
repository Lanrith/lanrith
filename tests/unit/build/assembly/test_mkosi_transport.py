"""Execute the builder's actual fetch/checksum prefix against offline HTTPS."""

import hashlib
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SUCCESSFUL_ATTEMPT = 3


ROOT = Path(__file__).resolve().parents[4]
URL = 'https://${host}/file/8be9af6ae90e8288b524b7a2ba046901e717ed95/mkosi_27-1_all.deb'
SHA = '374b121fe598b89f1c2e3b99a65b305822b31b75e621ebda1f431a1e306766e9'


@unittest.skipUnless(
    shutil.which('curl') and shutil.which('openssl') and shutil.which('sha256sum'),
    'Requires the builder transport tools.',
)
class MkosiTransportTests(unittest.TestCase):
    """Retry interrupted image transfers without retaining partial bytes."""

    def setUp(self) -> None:
        """Start a local HTTPS fixture for mkosi downloads and create a private destination."""
        temporary = tempfile.TemporaryDirectory(prefix='mkosi-https-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.cert, key = self.root / 'cert.pem', self.root / 'key.pem'
        subprocess.run(
            [
                '/usr/bin/openssl',
                'req',
                '-x509',
                '-newkey',
                'ec',
                '-pkeyopt',
                'ec_paramgen_curve:prime256v1',
                '-nodes',
                '-days',
                '1',
                '-subj',
                '/CN=offline-mkosi',
                '-addext',
                'subjectAltName=IP:127.0.0.1',
                '-keyout',
                str(key),
                '-out',
                str(self.cert),
            ],
            check=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
        )
        counts, payload = {}, b'synthetic immutable mkosi package bytes'

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                """Serve a retryable, corrupt or complete package response for this route."""
                counts[self.path] = counts.get(self.path, 0) + 1
                if self.path == '/downgrade':
                    self.send_response(302)
                    self.send_header(
                        'Location', 'http://127.0.0.1:' + str(self.server.server_port) + '/plain'
                    )
                    self.send_header('Content-Length', '0')
                    self.end_headers()
                    return
                transient = self.path == '/unavailable' and counts[self.path] < SUCCESSFUL_ATTEMPT
                partial = self.path == '/permanent' or (
                    self.path == '/interrupted' and counts[self.path] < SUCCESSFUL_ATTEMPT
                )
                body = (
                    b'corrupt package'
                    if self.path == '/corrupt'
                    else b'unavailable'
                    if transient
                    else payload
                )
                self.send_response(503 if transient else 200)
                self.send_header('Content-Length', str(len(body)))
                self.send_header('Connection', 'close')
                self.end_headers()
                self.wfile.write(body[:4] if partial else body)
                self.wfile.flush()
                if partial:
                    self.connection.shutdown(socket.SHUT_RDWR)
                    self.connection.close()

            def log_message(self, *_: object) -> None:
                """Keep the local server quiet while the client captures its diagnostics."""

        server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.cert, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def cleanup() -> None:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

        self.addCleanup(cleanup)
        self.counts, self.payload = counts, payload
        self.url = 'https://127.0.0.1:' + str(server.server_port)
        source = (ROOT / 'builders/mkosi/Containerfile').read_text()
        self.script = source[source.index('RUN set -eu; for host ') + 4 :].split('\n\n', 1)[0]
        # Stop each successful branch after the real checksum gate. Installing
        # the package is outside this transport-only fixture.
        start = self.script.index('        dpkg-deb ')
        end = self.script.index('        exit 0;', start)
        self.script = self.script[:start] + self.script[end:]
        self.assertIn(URL, self.script)
        self.assertIn(SHA, self.script)
        self.assertIn('sha256sum --check --strict', self.script)
        self.target = self.root / 'mkosi.deb'

    def fetch(self, path: str, *, trusted: bool = True) -> subprocess.CompletedProcess:
        """Fetch the fixture payload over local HTTPS with the selected trust configuration."""
        # Substitute only fixture bytes, authority and destination. Retry and
        # TLS policy plus the shell checksum guard execute from the recipe.
        script = self.script.replace(URL, '${FIXTURE_URL}').replace(SHA, '"$FIXTURE_DIGEST"')
        script = script.replace('/tmp/mkosi.deb', '"$FIXTURE_TARGET"')
        if trusted:
            script = script.replace('curl --disable', 'curl --disable --cacert "$FIXTURE_CA"', 1)

        return subprocess.run(
            ['/bin/sh', '-c', script],
            check=False,
            capture_output=True,
            timeout=30,
            env={
                **os.environ,
                'FIXTURE_URL': self.url + path,
                'FIXTURE_DIGEST': hashlib.sha256(self.payload).hexdigest(),
                'FIXTURE_TARGET': str(self.target),
                'FIXTURE_CA': str(self.cert),
                'HTTPS_PROXY': '',
                'HTTP_PROXY': '',
                'ALL_PROXY': '',
                'NO_PROXY': '127.0.0.1',
            },
        )

    def test_interrupted_transfers_retry_without_appending_partial_bytes(self) -> None:
        """Retry interrupted transfers and discard the partial response bytes."""
        result = self.fetch('/interrupted')

        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        self.assertEqual(self.counts['/interrupted'], 3)
        self.assertEqual(self.target.read_bytes(), self.payload)

    def test_temporary_http_failure_retries_and_succeeds(self) -> None:
        """Temporary HTTP failure retries and succeeds."""
        self.assertEqual(self.fetch('/unavailable').returncode, 0)
        self.assertEqual(self.counts['/unavailable'], 3)

    def test_persistent_partial_transfers_stop_at_the_configured_attempt_bound(self) -> None:
        """Persistent partial transfers stop at the configured attempt bound."""
        self.assertNotEqual(self.fetch('/permanent').returncode, 0)
        self.assertEqual(self.counts['/permanent'], 6)  # Three attempts on each of two origins.

    def test_corrupt_complete_content_fails_the_original_checksum_guard(self) -> None:
        """Corrupt complete content fails the original checksum guard."""
        result = self.fetch('/corrupt')

        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b'FAILED', result.stdout)
        self.assertEqual(self.counts['/corrupt'], 1)

    def test_redirect_cannot_downgrade_https(self) -> None:
        """Redirect cannot downgrade HTTPS."""
        self.assertNotEqual(self.fetch('/downgrade').returncode, 0)
        self.assertNotIn('/plain', self.counts)

    def test_untrusted_certificate_is_never_accepted(self) -> None:
        """Untrusted certificate is never accepted."""
        self.assertNotEqual(self.fetch('/interrupted', trusted=False).returncode, 0)
        self.assertEqual(self.counts, {})


if __name__ == '__main__':
    unittest.main()
