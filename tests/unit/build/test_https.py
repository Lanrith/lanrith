"""Check outbound request origins before dispatch, including after a redirect."""

import io
import unittest
from email.message import Message
from unittest.mock import patch
from urllib.error import URLError
from urllib.request import HTTPSHandler
from urllib.response import addinfourl

from lanrith.build.https import HTTPSRequest


def redirect(destination: str) -> addinfourl:
    """Create the redirect response that a remote HTTPS handler would return."""
    headers = Message()
    headers['Location'] = destination
    response = addinfourl(io.BytesIO(), headers, 'https://upstream.example/metadata', 302)
    response.msg = 'Found'
    return response


class HTTPSTests(unittest.TestCase):
    """Exercise the same redirect processing as build and maintenance jobs."""

    def test_plaintext_redirect_fails_before_dispatch(self) -> None:
        """A public HTTPS request cannot redirect the opener to another scheme."""
        request = HTTPSRequest('https://upstream.example/metadata')
        with (
            patch.object(HTTPSHandler, 'https_open', return_value=redirect('http://peer.example/')),
            patch('urllib.request.HTTPHandler.http_open') as plaintext,
            self.assertRaises(URLError),
        ):
            request.open(timeout=1)

        plaintext.assert_not_called()

    def test_authenticated_redirect_stays_on_the_original_port(self) -> None:
        """A different TLS port is a different destination for a bearer token."""
        request = HTTPSRequest(
            'https://upstream.example/metadata', headers={'Authorization': 'Bearer fixture'}
        )
        with (
            patch.object(
                HTTPSHandler, 'https_open', return_value=redirect('https://upstream.example:8443/')
            ) as transport,
            self.assertRaises(URLError),
        ):
            request.open(timeout=1)

        transport.assert_called_once()

    def test_public_request_can_follow_an_https_redirect(self) -> None:
        """Public metadata can move to an HTTPS download host."""
        moved = redirect('https://cdn.example/metadata')
        final = addinfourl(
            io.BytesIO(b'fixture metadata'), Message(), moved.headers['Location'], 200
        )
        final.msg = 'OK'
        request = HTTPSRequest('https://upstream.example/metadata')

        with (
            patch.object(HTTPSHandler, 'https_open', side_effect=[moved, final]) as transport,
            request.open(timeout=1) as response,
        ):
            self.assertEqual(response.read(), b'fixture metadata')

        self.assertEqual(transport.call_count, 2)
