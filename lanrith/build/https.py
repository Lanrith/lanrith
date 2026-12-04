"""HTTPS transport for public build inputs and authenticated maintenance requests."""

from http.client import HTTPResponse
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import BaseHandler, Request, build_opener


def _origin(url: str) -> tuple[str, int]:
    parsed = urlsplit(url)
    if parsed.scheme != 'https' or not parsed.hostname or parsed.username is not None:
        message = 'Build metadata requires an HTTPS URL without user information.'
        raise URLError(message)
    return parsed.hostname, 443 if parsed.port is None else parsed.port


class _CheckOrigin(BaseHandler):
    """Check the destination before urllib dispatches each request, including redirects."""

    def __init__(self, origin: tuple[str, int] | None) -> None:
        self.origin = origin

    def default_open(self, request: Request) -> None:
        origin = _origin(request.full_url)
        if self.origin is not None and origin != self.origin:
            message = 'Metadata redirected away from its approved HTTPS origin.'
            raise URLError(message)


class HTTPSRequest(Request):
    """Fetch an upstream input with transport and redirect checks."""

    def open(self, *, timeout: int, same_origin: bool = False) -> HTTPResponse:
        """Follow HTTPS redirects and pin authenticated requests to their original origin."""
        origin = _origin(self.full_url)
        pinned = same_origin or self.has_header('Authorization')
        opener = build_opener(_CheckOrigin(origin if pinned else None))
        return opener.open(self, timeout=timeout)
