"""Validate text, DNS names, and bounded integers in service declarations."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from lanrith.compiler import intent
from lanrith.contracts.release.release import require

if TYPE_CHECKING:
    from collections.abc import Collection

IDENTIFIER = re.compile(r'[a-z][a-z0-9-]{0,11}\Z')
IFNAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,14}\Z')
MAX_DNS_NAME_LENGTH = 253


def service_fields(settings: dict, allowed: set[str], required: set[str]) -> None:
    """Validate optional service fields and require active configuration."""
    intent.fields(settings, allowed | {'enabled'})
    if enabled(settings):
        require(
            required <= set(settings),
            'Enabled observability integration is missing configuration.',
        )


def telemetry_username(value: str) -> None:
    """Check the username supplied to a telemetry service."""
    require(
        re.fullmatch(r'[a-zA-Z0-9_-]{1,64}', text(value, 64)),
        'Invalid telemetry username.',
    )


def enabled(settings: dict) -> bool:
    """Read the optional activation flag from a service declaration."""
    require(isinstance(settings, dict), 'Invalid integration settings.')
    return intent.boolean(settings.get('enabled', False))


def text(value: str, maximum: int = 512) -> str:
    """Check a printable service setting against its length limit."""
    require(
        isinstance(value, str) and 0 < len(value) <= maximum and value.isprintable(),
        'Invalid integration text.',
    )
    return value


def domain(value: str) -> str:
    """Check the length and spelling of each DNS label."""
    text(value, MAX_DNS_NAME_LENGTH)
    require(
        all(
            re.fullmatch(r'[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?', label)
            for label in value.rstrip('.').split('.')
        ),
        'Invalid DNS name.',
    )
    return value


def integer(value: int, low: int, high: int) -> None:
    """Require an integer in the closed interval from low to high."""
    require(type(value) is int and low <= value <= high, 'Invalid integration integer.')


def fields(value: object, allowed: Collection[str], required: Collection[str] = ()) -> None:
    """Check a configuration mapping for unknown and missing fields."""
    require(
        isinstance(value, dict) and not (set(value) - set(allowed)) and set(required) <= set(value),
        'Unknown, missing or invalid configuration fields.',
    )
