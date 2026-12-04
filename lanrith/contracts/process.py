"""Keyword arguments forwarded to child processes by build and qualification commands."""

from __future__ import annotations

from typing import TYPE_CHECKING, TypedDict

if TYPE_CHECKING:
    from collections.abc import Collection, Mapping
    from os import PathLike
    from typing import IO


class SpawnOptions(TypedDict, total=False):
    """Describe how the caller launches a tool and connects its standard streams."""

    cwd: str | PathLike[str]
    env: Mapping[str, str]
    stdin: int | IO[bytes] | IO[str] | None
    stdout: int | IO[bytes] | IO[str] | None
    stderr: int | IO[bytes] | IO[str] | None
    text: bool
    encoding: str
    errors: str
    user: int | str
    group: int | str
    extra_groups: Collection[int | str]
    pass_fds: Collection[int]
    start_new_session: bool


class RunOptions(SpawnOptions, total=False):
    """Describe input, output capture and completion checks for a synchronous tool."""

    input: bytes | str | None
    capture_output: bool
    check: bool
    timeout: float | None
