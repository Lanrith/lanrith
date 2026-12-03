"""Shared contracts for the repository automation fixtures."""

from typing import TypedDict


class GitHubRequestOptions(TypedDict, total=False):
    """Describe the keyword arguments accepted by the GitHub API test doubles."""

    method: str
    payload: dict | None
    paginate: bool
    missing_ok: bool
