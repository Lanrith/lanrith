"""Build-only allocation of locked core observation identities."""

from pathlib import Path
from typing import TypedDict

from lanrith.contracts.release.release import require


class Group(TypedDict):
    """Group identity written to the image group database."""

    name: str
    gid: int


class User(Group):
    """User identity with its primary group and image UID."""

    uid: int


class Identities(TypedDict):
    """Service accounts and groups reserved together during assembly."""

    users: list[User]
    groups: list[Group]


def allocate(
    accounts: dict[str, bytes],
    declarations: list[Identities],
    destination: Path,
    *,
    name: str,
    manifest: str,
) -> list[Identities]:
    """Allocate the first unused system ID when the selected manifest is present."""
    if not (destination / manifest).exists():
        return []
    require(
        set(accounts) == {'passwd', 'group'}, 'observation collector needs admitted base accounts.'
    )
    rows = {
        kind: [line.split(':') for line in text.decode().splitlines() if line]
        for kind, text in accounts.items()
    }
    require(
        all(row[0] != name for entries in rows.values() for row in entries),
        'Base already has an unreviewed observation collector identity.',
    )
    used = {int(row[2]) for entries in rows.values() for row in entries}
    for declaration in declarations:
        for kind in ('users', 'groups'):
            for entry in declaration[kind]:
                require(
                    entry['name'] != name, 'Integration collides with the observation collector.'
                )
                used.add(entry['gid'])
                if kind == 'users':
                    used.add(entry['uid'])
    selected = next((uid for uid in range(100, 1000) if uid not in used), None)
    require(selected is not None, 'No unused system identity for the observation collector.')
    return [
        {
            'users': [{'name': name, 'uid': selected, 'gid': selected}],
            'groups': [{'name': name, 'gid': selected}],
        }
    ]
