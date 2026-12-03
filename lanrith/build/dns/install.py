"""Stage DNS observation files and service accounts."""

from pathlib import Path

from lanrith.build.observation_accounts import Identities, allocate
from lanrith.compiler.dns.observations import ACCOUNT, CONFIG, RESOLVER, render
from lanrith.contracts.release.release import require


def install(configuration: dict, observer: dict[str, str | int], destination: Path) -> None:
    """Stage observation files only after checking the resolver's generated units."""
    require(configuration['services']['dns']['enabled'], 'DNS observations require the resolver.')
    require(
        (destination / RESOLVER).is_file() and not (destination / RESOLVER).is_symlink(),
        'Core resolver wiring is missing.',
    )
    for name, text in render(observer).items():
        path = destination / name
        require(
            not path.exists() and not path.is_symlink(), 'DNS observation path is already occupied.'
        )
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        path.chmod(0o755 if name.endswith('/dns-observations-runtime') else 0o644)


def account_declarations(
    accounts: dict[str, bytes], declarations: list[Identities], destination: Path
) -> list[Identities]:
    """Reserve the observer's UID and GID in the admitted base accounts."""
    return allocate(accounts, declarations, destination, name=ACCOUNT, manifest=CONFIG)
