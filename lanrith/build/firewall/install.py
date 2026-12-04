"""Stage firewall observation files and service accounts."""

from pathlib import Path

from lanrith.build.observation_accounts import Identities, allocate
from lanrith.compiler.firewall.observations import ACCOUNT, CONFIG, RULESET, render
from lanrith.contracts.release.release import require


def install(observer: dict[str, str | int], destination: Path) -> None:
    """Stage the instrumented ruleset and the matching observer service."""
    path = destination / RULESET
    require(
        path.is_file() and not path.is_symlink() and path.stat().st_size <= 8 * 1024 * 1024,
        'Core firewall observation input is missing or unsafe.',
    )
    files = render(observer, path.read_text())
    require(
        all(
            name == RULESET
            or (not (destination / name).exists() and not (destination / name).is_symlink())
            for name in files
        ),
        'Core firewall observation path is already occupied.',
    )
    for name, text in files.items():
        target = destination / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
        target.chmod(0o755 if name.endswith('/firewall-observations-runtime') else 0o644)


def account_declarations(
    accounts: dict[str, bytes], declarations: list[Identities], destination: Path
) -> list[Identities]:
    """Reserve the observer's UID and GID in the admitted base accounts."""
    return allocate(accounts, declarations, destination, name=ACCOUNT, manifest=CONFIG)
