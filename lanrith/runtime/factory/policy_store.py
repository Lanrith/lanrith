"""Install the image's native policy history on an offline retained volume."""

import argparse
import fcntl
import os
import stat
from pathlib import Path

FILES = ('.lock', 'state.json', 'ownership-epoch.json')
SEEDS = Path('usr/share/lanrith/provisioning/policy-store')


def _sync(directory: Path) -> None:
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _stage(directory: Path, seeds: Path) -> None:
    directory.mkdir(mode=0o700, exist_ok=True)
    metadata = directory.lstat()
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != 0
        or stat.S_IMODE(metadata.st_mode) != stat.S_IRWXU
        or {p.name for p in directory.iterdir()} - set(FILES)
    ):
        msg = 'Unrecognized staging directory for policy enrollment.'
        raise ValueError(msg)
    for name in FILES:
        # Only the private staging directory is repairable. An interrupted write
        # is discarded before the completed directory is published.
        target = directory / name
        target.unlink(missing_ok=True)
        with target.open('xb') as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write((seeds / name).read_bytes())
            stream.flush()
            os.fsync(stream.fileno())
    _sync(directory)


def provision(root: Path, volume: Path) -> None:
    """Publish a pristine store once, without opening any retained history for writing."""
    seeds = root / SEEDS
    parent = volume / 'lib/lanrith'
    if parent.resolve() != parent:
        msg = 'Unexpected symlink in the offline policy store path.'
        raise ValueError(msg)
    parent.mkdir(parents=True, exist_ok=True)
    if parent.stat().st_uid != 0 or parent.stat().st_mode & 0o022:
        msg = 'Unsafe parent directory for policy enrollment.'
        raise ValueError(msg)
    state = parent / 'policy-agent'
    fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        if os.path.lexists(state) or os.path.lexists(parent / 'policy-enrollment/enrolled'):
            msg = 'Retained policy history already exists. Enrollment requires a fresh store.'
            raise ValueError(msg)
        staging = parent / '.policy-first-install'
        _stage(staging, seeds)
        staging.rename(state)
        os.fsync(fd)
    finally:
        os.close(fd)


def main() -> None:
    """Provision the offline state mounted by the installer or maintenance operator."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--var', type=Path, required=True)
    args = parser.parse_args()
    root, volume = args.root, args.var
    if (
        not root.is_mount()
        or not volume.is_mount()
        or root.samefile('/')
        or volume.samefile('/var')
        or volume.samefile('/')
        or volume.samefile(root)
        or not os.statvfs(root).f_flag & os.ST_RDONLY
        or any(p.resolve(strict=True) != p for p in (root, volume))
    ):
        parser.error('Select the mounted read-only target image and its offline /var volume.')
    provision(root, volume)


if __name__ == '__main__':
    main()
