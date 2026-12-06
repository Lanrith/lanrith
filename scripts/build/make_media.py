#!/usr/bin/env python3
"""Write a complete signed installer image to an explicitly selected USB disk."""

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lanrith.build.media import media
from lanrith.build.media.downloads import collect, verified_index
from lanrith.contracts.release import release
from lanrith.runtime.factory.installer import eligible


def run(*args: str | bytes | Path) -> subprocess.CompletedProcess:
    """Run a media creation tool and capture its output for inspection."""
    return subprocess.run(args, check=True, capture_output=True, text=True)


def _inspect_usb(target: str, minimum: int) -> None:
    rows = json.loads(
        run(
            'lsblk',
            '--json',
            '--bytes',
            '--paths',
            '--output',
            'NAME,TYPE,SIZE,RO,LOG-SEC,MOUNTPOINTS,TRAN,FSTYPE,UUID',
            target,
        ).stdout
    )['blockdevices']
    release.require(
        len(rows) == 1 and rows[0].get('tran') == 'usb' and eligible(rows[0], '', minimum),
        'USB target is mounted, in use, incompatible, read-only or too small.',
    )
    mounted = json.loads(run('findmnt', '--json', '--output', 'UUID').stdout)
    uuids = set()
    pending = list(mounted.get('filesystems', []))
    while pending:
        row = pending.pop()
        pending.extend(row.get('children', []))
        if row.get('uuid'):
            uuids.add(row['uuid'])
    pending = list(rows)
    while pending:
        row = pending.pop()
        pending.extend(row.get('children', []))
        release.require(
            row.get('fstype') != 'zfs_member' and not (row.get('uuid') and row['uuid'] in uuids),
            'Target belongs to an active filesystem or a storage pool.',
        )


def main() -> None:
    """Verify the media payload before writing the selected USB disk."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('release', type=Path)
    parser.add_argument('--certificate', type=Path, required=True)
    parser.add_argument('--image-id', default='lanrith')
    parser.add_argument('--target', type=Path, required=True)
    parser.add_argument(
        '--verify-only', action='store_true', help='Verify existing media without writing it'
    )
    args = parser.parse_args()
    root = args.release.resolve()
    release.require(os.geteuid() == 0, 'Media writing requires root.')
    release.require(
        re.fullmatch(r'/[A-Za-z0-9_./+-]+', str(root))
        and re.fullmatch(r'/dev/disk/by-id/[A-Za-z0-9_.:+-]+', str(args.target)),
        'Use a canonical release directory and a stable target identity.',
    )
    release.require(
        args.certificate.resolve().parent != root,
        'Supply controller trust independently of the release.',
    )
    index = verified_index(root, args.certificate)
    release.require(index['image_id'] == args.image_id, 'Wrong installer image identity.')
    product = index['products']['installer']
    collect(root, product)
    target = str(args.target.resolve())
    _inspect_usb(target, product['size'])
    if not args.verify_only:
        release.require(
            input('Type ERASE-AND-WRITE ' + str(args.target) + ' to continue: ').strip()
            == 'ERASE-AND-WRITE ' + str(args.target),
            'Destructive media writing was not confirmed.',
        )
        release.require(
            str(args.target.resolve()) == target, 'USB identity changed before writing.'
        )
        _inspect_usb(target, product['size'])
        with Path(target).open('r+b', buffering=0) as device:
            collect(root, product, device)
            os.fsync(device.fileno())
        run('blockdev', '--rereadpt', target)
        run('udevadm', 'settle')

    with Path(target).open('rb', buffering=0) as device:
        digest = media.digest_range(device, 0, product['size']).hex()
    release.require(
        digest == product['sha256'] and str(args.target.resolve()) == target,
        'Installer media read-back failed.',
    )
    sys.stdout.write('Signed installer media passed read-back verification.\n')


if __name__ == '__main__':
    try:
        main()
    except (
        release.ReleaseError,
        OSError,
        ValueError,
        KeyError,
        subprocess.SubprocessError,
    ) as error:
        raise SystemExit(
            str(error)
            if isinstance(error, release.ReleaseError)
            else 'Media creation failed closed.'
        ) from None
