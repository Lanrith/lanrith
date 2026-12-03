#!/usr/bin/env python3
"""Seal or verify a complete candidate-bound security campaign bundle."""

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lanrith.build.release import evidence_bundle
from lanrith.contracts.release.release import ReleaseError


def main(arguments: Sequence[str] | None = None) -> int:
    """Seal a campaign bundle or verify it against the expected candidate."""
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='operation', required=True)
    seal = commands.add_parser('seal')
    seal.add_argument('directory', type=Path)
    seal.add_argument('--key', required=True, type=Path)
    verify = commands.add_parser('verify')
    verify.add_argument('directory', type=Path)
    verify.add_argument('--certificate', required=True, type=Path)
    args = parser.parse_args(arguments)
    try:
        root = args.directory.absolute()
        if args.operation == 'seal':
            value = evidence_bundle.seal(root, args.key.absolute())
        else:
            value = evidence_bundle.verify(root, args.certificate.absolute())
        sys.stdout.write(
            str(value['campaign_id'] + ': ' + str(len(value['files'])) + ' files') + '\n'
        )
    except (OSError, ValueError, ReleaseError) as error:
        sys.stderr.write('evidence-bundle: ' + str(error) + '\n')
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
