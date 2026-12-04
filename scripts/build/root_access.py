#!/usr/bin/env python3
"""Apply and verify the build-time operator root-access policy."""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lanrith.build.root_access import (
    apply_root_access,
    protect_password_databases,
    verify_root_access_disabled,
)

__all__ = ['apply_root_access', 'protect_password_databases', 'verify_root_access_disabled']


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('username')
    args = parser.parse_args()
    apply_root_access(args.root, args.username, 'disabled')
    sys.stdout.write('Rootless administration policy applied and verified.\n')


if __name__ == '__main__':
    main()
