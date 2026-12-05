#!/usr/bin/env python3
"""Reject compiler inputs and compiler dependencies from the assembled image."""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lanrith.build.runtime_boundary import verify_runtime
from lanrith.build.runtime_files import steady_files


def check(root: Path) -> None:
    """Verify that the staged image contains only the admitted runtime file set."""
    verify_runtime(root, steady_files(root))


def main() -> None:
    """Compare the assembled image's Python files and imports with its runtime inventory."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    args = parser.parse_args()
    check(args.root)
    sys.stdout.write('Compiled runtime boundary verified.\n')


if __name__ == '__main__':
    main()
