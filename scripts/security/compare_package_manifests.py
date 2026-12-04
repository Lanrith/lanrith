#!/usr/bin/env python3
"""Compare the Debian package records in two mkosi JSON manifests."""

from __future__ import annotations

import json
import sys
from pathlib import Path


def package_records(path: Path) -> list[str]:
    """Read and normalize the package records used to compare two manifests."""
    with path.open(encoding='utf-8') as stream:
        document = json.load(stream)
    records = document.get('packages')
    if not isinstance(records, list) or not records:
        msg = 'Package manifest has no package records.'
        raise SystemExit(msg)
    return sorted(json.dumps(record, sort_keys=True, separators=(',', ':')) for record in records)


def main() -> int:
    """Report package additions, removals and version changes between two manifests."""
    try:
        public, signed = sys.argv[1:]
    except ValueError:
        msg = 'usage: compare_package_manifests.py PUBLIC SIGNED'
        raise SystemExit(msg) from None

    if package_records(Path(public)) != package_records(Path(signed)):
        msg = 'Signed package manifest differs from the audited public package set.'
        raise SystemExit(msg)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
