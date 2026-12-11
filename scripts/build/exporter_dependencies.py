#!/usr/bin/env python3
"""Apply authenticated dependency pins before exporter tests, compilation and scanning."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING

sys.path.insert(0, str(ROOT := Path(__file__).resolve().parents[2]))
from lanrith.build.packages import go_download, go_pins

if TYPE_CHECKING:
    import subprocess
    from typing import Unpack

    from lanrith.contracts.process import RunOptions


def run(*arguments: str, **kwargs: Unpack[RunOptions]) -> subprocess.CompletedProcess:
    """Resolve authenticated modules using the bounded public Go transport."""
    if arguments[:3] == ('go', 'mod', 'download'):
        return go_download.download(*arguments[3:], **kwargs)
    if arguments[:2] == ('go', 'get'):
        return go_download.resolve(*arguments[2:], **kwargs)
    return go_download.metadata(*arguments[1:], **kwargs)


def main() -> None:
    """Select only the reviewed module profile for this exporter."""
    parser = argparse.ArgumentParser()
    parser.add_argument('component', choices=('node-exporter', 'chrony-exporter'))
    parser.add_argument('source', type=Path)
    args = parser.parse_args()
    pin = json.loads((ROOT / 'builders' / args.component / 'source.json').read_bytes())
    go_pins.apply(args.source, pin['security_modules'], run, profile=args.component)


if __name__ == '__main__':
    main()
