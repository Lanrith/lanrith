"""Write a private migration template for the selected shadow image."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lanrith.compiler import render
from lanrith.compiler.policy.admission_review import template


def write(router: Path, output: Path) -> None:
    """Compile the ordinary access and admission policy without changing the input."""
    value = render.load(router)
    document = template(value, render.render(value))
    payload = (json.dumps(document, indent=2, sort_keys=True, allow_nan=False) + '\n').encode()
    with os.fdopen(os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream:
        stream.write(payload)


def main() -> None:
    """Generate an incomplete review for the operator to populate with observed evidence."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--router', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    options = parser.parse_args()
    write(options.router, options.output)


if __name__ == '__main__':
    main()
