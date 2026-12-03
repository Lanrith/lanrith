#!/usr/bin/env python3
"""Emit the cache lookup hint; it never authorizes cached content."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from lanrith.build.resources.build_cache import key

value = key(Path(__file__).resolve().parents[2])
with Path(os.environ['GITHUB_OUTPUT']).open('a') as output:
    output.write('key=' + value + '\n')
