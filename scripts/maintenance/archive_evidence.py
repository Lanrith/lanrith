#!/usr/bin/env python3
"""Publish the sealed audit envelope using only reviewed workflow source."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from automation.maintenance.audit_archive import publish

if __name__ == '__main__':
    tag = publish(
        Path('evidence'),
        os.environ['GITHUB_REPOSITORY'],
        int(os.environ['GITHUB_RUN_ID']),
        int(os.environ['GITHUB_RUN_ATTEMPT']),
        os.environ['GITHUB_SHA'],
    )
    with Path(os.environ['GITHUB_OUTPUT']).open('a') as stream:
        stream.write('tag=' + tag + '\n')
