#!/usr/bin/env python3
"""Publish the sealed audit envelope using only reviewed workflow source."""
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from automation.audit_archive import publish

if __name__ == '__main__':
    tag = publish(Path('evidence'), os.environ['GITHUB_REPOSITORY'], int(os.environ['GITHUB_RUN_ID']),
                  int(os.environ['GITHUB_RUN_ATTEMPT']), os.environ['GITHUB_SHA'])
    with open(os.environ['GITHUB_OUTPUT'], 'a') as stream:
        stream.write('tag='+tag+'\n')
