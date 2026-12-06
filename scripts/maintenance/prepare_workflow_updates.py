#!/usr/bin/env python3
"""Prepare workflow update data using only the trusted controller implementation."""

import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(ROOT := Path(__file__).resolve().parents[2]))
from automation.common import canonical, repository
from automation.maintenance.control_updates import (
    ControllerAssessmentPendingError,
    prepare,
    proposal_paths,
)

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--owner', required=True, type=Path)
parser.add_argument('--output', required=True, type=Path)
args = parser.parse_args()
owner = args.owner.resolve()
repo = repository(os.environ['GITHUB_REPOSITORY'])
blocked = None
try:
    record = prepare(owner, ROOT, repo)
except ControllerAssessmentPendingError as waiting:
    record, blocked = None, str(waiting)
    sys.stdout.write(blocked + '\nNo controller update or approval was produced.\n')
paths = proposal_paths(owner, repo) if record else []
args.output.write_bytes(
    canonical(
        {
            'changed': bool(record),
            'record': record,
            'paths': paths,
            'state': 'awaiting-controller-assessment'
            if blocked
            else 'proposed'
            if record
            else 'current',
            'blocked_reason': blocked,
        }
    )
)
if blocked and os.environ.get('GITHUB_STEP_SUMMARY'):
    with Path(os.environ['GITHUB_STEP_SUMMARY']).open('a') as summary:
        summary.write(blocked + '\n\nNo controller update or approval was produced.\n')
if os.environ.get('GITHUB_OUTPUT'):
    with Path(os.environ['GITHUB_OUTPUT']).open('a') as stream:
        stream.write('changed=' + str(bool(record)).lower() + '\n')
        if paths:
            stream.write(
                'paths<<LANRITH_PROPOSAL_PATHS\n' + '\n'.join(paths) + '\nLANRITH_PROPOSAL_PATHS\n'
            )
