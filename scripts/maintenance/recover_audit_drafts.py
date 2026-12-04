#!/usr/bin/env python3
"""Resume authenticated archive publication without rerunning old source."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from automation.maintenance.draft_recovery import recover

if __name__ == '__main__':
    recover(
        os.environ['GITHUB_REPOSITORY'], Path(os.environ['RUNNER_TEMP']) / 'archive-recovery.json'
    )
