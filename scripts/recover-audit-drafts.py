#!/usr/bin/env python3
"""Resume authenticated archive publication without rerunning old source."""
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from automation.draft_recovery import recover

if __name__ == '__main__':
    recover(os.environ['GITHUB_REPOSITORY'], Path(os.environ['RUNNER_TEMP'])/'archive-recovery.json')
