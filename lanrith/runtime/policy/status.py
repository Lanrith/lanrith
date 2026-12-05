"""Read one fixed policy status endpoint as the unprivileged operator."""

import argparse
import json
import os
import pwd
import subprocess
import sys
import time

MAX_DIRECTORY_AGE_MS = 90_000


def query() -> dict:
    """Use the packaged client to authenticate the helper and decode its bounded report."""
    result = subprocess.run(
        [
            '/usr/bin/router-policy-status',
            '-socket',
            '/run/router-policy-ipc/status.sock',
            '-server-uid',
            '0',
            '-timeout',
            '5s',
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=6,
        check=False,
    )
    if result.returncode:
        msg = 'Policy status failed'
        raise ValueError(msg)
    return json.loads(result.stdout)


def main() -> int | None:
    """Query the policy status socket within the requested wait interval."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--wait', type=int, default=0, choices=range(121), metavar='SECONDS')
    wait = parser.parse_args().wait
    if os.geteuid() != pwd.getpwnam('router-policy-operator').pw_uid:
        msg = 'Use the separate policy operator identity'
        raise PermissionError(msg)
    deadline = time.monotonic() + wait
    while True:
        try:
            report = query()
            valid = (
                report.get('mode') == 'enforce'
                and report.get('helper_state') == 'ready'
                and report.get('floor_state') == 'matches_pinned_contract'
                and not report.get('last_failure')
                and report.get('directory_age_ms') is not None
                and 0 <= report['directory_age_ms'] < MAX_DIRECTORY_AGE_MS
            )
            if valid or not wait:
                sys.stdout.write(json.dumps(report, sort_keys=True) + '\n')
                return 0 if valid else 1
        except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired):
            if not wait:
                raise
        if time.monotonic() >= deadline:
            msg = 'Policy enforcement did not become ready'
            raise TimeoutError(msg)
        time.sleep(1)


if __name__ == '__main__':
    raise SystemExit(main())
