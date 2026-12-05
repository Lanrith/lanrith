"""Check the access granted to the heartbeat service account inside the guest."""

import os
import pwd
import signal
import sys
import time
from pathlib import Path


def writer_access() -> None:
    """Exercise heartbeat writer permissions as the fixture service account."""
    uid = os.getuid()
    if uid in (0, pwd.getpwnam('alloy').pw_uid):
        raise AssertionError
    for name in (
        '/usr/share/lanrith/installed.json',
        '/run/lanrith/boot.json',
        '/run/lanrith/committed-boot.json',
    ):
        if not (Path(name).read_bytes() and not os.access(name, os.W_OK)):
            raise AssertionError
    try:
        Path('/usr/lib/lanrith/credentials/native/alloy-password').read_bytes()
    except PermissionError:
        pass
    else:
        msg = 'Writer could read exporter password'
        raise AssertionError(msg)
    sys.stdout.write(f'heartbeat fixture uid={uid}\n')
    sys.stdout.flush()
    if Path('/run/heartbeat-fixture/hold').exists():
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        time.sleep(120)


if __name__ == '__main__':
    writer_access()
