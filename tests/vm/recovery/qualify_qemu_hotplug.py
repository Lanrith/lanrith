#!/usr/bin/env python3
"""Check read-only Q35 hotplug support using only a disposable regular file."""

import json
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def main() -> None:
    """Check Q35 read-only hotplug with a disposable disk file."""
    qemu = shutil.which('qemu-system-x86_64')
    if qemu is None or not Path(qemu).is_absolute():
        message = 'The hotplug fixture requires a QEMU executable on an absolute search path.'
        raise FileNotFoundError(message)

    with tempfile.TemporaryDirectory(prefix='lanrith-hotplug-smoke-') as directory:
        qmp = Path(directory) / 'qmp'
        disk = Path(directory) / 'disk.raw'
        with disk.open('wb') as stream:
            stream.truncate(1024 * 1024)
        process = subprocess.Popen(
            [
                qemu,
                '-machine',
                'q35,accel=tcg',
                '-nodefaults',
                '-display',
                'none',
                '-S',
                '-qmp',
                f'unix:{qmp},server=on,wait=off',
                '-device',
                'pcie-root-port,id=lanrith-hotplug-port,chassis=1',
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + 15
            while not qmp.exists() and time.monotonic() < deadline:
                time.sleep(0.1)
            with socket.socket(socket.AF_UNIX) as client:
                client.settimeout(10)
                client.connect(str(qmp))
                with client.makefile('rwb', buffering=0) as stream:
                    json.loads(stream.readline())

                    def call(name: str, arguments: dict | None = None) -> None:
                        request = {'execute': name}
                        if arguments is not None:
                            request['arguments'] = arguments
                        stream.write(json.dumps(request).encode() + b'\n')
                        while True:
                            result = json.loads(stream.readline())
                            if 'error' in result:
                                msg = 'Synthetic QEMU hotplug rejected.'
                                raise RuntimeError(msg)
                            if 'return' in result:
                                return

                    call('qmp_capabilities')
                    call(
                        'blockdev-add',
                        {
                            'node-name': 'test-file',
                            'driver': 'file',
                            'filename': str(disk),
                            'read-only': True,
                        },
                    )
                    call(
                        'blockdev-add',
                        {
                            'node-name': 'test-raw',
                            'driver': 'raw',
                            'file': 'test-file',
                            'read-only': True,
                        },
                    )
                    call(
                        'device_add',
                        {
                            'driver': 'virtio-blk-pci',
                            'id': 'test-device',
                            'drive': 'test-raw',
                            'serial': 'lanrith-readback',
                            'bus': 'lanrith-hotplug-port',
                        },
                    )
            sys.stdout.write(
                json.dumps({'schema': 1, 'scope': 'synthetic-q35-hotplug-only', 'result': 'pass'})
                + '\n'
            )
        finally:
            process.terminate()
            process.wait(timeout=10)


if __name__ == '__main__':
    main()
