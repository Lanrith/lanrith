"""NAT64 producer and helper use the same clock after host suspension."""

import hashlib
import json
import unittest
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from lanrith.contracts.release.release import ReleaseError
from tests.support.translation import nat64_runtime as runtime


class Nat64RuntimeClockTests(unittest.TestCase):
    """Use boot time to enforce NAT64 readiness expiry across system suspension."""

    def test_readiness_uses_kernel_boot_time_and_expires_across_suspend(self) -> None:
        """Readiness uses kernel boot time and expires across suspend."""
        configuration = b'synthetic immutable translator configuration\n'
        manifest = {'interface': 'nat64', 'state_directory': '/synthetic-state'}
        component = {'pending_set': 'native_n64_0_pending'}
        observation = {
            'pid': 123,
            'start_ticks': '456',
            'monotonic': 100000,
            'executable_device': 1,
            'executable_inode': 2,
            'configuration_sha256': hashlib.sha256(configuration).hexdigest(),
        }

        def read(path: Path, _maximum: int) -> bytes:
            return configuration if path.name == 'tayga.conf' else json.dumps(observation).encode()

        def read_text(path: Path, *_args: object, **_kwargs: object) -> str:
            if str(path) == '/proc/uptime':
                return '100000.00 111111.11\n'
            if path.name == 'stat':
                return '123 (tayga) ' + ' '.join(['S'] + ['0'] * 18 + ['456'])
            if path.name == 'status':
                return 'Uid:\t1001\t1001\t1001\t1001\n' + ''.join(
                    key + ':\t0000000000000000\n'
                    for key in ('CapEff', 'CapPrm', 'CapInh', 'CapAmb')
                )
            raise AssertionError('Unexpected clock or process input: ' + str(path))

        with ExitStack() as stack:
            for target, attribute, options in (
                (runtime.routes, 'status', {}),
                (runtime.allocations, 'secure_state_directory', {}),
                (runtime.allocations, 'load', {'return_value': {}}),
                (runtime.allocations, 'configuration', {'return_value': configuration}),
                (runtime, 'read', {'side_effect': read}),
                (runtime.time, 'monotonic', {'return_value': 10}),
                (runtime.pwd, 'getpwnam', {'return_value': SimpleNamespace(pw_uid=1001)}),
                (Path, 'stat', {'return_value': SimpleNamespace(st_dev=1, st_ino=2)}),
                (Path, 'read_text', {'autospec': True, 'side_effect': read_text}),
                (
                    Path,
                    'read_bytes',
                    {
                        'return_value': (
                            b'/usr/lib/lanrith/tayga-internal\0--nodetach\0--config\0'
                            b'/run/lanrith-nat64/tayga.conf\0'
                        )
                    },
                ),
            ):
                stack.enter_context(patch.object(target, attribute, **options))
            runtime.status(manifest, component)
            for timestamp in (10, 99995.99, 100000.01):
                with self.subTest(timestamp=timestamp):
                    observation['monotonic'] = timestamp

                    with self.assertRaisesRegex(ReleaseError, 'stale'):
                        runtime.status(manifest, component)
            observation['monotonic'] = 100000
            for inode in (0, 3, True, 2.0):
                with self.subTest(executable_inode=inode):
                    observation['executable_inode'] = inode

                    with self.assertRaises(ReleaseError):
                        runtime.status(manifest, component)


if __name__ == '__main__':
    unittest.main()
