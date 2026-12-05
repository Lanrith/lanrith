"""Private-owner and exact PID1 ACL copies admit only the selected consumer."""

import os
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


def access(uid: int, *, group: int = 0, other: int = 0, extra: int | None = None) -> bytes:
    """Encode a POSIX access ACL for the selected user, groups and permissions."""
    entries = [(1, 4, 0xFFFFFFFF), (2, 4, uid)]
    if extra is not None:
        entries.append((2, 4, extra))
    entries += [(4, group, 0xFFFFFFFF), (16, 4, 0xFFFFFFFF), (32, other, 0xFFFFFFFF)]
    return struct.pack('<I', 2) + b''.join(struct.pack('<HHI', *entry) for entry in entries)


@unittest.skipUnless(os.geteuid() == 0, 'Real root/named-user ACL needs isolated root.')
class CredentialACLTests(unittest.TestCase):
    """Verify the named reader's access using the kernel's effective ACL."""

    def test_kernel_named_user_read_does_not_grant_even_the_owning_group(self) -> None:
        """Kernel named user read does not grant even the owning group."""
        with tempfile.TemporaryDirectory(
            prefix='systemd-credential-test.', dir='/run'
        ) as temporary:
            root = Path(temporary)
            root.chmod(0o755)
            path = root / 'copy'
            path.write_bytes(b'synthetic-value')
            path.chmod(0o400)
            os.setxattr(path, 'system.posix_acl_access', access(2001))

            self.assertEqual((path.stat().st_uid, stat.S_IMODE(path.stat().st_mode)), (0, 0o440))
            probe = (
                'import sys\n'
                'from pathlib import Path\n'
                'assert Path(sys.argv[1]).read_bytes() == b"synthetic-value"'
            )

            def run(uid: int) -> subprocess.CompletedProcess:
                return subprocess.run(
                    [
                        '/usr/bin/setpriv',
                        '--reuid=' + str(uid),
                        '--regid=0',
                        '--clear-groups',
                        '--bounding-set=-all',
                        '--no-new-privs',
                        sys.executable,
                        '-I',
                        '-c',
                        probe,
                        str(path),
                    ],
                    check=False,
                    capture_output=True,
                    timeout=5,
                )

            self.assertEqual(run(2001).returncode, 0)
            self.assertNotEqual(run(2002).returncode, 0)
