"""Native interpreter links must stay inside the selected image."""

import tempfile
import unittest
from pathlib import Path

from lanrith.build.finalize_image import policy_compiler_dependencies


class PolicyDependencyTests(unittest.TestCase):
    """Resolve the native policy interpreter within the authenticated image."""

    def setUp(self) -> None:
        """Build a temporary image root containing the policy tools used for dependency checks."""
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        for name in ('usr/bin/router-policy-profile', 'usr/sbin/nft', 'usr/bin/python3.13'):
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('synthetic executable')
        self.python = self.root / 'usr/bin/python3'

    def test_live_wan_requires_a_qualified_component_pair(self) -> None:
        """Reject an older helper or a substituted ownership collector."""
        self.python.symlink_to('python3.13')
        manifest = self.root / 'usr/share/lanrith/wan.json'
        manifest.parent.mkdir(parents=True)
        manifest.write_text('{}')

        with self.assertRaisesRegex(ValueError, 'live-wan-v2'):
            policy_compiler_dependencies(self.root)

        marker = self.root / 'usr/share/router-policy-agent/live-wan-v2'
        marker.parent.mkdir()
        marker.symlink_to(manifest)
        with self.assertRaisesRegex(ValueError, 'Unsafe policy'):
            policy_compiler_dependencies(self.root)

    def test_distribution_link_and_regular_interpreter_are_supported(self) -> None:
        """Distribution link and regular interpreter are supported."""
        self.python.symlink_to('python3.13')
        policy_compiler_dependencies(self.root)
        self.python.unlink()
        self.python.write_text('synthetic regular interpreter')
        policy_compiler_dependencies(self.root)

    def test_host_absolute_parent_and_unexpected_links_are_rejected(self) -> None:
        """Host absolute parent and unexpected links are rejected."""
        for target in (
            '/usr/bin/python3.13',
            '../bin/python3.13',
            '../../outside',
            'other-python',
            '.',
        ):
            with self.subTest(target=target):
                self.python.symlink_to(target)

                with self.assertRaises(ValueError):
                    policy_compiler_dependencies(self.root)
                self.python.unlink()

    def test_missing_or_indirect_interpreter_targets_are_rejected(self) -> None:
        """Missing or indirect interpreter targets are rejected."""
        self.python.symlink_to('python3.14')

        with self.assertRaises(ValueError):
            policy_compiler_dependencies(self.root)
        target = self.root / 'usr/bin/python3.14'
        target.symlink_to('python3.13')

        with self.assertRaises(ValueError):
            policy_compiler_dependencies(self.root)
        target.unlink()
        target.mkdir()

        with self.assertRaises(ValueError):
            policy_compiler_dependencies(self.root)

    def test_other_compilers_cannot_be_replaced_with_links(self) -> None:
        """Other compilers cannot be replaced with links."""
        self.python.symlink_to('python3.13')
        for name in ('usr/bin/router-policy-profile', 'usr/sbin/nft'):
            path = self.root / name
            path.unlink()
            path.symlink_to(self.root / 'usr/bin/python3.13')

            with self.subTest(name=name), self.assertRaises(ValueError):
                policy_compiler_dependencies(self.root)
            path.unlink()
            path.write_text('synthetic executable')


if __name__ == '__main__':
    unittest.main()
