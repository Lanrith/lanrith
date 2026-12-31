"""Check PCR selection, signed boot artifacts and compatibility between installed images."""

import copy
import io
import json
import shutil
import ssl
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from lanrith.build import assembly as build
from lanrith.build.boot import boot_policy
from lanrith.build.executables import build_tool
from lanrith.compiler import render as config
from lanrith.contracts.release import image_contract, release
from lanrith.runtime.update import state_contract
from tests.support.credentials.certificates import self_signed_rsa
from tests.support.legacy import early_unlock, fallback_state


class BootPolicyTests(unittest.TestCase):
    """Check the signed boot policy and the public material installed in the image."""

    @classmethod
    def setUpClass(cls) -> None:
        """Generate a disposable key and certificate for boot policy signing."""
        cls.temporary = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temporary.name)
        cls.key, cls.cert = cls.root / 'key.pem', cls.root / 'cert.pem'
        self_signed_rsa(cls.key, cls.cert, common_name='Disposable test authority')
        cls.key.chmod(0o600)

    @classmethod
    def tearDownClass(cls) -> None:
        """Remove the shared temporary key and certificate directory."""
        cls.temporary.cleanup()

    def test_signed_tpm_build_uses_pcr_7_11_15_without_shipping_signing_material(self) -> None:
        """Signed TPM build uses PCR 7 11 15 without shipping signing material."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            base = root / 'base.tar'
            base.write_bytes(b'synthetic-base')
            value = config.load(Path(__file__).resolve().parents[4] / 'examples/minimal.yaml')
            value['hardware']['boot'] = {
                'secure_boot': True,
                'console': 'ttyS0,115200n8',
                'recovery_console': 'ttyS0',
            }
            output = root / 'assembly'
            build.assembly(
                value,
                base,
                output,
                version='0.1.0',
                sequence=10,
                certificate=self.cert,
                private_key=self.key,
            )
            installed = json.loads(
                (output / 'mkosi.extra/usr/share/lanrith/installed.json').read_bytes()
            )

            self.assertEqual(installed['tpm_policy']['direct_pcrs'], [7, 15])
            self.assertEqual(installed['tpm_policy']['signed_pcrs'], [11])
            self.assertEqual(installed['image_contract']['recovery'], {'mode': 'local-v1'})
            self.assertIn('SignExpectedPcr=yes\n', (output / 'mkosi.conf').read_text())
            self.assertIn(
                'Bootloader=systemd-boot\nShimBootloader=none\n',
                (output / 'mkosi.conf').read_text(),
            )

            native = output / 'mkosi.images/initrd/mkosi.extra'
            self.assertTrue((native / 'usr/bin/lanrith-verify-default').is_file())
            self.assertTrue((native / 'usr/lib/lanrith/lanrith/runtime/boot/trial.py').is_file())
            self.assertFalse((native / 'usr/share/lanrith/loader/predecessor.sha256').exists())
            self.assertIn('headless=yes', (native / 'etc/crypttab').read_text())
            close = (native / 'etc/systemd/system/lanrith-close-unlock.service').read_text()
            self.assertIn('AssertSecurity=measured-uki', close)
            self.assertIn('--bank=sha256 --pcr=15', close)
            self.assertIn('enter-initrd', (output / 'signing-tools/ukify').read_text())

            secret = self.key.read_bytes()
            for tree in (output / 'mkosi.extra', output / 'mkosi.images/initrd/mkosi.extra'):
                for path in tree.rglob('*'):
                    if path.is_file() and not path.is_symlink():
                        self.assertNotIn(path.suffix, ('.yaml', '.yml'))
                        self.assertNotIn(secret, path.read_bytes())

    @unittest.skipUnless(
        all(shutil.which(name) for name in ('sbsign', 'sbverify', 'mformat', 'mcopy', 'mmd')),
        'Requires the pinned image builder EFI signing and FAT tools.',
    )
    def test_efi_readback_rejects_an_unselected_owner_signed_first_stage_and_wrong_shim_pin(
        self,
    ) -> None:
        """EFI readback rejects an unselected owner signed first stage and wrong shim pin."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            esp = root / 'esp.fat'
            with esp.open('wb') as stream:
                stream.truncate(16 * 1024**2)

            def run(tool: str, *args: str | Path) -> None:
                subprocess.run([build_tool(tool), *args], check=True, capture_output=True)

            run('mformat', '-i', esp, '::')
            for folder in ('EFI', 'EFI/BOOT', 'EFI/systemd'):
                run('mmd', '-i', esp, '::/' + folder)
            source = Path('/usr/lib/systemd/boot/efi')
            loader, stub = root / 'systemd.efi', root / 'stub.efi'
            for binary, signed in (
                (source / 'systemd-bootx64.efi', loader),
                (source / 'linuxx64.efi.stub', stub),
            ):
                run('sbsign', '--key', self.key, '--cert', self.cert, '--output', signed, binary)
            run('mcopy', '-i', esp, loader, '::/EFI/systemd/systemd-bootx64.efi')
            entry = '::/EFI/BOOT/BOOTX64.EFI'
            run('mcopy', '-i', esp, loader, entry)
            build.verify_efi_entries(str(esp), self.cert, {}, stub)
            run('mcopy', '-o', '-i', esp, stub, entry)

            with self.assertRaisesRegex(release.ReleaseError, 'selected trust'):
                build.verify_efi_entries(str(esp), self.cert, {}, stub)
            shim = Path('/usr/lib/shim/shimx64.efi.signed')
            run('mcopy', '-o', '-i', esp, shim, entry)
            run('mcopy', '-i', esp, loader, '::/EFI/BOOT/grubx64.efi')
            run('mcopy', '-i', esp, boot_policy.MOK_MANAGER, '::/EFI/BOOT/mmx64.efi')
            der = root / 'LANRITH.CER'
            der.write_bytes(ssl.PEM_cert_to_DER_cert(self.cert.read_text()))
            run('mcopy', '-i', esp, der, '::/LANRITH.CER')
            boot = {'removable_shim_sha256': release.file_record(shim)['sha256']}

            build.verify_efi_entries(str(esp), self.cert, boot, stub)

            with self.assertRaisesRegex(release.ReleaseError, 'selected trust'):
                build.verify_efi_entries(
                    str(esp), self.cert, {'removable_shim_sha256': '0' * 64}, stub
                )

            run('mcopy', '-o', '-i', esp, self.cert, '::/LANRITH.CER')
            with self.assertRaisesRegex(release.ReleaseError, 'enrollment certificate'):
                build.verify_efi_entries(str(esp), self.cert, boot, stub)

            run('mcopy', '-o', '-i', esp, loader, '::/EFI/BOOT/mmx64.efi')
            with self.assertRaisesRegex(release.ReleaseError, 'MokManager'):
                build.verify_efi_entries(str(esp), self.cert, boot, stub)

    def test_enrollment_exports_only_the_public_certificate_in_der(self) -> None:
        """MokManager must see the owner boot certificate in binary X.509 format."""
        expected = ssl.PEM_cert_to_DER_cert(self.cert.read_text())
        der = self.root / 'owner.der'
        der.write_bytes(expected)

        self.assertEqual(boot_policy.enrollment_certificate(self.cert), expected)
        self.assertEqual(boot_policy.enrollment_certificate(der), expected)

    def test_private_pcr_key_permissions_are_enforced(self) -> None:
        """Private PCR key permissions are enforced."""
        key = self.root / 'unsafe.pem'
        key.write_bytes(self.key.read_bytes())
        key.chmod(0o644)

        with self.assertRaisesRegex(release.ReleaseError, 'protected'):
            boot_policy.public_key(key, self.cert)

    def test_build_paths_cannot_inject_mkosi_configuration(self) -> None:
        """Build paths cannot inject mkosi configuration."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            base = root / 'base'
            base.write_bytes(b'synthetic')
            value = config.load(Path(__file__).resolve().parents[4] / 'examples/minimal.yaml')

            with self.assertRaisesRegex(release.ReleaseError, 'Build paths'):
                build.assembly(value, base, root / 'unsafe\n[Content]', version='0.1.0', sequence=9)

    def test_policy_requires_shared_interlock_and_reviewed_fallback(self) -> None:
        """A compatible inert slot may bridge from an unknown or legacy image."""
        base = self.root / 'policy-base'
        base.write_bytes(b'synthetic')
        value = {'hardware': {'machine_id': 'a' * 32}, 'identity': {}}

        def contract(identity: dict) -> dict:
            return boot_policy.contract({**value, 'identity': identity}, base, self.cert, None, {})

        legacy = contract({'policy': {'enabled': True}})
        disabled = contract({})
        shadow = contract({'additive': {'mode': 'shadow'}})
        active = contract(
            {'additive': {'mode': 'enforce', 'migration': {'previous_image': 'e' * 64}}}
        )
        image_contract.compatible(legacy, disabled)
        image_contract.compatible(disabled, active)
        image_contract.compatible(active, shadow)
        image_contract.compatible(active, active)
        image_contract.check_policy_predecessor(active, 'e' * 64)

        with self.assertRaisesRegex(release.ReleaseError, 'migration preview'):
            image_contract.check_policy_predecessor(active, 'd' * 64)
        for first, second in [(legacy, active), (active, legacy)]:
            with self.assertRaisesRegex(release.ReleaseError, 'emergency disable'):
                image_contract.compatible(first, second)

        missing = copy.deepcopy(active)
        del missing['state']['router_policy']['previous_image']
        with self.assertRaisesRegex(release.ReleaseError, 'emergency disable'):
            image_contract.validate(missing)

        with (
            patch.object(state_contract, 'locked_directory'),
            patch.object(state_contract, 'retained', return_value=active),
            patch.object(state_contract, 'publish_changed') as publish,
        ):
            state_contract.remember({'image_contract': shadow, 'state_directory': '/unused'})
        previous = publish.call_args.args[1]
        with self.assertRaisesRegex(release.ReleaseError, 'emergency disable'):
            state_contract.check_retained(previous, legacy)

    def test_opaque_state_rejects_base_or_authority_change(self) -> None:
        """Opaque state rejects base or authority change."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            base = root / 'base'
            base.write_bytes(b'one')
            value = {'hardware': {'machine_id': 'a' * 32}}

            before = boot_policy.contract(value, base, self.cert, b'public', {})
            image_contract.compatible(before, copy.deepcopy(before))
            base.write_bytes(b'two')
            after = boot_policy.contract(value, base, self.cert, b'public', {})

            with self.assertRaisesRegex(release.ReleaseError, 'state'):
                image_contract.compatible(before, after)
            changed = copy.deepcopy(before)
            changed['trust']['authorities']['pcr_policy'] = 'b' * 64

            with self.assertRaisesRegex(release.ReleaseError, 'Trust'):
                image_contract.compatible(before, changed)

    def test_declared_formats_allow_compatible_base_updates_and_reject_format_changes(self) -> None:
        """Declared formats allow compatible base updates and reject format changes."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)

            def archive(name: str, version: str, extra: bytes) -> Path:
                path = root / name
                with tarfile.open(path, 'w') as output:
                    payload = json.dumps(
                        {
                            'schema': 1,
                            'consumers': {'platform': {'writes': version, 'reads': [version]}},
                        }
                    ).encode()
                    info = tarfile.TarInfo('usr/share/lanrith/state-formats.json')
                    info.size = len(payload)
                    info.mode = 0o644
                    output.addfile(info, io.BytesIO(payload))
                    info = tarfile.TarInfo('usr/share/changed-package')
                    info.size = len(extra)
                    output.addfile(info, io.BytesIO(extra))
                return path

            first = archive('base-1.tar', 'platform-v1', b'package revision one')
            second = archive('base-2.tar', 'platform-v1', b'package revision two')
            third = archive('base-3.tar', 'platform-v2', b'changed persistent format')
            value = {'hardware': {'machine_id': 'a' * 32}}

            before = boot_policy.contract(value, first, self.cert, b'public', {})
            image_contract.compatible(
                before, boot_policy.contract(value, second, self.cert, b'public', {})
            )

            with self.assertRaises(release.ReleaseError):
                image_contract.compatible(
                    before, boot_policy.contract(value, third, self.cert, b'public', {})
                )

    def test_host_identity_rotation_needs_a_compatible_fallback_and_restore_pin(self) -> None:
        """Host identity rotation needs a compatible fallback and restore pin."""
        base = self.root / 'ssh-base'
        base.write_bytes(b'synthetic')
        value = {'hardware': {'machine_id': 'a' * 32}, 'administration': {}}
        admin = value['administration']

        def contract() -> dict:
            return boot_policy.contract(value, base, self.cert, b'public', {})

        bridge = contract()
        legacy = copy.deepcopy(bridge)
        legacy['state']['ssh_identity'] = {
            'writes': image_contract.SSH_V1,
            'reads': [image_contract.SSH_V1],
        }
        image_contract.compatible(legacy, bridge)
        admin['host_key_rotation'] = '1' * 32

        rotation = contract()
        image_contract.compatible(bridge, rotation)

        with self.assertRaisesRegex(release.ReleaseError, 'transactional reader'):
            image_contract.compatible(legacy, rotation)
        del legacy['state']['ssh_identity']

        with self.assertRaisesRegex(release.ReleaseError, 'transactional reader'):
            image_contract.compatible(rotation, legacy)
        admin['host_key_state'] = '/var/lib/alternate/ssh'

        with self.assertRaisesRegex(release.ReleaseError, 'same persistent directory'):
            image_contract.compatible(bridge, contract())
        del admin['host_key_state']
        admin['host_key_pin'] = {
            'generation': admin['host_key_rotation'],
            'fingerprint': 'SHA256:' + 'A' * 43,
        }

        pinned = contract()
        image_contract.compatible(rotation, pinned)
        admin['host_key_pin']['fingerprint'] = 'SHA256:' + 'B' * 42 + 'A'

        with self.assertRaisesRegex(release.ReleaseError, 'pinned host identity'):
            image_contract.compatible(contract(), pinned)
        del admin['host_key_pin']
        admin['host_key_rotation'] = '2' * 32

        with self.assertRaisesRegex(release.ReleaseError, 'pinned host identity'):
            image_contract.compatible(pinned, contract())
        with (
            patch.object(state_contract, 'locked_directory'),
            patch.object(state_contract, 'retained', return_value=rotation),
            patch.object(state_contract, 'publish_changed') as publish,
        ):
            state_contract.remember({'image_contract': bridge, 'state_directory': '/unused'})
        retained = publish.call_args.args[1]

        self.assertEqual(
            retained['state']['ssh_identity']['writes'], rotation['state']['ssh_identity']['writes']
        )
        with self.assertRaisesRegex(release.ReleaseError, 'transactional reader'):
            state_contract.check_retained(retained, legacy)

    def test_steady_contract_cannot_disguise_a_weaker_pcr_authority(self) -> None:
        """Steady contract cannot disguise a weaker PCR authority."""
        base = {
            'schema': 1,
            'machine_id': 'a' * 32,
            'state': {'platform': {'writes': 'v1', 'reads': ['v1']}},
            'trust': {
                'generation': 1,
                'transition': 'steady',
                'authorities': {
                    'manifest': 'a' * 64,
                    'secure_boot': 'a' * 64,
                    'verity': 'a' * 64,
                    'pcr_policy': 'b' * 64,
                },
            },
        }
        value = {
            'image_contract': base,
            'fallback_contract': copy.deepcopy(base),
            'state_directory': '/var/lib/lanrith',
            'tpm_policy': None,
        }

        with self.assertRaisesRegex(release.ReleaseError, 'PCR authority'):
            fallback_state.validate(value)

    def test_fallback_runtime_must_match_the_signed_state_and_default_tpm_policy(self) -> None:
        """Fallback runtime must match the signed state and default TPM policy."""
        policy = early_unlock.policy(b'synthetic-public-key')
        contract = {
            'schema': 1,
            'machine_id': 'a' * 32,
            'state': {'platform': {'writes': 'v1', 'reads': ['v1']}},
            'trust': {
                'generation': 1,
                'transition': 'steady',
                'authorities': {
                    'manifest': 'a' * 64,
                    'secure_boot': 'a' * 64,
                    'verity': 'a' * 64,
                    'pcr_policy': policy['public_key_sha256'],
                },
            },
        }
        steady = {
            'image_contract': contract,
            'fallback_contract': copy.deepcopy(contract),
            'state_directory': '/var/lib/lanrith',
            'tpm_policy': policy,
        }
        installed = {
            'image_id': 'router',
            'steady_state': steady,
            'fallback_binding': {'release': {'sequence': 9, 'uki_name': 'router_9.efi'}},
        }
        previous = {
            'layout': 'ab-verity-v3',
            'image_id': 'router',
            'deployment_sequence': 9,
            'uki_name': 'router_9.efi',
            'machine_id': 'a' * 32,
            'image_contract': contract,
            'state_directory': '/var/lib/lanrith',
            'tpm_policy': copy.deepcopy(policy),
            'boot': {},
        }
        with patch.object(
            fallback_state.factory,
            'enrollment_tokens',
            return_value=['systemd-tpm2', 'systemd-recovery'],
        ) as tokens:
            self.assertFalse(fallback_state.compare(installed, previous, {})['authorized_to_boot'])
            tokens.assert_called_once_with({}, tpm_required=True, policy=policy)
            previous['tpm_policy']['direct_pcrs'] = [7]

            with self.assertRaises(release.ReleaseError):
                fallback_state.compare(installed, previous, {})
