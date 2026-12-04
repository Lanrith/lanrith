"""Exercise hardware guards against synthetic sysfs; never touch host devices."""

import shutil
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path
from unittest.mock import Mock, patch

from lanrith.compiler import render as config
from lanrith.compiler.hardware import hardware_config
from lanrith.contracts.release.release import ReleaseError
from lanrith.runtime.hardware import hardware


def emulate_drivers(device: Path) -> Callable[..., int]:
    """Simulate driver binding and unbinding when the fixture sysfs files are written."""
    write = Path.write_text

    def effect(
        path: Path,
        data: str,
        encoding: str | None = None,
        errors: str | None = None,
        newline: str | None = None,
    ) -> int:
        result = write(path, data, encoding=encoding, errors=errors, newline=newline)
        if path.name == 'unbind':
            (device / 'driver').unlink()
            shutil.rmtree(device / 'net')
        elif path.name == 'bind':
            (device / 'driver').symlink_to(path.parent)
            if path.parent.name != 'vfio-pci':
                (device / 'net/port0').mkdir(parents=True)
                (device / 'net/port0/address').write_text('02:00:00:00:05:01\n')
        return result

    return effect


class HardwareTests(unittest.TestCase):
    """Exercise hardware discovery and driver binding against synthetic sysfs files."""

    def fixture(self, root: Path, driver: str = 'virtio-pci') -> Path:
        """Populate a fixture PCI network device with the selected driver."""
        bdf = '0000:05:00.0'
        device = root / 'bus/pci/devices' / bdf
        group = root / 'kernel/iommu_groups/7'
        (device / 'net/port0').mkdir(parents=True)
        (group / 'devices').mkdir(parents=True)
        (group / 'devices' / bdf).symlink_to(device)
        (device / 'iommu_group').symlink_to(group)
        for name in (driver, 'vfio-pci'):
            path = root / 'bus/pci/drivers' / name
            path.mkdir(parents=True)
            (path / 'unbind').touch()
        (device / 'driver').symlink_to(root / 'bus/pci/drivers' / driver)
        for key in (
            'vendor',
            'device',
            'subsystem_vendor',
            'subsystem_device',
            'revision',
            'class',
        ):
            (device / key).write_text('0x1234\n')
        (device / 'driver_override').write_text('(null)\n')
        (root / 'class/net').mkdir(parents=True)
        interface = root / 'class/net/port0'
        interface.symlink_to(device / 'net/port0')
        (interface / 'address').write_text('02:00:00:00:05:01\n')
        return device

    def test_multiple_declared_drivers_bind_without_a_model_default(self) -> None:
        """Bind each declared driver without applying a model-specific default."""
        for driver in ('virtio-pci', 'igb', 'mlx5_core'):
            with self.subTest(driver=driver), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                device = self.fixture(root, driver)
                run = Mock()
                with patch.object(Path, 'write_text', emulate_drivers(device)):
                    for group in (7, '7'):
                        hardware.bind_device(
                            device.name,
                            group,
                            'port0',
                            '02:00:00:00:05:01',
                            driver,
                            sysfs=root,
                            state=root / 'state',
                            run=run,
                        )

                self.assertEqual(run.call_count, 2)
                hardware.vfio_device(device.name, '7', sysfs=root)

    def test_shared_group_wrong_identity_and_driver_fail_before_any_mutation(self) -> None:
        """Shared group wrong identity and driver fail before any mutation."""
        for change in ('shared', 'group', 'mac', 'driver', 'path'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                device = self.fixture(root)
                if change == 'shared':
                    (root / 'kernel/iommu_groups/7/devices/0000:05:00.1').touch()
                run = Mock()

                with (
                    patch.object(Path, 'write_text') as write,
                    self.assertRaises((ReleaseError, OSError)),
                ):
                    hardware.bind_device(
                        '../bad' if change == 'path' else device.name,
                        '8' if change == 'group' else '7',
                        'port0',
                        '02:00:00:00:05:02' if change == 'mac' else '02:00:00:00:05:01',
                        'igb' if change == 'driver' else 'virtio-pci',
                        sysfs=root,
                        state=root / 'state',
                        run=run,
                    )
                run.assert_not_called()
                write.assert_not_called()

    def test_status_needs_only_declared_interfaces_and_hugepage_budget(self) -> None:
        """Status needs only declared interfaces and hugepage budget."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            interface = root / 'class/net/port0'
            interface.mkdir(parents=True)
            (interface / 'address').write_text('02:00:00:00:05:01\n')
            value = {
                'hardware': {
                    'interfaces': {'edge': {'name': 'port0', 'match': {'mac': '02:00:00:00:05:01'}}}
                },
                'services': {},
            }
            hardware.network_status(hardware_config.manifest(value), sysfs=root)
            value['hardware']['acceleration'] = {'pci': ['0000:05:00.0'], 'hugepages_mib': 6}
            pages = root / 'kernel/mm/hugepages/hugepages-2048kB/nr_hugepages'
            pages.parent.mkdir(parents=True)
            pages.write_text('3\n')
            hardware.network_status(hardware_config.manifest(value), sysfs=root)
            pages.write_text('2\n')

            with self.assertRaisesRegex(ReleaseError, 'hugepage allocation'):
                hardware.network_status(hardware_config.manifest(value), sysfs=root)

    def test_acceleration_rejects_duplicate_devices_and_fractional_pages(self) -> None:
        """Acceleration rejects duplicate devices and fractional pages."""
        value = config.load(Path(__file__).resolve().parents[4] / 'examples/minimal.yaml')
        for acceleration in (
            {'pci': ['0000:05:00.0'] * 2, 'hugepages_mib': 4},
            {'pci': ['0000:05:00.0'], 'hugepages_mib': 3},
        ):
            value['hardware']['acceleration'] = acceleration

            with self.assertRaises(ReleaseError):
                config.normalize(value)
