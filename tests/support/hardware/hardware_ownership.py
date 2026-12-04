"""Synthetic hardware declarations shared by unit and qualification tests."""

from pathlib import Path

from lanrith.compiler import render as config


def declaration() -> tuple:
    """Return the hardware declaration and device facts used by the ownership tests."""
    value = config.load(Path(__file__).resolve().parents[3] / 'examples/minimal.yaml')
    value['hardware']['interfaces']['core'] = {
        'name': 'port0',
        'owner': 'vpp',
        'state': 'down',
        'match': {'mac': '02:00:00:00:05:01'},
    }
    facts = {
        'interfaces': [
            {
                'name': 'port0',
                'mac': '02:00:00:00:05:01',
                'pci': '0000:05:00.0',
                'driver': 'virtio-pci',
                'iommu_group': 7,
                'iommu_members': ['0000:05:00.0'],
            }
        ],
        'hugepages': {'page_size_mib': 1024, 'pages': 2},
    }
    return config.normalize(value), facts
