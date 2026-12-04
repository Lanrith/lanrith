"""Synthetic qualification contract data; never native execution evidence."""

from datetime import datetime
from pathlib import Path

from lanrith.build.qualification import firewall_qualification as gate


def sources(project: Path) -> None:
    """Create placeholder source files for the firewall implementation evidence."""
    for name in gate.IMPLEMENTATION:
        path = project / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            path.write_text('synthetic firewall implementation: ' + name)


def report(filesystem_sha256: str, now: datetime, project: Path | None = None) -> dict:
    """Build a firewall qualification report for the selected filesystem and library inventory."""
    libraries = {'usr/lib/x86_64-linux-gnu/libnftables.so.1.1.0': 'd' * 64}
    return {
        'schema': 1,
        'test': 'offline-firewall-observations',
        'result': 'pass',
        'assessed_at': now.isoformat(),
        'checks': sorted(gate.CHECKS),
        'external_network': False,
        'private_image_qualified': False,
        'image_boot_qualified': False,
        'container_cleanup': 'removed',
        'container_runtime': 'docker',
        'builder_image_sha256': 'f' * 64,
        'filesystem_sha256': filesystem_sha256,
        'generated_service_tested': True,
        'nft_sha256': 'c' * 64,
        'builder_libraries_sha256': libraries,
        'base_userspace_sha256': {gate.NFT: 'c' * 64, **libraries},
        'kernel_release': 'synthetic-kernel',
        'nft_version': 'nftables vSYNTHETIC',
        'receiver': {
            'uid': 180,
            'capabilities': dict.fromkeys(
                ('CapEff', 'CapPrm', 'CapInh', 'CapAmb'), '0000000000000000'
            )
            | {'CapBnd': '0000000000001000', 'NoNewPrivs': '1'},
            'firewall_write_denied': True,
            'reconfiguration_denied': True,
        },
        'unconditional_forward_drops': 1100,
        'allowed_echoes': 4,
        'payload_exported': False,
        'assembly_sha256': dict.fromkeys(gate.ASSEMBLY, 'e' * 64),
        'source_sha256': gate.implementation(project)
        if project is not None
        else dict.fromkeys(gate.IMPLEMENTATION, 'b' * 64),
    }
