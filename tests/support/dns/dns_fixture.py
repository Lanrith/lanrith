"""Synthetic qualification interface data; never native execution evidence."""

from datetime import datetime
from pathlib import Path

from lanrith.build.qualification import dns_qualification


def sources(project: Path) -> None:
    """Create placeholder source files for the DNS implementation evidence."""
    for name in dns_qualification.IMPLEMENTATION:
        path = project / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            path.write_text('synthetic DNS implementation: ' + name)


def report(filesystem_sha256: str, now: datetime, project: Path | None = None) -> dict:
    """Build a DNS qualification report bound to the fixture filesystem and sources."""
    return {
        'schema': 1,
        'test': 'offline-dns-observations',
        'result': 'pass',
        'assessed_at': now.isoformat(),
        'checks': sorted(dns_qualification.CHECKS),
        'external_network': False,
        'private_image_qualified': False,
        'image_boot_qualified': False,
        'container_cleanup': 'removed',
        'container_runtime': 'docker',
        'builder_image_sha256': 'f' * 64,
        'filesystem_sha256': filesystem_sha256,
        'unbound_sha256': 'c' * 64,
        'unbound_checkconf_sha256': 'd' * 64,
        'base_binaries_sha256': {
            'usr/sbin/unbound': 'c' * 64,
            'usr/sbin/unbound-checkconf': 'd' * 64,
        },
        'collector_uid': 1802,
        'effective_capabilities': 0,
        'bounding_capabilities': 0,
        'no_new_privileges': True,
        'assembly_sha256': dict.fromkeys(dns_qualification.ASSEMBLY, 'e' * 64),
        'source_sha256': dns_qualification.implementation(project)
        if project is not None
        else dict.fromkeys(dns_qualification.IMPLEMENTATION, 'b' * 64),
    }
