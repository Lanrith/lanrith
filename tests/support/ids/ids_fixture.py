"""Synthetic interface evidence only; this fixture makes no native or release claim."""

from datetime import datetime
from pathlib import Path

from lanrith.build.qualification import ids_qualification


def report(filesystem_sha256: str, now: datetime, project: Path | None = None) -> dict:
    """Build an IDS qualification report with the selected source and filesystem identities."""
    sources = (
        ids_qualification.implementation(project)
        if project is not None
        else dict.fromkeys(ids_qualification.IMPLEMENTATION, 'b' * 64)
    )
    return {
        'schema': 1,
        'test': 'offline-wan-ids',
        'result': 'pass',
        'assessed_at': now.isoformat(),
        'checks': sorted(ids_qualification.CHECKS),
        'external_network': False,
        'image_boot_qualified': False,
        'container_cleanup': 'removed',
        'container_runtime': 'docker',
        'builder_image_sha256': 'f' * 64,
        'filesystem_sha256': filesystem_sha256,
        'binary_sha256': ids_qualification.EXECUTABLE,
        'base_binary_sha256': ids_qualification.EXECUTABLE,
        'engine_version': ids_qualification.ENGINE,
        'package_version': ids_qualification.PACKAGE,
        'base_binary_match': True,
        'daemon_working_directory': '/',
        'implementation_sha256': sources,
        'detector_uid': 61010,
        'no_new_privileges': True,
        'effective_capabilities': 1 << 13,
        'bounding_capabilities': 1 << 13,
        'source_sha256': sources['tests/native/ids/ids_native.py'],
    }


def sources(project: Path) -> None:
    """Create placeholder source files for the IDS implementation evidence."""
    for name in ids_qualification.IMPLEMENTATION:
        path = project / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            path.write_text('synthetic IDS source: ' + name)
