"""Build-time IDS evidence and exact base executable binding; no image boot claim."""

import datetime as dt
import hashlib
import re
import tarfile
from pathlib import Path, PurePosixPath

from lanrith.build.packages.ids_package import ENGINE, PACKAGE
from lanrith.contracts.release.release import ReleaseError, file_record, require

MAX_ARCHIVE_MEMBERS = 500_000
EXECUTABLE_MODE = 0o755
RESERVED_UID = 65_535


EXECUTABLE = '2fe72c4bc76f8c51dac8ed5dbad154d9b996ef8ad84287932f3a7cfa685ca08c'
CHECKS = {
    'supported-engine-and-debian-package',
    'dual-stack-direction-and-rate',
    'generated-native-configuration',
    'generated-command-root-working-directory',
    'dedicated-uid-net-raw',
    'wan-only-no-firewall-mutation',
    'forwarding-through-detector-outage',
}
IMPLEMENTATION = {
    'lanrith/compiler/ids/ids.py',
    'lanrith/build/qualification/ids_qualification.py',
    'lanrith/compiler/hardware/declaration.py',
    'lanrith/compiler/network/declaration.py',
    'lanrith/compiler/network/uplink.py',
    'lanrith/compiler/network/pppoe.py',
    'lanrith/compiler/network/live.py',
    'lanrith/contracts/network/wan.py',
    'lanrith/runtime/network/wan_runtime.py',
    'lanrith/compiler/host_access/__init__.py',
    'lanrith/compiler/host_access/administration.py',
    'lanrith/compiler/render.py',
    'lanrith/compiler/loader.py',
    'lanrith/compiler/intent.py',
    'lanrith/compiler/dhcp/subnets.py',
    'lanrith/compiler/ntp/upstreams.py',
    'lanrith/compiler/firewall/firewall.py',
    'lanrith/compiler/firewall/sets.py',
    'lanrith/compiler/runtime_plan.py',
    'tests/native/ids/ids_native.py',
    'tests/support/checks.py',
    'tests/support/ids/ids_rule_fixture.py',
    'lanrith/build/packages/ids_package.py',
    'lanrith/runtime/observations/ids_observer.py',
    'lanrith/runtime/observations/ids_health.py',
    'lanrith/contracts/release/release.py',
    'lanrith/build/runtime_files.py',
    'tests/native/ids/ids_systemd_native.py',
    'tests/native/firewall/packets.py',
    'tests/unit/compiler/test_intent.py',
    'tests/support/network/intent.py',
    'tests/unit/compiler/ids/test_ids.py',
    'lanrith/build/qualification/receipts.py',
    'scripts/qualify/ids/qualify_ids.py',
    'scripts/build/build_base.py',
    'scripts/qualify/qualify_base.py',
    'lanrith/build/qualification/admission.py',
    'mkosi/base/mkosi.extra/usr/share/lanrith/suricata.rules',
}
SHA256 = re.compile(r'[0-9a-f]{64}\Z')


def implementation(project: Path) -> dict:
    """Hash the files that implement the IDS qualification."""
    return {name: file_record(project / name)['sha256'] for name in sorted(IMPLEMENTATION)}


def base_binary(archive: Path) -> str:
    """Hash the sole canonical root-owned executable without extracting the rootfs.

    The surrounding base admission validates the complete filesystem. This
    reader binds the component test to one actual ordinary file, not an archive
    filename, package version or caller-supplied digest of the executable.
    """
    digest = None
    try:
        with tarfile.open(archive, mode='r|gz') as stream:
            for index, member in enumerate(stream):
                require(
                    index < MAX_ARCHIVE_MEMBERS,
                    'Base archive has too many entries for IDS binding.',
                )
                parts = PurePosixPath(member.name).parts
                require(
                    not member.name.startswith('/') and '..' not in parts,
                    'Base archive has a nonrelative path.',
                )
                if PurePosixPath(member.name) == PurePosixPath('usr/bin/suricata'):
                    require(
                        digest is None
                        and member.name in ('usr/bin/suricata', './usr/bin/suricata')
                        and member.isfile()
                        and not member.issparse()
                        and member.uid == member.gid == 0
                        and member.mode & 0o7777 == EXECUTABLE_MODE
                        and 0 < member.size <= 64 * 1024 * 1024,
                        'Base detector must be one canonical root-owned executable.',
                    )
                    reader = stream.extractfile(member)
                    require(reader is not None, 'Base detector is unreadable.')
                    checksum, size = hashlib.sha256(), 0
                    with reader:
                        while block := reader.read(1024 * 1024):
                            checksum.update(block)
                            size += len(block)
                    require(size == member.size, 'Base detector is truncated.')
                    digest = checksum.hexdigest()
                # Stream mode does not need the member cache for this ordinary
                # file lookup; keep a large rootfs inventory out of memory.
                stream.members.clear()
    except (OSError, EOFError, tarfile.TarError) as error:
        msg = 'Invalid base archive for IDS qualification.'
        raise ReleaseError(msg) from error
    require(digest is not None, 'Base archive has no detector executable.')
    return digest


def validate(
    value: object,
    filesystem_sha256: str,
    *,
    project: Path | None = None,
    now: dt.datetime | None = None,
) -> dict:
    """Verify IDS qualification evidence against the selected filesystem and implementation."""
    now = now or dt.datetime.now(dt.UTC)
    require(
        isinstance(value, dict)
        and type(value.get('schema')) is int
        and value['schema'] == 1
        and value.get('test') == 'offline-wan-ids'
        and value.get('result') == 'pass'
        and isinstance(value.get('checks'), list)
        and len(value['checks']) == len(CHECKS)
        and all(isinstance(item, str) for item in value['checks'])
        and set(value['checks']) == CHECKS
        and value.get('external_network') is False
        and value.get('image_boot_qualified') is False
        and value.get('container_cleanup') == 'removed'
        and value.get('container_runtime') in ('docker', 'podman')
        and isinstance(value.get('builder_image_sha256'), str)
        and SHA256.fullmatch(value['builder_image_sha256'])
        and isinstance(filesystem_sha256, str)
        and SHA256.fullmatch(filesystem_sha256)
        and value.get('filesystem_sha256') == filesystem_sha256
        and value.get('base_binary_match') is True
        and isinstance(value.get('binary_sha256'), str)
        and SHA256.fullmatch(value['binary_sha256'])
        and value['binary_sha256'] == value.get('base_binary_sha256') == EXECUTABLE
        and value.get('engine_version') == ENGINE
        and value.get('package_version') == PACKAGE
        and value.get('daemon_working_directory') == '/'
        and value.get('no_new_privileges') is True
        and type(value.get('detector_uid')) is int
        and 0 < value['detector_uid'] < RESERVED_UID
        and type(value.get('effective_capabilities')) is int
        and value['effective_capabilities'] == 1 << 13
        and type(value.get('bounding_capabilities')) is int
        and value['bounding_capabilities'] == 1 << 13,
        'Native IDS evidence is incomplete or describes another base executable.',
    )
    try:
        stamp = dt.datetime.fromisoformat(value['assessed_at'])
    except (KeyError, TypeError, ValueError):
        message = 'Native IDS assessment timestamp is invalid.'
        raise ReleaseError(message) from None
    require(
        stamp.tzinfo is not None and dt.timedelta(0) <= now - stamp <= dt.timedelta(hours=6),
        'Native IDS qualification is stale or future-dated.',
    )
    sources = value.get('implementation_sha256')
    require(
        isinstance(sources, dict)
        and set(sources) == IMPLEMENTATION
        and all(isinstance(item, str) and SHA256.fullmatch(item) for item in sources.values()),
        'Native IDS implementation bindings are incomplete.',
    )
    require(
        value.get('source_sha256') == sources['tests/native/ids/ids_native.py'],
        'Native IDS test binding differs.',
    )
    if project is not None:
        require(
            sources == implementation(project),
            'IDS implementation changed after native qualification.',
        )
    return value
