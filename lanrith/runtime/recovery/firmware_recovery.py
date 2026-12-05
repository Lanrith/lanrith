"""Replace a specific TPM enrollment during an owner-approved firmware transition."""

import hashlib
import json
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import NamedTuple

from lanrith.contracts.boot import pcr
from lanrith.contracts.release import release
from lanrith.runtime.boot import device as boot_device
from lanrith.runtime.recovery import (
    recovery_authority,
    recovery_inputs,
    recovery_slot,
    token_inspection,
)
from lanrith.runtime.recovery.recovery_key import matches
from lanrith.runtime.update import update

MIN_ENROLLMENTS = 2


PUBLIC = Path('/sysroot/usr/lib/systemd/tpm2-pcr-public-key.pem')
SIGNATURE = '/run/systemd/tpm2-pcr-signature.json'


def remove_slot(device: str, slot: str, key: bytearray) -> bool:
    """Retire the specific slot authorized by the offline transition."""
    try:
        update.command(
            ['/usr/sbin/cryptsetup', 'luksKillSlot', '--key-file=-', device, slot],
            input_data=key,
            timeout=120,
        )
    except release.ReleaseError:
        return False
    return True


class EnrollmentState(NamedTuple):
    """Record tagged and usable TPM enrollments before and after a firmware transition."""

    old_tagged: bool
    old_live: bool
    new_token: str
    new_slot: str
    new_tagged: bool
    new_live: bool


def layout(luks: dict, binding: dict, policy: dict) -> EnrollmentState:
    """Recognize only the original methods and the two reserved enrollment IDs."""
    before, current = binding['inventory'], token_inspection.inventory(luks)
    old_slot, old_token = binding['old_slot'], binding['old_token']
    slot, token = (
        next(i for i in token_inspection.IDS if i not in before[k]) for k in ('keyslots', 'tokens')
    )
    for kind, old, new in (('keyslots', old_slot, slot), ('tokens', old_token, token)):
        known = {i: v for i, v in current[kind].items() if i != new}
        expected = {i: v for i, v in before[kind].items() if i != old or i in known}
        release.require(
            known == expected, 'State differs from the signed firmware transition inventory.'
        )
    old_tagged, old_live = old_token in luks['tokens'], old_slot in luks['keyslots']
    tagged, live = token in luks['tokens'], slot in luks['keyslots']
    release.require(
        (not old_tagged or (old_live and luks['tokens'][old_token].get('keyslots') == [old_slot]))
        and (not tagged or (live and luks['tokens'][token].get('keyslots') == [slot]))
        and (old_tagged or tagged),
        'Unexpected partial firmware enrollment.',
    )
    # Native enrollment creates a keyslot before its token. Retirement removes
    # the old token first. Only these two signed/reserved slots may be untagged.
    untagged = {
        i
        for i, present, bound in ((old_slot, old_live, old_tagged), (slot, live, tagged))
        if present and not bound
    }
    projected = {
        **luks,
        'keyslots': {i: s for i, s in luks['keyslots'].items() if i not in untagged},
    }
    token_inspection.enrollment_tokens(projected, tpm_required=True, policy=policy)
    expected_tpm = {i for i, present in ((old_token, old_tagged), (token, tagged)) if present}
    release.require(
        set(token_inspection.tpm_tokens(projected)) == expected_tpm
        and token_inspection.recovery_slots(luks),
        'Firmware maintenance requires the bound TPM and independent recovery methods.',
    )
    return EnrollmentState(old_tagged, old_live, token, slot, tagged, live)


def require_firmware(binding: dict) -> None:
    """Compare the observed firmware measurement with the approved PCR binding."""
    observed = token_inspection.kernel_text(Path('/sys/class/tpm/tpm0/pcr-sha256/7'), 256).lower()
    release.require(
        observed == binding['pcr7_sha256'], 'Firmware differs from its approved destination PCR 7.'
    )


def _replace_enrollment(
    device: str,
    profile: dict,
    policy: dict,
    secret: bytearray,
    *,
    check: Callable[[], None],
) -> None:
    """Resume between header writes; authenticate recovery before each mutation."""
    uuid = profile['state_uuid']
    binding = profile['firmware_transition']
    pcr.validate(policy)
    release.require(
        hashlib.sha256(release.read(PUBLIC, 16384)).hexdigest() == policy['public_key_sha256'],
        'Recovery image has a different signed PCR authority.',
    )
    release.require(
        isinstance(secret, bytearray) and token_inspection.KEY.fullmatch(secret),
        'The recorded offline recovery key is required.',
    )

    def inspect() -> EnrollmentState:
        check()
        token_inspection.in_initrd()
        require_firmware(binding)
        release.require(
            token_inspection.volume_id(device) == uuid, 'Firmware maintenance state UUID differs.'
        )
        luks = token_inspection.header(device)
        state = layout(luks, binding, policy)
        release.require(
            any(
                matches(device, slot, secret)
                for slot in token_inspection.recovery_slots(luks).values()
            ),
            'Recorded key does not unlock the bound independent recovery slot.',
        )
        return state

    state = inspect()
    if state.old_tagged:
        release.require(
            not token_inspection.token_test(device, binding['old_token']),
            'The predecessor TPM enrollment still opens this state.',
        )
    if not state.new_tagged:
        if state.new_live:
            # This first spare keyslot is explicitly reserved by the signed pre-image.
            release.require(
                remove_slot(device, state.new_slot, secret),
                'Could not clear the interrupted reserved TPM keyslot.',
            )
            inspect()
        args = [
            '/usr/bin/systemd-cryptenroll',
            '--unlock-key-file=/proc/self/fd/0',
            '--tpm2-device=/dev/tpmrm0',
            '--tpm2-pcrs=7:sha256='
            + binding['pcr7_sha256']
            + '+15:sha256='
            + token_inspection.ZERO,
            '--tpm2-pcrlock=',
            '--tpm2-public-key=' + str(PUBLIC),
            '--tpm2-public-key-pcrs=11',
            '--tpm2-signature=' + SIGNATURE,
            device,
        ]
        result = subprocess.run(
            args,
            check=False,
            input=secret,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env={'PATH': '/usr/sbin:/usr/bin', 'LC_ALL': 'C'},
            timeout=120,
        )
        release.require(result.returncode == 0, 'Could not enroll the approved firmware policy.')
    state = inspect()
    approved = token_inspection.inventory(token_inspection.header(device))
    release.require(
        state.new_tagged and token_inspection.token_test(device, state.new_token),
        'Replacement TPM enrollment cannot unseal.',
    )
    # Prove the new token closes before touching the predecessor. A retry from
    # this point uses a new recovery boot, with a fresh PCR 15.
    update.command(
        [
            '/usr/lib/systemd/systemd-pcrextend',
            '--bank=sha256',
            '--pcr=15',
            token_inspection.BARRIER,
        ]
    )
    release.require(
        token_inspection.pcr15() == token_inspection.CLOSED
        and not token_inspection.token_test(device, state.new_token),
        'Replacement TPM enrollment did not close at the PCR 15 barrier.',
    )

    def check_closed() -> EnrollmentState:
        check()
        require_firmware(binding)
        release.require(
            token_inspection.pcr15() == token_inspection.CLOSED
            and token_inspection.volume_id(device) == uuid,
            'Firmware maintenance target changed during retirement.',
        )
        luks = token_inspection.header(device)
        state = layout(luks, binding, policy)
        current = token_inspection.inventory(luks)
        release.require(
            current['tokens'].get(state.new_token) == approved['tokens'][state.new_token]
            and current['keyslots'].get(state.new_slot) == approved['keyslots'][state.new_slot],
            'Replacement TPM enrollment changed after its native probe.',
        )
        release.require(
            state.new_tagged
            and any(
                matches(device, s, secret) for s in token_inspection.recovery_slots(luks).values()
            ),
            'Offline recovery method changed.',
        )
        return state

    if state.old_tagged:
        check_closed()
        update.command(
            ['cryptsetup', 'token', 'remove', '--token-id', binding['old_token'], device]
        )
    if state.old_live:
        check_closed()
        release.require(
            remove_slot(device, binding['old_slot'], secret),
            'Could not retire the bound previous TPM keyslot.',
        )
    final = check_closed()
    release.require(not final.old_tagged and not final.old_live, 'Previous TPM enrollment remains.')


def approved_destination(value: dict) -> None:
    """Require recovery authority for the selected firmware maintenance destination."""
    release.require(
        recovery_authority.permits('reenroll-tpm', value), 'Firmware maintenance is not authorized.'
    )
    token_inspection.in_initrd()
    require_firmware(value['firmware_transition'])


def reenroll(value: dict, secret: bytearray) -> None:
    """Replace the TPM enrollment during the approved firmware maintenance window."""
    approved_destination(value)
    binding = value['firmware_transition']
    disk = recovery_inputs.canonical_disk(value['disk_by_id'])
    recovery_disk, _ = boot_device.verified_root('/sysroot')
    release.require(
        disk != recovery_disk, 'Firmware maintenance requires an independent recovery disk.'
    )
    before = recovery_inputs.disk_snapshot(disk)
    rows = before[1]
    release.require(all(not row['mounted'] for row in rows), 'Firmware maintenance target is busy.')
    device = recovery_inputs.partition(
        rows, disk, binding['state_partuuid'], boot_device.VAR_GUID, label='var'
    )
    installed = json.loads(
        release.read(Path('/sysroot/usr/share/lanrith/installed.json'), 65536),
        object_pairs_hook=release.unique,
    )

    def check() -> None:
        boot_device.secure_boot()
        release.require(
            disk == recovery_inputs.canonical_disk(value['disk_by_id']),
            'Recovery disk binding changed.',
        )
        recovery_inputs.stable_snapshot(disk, before, None)

    # Authenticate the destination and offline key before even opening a write window.
    check()
    token_inspection.in_initrd()
    require_firmware(binding)
    luks = token_inspection.header(device)
    layout(luks, binding, installed['tpm_policy'])
    release.require(
        token_inspection.volume_id(device) == value['state_uuid']
        and isinstance(secret, bytearray)
        and token_inspection.KEY.fullmatch(secret)
        and any(matches(device, s, secret) for s in token_inspection.recovery_slots(luks).values()),
        'Firmware maintenance requires the bound state and recorded offline key.',
    )
    other_devices = [row['device'] for row in rows if row['device'] != device]

    def check_window() -> None:
        check()
        release.require(
            all(
                update.command(['blockdev', '--getro', other]).strip() == '1'
                for other in other_devices
            ),
            'A non-state partition lost its read-only protection.',
        )

    with recovery_slot.writable(disk, rows, {device}):
        _replace_enrollment(
            device,
            value,
            installed['tpm_policy'],
            secret,
            check=check_window,
        )
