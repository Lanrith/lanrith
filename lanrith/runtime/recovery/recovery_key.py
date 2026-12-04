"""Verify an offline key against the selected LUKS keyslot."""

from lanrith.contracts.release.release import ReleaseError
from lanrith.runtime.update.update import command


def matches(device: str, slot: str, secret: bytearray) -> bool:
    """Check whether the supplied recovery key unlocks the selected keyslot."""
    try:
        command(
            [
                '/usr/sbin/cryptsetup',
                'open',
                '--type=luks2',
                '--test-passphrase',
                '--disable-external-tokens',
                '--key-slot',
                slot,
                '--key-file=-',
                device,
            ],
            input_data=secret,
            timeout=120,
        )
    except ReleaseError:
        return False
    return True
