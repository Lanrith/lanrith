"""Native enrollment for the transition after its disk and fallback have been verified."""

from pathlib import Path

from lanrith.runtime.update.update import command


def enroll(device: str, public: Path) -> None:
    """Add a PCR-bound method while retaining the existing recovery and legacy methods."""
    command(
        [
            'systemd-cryptenroll',
            '--unlock-tpm2-device=/dev/tpmrm0',
            '--tpm2-device=/dev/tpmrm0',
            '--tpm2-pcrs=7:sha256+15:sha256=' + ('0' * 64),
            '--tpm2-pcrlock=',
            '--tpm2-public-key=' + str(public),
            '--tpm2-public-key-pcrs=11',
            '--tpm2-signature=/run/systemd/tpm2-pcr-signature.json',
            device,
        ],
        timeout=90,
    )
