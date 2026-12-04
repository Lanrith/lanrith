"""Render the boot-time slot geometry verification unit."""


def slot_initialization_unit(storage: dict) -> str:
    """Order slot initialization after repartitioning and before recovery key setup."""
    return (
        '[Unit]\nDescription=Verify the installed A/B slot geometry\nRequires=var.mount\n'
        'After=systemd-repart.service var.mount\nBefore=lanrith-recovery-key.service\n'
        '\n[Service]\nType=oneshot\n'
        f'TimeoutStartSec={storage.get("initialization_timeout_seconds", 120)}s\n'
        'ExecStart=/usr/bin/lanrith-runtime initialize\n'
        '\n[Install]\nRequiredBy=multi-user.target\n'
    )
