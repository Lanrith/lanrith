"""Generate systemd units shared by core and extension image credentials."""


def image_gate(command: str, *, remain: bool = True) -> str:
    """Generate the oneshot unit that verifies credentials supplied by the image."""
    return (
        '[Unit]\nDescription=Validate credentials supplied by this image\n'
        'DefaultDependencies=no\nBefore=shutdown.target\nConflicts=shutdown.target\n'
        '\n[Service]\nType=oneshot\n'
        + ('RemainAfterExit=yes\n' if remain else '')
        + 'ExecStart='
        + command
        + '\n'
        'TimeoutStartSec=30s\nUMask=0077\nNoNewPrivileges=yes\n'
        'CapabilityBoundingSet=\nAmbientCapabilities=\nProtectSystem=strict\n'
        'ProtectHome=yes\nPrivateTmp=yes\nPrivateDevices=yes\nPrivateNetwork=yes\n'
        'ProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectControlGroups=yes\n'
        'RestrictAddressFamilies=AF_UNIX\nRestrictNamespaces=yes\nLimitCORE=0\n'
        'MemoryMax=128M\nMemorySwapMax=0\nTasksMax=16\n'
    )
