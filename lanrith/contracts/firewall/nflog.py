"""NFLOG group, capture bound and wire contract validation."""

GROUP = 19538
SNAPLEN = 128


def require(condition: object) -> None:
    """Reject a capture record that violates the NFLOG contract."""
    if not condition:
        msg = 'Firewall observation differs from the kernel contract.'
        raise ValueError(msg)
