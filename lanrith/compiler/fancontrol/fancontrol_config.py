"""Select the immutable Debian fancontrol configuration for a qualified board."""

from lanrith.contracts.release.release import require

# Each entry is a complete native file from the corresponding board qualification.
# Firmware-managed hardware needs no entry. No software-controlled board has qualified yet.
BOARD_CONFIGS: dict[str, str] = {}


def active(value: dict) -> bool:
    """Return whether this image uses board-qualified software cooling."""
    return value['hardware'].get('fancontrol', {}).get('enabled', False)


def normalize(hardware: dict) -> None:
    """Reject arbitrary curves and unknown boards during generation."""
    if 'fancontrol' not in hardware:
        return
    selected = hardware['fancontrol']
    require(
        isinstance(selected, dict) and type(selected.get('enabled')) is bool,
        'Fan control requires an explicit enabled boolean.',
    )
    if selected['enabled']:
        require(
            set(selected) == {'enabled', 'board'}
            and isinstance(selected['board'], str)
            and selected['board'] in BOARD_CONFIGS,
            'Software fan control requires a qualified board profile.',
        )
    else:
        require(set(selected) == {'enabled'}, 'Disabled fan control cannot retain active settings.')


def render(value: dict) -> dict:
    """Install the board's complete native configuration in the read-only image."""
    if not active(value):
        return {}
    return {'etc/fancontrol': BOARD_CONFIGS[value['hardware']['fancontrol']['board']]}
