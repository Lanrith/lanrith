"""Read PID 1's readiness results for the services required by this image."""

from lanrith.contracts.release.release import ReleaseError
from lanrith.runtime.update.update import command


class LocalRequirementError(ReleaseError):
    """A boot failure safe to publish to the journal."""


def check(units: list[str]) -> None:
    """Require every signed unit to be active at the time of promotion."""
    try:
        states = command(['systemctl', 'is-active', '--', *units], timeout=6).splitlines()
    except ReleaseError as error:
        msg = 'Required system services are inactive.'
        raise LocalRequirementError(msg) from error
    if not units or len(states) != len(units) or any(state != 'active' for state in states):
        msg = 'Required system services are inactive.'
        raise LocalRequirementError(msg)
