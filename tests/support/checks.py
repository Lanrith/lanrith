"""Assertions for standalone qualification fixtures."""


def check_fixture(condition: object, message: object = None) -> None:
    """Fail the fixture when an observation differs from its expected state."""
    if condition:
        return
    if message is None:
        raise AssertionError
    raise AssertionError(message)
