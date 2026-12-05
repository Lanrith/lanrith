"""Observation modules for unbundled metrics. Assembly selects the signed profile."""

from lanrith.runtime.observations import directory_health, ids_health, log_health

READERS = {
    'directory': directory_health,
    'ids': ids_health,
    'log': log_health,
}
